//! Canonical BLAKE3 [`ExecutionId`] sealing, approval-digest derivation, **`FC-01`**
//! byte-identity verification, and **`FC-07`** post-async receipt boundary gating (`ADR-016`).
//!
//! Ensures the exact concrete lowered bytes executed in local REVM (`hpm-sim`), displayed for
//! operator confirmation, and signed for broadcast (`hpm-exec`) are cryptographically byte-identical.

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256};
use bytes::Bytes;
use hpm_domain::{
    AtomicBundle, BoundaryId, CanonicalWriter, ExecutionId, ExecutionTarget, MakinaDialect,
    SimulationCertificate,
};
use hpm_execution_ir::{
    LoweredBundle, LoweredPayload, MakinaCaliberDispatch, MakinaCaliberEntrypoint, SealedCodePin,
};
use serde::{Deserialize, Serialize};

use crate::error::{LoweringError, LoweringWarning};

/// Receipt/async settlement gate status checked alongside `ExecutionId` before broadcast (`FC-07`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed broadcast receipt-gate ontology matching hpm_kernel::ReceiptGate"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BroadcastReceiptStatus {
    /// Wave 0 bundle with zero upstream `AfterReceipt` dependencies (REJECTED for `wave >= 1`!).
    NotRequired,
    /// Post-async wave whose upstream bridge/receipt has NOT settled yet (MUST block).
    Pending,
    /// Upstream bridge/receipt boundaries are RPC-verified and reserved atomically at most once.
    Settled {
        /// Exact upstream boundary IDs with verified finalized arrival reservations.
        verified_boundaries: BTreeSet<BoundaryId>,
    },
}

impl BroadcastReceiptStatus {
    /// Convenience constructor for a settled broadcast gate covering `boundaries`.
    #[must_use]
    pub fn settled_for(boundaries: impl IntoIterator<Item = BoundaryId>) -> Self {
        Self::Settled {
            verified_boundaries: boundaries.into_iter().collect(),
        }
    }
}

/// Immutable sealed lowering output ready for local REVM simulation (`hpm-sim`) and operator
/// approval (`ADR-016` / `FC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBundle {
    /// Complete concrete lowered bundle covering calldata, target, value, sender, chain, backend,
    /// verified codehashes, policy mandate, deadline, and nonce.
    pub bundle: LoweredBundle,
    /// Explicit upstream async boundary IDs that MUST hold finalized reservations before broadcast.
    pub required_boundaries: Vec<BoundaryId>,
    /// Canonical BLAKE3 `ExecutionId` committing every field of `bundle`.
    pub execution_id: ExecutionId,
    /// Canonical BLAKE3 digest of `bundle.payload`.
    pub calldata_hash: B256,
    /// Canonical BLAKE3 commitment over policy proof material (Makina proof/root + verified
    /// contract/proxy codehashes + mandate hash + required boundaries).
    pub policy_proof_hash: B256,
    /// Approval digest presented to the human operator for explicit signing/confirmation.
    pub approval_digest: B256,
    /// Top-level encoded EVM transaction calldata envelope (e.g. `aggregate3Value`, `Caliber`, or
    /// `executeAndReturnData11818653` bytes).
    pub encoded_envelope: Bytes,
    /// Non-fatal lowering warnings (e.g. Multicall3 caller context or ERC-20 return check notices).
    pub warnings: Vec<LoweringWarning>,
}

/// Computes the canonical BLAKE3 policy-proof commitment covering `mandate_hash`, all verified
/// runtime & proxy implementation codehashes, required receipt boundaries, and Makina Merkle proof.
#[must_use]
pub fn compute_policy_proof_hash(
    bundle: &LoweredBundle,
    required_boundaries: &[BoundaryId],
) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/lowering-policy-proof");
    w.write_b256(bundle.mandate_hash)
        .write_u64(bundle.expires_at_unix_secs);

    w.write_u32(u32::try_from(required_boundaries.len()).unwrap_or(u32::MAX));
    for boundary in required_boundaries {
        w.write_u32(boundary.0);
    }

    w.write_b256(bundle.transactions_digest());

    w.write_u32(u32::try_from(bundle.verified_codehashes.len()).unwrap_or(u32::MAX));
    for (&addr, &hash) in &bundle.verified_codehashes {
        w.write_address(addr).write_b256(hash);
    }

    w.write_u32(u32::try_from(bundle.verified_impl_codehashes.len()).unwrap_or(u32::MAX));
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        w.write_address(addr).write_b256(hash);
    }

    let pins_sorted = bundle
        .sealed_code_pins
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a <= b));
    w.write_u32(u32::try_from(bundle.sealed_code_pins.len()).unwrap_or(u32::MAX));
    if pins_sorted {
        for pin in &bundle.sealed_code_pins {
            pin.write_canonical(&mut w);
        }
    } else {
        let mut pin_refs: Vec<&SealedCodePin> = bundle.sealed_code_pins.iter().collect();
        pin_refs.sort_unstable();
        for pin in pin_refs {
            pin.write_canonical(&mut w);
        }
    }

    match &bundle.postcondition_commitment {
        None => {
            w.write_u8(0);
        }
        Some(pc) => {
            w.write_u8(1);
            pc.write_canonical(&mut w);
        }
    }

    if let LoweredPayload::Makina {
        checked_bitmap,
        merkle_leaf,
        merkle_proof,
        expected_root,
        ..
    } = &bundle.payload
    {
        w.write_u8(1)
            .write_u128(*checked_bitmap)
            .write_b256(*merkle_leaf)
            .write_b256(*expected_root)
            .write_u32(u32::try_from(merkle_proof.len()).unwrap_or(u32::MAX));
        for &node in merkle_proof {
            w.write_b256(node);
        }
    } else {
        w.write_u8(0);
    }

    w.finalize()
}

/// Computes the operator-facing approval digest binding `ExecutionId`, `calldata_hash`,
/// `policy_proof_hash`, the exact top-level `encoded_envelope` bytes, `mandate_hash`, and
/// `expires_at_unix_secs` (`FC-01`).
#[must_use]
pub fn compute_approval_digest(
    execution_id: ExecutionId,
    calldata_hash: B256,
    policy_proof_hash: B256,
    encoded_envelope: &[u8],
    mandate_hash: B256,
    expires_at_unix_secs: u64,
) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/operator-approval-digest");
    w.write_b256(execution_id.0)
        .write_b256(calldata_hash)
        .write_b256(policy_proof_hash)
        .write_bytes(encoded_envelope)
        .write_b256(mandate_hash)
        .write_u64(expires_at_unix_secs);
    w.finalize()
}

/// Computes `(execution_id, calldata_hash, policy_proof_hash)` in a single pass.
///
/// Updates all canonical BLAKE3 writers in one traversal of `bundle.transactions`,
/// `bundle.sealed_code_pins`, and `bundle.payload`, preserving exact bit-for-bit parity with
/// [`LoweredBundle::compute_execution_id`], [`LoweredBundle::calldata_hash`], and
/// [`compute_policy_proof_hash`].
#[expect(
    clippy::too_many_lines,
    reason = "single-pass canonical BLAKE3 commitment updating execution, payload, tx, and policy writers together"
)]
#[must_use]
pub fn compute_seal_digests(
    bundle: &LoweredBundle,
    required_boundaries: &[BoundaryId],
) -> (ExecutionId, B256, B256) {
    let mut exec_w = CanonicalWriter::new("hpm.dev/v1/execution-artifact");
    exec_w
        .write_u32(bundle.bundle_id)
        .write_b256(bundle.program_id.0)
        .write_u16(bundle.wave)
        .write_u64(bundle.chain.chain_id().0);

    match bundle.target {
        ExecutionTarget::Weiroll => {
            exec_w.write_u8(0);
        }
        ExecutionTarget::Makina { dialect } => {
            exec_w.write_u8(1).write_u8(makina_dialect_tag(dialect));
        }
        ExecutionTarget::Multicall3 => {
            exec_w.write_u8(2);
        }
        ExecutionTarget::RawCalldata => {
            exec_w.write_u8(3);
        }
    }

    exec_w
        .write_address(bundle.sender)
        .write_address(bundle.executor)
        .write_address(bundle.target_address)
        .write_u256(bundle.native_value)
        .write_u64(bundle.nonce)
        .write_u128(bundle.max_fee_per_gas)
        .write_u128(bundle.max_priority_fee_per_gas)
        .write_u64(bundle.gas_limit)
        .write_u64(bundle.block_ref.chain.chain_id().0)
        .write_u64(bundle.block_ref.number)
        .write_b256(bundle.block_ref.hash)
        .write_b256(bundle.block_ref.parent_hash)
        .write_b256(bundle.block_ref.state_root)
        .write_u64(bundle.block_ref.timestamp)
        .write_b256(bundle.mandate_hash)
        .write_u64(bundle.expires_at_unix_secs);

    let codehashes_len = u32::try_from(bundle.verified_codehashes.len()).unwrap_or(u32::MAX);
    exec_w.write_u32(codehashes_len);
    for (&addr, &hash) in &bundle.verified_codehashes {
        exec_w.write_address(addr).write_b256(hash);
    }

    let impl_hashes_len = u32::try_from(bundle.verified_impl_codehashes.len()).unwrap_or(u32::MAX);
    exec_w.write_u32(impl_hashes_len);
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        exec_w.write_address(addr).write_b256(hash);
    }

    // Single pass over `bundle.transactions` updating both `exec_w` and `tx_w`.
    let mut tx_w = CanonicalWriter::new("hpm.dev/v1/sealed-tx-envelopes");
    let tx_len = u32::try_from(bundle.transactions.len()).unwrap_or(u32::MAX);
    tx_w.write_u64(bundle.chain.chain_id().0)
        .write_address(bundle.sender)
        .write_u32(tx_len);
    exec_w.write_u32(tx_len);
    for tx in &bundle.transactions {
        tx.write_canonical(&mut exec_w);
        tx.write_canonical(&mut tx_w);
    }
    let transactions_digest = tx_w.finalize();

    // Commit sorted & deduplicated `bundle.required_boundaries` into `exec_w`.
    if bundle
        .required_boundaries
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a < b))
    {
        exec_w.write_u32(u32::try_from(bundle.required_boundaries.len()).unwrap_or(u32::MAX));
        for &bid in &bundle.required_boundaries {
            exec_w.write_u32(bid.0);
        }
    } else {
        let mut boundaries = Vec::with_capacity(bundle.required_boundaries.len());
        boundaries.extend_from_slice(&bundle.required_boundaries);
        boundaries.sort_unstable();
        boundaries.dedup();
        exec_w.write_u32(u32::try_from(boundaries.len()).unwrap_or(u32::MAX));
        for &bid in &boundaries {
            exec_w.write_u32(bid.0);
        }
    }

    let mut policy_w = CanonicalWriter::new("hpm.dev/v1/lowering-policy-proof");
    policy_w
        .write_b256(bundle.mandate_hash)
        .write_u64(bundle.expires_at_unix_secs)
        .write_u32(u32::try_from(required_boundaries.len()).unwrap_or(u32::MAX));
    for boundary in required_boundaries {
        policy_w.write_u32(boundary.0);
    }
    policy_w.write_b256(transactions_digest);

    policy_w.write_u32(codehashes_len);
    for (&addr, &hash) in &bundle.verified_codehashes {
        policy_w.write_address(addr).write_b256(hash);
    }
    policy_w.write_u32(impl_hashes_len);
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        policy_w.write_address(addr).write_b256(hash);
    }

    // Single sortedness check + single pass over `bundle.sealed_code_pins` for both writers.
    let pins_len = u32::try_from(bundle.sealed_code_pins.len()).unwrap_or(u32::MAX);
    exec_w.write_u32(pins_len);
    policy_w.write_u32(pins_len);
    if bundle
        .sealed_code_pins
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a <= b))
    {
        for pin in &bundle.sealed_code_pins {
            pin.write_canonical(&mut exec_w);
            pin.write_canonical(&mut policy_w);
        }
    } else {
        let mut pin_refs: Vec<&SealedCodePin> = bundle.sealed_code_pins.iter().collect();
        pin_refs.sort_unstable();
        for pin in pin_refs {
            pin.write_canonical(&mut exec_w);
            pin.write_canonical(&mut policy_w);
        }
    }

    // Single match over `bundle.postcondition_commitment` for both writers.
    match &bundle.postcondition_commitment {
        None => {
            exec_w.write_u8(0);
            policy_w.write_u8(0);
        }
        Some(pc) => {
            exec_w.write_u8(1);
            policy_w.write_u8(1);
            pc.write_canonical(&mut exec_w);
            pc.write_canonical(&mut policy_w);
        }
    }

    // Single pass over `bundle.payload` updating `exec_w`, `calldata_w`, and `policy_w`.
    let mut calldata_w = CanonicalWriter::new("hpm.dev/v1/lowered-payload");
    write_payload_all(&bundle.payload, &mut exec_w, &mut calldata_w, &mut policy_w);

    (
        ExecutionId(exec_w.finalize()),
        calldata_w.finalize(),
        policy_w.finalize(),
    )
}

const fn makina_dialect_tag(dialect: MakinaDialect) -> u8 {
    match dialect {
        MakinaDialect::MediciV1 => 0,
        MakinaDialect::MakinaCoreV2 => 1,
        MakinaDialect::MakinaX => 2,
    }
}

fn write_payload_all(
    payload: &LoweredPayload,
    exec_w: &mut CanonicalWriter,
    calldata_w: &mut CanonicalWriter,
    policy_w: &mut CanonicalWriter,
) {
    match payload {
        LoweredPayload::Weiroll { commands, state } => {
            exec_w.write_u8(0);
            calldata_w.write_u8(0);
            write_weiroll_body_dual(exec_w, calldata_w, commands, state);
            policy_w.write_u8(0);
        }
        LoweredPayload::Makina {
            dialect,
            commands,
            state,
            checked_bitmap,
            merkle_leaf,
            merkle_proof,
            expected_root,
            dispatch,
        } => {
            let dialect_tag = makina_dialect_tag(*dialect);
            exec_w.write_u8(1).write_u8(dialect_tag);
            calldata_w.write_u8(1).write_u8(dialect_tag);
            write_weiroll_body_dual(exec_w, calldata_w, commands, state);
            let proof_len = u32::try_from(merkle_proof.len()).unwrap_or(u32::MAX);
            exec_w
                .write_u128(*checked_bitmap)
                .write_b256(*merkle_leaf)
                .write_b256(*expected_root)
                .write_u32(proof_len);
            calldata_w
                .write_u128(*checked_bitmap)
                .write_b256(*merkle_leaf)
                .write_b256(*expected_root)
                .write_u32(proof_len);
            policy_w
                .write_u8(1)
                .write_u128(*checked_bitmap)
                .write_b256(*merkle_leaf)
                .write_b256(*expected_root)
                .write_u32(proof_len);
            for &node in merkle_proof {
                exec_w.write_b256(node);
                calldata_w.write_b256(node);
                policy_w.write_b256(node);
            }
            if let Some(dispatch) = dispatch {
                exec_w.write_u8(1);
                calldata_w.write_u8(1);
                write_makina_dispatch_dual(exec_w, calldata_w, dispatch);
            }
        }
        LoweredPayload::Multicall3 { calls } => {
            let len = u32::try_from(calls.len()).unwrap_or(u32::MAX);
            exec_w.write_u8(2).write_u32(len);
            calldata_w.write_u8(2).write_u32(len);
            for call in calls {
                let allow = u8::from(call.allow_failure);
                exec_w
                    .write_address(call.target)
                    .write_u8(allow)
                    .write_u256(call.value)
                    .write_bytes(&call.call_data);
                calldata_w
                    .write_address(call.target)
                    .write_u8(allow)
                    .write_u256(call.value)
                    .write_bytes(&call.call_data);
            }
            policy_w.write_u8(0);
        }
        LoweredPayload::RawCalldata { txs } => {
            let len = u32::try_from(txs.len()).unwrap_or(u32::MAX);
            exec_w.write_u8(3).write_u32(len);
            calldata_w.write_u8(3).write_u32(len);
            for tx in txs {
                exec_w
                    .write_address(tx.to)
                    .write_u256(tx.value)
                    .write_bytes(&tx.call_data);
                calldata_w
                    .write_address(tx.to)
                    .write_u256(tx.value)
                    .write_bytes(&tx.call_data);
            }
            policy_w.write_u8(0);
        }
    }
}

fn write_addresses_dual(w1: &mut CanonicalWriter, w2: &mut CanonicalWriter, addresses: &[Address]) {
    let len = u32::try_from(addresses.len()).unwrap_or(u32::MAX);
    w1.write_u32(len);
    w2.write_u32(len);
    for &address in addresses {
        w1.write_address(address);
        w2.write_address(address);
    }
}

fn write_weiroll_body_dual(
    w1: &mut CanonicalWriter,
    w2: &mut CanonicalWriter,
    commands: &[B256],
    state: &[Bytes],
) {
    let cmd_len = u32::try_from(commands.len()).unwrap_or(u32::MAX);
    w1.write_u32(cmd_len);
    w2.write_u32(cmd_len);
    for &cmd in commands {
        w1.write_b256(cmd);
        w2.write_b256(cmd);
    }
    let state_len = u32::try_from(state.len()).unwrap_or(u32::MAX);
    w1.write_u32(state_len);
    w2.write_u32(state_len);
    for slot in state {
        w1.write_bytes(slot);
        w2.write_bytes(slot);
    }
}

fn write_makina_dispatch_dual(
    w1: &mut CanonicalWriter,
    w2: &mut CanonicalWriter,
    dispatch: &MakinaCaliberDispatch,
) {
    let is_debt = u8::from(dispatch.is_debt);
    w1.write_u256(dispatch.position_id)
        .write_u8(is_debt)
        .write_u256(dispatch.group_id);
    w2.write_u256(dispatch.position_id)
        .write_u8(is_debt)
        .write_u256(dispatch.group_id);
    write_addresses_dual(w1, w2, &dispatch.affected_tokens);
    write_addresses_dual(w1, w2, &dispatch.position_tokens);
    let instruction_type = dispatch.entrypoint.instruction_type();
    w1.write_u8(instruction_type);
    w2.write_u8(instruction_type);
    match &dispatch.entrypoint {
        MakinaCaliberEntrypoint::ManagePosition { paired_accounting } => {
            if let Some(accounting) = paired_accounting {
                w1.write_u8(1).write_u256(accounting.group_id);
                w2.write_u8(1).write_u256(accounting.group_id);
                write_addresses_dual(w1, w2, &accounting.affected_tokens);
                write_addresses_dual(w1, w2, &accounting.position_tokens);
                write_weiroll_body_dual(w1, w2, &accounting.commands, &accounting.state);
                let proof_len = u32::try_from(accounting.merkle_proof.len()).unwrap_or(u32::MAX);
                w1.write_u128(accounting.state_bitmap).write_u32(proof_len);
                w2.write_u128(accounting.state_bitmap).write_u32(proof_len);
                for &node in &accounting.merkle_proof {
                    w1.write_b256(node);
                    w2.write_b256(node);
                }
            } else {
                w1.write_u8(0);
                w2.write_u8(0);
            }
        }
        MakinaCaliberEntrypoint::AccountForPosition => {}
        MakinaCaliberEntrypoint::Harvest { swap_orders } => {
            let orders_len = u32::try_from(swap_orders.len()).unwrap_or(u32::MAX);
            w1.write_u32(orders_len);
            w2.write_u32(orders_len);
            for order in swap_orders {
                w1.write_u16(order.swapper_id)
                    .write_bytes(&order.data)
                    .write_address(order.input_token)
                    .write_address(order.output_token)
                    .write_u256(order.input_amount)
                    .write_u256(order.min_output_amount);
                w2.write_u16(order.swapper_id)
                    .write_bytes(&order.data)
                    .write_address(order.input_token)
                    .write_address(order.output_token)
                    .write_u256(order.input_amount)
                    .write_u256(order.min_output_amount);
            }
        }
    }
}

/// Seals a concrete [`LoweredBundle`] with its canonical BLAKE3 [`ExecutionId`], `calldata_hash`,
/// `policy_proof_hash`, and `approval_digest` (committing `encoded_envelope` bytes and required
/// receipt boundaries).
#[must_use]
pub fn seal_lowered_bundle(
    mut bundle: LoweredBundle,
    mut required_boundaries: Vec<BoundaryId>,
    encoded_envelope: Bytes,
    warnings: Vec<LoweringWarning>,
) -> SealedBundle {
    if !bundle.required_boundaries.is_empty() || !required_boundaries.is_empty() {
        normalize_required_boundaries(&mut bundle.required_boundaries, &mut required_boundaries);
    }
    let (execution_id, calldata_hash, policy_proof_hash) =
        compute_seal_digests(&bundle, &required_boundaries);
    let approval_digest = compute_approval_digest(
        execution_id,
        calldata_hash,
        policy_proof_hash,
        &encoded_envelope,
        bundle.mandate_hash,
        bundle.expires_at_unix_secs,
    );

    SealedBundle {
        bundle,
        required_boundaries,
        execution_id,
        calldata_hash,
        policy_proof_hash,
        approval_digest,
        encoded_envelope,
        warnings,
    }
}

#[cold]
fn normalize_required_boundaries(
    bundle_boundaries: &mut Vec<BoundaryId>,
    required_boundaries: &mut Vec<BoundaryId>,
) {
    let strictly_sorted =
        |slice: &[BoundaryId]| slice.windows(2).all(|pair| matches!(pair, [a, b] if a < b));
    if bundle_boundaries.is_empty() {
        if !strictly_sorted(required_boundaries) {
            required_boundaries.sort_unstable();
            required_boundaries.dedup();
        }
        bundle_boundaries.extend_from_slice(required_boundaries);
    } else if required_boundaries != bundle_boundaries || !strictly_sorted(required_boundaries) {
        required_boundaries.extend(bundle_boundaries.iter().copied());
        required_boundaries.sort_unstable();
        required_boundaries.dedup();
        bundle_boundaries.clear();
        bundle_boundaries.extend_from_slice(required_boundaries);
    }
}

/// Enforces **`FC-01`** byte-identity against an operator-approved [`ExecutionId`].
///
/// Recomputes [`LoweredBundle::compute_execution_id`] from scratch over every field and payload
/// byte and fails closed if a single bit differs from `approved`.
///
/// # Errors
///
/// Returns [`LoweringError::ExecutionIdMismatch`] on any post-approval mutation to calldata,
/// target, spender, recipient, native value, sender, chain, backend, policy proof, deadline,
/// verified codehashes, or nonce.
pub fn verify_execution_id_byte_identity(
    bundle: &LoweredBundle,
    approved: ExecutionId,
) -> Result<(), LoweringError> {
    let candidate = bundle.compute_execution_id();
    if candidate != approved {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate,
        });
    }
    Ok(())
}

/// Full pre-broadcast authorization check enforcing:
/// 1. **`FC-01`** exact byte-identity against BOTH independently approved `ExecutionId` AND
///    independently approved `approved_digest` (never trusting only a self-stored digest inside
///    `sealed`), recomputing `calldata_hash`, `policy_proof_hash`, and `approval_digest` over
///    `sealed.encoded_envelope`;
/// 2. **`FC-01` REVM attestation**: verifies the cryptographically authenticated
///    [`SimulationCertificate`] against `(approved, expected_cert_digest, bundle.block_ref,
///    bundle.mandate_hash, bundle.expires_at_unix_secs)` and a non-zero
///    `simulation_outcome_digest` (proving BOTH operator approval AND authentic REVM simulation
///    of the exact sealed bytes!);
/// 3. Live unexpired deadline (`now_secs <= bundle.expires_at_unix_secs`);
/// 4. **`FC-07`** receipt boundary gating: rejects `NotRequired` for any `wave >= 1` bundle or
///    bundle with `required_boundaries`, and verifies every required boundary holds a finalized
///    reservation in `BroadcastReceiptStatus::Settled`.
///
/// # Errors
///
/// Returns [`LoweringError::ExecutionIdMismatch`], [`LoweringError::SimulationCertificateInvalid`],
/// [`LoweringError::ApprovalExpired`], [`LoweringError::ReceiptBoundaryPending`], or
/// [`LoweringError::UnsettledReceiptBoundaries`].
pub fn verify_sealed_bundle_for_broadcast(
    sealed: &SealedBundle,
    approved: ExecutionId,
    approved_digest: B256,
    certificate: &SimulationCertificate,
    expected_cert_digest: B256,
    now_secs: u64,
    receipt_status: &BroadcastReceiptStatus,
) -> Result<(), LoweringError> {
    sealed.bundle.validate_sealed_invariants()?;
    let (candidate_id, recomputed_calldata_hash, recomputed_policy) =
        compute_seal_digests(&sealed.bundle, &sealed.required_boundaries);
    if candidate_id != approved {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: candidate_id,
        });
    }

    if sealed.execution_id != approved {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: sealed.execution_id,
        });
    }

    if !boundaries_equivalent(
        &sealed.required_boundaries,
        &sealed.bundle.required_boundaries,
    ) {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: candidate_id,
        });
    }

    // Verify top-level encoded_envelope bytes agree verbatim with the sealed transaction envelope.
    if sealed
        .bundle
        .transactions
        .first()
        .is_none_or(|tx| tx.data != sealed.encoded_envelope)
    {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: candidate_id,
        });
    }

    if recomputed_calldata_hash != sealed.calldata_hash {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: candidate_id,
        });
    }

    if recomputed_policy != sealed.policy_proof_hash {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: candidate_id,
        });
    }

    let recomputed_approval = compute_approval_digest(
        approved,
        recomputed_calldata_hash,
        recomputed_policy,
        &sealed.encoded_envelope,
        sealed.bundle.mandate_hash,
        sealed.bundle.expires_at_unix_secs,
    );
    if recomputed_approval != sealed.approval_digest || recomputed_approval != approved_digest {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: candidate_id,
        });
    }

    // Blocker #1 (FC-01): Authenticate REVM SimulationCertificate cryptographically against
    // sealed ExecutionId, block_ref, mandate_hash, expiry, and non-zero outcome digest!
    if !certificate.verify_against_metadata(
        approved.0,
        expected_cert_digest,
        sealed.bundle.block_ref,
        sealed.bundle.mandate_hash,
        sealed.bundle.expires_at_unix_secs,
    ) {
        return Err(LoweringError::SimulationCertificateInvalid {
            approved,
            certificate_execution_id: certificate.execution_id,
            detail: "REVM SimulationCertificate failed authenticated BLAKE3 binding against sealed ExecutionId, block_ref, mandate_hash, expiry, or simulation_outcome_digest".to_owned(),
        });
    }

    if now_secs > sealed.bundle.expires_at_unix_secs {
        return Err(LoweringError::ApprovalExpired {
            now_secs,
            expires_at_secs: sealed.bundle.expires_at_unix_secs,
        });
    }

    verify_receipt_boundary_gate(
        sealed.bundle.wave,
        &sealed.required_boundaries,
        receipt_status,
    )
}

fn boundaries_equivalent(lhs: &[BoundaryId], rhs: &[BoundaryId]) -> bool {
    let lhs_strict = lhs.windows(2).all(|p| matches!(p, [a, b] if a < b));
    let rhs_strict = rhs.windows(2).all(|p| matches!(p, [a, b] if a < b));
    if lhs_strict && rhs_strict {
        return lhs == rhs;
    }
    let mut norm_lhs = lhs.to_vec();
    norm_lhs.sort_unstable();
    norm_lhs.dedup();
    let mut norm_rhs = rhs.to_vec();
    norm_rhs.sort_unstable();
    norm_rhs.dedup();
    norm_lhs == norm_rhs
}

fn verify_receipt_boundary_gate(
    wave: u16,
    required_boundaries: &[BoundaryId],
    receipt_status: &BroadcastReceiptStatus,
) -> Result<(), LoweringError> {
    let requires_receipt = wave >= 1 || !required_boundaries.is_empty();
    match receipt_status {
        BroadcastReceiptStatus::Pending => Err(LoweringError::ReceiptBoundaryPending),
        BroadcastReceiptStatus::NotRequired => {
            if requires_receipt {
                Err(LoweringError::ReceiptBoundaryPending)
            } else {
                Ok(())
            }
        }
        BroadcastReceiptStatus::Settled {
            verified_boundaries,
        } => {
            if wave >= 1 && required_boundaries.is_empty() && verified_boundaries.is_empty() {
                return Err(LoweringError::ReceiptBoundaryPending);
            }
            let missing: Vec<BoundaryId> = required_boundaries
                .iter()
                .copied()
                .filter(|b| !verified_boundaries.contains(b))
                .collect();
            if !missing.is_empty() {
                return Err(LoweringError::UnsettledReceiptBoundaries { missing });
            }
            Ok(())
        }
    }
}

/// Binds a sealed bundle's exact lowered digests (`execution_id`, `calldata_hash`,
/// `approval_digest`) onto its planned `hpm_domain::AtomicBundle` BEFORE REVM simulation & approval.
pub const fn attach_sealed_to_atomic_bundle(atomic: &mut AtomicBundle, sealed: &SealedBundle) {
    atomic.execution_id = sealed.execution_id.0;
    atomic.calldata_hash = sealed.calldata_hash;
    atomic.approval_digest = sealed.approval_digest;
}

pub mod v2 {
    //! Executable id and plan approval digest of the schema 2.0.0 path (design §5.8
    //! "Executable id", §7.1, DD-05).
    //!
    //! Both are BLAKE3 digests over a [`CanonicalWriter`] with a domain tag, counts as `u32` and
    //! chains as numeric ids. Neither commits fees or a gas limit: the approval commits per-chain
    //! fee ceilings and per-executable gas ceilings instead, so a stuck transaction can be
    //! re-priced within them without a fresh approval, and the runtime can set each gas ceiling
    //! from simulation after lowering without changing any id.

    #![deny(clippy::arithmetic_side_effects)]

    use std::collections::BTreeMap;

    use hpm_domain::{BlockRef, CanonicalWriter, Chain, ExecutableId, RunId};
    use hpm_execution_ir::model::{
        BoundKind, EnforcementMode, Envelope, EoaTx, FeeCeiling, GuardSection, PlanApproval,
        SafeExecutable, SafeTx, SealedExecutable, SimOnlyReason, StepBound, WriteCanonical,
        YieldClass,
    };

    /// Domain tag of an EOA executable id.
    pub const EOA_EXECUTABLE_DOMAIN: &str = "hpm.dev/v2/executable/eoa";
    /// Domain tag of a Safe executable id.
    pub const SAFE_EXECUTABLE_DOMAIN: &str = "hpm.dev/v2/executable/safe";
    /// Domain tag of the plan approval digest.
    pub const APPROVAL_DOMAIN: &str = "hpm.dev/v2/approval";

    /// The id of one executable at `plan_block` (DD-05).
    ///
    /// EOA ([`EOA_EXECUTABLE_DOMAIN`]): chain id, sender, nonce, target, value, calldata. Safe
    /// ([`SAFE_EXECUTABLE_DOMAIN`]): chain id, the Safe pin (its nonce included), submitter, the
    /// Safe transaction, its hash, and the inner calls, which carry the guard's snapshot and
    /// post-condition calls. Both then: plan block number and hash, deadline, step bounds with
    /// their modes, sealed code pins, the last two in sealed order. The step index, gas
    /// ceiling, read-backs and intent indexes are not committed.
    #[must_use]
    pub fn compute_executable_id(
        executable: &SealedExecutable,
        plan_block: &BlockRef,
    ) -> ExecutableId {
        let mut w = match &executable.envelope {
            Envelope::Eoa(tx) => eoa_header(executable.chain, tx),
            Envelope::Safe(safe) => safe_header(executable.chain, safe),
        };
        w.write_u64(plan_block.number)
            .write_b256(plan_block.hash)
            .write_u64(executable.deadline);
        w.write_len(executable.bounds.len());
        for bound in &executable.bounds {
            write_step_bound(&mut w, bound);
        }
        w.write_len(executable.code_pins.len());
        for pin in &executable.code_pins {
            pin.write_canonical(&mut w);
        }
        ExecutableId(w.finalize())
    }

    /// The approval digest of a plan, which is its run id (§7.1, DD-38).
    ///
    /// Intent id, executable ids in order, fee ceilings by ascending chain id, gas ceilings in
    /// order, cancel fee ceilings by ascending chain id, expiry. [`PlanApproval::digest`] itself
    /// is not read: `apply` recomputes the digest and compares (DD-36).
    #[must_use]
    pub fn compute_approval_digest(approval: &PlanApproval) -> RunId {
        let mut w = CanonicalWriter::new(APPROVAL_DOMAIN);
        w.write_b256(approval.intent_id.0);
        w.write_len(approval.executables.len());
        for executable in &approval.executables {
            w.write_b256(executable.id.0);
        }
        write_fee_ceilings(&mut w, &approval.fee_ceilings);
        w.write_len(approval.executables.len());
        for executable in &approval.executables {
            w.write_u64(executable.gas_ceiling);
        }
        write_fee_ceilings(&mut w, &approval.cancel_fee_ceilings);
        w.write_u64(approval.expires_at_unix);
        RunId(w.finalize())
    }

    /// Chain id, sender, nonce, target, value, calldata.
    fn eoa_header(chain: Chain, tx: &EoaTx) -> CanonicalWriter {
        let mut w = CanonicalWriter::new(EOA_EXECUTABLE_DOMAIN);
        chain.write_canonical(&mut w);
        w.write_address(tx.from)
            .write_u64(tx.nonce)
            .write_address(tx.to)
            .write_u256(tx.value)
            .write_bytes(&tx.data);
        w
    }

    /// Chain id, Safe pin, submitter, Safe transaction, its hash, inner calls.
    fn safe_header(chain: Chain, safe: &SafeExecutable) -> CanonicalWriter {
        let mut w = CanonicalWriter::new(SAFE_EXECUTABLE_DOMAIN);
        chain.write_canonical(&mut w);
        safe.safe.write_canonical(&mut w);
        w.write_address(safe.submitter);
        match &safe.tx {
            SafeTx::Batch { multisend, data } => {
                w.write_u8(0).write_address(*multisend).write_bytes(data);
            }
            SafeTx::Rejection => {
                w.write_u8(1);
            }
        }
        w.write_b256(safe.safe_tx_hash);
        w.write_len(safe.inner.len());
        for call in &safe.inner {
            w.write_address(call.to)
                .write_u256(call.value)
                .write_bytes(&call.data);
        }
        w
    }

    /// Per chain in ascending numeric id ([`Chain::ALL`]'s order): chain id, `maxFeePerGas`,
    /// `maxPriorityFeePerGas`.
    fn write_fee_ceilings(w: &mut CanonicalWriter, ceilings: &BTreeMap<Chain, FeeCeiling>) {
        w.write_len(ceilings.len());
        for (chain, ceiling) in Chain::ALL
            .iter()
            .filter_map(|chain| ceilings.get(chain).map(|ceiling| (chain, ceiling)))
        {
            chain.write_canonical(w);
            w.write_u128(ceiling.max_fee_per_gas)
                .write_u128(ceiling.max_priority_fee_per_gas);
        }
    }

    /// The bound (tag and fields), then its mode (tag and fields).
    fn write_step_bound(w: &mut CanonicalWriter, step_bound: &StepBound) {
        write_bound_kind(w, &step_bound.bound);
        write_mode(w, &step_bound.mode);
    }

    /// Fixed wire tags, never renumbered: `0` max spent, `1` min received, `2` deadline, `3`
    /// recipient, `4` code identity.
    fn write_bound_kind(w: &mut CanonicalWriter, bound: &BoundKind) {
        match bound {
            BoundKind::MaxSpent { asset, amount } => {
                w.write_u8(0);
                asset.write_canonical(w);
                w.write_u256(*amount);
            }
            BoundKind::MinReceived {
                asset,
                amount,
                class,
            } => {
                w.write_u8(1);
                asset.write_canonical(w);
                w.write_u256(*amount).write_u8(yield_class_tag(*class));
            }
            BoundKind::Deadline { unix } => {
                w.write_u8(2).write_u64(*unix);
            }
            BoundKind::Recipient { address } => {
                w.write_u8(3).write_address(*address);
            }
            BoundKind::CodeIdentity { address, pin } => {
                w.write_u8(4).write_address(*address);
                pin.write_canonical(w);
            }
        }
    }

    /// Fixed wire tags, never renumbered: `0` guard, `1` native argument, `2` native check, `3`
    /// allowance, `4` simulation only.
    fn write_mode(w: &mut CanonicalWriter, mode: &EnforcementMode) {
        match mode {
            EnforcementMode::BatchGuard { guard_call, check } => {
                w.write_u8(0)
                    .write_u16(*guard_call)
                    .write_u8(guard_section_tag(check.section))
                    .write_u16(check.index);
            }
            EnforcementMode::NativeArg { call, path } => {
                w.write_u8(1).write_u16(*call).write_str(path.as_str());
            }
            EnforcementMode::NativeCheck { call, command } => {
                w.write_u8(2).write_u16(*call).write_u16(*command);
            }
            EnforcementMode::Allowance { approval_call } => {
                w.write_u8(3).write_u16(*approval_call);
            }
            EnforcementMode::SimulationGateOnly(reason) => {
                w.write_u8(4).write_u8(sim_only_tag(*reason));
            }
        }
    }

    /// Fixed wire tags, never renumbered: `0` market, `1` protocol rate, `2` discovered.
    const fn yield_class_tag(class: YieldClass) -> u8 {
        match class {
            YieldClass::Market => 0,
            YieldClass::ProtocolRate => 1,
            YieldClass::Discovered => 2,
        }
    }

    /// Fixed wire tags of [`SimOnlyReason`], never renumbered (today its declaration order).
    const fn sim_only_tag(reason: SimOnlyReason) -> u8 {
        match reason {
            SimOnlyReason::CodeIdentityOnEoa => 0,
            SimOnlyReason::ProxyImplementationSlot => 1,
            SimOnlyReason::NativePrecompile => 2,
            SimOnlyReason::NonTokenReceipt => 3,
            SimOnlyReason::ProtocolRateOnEoa => 4,
            SimOnlyReason::NoDeadlineArg => 5,
        }
    }

    /// Fixed wire tags of [`GuardSection`], never renumbered (today its declaration order).
    const fn guard_section_tag(section: GuardSection) -> u8 {
        match section {
            GuardSection::Deadline => 0,
            GuardSection::Codehash => 1,
            GuardSection::Beacon => 2,
            GuardSection::BalanceFloor => 3,
            GuardSection::ZeroAllowance => 4,
            GuardSection::MaxSpend => 5,
            GuardSection::BalanceDelta => 6,
            GuardSection::SnapshotMaxSpend => 7,
            GuardSection::SnapshotBalanceDelta => 8,
        }
    }
}

#[cfg(test)]
mod single_pass_parity_tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, B256, U256};
    use bytes::Bytes;
    use hpm_domain::{BlockRef, BoundaryId, Chain, ExecutionTarget, MakinaDialect, ProgramId};
    use hpm_execution_ir::{
        LoweredBundle, LoweredPayload, MakinaAccountingDispatch, MakinaCaliberDispatch,
        MakinaCaliberEntrypoint, MakinaDispatchSwapOrder, Multicall3Call, PostConditionCommitment,
        RawCallTx, SealedCodePin, SealedProxyExpectation, SealedTxEnvelope,
    };

    use super::{compute_policy_proof_hash, compute_seal_digests};

    fn make_bundle(target: ExecutionTarget, payload: LoweredPayload) -> LoweredBundle {
        let mut verified_codehashes = BTreeMap::new();
        verified_codehashes.insert(Address::repeat_byte(0x11), B256::repeat_byte(0xaa));
        verified_codehashes.insert(Address::repeat_byte(0x22), B256::repeat_byte(0xbb));
        let mut verified_impl_codehashes = BTreeMap::new();
        verified_impl_codehashes.insert(Address::repeat_byte(0x33), B256::repeat_byte(0xcc));

        LoweredBundle {
            bundle_id: 7,
            program_id: ProgramId(B256::repeat_byte(0x42)),
            wave: 1,
            chain: Chain::EthereumMainnet,
            target,
            sender: Address::repeat_byte(0x01),
            executor: Address::repeat_byte(0x02),
            target_address: Address::repeat_byte(0x03),
            native_value: U256::from(12345u64),
            nonce: 9,
            max_fee_per_gas: 30_000_000_000,
            max_priority_fee_per_gas: 2_000_000_000,
            gas_limit: 500_000,
            block_ref: BlockRef {
                chain: Chain::EthereumMainnet,
                number: 22_000_000,
                hash: B256::repeat_byte(0x10),
                parent_hash: B256::repeat_byte(0x20),
                state_root: B256::repeat_byte(0x30),
                timestamp: 1_795_000_000,
            },
            verified_codehashes,
            verified_impl_codehashes,
            mandate_hash: B256::repeat_byte(0x77),
            expires_at_unix_secs: 1_795_000_999,
            transactions: vec![SealedTxEnvelope {
                to: Address::repeat_byte(0x03),
                value: U256::from(12345u64),
                nonce: 9,
                data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03]),
            }],
            // Deliberately unsorted with duplicates to cover fallback sorting path.
            required_boundaries: vec![BoundaryId(5), BoundaryId(2), BoundaryId(5), BoundaryId(1)],
            // Deliberately unsorted code pins to cover fallback sorting path.
            sealed_code_pins: vec![
                SealedCodePin {
                    address: Address::repeat_byte(0x22),
                    expected_runtime_codehash: B256::repeat_byte(0xbb),
                    invoked_selectors: vec![[0xaa, 0xbb, 0xcc, 0xdd]],
                    proxy: SealedProxyExpectation::None,
                },
                SealedCodePin {
                    address: Address::repeat_byte(0x11),
                    expected_runtime_codehash: B256::repeat_byte(0xaa),
                    invoked_selectors: vec![[0x09, 0x5e, 0xa7, 0xb3]],
                    proxy: SealedProxyExpectation::None,
                },
            ],
            postcondition_commitment: Some(PostConditionCommitment {
                guard_address: Address::repeat_byte(0x88),
                mandatory_guard_call_index: 2,
                checks_digest: B256::repeat_byte(0x99),
                min_output_check_count: 2,
                health_check_count: 1,
                codehash_pin_count: 1,
            }),
            payload,
        }
    }

    fn sample_makina_payloads() -> Vec<(ExecutionTarget, LoweredPayload)> {
        vec![
            (
                ExecutionTarget::Makina {
                    dialect: MakinaDialect::MediciV1,
                },
                LoweredPayload::Makina {
                    dialect: MakinaDialect::MediciV1,
                    commands: vec![B256::repeat_byte(0x33)],
                    state: vec![Bytes::from_static(&[3u8; 32])],
                    checked_bitmap: 1u128 << 127,
                    merkle_leaf: B256::repeat_byte(0x44),
                    merkle_proof: vec![B256::repeat_byte(0x55), B256::repeat_byte(0x66)],
                    expected_root: B256::repeat_byte(0x77),
                    dispatch: None,
                },
            ),
            (
                ExecutionTarget::Makina {
                    dialect: MakinaDialect::MakinaCoreV2,
                },
                LoweredPayload::Makina {
                    dialect: MakinaDialect::MakinaCoreV2,
                    commands: vec![B256::repeat_byte(0x12)],
                    state: vec![Bytes::from_static(&[4u8; 64])],
                    checked_bitmap: 0x8000_0000_0000_0000_0000_0000_0000_0000u128,
                    merkle_leaf: B256::repeat_byte(0x13),
                    merkle_proof: vec![B256::repeat_byte(0x14)],
                    expected_root: B256::repeat_byte(0x15),
                    dispatch: Some(Box::new(MakinaCaliberDispatch {
                        position_id: U256::from(1u64),
                        is_debt: true,
                        group_id: U256::from(2u64),
                        affected_tokens: vec![Address::repeat_byte(0xa1)],
                        position_tokens: vec![Address::repeat_byte(0xa2)],
                        entrypoint: MakinaCaliberEntrypoint::ManagePosition {
                            paired_accounting: Some(Box::new(MakinaAccountingDispatch {
                                group_id: U256::from(3u64),
                                affected_tokens: vec![Address::repeat_byte(0xa3)],
                                position_tokens: vec![Address::repeat_byte(0xa4)],
                                commands: vec![B256::repeat_byte(0xa5)],
                                state: vec![Bytes::from_static(&[9u8; 32])],
                                state_bitmap: 1u128 << 127,
                                merkle_proof: vec![B256::repeat_byte(0xa6)],
                            })),
                        },
                    })),
                },
            ),
            (
                ExecutionTarget::Makina {
                    dialect: MakinaDialect::MakinaX,
                },
                LoweredPayload::Makina {
                    dialect: MakinaDialect::MakinaX,
                    commands: vec![B256::repeat_byte(0x21)],
                    state: vec![Bytes::from_static(&[5u8; 32])],
                    checked_bitmap: 1u128 << 127,
                    merkle_leaf: B256::repeat_byte(0x22),
                    merkle_proof: vec![B256::repeat_byte(0x23)],
                    expected_root: B256::repeat_byte(0x24),
                    dispatch: Some(Box::new(MakinaCaliberDispatch {
                        position_id: U256::from(9u64),
                        is_debt: false,
                        group_id: U256::from(10u64),
                        affected_tokens: vec![],
                        position_tokens: vec![Address::repeat_byte(0xb1)],
                        entrypoint: MakinaCaliberEntrypoint::Harvest {
                            swap_orders: vec![MakinaDispatchSwapOrder {
                                swapper_id: 4,
                                data: Bytes::from_static(&[0xaa, 0xbb, 0xcc]),
                                input_token: Address::repeat_byte(0xb2),
                                output_token: Address::repeat_byte(0xb3),
                                input_amount: U256::from(1000u64),
                                min_output_amount: U256::from(900u64),
                            }],
                        },
                    })),
                },
            ),
        ]
    }

    fn sample_payloads() -> Vec<(ExecutionTarget, LoweredPayload)> {
        let mut payloads = vec![
            (
                ExecutionTarget::Weiroll,
                LoweredPayload::Weiroll {
                    commands: vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)],
                    state: vec![
                        Bytes::from_static(&[1u8; 32]),
                        Bytes::from_static(&[2u8; 13]),
                    ],
                },
            ),
            (
                ExecutionTarget::Multicall3,
                LoweredPayload::Multicall3 {
                    calls: vec![
                        Multicall3Call {
                            target: Address::repeat_byte(0xc1),
                            allow_failure: false,
                            value: U256::ZERO,
                            call_data: Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
                        },
                        Multicall3Call {
                            target: Address::repeat_byte(0xc2),
                            allow_failure: true,
                            value: U256::from(77u64),
                            call_data: Bytes::from_static(&[0x05, 0x06]),
                        },
                    ],
                },
            ),
            (
                ExecutionTarget::RawCalldata,
                LoweredPayload::RawCalldata {
                    txs: vec![RawCallTx {
                        to: Address::repeat_byte(0xd1),
                        value: U256::from(12345u64),
                        call_data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
                    }],
                },
            ),
        ];
        payloads.extend(sample_makina_payloads());
        payloads
    }

    #[test]
    fn compute_seal_digests_matches_individual_digests_across_all_payloads() {
        let boundary_arg = [BoundaryId(1), BoundaryId(2), BoundaryId(5)];
        for (target, payload) in sample_payloads() {
            let mut bundle = make_bundle(target, payload);
            let (exec_id, calldata_hash, policy_hash) =
                compute_seal_digests(&bundle, &boundary_arg);
            assert_eq!(
                exec_id,
                bundle.compute_execution_id(),
                "single-pass ExecutionId must match LoweredBundle::compute_execution_id for {target:?}"
            );
            assert_eq!(
                calldata_hash,
                bundle.calldata_hash(),
                "single-pass calldata_hash must match LoweredBundle::calldata_hash for {target:?}"
            );
            assert_eq!(
                policy_hash,
                compute_policy_proof_hash(&bundle, &boundary_arg),
                "single-pass policy_proof_hash must match compute_policy_proof_hash for {target:?}"
            );

            // Also verify sorted fast path and `postcondition_commitment = None`.
            bundle.required_boundaries.sort_unstable();
            bundle.required_boundaries.dedup();
            bundle.sealed_code_pins.sort();
            bundle.postcondition_commitment = None;
            let (exec_id2, calldata_hash2, policy_hash2) =
                compute_seal_digests(&bundle, &boundary_arg);
            assert_eq!(
                exec_id2,
                bundle.compute_execution_id(),
                "sorted fast-path ExecutionId must match for {target:?}"
            );
            assert_eq!(
                calldata_hash2,
                bundle.calldata_hash(),
                "sorted fast-path calldata_hash must match for {target:?}"
            );
            assert_eq!(
                policy_hash2,
                compute_policy_proof_hash(&bundle, &boundary_arg),
                "sorted fast-path policy_proof_hash must match for {target:?}"
            );
        }
    }
}

//! Canonical BLAKE3 [`ExecutionId`] sealing, approval-digest derivation, **`FC-01`**
//! byte-identity verification, and **`FC-07`** post-async receipt boundary gating (`ADR-016`).
//!
//! Ensures the exact concrete lowered bytes executed in local REVM (`hpm-sim`), displayed for
//! operator confirmation, and signed for broadcast (`hpm-exec`) are cryptographically byte-identical.

use std::collections::BTreeSet;

use alloy_primitives::B256;
use bytes::Bytes;
use hpm_domain::{AtomicBundle, BoundaryId, CanonicalWriter, ExecutionId, SimulationCertificate};
use hpm_execution_ir::{LoweredBundle, LoweredPayload};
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
        let mut pin_refs: Vec<&hpm_execution_ir::SealedCodePin> =
            bundle.sealed_code_pins.iter().collect();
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
    required_boundaries.extend(bundle.required_boundaries.iter().copied());
    required_boundaries.sort_unstable();
    required_boundaries.dedup();
    bundle.required_boundaries.clone_from(&required_boundaries);
    let execution_id = bundle.compute_execution_id();
    let calldata_hash = bundle.calldata_hash();
    let policy_proof_hash = compute_policy_proof_hash(&bundle, &required_boundaries);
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
    verify_execution_id_byte_identity(&sealed.bundle, approved)?;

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
            candidate: sealed.bundle.compute_execution_id(),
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
            candidate: sealed.bundle.compute_execution_id(),
        });
    }

    let recomputed_calldata_hash = sealed.bundle.calldata_hash();
    if recomputed_calldata_hash != sealed.calldata_hash {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: sealed.bundle.compute_execution_id(),
        });
    }

    let recomputed_policy = compute_policy_proof_hash(&sealed.bundle, &sealed.required_boundaries);
    if recomputed_policy != sealed.policy_proof_hash {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: sealed.bundle.compute_execution_id(),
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
            candidate: sealed.bundle.compute_execution_id(),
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

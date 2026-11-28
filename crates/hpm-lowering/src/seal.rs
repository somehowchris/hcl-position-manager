//! Canonical BLAKE3 [`ExecutionId`] sealing, approval-digest derivation, and **`FC-01`**
//! byte-identity verification (`ADR-016`).
//!
//! Ensures the exact concrete lowered bytes executed in local REVM (`hpm-sim`), displayed for
//! operator confirmation, and signed for broadcast (`hpm-exec`) are cryptographically byte-identical.

use alloy_primitives::B256;
use bytes::Bytes;
use hpm_domain::{AtomicBundle, CanonicalWriter, ExecutionId};
use hpm_execution_ir::{LoweredBundle, LoweredPayload};
use serde::{Deserialize, Serialize};

use crate::error::{LoweringError, LoweringWarning};

/// Receipt/async settlement gate status checked alongside `ExecutionId` before broadcast (`FC-07`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed broadcast receipt-gate ontology matching hpm_kernel::ReceiptGate"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BroadcastReceiptStatus {
    /// Wave 0 bundle with no upstream `AfterReceipt` dependency.
    NotRequired,
    /// Post-async wave whose upstream bridge/receipt has NOT settled yet (MUST block).
    Pending,
    /// Upstream bridge/receipt is RPC-verified and reserved atomically at most once.
    Settled,
}

/// Immutable sealed lowering output ready for local REVM simulation (`hpm-sim`) and operator
/// approval (`ADR-016` / `FC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBundle {
    /// Complete concrete lowered bundle covering calldata, target, value, sender, chain, backend,
    /// verified codehashes, policy mandate, deadline, and nonce.
    pub bundle: LoweredBundle,
    /// Canonical BLAKE3 `ExecutionId` committing every field of `bundle`.
    pub execution_id: ExecutionId,
    /// Canonical BLAKE3 digest of `bundle.payload`.
    pub calldata_hash: B256,
    /// Canonical BLAKE3 commitment over policy proof material (Makina proof/root + verified
    /// contract/proxy codehashes + mandate hash).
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
/// runtime & proxy implementation codehashes, and Makina Merkle leaf/proof/root if present.
#[must_use]
pub fn compute_policy_proof_hash(bundle: &LoweredBundle) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/lowering-policy-proof");
    w.write_b256(bundle.mandate_hash)
        .write_u64(bundle.expires_at_unix_secs);

    w.write_u32(u32::try_from(bundle.verified_codehashes.len()).unwrap_or(u32::MAX));
    for (&addr, &hash) in &bundle.verified_codehashes {
        w.write_address(addr).write_b256(hash);
    }

    w.write_u32(u32::try_from(bundle.verified_impl_codehashes.len()).unwrap_or(u32::MAX));
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        w.write_address(addr).write_b256(hash);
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
/// `policy_proof_hash`, and `approval_digest` (committing `encoded_envelope` bytes).
#[must_use]
pub fn seal_lowered_bundle(
    bundle: LoweredBundle,
    encoded_envelope: Bytes,
    warnings: Vec<LoweringWarning>,
) -> SealedBundle {
    let execution_id = bundle.compute_execution_id();
    let calldata_hash = bundle.calldata_hash();
    let policy_proof_hash = compute_policy_proof_hash(&bundle);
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
/// 1. **`FC-01`** exact byte-identity (`verify_execution_id_byte_identity`) AND internal consistency
///    of `sealed.execution_id`, `sealed.calldata_hash`, and `sealed.approval_digest`;
/// 2. Live unexpired deadline (`now_secs <= bundle.expires_at_unix_secs`);
/// 3. Settled upstream receipt boundary (`receipt_status != BroadcastReceiptStatus::Pending`).
///
/// # Errors
///
/// Returns [`LoweringError::ExecutionIdMismatch`], [`LoweringError::ApprovalExpired`], or
/// [`LoweringError::ReceiptBoundaryPending`].
pub fn verify_sealed_bundle_for_broadcast(
    sealed: &SealedBundle,
    approved: ExecutionId,
    now_secs: u64,
    receipt_status: BroadcastReceiptStatus,
) -> Result<(), LoweringError> {
    verify_execution_id_byte_identity(&sealed.bundle, approved)?;

    if sealed.execution_id != approved {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: sealed.execution_id,
        });
    }

    let recomputed_calldata_hash = sealed.bundle.calldata_hash();
    if recomputed_calldata_hash != sealed.calldata_hash {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: sealed.bundle.compute_execution_id(),
        });
    }

    let recomputed_policy = compute_policy_proof_hash(&sealed.bundle);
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
    if recomputed_approval != sealed.approval_digest {
        return Err(LoweringError::ExecutionIdMismatch {
            approved,
            candidate: sealed.bundle.compute_execution_id(),
        });
    }

    if now_secs > sealed.bundle.expires_at_unix_secs {
        return Err(LoweringError::ApprovalExpired {
            now_secs,
            expires_at_secs: sealed.bundle.expires_at_unix_secs,
        });
    }

    if receipt_status == BroadcastReceiptStatus::Pending {
        return Err(LoweringError::ReceiptBoundaryPending);
    }

    Ok(())
}

/// Binds a sealed bundle's exact lowered digests (`execution_id`, `calldata_hash`,
/// `approval_digest`) onto its planned `hpm_domain::AtomicBundle` BEFORE REVM simulation & approval.
pub const fn attach_sealed_to_atomic_bundle(atomic: &mut AtomicBundle, sealed: &SealedBundle) {
    atomic.execution_id = sealed.execution_id.0;
    atomic.calldata_hash = sealed.calldata_hash;
    atomic.approval_digest = sealed.approval_digest;
}

//! Pre-Broadcast Safety Gate enforcing `FC-01` (`ExecutionId` byte-identity + live certificate)
//! and `FC-07` (verified [`BoundaryReservationProof`] for wave > 0 / cross-chain bundles).

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{BoundaryId, CanonicalWriter, Chain, ExecutionId, SimulationCertificate};
use hpm_execution_ir::LoweredBundle;
use hpm_kernel::{ApprovalCheckResult, ReceiptGate, evaluate_approval_gate};
use serde::{Deserialize, Serialize};

use crate::error::ExecError;

/// Canonical BLAKE3 domain separator shared with `hpm-bridge` for boundary reservation proofs.
pub const BOUNDARY_RESERVATION_PROOF_DOMAIN: &str = "hpm.dev/v1/boundary-reservation-proof";

/// Execution mode separating live broadcast from dry-run preview (zero `bool` parameters).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed execution mode ontology enforcing strict dry-run broadcast prohibition"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Live broadcast permitted ONLY after all safety gates pass.
    LiveBroadcast,
    /// Dry-run preview: strictly rejected by [`crate::Broadcaster::broadcast_bundle`].
    DryRunPreview,
}

/// Authenticated upstream cross-chain boundary reservation proof (`FC-07`, `CrossChainSaga.tla`).
///
/// Proves that an upstream async boundary (`BoundaryId`) finalized onchain and was atomically
/// reserved at most once for `reserved_for_execution_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BoundaryReservationProof {
    /// Async boundary identifier required by the downstream post-async bundle.
    pub boundary_id: BoundaryId,
    /// Durable cross-chain saga identifier in `hpm-bridge`.
    pub saga_id: B256,
    /// Global cross-saga destination receipt key committed in `redb` `receipt_res`.
    pub receipt_key: B256,
    /// Exact downstream post-async [`ExecutionId`] authorized to spend this reservation.
    pub reserved_for_execution_id: ExecutionId,
    /// RPC-verified finalized amount actually delivered on the destination chain.
    pub verified_delivered_amount: U256,
    /// Approved post-async spend amount (`0 < approved_spend_amount <= verified_delivered_amount`).
    pub approved_spend_amount: U256,
    /// Canonical destination block hash at which the bridge fill finalized.
    pub dst_block_hash: B256,
    /// Canonical destination block height at which the bridge fill finalized.
    pub dst_block_number: u64,
    /// Canonical domain-separated BLAKE3 commitment over all fields above.
    pub reservation_digest: B256,
}

/// Input parameters for constructing an authenticated [`BoundaryReservationProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BoundaryReservationParams {
    /// Async boundary identifier required by the downstream post-async bundle.
    pub boundary_id: BoundaryId,
    /// Durable cross-chain saga identifier in `hpm-bridge`.
    pub saga_id: B256,
    /// Global cross-saga destination receipt key committed in `redb` `receipt_res`.
    pub receipt_key: B256,
    /// Exact downstream post-async [`ExecutionId`] authorized to spend this reservation.
    pub reserved_for_execution_id: ExecutionId,
    /// RPC-verified finalized amount actually delivered on the destination chain.
    pub verified_delivered_amount: U256,
    /// Approved post-async spend amount (`0 < approved_spend_amount <= verified_delivered_amount`).
    pub approved_spend_amount: U256,
    /// Canonical destination block hash at which the bridge fill finalized.
    pub dst_block_hash: B256,
    /// Canonical destination block height at which the bridge fill finalized.
    pub dst_block_number: u64,
}

impl BoundaryReservationProof {
    /// Computes the canonical BLAKE3 digest committing all fields of a reservation proof.
    #[must_use]
    pub fn compute_digest(params: &BoundaryReservationParams) -> B256 {
        let mut w = CanonicalWriter::new(BOUNDARY_RESERVATION_PROOF_DOMAIN);
        w.write_u32(params.boundary_id.0)
            .write_b256(params.saga_id)
            .write_b256(params.receipt_key)
            .write_b256(params.reserved_for_execution_id.0)
            .write_u256(params.verified_delivered_amount)
            .write_u256(params.approved_spend_amount)
            .write_b256(params.dst_block_hash)
            .write_u64(params.dst_block_number);
        w.finalize()
    }

    /// Constructs an authenticated [`BoundaryReservationProof`].
    #[must_use]
    pub fn new_authenticated(params: BoundaryReservationParams) -> Self {
        let reservation_digest = Self::compute_digest(&params);
        Self {
            boundary_id: params.boundary_id,
            saga_id: params.saga_id,
            receipt_key: params.receipt_key,
            reserved_for_execution_id: params.reserved_for_execution_id,
            verified_delivered_amount: params.verified_delivered_amount,
            approved_spend_amount: params.approved_spend_amount,
            dst_block_hash: params.dst_block_hash,
            dst_block_number: params.dst_block_number,
            reservation_digest,
        }
    }

    /// Verifies cryptographic authenticity, non-zero evidence, inventory conservation
    /// (`0 < approved_spend_amount <= verified_delivered_amount`), and exact binding to
    /// `(expected_boundary, expected_execution_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::InvalidBoundaryReservation`] on any invariant violation.
    pub fn verify_for_execution(
        &self,
        expected_boundary: BoundaryId,
        expected_execution_id: ExecutionId,
    ) -> Result<(), ExecError> {
        if self.boundary_id != expected_boundary {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("proof boundary_id disagrees with required boundary"),
            });
        }
        if self.saga_id.is_zero() || self.receipt_key.is_zero() || self.dst_block_hash.is_zero() {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed(
                    "proof contains zero saga_id, receipt_key, or dst_block_hash",
                ),
            });
        }
        if self.reserved_for_execution_id != expected_execution_id {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed(
                    "proof reserved_for_execution_id does not match candidate bundle ExecutionId",
                ),
            });
        }
        if self.verified_delivered_amount.is_zero() {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("proof verified_delivered_amount must be > 0"),
            });
        }
        if self.approved_spend_amount.is_zero()
            || self.approved_spend_amount > self.verified_delivered_amount
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed(
                    "approved_spend_amount must satisfy 0 < spend <= verified_delivered_amount",
                ),
            });
        }
        let recomputed = Self::compute_digest(&BoundaryReservationParams {
            boundary_id: self.boundary_id,
            saga_id: self.saga_id,
            receipt_key: self.receipt_key,
            reserved_for_execution_id: self.reserved_for_execution_id,
            verified_delivered_amount: self.verified_delivered_amount,
            approved_spend_amount: self.approved_spend_amount,
            dst_block_hash: self.dst_block_hash,
            dst_block_number: self.dst_block_number,
        });
        if self.reservation_digest.is_zero() || recomputed != self.reservation_digest {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: expected_boundary,
                detail: Cow::Borrowed("proof BLAKE3 reservation_digest verification failed"),
            });
        }
        Ok(())
    }
}

/// Sealed capability token produced ONLY after [`verify_pre_broadcast_gate`] succeeds.
///
/// Private fields guarantee no caller outside this module can forge an authorization ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedExecutionTicket {
    execution_id: ExecutionId,
    approval_digest: B256,
    chain: Chain,
    sender: Address,
    tx_count: u32,
}

impl VerifiedExecutionTicket {
    /// Returns the verified canonical [`ExecutionId`].
    #[must_use]
    pub const fn execution_id(&self) -> ExecutionId {
        self.execution_id
    }

    /// Returns the verified operator `approval_digest`.
    #[must_use]
    pub const fn approval_digest(&self) -> B256 {
        self.approval_digest
    }

    /// Returns the verified target [`Chain`].
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Returns the verified sender EOA [`Address`].
    #[must_use]
    pub const fn sender(&self) -> Address {
        self.sender
    }

    /// Returns the count of sealed transactions authorized by this ticket.
    #[must_use]
    pub const fn tx_count(&self) -> u32 {
        self.tx_count
    }
}

/// Structured authorization bundle passed to [`crate::Broadcaster`] (zero `bool` parameters).
#[derive(Clone, Copy, Debug)]
pub struct BroadcastAuthorization<'a> {
    /// Concrete lowered execution bundle.
    pub bundle: &'a LoweredBundle,
    /// Concrete REVM simulation certificate (`None` is rejected fail-closed!).
    pub certificate: Option<&'a SimulationCertificate>,
    /// Externally supplied operator-approved digest (NEVER read back from `certificate`!).
    pub expected_approval_digest: B256,
    /// Current wall-clock Unix timestamp in seconds.
    pub now_unix_secs: u64,
    /// Verified upstream cross-chain boundary reservation proofs (mandatory for `wave > 0` or
    /// non-empty `bundle.required_boundaries`).
    pub boundary_proofs: &'a [BoundaryReservationProof],
    /// Execution mode (`DryRunPreview` is rejected fail-closed before touching any signer or RPC!).
    pub mode: ExecutionMode,
}

/// Evaluates the full `FC-01` + `FC-07` pre-broadcast safety gate on a [`BroadcastAuthorization`].
///
/// # Errors
///
/// Fails closed if `mode == ExecutionMode::DryRunPreview`, `certificate` is `None`, or any check
/// in [`verify_pre_broadcast_gate`] fails.
pub fn verify_broadcast_authorization(
    auth: &BroadcastAuthorization<'_>,
) -> Result<VerifiedExecutionTicket, ExecError> {
    match auth.mode {
        ExecutionMode::DryRunPreview => {
            return Err(ExecError::MissingCertificate {
                reason: "dry-run preview mode cannot broadcast transactions",
            });
        }
        ExecutionMode::LiveBroadcast => {}
    }
    let Some(cert) = auth.certificate else {
        return Err(ExecError::MissingCertificate {
            reason: "concrete SimulationCertificate is mandatory before broadcast",
        });
    };
    verify_pre_broadcast_gate(
        auth.bundle,
        cert,
        auth.expected_approval_digest,
        auth.now_unix_secs,
        auth.boundary_proofs,
    )
}

/// Evaluates the complete `FC-01` + `FC-07` pre-broadcast safety gate over concrete references:
///
/// 1. Recomputes `bundle.validate_sealed_invariants()` and `bundle.compute_execution_id()`.
/// 2. Checks `cert.verify_against_metadata(exec_id, expected_approval_digest, bundle.block_ref,
///    bundle.mandate_hash, bundle.expires_at_unix_secs)`.
/// 3. Strictly rejects expired certificates (`now_unix_secs >= cert.expires_at_unix_secs`).
/// 4. For `bundle.wave > 0` or non-empty `bundle.required_boundaries`, verifies every required
///    [`BoundaryId`] against a matching, cryptographically valid [`BoundaryReservationProof`]
///    bound to `exec_id`.
/// 5. Cross-checks authorization through Creusot-ready `hpm_kernel::evaluate_approval_gate`.
///
/// # Errors
///
/// Returns [`ExecError`] on any failed invariant, metadata mismatch, expiry, or missing boundary
/// proof.
pub fn verify_pre_broadcast_gate(
    bundle: &LoweredBundle,
    cert: &SimulationCertificate,
    expected_approval_digest: B256,
    now_unix_secs: u64,
    boundary_proofs: &[BoundaryReservationProof],
) -> Result<VerifiedExecutionTicket, ExecError> {
    bundle.validate_sealed_invariants()?;
    let exec_id = bundle.compute_execution_id();

    if !cert.verify_against_metadata(
        exec_id.0,
        expected_approval_digest,
        bundle.block_ref,
        bundle.mandate_hash,
        bundle.expires_at_unix_secs,
    ) {
        return Err(ExecError::CertificateMismatch {
            expected_execution_id: exec_id,
            certificate_execution_id: cert.execution_id,
        });
    }

    if now_unix_secs >= cert.expires_at_unix_secs {
        return Err(ExecError::CertificateExpired {
            now_unix_secs,
            expires_at_unix_secs: cert.expires_at_unix_secs,
        });
    }

    let receipt_gate = if bundle.wave > 0 || !bundle.required_boundaries.is_empty() {
        verify_required_boundaries(bundle, exec_id, boundary_proofs)?;
        ReceiptGate::Settled
    } else {
        ReceiptGate::NotRequired
    };

    let kernel_result = evaluate_approval_gate(
        exec_id.0.0,
        cert.execution_id.0,
        now_unix_secs,
        cert.expires_at_unix_secs,
        receipt_gate,
    );
    if kernel_result != ApprovalCheckResult::Approved {
        return Err(ExecError::ApprovalGateRejected {
            reason: kernel_result,
        });
    }

    let tx_count = u32::try_from(bundle.transactions.len())
        .map_err(|_| ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded))?;

    Ok(VerifiedExecutionTicket {
        execution_id: exec_id,
        approval_digest: expected_approval_digest,
        chain: bundle.chain,
        sender: bundle.sender,
        tx_count,
    })
}

fn verify_required_boundaries(
    bundle: &LoweredBundle,
    exec_id: ExecutionId,
    boundary_proofs: &[BoundaryReservationProof],
) -> Result<(), ExecError> {
    if bundle.required_boundaries.is_empty() {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: BoundaryId(0),
            detail: Cow::Borrowed("wave > 0 bundle must declare required_boundaries"),
        });
    }

    let mut proof_map: BTreeMap<BoundaryId, &BoundaryReservationProof> = BTreeMap::new();
    for proof in boundary_proofs {
        if let Some(prev) = proof_map.insert(proof.boundary_id, proof)
            && *prev != *proof
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: proof.boundary_id,
                detail: Cow::Borrowed("conflicting duplicate BoundaryReservationProof entries"),
            });
        }
    }

    for &required_id in &bundle.required_boundaries {
        let Some(&proof) = proof_map.get(&required_id) else {
            return Err(ExecError::MissingBoundaryReservation {
                boundary_id: required_id,
            });
        };
        proof.verify_for_execution(required_id, exec_id)?;
    }

    Ok(())
}

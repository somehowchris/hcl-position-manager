//! Concrete typed error taxonomy for `hpm-exec` (zero `anyhow`, zero panics).

use std::borrow::Cow;

use alloy_primitives::{Address, B256};
use hpm_bridge::BridgeError;
use hpm_domain::{BoundaryId, Chain, DiagCode, ExecutionId};
use hpm_execution_ir::IrError;
use hpm_kernel::ApprovalCheckResult;
use hpm_rpc::RpcError;

/// Concrete error enum for `hpm-exec` signing, pre-broadcast gating, journaling, and RPC
/// broadcast operations.
///
/// Never includes raw private keys, passphrases, or sensitive key material in error messages.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExecError {
    /// Sealed bundle failed structural or cryptographic invariant validation (`FC-01`).
    #[error("lowered bundle failed sealed invariant validation: {0}")]
    IrValidation(#[from] IrError),
    /// Broadcast attempted without a concrete [`hpm_domain::SimulationCertificate`] or in dry-run
    /// mode.
    #[error("pre-broadcast safety gate rejected request: {reason}")]
    MissingCertificate {
        /// Static rejection reason.
        reason: &'static str,
    },
    /// [`hpm_domain::SimulationCertificate`] failed cryptographic binding or metadata verification
    /// against the recomputed [`ExecutionId`] (`FC-01`).
    #[error(
        "simulation certificate mismatch: recomputed execution_id {expected_execution_id}, certificate execution_id {certificate_execution_id}"
    )]
    CertificateMismatch {
        /// Recomputed canonical `ExecutionId` from candidate bundle bytes.
        expected_execution_id: ExecutionId,
        /// `execution_id` claimed inside the supplied certificate.
        certificate_execution_id: B256,
    },
    /// [`hpm_domain::SimulationCertificate`] expired (`now_unix_secs >= expires_at_unix_secs`).
    #[error(
        "simulation certificate expired at {expires_at_unix_secs} (current time {now_unix_secs})"
    )]
    CertificateExpired {
        /// Current wall-clock Unix seconds.
        now_unix_secs: u64,
        /// Certificate expiration Unix seconds.
        expires_at_unix_secs: u64,
    },
    /// Creusot-verified `hpm_kernel::evaluate_approval_gate` rejected authorization.
    #[error("kernel approval gate rejected broadcast: {reason:?}")]
    ApprovalGateRejected {
        /// Exact kernel rejection code.
        reason: ApprovalCheckResult,
    },
    /// Post-async wave bundle lacks a verified [`hpm_bridge::BoundarySubmissionClaim`] (`FC-07`).
    #[error("missing verified boundary reservation claim for boundary {boundary_id:?}")]
    MissingBoundaryReservation {
        /// Missing upstream async boundary ID.
        boundary_id: BoundaryId,
    },
    /// Supplied [`hpm_bridge::BoundarySubmissionClaim`] failed live store, spend-bound, or binding
    /// checks (`FC-07`).
    #[error("invalid boundary reservation claim for boundary {boundary_id:?}: {detail}")]
    InvalidBoundaryReservation {
        /// Failing boundary ID.
        boundary_id: BoundaryId,
        /// Human-readable validation failure detail.
        detail: Cow<'static, str>,
    },
    /// Signer address does not match `bundle.sender`.
    #[error("signer address {signer} does not match bundle sender {expected}")]
    SenderMismatch {
        /// Expected sender EOA from `LoweredBundle`.
        expected: Address,
        /// Address derived from `ExecutionSigner` or recovered signature.
        signer: Address,
    },
    /// Signed EIP-1559 transaction disagreed with its [`hpm_execution_ir::SealedTxEnvelope`]
    /// before broadcast (`FC-01`).
    #[error("signed transaction #{tx_index} tampered before broadcast: field '{field}' mismatch")]
    EnvelopeTampered {
        /// Zero-based transaction index in the bundle.
        tx_index: u32,
        /// Name of the mismatched transaction field.
        field: &'static str,
    },
    /// Attempted direct local signing with an external unsigned wallet backend.
    #[error(
        "signer for {sender} is configured as unsigned external wallet; export unsigned EIP-1559 envelopes instead"
    )]
    ExternalSigningRequired {
        /// External wallet EOA address.
        sender: Address,
    },
    /// Invalid key material or signing failure (strictly redacted — never exposes secrets).
    #[error("signing operation failed: {0}")]
    SignerError(Cow<'static, str>),
    /// Encrypted keystore read or decryption failure (strictly redacted).
    #[error("keystore operation failed: {0}")]
    KeystoreError(Cow<'static, str>),
    /// Invalid or undecodable EIP-2718 signed transaction RLP bytes.
    #[error("invalid signed EIP-1559 RLP payload: {0}")]
    RlpDecodeError(Cow<'static, str>),
    /// Concurrent or duplicate nonce lease conflict on `(chain, sender, nonce)` (`E8020`).
    #[error(
        "nonce lease conflict on {chain} for sender {sender} nonce {requested_nonce}: already held by execution {held_by}"
    )]
    NonceLeaseConflict {
        /// Target chain.
        chain: Chain,
        /// Sender EOA address.
        sender: Address,
        /// Conflicting transaction nonce.
        requested_nonce: u64,
        /// Existing execution holding this nonce lease.
        held_by: ExecutionId,
    },
    /// Illegal state transition in [`crate::ExecutionJournal`].
    #[error("illegal execution journal transition for {execution_id} tx #{tx_index}: {detail}")]
    JournalTransitionError {
        /// Owning bundle `ExecutionId`.
        execution_id: ExecutionId,
        /// Transaction index within bundle.
        tx_index: u32,
        /// Transition rejection detail.
        detail: Cow<'static, str>,
    },
    /// Replacement transaction failed mandatory 12.5% EIP-1559 fee bump rule.
    #[error(
        "replacement fee cap {replacement_max_fee} below required 12.5% bump ({min_required}) over {current_max_fee}"
    )]
    FeeBumpInsufficient {
        /// Currently journaled `max_fee_per_gas`.
        current_max_fee: u128,
        /// Proposed replacement `max_fee_per_gas`.
        replacement_max_fee: u128,
        /// Minimum required replacement `max_fee_per_gas`.
        min_required: u128,
    },
    /// Durable `redb` journal storage error.
    #[error("durable execution journal storage error: {0}")]
    JournalStorage(String),
    /// Upstream `hpm-rpc` transport or canonicality failure.
    #[error("RPC error: {0}")]
    Rpc(#[from] RpcError),
    /// `eth_sendRawTransaction` failed or returned an inconsistent transaction hash.
    #[error("broadcast of tx #{tx_index} on {chain} failed: {detail}")]
    BroadcastFailed {
        /// Target chain.
        chain: Chain,
        /// Transaction index within bundle.
        tx_index: u32,
        /// Transport or node error detail.
        detail: String,
    },
    /// System wall-clock could not be read reliably to enforce pre-send approval expiry (`M1`).
    #[error("system wall-clock error during pre-send expiry verification: {0}")]
    ClockError(Cow<'static, str>),
    /// Live cross-chain saga store verification or settlement failure (`R2-B2`, `R2-M1`).
    #[error("bridge saga store error: {0}")]
    Bridge(#[from] BridgeError),
}

impl ExecError {
    /// Maps this execution error to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::CertificateMismatch { .. }
            | Self::CertificateExpired { .. }
            | Self::EnvelopeTampered { .. }
            | Self::ClockError(_) => DiagCode::E7003,
            Self::NonceLeaseConflict { .. }
            | Self::JournalTransitionError { .. }
            | Self::FeeBumpInsufficient { .. }
            | Self::JournalStorage(_) => DiagCode::E8020,
            Self::Rpc(rpc) => rpc.diag_code(),
            Self::Bridge(bridge) => bridge.diag_code(),
            Self::BroadcastFailed { .. } => DiagCode::E6002,
            Self::IrValidation(_)
            | Self::MissingCertificate { .. }
            | Self::ApprovalGateRejected { .. }
            | Self::MissingBoundaryReservation { .. }
            | Self::InvalidBoundaryReservation { .. }
            | Self::SenderMismatch { .. }
            | Self::ExternalSigningRequired { .. }
            | Self::SignerError(_)
            | Self::KeystoreError(_)
            | Self::RlpDecodeError(_) => DiagCode::E8010,
        }
    }
}

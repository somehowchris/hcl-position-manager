#![doc = include_str!("../README.md")]

//! Isolated transaction signer, pre-broadcast `ExecutionId` + store-backed
//! [`hpm_bridge::BoundarySubmissionClaim`] safety gate, durable `redb` Journal-Before-Broadcast &
//! [`NonceLease`] manager, and RPC-only [`Broadcaster`] (`SPEC-02`, `FC-01`, `FC-07`,
//! `OFFCHAIN_EVM_DEVSECOPS`).
//!
//! This crate is the SOLE production crate in the workspace permitted to import
//! `alloy-signer-local` (enforced by `cargo deny check` and `cargo run -p xtask --
//! check-signer-isolation`).
//!
//! Strictly enforces:
//! - Zero first-party `dyn`, zero `unsafe`, zero `f32`/`f64`, zero non-test panics/unwraps/`as`
//! - `ZeroizeOnDrop` key/passphrase custody with strictly redacted `Debug` output
//! - Pre-broadcast byte-identity verification of decoded signed EIP-1559 wire bytes against
//!   [`hpm_execution_ir::SealedTxEnvelope`]
//! - Durable ACID `redb` (`Durability::Immediate`) journaling BEFORE `eth_sendRawTransaction`

#![deny(clippy::arithmetic_side_effects)]

pub mod broadcaster;
pub mod error;
pub mod gate;
pub mod guardian;
pub mod journal;
pub mod signer;

pub use broadcaster::{
    BroadcastClock, BroadcastReceipt, BroadcastedTx, Broadcaster, ReconciliationOutcome,
};
pub use error::ExecError;
pub use gate::{
    BroadcastAuthorization, ExecutionMode, VerifiedExecutionTicket, verify_broadcast_authorization,
    verify_broadcast_authorization_at, verify_pre_broadcast_gate,
};
pub use journal::{
    BackfillLegacyBroadcastRequest, BackfillPendingTxRequest, CURRENT_JOURNAL_SCHEMA_VERSION,
    ExecutionJournal, JournalEntry, LeaseStatus, NonceLease, NonceLeaseRecord,
    PbsBundleConditioning, PersistedBoundaryClaimRef, ReceiptExecutionStatus, SubmissionRail,
    TxConfirmation, TxJournalState, min_replacement_fee_bump,
};
pub use signer::{
    Eip1559FeeParams, ExecutionSigner, ExternalWalletMode, KeystorePassphraseSource,
    KeystoreSigner, LocalPrivateKeySigner, SecretKeyMaterial, SecretPassphrase, SignedEip1559Tx,
    UnsignedEip1559Envelope, assemble_externally_signed_eip1559_tx, build_eip1559_from_sealed,
    build_unsigned_eip1559_envelope, decode_and_recover_eip1559_raw_rlp, sign_eoa_tx_to_raw_rlp,
    sign_eoa_txs_to_raw_rlp, sign_sealed_bundle_to_raw_rlp, sign_sealed_tx_to_raw_rlp,
    verify_signed_tx_matches_sealed,
};

// Desired-state execution (design §5.10): the executable gate, per-executable submission and
// encrypted keystores.
pub use broadcaster::SubmitOutcome;
pub use error::{
    ApprovalMismatchReason, CeilingBreach, EnvelopeField, ExpiryWitness, FeeKind,
    GateFailureReason, OrderFailureReason,
};
pub use gate::{
    AuthorisedAttempt, ExecutableAuthorization, MAX_GATE_AGE_SECS, ReplacementAuthorization,
    compute_gate_certificate_digest, verify_cancel, verify_executable_gate,
    verify_executable_gate_with_digest, verify_reprice,
};
pub use journal::{AttemptKind, ExecutableRecord, ReceiptLog, SupersededAttempt, executable_row};
pub use signer::{
    CANCEL_GAS_LIMIT, SignedEnvelope, TxFees, cancel_tx, sign_cancel, sign_eoa_executable,
    write_encrypted_keystore,
};

// Isolated Phase-7 protection guardian daemon & custody-tier enforcement (SPEC-14 §3.6–§3.8,
// ADR-030 §3).
pub use guardian::{
    ActiveBundleRecord, ActiveL2ExitRecord, ArbitrumTipMode, BundleCancelResult,
    BundleCancelTarget, CustodyExitArtifact, ErpcReplayStateProvider,
    GUARD_V2_POSTCONDITION_SELECTORS, GUARD_V2_PRECONDITION_SELECTORS,
    GUARD_V2_SNAPSHOT_BALANCES_SELECTOR, GuardianBoundReplayDb, GuardianBroadcastOutcome,
    GuardianBroadcaster, GuardianBroadcasterConfig, GuardianCustodyPolicy, GuardianDaemon,
    GuardianDaemonConfig, GuardianError, GuardianHmacKey, GuardianReplayBackend,
    GuardianReplayState, HotExitPlanCommitment, HotExitPreconditionCommitment,
    HotExitStepCommitment, L1BuilderMethod, MakinaCaliberLeafArtifact, MakinaLeafGuardConfig,
    MakinaPositionSide, MultiPinReplayDb, PinnedReplayDb, RegisteredExitPlan,
    SafeModuleExitArtifact, SafeOwnerSignature, SafePinnedModuleConfig, SafePreSignedArtifact,
    SafePreSignedConfig, UnsignedProtectionExport, UnsignedProtectionPayload,
    compute_bounded_eip1559_fees, compute_guardian_caliber_v2_leaf,
    compute_guardian_medici_v1_leaf, compute_plan_approval_digest,
    compute_registered_exit_plan_digest, compute_safe_eip712_tx_hash, compute_sealed_executable_id,
    diag_code_to_u16, encode_makina_caliber_calldata, encode_safe_exec_transaction_calldata,
    encode_safe_module_exit_calldata, encode_safe_multisend_calldata,
    is_guard_v2_postcondition_selector, is_guard_v2_precondition_selector,
    validate_registered_exit_plan, verify_eoa_native_arg_only, verify_makina_caliber_leaf,
    verify_safe_pinned_module_path_b, verify_safe_presigned_path_a,
};

/// Canonical schema version for execution receipts.
pub const EXEC_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

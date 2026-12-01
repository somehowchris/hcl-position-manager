//! Concrete typed error taxonomy for `hpm-exec` (zero `anyhow`, zero panics).

use std::borrow::Cow;

use alloy_primitives::{Address, B256};
use hpm_bridge::BridgeError;
use hpm_domain::{BoundaryId, Chain, DiagCode, ExecutableId, ExecutionId, IntentId};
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
    /// Signed bytes refused before any gate: on another chain, creating a contract, carrying an
    /// access list, or offering a priority fee above the fee cap.
    #[error("signed envelope refused: field `{field}` is not acceptable")]
    ForeignEnvelope {
        /// The field refused.
        field: EnvelopeField,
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
    /// A replacement transaction does not raise one of its fees by the mandatory 12.5% EIP-1559
    /// bump.
    #[error("replacement {fee} {replacement} below the 12.5% bump ({min_required}) over {current}")]
    FeeBumpInsufficient {
        /// The fee that is not bumped enough.
        fee: FeeKind,
        /// The journaled fee.
        current: u128,
        /// The replacement's fee.
        replacement: u128,
        /// The least replacement fee a node accepts.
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
    /// The approval does not cover the executable as presented (`E8100`, design §7.3 step 1).
    #[error("executable {executable} does not match the approved plan: {reason}")]
    ApprovalMismatch {
        /// The executable presented.
        executable: ExecutableId,
        /// What does not match.
        reason: ApprovalMismatchReason,
    },
    /// The approval expired by the local clock or the gate block's timestamp (`E8101`, §7.2).
    #[error(
        "approval of executable {executable} expired at {expires_at_unix}: {witness} reads {observed_unix}"
    )]
    ApprovalExpired {
        /// The executable gated or sent.
        executable: ExecutableId,
        /// `PlanApproval::expires_at_unix`.
        expires_at_unix: u64,
        /// The time that reached it.
        observed_unix: u64,
        /// Which clock reached it.
        witness: ExpiryWitness,
    },
    /// The gate of one executable failed (`E8102`, §7.3 steps 3 to 6).
    #[error("gate failed for executable {executable}: {reason}")]
    GateFailed {
        /// The executable gated.
        executable: ExecutableId,
        /// Why it failed.
        reason: GateFailureReason,
    },
    /// An earlier executable of the run is not confirmed, or this one was already sent (`E8103`,
    /// §7.3 step 2).
    #[error("executable {executable} at step {step} is out of order: {reason}")]
    OutOfOrder {
        /// The executable gated.
        executable: ExecutableId,
        /// Its step in the run.
        step: u16,
        /// What is out of order.
        reason: OrderFailureReason,
    },
    /// A fee, the gas limit or the gas used exceeds what the approval allows (`E8104`, §7.3
    /// step 6).
    #[error("executable {executable} exceeds its approved ceiling: {breach}")]
    AboveCeiling {
        /// The executable gated.
        executable: ExecutableId,
        /// Which ceiling, and by how much.
        breach: CeilingBreach,
    },
}

/// What of a presented executable the approval does not cover (`E8100`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed approval-binding checks of design §7.3 step 1 and §5.10"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalMismatchReason {
    /// The approval holds another executable, or none, at this step.
    #[error("the approval holds another executable at step {step}")]
    NotAtStep {
        /// The executable's step.
        step: u16,
    },
    /// The executable id appears more than once in the approval.
    #[error("the executable id appears more than once in the approval")]
    Duplicated,
    /// The sealed gas ceiling differs from the approved one.
    #[error("sealed gas ceiling {sealed} differs from the approved {approved}")]
    GasCeiling {
        /// `SealedExecutable::gas_ceiling`.
        sealed: u64,
        /// `ApprovedExecutable::gas_ceiling`.
        approved: u64,
    },
    /// The sealed deadline differs from the approval's expiry (§7.2).
    #[error("sealed deadline {sealed} differs from the approval expiry {approved}")]
    Deadline {
        /// `SealedExecutable::deadline`.
        sealed: u64,
        /// `PlanApproval::expires_at_unix`.
        approved: u64,
    },
    /// The gate certificate certifies another executable.
    #[error("the gate certificate certifies executable {certified}")]
    CertificateExecutable {
        /// The executable the certificate names.
        certified: ExecutableId,
    },
    /// The gate certificate serves another intent.
    #[error("the gate certificate serves intent {certified}")]
    CertificateIntent {
        /// The intent the certificate names.
        certified: IntentId,
    },
    /// A block or the signed envelope is on another chain.
    #[error("found chain {found}, expected {expected}")]
    Chain {
        /// The executable's chain.
        expected: Chain,
        /// The chain found.
        found: Chain,
    },
    /// The signed envelope's bytes are not the executable's (INV-DS-11).
    #[error("signed field `{field}` differs from the sealed executable")]
    Bytes {
        /// The first field that differs.
        field: EnvelopeField,
    },
    /// The approval has no fee ceiling for the executable's chain.
    #[error("the approval has no fee ceiling for {chain}")]
    NoFeeCeiling {
        /// The executable's chain.
        chain: Chain,
    },
    /// The approval has no cancel fee ceiling for the executable's chain (DD-42).
    #[error("the approval has no cancel fee ceiling for {chain}")]
    NoCancelFeeCeiling {
        /// The executable's chain.
        chain: Chain,
    },
    /// The pending record presented to the cancel gate is of another executable, run, intent,
    /// step or chain.
    #[error("the pending record is not this executable's in this run")]
    PendingRecord,
    /// A Safe executable: its gate, signatures and leases land with DS-2a (PR-33).
    #[error("Safe executables are gated by the Safe signing flow, not this gate")]
    SafeEnvelope,
}

/// Which clock reached the approval's expiry (`E8101`).
#[expect(clippy::exhaustive_enums, reason = "the local clock or chain time")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExpiryWitness {
    /// The local (or, in local-fork mode, chain-fed) clock.
    #[error("the local clock")]
    LocalClock,
    /// The gate block's timestamp.
    #[error("the gate block")]
    GateBlock,
}

/// Why the gate of one executable failed (`E8102`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed gate checks of design §7.3 steps 3 to 6 and the cancel rule of §5.10"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GateFailureReason {
    /// The gate block precedes the plan block.
    #[error("gate block {gate_block} precedes the plan block {plan_block}")]
    GateBeforePlanBlock {
        /// The plan block.
        plan_block: u64,
        /// The gate block.
        gate_block: u64,
    },
    /// The gate block's timestamp is more than `max_age_secs` from the clock, on either side.
    #[error("gate block time {gate_unix} is more than {max_age_secs} s from the clock {now_unix}")]
    GateStale {
        /// The gate block's timestamp.
        gate_unix: u64,
        /// The clock.
        now_unix: u64,
        /// [`crate::MAX_GATE_AGE_SECS`].
        max_age_secs: u64,
    },
    /// The gate certificate simulated unsigned bytes.
    #[error("the gate certificate does not certify signed bytes")]
    UnsignedCertificate,
    /// The gate certificate simulated other signed bytes than the envelope's.
    #[error("the gate certificate certifies {certified}, the envelope is {signed}")]
    CertifiedOtherBytes {
        /// `GateCertificate::signed_tx_hash`.
        certified: B256,
        /// The envelope's transaction hash.
        signed: B256,
    },
    /// The envelope handed to submission is not the one the gate authorised.
    #[error("the gate authorised {authorised}, not {presented}")]
    AuthorisedOtherBytes {
        /// The authorised transaction hash.
        authorised: B256,
        /// The presented transaction hash.
        presented: B256,
    },
    /// A cancel was requested before the approval expired on chain time (DD-42).
    #[error("chain time {chain_unix} has not passed the approval expiry {expires_at_unix}")]
    CancelBeforeExpiry {
        /// The head block's timestamp.
        chain_unix: u64,
        /// `PlanApproval::expires_at_unix`.
        expires_at_unix: u64,
    },
    /// Nothing is outstanding at the executable's nonce: a cancel needs a `Broadcast` or
    /// `Exported` pending record there, a re-price an unconfirmed journal row.
    #[error("no transaction of this executable is outstanding at its nonce")]
    NotOutstanding,
    /// The gate certificate carried an all-zero `outcome_digest`.
    #[error("the gate certificate has an empty outcome digest")]
    EmptyOutcomeDigest,
    /// The gate certificate carried an all-zero `plan_block.hash` or `gate_block.hash`.
    #[error("the gate certificate has an empty plan or gate block hash")]
    EmptyBlockHash,
    /// The gate certificate digest disagreed with the caller's expected authenticated digest.
    #[error("the gate certificate digest {observed} does not match expected {expected}")]
    CertificateDigestMismatch {
        /// Expected authenticated certificate digest.
        expected: B256,
        /// Recomputed digest over the presented [`hpm_execution_ir::model::GateCertificate`].
        observed: B256,
    },
}

/// What is out of order in a run (`E8103`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ordering checks of design §7.3 step 2"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OrderFailureReason {
    /// An earlier executable has no journal row.
    #[error("step {step} was never sent")]
    PredecessorNotSent {
        /// The earlier step.
        step: u16,
    },
    /// An earlier executable is not confirmed yet.
    #[error("step {step} is not confirmed")]
    PredecessorPending {
        /// The earlier step.
        step: u16,
    },
    /// An earlier executable was included and reverted.
    #[error("step {step} reverted")]
    PredecessorReverted {
        /// The earlier step.
        step: u16,
    },
    /// An earlier executable's nonce was consumed by its cancel.
    #[error("step {step} was cancelled")]
    PredecessorCancelled {
        /// The earlier step.
        step: u16,
    },
    /// An earlier executable's receipt is in a block after the gate block.
    #[error("step {step} was confirmed in block {block}, after the gate block")]
    PredecessorAfterGate {
        /// The earlier step.
        step: u16,
        /// Its receipt block.
        block: u64,
    },
    /// This executable already has a journal row: reconcile or resume it instead.
    #[error("the executable was already submitted")]
    AlreadySubmitted,
}

/// Which approved ceiling a transaction exceeds (`E8104`).
#[expect(
    clippy::exhaustive_enums,
    reason = "the fee, priority fee, gas limit and gas used ceilings of design §7.1, and the \
              cancel headroom of DD-42"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CeilingBreach {
    /// `maxFeePerGas` above the chain's ceiling.
    #[error("max fee per gas {offered} above {ceiling}")]
    MaxFee {
        /// Offered.
        offered: u128,
        /// Approved.
        ceiling: u128,
    },
    /// `maxPriorityFeePerGas` above the chain's ceiling.
    #[error("max priority fee per gas {offered} above {ceiling}")]
    PriorityFee {
        /// Offered.
        offered: u128,
        /// Approved.
        ceiling: u128,
    },
    /// Gas limit above the executable's gas ceiling.
    #[error("gas limit {offered} above {ceiling}")]
    GasLimit {
        /// Offered.
        offered: u64,
        /// Approved.
        ceiling: u64,
    },
    /// Gas the gate simulation used above the executable's gas ceiling.
    #[error("gas used {used} above {ceiling}")]
    GasUsed {
        /// Used by the gate simulation.
        used: u64,
        /// Approved.
        ceiling: u64,
    },
    /// Gas the gate simulation used above the signed gas limit: the certified run does not fit
    /// the signed bytes.
    #[error("gas used {used} above the signed gas limit {gas_limit}")]
    GasUsedAboveLimit {
        /// Used by the gate simulation.
        used: u64,
        /// The signed gas limit.
        gas_limit: u64,
    },
    /// A fee whose replacement bump is above the cancel fee ceiling, so no cancel could replace
    /// the transaction once its approval expires (DD-42).
    #[error("{fee} bumped for a cancel is {bumped}, above the cancel ceiling {ceiling}")]
    NoCancelHeadroom {
        /// The fee.
        fee: FeeKind,
        /// The least fee a cancel would have to offer.
        bumped: u128,
        /// The approval's cancel fee ceiling.
        ceiling: u128,
    },
}

/// A field of a signed EIP-1559 envelope that a gate compares or refuses.
#[expect(
    clippy::exhaustive_enums,
    reason = "the EIP-1559 fields the executable gate compares or refuses"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeField {
    /// The chain id.
    #[error("chain_id")]
    ChainId,
    /// The recovered signer.
    #[error("from")]
    From,
    /// The account nonce.
    #[error("nonce")]
    Nonce,
    /// The called address.
    #[error("to")]
    To,
    /// The native value.
    #[error("value")]
    Value,
    /// The calldata.
    #[error("input")]
    Input,
    /// The gas limit.
    #[error("gas_limit")]
    GasLimit,
    /// The priority fee.
    #[error("max_priority_fee_per_gas")]
    MaxPriorityFeePerGas,
    /// The access list.
    #[error("access_list")]
    AccessList,
}

/// One of the two fees of an EIP-1559 transaction.
#[expect(
    clippy::exhaustive_enums,
    reason = "an EIP-1559 transaction has two fees"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FeeKind {
    /// `maxFeePerGas`.
    #[error("max fee per gas")]
    MaxFee,
    /// `maxPriorityFeePerGas`.
    #[error("max priority fee per gas")]
    PriorityFee,
}

impl ExecError {
    /// Maps this execution error to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::CertificateMismatch { .. }
            | Self::CertificateExpired { .. }
            | Self::EnvelopeTampered { .. }
            | Self::ForeignEnvelope { .. }
            | Self::ClockError(_) => DiagCode::E7003,
            Self::NonceLeaseConflict { .. }
            | Self::JournalTransitionError { .. }
            | Self::FeeBumpInsufficient { .. }
            | Self::JournalStorage(_) => DiagCode::E8020,
            Self::Rpc(rpc) => rpc.diag_code(),
            Self::Bridge(bridge) => bridge.diag_code(),
            Self::BroadcastFailed { .. } => DiagCode::E6002,
            Self::ApprovalMismatch { .. } => DiagCode::E8100,
            Self::ApprovalExpired { .. } => DiagCode::E8101,
            Self::GateFailed { .. } => DiagCode::E8102,
            Self::OutOfOrder { .. } => DiagCode::E8103,
            Self::AboveCeiling { .. } => DiagCode::E8104,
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

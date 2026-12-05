//! Concrete error and warning taxonomy for `hpm-lowering` (zero `dyn`, zero panics).

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{BoundaryId, DiagCode, DomainError, ExecutionId, ExecutionTarget};
use hpm_execution_ir::IrError;
use serde::{Deserialize, Serialize};

/// Structured non-fatal safety warnings emitted during backend lowering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "warning", rename_all = "snake_case")]
#[non_exhaustive]
pub enum LoweringWarning {
    /// Target contracts observe the Multicall ABI executor as `msg.sender`.
    Multicall3CallerContext {
        /// Actual executor contract address.
        multicall3: Address,
        /// Number of sub-calls executed under Multicall3 caller context.
        call_count: usize,
    },
    /// An explicitly optional claim sub-call uses `allowFailure = true`, altering rollback atomicity.
    Multicall3OptionalAllowFailure {
        /// Zero-based sub-call index.
        call_index: usize,
        /// Target contract address.
        target: Address,
    },
    /// Direct ERC-20 `transfer`/`transferFrom`/`approve` inside Multicall3 requires return-value
    /// checking against silent `false` returns.
    Multicall3Erc20ReturnCheckRequired {
        /// Zero-based sub-call index.
        call_index: usize,
        /// ERC-20 token contract address.
        target: Address,
        /// 4-byte ERC-20 function selector.
        selector: [u8; 4],
    },
    /// Token requires zero-first `approve(spender, 0)` reset prior to setting a non-zero allowance.
    ZeroFirstApprovalResetRequired {
        /// Zero-based call index.
        call_index: usize,
        /// Token contract address.
        token: Address,
        /// Spender address.
        spender: Address,
    },
}

/// Concrete, zero-`dyn` error enum for all `hpm-lowering` backend emitters and `FC-01`/`FC-03`
/// security guards.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LoweringError {
    /// Selected execution backend lacks a capability required by the bundle (`E4005`).
    #[error("[{code}] backend {target:?} lacks required capability `{capability}`: {detail}")]
    UnsupportedCapability {
        /// Canonical HPM diagnostic code (`E4005`).
        code: DiagCode,
        /// Selected execution target.
        target: ExecutionTarget,
        /// Missing capability identifier.
        capability: &'static str,
        /// Actionable explanation.
        detail: String,
    },
    /// Illegal availability epoch usage inside an atomic bundle (`E4007`).
    #[error("[{code}] invalid availability epoch during lowering: {detail}")]
    InvalidAvailability {
        /// Canonical HPM diagnostic code (`E4007`).
        code: DiagCode,
        /// Detailed explanation.
        detail: String,
    },
    /// Weiroll/Makina state array exceeded maximum capacity of `127` slots (`E4008`).
    #[error(
        "[{code}] weiroll state capacity exceeded: requested {requested} slots (max {max_slots})"
    )]
    StateCapacityExceeded {
        /// Canonical HPM diagnostic code (`E4008`).
        code: DiagCode,
        /// Requested state slot count.
        requested: usize,
        /// Maximum supported state slots (`127`).
        max_slots: usize,
    },
    /// `FC-03` guard violation: unpinned command flags, missing selector, or permissive calldata (`E5005`).
    #[error("[{code}] FC-03 command pinning violation: {detail}")]
    ForbiddenUnpinnedCommand {
        /// Canonical HPM diagnostic code (`E5005`).
        code: DiagCode,
        /// Detailed explanation.
        detail: String,
    },
    /// Policy guard rejection (unallowlisted delegatecall/recipient/spender, unchecked security slot).
    #[error("[{code}] lowering policy violation: {detail}")]
    PolicyViolation {
        /// Canonical HPM diagnostic code (`E5005`).
        code: DiagCode,
        /// Detailed explanation.
        detail: String,
    },
    /// The routed Makina program needs a governance-authorized active root.
    #[error("[{code}] Makina route requires authorization under the active governance root")]
    MakinaAuthorizationMissing {
        /// Canonical Makina authorization diagnostic.
        code: DiagCode,
    },
    /// Makina Merkle leaf + proof failed verification against the active onchain root (`E5015`).
    #[error(
        "[{code}] Makina Merkle root mismatch: expected {expected_root}, computed {computed_root}"
    )]
    MerkleRootMismatch {
        /// Canonical HPM diagnostic code (`E5015`).
        code: DiagCode,
        /// Active onchain Merkle root fetched at Stage 2.
        expected_root: B256,
        /// Root computed from leaf and proof.
        computed_root: B256,
    },
    /// Top-level native ETH value does not equal exact sum of sub-call native values.
    #[error(
        "native ETH value mismatch: bundle value {expected_total} != sum of calls {actual_sum}"
    )]
    NativeValueMismatch {
        /// Top-level bundle `native_value`.
        expected_total: U256,
        /// Exact checked sum of sub-call native values.
        actual_sum: U256,
    },
    /// `FC-01` byte-identity check failed against the operator-approved [`ExecutionId`].
    #[error("FC-01 execution id mismatch: approved {approved}, candidate {candidate}")]
    ExecutionIdMismatch {
        /// Operator-approved `ExecutionId`.
        approved: ExecutionId,
        /// Recomputed candidate `ExecutionId`.
        candidate: ExecutionId,
    },
    /// `FC-01` REVM `SimulationCertificate` failed authenticated binding against sealed execution
    /// metadata (`ExecutionId`, `block_ref`, `mandate_hash`, `expires_at_unix_secs`, or outcome).
    #[error(
        "FC-01 invalid simulation certificate for {approved} (certificate execution_id={certificate_execution_id}): {detail}"
    )]
    SimulationCertificateInvalid {
        /// Operator-approved `ExecutionId`.
        approved: ExecutionId,
        /// `execution_id` claimed by the presented certificate.
        certificate_execution_id: B256,
        /// Actionable verification failure reason.
        detail: String,
    },
    /// Approval expiration deadline passed (`now_secs > expires_at_secs`).
    #[error("approval expired at {expires_at_secs} (now: {now_secs})")]
    ApprovalExpired {
        /// Current Unix timestamp in seconds.
        now_secs: u64,
        /// Approval expiration timestamp in seconds.
        expires_at_secs: u64,
    },
    /// Upstream `AfterReceipt` async bridge or receipt boundary is still pending (`FC-07`).
    #[error("cannot broadcast post-async bundle while upstream receipt boundary is pending")]
    ReceiptBoundaryPending,
    /// Post-async bundle requires specific finalized receipt boundaries that are missing (`FC-07`).
    #[error("cannot broadcast post-async bundle: missing settled receipt boundaries {missing:?}")]
    UnsettledReceiptBoundaries {
        /// Required upstream boundary IDs lacking verified finalized reservations.
        missing: Vec<BoundaryId>,
    },
    /// State-changing execution bundle lacks a mandatory atomic `HpmPostConditionGuard` check (`FC-10`).
    #[error("[{code}] missing mandatory terminal post-condition guard (FC-10): {detail}")]
    MissingMandatoryPostConditionGuard {
        /// Canonical HPM diagnostic code (`E5001`).
        code: DiagCode,
        /// Actionable explanation.
        detail: String,
    },
    /// Non-reverting ERC-20 call inside a Multicall3 batch returned `false` or malformed boolean.
    #[error("ERC-20 call #{call_index} to {target} (selector 0x{}) returned false or invalid boolean", hex::encode(.selector))]
    Erc20FalseReturn {
        /// ERC-20 token address.
        target: Address,
        /// Zero-based sub-call index.
        call_index: usize,
        /// 4-byte function selector.
        selector: [u8; 4],
    },
    /// Invalid or malformed lowering call specification.
    #[error("invalid lowering call specification: {0}")]
    InvalidCallSpec(String),
    /// Underlying domain validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
    /// Underlying execution-IR error.
    #[error("execution IR error: {0}")]
    Ir(#[from] IrError),
}

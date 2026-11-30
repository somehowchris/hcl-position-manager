//! Concrete simulation error taxonomy (zero panics, zero silent zero fallbacks).

use std::fmt;

use alloy_primitives::{Address, B256};
use hpm_domain::{Chain, DiagCode, DomainError, ExecutionId};
use hpm_execution_ir::IrError;
use hpm_kernel::KernelMathError;
use revm::context::DBErrorMarker;

/// Concrete error enum returned by all `hpm-sim` local REVM simulation operations (`SPEC-03 §2.1`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SimError {
    /// Required state key was absent from an offline witness DB under fail-closed policy.
    #[error("missing state witness for key: {key}")]
    MissingWitness {
        /// Human-readable description of the missing account, codehash, storage slot, or block hash.
        key: String,
    },
    /// Pin-locked eRPC state fetch failed (NEVER silently substituted with an empty account).
    #[error("eRPC state fetch failed on {chain} at block {block_hash}: {reason}")]
    RpcUnavailable {
        /// Target chain.
        chain: Chain,
        /// Pinned block hash.
        block_hash: B256,
        /// Transport or upstream failure reason.
        reason: String,
    },
    /// Block hash mismatch or chain reorganization detected between bundle and pinned header.
    #[error("block hash mismatch / reorg detected: expected {expected}, observed {observed}")]
    ReorgDetected {
        /// Expected canonical block hash.
        expected: B256,
        /// Observed block hash.
        observed: B256,
    },
    /// Malformed transaction environment or payload encoding.
    #[error("invalid EVM transaction envelope: {0}")]
    InvalidTxEnv(String),
    /// Internal EVM error or unrecoverable database halt during execution.
    #[error("EVM halt or internal execution error: {0}")]
    EvmExecutionError(String),
    /// Simulation call-count, step, or memory resource budget exceeded.
    #[error("simulation memory or step budget exceeded")]
    ResourceBudgetExceeded,
    /// Requested chain or hardfork timestamp is unsupported by pinned local EVM rules (`FC-08`).
    #[error(
        "unsupported hardfork rules for chain {chain} at timestamp {timestamp} (pinned adapter cannot match chain rules)"
    )]
    UnsupportedFork {
        /// Chain for which rules were requested.
        chain: Chain,
        /// Block Unix timestamp in seconds.
        timestamp: u64,
    },
    /// No Base upgrade schedule evidence covers the window a certificate would vouch for (design
    /// §5.9 SIM-01): the evidence is missing or malformed (`horizon: None`), or the window reaches
    /// the horizon it supports. Simulation may still run; certification may not.
    #[error(
        "no Base upgrade schedule evidence covers {chain} timestamps {start}..={end} (certification horizon {}); the step may be simulated but not certified",
        HorizonText(*horizon)
    )]
    ScheduleUnverified {
        /// Chain whose schedule is unverified.
        chain: Chain,
        /// L2 timestamp the step executes at.
        start: u64,
        /// L2 timestamp the certified window ends at (the approval expiry, or `start`).
        end: u64,
        /// First L2 time the evidence does not cover, when valid evidence was given.
        horizon: Option<u64>,
    },
    /// Pre-state bytecode, proxy, metamorphic (`E3033`), or EIP-7702 (`E3034`) verification failed (`FC-02`).
    #[error("[{code}] pre-state contract verification failed for {address}: {detail}")]
    VerificationFailed {
        /// Canonical HPM diagnostic code (`E3031`..`E3034`).
        code: DiagCode,
        /// Contract or EOA address that failed verification.
        address: Address,
        /// Failure detail.
        detail: String,
    },
    /// Candidate lowered bundle bytes differed from approved `ExecutionId` (`FC-01`).
    #[error("execution ID mismatch: approved {approved}, candidate {candidate}")]
    ExecutionIdMismatch {
        /// Approved execution digest.
        approved: ExecutionId,
        /// Candidate execution digest computed from current bundle bytes.
        candidate: ExecutionId,
    },
    /// Chain or risk-mandate binding mismatch between bundle and simulation request.
    #[error("simulation context mismatch: {0}")]
    ContextMismatch(String),
    /// Underlying checked kernel math error.
    #[error("kernel math error: {0}")]
    Math(KernelMathError),
    /// Underlying domain validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
}

impl DBErrorMarker for SimError {}

/// Renders [`SimError::ScheduleUnverified`]'s horizon without allocating.
struct HorizonText(Option<u64>);

impl fmt::Display for HorizonText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(horizon) => write!(f, "{horizon}"),
            None => f.write_str("unknown: no valid evidence"),
        }
    }
}

impl From<KernelMathError> for SimError {
    fn from(value: KernelMathError) -> Self {
        Self::Math(value)
    }
}

impl From<IrError> for SimError {
    fn from(value: IrError) -> Self {
        match value {
            IrError::ExecutionIdMismatch {
                approved,
                candidate,
            } => Self::ExecutionIdMismatch {
                approved,
                candidate,
            },
            other => Self::InvalidTxEnv(other.to_string()),
        }
    }
}

impl SimError {
    /// Maps this simulation failure to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::MissingWitness { .. } => DiagCode::E7002,
            Self::RpcUnavailable { .. } => DiagCode::E6002,
            Self::ReorgDetected { .. } | Self::ExecutionIdMismatch { .. } => DiagCode::E7003,
            Self::VerificationFailed { code, .. } => *code,
            Self::InvalidTxEnv(_)
            | Self::EvmExecutionError(_)
            | Self::ResourceBudgetExceeded
            | Self::UnsupportedFork { .. }
            | Self::ScheduleUnverified { .. }
            | Self::ContextMismatch(_)
            | Self::Math(_)
            | Self::Domain(_) => DiagCode::E7001,
        }
    }
}

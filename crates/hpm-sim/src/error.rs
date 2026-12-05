//! Concrete simulation error taxonomy (zero panics, zero silent zero fallbacks).

use std::fmt;

use alloy_primitives::{Address, B256};
use evm2::interpreter::InstrStop;
use evm2::registry::HandlerError;
use hpm_domain::{Chain, DiagCode, DomainError, ExecutionId};
use hpm_execution_ir::IrError;
use hpm_kernel::KernelMathError;

/// Sentinel fatal error message emitted by `HpmInspector` when execution hits `max_call_frames`.
pub(crate) const HPM_MAX_CALL_FRAMES_FATAL: &str = "hpm:max_call_frames";

/// Sentinel fatal error message emitted by `OpBasePrecompileProvider` when a Base transaction
/// touches a Beryl/Cobalt/Denim B20 or native registry precompile and must re-run through the
/// quarantined `base_b20_fallback` executor.
pub(crate) const HPM_B20_FALLBACK_FATAL: &str = "hpm:b20_fallback_required";

/// Concrete error enum returned by all `hpm-sim` local simulation operations (`SPEC-03 §2.1`).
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
    /// Returns `true` when this error is a fatal state/resource failure that MUST abort execution
    /// immediately rather than turning into an EVM call revert or soft validation error.
    ///
    /// Used by `evm2::evm::DatabaseRef::is_fatal` so missing witnesses, eRPC failures, reorgs, and
    /// resource exhaustion always fail closed.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::MissingWitness { .. }
                | Self::RpcUnavailable { .. }
                | Self::ReorgDetected { .. }
                | Self::ResourceBudgetExceeded
        )
    }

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

    /// Returns `true` if `err` is the internal sentinel signaling that a Base transaction touched
    /// a Beryl/Cobalt/Denim B20 or native registry precompile and must re-execute via the
    /// quarantined `base_b20_fallback` engine.
    #[must_use]
    pub(crate) fn is_b20_fallback_handler_error(err: &HandlerError) -> bool {
        matches!(
            err,
            HandlerError::Fatal(fatal) if fatal.to_string().contains(HPM_B20_FALLBACK_FATAL)
        )
    }

    /// Enforces simulation resource budgets against an `evm2` [`InstrStop`] reason.
    ///
    /// Maps [`InstrStop::MemoryLimitOOG`] to [`SimError::ResourceBudgetExceeded`] so hitting the
    /// configured per-frame `Version::memory_limit` fails loudly instead of silently appearing as
    /// a normal EVM revert.
    ///
    /// # Errors
    ///
    /// Returns [`SimError::ResourceBudgetExceeded`] when `stop == InstrStop::MemoryLimitOOG`.
    pub(crate) const fn check_instr_stop_budget(stop: InstrStop) -> Result<(), Self> {
        match stop {
            InstrStop::MemoryLimitOOG => Err(Self::ResourceBudgetExceeded),
            _ => Ok(()),
        }
    }

    /// Maps an `evm2` [`HandlerError`] into a concrete [`SimError`], recovering the exact typed
    /// database error from `db_error` (recorded by `SimDbAdapter` without any `dyn`/`downcast`).
    #[must_use]
    pub(crate) fn from_evm2_handler_error(err: HandlerError, db_error: Option<Self>) -> Self {
        match err {
            HandlerError::Database(db_err) => db_error
                .unwrap_or_else(|| Self::EvmExecutionError(format!("database error: {db_err}"))),
            HandlerError::Fatal(fatal) => {
                let message = fatal.to_string();
                if message.contains(HPM_MAX_CALL_FRAMES_FATAL) {
                    Self::ResourceBudgetExceeded
                } else if let Some(typed) = db_error {
                    typed
                } else {
                    Self::EvmExecutionError(format!("fatal EVM error: {message}"))
                }
            }
            HandlerError::External(external) => {
                Self::EvmExecutionError(format!("custom handler error: {external}"))
            }
            HandlerError::UnsupportedTransactionType(_)
            | HandlerError::WrongTransactionType { .. }
            | HandlerError::InvalidNonce { .. }
            | HandlerError::InvalidChainId { .. }
            | HandlerError::MissingChainId
            | HandlerError::IntrinsicGasTooLow { .. }
            | HandlerError::GasLimitBelowFloor { .. }
            | HandlerError::InsufficientFunds { .. }
            | HandlerError::RejectCallerWithCode
            | HandlerError::NonceOverflow
            | HandlerError::GasLimitMoreThanBlock { .. }
            | HandlerError::TxGasLimitGreaterThanCap { .. }
            | HandlerError::IntrinsicGasGreaterThanCap { .. }
            | HandlerError::CreateInitCodeSizeLimit { .. }
            | HandlerError::FeeCapLessThanBaseFee { .. }
            | HandlerError::EmptyAuthorizationList
            | HandlerError::BlobFeeCapLessThanBlobBaseFee { .. }
            | HandlerError::EmptyBlobs
            | HandlerError::TooManyBlobs { .. }
            | HandlerError::BlobVersionNotSupported
            | HandlerError::PriorityFeeGreaterThanMaxFee => Self::InvalidTxEnv(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm2::AnyError;

    const fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn sim_error_satisfies_evm2_database_error_bounds() {
        assert_error_bounds::<SimError>();
    }

    #[test]
    fn is_fatal_classifies_state_and_budget_failures_fail_closed() {
        assert!(
            SimError::MissingWitness {
                key: "account:0x00".to_owned(),
            }
            .is_fatal()
        );
        assert!(
            SimError::RpcUnavailable {
                chain: Chain::EthereumMainnet,
                block_hash: B256::ZERO,
                reason: "timeout".to_owned(),
            }
            .is_fatal()
        );
        assert!(
            SimError::ReorgDetected {
                expected: B256::ZERO,
                observed: B256::repeat_byte(1),
            }
            .is_fatal()
        );
        assert!(SimError::ResourceBudgetExceeded.is_fatal());

        assert!(!SimError::InvalidTxEnv("bad nonce".to_owned()).is_fatal());
        assert!(!SimError::EvmExecutionError("halt".to_owned()).is_fatal());
    }

    #[test]
    fn instr_stop_memory_limit_maps_to_resource_budget_exceeded() {
        assert_eq!(
            SimError::check_instr_stop_budget(InstrStop::MemoryLimitOOG),
            Err(SimError::ResourceBudgetExceeded)
        );
        assert_eq!(SimError::check_instr_stop_budget(InstrStop::Stop), Ok(()));
        assert_eq!(SimError::check_instr_stop_budget(InstrStop::Revert), Ok(()));
        assert_eq!(
            SimError::check_instr_stop_budget(InstrStop::OutOfGas),
            Ok(())
        );
    }

    #[test]
    fn handler_error_maps_max_call_frames_and_recovers_typed_db_error() {
        let max_frames = HandlerError::Fatal(AnyError::from(HPM_MAX_CALL_FRAMES_FATAL));
        assert_eq!(
            SimError::from_evm2_handler_error(max_frames, None),
            SimError::ResourceBudgetExceeded
        );

        let b20 = HandlerError::Fatal(AnyError::from(HPM_B20_FALLBACK_FATAL));
        assert!(SimError::is_b20_fallback_handler_error(&b20));

        let missing = SimError::MissingWitness {
            key: "storage:0x01:0".to_owned(),
        };
        let db_err = evm2::DatabaseError::new(missing.clone(), true);
        assert_eq!(
            SimError::from_evm2_handler_error(
                HandlerError::Database(db_err),
                Some(missing.clone())
            ),
            missing
        );
    }
}

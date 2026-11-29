//! Concrete typed CLI error ontology and `SPEC-09 §3.1` exit code mapping.
//!
//! Zero `anyhow`, zero `dyn`, zero panics.

use std::process::ExitCode;

use hpm_accounting::AccountingError;
use hpm_bridge::BridgeError;
use hpm_domain::DomainError;
use hpm_exec::ExecError;
use hpm_flow::FlowGraphError;
use hpm_indexer::IndexerError;
use hpm_lowering::LoweringError;
use hpm_protocols::ProtocolError;
use hpm_registry::RegistryError;
use hpm_routing::RoutingError;
use hpm_rpc::RpcError;
use hpm_runtime::RuntimeError;
use hpm_sim::SimError;

/// Canonical `SPEC-09 §3.1` CLI exit codes.
pub const EXIT_OK: u8 = 0;
/// Stage 1 HCL parse, schema, ABI, type, effect, or codehash error (`E0xxx`–`E4xxx`).
pub const EXIT_COMPILE_ERROR: u8 = 1;
/// Risk/policy gate blocked execution (`E5xxx`: drain cap, codehash drift, unlimited approval, missing approval).
pub const EXIT_POLICY_OR_RISK_BLOCK: u8 = 2;
/// Local REVM simulation reverted or post-condition assertion failed.
pub const EXIT_SIMULATION_REVERT: u8 = 3;
/// Operator declined confirmation at Pre-Execution Safety Screen or async boundary.
pub const EXIT_USER_ABORTED: u8 = 4;
/// `erpc` unreachable, archive block unavailable, banned vendor, or pool index error.
pub const EXIT_RPC_OR_INDEX_ERROR: u8 = 5;
/// Cross-chain run paused at `AsyncBoundary` (resumable via `hpm status`).
pub const EXIT_EXECUTION_PARTIAL: u8 = 6;
/// Invalid CLI flags, missing file/config, or malformed address/hex/timestamp argument.
pub const EXIT_USAGE_ERROR: u8 = 7;

/// Machine-readable specification of a canonical `hpm` CLI process exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitCodeSpec {
    /// Numeric process exit code (`0..=7`).
    pub code: u8,
    /// Symbolic constant name (e.g., `"EXIT_POLICY_OR_RISK_BLOCK"`).
    pub name: &'static str,
    /// Human-readable operational meaning.
    pub description: &'static str,
}

/// Canonical `SPEC-09 §3.1` CLI exit code table exported for documentation and tooling.
pub const EXIT_CODES: &[ExitCodeSpec] = &[
    ExitCodeSpec {
        code: EXIT_OK,
        name: "EXIT_OK",
        description: "Command completed cleanly.",
    },
    ExitCodeSpec {
        code: EXIT_COMPILE_ERROR,
        name: "EXIT_COMPILE_ERROR",
        description: "Stage 1 HCL parse, schema, ABI, type, effect, or codehash error (E0xxx-E4xxx).",
    },
    ExitCodeSpec {
        code: EXIT_POLICY_OR_RISK_BLOCK,
        name: "EXIT_POLICY_OR_RISK_BLOCK",
        description: "Risk/policy gate blocked execution (E5xxx: drain cap, codehash drift, unlimited approval, missing approval).",
    },
    ExitCodeSpec {
        code: EXIT_SIMULATION_REVERT,
        name: "EXIT_SIMULATION_REVERT",
        description: "Local REVM 42 simulation reverted or post-condition assertion failed.",
    },
    ExitCodeSpec {
        code: EXIT_USER_ABORTED,
        name: "EXIT_USER_ABORTED",
        description: "Operator declined confirmation at Pre-Execution Safety Screen or async boundary.",
    },
    ExitCodeSpec {
        code: EXIT_RPC_OR_INDEX_ERROR,
        name: "EXIT_RPC_OR_INDEX_ERROR",
        description: "eRPC unreachable, archive block unavailable, banned vendor, or pool index error.",
    },
    ExitCodeSpec {
        code: EXIT_EXECUTION_PARTIAL,
        name: "EXIT_EXECUTION_PARTIAL",
        description: "Cross-chain run paused at AsyncBoundary (resumable via `hpm status`).",
    },
    ExitCodeSpec {
        code: EXIT_USAGE_ERROR,
        name: "EXIT_USAGE_ERROR",
        description: "Invalid CLI flags, missing file/config, or malformed address/hex/timestamp argument.",
    },
];

/// Concrete typed error returned by `hpm` CLI commands.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CliError {
    /// Stage 1 HCL compilation failed (exit code `1`).
    #[error("HCL compilation failed: {detail}")]
    Compile {
        /// Summary diagnostic detail.
        detail: String,
    },
    /// Risk mandate, approval digest, or safety guard blocked execution (exit code `2`).
    #[error("policy or safety gate blocked execution: {detail}")]
    PolicyBlocked {
        /// Blocking reason.
        detail: String,
    },
    /// Local REVM simulation reverted or post-condition guard failed (exit code `3`).
    #[error("local REVM simulation failed: {detail}")]
    SimulationRevert {
        /// Revert or guard failure reason.
        detail: String,
    },
    /// Operator declined confirmation interactively (exit code `4`).
    #[error("execution aborted by operator: {detail}")]
    UserAborted {
        /// Abort reason.
        detail: String,
    },
    /// Strictly RPC-only transport, endpoint policy, or pool/history indexing failed (exit code `5`).
    #[error("RPC or indexer error: {detail}")]
    RpcOrIndex {
        /// Underlying transport or indexer detail.
        detail: String,
    },
    /// Cross-chain execution paused at an `AsyncBoundary` (exit code `6`).
    #[error("execution paused at async boundary: {detail}")]
    ExecutionPartial {
        /// Resumable run/saga detail.
        detail: String,
    },
    /// Invalid CLI flag, missing file, malformed hex/address, or bad configuration (exit code `7`).
    #[error("usage or configuration error: {detail}")]
    Usage {
        /// Actionable usage detail.
        detail: String,
    },
    /// Local filesystem or terminal I/O failure (exit code `7`).
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Human-readable operation context.
        context: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
    /// JSON or TOML serialization/deserialization failure (exit code `7`).
    #[error("serialization error: {detail}")]
    Codec {
        /// Codec failure detail.
        detail: String,
    },
}

impl CliError {
    /// Maps this error deterministically to its canonical `SPEC-09 §3.1` process exit code.
    #[must_use]
    pub const fn exit_code_u8(&self) -> u8 {
        match self {
            Self::Compile { .. } => EXIT_COMPILE_ERROR,
            Self::PolicyBlocked { .. } => EXIT_POLICY_OR_RISK_BLOCK,
            Self::SimulationRevert { .. } => EXIT_SIMULATION_REVERT,
            Self::UserAborted { .. } => EXIT_USER_ABORTED,
            Self::RpcOrIndex { .. } => EXIT_RPC_OR_INDEX_ERROR,
            Self::ExecutionPartial { .. } => EXIT_EXECUTION_PARTIAL,
            Self::Usage { .. } | Self::Io { .. } | Self::Codec { .. } => EXIT_USAGE_ERROR,
        }
    }

    /// Converts this error into a standard [`ExitCode`].
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code_u8())
    }

    /// Constructs a usage/config error.
    #[must_use]
    pub fn usage(detail: impl Into<String>) -> Self {
        Self::Usage {
            detail: detail.into(),
        }
    }

    /// Constructs a policy-blocked error.
    #[must_use]
    pub fn policy_blocked(detail: impl Into<String>) -> Self {
        Self::PolicyBlocked {
            detail: detail.into(),
        }
    }

    /// Constructs an RPC/indexer error.
    #[must_use]
    pub fn rpc_or_index(detail: impl Into<String>) -> Self {
        Self::RpcOrIndex {
            detail: detail.into(),
        }
    }

    /// Constructs a simulation-revert error.
    #[must_use]
    pub fn sim_revert(detail: impl Into<String>) -> Self {
        Self::SimulationRevert {
            detail: detail.into(),
        }
    }

    /// Constructs an I/O error with static context.
    #[must_use]
    pub const fn io(context: &'static str, source: std::io::Error) -> Self {
        Self::Io { context, source }
    }
}

impl From<DomainError> for CliError {
    fn from(err: DomainError) -> Self {
        Self::Usage {
            detail: format!("{err}"),
        }
    }
}

impl From<RegistryError> for CliError {
    fn from(err: RegistryError) -> Self {
        Self::Compile {
            detail: format!("contract registry error: {err}"),
        }
    }
}

impl From<ProtocolError> for CliError {
    fn from(err: ProtocolError) -> Self {
        Self::Compile {
            detail: format!("protocol module registry error: {err}"),
        }
    }
}

impl From<FlowGraphError> for CliError {
    fn from(err: FlowGraphError) -> Self {
        Self::Compile {
            detail: format!("flow DAG planner error: {err}"),
        }
    }
}

impl From<RoutingError> for CliError {
    fn from(err: RoutingError) -> Self {
        Self::PolicyBlocked {
            detail: format!("routing error: {err}"),
        }
    }
}

impl From<LoweringError> for CliError {
    fn from(err: LoweringError) -> Self {
        Self::PolicyBlocked {
            detail: format!("lowering error: {err}"),
        }
    }
}

impl From<SimError> for CliError {
    fn from(err: SimError) -> Self {
        Self::SimulationRevert {
            detail: format!("{err}"),
        }
    }
}

impl From<AccountingError> for CliError {
    fn from(err: AccountingError) -> Self {
        Self::RpcOrIndex {
            detail: format!("accounting error: {err}"),
        }
    }
}

impl From<RpcError> for CliError {
    fn from(err: RpcError) -> Self {
        Self::RpcOrIndex {
            detail: format!("{err}"),
        }
    }
}

impl From<IndexerError> for CliError {
    fn from(err: IndexerError) -> Self {
        Self::RpcOrIndex {
            detail: format!("{err}"),
        }
    }
}

impl From<BridgeError> for CliError {
    fn from(err: BridgeError) -> Self {
        Self::PolicyBlocked {
            detail: format!("bridge saga error: {err}"),
        }
    }
}

impl From<ExecError> for CliError {
    fn from(err: ExecError) -> Self {
        Self::PolicyBlocked {
            detail: format!("execution gate/signer error: {err}"),
        }
    }
}

impl From<RuntimeError> for CliError {
    fn from(err: RuntimeError) -> Self {
        match err {
            RuntimeError::HclCompile { diagnostics } => Self::Compile {
                detail: format!(
                    "HCL compilation failed with {} diagnostic(s)",
                    diagnostics.diagnostics.len()
                ),
            },
            RuntimeError::Flow(e) => Self::from(e),
            RuntimeError::Routing(e) => Self::from(e),
            RuntimeError::Lowering(e) => Self::from(e),
            RuntimeError::Sim(e) => Self::from(e),
            RuntimeError::Accounting(e) => Self::from(e),
            RuntimeError::Exec(e) => Self::from(e),
            RuntimeError::Bridge(e) => Self::from(e),
            RuntimeError::Indexer(e) => Self::from(e),
            RuntimeError::Registry(e) => Self::from(e),
            RuntimeError::Rpc(e) => Self::from(e),
            RuntimeError::Domain(e) => Self::from(e),
            RuntimeError::ApprovalRejected { detail } => Self::PolicyBlocked {
                detail: String::from(detail.as_ref()),
            },
            RuntimeError::PostAsyncReapprovalRequired { saga_id, detail } => {
                Self::ExecutionPartial {
                    detail: format!("saga {saga_id:#x}: {detail}"),
                }
            }
            RuntimeError::EmptyHistoryCheckpoints => Self::RpcOrIndex {
                detail: String::from("wallet history reconstruction produced zero checkpoints"),
            },
            RuntimeError::MissingComponent(name) => Self::Usage {
                detail: format!("missing required runtime component `{name}`"),
            },
            RuntimeError::InvalidRequest(detail) => Self::Usage {
                detail: String::from(detail.as_ref()),
            },
            other => Self::Usage {
                detail: format!("{other}"),
            },
        }
    }
}

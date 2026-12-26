//! Typed error ontology for the zero-`dyn` end-to-end runtime orchestrator (`hpm-runtime`).

use std::borrow::Cow;

use alloy_primitives::B256;
use hpm_accounting::AccountingError;
use hpm_bridge::BridgeError;
use hpm_domain::{DiagnosticEnvelope, DomainError};
#[cfg(feature = "execution")]
use hpm_exec::ExecError;
use hpm_flow::FlowGraphError;
use hpm_indexer::IndexerError;
use hpm_lowering::LoweringError;
use hpm_registry::RegistryError;
use hpm_routing::RoutingError;
use hpm_rpc::RpcError;
use hpm_sim::SimError;

/// Concrete typed error returned by [`crate::HpmRuntime`] orchestration methods (zero `anyhow`,
/// zero `dyn`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RuntimeError {
    /// HCL compilation failed with one or more structured diagnostics.
    #[error("HCL compilation failed with {} diagnostic(s)", diagnostics.diagnostics.len())]
    HclCompile {
        /// Complete sorted compilation diagnostic envelope.
        diagnostics: DiagnosticEnvelope,
    },
    /// Flow DAG construction or 5-pass planning failed.
    #[error("flow planning failed: {0}")]
    Flow(#[from] FlowGraphError),
    /// Pure convex CFMM routing failed.
    #[error("routing failed: {0}")]
    Routing(#[from] RoutingError),
    /// Concrete backend lowering or sealing failed.
    #[error("lowering failed: {0}")]
    Lowering(#[from] LoweringError),
    /// Local REVM simulation or certification failed.
    #[error("simulation failed: {0}")]
    Sim(#[from] SimError),
    /// Accounting dual valuation, claim-graph, or historical analytics export failed.
    #[error("accounting failed: {0}")]
    Accounting(#[from] AccountingError),
    /// Pre-broadcast safety gate, signing, journaling, or broadcast failed.
    #[cfg(feature = "execution")]
    #[error("execution failed: {0}")]
    Exec(#[from] ExecError),
    /// Cross-chain arrival verification or durable saga store operation failed.
    #[error("bridge saga failed: {0}")]
    Bridge(#[from] BridgeError),
    /// RPC-only pool indexing or generalized wallet discovery/history failed.
    #[error("indexer failed: {0}")]
    Indexer(#[from] IndexerError),
    /// Contract registry lookup or verification failed.
    #[error("registry failed: {0}")]
    Registry(#[from] RegistryError),
    /// Strictly RPC-only eRPC transport call failed.
    #[error("RPC failed: {0}")]
    Rpc(#[from] RpcError),
    /// Domain type or invariant validation failed.
    #[error("domain invariant failed: {0}")]
    Domain(#[from] DomainError),
    /// Required runtime subsystem (`erpc`, `indexer_store`, `saga_store`, or `broadcaster`) was
    /// not attached to this [`crate::HpmRuntime`] instance.
    #[error("runtime subsystem `{0}` is not configured on this HpmRuntime instance")]
    MissingComponent(&'static str),
    /// Caller supplied an inconsistent or invalid orchestration request.
    #[error("invalid runtime request: {0}")]
    InvalidRequest(Cow<'static, str>),
    /// Fail-closed pre-execution approval, byte-identity, or boundary-proof check rejected
    /// execution prior to signing or broadcasting.
    #[error("approval rejected: {detail}")]
    ApprovalRejected {
        /// Structured reason for fail-closed rejection.
        detail: Cow<'static, str>,
    },
    /// `FC-07` cross-chain post-async gate requires a fresh destination snapshot, fresh REVM
    /// re-simulation, and explicit operator re-approval before Wave 1+ execution.
    #[error("post-async re-simulation and re-approval required for saga {saga_id}: {detail}")]
    PostAsyncReapprovalRequired {
        /// Durable cross-chain saga identifier.
        saga_id: B256,
        /// Exact `FC-07` precondition that was not satisfied.
        detail: Cow<'static, str>,
    },
    /// Historical wallet reconstruction produced zero checkpoints for analytics export.
    #[error("wallet history reconstruction produced zero checkpoints")]
    EmptyHistoryCheckpoints,
    /// Deterministic swap-leg venue resolution failed fail-closed (missing verified router,
    /// invalid snapshot metadata, or unsupported native/hook configuration).
    #[error("swap venue resolution failed: {0}")]
    VenueResolution(String),
}

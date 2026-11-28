//! Concrete error taxonomy for `hpm-flow` DAG construction, optimization passes, and planning.

use alloy_primitives::Address;
use hpm_domain::{AssetId, Chain, DiagCode, DomainError, GraphIdx};
use hpm_execution_ir::IrError;
use hpm_kernel::KernelMathError;

/// Concrete, zero-`dyn` error enum for all `hpm-flow` graph and optimization operations.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FlowGraphError {
    /// Arena node or edge capacity exceeded `u32::MAX`.
    #[error("flow graph capacity exceeded u32::MAX")]
    CapacityExceeded,
    /// Out-of-bounds [`GraphIdx`] handle lookup.
    #[error("flow node index {0:?} out of bounds (len {1})")]
    InvalidNode(GraphIdx, usize),
    /// Dependency cycle detected during topological ordering (`E2003`).
    #[error("dependency cycle detected through {node_count} nodes: {cycle_path:?}")]
    CycleDetected {
        /// Total number of nodes participating in or blocked by cycles.
        node_count: usize,
        /// Minimal canonical strongly-connected cycle path (sorted smallest `GraphIdx` first).
        cycle_path: Vec<GraphIdx>,
    },
    /// Kernel topological rank certificate check failed (`hpm_kernel::verify_topo_order`).
    #[error("topological rank verification failed in hpm-kernel")]
    TopoVerificationFailed,
    /// Attempted to mutate, fuse, or reorder a node locked inside an approved Makina Merkle leaf.
    #[error("cannot mutate or reorder Makina-locked node {0:?}")]
    MakinaImmutableViolation(GraphIdx),
    /// Proposed flow rewrite failed `hpm_kernel::verify_flow_rewrite` conservation or fairness.
    #[error("rewrite witness rejected for {asset}: {reason}")]
    RewriteWitnessRejected {
        /// Affected asset.
        asset: AssetId,
        /// Structured rejection detail.
        reason: String,
    },
    /// Parallel wallet balance reservations exceeded observed balance (`E6005`).
    #[error(
        "insufficient balance reservation on {chain} for {owner} ({asset}): reserved {reserved}, available {available}"
    )]
    InsufficientBalanceReservation {
        /// Chain where deficit occurred.
        chain: Chain,
        /// Wallet owner.
        owner: Address,
        /// Reserved asset.
        asset: AssetId,
        /// Total reserved spend in smallest units.
        reserved: u128,
        /// Observed available balance in smallest units.
        available: u128,
    },
    /// Illegal availability epoch crossing (`E4007`).
    #[error("[{code}] invalid availability transition on node {node:?}: {detail}")]
    InvalidAvailability {
        /// Canonical diagnostic code (`E4007`).
        code: DiagCode,
        /// Offending node index.
        node: GraphIdx,
        /// Detailed reason.
        detail: String,
    },
    /// Invalid planner input or malformed specification.
    #[error("invalid flow planner input: {0}")]
    InvalidInput(String),
    /// Borrow-cap assertion failed lowered `HpmPostConditionGuard` verification (`M7`).
    #[error("borrow-cap guard verification failed for node {node:?}: {detail}")]
    BorrowCapGuardVerificationFailed {
        /// Borrow-cap assertion vertex index.
        node: GraphIdx,
        /// Actionable verification failure detail.
        detail: String,
    },
    /// Checked kernel math error.
    #[error("kernel math error: {0}")]
    Kernel(KernelMathError),
    /// Underlying domain validation error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
    /// Underlying execution-IR error.
    #[error("execution IR error: {0}")]
    Ir(#[from] IrError),
}

impl From<KernelMathError> for FlowGraphError {
    fn from(value: KernelMathError) -> Self {
        Self::Kernel(value)
    }
}

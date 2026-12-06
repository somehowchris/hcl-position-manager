#![doc = include_str!("../README.md")]

//! Terraform-style multi-position Flow DAG planner and 5-pass optimizer (`SPEC-02`).
//!
//! Zero first-party `dyn`, zero `unsafe`, zero panics/`unwrap`/`expect`/`as` casts, and flat
//! contiguous arena storage scaling smoothly to 250–500+ concurrent positions (`FLOW-001`):
//!
//! 1. **Pass 1 (`passes::pooling`)**: Snapshot read deduplication (with intervening-write safety
//!    check), exact-sum ERC-20 approval coalescing + USDT zero-first reset flagging, and shared
//!    gauge claim pooling.
//! 2. **Pass 2 (`passes::netting`)**: Intra-portfolio opposing-flow netting validated via
//!    [`hpm_kernel::verify_flow_rewrite`] ([`RewriteWitness`]) with strict **`FC-06`**
//!    entitlement, share-minimum, and reward-checkpoint preservation guards.
//! 3. **Pass 3 (`passes::swap_merge`)**: Unified multi-position swap consolidation with joint vs.
//!    isolated net-of-gas optimality and per-child minimum attribution gates.
//! 4. **Pass 4 (`passes::serialization`)**: Double-spend wallet reservation guard (`E6005`),
//!    lending health-factor ordering (`Repay`/`Deposit` before `Borrow`/`Withdraw`), approval
//!    ordering, conflicting resource write serialization, and [`hpm_kernel::verify_topo_order`].
//! 5. **Pass 5 (`passes::cross_chain`)**: Round-trip collapse, bidirectional bridge cancellation,
//!    same-direction bridge consolidation, and dual-strategy wave partitioning
//!    ([`hpm_domain::AsyncExecutionStrategy::ParallelPreAsync`] default with 5-precondition
//!    verification vs. [`hpm_domain::AsyncExecutionStrategy::SequentialSourceFirst`]).

pub mod dag;
pub mod diff;
pub mod error;
pub mod passes;
pub mod planner;
pub mod route_fill;

/// Canonical schema version emitted by the flow planner (`"1.0.0"`).
pub const FLOW_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

pub use dag::{
    AmountResolution, BorrowCapEnforcement, CheckpointInvarianceProof, CheckpointSensitivity,
    DesiredPositionSpec, EntitlementClass, FlowDagArena, FlowDirection, FlowGraphEdge,
    FlowNodePayload, FlowVertex, IntermediateYieldRequirement, MakinaLockStatus,
    ObservedPositionState, PositionChangeKind, PositionDiff, PreAsyncSafetyFlags,
    ReconciliationReport, mark_borrow_cap_enforced_by_guard, reconcile_positions,
};
pub use diff::{DiffSet, diff};
pub use error::FlowGraphError;
pub use passes::netting::{validate_rewrite_witness, validate_rewrite_witness_against_nodes};
pub use passes::residual::{
    BucketSupply, DustPolicy, IntentDemand, ResidualExtractInput, ResidualExtractionReport,
    SkippedDustResidual, SkippedSelfSwap, extract_residual_queries_from_arena,
    extract_residual_route_queries,
};
pub use passes::swap_merge::compute_strongest_child_aggregate_floor;
pub use passes::{
    BundleGuardRequirement, DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI,
    DEFAULT_WAVE0_TX_GAS_FEE_PER_NODE_WEI, FlowPlannerConfig, MAINNET_USDT_ADDRESS,
    OptimizationAccumulator, PinnedVaultRate, PlannedBundle, PreAsyncDecision, RewriteWitness,
    SwapConsolidation, SwapGroupFeeDelta, SwapGroupQuote, SwapMergePolicy, SwapQuoteProvenance,
    WaveAdmissionOutcome,
};
pub use planner::{
    FlowPlanOutput, FlowPlanner, VerifiedBundleAttestation, compute_plan_id,
    recompute_plan_output_approval_eligibility,
};
pub use route_fill::{
    FilledRouteRecord, RouteFillConfig, RouteFillPricing, RouteFillReport, fill_routed_queries,
};

//! Top-level [`FlowPlanner`] orchestrating DAG validation, branch failure isolation, all 5
//! deterministic optimization passes, and canonical `hpm_domain::PlanResponse` assembly.

use hpm_domain::{
    AsyncExecutionStrategy, CanonicalWriter, DependencyKind, DiagCode, Diagnostic,
    DiagnosticEnvelope, ExecutionDag, FlowEdge, FlowNode, FlowNodeKind, GraphIdx, NodeStateDto,
    PlanId, PlanResponse, SCHEMA_VERSION,
};

use crate::dag::FlowDagArena;
use crate::error::FlowGraphError;
use crate::passes::{
    FlowPlannerConfig, OptimizationAccumulator, PreAsyncDecision, RewriteWitness,
    SwapConsolidation, cross_chain::run_pass5_cross_chain, netting::run_pass2_netting,
    pooling::run_pass1_pooling, serialization::run_pass4_serialization,
    swap_merge::run_pass3_swap_merge,
};

/// Complete output emitted by [`FlowPlanner::plan`], pairing the exact `hpm_domain::PlanResponse`
/// wire DTO with verified optimization witnesses and internal arena state for `hpm-lowering`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowPlanOutput {
    /// Canonical JSON-serializable plan response (`schema_version = "1.0.0"`).
    pub response: PlanResponse,
    /// Optimized internal arena DAG retained for downstream backend lowering.
    pub arena: FlowDagArena,
    /// Verified canonical topological ordering across all arena vertices.
    pub topo_order: Vec<GraphIdx>,
    /// All kernel-verified Pass 2 & Pass 5 rewrite witnesses (`FLOW-002` / `FC-06`).
    pub rewrite_witnesses: Vec<RewriteWitness>,
    /// All Pass 3 swap consolidation attribution records.
    pub swap_consolidations: Vec<SwapConsolidation>,
    /// Per-destination-node wave placement audit decisions from Pass 5.
    pub pre_async_decisions: Vec<PreAsyncDecision>,
    /// Approvals requiring zero-first reset `(chain, token, spender)`.
    pub zero_reset_approvals: Vec<(
        hpm_domain::Chain,
        alloy_primitives::Address,
        alloy_primitives::Address,
    )>,
    /// Count of pooled shared gauge claims (Pass 1).
    pub pooled_claims_count: u32,
}

/// Multi-position Terraform-style Flow DAG planner and 5-pass optimizer.
#[derive(Clone, Debug)]
pub struct FlowPlanner {
    config: FlowPlannerConfig,
}

impl FlowPlanner {
    /// Creates a new [`FlowPlanner`] configured with `config`.
    #[must_use]
    pub const fn new(config: FlowPlannerConfig) -> Self {
        Self { config }
    }

    /// Borrows the active planner configuration.
    #[must_use]
    pub const fn config(&self) -> &FlowPlannerConfig {
        &self.config
    }

    /// Runs the full deterministic planning pipeline:
    /// 1. Initial acyclicity verification (`topo_order_verified`, returning `E2003` cycle path on cycle);
    /// 2. Zero-clone branch failure isolation (`Failed` -> descendants `Blocked`, siblings `Ready`);
    /// 3. Pass 1: Read, ERC-20 Approval & Shared Gauge Claim Pooling;
    /// 4. Pass 2: Intra-Portfolio Opposing-Flow Netting (`RewriteWitness` + `FC-06` guard);
    /// 5. Pass 3: Unified Multi-Position Swap Consolidation (optimality + child-min gate);
    /// 6. Pass 4: Intra-Batch Race & Health-Factor Serialization (`E6005` + `verify_topo_order`);
    /// 7. Pass 5: Cross-Chain Minimum-Movement & Dual-Strategy Async Splitting;
    /// 8. Content-addressed [`PlanId`] hashing and canonical [`PlanResponse`] assembly.
    ///
    /// # Errors
    ///
    /// Returns [`FlowGraphError`] on dependency cycles, invalid node handles, or arithmetic overflow.
    pub fn plan(
        &self,
        mut arena: FlowDagArena,
        initial_diagnostics: Vec<Diagnostic>,
    ) -> Result<FlowPlanOutput, FlowGraphError> {
        let _span = tracing::debug_span!(
            "hpm_flow.plan",
            nodes = arena.node_count(),
            edges = arena.edge_count(),
            strategy = ?self.config.async_strategy,
        )
        .entered();

        // Step 0: Deduplicate edges, verify input acyclicity, and isolate any pre-failed branches.
        arena.deduplicate_edges();
        let _ = arena.topo_order_verified()?;
        let _blocked = arena.propagate_branch_failures();

        let mut acc = OptimizationAccumulator {
            diagnostics: initial_diagnostics,
            ..OptimizationAccumulator::default()
        };

        // Pass 1: Read, Approval & Claim Pooling
        run_pass1_pooling(&mut arena, &self.config, &mut acc)?;

        // Pass 2: Opposing-Flow Netting (Creusot RewriteWitness + FC-06)
        run_pass2_netting(&mut arena, &self.config, &mut acc)?;

        // Pass 3: Unified Multi-Position Swap Consolidation
        run_pass3_swap_merge(&mut arena, &self.config, &mut acc)?;

        // Pass 4: Intra-Batch Race & Health-Factor Serialization (verified via hpm-kernel)
        let _ = run_pass4_serialization(&mut arena, &self.config, &mut acc)?;

        // Pass 5: Cross-Chain Minimum-Movement & Async Boundary Splitting
        let topo_order = run_pass5_cross_chain(&mut arena, &self.config, &mut acc)?;

        // If any node failed directly (e.g. E6001 unavailable oracle) without an error diagnostic,
        // ensure a blocking diagnostic exists so can_approve is strictly false.
        let any_failed_or_blocked = arena
            .vertices()
            .iter()
            .any(|v| matches!(v.state, NodeStateDto::Failed | NodeStateDto::Blocked));

        let mut diag_envelope = DiagnosticEnvelope::new();
        for d in acc.diagnostics.iter().cloned() {
            diag_envelope.push(d);
        }
        if any_failed_or_blocked && !diag_envelope.has_errors() {
            diag_envelope.push(Diagnostic::new(
                DiagCode::E6001,
                "one or more mandatory position branches failed during observation or planning",
            ));
        }
        diag_envelope.sort_canonical();

        let nodes: Vec<FlowNode> = arena
            .vertices()
            .iter()
            .map(crate::dag::FlowVertex::to_dto)
            .collect();
        let edges: Vec<FlowEdge> = arena
            .edges()
            .iter()
            .map(crate::dag::FlowGraphEdge::to_dto)
            .collect();
        let optimization_summary = acc.to_summary();

        let dag = ExecutionDag {
            nodes,
            edges,
            atomic_bundles: acc.atomic_bundles,
            async_boundaries: acc.async_boundaries,
        };

        let plan_id = compute_plan_id(
            self.config.async_strategy,
            self.config.base_currency,
            &dag,
            &optimization_summary,
        );
        let can_approve = !diag_envelope.has_errors() && !any_failed_or_blocked;

        let response = PlanResponse {
            schema_version: SCHEMA_VERSION.to_owned(),
            plan_id,
            async_strategy: self.config.async_strategy,
            base_currency: self.config.base_currency,
            dag,
            optimization_summary,
            simulations: Vec::new(),
            diagnostics: diag_envelope,
            can_approve,
        };

        Ok(FlowPlanOutput {
            response,
            arena,
            topo_order,
            rewrite_witnesses: acc.rewrite_witnesses,
            swap_consolidations: acc.swap_consolidations,
            pre_async_decisions: acc.pre_async_decisions,
            zero_reset_approvals: acc.zero_reset_approvals,
            pooled_claims_count: acc.pooled_claims_count,
        })
    }
}

/// Computes a deterministic, content-addressed BLAKE3 [`PlanId`] excluding cosmetic source spans.
#[must_use]
pub fn compute_plan_id(
    strategy: AsyncExecutionStrategy,
    base_currency: hpm_domain::AssetId,
    dag: &ExecutionDag,
    summary: &hpm_domain::OptimizationSummary,
) -> PlanId {
    let mut w = CanonicalWriter::new("hpm.dev/v1/execution-plan");
    w.write_str(SCHEMA_VERSION)
        .write_u8(match strategy {
            AsyncExecutionStrategy::ParallelPreAsync => 0,
            AsyncExecutionStrategy::SequentialSourceFirst => 1,
        })
        .write_str(&base_currency.to_string());

    w.write_u32(u32::try_from(dag.nodes.len()).unwrap_or(u32::MAX));
    for node in &dag.nodes {
        w.write_u32(node.idx.0)
            .write_str(&node.label)
            .write_u8(flow_node_kind_tag(node.kind))
            .write_u8(node_state_tag(node.state))
            .write_u64(node.chain.chain_id().0)
            .write_u16(node.wave)
            .write_u32(node.bundle_id.unwrap_or(u32::MAX));
    }

    w.write_u32(u32::try_from(dag.edges.len()).unwrap_or(u32::MAX));
    for edge in &dag.edges {
        w.write_u32(edge.from.0)
            .write_u32(edge.to.0)
            .write_u8(dep_kind_tag(edge.kind));
        if let Some(amt) = &edge.amount_raw {
            w.write_u8(1).write_str(amt);
        } else {
            w.write_u8(0);
        }
    }

    w.write_u32(u32::try_from(dag.atomic_bundles.len()).unwrap_or(u32::MAX));
    for bundle in &dag.atomic_bundles {
        w.write_u32(bundle.bundle_id)
            .write_u16(bundle.wave)
            .write_u64(bundle.chain.chain_id().0)
            .write_b256(bundle.execution_id);
    }

    w.write_u32(u32::try_from(dag.async_boundaries.len()).unwrap_or(u32::MAX));
    for b in &dag.async_boundaries {
        w.write_u32(b.boundary_id)
            .write_u16(b.from_wave)
            .write_u16(b.to_wave)
            .write_u64(b.source_chain.chain_id().0)
            .write_u64(b.dest_chain.chain_id().0)
            .write_str(&b.bridge_protocol);
    }

    w.write_u32(summary.pooled_reads_count)
        .write_u32(summary.coalesced_approvals_count)
        .write_u32(summary.merged_swap_groups)
        .write_u32(summary.eliminated_bridges_count)
        .write_u64(summary.estimated_gas_saved_units)
        .write_str(&summary.estimated_slippage_saved_base_raw);

    PlanId(w.finalize())
}

const fn flow_node_kind_tag(kind: FlowNodeKind) -> u8 {
    match kind {
        FlowNodeKind::CompilePure => 0,
        FlowNodeKind::OffchainRead => 1,
        FlowNodeKind::ConvexSwap => 2,
        FlowNodeKind::ExternalQuote => 3,
        FlowNodeKind::Deposit => 4,
        FlowNodeKind::Update => 5,
        FlowNodeKind::Withdraw => 6,
        FlowNodeKind::Claim => 7,
        FlowNodeKind::Borrow => 8,
        FlowNodeKind::Repay => 9,
        FlowNodeKind::Bridge => 10,
        FlowNodeKind::Assert => 11,
    }
}

const fn node_state_tag(state: NodeStateDto) -> u8 {
    match state {
        NodeStateDto::Ready => 0,
        NodeStateDto::OptimizedAway => 1,
        NodeStateDto::Blocked => 2,
        NodeStateDto::Failed => 3,
    }
}

const fn dep_kind_tag(kind: DependencyKind) -> u8 {
    match kind {
        DependencyKind::TokenFlow => 0,
        DependencyKind::RuntimeBinding => 1,
        DependencyKind::ResourceOrder => 2,
        DependencyKind::AsyncBridgeArrival => 3,
        DependencyKind::SnapshotGuard => 4,
    }
}

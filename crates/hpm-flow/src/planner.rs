//! Top-level [`FlowPlanner`] orchestrating DAG validation, branch failure isolation, all 5
//! deterministic optimization passes, and canonical `hpm_domain::PlanResponse` assembly.

use std::collections::BTreeSet;

use alloy_primitives::B256;
use hpm_domain::{
    AsyncExecutionStrategy, BlockRef, CanonicalWriter, DependencyKind, DiagCode, Diagnostic,
    DiagnosticEnvelope, ExecutionDag, ExecutionId, FlowEdge, FlowNode, FlowNodeKind, GraphIdx,
    NodeStateDto, PlanId, PlanResponse, SCHEMA_VERSION, SimulationCertificate,
};

use crate::dag::{AmountResolution, BorrowCapEnforcement, FlowDagArena, FlowNodePayload};
use crate::error::FlowGraphError;
use crate::passes::{
    FlowPlannerConfig, OptimizationAccumulator, PreAsyncDecision, RewriteWitness,
    SwapConsolidation,
    cross_chain::{compute_pre_lowering_bundle_digest, run_pass5_cross_chain},
    netting::run_pass2_netting,
    pooling::run_pass1_pooling,
    serialization::run_pass4_serialization,
    swap_merge::run_pass3_swap_merge,
};

/// Complete output emitted by [`FlowPlanner::plan`], pairing the exact `hpm_domain::PlanResponse`
/// wire DTO with verified optimization witnesses and internal arena state for `hpm-lowering`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowPlanOutput {
    /// Canonical JSON-serializable plan response (`schema_version = "1.0.0"`).
    ///
    /// Note (`FC-07` / `FC-10`): `response.can_approve` remains `false` whenever any active
    /// `AtomicBundle` lacks a passing simulation certificate in `response.simulations`, any bridge
    /// amount is unresolved, or any `wave >= 1` bundle lacks a matching `AsyncBoundary` record!
    pub response: PlanResponse,
    /// `true` iff planning succeeded with zero error diagnostics, zero unresolved bridge amounts,
    /// and complete `AsyncBoundary` coverage, making the plan ready for lowering & REVM simulation.
    pub ready_for_simulation: bool,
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
    /// 3. Pass 1: Read, ERC-20 Approval & Shared Gauge Claim Pooling (cycle-safe contractions);
    /// 4. Pass 2: Intra-Portfolio Opposing-Flow Netting (kernel-verified `RewriteWitness` + `FC-06`);
    /// 5. Pass 3: Unified Multi-Position Swap Consolidation (pinned quote + strongest-child floor);
    /// 6. Pass 4: Intra-Batch Race & Health-Factor Serialization (`E6005` + topological-rank chain);
    /// 7. Pass 5: Cross-Chain Minimum-Movement & Dual-Strategy Async Splitting (`FC-07`);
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

        // Pass 2: Opposing-Flow Netting (Kernel-verified RewriteWitness + FC-06)
        run_pass2_netting(&mut arena, &self.config, &mut acc)?;

        // Pass 3: Unified Multi-Position Swap Consolidation
        run_pass3_swap_merge(&mut arena, &self.config, &mut acc)?;

        // Pass 4: Intra-Batch Race & Health-Factor Serialization (verified via hpm-kernel)
        let _ = run_pass4_serialization(&mut arena, &self.config, &mut acc)?;

        // Pass 5: Cross-Chain Minimum-Movement & Async Boundary Splitting
        let topo_order = run_pass5_cross_chain(&mut arena, &self.config, &mut acc)?;

        let (diag_envelope, ready_for_simulation) = build_plan_diagnostics(&arena, &acc);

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

        // Fail-closed: `can_approve` MUST remain false while any executable bundle lacks a
        // verified passing REVM simulation certificate (only read-only/empty plans with 0 bundles
        // have no certificates to wait on).
        let can_approve = ready_for_simulation && dag.atomic_bundles.is_empty();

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
            ready_for_simulation,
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

fn build_plan_diagnostics(
    arena: &FlowDagArena,
    acc: &OptimizationAccumulator,
) -> (DiagnosticEnvelope, bool) {
    let any_failed_or_blocked = arena
        .vertices()
        .iter()
        .any(|v| matches!(v.state, NodeStateDto::Failed | NodeStateDto::Blocked));
    let any_unresolved_bridge = arena.vertices().iter().any(|v| {
        v.is_active()
            && matches!(
                v.payload,
                FlowNodePayload::BridgeLeg {
                    amount_resolution: AmountResolution::Unresolved,
                    ..
                }
            )
    });

    let mut diag_envelope = DiagnosticEnvelope::new();
    for d in acc.diagnostics.iter().cloned() {
        diag_envelope.push(d);
    }

    // M7: Any unresolved symbolic `assert_borrow_cap` node MUST block simulation & approval
    // until lowered into an on-chain HpmPostConditionGuard `DebtTokenCapCheck`!
    let mut any_unenforced_borrow_cap = false;
    for vertex in arena.vertices() {
        if vertex.is_active()
            && matches!(
                vertex.payload,
                FlowNodePayload::BorrowCapAssertion {
                    enforcement: BorrowCapEnforcement::PendingOnchainGuard,
                    ..
                }
            )
        {
            any_unenforced_borrow_cap = true;
            diag_envelope.push(Diagnostic::new(
                DiagCode::E5002,
                format!(
                    "symbolic borrow-cap assertion `{}` must be lowered into an on-chain HpmPostConditionGuard DebtTokenCapCheck before simulation or approval (M7)",
                    vertex.label
                ),
            ));
        }
    }

    if any_failed_or_blocked && !diag_envelope.has_errors() {
        diag_envelope.push(Diagnostic::new(
            DiagCode::E6001,
            "one or more mandatory position branches failed during observation or planning",
        ));
    }

    let known_boundaries: BTreeSet<u32> =
        acc.async_boundaries.iter().map(|b| b.boundary_id).collect();
    let missing_boundary_for_post_async = acc.atomic_bundles.iter().any(|b| {
        b.wave >= 1
            && (b.required_boundaries.is_empty()
                || b.required_boundaries
                    .iter()
                    .any(|req| !known_boundaries.contains(&req.0)))
    });
    if missing_boundary_for_post_async {
        diag_envelope.push(Diagnostic::new(
            DiagCode::E4007,
            "post-async bundle (wave >= 1) lacks a matching AsyncBoundary producer record (FC-07)",
        ));
    }
    diag_envelope.sort_canonical();

    let ready_for_simulation = !diag_envelope.has_errors()
        && !any_failed_or_blocked
        && !any_unresolved_bridge
        && !any_unenforced_borrow_cap
        && !acc.used_unquoted_swap_estimate
        && !missing_boundary_for_post_async;
    (diag_envelope, ready_for_simulation)
}

/// Externally authenticated lowered-bundle and REVM simulation binding required before a planned
/// [`hpm_domain::AtomicBundle`] may transition `PlanResponse::can_approve` to `true` (`FC-01`/`FC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBundleAttestation {
    /// Planned bundle identifier in `PlanResponse::dag.atomic_bundles`.
    pub bundle_id: u32,
    /// Concrete post-lowering [`ExecutionId`] sealed by `hpm-lowering` (NEVER a pre-lowering digest).
    pub lowered_execution_id: ExecutionId,
    /// Concrete non-zero post-lowering `calldata_hash` sealed by `hpm-lowering`.
    pub lowered_calldata_hash: B256,
    /// Externally supplied expected REVM simulation certificate approval digest (NEVER sourced
    /// self-referentially from `certificate.approval_digest`).
    pub expected_approval_digest: B256,
    /// Pinned snapshot block reference against which REVM simulation ran.
    pub block_ref: BlockRef,
    /// Canonical hash of the governing `RiskMandate`.
    pub mandate_hash: B256,
    /// Expiration timestamp in Unix seconds committed in both lowered bundle and certificate.
    pub expires_at_unix_secs: u64,
    /// Cryptographically bound REVM simulation certificate for `lowered_execution_id`.
    pub certificate: SimulationCertificate,
}

/// Recomputes `response.can_approve` fail-closed after concrete lowering and local REVM simulation.
///
/// Sets `can_approve = true` ONLY when:
/// 1. Zero error diagnostics exist and zero nodes are `Failed` or `Blocked`;
/// 2. Every `wave >= 1` bundle has explicit `required_boundaries` present in `async_boundaries`;
/// 3. Every active [`hpm_domain::AtomicBundle`] has been concretely lowered (non-zero
///    `calldata_hash` and `execution_id` strictly distinct from the pre-lowering planned digest);
/// 4. Every active bundle has a matching `passed == true` [`hpm_domain::BundleSimulationRef`] AND
///    a matching [`VerifiedBundleAttestation`] whose `certificate` passes
///    `verify_against_metadata` against the externally supplied `lowered_execution_id`,
///    `expected_approval_digest`, `block_ref`, `mandate_hash`, and unexpired `expires_at_unix_secs`.
pub fn recompute_plan_approval_eligibility(
    response: &mut PlanResponse,
    attestations: &[VerifiedBundleAttestation],
    now_secs: u64,
) -> bool {
    if response.diagnostics.has_errors() {
        response.can_approve = false;
        return false;
    }
    if response
        .dag
        .nodes
        .iter()
        .any(|n| matches!(n.state, NodeStateDto::Failed | NodeStateDto::Blocked))
    {
        response.can_approve = false;
        return false;
    }
    let known_boundaries: BTreeSet<u32> = response
        .dag
        .async_boundaries
        .iter()
        .map(|b| b.boundary_id)
        .collect();
    for bundle in &response.dag.atomic_bundles {
        let pre_lowering_digest = compute_pre_lowering_bundle_digest(
            bundle.bundle_id,
            bundle.wave,
            bundle.chain,
            bundle.target,
            bundle.sender,
            bundle.executor,
            &bundle.node_indices,
            &bundle.required_boundaries,
        );
        if bundle.execution_id.is_zero()
            || bundle.calldata_hash.is_zero()
            || bundle.execution_id == pre_lowering_digest
        {
            response.can_approve = false;
            return false;
        }
        if bundle.wave >= 1
            && (bundle.required_boundaries.is_empty()
                || bundle
                    .required_boundaries
                    .iter()
                    .any(|req| !known_boundaries.contains(&req.0)))
        {
            response.can_approve = false;
            return false;
        }
        let has_passing_sim = response.simulations.iter().any(|sim| {
            sim.bundle_id == bundle.bundle_id
                && sim.execution_id == bundle.execution_id
                && sim.passed
        });
        if !has_passing_sim {
            response.can_approve = false;
            return false;
        }
        let has_valid_attestation = attestations.iter().any(|att| {
            att.bundle_id == bundle.bundle_id
                && !att.lowered_execution_id.0.is_zero()
                && att.lowered_execution_id.0 == bundle.execution_id
                && att.lowered_execution_id.0 != pre_lowering_digest
                && !att.lowered_calldata_hash.is_zero()
                && att.lowered_calldata_hash == bundle.calldata_hash
                && !att.expected_approval_digest.is_zero()
                && att.block_ref.chain == bundle.chain
                && !att.mandate_hash.is_zero()
                && now_secs <= att.expires_at_unix_secs
                && att.certificate.verify_against_metadata(
                    att.lowered_execution_id.0,
                    att.expected_approval_digest,
                    att.block_ref,
                    att.mandate_hash,
                    att.expires_at_unix_secs,
                )
        });
        if !has_valid_attestation {
            response.can_approve = false;
            return false;
        }
    }
    response.can_approve = true;
    true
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
            .write_b256(bundle.execution_id)
            .write_u32(u32::try_from(bundle.required_boundaries.len()).unwrap_or(u32::MAX));
        for b_id in &bundle.required_boundaries {
            w.write_u32(b_id.0);
        }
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

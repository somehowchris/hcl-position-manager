//! Top-level [`FlowPlanner`] orchestrating DAG validation, branch failure isolation, all 5
//! deterministic optimization passes, and canonical `hpm_domain::PlanResponse` assembly.

use std::collections::BTreeSet;

use alloy_primitives::B256;
use hpm_domain::{
    AsyncExecutionStrategy, BoundaryId, CanonicalWriter, DependencyKind, DiagCode, Diagnostic,
    DiagnosticEnvelope, ExecutionDag, FlowEdge, FlowNode, FlowNodeKind, GraphIdx, NodeStateDto,
    PlanId, PlanResponse, ProgramId, SCHEMA_VERSION, SimulationCertificate,
};
use hpm_execution_ir::LoweredBundle;

use crate::dag::{AmountResolution, BorrowCapEnforcement, FlowDagArena, FlowNodePayload};
use crate::error::FlowGraphError;
use crate::passes::{
    BundleGuardRequirement, FlowPlannerConfig, OptimizationAccumulator, PlannedBundle,
    PreAsyncDecision, RewriteWitness, SwapConsolidation, TopologyChange,
    cross_chain::{compute_pre_lowering_bundle_digest, run_pass5_cross_chain_with_topo},
    netting::run_pass2_netting_tracked,
    pooling::run_pass1_pooling_tracked,
    serialization::run_pass4_serialization_with_topo,
    swap_merge::run_pass3_swap_merge_with_topo,
    write_asset_id,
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
    /// Canonical [`ProgramId`] binding this planned DAG to its source `ProgramIr` (propagated from
    /// [`FlowDagArena::from_program_ir`] or deterministically hashed from the input arena when
    /// constructed synthetically, enforced fail-closed against every [`LoweredBundle::program_id`]).
    pub program_id: ProgramId,
    /// `true` iff planning succeeded with zero error diagnostics, zero unresolved bridge amounts,
    /// and complete `AsyncBoundary` coverage, making the plan ready for lowering & REVM simulation.
    pub ready_for_simulation: bool,
    /// Optimized internal arena DAG retained for downstream backend lowering.
    pub arena: FlowDagArena,
    /// Verified canonical topological ordering across all arena vertices.
    pub topo_order: Vec<GraphIdx>,
    /// Planned bundles carrying propagated `M7` required guard constraints alongside `FC-07` boundaries.
    pub planned_bundles: Vec<PlannedBundle>,
    /// Flattened `M7` required guard constraints across all planned bundles.
    pub required_bundle_guards: Vec<BundleGuardRequirement>,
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

        // Step 0: Deduplicate edges, bind source ProgramId before passes mutate the arena,
        // verify input acyclicity, and isolate any pre-failed branches.
        arena.deduplicate_edges();
        let program_id = arena
            .program_id()
            .unwrap_or_else(|| compute_arena_program_id(&arena));
        arena.set_program_id(program_id);
        let mut cached_topo = Some(arena.topo_order_verified()?);
        let _blocked = arena.propagate_branch_failures();

        let mut acc = OptimizationAccumulator {
            diagnostics: initial_diagnostics,
            ..OptimizationAccumulator::default()
        };

        // Pass 1: Read, Approval & Claim Pooling
        if run_pass1_pooling_tracked(&mut arena, &self.config, &mut acc)? == TopologyChange::Mutated
        {
            cached_topo = None;
        }

        // Pass 2: Opposing-Flow Netting (Kernel-verified RewriteWitness + FC-06)
        if run_pass2_netting_tracked(&mut arena, &self.config, &mut acc)? == TopologyChange::Mutated
        {
            cached_topo = None;
        }

        // Pass 3: Unified Multi-Position Swap Consolidation
        run_pass3_swap_merge_with_topo(&mut arena, &self.config, &mut acc, &mut cached_topo)?;

        // Pass 4: Intra-Batch Race & Health-Factor Serialization (verified via hpm-kernel)
        run_pass4_serialization_with_topo(&mut arena, &self.config, &mut acc, &mut cached_topo)?;

        // Pass 5: Cross-Chain Minimum-Movement & Async Boundary Splitting
        let topo_order =
            run_pass5_cross_chain_with_topo(&mut arena, &self.config, &mut acc, &mut cached_topo)?;

        let (diag_envelope, ready_for_simulation) = build_plan_diagnostics(&arena, &mut acc);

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
        let optimization_summary = acc.take_summary();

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
            program_id,
            ready_for_simulation,
            arena,
            topo_order,
            planned_bundles: acc.planned_bundles,
            required_bundle_guards: acc.required_bundle_guards,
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
    acc: &mut OptimizationAccumulator,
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
    for d in core::mem::take(&mut acc.diagnostics) {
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

/// Externally authenticated concrete [`LoweredBundle`] + local REVM [`SimulationCertificate`]
/// attestation required before `PlanResponse::can_approve` may become `true` (`B2`/`FC-01`/`FC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedBundleAttestation<'a> {
    /// Actual concrete lowered execution bundle sealed by `hpm-lowering` and simulated by `hpm-sim`.
    ///
    /// [`recompute_plan_output_approval_eligibility`] recomputes `compute_execution_id()`,
    /// `calldata_hash()`, and `validate_sealed_invariants()` directly from `lowered_bundle`, and
    /// verifies `lowered_bundle.program_id == output.program_id` — NEVER trusting caller-supplied
    /// digest fields!
    pub lowered_bundle: &'a LoweredBundle,
    /// Externally supplied expected REVM simulation certificate approval digest (held or computed
    /// outside `certificate`, NEVER sourced self-referentially from `certificate.approval_digest`).
    pub expected_approval_digest: B256,
    /// Cryptographically bound REVM simulation certificate issued for `lowered_bundle`.
    pub certificate: &'a SimulationCertificate,
}

fn boundaries_match(lhs: &[BoundaryId], rhs: &[BoundaryId]) -> bool {
    let mut a: Vec<BoundaryId> = lhs.to_vec();
    a.sort_unstable();
    a.dedup();
    let mut b: Vec<BoundaryId> = rhs.to_vec();
    b.sort_unstable();
    b.dedup();
    a == b
}

fn verify_single_bundle_attestation(
    bundle: &hpm_domain::AtomicBundle,
    expected_program_id: ProgramId,
    known_boundaries: &BTreeSet<u32>,
    required_guards: &[BundleGuardRequirement],
    simulations: &[hpm_domain::BundleSimulationRef],
    attestations: &[VerifiedBundleAttestation<'_>],
    now_secs: u64,
) -> bool {
    let pre_lowering_digest = compute_pre_lowering_bundle_digest(
        expected_program_id,
        bundle.bundle_id,
        bundle.wave,
        bundle.chain,
        bundle.target,
        bundle.sender,
        bundle.executor,
        &bundle.node_indices,
        &bundle.required_boundaries,
    );
    if expected_program_id.0.is_zero()
        || bundle.execution_id.is_zero()
        || bundle.calldata_hash.is_zero()
        || bundle.execution_id == pre_lowering_digest
    {
        return false;
    }
    if bundle.wave >= 1
        && (bundle.required_boundaries.is_empty()
            || bundle
                .required_boundaries
                .iter()
                .any(|req| !known_boundaries.contains(&req.0)))
    {
        return false;
    }

    let mut matched_att: Option<&VerifiedBundleAttestation<'_>> = None;
    for att in attestations {
        if att.lowered_bundle.bundle_id == bundle.bundle_id {
            if matched_att.is_some() {
                return false;
            }
            matched_att = Some(att);
        }
    }
    let Some(att) = matched_att else {
        return false;
    };
    let lb = att.lowered_bundle;
    if lb.program_id != expected_program_id || lb.validate_sealed_invariants().is_err() {
        return false;
    }
    let exec_id = lb.compute_execution_id();
    let calldata_hash = lb.calldata_hash();
    if exec_id.0.is_zero()
        || calldata_hash.is_zero()
        || exec_id.0 == pre_lowering_digest
        || bundle.execution_id != exec_id.0
        || bundle.calldata_hash != calldata_hash
    {
        return false;
    }
    if lb.wave != bundle.wave
        || lb.chain != bundle.chain
        || lb.target != bundle.target
        || lb.sender != bundle.sender
        || lb.executor != bundle.executor
        || lb.block_ref.chain != bundle.chain
        || lb.mandate_hash.is_zero()
        || now_secs > lb.expires_at_unix_secs
        || !boundaries_match(&bundle.required_boundaries, &lb.required_boundaries)
    {
        return false;
    }

    // M7: Every verified borrow-cap guard requirement propagated onto this bundle MUST match the
    // actual executing `lowered_bundle.postcondition_commitment` `(guard_address, checks_digest)`!
    for req_guard in required_guards
        .iter()
        .filter(|g| g.bundle_id == bundle.bundle_id)
    {
        let Some(pc) = &lb.postcondition_commitment else {
            return false;
        };
        if pc.guard_address != req_guard.guard_address
            || pc.checks_digest != req_guard.checks_digest
            || pc.health_check_count == 0
        {
            return false;
        }
    }

    let expected_exec_id = exec_id.0;
    let has_passing_sim = simulations.iter().any(|sim| {
        sim.bundle_id == bundle.bundle_id && sim.execution_id == expected_exec_id && sim.passed
    });
    if !has_passing_sim || att.expected_approval_digest.is_zero() {
        return false;
    }

    att.certificate.verify_against_metadata(
        exec_id.0,
        att.expected_approval_digest,
        lb.block_ref,
        lb.mandate_hash,
        lb.expires_at_unix_secs,
    )
}

/// Internal fail-closed approval recomputation helper invoked exclusively by
/// [`recompute_plan_output_approval_eligibility`] (`B2` / `M7` / `FC-01` / `FC-07`).
///
/// Kept `pub(crate)` so external callers can NEVER bypass `output.required_bundle_guards`,
/// `output.arena` borrow-cap assertions, or `output.program_id` binding by passing empty slices.
pub(crate) fn recompute_plan_approval_eligibility(
    response: &mut PlanResponse,
    expected_program_id: ProgramId,
    required_guards: &[BundleGuardRequirement],
    attestations: &[VerifiedBundleAttestation<'_>],
    now_secs: u64,
) -> bool {
    if expected_program_id.0.is_zero()
        || response.diagnostics.has_errors()
        || response
            .dag
            .nodes
            .iter()
            .any(|n| matches!(n.state, NodeStateDto::Failed | NodeStateDto::Blocked))
    {
        response.can_approve = false;
        return false;
    }
    let known_bundles: BTreeSet<u32> = response
        .dag
        .atomic_bundles
        .iter()
        .map(|b| b.bundle_id)
        .collect();
    if required_guards
        .iter()
        .any(|g| !known_bundles.contains(&g.bundle_id))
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
        if !verify_single_bundle_attestation(
            bundle,
            expected_program_id,
            &known_boundaries,
            required_guards,
            &response.simulations,
            attestations,
            now_secs,
        ) {
            response.can_approve = false;
            return false;
        }
    }
    response.can_approve = true;
    true
}

/// Recomputes `output.response.can_approve` fail-closed directly over a [`FlowPlanOutput`].
///
/// Enforces live `output.arena` borrow-cap assertions (`M7`), `output.program_id` parity against
/// every [`LoweredBundle::program_id`], and concrete [`VerifiedBundleAttestation`] bindings (`B2`).
pub fn recompute_plan_output_approval_eligibility(
    output: &mut FlowPlanOutput,
    attestations: &[VerifiedBundleAttestation<'_>],
    now_secs: u64,
) -> bool {
    let mut merged_guards: BTreeSet<BundleGuardRequirement> =
        output.required_bundle_guards.iter().copied().collect();
    for pb in &output.planned_bundles {
        for &g in &pb.required_guards {
            merged_guards.insert(g);
        }
    }
    for v in output.arena.vertices() {
        if !v.is_active() {
            continue;
        }
        match v.payload {
            FlowNodePayload::BorrowCapAssertion {
                enforcement: BorrowCapEnforcement::PendingOnchainGuard,
                ..
            } => {
                output.response.can_approve = false;
                return false;
            }
            FlowNodePayload::BorrowCapAssertion {
                enforcement:
                    BorrowCapEnforcement::EnforcedByGuard {
                        guard_address,
                        checks_digest,
                        debt_token,
                        account,
                        max_debt_raw,
                    },
                ..
            } => {
                let Some(bundle_id) = v.bundle_id else {
                    output.response.can_approve = false;
                    return false;
                };
                merged_guards.insert(BundleGuardRequirement {
                    bundle_id,
                    guard_address,
                    checks_digest,
                    debt_token,
                    account,
                    max_debt_raw,
                });
            }
            _ => {}
        }
    }
    let guards: Vec<BundleGuardRequirement> = merged_guards.into_iter().collect();
    recompute_plan_approval_eligibility(
        &mut output.response,
        output.program_id,
        &guards,
        attestations,
        now_secs,
    )
}

fn compute_arena_program_id(arena: &FlowDagArena) -> ProgramId {
    let mut w = CanonicalWriter::new("hpm.dev/v1/flow-arena-program");
    w.write_u32(u32::try_from(arena.node_count()).unwrap_or(u32::MAX));
    for v in arena.vertices() {
        w.write_u32(v.idx.0)
            .write_str(&v.label)
            .write_u8(flow_node_kind_tag(v.kind))
            .write_u64(v.chain.chain_id().0)
            .write_bytes(v.sender.as_slice())
            .write_bytes(v.executor.as_slice());
        if let Some(pid) = v.pool_id {
            w.write_u8(1).write_b256(pid);
        } else {
            w.write_u8(0);
        }
        if let Some(min_out) = &v.min_amount_out {
            w.write_u8(1);
            write_asset_id(&mut w, min_out.asset);
            w.write_str(&min_out.amount_raw);
        } else {
            w.write_u8(0);
        }
        match &v.payload {
            FlowNodePayload::LendingAction { market, .. } => {
                w.write_u8(1).write_b256(*market);
            }
            FlowNodePayload::SwapLeg {
                min_amount_out,
                exact_min_amount_out,
                max_slippage_bps,
                ..
            } => {
                w.write_u8(2)
                    .write_u32(*max_slippage_bps)
                    .write_bytes(&min_amount_out.to_be_bytes());
                if let Some(exact) = exact_min_amount_out {
                    w.write_u8(1).write_bytes(&exact.to_be_bytes::<32>());
                } else {
                    w.write_u8(0);
                }
            }
            FlowNodePayload::PositionUpdate {
                protocol,
                target,
                pool_id,
            } => {
                w.write_u8(3)
                    .write_str(protocol.tag())
                    .write_bytes(target.as_slice());
                if let Some(pid) = pool_id {
                    w.write_u8(1).write_b256(*pid);
                } else {
                    w.write_u8(0);
                }
            }
            _ => {
                w.write_u8(0);
            }
        }
    }
    w.write_u32(u32::try_from(arena.edge_count()).unwrap_or(u32::MAX));
    for e in arena.edges() {
        w.write_u32(e.from.0)
            .write_u32(e.to.0)
            .write_u8(dep_kind_tag(e.kind));
    }
    ProgramId(w.finalize())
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
    w.write_str(SCHEMA_VERSION).write_u8(match strategy {
        AsyncExecutionStrategy::ParallelPreAsync => 0,
        AsyncExecutionStrategy::SequentialSourceFirst => 1,
    });
    write_asset_id(&mut w, base_currency);

    w.write_u32(u32::try_from(dag.nodes.len()).unwrap_or(u32::MAX));
    for node in &dag.nodes {
        w.write_u32(node.idx.0)
            .write_str(&node.label)
            .write_u8(flow_node_kind_tag(node.kind))
            .write_u8(node_state_tag(node.state))
            .write_u64(node.chain.chain_id().0)
            .write_u16(node.wave)
            .write_u32(node.bundle_id.unwrap_or(u32::MAX));
        if let Some(pid) = node.pool_id {
            w.write_u8(1).write_b256(pid);
        } else {
            w.write_u8(0);
        }
        if let Some(min_out) = &node.min_amount_out {
            w.write_u8(1);
            write_asset_id(&mut w, min_out.asset);
            w.write_str(&min_out.amount_raw);
        } else {
            w.write_u8(0);
        }
        w.write_u32(u32::try_from(node.token_out.len()).unwrap_or(u32::MAX));
        for tok in &node.token_out {
            write_asset_id(&mut w, tok.asset);
            w.write_str(&tok.amount_raw);
        }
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

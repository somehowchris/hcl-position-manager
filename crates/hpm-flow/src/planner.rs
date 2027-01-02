//! Top-level [`FlowPlanner`] orchestrating DAG validation, branch failure isolation, all 5
//! deterministic optimization passes, and canonical `hpm_domain::PlanResponse` assembly.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use alloy_primitives::B256;
use hpm_domain::{
    AsyncExecutionStrategy, BoundaryId, CanonicalWriter, DependencyKind, DiagCode, Diagnostic,
    DiagnosticEnvelope, ExecutionDag, FlowEdge, FlowNode, FlowNodeKind, GraphIdx, NodeStateDto,
    PlanId, PlanResponse, ProgramId, SCHEMA_VERSION, SimulationCertificate,
};
use hpm_execution_ir::LoweredBundle;
use smallvec::SmallVec;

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

    let missing_boundary_for_post_async = if acc.atomic_bundles.iter().any(|b| b.wave >= 1) {
        let mut boundary_idx = BoundaryIndex::Uninit;
        acc.atomic_bundles.iter().any(|b| {
            b.wave >= 1
                && (b.required_boundaries.is_empty()
                    || b.required_boundaries
                        .iter()
                        .any(|req| !boundary_idx.contains(&acc.async_boundaries, req.0)))
        })
    } else {
        false
    };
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

const LINEAR_SCAN_THRESHOLD: usize = 8;
/// Minimum bundle count before considering scoped multi-thread crypto verification.
const PARALLEL_MIN_BUNDLES: usize = 8;
/// Minimum estimated verification work bytes (calldata + fixed per-bundle overhead) before
/// spawning extra scoped workers, chosen to strictly amortize OS thread spawn latency.
const PARALLEL_MIN_WORK_BYTES: usize = 1_048_576;
/// Target estimated work bytes per worker thread for adaptive worker count scaling.
const PARALLEL_BYTES_PER_WORKER: usize = 524_288;
/// Upper bound on total worker threads (including the calling thread).
const PARALLEL_MAX_WORKERS: usize = 24;

#[derive(Debug)]
enum BoundaryIndex {
    Uninit,
    Linear,
    DenseOneBased(u32),
    Sorted,
    Set(HashSet<u32>),
}

impl BoundaryIndex {
    fn classify(boundaries: &[hpm_domain::AsyncBoundary]) -> Self {
        if boundaries.len() <= LINEAR_SCAN_THRESHOLD {
            return Self::Linear;
        }
        let mut dense_one_based = true;
        let mut sorted = true;
        let mut prev = 0_u32;
        for (idx, b) in boundaries.iter().enumerate() {
            let expected = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
            if b.boundary_id != expected {
                dense_one_based = false;
            }
            if idx > 0 && b.boundary_id < prev {
                sorted = false;
                break;
            }
            prev = b.boundary_id;
        }
        if dense_one_based {
            Self::DenseOneBased(u32::try_from(boundaries.len()).unwrap_or(u32::MAX))
        } else if sorted {
            Self::Sorted
        } else {
            let mut s = HashSet::with_capacity(boundaries.len());
            for b in boundaries {
                s.insert(b.boundary_id);
            }
            Self::Set(s)
        }
    }

    fn contains(&mut self, boundaries: &[hpm_domain::AsyncBoundary], boundary_id: u32) -> bool {
        if matches!(self, Self::Uninit) {
            *self = Self::classify(boundaries);
        }
        match self {
            Self::Uninit | Self::Linear => boundaries.iter().any(|b| b.boundary_id == boundary_id),
            Self::DenseOneBased(max_id) => boundary_id >= 1 && boundary_id <= *max_id,
            Self::Sorted => boundaries
                .binary_search_by_key(&boundary_id, |b| b.boundary_id)
                .is_ok(),
            Self::Set(set) => set.contains(&boundary_id),
        }
    }
}

#[derive(Debug)]
enum AttestationIndex {
    Uninit,
    Linear,
    /// `bundles.len() == attestations.len()`, `bundles[i].bundle_id == i`, and
    /// `attestations[i].lowered_bundle.bundle_id == i` for all `i` (strictly unique, 0 allocs).
    DenseAligned,
    /// Both `bundles` and `attestations` are strictly ascending by `bundle_id` (strictly unique,
    /// 0 allocs).
    SortedUnique,
    Map(HashMap<u32, AttestationSlot>),
}

fn is_strictly_ascending_bundles(bundles: &[hpm_domain::AtomicBundle]) -> (bool, bool) {
    let mut dense = true;
    let mut prev = 0_u32;
    for (idx, b) in bundles.iter().enumerate() {
        if usize::try_from(b.bundle_id).ok() != Some(idx) {
            dense = false;
        }
        if idx > 0 && b.bundle_id <= prev {
            return (false, false);
        }
        prev = b.bundle_id;
    }
    (dense, true)
}

fn is_strictly_ascending_attestations(
    attestations: &[VerifiedBundleAttestation<'_>],
) -> (bool, bool) {
    let mut dense = true;
    let mut prev = 0_u32;
    for (idx, a) in attestations.iter().enumerate() {
        let id = a.lowered_bundle.bundle_id;
        if usize::try_from(id).ok() != Some(idx) {
            dense = false;
        }
        if idx > 0 && id <= prev {
            return (false, false);
        }
        prev = id;
    }
    (dense, true)
}

fn is_strictly_sorted_boundaries(items: &[BoundaryId]) -> bool {
    let Some((mut prev, rest)) = items.split_first() else {
        return true;
    };
    for item in rest {
        if prev >= item {
            return false;
        }
        prev = item;
    }
    true
}

fn boundaries_match(lhs: &[BoundaryId], rhs: &[BoundaryId]) -> bool {
    if lhs == rhs {
        return true;
    }
    if lhs.is_empty() || rhs.is_empty() {
        return false;
    }
    let lhs_strict = is_strictly_sorted_boundaries(lhs);
    let rhs_strict = is_strictly_sorted_boundaries(rhs);
    match (lhs_strict, rhs_strict) {
        (true, true) => false,
        (true, false) => {
            let mut b: SmallVec<[BoundaryId; 8]> = SmallVec::with_capacity(rhs.len());
            b.extend_from_slice(rhs);
            b.sort_unstable();
            b.dedup();
            lhs == b.as_slice()
        }
        (false, true) => {
            let mut a: SmallVec<[BoundaryId; 8]> = SmallVec::with_capacity(lhs.len());
            a.extend_from_slice(lhs);
            a.sort_unstable();
            a.dedup();
            a.as_slice() == rhs
        }
        (false, false) => {
            let mut a: SmallVec<[BoundaryId; 8]> = SmallVec::with_capacity(lhs.len());
            a.extend_from_slice(lhs);
            a.sort_unstable();
            a.dedup();
            let mut b: SmallVec<[BoundaryId; 8]> = SmallVec::with_capacity(rhs.len());
            b.extend_from_slice(rhs);
            b.sort_unstable();
            b.dedup();
            a == b
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttestationSlot {
    UnmatchedUnique(usize),
    MatchedUnique(usize),
    Duplicate,
}

struct LazyApprovalIndices<'a, 'b> {
    bundles: &'a [hpm_domain::AtomicBundle],
    boundaries: &'a [hpm_domain::AsyncBoundary],
    simulations: &'a [hpm_domain::BundleSimulationRef],
    attestations: &'a [VerifiedBundleAttestation<'b>],
    att_index: AttestationIndex,
    boundary_index: BoundaryIndex,
    passing_sim_set: Option<HashSet<(u32, B256)>>,
}

impl<'a, 'b> LazyApprovalIndices<'a, 'b> {
    const fn new(
        bundles: &'a [hpm_domain::AtomicBundle],
        boundaries: &'a [hpm_domain::AsyncBoundary],
        simulations: &'a [hpm_domain::BundleSimulationRef],
        attestations: &'a [VerifiedBundleAttestation<'b>],
    ) -> Self {
        Self {
            bundles,
            boundaries,
            simulations,
            attestations,
            att_index: AttestationIndex::Uninit,
            boundary_index: BoundaryIndex::Uninit,
            passing_sim_set: None,
        }
    }

    const fn should_index_attestations(&self) -> bool {
        self.attestations.len() > LINEAR_SCAN_THRESHOLD
            || self.bundles.len() > LINEAR_SCAN_THRESHOLD
    }

    fn ensure_att_index(&mut self) {
        if !matches!(self.att_index, AttestationIndex::Uninit) {
            return;
        }
        if !self.should_index_attestations() {
            self.att_index = AttestationIndex::Linear;
            return;
        }
        let (bundles_dense, bundles_strict) = is_strictly_ascending_bundles(self.bundles);
        if bundles_strict {
            let (atts_dense, atts_strict) = is_strictly_ascending_attestations(self.attestations);
            if bundles_dense && atts_dense && self.bundles.len() == self.attestations.len() {
                self.att_index = AttestationIndex::DenseAligned;
                return;
            }
            if atts_strict {
                self.att_index = AttestationIndex::SortedUnique;
                return;
            }
        }
        let mut m = HashMap::with_capacity(self.attestations.len());
        for (idx, att) in self.attestations.iter().enumerate() {
            m.entry(att.lowered_bundle.bundle_id)
                .and_modify(|slot| *slot = AttestationSlot::Duplicate)
                .or_insert(AttestationSlot::UnmatchedUnique(idx));
        }
        self.att_index = AttestationIndex::Map(m);
    }

    fn match_bundle_attestation_at(
        &mut self,
        bundle_idx: usize,
        bundle_id: u32,
    ) -> Option<&'a VerifiedBundleAttestation<'b>> {
        self.ensure_att_index();
        match &mut self.att_index {
            AttestationIndex::DenseAligned => self.attestations.get(bundle_idx),
            AttestationIndex::SortedUnique => {
                if let Some(att) = self.attestations.get(bundle_idx)
                    && att.lowered_bundle.bundle_id == bundle_id
                {
                    return Some(att);
                }
                let pos = self
                    .attestations
                    .binary_search_by_key(&bundle_id, |a| a.lowered_bundle.bundle_id)
                    .ok()?;
                self.attestations.get(pos)
            }
            AttestationIndex::Map(map) => {
                let slot = map.get_mut(&bundle_id)?;
                match *slot {
                    AttestationSlot::UnmatchedUnique(idx) => {
                        *slot = AttestationSlot::MatchedUnique(idx);
                        self.attestations.get(idx)
                    }
                    AttestationSlot::MatchedUnique(idx) => self.attestations.get(idx),
                    AttestationSlot::Duplicate => None,
                }
            }
            AttestationIndex::Uninit | AttestationIndex::Linear => {
                let mut matched: Option<&'a VerifiedBundleAttestation<'b>> = None;
                for att in self.attestations {
                    if att.lowered_bundle.bundle_id == bundle_id {
                        if matched.is_some() {
                            return None;
                        }
                        matched = Some(att);
                    }
                }
                matched
            }
        }
    }

    fn matched_bundle_attestation(
        &self,
        bundle_id: u32,
    ) -> Option<&'a VerifiedBundleAttestation<'b>> {
        match &self.att_index {
            AttestationIndex::DenseAligned => {
                let idx = usize::try_from(bundle_id).ok()?;
                self.attestations.get(idx)
            }
            AttestationIndex::SortedUnique => {
                let b_idx = self
                    .bundles
                    .binary_search_by_key(&bundle_id, |b| b.bundle_id)
                    .ok()?;
                if let Some(att) = self.attestations.get(b_idx)
                    && att.lowered_bundle.bundle_id == bundle_id
                {
                    return Some(att);
                }
                let a_idx = self
                    .attestations
                    .binary_search_by_key(&bundle_id, |a| a.lowered_bundle.bundle_id)
                    .ok()?;
                self.attestations.get(a_idx)
            }
            AttestationIndex::Map(map) => match map.get(&bundle_id).copied() {
                Some(AttestationSlot::MatchedUnique(idx)) => self.attestations.get(idx),
                _ => None,
            },
            AttestationIndex::Uninit | AttestationIndex::Linear => {
                if !self.bundles.iter().any(|b| b.bundle_id == bundle_id) {
                    return None;
                }
                let mut matched: Option<&'a VerifiedBundleAttestation<'b>> = None;
                for att in self.attestations {
                    if att.lowered_bundle.bundle_id == bundle_id {
                        if matched.is_some() {
                            return None;
                        }
                        matched = Some(att);
                    }
                }
                matched
            }
        }
    }

    fn matched_bundle_attestation_at(
        &self,
        bundle_idx: usize,
        bundle_id: u32,
    ) -> Option<&'a VerifiedBundleAttestation<'b>> {
        match &self.att_index {
            AttestationIndex::DenseAligned => self.attestations.get(bundle_idx),
            AttestationIndex::SortedUnique => {
                if let Some(att) = self.attestations.get(bundle_idx)
                    && att.lowered_bundle.bundle_id == bundle_id
                {
                    return Some(att);
                }
                let a_idx = self
                    .attestations
                    .binary_search_by_key(&bundle_id, |a| a.lowered_bundle.bundle_id)
                    .ok()?;
                self.attestations.get(a_idx)
            }
            _ => self.matched_bundle_attestation(bundle_id),
        }
    }

    fn has_known_boundary(&mut self, boundary_id: u32) -> bool {
        self.boundary_index.contains(self.boundaries, boundary_id)
    }

    fn has_passing_simulation_at(
        &mut self,
        bundle_idx: usize,
        bundle_id: u32,
        execution_id: B256,
    ) -> bool {
        if let Some(sim) = self.simulations.get(bundle_idx)
            && sim.bundle_id == bundle_id
            && sim.execution_id == execution_id
            && sim.passed
        {
            return true;
        }
        if self.simulations.len() <= LINEAR_SCAN_THRESHOLD {
            return self.simulations.iter().any(|sim| {
                sim.bundle_id == bundle_id && sim.execution_id == execution_id && sim.passed
            });
        }
        let set = self.passing_sim_set.get_or_insert_with(|| {
            let mut s = HashSet::with_capacity(self.simulations.len());
            for sim in self.simulations {
                if sim.passed {
                    s.insert((sim.bundle_id, sim.execution_id));
                }
            }
            s
        });
        set.contains(&(bundle_id, execution_id))
    }
}

fn bundle_matches_attestation_cheap(
    bundle: &hpm_domain::AtomicBundle,
    att: &VerifiedBundleAttestation<'_>,
    expected_program_id: ProgramId,
    now_secs: u64,
) -> bool {
    let lb = att.lowered_bundle;
    if lb.program_id != expected_program_id
        || now_secs > lb.expires_at_unix_secs
        || lb.wave != bundle.wave
        || lb.chain != bundle.chain
        || lb.target != bundle.target
        || lb.sender != bundle.sender
        || lb.executor != bundle.executor
        || lb.block_ref.chain != bundle.chain
        || lb.mandate_hash.is_zero()
        || att.expected_approval_digest.is_zero()
    {
        return false;
    }
    boundaries_match(&bundle.required_boundaries, &lb.required_boundaries)
}

fn check_global_approval_preconditions(
    response: &PlanResponse,
    expected_program_id: ProgramId,
    attestations: &[VerifiedBundleAttestation<'_>],
) -> bool {
    if expected_program_id.0.is_zero()
        || response.diagnostics.has_errors()
        || response
            .dag
            .nodes
            .iter()
            .any(|n| matches!(n.state, NodeStateDto::Failed | NodeStateDto::Blocked))
    {
        return false;
    }
    if !response.dag.atomic_bundles.is_empty()
        && (attestations.is_empty() || response.simulations.is_empty())
    {
        return false;
    }
    true
}

fn probe_first_bundle_cheap(
    indices: &LazyApprovalIndices<'_, '_>,
    first: &hpm_domain::AtomicBundle,
    expected_program_id: ProgramId,
    now_secs: u64,
) -> bool {
    if first.execution_id.is_zero() || first.calldata_hash.is_zero() {
        return false;
    }
    let first_match = indices
        .attestations
        .first()
        .filter(|att| att.lowered_bundle.bundle_id == first.bundle_id)
        .or_else(|| {
            indices
                .attestations
                .iter()
                .find(|att| att.lowered_bundle.bundle_id == first.bundle_id)
        });
    first_match.is_some_and(|att| {
        bundle_matches_attestation_cheap(first, att, expected_program_id, now_secs)
    })
}

fn verify_bundles_cheap_gate(
    indices: &mut LazyApprovalIndices<'_, '_>,
    expected_program_id: ProgramId,
    now_secs: u64,
) -> bool {
    // Zero-alloc first-bundle probe for larger plans: catches expired, mismatched, or
    // unattested bundles before allocating any HashMap/HashSet index.
    let probed_first = indices.should_index_attestations() && !indices.bundles.is_empty();
    if probed_first
        && let Some(first) = indices.bundles.first()
        && !probe_first_bundle_cheap(indices, first, expected_program_id, now_secs)
    {
        return false;
    }

    for (idx, bundle) in indices.bundles.iter().enumerate() {
        if bundle.execution_id.is_zero() || bundle.calldata_hash.is_zero() {
            return false;
        }
        if bundle.wave >= 1 {
            if bundle.required_boundaries.is_empty() {
                return false;
            }
            for req in &bundle.required_boundaries {
                if !indices.has_known_boundary(req.0) {
                    return false;
                }
            }
        }
        let Some(att) = indices.match_bundle_attestation_at(idx, bundle.bundle_id) else {
            return false;
        };
        if (!probed_first || idx > 0)
            && !bundle_matches_attestation_cheap(bundle, att, expected_program_id, now_secs)
        {
            return false;
        }
    }
    true
}

fn verify_guard_binding(
    indices: &LazyApprovalIndices<'_, '_>,
    bundle_id: u32,
    guard_address: alloy_primitives::Address,
    checks_digest: B256,
) -> bool {
    let Some(att) = indices.matched_bundle_attestation(bundle_id) else {
        return false;
    };
    let Some(pc) = &att.lowered_bundle.postcondition_commitment else {
        return false;
    };
    pc.guard_address == guard_address
        && pc.checks_digest == checks_digest
        && pc.health_check_count != 0
}

fn verify_output_arena_and_guards(
    output: &FlowPlanOutput,
    indices: &LazyApprovalIndices<'_, '_>,
) -> bool {
    for v in output.arena.vertices() {
        if !v.is_active() {
            continue;
        }
        match v.payload {
            FlowNodePayload::BorrowCapAssertion {
                enforcement: BorrowCapEnforcement::PendingOnchainGuard,
                ..
            } => return false,
            FlowNodePayload::BorrowCapAssertion {
                enforcement:
                    BorrowCapEnforcement::EnforcedByGuard {
                        guard_address,
                        checks_digest,
                        ..
                    },
                ..
            } => {
                let Some(bundle_id) = v.bundle_id else {
                    return false;
                };
                if !verify_guard_binding(indices, bundle_id, guard_address, checks_digest) {
                    return false;
                }
            }
            _ => {}
        }
    }
    for g in &output.required_bundle_guards {
        if !verify_guard_binding(indices, g.bundle_id, g.guard_address, g.checks_digest) {
            return false;
        }
    }
    for pb in &output.planned_bundles {
        for g in &pb.required_guards {
            if !verify_guard_binding(indices, g.bundle_id, g.guard_address, g.checks_digest) {
                return false;
            }
        }
    }
    true
}

fn verify_single_bundle_payload_crypto(
    indices: &LazyApprovalIndices<'_, '_>,
    expected_program_id: ProgramId,
    bundle_idx: usize,
) -> bool {
    let Some(bundle) = indices.bundles.get(bundle_idx) else {
        return false;
    };
    let Some(att) = indices.matched_bundle_attestation_at(bundle_idx, bundle.bundle_id) else {
        return false;
    };
    let lb = att.lowered_bundle;
    if lb.validate_sealed_invariants().is_err() {
        return false;
    }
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
    if bundle.execution_id == pre_lowering_digest {
        return false;
    }
    let calldata_hash = lb.calldata_hash();
    if calldata_hash.is_zero() || bundle.calldata_hash != calldata_hash {
        return false;
    }
    let exec_id = lb.compute_execution_id();
    !exec_id.0.is_zero() && exec_id.0 != pre_lowering_digest && bundle.execution_id == exec_id.0
}

fn verify_single_bundle_cert(indices: &LazyApprovalIndices<'_, '_>, bundle_idx: usize) -> bool {
    let Some(bundle) = indices.bundles.get(bundle_idx) else {
        return false;
    };
    let Some(att) = indices.matched_bundle_attestation_at(bundle_idx, bundle.bundle_id) else {
        return false;
    };
    let lb = att.lowered_bundle;
    // Checking the cheap metadata-bound simulation certificate against `bundle.execution_id`
    // before hashing full calldata is logically equivalent because `bundle.execution_id == exec_id.0`
    // is enforced below; any mismatched certificate fails closed immediately without hashing.
    att.certificate.verify_against_metadata(
        bundle.execution_id,
        att.expected_approval_digest,
        lb.block_ref,
        lb.mandate_hash,
        lb.expires_at_unix_secs,
    )
}

fn estimate_crypto_work_bytes(indices: &LazyApprovalIndices<'_, '_>) -> Option<usize> {
    let mut total = 0_usize;
    for (idx, bundle) in indices.bundles.iter().enumerate() {
        let att = indices.matched_bundle_attestation_at(idx, bundle.bundle_id)?;
        let tx_bytes: usize = att
            .lowered_bundle
            .transactions
            .iter()
            .map(|tx| tx.data.len())
            .sum();
        total = total.saturating_add(tx_bytes.saturating_mul(2).saturating_add(2_048));
    }
    Some(total)
}

fn choose_crypto_worker_count(bundle_count: usize, work_bytes: usize) -> usize {
    if bundle_count < PARALLEL_MIN_BUNDLES || work_bytes < PARALLEL_MIN_WORK_BYTES {
        return 1;
    }
    let avail = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(PARALLEL_MAX_WORKERS);
    if avail <= 1 {
        return 1;
    }
    let desired = work_bytes.div_ceil(PARALLEL_BYTES_PER_WORKER);
    desired.min(avail).min(bundle_count).max(1)
}

fn verify_bundles_crypto_and_certs(
    indices: &mut LazyApprovalIndices<'_, '_>,
    expected_program_id: ProgramId,
) -> bool {
    // Reject missing or failed simulations before hashing any lowered payload. The
    // reported ID is only a rejection filter. Each ID must still match the ID
    // recomputed from the sealed bundle below, with its certificate verified.
    for (idx, bundle) in indices.bundles.iter().enumerate() {
        if !indices.has_passing_simulation_at(idx, bundle.bundle_id, bundle.execution_id) {
            return false;
        }
    }

    let len = indices.bundles.len();
    let workers = if len >= PARALLEL_MIN_BUNDLES {
        let Some(work_bytes) = estimate_crypto_work_bytes(indices) else {
            return false;
        };
        choose_crypto_worker_count(len, work_bytes)
    } else {
        1
    };

    if workers <= 1 {
        for idx in 0..len {
            if !verify_single_bundle_cert(indices, idx)
                || !verify_single_bundle_payload_crypto(indices, expected_program_id, idx)
            {
                return false;
            }
        }
        return true;
    }

    // Fail-closed, non-panicking two-phase scoped parallel verification:
    // Phase 1 checks all cheap metadata-bound simulation certificates across workers first so any
    // invalid certificate (head, middle, or tail) aborts immediately without hashing calldata;
    // Phase 2 verifies sealed invariants, calldata_hash, and execution_id on the same worker pool.
    // `Builder::spawn_scoped` returns `Result` on OS thread-creation failure; because the calling
    // thread runs the identical work-stealing loop, every bundle `0..len` is still verified
    // deterministically even if zero helper threads can be spawned.
    let shared_indices: &LazyApprovalIndices<'_, '_> = indices;
    let next_cert = AtomicUsize::new(0);
    let next_crypto = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let cert_chunk = len.div_ceil(workers).clamp(1, 16);
    let crypto_chunk = len
        .checked_div(workers.saturating_mul(4))
        .unwrap_or(1)
        .clamp(1, 8);

    std::thread::scope(|scope| {
        let run_worker = || {
            while !failed.load(Ordering::Relaxed) {
                let start = next_cert.fetch_add(cert_chunk, Ordering::Relaxed);
                if start >= len {
                    break;
                }
                let end = start.saturating_add(cert_chunk).min(len);
                for idx in start..end {
                    if failed.load(Ordering::Relaxed) {
                        return;
                    }
                    if !verify_single_bundle_cert(shared_indices, idx) {
                        failed.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }
            while !failed.load(Ordering::Relaxed) {
                let start = next_crypto.fetch_add(crypto_chunk, Ordering::Relaxed);
                if start >= len {
                    break;
                }
                let end = start.saturating_add(crypto_chunk).min(len);
                for idx in start..end {
                    if failed.load(Ordering::Relaxed) {
                        return;
                    }
                    if !verify_single_bundle_payload_crypto(
                        shared_indices,
                        expected_program_id,
                        idx,
                    ) {
                        failed.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }
        };
        for _ in 1..workers {
            let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
        }
        run_worker();
    });

    !failed.load(Ordering::Relaxed)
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
    let eligible =
        check_global_approval_preconditions(&output.response, output.program_id, attestations) && {
            let mut indices = LazyApprovalIndices::new(
                &output.response.dag.atomic_bundles,
                &output.response.dag.async_boundaries,
                &output.response.simulations,
                attestations,
            );
            verify_bundles_cheap_gate(&mut indices, output.program_id, now_secs)
                && verify_output_arena_and_guards(output, &indices)
                && verify_bundles_crypto_and_certs(&mut indices, output.program_id)
        };
    output.response.can_approve = eligible;
    eligible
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{U256, address};
    use bytes::Bytes;
    use hpm_domain::{
        AssetId, AsyncBoundary, AsyncBoundaryStatus, AtomicBundle, BlockRef, BundleSimulationRef,
        Chain, ExecutionTarget, OptimizationSummary,
    };
    use hpm_execution_ir::{
        LoweredPayload, Multicall3Call, PostConditionCommitment, SealedTxEnvelope,
    };

    use super::*;

    struct ApprovalWitnesses {
        lowered: Vec<LoweredBundle>,
        certs: Vec<SimulationCertificate>,
        expected_digests: Vec<B256>,
        now_valid: u64,
        now_expired: u64,
    }

    impl ApprovalWitnesses {
        fn attestations(&self) -> Vec<VerifiedBundleAttestation<'_>> {
            self.lowered
                .iter()
                .zip(self.expected_digests.iter())
                .zip(self.certs.iter())
                .map(
                    |((lowered_bundle, &expected_approval_digest), certificate)| {
                        VerifiedBundleAttestation {
                            lowered_bundle,
                            expected_approval_digest,
                            certificate,
                        }
                    },
                )
                .collect()
        }
    }

    struct FixtureSpec {
        program_id: ProgramId,
        sender: alloy_primitives::Address,
        executor: alloy_primitives::Address,
        guard_addr: alloy_primitives::Address,
        debt_token: alloy_primitives::Address,
        mandate_hash: B256,
        block_ref: BlockRef,
        expires_at: u64,
    }

    struct BundleFixture {
        atomic: AtomicBundle,
        planned: PlannedBundle,
        guard: BundleGuardRequirement,
        sim: BundleSimulationRef,
        lowered: LoweredBundle,
        cert: SimulationCertificate,
        expected_digest: B256,
    }

    fn default_fixture_spec(expires_at: u64) -> FixtureSpec {
        FixtureSpec {
            program_id: ProgramId(B256::repeat_byte(0x11)),
            sender: address!("0x1000000000000000000000000000000000000001"),
            executor: address!("0x2000000000000000000000000000000000000002"),
            guard_addr: address!("0x9999999999999999999999999999999999999999"),
            debt_token: address!("0x4444444444444444444444444444444444444444"),
            mandate_hash: B256::repeat_byte(0x22),
            block_ref: BlockRef {
                chain: Chain::Base,
                number: 47_000_000,
                hash: B256::repeat_byte(0xAA),
                parent_hash: B256::repeat_byte(0xA9),
                state_root: B256::repeat_byte(0xAB),
                timestamp: 1_800_000_000,
            },
            expires_at,
        }
    }

    fn build_lowered_bundle(
        spec: &FixtureSpec,
        b: u32,
        wave: u16,
        lb_bounds: Vec<BoundaryId>,
    ) -> (LoweredBundle, B256) {
        let lo = u8::try_from(b & 0xFF).unwrap_or(0);
        let hi = u8::try_from((b >> 8) & 0xFF).unwrap_or(0);
        let guard_calldata = Bytes::from(vec![0xDE, 0xAD, lo, hi]);
        let checks_digest = PostConditionCommitment::compute_checks_digest(&guard_calldata);
        let pc = PostConditionCommitment {
            guard_address: spec.guard_addr,
            mandatory_guard_call_index: 0,
            checks_digest,
            min_output_check_count: 1,
            health_check_count: 1,
            codehash_pin_count: 0,
        };
        let payload = LoweredPayload::Multicall3 {
            calls: vec![Multicall3Call {
                target: spec.guard_addr,
                allow_failure: false,
                value: U256::ZERO,
                call_data: Bytes::clone(&guard_calldata),
            }],
        };
        let lowered = LoweredBundle {
            bundle_id: b,
            program_id: spec.program_id,
            wave,
            chain: Chain::Base,
            target: ExecutionTarget::Multicall3,
            sender: spec.sender,
            executor: spec.executor,
            target_address: spec.executor,
            native_value: U256::ZERO,
            nonce: u64::from(b),
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000,
            gas_limit: 500_000,
            block_ref: spec.block_ref,
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash: spec.mandate_hash,
            expires_at_unix_secs: spec.expires_at,
            transactions: vec![SealedTxEnvelope {
                to: spec.executor,
                value: U256::ZERO,
                nonce: u64::from(b),
                data: guard_calldata,
            }],
            required_boundaries: lb_bounds,
            sealed_code_pins: Vec::new(),
            postcondition_commitment: Some(pc),
            payload,
        };
        (lowered, checks_digest)
    }

    fn build_single_bundle(spec: &FixtureSpec, b: u32, num_boundaries: u32) -> BundleFixture {
        let wave = u16::from(num_boundaries > 0 && b % 2 == 1);
        let req_bounds = if wave >= 1 {
            let b1 = (b % num_boundaries).saturating_add(1);
            let b2 = (b.saturating_add(1) % num_boundaries).saturating_add(1);
            if b1 == b2 {
                vec![BoundaryId(b1)]
            } else {
                vec![BoundaryId(b1), BoundaryId(b2)]
            }
        } else {
            Vec::new()
        };
        let lb_bounds: Vec<BoundaryId> = req_bounds.iter().copied().rev().collect();
        let (lowered, checks_digest) = build_lowered_bundle(spec, b, wave, lb_bounds);
        let exec_id = lowered.compute_execution_id();
        let calldata_hash = lowered.calldata_hash();
        let outcome_byte = u8::try_from((b % 250).saturating_add(1)).unwrap_or(1);
        let cert = SimulationCertificate::new_authenticated(
            exec_id.0,
            spec.block_ref,
            spec.mandate_hash,
            spec.expires_at,
            B256::repeat_byte(outcome_byte),
        );
        let expected_digest = cert.approval_digest;
        let guard = BundleGuardRequirement {
            bundle_id: b,
            guard_address: spec.guard_addr,
            checks_digest,
            debt_token: spec.debt_token,
            account: spec.sender,
            max_debt_raw: 1_000_000,
        };
        BundleFixture {
            atomic: AtomicBundle {
                bundle_id: b,
                execution_id: exec_id.0,
                wave,
                chain: Chain::Base,
                target: ExecutionTarget::Multicall3,
                sender: spec.sender,
                executor: spec.executor,
                node_indices: vec![GraphIdx(b)],
                required_boundaries: req_bounds.clone(),
                calldata_hash,
                approval_digest: expected_digest,
                simulation: None,
            },
            planned: PlannedBundle {
                bundle_id: b,
                wave,
                chain: Chain::Base,
                target: ExecutionTarget::Multicall3,
                sender: spec.sender,
                executor: spec.executor,
                required_boundaries: req_bounds,
                required_guards: vec![guard],
            },
            guard,
            sim: BundleSimulationRef {
                bundle_id: b,
                execution_id: exec_id.0,
                passed: true,
            },
            lowered,
            cert,
            expected_digest,
        }
    }

    fn build_case(num_bundles: u32, num_boundaries: u32) -> (FlowPlanOutput, ApprovalWitnesses) {
        let now_valid = 1_800_000_100u64;
        let expires_at = 1_800_001_000u64;
        let now_expired = expires_at.saturating_add(10);
        let spec = default_fixture_spec(expires_at);
        let async_boundaries: Vec<AsyncBoundary> = (1..=num_boundaries)
            .map(|id| AsyncBoundary {
                boundary_id: id,
                from_wave: 0,
                to_wave: 1,
                source_chain: Chain::EthereumMainnet,
                dest_chain: Chain::Base,
                bridge_protocol: "across".to_owned(),
                source_bundle_id: 0,
                dependent_bundle_ids: Vec::new(),
                expected_arrival_p50_secs: 30,
                expected_arrival_p95_secs: 60,
                requires_fresh_resimulation: true,
                requires_explicit_approval: true,
                status: AsyncBoundaryStatus::Pending,
            })
            .collect();

        let cap = usize::try_from(num_bundles).unwrap_or(0);
        let mut atomic_bundles = Vec::with_capacity(cap);
        let mut planned_bundles = Vec::with_capacity(cap);
        let mut required_bundle_guards = Vec::with_capacity(cap);
        let mut simulations = Vec::with_capacity(cap);
        let mut lowered = Vec::with_capacity(cap);
        let mut certs = Vec::with_capacity(cap);
        let mut expected_digests = Vec::with_capacity(cap);

        for b in 0..num_bundles {
            let item = build_single_bundle(&spec, b, num_boundaries);
            atomic_bundles.push(item.atomic);
            planned_bundles.push(item.planned);
            required_bundle_guards.push(item.guard);
            simulations.push(item.sim);
            lowered.push(item.lowered);
            certs.push(item.cert);
            expected_digests.push(item.expected_digest);
        }

        let response = PlanResponse {
            schema_version: SCHEMA_VERSION.to_owned(),
            plan_id: PlanId(B256::repeat_byte(0x33)),
            async_strategy: AsyncExecutionStrategy::ParallelPreAsync,
            base_currency: AssetId::native(Chain::Base),
            dag: ExecutionDag {
                nodes: Vec::new(),
                edges: Vec::new(),
                atomic_bundles,
                async_boundaries,
            },
            optimization_summary: OptimizationSummary {
                pooled_reads_count: 0,
                coalesced_approvals_count: 0,
                netted_flows: Vec::new(),
                merged_swap_groups: 0,
                eliminated_bridges_count: 0,
                estimated_gas_saved_units: 0,
                estimated_slippage_saved_base_raw: "0".to_owned(),
            },
            simulations,
            diagnostics: DiagnosticEnvelope::new(),
            can_approve: false,
        };
        let output = FlowPlanOutput {
            response,
            program_id: spec.program_id,
            ready_for_simulation: true,
            arena: FlowDagArena::new(),
            topo_order: Vec::new(),
            planned_bundles,
            required_bundle_guards,
            rewrite_witnesses: Vec::new(),
            swap_consolidations: Vec::new(),
            pre_async_decisions: Vec::new(),
            zero_reset_approvals: Vec::new(),
            pooled_claims_count: 0,
        };
        (
            output,
            ApprovalWitnesses {
                lowered,
                certs,
                expected_digests,
                now_valid,
                now_expired,
            },
        )
    }

    #[test]
    fn boundaries_match_covers_equal_unsorted_duplicate_and_mismatch_cases() {
        let b = BoundaryId;
        assert!(boundaries_match(&[], &[]), "empty equals empty");
        assert!(
            boundaries_match(&[b(1), b(2), b(3)], &[b(1), b(2), b(3)]),
            "identical strictly sorted slices match"
        );
        assert!(
            boundaries_match(&[b(1), b(2), b(3)], &[b(3), b(1), b(2), b(1)]),
            "strictly sorted lhs matches unsorted/duplicate rhs"
        );
        assert!(
            boundaries_match(&[b(3), b(2), b(2), b(1)], &[b(1), b(2), b(3)]),
            "unsorted/duplicate lhs matches strictly sorted rhs"
        );
        assert!(
            boundaries_match(&[b(5), b(1), b(5)], &[b(1), b(5), b(1)]),
            "unsorted/duplicate lhs matches unsorted/duplicate rhs"
        );
        assert!(
            !boundaries_match(&[b(1)], &[]),
            "non-empty does not match empty"
        );
        assert!(
            !boundaries_match(&[], &[b(1)]),
            "empty does not match non-empty"
        );
        assert!(
            !boundaries_match(&[b(1), b(2)], &[b(1), b(3)]),
            "distinct strictly sorted slices mismatch"
        );
        assert!(
            !boundaries_match(&[b(1), b(2)], &[b(3), b(1), b(1)]),
            "strict lhs vs mismatched unsorted rhs"
        );
        assert!(
            !boundaries_match(&[b(3), b(1), b(1)], &[b(1), b(2)]),
            "unsorted lhs vs mismatched strict rhs"
        );
        assert!(
            !boundaries_match(&[b(3), b(1), b(3)], &[b(2), b(1), b(2)]),
            "mismatched unsorted slices"
        );
    }

    #[test]
    fn approval_eligibility_valid_expired_and_attestation_mismatches() {
        for (bundle_count, boundary_count) in [(4u32, 3u32), (16u32, 12u32)] {
            let (mut out, w) = build_case(bundle_count, boundary_count);
            let atts = w.attestations();
            assert!(
                recompute_plan_output_approval_eligibility(&mut out, &atts, w.now_valid),
                "valid {bundle_count}-bundle plan must approve"
            );
            assert!(out.response.can_approve, "can_approve flag set");

            assert!(
                !recompute_plan_output_approval_eligibility(&mut out, &atts, w.now_expired),
                "all-expired {bundle_count}-bundle plan must reject"
            );
            assert!(!out.response.can_approve, "can_approve cleared");

            let (mut last_out, mut last_w) = build_case(bundle_count, boundary_count);
            if let Some(last_lb) = last_w.lowered.last_mut() {
                last_lb.expires_at_unix_secs = last_w.now_valid.saturating_sub(1);
            }
            let last_atts = last_w.attestations();
            assert!(
                !recompute_plan_output_approval_eligibility(
                    &mut last_out,
                    &last_atts,
                    last_w.now_valid
                ),
                "single expired tail bundle must reject"
            );

            let mut dup_atts = atts.clone();
            if let Some(&first_att) = atts.first() {
                dup_atts.push(first_att);
            }
            assert!(
                !recompute_plan_output_approval_eligibility(&mut out, &dup_atts, w.now_valid),
                "duplicate attestation must reject"
            );

            let short_atts = atts.get(1..).unwrap_or(&[]);
            assert!(
                !recompute_plan_output_approval_eligibility(&mut out, short_atts, w.now_valid),
                "missing attestation must reject"
            );

            let mut bad_digest_atts = atts.clone();
            if let Some(last_att) = bad_digest_atts.last_mut() {
                last_att.expected_approval_digest = B256::repeat_byte(0xEE);
            }
            assert!(
                !recompute_plan_output_approval_eligibility(
                    &mut out,
                    &bad_digest_atts,
                    w.now_valid
                ),
                "mismatched approval digest must reject"
            );
        }
    }

    #[test]
    fn passing_simulation_must_bind_to_the_recomputed_execution_id() {
        for count in [1, 16] {
            let (mut out, w) = build_case(count, 0);
            let atts = w.attestations();
            let last = out
                .response
                .simulations
                .last_mut()
                .expect("tail simulation");
            let original = last.clone();
            let wrong_id = B256::repeat_byte(0x55);
            last.execution_id = wrong_id;
            assert!(!recompute_plan_output_approval_eligibility(
                &mut out,
                &atts,
                w.now_valid
            ));

            // Even when the claimed ID and passing simulation agree, approval
            // requires the recomputed ID of the actual sealed bundle.
            out.response
                .dag
                .atomic_bundles
                .last_mut()
                .expect("tail bundle")
                .execution_id = wrong_id;
            assert!(!recompute_plan_output_approval_eligibility(
                &mut out,
                &atts,
                w.now_valid
            ));
            out.response
                .dag
                .atomic_bundles
                .last_mut()
                .expect("tail bundle")
                .execution_id = original.execution_id;
            out.response.simulations.push(original);
            assert!(recompute_plan_output_approval_eligibility(
                &mut out,
                &atts,
                w.now_valid
            ));
        }
    }

    #[test]
    fn approval_eligibility_guard_simulation_boundary_and_empty_plan_edge_cases() {
        for (bundle_count, boundary_count) in [(4u32, 3u32), (16u32, 12u32)] {
            // 1. Guard for unknown bundle_id (even with matching extra attestation) -> rejected.
            let (mut extra_out, extra_w) = build_case(bundle_count, boundary_count);
            let mut extra_lb = extra_w.lowered.first().expect("bundle 0").clone();
            extra_lb.bundle_id = 777;
            let extra_exec_id = extra_lb.compute_execution_id();
            let extra_cert = SimulationCertificate::new_authenticated(
                extra_exec_id.0,
                extra_lb.block_ref,
                extra_lb.mandate_hash,
                extra_lb.expires_at_unix_secs,
                B256::repeat_byte(0x77),
            );
            let extra_digest = extra_cert.approval_digest;
            if let Some(first_guard) = extra_out.required_bundle_guards.first().copied() {
                let mut orphan = first_guard;
                orphan.bundle_id = 777;
                extra_out.required_bundle_guards.push(orphan);
            }
            let mut extra_atts = extra_w.attestations();
            extra_atts.push(VerifiedBundleAttestation {
                lowered_bundle: &extra_lb,
                expected_approval_digest: extra_digest,
                certificate: &extra_cert,
            });
            assert!(
                !recompute_plan_output_approval_eligibility(
                    &mut extra_out,
                    &extra_atts,
                    extra_w.now_valid
                ),
                "guard for bundle_id absent from atomic_bundles must reject even with extra attestation"
            );

            // 2. Guard checks_digest mismatch -> rejected.
            let (mut bad_guard_out, bg_w) = build_case(bundle_count, boundary_count);
            if let Some(last_guard) = bad_guard_out.required_bundle_guards.last_mut() {
                last_guard.checks_digest = B256::repeat_byte(0xFF);
            }
            let bg_atts = bg_w.attestations();
            assert!(
                !recompute_plan_output_approval_eligibility(
                    &mut bad_guard_out,
                    &bg_atts,
                    bg_w.now_valid
                ),
                "mismatched guard checks_digest must reject"
            );

            // 3. Non-passing simulation -> rejected.
            let (mut sim_out, sim_w) = build_case(bundle_count, boundary_count);
            if let Some(last_sim) = sim_out.response.simulations.last_mut() {
                last_sim.passed = false;
            }
            let sim_atts = sim_w.attestations();
            assert!(
                !recompute_plan_output_approval_eligibility(
                    &mut sim_out,
                    &sim_atts,
                    sim_w.now_valid
                ),
                "non-passing simulation must reject"
            );

            // 4. Missing AsyncBoundary for post-async wave -> rejected.
            let (mut mb_out, mb_w) = build_case(bundle_count, boundary_count);
            mb_out.response.dag.async_boundaries.pop();
            let mb_atts = mb_w.attestations();
            assert!(
                !recompute_plan_output_approval_eligibility(&mut mb_out, &mb_atts, mb_w.now_valid),
                "missing AsyncBoundary for post-async wave must reject"
            );
        }

        // 5. Read-only plan (0 atomic_bundles): approves with 0 guards, rejects with any guard.
        let (mut empty_out, empty_w) = build_case(0, 0);
        assert!(
            recompute_plan_output_approval_eligibility(&mut empty_out, &[], empty_w.now_valid),
            "empty read-only plan with valid program_id and 0 guards must approve"
        );
        empty_out
            .required_bundle_guards
            .push(BundleGuardRequirement {
                bundle_id: 0,
                guard_address: address!("0x9999999999999999999999999999999999999999"),
                checks_digest: B256::repeat_byte(0x55),
                debt_token: address!("0x4444444444444444444444444444444444444444"),
                account: address!("0x1000000000000000000000000000000000000001"),
                max_debt_raw: 1_000,
            });
        assert!(
            !recompute_plan_output_approval_eligibility(&mut empty_out, &[], empty_w.now_valid),
            "empty read-only plan with dangling required guard must reject"
        );
    }

    fn build_large_calldata_case(
        num_bundles: u32,
        num_boundaries: u32,
    ) -> (FlowPlanOutput, ApprovalWitnesses) {
        let (mut out, mut w) = build_case(num_bundles, num_boundaries);
        for (i, lb) in w.lowered.iter_mut().enumerate() {
            let mut large_cd = vec![0xA5u8; 16_384];
            if let Some(first) = large_cd.first_mut() {
                *first = u8::try_from(i & 0xFF).unwrap_or(0);
            }
            let bytes = Bytes::from(large_cd);
            let checks_digest = PostConditionCommitment::compute_checks_digest(&bytes);
            if let Some(pc) = lb.postcondition_commitment.as_mut() {
                pc.checks_digest = checks_digest;
            }
            if let LoweredPayload::Multicall3 { calls } = &mut lb.payload
                && let Some(call) = calls.first_mut()
            {
                call.call_data = Bytes::clone(&bytes);
            }
            if let Some(tx) = lb.transactions.first_mut() {
                tx.data = bytes;
            }
            let exec_id = lb.compute_execution_id();
            let calldata_hash = lb.calldata_hash();
            let outcome_byte = u8::try_from((i % 250).saturating_add(1)).unwrap_or(1);
            let cert = SimulationCertificate::new_authenticated(
                exec_id.0,
                lb.block_ref,
                lb.mandate_hash,
                lb.expires_at_unix_secs,
                B256::repeat_byte(outcome_byte),
            );
            let exp_digest = cert.approval_digest;
            if let Some(ab) = out.response.dag.atomic_bundles.get_mut(i) {
                ab.execution_id = exec_id.0;
                ab.calldata_hash = calldata_hash;
                ab.approval_digest = exp_digest;
            }
            if let Some(sim) = out.response.simulations.get_mut(i) {
                sim.execution_id = exec_id.0;
            }
            if let Some(g) = out.required_bundle_guards.get_mut(i) {
                g.checks_digest = checks_digest;
            }
            if let Some(pb) = out.planned_bundles.get_mut(i)
                && let Some(g) = pb.required_guards.first_mut()
            {
                g.checks_digest = checks_digest;
            }
            if let Some(c) = w.certs.get_mut(i) {
                *c = cert;
            }
            if let Some(d) = w.expected_digests.get_mut(i) {
                *d = exp_digest;
            }
        }
        (out, w)
    }

    #[test]
    fn parallel_dense_and_shuffled_approval_eligibility_fails_closed() {
        // Large enough calldata to cross `PARALLEL_MIN_WORK_BYTES` and exercise the scoped
        // multi-worker path across DenseAligned and shuffled HashMap layouts.
        let (mut out, w) = build_large_calldata_case(64, 16);
        let atts = w.attestations();
        assert!(
            recompute_plan_output_approval_eligibility(&mut out, &atts, w.now_valid),
            "parallel DenseAligned plan must approve"
        );

        let mut rev_atts = atts.clone();
        rev_atts.reverse();
        out.response.simulations.reverse();
        out.response.dag.async_boundaries.reverse();
        assert!(
            recompute_plan_output_approval_eligibility(&mut out, &rev_atts, w.now_valid),
            "parallel shuffled plan must approve"
        );
        out.response.simulations.reverse();
        out.response.dag.async_boundaries.reverse();

        for bad_idx in [0usize, 31, 63] {
            let mut bad_atts = atts.clone();
            if let Some(slot) = bad_atts.get_mut(bad_idx) {
                slot.expected_approval_digest = B256::repeat_byte(0xFE);
            }
            assert!(
                !recompute_plan_output_approval_eligibility(&mut out, &bad_atts, w.now_valid),
                "corrupted certificate at index {bad_idx} must fail closed"
            );
        }

        let orig_hash = out
            .response
            .dag
            .atomic_bundles
            .get(32)
            .map_or(B256::ZERO, |b| b.calldata_hash);
        if let Some(ab) = out.response.dag.atomic_bundles.get_mut(32) {
            ab.calldata_hash = B256::repeat_byte(0x42);
        }
        assert!(
            !recompute_plan_output_approval_eligibility(&mut out, &atts, w.now_valid),
            "tampered calldata_hash in parallel verification must fail closed"
        );
        if let Some(ab) = out.response.dag.atomic_bundles.get_mut(32) {
            ab.calldata_hash = orig_hash;
        }
    }

    #[test]
    fn sorted_sparse_approval_eligibility_rejects_orphan_guards() {
        let (mut out, mut w) = build_large_calldata_case(64, 16);
        for (i, lb) in w.lowered.iter_mut().enumerate() {
            let new_id = u32::try_from(i)
                .unwrap_or(0)
                .saturating_mul(10)
                .saturating_add(5);
            lb.bundle_id = new_id;
            let exec_id = lb.compute_execution_id();
            let outcome_byte = u8::try_from((i % 250).saturating_add(1)).unwrap_or(1);
            let cert = SimulationCertificate::new_authenticated(
                exec_id.0,
                lb.block_ref,
                lb.mandate_hash,
                lb.expires_at_unix_secs,
                B256::repeat_byte(outcome_byte),
            );
            let exp_digest = cert.approval_digest;
            if let Some(ab) = out.response.dag.atomic_bundles.get_mut(i) {
                ab.bundle_id = new_id;
                ab.execution_id = exec_id.0;
                ab.approval_digest = exp_digest;
            }
            if let Some(sim) = out.response.simulations.get_mut(i) {
                sim.bundle_id = new_id;
                sim.execution_id = exec_id.0;
            }
            if let Some(g) = out.required_bundle_guards.get_mut(i) {
                g.bundle_id = new_id;
            }
            if let Some(pb) = out.planned_bundles.get_mut(i) {
                pb.bundle_id = new_id;
                if let Some(g) = pb.required_guards.first_mut() {
                    g.bundle_id = new_id;
                }
            }
            if let Some(c) = w.certs.get_mut(i) {
                *c = cert;
            }
            if let Some(d) = w.expected_digests.get_mut(i) {
                *d = exp_digest;
            }
        }
        let sparse_atts = w.attestations();
        assert!(
            recompute_plan_output_approval_eligibility(&mut out, &sparse_atts, w.now_valid),
            "SortedUnique sparse ascending plan must approve"
        );

        let mut extra_lb = w.lowered.first().expect("bundle 0").clone();
        extra_lb.bundle_id = 9_999;
        let extra_exec = extra_lb.compute_execution_id();
        let extra_cert = SimulationCertificate::new_authenticated(
            extra_exec.0,
            extra_lb.block_ref,
            extra_lb.mandate_hash,
            extra_lb.expires_at_unix_secs,
            B256::repeat_byte(0x77),
        );
        let extra_digest = extra_cert.approval_digest;
        let mut sparse_plus_extra = sparse_atts;
        sparse_plus_extra.push(VerifiedBundleAttestation {
            lowered_bundle: &extra_lb,
            expected_approval_digest: extra_digest,
            certificate: &extra_cert,
        });
        if let Some(mut orphan) = out.required_bundle_guards.first().copied() {
            orphan.bundle_id = 9_999;
            out.required_bundle_guards.push(orphan);
        }
        assert!(
            !recompute_plan_output_approval_eligibility(&mut out, &sparse_plus_extra, w.now_valid),
            "SortedUnique path must reject orphan guard even with strictly-sorted extra attestation"
        );
    }
}

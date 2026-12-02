//! Pass 5 — Cross-Chain Minimum-Movement Optimization & Dual-Strategy Async Boundary Splitting
//! (`SPEC-02 §2.5 & §4`, `FC-07`).
//!
//! Performs:
//! 1. Round-trip bridge collapse (`Chain A -> Chain B -> Chain A` only with zero intervening
//!    writes and `IntermediateYieldRequirement::None`);
//! 2. Bidirectional bridge cancellation (`A -> B` vs `B -> A` preserving `IntermediateYieldRequirement`,
//!    scaling destination minima proportionally via exact ceiling ratios, and skipping causally
//!    dependent or unresolved-amount legs);
//! 3. Same-direction bridge consolidation reusing `ReachabilityScratch` + batch edge redirect;
//! 4. Wave partitioning supporting BOTH:
//!    - [`AsyncExecutionStrategy::ParallelPreAsync`] (DEFAULT — evaluates EVERY inbound destination
//!      chain node even across multi-hop chains like `Mainnet -> Base -> Arbitrum`, enforcing all 5
//!      safety preconditions + live cross-wave lane locks + observed balance inventory checks!);
//!    - [`AsyncExecutionStrategy::SequentialSourceFirst`] (holds ALL destination-chain atomics
//!      behind explicit `AfterReceipt(BoundaryId)` barriers).
//! 5. Convex, acyclic [`AtomicBundle`] & explicit [`AsyncBoundary`] materialization honoring
//!    explicit `batch_id`s, carrying real producer `BoundaryId`s onto every dependent bundle, and
//!    verifying contracted bundle-graph acyclicity via `hpm_kernel::verify_topo_order`!

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{Address, B256};
use hpm_domain::{
    AssetId, AsyncBoundary, AsyncBoundaryStatus, AsyncExecutionStrategy, AtomicBundle,
    Availability, BatchId, BoundaryId, CanonicalWriter, Chain, DependencyKind, DiagCode,
    Diagnostic, ExecutionTarget, FlowNodeKind, GraphIdx, NettedFlowRecord, NodeStateDto,
    PositionId, ProgramId, ProtocolId,
};
use hpm_execution_ir::{AccessMode, ResourceKey};
use hpm_kernel::{
    CheckpointAttestation, RewriteProofInput, Rounding, checked_mul_div_u128, net_opposing_flows,
    verify_netting_rewrite, verify_topo_order,
};

use crate::dag::{
    AmountResolution, BorrowCapEnforcement, CheckpointSensitivity, EntitlementClass, FlowDagArena,
    FlowDirection, FlowNodePayload, IntermediateYieldRequirement, MakinaLockStatus,
    PreAsyncSafetyFlags, ReachabilityScratch,
};
use crate::error::FlowGraphError;
use crate::passes::pooling::ContractionState;
use crate::passes::{
    AvailabilityKey, BundleGuardRequirement, CustodyKey, FlowPlannerConfig,
    OptimizationAccumulator, PlannedBundle, PreAsyncDecision, RewriteWitness, WaveAdmissionOutcome,
};

/// Estimated EVM + bridge relayer gas overhead saved per eliminated bridge leg.
const GAS_SAVED_PER_ELIMINATED_BRIDGE: u64 = 180_000;

/// Runs Pass 5 (Cross-Chain Minimum-Movement & Async Boundary Splitting).
///
/// # Errors
///
/// Returns [`FlowGraphError`] on graph corruption, cycle introduction, or capacity overflow.
pub fn run_pass5_cross_chain(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<Vec<GraphIdx>, FlowGraphError> {
    eliminate_round_trip_bridges(arena, acc)?;
    cancel_bidirectional_bridges(arena, acc)?;
    consolidate_same_direction_bridges(arena, acc)?;

    let topo = arena.topo_order_verified()?;
    partition_waves_and_bundles(arena, config, &topo, acc)?;
    Ok(topo)
}

/// 5A-1: Collapses `Chain A -> Chain B -> Chain A` round-trip bridges for the same fungible asset
/// family and owner whenever no intermediate destination yield or intervening onchain write lies
/// between the legs.
fn eliminate_round_trip_bridges(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let bridge_nodes: Vec<GraphIdx> = arena
        .vertices()
        .iter()
        .filter(|v| {
            v.is_active()
                && v.makina_lock != MakinaLockStatus::LockedInApprovedLeaf
                && v.entitlements.is_empty()
                && matches!(
                    v.payload,
                    FlowNodePayload::BridgeLeg {
                        amount,
                        amount_resolution: AmountResolution::Resolved,
                        intermediate_yield: IntermediateYieldRequirement::None,
                        ..
                    } if amount > 0
                )
        })
        .map(|v| v.idx)
        .collect();

    if bridge_nodes.len() < 2 {
        return Ok(());
    }

    let out_adj = arena.build_out_adjacency();
    let in_adj = arena.build_in_adjacency();
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());

    for &b1 in &bridge_nodes {
        let Ok(b1_i) = usize::try_from(b1.0) else {
            continue;
        };
        for &b2 in &bridge_nodes {
            let Ok(b2_i) = usize::try_from(b2.0) else {
                continue;
            };
            if b1 == b2 {
                continue;
            }
            let Some(leg1) = extract_bridge_info(arena, b1) else {
                continue;
            };
            let Some(leg2) = extract_bridge_info(arena, b2) else {
                continue;
            };
            if !bridge_pair_is_cancellable(&leg1, &leg2)
                || !scratch.has_path(&out_adj, b1_i, b2_i)
                || scratch.has_intervening_write(arena, &out_adj, &in_adj, b1_i, b2_i)
            {
                continue;
            }

            let _ = try_cancel_bridge_pair(arena, b1, b2, &leg1, &leg2, acc)?;
        }
    }
    Ok(())
}

/// 5A-2: Cancels concurrent opposing bidirectional bridges (`A -> B` and `B -> A`) within the same
/// custody owner/scope, sender/executor, and exact reciprocal `(asset_in, asset_out)` pair,
/// strictly requiring empty receipt entitlements, preserving `IntermediateYieldRequirement`, and
/// verifying dual-chain conservation & destination minima proofs on BOTH chains (`M12`).
fn cancel_bidirectional_bridges(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type PairKey = (
        Address,
        String,
        Address,
        Address,
        Chain,
        Chain,
        AssetId,
        AssetId,
    );
    let mut forward: BTreeMap<PairKey, Vec<GraphIdx>> = BTreeMap::new();
    let mut reverse: BTreeMap<PairKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active()
            || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf
            || !vertex.entitlements.is_empty()
        {
            continue;
        }
        if let FlowNodePayload::BridgeLeg {
            source_chain,
            dest_chain,
            asset_in,
            asset_out,
            amount,
            amount_resolution: AmountResolution::Resolved,
            intermediate_yield: IntermediateYieldRequirement::None,
            ..
        } = &vertex.payload
        {
            if *amount == 0 || source_chain == dest_chain {
                continue;
            }
            let custody = CustodyKey::from_vertex(vertex);
            let (low, high, low_asset, high_asset, is_forward) = if source_chain < dest_chain {
                (*source_chain, *dest_chain, *asset_in, *asset_out, true)
            } else {
                (*dest_chain, *source_chain, *asset_out, *asset_in, false)
            };
            let key = (
                custody.owner,
                custody.scope_tag,
                vertex.sender,
                vertex.executor,
                low,
                high,
                low_asset,
                high_asset,
            );
            if is_forward {
                forward.entry(key).or_default().push(vertex.idx);
            } else {
                reverse.entry(key).or_default().push(vertex.idx);
            }
        }
    }

    let out_adj = arena.build_out_adjacency();
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());

    for (key, mut fwd_nodes) in forward {
        let Some(mut rev_nodes) = reverse.remove(&key) else {
            continue;
        };
        fwd_nodes.sort_unstable();
        rev_nodes.sort_unstable();
        cancel_bidirectional_group(arena, &fwd_nodes, &rev_nodes, &out_adj, &mut scratch, acc)?;
    }
    Ok(())
}

fn cancel_bidirectional_group(
    arena: &mut FlowDagArena,
    fwd_nodes: &[GraphIdx],
    rev_nodes: &[GraphIdx],
    out_adj: &[smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    for &f_idx in fwd_nodes {
        let Ok(f_i) = usize::try_from(f_idx.0) else {
            continue;
        };
        for &r_idx in rev_nodes {
            let Ok(r_i) = usize::try_from(r_idx.0) else {
                continue;
            };
            // Causally dependent opposing bridges are round-trips handled by 5A-1; never
            // cancel across an intervening destination write or required yield hop.
            if scratch.has_path(out_adj, f_i, r_i) || scratch.has_path(out_adj, r_i, f_i) {
                continue;
            }
            let Some(f_info) = extract_bridge_info(arena, f_idx) else {
                continue;
            };
            let Some(r_info) = extract_bridge_info(arena, r_idx) else {
                continue;
            };
            if !bridge_pair_is_cancellable(&f_info, &r_info) {
                continue;
            }
            if let Some(netted) =
                try_cancel_bridge_pair(arena, f_idx, r_idx, &f_info, &r_info, acc)?
            {
                acc.netted_flows.push(NettedFlowRecord {
                    chain: f_info.source_chain,
                    asset: f_info.asset_in,
                    netted_amount_raw: netted.to_string(),
                    supplier_position: f_info.position_id,
                    consumer_position: r_info.position_id,
                });
            }
        }
    }
    Ok(())
}

/// 5A-3: Consolidates multiple same-direction resolved bridges sharing full execution, custody,
/// availability, wave, and intermediate-yield compatibility keys using live [`ContractionState`]
/// cycle checking so candidate-to-candidate paths (`cand1 -> X -> cand2`) can never create cycles
/// and entitlements / required boundaries are never dropped.
fn consolidate_same_direction_bridges(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type DirKey = (
        Chain,
        Chain,
        ProtocolId,
        AssetId,
        AssetId,
        CustodyKey,
        Address,
        Address,
        AvailabilityKey,
        u16,
        IntermediateYieldRequirement,
    );
    let mut groups: BTreeMap<DirKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::BridgeLeg {
            protocol,
            source_chain,
            dest_chain,
            asset_in,
            asset_out,
            amount,
            amount_resolution: AmountResolution::Resolved,
            intermediate_yield,
            ..
        } = &vertex.payload
            && *amount > 0
        {
            groups
                .entry((
                    *source_chain,
                    *dest_chain,
                    *protocol,
                    *asset_in,
                    *asset_out,
                    CustodyKey::from_vertex(vertex),
                    vertex.sender,
                    vertex.executor,
                    AvailabilityKey::from(vertex.availability),
                    vertex.wave,
                    *intermediate_yield,
                ))
                .or_default()
                .push(vertex.idx);
        }
    }

    let mut state = ContractionState::from_arena(arena);

    for (_key, mut indices) in groups {
        if indices.len() < 2 {
            continue;
        }
        indices.sort_unstable();
        let _ = consolidate_bridge_group(arena, &indices, &mut state, acc)?;
    }

    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "single cohesive cycle-checked contraction pass preserving edges, resources, and boundaries"
)]
fn consolidate_bridge_group(
    arena: &mut FlowDagArena,
    indices: &[GraphIdx],
    state: &mut ContractionState,
    acc: &mut OptimizationAccumulator,
) -> Result<bool, FlowGraphError> {
    let Some(&rep) = indices.first() else {
        return Ok(false);
    };
    let (mut total_amount, mut total_min_dest) = if let Some(node) = arena.get(rep)
        && let FlowNodePayload::BridgeLeg {
            amount,
            min_dest_amount,
            ..
        } = node.payload
    {
        (amount, min_dest_amount)
    } else {
        (0u128, 0u128)
    };

    let mut merged = Vec::new();
    for &cand in indices.iter().skip(1) {
        // Require identical receipt entitlements so merging never conflates distinct entitlement
        // classes or silently drops an entitlement attached to `cand`.
        let entitlements_compatible = match (arena.get(rep), arena.get(cand)) {
            (Some(r), Some(c)) => r.entitlements == c.entitlements,
            _ => false,
        };
        if !entitlements_compatible || !state.can_contract_independent(rep, cand) {
            continue;
        }
        if let Some(node) = arena.get(cand)
            && let FlowNodePayload::BridgeLeg {
                amount,
                min_dest_amount,
                ..
            } = node.payload
        {
            total_amount = total_amount
                .checked_add(amount)
                .ok_or(FlowGraphError::CapacityExceeded)?;
            total_min_dest = total_min_dest
                .checked_add(min_dest_amount)
                .ok_or(FlowGraphError::CapacityExceeded)?;
            state.record_contraction(rep, cand);
            merged.push(cand);
        }
    }

    if merged.is_empty() {
        return Ok(false);
    }

    if let Some(rep_node) = arena.get_mut(rep)
        && let FlowNodePayload::BridgeLeg {
            amount,
            min_dest_amount,
            ..
        } = &mut rep_node.payload
    {
        *amount = total_amount;
        *min_dest_amount = total_min_dest;
    }

    let mut rep_boundary = arena.get(rep).and_then(|n| n.produced_boundary);
    let mut remapped_boundaries: Vec<(BoundaryId, BoundaryId)> = Vec::new();
    let mut extra_required_boundaries: Vec<BoundaryId> = Vec::new();
    let mut extra_resources = Vec::new();
    let mut replacements = BTreeMap::new();
    for dup in merged {
        let dup_boundary = arena.get(dup).and_then(|n| n.produced_boundary);
        if let Some(dup_b) = dup_boundary {
            if let Some(rep_b) = rep_boundary {
                if dup_b != rep_b {
                    remapped_boundaries.push((dup_b, rep_b));
                }
            } else {
                rep_boundary = Some(dup_b);
            }
        }
        if let Some(node) = arena.get_mut(dup) {
            extra_required_boundaries.extend(node.required_boundaries.iter().copied());
            extra_resources.extend(node.resources.iter().copied());
            node.state = NodeStateDto::OptimizedAway;
        }
        replacements.insert(dup, rep);
        acc.eliminated_bridges_count = acc.eliminated_bridges_count.saturating_add(1);
        acc.estimated_gas_saved_units = acc
            .estimated_gas_saved_units
            .saturating_add(GAS_SAVED_PER_ELIMINATED_BRIDGE);
    }
    if let Some(rep_node) = arena.get_mut(rep) {
        if let Some(rep_b) = rep_boundary {
            rep_node.produced_boundary = Some(rep_b);
        }
        for req_b in extra_required_boundaries {
            if !rep_node.required_boundaries.contains(&req_b) {
                rep_node.required_boundaries.push(req_b);
            }
        }
        rep_node.required_boundaries.sort_unstable();
        for res in extra_resources {
            if !rep_node.resources.contains(&res) {
                rep_node.resources.push(res);
            }
        }
    }
    for (old_b, new_b) in remapped_boundaries {
        remap_or_clear_boundary(arena, old_b, Some(new_b));
    }
    arena.redirect_edges_batch(&replacements);
    Ok(true)
}

/// Rewrites every vertex referencing `old_boundary` either to `Some(new_boundary)` (on Pass 5A-3
/// bridge consolidation) or removes it (`None`, when a cancelled bridge is satisfied locally).
fn remap_or_clear_boundary(
    arena: &mut FlowDagArena,
    old_boundary: BoundaryId,
    replacement: Option<BoundaryId>,
) {
    for vertex in arena.vertices_mut() {
        let mut touched = false;
        for req in &mut vertex.required_boundaries {
            if *req == old_boundary {
                touched = true;
                if let Some(new_b) = replacement {
                    *req = new_b;
                }
            }
        }
        if replacement.is_none() {
            vertex.required_boundaries.retain(|b| *b != old_boundary);
        } else if touched {
            vertex.required_boundaries.sort_unstable();
            vertex.required_boundaries.dedup();
        }
        if vertex.availability == Availability::AfterReceipt(old_boundary) {
            vertex.availability = match replacement {
                Some(new_b) => Availability::AfterReceipt(new_b),
                None => vertex
                    .required_boundaries
                    .first()
                    .copied()
                    .map_or(Availability::InTx(BatchId(0)), Availability::AfterReceipt),
            };
        }
    }
}

/// 5B: Partitions vertices into execution waves under `ParallelPreAsync` (5-precondition gated)
/// vs `SequentialSourceFirst`, materializing convex acyclic [`AtomicBundle`]s and explicit
/// [`AsyncBoundary`] barriers carrying real producer `BoundaryId`s (`FC-07`).
fn partition_waves_and_bundles(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    topo: &[GraphIdx],
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let bridge_info = collect_bridges_and_depths(arena, config, topo, acc)?;
    let waves = assign_execution_waves(arena, config, topo, &bridge_info, acc);

    // Assign waves, propagated producer boundaries, and availability epochs onto arena vertices.
    for vertex in arena.vertices_mut() {
        if let Ok(i) = usize::try_from(vertex.idx.0)
            && let Some(&w) = waves.get(i)
        {
            vertex.wave = w;
            if let Some(req_set) = bridge_info.node_boundaries.get(i) {
                for &b_id in req_set {
                    if !vertex.required_boundaries.contains(&b_id) {
                        vertex.required_boundaries.push(b_id);
                    }
                }
            }
            if w >= 1 && vertex.is_onchain_write() {
                // If deferred without a direct causal bridge edge (e.g. failed ParallelPreAsync
                // precondition or SequentialSourceFirst), bind the inbound chain's bridge boundary!
                if vertex.required_boundaries.is_empty()
                    && let Some(inbound) =
                        bridge_info.inbound_boundaries_by_chain.get(&vertex.chain)
                {
                    for &b_id in inbound {
                        if !vertex.required_boundaries.contains(&b_id) {
                            vertex.required_boundaries.push(b_id);
                        }
                    }
                }
                vertex.required_boundaries.sort_unstable();
                let primary_boundary = vertex
                    .required_boundaries
                    .first()
                    .copied()
                    .unwrap_or_else(|| BoundaryId(u32::from(w.saturating_sub(1))));
                vertex.availability = Availability::AfterReceipt(primary_boundary);
            }
        }
    }

    materialize_bundles_and_boundaries(arena, topo, &bridge_info.active_bridges, acc)
}

struct BridgeDepthInfo {
    active_bridges: Vec<BridgeSummary>,
    dest_chains: BTreeSet<Chain>,
    primary_source_chains: BTreeSet<Chain>,
    inbound_boundaries_by_chain: BTreeMap<Chain, Vec<BoundaryId>>,
    bridge_depth: Vec<u16>,
    node_boundaries: Vec<BTreeSet<BoundaryId>>,
    out_edges_by_node: Vec<Vec<(usize, DependencyKind)>>,
}

fn resolve_bridge_boundary_id(
    existing: Option<BoundaryId>,
    used_boundaries: &mut BTreeSet<u32>,
    assigned_bridge_ids: &mut BTreeSet<u32>,
) -> Result<BoundaryId, FlowGraphError> {
    if let Some(bid) = existing
        && assigned_bridge_ids.insert(bid.0)
    {
        used_boundaries.insert(bid.0);
        return Ok(bid);
    }
    let mut candidate = 0u32;
    while used_boundaries.contains(&candidate) || assigned_bridge_ids.contains(&candidate) {
        candidate = candidate
            .checked_add(1)
            .ok_or(FlowGraphError::CapacityExceeded)?;
    }
    used_boundaries.insert(candidate);
    assigned_bridge_ids.insert(candidate);
    Ok(BoundaryId(candidate))
}

fn collect_used_boundary_ids(arena: &FlowDagArena) -> BTreeSet<u32> {
    let mut used_boundaries: BTreeSet<u32> = BTreeSet::new();
    for vertex in arena.vertices() {
        if let Some(pb) = vertex.produced_boundary {
            used_boundaries.insert(pb.0);
        }
        if let Availability::AfterReceipt(b) = vertex.availability {
            used_boundaries.insert(b.0);
        }
        for &b in &vertex.required_boundaries {
            used_boundaries.insert(b.0);
        }
    }
    used_boundaries
}

fn collect_bridges_and_depths(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    topo: &[GraphIdx],
    acc: &mut OptimizationAccumulator,
) -> Result<BridgeDepthInfo, FlowGraphError> {
    let n = arena.node_count();
    let mut bridge_depth = vec![0u16; n];
    let mut node_boundaries: Vec<BTreeSet<BoundaryId>> = vec![BTreeSet::new(); n];
    let mut active_bridges: Vec<BridgeSummary> = Vec::new();
    let mut dest_chains: BTreeSet<Chain> = BTreeSet::new();
    let mut source_chains: BTreeSet<Chain> = BTreeSet::new();
    let mut inbound_boundaries_by_chain: BTreeMap<Chain, Vec<BoundaryId>> = BTreeMap::new();

    // Blocker #2 (FC-07): Pre-collect all compiler/IR-assigned boundary IDs so we NEVER renumber
    // compiler bridge producer IDs or collide with explicit consumer boundary IDs.
    let mut used_boundaries = collect_used_boundary_ids(arena);
    let mut assigned_bridge_ids: BTreeSet<u32> = BTreeSet::new();

    for vertex in arena.vertices_mut() {
        if let Ok(i) = usize::try_from(vertex.idx.0)
            && let Some(slot) = node_boundaries.get_mut(i)
        {
            slot.extend(vertex.required_boundaries.iter().copied());
        }
        if vertex.is_active()
            && let FlowNodePayload::BridgeLeg {
                protocol,
                source_chain,
                dest_chain,
                amount,
                amount_resolution,
                expected_p50_secs,
                expected_p95_secs,
                ..
            } = &vertex.payload
            && (*amount > 0 || *amount_resolution == AmountResolution::Unresolved)
        {
            if *amount_resolution == AmountResolution::Unresolved {
                acc.diagnostics.push(Diagnostic::new(
                    DiagCode::E4007,
                    format!(
                        "bridge `{}` ({source_chain} -> {dest_chain}) has unresolved SSA input amount; emitting AsyncBoundary and blocking approval until concrete amount is resolved",
                        vertex.label
                    ),
                ));
            }
            let boundary_id = resolve_bridge_boundary_id(
                vertex.produced_boundary,
                &mut used_boundaries,
                &mut assigned_bridge_ids,
            )?;
            vertex.produced_boundary = Some(boundary_id);
            active_bridges.push(BridgeSummary {
                boundary_id,
                node: vertex.idx,
                protocol: *protocol,
                source_chain: *source_chain,
                dest_chain: *dest_chain,
                expected_p50_secs: *expected_p50_secs,
                expected_p95_secs: *expected_p95_secs,
            });
            source_chains.insert(*source_chain);
            dest_chains.insert(*dest_chain);
            inbound_boundaries_by_chain
                .entry(*dest_chain)
                .or_default()
                .push(boundary_id);
        }
    }

    // Pure primary sources = source chains that are NOT themselves inbound destinations,
    // plus any explicit `config.primary_source_chain`.
    let mut primary_source_chains: BTreeSet<Chain> = source_chains
        .iter()
        .copied()
        .filter(|c| !dest_chains.contains(c))
        .collect();
    if let Some(primary) = config.primary_source_chain {
        primary_source_chains.insert(primary);
    }

    let active_bridge_meta: BTreeMap<GraphIdx, (Chain, BoundaryId)> = active_bridges
        .iter()
        .map(|b| (b.node, (b.dest_chain, b.boundary_id)))
        .collect();
    let node_chains: Vec<Chain> = arena.vertices().iter().map(|v| v.chain).collect();
    for edge in arena.edges_mut() {
        if let Some(&(dest_chain, _)) = active_bridge_meta.get(&edge.from)
            && let Ok(to_i) = usize::try_from(edge.to.0)
            && node_chains.get(to_i).copied() == Some(dest_chain)
        {
            edge.kind = DependencyKind::AsyncBridgeArrival;
        }
    }

    let out_edges_by_node = index_edges_by_from(arena);
    propagate_bridge_depths(
        topo,
        &out_edges_by_node,
        &active_bridge_meta,
        &mut bridge_depth,
        &mut node_boundaries,
    );

    Ok(BridgeDepthInfo {
        active_bridges,
        dest_chains,
        primary_source_chains,
        inbound_boundaries_by_chain,
        bridge_depth,
        node_boundaries,
        out_edges_by_node,
    })
}

fn propagate_bridge_depths(
    topo: &[GraphIdx],
    out_edges_by_node: &[Vec<(usize, DependencyKind)>],
    active_bridge_meta: &BTreeMap<GraphIdx, (Chain, BoundaryId)>,
    bridge_depth: &mut [u16],
    node_boundaries: &mut [BTreeSet<BoundaryId>],
) {
    for &u in topo {
        let Ok(u_i) = usize::try_from(u.0) else {
            continue;
        };
        let u_depth = bridge_depth.get(u_i).copied().unwrap_or(0);
        let u_boundaries = node_boundaries.get(u_i).cloned().unwrap_or_default();
        let produced_boundary = active_bridge_meta.get(&u).map(|&(_, b)| b);

        if let Some(edges) = out_edges_by_node.get(u_i) {
            for &(v_idx, kind) in edges {
                if kind == DependencyKind::ResourceOrder {
                    continue;
                }
                let step: u16 = u16::from(kind == DependencyKind::AsyncBridgeArrival);
                let next_depth = u_depth.saturating_add(step);
                if let Some(slot) = bridge_depth.get_mut(v_idx) {
                    *slot = (*slot).max(next_depth);
                }
                if let Some(v_set) = node_boundaries.get_mut(v_idx) {
                    for &b in &u_boundaries {
                        v_set.insert(b);
                    }
                    if kind == DependencyKind::AsyncBridgeArrival
                        && let Some(b_id) = produced_boundary
                    {
                        v_set.insert(b_id);
                    }
                }
            }
        }
    }
}

struct PreAsyncContext {
    post_async_lane_locks: BTreeMap<Chain, BTreeSet<ResourceKey>>,
    post_async_senders: BTreeMap<Chain, BTreeSet<Address>>,
    post_async_lending: BTreeMap<Chain, BTreeSet<(Address, ProtocolId)>>,
    wave0_native_spend: BTreeMap<(Chain, Address), u128>,
    wave0_asset_spend: BTreeMap<(Chain, Address, AssetId), u128>,
    wave0_tx_gas_fee_wei: BTreeMap<(Chain, Address), u128>,
    cross_chain_coupled: Vec<bool>,
}

type AssetSpendKey = (Chain, Address, AssetId);
type VertexAssetSpends = smallvec::SmallVec<[(AssetSpendKey, u128); 2]>;

fn vertex_asset_spends(vertex: &crate::dag::FlowVertex, owner: Address) -> VertexAssetSpends {
    let mut spends: VertexAssetSpends = smallvec::SmallVec::new();
    let payload_spend = match &vertex.payload {
        FlowNodePayload::SwapLeg {
            asset_in,
            amount_in,
            ..
        } if *amount_in > 0 => Some((*asset_in, *amount_in)),
        FlowNodePayload::LendingAction { asset, amount, .. }
            if *amount > 0
                && matches!(vertex.kind, FlowNodeKind::Deposit | FlowNodeKind::Repay) =>
        {
            Some((*asset, *amount))
        }
        FlowNodePayload::TokenObligation {
            asset,
            direction: FlowDirection::Demand,
            amount,
            ..
        } if *amount > 0 => Some((*asset, *amount)),
        _ => None,
    };

    if let Some((asset, required)) = payload_spend {
        spends.push(((vertex.chain, owner, asset), required));
    }

    for res in &vertex.resources {
        if res.mode == AccessMode::Write
            && let ResourceKey::WalletBalance {
                chain,
                owner: lock_owner,
                asset,
            } = res.key
        {
            let required = match &vertex.payload {
                FlowNodePayload::SwapLeg { amount_in, .. } => *amount_in,
                FlowNodePayload::LendingAction { amount, .. }
                | FlowNodePayload::TokenObligation { amount, .. } => *amount,
                _ => 0,
            };
            if required > 0 {
                let key = (chain, lock_owner, asset);
                if let Some((_, existing)) = spends.iter_mut().find(|(k, _)| *k == key) {
                    if required > *existing {
                        *existing = required;
                    }
                } else {
                    spends.push((key, required));
                }
            }
        }
    }

    spends
}

fn vertex_native_spend_wei(vertex: &crate::dag::FlowVertex) -> u128 {
    let native = AssetId::native(vertex.chain);
    match &vertex.payload {
        FlowNodePayload::SwapLeg {
            asset_in,
            amount_in,
            ..
        } if *asset_in == native => *amount_in,
        FlowNodePayload::LendingAction { asset, amount, .. }
            if *asset == native
                && matches!(vertex.kind, FlowNodeKind::Deposit | FlowNodeKind::Repay) =>
        {
            *amount
        }
        FlowNodePayload::TokenObligation {
            asset,
            direction: FlowDirection::Demand,
            amount,
            ..
        } if *asset == native => *amount,
        _ => 0,
    }
}

fn build_cross_chain_coupled_flags(arena: &FlowDagArena) -> Vec<bool> {
    let mut cross_chain_coupled = vec![false; arena.node_count()];
    for edge in arena.edges() {
        if let (Some(u), Some(v)) = (arena.get(edge.from), arena.get(edge.to))
            && u.chain != v.chain
        {
            if let Ok(ui) = usize::try_from(u.idx.0)
                && let Some(slot) = cross_chain_coupled.get_mut(ui)
            {
                *slot = true;
            }
            if let Ok(vi) = usize::try_from(v.idx.0)
                && let Some(slot) = cross_chain_coupled.get_mut(vi)
            {
                *slot = true;
            }
        }
    }
    cross_chain_coupled
}

fn build_pre_async_context(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    waves: &[u16],
    cross_chain_coupled: Vec<bool>,
) -> PreAsyncContext {
    let mut post_async_lane_locks: BTreeMap<Chain, BTreeSet<ResourceKey>> = BTreeMap::new();
    let mut post_async_senders: BTreeMap<Chain, BTreeSet<Address>> = BTreeMap::new();
    let mut post_async_lending: BTreeMap<Chain, BTreeSet<(Address, ProtocolId)>> = BTreeMap::new();
    let mut wave0_native_spend: BTreeMap<(Chain, Address), u128> = BTreeMap::new();
    let mut wave0_asset_spend: BTreeMap<(Chain, Address, AssetId), u128> = BTreeMap::new();
    let mut wave0_tx_gas_fee_wei: BTreeMap<(Chain, Address), u128> = BTreeMap::new();

    for vertex in arena.vertices() {
        let Ok(i) = usize::try_from(vertex.idx.0) else {
            continue;
        };
        if !vertex.is_active() {
            continue;
        }
        let w = waves.get(i).copied().unwrap_or(0);
        if w >= 1 {
            let set = post_async_lane_locks.entry(vertex.chain).or_default();
            for res in &vertex.resources {
                set.insert(res.key);
            }
            if vertex.is_onchain_write() {
                post_async_senders
                    .entry(vertex.chain)
                    .or_default()
                    .insert(vertex.sender);
            }
            if let FlowNodePayload::LendingAction { protocol, .. } = &vertex.payload {
                let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
                post_async_lending
                    .entry(vertex.chain)
                    .or_default()
                    .insert((owner, *protocol));
            }
        } else {
            let spend = vertex_native_spend_wei(vertex);
            if spend > 0 {
                let entry = wave0_native_spend
                    .entry((vertex.chain, vertex.sender))
                    .or_insert(0);
                *entry = entry.saturating_add(spend);
            }
            let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
            for (asset_key, amt) in vertex_asset_spends(vertex, owner) {
                let entry = wave0_asset_spend.entry(asset_key).or_insert(0);
                *entry = entry.saturating_add(amt);
            }
            if vertex.is_onchain_write() {
                let fee_entry = wave0_tx_gas_fee_wei
                    .entry((vertex.chain, vertex.sender))
                    .or_insert(0);
                *fee_entry = fee_entry.saturating_add(config.min_wave0_tx_gas_fee_per_node_wei);
            }
        }
    }

    for (key, computed_fee) in &mut wave0_tx_gas_fee_wei {
        if let Some(&explicit) = config.estimated_wave0_gas_fee_wei.get(key)
            && explicit > *computed_fee
        {
            *computed_fee = explicit;
        }
    }

    PreAsyncContext {
        post_async_lane_locks,
        post_async_senders,
        post_async_lending,
        wave0_native_spend,
        wave0_asset_spend,
        wave0_tx_gas_fee_wei,
        cross_chain_coupled,
    }
}

/// Runs `ParallelPreAsync` deferral and Wave 1+ conflict lock construction to a fixed point (`M12`),
/// ensuring Wave 1+ locks include ALL deferred independent nodes and demoting any conflicting Wave
/// 0 candidate cleanly until convergence.
fn assign_execution_waves(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    topo: &[GraphIdx],
    info: &BridgeDepthInfo,
    acc: &mut OptimizationAccumulator,
) -> Vec<u16> {
    let mut waves = info.bridge_depth.clone();
    let has_cross_chain_bridges = !info.active_bridges.is_empty();
    let cross_chain_coupled = build_cross_chain_coupled_flags(arena);

    let is_inbound_dest = |chain: Chain| -> bool {
        has_cross_chain_bridges
            && info.dest_chains.contains(&chain)
            && !info.primary_source_chains.contains(&chain)
    };

    // Monotonic fixed-point loop: waves only increase (0 -> 1+); guaranteed to terminate in <= n+1 rounds.
    let mut final_ctx = loop {
        let pre_ctx = build_pre_async_context(arena, config, &waves, cross_chain_coupled.clone());
        let mut changed = false;

        for &idx in topo {
            let Ok(i) = usize::try_from(idx.0) else {
                continue;
            };
            if waves.get(i).copied().unwrap_or(0) >= 1 {
                continue;
            }
            let Some(vertex) = arena.get(idx) else {
                continue;
            };
            if !vertex.is_active() || !is_inbound_dest(vertex.chain) {
                continue;
            }
            let should_defer = match config.async_strategy {
                AsyncExecutionStrategy::SequentialSourceFirst => true,
                AsyncExecutionStrategy::ParallelPreAsync => {
                    !verify_pre_async_flags(vertex, 0, config, &pre_ctx).all_satisfied()
                }
            };
            if should_defer && let Some(w) = waves.get_mut(i) {
                *w = 1;
                changed = true;
            }
        }

        // Enforce wave monotonicity across ALL edges (including ResourceOrder).
        for &u in topo {
            let Ok(u_i) = usize::try_from(u.0) else {
                continue;
            };
            let u_wave = waves.get(u_i).copied().unwrap_or(0);
            if let Some(edges) = info.out_edges_by_node.get(u_i) {
                for &(v_idx, kind) in edges {
                    let min_v = if kind == DependencyKind::AsyncBridgeArrival {
                        u_wave.saturating_add(1)
                    } else {
                        u_wave
                    };
                    if let Some(slot) = waves.get_mut(v_idx)
                        && min_v > *slot
                    {
                        *slot = min_v;
                        changed = true;
                    }
                }
            }
        }

        if !changed {
            break pre_ctx;
        }
    };

    // Emit final converged audit decisions once per independent inbound destination node.
    for &idx in topo {
        let Ok(i) = usize::try_from(idx.0) else {
            continue;
        };
        if info.bridge_depth.get(i).copied().unwrap_or(0) >= 1 {
            continue;
        }
        let Some(vertex) = arena.get(idx) else {
            continue;
        };
        if vertex.is_active() && is_inbound_dest(vertex.chain) {
            let assigned = waves.get(i).copied().unwrap_or(0);
            record_final_dest_decision(config, vertex, assigned, &final_ctx, acc);
        }
    }
    let _ = &mut final_ctx;

    waves
}

fn record_final_dest_decision(
    config: &FlowPlannerConfig,
    vertex: &crate::dag::FlowVertex,
    assigned_wave: u16,
    pre_ctx: &PreAsyncContext,
    acc: &mut OptimizationAccumulator,
) {
    match config.async_strategy {
        AsyncExecutionStrategy::SequentialSourceFirst => {
            acc.pre_async_decisions.push(PreAsyncDecision {
                node: vertex.idx,
                chain: vertex.chain,
                outcome: WaveAdmissionOutcome::DeferredPostAsync,
                assigned_wave,
                missing_preconditions_mask: 0,
                reason: "sequential_source_first defers all destination-chain atomics past AsyncBoundary"
                    .to_owned(),
            });
        }
        AsyncExecutionStrategy::ParallelPreAsync => {
            if assigned_wave == 0 {
                acc.pre_async_decisions.push(PreAsyncDecision {
                    node: vertex.idx,
                    chain: vertex.chain,
                    outcome: WaveAdmissionOutcome::AdmittedWave0,
                    assigned_wave: 0,
                    missing_preconditions_mask: 0,
                    reason: String::new(),
                });
            } else {
                let effective = verify_pre_async_flags(vertex, assigned_wave, config, pre_ctx);
                let missing = effective.missing_mask();
                let reason = if missing == 0 {
                    "deferred due to upstream dependency on a Wave 1+ vertex".to_owned()
                } else {
                    describe_missing_preconditions(missing)
                };
                acc.pre_async_decisions.push(PreAsyncDecision {
                    node: vertex.idx,
                    chain: vertex.chain,
                    outcome: WaveAdmissionOutcome::DeferredPostAsync,
                    assigned_wave,
                    missing_preconditions_mask: missing,
                    reason,
                });
            }
        }
    }
}

fn collect_member_boundaries_and_guards(
    arena: &mut FlowDagArena,
    bundle_id: u32,
    members: &[GraphIdx],
) -> (Vec<BoundaryId>, Vec<BundleGuardRequirement>) {
    let mut req_bounds: BTreeSet<BoundaryId> = BTreeSet::new();
    let mut req_guards: BTreeSet<BundleGuardRequirement> = BTreeSet::new();
    for &m in members {
        if let Some(v) = arena.get_mut(m) {
            v.bundle_id = Some(bundle_id);
            for &b_id in &v.required_boundaries {
                req_bounds.insert(b_id);
            }
            if let FlowNodePayload::BorrowCapAssertion {
                enforcement:
                    BorrowCapEnforcement::EnforcedByGuard {
                        guard_address,
                        checks_digest,
                        debt_token,
                        account,
                        max_debt_raw,
                    },
                ..
            } = v.payload
            {
                req_guards.insert(BundleGuardRequirement {
                    bundle_id,
                    guard_address,
                    checks_digest,
                    debt_token,
                    account,
                    max_debt_raw,
                });
            }
        }
    }
    (
        req_bounds.into_iter().collect(),
        req_guards.into_iter().collect(),
    )
}

type BundleKey = (u16, Chain, TargetSortKey, Address, Address, Option<BatchId>);

struct MaterializedBundles {
    bundles: Vec<AtomicBundle>,
    planned_bundles: Vec<PlannedBundle>,
    required_bundle_guards: Vec<BundleGuardRequirement>,
}

fn build_bundle_outputs(
    arena: &mut FlowDagArena,
    bundle_members: Vec<(BundleKey, Vec<GraphIdx>)>,
) -> Result<MaterializedBundles, FlowGraphError> {
    let mut bundles: Vec<AtomicBundle> = Vec::with_capacity(bundle_members.len());
    let mut planned_bundles: Vec<PlannedBundle> = Vec::with_capacity(bundle_members.len());
    let mut required_bundle_guards: Vec<BundleGuardRequirement> = Vec::new();
    for (b_idx, ((wave, chain, target_key, sender, executor, _batch), members)) in
        bundle_members.into_iter().enumerate()
    {
        let bundle_id = u32::try_from(b_idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
        let target = target_key.into_target();
        let (required_boundaries, bundle_guards) =
            collect_member_boundaries_and_guards(arena, bundle_id, &members);
        required_bundle_guards.extend(bundle_guards.iter().copied());
        let program_id = arena.program_id().unwrap_or(ProgramId(B256::ZERO));
        let plan_bundle_digest = compute_pre_lowering_bundle_digest(
            program_id,
            bundle_id,
            wave,
            chain,
            target,
            sender,
            executor,
            &members,
            &required_boundaries,
        );
        planned_bundles.push(PlannedBundle {
            bundle_id,
            wave,
            chain,
            target,
            sender,
            executor,
            required_boundaries: required_boundaries.clone(),
            required_guards: bundle_guards,
        });
        bundles.push(AtomicBundle {
            bundle_id,
            execution_id: plan_bundle_digest,
            wave,
            chain,
            target,
            sender,
            executor,
            node_indices: members,
            required_boundaries,
            calldata_hash: B256::ZERO,
            approval_digest: plan_bundle_digest,
            simulation: None,
        });
    }
    Ok(MaterializedBundles {
        bundles,
        planned_bundles,
        required_bundle_guards,
    })
}

/// Materializes convex, acyclic [`AtomicBundle`]s respecting explicit `batch_id`s and splitting any
/// group where an external bundle sits on a directed path `A1 -> B1 -> A2`, then verifies the
/// contracted bundle graph via `hpm_kernel::verify_topo_order` and populates explicit
/// [`AsyncBoundary`] barriers.
fn materialize_bundles_and_boundaries(
    arena: &mut FlowDagArena,
    topo: &[GraphIdx],
    active_bridges: &[BridgeSummary],
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let in_adj = arena.build_in_adjacency();
    let mut node_to_bundle: BTreeMap<GraphIdx, u32> = BTreeMap::new();
    let mut open_bundle_for_key: BTreeMap<BundleKey, u32> = BTreeMap::new();
    let mut bundle_members: Vec<(BundleKey, Vec<GraphIdx>)> = Vec::new();
    let mut bundle_out_adj: Vec<Vec<usize>> = Vec::new();

    for &idx in topo {
        let Some(vertex) = arena.get(idx) else {
            continue;
        };
        if !vertex.is_active() || !vertex.is_onchain_write() {
            continue;
        }
        let key: BundleKey = (
            vertex.wave,
            vertex.chain,
            TargetSortKey::from(vertex.target),
            vertex.sender,
            vertex.executor,
            vertex.batch_id,
        );

        let pred_bundles = collect_predecessor_bundles(idx, &in_adj, &node_to_bundle);
        let chosen_bundle = if let Some(&candidate_id) = open_bundle_for_key.get(&key)
            && !would_bundle_merge_cycle(&bundle_out_adj, candidate_id, &pred_bundles)
        {
            candidate_id
        } else {
            let new_id = u32::try_from(bundle_members.len())
                .map_err(|_| FlowGraphError::CapacityExceeded)?;
            bundle_members.push((key, Vec::new()));
            bundle_out_adj.push(Vec::new());
            open_bundle_for_key.insert(key, new_id);
            new_id
        };

        node_to_bundle.insert(idx, chosen_bundle);
        if let Ok(b_u) = usize::try_from(chosen_bundle)
            && let Some((_, members)) = bundle_members.get_mut(b_u)
        {
            members.push(idx);
        }
        for &pred_b in &pred_bundles {
            if pred_b != chosen_bundle
                && let (Ok(pb_i), Ok(cb_i)) =
                    (usize::try_from(pred_b), usize::try_from(chosen_bundle))
                && let Some(adj) = bundle_out_adj.get_mut(pb_i)
                && !adj.contains(&cb_i)
            {
                adj.push(cb_i);
            }
        }
    }

    verify_contracted_bundle_dag_acyclic(&bundle_out_adj)?;

    let mat = build_bundle_outputs(arena, bundle_members)?;
    let boundaries = emit_async_boundaries(arena, active_bridges, &node_to_bundle, &mat.bundles);

    acc.atomic_bundles = mat.bundles;
    acc.planned_bundles = mat.planned_bundles;
    acc.required_bundle_guards = mat.required_bundle_guards;
    acc.async_boundaries = boundaries;
    Ok(())
}

fn emit_async_boundaries(
    arena: &FlowDagArena,
    active_bridges: &[BridgeSummary],
    node_to_bundle: &BTreeMap<GraphIdx, u32>,
    bundles: &[AtomicBundle],
) -> Vec<AsyncBoundary> {
    let mut boundaries: Vec<AsyncBoundary> = Vec::with_capacity(active_bridges.len());
    for bridge in active_bridges {
        let Some(&source_bundle_id) = node_to_bundle.get(&bridge.node) else {
            continue;
        };
        let from_wave = arena.get(bridge.node).map_or(0, |v| v.wave);
        let to_wave = from_wave.saturating_add(1);
        let dependent_bundle_ids: Vec<u32> = bundles
            .iter()
            .filter(|b| {
                b.required_boundaries.contains(&bridge.boundary_id)
                    || (b.chain == bridge.dest_chain && b.wave >= to_wave)
            })
            .map(|b| b.bundle_id)
            .collect();

        boundaries.push(AsyncBoundary {
            boundary_id: bridge.boundary_id.0,
            from_wave,
            to_wave,
            source_chain: bridge.source_chain,
            dest_chain: bridge.dest_chain,
            bridge_protocol: bridge.protocol.tag().to_owned(),
            source_bundle_id,
            dependent_bundle_ids,
            expected_arrival_p50_secs: bridge.expected_p50_secs,
            expected_arrival_p95_secs: bridge.expected_p95_secs,
            requires_fresh_resimulation: true,
            requires_explicit_approval: true,
            status: AsyncBoundaryStatus::Pending,
        });
    }
    boundaries
}

fn collect_predecessor_bundles(
    idx: GraphIdx,
    in_adj: &[smallvec::SmallVec<[usize; 4]>],
    node_to_bundle: &BTreeMap<GraphIdx, u32>,
) -> Vec<u32> {
    let mut pred_bundles = Vec::new();
    let Ok(u_i) = usize::try_from(idx.0) else {
        return pred_bundles;
    };
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(u_i);
    visited.insert(u_i);
    while let Some(cur) = queue.pop_front() {
        if let Some(preds) = in_adj.get(cur) {
            for &p in preds {
                if !visited.insert(p) {
                    continue;
                }
                if let Ok(p_u32) = u32::try_from(p) {
                    if let Some(&b_id) = node_to_bundle.get(&GraphIdx(p_u32)) {
                        if !pred_bundles.contains(&b_id) {
                            pred_bundles.push(b_id);
                        }
                    } else {
                        // Traverse through non-write / optimized-away intermediate vertices!
                        queue.push_back(p);
                    }
                }
            }
        }
    }
    pred_bundles
}

fn would_bundle_merge_cycle(
    bundle_out_adj: &[Vec<usize>],
    candidate_bundle: u32,
    pred_bundles: &[u32],
) -> bool {
    let Ok(start) = usize::try_from(candidate_bundle) else {
        return true;
    };
    let mut targets: BTreeSet<usize> = BTreeSet::new();
    for &pb in pred_bundles {
        if pb != candidate_bundle
            && let Ok(p_i) = usize::try_from(pb)
        {
            targets.insert(p_i);
        }
    }
    if targets.is_empty() {
        return false;
    }
    let mut visited = vec![false; bundle_out_adj.len()];
    let mut queue = VecDeque::new();
    if let Some(v) = visited.get_mut(start) {
        *v = true;
    }
    queue.push_back(start);
    while let Some(u) = queue.pop_front() {
        if let Some(nbrs) = bundle_out_adj.get(u) {
            for &v in nbrs {
                if targets.contains(&v) {
                    return true;
                }
                if let Some(vis) = visited.get_mut(v)
                    && !*vis
                {
                    *vis = true;
                    queue.push_back(v);
                }
            }
        }
    }
    false
}

fn verify_contracted_bundle_dag_acyclic(
    bundle_out_adj: &[Vec<usize>],
) -> Result<(), FlowGraphError> {
    let n = bundle_out_adj.len();
    let mut indegree = vec![0u32; n];
    let mut edges: Vec<(u32, u32)> = Vec::new();
    for (u, nbrs) in bundle_out_adj.iter().enumerate() {
        let u_u32 = u32::try_from(u).map_err(|_| FlowGraphError::CapacityExceeded)?;
        for &v in nbrs {
            let v_u32 = u32::try_from(v).map_err(|_| FlowGraphError::CapacityExceeded)?;
            if let Some(deg) = indegree.get_mut(v) {
                *deg = deg.saturating_add(1);
            }
            edges.push((u_u32, v_u32));
        }
    }
    let mut queue: VecDeque<usize> = VecDeque::new();
    for (i, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(i);
        }
    }
    let mut ranks = vec![0u32; n];
    let mut visited: usize = 0;
    while let Some(u) = queue.pop_front() {
        if let Some(r) = ranks.get_mut(u) {
            *r = u32::try_from(visited).map_err(|_| FlowGraphError::CapacityExceeded)?;
        }
        visited = visited.saturating_add(1);
        if let Some(nbrs) = bundle_out_adj.get(u) {
            for &v in nbrs {
                if let Some(deg) = indegree.get_mut(v) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(v);
                    }
                }
            }
        }
    }
    if visited != n || !verify_topo_order(&edges, &ranks) {
        return Err(FlowGraphError::TopoVerificationFailed);
    }
    Ok(())
}

/// Structurally cross-checks ALL 5 declared [`PreAsyncSafetyFlags`] against verified `config`
/// state (`observed_balances`, `reserved_native_gas_wei`), graph topology, action kind, and Wave
/// 1+ resource/sender/risk locks — NEVER trusting caller flags blindly (`M12`).
fn verify_pre_async_flags(
    vertex: &crate::dag::FlowVertex,
    assigned_wave: u16,
    config: &FlowPlannerConfig,
    pre_ctx: &PreAsyncContext,
) -> PreAsyncSafetyFlags {
    let mut bits = vertex.pre_async_safety.bits();
    let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);

    // Preconditions 3 & 4: Disjoint nonce/allowance/cooldown and risk/pool locks vs Wave 1+.
    if let Some(locks) = pre_ctx.post_async_lane_locks.get(&vertex.chain) {
        for res in &vertex.resources {
            if locks.contains(&res.key) {
                match res.key {
                    ResourceKey::Allowance { .. } | ResourceKey::NonceDomain { .. } => {
                        bits &= !PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN;
                    }
                    ResourceKey::ProtocolRiskAccount { .. }
                    | ResourceKey::ClmmTokenId { .. }
                    | ResourceKey::WalletBalance { .. } => {
                        bits &= !PreAsyncSafetyFlags::DISJOINT_RISK_AND_POOL_LIMITS;
                    }
                }
            }
        }
    }
    if vertex.is_onchain_write()
        && pre_ctx
            .post_async_senders
            .get(&vertex.chain)
            .is_some_and(|senders| senders.contains(&vertex.sender))
    {
        bits &= !PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN;
    }
    if let FlowNodePayload::LendingAction { protocol, .. } = &vertex.payload
        && pre_ctx
            .post_async_lending
            .get(&vertex.chain)
            .is_some_and(|lends| lends.contains(&(owner, *protocol)))
    {
        bits &= !PreAsyncSafetyFlags::DISJOINT_RISK_AND_POOL_LIMITS;
    }

    // Precondition 0: Pre-existing destination inventory verified cumulatively across ALL Wave 0
    // nodes sharing `(chain, owner, asset)` so two Wave 0 nodes can NEVER double-spend `observed`.
    if !has_verified_preexisting_inventory(vertex, owner, assigned_wave, config, pre_ctx) {
        bits &= !PreAsyncSafetyFlags::HAS_PREEXISTING_INVENTORY;
    }

    // Precondition 1 (M12): Explicitly verify ALL three invariants:
    //   (a) reserved_native_gas_wei >= required_wave1_plus_gas_wei (> 0);
    //   (b) non-zero Wave 0 execution tx gas fee accounting (wave0_tx_gas_fee_wei > 0 per
    //       executable Wave 0 node); AND
    //   (c) observed_native_balance >= pre_async_native_spend + wave0_tx_gas_fee_wei + reserved_native_gas_wei!
    if !has_verified_wave0_gas_and_reserve(vertex, assigned_wave, config, pre_ctx) {
        bits &= !PreAsyncSafetyFlags::HAS_RESERVED_NATIVE_GAS;
    }

    // Precondition 2: Structural safety if source leg fails/refunds (forbid Borrow/Withdraw/Bridge,
    // explicit AfterReceipt dependencies, or any cross-chain edge coupling!).
    let is_cross_chain_coupled = usize::try_from(vertex.idx.0)
        .ok()
        .and_then(|i| pre_ctx.cross_chain_coupled.get(i).copied())
        .unwrap_or(false);
    if matches!(
        vertex.kind,
        FlowNodeKind::Borrow | FlowNodeKind::Withdraw | FlowNodeKind::Bridge
    ) || matches!(vertex.availability, Availability::AfterReceipt(_))
        || !vertex.required_boundaries.is_empty()
        || is_cross_chain_coupled
    {
        bits &= !PreAsyncSafetyFlags::SAFE_IF_SOURCE_FAILS;
    }

    PreAsyncSafetyFlags::new(bits)
}

fn has_verified_wave0_gas_and_reserve(
    vertex: &crate::dag::FlowVertex,
    assigned_wave: u16,
    config: &FlowPlannerConfig,
    pre_ctx: &PreAsyncContext,
) -> bool {
    let key = (vertex.chain, vertex.sender);
    let reserved_gas = config
        .reserved_native_gas_wei
        .get(&key)
        .copied()
        .unwrap_or(0);
    let required_wave1_gas = config
        .required_wave1_plus_gas_wei
        .get(&key)
        .copied()
        .unwrap_or(config.min_pre_async_gas_reserve_wei);
    if reserved_gas == 0 || required_wave1_gas == 0 || reserved_gas < required_wave1_gas {
        return false;
    }
    let observed_native = config
        .observed_balances
        .get(&(vertex.chain, vertex.sender, AssetId::native(vertex.chain)))
        .copied()
        .unwrap_or(0);
    let base_spend = pre_ctx.wave0_native_spend.get(&key).copied().unwrap_or(0);
    let base_gas_fee = pre_ctx.wave0_tx_gas_fee_wei.get(&key).copied().unwrap_or(0);
    let (Some(pre_async_native_spend), Some(raw_wave0_fee)) = (
        if assigned_wave >= 1 {
            base_spend.checked_add(vertex_native_spend_wei(vertex))
        } else {
            Some(base_spend)
        },
        if assigned_wave >= 1 && vertex.is_onchain_write() {
            base_gas_fee.checked_add(config.min_wave0_tx_gas_fee_per_node_wei)
        } else {
            Some(base_gas_fee)
        },
    ) else {
        return false;
    };
    let explicit_fee = config
        .estimated_wave0_gas_fee_wei
        .get(&key)
        .copied()
        .unwrap_or(0);
    let wave0_tx_gas_fee = raw_wave0_fee.max(explicit_fee);
    if vertex.is_onchain_write()
        && (config.min_wave0_tx_gas_fee_per_node_wei == 0 || wave0_tx_gas_fee == 0)
    {
        return false;
    }
    pre_async_native_spend
        .checked_add(wave0_tx_gas_fee)
        .and_then(|s| s.checked_add(reserved_gas))
        .is_some_and(|needed| observed_native >= needed)
}

fn has_verified_preexisting_inventory(
    vertex: &crate::dag::FlowVertex,
    owner: Address,
    assigned_wave: u16,
    config: &FlowPlannerConfig,
    pre_ctx: &PreAsyncContext,
) -> bool {
    for (key, required) in vertex_asset_spends(vertex, owner) {
        let base_spend = pre_ctx.wave0_asset_spend.get(&key).copied().unwrap_or(0);
        let Some(total_wave0_spend) = (if assigned_wave >= 1 {
            base_spend.checked_add(required)
        } else {
            Some(base_spend.max(required))
        }) else {
            return false;
        };
        let observed = config.observed_balances.get(&key).copied().unwrap_or(0);
        if observed < total_wave0_spend {
            return false;
        }
    }

    true
}

fn describe_missing_preconditions(missing: u8) -> String {
    let mut parts: Vec<&'static str> = Vec::new();
    if (missing & PreAsyncSafetyFlags::HAS_PREEXISTING_INVENTORY) != 0 {
        parts.push("missing pre-existing destination inventory");
    }
    if (missing & PreAsyncSafetyFlags::HAS_RESERVED_NATIVE_GAS) != 0 {
        parts.push("missing reserved destination native gas");
    }
    if (missing & PreAsyncSafetyFlags::SAFE_IF_SOURCE_FAILS) != 0 {
        parts.push("unsafe if source bridge fails or refunds");
    }
    if (missing & PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN) != 0 {
        parts.push("shares nonce/allowance/cooldown lane with post-async wave");
    }
    if (missing & PreAsyncSafetyFlags::DISJOINT_RISK_AND_POOL_LIMITS) != 0 {
        parts
            .push("shares risk account, pool state, or portfolio risk limits with post-async wave");
    }
    parts.join("; ")
}

fn index_edges_by_from(arena: &FlowDagArena) -> Vec<Vec<(usize, DependencyKind)>> {
    let n = arena.node_count();
    let mut out = vec![Vec::new(); n];
    for edge in arena.edges() {
        if let (Ok(from), Ok(to)) = (usize::try_from(edge.from.0), usize::try_from(edge.to.0))
            && to < n
            && let Some(list) = out.get_mut(from)
        {
            list.push((to, edge.kind));
        }
    }
    out
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper hashing bundle identity fields cleanly"
)]
pub(crate) fn compute_pre_lowering_bundle_digest(
    program_id: ProgramId,
    bundle_id: u32,
    wave: u16,
    chain: Chain,
    target: ExecutionTarget,
    sender: Address,
    executor: Address,
    members: &[GraphIdx],
    required_boundaries: &[BoundaryId],
) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/planned-atomic-bundle");
    w.write_b256(program_id.0)
        .write_u32(bundle_id)
        .write_u16(wave)
        .write_u64(chain.chain_id().0)
        .write_address(sender)
        .write_address(executor);
    let target_tag: u8 = match target {
        ExecutionTarget::Weiroll => 0,
        ExecutionTarget::Makina { .. } => 1,
        ExecutionTarget::Multicall3 => 2,
        ExecutionTarget::RawCalldata => 3,
    };
    w.write_u8(target_tag);
    w.write_u32(u32::try_from(members.len()).unwrap_or(u32::MAX));
    for &idx in members {
        w.write_u32(idx.0);
    }
    w.write_u32(u32::try_from(required_boundaries.len()).unwrap_or(u32::MAX));
    for &b_id in required_boundaries {
        w.write_u32(b_id.0);
    }
    w.finalize()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TargetSortKey {
    Weiroll,
    MakinaMediciV1,
    MakinaCoreV2,
    MakinaX,
    Multicall3,
    RawCalldata,
}

impl From<ExecutionTarget> for TargetSortKey {
    fn from(value: ExecutionTarget) -> Self {
        match value {
            ExecutionTarget::Weiroll => Self::Weiroll,
            ExecutionTarget::Makina {
                dialect: hpm_domain::MakinaDialect::MediciV1,
            } => Self::MakinaMediciV1,
            ExecutionTarget::Makina {
                dialect: hpm_domain::MakinaDialect::MakinaCoreV2,
            } => Self::MakinaCoreV2,
            ExecutionTarget::Makina {
                dialect: hpm_domain::MakinaDialect::MakinaX,
            } => Self::MakinaX,
            ExecutionTarget::Multicall3 => Self::Multicall3,
            ExecutionTarget::RawCalldata => Self::RawCalldata,
        }
    }
}

impl TargetSortKey {
    const fn into_target(self) -> ExecutionTarget {
        match self {
            Self::Weiroll => ExecutionTarget::Weiroll,
            Self::MakinaMediciV1 => ExecutionTarget::Makina {
                dialect: hpm_domain::MakinaDialect::MediciV1,
            },
            Self::MakinaCoreV2 => ExecutionTarget::Makina {
                dialect: hpm_domain::MakinaDialect::MakinaCoreV2,
            },
            Self::MakinaX => ExecutionTarget::Makina {
                dialect: hpm_domain::MakinaDialect::MakinaX,
            },
            Self::Multicall3 => ExecutionTarget::Multicall3,
            Self::RawCalldata => ExecutionTarget::RawCalldata,
        }
    }
}

struct BridgeInfo {
    source_chain: Chain,
    dest_chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    amount: u128,
    min_dest_amount: u128,
    custody_owner: Address,
    custody_scope: String,
    sender: Address,
    executor: Address,
    entitlement_count: usize,
    position_id: PositionId,
}

struct BridgeSummary {
    boundary_id: BoundaryId,
    node: GraphIdx,
    protocol: ProtocolId,
    source_chain: Chain,
    dest_chain: Chain,
    expected_p50_secs: u64,
    expected_p95_secs: u64,
}

fn extract_bridge_info(arena: &FlowDagArena, idx: GraphIdx) -> Option<BridgeInfo> {
    let node = arena.get(idx)?;
    if !node.is_active() {
        return None;
    }
    let FlowNodePayload::BridgeLeg {
        source_chain,
        dest_chain,
        asset_in,
        asset_out,
        amount,
        min_dest_amount,
        amount_resolution: AmountResolution::Resolved,
        ..
    } = &node.payload
    else {
        return None;
    };
    let custody = CustodyKey::from_vertex(node);
    let position_id = node
        .position_id
        .clone()
        .or_else(|| PositionId::new(format!("bridge_{}", idx.0)).ok())?;
    Some(BridgeInfo {
        source_chain: *source_chain,
        dest_chain: *dest_chain,
        asset_in: *asset_in,
        asset_out: *asset_out,
        amount: *amount,
        min_dest_amount: *min_dest_amount,
        custody_owner: custody.owner,
        custody_scope: custody.scope_tag,
        sender: node.sender,
        executor: node.executor,
        entitlement_count: node.entitlements.len(),
        position_id,
    })
}

fn bridge_pair_is_cancellable(a: &BridgeInfo, b: &BridgeInfo) -> bool {
    a.amount > 0
        && b.amount > 0
        && a.entitlement_count == 0
        && b.entitlement_count == 0
        && a.custody_owner == b.custody_owner
        && a.custody_scope == b.custody_scope
        && a.sender == b.sender
        && a.executor == b.executor
        && a.source_chain == b.dest_chain
        && a.dest_chain == b.source_chain
        && a.asset_in == b.asset_out
        && a.asset_out == b.asset_in
        && a.min_dest_amount <= a.amount
        && b.min_dest_amount <= b.amount
}

fn scale_bridge_min_dest(
    min_dest: u128,
    old_amount: u128,
    remaining: u128,
) -> Result<u128, FlowGraphError> {
    if remaining == 0 || min_dest == 0 || old_amount == 0 {
        return Ok(0);
    }
    Ok(checked_mul_div_u128(
        min_dest,
        remaining,
        old_amount,
        Rounding::Up,
    )?)
}

/// Verifies dual-chain conservation and destination-minimum preservation on BOTH chains (`M12`)
/// via two independent `hpm_kernel::verify_netting_rewrite` proofs before mutating either leg.
fn try_cancel_bridge_pair(
    arena: &mut FlowDagArena,
    idx_a: GraphIdx,
    idx_b: GraphIdx,
    leg_a: &BridgeInfo,
    leg_b: &BridgeInfo,
    acc: &mut OptimizationAccumulator,
) -> Result<Option<u128>, FlowGraphError> {
    let net_res = net_opposing_flows(leg_a.amount, leg_b.amount);
    if net_res.netted == 0 {
        return Ok(None);
    }
    let rem_a = net_res.remaining_supply;
    let rem_b = net_res.remaining_demand;
    let scaled_min_a = scale_bridge_min_dest(leg_a.min_dest_amount, leg_a.amount, rem_a)?;
    let scaled_min_b = scale_bridge_min_dest(leg_b.min_dest_amount, leg_b.amount, rem_b)?;
    if scaled_min_a > rem_a || scaled_min_b > rem_b {
        return Ok(None);
    }

    // Realized delivery on Chain A (for leg_b's destination) and Chain B (for leg_a's destination).
    let Some(delivered_on_a) = net_res.netted.checked_add(scaled_min_b) else {
        return Err(FlowGraphError::CapacityExceeded);
    };
    let Some(delivered_on_b) = net_res.netted.checked_add(scaled_min_a) else {
        return Err(FlowGraphError::CapacityExceeded);
    };
    if delivered_on_a < leg_b.min_dest_amount
        || delivered_on_a > leg_b.amount
        || delivered_on_b < leg_a.min_dest_amount
        || delivered_on_b > leg_a.amount
    {
        return Ok(None);
    }

    // Proof 1: Chain A (leg_a.source_chain, leg_a.asset_in == leg_b.asset_out)
    let witness_a = build_and_verify_bridge_chain_witness(&BridgeChainWitnessSpec {
        chain: leg_a.source_chain,
        asset: leg_a.asset_in,
        supplier_node: idx_a,
        consumer_node: idx_b,
        supplier_position: &leg_a.position_id,
        consumer_position: &leg_b.position_id,
        supply_amt: leg_a.amount,
        demand_amt: leg_b.amount,
        netted: net_res.netted,
        rem_supply: rem_a,
        rem_demand: rem_b,
        delivered_dest: delivered_on_a,
        min_dest: leg_b.min_dest_amount,
    })?;

    // Proof 2: Chain B (leg_a.dest_chain, leg_a.asset_out == leg_b.asset_in)
    let witness_b = build_and_verify_bridge_chain_witness(&BridgeChainWitnessSpec {
        chain: leg_a.dest_chain,
        asset: leg_a.asset_out,
        supplier_node: idx_b,
        consumer_node: idx_a,
        supplier_position: &leg_b.position_id,
        consumer_position: &leg_a.position_id,
        supply_amt: leg_b.amount,
        demand_amt: leg_a.amount,
        netted: net_res.netted,
        rem_supply: rem_b,
        rem_demand: rem_a,
        delivered_dest: delivered_on_b,
        min_dest: leg_a.min_dest_amount,
    })?;

    acc.rewrite_witnesses.push(witness_a);
    acc.rewrite_witnesses.push(witness_b);

    update_bridge_residual(arena, idx_a, rem_a, scaled_min_a, acc);
    update_bridge_residual(arena, idx_b, rem_b, scaled_min_b, acc);
    Ok(Some(net_res.netted))
}

struct BridgeChainWitnessSpec<'a> {
    chain: Chain,
    asset: AssetId,
    supplier_node: GraphIdx,
    consumer_node: GraphIdx,
    supplier_position: &'a PositionId,
    consumer_position: &'a PositionId,
    supply_amt: u128,
    demand_amt: u128,
    netted: u128,
    rem_supply: u128,
    rem_demand: u128,
    delivered_dest: u128,
    min_dest: u128,
}

fn build_and_verify_bridge_chain_witness(
    spec: &BridgeChainWitnessSpec<'_>,
) -> Result<RewriteWitness, FlowGraphError> {
    let ext_in = if spec.rem_demand > 0 {
        vec![spec.rem_demand]
    } else {
        Vec::new()
    };
    let ext_out = if spec.rem_supply > 0 {
        vec![spec.rem_supply]
    } else {
        Vec::new()
    };
    let mut witness = RewriteWitness {
        chain: spec.chain,
        asset: spec.asset,
        supplier_node: spec.supplier_node,
        consumer_node: spec.consumer_node,
        supplier_position: spec.supplier_position.clone(),
        consumer_position: spec.consumer_position.clone(),
        before_supplier_amount: spec.supply_amt,
        before_consumer_amount: spec.demand_amt,
        after_supplier_amount: spec.rem_supply,
        after_consumer_amount: spec.rem_demand,
        netted_amount: spec.netted,
        external_in: ext_in,
        external_out: ext_out,
        position_inflows: vec![spec.demand_amt],
        position_outflows: vec![spec.supply_amt],
        child_outputs: vec![spec.supply_amt, spec.delivered_dest],
        child_mins: vec![spec.supply_amt, spec.min_dest],
        remainder_allocated: 0,
        entitlement: EntitlementClass::FungibleWallet,
        checkpoint_status: CheckpointSensitivity::Insensitive,
        supplier_checkpoint_evidence: B256::ZERO,
        consumer_checkpoint_evidence: B256::ZERO,
        witness_digest: B256::ZERO,
    };
    let proof_input = RewriteProofInput {
        netted_amount: witness.netted_amount,
        pre_supply: &witness.position_outflows,
        pre_demand: &witness.position_inflows,
        post_external_out: &witness.external_out,
        post_external_in: &witness.external_in,
        child_outputs: &witness.child_outputs,
        child_mins: &witness.child_mins,
        entitlement_commitment: witness.entitlement_commitment(),
        checkpoint: CheckpointAttestation::NotSensitive,
    };
    verify_netting_rewrite(&proof_input)?;
    witness.witness_digest = witness.compute_digest();
    Ok(witness)
}

/// Applies the kernel-verified residual source amount and scaled `min_dest_amount` onto a bridge
/// leg, marking fully cancelled legs `OptimizedAway`.
fn update_bridge_residual(
    arena: &mut FlowDagArena,
    idx: GraphIdx,
    remaining: u128,
    scaled_min_dest: u128,
    acc: &mut OptimizationAccumulator,
) {
    let mut cleared_boundary = None;
    if let Some(node) = arena.get_mut(idx) {
        if let FlowNodePayload::BridgeLeg {
            amount,
            min_dest_amount,
            ..
        } = &mut node.payload
        {
            *amount = remaining;
            *min_dest_amount = scaled_min_dest;
        }
        if remaining == 0 {
            node.state = NodeStateDto::OptimizedAway;
            cleared_boundary = node.produced_boundary;
            acc.eliminated_bridges_count = acc.eliminated_bridges_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_ELIMINATED_BRIDGE);
        }
    }
    if let Some(old_b) = cleared_boundary {
        remap_or_clear_boundary(arena, old_b, None);
    }
}

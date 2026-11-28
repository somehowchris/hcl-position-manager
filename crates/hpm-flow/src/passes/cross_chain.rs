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
    Diagnostic, ExecutionTarget, GraphIdx, NettedFlowRecord, NodeStateDto, PositionId, ProtocolId,
};
use hpm_execution_ir::{AccessMode, ResourceKey};
use hpm_kernel::{
    CheckpointAttestation, RewriteProofInput, Rounding, checked_mul_div_u128, net_opposing_flows,
    verify_netting_rewrite, verify_topo_order,
};

use crate::dag::{
    AmountResolution, CheckpointSensitivity, EntitlementClass, FlowDagArena, FlowNodePayload,
    IntermediateYieldRequirement, MakinaLockStatus, PreAsyncSafetyFlags, ReachabilityScratch,
};
use crate::error::FlowGraphError;
use crate::passes::{
    CustodyKey, FlowPlannerConfig, OptimizationAccumulator, PreAsyncDecision, RewriteWitness,
    WaveAdmissionOutcome,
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
            if leg1.amount == 0 || leg2.amount == 0 {
                continue;
            }
            let is_round_trip =
                leg1.source_chain == leg2.dest_chain && leg1.dest_chain == leg2.source_chain;
            if leg1.custody_owner != leg2.custody_owner
                || leg1.custody_scope != leg2.custody_scope
                || leg1.asset_family != leg2.asset_family
                || !is_round_trip
                || !scratch.has_path(&out_adj, b1_i, b2_i)
                || scratch.has_intervening_write(arena, &out_adj, &in_adj, b1_i, b2_i)
            {
                continue;
            }

            let net_res = net_opposing_flows(leg1.amount, leg2.amount);
            if net_res.netted == 0 {
                continue;
            }
            verify_bridge_rewrite(
                leg1.source_chain,
                leg1.asset_in,
                b1,
                b2,
                &leg1.position_id,
                &leg2.position_id,
                leg1.amount,
                leg2.amount,
                net_res.netted,
                net_res.remaining_supply,
                net_res.remaining_demand,
                acc,
            )?;

            update_bridge_residual(arena, b1, leg1.amount, net_res.remaining_supply, acc)?;
            update_bridge_residual(arena, b2, leg2.amount, net_res.remaining_demand, acc)?;
        }
    }
    Ok(())
}

/// 5A-2: Cancels concurrent opposing bidirectional bridges (`A -> B` and `B -> A`) within the same
/// custody owner/scope and fungible asset family, strictly preserving `IntermediateYieldRequirement`
/// and scaling destination minima proportionally.
fn cancel_bidirectional_bridges(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type PairKey = (Address, String, String, Chain, Chain);
    let mut forward: BTreeMap<PairKey, Vec<GraphIdx>> = BTreeMap::new();
    let mut reverse: BTreeMap<PairKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::BridgeLeg {
            source_chain,
            dest_chain,
            asset_family,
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
            let (low, high, is_forward) = if source_chain < dest_chain {
                (*source_chain, *dest_chain, true)
            } else {
                (*dest_chain, *source_chain, false)
            };
            let key = (
                custody.owner,
                custody.scope_tag,
                asset_family.clone(),
                low,
                high,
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
            if f_info.amount == 0 || r_info.amount == 0 {
                continue;
            }

            let net_res = net_opposing_flows(f_info.amount, r_info.amount);
            if net_res.netted == 0 {
                continue;
            }

            verify_bridge_rewrite(
                f_info.source_chain,
                f_info.asset_in,
                f_idx,
                r_idx,
                &f_info.position_id,
                &r_info.position_id,
                f_info.amount,
                r_info.amount,
                net_res.netted,
                net_res.remaining_supply,
                net_res.remaining_demand,
                acc,
            )?;

            update_bridge_residual(arena, f_idx, f_info.amount, net_res.remaining_supply, acc)?;
            update_bridge_residual(arena, r_idx, r_info.amount, net_res.remaining_demand, acc)?;

            acc.netted_flows.push(NettedFlowRecord {
                chain: f_info.source_chain,
                asset: f_info.asset_in,
                netted_amount_raw: net_res.netted.to_string(),
                supplier_position: f_info.position_id,
                consumer_position: r_info.position_id,
            });
        }
    }
    Ok(())
}

/// 5A-3: Consolidates multiple same-direction resolved bridges sharing
/// `(source_chain, dest_chain, protocol, asset_in, asset_out, owner, scope_tag)` into one bridge.
fn consolidate_same_direction_bridges(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type DirKey = (Chain, Chain, ProtocolId, AssetId, AssetId, CustodyKey);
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
                ))
                .or_default()
                .push(vertex.idx);
        }
    }

    let mut out_adj = arena.build_out_adjacency();
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());

    for (_key, mut indices) in groups {
        if indices.len() < 2 {
            continue;
        }
        indices.sort_unstable();
        if consolidate_bridge_group(arena, &indices, &out_adj, &mut scratch, acc)? {
            out_adj = arena.build_out_adjacency();
        }
    }

    Ok(())
}

fn consolidate_bridge_group(
    arena: &mut FlowDagArena,
    indices: &[GraphIdx],
    out_adj: &[smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    acc: &mut OptimizationAccumulator,
) -> Result<bool, FlowGraphError> {
    let Some(&rep) = indices.first() else {
        return Ok(false);
    };
    let Ok(rep_i) = usize::try_from(rep.0) else {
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
        let Ok(cand_i) = usize::try_from(cand.0) else {
            continue;
        };
        if scratch.has_path(out_adj, rep_i, cand_i) || scratch.has_path(out_adj, cand_i, rep_i) {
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

    let mut replacements = BTreeMap::new();
    for dup in merged {
        if let Some(node) = arena.get_mut(dup) {
            node.state = NodeStateDto::OptimizedAway;
        }
        replacements.insert(dup, rep);
        acc.eliminated_bridges_count = acc.eliminated_bridges_count.saturating_add(1);
        acc.estimated_gas_saved_units = acc
            .estimated_gas_saved_units
            .saturating_add(GAS_SAVED_PER_ELIMINATED_BRIDGE);
    }
    arena.redirect_edges_batch(&replacements);
    Ok(true)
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

    for vertex in arena.vertices() {
        if let Ok(i) = usize::try_from(vertex.idx.0)
            && let Some(slot) = node_boundaries.get_mut(i)
        {
            for &b in &vertex.required_boundaries {
                slot.insert(b);
            }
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
                acc.diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E4007,
                        format!(
                            "bridge `{}` ({source_chain} -> {dest_chain}) has unresolved SSA input amount; emitting AsyncBoundary and blocking approval until concrete amount is resolved",
                            vertex.label
                        ),
                    ),
                );
            }
            let boundary_id = BoundaryId(
                u32::try_from(active_bridges.len())
                    .map_err(|_| FlowGraphError::CapacityExceeded)?,
            );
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

fn assign_execution_waves(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    topo: &[GraphIdx],
    info: &BridgeDepthInfo,
    acc: &mut OptimizationAccumulator,
) -> Vec<u16> {
    let n = arena.node_count();
    let mut post_async_lane_locks: BTreeMap<Chain, BTreeSet<ResourceKey>> = BTreeMap::new();
    for vertex in arena.vertices() {
        if let Ok(i) = usize::try_from(vertex.idx.0)
            && vertex.is_active()
            && info.bridge_depth.get(i).copied().unwrap_or(0) >= 1
        {
            let set = post_async_lane_locks.entry(vertex.chain).or_default();
            for res in &vertex.resources {
                set.insert(res.key);
            }
        }
    }

    let mut waves = vec![0u16; n];
    let has_cross_chain_bridges = !info.active_bridges.is_empty();

    for &idx in topo {
        let Ok(i) = usize::try_from(idx.0) else {
            continue;
        };
        let depth = info.bridge_depth.get(i).copied().unwrap_or(0);
        let Some(vertex) = arena.get(idx) else {
            continue;
        };

        if depth >= 1 {
            if let Some(w) = waves.get_mut(i) {
                *w = depth;
            }
            continue;
        }

        // Evaluate EVERY active node on an inbound destination chain (including multi-hop relay
        // chains like Base in `Mainnet -> Base -> Arbitrum` that are BOTH destination and source!),
        // excluding only pure primary-source chains!
        let is_inbound_dest_chain = has_cross_chain_bridges
            && info.dest_chains.contains(&vertex.chain)
            && !info.primary_source_chains.contains(&vertex.chain);

        if is_inbound_dest_chain && vertex.is_active() {
            let assigned = evaluate_dest_wave(
                config,
                vertex,
                post_async_lane_locks.get(&vertex.chain),
                acc,
            );
            if let Some(w) = waves.get_mut(i) {
                *w = assigned;
            }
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
                if let Some(slot) = waves.get_mut(v_idx) {
                    *slot = (*slot).max(min_v);
                }
            }
        }
    }

    waves
}

fn evaluate_dest_wave(
    config: &FlowPlannerConfig,
    vertex: &crate::dag::FlowVertex,
    post_async_locks: Option<&BTreeSet<ResourceKey>>,
    acc: &mut OptimizationAccumulator,
) -> u16 {
    match config.async_strategy {
        AsyncExecutionStrategy::SequentialSourceFirst => {
            acc.pre_async_decisions.push(PreAsyncDecision {
                node: vertex.idx,
                chain: vertex.chain,
                outcome: WaveAdmissionOutcome::DeferredPostAsync,
                assigned_wave: 1,
                missing_preconditions_mask: 0,
                reason: "sequential_source_first defers all destination-chain atomics past AsyncBoundary"
                    .to_owned(),
            });
            1
        }
        AsyncExecutionStrategy::ParallelPreAsync => {
            let effective = verify_pre_async_flags(vertex, config, post_async_locks);
            if effective.all_satisfied() {
                acc.pre_async_decisions.push(PreAsyncDecision {
                    node: vertex.idx,
                    chain: vertex.chain,
                    outcome: WaveAdmissionOutcome::AdmittedWave0,
                    assigned_wave: 0,
                    missing_preconditions_mask: 0,
                    reason: String::new(),
                });
                0
            } else {
                let missing = effective.missing_mask();
                acc.pre_async_decisions.push(PreAsyncDecision {
                    node: vertex.idx,
                    chain: vertex.chain,
                    outcome: WaveAdmissionOutcome::DeferredPostAsync,
                    assigned_wave: 1,
                    missing_preconditions_mask: missing,
                    reason: describe_missing_preconditions(missing),
                });
                1
            }
        }
    }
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
    type BundleKey = (u16, Chain, TargetSortKey, Address, Address, Option<BatchId>);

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

    let mut bundles: Vec<AtomicBundle> = Vec::with_capacity(bundle_members.len());
    for (b_idx, ((wave, chain, target_key, sender, executor, _batch), members)) in
        bundle_members.into_iter().enumerate()
    {
        let bundle_id = u32::try_from(b_idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
        let target = target_key.into_target();
        let mut req_bounds: BTreeSet<BoundaryId> = BTreeSet::new();
        for &m in &members {
            if let Some(v) = arena.get_mut(m) {
                v.bundle_id = Some(bundle_id);
                for &b_id in &v.required_boundaries {
                    req_bounds.insert(b_id);
                }
            }
        }
        let required_boundaries: Vec<BoundaryId> = req_bounds.into_iter().collect();
        let plan_bundle_digest = compute_pre_lowering_bundle_digest(
            bundle_id,
            wave,
            chain,
            target,
            sender,
            executor,
            &members,
            &required_boundaries,
        );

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

    let boundaries = emit_async_boundaries(arena, active_bridges, &node_to_bundle, &bundles);

    acc.atomic_bundles = bundles;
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

/// Structurally cross-checks declared [`PreAsyncSafetyFlags`] against actual Wave 1+ resource locks
/// AND verified destination wallet inventory (`observed_balances`) on the same chain.
fn verify_pre_async_flags(
    vertex: &crate::dag::FlowVertex,
    config: &FlowPlannerConfig,
    post_async_locks: Option<&BTreeSet<ResourceKey>>,
) -> PreAsyncSafetyFlags {
    let mut bits = vertex.pre_async_safety.bits();
    if let Some(locks) = post_async_locks {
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

    // Cross-check pre-existing destination inventory against real observed balances if provided.
    for res in &vertex.resources {
        if res.mode == AccessMode::Write
            && let ResourceKey::WalletBalance {
                chain,
                owner,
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
                let observed = config
                    .observed_balances
                    .get(&(chain, owner, asset))
                    .copied()
                    .unwrap_or(0);
                if observed < required {
                    bits &= !PreAsyncSafetyFlags::HAS_PREEXISTING_INVENTORY;
                }
            }
        }
    }

    PreAsyncSafetyFlags::new(bits)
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
fn compute_pre_lowering_bundle_digest(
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
    w.write_u32(bundle_id)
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
    asset_family: String,
    asset_in: AssetId,
    amount: u128,
    custody_owner: Address,
    custody_scope: String,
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
        asset_family,
        asset_in,
        amount,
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
        asset_family: asset_family.clone(),
        asset_in: *asset_in,
        amount: *amount,
        custody_owner: custody.owner,
        custody_scope: custody.scope_tag,
        position_id,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper verifying and recording bridge cancellation witness"
)]
fn verify_bridge_rewrite(
    chain: Chain,
    asset: AssetId,
    node_a: GraphIdx,
    node_b: GraphIdx,
    pos_a: &PositionId,
    pos_b: &PositionId,
    amt_a: u128,
    amt_b: u128,
    netted: u128,
    rem_a: u128,
    rem_b: u128,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let ext_in = if rem_b > 0 { vec![rem_b] } else { Vec::new() };
    let ext_out = if rem_a > 0 { vec![rem_a] } else { Vec::new() };
    let mut witness = RewriteWitness {
        chain,
        asset,
        supplier_node: node_a,
        consumer_node: node_b,
        supplier_position: pos_a.clone(),
        consumer_position: pos_b.clone(),
        before_supplier_amount: amt_a,
        before_consumer_amount: amt_b,
        after_supplier_amount: rem_a,
        after_consumer_amount: rem_b,
        netted_amount: netted,
        external_in: ext_in,
        external_out: ext_out,
        position_inflows: vec![amt_b],
        position_outflows: vec![amt_a],
        child_outputs: vec![amt_a, amt_b],
        child_mins: vec![amt_a, amt_b],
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
    acc.rewrite_witnesses.push(witness);
    Ok(())
}

/// Updates a bridge leg's remaining source amount and scales its `min_dest_amount` proportionally
/// using exact ceiling math `ceil(old_min_dest * remaining / old_amount)` (never mixing source
/// units directly with destination token units!).
fn update_bridge_residual(
    arena: &mut FlowDagArena,
    idx: GraphIdx,
    old_amount: u128,
    remaining: u128,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    if let Some(node) = arena.get_mut(idx) {
        if let FlowNodePayload::BridgeLeg {
            amount,
            min_dest_amount,
            ..
        } = &mut node.payload
        {
            *amount = remaining;
            if remaining == 0 {
                *min_dest_amount = 0;
            } else if old_amount > 0 && *min_dest_amount > 0 {
                *min_dest_amount =
                    checked_mul_div_u128(*min_dest_amount, remaining, old_amount, Rounding::Up)?;
            }
        }
        if remaining == 0 {
            node.state = NodeStateDto::OptimizedAway;
            acc.eliminated_bridges_count = acc.eliminated_bridges_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_ELIMINATED_BRIDGE);
        }
    }
    Ok(())
}

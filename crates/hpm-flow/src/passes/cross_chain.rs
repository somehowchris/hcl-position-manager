//! Pass 5 — Cross-Chain Minimum-Movement Optimization & Dual-Strategy Async Boundary Splitting
//! (`SPEC-02 §2.5 & §4`).
//!
//! Performs:
//! 1. Round-trip bridge collapse (`Chain A -> Chain B -> Chain A` without intermediate yield);
//! 2. Bidirectional bridge cancellation (`A -> B` vs `B -> A` verified via `hpm_kernel`);
//! 3. Same-direction bridge consolidation;
//! 4. Wave partitioning supporting BOTH:
//!    - [`AsyncExecutionStrategy::ParallelPreAsync`] (DEFAULT — enforces all 5 safety
//!      preconditions plus live cross-wave resource conflict checks!);
//!    - [`AsyncExecutionStrategy::SequentialSourceFirst`] (holds ALL destination atomics behind
//!      `AfterReceipt(BoundaryId)`).
//! 5. Deterministic [`AtomicBundle`] & [`AsyncBoundary`] materialization.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256};
use hpm_domain::{
    AssetId, AsyncBoundary, AsyncBoundaryStatus, AsyncExecutionStrategy, AtomicBundle,
    Availability, BoundaryId, CanonicalWriter, Chain, DependencyKind, ExecutionTarget, GraphIdx,
    NettedFlowRecord, NodeStateDto, PositionId, ProtocolId,
};
use hpm_execution_ir::ResourceKey;
use hpm_kernel::{net_opposing_flows, verify_flow_rewrite};

use crate::dag::{
    CheckpointSensitivity, EntitlementClass, FlowDagArena, FlowNodePayload,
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
                || leg1.asset_family != leg2.asset_family
                || !is_round_trip
                || !scratch.has_path(&out_adj, b1_i, b2_i)
                || arena.has_intervening_write(b1, b2)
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

            update_bridge_residual(arena, b1, net_res.remaining_supply, acc);
            update_bridge_residual(arena, b2, net_res.remaining_demand, acc);
        }
    }
    Ok(())
}

/// 5A-2: Cancels opposing bidirectional bridges (`A -> B` and `B -> A`) within the same custody
/// owner and fungible asset family, leaving only the net residual movement.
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

            update_bridge_residual(arena, f_idx, net_res.remaining_supply, acc);
            update_bridge_residual(arena, r_idx, net_res.remaining_demand, acc);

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

/// 5A-3: Consolidates multiple same-direction bridges sharing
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
/// vs `SequentialSourceFirst`, materializing deterministic [`AtomicBundle`]s and
/// [`AsyncBoundary`] barriers.
fn partition_waves_and_bundles(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    topo: &[GraphIdx],
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let bridge_info = collect_bridges_and_depths(arena, config, topo);
    let waves = assign_execution_waves(arena, config, topo, &bridge_info, acc);

    for vertex in arena.vertices_mut() {
        if let Ok(i) = usize::try_from(vertex.idx.0)
            && let Some(&w) = waves.get(i)
        {
            vertex.wave = w;
            if w >= 1 && vertex.is_onchain_write() {
                vertex.availability =
                    Availability::AfterReceipt(BoundaryId(u32::from(w.saturating_sub(1))));
            }
        }
    }

    materialize_bundles_and_boundaries(arena, topo, &bridge_info.active_bridges, acc)
}

struct BridgeDepthInfo {
    active_bridges: Vec<BridgeSummary>,
    source_chains: BTreeSet<Chain>,
    dest_chains: BTreeSet<Chain>,
    bridge_depth: Vec<u16>,
    out_edges_by_node: Vec<Vec<(usize, DependencyKind)>>,
}

fn collect_bridges_and_depths(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    topo: &[GraphIdx],
) -> BridgeDepthInfo {
    let n = arena.node_count();
    let mut bridge_depth = vec![0u16; n];
    let mut active_bridges: Vec<BridgeSummary> = Vec::new();
    let mut dest_chains: BTreeSet<Chain> = BTreeSet::new();
    let mut source_chains: BTreeSet<Chain> = BTreeSet::new();

    for vertex in arena.vertices() {
        if vertex.is_active()
            && let FlowNodePayload::BridgeLeg {
                protocol,
                source_chain,
                dest_chain,
                amount,
                expected_p50_secs,
                expected_p95_secs,
                ..
            } = &vertex.payload
            && *amount > 0
        {
            active_bridges.push(BridgeSummary {
                node: vertex.idx,
                protocol: *protocol,
                source_chain: *source_chain,
                dest_chain: *dest_chain,
                expected_p50_secs: *expected_p50_secs,
                expected_p95_secs: *expected_p95_secs,
            });
            source_chains.insert(*source_chain);
            dest_chains.insert(*dest_chain);
        }
    }

    if let Some(primary) = config.primary_source_chain {
        source_chains.insert(primary);
    }

    let active_bridge_dest: BTreeMap<GraphIdx, Chain> = active_bridges
        .iter()
        .map(|b| (b.node, b.dest_chain))
        .collect();
    let node_chains: Vec<Chain> = arena.vertices().iter().map(|v| v.chain).collect();
    for edge in arena.edges_mut() {
        if let Some(&dest_chain) = active_bridge_dest.get(&edge.from)
            && let Ok(to_i) = usize::try_from(edge.to.0)
            && node_chains.get(to_i).copied() == Some(dest_chain)
        {
            edge.kind = DependencyKind::AsyncBridgeArrival;
        }
    }

    let out_edges_by_node = index_edges_by_from(arena);
    for &u in topo {
        let Ok(u_i) = usize::try_from(u.0) else {
            continue;
        };
        let u_depth = bridge_depth.get(u_i).copied().unwrap_or(0);
        if let Some(edges) = out_edges_by_node.get(u_i) {
            for &(v_idx, kind) in edges {
                // Synthetic Pass-4 `ResourceOrder` edges serialize shared lanes rather than
                // establishing causal bridge arrival dependencies; leaving `bridge_depth` at 0
                // allows `evaluate_dest_wave` to audit the lane collision and emit an explicit
                // `PreAsyncDecision` before wave monotonicity runs across all edges.
                if kind == DependencyKind::ResourceOrder {
                    continue;
                }
                let step: u16 = u16::from(kind == DependencyKind::AsyncBridgeArrival);
                let next_depth = u_depth.saturating_add(step);
                if let Some(slot) = bridge_depth.get_mut(v_idx) {
                    *slot = (*slot).max(next_depth);
                }
            }
        }
    }

    BridgeDepthInfo {
        active_bridges,
        source_chains,
        dest_chains,
        bridge_depth,
        out_edges_by_node,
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

        let is_dest_only_chain = has_cross_chain_bridges
            && info.dest_chains.contains(&vertex.chain)
            && !info.source_chains.contains(&vertex.chain);

        if is_dest_only_chain && vertex.is_active() {
            let assigned = evaluate_dest_wave(
                config.async_strategy,
                vertex,
                post_async_lane_locks.get(&vertex.chain),
                acc,
            );
            if let Some(w) = waves.get_mut(i) {
                *w = assigned;
            }
        }
    }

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
    strategy: AsyncExecutionStrategy,
    vertex: &crate::dag::FlowVertex,
    post_async_locks: Option<&BTreeSet<ResourceKey>>,
    acc: &mut OptimizationAccumulator,
) -> u16 {
    match strategy {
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
            let effective = verify_pre_async_flags(vertex, post_async_locks);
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

fn materialize_bundles_and_boundaries(
    arena: &mut FlowDagArena,
    topo: &[GraphIdx],
    active_bridges: &[BridgeSummary],
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type BundleKey = (u16, Chain, TargetSortKey, Address, Address);

    let mut bundle_groups: BTreeMap<BundleKey, Vec<GraphIdx>> = BTreeMap::new();
    let mut topo_rank: BTreeMap<GraphIdx, usize> = BTreeMap::new();
    for (rank, &idx) in topo.iter().enumerate() {
        topo_rank.insert(idx, rank);
    }

    for vertex in arena.vertices() {
        if vertex.is_active() && vertex.is_onchain_write() {
            bundle_groups
                .entry((
                    vertex.wave,
                    vertex.chain,
                    TargetSortKey::from(vertex.target),
                    vertex.sender,
                    vertex.executor,
                ))
                .or_default()
                .push(vertex.idx);
        }
    }

    let mut bundles: Vec<AtomicBundle> = Vec::with_capacity(bundle_groups.len());
    let mut node_to_bundle: BTreeMap<GraphIdx, u32> = BTreeMap::new();

    for ((wave, chain, target_key, sender, executor), mut members) in bundle_groups {
        let target = target_key.into_target();
        members.sort_by_key(|idx| topo_rank.get(idx).copied().unwrap_or(usize::MAX));
        let bundle_id =
            u32::try_from(bundles.len()).map_err(|_| FlowGraphError::CapacityExceeded)?;
        for &m in &members {
            node_to_bundle.insert(m, bundle_id);
            if let Some(v) = arena.get_mut(m) {
                v.bundle_id = Some(bundle_id);
            }
        }

        let plan_bundle_digest = compute_pre_lowering_bundle_digest(
            bundle_id, wave, chain, target, sender, executor, &members,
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
            calldata_hash: B256::ZERO,
            approval_digest: plan_bundle_digest,
            simulation: None,
        });
    }

    let mut boundaries: Vec<AsyncBoundary> = Vec::new();
    for (b_idx, bridge) in active_bridges.iter().enumerate() {
        let Some(&source_bundle_id) = node_to_bundle.get(&bridge.node) else {
            continue;
        };
        let from_wave = arena.get(bridge.node).map_or(0, |v| v.wave);
        let to_wave = from_wave.saturating_add(1);
        let dependent_bundle_ids: Vec<u32> = bundles
            .iter()
            .filter(|b| b.chain == bridge.dest_chain && b.wave >= to_wave)
            .map(|b| b.bundle_id)
            .collect();

        let boundary_id = u32::try_from(b_idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
        boundaries.push(AsyncBoundary {
            boundary_id,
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

    acc.atomic_bundles = bundles;
    acc.async_boundaries = boundaries;
    Ok(())
}

/// Structurally cross-checks declared [`PreAsyncSafetyFlags`] against actual Wave 1+ resource locks
/// on the same destination chain.
fn verify_pre_async_flags(
    vertex: &crate::dag::FlowVertex,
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

fn compute_pre_lowering_bundle_digest(
    bundle_id: u32,
    wave: u16,
    chain: Chain,
    target: ExecutionTarget,
    sender: Address,
    executor: Address,
    members: &[GraphIdx],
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
    position_id: PositionId,
}

struct BridgeSummary {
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
    verify_flow_rewrite(
        &ext_in,
        &ext_out,
        &[amt_b],
        &[amt_a],
        &[amt_a, amt_b],
        &[amt_a, amt_b],
    )?;

    let mut witness = RewriteWitness {
        chain,
        asset,
        supplier_node: node_a,
        consumer_node: node_b,
        supplier_position: pos_a.clone(),
        consumer_position: pos_b.clone(),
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
        witness_digest: B256::ZERO,
    };
    witness.witness_digest = witness.compute_digest();
    acc.rewrite_witnesses.push(witness);
    Ok(())
}

fn update_bridge_residual(
    arena: &mut FlowDagArena,
    idx: GraphIdx,
    remaining: u128,
    acc: &mut OptimizationAccumulator,
) {
    if let Some(node) = arena.get_mut(idx) {
        if let FlowNodePayload::BridgeLeg {
            amount,
            min_dest_amount,
            ..
        } = &mut node.payload
        {
            *amount = remaining;
            if *min_dest_amount > remaining {
                *min_dest_amount = remaining;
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
}

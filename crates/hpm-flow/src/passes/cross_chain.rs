//! Pass 5 — Cross-Chain Minimum-Movement Optimization & Dual-Strategy Async Boundary Splitting
//! (`SPEC-02 §2.5 & §4`, `FC-07`).
//!
//! Performs:
//! 1. Round-trip bridge collapse (`Chain A -> Chain B -> Chain A` only with zero intervening
//!    writes and `IntermediateYieldRequirement::None`);
//! 2. Bidirectional bridge cancellation (`A -> B` vs `B -> A` preserving `IntermediateYieldRequirement`,
//!    preserving the entire quoted bridge fee on any residual, and skipping causally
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
use std::num::NonZeroU32;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, AsyncBoundary, AsyncBoundaryStatus, AsyncExecutionStrategy, AtomicBundle,
    Availability, BatchId, BoundaryId, CanonicalWriter, Chain, DependencyKind, DiagCode,
    Diagnostic, ExecutionTarget, FlowNodeKind, GraphIdx, NettedFlowRecord, NodeStateDto,
    PositionId, ProgramId, ProtocolId,
};
use hpm_execution_ir::{AccessMode, ResourceKey};
use hpm_kernel::{
    CheckpointAttestation, RewriteProofInput, net_opposing_flows, verify_netting_rewrite,
    verify_topo_order,
};
use smallvec::SmallVec;

use crate::dag::{
    AmountResolution, BorrowCapEnforcement, CheckpointSensitivity, EntitlementClass, FlowDagArena,
    FlowDirection, FlowNodePayload, IntermediateYieldRequirement, MakinaLockStatus,
    PreAsyncSafetyFlags, ReachabilityScratch,
};
use crate::error::FlowGraphError;
use crate::passes::pooling::ContractionState;
use crate::passes::{
    AvailabilityKey, BundleGuardRequirement, CustodyKeyRef, FlowPlannerConfig,
    OptimizationAccumulator, PlannedBundle, PreAsyncDecision, RewriteWitness, TopologyChange,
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
    let mut cached_topo = None;
    run_pass5_cross_chain_with_topo(arena, config, acc, &mut cached_topo)
}

/// Runs Pass 5 while reusing `cached_topo` whenever Pass 5A-3 performs zero bridge contractions.
pub(crate) fn run_pass5_cross_chain_with_topo(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    cached_topo: &mut Option<Vec<GraphIdx>>,
) -> Result<Vec<GraphIdx>, FlowGraphError> {
    eliminate_round_trip_bridges(arena, acc)?;
    cancel_bidirectional_bridges(arena, acc)?;
    let consolidated = consolidate_same_direction_bridges(arena, acc)?;
    if consolidated == TopologyChange::Mutated {
        *cached_topo = None;
    }

    let topo = match cached_topo.take() {
        Some(t) => t,
        None => arena.topo_order_verified()?,
    };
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
    let Some(mut plan) = build_round_trip_plan(arena)? else {
        return Ok(());
    };

    let n = arena.node_count();
    let out_adj = arena.build_out_adjacency();
    let in_adj = arena.build_in_adjacency();

    let mut has_live_target_in_bucket = vec![false; plan.bucket_count];
    for (node_i, slot) in plan.bucket_of_node.iter_mut().enumerate() {
        if let Some(tag) = *slot {
            if in_adj.get(node_i).is_none_or(SmallVec::is_empty) {
                *slot = None;
            } else if let Ok(bucket_id) = usize::try_from(tag.get().saturating_sub(1))
                && let Some(flag) = has_live_target_in_bucket.get_mut(bucket_id)
            {
                *flag = true;
            }
        }
    }

    let any_reachable_pair = plan.ordered_sources.iter().any(|&(b1, recip_tag)| {
        usize::try_from(b1.0).is_ok_and(|b1_i| {
            usize::try_from(recip_tag.get().saturating_sub(1))
                .ok()
                .and_then(|id| has_live_target_in_bucket.get(id).copied())
                .unwrap_or(false)
                && out_adj.get(b1_i).is_some_and(|nbrs| !nbrs.is_empty())
        })
    });
    if !any_reachable_pair {
        return Ok(());
    }

    let mut scratch = ReachabilityScratch::with_nodes(n);
    let mut bfs = RoundTripBfsScratch::with_nodes(n);

    for &(b1, recip_tag) in &plan.ordered_sources {
        let Ok(b1_i) = usize::try_from(b1.0) else {
            continue;
        };
        let has_live_target = usize::try_from(recip_tag.get().saturating_sub(1))
            .ok()
            .and_then(|id| has_live_target_in_bucket.get(id).copied())
            .unwrap_or(false);
        if !has_live_target
            || out_adj.get(b1_i).is_none_or(SmallVec::is_empty)
            || extract_bridge_info(arena, b1).is_none()
        {
            continue;
        }

        bfs.collect_reachable_targets(arena, &out_adj, &plan.bucket_of_node, b1_i, recip_tag);
        if bfs.targets.is_empty() {
            continue;
        }

        for &b2 in &bfs.targets {
            let Ok(b2_i) = usize::try_from(b2.0) else {
                continue;
            };
            let Some(leg1) = extract_bridge_info(arena, b1) else {
                break;
            };
            let Some(leg2) = extract_bridge_info(arena, b2) else {
                continue;
            };
            if !bridge_pair_is_cancellable(&leg1, &leg2)
                || scratch.has_intervening_write(arena, &out_adj, &in_adj, b1_i, b2_i)
            {
                continue;
            }

            let _ = try_cancel_bridge_pair(arena, b1, b2, BridgeCancellationMode::RoundTrip, acc)?;
        }
    }
    Ok(())
}

type RoundTripKey<'a> = (
    CustodyKeyRef<'a>,
    Address,
    Address,
    Chain,
    Chain,
    AssetId,
    AssetId,
);

struct RoundTripPlan {
    ordered_sources: Vec<(GraphIdx, NonZeroU32)>,
    bucket_of_node: Vec<Option<NonZeroU32>>,
    bucket_count: usize,
}

fn bucket_id_to_tag(bucket_id: usize) -> Result<NonZeroU32, FlowGraphError> {
    bucket_id
        .checked_add(1)
        .and_then(|v| u32::try_from(v).ok())
        .and_then(NonZeroU32::new)
        .ok_or(FlowGraphError::CapacityExceeded)
}

fn extract_round_trip_key(v: &crate::dag::FlowVertex) -> Option<RoundTripKey<'_>> {
    if !v.is_active()
        || v.makina_lock == MakinaLockStatus::LockedInApprovedLeaf
        || !v.entitlements.is_empty()
    {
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
        intermediate_yield: IntermediateYieldRequirement::None,
        ..
    } = &v.payload
    else {
        return None;
    };
    if *amount == 0 || *min_dest_amount > *amount {
        return None;
    }
    Some((
        CustodyKeyRef::from_vertex(v),
        v.sender,
        v.executor,
        *source_chain,
        *dest_chain,
        *asset_in,
        *asset_out,
    ))
}

fn build_round_trip_plan(arena: &FlowDagArena) -> Result<Option<RoundTripPlan>, FlowGraphError> {
    let mut first: Option<(GraphIdx, RoundTripKey<'_>)> = None;
    let mut dir_to_bucket: BTreeMap<RoundTripKey<'_>, usize> = BTreeMap::new();
    let mut bucket_keys: Vec<RoundTripKey<'_>> = Vec::new();
    let mut bucket_counts: Vec<usize> = Vec::new();
    let mut candidates: Vec<(GraphIdx, usize)> = Vec::new();

    for v in arena.vertices() {
        let Some(key) = extract_round_trip_key(v) else {
            continue;
        };
        if candidates.is_empty() {
            if let Some((first_idx, first_key)) = first.take() {
                dir_to_bucket.insert(first_key, 0);
                bucket_keys.push(first_key);
                bucket_counts.push(1);
                candidates.push((first_idx, 0));
            } else {
                first = Some((v.idx, key));
                continue;
            }
        }
        let bucket_id = if let Some(&id) = dir_to_bucket.get(&key) {
            if let Some(cnt) = bucket_counts.get_mut(id) {
                *cnt = cnt.saturating_add(1);
            }
            id
        } else {
            let id = bucket_keys.len();
            dir_to_bucket.insert(key, id);
            bucket_keys.push(key);
            bucket_counts.push(1);
            id
        };
        candidates.push((v.idx, bucket_id));
    }

    if candidates.len() < 2 {
        return Ok(None);
    }

    let bucket_count = bucket_keys.len();
    let mut reciprocal_bucket: Vec<Option<NonZeroU32>> = vec![None; bucket_count];
    let mut has_any_reciprocal = false;
    for (bucket_id, &(custody, sender, executor, src, dst, asset_in, asset_out)) in
        bucket_keys.iter().enumerate()
    {
        let recip_key: RoundTripKey<'_> =
            (custody, sender, executor, dst, src, asset_out, asset_in);
        if let Some(&recip_id) = dir_to_bucket.get(&recip_key) {
            let count_ok =
                recip_id != bucket_id || bucket_counts.get(bucket_id).copied().unwrap_or(0) >= 2;
            if count_ok && let Some(slot) = reciprocal_bucket.get_mut(bucket_id) {
                *slot = Some(bucket_id_to_tag(recip_id)?);
                has_any_reciprocal = true;
            }
        }
    }

    if !has_any_reciprocal {
        return Ok(None);
    }

    let mut ordered_sources: Vec<(GraphIdx, NonZeroU32)> = Vec::new();
    let mut bucket_of_node: Vec<Option<NonZeroU32>> = vec![None; arena.node_count()];
    for (idx, bucket_id) in candidates {
        if let Some(recip_tag) = reciprocal_bucket.get(bucket_id).copied().flatten() {
            let own_tag = bucket_id_to_tag(bucket_id)?;
            ordered_sources.push((idx, recip_tag));
            if let Ok(i) = usize::try_from(idx.0)
                && let Some(slot) = bucket_of_node.get_mut(i)
            {
                *slot = Some(own_tag);
            }
        }
    }

    if ordered_sources.is_empty() {
        return Ok(None);
    }

    Ok(Some(RoundTripPlan {
        ordered_sources,
        bucket_of_node,
        bucket_count,
    }))
}

struct RoundTripBfsScratch {
    stamps: Vec<u32>,
    epoch: u32,
    queue: VecDeque<usize>,
    targets: Vec<GraphIdx>,
}

impl RoundTripBfsScratch {
    fn with_nodes(n: usize) -> Self {
        Self {
            stamps: vec![0u32; n],
            epoch: 0,
            queue: VecDeque::new(),
            targets: Vec::new(),
        }
    }

    fn collect_reachable_targets(
        &mut self,
        arena: &FlowDagArena,
        out_adj: &[SmallVec<[usize; 4]>],
        bucket_of_node: &[Option<NonZeroU32>],
        start: usize,
        recip_tag: NonZeroU32,
    ) {
        self.targets.clear();
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.stamps.fill(0);
            self.epoch = 1;
        }
        self.queue.clear();
        if let Some(s) = self.stamps.get_mut(start) {
            *s = self.epoch;
        } else {
            return;
        }
        self.queue.push_back(start);

        while let Some(u) = self.queue.pop_front() {
            if let Some(neighbors) = out_adj.get(u) {
                for &next in neighbors {
                    if let Some(stamp) = self.stamps.get_mut(next)
                        && *stamp != self.epoch
                    {
                        *stamp = self.epoch;
                        if next != start
                            && bucket_of_node.get(next).copied().flatten() == Some(recip_tag)
                            && let Some(vertex) = arena.vertices().get(next)
                            && vertex.is_active()
                        {
                            self.targets.push(vertex.idx);
                        }
                        self.queue.push_back(next);
                    }
                }
            }
        }
        // Preserve ascending GraphIdx evaluation order verbatim.
        self.targets.sort_unstable();
    }
}

/// 5A-2: Cancels concurrent opposing bidirectional bridges (`A -> B` and `B -> A`) within the same
/// custody owner/scope, sender/executor, and exact reciprocal `(asset_in, asset_out)` pair,
/// strictly requiring empty receipt entitlements, preserving `IntermediateYieldRequirement`, and
/// verifying dual-chain conservation & destination minima proofs on BOTH chains (`M12`).
fn cancel_bidirectional_bridges(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let matched_groups: Vec<(Vec<GraphIdx>, Vec<GraphIdx>)> = {
        type PairKey<'a> = (
            CustodyKeyRef<'a>,
            Address,
            Address,
            Chain,
            Chain,
            AssetId,
            AssetId,
        );
        let mut forward: BTreeMap<PairKey<'_>, Vec<GraphIdx>> = BTreeMap::new();
        let mut reverse: BTreeMap<PairKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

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
                let custody = CustodyKeyRef::from_vertex(vertex);
                let (low, high, low_asset, high_asset, is_forward) = if source_chain < dest_chain {
                    (*source_chain, *dest_chain, *asset_in, *asset_out, true)
                } else {
                    (*dest_chain, *source_chain, *asset_out, *asset_in, false)
                };
                let key = (
                    custody,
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

        let mut pairs = Vec::new();
        for (key, mut fwd_nodes) in forward {
            let Some(mut rev_nodes) = reverse.remove(&key) else {
                continue;
            };
            fwd_nodes.sort_unstable();
            rev_nodes.sort_unstable();
            pairs.push((fwd_nodes, rev_nodes));
        }
        pairs
    };

    if matched_groups.is_empty() {
        return Ok(());
    }

    let out_adj = arena.build_out_adjacency();
    let in_adj = arena.build_in_adjacency();
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());

    for (fwd_nodes, rev_nodes) in matched_groups {
        cancel_bidirectional_group(
            arena,
            &fwd_nodes,
            &rev_nodes,
            &out_adj,
            &in_adj,
            &mut scratch,
            acc,
        )?;
    }
    Ok(())
}

fn cancel_bidirectional_group(
    arena: &mut FlowDagArena,
    fwd_nodes: &[GraphIdx],
    rev_nodes: &[GraphIdx],
    out_adj: &[SmallVec<[usize; 4]>],
    in_adj: &[SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let mut rev_cursor: usize = 0;
    for &f_idx in fwd_nodes {
        let Ok(f_i) = usize::try_from(f_idx.0) else {
            continue;
        };
        while let Some(&r_head) = rev_nodes.get(rev_cursor) {
            let still_viable = extract_bridge_info(arena, r_head)
                .is_some_and(|info| info.amount > 0 && info.min_dest_amount <= info.amount);
            if still_viable {
                break;
            }
            rev_cursor = rev_cursor.saturating_add(1);
        }
        let Some(active_revs) = rev_nodes.get(rev_cursor..) else {
            break;
        };
        if active_revs.is_empty() {
            break;
        }
        if extract_bridge_info(arena, f_idx)
            .is_none_or(|info| info.amount == 0 || info.min_dest_amount > info.amount)
        {
            continue;
        }

        for &r_idx in active_revs {
            let Ok(r_i) = usize::try_from(r_idx.0) else {
                continue;
            };
            let Some(f_info) = extract_bridge_info(arena, f_idx) else {
                break;
            };
            if f_info.amount == 0 {
                break;
            }
            let Some(r_info) = extract_bridge_info(arena, r_idx) else {
                continue;
            };
            if !bridge_pair_is_cancellable(&f_info, &r_info)
                || !same_custody_domain(arena, f_idx, r_idx)
            {
                continue;
            }
            // Causally dependent opposing bridges are round-trips handled by 5A-1; never
            // cancel across an intervening destination write or required yield hop.
            if scratch.has_path_bidir(out_adj, in_adj, f_i, r_i)
                || scratch.has_path_bidir(out_adj, in_adj, r_i, f_i)
            {
                continue;
            }
            let _ = try_cancel_bridge_pair(
                arena,
                f_idx,
                r_idx,
                BridgeCancellationMode::Bidirectional,
                acc,
            )?;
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
) -> Result<TopologyChange, FlowGraphError> {
    let grouped: Vec<Vec<GraphIdx>> = {
        type DirKey<'a> = (
            Chain,
            Chain,
            ProtocolId,
            AssetId,
            AssetId,
            CustodyKeyRef<'a>,
            Address,
            Address,
            AvailabilityKey,
            u16,
            IntermediateYieldRequirement,
        );
        let mut groups: BTreeMap<DirKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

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
                        CustodyKeyRef::from_vertex(vertex),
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
        groups.into_values().filter(|v| v.len() >= 2).collect()
    };

    if grouped.is_empty() {
        return Ok(TopologyChange::Unchanged);
    }

    let mut state = ContractionState::from_arena(arena);
    let mut mutated = TopologyChange::Unchanged;

    for mut indices in grouped {
        indices.sort_unstable();
        if consolidate_bridge_group(arena, &indices, &mut state, acc)? {
            mutated = TopologyChange::Mutated;
        }
    }

    Ok(mutated)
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
    let mut bridge_info = collect_bridges_and_depths(arena, config, topo, acc)?;
    let waves = assign_execution_waves(arena, config, topo, &mut bridge_info, acc);

    // Assign waves, propagated producer boundaries, and availability epochs onto arena vertices.
    for vertex in arena.vertices_mut() {
        if let Ok(i) = usize::try_from(vertex.idx.0)
            && let Some(&w) = waves.get(i)
        {
            vertex.wave = w;
            bridge_info
                .node_boundaries
                .extend_vertex_required(i, &mut vertex.required_boundaries);
            if w >= 1 && vertex.is_onchain_write() {
                // If deferred without a direct causal bridge edge (e.g. failed ParallelPreAsync
                // precondition or SequentialSourceFirst), bind the inbound chain's bridge boundary!
                if vertex.required_boundaries.is_empty()
                    && let Some(inbound) =
                        bridge_info.inbound_boundaries_by_chain.get(&vertex.chain)
                {
                    vertex.required_boundaries.extend_from_slice(inbound);
                    vertex.required_boundaries.sort_unstable();
                    vertex.required_boundaries.dedup();
                } else {
                    vertex.required_boundaries.sort_unstable();
                }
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

/// Compact representation of per-vertex propagated `BoundaryId` sets: zero-allocation `u64`
/// bitmask fast path whenever `<= 64` distinct boundaries exist, falling back to sorted
/// `SmallVec<[BoundaryId; 4]>` otherwise.
enum NodeBoundaries {
    Bitmask {
        palette: Vec<BoundaryId>,
        masks: Vec<u64>,
    },
    General(Vec<SmallVec<[BoundaryId; 4]>>),
}

impl NodeBoundaries {
    fn extend_vertex_required(&self, idx: usize, dst: &mut SmallVec<[BoundaryId; 2]>) {
        match self {
            Self::Bitmask { palette, masks } => {
                let mut mask = masks.get(idx).copied().unwrap_or(0);
                while mask != 0 {
                    let bit = usize::try_from(mask.trailing_zeros()).unwrap_or(usize::MAX);
                    if let Some(&b_id) = palette.get(bit)
                        && !dst.contains(&b_id)
                    {
                        dst.push(b_id);
                    }
                    mask &= mask.wrapping_sub(1);
                }
            }
            Self::General(lists) => {
                if let Some(req_list) = lists.get(idx) {
                    for &b_id in req_list {
                        if !dst.contains(&b_id) {
                            dst.push(b_id);
                        }
                    }
                }
            }
        }
    }
}

struct BridgeDepthInfo {
    active_bridges: Vec<BridgeSummary>,
    dest_chains: BTreeSet<Chain>,
    primary_source_chains: BTreeSet<Chain>,
    inbound_boundaries_by_chain: BTreeMap<Chain, Vec<BoundaryId>>,
    bridge_depth: Vec<u16>,
    node_boundaries: NodeBoundaries,
    out_edges_by_node: Vec<SmallVec<[(usize, DependencyKind); 4]>>,
}

struct BoundaryIdAllocator {
    used: BTreeSet<u32>,
    assigned: BTreeSet<u32>,
    next_candidate: u32,
}

impl BoundaryIdAllocator {
    fn from_arena(arena: &FlowDagArena) -> Self {
        Self {
            used: collect_used_boundary_ids(arena),
            assigned: BTreeSet::new(),
            next_candidate: 0,
        }
    }

    fn resolve(&mut self, existing: Option<BoundaryId>) -> Result<BoundaryId, FlowGraphError> {
        if let Some(bid) = existing
            && self.assigned.insert(bid.0)
        {
            self.used.insert(bid.0);
            return Ok(bid);
        }
        let mut candidate = self.next_candidate;
        while self.used.contains(&candidate) || self.assigned.contains(&candidate) {
            candidate = candidate
                .checked_add(1)
                .ok_or(FlowGraphError::CapacityExceeded)?;
        }
        self.used.insert(candidate);
        self.assigned.insert(candidate);
        self.next_candidate = candidate.saturating_add(1);
        Ok(BoundaryId(candidate))
    }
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
    let mut active_bridges: Vec<BridgeSummary> = Vec::new();
    let mut dest_chains: BTreeSet<Chain> = BTreeSet::new();
    let mut source_chains: BTreeSet<Chain> = BTreeSet::new();
    let mut inbound_boundaries_by_chain: BTreeMap<Chain, Vec<BoundaryId>> = BTreeMap::new();
    let mut propagated_boundaries: BTreeSet<BoundaryId> = BTreeSet::new();

    // Blocker #2 (FC-07): Pre-collect all compiler/IR-assigned boundary IDs so we NEVER renumber
    // compiler bridge producer IDs or collide with explicit consumer boundary IDs.
    let mut boundary_ids = BoundaryIdAllocator::from_arena(arena);

    for vertex in arena.vertices_mut() {
        for &b in &vertex.required_boundaries {
            propagated_boundaries.insert(b);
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
            let boundary_id = boundary_ids.resolve(vertex.produced_boundary)?;
            vertex.produced_boundary = Some(boundary_id);
            propagated_boundaries.insert(boundary_id);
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
    let node_boundaries = propagate_bridge_depths(
        arena,
        topo,
        &out_edges_by_node,
        &active_bridges,
        &active_bridge_meta,
        &propagated_boundaries,
        &mut bridge_depth,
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

fn boundary_bit_for(palette: &[BoundaryId], id: BoundaryId) -> u64 {
    palette
        .binary_search(&id)
        .ok()
        .and_then(|bit| u32::try_from(bit).ok())
        .and_then(|shift| 1u64.checked_shl(shift))
        .unwrap_or(0)
}

fn propagate_bridge_depths(
    arena: &FlowDagArena,
    topo: &[GraphIdx],
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    active_bridges: &[BridgeSummary],
    active_bridge_meta: &BTreeMap<GraphIdx, (Chain, BoundaryId)>,
    propagated_boundaries: &BTreeSet<BoundaryId>,
    bridge_depth: &mut [u16],
) -> NodeBoundaries {
    let n = arena.node_count();
    if propagated_boundaries.len() <= 64 {
        let palette: Vec<BoundaryId> = propagated_boundaries.iter().copied().collect();
        let mut masks = vec![0u64; n];
        if !palette.is_empty() {
            for vertex in arena.vertices() {
                if !vertex.required_boundaries.is_empty()
                    && let Ok(i) = usize::try_from(vertex.idx.0)
                    && let Some(slot) = masks.get_mut(i)
                {
                    for &b in &vertex.required_boundaries {
                        *slot |= boundary_bit_for(&palette, b);
                    }
                }
            }
        }
        let mut produced_mask = vec![0u64; n];
        for bridge in active_bridges {
            if let Ok(bi) = usize::try_from(bridge.node.0)
                && let Some(slot) = produced_mask.get_mut(bi)
            {
                *slot |= boundary_bit_for(&palette, bridge.boundary_id);
            }
        }
        propagate_bridge_depths_bitmask(
            topo,
            out_edges_by_node,
            &produced_mask,
            bridge_depth,
            &mut masks,
        );
        NodeBoundaries::Bitmask { palette, masks }
    } else {
        let mut lists: Vec<SmallVec<[BoundaryId; 4]>> = vec![SmallVec::new(); n];
        for vertex in arena.vertices() {
            if !vertex.required_boundaries.is_empty()
                && let Ok(i) = usize::try_from(vertex.idx.0)
                && let Some(slot) = lists.get_mut(i)
            {
                slot.extend_from_slice(&vertex.required_boundaries);
                slot.sort_unstable();
                slot.dedup();
            }
        }
        propagate_bridge_depths_general(
            topo,
            out_edges_by_node,
            active_bridge_meta,
            bridge_depth,
            &mut lists,
        );
        NodeBoundaries::General(lists)
    }
}

fn propagate_bridge_depths_bitmask(
    topo: &[GraphIdx],
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    produced_mask: &[u64],
    bridge_depth: &mut [u16],
    masks: &mut [u64],
) {
    for &u in topo {
        let Ok(u_i) = usize::try_from(u.0) else {
            continue;
        };
        let u_depth = bridge_depth.get(u_i).copied().unwrap_or(0);
        let u_mask = masks.get(u_i).copied().unwrap_or(0);
        let prod_bit = produced_mask.get(u_i).copied().unwrap_or(0);

        if let Some(edges) = out_edges_by_node.get(u_i) {
            for &(v_idx, kind) in edges {
                if kind == DependencyKind::ResourceOrder {
                    continue;
                }
                let is_arrival = kind == DependencyKind::AsyncBridgeArrival;
                let step: u16 = u16::from(is_arrival);
                let next_depth = u_depth.saturating_add(step);
                if let Some(slot) = bridge_depth.get_mut(v_idx) {
                    *slot = (*slot).max(next_depth);
                }
                let add_mask = if is_arrival {
                    u_mask | prod_bit
                } else {
                    u_mask
                };
                if add_mask != 0
                    && let Some(v_mask) = masks.get_mut(v_idx)
                {
                    *v_mask |= add_mask;
                }
            }
        }
    }
}

fn propagate_bridge_depths_general(
    topo: &[GraphIdx],
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    active_bridge_meta: &BTreeMap<GraphIdx, (Chain, BoundaryId)>,
    bridge_depth: &mut [u16],
    lists: &mut [SmallVec<[BoundaryId; 4]>],
) {
    let mut u_buf: SmallVec<[BoundaryId; 4]> = SmallVec::new();
    for &u in topo {
        let Ok(u_i) = usize::try_from(u.0) else {
            continue;
        };
        let u_depth = bridge_depth.get(u_i).copied().unwrap_or(0);
        u_buf.clear();
        if let Some(u_list) = lists.get(u_i) {
            u_buf.extend_from_slice(u_list);
        }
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
                if let Some(v_list) = lists.get_mut(v_idx) {
                    for &b in &u_buf {
                        if !v_list.contains(&b) {
                            v_list.push(b);
                        }
                    }
                    if kind == DependencyKind::AsyncBridgeArrival
                        && let Some(b_id) = produced_boundary
                        && !v_list.contains(&b_id)
                    {
                        v_list.push(b_id);
                    }
                }
            }
        }
    }
}

struct PreAsyncContext<'a> {
    post_async_lane_locks: BTreeMap<Chain, BTreeSet<ResourceKey>>,
    post_async_senders: BTreeMap<Chain, BTreeSet<Address>>,
    post_async_lending: BTreeMap<Chain, BTreeSet<(Address, ProtocolId)>>,
    wave0_native_spend: BTreeMap<(Chain, Address), U256>,
    wave0_asset_spend: BTreeMap<(Chain, Address, AssetId), U256>,
    wave0_write_count: BTreeMap<(Chain, Address), u64>,
    cross_chain_coupled: &'a [bool],
}

impl PreAsyncContext<'_> {
    fn wave0_native_spend_u128(&self, key: &(Chain, Address)) -> u128 {
        self.wave0_native_spend
            .get(key)
            .map_or(0, |v| u128::try_from(*v).unwrap_or(u128::MAX))
    }

    fn wave0_asset_spend_u128(&self, key: &AssetSpendKey) -> u128 {
        self.wave0_asset_spend
            .get(key)
            .map_or(0, |v| u128::try_from(*v).unwrap_or(u128::MAX))
    }

    fn wave0_tx_gas_fee_wei(&self, key: &(Chain, Address), config: &FlowPlannerConfig) -> u128 {
        let count = self.wave0_write_count.get(key).copied().unwrap_or(0);
        if count == 0 {
            return 0;
        }
        let computed = u128::from(count).saturating_mul(config.min_wave0_tx_gas_fee_per_node_wei);
        let explicit = config
            .estimated_wave0_gas_fee_wei
            .get(key)
            .copied()
            .unwrap_or(0);
        computed.max(explicit)
    }

    /// Incrementally applies a monotonic `wave 0 -> wave 1+` transition for one active vertex,
    /// avoiding full-arena context rebuilds across fixed-point rounds.
    fn demote_wave0_to_post_async(&mut self, vertex: &crate::dag::FlowVertex) {
        if !vertex.is_active() {
            return;
        }
        if !vertex.resources.is_empty() {
            let set = self.post_async_lane_locks.entry(vertex.chain).or_default();
            for res in &vertex.resources {
                set.insert(res.key);
            }
        }
        if vertex.is_onchain_write() {
            self.post_async_senders
                .entry(vertex.chain)
                .or_default()
                .insert(vertex.sender);
            if let Some(count) = self
                .wave0_write_count
                .get_mut(&(vertex.chain, vertex.sender))
            {
                *count = count.saturating_sub(1);
            }
        }
        let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
        if let FlowNodePayload::LendingAction { protocol, .. } = &vertex.payload {
            self.post_async_lending
                .entry(vertex.chain)
                .or_default()
                .insert((owner, *protocol));
        }
        let spend = vertex_native_spend_wei(vertex);
        if spend > 0
            && let Some(entry) = self
                .wave0_native_spend
                .get_mut(&(vertex.chain, vertex.sender))
        {
            *entry = entry.saturating_sub(U256::from(spend));
        }
        for (asset_key, amt) in vertex_asset_spends(vertex, owner) {
            if let Some(entry) = self.wave0_asset_spend.get_mut(&asset_key) {
                *entry = entry.saturating_sub(U256::from(amt));
            }
        }
    }
}

type AssetSpendKey = (Chain, Address, AssetId);
type VertexAssetSpends = SmallVec<[(AssetSpendKey, u128); 2]>;

fn vertex_asset_spends(vertex: &crate::dag::FlowVertex, owner: Address) -> VertexAssetSpends {
    let mut spends: VertexAssetSpends = SmallVec::new();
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

fn build_pre_async_context<'a>(
    arena: &FlowDagArena,
    waves: &[u16],
    cross_chain_coupled: &'a [bool],
) -> PreAsyncContext<'a> {
    let mut post_async_lane_locks: BTreeMap<Chain, BTreeSet<ResourceKey>> = BTreeMap::new();
    let mut post_async_senders: BTreeMap<Chain, BTreeSet<Address>> = BTreeMap::new();
    let mut post_async_lending: BTreeMap<Chain, BTreeSet<(Address, ProtocolId)>> = BTreeMap::new();
    let mut wave0_native_spend: BTreeMap<(Chain, Address), U256> = BTreeMap::new();
    let mut wave0_asset_spend: BTreeMap<(Chain, Address, AssetId), U256> = BTreeMap::new();
    let mut wave0_write_count: BTreeMap<(Chain, Address), u64> = BTreeMap::new();

    for vertex in arena.vertices() {
        let Ok(i) = usize::try_from(vertex.idx.0) else {
            continue;
        };
        if !vertex.is_active() {
            continue;
        }
        let w = waves.get(i).copied().unwrap_or(0);
        if w >= 1 {
            if !vertex.resources.is_empty() {
                let set = post_async_lane_locks.entry(vertex.chain).or_default();
                for res in &vertex.resources {
                    set.insert(res.key);
                }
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
                    .or_insert(U256::ZERO);
                *entry = entry.saturating_add(U256::from(spend));
            }
            let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
            for (asset_key, amt) in vertex_asset_spends(vertex, owner) {
                let entry = wave0_asset_spend.entry(asset_key).or_insert(U256::ZERO);
                *entry = entry.saturating_add(U256::from(amt));
            }
            if vertex.is_onchain_write() {
                let count = wave0_write_count
                    .entry((vertex.chain, vertex.sender))
                    .or_insert(0);
                *count = count.saturating_add(1);
            }
        }
    }

    PreAsyncContext {
        post_async_lane_locks,
        post_async_senders,
        post_async_lending,
        wave0_native_spend,
        wave0_asset_spend,
        wave0_write_count,
        cross_chain_coupled,
    }
}

fn propagate_wave_monotonicity(
    topo: &[GraphIdx],
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    waves: &mut [u16],
    mut demoted_from_wave0: Option<&mut Vec<GraphIdx>>,
) -> bool {
    let mut changed = false;
    for &u in topo {
        let Ok(u_i) = usize::try_from(u.0) else {
            continue;
        };
        let u_wave = waves.get(u_i).copied().unwrap_or(0);
        if let Some(edges) = out_edges_by_node.get(u_i) {
            for &(v_idx, kind) in edges {
                let min_v = if kind == DependencyKind::AsyncBridgeArrival {
                    u_wave.saturating_add(1)
                } else {
                    u_wave
                };
                if let Some(slot) = waves.get_mut(v_idx)
                    && min_v > *slot
                {
                    let was_wave0 = *slot == 0;
                    *slot = min_v;
                    changed = true;
                    if was_wave0
                        && let Some(demoted) = demoted_from_wave0.as_deref_mut()
                        && let Ok(v_u32) = u32::try_from(v_idx)
                    {
                        demoted.push(GraphIdx(v_u32));
                    }
                }
            }
        }
    }
    changed
}

/// Runs `ParallelPreAsync` deferral and Wave 1+ conflict lock construction to a fixed point (`M12`),
/// ensuring Wave 1+ locks include ALL deferred independent nodes and demoting any conflicting Wave
/// 0 candidate cleanly until convergence.
fn assign_execution_waves(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    topo: &[GraphIdx],
    info: &mut BridgeDepthInfo,
    acc: &mut OptimizationAccumulator,
) -> Vec<u16> {
    let has_cross_chain_bridges = !info.active_bridges.is_empty();
    let is_inbound_dest = |chain: Chain| -> bool {
        has_cross_chain_bridges
            && info.dest_chains.contains(&chain)
            && !info.primary_source_chains.contains(&chain)
    };

    let mut inbound_dest_candidates: Vec<GraphIdx> = Vec::new();
    if has_cross_chain_bridges {
        for &idx in topo {
            if usize::try_from(idx.0)
                .ok()
                .and_then(|i| info.bridge_depth.get(i).copied())
                .unwrap_or(0)
                == 0
                && let Some(vertex) = arena.get(idx)
                && vertex.is_active()
                && is_inbound_dest(vertex.chain)
            {
                inbound_dest_candidates.push(idx);
            }
        }
    }

    let mut waves = core::mem::take(&mut info.bridge_depth);
    if inbound_dest_candidates.is_empty() {
        while propagate_wave_monotonicity(topo, &info.out_edges_by_node, &mut waves, None) {}
        return waves;
    }

    let cross_chain_coupled = build_cross_chain_coupled_flags(arena);
    let mut pre_ctx = build_pre_async_context(arena, &waves, &cross_chain_coupled);
    let mut demoted_this_round: Vec<GraphIdx> = Vec::new();

    // Monotonic fixed-point loop: waves only increase (0 -> 1+); `pre_ctx` is updated
    // incrementally at the end of each round for vertices that transitioned `0 -> 1+`.
    loop {
        demoted_this_round.clear();
        let mut changed = false;

        for &idx in &inbound_dest_candidates {
            let Ok(i) = usize::try_from(idx.0) else {
                continue;
            };
            if waves.get(i).copied().unwrap_or(0) >= 1 {
                continue;
            }
            let Some(vertex) = arena.get(idx) else {
                continue;
            };
            let should_defer = match config.async_strategy {
                AsyncExecutionStrategy::SequentialSourceFirst => true,
                AsyncExecutionStrategy::ParallelPreAsync => {
                    !verify_pre_async_flags(vertex, 0, config, &pre_ctx).all_satisfied()
                }
            };
            if should_defer && let Some(w) = waves.get_mut(i) {
                *w = 1;
                changed = true;
                demoted_this_round.push(idx);
            }
        }

        if propagate_wave_monotonicity(
            topo,
            &info.out_edges_by_node,
            &mut waves,
            Some(&mut demoted_this_round),
        ) {
            changed = true;
        }

        if !changed {
            break;
        }
        for &idx in &demoted_this_round {
            if let Some(vertex) = arena.get(idx) {
                pre_ctx.demote_wave0_to_post_async(vertex);
            }
        }
    }

    // Emit final converged audit decisions once per independent inbound destination node.
    for &idx in &inbound_dest_candidates {
        if let Ok(i) = usize::try_from(idx.0)
            && let Some(vertex) = arena.get(idx)
        {
            let assigned = waves.get(i).copied().unwrap_or(0);
            record_final_dest_decision(config, vertex, assigned, &pre_ctx, acc);
        }
    }

    waves
}

fn record_final_dest_decision(
    config: &FlowPlannerConfig,
    vertex: &crate::dag::FlowVertex,
    assigned_wave: u16,
    pre_ctx: &PreAsyncContext<'_>,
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

/// Compact copyable handle to an immutable, deduplicated predecessor-bundle set stored in
/// [`PredBundleArena`]. Allows O(1) sharing across non-writing DAG chains with zero copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PredBundleSet {
    Empty,
    Single(u32),
    Set(u32),
}

struct PredBundleArena {
    data: Vec<u32>,
    ranges: Vec<(usize, usize)>,
    seen_gen: Vec<u32>,
    cur_gen: u32,
}

impl PredBundleArena {
    const fn new() -> Self {
        Self {
            data: Vec::new(),
            ranges: Vec::new(),
            seen_gen: Vec::new(),
            cur_gen: 0,
        }
    }

    fn slice_of(&self, set_id: u32) -> &[u32] {
        usize::try_from(set_id)
            .ok()
            .and_then(|i| self.ranges.get(i).copied())
            .and_then(|(start, end)| self.data.get(start..end))
            .unwrap_or(&[])
    }

    fn next_gen(&mut self, bundle_count: usize) -> u32 {
        if self.seen_gen.len() < bundle_count {
            self.seen_gen.resize(bundle_count, 0);
        }
        let next = self.cur_gen.wrapping_add(1);
        if next == 0 {
            self.seen_gen.fill(0);
            self.cur_gen = 1;
        } else {
            self.cur_gen = next;
        }
        self.cur_gen
    }

    /// Resolves predecessor bundles for `preds`:
    /// - Fast path (`O(in_degree)`, zero set scans/copies): if all non-empty predecessors carry
    ///   the same [`PredBundleSet`] (covering every single-predecessor chain node and identical
    ///   diamond joins), returns `Some(shared)`.
    /// - General join path (`O(sum(|pred_set|))`): merges distinct sets into `out_buf` via
    ///   generation-stamped deduplication and returns `None`.
    fn resolve_predecessors(
        &mut self,
        preds: &[usize],
        node_to_bundle: &[Option<u32>],
        node_pred_set: &[PredBundleSet],
        bundle_count: usize,
        out_buf: &mut SmallVec<[u32; 4]>,
    ) -> Option<PredBundleSet> {
        let mut unique: Option<PredBundleSet> = None;
        let mut needs_merge = false;
        for &p in preds {
            let p_set = node_to_bundle.get(p).copied().flatten().map_or_else(
                || {
                    node_pred_set
                        .get(p)
                        .copied()
                        .unwrap_or(PredBundleSet::Empty)
                },
                PredBundleSet::Single,
            );
            if p_set == PredBundleSet::Empty {
                continue;
            }
            match unique {
                None => unique = Some(p_set),
                Some(prev) if prev == p_set => {}
                Some(_) => {
                    needs_merge = true;
                    break;
                }
            }
        }
        if !needs_merge {
            return Some(unique.unwrap_or(PredBundleSet::Empty));
        }

        out_buf.clear();
        let gen_stamp = self.next_gen(bundle_count);
        for &p in preds {
            if let Some(b_id) = node_to_bundle.get(p).copied().flatten() {
                self.push_unique(b_id, gen_stamp, out_buf);
            } else {
                match node_pred_set
                    .get(p)
                    .copied()
                    .unwrap_or(PredBundleSet::Empty)
                {
                    PredBundleSet::Empty => {}
                    PredBundleSet::Single(b_id) => self.push_unique(b_id, gen_stamp, out_buf),
                    PredBundleSet::Set(set_id) => {
                        if let Some((start, end)) = usize::try_from(set_id)
                            .ok()
                            .and_then(|i| self.ranges.get(i).copied())
                        {
                            let mut idx = start;
                            while idx < end {
                                if let Some(&b_id) = self.data.get(idx) {
                                    self.push_unique(b_id, gen_stamp, out_buf);
                                }
                                idx = idx.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }
        None
    }

    #[inline]
    fn push_unique(&mut self, b_id: u32, gen_stamp: u32, out_buf: &mut SmallVec<[u32; 4]>) {
        if let Ok(bi) = usize::try_from(b_id)
            && let Some(slot) = self.seen_gen.get_mut(bi)
            && *slot != gen_stamp
        {
            *slot = gen_stamp;
            out_buf.push(b_id);
        }
    }

    fn intern_slice(&mut self, items: &[u32]) -> Result<PredBundleSet, FlowGraphError> {
        match items {
            [] => Ok(PredBundleSet::Empty),
            &[only] => Ok(PredBundleSet::Single(only)),
            many => {
                let set_id = u32::try_from(self.ranges.len())
                    .map_err(|_| FlowGraphError::CapacityExceeded)?;
                let start = self.data.len();
                self.data.extend_from_slice(many);
                let end = self.data.len();
                self.ranges.push((start, end));
                Ok(PredBundleSet::Set(set_id))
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
    let n = arena.node_count();
    let in_adj = arena.build_in_adjacency();
    let mut node_to_bundle: Vec<Option<u32>> = vec![None; n];
    let mut node_pred_set: Vec<PredBundleSet> = vec![PredBundleSet::Empty; n];
    let mut pred_arena = PredBundleArena::new();
    let mut open_bundle_for_key: BTreeMap<BundleKey, u32> = BTreeMap::new();
    let mut bundle_members: Vec<(BundleKey, Vec<GraphIdx>)> = Vec::new();
    let mut bundle_out_adj: Vec<SmallVec<[usize; 4]>> = Vec::new();
    let mut pred_buf: SmallVec<[u32; 4]> = SmallVec::new();
    let mut bundle_scratch = ReachabilityScratch::default();

    for &idx in topo {
        let Ok(u_i) = usize::try_from(idx.0) else {
            continue;
        };
        let Some(vertex) = arena.get(idx) else {
            continue;
        };

        // Propagate predecessor bundles forward in topological order: O(1) sharing along
        // non-writing chains and O(sum(|pred_set|)) generation-stamped dedup on joins.
        let preds = in_adj.get(u_i).map_or(&[][..], SmallVec::as_slice);
        let resolved = pred_arena.resolve_predecessors(
            preds,
            &node_to_bundle,
            &node_pred_set,
            bundle_members.len(),
            &mut pred_buf,
        );

        if !vertex.is_active() || !vertex.is_onchain_write() {
            let stored = match resolved {
                Some(shared) => shared,
                None => pred_arena.intern_slice(&pred_buf)?,
            };
            if let Some(slot) = node_pred_set.get_mut(u_i) {
                *slot = stored;
            }
            continue;
        }
        let single_arr: [u32; 1];
        let pred_slice: &[u32] = match resolved {
            Some(PredBundleSet::Empty) => &[],
            Some(PredBundleSet::Single(b_id)) => {
                single_arr = [b_id];
                &single_arr
            }
            Some(PredBundleSet::Set(set_id)) => pred_arena.slice_of(set_id),
            None => pred_buf.as_slice(),
        };
        let key: BundleKey = (
            vertex.wave,
            vertex.chain,
            TargetSortKey::from(vertex.target),
            vertex.sender,
            vertex.executor,
            vertex.batch_id,
        );

        let chosen_bundle = if let Some(&candidate_id) = open_bundle_for_key.get(&key)
            && !would_bundle_merge_cycle(
                &bundle_out_adj,
                &mut bundle_scratch,
                candidate_id,
                pred_slice,
            ) {
            candidate_id
        } else {
            let new_id = u32::try_from(bundle_members.len())
                .map_err(|_| FlowGraphError::CapacityExceeded)?;
            bundle_members.push((key, Vec::new()));
            bundle_out_adj.push(SmallVec::new());
            open_bundle_for_key.insert(key, new_id);
            new_id
        };

        if let Some(slot) = node_to_bundle.get_mut(u_i) {
            *slot = Some(chosen_bundle);
        }
        if let Ok(b_u) = usize::try_from(chosen_bundle)
            && let Some((_, members)) = bundle_members.get_mut(b_u)
        {
            members.push(idx);
        }
        for &pred_b in pred_slice {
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
    node_to_bundle: &[Option<u32>],
    bundles: &[AtomicBundle],
) -> Vec<AsyncBoundary> {
    let mut boundaries: Vec<AsyncBoundary> = Vec::with_capacity(active_bridges.len());
    for bridge in active_bridges {
        let Some(source_bundle_id) = usize::try_from(bridge.node.0)
            .ok()
            .and_then(|i| node_to_bundle.get(i).copied().flatten())
        else {
            continue;
        };
        let from_wave = arena.get(bridge.node).map_or(0, |v| v.wave);
        let to_wave = from_wave.saturating_add(1);
        let dependent_bundle_ids: Vec<u32> = bundles
            .iter()
            .filter(|b| {
                (b.chain == bridge.dest_chain && b.wave >= to_wave)
                    || b.required_boundaries
                        .binary_search(&bridge.boundary_id)
                        .is_ok()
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

fn would_bundle_merge_cycle(
    bundle_out_adj: &[SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    candidate_bundle: u32,
    pred_bundles: &[u32],
) -> bool {
    let Ok(start) = usize::try_from(candidate_bundle) else {
        return true;
    };
    scratch.can_reach_any_other(bundle_out_adj, start, pred_bundles)
}

fn verify_contracted_bundle_dag_acyclic(
    bundle_out_adj: &[SmallVec<[usize; 4]>],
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
    pre_ctx: &PreAsyncContext<'_>,
) -> PreAsyncSafetyFlags {
    let mut bits = vertex.pre_async_safety.bits();
    if bits == 0 {
        return PreAsyncSafetyFlags::new(0);
    }
    let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);

    // Preconditions 3 & 4: Disjoint nonce/allowance/cooldown and risk/pool locks vs Wave 1+.
    let disjoint_mask = PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN
        | PreAsyncSafetyFlags::DISJOINT_RISK_AND_POOL_LIMITS;
    if (bits & disjoint_mask) != 0
        && !vertex.resources.is_empty()
        && let Some(locks) = pre_ctx.post_async_lane_locks.get(&vertex.chain)
    {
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
                if (bits & disjoint_mask) == 0 {
                    break;
                }
            }
        }
    }
    if (bits & PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN) != 0
        && vertex.is_onchain_write()
        && pre_ctx
            .post_async_senders
            .get(&vertex.chain)
            .is_some_and(|senders| senders.contains(&vertex.sender))
    {
        bits &= !PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN;
    }
    if (bits & PreAsyncSafetyFlags::DISJOINT_RISK_AND_POOL_LIMITS) != 0
        && let FlowNodePayload::LendingAction { protocol, .. } = &vertex.payload
        && pre_ctx
            .post_async_lending
            .get(&vertex.chain)
            .is_some_and(|lends| lends.contains(&(owner, *protocol)))
    {
        bits &= !PreAsyncSafetyFlags::DISJOINT_RISK_AND_POOL_LIMITS;
    }

    // Precondition 0: Pre-existing destination inventory verified cumulatively across ALL Wave 0
    // nodes sharing `(chain, owner, asset)` so two Wave 0 nodes can NEVER double-spend `observed`.
    if (bits & PreAsyncSafetyFlags::HAS_PREEXISTING_INVENTORY) != 0
        && !has_verified_preexisting_inventory(vertex, owner, assigned_wave, config, pre_ctx)
    {
        bits &= !PreAsyncSafetyFlags::HAS_PREEXISTING_INVENTORY;
    }

    // Precondition 1 (M12): Explicitly verify ALL three invariants:
    //   (a) reserved_native_gas_wei >= required_wave1_plus_gas_wei (> 0);
    //   (b) non-zero Wave 0 execution tx gas fee accounting (wave0_tx_gas_fee_wei > 0 per
    //       executable Wave 0 node); AND
    //   (c) observed_native_balance >= pre_async_native_spend + wave0_tx_gas_fee_wei + reserved_native_gas_wei!
    if (bits & PreAsyncSafetyFlags::HAS_RESERVED_NATIVE_GAS) != 0
        && !has_verified_wave0_gas_and_reserve(vertex, assigned_wave, config, pre_ctx)
    {
        bits &= !PreAsyncSafetyFlags::HAS_RESERVED_NATIVE_GAS;
    }

    // Precondition 2: Structural safety if source leg fails/refunds (forbid Borrow/Withdraw/Bridge,
    // explicit AfterReceipt dependencies, or any cross-chain edge coupling!).
    if (bits & PreAsyncSafetyFlags::SAFE_IF_SOURCE_FAILS) != 0 {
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
    }

    PreAsyncSafetyFlags::new(bits)
}

fn has_verified_wave0_gas_and_reserve(
    vertex: &crate::dag::FlowVertex,
    assigned_wave: u16,
    config: &FlowPlannerConfig,
    pre_ctx: &PreAsyncContext<'_>,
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
    let base_spend = pre_ctx.wave0_native_spend_u128(&key);
    let base_gas_fee = pre_ctx.wave0_tx_gas_fee_wei(&key, config);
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
    pre_ctx: &PreAsyncContext<'_>,
) -> bool {
    for (key, required) in vertex_asset_spends(vertex, owner) {
        let base_spend = pre_ctx.wave0_asset_spend_u128(&key);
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

fn index_edges_by_from(arena: &FlowDagArena) -> Vec<SmallVec<[(usize, DependencyKind); 4]>> {
    let n = arena.node_count();
    let mut out = vec![SmallVec::new(); n];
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

#[derive(Clone, Copy)]
struct BridgeInfoRef<'a> {
    source_chain: Chain,
    dest_chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    amount: u128,
    min_dest_amount: u128,
    sender: Address,
    executor: Address,
    entitlement_count: usize,
    position_id: Option<&'a PositionId>,
}

enum BridgePositionRef<'a> {
    Borrowed(&'a PositionId),
    Synthetic(PositionId),
}

impl BridgePositionRef<'_> {
    const fn as_position(&self) -> &PositionId {
        match self {
            Self::Borrowed(p) => p,
            Self::Synthetic(p) => p,
        }
    }

    fn into_owned(self) -> PositionId {
        match self {
            Self::Borrowed(p) => p.clone(),
            Self::Synthetic(p) => p,
        }
    }
}

fn resolve_bridge_position_ref(
    position_id: Option<&PositionId>,
    idx: GraphIdx,
) -> Option<BridgePositionRef<'_>> {
    position_id.map_or_else(
        || {
            PositionId::new(format!("bridge_{}", idx.0))
                .ok()
                .map(BridgePositionRef::Synthetic)
        },
        |p| Some(BridgePositionRef::Borrowed(p)),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BridgeCancellationMode {
    RoundTrip,
    Bidirectional,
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

fn same_custody_domain(arena: &FlowDagArena, a: GraphIdx, b: GraphIdx) -> bool {
    let (Some(va), Some(vb)) = (arena.get(a), arena.get(b)) else {
        return false;
    };
    CustodyKeyRef::from_vertex(va) == CustodyKeyRef::from_vertex(vb)
}

fn extract_bridge_info(arena: &FlowDagArena, idx: GraphIdx) -> Option<BridgeInfoRef<'_>> {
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
    Some(BridgeInfoRef {
        source_chain: *source_chain,
        dest_chain: *dest_chain,
        asset_in: *asset_in,
        asset_out: *asset_out,
        amount: *amount,
        min_dest_amount: *min_dest_amount,
        sender: node.sender,
        executor: node.executor,
        entitlement_count: node.entitlements.len(),
        position_id: node.position_id.as_ref(),
    })
}

fn bridge_pair_is_cancellable(a: &BridgeInfoRef<'_>, b: &BridgeInfoRef<'_>) -> bool {
    a.amount > 0
        && b.amount > 0
        && a.entitlement_count == 0
        && b.entitlement_count == 0
        && a.sender == b.sender
        && a.executor == b.executor
        && a.source_chain == b.dest_chain
        && a.dest_chain == b.source_chain
        && a.asset_in == b.asset_out
        && a.asset_out == b.asset_in
        && a.min_dest_amount <= a.amount
        && b.min_dest_amount <= b.amount
}

// A bridge leg records a guaranteed net output but no fee curve. Charge the entire
// original input-to-floor spread to any residual, conservatively treating it as fixed.
fn bridge_residual_floor(leg: &BridgeInfoRef<'_>, remaining: u128) -> Option<u128> {
    if remaining == 0 {
        return Some(0);
    }
    let fee = leg.amount.checked_sub(leg.min_dest_amount)?;
    remaining.checked_sub(fee).filter(|&floor| floor > 0)
}

struct PreparedBridgeCancellation {
    netted: u128,
    rem_a: u128,
    rem_b: u128,
    residual_floor_a: u128,
    residual_floor_b: u128,
    witness_a: RewriteWitness,
    witness_b: RewriteWitness,
    netted_record: Option<NettedFlowRecord>,
}

fn prepare_bridge_cancellation(
    arena: &FlowDagArena,
    idx_a: GraphIdx,
    idx_b: GraphIdx,
    mode: BridgeCancellationMode,
) -> Result<Option<PreparedBridgeCancellation>, FlowGraphError> {
    let (Some(leg_a), Some(leg_b)) = (
        extract_bridge_info(arena, idx_a),
        extract_bridge_info(arena, idx_b),
    ) else {
        return Ok(None);
    };
    if !bridge_pair_is_cancellable(&leg_a, &leg_b) {
        return Ok(None);
    }
    let net_res = net_opposing_flows(leg_a.amount, leg_b.amount);
    if net_res.netted == 0 {
        return Ok(None);
    }
    let rem_a = net_res.remaining_supply;
    let rem_b = net_res.remaining_demand;
    let (Some(residual_floor_a), Some(residual_floor_b)) = (
        bridge_residual_floor(&leg_a, rem_a),
        bridge_residual_floor(&leg_b, rem_b),
    ) else {
        return Ok(None);
    };

    // Realized delivery on Chain A (for leg_b's destination) and Chain B (for leg_a's destination).
    let Some(delivered_on_a) = net_res.netted.checked_add(residual_floor_b) else {
        return Err(FlowGraphError::CapacityExceeded);
    };
    let Some(delivered_on_b) = net_res.netted.checked_add(residual_floor_a) else {
        return Err(FlowGraphError::CapacityExceeded);
    };
    if delivered_on_a < leg_b.min_dest_amount
        || delivered_on_a > leg_b.amount
        || delivered_on_b < leg_a.min_dest_amount
        || delivered_on_b > leg_a.amount
    {
        return Ok(None);
    }

    let (Some(pos_a), Some(pos_b)) = (
        resolve_bridge_position_ref(leg_a.position_id, idx_a),
        resolve_bridge_position_ref(leg_b.position_id, idx_b),
    ) else {
        return Ok(None);
    };

    // Proof 1: Chain A (leg_a.source_chain, leg_a.asset_in == leg_b.asset_out)
    let witness_a = build_and_verify_bridge_chain_witness(&BridgeChainWitnessSpec {
        chain: leg_a.source_chain,
        asset: leg_a.asset_in,
        supplier_node: idx_a,
        consumer_node: idx_b,
        supplier_position: pos_a.as_position(),
        consumer_position: pos_b.as_position(),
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
        supplier_position: pos_b.as_position(),
        consumer_position: pos_a.as_position(),
        supply_amt: leg_b.amount,
        demand_amt: leg_a.amount,
        netted: net_res.netted,
        rem_supply: rem_b,
        rem_demand: rem_a,
        delivered_dest: delivered_on_b,
        min_dest: leg_a.min_dest_amount,
    })?;

    let netted_record = match mode {
        BridgeCancellationMode::RoundTrip => None,
        BridgeCancellationMode::Bidirectional => Some(NettedFlowRecord {
            chain: leg_a.source_chain,
            asset: leg_a.asset_in,
            netted_amount_raw: net_res.netted.to_string(),
            supplier_position: pos_a.into_owned(),
            consumer_position: pos_b.into_owned(),
        }),
    };

    Ok(Some(PreparedBridgeCancellation {
        netted: net_res.netted,
        rem_a,
        rem_b,
        residual_floor_a,
        residual_floor_b,
        witness_a,
        witness_b,
        netted_record,
    }))
}

/// Verifies dual-chain conservation and destination-minimum preservation on BOTH chains (`M12`)
/// via two independent `hpm_kernel::verify_netting_rewrite` proofs before mutating either leg.
fn try_cancel_bridge_pair(
    arena: &mut FlowDagArena,
    idx_a: GraphIdx,
    idx_b: GraphIdx,
    mode: BridgeCancellationMode,
    acc: &mut OptimizationAccumulator,
) -> Result<Option<u128>, FlowGraphError> {
    let Some(prepared) = prepare_bridge_cancellation(arena, idx_a, idx_b, mode)? else {
        return Ok(None);
    };
    acc.rewrite_witnesses.push(prepared.witness_a);
    acc.rewrite_witnesses.push(prepared.witness_b);
    if let Some(record) = prepared.netted_record {
        acc.netted_flows.push(record);
    }

    update_bridge_residual(arena, idx_a, prepared.rem_a, prepared.residual_floor_a, acc);
    update_bridge_residual(arena, idx_b, prepared.rem_b, prepared.residual_floor_b, acc);
    Ok(Some(prepared.netted))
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

/// Applies the kernel-verified residual source amount and recomputed `min_dest_amount` onto a bridge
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propagate_bridge_depths_general_fallback_matches_bitmask_over_64_boundaries() {
        let mut arena = FlowDagArena::new();
        // 3 vertices: 0 -> 1 (AsyncBridgeArrival) -> 2 (TokenFlow)
        let mut v0 = crate::dag::FlowVertex {
            idx: GraphIdx(0),
            label: "v0".to_owned(),
            kind: FlowNodeKind::Bridge,
            chain: Chain::EthereumMainnet,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender: Address::ZERO,
            executor: Address::ZERO,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: Some(BoundaryId(68)),
            required_boundaries: SmallVec::new(),
            stage: hpm_domain::Stage::Transaction,
            availability: Availability::Const,
            state: NodeStateDto::Ready,
            custody: None,
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            token_in: SmallVec::new(),
            token_out: SmallVec::new(),
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::default(),
            payload: FlowNodePayload::Generic,
            source_span: None,
        };
        for b in 0u32..68 {
            v0.required_boundaries.push(BoundaryId(b));
        }
        let v1 = crate::dag::FlowVertex {
            label: "v1".to_owned(),
            kind: FlowNodeKind::Deposit,
            chain: Chain::Base,
            produced_boundary: None,
            required_boundaries: SmallVec::new(),
            ..v0.clone()
        };
        let v2 = crate::dag::FlowVertex {
            label: "v2".to_owned(),
            ..v1.clone()
        };
        let _ = arena.push_vertex(v0);
        let _ = arena.push_vertex(v1);
        let _ = arena.push_vertex(v2);

        let topo = [GraphIdx(0), GraphIdx(1), GraphIdx(2)];
        let out_edges: Vec<SmallVec<[(usize, DependencyKind); 4]>> = vec![
            smallvec::smallvec![(1usize, DependencyKind::AsyncBridgeArrival)],
            smallvec::smallvec![(2usize, DependencyKind::TokenFlow)],
            SmallVec::new(),
        ];
        let active_bridges = vec![BridgeSummary {
            boundary_id: BoundaryId(68),
            node: GraphIdx(0),
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
        }];
        let mut active_bridge_meta = BTreeMap::new();
        active_bridge_meta.insert(GraphIdx(0), (Chain::Base, BoundaryId(68)));
        let propagated: BTreeSet<BoundaryId> = (0u32..=68).map(BoundaryId).collect();
        let mut depths = vec![0u16; 3];

        let bounds = propagate_bridge_depths(
            &arena,
            &topo,
            &out_edges,
            &active_bridges,
            &active_bridge_meta,
            &propagated,
            &mut depths,
        );
        assert!(
            matches!(bounds, NodeBoundaries::General(_)),
            "69 distinct boundaries must engage NodeBoundaries::General fallback"
        );
        assert_eq!(
            depths,
            vec![0, 1, 1],
            "bridge depths must propagate 0 -> 1 -> 1"
        );
        let mut v2_reqs: SmallVec<[BoundaryId; 2]> = SmallVec::new();
        bounds.extend_vertex_required(2, &mut v2_reqs);
        v2_reqs.sort_unstable();
        let expected: Vec<BoundaryId> = (0u32..=68).map(BoundaryId).collect();
        assert_eq!(
            v2_reqs.as_slice(),
            expected.as_slice(),
            "v2 must receive all 69 upstream boundaries including produced_boundary 68"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression fixture constructs a 128-bundle fan-in + 2000-node pure chain DAG"
    )]
    fn materialize_bundles_shares_predecessor_sets_across_fanin_and_long_pure_chain() {
        // Regression test (A-13): B independent bundles feed a pure join node followed by a
        // chain of L pure non-writing nodes, which then feeds a downstream write node carrying
        // the same BundleKey as upstream bundle 0 (after passing through another bundle 1!).
        // 1. PredBundleArena must store only O(B) entries (1 shared set for all L chain nodes),
        //    never O(L * B) storage or O(L * B^2) comparisons.
        // 2. Transitive cycle prevention must split the downstream write into a new bundle
        //    because bundle 0 -> bundle 1 -> ... -> downstream write exists via the pure chain!
        const NUM_BUNDLES: usize = 128;
        const PURE_CHAIN_LEN: usize = 2_000;

        let make_vertex =
            |label: String, kind: FlowNodeKind, sender_byte: u8| crate::dag::FlowVertex {
                idx: GraphIdx(0),
                label,
                kind,
                chain: Chain::Base,
                position_id: None,
                pool_id: None,
                target: ExecutionTarget::Weiroll,
                sender: Address::repeat_byte(sender_byte),
                executor: Address::repeat_byte(sender_byte),
                wave: 0,
                batch_id: None,
                bundle_id: None,
                produced_boundary: None,
                required_boundaries: SmallVec::new(),
                stage: hpm_domain::Stage::Transaction,
                availability: Availability::Const,
                state: NodeStateDto::Ready,
                custody: None,
                resources: SmallVec::new(),
                entitlements: SmallVec::new(),
                token_in: SmallVec::new(),
                token_out: SmallVec::new(),
                min_amount_out: None,
                makina_lock: MakinaLockStatus::Unlocked,
                pre_async_safety: PreAsyncSafetyFlags::default(),
                payload: FlowNodePayload::Generic,
                source_span: None,
            };

        let mut arena = FlowDagArena::new();
        let mut bundle_nodes = Vec::with_capacity(NUM_BUNDLES);
        for b in 0..NUM_BUNDLES {
            // Distinct sender/executor gives each upstream write its own independent bundle.
            let sender_byte = u8::try_from(b + 1).expect("fits u8");
            let idx = arena
                .push_vertex(make_vertex(
                    format!("w_{b}"),
                    FlowNodeKind::Deposit,
                    sender_byte,
                ))
                .expect("push write");
            bundle_nodes.push(idx);
        }
        let add_dep = |arena: &mut FlowDagArena, from: GraphIdx, to: GraphIdx| {
            arena
                .push_edge(crate::dag::FlowGraphEdge {
                    from,
                    to,
                    kind: DependencyKind::TokenFlow,
                    asset: None,
                    amount_raw: None,
                    base_value_raw: None,
                })
                .expect("push edge");
        };

        // Add an explicit edge bundle 0 -> bundle 1 so merging a downstream node into bundle 0
        // would form a cycle 0 -> 1 -> 0!
        let b0 = *bundle_nodes.first().expect("b0");
        let b1 = *bundle_nodes.get(1).expect("b1");
        add_dep(&mut arena, b0, b1);

        // Pure non-writing join node receiving all B bundles.
        let join_idx = arena
            .push_vertex(make_vertex(
                "pure_join".to_owned(),
                FlowNodeKind::CompilePure,
                0xFF,
            ))
            .expect("push join");
        for &b_node in &bundle_nodes {
            add_dep(&mut arena, b_node, join_idx);
        }

        // Long chain of L pure non-writing CompilePure nodes.
        let mut prev = join_idx;
        for step in 0..PURE_CHAIN_LEN {
            let cur = arena
                .push_vertex(make_vertex(
                    format!("pure_{step}"),
                    FlowNodeKind::CompilePure,
                    0xFF,
                ))
                .expect("push pure");
            add_dep(&mut arena, prev, cur);
            prev = cur;
        }

        // Downstream write sharing BundleKey with bundle 0 (sender_byte = 1).
        let sink_idx = arena
            .push_vertex(make_vertex(
                "sink_same_key_as_0".to_owned(),
                FlowNodeKind::Deposit,
                1,
            ))
            .expect("push sink");
        add_dep(&mut arena, prev, sink_idx);

        // Direct PredBundleArena sharing assertion on the exact fan-in + chain topology.
        let n = arena.node_count();
        let in_adj = arena.build_in_adjacency();
        let mut node_to_bundle: Vec<Option<u32>> = vec![None; n];
        let mut node_pred_set: Vec<PredBundleSet> = vec![PredBundleSet::Empty; n];
        let mut pred_arena = PredBundleArena::new();
        let mut buf: SmallVec<[u32; 4]> = SmallVec::new();
        for (b, &gidx) in bundle_nodes.iter().enumerate() {
            if let Some(slot) = node_to_bundle.get_mut(usize::try_from(gidx.0).unwrap()) {
                *slot = Some(u32::try_from(b).unwrap());
            }
        }
        // Vertices were pushed in exact topological order (0..n).
        let topo: Vec<GraphIdx> = (0..n)
            .map(|i| GraphIdx(u32::try_from(i).unwrap()))
            .collect();
        for &gidx in &topo {
            let ui = usize::try_from(gidx.0).unwrap();
            if node_to_bundle.get(ui).copied().flatten().is_some() || gidx == sink_idx {
                continue;
            }
            let preds = in_adj.get(ui).map_or(&[][..], SmallVec::as_slice);
            let stored = pred_arena
                .resolve_predecessors(
                    preds,
                    &node_to_bundle,
                    &node_pred_set,
                    NUM_BUNDLES,
                    &mut buf,
                )
                .unwrap_or_else(|| pred_arena.intern_slice(&buf).expect("intern"));
            if let Some(slot) = node_pred_set.get_mut(ui) {
                *slot = stored;
            }
        }
        assert_eq!(
            pred_arena.ranges.len(),
            1,
            "all {PURE_CHAIN_LEN} pure chain nodes must share the single interned join set"
        );
        assert_eq!(
            pred_arena.data.len(),
            NUM_BUNDLES,
            "PredBundleArena storage must stay O(B) ({NUM_BUNDLES}), never O(L * B)"
        );
        assert_eq!(
            node_pred_set.get(usize::try_from(prev.0).unwrap()),
            node_pred_set.get(usize::try_from(join_idx.0).unwrap()),
            "tail of pure chain must share exact PredBundleSet handle with join node"
        );

        // Full end-to-end bundle materialization must split sink_idx into bundle #NUM_BUNDLES
        // (preserving acyclicity across 0 -> 1 -> join -> ... -> sink_idx).
        let mut acc = OptimizationAccumulator::default();
        materialize_bundles_and_boundaries(&mut arena, &topo, &[], &mut acc)
            .expect("materialize bundles");
        assert_eq!(
            acc.atomic_bundles.len(),
            NUM_BUNDLES + 1,
            "downstream write after 0 -> 1 -> pure chain must split into a new bundle ({NUM_BUNDLES} + 1)"
        );
        assert!(
            acc.atomic_bundles
                .last()
                .is_some_and(|b| b.node_indices == vec![sink_idx]),
            "final split bundle must contain sink_idx cleanly"
        );
    }

    fn test_token(seed: u32) -> Address {
        let mut raw = [0u8; 20];
        raw[0] = 0xCC;
        raw[16..20].copy_from_slice(&seed.to_be_bytes());
        Address::from(raw)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "concise test builder for bridge vertices across Pass 5 oracle tests"
    )]
    fn make_test_bridge_vertex(
        label: String,
        pos_id: Option<&str>,
        owner: Address,
        scope: &str,
        sender: Address,
        executor: Address,
        source_chain: Chain,
        dest_chain: Chain,
        asset_in: AssetId,
        asset_out: AssetId,
        amount: u128,
        min_dest_amount: u128,
        amount_resolution: AmountResolution,
        intermediate_yield: IntermediateYieldRequirement,
    ) -> crate::dag::FlowVertex {
        crate::dag::FlowVertex {
            idx: GraphIdx(0),
            label,
            kind: FlowNodeKind::Bridge,
            chain: source_chain,
            position_id: pos_id.and_then(|s| PositionId::new(s).ok()),
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender,
            executor,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: SmallVec::new(),
            stage: hpm_domain::Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state: NodeStateDto::Ready,
            custody: Some(hpm_execution_ir::CustodyDomain {
                chain: source_chain,
                owner,
                scope_tag: scope.to_owned(),
            }),
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            token_in: SmallVec::new(),
            token_out: SmallVec::new(),
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::default(),
            payload: FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain,
                dest_chain,
                asset_family: "TEST".to_owned(),
                asset_in,
                asset_out,
                amount,
                amount_resolution,
                min_dest_amount,
                expected_p50_secs: 30,
                expected_p95_secs: 120,
                intermediate_yield,
            },
            source_span: None,
        }
    }

    fn make_test_node_vertex(
        label: String,
        kind: FlowNodeKind,
        chain: Chain,
        owner: Address,
    ) -> crate::dag::FlowVertex {
        crate::dag::FlowVertex {
            idx: GraphIdx(0),
            label,
            kind,
            chain,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender: owner,
            executor: owner,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: SmallVec::new(),
            stage: hpm_domain::Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state: NodeStateDto::Ready,
            custody: Some(hpm_execution_ir::CustodyDomain {
                chain,
                owner,
                scope_tag: "treasury".to_owned(),
            }),
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            token_in: SmallVec::new(),
            token_out: SmallVec::new(),
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::default(),
            payload: FlowNodePayload::Generic,
            source_span: None,
        }
    }

    fn push_test_edge(arena: &mut FlowDagArena, from: GraphIdx, to: GraphIdx) {
        arena
            .push_edge(crate::dag::FlowGraphEdge {
                from,
                to,
                kind: DependencyKind::TokenFlow,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .expect("push edge");
    }

    /// Reference naive O(B^2) Pass 5A-1 matching the original unbucketed loop verbatim.
    fn eliminate_round_trip_bridges_reference(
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
                if b1 == b2 || !same_custody_domain(arena, b1, b2) {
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
                let _ =
                    try_cancel_bridge_pair(arena, b1, b2, BridgeCancellationMode::RoundTrip, acc)?;
            }
        }
        Ok(())
    }

    /// Reference naive O(F * R) Pass 5A-2 matching the original uncursored loop verbatim.
    #[expect(
        clippy::too_many_lines,
        reason = "test-only naive quadratic reference implementation mirroring original Pass 5A-2"
    )]
    fn cancel_bidirectional_bridges_reference(
        arena: &mut FlowDagArena,
        acc: &mut OptimizationAccumulator,
    ) -> Result<(), FlowGraphError> {
        let matched_groups: Vec<(Vec<GraphIdx>, Vec<GraphIdx>)> = {
            type PairKey<'a> = (
                CustodyKeyRef<'a>,
                Address,
                Address,
                Chain,
                Chain,
                AssetId,
                AssetId,
            );
            let mut forward: BTreeMap<PairKey<'_>, Vec<GraphIdx>> = BTreeMap::new();
            let mut reverse: BTreeMap<PairKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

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
                    let custody = CustodyKeyRef::from_vertex(vertex);
                    let (low, high, low_asset, high_asset, is_forward) =
                        if source_chain < dest_chain {
                            (*source_chain, *dest_chain, *asset_in, *asset_out, true)
                        } else {
                            (*dest_chain, *source_chain, *asset_out, *asset_in, false)
                        };
                    let key = (
                        custody,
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

            let mut pairs = Vec::new();
            for (key, mut fwd_nodes) in forward {
                let Some(mut rev_nodes) = reverse.remove(&key) else {
                    continue;
                };
                fwd_nodes.sort_unstable();
                rev_nodes.sort_unstable();
                pairs.push((fwd_nodes, rev_nodes));
            }
            pairs
        };

        if matched_groups.is_empty() {
            return Ok(());
        }
        let out_adj = arena.build_out_adjacency();
        let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());
        for (fwd_nodes, rev_nodes) in matched_groups {
            for &f_idx in &fwd_nodes {
                let Ok(f_i) = usize::try_from(f_idx.0) else {
                    continue;
                };
                for &r_idx in &rev_nodes {
                    let Ok(r_i) = usize::try_from(r_idx.0) else {
                        continue;
                    };
                    if scratch.has_path(&out_adj, f_i, r_i) || scratch.has_path(&out_adj, r_i, f_i)
                    {
                        continue;
                    }
                    if !same_custody_domain(arena, f_idx, r_idx) {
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
                    let _ = try_cancel_bridge_pair(
                        arena,
                        f_idx,
                        r_idx,
                        BridgeCancellationMode::Bidirectional,
                        acc,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn run_pass5_reference(
        arena: &mut FlowDagArena,
        config: &FlowPlannerConfig,
        acc: &mut OptimizationAccumulator,
    ) -> Result<Vec<GraphIdx>, FlowGraphError> {
        eliminate_round_trip_bridges_reference(arena, acc)?;
        cancel_bidirectional_bridges_reference(arena, acc)?;
        let _ = consolidate_same_direction_bridges(arena, acc)?;
        let topo = arena.topo_order_verified()?;
        partition_waves_and_bundles(arena, config, &topo, acc)?;
        Ok(topo)
    }

    fn assert_pass5_matches_reference(label: &str, arena: &FlowDagArena, cfg: &FlowPlannerConfig) {
        let mut opt_arena = arena.clone();
        let mut opt_acc = OptimizationAccumulator::default();
        let opt_topo = run_pass5_cross_chain(&mut opt_arena, cfg, &mut opt_acc)
            .expect("optimized Pass 5 succeeds");

        let mut ref_arena = arena.clone();
        let mut ref_acc = OptimizationAccumulator::default();
        let ref_topo = run_pass5_reference(&mut ref_arena, cfg, &mut ref_acc)
            .expect("reference Pass 5 succeeds");

        assert_eq!(
            opt_topo, ref_topo,
            "{label}: topological order must match reference verbatim"
        );
        assert_eq!(
            opt_acc.diagnostics, ref_acc.diagnostics,
            "{label}: diagnostics and their ordering must match reference verbatim"
        );
        assert_eq!(
            opt_acc.rewrite_witnesses, ref_acc.rewrite_witnesses,
            "{label}: rewrite witnesses and their ordering must match reference verbatim"
        );
        assert_eq!(
            opt_acc.netted_flows, ref_acc.netted_flows,
            "{label}: netted flows and their ordering must match reference verbatim"
        );
        assert_eq!(
            opt_acc.eliminated_bridges_count, ref_acc.eliminated_bridges_count,
            "{label}: eliminated bridge count must match reference verbatim"
        );
        assert_eq!(
            opt_acc.estimated_gas_saved_units, ref_acc.estimated_gas_saved_units,
            "{label}: gas saved must match reference verbatim"
        );
        assert_eq!(
            opt_acc.atomic_bundles, ref_acc.atomic_bundles,
            "{label}: atomic bundles must match reference verbatim"
        );
        assert_eq!(
            opt_acc.planned_bundles, ref_acc.planned_bundles,
            "{label}: planned bundles must match reference verbatim"
        );
        assert_eq!(
            opt_acc.async_boundaries, ref_acc.async_boundaries,
            "{label}: async boundaries must match reference verbatim"
        );
        assert_eq!(
            opt_acc.pre_async_decisions, ref_acc.pre_async_decisions,
            "{label}: pre-async decisions must match reference verbatim"
        );
        assert_eq!(
            opt_arena, ref_arena,
            "{label}: final arena vertex & edge state must match reference verbatim"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "oracle equivalence suite covers normal, reciprocal, bidirectional, and multihop fixtures"
    )]
    fn pass5_matches_reference_on_normal_reciprocal_multihop_and_reverse_index_graphs() {
        let owner = Address::repeat_byte(0x11);
        let alt_owner = Address::repeat_byte(0x22);
        let exec = Address::repeat_byte(0x33);
        let eth_weth = AssetId::erc20(Chain::EthereumMainnet, test_token(1));
        let base_weth = AssetId::erc20(Chain::Base, test_token(1));
        let base_usdc = AssetId::erc20(Chain::Base, test_token(2));
        let arb_usdc = AssetId::erc20(Chain::ArbitrumOne, test_token(2));
        let eth_usdc = AssetId::erc20(Chain::EthereumMainnet, test_token(2));
        let cfg = FlowPlannerConfig::new(base_usdc);

        // 1. Normal non-reciprocal + unresolved + custody/lock/yield guardrails.
        {
            let mut arena = FlowDagArena::new();
            let _ = arena
                .push_vertex(make_test_bridge_vertex(
                    "nr_0".to_owned(),
                    Some("p_nr_0"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    10_000,
                    9_950,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let _ = arena
                .push_vertex(make_test_bridge_vertex(
                    "nr_unresolved".to_owned(),
                    None,
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_usdc,
                    base_usdc,
                    0,
                    0,
                    AmountResolution::Unresolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let _ = arena
                .push_vertex(make_test_bridge_vertex(
                    "nr_other_scope".to_owned(),
                    Some("p_other_scope"),
                    owner,
                    "vault_b",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    10_000,
                    9_950,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let _ = arena
                .push_vertex(make_test_bridge_vertex(
                    "nr_yield_req".to_owned(),
                    Some("p_yield"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    10_000,
                    9_950,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::Required,
                ))
                .expect("push");
            let mut locked = make_test_bridge_vertex(
                "nr_locked".to_owned(),
                Some("p_locked"),
                owner,
                "treasury",
                owner,
                exec,
                Chain::Base,
                Chain::EthereumMainnet,
                base_weth,
                eth_weth,
                10_000,
                9_950,
                AmountResolution::Resolved,
                IntermediateYieldRequirement::None,
            );
            locked.makina_lock = MakinaLockStatus::LockedInApprovedLeaf;
            let _ = arena.push_vertex(locked).expect("push");
            assert_pass5_matches_reference("normal_guardrails", &arena, &cfg);
        }

        // 2. Reciprocal round-trip edge cases:
        //    - Chained multi-leg `0 -> 2 -> 4` interleaved with `1 -> 3`
        //    - Reverse index order `b1 = 6 -> b2 = 5` (b1.0 > b2.0!)
        //    - Transitive unblocking `7 -> 8 -> 9` (partial residual on 7 clears 8, unblocking 9)
        //    - Intervening write vs intervening CompilePure
        //    - Fixed-fee residual refusal + None position_id synthetic fallback
        {
            let mut arena = FlowDagArena::new();
            let v0 = arena
                .push_vertex(make_test_bridge_vertex(
                    "chain_0".to_owned(),
                    Some("c0"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    100,
                    99,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let v1 = arena
                .push_vertex(make_test_bridge_vertex(
                    "interleaved_1".to_owned(),
                    Some("c1"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::ArbitrumOne,
                    base_usdc,
                    arb_usdc,
                    60,
                    59,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let v2 = arena
                .push_vertex(make_test_bridge_vertex(
                    "chain_2".to_owned(),
                    None,
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    150,
                    148,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let v3 = arena
                .push_vertex(make_test_bridge_vertex(
                    "interleaved_3".to_owned(),
                    Some("c3"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::ArbitrumOne,
                    Chain::Base,
                    arb_usdc,
                    base_usdc,
                    60,
                    59,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let v4 = arena
                .push_vertex(make_test_bridge_vertex(
                    "chain_4".to_owned(),
                    Some("c4"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    80,
                    79,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let pure_mid = arena
                .push_vertex(make_test_node_vertex(
                    "pure_mid".to_owned(),
                    FlowNodeKind::CompilePure,
                    Chain::Base,
                    owner,
                ))
                .expect("push");
            push_test_edge(&mut arena, v0, pure_mid);
            push_test_edge(&mut arena, pure_mid, v2);
            push_test_edge(&mut arena, v2, v4);
            push_test_edge(&mut arena, v1, v3);

            // Reverse vertex-index round-trip: `rev_src` has HIGHER GraphIdx than `rev_dst`!
            let rev_dst = arena
                .push_vertex(make_test_bridge_vertex(
                    "rev_idx_dst".to_owned(),
                    Some("rev_dst"),
                    alt_owner,
                    "treasury",
                    alt_owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    500,
                    495,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let rev_src = arena
                .push_vertex(make_test_bridge_vertex(
                    "rev_idx_src".to_owned(),
                    Some("rev_src"),
                    alt_owner,
                    "treasury",
                    alt_owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    500,
                    495,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            assert!(
                rev_src.0 > rev_dst.0,
                "fixture must exercise b1.0 > b2.0 round-trip direction"
            );
            push_test_edge(&mut arena, rev_src, rev_dst);

            // Transitive unblocking `u_src -> u_mid -> u_tail`
            let u_src = arena
                .push_vertex(make_test_bridge_vertex(
                    "unblock_src".to_owned(),
                    Some("u_src"),
                    owner,
                    "scope_unblock",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    200,
                    198,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let u_mid = arena
                .push_vertex(make_test_bridge_vertex(
                    "unblock_mid".to_owned(),
                    Some("u_mid"),
                    owner,
                    "scope_unblock",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    80,
                    79,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let u_tail = arena
                .push_vertex(make_test_bridge_vertex(
                    "unblock_tail".to_owned(),
                    Some("u_tail"),
                    owner,
                    "scope_unblock",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    70,
                    69,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            push_test_edge(&mut arena, u_src, u_mid);
            push_test_edge(&mut arena, u_mid, u_tail);

            // Guarded round-trip with intervening write + concurrent bidirectional partner
            let g_fwd = arena
                .push_vertex(make_test_bridge_vertex(
                    "guarded_fwd".to_owned(),
                    Some("g_fwd"),
                    owner,
                    "scope_bidir",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    300,
                    297,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let g_write = arena
                .push_vertex(make_test_node_vertex(
                    "guarded_write".to_owned(),
                    FlowNodeKind::Deposit,
                    Chain::Base,
                    owner,
                ))
                .expect("push");
            let g_rev = arena
                .push_vertex(make_test_bridge_vertex(
                    "guarded_rev".to_owned(),
                    Some("g_rev"),
                    owner,
                    "scope_bidir",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    120,
                    119,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let indep_fwd = arena
                .push_vertex(make_test_bridge_vertex(
                    "indep_fwd".to_owned(),
                    Some("indep_fwd"),
                    owner,
                    "scope_bidir",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    250,
                    248,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let indep_rev = arena
                .push_vertex(make_test_bridge_vertex(
                    "indep_rev".to_owned(),
                    Some("indep_rev"),
                    owner,
                    "scope_bidir",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    120,
                    119,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            push_test_edge(&mut arena, g_fwd, g_write);
            push_test_edge(&mut arena, g_write, g_rev);

            // Fixed-fee residual refusal pair
            let _fee_fwd = arena
                .push_vertex(make_test_bridge_vertex(
                    "fee_fwd".to_owned(),
                    Some("fee_fwd"),
                    owner,
                    "scope_fee",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    120,
                    100,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let _fee_rev = arena
                .push_vertex(make_test_bridge_vertex(
                    "fee_rev".to_owned(),
                    Some("fee_rev"),
                    owner,
                    "scope_fee",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    110,
                    109,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let _ = (indep_fwd, indep_rev);

            assert_pass5_matches_reference("reciprocal_and_bidirectional_edge_cases", &arena, &cfg);
        }

        // 3. Multi-hop cross-chain graph (`Eth -> Base -> Arb -> Base -> Eth`) + unresolved hop.
        {
            let mut arena = FlowDagArena::new();
            let h1 = arena
                .push_vertex(make_test_bridge_vertex(
                    "mh_eth_base".to_owned(),
                    Some("mh_1"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_usdc,
                    base_usdc,
                    1_000,
                    995,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let h2 = arena
                .push_vertex(make_test_bridge_vertex(
                    "mh_base_arb".to_owned(),
                    Some("mh_2"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::ArbitrumOne,
                    base_usdc,
                    arb_usdc,
                    995,
                    990,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let h3 = arena
                .push_vertex(make_test_bridge_vertex(
                    "mh_arb_base".to_owned(),
                    Some("mh_3"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::ArbitrumOne,
                    Chain::Base,
                    arb_usdc,
                    base_usdc,
                    995,
                    990,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let h4 = arena
                .push_vertex(make_test_bridge_vertex(
                    "mh_base_eth_unresolved".to_owned(),
                    Some("mh_4"),
                    owner,
                    "treasury",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_usdc,
                    eth_usdc,
                    0,
                    0,
                    AmountResolution::Unresolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push");
            let arb_sink = arena
                .push_vertex(make_test_node_vertex(
                    "arb_deposit".to_owned(),
                    FlowNodeKind::Deposit,
                    Chain::ArbitrumOne,
                    owner,
                ))
                .expect("push");
            push_test_edge(&mut arena, h1, h2);
            push_test_edge(&mut arena, h2, h3);
            push_test_edge(&mut arena, h3, h4);
            push_test_edge(&mut arena, h2, arb_sink);

            assert_pass5_matches_reference("multihop_chain", &arena, &cfg);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "scale determinism test constructs both 500- and 1000-bridge non-reciprocal and reciprocal graphs"
    )]
    fn pass5_scales_deterministically_on_500_and_1000_bridge_graphs() {
        let owner = Address::repeat_byte(0x11);
        let exec = Address::repeat_byte(0x33);
        let eth_weth = AssetId::erc20(Chain::EthereumMainnet, test_token(1));
        let base_weth = AssetId::erc20(Chain::Base, test_token(1));
        let base_usdc = AssetId::erc20(Chain::Base, test_token(2));
        let cfg = FlowPlannerConfig::new(base_usdc);

        for total_bridges in [500u32, 1_000u32] {
            // A. Huge non-reciprocal graph (all distinct assets, same custody domain, plus 2 unresolved).
            let mut non_recip =
                FlowDagArena::with_capacity(usize::try_from(total_bridges).expect("fits") + 4, 16);
            for k in 0..total_bridges {
                let a_in = AssetId::erc20(Chain::EthereumMainnet, test_token(k + 10));
                let a_out = AssetId::erc20(Chain::Base, test_token(k + 10));
                let unresolved = k == 7 || k == total_bridges - 3;
                let _ = non_recip
                    .push_vertex(make_test_bridge_vertex(
                        format!("nr_{k}"),
                        Some(&format!("nr_pos_{k}")),
                        owner,
                        "treasury",
                        owner,
                        exec,
                        Chain::EthereumMainnet,
                        Chain::Base,
                        a_in,
                        a_out,
                        if unresolved { 0 } else { 50_000 },
                        if unresolved { 0 } else { 49_800 },
                        if unresolved {
                            AmountResolution::Unresolved
                        } else {
                            AmountResolution::Resolved
                        },
                        IntermediateYieldRequirement::None,
                    ))
                    .expect("push non-recip bridge");
            }
            let mut acc_a = OptimizationAccumulator::default();
            let mut arena_a = non_recip.clone();
            let topo_a =
                run_pass5_cross_chain(&mut arena_a, &cfg, &mut acc_a).expect("non-recip run A");
            let mut acc_b = OptimizationAccumulator::default();
            let mut arena_b = non_recip;
            let topo_b =
                run_pass5_cross_chain(&mut arena_b, &cfg, &mut acc_b).expect("non-recip run B");

            assert_eq!(
                topo_a, topo_b,
                "{total_bridges} non-recip: topo order must be deterministic"
            );
            assert_eq!(
                acc_a, acc_b,
                "{total_bridges} non-recip: accumulator must be deterministic"
            );
            assert_eq!(
                arena_a, arena_b,
                "{total_bridges} non-recip: arena must be deterministic"
            );
            assert_eq!(
                acc_a.eliminated_bridges_count, 0,
                "{total_bridges} non-recip: distinct-asset one-way bridges must not cancel"
            );
            assert_eq!(
                acc_a.async_boundaries.len(),
                usize::try_from(total_bridges).expect("fits"),
                "{total_bridges} non-recip: every active bridge must emit one AsyncBoundary"
            );
            assert_eq!(
                acc_a.diagnostics.len(),
                2,
                "{total_bridges} non-recip: exact E4007 diagnostics count must match unresolved legs"
            );
            assert!(
                acc_a
                    .diagnostics
                    .first()
                    .is_some_and(|d| d.code == DiagCode::E4007 && d.message.contains("nr_7")),
                "{total_bridges} non-recip: first E4007 diagnostic must preserve vertex order"
            );

            // B. Huge reciprocal round-trip graph (all pairs sharing ONE bucket key!).
            let pairs = total_bridges / 2;
            let mut recip = FlowDagArena::with_capacity(
                usize::try_from(total_bridges).expect("fits") + 4,
                usize::try_from(pairs).expect("fits") + 4,
            );
            for k in 0..pairs {
                let fwd = recip
                    .push_vertex(make_test_bridge_vertex(
                        format!("rt_fwd_{k}"),
                        Some(&format!("rt_f_{k}")),
                        owner,
                        "treasury",
                        owner,
                        exec,
                        Chain::EthereumMainnet,
                        Chain::Base,
                        eth_weth,
                        base_weth,
                        50_000,
                        49_800,
                        AmountResolution::Resolved,
                        IntermediateYieldRequirement::None,
                    ))
                    .expect("push fwd");
                let rev = recip
                    .push_vertex(make_test_bridge_vertex(
                        format!("rt_rev_{k}"),
                        Some(&format!("rt_r_{k}")),
                        owner,
                        "treasury",
                        owner,
                        exec,
                        Chain::Base,
                        Chain::EthereumMainnet,
                        base_weth,
                        eth_weth,
                        50_000,
                        49_800,
                        AmountResolution::Resolved,
                        IntermediateYieldRequirement::None,
                    ))
                    .expect("push rev");
                push_test_edge(&mut recip, fwd, rev);
            }
            let mut rt_acc_a = OptimizationAccumulator::default();
            let mut rt_arena_a = recip.clone();
            let _ = run_pass5_cross_chain(&mut rt_arena_a, &cfg, &mut rt_acc_a).expect("rt run A");
            let mut rt_acc_b = OptimizationAccumulator::default();
            let mut rt_arena_b = recip;
            let _ = run_pass5_cross_chain(&mut rt_arena_b, &cfg, &mut rt_acc_b).expect("rt run B");

            assert_eq!(
                rt_acc_a, rt_acc_b,
                "{total_bridges} recip round-trip: accumulator must be deterministic"
            );
            assert_eq!(
                rt_arena_a, rt_arena_b,
                "{total_bridges} recip round-trip: arena must be deterministic"
            );
            assert_eq!(
                rt_acc_a.eliminated_bridges_count, total_bridges,
                "{total_bridges} recip round-trip: every matched idle round-trip leg must collapse"
            );
            assert_eq!(
                rt_acc_a.rewrite_witnesses.len(),
                usize::try_from(total_bridges).expect("fits"),
                "{total_bridges} recip round-trip: each cancelled pair must emit 2 dual-chain witnesses"
            );
            assert!(
                rt_acc_a.async_boundaries.is_empty(),
                "{total_bridges} recip round-trip: collapsed idle pairs must emit zero AsyncBoundaries"
            );
            // Verify exact witness ordering matches original ascending pair order (`0, 1, ..., pairs-1`).
            for pair_idx in 0..usize::try_from(pairs).expect("fits") {
                let w_a = rt_acc_a
                    .rewrite_witnesses
                    .get(pair_idx * 2)
                    .expect("chain A witness");
                assert_eq!(
                    w_a.supplier_position.as_str(),
                    format!("rt_f_{pair_idx}"),
                    "{total_bridges} recip round-trip: witness {pair_idx} must preserve deterministic order"
                );
            }
        }
    }
}

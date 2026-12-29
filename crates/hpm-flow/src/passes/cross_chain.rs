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

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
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
use crate::passes::pooling::{ContractionState, FixedRepIndependentCache};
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
    cancel_bidirectional_bridges(arena, acc, cached_topo)?;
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

/// Exact reverse target-bucket reachability computed once in `O(V + E)` so Pass 5A-1 skips
/// sources that cannot reach their reciprocal bucket or whose reaching neighbors are all active
/// intervening writes without running per-source BFS.
enum RoundTripTargetReach {
    Masks(Vec<u16>),
    Any(Vec<bool>),
}

impl RoundTripTargetReach {
    fn build(
        in_adj: &[SmallVec<[usize; 4]>],
        bucket_of_node: &[Option<NonZeroU32>],
        bucket_count: usize,
    ) -> Self {
        let n = in_adj.len();
        let mut queue: VecDeque<usize> = VecDeque::new();
        if bucket_count <= 16 {
            let mut masks = vec![0u16; n];
            for (v, tag_opt) in bucket_of_node.iter().enumerate() {
                if let Some(tag) = *tag_opt
                    && let Some(shift) = tag.get().checked_sub(1)
                    && let Some(bit) = 1u16.checked_shl(shift)
                    && let Some(slot) = masks.get_mut(v)
                {
                    *slot |= bit;
                    queue.push_back(v);
                }
            }
            while let Some(v) = queue.pop_front() {
                let v_mask = masks.get(v).copied().unwrap_or(0);
                if let Some(preds) = in_adj.get(v) {
                    for &p in preds {
                        if let Some(p_slot) = masks.get_mut(p) {
                            let next = *p_slot | v_mask;
                            if next != *p_slot {
                                *p_slot = next;
                                queue.push_back(p);
                            }
                        }
                    }
                }
            }
            Self::Masks(masks)
        } else {
            let mut any = vec![false; n];
            for (v, tag_opt) in bucket_of_node.iter().enumerate() {
                if tag_opt.is_some()
                    && let Some(slot) = any.get_mut(v)
                {
                    *slot = true;
                    queue.push_back(v);
                }
            }
            while let Some(v) = queue.pop_front() {
                if let Some(preds) = in_adj.get(v) {
                    for &p in preds {
                        if let Some(p_slot) = any.get_mut(p)
                            && !*p_slot
                        {
                            *p_slot = true;
                            queue.push_back(p);
                        }
                    }
                }
            }
            Self::Any(any)
        }
    }

    #[inline]
    fn can_reach(&self, node: usize, recip_tag: NonZeroU32) -> bool {
        match self {
            Self::Masks(masks) => recip_tag
                .get()
                .checked_sub(1)
                .and_then(|shift| 1u16.checked_shl(shift))
                .is_some_and(|bit| (masks.get(node).copied().unwrap_or(0) & bit) != 0),
            Self::Any(any) => any.get(node).copied().unwrap_or(false),
        }
    }
}

enum RoundTripOut {
    Skip,
    Single(usize),
    Multi,
}

#[inline]
fn bucket_flag(flags: &[bool], tag: NonZeroU32) -> bool {
    usize::try_from(tag.get().saturating_sub(1))
        .ok()
        .and_then(|id| flags.get(id).copied())
        .unwrap_or(false)
}

/// Checks outgoing neighbors of `b1_i` against `target_reach`: returns [`RoundTripOut::Skip`] if
/// no target in `recip_tag` is reachable OR if every reaching neighbor `u != b1_i` is an active
/// on-chain write outside `recip_tag` (guaranteeing every path `b1_i -> u ->+ b2` crosses an
/// intervening write).
fn classify_round_trip_source_out(
    arena: &FlowDagArena,
    out_adj: &[SmallVec<[usize; 4]>],
    bucket_of_node: &[Option<NonZeroU32>],
    target_reach: &RoundTripTargetReach,
    b1_i: usize,
    recip_tag: NonZeroU32,
) -> RoundTripOut {
    let Some(nbrs) = out_adj.get(b1_i) else {
        return RoundTripOut::Skip;
    };
    let mut reaching_count: usize = 0;
    let mut first_reaching: usize = 0;
    let mut all_blocking_writes = true;
    for &u in nbrs {
        if u == b1_i || !target_reach.can_reach(u, recip_tag) {
            continue;
        }
        if reaching_count == 0 {
            first_reaching = u;
        }
        reaching_count = reaching_count.saturating_add(1);
        let is_blocking_write = bucket_of_node.get(u).copied().flatten() != Some(recip_tag)
            && arena
                .vertices()
                .get(u)
                .is_some_and(|v| v.is_active() && v.is_onchain_write());
        if !is_blocking_write {
            all_blocking_writes = false;
        }
    }
    if reaching_count == 0 || all_blocking_writes {
        RoundTripOut::Skip
    } else if reaching_count == 1 {
        RoundTripOut::Single(first_reaching)
    } else {
        RoundTripOut::Multi
    }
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
        bucket_flag(&has_live_target_in_bucket, recip_tag)
            && usize::try_from(b1.0)
                .ok()
                .and_then(|b1_i| out_adj.get(b1_i))
                .is_some_and(|nbrs| !nbrs.is_empty())
    });
    if !any_reachable_pair {
        return Ok(());
    }

    let target_reach =
        RoundTripTargetReach::build(&in_adj, &plan.bucket_of_node, plan.bucket_count);
    let mut bfs = RoundTripBfsScratch::with_nodes(n);
    let mut write_tracker = InterveningWriteTracker::with_nodes(n);
    let mut cleared_boundaries: Vec<BoundaryId> = Vec::new();
    let mut blocked_sole_next: HashSet<(usize, NonZeroU32)> = HashSet::new();

    for &(b1, recip_tag) in &plan.ordered_sources {
        let Ok(b1_i) = usize::try_from(b1.0) else {
            continue;
        };
        if !bucket_flag(&has_live_target_in_bucket, recip_tag)
            || out_adj.get(b1_i).is_none_or(SmallVec::is_empty)
            || extract_bridge_info(arena, b1).is_none()
        {
            continue;
        }
        let sole_next_key = match classify_round_trip_source_out(
            arena,
            &out_adj,
            &plan.bucket_of_node,
            &target_reach,
            b1_i,
            recip_tag,
        ) {
            RoundTripOut::Skip => continue,
            RoundTripOut::Single(sole_next) if in_adj.get(b1_i).is_some_and(SmallVec::is_empty) => {
                Some((sole_next, recip_tag))
            }
            RoundTripOut::Single(_) | RoundTripOut::Multi => None,
        };
        if sole_next_key.is_some_and(|key| blocked_sole_next.contains(&key)) {
            continue;
        }

        bfs.collect_reachable_targets(arena, &out_adj, &plan.bucket_of_node, b1_i, recip_tag);
        if bfs.targets.is_empty() {
            if let Some(key) = sole_next_key {
                blocked_sole_next.insert(key);
            }
            continue;
        }

        match cancel_round_trip_targets_for_source(
            arena,
            b1,
            b1_i,
            &out_adj,
            &in_adj,
            &bfs,
            &mut write_tracker,
            &mut cleared_boundaries,
            acc,
        )? {
            RoundTripSourceOutcome::Cancelled => blocked_sole_next.clear(),
            RoundTripSourceOutcome::AllBlocked => {
                if let Some(key) = sole_next_key {
                    blocked_sole_next.insert(key);
                }
            }
            RoundTripSourceOutcome::UnblockedNoCancel => {}
        }
    }
    clear_boundaries_batch(arena, &mut cleared_boundaries);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RoundTripSourceOutcome {
    Cancelled,
    AllBlocked,
    UnblockedNoCancel,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal Pass 5A-1 source-target cancellation loop threading static adjacency and scratch"
)]
fn cancel_round_trip_targets_for_source(
    arena: &mut FlowDagArena,
    b1: GraphIdx,
    b1_i: usize,
    out_adj: &[SmallVec<[usize; 4]>],
    in_adj: &[SmallVec<[usize; 4]>],
    bfs: &RoundTripBfsScratch,
    write_tracker: &mut InterveningWriteTracker,
    cleared_boundaries: &mut Vec<BoundaryId>,
    acc: &mut OptimizationAccumulator,
) -> Result<RoundTripSourceOutcome, FlowGraphError> {
    let mut cancelled_any = false;
    let mut any_unblocked = false;
    let multi_target = bfs.targets.len() >= 2;
    let mut tracker_ready = false;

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
        if !bridge_pair_is_cancellable(&leg1, &leg2) {
            continue;
        }
        let has_write = if multi_target {
            if !tracker_ready {
                write_tracker.compute(arena, out_adj, &bfs.reachable_writes);
                tracker_ready = true;
            }
            write_tracker.has_intervening_write(b2_i)
        } else {
            bfs.has_intervening_write_single(arena, in_adj, write_tracker, b1_i, b2_i)
        };
        if has_write {
            continue;
        }
        any_unblocked = true;

        if try_cancel_bridge_pair_deferred(
            arena,
            b1,
            b2,
            BridgeCancellationMode::RoundTrip,
            acc,
            cleared_boundaries,
        )?
        .is_some()
        {
            cancelled_any = true;
            if multi_target
                && arena.get(b2).is_none_or(|v| !v.is_active())
                && out_adj.get(b2_i).is_some_and(|nbrs| !nbrs.is_empty())
            {
                tracker_ready = false;
            }
        }
    }

    if cancelled_any {
        Ok(RoundTripSourceOutcome::Cancelled)
    } else if !any_unblocked {
        Ok(RoundTripSourceOutcome::AllBlocked)
    } else {
        Ok(RoundTripSourceOutcome::UnblockedNoCancel)
    }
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

const MULTIPLE_WRITERS: usize = usize::MAX;

/// Exact 2-source writer-propagation tracker solving `has_intervening_write(b1, b2)` for ALL
/// reachable targets `b2` of `b1` in a single `O(V + E)` forward pass (exact on both DAGs and
/// cyclic graphs).
///
/// Propagates at most two distinct writer labels per vertex (`Single(w)` and `MULTIPLE_WRITERS`),
/// so `b2` has an active intervening write `w` (`w != b1, w != b2, b1 ->+ w ->+ b2`) iff
/// `epochs[b2] == epoch && writer[b2] != b2`.
struct InterveningWriteTracker {
    epochs: Vec<u32>,
    writer: Vec<usize>,
    epoch: u32,
    queue: VecDeque<(usize, usize)>,
}

impl InterveningWriteTracker {
    fn with_nodes(n: usize) -> Self {
        Self {
            epochs: vec![0u32; n],
            writer: vec![0usize; n],
            epoch: 0,
            queue: VecDeque::new(),
        }
    }

    fn next_epoch(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.epochs.fill(0);
            self.epoch = 1;
        }
    }

    fn compute(
        &mut self,
        arena: &FlowDagArena,
        out_adj: &[SmallVec<[usize; 4]>],
        reachable_writes: &[usize],
    ) {
        self.next_epoch();
        self.queue.clear();
        for &w in reachable_writes {
            if !arena
                .vertices()
                .get(w)
                .is_some_and(|v| v.is_active() && v.is_onchain_write())
            {
                continue;
            }
            if let Some(nbrs) = out_adj.get(w) {
                for &next in nbrs {
                    self.push_label(next, w);
                }
            }
        }
        while let Some((u, src)) = self.queue.pop_front() {
            if let Some(nbrs) = out_adj.get(u) {
                for &v in nbrs {
                    self.push_label(v, src);
                }
            }
        }
    }

    #[inline]
    fn push_label(&mut self, node: usize, src: usize) {
        let Some(ep) = self.epochs.get_mut(node) else {
            return;
        };
        if *ep != self.epoch {
            *ep = self.epoch;
            if let Some(slot) = self.writer.get_mut(node) {
                *slot = src;
            }
            self.queue.push_back((node, src));
        } else if let Some(slot) = self.writer.get_mut(node)
            && *slot != MULTIPLE_WRITERS
            && *slot != src
        {
            *slot = MULTIPLE_WRITERS;
            self.queue.push_back((node, MULTIPLE_WRITERS));
        }
    }

    #[inline]
    fn has_intervening_write(&self, target: usize) -> bool {
        self.epochs.get(target).copied() == Some(self.epoch)
            && self.writer.get(target).copied() != Some(target)
    }
}

struct RoundTripBfsScratch {
    stamps: Vec<u32>,
    epoch: u32,
    queue: VecDeque<usize>,
    targets: Vec<GraphIdx>,
    reachable_writes: Vec<usize>,
}

impl RoundTripBfsScratch {
    fn with_nodes(n: usize) -> Self {
        Self {
            stamps: vec![0u32; n],
            epoch: 0,
            queue: VecDeque::new(),
            targets: Vec::new(),
            reachable_writes: Vec::new(),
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
        self.reachable_writes.clear();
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
                            && let Some(vertex) = arena.vertices().get(next)
                            && vertex.is_active()
                        {
                            if vertex.is_onchain_write() {
                                self.reachable_writes.push(next);
                            }
                            if bucket_of_node.get(next).copied().flatten() == Some(recip_tag) {
                                self.targets.push(vertex.idx);
                            }
                        }
                        self.queue.push_back(next);
                    }
                }
            }
        }
        // Preserve ascending GraphIdx evaluation order verbatim.
        self.targets.sort_unstable();
    }

    /// Single-target intervening-write check reusing the already-marked forward cone `self.stamps`
    /// via a single cone-pruned backward BFS from `end`.
    fn has_intervening_write_single(
        &self,
        arena: &FlowDagArena,
        in_adj: &[SmallVec<[usize; 4]>],
        tracker: &mut InterveningWriteTracker,
        start: usize,
        end: usize,
    ) -> bool {
        if self.reachable_writes.is_empty()
            || (self.reachable_writes.len() == 1 && self.reachable_writes.first() == Some(&end))
        {
            return false;
        }
        tracker.next_epoch();
        tracker.queue.clear();
        if let Some(ep) = tracker.epochs.get_mut(end) {
            *ep = tracker.epoch;
        } else {
            return false;
        }
        tracker.queue.push_back((end, 0));
        while let Some((u, _)) = tracker.queue.pop_front() {
            if let Some(preds) = in_adj.get(u) {
                for &p in preds {
                    if self.stamps.get(p).copied() != Some(self.epoch) {
                        continue;
                    }
                    if let Some(ep) = tracker.epochs.get_mut(p)
                        && *ep != tracker.epoch
                    {
                        *ep = tracker.epoch;
                        if p != start
                            && p != end
                            && arena
                                .vertices()
                                .get(p)
                                .is_some_and(|v| v.is_active() && v.is_onchain_write())
                        {
                            return true;
                        }
                        tracker.queue.push_back((p, 0));
                    }
                }
            }
        }
        false
    }
}

fn collect_bidirectional_groups(arena: &FlowDagArena) -> Vec<(Vec<GraphIdx>, Vec<GraphIdx>)> {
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
}

/// 5A-2: Cancels concurrent opposing bidirectional bridges (`A -> B` and `B -> A`) within the same
/// custody owner/scope, sender/executor, and exact reciprocal `(asset_in, asset_out)` pair,
/// strictly requiring empty receipt entitlements, preserving `IntermediateYieldRequirement`, and
/// verifying dual-chain conservation & destination minima proofs on BOTH chains (`M12`).
fn cancel_bidirectional_bridges(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
    cached_topo: &mut Option<Vec<GraphIdx>>,
) -> Result<(), FlowGraphError> {
    let matched_groups = collect_bidirectional_groups(arena);
    if matched_groups.is_empty() {
        return Ok(());
    }

    let n = arena.node_count();
    let out_adj = arena.build_out_adjacency();
    let in_adj = arena.build_in_adjacency();
    let mut reach_cache = BidirReachCache::with_nodes(n);
    let mut group_cones = BidirGroupCones::with_nodes(n);
    let mut cleared_boundaries: Vec<BoundaryId> = Vec::new();
    let mut topo_attempted = cached_topo.is_some();

    for (fwd_nodes, rev_nodes) in matched_groups {
        // If the smaller transfers would leave no positive residual floor
        // on the larger ones, no pair can start a cancellation (in either order).
        if fwd_nodes.len() > 1
            && rev_nodes.len() > 1
            && (all_residuals_blocked(arena, &fwd_nodes, &rev_nodes)
                || all_residuals_blocked(arena, &rev_nodes, &fwd_nodes))
        {
            continue;
        }
        let coupled = group_cones.mark_rev_cones(&out_adj, &in_adj, &fwd_nodes, &rev_nodes);
        if coupled {
            let slabs = rev_nodes.len().div_ceil(64);
            let use_bitset_size = fwd_nodes.len() >= 4
                && rev_nodes.len() >= 2
                && slabs <= 64
                && fwd_nodes.len().saturating_mul(slabs) <= 262_144;
            if use_bitset_size && !topo_attempted {
                *cached_topo = arena.topo_order_verified().ok();
                topo_attempted = true;
            }
            if use_bitset_size
                && let Some(topo) = cached_topo.as_deref()
                && topo.len() == n
            {
                cancel_bidirectional_group_bitset(
                    arena,
                    &fwd_nodes,
                    &rev_nodes,
                    &out_adj,
                    topo,
                    &mut cleared_boundaries,
                    acc,
                )?;
                continue;
            }
        }
        cancel_bidirectional_group(
            arena,
            &fwd_nodes,
            &rev_nodes,
            &out_adj,
            &in_adj,
            coupled.then_some(&group_cones),
            &mut reach_cache,
            &mut cleared_boundaries,
            acc,
        )?;
    }
    clear_boundaries_batch(arena, &mut cleared_boundaries);
    Ok(())
}

/// A larger leg L cannot be partially cancelled by S when
/// `L.min_dest_amount <= S.amount < L.amount`. Its residual would be no
/// larger than L's fixed fee, which `bridge_residual_floor` refuses.
/// Strictly separate the amounts so equal, fully cancellable legs never
/// use this shortcut. Any unknown amount goes through the normal checks.
fn all_residuals_blocked(arena: &FlowDagArena, larger: &[GraphIdx], smaller: &[GraphIdx]) -> bool {
    let mut min_amount = u128::MAX;
    let mut max_floor = 0;
    for &idx in larger {
        let Some(info) = extract_bridge_info(arena, idx) else {
            return false;
        };
        min_amount = min_amount.min(info.amount);
        max_floor = max_floor.max(info.min_dest_amount);
        if max_floor >= min_amount {
            return false;
        }
    }
    smaller.iter().all(|&idx| {
        extract_bridge_info(arena, idx)
            .is_some_and(|leg| leg.amount >= max_floor && leg.amount < min_amount)
    })
}

/// Multi-source `O(V + E)` forward/backward reachability cones of one bidirectional group's
/// `rev_nodes`, letting uncoupled forward bridges skip causal checks in `O(1)`.
struct BidirGroupCones {
    anc_stamps: Vec<u32>,
    desc_stamps: Vec<u32>,
    epoch: u32,
    queue: VecDeque<usize>,
}

impl BidirGroupCones {
    fn with_nodes(n: usize) -> Self {
        Self {
            anc_stamps: vec![0u32; n],
            desc_stamps: vec![0u32; n],
            epoch: 0,
            queue: VecDeque::new(),
        }
    }

    fn mark_rev_cones(
        &mut self,
        out_adj: &[SmallVec<[usize; 4]>],
        in_adj: &[SmallVec<[usize; 4]>],
        fwd_nodes: &[GraphIdx],
        rev_nodes: &[GraphIdx],
    ) -> bool {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.anc_stamps.fill(0);
            self.desc_stamps.fill(0);
            self.epoch = 1;
        }
        let ep = self.epoch;

        self.queue.clear();
        for &r in rev_nodes {
            if let Ok(r_i) = usize::try_from(r.0)
                && let Some(slot) = self.anc_stamps.get_mut(r_i)
                && *slot != ep
            {
                *slot = ep;
                self.queue.push_back(r_i);
            }
        }
        while let Some(u) = self.queue.pop_front() {
            if let Some(preds) = in_adj.get(u) {
                for &p in preds {
                    if let Some(slot) = self.anc_stamps.get_mut(p)
                        && *slot != ep
                    {
                        *slot = ep;
                        self.queue.push_back(p);
                    }
                }
            }
        }

        self.queue.clear();
        for &r in rev_nodes {
            if let Ok(r_i) = usize::try_from(r.0)
                && let Some(slot) = self.desc_stamps.get_mut(r_i)
                && *slot != ep
            {
                *slot = ep;
                self.queue.push_back(r_i);
            }
        }
        while let Some(u) = self.queue.pop_front() {
            if let Some(nbrs) = out_adj.get(u) {
                for &v in nbrs {
                    if let Some(slot) = self.desc_stamps.get_mut(v)
                        && *slot != ep
                    {
                        *slot = ep;
                        self.queue.push_back(v);
                    }
                }
            }
        }

        fwd_nodes.iter().any(|&f| {
            usize::try_from(f.0)
                .is_ok_and(|f_i| self.can_reach_rev(f_i) || self.reached_by_rev(f_i))
        })
    }

    #[inline]
    fn can_reach_rev(&self, node: usize) -> bool {
        self.anc_stamps.get(node).copied() == Some(self.epoch)
    }

    #[inline]
    fn reached_by_rev(&self, node: usize) -> bool {
        self.desc_stamps.get(node).copied() == Some(self.epoch)
    }
}

#[inline]
fn clear_rev_slab_bit(rev_viable: &mut [u64], slab: usize, bit: usize) {
    if let Some(slot) = rev_viable.get_mut(slab)
        && let Ok(shift) = u32::try_from(bit)
        && let Some(mask_bit) = 1u64.checked_shl(shift)
    {
        *slot &= !mask_bit;
    }
}

/// Builds per-`(fwd_pos, slab)` 64-bit masks of `rev_nodes` causally coupled (`f ->* r` or
/// `r ->* f`) via `O((V + E) * ceil(|R| / 64))` forward/reverse topological bitwise sweeps.
fn build_bidir_blocked_slabs(
    fwd_nodes: &[GraphIdx],
    rev_nodes: &[GraphIdx],
    rev_viable: &[u64],
    out_adj: &[SmallVec<[usize; 4]>],
    topo: &[GraphIdx],
) -> Vec<u64> {
    let slabs = rev_viable.len();
    let n = out_adj.len();
    let mut blocked = vec![0u64; fwd_nodes.len().saturating_mul(slabs)];
    let mut anc_bits = vec![0u64; n];
    let mut desc_bits = vec![0u64; n];

    for (slab, &live_mask) in rev_viable.iter().enumerate() {
        if live_mask == 0 {
            continue;
        }
        anc_bits.fill(0);
        desc_bits.fill(0);
        let slab_base = slab.saturating_mul(64);
        let mut seed_mask = live_mask;
        while seed_mask != 0 {
            let bit = usize::try_from(seed_mask.trailing_zeros()).unwrap_or(usize::MAX);
            seed_mask &= seed_mask.wrapping_sub(1);
            if let Some(&r_idx) = rev_nodes.get(slab_base.saturating_add(bit))
                && let Ok(r_i) = usize::try_from(r_idx.0)
                && let Ok(shift) = u32::try_from(bit)
                && let Some(mask_bit) = 1u64.checked_shl(shift)
            {
                if let Some(a) = anc_bits.get_mut(r_i) {
                    *a |= mask_bit;
                }
                if let Some(d) = desc_bits.get_mut(r_i) {
                    *d |= mask_bit;
                }
            }
        }

        for &u in topo {
            if let Ok(u_i) = usize::try_from(u.0) {
                let d = desc_bits.get(u_i).copied().unwrap_or(0);
                if d != 0
                    && let Some(nbrs) = out_adj.get(u_i)
                {
                    for &v in nbrs {
                        if let Some(slot) = desc_bits.get_mut(v) {
                            *slot |= d;
                        }
                    }
                }
            }
        }
        for &u in topo.iter().rev() {
            if let Ok(u_i) = usize::try_from(u.0)
                && let Some(nbrs) = out_adj.get(u_i)
                && !nbrs.is_empty()
            {
                let mut acc_a = anc_bits.get(u_i).copied().unwrap_or(0);
                for &v in nbrs {
                    acc_a |= anc_bits.get(v).copied().unwrap_or(0);
                }
                if let Some(slot) = anc_bits.get_mut(u_i) {
                    *slot = acc_a;
                }
            }
        }

        for (f_pos, &f_idx) in fwd_nodes.iter().enumerate() {
            if let Ok(f_i) = usize::try_from(f_idx.0) {
                let b_mask = anc_bits.get(f_i).copied().unwrap_or(0)
                    | desc_bits.get(f_i).copied().unwrap_or(0);
                if let Some(slot) =
                    blocked.get_mut(f_pos.saturating_mul(slabs).saturating_add(slab))
                {
                    *slot = b_mask;
                }
            }
        }
    }
    blocked
}

/// Exact `O((V + E) * ceil(|R| / 64))` DAG bitset-slab matcher for causally coupled bidirectional
/// groups: precomputes exact bidirectional reachability masks across `64`-node slabs of
/// `rev_nodes` in forward/reverse topological order, then iterates only non-blocked viable
/// `rev_nodes` in strict ascending index order via `trailing_zeros()`.
fn cancel_bidirectional_group_bitset(
    arena: &mut FlowDagArena,
    fwd_nodes: &[GraphIdx],
    rev_nodes: &[GraphIdx],
    out_adj: &[SmallVec<[usize; 4]>],
    topo: &[GraphIdx],
    cleared_boundaries: &mut Vec<BoundaryId>,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let slabs = rev_nodes.len().div_ceil(64);
    let mut rev_viable = vec![0u64; slabs];
    let mut any_rev_viable = false;
    for (r_pos, &r_idx) in rev_nodes.iter().enumerate() {
        let viable = extract_bridge_info(arena, r_idx)
            .is_some_and(|info| info.amount > 0 && info.min_dest_amount <= info.amount);
        if viable
            && let Some(slot) = rev_viable.get_mut(r_pos / 64)
            && let Ok(shift) = u32::try_from(r_pos % 64)
            && let Some(bit) = 1u64.checked_shl(shift)
        {
            *slot |= bit;
            any_rev_viable = true;
        }
    }
    if !any_rev_viable {
        return Ok(());
    }

    let blocked = build_bidir_blocked_slabs(fwd_nodes, rev_nodes, &rev_viable, out_adj, topo);
    for (f_pos, &f_idx) in fwd_nodes.iter().enumerate() {
        if extract_bridge_info(arena, f_idx)
            .is_none_or(|info| info.amount == 0 || info.min_dest_amount > info.amount)
        {
            continue;
        }
        let row_base = f_pos.saturating_mul(slabs);
        'slabs: for slab in 0..slabs {
            let live = rev_viable.get(slab).copied().unwrap_or(0);
            if live == 0 {
                continue;
            }
            let blk = blocked
                .get(row_base.saturating_add(slab))
                .copied()
                .unwrap_or(0);
            let mut avail = live & !blk;
            let slab_base = slab.saturating_mul(64);
            while avail != 0 {
                let bit = usize::try_from(avail.trailing_zeros()).unwrap_or(usize::MAX);
                avail &= avail.wrapping_sub(1);
                let Some(&r_idx) = rev_nodes.get(slab_base.saturating_add(bit)) else {
                    continue;
                };
                let Some(f_info) = extract_bridge_info(arena, f_idx) else {
                    break 'slabs;
                };
                if f_info.amount == 0 {
                    break 'slabs;
                }
                let Some(r_info) = extract_bridge_info(arena, r_idx) else {
                    clear_rev_slab_bit(&mut rev_viable, slab, bit);
                    continue;
                };
                if !bridge_pair_is_cancellable(&f_info, &r_info) {
                    continue;
                }
                if try_cancel_bridge_pair_deferred(
                    arena,
                    f_idx,
                    r_idx,
                    BridgeCancellationMode::Bidirectional,
                    acc,
                    cleared_boundaries,
                )?
                .is_some()
                {
                    if extract_bridge_info(arena, r_idx)
                        .is_none_or(|info| info.amount == 0 || info.min_dest_amount > info.amount)
                    {
                        clear_rev_slab_bit(&mut rev_viable, slab, bit);
                    }
                    if extract_bridge_info(arena, f_idx)
                        .is_none_or(|info| info.amount == 0 || info.min_dest_amount > info.amount)
                    {
                        break 'slabs;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Amortized per-forward-bridge reachability cache over static `out_adj`/`in_adj` during Pass
/// 5A-2, reusing single-neighbor markings (`out_adj[f] == [u]` / `in_adj[f] == [p]`) across hub
/// fan-in/fan-out bridges so `O(S * R * (V + E))` pairwise checks collapse to `O(1)` lookups.
struct BidirReachCache {
    scratch: ReachabilityScratch,
    fwd_key: Option<usize>,
    bwd_key: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BidirQueryMode {
    SingleRev,
    MultiRev,
}

impl BidirReachCache {
    fn with_nodes(n: usize) -> Self {
        Self {
            scratch: ReachabilityScratch::with_nodes(n),
            fwd_key: None,
            bwd_key: None,
        }
    }

    fn has_causal_path(
        &mut self,
        out_adj: &[SmallVec<[usize; 4]>],
        in_adj: &[SmallVec<[usize; 4]>],
        cones: &BidirGroupCones,
        f_i: usize,
        r_i: usize,
        mode: BidirQueryMode,
    ) -> bool {
        let may_reach_rev =
            cones.can_reach_rev(f_i) && out_adj.get(f_i).is_some_and(|n| !n.is_empty());
        let rev_may_reach =
            cones.reached_by_rev(f_i) && in_adj.get(f_i).is_some_and(|n| !n.is_empty());
        if !may_reach_rev && !rev_may_reach {
            return false;
        }
        if mode == BidirQueryMode::SingleRev {
            self.fwd_key = None;
            self.bwd_key = None;
            return (may_reach_rev && self.scratch.has_path_bidir(out_adj, in_adj, f_i, r_i))
                || (rev_may_reach && self.scratch.has_path_bidir(out_adj, in_adj, r_i, f_i));
        }

        if may_reach_rev {
            // Because `f_i != r_i` strictly (disjoint source/dest chains), `out_adj[f_i] == [u]`
            // implies `has_path(f_i, r_i) <=> has_path(u, r_i)`, letting all fan-in bridges reuse
            // one shared `mark_reachable(out_adj, u)`.
            let target_fwd = match out_adj.get(f_i).map(SmallVec::as_slice) {
                Some(&[sole_next]) => sole_next,
                _ => f_i,
            };
            if self.fwd_key != Some(target_fwd) {
                self.scratch.mark_reachable(out_adj, target_fwd);
                self.fwd_key = Some(target_fwd);
            }
            if self.scratch.is_marked(r_i) {
                return true;
            }
        }

        if rev_may_reach {
            let target_bwd = match in_adj.get(f_i).map(SmallVec::as_slice) {
                Some(&[sole_prev]) => sole_prev,
                _ => f_i,
            };
            if self.bwd_key != Some(target_bwd) {
                self.scratch.mark_reachable_aux(in_adj, target_bwd);
                self.bwd_key = Some(target_bwd);
            }
            if self.scratch.is_aux_marked(r_i) {
                return true;
            }
        }
        false
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal Pass 5A-2 helper threading static adjacency, optional group cones, reach cache, and deferred boundary clears"
)]
fn cancel_bidirectional_group(
    arena: &mut FlowDagArena,
    fwd_nodes: &[GraphIdx],
    rev_nodes: &[GraphIdx],
    out_adj: &[SmallVec<[usize; 4]>],
    in_adj: &[SmallVec<[usize; 4]>],
    cones: Option<&BidirGroupCones>,
    reach_cache: &mut BidirReachCache,
    cleared_boundaries: &mut Vec<BoundaryId>,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    // Every forward leg with the same predecessor and successor lists
    // has the same paths to and from the opposite chain's legs. Reuse
    // only a complete row of causal refusals, never a fee or amount
    // refusal. The adjacency is immutable for this pass.
    let mut blocked_neighbors = None;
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

        let query_mode = if active_revs.len() >= 2 {
            BidirQueryMode::MultiRev
        } else {
            BidirQueryMode::SingleRev
        };
        let neighbors = (out_adj.get(f_i), in_adj.get(f_i));
        if blocked_neighbors == Some(neighbors) {
            continue;
        }
        let mut blocked = 0usize;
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
            if !bridge_pair_is_cancellable(&f_info, &r_info) {
                continue;
            }
            // Causally dependent opposing bridges are round-trips handled by 5A-1; never
            // cancel across an intervening destination write or required yield hop.
            if let Some(group_cones) = cones
                && reach_cache.has_causal_path(out_adj, in_adj, group_cones, f_i, r_i, query_mode)
            {
                blocked = blocked.saturating_add(1);
                continue;
            }
            let _ = try_cancel_bridge_pair_deferred(
                arena,
                f_idx,
                r_idx,
                BridgeCancellationMode::Bidirectional,
                acc,
                cleared_boundaries,
            )?;
        }
        if blocked == active_revs.len() {
            blocked_neighbors = Some(neighbors);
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
    let mut all_replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();
    let mut all_boundary_remaps: BTreeMap<BoundaryId, BoundaryId> = BTreeMap::new();

    for mut indices in grouped {
        indices.sort_unstable();
        if consolidate_bridge_group(
            arena,
            &indices,
            &mut state,
            &mut all_replacements,
            &mut all_boundary_remaps,
            acc,
        )? {
            mutated = TopologyChange::Mutated;
        }
    }

    if !all_boundary_remaps.is_empty() {
        remap_boundaries_batch(arena, &all_boundary_remaps);
    }
    if !all_replacements.is_empty() {
        arena.redirect_edges_batch(&all_replacements);
    }

    Ok(mutated)
}

fn consolidate_bridge_group(
    arena: &mut FlowDagArena,
    indices: &[GraphIdx],
    state: &mut ContractionState,
    all_replacements: &mut BTreeMap<GraphIdx, GraphIdx>,
    all_boundary_remaps: &mut BTreeMap<BoundaryId, BoundaryId>,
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
    let tail = indices.get(1..).unwrap_or_default();
    let mut rep_cache = FixedRepIndependentCache::new();
    for (pos, &cand) in tail.iter().enumerate() {
        let remaining_after = tail.len().saturating_sub(pos.saturating_add(1));
        // Require identical receipt entitlements so merging never conflates distinct entitlement
        // classes or silently drops an entitlement attached to `cand`.
        let entitlements_compatible = match (arena.get(rep), arena.get(cand)) {
            (Some(r), Some(c)) => r.entitlements == c.entitlements,
            _ => false,
        };
        if !entitlements_compatible
            || !rep_cache.can_contract_independent(state, rep, cand, remaining_after)
        {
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
            let cand_edges = state.incident_edges(cand);
            state.record_contraction(rep, cand);
            rep_cache.on_contracted(cand_edges);
            merged.push(cand);
        }
    }

    if merged.is_empty() {
        return Ok(false);
    }

    apply_bridge_group_consolidation(
        arena,
        rep,
        &merged,
        total_amount,
        total_min_dest,
        all_replacements,
        all_boundary_remaps,
        acc,
    );
    Ok(true)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper committing consolidated bridge totals, boundaries, and resources"
)]
fn apply_bridge_group_consolidation(
    arena: &mut FlowDagArena,
    rep: GraphIdx,
    merged: &[GraphIdx],
    total_amount: u128,
    total_min_dest: u128,
    all_replacements: &mut BTreeMap<GraphIdx, GraphIdx>,
    all_boundary_remaps: &mut BTreeMap<BoundaryId, BoundaryId>,
    acc: &mut OptimizationAccumulator,
) {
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
    let mut extra_required_boundaries: Vec<BoundaryId> = Vec::new();
    let mut extra_resources = Vec::new();
    for &dup in merged {
        let dup_boundary = arena.get(dup).and_then(|n| n.produced_boundary);
        if let Some(dup_b) = dup_boundary {
            if let Some(rep_b) = rep_boundary {
                if dup_b != rep_b {
                    all_boundary_remaps.insert(dup_b, rep_b);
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
        all_replacements.insert(dup, rep);
        acc.eliminated_bridges_count = acc.eliminated_bridges_count.saturating_add(1);
        acc.estimated_gas_saved_units = acc
            .estimated_gas_saved_units
            .saturating_add(GAS_SAVED_PER_ELIMINATED_BRIDGE);
    }
    if let Some(rep_node) = arena.get_mut(rep) {
        if let Some(rep_b) = rep_boundary {
            rep_node.produced_boundary = Some(rep_b);
        }
        if extra_required_boundaries.is_empty() {
            rep_node.required_boundaries.sort_unstable();
        } else {
            rep_node
                .required_boundaries
                .extend(extra_required_boundaries);
            rep_node.required_boundaries.sort_unstable();
            rep_node.required_boundaries.dedup();
        }
        if extra_resources.len() > 16 {
            let mut seen: HashSet<hpm_execution_ir::ResourceAccess> = HashSet::with_capacity(
                rep_node
                    .resources
                    .len()
                    .saturating_add(extra_resources.len()),
            );
            seen.extend(rep_node.resources.iter().copied());
            for res in extra_resources {
                if seen.insert(res) {
                    rep_node.resources.push(res);
                }
            }
        } else {
            for res in extra_resources {
                if !rep_node.resources.contains(&res) {
                    rep_node.resources.push(res);
                }
            }
        }
    }
}

/// Applies all Pass 5A-3 consolidated boundary remaps in a single linear pass over the arena,
/// replacing `O(G * V)` per-group rescans with `O(V * log G)` while resolving transitive chains.
fn remap_boundaries_batch(arena: &mut FlowDagArena, remaps: &BTreeMap<BoundaryId, BoundaryId>) {
    let resolve = |mut cur: BoundaryId| -> BoundaryId {
        let mut hops = 0usize;
        while let Some(&next) = remaps.get(&cur) {
            if next == cur || hops >= remaps.len() {
                break;
            }
            cur = next;
            hops = hops.saturating_add(1);
        }
        cur
    };

    for vertex in arena.vertices_mut() {
        let mut touched = false;
        for req in &mut vertex.required_boundaries {
            if remaps.contains_key(req) {
                let resolved = resolve(*req);
                if resolved != *req {
                    *req = resolved;
                    touched = true;
                }
            }
        }
        if touched {
            vertex.required_boundaries.sort_unstable();
            vertex.required_boundaries.dedup();
        }
        if let Availability::AfterReceipt(old_b) = vertex.availability
            && remaps.contains_key(&old_b)
        {
            vertex.availability = Availability::AfterReceipt(resolve(old_b));
        }
    }
}

/// Clears all cancelled bridge `BoundaryId`s across `arena` in a single `O(V * log C)` pass,
/// replacing `O(B * V)` per-cancellation rescans while preserving identical `required_boundaries`
/// and `Availability::AfterReceipt` fallback semantics.
fn clear_boundaries_batch(arena: &mut FlowDagArena, cleared: &mut Vec<BoundaryId>) {
    if cleared.is_empty() {
        return;
    }
    cleared.sort_unstable();
    cleared.dedup();
    let is_cleared = |b: BoundaryId| -> bool {
        if let &[only] = cleared.as_slice() {
            b == only
        } else if cleared.len() <= 8 {
            cleared.contains(&b)
        } else {
            cleared.binary_search(&b).is_ok()
        }
    };
    for vertex in arena.vertices_mut() {
        if !vertex.required_boundaries.is_empty() {
            vertex.required_boundaries.retain(|b| !is_cleared(*b));
        }
        if let Availability::AfterReceipt(old_b) = vertex.availability
            && is_cleared(old_b)
        {
            vertex.availability = vertex
                .required_boundaries
                .first()
                .copied()
                .map_or(Availability::InTx(BatchId(0)), Availability::AfterReceipt);
        }
    }
    cleared.clear();
}

/// Rewrites every vertex referencing `old_boundary` either to `Some(new_boundary)` (on Pass 5A-3
/// bridge consolidation) or removes it (`None`, when a cancelled bridge is satisfied locally).
#[cfg(test)]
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
    let has_bridge_or_boundary = arena.vertices().iter().any(|v| {
        !v.required_boundaries.is_empty()
            || (v.is_active()
                && matches!(
                    v.payload,
                    FlowNodePayload::BridgeLeg {
                        amount,
                        amount_resolution,
                        ..
                    } if amount > 0 || amount_resolution == AmountResolution::Unresolved
                ))
    }) || arena
        .edges()
        .iter()
        .any(|e| e.kind == DependencyKind::AsyncBridgeArrival);
    if !has_bridge_or_boundary {
        let n = arena.node_count();
        for vertex in arena.vertices_mut() {
            if usize::try_from(vertex.idx.0).is_ok_and(|i| i < n) {
                vertex.wave = 0;
            }
        }
        return materialize_bundles_and_boundaries(arena, topo, &[], acc);
    }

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

/// Compact representation of per-vertex propagated `BoundaryId` sets: zero-allocation single-word
/// `u64` bitmask fast path whenever `<= 64` distinct boundaries exist, and a flat contiguous
/// multi-word `u64` bitset for `> 64` boundaries (`O(E * ceil(B / 64))` bitwise union).
enum NodeBoundaries {
    Bitmask {
        palette: Vec<BoundaryId>,
        masks: Vec<u64>,
    },
    MultiWord {
        palette: Vec<BoundaryId>,
        words_per_node: usize,
        bits: Vec<u64>,
    },
}

impl NodeBoundaries {
    fn extend_vertex_required(&self, idx: usize, dst: &mut SmallVec<[BoundaryId; 2]>) {
        let orig_len = dst.len();
        match self {
            Self::Bitmask { palette, masks } => {
                let mut mask = masks.get(idx).copied().unwrap_or(0);
                while mask != 0 {
                    let bit = usize::try_from(mask.trailing_zeros()).unwrap_or(usize::MAX);
                    if let Some(&b_id) = palette.get(bit)
                        && !dst
                            .get(..orig_len)
                            .is_some_and(|existing| existing.contains(&b_id))
                    {
                        dst.push(b_id);
                    }
                    mask &= mask.wrapping_sub(1);
                }
            }
            Self::MultiWord {
                palette,
                words_per_node,
                bits,
            } => {
                // No propagated ID can add to a vertex that already carries
                // the complete palette.
                if dst.as_slice() == palette.as_slice() {
                    return;
                }
                let Some(base) = idx.checked_mul(*words_per_node) else {
                    return;
                };
                let Some(words) = bits.get(base..base.saturating_add(*words_per_node)) else {
                    return;
                };
                for (w_idx, &raw_word) in words.iter().enumerate() {
                    let mut word = raw_word;
                    let word_bit_base = w_idx.saturating_mul(64);
                    while word != 0 {
                        let tz = usize::try_from(word.trailing_zeros()).unwrap_or(usize::MAX);
                        let bit = word_bit_base.saturating_add(tz);
                        if let Some(&b_id) = palette.get(bit)
                            && !dst
                                .get(..orig_len)
                                .is_some_and(|existing| existing.contains(&b_id))
                        {
                            dst.push(b_id);
                        }
                        word &= word.wrapping_sub(1);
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
    let mut previous = &[][..];
    for vertex in arena.vertices() {
        if let Some(pb) = vertex.produced_boundary {
            used_boundaries.insert(pb.0);
        }
        if let Availability::AfterReceipt(b) = vertex.availability {
            used_boundaries.insert(b.0);
        }
        if vertex.required_boundaries.as_slice() != previous {
            previous = &vertex.required_boundaries;
            used_boundaries.extend(previous.iter().map(|b| b.0));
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

    let mut previous = &[][..];
    for vertex in arena.vertices_mut() {
        if vertex.required_boundaries.as_slice() != previous {
            previous = &vertex.required_boundaries;
            propagated_boundaries.extend(previous.iter().copied());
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

fn boundary_word_and_bit(palette: &[BoundaryId], id: BoundaryId) -> Option<(usize, u64)> {
    let bit = palette.binary_search(&id).ok()?;
    let word = bit / 64;
    let shift = u32::try_from(bit % 64).ok()?;
    Some((word, 1u64.checked_shl(shift)?))
}

fn propagate_bridge_depths(
    arena: &FlowDagArena,
    topo: &[GraphIdx],
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    active_bridges: &[BridgeSummary],
    propagated_boundaries: &BTreeSet<BoundaryId>,
    bridge_depth: &mut [u16],
) -> NodeBoundaries {
    let n = arena.node_count();
    let palette: Vec<BoundaryId> = propagated_boundaries.iter().copied().collect();
    if palette.len() <= 64 {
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
        let words_per_node = palette.len().div_ceil(64);
        let total_words = n.saturating_mul(words_per_node);
        let mut bits = vec![0u64; total_words];
        for vertex in arena.vertices() {
            if !vertex.required_boundaries.is_empty()
                && let Ok(i) = usize::try_from(vertex.idx.0)
                && let Some(base) = i.checked_mul(words_per_node)
            {
                for &b in &vertex.required_boundaries {
                    if let Some((word_off, mask)) = boundary_word_and_bit(&palette, b)
                        && let Some(slot) = bits.get_mut(base.saturating_add(word_off))
                    {
                        *slot |= mask;
                    }
                }
            }
        }
        let mut produced_bit: Vec<Option<(usize, u64)>> = vec![None; n];
        for bridge in active_bridges {
            if let Ok(bi) = usize::try_from(bridge.node.0)
                && let Some(slot) = produced_bit.get_mut(bi)
            {
                *slot = boundary_word_and_bit(&palette, bridge.boundary_id);
            }
        }
        propagate_bridge_depths_multiword(
            topo,
            out_edges_by_node,
            &produced_bit,
            words_per_node,
            bridge_depth,
            &mut bits,
        );
        NodeBoundaries::MultiWord {
            palette,
            words_per_node,
            bits,
        }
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

fn propagate_bridge_depths_multiword(
    topo: &[GraphIdx],
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    produced_bit: &[Option<(usize, u64)>],
    words_per_node: usize,
    bridge_depth: &mut [u16],
    bits: &mut [u64],
) {
    for &u in topo {
        let Ok(u_i) = usize::try_from(u.0) else {
            continue;
        };
        let u_depth = bridge_depth.get(u_i).copied().unwrap_or(0);
        let Some(u_base) = u_i.checked_mul(words_per_node) else {
            continue;
        };
        let u_has_bits = bits
            .get(u_base..u_base.saturating_add(words_per_node))
            .is_some_and(|slice| slice.iter().any(|&w| w != 0));
        let u_prod = produced_bit.get(u_i).copied().flatten();

        if let Some(edges) = out_edges_by_node.get(u_i) {
            for &(v_idx, kind) in edges {
                if kind == DependencyKind::ResourceOrder {
                    continue;
                }
                let is_arrival = kind == DependencyKind::AsyncBridgeArrival;
                let next_depth = u_depth.saturating_add(u16::from(is_arrival));
                if let Some(slot) = bridge_depth.get_mut(v_idx) {
                    *slot = (*slot).max(next_depth);
                }
                let Some(v_base) = v_idx.checked_mul(words_per_node) else {
                    continue;
                };
                if u_has_bits && v_idx != u_i {
                    for w_off in 0..words_per_node {
                        let u_word = bits.get(u_base.saturating_add(w_off)).copied().unwrap_or(0);
                        if u_word != 0
                            && let Some(v_slot) = bits.get_mut(v_base.saturating_add(w_off))
                        {
                            *v_slot |= u_word;
                        }
                    }
                }
                if is_arrival
                    && let Some((pw, pm)) = u_prod
                    && let Some(v_slot) = bits.get_mut(v_base.saturating_add(pw))
                {
                    *v_slot |= pm;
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
    /// returning newly introduced post-async `(lock, sender, lending)` keys so callers can wake
    /// only affected Wave 0 survivors instead of rescanning the full candidate list.
    fn demote_wave0_to_post_async_tracked(
        &mut self,
        vertex: &crate::dag::FlowVertex,
        new_locks: &mut SmallVec<[(Chain, ResourceKey); 4]>,
        new_sender: &mut Option<(Chain, Address)>,
        new_lending: &mut Option<(Chain, Address, ProtocolId)>,
    ) {
        if !vertex.is_active() {
            return;
        }
        if !vertex.resources.is_empty() {
            let set = self.post_async_lane_locks.entry(vertex.chain).or_default();
            for res in &vertex.resources {
                if set.insert(res.key) {
                    new_locks.push((vertex.chain, res.key));
                }
            }
        }
        if vertex.is_onchain_write() {
            if self
                .post_async_senders
                .entry(vertex.chain)
                .or_default()
                .insert(vertex.sender)
            {
                *new_sender = Some((vertex.chain, vertex.sender));
            }
            if let Some(count) = self
                .wave0_write_count
                .get_mut(&(vertex.chain, vertex.sender))
            {
                *count = count.saturating_sub(1);
            }
        }
        let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
        if let FlowNodePayload::LendingAction { protocol, .. } = &vertex.payload
            && self
                .post_async_lending
                .entry(vertex.chain)
                .or_default()
                .insert((owner, *protocol))
        {
            *new_lending = Some((vertex.chain, owner, *protocol));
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

struct Wave0SurvivorIndex {
    locks: BTreeMap<(Chain, ResourceKey), SmallVec<[usize; 2]>>,
    senders: BTreeMap<(Chain, Address), SmallVec<[usize; 2]>>,
    lending: BTreeMap<(Chain, Address, ProtocolId), SmallVec<[usize; 2]>>,
}

impl Wave0SurvivorIndex {
    fn build(arena: &FlowDagArena, candidates: &[GraphIdx], waves: &[u16]) -> Self {
        let mut locks: BTreeMap<(Chain, ResourceKey), SmallVec<[usize; 2]>> = BTreeMap::new();
        let mut senders: BTreeMap<(Chain, Address), SmallVec<[usize; 2]>> = BTreeMap::new();
        let mut lending: BTreeMap<(Chain, Address, ProtocolId), SmallVec<[usize; 2]>> =
            BTreeMap::new();
        for &idx in candidates {
            let Ok(i) = usize::try_from(idx.0) else {
                continue;
            };
            if waves.get(i).copied().unwrap_or(0) >= 1 {
                continue;
            }
            let Some(vertex) = arena.get(idx) else {
                continue;
            };
            for res in &vertex.resources {
                locks.entry((vertex.chain, res.key)).or_default().push(i);
            }
            if vertex.is_onchain_write() {
                senders
                    .entry((vertex.chain, vertex.sender))
                    .or_default()
                    .push(i);
            }
            if let FlowNodePayload::LendingAction { protocol, .. } = &vertex.payload {
                let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
                lending
                    .entry((vertex.chain, owner, *protocol))
                    .or_default()
                    .push(i);
            }
        }
        Self {
            locks,
            senders,
            lending,
        }
    }

    fn wake_for_demotion(
        &mut self,
        new_locks: &[(Chain, ResourceKey)],
        new_sender: Option<(Chain, Address)>,
        new_lending: Option<(Chain, Address, ProtocolId)>,
        waves: &mut [u16],
        wave_queue: &mut VecDeque<usize>,
        pending_demotions: &mut VecDeque<usize>,
    ) {
        let mut demote_slot = |cand_i: usize| {
            if let Some(w) = waves.get_mut(cand_i)
                && *w == 0
            {
                *w = 1;
                wave_queue.push_back(cand_i);
                pending_demotions.push_back(cand_i);
            }
        };
        for key in new_locks {
            if let Some(victims) = self.locks.remove(key) {
                for cand_i in victims {
                    demote_slot(cand_i);
                }
            }
        }
        if let Some(key) = new_sender
            && let Some(victims) = self.senders.remove(&key)
        {
            for cand_i in victims {
                demote_slot(cand_i);
            }
        }
        if let Some(key) = new_lending
            && let Some(victims) = self.lending.remove(&key)
        {
            for cand_i in victims {
                demote_slot(cand_i);
            }
        }
    }
}

fn drain_wave0_demotions(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    inbound_dest_candidates: &[GraphIdx],
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    round0_demoted: Vec<GraphIdx>,
    pre_ctx: &mut PreAsyncContext<'_>,
    waves: &mut [u16],
) {
    // Because `SequentialSourceFirst` defers every candidate in Round 0, inverted-index
    // cascading is only needed when surviving Wave 0 candidates remain under `ParallelPreAsync`.
    let mut pending_demotions: VecDeque<usize> = round0_demoted
        .into_iter()
        .filter_map(|idx| usize::try_from(idx.0).ok())
        .collect();
    let has_wave0_survivor = matches!(
        config.async_strategy,
        AsyncExecutionStrategy::ParallelPreAsync
    ) && inbound_dest_candidates.iter().any(|&idx| {
        usize::try_from(idx.0)
            .ok()
            .and_then(|i| waves.get(i).copied())
            .unwrap_or(1)
            == 0
    });
    let mut survivor_index = has_wave0_survivor
        .then(|| Wave0SurvivorIndex::build(arena, inbound_dest_candidates, waves));
    let mut wave_queue: VecDeque<usize> = VecDeque::new();
    let mut new_locks: SmallVec<[(Chain, ResourceKey); 4]> = SmallVec::new();

    while let Some(demoted_i) = pending_demotions.pop_front() {
        new_locks.clear();
        let mut new_sender = None;
        let mut new_lending = None;
        if let Ok(u32_idx) = u32::try_from(demoted_i)
            && let Some(vertex) = arena.get(GraphIdx(u32_idx))
        {
            pre_ctx.demote_wave0_to_post_async_tracked(
                vertex,
                &mut new_locks,
                &mut new_sender,
                &mut new_lending,
            );
        }
        if let Some(ref mut index) = survivor_index
            && (!new_locks.is_empty() || new_sender.is_some() || new_lending.is_some())
        {
            index.wake_for_demotion(
                &new_locks,
                new_sender,
                new_lending,
                waves,
                &mut wave_queue,
                &mut pending_demotions,
            );
            relax_wave_queue(
                out_edges_by_node,
                waves,
                &mut wave_queue,
                &mut pending_demotions,
            );
        }
    }
}

fn relax_wave_queue(
    out_edges_by_node: &[SmallVec<[(usize, DependencyKind); 4]>],
    waves: &mut [u16],
    wave_queue: &mut VecDeque<usize>,
    pending_demotions: &mut VecDeque<usize>,
) {
    while let Some(u_i) = wave_queue.pop_front() {
        let u_wave = waves.get(u_i).copied().unwrap_or(0);
        if let Some(edges) = out_edges_by_node.get(u_i) {
            for &(v_idx, kind) in edges {
                let min_v =
                    u_wave.saturating_add(u16::from(kind == DependencyKind::AsyncBridgeArrival));
                if let Some(slot) = waves.get_mut(v_idx)
                    && min_v > *slot
                {
                    let was_wave0 = *slot == 0;
                    *slot = min_v;
                    wave_queue.push_back(v_idx);
                    if was_wave0 {
                        pending_demotions.push_back(v_idx);
                    }
                }
            }
        }
    }
}

/// Runs `ParallelPreAsync` deferral and Wave 1+ conflict lock construction to its exact monotonic
/// least fixed point (`M12`) using an event-driven inverted-index worklist (`O(V + E + L)`),
/// ensuring Wave 1+ locks include ALL deferred independent nodes and demoting conflicting Wave 0
/// candidates cleanly without `O(V * (V + E))` full-graph rescans.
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
        propagate_wave_monotonicity(topo, &info.out_edges_by_node, &mut waves, None);
        return waves;
    }

    let cross_chain_coupled = build_cross_chain_coupled_flags(arena);
    let mut pre_ctx = build_pre_async_context(arena, &waves, &cross_chain_coupled);
    let mut round0_demoted: Vec<GraphIdx> = Vec::new();

    // Round 0: synchronous evaluation of all inbound destination candidates against initial
    // `pre_ctx`, followed by one topological wave monotonicity pass.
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
            round0_demoted.push(idx);
        }
    }

    propagate_wave_monotonicity(
        topo,
        &info.out_edges_by_node,
        &mut waves,
        Some(&mut round0_demoted),
    );

    if !round0_demoted.is_empty() {
        drain_wave0_demotions(
            arena,
            config,
            &inbound_dest_candidates,
            &info.out_edges_by_node,
            round0_demoted,
            &mut pre_ctx,
            &mut waves,
        );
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
    if let &[only] = members {
        let mut req_bounds = Vec::new();
        let mut req_guards = Vec::new();
        if let Some(v) = arena.get_mut(only) {
            v.bundle_id = Some(bundle_id);
            if !v.required_boundaries.is_empty() {
                req_bounds.extend_from_slice(&v.required_boundaries);
                if req_bounds.len() > 1 {
                    req_bounds.sort_unstable();
                    req_bounds.dedup();
                }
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
                req_guards.push(BundleGuardRequirement {
                    bundle_id,
                    guard_address,
                    checks_digest,
                    debt_token,
                    account,
                    max_debt_raw,
                });
            }
        }
        return (req_bounds, req_guards);
    }

    let mut req_bounds: Vec<BoundaryId> = Vec::new();
    let mut req_guards: Vec<BundleGuardRequirement> = Vec::new();
    for &m in members {
        if let Some(v) = arena.get_mut(m) {
            v.bundle_id = Some(bundle_id);
            // The final result is a set. A repeated suffix adds no IDs.
            if !req_bounds.ends_with(&v.required_boundaries) {
                req_bounds.extend_from_slice(&v.required_boundaries);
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
                req_guards.push(BundleGuardRequirement {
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
    if req_bounds.len() > 1 {
        req_bounds.sort_unstable();
        req_bounds.dedup();
    }
    if req_guards.len() > 1 {
        req_guards.sort_unstable();
        req_guards.dedup();
    }
    (req_bounds, req_guards)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum BundleRole {
    Write,
    PassThrough,
}

/// A non-writing node with one consumer needs no stored bundle set. Expand
/// its inputs once at that consumer, keeping the same first-seen order.
/// Shared nodes still intern a single set for all downstream users.
#[derive(Default)]
struct DeferredJoins {
    uses: Vec<u8>,
    stack: Vec<usize>,
    expanded: Vec<usize>,
}

impl DeferredJoins {
    fn predecessors<'a>(
        &'a mut self,
        in_adj: &'a [SmallVec<[usize; 4]>],
        node: usize,
        role: BundleRole,
    ) -> Option<&'a [usize]> {
        let preds = in_adj.get(node).map_or(&[][..], SmallVec::as_slice);
        if self.uses.is_empty() {
            if role == BundleRole::Write || preds.len() < 2 {
                return Some(preds);
            }
            self.uses.resize(in_adj.len(), 0);
            for &p in in_adj.iter().flatten() {
                if let Some(count) = self.uses.get_mut(p) {
                    *count = count.saturating_add(1);
                }
            }
        }

        // Zero-use nodes never appear in another node's input list, so
        // zero also identifies a deferred, previously single-use input.
        if role == BundleRole::PassThrough
            && let Some(count) = self.uses.get_mut(node)
            && *count <= 1
        {
            *count = 0;
            return None;
        }
        if !preds.iter().any(|&p| self.uses.get(p) == Some(&0)) {
            return Some(preds);
        }
        self.expanded.clear();
        self.stack.extend(preds.iter().rev().copied());
        while let Some(p) = self.stack.pop() {
            if self.uses.get(p) == Some(&0)
                && let Some(inputs) = in_adj.get(p)
            {
                self.stack.extend(inputs.iter().rev().copied());
            } else {
                self.expanded.push(p);
            }
        }
        Some(&self.expanded)
    }
}

/// Fast path when every active on-chain write shares one `(wave, chain, target, sender,
/// executor, batch_id)` key (or none exist): no external bundle can interpose to split convexity
/// and the contracted bundle DAG has zero inter-bundle edges, skipping adjacency construction.
fn try_materialize_single_bundle(
    arena: &mut FlowDagArena,
    topo: &[GraphIdx],
    active_bridges: &[BridgeSummary],
    acc: &mut OptimizationAccumulator,
) -> Result<bool, FlowGraphError> {
    let n = arena.node_count();
    let mut single_key: Option<BundleKey> = None;
    let mut single_members: Vec<GraphIdx> = Vec::new();
    for &idx in topo {
        if usize::try_from(idx.0).is_err() {
            continue;
        }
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
        match single_key {
            None => {
                single_key = Some(key);
                single_members.push(idx);
            }
            Some(prev) if prev == key => single_members.push(idx),
            Some(_) => return Ok(false),
        }
    }

    let Some(key) = single_key else {
        acc.atomic_bundles.clear();
        acc.planned_bundles.clear();
        acc.required_bundle_guards.clear();
        acc.async_boundaries.clear();
        return Ok(true);
    };
    let node_to_bundle = if active_bridges.is_empty() {
        Vec::new()
    } else {
        let mut map = vec![None; n];
        for &m in &single_members {
            if let Ok(i) = usize::try_from(m.0)
                && let Some(slot) = map.get_mut(i)
            {
                *slot = Some(0);
            }
        }
        map
    };
    let mat = build_bundle_outputs(arena, vec![(key, single_members)])?;
    let boundaries = emit_async_boundaries(arena, active_bridges, &node_to_bundle, &mat.bundles);
    acc.atomic_bundles = mat.bundles;
    acc.planned_bundles = mat.planned_bundles;
    acc.required_bundle_guards = mat.required_bundle_guards;
    acc.async_boundaries = boundaries;
    Ok(true)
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
    if try_materialize_single_bundle(arena, topo, active_bridges, acc)? {
        return Ok(());
    }

    let n = arena.node_count();
    let in_adj = arena.build_in_adjacency();
    let mut node_to_bundle: Vec<Option<u32>> = vec![None; n];
    let mut node_pred_set: Vec<PredBundleSet> = vec![PredBundleSet::Empty; n];
    let mut pred_arena = PredBundleArena::new();
    let mut joins = DeferredJoins::default();
    let mut open_bundle_for_key: BTreeMap<BundleKey, u32> = BTreeMap::new();
    let mut bundle_members: Vec<(BundleKey, Vec<GraphIdx>)> = Vec::new();
    let mut bundle_dag = BundleDagBuilder::new();
    let mut pred_buf: SmallVec<[u32; 4]> = SmallVec::new();

    for &idx in topo {
        let Ok(u_i) = usize::try_from(idx.0) else {
            continue;
        };
        let Some(vertex) = arena.get(idx) else {
            continue;
        };

        // Propagate predecessor bundles forward in topological order: O(1) sharing along
        // non-writing chains and O(sum(|pred_set|)) generation-stamped dedup on joins.
        let role = if vertex.is_active() && vertex.is_onchain_write() {
            BundleRole::Write
        } else {
            BundleRole::PassThrough
        };
        let Some(preds) = joins.predecessors(&in_adj, u_i, role) else {
            continue;
        };
        let resolved = pred_arena.resolve_predecessors(
            preds,
            &node_to_bundle,
            &node_pred_set,
            bundle_members.len(),
            &mut pred_buf,
        );

        if role == BundleRole::PassThrough {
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

        let (chosen_bundle, placement) = if let Some(&candidate_id) = open_bundle_for_key.get(&key)
            && !bundle_dag.would_merge_cycle(candidate_id, pred_slice)
        {
            (candidate_id, BundlePlacement::Existing)
        } else {
            let new_id = u32::try_from(bundle_members.len())
                .map_err(|_| FlowGraphError::CapacityExceeded)?;
            bundle_members.push((key, Vec::new()));
            bundle_dag.push_bundle();
            open_bundle_for_key.insert(key, new_id);
            (new_id, BundlePlacement::Fresh)
        };

        if let Some(slot) = node_to_bundle.get_mut(u_i) {
            *slot = Some(chosen_bundle);
        }
        if let Ok(b_u) = usize::try_from(chosen_bundle)
            && let Some((_, members)) = bundle_members.get_mut(b_u)
        {
            members.push(idx);
        }
        bundle_dag.link_predecessors(chosen_bundle, pred_slice, placement)?;
    }

    if bundle_dag.has_edges {
        verify_contracted_bundle_dag_acyclic(&bundle_dag.out_adj)?;
    }

    let mat = build_bundle_outputs(arena, bundle_members)?;
    let boundaries = emit_async_boundaries(arena, active_bridges, &node_to_bundle, &mat.bundles);

    acc.atomic_bundles = mat.bundles;
    acc.planned_bundles = mat.planned_bundles;
    acc.required_bundle_guards = mat.required_bundle_guards;
    acc.async_boundaries = boundaries;
    Ok(())
}

fn merge_sorted_unique_u32(lhs: &[u32], rhs: &[u32]) -> Vec<u32> {
    if lhs.is_empty() {
        let mut out = Vec::with_capacity(rhs.len());
        out.extend_from_slice(rhs);
        return out;
    }
    if rhs.is_empty() {
        let mut out = Vec::with_capacity(lhs.len());
        out.extend_from_slice(lhs);
        return out;
    }
    let mut out = Vec::with_capacity(lhs.len().max(rhs.len()));
    let mut i = 0usize;
    let mut j = 0usize;
    while let (Some(&a), Some(&b)) = (lhs.get(i), rhs.get(j)) {
        match a.cmp(&b) {
            core::cmp::Ordering::Less => {
                out.push(a);
                i = i.saturating_add(1);
            }
            core::cmp::Ordering::Greater => {
                out.push(b);
                j = j.saturating_add(1);
            }
            core::cmp::Ordering::Equal => {
                out.push(a);
                i = i.saturating_add(1);
                j = j.saturating_add(1);
            }
        }
    }
    if let Some(rest) = lhs.get(i..) {
        out.extend_from_slice(rest);
    }
    if let Some(rest) = rhs.get(j..) {
        out.extend_from_slice(rest);
    }
    out
}

fn emit_async_boundaries(
    arena: &FlowDagArena,
    active_bridges: &[BridgeSummary],
    node_to_bundle: &[Option<u32>],
    bundles: &[AtomicBundle],
) -> Vec<AsyncBoundary> {
    if active_bridges.is_empty() {
        return Vec::new();
    }

    // Index dependent bundles once in O(sum(|required_boundaries|) + |bundles|) so each bridge
    // merges two pre-sorted ascending `bundle_id` slices in O(|deps|) instead of scanning every
    // bundle's `required_boundaries` linearly (`O(B * K * R)`).
    let mut bundles_by_boundary: BTreeMap<BoundaryId, Vec<u32>> = BTreeMap::new();
    let mut bundles_by_chain: BTreeMap<Chain, Vec<(u32, u16)>> = BTreeMap::new();
    for b in bundles {
        bundles_by_chain
            .entry(b.chain)
            .or_default()
            .push((b.bundle_id, b.wave));
        for &req_b in &b.required_boundaries {
            bundles_by_boundary
                .entry(req_b)
                .or_default()
                .push(b.bundle_id);
        }
    }

    let mut chain_wave_cache: BTreeMap<(Chain, u16), Vec<u32>> = BTreeMap::new();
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
        let chain_deps = chain_wave_cache
            .entry((bridge.dest_chain, to_wave))
            .or_insert_with(|| {
                bundles_by_chain
                    .get(&bridge.dest_chain)
                    .map_or_else(Vec::new, |chain_bundles| {
                        chain_bundles
                            .iter()
                            .filter_map(|&(b_id, w)| (w >= to_wave).then_some(b_id))
                            .collect()
                    })
            });
        let req_deps = bundles_by_boundary
            .get(&bridge.boundary_id)
            .map_or(&[][..], Vec::as_slice);
        let dependent_bundle_ids = merge_sorted_unique_u32(req_deps, chain_deps);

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

const BUNDLE_EDGE_HUB_THRESHOLD: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BundlePlacement {
    Existing,
    Fresh,
}

/// Incremental contracted bundle DAG maintaining strict topological levels (`levels[u] < levels[v]`
/// for every edge `u -> v`) so cycle checks reject in `O(|preds|)` with zero BFS whenever
/// `levels[candidate] >= max_{p != candidate} levels[p]`, plus lazy `O(1)` hub edge dedup.
struct BundleDagBuilder {
    out_adj: Vec<SmallVec<[usize; 4]>>,
    levels: Vec<u32>,
    hub_edges: HashMap<usize, HashSet<usize>>,
    level_heap: BinaryHeap<Reverse<(u32, usize)>>,
    scratch: ReachabilityScratch,
    has_edges: bool,
}

impl BundleDagBuilder {
    fn new() -> Self {
        Self {
            out_adj: Vec::new(),
            levels: Vec::new(),
            hub_edges: HashMap::new(),
            level_heap: BinaryHeap::new(),
            scratch: ReachabilityScratch::default(),
            has_edges: false,
        }
    }

    fn push_bundle(&mut self) {
        self.out_adj.push(SmallVec::new());
        self.levels.push(0);
    }

    fn would_merge_cycle(&mut self, candidate_bundle: u32, pred_bundles: &[u32]) -> bool {
        let Ok(start) = usize::try_from(candidate_bundle) else {
            return true;
        };
        self.scratch
            .can_reach_any_other_leveled(&self.out_adj, &self.levels, start, pred_bundles)
    }

    fn insert_edge(&mut self, from: usize, to: usize, placement: BundlePlacement) {
        let Some(adj) = self.out_adj.get_mut(from) else {
            return;
        };
        if !self.hub_edges.is_empty()
            && let Some(set) = self.hub_edges.get_mut(&from)
        {
            if set.insert(to) {
                adj.push(to);
                self.has_edges = true;
            }
            return;
        }
        // A freshly created bundle `to` has never been a target of any edge before, and
        // `pred_slice` is strictly deduplicated by `PredBundleArena::resolve_predecessors`.
        if placement == BundlePlacement::Fresh {
            if adj.last() != Some(&to) {
                adj.push(to);
                self.has_edges = true;
            }
            return;
        }
        if adj.len() >= BUNDLE_EDGE_HUB_THRESHOLD {
            let mut set = HashSet::with_capacity(adj.len().saturating_mul(2));
            for &nbr in adj.iter() {
                set.insert(nbr);
            }
            if set.insert(to) {
                adj.push(to);
                self.has_edges = true;
            }
            self.hub_edges.insert(from, set);
            return;
        }
        if !adj.contains(&to) {
            adj.push(to);
            self.has_edges = true;
        }
    }

    fn link_predecessors(
        &mut self,
        chosen_bundle: u32,
        pred_slice: &[u32],
        placement: BundlePlacement,
    ) -> Result<(), FlowGraphError> {
        let Ok(cb_i) = usize::try_from(chosen_bundle) else {
            return Ok(());
        };
        let mut max_other_pred_lvl: Option<u32> = None;
        for &pred_b in pred_slice {
            if pred_b != chosen_bundle
                && let Ok(pb_i) = usize::try_from(pred_b)
            {
                if let Some(&p_lvl) = self.levels.get(pb_i) {
                    max_other_pred_lvl =
                        Some(max_other_pred_lvl.map_or(p_lvl, |cur| cur.max(p_lvl)));
                }
                self.insert_edge(pb_i, cb_i, placement);
            }
        }
        if let Some(max_p_lvl) = max_other_pred_lvl {
            let required_lvl = max_p_lvl
                .checked_add(1)
                .ok_or(FlowGraphError::CapacityExceeded)?;
            if placement == BundlePlacement::Fresh {
                if let Some(slot) = self.levels.get_mut(cb_i) {
                    *slot = required_lvl;
                }
            } else if self.levels.get(cb_i).is_some_and(|&cur| cur < required_lvl) {
                if let Some(slot) = self.levels.get_mut(cb_i) {
                    *slot = required_lvl;
                }
                self.propagate_levels_from(cb_i)?;
            }
        }
        Ok(())
    }

    /// Restores strict `levels[u] < levels[v]` across descendants of `start` in exact ascending
    /// pre-update topological order so every affected bundle is popped at most once.
    fn propagate_levels_from(&mut self, start: usize) -> Result<(), FlowGraphError> {
        let Some(&start_lvl) = self.levels.get(start) else {
            return Ok(());
        };
        if self.out_adj.get(start).is_none_or(SmallVec::is_empty) {
            return Ok(());
        }
        self.scratch.begin_marks(self.out_adj.len());
        self.level_heap.clear();
        let first_next = start_lvl
            .checked_add(1)
            .ok_or(FlowGraphError::CapacityExceeded)?;
        if let Some(nbrs) = self.out_adj.get(start) {
            for &w in nbrs {
                if let Some(slot) = self.levels.get_mut(w)
                    && *slot < first_next
                {
                    let old_w = *slot;
                    *slot = first_next;
                    if self.scratch.try_mark(w) {
                        self.level_heap.push(Reverse((old_w, w)));
                    }
                }
            }
        }
        while let Some(Reverse((_, u))) = self.level_heap.pop() {
            let Some(&u_lvl) = self.levels.get(u) else {
                continue;
            };
            let next_lvl = u_lvl
                .checked_add(1)
                .ok_or(FlowGraphError::CapacityExceeded)?;
            if let Some(nbrs) = self.out_adj.get(u) {
                for &v in nbrs {
                    if let Some(slot) = self.levels.get_mut(v)
                        && *slot < next_lvl
                    {
                        let old_v = *slot;
                        *slot = next_lvl;
                        if self.scratch.try_mark(v) {
                            self.level_heap.push(Reverse((old_v, v)));
                        }
                    }
                }
            }
        }
        Ok(())
    }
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

#[cfg(test)]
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
/// via two independent `hpm_kernel::verify_netting_rewrite` proofs before mutating either leg,
/// collecting any cleared boundary IDs into `cleared_boundaries` for batched `O(V)` clearing.
fn try_cancel_bridge_pair_deferred(
    arena: &mut FlowDagArena,
    idx_a: GraphIdx,
    idx_b: GraphIdx,
    mode: BridgeCancellationMode,
    acc: &mut OptimizationAccumulator,
    cleared_boundaries: &mut Vec<BoundaryId>,
) -> Result<Option<u128>, FlowGraphError> {
    let Some(prepared) = prepare_bridge_cancellation(arena, idx_a, idx_b, mode)? else {
        return Ok(None);
    };
    acc.rewrite_witnesses.push(prepared.witness_a);
    acc.rewrite_witnesses.push(prepared.witness_b);
    if let Some(record) = prepared.netted_record {
        acc.netted_flows.push(record);
    }

    update_bridge_residual_deferred(
        arena,
        idx_a,
        prepared.rem_a,
        prepared.residual_floor_a,
        acc,
        cleared_boundaries,
    );
    update_bridge_residual_deferred(
        arena,
        idx_b,
        prepared.rem_b,
        prepared.residual_floor_b,
        acc,
        cleared_boundaries,
    );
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
/// leg, marking fully cancelled legs `OptimizedAway` and recording any cleared boundary for batch
/// removal.
fn update_bridge_residual_deferred(
    arena: &mut FlowDagArena,
    idx: GraphIdx,
    remaining: u128,
    scaled_min_dest: u128,
    acc: &mut OptimizationAccumulator,
    cleared_boundaries: &mut Vec<BoundaryId>,
) {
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
            if let Some(old_b) = node.produced_boundary {
                cleared_boundaries.push(old_b);
            }
            acc.eliminated_bridges_count = acc.eliminated_bridges_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_ELIMINATED_BRIDGE);
        }
    }
}

/// Applies the kernel-verified residual source amount and recomputed `min_dest_amount` onto a bridge
/// leg, marking fully cancelled legs `OptimizedAway`.
#[cfg(test)]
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
    fn repeated_boundaries_keep_producer_ids_and_partial_requirements() {
        let palette: Vec<_> = (0..70).map(BoundaryId).collect();
        let masks = NodeBoundaries::MultiWord {
            palette: palette.clone(),
            words_per_node: 2,
            bits: vec![u64::MAX, 63],
        };
        let mut arena = FlowDagArena::new();
        let mut members = Vec::new();
        for i in 0..3 {
            let mut v = test_vertex(format!("v_{i}"), FlowNodeKind::Deposit, Chain::Base);
            v.produced_boundary = Some(BoundaryId(100 + i));
            v.availability = Availability::AfterReceipt(BoundaryId(200 + i));
            v.required_boundaries.extend_from_slice(&palette);
            if i == 2 {
                // An equal-length but different set must retain its existing
                // order and still acquire missing propagated boundaries.
                v.required_boundaries.pop();
                v.required_boundaries.push(BoundaryId(99));
            }
            masks.extend_vertex_required(0, &mut v.required_boundaries);
            assert_eq!(v.required_boundaries.len(), if i == 2 { 71 } else { 70 });
            assert_eq!(v.required_boundaries.last(), Some(&BoundaryId(69)));
            members.push(arena.push_vertex(v).expect("vertex"));
        }
        let used = collect_used_boundary_ids(&arena);
        for i in 0..3 {
            assert!(used.contains(&(100 + i)) && used.contains(&(200 + i)));
        }
        let (required, _) = collect_member_boundaries_and_guards(&mut arena, 0, &members);
        let mut expected = palette;
        expected.push(BoundaryId(99));
        assert_eq!(required, expected);
    }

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
        let propagated: BTreeSet<BoundaryId> = (0u32..=68).map(BoundaryId).collect();
        let mut depths = vec![0u16; 3];

        let bounds = propagate_bridge_depths(
            &arena,
            &topo,
            &out_edges,
            &active_bridges,
            &propagated,
            &mut depths,
        );
        assert!(
            matches!(bounds, NodeBoundaries::MultiWord { .. }),
            "69 distinct boundaries must engage NodeBoundaries::MultiWord bitset"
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

    #[test]
    fn defer_single_use_joins_preserves_order_and_shared_inputs() {
        // A chain of single-use non-writers joins each new write with the
        // previous total. The last join feeds two writes, so it stays shared.
        let mut inputs = vec![SmallVec::<[usize; 4]>::new(); 2];
        let mut joins = DeferredJoins::default();
        for _ in 1..=1024 {
            let previous = inputs.len() - 1;
            inputs.push(SmallVec::new());
            inputs.push(SmallVec::from_slice(&[previous + 1, previous]));
        }
        let shared = inputs.len() - 1;
        inputs.push(SmallVec::from_slice(&[shared, 0]));
        inputs.push(SmallVec::from_slice(&[shared]));
        for i in 0..shared {
            if i <= 1 || i.is_multiple_of(2) {
                assert_eq!(
                    joins.predecessors(&inputs, i, BundleRole::Write),
                    Some(&[][..])
                );
            } else {
                assert!(
                    joins
                        .predecessors(&inputs, i, BundleRole::PassThrough)
                        .is_none()
                );
            }
        }

        let mut expected: Vec<_> = (2..shared).step_by(2).rev().collect();
        expected.push(1);
        assert_eq!(
            joins.predecessors(&inputs, shared, BundleRole::PassThrough),
            Some(expected.as_slice())
        );
        assert_eq!(
            joins.predecessors(&inputs, shared + 1, BundleRole::Write),
            Some(&[shared, 0][..])
        );
        assert_eq!(
            joins.predecessors(&inputs, shared + 2, BundleRole::Write),
            Some(&[shared][..])
        );
    }

    fn test_vertex(label: String, kind: FlowNodeKind, chain: Chain) -> crate::dag::FlowVertex {
        crate::dag::FlowVertex {
            idx: GraphIdx(0),
            label,
            kind,
            chain,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender: Address::repeat_byte(0x11),
            executor: Address::repeat_byte(0x22),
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
        }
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

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential multi-word bitset parity test covers 64, 65, 128, and 500 boundaries against a BTreeSet reference"
    )]
    fn multiword_node_boundaries_exact_parity_across_64_65_128_500_boundaries() {
        for &count in &[64u32, 65, 128, 500] {
            let mut arena = FlowDagArena::new();
            let mut active_bridges = Vec::new();
            let mut active_meta: BTreeMap<GraphIdx, BoundaryId> = BTreeMap::new();
            let mut propagated: BTreeSet<BoundaryId> = BTreeSet::new();

            // Create `count` bridge producers (indices 0..count), two partial join nodes
            // (`count`, `count + 1`), and a final sink (`count + 2`).
            for b in 0..count {
                let mut v = test_vertex(
                    format!("br_{b}"),
                    FlowNodeKind::Bridge,
                    Chain::EthereumMainnet,
                );
                v.produced_boundary = Some(BoundaryId(b));
                if b % 5 == 0 {
                    // Seed an explicit pre-existing required boundary to test union + dedup.
                    v.required_boundaries.push(BoundaryId(b / 5));
                }
                let idx = arena.push_vertex(v).expect("push bridge");
                active_bridges.push(BridgeSummary {
                    boundary_id: BoundaryId(b),
                    node: idx,
                    protocol: ProtocolId::AcrossV3,
                    source_chain: Chain::EthereumMainnet,
                    dest_chain: Chain::Base,
                    expected_p50_secs: 30,
                    expected_p95_secs: 120,
                });
                active_meta.insert(idx, BoundaryId(b));
                propagated.insert(BoundaryId(b));
            }

            let join_even = arena
                .push_vertex(test_vertex(
                    "join_even".to_owned(),
                    FlowNodeKind::Deposit,
                    Chain::Base,
                ))
                .expect("join_even");
            let join_odd = arena
                .push_vertex(test_vertex(
                    "join_odd".to_owned(),
                    FlowNodeKind::Deposit,
                    Chain::Base,
                ))
                .expect("join_odd");
            let mut sink_v = test_vertex("sink".to_owned(), FlowNodeKind::Deposit, Chain::Base);
            // Pre-populate sink with boundary 0 to verify orig_len dedup parity.
            sink_v.required_boundaries.push(BoundaryId(0));
            let sink = arena.push_vertex(sink_v).expect("sink");

            for b in 0..count {
                let target = if b % 2 == 0 { join_even } else { join_odd };
                arena
                    .push_edge(crate::dag::FlowGraphEdge {
                        from: GraphIdx(b),
                        to: target,
                        kind: DependencyKind::AsyncBridgeArrival,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    })
                    .expect("edge");
            }
            for &j in &[join_even, join_odd] {
                arena
                    .push_edge(crate::dag::FlowGraphEdge {
                        from: j,
                        to: sink,
                        kind: DependencyKind::TokenFlow,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    })
                    .expect("sink edge");
            }

            let topo = arena.topo_order_verified().expect("topo");
            let out_edges = index_edges_by_from(&arena);
            let mut depths = vec![0u16; arena.node_count()];
            let bounds = propagate_bridge_depths(
                &arena,
                &topo,
                &out_edges,
                &active_bridges,
                &propagated,
                &mut depths,
            );
            if count <= 64 {
                assert!(matches!(bounds, NodeBoundaries::Bitmask { .. }));
            } else {
                assert!(matches!(bounds, NodeBoundaries::MultiWord { .. }));
            }

            // Brute-force BTreeSet reference propagation.
            let mut ref_sets: Vec<BTreeSet<BoundaryId>> = arena
                .vertices()
                .iter()
                .map(|v| v.required_boundaries.iter().copied().collect())
                .collect();
            let mut ref_depths = vec![0u16; arena.node_count()];
            for &u in &topo {
                let ui = usize::try_from(u.0).expect("usize");
                let u_set = ref_sets.get(ui).cloned().unwrap_or_default();
                let u_d = ref_depths.get(ui).copied().unwrap_or(0);
                let prod = active_meta.get(&u).copied();
                for &(vi, kind) in out_edges.get(ui).map_or(&[][..], SmallVec::as_slice) {
                    if kind == DependencyKind::ResourceOrder {
                        continue;
                    }
                    let is_arr = kind == DependencyKind::AsyncBridgeArrival;
                    if let Some(slot) = ref_depths.get_mut(vi) {
                        *slot = (*slot).max(u_d.saturating_add(u16::from(is_arr)));
                    }
                    if let Some(v_set) = ref_sets.get_mut(vi) {
                        v_set.extend(u_set.iter().copied());
                        if is_arr && let Some(pb) = prod {
                            v_set.insert(pb);
                        }
                    }
                }
            }
            assert_eq!(depths, ref_depths, "depths mismatch for count={count}");

            for (i, ref_set) in ref_sets.iter().enumerate() {
                let mut got: SmallVec<[BoundaryId; 2]> = arena
                    .get(GraphIdx(u32::try_from(i).expect("u32")))
                    .expect("vertex")
                    .required_boundaries
                    .clone();
                bounds.extend_vertex_required(i, &mut got);
                got.sort_unstable();
                let expected: Vec<BoundaryId> = ref_set.iter().copied().collect();
                assert_eq!(
                    got.as_slice(),
                    expected.as_slice(),
                    "boundary set mismatch at node {i} for count={count}"
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential wave-cascade parity test builds a 500-lock chain plus independent survivors and compares against fixed-point reference"
    )]
    fn assign_execution_waves_500_lock_cascade_matches_fixed_point_reference() {
        const CASCADE_LEN: usize = 500;
        const SURVIVORS: usize = 16;

        let usdc_eth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xA0));
        let usdc_base = AssetId::erc20(Chain::Base, Address::repeat_byte(0xB0));
        let mut arena = FlowDagArena::new();

        // Wave 0 source bridge (Ethereum -> Base) makes Base an inbound destination chain.
        let mut br = test_vertex(
            "src_bridge".to_owned(),
            FlowNodeKind::Bridge,
            Chain::EthereumMainnet,
        );
        br.sender = Address::repeat_byte(0x01);
        br.executor = Address::repeat_byte(0x01);
        br.payload = FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            asset_family: "USDC".to_owned(),
            asset_in: usdc_eth,
            asset_out: usdc_base,
            amount: 100_000,
            min_dest_amount: 99_000,
            amount_resolution: AmountResolution::Resolved,
            intermediate_yield: IntermediateYieldRequirement::None,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
        };
        let _ = arena.push_vertex(br).expect("push bridge");

        let mut config = FlowPlannerConfig::new(usdc_base);
        config.async_strategy = AsyncExecutionStrategy::ParallelPreAsync;

        // Build a 500-node cascading lock chain on Base:
        // - node 0 has `pre_async_safety = 0` so it defers in Round 0.
        // - node k (1..500) passes Round 0 initially, shares ResourceKey `k-1` with node `k-1`,
        //   and also holds ResourceKey `k` so demoting node `k-1` cascades to `k`!
        let make_sender = |tag: u32| -> Address {
            let mut bytes = [0u8; 20];
            bytes[16..20].copy_from_slice(&tag.to_be_bytes());
            bytes[0] = 0x55;
            Address::from(bytes)
        };
        for k in 0..CASCADE_LEN {
            let sender = make_sender(u32::try_from(k + 1).expect("u32"));
            let mut v = test_vertex(format!("cascade_{k}"), FlowNodeKind::Deposit, Chain::Base);
            v.sender = sender;
            v.executor = sender;
            v.pre_async_safety = if k == 0 {
                PreAsyncSafetyFlags::new(0)
            } else {
                PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS)
            };
            if k > 0 {
                v.resources.push(hpm_execution_ir::ResourceAccess {
                    key: ResourceKey::NonceDomain {
                        chain: Chain::Base,
                        sender: make_sender(u32::try_from(10_000 + k - 1).expect("u32")),
                    },
                    mode: AccessMode::Write,
                });
            }
            v.resources.push(hpm_execution_ir::ResourceAccess {
                key: ResourceKey::NonceDomain {
                    chain: Chain::Base,
                    sender: make_sender(u32::try_from(10_000 + k).expect("u32")),
                },
                mode: AccessMode::Write,
            });
            config
                .reserved_native_gas_wei
                .insert((Chain::Base, sender), 1_000_000_000_000_000);
            config.observed_balances.insert(
                (Chain::Base, sender, AssetId::native(Chain::Base)),
                10_000_000_000_000_000,
            );
            let _ = arena.push_vertex(v).expect("push cascade");
        }

        // Independent Wave-0 survivors with completely disjoint locks & senders must remain wave 0!
        let mut survivor_indices = Vec::new();
        for s in 0..SURVIVORS {
            let sender = make_sender(u32::try_from(50_000 + s).expect("u32"));
            let mut v = test_vertex(format!("surv_{s}"), FlowNodeKind::Deposit, Chain::Base);
            v.sender = sender;
            v.executor = sender;
            v.pre_async_safety =
                PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
            v.resources.push(hpm_execution_ir::ResourceAccess {
                key: ResourceKey::NonceDomain {
                    chain: Chain::Base,
                    sender,
                },
                mode: AccessMode::Write,
            });
            config
                .reserved_native_gas_wei
                .insert((Chain::Base, sender), 1_000_000_000_000_000);
            config.observed_balances.insert(
                (Chain::Base, sender, AssetId::native(Chain::Base)),
                10_000_000_000_000_000,
            );
            survivor_indices.push(arena.push_vertex(v).expect("push survivor"));
        }

        let topo = arena.topo_order_verified().expect("topo");
        let mut acc_fast = OptimizationAccumulator::default();
        let mut info_fast =
            collect_bridges_and_depths(&mut arena, &config, &topo, &mut acc_fast).expect("info");
        let waves_fast =
            assign_execution_waves(&arena, &config, &topo, &mut info_fast, &mut acc_fast);

        // Every cascade node (1..=CASCADE_LEN) must converge to wave 1, while every survivor stays wave 0.
        for k in 0..CASCADE_LEN {
            assert_eq!(
                waves_fast.get(1 + k).copied(),
                Some(1),
                "cascade node {k} must defer to wave 1 via lock propagation"
            );
        }
        for &s_idx in &survivor_indices {
            let si = usize::try_from(s_idx.0).expect("usize");
            assert_eq!(
                waves_fast.get(si).copied(),
                Some(0),
                "disjoint survivor {si} must remain admitted at wave 0"
            );
        }

        // Brute-force fixed-point reference check for exact wave parity.
        let mut ref_waves = vec![0u16; arena.node_count()];
        let cross_coupled = build_cross_chain_coupled_flags(&arena);
        loop {
            let ctx = build_pre_async_context(&arena, &ref_waves, &cross_coupled);
            let mut changed = false;
            for (i, slot) in ref_waves.iter_mut().enumerate().skip(1) {
                if *slot == 0 {
                    let v = arena
                        .get(GraphIdx(u32::try_from(i).expect("u32")))
                        .expect("v");
                    if !verify_pre_async_flags(v, 0, &config, &ctx).all_satisfied() {
                        *slot = 1;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        assert_eq!(
            waves_fast, ref_waves,
            "event-driven worklist must match fixed-point reference"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "Pass 5A-3 batch consolidation parity fixture exercises 50 groups x 4 legs + 1300 downstream vertices"
    )]
    fn pass5a3_batch_consolidation_50_groups_1500_vertices_deterministic_parity() {
        const GROUPS: usize = 50;
        const LEGS_PER_GROUP: usize = 4;
        const DOWNSTREAM_PER_GROUP: usize = 26;

        let usdc_eth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xA0));
        let usdc_base = AssetId::erc20(Chain::Base, Address::repeat_byte(0xB0));

        let build_arena = || -> FlowDagArena {
            let mut arena = FlowDagArena::new();
            let mut boundary_seq = 0u32;
            for g in 0..GROUPS {
                let mut sender_bytes = [0u8; 20];
                sender_bytes[0] = 0x33;
                sender_bytes[18..20]
                    .copy_from_slice(&u16::try_from(g + 1).expect("u16").to_be_bytes());
                let sender = Address::from(sender_bytes);

                let mut leg_nodes = Vec::with_capacity(LEGS_PER_GROUP);
                let mut leg_bounds = Vec::with_capacity(LEGS_PER_GROUP);
                for l in 0..LEGS_PER_GROUP {
                    let b_id = BoundaryId(boundary_seq);
                    boundary_seq = boundary_seq.saturating_add(1);
                    let mut v = test_vertex(
                        format!("g{g}_leg{l}"),
                        FlowNodeKind::Bridge,
                        Chain::EthereumMainnet,
                    );
                    v.sender = sender;
                    v.executor = sender;
                    v.produced_boundary = Some(b_id);
                    v.payload = FlowNodePayload::BridgeLeg {
                        protocol: ProtocolId::AcrossV3,
                        source_chain: Chain::EthereumMainnet,
                        dest_chain: Chain::Base,
                        asset_family: "USDC".to_owned(),
                        asset_in: usdc_eth,
                        asset_out: usdc_base,
                        amount: 10_000,
                        min_dest_amount: 9_900,
                        amount_resolution: AmountResolution::Resolved,
                        intermediate_yield: IntermediateYieldRequirement::Required,
                        expected_p50_secs: 30,
                        expected_p95_secs: 120,
                    };
                    leg_nodes.push(arena.push_vertex(v).expect("push leg"));
                    leg_bounds.push(b_id);
                }

                for d in 0..DOWNSTREAM_PER_GROUP {
                    let src_l = d % LEGS_PER_GROUP;
                    let mut v =
                        test_vertex(format!("g{g}_dst{d}"), FlowNodeKind::Deposit, Chain::Base);
                    v.sender = sender;
                    v.executor = sender;
                    let leg_bound = *leg_bounds.get(src_l).expect("leg bound");
                    let leg_node = *leg_nodes.get(src_l).expect("leg node");
                    v.availability = Availability::AfterReceipt(leg_bound);
                    v.required_boundaries.push(leg_bound);
                    let dst_idx = arena.push_vertex(v).expect("push dst");
                    arena
                        .push_edge(crate::dag::FlowGraphEdge {
                            from: leg_node,
                            to: dst_idx,
                            kind: DependencyKind::AsyncBridgeArrival,
                            asset: Some(usdc_base),
                            amount_raw: Some(9_900),
                            base_value_raw: None,
                        })
                        .expect("push edge");
                }
            }
            arena
        };

        let run_once = || {
            let mut arena = build_arena();
            let mut acc = OptimizationAccumulator::default();
            let cfg = FlowPlannerConfig::new(usdc_base);
            let _ = run_pass5_cross_chain(&mut arena, &cfg, &mut acc).expect("pass 5");
            (arena, acc)
        };

        let (arena1, acc1) = run_once();
        let (arena2, acc2) = run_once();

        assert_eq!(
            acc1.eliminated_bridges_count,
            u32::try_from(GROUPS * (LEGS_PER_GROUP - 1)).expect("u32"),
            "every group of 4 legs must consolidate 3 duplicates"
        );
        assert_eq!(
            acc1.async_boundaries.len(),
            GROUPS,
            "exactly one surviving AsyncBoundary per consolidated group"
        );
        // Every surviving boundary ID must appear cleanly on all remapped downstream vertices.
        let active_boundary_ids: BTreeSet<BoundaryId> = acc1
            .async_boundaries
            .iter()
            .map(|b| BoundaryId(b.boundary_id))
            .collect();
        for v in arena1.vertices() {
            if v.chain == Chain::Base && v.is_active() {
                assert!(
                    !v.required_boundaries.is_empty()
                        && v.required_boundaries
                            .iter()
                            .all(|b| active_boundary_ids.contains(b)),
                    "downstream vertex {} must reference only surviving consolidated boundaries",
                    v.label
                );
            }
        }
        // Determinism check across two fresh runs.
        assert_eq!(acc1.atomic_bundles, acc2.atomic_bundles);
        assert_eq!(acc1.async_boundaries, acc2.async_boundaries);
        assert_eq!(arena1.edges().len(), arena2.edges().len());
    }

    #[test]
    fn pass5b_400_bridges_400_dest_bundles_async_boundary_parity() {
        const COUNT: usize = 400;
        let usdc_eth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xA0));
        let usdc_base = AssetId::erc20(Chain::Base, Address::repeat_byte(0xB0));

        let mut arena = FlowDagArena::new();
        for i in 0..COUNT {
            let mut sender_bytes = [0u8; 20];
            sender_bytes[0] = 0x77;
            sender_bytes[18..20].copy_from_slice(&u16::try_from(i + 1).expect("u16").to_be_bytes());
            let sender = Address::from(sender_bytes);

            let mut br = test_vertex(
                format!("br_{i}"),
                FlowNodeKind::Bridge,
                Chain::EthereumMainnet,
            );
            br.sender = sender;
            br.executor = sender;
            br.payload = FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain: Chain::EthereumMainnet,
                dest_chain: Chain::Base,
                asset_family: "USDC".to_owned(),
                asset_in: usdc_eth,
                asset_out: usdc_base,
                amount: 50_000,
                min_dest_amount: 49_500,
                amount_resolution: AmountResolution::Resolved,
                intermediate_yield: IntermediateYieldRequirement::Required,
                expected_p50_secs: 30,
                expected_p95_secs: 120,
            };
            let br_idx = arena.push_vertex(br).expect("push br");

            let mut dst = test_vertex(format!("dst_{i}"), FlowNodeKind::Deposit, Chain::Base);
            dst.sender = sender;
            dst.executor = sender;
            let dst_idx = arena.push_vertex(dst).expect("push dst");

            arena
                .push_edge(crate::dag::FlowGraphEdge {
                    from: br_idx,
                    to: dst_idx,
                    kind: DependencyKind::AsyncBridgeArrival,
                    asset: Some(usdc_base),
                    amount_raw: Some(49_500),
                    base_value_raw: None,
                })
                .expect("push edge");
        }

        let cfg = FlowPlannerConfig::new(usdc_base);
        let mut acc = OptimizationAccumulator::default();
        let _ = run_pass5_cross_chain(&mut arena, &cfg, &mut acc).expect("pass5 400b/400d");

        assert_eq!(acc.async_boundaries.len(), COUNT);
        assert_eq!(acc.atomic_bundles.len(), COUNT * 2);

        // Verify every emitted AsyncBoundary matches brute-force linear bundle scan identically.
        for b in &acc.async_boundaries {
            let bid = BoundaryId(b.boundary_id);
            let expected: Vec<u32> = acc
                .atomic_bundles
                .iter()
                .filter(|bun| {
                    bun.required_boundaries.contains(&bid)
                        || (bun.chain == b.dest_chain && bun.wave >= b.to_wave)
                })
                .map(|bun| bun.bundle_id)
                .collect();
            assert_eq!(
                b.dependent_bundle_ids, expected,
                "dependent_bundle_ids mismatch for boundary {}",
                b.boundary_id
            );
        }
    }

    #[test]
    fn full_250_position_multi_chain_plan_deterministic_plan_id_and_waves() {
        let usdc_eth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xA0));
        let usdc_base = AssetId::erc20(Chain::Base, Address::repeat_byte(0xB0));

        let build_250_plan = || {
            let mut arena = FlowDagArena::new();
            for i in 0usize..250 {
                let sender = Address::repeat_byte(u8::try_from((i / 10) + 1).expect("u8"));
                let mut v = test_vertex(
                    format!("pos_op_{i}"),
                    if i % 10 == 0 {
                        FlowNodeKind::Bridge
                    } else {
                        FlowNodeKind::Deposit
                    },
                    if i % 10 == 0 {
                        Chain::EthereumMainnet
                    } else {
                        Chain::Base
                    },
                );
                v.sender = sender;
                v.executor = sender;
                if i % 10 == 0 {
                    v.payload = FlowNodePayload::BridgeLeg {
                        protocol: ProtocolId::AcrossV3,
                        source_chain: Chain::EthereumMainnet,
                        dest_chain: Chain::Base,
                        asset_family: "USDC".to_owned(),
                        asset_in: usdc_eth,
                        asset_out: usdc_base,
                        amount: 100_000,
                        min_dest_amount: 99_500,
                        amount_resolution: AmountResolution::Resolved,
                        intermediate_yield: IntermediateYieldRequirement::Required,
                        expected_p50_secs: 30,
                        expected_p95_secs: 120,
                    };
                }
                let idx = arena.push_vertex(v).expect("push");
                if i % 10 != 0 {
                    let bridge_owner = GraphIdx(u32::try_from((i / 10) * 10).expect("u32"));
                    arena
                        .push_edge(crate::dag::FlowGraphEdge {
                            from: bridge_owner,
                            to: idx,
                            kind: DependencyKind::AsyncBridgeArrival,
                            asset: Some(usdc_base),
                            amount_raw: Some(10_000),
                            base_value_raw: None,
                        })
                        .expect("edge");
                }
            }
            let cfg = FlowPlannerConfig::new(usdc_base);
            crate::FlowPlanner::new(cfg)
                .plan(arena, Vec::new())
                .expect("plan")
        };

        let p1 = build_250_plan();
        let p2 = build_250_plan();
        assert_eq!(p1.response.plan_id, p2.response.plan_id);
        assert_eq!(
            p1.response.dag.atomic_bundles,
            p2.response.dag.atomic_bundles
        );
        assert_eq!(
            p1.response.dag.async_boundaries,
            p2.response.dag.async_boundaries
        );
        assert!(
            p1.response.dag.async_boundaries.len() >= 20,
            "expected cross-chain async boundaries"
        );
    }

    #[test]
    fn bidirectional_shared_write_preserves_independent_legs() {
        let eth = AssetId::erc20(Chain::EthereumMainnet, test_token(1));
        let base = AssetId::erc20(Chain::Base, test_token(2));
        let owner = test_token(3);
        let cfg = FlowPlannerConfig::new(base);
        for (input, output) in [(eth, base), (base, eth)] {
            let mut arena = FlowDagArena::new();
            let gate = arena
                .push_vertex(make_test_node_vertex(
                    String::from("deposit"),
                    FlowNodeKind::Deposit,
                    output.chain,
                    owner,
                ))
                .expect("gate");
            for i in 0..10 {
                let (from, to) = if i < 5 {
                    (input, output)
                } else {
                    (output, input)
                };
                let leg = arena
                    .push_vertex(make_test_bridge_vertex(
                        format!("leg_{i}"),
                        None,
                        owner,
                        "vault",
                        owner,
                        owner,
                        from.chain,
                        to.chain,
                        from,
                        to,
                        if i == 3 { 999 } else { 1000 },
                        990,
                        AmountResolution::Resolved,
                        IntermediateYieldRequirement::None,
                    ))
                    .expect("bridge");
                match i {
                    0..=2 => push_test_edge(&mut arena, leg, gate),
                    // Identical adjacency, but only the second independent leg
                    // can cancel. A fee refusal cannot stand in for a path.
                    3 | 4 => {}
                    _ => push_test_edge(&mut arena, gate, leg),
                }
            }
            assert_pass5_matches_reference("shared write and independent legs", &arena, &cfg);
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

    /// Verbatim `origin/main` owned `BridgeInfo` for the independent O(B^2) differential oracle.
    struct RefBridgeInfo {
        source_chain: Chain,
        dest_chain: Chain,
        asset_in: AssetId,
        asset_out: AssetId,
        amount: u128,
        min_dest_amount: u128,
        sender: Address,
        executor: Address,
        entitlement_count: usize,
        position_id: PositionId,
    }

    fn extract_bridge_info_reference(arena: &FlowDagArena, idx: GraphIdx) -> Option<RefBridgeInfo> {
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
        let position_id = node
            .position_id
            .clone()
            .or_else(|| PositionId::new(format!("bridge_{}", idx.0)).ok())?;
        Some(RefBridgeInfo {
            source_chain: *source_chain,
            dest_chain: *dest_chain,
            asset_in: *asset_in,
            asset_out: *asset_out,
            amount: *amount,
            min_dest_amount: *min_dest_amount,
            sender: node.sender,
            executor: node.executor,
            entitlement_count: node.entitlements.len(),
            position_id,
        })
    }

    fn bridge_pair_is_cancellable_reference(a: &RefBridgeInfo, b: &RefBridgeInfo) -> bool {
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

    fn bridge_residual_floor_reference(leg: &RefBridgeInfo, remaining: u128) -> Option<u128> {
        if remaining == 0 {
            return Some(0);
        }
        let fee = leg.amount.checked_sub(leg.min_dest_amount)?;
        remaining.checked_sub(fee).filter(|&floor| floor > 0)
    }

    fn try_cancel_bridge_pair_reference(
        arena: &mut FlowDagArena,
        idx_a: GraphIdx,
        idx_b: GraphIdx,
        leg_a: &RefBridgeInfo,
        leg_b: &RefBridgeInfo,
        acc: &mut OptimizationAccumulator,
    ) -> Result<Option<u128>, FlowGraphError> {
        let net_res = net_opposing_flows(leg_a.amount, leg_b.amount);
        if net_res.netted == 0 {
            return Ok(None);
        }
        let rem_a = net_res.remaining_supply;
        let rem_b = net_res.remaining_demand;
        let (Some(residual_floor_a), Some(residual_floor_b)) = (
            bridge_residual_floor_reference(leg_a, rem_a),
            bridge_residual_floor_reference(leg_b, rem_b),
        ) else {
            return Ok(None);
        };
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
        update_bridge_residual(arena, idx_a, rem_a, residual_floor_a, acc);
        update_bridge_residual(arena, idx_b, rem_b, residual_floor_b, acc);
        Ok(Some(net_res.netted))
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
                let Some(leg1) = extract_bridge_info_reference(arena, b1) else {
                    continue;
                };
                let Some(leg2) = extract_bridge_info_reference(arena, b2) else {
                    continue;
                };
                if !bridge_pair_is_cancellable_reference(&leg1, &leg2)
                    || !scratch.has_path(&out_adj, b1_i, b2_i)
                    || scratch.has_intervening_write(arena, &out_adj, &in_adj, b1_i, b2_i)
                {
                    continue;
                }
                let _ = try_cancel_bridge_pair_reference(arena, b1, b2, &leg1, &leg2, acc)?;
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
                    let Some(f_info) = extract_bridge_info_reference(arena, f_idx) else {
                        continue;
                    };
                    let Some(r_info) = extract_bridge_info_reference(arena, r_idx) else {
                        continue;
                    };
                    if !bridge_pair_is_cancellable_reference(&f_info, &r_info) {
                        continue;
                    }
                    if let Some(netted) = try_cancel_bridge_pair_reference(
                        arena, f_idx, r_idx, &f_info, &r_info, acc,
                    )? {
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

    fn pass5_output_blake3_digest(
        topo: &[GraphIdx],
        acc: &OptimizationAccumulator,
        arena: &FlowDagArena,
    ) -> B256 {
        let mut w = CanonicalWriter::new("hpm.flow.pass5.diff_oracle.v1");
        w.write_len(topo.len());
        for &idx in topo {
            w.write_u32(idx.0);
        }
        w.write_u32(acc.eliminated_bridges_count);
        w.write_u64(acc.estimated_gas_saved_units);
        w.write_bytes(&serde_json::to_vec(&acc.diagnostics).expect("serialize diagnostics"));
        w.write_bytes(
            &serde_json::to_vec(&acc.rewrite_witnesses).expect("serialize rewrite_witnesses"),
        );
        w.write_bytes(&serde_json::to_vec(&acc.netted_flows).expect("serialize netted_flows"));
        w.write_bytes(&serde_json::to_vec(&acc.atomic_bundles).expect("serialize atomic_bundles"));
        w.write_bytes(
            &serde_json::to_vec(&acc.planned_bundles).expect("serialize planned_bundles"),
        );
        w.write_bytes(
            &serde_json::to_vec(&acc.async_boundaries).expect("serialize async_boundaries"),
        );
        w.write_bytes(
            &serde_json::to_vec(&acc.pre_async_decisions).expect("serialize pre_async_decisions"),
        );
        w.write_len(arena.vertices().len());
        for v in arena.vertices() {
            w.write_u32(v.idx.0);
            w.write_bytes(&serde_json::to_vec(&v.state).expect("serialize state"));
            w.write_u16(v.wave);
            w.write_u8(u8::from(v.produced_boundary.is_some()));
            if let Some(pb) = v.produced_boundary {
                w.write_u32(pb.0);
            }
            w.write_len(v.required_boundaries.len());
            for &rb in &v.required_boundaries {
                w.write_u32(rb.0);
            }
            w.write_bytes(&serde_json::to_vec(&v.availability).expect("serialize availability"));
            if let FlowNodePayload::BridgeLeg {
                amount,
                min_dest_amount,
                ..
            } = v.payload
            {
                w.write_u8(1);
                w.write_u128(amount);
                w.write_u128(min_dest_amount);
            } else {
                w.write_u8(0);
            }
        }
        w.write_len(arena.edges().len());
        for e in arena.edges() {
            w.write_u32(e.from.0);
            w.write_u32(e.to.0);
            w.write_bytes(&serde_json::to_vec(&e.kind).expect("serialize edge kind"));
        }
        w.finalize()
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

        let opt_digest = pass5_output_blake3_digest(&opt_topo, &opt_acc, &opt_arena);
        let ref_digest = pass5_output_blake3_digest(&ref_topo, &ref_acc, &ref_arena);
        assert_eq!(
            opt_digest, ref_digest,
            "{label}: canonical BLAKE3 digest must match reference verbatim"
        );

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
    fn bidirectional_residual_floor_extremes_match_pairwise_proofs() {
        let eth = AssetId::erc20(Chain::EthereumMainnet, test_token(1));
        let base = AssetId::erc20(Chain::Base, test_token(2));
        let owner = test_token(3);
        let cfg = FlowPlannerConfig::new(base);
        for (input, output) in [(eth, base), (base, eth)] {
            // 990 leaves exactly the fee. 989 permits a positive residual,
            // and 1000 can cancel an entire leg even with a nonzero fee.
            for last in [990, 989, 999, 1000] {
                let mut arena = FlowDagArena::new();
                let mut larger = Vec::new();
                let mut smaller = Vec::new();
                for (from, to, amount, floor) in [
                    (input, output, 1001, 987),
                    (input, output, 1000, 990),
                    (output, input, 992, 980),
                    (output, input, last, 980),
                ] {
                    let idx = arena
                        .push_vertex(make_test_bridge_vertex(
                            format!("bridge_{}", arena.node_count()),
                            None,
                            owner,
                            "vault",
                            owner,
                            owner,
                            from.chain,
                            to.chain,
                            from,
                            to,
                            amount,
                            floor,
                            AmountResolution::Resolved,
                            IntermediateYieldRequirement::None,
                        ))
                        .expect("bridge");
                    if from == input {
                        larger.push(idx);
                    } else {
                        smaller.push(idx);
                    }
                }
                assert_eq!(
                    all_residuals_blocked(&arena, &larger, &smaller),
                    (990..1000).contains(&last)
                );
                assert_pass5_matches_reference("fixed residual fee", &arena, &cfg);
            }
        }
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

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "combined multi-word boundary + round-trip/bidirectional bridge PlanId differential parity fixture"
    )]
    fn combined_round_trip_and_multiword_boundaries_plan_id_differential_parity() {
        let owner = Address::repeat_byte(0x11);
        let exec = Address::repeat_byte(0x33);
        let eth_weth = AssetId::erc20(Chain::EthereumMainnet, test_token(1));
        let base_weth = AssetId::erc20(Chain::Base, test_token(1));
        let base_usdc = AssetId::erc20(Chain::Base, test_token(2));
        let cfg = FlowPlannerConfig::new(base_usdc);

        let mut arena = FlowDagArena::new();

        // 1. 70 distinct-asset surviving bridges (forces NodeBoundaries::MultiWord > 64)
        //    plus downstream Base deposits joined onto a common sink.
        let sink = arena
            .push_vertex(make_test_node_vertex(
                "combined_sink".to_owned(),
                FlowNodeKind::Deposit,
                Chain::Base,
                owner,
            ))
            .expect("push sink");
        for k in 0u32..70 {
            let mut sender_bytes = [0u8; 20];
            sender_bytes[0] = 0x44;
            sender_bytes[16..20].copy_from_slice(&(k + 1).to_be_bytes());
            let sender = Address::from(sender_bytes);
            let a_in = AssetId::erc20(Chain::EthereumMainnet, test_token(100 + k));
            let a_out = AssetId::erc20(Chain::Base, test_token(100 + k));
            let br = arena
                .push_vertex(make_test_bridge_vertex(
                    format!("mw_br_{k}"),
                    Some(&format!("mw_pos_{k}")),
                    owner,
                    "treasury",
                    sender,
                    sender,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    a_in,
                    a_out,
                    10_000,
                    9_900,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::Required,
                ))
                .expect("push mw bridge");
            arena
                .push_edge(crate::dag::FlowGraphEdge {
                    from: br,
                    to: sink,
                    kind: DependencyKind::AsyncBridgeArrival,
                    asset: Some(a_out),
                    amount_raw: Some(9_900),
                    base_value_raw: None,
                })
                .expect("push mw edge");
        }

        // 2. 12 reciprocal round-trip bridge pairs + 6 independent bidirectional pairs.
        for k in 0u32..12 {
            let fwd = arena
                .push_vertex(make_test_bridge_vertex(
                    format!("rt_fwd_{k}"),
                    Some(&format!("rt_f_{k}")),
                    owner,
                    "scope_rt",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    25_000,
                    24_900,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push rt fwd");
            let rev = arena
                .push_vertex(make_test_bridge_vertex(
                    format!("rt_rev_{k}"),
                    Some(&format!("rt_r_{k}")),
                    owner,
                    "scope_rt",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    25_000,
                    24_900,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push rt rev");
            push_test_edge(&mut arena, fwd, rev);
        }
        for k in 0u32..6 {
            let _ = arena
                .push_vertex(make_test_bridge_vertex(
                    format!("bi_fwd_{k}"),
                    Some(&format!("bi_f_{k}")),
                    owner,
                    "scope_bi",
                    owner,
                    exec,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    eth_weth,
                    base_weth,
                    15_000,
                    14_900,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push bi fwd");
            let _ = arena
                .push_vertex(make_test_bridge_vertex(
                    format!("bi_rev_{k}"),
                    Some(&format!("bi_r_{k}")),
                    owner,
                    "scope_bi",
                    owner,
                    exec,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    base_weth,
                    eth_weth,
                    15_000,
                    14_900,
                    AmountResolution::Resolved,
                    IntermediateYieldRequirement::None,
                ))
                .expect("push bi rev");
        }

        // Exact Pass 5 differential parity against quadratic reference.
        assert_pass5_matches_reference("combined_rt_bidir_multiword", &arena, &cfg);

        // End-to-end FlowPlanner::plan exact PlanId determinism + surviving 70 boundaries.
        let p1 = crate::FlowPlanner::new(cfg.clone())
            .plan(arena.clone(), Vec::new())
            .expect("plan 1");
        let p2 = crate::FlowPlanner::new(cfg)
            .plan(arena, Vec::new())
            .expect("plan 2");
        assert_eq!(p1.response.plan_id, p2.response.plan_id);
        assert_eq!(p1.response.dag.async_boundaries.len(), 70);
        assert_eq!(
            p1.response.optimization_summary.eliminated_bridges_count,
            36
        );
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        const fn new(seed: u64) -> Self {
            Self(seed ^ 0x9E37_79B9_7F4A_7C15)
        }

        const fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            if bound <= 1 {
                return 0;
            }
            let bound_u64 = u64::try_from(bound).unwrap_or(u64::MAX);
            usize::try_from(self.next_u64() % bound_u64).unwrap_or(0)
        }

        fn pick<T: Copy>(&mut self, slice: &[T]) -> T {
            let idx = self.next_usize(slice.len());
            slice.get(idx).copied().expect("non-empty slice")
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "600-seed randomized differential oracle exercising all Pass 5 round-trip, bidirectional, fee, custody, and ordering edge cases"
    )]
    fn randomized_600_multichain_bridge_dags_exact_blake3_and_structural_parity() {
        let chains = [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::ArbitrumOne,
            Chain::Optimism,
        ];
        let owners = [Address::repeat_byte(0x11), Address::repeat_byte(0x22)];
        let executors = [Address::repeat_byte(0x33), Address::repeat_byte(0x44)];
        let protocols = [
            ProtocolId::AcrossV3,
            ProtocolId::CctpV2,
            ProtocolId::StargateV2,
        ];
        let base_usdc = AssetId::erc20(Chain::Base, test_token(1));

        let mut total_round_trip_witnesses: usize = 0;
        let mut total_bidirectional_flows: usize = 0;
        let mut total_partial_cancellations: usize = 0;
        let mut total_reverse_idx_cancellations: usize = 0;
        let mut total_synthetic_position_witnesses: usize = 0;
        let mut total_surviving_bridges: usize = 0;

        for seed in 0u64..600 {
            let mut rng =
                SplitMix64::new(seed.wrapping_mul(0xD1B5_4A32_D192_ED03).wrapping_add(17));
            let mode = seed % 6;
            let node_count = 6 + rng.next_usize(19); // 6..=24 vertices

            // Pick a small active chain/token subspace per seed to drive high reciprocal collision rates.
            let active_chains = 2 + rng.next_usize(3); // 2..=4 chains
            let token_pool = 1 + rng.next_usize(2); // 1..=2 token families

            // Build vertex specifications first, then shuffle topological rank vs GraphIdx order
            // so DAG edges go BOTH forward (u < v) and backward (u > v) in GraphIdx order.
            let mut topo_perm: Vec<usize> = (0..node_count).collect();
            for i in (1..node_count).rev() {
                let j = rng.next_usize(i + 1);
                topo_perm.swap(i, j);
            }
            let mut rank_of = vec![0usize; node_count];
            for (rank, &node) in topo_perm.iter().enumerate() {
                if let Some(slot) = rank_of.get_mut(node) {
                    *slot = rank;
                }
            }

            let mut arena = FlowDagArena::with_capacity(node_count, node_count * 2);
            let mut preassigned_boundaries: Vec<BoundaryId> = Vec::new();

            for i in 0..node_count {
                let is_non_bridge = mode != 3 && rng.next_usize(100) < 22;
                let owner = rng.pick(&owners);
                let sender = if rng.next_usize(100) < 85 {
                    owner
                } else {
                    rng.pick(&owners)
                };
                let executor = if rng.next_usize(100) < 85 {
                    executors[0]
                } else {
                    executors[1]
                };

                let active_chain_slice =
                    chains.get(..active_chains).expect("active_chains in range");

                if is_non_bridge {
                    let chain = rng.pick(active_chain_slice);
                    let kind = match rng.next_usize(3) {
                        0 => FlowNodeKind::CompilePure,
                        1 => FlowNodeKind::Deposit,
                        _ => FlowNodeKind::ConvexSwap,
                    };
                    let mut v = make_test_node_vertex(format!("n_{seed}_{i}"), kind, chain, owner);
                    v.sender = sender;
                    v.executor = executor;
                    if rng.next_usize(100) < 12 {
                        v.state = NodeStateDto::OptimizedAway;
                    }
                    if let Some(&b_id) = preassigned_boundaries.last()
                        && rng.next_usize(100) < 35
                    {
                        v.required_boundaries.push(b_id);
                        v.availability = Availability::AfterReceipt(b_id);
                    }
                    let _ = arena.push_vertex(v).expect("push non-bridge");
                    continue;
                }

                // Choose (src, dst) pair: mode 1 forces alternating A->B / B->A along topo rank,
                // mode 2 injects degenerate same-chain same-asset legs, others pick randomly.
                let (src_chain, dst_chain, tok_seed) = if mode == 1 {
                    let r = rank_of.get(i).copied().unwrap_or(0);
                    if r % 2 == 0 {
                        (chains[0], chains[1], 1u32)
                    } else {
                        (chains[1], chains[0], 1u32)
                    }
                } else if mode == 2 && rng.next_usize(100) < 40 {
                    let c = rng.pick(active_chain_slice);
                    (c, c, 1u32)
                } else {
                    let s_i = rng.next_usize(active_chains);
                    let d_i = if rng.next_usize(100) < 92 {
                        (s_i + 1 + rng.next_usize(active_chains.saturating_sub(1).max(1)))
                            % active_chains
                    } else {
                        s_i
                    };
                    let tok = u32::try_from(1 + rng.next_usize(token_pool)).unwrap_or(1);
                    let s_chain = active_chain_slice.get(s_i).copied().expect("s_i in range");
                    let d_chain = active_chain_slice.get(d_i).copied().expect("d_i in range");
                    (s_chain, d_chain, tok)
                };

                let asset_in = AssetId::erc20(src_chain, test_token(tok_seed));
                let asset_out = AssetId::erc20(dst_chain, test_token(tok_seed));

                let (amount, min_dest_amount, resolution) = match rng.next_usize(12) {
                    0 => (0u128, 0u128, AmountResolution::Unresolved),
                    1 => (100u128, 100u128, AmountResolution::Resolved), // exact equal zero-fee
                    2 => (100u128, 0u128, AmountResolution::Resolved),   // zero floor (full-only)
                    3 => (100u128, 105u128, AmountResolution::Resolved), // invalid floor > amount
                    4 => (120u128, 80u128, AmountResolution::Resolved),  // large fee refusal edge
                    5 => (200u128, 198u128, AmountResolution::Resolved),
                    6 => (150u128, 148u128, AmountResolution::Resolved),
                    7 => (80u128, 79u128, AmountResolution::Resolved),
                    _ => {
                        let amt =
                            50u128 + u128::from(u32::try_from(rng.next_usize(6) * 25).unwrap_or(0));
                        let fee = u128::from(u32::try_from(rng.next_usize(6)).unwrap_or(0));
                        (amt, amt.saturating_sub(fee), AmountResolution::Resolved)
                    }
                };

                let intermediate_yield = if rng.next_usize(100) < 8 {
                    IntermediateYieldRequirement::Required
                } else {
                    IntermediateYieldRequirement::None
                };

                let pos_name = format!("p_{seed}_{i}");
                let pos_opt = if rng.next_usize(100) < 25 {
                    None
                } else {
                    Some(pos_name.as_str())
                };
                let scope_pick = rng.next_usize(5);
                let scope = match scope_pick {
                    0..=2 => "treasury",
                    3 => "",
                    _ => "vault_b",
                };

                let mut v = make_test_bridge_vertex(
                    format!("b_{seed}_{i}"),
                    pos_opt,
                    owner,
                    scope,
                    sender,
                    executor,
                    src_chain,
                    dst_chain,
                    asset_in,
                    asset_out,
                    amount,
                    min_dest_amount,
                    resolution,
                    intermediate_yield,
                );
                if let FlowNodePayload::BridgeLeg { protocol, .. } = &mut v.payload {
                    *protocol = rng.pick(&protocols);
                }
                // Exercise `custody: None` matching `Some(CustodyDomain { owner: sender, scope_tag: "" })`.
                if scope_pick == 3 && rng.next_usize(2) == 0 {
                    v.custody = None;
                }
                if rng.next_usize(100) < 6 {
                    v.makina_lock = MakinaLockStatus::LockedInApprovedLeaf;
                }
                if rng.next_usize(100) < 6 {
                    v.entitlements
                        .push(hpm_execution_ir::EntitlementEffect::Acquire {
                            custody_root: B256::repeat_byte(0xAA),
                            asset: asset_out,
                            standard: hpm_domain::ReceiptStandard::Erc20Fungible,
                        });
                }
                if rng.next_usize(100) < 20 {
                    let b_id = BoundaryId(u32::try_from(i * 3 + 1).unwrap_or(1));
                    v.produced_boundary = Some(b_id);
                    preassigned_boundaries.push(b_id);
                }
                let _ = arena.push_vertex(v).expect("push bridge");
            }

            // Add DAG edges respecting `topo_perm` (acyclic by construction, mixed u<v and u>v).
            if mode == 1 {
                // Explicit alternating chain A->B->A->B plus optional skip edges (diamonds).
                for r in 0..node_count.saturating_sub(1) {
                    let from_u = topo_perm.get(r).copied().expect("r in range");
                    let to_u = topo_perm.get(r + 1).copied().expect("r+1 in range");
                    let from = GraphIdx(u32::try_from(from_u).expect("fits"));
                    let to = GraphIdx(u32::try_from(to_u).expect("fits"));
                    push_test_edge(&mut arena, from, to);
                    if let Some(&skip_u) = topo_perm.get(r + 2)
                        && rng.next_usize(100) < 35
                    {
                        let skip = GraphIdx(u32::try_from(skip_u).expect("fits"));
                        push_test_edge(&mut arena, from, skip);
                    }
                }
            } else {
                let edge_prob = match mode {
                    3 => 15usize, // sparse -> heavy concurrent bidirectional + duplicate consolidation
                    4 => 45usize, // dense diamonds + multi-hop chains
                    _ => 28usize,
                };
                for (r1, &src_node) in topo_perm.iter().enumerate() {
                    let from = GraphIdx(u32::try_from(src_node).expect("fits"));
                    for &dst_node in topo_perm.iter().skip(r1 + 1) {
                        if rng.next_usize(100) < edge_prob {
                            let to = GraphIdx(u32::try_from(dst_node).expect("fits"));
                            push_test_edge(&mut arena, from, to);
                        }
                    }
                }
            }

            let mut cfg = FlowPlannerConfig::new(base_usdc);
            if seed % 2 == 1 {
                cfg.async_strategy = AsyncExecutionStrategy::SequentialSourceFirst;
            }

            let mut opt_arena = arena.clone();
            let mut opt_acc = OptimizationAccumulator::default();
            let opt_topo = run_pass5_cross_chain(&mut opt_arena, &cfg, &mut opt_acc)
                .expect("optimized Pass 5 succeeds on randomized DAG");

            let mut ref_arena = arena;
            let mut ref_acc = OptimizationAccumulator::default();
            let ref_topo = run_pass5_reference(&mut ref_arena, &cfg, &mut ref_acc)
                .expect("reference Pass 5 succeeds on randomized DAG");

            let opt_digest = pass5_output_blake3_digest(&opt_topo, &opt_acc, &opt_arena);
            let ref_digest = pass5_output_blake3_digest(&ref_topo, &ref_acc, &ref_arena);
            assert_eq!(
                opt_digest, ref_digest,
                "seed {seed} (mode {mode}): BLAKE3 digest mismatch vs naive O(B^2) reference"
            );
            assert_eq!(opt_topo, ref_topo, "seed {seed}: topo mismatch");
            assert_eq!(opt_acc, ref_acc, "seed {seed}: accumulator mismatch");
            assert_eq!(opt_arena, ref_arena, "seed {seed}: arena mismatch");

            // Track coverage across all Pass 5 cancellation & guardrail branches.
            total_bidirectional_flows =
                total_bidirectional_flows.saturating_add(opt_acc.netted_flows.len());
            let bidir_witnesses = opt_acc.netted_flows.len().saturating_mul(2);
            total_round_trip_witnesses = total_round_trip_witnesses.saturating_add(
                opt_acc
                    .rewrite_witnesses
                    .len()
                    .saturating_sub(bidir_witnesses),
            );
            for w in &opt_acc.rewrite_witnesses {
                if w.after_supplier_amount > 0 || w.after_consumer_amount > 0 {
                    total_partial_cancellations = total_partial_cancellations.saturating_add(1);
                }
                if w.supplier_node.0 > w.consumer_node.0 {
                    total_reverse_idx_cancellations =
                        total_reverse_idx_cancellations.saturating_add(1);
                }
                if w.supplier_position.as_str().starts_with("bridge_")
                    || w.consumer_position.as_str().starts_with("bridge_")
                {
                    total_synthetic_position_witnesses =
                        total_synthetic_position_witnesses.saturating_add(1);
                }
            }
            total_surviving_bridges =
                total_surviving_bridges.saturating_add(opt_acc.async_boundaries.len());
        }

        assert!(
            total_round_trip_witnesses > 50,
            "fuzz suite must thoroughly exercise round-trip cancellations (got {total_round_trip_witnesses})"
        );
        assert!(
            total_bidirectional_flows > 50,
            "fuzz suite must thoroughly exercise bidirectional cancellations (got {total_bidirectional_flows})"
        );
        assert!(
            total_partial_cancellations > 50,
            "fuzz suite must thoroughly exercise partial cancellations (got {total_partial_cancellations})"
        );
        assert!(
            total_reverse_idx_cancellations > 50,
            "fuzz suite must thoroughly exercise reverse GraphIdx order cancellations (got {total_reverse_idx_cancellations})"
        );
        assert!(
            total_synthetic_position_witnesses > 20,
            "fuzz suite must thoroughly exercise synthetic None position_id fallback (got {total_synthetic_position_witnesses})"
        );
        assert!(
            total_surviving_bridges > 100,
            "fuzz suite must exercise surviving boundaries alongside cancellations (got {total_surviving_bridges})"
        );
    }

    #[test]
    fn intervening_write_tracker_matches_naive_oracle_on_dags_and_cycles() {
        let mut rng_state: u64 = 0x5EED_5A11_C0DE_1234;
        let mut next_u64 = || -> u64 {
            rng_state = rng_state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            rng_state
        };

        // Test 120 random graphs: first 60 DAGs, next 60 arbitrary directed graphs WITH cycles
        // (including `b1 -> b2 -> b1 -> b2` pure cycles and multi-writer convergence).
        for case in 0u32..120 {
            let allow_cycles = case >= 60;
            let n = 12usize;
            let mut arena = FlowDagArena::new();
            for i in 0..n {
                let kind = if (next_u64() % 3) == 0 {
                    FlowNodeKind::CompilePure
                } else {
                    FlowNodeKind::Deposit
                };
                let state = if (next_u64() % 5) == 0 {
                    NodeStateDto::OptimizedAway
                } else {
                    NodeStateDto::Ready
                };
                let _ = arena.push_vertex(crate::dag::FlowVertex {
                    idx: GraphIdx(0),
                    label: format!("n_{i}"),
                    kind,
                    chain: Chain::Base,
                    position_id: None,
                    pool_id: None,
                    target: ExecutionTarget::Weiroll,
                    sender: Address::ZERO,
                    executor: Address::ZERO,
                    wave: 0,
                    batch_id: None,
                    bundle_id: None,
                    produced_boundary: None,
                    required_boundaries: SmallVec::new(),
                    stage: hpm_domain::Stage::Transaction,
                    availability: Availability::Const,
                    state,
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
                });
            }
            for u in 0..n {
                for v in 0..n {
                    if u == v || (!allow_cycles && v <= u) {
                        continue;
                    }
                    if (next_u64() % 5) == 0 {
                        let _ = arena.push_edge(crate::dag::FlowGraphEdge {
                            from: GraphIdx(u32::try_from(u).expect("u32")),
                            to: GraphIdx(u32::try_from(v).expect("u32")),
                            kind: DependencyKind::TokenFlow,
                            asset: None,
                            amount_raw: None,
                            base_value_raw: None,
                        });
                    }
                }
            }

            let out_adj = arena.build_out_adjacency();
            let in_adj = arena.build_in_adjacency();
            let mut oracle = ReachabilityScratch::with_nodes(n);
            let mut bfs = RoundTripBfsScratch::with_nodes(n);
            let mut tracker = InterveningWriteTracker::with_nodes(n);
            let tag = NonZeroU32::new(1).expect("nz");
            let buckets = vec![Some(tag); n];

            for b1_i in 0..n {
                bfs.collect_reachable_targets(&arena, &out_adj, &buckets, b1_i, tag);
                tracker.compute(&arena, &out_adj, &bfs.reachable_writes);
                for &b2 in &bfs.targets {
                    let b2_i = usize::try_from(b2.0).expect("usize");
                    let want = oracle.has_intervening_write(&arena, &out_adj, &in_adj, b1_i, b2_i);
                    let got_multi = tracker.has_intervening_write(b2_i);
                    assert_eq!(
                        got_multi, want,
                        "case={case} allow_cycles={allow_cycles} b1={b1_i} b2={b2_i}: multi-target tracker mismatch"
                    );
                    let got_single =
                        bfs.has_intervening_write_single(&arena, &in_adj, &mut tracker, b1_i, b2_i);
                    assert_eq!(
                        got_single, want,
                        "case={case} allow_cycles={allow_cycles} b1={b1_i} b2={b2_i}: single-target check mismatch"
                    );
                    // Recompute multi-target tracker because single-target check shares its epoch array.
                    tracker.compute(&arena, &out_adj, &bfs.reachable_writes);
                }
            }
        }
    }

    #[test]
    fn bundle_dag_builder_levels_match_naive_reachability_and_hub_dedup() {
        let mut rng_state: u64 = 0xB00D_1E55_CAFE_9999;
        let mut next_usize = |bound: usize| -> usize {
            rng_state = rng_state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from((rng_state >> 17) % u64::try_from(bound.max(1)).unwrap_or(1))
                .unwrap_or(0)
        };

        for trial in 0..40 {
            let mut builder = BundleDagBuilder::new();
            let mut oracle_scratch = ReachabilityScratch::default();
            let mut bundle_count: u32 = 0;

            // Exercise hub threshold (> 32 edges from bundle 0) plus deep level cascades.
            let steps = if trial == 0 { 96 } else { 48 };
            for step in 0..steps {
                let mut preds: Vec<u32> = Vec::new();
                if bundle_count > 0 {
                    let pred_n = if trial == 0 && step < 45 {
                        1
                    } else {
                        next_usize(4)
                    };
                    for _ in 0..pred_n {
                        let p = if trial == 0 && step < 45 {
                            0
                        } else {
                            u32::try_from(next_usize(usize::try_from(bundle_count).unwrap_or(1)))
                                .unwrap_or(0)
                        };
                        if !preds.contains(&p) {
                            preds.push(p);
                        }
                    }
                }

                let try_existing =
                    bundle_count > 0 && (trial > 0 || step >= 45) && next_usize(3) != 0;
                if try_existing {
                    let cand =
                        u32::try_from(next_usize(usize::try_from(bundle_count).unwrap_or(1)))
                            .unwrap_or(0);
                    let want_cycle = oracle_scratch.can_reach_any_other(
                        &builder.out_adj,
                        usize::try_from(cand).unwrap_or(0),
                        &preds,
                    );
                    let got_cycle = builder.would_merge_cycle(cand, &preds);
                    assert_eq!(
                        got_cycle, want_cycle,
                        "trial={trial} step={step} cand={cand} preds={preds:?}: cycle check mismatch"
                    );
                    if got_cycle {
                        builder.push_bundle();
                        let new_id = bundle_count;
                        bundle_count = bundle_count.saturating_add(1);
                        builder
                            .link_predecessors(new_id, &preds, BundlePlacement::Fresh)
                            .expect("fresh link succeeds");
                    } else {
                        builder
                            .link_predecessors(cand, &preds, BundlePlacement::Existing)
                            .expect("existing link succeeds");
                    }
                } else {
                    builder.push_bundle();
                    let new_id = bundle_count;
                    bundle_count = bundle_count.saturating_add(1);
                    builder
                        .link_predecessors(new_id, &preds, BundlePlacement::Fresh)
                        .expect("fresh link succeeds");
                }

                // Invariant: strict topological level monotonicity and duplicate-free adjacency
                // across EVERY edge in `out_adj`.
                for (u, nbrs) in builder.out_adj.iter().enumerate() {
                    let u_lvl = builder.levels.get(u).copied().unwrap_or(0);
                    let unique: HashSet<usize> = nbrs.iter().copied().collect();
                    assert_eq!(
                        unique.len(),
                        nbrs.len(),
                        "trial={trial} step={step}: duplicate edge in out_adj[{u}]"
                    );
                    for &v in nbrs {
                        let v_lvl = builder.levels.get(v).copied().unwrap_or(0);
                        assert!(
                            u_lvl < v_lvl,
                            "trial={trial} step={step}: violated strict level invariant {u}({u_lvl}) -> {v}({v_lvl})"
                        );
                    }
                }
            }
            verify_contracted_bundle_dag_acyclic(&builder.out_adj).expect("bundle DAG acyclic");
        }
    }

    #[test]
    fn clear_boundaries_batch_matches_sequential_clear_across_all_sizes() {
        for cleared_count in [0usize, 1, 2, 5, 8, 9, 24] {
            let mut base_arena = FlowDagArena::new();
            for v_idx in 0u32..40 {
                let mut reqs = SmallVec::new();
                for k in 0u32..4 {
                    reqs.push(BoundaryId((v_idx.wrapping_mul(3).wrapping_add(k)) % 30));
                }
                let avail = if v_idx % 3 == 0 {
                    Availability::AfterReceipt(BoundaryId(v_idx % 30))
                } else {
                    Availability::InTx(BatchId(v_idx % 5))
                };
                let _ = base_arena.push_vertex(crate::dag::FlowVertex {
                    idx: GraphIdx(0),
                    label: format!("v_{v_idx}"),
                    kind: FlowNodeKind::Deposit,
                    chain: Chain::Base,
                    position_id: None,
                    pool_id: None,
                    target: ExecutionTarget::Weiroll,
                    sender: Address::ZERO,
                    executor: Address::ZERO,
                    wave: 0,
                    batch_id: None,
                    bundle_id: None,
                    produced_boundary: None,
                    required_boundaries: reqs,
                    stage: hpm_domain::Stage::Transaction,
                    availability: avail,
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
                });
            }

            let cleared: Vec<BoundaryId> = (0..cleared_count)
                .map(|i| BoundaryId(u32::try_from((i * 7) % 30).unwrap_or(0)))
                .collect();

            let mut seq_arena = base_arena.clone();
            for &b in &cleared {
                remap_or_clear_boundary(&mut seq_arena, b, None);
            }

            let mut batch_arena = base_arena;
            let mut batch_list = cleared;
            clear_boundaries_batch(&mut batch_arena, &mut batch_list);

            assert_eq!(batch_list, Vec::<BoundaryId>::new());
            assert_eq!(
                batch_arena, seq_arena,
                "clear_boundaries_batch diverged from sequential clear at len={cleared_count}"
            );
        }
    }

    fn make_unlock_test_bridge(
        label: &str,
        owner: Address,
        src: Chain,
        dst: Chain,
        ain: AssetId,
        aout: AssetId,
        amt: u128,
    ) -> crate::dag::FlowVertex {
        crate::dag::FlowVertex {
            idx: GraphIdx(0),
            label: label.to_owned(),
            kind: FlowNodeKind::Bridge,
            chain: src,
            position_id: PositionId::new(label).ok(),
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
                chain: src,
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
            payload: FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain: src,
                dest_chain: dst,
                asset_family: "WETH".to_owned(),
                asset_in: ain,
                asset_out: aout,
                amount: amt,
                amount_resolution: AmountResolution::Resolved,
                min_dest_amount: amt.saturating_sub(1),
                expected_p50_secs: 30,
                expected_p95_secs: 120,
                intermediate_yield: IntermediateYieldRequirement::None,
            },
            source_span: None,
        }
    }

    #[test]
    fn pass5_roundtrip_mid_loop_unlock_and_chained_consolidation_match_reference() {
        // Explicit test for `tracker_ready = false` invalidation:
        // b1 (amount=200) -> b2 (amount=100, reciprocal) -> b3 (amount=100, reciprocal).
        // Initially `b2` is an active write between `b1` and `b3`. Once `b1` fully cancels `b2`,
        // `b2` becomes `OptimizedAway` (inactive), so `b3` MUST be unlocked and cancelled against
        // `b1`'s remaining 100 — matching `run_pass5_reference` bit-for-bit!
        let eth_weth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xAA));
        let base_weth = AssetId::erc20(Chain::Base, Address::repeat_byte(0xBB));
        let owner = Address::repeat_byte(0x11);

        let mut arena = FlowDagArena::new();
        let b1 = arena
            .push_vertex(make_unlock_test_bridge(
                "b1",
                owner,
                Chain::EthereumMainnet,
                Chain::Base,
                eth_weth,
                base_weth,
                200,
            ))
            .expect("push b1");
        let b2 = arena
            .push_vertex(make_unlock_test_bridge(
                "b2",
                owner,
                Chain::Base,
                Chain::EthereumMainnet,
                base_weth,
                eth_weth,
                100,
            ))
            .expect("push b2");
        let b3 = arena
            .push_vertex(make_unlock_test_bridge(
                "b3",
                owner,
                Chain::Base,
                Chain::EthereumMainnet,
                base_weth,
                eth_weth,
                100,
            ))
            .expect("push b3");
        push_test_edge(&mut arena, b1, b2);
        push_test_edge(&mut arena, b2, b3);

        let cfg = FlowPlannerConfig::new(AssetId::native(Chain::Base));
        let mut opt_arena = arena.clone();
        let mut opt_acc = OptimizationAccumulator::default();
        let opt_topo =
            run_pass5_cross_chain(&mut opt_arena, &cfg, &mut opt_acc).expect("opt pass5");

        let mut ref_arena = arena;
        let mut ref_acc = OptimizationAccumulator::default();
        let ref_topo = run_pass5_reference(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass5");

        assert_eq!(opt_topo, ref_topo);
        assert_eq!(opt_acc, ref_acc);
        assert_eq!(opt_arena, ref_arena);
        assert_eq!(
            opt_acc.eliminated_bridges_count, 3,
            "cancelling b2 must unlock and cancel b3, eliminating all 3 legs"
        );
    }

    #[test]
    fn pass5_sole_next_unblocked_no_cancel_does_not_skip_sibling_and_5a3_cache_matches_ref() {
        // Two in-degree-0 sources `s1` and `s2` share sole_next `t` (reciprocal target).
        // `s1` has amount=100, min_dest=20 (fee=80); `t` has amount=50, min_dest=49 (fee=1).
        // Cancelling 50 leaves rem_s1=50 < fee=80 -> residual floor fails -> `UnblockedNoCancel`.
        // `s2` has amount=100, min_dest=99 (fee=1) -> MUST NOT be skipped by `blocked_sole_next`
        // and MUST cancel against `t` identically to `run_pass5_reference`!
        let eth_weth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xAA));
        let base_weth = AssetId::erc20(Chain::Base, Address::repeat_byte(0xBB));
        let owner = Address::repeat_byte(0x11);

        let mut arena = FlowDagArena::new();
        let mut s1_v = make_unlock_test_bridge(
            "s1",
            owner,
            Chain::EthereumMainnet,
            Chain::Base,
            eth_weth,
            base_weth,
            100,
        );
        if let FlowNodePayload::BridgeLeg {
            min_dest_amount, ..
        } = &mut s1_v.payload
        {
            *min_dest_amount = 20;
        }
        let s1 = arena.push_vertex(s1_v).expect("push s1");
        let s2 = arena
            .push_vertex(make_unlock_test_bridge(
                "s2",
                owner,
                Chain::EthereumMainnet,
                Chain::Base,
                eth_weth,
                base_weth,
                100,
            ))
            .expect("push s2");
        let t = arena
            .push_vertex(make_unlock_test_bridge(
                "t",
                owner,
                Chain::Base,
                Chain::EthereumMainnet,
                base_weth,
                eth_weth,
                50,
            ))
            .expect("push t");
        push_test_edge(&mut arena, s1, t);
        push_test_edge(&mut arena, s2, t);

        // Also attach a chain of 5 same-direction bridges (triggers `FixedRepIndependentCache`
        // after 2 consecutive causal failures) plus an independent 6th bridge that MUST still
        // consolidate with the representative.
        let mut prev = None;
        for k in 0u32..5 {
            let b = arena
                .push_vertex(make_unlock_test_bridge(
                    &format!("c_{k}"),
                    owner,
                    Chain::ArbitrumOne,
                    Chain::Optimism,
                    eth_weth,
                    base_weth,
                    10,
                ))
                .expect("push c_k");
            if let Some(p) = prev {
                push_test_edge(&mut arena, p, b);
            }
            prev = Some(b);
        }
        let _indep = arena
            .push_vertex(make_unlock_test_bridge(
                "c_indep",
                owner,
                Chain::ArbitrumOne,
                Chain::Optimism,
                eth_weth,
                base_weth,
                10,
            ))
            .expect("push indep");

        let cfg = FlowPlannerConfig::new(AssetId::native(Chain::Base));
        let mut opt_arena = arena.clone();
        let mut opt_acc = OptimizationAccumulator::default();
        let opt_topo =
            run_pass5_cross_chain(&mut opt_arena, &cfg, &mut opt_acc).expect("opt pass5");

        let mut ref_arena = arena;
        let mut ref_acc = OptimizationAccumulator::default();
        let ref_topo = run_pass5_reference(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass5");

        assert_eq!(opt_topo, ref_topo);
        assert_eq!(opt_acc, ref_acc);
        assert_eq!(opt_arena, ref_arena);
        assert_eq!(
            opt_arena.get(t).map(|v| v.state),
            Some(NodeStateDto::OptimizedAway),
            "s2 must not be skipped after s1's UnblockedNoCancel and must cancel t"
        );
        assert_eq!(
            opt_acc.eliminated_bridges_count, 3,
            "s2 cancels t (1), s2 consolidates into s1 (1), and c_indep consolidates into c_0 (1)"
        );
    }

    #[test]
    fn round_trip_target_reach_overflow_over_16_buckets_matches_reference() {
        let mut arena = FlowDagArena::new();
        let owner = Address::repeat_byte(0x41);
        for b in 0u8..18 {
            let src_a = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0x10 + b));
            let dst_a = AssetId::erc20(Chain::Base, Address::repeat_byte(0x50 + b));
            let s = arena
                .push_vertex(make_unlock_test_bridge(
                    &format!("rt_s_{b}"),
                    owner,
                    Chain::EthereumMainnet,
                    Chain::Base,
                    src_a,
                    dst_a,
                    100,
                ))
                .expect("push s");
            let t = arena
                .push_vertex(make_unlock_test_bridge(
                    &format!("rt_t_{b}"),
                    owner,
                    Chain::Base,
                    Chain::EthereumMainnet,
                    dst_a,
                    src_a,
                    100,
                ))
                .expect("push t");
            if b % 2 == 0 {
                push_test_edge(&mut arena, s, t);
            } else {
                let blocker = arena
                    .push_vertex(make_test_node_vertex(
                        format!("rt_w_{b}"),
                        FlowNodeKind::Deposit,
                        Chain::Base,
                        owner,
                    ))
                    .expect("push blocker");
                push_test_edge(&mut arena, s, blocker);
                push_test_edge(&mut arena, blocker, t);
            }
        }
        let cfg = FlowPlannerConfig::new(AssetId::native(Chain::EthereumMainnet));
        let mut opt_arena = arena.clone();
        let mut opt_acc = OptimizationAccumulator::default();
        let opt_topo = run_pass5_cross_chain(&mut opt_arena, &cfg, &mut opt_acc).expect("opt");
        let mut ref_arena = arena;
        let mut ref_acc = OptimizationAccumulator::default();
        let ref_topo = run_pass5_reference(&mut ref_arena, &cfg, &mut ref_acc).expect("ref");
        assert_eq!(opt_topo, ref_topo);
        assert_eq!(opt_acc, ref_acc);
        assert_eq!(opt_arena, ref_arena);
        assert_eq!(opt_acc.eliminated_bridges_count, 18);
    }

    #[test]
    fn round_trip_live_write_elimination_unblocks_shared_sole_next_source() {
        let mut arena = FlowDagArena::new();
        let owner = Address::repeat_byte(0x41);
        let eth_usdc = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xA1));
        let base_usdc = AssetId::erc20(Chain::Base, Address::repeat_byte(0xB1));
        let s_first = arena
            .push_vertex(make_unlock_test_bridge(
                "s_first",
                owner,
                Chain::EthereumMainnet,
                Chain::Base,
                eth_usdc,
                base_usdc,
                50,
            ))
            .expect("push s_first");
        let s_after = arena
            .push_vertex(make_unlock_test_bridge(
                "s_after",
                owner,
                Chain::EthereumMainnet,
                Chain::Base,
                eth_usdc,
                base_usdc,
                50,
            ))
            .expect("push s_after");
        let mid = arena
            .push_vertex(make_unlock_test_bridge(
                "mid",
                owner,
                Chain::Base,
                Chain::EthereumMainnet,
                base_usdc,
                eth_usdc,
                50,
            ))
            .expect("push mid");
        let t_after = arena
            .push_vertex(make_unlock_test_bridge(
                "t_after",
                owner,
                Chain::Base,
                Chain::EthereumMainnet,
                base_usdc,
                eth_usdc,
                50,
            ))
            .expect("push t_after");
        push_test_edge(&mut arena, s_first, mid);
        push_test_edge(&mut arena, s_after, mid);
        push_test_edge(&mut arena, mid, t_after);

        let cfg = FlowPlannerConfig::new(AssetId::native(Chain::EthereumMainnet));
        let mut opt_arena = arena.clone();
        let mut opt_acc = OptimizationAccumulator::default();
        let opt_topo = run_pass5_cross_chain(&mut opt_arena, &cfg, &mut opt_acc).expect("opt");
        let mut ref_arena = arena;
        let mut ref_acc = OptimizationAccumulator::default();
        let ref_topo = run_pass5_reference(&mut ref_arena, &cfg, &mut ref_acc).expect("ref");
        assert_eq!(opt_topo, ref_topo);
        assert_eq!(opt_acc, ref_acc);
        assert_eq!(opt_arena, ref_arena);
        assert_eq!(
            opt_arena.get(t_after).map(|v| v.state),
            Some(NodeStateDto::OptimizedAway),
            "eliminating mid must unblock s_after -> mid -> t_after"
        );
    }

    #[test]
    fn bidirectional_multi_slab_bitset_matches_reference_across_70_reverse_bridges() {
        let mut arena = FlowDagArena::new();
        let owner = Address::repeat_byte(0x42);
        let eth_weth = AssetId::erc20(Chain::EthereumMainnet, Address::repeat_byte(0xC1));
        let arb_weth = AssetId::erc20(Chain::ArbitrumOne, Address::repeat_byte(0xC2));

        let mut fwd = Vec::with_capacity(12);
        let mut rev = Vec::with_capacity(70);
        let blocker = arena
            .push_vertex(make_test_node_vertex(
                "hub_write".to_owned(),
                FlowNodeKind::Deposit,
                Chain::ArbitrumOne,
                owner,
            ))
            .expect("push blocker");

        for i in 0u32..12 {
            let f = arena
                .push_vertex(make_unlock_test_bridge(
                    &format!("f_{i}"),
                    owner,
                    Chain::EthereumMainnet,
                    Chain::ArbitrumOne,
                    eth_weth,
                    arb_weth,
                    u128::from(20 + (i % 5) * 10),
                ))
                .expect("push f");
            fwd.push(f);
        }
        for j in 0u32..70 {
            let r = arena
                .push_vertex(make_unlock_test_bridge(
                    &format!("r_{j}"),
                    owner,
                    Chain::ArbitrumOne,
                    Chain::EthereumMainnet,
                    arb_weth,
                    eth_weth,
                    u128::from(15 + (j % 3) * 5),
                ))
                .expect("push r");
            rev.push(r);
        }

        // Couple subsets via forward (`f -> blocker -> r`) and reverse (`r -> f`) edges across
        // both slab 0 (`0..64`) and slab 1 (`64..70`), leaving other reverse bridges free.
        for (i, &f) in fwd.iter().enumerate() {
            if i < 6 {
                push_test_edge(&mut arena, f, blocker);
            }
            if i >= 8
                && let Some(&r) = rev.get(64 + (i - 8))
            {
                push_test_edge(&mut arena, r, f);
            }
        }
        for (j, &r) in rev.iter().enumerate() {
            if j % 3 != 0 {
                push_test_edge(&mut arena, blocker, r);
            }
        }

        let cfg = FlowPlannerConfig::new(AssetId::native(Chain::EthereumMainnet));
        let mut opt_arena = arena.clone();
        let mut opt_acc = OptimizationAccumulator::default();
        let opt_topo =
            run_pass5_cross_chain(&mut opt_arena, &cfg, &mut opt_acc).expect("opt pass5");

        let mut ref_arena = arena;
        let mut ref_acc = OptimizationAccumulator::default();
        let ref_topo = run_pass5_reference(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass5");

        assert_eq!(opt_topo, ref_topo);
        assert_eq!(opt_acc, ref_acc);
        assert_eq!(opt_arena, ref_arena);
        assert!(opt_acc.eliminated_bridges_count > 0);
    }

    #[test]
    fn partition_waves_fast_path_handles_stale_wave_readonly_and_async_arrival_edge() {
        let owner = Address::repeat_byte(0x43);
        let cfg = FlowPlannerConfig::new(AssetId::native(Chain::Base));

        // 1. Single-chain no-bridge graph with stale `wave = 3` resets cleanly to wave 0.
        let mut single_arena = FlowDagArena::new();
        let mut w0 =
            make_test_node_vertex("w0".to_owned(), FlowNodeKind::Deposit, Chain::Base, owner);
        w0.wave = 3;
        let mut w1 =
            make_test_node_vertex("w1".to_owned(), FlowNodeKind::Deposit, Chain::Base, owner);
        w1.wave = 2;
        let i0 = single_arena.push_vertex(w0).expect("push w0");
        let i1 = single_arena.push_vertex(w1).expect("push w1");
        push_test_edge(&mut single_arena, i0, i1);

        let mut opt_a = single_arena.clone();
        let mut opt_acc = OptimizationAccumulator::default();
        let opt_t = run_pass5_cross_chain(&mut opt_a, &cfg, &mut opt_acc).expect("opt");
        let mut ref_a = single_arena;
        let mut ref_acc = OptimizationAccumulator::default();
        let ref_t = run_pass5_reference(&mut ref_a, &cfg, &mut ref_acc).expect("ref");
        assert_eq!(opt_t, ref_t);
        assert_eq!(opt_acc, ref_acc);
        assert_eq!(opt_a, ref_a);
        assert_eq!(opt_a.get(i0).map(|v| v.wave), Some(0));
        assert_eq!(opt_acc.atomic_bundles.len(), 1);

        // 2. Graph with zero active bridges but a pre-tagged `AsyncBridgeArrival` edge MUST
        // NOT skip wave propagation.
        let mut arrival_arena = FlowDagArena::new();
        let a0 = arrival_arena
            .push_vertex(make_test_node_vertex(
                "a0".to_owned(),
                FlowNodeKind::Deposit,
                Chain::Base,
                owner,
            ))
            .expect("push a0");
        let a1 = arrival_arena
            .push_vertex(make_test_node_vertex(
                "a1".to_owned(),
                FlowNodeKind::Deposit,
                Chain::Base,
                owner,
            ))
            .expect("push a1");
        arrival_arena
            .push_edge(crate::dag::FlowGraphEdge {
                from: a0,
                to: a1,
                kind: DependencyKind::AsyncBridgeArrival,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .expect("push arrival edge");

        let mut opt_arr = arrival_arena.clone();
        let mut opt_arr_acc = OptimizationAccumulator::default();
        let opt_arr_t =
            run_pass5_cross_chain(&mut opt_arr, &cfg, &mut opt_arr_acc).expect("opt arr");
        let mut ref_arr = arrival_arena;
        let mut ref_arr_acc = OptimizationAccumulator::default();
        let ref_arr_t = run_pass5_reference(&mut ref_arr, &cfg, &mut ref_arr_acc).expect("ref arr");
        assert_eq!(opt_arr_t, ref_arr_t);
        assert_eq!(opt_arr_acc, ref_arr_acc);
        assert_eq!(opt_arr, ref_arr);
        assert_eq!(opt_arr.get(a1).map(|v| v.wave), Some(1));
    }
}

//! Pass 1 — Redundant Read, ERC-20 Approval, and Shared Gauge Claim Pooling (`SPEC-02 §2.1`).
//!
//! Uses a reusable `ReachabilityScratch` (zero per-query heap allocations) AND verifies
//! **full-contraction acyclicity** against the live incrementally contracted DAG BEFORE mutating
//! state or redirecting edges, so Pass 1 can NEVER reject an acyclic input (e.g., `R1 -> pure -> R2`
//! or cross-group `A1 -> B1, B2 -> A2`).

use std::collections::{BTreeMap, HashMap, hash_map::Entry};

use alloy_primitives::{Address, B256};
use hpm_domain::{Chain, GraphIdx, NodeStateDto, ProtocolId};
use smallvec::SmallVec;

use crate::dag::{
    FlowDagArena, FlowNodePayload, LenGe2Update, MakinaLockStatus, ReachabilityScratch,
};
use crate::error::FlowGraphError;
use crate::passes::{
    AvailabilityKey, CustodyKeyRef, FlowPlannerConfig, OptimizationAccumulator, TopologyChange,
};

/// Estimated EVM gas units saved per coalesced ERC-20 `approve`.
const GAS_SAVED_PER_APPROVAL: u64 = 26_000;
/// Estimated EVM gas units saved per pooled shared gauge claim.
const GAS_SAVED_PER_CLAIM: u64 = 65_000;

/// Minimum adjacency degree at which [`IndexedAdjacency`] lazily materializes an `O(1)`
/// neighbor-to-slot index to prevent `O(M^2)` linear `retain` scans when contracting many nodes
/// attached to a shared hub vertex.
const HUB_INDEX_THRESHOLD: usize = 32;

/// Dense adjacency list with lazy per-hub `O(1)` neighbor lookup and removal.
///
/// Low-degree vertices (`< HUB_INDEX_THRESHOLD`) stay purely inline in `SmallVec<[usize; 4]>` with
/// zero `HashMap` allocations; high-degree hubs lazily build a deduplicated slot index on first
/// contraction so replacing or removing neighbors runs in `O(1)` worst-case time while keeping
/// the underlying `&[SmallVec<[usize; 4]>]` slice 100% clean for BFS reachability queries.
pub(crate) struct IndexedAdjacency {
    lists: Vec<SmallVec<[usize; 4]>>,
    hub_pos: HashMap<usize, HashMap<usize, usize>>,
}

impl IndexedAdjacency {
    pub(crate) fn from_lists(lists: Vec<SmallVec<[usize; 4]>>) -> Self {
        Self {
            lists,
            hub_pos: HashMap::new(),
        }
    }

    pub(crate) fn as_slice(&self) -> &[SmallVec<[usize; 4]>] {
        &self.lists
    }

    pub(crate) const fn len(&self) -> usize {
        self.lists.len()
    }

    pub(crate) fn reserve_nodes(&mut self, extra: usize) {
        self.lists.reserve(extra);
    }

    pub(crate) fn ensure_node(&mut self, node: usize) {
        while self.lists.len() <= node {
            self.lists.push(SmallVec::new());
        }
    }

    pub(crate) fn get(&self, node: usize) -> Option<&SmallVec<[usize; 4]>> {
        self.lists.get(node)
    }

    pub(crate) fn take_node(&mut self, node: usize) -> SmallVec<[usize; 4]> {
        let _ = self.hub_pos.remove(&node);
        self.lists.get_mut(node).map_or_default(core::mem::take)
    }

    /// Removes all occurrences of `old_nbr` from `lists[node]` and ensures `new_nbr` is present.
    /// Returns `true` iff `new_nbr` was newly added to `lists[node]`.
    pub(crate) fn replace_neighbor(&mut self, node: usize, old_nbr: usize, new_nbr: usize) -> bool {
        let Some(list) = self.lists.get_mut(node) else {
            return false;
        };
        if !self.hub_pos.contains_key(&node) && list.len() < HUB_INDEX_THRESHOLD {
            let mut already_has_new = false;
            list.retain(|u| {
                if *u == new_nbr {
                    already_has_new = true;
                }
                *u != old_nbr
            });
            if !already_has_new {
                list.push(new_nbr);
                return true;
            }
            return false;
        }

        let map = Self::get_or_init_hub_map(list, &mut self.hub_pos, node);
        let already_has_new = map.contains_key(&new_nbr);
        if let Some(pos) = map.remove(&old_nbr) {
            if !already_has_new {
                if let Some(slot) = list.get_mut(pos) {
                    *slot = new_nbr;
                }
                let _ = map.insert(new_nbr, pos);
                return true;
            }
            let _ = list.swap_remove(pos);
            if let Some(&moved) = list.get(pos) {
                let _ = map.insert(moved, pos);
            }
            return false;
        }
        if !already_has_new {
            let idx = list.len();
            list.push(new_nbr);
            let _ = map.insert(new_nbr, idx);
            return true;
        }
        false
    }

    /// Removes all occurrences of `target` from `lists[node]`.
    pub(crate) fn remove_neighbor(&mut self, node: usize, target: usize) {
        let Some(list) = self.lists.get_mut(node) else {
            return;
        };
        if let Some(map) = self.hub_pos.get_mut(&node) {
            if let Some(pos) = map.remove(&target) {
                let _ = list.swap_remove(pos);
                if let Some(&moved) = list.get(pos) {
                    let _ = map.insert(moved, pos);
                }
            }
            return;
        }
        if list.len() >= HUB_INDEX_THRESHOLD {
            let map = Self::get_or_init_hub_map(list, &mut self.hub_pos, node);
            if let Some(pos) = map.remove(&target) {
                let _ = list.swap_remove(pos);
                if let Some(&moved) = list.get(pos) {
                    let _ = map.insert(moved, pos);
                }
            }
            return;
        }
        list.retain(|u| *u != target);
    }

    /// Appends `nbr` to `lists[node]` when the caller has already verified via symmetric opposite
    /// adjacency that `nbr` is absent from `lists[node]`.
    pub(crate) fn push_absent(&mut self, node: usize, nbr: usize) {
        let Some(list) = self.lists.get_mut(node) else {
            return;
        };
        if let Some(map) = self.hub_pos.get_mut(&node) {
            if let Entry::Vacant(entry) = map.entry(nbr) {
                let idx = list.len();
                list.push(nbr);
                let _ = entry.insert(idx);
            }
        } else {
            list.push(nbr);
        }
    }

    fn get_or_init_hub_map<'a>(
        list: &mut SmallVec<[usize; 4]>,
        hub_pos: &'a mut HashMap<usize, HashMap<usize, usize>>,
        node: usize,
    ) -> &'a mut HashMap<usize, usize> {
        hub_pos.entry(node).or_insert_with(|| {
            let mut map = HashMap::with_capacity(list.len());
            let mut write = 0usize;
            for read in 0..list.len() {
                let Some(&nbr) = list.get(read) else {
                    break;
                };
                if let Entry::Vacant(entry) = map.entry(nbr) {
                    let _ = entry.insert(write);
                    if write != read
                        && let Some(slot) = list.get_mut(write)
                    {
                        *slot = nbr;
                    }
                    write = write.saturating_add(1);
                }
            }
            list.truncate(write);
            map
        })
    }
}

/// Live contracted graph view enabling O(visited) full-contraction cycle checks across all
/// pooling and bridge-consolidation sub-passes without ever creating cycles.
pub(crate) struct ContractionState {
    out_adj: IndexedAdjacency,
    in_adj: IndexedAdjacency,
    scratch: ReachabilityScratch,
    // Cached only for Pass 1. A contraction can permanently invalidate the slot order.
    forward: Option<bool>,
}

impl ContractionState {
    pub(crate) fn from_arena(arena: &FlowDagArena) -> Self {
        Self {
            out_adj: IndexedAdjacency::from_lists(arena.build_out_adjacency()),
            in_adj: IndexedAdjacency::from_lists(arena.build_in_adjacency()),
            scratch: ReachabilityScratch::with_nodes(arena.node_count()),
            forward: None,
        }
    }

    /// Returns `true` iff contracting `cand` into `rep` is BOTH free of intervening onchain writes
    /// AND mathematically guaranteed to preserve acyclicity on the live contracted DAG.
    ///
    /// In a DAG, any intervening vertex (including any intervening onchain write) on a directed
    /// path between `rep` and `cand` implies a path of length `>= 2`. Checking `has_path_len_ge_2`
    /// in both directions simultaneously enforces both invariants and exits in O(1) whenever
    /// either endpoint has degree 0 in the queried direction.
    pub(crate) fn can_contract_safely(&mut self, rep: GraphIdx, cand: GraphIdx) -> bool {
        let (Ok(rep_i), Ok(cand_i)) = (usize::try_from(rep.0), usize::try_from(cand.0)) else {
            return false;
        };
        if rep_i == cand_i {
            return false;
        }
        // If every edge increases its slot, cand cannot reach an earlier rep.
        // A longer rep -> cand path would end with a predecessor strictly after rep.
        if self.forward != Some(false)
            && rep_i < cand_i
            && self
                .in_adj
                .get(cand_i)
                .is_some_and(|ins| ins.iter().all(|&p| p <= rep_i))
            && *self.forward.get_or_insert_with(|| {
                self.out_adj
                    .as_slice()
                    .iter()
                    .enumerate()
                    .all(|(u, outs)| outs.iter().all(|&v| u < v))
            })
        {
            return true;
        }
        !self.scratch.has_path_len_ge_2(
            self.out_adj.as_slice(),
            self.in_adj.as_slice(),
            rep_i,
            cand_i,
        ) && !self.scratch.has_path_len_ge_2(
            self.out_adj.as_slice(),
            self.in_adj.as_slice(),
            cand_i,
            rep_i,
        )
    }

    /// Returns `true` iff `rep` and `cand` have NO directed path between them in either direction
    /// in the live contracted DAG, ensuring contraction cannot merge causally ordered nodes or
    /// introduce a cycle (e.g. `cand1 -> X -> cand2` after contracting `cand1` into `rep`).
    pub(crate) fn can_contract_independent(&mut self, rep: GraphIdx, cand: GraphIdx) -> bool {
        let (Ok(rep_i), Ok(cand_i)) = (usize::try_from(rep.0), usize::try_from(cand.0)) else {
            return false;
        };
        if rep_i == cand_i {
            return false;
        }
        !self.scratch.has_path_bidir(
            self.out_adj.as_slice(),
            self.in_adj.as_slice(),
            rep_i,
            cand_i,
        ) && !self.scratch.has_path_bidir(
            self.out_adj.as_slice(),
            self.in_adj.as_slice(),
            cand_i,
            rep_i,
        )
    }

    /// Returns whether `node` has any incident edges in the live contracted graph.
    pub(crate) fn incident_edges(&self, node: GraphIdx) -> IncidentEdges {
        let Ok(i) = usize::try_from(node.0) else {
            return IncidentEdges::Present;
        };
        if !self.out_adj.get(i).is_none_or(SmallVec::is_empty)
            || !self.in_adj.get(i).is_none_or(SmallVec::is_empty)
        {
            IncidentEdges::Present
        } else {
            IncidentEdges::None
        }
    }

    /// Finds the first representative `rep` in `kept` that can safely contract with `cand_i`
    /// (`!has_path_len_ge_2(rep, cand) && !has_path_len_ge_2(cand, rep)`), using monotonic
    /// general-hop distance-`>=2` reachability reuse (`O(|delta_V| + |delta_E|)`) and an `O(1)`
    /// chain short-circuit whenever every `rep in kept` is already dominated by the previous anchor.
    pub(crate) fn find_safe_representative(
        &mut self,
        kept: &[GraphIdx],
        cand_i: usize,
        tracker: &mut ReadChainTracker,
    ) -> Option<GraphIdx> {
        let mut fwd_state = LazyDirMark::Uncomputed;

        // When the previous candidate was blocked purely via `out_adj` (reverse-ordered chains),
        // probe `out_adj` first so chained candidates short-circuit in O(delta) without scanning
        // `in_adj` over all future nodes.
        if tracker.all_kept_in_fwd
            && let Some(prev_fwd) = tracker.last_downstream_anchor
        {
            if self.out_adj.get(cand_i).is_none_or(SmallVec::is_empty) {
                fwd_state = LazyDirMark::Empty;
                tracker.last_downstream_anchor = None;
                tracker.all_kept_in_fwd = false;
            } else {
                let upd =
                    self.scratch
                        .update_len_ge_2_aux(self.out_adj.as_slice(), prev_fwd, cand_i);
                tracker.last_downstream_anchor = Some(cand_i);
                if upd == LenGe2Update::ExtendedPrev {
                    tracker.all_kept_in_bwd = false;
                    return None;
                }
                fwd_state = LazyDirMark::Marked;
            }
        }

        let bwd_state = if self.in_adj.get(cand_i).is_none_or(SmallVec::is_empty) {
            tracker.last_upstream_anchor = None;
            tracker.all_kept_in_bwd = false;
            DirMarkState::Empty
        } else {
            let upd = if let Some(prev_bwd) = tracker.last_upstream_anchor {
                self.scratch
                    .update_len_ge_2(self.in_adj.as_slice(), prev_bwd, cand_i)
            } else {
                self.scratch.mark_len_ge_2(self.in_adj.as_slice(), cand_i);
                LenGe2Update::Recomputed
            };
            tracker.last_upstream_anchor = Some(cand_i);
            if upd == LenGe2Update::ExtendedPrev && tracker.all_kept_in_bwd {
                tracker.all_kept_in_fwd = false;
                return None;
            }
            DirMarkState::Marked
        };

        let mut every_rep_upstream = bwd_state == DirMarkState::Marked;
        let mut every_rep_downstream = true;

        for &rep in kept {
            let Ok(rep_i) = usize::try_from(rep.0) else {
                every_rep_upstream = false;
                every_rep_downstream = false;
                continue;
            };
            if rep_i == cand_i {
                every_rep_upstream = false;
                every_rep_downstream = false;
                continue;
            }
            if bwd_state == DirMarkState::Marked && self.scratch.is_marked(rep_i) {
                every_rep_downstream = false;
                continue;
            }
            every_rep_upstream = false;
            if fwd_state == LazyDirMark::Uncomputed {
                if self.out_adj.get(cand_i).is_none_or(SmallVec::is_empty) {
                    fwd_state = LazyDirMark::Empty;
                    tracker.last_downstream_anchor = None;
                    tracker.all_kept_in_fwd = false;
                } else {
                    let upd = if let Some(prev_fwd) = tracker.last_downstream_anchor {
                        self.scratch
                            .update_len_ge_2_aux(self.out_adj.as_slice(), prev_fwd, cand_i)
                    } else {
                        self.scratch
                            .mark_len_ge_2_aux(self.out_adj.as_slice(), cand_i);
                        LenGe2Update::Recomputed
                    };
                    tracker.last_downstream_anchor = Some(cand_i);
                    if upd == LenGe2Update::ExtendedPrev && tracker.all_kept_in_fwd {
                        tracker.all_kept_in_bwd = false;
                        return None;
                    }
                    fwd_state = LazyDirMark::Marked;
                }
            }
            if fwd_state == LazyDirMark::Marked && self.scratch.is_aux_marked(rep_i) {
                continue;
            }
            return Some(rep);
        }

        tracker.all_kept_in_bwd = every_rep_upstream;
        tracker.all_kept_in_fwd = every_rep_downstream && fwd_state == LazyDirMark::Marked;
        None
    }

    /// Marks both backward (`stamps`) and forward (`aux_stamps`) distance-`>=2` reachability
    /// sets for a fixed representative `rep`, turning subsequent `can_contract_safely(rep, cand)`
    /// checks into `O(1)` array lookups until `rep`'s adjacency changes.
    fn mark_fixed_rep(&mut self, rep: GraphIdx) -> FixedRepMarks {
        let Ok(rep_i) = usize::try_from(rep.0) else {
            return FixedRepMarks {
                bwd: DirMarkState::Empty,
                fwd: DirMarkState::Empty,
            };
        };
        let bwd = if self.in_adj.get(rep_i).is_none_or(SmallVec::is_empty) {
            DirMarkState::Empty
        } else {
            self.scratch.mark_len_ge_2(self.in_adj.as_slice(), rep_i);
            DirMarkState::Marked
        };
        let fwd = if self.out_adj.get(rep_i).is_none_or(SmallVec::is_empty) {
            DirMarkState::Empty
        } else {
            self.scratch
                .mark_len_ge_2_aux(self.out_adj.as_slice(), rep_i);
            DirMarkState::Marked
        };
        FixedRepMarks { bwd, fwd }
    }

    fn can_contract_with_marked_rep(
        &self,
        rep: GraphIdx,
        cand: GraphIdx,
        marks: FixedRepMarks,
    ) -> bool {
        if rep == cand {
            return false;
        }
        let Ok(cand_i) = usize::try_from(cand.0) else {
            return false;
        };
        let blocked_upstream = marks.bwd == DirMarkState::Marked && self.scratch.is_marked(cand_i);
        let blocked_downstream =
            marks.fwd == DirMarkState::Marked && self.scratch.is_aux_marked(cand_i);
        !blocked_upstream && !blocked_downstream
    }

    /// Marks full backward (`stamps`) and forward (`aux_stamps`) reachability sets for a fixed
    /// representative `rep`, turning subsequent `can_contract_independent(rep, cand)` queries into
    /// `O(1)` lookups until `rep`'s adjacency mutates.
    fn mark_fixed_rep_independent(&mut self, rep: GraphIdx) -> FixedRepMarks {
        let Ok(rep_i) = usize::try_from(rep.0) else {
            return FixedRepMarks {
                bwd: DirMarkState::Empty,
                fwd: DirMarkState::Empty,
            };
        };
        let bwd = if self.in_adj.get(rep_i).is_none_or(SmallVec::is_empty) {
            DirMarkState::Empty
        } else {
            self.scratch.mark_reachable(self.in_adj.as_slice(), rep_i);
            DirMarkState::Marked
        };
        let fwd = if self.out_adj.get(rep_i).is_none_or(SmallVec::is_empty) {
            DirMarkState::Empty
        } else {
            self.scratch
                .mark_reachable_aux(self.out_adj.as_slice(), rep_i);
            DirMarkState::Marked
        };
        FixedRepMarks { bwd, fwd }
    }

    /// Applies the edge contraction `cand -> rep` to the live adjacency lists so all subsequent
    /// candidate merges see the contracted graph immediately.
    ///
    /// Maintains the exact symmetry invariant `v in out_adj[u] <=> u in in_adj[v]`, using
    /// [`IndexedAdjacency`] so contracting `M` nodes attached to a shared high-degree hub runs
    /// in `O(1)` per neighbor instead of `O(M^2)` linear scans.
    pub(crate) fn record_contraction(&mut self, rep: GraphIdx, cand: GraphIdx) {
        let (Ok(rep_i), Ok(cand_i)) = (usize::try_from(rep.0), usize::try_from(cand.0)) else {
            return;
        };
        if rep_i == cand_i || rep_i >= self.out_adj.len() || cand_i >= self.out_adj.len() {
            return;
        }

        let cand_outs = self.out_adj.take_node(cand_i);
        let cand_ins = self.in_adj.take_node(cand_i);

        // Moving a later cand to rep preserves all outgoing edges. Incoming edges
        // must still point forward or become a self-loop, which we drop below.
        if self.forward == Some(true) && (rep_i > cand_i || cand_ins.iter().any(|&p| p > rep_i)) {
            self.forward = Some(false);
        }

        // Redirect cand's outgoing edges (cand -> dst) to (rep -> dst).
        let mut had_cand_to_rep = false;
        for dst in cand_outs {
            if dst == cand_i {
                continue;
            }
            if dst == rep_i {
                had_cand_to_rep = true;
                continue;
            }
            if self.in_adj.replace_neighbor(dst, cand_i, rep_i) {
                self.out_adj.push_absent(rep_i, dst);
            }
        }
        if had_cand_to_rep {
            self.in_adj.remove_neighbor(rep_i, cand_i);
        }

        // Redirect cand's incoming edges (src -> cand) to (src -> rep).
        let mut had_rep_to_cand = false;
        for src in cand_ins {
            if src == cand_i {
                continue;
            }
            if src == rep_i {
                had_rep_to_cand = true;
                continue;
            }
            if self.out_adj.replace_neighbor(src, cand_i, rep_i) {
                self.in_adj.push_absent(rep_i, src);
            }
        }
        if had_rep_to_cand {
            self.out_adj.remove_neighbor(rep_i, cand_i);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IncidentEdges {
    None,
    Present,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirMarkState {
    Empty,
    Marked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LazyDirMark {
    Uncomputed,
    Empty,
    Marked,
}

#[derive(Clone, Copy)]
struct FixedRepMarks {
    bwd: DirMarkState,
    fwd: DirMarkState,
}

#[derive(Clone, Copy)]
enum FixedRepCache {
    Uncached { consecutive_failures: u8 },
    Cached(FixedRepMarks),
}

impl FixedRepCache {
    const fn new() -> Self {
        Self::Uncached {
            consecutive_failures: 0,
        }
    }

    fn can_contract_safely(
        &mut self,
        state: &mut ContractionState,
        rep: GraphIdx,
        cand: GraphIdx,
        remaining_after: usize,
    ) -> bool {
        match *self {
            Self::Cached(marks) => state.can_contract_with_marked_rep(rep, cand, marks),
            Self::Uncached {
                consecutive_failures,
            } => {
                if state.can_contract_safely(rep, cand) {
                    *self = Self::Uncached {
                        consecutive_failures: 0,
                    };
                    true
                } else {
                    let next_fails = consecutive_failures.saturating_add(1);
                    if next_fails >= 2 && remaining_after > 0 {
                        *self = Self::Cached(state.mark_fixed_rep(rep));
                    } else {
                        *self = Self::Uncached {
                            consecutive_failures: next_fails,
                        };
                    }
                    false
                }
            }
        }
    }

    fn on_contracted(&mut self, cand_edges: IncidentEdges) {
        if cand_edges == IncidentEdges::Present {
            *self = Self::Uncached {
                consecutive_failures: 0,
            };
        }
    }
}

/// Adaptive full-reachability counterpart to [`FixedRepCache`] for Pass 5A-3
/// [`ContractionState::can_contract_independent`] sweeps across large causally-ordered groups.
#[derive(Clone, Copy)]
pub(crate) struct FixedRepIndependentCache {
    inner: FixedRepCache,
}

impl FixedRepIndependentCache {
    pub(crate) const fn new() -> Self {
        Self {
            inner: FixedRepCache::new(),
        }
    }

    pub(crate) fn can_contract_independent(
        &mut self,
        state: &mut ContractionState,
        rep: GraphIdx,
        cand: GraphIdx,
        remaining_after: usize,
    ) -> bool {
        match self.inner {
            FixedRepCache::Cached(marks) => state.can_contract_with_marked_rep(rep, cand, marks),
            FixedRepCache::Uncached {
                consecutive_failures,
            } => {
                if state.can_contract_independent(rep, cand) {
                    self.inner = FixedRepCache::Uncached {
                        consecutive_failures: 0,
                    };
                    true
                } else {
                    let next_fails = consecutive_failures.saturating_add(1);
                    if next_fails >= 2 && remaining_after > 0 {
                        self.inner = FixedRepCache::Cached(state.mark_fixed_rep_independent(rep));
                    } else {
                        self.inner = FixedRepCache::Uncached {
                            consecutive_failures: next_fails,
                        };
                    }
                    false
                }
            }
        }
    }

    pub(crate) fn on_contracted(&mut self, cand_edges: IncidentEdges) {
        self.inner.on_contracted(cand_edges);
    }
}

/// Incremental anchor state for [`ContractionState::find_safe_representative`].
#[derive(Clone, Copy, Default)]
pub(crate) struct ReadChainTracker {
    last_upstream_anchor: Option<usize>,
    last_downstream_anchor: Option<usize>,
    all_kept_in_bwd: bool,
    all_kept_in_fwd: bool,
}

impl ReadChainTracker {
    const fn reset(&mut self) {
        self.last_upstream_anchor = None;
        self.last_downstream_anchor = None;
        self.all_kept_in_bwd = false;
        self.all_kept_in_fwd = false;
    }
}

fn two_hop_intermediate(adj: &[SmallVec<[usize; 4]>], start: usize, end: usize) -> Option<usize> {
    for &mid in adj.get(start)?.iter().take(4) {
        if let Some(second_hop) = adj.get(mid)
            && second_hop.iter().take(4).any(|&n| n == end)
        {
            return Some(mid);
        }
    }
    None
}

/// In one direction, every consecutive pair must have a non-read between them.
/// Concatenating those paths blocks every pair in the group, so no contraction
/// can change the proof. Excluding reads also rules out endpoint self-loops
/// and walks through a later candidate when Pass 1 is called on cyclic input.
fn is_blocked_read_chain(arena: &FlowDagArena, adj: &IndexedAdjacency, reads: &[GraphIdx]) -> bool {
    reads.array_windows().all(|&[from, to]| {
        let (Ok(start), Ok(end)) = (usize::try_from(from.0), usize::try_from(to.0)) else {
            return false;
        };
        two_hop_intermediate(adj.as_slice(), start, end)
            .and_then(|mid| arena.vertices().get(mid))
            .is_some_and(|v| !matches!(v.payload, FlowNodePayload::OffchainRead { .. }))
    })
}

/// Allocation-free check whether `s` is the exact canonical base-10 string of `value`.
fn matches_u128_decimal(s: &str, mut value: u128) -> bool {
    let mut buf = [0u8; 40];
    let mut pos = buf.len();
    loop {
        let digit = u8::try_from(value % 10).unwrap_or(0);
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
        value /= 10;
        if value == 0 {
            break;
        }
    }
    buf.get(pos..).is_some_and(|bytes| s.as_bytes() == bytes)
}

type GroupIndices = SmallVec<[GraphIdx; 2]>;
type ApprovalGroupEntry = ((Chain, Address, Address), GroupIndices);

struct Pass1Groups {
    read_groups: Vec<GroupIndices>,
    approval_groups: Vec<ApprovalGroupEntry>,
    singleton_approvals_to_sync: Vec<GraphIdx>,
    claim_groups: Vec<GroupIndices>,
    needs_contraction_state: bool,
}

fn extract_multi_groups<K>(map: BTreeMap<K, GroupIndices>) -> Vec<GroupIndices> {
    map.into_values().filter(|v| v.len() >= 2).collect()
}

fn extract_approval_groups(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    approvals: BTreeMap<
        (
            Chain,
            CustodyKeyRef<'_>,
            Address,
            Address,
            AvailabilityKey,
            u16,
        ),
        GroupIndices,
    >,
) -> (Vec<ApprovalGroupEntry>, Vec<GraphIdx>, bool) {
    let mut needs_contraction = false;
    let mut singleton_sync: Vec<GraphIdx> = Vec::new();
    let mut groups = Vec::new();
    for ((chain, _custody, token, spender, _avail, _wave), indices) in approvals {
        if indices.len() >= 2 {
            needs_contraction = true;
            groups.push(((chain, token, spender), indices));
        } else if let Some(&idx) = indices.first() {
            let policy_reset = config.zero_reset_tokens.contains(&(chain, token));
            let node_reset = arena.get(idx).is_some_and(|v| {
                matches!(
                    v.payload,
                    FlowNodePayload::Approval {
                        requires_zero_reset: true,
                        ..
                    }
                )
            });
            if policy_reset || node_reset {
                groups.push(((chain, token, spender), indices));
            } else if let Some(v) = arena.get(idx)
                && let FlowNodePayload::Approval { amount, .. } = v.payload
                && v.token_in
                    .first()
                    .is_some_and(|first| !matches_u128_decimal(&first.amount_raw, amount))
            {
                singleton_sync.push(idx);
            }
        }
    }
    (groups, singleton_sync, needs_contraction)
}

fn collect_pass1_groups(arena: &FlowDagArena, config: &FlowPlannerConfig) -> Pass1Groups {
    type ReadKey<'a> = (Chain, B256, Address, [u8; 4], &'a [u8]);
    type ApprovalKey<'a> = (
        Chain,
        CustodyKeyRef<'a>,
        Address,
        Address,
        AvailabilityKey,
        u16,
    );
    type ClaimKey<'a> = (
        Chain,
        CustodyKeyRef<'a>,
        ProtocolId,
        Address,
        AvailabilityKey,
        u16,
    );

    let mut reads: BTreeMap<ReadKey<'_>, GroupIndices> = BTreeMap::new();
    let mut approvals: BTreeMap<ApprovalKey<'_>, GroupIndices> = BTreeMap::new();
    let mut claims: BTreeMap<ClaimKey<'_>, GroupIndices> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        match &vertex.payload {
            FlowNodePayload::OffchainRead {
                snapshot_id,
                target,
                selector,
                encoded_args,
            } => {
                reads
                    .entry((
                        vertex.chain,
                        *snapshot_id,
                        *target,
                        *selector,
                        encoded_args.as_ref(),
                    ))
                    .or_default()
                    .push(vertex.idx);
            }
            FlowNodePayload::Approval { token, spender, .. } => {
                let custody = CustodyKeyRef::from_vertex(vertex);
                let avail = AvailabilityKey::from(vertex.availability);
                approvals
                    .entry((vertex.chain, custody, *token, *spender, avail, vertex.wave))
                    .or_default()
                    .push(vertex.idx);
            }
            FlowNodePayload::GaugeClaim {
                protocol, gauge, ..
            } => {
                let custody = CustodyKeyRef::from_vertex(vertex);
                let avail = AvailabilityKey::from(vertex.availability);
                claims
                    .entry((vertex.chain, custody, *protocol, *gauge, avail, vertex.wave))
                    .or_default()
                    .push(vertex.idx);
            }
            _ => {}
        }
    }

    let read_groups = extract_multi_groups(reads);
    let (approval_groups, singleton_approvals_to_sync, needs_approval_contraction) =
        extract_approval_groups(arena, config, approvals);
    let claim_groups = extract_multi_groups(claims);
    let needs_contraction_state =
        !read_groups.is_empty() || needs_approval_contraction || !claim_groups.is_empty();

    Pass1Groups {
        read_groups,
        approval_groups,
        singleton_approvals_to_sync,
        claim_groups,
        needs_contraction_state,
    }
}

/// Runs Pass 1 (Read Deduplication, Approval Coalescing, and Shared Gauge Claim Pooling).
///
/// Respects Makina leaf immutability (`MakinaLockStatus::LockedInApprovedLeaf`), never merges
/// across intervening onchain writes, and preserves DAG acyclicity under every contraction.
///
/// # Errors
///
/// Returns [`FlowGraphError::CapacityExceeded`] on integer overflow of exact-sum allowances.
pub fn run_pass1_pooling(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let _ = run_pass1_pooling_tracked(arena, config, acc)?;
    Ok(())
}

/// Runs Pass 1 and reports whether any edge redirections mutated DAG topology.
pub(crate) fn run_pass1_pooling_tracked(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<TopologyChange, FlowGraphError> {
    let groups = collect_pass1_groups(arena, config);
    for idx in groups.singleton_approvals_to_sync {
        if let Some(node) = arena.get_mut(idx)
            && let FlowNodePayload::Approval { amount, .. } = node.payload
            && let Some(first_in) = node.token_in.first_mut()
        {
            first_in.amount_raw = amount.to_string();
        }
    }

    if !groups.needs_contraction_state {
        for ((chain, token, spender), indices) in groups.approval_groups {
            let Some(&rep) = indices.first() else {
                continue;
            };
            acc.zero_reset_approvals.push((chain, token, spender));
            if let Some(rep_node) = arena.get_mut(rep)
                && let FlowNodePayload::Approval {
                    amount,
                    requires_zero_reset,
                    ..
                } = &mut rep_node.payload
            {
                let total_amount = *amount;
                *requires_zero_reset = true;
                if let Some(first_in) = rep_node.token_in.first_mut()
                    && !matches_u128_decimal(&first_in.amount_raw, total_amount)
                {
                    first_in.amount_raw = total_amount.to_string();
                }
            }
        }
        return Ok(TopologyChange::Unchanged);
    }

    let mut state = ContractionState::from_arena(arena);
    let mut replacements: Vec<Option<GraphIdx>> = vec![None; arena.node_count()];
    let r1 = pool_offchain_reads(
        arena,
        groups.read_groups,
        &mut state,
        &mut replacements,
        acc,
    );
    let r2 = coalesce_erc20_approvals(
        arena,
        groups.approval_groups,
        config,
        &mut state,
        &mut replacements,
        acc,
    )?;
    let r3 = pool_gauge_claims(
        arena,
        groups.claim_groups,
        &mut state,
        &mut replacements,
        acc,
    );
    if matches!(
        (r1, r2, r3),
        (TopologyChange::Mutated, _, _)
            | (_, TopologyChange::Mutated, _)
            | (_, _, TopologyChange::Mutated)
    ) {
        arena.redirect_edges_table(&replacements);
        Ok(TopologyChange::Mutated)
    } else {
        Ok(TopologyChange::Unchanged)
    }
}

fn record_replacement(replacements: &mut [Option<GraphIdx>], replaced: GraphIdx, rep: GraphIdx) {
    if let Ok(i) = usize::try_from(replaced.0)
        && let Some(slot) = replacements.get_mut(i)
    {
        *slot = Some(rep);
    }
}

/// 1A. Deduplicates identical `OffchainRead` nodes sharing `(chain, snapshot_id, target, selector,
/// encoded_args)` whenever contraction is both write-safe and cycle-free.
fn pool_offchain_reads(
    arena: &mut FlowDagArena,
    grouped: Vec<GroupIndices>,
    state: &mut ContractionState,
    replacements: &mut [Option<GraphIdx>],
    acc: &mut OptimizationAccumulator,
) -> TopologyChange {
    let mut mutated = TopologyChange::Unchanged;
    for mut indices in grouped {
        indices.sort_unstable();
        // Only larger groups can scan multiple representatives. On any missed
        // link, keep the entire original search, including its anchor history.
        if indices.len() > 2
            && (is_blocked_read_chain(arena, &state.out_adj, &indices)
                || is_blocked_read_chain(arena, &state.in_adj, &indices))
        {
            continue;
        }
        let mut kept: Vec<GraphIdx> = Vec::with_capacity(indices.len());
        let mut tracker = ReadChainTracker::default();

        for cand in indices {
            if kept.is_empty() {
                kept.push(cand);
                continue;
            }
            let merged_into = if let [only_rep] = kept.as_slice() {
                tracker.reset();
                state
                    .can_contract_safely(*only_rep, cand)
                    .then_some(*only_rep)
            } else if let Ok(cand_i) = usize::try_from(cand.0) {
                state.find_safe_representative(&kept, cand_i, &mut tracker)
            } else {
                tracker.reset();
                None
            };
            if let Some(rep) = merged_into {
                state.record_contraction(rep, cand);
                tracker.reset();
                if let Some(node) = arena.get_mut(cand) {
                    node.state = NodeStateDto::OptimizedAway;
                }
                record_replacement(replacements, cand, rep);
                mutated = TopologyChange::Mutated;
                acc.pooled_reads_count = acc.pooled_reads_count.saturating_add(1);
            } else {
                kept.push(cand);
            }
        }
    }
    mutated
}

/// 1B. Coalesces multiple ERC-20 `approve(spender, amount_i)` calls targeting the exact same
/// `(chain, custody_domain, token, spender, availability, wave)` into a single exact-sum approval
/// (NEVER infinite `U256::MAX`), preserving acyclicity under every contraction.
fn coalesce_erc20_approvals(
    arena: &mut FlowDagArena,
    grouped: Vec<ApprovalGroupEntry>,
    config: &FlowPlannerConfig,
    state: &mut ContractionState,
    replacements: &mut [Option<GraphIdx>],
    acc: &mut OptimizationAccumulator,
) -> Result<TopologyChange, FlowGraphError> {
    let mut mutated = TopologyChange::Unchanged;

    for ((chain, token, spender), mut indices) in grouped {
        indices.sort_unstable();
        let needs_zero_reset_policy = config.zero_reset_tokens.contains(&(chain, token));

        let Some(&rep) = indices.first() else {
            continue;
        };

        let mut total_amount: u128 = 0;
        let mut any_needs_reset = needs_zero_reset_policy;
        let mut mergeable: Vec<GraphIdx> = vec![rep];
        let mut unmerged: Vec<GraphIdx> = Vec::new();

        if let Some(rep_node) = arena.get(rep)
            && let FlowNodePayload::Approval {
                amount,
                requires_zero_reset,
                ..
            } = rep_node.payload
        {
            total_amount = amount;
            any_needs_reset = any_needs_reset || requires_zero_reset;
        }

        let tail = indices.get(1..).unwrap_or_default();
        let mut rep_cache = FixedRepCache::new();
        for (pos, &cand) in tail.iter().enumerate() {
            let remaining_after = tail.len().saturating_sub(pos.saturating_add(1));
            if !rep_cache.can_contract_safely(state, rep, cand, remaining_after) {
                if needs_zero_reset_policy {
                    unmerged.push(cand);
                }
                continue;
            }
            if let Some(cand_node) = arena.get(cand)
                && let FlowNodePayload::Approval {
                    amount,
                    requires_zero_reset,
                    ..
                } = cand_node.payload
            {
                total_amount = total_amount
                    .checked_add(amount)
                    .ok_or(FlowGraphError::CapacityExceeded)?;
                any_needs_reset = any_needs_reset || requires_zero_reset;
                let cand_edges = state.incident_edges(cand);
                state.record_contraction(rep, cand);
                rep_cache.on_contracted(cand_edges);
                mergeable.push(cand);
            } else if needs_zero_reset_policy {
                unmerged.push(cand);
            }
        }

        if any_needs_reset {
            acc.zero_reset_approvals.push((chain, token, spender));
        }

        if let Some(rep_node) = arena.get_mut(rep)
            && let FlowNodePayload::Approval {
                amount,
                requires_zero_reset,
                ..
            } = &mut rep_node.payload
        {
            *amount = total_amount;
            *requires_zero_reset = any_needs_reset;
            if let Some(first_in) = rep_node.token_in.first_mut()
                && !matches_u128_decimal(&first_in.amount_raw, total_amount)
            {
                first_in.amount_raw = total_amount.to_string();
            }
        }

        // Apply `config.zero_reset_tokens` policy to EVERY surviving unmerged approval vertex in
        // `indices` too (e.g., `approve1 -> swap1 -> approve2` for Mainnet USDT where `approve2`
        // cannot coalesce into `approve1` due to the intervening swap!).
        for idx in unmerged {
            if let Some(node) = arena.get_mut(idx)
                && let FlowNodePayload::Approval {
                    requires_zero_reset,
                    ..
                } = &mut node.payload
            {
                *requires_zero_reset = true;
            }
        }

        for &dup in mergeable.iter().skip(1) {
            if let Some(node) = arena.get_mut(dup) {
                node.state = NodeStateDto::OptimizedAway;
            }
            record_replacement(replacements, dup, rep);
            mutated = TopologyChange::Mutated;
            acc.coalesced_approvals_count = acc.coalesced_approvals_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_APPROVAL);
        }
    }

    Ok(mutated)
}

/// 1C. Pools identical shared gauge claim actions targeting the same
/// `(chain, custody_domain, protocol, gauge, availability, wave)` whenever contraction is safe.
fn pool_gauge_claims(
    arena: &mut FlowDagArena,
    grouped: Vec<GroupIndices>,
    state: &mut ContractionState,
    replacements: &mut [Option<GraphIdx>],
    acc: &mut OptimizationAccumulator,
) -> TopologyChange {
    let mut mutated = TopologyChange::Unchanged;
    for mut indices in grouped {
        indices.sort_unstable();
        let Some(&rep) = indices.first() else {
            continue;
        };
        let tail = indices.get(1..).unwrap_or_default();
        let mut rep_cache = FixedRepCache::new();
        for (pos, &dup) in tail.iter().enumerate() {
            let remaining_after = tail.len().saturating_sub(pos.saturating_add(1));
            if !rep_cache.can_contract_safely(state, rep, dup, remaining_after) {
                continue;
            }
            let dup_edges = state.incident_edges(dup);
            state.record_contraction(rep, dup);
            rep_cache.on_contracted(dup_edges);
            if let Some(node) = arena.get_mut(dup) {
                node.state = NodeStateDto::OptimizedAway;
            }
            record_replacement(replacements, dup, rep);
            mutated = TopologyChange::Mutated;
            acc.pooled_claims_count = acc.pooled_claims_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_CLAIM);
        }
    }
    mutated
}

#[cfg(test)]
mod indexed_adjacency_parity_tests {
    use std::collections::BTreeSet;

    use alloy_primitives::{Address, B256};
    use bytes::Bytes;
    use hpm_domain::{
        AssetId, Availability, BatchId, Chain, DependencyKind, ExecutionTarget, FlowNodeKind,
        GraphIdx, NodeStateDto, Stage,
    };
    use hpm_execution_ir::CustodyDomain;
    use smallvec::{SmallVec, smallvec};

    use super::{ContractionState, HUB_INDEX_THRESHOLD, IndexedAdjacency, run_pass1_pooling};
    use crate::dag::{
        FlowDagArena, FlowGraphEdge, FlowNodePayload, FlowVertex, MakinaLockStatus,
        PreAsyncSafetyFlags,
    };
    use crate::passes::{FlowPlannerConfig, OptimizationAccumulator};

    fn sorted_unique(list: &[usize]) -> Vec<usize> {
        list.iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn make_test_vertex(
        label: String,
        kind: FlowNodeKind,
        payload: FlowNodePayload,
        owner: Address,
        executor: Address,
    ) -> FlowVertex {
        FlowVertex {
            idx: GraphIdx(0),
            label,
            kind,
            chain: Chain::Base,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Multicall3,
            sender: owner,
            executor,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state: NodeStateDto::Ready,
            custody: Some(CustodyDomain {
                chain: Chain::Base,
                owner,
                scope_tag: "treasury".to_owned(),
            }),
            resources: smallvec![],
            entitlements: smallvec![],
            token_in: smallvec![],
            token_out: smallvec![],
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::default(),
            payload,
            source_span: None,
        }
    }

    #[test]
    fn indexed_adjacency_matches_linear_retain_across_threshold_and_parallel_edges() {
        let total_nodes = HUB_INDEX_THRESHOLD * 3 + 2;
        let mut lists: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); total_nodes];
        let hub0 = lists.first_mut().expect("hub 0");
        for dst in 1..total_nodes {
            hub0.push(dst);
            if dst % 5 == 0 {
                hub0.push(dst);
            }
        }
        let mut ref_hub = lists.first().cloned().expect("hub 0");
        let mut indexed = IndexedAdjacency::from_lists(lists);

        for cand in 2..=64 {
            let opt_added = indexed.replace_neighbor(0, cand, 1);
            let mut ref_had = false;
            ref_hub.retain(|u| {
                if *u == 1 {
                    ref_had = true;
                }
                *u != cand
            });
            let ref_added = if ref_had {
                false
            } else {
                ref_hub.push(1);
                true
            };
            assert_eq!(opt_added, ref_added, "mismatch on cand={cand}");
            assert_eq!(
                sorted_unique(indexed.get(0).expect("hub 0")),
                sorted_unique(&ref_hub),
                "neighbor set mismatch after cand={cand}"
            );
        }

        let new_node = total_nodes + 1;
        indexed.ensure_node(new_node);
        let opt_added = indexed.replace_neighbor(0, 65, new_node);
        ref_hub.retain(|u| *u != 65);
        ref_hub.push(new_node);
        assert!(opt_added);
        assert_eq!(
            sorted_unique(indexed.get(0).expect("hub 0")),
            sorted_unique(&ref_hub)
        );

        for rem in [1, 66, 70, new_node] {
            indexed.remove_neighbor(0, rem);
            ref_hub.retain(|u| *u != rem);
            assert_eq!(
                sorted_unique(indexed.get(0).expect("hub 0")),
                sorted_unique(&ref_hub)
            );
        }
    }

    #[test]
    fn pooling_rechecks_paths_after_a_merge_breaks_forward_order() {
        let mut arena = FlowDagArena::new();
        let owner = Address::repeat_byte(0x11);
        let spender = Address::repeat_byte(0x22);
        for (i, token) in [1u8, 1, 2, 3, 3, 2].into_iter().enumerate() {
            arena
                .push_vertex(make_test_vertex(
                    format!("approve_{i}"),
                    FlowNodeKind::Update,
                    FlowNodePayload::Approval {
                        token: Address::repeat_byte(token),
                        spender,
                        amount: 10,
                        requires_zero_reset: false,
                    },
                    owner,
                    spender,
                ))
                .expect("approval");
        }
        // First contract 1 into 0. Merging 5 into 2 then creates 3 -> 2 -> 4.
        // Looking only at 4's immediate predecessor would wrongly merge 3 and 4.
        for (from, to) in [(0, 1), (1, 2), (1, 3), (2, 4), (3, 5)] {
            arena
                .push_edge(FlowGraphEdge {
                    from: GraphIdx(from),
                    to: GraphIdx(to),
                    kind: DependencyKind::ResourceOrder,
                    asset: None,
                    amount_raw: None,
                    base_value_raw: None,
                })
                .expect("edge");
        }
        let cfg = FlowPlannerConfig::new(AssetId::native(Chain::Base));
        let mut acc = OptimizationAccumulator::default();
        run_pass1_pooling(&mut arena, &cfg, &mut acc).expect("pooling");
        assert_eq!(acc.coalesced_approvals_count, 2);
        assert!(arena.has_path(GraphIdx(3), GraphIdx(4)));
        assert_eq!(
            arena.get(GraphIdx(4)).expect("fourth").state,
            NodeStateDto::Ready
        );
        assert!(arena.topo_order_verified().is_ok());
    }

    #[test]
    fn pass1_hub_pooling_preserves_cycle_safety_and_reduces_approvals_and_reads() {
        let owner = Address::repeat_byte(0x11);
        let executor = Address::repeat_byte(0x33);
        let token = Address::repeat_byte(0xAA);
        let spender = Address::repeat_byte(0xBB);
        let base = AssetId::erc20(Chain::Base, token);
        let mut arena = FlowDagArena::new();

        let mk_read = |label: &str, snap: u8, target: u8, sel: [u8; 4]| {
            make_test_vertex(
                label.to_owned(),
                FlowNodeKind::OffchainRead,
                FlowNodePayload::OffchainRead {
                    snapshot_id: B256::repeat_byte(snap),
                    target: Address::repeat_byte(target),
                    selector: sel,
                    encoded_args: Bytes::from_static(&[9u8; 32]),
                },
                owner,
                executor,
            )
        };
        let mk_edge = |from: GraphIdx, to: GraphIdx| FlowGraphEdge {
            from,
            to,
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        };

        let hub_in = arena
            .push_vertex(mk_read("hub_in", 1, 9, [1, 2, 3, 4]))
            .expect("hub_in");
        let hub_out = arena
            .push_vertex(mk_read("hub_out", 2, 10, [5, 6, 7, 8]))
            .expect("hub_out");

        let count = 128usize;
        for i in 0..count {
            let app = arena
                .push_vertex(make_test_vertex(
                    format!("approve_{i}"),
                    FlowNodeKind::Update,
                    FlowNodePayload::Approval {
                        token,
                        spender,
                        amount: 100,
                        requires_zero_reset: false,
                    },
                    owner,
                    executor,
                ))
                .expect("approve");
            arena.push_edge(mk_edge(hub_in, app)).expect("edge in");
            arena.push_edge(mk_edge(app, hub_out)).expect("edge out");
        }

        let mid = arena
            .push_vertex(mk_read("intervening", 3, 11, [9, 9, 9, 9]))
            .expect("mid");
        let blocked = arena
            .push_vertex(make_test_vertex(
                "approve_blocked".to_owned(),
                FlowNodeKind::Update,
                FlowNodePayload::Approval {
                    token,
                    spender,
                    amount: 55,
                    requires_zero_reset: false,
                },
                owner,
                executor,
            ))
            .expect("blocked");
        arena
            .push_edge(mk_edge(hub_out, mid))
            .expect("hub_out -> mid");
        arena
            .push_edge(mk_edge(mid, blocked))
            .expect("mid -> blocked");

        let cfg = FlowPlannerConfig::new(base);
        let mut acc = OptimizationAccumulator::default();
        run_pass1_pooling(&mut arena, &cfg, &mut acc).expect("pass 1 pooling");

        assert_eq!(
            acc.coalesced_approvals_count,
            u32::try_from(count - 1).expect("u32")
        );
        assert_eq!(
            arena.get(blocked).expect("blocked").state,
            NodeStateDto::Ready,
            "approval behind intervening hub_out -> mid path must NOT coalesce"
        );
        assert!(
            arena.topo_order_verified().is_ok(),
            "contracted DAG must remain strictly acyclic"
        );
        let mut state = ContractionState::from_arena(&arena);
        assert!(!state.can_contract_safely(GraphIdx(2), blocked));
    }

    #[test]
    fn update_len_ge_2_matches_fresh_mark_across_random_dags_and_cyclic_graphs() {
        use crate::dag::{LenGe2Update, ReachabilityScratch};

        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            seed
        };

        for cyclic in [false, true] {
            for trial in 0..200usize {
                let n = 8 + usize::try_from(next_u64() % 18).expect("usize");
                let n_u64 = u64::try_from(n).expect("u64");
                let mut adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); n];
                let edge_budget = n * 2 + usize::try_from(next_u64() % 20).expect("usize");
                for _ in 0..edge_budget {
                    let u = usize::try_from(next_u64() % n_u64).expect("usize");
                    let v = usize::try_from(next_u64() % n_u64).expect("usize");
                    let (src, dst) = if cyclic || u < v {
                        (u, v)
                    } else if v < u {
                        (v, u)
                    } else {
                        continue;
                    };
                    if let Some(list) = adj.get_mut(src) {
                        list.push(dst);
                    }
                }

                let mut inc = ReachabilityScratch::with_nodes(n);
                let mut fresh = ReachabilityScratch::with_nodes(n);
                let mut prev: Option<usize> = None;
                let mut saw_extended = false;

                for step in 0..(n * 2) {
                    let cur = if step < n {
                        n - 1 - step
                    } else {
                        usize::try_from(next_u64() % n_u64).expect("usize")
                    };
                    if let Some(p) = prev {
                        if inc.update_len_ge_2(&adj, p, cur) == LenGe2Update::ExtendedPrev {
                            saw_extended = true;
                        }
                        let _ = inc.update_len_ge_2_aux(&adj, p, cur);
                    } else {
                        inc.mark_len_ge_2(&adj, cur);
                        inc.mark_len_ge_2_aux(&adj, cur);
                    }
                    fresh.mark_len_ge_2(&adj, cur);
                    for v in 0..n {
                        assert_eq!(
                            inc.is_marked(v),
                            fresh.is_marked(v),
                            "primary mismatch cyclic={cyclic} trial={trial} step={step} cur={cur} v={v}"
                        );
                        assert_eq!(
                            inc.is_aux_marked(v),
                            fresh.is_marked(v),
                            "aux mismatch cyclic={cyclic} trial={trial} step={step} cur={cur} v={v}"
                        );
                    }
                    prev = Some(cur);
                }
                let _ = saw_extended;
            }
        }
    }

    #[test]
    fn pass1_reverse_multi_hop_chain_and_parallel_reads_parity() {
        let owner = Address::repeat_byte(0x11);
        let executor = Address::repeat_byte(0x22);
        let target = Address::repeat_byte(0x33);
        let token = Address::repeat_byte(0x44);
        let spender = Address::repeat_byte(0x55);
        let snap = B256::repeat_byte(0x77);
        let base = AssetId::erc20(Chain::Base, token);

        let mk_edge = |from: GraphIdx, to: GraphIdx| FlowGraphEdge {
            from,
            to,
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        };

        let mut arena = FlowDagArena::new();
        let mut reads = Vec::new();
        for i in 0..24usize {
            let r = arena
                .push_vertex(make_test_vertex(
                    format!("r_{i}"),
                    FlowNodeKind::OffchainRead,
                    FlowNodePayload::OffchainRead {
                        snapshot_id: snap,
                        target,
                        selector: [1, 2, 3, 4],
                        encoded_args: Bytes::from_static(&[9u8; 32]),
                    },
                    owner,
                    executor,
                ))
                .expect("read");
            reads.push(r);
        }
        // Reverse 3-hop chain on reads[0..20]: R_{i+1} -> m1 -> m2 -> R_i
        for window in reads.get(..20).expect("chain").windows(2) {
            let &[lo, hi] = window else { continue };
            let m1 = arena
                .push_vertex(make_test_vertex(
                    format!("m1_{}", lo.0),
                    FlowNodeKind::Update,
                    FlowNodePayload::Generic,
                    owner,
                    executor,
                ))
                .expect("m1");
            let m2 = arena
                .push_vertex(make_test_vertex(
                    format!("m2_{}", lo.0),
                    FlowNodeKind::ConvexSwap,
                    FlowNodePayload::Generic,
                    owner,
                    executor,
                ))
                .expect("m2");
            arena.push_edge(mk_edge(hi, m1)).expect("e1");
            arena.push_edge(mk_edge(m1, m2)).expect("e2");
            arena.push_edge(mk_edge(m2, lo)).expect("e3");
        }
        let mut app = make_test_vertex(
            "singleton_usdt".to_owned(),
            FlowNodeKind::Update,
            FlowNodePayload::Approval {
                token,
                spender,
                amount: 1234,
                requires_zero_reset: false,
            },
            owner,
            executor,
        );
        app.token_in.push(hpm_domain::TokenAmountDto {
            asset: base,
            amount_raw: String::from("001234"),
            display: String::from("1234"),
        });
        let app_idx = arena.push_vertex(app).expect("app");

        let mut cfg = FlowPlannerConfig::new(base);
        cfg.zero_reset_tokens.insert((Chain::Base, token));
        let mut acc = OptimizationAccumulator::default();
        run_pass1_pooling(&mut arena, &cfg, &mut acc).expect("pass 1");

        assert_eq!(acc.pooled_reads_count, 4, "4 parallel reads must pool");
        assert_eq!(
            acc.zero_reset_approvals,
            vec![(Chain::Base, token, spender)]
        );
        let app_v = arena.get(app_idx).expect("app_v");
        assert!(matches!(
            app_v.payload,
            FlowNodePayload::Approval {
                requires_zero_reset: true,
                amount: 1234,
                ..
            }
        ));
        assert_eq!(app_v.token_in.first().expect("token_in").amount_raw, "1234");
        assert!(arena.topo_order_verified().is_ok());
    }

    #[test]
    fn pass1_lazy_singleton_path_syncs_amount_raw_without_contraction_state() {
        let owner = Address::repeat_byte(0x11);
        let executor = Address::repeat_byte(0x22);
        let token = Address::repeat_byte(0x44);
        let spender = Address::repeat_byte(0x55);
        let base = AssetId::erc20(Chain::Base, token);

        let mut solo = FlowDagArena::new();
        let mut s_app = make_test_vertex(
            "solo_sync".to_owned(),
            FlowNodeKind::Update,
            FlowNodePayload::Approval {
                token,
                spender,
                amount: 999,
                requires_zero_reset: false,
            },
            owner,
            executor,
        );
        s_app.token_in.push(hpm_domain::TokenAmountDto {
            asset: base,
            amount_raw: String::from("stale"),
            display: String::from("999"),
        });
        let s_idx = solo.push_vertex(s_app).expect("s_app");
        let cfg_plain = FlowPlannerConfig::new(base);
        let mut acc_plain = OptimizationAccumulator::default();
        run_pass1_pooling(&mut solo, &cfg_plain, &mut acc_plain).expect("solo pass1");
        assert_eq!(
            solo.get(s_idx)
                .expect("s")
                .token_in
                .first()
                .expect("token_in")
                .amount_raw,
            "999"
        );
        assert_eq!(acc_plain.zero_reset_approvals.len(), 0);
    }
}

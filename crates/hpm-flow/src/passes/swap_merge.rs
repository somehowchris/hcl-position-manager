//! Pass 3 — Unified Multi-Position Swap Consolidation (`SPEC-02 §2.3`).
//!
//! Merges compatible same-pair/same-epoch swaps into a single consolidated swap node ONLY when:
//! 1. Merged execution is cycle-free;
//! 2. A pinned joint quote is available (or opt-in offline conservative estimate is selected) AND
//!    net-of-gas merged output beats or equals isolated execution;
//! 3. The exact strongest-child aggregate floor under pro-rata floor rounding
//!    (`R_min = max(sum(m_i), max_i ceil(m_i * W / w_i))`) satisfies `R_min <= merged_expected_out`
//!    AND every individual child's `min_amount_out` holds even at worst-case `R = R_min` (never
//!    sealing a weaker naive `sum(m_i)` floor that could yield `81:9` on `[80, 10]`); AND
//! 4. Deterministic pro-rata attribution (`hpm_kernel::pro_rata_allocate_u128`) passes
//!    `hpm_kernel::verify_flow_rewrite`.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};

use alloy_primitives::U256;
use hpm_domain::{
    AssetId, Chain, DiagCode, Diagnostic, FlowNodeKind, GraphIdx, NodeStateDto, TokenAmountDto,
};
use hpm_kernel::{Rounding, checked_mul_div_u128, pro_rata_allocate_u128, verify_flow_rewrite};
use smallvec::{SmallVec, smallvec};

use crate::dag::{
    FlowDagArena, FlowNodePayload, FlowVertex, MakinaLockStatus, ReachabilityScratch,
};
use crate::error::FlowGraphError;
use crate::passes::pooling::IndexedAdjacency;
use crate::passes::{
    AvailabilityKey, CustodyKeyRef, FlowPlannerConfig, OptimizationAccumulator, SwapConsolidation,
    SwapGroupFeeDelta, SwapGroupQuote, SwapMergePolicy, SwapQuoteProvenance, TopologyChange,
};

/// Conservative per-extra-leg gas overhead saved by consolidating same-pair swaps in one route.
const CONSERVATIVE_PER_LEG_GAS_OVERHEAD: u64 = 65_000;

/// Vertex degree bit: vertex has at least one valid outgoing edge.
const DEG_HAS_OUT: u8 = 1 << 0;

/// Vertex degree bit: vertex has at least one valid incoming edge.
const DEG_HAS_IN: u8 = 1 << 1;

/// Maximum Bellman-Ford relaxation passes attempted to certify a strict topological leveling
/// without building full adjacency structures.
const MAX_LEVEL_RELAX_PASSES: usize = 6;

const BITSET_MIN_GROUPS: usize = 4;
const LIVE_REFRESH_STREAK: usize = 4;
const MAX_BUCKET_LEVEL: u32 = 65_536;

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Fast non-cryptographic 64-bit hasher for bounded in-memory grouping and dedup tables.
struct FastHash64(u64);

#[derive(Clone, Copy, Default)]
struct FastBuildHasher;

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHash64;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHash64(0x9e37_79b9_7f4a_7c15)
    }
}

impl Hasher for FastHash64 {
    #[inline]
    fn finish(&self) -> u64 {
        mix64(self.0)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0
            ^ u64::try_from(bytes.len())
                .unwrap_or(0)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &c in chunks {
            h = (h ^ u64::from_ne_bytes(c))
                .wrapping_mul(0x517c_c1b7_2722_0a95)
                .rotate_left(27);
        }
        for &b in rem {
            h = (h ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }
}

/// Compact flat CSR outgoing adjacency (`O(V + E)`, 2 flat `Vec<u32>` allocations).
struct FlatOutCsr {
    offsets: Vec<u32>,
    targets: Vec<u32>,
}

impl FlatOutCsr {
    fn build(arena: &FlowDagArena) -> Option<Self> {
        let n = arena.node_count();
        let _ = u32::try_from(n).ok()?;
        let _ = u32::try_from(arena.edge_count()).ok()?;
        let mut counts = vec![0u32; n];
        for edge in arena.edges() {
            let u = usize::try_from(edge.from.0).ok()?;
            let _ = usize::try_from(edge.to.0).ok().filter(|&v| v < n)?;
            let slot = counts.get_mut(u)?;
            *slot = slot.checked_add(1)?;
        }
        let mut offsets = Vec::with_capacity(n.saturating_add(1));
        let mut cursor = 0u32;
        offsets.push(0);
        for c in &mut counts {
            let deg = *c;
            *c = cursor;
            cursor = cursor.checked_add(deg)?;
            offsets.push(cursor);
        }
        let mut targets = vec![0u32; usize::try_from(cursor).ok()?];
        for edge in arena.edges() {
            let u = usize::try_from(edge.from.0).ok()?;
            let pos = counts.get_mut(u)?;
            *targets.get_mut(usize::try_from(*pos).ok()?)? = edge.to.0;
            *pos = pos.saturating_add(1);
        }
        Some(Self { offsets, targets })
    }

    #[inline]
    fn neighbors(&self, u: usize) -> &[u32] {
        let (Some(&s), Some(&e)) = (self.offsets.get(u), self.offsets.get(u.saturating_add(1)))
        else {
            return &[];
        };
        let (Ok(s), Ok(e)) = (usize::try_from(s), usize::try_from(e)) else {
            return &[];
        };
        self.targets.get(s..e).unwrap_or(&[])
    }

    fn compute_levels_and_degrees(&self, topo: &[GraphIdx]) -> (Vec<u32>, Vec<u8>) {
        let n = self.offsets.len().saturating_sub(1);
        let mut levels = vec![0u32; n];
        let mut deg_flags = vec![0u8; n];
        for &u in topo {
            let Ok(u_i) = usize::try_from(u.0) else {
                continue;
            };
            let nbrs = self.neighbors(u_i);
            if nbrs.is_empty() {
                continue;
            }
            if let Some(uf) = deg_flags.get_mut(u_i) {
                *uf |= DEG_HAS_OUT;
            }
            let next_lvl = levels.get(u_i).copied().unwrap_or(0).saturating_add(1);
            for &v_u32 in nbrs {
                if let Ok(v_i) = usize::try_from(v_u32) {
                    if let Some(vf) = deg_flags.get_mut(v_i) {
                        *vf |= DEG_HAS_IN;
                    }
                    if let Some(lv) = levels.get_mut(v_i)
                        && *lv < next_lvl
                    {
                        *lv = next_lvl;
                    }
                }
            }
        }
        (levels, deg_flags)
    }

    fn static_bitset_blocked(&self, topo: &[GraphIdx], grouped: &[SwapGroupBucket]) -> Vec<bool> {
        let n = self.offsets.len().saturating_sub(1);
        let mut blocked = vec![false; grouped.len()];
        let mut own = vec![0u64; n];
        let mut reach = vec![0u64; n];
        for (chunk_idx, chunk) in grouped.chunks(64).enumerate() {
            let base = chunk_idx.saturating_mul(64);
            own.fill(0);
            reach.fill(0);
            for (bit, group) in chunk.iter().enumerate() {
                mark_group_bitset(&mut own, &group.members, 1u64 << bit);
            }
            let mask = sweep_bitset_64(
                topo.iter().rev().filter_map(|u| usize::try_from(u.0).ok()),
                &own,
                &mut reach,
                |u_i, r| {
                    let mut acc = 0u64;
                    for &v in self.neighbors(u_i) {
                        if let Ok(v_i) = usize::try_from(v) {
                            acc |= r.get(v_i).copied().unwrap_or(0);
                        }
                    }
                    acc
                },
            );
            for bit in 0..chunk.len() {
                if ((mask >> bit) & 1) != 0
                    && let Some(slot) = blocked.get_mut(base.saturating_add(bit))
                {
                    *slot = true;
                }
            }
        }
        blocked
    }
}

#[inline]
fn mark_group_bitset(own: &mut [u64], members: &[GraphIdx], mask: u64) {
    for &m in members {
        if let Ok(m_i) = usize::try_from(m.0)
            && let Some(slot) = own.get_mut(m_i)
        {
            *slot |= mask;
        }
    }
}

#[inline]
fn sweep_bitset_64(
    rev_order: impl Iterator<Item = usize>,
    own: &[u64],
    reach: &mut [u64],
    mut or_succs: impl FnMut(usize, &[u64]) -> u64,
) -> u64 {
    let mut has_path_mask = 0u64;
    for u_i in rev_order {
        let strict_down = or_succs(u_i, reach);
        let own_u = own.get(u_i).copied().unwrap_or(0);
        has_path_mask |= own_u & strict_down;
        if let Some(slot) = reach.get_mut(u_i) {
            *slot = own_u | strict_down;
        }
    }
    has_path_mask
}

/// Returns `true` iff every group's members lie in pairwise distinct weakly connected components
/// even under the over-approximation where every group merges its members' components.
fn all_groups_strictly_wcc_disjoint(arena: &FlowDagArena, grouped: &[SwapGroupBucket]) -> bool {
    let n = arena.node_count();
    let Ok(_) = u32::try_from(n) else {
        return false;
    };
    let mut parent: Vec<u32> = (0..n).filter_map(|i| u32::try_from(i).ok()).collect();
    if parent.len() != n {
        return false;
    }
    let find = |parent: &mut [u32], mut x: usize| -> usize {
        while let Some(&p) = parent.get(x) {
            let pu = usize::try_from(p).unwrap_or(x);
            if pu == x {
                break;
            }
            let gp = parent.get(pu).copied().unwrap_or(p);
            if let Some(slot) = parent.get_mut(x) {
                *slot = gp;
            }
            x = usize::try_from(gp).unwrap_or(pu);
        }
        x
    };
    let union = |parent: &mut [u32], a: usize, b: usize| -> usize {
        let (ra, rb) = (find(parent, a), find(parent, b));
        let (keep, drop) = if ra <= rb { (ra, rb) } else { (rb, ra) };
        if let Some(slot) = parent.get_mut(drop) {
            *slot = u32::try_from(keep).unwrap_or(u32::MAX);
        }
        keep
    };
    for edge in arena.edges() {
        let (Ok(u), Ok(v)) = (usize::try_from(edge.from.0), usize::try_from(edge.to.0)) else {
            return false;
        };
        if u >= n || v >= n {
            return false;
        }
        let _ = union(&mut parent, u, v);
    }
    let mut seen: SmallVec<[usize; 8]> = SmallVec::new();
    for group in grouped {
        seen.clear();
        for &m in &group.members {
            let Some(m_i) = usize::try_from(m.0).ok().filter(|&i| i < n) else {
                return false;
            };
            let r = find(&mut parent, m_i);
            if seen.contains(&r) {
                return false;
            }
            seen.push(r);
        }
        if let Some((&first, rest)) = seen.split_first() {
            let mut acc = first;
            for &other in rest {
                acc = union(&mut parent, acc, other);
            }
        }
    }
    true
}

/// Runs Pass 3 (Unified Swap Consolidation) on `arena`.
///
/// # Errors
///
/// Returns [`FlowGraphError`] on overflow, arena capacity exhaustion, or kernel math error.
pub fn run_pass3_swap_merge(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let mut cached_topo = None;
    run_pass3_swap_merge_with_topo(arena, config, acc, &mut cached_topo)
}

struct SwapGroupBucket {
    chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    max_slippage_bps: u32,
    members: Vec<GraphIdx>,
}

impl SwapGroupBucket {
    fn has_ordered_pair(&self, chains: &[usize]) -> bool {
        let mut seen: SmallVec<[usize; 16]> = SmallVec::with_capacity(self.members.len());
        for &m in &self.members {
            if let Ok(i) = usize::try_from(m.0)
                && let Some(&head) = chains.get(i)
            {
                seen.push(head);
            }
        }
        seen.sort_unstable();
        seen.array_windows().any(|&[a, b]| a == b)
    }
}

enum ExplicitQuoteScan {
    /// Policy can merge without an explicit table entry, or canonical/overflow invariants did not
    /// hold and full unpruned grouping is required.
    FullGrouping,
    /// Canonical IDs and non-overflowing global sums hold, and fewer than two eligible swaps match
    /// any explicit quote pair (including empty tables); Pass 3 is a guaranteed no-op.
    SkipPass,
    /// Canonical IDs and non-overflowing global sums hold; only swaps matching an explicit table
    /// `(chain, asset_in, asset_out)` pair can ever resolve a quote.
    FilterByTablePairs,
}

enum GroupSlots {
    One(GraphIdx),
    Many(Vec<GraphIdx>),
}

struct GroupAccum {
    slots: GroupSlots,
    total_in: u128,
}

fn policy_has_pair(
    policy: &SwapMergePolicy,
    chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
) -> bool {
    let lo = (chain, asset_in, asset_out, 0u128);
    let hi = (chain, asset_in, asset_out, u128::MAX);
    match policy {
        SwapMergePolicy::ExplicitQuotes(table) => table.range(lo..=hi).next().is_some(),
        SwapMergePolicy::ExplicitPricedQuotes(table) => table.range(lo..=hi).next().is_some(),
        SwapMergePolicy::SimulatedConservativeEstimate => true,
    }
}

fn policy_has_exact_quote(
    policy: &SwapMergePolicy,
    chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    total_in: u128,
) -> bool {
    let key = (chain, asset_in, asset_out, total_in);
    match policy {
        SwapMergePolicy::ExplicitQuotes(table) => table.contains_key(&key),
        SwapMergePolicy::ExplicitPricedQuotes(table) => table.contains_key(&key),
        SwapMergePolicy::SimulatedConservativeEstimate => true,
    }
}

fn cached_policy_has_pair(
    policy: &SwapMergePolicy,
    pair: (Chain, AssetId, AssetId),
    last_pair: &mut Option<((Chain, AssetId, AssetId), bool)>,
) -> bool {
    match *last_pair {
        Some((cached, hit)) if cached == pair => hit,
        _ => {
            let hit = policy_has_pair(policy, pair.0, pair.1, pair.2);
            *last_pair = Some((pair, hit));
            hit
        }
    }
}

/// Zero-allocation pre-screen for explicit-quote policies.
///
/// Proves canonical vertex IDs (`v.idx == GraphIdx(slot)`) and non-overflowing global `amount_in`
/// and `expected_out` sums so Pass 3 can safely skip no-op work or restrict grouping to pairs
/// present in the quote table without changing overflow or aliased-ID error behavior.
fn scan_explicit_quote_feasibility(
    arena: &FlowDagArena,
    policy: &SwapMergePolicy,
) -> ExplicitQuoteScan {
    let table_is_empty = match policy {
        SwapMergePolicy::ExplicitQuotes(table) => table.is_empty(),
        SwapMergePolicy::ExplicitPricedQuotes(table) => table.is_empty(),
        SwapMergePolicy::SimulatedConservativeEstimate => return ExplicitQuoteScan::FullGrouping,
    };

    let mut global_in: u128 = 0;
    let mut global_out: u128 = 0;
    let mut matching_swaps: usize = 0;
    let mut last_pair: Option<((Chain, AssetId, AssetId), bool)> = None;

    for (slot, vertex) in arena.vertices().iter().enumerate() {
        if usize::try_from(vertex.idx.0) != Ok(slot) {
            return ExplicitQuoteScan::FullGrouping;
        }
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::SwapLeg {
            asset_in,
            asset_out,
            amount_in,
            expected_out,
            exact_min_amount_out,
            ..
        } = vertex.payload
        {
            if amount_in == 0 || exact_min_amount_out.is_some_and(|v| u128::try_from(v).is_err()) {
                continue;
            }
            let Some(next_in) = global_in.checked_add(amount_in) else {
                return ExplicitQuoteScan::FullGrouping;
            };
            let Some(next_out) = global_out.checked_add(expected_out) else {
                return ExplicitQuoteScan::FullGrouping;
            };
            global_in = next_in;
            global_out = next_out;

            if !table_is_empty
                && matching_swaps < 2
                && cached_policy_has_pair(
                    policy,
                    (vertex.chain, asset_in, asset_out),
                    &mut last_pair,
                )
            {
                matching_swaps = matching_swaps.saturating_add(1);
            }
        }
    }

    if table_is_empty || matching_swaps < 2 {
        ExplicitQuoteScan::SkipPass
    } else {
        ExplicitQuoteScan::FilterByTablePairs
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupFilter {
    Unfiltered,
    ExplicitTablePairs,
}

fn collect_swap_groups(
    arena: &FlowDagArena,
    policy: &SwapMergePolicy,
    filter: GroupFilter,
) -> (Vec<SwapGroupBucket>, bool) {
    type SwapKey<'a> = (
        Chain,
        CustodyKeyRef<'a>,
        u16,
        AvailabilityKey,
        AssetId,
        AssetId,
        u32,
    );

    let mut groups: HashMap<SwapKey<'_>, GroupAccum, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(arena.node_count().min(256), FastBuildHasher);
    let mut canonical_ids = true;
    let mut last_pair: Option<((Chain, AssetId, AssetId), bool)> = None;

    for (slot, vertex) in arena.vertices().iter().enumerate() {
        if usize::try_from(vertex.idx.0) != Ok(slot) {
            canonical_ids = false;
        }
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::SwapLeg {
            asset_in,
            asset_out,
            amount_in,
            exact_min_amount_out,
            max_slippage_bps,
            ..
        } = vertex.payload
        {
            if amount_in == 0 || exact_min_amount_out.is_some_and(|v| u128::try_from(v).is_err()) {
                continue;
            }
            if filter == GroupFilter::ExplicitTablePairs
                && !cached_policy_has_pair(
                    policy,
                    (vertex.chain, asset_in, asset_out),
                    &mut last_pair,
                )
            {
                continue;
            }
            let key = (
                vertex.chain,
                CustodyKeyRef::from_vertex(vertex),
                vertex.wave,
                AvailabilityKey::from(vertex.availability),
                asset_in,
                asset_out,
                max_slippage_bps,
            );
            match groups.entry(key) {
                std::collections::hash_map::Entry::Vacant(slot_entry) => {
                    slot_entry.insert(GroupAccum {
                        slots: GroupSlots::One(vertex.idx),
                        total_in: amount_in,
                    });
                }
                std::collections::hash_map::Entry::Occupied(mut slot_entry) => {
                    let accum = slot_entry.get_mut();
                    accum.total_in = accum.total_in.saturating_add(amount_in);
                    match &mut accum.slots {
                        GroupSlots::One(first) => {
                            let first_idx = *first;
                            accum.slots = GroupSlots::Many(vec![first_idx, vertex.idx]);
                        }
                        GroupSlots::Many(members) => members.push(vertex.idx),
                    }
                }
            }
        }
    }
    let mut multi: Vec<(SwapKey<'_>, SwapGroupBucket)> = groups
        .into_iter()
        .filter_map(|(k, accum)| {
            let GroupSlots::Many(members) = accum.slots else {
                return None;
            };
            let (chain, _, _, _, asset_in, asset_out, max_slippage_bps) = k;
            if filter == GroupFilter::ExplicitTablePairs
                && !policy_has_exact_quote(policy, chain, asset_in, asset_out, accum.total_in)
            {
                return None;
            }
            Some((
                k,
                SwapGroupBucket {
                    chain,
                    asset_in,
                    asset_out,
                    max_slippage_bps,
                    members,
                },
            ))
        })
        .collect();
    multi.sort_unstable_by_key(|(ka, _)| *ka);
    (multi.into_iter().map(|(_, b)| b).collect(), canonical_ids)
}

/// Attempts to certify a strict topological leveling (`levels[u] < levels[v]` for every edge
/// `u -> v`) and collect per-vertex in/out degree flags directly from `arena.edges()` without
/// building adjacency lists.
///
/// Returns `None` if any edge handle is invalid, counts exceed `u32::MAX`, or relaxation does not
/// converge within [`MAX_LEVEL_RELAX_PASSES`] passes (e.g., cycles or deep reverse-ordered DAGs).
fn try_compute_strict_levels_and_degrees(arena: &FlowDagArena) -> Option<(Vec<u32>, Vec<u8>)> {
    let n = arena.node_count();
    let _ = u32::try_from(n).ok()?;
    let _ = u32::try_from(arena.edge_count()).ok()?;

    let mut levels = vec![0u32; n];
    let mut deg_flags = vec![0u8; n];

    for pass in 0..MAX_LEVEL_RELAX_PASSES {
        let mut changed = false;
        for edge in arena.edges() {
            let u = usize::try_from(edge.from.0).ok()?;
            let v = usize::try_from(edge.to.0).ok()?;
            if pass == 0 {
                let u_flag = deg_flags.get_mut(u)?;
                *u_flag |= DEG_HAS_OUT;
                let v_flag = deg_flags.get_mut(v)?;
                *v_flag |= DEG_HAS_IN;
            }
            let lu = levels.get(u).copied()?;
            let next = lu.checked_add(1)?;
            let lv = levels.get_mut(v)?;
            if *lv < next {
                *lv = next;
                changed = true;
            }
        }
        if !changed {
            return Some((levels, deg_flags));
        }
    }

    None
}

/// Returns `true` iff every member of `members` shares the same strict topological level, OR every
/// member is a pure sink (`!DEG_HAS_OUT`), OR every member is a pure source (`!DEG_HAS_IN`).
///
/// Contracting any disjoint collection of such groups in sequence preserves the strict leveling
/// `levels[u] < levels[v]` across every remaining edge and can never introduce a cycle.
fn group_is_level_preserving(members: &[GraphIdx], levels: &[u32], deg_flags: &[u8]) -> bool {
    let Some((&first, rest)) = members.split_first() else {
        return false;
    };
    let Ok(first_i) = usize::try_from(first.0) else {
        return false;
    };
    let (Some(&first_lvl), Some(&first_flags)) = (levels.get(first_i), deg_flags.get(first_i))
    else {
        return false;
    };
    let mut same_level = true;
    let mut union_flags = first_flags;
    for &m in rest {
        let Ok(m_i) = usize::try_from(m.0) else {
            return false;
        };
        let (Some(&lvl), Some(&flags)) = (levels.get(m_i), deg_flags.get(m_i)) else {
            return false;
        };
        if lvl != first_lvl {
            same_level = false;
        }
        union_flags |= flags;
    }
    same_level || (union_flags & DEG_HAS_OUT) == 0 || (union_flags & DEG_HAS_IN) == 0
}

fn run_level_preserving_groups(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    grouped: Vec<SwapGroupBucket>,
) -> Result<TopologyChange, FlowGraphError> {
    let initial_n = arena.node_count();
    let mut replacements: Vec<Option<GraphIdx>> = Vec::new();
    let mut mutated = TopologyChange::Unchanged;
    let mut eval_scratch = SwapEvalScratch::default();

    for group in grouped {
        if let Some(consolidated_idx) = try_consolidate_group(
            arena,
            config,
            acc,
            group.chain,
            group.asset_in,
            group.asset_out,
            group.max_slippage_bps,
            &group.members,
            &mut eval_scratch,
        )? {
            record_member_replacements(
                &mut replacements,
                initial_n,
                &group.members,
                consolidated_idx,
            );
            mutated = TopologyChange::Mutated;
        }
    }

    if mutated == TopologyChange::Mutated {
        arena.redirect_edges_table(&replacements);
    }
    Ok(mutated)
}

/// If the edges connect every consecutive pair in the verified order, every pair of
/// distinct vertices has a dependency path. No swap group can pass the cycle check.
fn edges_form_chain(arena: &FlowDagArena, topo: &[GraphIdx]) -> bool {
    topo.len() == arena.node_count()
        && arena.edge_count() == topo.len().saturating_sub(1)
        && topo
            .array_windows()
            .zip(arena.edges())
            .all(|(&[from, to], edge)| edge.from == from && edge.to == to)
        // Groups use the mutable vertex IDs. Aliased IDs need the original checks.
        && arena
            .vertices()
            .iter()
            .enumerate()
            .all(|(slot, v)| usize::try_from(v.idx.0) == Ok(slot))
}

/// Runs Pass 3 while reusing and maintaining `cached_topo`, recomputing topological order and
/// forward adjacency only when a swap group actually consolidates.
pub(crate) fn run_pass3_swap_merge_with_topo(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    cached_topo: &mut Option<Vec<GraphIdx>>,
) -> Result<(), FlowGraphError> {
    let group_filter = match scan_explicit_quote_feasibility(arena, &config.swap_merge_policy) {
        ExplicitQuoteScan::SkipPass => return Ok(()),
        ExplicitQuoteScan::FilterByTablePairs => GroupFilter::ExplicitTablePairs,
        ExplicitQuoteScan::FullGrouping => GroupFilter::Unfiltered,
    };

    if let Some(topo) = cached_topo.as_deref()
        && edges_form_chain(arena, topo)
    {
        return Ok(());
    }

    let (grouped, canonical_ids) =
        collect_swap_groups(arena, &config.swap_merge_policy, group_filter);

    if grouped.is_empty() {
        return Ok(());
    }

    if canonical_ids
        && cached_topo.is_none()
        && let Some((levels, deg_flags)) = try_compute_strict_levels_and_degrees(arena)
        && grouped
            .iter()
            .all(|group| group_is_level_preserving(&group.members, &levels, &deg_flags))
    {
        if run_level_preserving_groups(arena, config, acc, grouped)? == TopologyChange::Mutated {
            *cached_topo = None;
        }
        return Ok(());
    }

    if cached_topo.is_none() {
        match arena.topo_order_verified() {
            Ok(topo) => *cached_topo = Some(topo),
            Err(_) => return Ok(()),
        }
    }
    let Some(initial_topo) = cached_topo.as_deref() else {
        return Ok(());
    };

    let mut static_blocked: Vec<bool> = Vec::new();
    let mut static_verified = false;
    let mut precomputed_levels: Option<Vec<u32>> = None;
    if canonical_ids && let Some(out_csr) = FlatOutCsr::build(arena) {
        let (levels, deg_flags) = out_csr.compute_levels_and_degrees(initial_topo);
        if grouped
            .iter()
            .all(|group| group_is_level_preserving(&group.members, &levels, &deg_flags))
        {
            if run_level_preserving_groups(arena, config, acc, grouped)? == TopologyChange::Mutated
            {
                *cached_topo = None;
            }
            return Ok(());
        }
        precomputed_levels = Some(levels);
        if grouped.len() >= BITSET_MIN_GROUPS {
            static_blocked = out_csr.static_bitset_blocked(initial_topo, &grouped);
            static_verified = true;
            if static_blocked.iter().all(|&b| b) {
                return Ok(());
            }
        }
    }

    if canonical_ids
        && !static_blocked.iter().any(|&b| b)
        && all_groups_strictly_wcc_disjoint(arena, &grouped)
    {
        if run_level_preserving_groups(arena, config, acc, grouped)? == TopologyChange::Mutated {
            *cached_topo = None;
        }
        return Ok(());
    }

    let mode = match (canonical_ids, static_verified) {
        (false, _) => ContractionMode::NonCanonical,
        (true, false) => ContractionMode::CanonicalUnscreened,
        (true, true) => ContractionMode::CanonicalScreened,
    };

    if run_general_contraction_groups(
        arena,
        config,
        acc,
        initial_topo,
        grouped,
        mode,
        &static_blocked,
        precomputed_levels,
    )? == TopologyChange::Mutated
    {
        *cached_topo = None;
    }

    Ok(())
}

fn record_member_replacements(
    replacements: &mut Vec<Option<GraphIdx>>,
    initial_n: usize,
    members: &[GraphIdx],
    consolidated_idx: GraphIdx,
) {
    if replacements.is_empty() {
        replacements.resize(initial_n, None);
    }
    for &m_idx in members {
        if let Ok(m_i) = usize::try_from(m_idx.0)
            && let Some(slot) = replacements.get_mut(m_i)
        {
            *slot = Some(consolidated_idx);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContractionMode {
    NonCanonical,
    CanonicalUnscreened,
    CanonicalScreened,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper separating fast pre-screens from the live contraction loop"
)]
fn run_general_contraction_groups(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    initial_topo: &[GraphIdx],
    mut grouped: Vec<SwapGroupBucket>,
    mode: ContractionMode,
    static_blocked: &[bool],
    precomputed_levels: Option<Vec<u32>>,
) -> Result<TopologyChange, FlowGraphError> {
    let initial_n = arena.node_count();
    let total_groups = grouped.len();
    let mut state =
        SwapContractionState::new(arena, initial_topo, total_groups, precomputed_levels);
    let chains = (mode == ContractionMode::CanonicalUnscreened && total_groups > 1)
        .then(|| state.dependency_chains(initial_topo))
        .flatten();
    let canonical_ids = mode != ContractionMode::NonCanonical;
    let mut live_blocked = vec![false; total_groups];
    let mut live_safe_epoch = vec![0u32; total_groups];
    let (mut contraction_epoch, mut reject_streak) = (1u32, 0usize);
    let mut replacements: Vec<Option<GraphIdx>> = Vec::new();
    let mut mutated = TopologyChange::Unchanged;
    let mut eval_scratch = SwapEvalScratch::default();

    for group_pos in 0..total_groups {
        if static_blocked.get(group_pos).copied().unwrap_or(false)
            || live_blocked.get(group_pos).copied().unwrap_or(false)
        {
            continue;
        }
        let Some(group) = grouped.get_mut(group_pos) else {
            continue;
        };
        if !canonical_ids {
            group.members.sort_unstable();
        }
        if chains.as_ref().is_some_and(|c| group.has_ordered_pair(c)) {
            continue;
        }
        let bounds = if live_safe_epoch.get(group_pos).copied().unwrap_or(0) == contraction_epoch {
            state.member_level_bounds(&group.members)
        } else {
            state.check_group_merge_cycle_safe(&group.members)
        };
        let Some((min_lvl, max_lvl)) = bounds else {
            reject_streak = reject_streak.saturating_add(1);
            if canonical_ids && reject_streak >= LIVE_REFRESH_STREAK {
                reject_streak = 0;
                state.refresh_live_bitset_window(
                    &grouped,
                    group_pos.saturating_add(1),
                    static_blocked,
                    &mut live_blocked,
                    &mut live_safe_epoch,
                    contraction_epoch,
                );
            }
            continue;
        };
        let Some(group) = grouped.get(group_pos) else {
            continue;
        };
        if let Some(consolidated_idx) = try_consolidate_group(
            arena,
            config,
            acc,
            group.chain,
            group.asset_in,
            group.asset_out,
            group.max_slippage_bps,
            &group.members,
            &mut eval_scratch,
        )? {
            record_member_replacements(
                &mut replacements,
                initial_n,
                &group.members,
                consolidated_idx,
            );
            mutated = TopologyChange::Mutated;
            if group_pos.saturating_add(1) < total_groups {
                state.record_group_contraction(
                    arena,
                    consolidated_idx,
                    &group.members,
                    min_lvl,
                    max_lvl,
                );
                contraction_epoch = contraction_epoch.wrapping_add(1).max(1);
                reject_streak = 0;
            }
        }
    }
    if mutated == TopologyChange::Mutated {
        arena.redirect_edges_table(&replacements);
    }
    Ok(mutated)
}

#[derive(Default)]
struct SwapEvalScratch {
    weights: Vec<u128>,
    child_mins: Vec<u128>,
    floor_allocs: Vec<u128>,
}

/// Incremental contracted DAG state for Pass 3: maintains symmetric `out_adj`/`in_adj` via
/// [`IndexedAdjacency`] (`O(1)` neighbor replacement on high-degree hubs) and a valid strict
/// topological level (`levels[u] < levels[v]` for every edge `u -> v`), avoiding per-group full
/// topo rebuilds, full-edge deduplications, and `O(M^2)` hub-list `retain` scans.
struct SwapContractionState {
    out_adj: IndexedAdjacency,
    in_adj: Option<IndexedAdjacency>,
    initial_has_in: Vec<bool>,
    max_extra_groups: usize,
    levels: Vec<u32>,
    scratch: ReachabilityScratch,
    level_heap: BinaryHeap<Reverse<(u32, usize)>>,
    bitset_own: Vec<u64>,
    bitset_reach: Vec<u64>,
    bucket_counts: Vec<usize>,
    bucket_order: Vec<usize>,
}

impl SwapContractionState {
    fn new(
        arena: &FlowDagArena,
        topo: &[GraphIdx],
        max_extra_groups: usize,
        precomputed_levels: Option<Vec<u32>>,
    ) -> Self {
        let n = arena.node_count();
        let total_cap = n.saturating_add(max_extra_groups);
        let mut out_adj = IndexedAdjacency::from_lists(arena.build_out_adjacency());
        out_adj.reserve_nodes(max_extra_groups);

        let mut initial_has_in = vec![false; n];
        for u_i in 0..n {
            if let Some(nbrs) = out_adj.get(u_i) {
                for &v in nbrs {
                    if let Some(flag) = initial_has_in.get_mut(v) {
                        *flag = true;
                    }
                }
            }
        }

        let levels = precomputed_levels.map_or_else(
            || {
                let mut lvls = Vec::with_capacity(total_cap);
                lvls.resize(n, 0u32);
                for &u in topo {
                    if let Ok(u_i) = usize::try_from(u.0)
                        && let Some(&u_lvl) = lvls.get(u_i)
                        && let Some(nbrs) = out_adj.get(u_i)
                    {
                        let next_lvl = u_lvl.saturating_add(1);
                        for &v in nbrs {
                            if let Some(slot) = lvls.get_mut(v)
                                && *slot < next_lvl
                            {
                                *slot = next_lvl;
                            }
                        }
                    }
                }
                lvls
            },
            |mut lvls| {
                lvls.reserve(max_extra_groups);
                lvls
            },
        );

        Self {
            out_adj,
            in_adj: None,
            initial_has_in,
            max_extra_groups,
            levels,
            scratch: ReachabilityScratch::with_nodes(total_cap),
            level_heap: BinaryHeap::new(),
            bitset_own: Vec::new(),
            bitset_reach: Vec::new(),
            bucket_counts: Vec::new(),
            bucket_order: Vec::new(),
        }
    }

    /// Partition the input DAG into directed paths. Each vertex can extend
    /// its chain to at most one unclaimed successor. Equal heads certify a path
    /// without implying anything about vertices in distinct chains.
    fn dependency_chains(&self, topo: &[GraphIdx]) -> Option<Vec<usize>> {
        let mut heads = (0..topo.len()).collect::<Vec<_>>();
        for u in topo {
            let i = usize::try_from(u.0).ok()?;
            for &j in self.out_adj.get(i)? {
                if *heads.get(j)? == j {
                    *heads.get_mut(j)? = *heads.get(i)?;
                    break;
                }
            }
        }
        Some(heads)
    }

    fn member_level_bounds(&self, members: &[GraphIdx]) -> Option<(u32, u32)> {
        let mut min_lvl = u32::MAX;
        let mut max_lvl = 0u32;
        for &m in members {
            let m_i = usize::try_from(m.0).ok()?;
            let lvl = self.levels.get(m_i).copied()?;
            min_lvl = min_lvl.min(lvl);
            max_lvl = max_lvl.max(lvl);
        }
        (members.len() >= 2).then_some((min_lvl, max_lvl))
    }

    #[inline]
    fn has_in_edges(&self, m_i: usize) -> bool {
        self.in_adj.as_ref().map_or_else(
            || self.initial_has_in.get(m_i).copied().unwrap_or(false),
            |in_adj| in_adj.get(m_i).is_some_and(|n| !n.is_empty()),
        )
    }

    /// Returns `Some((min_lvl, max_lvl))` iff NO directed path (length `>= 1`) connects any two
    /// distinct vertices in `members` in the live contracted DAG.
    fn check_group_merge_cycle_safe(&mut self, members: &[GraphIdx]) -> Option<(u32, u32)> {
        if members.len() < 2 {
            return None;
        }
        let (mut min_lvl, mut max_lvl) = (u32::MAX, 0u32);
        let (mut min_out_lvl, mut max_in_lvl) = (u32::MAX, 0u32);
        let (mut out_active, mut in_active) = (0usize, 0usize);
        let (mut single_out, mut single_in) = (None, None);

        for &m in members {
            let Ok(m_i) = usize::try_from(m.0) else {
                return None;
            };
            let lvl = self.levels.get(m_i).copied()?;
            min_lvl = min_lvl.min(lvl);
            max_lvl = max_lvl.max(lvl);
            if self.out_adj.get(m_i).is_some_and(|n| !n.is_empty()) {
                out_active = out_active.saturating_add(1);
                min_out_lvl = min_out_lvl.min(lvl);
                single_out = Some(m_i);
            }
            if self.has_in_edges(m_i) {
                in_active = in_active.saturating_add(1);
                max_in_lvl = max_in_lvl.max(lvl);
                single_in = Some(m_i);
            }
        }

        if min_lvl == max_lvl
            || out_active == 0
            || in_active == 0
            || min_out_lvl >= max_in_lvl
            || (out_active == 1 && in_active == 1 && single_out == single_in)
        {
            return Some((min_lvl, max_lvl));
        }

        if self.scratch.has_inter_member_path_bounded(
            self.out_adj.as_slice(),
            &self.levels,
            members,
            min_out_lvl,
            max_in_lvl,
        ) {
            None
        } else {
            Some((min_lvl, max_lvl))
        }
    }

    fn bucket_sort_by_level(&mut self, n: usize) -> bool {
        let max_lvl = self.levels.iter().take(n).copied().max().unwrap_or(0);
        if max_lvl > MAX_BUCKET_LEVEL {
            return false;
        }
        let Ok(lvl_slots) = usize::try_from(max_lvl.saturating_add(1)) else {
            return false;
        };
        self.bucket_counts.clear();
        self.bucket_counts.resize(lvl_slots, 0);
        for u in 0..n {
            let lvl = usize::try_from(self.levels.get(u).copied().unwrap_or(0)).unwrap_or(0);
            if let Some(c) = self.bucket_counts.get_mut(lvl) {
                *c = c.saturating_add(1);
            }
        }
        let mut cursor = 0usize;
        for c in &mut self.bucket_counts {
            let deg = *c;
            *c = cursor;
            cursor = cursor.saturating_add(deg);
        }
        self.bucket_order.clear();
        self.bucket_order.resize(n, 0);
        for u in 0..n {
            let lvl = usize::try_from(self.levels.get(u).copied().unwrap_or(0)).unwrap_or(0);
            if let Some(pos) = self.bucket_counts.get_mut(lvl) {
                if let Some(dst) = self.bucket_order.get_mut(*pos) {
                    *dst = u;
                }
                *pos = pos.saturating_add(1);
            }
        }
        true
    }

    /// Runs exact 64-wide reverse-level bitset passes over up to 512 undecided groups using one
    /// shared level bucket-sort.
    fn refresh_live_bitset_window(
        &mut self,
        grouped: &[SwapGroupBucket],
        start_pos: usize,
        static_blocked: &[bool],
        live_blocked: &mut [bool],
        live_safe_epoch: &mut [u32],
        contraction_epoch: u32,
    ) {
        const MAX_CHUNKS_PER_REFRESH: usize = 8;
        let mut cursor = start_pos;
        let mut sorted = false;
        let n = self.out_adj.len();

        for _ in 0..MAX_CHUNKS_PER_REFRESH {
            let mut window: SmallVec<[usize; 64]> = SmallVec::new();
            while cursor < grouped.len() && window.len() < 64 {
                let g_idx = cursor;
                cursor = cursor.saturating_add(1);
                if !static_blocked.get(g_idx).copied().unwrap_or(false)
                    && !live_blocked.get(g_idx).copied().unwrap_or(false)
                {
                    window.push(g_idx);
                }
            }
            if window.len() < BITSET_MIN_GROUPS {
                break;
            }
            if !sorted {
                if !self.bucket_sort_by_level(n) {
                    return;
                }
                sorted = true;
            }
            self.bitset_own.clear();
            self.bitset_own.resize(n, 0);
            self.bitset_reach.clear();
            self.bitset_reach.resize(n, 0);
            for (bit, &g_idx) in window.iter().enumerate() {
                if let Some(group) = grouped.get(g_idx) {
                    mark_group_bitset(&mut self.bitset_own, &group.members, 1u64 << bit);
                }
            }
            let has_path_mask = sweep_bitset_64(
                self.bucket_order.iter().rev().copied(),
                &self.bitset_own,
                &mut self.bitset_reach,
                |u, r| {
                    let mut acc = 0u64;
                    if let Some(nbrs) = self.out_adj.get(u) {
                        for &v in nbrs {
                            acc |= r.get(v).copied().unwrap_or(0);
                        }
                    }
                    acc
                },
            );
            for (bit, &g_idx) in window.iter().enumerate() {
                if ((has_path_mask >> bit) & 1) != 0 {
                    if let Some(slot) = live_blocked.get_mut(g_idx) {
                        *slot = true;
                    }
                } else if let Some(slot) = live_safe_epoch.get_mut(g_idx) {
                    *slot = contraction_epoch;
                }
            }
        }
    }

    /// Contracts every member in `members` onto the newly pushed `consolidated_idx`, preserving
    /// adjacency symmetry and the strict `levels[u] < levels[v]` DAG invariant.
    fn record_group_contraction(
        &mut self,
        arena: &FlowDagArena,
        consolidated_idx: GraphIdx,
        members: &[GraphIdx],
        min_lvl: u32,
        max_lvl: u32,
    ) {
        let Ok(c_i) = usize::try_from(consolidated_idx.0) else {
            return;
        };
        if self.in_adj.is_none() {
            let mut in_adj = IndexedAdjacency::from_lists(arena.build_in_adjacency());
            in_adj.reserve_nodes(self.max_extra_groups);
            self.in_adj = Some(in_adj);
        }
        self.out_adj.ensure_node(c_i);
        if let Some(in_adj) = self.in_adj.as_mut() {
            in_adj.ensure_node(c_i);
        }
        while self.levels.len() <= c_i {
            self.levels.push(0);
        }
        if let Some(slot) = self.levels.get_mut(c_i) {
            *slot = max_lvl;
        }

        for &m in members {
            let Ok(m_i) = usize::try_from(m.0) else {
                continue;
            };
            if m_i == c_i || m_i >= self.out_adj.len() {
                continue;
            }
            self.redirect_member_into_consolidated(c_i, m_i);
        }

        if min_lvl < max_lvl {
            self.propagate_levels_from(c_i);
        }
    }

    fn redirect_member_into_consolidated(&mut self, c_i: usize, m_i: usize) {
        let Some(in_adj) = self.in_adj.as_mut() else {
            return;
        };
        let m_outs = self.out_adj.take_node(m_i);
        let m_ins = in_adj.take_node(m_i);

        for dst in m_outs {
            if dst == m_i || dst == c_i {
                continue;
            }
            if in_adj.replace_neighbor(dst, m_i, c_i) {
                self.out_adj.push_absent(c_i, dst);
            }
        }

        for src in m_ins {
            if src == m_i || src == c_i {
                continue;
            }
            if self.out_adj.replace_neighbor(src, m_i, c_i) {
                in_adj.push_absent(c_i, src);
            }
        }
    }

    /// Restores `levels[u] < levels[v]` across descendants of `c_i` whose old level was `<= c_lvl`.
    /// Processing vertices in ascending order of their pre-contraction `old_level` ensures every
    /// affected vertex is popped at most once.
    fn propagate_levels_from(&mut self, c_i: usize) {
        let c_lvl = self.levels.get(c_i).copied().unwrap_or(0);
        self.scratch.begin_marks(self.out_adj.len());
        self.level_heap.clear();

        if let Some(nbrs) = self.out_adj.get(c_i) {
            let next_lvl = c_lvl.saturating_add(1);
            for &w in nbrs {
                if let Some(slot) = self.levels.get_mut(w)
                    && *slot < next_lvl
                {
                    let old_w = *slot;
                    *slot = next_lvl;
                    if self.scratch.try_mark(w) {
                        self.level_heap.push(Reverse((old_w, w)));
                    }
                }
            }
        }

        while let Some(Reverse((_, u))) = self.level_heap.pop() {
            let u_lvl = self.levels.get(u).copied().unwrap_or(0);
            let next_lvl = u_lvl.saturating_add(1);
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
    }
}

#[inline]
const fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    const MASK64: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    let a_lo = a & MASK64;
    let a_hi = a >> 64;
    let b_lo = b & MASK64;
    let b_hi = b >> 64;
    let p0 = a_lo.wrapping_mul(b_lo);
    let p1 = a_lo.wrapping_mul(b_hi);
    let p2 = a_hi.wrapping_mul(b_lo);
    let p3 = a_hi.wrapping_mul(b_hi);
    let mid = (p0 >> 64)
        .wrapping_add(p1 & MASK64)
        .wrapping_add(p2 & MASK64);
    let lo = (p0 & MASK64) | (mid << 64);
    let hi = p3
        .wrapping_add(p1 >> 64)
        .wrapping_add(p2 >> 64)
        .wrapping_add(mid >> 64);
    (hi, lo)
}

/// Computes the exact strongest-child aggregate floor `R_min` under pro-rata floor allocation.
///
/// Guarantees that for `alloc_i(R) = floor(R * w_i / W)`, EVERY child `i` receives at least
/// `child_mins[i]` via `R_min = max(sum(m_i), max_i ceil(m_i * W / w_i))`.
///
/// # Errors
///
/// Returns [`FlowGraphError::CapacityExceeded`] or kernel math overflow if intermediate arithmetic
/// overflows `u128`.
pub fn compute_strongest_child_aggregate_floor(
    weights: &[u128],
    child_mins: &[u128],
    total_weight: u128,
) -> Result<u128, FlowGraphError> {
    if weights.len() != child_mins.len() || total_weight == 0 {
        return Err(FlowGraphError::CapacityExceeded);
    }
    let mut sum_mins: u128 = 0;
    let mut strongest_req: u128 = 0;

    for (&w_i, &m_i) in weights.iter().zip(child_mins.iter()) {
        sum_mins = sum_mins
            .checked_add(m_i)
            .ok_or(FlowGraphError::CapacityExceeded)?;
        if m_i > 0 {
            if w_i == 0 {
                return Err(FlowGraphError::CapacityExceeded);
            }
            // Exact equivalence: ceil(m_i * W / w_i) > strongest_req <=> m_i * W > strongest_req * w_i.
            // Any overflow candidate satisfies m_i * W > u128::MAX * w_i >= strongest_req * w_i.
            if mul_u128_wide(m_i, total_weight) > mul_u128_wide(strongest_req, w_i) {
                let req_i = checked_mul_div_u128(m_i, total_weight, w_i, Rounding::Up)?;
                strongest_req = strongest_req.max(req_i);
            }
        }
    }

    Ok(sum_mins.max(strongest_req))
}

#[inline]
fn fast_pro_rata_allocate_u128(
    total: u128,
    weights: &[u128],
    weight_sum: u128,
    out: &mut [u128],
) -> Result<u128, FlowGraphError> {
    let mut allocated: u128 = 0;
    let mut prev: Option<(u128, u128)> = None;
    for (&w, slot) in weights.iter().zip(out.iter_mut()) {
        let share = if let Some((pw, ps)) = prev
            && pw == w
        {
            ps
        } else {
            let s = match total.checked_mul(w) {
                Some(prod) => prod / weight_sum,
                None => checked_mul_div_u128(total, w, weight_sum, Rounding::Down)?,
            };
            prev = Some((w, s));
            s
        };
        *slot = share;
        allocated = allocated
            .checked_add(share)
            .ok_or(FlowGraphError::CapacityExceeded)?;
    }
    total
        .checked_sub(allocated)
        .ok_or(FlowGraphError::CapacityExceeded)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper passing quote comparison slices and reusable floor buffer"
)]
fn evaluate_quote_optimality_and_floor(
    quote: SwapGroupQuote,
    overhead: SwapGroupFeeDelta,
    isolated_out_sum: u128,
    isolated_gas_sum: u64,
    weights: &[u128],
    child_mins: &[u128],
    total_in: u128,
    floor_allocs: &mut Vec<u128>,
) -> Result<Option<(u128, Vec<u128>, u128)>, FlowGraphError> {
    let isolated_gas_cost = checked_mul_div_u128(
        u128::from(isolated_gas_sum.saturating_add(overhead.isolated_approval_gas_units)),
        quote.gas_price_out_num,
        quote.gas_price_out_den.max(1),
        Rounding::Up,
    )?;
    let merged_gas_cost = checked_mul_div_u128(
        u128::from(
            quote
                .merged_gas_units
                .saturating_add(overhead.merged_approval_gas_units),
        ),
        quote.gas_price_out_num,
        quote.gas_price_out_den.max(1),
        Rounding::Up,
    )?;
    let isolated_cost =
        U256::from(isolated_gas_cost).saturating_add(U256::from(overhead.isolated_da_fee_out));
    let merged_cost =
        U256::from(merged_gas_cost).saturating_add(U256::from(overhead.merged_da_fee_out));
    if U256::from(quote.merged_expected_out).saturating_add(isolated_cost)
        < U256::from(isolated_out_sum).saturating_add(merged_cost)
    {
        return Ok(None);
    }

    let Ok(sealed_aggregate_floor) =
        compute_strongest_child_aggregate_floor(weights, child_mins, total_in)
    else {
        return Ok(None);
    };
    if sealed_aggregate_floor > quote.merged_expected_out {
        return Ok(None);
    }
    let weights_sum = weights.iter().try_fold(0u128, |acc, &w| acc.checked_add(w));
    let mut allocations = vec![0u128; weights.len()];
    let remainder = if weights_sum == Some(total_in) && total_in > 0 && !weights.is_empty() {
        // Algebraic invariant: when sum(weights) == total_in, every m_i > 0 satisfies
        // sealed_aggregate_floor >= ceil(m_i * total_in / w_i), so floor(R_min * w_i / total_in) >= m_i.
        fast_pro_rata_allocate_u128(
            quote.merged_expected_out,
            weights,
            total_in,
            &mut allocations,
        )?
    } else {
        floor_allocs.clear();
        floor_allocs.resize(weights.len(), 0u128);
        let _ = pro_rata_allocate_u128(sealed_aggregate_floor, weights, floor_allocs)?;
        if floor_allocs
            .iter()
            .zip(child_mins.iter())
            .any(|(&alloc, &min_req)| alloc < min_req)
        {
            return Ok(None);
        }
        pro_rata_allocate_u128(quote.merged_expected_out, weights, &mut allocations)?
    };
    distribute_remainder_deterministically(&mut allocations, child_mins, remainder);

    if verify_flow_rewrite(
        &[quote.merged_expected_out],
        &[],
        &allocations,
        &[],
        &allocations,
        child_mins,
    )
    .is_err()
    {
        return Ok(None);
    }

    Ok(Some((sealed_aggregate_floor, allocations, remainder)))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper passing swap group parameters without extra wrapper allocation"
)]
fn try_consolidate_group(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    max_slippage_bps: u32,
    members: &[GraphIdx],
    eval_scratch: &mut SwapEvalScratch,
) -> Result<Option<GraphIdx>, FlowGraphError> {
    eval_scratch.weights.clear();
    eval_scratch.child_mins.clear();
    let mut total_in: u128 = 0;
    let mut isolated_out_sum: u128 = 0;
    let mut isolated_gas_sum: u64 = 0;
    let mut max_single_gas: u64 = 0;

    for &idx in members {
        let Some(node) = arena.get(idx) else {
            continue;
        };
        let FlowNodePayload::SwapLeg {
            amount_in,
            expected_out,
            min_amount_out,
            exact_min_amount_out,
            isolated_gas_units,
            ..
        } = node.payload
        else {
            continue;
        };
        let effective_min_out = match exact_min_amount_out {
            Some(exact) => {
                let Ok(exact_u128) = u128::try_from(exact) else {
                    return Ok(None);
                };
                min_amount_out.max(exact_u128)
            }
            None => min_amount_out,
        };
        total_in = total_in
            .checked_add(amount_in)
            .ok_or(FlowGraphError::CapacityExceeded)?;
        isolated_out_sum = isolated_out_sum
            .checked_add(expected_out)
            .ok_or(FlowGraphError::CapacityExceeded)?;
        isolated_gas_sum = isolated_gas_sum.saturating_add(isolated_gas_units);
        max_single_gas = max_single_gas.max(isolated_gas_units);
        eval_scratch.weights.push(amount_in);
        eval_scratch.child_mins.push(effective_min_out);
    }

    if eval_scratch.weights.len() < 2 || total_in == 0 {
        return Ok(None);
    }

    // 1. Require pinned joint quote (never silently execute isolated-sum estimates!).
    let Some((quote, overhead, quote_provenance)) = resolve_swap_group_quote(
        config,
        chain,
        asset_in,
        asset_out,
        total_in,
        isolated_out_sum,
        isolated_gas_sum,
        max_single_gas,
        eval_scratch.weights.len(),
    ) else {
        return Ok(None);
    };

    let Some((sealed_aggregate_floor, allocations, remainder)) =
        evaluate_quote_optimality_and_floor(
            quote,
            overhead,
            isolated_out_sum,
            isolated_gas_sum,
            &eval_scratch.weights,
            &eval_scratch.child_mins,
            total_in,
            &mut eval_scratch.floor_allocs,
        )?
    else {
        return Ok(None);
    };

    let gas_saved = isolated_gas_sum
        .saturating_add(overhead.isolated_approval_gas_units)
        .saturating_sub(
            quote
                .merged_gas_units
                .saturating_add(overhead.merged_approval_gas_units),
        );
    materialize_consolidated_swap(
        arena,
        acc,
        ConsolidatedSwapSpec {
            chain,
            asset_in,
            asset_out,
            max_slippage_bps,
            total_in,
            quote,
            quote_provenance,
            sealed_aggregate_floor,
            allocations,
            remainder,
            gas_saved,
            members,
        },
    )
}

struct ConsolidatedSwapSpec<'a> {
    chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    max_slippage_bps: u32,
    total_in: u128,
    quote: SwapGroupQuote,
    quote_provenance: SwapQuoteProvenance,
    sealed_aggregate_floor: u128,
    allocations: Vec<u128>,
    remainder: u128,
    gas_saved: u64,
    members: &'a [GraphIdx],
}

fn merge_consolidated_member_metadata(
    arena: &FlowDagArena,
    members: &[GraphIdx],
    consolidated_vertex: &mut FlowVertex,
) {
    const LINEAR_DEDUP_THRESHOLD: usize = 16;

    let mut total_resources = 0usize;
    let mut total_boundaries = 0usize;
    for &m_idx in members {
        if let Some(m) = arena.get(m_idx) {
            total_resources = total_resources.saturating_add(m.resources.len());
            total_boundaries = total_boundaries.saturating_add(m.required_boundaries.len());
        }
    }

    let mut seen_resources: Option<HashSet<hpm_execution_ir::ResourceAccess, FastBuildHasher>> =
        (total_resources > LINEAR_DEDUP_THRESHOLD).then(|| {
            let mut set = HashSet::with_capacity_and_hasher(
                total_resources.saturating_add(consolidated_vertex.resources.len()),
                FastBuildHasher,
            );
            set.extend(consolidated_vertex.resources.iter().copied());
            set
        });
    let mut seen_boundaries: Option<HashSet<hpm_domain::BoundaryId, FastBuildHasher>> =
        (total_boundaries > LINEAR_DEDUP_THRESHOLD).then(|| {
            let mut set = HashSet::with_capacity_and_hasher(
                total_boundaries.saturating_add(consolidated_vertex.required_boundaries.len()),
                FastBuildHasher,
            );
            set.extend(consolidated_vertex.required_boundaries.iter().copied());
            set
        });
    if total_resources > LINEAR_DEDUP_THRESHOLD {
        consolidated_vertex.resources.reserve(total_resources);
    }
    if total_boundaries > LINEAR_DEDUP_THRESHOLD {
        consolidated_vertex
            .required_boundaries
            .reserve(total_boundaries);
    }

    for &m_idx in members {
        if let Some(m) = arena.get(m_idx) {
            let intersected =
                consolidated_vertex.pre_async_safety.bits() & m.pre_async_safety.bits();
            consolidated_vertex.pre_async_safety =
                crate::dag::PreAsyncSafetyFlags::new(intersected);
            for &res in &m.resources {
                let is_new = match seen_resources.as_mut() {
                    Some(seen) => seen.insert(res),
                    None => !consolidated_vertex.resources.contains(&res),
                };
                if is_new {
                    consolidated_vertex.resources.push(res);
                }
            }
            for &b in &m.required_boundaries {
                let is_new = match seen_boundaries.as_mut() {
                    Some(seen) => seen.insert(b),
                    None => !consolidated_vertex.required_boundaries.contains(&b),
                };
                if is_new {
                    consolidated_vertex.required_boundaries.push(b);
                }
            }
        }
    }
}

fn build_consolidated_swap_vertex(
    arena: &FlowDagArena,
    rep: &FlowVertex,
    group_num: u32,
    spec: &ConsolidatedSwapSpec<'_>,
) -> FlowVertex {
    let mut consolidated_vertex = FlowVertex {
        idx: GraphIdx(0),
        label: format!("swap_consolidation_{group_num}"),
        kind: FlowNodeKind::ConvexSwap,
        chain: spec.chain,
        position_id: None,
        pool_id: None,
        target: rep.target,
        sender: rep.sender,
        executor: rep.executor,
        wave: rep.wave,
        batch_id: rep.batch_id,
        bundle_id: None,
        produced_boundary: None,
        required_boundaries: SmallVec::new(),
        stage: rep.stage,
        availability: rep.availability,
        state: NodeStateDto::Ready,
        custody: rep.custody.clone(),
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        token_in: smallvec![TokenAmountDto {
            asset: spec.asset_in,
            amount_raw: spec.total_in.to_string(),
            display: format!("{} {}", spec.total_in, spec.asset_in),
        }],
        token_out: smallvec![TokenAmountDto {
            asset: spec.asset_out,
            amount_raw: spec.quote.merged_expected_out.to_string(),
            display: format!("{} {}", spec.quote.merged_expected_out, spec.asset_out),
        }],
        min_amount_out: (spec.sealed_aggregate_floor > 0).then(|| TokenAmountDto {
            asset: spec.asset_out,
            amount_raw: format!("{}", spec.sealed_aggregate_floor),
            display: format!("min_out {}", spec.sealed_aggregate_floor),
        }),
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: rep.pre_async_safety,
        payload: FlowNodePayload::SwapLeg {
            asset_in: spec.asset_in,
            asset_out: spec.asset_out,
            amount_in: spec.total_in,
            expected_out: spec.quote.merged_expected_out,
            min_amount_out: spec.sealed_aggregate_floor,
            exact_min_amount_out: (spec.sealed_aggregate_floor > 0)
                .then(|| U256::from(spec.sealed_aggregate_floor)),
            max_slippage_bps: spec.max_slippage_bps,
            isolated_gas_units: spec.quote.merged_gas_units,
        },
        source_span: rep.source_span,
    };

    merge_consolidated_member_metadata(arena, spec.members, &mut consolidated_vertex);
    consolidated_vertex
}

fn materialize_consolidated_swap(
    arena: &mut FlowDagArena,
    acc: &mut OptimizationAccumulator,
    spec: ConsolidatedSwapSpec<'_>,
) -> Result<Option<GraphIdx>, FlowGraphError> {
    let Some(&rep_idx) = spec.members.first() else {
        return Ok(None);
    };
    let group_num = acc.merged_swap_groups;
    let consolidated_vertex = {
        let Some(rep) = arena.get(rep_idx) else {
            return Ok(None);
        };
        build_consolidated_swap_vertex(arena, rep, group_num, &spec)
    };
    let consolidated_idx = arena.push_vertex(consolidated_vertex)?;

    for &m_idx in spec.members {
        if let Some(node) = arena.get_mut(m_idx) {
            node.state = NodeStateDto::OptimizedAway;
        }
    }

    acc.merged_swap_groups = acc.merged_swap_groups.saturating_add(1);
    acc.estimated_gas_saved_units = acc.estimated_gas_saved_units.saturating_add(spec.gas_saved);
    if spec.quote_provenance == SwapQuoteProvenance::DryRunIsolatedEstimateOnly {
        acc.used_unquoted_swap_estimate = true;
        acc.diagnostics.push(Diagnostic::new(
            DiagCode::E6001,
            format!(
                "swap_consolidation_{group_num} ({} -> {} on {}) used non-executable isolated-sum estimate; supply a pinned joint quote via SwapMergePolicy::ExplicitQuotes before simulation or approval (M10)",
                spec.asset_in, spec.asset_out, spec.chain
            ),
        ));
    }
    acc.swap_consolidations.push(SwapConsolidation {
        consolidated_node: consolidated_idx,
        member_nodes: spec.members.to_vec(),
        chain: spec.chain,
        asset_in: spec.asset_in,
        asset_out: spec.asset_out,
        total_amount_in: spec.total_in,
        merged_expected_out: spec.quote.merged_expected_out,
        sealed_aggregate_floor: spec.sealed_aggregate_floor,
        child_allocations: spec.allocations,
        rounding_remainder: spec.remainder,
        gas_saved_units: spec.gas_saved,
        quote_provenance: spec.quote_provenance,
    });

    Ok(Some(consolidated_idx))
}

#[expect(
    clippy::too_many_arguments,
    reason = "pure helper selecting pinned joint quote vs opt-in offline estimate"
)]
fn resolve_swap_group_quote(
    config: &FlowPlannerConfig,
    chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    total_in: u128,
    isolated_out_sum: u128,
    isolated_gas_sum: u64,
    max_single_gas: u64,
    member_count: usize,
) -> Option<(SwapGroupQuote, SwapGroupFeeDelta, SwapQuoteProvenance)> {
    match &config.swap_merge_policy {
        SwapMergePolicy::ExplicitQuotes(table) => table
            .get(&(chain, asset_in, asset_out, total_in))
            .copied()
            .map(|q| {
                (
                    q,
                    SwapGroupFeeDelta::default(),
                    SwapQuoteProvenance::PinnedJointQuote,
                )
            }),
        SwapMergePolicy::ExplicitPricedQuotes(table) => table
            .get(&(chain, asset_in, asset_out, total_in))
            .copied()
            .map(|(q, overhead)| (q, overhead, SwapQuoteProvenance::PinnedJointQuote)),
        SwapMergePolicy::SimulatedConservativeEstimate => {
            let extra_legs = u64::try_from(member_count.saturating_sub(1)).unwrap_or(0);
            let saved_estimate = extra_legs.saturating_mul(CONSERVATIVE_PER_LEG_GAS_OVERHEAD);
            let merged_gas = isolated_gas_sum
                .saturating_sub(saved_estimate)
                .max(max_single_gas);
            Some((
                SwapGroupQuote {
                    merged_expected_out: isolated_out_sum,
                    merged_gas_units: merged_gas,
                    gas_price_out_num: 0,
                    gas_price_out_den: 1,
                },
                SwapGroupFeeDelta::default(),
                SwapQuoteProvenance::DryRunIsolatedEstimateOnly,
            ))
        }
    }
}

/// Distributes exact integer rounding remainder `rem` deterministically without favoring any
/// later arbitrary ordering: first lifts any child strictly below its `min_amount_out`, then
/// assigns remaining dust 1 unit each in ascending canonical index order.
fn distribute_remainder_deterministically(
    allocations: &mut [u128],
    child_mins: &[u128],
    mut remainder: u128,
) {
    if remainder == 0 {
        return;
    }
    for (alloc, &min_req) in allocations.iter_mut().zip(child_mins.iter()) {
        if remainder == 0 {
            break;
        }
        if *alloc < min_req {
            let deficit = min_req.saturating_sub(*alloc);
            let give = deficit.min(remainder);
            *alloc = alloc.saturating_add(give);
            remainder = remainder.saturating_sub(give);
        }
    }
    let mut idx = 0usize;
    while remainder > 0 && !allocations.is_empty() {
        if let Some(slot) = allocations.get_mut(idx) {
            *slot = slot.saturating_add(1);
            remainder = remainder.saturating_sub(1);
        }
        idx = idx.saturating_add(1);
        if idx >= allocations.len() {
            idx = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn da_and_approval_gas_can_outweigh_a_dispatch_saving() {
        let quote = SwapGroupQuote {
            merged_expected_out: 200,
            merged_gas_units: 70_000,
            gas_price_out_num: 1,
            gas_price_out_den: 1_000,
        };
        let evaluate = |overhead| {
            let mut floor_allocs = Vec::new();
            evaluate_quote_optimality_and_floor(
                quote,
                overhead,
                200,
                100_000,
                &[10, 10],
                &[95, 95],
                20,
                &mut floor_allocs,
            )
            .expect("comparison")
        };
        assert!(
            evaluate(SwapGroupFeeDelta::default()).is_some(),
            "merged gas saves 30 output units"
        );
        assert!(
            evaluate(SwapGroupFeeDelta {
                isolated_approval_gas_units: 25_000,
                merged_approval_gas_units: 50_000,
                isolated_da_fee_out: 20,
                merged_da_fee_out: 30,
            })
            .is_none(),
            "an extra spender plus DA costs more than the merged dispatch saves"
        );
    }
}

#[cfg(test)]
mod vertex_dedup_parity_tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::dag::{FlowGraphEdge, PreAsyncSafetyFlags};
    use crate::passes::{FlowPlannerConfig, SwapMergePolicy, SwapQuoteProvenance};
    use alloy_primitives::{Address, B256};
    use hpm_domain::{
        AssetId, Availability, BatchId, BoundaryId, Chain, DependencyKind, ExecutionTarget,
        ProtocolId, Stage,
    };
    use hpm_execution_ir::{AccessMode, CustodyDomain, ResourceAccess, ResourceKey};

    fn linear_reference_dedup(
        arena: &FlowDagArena,
        members: &[GraphIdx],
        initial_flags: PreAsyncSafetyFlags,
    ) -> (
        PreAsyncSafetyFlags,
        SmallVec<[ResourceAccess; 0]>,
        SmallVec<[BoundaryId; 2]>,
    ) {
        let mut flags = initial_flags;
        let mut resources: SmallVec<[ResourceAccess; 0]> = SmallVec::new();
        let mut boundaries: SmallVec<[BoundaryId; 2]> = SmallVec::new();
        for &m_idx in members {
            if let Some(m) = arena.get(m_idx) {
                flags = PreAsyncSafetyFlags::new(flags.bits() & m.pre_async_safety.bits());
                for &res in &m.resources {
                    if !resources.contains(&res) {
                        resources.push(res);
                    }
                }
                for &b in &m.required_boundaries {
                    if !boundaries.contains(&b) {
                        boundaries.push(b);
                    }
                }
            }
        }
        (flags, resources, boundaries)
    }

    fn make_market_b256(val: usize) -> B256 {
        let mut bytes = [0u8; 32];
        let v = u64::try_from(val).expect("fits u64");
        if let Some(tail) = bytes.get_mut(24..) {
            tail.copy_from_slice(&v.to_be_bytes());
        }
        B256::from(bytes)
    }

    fn make_test_vertex(
        label: String,
        kind: FlowNodeKind,
        chain: Chain,
        sender: Address,
        payload: FlowNodePayload,
    ) -> FlowVertex {
        FlowVertex {
            idx: GraphIdx(0),
            label,
            kind,
            chain,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender,
            executor: sender,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: SmallVec::new(),
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state: NodeStateDto::Ready,
            custody: Some(CustodyDomain {
                chain,
                owner: sender,
                scope_tag: "treasury".to_owned(),
            }),
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            token_in: SmallVec::new(),
            token_out: SmallVec::new(),
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::default(),
            payload,
            source_span: None,
        }
    }

    fn build_swap_arena_for_parity(member_count: usize) -> (FlowDagArena, Vec<GraphIdx>) {
        let chain = Chain::Base;
        let asset_in = AssetId::erc20(chain, Address::repeat_byte(0x11));
        let asset_out = AssetId::erc20(chain, Address::repeat_byte(0x22));
        let sender = Address::repeat_byte(0xaa);

        let mut arena = FlowDagArena::new();
        let mut members = Vec::with_capacity(member_count);

        for i in 0..member_count {
            let mut v = make_test_vertex(
                format!("swap_{i}"),
                FlowNodeKind::ConvexSwap,
                chain,
                sender,
                FlowNodePayload::SwapLeg {
                    asset_in,
                    asset_out,
                    amount_in: 100,
                    expected_out: 95,
                    min_amount_out: 90,
                    exact_min_amount_out: Some(U256::from(90u64)),
                    max_slippage_bps: 100,
                    isolated_gas_units: 120_000,
                },
            );
            v.required_boundaries
                .push(BoundaryId(u32::try_from(i % 13).expect("mod fits u32")));
            v.required_boundaries.push(BoundaryId(
                u32::try_from(100usize.saturating_add(i)).expect("bid fits u32"),
            ));
            v.resources.push(ResourceAccess {
                key: ResourceKey::ProtocolRiskAccount {
                    chain,
                    owner: sender,
                    protocol: ProtocolId::AaveV3,
                    market: make_market_b256(i % 7),
                },
                mode: AccessMode::Read,
            });
            v.resources.push(ResourceAccess {
                key: ResourceKey::ProtocolRiskAccount {
                    chain,
                    owner: sender,
                    protocol: ProtocolId::AaveV3,
                    market: make_market_b256(i),
                },
                mode: AccessMode::Write,
            });
            if i % 3 == 0
                && let Some(dup) = v.resources.first().copied()
            {
                v.resources.push(dup);
            }
            v.pre_async_safety = PreAsyncSafetyFlags::new(if i % 2 == 0 { 0b1111 } else { 0b1011 });
            members.push(arena.push_vertex(v).expect("push swap vertex"));
        }

        let sink = make_test_vertex(
            "downstream_sink".to_owned(),
            FlowNodeKind::Deposit,
            chain,
            sender,
            FlowNodePayload::Generic,
        );
        let sink_idx = arena.push_vertex(sink).expect("push sink");
        if let Some(&first_m) = members.first() {
            arena
                .push_edge(FlowGraphEdge {
                    from: first_m,
                    to: sink_idx,
                    kind: DependencyKind::TokenFlow,
                    asset: Some(asset_out),
                    amount_raw: Some(95),
                    base_value_raw: None,
                })
                .expect("push first edge");
        }
        if let Some(&last_m) = members.last()
            && Some(&last_m) != members.first()
        {
            arena
                .push_edge(FlowGraphEdge {
                    from: last_m,
                    to: sink_idx,
                    kind: DependencyKind::ResourceOrder,
                    asset: None,
                    amount_raw: None,
                    base_value_raw: None,
                })
                .expect("push last edge");
        }

        (arena, members)
    }

    #[test]
    fn swap_paths_survive_an_intermediate_merge_but_siblings_remain_independent() {
        let (mut arena, _) = build_swap_arena_for_parity(6);
        for (v, bps) in arena
            .vertices_mut()
            .iter_mut()
            .zip([101, 102, 100, 100, 101, 102])
        {
            if let FlowNodePayload::SwapLeg {
                max_slippage_bps, ..
            } = &mut v.payload
            {
                *max_slippage_bps = bps;
            }
        }
        // Group (2, 3) merges first. The path 0 -> 2 -> 4 still blocks (0, 4).
        // Vertices 1 and 5 share a sink, which does not block (1, 5).
        arena.edges_mut().clear();
        for (from, to) in [(0, 2), (1, 3), (2, 4), (3, 4), (4, 6), (5, 6)] {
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
        let mut cfg = FlowPlannerConfig::new(AssetId::native(Chain::Base));
        cfg.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
        let mut acc = OptimizationAccumulator::default();
        run_pass3_swap_merge(&mut arena, &cfg, &mut acc).expect("Pass 3");
        let members: Vec<_> = acc
            .swap_consolidations
            .iter()
            .map(|swap| swap.member_nodes.clone())
            .collect();
        assert_eq!(
            members,
            [
                vec![GraphIdx(2), GraphIdx(3)],
                vec![GraphIdx(1), GraphIdx(5)]
            ]
        );
        assert!(arena.has_path(GraphIdx(0), GraphIdx(4)));
        assert!(arena.topo_order_verified().is_ok());
    }

    #[test]
    fn cached_pass3_distinguishes_an_indirect_chain_from_a_shared_sink() {
        let (mut arena, _) = build_swap_arena_for_parity(2);
        let mut config = FlowPlannerConfig::new(AssetId::native(Chain::Base));
        config.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
        let mut acc = OptimizationAccumulator::default();

        // Both swaps feed the sink. Even with n - 1 edges they can still merge.
        let mut fork = arena.clone();
        let order = fork.topo_order_verified().expect("valid fork");
        assert!(!edges_form_chain(&fork, &order));
        let mut cache = Some(order);
        run_pass3_swap_merge_with_topo(&mut fork, &config, &mut acc, &mut cache)
            .expect("independent swaps");
        assert_eq!(acc.merged_swap_groups, 1);
        assert_eq!(acc.diagnostics.len(), 1);
        assert!(cache.is_none());

        // Turn 0 -> 2 <- 1 into 1 -> 2 -> 0, in non-arena order.
        arena.edges_mut().reverse();
        let edge = arena.edges_mut().last_mut().expect("edge to sink");
        std::mem::swap(&mut edge.from, &mut edge.to);
        let order = arena.topo_order_verified().expect("valid chain");
        assert!(edges_form_chain(&arena, &order));
        let mut cache = Some(order.clone());
        let original = arena.clone();
        let before = acc.clone();
        run_pass3_swap_merge_with_topo(&mut arena, &config, &mut acc, &mut cache)
            .expect("dependent swaps");
        assert_eq!(cache, Some(order));
        assert_eq!(acc, before);
        assert_eq!(arena, original);
    }

    #[test]
    fn cached_pass3_preserves_overflow_before_quote_lookup() {
        let (mut arena, _) = build_swap_arena_for_parity(2);
        let config = FlowPlannerConfig::new(AssetId::native(Chain::Base));
        let mut acc = OptimizationAccumulator::default();
        let swap = arena.get_mut(GraphIdx(0)).expect("first swap");
        if let FlowNodePayload::SwapLeg { amount_in, .. } = &mut swap.payload {
            *amount_in = u128::MAX;
        }
        let mut cache = Some(arena.topo_order_verified().expect("valid fork"));
        assert_eq!(
            run_pass3_swap_merge_with_topo(&mut arena, &config, &mut acc, &mut cache),
            Err(FlowGraphError::CapacityExceeded)
        );

        // The path 0 -> 2 -> 1 rejects the group before summing its amounts.
        let edge = arena.edges_mut().last_mut().expect("edge to sink");
        std::mem::swap(&mut edge.from, &mut edge.to);
        let mut cache = Some(arena.topo_order_verified().expect("valid chain"));
        run_pass3_swap_merge_with_topo(&mut arena, &config, &mut acc, &mut cache)
            .expect("dependent swaps");

        // Mutating the second ID to alias the first defeats the distinctness proof.
        arena.get_mut(GraphIdx(1)).expect("second swap").idx = GraphIdx(0);
        assert_eq!(
            run_pass3_swap_merge_with_topo(&mut arena, &config, &mut acc, &mut cache),
            Err(FlowGraphError::CapacityExceeded)
        );
        assert_eq!(acc, OptimizationAccumulator::default());
    }

    #[test]
    fn consolidated_vertex_dedup_matches_linear_reference_small_boundary_and_large() {
        for member_count in [10usize, 32, 33, 64, 65, 1_000] {
            let (arena, members) = build_swap_arena_for_parity(member_count);
            let rep_idx = members.first().copied().expect("non-empty members");
            let rep = arena.get(rep_idx).expect("rep vertex");
            let chain = rep.chain;
            let asset_in = AssetId::erc20(chain, Address::repeat_byte(0x11));
            let asset_out = AssetId::erc20(chain, Address::repeat_byte(0x22));
            let count_u128 = u128::try_from(member_count).expect("fits u128");
            let spec = ConsolidatedSwapSpec {
                chain,
                asset_in,
                asset_out,
                max_slippage_bps: 100,
                total_in: 100u128.saturating_mul(count_u128),
                quote: SwapGroupQuote {
                    merged_expected_out: 96u128.saturating_mul(count_u128),
                    merged_gas_units: 120_000,
                    gas_price_out_num: 1,
                    gas_price_out_den: 10_000,
                },
                quote_provenance: SwapQuoteProvenance::PinnedJointQuote,
                sealed_aggregate_floor: 90u128.saturating_mul(count_u128),
                allocations: vec![96u128; member_count],
                remainder: 0,
                gas_saved: 50_000,
                members: &members,
            };

            let consolidated = build_consolidated_swap_vertex(&arena, rep, 1, &spec);
            let (expected_flags, expected_resources, expected_boundaries) =
                linear_reference_dedup(&arena, &members, rep.pre_async_safety);

            assert_eq!(consolidated.pre_async_safety, expected_flags);
            assert_eq!(consolidated.resources, expected_resources);
            assert_eq!(consolidated.required_boundaries, expected_boundaries);
        }
    }

    #[test]
    fn run_pass3_swap_merge_preserves_ordering_and_edges_at_small_and_large_scale() {
        let base_currency = AssetId::erc20(Chain::Base, Address::repeat_byte(0x22));
        for member_count in [10usize, 1_000] {
            let (mut arena, members) = build_swap_arena_for_parity(member_count);
            let rep_idx = members.first().copied().expect("non-empty members");
            let init_flags = arena.get(rep_idx).expect("rep").pre_async_safety;
            let (expected_flags, expected_resources, expected_boundaries) =
                linear_reference_dedup(&arena, &members, init_flags);

            let mut config = FlowPlannerConfig::new(base_currency);
            config.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;

            let mut acc = OptimizationAccumulator::default();
            run_pass3_swap_merge(&mut arena, &config, &mut acc)
                .expect("pass 3 swap merge must succeed");
            assert_eq!(acc.merged_swap_groups, 1);

            let consolidated = arena
                .vertices()
                .iter()
                .find(|v| v.label.starts_with("swap_consolidation_"))
                .expect("consolidated vertex must exist");
            assert_eq!(consolidated.pre_async_safety, expected_flags);
            assert_eq!(consolidated.resources, expected_resources);
            assert_eq!(consolidated.required_boundaries, expected_boundaries);

            // Downstream edges to sink must remain preserved from the consolidated vertex.
            let sink_idx = arena
                .vertices()
                .iter()
                .find(|v| v.label == "downstream_sink")
                .expect("sink must survive")
                .idx;
            let outgoing_to_sink: Vec<_> = arena
                .edges()
                .iter()
                .filter(|e| e.from == consolidated.idx && e.to == sink_idx)
                .collect();
            assert_ne!(outgoing_to_sink.len(), 0);
        }
    }

    #[test]
    fn run_pass3_multi_group_hub_contraction_rejects_cross_group_cycle_and_preserves_dag() {
        let sender = Address::repeat_byte(0x11);
        let base_currency = AssetId::erc20(Chain::Base, Address::repeat_byte(0x22));
        let asset_a = AssetId::erc20(Chain::Base, Address::repeat_byte(0x11));
        let asset_b = AssetId::erc20(Chain::Base, Address::repeat_byte(0x22));
        let asset_c = AssetId::erc20(Chain::Base, Address::repeat_byte(0x33));
        let mut arena = FlowDagArena::new();

        let mk_swap = |label: String, ai: AssetId, ao: AssetId, amt: u128| {
            make_test_vertex(
                label,
                FlowNodeKind::ConvexSwap,
                Chain::Base,
                sender,
                FlowNodePayload::SwapLeg {
                    asset_in: ai,
                    asset_out: ao,
                    amount_in: amt,
                    expected_out: amt.saturating_sub(10),
                    min_amount_out: amt.saturating_sub(20),
                    exact_min_amount_out: None,
                    max_slippage_bps: 100,
                    isolated_gas_units: 120_000,
                },
            )
        };
        let mk_order = |from: GraphIdx, to: GraphIdx| FlowGraphEdge {
            from,
            to,
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        };

        let hub_in = arena
            .push_vertex(make_test_vertex(
                "hub_in".to_owned(),
                FlowNodeKind::Deposit,
                Chain::Base,
                sender,
                FlowNodePayload::OffchainRead {
                    snapshot_id: B256::repeat_byte(0x01),
                    target: Address::repeat_byte(0x01),
                    selector: [1, 2, 3, 4],
                    encoded_args: bytes::Bytes::new(),
                },
            ))
            .expect("hub_in");

        let mut group_a = Vec::new();
        for i in 0..64usize {
            let sw = arena
                .push_vertex(mk_swap(format!("swap_a_{i}"), asset_a, asset_b, 1_000))
                .expect("swap_a");
            arena
                .push_edge(FlowGraphEdge {
                    from: hub_in,
                    to: sw,
                    kind: DependencyKind::TokenFlow,
                    asset: Some(asset_a),
                    amount_raw: Some(1_000),
                    base_value_raw: None,
                })
                .expect("hub -> a");
            group_a.push(sw);
        }

        let b0 = arena
            .push_vertex(mk_swap("swap_b_0".to_owned(), asset_b, asset_c, 500))
            .expect("b0");
        let b1 = arena
            .push_vertex(mk_swap("swap_b_1".to_owned(), asset_b, asset_c, 500))
            .expect("b1");

        // Cross-edges: b0 -> a1 and a0 -> b1 (acyclic before Pass 3; merging A creates b0 -> c_A -> b1).
        let a0 = *group_a.first().expect("a0");
        let a1 = *group_a.get(1).expect("a1");
        arena.push_edge(mk_order(b0, a1)).expect("b0 -> a1");
        arena.push_edge(mk_order(a0, b1)).expect("a0 -> b1");

        let mut config = FlowPlannerConfig::new(base_currency);
        config.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
        let mut acc = OptimizationAccumulator::default();
        run_pass3_swap_merge(&mut arena, &config, &mut acc).expect("pass 3");

        assert_eq!(
            acc.merged_swap_groups, 1,
            "only group A may merge; group B would cycle"
        );
        assert!(
            arena.topo_order_verified().is_ok(),
            "DAG must remain strictly acyclic after cross-group hub contraction"
        );
    }

    #[test]
    fn empty_explicit_quotes_skips_cleanly_and_preserves_overflow_cyclic_and_alias_parity() {
        let base_currency = AssetId::erc20(Chain::Base, Address::repeat_byte(0x22));
        for policy in [
            SwapMergePolicy::ExplicitQuotes(BTreeMap::new()),
            SwapMergePolicy::ExplicitPricedQuotes(BTreeMap::new()),
        ] {
            let mut config = FlowPlannerConfig::new(base_currency);
            config.swap_merge_policy = policy;

            // 1. Normal fork with empty quote table -> no-op Ok(()).
            let (mut arena, _) = build_swap_arena_for_parity(4);
            let before = arena.clone();
            let mut acc = OptimizationAccumulator::default();
            run_pass3_swap_merge(&mut arena, &config, &mut acc).expect("empty table no-op");
            assert_eq!(arena, before);
            assert_eq!(acc, OptimizationAccumulator::default());

            // 2. Overflow in `expected_out` still returns CapacityExceeded before quote lookup.
            if let FlowNodePayload::SwapLeg { expected_out, .. } =
                &mut arena.get_mut(GraphIdx(0)).expect("swap 0").payload
            {
                *expected_out = u128::MAX;
            }
            assert_eq!(
                run_pass3_swap_merge(&mut arena, &config, &mut acc),
                Err(FlowGraphError::CapacityExceeded)
            );

            // 3. Cyclic arena with overflow still returns Ok(()) because topo_order_verified fails first.
            let sink_idx = GraphIdx(4);
            arena
                .push_edge(FlowGraphEdge {
                    from: sink_idx,
                    to: GraphIdx(0),
                    kind: DependencyKind::ResourceOrder,
                    asset: None,
                    amount_raw: None,
                    base_value_raw: None,
                })
                .expect("create cycle");
            run_pass3_swap_merge(&mut arena, &config, &mut acc)
                .expect("cyclic arena exits cleanly before overflow");
            assert_eq!(acc, OptimizationAccumulator::default());
        }
    }

    #[test]
    fn sparse_explicit_quotes_prefilter_matches_exact_quotes_and_preserves_other_group_overflow() {
        let sender = Address::repeat_byte(0x22);
        let chain = Chain::Base;
        let a_in = AssetId::erc20(chain, Address::repeat_byte(0x11));
        let a_out = AssetId::erc20(chain, Address::repeat_byte(0x12));
        let b_in = AssetId::erc20(chain, Address::repeat_byte(0x21));
        let b_out = AssetId::erc20(chain, Address::repeat_byte(0x22));

        let mk_swap = |label: &str, ai: AssetId, ao: AssetId, amt: u128, exp: u128| {
            make_test_vertex(
                label.to_owned(),
                FlowNodeKind::ConvexSwap,
                chain,
                sender,
                FlowNodePayload::SwapLeg {
                    asset_in: ai,
                    asset_out: ao,
                    amount_in: amt,
                    expected_out: exp,
                    min_amount_out: 0,
                    exact_min_amount_out: None,
                    max_slippage_bps: 100,
                    isolated_gas_units: 120_000,
                },
            )
        };

        let mut arena = FlowDagArena::new();
        let _ = arena
            .push_vertex(mk_swap("a0", a_in, a_out, 500, 490))
            .expect("a0");
        let _ = arena
            .push_vertex(mk_swap("a1", a_in, a_out, 500, 490))
            .expect("a1");
        let b0 = arena
            .push_vertex(mk_swap("b0", b_in, b_out, 300, 290))
            .expect("b0");
        let _ = arena
            .push_vertex(mk_swap("b1", b_in, b_out, 300, 290))
            .expect("b1");

        let quote = SwapGroupQuote {
            merged_expected_out: 990,
            merged_gas_units: 140_000,
            gas_price_out_num: 1,
            gas_price_out_den: 10_000,
        };

        // 1. Table has pair (a_in, a_out) with wrong total_in -> exact-quote filter drops group.
        let mut wrong_amt_tbl = BTreeMap::new();
        wrong_amt_tbl.insert((chain, a_in, a_out, 999u128), quote);
        let mut cfg_wrong = FlowPlannerConfig::new(a_out);
        cfg_wrong.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(wrong_amt_tbl);
        let mut arena_wrong = arena.clone();
        let mut acc_wrong = OptimizationAccumulator::default();
        run_pass3_swap_merge(&mut arena_wrong, &cfg_wrong, &mut acc_wrong)
            .expect("wrong total_in no-op");
        assert_eq!(acc_wrong.merged_swap_groups, 0);
        assert_eq!(arena_wrong, arena);

        // 2. Priced table matches group A only -> consolidates group A and leaves group B untouched.
        let mut priced_tbl = BTreeMap::new();
        priced_tbl.insert(
            (chain, a_in, a_out, 1_000u128),
            (quote, SwapGroupFeeDelta::default()),
        );
        let mut cfg_hit = FlowPlannerConfig::new(a_out);
        cfg_hit.swap_merge_policy = SwapMergePolicy::ExplicitPricedQuotes(priced_tbl);
        let mut arena_hit = arena.clone();
        let mut acc_hit = OptimizationAccumulator::default();
        run_pass3_swap_merge(&mut arena_hit, &cfg_hit, &mut acc_hit).expect("group A merges");
        assert_eq!(acc_hit.merged_swap_groups, 1);
        assert_eq!(
            acc_hit
                .swap_consolidations
                .first()
                .map(|c| c.total_amount_in),
            Some(1_000)
        );

        // 3. Unquoted group B overflowing `amount_in` MUST still return CapacityExceeded!
        if let FlowNodePayload::SwapLeg { amount_in, .. } =
            &mut arena.get_mut(b0).expect("b0").payload
        {
            *amount_in = u128::MAX;
        }
        let mut acc_ovf = OptimizationAccumulator::default();
        assert_eq!(
            run_pass3_swap_merge(&mut arena, &cfg_hit, &mut acc_ovf),
            Err(FlowGraphError::CapacityExceeded)
        );
    }

    #[test]
    fn level_preserving_fast_path_handles_pure_sink_pure_source_mixed_levels_and_rejects_cycles() {
        let sender = Address::repeat_byte(0x33);
        let chain = Chain::Base;
        let a_in = AssetId::erc20(chain, Address::repeat_byte(0x11));
        let a_out = AssetId::erc20(chain, Address::repeat_byte(0x12));
        let b_in = AssetId::erc20(chain, Address::repeat_byte(0x21));
        let b_out = AssetId::erc20(chain, Address::repeat_byte(0x22));
        let c_in = AssetId::erc20(chain, Address::repeat_byte(0x31));
        let c_out = AssetId::erc20(chain, Address::repeat_byte(0x32));

        let mk_swap = |label: &str, ai: AssetId, ao: AssetId| {
            make_test_vertex(
                label.to_owned(),
                FlowNodeKind::ConvexSwap,
                chain,
                sender,
                FlowNodePayload::SwapLeg {
                    asset_in: ai,
                    asset_out: ao,
                    amount_in: 1_000,
                    expected_out: 990,
                    min_amount_out: 980,
                    exact_min_amount_out: None,
                    max_slippage_bps: 100,
                    isolated_gas_units: 120_000,
                },
            )
        };
        let mk_node = |label: &str| {
            make_test_vertex(
                label.to_owned(),
                FlowNodeKind::Deposit,
                chain,
                sender,
                FlowNodePayload::Generic,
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

        let mut arena = FlowDagArena::new();
        let n0 = arena.push_vertex(mk_node("n0")).expect("n0");
        let n1 = arena.push_vertex(mk_node("n1")).expect("n1");
        let n2 = arena.push_vertex(mk_node("n2")).expect("n2");
        let tail = arena.push_vertex(mk_node("tail")).expect("tail");
        // Chain n0 -> n1 -> n2 -> tail (levels 0, 1, 2, 3)
        arena.push_edge(mk_edge(n0, n1)).expect("e01");
        arena.push_edge(mk_edge(n1, n2)).expect("e12");
        arena.push_edge(mk_edge(n2, tail)).expect("e2t");

        // Group A: pure-sink swaps at DIFFERENT levels (level 1 and level 3).
        let sink_a0 = arena.push_vertex(mk_swap("sa0", a_in, a_out)).expect("sa0");
        let sink_a1 = arena.push_vertex(mk_swap("sa1", a_in, a_out)).expect("sa1");
        arena.push_edge(mk_edge(n0, sink_a0)).expect("n0->sa0");
        arena.push_edge(mk_edge(n2, sink_a1)).expect("n2->sa1");

        // Group B: pure-source swaps feeding different downstream nodes (both level 0, in_deg == 0).
        let src_b0 = arena.push_vertex(mk_swap("sb0", b_in, b_out)).expect("sb0");
        let src_b1 = arena.push_vertex(mk_swap("sb1", b_in, b_out)).expect("sb1");
        arena.push_edge(mk_edge(src_b0, n1)).expect("sb0->n1");
        arena.push_edge(mk_edge(src_b1, tail)).expect("sb1->tail");

        // Group C: interior same-level swaps (both level 2: n1 -> sc* -> tail).
        let mid_c0 = arena.push_vertex(mk_swap("sc0", c_in, c_out)).expect("sc0");
        let mid_c1 = arena.push_vertex(mk_swap("sc1", c_in, c_out)).expect("sc1");
        arena.push_edge(mk_edge(n1, mid_c0)).expect("n1->sc0");
        arena.push_edge(mk_edge(mid_c0, tail)).expect("sc0->tail");
        arena.push_edge(mk_edge(n1, mid_c1)).expect("n1->sc1");
        arena.push_edge(mk_edge(mid_c1, tail)).expect("sc1->tail");

        let (levels, deg_flags) =
            try_compute_strict_levels_and_degrees(&arena).expect("strict leveling converges");
        assert!(group_is_level_preserving(
            &[sink_a0, sink_a1],
            &levels,
            &deg_flags
        ));
        assert!(group_is_level_preserving(
            &[src_b0, src_b1],
            &levels,
            &deg_flags
        ));
        assert!(group_is_level_preserving(
            &[mid_c0, mid_c1],
            &levels,
            &deg_flags
        ));

        let mut cfg = FlowPlannerConfig::new(a_out);
        cfg.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
        let mut acc = OptimizationAccumulator::default();
        let mut cyclic = arena.clone();
        run_pass3_swap_merge(&mut arena, &cfg, &mut acc).expect("mixed level-preserving merges");
        assert_eq!(acc.merged_swap_groups, 3);
        assert!(
            arena.topo_order_verified().is_ok(),
            "all 3 level-preserving contractions must remain strictly acyclic"
        );

        // Introducing a cycle causes strict leveling to bail out and Pass 3 to make zero mutations.
        cyclic.push_edge(mk_edge(tail, n0)).expect("back-edge");
        assert!(try_compute_strict_levels_and_degrees(&cyclic).is_none());
        let cyclic_before = cyclic.clone();
        let mut cyclic_acc = OptimizationAccumulator::default();
        run_pass3_swap_merge(&mut cyclic, &cfg, &mut cyclic_acc).expect("cyclic arena no-op");
        assert_eq!(cyclic_acc.merged_swap_groups, 0);
        assert_eq!(cyclic, cyclic_before);
    }

    #[test]
    fn static_and_live_64wide_bitsets_match_exact_reachability_and_invalidate_on_contraction() {
        let chain = Chain::Base;
        let sender = Address::repeat_byte(0xaa);
        let a_in = AssetId::erc20(chain, Address::repeat_byte(0x11));
        let a_out = AssetId::erc20(chain, Address::repeat_byte(0x22));
        let mk_edge = |from: GraphIdx, to: GraphIdx| FlowGraphEdge {
            from,
            to,
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        };
        let mk_swap = |label: String, bps: u32| {
            make_test_vertex(
                label,
                FlowNodeKind::ConvexSwap,
                chain,
                sender,
                FlowNodePayload::SwapLeg {
                    asset_in: a_in,
                    asset_out: a_out,
                    amount_in: 1_000,
                    expected_out: 950,
                    min_amount_out: 900,
                    exact_min_amount_out: None,
                    max_slippage_bps: bps,
                    isolated_gas_units: 120_000,
                },
            )
        };

        // 1. Hub contraction cascades paths across 72 later groups (crossing the 64-bit chunk boundary)
        // while 8 independent groups remain mergeable.
        let mut arena = FlowDagArena::new();
        let h0 = arena.push_vertex(mk_swap("h0".to_owned(), 10)).expect("h0");
        let h1 = arena.push_vertex(mk_swap("h1".to_owned(), 10)).expect("h1");
        let mid = arena
            .push_vertex(make_test_vertex(
                "mid".to_owned(),
                FlowNodeKind::Deposit,
                chain,
                sender,
                FlowNodePayload::Generic,
            ))
            .expect("mid");
        arena.push_edge(mk_edge(h1, mid)).expect("h1->mid");
        for g in 0u32..72 {
            let s0 = arena
                .push_vertex(mk_swap(format!("c0_{g}"), 100u32.saturating_add(g)))
                .expect("s0");
            let s1 = arena
                .push_vertex(mk_swap(format!("c1_{g}"), 100u32.saturating_add(g)))
                .expect("s1");
            arena.push_edge(mk_edge(s0, h0)).expect("e0");
            arena.push_edge(mk_edge(mid, s1)).expect("e1");
        }
        for g in 0u32..8 {
            let bps = 500u32.saturating_add(g);
            let _ = arena
                .push_vertex(mk_swap(format!("ok0_{g}"), bps))
                .expect("ok0");
            let _ = arena
                .push_vertex(mk_swap(format!("ok1_{g}"), bps))
                .expect("ok1");
        }

        let mut cfg = FlowPlannerConfig::new(a_out);
        cfg.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
        let mut acc = OptimizationAccumulator::default();
        run_pass3_swap_merge(&mut arena, &cfg, &mut acc).expect("pass3 cascade");
        // Only the hub (1) + the 8 independent groups should merge; all 72 cascaded groups rejected.
        assert_eq!(acc.merged_swap_groups, 9);
        assert!(arena.topo_order_verified().is_ok());

        // 2. Multi-chain non-adjacent has_ordered_pair catches interleaved chain members.
        let chains = [0usize, 1, 0, 1];
        let bucket = SwapGroupBucket {
            chain,
            asset_in: a_in,
            asset_out: a_out,
            max_slippage_bps: 50,
            members: vec![GraphIdx(0), GraphIdx(1), GraphIdx(2), GraphIdx(3)],
        };
        assert!(bucket.has_ordered_pair(&chains));
        let disjoint_bucket = SwapGroupBucket {
            chain,
            asset_in: a_in,
            asset_out: a_out,
            max_slippage_bps: 50,
            members: vec![GraphIdx(0), GraphIdx(1)],
        };
        assert!(!disjoint_bucket.has_ordered_pair(&chains));
    }

    #[test]
    fn wide_mul_floor_and_fast_pro_rata_match_kernel_and_preserve_overflow_errors() {
        // Exact boundary checks for mul_u128_wide
        assert_eq!(mul_u128_wide(0, u128::MAX), (0, 0));
        assert_eq!(mul_u128_wide(1, u128::MAX), (0, u128::MAX));
        assert_eq!(mul_u128_wide(u128::MAX, u128::MAX), (u128::MAX - 1, 1));

        // Overflow candidate must still return Err even when earlier child had high strongest_req.
        let weights = [1_000_000u128, 1u128];
        let child_mins = [100u128, u128::MAX / 2];
        assert!(
            compute_strongest_child_aggregate_floor(&weights, &child_mins, 1_000_001).is_err(),
            "overflowing ceil(m_i * W / w_i) must not be masked by mul_u128_wide guard"
        );

        // Parity against hpm_kernel::pro_rata_allocate_u128 for both fitting and >u128 products.
        for scale in [1_000_000u128, 1_000_000_000_000_000_000u128] {
            let ws: Vec<u128> = (1u128..=32).map(|i| scale.saturating_mul(i)).collect();
            let total_w: u128 = ws.iter().copied().sum();
            let total_out = total_w.saturating_sub(13);
            let mut fast_out = vec![0u128; ws.len()];
            let mut ref_out = vec![0u128; ws.len()];
            let fast_rem = fast_pro_rata_allocate_u128(total_out, &ws, total_w, &mut fast_out)
                .expect("fast alloc");
            let ref_rem = pro_rata_allocate_u128(total_out, &ws, &mut ref_out).expect("ref alloc");
            assert_eq!(fast_out, ref_out);
            assert_eq!(fast_rem, ref_rem);
        }
    }
}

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
use std::collections::{BTreeMap, BinaryHeap};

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
use crate::passes::{
    AvailabilityKey, CustodyKeyRef, FlowPlannerConfig, OptimizationAccumulator, SwapConsolidation,
    SwapGroupFeeDelta, SwapGroupQuote, SwapMergePolicy, SwapQuoteProvenance, TopologyChange,
};

/// Conservative per-extra-leg gas overhead saved by consolidating same-pair swaps in one route.
const CONSERVATIVE_PER_LEG_GAS_OVERHEAD: u64 = 65_000;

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

fn collect_swap_groups(arena: &FlowDagArena) -> Vec<SwapGroupBucket> {
    type SwapKey<'a> = (
        Chain,
        CustodyKeyRef<'a>,
        u16,
        AvailabilityKey,
        AssetId,
        AssetId,
        u32,
    );

    let mut groups: BTreeMap<SwapKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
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
            let key = (
                vertex.chain,
                CustodyKeyRef::from_vertex(vertex),
                vertex.wave,
                AvailabilityKey::from(vertex.availability),
                asset_in,
                asset_out,
                max_slippage_bps,
            );
            groups.entry(key).or_default().push(vertex.idx);
        }
    }
    groups
        .into_iter()
        .filter(|(_, members)| members.len() >= 2)
        .map(
            |((chain, _custody, _wave, _avail, asset_in, asset_out, max_slippage_bps), members)| {
                SwapGroupBucket {
                    chain,
                    asset_in,
                    asset_out,
                    max_slippage_bps,
                    members,
                }
            },
        )
        .collect()
}

/// Runs Pass 3 while reusing and maintaining `cached_topo`, recomputing topological order and
/// forward adjacency only when a swap group actually consolidates.
pub(crate) fn run_pass3_swap_merge_with_topo(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    cached_topo: &mut Option<Vec<GraphIdx>>,
) -> Result<(), FlowGraphError> {
    let grouped = collect_swap_groups(arena);

    if grouped.is_empty() {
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

    let initial_n = arena.node_count();
    let mut state = SwapContractionState::new(arena, initial_topo, grouped.len());
    let mut replacements: Vec<Option<GraphIdx>> = vec![None; initial_n];
    let mut mutated = TopologyChange::Unchanged;
    let mut eval_scratch = SwapEvalScratch::default();

    for mut group in grouped {
        group.members.sort_unstable();

        let Some((min_lvl, max_lvl)) = state.check_group_merge_cycle_safe(&group.members) else {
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
            mutated = TopologyChange::Mutated;
            for &m_idx in &group.members {
                if let Ok(m_i) = usize::try_from(m_idx.0)
                    && let Some(slot) = replacements.get_mut(m_i)
                {
                    *slot = Some(consolidated_idx);
                }
            }
            state.record_group_contraction(consolidated_idx, &group.members, min_lvl, max_lvl);
        }
    }

    if mutated == TopologyChange::Mutated {
        arena.redirect_edges_table(&replacements);
        *cached_topo = None;
    }

    Ok(())
}

#[derive(Default)]
struct SwapEvalScratch {
    weights: Vec<u128>,
    child_mins: Vec<u128>,
    floor_allocs: Vec<u128>,
}

/// Incremental contracted DAG state for Pass 3: maintains symmetric `out_adj`/`in_adj` and a
/// valid strict topological level (`levels[u] < levels[v]` for every edge `u -> v`), avoiding
/// per-group full topo rebuilds and full-edge deduplications.
struct SwapContractionState {
    out_adj: Vec<SmallVec<[usize; 4]>>,
    in_adj: Vec<SmallVec<[usize; 4]>>,
    levels: Vec<u32>,
    scratch: ReachabilityScratch,
    level_heap: BinaryHeap<Reverse<(u32, usize)>>,
}

impl SwapContractionState {
    fn new(arena: &FlowDagArena, topo: &[GraphIdx], max_extra_groups: usize) -> Self {
        let n = arena.node_count();
        let total_cap = n.saturating_add(max_extra_groups);
        let mut out_adj = arena.build_out_adjacency();
        let mut in_adj = arena.build_in_adjacency();
        out_adj.reserve(max_extra_groups);
        in_adj.reserve(max_extra_groups);

        let mut levels = Vec::with_capacity(total_cap);
        levels.resize(n, 0u32);
        for &u in topo {
            if let Ok(u_i) = usize::try_from(u.0)
                && let Some(&u_lvl) = levels.get(u_i)
                && let Some(nbrs) = out_adj.get(u_i)
            {
                let next_lvl = u_lvl.saturating_add(1);
                for &v in nbrs {
                    if let Some(slot) = levels.get_mut(v)
                        && *slot < next_lvl
                    {
                        *slot = next_lvl;
                    }
                }
            }
        }

        Self {
            out_adj,
            in_adj,
            levels,
            scratch: ReachabilityScratch::with_nodes(total_cap),
            level_heap: BinaryHeap::new(),
        }
    }

    /// Returns `Some((min_lvl, max_lvl))` iff NO directed path (length `>= 1`) connects any two
    /// distinct vertices in `members` in the live contracted DAG.
    fn check_group_merge_cycle_safe(&mut self, members: &[GraphIdx]) -> Option<(u32, u32)> {
        if members.len() < 2 {
            return None;
        }
        let mut min_lvl = u32::MAX;
        let mut max_lvl = 0u32;
        let mut out_active: usize = 0;
        let mut in_active: usize = 0;
        let mut single_out: Option<usize> = None;
        let mut single_in: Option<usize> = None;

        for &m in members {
            let Ok(m_i) = usize::try_from(m.0) else {
                return None;
            };
            let lvl = self.levels.get(m_i).copied()?;
            min_lvl = min_lvl.min(lvl);
            max_lvl = max_lvl.max(lvl);
            if self.out_adj.get(m_i).is_some_and(|n| !n.is_empty()) {
                out_active = out_active.saturating_add(1);
                single_out = Some(m_i);
            }
            if self.in_adj.get(m_i).is_some_and(|n| !n.is_empty()) {
                in_active = in_active.saturating_add(1);
                single_in = Some(m_i);
            }
        }

        // Strict topological level invariant: if all members share the same level, no directed
        // path can exist between any pair of members.
        if min_lvl == max_lvl
            || out_active == 0
            || in_active == 0
            || (out_active == 1 && in_active == 1 && single_out == single_in)
        {
            return Some((min_lvl, max_lvl));
        }

        if self.scratch.has_inter_member_path_bounded(
            &self.out_adj,
            &self.levels,
            members,
            min_lvl,
            max_lvl,
        ) {
            None
        } else {
            Some((min_lvl, max_lvl))
        }
    }

    /// Contracts every member in `members` onto the newly pushed `consolidated_idx`, preserving
    /// adjacency symmetry and the strict `levels[u] < levels[v]` DAG invariant.
    fn record_group_contraction(
        &mut self,
        consolidated_idx: GraphIdx,
        members: &[GraphIdx],
        min_lvl: u32,
        max_lvl: u32,
    ) {
        let Ok(c_i) = usize::try_from(consolidated_idx.0) else {
            return;
        };
        while self.out_adj.len() <= c_i {
            self.out_adj.push(SmallVec::new());
        }
        while self.in_adj.len() <= c_i {
            self.in_adj.push(SmallVec::new());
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
        let m_outs: SmallVec<[usize; 4]> =
            self.out_adj.get_mut(m_i).map_or_default(core::mem::take);
        let m_ins: SmallVec<[usize; 4]> = self.in_adj.get_mut(m_i).map_or_default(core::mem::take);

        for dst in m_outs {
            if dst == m_i || dst == c_i {
                continue;
            }
            let mut already_has_c = false;
            if let Some(dst_in) = self.in_adj.get_mut(dst) {
                dst_in.retain(|u| {
                    if *u == c_i {
                        already_has_c = true;
                    }
                    *u != m_i
                });
                if !already_has_c {
                    dst_in.push(c_i);
                }
            }
            if !already_has_c && let Some(c_out) = self.out_adj.get_mut(c_i) {
                c_out.push(dst);
            }
        }

        for src in m_ins {
            if src == m_i || src == c_i {
                continue;
            }
            let mut already_has_c = false;
            if let Some(src_out) = self.out_adj.get_mut(src) {
                src_out.retain(|v| {
                    if *v == c_i {
                        already_has_c = true;
                    }
                    *v != m_i
                });
                if !already_has_c {
                    src_out.push(c_i);
                }
            }
            if !already_has_c && let Some(c_in) = self.in_adj.get_mut(c_i) {
                c_in.push(src);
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
            // Exact integer equivalence: floor(R * w_i / W) >= m_i  <=>  R >= ceil(m_i * W / w_i).
            let req_i = checked_mul_div_u128(m_i, total_weight, w_i, Rounding::Up)?;
            strongest_req = strongest_req.max(req_i);
        }
    }

    Ok(sum_mins.max(strongest_req))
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

    let mut allocations = vec![0u128; weights.len()];
    let remainder = pro_rata_allocate_u128(quote.merged_expected_out, weights, &mut allocations)?;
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

    for &m_idx in spec.members {
        if let Some(m) = arena.get(m_idx) {
            let intersected =
                consolidated_vertex.pre_async_safety.bits() & m.pre_async_safety.bits();
            consolidated_vertex.pre_async_safety =
                crate::dag::PreAsyncSafetyFlags::new(intersected);
            for &res in &m.resources {
                if !consolidated_vertex.resources.contains(&res) {
                    consolidated_vertex.resources.push(res);
                }
            }
            for &b in &m.required_boundaries {
                if !consolidated_vertex.required_boundaries.contains(&b) {
                    consolidated_vertex.required_boundaries.push(b);
                }
            }
        }
    }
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

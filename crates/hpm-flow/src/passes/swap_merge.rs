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

use std::collections::BTreeMap;

use alloy_primitives::U256;
use hpm_domain::{
    AssetId, Chain, DiagCode, Diagnostic, FlowNodeKind, GraphIdx, NodeStateDto, TokenAmountDto,
};
use hpm_kernel::{Rounding, checked_mul_div_u128, pro_rata_allocate_u128, verify_flow_rewrite};
use smallvec::{SmallVec, smallvec};

use crate::dag::{FlowDagArena, FlowNodePayload, FlowVertex, MakinaLockStatus};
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

/// Runs Pass 3 while reusing and maintaining `cached_topo`, recomputing topological order and
/// forward adjacency only when a swap group actually consolidates.
pub(crate) fn run_pass3_swap_merge_with_topo(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    cached_topo: &mut Option<Vec<GraphIdx>>,
) -> Result<(), FlowGraphError> {
    let grouped: Vec<SwapGroupBucket> = {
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
                if amount_in == 0
                    || exact_min_amount_out.is_some_and(|v| u128::try_from(v).is_err())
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
                groups.entry(key).or_default().push(vertex.idx);
            }
        }
        groups
            .into_iter()
            .filter(|(_, members)| members.len() >= 2)
            .map(
                |(
                    (chain, _custody, _wave, _avail, asset_in, asset_out, max_slippage_bps),
                    members,
                )| {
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
    };

    if grouped.is_empty() {
        return Ok(());
    }

    let mut cached_out_adj: Option<Vec<SmallVec<[usize; 4]>>> = None;

    for mut group in grouped {
        group.members.sort_unstable();

        // Populate verified topological order & out-adjacency once, refreshing only after a merge.
        if cached_topo.is_none() {
            match arena.topo_order_verified() {
                Ok(topo) => *cached_topo = Some(topo),
                Err(_) => continue,
            }
        }
        let Some(topo) = cached_topo.as_deref() else {
            continue;
        };
        let out_adj = cached_out_adj.get_or_insert_with(|| arena.build_out_adjacency());

        if !is_group_merge_cycle_safe(arena.node_count(), topo, out_adj, &group.members) {
            continue;
        }

        if try_consolidate_group(
            arena,
            config,
            acc,
            group.chain,
            group.asset_in,
            group.asset_out,
            group.max_slippage_bps,
            &group.members,
        )? == TopologyChange::Mutated
        {
            *cached_topo = None;
            cached_out_adj = None;
        }
    }

    Ok(())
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

fn evaluate_quote_optimality_and_floor(
    quote: SwapGroupQuote,
    overhead: SwapGroupFeeDelta,
    isolated_out_sum: u128,
    isolated_gas_sum: u64,
    weights: &[u128],
    child_mins: &[u128],
    total_in: u128,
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
    let mut floor_allocs = vec![0u128; weights.len()];
    let _ = pro_rata_allocate_u128(sealed_aggregate_floor, weights, &mut floor_allocs)?;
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
) -> Result<TopologyChange, FlowGraphError> {
    let mut weights: Vec<u128> = Vec::with_capacity(members.len());
    let mut child_mins: Vec<u128> = Vec::with_capacity(members.len());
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
                    return Ok(TopologyChange::Unchanged);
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
        weights.push(amount_in);
        child_mins.push(effective_min_out);
    }

    if weights.len() < 2 || total_in == 0 {
        return Ok(TopologyChange::Unchanged);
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
        weights.len(),
    ) else {
        return Ok(TopologyChange::Unchanged);
    };

    let Some((sealed_aggregate_floor, allocations, remainder)) =
        evaluate_quote_optimality_and_floor(
            quote,
            overhead,
            isolated_out_sum,
            isolated_gas_sum,
            &weights,
            &child_mins,
            total_in,
        )?
    else {
        return Ok(TopologyChange::Unchanged);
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
    const LINEAR_DEDUP_THRESHOLD: usize = 64;

    let mut total_resources = 0usize;
    let mut total_boundaries = 0usize;
    for &m_idx in members {
        if let Some(m) = arena.get(m_idx) {
            total_resources = total_resources.saturating_add(m.resources.len());
            total_boundaries = total_boundaries.saturating_add(m.required_boundaries.len());
        }
    }

    let mut seen_resources: Option<std::collections::HashSet<hpm_execution_ir::ResourceAccess>> =
        (total_resources > LINEAR_DEDUP_THRESHOLD).then(|| {
            let mut set = std::collections::HashSet::with_capacity(
                total_resources.saturating_add(consolidated_vertex.resources.len()),
            );
            set.extend(consolidated_vertex.resources.iter().copied());
            set
        });
    let mut seen_boundaries: Option<std::collections::HashSet<hpm_domain::BoundaryId>> =
        (total_boundaries > LINEAR_DEDUP_THRESHOLD).then(|| {
            let mut set = std::collections::HashSet::with_capacity(
                total_boundaries.saturating_add(consolidated_vertex.required_boundaries.len()),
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
) -> Result<TopologyChange, FlowGraphError> {
    let Some(&rep_idx) = spec.members.first() else {
        return Ok(TopologyChange::Unchanged);
    };
    let group_num = acc.merged_swap_groups;
    let consolidated_vertex = {
        let Some(rep) = arena.get(rep_idx) else {
            return Ok(TopologyChange::Unchanged);
        };
        build_consolidated_swap_vertex(arena, rep, group_num, &spec)
    };
    let consolidated_idx = arena.push_vertex(consolidated_vertex)?;

    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();
    for &m_idx in spec.members {
        if let Some(node) = arena.get_mut(m_idx) {
            node.state = NodeStateDto::OptimizedAway;
        }
        replacements.insert(m_idx, consolidated_idx);
    }
    arena.redirect_edges_batch(&replacements);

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

    Ok(TopologyChange::Mutated)
}

/// Linear `O(V + E)` cycle-freedom guard verifying no directed path connects any two distinct
/// members in `members`.
fn is_group_merge_cycle_safe(
    node_count: usize,
    topo: &[GraphIdx],
    out_adj: &[SmallVec<[usize; 4]>],
    members: &[GraphIdx],
) -> bool {
    let mut is_member = vec![false; node_count];
    for &m in members {
        if let Ok(i) = usize::try_from(m.0)
            && let Some(slot) = is_member.get_mut(i)
        {
            *slot = true;
        }
    }

    let mut reached_from_member = vec![false; node_count];

    for &u in topo {
        let Ok(u_i) = usize::try_from(u.0) else {
            continue;
        };
        let u_is_member = is_member.get(u_i).copied().unwrap_or(false);
        let u_reached = reached_from_member.get(u_i).copied().unwrap_or(false);
        if u_is_member && u_reached {
            return false;
        }
        if (u_is_member || u_reached)
            && let Some(nbrs) = out_adj.get(u_i)
        {
            for &v in nbrs {
                if let Some(slot) = reached_from_member.get_mut(v) {
                    *slot = true;
                }
            }
        }
    }
    true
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
            evaluate_quote_optimality_and_floor(
                quote,
                overhead,
                200,
                100_000,
                &[10, 10],
                &[95, 95],
                20,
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
}

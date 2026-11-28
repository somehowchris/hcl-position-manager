//! Pass 1 — Redundant Read, ERC-20 Approval, and Shared Gauge Claim Pooling (`SPEC-02 §2.1`).

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256};
use bytes::Bytes;
use hpm_domain::{Chain, GraphIdx, NodeStateDto, ProtocolId};

use crate::dag::{FlowDagArena, FlowNodePayload, MakinaLockStatus};
use crate::error::FlowGraphError;
use crate::passes::{AvailabilityKey, CustodyKey, FlowPlannerConfig, OptimizationAccumulator};

/// Estimated EVM gas units saved per coalesced ERC-20 `approve`.
const GAS_SAVED_PER_APPROVAL: u64 = 26_000;
/// Estimated EVM gas units saved per pooled shared gauge claim.
const GAS_SAVED_PER_CLAIM: u64 = 65_000;

/// Runs Pass 1 (Read Deduplication, Approval Coalescing, and Shared Gauge Claim Pooling).
///
/// Respects Makina leaf immutability (`MakinaLockStatus::LockedInApprovedLeaf`) and never merges
/// snapshot reads separated by an intervening onchain write.
///
/// # Errors
///
/// Returns [`FlowGraphError::CapacityExceeded`] on integer overflow of exact-sum allowances.
pub fn run_pass1_pooling(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    pool_offchain_reads(arena, acc);
    coalesce_erc20_approvals(arena, config, acc)?;
    pool_gauge_claims(arena, acc);
    Ok(())
}

/// 1A. Deduplicates identical `OffchainRead` nodes sharing `(chain, snapshot_id, target, selector,
/// encoded_args)` whenever no `OnchainWrite` lies on any directed path between them.
fn pool_offchain_reads(arena: &mut FlowDagArena, acc: &mut OptimizationAccumulator) {
    type ReadKey = (Chain, B256, Address, [u8; 4], Bytes);
    let mut groups: BTreeMap<ReadKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::OffchainRead {
            snapshot_id,
            target,
            selector,
            encoded_args,
        } = &vertex.payload
        {
            groups
                .entry((
                    vertex.chain,
                    *snapshot_id,
                    *target,
                    *selector,
                    encoded_args.clone(),
                ))
                .or_default()
                .push(vertex.idx);
        }
    }

    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();
    let out_adj = arena.build_out_adjacency();
    let in_adj = arena.build_in_adjacency();

    for (_key, mut indices) in groups {
        if indices.len() < 2 {
            continue;
        }
        indices.sort_unstable();
        let mut kept: Vec<GraphIdx> = Vec::with_capacity(indices.len());
        for cand in indices {
            let mut merged_into = None;
            for &rep in &kept {
                if !has_intervening_write_fast(arena, &out_adj, &in_adj, rep, cand)
                    && !has_intervening_write_fast(arena, &out_adj, &in_adj, cand, rep)
                {
                    merged_into = Some(rep);
                    break;
                }
            }
            if let Some(rep) = merged_into {
                if let Some(node) = arena.get_mut(cand) {
                    node.state = NodeStateDto::OptimizedAway;
                }
                replacements.insert(cand, rep);
                acc.pooled_reads_count = acc.pooled_reads_count.saturating_add(1);
            } else {
                kept.push(cand);
            }
        }
    }
    arena.redirect_edges_batch(&replacements);
}

/// Fast intervening-write check reusing pre-built adjacency lists; returns `false` in `O(1)` when
/// either endpoint has no outgoing/incoming path toward the other.
fn has_intervening_write_fast(
    arena: &FlowDagArena,
    out_adj: &[smallvec::SmallVec<[usize; 4]>],
    in_adj: &[smallvec::SmallVec<[usize; 4]>],
    first: GraphIdx,
    second: GraphIdx,
) -> bool {
    let (Ok(start), Ok(end)) = (usize::try_from(first.0), usize::try_from(second.0)) else {
        return true;
    };
    if out_adj.get(start).is_none_or(smallvec::SmallVec::is_empty)
        || in_adj.get(end).is_none_or(smallvec::SmallVec::is_empty)
    {
        return false;
    }
    let n = arena.node_count();
    let mut fwd = vec![false; n];
    let mut queue = std::collections::VecDeque::new();
    if let Some(f) = fwd.get_mut(start) {
        *f = true;
    }
    queue.push_back(start);
    while let Some(u) = queue.pop_front() {
        if let Some(nbrs) = out_adj.get(u) {
            for &v in nbrs {
                if let Some(f) = fwd.get_mut(v)
                    && !*f
                {
                    *f = true;
                    queue.push_back(v);
                }
            }
        }
    }
    if !fwd.get(end).copied().unwrap_or(false) {
        return false;
    }

    let mut bwd = vec![false; n];
    if let Some(b) = bwd.get_mut(end) {
        *b = true;
    }
    queue.push_back(end);
    while let Some(u) = queue.pop_front() {
        if let Some(preds) = in_adj.get(u) {
            for &p in preds {
                if let Some(b) = bwd.get_mut(p)
                    && !*b
                {
                    *b = true;
                    queue.push_back(p);
                }
            }
        }
    }

    for (i, vertex) in arena.vertices().iter().enumerate() {
        if i == start || i == end {
            continue;
        }
        if fwd.get(i).copied().unwrap_or(false)
            && bwd.get(i).copied().unwrap_or(false)
            && vertex.is_active()
            && vertex.is_onchain_write()
        {
            return true;
        }
    }
    false
}

/// 1B. Coalesces multiple ERC-20 `approve(spender, amount_i)` calls targeting the exact same
/// `(chain, custody_domain, token, spender, availability, wave)` into a single exact-sum approval
/// (NEVER infinite `U256::MAX`), flagging zero-first resets for non-standard tokens such as USDT.
fn coalesce_erc20_approvals(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type ApprovalKey = (Chain, CustodyKey, Address, Address, AvailabilityKey, u16);
    let mut groups: BTreeMap<ApprovalKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::Approval { token, spender, .. } = &vertex.payload {
            let custody = CustodyKey::from_vertex(vertex);
            let avail = AvailabilityKey::from(vertex.availability);
            groups
                .entry((vertex.chain, custody, *token, *spender, avail, vertex.wave))
                .or_default()
                .push(vertex.idx);
        }
    }

    let out_adj = arena.build_out_adjacency();
    let in_adj = arena.build_in_adjacency();
    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();

    for ((chain, _custody, token, spender, _avail, _wave), mut indices) in groups {
        indices.sort_unstable();
        let needs_zero_reset_policy = config.zero_reset_tokens.contains(&(chain, token));

        let Some(&rep) = indices.first() else {
            continue;
        };

        let mut total_amount: u128 = 0;
        let mut any_needs_reset = needs_zero_reset_policy;
        let mut mergeable: Vec<GraphIdx> = vec![rep];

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

        for &cand in indices.iter().skip(1) {
            // Never merge approvals if an intervening onchain write could consume the first
            // approval before the second executes AND create a cycle on redirect.
            if has_intervening_write_fast(arena, &out_adj, &in_adj, rep, cand)
                || has_intervening_write_fast(arena, &out_adj, &in_adj, cand, rep)
            {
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
                mergeable.push(cand);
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
            if let Some(first_in) = rep_node.token_in.first_mut() {
                first_in.amount_raw = total_amount.to_string();
            }
        }

        for &dup in mergeable.iter().skip(1) {
            if let Some(node) = arena.get_mut(dup) {
                node.state = NodeStateDto::OptimizedAway;
            }
            replacements.insert(dup, rep);
            acc.coalesced_approvals_count = acc.coalesced_approvals_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_APPROVAL);
        }
    }

    arena.redirect_edges_batch(&replacements);
    Ok(())
}

/// 1C. Pools identical shared gauge claim actions targeting the same
/// `(chain, custody_domain, protocol, gauge, availability, wave)`.
fn pool_gauge_claims(arena: &mut FlowDagArena, acc: &mut OptimizationAccumulator) {
    type ClaimKey = (Chain, CustodyKey, ProtocolId, Address, AvailabilityKey, u16);
    let mut groups: BTreeMap<ClaimKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::GaugeClaim {
            protocol, gauge, ..
        } = &vertex.payload
        {
            let custody = CustodyKey::from_vertex(vertex);
            let avail = AvailabilityKey::from(vertex.availability);
            groups
                .entry((vertex.chain, custody, *protocol, *gauge, avail, vertex.wave))
                .or_default()
                .push(vertex.idx);
        }
    }

    let out_adj = arena.build_out_adjacency();
    let in_adj = arena.build_in_adjacency();
    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();

    for (_key, mut indices) in groups {
        if indices.len() < 2 {
            continue;
        }
        indices.sort_unstable();
        let Some(&rep) = indices.first() else {
            continue;
        };
        for &dup in indices.iter().skip(1) {
            if has_intervening_write_fast(arena, &out_adj, &in_adj, rep, dup)
                || has_intervening_write_fast(arena, &out_adj, &in_adj, dup, rep)
            {
                continue;
            }
            if let Some(node) = arena.get_mut(dup) {
                node.state = NodeStateDto::OptimizedAway;
            }
            replacements.insert(dup, rep);
            acc.pooled_claims_count = acc.pooled_claims_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_CLAIM);
        }
    }
    arena.redirect_edges_batch(&replacements);
}

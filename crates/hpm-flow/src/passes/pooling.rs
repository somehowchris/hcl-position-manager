//! Pass 1 — Redundant Read, ERC-20 Approval, and Shared Gauge Claim Pooling (`SPEC-02 §2.1`).
//!
//! Uses a reusable `ReachabilityScratch` (zero per-query heap allocations) AND verifies
//! **full-contraction acyclicity** against the live incrementally contracted DAG BEFORE mutating
//! state or redirecting edges, so Pass 1 can NEVER reject an acyclic input (e.g., `R1 -> pure -> R2`
//! or cross-group `A1 -> B1, B2 -> A2`).

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256};
use hpm_domain::{Chain, GraphIdx, NodeStateDto, ProtocolId};
use smallvec::SmallVec;

use crate::dag::{FlowDagArena, FlowNodePayload, MakinaLockStatus, ReachabilityScratch};
use crate::error::FlowGraphError;
use crate::passes::{
    AvailabilityKey, CustodyKeyRef, FlowPlannerConfig, OptimizationAccumulator, TopologyChange,
};

/// Estimated EVM gas units saved per coalesced ERC-20 `approve`.
const GAS_SAVED_PER_APPROVAL: u64 = 26_000;
/// Estimated EVM gas units saved per pooled shared gauge claim.
const GAS_SAVED_PER_CLAIM: u64 = 65_000;

/// Live contracted graph view enabling O(visited) full-contraction cycle checks across all
/// pooling and bridge-consolidation sub-passes without ever creating cycles.
pub(crate) struct ContractionState {
    out_adj: Vec<SmallVec<[usize; 4]>>,
    in_adj: Vec<SmallVec<[usize; 4]>>,
    scratch: ReachabilityScratch,
}

impl ContractionState {
    pub(crate) fn from_arena(arena: &FlowDagArena) -> Self {
        Self {
            out_adj: arena.build_out_adjacency(),
            in_adj: arena.build_in_adjacency(),
            scratch: ReachabilityScratch::with_nodes(arena.node_count()),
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
        !self
            .scratch
            .has_path_len_ge_2(&self.out_adj, &self.in_adj, rep_i, cand_i)
            && !self
                .scratch
                .has_path_len_ge_2(&self.out_adj, &self.in_adj, cand_i, rep_i)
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
        !self
            .scratch
            .has_path_bidir(&self.out_adj, &self.in_adj, rep_i, cand_i)
            && !self
                .scratch
                .has_path_bidir(&self.out_adj, &self.in_adj, cand_i, rep_i)
    }

    /// Applies the edge contraction `cand -> rep` to the live adjacency lists so all subsequent
    /// candidate merges see the contracted graph immediately.
    ///
    /// Maintains the exact symmetry invariant `v in out_adj[u] <=> u in in_adj[v]`, allowing
    /// duplicate detection on `rep_out`/`rep_in` to piggyback on the single `retain` pass over
    /// each neighbor's opposite adjacency list without scanning `rep_out`/`rep_in`.
    pub(crate) fn record_contraction(&mut self, rep: GraphIdx, cand: GraphIdx) {
        let (Ok(rep_i), Ok(cand_i)) = (usize::try_from(rep.0), usize::try_from(cand.0)) else {
            return;
        };
        if rep_i == cand_i || rep_i >= self.out_adj.len() || cand_i >= self.out_adj.len() {
            return;
        }

        let cand_outs: SmallVec<[usize; 4]> =
            self.out_adj.get_mut(cand_i).map_or_default(core::mem::take);
        let cand_ins: SmallVec<[usize; 4]> =
            self.in_adj.get_mut(cand_i).map_or_default(core::mem::take);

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
            let mut already_has_rep = false;
            if let Some(dst_in) = self.in_adj.get_mut(dst) {
                dst_in.retain(|u| {
                    if *u == rep_i {
                        already_has_rep = true;
                    }
                    *u != cand_i
                });
                if !already_has_rep {
                    dst_in.push(rep_i);
                }
            }
            if !already_has_rep && let Some(rep_out) = self.out_adj.get_mut(rep_i) {
                rep_out.push(dst);
            }
        }
        if had_cand_to_rep && let Some(rep_in) = self.in_adj.get_mut(rep_i) {
            rep_in.retain(|u| *u != cand_i);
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
            let mut already_has_rep = false;
            if let Some(src_out) = self.out_adj.get_mut(src) {
                src_out.retain(|v| {
                    if *v == rep_i {
                        already_has_rep = true;
                    }
                    *v != cand_i
                });
                if !already_has_rep {
                    src_out.push(rep_i);
                }
            }
            if !already_has_rep && let Some(rep_in) = self.in_adj.get_mut(rep_i) {
                rep_in.push(src);
            }
        }
        if had_rep_to_cand && let Some(rep_out) = self.out_adj.get_mut(rep_i) {
            rep_out.retain(|v| *v != cand_i);
        }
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
    let mut state = ContractionState::from_arena(arena);
    let r1 = pool_offchain_reads(arena, &mut state, acc);
    let r2 = coalesce_erc20_approvals(arena, config, &mut state, acc)?;
    let r3 = pool_gauge_claims(arena, &mut state, acc);
    if matches!(
        (r1, r2, r3),
        (
            TopologyChange::Unchanged,
            TopologyChange::Unchanged,
            TopologyChange::Unchanged
        )
    ) {
        Ok(TopologyChange::Unchanged)
    } else {
        Ok(TopologyChange::Mutated)
    }
}

/// 1A. Deduplicates identical `OffchainRead` nodes sharing `(chain, snapshot_id, target, selector,
/// encoded_args)` whenever contraction is both write-safe and cycle-free.
fn pool_offchain_reads(
    arena: &mut FlowDagArena,
    state: &mut ContractionState,
    acc: &mut OptimizationAccumulator,
) -> TopologyChange {
    let grouped: Vec<Vec<GraphIdx>> = {
        type ReadKey<'a> = (Chain, B256, Address, [u8; 4], &'a [u8]);
        let mut groups: BTreeMap<ReadKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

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
                        encoded_args.as_ref(),
                    ))
                    .or_default()
                    .push(vertex.idx);
            }
        }
        groups.into_values().filter(|v| v.len() >= 2).collect()
    };

    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();

    for mut indices in grouped {
        indices.sort_unstable();
        let mut kept: Vec<GraphIdx> = Vec::with_capacity(indices.len());
        for cand in indices {
            let mut merged_into = None;
            for &rep in &kept {
                if state.can_contract_safely(rep, cand) {
                    merged_into = Some(rep);
                    break;
                }
            }
            if let Some(rep) = merged_into {
                state.record_contraction(rep, cand);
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
    if replacements.is_empty() {
        TopologyChange::Unchanged
    } else {
        arena.redirect_edges_batch(&replacements);
        TopologyChange::Mutated
    }
}

fn collect_approval_groups(
    arena: &FlowDagArena,
) -> Vec<((Chain, Address, Address), Vec<GraphIdx>)> {
    type ApprovalKey<'a> = (
        Chain,
        CustodyKeyRef<'a>,
        Address,
        Address,
        AvailabilityKey,
        u16,
    );
    let mut groups: BTreeMap<ApprovalKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::Approval { token, spender, .. } = &vertex.payload {
            let custody = CustodyKeyRef::from_vertex(vertex);
            let avail = AvailabilityKey::from(vertex.availability);
            groups
                .entry((vertex.chain, custody, *token, *spender, avail, vertex.wave))
                .or_default()
                .push(vertex.idx);
        }
    }
    groups
        .into_iter()
        .map(
            |((chain, _custody, token, spender, _avail, _wave), indices)| {
                ((chain, token, spender), indices)
            },
        )
        .collect()
}

/// 1B. Coalesces multiple ERC-20 `approve(spender, amount_i)` calls targeting the exact same
/// `(chain, custody_domain, token, spender, availability, wave)` into a single exact-sum approval
/// (NEVER infinite `U256::MAX`), preserving acyclicity under every contraction.
fn coalesce_erc20_approvals(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    state: &mut ContractionState,
    acc: &mut OptimizationAccumulator,
) -> Result<TopologyChange, FlowGraphError> {
    let grouped = collect_approval_groups(arena);

    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();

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

        for &cand in indices.iter().skip(1) {
            if !state.can_contract_safely(rep, cand) {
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
                state.record_contraction(rep, cand);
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
            if let Some(first_in) = rep_node.token_in.first_mut() {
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
            replacements.insert(dup, rep);
            acc.coalesced_approvals_count = acc.coalesced_approvals_count.saturating_add(1);
            acc.estimated_gas_saved_units = acc
                .estimated_gas_saved_units
                .saturating_add(GAS_SAVED_PER_APPROVAL);
        }
    }

    if replacements.is_empty() {
        Ok(TopologyChange::Unchanged)
    } else {
        arena.redirect_edges_batch(&replacements);
        Ok(TopologyChange::Mutated)
    }
}

/// 1C. Pools identical shared gauge claim actions targeting the same
/// `(chain, custody_domain, protocol, gauge, availability, wave)` whenever contraction is safe.
fn pool_gauge_claims(
    arena: &mut FlowDagArena,
    state: &mut ContractionState,
    acc: &mut OptimizationAccumulator,
) -> TopologyChange {
    let grouped: Vec<Vec<GraphIdx>> = {
        type ClaimKey<'a> = (
            Chain,
            CustodyKeyRef<'a>,
            ProtocolId,
            Address,
            AvailabilityKey,
            u16,
        );
        let mut groups: BTreeMap<ClaimKey<'_>, Vec<GraphIdx>> = BTreeMap::new();

        for vertex in arena.vertices() {
            if !vertex.is_active() || vertex.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
                continue;
            }
            if let FlowNodePayload::GaugeClaim {
                protocol, gauge, ..
            } = &vertex.payload
            {
                let custody = CustodyKeyRef::from_vertex(vertex);
                let avail = AvailabilityKey::from(vertex.availability);
                groups
                    .entry((vertex.chain, custody, *protocol, *gauge, avail, vertex.wave))
                    .or_default()
                    .push(vertex.idx);
            }
        }
        groups.into_values().filter(|v| v.len() >= 2).collect()
    };

    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();

    for mut indices in grouped {
        indices.sort_unstable();
        let Some(&rep) = indices.first() else {
            continue;
        };
        for &dup in indices.iter().skip(1) {
            if !state.can_contract_safely(rep, dup) {
                continue;
            }
            state.record_contraction(rep, dup);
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
    if replacements.is_empty() {
        TopologyChange::Unchanged
    } else {
        arena.redirect_edges_batch(&replacements);
        TopologyChange::Mutated
    }
}

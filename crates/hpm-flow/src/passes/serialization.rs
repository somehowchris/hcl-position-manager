//! Pass 4 — Intra-Batch Race Condition & Health-Factor Serialization (`SPEC-02 §2.4`).
//!
//! Enforces:
//! 1. No double-spend wallet balance reservations (`E6005`);
//! 2. Lending health-factor safety ordering (`Repay` / collateral `Deposit` BEFORE `Borrow` /
//!    `Withdraw` on shared `ProtocolRiskAccount`s);
//! 3. Producer-before-consumer `Approve` -> spender-call ordering;
//! 4. Deterministic serialization of conflicting writes to `Allowance`, `NonceDomain`, and
//!    `ClmmTokenId`;
//! 5. Verified acyclicity through [`hpm_kernel::verify_topo_order`].

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256};
use hpm_domain::{
    AssetId, Chain, DependencyKind, DiagCode, Diagnostic, FlowNodeKind, GraphIdx, NodeStateDto,
    ProtocolId, Severity,
};
use hpm_execution_ir::{AccessMode, ResourceKey};

use crate::dag::{FlowDagArena, FlowGraphEdge, FlowNodePayload, ReachabilityScratch};
use crate::error::FlowGraphError;
use crate::passes::{FlowPlannerConfig, OptimizationAccumulator};

/// Runs Pass 4 (Race & Health-Factor Serialization) and verifies the resulting DAG via
/// [`FlowDagArena::topo_order_verified`] (which invokes [`hpm_kernel::verify_topo_order`]).
///
/// # Errors
///
/// Returns [`FlowGraphError`] on cycle detection or kernel topological verification failure.
pub fn run_pass4_serialization(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<Vec<GraphIdx>, FlowGraphError> {
    enforce_wallet_balance_reservations(arena, config, acc);
    let mut out_adj = arena.build_out_adjacency();
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());
    serialize_lending_health_order(arena, &mut out_adj, &mut scratch, acc)?;
    serialize_approvals_before_consumers(arena, &mut out_adj, &mut scratch)?;
    serialize_conflicting_resource_writes(arena, &mut out_adj, &mut scratch)?;
    arena.deduplicate_edges();
    arena.topo_order_verified()
}

/// 4A. Ensures total reserved parallel spends for `(chain, owner, asset)` do not exceed observed
/// wallet balance (`E6005`). Over-budget nodes fail and propagate `Blocked` ONLY to descendants.
fn enforce_wallet_balance_reservations(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) {
    type BalKey = (u16, Chain, Address, AssetId);
    if config.observed_balances.is_empty() {
        return;
    }

    let mut spends: BTreeMap<BalKey, Vec<(GraphIdx, u128)>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() {
            continue;
        }
        let Some(spend_amount) = extract_wallet_spend_amount(vertex) else {
            continue;
        };
        if spend_amount == 0 {
            continue;
        }
        for res in &vertex.resources {
            if res.mode == AccessMode::Write
                && let ResourceKey::WalletBalance {
                    chain,
                    owner,
                    asset,
                } = res.key
            {
                spends
                    .entry((vertex.wave, chain, owner, asset))
                    .or_default()
                    .push((vertex.idx, spend_amount));
            }
        }
    }

    let mut failed_any = false;
    for ((_wave, chain, owner, asset), mut claims) in spends {
        let Some(&available) = config.observed_balances.get(&(chain, owner, asset)) else {
            continue;
        };
        claims.sort_unstable_by_key(|&(idx, _)| idx);
        let mut running_reserved: u128 = 0;
        for (idx, amount) in claims {
            let next_total = running_reserved.saturating_add(amount);
            if next_total > available {
                if let Some(node) = arena.get_mut(idx) {
                    node.state = NodeStateDto::Failed;
                    failed_any = true;
                }
                acc.diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E6005,
                        format!(
                            "insufficient wallet balance on {chain} for {owner} ({asset}): cumulative reservation {next_total} exceeds observed balance {available}"
                        ),
                    )
                    .with_help(
                        "Reduce position spend sizes, fund the wallet, or chain spends after an earlier withdrawal.",
                    ),
                );
            } else {
                running_reserved = next_total;
            }
        }
    }

    if failed_any {
        let _ = arena.propagate_branch_failures();
    }
}

/// 4B. Within every shared `ProtocolRiskAccount`, orders health-improving actions (`Repay`,
/// collateral `Deposit`) strictly BEFORE health-reducing actions (`Borrow`, collateral `Withdraw`).
fn serialize_lending_health_order(
    arena: &mut FlowDagArena,
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type RiskKey = (u16, Chain, Address, ProtocolId, B256);
    let mut improvers: BTreeMap<RiskKey, Vec<GraphIdx>> = BTreeMap::new();
    let mut reducers: BTreeMap<RiskKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() {
            continue;
        }
        let bucket_kind = match vertex.kind {
            FlowNodeKind::Repay | FlowNodeKind::Deposit => Some(LendingRole::Improver),
            FlowNodeKind::Borrow | FlowNodeKind::Withdraw => Some(LendingRole::Reducer),
            _ => None,
        };
        let Some(role) = bucket_kind else {
            continue;
        };

        for res in &vertex.resources {
            if let ResourceKey::ProtocolRiskAccount {
                chain,
                owner,
                protocol,
                market,
            } = res.key
            {
                let key = (vertex.wave, chain, owner, protocol, market);
                match role {
                    LendingRole::Improver => improvers.entry(key).or_default().push(vertex.idx),
                    LendingRole::Reducer => reducers.entry(key).or_default().push(vertex.idx),
                }
            }
        }
    }

    for (key, mut imp_nodes) in improvers {
        let Some(mut red_nodes) = reducers.remove(&key) else {
            continue;
        };
        imp_nodes.sort_unstable();
        red_nodes.sort_unstable();
        for &imp in &imp_nodes {
            for &red in &red_nodes {
                if imp == red {
                    continue;
                }
                let (Ok(imp_i), Ok(red_i)) = (usize::try_from(imp.0), usize::try_from(red.0))
                else {
                    continue;
                };
                if scratch.has_path(out_adj, red_i, imp_i) {
                    let mut warn = Diagnostic::new(
                        DiagCode::E5001,
                        format!(
                            "explicit dependency orders health-reducing node {:?} before health-improving node {:?} on shared risk account ({:?}); verify intermediate health floor in REVM",
                            red, imp, key.3
                        ),
                    );
                    warn.severity = Severity::Warning;
                    acc.diagnostics.push(warn);
                    continue;
                }
                if !scratch.has_path(out_adj, imp_i, red_i) {
                    arena.push_edge(FlowGraphEdge {
                        from: imp,
                        to: red,
                        kind: DependencyKind::ResourceOrder,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    })?;
                    if let Some(list) = out_adj.get_mut(imp_i) {
                        list.push(red_i);
                    }
                }
            }
        }
    }

    Ok(())
}

/// 4C. Orders ERC-20 `Approve` nodes strictly BEFORE any consumer (`Deposit`, `Swap`, `Repay`,
/// `Bridge`, `Update`) sharing the same `(wave, chain, owner, token, spender)` `Allowance` key.
fn serialize_approvals_before_consumers(
    arena: &mut FlowDagArena,
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
) -> Result<(), FlowGraphError> {
    type AllowKey = (u16, Chain, Address, Address, Address);
    let mut approvals: BTreeMap<AllowKey, Vec<GraphIdx>> = BTreeMap::new();
    let mut consumers: BTreeMap<AllowKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() {
            continue;
        }
        let is_approval = matches!(vertex.payload, FlowNodePayload::Approval { .. });
        for res in &vertex.resources {
            if let ResourceKey::Allowance {
                chain,
                owner,
                token,
                spender,
            } = res.key
            {
                let key = (vertex.wave, chain, owner, token, spender);
                if is_approval {
                    approvals.entry(key).or_default().push(vertex.idx);
                } else {
                    consumers.entry(key).or_default().push(vertex.idx);
                }
            }
        }
    }

    for (key, mut app_list) in approvals {
        let Some(mut cons_list) = consumers.remove(&key) else {
            continue;
        };
        app_list.sort_unstable();
        cons_list.sort_unstable();
        for &app in &app_list {
            for &cons in &cons_list {
                if app == cons {
                    continue;
                }
                let (Ok(app_i), Ok(cons_i)) = (usize::try_from(app.0), usize::try_from(cons.0))
                else {
                    continue;
                };
                if !scratch.has_path(out_adj, cons_i, app_i)
                    && !scratch.has_path(out_adj, app_i, cons_i)
                {
                    arena.push_edge(FlowGraphEdge {
                        from: app,
                        to: cons,
                        kind: DependencyKind::ResourceOrder,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    })?;
                    if let Some(list) = out_adj.get_mut(app_i) {
                        list.push(cons_i);
                    }
                }
            }
        }
    }

    Ok(())
}

/// 4D. Serializes conflicting exclusive writers on the same `Allowance`, `NonceDomain`, or
/// `ClmmTokenId` deterministically by ascending `GraphIdx` when not already ordered.
fn serialize_conflicting_resource_writes(
    arena: &mut FlowDagArena,
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
) -> Result<(), FlowGraphError> {
    let mut writers: BTreeMap<(u16, ResourceKey), Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() {
            continue;
        }
        for res in &vertex.resources {
            if res.mode == AccessMode::Write
                && matches!(
                    res.key,
                    ResourceKey::Allowance { .. }
                        | ResourceKey::NonceDomain { .. }
                        | ResourceKey::ClmmTokenId { .. }
                )
            {
                writers
                    .entry((vertex.wave, res.key))
                    .or_default()
                    .push(vertex.idx);
            }
        }
    }

    for (_key, mut list) in writers {
        if list.len() < 2 {
            continue;
        }
        list.sort_unstable();
        list.dedup();
        for pair in list.windows(2) {
            if let [prev, next] = *pair
                && let (Ok(prev_i), Ok(next_i)) = (usize::try_from(prev.0), usize::try_from(next.0))
                && !scratch.has_path(out_adj, prev_i, next_i)
                && !scratch.has_path(out_adj, next_i, prev_i)
            {
                arena.push_edge(FlowGraphEdge {
                    from: prev,
                    to: next,
                    kind: DependencyKind::ResourceOrder,
                    asset: None,
                    amount_raw: None,
                    base_value_raw: None,
                })?;
                if let Some(nbrs) = out_adj.get_mut(prev_i) {
                    nbrs.push(next_i);
                }
            }
        }
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LendingRole {
    Improver,
    Reducer,
}

const fn extract_wallet_spend_amount(vertex: &crate::dag::FlowVertex) -> Option<u128> {
    match &vertex.payload {
        FlowNodePayload::SwapLeg { amount_in, .. } => Some(*amount_in),
        FlowNodePayload::BridgeLeg { amount, .. }
        | FlowNodePayload::TokenObligation {
            direction: crate::dag::FlowDirection::Demand,
            amount,
            ..
        } => Some(*amount),
        FlowNodePayload::LendingAction { amount, .. }
            if matches!(vertex.kind, FlowNodeKind::Deposit | FlowNodeKind::Repay) =>
        {
            Some(*amount)
        }
        _ => None,
    }
}

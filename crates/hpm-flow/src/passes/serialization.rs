//! Pass 4 — Intra-Batch Race Condition & Health-Factor Serialization (`SPEC-02 §2.4`).
//!
//! Enforces:
//! 1. Checked wallet balance reservations (`E6005` on overspend, `CapacityExceeded` on overflow,
//!    and `E6001` blocking approval when a spend declares a `WalletBalance` write without an
//!    observed balance entry);
//! 2. Protocol risk-account lending safety ordering (`Repay` / collateral `Deposit` BEFORE
//!    `Borrow` / `Withdraw` grouped at the real protocol risk-account granularity — cross-collateral
//!    pools for Aave v3 / Moonwell vs isolated markets for Morpho Blue — emitting `Severity::Error`
//!    requiring intermediate health evidence when a dependency forces a reducer first);
//! 3. Producer-before-consumer `Approve` -> spender-call ordering;
//! 4. **Total ordering** of exclusive writers (`Allowance`, `NonceDomain`, `ClmmTokenId`,
//!    `WalletBalance`) by verified topological rank, eliminating incomparable-writer races such as
//!    `B -> A, B -> C`;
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
use crate::passes::{FlowPlannerConfig, OptimizationAccumulator, TopologyChange};

/// Runs Pass 4 (Race & Health-Factor Serialization) and verifies the resulting DAG via
/// [`FlowDagArena::topo_order_verified`] (which invokes [`hpm_kernel::verify_topo_order`]).
///
/// # Errors
///
/// Returns [`FlowGraphError`] on cycle detection, arithmetic overflow, or kernel topological
/// verification failure.
pub fn run_pass4_serialization(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<Vec<GraphIdx>, FlowGraphError> {
    let mut cached_topo = None;
    run_pass4_serialization_with_topo(arena, config, acc, &mut cached_topo)?;
    cached_topo.map_or_else(|| arena.topo_order_verified(), Ok)
}

/// Runs Pass 4 while reusing and maintaining `cached_topo` across sub-passes whenever zero new
/// ordering edges are added.
pub(crate) fn run_pass4_serialization_with_topo(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    cached_topo: &mut Option<Vec<GraphIdx>>,
) -> Result<(), FlowGraphError> {
    enforce_wallet_balance_reservations(arena, config, acc)?;
    let mut out_adj = arena.build_out_adjacency();
    let mut in_adj = arena.build_in_adjacency();
    let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());
    let lending_changed =
        serialize_lending_health_order(arena, &mut out_adj, &mut in_adj, &mut scratch, acc)?;
    let approvals_changed =
        serialize_approvals_before_consumers(arena, &mut out_adj, &mut in_adj, &mut scratch)?;
    if lending_changed == TopologyChange::Mutated || approvals_changed == TopologyChange::Mutated {
        *cached_topo = None;
    }
    // Recompute verified topological ranks ONLY if lending/approval edges mutated the DAG (or no
    // prior verified topo order was supplied), then chain EVERY exclusive write lane in
    // topological-rank order so no two exclusive writers stay incomparable!
    let topo = match cached_topo.take() {
        Some(t) => t,
        None => arena.topo_order_verified()?,
    };
    let writes_changed = serialize_conflicting_resource_writes(
        arena,
        &topo,
        &mut out_adj,
        &mut in_adj,
        &mut scratch,
    )?;
    arena.deduplicate_edges();
    if writes_changed == TopologyChange::Mutated {
        *cached_topo = Some(arena.topo_order_verified()?);
    } else {
        *cached_topo = Some(topo);
    }
    Ok(())
}

/// 4A. Ensures total reserved parallel spends for `(chain, owner, asset)` do not overflow `u128`
/// (`CapacityExceeded`), do not lack balance observations (`E6001`), and do not exceed observed
/// wallet balance (`E6005`). Over-budget nodes fail and propagate `Blocked` ONLY to descendants.
fn enforce_wallet_balance_reservations(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type BalKey = (u16, Chain, Address, AssetId);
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
        claims.sort_unstable_by_key(|&(idx, _)| idx);
        let Some(&available) = config.observed_balances.get(&(chain, owner, asset)) else {
            acc.diagnostics.push(
                Diagnostic::new(
                    DiagCode::E6001,
                    format!(
                        "missing observed wallet balance on {chain} for {owner} ({asset}): cannot certify spend reservation without pinned balance snapshot"
                    ),
                )
                .with_help(
                    "Fetch Stage-2 eRPC balance observations for all spending custody accounts before approving.",
                ),
            );
            continue;
        };

        let mut running_reserved: u128 = 0;
        for (idx, amount) in claims {
            let next_total = running_reserved
                .checked_add(amount)
                .ok_or(FlowGraphError::CapacityExceeded)?;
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
    Ok(())
}

/// Normalizes a lending risk-account market identifier to the actual onchain risk boundary:
/// cross-collateral protocols (`AaveV3`, `MoonwellCore`) share one risk account per
/// `(chain, owner, protocol)` (`B256::ZERO`), while isolated lending protocols (`MorphoBlue`)
/// maintain distinct risk accounts per `market`.
const fn canonical_risk_market(protocol: ProtocolId, market: B256) -> B256 {
    match protocol {
        ProtocolId::AaveV3 | ProtocolId::MoonwellCore => B256::ZERO,
        _ => market,
    }
}

/// 4B. Within every shared protocol risk account, orders health-improving actions (`Repay`,
/// collateral `Deposit`) strictly BEFORE health-reducing actions (`Borrow`, collateral `Withdraw`).
///
/// Emits a blocking `Severity::Error` (`E5001`) requiring intermediate health-factor verification
/// whenever an explicit dependency forces a health-reducing node before an improving node.
type LendingRiskKey = (u16, Chain, Address, ProtocolId, B256);

fn collect_lending_risk_buckets(
    arena: &FlowDagArena,
) -> (
    BTreeMap<LendingRiskKey, Vec<GraphIdx>>,
    BTreeMap<LendingRiskKey, Vec<GraphIdx>>,
) {
    let mut improvers: BTreeMap<LendingRiskKey, Vec<GraphIdx>> = BTreeMap::new();
    let mut reducers: BTreeMap<LendingRiskKey, Vec<GraphIdx>> = BTreeMap::new();

    for vertex in arena.vertices() {
        if !vertex.is_active() {
            continue;
        }
        let Some(role) = (match vertex.kind {
            FlowNodeKind::Repay | FlowNodeKind::Deposit => Some(LendingRole::Improver),
            FlowNodeKind::Borrow | FlowNodeKind::Withdraw => Some(LendingRole::Reducer),
            _ => None,
        }) else {
            continue;
        };

        let mut added_explicit = false;
        for res in &vertex.resources {
            if let ResourceKey::ProtocolRiskAccount {
                chain,
                owner,
                protocol,
                market,
            } = res.key
            {
                let key = (
                    vertex.wave,
                    chain,
                    owner,
                    protocol,
                    canonical_risk_market(protocol, market),
                );
                match role {
                    LendingRole::Improver => improvers.entry(key).or_default().push(vertex.idx),
                    LendingRole::Reducer => reducers.entry(key).or_default().push(vertex.idx),
                }
                added_explicit = true;
            }
        }

        if !added_explicit
            && let FlowNodePayload::LendingAction {
                protocol, market, ..
            } = vertex.payload
        {
            let owner = vertex.custody.as_ref().map_or(vertex.sender, |c| c.owner);
            let key = (
                vertex.wave,
                vertex.chain,
                owner,
                protocol,
                canonical_risk_market(protocol, market),
            );
            match role {
                LendingRole::Improver => improvers.entry(key).or_default().push(vertex.idx),
                LendingRole::Reducer => reducers.entry(key).or_default().push(vertex.idx),
            }
        }
    }
    (improvers, reducers)
}

fn serialize_lending_health_order(
    arena: &mut FlowDagArena,
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    in_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    acc: &mut OptimizationAccumulator,
) -> Result<TopologyChange, FlowGraphError> {
    let (improvers, mut reducers) = collect_lending_risk_buckets(arena);
    let mut mutated = TopologyChange::Unchanged;

    for (key, mut imp_nodes) in improvers {
        let Some(mut red_nodes) = reducers.remove(&key) else {
            continue;
        };
        imp_nodes.sort_unstable();
        imp_nodes.dedup();
        red_nodes.sort_unstable();
        red_nodes.dedup();
        for &imp in &imp_nodes {
            let Ok(imp_i) = usize::try_from(imp.0) else {
                continue;
            };
            // Single-source backward & forward reachability per `imp` (skips backward BFS in O(1)
            // when `in_adj[imp_i]` is empty), with incremental forward extension as edges are added.
            scratch.mark_reachable_aux(in_adj, imp_i);
            scratch.mark_reachable(out_adj, imp_i);

            for &red in &red_nodes {
                if imp == red {
                    continue;
                }
                let Ok(red_i) = usize::try_from(red.0) else {
                    continue;
                };
                if scratch.is_aux_marked(red_i) {
                    let mut err_diag = Diagnostic::new(
                        DiagCode::E5001,
                        format!(
                            "explicit dependency orders health-reducing node {:?} before health-improving node {:?} on shared risk account ({:?}); intermediate health-factor proof required before approval",
                            red, imp, key.3
                        ),
                    );
                    err_diag.severity = Severity::Error;
                    acc.diagnostics.push(err_diag);
                    continue;
                }
                if !scratch.is_marked(red_i) {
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
                    if let Some(list) = in_adj.get_mut(red_i) {
                        list.push(imp_i);
                    }
                    scratch.extend_reachable(out_adj, red_i);
                    mutated = TopologyChange::Mutated;
                }
            }
        }
    }

    Ok(mutated)
}

/// 4C. Orders ERC-20 `Approve` nodes strictly BEFORE any consumer (`Deposit`, `Swap`, `Repay`,
/// `Bridge`, `Update`) sharing the same `(wave, chain, owner, token, spender)` `Allowance` key.
fn serialize_approvals_before_consumers(
    arena: &mut FlowDagArena,
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    in_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
) -> Result<TopologyChange, FlowGraphError> {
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

    let mut mutated = TopologyChange::Unchanged;

    for (key, mut app_list) in approvals {
        let Some(mut cons_list) = consumers.remove(&key) else {
            continue;
        };
        app_list.sort_unstable();
        cons_list.sort_unstable();
        for &app in &app_list {
            let Ok(app_i) = usize::try_from(app.0) else {
                continue;
            };
            scratch.mark_reachable_aux(in_adj, app_i);
            scratch.mark_reachable(out_adj, app_i);

            for &cons in &cons_list {
                if app == cons {
                    continue;
                }
                let Ok(cons_i) = usize::try_from(cons.0) else {
                    continue;
                };
                if !scratch.is_aux_marked(cons_i) && !scratch.is_marked(cons_i) {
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
                    if let Some(list) = in_adj.get_mut(cons_i) {
                        list.push(app_i);
                    }
                    scratch.extend_reachable(out_adj, cons_i);
                    mutated = TopologyChange::Mutated;
                }
            }
        }
    }

    Ok(mutated)
}

/// 4D. Totally orders every exclusive write lane (`Allowance`, `NonceDomain`, `ClmmTokenId`,
/// `WalletBalance`) by ascending verified topological rank `(topo_rank[idx], idx)` and adds a
/// cycle-free chain of `ResourceOrder` edges across all consecutive writers.
///
/// Eliminates incomparable-writer bugs such as `B -> A, B -> C` leaving `A` and `C` unordered.
fn serialize_conflicting_resource_writes(
    arena: &mut FlowDagArena,
    topo: &[GraphIdx],
    out_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    in_adj: &mut [smallvec::SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
) -> Result<TopologyChange, FlowGraphError> {
    let mut topo_rank = vec![usize::MAX; arena.node_count()];
    for (rank, &idx) in topo.iter().enumerate() {
        if let Ok(i) = usize::try_from(idx.0)
            && let Some(slot) = topo_rank.get_mut(i)
        {
            *slot = rank;
        }
    }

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
                        | ResourceKey::WalletBalance { .. }
                )
            {
                writers
                    .entry((vertex.wave, res.key))
                    .or_default()
                    .push(vertex.idx);
            }
        }
    }

    let mut mutated = TopologyChange::Unchanged;

    for (_key, mut list) in writers {
        if list.len() < 2 {
            continue;
        }
        list.sort_unstable_by_key(|idx| {
            let r = usize::try_from(idx.0)
                .ok()
                .and_then(|i| topo_rank.get(i).copied())
                .unwrap_or(usize::MAX);
            (r, *idx)
        });
        list.dedup();
        for pair in list.windows(2) {
            if let [prev, next] = *pair
                && let (Ok(prev_i), Ok(next_i)) = (usize::try_from(prev.0), usize::try_from(next.0))
            {
                let prev_rank = topo_rank.get(prev_i).copied().unwrap_or(usize::MAX);
                let next_rank = topo_rank.get(next_i).copied().unwrap_or(usize::MAX);
                // `topo` is a verified strict permutation `0..n` of all vertices, so distinct
                // writers carry strictly distinct ranks (`prev_rank < next_rank`). Every existing
                // and newly added edge strictly increases `topo_rank`, keeping `topo_rank` a valid
                // strict topological order across the whole loop (with `usize::MAX` fallback).
                let has_reverse = prev_rank >= next_rank
                    && scratch.has_path_bidir(out_adj, in_adj, next_i, prev_i);
                if !has_reverse
                    && !scratch.has_path_bidir_ranked(out_adj, in_adj, &topo_rank, prev_i, next_i)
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
                    if let Some(preds) = in_adj.get_mut(next_i) {
                        preds.push(prev_i);
                    }
                    mutated = TopologyChange::Mutated;
                }
            }
        }
    }

    Ok(mutated)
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

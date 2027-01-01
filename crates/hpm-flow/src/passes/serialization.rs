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

use std::collections::{BTreeMap, VecDeque};

use alloy_primitives::{Address, B256};
use hpm_domain::{
    AssetId, Chain, DependencyKind, DiagCode, Diagnostic, FlowNodeKind, GraphIdx, NodeStateDto,
    ProtocolId, Severity,
};
use hpm_execution_ir::{AccessMode, ResourceKey};
use smallvec::SmallVec;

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

/// Compact per-vertex bitflags shared across Pass 4A and Pass 4B compression (1 byte/node).
const FLAG_APPROVAL: u8 = 1 << 0;
const FLAG_REACHES_TARGET: u8 = 1 << 1;
const FLAG_LHS_ONCE: u8 = 1 << 2;
const FLAG_LHS_MULTI: u8 = 1 << 3;

/// Bundled mutable DAG & adjacency state threaded cleanly through Pass 4 helpers.
struct GraphMut<'a> {
    arena: &'a mut FlowDagArena,
    out_adj: &'a mut [SmallVec<[usize; 4]>],
    in_adj: &'a mut [SmallVec<[usize; 4]>],
    scratch: &'a mut ReachabilityScratch,
}

impl GraphMut<'_> {
    fn push_resource_order_edge(
        &mut self,
        from: GraphIdx,
        from_i: usize,
        to: GraphIdx,
        to_i: usize,
    ) -> Result<(), FlowGraphError> {
        self.arena.push_edge(FlowGraphEdge {
            from,
            to,
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })?;
        if let Some(list) = self.out_adj.get_mut(from_i) {
            list.push(to_i);
        }
        if let Some(list) = self.in_adj.get_mut(to_i) {
            list.push(from_i);
        }
        Ok(())
    }

    /// For multiple independent resources with one pair each, re-use the
    /// vertex indices as ranks when all existing and proposed edges go
    /// forward. No inversion can occur and each insertion preserves the ranks.
    fn wire_forward_pairs<'a, I>(
        &mut self,
        pairs: impl Fn() -> I,
    ) -> Result<Option<TopologyChange>, FlowGraphError>
    where
        I: ExactSizeIterator<Item = (&'a [GraphIdx], &'a [GraphIdx])>,
    {
        if pairs().len() < 2
            || self.arena.edge_count() == 0
            || !pairs().all(|pair| matches!(pair, ([lhs], [rhs]) if lhs < rhs))
            || !self.arena.edges().iter().all(|edge| edge.from < edge.to)
        {
            return Ok(None);
        }
        let rank: Vec<_> = (0..self.arena.node_count()).collect();
        let mut change = TopologyChange::Unchanged;
        for pair in pairs() {
            if let (&[src], &[dst]) = pair
                && let (Ok(i), Ok(j)) = (usize::try_from(src.0), usize::try_from(dst.0))
                && !self
                    .scratch
                    .has_path_bidir_ranked(self.out_adj, self.in_adj, &rank, i, j)
            {
                self.push_resource_order_edge(src, i, dst, j)?;
                change = TopologyChange::Mutated;
            }
        }
        Ok(Some(change))
    }

    fn chain_vertices(&mut self, nodes: &[GraphIdx]) -> Result<TopologyChange, FlowGraphError> {
        let mut mutated = TopologyChange::Unchanged;
        for pair in nodes.windows(2) {
            if let [prev, next] = *pair
                && let (Ok(prev_i), Ok(next_i)) = (usize::try_from(prev.0), usize::try_from(next.0))
            {
                self.push_resource_order_edge(prev, prev_i, next, next_i)?;
                mutated = TopologyChange::Mutated;
            }
        }
        Ok(mutated)
    }
}

/// Reusable epoch-stamped multi-source BFS scratchpad (`O(visited)` per bucket, lazily allocated
/// only when at least one source vertex has outgoing edges).
struct MultiSourceBfs {
    stamps: Vec<u32>,
    epoch: u32,
    active: bool,
    queue: VecDeque<usize>,
}

impl MultiSourceBfs {
    const fn new() -> Self {
        Self {
            stamps: Vec::new(),
            epoch: 0,
            active: false,
            queue: VecDeque::new(),
        }
    }

    /// Marks every vertex reachable from `sources` along `adj`.
    ///
    /// When every source has empty `adj[src]`, `sources` only reaches itself (disjoint from the
    /// opposite bipartite side), so marking finishes in `O(|sources|)` with zero heap allocations.
    fn mark_from(&mut self, n: usize, adj: &[SmallVec<[usize; 4]>], sources: &[GraphIdx]) {
        let any_outgoing = sources.iter().any(|&src| {
            usize::try_from(src.0)
                .ok()
                .and_then(|i| adj.get(i))
                .is_some_and(|nbrs| !nbrs.is_empty())
        });
        if !any_outgoing {
            self.active = false;
            return;
        }

        if self.stamps.len() < n {
            self.stamps.resize(n, 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.stamps.fill(0);
            self.epoch = 1;
        }
        self.active = true;
        self.queue.clear();

        for &src in sources {
            if let Ok(src_i) = usize::try_from(src.0)
                && let Some(slot) = self.stamps.get_mut(src_i)
                && *slot != self.epoch
            {
                *slot = self.epoch;
                if adj.get(src_i).is_some_and(|nbrs| !nbrs.is_empty()) {
                    self.queue.push_back(src_i);
                }
            }
        }

        while let Some(u) = self.queue.pop_front() {
            if let Some(nbrs) = adj.get(u) {
                for &v in nbrs {
                    if let Some(slot) = self.stamps.get_mut(v)
                        && *slot != self.epoch
                    {
                        *slot = self.epoch;
                        if adj.get(v).is_some_and(|next| !next.is_empty()) {
                            self.queue.push_back(v);
                        }
                    }
                }
            }
        }
    }

    #[inline]
    fn is_marked(&self, idx: usize) -> bool {
        self.active && self.stamps.get(idx).copied() == Some(self.epoch)
    }
}

/// Propagates [`FLAG_REACHES_TARGET`] backward over `in_adj` in a single `O(V + E)` multi-source
/// reverse BFS.
fn propagate_reaches_target(in_adj: &[SmallVec<[usize; 4]>], flags: &mut [u8]) {
    let mut queue: VecDeque<usize> = VecDeque::new();
    for (idx, &bits) in flags.iter().enumerate() {
        if (bits & FLAG_REACHES_TARGET) != 0
            && in_adj.get(idx).is_some_and(|preds| !preds.is_empty())
        {
            queue.push_back(idx);
        }
    }
    while let Some(u) = queue.pop_front() {
        if let Some(preds) = in_adj.get(u) {
            for &p in preds {
                if let Some(slot) = flags.get_mut(p)
                    && (*slot & FLAG_REACHES_TARGET) == 0
                {
                    *slot |= FLAG_REACHES_TARGET;
                    if in_adj.get(p).is_some_and(|gp| !gp.is_empty()) {
                        queue.push_back(p);
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum InversionPolicy {
    EmitLendingE5001(ProtocolId),
    SkipInverted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LhsChainingMode {
    /// Chain `free_lhs` only when `effective_rhs_targets >= 2`, keeping lending improvers mutually
    /// parallel whenever `wired_rhs` is empty.
    WhenMultipleRhsTargets,
    /// Always chain `free_lhs` when `free_lhs.len() >= 2` (matching Pass 4D's `Allowance` writer
    /// chain and keeping approval consumers mutually parallel whenever `wired_lhs` is empty).
    AlwaysWhenMultiFree,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChainMode {
    Direct,
    Chained,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApprovalFilter {
    ExcludeApprovals,
    AllowAny,
}

struct BipartiteScratch {
    free_lhs: Vec<GraphIdx>,
    wired_lhs: Vec<GraphIdx>,
    free_rhs: Vec<GraphIdx>,
    wired_rhs: Vec<GraphIdx>,
}

impl BipartiteScratch {
    const fn new() -> Self {
        Self {
            free_lhs: Vec::new(),
            wired_lhs: Vec::new(),
            free_rhs: Vec::new(),
            wired_rhs: Vec::new(),
        }
    }

    fn partition(
        &mut self,
        g: &GraphMut<'_>,
        lhs_nodes: &[GraphIdx],
        rhs_nodes: &[GraphIdx],
        down_bfs: &MultiSourceBfs,
        flags: &[u8],
        approval_filter: ApprovalFilter,
    ) {
        self.free_lhs.clear();
        self.wired_lhs.clear();
        self.free_rhs.clear();
        self.wired_rhs.clear();

        let forbidden_lhs_bits = match approval_filter {
            ApprovalFilter::ExcludeApprovals => FLAG_LHS_MULTI | FLAG_APPROVAL,
            ApprovalFilter::AllowAny => FLAG_LHS_MULTI,
        };

        for &lhs in lhs_nodes {
            let is_free = usize::try_from(lhs.0).is_ok_and(|lhs_i| {
                !down_bfs.is_marked(lhs_i)
                    && g.out_adj.get(lhs_i).is_some_and(SmallVec::is_empty)
                    && flags
                        .get(lhs_i)
                        .copied()
                        .is_some_and(|b| (b & forbidden_lhs_bits) == 0)
            });
            if is_free {
                self.free_lhs.push(lhs);
            } else {
                self.wired_lhs.push(lhs);
            }
        }

        for &rhs in rhs_nodes {
            let is_free = usize::try_from(rhs.0).is_ok_and(|rhs_i| {
                g.in_adj.get(rhs_i).is_some_and(SmallVec::is_empty)
                    && flags
                        .get(rhs_i)
                        .copied()
                        .is_some_and(|b| (b & FLAG_REACHES_TARGET) == 0)
            });
            if is_free {
                self.free_rhs.push(rhs);
            } else {
                self.wired_rhs.push(rhs);
            }
        }
    }
}

const fn merge_change(a: TopologyChange, b: TopologyChange) -> TopologyChange {
    match (a, b) {
        (TopologyChange::Mutated, _) | (_, TopologyChange::Mutated) => TopologyChange::Mutated,
        (TopologyChange::Unchanged, TopologyChange::Unchanged) => TopologyChange::Unchanged,
    }
}

fn emit_inversion_diagnostic(
    policy: InversionPolicy,
    lhs: GraphIdx,
    rhs: GraphIdx,
    acc: Option<&mut OptimizationAccumulator>,
) {
    if let (InversionPolicy::EmitLendingE5001(protocol), Some(accumulator)) = (policy, acc) {
        let mut err_diag = Diagnostic::new(
            DiagCode::E5001,
            format!(
                "explicit dependency orders health-reducing node {rhs:?} before health-improving node {lhs:?} on shared risk account ({protocol:?}); intermediate health-factor proof required before approval"
            ),
        );
        err_diag.severity = Severity::Error;
        accumulator.diagnostics.push(err_diag);
    }
}

fn wire_bucket_pairwise(
    g: &mut GraphMut<'_>,
    lhs_nodes: &[GraphIdx],
    rhs_nodes: &[GraphIdx],
    policy: InversionPolicy,
    acc: Option<&mut OptimizationAccumulator>,
) -> Result<TopologyChange, FlowGraphError> {
    if let &[rhs] = rhs_nodes
        && lhs_nodes.len() > 1
        && let Ok(rhs_i) = usize::try_from(rhs.0)
        && g.out_adj.get(rhs_i).is_some_and(SmallVec::is_empty)
        // Bound initial work by the bucket size. A small bucket can otherwise walk a large,
        // unrelated ancestor graph just to seed the marks.
        && let Some(preds) = g.in_adj.get(rhs_i)
        && preds.len() <= lhs_nodes.len()
        && preds.iter().all(|&p| g.in_adj.get(p).is_some_and(SmallVec::is_empty))
    {
        // A sink cannot reach a distinct source, even after adding incoming edges, so no
        // inversion is possible. Mark the sink itself (self-pairs) and all its ancestors.
        g.scratch.mark_reachable(g.in_adj, rhs_i);
        let mut mutated = TopologyChange::Unchanged;
        for (pos, &lhs) in lhs_nodes.iter().enumerate() {
            if let Ok(lhs_i) = usize::try_from(lhs.0)
                && !g.scratch.is_marked(lhs_i)
            {
                g.push_resource_order_edge(lhs, lhs_i, rhs, rhs_i)?;
                // Only this source and its ancestors can now reach the sink for the first
                // time. Extend in insertion order, visiting each ancestor at most once.
                if pos + 1 < lhs_nodes.len() {
                    g.scratch.extend_reachable(g.in_adj, lhs_i);
                }
                mutated = TopologyChange::Mutated;
            }
        }
        return Ok(mutated);
    }
    wire_bucket_by_source(g, lhs_nodes, rhs_nodes, policy, acc)
}

fn wire_bucket_by_source(
    g: &mut GraphMut<'_>,
    lhs_nodes: &[GraphIdx],
    rhs_nodes: &[GraphIdx],
    policy: InversionPolicy,
    mut acc: Option<&mut OptimizationAccumulator>,
) -> Result<TopologyChange, FlowGraphError> {
    let mut mutated = TopologyChange::Unchanged;
    for &lhs in lhs_nodes {
        let Ok(lhs_i) = usize::try_from(lhs.0) else {
            continue;
        };
        // Single-source backward & forward reachability per `lhs` (skips backward BFS in O(1)
        // when `in_adj[lhs_i]` is empty), with incremental forward extension as edges are added.
        g.scratch.mark_reachable_aux(g.in_adj, lhs_i);
        g.scratch.mark_reachable(g.out_adj, lhs_i);

        for (pos, &rhs) in rhs_nodes.iter().enumerate() {
            if lhs == rhs {
                continue;
            }
            let Ok(rhs_i) = usize::try_from(rhs.0) else {
                continue;
            };
            if g.scratch.is_aux_marked(rhs_i) {
                emit_inversion_diagnostic(policy, lhs, rhs, acc.as_deref_mut());
                continue;
            }
            if !g.scratch.is_marked(rhs_i) {
                g.push_resource_order_edge(lhs, lhs_i, rhs, rhs_i)?;
                // Only later targets need these marks. The next source starts a fresh epoch.
                if pos + 1 < rhs_nodes.len() {
                    g.scratch.extend_reachable(g.out_adj, rhs_i);
                }
                mutated = TopologyChange::Mutated;
            }
        }
    }
    Ok(mutated)
}

fn connect_source_to_free_rhs(
    g: &mut GraphMut<'_>,
    from: GraphIdx,
    from_i: usize,
    free_rhs: &[GraphIdx],
    rhs_mode: ChainMode,
) -> Result<TopologyChange, FlowGraphError> {
    let mut mutated = TopologyChange::Unchanged;
    if rhs_mode == ChainMode::Chained {
        if let Some(&first_r) = free_rhs.first()
            && let Ok(first_r_i) = usize::try_from(first_r.0)
        {
            g.push_resource_order_edge(from, from_i, first_r, first_r_i)?;
            mutated = TopologyChange::Mutated;
        }
    } else {
        for &r in free_rhs {
            if let Ok(r_i) = usize::try_from(r.0) {
                g.push_resource_order_edge(from, from_i, r, r_i)?;
                mutated = TopologyChange::Mutated;
            }
        }
    }
    Ok(mutated)
}

/// For a large set of ordered sources and a few later targets, compute
/// all reachable targets per vertex in one backwards pass. A backwards
/// edge or a target before a source requires the usual inversion checks.
fn forward_target_masks(g: &GraphMut<'_>, parts: &BipartiteScratch) -> Option<Vec<u64>> {
    let sources = &parts.wired_lhs;
    let targets = &parts.wired_rhs;
    // Keep the full graph walk proportional to this bucket. Free targets
    // have separate chaining rules and use the ordinary traversal.
    if !parts.free_rhs.is_empty()
        || !(2..=64).contains(&targets.len())
        || sources.len().saturating_mul(4)
            < g.arena.node_count().saturating_add(g.arena.edge_count())
        || !sources.is_sorted_by(|a, b| a < b)
        || sources.last()? >= targets.iter().min()?
    {
        return None;
    }
    let mut masks = vec![0u64; g.arena.node_count()];
    for (bit, target) in targets.iter().enumerate() {
        *masks.get_mut(usize::try_from(target.0).ok()?)? |= 1u64 << bit;
    }
    for (i, successors) in g.out_adj.iter().enumerate().rev() {
        let mut reached = 0;
        for &j in successors {
            if j <= i {
                return None;
            }
            reached |= masks.get(j)?;
        }
        *masks.get_mut(i)? |= reached;
    }
    Some(masks)
}

fn connect_source_to_wired_rhs_checked(
    g: &mut GraphMut<'_>,
    from: GraphIdx,
    from_i: usize,
    wired_rhs: &[GraphIdx],
) -> Result<TopologyChange, FlowGraphError> {
    if wired_rhs.is_empty() {
        return Ok(TopologyChange::Unchanged);
    }
    let mut mutated = TopologyChange::Unchanged;
    g.scratch.mark_reachable(g.out_adj, from_i);
    for &wr in wired_rhs {
        if let Ok(wr_i) = usize::try_from(wr.0)
            && !g.scratch.is_marked(wr_i)
        {
            g.push_resource_order_edge(from, from_i, wr, wr_i)?;
            g.scratch.extend_reachable(g.out_adj, wr_i);
            mutated = TopologyChange::Mutated;
        }
    }
    Ok(mutated)
}

fn wire_free_lhs_edges(
    g: &mut GraphMut<'_>,
    parts: &BipartiteScratch,
    lhs_mode: ChainMode,
    rhs_mode: ChainMode,
) -> Result<TopologyChange, FlowGraphError> {
    if parts.free_lhs.is_empty() {
        return Ok(TopologyChange::Unchanged);
    }

    if lhs_mode == ChainMode::Chained {
        let mut mutated = g.chain_vertices(&parts.free_lhs)?;
        if let Some(&hub) = parts.free_lhs.last()
            && let Ok(hub_i) = usize::try_from(hub.0)
        {
            mutated = merge_change(
                mutated,
                connect_source_to_free_rhs(g, hub, hub_i, &parts.free_rhs, rhs_mode)?,
            );
            mutated = merge_change(
                mutated,
                connect_source_to_wired_rhs_checked(g, hub, hub_i, &parts.wired_rhs)?,
            );
        }
        return Ok(mutated);
    }

    let mut mutated = TopologyChange::Unchanged;
    if parts.wired_rhs.is_empty() {
        for &f in &parts.free_lhs {
            if let Ok(f_i) = usize::try_from(f.0) {
                mutated = merge_change(
                    mutated,
                    connect_source_to_free_rhs(g, f, f_i, &parts.free_rhs, rhs_mode)?,
                );
            }
        }
    } else if parts.free_rhs.is_empty() && parts.wired_rhs.len() == 1 {
        if let Some(&wr) = parts.wired_rhs.first()
            && let Ok(wr_i) = usize::try_from(wr.0)
        {
            for &f in &parts.free_lhs {
                if let Ok(f_i) = usize::try_from(f.0) {
                    g.push_resource_order_edge(f, f_i, wr, wr_i)?;
                    mutated = TopologyChange::Mutated;
                }
            }
        }
    } else {
        for &f in &parts.free_lhs {
            if let Ok(f_i) = usize::try_from(f.0) {
                mutated = merge_change(
                    mutated,
                    connect_source_to_free_rhs(g, f, f_i, &parts.free_rhs, rhs_mode)?,
                );
                mutated = merge_change(
                    mutated,
                    connect_source_to_wired_rhs_checked(g, f, f_i, &parts.wired_rhs)?,
                );
            }
        }
    }
    Ok(mutated)
}

fn wire_wired_lhs_edges(
    g: &mut GraphMut<'_>,
    parts: &BipartiteScratch,
    rhs_mode: ChainMode,
    policy: InversionPolicy,
    mut acc: Option<&mut OptimizationAccumulator>,
) -> Result<TopologyChange, FlowGraphError> {
    if parts.wired_lhs.is_empty() {
        return Ok(TopologyChange::Unchanged);
    }
    let mut mutated = TopologyChange::Unchanged;

    if let Some(masks) = forward_target_masks(g, parts) {
        // Later sources cannot reach this source, so adding its outgoing
        // edges can only affect later targets of the same source. Include
        // their descendants immediately, preserving the original edge order.
        for &src in &parts.wired_lhs {
            let Ok(i) = usize::try_from(src.0) else {
                continue;
            };
            let Some(mut reached) = masks.get(i).copied() else {
                continue;
            };
            for (bit, &dst) in parts.wired_rhs.iter().enumerate() {
                if reached & (1u64 << bit) == 0
                    && let Ok(j) = usize::try_from(dst.0)
                    && let Some(&descendants) = masks.get(j)
                {
                    g.push_resource_order_edge(src, i, dst, j)?;
                    reached |= descendants;
                    mutated = TopologyChange::Mutated;
                }
            }
        }
        return Ok(mutated);
    }

    if parts.wired_rhs.is_empty() {
        // Every `r` in `free_rhs` has `in_adj[r].is_empty()` before this bucket and
        // `!reaches_any_target[r]`, so no inversion is possible and no edge from `wired_lhs` to
        // `free_rhs` can already exist.
        for &wl in &parts.wired_lhs {
            if let Ok(wl_i) = usize::try_from(wl.0) {
                mutated = merge_change(
                    mutated,
                    connect_source_to_free_rhs(g, wl, wl_i, &parts.free_rhs, rhs_mode)?,
                );
            }
        }
        return Ok(mutated);
    }

    for &src in &parts.wired_lhs {
        let Ok(src_i) = usize::try_from(src.0) else {
            continue;
        };
        g.scratch.mark_reachable_aux(g.in_adj, src_i);
        g.scratch.mark_reachable(g.out_adj, src_i);

        if rhs_mode == ChainMode::Chained {
            if let Some(&first_r) = parts.free_rhs.first()
                && let Ok(first_r_i) = usize::try_from(first_r.0)
                && !g.scratch.is_marked(first_r_i)
            {
                g.push_resource_order_edge(src, src_i, first_r, first_r_i)?;
                g.scratch.extend_reachable(g.out_adj, first_r_i);
                mutated = TopologyChange::Mutated;
            }
        } else {
            for &r in &parts.free_rhs {
                if let Ok(r_i) = usize::try_from(r.0)
                    && !g.scratch.is_marked(r_i)
                {
                    g.push_resource_order_edge(src, src_i, r, r_i)?;
                    g.scratch.extend_reachable(g.out_adj, r_i);
                    mutated = TopologyChange::Mutated;
                }
            }
        }

        for &dst in &parts.wired_rhs {
            if src == dst {
                continue;
            }
            let Ok(dst_i) = usize::try_from(dst.0) else {
                continue;
            };
            if g.scratch.is_aux_marked(dst_i) {
                emit_inversion_diagnostic(policy, src, dst, acc.as_deref_mut());
                continue;
            }
            if !g.scratch.is_marked(dst_i) {
                g.push_resource_order_edge(src, src_i, dst, dst_i)?;
                g.scratch.extend_reachable(g.out_adj, dst_i);
                mutated = TopologyChange::Mutated;
            }
        }
    }

    Ok(mutated)
}

/// A common prerequisite of the targets can prove every source already
/// precedes every target, without imposing an order among the targets.
fn ordered_through_prerequisite(g: &mut GraphMut<'_>, parts: &BipartiteScratch) -> bool {
    let sources = &parts.wired_lhs;
    let targets = &parts.wired_rhs;
    // Bound the extra walk by the number of pairs the fallback would check.
    if !parts.free_lhs.is_empty()
        || !parts.free_rhs.is_empty()
        || sources.len().saturating_mul(targets.len())
            < g.arena.node_count().saturating_add(g.arena.edge_count())
    {
        return false;
    }

    let Some(&common) = targets
        .first()
        .and_then(|v| usize::try_from(v.0).ok())
        .and_then(|i| g.in_adj.get(i))
        .and_then(|preds| {
            preds.iter().find(|&&p| {
                g.out_adj
                    .get(p)
                    .is_some_and(|out| out.len() >= targets.len())
            })
        })
    else {
        return false;
    };

    // If any target could reach a source it would reach common as well.
    // Exclude this even for cyclic inputs to preserve inversion diagnostics.
    g.scratch.mark_reachable(g.in_adj, common);
    sources
        .iter()
        .all(|v| usize::try_from(v.0).is_ok_and(|i| g.scratch.is_marked(i)))
        && targets.iter().all(|v| {
            usize::try_from(v.0).is_ok_and(|i| {
                !g.scratch.is_marked(i)
                    && g.in_adj.get(i).is_some_and(|preds| preds.contains(&common))
            })
        })
}

fn wire_compressed_bipartite_bucket(
    g: &mut GraphMut<'_>,
    parts: &BipartiteScratch,
    lhs_chaining: LhsChainingMode,
    policy: InversionPolicy,
    acc: Option<&mut OptimizationAccumulator>,
) -> Result<TopologyChange, FlowGraphError> {
    if ordered_through_prerequisite(g, parts) {
        return Ok(TopologyChange::Unchanged);
    }
    let effective_rhs_targets =
        usize::from(!parts.free_rhs.is_empty()).saturating_add(parts.wired_rhs.len());
    let lhs_mode = match lhs_chaining {
        LhsChainingMode::WhenMultipleRhsTargets
            if parts.free_lhs.len() >= 2 && effective_rhs_targets >= 2 =>
        {
            ChainMode::Chained
        }
        LhsChainingMode::AlwaysWhenMultiFree if parts.free_lhs.len() >= 2 => ChainMode::Chained,
        _ => ChainMode::Direct,
    };
    let effective_lhs_sources = if lhs_mode == ChainMode::Chained {
        1usize
    } else {
        parts.free_lhs.len()
    }
    .saturating_add(parts.wired_lhs.len());
    let rhs_mode = if parts.free_rhs.len() >= 2 && effective_lhs_sources >= 2 {
        ChainMode::Chained
    } else {
        ChainMode::Direct
    };

    let reserve_hint = parts
        .free_lhs
        .len()
        .saturating_add(parts.free_rhs.len())
        .saturating_add(parts.wired_lhs.len())
        .saturating_add(parts.wired_rhs.len());
    g.arena.edges_mut().reserve(reserve_hint);

    let mut mutated = if rhs_mode == ChainMode::Chained {
        g.chain_vertices(&parts.free_rhs)?
    } else {
        TopologyChange::Unchanged
    };
    mutated = merge_change(mutated, wire_free_lhs_edges(g, parts, lhs_mode, rhs_mode)?);
    mutated = merge_change(
        mutated,
        wire_wired_lhs_edges(g, parts, rhs_mode, policy, acc)?,
    );
    Ok(mutated)
}

fn mark_lhs_flags(nodes: &[GraphIdx], flags: &mut [u8]) {
    for &idx in nodes {
        if let Ok(i) = usize::try_from(idx.0)
            && let Some(slot) = flags.get_mut(i)
        {
            if (*slot & FLAG_LHS_ONCE) != 0 {
                *slot |= FLAG_LHS_MULTI;
            }
            *slot |= FLAG_LHS_ONCE | FLAG_REACHES_TARGET;
        }
    }
}

/// When every improver has an outgoing edge and every reducer an incoming
/// edge, partitioning cannot find a free vertex to chain. Edges are only
/// added, so this stays true even for accounts sharing actions. Use the
/// same source-major order, limiting each search to the ranks between its
/// endpoints. Keep large groups on the shared reachability walks.
fn wire_small_lending_accounts(
    g: &mut GraphMut<'_>,
    buckets: &[(ProtocolId, Vec<GraphIdx>, Vec<GraphIdx>)],
) -> Result<Option<TopologyChange>, FlowGraphError> {
    // Both lists are sorted and nonempty. Check the whole batch before
    // mutating it. Strict forward order also rules out E5001 inversions.
    if buckets.len() < 2
        || !buckets.iter().all(|(_, lhs, rhs)| {
            lhs.len() <= 4
                && rhs.len() <= 4
                && lhs.last() < rhs.first()
                && lhs.iter().all(|src| {
                    usize::try_from(src.0)
                        .is_ok_and(|i| g.out_adj.get(i).is_some_and(|a| !a.is_empty()))
                })
                && rhs.iter().all(|dst| {
                    usize::try_from(dst.0)
                        .is_ok_and(|i| g.in_adj.get(i).is_some_and(|a| !a.is_empty()))
                })
        })
        || !g.arena.edges().iter().all(|e| e.from < e.to)
    {
        return Ok(None);
    }

    let ranks: Vec<_> = (0..g.arena.node_count()).collect();
    let mut change = TopologyChange::Unchanged;
    for (_, lhs, rhs) in buckets {
        for &src in lhs {
            for &dst in rhs {
                if let (Ok(i), Ok(j)) = (usize::try_from(src.0), usize::try_from(dst.0))
                    && !g
                        .scratch
                        .has_path_bidir_ranked(g.out_adj, g.in_adj, &ranks, i, j)
                {
                    g.push_resource_order_edge(src, i, dst, j)?;
                    change = TopologyChange::Mutated;
                }
            }
        }
    }
    Ok(Some(change))
}

/// When a single withdrawal or borrow has dependencies, classify its
/// relationships to the whole set of deposits and repayments at once.
fn wire_lending_pairs(
    g: &mut GraphMut<'_>,
    lhs_nodes: &[GraphIdx],
    rhs_nodes: &[GraphIdx],
    policy: InversionPolicy,
    acc: &mut OptimizationAccumulator,
) -> Result<TopologyChange, FlowGraphError> {
    if let &[rhs] = rhs_nodes
        && lhs_nodes.len() > 1
        // Bound both traversals by the size of this bucket. A small bucket
        // can otherwise explore a large unrelated part of the graph.
        && lhs_nodes.len().saturating_mul(4) >= g.arena.node_count().saturating_add(g.arena.edge_count())
        && let Ok(rhs_i) = usize::try_from(rhs.0)
        && g.in_adj.get(rhs_i).is_some_and(|preds| !preds.is_empty())
    {
        let mut mutated = TopologyChange::Unchanged;
        // Incoming edges cannot change the target's descendants. Its ancestors
        // grow only by each newly linked source and that source's ancestors.
        // Keep source order, including inversion diagnostics and self skips.
        g.scratch.mark_reachable_aux(g.out_adj, rhs_i);
        g.scratch.mark_reachable(g.in_adj, rhs_i);
        for &lhs in lhs_nodes {
            if lhs == rhs {
                continue;
            }
            let Ok(lhs_i) = usize::try_from(lhs.0) else {
                continue;
            };
            if g.scratch.is_aux_marked(lhs_i) {
                emit_inversion_diagnostic(policy, lhs, rhs, Some(acc));
            } else if !g.scratch.is_marked(lhs_i) {
                g.push_resource_order_edge(lhs, lhs_i, rhs, rhs_i)?;
                g.scratch.extend_reachable(g.in_adj, lhs_i);
                mutated = TopologyChange::Mutated;
            }
        }
        return Ok(mutated);
    }
    wire_bucket_pairwise(g, lhs_nodes, rhs_nodes, policy, Some(acc))
}

fn serialize_lending_health_order(
    arena: &mut FlowDagArena,
    out_adj: &mut [SmallVec<[usize; 4]>],
    in_adj: &mut [SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
    acc: &mut OptimizationAccumulator,
) -> Result<TopologyChange, FlowGraphError> {
    let (improvers, mut reducers) = collect_lending_risk_buckets(arena);
    let mut buckets: Vec<(ProtocolId, Vec<GraphIdx>, Vec<GraphIdx>)> = Vec::new();
    let mut any_compressible = false;

    for (key, mut imp_nodes) in improvers {
        let Some(mut red_nodes) = reducers.remove(&key) else {
            continue;
        };
        imp_nodes.sort_unstable();
        imp_nodes.dedup();
        red_nodes.sort_unstable();
        red_nodes.dedup();
        if imp_nodes.is_empty() || red_nodes.is_empty() {
            continue;
        }
        if imp_nodes.len() >= 2 && red_nodes.len() >= 2 {
            any_compressible = true;
        }
        buckets.push((key.3, imp_nodes, red_nodes));
    }

    if buckets.is_empty() {
        return Ok(TopologyChange::Unchanged);
    }

    let mut g = GraphMut {
        arena,
        out_adj,
        in_adj,
        scratch,
    };
    let mut mutated = TopologyChange::Unchanged;
    if !any_compressible {
        if let Some(change) = g.wire_forward_pairs(|| {
            buckets
                .iter()
                .map(|(_, lhs, rhs)| (lhs.as_slice(), rhs.as_slice()))
        })? {
            return Ok(change);
        }
        for (protocol, imp_nodes, red_nodes) in &buckets {
            mutated = merge_change(
                mutated,
                wire_lending_pairs(
                    &mut g,
                    imp_nodes,
                    red_nodes,
                    InversionPolicy::EmitLendingE5001(*protocol),
                    acc,
                )?,
            );
        }
        return Ok(mutated);
    }

    let n = g.arena.node_count();
    if let Some(change) = wire_small_lending_accounts(&mut g, &buckets)? {
        return Ok(change);
    }
    let mut flags = vec![0u8; n];
    for (idx, vertex) in g.arena.vertices().iter().enumerate() {
        if vertex.is_active()
            && matches!(vertex.payload, FlowNodePayload::Approval { .. })
            && let Some(slot) = flags.get_mut(idx)
        {
            *slot |= FLAG_APPROVAL | FLAG_REACHES_TARGET;
        }
    }
    for (_, imp_nodes, _) in &buckets {
        mark_lhs_flags(imp_nodes, &mut flags);
    }

    // Single O(V + E) reverse multi-source BFS over all Pass 4A improvers AND Pass 4B approvals:
    // every edge added during Pass 4A either leaves an improver (already seeded) or links two
    // `free_red` nodes whose target has `FLAG_REACHES_TARGET == 0`, so this mask stays strictly
    // invariant across all Pass 4A buckets and preserves Pass 4B approval reachability identically.
    propagate_reaches_target(g.in_adj, &mut flags);
    let mut down_bfs = MultiSourceBfs::new();
    let mut parts = BipartiteScratch::new();

    for (protocol, imp_nodes, red_nodes) in &buckets {
        let policy = InversionPolicy::EmitLendingE5001(*protocol);
        if imp_nodes.len() < 2 || red_nodes.len() < 2 {
            mutated = merge_change(
                mutated,
                wire_lending_pairs(&mut g, imp_nodes, red_nodes, policy, acc)?,
            );
            continue;
        }
        down_bfs.mark_from(n, g.out_adj, red_nodes);
        parts.partition(
            &g,
            imp_nodes,
            red_nodes,
            &down_bfs,
            &flags,
            ApprovalFilter::ExcludeApprovals,
        );
        mutated = merge_change(
            mutated,
            wire_compressed_bipartite_bucket(
                &mut g,
                &parts,
                LhsChainingMode::WhenMultipleRhsTargets,
                policy,
                Some(acc),
            )?,
        );
    }

    Ok(mutated)
}

type AllowKey = (u16, Chain, Address, Address, Address);

fn collect_approval_buckets(
    arena: &FlowDagArena,
) -> (
    BTreeMap<AllowKey, Vec<GraphIdx>>,
    BTreeMap<AllowKey, Vec<GraphIdx>>,
) {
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
    (approvals, consumers)
}

/// 4C. Orders ERC-20 `Approve` nodes strictly BEFORE any consumer (`Deposit`, `Swap`, `Repay`,
/// `Bridge`, `Update`) sharing the same `(wave, chain, owner, token, spender)` `Allowance` key.
fn serialize_approvals_before_consumers(
    arena: &mut FlowDagArena,
    out_adj: &mut [SmallVec<[usize; 4]>],
    in_adj: &mut [SmallVec<[usize; 4]>],
    scratch: &mut ReachabilityScratch,
) -> Result<TopologyChange, FlowGraphError> {
    let (approvals, mut consumers) = collect_approval_buckets(arena);
    let mut buckets: Vec<(Vec<GraphIdx>, Vec<GraphIdx>)> = Vec::new();
    let mut any_compressible = false;

    for (key, mut app_list) in approvals {
        let Some(mut cons_list) = consumers.remove(&key) else {
            continue;
        };
        app_list.sort_unstable();
        app_list.dedup();
        cons_list.sort_unstable();
        cons_list.dedup();
        if app_list.is_empty() || cons_list.is_empty() {
            continue;
        }
        if app_list.len() >= 2 && cons_list.len() >= 2 {
            any_compressible = true;
        }
        buckets.push((app_list, cons_list));
    }

    if buckets.is_empty() {
        return Ok(TopologyChange::Unchanged);
    }

    let mut g = GraphMut {
        arena,
        out_adj,
        in_adj,
        scratch,
    };
    let mut mutated = TopologyChange::Unchanged;
    if !any_compressible {
        if let Some(change) = g.wire_forward_pairs(|| {
            buckets
                .iter()
                .map(|(lhs, rhs)| (lhs.as_slice(), rhs.as_slice()))
        })? {
            return Ok(change);
        }
        for (app_list, cons_list) in &buckets {
            mutated = merge_change(
                mutated,
                wire_bucket_pairwise(
                    &mut g,
                    app_list,
                    cons_list,
                    InversionPolicy::SkipInverted,
                    None,
                )?,
            );
        }
        return Ok(mutated);
    }

    let n = g.arena.node_count();
    let mut flags = vec![0u8; n];
    for (app_list, _) in &buckets {
        mark_lhs_flags(app_list, &mut flags);
    }

    // Single O(V + E) reverse multi-source BFS over all Pass 4B approvals (strictly invariant
    // across all Pass 4B buckets because every newly added edge either starts at an approval or
    // links two `free_cons` vertices that cannot reach any approval).
    propagate_reaches_target(g.in_adj, &mut flags);
    let mut down_bfs = MultiSourceBfs::new();
    let mut parts = BipartiteScratch::new();

    for (app_list, cons_list) in &buckets {
        if app_list.len() < 2 || cons_list.len() < 2 {
            mutated = merge_change(
                mutated,
                wire_bucket_pairwise(
                    &mut g,
                    app_list,
                    cons_list,
                    InversionPolicy::SkipInverted,
                    None,
                )?,
            );
            continue;
        }
        down_bfs.mark_from(n, g.out_adj, cons_list);
        parts.partition(
            &g,
            app_list,
            cons_list,
            &down_bfs,
            &flags,
            ApprovalFilter::AllowAny,
        );
        mutated = merge_change(
            mutated,
            wire_compressed_bipartite_bucket(
                &mut g,
                &parts,
                LhsChainingMode::AlwaysWhenMultiFree,
                InversionPolicy::SkipInverted,
                None,
            )?,
        );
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
    out_adj: &mut [SmallVec<[usize; 4]>],
    in_adj: &mut [SmallVec<[usize; 4]>],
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

    // Each completed lane totally orders its writers by the same verified rank.
    // Later lanes only add edges, so any two writers still tagged with the
    // same lane already have a path. Replacing a tag can only lose a shortcut.
    let mut ordered_lane = Vec::new();
    for (lane, mut list) in writers.into_values().enumerate() {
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
                if let Some(&old) = ordered_lane.get(prev_i)
                    && old != usize::MAX
                    && ordered_lane.get(next_i) == Some(&old)
                {
                    continue;
                }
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
        // Two writers cannot certify a transitive path. Ignore malformed
        // lanes too: unranked entries sort last and always use the fallback.
        if list.len() > 2
            && let Some(last) = list.last()
            && let Ok(i) = usize::try_from(last.0)
            && topo_rank.get(i).is_some_and(|&rank| rank != usize::MAX)
        {
            ordered_lane.resize(topo_rank.len(), usize::MAX);
            for idx in list {
                if let Ok(i) = usize::try_from(idx.0)
                    && let Some(slot) = ordered_lane.get_mut(i)
                {
                    *slot = lane;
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

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::address;
    use hpm_domain::{Availability, BatchId, ExecutionTarget, PositionId, Stage};
    use hpm_execution_ir::{CustodyDomain, ResourceAccess};

    use crate::dag::{FlowVertex, MakinaLockStatus, PreAsyncSafetyFlags};
    use crate::planner::FlowPlanner;

    const OWNER: Address = address!("1111111111111111111111111111111111111111");
    const EXECUTOR: Address = address!("3333333333333333333333333333333333333333");
    const ROUTER: Address = address!("4444444444444444444444444444444444444444");
    const ALT_ROUTER: Address = address!("5555555555555555555555555555555555555555");
    const BASE_USDC_ADDR: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const BASE_WETH_ADDR: Address = address!("4200000000000000000000000000000000000006");

    struct XorShift64(u64);

    impl XorShift64 {
        const fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        const fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            if upper <= 1 {
                return 0;
            }
            let Ok(upper_u64) = u64::try_from(upper) else {
                return 0;
            };
            usize::try_from(self.next_u64() % upper_u64).unwrap_or(0)
        }
    }

    fn test_usdc() -> AssetId {
        AssetId::erc20(Chain::Base, BASE_USDC_ADDR)
    }

    fn make_test_vertex(label: String, kind: FlowNodeKind, payload: FlowNodePayload) -> FlowVertex {
        FlowVertex {
            idx: GraphIdx(0),
            label,
            kind,
            chain: Chain::Base,
            position_id: PositionId::new("p").ok(),
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender: OWNER,
            executor: EXECUTOR,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: SmallVec::new(),
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state: NodeStateDto::Ready,
            custody: Some(CustodyDomain {
                chain: Chain::Base,
                owner: OWNER,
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

    /// Inline naive `K_{I,R}` + `K_{A,C}` Pass 4 reference implementation matching pre-compression
    /// `serialization.rs` semantics verbatim.
    fn run_pass4_naive_reference(
        arena: &mut FlowDagArena,
        config: &FlowPlannerConfig,
        acc: &mut OptimizationAccumulator,
    ) -> Result<Vec<GraphIdx>, FlowGraphError> {
        enforce_wallet_balance_reservations(arena, config, acc)?;
        let mut out_adj = arena.build_out_adjacency();
        let mut in_adj = arena.build_in_adjacency();
        let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());

        let (improvers, mut reducers) = collect_lending_risk_buckets(arena);
        let mut g = GraphMut {
            arena,
            out_adj: &mut out_adj,
            in_adj: &mut in_adj,
            scratch: &mut scratch,
        };
        for (key, mut imp_nodes) in improvers {
            let Some(mut red_nodes) = reducers.remove(&key) else {
                continue;
            };
            imp_nodes.sort_unstable();
            imp_nodes.dedup();
            red_nodes.sort_unstable();
            red_nodes.dedup();
            let _ = wire_bucket_by_source(
                &mut g,
                &imp_nodes,
                &red_nodes,
                InversionPolicy::EmitLendingE5001(key.3),
                Some(acc),
            )?;
        }

        let (approvals, mut consumers) = collect_approval_buckets(g.arena);
        for (key, mut app_list) in approvals {
            let Some(mut cons_list) = consumers.remove(&key) else {
                continue;
            };
            app_list.sort_unstable();
            app_list.dedup();
            cons_list.sort_unstable();
            cons_list.dedup();
            let _ = wire_bucket_by_source(
                &mut g,
                &app_list,
                &cons_list,
                InversionPolicy::SkipInverted,
                None,
            )?;
        }

        let topo = arena.topo_order_verified()?;
        let _ = serialize_conflicting_resource_writes(
            arena,
            &topo,
            &mut out_adj,
            &mut in_adj,
            &mut scratch,
        )?;
        arena.deduplicate_edges();
        arena.topo_order_verified()
    }

    fn push_edge_ok(arena: &mut FlowDagArena, from: GraphIdx, to: GraphIdx, kind: DependencyKind) {
        let res = arena.push_edge(FlowGraphEdge {
            from,
            to,
            kind,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        });
        assert!(res.is_ok(), "push_edge({from:?} -> {to:?}) must succeed");
    }

    fn build_random_vertex(
        i: usize,
        rng: &mut XorShift64,
        risk_keys: &[ResourceKey],
        allow_keys: &[ResourceKey],
    ) -> FlowVertex {
        let usdc = test_usdc();
        let role_roll = rng.gen_range(10);
        let (kind, payload) = match role_roll {
            0..=2 => (
                if i.is_multiple_of(2) {
                    FlowNodeKind::Repay
                } else {
                    FlowNodeKind::Deposit
                },
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: usdc,
                    amount: 100,
                },
            ),
            3..=5 => (
                if i.is_multiple_of(2) {
                    FlowNodeKind::Borrow
                } else {
                    FlowNodeKind::Withdraw
                },
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: usdc,
                    amount: 100,
                },
            ),
            6..=7 => (
                FlowNodeKind::Update,
                FlowNodePayload::Approval {
                    token: BASE_USDC_ADDR,
                    spender: ROUTER,
                    amount: 100,
                    requires_zero_reset: false,
                },
            ),
            // Synthetic overlap: lending role with Approval payload to test Pass 4A/4B guard.
            8 => (
                if i.is_multiple_of(2) {
                    FlowNodeKind::Deposit
                } else {
                    FlowNodeKind::Withdraw
                },
                FlowNodePayload::Approval {
                    token: BASE_USDC_ADDR,
                    spender: ROUTER,
                    amount: 50,
                    requires_zero_reset: false,
                },
            ),
            _ => (FlowNodeKind::ConvexSwap, FlowNodePayload::Generic),
        };
        let mut v = make_test_vertex(format!("n_{i}"), kind, payload);
        if rng.gen_range(15) == 0 {
            v.state = NodeStateDto::OptimizedAway;
        }
        let risk_count = rng.gen_range(3);
        for _ in 0..risk_count {
            if let Some(&rk) = risk_keys.get(rng.gen_range(risk_keys.len())) {
                v.resources.push(ResourceAccess {
                    key: rk,
                    mode: AccessMode::Write,
                });
            }
        }
        let allow_count = rng.gen_range(3);
        let is_app = matches!(v.payload, FlowNodePayload::Approval { .. });
        for _ in 0..allow_count {
            if let Some(&ak) = allow_keys.get(rng.gen_range(allow_keys.len())) {
                v.resources.push(ResourceAccess {
                    key: ak,
                    mode: if is_app {
                        AccessMode::Write
                    } else {
                        AccessMode::Read
                    },
                });
            }
        }
        v
    }

    fn build_random_multibucket_dag(rng: &mut XorShift64) -> FlowDagArena {
        let n = 4usize.saturating_add(rng.gen_range(24));
        let risk_keys = [
            ResourceKey::ProtocolRiskAccount {
                chain: Chain::Base,
                owner: OWNER,
                protocol: ProtocolId::AaveV3,
                market: B256::repeat_byte(0x01),
            },
            ResourceKey::ProtocolRiskAccount {
                chain: Chain::Base,
                owner: OWNER,
                protocol: ProtocolId::MorphoBlue,
                market: B256::repeat_byte(0x02),
            },
            ResourceKey::ProtocolRiskAccount {
                chain: Chain::Base,
                owner: OWNER,
                protocol: ProtocolId::MorphoBlue,
                market: B256::repeat_byte(0x03),
            },
        ];
        let allow_keys = [
            ResourceKey::Allowance {
                chain: Chain::Base,
                owner: OWNER,
                token: BASE_USDC_ADDR,
                spender: ROUTER,
            },
            ResourceKey::Allowance {
                chain: Chain::Base,
                owner: OWNER,
                token: BASE_WETH_ADDR,
                spender: ALT_ROUTER,
            },
        ];

        let mut arena = FlowDagArena::with_capacity(n, n.saturating_mul(2));
        for i in 0..n {
            let v = build_random_vertex(i, rng, &risk_keys, &allow_keys);
            assert!(arena.push_vertex(v).is_ok(), "push_vertex must succeed");
        }

        // Build a random permutation so GraphIdx order is uncorrelated with topological order.
        let mut perm: Vec<u32> = (0..n).filter_map(|i| u32::try_from(i).ok()).collect();
        for i in (1..perm.len()).rev() {
            let j = rng.gen_range(i.saturating_add(1));
            perm.swap(i, j);
        }

        let density_pct = match rng.gen_range(5) {
            0 => 0usize,
            1 => 8,
            2 => 20,
            3 => 38,
            _ => 60,
        };
        for a in 0..perm.len() {
            for b in a.saturating_add(1)..perm.len() {
                if rng.gen_range(100) < density_pct
                    && let (Some(&u), Some(&v)) = (perm.get(a), perm.get(b))
                {
                    push_edge_ok(
                        &mut arena,
                        GraphIdx(u),
                        GraphIdx(v),
                        DependencyKind::TokenFlow,
                    );
                }
            }
        }
        arena
    }

    fn diag_multiset(acc: &OptimizationAccumulator) -> Vec<(DiagCode, Severity, String)> {
        let mut out: Vec<(DiagCode, Severity, String)> = acc
            .diagnostics
            .iter()
            .map(|d| (d.code, d.severity, d.message.clone()))
            .collect();
        out.sort();
        out
    }

    fn assert_lending_and_approval_parity(
        seed: usize,
        input: &FlowDagArena,
        opt: &FlowDagArena,
        naive: &FlowDagArena,
    ) {
        let (improvers, mut reducers) = collect_lending_risk_buckets(input);
        for (key, mut imp_nodes) in improvers {
            let Some(mut red_nodes) = reducers.remove(&key) else {
                continue;
            };
            imp_nodes.sort_unstable();
            imp_nodes.dedup();
            red_nodes.sort_unstable();
            red_nodes.dedup();
            for &imp in &imp_nodes {
                for &red in &red_nodes {
                    if imp == red {
                        continue;
                    }
                    assert_eq!(
                        opt.has_path(imp, red),
                        naive.has_path(imp, red),
                        "seed {seed}: lending forward reachability ({imp:?} ->* {red:?}) drifted"
                    );
                    assert_eq!(
                        opt.has_path(red, imp),
                        naive.has_path(red, imp),
                        "seed {seed}: lending reverse reachability ({red:?} ->* {imp:?}) drifted"
                    );
                }
            }
        }

        let (approvals, mut consumers) = collect_approval_buckets(input);
        for (key, mut app_list) in approvals {
            let Some(mut cons_list) = consumers.remove(&key) else {
                continue;
            };
            app_list.sort_unstable();
            app_list.dedup();
            cons_list.sort_unstable();
            cons_list.dedup();
            for &app in &app_list {
                for &cons in &cons_list {
                    if app == cons {
                        continue;
                    }
                    assert_eq!(
                        opt.has_path(app, cons),
                        naive.has_path(app, cons),
                        "seed {seed}: approval forward reachability ({app:?} ->* {cons:?}) drifted"
                    );
                    assert_eq!(
                        opt.has_path(cons, app),
                        naive.has_path(cons, app),
                        "seed {seed}: approval reverse reachability ({cons:?} ->* {app:?}) drifted"
                    );
                }
            }
        }
    }

    #[test]
    fn pass4_randomized_multibucket_differential_equivalence() {
        let cfg = FlowPlannerConfig::new(test_usdc());
        let mut rng = XorShift64::new(0x5EED_4A4B_C0DE_0001);
        let mut total_e5001_checked: usize = 0;

        for seed in 0usize..750 {
            let input = build_random_multibucket_dag(&mut rng);
            let mut arena_opt = input.clone();
            let mut arena_naive = input.clone();
            let mut acc_opt = OptimizationAccumulator::default();
            let mut acc_naive = OptimizationAccumulator::default();

            let opt_res = run_pass4_serialization(&mut arena_opt, &cfg, &mut acc_opt);
            let naive_res = run_pass4_naive_reference(&mut arena_naive, &cfg, &mut acc_naive);

            assert_eq!(
                opt_res.is_ok(),
                naive_res.is_ok(),
                "seed {seed}: acyclicity parity violated (opt={opt_res:?}, naive={naive_res:?})"
            );
            assert!(
                opt_res.is_ok(),
                "seed {seed}: valid DAG must remain acyclic after Pass 4 compression"
            );

            let opt_diags = diag_multiset(&acc_opt);
            let naive_diags = diag_multiset(&acc_naive);
            total_e5001_checked = total_e5001_checked.saturating_add(
                opt_diags
                    .iter()
                    .filter(|(c, _, _)| *c == DiagCode::E5001)
                    .count(),
            );
            assert_eq!(
                opt_diags, naive_diags,
                "seed {seed}: E5001 diagnostic multiset drifted vs naive reference"
            );

            assert_lending_and_approval_parity(seed, &input, &arena_opt, &arena_naive);

            // Spot-check full FlowPlanner::plan determinism (identical PlanId across runs).
            if seed.is_multiple_of(50) {
                let planner = FlowPlanner::new(cfg.clone());
                let p1 = planner.plan(input.clone(), Vec::new());
                let p2 = planner.plan(input, Vec::new());
                assert!(
                    p1.is_ok() && p2.is_ok(),
                    "seed {seed}: full plan must succeed"
                );
                if let (Ok(o1), Ok(o2)) = (p1, p2) {
                    assert_eq!(
                        o1.response.plan_id, o2.response.plan_id,
                        "seed {seed}: PlanId must be strictly deterministic across repeated runs"
                    );
                }
            }
        }

        assert!(
            total_e5001_checked > 50,
            "differential fuzz suite must exercise many E5001 inversions (got {total_e5001_checked})"
        );
    }

    #[test]
    fn pass4_connected_target_reuses_ancestors_and_detects_inversions() {
        let mut arena = FlowDagArena::new();
        let nodes = [0, 1, 2, 3, 4, 5, 6].map(GraphIdx);
        let [first, deep, parent, child, target, inverted, other] = nodes;
        for idx in nodes {
            let kind = if idx == target {
                FlowNodeKind::Withdraw
            } else {
                FlowNodeKind::Deposit
            };
            let v = make_test_vertex(format!("n_{}", idx.0), kind, FlowNodePayload::Generic);
            assert_eq!(arena.push_vertex(v), Ok(idx), "dense vertex IDs");
        }
        push_edge_ok(&mut arena, first, deep, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, deep, target, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, parent, child, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, target, inverted, DependencyKind::TokenFlow);

        let mut expected = arena.clone();
        // Linking child also orders parent. The other source still needs its own edge.
        push_edge_ok(&mut expected, child, target, DependencyKind::ResourceOrder);
        push_edge_ok(&mut expected, other, target, DependencyKind::ResourceOrder);
        let mut acc = OptimizationAccumulator::default();
        let mut g = GraphMut {
            out_adj: &mut arena.build_out_adjacency(),
            in_adj: &mut arena.build_in_adjacency(),
            scratch: &mut ReachabilityScratch::with_nodes(arena.node_count()),
            arena: &mut arena,
        };
        let change = wire_lending_pairs(
            &mut g,
            &[first, child, parent, target, inverted, other],
            &[target],
            InversionPolicy::EmitLendingE5001(ProtocolId::AaveV3),
            &mut acc,
        );
        assert_eq!(change, Ok(TopologyChange::Mutated), "report added edges");
        assert_eq!(
            arena.edges(),
            expected.edges(),
            "exact edges before deduplication"
        );
        assert!(
            matches!(acc.diagnostics.as_slice(), [d] if d.code == DiagCode::E5001 && d.severity == Severity::Error),
            "only the inverted dependency emits E5001"
        );
    }

    #[test]
    fn pass4_pairwise_repeated_last_target() {
        let mut arena = FlowDagArena::new();
        let nodes = [0, 1, 2, 3, 4].map(GraphIdx);
        let [source, first, indirect, other, inverted] = nodes;
        for idx in nodes {
            let kind = if idx == source {
                FlowNodeKind::Deposit
            } else {
                FlowNodeKind::Borrow
            };
            let v = make_test_vertex(format!("n_{}", idx.0), kind, FlowNodePayload::Generic);
            assert_eq!(arena.push_vertex(v), Ok(idx), "expected dense vertex IDs");
        }
        push_edge_ok(&mut arena, first, indirect, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, inverted, source, DependencyKind::TokenFlow);

        // The first occurrence must mark both itself and its descendant before the repeat.
        let mut expected = arena.clone();
        push_edge_ok(&mut expected, source, first, DependencyKind::ResourceOrder);
        push_edge_ok(&mut expected, source, other, DependencyKind::ResourceOrder);

        let mut acc = OptimizationAccumulator::default();
        let mut g = GraphMut {
            out_adj: &mut arena.build_out_adjacency(),
            in_adj: &mut arena.build_in_adjacency(),
            scratch: &mut ReachabilityScratch::with_nodes(arena.node_count()),
            arena: &mut arena,
        };
        let change = wire_bucket_pairwise(
            &mut g,
            &[source],
            &[first, indirect, inverted, other, first],
            InversionPolicy::EmitLendingE5001(ProtocolId::AaveV3),
            Some(&mut acc),
        );
        assert_eq!(change, Ok(TopologyChange::Mutated), "must report new edges");
        assert_eq!(
            arena.edges(),
            expected.edges(),
            "exact edges before deduplication"
        );
        assert!(
            matches!(
                acc.diagnostics.as_slice(),
                [d] if d.code == DiagCode::E5001 && d.severity == Severity::Error
            ),
            "only the inverted dependency should emit E5001"
        );
    }

    #[test]
    fn pass4_single_sink_preserves_insertion_order_before_deduplication() {
        let mut arena = FlowDagArena::new();
        let nodes = [0, 1, 2, 3, 4, 5, 6].map(GraphIdx);
        let [first, later, ancestor, middle, existing, separate, sink] = nodes;
        for idx in nodes {
            let v = make_test_vertex(
                format!("n_{}", idx.0),
                FlowNodeKind::Update,
                FlowNodePayload::Generic,
            );
            assert_eq!(arena.push_vertex(v), Ok(idx), "expected dense vertex IDs");
        }
        for (from, to) in [
            (first, later),
            (ancestor, middle),
            (middle, first),
            (existing, sink),
        ] {
            push_edge_ok(&mut arena, from, to, DependencyKind::TokenFlow);
        }

        // The first edge must stay even though a later insertion makes it redundant.
        // Conversely, the ancestor already reaches the sink by the time it is considered.
        let mut expected = arena.clone();
        for from in [first, later, separate] {
            push_edge_ok(&mut expected, from, sink, DependencyKind::ResourceOrder);
        }
        let mut g = GraphMut {
            out_adj: &mut arena.build_out_adjacency(),
            in_adj: &mut arena.build_in_adjacency(),
            scratch: &mut ReachabilityScratch::with_nodes(arena.node_count()),
            arena: &mut arena,
        };
        let mut acc = OptimizationAccumulator::default();
        let change = wire_bucket_pairwise(
            &mut g,
            &[first, later, ancestor, existing, separate, sink, first],
            &[sink],
            InversionPolicy::EmitLendingE5001(ProtocolId::AaveV3),
            Some(&mut acc),
        );
        assert_eq!(change, Ok(TopologyChange::Mutated), "must report new edges");
        assert_eq!(g.arena.edges(), expected.edges(), "exact edge order");
        assert_eq!(g.out_adj, expected.build_out_adjacency(), "outgoing edges");
        assert_eq!(g.in_adj, expected.build_in_adjacency(), "incoming edges");
        assert!(acc.diagnostics.is_empty(), "self-pairs are not inversions");
    }

    #[test]
    fn pass4_single_sink_and_fallback_match_per_source_traversal() {
        let cfg = FlowPlannerConfig::new(test_usdc());
        let mut input = FlowDagArena::new();
        // Two waves, each with 256 independent deposits and its own borrow.
        for i in 0..514 {
            let kind = if i == 256 || i == 513 {
                FlowNodeKind::Borrow
            } else {
                FlowNodeKind::Deposit
            };
            let mut vertex = make_test_vertex(
                format!("loan_{i}"),
                kind,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 100,
                },
            );
            vertex.wave = u16::from(i > 256);
            assert_eq!(input.push_vertex(vertex), Ok(GraphIdx(i)), "vertex {i}");
        }
        for (case, edges) in [
            ("disconnected", &[][..]),
            (
                "both directions",
                &[(0, 1), (1, 2), (4, 3), (3, 2), (5, 256)],
            ),
            ("deep predecessor", &[(0, 1), (1, 256)]),
            ("outgoing borrow", &[(256, 0), (0, 1)]),
            ("cyclic sources", &[(0, 1), (1, 0)]),
            // The first bucket adds 0 -> 256. The second must see 257 -> 0 -> 256 -> 513.
            ("across waves", &[(257, 0), (256, 513)]),
        ] {
            let mut actual = input.clone();
            for &(from, to) in edges {
                push_edge_ok(
                    &mut actual,
                    GraphIdx(from),
                    GraphIdx(to),
                    DependencyKind::TokenFlow,
                );
            }
            let mut expected = actual.clone();
            let mut acc = OptimizationAccumulator::default();
            let mut reference = OptimizationAccumulator::default();
            assert_eq!(
                run_pass4_serialization(&mut actual, &cfg, &mut acc),
                run_pass4_naive_reference(&mut expected, &cfg, &mut reference),
                "{case}: topology or error"
            );
            assert_eq!(actual, expected, "{case}: complete arena");
            assert_eq!(acc, reference, "{case}: diagnostics and accumulator");
        }
    }

    #[test]
    fn pass4_compression_preserves_exact_1xr_and_ix1_edges() {
        let cfg = FlowPlannerConfig::new(test_usdc());
        let risk_key = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
        };

        for (n_imp, n_red) in [(1usize, 8usize), (8usize, 1usize)] {
            let mut arena = FlowDagArena::new();
            for i in 0..n_imp {
                let mut v = make_test_vertex(
                    format!("imp_{i}"),
                    FlowNodeKind::Repay,
                    FlowNodePayload::LendingAction {
                        protocol: ProtocolId::AaveV3,
                        market: B256::ZERO,
                        asset: test_usdc(),
                        amount: 100,
                    },
                );
                v.resources.push(ResourceAccess {
                    key: risk_key,
                    mode: AccessMode::Write,
                });
                let _ = arena.push_vertex(v);
            }
            for j in 0..n_red {
                let mut v = make_test_vertex(
                    format!("red_{j}"),
                    FlowNodeKind::Borrow,
                    FlowNodePayload::LendingAction {
                        protocol: ProtocolId::AaveV3,
                        market: B256::ZERO,
                        asset: test_usdc(),
                        amount: 50,
                    },
                );
                v.resources.push(ResourceAccess {
                    key: risk_key,
                    mode: AccessMode::Write,
                });
                let _ = arena.push_vertex(v);
            }

            let mut arena_naive = arena.clone();
            let mut acc_opt = OptimizationAccumulator::default();
            let mut acc_naive = OptimizationAccumulator::default();
            assert!(
                run_pass4_serialization(&mut arena, &cfg, &mut acc_opt).is_ok(),
                "compressed 1xR/Ix1 must succeed"
            );
            assert!(
                run_pass4_naive_reference(&mut arena_naive, &cfg, &mut acc_naive).is_ok(),
                "naive 1xR/Ix1 must succeed"
            );
            assert_eq!(
                arena.edges(),
                arena_naive.edges(),
                "1xR and Ix1 buckets must emit byte-exact identical edges to naive"
            );
        }
    }

    #[test]
    fn forward_pairs_see_new_paths_and_reject_backward_edges() {
        let mut arena = FlowDagArena::new();
        for i in 0..6 {
            let vertex = make_test_vertex(
                format!("n_{i}"),
                FlowNodeKind::Update,
                FlowNodePayload::Generic,
            );
            assert_eq!(arena.push_vertex(vertex), Ok(GraphIdx(i)));
        }
        let [
            outer_src,
            inner_src,
            direct_src,
            direct_dst,
            inner_dst,
            outer_dst,
        ] = [0, 1, 2, 3, 4, 5].map(GraphIdx);
        push_edge_ok(&mut arena, outer_src, inner_src, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, inner_dst, outer_dst, DependencyKind::TokenFlow);
        push_edge_ok(
            &mut arena,
            direct_src,
            direct_dst,
            DependencyKind::TokenFlow,
        );

        let mut g = GraphMut {
            out_adj: &mut arena.build_out_adjacency(),
            in_adj: &mut arena.build_in_adjacency(),
            scratch: &mut ReachabilityScratch::with_nodes(arena.node_count()),
            arena: &mut arena,
        };
        let pairs = [
            ([inner_src], [inner_dst]),
            ([outer_src], [outer_dst]),
            ([direct_src], [direct_dst]),
        ];
        let pairs = || {
            pairs
                .iter()
                .map(|(src, dst)| (src.as_slice(), dst.as_slice()))
        };
        // Adding the inner edge makes the outer pair redundant. The direct edge already exists.
        assert_eq!(
            g.wire_forward_pairs(pairs),
            Ok(Some(TopologyChange::Mutated))
        );
        assert_eq!(g.arena.edge_count(), 4);
        assert!(g.arena.edges().last().is_some_and(|edge| {
            edge.from == inner_src
                && edge.to == inner_dst
                && edge.kind == DependencyKind::ResourceOrder
        }));
        assert_eq!(
            g.wire_forward_pairs(pairs),
            Ok(Some(TopologyChange::Unchanged))
        );

        let reversed = [([inner_dst], [inner_src]), ([outer_src], [outer_dst])];
        assert_eq!(
            g.wire_forward_pairs(|| reversed
                .iter()
                .map(|(src, dst)| (src.as_slice(), dst.as_slice()))),
            Ok(None)
        );
        // A backward edge elsewhere also rules out the identity ranking.
        g.push_resource_order_edge(direct_dst, 3, inner_src, 1)
            .expect("backward edge");
        assert_eq!(g.wire_forward_pairs(pairs), Ok(None));
    }

    #[test]
    fn pass4_compression_lending_linear_edge_bounds_and_plan_id_determinism() {
        let cfg = FlowPlannerConfig::new(test_usdc());
        let risk_key = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
        };

        // Lending K_{50,50} -> 99 edges (vs 2,500 naive)
        let mut lend = FlowDagArena::new();
        for i in 0..50usize {
            let mut v = make_test_vertex(
                format!("rep_{i}"),
                FlowNodeKind::Repay,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 100,
                },
            );
            v.resources.push(ResourceAccess {
                key: risk_key,
                mode: AccessMode::Write,
            });
            let _ = lend.push_vertex(v);
        }
        for j in 0..50usize {
            let mut v = make_test_vertex(
                format!("bor_{j}"),
                FlowNodeKind::Borrow,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 50,
                },
            );
            v.resources.push(ResourceAccess {
                key: risk_key,
                mode: AccessMode::Write,
            });
            let _ = lend.push_vertex(v);
        }
        let planner = FlowPlanner::new(cfg);
        let p1 = planner.plan(lend.clone(), Vec::new());
        let p2 = planner.plan(lend, Vec::new());
        assert!(
            p1.is_ok() && p2.is_ok(),
            "K_{{50,50}} planning must succeed"
        );
        if let (Ok(o1), Ok(o2)) = (p1, p2) {
            assert_eq!(
                o1.arena.edge_count(),
                99,
                "K_{{50,50}} lending compression must emit exactly 99 edges"
            );
            assert_eq!(
                o1.response.plan_id, o2.response.plan_id,
                "K_{{50,50}} PlanId must be deterministic across repeated runs"
            );
            assert!(
                o1.arena.has_path(GraphIdx(0), GraphIdx(99)),
                "first improver must transitively reach last reducer"
            );
            assert!(
                o1.arena.has_path(GraphIdx(49), GraphIdx(50)),
                "last improver must transitively reach first reducer"
            );
        }
    }

    #[test]
    fn pass4_forward_targets_preserve_exact_edges_and_reject_inversions() {
        let mut arena = FlowDagArena::new();
        let nodes = [0, 1, 2, 3, 4, 5, 6, 7].map(GraphIdx);
        let [
            left_head,
            left_tail,
            right_head,
            right_mid,
            right_tail,
            first,
            second,
            third,
        ] = nodes;
        for idx in nodes {
            let kind = if idx < first {
                FlowNodeKind::Deposit
            } else {
                FlowNodeKind::Withdraw
            };
            let vertex = make_test_vertex(format!("n_{}", idx.0), kind, FlowNodePayload::Generic);
            assert_eq!(arena.push_vertex(vertex), Ok(idx), "dense vertex IDs");
        }
        push_edge_ok(&mut arena, left_head, left_tail, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, left_tail, first, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, first, third, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, right_head, right_mid, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, right_mid, right_tail, DependencyKind::TokenFlow);
        push_edge_ok(&mut arena, right_tail, second, DependencyKind::TokenFlow);

        let mut expected = arena.clone();
        // Reaching first also covers third, including after a new insertion.
        for (src, dst) in [
            (left_head, second),
            (left_tail, second),
            (right_head, first),
            (right_mid, first),
            (right_tail, first),
        ] {
            push_edge_ok(&mut expected, src, dst, DependencyKind::ResourceOrder);
        }
        let mut g = GraphMut {
            out_adj: &mut arena.build_out_adjacency(),
            in_adj: &mut arena.build_in_adjacency(),
            scratch: &mut ReachabilityScratch::with_nodes(arena.node_count()),
            arena: &mut arena,
        };
        let mut parts = BipartiteScratch::new();
        parts
            .wired_lhs
            .extend([left_head, left_tail, right_head, right_mid, right_tail]);
        parts.wired_rhs.extend([first, second, third]);
        assert!(
            forward_target_masks(&g, &parts).is_some(),
            "use forward reachability"
        );
        let change = wire_wired_lhs_edges(
            &mut g,
            &parts,
            ChainMode::Direct,
            InversionPolicy::SkipInverted,
            None,
        );
        assert_eq!(change, Ok(TopologyChange::Mutated), "report added edges");
        assert_eq!(
            g.arena.edges(),
            expected.edges(),
            "exact edges before deduplication"
        );

        assert!(
            forward_target_masks(&g, &parts).is_some(),
            "forward after insertion"
        );
        assert_eq!(
            g.push_resource_order_edge(third, 7, left_head, 0),
            Ok(()),
            "insert a back edge"
        );
        assert!(
            forward_target_masks(&g, &parts).is_none(),
            "back edges need inversion checks"
        );
    }

    #[test]
    fn pass4_compression_approvals_linear_edge_bounds() {
        let cfg = FlowPlannerConfig::new(test_usdc());
        let allow_key = ResourceKey::Allowance {
            chain: Chain::Base,
            owner: OWNER,
            token: BASE_USDC_ADDR,
            spender: ROUTER,
        };

        // Approvals K_{20,50} -> 69 edges total including Pass 4D (vs 1,019 naive)
        let mut appr = FlowDagArena::new();
        for i in 0..20usize {
            let mut v = make_test_vertex(
                format!("app_{i}"),
                FlowNodeKind::Update,
                FlowNodePayload::Approval {
                    token: BASE_USDC_ADDR,
                    spender: ROUTER,
                    amount: 100,
                    requires_zero_reset: false,
                },
            );
            v.resources.push(ResourceAccess {
                key: allow_key,
                mode: AccessMode::Write,
            });
            let _ = appr.push_vertex(v);
        }
        for j in 0..50usize {
            let mut v = make_test_vertex(
                format!("cons_{j}"),
                FlowNodeKind::Deposit,
                FlowNodePayload::Generic,
            );
            v.resources.push(ResourceAccess {
                key: allow_key,
                mode: AccessMode::Read,
            });
            let _ = appr.push_vertex(v);
        }
        let mut acc = OptimizationAccumulator::default();
        assert!(
            run_pass4_serialization(&mut appr, &cfg, &mut acc).is_ok(),
            "K_{{20,50}} approvals Pass 4 must succeed"
        );
        assert_eq!(
            appr.edge_count(),
            69,
            "K_{{20,50}} approvals + Pass 4D must emit exactly 69 edges"
        );
        assert!(
            appr.has_path(GraphIdx(0), GraphIdx(69)),
            "first approval must transitively reach last consumer"
        );
    }

    #[test]
    fn pass4_shared_prerequisite_keeps_missing_edges_and_inversions() {
        let cfg = FlowPlannerConfig::new(test_usdc());
        for inverted in [false, true] {
            let mut arena = FlowDagArena::new();
            for i in 0..=16 {
                let kind = match i {
                    0..8 => FlowNodeKind::Deposit,
                    8 => FlowNodeKind::Update,
                    _ => FlowNodeKind::Borrow,
                };
                let v = make_test_vertex(
                    format!("step_{i}"),
                    kind,
                    FlowNodePayload::LendingAction {
                        protocol: ProtocolId::AaveV3,
                        market: B256::ZERO,
                        asset: test_usdc(),
                        amount: 1,
                    },
                );
                assert!(arena.push_vertex(v).is_ok());
            }
            for i in 0..8 {
                let edge = if inverted && i == 7 { (9, 7) } else { (i, 8) };
                push_edge_ok(
                    &mut arena,
                    GraphIdx(edge.0),
                    GraphIdx(edge.1),
                    DependencyKind::RuntimeBinding,
                );
                push_edge_ok(
                    &mut arena,
                    GraphIdx(8),
                    GraphIdx(i + 9),
                    DependencyKind::RuntimeBinding,
                );
            }
            // In the inverted case only the first borrow precedes the final deposit.
            // The final deposit must still be ordered before each of the other seven borrows.
            let mut acc = OptimizationAccumulator::default();
            assert!(run_pass4_serialization(&mut arena, &cfg, &mut acc).is_ok());
            assert_eq!(arena.edge_count(), if inverted { 23 } else { 16 });
            assert_eq!(acc.diagnostics.len(), usize::from(inverted));
            if inverted {
                assert_eq!(
                    acc.diagnostics.first().map(|d| d.code),
                    Some(DiagCode::E5001)
                );
                assert!(arena.has_path(GraphIdx(7), GraphIdx(16)));
            }
        }
    }

    #[test]
    fn pass4_compression_shared_read_both_sides_stays_linear() {
        let cfg = FlowPlannerConfig::new(test_usdc());
        let risk_key = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
        };
        let mut arena = FlowDagArena::new();
        let read_res = arena.push_vertex(make_test_vertex(
            "snap_read".to_owned(),
            FlowNodeKind::OffchainRead,
            FlowNodePayload::Generic,
        ));
        assert!(read_res.is_ok(), "push read vertex must succeed");
        let Ok(read_idx) = read_res else {
            return;
        };

        for i in 0..40usize {
            let mut v = make_test_vertex(
                format!("imp_{i}"),
                FlowNodeKind::Deposit,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 100,
                },
            );
            v.resources.push(ResourceAccess {
                key: risk_key,
                mode: AccessMode::Write,
            });
            if let Ok(idx) = arena.push_vertex(v) {
                push_edge_ok(&mut arena, read_idx, idx, DependencyKind::SnapshotGuard);
            }
        }
        for j in 0..40usize {
            let mut v = make_test_vertex(
                format!("red_{j}"),
                FlowNodeKind::Withdraw,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 50,
                },
            );
            v.resources.push(ResourceAccess {
                key: risk_key,
                mode: AccessMode::Write,
            });
            if let Ok(idx) = arena.push_vertex(v) {
                push_edge_ok(&mut arena, read_idx, idx, DependencyKind::SnapshotGuard);
            }
        }

        let mut acc = OptimizationAccumulator::default();
        assert!(
            run_pass4_serialization(&mut arena, &cfg, &mut acc).is_ok(),
            "shared-read K_{{40,40}} Pass 4 must succeed"
        );
        // 80 initial SnapshotGuard edges + 39 free_imp chain + 40 hub -> wired_red = 159 (vs 1,680).
        assert_eq!(
            arena.edge_count(),
            159,
            "shared-read K_{{40,40}} must stay O(I+R) via free_imp hub compression"
        );
        assert!(
            arena.has_path(GraphIdx(1), GraphIdx(80)),
            "first improver must transitively reach last wired reducer"
        );
    }

    #[test]
    fn parallel_lending_accounts_add_cross_edges_and_preserve_inversions() {
        let [
            repay0,
            repay1,
            borrow0,
            borrow1,
            repay2,
            repay3,
            borrow2,
            borrow3,
        ] = [0, 1, 2, 3, 4, 5, 6, 7].map(GraphIdx);
        let protocol = ProtocolId::MorphoBlue;
        let buckets = [
            (protocol, vec![repay0, repay1], vec![borrow0, borrow1]),
            (protocol, vec![repay2, repay3], vec![borrow2, borrow3]),
        ];
        for (wired, inverted) in [(true, false), (false, false), (true, true)] {
            let mut arena = FlowDagArena::new();
            for (market, (_, lhs, rhs)) in [1, 2].into_iter().zip(&buckets) {
                for (kind, nodes) in [(FlowNodeKind::Repay, lhs), (FlowNodeKind::Borrow, rhs)] {
                    for &node in nodes {
                        let vertex = make_test_vertex(
                            format!("n_{}", node.0),
                            kind,
                            FlowNodePayload::LendingAction {
                                protocol,
                                market: B256::repeat_byte(market),
                                asset: test_usdc(),
                                amount: 1,
                            },
                        );
                        assert_eq!(arena.push_vertex(vertex), Ok(node));
                    }
                }
            }
            // Both cross edges are missing in the first account. In the
            // second, adding repay2 -> borrow2 must also cover borrow3.
            let sink = GraphIdx(8);
            let vertex = make_test_vertex(
                "sink".to_owned(),
                FlowNodeKind::Update,
                FlowNodePayload::Generic,
            );
            assert_eq!(arena.push_vertex(vertex), Ok(sink));
            for (from, to) in [
                (repay0, borrow0),
                (repay1, borrow1),
                (borrow0, repay2),
                (borrow1, repay3),
                (repay3, borrow2),
                (borrow2, borrow3),
            ] {
                push_edge_ok(&mut arena, from, to, DependencyKind::TokenFlow);
            }
            if wired {
                push_edge_ok(&mut arena, repay2, sink, DependencyKind::TokenFlow);
            }
            if inverted {
                push_edge_ok(&mut arena, borrow2, repay2, DependencyKind::TokenFlow);
            }

            let mut probe = arena.clone();
            let mut graph = GraphMut {
                out_adj: &mut probe.build_out_adjacency(),
                in_adj: &mut probe.build_in_adjacency(),
                scratch: &mut ReachabilityScratch::with_nodes(probe.node_count()),
                arena: &mut probe,
            };
            let result = wire_small_lending_accounts(&mut graph, &buckets);
            if wired && !inverted {
                assert_eq!(result, Ok(Some(TopologyChange::Mutated)));
            } else {
                assert_eq!(result, Ok(None));
                assert_eq!(probe, arena, "fall back before changing the first account");
            }
            let mut acc = OptimizationAccumulator::default();
            let cfg = FlowPlannerConfig::new(test_usdc());
            assert!(run_pass4_serialization(&mut arena, &cfg, &mut acc).is_ok());
            if wired && !inverted {
                assert_eq!(probe, arena);
                let added: Vec<_> = arena
                    .edges()
                    .iter()
                    .filter(|edge| edge.kind == DependencyKind::ResourceOrder)
                    .map(|edge| (edge.from, edge.to))
                    .collect();
                assert_eq!(
                    added,
                    [(repay0, borrow1), (repay1, borrow0), (repay2, borrow2)]
                );
            }
            assert_eq!(
                acc.diagnostics
                    .iter()
                    .filter(|d| d.code == DiagCode::E5001)
                    .count(),
                usize::from(inverted)
            );
        }
    }

    #[test]
    fn pass4_compression_reducer_reaching_approval_preserves_pass4b_order() {
        // Regression test: `r1 -> approval_a` exists while `r0` consumes `approval_a`.
        // Pass 4A must NOT chain `r0 -> r1` (which would create `r0 -> r1 -> approval_a` and
        // cause Pass 4B to skip ordering `approval_a -> r0`).
        let cfg = FlowPlannerConfig::new(test_usdc());
        let risk_key = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
        };
        let allow_key = ResourceKey::Allowance {
            chain: Chain::Base,
            owner: OWNER,
            token: BASE_USDC_ADDR,
            spender: ROUTER,
        };
        let mut arena = FlowDagArena::new();
        for lbl in ["i0", "i1"] {
            let mut v = make_test_vertex(
                lbl.to_owned(),
                FlowNodeKind::Deposit,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 100,
                },
            );
            v.resources.push(ResourceAccess {
                key: risk_key,
                mode: AccessMode::Write,
            });
            let _ = arena.push_vertex(v);
        }
        let mut r0_v = make_test_vertex(
            "r0".to_owned(),
            FlowNodeKind::Withdraw,
            FlowNodePayload::LendingAction {
                protocol: ProtocolId::AaveV3,
                market: B256::ZERO,
                asset: test_usdc(),
                amount: 50,
            },
        );
        r0_v.resources.push(ResourceAccess {
            key: risk_key,
            mode: AccessMode::Write,
        });
        r0_v.resources.push(ResourceAccess {
            key: allow_key,
            mode: AccessMode::Read,
        });
        let r0 = arena.push_vertex(r0_v);

        let mut r1_v = make_test_vertex(
            "r1".to_owned(),
            FlowNodeKind::Withdraw,
            FlowNodePayload::LendingAction {
                protocol: ProtocolId::AaveV3,
                market: B256::ZERO,
                asset: test_usdc(),
                amount: 50,
            },
        );
        r1_v.resources.push(ResourceAccess {
            key: risk_key,
            mode: AccessMode::Write,
        });
        let r1 = arena.push_vertex(r1_v);

        let mut app_v = make_test_vertex(
            "app_a".to_owned(),
            FlowNodeKind::Update,
            FlowNodePayload::Approval {
                token: BASE_USDC_ADDR,
                spender: ROUTER,
                amount: 50,
                requires_zero_reset: false,
            },
        );
        app_v.resources.push(ResourceAccess {
            key: allow_key,
            mode: AccessMode::Write,
        });
        let app_a = arena.push_vertex(app_v);

        if let (Ok(r0_idx), Ok(r1_idx), Ok(app_idx)) = (r0, r1, app_a) {
            push_edge_ok(&mut arena, r1_idx, app_idx, DependencyKind::TokenFlow);
            let mut acc = OptimizationAccumulator::default();
            assert!(
                run_pass4_serialization(&mut arena, &cfg, &mut acc).is_ok(),
                "Pass 4A + Pass 4B must remain acyclic"
            );
            assert!(
                arena.has_path(app_idx, r0_idx),
                "approval_a MUST still precede consumer r0"
            );
            assert!(
                !arena.has_path(r0_idx, app_idx),
                "r0 MUST NOT reach approval_a via spurious Pass 4A reducer chain"
            );
        }
    }

    #[test]
    fn pass4_compression_multi_bucket_improver_avoids_spurious_e5001() {
        // Regression test: `x -> i0` where `x` is a reducer in B2 and `i1` is an improver in BOTH
        // B1 and B2, while B1 has wired reducers. Chaining `i0 -> i1` in B1 would create
        // `x -> i0 -> i1` and emit a spurious E5001(x, i1) in B2.
        let cfg = FlowPlannerConfig::new(test_usdc());
        let key_b1 = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::MorphoBlue,
            market: B256::repeat_byte(0x11),
        };
        let key_b2 = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::MorphoBlue,
            market: B256::repeat_byte(0x22),
        };

        let mut arena = FlowDagArena::new();
        let mut push_with_keys = |lbl: &str, kind: FlowNodeKind, keys: &[ResourceKey]| {
            let mut v = make_test_vertex(lbl.to_owned(), kind, FlowNodePayload::Generic);
            for &key in keys {
                v.resources.push(ResourceAccess {
                    key,
                    mode: AccessMode::Write,
                });
            }
            arena.push_vertex(v)
        };
        let read_idx = push_with_keys("read", FlowNodeKind::OffchainRead, &[]);
        let x_idx = push_with_keys("x_b2_red", FlowNodeKind::Borrow, &[key_b2]);
        let i0_idx = push_with_keys("i0_b1", FlowNodeKind::Repay, &[key_b1]);
        let i1_idx = push_with_keys("i1_b1_b2", FlowNodeKind::Repay, &[key_b1, key_b2]);
        let red_first_idx = push_with_keys("r_b1_a", FlowNodeKind::Withdraw, &[key_b1]);
        let red_second_idx = push_with_keys("r_b1_b", FlowNodeKind::Withdraw, &[key_b1]);

        if let (Ok(r), Ok(x), Ok(i0), Ok(i1), Ok(first_red), Ok(second_red)) = (
            read_idx,
            x_idx,
            i0_idx,
            i1_idx,
            red_first_idx,
            red_second_idx,
        ) {
            push_edge_ok(&mut arena, x, i0, DependencyKind::TokenFlow);
            push_edge_ok(&mut arena, r, first_red, DependencyKind::SnapshotGuard);
            push_edge_ok(&mut arena, r, second_red, DependencyKind::SnapshotGuard);

            let mut arena_naive = arena.clone();
            let mut acc_opt = OptimizationAccumulator::default();
            let mut acc_naive = OptimizationAccumulator::default();
            assert!(
                run_pass4_serialization(&mut arena, &cfg, &mut acc_opt).is_ok(),
                "compressed multi-bucket DAG must succeed"
            );
            assert!(
                run_pass4_naive_reference(&mut arena_naive, &cfg, &mut acc_naive).is_ok(),
                "naive multi-bucket DAG must succeed"
            );
            assert_eq!(
                diag_multiset(&acc_opt),
                diag_multiset(&acc_naive),
                "multi-bucket improver must never trigger spurious E5001"
            );
            assert!(
                acc_opt.diagnostics.is_empty(),
                "zero E5001 diagnostics expected on non-inverted multi-bucket DAG"
            );
            assert!(
                arena.has_path(i1, x),
                "B2 improver i1 must order before B2 reducer x"
            );
        }
    }

    #[test]
    fn pass4_compression_transitive_chained_e5001_matches_naive() {
        // Inside one bucket with both free and wired nodes: `r2 -> i1` and `r1 -> i2` (i1 < i2).
        // Naive adds `i1 -> r1`, creating transitive `r2 -> i1 -> r1 -> i2` and emitting 3 E5001
        // diagnostics: `(r2, i1)`, `(r1, i2)`, and `(r2, i2)`. Compressed must match verbatim.
        let cfg = FlowPlannerConfig::new(test_usdc());
        let risk_key = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
        };
        let mut arena = FlowDagArena::new();
        let mut push_node = |lbl: &str, kind: FlowNodeKind| {
            let mut v = make_test_vertex(lbl.to_owned(), kind, FlowNodePayload::Generic);
            v.resources.push(ResourceAccess {
                key: risk_key,
                mode: AccessMode::Write,
            });
            arena.push_vertex(v)
        };
        let i1 = push_node("i1", FlowNodeKind::Repay);
        let i2 = push_node("i2", FlowNodeKind::Repay);
        let _f1 = push_node("f_imp_1", FlowNodeKind::Deposit);
        let _f2 = push_node("f_imp_2", FlowNodeKind::Deposit);
        let r1 = push_node("r1", FlowNodeKind::Borrow);
        let r2 = push_node("r2", FlowNodeKind::Borrow);
        let _g1 = push_node("f_red_1", FlowNodeKind::Withdraw);
        let _g2 = push_node("f_red_2", FlowNodeKind::Withdraw);

        if let (Ok(i1_idx), Ok(i2_idx), Ok(r1_idx), Ok(r2_idx)) = (i1, i2, r1, r2) {
            push_edge_ok(&mut arena, r2_idx, i1_idx, DependencyKind::TokenFlow);
            push_edge_ok(&mut arena, r1_idx, i2_idx, DependencyKind::TokenFlow);

            let mut arena_naive = arena.clone();
            let mut acc_opt = OptimizationAccumulator::default();
            let mut acc_naive = OptimizationAccumulator::default();
            assert!(
                run_pass4_serialization(&mut arena, &cfg, &mut acc_opt).is_ok(),
                "compressed diamond inversion DAG must remain acyclic"
            );
            assert!(
                run_pass4_naive_reference(&mut arena_naive, &cfg, &mut acc_naive).is_ok(),
                "naive diamond inversion DAG must remain acyclic"
            );
            assert_eq!(
                diag_multiset(&acc_opt),
                diag_multiset(&acc_naive),
                "transitive chained E5001 multiset must match naive verbatim"
            );
            assert_eq!(
                acc_opt.diagnostics.len(),
                3,
                "expected exactly 3 E5001 diagnostics: (r2,i1), (r1,i2), and transitive (r2,i2)"
            );
        }
    }

    /// Computes the exact full `N x N` transitive closure (strict reachability matrix:
    /// `tc[u * n + v] == true` iff there is a non-empty directed path `u ->+ v`) via
    /// Floyd-Warshall in `O(N^3)`.
    fn transitive_closure_matrix(arena: &FlowDagArena) -> Vec<bool> {
        let n = arena.node_count();
        let mut tc = vec![false; n.saturating_mul(n)];
        for edge in arena.edges() {
            if let (Ok(u), Ok(v)) = (usize::try_from(edge.from.0), usize::try_from(edge.to.0))
                && u < n
                && v < n
                && let Some(cell) = tc.get_mut(u.saturating_mul(n).saturating_add(v))
            {
                *cell = true;
            }
        }
        for k in 0..n {
            for i in 0..n {
                let i_reaches_k = tc
                    .get(i.saturating_mul(n).saturating_add(k))
                    .copied()
                    .unwrap_or(false);
                if !i_reaches_k {
                    continue;
                }
                for j in 0..n {
                    let k_reaches_j = tc
                        .get(k.saturating_mul(n).saturating_add(j))
                        .copied()
                        .unwrap_or(false);
                    if k_reaches_j
                        && let Some(cell) = tc.get_mut(i.saturating_mul(n).saturating_add(j))
                    {
                        *cell = true;
                    }
                }
            }
        }
        tc
    }

    fn run_pass4_ab_compressed(
        arena: &mut FlowDagArena,
        acc: &mut OptimizationAccumulator,
    ) -> Result<Vec<GraphIdx>, FlowGraphError> {
        let mut out_adj = arena.build_out_adjacency();
        let mut in_adj = arena.build_in_adjacency();
        let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());
        let _ =
            serialize_lending_health_order(arena, &mut out_adj, &mut in_adj, &mut scratch, acc)?;
        let _ =
            serialize_approvals_before_consumers(arena, &mut out_adj, &mut in_adj, &mut scratch)?;
        arena.deduplicate_edges();
        arena.topo_order_verified()
    }

    fn run_pass4_ab_naive(
        arena: &mut FlowDagArena,
        acc: &mut OptimizationAccumulator,
    ) -> Result<Vec<GraphIdx>, FlowGraphError> {
        let mut out_adj = arena.build_out_adjacency();
        let mut in_adj = arena.build_in_adjacency();
        let mut scratch = ReachabilityScratch::with_nodes(arena.node_count());

        let (improvers, mut reducers) = collect_lending_risk_buckets(arena);
        let mut g = GraphMut {
            arena,
            out_adj: &mut out_adj,
            in_adj: &mut in_adj,
            scratch: &mut scratch,
        };
        for (key, mut imp_nodes) in improvers {
            let Some(mut red_nodes) = reducers.remove(&key) else {
                continue;
            };
            imp_nodes.sort_unstable();
            imp_nodes.dedup();
            red_nodes.sort_unstable();
            red_nodes.dedup();
            let _ = wire_bucket_by_source(
                &mut g,
                &imp_nodes,
                &red_nodes,
                InversionPolicy::EmitLendingE5001(key.3),
                Some(acc),
            )?;
        }

        let (approvals, mut consumers) = collect_approval_buckets(g.arena);
        for (key, mut app_list) in approvals {
            let Some(mut cons_list) = consumers.remove(&key) else {
                continue;
            };
            app_list.sort_unstable();
            app_list.dedup();
            cons_list.sort_unstable();
            cons_list.dedup();
            let _ = wire_bucket_by_source(
                &mut g,
                &app_list,
                &cons_list,
                InversionPolicy::SkipInverted,
                None,
            )?;
        }

        arena.deduplicate_edges();
        arena.topo_order_verified()
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TcParityMode {
        Containment,
        ExactFullMatrix,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DiamondWiring {
        FreePeers,
        AllWired,
    }

    fn assert_full_tc_matrix_parity(
        label: &str,
        input: &FlowDagArena,
        cfg: &FlowPlannerConfig,
        parity_mode: TcParityMode,
    ) {
        let n = input.node_count();

        // 1. Compare Pass 4A + 4B exact N x N transitive closure matrices.
        let mut opt_ab = input.clone();
        let mut naive_ab = input.clone();
        let mut acc_opt_ab = OptimizationAccumulator::default();
        let mut acc_naive_ab = OptimizationAccumulator::default();

        let opt_ab_topo = run_pass4_ab_compressed(&mut opt_ab, &mut acc_opt_ab);
        let naive_ab_topo = run_pass4_ab_naive(&mut naive_ab, &mut acc_naive_ab);
        assert_eq!(
            opt_ab_topo.is_ok(),
            naive_ab_topo.is_ok(),
            "{label}: Pass 4A/4B acyclicity parity violated"
        );
        assert!(
            opt_ab_topo.is_ok(),
            "{label}: compressed DAG formed spurious cycle"
        );
        assert_eq!(
            diag_multiset(&acc_opt_ab),
            diag_multiset(&acc_naive_ab),
            "{label}: Pass 4A/4B E5001 diagnostic multiset diverged"
        );

        let tc_opt = transitive_closure_matrix(&opt_ab);
        let tc_naive = transitive_closure_matrix(&naive_ab);
        for u in 0..n {
            // Strictly acyclic: zero self-reachability on the diagonal.
            assert!(
                !tc_opt
                    .get(u.saturating_mul(n).saturating_add(u))
                    .copied()
                    .unwrap_or(true),
                "{label}: compressed DAG has cycle through vertex {u}"
            );
            for v in 0..n {
                let naive_uv = tc_naive
                    .get(u.saturating_mul(n).saturating_add(v))
                    .copied()
                    .unwrap_or(false);
                let opt_uv = tc_opt
                    .get(u.saturating_mul(n).saturating_add(v))
                    .copied()
                    .unwrap_or(false);
                let opt_vu = tc_opt
                    .get(v.saturating_mul(n).saturating_add(u))
                    .copied()
                    .unwrap_or(false);
                // ZERO missing ordering constraints across the entire N x N transitive closure.
                assert!(
                    !naive_uv || opt_uv,
                    "{label}: MISSING ordering constraint ({u} ->* {v}) present in naive TC but absent in compressed TC"
                );
                // ZERO reversed ordering constraints.
                assert!(
                    !(naive_uv && opt_vu),
                    "{label}: REVERSED ordering constraint ({u} ->* {v} in naive, {v} ->* {u} in compressed)"
                );
                if parity_mode == TcParityMode::ExactFullMatrix {
                    assert_eq!(
                        opt_uv, naive_uv,
                        "{label}: exact N x N TC mismatch at ({u}, {v})"
                    );
                }
            }
        }
        assert_lending_and_approval_parity(0, input, &opt_ab, &naive_ab);
        assert_topo_satisfies_naive_edges(label, n, opt_ab_topo.ok().as_deref(), &naive_ab);
        assert_full_pass4_preserves_naive_tc(label, input, cfg, &tc_naive);
    }

    fn assert_topo_satisfies_naive_edges(
        label: &str,
        n: usize,
        topo: Option<&[GraphIdx]>,
        naive_ab: &FlowDagArena,
    ) {
        let Some(topo) = topo else {
            return;
        };
        let mut rank = vec![usize::MAX; n];
        for (pos, idx) in topo.iter().enumerate() {
            if let Ok(i) = usize::try_from(idx.0)
                && let Some(slot) = rank.get_mut(i)
            {
                *slot = pos;
            }
        }
        for edge in naive_ab.edges() {
            if let (Ok(u), Ok(v)) = (usize::try_from(edge.from.0), usize::try_from(edge.to.0)) {
                let ru = rank.get(u).copied().unwrap_or(usize::MAX);
                let rv = rank.get(v).copied().unwrap_or(usize::MAX);
                assert!(
                    ru < rv,
                    "{label}: compressed topo order violates naive edge ({u} -> {v}) with ranks ({ru}, {rv})"
                );
            }
        }
    }

    fn assert_full_pass4_preserves_naive_tc(
        label: &str,
        input: &FlowDagArena,
        cfg: &FlowPlannerConfig,
        tc_naive_ab: &[bool],
    ) {
        let n = input.node_count();
        let mut opt_full = input.clone();
        let mut naive_full = input.clone();
        let mut acc_opt_full = OptimizationAccumulator::default();
        let mut acc_naive_full = OptimizationAccumulator::default();
        let opt_full_res = run_pass4_serialization(&mut opt_full, cfg, &mut acc_opt_full);
        let naive_full_res = run_pass4_naive_reference(&mut naive_full, cfg, &mut acc_naive_full);
        assert_eq!(
            opt_full_res.is_ok(),
            naive_full_res.is_ok(),
            "{label}: full Pass 4 acyclicity parity violated"
        );
        assert!(opt_full_res.is_ok(), "{label}: full Pass 4 formed cycle");
        assert_eq!(
            diag_multiset(&acc_opt_full),
            diag_multiset(&acc_naive_full),
            "{label}: full Pass 4 diagnostics diverged"
        );
        let tc_opt_full = transitive_closure_matrix(&opt_full);
        for u in 0..n {
            for v in 0..n {
                let naive_uv = tc_naive_ab
                    .get(u.saturating_mul(n).saturating_add(v))
                    .copied()
                    .unwrap_or(false);
                let full_uv = tc_opt_full
                    .get(u.saturating_mul(n).saturating_add(v))
                    .copied()
                    .unwrap_or(false);
                assert!(
                    !naive_uv || full_uv,
                    "{label}: full Pass 4 dropped Pass 4A/4B constraint ({u} ->* {v})"
                );
            }
        }
    }

    fn build_diamond_graph(wiring: DiamondWiring) -> FlowDagArena {
        let wired_all = wiring == DiamondWiring::AllWired;
        let risk_a = ResourceKey::ProtocolRiskAccount {
            chain: Chain::Base,
            owner: OWNER,
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
        };
        let allow_a = ResourceKey::Allowance {
            chain: Chain::Base,
            owner: OWNER,
            token: BASE_USDC_ADDR,
            spender: ROUTER,
        };
        let mut arena = FlowDagArena::new();
        let root = arena
            .push_vertex(make_test_vertex(
                "root".to_owned(),
                FlowNodeKind::OffchainRead,
                FlowNodePayload::Generic,
            ))
            .expect("push root");
        let sink = arena
            .push_vertex(make_test_vertex(
                "sink".to_owned(),
                FlowNodeKind::ConvexSwap,
                FlowNodePayload::Generic,
            ))
            .expect("push sink");

        for i in 0..4usize {
            let mut app = make_test_vertex(
                format!("app_{i}"),
                FlowNodeKind::Update,
                FlowNodePayload::Approval {
                    token: BASE_USDC_ADDR,
                    spender: ROUTER,
                    amount: 100,
                    requires_zero_reset: false,
                },
            );
            app.resources.push(ResourceAccess {
                key: allow_a,
                mode: AccessMode::Write,
            });
            let app_idx = arena.push_vertex(app).expect("push app");
            push_edge_ok(&mut arena, root, app_idx, DependencyKind::SnapshotGuard);
            if wired_all {
                push_edge_ok(&mut arena, app_idx, sink, DependencyKind::TokenFlow);
            }

            let mut imp = make_test_vertex(
                format!("imp_{i}"),
                FlowNodeKind::Deposit,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 100,
                },
            );
            imp.resources.push(ResourceAccess {
                key: risk_a,
                mode: AccessMode::Write,
            });
            imp.resources.push(ResourceAccess {
                key: allow_a,
                mode: AccessMode::Read,
            });
            let imp_idx = arena.push_vertex(imp).expect("push imp");
            if wired_all {
                push_edge_ok(&mut arena, root, imp_idx, DependencyKind::SnapshotGuard);
                push_edge_ok(&mut arena, imp_idx, sink, DependencyKind::TokenFlow);
            }

            let mut red = make_test_vertex(
                format!("red_{i}"),
                FlowNodeKind::Borrow,
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset: test_usdc(),
                    amount: 50,
                },
            );
            red.resources.push(ResourceAccess {
                key: risk_a,
                mode: AccessMode::Write,
            });
            let red_idx = arena.push_vertex(red).expect("push red");
            push_edge_ok(&mut arena, red_idx, sink, DependencyKind::TokenFlow);
            if wired_all {
                push_edge_ok(&mut arena, root, red_idx, DependencyKind::SnapshotGuard);
            }
        }
        arena
    }

    fn build_cycle_adjacent_graph(rng: &mut XorShift64) -> FlowDagArena {
        // Near-cycle graph: Hamiltonian spine in reversed GraphIdx order with interleaved
        // reducers, improvers, approvals, and consumers so a single misdirected edge creates a
        // cycle.
        let risk_keys = [
            ResourceKey::ProtocolRiskAccount {
                chain: Chain::Base,
                owner: OWNER,
                protocol: ProtocolId::AaveV3,
                market: B256::ZERO,
            },
            ResourceKey::ProtocolRiskAccount {
                chain: Chain::Base,
                owner: OWNER,
                protocol: ProtocolId::MorphoBlue,
                market: B256::repeat_byte(0xAA),
            },
        ];
        let allow_keys = [
            ResourceKey::Allowance {
                chain: Chain::Base,
                owner: OWNER,
                token: BASE_USDC_ADDR,
                spender: ROUTER,
            },
            ResourceKey::Allowance {
                chain: Chain::Base,
                owner: OWNER,
                token: BASE_WETH_ADDR,
                spender: ALT_ROUTER,
            },
        ];
        let n = 16usize;
        let mut arena = FlowDagArena::with_capacity(n, n.saturating_mul(3));
        for i in 0..n {
            let v = build_random_vertex(i, rng, &risk_keys, &allow_keys);
            let _ = arena.push_vertex(v).expect("push vertex");
        }
        // Build a nearly complete spine in reverse GraphIdx order (15 -> 14 -> ... -> 0) skipping
        // a few spine links so compression still fires alongside cycle-adjacent chains.
        let mut order: Vec<u32> = (0..n).rev().filter_map(|i| u32::try_from(i).ok()).collect();
        for i in (1..order.len()).rev() {
            if rng.gen_range(4) == 0 {
                let j = rng.gen_range(i.saturating_add(1));
                order.swap(i, j);
            }
        }
        for pair in order.windows(2) {
            if let [u, v] = *pair
                && rng.gen_range(5) != 0
            {
                push_edge_ok(
                    &mut arena,
                    GraphIdx(u),
                    GraphIdx(v),
                    DependencyKind::TokenFlow,
                );
            }
        }
        for a in 0..order.len() {
            for b in a.saturating_add(2)..order.len() {
                if rng.gen_range(100) < 25
                    && let (Some(&u), Some(&v)) = (order.get(a), order.get(b))
                {
                    push_edge_ok(
                        &mut arena,
                        GraphIdx(u),
                        GraphIdx(v),
                        DependencyKind::SnapshotGuard,
                    );
                }
            }
        }
        arena
    }

    fn build_multichain_multiwave_graph(rng: &mut XorShift64) -> FlowDagArena {
        const CHAINS: [Chain; 4] = Chain::ALL;
        let mut arena = FlowDagArena::new();
        let n = 24usize;
        for i in 0..n {
            let chain = CHAINS.get(i % CHAINS.len()).copied().unwrap_or(Chain::Base);
            let wave = u16::try_from((i / 8) % 3).unwrap_or(0);
            let risk_key = ResourceKey::ProtocolRiskAccount {
                chain,
                owner: OWNER,
                protocol: if i.is_multiple_of(3) {
                    ProtocolId::MorphoBlue
                } else {
                    ProtocolId::AaveV3
                },
                market: if i.is_multiple_of(3) {
                    B256::repeat_byte(0x07)
                } else {
                    B256::ZERO
                },
            };
            let allow_key = ResourceKey::Allowance {
                chain,
                owner: OWNER,
                token: BASE_USDC_ADDR,
                spender: ROUTER,
            };
            let nonce_key = ResourceKey::NonceDomain {
                chain,
                sender: OWNER,
            };
            let mut v = build_random_vertex(i, rng, &[risk_key], &[allow_key]);
            v.chain = chain;
            v.wave = wave;
            if rng.gen_range(3) == 0 {
                v.resources.push(ResourceAccess {
                    key: nonce_key,
                    mode: AccessMode::Write,
                });
            }
            let _ = arena.push_vertex(v).expect("push multichain vertex");
        }
        // Cross-chain bridge dependencies strictly flowing from lower wave/index to higher.
        for u in 0..n {
            for v in u.saturating_add(1)..n {
                if rng.gen_range(100) < 18
                    && let (Ok(u32_u), Ok(u32_v)) = (u32::try_from(u), u32::try_from(v))
                {
                    push_edge_ok(
                        &mut arena,
                        GraphIdx(u32_u),
                        GraphIdx(u32_v),
                        DependencyKind::AsyncBridgeArrival,
                    );
                }
            }
        }
        arena
    }

    #[test]
    fn pass4_full_reachability_matrix_parity_across_dense_sparse_diamond_cycle_adjacent_and_multichain()
     {
        let cfg = FlowPlannerConfig::new(test_usdc());
        let mut rng = XorShift64::new(0x7100_FEED_FACE_CAFE);

        // 1. Diamond graphs: wired diamond requires 100% exact N x N TC equality; free diamond
        //    verifies full N x N containment (zero missing constraints) + exact bipartite TC.
        assert_full_tc_matrix_parity(
            "wired_diamond",
            &build_diamond_graph(DiamondWiring::AllWired),
            &cfg,
            TcParityMode::ExactFullMatrix,
        );
        assert_full_tc_matrix_parity(
            "free_diamond",
            &build_diamond_graph(DiamondWiring::FreePeers),
            &cfg,
            TcParityMode::Containment,
        );

        // 2. 120 sparse & dense multi-bucket graphs verifying exact full N x N TC containment.
        for i in 0..120usize {
            let dag = build_random_multibucket_dag(&mut rng);
            let label = format!("sparse_dense_{i}");
            assert_full_tc_matrix_parity(&label, &dag, &cfg, TcParityMode::Containment);
        }

        // 3. 120 cycle-adjacent adversarial near-cycle graphs.
        for i in 0..120usize {
            let dag = build_cycle_adjacent_graph(&mut rng);
            let label = format!("cycle_adjacent_{i}");
            assert_full_tc_matrix_parity(&label, &dag, &cfg, TcParityMode::Containment);
        }

        // 4. 100 multi-chain (Ethereum/Base/Optimism/Arbitrum), multi-wave, cross-chain bridge +
        //    NonceDomain graphs.
        for i in 0..100usize {
            let dag = build_multichain_multiwave_graph(&mut rng);
            let label = format!("multichain_multiwave_{i}");
            assert_full_tc_matrix_parity(&label, &dag, &cfg, TcParityMode::Containment);
        }
    }
}

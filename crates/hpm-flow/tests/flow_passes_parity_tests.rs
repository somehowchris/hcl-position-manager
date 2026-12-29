//! Differential bit-exact BLAKE3 `PlanId` parity tests for Passes 1, 2, and 3.
//!
//! Compares the optimized linear/amortized implementations of Pass 1 (`pooling`), Pass 2
//! (`netting`), Pass 3 (`swap_merge`), and full `FlowPlanner::plan()` directly against
//! independent brute-force reference oracles across:
//! - Pass 2 `netting`: `200x200` blocked & mixed graphs, transitive cycle guards, multi-chain &
//!   same-chain buckets, `FC-06` `VaultShare` / `RewardCheckpointed` / `RequiresOnchainCheckpoint`;
//! - Pass 1 `pooling`: `k=200` chained writes (forward & reverse numbering), partial merges,
//!   diamond DAGs, cross-group cycles (`A1 -> B1, B2 -> A2`), Mainnet USDT zero-reset approvals,
//!   and gauge claim pooling;
//! - Pass 3 `swap_merge`: `g=200` disjoint & dependent chained swap groups, intra-group and
//!   cross-group cycle guards, cross-level merges triggering cascading level propagation, and
//!   multi-edge deduplication order;
//! - Full `FlowPlanner::plan()` BLAKE3 `PlanId` parity across 250-position multi-chain fixtures,
//!   combined stress graphs, and deterministic pseudo-random multi-pass DAGs.

use std::borrow::Cow;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, Availability, BatchId, Chain, DependencyKind, DiagCode,
    Diagnostic, ExecutionDag, ExecutionTarget, FlowNodeKind, GraphIdx, NettedFlowRecord,
    NodeStateDto, PlanId, PositionId, ProgramId, ProtocolId, Severity, SnapshotId, Stage,
    TokenAmountDto,
};
use hpm_execution_ir::{AccessMode, CustodyDomain, ResourceAccess, ResourceKey};
use hpm_flow::passes::cross_chain::run_pass5_cross_chain;
use hpm_flow::passes::netting::{run_pass2_netting, validate_rewrite_witness_against_nodes};
use hpm_flow::passes::pooling::run_pass1_pooling;
use hpm_flow::passes::serialization::run_pass4_serialization;
use hpm_flow::passes::swap_merge::{compute_strongest_child_aggregate_floor, run_pass3_swap_merge};
use hpm_flow::{
    AmountResolution, CheckpointInvarianceProof, CheckpointSensitivity,
    DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI, EntitlementClass, FlowDagArena, FlowDirection,
    FlowGraphEdge, FlowGraphError, FlowNodePayload, FlowPlanner, FlowPlannerConfig, FlowVertex,
    IntermediateYieldRequirement, MAINNET_USDT_ADDRESS, MakinaLockStatus, OptimizationAccumulator,
    PinnedVaultRate, PreAsyncSafetyFlags, RewriteWitness, SwapConsolidation, SwapGroupFeeDelta,
    SwapGroupQuote, SwapMergePolicy, SwapQuoteProvenance, compute_plan_id,
};
use hpm_kernel::{
    Rounding, apply_bps_u128, checked_mul_div_u128, net_opposing_flows, pro_rata_allocate_u128,
    verify_flow_rewrite,
};
use smallvec::{SmallVec, smallvec};

const OWNER: Address = address!("1111111111111111111111111111111111111111");
const ALT_OWNER: Address = address!("2222222222222222222222222222222222222222");
const EXECUTOR: Address = address!("3333333333333333333333333333333333333333");
const ROUTER: Address = address!("4444444444444444444444444444444444444444");
const GAUGE: Address = address!("5555555555555555555555555555555555555555");
const VAULT: Address = address!("6666666666666666666666666666666666666666");
const BASE_USDC_ADDR: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const BASE_WETH_ADDR: Address = address!("4200000000000000000000000000000000000006");
const MAINNET_WETH_ADDR: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const ARB_USDC_ADDR: Address = address!("af88d065e77c8cC2239327C5EDb3A432268e5831");

const TEST_PROGRAM_ID: ProgramId = ProgramId(B256::repeat_byte(0x5A));
const GAS_SAVED_PER_APPROVAL: u64 = 26_000;
const GAS_SAVED_PER_CLAIM: u64 = 65_000;
const GAS_SAVED_PER_NETTED_PAIR: u64 = 95_000;
const CONSERVATIVE_PER_LEG_GAS_OVERHEAD: u64 = 65_000;

struct Lcg {
    state: u64,
}

impl Lcg {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.state
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let Ok(bound_u64) = u64::try_from(bound) else {
            return 0;
        };
        let val = (self.next_u64() >> 16) % bound_u64;
        usize::try_from(val).unwrap_or(0)
    }
}

fn addr_from_u32(v: u32) -> Address {
    let mut bytes = [0u8; 20];
    if let Some(slot) = bytes.first_mut() {
        *slot = 0xCC;
    }
    let be = v.to_be_bytes();
    for (offset, byte) in be.iter().enumerate() {
        if let Some(dst) = bytes.get_mut(16usize.saturating_add(offset)) {
            *dst = *byte;
        }
    }
    Address::from(bytes)
}

fn make_vertex(
    label: String,
    kind: FlowNodeKind,
    chain: Chain,
    pos_id: Option<PositionId>,
    sender: Address,
    safety: PreAsyncSafetyFlags,
    payload: FlowNodePayload,
) -> FlowVertex {
    let is_read = kind == FlowNodeKind::OffchainRead;
    FlowVertex {
        idx: GraphIdx(0),
        label,
        kind,
        chain,
        position_id: pos_id,
        pool_id: None,
        target: ExecutionTarget::Weiroll,
        sender,
        executor: EXECUTOR,
        wave: 0,
        batch_id: None,
        bundle_id: None,
        produced_boundary: None,
        required_boundaries: smallvec![],
        stage: if is_read {
            Stage::Snapshot
        } else {
            Stage::Transaction
        },
        availability: if is_read {
            Availability::Snapshot(SnapshotId(B256::repeat_byte(0x01)))
        } else {
            Availability::InTx(BatchId(0))
        },
        state: NodeStateDto::Ready,
        custody: Some(CustodyDomain {
            chain,
            owner: OWNER,
            scope_tag: "treasury".to_owned(),
        }),
        resources: smallvec![],
        entitlements: smallvec![],
        token_in: smallvec![],
        token_out: smallvec![],
        min_amount_out: None,
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: safety,
        payload,
        source_span: None,
    }
}

fn make_swap_vertex(label: &str, asset_in: AssetId, asset_out: AssetId) -> FlowVertex {
    make_vertex(
        label.to_owned(),
        FlowNodeKind::ConvexSwap,
        Chain::Base,
        PositionId::new(label).ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::SwapLeg {
            asset_in,
            asset_out,
            amount_in: 500,
            expected_out: 495,
            min_amount_out: 490,
            exact_min_amount_out: None,
            max_slippage_bps: 30,
            isolated_gas_units: 140_000,
        },
    )
}

fn make_generic_write(label: String, chain: Chain) -> FlowVertex {
    make_vertex(
        label,
        FlowNodeKind::Deposit,
        chain,
        None,
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::Generic,
    )
}

fn push_edge(
    arena: &mut FlowDagArena,
    from: GraphIdx,
    to: GraphIdx,
    kind: DependencyKind,
) -> Result<(), FlowGraphError> {
    arena.push_edge(FlowGraphEdge {
        from,
        to,
        kind,
        asset: None,
        amount_raw: None,
        base_value_raw: None,
    })
}

fn add_random_dag_edges(
    arena: &mut FlowDagArena,
    nodes: &[GraphIdx],
    rng: &mut Lcg,
    kind: DependencyKind,
) -> Result<(), FlowGraphError> {
    let n = nodes.len();
    let mut perm: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let j = rng.next_usize(i.saturating_add(1));
        perm.swap(i, j);
    }
    for _ in 0..n.saturating_mul(2) {
        let a = rng.next_usize(n);
        let b = rng.next_usize(n);
        if a == b {
            continue;
        }
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };
        if let (Some(&u_pos), Some(&v_pos)) = (perm.get(lo), perm.get(hi))
            && let (Some(&u), Some(&v)) = (nodes.get(u_pos), nodes.get(v_pos))
        {
            push_edge(arena, u, v, kind)?;
        }
    }
    arena.deduplicate_edges();
    Ok(())
}

// ============================================================================
// Independent Brute-Force Reference Oracles (Pre-Optimization Semantics)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RefAvailKey {
    Const,
    Snapshot(B256),
    InTx(u32),
    AfterReceipt(u32),
}

impl From<Availability> for RefAvailKey {
    fn from(value: Availability) -> Self {
        match value {
            Availability::Const => Self::Const,
            Availability::Snapshot(id) => Self::Snapshot(id.0),
            Availability::InTx(batch) => Self::InTx(batch.0),
            Availability::AfterReceipt(boundary) => Self::AfterReceipt(boundary.0),
        }
    }
}

fn ref_custody_key(v: &FlowVertex) -> (Address, &str) {
    v.custody
        .as_ref()
        .map_or((v.sender, ""), |c| (c.owner, c.scope_tag.as_str()))
}

fn for_each_set_bit(words: &[u64], mut f: impl FnMut(usize)) {
    for (w_idx, &word) in words.iter().enumerate() {
        let mut rem = word;
        let base = w_idx.saturating_mul(64);
        while rem != 0 {
            let tz = usize::try_from(rem.trailing_zeros()).unwrap_or(0);
            f(base.saturating_add(tz));
            rem &= rem - 1;
        }
    }
}

/// Independent textbook dual bitset transitive-closure oracle for verifying `hpm-flow` passes.
///
/// Maintains both the exact reflexive-transitive reachability matrix `fwd[u][v] <=> u ->* v` and
/// its transpose `rev[v][u] <=> u ->* v` in flat `u64` words (distinct from production
/// `hpm-flow`'s `ReachabilityScratch` and incremental level structures). Dual bitsets give O(1)
/// reachability queries and sparse ancestor/descendant-only updates with zero `O(V)` row scans.
struct RefReachability {
    n: usize,
    words: usize,
    fwd: Vec<u64>,
    rev: Vec<u64>,
    scratch_a: Vec<u64>,
    scratch_b: Vec<u64>,
    active_words: Vec<usize>,
}

impl RefReachability {
    fn from_dag(n: usize, topo: &[GraphIdx], out_adj: &[SmallVec<[usize; 4]>]) -> Self {
        let words = n.div_ceil(64).max(1);
        let mut fwd = vec![0u64; n.saturating_mul(words)];
        for &node in topo.iter().rev() {
            let Ok(u) = usize::try_from(node.0) else {
                continue;
            };
            if u >= n {
                continue;
            }
            let u_off = u.saturating_mul(words);
            if let Some(word) = fwd.get_mut(u_off.saturating_add(u >> 6)) {
                *word |= 1u64 << (u & 63);
            }
            if let Some(nbrs) = out_adj.get(u) {
                for &v in nbrs {
                    if v >= n || v == u {
                        continue;
                    }
                    let v_off = v.saturating_mul(words);
                    for w in 0..words {
                        let v_word = fwd.get(v_off.saturating_add(w)).copied().unwrap_or(0);
                        if let Some(dst) = fwd.get_mut(u_off.saturating_add(w)) {
                            *dst |= v_word;
                        }
                    }
                }
            }
        }
        let mut rev = vec![0u64; n.saturating_mul(words)];
        for &node in topo {
            let Ok(u) = usize::try_from(node.0) else {
                continue;
            };
            if u >= n {
                continue;
            }
            let u_off = u.saturating_mul(words);
            if let Some(word) = rev.get_mut(u_off.saturating_add(u >> 6)) {
                *word |= 1u64 << (u & 63);
            }
            if let Some(nbrs) = out_adj.get(u) {
                for &v in nbrs {
                    if v >= n || v == u {
                        continue;
                    }
                    let v_off = v.saturating_mul(words);
                    for w in 0..words {
                        let u_word = rev.get(u_off.saturating_add(w)).copied().unwrap_or(0);
                        if let Some(dst) = rev.get_mut(v_off.saturating_add(w)) {
                            *dst |= u_word;
                        }
                    }
                }
            }
        }
        Self {
            n,
            words,
            fwd,
            rev,
            scratch_a: vec![0u64; words],
            scratch_b: vec![0u64; words],
            active_words: Vec::with_capacity(words),
        }
    }

    #[inline]
    fn has_path(&self, src: usize, dst: usize) -> bool {
        if src == dst {
            return true;
        }
        if src >= self.n || dst >= self.n {
            return false;
        }
        let idx = src.saturating_mul(self.words).saturating_add(dst >> 6);
        self.fwd
            .get(idx)
            .is_some_and(|&w| ((w >> (dst & 63)) & 1) != 0)
    }

    #[inline]
    fn has_path_len_ge_2(&self, out_adj: &[SmallVec<[usize; 4]>], src: usize, dst: usize) -> bool {
        if src == dst || src >= self.n || dst >= self.n {
            return false;
        }
        out_adj.get(src).is_some_and(|nbrs| {
            nbrs.iter()
                .any(|&mid| mid != dst && mid != src && self.has_path(mid, dst))
        })
    }

    fn add_edge(&mut self, src: usize, dst: usize) {
        if src >= self.n || dst >= self.n || self.has_path(src, dst) {
            return;
        }
        let dst_off = dst.saturating_mul(self.words);
        let src_off = src.saturating_mul(self.words);
        if let Some(dst_row) = self.fwd.get(dst_off..dst_off.saturating_add(self.words)) {
            self.scratch_a.copy_from_slice(dst_row);
        }
        if let Some(src_row) = self.rev.get(src_off..src_off.saturating_add(self.words)) {
            self.scratch_b.copy_from_slice(src_row);
        }
        let words = self.words;
        let fwd = &mut self.fwd;
        let rev = &mut self.rev;
        let desc_dst = &self.scratch_a;
        let anc_src = &self.scratch_b;
        for_each_set_bit(anc_src, |u| {
            let off = u.saturating_mul(words);
            if let Some(row) = fwd.get_mut(off..off.saturating_add(words)) {
                for (target, &src_w) in row.iter_mut().zip(desc_dst) {
                    *target |= src_w;
                }
            }
        });
        for_each_set_bit(desc_dst, |v| {
            let off = v.saturating_mul(words);
            if let Some(row) = rev.get_mut(off..off.saturating_add(words)) {
                for (target, &src_w) in row.iter_mut().zip(anc_src) {
                    *target |= src_w;
                }
            }
        });
    }

    fn contract_pair(&mut self, rep: usize, cand: usize) {
        if rep >= self.n || cand >= self.n || rep == cand {
            return;
        }
        let words = self.words;
        let r_off = rep.saturating_mul(words);
        let c_off = cand.saturating_mul(words);
        for (w, slot) in self.scratch_a.iter_mut().enumerate() {
            let r_w = self.fwd.get(r_off.saturating_add(w)).copied().unwrap_or(0);
            let c_w = self.fwd.get(c_off.saturating_add(w)).copied().unwrap_or(0);
            *slot = r_w | c_w;
        }
        for (w, slot) in self.scratch_b.iter_mut().enumerate() {
            let r_w = self.rev.get(r_off.saturating_add(w)).copied().unwrap_or(0);
            let c_w = self.rev.get(c_off.saturating_add(w)).copied().unwrap_or(0);
            *slot = r_w | c_w;
        }
        let r_word = rep >> 6;
        let r_bit = 1u64 << (rep & 63);
        let c_word = cand >> 6;
        let c_bit = 1u64 << (cand & 63);
        if let Some(slot) = self.scratch_a.get_mut(c_word) {
            *slot &= !c_bit;
        }
        if let Some(slot) = self.scratch_a.get_mut(r_word) {
            *slot |= r_bit;
        }
        if let Some(slot) = self.scratch_b.get_mut(c_word) {
            *slot &= !c_bit;
        }
        if let Some(slot) = self.scratch_b.get_mut(r_word) {
            *slot |= r_bit;
        }
        let fwd = &mut self.fwd;
        let rev = &mut self.rev;
        let merged_out = &self.scratch_a;
        let merged_in = &self.scratch_b;
        for_each_set_bit(merged_in, |u| {
            let off = u.saturating_mul(words);
            if let Some(row) = fwd.get_mut(off..off.saturating_add(words)) {
                for (target, &src_w) in row.iter_mut().zip(merged_out) {
                    *target |= src_w;
                }
                if let Some(slot) = row.get_mut(c_word) {
                    *slot &= !c_bit;
                }
            }
        });
        for_each_set_bit(merged_out, |v| {
            let off = v.saturating_mul(words);
            if let Some(row) = rev.get_mut(off..off.saturating_add(words)) {
                for (target, &src_w) in row.iter_mut().zip(merged_in) {
                    *target |= src_w;
                }
                if let Some(slot) = row.get_mut(c_word) {
                    *slot &= !c_bit;
                }
            }
        });
        if let Some(row) = fwd.get_mut(c_off..c_off.saturating_add(words)) {
            row.fill(0);
            if let Some(slot) = row.get_mut(c_word) {
                *slot = c_bit;
            }
        }
        if let Some(row) = rev.get_mut(c_off..c_off.saturating_add(words)) {
            row.fill(0);
            if let Some(slot) = row.get_mut(c_word) {
                *slot = c_bit;
            }
        }
    }

    fn is_group_merge_cycle_safe(&mut self, members: &[GraphIdx]) -> bool {
        self.scratch_a.fill(0);
        self.active_words.clear();
        for &m in members {
            if let Ok(m_i) = usize::try_from(m.0)
                && m_i < self.n
            {
                let w_idx = m_i >> 6;
                if let Some(slot) = self.scratch_a.get_mut(w_idx) {
                    if *slot == 0 {
                        self.active_words.push(w_idx);
                    }
                    *slot |= 1u64 << (m_i & 63);
                }
            }
        }
        for &m in members {
            let Ok(m_i) = usize::try_from(m.0) else {
                continue;
            };
            if m_i >= self.n {
                continue;
            }
            let m_off = m_i.saturating_mul(self.words);
            let self_word = m_i >> 6;
            let self_bit = 1u64 << (m_i & 63);
            for &w in &self.active_words {
                let mask_w = self.scratch_a.get(w).copied().unwrap_or(0);
                let mut overlap =
                    self.fwd.get(m_off.saturating_add(w)).copied().unwrap_or(0) & mask_w;
                if w == self_word {
                    overlap &= !self_bit;
                }
                if overlap != 0 {
                    return false;
                }
            }
        }
        true
    }

    fn contract_group(&mut self, members: &[GraphIdx]) {
        self.scratch_a.fill(0);
        self.scratch_b.fill(0);
        let words = self.words;
        for &m in members {
            let Ok(m_i) = usize::try_from(m.0) else {
                continue;
            };
            if m_i >= self.n {
                continue;
            }
            let m_off = m_i.saturating_mul(words);
            if let Some(m_fwd) = self.fwd.get(m_off..m_off.saturating_add(words)) {
                for (dst, &src) in self.scratch_a.iter_mut().zip(m_fwd) {
                    *dst |= src;
                }
            }
            if let Some(m_rev) = self.rev.get(m_off..m_off.saturating_add(words)) {
                for (dst, &src) in self.scratch_b.iter_mut().zip(m_rev) {
                    *dst |= src;
                }
            }
        }
        let fwd = &mut self.fwd;
        let rev = &mut self.rev;
        let merged_out = &self.scratch_a;
        let merged_in = &self.scratch_b;
        for_each_set_bit(merged_in, |u| {
            let off = u.saturating_mul(words);
            if let Some(row) = fwd.get_mut(off..off.saturating_add(words)) {
                for (target, &src_w) in row.iter_mut().zip(merged_out) {
                    *target |= src_w;
                }
            }
        });
        for_each_set_bit(merged_out, |v| {
            let off = v.saturating_mul(words);
            if let Some(row) = rev.get_mut(off..off.saturating_add(words)) {
                for (target, &src_w) in row.iter_mut().zip(merged_in) {
                    *target |= src_w;
                }
            }
        });
    }
}

fn ref_can_contract_safely(
    out_adj: &[SmallVec<[usize; 4]>],
    reach: &RefReachability,
    rep: GraphIdx,
    cand: GraphIdx,
) -> bool {
    let (Ok(r), Ok(c)) = (usize::try_from(rep.0), usize::try_from(cand.0)) else {
        return false;
    };
    if r == c {
        return false;
    }
    !reach.has_path_len_ge_2(out_adj, r, c) && !reach.has_path_len_ge_2(out_adj, c, r)
}

fn ref_contract_out_adj(
    out_adj: &mut [SmallVec<[usize; 4]>],
    in_adj: &mut [SmallVec<[usize; 4]>],
    reach: &mut RefReachability,
    rep: GraphIdx,
    cand: GraphIdx,
) {
    let (Ok(r), Ok(c)) = (usize::try_from(rep.0), usize::try_from(cand.0)) else {
        return;
    };
    let cand_outs = out_adj.get_mut(c).map_or_default(core::mem::take);
    for dst in cand_outs {
        if let Some(dst_ins) = in_adj.get_mut(dst) {
            dst_ins.retain(|v| *v != c);
        }
        if dst != r
            && dst != c
            && let Some(r_outs) = out_adj.get_mut(r)
            && !r_outs.contains(&dst)
        {
            r_outs.push(dst);
            if let Some(dst_ins) = in_adj.get_mut(dst)
                && !dst_ins.contains(&r)
            {
                dst_ins.push(r);
            }
        }
    }
    let cand_ins = in_adj.get_mut(c).map_or_default(core::mem::take);
    for u in cand_ins {
        if let Some(u_outs) = out_adj.get_mut(u) {
            u_outs.retain(|v| *v != c);
            if u != r && u != c && !u_outs.contains(&r) {
                u_outs.push(r);
                if let Some(r_ins) = in_adj.get_mut(r)
                    && !r_ins.contains(&u)
                {
                    r_ins.push(u);
                }
            }
        }
    }
    reach.contract_pair(r, c);
}

fn ref_pool_reads(
    arena: &mut FlowDagArena,
    out_adj: &mut [SmallVec<[usize; 4]>],
    in_adj: &mut [SmallVec<[usize; 4]>],
    reach: &mut RefReachability,
    replacements: &mut BTreeMap<GraphIdx, GraphIdx>,
    acc: &mut OptimizationAccumulator,
) {
    type Key<'a> = (Chain, B256, Address, [u8; 4], &'a [u8]);
    let read_groups: Vec<Vec<GraphIdx>> = {
        let mut map: BTreeMap<Key<'_>, Vec<GraphIdx>> = BTreeMap::new();
        for v in arena.vertices() {
            if !v.is_active() || v.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
                continue;
            }
            if let FlowNodePayload::OffchainRead {
                snapshot_id,
                target,
                selector,
                encoded_args,
            } = &v.payload
            {
                map.entry((
                    v.chain,
                    *snapshot_id,
                    *target,
                    *selector,
                    encoded_args.as_ref(),
                ))
                .or_default()
                .push(v.idx);
            }
        }
        map.into_values().filter(|g| g.len() >= 2).collect()
    };
    for mut indices in read_groups {
        indices.sort_unstable();
        let mut kept = Vec::new();
        for cand in indices {
            let merged_into = kept
                .iter()
                .copied()
                .find(|&rep| ref_can_contract_safely(out_adj, reach, rep, cand));
            if let Some(rep) = merged_into {
                ref_contract_out_adj(out_adj, in_adj, reach, rep, cand);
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
}

#[expect(
    clippy::too_many_lines,
    reason = "brute-force Pass 1 approval reference oracle in integration test"
)]
fn ref_coalesce_approvals(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    out_adj: &mut [SmallVec<[usize; 4]>],
    in_adj: &mut [SmallVec<[usize; 4]>],
    reach: &mut RefReachability,
    replacements: &mut BTreeMap<GraphIdx, GraphIdx>,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type Key<'a> = (
        Chain,
        (Address, &'a str),
        Address,
        Address,
        RefAvailKey,
        u16,
    );
    let app_groups: Vec<((Chain, Address, Address), Vec<GraphIdx>)> = {
        let mut map: BTreeMap<Key<'_>, Vec<GraphIdx>> = BTreeMap::new();
        for v in arena.vertices() {
            if !v.is_active() || v.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
                continue;
            }
            if let FlowNodePayload::Approval { token, spender, .. } = &v.payload {
                map.entry((
                    v.chain,
                    ref_custody_key(v),
                    *token,
                    *spender,
                    RefAvailKey::from(v.availability),
                    v.wave,
                ))
                .or_default()
                .push(v.idx);
            }
        }
        map.into_iter()
            .map(|((chain, _, token, spender, _, _), idxs)| ((chain, token, spender), idxs))
            .collect()
    };
    for ((chain, token, spender), mut indices) in app_groups {
        indices.sort_unstable();
        let needs_reset_policy = config.zero_reset_tokens.contains(&(chain, token));
        let Some(&rep) = indices.first() else {
            continue;
        };
        let mut total_amount = 0u128;
        let mut any_reset = needs_reset_policy;
        let mut mergeable = vec![rep];
        let mut unmerged = Vec::new();
        if let Some(node) = arena.get(rep)
            && let FlowNodePayload::Approval {
                amount,
                requires_zero_reset,
                ..
            } = node.payload
        {
            total_amount = amount;
            any_reset = any_reset || requires_zero_reset;
        }
        for &cand in indices.iter().skip(1) {
            if !ref_can_contract_safely(out_adj, reach, rep, cand) {
                if needs_reset_policy {
                    unmerged.push(cand);
                }
                continue;
            }
            if let Some(node) = arena.get(cand)
                && let FlowNodePayload::Approval {
                    amount,
                    requires_zero_reset,
                    ..
                } = node.payload
            {
                total_amount = total_amount
                    .checked_add(amount)
                    .ok_or(FlowGraphError::CapacityExceeded)?;
                any_reset = any_reset || requires_zero_reset;
                ref_contract_out_adj(out_adj, in_adj, reach, rep, cand);
                mergeable.push(cand);
            } else if needs_reset_policy {
                unmerged.push(cand);
            }
        }
        if any_reset {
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
            *requires_zero_reset = any_reset;
            if let Some(first_in) = rep_node.token_in.first_mut() {
                first_in.amount_raw = total_amount.to_string();
            }
        }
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
    Ok(())
}

fn ref_pool_claims(
    arena: &mut FlowDagArena,
    out_adj: &mut [SmallVec<[usize; 4]>],
    in_adj: &mut [SmallVec<[usize; 4]>],
    reach: &mut RefReachability,
    replacements: &mut BTreeMap<GraphIdx, GraphIdx>,
    acc: &mut OptimizationAccumulator,
) {
    type Key<'a> = (
        Chain,
        (Address, &'a str),
        ProtocolId,
        Address,
        RefAvailKey,
        u16,
    );
    let claim_groups: Vec<Vec<GraphIdx>> = {
        let mut map: BTreeMap<Key<'_>, Vec<GraphIdx>> = BTreeMap::new();
        for v in arena.vertices() {
            if !v.is_active() || v.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
                continue;
            }
            if let FlowNodePayload::GaugeClaim {
                protocol, gauge, ..
            } = &v.payload
            {
                map.entry((
                    v.chain,
                    ref_custody_key(v),
                    *protocol,
                    *gauge,
                    RefAvailKey::from(v.availability),
                    v.wave,
                ))
                .or_default()
                .push(v.idx);
            }
        }
        map.into_values().filter(|g| g.len() >= 2).collect()
    };
    for mut indices in claim_groups {
        indices.sort_unstable();
        let Some(&rep) = indices.first() else {
            continue;
        };
        for &dup in indices.iter().skip(1) {
            if !ref_can_contract_safely(out_adj, reach, rep, dup) {
                continue;
            }
            ref_contract_out_adj(out_adj, in_adj, reach, rep, dup);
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
}

fn ref_run_pass1_pooling(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let topo = arena.topo_order_verified()?;
    let mut out_adj = arena.build_out_adjacency();
    let mut in_adj: Vec<SmallVec<[usize; 4]>> = vec![SmallVec::new(); out_adj.len()];
    for (u, nbrs) in out_adj.iter().enumerate() {
        for &v in nbrs {
            if let Some(ins) = in_adj.get_mut(v) {
                ins.push(u);
            }
        }
    }
    let mut reach = RefReachability::from_dag(arena.node_count(), &topo, &out_adj);
    let mut replacements: BTreeMap<GraphIdx, GraphIdx> = BTreeMap::new();
    ref_pool_reads(
        arena,
        &mut out_adj,
        &mut in_adj,
        &mut reach,
        &mut replacements,
        acc,
    );
    ref_coalesce_approvals(
        arena,
        config,
        &mut out_adj,
        &mut in_adj,
        &mut reach,
        &mut replacements,
        acc,
    )?;
    ref_pool_claims(
        arena,
        &mut out_adj,
        &mut in_adj,
        &mut reach,
        &mut replacements,
        acc,
    );
    if !replacements.is_empty() {
        arena.redirect_edges_batch(&replacements);
    }
    Ok(())
}

struct RefNetBucket {
    chain: Chain,
    asset: AssetId,
    entitlement: EntitlementClass,
    suppliers: Vec<GraphIdx>,
    consumers: Vec<GraphIdx>,
}

fn collect_ref_net_buckets(arena: &FlowDagArena) -> Vec<RefNetBucket> {
    type Key<'a> = (
        Chain,
        (Address, &'a str),
        AssetId,
        EntitlementClass,
        RefAvailKey,
        u16,
    );
    let mut suppliers: BTreeMap<Key<'_>, Vec<GraphIdx>> = BTreeMap::new();
    let mut consumers: BTreeMap<Key<'_>, Vec<GraphIdx>> = BTreeMap::new();
    for v in arena.vertices() {
        if !v.is_active() || v.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
            continue;
        }
        if let FlowNodePayload::TokenObligation {
            asset,
            direction,
            amount,
            entitlement,
            ..
        } = v.payload
        {
            if amount == 0 {
                continue;
            }
            let key = (
                v.chain,
                ref_custody_key(v),
                asset,
                entitlement,
                RefAvailKey::from(v.availability),
                v.wave,
            );
            match direction {
                FlowDirection::Supply => suppliers.entry(key).or_default().push(v.idx),
                FlowDirection::Demand => consumers.entry(key).or_default().push(v.idx),
            }
        }
    }
    let mut out = Vec::new();
    for (key, mut s_list) in suppliers {
        let Some(mut d_list) = consumers.remove(&key) else {
            continue;
        };
        s_list.sort_unstable();
        d_list.sort_unstable();
        out.push(RefNetBucket {
            chain: key.0,
            asset: key.2,
            entitlement: key.3,
            suppliers: s_list,
            consumers: d_list,
        });
    }
    out
}

fn ref_run_pass2_netting(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    let buckets = collect_ref_net_buckets(arena);
    if buckets.is_empty() {
        return Ok(());
    }
    let topo = arena.topo_order_verified()?;
    let out_adj = arena.build_out_adjacency();
    let mut reach = RefReachability::from_dag(arena.node_count(), &topo, &out_adj);
    for bucket in buckets {
        for &s_idx in &bucket.suppliers {
            for &c_idx in &bucket.consumers {
                if s_idx == c_idx {
                    continue;
                }
                if let Some(remaining_s) = ref_try_net_pair(
                    arena,
                    &mut reach,
                    config,
                    acc,
                    (bucket.chain, bucket.asset, bucket.entitlement),
                    s_idx,
                    c_idx,
                )? && remaining_s == 0
                {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "brute-force Pass 2 pair netting reference oracle in integration test"
)]
fn ref_try_net_pair(
    arena: &mut FlowDagArena,
    reach: &mut RefReachability,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    ctx: (Chain, AssetId, EntitlementClass),
    s_idx: GraphIdx,
    c_idx: GraphIdx,
) -> Result<Option<u128>, FlowGraphError> {
    let (chain, asset, entitlement) = ctx;
    let Some((s_amt, s_min, s_chk, s_pos)) = ref_extract_obligation(arena, s_idx) else {
        return Ok(None);
    };
    let Some((c_amt, c_min, c_chk, c_pos)) = ref_extract_obligation(arena, c_idx) else {
        return Ok(None);
    };
    if s_amt == 0 || c_amt == 0 {
        return Ok(None);
    }
    let Some(combined_chk) = ref_check_fc06(
        arena,
        reach,
        config,
        ctx,
        s_idx,
        c_idx,
        (s_amt, s_min, s_chk, s_pos.as_ref()),
        (c_amt, c_min, c_chk, c_pos.as_ref()),
        acc,
    ) else {
        return Ok(None);
    };
    let (Ok(s_i), Ok(c_i)) = (usize::try_from(s_idx.0), usize::try_from(c_idx.0)) else {
        return Ok(None);
    };
    if reach.has_path(c_i, s_i) {
        return Ok(None);
    }
    let net_res = net_opposing_flows(s_amt, c_amt);
    if net_res.netted == 0 {
        return Ok(None);
    }
    let s_pos = s_pos.into_owned();
    let c_pos = c_pos.into_owned();
    let realized_s = net_res.remaining_supply.saturating_add(net_res.netted);
    let realized_c = net_res.remaining_demand.saturating_add(net_res.netted);
    let mut witness = RewriteWitness {
        chain,
        asset,
        supplier_node: s_idx,
        consumer_node: c_idx,
        supplier_position: s_pos.clone(),
        consumer_position: c_pos.clone(),
        before_supplier_amount: s_amt,
        before_consumer_amount: c_amt,
        after_supplier_amount: net_res.remaining_supply,
        after_consumer_amount: net_res.remaining_demand,
        netted_amount: net_res.netted,
        external_in: if net_res.remaining_demand > 0 {
            vec![net_res.remaining_demand]
        } else {
            Vec::new()
        },
        external_out: if net_res.remaining_supply > 0 {
            vec![net_res.remaining_supply]
        } else {
            Vec::new()
        },
        position_inflows: vec![c_amt],
        position_outflows: vec![s_amt],
        child_outputs: vec![realized_s, realized_c],
        child_mins: vec![s_min, c_min],
        remainder_allocated: 0,
        entitlement,
        checkpoint_status: combined_chk,
        supplier_checkpoint_evidence: ref_chk_evidence(s_chk),
        consumer_checkpoint_evidence: ref_chk_evidence(c_chk),
        witness_digest: B256::ZERO,
    };
    witness.witness_digest = witness.compute_digest();

    let (Some(before_s), Some(before_c)) = (arena.get(s_idx).cloned(), arena.get(c_idx).cloned())
    else {
        return Ok(None);
    };
    ref_apply_residual(arena, s_idx, net_res.remaining_supply, net_res.netted);
    ref_apply_residual(arena, c_idx, net_res.remaining_demand, net_res.netted);
    let valid = match (arena.get(s_idx), arena.get(c_idx)) {
        (Some(after_s), Some(after_c)) => {
            validate_rewrite_witness_against_nodes(&before_s, &before_c, after_s, after_c, &witness)
                .is_ok()
        }
        _ => false,
    };
    if !valid {
        if let Some(slot) = arena.get_mut(s_idx) {
            *slot = before_s;
        }
        if let Some(slot) = arena.get_mut(c_idx) {
            *slot = before_c;
        }
        return Ok(None);
    }

    arena.push_edge(FlowGraphEdge {
        from: s_idx,
        to: c_idx,
        kind: DependencyKind::TokenFlow,
        asset: Some(asset),
        amount_raw: Some(net_res.netted),
        base_value_raw: None,
    })?;
    reach.add_edge(s_i, c_i);
    acc.netted_flows.push(NettedFlowRecord {
        chain,
        asset,
        netted_amount_raw: net_res.netted.to_string(),
        supplier_position: s_pos,
        consumer_position: c_pos,
    });
    acc.rewrite_witnesses.push(witness);
    acc.estimated_gas_saved_units = acc
        .estimated_gas_saved_units
        .saturating_add(GAS_SAVED_PER_NETTED_PAIR);
    let saved_base = if asset == config.base_currency {
        apply_bps_u128(
            net_res.netted,
            config.assumed_netting_fee_bps,
            Rounding::Down,
        )?
    } else if let Some(&(num, den)) = config.asset_base_prices.get(&asset)
        && den > 0
    {
        let in_base = checked_mul_div_u128(net_res.netted, num, den, Rounding::Down)?;
        apply_bps_u128(in_base, config.assumed_netting_fee_bps, Rounding::Down)?
    } else {
        0
    };
    acc.estimated_slippage_saved_base =
        acc.estimated_slippage_saved_base.saturating_add(saved_base);
    Ok(Some(net_res.remaining_supply))
}

fn ref_chk_evidence(status: CheckpointSensitivity) -> B256 {
    match status {
        CheckpointSensitivity::PreservedByWitness { proof } => proof.canonical_digest(),
        CheckpointSensitivity::Insensitive
        | CheckpointSensitivity::RequiresOnchainCheckpoint { .. } => B256::ZERO,
    }
}

fn ref_extract_obligation(
    arena: &FlowDagArena,
    idx: GraphIdx,
) -> Option<(u128, u128, CheckpointSensitivity, Cow<'_, PositionId>)> {
    let node = arena.get(idx)?;
    if !node.is_active() {
        return None;
    }
    if let FlowNodePayload::TokenObligation {
        amount,
        min_child_output,
        checkpoint,
        ..
    } = node.payload
    {
        let pos = match node.position_id.as_ref() {
            Some(existing) => Cow::Borrowed(existing),
            None => Cow::Owned(PositionId::new(format!("node_{}", idx.0)).ok()?),
        };
        Some((amount, min_child_output, checkpoint, pos))
    } else {
        None
    }
}

fn ref_apply_residual(arena: &mut FlowDagArena, idx: GraphIdx, remaining: u128, netted: u128) {
    if let Some(node) = arena.get_mut(idx) {
        if let FlowNodePayload::TokenObligation {
            amount,
            min_child_output,
            ..
        } = &mut node.payload
        {
            *amount = remaining;
            *min_child_output = min_child_output.saturating_sub(netted);
        }
        if remaining == 0 && matches!(node.kind, FlowNodeKind::ConvexSwap) {
            node.state = NodeStateDto::OptimizedAway;
        }
    }
}

fn ref_push_fc06_note(acc: &mut OptimizationAccumulator, msg: String) {
    let mut note = Diagnostic::new(DiagCode::E4020, msg);
    note.severity = Severity::Note;
    acc.diagnostics.push(note);
}

#[expect(
    clippy::too_many_arguments,
    reason = "reference test oracle mirroring Pass 2 FC-06 guard semantics"
)]
fn ref_check_fc06(
    arena: &FlowDagArena,
    reach: &RefReachability,
    config: &FlowPlannerConfig,
    ctx: (Chain, AssetId, EntitlementClass),
    s_idx: GraphIdx,
    c_idx: GraphIdx,
    supplier: (u128, u128, CheckpointSensitivity, &PositionId),
    consumer: (u128, u128, CheckpointSensitivity, &PositionId),
    acc: &mut OptimizationAccumulator,
) -> Option<CheckpointSensitivity> {
    let (chain, asset, entitlement) = ctx;
    let (s_amt, s_min, s_chk, s_pos) = supplier;
    let (c_amt, c_min, c_chk, c_pos) = consumer;

    if matches!(
        s_chk,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) || matches!(
        c_chk,
        CheckpointSensitivity::RequiresOnchainCheckpoint { .. }
    ) {
        ref_push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate execution for {asset} between `{s_pos}` and `{c_pos}`: reward checkpoint sensitivity requires verifiable invariance proof"
            ),
        );
        return None;
    }

    match entitlement {
        EntitlementClass::FungibleWallet | EntitlementClass::ProtocolClaim { .. } => {
            Some(CheckpointSensitivity::Insensitive)
        }
        EntitlementClass::RewardCheckpointed {
            gauge,
            checkpoint_id,
        } => ref_check_reward_checkpoint_fc06(
            arena,
            reach,
            (chain, asset, gauge, checkpoint_id),
            (s_idx, s_chk, s_pos),
            (c_idx, c_chk, c_pos),
            acc,
        ),
        EntitlementClass::VaultShare { vault } => ref_check_vault_fc06(
            config,
            (chain, asset, vault),
            (s_amt, s_min, s_chk, s_pos),
            (c_amt, c_min, c_chk, c_pos),
            acc,
        ),
    }
}

fn ref_check_reward_checkpoint_fc06(
    arena: &FlowDagArena,
    reach: &RefReachability,
    ctx: (Chain, AssetId, Address, u64),
    sup: (GraphIdx, CheckpointSensitivity, &PositionId),
    con: (GraphIdx, CheckpointSensitivity, &PositionId),
    acc: &mut OptimizationAccumulator,
) -> Option<CheckpointSensitivity> {
    let (chain, asset, gauge, checkpoint_id) = ctx;
    let (s_idx, s_chk, s_pos) = sup;
    let (c_idx, c_chk, c_pos) = con;
    let (
        CheckpointSensitivity::PreservedByWitness { proof: p1 },
        CheckpointSensitivity::PreservedByWitness { proof: p2 },
    ) = (s_chk, c_chk)
    else {
        ref_push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate checkpointed flows for {asset} between `{s_pos}` and `{c_pos}`: both children require live ScheduledOnchainCheckpoint proofs"
            ),
        );
        return None;
    };
    let ok = p1 == p2
        && match p1 {
            CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
                gauge: pg,
                checkpoint_id: pcid,
                checkpoint_node,
            } if pg == gauge && pcid == checkpoint_id => {
                let valid_node = arena.get(checkpoint_node).is_some_and(|chk_v| {
                    chk_v.is_active()
                        && chk_v.is_executable_onchain_action()
                        && chk_v.is_onchain_write()
                        && chk_v.stage == Stage::Transaction
                        && chk_v.chain == chain
                        && matches!(
                            chk_v.payload,
                            FlowNodePayload::GaugeClaim { gauge: g, .. } if g == gauge
                        )
                        && arena
                            .get(s_idx)
                            .is_some_and(|sv| ref_custody_key(chk_v) == ref_custody_key(sv))
                        && arena
                            .get(c_idx)
                            .is_some_and(|cv| ref_custody_key(chk_v) == ref_custody_key(cv))
                });
                let (Ok(s_i), Ok(c_i), Ok(k_i)) = (
                    usize::try_from(s_idx.0),
                    usize::try_from(c_idx.0),
                    usize::try_from(checkpoint_node.0),
                ) else {
                    return None;
                };
                valid_node
                    && k_i != s_i
                    && k_i != c_i
                    && reach.has_path(k_i, s_i)
                    && reach.has_path(k_i, c_i)
            }
            _ => false,
        };
    if !ok {
        ref_push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate checkpointed flows for {asset} between `{s_pos}` and `{c_pos}`: scheduled on-chain checkpoint node is not a verified causal ancestor for the same custody account"
            ),
        );
        return None;
    }
    Some(CheckpointSensitivity::PreservedByWitness { proof: p1 })
}

fn ref_check_vault_fc06(
    config: &FlowPlannerConfig,
    ctx: (Chain, AssetId, Address),
    sup: (u128, u128, CheckpointSensitivity, &PositionId),
    con: (u128, u128, CheckpointSensitivity, &PositionId),
    acc: &mut OptimizationAccumulator,
) -> Option<CheckpointSensitivity> {
    let (chain, asset, vault) = ctx;
    let (s_amt, s_min, s_chk, s_pos) = sup;
    let (c_amt, c_min, c_chk, c_pos) = con;
    if s_min == 0 && c_min == 0 {
        return Some(CheckpointSensitivity::Insensitive);
    }
    let active_proof = match (s_chk, c_chk) {
        (
            CheckpointSensitivity::PreservedByWitness { proof: p1 },
            CheckpointSensitivity::PreservedByWitness { proof: p2 },
        ) if p1 == p2 => Some(p1),
        (
            CheckpointSensitivity::PreservedByWitness { proof },
            CheckpointSensitivity::Insensitive,
        ) if c_min == 0 => Some(proof),
        (
            CheckpointSensitivity::Insensitive,
            CheckpointSensitivity::PreservedByWitness { proof },
        ) if s_min == 0 => Some(proof),
        _ => None,
    };
    let Some(proof) = active_proof else {
        ref_push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate vault-share flows for {asset} between `{s_pos}` and `{c_pos}`: every side with a non-zero share minimum requires a matching Erc4626ExactShareRate proof"
            ),
        );
        return None;
    };
    let Some(pinned) = config.pinned_vault_rates.get(&(chain, vault)) else {
        ref_push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate vault-share flows for {asset} between `{s_pos}` and `{c_pos}`: vault {vault} lacks a pinned snapshot rate in config.pinned_vault_rates (M9)"
            ),
        );
        return None;
    };
    let matches_pinned = matches!(
        proof,
        CheckpointInvarianceProof::Erc4626ExactShareRate {
            vault: pv,
            snapshot_block_hash,
            total_assets,
            total_shares,
        } if pv == vault
            && !snapshot_block_hash.is_zero()
            && snapshot_block_hash == pinned.snapshot_block_hash
            && total_assets > 0
            && total_assets == pinned.total_assets
            && total_shares > 0
            && total_shares == pinned.total_shares
    );
    let rates_ok = matches_pinned
        && matches!(
            proof,
            CheckpointInvarianceProof::Erc4626ExactShareRate {
                total_assets,
                total_shares,
                ..
            } if ref_exact_vault_conversion_ok(s_amt, s_min, c_amt, c_min, total_assets, total_shares)
        );
    if !rates_ok {
        ref_push_fc06_note(
            acc,
            format!(
                "FC-06 guard preserved separate vault-share flows for {asset} between `{s_pos}` and `{c_pos}`: ERC-4626 pinned share-rate or zero-drift floor failed verification (M9)"
            ),
        );
        return None;
    }
    Some(CheckpointSensitivity::PreservedByWitness { proof })
}

fn ref_exact_vault_conversion_ok(
    s_amt: u128,
    s_min: u128,
    c_amt: u128,
    c_min: u128,
    total_assets: u128,
    total_shares: u128,
) -> bool {
    let check_side = |realized: u128, min_req: u128| -> bool {
        if min_req == 0 {
            return true;
        }
        let Ok(d) = checked_mul_div_u128(realized, total_shares, total_assets, Rounding::Down)
        else {
            return false;
        };
        let Ok(u) = checked_mul_div_u128(realized, total_shares, total_assets, Rounding::Up) else {
            return false;
        };
        d == u && d >= min_req
    };
    let netted = s_amt.min(c_amt);
    let n_ok = checked_mul_div_u128(netted, total_shares, total_assets, Rounding::Down)
        .ok()
        .zip(checked_mul_div_u128(netted, total_shares, total_assets, Rounding::Up).ok())
        .is_some_and(|(d, u)| d == u);
    check_side(s_amt, s_min) && check_side(c_amt, c_min) && n_ok
}

struct RefSwapGroup {
    chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    max_slippage_bps: u32,
    members: Vec<GraphIdx>,
}

fn ref_run_pass3_swap_merge(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
) -> Result<(), FlowGraphError> {
    type Key<'a> = (
        Chain,
        (Address, &'a str),
        u16,
        RefAvailKey,
        AssetId,
        AssetId,
        u32,
    );
    let grouped: Vec<RefSwapGroup> = {
        let mut map: BTreeMap<Key<'_>, Vec<GraphIdx>> = BTreeMap::new();
        for v in arena.vertices() {
            if !v.is_active() || v.makina_lock == MakinaLockStatus::LockedInApprovedLeaf {
                continue;
            }
            if let FlowNodePayload::SwapLeg {
                asset_in,
                asset_out,
                amount_in,
                exact_min_amount_out,
                max_slippage_bps,
                ..
            } = v.payload
            {
                if amount_in == 0
                    || exact_min_amount_out.is_some_and(|val| u128::try_from(val).is_err())
                {
                    continue;
                }
                map.entry((
                    v.chain,
                    ref_custody_key(v),
                    v.wave,
                    RefAvailKey::from(v.availability),
                    asset_in,
                    asset_out,
                    max_slippage_bps,
                ))
                .or_default()
                .push(v.idx);
            }
        }
        map.into_iter()
            .filter(|(_, m)| m.len() >= 2)
            .map(
                |((chain, _, _, _, asset_in, asset_out, max_slippage_bps), members)| RefSwapGroup {
                    chain,
                    asset_in,
                    asset_out,
                    max_slippage_bps,
                    members,
                },
            )
            .collect()
    };

    if grouped.is_empty() {
        return Ok(());
    }
    let Ok(topo) = arena.topo_order_verified() else {
        return Ok(());
    };
    let out_adj = arena.build_out_adjacency();
    let mut reach = RefReachability::from_dag(arena.node_count(), &topo, &out_adj);
    let mut all_replacements = BTreeMap::new();

    for mut group in grouped {
        group.members.sort_unstable();
        if !reach.is_group_merge_cycle_safe(&group.members) {
            continue;
        }
        if ref_try_consolidate_group(arena, config, acc, &group, &mut all_replacements)? {
            reach.contract_group(&group.members);
        }
    }
    if !all_replacements.is_empty() {
        arena.redirect_edges_batch(&all_replacements);
    }
    Ok(())
}

struct RefSwapEvaluation {
    total_in: u128,
    quote: SwapGroupQuote,
    provenance: SwapQuoteProvenance,
    sealed_floor: u128,
    allocs: Vec<u128>,
    rem: u128,
    gas_saved: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "brute-force Pass 3 quote evaluation reference oracle in integration test"
)]
fn ref_evaluate_swap_group(
    arena: &FlowDagArena,
    config: &FlowPlannerConfig,
    group: &RefSwapGroup,
) -> Result<Option<RefSwapEvaluation>, FlowGraphError> {
    let mut weights = Vec::with_capacity(group.members.len());
    let mut child_mins = Vec::with_capacity(group.members.len());
    let mut total_in = 0u128;
    let mut isolated_out_sum = 0u128;
    let mut isolated_gas_sum = 0u64;
    let mut max_single_gas = 0u64;

    for &idx in &group.members {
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
        let eff_min = match exact_min_amount_out {
            Some(ex) => {
                let Ok(ex_u128) = u128::try_from(ex) else {
                    return Ok(None);
                };
                min_amount_out.max(ex_u128)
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
        child_mins.push(eff_min);
    }
    if weights.len() < 2 || total_in == 0 {
        return Ok(None);
    }

    let Some((quote, overhead, provenance)) = (match &config.swap_merge_policy {
        SwapMergePolicy::ExplicitQuotes(t) => t
            .get(&(group.chain, group.asset_in, group.asset_out, total_in))
            .copied()
            .map(|q| {
                (
                    q,
                    SwapGroupFeeDelta::default(),
                    SwapQuoteProvenance::PinnedJointQuote,
                )
            }),
        SwapMergePolicy::ExplicitPricedQuotes(t) => t
            .get(&(group.chain, group.asset_in, group.asset_out, total_in))
            .copied()
            .map(|(q, oh)| (q, oh, SwapQuoteProvenance::PinnedJointQuote)),
        SwapMergePolicy::SimulatedConservativeEstimate => {
            let extra = u64::try_from(weights.len().saturating_sub(1)).unwrap_or(0);
            let saved = extra.saturating_mul(CONSERVATIVE_PER_LEG_GAS_OVERHEAD);
            let merged_gas = isolated_gas_sum.saturating_sub(saved).max(max_single_gas);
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
    }) else {
        return Ok(None);
    };

    let iso_gas_cost = checked_mul_div_u128(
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
    if U256::from(quote.merged_expected_out).saturating_add(
        U256::from(iso_gas_cost).saturating_add(U256::from(overhead.isolated_da_fee_out)),
    ) < U256::from(isolated_out_sum).saturating_add(
        U256::from(merged_gas_cost).saturating_add(U256::from(overhead.merged_da_fee_out)),
    ) {
        return Ok(None);
    }

    let Ok(sealed_floor) = compute_strongest_child_aggregate_floor(&weights, &child_mins, total_in)
    else {
        return Ok(None);
    };
    if sealed_floor > quote.merged_expected_out {
        return Ok(None);
    }
    let mut floor_allocs = vec![0u128; weights.len()];
    let _ = pro_rata_allocate_u128(sealed_floor, &weights, &mut floor_allocs)?;
    if floor_allocs
        .iter()
        .zip(child_mins.iter())
        .any(|(&a, &m)| a < m)
    {
        return Ok(None);
    }
    let mut allocs = vec![0u128; weights.len()];
    let rem = pro_rata_allocate_u128(quote.merged_expected_out, &weights, &mut allocs)?;
    ref_distribute_remainder(&mut allocs, &child_mins, rem);
    if verify_flow_rewrite(
        &[quote.merged_expected_out],
        &[],
        &allocs,
        &[],
        &allocs,
        &child_mins,
    )
    .is_err()
    {
        return Ok(None);
    }
    let gas_saved = isolated_gas_sum
        .saturating_add(overhead.isolated_approval_gas_units)
        .saturating_sub(
            quote
                .merged_gas_units
                .saturating_add(overhead.merged_approval_gas_units),
        );
    Ok(Some(RefSwapEvaluation {
        total_in,
        quote,
        provenance,
        sealed_floor,
        allocs,
        rem,
        gas_saved,
    }))
}

fn ref_distribute_remainder(allocs: &mut [u128], child_mins: &[u128], mut r_left: u128) {
    for (a, &m) in allocs.iter_mut().zip(child_mins.iter()) {
        if r_left == 0 {
            break;
        }
        if *a < m {
            let give = m.saturating_sub(*a).min(r_left);
            *a = a.saturating_add(give);
            r_left = r_left.saturating_sub(give);
        }
    }
    let mut idx = 0usize;
    while r_left > 0 && !allocs.is_empty() {
        if let Some(slot) = allocs.get_mut(idx) {
            *slot = slot.saturating_add(1);
            r_left = r_left.saturating_sub(1);
        }
        idx = idx.saturating_add(1);
        if idx >= allocs.len() {
            idx = 0;
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "brute-force Pass 3 swap consolidation reference oracle in integration test"
)]
fn ref_try_consolidate_group(
    arena: &mut FlowDagArena,
    config: &FlowPlannerConfig,
    acc: &mut OptimizationAccumulator,
    group: &RefSwapGroup,
    all_replacements: &mut BTreeMap<GraphIdx, GraphIdx>,
) -> Result<bool, FlowGraphError> {
    let Some(eval) = ref_evaluate_swap_group(arena, config, group)? else {
        return Ok(false);
    };
    let Some(&rep_idx) = group.members.first() else {
        return Ok(false);
    };
    let Some(rep) = arena.get(rep_idx).cloned() else {
        return Ok(false);
    };
    let group_num = acc.merged_swap_groups;
    let mut cv = FlowVertex {
        idx: GraphIdx(0),
        label: format!("swap_consolidation_{group_num}"),
        kind: FlowNodeKind::ConvexSwap,
        chain: group.chain,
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
        custody: rep.custody,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        token_in: smallvec![TokenAmountDto {
            asset: group.asset_in,
            amount_raw: eval.total_in.to_string(),
            display: format!("{} {}", eval.total_in, group.asset_in),
        }],
        token_out: smallvec![TokenAmountDto {
            asset: group.asset_out,
            amount_raw: eval.quote.merged_expected_out.to_string(),
            display: format!("{} {}", eval.quote.merged_expected_out, group.asset_out),
        }],
        min_amount_out: (eval.sealed_floor > 0).then(|| TokenAmountDto {
            asset: group.asset_out,
            amount_raw: format!("{}", eval.sealed_floor),
            display: format!("min_out {}", eval.sealed_floor),
        }),
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: rep.pre_async_safety,
        payload: FlowNodePayload::SwapLeg {
            asset_in: group.asset_in,
            asset_out: group.asset_out,
            amount_in: eval.total_in,
            expected_out: eval.quote.merged_expected_out,
            min_amount_out: eval.sealed_floor,
            exact_min_amount_out: (eval.sealed_floor > 0).then(|| U256::from(eval.sealed_floor)),
            max_slippage_bps: group.max_slippage_bps,
            isolated_gas_units: eval.quote.merged_gas_units,
        },
        source_span: rep.source_span,
    };
    for &m_idx in &group.members {
        if let Some(m) = arena.get(m_idx) {
            cv.pre_async_safety =
                PreAsyncSafetyFlags::new(cv.pre_async_safety.bits() & m.pre_async_safety.bits());
            for &res in &m.resources {
                if !cv.resources.contains(&res) {
                    cv.resources.push(res);
                }
            }
            for &b in &m.required_boundaries {
                if !cv.required_boundaries.contains(&b) {
                    cv.required_boundaries.push(b);
                }
            }
        }
    }
    let consolidated_idx = arena.push_vertex(cv)?;
    for &m_idx in &group.members {
        if let Some(node) = arena.get_mut(m_idx) {
            node.state = NodeStateDto::OptimizedAway;
        }
        all_replacements.insert(m_idx, consolidated_idx);
    }

    acc.merged_swap_groups = acc.merged_swap_groups.saturating_add(1);
    acc.estimated_gas_saved_units = acc.estimated_gas_saved_units.saturating_add(eval.gas_saved);
    if eval.provenance == SwapQuoteProvenance::DryRunIsolatedEstimateOnly {
        acc.used_unquoted_swap_estimate = true;
        acc.diagnostics.push(Diagnostic::new(
            DiagCode::E6001,
            format!(
                "swap_consolidation_{group_num} ({} -> {} on {}) used non-executable isolated-sum estimate; supply a pinned joint quote via SwapMergePolicy::ExplicitQuotes before simulation or approval (M10)",
                group.asset_in, group.asset_out, group.chain
            ),
        ));
    }
    acc.swap_consolidations.push(SwapConsolidation {
        consolidated_node: consolidated_idx,
        member_nodes: group.members.clone(),
        chain: group.chain,
        asset_in: group.asset_in,
        asset_out: group.asset_out,
        total_amount_in: eval.total_in,
        merged_expected_out: eval.quote.merged_expected_out,
        sealed_aggregate_floor: eval.sealed_floor,
        child_allocations: eval.allocs,
        rounding_remainder: eval.rem,
        gas_saved_units: eval.gas_saved,
        quote_provenance: eval.provenance,
    });
    Ok(true)
}

fn run_reference_full_plan_id(
    mut arena: FlowDagArena,
    config: &FlowPlannerConfig,
) -> Result<PlanId, FlowGraphError> {
    arena.deduplicate_edges();
    let _ = arena.topo_order_verified()?;
    let _ = arena.propagate_branch_failures();

    let mut acc = OptimizationAccumulator::default();
    ref_run_pass1_pooling(&mut arena, config, &mut acc)?;
    ref_run_pass2_netting(&mut arena, config, &mut acc)?;
    ref_run_pass3_swap_merge(&mut arena, config, &mut acc)?;
    let _ = run_pass4_serialization(&mut arena, config, &mut acc)?;
    let _ = run_pass5_cross_chain(&mut arena, config, &mut acc)?;

    let dag = ExecutionDag {
        nodes: arena.vertices().iter().map(FlowVertex::to_dto).collect(),
        edges: arena.edges().iter().map(FlowGraphEdge::to_dto).collect(),
        atomic_bundles: acc.atomic_bundles.clone(),
        async_boundaries: acc.async_boundaries.clone(),
    };
    let summary = acc.to_summary();
    Ok(compute_plan_id(
        config.async_strategy,
        config.base_currency,
        &dag,
        &summary,
    ))
}

fn verify_full_plan_parity(
    arena: FlowDagArena,
    config: &FlowPlannerConfig,
) -> Result<(PlanId, PlanId), FlowGraphError> {
    let seeded = arena.with_program_id(TEST_PROGRAM_ID);
    let ref_plan_id = run_reference_full_plan_id(seeded.clone(), config)?;
    let fast_out = FlowPlanner::new(config.clone()).plan(seeded, Vec::new())?;
    Ok((fast_out.response.plan_id, ref_plan_id))
}

// ============================================================================
// Graph Builders for Differential Tests
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "250-position multi-chain fixture builder in integration test"
)]
fn build_250_position_fixture_dag() -> Result<FlowDagArena, FlowGraphError> {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let base_weth = AssetId::erc20(Chain::Base, BASE_WETH_ADDR);
    let mainnet_weth = AssetId::erc20(Chain::EthereumMainnet, MAINNET_WETH_ADDR);

    let mut arena = FlowDagArena::with_capacity(1_100, 1_100);
    let bridge_fwd = arena.push_vertex(make_vertex(
        "bridge_eth_base".to_owned(),
        FlowNodeKind::Bridge,
        Chain::EthereumMainnet,
        PositionId::new("bridge_fwd").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            asset_family: "WETH".to_owned(),
            asset_in: mainnet_weth,
            asset_out: base_weth,
            amount: 50_000,
            amount_resolution: AmountResolution::Resolved,
            min_dest_amount: 49_800,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    ))?;
    let _ = arena.push_vertex(make_vertex(
        "bridge_base_eth".to_owned(),
        FlowNodeKind::Bridge,
        Chain::Base,
        PositionId::new("bridge_rev").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::Base,
            dest_chain: Chain::EthereumMainnet,
            asset_family: "WETH".to_owned(),
            asset_in: base_weth,
            asset_out: mainnet_weth,
            amount: 20_000,
            amount_resolution: AmountResolution::Resolved,
            min_dest_amount: 19_900,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    ))?;

    for idx in 0u32..250 {
        let pos_id = PositionId::new(format!("pos_{idx}")).ok();
        let chain = if idx < 125 {
            Chain::EthereumMainnet
        } else {
            Chain::Base
        };
        let sender = if idx >= 200 { ALT_OWNER } else { OWNER };
        let safety = if idx >= 200 {
            PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS)
        } else {
            PreAsyncSafetyFlags::default()
        };
        let read_idx = arena.push_vertex(make_vertex(
            format!("read_{idx}"),
            FlowNodeKind::OffchainRead,
            chain,
            pos_id.clone(),
            sender,
            safety,
            FlowNodePayload::OffchainRead {
                snapshot_id: B256::repeat_byte(0x01),
                target: ROUTER,
                selector: [0x11, 0x22, 0x33, 0x44],
                encoded_args: Bytes::new(),
            },
        ))?;
        let mut app_v = make_vertex(
            format!("approve_{idx}"),
            FlowNodeKind::Update,
            chain,
            pos_id.clone(),
            sender,
            safety,
            FlowNodePayload::Approval {
                token: BASE_USDC_ADDR,
                spender: ROUTER,
                amount: 1_000,
                requires_zero_reset: false,
            },
        );
        app_v.resources.push(ResourceAccess {
            key: ResourceKey::Allowance {
                chain,
                owner: OWNER,
                token: BASE_USDC_ADDR,
                spender: ROUTER,
            },
            mode: AccessMode::Write,
        });
        let app_idx = arena.push_vertex(app_v)?;
        let (asset, swap_out) = if chain == Chain::EthereumMainnet {
            (mainnet_weth, AssetId::native(Chain::EthereumMainnet))
        } else {
            (base_usdc, base_weth)
        };
        let (flow_kind, dir) = if idx.is_multiple_of(2) {
            (FlowNodeKind::Withdraw, FlowDirection::Supply)
        } else {
            (FlowNodeKind::Deposit, FlowDirection::Demand)
        };
        let flow_idx = arena.push_vertex(make_vertex(
            format!("flow_{idx}"),
            flow_kind,
            chain,
            pos_id.clone(),
            sender,
            safety,
            FlowNodePayload::TokenObligation {
                asset,
                direction: dir,
                amount: 2_000,
                min_child_output: 1_950,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        ))?;
        let swap_idx = arena.push_vertex(make_vertex(
            format!("swap_{idx}"),
            FlowNodeKind::ConvexSwap,
            chain,
            pos_id,
            sender,
            safety,
            FlowNodePayload::SwapLeg {
                asset_in: asset,
                asset_out: swap_out,
                amount_in: 500,
                expected_out: 495,
                min_amount_out: 490,
                exact_min_amount_out: None,
                max_slippage_bps: 30,
                isolated_gas_units: 140_000,
            },
        ))?;
        push_edge(&mut arena, read_idx, app_idx, DependencyKind::SnapshotGuard)?;
        push_edge(&mut arena, app_idx, flow_idx, DependencyKind::ResourceOrder)?;
        push_edge(&mut arena, flow_idx, swap_idx, DependencyKind::TokenFlow)?;
        if (125..160).contains(&idx) {
            arena.push_edge(FlowGraphEdge {
                from: bridge_fwd,
                to: flow_idx,
                kind: DependencyKind::AsyncBridgeArrival,
                asset: Some(base_weth),
                amount_raw: Some(100),
                base_value_raw: None,
            })?;
        }
    }
    Ok(arena)
}

// ============================================================================
// Pass 2 Differential Parity Tests
// ============================================================================

#[test]
fn pass2_netting_differential_parity_200x200_blocked() {
    let usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let cfg = FlowPlannerConfig::new(usdc);

    let mut arena = FlowDagArena::with_capacity(400, 400);
    let mut dems = Vec::with_capacity(200);
    let mut sups = Vec::with_capacity(200);
    for i in 0..200usize {
        dems.push(
            arena
                .push_vertex(make_vertex(
                    format!("dem_{i}"),
                    FlowNodeKind::Deposit,
                    Chain::Base,
                    PositionId::new(format!("pos_dem_{i}")).ok(),
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::TokenObligation {
                        asset: usdc,
                        direction: FlowDirection::Demand,
                        amount: 1_000,
                        min_child_output: 900,
                        entitlement: EntitlementClass::FungibleWallet,
                        checkpoint: CheckpointSensitivity::Insensitive,
                    },
                ))
                .expect("dem"),
        );
    }
    for i in 0..200usize {
        sups.push(
            arena
                .push_vertex(make_vertex(
                    format!("sup_{i}"),
                    FlowNodeKind::Withdraw,
                    Chain::Base,
                    PositionId::new(format!("pos_sup_{i}")).ok(),
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::TokenObligation {
                        asset: usdc,
                        direction: FlowDirection::Supply,
                        amount: 1_000,
                        min_child_output: 900,
                        entitlement: EntitlementClass::FungibleWallet,
                        checkpoint: CheckpointSensitivity::Insensitive,
                    },
                ))
                .expect("sup"),
        );
    }
    for i in 0..199usize {
        if let (Some(&d0), Some(&d1)) = (dems.get(i), dems.get(i + 1)) {
            push_edge(&mut arena, d0, d1, DependencyKind::ResourceOrder).expect("d edge");
        }
        if let (Some(&s0), Some(&s1)) = (sups.get(i), sups.get(i + 1)) {
            push_edge(&mut arena, s0, s1, DependencyKind::ResourceOrder).expect("s edge");
        }
    }
    if let (Some(&d_last), Some(&s_first)) = (dems.last(), sups.first()) {
        push_edge(&mut arena, d_last, s_first, DependencyKind::ResourceOrder).expect("link");
    }

    let mut fast_arena = arena.clone();
    let mut fast_acc = OptimizationAccumulator::default();
    run_pass2_netting(&mut fast_arena, &cfg, &mut fast_acc).expect("fast pass2 blocked");
    let mut ref_arena = arena.clone();
    let mut ref_acc = OptimizationAccumulator::default();
    ref_run_pass2_netting(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass2 blocked");
    assert_eq!(fast_arena, ref_arena, "200x200 blocked arena parity");
    assert_eq!(fast_acc, ref_acc, "200x200 blocked accumulator parity");
    assert_eq!(
        fast_acc.netted_flows.len(),
        0,
        "all 200x200 blocked pairs must remain unnetted"
    );
    let (fast_id, ref_id) = verify_full_plan_parity(arena, &cfg).expect("full plan parity");
    assert_eq!(fast_id, ref_id, "200x200 blocked PlanId parity");
}

#[test]
fn pass2_netting_differential_parity_200x200_mixed() {
    let usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let cfg = FlowPlannerConfig::new(usdc);

    let mut arena = FlowDagArena::with_capacity(400, 400);
    let mut dems = Vec::with_capacity(200);
    let mut sups = Vec::with_capacity(200);
    for i in 0..200u128 {
        dems.push(
            arena
                .push_vertex(make_vertex(
                    format!("mdem_{i}"),
                    FlowNodeKind::Deposit,
                    Chain::Base,
                    if i % 11 == 0 {
                        None
                    } else {
                        PositionId::new(format!("mpos_d_{i}")).ok()
                    },
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::TokenObligation {
                        asset: usdc,
                        direction: FlowDirection::Demand,
                        amount: 700 + (i % 9) * 150,
                        min_child_output: 650,
                        entitlement: EntitlementClass::FungibleWallet,
                        checkpoint: CheckpointSensitivity::Insensitive,
                    },
                ))
                .expect("mdem"),
        );
        sups.push(
            arena
                .push_vertex(make_vertex(
                    format!("msup_{i}"),
                    FlowNodeKind::Withdraw,
                    Chain::Base,
                    if i % 13 == 0 {
                        None
                    } else {
                        PositionId::new(format!("mpos_s_{i}")).ok()
                    },
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::TokenObligation {
                        asset: usdc,
                        direction: FlowDirection::Supply,
                        amount: 1_100 + (i % 7) * 120,
                        min_child_output: 650,
                        entitlement: EntitlementClass::FungibleWallet,
                        checkpoint: CheckpointSensitivity::Insensitive,
                    },
                ))
                .expect("msup"),
        );
    }
    for i in 0..99usize {
        if let (Some(&d0), Some(&d1)) = (dems.get(i), dems.get(i + 1)) {
            push_edge(&mut arena, d0, d1, DependencyKind::ResourceOrder).expect("d edge");
        }
    }
    for i in 0..199usize {
        if let (Some(&s0), Some(&s1)) = (sups.get(i), sups.get(i + 1)) {
            push_edge(&mut arena, s0, s1, DependencyKind::ResourceOrder).expect("s edge");
        }
    }
    if let (Some(&d99), Some(&s0)) = (dems.get(99), sups.first()) {
        push_edge(&mut arena, d99, s0, DependencyKind::ResourceOrder).expect("link");
    }

    let mut fast_arena = arena.clone();
    let mut fast_acc = OptimizationAccumulator::default();
    run_pass2_netting(&mut fast_arena, &cfg, &mut fast_acc).expect("fast pass2 mixed");
    let mut ref_arena = arena.clone();
    let mut ref_acc = OptimizationAccumulator::default();
    ref_run_pass2_netting(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass2 mixed");
    assert_eq!(fast_arena, ref_arena, "200x200 mixed arena parity");
    assert_eq!(fast_acc, ref_acc, "200x200 mixed accumulator parity");
    assert!(
        !fast_acc.netted_flows.is_empty(),
        "mixed 200x200 must net independent demanders"
    );
    let (fast_id, ref_id) = verify_full_plan_parity(arena, &cfg).expect("full plan parity");
    assert_eq!(fast_id, ref_id, "200x200 mixed PlanId parity");
}

#[expect(
    clippy::too_many_lines,
    reason = "cyclic/multi-chain/FC-06 parity test graph builder"
)]
fn build_cyclic_multichain_fc06_arena(
    base_usdc: AssetId,
    arb_usdc: AssetId,
    eth_weth: AssetId,
    snap_hash: B256,
) -> Result<FlowDagArena, FlowGraphError> {
    let mut arena = FlowDagArena::new();
    let make_ob = |label: &str, chain: Chain, asset: AssetId, dir: FlowDirection, amt: u128| {
        make_vertex(
            label.to_owned(),
            if dir == FlowDirection::Supply {
                FlowNodeKind::Withdraw
            } else {
                FlowNodeKind::Deposit
            },
            chain,
            PositionId::new(label).ok(),
            OWNER,
            PreAsyncSafetyFlags::default(),
            FlowNodePayload::TokenObligation {
                asset,
                direction: dir,
                amount: amt,
                min_child_output: amt.saturating_sub(100),
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        )
    };

    // Transitive cycle guard: D0 -> S1 and D1 -> S0; netting S0 -> D0 blocks (S1, D1)
    let s0 = arena.push_vertex(make_ob(
        "cyc_s0",
        Chain::Base,
        base_usdc,
        FlowDirection::Supply,
        1_000,
    ))?;
    let d0 = arena.push_vertex(make_ob(
        "cyc_d0",
        Chain::Base,
        base_usdc,
        FlowDirection::Demand,
        1_000,
    ))?;
    let s1 = arena.push_vertex(make_ob(
        "cyc_s1",
        Chain::Base,
        base_usdc,
        FlowDirection::Supply,
        1_000,
    ))?;
    let d1 = arena.push_vertex(make_ob(
        "cyc_d1",
        Chain::Base,
        base_usdc,
        FlowDirection::Demand,
        1_000,
    ))?;
    push_edge(&mut arena, d0, s1, DependencyKind::ResourceOrder)?;
    push_edge(&mut arena, d1, s0, DependencyKind::ResourceOrder)?;

    for (chain, asset, tag) in [
        (Chain::EthereumMainnet, eth_weth, "eth"),
        (Chain::ArbitrumOne, arb_usdc, "arb"),
    ] {
        for i in 0..6u128 {
            let _ = arena.push_vertex(make_ob(
                &format!("{tag}_s_{i}"),
                chain,
                asset,
                FlowDirection::Supply,
                500 + i * 100,
            ))?;
            let _ = arena.push_vertex(make_ob(
                &format!("{tag}_d_{i}"),
                chain,
                asset,
                FlowDirection::Demand,
                450 + i * 80,
            ))?;
        }
    }

    let claim_node = arena.push_vertex(make_vertex(
        "chk_claim".to_owned(),
        FlowNodeKind::Claim,
        Chain::Base,
        PositionId::new("chk_claim").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::GaugeClaim {
            protocol: ProtocolId::AerodromeSlipstream,
            gauge: GAUGE,
            reward_asset: base_usdc,
        },
    ))?;
    let chk_proof = CheckpointSensitivity::PreservedByWitness {
        proof: CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
            gauge: GAUGE,
            checkpoint_id: 7,
            checkpoint_node: claim_node,
        },
    };
    let rc_ent = EntitlementClass::RewardCheckpointed {
        gauge: GAUGE,
        checkpoint_id: 7,
    };
    let rc_s = arena.push_vertex(make_vertex(
        "rc_s".to_owned(),
        FlowNodeKind::Withdraw,
        Chain::Base,
        PositionId::new("rc_s").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::TokenObligation {
            asset: base_usdc,
            direction: FlowDirection::Supply,
            amount: 800,
            min_child_output: 700,
            entitlement: rc_ent,
            checkpoint: chk_proof,
        },
    ))?;
    let rc_d_unlinked = arena.push_vertex(make_vertex(
        "rc_d_unlinked".to_owned(),
        FlowNodeKind::Deposit,
        Chain::Base,
        PositionId::new("rc_d_unlinked").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::TokenObligation {
            asset: base_usdc,
            direction: FlowDirection::Demand,
            amount: 400,
            min_child_output: 300,
            entitlement: rc_ent,
            checkpoint: chk_proof,
        },
    ))?;
    let rc_d_linked = arena.push_vertex(make_vertex(
        "rc_d_linked".to_owned(),
        FlowNodeKind::Deposit,
        Chain::Base,
        PositionId::new("rc_d_linked").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::TokenObligation {
            asset: base_usdc,
            direction: FlowDirection::Demand,
            amount: 600,
            min_child_output: 500,
            entitlement: rc_ent,
            checkpoint: chk_proof,
        },
    ))?;
    push_edge(&mut arena, claim_node, rc_s, DependencyKind::ResourceOrder)?;
    push_edge(
        &mut arena,
        claim_node,
        rc_d_linked,
        DependencyKind::ResourceOrder,
    )?;
    push_edge(
        &mut arena,
        rc_d_unlinked,
        rc_s,
        DependencyKind::ResourceOrder,
    )?;

    let vs_proof = CheckpointSensitivity::PreservedByWitness {
        proof: CheckpointInvarianceProof::Erc4626ExactShareRate {
            vault: VAULT,
            snapshot_block_hash: snap_hash,
            total_assets: 1_000,
            total_shares: 1_000,
        },
    };
    let vs_ent = EntitlementClass::VaultShare { vault: VAULT };
    let _ = arena.push_vertex(make_vertex(
        "vs_s".to_owned(),
        FlowNodeKind::Withdraw,
        Chain::Base,
        PositionId::new("vs_s").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::TokenObligation {
            asset: base_usdc,
            direction: FlowDirection::Supply,
            amount: 500,
            min_child_output: 500,
            entitlement: vs_ent,
            checkpoint: vs_proof,
        },
    ))?;
    let _ = arena.push_vertex(make_vertex(
        "vs_d_bad".to_owned(),
        FlowNodeKind::Deposit,
        Chain::Base,
        PositionId::new("vs_d_bad").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::TokenObligation {
            asset: base_usdc,
            direction: FlowDirection::Demand,
            amount: 300,
            min_child_output: 300,
            entitlement: vs_ent,
            checkpoint: CheckpointSensitivity::RequiresOnchainCheckpoint {
                checkpoint_tag: B256::repeat_byte(0x99),
            },
        },
    ))?;
    let _ = arena.push_vertex(make_vertex(
        "vs_d_ok".to_owned(),
        FlowNodeKind::Deposit,
        Chain::Base,
        PositionId::new("vs_d_ok").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::TokenObligation {
            asset: base_usdc,
            direction: FlowDirection::Demand,
            amount: 400,
            min_child_output: 400,
            entitlement: vs_ent,
            checkpoint: vs_proof,
        },
    ))?;
    Ok(arena)
}

#[test]
fn pass2_netting_differential_parity_cyclic_multichain_and_fc06() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let arb_usdc = AssetId::erc20(Chain::ArbitrumOne, ARB_USDC_ADDR);
    let eth_weth = AssetId::erc20(Chain::EthereumMainnet, MAINNET_WETH_ADDR);
    let snap_hash = B256::repeat_byte(0xAB);

    let mut cfg = FlowPlannerConfig::new(base_usdc);
    cfg.asset_base_prices.insert(eth_weth, (3_000, 1));
    cfg.asset_base_prices.insert(arb_usdc, (1, 1));
    cfg.pinned_vault_rates.insert(
        (Chain::Base, VAULT),
        PinnedVaultRate {
            snapshot_block_hash: snap_hash,
            total_assets: 1_000,
            total_shares: 1_000,
        },
    );

    let arena = build_cyclic_multichain_fc06_arena(base_usdc, arb_usdc, eth_weth, snap_hash)
        .expect("build");

    let mut fast_arena = arena.clone();
    let mut fast_acc = OptimizationAccumulator::default();
    run_pass2_netting(&mut fast_arena, &cfg, &mut fast_acc).expect("fast pass2");
    let mut ref_arena = arena.clone();
    let mut ref_acc = OptimizationAccumulator::default();
    ref_run_pass2_netting(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass2");
    assert_eq!(fast_arena, ref_arena, "cyclic/multichain/fc06 arena parity");
    assert_eq!(fast_acc, ref_acc, "cyclic/multichain/fc06 acc/notes parity");
    let (fast_id, ref_id) = verify_full_plan_parity(arena, &cfg).expect("full plan parity");
    assert_eq!(fast_id, ref_id, "cyclic/multichain/fc06 PlanId parity");
}

#[test]
fn pass2_netting_differential_parity_random_dags() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let cfg = FlowPlannerConfig::new(base_usdc);

    for seed in 1u64..=12 {
        let mut rng = Lcg::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let n = 48usize;
        let mut g = FlowDagArena::with_capacity(n, n * 3);
        let mut nodes = Vec::with_capacity(n);
        for i in 0..n {
            let is_sup = rng.next_usize(2) == 0;
            let amt = 100u128 + u128::try_from(rng.next_usize(15)).unwrap_or(0) * 75;
            nodes.push(
                g.push_vertex(make_vertex(
                    format!("r2_{seed}_{i}"),
                    if is_sup {
                        FlowNodeKind::Withdraw
                    } else {
                        FlowNodeKind::Deposit
                    },
                    Chain::Base,
                    PositionId::new(format!("rp2_{i}")).ok(),
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::TokenObligation {
                        asset: base_usdc,
                        direction: if is_sup {
                            FlowDirection::Supply
                        } else {
                            FlowDirection::Demand
                        },
                        amount: amt,
                        min_child_output: 50,
                        entitlement: EntitlementClass::FungibleWallet,
                        checkpoint: CheckpointSensitivity::Insensitive,
                    },
                ))
                .expect("rand node"),
            );
        }
        add_random_dag_edges(&mut g, &nodes, &mut rng, DependencyKind::ResourceOrder)
            .expect("rand edges");

        let mut fast_arena = g.clone();
        let mut fast_acc = OptimizationAccumulator::default();
        run_pass2_netting(&mut fast_arena, &cfg, &mut fast_acc).expect("rand fast pass2");
        let mut ref_arena = g.clone();
        let mut ref_acc = OptimizationAccumulator::default();
        ref_run_pass2_netting(&mut ref_arena, &cfg, &mut ref_acc).expect("rand ref pass2");
        assert_eq!(fast_arena, ref_arena, "random pass2 seed {seed} arena");
        assert_eq!(fast_acc, ref_acc, "random pass2 seed {seed} acc");
        let (fast_id, ref_id) = verify_full_plan_parity(g, &cfg).expect("rand plan parity");
        assert_eq!(fast_id, ref_id, "random pass2 seed {seed} PlanId");
    }
}

// ============================================================================
// Pass 1 Differential Parity Tests
// ============================================================================

fn push_read_pair(
    arena: &mut FlowDagArena,
    i: usize,
) -> Result<(GraphIdx, GraphIdx), FlowGraphError> {
    let read = arena.push_vertex(make_vertex(
        format!("r_{i}"),
        FlowNodeKind::OffchainRead,
        Chain::Base,
        PositionId::new(format!("pr_{i}")).ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::OffchainRead {
            snapshot_id: B256::repeat_byte(0x01),
            target: ROUTER,
            selector: [0x11, 0x22, 0x33, 0x44],
            encoded_args: Bytes::new(),
        },
    ))?;
    let write = arena.push_vertex(make_generic_write(format!("wr_{i}"), Chain::Base))?;
    Ok((read, write))
}

/// Each identical read is immediately followed by its own write in arena order.
fn build_read_pairs(
    count: usize,
    links: &[(GraphIdx, GraphIdx)],
) -> Result<FlowDagArena, FlowGraphError> {
    let mut arena = FlowDagArena::new();
    for i in 0..count {
        let (read, write) = push_read_pair(&mut arena, i)?;
        push_edge(&mut arena, read, write, DependencyKind::SnapshotGuard)?;
    }
    for &(from, to) in links {
        push_edge(&mut arena, from, to, DependencyKind::SnapshotGuard)?;
    }
    Ok(arena)
}

#[test]
fn pass1_pooling_differential_parity_read_chains_and_misses() {
    let cfg = FlowPlannerConfig::new(AssetId::erc20(Chain::Base, BASE_USDC_ADDR));
    let check = |case: &str, count, links: &[(GraphIdx, GraphIdx)], pooled| {
        let arena = build_read_pairs(count, links).expect("read pairs");
        let mut actual = arena.clone();
        let mut expected = arena.clone();
        let mut acc = OptimizationAccumulator::default();
        let mut ref_acc = OptimizationAccumulator::default();
        run_pass1_pooling(&mut actual, &cfg, &mut acc).expect("pool reads");
        ref_run_pass1_pooling(&mut expected, &cfg, &mut ref_acc).expect("reference pooling");
        assert_eq!(acc.pooled_reads_count, pooled, "{case} pooled reads");
        assert_eq!(actual, expected, "{case} arena and edge order");
        assert_eq!(acc, ref_acc, "{case} accumulator");
        let (id, ref_id) = verify_full_plan_parity(arena, &cfg).expect("plan read pairs");
        assert_eq!(id, ref_id, "{case} plan ID");
    };
    let [r0, w0, r1, w1, r2, w2, r3, w3, r4, w4] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map(GraphIdx);
    check("singleton", 1, &[], 0);
    check("pair", 2, &[(w0, r1)], 0);
    check("independent", 4, &[], 3);
    check("forward", 4, &[(w0, r1), (w1, r2), (w2, r3)], 0);
    check("reverse", 4, &[(w3, r2), (w2, r1), (w1, r0)], 0);
    check("reordered", 4, &[(w2, r0), (w0, r3), (w3, r1)], 0);
    check("direct edges", 4, &[(r0, r1), (r1, r2), (r2, r3)], 3);
    check("direction change", 3, &[(w0, r1), (w2, r1)], 1);
    check("independent tail", 4, &[(w0, r1), (w1, r2)], 1);
    check(
        "merge into r1",
        4,
        &[(w0, r1), (w1, r2), (w0, r3), (w3, r2)],
        1,
    );
    // The witness w0 -> r1 falls outside the bounded second-hop scan.
    check(
        "high fanout",
        5,
        &[
            (w0, w1),
            (w0, w2),
            (w0, w3),
            (w0, w4),
            (w0, r1),
            (w1, r2),
            (w2, r3),
            (w3, r4),
        ],
        0,
    );
}

#[test]
fn pass1_read_chain_rejects_cyclic_witnesses() {
    let cfg = FlowPlannerConfig::new(AssetId::erc20(Chain::Base, BASE_USDC_ADDR));
    let [a, b, wb, c] = [0, 2, 3, 4].map(GraphIdx);
    // The planner rejects both inputs before pooling. Standalone Pass 1 must
    // still merge a direct neighbor when the apparent two-hop chain uses
    // a self-loop (a -> a -> b) or another candidate (a -> c -> b -> wb -> c).
    for (links, merged) in [
        ([(a, a), (a, b), (wb, c)], b),
        ([(a, c), (c, b), (wb, c)], c),
    ] {
        let mut arena = build_read_pairs(3, &links).expect("cyclic reads");
        let error = run_reference_full_plan_id(arena.clone(), &cfg).expect_err("cycle");
        assert!(matches!(error, FlowGraphError::CycleDetected { .. }));
        let result = FlowPlanner::new(cfg.clone()).plan(arena.clone(), Vec::new());
        assert_eq!(result.err(), Some(error), "cycle path for {links:?}");

        let mut acc = OptimizationAccumulator::default();
        run_pass1_pooling(&mut arena, &cfg, &mut acc).expect("standalone pooling");
        assert_eq!(acc.pooled_reads_count, 1, "direct merge for {links:?}");
        assert_eq!(
            arena.get(merged).expect("merged read").state,
            NodeStateDto::OptimizedAway
        );
    }
}

#[test]
fn pass1_pooling_differential_parity_k200_chained_writes() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let base_weth = AssetId::erc20(Chain::Base, BASE_WETH_ADDR);
    let cfg = FlowPlannerConfig::new(base_usdc);

    let mut chained = FlowDagArena::with_capacity(1_200, 1_200);
    let mut prev_r: Option<GraphIdx> = None;
    let mut prev_a: Option<GraphIdx> = None;
    let mut prev_c: Option<GraphIdx> = None;
    for i in 0..200usize {
        let (r, wr) = push_read_pair(&mut chained, i).expect("read and write");
        if let Some(p) = prev_r {
            push_edge(&mut chained, p, r, DependencyKind::SnapshotGuard).expect("pr");
        }
        push_edge(&mut chained, r, wr, DependencyKind::SnapshotGuard).expect("rw");
        prev_r = Some(wr);

        let a = chained
            .push_vertex(make_vertex(
                format!("a_{i}"),
                FlowNodeKind::Update,
                Chain::EthereumMainnet,
                PositionId::new(format!("pa_{i}")).ok(),
                OWNER,
                PreAsyncSafetyFlags::default(),
                FlowNodePayload::Approval {
                    token: MAINNET_USDT_ADDRESS,
                    spender: ROUTER,
                    amount: 500,
                    requires_zero_reset: false,
                },
            ))
            .expect("a");
        let wa = chained
            .push_vertex(make_generic_write(
                format!("wa_{i}"),
                Chain::EthereumMainnet,
            ))
            .expect("wa");
        if let Some(p) = prev_a {
            push_edge(&mut chained, p, a, DependencyKind::ResourceOrder).expect("pa");
        }
        push_edge(&mut chained, a, wa, DependencyKind::ResourceOrder).expect("aw");
        prev_a = Some(wa);

        let c = chained
            .push_vertex(make_vertex(
                format!("c_{i}"),
                FlowNodeKind::Claim,
                Chain::Base,
                PositionId::new(format!("pc_{i}")).ok(),
                OWNER,
                PreAsyncSafetyFlags::default(),
                FlowNodePayload::GaugeClaim {
                    protocol: ProtocolId::AerodromeSlipstream,
                    gauge: GAUGE,
                    reward_asset: base_weth,
                },
            ))
            .expect("c");
        let wc = chained
            .push_vertex(make_generic_write(format!("wc_{i}"), Chain::Base))
            .expect("wc");
        if let Some(p) = prev_c {
            push_edge(&mut chained, p, c, DependencyKind::ResourceOrder).expect("pc");
        }
        push_edge(&mut chained, c, wc, DependencyKind::ResourceOrder).expect("cw");
        prev_c = Some(wc);
    }

    let mut fast_arena = chained.clone();
    let mut fast_acc = OptimizationAccumulator::default();
    run_pass1_pooling(&mut fast_arena, &cfg, &mut fast_acc).expect("fast pass1 chained");
    let mut ref_arena = chained.clone();
    let mut ref_acc = OptimizationAccumulator::default();
    ref_run_pass1_pooling(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass1 chained");
    assert_eq!(fast_arena, ref_arena, "k=200 chained pass1 arena parity");
    assert_eq!(fast_acc, ref_acc, "k=200 chained pass1 acc parity");
    let (fast_id, ref_id) = verify_full_plan_parity(chained, &cfg).expect("full plan parity");
    assert_eq!(fast_id, ref_id, "k=200 chained pass1 PlanId parity");
}

fn build_pass1_partial_merges_and_diamonds() -> Result<FlowDagArena, FlowGraphError> {
    let mut arena = FlowDagArena::new();
    let mut rev_reads = Vec::with_capacity(60);
    let mut rev_writes = Vec::with_capacity(60);
    for i in 0..60usize {
        rev_reads.push(arena.push_vertex(make_vertex(
            format!("rev_r_{i}"),
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            OWNER,
            PreAsyncSafetyFlags::default(),
            FlowNodePayload::OffchainRead {
                snapshot_id: B256::repeat_byte(0x02),
                target: ROUTER,
                selector: [0xaa, 0xbb, 0xcc, 0xdd],
                encoded_args: Bytes::new(),
            },
        ))?);
        rev_writes.push(arena.push_vertex(make_generic_write(format!("rev_w_{i}"), Chain::Base))?);
    }
    for i in (1..60usize).rev() {
        if let (Some(&ri), Some(&wi), Some(&r_prev)) =
            (rev_reads.get(i), rev_writes.get(i), rev_reads.get(i - 1))
        {
            push_edge(&mut arena, ri, wi, DependencyKind::SnapshotGuard)?;
            push_edge(&mut arena, wi, r_prev, DependencyKind::SnapshotGuard)?;
        }
    }

    for track in 0..3usize {
        let mut prev_node: Option<GraphIdx> = None;
        for step in 0..10usize {
            let r = arena.push_vertex(make_vertex(
                format!("pt_{track}_{step}"),
                FlowNodeKind::OffchainRead,
                Chain::Base,
                None,
                OWNER,
                PreAsyncSafetyFlags::default(),
                FlowNodePayload::OffchainRead {
                    snapshot_id: B256::repeat_byte(0x03),
                    target: ROUTER,
                    selector: [0xde, 0xad, 0xbe, 0xef],
                    encoded_args: Bytes::new(),
                },
            ))?;
            if let Some(p) = prev_node {
                if step % 3 == 0 {
                    push_edge(&mut arena, p, r, DependencyKind::SnapshotGuard)?;
                } else {
                    let d1 = arena.push_vertex(make_generic_write(
                        format!("dia1_{track}_{step}"),
                        Chain::Base,
                    ))?;
                    let d2 = arena.push_vertex(make_generic_write(
                        format!("dia2_{track}_{step}"),
                        Chain::Base,
                    ))?;
                    push_edge(&mut arena, p, d1, DependencyKind::SnapshotGuard)?;
                    push_edge(&mut arena, p, d2, DependencyKind::SnapshotGuard)?;
                    push_edge(&mut arena, d1, r, DependencyKind::SnapshotGuard)?;
                    push_edge(&mut arena, d2, r, DependencyKind::SnapshotGuard)?;
                    if step % 2 == 0 {
                        push_edge(&mut arena, p, r, DependencyKind::SnapshotGuard)?;
                    }
                }
            }
            prev_node = Some(r);
        }
    }

    // Cross-group cycle guard: A1 -> B1, B2 -> A2
    let make_r = |label: &str, snap: u8, sel: [u8; 4]| {
        make_vertex(
            label.to_owned(),
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            OWNER,
            PreAsyncSafetyFlags::default(),
            FlowNodePayload::OffchainRead {
                snapshot_id: B256::repeat_byte(snap),
                target: ROUTER,
                selector: sel,
                encoded_args: Bytes::new(),
            },
        )
    };
    let a1 = arena.push_vertex(make_r("xg_a1", 0x04, [1, 2, 3, 4]))?;
    let a2 = arena.push_vertex(make_r("xg_a2", 0x04, [1, 2, 3, 4]))?;
    let b1 = arena.push_vertex(make_r("xg_b1", 0x05, [5, 6, 7, 8]))?;
    let b2 = arena.push_vertex(make_r("xg_b2", 0x05, [5, 6, 7, 8]))?;
    push_edge(&mut arena, a1, b1, DependencyKind::SnapshotGuard)?;
    push_edge(&mut arena, b2, a2, DependencyKind::SnapshotGuard)?;
    Ok(arena)
}

#[test]
fn pass1_pooling_differential_parity_partial_merges_and_diamonds() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let cfg = FlowPlannerConfig::new(base_usdc);
    let complex = build_pass1_partial_merges_and_diamonds().expect("build complex");

    let mut fast_arena = complex.clone();
    let mut fast_acc = OptimizationAccumulator::default();
    run_pass1_pooling(&mut fast_arena, &cfg, &mut fast_acc).expect("fast pass1 complex");
    let mut ref_arena = complex.clone();
    let mut ref_acc = OptimizationAccumulator::default();
    ref_run_pass1_pooling(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass1 complex");
    assert_eq!(
        fast_arena, ref_arena,
        "pass1 complex reverse/diamond/cross-group parity"
    );
    assert_eq!(fast_acc, ref_acc, "pass1 complex acc parity");
    let (fast_id, ref_id) = verify_full_plan_parity(complex, &cfg).expect("full plan parity");
    assert_eq!(fast_id, ref_id, "pass1 complex PlanId parity");
}

#[test]
fn pass1_pooling_differential_parity_random_dags() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let base_weth = AssetId::erc20(Chain::Base, BASE_WETH_ADDR);
    let cfg = FlowPlannerConfig::new(base_usdc);

    for seed in 1u64..=12 {
        let mut rng = Lcg::new(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
        let n = 64usize;
        let mut g = FlowDagArena::with_capacity(n, n * 3);
        let mut nodes = Vec::with_capacity(n);
        for i in 0..n {
            let v = match rng.next_usize(4) {
                0 => make_vertex(
                    format!("rr_{seed}_{i}"),
                    FlowNodeKind::OffchainRead,
                    Chain::Base,
                    None,
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::OffchainRead {
                        snapshot_id: B256::repeat_byte(if rng.next_usize(2) == 0 { 1 } else { 2 }),
                        target: ROUTER,
                        selector: [0x11, 0x22, 0x33, 0x44],
                        encoded_args: Bytes::new(),
                    },
                ),
                1 => make_vertex(
                    format!("ra_{seed}_{i}"),
                    FlowNodeKind::Update,
                    Chain::Base,
                    None,
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::Approval {
                        token: BASE_USDC_ADDR,
                        spender: ROUTER,
                        amount: 100 + u128::try_from(i).unwrap_or(0),
                        requires_zero_reset: false,
                    },
                ),
                2 => make_vertex(
                    format!("rc_{seed}_{i}"),
                    FlowNodeKind::Claim,
                    Chain::Base,
                    None,
                    OWNER,
                    PreAsyncSafetyFlags::default(),
                    FlowNodePayload::GaugeClaim {
                        protocol: ProtocolId::AerodromeSlipstream,
                        gauge: GAUGE,
                        reward_asset: base_weth,
                    },
                ),
                _ => make_generic_write(format!("rw_{seed}_{i}"), Chain::Base),
            };
            nodes.push(g.push_vertex(v).expect("rand p1 node"));
        }
        add_random_dag_edges(&mut g, &nodes, &mut rng, DependencyKind::SnapshotGuard)
            .expect("rand edges");

        let mut fast_arena = g.clone();
        let mut fast_acc = OptimizationAccumulator::default();
        run_pass1_pooling(&mut fast_arena, &cfg, &mut fast_acc).expect("rand fast pass1");
        let mut ref_arena = g.clone();
        let mut ref_acc = OptimizationAccumulator::default();
        ref_run_pass1_pooling(&mut ref_arena, &cfg, &mut ref_acc).expect("rand ref pass1");
        assert_eq!(fast_arena, ref_arena, "random pass1 seed {seed} arena");
        assert_eq!(fast_acc, ref_acc, "random pass1 seed {seed} acc");
        let (fast_id, ref_id) = verify_full_plan_parity(g, &cfg).expect("rand plan parity");
        assert_eq!(fast_id, ref_id, "random pass1 seed {seed} PlanId");
    }
}

// ============================================================================
// Pass 3 Differential Parity Tests
// ============================================================================

#[test]
fn pass3_swap_merge_differential_parity_g200_disjoint_and_dependent() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let mut arena = FlowDagArena::with_capacity(850, 1_300);
    let mut quotes = BTreeMap::new();
    let mut prev_anchor: Option<GraphIdx> = None;

    for g in 0..200u32 {
        let asset_in = AssetId::erc20(Chain::Base, addr_from_u32(g * 2 + 1));
        let asset_out = AssetId::erc20(Chain::Base, addr_from_u32(g * 2 + 2));
        let pre = arena
            .push_vertex(make_vertex(
                format!("p3_pre_{g}"),
                FlowNodeKind::OffchainRead,
                Chain::Base,
                None,
                OWNER,
                PreAsyncSafetyFlags::default(),
                FlowNodePayload::Generic,
            ))
            .expect("pre");
        let s1 = arena
            .push_vertex(make_swap_vertex(
                &format!("p3_s_{g}_a"),
                asset_in,
                asset_out,
            ))
            .expect("s1");
        let s2 = arena
            .push_vertex(make_swap_vertex(
                &format!("p3_s_{g}_b"),
                asset_in,
                asset_out,
            ))
            .expect("s2");
        let post = arena
            .push_vertex(make_generic_write(format!("p3_post_{g}"), Chain::Base))
            .expect("post");

        push_edge(&mut arena, pre, s1, DependencyKind::TokenFlow).expect("e1");
        push_edge(&mut arena, pre, s2, DependencyKind::TokenFlow).expect("e2");
        if g % 2 == 0 {
            push_edge(&mut arena, pre, s1, DependencyKind::ResourceOrder).expect("dup1");
            push_edge(&mut arena, s2, post, DependencyKind::ResourceOrder).expect("dup2");
        }
        push_edge(&mut arena, s1, post, DependencyKind::TokenFlow).expect("e3");
        push_edge(&mut arena, s2, post, DependencyKind::TokenFlow).expect("e4");

        if g >= 100
            && let Some(prev) = prev_anchor
        {
            push_edge(&mut arena, prev, pre, DependencyKind::TokenFlow).expect("chain");
        }
        if g % 7 == 0 {
            push_edge(&mut arena, s1, s2, DependencyKind::TokenFlow).expect("direct block");
        } else if g % 11 == 0 {
            let mid = arena
                .push_vertex(make_generic_write(format!("p3_mid_{g}"), Chain::Base))
                .expect("mid");
            push_edge(&mut arena, s1, mid, DependencyKind::TokenFlow).expect("mid1");
            push_edge(&mut arena, mid, s2, DependencyKind::TokenFlow).expect("mid2");
        }
        prev_anchor = Some(post);

        quotes.insert(
            (Chain::Base, asset_in, asset_out, 1_000),
            SwapGroupQuote {
                merged_expected_out: 992,
                merged_gas_units: 200_000,
                gas_price_out_num: 1,
                gas_price_out_den: 100_000,
            },
        );
    }

    let mut cfg = FlowPlannerConfig::new(base_usdc);
    cfg.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(quotes);

    let mut fast_arena = arena.clone();
    let mut fast_acc = OptimizationAccumulator::default();
    run_pass3_swap_merge(&mut fast_arena, &cfg, &mut fast_acc).expect("fast pass3 g=200");
    let mut ref_arena = arena.clone();
    let mut ref_acc = OptimizationAccumulator::default();
    ref_run_pass3_swap_merge(&mut ref_arena, &cfg, &mut ref_acc).expect("ref pass3 g=200");
    assert_eq!(fast_arena, ref_arena, "g=200 pass3 arena parity");
    assert_eq!(fast_acc, ref_acc, "g=200 pass3 acc parity");
    let (fast_id, ref_id) = verify_full_plan_parity(arena, &cfg).expect("full plan parity");
    assert_eq!(fast_id, ref_id, "g=200 pass3 PlanId parity");
}

#[test]
fn pass3_swap_merge_differential_parity_cross_group_cycles_and_levels() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let mut arena = FlowDagArena::new();
    let mut quotes = BTreeMap::new();
    let a_in = AssetId::erc20(Chain::Base, addr_from_u32(9_001));
    let a_out = AssetId::erc20(Chain::Base, addr_from_u32(9_002));
    let b_in = AssetId::erc20(Chain::Base, addr_from_u32(9_003));
    let b_out = AssetId::erc20(Chain::Base, addr_from_u32(9_004));

    let a1 = arena
        .push_vertex(make_swap_vertex("xa1", a_in, a_out))
        .expect("a1");
    let a2 = arena
        .push_vertex(make_swap_vertex("xa2", a_in, a_out))
        .expect("a2");
    let b1 = arena
        .push_vertex(make_swap_vertex("xb1", b_in, b_out))
        .expect("b1");
    let b2 = arena
        .push_vertex(make_swap_vertex("xb2", b_in, b_out))
        .expect("b2");

    let mut chain_prev = b2;
    for k in 0..5usize {
        let mid = arena
            .push_vertex(make_generic_write(format!("xchain_{k}"), Chain::Base))
            .expect("xchain");
        push_edge(&mut arena, chain_prev, mid, DependencyKind::TokenFlow).expect("chain");
        chain_prev = mid;
    }
    push_edge(&mut arena, chain_prev, a2, DependencyKind::TokenFlow).expect("chain end");

    let d_l = arena
        .push_vertex(make_generic_write("xd_l".to_owned(), Chain::Base))
        .expect("xd_l");
    let d_r = arena
        .push_vertex(make_generic_write("xd_r".to_owned(), Chain::Base))
        .expect("xd_r");
    push_edge(&mut arena, a1, d_l, DependencyKind::TokenFlow).expect("dl1");
    push_edge(&mut arena, a1, d_r, DependencyKind::TokenFlow).expect("dr1");
    push_edge(&mut arena, d_l, b1, DependencyKind::TokenFlow).expect("dl2");
    push_edge(&mut arena, d_r, b1, DependencyKind::TokenFlow).expect("dr2");

    for (ai, ao) in [(a_in, a_out), (b_in, b_out)] {
        quotes.insert(
            (Chain::Base, ai, ao, 1_000),
            SwapGroupQuote {
                merged_expected_out: 992,
                merged_gas_units: 200_000,
                gas_price_out_num: 0,
                gas_price_out_den: 1,
            },
        );
    }
    let mut cfg = FlowPlannerConfig::new(base_usdc);
    cfg.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(quotes);

    let mut fast_arena = arena.clone();
    let mut fast_acc = OptimizationAccumulator::default();
    run_pass3_swap_merge(&mut fast_arena, &cfg, &mut fast_acc).expect("fast xgraph");
    let mut ref_arena = arena.clone();
    let mut ref_acc = OptimizationAccumulator::default();
    ref_run_pass3_swap_merge(&mut ref_arena, &cfg, &mut ref_acc).expect("ref xgraph");
    assert_eq!(
        fast_arena, ref_arena,
        "cross-group cycle + deep level bump arena parity"
    );
    assert_eq!(fast_acc, ref_acc, "cross-group cycle acc parity");
    assert_eq!(
        fast_acc.merged_swap_groups, 1,
        "Group A merges while Group B MUST be blocked to prevent transitive cycle"
    );
    let (fast_id, ref_id) = verify_full_plan_parity(arena, &cfg).expect("full plan parity");
    assert_eq!(fast_id, ref_id, "cross-group cycle PlanId parity");
}

#[test]
fn pass3_swap_merge_differential_parity_random_dags() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let mut cfg = FlowPlannerConfig::new(base_usdc);
    cfg.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;

    for seed in 1u64..=12 {
        let mut rng = Lcg::new(seed.wrapping_mul(0xBF58_476D_1CE4_E5B9));
        let mut g = FlowDagArena::new();
        let mut nodes = Vec::new();
        for grp in 0..24u32 {
            let ai = AssetId::erc20(Chain::Base, addr_from_u32(20_000 + grp * 2));
            let ao = AssetId::erc20(Chain::Base, addr_from_u32(20_001 + grp * 2));
            let members_in_grp = 2 + rng.next_usize(3);
            for m in 0..members_in_grp {
                nodes.push(
                    g.push_vertex(make_swap_vertex(&format!("rg_{seed}_{grp}_{m}"), ai, ao))
                        .expect("rand swap"),
                );
            }
        }
        for k in 0..16usize {
            nodes.push(
                g.push_vertex(make_generic_write(format!("rglue_{seed}_{k}"), Chain::Base))
                    .expect("glue"),
            );
        }
        add_random_dag_edges(&mut g, &nodes, &mut rng, DependencyKind::TokenFlow)
            .expect("rand edges");

        let mut fast_arena = g.clone();
        let mut fast_acc = OptimizationAccumulator::default();
        run_pass3_swap_merge(&mut fast_arena, &cfg, &mut fast_acc).expect("rand fast pass3");
        let mut ref_arena = g.clone();
        let mut ref_acc = OptimizationAccumulator::default();
        ref_run_pass3_swap_merge(&mut ref_arena, &cfg, &mut ref_acc).expect("rand ref pass3");
        assert_eq!(fast_arena, ref_arena, "random pass3 seed {seed} arena");
        assert_eq!(fast_acc, ref_acc, "random pass3 seed {seed} acc");
        let (fast_id, ref_id) = verify_full_plan_parity(g, &cfg).expect("rand plan parity");
        assert_eq!(fast_id, ref_id, "random pass3 seed {seed} PlanId");
    }
}

// ============================================================================
// Full FlowPlanner::plan() BLAKE3 PlanId Parity (250-pos Fixture + Stress DAG)
// ============================================================================

#[test]
fn full_plan_blake3_plan_id_parity_250pos_fixtures() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let fixture = build_250_position_fixture_dag().expect("250pos fixture");

    let mut cfg_par = FlowPlannerConfig::new(base_usdc);
    cfg_par.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
    cfg_par.reserved_native_gas_wei.insert(
        (Chain::Base, ALT_OWNER),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI,
    );
    cfg_par.observed_balances.insert(
        (Chain::Base, ALT_OWNER, AssetId::native(Chain::Base)),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_mul(500),
    );
    cfg_par
        .observed_balances
        .insert((Chain::Base, OWNER, base_usdc), 1_000_000_000);
    let (fast_par, ref_par) = verify_full_plan_parity(fixture.clone(), &cfg_par).expect("par");
    assert_eq!(fast_par, ref_par, "250pos ParallelPreAsync PlanId parity");

    let mut cfg_seq = FlowPlannerConfig::new(base_usdc);
    cfg_seq.async_strategy = AsyncExecutionStrategy::SequentialSourceFirst;
    cfg_seq.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
    let (fast_seq, ref_seq) = verify_full_plan_parity(fixture, &cfg_seq).expect("seq");
    assert_eq!(
        fast_seq, ref_seq,
        "250pos SequentialSourceFirst PlanId parity"
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "combined 5-pass stress parity fixture builder"
)]
fn build_combined_stress_arena(
    base_usdc: AssetId,
) -> Result<(FlowDagArena, FlowPlannerConfig), FlowGraphError> {
    let mut stress = FlowDagArena::with_capacity(1_600, 2_000);
    let mut quotes = BTreeMap::new();

    let mut prev_r: Option<GraphIdx> = None;
    for i in 0..150usize {
        let r = stress.push_vertex(make_vertex(
            format!("cr_{i}"),
            FlowNodeKind::OffchainRead,
            Chain::Base,
            PositionId::new(format!("cr_{i}")).ok(),
            OWNER,
            PreAsyncSafetyFlags::default(),
            FlowNodePayload::OffchainRead {
                snapshot_id: B256::repeat_byte(0x09),
                target: ROUTER,
                selector: [0xaa, 0xbb, 0xcc, 0xdd],
                encoded_args: Bytes::new(),
            },
        ))?;
        let w = stress.push_vertex(make_generic_write(format!("cw_{i}"), Chain::Base))?;
        if let Some(p) = prev_r {
            push_edge(&mut stress, p, r, DependencyKind::SnapshotGuard)?;
        }
        push_edge(&mut stress, r, w, DependencyKind::SnapshotGuard)?;
        prev_r = Some(w);
    }

    let mut dems = Vec::with_capacity(120);
    let mut sups = Vec::with_capacity(120);
    for i in 0..120u128 {
        dems.push(stress.push_vertex(make_vertex(
            format!("cd_{i}"),
            FlowNodeKind::Deposit,
            Chain::Base,
            PositionId::new(format!("cd_{i}")).ok(),
            OWNER,
            PreAsyncSafetyFlags::default(),
            FlowNodePayload::TokenObligation {
                asset: base_usdc,
                direction: FlowDirection::Demand,
                amount: 1_000 + (i % 5) * 100,
                min_child_output: 900,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        ))?);
        sups.push(stress.push_vertex(make_vertex(
            format!("cs_{i}"),
            FlowNodeKind::Withdraw,
            Chain::Base,
            PositionId::new(format!("cs_{i}")).ok(),
            OWNER,
            PreAsyncSafetyFlags::default(),
            FlowNodePayload::TokenObligation {
                asset: base_usdc,
                direction: FlowDirection::Supply,
                amount: 1_100 + (i % 4) * 100,
                min_child_output: 900,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        ))?);
    }
    for i in 0..79usize {
        if let (Some(&d0), Some(&d1)) = (dems.get(i), dems.get(i + 1)) {
            push_edge(&mut stress, d0, d1, DependencyKind::ResourceOrder)?;
        }
    }
    for i in 0..119usize {
        if let (Some(&s0), Some(&s1)) = (sups.get(i), sups.get(i + 1)) {
            push_edge(&mut stress, s0, s1, DependencyKind::ResourceOrder)?;
        }
    }
    if let (Some(&d79), Some(&s0)) = (dems.get(79), sups.first()) {
        push_edge(&mut stress, d79, s0, DependencyKind::ResourceOrder)?;
    }

    let mut prev_swap_anchor: Option<GraphIdx> = None;
    for i in 0..150u32 {
        let ai = AssetId::erc20(Chain::Base, addr_from_u32(60_000 + i * 2));
        let ao = AssetId::erc20(Chain::Base, addr_from_u32(60_001 + i * 2));
        let s1 = stress.push_vertex(make_swap_vertex(&format!("csw_{i}_a"), ai, ao))?;
        let s2 = stress.push_vertex(make_swap_vertex(&format!("csw_{i}_b"), ai, ao))?;
        let post = stress.push_vertex(make_generic_write(format!("csw_post_{i}"), Chain::Base))?;
        if i >= 75
            && let Some(prev) = prev_swap_anchor
        {
            push_edge(&mut stress, prev, s1, DependencyKind::TokenFlow)?;
            push_edge(&mut stress, prev, s2, DependencyKind::TokenFlow)?;
        }
        if i % 9 == 0 {
            push_edge(&mut stress, s1, s2, DependencyKind::TokenFlow)?;
        }
        push_edge(&mut stress, s1, post, DependencyKind::TokenFlow)?;
        push_edge(&mut stress, s2, post, DependencyKind::TokenFlow)?;
        prev_swap_anchor = Some(post);

        quotes.insert(
            (Chain::Base, ai, ao, 1_000),
            SwapGroupQuote {
                merged_expected_out: 992,
                merged_gas_units: 200_000,
                gas_price_out_num: 1,
                gas_price_out_den: 100_000,
            },
        );
    }

    let mut cfg = FlowPlannerConfig::new(base_usdc);
    cfg.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(quotes);
    cfg.observed_balances
        .insert((Chain::Base, OWNER, base_usdc), 1_000_000_000);
    Ok((stress, cfg))
}

#[test]
fn full_plan_blake3_plan_id_parity_combined_stress() {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let (stress, cfg) = build_combined_stress_arena(base_usdc).expect("build stress");
    let (fast_id, ref_id) = verify_full_plan_parity(stress, &cfg).expect("stress parity");
    assert_eq!(fast_id, ref_id, "combined stress 5-pass PlanId parity");
}

//! Residual deficit and policy spend-bucket extraction (`RouteQuery` seam, design §5.4.5).
//!
//! Computes deterministic [`RouteQuery`] items (`RouteQueryKind::SpendBucket` and
//! `RouteQueryKind::CoverDeficit`) after netting available holder inventory, while cleanly
//! excluding:
//! - target-asset self-swaps (`asset_in == asset_out`), and
//! - sub-threshold dust amounts (`amount == 0 || amount < dust_threshold(asset)`).
//!
//! Zero `dyn`, zero `unsafe`, zero panics, and zero non-test clones.

#![deny(clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::BTreeMap;

use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_execution_ir::model::{
    BucketId, HolderRef, IntentIndex, RouteQuery, RouteQueryId, RouteQueryKind,
};
use smallvec::SmallVec;

use crate::dag::{FlowDagArena, FlowDirection, FlowNodePayload};
use crate::error::FlowGraphError;

/// Policy bucket supply requesting conversion into a target asset (`RouteQueryKind::SpendBucket`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketSupply {
    /// Owning holder and chain.
    pub holder: HolderRef,
    /// Policy bucket identifier.
    pub bucket: BucketId,
    /// Source asset held in the bucket.
    pub asset_in: AssetId,
    /// Raw amount of `asset_in` to spend.
    pub amount_in: U256,
    /// Target asset requested by the policy bucket.
    pub asset_out: AssetId,
    /// Originating intent index.
    pub demand: IntentIndex,
}

/// Token demand for an intent covered first from available holder inventory and then via
/// `RouteQueryKind::CoverDeficit` when a non-dust residual remains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentDemand {
    /// Owning holder and chain.
    pub holder: HolderRef,
    /// Originating intent index.
    pub demand: IntentIndex,
    /// Preferred funding asset used to buy `asset_out` if inventory falls short.
    pub funding_asset: AssetId,
    /// Target asset required by the intent.
    pub asset_out: AssetId,
    /// Gross amount of `asset_out` required.
    pub required_amount: U256,
}

/// Dust filtering policy applied during residual extraction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DustPolicy {
    /// Default minimum non-dust threshold (raw smallest units) when an asset has no explicit
    /// override. Amounts strictly below this threshold (or zero) are skipped.
    pub default_min_amount: U256,
    /// Per-asset minimum non-dust thresholds overriding `default_min_amount`.
    pub per_asset_min_amount: BTreeMap<AssetId, U256>,
}

impl DustPolicy {
    /// Constructs a dust policy with a uniform default threshold.
    #[must_use]
    pub const fn with_default(default_min_amount: U256) -> Self {
        Self {
            default_min_amount,
            per_asset_min_amount: BTreeMap::new(),
        }
    }

    /// Returns the minimum non-dust raw amount for `asset`.
    #[must_use]
    pub fn threshold(&self, asset: AssetId) -> U256 {
        self.per_asset_min_amount
            .get(&asset)
            .copied()
            .unwrap_or(self.default_min_amount)
    }

    /// Returns `true` iff `amount` is zero or strictly below `asset`'s dust threshold.
    #[must_use]
    pub fn is_dust(&self, asset: AssetId, amount: U256) -> bool {
        amount.is_zero() || amount < self.threshold(asset)
    }
}

/// Inputs for deterministic residual [`RouteQuery`] extraction.
#[derive(Clone, Copy, Debug)]
pub struct ResidualExtractInput<'a> {
    /// Available fungible holder balances `(HolderRef, AssetId) -> balance` (observed wallet
    /// inventory plus any already-enforced supply credits).
    pub available_inventory: &'a BTreeMap<(HolderRef, AssetId), U256>,
    /// Policy bucket conversions (`RouteQueryKind::SpendBucket`).
    pub bucket_supplies: &'a [BucketSupply],
    /// Intent asset demands (`RouteQueryKind::CoverDeficit` for uncovered residuals).
    pub intent_demands: &'a [IntentDemand],
    /// Dust exclusion thresholds.
    pub dust_policy: &'a DustPolicy,
}

/// Audit record of an excluded self-swap (`asset_in == asset_out`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkippedSelfSwap {
    /// Owning holder.
    pub holder: HolderRef,
    /// Originating intent index.
    pub demand: IntentIndex,
    /// Identical input/output asset.
    pub asset: AssetId,
    /// Unswapped residual amount.
    pub amount: U256,
}

/// Audit record of an excluded sub-dust residual.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkippedDustResidual {
    /// Owning holder.
    pub holder: HolderRef,
    /// Originating intent index.
    pub demand: IntentIndex,
    /// Asset whose residual fell below the dust threshold.
    pub asset: AssetId,
    /// Dust amount skipped.
    pub amount: U256,
}

/// Deterministic output of [`extract_residual_route_queries`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResidualExtractionReport {
    /// Deterministically ordered route queries with dense `RouteQueryId(0..n)` ids.
    pub queries: Vec<RouteQuery>,
    /// Remaining unconsumed holder inventory after netting demands against `available_inventory`.
    pub remaining_inventory: BTreeMap<(HolderRef, AssetId), U256>,
    /// Skipped same-asset self-swap candidates (bucket supplies or deficit funding matching target).
    pub skipped_self_swaps: Vec<SkippedSelfSwap>,
    /// Skipped zero/sub-dust amounts.
    pub skipped_dust: Vec<SkippedDustResidual>,
}

/// Extracts deterministic [`RouteQuery`] entries (`SpendBucket` and `CoverDeficit`), netting
/// available holder inventory first and excluding dust and target-asset self-swaps.
///
/// # Errors
///
/// Returns [`FlowGraphError::InvalidInput`] on chain mismatch between holder and assets, or
/// [`FlowGraphError::CapacityExceeded`] if query count exceeds `u32::MAX`.
pub fn extract_residual_route_queries(
    input: &ResidualExtractInput<'_>,
) -> Result<ResidualExtractionReport, FlowGraphError> {
    extract_residual_inner(
        input.available_inventory.iter().map(|(&k, &v)| (k, v)),
        input.available_inventory.len(),
        input.bucket_supplies,
        input.intent_demands,
        input.dust_policy,
    )
}

/// Convenience bridge extracting residual `CoverDeficit` queries directly from active
/// [`FlowNodePayload::TokenObligation`] vertices in a [`FlowDagArena`] (after Pass 2 netting).
///
/// Active `Supply` obligations add to available holder inventory, while active `Demand`
/// obligations generate `CoverDeficit` queries funded by `funding_assets[&holder]` (falling back
/// to `default_funding_asset` when on the same chain).
///
/// # Errors
///
/// Returns [`FlowGraphError`] on overflow, chain mismatch, or query capacity exhaustion.
pub fn extract_residual_queries_from_arena(
    arena: &FlowDagArena,
    observed_balances: &BTreeMap<(HolderRef, AssetId), U256>,
    funding_assets: &BTreeMap<HolderRef, AssetId>,
    dust_policy: &DustPolicy,
) -> Result<ResidualExtractionReport, FlowGraphError> {
    let (mut supplies, mut demands) = (Vec::new(), Vec::new());
    for vertex in arena.vertices() {
        let FlowNodePayload::TokenObligation {
            asset,
            direction,
            amount,
            ..
        } = vertex.payload
        else {
            continue;
        };
        if !vertex.is_active() || amount == 0 {
            continue;
        }
        let holder = HolderRef {
            chain: vertex.chain,
            holder: vertex.sender,
        };
        let qty = U256::from(amount);
        match direction {
            FlowDirection::Supply => supplies.push(((holder, asset), qty)),
            FlowDirection::Demand => {
                if let Some(&funding_asset) = funding_assets.get(&holder) {
                    demands.push(IntentDemand {
                        holder,
                        demand: IntentIndex(vertex.idx.0),
                        funding_asset,
                        asset_out: asset,
                        required_amount: qty,
                    });
                }
            }
        }
    }
    if supplies.is_empty() {
        return extract_residual_inner(
            observed_balances.iter().map(|(&k, &v)| (k, v)),
            observed_balances.len(),
            &[],
            &demands,
            dust_policy,
        );
    }
    let merged = merge_observed_and_supplies(observed_balances, supplies)?;
    let len = merged.len();
    extract_residual_inner(merged.into_iter(), len, &[], &demands, dust_policy)
}

type InventoryRow = ((HolderRef, AssetId), U256);

fn merge_observed_and_supplies(
    observed: &BTreeMap<(HolderRef, AssetId), U256>,
    mut supplies: Vec<InventoryRow>,
) -> Result<Vec<InventoryRow>, FlowGraphError> {
    let mut rows = Vec::with_capacity(observed.len().saturating_add(supplies.len()));
    rows.extend(observed.iter().map(|(&k, &v)| (k, v)));
    rows.append(&mut supplies);
    rows.sort_unstable_by_key(|e| e.0);
    let mut out: Vec<InventoryRow> = Vec::with_capacity(rows.len());
    for (key, qty) in rows {
        if let Some((last_k, last_v)) = out.last_mut()
            && *last_k == key
        {
            *last_v = last_v.checked_add(qty).ok_or_else(|| {
                FlowGraphError::InvalidInput("supply balance sum overflowed U256".to_owned())
            })?;
        } else {
            out.push((key, qty));
        }
    }
    Ok(out)
}

const HASH_K1: u64 = 0x9e37_79b9_7f4a_7c15;
const HASH_K2: u64 = 0xbf58_476d_1ce4_e5b9;
const ZERO_TAG: u32 = 0x8000_0000;

#[inline]
const fn chain_tag(chain: Chain) -> u64 {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Base => 1,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
    }
}

#[inline]
fn hash_addr_raw(addr: Address) -> u64 {
    let (chunks, rem) = addr.as_slice().as_chunks::<8>();
    let w0 = chunks.first().copied().map_or(0, u64::from_le_bytes);
    let w1 = chunks.get(1).copied().map_or(0, u64::from_le_bytes);
    let w2 = <[u8; 4]>::try_from(rem).map_or(0, u32::from_le_bytes);
    w0 ^ w1.rotate_left(21) ^ u64::from(w2).rotate_left(43)
}

#[inline]
fn hash_asset(asset: AssetId) -> u64 {
    let raw = match asset.kind {
        AssetKind::Native => chain_tag(asset.chain) ^ HASH_K1,
        AssetKind::Erc20(addr) => hash_addr_raw(addr) ^ chain_tag(asset.chain).rotate_left(59),
    };
    let h = raw.wrapping_mul(HASH_K2);
    h ^ h.wrapping_shr(32)
}

#[inline]
fn hash_holder(holder: HolderRef) -> u64 {
    let raw = hash_addr_raw(holder.holder) ^ chain_tag(holder.chain).rotate_left(57);
    let h = raw.wrapping_mul(HASH_K1);
    h ^ h.wrapping_shr(32)
}

#[inline]
fn slot_index(hash: u64, mask: usize) -> usize {
    usize::try_from(hash & u64::try_from(mask).unwrap_or(u64::MAX)).unwrap_or(0)
}

#[inline]
fn insert_open_u32(table: &mut [u32], mask: usize, hash: u64, tag: u32) -> usize {
    let mut slot = slot_index(hash, mask);
    while let Some(cell) = table.get_mut(slot) {
        if *cell == 0 {
            *cell = tag;
            return slot;
        }
        slot = slot.wrapping_add(1) & mask;
    }
    0
}

#[cold]
#[inline(never)]
fn dust_threshold_slow(policy: &DustPolicy, asset: AssetId) -> U256 {
    policy.threshold(asset)
}

/// Zero-allocation min/max range filter short-circuiting [`DustPolicy::is_dust`] in O(1) for
/// amounts outside `[min_threshold, max_threshold)` and delegating only boundary amounts.
struct FastDustFilter<'a> {
    policy: &'a DustPolicy,
    min_threshold: U256,
    max_threshold: U256,
}

impl<'a> FastDustFilter<'a> {
    fn new(policy: &'a DustPolicy) -> Self {
        let (mut min_t, mut max_t) = (policy.default_min_amount, policy.default_min_amount);
        for &min_amt in policy.per_asset_min_amount.values() {
            min_t = min_t.min(min_amt);
            max_t = max_t.max(min_amt);
        }
        Self {
            policy,
            min_threshold: min_t,
            max_threshold: max_t,
        }
    }

    #[inline]
    fn is_dust(&self, asset: AssetId, amount: U256) -> bool {
        if amount.is_zero() || amount < self.min_threshold {
            return true;
        }
        if amount >= self.max_threshold {
            return false;
        }
        amount < dust_threshold_slow(self.policy, asset)
    }
}

/// Reusable L1-resident per-holder asset table streamed in ascending `HolderRef` order, keeping
/// newly inserted zero-balance assets compact (`AssetId` only) for `O(N)` `BTreeMap` bulk load.
struct StreamingHolderInventory<I: Iterator<Item = InventoryRow>> {
    source: std::iter::Peekable<I>,
    out: Vec<InventoryRow>,
    current_holder: Option<HolderRef>,
    init_assets: SmallVec<[(AssetId, U256); 32]>,
    zero_assets: SmallVec<[AssetId; 32]>,
    table: SmallVec<[u32; 128]>,
    mask: usize,
    dirty_slots: SmallVec<[usize; 64]>,
}

impl<I: Iterator<Item = InventoryRow>> StreamingHolderInventory<I> {
    fn new(source: I, out_cap_hint: usize) -> Self {
        Self {
            source: source.peekable(),
            out: Vec::with_capacity(out_cap_hint),
            current_holder: None,
            init_assets: SmallVec::new(),
            zero_assets: SmallVec::new(),
            table: SmallVec::from_elem(0u32, 128),
            mask: 127,
            dirty_slots: SmallVec::new(),
        }
    }

    #[cold]
    #[inline(never)]
    fn grow_table(&mut self) {
        let new_cap = self.table.len().max(128).saturating_mul(2);
        let mask = new_cap.saturating_sub(1);
        let mut table = SmallVec::from_elem(0u32, new_cap);
        self.dirty_slots.clear();
        let slice = table.as_mut_slice();
        for (idx, &(asset, _)) in self.init_assets.iter().enumerate() {
            let tag = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
            self.dirty_slots
                .push(insert_open_u32(slice, mask, hash_asset(asset), tag));
        }
        for (idx, &asset) in self.zero_assets.iter().enumerate() {
            let tag = ZERO_TAG | u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
            self.dirty_slots
                .push(insert_open_u32(slice, mask, hash_asset(asset), tag));
        }
        self.table = table;
        self.mask = mask;
    }

    fn flush_current_holder(&mut self) {
        let Some(holder) = self.current_holder.take() else {
            return;
        };
        if self.zero_assets.is_empty() {
            self.out
                .extend(self.init_assets.iter().map(|&(a, b)| ((holder, a), b)));
        } else {
            if self.zero_assets.len() > 1 {
                self.zero_assets.sort_unstable();
            }
            let (mut li, mut ri) = (0usize, 0usize);
            let (init_s, zero_s) = (self.init_assets.as_slice(), self.zero_assets.as_slice());
            while let (Some(&(la, lb)), Some(&ra)) = (init_s.get(li), zero_s.get(ri)) {
                if la <= ra {
                    self.out.push(((holder, la), lb));
                    li = li.saturating_add(1);
                } else {
                    self.out.push(((holder, ra), U256::ZERO));
                    ri = ri.saturating_add(1);
                }
            }
            for &(a, b) in init_s.get(li..).unwrap_or_default() {
                self.out.push(((holder, a), b));
            }
            for &a in zero_s.get(ri..).unwrap_or_default() {
                self.out.push(((holder, a), U256::ZERO));
            }
        }
        let table = self.table.as_mut_slice();
        for &slot in &self.dirty_slots {
            if let Some(cell) = table.get_mut(slot) {
                *cell = 0;
            }
        }
        self.dirty_slots.clear();
        self.init_assets.clear();
        self.zero_assets.clear();
    }

    fn enter_holder(&mut self, holder: HolderRef) {
        self.flush_current_holder();
        while self.source.peek().is_some_and(|((h, _), _)| *h < holder) {
            if let Some(entry) = self.source.next() {
                self.out.push(entry);
            }
        }
        while let Some(&((src_holder, asset), bal)) = self.source.peek()
            && src_holder == holder
        {
            let _ = self.source.next();
            let idx = self.init_assets.len();
            self.init_assets.push((asset, bal));
            if self.init_assets.len().saturating_mul(2) >= self.table.len() {
                self.grow_table();
            } else {
                let tag = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                self.dirty_slots.push(insert_open_u32(
                    self.table.as_mut_slice(),
                    self.mask,
                    hash_asset(asset),
                    tag,
                ));
            }
        }
        self.current_holder = Some(holder);
    }

    #[inline]
    fn net_current(&mut self, asset: AssetId, required: U256) -> U256 {
        let mask = self.mask;
        let table = self.table.as_slice();
        let mut slot = slot_index(hash_asset(asset), mask);
        while let Some(&raw) = table.get(slot) {
            if raw == 0 {
                let z_idx = self.zero_assets.len();
                self.zero_assets.push(asset);
                let total = self
                    .init_assets
                    .len()
                    .saturating_add(self.zero_assets.len());
                if total.saturating_mul(2) >= self.table.len() {
                    self.grow_table();
                } else {
                    if let Some(cell) = self.table.get_mut(slot) {
                        *cell = ZERO_TAG | u32::try_from(z_idx.saturating_add(1)).unwrap_or(0);
                    }
                    self.dirty_slots.push(slot);
                }
                return required;
            }
            if (raw & ZERO_TAG) != 0 {
                let z_idx = usize::try_from((raw & !ZERO_TAG).saturating_sub(1)).unwrap_or(0);
                if self.zero_assets.get(z_idx).copied() == Some(asset) {
                    return required;
                }
            } else {
                let idx = usize::try_from(raw.saturating_sub(1)).unwrap_or(0);
                if let Some(&mut (existing, ref mut bal)) = self.init_assets.get_mut(idx)
                    && existing == asset
                {
                    let covered = (*bal).min(required);
                    *bal = bal.saturating_sub(covered);
                    return required.saturating_sub(covered);
                }
            }
            slot = slot.wrapping_add(1) & mask;
        }
        required
    }

    fn finish(mut self) -> BTreeMap<(HolderRef, AssetId), U256> {
        self.flush_current_holder();
        self.out.extend(self.source);
        self.out.into_iter().collect()
    }
}

/// Stack-inline (`<= 127` holders, zero heap allocations) dense monotonic `HolderRef` ranker.
struct HolderRanker {
    holders: SmallVec<[HolderRef; 64]>,
    table: SmallVec<[u32; 256]>,
    mask: usize,
}

impl HolderRanker {
    fn new() -> Self {
        Self {
            holders: SmallVec::new(),
            table: SmallVec::from_elem(0u32, 256),
            mask: 255,
        }
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = self.table.len().max(256).saturating_mul(2);
        let mask = new_cap.saturating_sub(1);
        let mut table = SmallVec::from_elem(0u32, new_cap);
        let slice = table.as_mut_slice();
        for (idx, &holder) in self.holders.iter().enumerate() {
            let tag = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
            let _ = insert_open_u32(slice, mask, hash_holder(holder), tag);
        }
        self.table = table;
        self.mask = mask;
    }

    #[inline]
    fn intern(&mut self, holder: HolderRef) -> u32 {
        let mask = self.mask;
        let table = self.table.as_slice();
        let holders = self.holders.as_slice();
        let mut slot = slot_index(hash_holder(holder), mask);
        while let Some(&raw) = table.get(slot) {
            if raw == 0 {
                let id = u32::try_from(self.holders.len()).unwrap_or(u32::MAX);
                self.holders.push(holder);
                if self.holders.len().saturating_mul(2) >= self.table.len() {
                    self.grow();
                } else if let Some(cell) = self.table.get_mut(slot) {
                    *cell = id.saturating_add(1);
                }
                return id;
            }
            let idx = usize::try_from(raw.saturating_sub(1)).unwrap_or(0);
            if holders.get(idx).copied() == Some(holder) {
                return raw.saturating_sub(1);
            }
            slot = slot.wrapping_add(1) & mask;
        }
        0
    }

    fn finish_id_to_rank(self) -> SmallVec<[u32; 64]> {
        let mut order: SmallVec<[(HolderRef, u32); 64]> = self
            .holders
            .into_iter()
            .enumerate()
            .map(|(i, h)| (h, u32::try_from(i).unwrap_or(u32::MAX)))
            .collect();
        order.sort_unstable_by_key(|a| a.0);
        let mut id_to_rank = SmallVec::from_elem(0u32, order.len());
        for (rank, (_, orig_id)) in order.into_iter().enumerate() {
            if let Some(slot) = id_to_rank.get_mut(usize::try_from(orig_id).unwrap_or(0)) {
                *slot = u32::try_from(rank).unwrap_or(u32::MAX);
            }
        }
        id_to_rank
    }
}

#[inline]
fn pack_compact(rank: u32, demand: u32, idx: u32) -> u64 {
    u64::from(rank).wrapping_shl(48) | u64::from(demand).wrapping_shl(16) | u64::from(idx & 0xffff)
}

#[inline]
fn remap_compact(items: &mut [u64], id_to_rank: &[u32]) {
    for entry in items.iter_mut() {
        let rank = u64::from(
            id_to_rank
                .get(usize::try_from(entry.wrapping_shr(48)).unwrap_or(0))
                .copied()
                .unwrap_or(0),
        );
        *entry = rank.wrapping_shl(48) | (*entry & 0x0000_ffff_ffff_ffff);
    }
}

#[inline]
fn inc_hist(hist: &mut [u32; 256], val: u64, shift: u32) {
    if let Some(c) = hist.get_mut(usize::try_from(val.wrapping_shr(shift) & 0xff).unwrap_or(0)) {
        *c = c.wrapping_add(1);
    }
}

#[inline]
fn scatter_u64(src: &[u64], dst: &mut [u64], shift: u32, hist: &mut [u32; 256]) {
    let mut sum = 0u32;
    for c in hist.iter_mut() {
        let v = *c;
        *c = sum;
        sum = sum.wrapping_add(v);
    }
    for &entry in src {
        if let Some(pos_ref) =
            hist.get_mut(usize::try_from(entry.wrapping_shr(shift) & 0xff).unwrap_or(0))
        {
            let pos = usize::try_from(*pos_ref).unwrap_or(0);
            *pos_ref = pos_ref.wrapping_add(1);
            if let Some(out) = dst.get_mut(pos) {
                *out = entry;
            }
        }
    }
}

/// Fused-histogram 8-bit LSD radix sort over the upper 48 key bits `(rank: u16, demand: u32)`.
fn radix_sort_compact(items: &mut [u64], scratch: &mut Vec<u64>) {
    let n = items.len();
    if n < 64 {
        items.sort_unstable_by_key(|&e| e.wrapping_shr(16));
        return;
    }
    let Some(&base) = items.first() else { return };
    let key_diff = items.iter().fold(0u64, |acc, &e| acc | (e ^ base)) & !0xffffu64;
    if key_diff == 0 {
        return;
    }
    let mut shifts: SmallVec<[u32; 6]> = SmallVec::new();
    for b in 2u32..8u32 {
        let s = b.wrapping_mul(8);
        if (key_diff.wrapping_shr(s) & 0xff) != 0 {
            shifts.push(s);
        }
    }
    scratch.resize(n, 0);
    let buf = scratch.as_mut_slice();
    match shifts.as_slice() {
        [s0, s1] => {
            let (mut h0, mut h1) = ([0u32; 256], [0u32; 256]);
            for &e in items.iter() {
                inc_hist(&mut h0, e, *s0);
                inc_hist(&mut h1, e, *s1);
            }
            scatter_u64(items, buf, *s0, &mut h0);
            scatter_u64(buf, items, *s1, &mut h1);
        }
        [s0, s1, s2] => {
            let (mut h0, mut h1, mut h2) = ([0u32; 256], [0u32; 256], [0u32; 256]);
            for &e in items.iter() {
                inc_hist(&mut h0, e, *s0);
                inc_hist(&mut h1, e, *s1);
                inc_hist(&mut h2, e, *s2);
            }
            scatter_u64(items, buf, *s0, &mut h0);
            scatter_u64(buf, items, *s1, &mut h1);
            scatter_u64(items, buf, *s2, &mut h2);
            items.copy_from_slice(buf);
        }
        _ => {
            let mut src_is_items = true;
            for &shift in &shifts {
                let mut hist = [0u32; 256];
                let (src, dst): (&[u64], &mut [u64]) = if src_is_items {
                    (items, buf)
                } else {
                    (buf, items)
                };
                for &e in src {
                    inc_hist(&mut hist, e, shift);
                }
                scatter_u64(src, dst, shift, &mut hist);
                src_is_items = !src_is_items;
            }
            if !src_is_items {
                items.copy_from_slice(buf);
            }
        }
    }
}

#[inline]
fn resolve_compact_ties<F: FnMut(usize, usize) -> Ordering>(items: &mut [u64], mut cmp: F) {
    let mut i = 0usize;
    while let Some(&first) = items.get(i) {
        let key = first.wrapping_shr(16);
        let mut j = i.saturating_add(1);
        while items.get(j).is_some_and(|&e| e.wrapping_shr(16) == key) {
            j = j.saturating_add(1);
        }
        if j.saturating_sub(i) > 1
            && let Some(run) = items.get_mut(i..j)
        {
            run.sort_unstable_by(|&a, &b| {
                cmp(
                    usize::try_from(a & 0xffff).unwrap_or(0),
                    usize::try_from(b & 0xffff).unwrap_or(0),
                )
            });
        }
        i = j;
    }
}

#[inline]
fn sort_deficit_tail(queries: &mut [RouteQuery], group_start: usize) {
    if queries.len().saturating_sub(group_start) > 1
        && let Some(run) = queries.get_mut(group_start..)
    {
        run.sort_unstable_by(cmp_route_query);
        for (offset, q) in run.iter_mut().enumerate() {
            q.id =
                RouteQueryId(u32::try_from(group_start.saturating_add(offset)).unwrap_or(u32::MAX));
        }
    }
}

#[inline]
fn push_bucket_q(queries: &mut Vec<RouteQuery>, b: &BucketSupply) -> Result<(), FlowGraphError> {
    let id =
        RouteQueryId(u32::try_from(queries.len()).map_err(|_| FlowGraphError::CapacityExceeded)?);
    queries.push(RouteQuery {
        id,
        holder: b.holder,
        kind: RouteQueryKind::SpendBucket {
            bucket: b.bucket,
            asset_in: b.asset_in,
            amount_in: b.amount_in,
            asset_out: b.asset_out,
        },
        demand: b.demand,
    });
    Ok(())
}

#[inline]
fn push_deficit_q(
    queries: &mut Vec<RouteQuery>,
    d: IntentDemand,
    amount_out: U256,
) -> Result<(), FlowGraphError> {
    let id =
        RouteQueryId(u32::try_from(queries.len()).map_err(|_| FlowGraphError::CapacityExceeded)?);
    queries.push(RouteQuery {
        id,
        holder: d.holder,
        kind: RouteQueryKind::CoverDeficit {
            asset_in: d.funding_asset,
            asset_out: d.asset_out,
            amount_out,
        },
        demand: d.demand,
    });
    Ok(())
}

#[inline]
fn filter_deficit(
    d: IntentDemand,
    deficit: U256,
    dust: &FastDustFilter<'_>,
    self_swaps: &mut Vec<SkippedSelfSwap>,
    skipped_dust: &mut Vec<SkippedDustResidual>,
) -> Option<U256> {
    if deficit.is_zero() {
        return None;
    }
    if dust.is_dust(d.asset_out, deficit) {
        skipped_dust.push(SkippedDustResidual {
            holder: d.holder,
            demand: d.demand,
            asset: d.asset_out,
            amount: deficit,
        });
        return None;
    }
    if d.funding_asset == d.asset_out {
        self_swaps.push(SkippedSelfSwap {
            holder: d.holder,
            demand: d.demand,
            asset: d.asset_out,
            amount: deficit,
        });
        return None;
    }
    Some(deficit)
}

#[inline]
fn filter_bucket(
    b: &BucketSupply,
    dust: &FastDustFilter<'_>,
    self_swaps: &mut Vec<SkippedSelfSwap>,
    skipped_dust: &mut Vec<SkippedDustResidual>,
) -> Result<bool, FlowGraphError> {
    validate_holder_asset_chain(b.holder, b.asset_in, "bucket asset_in")?;
    validate_holder_asset_chain(b.holder, b.asset_out, "bucket asset_out")?;
    if b.asset_in == b.asset_out {
        self_swaps.push(SkippedSelfSwap {
            holder: b.holder,
            demand: b.demand,
            asset: b.asset_in,
            amount: b.amount_in,
        });
        return Ok(false);
    }
    if dust.is_dust(b.asset_in, b.amount_in) {
        skipped_dust.push(SkippedDustResidual {
            holder: b.holder,
            demand: b.demand,
            asset: b.asset_in,
            amount: b.amount_in,
        });
        return Ok(false);
    }
    Ok(true)
}

#[cold]
#[inline(never)]
fn extract_residual_large<I: Iterator<Item = InventoryRow>>(
    available_iter: I,
    bucket_supplies: &[BucketSupply],
    intent_demands: &[IntentDemand],
    dust: &FastDustFilter<'_>,
) -> Result<ResidualExtractionReport, FlowGraphError> {
    let mut inv: BTreeMap<(HolderRef, AssetId), U256> = available_iter.collect();
    let (mut self_swaps, mut skipped_dust) = (Vec::new(), Vec::new());
    let mut queries =
        Vec::with_capacity(bucket_supplies.len().saturating_add(intent_demands.len()));
    for b in bucket_supplies {
        if filter_bucket(b, dust, &mut self_swaps, &mut skipped_dust)? {
            push_bucket_q(&mut queries, b)?;
        }
    }
    let mut order: Vec<usize> = (0..intent_demands.len()).collect();
    order.sort_unstable_by(
        |&a, &b| match (intent_demands.get(a), intent_demands.get(b)) {
            (Some(da), Some(db)) => demand_sort_key(da).cmp(&demand_sort_key(db)),
            _ => Ordering::Equal,
        },
    );
    for idx in order {
        let Some(&d) = intent_demands.get(idx) else {
            continue;
        };
        validate_holder_asset_chain(d.holder, d.funding_asset, "demand funding_asset")?;
        validate_holder_asset_chain(d.holder, d.asset_out, "demand asset_out")?;
        let e = inv.entry((d.holder, d.asset_out)).or_insert(U256::ZERO);
        let cov = (*e).min(d.required_amount);
        *e = e.saturating_sub(cov);
        let def = d.required_amount.saturating_sub(cov);
        if let Some(amt) = filter_deficit(d, def, dust, &mut self_swaps, &mut skipped_dust) {
            push_deficit_q(&mut queries, d, amt)?;
        }
    }
    queries.sort_unstable_by(cmp_route_query);
    for (idx, q) in queries.iter_mut().enumerate() {
        q.id = RouteQueryId(u32::try_from(idx).map_err(|_| FlowGraphError::CapacityExceeded)?);
    }
    Ok(ResidualExtractionReport {
        queries,
        remaining_inventory: inv,
        skipped_self_swaps: self_swaps,
        skipped_dust,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass bucket filtering, compact u64 radix ordering, streaming holder netting, and direct query emission"
)]
fn extract_residual_inner<I: Iterator<Item = InventoryRow>>(
    available_iter: I,
    available_len_hint: usize,
    bucket_supplies: &[BucketSupply],
    intent_demands: &[IntentDemand],
    dust_policy: &DustPolicy,
) -> Result<ResidualExtractionReport, FlowGraphError> {
    let flat_dust = FastDustFilter::new(dust_policy);
    if bucket_supplies.len().saturating_add(intent_demands.len()) > usize::from(u16::MAX) {
        return extract_residual_large(available_iter, bucket_supplies, intent_demands, &flat_dust);
    }

    let (mut skipped_self_swaps, mut skipped_dust) = (Vec::new(), Vec::new());
    let demands_already_sorted = intent_demands.is_sorted_by_key(demand_sort_key);
    let mut ranker = HolderRanker::new();
    let mut valid_buckets: Vec<u64> = Vec::with_capacity(bucket_supplies.len());
    for (idx, b) in bucket_supplies.iter().enumerate() {
        if filter_bucket(b, &flat_dust, &mut skipped_self_swaps, &mut skipped_dust)? {
            let orig_idx = u32::try_from(idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
            valid_buckets.push(pack_compact(ranker.intern(b.holder), b.demand.0, orig_idx));
        }
    }
    let mut demand_order: Vec<u64> = Vec::with_capacity(intent_demands.len());
    for (idx, d) in intent_demands.iter().enumerate() {
        let orig_idx = u32::try_from(idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
        demand_order.push(pack_compact(ranker.intern(d.holder), d.demand.0, orig_idx));
    }

    let id_to_rank = ranker.finish_id_to_rank();
    let mut scratch = Vec::with_capacity(valid_buckets.len().max(demand_order.len()));
    if !valid_buckets.is_empty() {
        remap_compact(&mut valid_buckets, &id_to_rank);
        radix_sort_compact(&mut valid_buckets, &mut scratch);
        resolve_compact_ties(&mut valid_buckets, |a, b| {
            match (bucket_supplies.get(a), bucket_supplies.get(b)) {
                (Some(ba), Some(bb)) => (ba.asset_in, ba.asset_out, ba.amount_in).cmp(&(
                    bb.asset_in,
                    bb.asset_out,
                    bb.amount_in,
                )),
                _ => Ordering::Equal,
            }
        });
    }
    if !demand_order.is_empty() {
        remap_compact(&mut demand_order, &id_to_rank);
        if !demands_already_sorted {
            radix_sort_compact(&mut demand_order, &mut scratch);
            resolve_compact_ties(&mut demand_order, |a, b| {
                match (intent_demands.get(a), intent_demands.get(b)) {
                    (Some(da), Some(db)) => {
                        (da.asset_out, da.funding_asset).cmp(&(db.asset_out, db.funding_asset))
                    }
                    _ => Ordering::Equal,
                }
            });
        }
    }

    let mut inventory = StreamingHolderInventory::new(
        available_iter,
        available_len_hint.saturating_add(intent_demands.len().wrapping_shr(1)),
    );
    let mut queries = Vec::with_capacity(valid_buckets.len().saturating_add(intent_demands.len()));
    let (mut b_cursor, mut group_start, mut prev_rank, mut prev_key) =
        (0usize, 0usize, u64::MAX, u64::MAX);
    let mut next_bucket_key = valid_buckets
        .first()
        .map_or(u64::MAX, |&e| e.wrapping_shr(16));

    for &entry in &demand_order {
        let Some(&demand) = intent_demands.get(usize::try_from(entry & 0xffff).unwrap_or(0)) else {
            continue;
        };
        validate_holder_asset_chain(demand.holder, demand.funding_asset, "demand funding_asset")?;
        validate_holder_asset_chain(demand.holder, demand.asset_out, "demand asset_out")?;
        let rank = entry.wrapping_shr(48);
        if rank != prev_rank {
            inventory.enter_holder(demand.holder);
            prev_rank = rank;
        }
        let deficit = inventory.net_current(demand.asset_out, demand.required_amount);
        let Some(amt) = filter_deficit(
            demand,
            deficit,
            &flat_dust,
            &mut skipped_self_swaps,
            &mut skipped_dust,
        ) else {
            continue;
        };
        let key = entry.wrapping_shr(16);
        if key != prev_key {
            sort_deficit_tail(&mut queries, group_start);
            while next_bucket_key <= key {
                if let Some(&b_entry) = valid_buckets.get(b_cursor)
                    && let Some(b) =
                        bucket_supplies.get(usize::try_from(b_entry & 0xffff).unwrap_or(0))
                {
                    push_bucket_q(&mut queries, b)?;
                }
                b_cursor = b_cursor.saturating_add(1);
                next_bucket_key = valid_buckets
                    .get(b_cursor)
                    .map_or(u64::MAX, |&e| e.wrapping_shr(16));
            }
            prev_key = key;
            group_start = queries.len();
        }
        push_deficit_q(&mut queries, demand, amt)?;
    }

    sort_deficit_tail(&mut queries, group_start);
    for &b_entry in valid_buckets.get(b_cursor..).unwrap_or_default() {
        if let Some(b) = bucket_supplies.get(usize::try_from(b_entry & 0xffff).unwrap_or(0)) {
            push_bucket_q(&mut queries, b)?;
        }
    }

    Ok(ResidualExtractionReport {
        queries,
        remaining_inventory: inventory.finish(),
        skipped_self_swaps,
        skipped_dust,
    })
}

fn validate_holder_asset_chain(
    holder: HolderRef,
    asset: AssetId,
    label: &'static str,
) -> Result<(), FlowGraphError> {
    if asset.chain != holder.chain {
        return Err(FlowGraphError::InvalidInput(format!(
            "{label} ({asset}) is on {}, holder is on {}",
            asset.chain, holder.chain
        )));
    }
    Ok(())
}

const fn demand_sort_key(demand: &IntentDemand) -> (HolderRef, u32, AssetId, AssetId) {
    (
        demand.holder,
        demand.demand.0,
        demand.asset_out,
        demand.funding_asset,
    )
}

fn cmp_route_query(a: &RouteQuery, b: &RouteQuery) -> Ordering {
    a.holder
        .cmp(&b.holder)
        .then_with(|| a.demand.0.cmp(&b.demand.0))
        .then_with(|| query_sort_key(a.kind).cmp(&query_sort_key(b.kind)))
}

const fn query_sort_key(kind: RouteQueryKind) -> (u8, AssetId, AssetId, U256) {
    match kind {
        RouteQueryKind::SpendBucket {
            asset_in,
            amount_in,
            asset_out,
            ..
        } => (0, asset_in, asset_out, amount_in),
        RouteQueryKind::CoverDeficit {
            asset_in,
            asset_out,
            amount_out,
        } => (1, asset_in, asset_out, amount_out),
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256, address};
    use hpm_domain::Chain;

    const HOLDER: Address = address!("1111111111111111111111111111111111111111");
    const WETH: Address = address!("4200000000000000000000000000000000000006");
    const USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const AERO: Address = address!("940181a94A35A4569E4529A3CDfB74e38FD98631");

    #[test]
    fn extracts_spend_bucket_and_cover_deficit_excluding_dust_and_self_swaps()
    -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let aero = AssetId::erc20(chain, AERO);

        let mut inventory = BTreeMap::new();
        inventory.insert((holder, usdc), U256::from(400u64));

        let mut dust = DustPolicy::with_default(U256::from(10u64));
        dust.per_asset_min_amount.insert(aero, U256::from(50u64));

        let buckets = [
            // Valid SpendBucket: 500 AERO -> USDC
            BucketSupply {
                holder,
                bucket: BucketId(B256::repeat_byte(0x01)),
                asset_in: aero,
                amount_in: U256::from(500u64),
                asset_out: usdc,
                demand: IntentIndex(0),
            },
            // Dust SpendBucket: 25 AERO < 50 threshold -> excluded!
            BucketSupply {
                holder,
                bucket: BucketId(B256::repeat_byte(0x02)),
                asset_in: aero,
                amount_in: U256::from(25u64),
                asset_out: usdc,
                demand: IntentIndex(1),
            },
            // Self-swap SpendBucket: USDC -> USDC -> excluded!
            BucketSupply {
                holder,
                bucket: BucketId(B256::repeat_byte(0x03)),
                asset_in: usdc,
                amount_in: U256::from(100u64),
                asset_out: usdc,
                demand: IntentIndex(2),
            },
        ];

        let demands = [
            // Needs 1000 USDC; 400 covered from inventory -> 600 USDC CoverDeficit funded by WETH
            IntentDemand {
                holder,
                demand: IntentIndex(3),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(1_000u64),
            },
            // Needs 5 WETH; 5 < 10 default dust -> excluded!
            IntentDemand {
                holder,
                demand: IntentIndex(4),
                funding_asset: usdc,
                asset_out: weth,
                required_amount: U256::from(5u64),
            },
            // Needs 100 WETH funded by WETH -> self-swap excluded!
            IntentDemand {
                holder,
                demand: IntentIndex(5),
                funding_asset: weth,
                asset_out: weth,
                required_amount: U256::from(100u64),
            },
        ];

        let report = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &buckets,
            intent_demands: &demands,
            dust_policy: &dust,
        })?;

        assert_eq!(report.queries.len(), 2);
        assert_eq!(report.queries.first().map(|q| q.id), Some(RouteQueryId(0)));
        assert_eq!(
            report.queries.first().map(|q| q.kind),
            Some(RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x01)),
                asset_in: aero,
                amount_in: U256::from(500u64),
                asset_out: usdc,
            })
        );
        assert_eq!(report.queries.get(1).map(|q| q.id), Some(RouteQueryId(1)));
        assert_eq!(
            report.queries.get(1).map(|q| q.kind),
            Some(RouteQueryKind::CoverDeficit {
                asset_in: weth,
                asset_out: usdc,
                amount_out: U256::from(600u64),
            })
        );
        assert_eq!(report.skipped_self_swaps.len(), 2);
        assert_eq!(report.skipped_dust.len(), 2);
        assert_eq!(
            report.remaining_inventory.get(&(holder, usdc)),
            Some(&U256::ZERO)
        );
        Ok(())
    }

    #[test]
    fn cross_chain_asset_mismatch_fails_closed() {
        let holder = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let dust = DustPolicy::default();
        let inventory = BTreeMap::new();
        let bad_bucket = [BucketSupply {
            holder,
            bucket: BucketId(B256::repeat_byte(0xaa)),
            asset_in: AssetId::erc20(Chain::EthereumMainnet, WETH),
            amount_in: U256::from(100u64),
            asset_out: AssetId::erc20(Chain::Base, USDC),
            demand: IntentIndex(0),
        }];
        let err = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &bad_bucket,
            intent_demands: &[],
            dust_policy: &dust,
        })
        .err();
        assert!(matches!(err, Some(FlowGraphError::InvalidInput(_))));
    }

    fn reference_collect_buckets(
        input: &ResidualExtractInput<'_>,
        raw_queries: &mut Vec<(HolderRef, IntentIndex, RouteQueryKind)>,
        skipped_self_swaps: &mut Vec<SkippedSelfSwap>,
        skipped_dust: &mut Vec<SkippedDustResidual>,
    ) -> Result<(), FlowGraphError> {
        for bucket in input.bucket_supplies {
            validate_holder_asset_chain(bucket.holder, bucket.asset_in, "bucket asset_in")?;
            validate_holder_asset_chain(bucket.holder, bucket.asset_out, "bucket asset_out")?;
            if bucket.asset_in == bucket.asset_out {
                skipped_self_swaps.push(SkippedSelfSwap {
                    holder: bucket.holder,
                    demand: bucket.demand,
                    asset: bucket.asset_in,
                    amount: bucket.amount_in,
                });
                continue;
            }
            if input.dust_policy.is_dust(bucket.asset_in, bucket.amount_in) {
                skipped_dust.push(SkippedDustResidual {
                    holder: bucket.holder,
                    demand: bucket.demand,
                    asset: bucket.asset_in,
                    amount: bucket.amount_in,
                });
                continue;
            }
            raw_queries.push((
                bucket.holder,
                bucket.demand,
                RouteQueryKind::SpendBucket {
                    bucket: bucket.bucket,
                    asset_in: bucket.asset_in,
                    amount_in: bucket.amount_in,
                    asset_out: bucket.asset_out,
                },
            ));
        }
        Ok(())
    }

    fn reference_extract(
        input: &ResidualExtractInput<'_>,
    ) -> Result<ResidualExtractionReport, FlowGraphError> {
        let mut remaining_inventory: BTreeMap<(HolderRef, AssetId), U256> = BTreeMap::new();
        for (&key, &val) in input.available_inventory {
            remaining_inventory.insert(key, val);
        }
        let mut skipped_self_swaps = Vec::new();
        let mut skipped_dust = Vec::new();
        let mut raw_queries: Vec<(HolderRef, IntentIndex, RouteQueryKind)> = Vec::new();
        reference_collect_buckets(
            input,
            &mut raw_queries,
            &mut skipped_self_swaps,
            &mut skipped_dust,
        )?;
        let mut sorted_demands: Vec<IntentDemand> = input.intent_demands.to_vec();
        sorted_demands
            .sort_unstable_by_key(|d| (d.holder, d.demand.0, d.asset_out, d.funding_asset));
        for demand in sorted_demands {
            validate_holder_asset_chain(
                demand.holder,
                demand.funding_asset,
                "demand funding_asset",
            )?;
            validate_holder_asset_chain(demand.holder, demand.asset_out, "demand asset_out")?;
            let inv_entry = remaining_inventory
                .entry((demand.holder, demand.asset_out))
                .or_insert(U256::ZERO);
            let covered = (*inv_entry).min(demand.required_amount);
            *inv_entry = inv_entry.saturating_sub(covered);
            let deficit = demand.required_amount.saturating_sub(covered);
            if deficit.is_zero() {
                continue;
            }
            if input.dust_policy.is_dust(demand.asset_out, deficit) {
                skipped_dust.push(SkippedDustResidual {
                    holder: demand.holder,
                    demand: demand.demand,
                    asset: demand.asset_out,
                    amount: deficit,
                });
                continue;
            }
            if demand.funding_asset == demand.asset_out {
                skipped_self_swaps.push(SkippedSelfSwap {
                    holder: demand.holder,
                    demand: demand.demand,
                    asset: demand.asset_out,
                    amount: deficit,
                });
                continue;
            }
            raw_queries.push((
                demand.holder,
                demand.demand,
                RouteQueryKind::CoverDeficit {
                    asset_in: demand.funding_asset,
                    asset_out: demand.asset_out,
                    amount_out: deficit,
                },
            ));
        }
        raw_queries.sort_unstable_by_key(|(holder, demand, kind)| {
            let (tag, asset_in, asset_out, amount) = query_sort_key(*kind);
            (*holder, demand.0, tag, asset_in, asset_out, amount)
        });
        let mut queries = Vec::with_capacity(raw_queries.len());
        for (idx, (holder, demand, kind)) in raw_queries.into_iter().enumerate() {
            let qid = u32::try_from(idx).map_err(|_| FlowGraphError::CapacityExceeded)?;
            queries.push(RouteQuery {
                id: RouteQueryId(qid),
                holder,
                kind,
                demand,
            });
        }
        Ok(ResidualExtractionReport {
            queries,
            remaining_inventory,
            skipped_self_swaps,
            skipped_dust,
        })
    }

    #[test]
    fn empty_and_dust_threshold_boundaries_match_reference() -> Result<(), FlowGraphError> {
        let holder = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(Chain::Base, WETH);
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let empty_inv = BTreeMap::new();
        let mut dust = DustPolicy::with_default(U256::from(10_u64));
        dust.per_asset_min_amount.insert(usdc, U256::from(25_u64));

        // Empty inputs
        let empty = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &empty_inv,
            bucket_supplies: &[],
            intent_demands: &[],
            dust_policy: &dust,
        })?;
        assert_eq!(empty, ResidualExtractionReport::default());

        // Exact threshold boundaries: 0 (zero), 24 (dust), 25 (kept), 9 (default dust), 10 (kept)
        let demands = [
            IntentDemand {
                holder,
                demand: IntentIndex(0),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::ZERO,
            },
            IntentDemand {
                holder,
                demand: IntentIndex(1),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(24_u64),
            },
            IntentDemand {
                holder,
                demand: IntentIndex(2),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(25_u64),
            },
            IntentDemand {
                holder,
                demand: IntentIndex(3),
                funding_asset: usdc,
                asset_out: weth,
                required_amount: U256::from(9_u64),
            },
            IntentDemand {
                holder,
                demand: IntentIndex(4),
                funding_asset: usdc,
                asset_out: weth,
                required_amount: U256::from(10_u64),
            },
        ];
        let input = ResidualExtractInput {
            available_inventory: &empty_inv,
            bucket_supplies: &[],
            intent_demands: &demands,
            dust_policy: &dust,
        };
        let actual = extract_residual_route_queries(&input)?;
        let expected = reference_extract(&input)?;
        assert_eq!(actual, expected);
        assert_eq!(actual.queries.len(), 2);
        assert_eq!(actual.skipped_dust.len(), 2);
        Ok(())
    }

    #[test]
    fn sorted_unsorted_and_duplicate_holder_demands_match_reference() -> Result<(), FlowGraphError>
    {
        use alloy_primitives::keccak256;

        let holder_a = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let holder_b = HolderRef {
            chain: Chain::Base,
            holder: address!("2222222222222222222222222222222222222222"),
        };
        let weth = AssetId::erc20(Chain::Base, WETH);
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let aero = AssetId::erc20(Chain::Base, AERO);

        let mut inventory = BTreeMap::new();
        inventory.insert((holder_a, usdc), U256::from(5_000_u64));
        inventory.insert((holder_b, weth), U256::from(2_500_u64));
        let dust = DustPolicy::with_default(U256::from(5_u64));

        // 2,000-demand stress + duplicate-holder netting across two holders & buckets.
        let mut sorted_demands = Vec::with_capacity(2_000);
        for idx in 0_u32..2_000_u32 {
            let holder = if idx < 1_000 { holder_a } else { holder_b };
            let (funding_asset, asset_out) = match idx.checked_rem(3) {
                Some(0) => (weth, usdc),
                Some(1) => (usdc, weth),
                _ => (aero, usdc),
            };
            sorted_demands.push(IntentDemand {
                holder,
                demand: IntentIndex(idx),
                funding_asset,
                asset_out,
                required_amount: U256::from(u64::from(idx.saturating_add(1)).saturating_mul(7)),
            });
        }
        sorted_demands.sort_unstable_by_key(demand_sort_key);
        let mut unsorted_demands = sorted_demands.clone();
        unsorted_demands.reverse();

        let buckets = [
            BucketSupply {
                holder: holder_b,
                bucket: BucketId(B256::repeat_byte(0x02)),
                asset_in: aero,
                amount_in: U256::from(777_u64),
                asset_out: usdc,
                demand: IntentIndex(500),
            },
            BucketSupply {
                holder: holder_a,
                bucket: BucketId(B256::repeat_byte(0x01)),
                asset_in: aero,
                amount_in: U256::from(333_u64),
                asset_out: weth,
                demand: IntentIndex(10),
            },
        ];

        let sorted_in = ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &buckets,
            intent_demands: &sorted_demands,
            dust_policy: &dust,
        };
        let unsorted_in = ResidualExtractInput {
            available_inventory: &inventory,
            bucket_supplies: &buckets,
            intent_demands: &unsorted_demands,
            dust_policy: &dust,
        };

        let actual_sorted = extract_residual_route_queries(&sorted_in)?;
        let actual_unsorted = extract_residual_route_queries(&unsorted_in)?;
        let expected = reference_extract(&sorted_in)?;

        assert_eq!(actual_sorted, expected);
        assert_eq!(actual_unsorted, expected);
        let actual_digest = serde_json::to_vec(&actual_sorted.queries)
            .ok()
            .map(keccak256);
        let expected_digest = serde_json::to_vec(&expected.queries).ok().map(keccak256);
        assert!(actual_digest.is_some());
        assert_eq!(actual_digest, expected_digest);
        Ok(())
    }

    fn make_obligation_vertex(
        sender: Address,
        asset: AssetId,
        direction: FlowDirection,
        amount: u128,
        state: hpm_domain::NodeStateDto,
    ) -> crate::dag::FlowVertex {
        use crate::dag::{
            CheckpointSensitivity, EntitlementClass, FlowVertex, MakinaLockStatus,
            PreAsyncSafetyFlags,
        };
        use hpm_domain::{Availability, BatchId, ExecutionTarget, FlowNodeKind, GraphIdx, Stage};
        use smallvec::smallvec;

        FlowVertex {
            idx: GraphIdx(0),
            label: "obligation".to_owned(),
            kind: FlowNodeKind::ConvexSwap,
            chain: Chain::Base,
            position_id: None,
            pool_id: None,
            target: ExecutionTarget::Weiroll,
            sender,
            executor: HOLDER,
            wave: 0,
            batch_id: None,
            bundle_id: None,
            produced_boundary: None,
            required_boundaries: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            state,
            custody: None,
            resources: smallvec![],
            entitlements: smallvec![],
            token_in: smallvec![],
            token_out: smallvec![],
            min_amount_out: None,
            makina_lock: MakinaLockStatus::Unlocked,
            pre_async_safety: PreAsyncSafetyFlags::new(0),
            payload: FlowNodePayload::TokenObligation {
                asset,
                direction,
                amount,
                min_child_output: 0,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
            source_span: None,
        }
    }

    #[test]
    fn arena_roundtrip_nets_supply_ignores_inactive_and_matches_direct_extract()
    -> Result<(), FlowGraphError> {
        use hpm_domain::NodeStateDto;

        let holder_a = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        let holder_b = HolderRef {
            chain: Chain::Base,
            holder: address!("2222222222222222222222222222222222222222"),
        };
        let weth = AssetId::erc20(Chain::Base, WETH);
        let usdc = AssetId::erc20(Chain::Base, USDC);

        let mut arena = FlowDagArena::new();
        // Deliberately push holder_b before holder_a so arena demands are unsorted.
        arena.push_vertex(make_obligation_vertex(
            holder_b.holder,
            usdc,
            FlowDirection::Demand,
            500,
            NodeStateDto::Ready,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Supply,
            300,
            NodeStateDto::Ready,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Demand,
            1_000,
            NodeStateDto::Ready,
        ))?;
        // Inactive + zero-amount vertices must be ignored.
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Demand,
            9_999,
            NodeStateDto::OptimizedAway,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            holder_a.holder,
            usdc,
            FlowDirection::Demand,
            0,
            NodeStateDto::Ready,
        ))?;

        let observed = BTreeMap::from([((holder_a, usdc), U256::from(200_u64))]);
        let funding = BTreeMap::from([(holder_a, weth), (holder_b, weth)]);
        let dust = DustPolicy::with_default(U256::from(10_u64));

        let arena_report = extract_residual_queries_from_arena(&arena, &observed, &funding, &dust)?;

        // Expected direct equivalent: holder_a has 200 observed + 300 supply = 500 -> 500 deficit;
        // holder_b has 0 -> 500 deficit.
        let expected_inv = BTreeMap::from([((holder_a, usdc), U256::from(500_u64))]);
        let expected_demands = [
            IntentDemand {
                holder: holder_b,
                demand: IntentIndex(0),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(500_u64),
            },
            IntentDemand {
                holder: holder_a,
                demand: IntentIndex(2),
                funding_asset: weth,
                asset_out: usdc,
                required_amount: U256::from(1_000_u64),
            },
        ];
        let direct_report = extract_residual_route_queries(&ResidualExtractInput {
            available_inventory: &expected_inv,
            bucket_supplies: &[],
            intent_demands: &expected_demands,
            dust_policy: &dust,
        })?;

        assert_eq!(arena_report, direct_report);
        assert_eq!(arena_report.queries.len(), 2);
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercises holder >128 spill, asset >64 spill, tie-runs, untouched inventory holders, and multi-supply arena coalescing"
    )]
    #[test]
    fn streaming_ranker_spills_ties_untouched_holders_and_arena_coalescing_parity()
    -> Result<(), FlowGraphError> {
        let addr_n = |n: u32| -> Address {
            let mut b = [0u8; 20];
            if let Some(first) = b.first_mut() {
                *first = 0x40;
            }
            if let Some(tail) = b.get_mut(16..20) {
                tail.copy_from_slice(&n.to_be_bytes());
            }
            Address::from(b)
        };

        // 1. 150 distinct holders (crosses 128-holder inline table spill) + untouched pre/mid/post
        //    inventory holders + 80 assets on holder 0 (crosses 64-asset holder table spill) +
        //    same-(holder, demand.0) tie runs mixing SpendBucket and CoverDeficit.
        let mut inv = BTreeMap::new();
        let untouched_pre = HolderRef {
            chain: Chain::EthereumMainnet,
            holder: addr_n(1),
        };
        let untouched_post = HolderRef {
            chain: Chain::ArbitrumOne,
            holder: addr_n(999_999),
        };
        inv.insert(
            (untouched_pre, AssetId::native(Chain::EthereumMainnet)),
            U256::from(42u64),
        );
        inv.insert(
            (untouched_post, AssetId::native(Chain::ArbitrumOne)),
            U256::from(99u64),
        );

        let hot_holder = HolderRef {
            chain: Chain::Base,
            holder: addr_n(10),
        };
        let mut demands = Vec::new();
        let mut buckets = Vec::new();
        let base_fund = AssetId::erc20(Chain::Base, addr_n(50_000));
        for a in 0u32..80u32 {
            let asset = AssetId::erc20(Chain::Base, addr_n(10_000u32.saturating_add(a)));
            if a % 2 == 0 {
                inv.insert((hot_holder, asset), U256::from(100u64));
            }
            // Deliberately share IntentIndex(7) across multiple assets to stress tie-run sorting!
            demands.push(IntentDemand {
                holder: hot_holder,
                demand: IntentIndex(if a < 12 { 7 } else { a }),
                funding_asset: base_fund,
                asset_out: asset,
                required_amount: U256::from(250u64.saturating_add(u64::from(a))),
            });
        }
        buckets.push(BucketSupply {
            holder: hot_holder,
            bucket: BucketId(B256::repeat_byte(0x11)),
            asset_in: AssetId::erc20(Chain::Base, addr_n(10_005)),
            amount_in: U256::from(500u64),
            asset_out: AssetId::erc20(Chain::Base, addr_n(10_001)),
            demand: IntentIndex(7),
        });
        buckets.push(BucketSupply {
            holder: hot_holder,
            bucket: BucketId(B256::repeat_byte(0x12)),
            asset_in: AssetId::erc20(Chain::Base, addr_n(10_002)),
            amount_in: U256::from(400u64),
            asset_out: AssetId::erc20(Chain::Base, addr_n(10_003)),
            demand: IntentIndex(7),
        });

        // Add 150 distinct holders in reverse order to trigger HolderRanker::grow() + radix sort.
        for h in (100u32..250u32).rev() {
            let holder = HolderRef {
                chain: Chain::Optimism,
                holder: addr_n(h),
            };
            let a_in = AssetId::erc20(Chain::Optimism, addr_n(20_001));
            let a_out = AssetId::erc20(Chain::Optimism, addr_n(20_002));
            if h % 3 == 0 {
                inv.insert((holder, a_out), U256::from(50u64));
            }
            demands.push(IntentDemand {
                holder,
                demand: IntentIndex(h),
                funding_asset: a_in,
                asset_out: a_out,
                required_amount: U256::from(120u64),
            });
        }

        let mut dust = DustPolicy::with_default(U256::from(10u64));
        dust.per_asset_min_amount.insert(
            AssetId::erc20(Chain::Base, addr_n(10_001)),
            U256::from(300u64),
        );
        let input = ResidualExtractInput {
            available_inventory: &inv,
            bucket_supplies: &buckets,
            intent_demands: &demands,
            dust_policy: &dust,
        };
        let actual = extract_residual_route_queries(&input)?;
        let expected = reference_extract(&input)?;
        assert_eq!(actual, expected);

        // 2. Arena multi-supply coalescing for same (holder, asset) + observed balance merge.
        let mut arena = FlowDagArena::new();
        let usdc = AssetId::erc20(Chain::Base, USDC);
        let weth = AssetId::erc20(Chain::Base, WETH);
        let h_a = HolderRef {
            chain: Chain::Base,
            holder: HOLDER,
        };
        arena.push_vertex(make_obligation_vertex(
            HOLDER,
            usdc,
            FlowDirection::Supply,
            150,
            hpm_domain::NodeStateDto::Ready,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            HOLDER,
            usdc,
            FlowDirection::Supply,
            250,
            hpm_domain::NodeStateDto::Ready,
        ))?;
        arena.push_vertex(make_obligation_vertex(
            HOLDER,
            usdc,
            FlowDirection::Demand,
            700,
            hpm_domain::NodeStateDto::Ready,
        ))?;
        let obs = BTreeMap::from([((h_a, usdc), U256::from(100u64))]);
        let fund = BTreeMap::from([(h_a, weth)]);
        let rep = extract_residual_queries_from_arena(&arena, &obs, &fund, &dust)?;
        assert_eq!(rep.queries.len(), 1);
        assert_eq!(
            rep.queries.first().map(|q| q.kind),
            Some(RouteQueryKind::CoverDeficit {
                asset_in: weth,
                asset_out: usdc,
                amount_out: U256::from(200u64),
            })
        );
        assert_eq!(rep.remaining_inventory.get(&(h_a, usdc)), Some(&U256::ZERO));
        Ok(())
    }
}

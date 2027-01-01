//! Pre-computed [`HotExitCache`] maintaining fresh unwind calldata and `HpmPostConditionGuardV2`
//! preconditions across canonical block boundaries (`SPEC-14 §3.6`, `E9110`, `E7100`).
//!
//! Refreshes only positions whose [`RoaringBitmap`] `touched_pool_ids` intersect incoming
//! [`BlockStateDeltaHeader::touched_pool_ids`], enabling `< 50 µs` O(1) lookup at emergency
//! trigger time without cold route recomputation.

use alloy_primitives::{Address, B256, Bytes, U256};
use hashbrown::HashMap;
use hpm_domain::{CanonicalWriter, Chain};
use hpm_exex_core::{BlockStateDeltaHeader, GuardianCustodyTier, PublishedSnapshotHeader};
use hpm_lowering::LoweringCall;
use hpm_routing::RoutePlan;
use roaring::RoaringBitmap;
use smallvec::SmallVec;

use crate::error::SentinelError;

/// Canonical BLAKE3 domain separator for [`HotExitPlan::compute_digest`].
const HOT_EXIT_PLAN_DIGEST_DOMAIN: &str = "hpm.dev/v2.1/hot-exit-plan";

/// Cache key uniquely identifying a pre-computed exit plan for a position and unwind percentage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HotExitCacheKey {
    /// Deterministic 32-byte monitored position key.
    pub position_key: B256,
    /// Unwind size in basis points (`5_000` for Tier-0 partial de-risk, `10_000` for full exit).
    pub unwind_pct_bps: u16,
}

impl HotExitCacheKey {
    /// Constructs a [`HotExitCacheKey`] for `(position_key, unwind_pct_bps)`.
    #[must_use]
    pub const fn new(position_key: B256, unwind_pct_bps: u16) -> Self {
        Self {
            position_key,
            unwind_pct_bps,
        }
    }
}

/// Single pre-computed unsigned exit call step inside a [`HotExitPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotExitCallStep {
    /// Target protocol contract (pool, router, vault, lending market, or guard).
    pub target: Address,
    /// Optional 4-byte function selector for diagnostics and canonical hashing.
    pub selector: Option<[u8; 4]>,
    /// Pre-encoded unsigned calldata bytes (NEVER signed inside `ExEx` #1).
    pub calldata: Bytes,
    /// Native ETH value forwarded in wei.
    pub native_value: U256,
    /// `true` iff this step is a read-only `STATICCALL` (e.g., `HpmPostConditionGuardV2`).
    pub is_static: bool,
}

/// Pre-computed, unsigned hot-exit plan cached for sub-millisecond dispatch (`SPEC-14 §3.6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotExitPlan {
    /// Unique cache key (`position_key`, `unwind_pct_bps`).
    pub key: HotExitCacheKey,
    /// Network chain.
    pub chain: Chain,
    /// Position holder custody address (`recipient` verified against holder / mandate).
    pub holder: Address,
    /// Governing zero-custody or delegated guardian custody tier.
    pub custody_tier: GuardianCustodyTier,
    /// Canonical block height at which this plan was compiled/validated.
    pub pinned_block_number: u64,
    /// Canonical block hash at which this plan was compiled/validated (`EIP-1898`).
    pub pinned_block_hash: B256,
    /// Monotonic `PoolSnapshot` v8 generation used during route compilation.
    pub snapshot_generation: u64,
    /// Target exit sink asset address (e.g., USDC/WETH).
    pub exit_sink_asset: Address,
    /// Estimated total execution gas units for the complete exit batch.
    pub expected_gas_units: u64,
    /// Estimated AMM/unwind slippage cost (`C_slippage`) in `base_currency` smallest units.
    pub estimated_slippage_base: U256,
    /// Expected net exit proceeds in `base_currency` smallest units.
    pub expected_net_output_base: U256,
    /// Minimum enforceable output floor in `base_currency` smallest units.
    pub min_amount_out_base: U256,
    /// Representative unsigned/template transaction RLP bytes for rollup L1 DA fee sizing.
    pub representative_tx_rlp: Bytes,
    /// Dense `PoolId` bitmap touched by this route for incremental `BlockDelta` invalidation.
    pub touched_pool_ids: RoaringBitmap,
    /// `true` iff protocol-native `NativeArg` min-output/deadline bounds are embedded directly in
    /// the protocol calldata (MANDATORY for [`GuardianCustodyTier::Tier2EoaGuardian`], `E7100`).
    pub has_native_arg_bounds: bool,
    /// Opening stateless `HpmPostConditionGuardV2::assertPreconditions` (`0xf04f06a7`) call,
    /// attached at dispatch time (or pre-bound for known structural triggers).
    pub precondition_call: Option<LoweringCall>,
    /// Ordered unsigned exit call steps.
    pub steps: Vec<HotExitCallStep>,
    /// Canonical domain-separated BLAKE3 digest bound into `ProtectionTriggerIntent.exit_plan_digest`.
    pub plan_digest: B256,
}

/// Whether a [`HotExitPlan`] carries protocol-native `NativeArg` slippage/deadline bounds
/// (`E7100` enforcement for [`GuardianCustodyTier::Tier2EoaGuardian`]).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary NativeArg bound presence ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NativeArgBounds {
    /// Protocol-native min-output/deadline arguments are encoded directly in exit calldata.
    Present,
    /// Protocol lacks native on-chain min-output/deadline arguments (requires `GuardV2`).
    Absent,
}

impl HotExitPlan {
    /// Computes the canonical domain-separated BLAKE3 digest over every execution-relevant field.
    #[must_use]
    pub fn compute_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new(HOT_EXIT_PLAN_DIGEST_DOMAIN);
        w.write_b256(self.key.position_key)
            .write_u16(self.key.unwind_pct_bps)
            .write_u64(self.chain.chain_id().0)
            .write_address(self.holder)
            .write_u8(self.custody_tier.as_u8())
            .write_u64(self.pinned_block_number)
            .write_b256(self.pinned_block_hash)
            .write_u64(self.snapshot_generation)
            .write_address(self.exit_sink_asset)
            .write_u64(self.expected_gas_units)
            .write_u256(self.estimated_slippage_base)
            .write_u256(self.expected_net_output_base)
            .write_u256(self.min_amount_out_base)
            .write_u8(u8::from(self.has_native_arg_bounds));

        if let Some(precond) = &self.precondition_call {
            w.write_u8(1)
                .write_address(precond.target)
                .write_bytes(precond.selector.as_ref().map_or(&[][..], |s| s.as_slice()));
            if let Some(raw) = &precond.raw_calldata_override {
                w.write_bytes(raw.as_ref());
            }
            w.write_len(precond.args.len());
            for arg in &precond.args {
                if let hpm_lowering::CallArg::AbiEncodedDynamicTail { data, .. } = arg {
                    w.write_bytes(data.as_ref());
                }
            }
        } else {
            w.write_u8(0);
        }

        w.write_len(self.steps.len());
        for step in &self.steps {
            w.write_address(step.target)
                .write_u8(u8::from(step.is_static))
                .write_u256(step.native_value)
                .write_bytes(step.calldata.as_ref());
        }

        w.finalize()
    }

    /// Recomputes and updates [`Self::plan_digest`] in place.
    pub fn refresh_digest(&mut self) -> B256 {
        self.plan_digest = self.compute_digest();
        self.plan_digest
    }

    /// Constructs a [`HotExitPlan`] directly from an `hpm-routing` [`RoutePlan`] and lowered
    /// unsigned exit call steps, populating [`Self::touched_pool_ids`] automatically from every
    /// swap leg in `route_plan`.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit route-plan binding metadata with zero implicit globals"
    )]
    #[must_use]
    pub fn from_route_plan(
        key: HotExitCacheKey,
        chain: Chain,
        holder: Address,
        custody_tier: GuardianCustodyTier,
        pinned_block_number: u64,
        snapshot_generation: u64,
        exit_sink_asset: Address,
        route_plan: &RoutePlan,
        estimated_slippage_base: U256,
        min_amount_out_base: U256,
        representative_tx_rlp: Bytes,
        native_arg_bounds: NativeArgBounds,
        steps: Vec<HotExitCallStep>,
    ) -> Self {
        let mut touched_pool_ids = RoaringBitmap::new();
        for leg in &route_plan.legs {
            touched_pool_ids.insert(leg.pool_id.0);
        }

        let mut plan = Self {
            key,
            chain,
            holder,
            custody_tier,
            pinned_block_number,
            pinned_block_hash: route_plan.snapshot_block_hash,
            snapshot_generation,
            exit_sink_asset,
            expected_gas_units: route_plan.expected_gas_units,
            estimated_slippage_base,
            expected_net_output_base: route_plan.net_output_after_gas,
            min_amount_out_base,
            representative_tx_rlp,
            touched_pool_ids,
            has_native_arg_bounds: matches!(native_arg_bounds, NativeArgBounds::Present),
            precondition_call: None,
            steps,
            plan_digest: B256::ZERO,
        };
        plan.refresh_digest();
        plan
    }
}

/// Number of plan slots stored inline before a sparse pool needs a heap allocation.
const POOL_PLAN_BUCKET_INLINE_CAP: usize = 8;

/// Bound linear list operations even if the slots in a hub pool are widely scattered.
const POOL_PLAN_BUCKET_LIST_LIMIT: usize = 64;

/// Pool IDs `< 65_536` are pre-filtered via an L1-resident bitset (at most 8 KiB) so unwatched
/// pools in `BlockStateDeltaHeader::touched_pool_ids` never probe `pool_to_plans`.
const WATCHED_POOL_PREFILTER_LIMIT: u32 = 65_536;

/// Dense word-packed bitset over `u32` plan slot indices with an exact O(1) population counter.
#[derive(Clone, Debug, Default)]
struct SlotBitset {
    words: Vec<u64>,
    count: usize,
}

impl SlotBitset {
    #[inline]
    fn word_and_mask(slot: u32) -> (usize, u64) {
        let word_idx = usize::try_from(slot >> 6).unwrap_or(usize::MAX);
        let mask = 1u64 << (slot & 63);
        (word_idx, mask)
    }

    #[inline]
    const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    fn contains(&self, slot: u32) -> bool {
        let (word_idx, mask) = Self::word_and_mask(slot);
        self.words.get(word_idx).is_some_and(|&w| (w & mask) != 0)
    }

    #[inline]
    fn insert(&mut self, slot: u32) -> bool {
        let (word_idx, mask) = Self::word_and_mask(slot);
        let needed = word_idx.saturating_add(1);
        if self.words.len() < needed {
            self.words.resize(needed, 0);
        }
        if let Some(word) = self.words.get_mut(word_idx)
            && (*word & mask) == 0
        {
            *word |= mask;
            self.count = self.count.saturating_add(1);
            return true;
        }
        false
    }

    #[inline]
    fn remove(&mut self, slot: u32) -> bool {
        if self.count == 0 {
            return false;
        }
        let (word_idx, mask) = Self::word_and_mask(slot);
        if let Some(word) = self.words.get_mut(word_idx)
            && (*word & mask) != 0
        {
            *word &= !mask;
            self.count = self.count.saturating_sub(1);
            return true;
        }
        false
    }

    fn clear_in_place(&mut self) {
        if self.count == 0 {
            return;
        }
        self.words.fill(0);
        self.count = 0;
    }

    fn clear_and_drop(&mut self) {
        self.words.clear();
        self.count = 0;
    }

    /// Wordwise OR of `src` into `self`, returning the number of newly set bits and optionally
    /// clearing overlapping bits from `clear_other` in the same pass.
    fn or_words(&mut self, src: &[u64], clear_other: Option<&mut Self>) -> usize {
        if src.len() > self.words.len() {
            self.words.resize(src.len(), 0);
        }
        let mut added: usize = 0;
        for (dst_w, &src_w) in self.words.iter_mut().zip(src.iter()) {
            let newly = src_w & !*dst_w;
            if newly != 0 {
                *dst_w |= newly;
                added = added.saturating_add(usize::try_from(newly.count_ones()).unwrap_or(0));
            }
        }
        self.count = self.count.saturating_add(added);

        if let Some(other) = clear_other
            && !other.is_empty()
        {
            let mut cleared_total: usize = 0;
            for (other_w, &src_w) in other.words.iter_mut().zip(src.iter()) {
                let overlap = *other_w & src_w;
                if overlap != 0 {
                    *other_w &= !overlap;
                    cleared_total = cleared_total
                        .saturating_add(usize::try_from(overlap.count_ones()).unwrap_or(0));
                }
            }
            other.count = other.count.saturating_sub(cleared_total);
        }
        added
    }

    /// Visits every set slot index in ascending slot order without allocation.
    fn for_each_one(&self, mut f: impl FnMut(u32)) {
        if self.count == 0 {
            return;
        }
        for (word_idx, &raw_word) in self.words.iter().enumerate() {
            let mut word = raw_word;
            if word == 0 {
                continue;
            }
            let base = u32::try_from(word_idx).unwrap_or(0).saturating_mul(64);
            while word != 0 {
                let bit = word.trailing_zeros();
                f(base.saturating_add(bit));
                word &= word.wrapping_sub(1);
            }
        }
    }
}

#[derive(Clone, Debug)]
enum PoolPlanBucket {
    List(SmallVec<[u32; POOL_PLAN_BUCKET_INLINE_CAP]>),
    Bitset(SlotBitset),
}

impl Default for PoolPlanBucket {
    fn default() -> Self {
        Self::List(SmallVec::new())
    }
}

impl PoolPlanBucket {
    fn insert(&mut self, slot: u32) {
        match self {
            Self::List(vec) => {
                if vec.contains(&slot) {
                    return;
                }
                // A bitset scans from slot zero through the highest slot on every delta.
                // Keep a short list when that would cost more than four words per entry.
                // Check older slots too since refreshing a plan can add a lower slot.
                let sparse = || {
                    let budget = vec.len().saturating_add(1).saturating_mul(4);
                    core::iter::once(slot)
                        .chain(vec.iter().copied())
                        .any(|id| SlotBitset::word_and_mask(id).0 >= budget)
                };
                if vec.len() < POOL_PLAN_BUCKET_INLINE_CAP
                    || (vec.len() < POOL_PLAN_BUCKET_LIST_LIMIT && sparse())
                {
                    vec.push(slot);
                } else {
                    let mut bits = SlotBitset::default();
                    for existing in vec.drain(..) {
                        bits.insert(existing);
                    }
                    bits.insert(slot);
                    *self = Self::Bitset(bits);
                }
            }
            Self::Bitset(bits) => {
                bits.insert(slot);
            }
        }
    }

    fn remove(&mut self, slot: u32) {
        match self {
            Self::List(vec) => {
                if let Some(pos) = vec.iter().position(|&s| s == slot) {
                    let _ = vec.swap_remove(pos);
                }
            }
            Self::Bitset(bits) => {
                bits.remove(slot);
            }
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::List(vec) => vec.is_empty(),
            Self::Bitset(bits) => bits.is_empty(),
        }
    }
}

#[derive(Clone, Debug)]
struct CachedHotExitPlan {
    plan: HotExitPlan,
    inserted_at_epoch: u64,
    synced_delta_seq: u64,
}

/// Inverted `pool_id -> plan slot` index paired with an L1-resident watched-pool bit prefilter.
#[derive(Clone, Debug, Default)]
struct PoolPlanIndex {
    pool_to_plans: HashMap<u32, PoolPlanBucket>,
    /// Bitset over `pool_id < WATCHED_POOL_PREFILTER_LIMIT` (at most 8 KiB) to skip unwatched
    /// pools in `on_block_delta` without hashing or probing `pool_to_plans`.
    watched_pool_bits: Vec<u64>,
    /// Number of indexed buckets with `pool_id >= WATCHED_POOL_PREFILTER_LIMIT`.
    overflow_pool_count: usize,
}

impl PoolPlanIndex {
    #[inline]
    fn is_watched_fast(&self, pid: u32) -> bool {
        if pid < WATCHED_POOL_PREFILTER_LIMIT {
            let word_idx = usize::try_from(pid >> 6).unwrap_or(usize::MAX);
            let mask = 1u64 << (pid & 63);
            self.watched_pool_bits
                .get(word_idx)
                .is_some_and(|&w| (w & mask) != 0)
        } else {
            self.overflow_pool_count > 0
        }
    }

    fn mark_pool_watched(&mut self, pid: u32) {
        if pid < WATCHED_POOL_PREFILTER_LIMIT {
            let word_idx = usize::try_from(pid >> 6).unwrap_or(usize::MAX);
            let needed = word_idx.saturating_add(1);
            if self.watched_pool_bits.len() < needed {
                self.watched_pool_bits.resize(needed, 0);
            }
            if let Some(word) = self.watched_pool_bits.get_mut(word_idx) {
                *word |= 1u64 << (pid & 63);
            }
        } else {
            self.overflow_pool_count = self.overflow_pool_count.saturating_add(1);
        }
    }

    fn unmark_pool_watched(&mut self, pid: u32) {
        if pid < WATCHED_POOL_PREFILTER_LIMIT {
            let word_idx = usize::try_from(pid >> 6).unwrap_or(usize::MAX);
            if let Some(word) = self.watched_pool_bits.get_mut(word_idx) {
                *word &= !(1u64 << (pid & 63));
            }
        } else {
            self.overflow_pool_count = self.overflow_pool_count.saturating_sub(1);
        }
    }

    fn insert_slot(&mut self, pid: u32, slot: u32) {
        match self.pool_to_plans.entry(pid) {
            hashbrown::hash_map::Entry::Occupied(mut occ) => {
                occ.get_mut().insert(slot);
            }
            hashbrown::hash_map::Entry::Vacant(vac) => {
                let mut bucket = PoolPlanBucket::default();
                bucket.insert(slot);
                vac.insert(bucket);
                self.mark_pool_watched(pid);
            }
        }
    }

    fn index_plan_pools(&mut self, slot: u32, pools: &RoaringBitmap) {
        for pid in pools {
            self.insert_slot(pid, slot);
        }
    }

    fn unindex_plan_pool(&mut self, slot: u32, pid: u32) {
        let remove_empty = self.pool_to_plans.get_mut(&pid).is_some_and(|bucket| {
            bucket.remove(slot);
            bucket.is_empty()
        });
        if remove_empty {
            self.pool_to_plans.remove(&pid);
            self.unmark_pool_watched(pid);
        }
    }

    fn update_plan_pools(
        &mut self,
        slot: u32,
        prev_pools: &RoaringBitmap,
        next_pools: &RoaringBitmap,
    ) {
        for pid in prev_pools {
            if !next_pools.contains(pid) {
                self.unindex_plan_pool(slot, pid);
            }
        }
        for pid in next_pools {
            if !prev_pools.contains(pid) {
                self.insert_slot(pid, slot);
            }
        }
    }

    fn clear(&mut self) {
        self.pool_to_plans.clear();
        self.watched_pool_bits.clear();
        self.overflow_pool_count = 0;
    }
}

/// In-memory cache of pre-computed hot exit plans (`SPEC-14 §3.6`).
///
/// Invalidated incrementally on canonical block deltas via an inverted `pool_id -> slots` index
/// (`O(N_touched_plans / 64)` on hub pools) with lazy untouched-plan header/digest refresh, and
/// flushed atomically on chain reorgs.
#[derive(Clone, Debug)]
pub struct HotExitCache {
    chain: Chain,
    active_block_number: u64,
    active_block_hash: B256,
    active_generation: u64,
    active_epoch: u64,
    delta_seq: u64,
    /// Dense slot array storing cached plans (`0..slots.len()` until reorg clear).
    slots: Vec<CachedHotExitPlan>,
    /// Single `HotExitCacheKey -> u32 slot` index.
    key_to_slot: HashMap<HotExitCacheKey, u32>,
    /// Inverted `pool_id -> plan slots` index with L1 watched-pool bit prefilter.
    pool_index: PoolPlanIndex,
    /// Stale plan slots awaiting background route refresh.
    stale_bits: SlotBitset,
    /// Non-stale plan slots whose `inserted_at_epoch != active_epoch` (empty in steady state).
    non_current_epoch_bits: SlotBitset,
    /// Non-stale current-epoch plan slots inserted at the current `delta_seq` whose
    /// `pinned_block_hash != active_block_hash` (empty in steady state).
    unpinned_tip_bits: SlotBitset,
}

impl HotExitCache {
    /// Creates an empty [`HotExitCache`] pinned to `(chain, block_number, block_hash, generation)`.
    #[must_use]
    pub fn new(
        chain: Chain,
        active_block_number: u64,
        active_block_hash: B256,
        active_generation: u64,
    ) -> Self {
        Self {
            chain,
            active_block_number,
            active_block_hash,
            active_generation,
            active_epoch: 1,
            delta_seq: 0,
            slots: Vec::new(),
            key_to_slot: HashMap::new(),
            pool_index: PoolPlanIndex::default(),
            stale_bits: SlotBitset::default(),
            non_current_epoch_bits: SlotBitset::default(),
            unpinned_tip_bits: SlotBitset::default(),
        }
    }

    /// Network chain tracked by this cache.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Active canonical block height tracked by this cache.
    #[must_use]
    pub const fn active_block_number(&self) -> u64 {
        self.active_block_number
    }

    /// Active canonical block hash tracked by this cache.
    #[must_use]
    pub const fn active_block_hash(&self) -> B256 {
        self.active_block_hash
    }

    /// Active `PoolSnapshot` v8 generation tracked by this cache.
    #[must_use]
    pub const fn active_generation(&self) -> u64 {
        self.active_generation
    }

    /// Total cached plans (including any currently marked stale).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.slots.len()
    }

    /// Returns `true` iff no exit plans are cached.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Number of cached plans currently flagged stale and awaiting background route refresh.
    #[must_use]
    pub const fn stale_count(&self) -> usize {
        self.stale_bits.len()
    }

    /// Inserts or refreshes a pre-computed [`HotExitPlan`], enforcing `E7100` (`NativeArg`
    /// requirement for [`GuardianCustodyTier::Tier2EoaGuardian`]) and canonical digest computation.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::EoaGuardUnenforceable`] (`E7100`) if `Tier2EoaGuardian` lacks
    /// `has_native_arg_bounds`, or [`SentinelError::HotExitRouteUnavailable`] (`E9110`) if chain
    /// mismatches, `steps` is empty, or `expected_gas_units == 0`.
    pub fn upsert_plan(&mut self, mut plan: HotExitPlan) -> Result<B256, SentinelError> {
        if plan.chain != self.chain {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "HotExitPlan chain {} != cache chain {}",
                plan.chain, self.chain
            )));
        }
        if plan.custody_tier == GuardianCustodyTier::Tier2EoaGuardian && !plan.has_native_arg_bounds
        {
            return Err(SentinelError::EoaGuardUnenforceable(format!(
                "position {} under Tier2EoaGuardian requires protocol-native NativeArg bounds",
                plan.key.position_key
            )));
        }
        if plan.steps.is_empty() {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "HotExitPlan for position {} has zero call steps",
                plan.key.position_key
            )));
        }
        if plan.expected_gas_units == 0 {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "HotExitPlan for position {} has zero expected_gas_units",
                plan.key.position_key
            )));
        }

        let digest = plan.refresh_digest();
        let key = plan.key;
        let is_unpinned_at_tip = plan.pinned_block_hash != self.active_block_hash;

        let slot = match self.key_to_slot.entry(key) {
            hashbrown::hash_map::Entry::Occupied(occ) => {
                let slot = *occ.get();
                if let Some(slot_idx) = usize::try_from(slot).ok()
                    && let Some(entry) = self.slots.get_mut(slot_idx)
                {
                    if entry.plan.touched_pool_ids != plan.touched_pool_ids {
                        self.pool_index.update_plan_pools(
                            slot,
                            &entry.plan.touched_pool_ids,
                            &plan.touched_pool_ids,
                        );
                    }
                    entry.plan = plan;
                    entry.inserted_at_epoch = self.active_epoch;
                    entry.synced_delta_seq = self.delta_seq;
                }
                slot
            }
            hashbrown::hash_map::Entry::Vacant(vac) => {
                let slot = u32::try_from(self.slots.len()).map_err(|_| {
                    SentinelError::HotExitRouteUnavailable(String::from(
                        "hot exit cache slot capacity exceeded",
                    ))
                })?;
                self.pool_index
                    .index_plan_pools(slot, &plan.touched_pool_ids);
                self.slots.push(CachedHotExitPlan {
                    plan,
                    inserted_at_epoch: self.active_epoch,
                    synced_delta_seq: self.delta_seq,
                });
                vac.insert(slot);
                slot
            }
        };

        self.stale_bits.remove(slot);
        self.non_current_epoch_bits.remove(slot);
        if is_unpinned_at_tip {
            self.unpinned_tip_bits.insert(slot);
        } else {
            self.unpinned_tip_bits.remove(slot);
        }
        Ok(digest)
    }

    /// Attaches a freshly synthesized `HpmPostConditionGuardV2::assertPreconditions` call to a
    /// cached plan and recomputes its canonical [`HotExitPlan::plan_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::HotExitRouteUnavailable`] (`E9110`) if `key` is absent or stale.
    pub fn attach_precondition_call(
        &mut self,
        key: HotExitCacheKey,
        precondition_call: LoweringCall,
    ) -> Result<B256, SentinelError> {
        let Some(&slot) = self.key_to_slot.get(&key) else {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "no cached hot exit plan for ({}, {} bps)",
                key.position_key, key.unwind_pct_bps
            )));
        };
        if self.stale_bits.contains(slot) {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "cannot attach precondition to stale hot exit plan ({}, {} bps)",
                key.position_key, key.unwind_pct_bps
            )));
        }
        let active_block_number = self.active_block_number;
        let active_block_hash = self.active_block_hash;
        let active_generation = self.active_generation;
        let active_epoch = self.active_epoch;
        let delta_seq = self.delta_seq;
        let Some(entry) = usize::try_from(slot)
            .ok()
            .and_then(|idx| self.slots.get_mut(idx))
        else {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "no cached hot exit plan for ({}, {} bps)",
                key.position_key, key.unwind_pct_bps
            )));
        };
        if entry.inserted_at_epoch == active_epoch && entry.synced_delta_seq < delta_seq {
            entry.plan.pinned_block_number = active_block_number;
            entry.plan.pinned_block_hash = active_block_hash;
            entry.plan.snapshot_generation = active_generation;
            entry.synced_delta_seq = delta_seq;
        }
        entry.plan.precondition_call = Some(precondition_call);
        Ok(entry.plan.refresh_digest())
    }

    /// O(1) lookup of a fresh, block-hash-pinned [`HotExitPlan`] (`< 50 µs`, zero allocations).
    ///
    /// Lazily fast-forwards untouched plans' pinned block header, generation, and canonical
    /// BLAKE3 digest on first lookup after incremental [`Self::on_block_delta`] updates.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::HotExitRouteUnavailable`] (`E9110`) if the entry is missing,
    /// invalidated by a pool delta, or pinned to a stale block hash.
    pub fn lookup_fresh(
        &mut self,
        key: HotExitCacheKey,
        expected_block_hash: B256,
    ) -> Result<&HotExitPlan, SentinelError> {
        let Some(&slot) = self.key_to_slot.get(&key) else {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "no hot exit plan cached for ({}, {} bps)",
                key.position_key, key.unwind_pct_bps
            )));
        };
        if self.stale_bits.contains(slot) {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "hot exit plan ({}, {} bps) invalidated by touched pool delta",
                key.position_key, key.unwind_pct_bps
            )));
        }
        let active_block_number = self.active_block_number;
        let active_block_hash = self.active_block_hash;
        let active_generation = self.active_generation;
        let active_epoch = self.active_epoch;
        let delta_seq = self.delta_seq;
        let Some(entry) = usize::try_from(slot)
            .ok()
            .and_then(|idx| self.slots.get_mut(idx))
        else {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "no hot exit plan cached for ({}, {} bps)",
                key.position_key, key.unwind_pct_bps
            )));
        };
        if entry.inserted_at_epoch == active_epoch && entry.synced_delta_seq < delta_seq {
            entry.plan.pinned_block_number = active_block_number;
            entry.plan.pinned_block_hash = active_block_hash;
            entry.plan.snapshot_generation = active_generation;
            entry.plan.refresh_digest();
            entry.synced_delta_seq = delta_seq;
        }
        if entry.plan.pinned_block_hash != expected_block_hash {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "hot exit plan ({}, {} bps) pinned to stale block {} != expected {}",
                key.position_key,
                key.unwind_pct_bps,
                entry.plan.pinned_block_hash,
                expected_block_hash
            )));
        }
        Ok(&entry.plan)
    }

    /// Strict O(1) lookup of a fresh, block-hash-pinned [`HotExitPlan`] verifying that the cached
    /// plan matches the active `expected_chain`, `expected_holder`, `expected_custody_tier`,
    /// `key` (position + unwind fraction), and `Tier2EoaGuardian` `NativeArg` enforcement (`E7100`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::EoaGuardUnenforceable`] (`E7100`) if `expected_custody_tier` is
    /// [`GuardianCustodyTier::Tier2EoaGuardian`] and the cached plan lacks protocol-native arg
    /// bounds, or [`SentinelError::HotExitRouteUnavailable`] (`E9110`) if the entry is missing,
    /// stale, or mismatches `chain`, `holder`, `custody_tier`, or `key`.
    pub fn lookup_fresh_verified(
        &mut self,
        key: HotExitCacheKey,
        expected_block_hash: B256,
        expected_chain: Chain,
        expected_holder: Address,
        expected_custody_tier: GuardianCustodyTier,
    ) -> Result<&HotExitPlan, SentinelError> {
        if self.chain != expected_chain {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "hot exit cache chain {} != expected chain {expected_chain}",
                self.chain
            )));
        }
        let plan = self.lookup_fresh(key, expected_block_hash)?;
        if plan.chain != expected_chain {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "hot exit plan chain {} != expected chain {expected_chain}",
                plan.chain
            )));
        }
        if plan.holder != expected_holder {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "hot exit plan holder {} != expected holder {expected_holder}",
                plan.holder
            )));
        }
        if plan.key != key {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "hot exit plan key ({}, {} bps) != requested ({}, {} bps)",
                plan.key.position_key,
                plan.key.unwind_pct_bps,
                key.position_key,
                key.unwind_pct_bps
            )));
        }
        if plan.custody_tier != expected_custody_tier {
            return Err(SentinelError::HotExitRouteUnavailable(format!(
                "hot exit plan custody tier {:?} != expected {:?}",
                plan.custody_tier, expected_custody_tier
            )));
        }
        if expected_custody_tier == GuardianCustodyTier::Tier2EoaGuardian
            && !plan.has_native_arg_bounds
        {
            return Err(SentinelError::EoaGuardUnenforceable(format!(
                "position {} under Tier2EoaGuardian requires protocol-native NativeArg bounds",
                plan.key.position_key
            )));
        }
        Ok(plan)
    }

    /// Applies an incremental [`BlockStateDeltaHeader`] from `ExEx` #2 (`lane_id = 1`) in
    /// strictly `O(N_touched_plans / 64)` wordwise time on hub pools:
    /// - Marks ONLY cached plans indexed under `delta.touched_pool_ids` as stale (`E9110` until
    ///   refreshed).
    /// - Untouched plans fast-forward lazily in O(1) on [`Self::lookup_fresh`] with zero
    ///   per-block BLAKE3 rehashing!
    ///
    /// Returns the number of newly invalidated plans requiring route refresh.
    pub fn on_block_delta(&mut self, delta: &BlockStateDeltaHeader) -> usize {
        if delta.chain_id != self.chain.chain_id().0 {
            return 0;
        }
        let new_hash = B256::from(delta.block_hash.0);
        let prev_delta_seq = self.delta_seq;
        self.active_block_number = delta.block_number;
        self.active_block_hash = new_hash;
        self.active_generation = delta.generation;
        self.delta_seq = self.delta_seq.saturating_add(1);

        let mut invalidated: usize = 0;
        if !self.slots.is_empty() {
            for &pid in &delta.touched_pool_ids {
                if !self.pool_index.is_watched_fast(pid) {
                    continue;
                }
                if let Some(bucket) = self.pool_index.pool_to_plans.get(&pid) {
                    match bucket {
                        PoolPlanBucket::List(vec) => {
                            let has_non_current = !self.non_current_epoch_bits.is_empty();
                            for &slot in vec {
                                if self.stale_bits.insert(slot) {
                                    invalidated = invalidated.saturating_add(1);
                                }
                                if has_non_current {
                                    self.non_current_epoch_bits.remove(slot);
                                }
                            }
                        }
                        PoolPlanBucket::Bitset(bits) => {
                            let non_current = (!self.non_current_epoch_bits.is_empty())
                                .then_some(&mut self.non_current_epoch_bits);
                            let added = self.stale_bits.or_words(&bits.words, non_current);
                            invalidated = invalidated.saturating_add(added);
                        }
                    }
                }
            }
        }

        if self.delta_seq > prev_delta_seq {
            self.unpinned_tip_bits.clear_in_place();
        } else {
            for (idx, entry) in self.slots.iter().enumerate() {
                if let Ok(slot) = u32::try_from(idx)
                    && !self.stale_bits.contains(slot)
                    && entry.inserted_at_epoch == self.active_epoch
                    && entry.plan.pinned_block_hash != new_hash
                {
                    self.unpinned_tip_bits.insert(slot);
                }
            }
        }

        invalidated
    }

    /// Synchronizes cache state with a newly published full [`PublishedSnapshotHeader`].
    ///
    /// Marks any plan pinned to a different block hash as stale so stale routes are never used.
    /// Runs in O(1) with zero allocations on steady-state blocks whose snapshot matches the active
    /// delta tip.
    pub fn on_snapshot_published(&mut self, header: &PublishedSnapshotHeader) {
        if header.chain_id != self.chain.chain_id().0 {
            return;
        }
        let new_hash = B256::from(header.block_hash.0);
        let matches_active_delta_tip = new_hash == self.active_block_hash;
        self.active_block_number = header.block_number;
        self.active_block_hash = new_hash;
        self.active_generation = header.generation;

        if matches_active_delta_tip {
            self.reconcile_matching_tip_snapshot(new_hash);
        } else {
            self.active_epoch = self.active_epoch.saturating_add(1);
            self.non_current_epoch_bits.clear_in_place();
            self.unpinned_tip_bits.clear_in_place();
            for (idx, entry) in self.slots.iter().enumerate() {
                if let Ok(slot) = u32::try_from(idx) {
                    if entry.plan.pinned_block_hash != new_hash {
                        self.stale_bits.insert(slot);
                    } else if !self.stale_bits.contains(slot)
                        && entry.inserted_at_epoch != self.active_epoch
                    {
                        self.non_current_epoch_bits.insert(slot);
                    }
                }
            }
        }
    }

    fn reconcile_matching_tip_snapshot(&mut self, new_hash: B256) {
        if !self.non_current_epoch_bits.is_empty() {
            let active_epoch = self.active_epoch;
            let mut cleared_total: usize = 0;
            for (word_idx, word_ref) in self.non_current_epoch_bits.words.iter_mut().enumerate() {
                let mut word = *word_ref;
                if word == 0 {
                    continue;
                }
                let base = u32::try_from(word_idx).unwrap_or(0).saturating_mul(64);
                let mut keep = word;
                while word != 0 {
                    let bit = word.trailing_zeros();
                    let mask = 1u64 << bit;
                    word &= word.wrapping_sub(1);
                    let slot = base.saturating_add(bit);
                    let should_keep = usize::try_from(slot)
                        .ok()
                        .and_then(|idx| self.slots.get(idx))
                        .is_some_and(|entry| {
                            if entry.inserted_at_epoch == active_epoch
                                || self.stale_bits.contains(slot)
                            {
                                return false;
                            }
                            if entry.plan.pinned_block_hash != new_hash {
                                self.stale_bits.insert(slot);
                                return false;
                            }
                            true
                        });
                    if !should_keep {
                        keep &= !mask;
                        cleared_total = cleared_total.saturating_add(1);
                    }
                }
                *word_ref = keep;
            }
            self.non_current_epoch_bits.count = self
                .non_current_epoch_bits
                .count
                .saturating_sub(cleared_total);
        }

        if !self.unpinned_tip_bits.is_empty() {
            let active_epoch = self.active_epoch;
            let delta_seq = self.delta_seq;
            for (word_idx, word_ref) in self.unpinned_tip_bits.words.iter_mut().enumerate() {
                let mut word = *word_ref;
                if word == 0 {
                    continue;
                }
                *word_ref = 0;
                let base = u32::try_from(word_idx).unwrap_or(0).saturating_mul(64);
                while word != 0 {
                    let bit = word.trailing_zeros();
                    word &= word.wrapping_sub(1);
                    let slot = base.saturating_add(bit);
                    if let Some(entry) = usize::try_from(slot)
                        .ok()
                        .and_then(|idx| self.slots.get(idx))
                    {
                        let lazily_current = entry.inserted_at_epoch == active_epoch
                            && entry.synced_delta_seq < delta_seq;
                        if !lazily_current && entry.plan.pinned_block_hash != new_hash {
                            self.stale_bits.insert(slot);
                        }
                    }
                }
            }
            self.unpinned_tip_bits.count = 0;
        }
    }

    /// Atomically flushes all cached exit plans upon canonical chain reorg or revert so no
    /// orphaned route or calldata can ever be dispatched (`SPEC-14 §2.4`).
    pub fn invalidate_all_on_reorg(&mut self, new_block_number: u64, new_block_hash: B256) {
        self.slots.clear();
        self.key_to_slot.clear();
        self.pool_index.clear();
        self.stale_bits.clear_and_drop();
        self.non_current_epoch_bits.clear_and_drop();
        self.unpinned_tip_bits.clear_and_drop();
        self.active_block_number = new_block_number;
        self.active_block_hash = new_block_hash;
        self.active_epoch = self.active_epoch.saturating_add(1);
    }

    /// Returns all currently stale [`HotExitCacheKey`]s waiting for route refresh in deterministic
    /// `(position_key, unwind_pct_bps)` order.
    #[must_use]
    pub fn stale_keys(&self) -> Vec<HotExitCacheKey> {
        let mut keys = Vec::with_capacity(self.stale_bits.len());
        self.stale_bits.for_each_one(|slot| {
            if let Some(entry) = usize::try_from(slot)
                .ok()
                .and_then(|idx| self.slots.get(idx))
            {
                keys.push(entry.plan.key);
            }
        });
        keys.sort_unstable_by_key(|k| (k.position_key, k.unwind_pct_bps));
        keys
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use hpm_domain::DiagCode;
    use hpm_pool_state::B256Bytes;

    use super::*;

    fn sample_plan(
        pos_byte: u8,
        block_hash: B256,
        pool_ids: &[u32],
        custody_tier: GuardianCustodyTier,
        native_bounds: NativeArgBounds,
    ) -> HotExitPlan {
        let mut bitmap = RoaringBitmap::new();
        for &pid in pool_ids {
            bitmap.insert(pid);
        }
        HotExitPlan {
            key: HotExitCacheKey::new(B256::repeat_byte(pos_byte), 10_000),
            chain: Chain::Base,
            holder: address!("0x1111111111111111111111111111111111111111"),
            custody_tier,
            pinned_block_number: 100,
            pinned_block_hash: block_hash,
            snapshot_generation: 1,
            exit_sink_asset: address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            expected_gas_units: 350_000,
            estimated_slippage_base: U256::from(1_000_000u64),
            expected_net_output_base: U256::from(499_000_000_000u64),
            min_amount_out_base: U256::from(495_000_000_000u64),
            representative_tx_rlp: Bytes::from_static(&[0x02, 0xf8, 0x01]),
            touched_pool_ids: bitmap,
            has_native_arg_bounds: matches!(native_bounds, NativeArgBounds::Present),
            precondition_call: None,
            steps: vec![HotExitCallStep {
                target: address!("0x2222222222222222222222222222222222222222"),
                selector: Some([0x2e, 0x1a, 0x7d, 0x4d]),
                calldata: Bytes::from_static(&[0x2e, 0x1a, 0x7d, 0x4d]),
                native_value: U256::ZERO,
                is_static: false,
            }],
            plan_digest: B256::ZERO,
        }
    }

    #[test]
    fn enforces_e7100_on_eoa_without_native_arg_bounds() {
        let h1 = B256::repeat_byte(0x11);
        let mut cache = HotExitCache::new(Chain::Base, 100, h1, 1);

        let unsafe_eoa = sample_plan(
            0x01,
            h1,
            &[7],
            GuardianCustodyTier::Tier2EoaGuardian,
            NativeArgBounds::Absent,
        );
        let err = cache
            .upsert_plan(unsafe_eoa)
            .expect_err("EOA without NativeArg bounds must fail with E7100");
        assert_eq!(err.diag_code(), DiagCode::E7100);

        let safe_eoa = sample_plan(
            0x01,
            h1,
            &[7],
            GuardianCustodyTier::Tier2EoaGuardian,
            NativeArgBounds::Present,
        );
        cache
            .upsert_plan(safe_eoa)
            .expect("EOA with NativeArg passes");
    }

    #[test]
    fn incremental_block_delta_invalidates_only_touched_pools_and_fast_forwards_untouched() {
        let h1 = B256::repeat_byte(0x11);
        let h2 = B256::repeat_byte(0x22);
        let mut cache = HotExitCache::new(Chain::Base, 100, h1, 1);

        let plan_a = sample_plan(
            0x01,
            h1,
            &[10, 11],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        let plan_b = sample_plan(
            0x02,
            h1,
            &[20, 21],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        let key_a = plan_a.key;
        let key_b = plan_b.key;
        cache.upsert_plan(plan_a).expect("insert A");
        cache.upsert_plan(plan_b).expect("insert B");

        let delta = BlockStateDeltaHeader {
            chain_id: Chain::Base.chain_id().0,
            block_number: 101,
            block_hash: B256Bytes(h2.0),
            parent_hash: B256Bytes(h1.0),
            generation: 2,
            touched_pool_ids: vec![11, 99],
            block_delta_rkyv: Vec::new(),
            aux_delta_rkyv: Vec::new(),
            payload_blake3: B256Bytes([0; 32]),
        };

        let invalidated = cache.on_block_delta(&delta);
        assert_eq!(invalidated, 1);
        assert_eq!(cache.stale_count(), 1);

        // Plan A touched pool 11 -> E9110 stale!
        let err = cache
            .lookup_fresh(key_a, h2)
            .expect_err("touched plan must be stale");
        assert_eq!(err.diag_code(), DiagCode::E9110);

        // Plan B untouched -> automatically fast-forwarded to block 101 / h2!
        let fresh_b = cache.lookup_fresh(key_b, h2).expect("untouched plan fresh");
        assert_eq!(fresh_b.pinned_block_number, 101);
        assert_eq!(fresh_b.pinned_block_hash, h2);
        assert_eq!(fresh_b.snapshot_generation, 2);

        // Reorg clears all plans cleanly.
        cache.invalidate_all_on_reorg(99, B256::repeat_byte(0x09));
        assert!(cache.is_empty());
    }

    #[test]
    fn lookup_fresh_verified_rejects_custody_tier_holder_and_chain_mismatch() {
        let h1 = B256::repeat_byte(0x11);
        let mut cache = HotExitCache::new(Chain::Base, 100, h1, 1);
        let plan = sample_plan(
            0x01,
            h1,
            &[10],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        let key = plan.key;
        let holder = plan.holder;
        cache.upsert_plan(plan).expect("insert plan");

        // Exact match succeeds.
        assert!(
            cache
                .lookup_fresh_verified(
                    key,
                    h1,
                    Chain::Base,
                    holder,
                    GuardianCustodyTier::Tier2SafePresigned,
                )
                .is_ok()
        );

        // Custody tier mismatch (e.g. Safe plan requested for EOA guardian) fails closed.
        let tier_err = cache
            .lookup_fresh_verified(
                key,
                h1,
                Chain::Base,
                holder,
                GuardianCustodyTier::Tier2EoaGuardian,
            )
            .expect_err("mismatched custody_tier must fail");
        assert_eq!(tier_err.diag_code(), DiagCode::E9110);

        // Holder mismatch fails closed.
        let holder_err = cache
            .lookup_fresh_verified(
                key,
                h1,
                Chain::Base,
                Address::repeat_byte(0x99),
                GuardianCustodyTier::Tier2SafePresigned,
            )
            .expect_err("mismatched holder must fail");
        assert_eq!(holder_err.diag_code(), DiagCode::E9110);

        // Chain mismatch fails closed.
        let chain_err = cache
            .lookup_fresh_verified(
                key,
                h1,
                Chain::EthereumMainnet,
                holder,
                GuardianCustodyTier::Tier2SafePresigned,
            )
            .expect_err("mismatched chain must fail");
        assert_eq!(chain_err.diag_code(), DiagCode::E9110);
    }

    fn sample_delta(
        block_number: u64,
        block_hash: B256,
        touched_pool_ids: Vec<u32>,
    ) -> BlockStateDeltaHeader {
        BlockStateDeltaHeader {
            chain_id: Chain::Base.chain_id().0,
            block_number,
            block_hash: B256Bytes(block_hash.0),
            parent_hash: B256Bytes([0; 32]),
            generation: block_number,
            touched_pool_ids,
            block_delta_rkyv: Vec::new(),
            aux_delta_rkyv: Vec::new(),
            payload_blake3: B256Bytes([0; 32]),
        }
    }

    fn sample_snapshot_header(block_number: u64, block_hash: B256) -> PublishedSnapshotHeader {
        PublishedSnapshotHeader {
            chain_id: Chain::Base.chain_id().0,
            block_number,
            block_hash: B256Bytes(block_hash.0),
            parent_hash: B256Bytes([0; 32]),
            state_root: B256Bytes([0; 32]),
            timestamp: 1_800_000_000u64.saturating_add(block_number),
            generation: block_number,
            format_version: 8,
            pool_snapshot_blake3: B256Bytes([0; 32]),
            rkyv_snapshot_path: String::new(),
            bridge_snapshot_path: None,
            protocol_snapshot_path: None,
        }
    }

    #[test]
    fn dense_pool_bucket_promotes_above_eight_and_tracks_partial_pool_changes() {
        let h1 = B256::repeat_byte(0x11);
        let h2 = B256::repeat_byte(0x22);
        let h3 = B256::repeat_byte(0x33);
        let h4 = B256::repeat_byte(0x44);
        let mut cache = HotExitCache::new(Chain::Base, 100, h1, 100);

        for i in 1u8..=12u8 {
            let tail = 100u32.saturating_add(u32::from(i));
            let plan = sample_plan(
                i,
                h1,
                &[0, 1, tail],
                GuardianCustodyTier::Tier2SafePresigned,
                NativeArgBounds::Absent,
            );
            cache.upsert_plan(plan).expect("insert hub plan");
        }
        assert!(matches!(
            cache.pool_index.pool_to_plans.get(&0),
            Some(PoolPlanBucket::Bitset(bits)) if bits.len() == 12
        ));
        assert!(matches!(
            cache.pool_index.pool_to_plans.get(&101),
            Some(PoolPlanBucket::List(vec)) if vec.len() == 1
        ));

        // Same-pool refresh keeps hub membership intact and clears staleness.
        assert_eq!(cache.on_block_delta(&sample_delta(101, h2, vec![0])), 12);
        assert_eq!(cache.stale_count(), 12);
        let stale_sorted = cache.stale_keys();
        assert_eq!(stale_sorted.len(), 12);
        assert!(
            stale_sorted.is_sorted_by_key(|k| (k.position_key, k.unwind_pct_bps)),
            "stale_keys must be deterministically sorted"
        );
        for i in 1u8..=12u8 {
            let tail = 100u32.saturating_add(u32::from(i));
            let plan = sample_plan(
                i,
                h2,
                &[0, 1, tail],
                GuardianCustodyTier::Tier2SafePresigned,
                NativeArgBounds::Absent,
            );
            cache.upsert_plan(plan).expect("refresh same pools");
        }
        assert_eq!(cache.stale_count(), 0);

        // Changing plan 1's tail pool 101 -> 901 removes old tail bucket and indexes new tail
        // while keeping hub pool 0 membership intact.
        let plan_1_moved = sample_plan(
            1,
            h2,
            &[0, 1, 901],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        cache
            .upsert_plan(plan_1_moved)
            .expect("refresh changed tail pool");
        assert!(
            !cache.pool_index.pool_to_plans.contains_key(&101),
            "empty old tail bucket must be pruned"
        );
        assert!(
            !cache.pool_index.is_watched_fast(101),
            "pruned tail pool must clear watched prefilter bit"
        );
        assert_eq!(
            cache.on_block_delta(&sample_delta(102, h3, vec![101])),
            0,
            "removed tail pool must not invalidate plan 1"
        );
        assert_eq!(
            cache.on_block_delta(&sample_delta(103, h4, vec![901])),
            1,
            "new tail pool must invalidate plan 1"
        );
        assert_eq!(
            cache.stale_keys(),
            vec![HotExitCacheKey::new(B256::repeat_byte(1), 10_000)]
        );
    }

    #[test]
    fn sparse_pool_buckets_preserve_membership_across_removal_and_promotion() {
        let mut bucket = PoolPlanBucket::default();
        let high = 32_768;
        bucket.insert(high);
        for slot in 0..15 {
            bucket.insert(slot);
            bucket.insert(slot);
        }
        assert!(matches!(&bucket, PoolPlanBucket::List(slots) if slots.len() == 16));
        bucket.remove(3);
        bucket.remove(3);
        for slot in 15..64 {
            bucket.insert(slot);
        }
        assert!(matches!(&bucket, PoolPlanBucket::List(slots) if slots.len() == 64));
        bucket.insert(64);
        assert!(matches!(
            &bucket,
            PoolPlanBucket::Bitset(bits)
                if bits.len() == 65
                    && bits.contains(high)
                    && (0..=64).all(|slot| bits.contains(slot) == (slot != 3))
        ));
    }

    #[test]
    fn on_snapshot_published_matches_semantics_across_unpinned_tip_epoch_jumps_and_reorgs() {
        let h0 = B256::repeat_byte(0x00);
        let h1 = B256::repeat_byte(0x11);
        let h2 = B256::repeat_byte(0x22);
        let h3 = B256::repeat_byte(0x33);
        let h4 = B256::repeat_byte(0x44);

        // Case 1: unpinned-at-tip plan becomes stale on matching-tip snapshot before any delta.
        let mut cache = HotExitCache::new(Chain::Base, 100, h1, 100);
        let plan_unpinned = sample_plan(
            0x01,
            h0,
            &[10],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        let plan_pinned = sample_plan(
            0x02,
            h1,
            &[20],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        let key_unpinned = plan_unpinned.key;
        let key_pinned = plan_pinned.key;
        cache.upsert_plan(plan_unpinned).expect("insert unpinned");
        cache.upsert_plan(plan_pinned).expect("insert pinned");
        assert_eq!(cache.unpinned_tip_bits.len(), 1);
        cache.on_snapshot_published(&sample_snapshot_header(100, h1));
        assert_eq!(cache.stale_keys(), vec![key_unpinned]);
        assert!(cache.lookup_fresh(key_pinned, h1).is_ok());
        assert!(cache.unpinned_tip_bits.is_empty());

        // Case 2: unpinned-at-tip plan followed by untouched delta fast-forwards cleanly and stays
        // fresh on matching-tip snapshot.
        let plan_late = sample_plan(
            0x03,
            h0,
            &[30],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        let key_late = plan_late.key;
        cache.upsert_plan(plan_late).expect("insert late unpinned");
        assert_eq!(cache.on_block_delta(&sample_delta(101, h2, vec![999])), 0);
        assert!(cache.unpinned_tip_bits.is_empty());
        cache.on_snapshot_published(&sample_snapshot_header(101, h2));
        assert!(
            cache.lookup_fresh(key_late, h2).is_ok(),
            "untouched current-epoch plan must fast-forward across delta"
        );

        // Case 3: non-matching tip jump increments epoch; pre-pinned plan matching new tip survives
        // into non_current_epoch_bits, stays fresh on repeat tip snapshot, then becomes stale once
        // tip advances without refreshing it.
        let plan_prebuilt_h3 = sample_plan(
            0x04,
            h3,
            &[40],
            GuardianCustodyTier::Tier2SafePresigned,
            NativeArgBounds::Absent,
        );
        let key_h3 = plan_prebuilt_h3.key;
        cache
            .upsert_plan(plan_prebuilt_h3)
            .expect("insert pre-pinned h3");
        let slot_h3 = *cache.key_to_slot.get(&key_h3).expect("slot_h3");
        // Tip jump h2 -> h3 (matches_active_delta_tip == false)
        cache.on_snapshot_published(&sample_snapshot_header(102, h3));
        assert!(
            cache.lookup_fresh(key_h3, h3).is_ok(),
            "plan already pinned to h3 must stay fresh across tip jump to h3"
        );
        assert!(
            cache.lookup_fresh(key_pinned, h3).is_err(),
            "plan pinned to h2 must become stale after tip jump to h3"
        );
        assert!(cache.non_current_epoch_bits.contains(slot_h3));

        // Repeat snapshot at h3 keeps key_h3 fresh and tracked in non_current_epoch_bits.
        cache.on_snapshot_published(&sample_snapshot_header(102, h3));
        assert!(cache.lookup_fresh(key_h3, h3).is_ok());
        assert!(cache.non_current_epoch_bits.contains(slot_h3));

        // Delta moves tip h3 -> h4 without touching pool 40: non-current-epoch key_h3 cannot
        // lazily fast-forward, so matching-tip snapshot at h4 MUST mark key_h3 stale.
        assert_eq!(cache.on_block_delta(&sample_delta(103, h4, vec![999])), 0);
        assert!(cache.lookup_fresh(key_h3, h4).is_err());
        cache.on_snapshot_published(&sample_snapshot_header(103, h4));
        assert!(cache.stale_bits.contains(slot_h3));
        assert!(cache.non_current_epoch_bits.is_empty());

        // Case 4: reorg flushes all auxiliary bitsets cleanly.
        cache.invalidate_all_on_reorg(100, h1);
        assert!(cache.is_empty());
        assert!(cache.stale_bits.is_empty());
        assert!(cache.non_current_epoch_bits.is_empty());
        assert!(cache.unpinned_tip_bits.is_empty());
        assert_eq!(cache.pool_index.overflow_pool_count, 0);
    }

    #[test]
    fn multi_word_hub_bitsets_and_overflow_pool_ids_preserve_exact_invalidation_counts() {
        let h1 = B256::repeat_byte(0x11);
        let h2 = B256::repeat_byte(0x22);
        let h3 = B256::repeat_byte(0x33);
        let h4 = B256::repeat_byte(0x44);
        let mut cache = HotExitCache::new(Chain::Base, 100, h1, 100);

        // Insert 150 plans (> 2 full u64 bitset words!) sharing hub pools 0 & 70_000 (overflow).
        for idx in 0u16..150u16 {
            let mut plan = sample_plan(
                0x01,
                h1,
                &[0, 70_000, 1_000u32.saturating_add(u32::from(idx))],
                GuardianCustodyTier::Tier2SafePresigned,
                NativeArgBounds::Absent,
            );
            plan.key = HotExitCacheKey::new(B256::from(U256::from(idx)), 10_000);
            cache.upsert_plan(plan).expect("insert multi-word plan");
        }
        assert_eq!(cache.len(), 150);
        assert_eq!(cache.pool_index.overflow_pool_count, 1);

        // Overlapping hub pools (0 + 70_000 + duplicate 0 + unwatched 99_999) count each plan once.
        assert_eq!(
            cache.on_block_delta(&sample_delta(101, h2, vec![55_555, 0, 70_000, 0, 99_999])),
            150
        );
        assert_eq!(cache.stale_count(), 150);
        let stale = cache.stale_keys();
        assert_eq!(stale.len(), 150);
        assert!(stale.is_sorted_by_key(|k| (k.position_key, k.unwind_pct_bps)));

        // Re-touching already stale pools reports 0 newly invalidated plans.
        assert_eq!(
            cache.on_block_delta(&sample_delta(102, h3, vec![70_000])),
            0
        );
        assert_eq!(cache.stale_count(), 150);

        // Refresh half the plans off overflow pool 70_000 -> pool 70_001.
        for idx in 0u16..75u16 {
            let mut plan = sample_plan(
                0x01,
                h3,
                &[0, 70_001, 1_000u32.saturating_add(u32::from(idx))],
                GuardianCustodyTier::Tier2SafePresigned,
                NativeArgBounds::Absent,
            );
            plan.key = HotExitCacheKey::new(B256::from(U256::from(idx)), 10_000);
            cache.upsert_plan(plan).expect("refresh half");
        }
        assert_eq!(cache.stale_count(), 75);
        assert_eq!(cache.pool_index.overflow_pool_count, 2);
        assert_eq!(
            cache.on_block_delta(&sample_delta(103, h4, vec![70_001])),
            75
        );
        assert_eq!(cache.stale_count(), 150);
    }
}

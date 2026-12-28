//! Pre-computed [`HotExitCache`] maintaining fresh unwind calldata and `HpmPostConditionGuardV2`
//! preconditions across canonical block boundaries (`SPEC-14 §3.6`, `E9110`, `E7100`).
//!
//! Refreshes only positions whose [`RoaringBitmap`] `touched_pool_ids` intersect incoming
//! [`BlockStateDeltaHeader::touched_pool_ids`], enabling `< 50 µs` O(1) lookup at emergency
//! trigger time without cold route recomputation.

use alloy_primitives::{Address, B256, Bytes, U256};
use hashbrown::{HashMap, HashSet};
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

/// Promotion threshold for [`PoolPlanBucket`]: stores up to 8 plans inline in a [`SmallVec`]
/// without heap allocation, promoting to a [`HashSet`] on high-fanout hub pools (e.g. WETH/USDC)
/// for O(1) insert and remove.
const POOL_PLAN_BUCKET_INLINE_CAP: usize = 8;

#[expect(
    clippy::large_enum_variant,
    reason = "inline SmallVec<[HotExitCacheKey; 8]> keeps non-hub pools allocation-free while promoting high-fanout hub pools (>8 plans) to HashSet"
)]
#[derive(Clone, Debug)]
enum PoolPlanBucket {
    Inline(SmallVec<[HotExitCacheKey; POOL_PLAN_BUCKET_INLINE_CAP]>),
    Set(HashSet<HotExitCacheKey>),
}

impl Default for PoolPlanBucket {
    fn default() -> Self {
        Self::Inline(SmallVec::new())
    }
}

impl PoolPlanBucket {
    fn insert(&mut self, key: HotExitCacheKey) {
        match self {
            Self::Inline(vec) => {
                if vec.contains(&key) {
                    return;
                }
                if vec.len() < POOL_PLAN_BUCKET_INLINE_CAP {
                    vec.push(key);
                } else {
                    let mut set =
                        HashSet::with_capacity(POOL_PLAN_BUCKET_INLINE_CAP.saturating_mul(2));
                    for existing in vec.drain(..) {
                        set.insert(existing);
                    }
                    set.insert(key);
                    *self = Self::Set(set);
                }
            }
            Self::Set(set) => {
                set.insert(key);
            }
        }
    }

    fn remove(&mut self, key: &HotExitCacheKey) {
        match self {
            Self::Inline(vec) => {
                if let Some(pos) = vec.iter().position(|k| k == key) {
                    let _ = vec.swap_remove(pos);
                }
            }
            Self::Set(set) => {
                let _ = set.remove(key);
            }
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Inline(vec) => vec.is_empty(),
            Self::Set(set) => set.is_empty(),
        }
    }
}

#[derive(Clone, Debug)]
struct CachedHotExitPlan {
    plan: HotExitPlan,
    inserted_at_epoch: u64,
    synced_delta_seq: u64,
}

/// In-memory cache of pre-computed hot exit plans (`SPEC-14 §3.6`).
///
/// Invalidated incrementally on canonical block deltas via an inverted `pool_id -> keys` index
/// (`O(N_touched_plans)`) with lazy untouched-plan header/digest refresh, and flushed atomically
/// on chain reorgs.
#[derive(Clone, Debug)]
pub struct HotExitCache {
    chain: Chain,
    active_block_number: u64,
    active_block_hash: B256,
    active_generation: u64,
    active_epoch: u64,
    delta_seq: u64,
    plans: HashMap<HotExitCacheKey, CachedHotExitPlan>,
    pool_to_plans: HashMap<u32, PoolPlanBucket>,
    stale_keys: HashSet<HotExitCacheKey>,
    /// Non-stale plans whose `inserted_at_epoch != active_epoch` (empty in steady state).
    non_current_epoch_keys: HashSet<HotExitCacheKey>,
    /// Non-stale current-epoch plans inserted at the current `delta_seq` whose
    /// `pinned_block_hash != active_block_hash` (empty in steady state).
    unpinned_tip_keys: HashSet<HotExitCacheKey>,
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
            plans: HashMap::new(),
            pool_to_plans: HashMap::new(),
            stale_keys: HashSet::new(),
            non_current_epoch_keys: HashSet::new(),
            unpinned_tip_keys: HashSet::new(),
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
    pub fn len(&self) -> usize {
        self.plans.len()
    }

    /// Returns `true` iff no exit plans are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }

    /// Number of cached plans currently flagged stale and awaiting background route refresh.
    #[must_use]
    pub fn stale_count(&self) -> usize {
        self.stale_keys.len()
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

        if !self.stale_keys.is_empty() {
            self.stale_keys.remove(&key);
        }
        if !self.non_current_epoch_keys.is_empty() {
            self.non_current_epoch_keys.remove(&key);
        }
        if is_unpinned_at_tip {
            self.unpinned_tip_keys.insert(key);
        } else if !self.unpinned_tip_keys.is_empty() {
            self.unpinned_tip_keys.remove(&key);
        }

        match self.plans.entry(key) {
            hashbrown::hash_map::Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if entry.plan.touched_pool_ids != plan.touched_pool_ids {
                    update_plan_pool_index(
                        &mut self.pool_to_plans,
                        key,
                        &entry.plan.touched_pool_ids,
                        &plan.touched_pool_ids,
                    );
                }
                entry.plan = plan;
                entry.inserted_at_epoch = self.active_epoch;
                entry.synced_delta_seq = self.delta_seq;
            }
            hashbrown::hash_map::Entry::Vacant(vac) => {
                index_plan_pools(&mut self.pool_to_plans, key, &plan.touched_pool_ids);
                vac.insert(CachedHotExitPlan {
                    plan,
                    inserted_at_epoch: self.active_epoch,
                    synced_delta_seq: self.delta_seq,
                });
            }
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
        if self.stale_keys.contains(&key) {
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
        let Some(entry) = self.plans.get_mut(&key) else {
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
        if self.stale_keys.contains(&key) {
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
        let Some(entry) = self.plans.get_mut(&key) else {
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
    /// strictly `O(N_touched_plans)` time:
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
        let has_non_current = !self.non_current_epoch_keys.is_empty();
        for &pid in &delta.touched_pool_ids {
            if let Some(bucket) = self.pool_to_plans.get(&pid) {
                match bucket {
                    PoolPlanBucket::Inline(vec) => {
                        for &key in vec {
                            if self.stale_keys.insert(key) {
                                invalidated = invalidated.saturating_add(1);
                            }
                            if has_non_current {
                                self.non_current_epoch_keys.remove(&key);
                            }
                        }
                    }
                    PoolPlanBucket::Set(set) => {
                        for &key in set {
                            if self.stale_keys.insert(key) {
                                invalidated = invalidated.saturating_add(1);
                            }
                            if has_non_current {
                                self.non_current_epoch_keys.remove(&key);
                            }
                        }
                    }
                }
            }
        }

        if self.delta_seq > prev_delta_seq {
            if !self.unpinned_tip_keys.is_empty() {
                self.unpinned_tip_keys.clear();
            }
        } else {
            for (&key, entry) in &self.plans {
                if !self.stale_keys.contains(&key)
                    && entry.inserted_at_epoch == self.active_epoch
                    && entry.plan.pinned_block_hash != new_hash
                {
                    self.unpinned_tip_keys.insert(key);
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
            if !self.non_current_epoch_keys.is_empty() {
                let active_epoch = self.active_epoch;
                let plans = &self.plans;
                let stale_keys = &mut self.stale_keys;
                self.non_current_epoch_keys.retain(|&key| {
                    let Some(entry) = plans.get(&key) else {
                        return false;
                    };
                    if entry.inserted_at_epoch == active_epoch || stale_keys.contains(&key) {
                        return false;
                    }
                    if entry.plan.pinned_block_hash != new_hash {
                        stale_keys.insert(key);
                        return false;
                    }
                    true
                });
            }
            if !self.unpinned_tip_keys.is_empty() {
                for key in self.unpinned_tip_keys.drain() {
                    if let Some(entry) = self.plans.get(&key) {
                        let lazily_current = entry.inserted_at_epoch == self.active_epoch
                            && entry.synced_delta_seq < self.delta_seq;
                        if !lazily_current && entry.plan.pinned_block_hash != new_hash {
                            self.stale_keys.insert(key);
                        }
                    }
                }
            }
        } else {
            self.active_epoch = self.active_epoch.saturating_add(1);
            self.non_current_epoch_keys.clear();
            self.unpinned_tip_keys.clear();
            for (&key, entry) in &self.plans {
                if entry.plan.pinned_block_hash != new_hash {
                    self.stale_keys.insert(key);
                } else if !self.stale_keys.contains(&key)
                    && entry.inserted_at_epoch != self.active_epoch
                {
                    self.non_current_epoch_keys.insert(key);
                }
            }
        }
    }

    /// Atomically flushes all cached exit plans upon canonical chain reorg or revert so no
    /// orphaned route or calldata can ever be dispatched (`SPEC-14 §2.4`).
    pub fn invalidate_all_on_reorg(&mut self, new_block_number: u64, new_block_hash: B256) {
        self.plans.clear();
        self.pool_to_plans.clear();
        self.stale_keys.clear();
        self.non_current_epoch_keys.clear();
        self.unpinned_tip_keys.clear();
        self.active_block_number = new_block_number;
        self.active_block_hash = new_block_hash;
        self.active_epoch = self.active_epoch.saturating_add(1);
    }

    /// Returns all currently stale [`HotExitCacheKey`]s waiting for route refresh in deterministic
    /// `(position_key, unwind_pct_bps)` order.
    #[must_use]
    pub fn stale_keys(&self) -> Vec<HotExitCacheKey> {
        let mut keys: Vec<HotExitCacheKey> = self.stale_keys.iter().copied().collect();
        keys.sort_unstable_by_key(|k| (k.position_key, k.unwind_pct_bps));
        keys
    }
}

fn index_plan_pools(
    pool_to_plans: &mut HashMap<u32, PoolPlanBucket>,
    key: HotExitCacheKey,
    pools: &RoaringBitmap,
) {
    for pid in pools {
        pool_to_plans.entry(pid).or_default().insert(key);
    }
}

fn unindex_plan_pool(
    pool_to_plans: &mut HashMap<u32, PoolPlanBucket>,
    key: HotExitCacheKey,
    pid: u32,
) {
    let remove_empty = pool_to_plans.get_mut(&pid).is_some_and(|bucket| {
        bucket.remove(&key);
        bucket.is_empty()
    });
    if remove_empty {
        pool_to_plans.remove(&pid);
    }
}

fn update_plan_pool_index(
    pool_to_plans: &mut HashMap<u32, PoolPlanBucket>,
    key: HotExitCacheKey,
    prev_pools: &RoaringBitmap,
    next_pools: &RoaringBitmap,
) {
    for pid in prev_pools {
        if !next_pools.contains(pid) {
            unindex_plan_pool(pool_to_plans, key, pid);
        }
    }
    for pid in next_pools {
        if !prev_pools.contains(pid) {
            pool_to_plans.entry(pid).or_default().insert(key);
        }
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
    fn pool_plan_bucket_promotes_above_eight_and_tracks_partial_pool_changes() {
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
            cache.pool_to_plans.get(&0),
            Some(PoolPlanBucket::Set(set)) if set.len() == 12
        ));
        assert!(matches!(
            cache.pool_to_plans.get(&101),
            Some(PoolPlanBucket::Inline(vec)) if vec.len() == 1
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
            !cache.pool_to_plans.contains_key(&101),
            "empty old tail bucket must be pruned"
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
        assert_eq!(cache.unpinned_tip_keys.len(), 1);
        cache.on_snapshot_published(&sample_snapshot_header(100, h1));
        assert_eq!(cache.stale_keys(), vec![key_unpinned]);
        assert!(cache.lookup_fresh(key_pinned, h1).is_ok());
        assert!(cache.unpinned_tip_keys.is_empty());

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
        assert!(cache.unpinned_tip_keys.is_empty());
        cache.on_snapshot_published(&sample_snapshot_header(101, h2));
        assert!(
            cache.lookup_fresh(key_late, h2).is_ok(),
            "untouched current-epoch plan must fast-forward across delta"
        );

        // Case 3: non-matching tip jump increments epoch; pre-pinned plan matching new tip survives
        // into non_current_epoch_keys, stays fresh on repeat tip snapshot, then becomes stale once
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
        assert!(cache.non_current_epoch_keys.contains(&key_h3));

        // Repeat snapshot at h3 keeps key_h3 fresh and tracked in non_current_epoch_keys.
        cache.on_snapshot_published(&sample_snapshot_header(102, h3));
        assert!(cache.lookup_fresh(key_h3, h3).is_ok());
        assert!(cache.non_current_epoch_keys.contains(&key_h3));

        // Delta moves tip h3 -> h4 without touching pool 40: non-current-epoch key_h3 cannot
        // lazily fast-forward, so matching-tip snapshot at h4 MUST mark key_h3 stale.
        assert_eq!(cache.on_block_delta(&sample_delta(103, h4, vec![999])), 0);
        assert!(cache.lookup_fresh(key_h3, h4).is_err());
        cache.on_snapshot_published(&sample_snapshot_header(103, h4));
        assert!(cache.stale_keys.contains(&key_h3));
        assert!(cache.non_current_epoch_keys.is_empty());

        // Case 4: reorg flushes all auxiliary sets cleanly.
        cache.invalidate_all_on_reorg(100, h1);
        assert!(cache.is_empty());
        assert!(cache.stale_keys.is_empty());
        assert!(cache.non_current_epoch_keys.is_empty());
        assert!(cache.unpinned_tip_keys.is_empty());
    }
}

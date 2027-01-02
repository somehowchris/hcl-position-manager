use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BTreeMap;

use hpm_kernel::{KernelMathError, mul_div_ceil_u64, mul_div_floor_u64};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    language::{Asset, BPS, Finance, Leg, Role, Strategy, Trigger},
};

const LINEAR_SCAN_LIMIT: usize = 8;
const INLINE_ASSETS: usize = 8;
const INLINE_LEGS: usize = 8;
const DENSE_SLOT_ASSET_LIMIT: usize = 80;
const COUNTING_SORT_MIN_BATCHES: usize = 64;
const COUNTING_SORT_MAX_ASSETS: usize = 4_096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Case {
    pub name: String,
    pub strategy: String,
    pub snapshot: Snapshot,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    horizon_seconds: u64,
    fresh: bool,
    seconds_since_settlement: u64,
    piggyback: bool,
    conversion_fee_bps: u64,
    execution_cost: u64,
    markets: BTreeMap<String, Market>,
    legs: BTreeMap<String, LegState>,
    financing: Option<FinanceState>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Market {
    mark: Ratio,
    horizon_mark: Ratio,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ratio {
    numerator: u64,
    denominator: u64,
}

impl Ratio {
    #[inline(always)]
    fn down(&self, amount: u64) -> Result<u64> {
        self.valid()?;
        mul_div_fast(amount, self.numerator, self.denominator, false)
    }

    #[inline(always)]
    fn up(&self, amount: u64) -> Result<u64> {
        self.valid()?;
        mul_div_fast(amount, self.numerator, self.denominator, true)
    }

    #[inline(always)]
    fn inverse_down(&self, amount: u64) -> Result<u64> {
        self.valid()?;
        mul_div_fast(amount, self.denominator, self.numerator, false)
    }

    #[inline(always)]
    fn valid(&self) -> Result<()> {
        if self.numerator == 0 || self.denominator == 0 {
            return Err(invalid_ratio());
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegState {
    balance: u64,
    #[serde(default)]
    undistributed_yield: u64,
    #[serde(default)]
    withdrawable: u64,
    #[serde(default)]
    unreserved_interest: u64,
    horizon_return_bps: u64,
    #[serde(default)]
    rewards: Vec<Reward>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reward {
    receipt: String,
    asset: String,
    amount: u64,
    status: RewardStatus,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RewardStatus {
    Settled,
    Pending,
    Reported,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FinanceState {
    oracle_debt_per_collateral: Ratio,
    stressed_debt_per_collateral: Ratio,
    liquidation_threshold_bps: u64,
    available_borrow_and_deploy: u64,
    max_post_debt: u64,
    incremental_cost: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Decision {
    Stale,
    Cooldown,
    TriggerNotMet,
    NoAllocation,
    CostLimit,
    WaitWins,
    Allocate,
    AllocateAndFinance,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum FinancingStatus {
    NotEvaluated,
    ObservationMissing,
    NoCapacity,
    BelowMinimumBenefit,
    CostLimit,
    Eligible,
}

#[derive(Debug, Serialize)]
pub(crate) struct Evaluation<'a> {
    pub decision: Decision,
    denomination: &'a str,
    pub eligible_value: u64,
    pub reserved_interest: Vec<InterestReserve<'a>>,
    pub lots: Vec<Lot<'a>>,
    pub conversions: Vec<Conversion<'a>>,
    pub allocation_advantage: Option<i128>,
    pub finance: Option<FinancePreview<'a>>,
    financing_status: FinancingStatus,
    pub allocation_cost: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct InterestReserve<'a> {
    source: &'a str,
    debt: &'a str,
    asset: &'a str,
    pub amount: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct Lot<'a> {
    pub source: &'a str,
    asset: &'a str,
    receipt: Option<&'a str>,
    pub available: u64,
    pub remaining_if_executed: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct Conversion<'a> {
    from_asset: &'a str,
    to_asset: &'a str,
    pub input: u64,
    pub output: u64,
    pub unallocated_output: u64,
    pub fills: Vec<Fill<'a>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Fill<'a> {
    allocation: &'a str,
    pub source: &'a str,
    pub target: &'a str,
    action: AllocationAction,
    receipt: Option<&'a str>,
    pub input: u64,
    pub output: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum AllocationAction {
    PostCollateral,
    Deploy,
    Repay,
    Reserve,
}

#[derive(Debug, Serialize)]
pub(crate) struct FinancePreview<'a> {
    pub amount: u64,
    debt_leg: &'a str,
    deploy_leg: &'a str,
    asset: &'a str,
    pub additional_advantage: i128,
    pub incremental_cost: u64,
    pub eligible: bool,
}

#[inline(always)]
fn fx_hash_bytes(bytes: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = 0u64;
    let (chunks, tail) = bytes.as_chunks::<8>();
    for chunk in chunks {
        h = (h.rotate_left(5) ^ u64::from_le_bytes(*chunk)).wrapping_mul(K);
    }
    for &b in tail {
        h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
    }
    h
}

/// Exact fast `mul_div(a, b, d)` avoiding `u128` division whenever `a * b` fits in `u64`.
#[inline(always)]
fn mul_div_fast(a: u64, b: u64, d: u64, ceil: bool) -> Result<u64> {
    if d == 0 {
        return Err(Error::from(KernelMathError::DivisionByZero));
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    if b == d {
        return Ok(a);
    }
    if d == 1 {
        return a
            .checked_mul(b)
            .ok_or_else(|| Error::from(KernelMathError::Overflow));
    }
    if let Some(prod) = a.checked_mul(b) {
        return Ok(if ceil { prod.div_ceil(d) } else { prod / d });
    }
    Ok(if ceil {
        mul_div_ceil_u64(a, b, d)?
    } else {
        mul_div_floor_u64(a, b, d)?
    })
}

/// Exact precomputed reciprocal divisor for repeated `u64` divisions by a batch-invariant `d >= 1`.
///
/// For `d >= 2` and `inv = u64::MAX / d`, `0 <= n/d - n*inv/2^64 < 1`, so `q = floor(n*inv/2^64)`
/// satisfies `floor(n/d) - q <= 1` and a single `rem >= d` correction is exact for all `n: u64`.
#[derive(Clone, Copy)]
struct FastDivU64 {
    d: u64,
    inv: u64,
}

impl FastDivU64 {
    #[inline(always)]
    fn new(d: u64) -> Self {
        Self {
            d,
            inv: if d > 1 { u64::MAX / d } else { 0 },
        }
    }

    #[inline(always)]
    fn div_rem(self, n: u64) -> (u64, u64) {
        if self.d == 1 {
            return (n, 0);
        }
        let q = u64::try_from((u128::from(n) * u128::from(self.inv)) >> 64).unwrap_or(0);
        let rem = n.wrapping_sub(q.wrapping_mul(self.d));
        if rem >= self.d {
            (q + 1, rem - self.d)
        } else {
            (q, rem)
        }
    }

    #[inline(always)]
    fn mul_div(self, a: u64, b: u64, ceil: bool) -> Result<u64> {
        if a == 0 || b == 0 {
            return Ok(0);
        }
        if b == self.d {
            return Ok(a);
        }
        if let Some(prod) = a.checked_mul(b) {
            let (q, rem) = self.div_rem(prod);
            return Ok(if ceil { q + u64::from(rem != 0) } else { q });
        }
        Ok(if ceil {
            mul_div_ceil_u64(a, b, self.d)?
        } else {
            mul_div_floor_u64(a, b, self.d)?
        })
    }
}

#[derive(Clone, Copy)]
struct FastRatio {
    num: u64,
    div: FastDivU64,
}

impl FastRatio {
    #[inline(always)]
    fn try_new(ratio: &Ratio) -> Option<Self> {
        if ratio.numerator == 0 || ratio.denominator == 0 {
            return None;
        }
        let div = if ratio.numerator == ratio.denominator || ratio.denominator == 1 {
            FastDivU64 {
                d: ratio.denominator,
                inv: 0,
            }
        } else {
            FastDivU64::new(ratio.denominator)
        };
        Some(Self {
            num: ratio.numerator,
            div,
        })
    }

    #[inline(always)]
    fn apply(self, amount: u64, ceil: bool) -> Result<u64> {
        if self.num == self.div.d {
            return Ok(amount);
        }
        self.div.mul_div(amount, self.num, ceil)
    }
}

#[derive(Clone, Copy, Default)]
struct AssetRef<'s, 'a> {
    asset: Option<&'s Asset<'a>>,
    market: Option<&'a Market>,
}

#[derive(Clone, Copy, Default)]
struct LegRef<'s, 'a> {
    leg: Option<&'s Leg<'a>>,
    state: Option<&'a LegState>,
}

#[derive(Clone, Copy)]
struct LegMeta {
    asset_idx: u32,
    lot_start: u32,
    lot_end: u32,
    is_allocated: bool,
    debt_paid: u64,
}

#[derive(Clone, Copy)]
struct LotMeta {
    asset_idx: u32,
    chain: u64,
    carry_bps: u64,
}

#[derive(Clone, Copy, Default)]
struct AllocationInput {
    batch_id: u32,
    alloc_idx: u32,
    lot_idx: u32,
    target_leg_idx: u32,
    amount: u64,
}

#[derive(Clone, Copy)]
struct BatchMeta {
    slot: usize,
    src_asset_idx: u32,
    dst_asset_idx: u32,
    count: u32,
    start: u32,
    cursor: u32,
}

#[derive(Clone, Copy, Default)]
struct ReceiptSlot {
    epoch: u32,
    lot_idx: u32,
    hash: u64,
}

#[derive(Clone, Copy, Default)]
struct BatchSlot {
    epoch: u32,
    batch_id: u32,
}

#[derive(Clone, Copy, Default)]
struct NameSlot {
    epoch: u32,
    idx: u32,
    hash: u64,
}

/// Reusable `'static` thread-local scratch arena eliminating internal working-table allocations,
/// per-batch vectors, and hash-table rebuilds across `evaluate()` calls.
#[derive(Default)]
struct EvalScratch {
    leg_meta: Vec<LegMeta>,
    lot_meta: Vec<LotMeta>,
    staged_remaining: Vec<u64>,
    slot_to_batch: Vec<u32>,
    batch_table: Vec<BatchSlot>,
    batch_epoch: u32,
    batch_meta: Vec<BatchMeta>,
    count_buf: Vec<u32>,
    tmp_batch_ids: Vec<u32>,
    sorted_batch_ids: Vec<u32>,
    raw_orders: Vec<AllocationInput>,
    sorted_orders: Vec<AllocationInput>,
    asset_hmark: Vec<Option<FastRatio>>,
    leg_name_table: Vec<NameSlot>,
    leg_name_epoch: u32,
    receipt_table: Vec<ReceiptSlot>,
    receipt_epoch: u32,
}

impl EvalScratch {
    #[inline]
    fn begin(&mut self) {
        for meta in &self.batch_meta {
            if let Some(slot) = self.slot_to_batch.get_mut(meta.slot) {
                *slot = u32::MAX;
            }
        }
        self.leg_meta.clear();
        self.lot_meta.clear();
        self.staged_remaining.clear();
        self.batch_meta.clear();
        self.sorted_batch_ids.clear();
        self.raw_orders.clear();
        self.sorted_orders.clear();
        self.asset_hmark.clear();
    }

    #[inline(never)]
    fn build_leg_name_index(&mut self, legs: &[LegRef<'_, '_>]) -> Result<u32> {
        let target = legs.len().saturating_mul(2).next_power_of_two().max(64);
        let epoch = if self.leg_name_table.len() < target {
            self.leg_name_table.clear();
            self.leg_name_table.resize(target, NameSlot::default());
            self.leg_name_epoch = 1;
            1
        } else {
            let next = self.leg_name_epoch.wrapping_add(1);
            if next == 0 {
                self.leg_name_table.fill(NameSlot::default());
                self.leg_name_epoch = 1;
                1
            } else {
                self.leg_name_epoch = next;
                next
            }
        };
        let mask = self.leg_name_table.len() - 1;
        let mask_u64 = u64::try_from(mask).map_err(|_| overflow())?;
        for (idx, leg_ref) in legs.iter().enumerate() {
            if let Some(leg) = leg_ref.leg {
                let hash = fx_hash_bytes(leg.name.as_bytes());
                let mut pos = usize::try_from(hash & mask_u64).map_err(|_| overflow())?;
                while self.leg_name_table.get(pos).ok_or_else(overflow)?.epoch == epoch {
                    pos = (pos + 1) & mask;
                }
                *self.leg_name_table.get_mut(pos).ok_or_else(overflow)? = NameSlot {
                    epoch,
                    idx: to_u32(idx)?,
                    hash,
                };
            }
        }
        Ok(epoch)
    }

    fn reset_receipt_table(&mut self, len: usize) -> u32 {
        self.receipt_table.clear();
        self.receipt_table.resize(len, ReceiptSlot::default());
        self.receipt_epoch = 1;
        1
    }

    #[inline]
    fn insert_receipt(
        &mut self,
        epoch: &mut u32,
        count: &mut usize,
        min_slots: usize,
        lots: &[Lot<'_>],
        receipt: &str,
        lot_idx: u32,
    ) -> Result<bool> {
        if *epoch == 0 {
            let target = min_slots.next_power_of_two().max(64);
            if self.receipt_table.len() < target {
                *epoch = self.reset_receipt_table(target);
            } else {
                let next = self.receipt_epoch.wrapping_add(1);
                *epoch = if next == 0 {
                    self.receipt_table.fill(ReceiptSlot::default());
                    self.receipt_epoch = 1;
                    1
                } else {
                    self.receipt_epoch = next;
                    next
                };
            }
        } else if count.saturating_mul(2) >= self.receipt_table.len() {
            let new_len = self.receipt_table.len().saturating_mul(2).max(64);
            *epoch = self.reset_receipt_table(new_len);
            let mask = new_len - 1;
            let mask_u64 = u64::try_from(mask).map_err(|_| overflow())?;
            for (idx, lot) in lots.iter().enumerate() {
                if let Some(existing) = lot.receipt {
                    let h = fx_hash_bytes(existing.as_bytes());
                    let mut pos = usize::try_from(h & mask_u64).map_err(|_| overflow())?;
                    while self.receipt_table.get(pos).ok_or_else(overflow)?.epoch == *epoch {
                        pos = (pos + 1) & mask;
                    }
                    *self.receipt_table.get_mut(pos).ok_or_else(overflow)? = ReceiptSlot {
                        epoch: *epoch,
                        lot_idx: to_u32(idx)?,
                        hash: h,
                    };
                }
            }
        }
        let mask = self.receipt_table.len() - 1;
        let mask_u64 = u64::try_from(mask).map_err(|_| overflow())?;
        let hash = fx_hash_bytes(receipt.as_bytes());
        let mut pos = usize::try_from(hash & mask_u64).map_err(|_| overflow())?;
        loop {
            let slot = self.receipt_table.get_mut(pos).ok_or_else(overflow)?;
            if slot.epoch != *epoch {
                *slot = ReceiptSlot {
                    epoch: *epoch,
                    lot_idx,
                    hash,
                };
                *count += 1;
                return Ok(true);
            }
            if slot.hash == hash
                && let Some(existing) = lots.get(to_usize(slot.lot_idx)?)
                && existing.receipt == Some(receipt)
            {
                return Ok(false);
            }
            pos = (pos + 1) & mask;
        }
    }

    fn sort_and_scatter(&mut self, dense_slots: bool, asset_count: usize) -> Result<()> {
        let batch_count = self.batch_meta.len();
        if batch_count == 1 {
            self.sorted_batch_ids.push(0);
            return Ok(());
        }
        if dense_slots && asset_count * asset_count <= 64 {
            let slots = self
                .slot_to_batch
                .get(..asset_count * asset_count)
                .ok_or_else(overflow)?;
            self.sorted_batch_ids
                .extend(slots.iter().copied().filter(|&bid| bid != u32::MAX));
        } else if batch_count >= COUNTING_SORT_MIN_BATCHES
            && asset_count <= COUNTING_SORT_MAX_ASSETS
        {
            self.counting_sort_batches(asset_count)?;
        } else {
            for idx in 0..batch_count {
                self.sorted_batch_ids.push(to_u32(idx)?);
            }
            let metas = &self.batch_meta;
            self.sorted_batch_ids.sort_unstable_by_key(|&bid| {
                usize::try_from(bid)
                    .ok()
                    .and_then(|i| metas.get(i))
                    .map_or((u32::MAX, u32::MAX), |m| (m.src_asset_idx, m.dst_asset_idx))
            });
        }
        let mut offset = 0u32;
        for &bid in &self.sorted_batch_ids {
            let m = self
                .batch_meta
                .get_mut(to_usize(bid)?)
                .ok_or_else(overflow)?;
            m.start = offset;
            m.cursor = offset;
            offset = offset.checked_add(m.count).ok_or_else(overflow)?;
        }
        self.sorted_orders
            .resize(self.raw_orders.len(), AllocationInput::default());
        let dst = self.sorted_orders.as_mut_slice();
        let metas = self.batch_meta.as_mut_slice();
        for &order in &self.raw_orders {
            let m = metas
                .get_mut(to_usize(order.batch_id)?)
                .ok_or_else(overflow)?;
            *dst.get_mut(to_usize(m.cursor)?).ok_or_else(overflow)? = order;
            m.cursor += 1;
        }
        Ok(())
    }

    /// Two-pass `O(B + A)` LSD counting sort on `(src_asset_idx, dst_asset_idx)` reusing scratch
    /// buffers with zero per-call allocations once warmed.
    #[inline(never)]
    fn counting_sort_batches(&mut self, asset_count: usize) -> Result<()> {
        let batch_count = self.batch_meta.len();
        self.count_buf.clear();
        self.count_buf.resize(asset_count, 0);
        for meta in &self.batch_meta {
            let d = to_usize(meta.dst_asset_idx)?;
            *self.count_buf.get_mut(d).ok_or_else(overflow)? += 1;
        }
        let mut sum = 0u32;
        for c in &mut self.count_buf {
            let n = *c;
            *c = sum;
            sum = sum.checked_add(n).ok_or_else(overflow)?;
        }
        self.tmp_batch_ids.resize(batch_count, 0);
        for (idx, meta) in self.batch_meta.iter().enumerate() {
            let d = to_usize(meta.dst_asset_idx)?;
            let pos_slot = self.count_buf.get_mut(d).ok_or_else(overflow)?;
            let pos = to_usize(*pos_slot)?;
            *pos_slot += 1;
            *self.tmp_batch_ids.get_mut(pos).ok_or_else(overflow)? = to_u32(idx)?;
        }

        self.count_buf.fill(0);
        for meta in &self.batch_meta {
            let s = to_usize(meta.src_asset_idx)?;
            *self.count_buf.get_mut(s).ok_or_else(overflow)? += 1;
        }
        let mut sum = 0u32;
        for c in &mut self.count_buf {
            let n = *c;
            *c = sum;
            sum = sum.checked_add(n).ok_or_else(overflow)?;
        }
        self.sorted_batch_ids.resize(batch_count, 0);
        for &bid in &self.tmp_batch_ids {
            let s = to_usize(
                self.batch_meta
                    .get(to_usize(bid)?)
                    .ok_or_else(overflow)?
                    .src_asset_idx,
            )?;
            let pos_slot = self.count_buf.get_mut(s).ok_or_else(overflow)?;
            let pos = to_usize(*pos_slot)?;
            *pos_slot += 1;
            *self.sorted_batch_ids.get_mut(pos).ok_or_else(overflow)? = bid;
        }
        Ok(())
    }

    #[inline(never)]
    fn precompute_asset_hmarks(&mut self, assets: &[AssetRef<'_, '_>]) {
        self.asset_hmark.reserve(assets.len());
        for entry in assets {
            self.asset_hmark.push(
                entry
                    .market
                    .and_then(|m| FastRatio::try_new(&m.horizon_mark)),
            );
        }
    }
}

#[inline(always)]
fn mix_pair_key(key: u64) -> u64 {
    let mut h = key.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^ (h >> 27)
}

fn reset_batch_table(batch_table: &mut Vec<BatchSlot>, global_epoch: &mut u32, len: usize) -> u32 {
    batch_table.clear();
    batch_table.resize(len, BatchSlot::default());
    *global_epoch = 1;
    1
}

#[inline]
fn record_batch_slot_dense(
    slot_to_batch: &mut [u32],
    batch_meta: &mut Vec<BatchMeta>,
    asset_count: usize,
    src_asset_idx: u32,
    dst_asset_idx: u32,
) -> Result<u32> {
    let slot = to_usize(src_asset_idx)? * asset_count + to_usize(dst_asset_idx)?;
    let existing = *slot_to_batch.get(slot).ok_or_else(overflow)?;
    if existing != u32::MAX {
        batch_meta
            .get_mut(to_usize(existing)?)
            .ok_or_else(overflow)?
            .count += 1;
        return Ok(existing);
    }
    let bid = to_u32(batch_meta.len())?;
    if let Some(entry) = slot_to_batch.get_mut(slot) {
        *entry = bid;
    }
    batch_meta.push(BatchMeta {
        slot,
        src_asset_idx,
        dst_asset_idx,
        count: 1,
        start: 0,
        cursor: 0,
    });
    Ok(bid)
}

/// O(1) epoch-stamped open-addressed hash table recording distinct `(src_asset_idx, dst_asset_idx)`
/// conversion batches when `asset_count > DENSE_SLOT_ASSET_LIMIT`, eliminating the `O(orders *
/// distinct_pairs)` linear scan while reusing `EvalScratch::batch_table` with zero per-call
/// allocations once warmed.
#[inline(never)]
fn record_batch_slot_hashed(
    batch_table: &mut Vec<BatchSlot>,
    global_epoch: &mut u32,
    cur_epoch: &mut u32,
    min_slots: usize,
    batch_meta: &mut Vec<BatchMeta>,
    src_asset_idx: u32,
    dst_asset_idx: u32,
) -> Result<u32> {
    if *cur_epoch == 0 {
        let target = min_slots.next_power_of_two().clamp(64, 16_384);
        if batch_table.len() < target {
            *cur_epoch = reset_batch_table(batch_table, global_epoch, target);
        } else {
            let next = global_epoch.wrapping_add(1);
            *cur_epoch = if next == 0 {
                batch_table.fill(BatchSlot::default());
                *global_epoch = 1;
                1
            } else {
                *global_epoch = next;
                next
            };
        }
    } else if batch_meta.len().saturating_mul(2) >= batch_table.len() {
        let new_len = batch_table.len().saturating_mul(2).max(64);
        *cur_epoch = reset_batch_table(batch_table, global_epoch, new_len);
        let mask = new_len - 1;
        let mask_u64 = u64::try_from(mask).map_err(|_| overflow())?;
        for (idx, meta) in batch_meta.iter().enumerate() {
            let k = (u64::from(meta.src_asset_idx) << 32) | u64::from(meta.dst_asset_idx);
            let mut pos = usize::try_from(mix_pair_key(k) & mask_u64).map_err(|_| overflow())?;
            while batch_table.get(pos).ok_or_else(overflow)?.epoch == *cur_epoch {
                pos = (pos + 1) & mask;
            }
            *batch_table.get_mut(pos).ok_or_else(overflow)? = BatchSlot {
                epoch: *cur_epoch,
                batch_id: to_u32(idx)?,
            };
        }
    }

    let mask = batch_table.len() - 1;
    let mask_u64 = u64::try_from(mask).map_err(|_| overflow())?;
    let key = (u64::from(src_asset_idx) << 32) | u64::from(dst_asset_idx);
    let mut pos = usize::try_from(mix_pair_key(key) & mask_u64).map_err(|_| overflow())?;
    loop {
        let slot = batch_table.get_mut(pos).ok_or_else(overflow)?;
        if slot.epoch != *cur_epoch {
            let bid = to_u32(batch_meta.len())?;
            *slot = BatchSlot {
                epoch: *cur_epoch,
                batch_id: bid,
            };
            batch_meta.push(BatchMeta {
                slot: usize::MAX,
                src_asset_idx,
                dst_asset_idx,
                count: 1,
                start: 0,
                cursor: 0,
            });
            return Ok(bid);
        }
        let bid = slot.batch_id;
        let meta = batch_meta.get_mut(to_usize(bid)?).ok_or_else(overflow)?;
        if meta.src_asset_idx == src_asset_idx && meta.dst_asset_idx == dst_asset_idx {
            meta.count += 1;
            return Ok(bid);
        }
        pos = (pos + 1) & mask;
    }
}

thread_local! {
    static EVAL_SCRATCH: RefCell<EvalScratch> = RefCell::new(EvalScratch::default());
}

fn merge_table<'s, 'a, 'b, K, V, T: Copy, const N: usize>(
    left: &'s BTreeMap<&'a str, K>,
    right: &'a BTreeMap<String, V>,
    inline: &'b mut [T; N],
    heap: &'b mut Vec<T>,
    mut make: impl FnMut(&'s K, Option<&'a V>) -> Result<T>,
) -> Result<&'b [T]> {
    let count = left.len();
    let mut right_iter =
        (right.len() <= count.saturating_mul(4) + 8).then(|| right.iter().peekable());
    let use_inline = count <= N;
    if !use_inline {
        heap.reserve(count);
    }
    let mut len = 0usize;
    for (&name, left_val) in left {
        let right_val = if let Some(iter) = right_iter.as_mut() {
            let mut matched = None;
            while let Some(&(r_name, r_val)) = iter.peek() {
                match r_name.as_str().cmp(name) {
                    Ordering::Less => {
                        iter.next();
                    }
                    Ordering::Equal => {
                        iter.next();
                        matched = Some(r_val);
                        break;
                    }
                    Ordering::Greater => break,
                }
            }
            matched
        } else {
            right.get(name)
        };
        let entry = make(left_val, right_val)?;
        if use_inline {
            if let Some(slot) = inline.get_mut(len) {
                *slot = entry;
                len += 1;
            }
        } else {
            heap.push(entry);
        }
    }
    Ok(if use_inline {
        &inline[..len]
    } else {
        heap.as_slice()
    })
}

#[inline(always)]
fn find_asset_idx(assets: &[AssetRef<'_, '_>], name: &str) -> Option<usize> {
    if assets.len() <= LINEAR_SCAN_LIMIT {
        return assets
            .iter()
            .position(|e| e.asset.is_some_and(|a| a.name == name));
    }
    assets
        .binary_search_by(|e| e.asset.map_or("", |a| a.name).cmp(name))
        .ok()
}

#[inline(never)]
fn lookup_leg_idx_hashed(
    table: &[NameSlot],
    epoch: u32,
    legs: &[LegRef<'_, '_>],
    name: &str,
) -> Option<usize> {
    let mask = table.len().checked_sub(1)?;
    let mask_u64 = u64::try_from(mask).ok()?;
    let hash = fx_hash_bytes(name.as_bytes());
    let mut pos = usize::try_from(hash & mask_u64).ok()?;
    loop {
        let slot = table.get(pos)?;
        if slot.epoch != epoch {
            return None;
        }
        if slot.hash == hash {
            let idx = usize::try_from(slot.idx).ok()?;
            if legs
                .get(idx)
                .and_then(|e| e.leg)
                .is_some_and(|l| l.name == name)
            {
                return Some(idx);
            }
        }
        pos = (pos + 1) & mask;
    }
}

#[inline(always)]
fn find_leg_idx(legs: &[LegRef<'_, '_>], name: &str) -> Option<usize> {
    if legs.len() <= LINEAR_SCAN_LIMIT {
        return legs
            .iter()
            .position(|e| e.leg.is_some_and(|l| l.name == name));
    }
    legs.binary_search_by(|e| e.leg.map_or("", |l| l.name).cmp(name))
        .ok()
}

#[inline(always)]
fn asset_at<'a>(assets: &[AssetRef<'_, 'a>], idx: usize) -> Result<Asset<'a>> {
    assets
        .get(idx)
        .and_then(|e| e.asset.copied())
        .ok_or_else(overflow)
}

#[inline(always)]
fn market_at<'a>(assets: &[AssetRef<'_, 'a>], idx: usize) -> Result<&'a Market> {
    let e = assets.get(idx).ok_or_else(overflow)?;
    let a = e.asset.ok_or_else(overflow)?;
    e.market.ok_or_else(|| missing("market", a.name))
}

#[inline(always)]
fn leg_state_for<'a>(
    legs: &[LegRef<'_, 'a>],
    snapshot: &'a Snapshot,
    leg: Leg<'_>,
) -> Result<&'a LegState> {
    match find_leg_idx(legs, leg.name) {
        Some(idx) => legs
            .get(idx)
            .and_then(|e| e.state)
            .ok_or_else(|| missing("leg", leg.name)),
        None => snapshot.leg(leg),
    }
}

impl Snapshot {
    fn leg(&self, leg: Leg<'_>) -> Result<&LegState> {
        self.legs
            .get(leg.name)
            .ok_or_else(|| missing("leg", leg.name))
    }

    fn market(&self, asset: Asset<'_>) -> Result<&Market> {
        self.markets
            .get(asset.name)
            .ok_or_else(|| missing("market", asset.name))
    }
}

impl<'a> Evaluation<'a> {
    fn empty(denomination: &'a str) -> Self {
        Self {
            decision: Decision::Stale,
            denomination,
            eligible_value: 0,
            reserved_interest: Vec::new(),
            lots: Vec::new(),
            conversions: Vec::new(),
            allocation_advantage: None,
            finance: None,
            financing_status: FinancingStatus::NotEvaluated,
            allocation_cost: None,
        }
    }
}

pub(crate) fn evaluate<'a>(
    strategy: &Strategy<'a>,
    snapshot: &'a Snapshot,
) -> Result<Evaluation<'a>> {
    if !snapshot.fresh {
        return Ok(Evaluation::empty(strategy.base.name));
    }
    EVAL_SCRATCH.with(|cell| {
        if let Ok(mut scratch) = cell.try_borrow_mut() {
            evaluate_with_scratch(strategy, snapshot, &mut scratch)
        } else {
            let mut fallback = EvalScratch::default();
            evaluate_with_scratch(strategy, snapshot, &mut fallback)
        }
    })
}

fn evaluate_with_scratch<'a>(
    strategy: &Strategy<'a>,
    snapshot: &'a Snapshot,
    scratch: &mut EvalScratch,
) -> Result<Evaluation<'a>> {
    let mut evaluation = Evaluation::empty(strategy.base.name);
    if snapshot.horizon_seconds != strategy.horizon || snapshot.conversion_fee_bps >= BPS {
        return Err(Error::Observation(
            "horizon mismatch or invalid conversion fee".into(),
        ));
    }

    scratch.begin();

    let mut assets_inline = [AssetRef::default(); INLINE_ASSETS];
    let mut assets_heap = Vec::new();
    let assets = merge_table(
        &strategy.assets,
        &snapshot.markets,
        &mut assets_inline,
        &mut assets_heap,
        |asset, market| {
            Ok(AssetRef {
                asset: Some(asset),
                market,
            })
        },
    )?;
    let base_market = match find_asset_idx(assets, strategy.base.name) {
        Some(idx) => market_at(assets, idx)?,
        None => snapshot.market(strategy.base)?,
    };
    for price in [&base_market.mark, &base_market.horizon_mark] {
        if price.numerator == 0 || price.numerator != price.denominator {
            return Err(Error::Observation("denomination price must be one".into()));
        }
    }

    let mut legs_inline = [LegRef::default(); INLINE_LEGS];
    let mut legs_heap = Vec::new();
    scratch.leg_meta.reserve(strategy.legs.len());
    let mut expected_lots = 0usize;
    let legs = merge_table(
        &strategy.legs,
        &snapshot.legs,
        &mut legs_inline,
        &mut legs_heap,
        |leg, state| {
            if let Some(st) = state {
                expected_lots = expected_lots
                    .saturating_add(usize::from(st.undistributed_yield != 0))
                    .saturating_add(st.rewards.len());
            }
            let asset_idx = find_asset_idx(assets, leg.asset.name)
                .ok_or_else(|| missing("asset", leg.asset.name))?;
            scratch.leg_meta.push(LegMeta {
                asset_idx: to_u32(asset_idx)?,
                lot_start: 0,
                lot_end: 0,
                is_allocated: false,
                debt_paid: 0,
            });
            Ok(LegRef {
                leg: Some(leg),
                state,
            })
        },
    )?;

    collect_lots(
        strategy,
        assets,
        legs,
        expected_lots,
        scratch,
        &mut evaluation,
    )?;

    if snapshot.seconds_since_settlement < strategy.cooldown {
        evaluation.decision = Decision::Cooldown;
        return Ok(evaluation);
    }
    if !triggered(&strategy.trigger, snapshot, evaluation.eligible_value) {
        evaluation.decision = Decision::TriggerNotMet;
        return Ok(evaluation);
    }

    let asset_count = assets.len();
    let dense_slots = asset_count <= DENSE_SLOT_ASSET_LIMIT;
    if dense_slots && scratch.slot_to_batch.len() < asset_count * asset_count {
        scratch
            .slot_to_batch
            .resize(asset_count * asset_count, u32::MAX);
    }
    let mut batch_epoch = 0u32;
    let batch_min_slots = strategy.allocations.len().saturating_mul(2);
    let leg_name_epoch = if legs.len() > LINEAR_SCAN_LIMIT && strategy.allocations.len() >= 16 {
        scratch.build_leg_name_index(legs)?
    } else {
        0
    };

    scratch.staged_remaining.reserve(evaluation.lots.len());
    for lot in &evaluation.lots {
        scratch.staged_remaining.push(lot.remaining_if_executed);
    }

    let mut cached_src: Option<(&'a str, usize)> = None;
    let mut target_cache: [(&'a str, usize); 4] = [("", 0); 4];
    let mut target_cache_len = 0usize;
    let mut target_cache_next = 0usize;

    for (alloc_idx, allocation) in strategy.allocations.iter().enumerate() {
        let src_leg_idx = match cached_src {
            Some((name, idx)) if name == allocation.source.name => idx,
            _ => {
                let idx = if leg_name_epoch != 0 {
                    lookup_leg_idx_hashed(
                        &scratch.leg_name_table,
                        leg_name_epoch,
                        legs,
                        allocation.source.name,
                    )
                } else {
                    find_leg_idx(legs, allocation.source.name)
                }
                .ok_or_else(|| missing("leg", allocation.source.name))?;
                cached_src = Some((allocation.source.name, idx));
                idx
            }
        };
        let target_name = allocation.target.name;
        let target_leg_idx = if leg_name_epoch != 0 {
            lookup_leg_idx_hashed(&scratch.leg_name_table, leg_name_epoch, legs, target_name)
                .ok_or_else(|| missing("leg", target_name))?
        } else {
            match target_cache[..target_cache_len]
                .iter()
                .find(|&&(name, _)| name == target_name)
            {
                Some(&(_, idx)) => idx,
                None => {
                    let idx = find_leg_idx(legs, target_name)
                        .ok_or_else(|| missing("leg", target_name))?;
                    if let Some(slot) = target_cache.get_mut(target_cache_next) {
                        *slot = (target_name, idx);
                        target_cache_next = (target_cache_next + 1) & 3;
                        target_cache_len = (target_cache_len + 1).min(4);
                    }
                    idx
                }
            }
        };
        if legs.get(src_leg_idx).and_then(|e| e.state).is_none() {
            return Err(missing("leg", allocation.source.name));
        }
        if legs.get(target_leg_idx).and_then(|e| e.state).is_none() {
            return Err(missing("leg", target_name));
        }
        if allocation.weight == 0 {
            continue;
        }
        let src_meta = *scratch.leg_meta.get(src_leg_idx).ok_or_else(overflow)?;
        let lot_start = to_usize(src_meta.lot_start)?;
        let lot_end = to_usize(src_meta.lot_end)?;
        if lot_start == lot_end {
            continue;
        }
        let dst_asset_idx = scratch
            .leg_meta
            .get(target_leg_idx)
            .ok_or_else(overflow)?
            .asset_idx;
        let dst_chain = allocation.target.asset.chain;
        let alloc_idx_u32 = to_u32(alloc_idx)?;
        let target_leg_u32 = to_u32(target_leg_idx)?;

        let lots_slice = evaluation
            .lots
            .get(lot_start..lot_end)
            .ok_or_else(overflow)?;
        let rem_slice = scratch
            .staged_remaining
            .get_mut(lot_start..lot_end)
            .ok_or_else(overflow)?;
        let meta_slice = scratch
            .lot_meta
            .get(lot_start..lot_end)
            .ok_or_else(overflow)?;
        scratch.raw_orders.reserve(lots_slice.len());
        let slot_to_batch = scratch.slot_to_batch.as_mut_slice();
        let batch_table = &mut scratch.batch_table;
        let global_batch_epoch = &mut scratch.batch_epoch;
        let batch_meta = &mut scratch.batch_meta;
        let raw_orders = &mut scratch.raw_orders;

        for (offset, ((lot, rem), lot_m)) in lots_slice
            .iter()
            .zip(rem_slice.iter_mut())
            .zip(meta_slice.iter())
            .enumerate()
        {
            let amount = mul_div_fast(lot.available, allocation.weight, BPS, false)?;
            if amount == 0 {
                continue;
            }
            *rem = rem.checked_sub(amount).ok_or_else(overflow)?;
            if lot_m.chain != dst_chain {
                return Err(Error::Observation(
                    "reward asset needs cross-chain settlement".into(),
                ));
            }
            let batch_id = if dense_slots {
                record_batch_slot_dense(
                    slot_to_batch,
                    batch_meta,
                    asset_count,
                    lot_m.asset_idx,
                    dst_asset_idx,
                )?
            } else {
                record_batch_slot_hashed(
                    batch_table,
                    global_batch_epoch,
                    &mut batch_epoch,
                    batch_min_slots,
                    batch_meta,
                    lot_m.asset_idx,
                    dst_asset_idx,
                )?
            };
            raw_orders.push(AllocationInput {
                batch_id,
                alloc_idx: alloc_idx_u32,
                lot_idx: to_u32(lot_start + offset)?,
                target_leg_idx: target_leg_u32,
                amount,
            });
        }
    }

    if scratch.batch_meta.is_empty() {
        evaluation.decision = Decision::NoAllocation;
        return Ok(evaluation);
    }
    scratch.sort_and_scatter(dense_slots, asset_count)?;

    let (fin_collateral_idx, fin_debt_idx) = match (&strategy.finance, &snapshot.financing) {
        (Some(policy), Some(_)) => (
            find_leg_idx(legs, policy.collateral.name),
            find_leg_idx(legs, policy.debt.name),
        ),
        _ => (None, None),
    };
    let mut added_collateral: Option<u64> = Some(0);
    let mut repayment: Option<u64> = Some(0);
    let mut advantage = -i128::from(snapshot.execution_cost);
    let mut cost = snapshot.execution_cost;
    let batch_count = scratch.batch_meta.len();
    let single_batch = batch_count == 1;
    let mut staged_conversions = Vec::with_capacity(batch_count);
    let fee_keep_bps = BPS - snapshot.conversion_fee_bps;

    // Precompute FastRatio for each asset's horizon_mark once when batch_count > asset_count,
    // avoiding O(batch_count) repeated u64::MAX / denom divisions across conversions sharing assets.
    let cache_hmarks = batch_count > asset_count;
    if cache_hmarks {
        scratch.precompute_asset_hmarks(assets);
    }

    let orders_buf = if single_batch {
        scratch.raw_orders.as_slice()
    } else {
        scratch.sorted_orders.as_slice()
    };
    let batch_metas = scratch.batch_meta.as_slice();
    let leg_meta = scratch.leg_meta.as_mut_slice();
    let lot_meta_all = scratch.lot_meta.as_slice();
    let asset_hmarks = scratch.asset_hmark.as_slice();

    for &bid in &scratch.sorted_batch_ids {
        let meta = *batch_metas.get(to_usize(bid)?).ok_or_else(overflow)?;
        let src_asset_idx = to_usize(meta.src_asset_idx)?;
        let dst_asset_idx = to_usize(meta.dst_asset_idx)?;
        let src_asset = asset_at(assets, src_asset_idx)?;
        let dst_asset = asset_at(assets, dst_asset_idx)?;
        let source_market = market_at(assets, src_asset_idx)?;
        let same_asset = src_asset_idx == dst_asset_idx;
        let target_market = if same_asset {
            source_market
        } else {
            market_at(assets, dst_asset_idx)?
        };

        let order_count = to_usize(meta.count)?;
        let start = if single_batch {
            0
        } else {
            to_usize(meta.start)?
        };
        let batch_orders = orders_buf
            .get(start..start + order_count)
            .ok_or_else(overflow)?;
        let mut input = 0u64;
        for order in batch_orders {
            input = add(input, order.amount)?;
        }
        let output = if same_asset {
            input
        } else {
            let marked = source_market.mark.down(input)?;
            let after_fee = mul_div_fast(marked, fee_keep_bps, BPS, false)?;
            target_market.mark.inverse_down(after_fee)?
        };
        if !same_asset {
            let input_mark = source_market.mark.up(input)?;
            let output_mark = target_market.mark.down(output)?;
            cost = add(
                cost,
                input_mark.checked_sub(output_mark).ok_or_else(overflow)?,
            )?;
        }

        let single_order = order_count == 1;
        let use_input_div = !same_asset && order_count >= 3;
        let input_div = if use_input_div {
            FastDivU64::new(input)
        } else {
            FastDivU64 { d: 1, inv: 0 }
        };
        let (src_hmark, dst_hmark) = if cache_hmarks {
            let s = asset_hmarks.get(src_asset_idx).copied();
            let d = if same_asset {
                s
            } else {
                asset_hmarks.get(dst_asset_idx).copied()
            };
            (s, d)
        } else if single_order {
            (None, None)
        } else {
            let s = Some(FastRatio::try_new(&source_market.horizon_mark));
            let d = if same_asset {
                s
            } else {
                Some(FastRatio::try_new(&target_market.horizon_mark))
            };
            (s, d)
        };

        let mut fills = Vec::with_capacity(order_count);
        let mut allocated_sum = 0u64;
        for order in batch_orders {
            let fill_output = if same_asset {
                order.amount
            } else if single_order {
                output
            } else if use_input_div {
                input_div.mul_div(output, order.amount, false)?
            } else {
                mul_div_fast(output, order.amount, input, false)?
            };
            if fill_output == 0 {
                evaluation.decision = Decision::NoAllocation;
                return Ok(evaluation);
            }
            allocated_sum = add(allocated_sum, fill_output)?;

            let target_idx = to_usize(order.target_leg_idx)?;
            let target_ref = legs.get(target_idx).ok_or_else(overflow)?;
            let target_leg = target_ref.leg.ok_or_else(overflow)?;
            let target_state = target_ref.state.ok_or_else(overflow)?;
            if target_leg.role == Role::Debt {
                let t_meta = leg_meta.get_mut(target_idx).ok_or_else(overflow)?;
                t_meta.debt_paid = add(t_meta.debt_paid, fill_output)?;
                if t_meta.debt_paid > target_state.balance {
                    return Err(Error::Observation(format!(
                        "allocations exceed debt in {}",
                        target_leg.name
                    )));
                }
            }
            if fin_collateral_idx == Some(target_idx) {
                added_collateral = added_collateral.and_then(|acc| acc.checked_add(fill_output));
            } else if fin_debt_idx == Some(target_idx) {
                repayment = repayment.and_then(|acc| acc.checked_add(fill_output));
            }

            let lot_idx = to_usize(order.lot_idx)?;
            let lot = evaluation.lots.get(lot_idx).ok_or_else(overflow)?;
            let carry_bps = lot_meta_all.get(lot_idx).ok_or_else(overflow)?.carry_bps;
            let wait_base = horizon_amount_fast(order.amount, carry_bps, true)?;
            let alloc_base =
                horizon_amount_fast(fill_output, target_state.horizon_return_bps, false)?;
            let (wait, allocated) = match (src_hmark, dst_hmark) {
                (Some(s), Some(d)) => (
                    s.ok_or_else(invalid_ratio)?.apply(wait_base, true)?,
                    d.ok_or_else(invalid_ratio)?.apply(alloc_base, false)?,
                ),
                _ => (
                    source_market.horizon_mark.up(wait_base)?,
                    target_market.horizon_mark.down(alloc_base)?,
                ),
            };
            advantage = advantage
                .checked_add(i128::from(allocated) - i128::from(wait))
                .ok_or_else(overflow)?;

            let alloc_name = strategy
                .allocations
                .get(to_usize(order.alloc_idx)?)
                .ok_or_else(overflow)?
                .name;
            fills.push(Fill {
                allocation: alloc_name,
                source: lot.source,
                target: target_leg.name,
                action: match target_leg.role {
                    Role::Collateral => AllocationAction::PostCollateral,
                    Role::Yield => AllocationAction::Deploy,
                    Role::Debt => AllocationAction::Repay,
                    Role::Reserve => AllocationAction::Reserve,
                },
                receipt: lot.receipt,
                input: order.amount,
                output: fill_output,
            });
        }

        staged_conversions.push(Conversion {
            from_asset: src_asset.name,
            to_asset: dst_asset.name,
            input,
            output,
            unallocated_output: output.checked_sub(allocated_sum).ok_or_else(overflow)?,
            fills,
        });
    }

    for (lot, &rem) in evaluation.lots.iter_mut().zip(&scratch.staged_remaining) {
        lot.remaining_if_executed = rem;
    }
    evaluation.conversions = staged_conversions;
    evaluation.allocation_advantage = Some(advantage);
    evaluation.allocation_cost = Some(cost);
    if cost > strategy.max_cost {
        evaluation.decision = Decision::CostLimit;
        return Ok(evaluation);
    }
    if let Some(policy) = &strategy.finance {
        evaluation.financing_status = match &snapshot.financing {
            None => FinancingStatus::ObservationMissing,
            Some(state) => {
                evaluation.finance = finance(
                    policy,
                    state,
                    snapshot,
                    assets,
                    legs,
                    added_collateral,
                    repayment,
                )?;
                match &evaluation.finance {
                    None => FinancingStatus::NoCapacity,
                    Some(finance) if !finance.eligible => FinancingStatus::BelowMinimumBenefit,
                    Some(finance) if add(cost, finance.incremental_cost)? > strategy.max_cost => {
                        FinancingStatus::CostLimit
                    }
                    Some(_) => FinancingStatus::Eligible,
                }
            }
        };
    }
    if let Some(finance) = &evaluation.finance
        && matches!(evaluation.financing_status, FinancingStatus::Eligible)
        && advantage
            .checked_add(finance.additional_advantage)
            .ok_or_else(overflow)?
            >= i128::from(strategy.min_advantage)
    {
        evaluation.decision = Decision::AllocateAndFinance;
    } else if advantage >= i128::from(strategy.min_advantage) {
        evaluation.decision = Decision::Allocate;
    } else {
        evaluation.decision = Decision::WaitWins;
    }
    Ok(evaluation)
}

fn collect_lots<'a>(
    strategy: &Strategy<'a>,
    assets: &[AssetRef<'_, 'a>],
    legs: &[LegRef<'_, 'a>],
    expected_lots: usize,
    scratch: &mut EvalScratch,
    evaluation: &mut Evaluation<'a>,
) -> Result<()> {
    if expected_lots != 0 {
        evaluation.lots.reserve(expected_lots);
        scratch.lot_meta.reserve(expected_lots);
    }
    let mut receipt_epoch = 0u32;
    let mut receipt_count = 0usize;
    let receipt_min_slots = expected_lots.saturating_mul(2);
    let mut reward_cache: [Option<(&'a str, usize, Asset<'a>)>; 2] = [None, None];
    let mut reward_cache_next = 0usize;

    for (leg_idx, leg_ref) in legs.iter().enumerate() {
        let leg = *leg_ref.leg.ok_or_else(overflow)?;
        let state = leg_ref.state.ok_or_else(|| missing("leg", leg.name))?;
        let leg_asset_idx = scratch
            .leg_meta
            .get(leg_idx)
            .ok_or_else(overflow)?
            .asset_idx;
        if state.undistributed_yield > state.balance
            || state.withdrawable > state.balance
            || (leg.role != Role::Yield && state.undistributed_yield != 0)
            || state.unreserved_interest > state.balance
        {
            return Err(Error::Observation(format!(
                "inconsistent leg state for {}",
                leg.name
            )));
        }
        let liquid_yield = state.undistributed_yield.min(state.withdrawable);
        let reserved = if let Some(name) = leg.funded_by {
            let debt_idx = find_leg_idx(legs, name).ok_or_else(|| missing("leg", name))?;
            let debt_ref = legs.get(debt_idx).ok_or_else(overflow)?;
            let debt = debt_ref.leg.ok_or_else(|| missing("leg", name))?;
            let debt_state = debt_ref.state.ok_or_else(|| missing("leg", debt.name))?;
            let reserved = debt_state.unreserved_interest.min(liquid_yield);
            if reserved != 0 {
                evaluation.reserved_interest.push(InterestReserve {
                    source: leg.name,
                    debt: debt.name,
                    asset: debt.asset.name,
                    amount: reserved,
                });
            }
            reserved
        } else {
            0
        };
        let lot_start = evaluation.lots.len();
        let available = liquid_yield - reserved;
        if available != 0 {
            evaluation.lots.push(Lot {
                source: leg.name,
                asset: leg.asset.name,
                receipt: None,
                available,
                remaining_if_executed: available,
            });
            scratch.lot_meta.push(LotMeta {
                asset_idx: leg_asset_idx,
                chain: leg.asset.chain,
                carry_bps: state.horizon_return_bps,
            });
        }
        for reward in &state.rewards {
            if reward.status != RewardStatus::Settled || reward.amount == 0 {
                continue;
            }
            let (reward_asset_idx, reward_asset) = match reward_cache {
                [Some((n0, i0, a0)), _] if n0 == reward.asset.as_str() => (i0, a0),
                [_, Some((n1, i1, a1))] if n1 == reward.asset.as_str() => (i1, a1),
                _ => {
                    let idx = find_asset_idx(assets, &reward.asset)
                        .ok_or_else(|| missing("asset", &reward.asset))?;
                    let asset = asset_at(assets, idx)?;
                    if let Some(slot) = reward_cache.get_mut(reward_cache_next) {
                        *slot = Some((asset.name, idx, asset));
                        reward_cache_next ^= 1;
                    }
                    (idx, asset)
                }
            };
            let next_lot_idx = to_u32(evaluation.lots.len())?;
            if reward.receipt.is_empty()
                || !scratch.insert_receipt(
                    &mut receipt_epoch,
                    &mut receipt_count,
                    receipt_min_slots,
                    &evaluation.lots,
                    reward.receipt.as_str(),
                    next_lot_idx,
                )?
            {
                return Err(Error::Observation(
                    "missing or duplicate settled reward receipt".into(),
                ));
            }
            evaluation.lots.push(Lot {
                source: leg.name,
                asset: reward_asset.name,
                receipt: Some(&reward.receipt),
                available: reward.amount,
                remaining_if_executed: reward.amount,
            });
            scratch.lot_meta.push(LotMeta {
                asset_idx: to_u32(reward_asset_idx)?,
                chain: reward_asset.chain,
                carry_bps: 0,
            });
        }
        let lot_end = evaluation.lots.len();
        let meta = scratch.leg_meta.get_mut(leg_idx).ok_or_else(overflow)?;
        meta.lot_start = to_u32(lot_start)?;
        meta.lot_end = to_u32(lot_end)?;
    }

    let mut cached_alloc_src: Option<(&'a str, usize)> = None;
    for rule in &strategy.allocations {
        let src_idx = match cached_alloc_src {
            Some((name, idx)) if name == rule.source.name => Some(idx),
            _ => {
                let found = find_leg_idx(legs, rule.source.name);
                if let Some(idx) = found {
                    cached_alloc_src = Some((rule.source.name, idx));
                }
                found
            }
        };
        if let Some(idx) = src_idx {
            scratch
                .leg_meta
                .get_mut(idx)
                .ok_or_else(overflow)?
                .is_allocated = true;
        }
    }

    for meta in &scratch.leg_meta {
        if !meta.is_allocated {
            continue;
        }
        let lot_start = to_usize(meta.lot_start)?;
        let lot_end = to_usize(meta.lot_end)?;
        let lots_slice = evaluation
            .lots
            .get(lot_start..lot_end)
            .ok_or_else(overflow)?;
        let meta_slice = scratch
            .lot_meta
            .get(lot_start..lot_end)
            .ok_or_else(overflow)?;
        for (lot, lot_m) in lots_slice.iter().zip(meta_slice.iter()) {
            let market = market_at(assets, to_usize(lot_m.asset_idx)?)?;
            evaluation.eligible_value =
                add(evaluation.eligible_value, market.mark.down(lot.available)?)?;
        }
    }
    Ok(())
}

fn finance<'a>(
    policy: &Finance<'a>,
    state: &FinanceState,
    snapshot: &'a Snapshot,
    assets: &[AssetRef<'_, 'a>],
    legs: &[LegRef<'_, 'a>],
    added_collateral: Option<u64>,
    repayment: Option<u64>,
) -> Result<Option<FinancePreview<'a>>> {
    if state.liquidation_threshold_bps == 0 || state.liquidation_threshold_bps > BPS {
        return Err(Error::Observation("invalid liquidation threshold".into()));
    }
    let added_collateral = added_collateral.ok_or_else(overflow)?;
    let repayment = repayment.ok_or_else(overflow)?;
    let prior_debt = leg_state_for(legs, snapshot, policy.debt)?;
    let debt = prior_debt
        .balance
        .checked_sub(repayment)
        .ok_or_else(overflow)?;
    let collateral = add(
        leg_state_for(legs, snapshot, policy.collateral)?.balance,
        added_collateral,
    )?;

    let target_debt = mul_div_fast(
        state.oracle_debt_per_collateral.down(collateral)?,
        policy.target_ltv,
        BPS,
        false,
    )?;
    let increment_cap = mul_div_fast(
        state.oracle_debt_per_collateral.down(added_collateral)?,
        policy.target_ltv,
        BPS,
        false,
    )?;
    let stressed_horizon_debt = mul_div_fast(
        state.stressed_debt_per_collateral.down(collateral)?,
        state.liquidation_threshold_bps,
        policy.min_health,
        false,
    )?;
    let stressed_initial_debt = mul_div_fast(
        stressed_horizon_debt,
        BPS,
        add(BPS, prior_debt.horizon_return_bps)?,
        false,
    )?;
    let amount = increment_cap
        .min(target_debt.saturating_sub(debt))
        .min(stressed_initial_debt.saturating_sub(debt))
        .min(state.max_post_debt.saturating_sub(debt))
        .min(state.available_borrow_and_deploy)
        .min(policy.max_borrow);
    if amount == 0 {
        return Ok(None);
    }

    let market = match find_asset_idx(assets, policy.debt.asset.name) {
        Some(idx) => market_at(assets, idx)?,
        None => snapshot.market(policy.debt.asset)?,
    };
    let deploy_state = leg_state_for(legs, snapshot, policy.deploy)?;
    let yield_end = horizon_amount_fast(amount, deploy_state.horizon_return_bps, false)?;
    let debt_end = horizon_amount_fast(amount, prior_debt.horizon_return_bps, true)?;
    let additional_advantage = i128::from(market.horizon_mark.down(yield_end)?)
        - i128::from(market.horizon_mark.up(debt_end)?)
        - i128::from(state.incremental_cost);
    Ok(Some(FinancePreview {
        amount,
        debt_leg: policy.debt.name,
        deploy_leg: policy.deploy.name,
        asset: policy.debt.asset.name,
        additional_advantage,
        incremental_cost: state.incremental_cost,
        eligible: additional_advantage >= i128::from(policy.min_advantage),
    }))
}

#[inline(always)]
fn horizon_amount_fast(amount: u64, bps: u64, ceil: bool) -> Result<u64> {
    if bps == 0 {
        return Ok(amount);
    }
    mul_div_fast(amount, add(BPS, bps)?, BPS, ceil)
}

fn triggered(trigger: &Trigger, snapshot: &Snapshot, eligible_value: u64) -> bool {
    match trigger {
        Trigger::Any(children) => children
            .iter()
            .any(|rule| triggered(rule, snapshot, eligible_value)),
        Trigger::All(children) => children
            .iter()
            .all(|rule| triggered(rule, snapshot, eligible_value)),
        Trigger::Proceeds(minimum) => eligible_value >= *minimum,
        Trigger::Elapsed(seconds) => snapshot.seconds_since_settlement >= *seconds,
        Trigger::Piggyback => snapshot.piggyback,
    }
}

#[cfg(test)]
fn find_asset<'a>(strategy: &Strategy<'a>, asset: &str) -> Result<Asset<'a>> {
    strategy
        .assets
        .get(asset)
        .copied()
        .ok_or_else(|| missing("asset", asset))
}

#[cfg(test)]
fn horizon_amount(
    amount: u64,
    bps: u64,
    round: fn(u64, u64, u64) -> std::result::Result<u64, hpm_kernel::KernelMathError>,
) -> Result<u64> {
    Ok(round(amount, add(BPS, bps)?, BPS)?)
}

#[inline(always)]
fn to_u32(value: usize) -> Result<u32> {
    u32::try_from(value).map_err(|_| overflow())
}

#[inline(always)]
fn to_usize(value: u32) -> Result<usize> {
    usize::try_from(value).map_err(|_| overflow())
}

#[inline(always)]
fn add(left: u64, right: u64) -> Result<u64> {
    left.checked_add(right).ok_or_else(overflow)
}

#[cold]
#[inline(never)]
fn overflow() -> Error {
    Error::Overflow
}

#[cold]
#[inline(never)]
fn invalid_ratio() -> Error {
    Error::Observation("price ratios must be positive".into())
}

#[cold]
#[inline(never)]
fn missing(kind: &str, name: &str) -> Error {
    Error::Observation(format!("missing {kind} {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language;

    const DEFINITIONS: &str = include_str!("../strategies.hcl");
    const OBSERVATIONS: &str = include_str!("../observations.json");

    fn observations() -> Result<Vec<Case>> {
        Ok(serde_json::from_str(OBSERVATIONS)?)
    }

    fn case(name: &str) -> Result<Case> {
        observations()?
            .into_iter()
            .find(|case| case.name == name)
            .ok_or_else(|| missing("fixture", name))
    }

    #[test]
    fn decisions_follow_the_declared_policy() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let expected = [
            ("01-grow-backing-and-redeploy", Decision::AllocateAndFinance),
            ("02-grow-backing-only-negative-spread", Decision::Allocate),
            ("03-grow-backing-only-stressed-health", Decision::Allocate),
            ("04-trigger-not-due", Decision::TriggerNotMet),
            ("05-trigger-due-but-wait-wins", Decision::WaitWins),
            ("06-piggyback-reduces-cost", Decision::AllocateAndFinance),
            ("07-layered-fills-conserve-proceeds", Decision::Allocate),
            ("08-borrow-incentive-pays-debt", Decision::Allocate),
        ];
        for (name, expected) in expected {
            let case = case(name)?;
            let strategy = definitions
                .get(case.strategy.as_str())
                .ok_or_else(|| missing("strategy", &case.strategy))?;
            assert_eq!(
                evaluate(strategy, &case.snapshot)?.decision,
                expected,
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn finance_funds_the_sleeve_without_releasing_principal() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let strategy = definitions
            .get("grow_backing")
            .ok_or_else(|| missing("strategy", "grow_backing"))?;
        let mut snapshot = case("01-grow-backing-and-redeploy")?.snapshot;
        let compound = evaluate(strategy, &snapshot)?;
        assert_eq!(compound.denomination, "nvdac");
        assert_eq!(compound.eligible_value, 1_500_000);
        let [interest] = compound.reserved_interest.as_slice() else {
            return Err(missing("reserve", "credit"));
        };
        assert_eq!(interest.amount, 50_000_000);
        let [batch] = compound.conversions.as_slice() else {
            return Err(missing("conversion", "compounding"));
        };
        assert_eq!((batch.input, batch.output), (150_000_000, 1_498_500));
        let borrow = compound
            .finance
            .as_ref()
            .ok_or_else(|| missing("financing", "credit"))?;
        assert_eq!(
            (borrow.debt_leg, borrow.deploy_leg, borrow.amount),
            ("credit", "carry", 67_432_500),
        );
        let (converted, added_collateral, financed) = (batch.input, batch.output, borrow.amount);
        let collateral = snapshot
            .legs
            .get_mut("backing")
            .ok_or_else(|| missing("leg", "backing"))?;
        collateral.balance = add(collateral.balance, added_collateral)?;
        let debt = snapshot
            .legs
            .get_mut("credit")
            .ok_or_else(|| missing("leg", "credit"))?;
        debt.balance = add(debt.balance, financed)?;
        let sleeve = snapshot
            .legs
            .get_mut("carry")
            .ok_or_else(|| missing("leg", "carry"))?;
        sleeve.balance = add(
            sleeve
                .balance
                .checked_sub(converted)
                .ok_or(Error::Overflow)?,
            financed,
        )?;
        sleeve.undistributed_yield = sleeve
            .undistributed_yield
            .checked_sub(converted)
            .ok_or(Error::Overflow)?;
        assert_eq!(
            sleeve.balance - sleeve.undistributed_yield,
            5_000_000_000 + financed
        );
        snapshot.seconds_since_settlement = 0;
        assert_eq!(evaluate(strategy, &snapshot)?.decision, Decision::Cooldown);
        snapshot.seconds_since_settlement = 604800;
        let next = evaluate(strategy, &snapshot)?;
        // No new yield arrived. The extra borrowed principal cannot trigger the next round.
        assert_eq!(
            (next.eligible_value, next.decision),
            (0, Decision::TriggerNotMet)
        );
        Ok(())
    }

    #[test]
    fn batching_preserves_each_earning_leg_and_reward_receipt() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        let result = evaluate(strategy, &case.snapshot)?;
        assert_eq!(result.lots.len(), 4);
        assert_eq!(result.conversions.len(), 2);
        for batch in result.conversions {
            assert_eq!(
                batch.input,
                batch.fills.iter().map(|fill| fill.input).sum::<u64>()
            );
            assert_eq!(
                batch.output,
                batch.unallocated_output + batch.fills.iter().map(|fill| fill.output).sum::<u64>()
            );
            assert!(batch.fills.iter().any(|fill| fill.source == "lp"));
            assert!(batch.fills.iter().any(|fill| fill.source == "tranche"));
        }
        Ok(())
    }

    #[test]
    fn editing_hcl_changes_admission_without_changing_observations() -> Result<()> {
        let body = language::parse(&DEFINITIONS.replace("604800", "1209600"))?;
        let definitions = language::compile(&body)?;
        let case = case("01-grow-backing-and-redeploy")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        assert_eq!(
            evaluate(strategy, &case.snapshot)?.decision,
            Decision::TriggerNotMet
        );
        Ok(())
    }

    #[test]
    fn rejects_mistyped_references_units_and_weights() -> Result<()> {
        for (original, invalid, diagnostic) in [
            ("leg.backing", "leg.nonexistent", "unknown leg.nonexistent"),
            (
                "units(\"0.50\", asset.nvdac)",
                "units(\"0.50\", asset.usdc)",
                "expected quantity in asset.nvdac",
            ),
            (
                "weight_bps = 7500",
                "weight_bps = 7501",
                "weights exceed 100%",
            ),
            (
                "funded_by = leg.credit",
                "funded_by = leg.backing",
                "requires a unique same-asset debt leg",
            ),
        ] {
            let body = language::parse(&DEFINITIONS.replace(original, invalid))?;
            assert!(
                matches!(language::compile(&body), Err(Error::Definition(message)) if message.contains(diagnostic)),
                "{invalid}"
            );
        }
        Ok(())
    }

    #[test]
    fn duplicated_or_stale_observations_cannot_fund_allocations() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let mut case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        let snapshot = &mut case.snapshot;
        let tranche = snapshot
            .legs
            .get_mut("tranche")
            .ok_or_else(|| missing("leg", "tranche"))?;
        tranche.rewards.push(Reward {
            receipt: "lp#1".into(),
            asset: "reward".into(),
            amount: 1,
            status: RewardStatus::Settled,
        });
        assert!(
            matches!(evaluate(strategy, snapshot), Err(Error::Observation(message)) if message.contains("duplicate settled"))
        );
        snapshot.fresh = false;
        let stale = evaluate(strategy, snapshot)?;
        assert_eq!(stale.decision, Decision::Stale);
        assert!(stale.conversions.is_empty());
        Ok(())
    }

    #[test]
    fn leaving_already_compounding_yield_in_place_beats_redeposit() -> Result<()> {
        let hcl = DEFINITIONS
            .replace("to         = leg.staking", "to         = leg.lp")
            .replace("to         = leg.reserve", "to         = leg.lp");
        let body = language::parse(&hcl)?;
        let definitions = language::compile(&body)?;
        let mut case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        for state in case.snapshot.legs.values_mut() {
            state.rewards.clear();
        }
        let tranche = case
            .snapshot
            .legs
            .get_mut("tranche")
            .ok_or_else(|| missing("leg", "tranche"))?;
        tranche.undistributed_yield = 0;
        let result = evaluate(strategy, &case.snapshot)?;
        assert_eq!(result.decision, Decision::WaitWins);
        assert_eq!(
            result.allocation_advantage,
            Some(-i128::from(case.snapshot.execution_cost))
        );
        Ok(())
    }

    #[test]
    fn batch_two_no_allocation_leaves_conversions_empty_and_lots_untouched() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let mut case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        // Force a tiny reward lot whose converted output rounds to 0 on the second conversion
        // batch (reward -> usdc) while batch 1 (base -> base) would succeed with nonzero output.
        for state in case.snapshot.legs.values_mut() {
            state.rewards.clear();
        }
        let tranche = case
            .snapshot
            .legs
            .get_mut("tranche")
            .ok_or_else(|| missing("leg", "tranche"))?;
        tranche.rewards.push(Reward {
            receipt: "tranche#dust".into(),
            asset: "reward".into(),
            amount: 1,
            status: RewardStatus::Settled,
        });
        let reward_market = case
            .snapshot
            .markets
            .get_mut("reward")
            .ok_or_else(|| missing("market", "reward"))?;
        reward_market.mark = Ratio {
            numerator: 1,
            denominator: 1000,
        };
        let result = evaluate(strategy, &case.snapshot)?;
        assert_eq!(result.decision, Decision::NoAllocation);
        assert!(
            result.conversions.is_empty(),
            "batch-2 NoAllocation MUST NOT leak batch-1 into evaluation.conversions"
        );
        for lot in &result.lots {
            assert_eq!(
                lot.remaining_if_executed, lot.available,
                "NoAllocation MUST NOT decrement lot.remaining_if_executed"
            );
        }
        Ok(())
    }

    #[test]
    fn large_multi_leg_multi_allocation_indexed_path_matches_reference_parity() -> Result<()> {
        use std::fmt::Write as _;

        // Build > 8 legs (24 legs), 96 allocations, 120 settled rewards, and a finance policy
        // so every indexed path (LegIndex::Indexed, allocated_sources HashSet, scratch buffer
        // reuse, pre-resolved AllocationInput, and fused finance()) is thoroughly exercised.
        let mut hcl = String::from(
            r#"
asset "base" {
  chain_id = 8453
  decimals = 6
}
asset "usdc" {
  chain_id = 8453
  decimals = 6
}
asset "weth" {
  chain_id = 8453
  decimals = 6
}
asset "rew0" {
  chain_id = 8453
  decimals = 6
}
asset "rew1" {
  chain_id = 8453
  decimals = 6
}
strategy "large_parity" {
  denomination     = asset.base
  horizon_seconds  = 2592000
  cooldown_seconds = 3600
  min_advantage    = units("0.001", asset.base)
  max_cost         = units("1000000", asset.base)
  trigger          = proceeds_at_least(units("0.001", asset.base))
  leg "backing" {
    role  = "collateral"
    asset = asset.base
  }
  leg "credit" {
    role  = "debt"
    asset = asset.usdc
  }
  leg "carry" {
    role      = "yield"
    asset     = asset.usdc
    funded_by = leg.credit
  }
"#,
        );
        for i in 0..21 {
            let (role, asset) = match i % 4 {
                0 => ("yield", "usdc"),
                1 => ("yield", "weth"),
                2 => ("reserve", "base"),
                _ => ("debt", "weth"),
            };
            let _ = writeln!(
                hcl,
                "  leg \"leg_{i:02}\" {{\n    role = \"{role}\"\n    asset = asset.{asset}\n  }}"
            );
        }
        let targets = ["backing", "credit", "carry", "leg_02"];
        let mut alloc_idx = 0usize;
        for i in 0..24 {
            let src = match i {
                0 => String::from("carry"),
                1 => String::from("backing"),
                2 => String::from("credit"),
                n => format!("leg_{:02}", n - 3),
            };
            for (t_idx, target) in targets.iter().enumerate() {
                let weight = match t_idx {
                    0 => 3000,
                    1 => 2000,
                    2 => 2500,
                    _ => 2500,
                };
                let _ = writeln!(
                    hcl,
                    "  allocate \"alloc_{alloc_idx:03}\" {{\n    from = leg.{src}\n    to = leg.{target}\n    weight_bps = {weight}\n  }}"
                );
                alloc_idx += 1;
            }
        }
        hcl.push_str(
            r#"
  finance "fin" {
    collateral     = leg.backing
    debt           = leg.credit
    deploy         = leg.carry
    target_ltv_bps = 4500
    min_health_bps = 14000
    max_borrow     = units("500000", asset.usdc)
    min_advantage  = units("0.001", asset.base)
  }
}
"#,
        );

        let mut legs_map = BTreeMap::new();
        let mut receipt_seq = 0usize;
        for i in 0..24usize {
            let (name, is_yield, is_debt) = match i {
                0 => (String::from("carry"), true, false),
                1 => (String::from("backing"), false, false),
                2 => (String::from("credit"), false, true),
                n => {
                    let k = n - 3;
                    (format!("leg_{k:02}"), k % 4 < 2, k % 4 == 3)
                }
            };
            let mut rewards = Vec::new();
            for _ in 0..5 {
                rewards.push(Reward {
                    receipt: format!("r#{receipt_seq:04}"),
                    asset: if receipt_seq.is_multiple_of(2) {
                        String::from("rew0")
                    } else {
                        String::from("rew1")
                    },
                    amount: 40_000
                        + u64::try_from(receipt_seq % 101).map_err(|_| Error::Overflow)?,
                    status: RewardStatus::Settled,
                });
                receipt_seq += 1;
            }
            let yld = if is_yield {
                120_000 + u64::try_from(i).map_err(|_| Error::Overflow)? * 1_000
            } else {
                0
            };
            legs_map.insert(
                name.clone(),
                LegState {
                    balance: if is_debt {
                        100_000_000_000
                    } else {
                        5_000_000_000
                    },
                    undistributed_yield: yld,
                    withdrawable: yld,
                    unreserved_interest: if name == "credit" { 20_000 } else { 0 },
                    horizon_return_bps: if is_debt {
                        200
                    } else if name == "backing" {
                        550
                    } else {
                        350 + u64::try_from(i % 40).map_err(|_| Error::Overflow)?
                    },
                    rewards,
                },
            );
        }

        let mut markets = BTreeMap::new();
        markets.insert(
            String::from("base"),
            Market {
                mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
            },
        );
        markets.insert(
            String::from("usdc"),
            Market {
                mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 101,
                    denominator: 100,
                },
            },
        );
        markets.insert(
            String::from("weth"),
            Market {
                mark: Ratio {
                    numerator: 2,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 21,
                    denominator: 10,
                },
            },
        );
        markets.insert(
            String::from("rew0"),
            Market {
                mark: Ratio {
                    numerator: 3,
                    denominator: 2,
                },
                horizon_mark: Ratio {
                    numerator: 3,
                    denominator: 2,
                },
            },
        );
        markets.insert(
            String::from("rew1"),
            Market {
                mark: Ratio {
                    numerator: 5,
                    denominator: 4,
                },
                horizon_mark: Ratio {
                    numerator: 5,
                    denominator: 4,
                },
            },
        );

        let snapshot = Snapshot {
            horizon_seconds: 2_592_000,
            fresh: true,
            seconds_since_settlement: 86_400,
            piggyback: false,
            conversion_fee_bps: 10,
            execution_cost: 250,
            markets,
            legs: legs_map,
            financing: Some(FinanceState {
                oracle_debt_per_collateral: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                stressed_debt_per_collateral: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                liquidation_threshold_bps: 8_000,
                available_borrow_and_deploy: 500_000_000,
                max_post_debt: 200_000_000_000,
                incremental_cost: 75,
            }),
        };

        let body = language::parse(&hcl)?;
        let defs = language::compile(&body)?;
        let strategy = defs
            .get("large_parity")
            .ok_or_else(|| missing("strategy", "large_parity"))?;

        let result = evaluate(strategy, &snapshot)?;

        // Independent brute-force reference check over lots, conversions, and advantage.
        assert_eq!(result.reserved_interest.len(), 1);
        assert_eq!(result.reserved_interest[0].amount, 20_000);
        // 12 yield legs + 120 settled rewards = 132 lots total
        assert_eq!(result.lots.len(), 132);
        let mut expected_eligible = 0u64;
        for lot in &result.lots {
            let asset = find_asset(strategy, lot.asset)?;
            expected_eligible = add(
                expected_eligible,
                snapshot.market(asset)?.mark.down(lot.available)?,
            )?;
            // Every source has 4 allocations totaling 10_000 bps; rounding down leaves only tiny dust.
            let expected_spent: u64 = strategy
                .allocations
                .iter()
                .filter(|rule| rule.source.name == lot.source)
                .try_fold(0u64, |acc, rule| {
                    add(acc, mul_div_floor_u64(lot.available, rule.weight, BPS)?)
                })?;
            assert_eq!(
                lot.remaining_if_executed,
                lot.available - expected_spent,
                "lot conservation failed for {}",
                lot.source
            );
        }
        assert_eq!(result.eligible_value, expected_eligible);

        let mut ref_advantage = -i128::from(snapshot.execution_cost);
        let mut ref_cost = snapshot.execution_cost;
        let mut ref_added_collateral = 0u64;
        let mut ref_repayment = 0u64;
        for batch in &result.conversions {
            let src_asset = find_asset(strategy, batch.from_asset)?;
            let dst_asset = find_asset(strategy, batch.to_asset)?;
            assert_eq!(
                batch.input,
                batch.fills.iter().map(|f| f.input).sum::<u64>()
            );
            assert_eq!(
                batch.output,
                batch.unallocated_output + batch.fills.iter().map(|f| f.output).sum::<u64>()
            );
            if src_asset != dst_asset {
                let in_m = snapshot.market(src_asset)?.mark.up(batch.input)?;
                let out_m = snapshot.market(dst_asset)?.mark.down(batch.output)?;
                ref_cost = add(ref_cost, in_m - out_m)?;
            }
            for fill in &batch.fills {
                if fill.target == "backing" {
                    ref_added_collateral = add(ref_added_collateral, fill.output)?;
                }
                if fill.target == "credit" {
                    ref_repayment = add(ref_repayment, fill.output)?;
                }
                let carry = if fill.receipt.is_some() {
                    0
                } else {
                    snapshot
                        .legs
                        .get(fill.source)
                        .ok_or_else(|| missing("leg", fill.source))?
                        .horizon_return_bps
                };
                let target_hret = snapshot
                    .legs
                    .get(fill.target)
                    .ok_or_else(|| missing("leg", fill.target))?
                    .horizon_return_bps;
                let wait = snapshot.market(src_asset)?.horizon_mark.up(horizon_amount(
                    fill.input,
                    carry,
                    mul_div_ceil_u64,
                )?)?;
                let alloc = snapshot
                    .market(dst_asset)?
                    .horizon_mark
                    .down(horizon_amount(fill.output, target_hret, mul_div_floor_u64)?)?;
                ref_advantage += i128::from(alloc) - i128::from(wait);
            }
        }
        assert_eq!(result.allocation_cost, Some(ref_cost));
        assert_eq!(result.allocation_advantage, Some(ref_advantage));
        assert!(ref_added_collateral > 0 && ref_repayment > 0);
        assert_eq!(result.decision, Decision::Allocate);
        Ok(())
    }

    #[test]
    fn fast_div_and_mul_div_match_kernel_across_overflow_and_extremal_boundaries() -> Result<()> {
        let divisors = [
            1u64,
            2,
            3,
            7,
            10,
            100,
            BPS,
            (1u64 << 32) - 1,
            (1u64 << 32) + 1,
            (1u64 << 62) + 1,
            (1u64 << 63) + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        let values = [
            0u64,
            1,
            2,
            9_999,
            BPS,
            10_001,
            1_000_000_007,
            u64::from(u32::MAX),
            1u64 << 32,
            1u64 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &d in &divisors {
            let fdiv = FastDivU64::new(d);
            for &n in &values {
                assert_eq!(fdiv.div_rem(n), (n / d, n % d), "div_rem({n}, {d})");
                for &b in &[0u64, 1, 2, d, d.saturating_sub(1), 10_007, u64::MAX] {
                    for ceil in [false, true] {
                        let ref_res = if ceil {
                            mul_div_ceil_u64(n, b, d)
                        } else {
                            mul_div_floor_u64(n, b, d)
                        };
                        let fast_res = mul_div_fast(n, b, d, ceil);
                        let div_res = fdiv.mul_div(n, b, ceil);
                        assert_eq!(fast_res.ok(), ref_res.ok(), "fast({n},{b},{d},{ceil})");
                        assert_eq!(div_res.ok(), ref_res.ok(), "fdiv({n},{b},{d},{ceil})");
                    }
                }
            }
        }
        assert!(mul_div_fast(10, 2, 0, false).is_err());
        assert!(mul_div_fast(10, 2, 0, true).is_err());
        Ok(())
    }

    #[test]
    fn more_than_sixteen_assets_uses_fallback_and_preserves_sorted_conversion_order() -> Result<()>
    {
        use std::fmt::Write as _;

        // 18 assets (> DENSE_SLOT_ASSET_LIMIT = 16) exercises the non-dense batch fallback,
        // binary-search asset lookup, heap-backed AssetRef/LegRef tables, and batch sorting.
        let mut hcl = String::from(
            r#"
asset "base" {
  chain_id = 8453
  decimals = 6
}
"#,
        );
        for i in 0..17 {
            let _ = writeln!(
                hcl,
                "asset \"tok_{i:02}\" {{\n  chain_id = 8453\n  decimals = 6\n}}"
            );
        }
        hcl.push_str(
            r#"
strategy "many_assets" {
  denomination     = asset.base
  horizon_seconds  = 86400
  cooldown_seconds = 60
  min_advantage    = units("0.001", asset.base)
  max_cost         = units("100000", asset.base)
  trigger          = proceeds_at_least(units("0.001", asset.base))
  leg "dst_base" {
    role  = "reserve"
    asset = asset.base
  }
"#,
        );
        // Emit legs and allocations in reverse order to verify deterministic Asset::Ord sorting.
        for i in (0..17).rev() {
            let _ = writeln!(
                hcl,
                "  leg \"src_{i:02}\" {{\n    role = \"yield\"\n    asset = asset.tok_{i:02}\n  }}"
            );
            let _ = writeln!(
                hcl,
                "  allocate \"a_{i:02}\" {{\n    from = leg.src_{i:02}\n    to = leg.dst_base\n    weight_bps = 10000\n  }}"
            );
        }
        hcl.push_str("}\n");

        let mut markets = BTreeMap::new();
        markets.insert(
            String::from("base"),
            Market {
                mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
            },
        );
        let mut legs_map = BTreeMap::new();
        legs_map.insert(
            String::from("dst_base"),
            LegState {
                balance: 1_000_000,
                undistributed_yield: 0,
                withdrawable: 0,
                unreserved_interest: 0,
                horizon_return_bps: 500,
                rewards: Vec::new(),
            },
        );
        for i in 0..17u64 {
            markets.insert(
                format!("tok_{i:02}"),
                Market {
                    mark: Ratio {
                        numerator: 1,
                        denominator: 1,
                    },
                    horizon_mark: Ratio {
                        numerator: 1,
                        denominator: 1,
                    },
                },
            );
            legs_map.insert(
                format!("src_{i:02}"),
                LegState {
                    balance: 100_000,
                    undistributed_yield: 10_000 + i * 100,
                    withdrawable: 10_000 + i * 100,
                    unreserved_interest: 0,
                    horizon_return_bps: 100,
                    rewards: Vec::new(),
                },
            );
        }
        let snapshot = Snapshot {
            horizon_seconds: 86_400,
            fresh: true,
            seconds_since_settlement: 120,
            piggyback: false,
            conversion_fee_bps: 5,
            execution_cost: 10,
            markets,
            legs: legs_map,
            financing: None,
        };
        let body = language::parse(&hcl)?;
        let defs = language::compile(&body)?;
        let strategy = defs
            .get("many_assets")
            .ok_or_else(|| missing("strategy", "many_assets"))?;
        let ev = evaluate(strategy, &snapshot)?;
        assert_eq!(ev.decision, Decision::Allocate);
        assert_eq!(ev.conversions.len(), 17);
        for (i, conv) in ev.conversions.iter().enumerate() {
            assert_eq!(conv.from_asset, format!("tok_{i:02}"));
            assert_eq!(conv.to_asset, "base");
        }
        Ok(())
    }

    #[test]
    fn no_allocation_precedes_invalid_horizon_mark_error_and_reuses_scratch_cleanly() -> Result<()>
    {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let mut fixture = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(fixture.strategy.as_str())
            .ok_or_else(|| missing("strategy", &fixture.strategy))?;
        for state in fixture.snapshot.legs.values_mut() {
            state.rewards.clear();
        }
        let tranche = fixture
            .snapshot
            .legs
            .get_mut("tranche")
            .ok_or_else(|| missing("leg", "tranche"))?;
        tranche.rewards.push(Reward {
            receipt: "tranche#dust".into(),
            asset: "reward".into(),
            amount: 1,
            status: RewardStatus::Settled,
        });
        let reward_market = fixture
            .snapshot
            .markets
            .get_mut("reward")
            .ok_or_else(|| missing("market", "reward"))?;
        reward_market.mark = Ratio {
            numerator: 1,
            denominator: 1000,
        };
        reward_market.horizon_mark = Ratio {
            numerator: 0,
            denominator: 1,
        };
        // Fill output rounds to 0 before horizon_mark is inspected, so NoAllocation must win.
        let ev = evaluate(strategy, &fixture.snapshot)?;
        assert_eq!(ev.decision, Decision::NoAllocation);
        assert!(ev.conversions.is_empty());

        // Subsequent valid evaluation on the same thread must see cleanly reset scratch state.
        let clean_case = case("01-grow-backing-and-redeploy")?;
        let clean_strategy = definitions
            .get(clean_case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &clean_case.strategy))?;
        assert_eq!(
            evaluate(clean_strategy, &clean_case.snapshot)?.decision,
            Decision::AllocateAndFinance
        );
        Ok(())
    }

    #[test]
    fn hashed_batches_counting_sort_and_leg_index_preserve_exact_order_and_totals() -> Result<()> {
        use std::fmt::Write as _;

        // 90 assets (> DENSE_SLOT_ASSET_LIMIT = 80) with 4 targets/source and settled rewards
        // exercises record_batch_slot_hashed (including table growth), counting_sort_batches,
        // build_leg_name_index / lookup_leg_idx_hashed, and precompute_asset_hmarks.
        let n_assets = 90usize;
        let targets_per_src = 4usize;
        let mut hcl = String::from(
            r#"
asset "base" {
  chain_id = 8453
  decimals = 6
}
"#,
        );
        let mut markets = BTreeMap::new();
        markets.insert(
            String::from("base"),
            Market {
                mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
            },
        );
        for i in 0..n_assets {
            let _ = writeln!(
                hcl,
                "asset \"tok_{i:03}\" {{\n  chain_id = 8453\n  decimals = 6\n}}"
            );
            let i_u64 = u64::try_from(i).map_err(|_| overflow())?;
            markets.insert(
                format!("tok_{i:03}"),
                Market {
                    mark: Ratio {
                        numerator: 100 + (i_u64 % 25),
                        denominator: 100,
                    },
                    horizon_mark: Ratio {
                        numerator: 101 + (i_u64 % 25),
                        denominator: 100,
                    },
                },
            );
        }
        hcl.push_str(
            r#"
strategy "large_hashed" {
  denomination     = asset.base
  horizon_seconds  = 86400
  cooldown_seconds = 60
  min_advantage    = units("0.001", asset.base)
  max_cost         = units("1000000000", asset.base)
  trigger          = proceeds_at_least(units("0.001", asset.base))
"#,
        );
        let mut legs_map = BTreeMap::new();
        for i in (0..n_assets).rev() {
            let _ = writeln!(
                hcl,
                "  leg \"src_{i:03}\" {{\n    role = \"yield\"\n    asset = asset.tok_{i:03}\n  }}"
            );
            let _ = writeln!(
                hcl,
                "  leg \"dst_{i:03}\" {{\n    role = \"reserve\"\n    asset = asset.tok_{i:03}\n  }}"
            );
            let i_u64 = u64::try_from(i).map_err(|_| overflow())?;
            let rew_asset = (i + 1) % n_assets;
            legs_map.insert(
                format!("src_{i:03}"),
                LegState {
                    balance: 1_000_000,
                    undistributed_yield: 200_000 + i_u64 * 100,
                    withdrawable: 200_000 + i_u64 * 100,
                    unreserved_interest: 0,
                    horizon_return_bps: 50,
                    rewards: vec![Reward {
                        receipt: format!("rcpt_{i:03}"),
                        asset: format!("tok_{rew_asset:03}"),
                        amount: 40_000 + i_u64 * 10,
                        status: RewardStatus::Settled,
                    }],
                },
            );
            legs_map.insert(
                format!("dst_{i:03}"),
                LegState {
                    balance: 1_000_000,
                    undistributed_yield: 0,
                    withdrawable: 0,
                    unreserved_interest: 0,
                    horizon_return_bps: 300,
                    rewards: Vec::new(),
                },
            );
        }
        for i in (0..n_assets).rev() {
            for t in 0..targets_per_src {
                let dst_i = (i + t * 7 + 1) % n_assets;
                let _ = writeln!(
                    hcl,
                    "  allocate \"a_{i:03}_{t}\" {{\n    from = leg.src_{i:03}\n    to = leg.dst_{dst_i:03}\n    weight_bps = 2500\n  }}"
                );
            }
        }
        hcl.push_str("}\n");

        let snapshot = Snapshot {
            horizon_seconds: 86_400,
            fresh: true,
            seconds_since_settlement: 120,
            piggyback: false,
            conversion_fee_bps: 5,
            execution_cost: 10,
            markets,
            legs: legs_map,
            financing: None,
        };
        let body = language::parse(&hcl)?;
        let defs = language::compile(&body)?;
        let strategy = defs
            .get("large_hashed")
            .ok_or_else(|| missing("strategy", "large_hashed"))?;

        // Run twice consecutively to exercise both cold table growth and warm epoch reuse,
        // plus verify exact byte-for-byte JSON determinism against a fresh EvalScratch.
        let ev1 = evaluate(strategy, &snapshot)?;
        let ev2 = evaluate(strategy, &snapshot)?;
        let mut fresh = EvalScratch::default();
        let ev_fresh = evaluate_with_scratch(strategy, &snapshot, &mut fresh)?;

        assert_eq!(ev1.decision, Decision::Allocate);
        assert!(ev1.conversions.len() >= COUNTING_SORT_MIN_BATCHES);
        // Verify strictly increasing canonical (from_asset, to_asset) conversion ordering.
        for pair in ev1.conversions.windows(2) {
            if let [prev, next] = pair {
                assert!(
                    (prev.from_asset, prev.to_asset) < (next.from_asset, next.to_asset),
                    "conversions must be strictly sorted by (from_asset, to_asset)"
                );
            }
        }
        // Verify exact conservation of input/output per conversion batch.
        for conv in &ev1.conversions {
            let sum_in: u64 = conv.fills.iter().map(|f| f.input).sum();
            let sum_out: u64 = conv.fills.iter().map(|f| f.output).sum();
            assert_eq!(sum_in, conv.input);
            assert_eq!(sum_out + conv.unallocated_output, conv.output);
        }
        let j1 = serde_json::to_string(&ev1)?;
        let j2 = serde_json::to_string(&ev2)?;
        let j_fresh = serde_json::to_string(&ev_fresh)?;
        assert_eq!(j1, j2);
        assert_eq!(j1, j_fresh);

        // Verify epoch wrap-around (`u32::MAX -> 0`) resets tables cleanly without stale hits.
        fresh.batch_epoch = u32::MAX;
        fresh.leg_name_epoch = u32::MAX;
        let ev_wrap = evaluate_with_scratch(strategy, &snapshot, &mut fresh)?;
        assert_eq!(serde_json::to_string(&ev_wrap)?, j_fresh);
        Ok(())
    }
}

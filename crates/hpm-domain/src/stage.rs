//! Three-stage execution lattice, closed availability model, order-independent availability
//! provenance unions, effect bitset, and monotonic `Known<T>` observations.
//!
//! Guarantees `Known::and_then` monotonically preserves `Known::Stale` without silently promoting
//! stale observations into `Known::Known`.

use core::cmp::Ordering;
use core::marker::PhantomData;

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use crate::canonical::CanonicalWriter;
use crate::chain::{BlockRef, UnixMs};
use crate::ids::{AssetId, BatchId, BoundaryId, SnapshotId};

/// Compile / offchain / onchain stage lattice: `Const < Snapshot < Transaction`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 3-stage compiler execution lattice"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Compile/transpile-time pure constant (zero network calls).
    Const,
    /// Offchain read pinned to a specific `(Chain, BlockHash)` snapshot via eRPC.
    Snapshot,
    /// Onchain runtime execution value produced inside a transaction or after receipt.
    Transaction,
}

impl Stage {
    /// Lattice join `self ⊔ other = max(self, other)`.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Transaction, _) | (_, Self::Transaction) => Self::Transaction,
            (Self::Snapshot, _) | (_, Self::Snapshot) => Self::Snapshot,
            (Self::Const, Self::Const) => Self::Const,
        }
    }
}

/// Closed availability epoch tracking exactly WHEN and WHERE a value becomes observable.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed availability ontology preventing illegal cross-batch or in-tx log reads"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Availability {
    /// Known statically at compile time.
    Const,
    /// Observed offchain at a specific pinned `SnapshotId`.
    Snapshot(SnapshotId),
    /// Direct EVM return data produced inside atomic batch `BatchId`; consumable ONLY inside
    /// the same `BatchId` on a runtime-wiring backend (Weiroll / Makina).
    InTx(BatchId),
    /// Observable ONLY after an onchain transaction receipt or cross-chain bridge settlement
    /// boundary (e.g. EVM event logs, balance deltas, bridge arrivals).
    AfterReceipt(BoundaryId),
}

impl Availability {
    /// Projects this availability epoch down to its coarse [`Stage`].
    #[must_use]
    pub const fn stage(self) -> Stage {
        match self {
            Self::Const => Stage::Const,
            Self::Snapshot(_) => Stage::Snapshot,
            Self::InTx(_) | Self::AfterReceipt(_) => Stage::Transaction,
        }
    }

    /// Lifts a single [`Availability`] value into an order-independent [`AvailabilityProvenance`]
    /// retaining its snapshot, batch, or receipt boundary provenance.
    #[must_use]
    pub fn into_provenance(self) -> AvailabilityProvenance {
        AvailabilityProvenance::from_availability(self)
    }

    /// Commutatively joins two [`Availability`] values into a canonical [`AvailabilityProvenance`]
    /// retaining the sorted, deduplicated union of all required [`SnapshotId`]s and
    /// [`BoundaryId`]s (`join_provenance(a, b) == join_provenance(b, a)`).
    ///
    /// # Errors
    ///
    /// Returns [`AvailabilityJoinError::ConflictingInTxBatches`] if `self` and `other` are
    /// `InTx` values from two distinct atomic batches.
    pub fn join_provenance(
        self,
        other: Self,
    ) -> Result<AvailabilityProvenance, AvailabilityJoinError> {
        let lhs = AvailabilityProvenance::from_availability(self);
        let rhs = AvailabilityProvenance::from_availability(other);
        lhs.join(&rhs)
    }
}

/// Error returned when joining two [`AvailabilityProvenance`] values with incompatible atomic
/// `InTx` batch bindings (`E4007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum AvailabilityJoinError {
    /// Attempted to combine `InTx` runtime values from two distinct atomic batches.
    #[error("cannot combine InTx values from distinct atomic batches {first:?} and {second:?}")]
    ConflictingInTxBatches {
        /// Smaller conflicting batch ID (canonical order).
        first: BatchId,
        /// Larger conflicting batch ID (canonical order).
        second: BatchId,
    },
}

/// Order-independent provenance set retaining required [`SnapshotId`]s and [`BoundaryId`]s (`FC-07`).
///
/// Retains the sorted, deduplicated union of all required offchain snapshots, optional atomic
/// [`BatchId`] binding, and receipt/bridge boundaries across SSA joins.
///
/// Guarantees commutativity, associativity, and idempotence:
/// - `a.join(&b) == b.join(&a)`
/// - `a.join(&b)?.join(&c) == a.join(&b.join(&c)?)`
/// - `a.join(&a) == Ok(a.normalized())`
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AvailabilityProvenance {
    /// Sorted, deduplicated required offchain snapshot IDs.
    #[serde(default)]
    pub snapshot_ids: Vec<SnapshotId>,
    /// Optional atomic in-transaction batch binding (`Some` iff bound to an `InTx` return slot).
    #[serde(default)]
    pub in_tx_batch: Option<BatchId>,
    /// Sorted, deduplicated required receipt / cross-chain bridge boundary IDs.
    #[serde(default)]
    pub boundary_ids: Vec<BoundaryId>,
}

impl AvailabilityProvenance {
    /// Empty compile-time constant provenance.
    #[must_use]
    pub const fn const_empty() -> Self {
        Self {
            snapshot_ids: Vec::new(),
            in_tx_batch: None,
            boundary_ids: Vec::new(),
        }
    }

    /// Constructs provenance for a single [`Availability`] epoch.
    #[must_use]
    pub fn from_availability(avail: Availability) -> Self {
        match avail {
            Availability::Const => Self::const_empty(),
            Availability::Snapshot(id) => Self::snapshot(id),
            Availability::InTx(batch) => Self::in_tx(batch),
            Availability::AfterReceipt(boundary) => Self::after_receipt(boundary),
        }
    }

    /// Constructs provenance pinned to a single offchain [`SnapshotId`].
    #[must_use]
    pub fn snapshot(id: SnapshotId) -> Self {
        Self {
            snapshot_ids: vec![id],
            in_tx_batch: None,
            boundary_ids: Vec::new(),
        }
    }

    /// Constructs provenance bound to a single atomic [`BatchId`].
    #[must_use]
    pub const fn in_tx(batch: BatchId) -> Self {
        Self {
            snapshot_ids: Vec::new(),
            in_tx_batch: Some(batch),
            boundary_ids: Vec::new(),
        }
    }

    /// Constructs provenance gated behind a single [`BoundaryId`].
    #[must_use]
    pub fn after_receipt(boundary: BoundaryId) -> Self {
        Self {
            snapshot_ids: Vec::new(),
            in_tx_batch: None,
            boundary_ids: vec![boundary],
        }
    }

    /// Sorts and deduplicates `snapshot_ids` and `boundary_ids` in place so provenance comparisons
    /// and canonical hashes are strictly order-independent.
    pub fn normalize(&mut self) {
        self.snapshot_ids.sort_unstable();
        self.snapshot_ids.dedup();
        self.boundary_ids.sort_unstable();
        self.boundary_ids.dedup();
    }

    /// Returns a canonically normalized copy of `self`.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let mut copy = self.clone();
        copy.normalize();
        copy
    }

    /// Adds a required [`BoundaryId`], maintaining canonical sorted-deduplicated order.
    #[must_use]
    pub fn with_boundary(mut self, boundary: BoundaryId) -> Self {
        insert_sorted_unique(&mut self.boundary_ids, boundary);
        self
    }

    /// Adds a required [`SnapshotId`], maintaining canonical sorted-deduplicated order.
    #[must_use]
    pub fn with_snapshot(mut self, snapshot: SnapshotId) -> Self {
        insert_sorted_unique(&mut self.snapshot_ids, snapshot);
        self
    }

    /// Borrows all required receipt/async boundary IDs.
    #[must_use]
    pub fn required_boundaries(&self) -> &[BoundaryId] {
        &self.boundary_ids
    }

    /// Borrows all required pinned snapshot IDs.
    #[must_use]
    pub fn required_snapshots(&self) -> &[SnapshotId] {
        &self.snapshot_ids
    }

    /// Returns `true` iff this provenance requires at least one post-receipt/async boundary.
    #[must_use]
    pub const fn has_boundaries(&self) -> bool {
        !self.boundary_ids.is_empty()
    }

    /// Returns `true` iff this provenance requires at least one pinned offchain snapshot.
    #[must_use]
    pub const fn has_snapshots(&self) -> bool {
        !self.snapshot_ids.is_empty()
    }

    /// Projects this provenance set down to its coarse [`Stage`].
    #[must_use]
    pub const fn stage(&self) -> Stage {
        if !self.boundary_ids.is_empty() || self.in_tx_batch.is_some() {
            Stage::Transaction
        } else if !self.snapshot_ids.is_empty() {
            Stage::Snapshot
        } else {
            Stage::Const
        }
    }

    /// Projects this provenance set deterministically to its canonical primary [`Availability`]
    /// tag (using the minimum sorted ID when multiple boundaries or snapshots are present, so
    /// `a.join(&b).primary_availability() == b.join(&a).primary_availability()`).
    #[must_use]
    pub fn primary_availability(&self) -> Availability {
        if let Some(&min_boundary) = self.boundary_ids.iter().min() {
            Availability::AfterReceipt(min_boundary)
        } else if let Some(batch) = self.in_tx_batch {
            Availability::InTx(batch)
        } else if let Some(&min_snapshot) = self.snapshot_ids.iter().min() {
            Availability::Snapshot(min_snapshot)
        } else {
            Availability::Const
        }
    }

    /// Commutative, order-independent lattice join retaining the sorted, deduplicated union of
    /// all required [`SnapshotId`]s and [`BoundaryId`]s from both operands.
    ///
    /// # Errors
    ///
    /// Returns [`AvailabilityJoinError::ConflictingInTxBatches`] if both operands carry distinct
    /// `in_tx_batch` bindings.
    pub fn join(&self, other: &Self) -> Result<Self, AvailabilityJoinError> {
        let in_tx_batch = match (self.in_tx_batch, other.in_tx_batch) {
            (Some(b1), Some(b2)) if b1 != b2 => {
                let (first, second) = if b1 <= b2 { (b1, b2) } else { (b2, b1) };
                return Err(AvailabilityJoinError::ConflictingInTxBatches { first, second });
            }
            (Some(b), _) | (_, Some(b)) => Some(b),
            (None, None) => None,
        };

        Ok(Self {
            snapshot_ids: merge_sorted_unique(&self.snapshot_ids, &other.snapshot_ids),
            in_tx_batch,
            boundary_ids: merge_sorted_unique(&self.boundary_ids, &other.boundary_ids),
        })
    }

    /// Merges `other` into `self` in place without mutating `self` on error.
    ///
    /// # Errors
    ///
    /// Returns [`AvailabilityJoinError::ConflictingInTxBatches`] on conflicting `InTx` batches.
    pub fn merge_from(&mut self, other: &Self) -> Result<(), AvailabilityJoinError> {
        let in_tx_batch = match (self.in_tx_batch, other.in_tx_batch) {
            (Some(b1), Some(b2)) if b1 != b2 => {
                let (first, second) = if b1 <= b2 { (b1, b2) } else { (b2, b1) };
                return Err(AvailabilityJoinError::ConflictingInTxBatches { first, second });
            }
            (Some(b), _) | (_, Some(b)) => Some(b),
            (None, None) => None,
        };

        self.in_tx_batch = in_tx_batch;
        merge_from_sorted_unique(&mut self.snapshot_ids, &other.snapshot_ids);
        merge_from_sorted_unique(&mut self.boundary_ids, &other.boundary_ids);
        Ok(())
    }

    /// Writes the normalized, order-independent canonical encoding of this provenance set into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        if SnapshotId::is_strictly_sorted(&self.snapshot_ids) {
            w.write_u32(u32::try_from(self.snapshot_ids.len()).unwrap_or(u32::MAX));
            for &sid in &self.snapshot_ids {
                w.write_b256(sid.0);
            }
        } else {
            let sorted = copy_sorted_unique(&self.snapshot_ids);
            w.write_u32(u32::try_from(sorted.len()).unwrap_or(u32::MAX));
            for &sid in &sorted {
                w.write_b256(sid.0);
            }
        }
        match self.in_tx_batch {
            None => {
                w.write_u8(0);
            }
            Some(batch) => {
                w.write_u8(1).write_u32(batch.0);
            }
        }
        if BoundaryId::is_strictly_sorted(&self.boundary_ids) {
            w.write_u32(u32::try_from(self.boundary_ids.len()).unwrap_or(u32::MAX));
            for &bid in &self.boundary_ids {
                w.write_u32(bid.0);
            }
        } else {
            let sorted = copy_sorted_unique(&self.boundary_ids);
            w.write_u32(u32::try_from(sorted.len()).unwrap_or(u32::MAX));
            for &bid in &sorted {
                w.write_u32(bid.0);
            }
        }
    }
}

#[inline]
const fn snap_head(s: &SnapshotId) -> u64 {
    let &[b0, b1, b2, b3, b4, b5, b6, b7, ..] = &s.0.0;
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

#[inline]
const fn snap_u128s(s: &SnapshotId) -> (u128, u128) {
    let &[
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
        b20,
        b21,
        b22,
        b23,
        b24,
        b25,
        b26,
        b27,
        b28,
        b29,
        b30,
        b31,
    ] = &s.0.0;
    let hi = u128::from_be_bytes([
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
    ]);
    let lo = u128::from_be_bytes([
        b16, b17, b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
    ]);
    (hi, lo)
}

#[inline]
const fn snap_lt(a: &SnapshotId, b: &SnapshotId) -> bool {
    let ah = snap_head(a);
    let bh = snap_head(b);
    if ah != bh {
        return ah < bh;
    }
    let (a_hi, a_lo) = snap_u128s(a);
    let (b_hi, b_lo) = snap_u128s(b);
    a_hi < b_hi || (a_hi == b_hi && a_lo < b_lo)
}

#[inline(never)]
fn check_snapshot_chunk_full(prev: &SnapshotId, chunk: &[SnapshotId; 8]) -> bool {
    let (mut p_hi, mut p_lo) = snap_u128s(prev);
    for s in chunk {
        let (s_hi, s_lo) = snap_u128s(s);
        if p_hi > s_hi || (p_hi == s_hi && p_lo >= s_lo) {
            return false;
        }
        p_hi = s_hi;
        p_lo = s_lo;
    }
    true
}

trait ProvenanceKey: Copy + Ord {
    fn is_strictly_sorted(items: &[Self]) -> bool;
}

impl ProvenanceKey for BoundaryId {
    #[inline]
    fn is_strictly_sorted(items: &[Self]) -> bool {
        let Some((&first, rest)) = items.split_first() else {
            return true;
        };
        let mut prev = first.0;
        let (chunks, tail) = rest.as_chunks::<16>();
        for &[
            c0,
            c1,
            c2,
            c3,
            c4,
            c5,
            c6,
            c7,
            c8,
            c9,
            c10,
            c11,
            c12,
            c13,
            c14,
            c15,
        ] in chunks
        {
            let ok = u8::from(prev < c0.0)
                & u8::from(c0.0 < c1.0)
                & u8::from(c1.0 < c2.0)
                & u8::from(c2.0 < c3.0)
                & u8::from(c3.0 < c4.0)
                & u8::from(c4.0 < c5.0)
                & u8::from(c5.0 < c6.0)
                & u8::from(c6.0 < c7.0)
                & u8::from(c7.0 < c8.0)
                & u8::from(c8.0 < c9.0)
                & u8::from(c9.0 < c10.0)
                & u8::from(c10.0 < c11.0)
                & u8::from(c11.0 < c12.0)
                & u8::from(c12.0 < c13.0)
                & u8::from(c13.0 < c14.0)
                & u8::from(c14.0 < c15.0);
            if ok == 0 {
                return false;
            }
            prev = c15.0;
        }
        for &item in tail {
            if prev >= item.0 {
                return false;
            }
            prev = item.0;
        }
        true
    }
}

impl ProvenanceKey for SnapshotId {
    #[inline]
    fn is_strictly_sorted(items: &[Self]) -> bool {
        let Some((first, rest)) = items.split_first() else {
            return true;
        };
        let mut prev = first;
        let mut prev_h = snap_head(first);
        let (chunks, tail) = rest.as_chunks::<8>();
        for chunk in chunks {
            let [s0, s1, s2, s3, s4, s5, s6, s7] = chunk;
            let h0 = snap_head(s0);
            let h1 = snap_head(s1);
            let h2 = snap_head(s2);
            let h3 = snap_head(s3);
            let h4 = snap_head(s4);
            let h5 = snap_head(s5);
            let h6 = snap_head(s6);
            let h7 = snap_head(s7);
            let fast_ok = u8::from(prev_h < h0)
                & u8::from(h0 < h1)
                & u8::from(h1 < h2)
                & u8::from(h2 < h3)
                & u8::from(h3 < h4)
                & u8::from(h4 < h5)
                & u8::from(h5 < h6)
                & u8::from(h6 < h7);
            if fast_ok == 0 && !check_snapshot_chunk_full(prev, chunk) {
                return false;
            }
            prev = s7;
            prev_h = h7;
        }
        for s in tail {
            let h = snap_head(s);
            if prev_h > h || (prev_h == h && !snap_lt(prev, s)) {
                return false;
            }
            prev = s;
            prev_h = h;
        }
        true
    }
}

#[cfg(test)]
fn is_strictly_sorted<T: ProvenanceKey>(items: &[T]) -> bool {
    T::is_strictly_sorted(items)
}

#[cold]
#[inline(never)]
fn sort_and_dedup_cold<T: Ord>(items: &mut Vec<T>) {
    items.sort_unstable();
    items.dedup();
}

#[cold]
#[inline(never)]
fn merge_from_unsorted_cold<T: Copy + Ord>(dst: &mut Vec<T>, src: &[T]) {
    dst.extend_from_slice(src);
    dst.sort_unstable();
    dst.dedup();
}

#[inline]
fn insert_sorted_unique<T: ProvenanceKey>(items: &mut Vec<T>, value: T) {
    if !T::is_strictly_sorted(items) {
        items.push(value);
        sort_and_dedup_cold(items);
        return;
    }
    match items.last() {
        None => items.push(value),
        Some(last) => match value.cmp(last) {
            Ordering::Greater => items.push(value),
            Ordering::Equal => {}
            Ordering::Less => {
                if let Err(pos) = items.binary_search(&value) {
                    items.insert(pos, value);
                }
            }
        },
    }
}

#[inline]
fn merge_from_sorted_unique<T: ProvenanceKey>(dst: &mut Vec<T>, src: &[T]) {
    if src.is_empty() {
        if !T::is_strictly_sorted(dst) {
            sort_and_dedup_cold(dst);
        }
        return;
    }
    if dst.is_empty() {
        dst.extend_from_slice(src);
        if !T::is_strictly_sorted(dst) {
            sort_and_dedup_cold(dst);
        }
        return;
    }
    if let [x] = *src {
        insert_sorted_unique(dst, x);
        return;
    }
    if !T::is_strictly_sorted(dst) || !T::is_strictly_sorted(src) {
        merge_from_unsorted_cold(dst, src);
        return;
    }
    let (Some(dst_last), Some(&src_first)) = (dst.last(), src.first()) else {
        return;
    };
    if *dst_last < src_first {
        dst.extend_from_slice(src);
        return;
    }
    merge_from_sorted_overlap(dst, src, src_first);
}

#[inline]
fn merge_from_sorted_overlap<T: ProvenanceKey>(dst: &mut Vec<T>, src: &[T], src_first: T) {
    let start = dst.partition_point(|d| *d < src_first);
    let Some(dst_tail) = dst.get(start..) else {
        return;
    };
    let mut extra: usize = 0;
    let mut d_rem = dst_tail;
    let mut s_rem = src;
    while let (Some((dv, d_next)), Some((sv, s_next))) = (d_rem.split_first(), s_rem.split_first())
    {
        match dv.cmp(sv) {
            Ordering::Less => d_rem = d_next,
            Ordering::Greater => {
                extra = extra.saturating_add(1);
                s_rem = s_next;
            }
            Ordering::Equal => {
                d_rem = d_next;
                s_rem = s_next;
            }
        }
    }
    extra = extra.saturating_add(s_rem.len());
    if extra == 0 {
        return;
    }
    let old_len = dst.len();
    let new_len = old_len.saturating_add(extra);
    if new_len > dst.capacity() {
        // Growth required: merge once directly into a geometrically-sized buffer.
        let cap = new_len.checked_next_power_of_two().unwrap_or(new_len);
        let mut merged = Vec::with_capacity(cap);
        if let Some(prefix) = dst.get(..start) {
            merged.extend_from_slice(prefix);
        }
        let mut l = dst.get(start..).unwrap_or(&[]);
        let mut r = src;
        while let (Some((lv, l_rest)), Some((rv, r_rest))) = (l.split_first(), r.split_first()) {
            match lv.cmp(rv) {
                Ordering::Less => {
                    merged.push(*lv);
                    l = l_rest;
                }
                Ordering::Greater => {
                    merged.push(*rv);
                    r = r_rest;
                }
                Ordering::Equal => {
                    merged.push(*lv);
                    l = l_rest;
                    r = r_rest;
                }
            }
        }
        merged.extend_from_slice(l);
        merged.extend_from_slice(r);
        *dst = merged;
        return;
    }
    // Spare capacity suffices: merge in place backward with zero allocations.
    dst.resize(new_len, src_first);
    let mut d = old_len;
    let mut w = new_len;
    let mut s_back = src;
    while w > d
        && let Some((&sv, s_prev)) = s_back.split_last()
    {
        if d > start {
            let run = dst.get(start..d).map_or(0, |slice| {
                slice.iter().rev().take_while(|x| **x > sv).count()
            });
            if run > 0 {
                let split = d.saturating_sub(run);
                let dst_start = w.saturating_sub(run);
                dst.copy_within(split..d, dst_start);
                d = split;
                w = dst_start;
            }
            if d > start
                && let Some(d_prev) = d.checked_sub(1)
                && dst.get(d_prev) == Some(&sv)
            {
                d = d_prev;
            }
            if let Some(w_prev) = w.checked_sub(1) {
                w = w_prev;
                if let Some(slot) = dst.get_mut(w) {
                    *slot = sv;
                }
            }
            s_back = s_prev;
        } else {
            if let Some(dst_prefix) = dst.get_mut(start..start.saturating_add(s_back.len())) {
                dst_prefix.copy_from_slice(s_back);
            }
            break;
        }
    }
}

fn copy_sorted_unique<T: ProvenanceKey>(items: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(items.len());
    out.extend_from_slice(items);
    if !T::is_strictly_sorted(&out) {
        sort_and_dedup_cold(&mut out);
    }
    out
}

#[cold]
#[inline(never)]
fn merge_unsorted_fallback<T: Copy + Ord>(mut out: Vec<T>, rem_l: &[T], rem_r: &[T]) -> Vec<T> {
    out.extend_from_slice(rem_l);
    out.extend_from_slice(rem_r);
    out.sort_unstable();
    out.dedup();
    out
}

#[inline]
fn merge_sorted_unique<T: ProvenanceKey>(lhs: &[T], rhs: &[T]) -> Vec<T> {
    if lhs.is_empty() {
        return if rhs.is_empty() {
            Vec::new()
        } else {
            copy_sorted_unique(rhs)
        };
    }
    if rhs.is_empty() {
        return copy_sorted_unique(lhs);
    }
    if let ([a], [b]) = (lhs, rhs) {
        return match a.cmp(b) {
            Ordering::Equal => vec![*a],
            Ordering::Less => vec![*a, *b],
            Ordering::Greater => vec![*b, *a],
        };
    }
    if let (Some(l_last), Some(r_first)) = (lhs.last(), rhs.first())
        && l_last < r_first
        && T::is_strictly_sorted(lhs)
        && T::is_strictly_sorted(rhs)
    {
        let mut out = Vec::with_capacity(lhs.len().saturating_add(rhs.len()));
        out.extend_from_slice(lhs);
        out.extend_from_slice(rhs);
        return out;
    }
    if let (Some(r_last), Some(l_first)) = (rhs.last(), lhs.first())
        && r_last < l_first
        && T::is_strictly_sorted(lhs)
        && T::is_strictly_sorted(rhs)
    {
        let mut out = Vec::with_capacity(lhs.len().saturating_add(rhs.len()));
        out.extend_from_slice(rhs);
        out.extend_from_slice(lhs);
        return out;
    }
    let mut out = Vec::with_capacity(lhs.len().saturating_add(rhs.len()));
    let mut l = lhs;
    let mut r = rhs;
    let mut prev: Option<T> = None;
    while let (Some((&lv, l_rest)), Some((&rv, r_rest))) = (l.split_first(), r.split_first()) {
        let next = match lv.cmp(&rv) {
            Ordering::Less => {
                l = l_rest;
                lv
            }
            Ordering::Greater => {
                r = r_rest;
                rv
            }
            Ordering::Equal => {
                l = l_rest;
                r = r_rest;
                lv
            }
        };
        if let Some(last) = prev
            && next <= last
        {
            out.push(next);
            return merge_unsorted_fallback(out, l, r);
        }
        out.push(next);
        prev = Some(next);
    }
    let tail = if l.is_empty() { r } else { l };
    let mut rem = tail;
    while let Some((&item, rest)) = rem.split_first() {
        if let Some(last) = prev
            && item <= last
        {
            return merge_unsorted_fallback(out, rem, &[]);
        }
        out.push(item);
        prev = Some(item);
        rem = rest;
    }
    out
}

impl From<Availability> for AvailabilityProvenance {
    fn from(avail: Availability) -> Self {
        Self::from_availability(avail)
    }
}

/// Compile-time constant wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Const<T>(pub T);

/// Offchain snapshot observation pinned to a specific `(SnapshotId, BlockRef, UnixMs)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Snapshot<T> {
    /// Observed offchain value.
    pub value: T,
    /// Content-addressed snapshot identifier.
    pub snapshot_id: SnapshotId,
    /// Pinned EVM block reference.
    pub block: BlockRef,
    /// Observation wall-clock timestamp in Unix milliseconds.
    pub observed_at: UnixMs,
}

/// Symbolic provenance binding for an onchain or post-receipt runtime output.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed symbolic runtime-binding ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "binding_kind", rename_all = "snake_case")]
pub enum RuntimeBinding {
    /// Direct EVM call return slot within atomic batch `batch`.
    InTxCallOutput {
        /// Owning atomic batch ID.
        batch: BatchId,
        /// Producing IR node index.
        node: u32,
        /// Zero-based output tuple slot.
        output_index: u16,
    },
    /// EVM log topic/data argument available strictly after transaction receipt.
    AfterReceiptEventArg {
        /// Settled receipt/async boundary ID.
        boundary: BoundaryId,
        /// Emitting IR node index.
        node: u32,
        /// Event signature topic0 (`keccak256`).
        event_sig: B256,
        /// Zero-based argument index within the event.
        arg_index: u16,
    },
    /// Destination-chain delivered bridge amount verified strictly via RPC receipt evidence.
    AfterReceiptBridgeDelivery {
        /// Settled cross-chain boundary ID.
        boundary: BoundaryId,
        /// Destination-chain delivered asset.
        asset: AssetId,
    },
}

/// Symbolic in-transaction return value.
///
/// Structurally carries NO `T` value field (`PhantomData<fn() -> T>`), making it impossible to
/// inject an unexecuted or simulated onchain value into compile-time static arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InTx<T> {
    /// Owning atomic batch ID.
    pub batch_id: BatchId,
    /// Symbolic return-slot binding.
    pub binding: RuntimeBinding,
    _marker: PhantomData<fn() -> T>,
}

impl<T> InTx<T> {
    /// Constructs a symbolic in-transaction handle.
    #[must_use]
    pub const fn new(batch_id: BatchId, binding: RuntimeBinding) -> Self {
        Self {
            batch_id,
            binding,
            _marker: PhantomData,
        }
    }
}

/// Symbolic post-receipt / post-bridge value.
///
/// Structurally carries NO `T` value field (`PhantomData<fn() -> T>`), preventing premature
/// consumption inside an atomic batch prior to onchain receipt finality.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AfterReceipt<T> {
    /// Settled receipt or async bridge boundary ID.
    pub boundary_id: BoundaryId,
    /// Symbolic receipt/delivery binding.
    pub binding: RuntimeBinding,
    _marker: PhantomData<fn() -> T>,
}

impl<T> AfterReceipt<T> {
    /// Constructs a symbolic post-receipt handle.
    #[must_use]
    pub const fn new(boundary_id: BoundaryId, binding: RuntimeBinding) -> Self {
        Self {
            boundary_id,
            binding,
            _marker: PhantomData,
        }
    }
}

/// Closed 8-bit effect bitset (`SPEC-01 §5.1`).
///
/// Deliberately contains NO file-write, shell-exec, or arbitrary-HTTP effect bit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EffectSet(u8);

impl EffectSet {
    /// Empty effect set.
    pub const EMPTY: Self = Self(0);
    /// Bit 0: compile-time or deterministic pure math.
    pub const PURE: u8 = 1 << 0;
    /// Bit 1: eRPC view call / storage read at pinned `BlockRef`.
    pub const CHAIN_READ: u8 = 1 << 1;
    /// Bit 2: eRPC batched pool-state refresh.
    pub const POOL_INDEX_REFRESH: u8 = 1 << 2;
    /// Bit 3: local convex multi-hop swap optimization.
    pub const CONVEX_ROUTE_SOLVE: u8 = 1 << 3;
    /// Bit 4: opt-in CLI external swap quote (always locally REVM-simulated).
    pub const EXTERNAL_QUOTE: u8 = 1 << 4;
    /// Bit 5: cross-chain bridge route/fee quote.
    pub const BRIDGE_QUOTE: u8 = 1 << 5;
    /// Bit 6: state-mutating EVM call.
    pub const ONCHAIN_WRITE: u8 = 1 << 6;
    /// Bit 7: pre/post invariant assertion.
    pub const ASSERT: u8 = 1 << 7;

    /// Constructs an [`EffectSet`] from raw bitflags.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }

    /// Bitwise union of two effect sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Reason why a value is [`Known::Unknown`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UnknownReason {
    /// Input parameter has not been bound yet.
    UnboundInput,
    /// Value has not been observed yet at this compilation stage.
    NotYetObserved,
    /// Oracle or protocol did not publish a value for this asset.
    MissingOraclePrice,
}

/// Reason why a value is [`Known::Unsupported`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UnsupportedReason {
    /// Protocol or contract archetype does not expose this observation.
    ProtocolUnsupported,
    /// Chain hardfork does not support the requested operation.
    ChainUnsupported,
}

/// Reason why a value is [`Known::Unavailable`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UnavailableReason {
    /// eRPC endpoint timed out or returned a transport failure.
    RpcTimeout,
    /// Archive state for the requested historical block is unavailable.
    ArchiveUnavailable,
    /// Onchain view call reverted.
    ViewCallReverted,
    /// Missing state witness in offline simulation mode.
    MissingWitness,
    /// Dynamic target failed its inclusion-time code pin (`E6101`).
    CodePin,
}

/// Error returned when [`Known::accept_stale`] refuses to promote an observation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StaleRejectError {
    /// Observation exceeded the policy maximum staleness age in blocks.
    #[error("stale observation is {older_than_blocks} blocks old (max allowed: {max_age_blocks})")]
    TooStale {
        /// Observed staleness in blocks.
        older_than_blocks: u64,
        /// Maximum permitted staleness in blocks.
        max_age_blocks: u64,
    },
    /// Observation is [`Known::Unknown`].
    #[error("observation is unknown: {0:?}")]
    Unknown(UnknownReason),
    /// Observation is [`Known::Unsupported`].
    #[error("observation is unsupported: {0:?}")]
    Unsupported(UnsupportedReason),
    /// Observation is [`Known::Unavailable`].
    #[error("observation is unavailable: {0:?}")]
    Unavailable(UnavailableReason),
}

/// Observation state preventing silent zero fallbacks.
///
/// Deliberately implements NEITHER `Default` NOR `unwrap_or_zero()`.
/// Both [`Self::map`] and [`Self::and_then`] **monotonically preserve [`Self::Stale`]** —
/// [`Self::accept_stale`] is the sole explicit policy-checked way to extract a stale value.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed observation-state ontology preventing silent zero fallbacks"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", content = "payload", rename_all = "snake_case")]
pub enum Known<T> {
    /// Fresh verified observation within freshness bounds.
    Known(T),
    /// Observation exists but is older than the target snapshot by `older_than_blocks`.
    Stale {
        /// Observed value.
        value: T,
        /// Timestamp when the value was observed.
        observed_at: UnixMs,
        /// Age in blocks behind the pinned snapshot.
        older_than_blocks: u64,
    },
    /// Value is unknown (e.g., unbound parameter or missing oracle).
    Unknown(UnknownReason),
    /// Value is structurally unsupported by the protocol or chain.
    Unsupported(UnsupportedReason),
    /// Observation failed due to transient or permanent runtime unavailability.
    Unavailable(UnavailableReason),
}

impl<T> Known<T> {
    /// Transforms the inner value while preserving freshness / staleness / error state
    /// monotonically.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Known<U> {
        match self {
            Self::Known(v) => Known::Known(f(v)),
            Self::Stale {
                value,
                observed_at,
                older_than_blocks,
            } => Known::Stale {
                value: f(value),
                observed_at,
                older_than_blocks,
            },
            Self::Unknown(r) => Known::Unknown(r),
            Self::Unsupported(r) => Known::Unsupported(r),
            Self::Unavailable(r) => Known::Unavailable(r),
        }
    }

    /// Monadic composition that **monotonically preserves `Stale`**.
    ///
    /// - `Known(v)` delegates directly to `f(v)`.
    /// - `Stale { value, observed_at, older_than_blocks }`:
    ///   - If `f(value)` returns `Known(u)`, the result remains `Stale { value: u, observed_at, older_than_blocks }`.
    ///   - If `f(value)` returns `Stale { value: u, observed_at: t2, older_than_blocks: age2 }`,
    ///     the result retains the worst staleness (`min(observed_at, t2)` and `max(age1, age2)`).
    ///   - If `f(value)` returns `Unknown` / `Unsupported` / `Unavailable`, that failure propagates.
    pub fn and_then<U>(self, f: impl FnOnce(T) -> Known<U>) -> Known<U> {
        match self {
            Self::Known(v) => f(v),
            Self::Stale {
                value,
                observed_at,
                older_than_blocks,
            } => match f(value) {
                Known::Known(u) => Known::Stale {
                    value: u,
                    observed_at,
                    older_than_blocks,
                },
                Known::Stale {
                    value: u,
                    observed_at: other_at,
                    older_than_blocks: other_age,
                } => Known::Stale {
                    value: u,
                    observed_at: UnixMs(observed_at.0.min(other_at.0)),
                    older_than_blocks: older_than_blocks.max(other_age),
                },
                Known::Unknown(r) => Known::Unknown(r),
                Known::Unsupported(r) => Known::Unsupported(r),
                Known::Unavailable(r) => Known::Unavailable(r),
            },
            Self::Unknown(r) => Known::Unknown(r),
            Self::Unsupported(r) => Known::Unsupported(r),
            Self::Unavailable(r) => Known::Unavailable(r),
        }
    }

    /// Explicit policy gate: extracts `T` if [`Known::Known`], or if [`Known::Stale`] with
    /// `older_than_blocks <= max_age_blocks`.
    ///
    /// # Errors
    ///
    /// Returns [`StaleRejectError`] if the observation exceeds `max_age_blocks` or is not present.
    pub fn accept_stale(self, max_age_blocks: u64) -> Result<T, StaleRejectError> {
        match self {
            Self::Known(v) => Ok(v),
            Self::Stale {
                value,
                older_than_blocks,
                ..
            } => {
                if older_than_blocks <= max_age_blocks {
                    Ok(value)
                } else {
                    Err(StaleRejectError::TooStale {
                        older_than_blocks,
                        max_age_blocks,
                    })
                }
            }
            Self::Unknown(r) => Err(StaleRejectError::Unknown(r)),
            Self::Unsupported(r) => Err(StaleRejectError::Unsupported(r)),
            Self::Unavailable(r) => Err(StaleRejectError::Unavailable(r)),
        }
    }

    /// Borrows the fresh value ONLY if strictly [`Known::Known`] (never silently accepts `Stale`).
    #[must_use]
    pub const fn as_fresh(&self) -> Option<&T> {
        match self {
            Self::Known(v) => Some(v),
            Self::Stale { .. } | Self::Unknown(_) | Self::Unsupported(_) | Self::Unavailable(_) => {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(n: u32) -> SnapshotId {
        let mut bytes = [0u8; 32];
        if let Some(tail) = bytes.get_mut(28..32) {
            tail.copy_from_slice(&n.to_be_bytes());
        }
        SnapshotId(B256::from(bytes))
    }

    fn canonical_digest(p: &AvailabilityProvenance) -> B256 {
        let mut w = CanonicalWriter::new("test.stage.provenance");
        p.write_canonical(&mut w);
        w.finalize()
    }

    #[test]
    fn write_canonical_and_join_handle_unsorted_duplicate_deserialized_provenance() {
        let raw_lhs = format!(
            r#"{{"snapshot_ids":["{}","{}","{}"],"in_tx_batch":7,"boundary_ids":[9,3,9,1,3]}}"#,
            snap(30),
            snap(10),
            snap(30)
        );
        let raw_rhs = format!(
            r#"{{"snapshot_ids":["{}","{}"],"in_tx_batch":7,"boundary_ids":[5,1,5]}}"#,
            snap(20),
            snap(10)
        );
        let lhs: AvailabilityProvenance = serde_json::from_str(&raw_lhs).expect("lhs JSON");
        let rhs: AvailabilityProvenance = serde_json::from_str(&raw_rhs).expect("rhs JSON");

        assert_eq!(
            canonical_digest(&lhs),
            canonical_digest(&lhs.normalized()),
            "unsorted/duplicate provenance must produce identical canonical digest to normalized copy"
        );
        assert_eq!(
            canonical_digest(&rhs),
            canonical_digest(&rhs.normalized()),
            "rhs canonical digest must match normalized copy"
        );

        let joined_ab = lhs.join(&rhs).expect("same batch joins cleanly");
        let joined_ba = rhs.join(&lhs).expect("join is commutative");
        assert_eq!(joined_ab, joined_ba, "join must be commutative");
        assert_eq!(
            joined_ab.snapshot_ids,
            vec![snap(10), snap(20), snap(30)],
            "joined snapshots must be strictly sorted & deduplicated"
        );
        assert_eq!(
            joined_ab.boundary_ids,
            vec![BoundaryId(1), BoundaryId(3), BoundaryId(5), BoundaryId(9)],
            "joined boundaries must be strictly sorted & deduplicated"
        );

        // Partial unsorted: sorted snapshots with unsorted boundaries and vice versa.
        let half_unsorted = AvailabilityProvenance {
            snapshot_ids: vec![snap(1), snap(2)],
            in_tx_batch: None,
            boundary_ids: vec![BoundaryId(4), BoundaryId(2), BoundaryId(4)],
        };
        assert_eq!(
            canonical_digest(&half_unsorted),
            canonical_digest(&half_unsorted.normalized()),
            "partially unsorted provenance must match normalized digest"
        );

        // Disorder appearing only in the trailing tail after the shorter slice is exhausted.
        let short_sorted = AvailabilityProvenance {
            snapshot_ids: vec![snap(1)],
            in_tx_batch: None,
            boundary_ids: vec![BoundaryId(1)],
        };
        let tail_unsorted = AvailabilityProvenance {
            snapshot_ids: vec![snap(2), snap(5), snap(5), snap(3)],
            in_tx_batch: None,
            boundary_ids: vec![BoundaryId(2), BoundaryId(8), BoundaryId(4), BoundaryId(8)],
        };
        let tail_joined = short_sorted.join(&tail_unsorted).expect("tail join");
        assert_eq!(
            tail_joined.snapshot_ids,
            vec![snap(1), snap(2), snap(3), snap(5)],
            "tail disorder fallback must sort and deduplicate snapshots"
        );
        assert_eq!(
            tail_joined.boundary_ids,
            vec![BoundaryId(1), BoundaryId(2), BoundaryId(4), BoundaryId(8)],
            "tail disorder fallback must sort and deduplicate boundaries"
        );
    }

    #[test]
    fn join_covers_empty_singleton_and_64_plus_64_merges() {
        let empty = AvailabilityProvenance::const_empty();
        let single_a = AvailabilityProvenance::snapshot(snap(5)).with_boundary(BoundaryId(2));
        let single_b = AvailabilityProvenance::snapshot(snap(9)).with_boundary(BoundaryId(1));

        assert_eq!(
            empty.join(&empty),
            Ok(empty.clone()),
            "empty + empty is empty"
        );
        assert_eq!(
            empty.join(&single_a),
            Ok(single_a.clone()),
            "empty + single preserves single"
        );
        assert_eq!(
            single_a.join(&empty),
            Ok(single_a.clone()),
            "single + empty preserves single"
        );
        assert_eq!(
            single_a.join(&single_a),
            Ok(single_a.clone()),
            "singleton self-join deduplicates to 1 element"
        );
        let pair_ab = single_a.join(&single_b).expect("singleton merge");
        let pair_ba = single_b.join(&single_a).expect("singleton merge reversed");
        assert_eq!(pair_ab, pair_ba, "singleton merge is commutative");
        assert_eq!(
            pair_ab.snapshot_ids,
            vec![snap(5), snap(9)],
            "singleton snapshots ordered"
        );
        assert_eq!(
            pair_ab.boundary_ids,
            vec![BoundaryId(1), BoundaryId(2)],
            "singleton boundaries ordered"
        );

        // 64+64 interleaved merge with overlap on multiples of 6.
        let mut lhs = AvailabilityProvenance::const_empty();
        let mut rhs = AvailabilityProvenance::const_empty();
        for i in 0u32..64 {
            lhs.snapshot_ids.push(snap(i.saturating_mul(2)));
            lhs.boundary_ids.push(BoundaryId(i.saturating_mul(2)));
            let r_val = if i % 3 == 0 {
                i.saturating_mul(2)
            } else {
                i.saturating_mul(2).saturating_add(1)
            };
            rhs.snapshot_ids.push(snap(r_val));
            rhs.boundary_ids.push(BoundaryId(r_val));
        }
        let merged_ab = lhs.join(&rhs).expect("64+64 merge");
        let merged_ba = rhs.join(&lhs).expect("64+64 merge reversed");
        assert_eq!(merged_ab, merged_ba, "64+64 merge is commutative");
        assert!(
            is_strictly_sorted(&merged_ab.snapshot_ids)
                && is_strictly_sorted(&merged_ab.boundary_ids),
            "64+64 merge output must be strictly sorted & unique"
        );
        // Reference check via naive concat + sort + dedup
        let mut ref_snaps = lhs.snapshot_ids.clone();
        ref_snaps.extend_from_slice(&rhs.snapshot_ids);
        ref_snaps.sort_unstable();
        ref_snaps.dedup();
        assert_eq!(
            merged_ab.snapshot_ids, ref_snaps,
            "64+64 snapshot merge must match naive sort+dedup"
        );

        // Equal 64+64 self-join
        assert_eq!(
            lhs.join(&lhs),
            Ok(lhs.clone()),
            "64+64 self-join is idempotent"
        );

        // Conflicting InTx batches still fail closed in canonical order.
        let batch_hi = AvailabilityProvenance::in_tx(BatchId(9));
        let batch_lo = AvailabilityProvenance::in_tx(BatchId(2));
        assert_eq!(
            batch_hi.join(&batch_lo),
            Err(AvailabilityJoinError::ConflictingInTxBatches {
                first: BatchId(2),
                second: BatchId(9),
            }),
            "conflicting batches return canonical (first, second)"
        );
    }

    #[test]
    fn with_boundary_and_with_snapshot_handle_out_of_order_and_duplicate_insertions() {
        let p = AvailabilityProvenance::const_empty()
            .with_boundary(BoundaryId(10))
            .with_boundary(BoundaryId(2))
            .with_boundary(BoundaryId(10))
            .with_boundary(BoundaryId(7))
            .with_boundary(BoundaryId(2))
            .with_boundary(BoundaryId(15))
            .with_snapshot(snap(30))
            .with_snapshot(snap(10))
            .with_snapshot(snap(20))
            .with_snapshot(snap(10))
            .with_snapshot(snap(30));

        assert_eq!(
            p.boundary_ids,
            vec![BoundaryId(2), BoundaryId(7), BoundaryId(10), BoundaryId(15)],
            "with_boundary maintains strict sorted-dedup order"
        );
        assert_eq!(
            p.snapshot_ids,
            vec![snap(10), snap(20), snap(30)],
            "with_snapshot maintains strict sorted-dedup order"
        );
        assert_eq!(
            canonical_digest(&p),
            canonical_digest(&p.normalized()),
            "canonical digest matches normalized"
        );

        // Calling with_boundary on a manually constructed unsorted/duplicate struct recovers order.
        let unsorted = AvailabilityProvenance {
            snapshot_ids: vec![snap(5), snap(1)],
            in_tx_batch: None,
            boundary_ids: vec![BoundaryId(8), BoundaryId(4), BoundaryId(8)],
        };
        let fixed = unsorted.with_boundary(BoundaryId(6));
        assert_eq!(
            fixed.boundary_ids,
            vec![BoundaryId(4), BoundaryId(6), BoundaryId(8)],
            "with_boundary normalizes unsorted boundary_ids"
        );
    }

    fn hashed_snap(seed: u64) -> SnapshotId {
        let mut w = CanonicalWriter::new("test.stage.hashed_snap");
        w.write_u64(seed);
        SnapshotId(w.finalize())
    }

    fn pick<T: Copy>(slice: &[T], idx: usize) -> T {
        slice.get(idx).copied().expect("test index in bounds")
    }

    #[test]
    fn merge_from_matches_join_across_inplace_growth_and_subset() {
        let mut hsnaps: Vec<SnapshotId> = (0..40u64).map(hashed_snap).collect();
        hsnaps.sort_unstable();

        // 1. Disjoint append & prepend (both merge_from and join).
        let lo = AvailabilityProvenance {
            snapshot_ids: hsnaps.get(0..12).expect("lo slice").to_vec(),
            in_tx_batch: Some(BatchId(4)),
            boundary_ids: (0..20u32).map(BoundaryId).collect(),
        };
        let hi = AvailabilityProvenance {
            snapshot_ids: hsnaps.get(12..24).expect("hi slice").to_vec(),
            in_tx_batch: Some(BatchId(4)),
            boundary_ids: (20..40u32).map(BoundaryId).collect(),
        };
        let mut app = lo.clone();
        app.merge_from(&hi).expect("disjoint append");
        assert_eq!(
            app,
            lo.join(&hi).expect("join append"),
            "disjoint append merge_from matches join"
        );
        let mut prep = hi.clone();
        prep.merge_from(&lo).expect("disjoint prepend");
        assert_eq!(
            prep,
            hi.join(&lo).expect("join prepend"),
            "disjoint prepend merge_from matches join"
        );

        // 2. Spare-capacity in-place backward merge (interleaved, overlap, early stop, prepend).
        let mut spare = AvailabilityProvenance {
            snapshot_ids: Vec::with_capacity(64),
            in_tx_batch: None,
            boundary_ids: Vec::with_capacity(64),
        };
        for &i in &[2usize, 4, 6, 8, 10, 14, 18, 22, 26, 30] {
            spare.snapshot_ids.push(pick(&hsnaps, i));
            spare
                .boundary_ids
                .push(BoundaryId(u32::try_from(i).expect("idx")));
        }
        let rhs_inter = AvailabilityProvenance {
            snapshot_ids: vec![
                pick(&hsnaps, 0),
                pick(&hsnaps, 1),
                pick(&hsnaps, 4),
                pick(&hsnaps, 5),
                pick(&hsnaps, 10),
                pick(&hsnaps, 15),
                pick(&hsnaps, 35),
            ],
            in_tx_batch: Some(BatchId(9)),
            boundary_ids: vec![
                BoundaryId(0),
                BoundaryId(1),
                BoundaryId(4),
                BoundaryId(5),
                BoundaryId(10),
                BoundaryId(15),
                BoundaryId(35),
            ],
        };
        let expected_inter = spare.join(&rhs_inter).expect("join inter");
        spare.merge_from(&rhs_inter).expect("spare merge_from");
        assert_eq!(
            spare, expected_inter,
            "spare-capacity in-place merge_from matches join"
        );

        // 3. Subset no-op (zero extra elements).
        let subset = AvailabilityProvenance {
            snapshot_ids: vec![pick(&hsnaps, 1), pick(&hsnaps, 10), pick(&hsnaps, 35)],
            in_tx_batch: Some(BatchId(9)),
            boundary_ids: vec![BoundaryId(1), BoundaryId(10), BoundaryId(35)],
        };
        let before_subset = spare.clone();
        spare.merge_from(&subset).expect("subset merge_from");
        assert_eq!(spare, before_subset, "subset merge_from is a no-op");
    }

    #[test]
    fn merge_from_unsorted_conflict_and_chunked_sorted_checks() {
        let mut hsnaps: Vec<SnapshotId> = (0..40u64).map(hashed_snap).collect();
        hsnaps.sort_unstable();

        // Empty rhs normalizes unsorted dst identically to join.
        let mut unsorted_dst = AvailabilityProvenance {
            snapshot_ids: vec![snap(9), snap(2), snap(9), snap(5)],
            in_tx_batch: None,
            boundary_ids: vec![BoundaryId(7), BoundaryId(1), BoundaryId(7)],
        };
        let expected_empty = unsorted_dst
            .join(&AvailabilityProvenance::const_empty())
            .expect("join empty");
        unsorted_dst
            .merge_from(&AvailabilityProvenance::const_empty())
            .expect("empty rhs normalizes unsorted dst");
        assert_eq!(
            unsorted_dst, expected_empty,
            "empty rhs normalizes unsorted dst identically to join"
        );

        // Unsorted multi-element merge_from matches join.
        let mut lhs_dirty = AvailabilityProvenance {
            snapshot_ids: vec![snap(10), snap(3), snap(10)],
            in_tx_batch: None,
            boundary_ids: vec![BoundaryId(8), BoundaryId(2)],
        };
        let rhs_dirty = AvailabilityProvenance {
            snapshot_ids: vec![snap(6), snap(1), snap(6), snap(12)],
            in_tx_batch: None,
            boundary_ids: vec![BoundaryId(5), BoundaryId(5), BoundaryId(1)],
        };
        let expected_dirty = lhs_dirty.join(&rhs_dirty).expect("join dirty");
        lhs_dirty.merge_from(&rhs_dirty).expect("merge dirty");
        assert_eq!(
            lhs_dirty, expected_dirty,
            "unsorted multi-element merge_from matches join"
        );

        // Conflicting InTx batch must fail closed WITHOUT mutating self.
        let mut guarded = AvailabilityProvenance {
            snapshot_ids: vec![pick(&hsnaps, 5), pick(&hsnaps, 2)],
            in_tx_batch: Some(BatchId(3)),
            boundary_ids: vec![BoundaryId(4), BoundaryId(1)],
        };
        let snapshot_before = guarded.clone();
        let err = guarded
            .merge_from(&AvailabilityProvenance::in_tx(BatchId(1)).with_boundary(BoundaryId(9)))
            .expect_err("conflicting batches must fail");
        assert_eq!(
            err,
            AvailabilityJoinError::ConflictingInTxBatches {
                first: BatchId(1),
                second: BatchId(3),
            },
            "conflicting batch error returns canonical order"
        );
        assert_eq!(
            guarded, snapshot_before,
            "merge_from must not mutate self on batch conflict"
        );

        // Chunked is_strictly_sorted catches disorder at every index (tied-head & distinct-head).
        let base_snaps: Vec<SnapshotId> = (0..20u32).map(snap).collect();
        let first_20 = hsnaps.get(..20).expect("first 20");
        assert!(
            is_strictly_sorted(&base_snaps),
            "sorted tied-head snapshots pass"
        );
        assert!(
            is_strictly_sorted(first_20),
            "sorted distinct-head snapshots pass"
        );
        for pos in 1..20 {
            let mut dup_tied = base_snaps.clone();
            let prev = pick(&dup_tied, pos - 1);
            *dup_tied.get_mut(pos).expect("pos") = prev;
            assert!(
                !is_strictly_sorted(&dup_tied),
                "duplicate tied-head snapshot at {pos} rejected"
            );
            let mut dup_hash = first_20.to_vec();
            let prev_h = pick(&dup_hash, pos - 1);
            *dup_hash.get_mut(pos).expect("pos") = prev_h;
            assert!(
                !is_strictly_sorted(&dup_hash),
                "duplicate distinct-head snapshot at {pos} rejected"
            );
        }
        let base_bounds: Vec<BoundaryId> = (0..36u32).map(BoundaryId).collect();
        assert!(
            is_strictly_sorted(&base_bounds),
            "sorted 36 boundaries pass"
        );
        for pos in 1..36 {
            let mut dup_b = base_bounds.clone();
            let prev_b = pick(&dup_b, pos - 1);
            *dup_b.get_mut(pos).expect("pos") = prev_b;
            assert!(
                !is_strictly_sorted(&dup_b),
                "duplicate boundary at {pos} rejected"
            );
        }
    }
}

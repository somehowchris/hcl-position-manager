//! Three-stage execution lattice, closed availability model, order-independent availability
//! provenance unions, effect bitset, and monotonic `Known<T>` observations.
//!
//! Guarantees `Known::and_then` monotonically preserves `Known::Stale` without silently promoting
//! stale observations into `Known::Known`.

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
        self.boundary_ids.push(boundary);
        self.normalize();
        self
    }

    /// Adds a required [`SnapshotId`], maintaining canonical sorted-deduplicated order.
    #[must_use]
    pub fn with_snapshot(mut self, snapshot: SnapshotId) -> Self {
        self.snapshot_ids.push(snapshot);
        self.normalize();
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

        let mut snapshot_ids = Vec::with_capacity(
            self.snapshot_ids
                .len()
                .saturating_add(other.snapshot_ids.len()),
        );
        snapshot_ids.extend_from_slice(&self.snapshot_ids);
        snapshot_ids.extend_from_slice(&other.snapshot_ids);

        let mut boundary_ids = Vec::with_capacity(
            self.boundary_ids
                .len()
                .saturating_add(other.boundary_ids.len()),
        );
        boundary_ids.extend_from_slice(&self.boundary_ids);
        boundary_ids.extend_from_slice(&other.boundary_ids);

        let mut joined = Self {
            snapshot_ids,
            in_tx_batch,
            boundary_ids,
        };
        joined.normalize();
        Ok(joined)
    }

    /// Merges `other` into `self` in place without mutating `self` on error.
    ///
    /// # Errors
    ///
    /// Returns [`AvailabilityJoinError::ConflictingInTxBatches`] on conflicting `InTx` batches.
    pub fn merge_from(&mut self, other: &Self) -> Result<(), AvailabilityJoinError> {
        let merged = self.join(other)?;
        *self = merged;
        Ok(())
    }

    /// Writes the normalized, order-independent canonical encoding of this provenance set into `w`.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        let norm = self.normalized();
        w.write_u32(u32::try_from(norm.snapshot_ids.len()).unwrap_or(u32::MAX));
        for &sid in &norm.snapshot_ids {
            w.write_b256(sid.0);
        }
        match norm.in_tx_batch {
            None => {
                w.write_u8(0);
            }
            Some(batch) => {
                w.write_u8(1).write_u32(batch.0);
            }
        }
        w.write_u32(u32::try_from(norm.boundary_ids.len()).unwrap_or(u32::MAX));
        for &bid in &norm.boundary_ids {
            w.write_u32(bid.0);
        }
    }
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

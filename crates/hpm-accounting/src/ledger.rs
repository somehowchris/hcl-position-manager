//! Cash-Flow & Cost-Basis Lot Ledger supporting `Fifo`, `WeightedAverage`, and `SpecificId`
//! (`SPEC-04 §2.1`, `§4.3`).
//!
//! Four operations write the ledger, each atomic: acquisitions, disposals, distributions to
//! external recipients, and internal transfers between positions. Every journal entry carries the
//! [`LedgerOperation`] that wrote it and the id of what it booked (a transfer writes one entry for
//! the source and one for the destination, both under the transfer id), so readers never parse
//! memo text.
//!
//! Every acquisition gets an [`AcquisitionSeq`], and every lot descending from it keeps that
//! sequence, its acquisition time and its original quantity wherever an internal transfer moves
//! it. A position queues its lots in order of acquisition time, then sequence, and holds at most
//! one lot per acquisition: a slice that returns to a position holding the rest of its lot rejoins
//! it. `Fifo` and `WeightedAverage` take units from the front of that queue; `SpecificId`
//! relieves the lot the caller names, wherever it sits.
//!
//! The queue order is chronological, not the order of booking: an acquisition booked after lots
//! acquired later (a backdated one) queues before them, so it changes which basis a later `Fifo`
//! or `WeightedAverage` relief takes first. Lots acquired at the same time queue in the order they
//! were booked, so for acquisitions booked in time order, as a replay in block order books them,
//! `Fifo` and `WeightedAverage` take units in booking order.
//!
//! Every method keeps one lot per acquisition and position, `WeightedAverage` included: its relief
//! takes the units of the earliest lots and spreads the relieved and the remaining basis over the
//! lots by quantity ([`LotLedger::record_disposal`] states the rounding), so each lot keeps its id,
//! date and original quantity. [`LotLedger::open_lots`] therefore lists one lot per acquisition
//! and position under every method, and a weighted-average position's lots sum to its pooled
//! basis. Each weighted-average relief (a disposal, a distribution or an internal transfer out)
//! resets every lot left in its position to that lot's quantity share of the pool; a lot acquired
//! since then keeps the basis it was acquired at, and a slice transferred in since then brings
//! the basis it left its source with. A weighted-average relief used to collapse its position's
//! lots into a single lot named `weighted_avg_pool`, dated at the first open lot in relief order.
//!
//! Each internal transfer moves exactly the basis it reports from one position to the other, so
//! the ledger's total basis is always conserved, and so are each acquisition's quantity and date.
//! What a round trip of internal transfers that brings back every slice it moved leaves in each
//! position depends on the [`CostBasisMethod`]:
//! - Under `Fifo` and `SpecificId` a slice carries its own basis, so each acquisition's basis,
//!   summed over the positions that hold it, is conserved too: once every slice of an acquisition
//!   is back in one position, its lot there holds all of the acquisition's quantity and basis. A
//!   round trip through positions that held no other slice of the acquisitions it moves leaves
//!   every lot's quantity, basis, date and place in the relief order as they were, so no later
//!   relief changes. A slice that joins another slice of its acquisition on the way leaves the
//!   joined lot at that lot's basis pro rata, rounded down, so integer rounding can shift basis
//!   between positions while the total stays conserved. A lot that left its position entirely
//!   comes back as a new lot under the transfer's derived name, which [`LotLedger::open_lot_of`]
//!   finds.
//! - Under `WeightedAverage` a slice leaves its position at that position's average cost. A slice
//!   that passes through a position holding lots that stay there therefore comes back at that
//!   position's average, and those lots take the same average, so a position's basis can differ
//!   from what it would be without the transfers.
//!
//! Because a single point-in-time onchain position snapshot CANNOT recover original principal or
//! cost basis (GPT-6.2-sol §3), principal and realized `PnL` are derived deterministically from
//! this append-only ledger using checked 256-bit arithmetic (`#![deny(clippy::arithmetic_side_effects)]`).

use core::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::sync::OnceLock;

use alloy_primitives::{Address, U256, U512};
use hashbrown::hash_map::Entry;
use hashbrown::{HashMap, HashSet};
use hpm_domain::{AssetId, CostBasisMethod, PositionId, Sign};
use hpm_kernel::{KernelMathError, Rounding};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val, write_u256_into};

/// Classification of a historical ledger cash flow separating external capital flows from organic
/// investment events (`SPEC-04 §4.3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ledger cash-flow classification ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CashFlowKind {
    /// External capital inflow into tracked wallet/portfolio scope (`+CF`).
    ExternalDeposit,
    /// External capital outflow leaving tracked scope (`-CF`).
    ExternalWithdrawal,
    /// Internal swap or rebalance (`CF = 0`).
    InternalRebalance,
    /// Organic protocol yield or incentive reward claim (`CF = 0`); its cost basis is booked as
    /// ordinary income ([`LotLedger::cumulative_ordinary_income_base`]).
    YieldOrIncentiveClaim,
    /// Protocol or gas fee payment (`CF = 0`).
    FeeOrGasPayment,
    /// Lending borrow interest payment (`CF = 0`).
    BorrowInterestPayment,
    /// Payout of held assets to an external recipient (`-CF` at the value paid out); booked only
    /// by [`LotLedger::record_distribution`], which carries the recipient.
    Distribution,
}

impl CashFlowKind {
    /// Returns `true` iff this event is an external capital flow entering/leaving portfolio scope.
    #[must_use]
    pub const fn is_external_cashflow(self) -> bool {
        matches!(
            self,
            Self::ExternalDeposit | Self::ExternalWithdrawal | Self::Distribution
        )
    }
}

/// Ledger operation that wrote a journal entry, so readers never parse memo text.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of lot-ledger write operations"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerOperation {
    /// A lot entered inventory ([`LotLedger::record_acquisition`]).
    Acquisition,
    /// Lots were relieved against proceeds ([`LotLedger::record_disposal`]).
    Disposal,
    /// Lots were relieved and paid out to an external recipient
    /// ([`LotLedger::record_distribution`]).
    Distribution,
    /// Lots and their basis left the source position of an internal transfer
    /// ([`LotLedger::record_internal_transfer`]).
    TransferOut,
    /// The basis of an internal transfer entered the destination position, each slice rejoining
    /// the open lot of its acquisition there or opening a new one
    /// ([`LotLedger::record_internal_transfer`]).
    TransferIn,
}

/// Recorded cash-flow journal entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CashFlowEvent {
    /// Block Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Optional logical position ID.
    pub position_id: Option<PositionId>,
    /// Cash-flow classification.
    pub kind: CashFlowKind,
    /// Ledger operation that wrote this entry.
    pub operation: LedgerOperation,
    /// Signed base-currency cash-flow amount (`+` deposit, `-` withdrawal or distribution, `0`
    /// internal).
    pub external_cashflow_base_raw: String,
    /// External party of the flow: the recipient of a [`CashFlowKind::Distribution`]; `None` when
    /// the entry has no typed counterparty.
    pub counterparty: Option<Address>,
    /// Id of what this entry booked: the lot id of an acquisition, the distribution id, or the
    /// transfer id on both legs of a transfer; `None` for a disposal, which carries no id.
    pub entry_id: Option<String>,
    /// Human-readable memo; never parsed (use [`Self::operation`] and [`Self::kind`]).
    pub memo: String,
}

/// Ledger-assigned sequence number of an acquisition, counting from `0` in recording order.
///
/// It names the acquisition a lot descends from: the lot the acquisition opened and every slice an
/// internal transfer later moves out of that lot carry it, and slices that meet in one position
/// are one lot again. It breaks ties between lots acquired at the same time, so they are relieved
/// in the order they were recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AcquisitionSeq(u64);

impl AcquisitionSeq {
    /// Sequence number of a ledger's first acquisition.
    const FIRST: Self = Self(0);

    /// Returns the sequence number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Sequence number of the acquisition recorded after this one.
    fn next(self) -> Result<Self, AccountingError> {
        let next = self.0.checked_add(1).ok_or(KernelMathError::Overflow)?;
        Ok(Self(next))
    }
}

/// Open tax/accounting cost-basis lot for `(position_id, asset)`.
///
/// `acquisition_seq`, `acquired_unix_secs` and `original_quantity` describe the acquisition the
/// lot descends from and survive internal transfers; the `remaining_*` fields are what this
/// position holds of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxLot {
    /// Lot identifier, unique within `(position_id, asset)` (named by
    /// [`CostBasisMethod::SpecificId`] relief).
    pub lot_id: String,
    /// Owning logical position.
    pub position_id: PositionId,
    /// Held asset identifier.
    pub asset: AssetId,
    /// Sequence number of the acquisition this lot descends from.
    pub acquisition_seq: AcquisitionSeq,
    /// Acquisition Unix timestamp in seconds.
    pub acquired_unix_secs: u64,
    /// Quantity of the acquisition this lot descends from, in smallest asset units.
    pub original_quantity: U256,
    /// Remaining open asset quantity in smallest asset units.
    pub remaining_quantity: U256,
    /// Remaining cost basis in smallest units of `base_currency`; under
    /// [`CostBasisMethod::WeightedAverage`] each relief resets it to the lot's share of its
    /// position's basis ([`LotLedger::record_disposal`] states the rounding).
    pub remaining_cost_base: U256,
}

impl TaxLot {
    /// Place of this lot in its position's relief order: acquisition time, then sequence.
    const fn relief_order(&self) -> ReliefOrder {
        (self.acquired_unix_secs, self.acquisition_seq)
    }
}

/// Single lot relief slice recorded during a partial or full disposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumedLot {
    /// Relieved lot ID.
    pub lot_id: String,
    /// Sequence number of the acquisition the relieved lot descends from.
    pub acquisition_seq: AcquisitionSeq,
    /// Acquisition Unix timestamp of the relieved lot, in seconds.
    pub acquired_unix_secs: u64,
    /// Quantity relieved from this lot.
    pub quantity: U256,
    /// Exact cost basis relieved in smallest units of `base_currency`.
    pub cost_basis_relieved_base: U256,
}

/// Result of relieving cost-basis lots upon a partial or full disposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposalResult {
    /// Total cost basis relieved across consumed lots.
    pub relieved_cost_base: U256,
    /// Proceeds realized in smallest units of `base_currency`.
    pub proceeds_base: U256,
    /// Exact realized `PnL` (`proceeds_base - relieved_cost_base`).
    pub realized_pnl_base: SignedU256,
    /// Per-lot relief breakdown.
    pub consumed_lots: Vec<ConsumedLot>,
}

/// Input parameters for recording a disposal in [`LotLedger::record_disposal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposalRequest {
    /// Logical position being partially or fully exited.
    pub position_id: PositionId,
    /// Disposed asset identifier.
    pub asset: AssetId,
    /// Block Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Disposed quantity in smallest asset units.
    pub quantity: U256,
    /// Realized proceeds in smallest units of `base_currency`.
    pub proceeds_base: U256,
    /// Explicit lot ID when using [`CostBasisMethod::SpecificId`].
    pub specific_lot_id: Option<String>,
    /// Cash-flow classification (`ExternalWithdrawal` vs `InternalRebalance`).
    pub cash_flow_kind: CashFlowKind,
}

/// Input parameters for recording a lot acquisition in [`LotLedger::record_acquisition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionRequest {
    /// Unique lot identifier.
    pub lot_id: String,
    /// Owning logical position.
    pub position_id: PositionId,
    /// Acquired asset identifier.
    pub asset: AssetId,
    /// Acquisition Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Acquired quantity in smallest asset units.
    pub quantity: U256,
    /// Total cost basis in smallest units of `base_currency`.
    pub cost_base: U256,
    /// Cash-flow classification (`ExternalDeposit` vs `InternalRebalance` / `YieldOrIncentiveClaim`).
    pub cash_flow_kind: CashFlowKind,
}

/// Input parameters for recording a payout in [`LotLedger::record_distribution`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionRequest {
    /// Unique id of this payout (for example `txhash:logIndex`); a replay is refused.
    pub distribution_id: String,
    /// Logical position whose lots are paid out.
    pub position_id: PositionId,
    /// Distributed asset identifier.
    pub asset: AssetId,
    /// Block Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Distributed quantity in smallest asset units.
    pub quantity: U256,
    /// Value of the distributed quantity when paid out, in smallest units of `base_currency`.
    pub value_base: U256,
    /// External recipient of the payout.
    pub recipient: Address,
    /// Explicit lot ID when using [`CostBasisMethod::SpecificId`].
    pub specific_lot_id: Option<String>,
}

/// Input parameters for moving lots between positions in [`LotLedger::record_internal_transfer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferRequest {
    /// Unique id of this transfer (for example `txhash:logIndex`); a replay is refused. A moved
    /// slice that opens a lot in the destination names it `<transfer_id>/<source lot id>`. A slice
    /// opens a lot whenever the destination holds no open lot of its acquisition, also when it
    /// returns to a position it left entirely; `SpecificId` callers find that lot with
    /// [`LotLedger::open_lot_of`] from the slice's [`ConsumedLot::acquisition_seq`].
    pub transfer_id: String,
    /// Source position whose lots are relieved.
    pub from_position_id: PositionId,
    /// Destination position that receives the relieved lots with their basis and acquisition
    /// times.
    pub to_position_id: PositionId,
    /// Transferred asset identifier.
    pub asset: AssetId,
    /// Block Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Transferred quantity in smallest asset units.
    pub quantity: U256,
    /// Explicit source lot ID when using [`CostBasisMethod::SpecificId`].
    pub specific_lot_id: Option<String>,
}

/// Result of moving lots between positions with [`LotLedger::record_internal_transfer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferResult {
    /// Cost basis moved from the source to the destination position; no `PnL` is realised.
    pub moved_cost_base: U256,
    /// Per-lot relief breakdown in the source position; each slice is now in the destination's
    /// lot of its acquisition ([`LotLedger::open_lot_of`]).
    pub consumed_lots: Vec<ConsumedLot>,
}

/// Place of a lot in its position's relief order: acquisition time, then [`AcquisitionSeq`].
type ReliefOrder = (u64, AcquisitionSeq);

/// Inline-first slice buffer covering 1–2 lot reliefs without heap allocation.
type SliceBuf = SmallVec<[LotSlice; 2]>;

/// Deferred [`CostBasisMethod::WeightedAverage`] pool cost spread pending across all open lots
/// whose `cost_epoch < epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingSpread {
    /// Relief epoch that produced this spread; lots with `cost_epoch < epoch` participate.
    epoch: u64,
    /// Total remaining quantity across participating lots at the moment of the relief.
    pool_quantity: U256,
    /// Total remaining cost basis to spread across participating lots.
    pool_cost: U256,
}

/// Cumulative transfer-in delta rejoined into a participating `WeightedAverage` lot after
/// `spread_epoch`, before that pending spread was materialized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PostSpreadRejoin {
    spread_epoch: u64,
    added_qty: U256,
    added_cost: U256,
}

/// Slot entry inside [`LotQueue`] pairing a [`TaxLot`] with the spread epoch at which its
/// `remaining_cost_base` was recorded.
#[derive(Clone, Debug)]
struct QueueLot {
    lot: TaxLot,
    cost_epoch: u64,
}

/// Chronological relief-order index mapping relief order to slot indices inside [`LotQueue::slots`].
///
/// Starts as a compact O(1) `VecDeque<usize>` (zero per-node allocations for monotonic FIFO,
/// `WeightedAverage`, and monotonic `SpecificId` workloads) and promotes lazily to a
/// `BTreeMap<ReliefOrder, usize>` on the first middle backdated insertion or middle removal so
/// arbitrary-order workloads run in O(log N).
#[derive(Clone, Debug)]
enum LotOrder {
    Deque(VecDeque<usize>),
    Tree(BTreeMap<ReliefOrder, usize>),
}

impl Default for LotOrder {
    fn default() -> Self {
        Self::Deque(VecDeque::new())
    }
}

/// Zero-`dyn` iterator over slot indices in ascending [`ReliefOrder`].
enum LotOrderIter<'a> {
    Deque(std::collections::vec_deque::Iter<'a, usize>),
    Tree(std::collections::btree_map::Values<'a, ReliefOrder, usize>),
}

impl Iterator for LotOrderIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(it) => it.next().copied(),
            Self::Tree(it) => it.next().copied(),
        }
    }
}

impl LotOrder {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Deque(d) => d.len(),
            Self::Tree(t) => t.len(),
        }
    }

    #[inline]
    fn iter(&self) -> LotOrderIter<'_> {
        match self {
            Self::Deque(d) => LotOrderIter::Deque(d.iter()),
            Self::Tree(t) => LotOrderIter::Tree(t.values()),
        }
    }

    #[inline]
    fn front(&self) -> Option<usize> {
        match self {
            Self::Deque(d) => d.front().copied(),
            Self::Tree(t) => t.values().next().copied(),
        }
    }

    #[inline]
    fn pop_front(&mut self) -> Option<usize> {
        match self {
            Self::Deque(d) => d.pop_front(),
            Self::Tree(t) => t.pop_first().map(|(_, slot)| slot),
        }
    }

    #[inline]
    fn insert(&mut self, order: ReliefOrder, slot: usize, slots: &[Option<QueueLot>]) {
        match self {
            Self::Tree(tree) => {
                let _ = tree.insert(order, slot);
            }
            Self::Deque(deque) => {
                let back_order = deque
                    .back()
                    .and_then(|&s| slots.get(s)?.as_ref())
                    .map(|e| e.lot.relief_order());
                if back_order.is_none_or(|b| b < order) {
                    deque.push_back(slot);
                    return;
                }
                let front_order = deque
                    .front()
                    .and_then(|&s| slots.get(s)?.as_ref())
                    .map(|e| e.lot.relief_order());
                if front_order.is_some_and(|f| order < f) {
                    deque.push_front(slot);
                    return;
                }
                let mut tree = BTreeMap::new();
                for s in deque.drain(..) {
                    if let Some(Some(entry)) = slots.get(s) {
                        let _ = tree.insert(entry.lot.relief_order(), s);
                    }
                }
                let _ = tree.insert(order, slot);
                *self = Self::Tree(tree);
            }
        }
    }

    fn remove(&mut self, order: ReliefOrder, slot: usize, slots: &[Option<QueueLot>]) {
        match self {
            Self::Tree(tree) => {
                let _ = tree.remove(&order);
            }
            Self::Deque(deque) => {
                if deque.front().copied() == Some(slot) {
                    let _ = deque.pop_front();
                    return;
                }
                if deque.back().copied() == Some(slot) {
                    let _ = deque.pop_back();
                    return;
                }
                let mut tree = BTreeMap::new();
                for s in deque.drain(..) {
                    if s != slot
                        && let Some(Some(entry)) = slots.get(s)
                    {
                        let _ = tree.insert(entry.lot.relief_order(), s);
                    }
                }
                *self = Self::Tree(tree);
            }
        }
    }
}

/// Indexed storage used by `SpecificId` queues, transferred queues, and queues that have received
/// a middle backdated insertion.
#[derive(Clone, Debug, Default)]
struct IndexedLots {
    /// Dense slot arena holding currently-open lots (`None` slots are tracked in `free_slots`).
    slots: Vec<Option<QueueLot>>,
    /// Reusable empty indices into `slots`.
    free_slots: Vec<usize>,
    /// Chronological relief-order index (O(1) `VecDeque<usize>` fast path, promoting lazily to
    /// `BTreeMap<ReliefOrder, usize>` on middle insert or middle removal).
    order_index: LotOrder,
    /// Every `lot_id` ever used in this `(position, asset)` queue mapped to the slot where it was
    /// opened. Because a `lot_id` can never be reused within a queue, a lot is currently open iff
    /// `slots[slot]` is `Some(entry)` with `entry.lot.lot_id == lot_id`.
    lot_id_index: HashMap<String, usize>,
}

/// Adaptive lot storage: starts as a contiguous O(1) `VecDeque<QueueLot>` for `Fifo` and
/// `WeightedAverage` (matching bare `VecDeque` cache locality with zero slot indirection), and
/// uses [`IndexedLots`] for `SpecificId`, middle backdated insertions, or transfer-active queues.
#[derive(Clone, Debug)]
enum LotStorage {
    Deque {
        lots: VecDeque<QueueLot>,
        seen_lot_ids: HashSet<String>,
    },
    Indexed(IndexedLots),
}

impl Default for LotStorage {
    fn default() -> Self {
        Self::Deque {
            lots: VecDeque::new(),
            seen_lot_ids: HashSet::new(),
        }
    }
}

/// Zero-`dyn` iterator over open [`QueueLot`]s in ascending [`ReliefOrder`].
enum QueueLotIter<'a> {
    Deque(std::collections::vec_deque::Iter<'a, QueueLot>),
    Indexed {
        order: LotOrderIter<'a>,
        slots: &'a [Option<QueueLot>],
    },
}

impl<'a> Iterator for QueueLotIter<'a> {
    type Item = &'a QueueLot;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(it) => it.next(),
            Self::Indexed { order, slots } => {
                for slot in order.by_ref() {
                    if let Some(Some(entry)) = slots.get(slot) {
                        return Some(entry);
                    }
                }
                None
            }
        }
    }
}

/// Per-`(position, asset)` open-lot store maintaining:
/// - O(1) checked cumulative remaining quantity and remaining cost basis,
/// - Contiguous O(1) `VecDeque` fast path for monotonic `Fifo` / `WeightedAverage`,
/// - O(log N) arbitrary chronological relief ordering via [`LotOrder`] on backdated/SpecificId,
/// - O(1) `lot_id` replay protection and `SpecificId` lookup via `lot_id_index`,
/// - O(1) `AcquisitionSeq` lookup for [`LotLedger::open_lot_of`] and transfer rejoins, and
/// - O(1) lazy [`CostBasisMethod::WeightedAverage`] pool spreads materialized strictly on demand.
#[derive(Clone, Debug, Default)]
struct LotQueue {
    storage: LotStorage,
    /// Transfer index enabled for arrivals that might rejoin an open lot. Takes ownership of
    /// the lazy index if one already exists on indexed storage.
    seq_index_active: Option<HashMap<AcquisitionSeq, usize>>,
    /// Built on demand by [`LotLedger::open_lot_of`] while the transfer index is inactive.
    /// A deque map may retain a retired prefix after pops. Insertions invalidate the
    /// suffix. Indexed slots stay fixed across relief-order changes.
    seq_index_lazy: OnceLock<HashMap<AcquisitionSeq, usize>>,
    total_remaining: U512,
    total_remaining_cost: U512,
    /// Monotonically incremented on every [`CostBasisMethod::WeightedAverage`] relief.
    current_epoch: u64,
    /// Deferred `WeightedAverage` pool spread awaiting on-demand materialization.
    pending_spread: Option<PendingSpread>,
    /// Transfer-in rejoins into lots participating in `pending_spread`.
    post_spread_rejoins: HashMap<AcquisitionSeq, PostSpreadRejoin>,
    /// Lazy materialized view of `TaxLot`s in relief order when `pending_spread.is_some()`.
    materialized: OnceLock<SpreadView>,
}

/// At most four independent weighted-average lookups before computing the
/// complete listing. Each sample needs one quantity scan, but only one clone.
type SpreadSamples = [OnceLock<Option<Box<TaxLot>>>; 4];

/// Allocate sample slots only for queues queried by sequence before listing.
#[derive(Clone, Debug, Default)]
struct SpreadView {
    samples: Option<Box<SpreadSamples>>,
    all: OnceLock<Vec<TaxLot>>,
}

impl LotQueue {
    /// Creates an empty queue pre-configured for `method`.
    fn for_method(method: CostBasisMethod) -> Self {
        let storage = match method {
            CostBasisMethod::SpecificId => LotStorage::Indexed(IndexedLots::default()),
            CostBasisMethod::Fifo | CostBasisMethod::WeightedAverage => LotStorage::default(),
        };
        Self {
            storage,
            ..Self::default()
        }
    }

    /// Returns the number of currently open lots.
    #[inline]
    fn len(&self) -> usize {
        match &self.storage {
            LotStorage::Deque { lots, .. } => lots.len(),
            LotStorage::Indexed(idx) => idx.order_index.len(),
        }
    }

    /// Iterates currently open [`QueueLot`]s in ascending [`ReliefOrder`].
    #[inline]
    fn iter(&self) -> QueueLotIter<'_> {
        match &self.storage {
            LotStorage::Deque { lots, .. } => QueueLotIter::Deque(lots.iter()),
            LotStorage::Indexed(idx) => QueueLotIter::Indexed {
                order: idx.order_index.iter(),
                slots: &idx.slots,
            },
        }
    }

    /// Returns `true` iff `lot_id` has ever been recorded in this queue.
    #[inline]
    fn is_lot_id_seen(&self, lot_id: &str) -> bool {
        match &self.storage {
            LotStorage::Deque { seen_lot_ids, .. } => seen_lot_ids.contains(lot_id),
            LotStorage::Indexed(idx) => idx.lot_id_index.contains_key(lot_id),
        }
    }

    /// Promotes `LotStorage::Deque` into `LotStorage::Indexed` in place without cloning any
    /// strings, preserving every seen `lot_id` and every open lot's relief order.
    fn promote_to_indexed(&mut self) {
        if matches!(self.storage, LotStorage::Indexed(_)) {
            return;
        }
        let LotStorage::Deque { lots, seen_lot_ids } = core::mem::take(&mut self.storage) else {
            return;
        };
        let mut lot_id_index = HashMap::with_capacity(seen_lot_ids.len());
        for id in seen_lot_ids {
            let _ = lot_id_index.insert(id, usize::MAX);
        }
        let open_len = lots.len();
        let mut slots = Vec::with_capacity(open_len);
        let mut order_deque = VecDeque::with_capacity(open_len);
        for (slot, entry) in lots.into_iter().enumerate() {
            if let Some(slot_ref) = lot_id_index.get_mut(entry.lot.lot_id.as_str()) {
                *slot_ref = slot;
            }
            order_deque.push_back(slot);
            slots.push(Some(entry));
        }
        self.storage = LotStorage::Indexed(IndexedLots {
            slots,
            free_slots: Vec::new(),
            order_index: LotOrder::Deque(order_deque),
            lot_id_index,
        });
        let _ = self.seq_index_lazy.take();
    }

    /// Looks up a currently open lot by `lot_id` in O(1) (for `SpecificId`).
    fn get_by_lot_id(&self, lot_id: &str) -> Option<(usize, &QueueLot)> {
        match &self.storage {
            LotStorage::Indexed(idx) => {
                let &slot = idx.lot_id_index.get(lot_id)?;
                let entry = idx.slots.get(slot)?.as_ref()?;
                (entry.lot.lot_id == lot_id).then_some((slot, entry))
            }
            LotStorage::Deque { lots, .. } => lots
                .iter()
                .enumerate()
                .find(|(_, entry)| entry.lot.lot_id == lot_id),
        }
    }

    /// Builds a fresh `AcquisitionSeq -> position` map over all currently open lots.
    fn build_seq_index(&self) -> HashMap<AcquisitionSeq, usize> {
        match &self.storage {
            LotStorage::Deque { lots, .. } => {
                let mut map = HashMap::with_capacity(lots.len());
                for (pos, entry) in lots.iter().enumerate() {
                    let _ = map.insert(entry.lot.acquisition_seq, pos);
                }
                map
            }
            LotStorage::Indexed(idx) => {
                let mut map = HashMap::with_capacity(idx.order_index.len());
                for slot in idx.order_index.iter() {
                    if let Some(Some(entry)) = idx.slots.get(slot) {
                        let _ = map.insert(entry.lot.acquisition_seq, slot);
                    }
                }
                map
            }
        }
    }

    /// Return whether an incoming batch needs to check for existing acquisitions.
    /// FIFO and weighted-average slices arrive in relief order. A slice preserves
    /// both its time and sequence, so a batch starting strictly after the last
    /// open lot cannot rejoin any of them. Keep cold deques on the append path.
    fn prepare_arrival(&mut self, slices: &[LotSlice]) -> ArrivalMode {
        if self.len() == 0 {
            return ArrivalMode::Append;
        }
        // Keep indexing on the first split (only the final slice can be partial)
        // or when reads already built an index, to support repeated transfers.
        if let LotStorage::Deque { lots, .. } = &self.storage
            && self.seq_index_lazy.get().is_none()
            && let (Some(tail), Some(first), Some(last)) =
                (lots.back(), slices.first(), slices.last())
            && last.lot_id.is_none()
            && tail.lot.relief_order() < (first.acquired_unix_secs, first.acquisition_seq)
        {
            return ArrivalMode::Append;
        }
        self.ensure_seq_index_active();
        ArrivalMode::CheckRejoins
    }

    /// Promotes `storage` to stable slot indexing and enables active O(1) `AcquisitionSeq`
    /// maintenance so repeated transfers and `open_lot_of` lookups never rebuild the index.
    fn ensure_seq_index_active(&mut self) {
        self.promote_to_indexed();
        if self.seq_index_active.is_some() {
            return;
        }
        let map = self
            .seq_index_lazy
            .take()
            .unwrap_or_else(|| self.build_seq_index());
        self.seq_index_active = Some(map);
    }

    /// Looks up a currently open lot by `AcquisitionSeq` in O(1) (initializing the lazy index at
    /// most once per read batch when `seq_index_active` is inactive).
    fn get_by_seq(&self, seq: AcquisitionSeq) -> Option<(usize, &QueueLot)> {
        let index = self
            .seq_index_active
            .as_ref()
            .unwrap_or_else(|| self.seq_index_lazy.get_or_init(|| self.build_seq_index()));
        let &slot = index.get(&seq)?;
        match &self.storage {
            LotStorage::Deque { lots, .. } => {
                // A prefix removed since the last build is still in the map. Only the
                // suffix is live, and subtracting its start also rejects retired slots.
                let retired = index.len().checked_sub(lots.len())?;
                let pos = slot.checked_sub(retired)?;
                Some((pos, lots.get(pos)?))
            }
            LotStorage::Indexed(idx) => Some((slot, idx.slots.get(slot)?.as_ref()?)),
        }
    }

    /// Inserts `lot` in relief order if `lot.lot_id` has never been seen in this queue, in a
    /// single hash-table lookup (O(1) contiguous `VecDeque` fast path for chronological arrivals,
    /// promoting lazily to `BTreeMap` on middle backdated insertion). Returns
    /// [`AccountingError::DuplicateLotId`] untouched when `lot.lot_id` is already used.
    #[inline]
    fn try_insert_unique_lot(&mut self, lot: TaxLot) -> Result<(), AccountingError> {
        let order = lot.relief_order();
        let seq = lot.acquisition_seq;
        let cost_epoch = self.current_epoch;
        let lot_id_key = lot.lot_id.clone();
        match &mut self.storage {
            LotStorage::Deque { lots, seen_lot_ids } => {
                if !seen_lot_ids.insert(lot_id_key) {
                    return Err(AccountingError::DuplicateLotId {
                        position_id: lot.position_id,
                        asset: lot.asset,
                        lot_id: lot.lot_id,
                    });
                }
                // A chronological append preserves every earlier lot and its share
                // of any pending spread. Leave the cached prefix intact.
                let entry = QueueLot { lot, cost_epoch };
                let fits_back = lots.back().is_none_or(|b| b.lot.relief_order() < order);
                if fits_back {
                    lots.push_back(entry);
                    // Retaining this index on append would require assigning the next
                    // map slot at index.len() to account for any retired prefix.
                    if self.seq_index_lazy.get().is_some() {
                        let _ = self.seq_index_lazy.take();
                    }
                    return Ok(());
                }
                let _ = self.materialized.take();
                let fits_front = lots.front().is_some_and(|f| order < f.lot.relief_order());
                if fits_front {
                    lots.push_front(entry);
                    if self.seq_index_lazy.get().is_some() {
                        let _ = self.seq_index_lazy.take();
                    }
                    return Ok(());
                }
                // Middle backdated insertion: `lot_id` is already recorded in `seen_lot_ids`, so
                // `promote_to_indexed` seeds `lot_id_index` with a sentinel slot that we now bind.
                self.promote_to_indexed();
                self.insert_promoted_entry(entry, order);
            }
            LotStorage::Indexed(idx) => {
                let Entry::Vacant(vacant) = idx.lot_id_index.entry(lot_id_key) else {
                    return Err(AccountingError::DuplicateLotId {
                        position_id: lot.position_id,
                        asset: lot.asset,
                        lot_id: lot.lot_id,
                    });
                };
                let entry = QueueLot { lot, cost_epoch };
                let slot = if let Some(free) = idx.free_slots.pop() {
                    if let Some(cell) = idx.slots.get_mut(free) {
                        *cell = Some(entry);
                    }
                    free
                } else {
                    let next_idx = idx.slots.len();
                    idx.slots.push(Some(entry));
                    next_idx
                };
                let _ = vacant.insert(slot);
                idx.order_index.insert(order, slot, &idx.slots);
                if self.materialized.get().is_some() {
                    let _ = self.materialized.take();
                }
                if let Some(index) = self
                    .seq_index_active
                    .as_mut()
                    .or_else(|| self.seq_index_lazy.get_mut())
                {
                    // Acquisitions get fresh sequences. Transfers rejoin an existing sequence
                    // in place before inserting any genuinely new lots.
                    let previous = index.insert(seq, slot);
                    debug_assert!(previous.is_none(), "a queue holds one lot per acquisition");
                }
            }
        }
        Ok(())
    }

    /// Pre-reserves capacity for `additional` newly opened lots so bulk transfers grow hash tables
    /// and slot storage in a single allocation without repeated rehashes.
    fn reserve_additional(&mut self, additional: usize) {
        if additional == 0 {
            return;
        }
        match &mut self.storage {
            LotStorage::Deque { lots, seen_lot_ids } => {
                lots.reserve(additional);
                seen_lot_ids.reserve(additional);
            }
            LotStorage::Indexed(idx) => {
                let extra_slots = additional.saturating_sub(idx.free_slots.len());
                idx.slots.reserve(extra_slots);
                idx.lot_id_index.reserve(additional);
                if let LotOrder::Deque(deque) = &mut idx.order_index {
                    deque.reserve(additional);
                }
            }
        }
        if let Some(active) = self.seq_index_active.as_mut() {
            active.reserve(additional);
        }
    }

    /// Inserts `lot` in relief order (caller has already verified `lot.lot_id` is unique).
    #[inline]
    fn insert_lot(&mut self, lot: TaxLot) {
        let _ = self.try_insert_unique_lot(lot);
    }

    /// Inserts `entry` into `LotStorage::Indexed` immediately after promoting from `Deque`,
    /// binding its pre-seeded sentinel slot in `lot_id_index`. Promotion discarded the deque's
    /// lazy sequence index and a deque never has a transfer index.
    fn insert_promoted_entry(&mut self, entry: QueueLot, order: ReliefOrder) {
        let LotStorage::Indexed(idx) = &mut self.storage else {
            return;
        };
        let slot = idx.slots.len();
        if let Some(slot_ref) = idx.lot_id_index.get_mut(entry.lot.lot_id.as_str()) {
            *slot_ref = slot;
        }
        idx.slots.push(Some(entry));
        idx.order_index.insert(order, slot, &idx.slots);
    }

    /// Mutably borrows the earliest open lot in relief order.
    #[inline]
    fn front_mut(&mut self) -> Option<&mut QueueLot> {
        match &mut self.storage {
            LotStorage::Deque { lots, .. } => lots.front_mut(),
            LotStorage::Indexed(idx) => {
                let slot = idx.order_index.front()?;
                idx.slots.get_mut(slot)?.as_mut()
            }
        }
    }

    /// Mutably borrows the lot at `slot` (used by `SpecificIdAction::Update` and transfer rejoins).
    #[inline]
    fn slot_mut(&mut self, slot: usize) -> Option<&mut QueueLot> {
        match &mut self.storage {
            LotStorage::Deque { lots, .. } => lots.get_mut(slot),
            LotStorage::Indexed(idx) => idx.slots.get_mut(slot)?.as_mut(),
        }
    }

    /// Removes and returns the lot at `slot`, recycling the slot and clearing indices.
    fn remove_slot(&mut self, slot: usize) -> Option<TaxLot> {
        let lot = match &mut self.storage {
            LotStorage::Deque { lots, .. } => {
                let lot = lots.remove(slot)?.lot;
                let _ = self.seq_index_lazy.take();
                return Some(lot);
            }
            LotStorage::Indexed(idx) => {
                let order = idx.slots.get(slot)?.as_ref()?.lot.relief_order();
                idx.order_index.remove(order, slot, &idx.slots);
                let entry = idx.slots.get_mut(slot)?.take()?;
                idx.free_slots.push(slot);
                entry.lot
            }
        };
        if let Some(active) = self.seq_index_active.as_mut() {
            let _ = active.remove(&lot.acquisition_seq);
        } else if let Some(index) = self.seq_index_lazy.get_mut() {
            let removed = index.remove(&lot.acquisition_seq);
            debug_assert_eq!(removed, Some(slot), "the index must name the recycled slot");
            // Release a drained or sparse cache. Even with a read after every sale, the
            // successive rebuilds then cover geometrically fewer open lots.
            if index.is_empty() || index.len() < index.capacity() / 4 {
                let _ = self.seq_index_lazy.take();
            }
        }
        Some(lot)
    }

    /// Materializes `pending_spread` into `self.materialized` at most once per dirty state.
    fn materialize_cached(&self, ps: PendingSpread) -> &[TaxLot] {
        self.materialized
            .get_or_init(SpreadView::default)
            .all
            .get_or_init(|| {
                let mut out = Vec::with_capacity(self.len());
                let mut cumulative_quantity = U256::ZERO;
                let mut spread = U256::ZERO;
                for entry in self.iter() {
                    let mut lot = entry.lot.clone();
                    if entry.cost_epoch < ps.epoch {
                        let (added_qty, added_cost) = self
                            .post_spread_rejoins
                            .get(&lot.acquisition_seq)
                            .filter(|r| r.spread_epoch == ps.epoch)
                            .map_or((U256::ZERO, U256::ZERO), |r| (r.added_qty, r.added_cost));
                        let relief_qty = lot.remaining_quantity.saturating_sub(added_qty);
                        cumulative_quantity = cumulative_quantity.saturating_add(relief_qty);
                        let through = checked_mul_div_u256_val(
                            ps.pool_cost,
                            cumulative_quantity,
                            ps.pool_quantity,
                            Rounding::Down,
                        )
                        .unwrap_or(ps.pool_cost);
                        let share = through.saturating_sub(spread);
                        spread = through;
                        lot.remaining_cost_base = share.saturating_add(added_cost);
                    }
                    out.push(lot);
                }
                out
            })
    }

    /// Flushes any pending `WeightedAverage` spread directly into stored entries in place.
    fn flush_pending_spread(&mut self) {
        let Some(ps) = self.pending_spread.take() else {
            return;
        };
        let _ = self.materialized.take();
        let mut cumulative_quantity = U256::ZERO;
        let mut spread = U256::ZERO;
        let rejoins = &self.post_spread_rejoins;
        let mut apply = |entry: &mut QueueLot| {
            if entry.cost_epoch < ps.epoch {
                let (added_qty, added_cost) = rejoins
                    .get(&entry.lot.acquisition_seq)
                    .filter(|r| r.spread_epoch == ps.epoch)
                    .map_or((U256::ZERO, U256::ZERO), |r| (r.added_qty, r.added_cost));
                let relief_qty = entry.lot.remaining_quantity.saturating_sub(added_qty);
                cumulative_quantity = cumulative_quantity.saturating_add(relief_qty);
                let through = checked_mul_div_u256_val(
                    ps.pool_cost,
                    cumulative_quantity,
                    ps.pool_quantity,
                    Rounding::Down,
                )
                .unwrap_or(ps.pool_cost);
                let share = through.saturating_sub(spread);
                spread = through;
                entry.lot.remaining_cost_base = share.saturating_add(added_cost);
                entry.cost_epoch = ps.epoch;
            }
        };
        match &mut self.storage {
            LotStorage::Deque { lots, .. } => {
                for entry in lots.iter_mut() {
                    apply(entry);
                }
            }
            LotStorage::Indexed(idx) => {
                for slot in idx.order_index.iter() {
                    if let Some(Some(entry)) = idx.slots.get_mut(slot) {
                        apply(entry);
                    }
                }
            }
        }
        self.post_spread_rejoins.clear();
    }

    /// The target's share is the difference between the two cumulative floors
    /// on either side of it. Earlier lots contribute quantity only. New lots and
    /// quantities rejoined since this relief do not participate in its spread.
    fn materialize_one(
        &self,
        ps: PendingSpread,
        slot: usize,
        target: &TaxLot,
    ) -> Option<Box<TaxLot>> {
        let priced = |before, through, added_cost| {
            let floor = |quantity| {
                checked_mul_div_u256_val(ps.pool_cost, quantity, ps.pool_quantity, Rounding::Down)
                    .unwrap_or(ps.pool_cost)
            };
            let mut lot = target.clone();
            lot.remaining_cost_base = floor(through)
                .saturating_sub(floor(before))
                .saturating_add(added_cost);
            Box::new(lot)
        };
        // Without rejoins, participating quantities still sum to the pool
        // quantity. For a late deque lot subtract the shorter suffix, skipping
        // purchases made since the spread. Keep the same two cumulative floors.
        if let LotStorage::Deque { lots, .. } = &self.storage
            && slot > lots.len() / 2
            && self.post_spread_rejoins.is_empty()
        {
            let through = lots
                .iter()
                .skip(slot.saturating_add(1))
                .filter(|entry| entry.cost_epoch < ps.epoch)
                .try_fold(ps.pool_quantity, |sum, entry| {
                    sum.checked_sub(entry.lot.remaining_quantity)
                })?;
            let before = through.checked_sub(target.remaining_quantity)?;
            return Some(priced(before, through, U256::ZERO));
        }
        let mut before = U256::ZERO;
        for entry in self.iter() {
            if entry.cost_epoch >= ps.epoch {
                continue;
            }
            let (added_qty, added_cost) = self
                .post_spread_rejoins
                .get(&entry.lot.acquisition_seq)
                .filter(|r| r.spread_epoch == ps.epoch)
                .map_or((U256::ZERO, U256::ZERO), |r| (r.added_qty, r.added_cost));
            let qty = entry.lot.remaining_quantity.saturating_sub(added_qty);
            let through = before.saturating_add(qty);
            if entry.lot.acquisition_seq == target.acquisition_seq {
                return Some(priced(before, through, added_cost));
            }
            before = through;
        }
        // A valid target is always present in the same immutable queue.
        None
    }

    /// Returns the open lot for `acquisition_seq` with its exact materialized cost basis.
    fn open_lot_by_seq(&self, acquisition_seq: AcquisitionSeq) -> Option<&TaxLot> {
        if self.len() == 0 {
            return None;
        }
        // A caller following the slice it just moved can read the deque tail
        // directly. Leave the sequence index cold for the next transfer and
        // apply the same deferred spread rules as for an indexed lookup.
        let (slot, entry) = if let LotStorage::Deque { lots, .. } = &self.storage
            && self.seq_index_lazy.get().is_none()
            && let Some(tail) = lots.back()
            && tail.lot.acquisition_seq == acquisition_seq
        {
            (lots.len().saturating_sub(1), tail)
        } else {
            self.get_by_seq(acquisition_seq)?
        };
        if let Some(ps) = self.pending_spread
            && entry.cost_epoch < ps.epoch
        {
            let view = self.materialized.get_or_init(|| SpreadView {
                samples: Some(Box::default()),
                ..SpreadView::default()
            });
            if view.all.get().is_none()
                && let Some(samples) = view.samples.as_deref()
            {
                // Sample at most a quarter of a small queue (at least one lot).
                // A concurrent reader may have filled a slot with a different
                // acquisition, so check its sequence even after initialization.
                for sample in samples.iter().take((self.len() / 4).max(1)) {
                    let Some(lot) = sample
                        .get_or_init(|| self.materialize_one(ps, slot, &entry.lot))
                        .as_deref()
                    else {
                        // Fall back to the full spread if the scan failed.
                        break;
                    };
                    if lot.acquisition_seq == acquisition_seq {
                        return Some(lot);
                    }
                }
            }
            let mat = self.materialize_cached(ps);
            let order = entry.lot.relief_order();
            let idx = mat
                .binary_search_by_key(&order, TaxLot::relief_order)
                .ok()?;
            return mat.get(idx);
        }
        Some(&entry.lot)
    }

    /// Appends references to all currently open lots in this queue (with materialized bases) to
    /// `out`.
    fn push_open_lots<'a>(&'a self, out: &mut Vec<&'a TaxLot>) {
        if let Some(ps) = self.pending_spread {
            let prefix = self.materialize_cached(ps);
            out.extend(prefix);
            if prefix.len() < self.len() {
                // Appended lots have their original bases until the next relief.
                out.extend(self.iter().skip(prefix.len()).map(|entry| &entry.lot));
            }
        } else {
            for entry in self.iter() {
                out.push(&entry.lot);
            }
        }
    }
}

/// Whether a transfer can open all its slices without looking for existing acquisitions.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ArrivalMode {
    Append,
    CheckRejoins,
}

/// What a relief takes from one lot: the relieved quantity and basis, with the lineage of the
/// acquisition the lot descends from.
struct LotSlice {
    /// Id of the lot the slice was taken from (`None` for fully-popped lots until `commit_relief`
    /// moves `TaxLot::lot_id` out with zero cloning).
    lot_id: Option<String>,
    /// Sequence number of the acquisition the lot descends from.
    acquisition_seq: AcquisitionSeq,
    /// Acquisition Unix timestamp in seconds.
    acquired_unix_secs: u64,
    /// Quantity of the acquisition the lot descends from.
    original_quantity: U256,
    /// Quantity relieved.
    quantity: U256,
    /// Basis relieved, in smallest units of `base_currency`.
    cost_base: U256,
}

impl LotSlice {
    /// Builds a slice for a fully-consumed lot whose `lot_id` will be moved out during commit.
    const fn from_consumed_lot(lot: &TaxLot, quantity: U256, cost_base: U256) -> Self {
        Self {
            lot_id: None,
            acquisition_seq: lot.acquisition_seq,
            acquired_unix_secs: lot.acquired_unix_secs,
            original_quantity: lot.original_quantity,
            quantity,
            cost_base,
        }
    }

    /// Builds a slice for a partially-consumed lot that remains open in the queue.
    fn from_partial_lot(lot: &TaxLot, quantity: U256, cost_base: U256) -> Self {
        Self {
            lot_id: Some(lot.lot_id.clone()),
            acquisition_seq: lot.acquisition_seq,
            acquired_unix_secs: lot.acquired_unix_secs,
            original_quantity: lot.original_quantity,
            quantity,
            cost_base,
        }
    }
}

/// Mutation to apply to the matched lot under [`CostBasisMethod::SpecificId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpecificIdAction {
    /// Relieved in full: remove the lot from its queue.
    Remove,
    /// Relieved in part: update the lot's remaining quantity and cost basis in place.
    Update {
        remaining_quantity: U256,
        remaining_cost_base: U256,
    },
}

/// Zero-clone in-place mutation plan computed strictly read-only from `&LotQueue` during
/// [`stage_relief_on_queue`] and applied infallibly by [`commit_relief_on_queue`].
#[derive(Clone, Copy, Debug)]
enum ReliefPlan {
    /// Pop `pop_count` front lots, then optionally update the new front lot in place.
    Fifo {
        pop_count: usize,
        partial_front: Option<(U256, U256)>,
    },
    /// Pop `pop_count` front lots, optionally decrement the new front lot's quantity, and record a
    /// lazy pool spread across remaining lots in O(1).
    WeightedAverage {
        pop_count: usize,
        partial_front_quantity: Option<U256>,
        next_epoch: u64,
        next_pending_spread: Option<PendingSpread>,
    },
    /// Remove or partially update the single lot at `slot`.
    SpecificId {
        slot: usize,
        action: SpecificIdAction,
    },
}

/// Lot relief planned read-only against one `(position, asset)` queue; nothing is committed yet.
/// Relieved slices are written into a caller-owned [`SliceBuf`] to avoid copying `SmallVec` by
/// value across call frames.
#[derive(Clone, Copy, Debug)]
struct StagedRelief {
    /// In-place mutation plan for [`commit_relief_on_queue`].
    plan: ReliefPlan,
    /// Queue's cumulative remaining quantity after commit.
    next_total_remaining: U512,
    /// Queue's cumulative remaining cost basis after commit.
    next_total_remaining_cost: U512,
    /// Total basis relieved.
    relieved_cost: U256,
}

/// How a transferred slice updates the cost basis of the open lot it rejoins.
#[derive(Clone, Copy, Debug)]
enum RejoinCostUpdate {
    /// The target lot's `remaining_cost_base` is already materialized and updated directly.
    Direct(U256),
    /// The target lot participates in an unmaterialized `WeightedAverage` spread; record its
    /// post-spread rejoin delta without forcing a pool-wide flush.
    PostSpread(PostSpreadRejoin),
}

/// A transferred slice that rejoins the destination's open lot of its acquisition.
struct Rejoin {
    /// Slot index of that lot in the destination queue the arrival was planned against.
    slot: usize,
    /// Acquisition sequence of the rejoined lot.
    acquisition_seq: AcquisitionSeq,
    /// Quantity the lot holds once the slice has rejoined it.
    quantity: U256,
    /// Cost-basis update to apply once the slice has rejoined it.
    cost_update: RejoinCostUpdate,
}

/// Arrival of transferred slices, planned against the destination queue as it stands; nothing is
/// committed yet.
struct StagedArrival {
    /// Slices that rejoin an open lot of their acquisition.
    rejoins: Vec<Rejoin>,
    /// Lots the other slices open.
    opens: Vec<TaxLot>,
    /// Destination queue's cumulative remaining quantity after commit.
    next_total_remaining: U512,
    /// Destination queue's cumulative remaining cost basis after commit.
    next_total_remaining_cost: U512,
}

/// Deterministic Cash-Flow & Cost-Basis Lot Ledger (`SPEC-04 §4.3`).
#[derive(Clone, Debug)]
pub struct LotLedger {
    base_currency: AssetId,
    method: CostBasisMethod,
    /// Open lots nested by `position -> asset -> LotQueue` in relief order, at most one lot per
    /// acquisition, enabling O(log P + k) per-position queries without full scans.
    lots: BTreeMap<PositionId, BTreeMap<AssetId, LotQueue>>,
    /// Sum of queue bases. Only acquisitions add basis (at most `u64::MAX` costs of `U256`
    /// each), so it fits in 320 bits. Disposals and distributions subtract the exact
    /// relieved cost. Transfers move that same cost between queues and leave this unchanged.
    portfolio_basis: U512,
    seen_entry_ids: HashSet<String>,
    next_acquisition_seq: AcquisitionSeq,
    journal: Vec<CashFlowEvent>,
    cumulative_realized_pnl: SignedU256,
    cumulative_external_cashflow: SignedU256,
    cumulative_ordinary_income_base: U256,
}

impl LotLedger {
    /// Creates an empty [`LotLedger`] configured with `base_currency` and `method`.
    #[must_use]
    pub fn new(base_currency: AssetId, method: CostBasisMethod) -> Self {
        Self {
            base_currency,
            method,
            lots: BTreeMap::new(),
            portfolio_basis: U512::ZERO,
            seen_entry_ids: HashSet::new(),
            next_acquisition_seq: AcquisitionSeq::FIRST,
            journal: Vec::new(),
            cumulative_realized_pnl: SignedU256::ZERO,
            cumulative_external_cashflow: SignedU256::ZERO,
            cumulative_ordinary_income_base: U256::ZERO,
        }
    }

    /// Returns the configured [`CostBasisMethod`].
    #[must_use]
    pub const fn method(&self) -> CostBasisMethod {
        self.method
    }

    /// Returns the ledger denominator currency.
    #[must_use]
    pub const fn base_currency(&self) -> AssetId {
        self.base_currency
    }

    /// Records a lot acquisition (deposit, rebalance buy, or claimed reward entering inventory).
    ///
    /// The lot gets the next [`AcquisitionSeq`] and takes its place in its position's queue by
    /// acquisition time, not by booking: after every open lot acquired at the same time or
    /// earlier and before every open lot acquired later. `Fifo` and `WeightedAverage` take units
    /// from the front of that queue, so a backdated acquisition is relieved before the lots
    /// booked ahead of it that were acquired later, and acquisitions booked in time order are
    /// relieved in booking order. `SpecificId` relieves the lot the caller names, wherever it
    /// sits in the queue. A [`CashFlowKind::YieldOrIncentiveClaim`] acquisition books its
    /// `cost_base` (the reward's value when claimed) as ordinary income, so the claim keeps the
    /// `PnL` identity of [`Self::verify_pnl_conservation`] balanced (`SPEC-12 §5.1`).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InvalidInput`] if `quantity == 0` or `lot_id` is empty,
    /// [`AccountingError::DuplicateLotId`] if `lot_id` is already used for `(position_id, asset)`,
    /// [`AccountingError::UnsupportedCashFlowKind`] for [`CashFlowKind::Distribution`], or
    /// [`AccountingError::Math`] on 256-bit overflow.
    pub fn record_acquisition(&mut self, req: AcquisitionRequest) -> Result<(), AccountingError> {
        refuse_distribution_kind(LedgerOperation::Acquisition, req.cash_flow_kind)?;
        if req.lot_id.is_empty() || req.quantity.is_zero() {
            return Err(AccountingError::InvalidInput(
                "lot acquisition requires non-empty lot_id and positive quantity".to_owned(),
            ));
        }
        let acquisition_seq = self.next_acquisition_seq;
        let next_acquisition_seq = acquisition_seq.next()?;
        let ext_cf = if req.cash_flow_kind == CashFlowKind::ExternalDeposit {
            SignedU256::positive(req.cost_base)
        } else {
            SignedU256::ZERO
        };
        let next_external_cashflow = self.cumulative_external_cashflow.checked_add(ext_cf)?;
        let income = if req.cash_flow_kind == CashFlowKind::YieldOrIncentiveClaim {
            req.cost_base
        } else {
            U256::ZERO
        };
        let next_ordinary_income = self
            .cumulative_ordinary_income_base
            .checked_add(income)
            .ok_or(KernelMathError::Overflow)?;
        let cost = U512::from(req.cost_base);
        let next_portfolio_basis = self
            .portfolio_basis
            .checked_add(cost)
            .ok_or(KernelMathError::Overflow)?;

        // Single-lookup fast path when the `(position_id, asset)` queue already exists (zero
        // duplicate `BTreeMap` or `HashSet` lookups on hot acquisitions).
        let event = if let Some(queue) = self
            .lots
            .get_mut(&req.position_id)
            .and_then(|by_asset| by_asset.get_mut(&req.asset))
        {
            let totals = queue
                .total_remaining
                .checked_add(U512::from(req.quantity))
                .and_then(|next_rem| {
                    queue
                        .total_remaining_cost
                        .checked_add(cost)
                        .map(|next_cost| (next_rem, next_cost))
                });
            let Some((next_total_remaining, next_total_remaining_cost)) = totals else {
                // Preserve exact error precedence: `DuplicateLotId` wins over `Overflow`.
                if queue.is_lot_id_seen(req.lot_id.as_str()) {
                    return Err(AccountingError::DuplicateLotId {
                        position_id: req.position_id,
                        asset: req.asset,
                        lot_id: req.lot_id,
                    });
                }
                return Err(AccountingError::Math(KernelMathError::Overflow));
            };

            let (lot, event) = build_acquisition_lot_and_event(req, acquisition_seq, ext_cf);
            queue.try_insert_unique_lot(lot)?;
            queue.total_remaining = next_total_remaining;
            queue.total_remaining_cost = next_total_remaining_cost;
            event
        } else {
            let quantity = U512::from(req.quantity);
            let (lot, event) = build_acquisition_lot_and_event(req, acquisition_seq, ext_cf);
            self.insert_lot_into_queue(lot, quantity, cost);
            event
        };
        self.portfolio_basis = next_portfolio_basis;
        self.next_acquisition_seq = next_acquisition_seq;
        self.cumulative_external_cashflow = next_external_cashflow;
        self.cumulative_ordinary_income_base = next_ordinary_income;
        self.journal.push(event);
        Ok(())
    }

    /// Relieves lots for a partial or full disposal using the configured [`CostBasisMethod`].
    ///
    /// `Fifo` relieves the position's lots in relief order (acquisition time, then
    /// [`AcquisitionSeq`]), a lot relieved in part giving up its basis pro rata, rounded down.
    /// `WeightedAverage` relieves `⌊pool basis · quantity / pool quantity⌋` and takes the units in
    /// that same order, so every lot keeps its date and quantity; the relieved and the remaining
    /// basis are each spread over their lots by quantity: in relief order, each lot takes the
    /// step it adds to `⌊basis · cumulative quantity / total quantity⌋`, so the shares sum to the
    /// basis exactly. `SpecificId` relieves the named lot like `Fifo` relieves one.
    ///
    /// Guarantees exact cost-basis conservation AND full atomicity: if any lot relief or checked
    /// arithmetic step fails, no lots, counters, or journal entries are modified.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InsufficientLotQuantity`], [`AccountingError::UnknownLotId`],
    /// [`AccountingError::InvalidInput`] (zero quantity, or `SpecificId` without a lot id),
    /// [`AccountingError::UnsupportedCashFlowKind`] for [`CashFlowKind::Distribution`] (use
    /// [`Self::record_distribution`]), or [`AccountingError::Math`].
    pub fn record_disposal(
        &mut self,
        req: &DisposalRequest,
    ) -> Result<DisposalResult, AccountingError> {
        refuse_distribution_kind(LedgerOperation::Disposal, req.cash_flow_kind)?;
        let ext_cf = if req.cash_flow_kind == CashFlowKind::ExternalWithdrawal {
            SignedU256::negative(req.proceeds_base)
        } else {
            SignedU256::ZERO
        };
        let result = self.relieve_for_proceeds(
            &req.position_id,
            req.asset,
            req.quantity,
            req.specific_lot_id.as_deref(),
            req.proceeds_base,
            ext_cf,
        )?;
        let mut memo = String::with_capacity(32);
        memo.push_str("dispose ");
        write_u256_into(&mut memo, req.quantity);
        self.journal.push(CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(req.position_id.clone()),
            kind: req.cash_flow_kind,
            operation: LedgerOperation::Disposal,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            counterparty: None,
            entry_id: None,
            memo,
        });

        Ok(result)
    }

    /// Records a payout of `quantity` of `asset` from a position to an external recipient
    /// ([`CashFlowKind::Distribution`], `-CF` at `value_base`).
    ///
    /// The value paid out is an external outflow, never a loss: it leaves total `PnL` unchanged.
    /// Lots are relieved with the configured [`CostBasisMethod`], and the price move of the
    /// relieved lots since they were acquired, `value_base - relieved basis`, is realised (zero
    /// for proceeds held in the base currency; negative if the price fell). For a claim lot that
    /// move is measured from the claim, whose value was booked as ordinary income; FIFO and
    /// weighted-average relief may take other lots, so pass `specific_lot_id` on a
    /// [`CostBasisMethod::SpecificId`] ledger to pay out exactly the claim lot. The returned
    /// [`DisposalResult::proceeds_base`] is the value paid out. Atomic like
    /// [`Self::record_disposal`].
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InvalidInput`] for an empty `distribution_id` or a zero
    /// quantity, [`AccountingError::DuplicateEntryId`] for a replayed id, the lot-relief errors of
    /// [`Self::record_disposal`], or [`AccountingError::Math`].
    pub fn record_distribution(
        &mut self,
        req: DistributionRequest,
    ) -> Result<DisposalResult, AccountingError> {
        self.ensure_new_entry_id(&req.distribution_id)?;
        let ext_cf = SignedU256::negative(req.value_base);
        let result = self.relieve_for_proceeds(
            &req.position_id,
            req.asset,
            req.quantity,
            req.specific_lot_id.as_deref(),
            req.value_base,
            ext_cf,
        )?;
        let memo = format!(
            "distribute {} as {} to {}",
            req.quantity, req.distribution_id, req.recipient
        );

        let _inserted = self.seen_entry_ids.insert(req.distribution_id.clone());
        self.journal.push(CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(req.position_id),
            kind: CashFlowKind::Distribution,
            operation: LedgerOperation::Distribution,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            counterparty: Some(req.recipient),
            entry_id: Some(req.distribution_id),
            memo,
        });

        Ok(result)
    }

    /// Moves `quantity` of `asset` and its cost basis from one position to another without
    /// realising `PnL` or touching external cash flow.
    ///
    /// The source lots are relieved with the configured [`CostBasisMethod`]. Each relieved slice
    /// keeps its acquisition's sequence, time and original quantity, and carries the basis it was
    /// relieved at into the destination: it rejoins the destination's open lot of the same
    /// acquisition if there is one, and otherwise opens a lot named `<transfer_id>/<source lot id>`
    /// in its place in the destination's relief order, also when it returns to a position it left
    /// entirely. Lot order, holding periods and specific identification therefore survive a
    /// transfer, and [`Self::open_lot_of`] finds the destination lot of each slice from its
    /// [`ConsumedLot::acquisition_seq`]. Every transfer conserves the ledger's total basis. Under
    /// `Fifo` and `SpecificId` a round trip that brings back every slice it moved changes no later
    /// relief when the positions it passes through held no other slice of those acquisitions; a
    /// slice that joins another slice of its acquisition on the way leaves at the joined lot's
    /// basis pro rata, rounded down, so integer rounding can shift basis between positions. Under
    /// `WeightedAverage` the slices leave at the source position's average cost, so a slice that
    /// passes through a position holding lots that stay there can come back with another basis
    /// (see the [module docs](crate::ledger)). The journal gets a
    /// [`LedgerOperation::TransferOut`] entry for the source and a [`LedgerOperation::TransferIn`]
    /// entry for the destination, both [`CashFlowKind::InternalRebalance`] with zero cash flow and
    /// `transfer_id` as their entry id. Atomic like [`Self::record_disposal`].
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InvalidInput`] for an empty `transfer_id` or a zero quantity,
    /// [`AccountingError::DuplicateEntryId`] for a replayed id, [`AccountingError::SelfTransfer`]
    /// when source and destination are the same position, [`AccountingError::DuplicateLotId`] if
    /// a destination lot id is already taken, or the lot-relief errors of
    /// [`Self::record_disposal`].
    pub fn record_internal_transfer(
        &mut self,
        req: TransferRequest,
    ) -> Result<TransferResult, AccountingError> {
        self.ensure_new_entry_id(&req.transfer_id)?;
        if req.from_position_id == req.to_position_id {
            return Err(AccountingError::SelfTransfer(req.from_position_id));
        }
        let mut slices = SliceBuf::new();
        let relief = self.stage_relief(
            &req.from_position_id,
            req.asset,
            req.quantity,
            req.specific_lot_id.as_deref(),
            &mut slices,
        )?;
        let mode = self
            .lots
            .get_mut(&req.to_position_id)
            .and_then(|by_asset| by_asset.get_mut(&req.asset))
            .map_or(ArrivalMode::Append, |dst| dst.prepare_arrival(&slices));
        // If the destination holds a deferred `WeightedAverage` spread and a rejoin could
        // conservatively overflow `U256`, flush the destination spread in place first (logically a
        // no-op) so `stage_arrival` checks the exact per-lot `checked_add`.
        if mode == ArrivalMode::CheckRejoins
            && self.arrival_rejoin_needs_flush(&req.to_position_id, req.asset, &slices)
            && let Some(dst_queue) = self
                .lots
                .get_mut(&req.to_position_id)
                .and_then(|by_asset| by_asset.get_mut(&req.asset))
        {
            dst_queue.flush_pending_spread();
        }
        let arrival = self.stage_arrival(&req, &slices, mode)?;
        let moved = format!("transfer {} as {}", req.quantity, req.transfer_id);
        let out_memo = format!("{moved} to {}", req.to_position_id);
        let in_memo = format!("{moved} from {}", req.from_position_id);

        // The destination receives all relieved basis, so the portfolio total is unchanged.
        let source = self
            .lots
            .get_mut(&req.from_position_id)
            .and_then(|by_asset| by_asset.get_mut(&req.asset))
            .ok_or(AccountingError::Math(KernelMathError::Underflow))?;
        let consumed_lots = commit_relief_on_queue(source, &relief, &mut slices);
        let _inserted = self.seen_entry_ids.insert(req.transfer_id.clone());
        self.journal.push(internal_transfer_entry(
            req.timestamp_unix_secs,
            req.from_position_id,
            LedgerOperation::TransferOut,
            req.transfer_id.clone(),
            out_memo,
        ));
        self.journal.push(internal_transfer_entry(
            req.timestamp_unix_secs,
            req.to_position_id.clone(),
            LedgerOperation::TransferIn,
            req.transfer_id,
            in_memo,
        ));
        self.commit_arrival(req.to_position_id, req.asset, arrival);

        Ok(TransferResult {
            moved_cost_base: relief.relieved_cost,
            consumed_lots,
        })
    }

    /// Returns total open principal cost basis across all lots for `position_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn remaining_cost_basis_for_position(
        &self,
        position_id: &PositionId,
    ) -> Result<U256, AccountingError> {
        let Some(by_asset) = self.lots.get(position_id) else {
            return Ok(U256::ZERO);
        };
        let mut total = U256::ZERO;
        for queue in by_asset.values() {
            let queue_cost = u512_to_u256(queue.total_remaining_cost)?;
            total = total
                .checked_add(queue_cost)
                .ok_or(KernelMathError::Overflow)?;
        }
        Ok(total)
    }

    /// Returns total open principal cost basis across the entire portfolio in O(1).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    #[expect(
        clippy::missing_const_for_fn,
        reason = "keep the public API independent of how the portfolio basis is stored"
    )]
    pub fn total_remaining_cost_basis(&self) -> Result<U256, AccountingError> {
        // Narrow only on read. Subsequent relief can bring a wide basis back into range.
        u512_to_u256(self.portfolio_basis)
    }

    /// Computes exact unrealized `PnL` (`current_nav_base - remaining_cost_basis`) for the
    /// portfolio.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn unrealized_pnl_base(
        &self,
        current_nav_base: U256,
    ) -> Result<SignedU256, AccountingError> {
        let cost = self.total_remaining_cost_basis()?;
        Ok(SignedU256::from_diff(current_nav_base, cost))
    }

    /// Returns cumulative realized `PnL` across all disposals.
    #[must_use]
    pub const fn cumulative_realized_pnl(&self) -> SignedU256 {
        self.cumulative_realized_pnl
    }

    /// Returns cumulative net external cash flow (`sum(deposits) - sum(withdrawals)`).
    #[must_use]
    pub const fn cumulative_external_cashflow(&self) -> SignedU256 {
        self.cumulative_external_cashflow
    }

    /// Returns cumulative ordinary income: the summed claim-time value of every
    /// [`CashFlowKind::YieldOrIncentiveClaim`] acquisition.
    #[must_use]
    pub const fn cumulative_ordinary_income_base(&self) -> U256 {
        self.cumulative_ordinary_income_base
    }

    /// Borrows the complete cash-flow event journal.
    #[must_use]
    pub fn journal(&self) -> &[CashFlowEvent] {
        &self.journal
    }

    /// Returns the open lot of `position_id` and `asset` that descends from `acquisition_seq`.
    ///
    /// A position holds at most one lot per acquisition, so this names, for example, the
    /// destination lot of a slice moved by [`Self::record_internal_transfer`], given its
    /// [`ConsumedLot::acquisition_seq`].
    #[must_use]
    pub fn open_lot_of(
        &self,
        position_id: &PositionId,
        asset: AssetId,
        acquisition_seq: AcquisitionSeq,
    ) -> Option<&TaxLot> {
        self.lots
            .get(position_id)?
            .get(&asset)?
            .open_lot_by_seq(acquisition_seq)
    }

    /// Returns all currently open tax lots in deterministic chronological acquisition order:
    /// acquisition time, then position, asset and acquisition sequence.
    ///
    /// A position holds one lot per acquisition under every [`CostBasisMethod`], so a
    /// `WeightedAverage` position lists one lot per acquisition too, each with its own date and
    /// original quantity; the lots sum to the position's pooled basis. Each weighted-average
    /// relief resets every lot left in the position to its quantity share of the pool; a lot
    /// acquired since then keeps the basis it was acquired at, and a slice transferred in since
    /// then brings the basis it left its source with.
    #[must_use]
    pub fn open_lots(&self) -> Vec<&TaxLot> {
        let total: usize = self
            .lots
            .values()
            .flat_map(BTreeMap::values)
            .map(LotQueue::len)
            .sum();
        let mut lots: Vec<&TaxLot> = Vec::with_capacity(total);
        for queue in self.lots.values().flat_map(BTreeMap::values) {
            queue.push_open_lots(&mut lots);
            // Within one queue, relief order already is listing order.
            if queue.len() == total {
                return lots;
            }
        }
        lots.sort_by(|a, b| listing_order(a).cmp(&listing_order(b)));
        lots
    }

    /// Verifies the fundamental accounting `PnL` conservation identity (`SPEC-04 §4.3`,
    /// `SPEC-12 §5.1`):
    /// `RealizedPnL + UnrealizedPnL + OrdinaryIncome == EndNAV - StartNAV - NetExternalCashFlow`
    /// (when `StartNAV` is `0` for a fresh ledger initialized before first deposit).
    ///
    /// A claimed reward enters inventory with its claim-time value as cost basis, so without the
    /// ordinary-income term the identity would be off by exactly that value. The terms, with
    /// `UnrealizedPnL` taken as `EndNAV` less every open lot's basis, are summed exactly in 512
    /// bits: terms of opposite sign cancel however large they are, so the check never fails on a
    /// ledger whose counters every booking kept within 256 bits.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] if the 512-bit sum overflows, which would take 2^256
    /// open lots.
    pub fn verify_pnl_conservation(
        &self,
        start_nav_base: U256,
        end_nav_base: U256,
    ) -> Result<bool, AccountingError> {
        // ΔNAV − CF − (realised + unrealised + income) == 0, with unrealised = EndNAV − open basis.
        let mut gap = ExactSum::default();
        for term in [
            SignedU256::from_diff(end_nav_base, start_nav_base),
            self.cumulative_external_cashflow.negate(),
            self.cumulative_realized_pnl.negate(),
            SignedU256::negative(end_nav_base),
            SignedU256::negative(self.cumulative_ordinary_income_base),
        ] {
            gap.add(term)?;
        }
        // Recompute independently so this also detects drift in the running portfolio basis.
        let mut queue_basis = U512::ZERO;
        for queue in self.lots.values().flat_map(BTreeMap::values) {
            queue_basis = queue_basis
                .checked_add(queue.total_remaining_cost)
                .ok_or(KernelMathError::Overflow)?;
        }
        gap.add_u512_positive(queue_basis)?;
        Ok(gap.is_zero() && queue_basis == self.portfolio_basis)
    }
}

impl LotLedger {
    /// Looks up the queue for `(position_id, asset)` without cloning `position_id`.
    fn get_queue(&self, position_id: &PositionId, asset: AssetId) -> Option<&LotQueue> {
        self.lots.get(position_id)?.get(&asset)
    }

    /// Returns `true` iff any slice in `slices` rejoins a lot participating in an unmaterialized
    /// `WeightedAverage` spread on `(to_position_id, asset)` whose conservative cost sum could
    /// overflow `U256`.
    fn arrival_rejoin_needs_flush(
        &self,
        to_position_id: &PositionId,
        asset: AssetId,
        slices: &[LotSlice],
    ) -> bool {
        let Some(queue) = self.get_queue(to_position_id, asset) else {
            return false;
        };
        let Some(ps) = queue.pending_spread else {
            return false;
        };
        slices.iter().any(|slice| {
            let Some((_, entry)) = queue.get_by_seq(slice.acquisition_seq) else {
                return false;
            };
            if entry.cost_epoch >= ps.epoch {
                return false;
            }
            let prev_added_cost = queue
                .post_spread_rejoins
                .get(&slice.acquisition_seq)
                .filter(|r| r.spread_epoch == ps.epoch)
                .map_or(U256::ZERO, |r| r.added_cost);
            ps.pool_cost
                .checked_add(prev_added_cost)
                .and_then(|sum| sum.checked_add(slice.cost_base))
                .is_none()
        })
    }

    /// Inserts `lot` into its `(position_id, asset)` queue, records its indices, and sets its
    /// pre-checked cumulative totals in a single tree lookup.
    fn insert_lot_into_queue(
        &mut self,
        lot: TaxLot,
        next_total_remaining: U512,
        next_total_remaining_cost: U512,
    ) {
        let asset = lot.asset;
        let method = self.method;
        if let Some(by_asset) = self.lots.get_mut(&lot.position_id) {
            let queue = by_asset
                .entry(asset)
                .or_insert_with(|| LotQueue::for_method(method));
            queue.insert_lot(lot);
            queue.total_remaining = next_total_remaining;
            queue.total_remaining_cost = next_total_remaining_cost;
        } else {
            let pos_key = lot.position_id.clone();
            let mut queue = LotQueue::for_method(method);
            queue.total_remaining = next_total_remaining;
            queue.total_remaining_cost = next_total_remaining_cost;
            queue.insert_lot(lot);
            let mut by_asset = BTreeMap::new();
            let _prev = by_asset.insert(asset, queue);
            let _prev_pos = self.lots.insert(pos_key, by_asset);
        }
    }

    /// Refuses an empty or already booked distribution/transfer id.
    fn ensure_new_entry_id(&self, entry_id: &str) -> Result<(), AccountingError> {
        if entry_id.is_empty() {
            return Err(AccountingError::InvalidInput(
                "distribution and transfer ids must be non-empty".to_owned(),
            ));
        }
        if self.seen_entry_ids.contains(entry_id) {
            return Err(AccountingError::DuplicateEntryId(entry_id.to_owned()));
        }
        Ok(())
    }

    /// A disposal or distribution removes basis from the portfolio. Check all three
    /// ledger counters before committing the same staged relief to the queue.
    fn relieve_for_proceeds(
        &mut self,
        position_id: &PositionId,
        asset: AssetId,
        quantity: U256,
        specific_lot_id: Option<&str>,
        proceeds_base: U256,
        ext_cf: SignedU256,
    ) -> Result<DisposalResult, AccountingError> {
        let target = self
            .lots
            .get_mut(position_id)
            .and_then(|by_asset| by_asset.get_mut(&asset));
        let mut slices = SliceBuf::new();
        let staged = stage_relief_on_queue(
            self.method,
            target.as_deref(),
            position_id,
            asset,
            quantity,
            specific_lot_id,
            &mut slices,
        )?;

        let realized_pnl_base = SignedU256::from_diff(proceeds_base, staged.relieved_cost);
        let next_realized_pnl = self
            .cumulative_realized_pnl
            .checked_add(realized_pnl_base)?;
        let next_external_cashflow = self.cumulative_external_cashflow.checked_add(ext_cf)?;
        let next_portfolio_basis = self
            .portfolio_basis
            .checked_sub(U512::from(staged.relieved_cost))
            .ok_or(KernelMathError::Underflow)?;

        let target = target.ok_or(AccountingError::Math(KernelMathError::Underflow))?;
        let consumed_lots = commit_relief_on_queue(target, &staged, &mut slices);
        self.portfolio_basis = next_portfolio_basis;
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
        Ok(DisposalResult {
            relieved_cost_base: staged.relieved_cost,
            proceeds_base,
            realized_pnl_base,
            consumed_lots,
        })
    }

    /// Plans relief of `quantity` from `(position_id, asset)` with the configured
    /// [`CostBasisMethod`] strictly read-only without cloning the lot queue, so a failure leaves
    /// the ledger untouched.
    fn stage_relief(
        &self,
        position_id: &PositionId,
        asset: AssetId,
        quantity: U256,
        specific_lot_id: Option<&str>,
        slices: &mut SliceBuf,
    ) -> Result<StagedRelief, AccountingError> {
        stage_relief_on_queue(
            self.method,
            self.get_queue(position_id, asset),
            position_id,
            asset,
            quantity,
            specific_lot_id,
            slices,
        )
    }

    /// Plans the arrival of transferred `slices` in the queue under `(to_position_id, asset)`
    /// without changing it: a slice rejoins the open lot of its acquisition if the queue holds
    /// one, and otherwise opens a lot named `<transfer_id>/<source lot id>`. Every checked sum and
    /// lot-id check happens here, so [`Self::commit_arrival`] cannot fail.
    ///
    /// The slices come from distinct lots of one queue, whose ids are distinct, and one transfer
    /// id prefixes them all, so the ids this plan opens are distinct among themselves; only a
    /// collision with an id the destination has already used needs a check, one set lookup per
    /// opened lot.
    fn stage_arrival(
        &self,
        req: &TransferRequest,
        slices: &[LotSlice],
        mode: ArrivalMode,
    ) -> Result<StagedArrival, AccountingError> {
        let may_rejoin = mode == ArrivalMode::CheckRejoins;
        let from_position_id = &req.from_position_id;
        let to_position_id = &req.to_position_id;
        let asset = req.asset;
        let transfer_id = &req.transfer_id;
        let specific_lot_id = req.specific_lot_id.as_deref();
        let source_queue = self.get_queue(from_position_id, asset);
        let mut source_iter =
            (self.method != CostBasisMethod::SpecificId).then(|| source_queue.map(LotQueue::iter));
        let queue = self.get_queue(to_position_id, asset);
        let (mut next_total_remaining, mut next_total_remaining_cost) = queue
            .map_or((U512::ZERO, U512::ZERO), |q| {
                (q.total_remaining, q.total_remaining_cost)
            });
        let mut rejoins = Vec::new();
        let mut opens: Vec<TaxLot> = Vec::with_capacity(if may_rejoin { 0 } else { slices.len() });
        for slice in slices {
            // Advance lockstep source iterator even when the slice rejoins the destination so it
            // stays aligned with the remaining FIFO/WeightedAverage slices.
            let lockstep_entry = source_iter
                .as_mut()
                .and_then(|opt| opt.as_mut())
                .and_then(Iterator::next);
            next_total_remaining = next_total_remaining
                .checked_add(U512::from(slice.quantity))
                .ok_or(KernelMathError::Overflow)?;
            next_total_remaining_cost = next_total_remaining_cost
                .checked_add(U512::from(slice.cost_base))
                .ok_or(KernelMathError::Overflow)?;
            // The slices descend from distinct acquisitions, so a lot this plan opens is never the
            // open lot of a later slice's acquisition, and the unchanged queue decides each one.
            if may_rejoin
                && let Some(dst) = queue
                && let Some((slot, entry)) = dst.get_by_seq(slice.acquisition_seq)
            {
                rejoins.push(stage_rejoin(dst, slot, entry, slice)?);
                continue;
            }
            let source_lot_id = slice
                .lot_id
                .as_deref()
                .or_else(|| {
                    lockstep_entry
                        .filter(|entry| entry.lot.acquisition_seq == slice.acquisition_seq)
                        .map(|entry| entry.lot.lot_id.as_str())
                })
                .or(specific_lot_id)
                .or_else(|| {
                    source_queue
                        .and_then(|src| src.get_by_seq(slice.acquisition_seq))
                        .map(|(_, entry)| entry.lot.lot_id.as_str())
                })
                .unwrap_or("");
            let derived_lot_id = build_derived_lot_id(transfer_id, source_lot_id);
            // Distinct from the other opened ids by construction; only the destination's can clash.
            if queue.is_some_and(|q| q.is_lot_id_seen(&derived_lot_id)) {
                return Err(AccountingError::DuplicateLotId {
                    position_id: to_position_id.clone(),
                    asset,
                    lot_id: derived_lot_id,
                });
            }
            opens.push(TaxLot {
                lot_id: derived_lot_id,
                position_id: to_position_id.clone(),
                asset,
                acquisition_seq: slice.acquisition_seq,
                acquired_unix_secs: slice.acquired_unix_secs,
                original_quantity: slice.original_quantity,
                remaining_quantity: slice.quantity,
                remaining_cost_base: slice.cost_base,
            });
        }
        Ok(StagedArrival {
            rejoins,
            opens,
            next_total_remaining,
            next_total_remaining_cost,
        })
    }

    /// Writes a planned arrival to the queue under `(to_position_id, asset)`: each rejoined lot
    /// takes its new totals at its slot, and each opened lot goes into its relief-order slot.
    /// Cannot fail: nothing changes the queue between [`Self::stage_arrival`] and this write, so
    /// every slot still holds its acquisition's lot.
    fn commit_arrival(
        &mut self,
        to_position_id: PositionId,
        asset: AssetId,
        arrival: StagedArrival,
    ) {
        let method = self.method;
        let queue = self
            .lots
            .entry(to_position_id)
            .or_default()
            .entry(asset)
            .or_insert_with(|| LotQueue::for_method(method));
        if queue.materialized.get().is_some() {
            let _ = queue.materialized.take();
        }
        for Rejoin {
            slot,
            acquisition_seq,
            quantity,
            cost_update,
        } in arrival.rejoins
        {
            if let Some(entry) = queue.slot_mut(slot) {
                entry.lot.remaining_quantity = quantity;
                match cost_update {
                    RejoinCostUpdate::Direct(cost_base) => {
                        entry.lot.remaining_cost_base = cost_base;
                    }
                    RejoinCostUpdate::PostSpread(rejoin) => {
                        let _ = queue.post_spread_rejoins.insert(acquisition_seq, rejoin);
                    }
                }
            }
        }
        queue.reserve_additional(arrival.opens.len());
        for lot in arrival.opens {
            queue.insert_lot(lot);
        }
        queue.total_remaining = arrival.next_total_remaining;
        queue.total_remaining_cost = arrival.next_total_remaining_cost;
    }
}

/// Stages one transferred slice rejoining an open lot of the same acquisition in `dst`.
fn stage_rejoin(
    dst: &LotQueue,
    slot: usize,
    entry: &QueueLot,
    slice: &LotSlice,
) -> Result<Rejoin, AccountingError> {
    let quantity = entry
        .lot
        .remaining_quantity
        .checked_add(slice.quantity)
        .ok_or(KernelMathError::Overflow)?;
    let cost_update = if let Some(ps) = dst.pending_spread
        && entry.cost_epoch < ps.epoch
    {
        let (prev_q, prev_c) = dst
            .post_spread_rejoins
            .get(&slice.acquisition_seq)
            .filter(|r| r.spread_epoch == ps.epoch)
            .map_or((U256::ZERO, U256::ZERO), |r| (r.added_qty, r.added_cost));
        RejoinCostUpdate::PostSpread(PostSpreadRejoin {
            spread_epoch: ps.epoch,
            added_qty: prev_q
                .checked_add(slice.quantity)
                .ok_or(KernelMathError::Overflow)?,
            added_cost: prev_c
                .checked_add(slice.cost_base)
                .ok_or(KernelMathError::Overflow)?,
        })
    } else {
        RejoinCostUpdate::Direct(
            entry
                .lot
                .remaining_cost_base
                .checked_add(slice.cost_base)
                .ok_or(KernelMathError::Overflow)?,
        )
    };
    Ok(Rejoin {
        slot,
        acquisition_seq: slice.acquisition_seq,
        quantity,
        cost_update,
    })
}

/// Builds `<transfer_id>/<source_lot_id>` in a single pre-sized allocation.
#[inline]
fn build_derived_lot_id(transfer_id: &str, source_lot_id: &str) -> String {
    let mut out = String::with_capacity(
        transfer_id
            .len()
            .saturating_add(1)
            .saturating_add(source_lot_id.len()),
    );
    out.push_str(transfer_id);
    out.push('/');
    out.push_str(source_lot_id);
    out
}

/// Builds the new [`TaxLot`] and matching [`CashFlowEvent`] for an acquisition.
fn build_acquisition_lot_and_event(
    req: AcquisitionRequest,
    acquisition_seq: AcquisitionSeq,
    ext_cf: SignedU256,
) -> (TaxLot, CashFlowEvent) {
    let mut memo = String::with_capacity(12usize.saturating_add(req.lot_id.len()));
    memo.push_str("acquire lot ");
    memo.push_str(&req.lot_id);

    let lot = TaxLot {
        lot_id: req.lot_id,
        position_id: req.position_id,
        asset: req.asset,
        acquisition_seq,
        acquired_unix_secs: req.timestamp_unix_secs,
        original_quantity: req.quantity,
        remaining_quantity: req.quantity,
        remaining_cost_base: req.cost_base,
    };
    let event = CashFlowEvent {
        timestamp_unix_secs: req.timestamp_unix_secs,
        position_id: Some(lot.position_id.clone()),
        kind: req.cash_flow_kind,
        operation: LedgerOperation::Acquisition,
        external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
        counterparty: None,
        entry_id: Some(lot.lot_id.clone()),
        memo,
    };
    (lot, event)
}

/// Plans relief of `quantity` strictly read-only against a single looked-up queue, appending
/// relieved slices into caller-owned `slices` without copying `SliceBuf` by value.
fn stage_relief_on_queue(
    method: CostBasisMethod,
    current: Option<&LotQueue>,
    position_id: &PositionId,
    asset: AssetId,
    quantity: U256,
    specific_lot_id: Option<&str>,
    slices: &mut SliceBuf,
) -> Result<StagedRelief, AccountingError> {
    if quantity.is_zero() {
        return Err(AccountingError::InvalidInput(
            "relieved lot quantity must be positive".to_owned(),
        ));
    }
    let insufficient = |available| AccountingError::InsufficientLotQuantity {
        position_id: position_id.clone(),
        asset,
        requested: quantity,
        available,
    };
    let current = current.ok_or_else(|| insufficient(U256::ZERO))?;
    let available = u512_to_u256(current.total_remaining)?;
    if available < quantity {
        return Err(insufficient(available));
    }
    let (plan, relieved_cost) = match method {
        CostBasisMethod::Fifo => plan_fifo(current, quantity, slices)?,
        CostBasisMethod::WeightedAverage => {
            plan_weighted_average(current, quantity, available, slices)?
        }
        CostBasisMethod::SpecificId => {
            let target_id = specific_lot_id.ok_or_else(|| {
                AccountingError::InvalidInput(
                    "SpecificId cost-basis relief requires specific_lot_id".to_owned(),
                )
            })?;
            plan_specific_id(current, target_id, quantity, insufficient, slices)?
        }
    };
    let next_total_remaining = current
        .total_remaining
        .checked_sub(U512::from(quantity))
        .ok_or(KernelMathError::Underflow)?;
    let next_total_remaining_cost = current
        .total_remaining_cost
        .checked_sub(U512::from(relieved_cost))
        .ok_or(KernelMathError::Underflow)?;
    Ok(StagedRelief {
        plan,
        next_total_remaining,
        next_total_remaining_cost,
        relieved_cost,
    })
}

/// Applies a staged [`ReliefPlan`] in-place to `target` without a second map lookup.
fn commit_relief_on_queue(
    target: &mut LotQueue,
    staged: &StagedRelief,
    slices: &mut SliceBuf,
) -> Vec<ConsumedLot> {
    if target.materialized.get().is_some() {
        let _ = target.materialized.take();
    }
    let mut consumed = Vec::with_capacity(slices.len());
    match staged.plan {
        ReliefPlan::Fifo {
            pop_count,
            partial_front,
        } => {
            let mut slice_iter = slices.drain(..);
            pop_front_consumed(target, pop_count, &mut slice_iter, &mut consumed);
            if let Some((rem_qty, rem_cost)) = partial_front
                && let Some(front) = target.front_mut()
            {
                front.lot.remaining_quantity = rem_qty;
                front.lot.remaining_cost_base = rem_cost;
            }
            push_remaining_slices(&mut consumed, slice_iter);
        }
        ReliefPlan::WeightedAverage {
            pop_count,
            partial_front_quantity,
            next_epoch,
            next_pending_spread,
        } => {
            let mut slice_iter = slices.drain(..);
            pop_front_consumed(target, pop_count, &mut slice_iter, &mut consumed);
            if let Some(rem_qty) = partial_front_quantity
                && let Some(front) = target.front_mut()
            {
                front.lot.remaining_quantity = rem_qty;
            }
            target.current_epoch = next_epoch;
            target.pending_spread = next_pending_spread;
            target.post_spread_rejoins.clear();
            push_remaining_slices(&mut consumed, slice_iter);
        }
        ReliefPlan::SpecificId { slot, action } => match action {
            SpecificIdAction::Remove => {
                let popped_id = target.remove_slot(slot).map_or_default(|lot| lot.lot_id);
                if let Some(slice) = slices.drain(..).next() {
                    consumed.push(consumed_lot_with_id(popped_id, &slice));
                }
            }
            SpecificIdAction::Update {
                remaining_quantity,
                remaining_cost_base,
            } => {
                if let Some(entry) = target.slot_mut(slot) {
                    entry.lot.remaining_quantity = remaining_quantity;
                    entry.lot.remaining_cost_base = remaining_cost_base;
                }
                push_remaining_slices(&mut consumed, slices.drain(..));
            }
        },
    }
    target.total_remaining = staged.next_total_remaining;
    target.total_remaining_cost = staged.next_total_remaining_cost;
    consumed
}

/// Sort key of [`LotLedger::open_lots`].
const fn listing_order(lot: &TaxLot) -> (u64, &PositionId, AssetId, AcquisitionSeq) {
    (
        lot.acquired_unix_secs,
        &lot.position_id,
        lot.asset,
        lot.acquisition_seq,
    )
}

/// Refuses [`CashFlowKind::Distribution`] in an acquisition or a disposal: only
/// [`LotLedger::record_distribution`] books it, because only it carries the recipient.
fn refuse_distribution_kind(
    operation: LedgerOperation,
    kind: CashFlowKind,
) -> Result<(), AccountingError> {
    if kind == CashFlowKind::Distribution {
        return Err(AccountingError::UnsupportedCashFlowKind { operation, kind });
    }
    Ok(())
}

/// Journal entry for one leg of an internal transfer: zero cash flow, no counterparty.
fn internal_transfer_entry(
    timestamp_unix_secs: u64,
    position_id: PositionId,
    operation: LedgerOperation,
    transfer_id: String,
    memo: String,
) -> CashFlowEvent {
    CashFlowEvent {
        timestamp_unix_secs,
        position_id: Some(position_id),
        kind: CashFlowKind::InternalRebalance,
        operation,
        external_cashflow_base_raw: SignedU256::ZERO.to_raw_signed_string(),
        counterparty: None,
        entry_id: Some(transfer_id),
        memo,
    }
}

/// Builds a [`ConsumedLot`] from a [`LotSlice`] and an owned `lot_id`.
const fn consumed_lot_with_id(lot_id: String, slice: &LotSlice) -> ConsumedLot {
    ConsumedLot {
        lot_id,
        acquisition_seq: slice.acquisition_seq,
        acquired_unix_secs: slice.acquired_unix_secs,
        quantity: slice.quantity,
        cost_basis_relieved_base: slice.cost_base,
    }
}

/// Pops `pop_count` fully-consumed lots from `queue`, moving each lot's `lot_id` directly into
/// `consumed` alongside the matching staged [`LotSlice`] without cloning.
#[inline]
fn pop_front_consumed(
    queue: &mut LotQueue,
    pop_count: usize,
    slices: &mut impl Iterator<Item = LotSlice>,
    consumed: &mut Vec<ConsumedLot>,
) {
    if pop_count == 0 {
        return;
    }
    match &mut queue.storage {
        LotStorage::Deque { lots, .. } => {
            for _ in 0..pop_count {
                if let (Some(entry), Some(slice)) = (lots.pop_front(), slices.next()) {
                    if let Some(active) = queue.seq_index_active.as_mut() {
                        let _ = active.remove(&entry.lot.acquisition_seq);
                    }
                    consumed.push(consumed_lot_with_id(entry.lot.lot_id, &slice));
                }
            }
        }
        LotStorage::Indexed(idx) => {
            for _ in 0..pop_count {
                if let Some(slot) = idx.order_index.pop_front()
                    && let Some(entry) = idx.slots.get_mut(slot).and_then(Option::take)
                    && let Some(slice) = slices.next()
                {
                    idx.free_slots.push(slot);
                    if let Some(active) = queue.seq_index_active.as_mut() {
                        let _ = active.remove(&entry.lot.acquisition_seq);
                    }
                    consumed.push(consumed_lot_with_id(entry.lot.lot_id, &slice));
                }
            }
        }
    }
    if let Some(index) = queue.seq_index_lazy.get() {
        // Deque pops leave a contiguous suffix of the indexed lots. Drop the map
        // once a third has retired so successive rebuilds shrink geometrically.
        if let LotStorage::Deque { lots, .. } = &queue.storage
            && index.len().saturating_sub(lots.len()) < index.len().div_ceil(3)
        {
            return;
        }
        let _ = queue.seq_index_lazy.take();
    }
}

/// Appends remaining (partial) slices carrying owned `lot_id`s into `consumed`.
#[inline]
fn push_remaining_slices(consumed: &mut Vec<ConsumedLot>, slices: impl Iterator<Item = LotSlice>) {
    for mut slice in slices {
        let lot_id = slice.lot_id.take().unwrap_or_default();
        consumed.push(consumed_lot_with_id(lot_id, &slice));
    }
}

/// Plans FIFO relief of `quantity` strictly read-only from `queue`, oldest lot first; a lot
/// relieved in part gives up its own basis pro rata, rounded down.
fn plan_fifo(
    queue: &LotQueue,
    quantity: U256,
    slices: &mut SliceBuf,
) -> Result<(ReliefPlan, U256), AccountingError> {
    let mut relieved_cost = U256::ZERO;
    let mut outstanding = quantity;
    let mut pop_count: usize = 0;
    let mut partial_front: Option<(U256, U256)> = None;

    for entry in queue.iter() {
        if outstanding.is_zero() {
            break;
        }
        let lot = &entry.lot;
        let slice = if lot.remaining_quantity <= outstanding {
            pop_count = pop_count.saturating_add(1);
            LotSlice::from_consumed_lot(lot, lot.remaining_quantity, lot.remaining_cost_base)
        } else {
            let cost = checked_mul_div_u256_val(
                lot.remaining_cost_base,
                outstanding,
                lot.remaining_quantity,
                Rounding::Down,
            )?;
            let rem_qty = lot
                .remaining_quantity
                .checked_sub(outstanding)
                .ok_or(KernelMathError::Underflow)?;
            let rem_cost = lot
                .remaining_cost_base
                .checked_sub(cost)
                .ok_or(KernelMathError::Underflow)?;
            partial_front = Some((rem_qty, rem_cost));
            LotSlice::from_partial_lot(lot, outstanding, cost)
        };
        outstanding = outstanding
            .checked_sub(slice.quantity)
            .ok_or(KernelMathError::Underflow)?;
        relieved_cost = relieved_cost
            .checked_add(slice.cost_base)
            .ok_or(KernelMathError::Overflow)?;
        slices.push(slice);
    }
    if !outstanding.is_zero() {
        return Err(AccountingError::Math(KernelMathError::Underflow));
    }
    Ok((
        ReliefPlan::Fifo {
            pop_count,
            partial_front,
        },
        relieved_cost,
    ))
}

/// Plans weighted-average relief of `quantity` from a pool holding `pool_quantity` strictly
/// read-only: the relieved basis is `⌊pool basis · quantity / pool_quantity⌋` (the whole basis for
/// the whole pool). The units leave oldest lot first, so every lot keeps its own acquisition date
/// and quantity, and the relieved and the remaining basis are each spread over their lots by
/// quantity.
fn plan_weighted_average(
    queue: &LotQueue,
    quantity: U256,
    pool_quantity: U256,
    slices: &mut SliceBuf,
) -> Result<(ReliefPlan, U256), AccountingError> {
    let pool_cost = u512_to_u256(queue.total_remaining_cost)?;
    let relieved_cost =
        checked_mul_div_u256_val(pool_cost, quantity, pool_quantity, Rounding::Down)?;
    let remaining_cost = pool_cost
        .checked_sub(relieved_cost)
        .ok_or(KernelMathError::Underflow)?;
    let remaining_quantity = pool_quantity
        .checked_sub(quantity)
        .ok_or(KernelMathError::Underflow)?;
    let next_epoch = queue
        .current_epoch
        .checked_add(1)
        .ok_or(KernelMathError::Overflow)?;

    let mut outstanding = quantity;
    let mut pop_count: usize = 0;
    let mut partial_front_quantity: Option<U256> = None;

    for entry in queue.iter() {
        if outstanding.is_zero() {
            break;
        }
        let lot = &entry.lot;
        let slice = if lot.remaining_quantity <= outstanding {
            pop_count = pop_count.saturating_add(1);
            LotSlice::from_consumed_lot(lot, lot.remaining_quantity, U256::ZERO)
        } else {
            let rem = lot
                .remaining_quantity
                .checked_sub(outstanding)
                .ok_or(KernelMathError::Underflow)?;
            partial_front_quantity = Some(rem);
            LotSlice::from_partial_lot(lot, outstanding, U256::ZERO)
        };
        outstanding = outstanding
            .checked_sub(slice.quantity)
            .ok_or(KernelMathError::Underflow)?;
        slices.push(slice);
    }
    if !outstanding.is_zero() {
        return Err(AccountingError::Math(KernelMathError::Underflow));
    }

    if let [single] = slices.as_mut_slice() {
        single.cost_base = relieved_cost;
    } else {
        spread_cost(
            slices
                .iter_mut()
                .map(|slice| (slice.quantity, &mut slice.cost_base)),
            quantity,
            relieved_cost,
        )?;
    }

    let next_pending_spread = (!remaining_quantity.is_zero()).then_some(PendingSpread {
        epoch: next_epoch,
        pool_quantity: remaining_quantity,
        pool_cost: remaining_cost,
    });

    Ok((
        ReliefPlan::WeightedAverage {
            pop_count,
            partial_front_quantity,
            next_epoch,
            next_pending_spread,
        },
        relieved_cost,
    ))
}

/// Spreads `cost` over `shares`, `(quantity, basis)` pairs whose quantities sum to `quantity`, in
/// proportion to their quantity and without dust: in order, each basis is set to the step its
/// share adds to `⌊cost · cumulative quantity / quantity⌋`, so the bases sum to `cost` exactly.
fn spread_cost<'a>(
    shares: impl IntoIterator<Item = (U256, &'a mut U256)>,
    quantity: U256,
    cost: U256,
) -> Result<(), AccountingError> {
    let mut cumulative_quantity = U256::ZERO;
    let mut spread = U256::ZERO;
    for (share_quantity, basis) in shares {
        cumulative_quantity = cumulative_quantity
            .checked_add(share_quantity)
            .ok_or(KernelMathError::Overflow)?;
        let through =
            checked_mul_div_u256_val(cost, cumulative_quantity, quantity, Rounding::Down)?;
        *basis = through
            .checked_sub(spread)
            .ok_or(KernelMathError::Underflow)?;
        spread = through;
    }
    Ok(())
}

/// Plans `SpecificId` relief of `quantity` strictly read-only from the lot named `lot_id`, which
/// gives up its own basis pro rata, rounded down (all of it when relieved in full).
fn plan_specific_id(
    queue: &LotQueue,
    lot_id: &str,
    quantity: U256,
    insufficient: impl FnOnce(U256) -> AccountingError,
    slices: &mut SliceBuf,
) -> Result<(ReliefPlan, U256), AccountingError> {
    let unknown = || AccountingError::UnknownLotId(lot_id.to_owned());
    let (slot, entry) = queue.get_by_lot_id(lot_id).ok_or_else(unknown)?;
    let lot = &entry.lot;
    let (action, slice) = match lot.remaining_quantity.cmp(&quantity) {
        Ordering::Less => return Err(insufficient(lot.remaining_quantity)),
        Ordering::Equal => (
            SpecificIdAction::Remove,
            LotSlice::from_consumed_lot(lot, lot.remaining_quantity, lot.remaining_cost_base),
        ),
        Ordering::Greater => {
            let cost = checked_mul_div_u256_val(
                lot.remaining_cost_base,
                quantity,
                lot.remaining_quantity,
                Rounding::Down,
            )?;
            let rem_qty = lot
                .remaining_quantity
                .checked_sub(quantity)
                .ok_or(KernelMathError::Underflow)?;
            let rem_cost = lot
                .remaining_cost_base
                .checked_sub(cost)
                .ok_or(KernelMathError::Underflow)?;
            (
                SpecificIdAction::Update {
                    remaining_quantity: rem_qty,
                    remaining_cost_base: rem_cost,
                },
                LotSlice::from_partial_lot(lot, quantity, cost),
            )
        }
    };
    let relieved_cost = slice.cost_base;
    slices.push(slice);
    Ok((ReliefPlan::SpecificId { slot, action }, relieved_cost))
}

/// Converts a 512-bit accumulator into `U256`, failing with [`KernelMathError::Overflow`]
/// if any upper limb is non-zero.
const fn u512_to_u256(value: U512) -> Result<U256, AccountingError> {
    let [l0, l1, l2, l3, h0, h1, h2, h3] = *value.as_limbs();
    if (h0 | h1 | h2 | h3) != 0 {
        return Err(AccountingError::Math(KernelMathError::Overflow));
    }
    Ok(U256::from_limbs([l0, l1, l2, l3]))
}

/// Exact sum of signed 256-bit terms: positive and negative terms accumulate apart in 512 bits,
/// so terms of opposite sign cancel exactly however large the partial sums grow.
#[derive(Default)]
struct ExactSum {
    positive: U512,
    negative: U512,
}

impl ExactSum {
    /// Adds `term`.
    fn add(&mut self, term: SignedU256) -> Result<(), AccountingError> {
        let side = match term.sign() {
            Sign::Positive => &mut self.positive,
            Sign::Negative => &mut self.negative,
        };
        *side = side
            .checked_add(U512::from(term.magnitude()))
            .ok_or(KernelMathError::Overflow)?;
        Ok(())
    }

    /// Adds a pre-summed non-negative 512-bit total to the positive accumulator.
    fn add_u512_positive(&mut self, value: U512) -> Result<(), AccountingError> {
        self.positive = self
            .positive
            .checked_add(value)
            .ok_or(KernelMathError::Overflow)?;
        Ok(())
    }

    /// Returns `true` iff the terms sum to zero.
    fn is_zero(&self) -> bool {
        self.positive == self.negative
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{U256, address};
    use hpm_domain::{AssetId, Chain, CostBasisMethod, PositionId};
    use hpm_kernel::KernelMathError;

    use super::{
        AccountingError, AcquisitionRequest, AcquisitionSeq, CashFlowKind, DisposalRequest,
        LotLedger, LotQueue, LotStorage, TransferRequest,
    };

    const ASSET: AssetId = AssetId::native(Chain::Base);

    fn position() -> PositionId {
        PositionId::new("inventory").expect("position")
    }

    fn queue(ledger: &LotLedger) -> &LotQueue {
        ledger
            .get_queue(&position(), ASSET)
            .expect("inventory queue")
    }

    fn buy(id: &str, time: u64) -> AcquisitionRequest {
        AcquisitionRequest {
            lot_id: id.to_owned(),
            position_id: position(),
            asset: ASSET,
            timestamp_unix_secs: time,
            quantity: U256::from(10),
            cost_base: U256::from(time),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        }
    }

    fn sell(id: &str, quantity: u64) -> DisposalRequest {
        DisposalRequest {
            position_id: position(),
            asset: ASSET,
            timestamp_unix_secs: 200,
            quantity: U256::from(quantity),
            proceeds_base: U256::from(100),
            specific_lot_id: Some(id.to_owned()),
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        }
    }

    // Inspect before the next public lookup, which would otherwise hide a discarded index.
    fn assert_lazy_index(ledger: &LotLedger) {
        let q = queue(ledger);
        assert!(q.seq_index_active.is_none());
        let index = q.seq_index_lazy.get().expect("warm sequence index");
        assert_eq!(index.len(), q.len());
        assert_eq!(index, &q.build_seq_index());
    }

    #[test]
    fn specific_id_recycles_a_slot_then_promotes_the_updated_index_for_a_rejoin() {
        let mut ledger = LotLedger::new(ASSET, CostBasisMethod::SpecificId);
        for (id, time) in [("a", 10), ("b", 20), ("c", 30)] {
            ledger.record_acquisition(buy(id, time)).expect("acquire");
        }
        let partial = ledger.record_disposal(&sell("b", 4)).expect("partial");
        let old = partial
            .consumed_lots
            .first()
            .expect("slice")
            .acquisition_seq;
        assert!(queue(&ledger).seq_index_lazy.get().is_none());
        let lot = ledger.open_lot_of(&position(), ASSET, old).expect("open");
        assert_eq!(lot.remaining_quantity, U256::from(6));
        assert_eq!(lot.remaining_cost_base, U256::from(12));
        let (slot, _) = queue(&ledger).get_by_seq(old).expect("old slot");

        ledger.record_disposal(&sell("b", 6)).expect("close middle");
        assert_lazy_index(&ledger);
        assert!(ledger.open_lot_of(&position(), ASSET, old).is_none());
        ledger.record_acquisition(buy("d", 5)).expect("backdated");
        assert_lazy_index(&ledger);
        let new = AcquisitionSeq(3);
        assert_eq!(queue(&ledger).get_by_seq(new).map(|(s, _)| s), Some(slot));
        assert!(ledger.open_lot_of(&position(), ASSET, old).is_none());
        assert!(matches!(
            ledger.record_disposal(&sell("b", 1)),
            Err(AccountingError::UnknownLotId(_))
        ));
        assert!(matches!(
            ledger.record_acquisition(buy("b", 40)),
            Err(AccountingError::DuplicateLotId { .. })
        ));
        assert_lazy_index(&ledger);

        let other = PositionId::new("other").expect("position");
        let outgoing = TransferRequest {
            transfer_id: "out".to_owned(),
            from_position_id: position(),
            to_position_id: other.clone(),
            asset: ASSET,
            timestamp_unix_secs: 201,
            quantity: U256::from(4),
            specific_lot_id: Some("d".to_owned()),
        };
        ledger
            .record_internal_transfer(outgoing.clone())
            .expect("split");
        assert_lazy_index(&ledger);
        let incoming = TransferRequest {
            transfer_id: "back".to_owned(),
            from_position_id: other,
            to_position_id: position(),
            specific_lot_id: Some("out/d".to_owned()),
            timestamp_unix_secs: 202,
            ..outgoing
        };
        ledger
            .record_internal_transfer(incoming.clone())
            .expect("rejoin");
        assert!(matches!(
            ledger.record_internal_transfer(incoming),
            Err(AccountingError::DuplicateEntryId(_))
        ));
        let q = queue(&ledger);
        assert!(q.seq_index_lazy.get().is_none());
        assert_eq!(q.seq_index_active.as_ref(), Some(&q.build_seq_index()));
        assert_eq!(q.len(), 3);
        let rejoined = ledger
            .open_lot_of(&position(), ASSET, new)
            .expect("rejoined");
        assert_eq!(rejoined.lot_id, "d");
        assert_eq!(rejoined.remaining_quantity, U256::from(10));
        assert_eq!(rejoined.remaining_cost_base, U256::from(5));
    }

    #[test]
    fn deque_shifts_and_promotion_invalidate_positions_before_indexed_inserts() {
        for method in [CostBasisMethod::Fifo, CostBasisMethod::WeightedAverage] {
            let mut ledger = LotLedger::new(ASSET, method);
            for (id, time) in [("a", 10), ("c", 30)] {
                ledger.record_acquisition(buy(id, time)).expect("acquire");
            }
            let first = AcquisitionSeq::FIRST;
            assert!(ledger.open_lot_of(&position(), ASSET, first).is_some());
            ledger.record_acquisition(buy("front", 5)).expect("prepend");
            assert!(queue(&ledger).seq_index_lazy.get().is_none());
            assert_eq!(queue(&ledger).get_by_seq(first).map(|(s, _)| s), Some(1));
            ledger.record_disposal(&sell("front", 10)).expect("pop");
            assert!(queue(&ledger).seq_index_lazy.get().is_none());
            assert_eq!(queue(&ledger).get_by_seq(first).map(|(s, _)| s), Some(0));
            ledger.record_acquisition(buy("b", 20)).expect("promote");
            assert!(matches!(queue(&ledger).storage, LotStorage::Indexed(_)));
            assert!(queue(&ledger).seq_index_lazy.get().is_none());
            assert!(ledger.open_lot_of(&position(), ASSET, first).is_some());
            ledger.record_acquisition(buy("d", 15)).expect("middle");
            assert_lazy_index(&ledger);
            ledger
                .record_disposal(&sell("a", 15))
                .expect("pop and split");
            assert!(ledger.open_lot_of(&position(), ASSET, first).is_none());
            for lot in ledger.open_lots() {
                assert_eq!(
                    ledger.open_lot_of(&position(), ASSET, lot.acquisition_seq),
                    Some(lot)
                );
            }
        }
    }

    #[test]
    fn deque_pops_reuse_the_live_suffix_until_the_map_is_sparse() {
        for method in [CostBasisMethod::Fifo, CostBasisMethod::WeightedAverage] {
            let mut ledger = LotLedger::new(ASSET, method);
            let other = PositionId::new("other").expect("position");
            for i in 0..24 {
                let request = buy(&i.to_string(), i);
                ledger.record_acquisition(request.clone()).expect("buy");
                ledger
                    .record_acquisition(AcquisitionRequest {
                        position_id: other.clone(),
                        ..request
                    })
                    .expect("interleave");
            }
            let seq = AcquisitionSeq::FIRST;
            assert!(ledger.open_lot_of(&position(), ASSET, seq).is_some());
            for i in 0..7 {
                let sale = ledger.record_disposal(&sell("", 10)).expect("sell");
                let closed = sale.consumed_lots.first().expect("closed").acquisition_seq;
                assert_eq!(queue(&ledger).seq_index_lazy.get().expect("warm").len(), 24);
                assert!(ledger.open_lot_of(&position(), ASSET, closed).is_none());
                let q = queue(&ledger);
                for (id, pos) in q.build_seq_index() {
                    assert_eq!(q.get_by_seq(id).map(|(p, _)| p), Some(pos));
                    assert_eq!(
                        ledger
                            .open_lot_of(&position(), ASSET, id)
                            .expect("survivor")
                            .acquisition_seq,
                        id
                    );
                }
                assert!(ledger.record_acquisition(buy(&i.to_string(), 50)).is_err());
            }
            ledger
                .record_disposal(&sell("", 10))
                .expect("retire a third");
            assert!(queue(&ledger).seq_index_lazy.get().is_none());
            assert!(ledger.open_lot_of(&position(), ASSET, seq).is_none());
            assert_lazy_index(&ledger);
            ledger.record_disposal(&sell("", 160)).expect("drain");
            assert!(queue(&ledger).seq_index_lazy.get().is_none());
        }
    }

    #[test]
    fn deque_rebases_after_a_pop_then_append_and_transfer_rejoin() {
        for method in [CostBasisMethod::Fifo, CostBasisMethod::WeightedAverage] {
            let mut ledger = LotLedger::new(ASSET, method);
            for i in 0..16 {
                ledger
                    .record_acquisition(buy(&i.to_string(), i))
                    .expect("acquire");
            }
            let first = AcquisitionSeq::FIRST;
            assert!(ledger.open_lot_of(&position(), ASSET, first).is_some());
            ledger.record_disposal(&sell("", 20)).expect("pop two");
            let next = ledger.next_acquisition_seq;
            ledger.record_acquisition(buy("fresh", 25)).expect("append");
            assert_eq!(
                ledger
                    .open_lot_of(&position(), ASSET, next)
                    .expect("fresh lot")
                    .lot_id,
                "fresh"
            );
            // A tail read skips the index. Look up a retired lot to rebuild it before the split.
            assert!(queue(&ledger).seq_index_lazy.get().is_none());
            assert!(ledger.open_lot_of(&position(), ASSET, first).is_none());
            assert_lazy_index(&ledger);
            let other = PositionId::new("other").expect("position");
            let outward = TransferRequest {
                transfer_id: "out".to_owned(),
                from_position_id: position(),
                to_position_id: other.clone(),
                asset: ASSET,
                timestamp_unix_secs: 26,
                quantity: U256::from(15),
                specific_lot_id: None,
            };
            ledger
                .record_internal_transfer(outward.clone())
                .expect("split");
            assert!(queue(&ledger).seq_index_lazy.get().is_some());
            ledger
                .record_internal_transfer(TransferRequest {
                    transfer_id: "back".to_owned(),
                    from_position_id: other,
                    to_position_id: position(),
                    timestamp_unix_secs: 27,
                    ..outward
                })
                .expect("rejoin");
            let q = queue(&ledger);
            assert_eq!(q.seq_index_active.as_ref(), Some(&q.build_seq_index()));
            assert!(ledger.open_lot_of(&position(), ASSET, first).is_none());
            for lot in ledger.open_lots() {
                assert_eq!(
                    ledger.open_lot_of(&position(), ASSET, lot.acquisition_seq),
                    Some(lot)
                );
            }
        }
    }

    #[test]
    fn specific_id_releases_sparse_and_empty_indexes_and_reopens_cold() {
        let mut ledger = LotLedger::new(ASSET, CostBasisMethod::SpecificId);
        for i in 0..128 {
            ledger
                .record_acquisition(buy(&i.to_string(), i))
                .expect("acquire");
        }
        let last = AcquisitionSeq(127);
        assert!(ledger.open_lot_of(&position(), ASSET, last).is_some());
        let capacity = queue(&ledger)
            .seq_index_lazy
            .get()
            .expect("index")
            .capacity();
        for i in 0..127 {
            ledger
                .record_disposal(&sell(&i.to_string(), 10))
                .expect("close");
        }
        assert!(queue(&ledger).seq_index_lazy.get().is_none());
        assert!(ledger.open_lot_of(&position(), ASSET, last).is_some());
        assert!(
            queue(&ledger)
                .seq_index_lazy
                .get()
                .expect("index")
                .capacity()
                < capacity
        );
        ledger.record_disposal(&sell("127", 10)).expect("drain");
        assert!(ledger.open_lot_of(&position(), ASSET, last).is_none());
        assert!(queue(&ledger).seq_index_lazy.get().is_none());
        ledger
            .record_acquisition(buy("fresh", 130))
            .expect("reopen");
        assert!(queue(&ledger).seq_index_lazy.get().is_none());
        assert!(ledger.open_lot_of(&position(), ASSET, last).is_none());
        assert_lazy_index(&ledger);
    }

    #[test]
    fn small_weighted_queue_lists_on_second_lookup_and_refreshes_after_sale() {
        let mut ledger = LotLedger::new(ASSET, CostBasisMethod::WeightedAverage);
        for (id, time) in [("a", 10), ("c", 32), ("b", 20)] {
            ledger.record_acquisition(buy(id, time)).expect("acquire");
        }
        ledger.record_disposal(&sell("a", 4)).expect("partial sale");

        // 54 basis over 26 units. In relief order b gets floor(54*16/26) - floor(54*6/26)
        // = 21, including one unit that rounding its ten units alone would lose.
        let b = AcquisitionSeq(2);
        let middle = ledger.open_lot_of(&position(), ASSET, b).expect("b");
        assert_eq!(middle.remaining_cost_base, U256::from(21));
        assert_eq!(ledger.open_lot_of(&position(), ASSET, b), Some(middle));
        let view = queue(&ledger).materialized.get().expect("cached spread");
        assert!(view.all.get().is_none());

        let last = ledger
            .open_lot_of(&position(), ASSET, AcquisitionSeq(1))
            .expect("c");
        assert!(view.all.get().is_some());
        let listed = ledger.open_lots();
        let ids: Vec<_> = listed.iter().map(|lot| lot.lot_id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
        assert_eq!(listed.get(1), Some(&middle));
        assert_eq!(listed.last(), Some(&last));

        // Close a and sell two units of b. Both the single lookup and the listing must refresh.
        ledger.record_disposal(&sell("a", 8)).expect("second sale");
        assert!(
            ledger
                .open_lot_of(&position(), ASSET, AcquisitionSeq::FIRST)
                .is_none()
        );
        let remaining = ledger
            .open_lot_of(&position(), ASSET, b)
            .expect("remaining b");
        assert_eq!(remaining.remaining_quantity, U256::from(8));
        assert_eq!(remaining.remaining_cost_base, U256::from(16));
        let listed = ledger.open_lots();
        assert_eq!(listed.first(), Some(&remaining));
        assert_eq!(
            listed.last().expect("c").remaining_cost_base,
            U256::from(22)
        );
    }

    #[test]
    fn weighted_lookups_sample_distinct_lots_before_listing() {
        let mut ledger = LotLedger::new(ASSET, CostBasisMethod::WeightedAverage);
        for time in 1..=16 {
            ledger
                .record_acquisition(AcquisitionRequest {
                    quantity: U256::from(9 + time),
                    ..buy(&format!("purchase-{time}"), time)
                })
                .expect("acquire");
        }
        ledger.record_disposal(&sell("a", 4)).expect("partial sale");

        // Price the full spread independently without warming the original queue.
        let reference = ledger.clone();
        let listed = reference.open_lots();
        let check = |book: &LotLedger, seq| {
            let id = AcquisitionSeq(seq);
            let expected = listed
                .iter()
                .copied()
                .find(|lot| lot.acquisition_seq == id)
                .expect("open");
            assert_eq!(book.open_lot_of(&position(), ASSET, id), Some(expected));
        };
        let has_listing = |book: &LotLedger| {
            queue(book)
                .materialized
                .get()
                .expect("cached spread")
                .all
                .get()
                .is_some()
        };

        // Including these 11 new units in the suffix would reduce both
        // lot 15's and lot 11's rounded basis by one.
        ledger
            .record_acquisition(AcquisitionRequest {
                quantity: U256::from(11),
                ..buy("later", 17)
            })
            .expect("append");
        // Repeated lookups do not consume slots, even across an append.
        for seq in [15, 0, 15, 11, 4, 0] {
            check(&ledger, seq);
            assert!(!has_listing(&ledger));
        }
        ledger.record_acquisition(buy("last", 18)).expect("append");
        check(&ledger, 4);
        assert!(!has_listing(&ledger));
        check(&ledger, 7);
        assert!(has_listing(&ledger));
        check(&ledger, 0);

        // A sale retires the first lot and invalidates both caches.
        ledger.record_disposal(&sell("a", 6)).expect("close first");
        assert!(queue(&ledger).materialized.get().is_none());
        assert!(
            ledger
                .open_lot_of(&position(), ASSET, AcquisitionSeq::FIRST)
                .is_none()
        );
        let after = ledger.clone();
        for lot in after.open_lots().into_iter().rev() {
            assert_eq!(
                ledger.open_lot_of(&position(), ASSET, lot.acquisition_seq),
                Some(lot)
            );
        }
        assert!(has_listing(&ledger));
    }

    #[test]
    fn specific_id_overflow_leaves_the_warm_index_and_bookings_unchanged() {
        let mut ledger = LotLedger::new(ASSET, CostBasisMethod::SpecificId);
        ledger.record_acquisition(buy("a", 0)).expect("first");
        ledger.next_acquisition_seq = AcquisitionSeq(u64::MAX - 1);
        let last = ledger.next_acquisition_seq;
        ledger.record_acquisition(buy("b", 1)).expect("last");
        assert!(ledger.open_lot_of(&position(), ASSET, last).is_some());
        ledger
            .record_disposal(&DisposalRequest {
                proceeds_base: U256::MAX,
                ..sell("a", 10)
            })
            .expect("maximum profit");
        let before = ledger.clone();
        assert_eq!(
            ledger.record_acquisition(buy("c", 2)),
            Err(AccountingError::Math(KernelMathError::Overflow))
        );
        assert_eq!(
            ledger.record_disposal(&sell("b", 10)),
            Err(AccountingError::Math(KernelMathError::Overflow))
        );
        assert_lazy_index(&ledger);
        assert_eq!(ledger.next_acquisition_seq, before.next_acquisition_seq);
        assert_eq!(ledger.journal(), before.journal());
        assert_eq!(ledger.open_lots(), before.open_lots());
        assert_eq!(
            ledger.cumulative_realized_pnl(),
            before.cumulative_realized_pnl()
        );
        assert_eq!(
            ledger.cumulative_external_cashflow(),
            before.cumulative_external_cashflow()
        );
    }

    #[test]
    fn complete_transfers_after_the_last_open_lot_preserve_cold_deques() {
        let source = PositionId::new("wallet").expect("source");
        for method in [CostBasisMethod::Fifo, CostBasisMethod::WeightedAverage] {
            let mut ledger = LotLedger::new(ASSET, method);
            ledger
                .record_acquisition(buy("existing", 10))
                .expect("open");
            ledger
                .record_disposal(&sell("existing", 3))
                .expect("relieve");
            for (id, time) in [("same", 10), ("later", 20)] {
                let mut lot = buy(id, time);
                lot.position_id = source.clone();
                ledger.record_acquisition(lot).expect("acquire");
            }
            let transfer = TransferRequest {
                transfer_id: "move".to_owned(),
                from_position_id: source.clone(),
                to_position_id: position(),
                asset: ASSET,
                timestamp_unix_secs: 300,
                quantity: U256::from(20),
                specific_lot_id: None,
            };
            let moved = ledger
                .record_internal_transfer(transfer)
                .expect("move both");
            assert_eq!(moved.consumed_lots.len(), 2);
            let q = queue(&ledger);
            assert!(matches!(q.storage, LotStorage::Deque { .. }));
            assert!(q.seq_index_active.is_none() && q.seq_index_lazy.get().is_none());
            let latest = moved.consumed_lots.last().expect("tail").acquisition_seq;
            let arrived = ledger
                .open_lot_of(&position(), ASSET, latest)
                .expect("destination");
            assert_eq!(arrived.lot_id, "move/later");
            assert!(queue(&ledger).seq_index_lazy.get().is_none());
            let lots = ledger.open_lots();
            let ids: Vec<_> = lots.iter().map(|lot| lot.lot_id.as_str()).collect();
            assert_eq!(ids, ["existing", "move/same", "move/later"]);
            for lot in lots {
                assert_eq!(
                    ledger.open_lot_of(&position(), ASSET, lot.acquisition_seq),
                    Some(lot)
                );
            }
            assert_eq!(
                ledger.total_remaining_cost_basis().expect("basis"),
                U256::from(37)
            );
        }
    }

    #[test]
    fn internal_transfer_keeps_source_and_empty_destination_on_deque_fast_path() {
        let base = AssetId::erc20(
            Chain::Base,
            address!("0x4200000000000000000000000000000000000006"),
        );
        let asset = AssetId::erc20(
            Chain::Base,
            address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        );
        let pos_a = PositionId::new("vault_a").expect("pos_a");
        let pos_b = PositionId::new("vault_b").expect("pos_b");

        for method in [CostBasisMethod::Fifo, CostBasisMethod::WeightedAverage] {
            let mut ledger = LotLedger::new(base, method);
            for idx in 0u64..16u64 {
                ledger
                    .record_acquisition(AcquisitionRequest {
                        lot_id: format!("lot-{idx}"),
                        position_id: pos_a.clone(),
                        asset,
                        timestamp_unix_secs: 1_700_000_000u64.saturating_add(idx),
                        quantity: U256::from(10u64),
                        cost_base: U256::from(100u64),
                        cash_flow_kind: CashFlowKind::ExternalDeposit,
                    })
                    .expect("acquire");
            }

            // First partial transfer into an empty destination must keep BOTH queues on
            // `LotStorage::Deque` without building `seq_index_active`.
            let first = ledger
                .record_internal_transfer(TransferRequest {
                    transfer_id: "tx-1".to_owned(),
                    from_position_id: pos_a.clone(),
                    to_position_id: pos_b.clone(),
                    asset,
                    timestamp_unix_secs: 1_800_000_000,
                    quantity: U256::from(15u64),
                    specific_lot_id: None,
                })
                .expect("first transfer");
            assert_eq!(first.consumed_lots.len(), 2);
            assert_eq!(first.moved_cost_base, U256::from(150u64));

            let src_queue = ledger.get_queue(&pos_a, asset).expect("src queue");
            assert!(
                matches!(src_queue.storage, LotStorage::Deque { .. }),
                "{method:?}: source queue must stay on Deque after transfer"
            );
            assert!(
                src_queue.seq_index_active.is_none(),
                "{method:?}: source queue must not allocate seq_index_active"
            );

            let dst_queue = ledger.get_queue(&pos_b, asset).expect("dst queue");
            assert!(
                matches!(dst_queue.storage, LotStorage::Deque { .. }),
                "{method:?}: initially-empty destination queue must stay on Deque"
            );
            assert!(
                dst_queue.seq_index_active.is_none(),
                "{method:?}: initially-empty destination queue must not allocate seq_index_active"
            );

            // Second transfer moves the remaining half of `lot-1` (must rejoin in `pos_b`) plus
            // `lot-2` (must open `tx-2/lot-2`) while STILL leaving `pos_a` on `Deque`.
            let second = ledger
                .record_internal_transfer(TransferRequest {
                    transfer_id: "tx-2".to_owned(),
                    from_position_id: pos_a.clone(),
                    to_position_id: pos_b.clone(),
                    asset,
                    timestamp_unix_secs: 1_800_000_001,
                    quantity: U256::from(15u64),
                    specific_lot_id: None,
                })
                .expect("second transfer");
            assert_eq!(second.consumed_lots.len(), 2);
            assert_eq!(second.moved_cost_base, U256::from(150u64));

            let src_after = ledger.get_queue(&pos_a, asset).expect("src queue after");
            assert!(
                matches!(src_after.storage, LotStorage::Deque { .. }),
                "{method:?}: source queue must remain on Deque across repeated transfers"
            );
            assert!(src_after.seq_index_active.is_none());

            let dst_after = ledger.get_queue(&pos_b, asset).expect("dst queue after");
            assert_eq!(
                dst_after.len(),
                3,
                "{method:?}: lot-1 rejoined rather than opening a duplicate"
            );
            assert!(dst_after.seq_index_active.is_some());
            let dst_ids: Vec<&str> = dst_after
                .iter()
                .map(|entry| entry.lot.lot_id.as_str())
                .collect();
            assert_eq!(dst_ids, ["tx-1/lot-0", "tx-1/lot-1", "tx-2/lot-2"]);
        }
    }

    #[test]
    fn weighted_listing_keeps_the_priced_prefix_across_appends() {
        let mut ledger = LotLedger::new(ASSET, CostBasisMethod::WeightedAverage);
        for (id, time) in [("a", 10), ("b", 30)] {
            ledger.record_acquisition(buy(id, time)).expect("acquire");
        }
        ledger.record_disposal(&sell("a", 5)).expect("partial sale");
        assert_eq!(ledger.open_lots().len(), 2);

        ledger.record_acquisition(buy("c", 30)).expect("same time");
        ledger.record_acquisition(buy("d", 50)).expect("later");
        assert!(queue(&ledger).materialized.get().is_some());
        let check = |book: &LotLedger, expected: &[(&str, u64)]| {
            let lots = book.open_lots();
            assert_eq!(lots.len(), expected.len());
            for (lot, &(id, basis)) in lots.into_iter().zip(expected) {
                assert_eq!(lot.lot_id, id);
                assert_eq!(lot.remaining_cost_base, U256::from(basis));
                assert_eq!(
                    book.open_lot_of(&position(), ASSET, lot.acquisition_seq),
                    Some(lot)
                );
            }
        };
        check(&ledger, &[("a", 10), ("b", 20), ("c", 30), ("d", 50)]);
        ledger.record_acquisition(buy("e", 20)).expect("backdated");
        assert!(queue(&ledger).materialized.get().is_none());
        check(
            &ledger,
            &[("a", 10), ("e", 20), ("b", 20), ("c", 30), ("d", 50)],
        );
    }

    #[test]
    fn conservation_detects_drift_in_the_running_basis() {
        let mut ledger = LotLedger::new(ASSET, CostBasisMethod::Fifo);
        ledger.record_acquisition(buy("deposit", 7)).expect("buy");
        assert_eq!(
            ledger.verify_pnl_conservation(U256::ZERO, U256::ZERO),
            Ok(true)
        );
        ledger.portfolio_basis = super::U512::from(8);
        // A start NAV of zero would balance the queues alone, one the running basis alone.
        for start in [U256::ZERO, U256::from(1)] {
            assert_eq!(ledger.verify_pnl_conservation(start, U256::ZERO), Ok(false));
        }
    }
}

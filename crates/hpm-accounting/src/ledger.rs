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

use alloy_primitives::{Address, U256, U512};
use hashbrown::HashSet;
use hpm_domain::{AssetId, CostBasisMethod, PositionId, Sign};
use hpm_kernel::{KernelMathError, Rounding};
use serde::{Deserialize, Serialize};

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

/// Per-`(position, asset)` open-lot queue maintaining O(1) checked cumulative remaining quantity
/// and remaining cost basis alongside lots sorted in relief order and O(1) seen lot-id replay
/// tracking.
#[derive(Clone, Debug, Default)]
struct LotQueue {
    lots: VecDeque<TaxLot>,
    seen_lot_ids: HashSet<String>,
    total_remaining: U512,
    total_remaining_cost: U512,
}

impl LotQueue {
    /// Inserts `lot` in relief order, taking an O(1) `push_back` fast path for chronological
    /// arrivals.
    fn insert_ordered(&mut self, lot: TaxLot) {
        let order = lot.relief_order();
        if self
            .lots
            .back()
            .is_none_or(|last| last.relief_order() < order)
        {
            self.lots.push_back(lot);
        } else {
            let place = relief_place(&self.lots, order);
            self.lots.insert(place, lot);
        }
    }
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

    /// Place of the slice's acquisition in a relief order.
    const fn relief_order(&self) -> ReliefOrder {
        (self.acquired_unix_secs, self.acquisition_seq)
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
/// [`LotLedger::stage_relief`] and applied infallibly by [`LotLedger::commit_relief`].
enum ReliefPlan {
    /// Pop `pop_count` front lots, then optionally update the new front lot in place.
    Fifo {
        pop_count: usize,
        partial_front: Option<(U256, U256)>,
    },
    /// Pop `pop_count` front lots, optionally decrement the new front lot's quantity, and rewrite
    /// every remaining lot's cost basis from `remaining_costs`.
    WeightedAverage {
        pop_count: usize,
        partial_front_quantity: Option<U256>,
        remaining_costs: Vec<U256>,
    },
    /// Remove or partially update the single lot at `index`.
    SpecificId {
        index: usize,
        action: SpecificIdAction,
    },
}

/// Lot relief planned read-only against one `(position, asset)` queue; nothing is committed yet.
struct StagedRelief {
    /// In-place mutation plan for [`LotLedger::commit_relief`].
    plan: ReliefPlan,
    /// Queue's cumulative remaining quantity after commit.
    next_total_remaining: U512,
    /// Queue's cumulative remaining cost basis after commit.
    next_total_remaining_cost: U512,
    /// Total basis relieved.
    relieved_cost: U256,
    /// What the relief took from each lot, in relief order; one slice per lot, so the slices
    /// descend from distinct acquisitions and carry distinct lot ids.
    slices: Vec<LotSlice>,
}

/// A transferred slice that rejoins the destination's open lot of its acquisition.
struct Rejoin {
    /// Index of that lot in the destination queue the arrival was planned against.
    index: usize,
    /// Quantity the lot holds once the slice has rejoined it.
    quantity: U256,
    /// Basis the lot holds once the slice has rejoined it.
    cost_base: U256,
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
        let (cur_qty, cur_cost) = if let Some(q) = self.get_queue(&req.position_id, req.asset) {
            if q.seen_lot_ids.contains(req.lot_id.as_str()) {
                return Err(AccountingError::DuplicateLotId {
                    position_id: req.position_id,
                    asset: req.asset,
                    lot_id: req.lot_id,
                });
            }
            (q.total_remaining, q.total_remaining_cost)
        } else {
            (U512::ZERO, U512::ZERO)
        };
        let next_total_remaining = cur_qty
            .checked_add(U512::from(req.quantity))
            .ok_or(KernelMathError::Overflow)?;
        let next_total_remaining_cost = cur_cost
            .checked_add(U512::from(req.cost_base))
            .ok_or(KernelMathError::Overflow)?;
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

        self.insert_lot_into_queue(lot, next_total_remaining, next_total_remaining_cost);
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
        let staged = self.stage_relief(
            &req.position_id,
            req.asset,
            req.quantity,
            req.specific_lot_id.as_deref(),
        )?;

        let realized_pnl_base = SignedU256::from_diff(req.proceeds_base, staged.relieved_cost);
        let next_realized_pnl = self
            .cumulative_realized_pnl
            .checked_add(realized_pnl_base)?;
        let ext_cf = if req.cash_flow_kind == CashFlowKind::ExternalWithdrawal {
            SignedU256::negative(req.proceeds_base)
        } else {
            SignedU256::ZERO
        };
        let next_external_cashflow = self.cumulative_external_cashflow.checked_add(ext_cf)?;

        let consumed_lots = self.commit_relief(
            &req.position_id,
            req.asset,
            staged.plan,
            staged.slices,
            staged.next_total_remaining,
            staged.next_total_remaining_cost,
        )?;
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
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

        Ok(DisposalResult {
            relieved_cost_base: staged.relieved_cost,
            proceeds_base: req.proceeds_base,
            realized_pnl_base,
            consumed_lots,
        })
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
        let staged = self.stage_relief(
            &req.position_id,
            req.asset,
            req.quantity,
            req.specific_lot_id.as_deref(),
        )?;

        let realized_pnl_base = SignedU256::from_diff(req.value_base, staged.relieved_cost);
        let next_realized_pnl = self
            .cumulative_realized_pnl
            .checked_add(realized_pnl_base)?;
        let ext_cf = SignedU256::negative(req.value_base);
        let next_external_cashflow = self.cumulative_external_cashflow.checked_add(ext_cf)?;
        let memo = format!(
            "distribute {} as {} to {}",
            req.quantity, req.distribution_id, req.recipient
        );

        let consumed_lots = self.commit_relief(
            &req.position_id,
            req.asset,
            staged.plan,
            staged.slices,
            staged.next_total_remaining,
            staged.next_total_remaining_cost,
        )?;
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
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

        Ok(DisposalResult {
            relieved_cost_base: staged.relieved_cost,
            proceeds_base: req.value_base,
            realized_pnl_base,
            consumed_lots,
        })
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
        let relief = self.stage_relief(
            &req.from_position_id,
            req.asset,
            req.quantity,
            req.specific_lot_id.as_deref(),
        )?;
        let arrival = self.stage_arrival(
            &req.from_position_id,
            &req.to_position_id,
            req.asset,
            &req.transfer_id,
            &relief.plan,
            &relief.slices,
        )?;
        let moved = format!("transfer {} as {}", req.quantity, req.transfer_id);
        let out_memo = format!("{moved} to {}", req.to_position_id);
        let in_memo = format!("{moved} from {}", req.from_position_id);

        let consumed_lots = self.commit_relief(
            &req.from_position_id,
            req.asset,
            relief.plan,
            relief.slices,
            relief.next_total_remaining,
            relief.next_total_remaining_cost,
        )?;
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

    /// Returns total open principal cost basis across the entire portfolio.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn total_remaining_cost_basis(&self) -> Result<U256, AccountingError> {
        let mut total = U256::ZERO;
        for queue in self.lots.values().flat_map(BTreeMap::values) {
            let queue_cost = u512_to_u256(queue.total_remaining_cost)?;
            total = total
                .checked_add(queue_cost)
                .ok_or(KernelMathError::Overflow)?;
        }
        Ok(total)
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
            .lots
            .iter()
            .find(|lot| lot.acquisition_seq == acquisition_seq)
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
        let mut lots: Vec<&TaxLot> = self
            .lots
            .values()
            .flat_map(BTreeMap::values)
            .flat_map(|queue| &queue.lots)
            .collect();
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
        for queue in self.lots.values().flat_map(BTreeMap::values) {
            gap.add_u512_positive(queue.total_remaining_cost)?;
        }
        Ok(gap.is_zero())
    }
}

impl LotLedger {
    /// Looks up the queue for `(position_id, asset)` without cloning `position_id`.
    fn get_queue(&self, position_id: &PositionId, asset: AssetId) -> Option<&LotQueue> {
        self.lots.get(position_id)?.get(&asset)
    }

    /// Returns `true` iff `lot_id` was already used for `(position_id, asset)`.
    fn is_lot_id_seen(&self, position_id: &PositionId, asset: AssetId, lot_id: &str) -> bool {
        self.get_queue(position_id, asset)
            .is_some_and(|q| q.seen_lot_ids.contains(lot_id))
    }

    /// Inserts `lot` into its `(position_id, asset)` queue, records its `lot_id` in the queue's
    /// `seen_lot_ids`, and sets its pre-checked cumulative totals in a single tree lookup.
    fn insert_lot_into_queue(
        &mut self,
        lot: TaxLot,
        next_total_remaining: U512,
        next_total_remaining_cost: U512,
    ) {
        let asset = lot.asset;
        if let Some(by_asset) = self.lots.get_mut(&lot.position_id) {
            let queue = by_asset.entry(asset).or_default();
            let _ = queue.seen_lot_ids.insert(lot.lot_id.clone());
            queue.insert_ordered(lot);
            queue.total_remaining = next_total_remaining;
            queue.total_remaining_cost = next_total_remaining_cost;
        } else {
            let pos_key = lot.position_id.clone();
            let mut seen_lot_ids = HashSet::new();
            let _ = seen_lot_ids.insert(lot.lot_id.clone());
            let mut queue = LotQueue {
                lots: VecDeque::new(),
                seen_lot_ids,
                total_remaining: next_total_remaining,
                total_remaining_cost: next_total_remaining_cost,
            };
            queue.insert_ordered(lot);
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

    /// Plans relief of `quantity` from `(position_id, asset)` with the configured
    /// [`CostBasisMethod`] strictly read-only without cloning the lot queue, so a failure leaves
    /// the ledger untouched.
    fn stage_relief(
        &self,
        position_id: &PositionId,
        asset: AssetId,
        quantity: U256,
        specific_lot_id: Option<&str>,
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
        let current = self
            .get_queue(position_id, asset)
            .ok_or_else(|| insufficient(U256::ZERO))?;
        let available = u512_to_u256(current.total_remaining)?;
        if available < quantity {
            return Err(insufficient(available));
        }
        let (plan, relieved_cost, slices) = match self.method {
            CostBasisMethod::Fifo => plan_fifo(current, quantity)?,
            CostBasisMethod::WeightedAverage => {
                plan_weighted_average(current, quantity, available)?
            }
            CostBasisMethod::SpecificId => {
                let target_id = specific_lot_id.ok_or_else(|| {
                    AccountingError::InvalidInput(
                        "SpecificId cost-basis relief requires specific_lot_id".to_owned(),
                    )
                })?;
                plan_specific_id(current, target_id, quantity, insufficient)?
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
            slices,
        })
    }

    /// Applies a staged zero-clone [`ReliefPlan`] in-place to `(position_id, asset)` and builds
    /// the [`ConsumedLot`] breakdown, moving `lot_id` directly out of every fully-consumed popped
    /// lot without cloning.
    fn commit_relief(
        &mut self,
        position_id: &PositionId,
        asset: AssetId,
        plan: ReliefPlan,
        slices: Vec<LotSlice>,
        next_total_remaining: U512,
        next_total_remaining_cost: U512,
    ) -> Result<Vec<ConsumedLot>, AccountingError> {
        let target = self
            .lots
            .get_mut(position_id)
            .and_then(|by_asset| by_asset.get_mut(&asset))
            .ok_or(AccountingError::Math(KernelMathError::Underflow))?;
        let mut consumed = Vec::with_capacity(slices.len());
        match plan {
            ReliefPlan::Fifo {
                pop_count,
                partial_front,
            } => {
                let mut slice_iter = slices.into_iter();
                pop_front_consumed(&mut target.lots, pop_count, &mut slice_iter, &mut consumed);
                if let Some((rem_qty, rem_cost)) = partial_front
                    && let Some(front) = target.lots.front_mut()
                {
                    front.remaining_quantity = rem_qty;
                    front.remaining_cost_base = rem_cost;
                }
                push_remaining_slices(&mut consumed, slice_iter);
            }
            ReliefPlan::WeightedAverage {
                pop_count,
                partial_front_quantity,
                remaining_costs,
            } => {
                let mut slice_iter = slices.into_iter();
                pop_front_consumed(&mut target.lots, pop_count, &mut slice_iter, &mut consumed);
                if let Some(rem_qty) = partial_front_quantity
                    && let Some(front) = target.lots.front_mut()
                {
                    front.remaining_quantity = rem_qty;
                }
                for (lot, cost) in target.lots.iter_mut().zip(remaining_costs) {
                    lot.remaining_cost_base = cost;
                }
                push_remaining_slices(&mut consumed, slice_iter);
            }
            ReliefPlan::SpecificId { index, action } => match action {
                SpecificIdAction::Remove => {
                    let popped_id = target.lots.remove(index).map_or_default(|lot| lot.lot_id);
                    if let Some(slice) = slices.into_iter().next() {
                        consumed.push(consumed_lot_with_id(popped_id, &slice));
                    }
                }
                SpecificIdAction::Update {
                    remaining_quantity,
                    remaining_cost_base,
                } => {
                    if let Some(lot) = target.lots.get_mut(index) {
                        lot.remaining_quantity = remaining_quantity;
                        lot.remaining_cost_base = remaining_cost_base;
                    }
                    push_remaining_slices(&mut consumed, slices.into_iter());
                }
            },
        }
        target.total_remaining = next_total_remaining;
        target.total_remaining_cost = next_total_remaining_cost;
        Ok(consumed)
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
        from_position_id: &PositionId,
        to_position_id: &PositionId,
        asset: AssetId,
        transfer_id: &str,
        plan: &ReliefPlan,
        slices: &[LotSlice],
    ) -> Result<StagedArrival, AccountingError> {
        let source_queue = self.get_queue(from_position_id, asset);
        let queue = self.get_queue(to_position_id, asset);
        let (mut next_total_remaining, mut next_total_remaining_cost) = queue
            .map_or((U512::ZERO, U512::ZERO), |q| {
                (q.total_remaining, q.total_remaining_cost)
            });
        let mut rejoins = Vec::new();
        let mut opens: Vec<TaxLot> = Vec::new();
        for (slice_idx, slice) in slices.iter().enumerate() {
            next_total_remaining = next_total_remaining
                .checked_add(U512::from(slice.quantity))
                .ok_or(KernelMathError::Overflow)?;
            next_total_remaining_cost = next_total_remaining_cost
                .checked_add(U512::from(slice.cost_base))
                .ok_or(KernelMathError::Overflow)?;
            // The slices descend from distinct acquisitions, so a lot this plan opens is never the
            // open lot of a later slice's acquisition, and the unchanged queue decides each one.
            let same_acquisition = queue.and_then(|queue| {
                let index = relief_place(&queue.lots, slice.relief_order());
                queue
                    .lots
                    .get(index)
                    .filter(|lot| lot.acquisition_seq == slice.acquisition_seq)
                    .map(|lot| (index, lot))
            });
            if let Some((index, lot)) = same_acquisition {
                rejoins.push(Rejoin {
                    index,
                    quantity: lot
                        .remaining_quantity
                        .checked_add(slice.quantity)
                        .ok_or(KernelMathError::Overflow)?,
                    cost_base: lot
                        .remaining_cost_base
                        .checked_add(slice.cost_base)
                        .ok_or(KernelMathError::Overflow)?,
                });
                continue;
            }
            let source_lot_id = slice
                .lot_id
                .as_deref()
                .or_else(|| {
                    let src = source_queue?;
                    let src_idx = match plan {
                        ReliefPlan::Fifo { .. } | ReliefPlan::WeightedAverage { .. } => slice_idx,
                        ReliefPlan::SpecificId { index, .. } => *index,
                    };
                    src.lots.get(src_idx).map(|lot| lot.lot_id.as_str())
                })
                .unwrap_or("");
            let derived_lot_id = format!("{transfer_id}/{source_lot_id}");
            // Distinct from the other opened ids by construction; only the destination's can clash.
            if self.is_lot_id_seen(to_position_id, asset, &derived_lot_id) {
                return Err(AccountingError::DuplicateLotId {
                    position_id: to_position_id.clone(),
                    asset,
                    lot_id: derived_lot_id,
                });
            }
            let lot = TaxLot {
                lot_id: derived_lot_id,
                position_id: to_position_id.clone(),
                asset,
                acquisition_seq: slice.acquisition_seq,
                acquired_unix_secs: slice.acquired_unix_secs,
                original_quantity: slice.original_quantity,
                remaining_quantity: slice.quantity,
                remaining_cost_base: slice.cost_base,
            };
            opens.push(lot);
        }
        Ok(StagedArrival {
            rejoins,
            opens,
            next_total_remaining,
            next_total_remaining_cost,
        })
    }

    /// Writes a planned arrival to the queue under `(to_position_id, asset)`: each rejoined lot
    /// takes its new totals at the index it was planned at, before any opened lot shifts the
    /// queue, and each opened lot then goes to its place in the relief order. Cannot fail: nothing
    /// changes the queue between [`Self::stage_arrival`] and this write, so every index still
    /// holds its acquisition's lot.
    fn commit_arrival(
        &mut self,
        to_position_id: PositionId,
        asset: AssetId,
        arrival: StagedArrival,
    ) {
        let queue = self
            .lots
            .entry(to_position_id)
            .or_default()
            .entry(asset)
            .or_default();
        for Rejoin {
            index,
            quantity,
            cost_base,
        } in arrival.rejoins
        {
            if let Some(lot) = queue.lots.get_mut(index) {
                lot.remaining_quantity = quantity;
                lot.remaining_cost_base = cost_base;
            }
        }
        for lot in arrival.opens {
            let _ = queue.seen_lot_ids.insert(lot.lot_id.clone());
            queue.insert_ordered(lot);
        }
        queue.total_remaining = arrival.next_total_remaining;
        queue.total_remaining_cost = arrival.next_total_remaining_cost;
    }
}

/// Index of `order`'s place in a queue kept in relief order, after every lot that comes before it;
/// the queue's open lot of that acquisition, if it holds one, is at that index.
fn relief_place(queue: &VecDeque<TaxLot>, order: ReliefOrder) -> usize {
    queue.partition_point(|open| open.relief_order() < order)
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

/// Pops `pop_count` fully-consumed lots from `lots`, moving each lot's `lot_id` directly into
/// `consumed` alongside the matching staged [`LotSlice`] without cloning.
fn pop_front_consumed(
    lots: &mut VecDeque<TaxLot>,
    pop_count: usize,
    slices: &mut std::vec::IntoIter<LotSlice>,
    consumed: &mut Vec<ConsumedLot>,
) {
    for _ in 0..pop_count {
        if let (Some(popped), Some(slice)) = (lots.pop_front(), slices.next()) {
            consumed.push(consumed_lot_with_id(popped.lot_id, &slice));
        }
    }
}

/// Appends remaining (partial) slices carrying owned `lot_id`s into `consumed`.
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
) -> Result<(ReliefPlan, U256, Vec<LotSlice>), AccountingError> {
    let mut relieved_cost = U256::ZERO;
    let mut slices = Vec::new();
    let mut outstanding = quantity;
    let mut pop_count: usize = 0;
    let mut partial_front: Option<(U256, U256)> = None;

    for lot in &queue.lots {
        if outstanding.is_zero() {
            break;
        }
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
        slices,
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
) -> Result<(ReliefPlan, U256, Vec<LotSlice>), AccountingError> {
    let pool_cost = u512_to_u256(queue.total_remaining_cost)?;
    let relieved_cost =
        checked_mul_div_u256_val(pool_cost, quantity, pool_quantity, Rounding::Down)?;
    let remaining_cost = pool_cost
        .checked_sub(relieved_cost)
        .ok_or(KernelMathError::Underflow)?;
    let remaining_quantity = pool_quantity
        .checked_sub(quantity)
        .ok_or(KernelMathError::Underflow)?;

    let mut slices = Vec::new();
    let mut outstanding = quantity;
    let mut pop_count: usize = 0;
    let mut partial_front_quantity: Option<U256> = None;

    for lot in &queue.lots {
        if outstanding.is_zero() {
            break;
        }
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

    spread_cost(
        slices
            .iter_mut()
            .map(|slice| (slice.quantity, &mut slice.cost_base)),
        quantity,
        relieved_cost,
    )?;

    let remaining_len = queue.lots.len().saturating_sub(pop_count);
    let mut remaining_costs = vec![U256::ZERO; remaining_len];
    if remaining_len > 0 {
        let tail_skip = pop_count.saturating_add(usize::from(partial_front_quantity.is_some()));
        let remaining_quantities = partial_front_quantity.into_iter().chain(
            queue
                .lots
                .iter()
                .skip(tail_skip)
                .map(|lot| lot.remaining_quantity),
        );
        spread_cost(
            remaining_quantities.zip(remaining_costs.iter_mut()),
            remaining_quantity,
            remaining_cost,
        )?;
    }

    Ok((
        ReliefPlan::WeightedAverage {
            pop_count,
            partial_front_quantity,
            remaining_costs,
        },
        relieved_cost,
        slices,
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
) -> Result<(ReliefPlan, U256, Vec<LotSlice>), AccountingError> {
    let unknown = || AccountingError::UnknownLotId(lot_id.to_owned());
    let index = queue
        .lots
        .iter()
        .position(|lot| lot.lot_id == lot_id)
        .ok_or_else(unknown)?;
    let lot = queue.lots.get(index).ok_or_else(unknown)?;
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
    Ok((
        ReliefPlan::SpecificId { index, action },
        relieved_cost,
        vec![slice],
    ))
}

/// Converts a 512-bit queue accumulator into `U256`, failing with [`KernelMathError::Overflow`]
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

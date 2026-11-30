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
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{Address, U256, U512};
use hpm_domain::{AssetId, CostBasisMethod, PositionId, Sign};
use hpm_kernel::{KernelMathError, Rounding};
use serde::{Deserialize, Serialize};

use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val};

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

impl From<LotSlice> for ConsumedLot {
    fn from(slice: LotSlice) -> Self {
        Self {
            lot_id: slice.lot_id,
            acquisition_seq: slice.acquisition_seq,
            acquired_unix_secs: slice.acquired_unix_secs,
            quantity: slice.quantity,
            cost_basis_relieved_base: slice.cost_base,
        }
    }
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

/// Dedup key of a lot: `(position, asset, lot id)`.
type LotKey = (PositionId, AssetId, String);

/// Key of one lot queue: `(position, asset)`.
type QueueKey = (PositionId, AssetId);

/// Place of a lot in its position's relief order: acquisition time, then [`AcquisitionSeq`].
type ReliefOrder = (u64, AcquisitionSeq);

/// What a relief takes from one lot: the relieved quantity and basis, with the lineage of the
/// acquisition the lot descends from.
struct LotSlice {
    /// Id of the lot the slice was taken from.
    lot_id: String,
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
    /// Place of the slice's acquisition in a relief order.
    const fn relief_order(&self) -> ReliefOrder {
        (self.acquired_unix_secs, self.acquisition_seq)
    }
}

impl From<TaxLot> for LotSlice {
    /// All of `lot`, relieved in full.
    fn from(lot: TaxLot) -> Self {
        Self {
            lot_id: lot.lot_id,
            acquisition_seq: lot.acquisition_seq,
            acquired_unix_secs: lot.acquired_unix_secs,
            original_quantity: lot.original_quantity,
            quantity: lot.remaining_quantity,
            cost_base: lot.remaining_cost_base,
        }
    }
}

/// Lot relief computed on a copy of one `(position, asset)` queue; nothing is committed yet.
struct StagedRelief {
    /// The queue after relief.
    queue: VecDeque<TaxLot>,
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
    /// Lots the other slices open, each with its dedup key.
    opens: Vec<(LotKey, TaxLot)>,
}

/// Deterministic Cash-Flow & Cost-Basis Lot Ledger (`SPEC-04 §4.3`).
#[derive(Clone, Debug)]
pub struct LotLedger {
    base_currency: AssetId,
    method: CostBasisMethod,
    /// Open lots per `(position, asset)` in relief order, at most one per acquisition.
    lots: BTreeMap<QueueKey, VecDeque<TaxLot>>,
    seen_lot_ids: BTreeSet<LotKey>,
    seen_entry_ids: BTreeSet<String>,
    next_acquisition_seq: AcquisitionSeq,
    journal: Vec<CashFlowEvent>,
    cumulative_realized_pnl: SignedU256,
    cumulative_external_cashflow: SignedU256,
    cumulative_ordinary_income_base: U256,
}

impl LotLedger {
    /// Creates an empty [`LotLedger`] configured with `base_currency` and `method`.
    #[must_use]
    pub const fn new(base_currency: AssetId, method: CostBasisMethod) -> Self {
        Self {
            base_currency,
            method,
            lots: BTreeMap::new(),
            seen_lot_ids: BTreeSet::new(),
            seen_entry_ids: BTreeSet::new(),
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
        let lot_key = self.ensure_new_lot(&lot)?;

        // Compute ALL fallible updates BEFORE mutating any ledger state so failed acquisitions
        // leave `seen_lot_ids`, `lots`, counters, and `journal` completely untouched.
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
        let event = CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(lot.position_id.clone()),
            kind: req.cash_flow_kind,
            operation: LedgerOperation::Acquisition,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            counterparty: None,
            entry_id: Some(lot.lot_id.clone()),
            memo: format!("acquire lot {}", lot.lot_id),
        };

        let _inserted = self.seen_lot_ids.insert(lot_key);
        let queue = self
            .lots
            .entry((lot.position_id.clone(), lot.asset))
            .or_default();
        let place = relief_place(queue, lot.relief_order());
        queue.insert(place, lot);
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
        let key = (req.position_id.clone(), req.asset);
        let staged = self.stage_relief(&key, req.quantity, req.specific_lot_id.as_deref())?;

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

        self.commit_relief(&key, staged.queue)?;
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
        self.journal.push(CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(key.0),
            kind: req.cash_flow_kind,
            operation: LedgerOperation::Disposal,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            counterparty: None,
            entry_id: None,
            memo: format!("dispose {}", req.quantity),
        });

        Ok(DisposalResult {
            relieved_cost_base: staged.relieved_cost,
            proceeds_base: req.proceeds_base,
            realized_pnl_base,
            consumed_lots: consumed_lots(staged.slices),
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
        let key = (req.position_id, req.asset);
        let staged = self.stage_relief(&key, req.quantity, req.specific_lot_id.as_deref())?;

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

        self.commit_relief(&key, staged.queue)?;
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
        let _inserted = self.seen_entry_ids.insert(req.distribution_id.clone());
        self.journal.push(CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(key.0),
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
            consumed_lots: consumed_lots(staged.slices),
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
        let from_key = (req.from_position_id, req.asset);
        let to_key = (req.to_position_id, req.asset);
        let relief = self.stage_relief(&from_key, req.quantity, req.specific_lot_id.as_deref())?;
        let arrival = self.stage_arrival(&to_key, &req.transfer_id, &relief.slices)?;
        let moved = format!("transfer {} as {}", req.quantity, req.transfer_id);
        let out_memo = format!("{moved} to {}", to_key.0);
        let in_memo = format!("{moved} from {}", from_key.0);

        self.commit_relief(&from_key, relief.queue)?;
        let _inserted = self.seen_entry_ids.insert(req.transfer_id.clone());
        self.journal.push(internal_transfer_entry(
            req.timestamp_unix_secs,
            from_key.0,
            LedgerOperation::TransferOut,
            req.transfer_id.clone(),
            out_memo,
        ));
        self.journal.push(internal_transfer_entry(
            req.timestamp_unix_secs,
            to_key.0.clone(),
            LedgerOperation::TransferIn,
            req.transfer_id,
            in_memo,
        ));
        self.commit_arrival(to_key, arrival);

        Ok(TransferResult {
            moved_cost_base: relief.relieved_cost,
            consumed_lots: consumed_lots(relief.slices),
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
        let mut total = U256::ZERO;
        for ((pos, _), queue) in &self.lots {
            if pos == position_id {
                for lot in queue {
                    total = total
                        .checked_add(lot.remaining_cost_base)
                        .ok_or(KernelMathError::Overflow)?;
                }
            }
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
        for queue in self.lots.values() {
            for lot in queue {
                total = total
                    .checked_add(lot.remaining_cost_base)
                    .ok_or(KernelMathError::Overflow)?;
            }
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
            .iter()
            .filter(|((position, queue_asset), _)| position == position_id && *queue_asset == asset)
            .flat_map(|(_, queue)| queue)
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
        let mut lots: Vec<&TaxLot> = self.lots.values().flatten().collect();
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
        for lot in self.lots.values().flatten() {
            gap.add(SignedU256::positive(lot.remaining_cost_base))?;
        }
        Ok(gap.is_zero())
    }
}

impl LotLedger {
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

    /// Returns `lot`'s dedup key, refusing a lot id already used for its `(position, asset)`.
    fn ensure_new_lot(&self, lot: &TaxLot) -> Result<LotKey, AccountingError> {
        let lot_key = (lot.position_id.clone(), lot.asset, lot.lot_id.clone());
        if self.seen_lot_ids.contains(&lot_key) {
            return Err(duplicate_lot(lot_key));
        }
        Ok(lot_key)
    }

    /// Relieves `quantity` from the lots under `key` with the configured [`CostBasisMethod`], on
    /// a staged copy of the queue so a failure leaves the ledger untouched.
    fn stage_relief(
        &self,
        key: &QueueKey,
        quantity: U256,
        specific_lot_id: Option<&str>,
    ) -> Result<StagedRelief, AccountingError> {
        if quantity.is_zero() {
            return Err(AccountingError::InvalidInput(
                "relieved lot quantity must be positive".to_owned(),
            ));
        }
        let insufficient = |available| AccountingError::InsufficientLotQuantity {
            position_id: key.0.clone(),
            asset: key.1,
            requested: quantity,
            available,
        };
        let current = self.lots.get(key).ok_or_else(|| insufficient(U256::ZERO))?;
        let available = total_remaining_quantity(current)?;
        if available < quantity {
            return Err(insufficient(available));
        }
        let mut queue = current.clone();
        let (relieved_cost, slices) = match self.method {
            CostBasisMethod::Fifo => relieve_fifo(&mut queue, quantity)?,
            CostBasisMethod::WeightedAverage => {
                relieve_weighted_average(&mut queue, quantity, available)?
            }
            CostBasisMethod::SpecificId => {
                let target_id = specific_lot_id.ok_or_else(|| {
                    AccountingError::InvalidInput(
                        "SpecificId cost-basis relief requires specific_lot_id".to_owned(),
                    )
                })?;
                relieve_specific_id(&mut queue, target_id, quantity, insufficient)?
            }
        };
        Ok(StagedRelief {
            queue,
            relieved_cost,
            slices,
        })
    }

    /// Writes a staged relief back to the queue under `key`. Callers run it before any other
    /// write: the queue exists whenever [`Self::stage_relief`] succeeded, and if it ever did not,
    /// this fails before anything is written.
    fn commit_relief(
        &mut self,
        key: &QueueKey,
        queue: VecDeque<TaxLot>,
    ) -> Result<(), AccountingError> {
        let target = self
            .lots
            .get_mut(key)
            .ok_or(AccountingError::Math(KernelMathError::Underflow))?;
        *target = queue;
        Ok(())
    }

    /// Plans the arrival of transferred `slices` in the queue under `key` without changing it: a
    /// slice rejoins the open lot of its acquisition if the queue holds one, and otherwise opens a
    /// lot named `<transfer_id>/<source lot id>`. Every checked sum and lot-id check happens here,
    /// so [`Self::commit_arrival`] cannot fail.
    ///
    /// The slices come from distinct lots of one queue, whose ids are distinct, and one transfer
    /// id prefixes them all, so the ids this plan opens are distinct among themselves; only a
    /// collision with an id the destination has already used needs a check, one set lookup per
    /// opened lot.
    fn stage_arrival(
        &self,
        key: &QueueKey,
        transfer_id: &str,
        slices: &[LotSlice],
    ) -> Result<StagedArrival, AccountingError> {
        let queue = self.lots.get(key);
        let mut rejoins = Vec::new();
        let mut opens: Vec<(LotKey, TaxLot)> = Vec::new();
        for slice in slices {
            // The slices descend from distinct acquisitions, so a lot this plan opens is never the
            // open lot of a later slice's acquisition, and the unchanged queue decides each one.
            let same_acquisition = queue.and_then(|queue| {
                let index = relief_place(queue, slice.relief_order());
                queue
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
            let lot = TaxLot {
                lot_id: format!("{transfer_id}/{}", slice.lot_id),
                position_id: key.0.clone(),
                asset: key.1,
                acquisition_seq: slice.acquisition_seq,
                acquired_unix_secs: slice.acquired_unix_secs,
                original_quantity: slice.original_quantity,
                remaining_quantity: slice.quantity,
                remaining_cost_base: slice.cost_base,
            };
            // Distinct from the other opened ids by construction; only the destination's can clash.
            let lot_key = self.ensure_new_lot(&lot)?;
            opens.push((lot_key, lot));
        }
        Ok(StagedArrival { rejoins, opens })
    }

    /// Writes a planned arrival to the queue under `key`: each rejoined lot takes its new totals
    /// at the index it was planned at, before any opened lot shifts the queue, and each opened lot
    /// then goes to its place in the relief order. Cannot fail: nothing changes the queue between
    /// [`Self::stage_arrival`] and this write, so every index still holds its acquisition's lot.
    fn commit_arrival(&mut self, key: QueueKey, arrival: StagedArrival) {
        let queue = self.lots.entry(key).or_default();
        for Rejoin {
            index,
            quantity,
            cost_base,
        } in arrival.rejoins
        {
            if let Some(lot) = queue.get_mut(index) {
                lot.remaining_quantity = quantity;
                lot.remaining_cost_base = cost_base;
            }
        }
        for (lot_key, lot) in arrival.opens {
            let _inserted = self.seen_lot_ids.insert(lot_key);
            let place = relief_place(queue, lot.relief_order());
            queue.insert(place, lot);
        }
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

/// The refusal of a lot whose id is already used for its `(position, asset)`.
fn duplicate_lot((position_id, asset, lot_id): LotKey) -> AccountingError {
    AccountingError::DuplicateLotId {
        position_id,
        asset,
        lot_id,
    }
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

/// Relief records of `slices`, in relief order.
fn consumed_lots(slices: Vec<LotSlice>) -> Vec<ConsumedLot> {
    slices.into_iter().map(ConsumedLot::from).collect()
}

/// Sums the open quantity of a lot queue.
fn total_remaining_quantity(queue: &VecDeque<TaxLot>) -> Result<U256, AccountingError> {
    let mut total = U256::ZERO;
    for lot in queue {
        total = total
            .checked_add(lot.remaining_quantity)
            .ok_or(KernelMathError::Overflow)?;
    }
    Ok(total)
}

/// Relieves `quantity` from the front of `queue`, oldest lot first; a lot relieved in part gives
/// up its own basis pro rata, rounded down. Returns the relieved basis and slices.
fn relieve_fifo(
    queue: &mut VecDeque<TaxLot>,
    quantity: U256,
) -> Result<(U256, Vec<LotSlice>), AccountingError> {
    let mut relieved_cost = U256::ZERO;
    let mut slices = Vec::new();
    let mut outstanding = quantity;
    while !outstanding.is_zero() {
        let front = queue.front_mut().ok_or(KernelMathError::Underflow)?;
        let slice = if front.remaining_quantity <= outstanding {
            LotSlice::from(queue.pop_front().ok_or(KernelMathError::Underflow)?)
        } else {
            split_off(front, outstanding)?
        };
        outstanding = outstanding
            .checked_sub(slice.quantity)
            .ok_or(KernelMathError::Underflow)?;
        relieved_cost = relieved_cost
            .checked_add(slice.cost_base)
            .ok_or(KernelMathError::Overflow)?;
        slices.push(slice);
    }
    Ok((relieved_cost, slices))
}

/// Relieves `quantity` of a pool holding `pool_quantity` at its average cost: the relieved basis
/// is `⌊pool basis · quantity / pool_quantity⌋` (the whole basis for the whole pool). The units
/// leave oldest lot first, so every lot keeps its own acquisition date and quantity, and the
/// relieved and the remaining basis are each spread over their lots by quantity.
fn relieve_weighted_average(
    queue: &mut VecDeque<TaxLot>,
    quantity: U256,
    pool_quantity: U256,
) -> Result<(U256, Vec<LotSlice>), AccountingError> {
    let mut pool_cost = U256::ZERO;
    for lot in &*queue {
        pool_cost = pool_cost
            .checked_add(lot.remaining_cost_base)
            .ok_or(KernelMathError::Overflow)?;
    }
    let relieved_cost =
        checked_mul_div_u256_val(pool_cost, quantity, pool_quantity, Rounding::Down)?;
    let remaining_cost = pool_cost
        .checked_sub(relieved_cost)
        .ok_or(KernelMathError::Underflow)?;
    let remaining_quantity = pool_quantity
        .checked_sub(quantity)
        .ok_or(KernelMathError::Underflow)?;

    let (_, mut slices) = relieve_fifo(queue, quantity)?;
    spread_cost(
        slices
            .iter_mut()
            .map(|slice| (slice.quantity, &mut slice.cost_base)),
        quantity,
        relieved_cost,
    )?;
    spread_cost(
        queue
            .iter_mut()
            .map(|lot| (lot.remaining_quantity, &mut lot.remaining_cost_base)),
        remaining_quantity,
        remaining_cost,
    )?;
    Ok((relieved_cost, slices))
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

/// Relieves `quantity` from the lot named `lot_id`, which gives up its own basis pro rata,
/// rounded down (all of it when relieved in full).
fn relieve_specific_id(
    queue: &mut VecDeque<TaxLot>,
    lot_id: &str,
    quantity: U256,
    insufficient: impl FnOnce(U256) -> AccountingError,
) -> Result<(U256, Vec<LotSlice>), AccountingError> {
    let unknown = || AccountingError::UnknownLotId(lot_id.to_owned());
    let index = queue
        .iter()
        .position(|lot| lot.lot_id == lot_id)
        .ok_or_else(unknown)?;
    let lot = queue.get_mut(index).ok_or_else(unknown)?;
    let slice = match lot.remaining_quantity.cmp(&quantity) {
        Ordering::Less => return Err(insufficient(lot.remaining_quantity)),
        Ordering::Equal => LotSlice::from(queue.remove(index).ok_or_else(unknown)?),
        Ordering::Greater => split_off(lot, quantity)?,
    };
    Ok((slice.cost_base, vec![slice]))
}

/// Splits `quantity`, less than `lot`'s remaining quantity, off `lot` with its share of the lot's
/// basis rounded down.
fn split_off(lot: &mut TaxLot, quantity: U256) -> Result<LotSlice, AccountingError> {
    let cost = checked_mul_div_u256_val(
        lot.remaining_cost_base,
        quantity,
        lot.remaining_quantity,
        Rounding::Down,
    )?;
    lot.remaining_quantity = lot
        .remaining_quantity
        .checked_sub(quantity)
        .ok_or(KernelMathError::Underflow)?;
    lot.remaining_cost_base = lot
        .remaining_cost_base
        .checked_sub(cost)
        .ok_or(KernelMathError::Underflow)?;
    Ok(LotSlice {
        lot_id: lot.lot_id.clone(),
        acquisition_seq: lot.acquisition_seq,
        acquired_unix_secs: lot.acquired_unix_secs,
        original_quantity: lot.original_quantity,
        quantity,
        cost_base: cost,
    })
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

    /// Returns `true` iff the terms sum to zero.
    fn is_zero(&self) -> bool {
        self.positive == self.negative
    }
}

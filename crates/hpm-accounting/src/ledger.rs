//! Cash-Flow & Cost-Basis Lot Ledger supporting `Fifo`, `WeightedAverage`, and `SpecificId`
//! (`SPEC-04 §2.1`, `§4.3`).
//!
//! Four operations write the ledger, each atomic: acquisitions, disposals, distributions to
//! external recipients, and internal transfers between positions. Every journal entry carries the
//! [`LedgerOperation`] that wrote it (a transfer writes one entry for the source and one for the
//! destination), so readers never parse memo text.
//!
//! Because a single point-in-time onchain position snapshot CANNOT recover original principal or
//! cost basis (GPT-6.2-sol §3), principal and realized `PnL` are derived deterministically from
//! this append-only ledger using checked 256-bit arithmetic (`#![deny(clippy::arithmetic_side_effects)]`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, CostBasisMethod, PositionId};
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
    /// The basis of an internal transfer entered the destination position as a new lot.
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
    /// Human-readable memo; never parsed (use [`Self::operation`] and [`Self::kind`]).
    pub memo: String,
}

/// Open tax/accounting cost-basis lot for `(position_id, asset)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxLot {
    /// Unique lot identifier (required for [`CostBasisMethod::SpecificId`]).
    pub lot_id: String,
    /// Owning logical position.
    pub position_id: PositionId,
    /// Held asset identifier.
    pub asset: AssetId,
    /// Acquisition Unix timestamp in seconds.
    pub acquired_unix_secs: u64,
    /// Original acquired asset quantity in smallest asset units.
    pub original_quantity: U256,
    /// Remaining open asset quantity in smallest asset units.
    pub remaining_quantity: U256,
    /// Remaining cost basis in smallest units of `base_currency`.
    pub remaining_cost_base: U256,
}

/// Single lot relief slice recorded during a partial or full disposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumedLot {
    /// Relieved lot ID.
    pub lot_id: String,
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
    /// Unique id of this transfer (for example `txhash:logIndex`); it becomes the lot id in the
    /// destination position, and a replay is refused.
    pub transfer_id: String,
    /// Source position whose lots are relieved.
    pub from_position_id: PositionId,
    /// Destination position that receives the relieved basis as one new lot.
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
    /// Per-lot relief breakdown in the source position.
    pub consumed_lots: Vec<ConsumedLot>,
}

/// Dedup key of a lot: `(position, asset, lot id)`.
type LotKey = (PositionId, AssetId, String);

/// Lot relief computed on a copy of one `(position, asset)` queue; nothing is committed yet.
struct StagedRelief {
    queue: VecDeque<TaxLot>,
    relieved_cost: U256,
    consumed_lots: Vec<ConsumedLot>,
}

/// Deterministic Cash-Flow & Cost-Basis Lot Ledger (`SPEC-04 §4.3`).
#[derive(Clone, Debug)]
pub struct LotLedger {
    base_currency: AssetId,
    method: CostBasisMethod,
    lots: BTreeMap<(PositionId, AssetId), VecDeque<TaxLot>>,
    seen_lot_ids: BTreeSet<LotKey>,
    seen_entry_ids: BTreeSet<String>,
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
    /// A [`CashFlowKind::YieldOrIncentiveClaim`] acquisition books its `cost_base` (the reward's
    /// value when claimed) as ordinary income, so the claim keeps the `PnL` identity of
    /// [`Self::verify_pnl_conservation`] balanced (`SPEC-12 §5.1`).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InvalidInput`] if `quantity == 0`, `lot_id` is empty or already
    /// used for `(position_id, asset)`, [`AccountingError::UnsupportedCashFlowKind`] for
    /// [`CashFlowKind::Distribution`], or [`AccountingError::Math`] on 256-bit overflow.
    pub fn record_acquisition(&mut self, req: AcquisitionRequest) -> Result<(), AccountingError> {
        ensure_kind_allowed(LedgerOperation::Acquisition, req.cash_flow_kind)?;
        if req.lot_id.is_empty() || req.quantity.is_zero() {
            return Err(AccountingError::InvalidInput(
                "lot acquisition requires non-empty lot_id and positive quantity".to_owned(),
            ));
        }
        let lot = TaxLot {
            lot_id: req.lot_id,
            position_id: req.position_id,
            asset: req.asset,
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
            memo: format!("acquire lot {}", lot.lot_id),
        };

        self.open_lot(lot_key, lot);
        self.cumulative_external_cashflow = next_external_cashflow;
        self.cumulative_ordinary_income_base = next_ordinary_income;
        self.journal.push(event);
        Ok(())
    }

    /// Relieves lots for a partial or full disposal using the configured [`CostBasisMethod`]
    /// (`Fifo`, `WeightedAverage`, or `SpecificId`).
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
        ensure_kind_allowed(LedgerOperation::Disposal, req.cash_flow_kind)?;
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

        self.commit_relief(&key, staged.queue);
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
        self.journal.push(CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(key.0),
            kind: req.cash_flow_kind,
            operation: LedgerOperation::Disposal,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            counterparty: None,
            memo: format!("dispose {}", req.quantity),
        });

        Ok(DisposalResult {
            relieved_cost_base: staged.relieved_cost,
            proceeds_base: req.proceeds_base,
            realized_pnl_base,
            consumed_lots: staged.consumed_lots,
        })
    }

    /// Records a payout of `quantity` of `asset` from a position to an external recipient
    /// ([`CashFlowKind::Distribution`], `-CF` at `value_base`).
    ///
    /// Lots are relieved with the configured [`CostBasisMethod`]. The realised `PnL` is
    /// `value_base - relieved basis`: only the price move since the lots were acquired, because
    /// a claimed reward's claim-time value was already booked as ordinary income. The returned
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

        self.commit_relief(&key, staged.queue);
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
        let _inserted = self.seen_entry_ids.insert(req.distribution_id);
        self.journal.push(CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(key.0),
            kind: CashFlowKind::Distribution,
            operation: LedgerOperation::Distribution,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            counterparty: Some(req.recipient),
            memo,
        });

        Ok(DisposalResult {
            relieved_cost_base: staged.relieved_cost,
            proceeds_base: req.value_base,
            realized_pnl_base,
            consumed_lots: staged.consumed_lots,
        })
    }

    /// Moves `quantity` of `asset` and its cost basis from one position to another without
    /// realising `PnL` or touching external cash flow.
    ///
    /// The source lots are relieved with the configured [`CostBasisMethod`]; the relieved basis
    /// opens one lot in the destination, with lot id `transfer_id` and acquired at the transfer's
    /// timestamp. The journal gets a
    /// [`LedgerOperation::TransferOut`] entry for the source and a [`LedgerOperation::TransferIn`]
    /// entry for the destination, both [`CashFlowKind::InternalRebalance`] with zero cash flow.
    /// Atomic like [`Self::record_disposal`].
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InvalidInput`] for an empty `transfer_id`, a zero quantity or a
    /// `transfer_id` already used as a lot id in the destination,
    /// [`AccountingError::DuplicateEntryId`] for a replayed id, [`AccountingError::SelfTransfer`]
    /// when source and destination are the same position, or the lot-relief errors of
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
        let staged = self.stage_relief(&from_key, req.quantity, req.specific_lot_id.as_deref())?;
        let lot = TaxLot {
            lot_id: req.transfer_id.clone(),
            position_id: req.to_position_id,
            asset: req.asset,
            acquired_unix_secs: req.timestamp_unix_secs,
            original_quantity: req.quantity,
            remaining_quantity: req.quantity,
            remaining_cost_base: staged.relieved_cost,
        };
        let lot_key = self.ensure_new_lot(&lot)?;
        let moved = format!("transfer {} as {}", req.quantity, req.transfer_id);
        let out_memo = format!("{moved} to {}", lot.position_id);
        let in_memo = format!("{moved} from {}", from_key.0);
        let to_position_id = lot.position_id.clone();

        self.commit_relief(&from_key, staged.queue);
        self.open_lot(lot_key, lot);
        let _inserted = self.seen_entry_ids.insert(req.transfer_id);
        self.journal.push(internal_transfer_entry(
            req.timestamp_unix_secs,
            from_key.0,
            LedgerOperation::TransferOut,
            out_memo,
        ));
        self.journal.push(internal_transfer_entry(
            req.timestamp_unix_secs,
            to_position_id,
            LedgerOperation::TransferIn,
            in_memo,
        ));

        Ok(TransferResult {
            moved_cost_base: staged.relieved_cost,
            consumed_lots: staged.consumed_lots,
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

    /// Returns all currently open tax lots in deterministic chronological acquisition order.
    #[must_use]
    pub fn open_lots(&self) -> Vec<&TaxLot> {
        let mut lots: Vec<&TaxLot> = self.lots.values().flat_map(|q| q.iter()).collect();
        lots.sort_by(|a, b| {
            a.acquired_unix_secs
                .cmp(&b.acquired_unix_secs)
                .then_with(|| a.position_id.cmp(&b.position_id))
                .then_with(|| a.asset.cmp(&b.asset))
                .then_with(|| a.lot_id.cmp(&b.lot_id))
        });
        lots
    }

    /// Verifies the fundamental accounting `PnL` conservation identity (`SPEC-04 §4.3`,
    /// `SPEC-12 §5.1`):
    /// `RealizedPnL + UnrealizedPnL + OrdinaryIncome == EndNAV - StartNAV - NetExternalCashFlow`
    /// (when `StartNAV` is `0` for a fresh ledger initialized before first deposit).
    ///
    /// A claimed reward enters inventory with its claim-time value as cost basis, so without the
    /// ordinary-income term the identity would be off by exactly that value.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on overflow.
    pub fn verify_pnl_conservation(
        &self,
        start_nav_base: U256,
        end_nav_base: U256,
    ) -> Result<bool, AccountingError> {
        let nav_delta = SignedU256::from_diff(end_nav_base, start_nav_base);
        let lhs = nav_delta.checked_sub(self.cumulative_external_cashflow)?;
        let unrealized = self.unrealized_pnl_base(end_nav_base)?;
        let rhs = self
            .cumulative_realized_pnl
            .checked_add(unrealized)?
            .checked_add(SignedU256::positive(self.cumulative_ordinary_income_base))?;
        Ok(lhs == rhs)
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
            return Err(AccountingError::InvalidInput(format!(
                "duplicate lot_id `{}` for position `{}` asset {}",
                lot.lot_id, lot.position_id, lot.asset
            )));
        }
        Ok(lot_key)
    }

    /// Opens `lot` under its dedup key; infallible, so callers run it after every fallible step.
    fn open_lot(&mut self, lot_key: LotKey, lot: TaxLot) {
        let _inserted = self.seen_lot_ids.insert(lot_key);
        self.lots
            .entry((lot.position_id.clone(), lot.asset))
            .or_default()
            .push_back(lot);
    }

    /// Relieves `quantity` from the lots under `key` with the configured [`CostBasisMethod`], on
    /// a staged copy of the queue so a failure leaves the ledger untouched.
    fn stage_relief(
        &self,
        key: &(PositionId, AssetId),
        quantity: U256,
        specific_lot_id: Option<&str>,
    ) -> Result<StagedRelief, AccountingError> {
        if quantity.is_zero() {
            return Err(AccountingError::InvalidInput(
                "relieved lot quantity must be positive".to_owned(),
            ));
        }
        let mut queue = self.lots.get(key).cloned().unwrap_or_default();
        let available = total_remaining_quantity(&queue)?;
        if available < quantity {
            return Err(AccountingError::InsufficientLotQuantity {
                position_id: key.0.clone(),
                asset: key.1,
                requested: quantity,
                available,
            });
        }
        let (relieved_cost, consumed_lots) = match self.method {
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
                relieve_specific_id(&mut queue, target_id, quantity, &key.0, key.1)?
            }
        };
        Ok(StagedRelief {
            queue,
            relieved_cost,
            consumed_lots,
        })
    }

    /// Commits a staged relief by replacing the queue under `key`; `stage_relief` succeeded only
    /// if that queue exists.
    fn commit_relief(&mut self, key: &(PositionId, AssetId), queue: VecDeque<TaxLot>) {
        if let Some(target) = self.lots.get_mut(key) {
            *target = queue;
        }
    }
}

/// Refuses [`CashFlowKind::Distribution`] outside [`LotLedger::record_distribution`], the only
/// operation that carries the recipient.
fn ensure_kind_allowed(
    operation: LedgerOperation,
    kind: CashFlowKind,
) -> Result<(), AccountingError> {
    if kind == CashFlowKind::Distribution && operation != LedgerOperation::Distribution {
        return Err(AccountingError::UnsupportedCashFlowKind { operation, kind });
    }
    Ok(())
}

/// Journal entry for one leg of an internal transfer: zero cash flow, no counterparty.
fn internal_transfer_entry(
    timestamp_unix_secs: u64,
    position_id: PositionId,
    operation: LedgerOperation,
    memo: String,
) -> CashFlowEvent {
    CashFlowEvent {
        timestamp_unix_secs,
        position_id: Some(position_id),
        kind: CashFlowKind::InternalRebalance,
        operation,
        external_cashflow_base_raw: SignedU256::ZERO.to_raw_signed_string(),
        counterparty: None,
        memo,
    }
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

fn relieve_fifo(
    queue: &mut VecDeque<TaxLot>,
    mut remaining_to_relieve: U256,
) -> Result<(U256, Vec<ConsumedLot>), AccountingError> {
    let mut total_cost = U256::ZERO;
    let mut consumed = Vec::new();

    while !remaining_to_relieve.is_zero() {
        let Some(mut front) = queue.pop_front() else {
            return Err(AccountingError::Math(KernelMathError::Underflow));
        };
        if front.remaining_quantity <= remaining_to_relieve {
            let qty = front.remaining_quantity;
            let cost = front.remaining_cost_base;
            remaining_to_relieve = remaining_to_relieve
                .checked_sub(qty)
                .ok_or(KernelMathError::Underflow)?;
            total_cost = total_cost
                .checked_add(cost)
                .ok_or(KernelMathError::Overflow)?;
            consumed.push(ConsumedLot {
                lot_id: front.lot_id,
                quantity: qty,
                cost_basis_relieved_base: cost,
            });
        } else {
            let cost_slice = checked_mul_div_u256_val(
                front.remaining_cost_base,
                remaining_to_relieve,
                front.remaining_quantity,
                Rounding::Down,
            )?;
            front.remaining_quantity = front
                .remaining_quantity
                .checked_sub(remaining_to_relieve)
                .ok_or(KernelMathError::Underflow)?;
            front.remaining_cost_base = front
                .remaining_cost_base
                .checked_sub(cost_slice)
                .ok_or(KernelMathError::Underflow)?;
            total_cost = total_cost
                .checked_add(cost_slice)
                .ok_or(KernelMathError::Overflow)?;
            consumed.push(ConsumedLot {
                lot_id: front.lot_id.clone(),
                quantity: remaining_to_relieve,
                cost_basis_relieved_base: cost_slice,
            });
            queue.push_front(front);
            remaining_to_relieve = U256::ZERO;
        }
    }

    Ok((total_cost, consumed))
}

fn relieve_weighted_average(
    queue: &mut VecDeque<TaxLot>,
    qty_to_relieve: U256,
    total_avail_qty: U256,
) -> Result<(U256, Vec<ConsumedLot>), AccountingError> {
    let mut total_pool_cost = U256::ZERO;
    let mut total_orig_qty = U256::ZERO;
    for lot in queue.iter() {
        total_pool_cost = total_pool_cost
            .checked_add(lot.remaining_cost_base)
            .ok_or(KernelMathError::Overflow)?;
        total_orig_qty = total_orig_qty
            .checked_add(lot.original_quantity)
            .ok_or(KernelMathError::Overflow)?;
    }

    let relieved_cost = if qty_to_relieve == total_avail_qty {
        total_pool_cost
    } else {
        checked_mul_div_u256_val(
            total_pool_cost,
            qty_to_relieve,
            total_avail_qty,
            Rounding::Down,
        )?
    };

    let new_qty = total_avail_qty
        .checked_sub(qty_to_relieve)
        .ok_or(KernelMathError::Underflow)?;
    let new_cost = total_pool_cost
        .checked_sub(relieved_cost)
        .ok_or(KernelMathError::Underflow)?;

    let template = queue
        .front()
        .cloned()
        .ok_or(AccountingError::Math(KernelMathError::Underflow))?;
    queue.clear();
    if !new_qty.is_zero() {
        queue.push_back(TaxLot {
            lot_id: "weighted_avg_pool".to_owned(),
            position_id: template.position_id,
            asset: template.asset,
            acquired_unix_secs: template.acquired_unix_secs,
            original_quantity: total_orig_qty,
            remaining_quantity: new_qty,
            remaining_cost_base: new_cost,
        });
    }

    Ok((
        relieved_cost,
        vec![ConsumedLot {
            lot_id: "weighted_avg_pool".to_owned(),
            quantity: qty_to_relieve,
            cost_basis_relieved_base: relieved_cost,
        }],
    ))
}

fn relieve_specific_id(
    queue: &mut VecDeque<TaxLot>,
    target_lot_id: &str,
    qty_to_relieve: U256,
    position_id: &PositionId,
    asset: AssetId,
) -> Result<(U256, Vec<ConsumedLot>), AccountingError> {
    let pos_idx = queue
        .iter()
        .position(|l| l.lot_id == target_lot_id)
        .ok_or_else(|| AccountingError::UnknownLotId(target_lot_id.to_owned()))?;

    let lot = queue
        .get_mut(pos_idx)
        .ok_or_else(|| AccountingError::UnknownLotId(target_lot_id.to_owned()))?;

    if lot.remaining_quantity < qty_to_relieve {
        return Err(AccountingError::InsufficientLotQuantity {
            position_id: position_id.clone(),
            asset,
            requested: qty_to_relieve,
            available: lot.remaining_quantity,
        });
    }

    let cost_slice = if lot.remaining_quantity == qty_to_relieve {
        lot.remaining_cost_base
    } else {
        checked_mul_div_u256_val(
            lot.remaining_cost_base,
            qty_to_relieve,
            lot.remaining_quantity,
            Rounding::Down,
        )?
    };

    lot.remaining_quantity = lot
        .remaining_quantity
        .checked_sub(qty_to_relieve)
        .ok_or(KernelMathError::Underflow)?;
    lot.remaining_cost_base = lot
        .remaining_cost_base
        .checked_sub(cost_slice)
        .ok_or(KernelMathError::Underflow)?;
    let empty_now = lot.remaining_quantity.is_zero();
    if empty_now {
        let _ = queue.remove(pos_idx);
    }

    Ok((
        cost_slice,
        vec![ConsumedLot {
            lot_id: target_lot_id.to_owned(),
            quantity: qty_to_relieve,
            cost_basis_relieved_base: cost_slice,
        }],
    ))
}

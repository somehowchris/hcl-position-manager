//! Cash-Flow & Cost-Basis Lot Ledger supporting `Fifo`, `WeightedAverage`, and `SpecificId`
//! (`SPEC-04 §2.1`, `§4.3`).
//!
//! Because a single point-in-time onchain position snapshot CANNOT recover original principal or
//! cost basis (GPT-6.2-sol §3), principal and realized `PnL` are derived deterministically from
//! this append-only ledger using checked 256-bit arithmetic (`#![deny(clippy::arithmetic_side_effects)]`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::U256;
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
}

impl CashFlowKind {
    /// Returns `true` iff this event is an external capital flow entering/leaving portfolio scope.
    #[must_use]
    pub const fn is_external_cashflow(self) -> bool {
        matches!(self, Self::ExternalDeposit | Self::ExternalWithdrawal)
    }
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
    /// Signed base-currency cash-flow amount (`+` deposit, `-` withdrawal, `0` internal).
    pub external_cashflow_base_raw: String,
    /// Event memo.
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

/// Deterministic Cash-Flow & Cost-Basis Lot Ledger (`SPEC-04 §4.3`).
#[derive(Clone, Debug)]
pub struct LotLedger {
    base_currency: AssetId,
    method: CostBasisMethod,
    lots: BTreeMap<(PositionId, AssetId), VecDeque<TaxLot>>,
    seen_lot_ids: BTreeSet<(PositionId, AssetId, String)>,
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
    /// Returns [`AccountingError::InvalidInput`] if `quantity == 0` or `lot_id` is empty, or
    /// [`AccountingError::Math`] on 256-bit overflow.
    pub fn record_acquisition(&mut self, req: AcquisitionRequest) -> Result<(), AccountingError> {
        if req.lot_id.is_empty() || req.quantity.is_zero() {
            return Err(AccountingError::InvalidInput(
                "lot acquisition requires non-empty lot_id and positive quantity".to_owned(),
            ));
        }
        let lot_dedup_key = (req.position_id.clone(), req.asset, req.lot_id.clone());
        if self.seen_lot_ids.contains(&lot_dedup_key) {
            return Err(AccountingError::InvalidInput(format!(
                "duplicate lot_id `{}` for position `{}` asset {}",
                req.lot_id, req.position_id, req.asset
            )));
        }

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

        let key = (req.position_id.clone(), req.asset);
        let lot = TaxLot {
            lot_id: req.lot_id.clone(),
            position_id: req.position_id.clone(),
            asset: req.asset,
            acquired_unix_secs: req.timestamp_unix_secs,
            original_quantity: req.quantity,
            remaining_quantity: req.quantity,
            remaining_cost_base: req.cost_base,
        };
        let event = CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(req.position_id),
            kind: req.cash_flow_kind,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            memo: format!("acquire lot {}", req.lot_id),
        };

        let _inserted = self.seen_lot_ids.insert(lot_dedup_key);
        self.lots.entry(key).or_default().push_back(lot);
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
    /// Returns [`AccountingError::InsufficientLotQuantity`], [`AccountingError::UnknownLotId`], or
    /// [`AccountingError::Math`].
    pub fn record_disposal(
        &mut self,
        req: &DisposalRequest,
    ) -> Result<DisposalResult, AccountingError> {
        if req.quantity.is_zero() {
            return Err(AccountingError::InvalidInput(
                "disposal quantity must be positive".to_owned(),
            ));
        }

        let key = (req.position_id.clone(), req.asset);
        let existing_queue =
            self.lots
                .get(&key)
                .ok_or_else(|| AccountingError::InsufficientLotQuantity {
                    position_id: req.position_id.clone(),
                    asset: req.asset,
                    requested: req.quantity,
                    available: U256::ZERO,
                })?;

        let mut total_avail = U256::ZERO;
        for lot in existing_queue {
            total_avail = total_avail
                .checked_add(lot.remaining_quantity)
                .ok_or(KernelMathError::Overflow)?;
        }
        if total_avail < req.quantity {
            return Err(AccountingError::InsufficientLotQuantity {
                position_id: req.position_id.clone(),
                asset: req.asset,
                requested: req.quantity,
                available: total_avail,
            });
        }

        // Stage lot mutations on a local copy and validate EVERY checked accumulation before
        // committing to `self` so any mid-operation error leaves the ledger untouched!
        let mut staged_queue = existing_queue.clone();
        let (relieved_cost, consumed_lots) = match self.method {
            CostBasisMethod::Fifo => relieve_fifo(&mut staged_queue, req.quantity)?,
            CostBasisMethod::WeightedAverage => {
                relieve_weighted_average(&mut staged_queue, req.quantity, total_avail)?
            }
            CostBasisMethod::SpecificId => {
                let target_id = req.specific_lot_id.as_deref().ok_or_else(|| {
                    AccountingError::InvalidInput(
                        "SpecificId cost-basis disposal requires specific_lot_id".to_owned(),
                    )
                })?;
                relieve_specific_id(
                    &mut staged_queue,
                    target_id,
                    req.quantity,
                    &req.position_id,
                    req.asset,
                )?
            }
        };

        let realized_pnl_base = SignedU256::from_diff(req.proceeds_base, relieved_cost);
        let next_realized_pnl = self
            .cumulative_realized_pnl
            .checked_add(realized_pnl_base)?;

        let ext_cf = if req.cash_flow_kind == CashFlowKind::ExternalWithdrawal {
            SignedU256::negative(req.proceeds_base)
        } else {
            SignedU256::ZERO
        };
        let next_external_cashflow = self.cumulative_external_cashflow.checked_add(ext_cf)?;

        let event = CashFlowEvent {
            timestamp_unix_secs: req.timestamp_unix_secs,
            position_id: Some(req.position_id.clone()),
            kind: req.cash_flow_kind,
            external_cashflow_base_raw: ext_cf.to_raw_signed_string(),
            memo: format!("dispose {}", req.quantity),
        };

        if let Some(target_queue) = self.lots.get_mut(&key) {
            *target_queue = staged_queue;
        }
        self.cumulative_realized_pnl = next_realized_pnl;
        self.cumulative_external_cashflow = next_external_cashflow;
        self.journal.push(event);

        Ok(DisposalResult {
            relieved_cost_base: relieved_cost,
            proceeds_base: req.proceeds_base,
            realized_pnl_base,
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

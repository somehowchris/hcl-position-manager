//! 100% Generalized Historical Time-Series Accounting, Cashflow-Adjusted TWR & MWR/XIRR,
//! Max Drawdown, and Deterministic RFC 4180 CSV + Canonical JSON Export (`SPEC-04 §4.3–4.4`).
//!
//! Strictly obeys:
//! - ZERO hardcoded addresses or wallet-specific branching (`ACCT-003`).
//! - ZERO IEEE-754 floating-point math (`#![deny(clippy::arithmetic_side_effects)]`): both TWR
//!   (`SCALE = 10^18`) and MWR / XIRR (`i128` fixed-point `ln`/`exp` bisection in `[-99.99%, +10,000%]`,
//!   `< 1 bps` accuracy) execute purely in checked deterministic integer arithmetic!

use core::fmt::Write as _;

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, BlockRef, CostBasisMethod, HistoricalAnalyticsExport, HistoricalCheckpointRow,
    HistoricalPerformanceSummary, PositionId, SCHEMA_VERSION, ValuationCompleteness,
};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding};

use crate::dual_valuation::compute_gap_bps_u256;
use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val};

/// Fixed-point scaling factor for Time-Weighted Return compounding (`10^18`).
const TWR_SCALE: u128 = 1_000_000_000_000_000_000;

/// Fixed-point scaling factor for deterministic `i128` MWR / XIRR `ln`/`exp` bisection (`10^12`).
const FP_SCALE: i128 = 1_000_000_000_000;

/// `ln(2) * 10^12` = `693_147_180_560` (accurate to 12 decimal digits).
const LN2_SCALED: i128 = 693_147_180_560;

/// Lower MWR bisection bound: `-99.99%` = `-9_999` bps.
const MWR_MIN_BPS: i64 = -9_999;
/// Upper MWR bisection bound: `+10,000%` = `+1_000_000` bps.
const MWR_MAX_BPS: i64 = 1_000_000;

/// Canonical RFC 4180 CSV header matching `SPEC-04 §4.4` 1:1.
pub const HISTORICAL_CSV_HEADER: &str = "timestamp_utc,chain_id,block_number,block_hash,position_id,protocol,layer_depth,base_currency,onchain_mark_base,swap_realizable_base,spread_bps,external_cashflow_base,principal_base,native_yield_base,swap_fees_base,incentives_base,protocol_fees_base,gas_fees_base,realized_pnl_base,unrealized_pnl_base,twr_bps,mwr_bps,completeness";

/// Per-layer attribution snapshot attached to a historical checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalPositionCheckpoint {
    /// Logical position identifier.
    pub position_id: PositionId,
    /// Protocol tag string.
    pub protocol: String,
    /// Zero-based layer depth.
    pub layer_depth: u8,
    /// Onchain mark value in smallest base units (`None` if unpriced).
    pub onchain_mark_base: Option<U256>,
    /// Realizable unwind value in smallest base units (`None` if locked/no route).
    pub swap_realizable_base: Option<U256>,
    /// External cashflow at this checkpoint (`+` deposit, `-` withdrawal, `0` none).
    pub external_cashflow_base: SignedU256,
    /// Principal cost basis.
    pub principal_base: SignedU256,
    /// Native protocol yield.
    pub native_yield_base: SignedU256,
    /// Swap fees earned.
    pub swap_fees_base: SignedU256,
    /// Incentive emissions earned.
    pub incentives_base: SignedU256,
    /// Protocol fees paid.
    pub protocol_fees_base: SignedU256,
    /// EVM + L2 L1-DA gas fees paid.
    pub gas_fees_base: SignedU256,
    /// Realized `PnL`.
    pub realized_pnl_base: SignedU256,
    /// Unrealized `PnL`.
    pub unrealized_pnl_base: SignedU256,
    /// Valuation completeness status.
    pub completeness: ValuationCompleteness,
}

/// Single portfolio-level historical checkpoint at a pinned [`BlockRef`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalCheckpointInput {
    /// Pinned EVM block reference (chain, number, hash, timestamp).
    pub block_ref: BlockRef,
    /// Portfolio onchain mark NAV (`None` if unpriced).
    pub onchain_mark_base: Option<U256>,
    /// Portfolio realizable unwind NAV (`None` if locked/no route).
    pub swap_realizable_base: Option<U256>,
    /// External capital inflow (`+`) or outflow (`-`) occurring at this checkpoint.
    pub external_cashflow_base: SignedU256,
    /// Portfolio principal cost basis.
    pub principal_base: SignedU256,
    /// Cumulative or period native yield.
    pub native_yield_base: SignedU256,
    /// Cumulative or period swap fees.
    pub swap_fees_base: SignedU256,
    /// Cumulative or period incentive emissions.
    pub incentives_base: SignedU256,
    /// Cumulative or period protocol fees paid.
    pub protocol_fees_base: SignedU256,
    /// Cumulative or period gas fees paid.
    pub gas_fees_base: SignedU256,
    /// Cumulative realized `PnL`.
    pub realized_pnl_base: SignedU256,
    /// Current unrealized `PnL`.
    pub unrealized_pnl_base: SignedU256,
    /// Completeness status for this checkpoint.
    pub completeness: ValuationCompleteness,
    /// Optional per-position layer rows observed at this checkpoint.
    pub position_layers: Vec<HistoricalPositionCheckpoint>,
}

/// Selects whether MWR is computed as cumulative return over the observed window `[t_0, t_M]` or
/// annualized XIRR over a 365-day year (`31_536_000` seconds).
#[expect(clippy::exhaustive_enums, reason = "closed MWR horizon basis ontology")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MwrHorizon {
    /// Cumulative money-weighted return over the exact window `[t_0, t_M]`.
    CumulativeWindow,
    /// Annualized XIRR normalized to a 365-day year (`31_536_000` seconds).
    Annualized365Days,
}

/// Cash-flow point `(timestamp_unix_secs, investor_cashflow_base)` for MWR/XIRR calculation.
///
/// Sign convention follows standard financial NPV / XIRR:
/// - Capital invested into the portfolio (initial NAV + deposits) is **negative** (`< 0`).
/// - Capital withdrawn from the portfolio and terminal `NAV_M` are **positive** (`> 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimedCashFlow {
    /// Event Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Investor perspective cashflow (`-` investment, `+` return/withdrawal/ending NAV).
    pub amount_base: i128,
}

/// Full-precision 256-bit cash-flow point `(timestamp_unix_secs, investor_cashflow_base)` for
/// MWR/XIRR calculation without dropping flows exceeding `i128::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WideTimedCashFlow {
    /// Event Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Investor perspective cashflow (`-` investment, `+` return/withdrawal/ending NAV).
    pub amount_base: SignedU256,
}

/// Explicit outcome of deterministic fixed-point Money-Weighted Return (MWR / XIRR) root-finding.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed MWR solver outcome ontology distinguishing unique, ambiguous, missing, and overflow cases"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MwrOutcome {
    /// Unique root found inside `[-9_999 bps, +1_000_000 bps]`.
    Solved(i64),
    /// Multiple distinct roots exist inside `[-9_999 bps, +1_000_000 bps]` (non-monotonic cashflow
    /// series such as `[-100, +230, -132]`); IRR is financially ambiguous.
    AmbiguousMultipleRoots {
        /// Distinct root estimates in basis points sorted ascending.
        roots_bps: Vec<i64>,
    },
    /// No root exists inside `[-9_999 bps, +1_000_000 bps]`.
    NoRootInRange,
    /// Fewer than 2 non-zero cashflows, zero duration, or all cashflows share the same sign.
    InsufficientData,
    /// Fixed-point NPV evaluation overflowed `i128` bounds at a probe point.
    NumericOverflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TwrState {
    Uninitialized,
    Active,
    Incomplete,
}

struct SeriesAcc {
    twr_wealth: U256,
    peak_wealth: U256,
    max_drawdown_bps: u32,
    twr_state: TwrState,
    prev_nav: Option<U256>,
    net_external_cf: SignedU256,
    investor_flows: Vec<WideTimedCashFlow>,
    rows: Vec<HistoricalCheckpointRow>,
}

impl SeriesAcc {
    fn new(capacity: usize) -> Self {
        let initial = U256::from(TWR_SCALE);
        Self {
            twr_wealth: initial,
            peak_wealth: initial,
            max_drawdown_bps: 0,
            twr_state: TwrState::Uninitialized,
            prev_nav: None,
            net_external_cf: SignedU256::ZERO,
            investor_flows: Vec::with_capacity(capacity),
            rows: Vec::with_capacity(capacity),
        }
    }

    fn process_checkpoint(
        &mut self,
        idx: usize,
        cp: &HistoricalCheckpointInput,
    ) -> Result<(), AccountingError> {
        let nav_opt = cp.onchain_mark_base.or(cp.swap_realizable_base);
        let cf = cp.external_cashflow_base;

        if idx == 0 {
            if let Some(start_nav) = nav_opt {
                if !start_nav.is_zero() {
                    self.investor_flows.push(WideTimedCashFlow {
                        timestamp_unix_secs: cp.block_ref.timestamp,
                        amount_base: SignedU256::negative(start_nav),
                    });
                }
            } else if !cf.is_zero() {
                self.twr_state = TwrState::Incomplete;
            }
            self.prev_nav = nav_opt;
        } else {
            self.net_external_cf = self.net_external_cf.checked_add(cf)?;
            if !cf.is_zero() {
                self.investor_flows.push(WideTimedCashFlow {
                    timestamp_unix_secs: cp.block_ref.timestamp,
                    amount_base: cf.negate(),
                });
            }
            self.update_twr_and_drawdown(nav_opt, cf)?;
            if nav_opt.is_some() {
                self.prev_nav = nav_opt;
            }
        }

        let row_twr_bps = match self.twr_state {
            TwrState::Active => Some(wealth_index_to_return_bps(self.twr_wealth)?),
            TwrState::Uninitialized | TwrState::Incomplete => None,
        };

        // Prefix MWR is NOT recomputed O(N^2) on every row; the window MWR is attached to the
        // terminal portfolio row and callers needing a full prefix curve call
        // `compute_prefix_mwr_series` on demand.
        self.rows.push(build_portfolio_row(cp, row_twr_bps, None)?);
        for layer in &cp.position_layers {
            self.rows.push(build_layer_row(cp, layer)?);
        }
        Ok(())
    }

    fn update_twr_and_drawdown(
        &mut self,
        nav_opt: Option<U256>,
        cf: SignedU256,
    ) -> Result<(), AccountingError> {
        if self.twr_state == TwrState::Incomplete {
            return Ok(());
        }
        let Some(c_nav) = nav_opt else {
            // An external cash flow occurring across an unpriced checkpoint breaks TWR linking;
            // NEVER bridge over the missing valuation as if the deposit were investment return!
            if !cf.is_zero() {
                self.twr_state = TwrState::Incomplete;
            }
            return Ok(());
        };
        if let Some(p_nav) = self.prev_nav {
            let start_capital = SignedU256::positive(p_nav).checked_add(cf)?;
            if start_capital.is_negative() || start_capital.is_zero() {
                if !c_nav.is_zero() {
                    self.twr_state = TwrState::Incomplete;
                }
                return Ok(());
            }
            self.twr_wealth = checked_mul_div_u256_val(
                self.twr_wealth,
                c_nav,
                start_capital.magnitude(),
                Rounding::Down,
            )?;
            self.twr_state = TwrState::Active;
            if self.twr_wealth > self.peak_wealth {
                self.peak_wealth = self.twr_wealth;
            } else if self.peak_wealth > U256::ZERO {
                let dd = compute_gap_bps_u256(self.peak_wealth, self.twr_wealth)?;
                if dd > self.max_drawdown_bps {
                    self.max_drawdown_bps = dd;
                }
            }
        }
        Ok(())
    }
}

fn build_portfolio_row(
    cp: &HistoricalCheckpointInput,
    row_twr_bps: Option<i64>,
    row_money_weighted_bps: Option<i64>,
) -> Result<HistoricalCheckpointRow, AccountingError> {
    let spread_bps = match (cp.onchain_mark_base, cp.swap_realizable_base) {
        (Some(mark), Some(real)) => Some(compute_gap_bps_u256(mark, real)?),
        _ => None,
    };
    Ok(HistoricalCheckpointRow {
        timestamp_unix_secs: cp.block_ref.timestamp,
        chain: cp.block_ref.chain,
        block_number: cp.block_ref.number,
        block_hash: cp.block_ref.hash,
        position_id: None,
        protocol: None,
        layer_depth: None,
        onchain_mark_base_raw: cp.onchain_mark_base.map(|v| v.to_string()),
        swap_realizable_base_raw: cp.swap_realizable_base.map(|v| v.to_string()),
        inefficiency_gap_bps: spread_bps,
        external_cashflow_base_raw: cp.external_cashflow_base.to_raw_signed_string(),
        principal_base_raw: cp.principal_base.to_raw_signed_string(),
        native_yield_base_raw: cp.native_yield_base.to_raw_signed_string(),
        swap_fees_base_raw: cp.swap_fees_base.to_raw_signed_string(),
        incentives_base_raw: cp.incentives_base.to_raw_signed_string(),
        protocol_fees_base_raw: cp.protocol_fees_base.to_raw_signed_string(),
        gas_fees_base_raw: cp.gas_fees_base.to_raw_signed_string(),
        realized_pnl_base_raw: cp.realized_pnl_base.to_raw_signed_string(),
        unrealized_pnl_base_raw: cp.unrealized_pnl_base.to_raw_signed_string(),
        cumulative_twr_bps: row_twr_bps,
        cumulative_mwr_bps: row_money_weighted_bps,
        completeness: cp.completeness,
    })
}

fn build_layer_row(
    cp: &HistoricalCheckpointInput,
    layer: &HistoricalPositionCheckpoint,
) -> Result<HistoricalCheckpointRow, AccountingError> {
    let layer_spread = match (layer.onchain_mark_base, layer.swap_realizable_base) {
        (Some(mark), Some(real)) => Some(compute_gap_bps_u256(mark, real)?),
        _ => None,
    };
    Ok(HistoricalCheckpointRow {
        timestamp_unix_secs: cp.block_ref.timestamp,
        chain: cp.block_ref.chain,
        block_number: cp.block_ref.number,
        block_hash: cp.block_ref.hash,
        position_id: Some(layer.position_id.clone()),
        protocol: Some(layer.protocol.clone()),
        layer_depth: Some(layer.layer_depth),
        onchain_mark_base_raw: layer.onchain_mark_base.map(|v| v.to_string()),
        swap_realizable_base_raw: layer.swap_realizable_base.map(|v| v.to_string()),
        inefficiency_gap_bps: layer_spread,
        external_cashflow_base_raw: layer.external_cashflow_base.to_raw_signed_string(),
        principal_base_raw: layer.principal_base.to_raw_signed_string(),
        native_yield_base_raw: layer.native_yield_base.to_raw_signed_string(),
        swap_fees_base_raw: layer.swap_fees_base.to_raw_signed_string(),
        incentives_base_raw: layer.incentives_base.to_raw_signed_string(),
        protocol_fees_base_raw: layer.protocol_fees_base.to_raw_signed_string(),
        gas_fees_base_raw: layer.gas_fees_base.to_raw_signed_string(),
        realized_pnl_base_raw: layer.realized_pnl_base.to_raw_signed_string(),
        unrealized_pnl_base_raw: layer.unrealized_pnl_base.to_raw_signed_string(),
        cumulative_twr_bps: None,
        cumulative_mwr_bps: None,
        completeness: layer.completeness,
    })
}

/// Builds a complete, canonically sorted [`HistoricalAnalyticsExport`] for ANY arbitrary EVM
/// address from a chronological slice of [`HistoricalCheckpointInput`] observations.
///
/// # Errors
///
/// Returns [`AccountingError::EmptySeries`], [`AccountingError::NonMonotonicTimestamp`], or
/// [`AccountingError::Math`].
pub fn build_historical_analytics_export(
    address: Address,
    base_currency: AssetId,
    cost_basis_method: CostBasisMethod,
    checkpoints: &[HistoricalCheckpointInput],
) -> Result<HistoricalAnalyticsExport, AccountingError> {
    if checkpoints.is_empty() {
        return Err(AccountingError::EmptySeries);
    }

    let mut prev_ts: Option<u64> = None;
    for cp in checkpoints {
        if let Some(prev) = prev_ts
            && cp.block_ref.timestamp < prev
        {
            return Err(AccountingError::NonMonotonicTimestamp {
                previous: prev,
                current: cp.block_ref.timestamp,
            });
        }
        prev_ts = Some(cp.block_ref.timestamp);
    }

    let first = checkpoints.first().ok_or(AccountingError::EmptySeries)?;
    let last = checkpoints.last().ok_or(AccountingError::EmptySeries)?;
    let from_unix_secs = first.block_ref.timestamp;
    let to_unix_secs = last.block_ref.timestamp;

    let mut acc = SeriesAcc::new(checkpoints.len());
    for (idx, cp) in checkpoints.iter().enumerate() {
        acc.process_checkpoint(idx, cp)?;
    }

    // Deterministic canonical sort by (timestamp_unix_secs, chain, position_id) (`SPEC-04 §4.4`).
    acc.rows.sort_by(|a, b| {
        a.timestamp_unix_secs
            .cmp(&b.timestamp_unix_secs)
            .then_with(|| a.chain.cmp(&b.chain))
            .then_with(|| a.position_id.cmp(&b.position_id))
            .then_with(|| a.layer_depth.cmp(&b.layer_depth))
    });

    let first_nav_opt = first.onchain_mark_base.or(first.swap_realizable_base);
    let last_nav_opt = last.onchain_mark_base.or(last.swap_realizable_base);
    let start_nav = first_nav_opt.unwrap_or(U256::ZERO);
    let end_nav = last_nav_opt.unwrap_or(U256::ZERO);
    let total_pnl = SignedU256::from_diff(end_nav, start_nav).checked_sub(acc.net_external_cf)?;

    let window_twr_bps = match acc.twr_state {
        TwrState::Active => Some(wealth_index_to_return_bps(acc.twr_wealth)?),
        TwrState::Uninitialized | TwrState::Incomplete => None,
    };

    let window_money_weighted_bps = if checkpoints.len() > 1
        && first_nav_opt.is_some()
        && let Some(terminal_nav) = last_nav_opt
    {
        acc.investor_flows.push(WideTimedCashFlow {
            timestamp_unix_secs: to_unix_secs,
            amount_base: SignedU256::positive(terminal_nav),
        });
        match compute_mwr_outcome_wide(&acc.investor_flows, MwrHorizon::CumulativeWindow) {
            MwrOutcome::Solved(bps) => Some(bps),
            MwrOutcome::AmbiguousMultipleRoots { .. }
            | MwrOutcome::NoRootInRange
            | MwrOutcome::InsufficientData
            | MwrOutcome::NumericOverflow => None,
        }
    } else {
        None
    };

    // Attach window MWR to the terminal portfolio row without O(N^2) prefix recomputation.
    if let Some(mwr_bps) = window_money_weighted_bps
        && let Some(terminal_row) = acc
            .rows
            .iter_mut()
            .rev()
            .find(|r| r.position_id.is_none() && r.timestamp_unix_secs == to_unix_secs)
    {
        terminal_row.cumulative_mwr_bps = Some(mwr_bps);
    }

    let summary = HistoricalPerformanceSummary {
        start_nav_base_raw: start_nav.to_string(),
        end_nav_base_raw: end_nav.to_string(),
        net_external_cashflow_base_raw: acc.net_external_cf.to_raw_signed_string(),
        total_pnl_base_raw: total_pnl.to_raw_signed_string(),
        cumulative_twr_bps: window_twr_bps,
        cumulative_mwr_bps: window_money_weighted_bps,
        max_drawdown_bps: acc.max_drawdown_bps,
    };

    Ok(HistoricalAnalyticsExport {
        schema_version: SCHEMA_VERSION.to_owned(),
        address,
        base_currency,
        cost_basis_method,
        from_unix_secs,
        to_unix_secs,
        summary,
        series: acc.rows,
    })
}

/// Computes the on-demand prefix MWR curve across a chronological slice of
/// [`HistoricalCheckpointInput`]s (one [`MwrOutcome`] per checkpoint).
#[must_use]
pub fn compute_prefix_mwr_series(
    checkpoints: &[HistoricalCheckpointInput],
    horizon: MwrHorizon,
) -> Vec<MwrOutcome> {
    let mut outcomes = Vec::with_capacity(checkpoints.len());
    let mut flows: Vec<WideTimedCashFlow> = Vec::with_capacity(checkpoints.len());
    let mut has_start_nav = false;

    for (idx, cp) in checkpoints.iter().enumerate() {
        let nav_opt = cp.onchain_mark_base.or(cp.swap_realizable_base);
        if idx == 0 {
            if let Some(start_nav) = nav_opt {
                has_start_nav = true;
                if !start_nav.is_zero() {
                    flows.push(WideTimedCashFlow {
                        timestamp_unix_secs: cp.block_ref.timestamp,
                        amount_base: SignedU256::negative(start_nav),
                    });
                }
            }
            outcomes.push(MwrOutcome::InsufficientData);
            continue;
        }
        if !cp.external_cashflow_base.is_zero() {
            flows.push(WideTimedCashFlow {
                timestamp_unix_secs: cp.block_ref.timestamp,
                amount_base: cp.external_cashflow_base.negate(),
            });
        }
        if has_start_nav && let Some(cur_nav) = nav_opt {
            flows.push(WideTimedCashFlow {
                timestamp_unix_secs: cp.block_ref.timestamp,
                amount_base: SignedU256::positive(cur_nav),
            });
            outcomes.push(compute_mwr_outcome_wide(&flows, horizon));
            let _ = flows.pop();
        } else {
            outcomes.push(MwrOutcome::InsufficientData);
        }
    }
    outcomes
}

/// Computes cashflow-adjusted Money-Weighted Return (MWR / XIRR) in basis points, returning
/// `Some(bps)` ONLY when a unique root exists inside `[-9_999 bps, +1_000_000 bps]`.
///
/// For explicit distinction between ambiguous multi-root series, no-root series, insufficient data,
/// and numeric overflow, call [`compute_mwr_outcome`] or [`compute_mwr_outcome_wide`].
#[must_use]
pub fn compute_mwr_bps(flows: &[TimedCashFlow], horizon: MwrHorizon) -> Option<i64> {
    match compute_mwr_outcome(flows, horizon) {
        MwrOutcome::Solved(bps) => Some(bps),
        MwrOutcome::AmbiguousMultipleRoots { .. }
        | MwrOutcome::NoRootInRange
        | MwrOutcome::InsufficientData
        | MwrOutcome::NumericOverflow => None,
    }
}

/// Computes the full [`MwrOutcome`] for `i128` cash flows by delegating to the wide 256-bit
/// multi-root-aware fixed-point solver [`compute_mwr_outcome_wide`].
#[must_use]
pub fn compute_mwr_outcome(flows: &[TimedCashFlow], horizon: MwrHorizon) -> MwrOutcome {
    let wide: Vec<WideTimedCashFlow> = flows
        .iter()
        .map(|f| WideTimedCashFlow {
            timestamp_unix_secs: f.timestamp_unix_secs,
            amount_base: SignedU256::from_i128(f.amount_base),
        })
        .collect();
    compute_mwr_outcome_wide(&wide, horizon)
}

/// Computes cashflow-adjusted Money-Weighted Return (MWR / XIRR) over full 256-bit signed cash
/// flows using pure deterministic checked `i128` fixed-point math (`SCALE = 10^12`, zero floats).
///
/// Scans an ascending grid over `[-9_999 bps, +1_000_000 bps]` and bisects every sign-change
/// bracket to `<= 1 bps` accuracy so non-monotonic cash-flow series with multiple IRRs (e.g.,
/// `[-100, +230, -132]`) return [`MwrOutcome::AmbiguousMultipleRoots`] instead of returning an
/// arbitrary root or falsely reporting no root.
#[must_use]
pub fn compute_mwr_outcome_wide(flows: &[WideTimedCashFlow], horizon: MwrHorizon) -> MwrOutcome {
    if flows.len() < 2 {
        return MwrOutcome::InsufficientData;
    }
    let has_pos = flows
        .iter()
        .any(|f| !f.amount_base.is_zero() && !f.amount_base.is_negative());
    let has_neg = flows.iter().any(|f| f.amount_base.is_negative());
    if !has_pos || !has_neg {
        return MwrOutcome::InsufficientData;
    }

    let Some(t_min) = flows.iter().map(|f| f.timestamp_unix_secs).min() else {
        return MwrOutcome::InsufficientData;
    };
    let Some(t_max) = flows.iter().map(|f| f.timestamp_unix_secs).max() else {
        return MwrOutcome::InsufficientData;
    };
    if t_max <= t_min {
        return MwrOutcome::InsufficientData;
    }
    let t_span = i128::from(t_max.saturating_sub(t_min));
    let period_secs: i128 = match horizon {
        MwrHorizon::CumulativeWindow => t_span,
        MwrHorizon::Annualized365Days => 31_536_000, // 365 * 86_400
    };

    let norm_flows = match normalize_wide_flows(flows, t_min) {
        Ok(v) => v,
        Err(outcome) => return outcome,
    };

    scan_mwr_roots(&norm_flows, t_span, period_secs)
}

fn normalize_wide_flows(
    flows: &[WideTimedCashFlow],
    t_min: u64,
) -> Result<Vec<(i128, i128)>, MwrOutcome> {
    let max_bit_len = flows
        .iter()
        .map(|f| f.amount_base.magnitude().bit_len())
        .max()
        .unwrap_or(0);
    if max_bit_len == 0 {
        return Err(MwrOutcome::InsufficientData);
    }
    // Scale ALL flows uniformly by a shared power-of-two shift so the largest magnitude fits in
    // `<= 40` bits (`~10^12`), leaving `> 86` bits of headroom inside `i128` during NPV evaluation
    // without dropping wide `U256` flows exceeding `i128::MAX`!
    let shift = max_bit_len.saturating_sub(40);

    let mut norm = Vec::with_capacity(flows.len());
    for f in flows {
        let dt = i128::from(f.timestamp_unix_secs.saturating_sub(t_min));
        let shifted_mag = if shift >= 256 {
            U256::ZERO
        } else {
            f.amount_base.magnitude().wrapping_shr(shift)
        };
        let unsigned_mag = u128::try_from(shifted_mag).map_err(|_| MwrOutcome::NumericOverflow)?;
        let positive_amt = i128::try_from(unsigned_mag).map_err(|_| MwrOutcome::NumericOverflow)?;
        let signed = if f.amount_base.is_negative() {
            positive_amt
                .checked_neg()
                .ok_or(MwrOutcome::NumericOverflow)?
        } else {
            positive_amt
        };
        norm.push((dt, signed));
    }
    Ok(norm)
}

fn build_mwr_scan_grid() -> Vec<i64> {
    let mut grid = Vec::with_capacity(200);
    let segments: [(i64, i64, i64); 6] = [
        (MWR_MIN_BPS, -9_000, 250),
        (-9_000, -2_000, 250),
        (-2_000, 5_000, 100),
        (5_000, 20_000, 500),
        (20_000, 100_000, 2_500),
        (100_000, MWR_MAX_BPS, 50_000),
    ];
    for (start, end, step) in segments {
        let mut r = start;
        while r < end {
            if grid.last().copied() != Some(r) {
                grid.push(r);
            }
            r = r.saturating_add(step);
        }
    }
    if grid.last().copied() != Some(MWR_MAX_BPS) {
        grid.push(MWR_MAX_BPS);
    }
    grid
}

fn scan_mwr_roots(norm_flows: &[(i128, i128)], t_span: i128, period_secs: i128) -> MwrOutcome {
    let grid = build_mwr_scan_grid();
    let mut roots: Vec<i64> = Vec::new();
    let mut prev_sample: Option<(i64, i128)> = None;

    for r_bps in grid {
        let Some(val) = evaluate_objective(norm_flows, t_span, period_secs, r_bps) else {
            return MwrOutcome::NumericOverflow;
        };
        if val == 0 {
            push_distinct_root(&mut roots, r_bps);
        } else if let Some((prev_r, prev_val)) = prev_sample
            && prev_val != 0
            && (prev_val > 0) != (val > 0)
        {
            let Some(root) =
                bisect_root_bracket(norm_flows, t_span, period_secs, prev_r, r_bps, prev_val)
            else {
                return MwrOutcome::NumericOverflow;
            };
            push_distinct_root(&mut roots, root);
        }
        prev_sample = Some((r_bps, val));
    }

    match roots.as_slice() {
        [] => MwrOutcome::NoRootInRange,
        [only] => MwrOutcome::Solved(*only),
        _ => MwrOutcome::AmbiguousMultipleRoots { roots_bps: roots },
    }
}

fn push_distinct_root(roots: &mut Vec<i64>, candidate: i64) {
    if roots
        .last()
        .is_none_or(|&prev| candidate.saturating_sub(prev) > 2)
    {
        roots.push(candidate);
    }
}

fn bisect_root_bracket(
    norm_flows: &[(i128, i128)],
    t_span: i128,
    period_secs: i128,
    mut lo: i64,
    mut hi: i64,
    lo_val: i128,
) -> Option<i64> {
    let lo_positive = lo_val > 0;
    let mut iter: u32 = 0;
    while hi.saturating_sub(lo) > 1 && iter < 48 {
        let diff = hi.checked_sub(lo)?;
        let half = diff.checked_div(2)?;
        let mid = lo.checked_add(half)?;
        let val_mid = evaluate_objective(norm_flows, t_span, period_secs, mid)?;
        if val_mid == 0 {
            return Some(mid);
        }
        if (val_mid > 0) == lo_positive {
            lo = mid;
        } else {
            hi = mid;
        }
        iter = iter.saturating_add(1);
    }

    let final_lo = evaluate_objective(norm_flows, t_span, period_secs, lo)?;
    let final_hi = evaluate_objective(norm_flows, t_span, period_secs, hi)?;
    if final_lo.unsigned_abs() <= final_hi.unsigned_abs() {
        Some(lo)
    } else {
        Some(hi)
    }
}

/// Evaluates a strictly sign-preserving fixed-point NPV objective (`SCALE = 10^12`):
/// - For `r_bps >= 0`: `NPV(r) = sum_j CF_j * exp(-(dt_j / period) * ln(1 + r))`
/// - For `r_bps < 0`: `FV(r) = (1 + r)^(t_span / period) * NPV(r) = sum_j CF_j * exp(((t_span - dt_j) / period) * ln(1 + r))`
///
/// In BOTH regimes every exponential argument is strictly `<= 0` so every factor lies in `[0, 1]`,
/// eliminating positive-exponent overflow completely even across multi-decade horizons!
fn evaluate_objective(
    norm_flows: &[(i128, i128)],
    t_span: i128,
    period_secs: i128,
    r_bps: i64,
) -> Option<i128> {
    let bps_plus = i128::from(BPS_DENOMINATOR).checked_add(i128::from(r_bps))?;
    if bps_plus <= 0 || period_secs <= 0 {
        return None;
    }
    let unit_bps_scale = FP_SCALE.checked_div(i128::from(BPS_DENOMINATOR))?; // 10^8
    let x_scaled = bps_plus.checked_mul(unit_bps_scale)?;
    let ln_one_plus_r = fp_ln(x_scaled)?;

    let mut total: i128 = 0;
    for &(dt, amt) in norm_flows {
        if amt == 0 {
            continue;
        }
        let term = if r_bps >= 0 {
            if dt == 0 {
                amt.checked_mul(FP_SCALE)?
            } else {
                let prod = dt.checked_mul(ln_one_plus_r)?;
                let exp_arg = prod.checked_div(period_secs)?.checked_neg()?;
                let discount = fp_exp(exp_arg)?;
                amt.checked_mul(discount)?
            }
        } else {
            let rem = t_span.checked_sub(dt)?;
            if rem == 0 {
                amt.checked_mul(FP_SCALE)?
            } else {
                // rem > 0 and ln_one_plus_r < 0 => exp_arg <= 0 always!
                let prod = rem.checked_mul(ln_one_plus_r)?;
                let exp_arg = prod.checked_div(period_secs)?;
                let factor = fp_exp(exp_arg)?;
                amt.checked_mul(factor)?
            }
        };
        total = total.checked_add(term)?;
    }
    Some(total)
}

/// Deterministic checked fixed-point natural logarithm `ln(x / FP_SCALE) * FP_SCALE` for `x > 0`.
fn fp_ln(mut x: i128) -> Option<i128> {
    if x <= 0 {
        return None;
    }
    let two_scale = FP_SCALE.checked_mul(2)?;
    let mut k: i128 = 0;
    while x >= two_scale {
        x = x.checked_div(2)?;
        k = k.checked_add(1)?;
    }
    while x < FP_SCALE {
        x = x.checked_mul(2)?;
        k = k.checked_sub(1)?;
    }
    // Now x in [FP_SCALE, 2 * FP_SCALE). Compute t = (x - 1) / (x + 1) scaled by FP_SCALE.
    let num = x.checked_sub(FP_SCALE)?;
    let den = x.checked_add(FP_SCALE)?;
    let t = fp_mul_div(num, FP_SCALE, den)?;
    let t2 = fp_mul_div(t, t, FP_SCALE)?;

    // Series: ln(m) = 2 * (t + t^3/3 + t^5/5 + ... + t^15/15)
    let mut sum = t;
    let mut term = t;
    let mut n: i128 = 3;
    while n <= 15 {
        term = fp_mul_div(term, t2, FP_SCALE)?;
        let slice = term.checked_div(n)?;
        sum = sum.checked_add(slice)?;
        n = n.checked_add(2)?;
    }
    let ln_m = sum.checked_mul(2)?;
    let k_ln2 = k.checked_mul(LN2_SCALED)?;
    k_ln2.checked_add(ln_m)
}

/// Deterministic checked fixed-point exponential `exp(y / FP_SCALE) * FP_SCALE`.
///
/// Saturates cleanly toward `0` for strongly negative exponents (`y < -25 * FP_SCALE`) and caps
/// strongly positive exponents (`y > 20 * FP_SCALE`) to avoid overflow during extreme bisection
/// endpoints.
fn fp_exp(y: i128) -> Option<i128> {
    let min_y = FP_SCALE.checked_mul(-25)?;
    if y <= min_y {
        return Some(0);
    }
    let max_y = FP_SCALE.checked_mul(20)?;
    let clamped_y = y.min(max_y);

    // Range reduce: clamped_y = k * LN2 + r with |r| <= LN2.
    let k = clamped_y.checked_div(LN2_SCALED)?;
    let r = clamped_y.checked_sub(k.checked_mul(LN2_SCALED)?)?;

    // Taylor series: exp(r) = sum_{n=0}^{14} r^n / n!
    let mut sum = FP_SCALE;
    let mut term = FP_SCALE;
    let mut n: i128 = 1;
    while n <= 14 {
        term = fp_mul_div(term, r, FP_SCALE)?;
        term = term.checked_div(n)?;
        sum = sum.checked_add(term)?;
        n = n.checked_add(1)?;
    }

    // Apply 2^k cleanly.
    if k >= 0 {
        let shift = u32::try_from(k).ok()?;
        let factor = 1i128.checked_shl(shift)?;
        sum.checked_mul(factor)
    } else {
        let neg_k = k.checked_neg()?;
        let shift = u32::try_from(neg_k).ok()?;
        if shift >= 127 {
            Some(0)
        } else {
            sum.checked_shr(shift)
        }
    }
}

/// Exact signed fixed-point `(a * b) / d` using `hpm_kernel::checked_mul_div_u128` on unsigned
/// magnitudes so intermediate products NEVER overflow `i128`.
fn fp_mul_div(a: i128, b: i128, d: i128) -> Option<i128> {
    if d == 0 {
        return None;
    }
    let negative = (a < 0) ^ (b < 0) ^ (d < 0);
    let unsigned_quot = hpm_kernel::checked_mul_div_u128(
        a.unsigned_abs(),
        b.unsigned_abs(),
        d.unsigned_abs(),
        Rounding::Down,
    )
    .ok()?;
    let signed_quot = i128::try_from(unsigned_quot).ok()?;
    if negative {
        signed_quot.checked_neg()
    } else {
        Some(signed_quot)
    }
}

fn wealth_index_to_return_bps(wealth: U256) -> Result<i64, AccountingError> {
    let scale = U256::from(TWR_SCALE);
    let bps_scale = U256::from(BPS_DENOMINATOR);
    if wealth >= scale {
        let gain = wealth
            .checked_sub(scale)
            .ok_or(KernelMathError::Underflow)?;
        let bps = checked_mul_div_u256_val(gain, bps_scale, scale, Rounding::Down)?;
        i64::try_from(bps).map_err(|_| AccountingError::Math(KernelMathError::Overflow))
    } else {
        let loss = scale
            .checked_sub(wealth)
            .ok_or(KernelMathError::Underflow)?;
        let bps = checked_mul_div_u256_val(loss, bps_scale, scale, Rounding::Up)?;
        let bps_i64 =
            i64::try_from(bps).map_err(|_| AccountingError::Math(KernelMathError::Overflow))?;
        bps_i64
            .checked_neg()
            .ok_or(AccountingError::Math(KernelMathError::Overflow))
    }
}

/// Renders a [`HistoricalAnalyticsExport`] into deterministic RFC 4180 CSV (`CRLF` line endings,
/// exact column schema from `SPEC-04 §4.4`, RFC 4180 quoting).
#[must_use]
pub fn export_historical_csv(export: &HistoricalAnalyticsExport) -> String {
    let mut out = String::with_capacity(
        HISTORICAL_CSV_HEADER
            .len()
            .saturating_add(export.series.len().saturating_mul(256)),
    );
    out.push_str(HISTORICAL_CSV_HEADER);
    out.push_str("\r\n");

    let base_currency_str = export.base_currency.to_string();

    for row in &export.series {
        let fields = [
            format_unix_secs_utc(row.timestamp_unix_secs),
            row.chain.chain_id().0.to_string(),
            row.block_number.to_string(),
            row.block_hash.to_string(),
            row.position_id
                .as_ref()
                .map_or_else(String::new, ToString::to_string),
            row.protocol.clone().unwrap_or_default(),
            row.layer_depth.map_or_else(String::new, |d| d.to_string()),
            base_currency_str.clone(),
            row.onchain_mark_base_raw.clone().unwrap_or_default(),
            row.swap_realizable_base_raw.clone().unwrap_or_default(),
            row.inefficiency_gap_bps
                .map_or_else(String::new, |b| b.to_string()),
            row.external_cashflow_base_raw.clone(),
            row.principal_base_raw.clone(),
            row.native_yield_base_raw.clone(),
            row.swap_fees_base_raw.clone(),
            row.incentives_base_raw.clone(),
            row.protocol_fees_base_raw.clone(),
            row.gas_fees_base_raw.clone(),
            row.realized_pnl_base_raw.clone(),
            row.unrealized_pnl_base_raw.clone(),
            row.cumulative_twr_bps
                .map_or_else(String::new, |t| t.to_string()),
            row.cumulative_mwr_bps
                .map_or_else(String::new, |m| m.to_string()),
            completeness_slug(row.completeness).to_owned(),
        ];

        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_rfc4180_field(&mut out, field);
        }
        out.push_str("\r\n");
    }

    out
}

/// Renders a [`HistoricalAnalyticsExport`] into canonical deterministic JSON.
///
/// # Errors
///
/// Returns [`AccountingError::Serialization`] if `serde_json` fails.
pub fn export_historical_json(
    export: &HistoricalAnalyticsExport,
) -> Result<String, AccountingError> {
    serde_json::to_string_pretty(export).map_err(|e| AccountingError::Serialization(e.to_string()))
}

fn write_rfc4180_field(out: &mut String, field: &str) {
    let needs_quotes =
        field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r');
    if !needs_quotes {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

const fn completeness_slug(c: ValuationCompleteness) -> &'static str {
    match c {
        ValuationCompleteness::Complete => "complete",
        ValuationCompleteness::Partial => "partial",
        ValuationCompleteness::Unavailable => "unavailable",
    }
}

/// Converts Unix seconds since `1970-01-01T00:00:00Z` into ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`
/// using Howard Hinnant's exact checked civil-from-days integer algorithm.
#[must_use]
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    const SECS_PER_DAY: u64 = 86_400;
    let days = i64::try_from(unix_secs.checked_div(SECS_PER_DAY).unwrap_or(0)).unwrap_or(0);
    let secs_of_day = unix_secs.checked_rem(SECS_PER_DAY).unwrap_or(0);
    let hour = secs_of_day.checked_div(3_600).unwrap_or(0);
    let rem_hour = secs_of_day.checked_rem(3_600).unwrap_or(0);
    let minute = rem_hour.checked_div(60).unwrap_or(0);
    let second = rem_hour.checked_rem(60).unwrap_or(0);

    // Howard Hinnant's civil_from_days:
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = doe
        .saturating_sub(doe.checked_div(1_460).unwrap_or(0))
        .saturating_add(doe.checked_div(36_524).unwrap_or(0))
        .saturating_sub(doe.checked_div(146_096).unwrap_or(0))
        .checked_div(365)
        .unwrap_or(0); // [0, 399]
    let mut y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe.checked_div(4).unwrap_or(0))
            .saturating_sub(yoe.checked_div(100).unwrap_or(0)),
    );
    let mp = doy
        .saturating_mul(5)
        .saturating_add(2)
        .checked_div(153)
        .unwrap_or(0);
    let d = doy
        .saturating_sub(
            mp.saturating_mul(153)
                .saturating_add(2)
                .checked_div(5)
                .unwrap_or(0),
        )
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    if m <= 2 {
        y = y.saturating_add(1);
    }

    let mut buf = String::with_capacity(20);
    let _ = write!(
        buf,
        "{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    );
    buf
}

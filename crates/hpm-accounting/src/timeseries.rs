//! 100% Generalized Historical Time-Series Accounting, Cashflow-Adjusted TWR & MWR/XIRR,
//! Max Drawdown, and Deterministic RFC 4180 CSV + Canonical JSON Export (`SPEC-04 §4.3–4.4`).
//!
//! Strictly obeys:
//! - ZERO hardcoded addresses or wallet-specific branching (`ACCT-003`).
//! - ZERO IEEE-754 floating-point math (`#![deny(clippy::arithmetic_side_effects)]`): both TWR
//!   (`SCALE = 10^18`) and MWR / XIRR (`i128` fixed-point `ln`/`exp` bisection in `[-99.99%, +10,000%]`,
//!   `< 1 bps` accuracy) execute purely in checked deterministic integer arithmetic!

use core::fmt::Write as _;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, BlockRef, CostBasisMethod, HistoricalAnalyticsExport, HistoricalCheckpointRow,
    HistoricalPerformanceSummary, PositionId, SCHEMA_VERSION, ValuationCompleteness,
};
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError, Rounding};

use crate::dual_valuation::compute_gap_bps_u256;
use crate::error::AccountingError;
use crate::signed_math::{SignedU256, checked_mul_div_u256_val, format_u256_raw};

/// Fixed-point scaling factor for Time-Weighted Return compounding (`10^18`).
const TWR_SCALE: u128 = 1_000_000_000_000_000_000;

/// Fixed-point scaling factor for deterministic 27-digit MWR / XIRR `ln`/`exp` root isolation (`10^27`).
const FP_SCALE: u128 = 1_000_000_000_000_000_000_000_000_000;

/// Signed `FP_SCALE` (`10^27`).
const FP_SCALE_I128: i128 = 1_000_000_000_000_000_000_000_000_000;

/// `ln(2) * 10^27` = `693_147_180_559_945_309_417_232_121` (27 decimal digits).
const LN2_SCALED: i128 = 693_147_180_559_945_309_417_232_121;

/// `sqrt(2) * 10^27` for symmetric natural-log range reduction `m in [sqrt(1/2), sqrt(2)]`.
#[cfg(test)]
const SQRT2_SCALED: u128 = 1_414_213_562_373_095_048_801_688_724;

/// `sqrt(1/2) * 10^27` for symmetric natural-log range reduction `m in [sqrt(1/2), sqrt(2)]`.
#[cfg(test)]
const INV_SQRT2_SCALED: u128 = 707_106_781_186_547_524_400_844_362;

/// Lower MWR bisection bound: `-99.99%` = `-9_999` bps.
const MWR_MIN_BPS: i64 = -9_999;
/// Upper MWR bisection bound: `+10,000%` = `+1_000_000` bps.
const MWR_MAX_BPS: i64 = 1_000_000;

/// Precomputed exact fixed-point `ln(1 + MWR_MIN_BPS / 10_000) * 10^27` (`ln(0.0001) * 10^27`),
/// verified against `fp_ln` by unit test `precomputed_mwr_u_bounds_match_fp_ln`.
const MWR_U_MIN: i128 = -9_210_340_371_976_182_736_071_965_801;
/// Precomputed exact fixed-point `ln(1 + MWR_MAX_BPS / 10_000) * 10^27` (`ln(101) * 10^27`),
/// verified against `fp_ln` by unit test `precomputed_mwr_u_bounds_match_fp_ln`.
const MWR_U_MAX: i128 = 4_615_120_516_841_259_450_884_198_277;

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
            // End-of-period cashflow convention aligned with MWR (`cp.block_ref.timestamp`):
            // `c_nav` is the post-cashflow ending NAV, so the pre-cashflow ending value earned on
            // `p_nav` is `end_pre_cf = c_nav - cf`. Full exits (`c_nav == 0`, `cf = -V_end`) yield
            // `end_pre_cf = +V_end` and accurately compound `V_end / p_nav` into TWR & drawdown.
            let end_pre_cf = SignedU256::positive(c_nav).checked_sub(cf)?;
            if end_pre_cf.is_negative() {
                self.twr_state = TwrState::Incomplete;
                return Ok(());
            }
            if p_nav.is_zero() {
                if !end_pre_cf.is_zero() {
                    self.twr_state = TwrState::Incomplete;
                }
                return Ok(());
            }
            self.twr_wealth = checked_mul_div_u256_val(
                self.twr_wealth,
                end_pre_cf.magnitude(),
                p_nav,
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
        onchain_mark_base_raw: cp.onchain_mark_base.map(format_u256_raw),
        swap_realizable_base_raw: cp.swap_realizable_base.map(format_u256_raw),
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
        onchain_mark_base_raw: layer.onchain_mark_base.map(format_u256_raw),
        swap_realizable_base_raw: layer.swap_realizable_base.map(format_u256_raw),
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
    // Preserve missing opening/closing endpoint NAVs as `None` instead of substituting `0` and
    // fabricating fake gain/loss P&L (`SPEC-04 §4.4` / Codex P2 #2).
    let total_pnl_opt = match (first_nav_opt, last_nav_opt) {
        (Some(start_nav), Some(end_nav)) => {
            Some(SignedU256::from_diff(end_nav, start_nav).checked_sub(acc.net_external_cf)?)
        }
        _ => None,
    };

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
        start_nav_base_raw: first_nav_opt.map(format_u256_raw),
        end_nav_base_raw: last_nav_opt.map(format_u256_raw),
        net_external_cashflow_base_raw: acc.net_external_cf.to_raw_signed_string(),
        total_pnl_base_raw: total_pnl_opt.map(SignedU256::to_raw_signed_string),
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
/// Uses Descartes' generalized rule of signs for Dirichlet exponential polynomials
/// `f(u) = sum_j c_j * exp(-tau_j * u)` (`u = ln(1 + r)`) combined with Rolle's theorem recursive
/// critical-point isolation (`f'(u)` strictly reduces sign-change count `V -> V - 1` at each
/// level!). Guarantees isolation of EVERY root in `[-9_999 bps, +1_000_000 bps]` — including
/// closely spaced roots inside a single percentage point (e.g. `30 & 70 bps`, `10.1% & 10.2%`) —
/// returning [`MwrOutcome::AmbiguousMultipleRoots`] whenever 2+ distinct roots exist, and
/// [`MwrOutcome::NumericOverflow`] if shared normalization would round any non-zero flow to zero.
#[must_use]
pub fn compute_mwr_outcome_wide(flows: &[WideTimedCashFlow], horizon: MwrHorizon) -> MwrOutcome {
    if flows.len() < 2 {
        return MwrOutcome::InsufficientData;
    }

    // Strip ALL zero cash flows (and zero-net same-timestamp flows) BEFORE computing time span,
    // horizon, Descartes sign changes, and Dirichlet exponents (`M18`).
    let (t_min, t_max, terms) = match merge_and_sort_dirichlet_terms(flows) {
        Ok(parsed) => parsed,
        Err(outcome) => return outcome,
    };
    if terms.len() < 2 || t_max <= t_min {
        return MwrOutcome::InsufficientData;
    }
    let has_pos = terms
        .iter()
        .any(|t| !t.coeff.is_zero() && !t.coeff.is_negative());
    let has_neg = terms.iter().any(|t| t.coeff.is_negative());
    if !has_pos || !has_neg {
        return MwrOutcome::InsufficientData;
    }

    let t_span = i128::from(t_max.saturating_sub(t_min));
    let period_secs: i128 = match horizon {
        MwrHorizon::CumulativeWindow => t_span,
        MwrHorizon::Annualized365Days => 31_536_000, // 365 * 86_400
    };

    let (u_min, u_max) = compute_mwr_u_bounds();

    let roots_u = match isolate_dirichlet_roots(&terms, t_span, period_secs, u_min, u_max, 0) {
        Ok(r) => r,
        Err(outcome) => return outcome,
    };

    let mut roots_bps = Vec::with_capacity(roots_u.len());
    for u_val in roots_u {
        let Some(r_bps) = u_scaled_to_bps(u_val) else {
            return MwrOutcome::NumericOverflow;
        };
        roots_bps.push(r_bps);
    }

    match roots_bps.as_slice() {
        [] => MwrOutcome::NoRootInRange,
        [only] => MwrOutcome::Solved(*only),
        _ => MwrOutcome::AmbiguousMultipleRoots { roots_bps },
    }
}

/// Exact single term `coeff * exp(-(dt / period) * u)` in a strictly ascending-time Dirichlet
/// exponential polynomial.
#[derive(Clone, Copy, Debug)]
struct DirichletTerm {
    dt: i128,
    coeff: SignedU256,
}

fn merge_and_sort_dirichlet_terms(
    flows: &[WideTimedCashFlow],
) -> Result<(u64, u64, Vec<DirichletTerm>), MwrOutcome> {
    let mut by_ts: BTreeMap<u64, SignedU256> = BTreeMap::new();
    for f in flows {
        if f.amount_base.is_zero() {
            continue;
        }
        if let Some(existing) = by_ts.get_mut(&f.timestamp_unix_secs) {
            *existing = existing
                .checked_add(f.amount_base)
                .map_err(|_| MwrOutcome::NumericOverflow)?;
        } else {
            by_ts.insert(f.timestamp_unix_secs, f.amount_base);
        }
    }
    by_ts.retain(|_, coeff| !coeff.is_zero());
    let Some((&t_min, _)) = by_ts.first_key_value() else {
        return Err(MwrOutcome::InsufficientData);
    };
    let Some((&t_max, _)) = by_ts.last_key_value() else {
        return Err(MwrOutcome::InsufficientData);
    };
    let mut terms = Vec::with_capacity(by_ts.len());
    for (ts, coeff) in by_ts {
        terms.push(DirichletTerm {
            dt: i128::from(ts.saturating_sub(t_min)),
            coeff,
        });
    }
    Ok((t_min, t_max, terms))
}

fn count_sign_changes(terms: &[DirichletTerm]) -> usize {
    let mut changes: usize = 0;
    let mut prev_neg: Option<bool> = None;
    for term in terms {
        if term.coeff.is_zero() {
            continue;
        }
        let neg = term.coeff.is_negative();
        if let Some(p) = prev_neg
            && p != neg
        {
            changes = changes.saturating_add(1);
        }
        prev_neg = Some(neg);
    }
    changes
}

fn normalize_dirichlet_terms(
    terms: &[DirichletTerm],
) -> Result<Vec<(i128, SignedU256)>, MwrOutcome> {
    let max_bit_len = terms
        .iter()
        .map(|t| t.coeff.magnitude().bit_len())
        .max()
        .unwrap_or(0);
    if max_bit_len == 0 {
        return Err(MwrOutcome::InsufficientData);
    }
    // Scale ALL non-zero terms uniformly into `<= 120` bits so multiplying by `FP_SCALE = 10^27`
    // (~90 bits) stays `<= 210` bits inside `SignedU256`, leaving > 45 bits of accumulation
    // headroom. If shared right-shifting would round ANY non-zero flow to zero, fail closed with
    // `NumericOverflow` rather than silently dropping the cash flow!
    let shift = max_bit_len.saturating_sub(120);

    let mut norm = Vec::with_capacity(terms.len());
    for t in terms {
        let orig_mag = t.coeff.magnitude();
        let shifted_mag = if shift >= 256 {
            U256::ZERO
        } else {
            orig_mag.wrapping_shr(shift)
        };
        if !orig_mag.is_zero() && shifted_mag.is_zero() {
            return Err(MwrOutcome::NumericOverflow);
        }
        let signed = if t.coeff.is_negative() {
            SignedU256::negative(shifted_mag)
        } else {
            SignedU256::positive(shifted_mag)
        };
        norm.push((t.dt, signed));
    }
    Ok(norm)
}

fn checked_mul_signed_u256(a: SignedU256, b: SignedU256) -> Option<SignedU256> {
    let mag = a.magnitude().checked_mul(b.magnitude())?;
    if mag.is_zero() {
        Some(SignedU256::ZERO)
    } else if a.is_negative() ^ b.is_negative() {
        Some(SignedU256::negative(mag))
    } else {
        Some(SignedU256::positive(mag))
    }
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let rem = a.checked_rem(b).unwrap_or(0);
        a = b;
        b = rem;
    }
    a
}

/// Applies Laguerre's sign-reducing derivative to `f(u) = sum c_j * exp(-tau_j * u)`:
/// multiplying by `exp(tau_p * u)` where `p` is the last index of the first sign-constant block
/// and differentiating gives `D(u) = sum_{j != p} (c_j * (dt_p - dt_j) / g) * exp(-tau_j * u)`
/// (with `g = gcd(|dt_p - dt_j|)`) whose roots are identical to `(exp(tau_p * u) * f(u))'` and
/// whose sign-change count is strictly `<= V(f) - 1`.
fn differentiate_dirichlet(terms: &[DirichletTerm]) -> Result<Vec<DirichletTerm>, MwrOutcome> {
    let first_neg = terms
        .first()
        .ok_or(MwrOutcome::InsufficientData)?
        .coeff
        .is_negative();
    let mut pivot: usize = 0;
    while let Some(next) = terms.get(pivot.saturating_add(1)) {
        if next.coeff.is_negative() == first_neg {
            pivot = pivot.saturating_add(1);
        } else {
            break;
        }
    }
    let pivot_dt = terms.get(pivot).ok_or(MwrOutcome::InsufficientData)?.dt;
    let mut dt_gcd: u128 = 0;
    for (idx, term) in terms.iter().enumerate() {
        if idx == pivot {
            continue;
        }
        let delta_abs = pivot_dt
            .checked_sub(term.dt)
            .ok_or(MwrOutcome::NumericOverflow)?
            .unsigned_abs();
        dt_gcd = gcd_u128(dt_gcd, delta_abs);
    }
    let divisor = i128::try_from(dt_gcd.max(1)).map_err(|_| MwrOutcome::NumericOverflow)?;

    let mut deriv = Vec::with_capacity(terms.len().saturating_sub(1));
    for (idx, term) in terms.iter().enumerate() {
        if idx == pivot {
            continue;
        }
        let delta_dt = pivot_dt
            .checked_sub(term.dt)
            .ok_or(MwrOutcome::NumericOverflow)?
            .checked_div(divisor)
            .ok_or(MwrOutcome::NumericOverflow)?;
        let scaled = checked_mul_signed_u256(term.coeff, SignedU256::from_i128(delta_dt))
            .ok_or(MwrOutcome::NumericOverflow)?;
        if !scaled.is_zero() {
            deriv.push(DirichletTerm {
                dt: term.dt,
                coeff: scaled,
            });
        }
    }
    Ok(deriv)
}

const fn compute_mwr_u_bounds() -> (i128, i128) {
    (MWR_U_MIN, MWR_U_MAX)
}

#[cfg(test)]
fn compute_mwr_u_bounds_via_fp_ln() -> Option<(i128, i128)> {
    let unit_bps_scale = FP_SCALE.checked_div(u128::from(BPS_DENOMINATOR))?; // 10^23
    let min_bps_sum = i128::from(BPS_DENOMINATOR).checked_add(i128::from(MWR_MIN_BPS))?;
    let max_bps_sum = i128::from(BPS_DENOMINATOR).checked_add(i128::from(MWR_MAX_BPS))?;
    let min_x = u128::try_from(min_bps_sum)
        .ok()?
        .checked_mul(unit_bps_scale)?;
    let max_x = u128::try_from(max_bps_sum)
        .ok()?
        .checked_mul(unit_bps_scale)?;
    Some((fp_ln(min_x)?, fp_ln(max_x)?))
}

fn u_scaled_to_bps(u_scaled: i128) -> Option<i64> {
    let exp_u = fp_exp(u_scaled)?;
    let unit = FP_SCALE.checked_div(u128::from(BPS_DENOMINATOR))?; // 10^23
    let half = unit.checked_div(2)?;
    let rounded: i128 = if exp_u >= FP_SCALE {
        let diff = exp_u.checked_sub(FP_SCALE)?;
        let q = diff.checked_add(half)?.checked_div(unit)?;
        i128::try_from(q).ok()?
    } else {
        let diff = FP_SCALE.checked_sub(exp_u)?;
        let q = diff.checked_add(half)?.checked_div(unit)?;
        i128::try_from(q).ok()?.checked_neg()?
    };
    let bps = i64::try_from(rounded).ok()?;
    Some(bps.clamp(MWR_MIN_BPS, MWR_MAX_BPS))
}

fn push_distinct_u_root(roots: &mut Vec<i128>, candidate: i128) {
    // Deduplicate only sub-10^-11 duplicates in `u` (`~10^-5 bps` even at `r = 1_000_000 bps`),
    // cleanly preserving distinct roots separated by even `0.1 bps` at the upper bound (`M18`).
    const U_DEDUP_TOL: i128 = 10_000_000_000_000_000;
    if roots
        .last()
        .is_none_or(|&prev| candidate.saturating_sub(prev) > U_DEDUP_TOL)
    {
        roots.push(candidate);
    }
}

/// Checks whether a Dirichlet evaluation `(val, abs_sum)` is zero within a `10^-20` relative
/// residual bound (`|f(u)| / sum |c_j * factor_j| <= 10^-20`), catching exact and even-multiplicity
/// tangent roots at critical points and endpoints while staying `>= 10^8x` tighter than close
/// distinct roots (e.g., `999_980` vs `999_986 bps` has turning-point residual `~2.2 * 10^-12`).
fn is_approx_zero(val: SignedU256, abs_sum: U256) -> bool {
    const ROOT_TOL_INV: u128 = 100_000_000_000_000_000_000; // 10^20
    if val.is_zero() {
        return true;
    }
    val.magnitude()
        .checked_mul(U256::from(ROOT_TOL_INV))
        .is_some_and(|lhs| lhs <= abs_sum)
}

fn isolate_dirichlet_roots(
    terms: &[DirichletTerm],
    t_span: i128,
    period_secs: i128,
    u_min: i128,
    u_max: i128,
    depth: usize,
) -> Result<Vec<i128>, MwrOutcome> {
    const MAX_ROLLE_DEPTH: usize = 16;

    let sign_changes = count_sign_changes(terms);
    if sign_changes == 0 {
        return Ok(Vec::new());
    }
    let norm = normalize_dirichlet_terms(terms)?;

    let mut partitions: Vec<i128> = Vec::with_capacity(sign_changes.saturating_add(2));
    partitions.push(u_min);
    if sign_changes >= 2 {
        if depth >= MAX_ROLLE_DEPTH {
            return Err(MwrOutcome::NumericOverflow);
        }
        let deriv = differentiate_dirichlet(terms)?;
        let critical_points = isolate_dirichlet_roots(
            &deriv,
            t_span,
            period_secs,
            u_min,
            u_max,
            depth.saturating_add(1),
        )?;
        for cp in critical_points {
            if cp > u_min && cp < u_max && partitions.last().copied() != Some(cp) {
                partitions.push(cp);
            }
        }
    }
    if partitions.last().copied() != Some(u_max) {
        partitions.push(u_max);
    }

    // By Rolle's theorem, `f(u)` is strictly monotonic on every interval `[partitions[i], partitions[i+1]]`.
    // Inspect EVERY endpoint and derivative critical point for exact / even-multiplicity tangent
    // roots (`|f(c)| / abs_sum <= 10^-20`) in addition to strict sign-change intervals (`M18`).
    let mut roots: Vec<i128> = Vec::new();
    let mut prev_pt: Option<(i128, SignedU256)> = None;
    for pt in partitions {
        let (val, abs_sum) = evaluate_dirichlet_u(&norm, t_span, period_secs, pt)
            .ok_or(MwrOutcome::NumericOverflow)?;
        if is_approx_zero(val, abs_sum) {
            push_distinct_u_root(&mut roots, pt);
            prev_pt = Some((pt, SignedU256::ZERO));
        } else {
            if let Some((prev_u, prev_val)) = prev_pt
                && !prev_val.is_zero()
                && prev_val.is_negative() != val.is_negative()
            {
                let root_u =
                    bisect_dirichlet_u(&norm, t_span, period_secs, (prev_u, prev_val), (pt, val))
                        .ok_or(MwrOutcome::NumericOverflow)?;
                push_distinct_u_root(&mut roots, root_u);
            }
            prev_pt = Some((pt, val));
        }
    }

    Ok(roots)
}

fn bisect_dirichlet_u(
    norm: &[(i128, SignedU256)],
    t_span: i128,
    period_secs: i128,
    lo_endpoint: (i128, SignedU256),
    hi_endpoint: (i128, SignedU256),
) -> Option<i128> {
    // Stop once bracket width <= 10^12 (`10^-15` in `u`, i.e., `10^-9 bps` even at `r = 100`).
    const U_BISECT_TOL: i128 = 1_000_000_000_000;
    let (mut lo, mut f_lo) = lo_endpoint;
    let (mut hi, mut f_hi) = hi_endpoint;
    let lo_neg = f_lo.is_negative();

    // Split across `u = 0` first so the entire bracket uses a single smooth objective (`NPV` for
    // `u >= 0` or `FV` for `u < 0`) during safeguarded Newton-Raphson steps.
    if lo < 0 && hi > 0 {
        let (val_zero, abs_zero) = evaluate_dirichlet_u(norm, t_span, period_secs, 0)?;
        if is_approx_zero(val_zero, abs_zero) {
            return Some(0);
        }
        if val_zero.is_negative() == lo_neg {
            lo = 0;
            f_lo = val_zero;
        } else {
            hi = 0;
            f_hi = val_zero;
        }
    }

    let mut next_probe = lo.checked_add(hi.checked_sub(lo)?.checked_div(2)?)?;
    let mut stalled_steps: u8 = 0;
    let mut iter: u32 = 0;
    // Cap at 180 (>= 3 * 54 halvings needed to shrink `[MWR_U_MIN, 0]` to `U_BISECT_TOL`) so even
    // worst-case 1-ULP quantization stalling (1 forced bisection per 3 steps) always reaches
    // `U_BISECT_TOL` with zero overhead on fast-converging inputs.
    while hi.saturating_sub(lo) > U_BISECT_TOL && iter < 180 {
        let prev_width = hi.checked_sub(lo)?;
        let u = if next_probe > lo && next_probe < hi {
            next_probe
        } else {
            lo.checked_add(prev_width.checked_div(2)?)?
        };
        let (val, deriv, abs_sum) = evaluate_dirichlet_u_and_deriv(norm, t_span, period_secs, u)?;
        if is_approx_zero(val, abs_sum) {
            return Some(u);
        }
        if val.is_negative() == lo_neg {
            lo = u;
            f_lo = val;
        } else {
            hi = u;
            f_hi = val;
        }
        let new_width = hi.checked_sub(lo)?;
        if new_width <= U_BISECT_TOL {
            break;
        }

        // Guard against slow one-sided Newton convergence by falling back to bisection midpoint
        // whenever two consecutive steps fail to shrink the bracket by at least 25%.
        if new_width.checked_mul(4) > prev_width.checked_mul(3) {
            stalled_steps = stalled_steps.saturating_add(1);
        } else {
            stalled_steps = 0;
        }

        let mid = lo.checked_add(new_width.checked_div(2)?)?;
        next_probe = if stalled_steps >= 2 {
            stalled_steps = 0;
            mid
        } else if let Some(d) = deriv
            && let Some(cand) = safeguarded_newton_step(u, val, d, lo, hi)
        {
            cand
        } else {
            mid
        };
        iter = iter.saturating_add(1);
    }

    if f_lo.magnitude() <= f_hi.magnitude() {
        Some(lo)
    } else {
        Some(hi)
    }
}

/// Computes a strictly bracketed fixed-point Newton candidate `u - f(u) / f'(u)` inside `(lo, hi)`.
fn safeguarded_newton_step(
    u: i128,
    val: SignedU256,
    deriv: SignedU256,
    lo: i128,
    hi: i128,
) -> Option<i128> {
    if deriv.is_zero() {
        return None;
    }
    let step_mag_u256 = checked_mul_div_u256_val(
        val.magnitude(),
        U256::from(FP_SCALE),
        deriv.magnitude(),
        Rounding::Down,
    )
    .ok()?;
    let step_mag = i128::try_from(step_mag_u256).ok()?;
    // `-f(u) / f'(u)` is negative when `f` and `f'` share the same sign.
    let cand = if val.is_negative() == deriv.is_negative() {
        u.checked_sub(step_mag)?
    } else {
        u.checked_add(step_mag)?
    };
    (cand > lo && cand < hi).then_some(cand)
}

/// Evaluates `(f(u), Option<f'(u)>, abs_l1_sum)` in one single pass reusing the exact `fp_exp`
/// factors of [`evaluate_dirichlet_u`]:
/// - For `u >= 0`: `f(u) = sum_j c_j * exp(-(dt_j/P)*u)`, `f'(u) = -sum_j c_j * (dt_j/P) * exp(...)`
/// - For `u < 0`: `FV(u) = sum_j c_j * exp(((t_span-dt_j)/P)*u)`, `FV'(u) = sum_j c_j * ((t_span-dt_j)/P) * exp(...)`
///
/// If any derivative term overflows `U256` while `f(u)` stays in range, degrades `f'(u)` to `None`
/// so callers fall back cleanly to bisection midpoint with exact domain parity.
fn evaluate_dirichlet_u_and_deriv(
    norm: &[(i128, SignedU256)],
    t_span: i128,
    period_secs: i128,
    u_scaled: i128,
) -> Option<(SignedU256, Option<SignedU256>, U256)> {
    if period_secs <= 0 {
        return None;
    }
    let period_u256 = U256::from(period_secs.unsigned_abs());
    let mut total = SignedU256::ZERO;
    let mut deriv_total: Option<SignedU256> = Some(SignedU256::ZERO);
    let mut abs_sum = U256::ZERO;
    for &(dt, amt) in norm {
        if amt.is_zero() {
            continue;
        }
        let (factor, coeff_dt, deriv_neg_rel): (u128, i128, bool) = if u_scaled >= 0 {
            if dt == 0 {
                (FP_SCALE, 0, true)
            } else {
                let exp_arg = fp_mul_div(dt, u_scaled, period_secs)?.checked_neg()?;
                (fp_exp(exp_arg)?, dt, true)
            }
        } else {
            let rem = t_span.checked_sub(dt)?;
            if rem == 0 {
                (FP_SCALE, 0, false)
            } else {
                let exp_arg = fp_mul_div(rem, u_scaled, period_secs)?;
                (fp_exp(exp_arg)?, rem, false)
            }
        };
        let term_mag = amt.magnitude().checked_mul(U256::from(factor))?;
        let term = if amt.is_negative() {
            SignedU256::negative(term_mag)
        } else {
            SignedU256::positive(term_mag)
        };
        total = total.checked_add(term).ok()?;
        abs_sum = abs_sum.checked_add(term_mag)?;
        if coeff_dt != 0
            && let Some(acc) = deriv_total
        {
            deriv_total = checked_mul_div_u256_val(
                term_mag,
                U256::from(coeff_dt.unsigned_abs()),
                period_u256,
                Rounding::Down,
            )
            .ok()
            .and_then(|deriv_mag| {
                let deriv_term = if amt.is_negative() ^ deriv_neg_rel {
                    SignedU256::negative(deriv_mag)
                } else {
                    SignedU256::positive(deriv_mag)
                };
                acc.checked_add(deriv_term).ok()
            });
        }
    }
    Some((total, deriv_total, abs_sum))
}

/// Evaluates a strictly sign-preserving 27-digit fixed-point Dirichlet objective directly in
/// `u = ln(1 + r)` (`FP_SCALE = 10^27`), returning `(signed_sum, abs_l1_sum)` in exact 256-bit
/// arithmetic:
/// - For `u >= 0`: `NPV(u) = sum_j CF_j * exp(-(dt_j / period) * u)`
/// - For `u < 0`: `FV(u) = exp((t_span / period) * u) * NPV(u) = sum_j CF_j * exp(((t_span - dt_j) / period) * u)`
///
/// In BOTH regimes every exponential argument is strictly `<= 0` so every factor lies in `[0, 1]`,
/// eliminating positive-exponent overflow completely even across multi-decade horizons!
fn evaluate_dirichlet_u(
    norm: &[(i128, SignedU256)],
    t_span: i128,
    period_secs: i128,
    u_scaled: i128,
) -> Option<(SignedU256, U256)> {
    if period_secs <= 0 {
        return None;
    }
    let mut total = SignedU256::ZERO;
    let mut abs_sum = U256::ZERO;
    for &(dt, amt) in norm {
        if amt.is_zero() {
            continue;
        }
        let factor: u128 = if u_scaled >= 0 {
            if dt == 0 {
                FP_SCALE
            } else {
                let exp_arg = fp_mul_div(dt, u_scaled, period_secs)?.checked_neg()?;
                fp_exp(exp_arg)?
            }
        } else {
            let rem = t_span.checked_sub(dt)?;
            if rem == 0 {
                FP_SCALE
            } else {
                let exp_arg = fp_mul_div(rem, u_scaled, period_secs)?;
                fp_exp(exp_arg)?
            }
        };
        let term_mag = amt.magnitude().checked_mul(U256::from(factor))?;
        let term = if amt.is_negative() {
            SignedU256::negative(term_mag)
        } else {
            SignedU256::positive(term_mag)
        };
        total = total.checked_add(term).ok()?;
        abs_sum = abs_sum.checked_add(term_mag)?;
    }
    Some((total, abs_sum))
}

/// Deterministic checked 27-digit fixed-point natural logarithm `ln(x / FP_SCALE) * FP_SCALE` for
/// `x > 0` (zero floats, single-step power-of-two reduction, symmetric `[sqrt(1/2), sqrt(2)]` range).
#[cfg(test)]
fn fp_ln(x: u128) -> Option<i128> {
    if x == 0 {
        return None;
    }
    let mut k: i128 = 0;
    let m: u128 = if x >= SQRT2_SCALED {
        let mut shift: u32 = 0;
        let mut probe = x;
        while probe >= SQRT2_SCALED {
            probe = probe.checked_shr(1)?;
            shift = shift.checked_add(1)?;
        }
        k = i128::from(shift);
        let half = 1u128.checked_shl(shift.saturating_sub(1))?;
        x.checked_add(half)?.checked_shr(shift)?
    } else if x < INV_SQRT2_SCALED {
        let mut shift: u32 = 0;
        let mut probe = x;
        while probe < INV_SQRT2_SCALED {
            probe = probe.checked_shl(1)?;
            shift = shift.checked_add(1)?;
        }
        k = i128::from(shift).checked_neg()?;
        probe
    } else {
        x
    };

    // Now m in [sqrt(1/2), sqrt(2)], so |t| = |(m - 1) / (m + 1)| <= 0.17158.
    let t_neg = m < FP_SCALE;
    let num = m.abs_diff(FP_SCALE);
    let den = m.checked_add(FP_SCALE)?;
    let t_mag = hpm_kernel::checked_mul_div_u128(num, FP_SCALE, den, Rounding::Down).ok()?;
    let t2 = hpm_kernel::checked_mul_div_u128(t_mag, t_mag, FP_SCALE, Rounding::Down).ok()?;

    // Series: ln(m) = +-2 * (t + t^3/3 + t^5/5 + ... + t^35/35) — full 27-digit accuracy.
    let mut sum = t_mag;
    let mut term = t_mag;
    let mut n: u128 = 3;
    while n <= 35 {
        term = hpm_kernel::checked_mul_div_u128(term, t2, FP_SCALE, Rounding::Down).ok()?;
        let slice = term.checked_div(n)?;
        if slice == 0 {
            break;
        }
        sum = sum.checked_add(slice)?;
        n = n.checked_add(2)?;
    }
    let ln_m_mag = i128::try_from(sum.checked_mul(2)?).ok()?;
    let ln_m = if t_neg {
        ln_m_mag.checked_neg()?
    } else {
        ln_m_mag
    };
    let k_ln2 = k.checked_mul(LN2_SCALED)?;
    k_ln2.checked_add(ln_m)
}

/// Deterministic checked 27-digit fixed-point exponential `exp(y / FP_SCALE) * FP_SCALE`.
///
/// Saturates cleanly to `0` for strongly negative exponents (`y <= -65 * FP_SCALE`) and reduces
/// around the nearest multiple of `ln(2)` so `|r| <= ln(2)/2 ~ 0.3466`.
fn fp_exp(y: i128) -> Option<u128> {
    let min_y = FP_SCALE_I128.checked_mul(-65)?;
    if y <= min_y {
        return Some(0);
    }
    let max_y = FP_SCALE_I128.checked_mul(20)?;
    let clamped_y = y.min(max_y);

    // Nearest-integer range reduction: clamped_y = k * LN2 + r with |r| <= LN2 / 2.
    let half_ln2 = LN2_SCALED.checked_div(2)?;
    let k = if clamped_y >= 0 {
        clamped_y.checked_add(half_ln2)?.checked_div(LN2_SCALED)?
    } else {
        clamped_y
            .checked_neg()?
            .checked_add(half_ln2)?
            .checked_div(LN2_SCALED)?
            .checked_neg()?
    };
    let r = clamped_y.checked_sub(k.checked_mul(LN2_SCALED)?)?;
    // Reduce `|r| <= ln(2)/2 ~ 0.3466` by 16x -> `|r_small| <= 0.02166` so the Taylor series
    // converges to full 27-digit precision in <= 12 terms, then square 4 times and apply the
    // exact tiny remainder `rem = r - 16 * r_small` (`|rem| <= 15` out of `10^27`).
    let r_small = r.checked_div(16)?;
    let r_rem = r.checked_sub(r_small.checked_mul(16)?)?;
    let r_abs = r_small.unsigned_abs();
    let r_neg = r_small < 0;

    let mut sum: i128 = FP_SCALE_I128;
    let mut term_mag: u128 = FP_SCALE;
    let mut n: u128 = 1;
    while n <= 16 {
        term_mag =
            hpm_kernel::checked_mul_div_u128(term_mag, r_abs, FP_SCALE, Rounding::Down).ok()?;
        term_mag = term_mag.checked_div(n)?;
        if term_mag == 0 {
            break;
        }
        let term_i128 = i128::try_from(term_mag).ok()?;
        if r_neg && n.checked_rem(2) == Some(1) {
            sum = sum.checked_sub(term_i128)?;
        } else {
            sum = sum.checked_add(term_i128)?;
        }
        n = n.checked_add(1)?;
    }

    let mut sum_u128 = u128::try_from(sum).ok()?;
    for _ in 0..4 {
        sum_u128 =
            hpm_kernel::checked_mul_div_u128(sum_u128, sum_u128, FP_SCALE, Rounding::Down).ok()?;
    }
    if r_rem != 0 {
        let corr = hpm_kernel::checked_mul_div_u128(
            sum_u128,
            r_rem.unsigned_abs(),
            FP_SCALE,
            Rounding::Down,
        )
        .ok()?;
        sum_u128 = if r_rem > 0 {
            sum_u128.checked_add(corr)?
        } else {
            sum_u128.checked_sub(corr)?
        };
    }
    if k >= 0 {
        let shift = u32::try_from(k).ok()?;
        sum_u128.checked_shl(shift)
    } else {
        let neg_k = u32::try_from(k.checked_neg()?).ok()?;
        if neg_k >= 128 {
            Some(0)
        } else {
            let half = 1u128.checked_shl(neg_k.saturating_sub(1))?;
            sum_u128.checked_add(half)?.checked_shr(neg_k)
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
/// exact column schema from `SPEC-04 §4.4`, RFC 4180 quoting) with zero per-row heap allocations.
#[must_use]
pub fn export_historical_csv(export: &HistoricalAnalyticsExport) -> String {
    let mut out = String::with_capacity(
        HISTORICAL_CSV_HEADER
            .len()
            .saturating_add(2)
            .saturating_add(export.series.len().saturating_mul(300)),
    );
    out.push_str(HISTORICAL_CSV_HEADER);
    out.push_str("\r\n");

    let mut base_currency_str = String::with_capacity(64);
    let _ = write!(&mut base_currency_str, "{}", export.base_currency);

    for row in &export.series {
        // 1. timestamp_utc (ISO-8601 UTC — guaranteed RFC 4180 safe)
        write_unix_secs_utc(&mut out, row.timestamp_unix_secs);
        // 2. chain_id
        out.push(',');
        write_u64_into(&mut out, row.chain.chain_id().0);
        // 3. block_number
        out.push(',');
        write_u64_into(&mut out, row.block_number);
        // 4. block_hash (`0x` + 64 lowercase hex digits — guaranteed RFC 4180 safe)
        out.push(',');
        write_b256_lower_hex(&mut out, row.block_hash);
        // 5. position_id
        out.push(',');
        if let Some(ref pid) = row.position_id {
            write_rfc4180_field(&mut out, pid.as_str());
        }
        // 6. protocol
        out.push(',');
        if let Some(ref proto) = row.protocol {
            write_rfc4180_field(&mut out, proto.as_str());
        }
        // 7. layer_depth
        out.push(',');
        if let Some(depth) = row.layer_depth {
            write_u64_into(&mut out, u64::from(depth));
        }
        // 8. base_currency (`<chain_id>:native` or `<chain_id>:<EIP-55>` — guaranteed RFC 4180 safe)
        out.push(',');
        out.push_str(&base_currency_str);
        // 9. onchain_mark_base
        out.push(',');
        if let Some(ref mark) = row.onchain_mark_base_raw {
            write_rfc4180_field(&mut out, mark.as_str());
        }
        // 10. swap_realizable_base
        out.push(',');
        if let Some(ref real) = row.swap_realizable_base_raw {
            write_rfc4180_field(&mut out, real.as_str());
        }
        // 11. spread_bps
        out.push(',');
        if let Some(bps) = row.inefficiency_gap_bps {
            write_u64_into(&mut out, u64::from(bps));
        }
        // 12–20. raw signed numeric attribution / PnL columns
        out.push(',');
        write_rfc4180_field(&mut out, row.external_cashflow_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.principal_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.native_yield_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.swap_fees_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.incentives_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.protocol_fees_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.gas_fees_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.realized_pnl_base_raw.as_str());
        out.push(',');
        write_rfc4180_field(&mut out, row.unrealized_pnl_base_raw.as_str());
        // 21. twr_bps
        out.push(',');
        if let Some(twr) = row.cumulative_twr_bps {
            write_i64_into(&mut out, twr);
        }
        // 22. mwr_bps
        out.push(',');
        if let Some(mwr) = row.cumulative_mwr_bps {
            write_i64_into(&mut out, mwr);
        }
        // 23. completeness (closed ASCII slug — guaranteed RFC 4180 safe)
        out.push(',');
        out.push_str(completeness_slug(row.completeness));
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

const CSV_DEC_LUT: [u8; 200] = *b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn write_u64_into(out: &mut String, mut val: u64) {
    let mut buf = [0u8; 20];
    let mut pos: usize = 20;
    while val >= 100 {
        let rem = usize::try_from(val.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(100).unwrap_or(0);
        let lut_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            CSV_DEC_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if val >= 10 {
        let lut_idx = usize::try_from(val).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            CSV_DEC_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        let d = u8::try_from(val).unwrap_or(0);
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(d);
        }
    }
    if let Some(bytes) = buf.get(pos..)
        && let Ok(s) = core::str::from_utf8(bytes)
    {
        out.push_str(s);
    }
}

#[inline]
fn write_i64_into(out: &mut String, val: i64) {
    if val < 0 {
        out.push('-');
    }
    write_u64_into(out, val.unsigned_abs());
}

#[inline]
fn write_b256_lower_hex(out: &mut String, hash: B256) {
    let mut hex_buf = alloy_primitives::hex::Buffer::<32, true>::new();
    out.push_str(hex_buf.format(&hash.0));
}

#[inline]
fn write_rfc4180_field(out: &mut String, field: &str) {
    let needs_quotes = field
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b',' | b'"' | b'\n' | b'\r'));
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

/// Appends ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ` for `unix_secs` directly into `out` without
/// intermediate allocations using Howard Hinnant's exact checked civil-from-days integer algorithm.
fn write_unix_secs_utc(out: &mut String, unix_secs: u64) {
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

    if let (Ok(y_u16), Ok(m_u8), Ok(d_u8), Ok(h_u8), Ok(min_u8), Ok(sec_u8)) = (
        u16::try_from(y),
        u8::try_from(m),
        u8::try_from(d),
        u8::try_from(hour),
        u8::try_from(minute),
        u8::try_from(second),
    ) && y_u16 <= 9_999
    {
        let tens = |v: u8| b'0'.saturating_add(v.checked_div(10).unwrap_or(0));
        let ones = |v: u8| b'0'.saturating_add(v.checked_rem(10).unwrap_or(0));
        let y_hi = u8::try_from(y_u16.checked_div(100).unwrap_or(0)).unwrap_or(0);
        let y_lo = u8::try_from(y_u16.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        let buf: [u8; 20] = [
            tens(y_hi),
            ones(y_hi),
            tens(y_lo),
            ones(y_lo),
            b'-',
            tens(m_u8),
            ones(m_u8),
            b'-',
            tens(d_u8),
            ones(d_u8),
            b'T',
            tens(h_u8),
            ones(h_u8),
            b':',
            tens(min_u8),
            ones(min_u8),
            b':',
            tens(sec_u8),
            ones(sec_u8),
            b'Z',
        ];
        if let Ok(s) = core::str::from_utf8(&buf) {
            out.push_str(s);
            return;
        }
    }

    let _ = write!(
        out,
        "{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    );
}

/// Converts Unix seconds since `1970-01-01T00:00:00Z` into ISO-8601 UTC `YYYY-MM-DDTHH:MM:SSZ`
/// using Howard Hinnant's exact checked civil-from-days integer algorithm.
#[must_use]
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    let mut buf = String::with_capacity(20);
    write_unix_secs_utc(&mut buf, unix_secs);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precomputed_mwr_u_bounds_match_fp_ln() {
        let computed = compute_mwr_u_bounds_via_fp_ln().expect("fp_ln bounds");
        assert_eq!(
            compute_mwr_u_bounds(),
            computed,
            "precomputed MWR_U_MIN / MWR_U_MAX must match fp_ln bit-for-bit"
        );
    }

    #[test]
    fn streaming_b256_hex_matches_display() {
        let samples = [
            B256::ZERO,
            B256::repeat_byte(0xAA),
            B256::repeat_byte(0x0f),
            B256::from_slice(&[
                0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76,
                0x54, 0x32, 0x10, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
                0xbb, 0xcc, 0xdd, 0xee,
            ]),
        ];
        for sample in samples {
            let mut streamed = String::new();
            write_b256_lower_hex(&mut streamed, sample);
            assert_eq!(
                streamed,
                sample.to_string(),
                "streaming B256 hex must match Display"
            );
        }
    }

    #[test]
    fn streaming_integers_match_display() {
        for v in [0u64, 1, 9, 10, 99, 100, 8453, 42_161, u64::MAX] {
            let mut s = String::new();
            write_u64_into(&mut s, v);
            assert_eq!(s, v.to_string(), "write_u64_into parity");
        }
        for v in [i64::MIN, -10_000, -1, 0, 1, 10_000, i64::MAX] {
            let mut s = String::new();
            write_i64_into(&mut s, v);
            assert_eq!(s, v.to_string(), "write_i64_into parity");
        }
    }

    #[test]
    fn fp_exp_halving_squaring_matches_domain_identities() {
        // exp(0) == 1.0, exp(ln(2)) == 2.0, exp(-ln(2)) == 0.5, exp(u) * exp(-u) == 1.0
        assert_eq!(fp_exp(0), Some(FP_SCALE));
        let e_ln2 = fp_exp(LN2_SCALED).expect("exp(ln2)");
        assert!(e_ln2.abs_diff(FP_SCALE.saturating_mul(2)) <= 100);
        let e_neg_ln2 = fp_exp(-LN2_SCALED).expect("exp(-ln2)");
        assert!(e_neg_ln2.abs_diff(FP_SCALE / 2) <= 100);
        for &u in &[
            MWR_U_MIN,
            -5_000_000_000_000_000_000_000_000_000i128,
            -346_573_590_279_972_654_708_616_060i128,
            -123_456_789_012_345_678_901_234_567i128,
            123_456_789_012_345_678_901_234_567i128,
            346_573_590_279_972_654_708_616_060i128,
            MWR_U_MAX,
        ] {
            let pos = fp_exp(u).expect("exp(u)");
            let neg = fp_exp(-u).expect("exp(-u)");
            let prod =
                hpm_kernel::checked_mul_div_u128(pos, neg, FP_SCALE, Rounding::Down).expect("mul");
            assert!(
                prod.abs_diff(FP_SCALE) <= 10_000_000,
                "exp(u)*exp(-u) drifted for u={u}: prod={prod}"
            );
        }
    }

    #[test]
    fn bisect_dirichlet_u_converges_within_tolerance_under_quantization_floor() {
        // 2-term 10-year Annualized365Days cashflow whose root lies strictly between two adjacent
        // quantized `fp_exp(10*u)` ULPs (`192_875` and `192_876`, around `u* ~= -5.0` where
        // `tau * |u*| ~= 50 > 16.8`). `FV(u)` jumps from `+1e27` to `-1e27` (`|val|/abs_sum ~= 1e-6
        // >> 1e-20`), so `is_approx_zero` never fires and the solver MUST shrink the full
        // `[MWR_U_MIN, 0]` bracket (`~9.21e27`) all the way to `<= U_TOL` (`1e12`).
        const U_TOL: i128 = 1_000_000_000_000;
        let period_secs: i128 = 31_536_000;
        let t_span: i128 = period_secs.saturating_mul(10);
        let norm = [
            (
                0i128,
                SignedU256::negative(U256::from(FP_SCALE).saturating_mul(U256::from(2u64))),
            ),
            (t_span, SignedU256::positive(U256::from(385_751u64))),
        ];
        let (f_lo, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, MWR_U_MIN).expect("f_lo");
        let (f_hi, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, 0).expect("f_hi");
        assert_ne!(f_lo.is_negative(), f_hi.is_negative(), "must bracket root");

        // Pure reference bisection over `[MWR_U_MIN, 0]` until bracket <= U_TOL.
        let mut ref_lo = MWR_U_MIN;
        let mut ref_hi = 0i128;
        let lo_neg = f_lo.is_negative();
        while ref_hi.saturating_sub(ref_lo) > U_TOL {
            let half = ref_hi
                .checked_sub(ref_lo)
                .and_then(|d| d.checked_div(2))
                .expect("half");
            let mid = ref_lo.checked_add(half).expect("mid");
            let (val, abs_sum) =
                evaluate_dirichlet_u(&norm, t_span, period_secs, mid).expect("mid");
            if is_approx_zero(val, abs_sum) {
                ref_lo = mid;
                ref_hi = mid;
                break;
            }
            if val.is_negative() == lo_neg {
                ref_lo = mid;
            } else {
                ref_hi = mid;
            }
        }
        let u_ref = ref_lo
            .checked_add(
                ref_hi
                    .checked_sub(ref_lo)
                    .and_then(|d| d.checked_div(2))
                    .expect("half"),
            )
            .expect("u_ref");
        let u_got = bisect_dirichlet_u(&norm, t_span, period_secs, (MWR_U_MIN, f_lo), (0, f_hi))
            .expect("bisect_dirichlet_u converged");
        let diff = u_got.abs_diff(u_ref);
        assert!(
            diff <= u128::try_from(U_TOL).expect("tol").saturating_mul(2),
            "bisect_dirichlet_u exited prematurely under quantization floor: got={u_got}, ref={u_ref}, diff={diff}"
        );
    }

    #[test]
    fn evaluate_dirichlet_u_and_deriv_degrades_gracefully_on_derivative_overflow() {
        // Multi-term 10-year Annualized365Days cashflow whose term magnitudes stay below
        // `U256::MAX / 4` (so `evaluate_dirichlet_u` succeeds) while `term_mag * (t_span / P)`
        // overflows `U256` in the derivative accumulator. Must degrade `deriv` to `None` and
        // converge via bisection midpoint rather than failing with `NumericOverflow`.
        let period_secs: i128 = 31_536_000;
        let t_span: i128 = period_secs.saturating_mul(10);
        let big_amt = U256::MAX
            .checked_div(U256::from(FP_SCALE))
            .expect("div")
            .checked_div(U256::from(4u64))
            .expect("div");
        let half_amt = big_amt.checked_div(U256::from(2u64)).expect("half");
        let norm = [
            (0i128, SignedU256::negative(half_amt)),
            (t_span, SignedU256::positive(big_amt)),
        ];
        // At `u = 10^25` (> 0): `dt = t_span` has `coeff_dt / period = 10`, and `exp(-0.1) ~= 0.905`,
        // so `term_mag ~= 0.226 * U256::MAX` (valid) while `deriv_mag ~= 2.26 * U256::MAX` (overflows U256).
        let probe_u: i128 = 10_000_000_000_000_000_000_000_000;
        let (val_ref, abs_ref) =
            evaluate_dirichlet_u(&norm, t_span, period_secs, probe_u).expect("value succeeds");
        let (val, deriv, abs_sum) =
            evaluate_dirichlet_u_and_deriv(&norm, t_span, period_secs, probe_u)
                .expect("must not overflow when derivative overflows");
        assert_eq!(val, val_ref, "value must match evaluate_dirichlet_u");
        assert_eq!(abs_sum, abs_ref, "abs_sum must match evaluate_dirichlet_u");
        assert!(
            deriv.is_none(),
            "overflowing derivative must degrade cleanly to None"
        );

        // Bracket `[0, MWR_U_MAX]` must converge via midpoint fallback without NumericOverflow.
        let (f_lo, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, 0).expect("f_lo");
        let (f_hi, _) = evaluate_dirichlet_u(&norm, t_span, period_secs, MWR_U_MAX).expect("f_hi");
        assert_ne!(f_lo.is_negative(), f_hi.is_negative(), "must bracket root");
        let root = bisect_dirichlet_u(&norm, t_span, period_secs, (0, f_lo), (MWR_U_MAX, f_hi))
            .expect("bisect_dirichlet_u must succeed via bisection fallback");
        // Exact root of `-0.5 + 1.0 * exp(-10 * u) = 0` is `u = ln(2) / 10`.
        let expected_u = LN2_SCALED.checked_div(10).expect("div");
        assert!(
            root.abs_diff(expected_u) <= 5_000_000_000_000,
            "root={root} should match ln(2)/10={expected_u}"
        );
    }
}

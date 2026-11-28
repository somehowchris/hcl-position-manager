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

struct SeriesAcc {
    twr_wealth: U256,
    peak_wealth: U256,
    max_drawdown_bps: u32,
    has_active_twr_period: bool,
    prev_nav: Option<U256>,
    net_external_cf: SignedU256,
    investor_flows: Vec<TimedCashFlow>,
    rows: Vec<HistoricalCheckpointRow>,
}

impl SeriesAcc {
    fn new(capacity: usize) -> Self {
        let initial = U256::from(TWR_SCALE);
        Self {
            twr_wealth: initial,
            peak_wealth: initial,
            max_drawdown_bps: 0,
            has_active_twr_period: false,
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
            if let Some(start_nav) = nav_opt
                && let Ok(nav_i128) = i128::try_from(start_nav)
                && nav_i128 > 0
                && let Some(neg) = nav_i128.checked_neg()
            {
                self.investor_flows.push(TimedCashFlow {
                    timestamp_unix_secs: cp.block_ref.timestamp,
                    amount_base: neg,
                });
            }
            self.prev_nav = nav_opt;
        } else {
            self.net_external_cf = self.net_external_cf.checked_add(cf)?;
            if !cf.is_zero()
                && let Some(cf_i128) = cf.to_i128()
                && let Some(inv_cf) = cf_i128.checked_neg()
            {
                self.investor_flows.push(TimedCashFlow {
                    timestamp_unix_secs: cp.block_ref.timestamp,
                    amount_base: inv_cf,
                });
            }
            self.update_twr_and_drawdown(nav_opt, cf)?;
            if nav_opt.is_some() {
                self.prev_nav = nav_opt;
            }
        }

        let row_twr_bps = if self.has_active_twr_period {
            Some(wealth_index_to_return_bps(self.twr_wealth)?)
        } else {
            None
        };
        let row_money_weighted_bps = if idx > 0
            && let Some(cur_nav) = nav_opt
            && let Ok(cur_nav_i128) = i128::try_from(cur_nav)
        {
            let mut prefix_flows = self.investor_flows.clone();
            prefix_flows.push(TimedCashFlow {
                timestamp_unix_secs: cp.block_ref.timestamp,
                amount_base: cur_nav_i128,
            });
            compute_mwr_bps(&prefix_flows, MwrHorizon::CumulativeWindow)
        } else {
            None
        };

        self.rows.push(build_portfolio_row(
            cp,
            row_twr_bps,
            row_money_weighted_bps,
        )?);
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
        if let (Some(p_nav), Some(c_nav)) = (self.prev_nav, nav_opt) {
            let start_capital = SignedU256::positive(p_nav).checked_add(cf)?;
            if !start_capital.is_negative() && !start_capital.is_zero() {
                self.twr_wealth = checked_mul_div_u256_val(
                    self.twr_wealth,
                    c_nav,
                    start_capital.magnitude(),
                    Rounding::Down,
                )?;
                self.has_active_twr_period = true;
                if self.twr_wealth > self.peak_wealth {
                    self.peak_wealth = self.twr_wealth;
                } else if self.peak_wealth > U256::ZERO {
                    let dd = compute_gap_bps_u256(self.peak_wealth, self.twr_wealth)?;
                    if dd > self.max_drawdown_bps {
                        self.max_drawdown_bps = dd;
                    }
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

    let start_nav = first
        .onchain_mark_base
        .or(first.swap_realizable_base)
        .unwrap_or(U256::ZERO);
    let end_nav = last
        .onchain_mark_base
        .or(last.swap_realizable_base)
        .unwrap_or(U256::ZERO);
    let total_pnl = SignedU256::from_diff(end_nav, start_nav).checked_sub(acc.net_external_cf)?;

    let window_twr_bps = if acc.has_active_twr_period {
        Some(wealth_index_to_return_bps(acc.twr_wealth)?)
    } else {
        None
    };

    let window_money_weighted_bps = if checkpoints.len() > 1
        && let Ok(end_nav_i128) = i128::try_from(end_nav)
    {
        acc.investor_flows.push(TimedCashFlow {
            timestamp_unix_secs: to_unix_secs,
            amount_base: end_nav_i128,
        });
        compute_mwr_bps(&acc.investor_flows, MwrHorizon::CumulativeWindow)
    } else {
        None
    };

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

/// Computes cashflow-adjusted Money-Weighted Return (MWR / XIRR) in basis points.
///
/// Uses pure deterministic checked `i128` fixed-point `ln`/`exp` bisection in `[-99.99%, +10,000%]`
/// (`SPEC-04 §4.3`, zero IEEE-754 floats, zero NaN/Inf). Returns `None` if fewer than 2 cashflows
/// exist, all cashflows share the same sign, or no root exists inside `[-9_999 bps, +1_000_000 bps]`.
#[must_use]
pub fn compute_mwr_bps(flows: &[TimedCashFlow], horizon: MwrHorizon) -> Option<i64> {
    if flows.len() < 2 {
        return None;
    }
    let has_pos = flows.iter().any(|f| f.amount_base > 0);
    let has_neg = flows.iter().any(|f| f.amount_base < 0);
    if !has_pos || !has_neg {
        return None;
    }

    let t_min = flows.iter().map(|f| f.timestamp_unix_secs).min()?;
    let t_max = flows.iter().map(|f| f.timestamp_unix_secs).max()?;
    if t_max <= t_min {
        return None;
    }
    let period_secs: i128 = match horizon {
        MwrHorizon::CumulativeWindow => i128::from(t_max.saturating_sub(t_min)),
        MwrHorizon::Annualized365Days => 31_536_000, // 365 * 86_400
    };

    // Normalize flow magnitudes so intermediate products never overflow `i128` even for 18-decimal
    // wei balances (`10^24` -> scaled into `<= 10^12`).
    let max_abs = flows
        .iter()
        .map(|f| f.amount_base.unsigned_abs())
        .max()
        .unwrap_or(0);
    if max_abs == 0 {
        return None;
    }
    let scale_down_shift: u32 = if max_abs > 1_000_000_000_000u128 {
        let ratio = max_abs.checked_div(1_000_000_000_000u128).unwrap_or(1);
        128u32.saturating_sub(ratio.leading_zeros())
    } else {
        0
    };

    let norm_flows: Vec<(i128, i128)> = flows
        .iter()
        .map(|f| {
            let dt = i128::from(f.timestamp_unix_secs.saturating_sub(t_min));
            let scaled_amt = f.amount_base.checked_shr(scale_down_shift).unwrap_or(0);
            (dt, scaled_amt)
        })
        .collect();

    let mut lo: i64 = MWR_MIN_BPS;
    let mut hi: i64 = MWR_MAX_BPS;
    let npv_lo = evaluate_npv(&norm_flows, period_secs, lo)?;
    let npv_hi = evaluate_npv(&norm_flows, period_secs, hi)?;

    if npv_lo == 0 {
        return Some(lo);
    }
    if npv_hi == 0 {
        return Some(hi);
    }
    // Require sign change across bracket (otherwise no unique root in range).
    if (npv_lo > 0 && npv_hi > 0) || (npv_lo < 0 && npv_hi < 0) {
        return None;
    }

    let lo_positive = npv_lo > 0;
    // Bisect until bracket width <= 1 bps (~20 iterations for 1_010_000 bps range).
    let mut iter: u32 = 0;
    while hi.saturating_sub(lo) > 1 && iter < 48 {
        let diff = hi.checked_sub(lo)?;
        let half = diff.checked_div(2)?;
        let mid = lo.checked_add(half)?;
        let npv_mid = evaluate_npv(&norm_flows, period_secs, mid)?;
        if npv_mid == 0 {
            return Some(mid);
        }
        let mid_positive = npv_mid > 0;
        if mid_positive == lo_positive {
            lo = mid;
        } else {
            hi = mid;
        }
        iter = iter.saturating_add(1);
    }

    // Return the endpoint with smaller |NPV|.
    let final_lo = evaluate_npv(&norm_flows, period_secs, lo)?;
    let final_hi = evaluate_npv(&norm_flows, period_secs, hi)?;
    if final_lo.unsigned_abs() <= final_hi.unsigned_abs() {
        Some(lo)
    } else {
        Some(hi)
    }
}

/// Evaluates `NPV(r_bps) = sum_j CF_j * exp(-(dt_j / period) * ln(1 + r_bps / 10_000))` in pure
/// checked `i128` fixed-point arithmetic (`SCALE = 10^12`).
fn evaluate_npv(norm_flows: &[(i128, i128)], period_secs: i128, r_bps: i64) -> Option<i128> {
    // x = (10_000 + r_bps) * (FP_SCALE / 10_000)
    let bps_plus = i128::from(BPS_DENOMINATOR).checked_add(i128::from(r_bps))?;
    if bps_plus <= 0 {
        return None;
    }
    let unit_bps_scale = FP_SCALE.checked_div(i128::from(BPS_DENOMINATOR))?; // 10^8
    let x_scaled = bps_plus.checked_mul(unit_bps_scale)?;
    let ln_one_plus_r = fp_ln(x_scaled)?;

    let mut total_npv: i128 = 0;
    for &(dt, amt) in norm_flows {
        if amt == 0 {
            continue;
        }
        let term = if dt == 0 {
            amt.checked_mul(FP_SCALE)?
        } else {
            // exponent = -dt * ln(1 + r) / period_secs
            let prod = dt.checked_mul(ln_one_plus_r)?;
            let exp_arg = prod.checked_div(period_secs)?.checked_neg()?;
            let discount = fp_exp(exp_arg)?;
            amt.checked_mul(discount)?
        };
        total_npv = total_npv.checked_add(term)?;
    }
    Some(total_npv)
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

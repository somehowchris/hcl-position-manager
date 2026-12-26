//! Exact `U256`/`I256` Pendle v3/v4 integer logit AMM math matching `MarketMathCore.sol`.
//!
//! Zero floating point, strict maturity guard, exact integer binary-search inversion for
//! `SyForPt`, and tight offchain `ApproxParams` bracket generation.

use alloy_primitives::{I256, U256};
use hpm_kernel::{KernelMathError, Rounding};

use crate::error::ProtocolError;
use crate::math::fixed::{
    WAD, div_wad_down, div_wad_up, exp_wad, ln_wad, mul_div_down, mul_div_up, mul_wad_down,
    mul_wad_up,
};

/// Pendle `IMPLIED_RATE_TIME` = 365 days in seconds (`31_536_000`).
pub const IMPLIED_RATE_TIME: u64 = 31_536_000;
/// Pendle `MAX_MARKET_PROPORTION` = `0.96 * 1e18`.
pub const MAX_MARKET_PROPORTION: U256 = U256::from_limbs([960_000_000_000_000_000u64, 0, 0, 0]);
/// Minimum safe market proportion = `0.001 * 1e18` preventing logit singularity.
pub const MIN_MARKET_PROPORTION: U256 = U256::from_limbs([1_000_000_000_000_000u64, 0, 0, 0]);
/// Estimated gas for a Pendle market swap leg.
pub const PENDLE_SWAP_GAS: u64 = 185_000;
/// Canonical Pendle `MarketFactoryV3` treasury reserve fee share (`80%` of swap fees go to
/// Pendle vePENDLE treasury reserve per `MarketMathCore.sol:203-244`; `20%` remain with LPs).
pub const DEFAULT_RESERVE_FEE_PERCENT: u8 = 80;

/// Explicit swap direction on a Pendle `PT <-> SY` market (zero bool params).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-direction Pendle PT/SY swap orientation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PendleSwapDirection {
    /// Selling Principal Token (`PT`) for Standardized Yield (`SY`).
    PtForSy,
    /// Selling Standardized Yield (`SY`) for Principal Token (`PT`).
    SyForPt,
}

/// Pendle market state snapshot mirroring `hpm_pool_state::PendleLogitSoA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendleMarketState {
    /// Total PT reserves in the market (`> 0`).
    pub total_pt: i128,
    /// Total SY reserves in the market (`> 0`).
    pub total_sy: i128,
    /// Total LP token supply.
    pub total_lp: i128,
    /// Market maturity Unix timestamp in seconds.
    pub expiry: u64,
    /// Logit `scalarRoot` parameter (`1e18` WAD).
    pub scalar_root: i128,
    /// Logit `initialAnchor` parameter (`1e18` WAD).
    pub initial_anchor: i128,
    /// Logit `lnFeeRateRoot` parameter (`1e18` WAD).
    pub ln_fee_rate_root: u64,
    /// Last observed log implied rate (`1e18` WAD).
    pub last_ln_implied_rate: u64,
    /// Stored SY -> underlying accounting asset index (`1e18` WAD).
    pub py_index_stored: U256,
}

/// Exact Pendle logit swap quote and updated market state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendleSwapQuote {
    /// Exact input amount consumed (`PT` or `SY`).
    pub amount_in: U256,
    /// Exact output amount produced (`SY` or `PT`, strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee charged in SY units.
    pub fee_sy: U256,
    /// Treasury reserve share of `fee_sy` transferred out of market SY reserves
    /// (`MarketMathCore.sol:203-244`).
    pub treasury_fee_sy: U256,
    /// Updated post-swap market state (with `treasury_fee_sy` deducted from `total_sy` and
    /// `last_ln_implied_rate` evaluated at post-trade `(total_pt, total_sy)`).
    pub post_state: PendleMarketState,
}

/// Derived market rate-scalar, rate-anchor, and time-scaled fee multiplier at `now_timestamp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DerivedLogitParams {
    time_to_expiry: u64,
    rate_scalar: U256,
    rate_anchor: I256,
    initial_exchange_rate: U256,
    fee_rate: U256,
    total_pt: U256,
    total_sy: U256,
    total_asset: U256,
}

fn derive_logit_params(
    state: &PendleMarketState,
    now_timestamp: u64,
) -> Result<DerivedLogitParams, ProtocolError> {
    if now_timestamp >= state.expiry {
        return Err(ProtocolError::MarketExpired {
            expiry: state.expiry,
            now: now_timestamp,
        });
    }
    if state.total_pt <= 0 || state.total_sy <= 0 || state.scalar_root <= 0 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Pendle market reserves or scalarRoot must be strictly positive",
        });
    }
    if state.py_index_stored.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Pendle py_index_stored must be non-zero",
        ));
    }

    let time_to_expiry = state.expiry.saturating_sub(now_timestamp);
    let total_pt = U256::from(state.total_pt.unsigned_abs());
    let total_sy = U256::from(state.total_sy.unsigned_abs());
    let scalar_root = U256::from(state.scalar_root.unsigned_abs());

    // rateScalar = scalarRoot * IMPLIED_RATE_TIME / timeToExpiry
    let rate_scalar = mul_div_down(
        scalar_root,
        U256::from(IMPLIED_RATE_TIME),
        U256::from(time_to_expiry),
    )?;
    if rate_scalar.is_zero() {
        return Err(ProtocolError::PendleDomainError {
            detail: "computed rateScalar == 0",
        });
    }

    let total_asset = mul_wad_down(total_sy, state.py_index_stored)?;
    let sum_reserves = total_pt
        .checked_add(total_asset)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let proportion = div_wad_down(total_pt, sum_reserves)?;
    if proportion <= MIN_MARKET_PROPORTION || proportion >= MAX_MARKET_PROPORTION {
        return Err(ProtocolError::PendleDomainError {
            detail: "initial Pendle market proportion outside (0.001, 0.96)",
        });
    }

    // ln_p = ln(proportion / (1 - proportion))
    let one_minus_p = WAD
        .checked_sub(proportion)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let ratio = div_wad_down(proportion, one_minus_p)?;
    let ln_p = ln_wad(ratio)?;

    // exchange_rate_0 = exp(last_ln_implied_rate * time_to_expiry / IMPLIED_RATE_TIME)
    let rate_exp_arg = mul_div_down(
        U256::from(state.last_ln_implied_rate),
        U256::from(time_to_expiry),
        U256::from(IMPLIED_RATE_TIME),
    )?;
    let rate_exp_i =
        I256::try_from(rate_exp_arg).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let initial_exchange_rate = exp_wad(rate_exp_i, Rounding::Down)?.max(WAD);
    let initial_rate_i = I256::try_from(initial_exchange_rate)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;

    // rateAnchor = initial_exchange_rate - ln_p * WAD / rate_scalar
    let logit_shift = div_signed_by_u256(ln_p, rate_scalar)?;
    let rate_anchor = initial_rate_i
        .checked_sub(logit_shift)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // feeRate = exp(lnFeeRateRoot * time_to_expiry / IMPLIED_RATE_TIME) >= WAD (rounded UP)
    let fee_arg = mul_div_up(
        U256::from(state.ln_fee_rate_root),
        U256::from(time_to_expiry),
        U256::from(IMPLIED_RATE_TIME),
    )?;
    let fee_arg_i =
        I256::try_from(fee_arg).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let fee_rate = exp_wad(fee_arg_i, Rounding::Up)?.max(WAD);

    Ok(DerivedLogitParams {
        time_to_expiry,
        rate_scalar,
        rate_anchor,
        initial_exchange_rate,
        fee_rate,
        total_pt,
        total_sy,
        total_asset,
    })
}

/// Evaluates Pendle's pre-fee exchange rate (`PT per 1 underlying asset`, `>= WAD`) at target
/// post-trade `new_total_pt`.
fn pre_fee_exchange_rate(
    params: &DerivedLogitParams,
    new_total_pt: U256,
) -> Result<U256, ProtocolError> {
    let sum_reserves = params
        .total_pt
        .checked_add(params.total_asset)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let proportion = div_wad_down(new_total_pt, sum_reserves)?;
    if proportion <= MIN_MARKET_PROPORTION || proportion >= MAX_MARKET_PROPORTION {
        return Err(ProtocolError::PendleDomainError {
            detail: "post-trade Pendle market proportion outside (0.001, 0.96)",
        });
    }
    let one_minus_p = WAD
        .checked_sub(proportion)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let ratio = div_wad_down(proportion, one_minus_p)?;
    let ln_p = ln_wad(ratio)?;
    let logit_shift = div_signed_by_u256(ln_p, params.rate_scalar)?;
    let rate_i = params
        .rate_anchor
        .checked_add(logit_shift)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let wad_i = I256::try_from(WAD).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if rate_i < wad_i {
        return Err(ProtocolError::PendleDomainError {
            detail: "Pendle implied exchange rate fell below 1.0 (negative implied yield)",
        });
    }
    Ok(rate_i.into_raw())
}

/// Computes exact required SY input (rounded UP) to buy `net_pt_out` PT from the market.
fn required_sy_for_exact_pt_out(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    net_pt_out: U256,
) -> Result<(U256, U256), ProtocolError> {
    if net_pt_out.is_zero() {
        return Ok((U256::ZERO, U256::ZERO));
    }
    let new_total_pt =
        params
            .total_pt
            .checked_sub(net_pt_out)
            .ok_or(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "requested PT exceeds Pendle market total_pt",
            })?;
    let pre_fee_rate = pre_fee_exchange_rate(params, new_total_pt)?;
    // Buying PT: fee reduces effective PT-per-asset rate -> effective_rate = floor(pre_fee_rate * WAD / fee_rate).
    let post_fee_rate = div_wad_down(pre_fee_rate, params.fee_rate)?;
    if post_fee_rate < WAD {
        return Err(ProtocolError::PendleDomainError {
            detail: "post-fee exchange rate below 1.0",
        });
    }
    // net_asset_in = ceil(net_pt_out * WAD / post_fee_rate)
    let net_asset_in = div_wad_up(net_pt_out, post_fee_rate)?;
    let pre_fee_asset_in = div_wad_down(net_pt_out, pre_fee_rate)?;
    let fee_asset = net_asset_in.saturating_sub(pre_fee_asset_in);
    let net_sy_in = div_wad_up(net_asset_in, py_index_stored)?;
    Ok((net_sy_in, fee_asset))
}

/// Fast proportion-bounds check matching lines 1..10 of [`post_trade_exchange_rate`] without `ln_wad`.
fn post_trade_proportion_ok(py_index_stored: U256, new_total_pt: U256, new_total_sy: U256) -> bool {
    let Ok(new_total_asset) = mul_wad_down(new_total_sy, py_index_stored) else {
        return false;
    };
    let Some(new_sum_reserves) = new_total_pt.checked_add(new_total_asset) else {
        return false;
    };
    let Ok(post_proportion) = div_wad_down(new_total_pt, new_sum_reserves) else {
        return false;
    };
    post_proportion > MIN_MARKET_PROPORTION && post_proportion < MAX_MARKET_PROPORTION
}

#[derive(Clone, Copy)]
enum SyForPtEval {
    Feasible { req_sy: U256 },
    OverBudget { req_sy: U256 },
    Infeasible,
}

fn eval_sy_for_pt_candidate(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    amount_in: U256,
    reserve_pct: U256,
    cand_pt: U256,
) -> Result<SyForPtEval, ProtocolError> {
    let hundred = U256::from(100u64);
    match required_sy_for_exact_pt_out(params, py_index_stored, cand_pt) {
        Ok((req_sy, cand_fee_asset)) => {
            if req_sy > amount_in {
                return Ok(SyForPtEval::OverBudget { req_sy });
            }
            let cand_treasury_asset = mul_div_down(cand_fee_asset, reserve_pct, hundred)?;
            let cand_treasury = div_wad_down(cand_treasury_asset, py_index_stored)?.min(amount_in);
            let cand_net_sy = amount_in.saturating_sub(cand_treasury);
            let cand_ok = params
                .total_pt
                .checked_sub(cand_pt)
                .zip(params.total_sy.checked_add(cand_net_sy))
                .is_some_and(|(pt_after, sy_after)| {
                    post_trade_proportion_ok(py_index_stored, pt_after, sy_after)
                });
            if cand_ok {
                Ok(SyForPtEval::Feasible { req_sy })
            } else {
                Ok(SyForPtEval::Infeasible)
            }
        }
        Err(_) => Ok(SyForPtEval::Infeasible),
    }
}

/// Evaluates Pendle's post-trade spot exchange rate (`PT per 1 underlying asset`, `>= WAD`) using
/// **post-trade** `(new_total_pt, new_total_sy)` per `MarketMathCore.sol:224-244`.
fn post_trade_exchange_rate(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    new_total_pt: U256,
    new_total_sy: U256,
) -> Result<U256, ProtocolError> {
    let new_total_asset = mul_wad_down(new_total_sy, py_index_stored)?;
    let new_sum_reserves = new_total_pt
        .checked_add(new_total_asset)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let post_proportion = div_wad_down(new_total_pt, new_sum_reserves)?;
    if post_proportion <= MIN_MARKET_PROPORTION || post_proportion >= MAX_MARKET_PROPORTION {
        return Err(ProtocolError::PendleDomainError {
            detail: "post-trade Pendle market proportion outside (0.001, 0.96)",
        });
    }
    let one_minus_p = WAD
        .checked_sub(post_proportion)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let ratio = div_wad_down(post_proportion, one_minus_p)?;
    let ln_p = ln_wad(ratio)?;
    let logit_shift = div_signed_by_u256(ln_p, params.rate_scalar)?;
    let rate_i = params
        .rate_anchor
        .checked_add(logit_shift)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let wad_i = I256::try_from(WAD).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if rate_i < wad_i {
        return Ok(WAD);
    }
    Ok(rate_i.into_raw())
}

/// Quotes an exact-input swap on a Pendle v3/v4 logit AMM market (`PT -> SY` or `SY -> PT`) using
/// the canonical [`DEFAULT_RESERVE_FEE_PERCENT`] (`80%` treasury share per `MarketMathCore.sol`).
///
/// Strictly enforces:
/// - `now_timestamp < expiry` (otherwise [`ProtocolError::MarketExpired`])
/// - Convex logit proportion domain `(0.001, 0.96)`
/// - Directional rounding strictly against the trader
/// - Treasury fee deduction from post-state `total_sy` and post-trade `last_ln_implied_rate`
///   computed from `(total_pt_after, total_sy_after)` (`MarketMathCore.sol:203-244`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::MarketExpired`],
/// [`ProtocolError::PendleDomainError`], [`ProtocolError::InsufficientLiquidity`], or
/// [`ProtocolError::Math`].
pub fn quote_pendle_exact_in(
    state: &PendleMarketState,
    direction: PendleSwapDirection,
    amount_in: U256,
    now_timestamp: u64,
) -> Result<PendleSwapQuote, ProtocolError> {
    quote_pendle_exact_in_with_reserve_fee(
        state,
        direction,
        amount_in,
        now_timestamp,
        DEFAULT_RESERVE_FEE_PERCENT,
    )
}

/// Quotes an exact-input Pendle v3/v4 logit AMM swap with an explicit `reserve_fee_percent`.
///
/// `reserve_fee_percent` (`0..=100`) specifies the percentage of swap fees routed out of market
/// SY reserves to the Pendle treasury per `MarketMathCore.sol:203-244`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::MarketExpired`], [`ProtocolError::PendleDomainError`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
#[expect(
    clippy::too_many_lines,
    reason = "closed 2-direction Pendle logit AMM swap quote with treasury fee deduction and post-trade implied rate"
)]
pub fn quote_pendle_exact_in_with_reserve_fee(
    state: &PendleMarketState,
    direction: PendleSwapDirection,
    amount_in: U256,
    now_timestamp: u64,
    reserve_fee_percent: u8,
) -> Result<PendleSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if reserve_fee_percent > 100 {
        return Err(ProtocolError::InvalidParameters(
            "Pendle reserve_fee_percent must be <= 100",
        ));
    }
    let params = derive_logit_params(state, now_timestamp)?;
    let reserve_pct = U256::from(reserve_fee_percent);
    let hundred = U256::from(100u64);

    match direction {
        PendleSwapDirection::PtForSy => {
            let new_total_pt = params
                .total_pt
                .checked_add(amount_in)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let pre_fee_rate = pre_fee_exchange_rate(&params, new_total_pt)?;
            // Selling PT: fee increases PT-per-asset rate (rounded UP) -> LESS SY out.
            let post_fee_rate = mul_wad_up(pre_fee_rate, params.fee_rate)?;
            let pre_fee_asset_out = div_wad_down(amount_in, pre_fee_rate)?;
            let net_asset_out = div_wad_down(amount_in, post_fee_rate)?;
            let fee_asset = pre_fee_asset_out.saturating_sub(net_asset_out);

            // Match `MarketMathCore.sol:203-244`: apply treasury split in ASSET units BEFORE
            // converting to SY via `PYIndexLib.assetToSy` (`R2-M5`).
            let treasury_fee_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
            let net_sy_out = div_wad_down(net_asset_out, state.py_index_stored)?;
            let fee_sy = div_wad_up(fee_asset, state.py_index_stored)?;
            let treasury_fee_sy = div_wad_down(treasury_fee_asset, state.py_index_stored)?;
            let total_sy_removed = net_sy_out
                .checked_add(treasury_fee_sy)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            if total_sy_removed >= params.total_sy {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Pendle PT->SY swap cannot drain SY reserve",
                });
            }
            let new_total_sy = params
                .total_sy
                .checked_sub(total_sy_removed)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            // Compute `last_ln_implied_rate` strictly from post-trade `(new_total_pt, new_total_sy)`.
            let post_rate = post_trade_exchange_rate(
                &params,
                state.py_index_stored,
                new_total_pt,
                new_total_sy,
            )?;
            let new_ln_rate = updated_ln_implied_rate(post_rate, params.time_to_expiry)?;
            Ok(PendleSwapQuote {
                amount_in,
                amount_out: net_sy_out,
                fee_sy,
                treasury_fee_sy,
                post_state: PendleMarketState {
                    total_pt: i128::try_from(new_total_pt)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    total_sy: i128::try_from(new_total_sy)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    last_ln_implied_rate: new_ln_rate,
                    ..*state
                },
            })
        }
        PendleSwapDirection::SyForPt => {
            let one = U256::ONE;
            let sum_reserves = params
                .total_pt
                .checked_add(params.total_asset)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let min_pt = mul_wad_up(sum_reserves, MIN_MARKET_PROPORTION)?
                .checked_add(one)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let max_pt_out = params.total_pt.saturating_sub(min_pt);
            if max_pt_out.is_zero() {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Pendle market has no removable PT within proportion bounds",
                });
            }

            // Exact O(1) `post_fee_rate >= WAD` feasibility ceiling: for every valid
            // `x <= max_pt_out`, `required_sy(x) <= div_wad_up(x, py_index_stored)`.
            if exceeds_post_fee_floor_ceiling(max_pt_out, state.py_index_stored, amount_in) {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Pendle SY->PT swap exceeds removable PT proportion bound",
                });
            }

            let max_net_asset_in = mul_wad_down(amount_in, state.py_index_stored).ok();
            let mut bracket = SyForPtBracket {
                lo: U256::ZERO,
                f_lo: U256::ZERO,
                lo_fee_asset: U256::ZERO,
                hi: max_pt_out,
                hi_eval: None,
                last_newton: None,
            };

            // Tighten initial upper bound using spot rate (verified before shrinking `hi`).
            let mut need_rate_floor_probe = true;
            if let Ok(amount_in_asset) = mul_wad_up(amount_in, state.py_index_stored)
                && let Ok(spot_post_rate) =
                    div_wad_up(params.initial_exchange_rate, params.fee_rate)
                && let Ok(raw_est) = mul_wad_up(amount_in_asset, spot_post_rate)
            {
                let est_hi = raw_est.saturating_add(U256::from(16u64)).min(max_pt_out);
                if !est_hi.is_zero() && est_hi < max_pt_out {
                    let eval = eval_sy_for_pt_rich(
                        &params,
                        sum_reserves,
                        state.py_index_stored,
                        amount_in,
                        reserve_pct,
                        est_hi,
                    )?;
                    if !matches!(eval, SyForPtRichEval::Infeasible) {
                        need_rate_floor_probe = false;
                    }
                    apply_rich_eval_to_bracket(
                        &mut bracket,
                        est_hi,
                        eval,
                        &params,
                        sum_reserves,
                        state.py_index_stored,
                        amount_in,
                        max_net_asset_in,
                        reserve_pct,
                        max_pt_out,
                    )?;
                }
            }

            // Closed-form `exp_wad` rate-floor probe hint (`rate_cap + 64`, always verified).
            if need_rate_floor_probe
                && bracket.lo < bracket.hi
                && let Some(rate_cap) = estimate_rate_floor_cap(&params, sum_reserves)
            {
                let probe = rate_cap.saturating_add(U256::from(64u64)).min(bracket.hi);
                if probe > bracket.lo && probe < bracket.hi {
                    let eval = eval_sy_for_pt_rich(
                        &params,
                        sum_reserves,
                        state.py_index_stored,
                        amount_in,
                        reserve_pct,
                        probe,
                    )?;
                    apply_rich_eval_to_bracket(
                        &mut bracket,
                        probe,
                        eval,
                        &params,
                        sum_reserves,
                        state.py_index_stored,
                        amount_in,
                        max_net_asset_in,
                        reserve_pct,
                        max_pt_out,
                    )?;
                }
            }

            run_sy_for_pt_newton_loop(
                &mut bracket,
                &params,
                sum_reserves,
                state.py_index_stored,
                amount_in,
                max_net_asset_in,
                reserve_pct,
                max_pt_out,
            )?;

            // Reuse cached `(f_lo, lo_fee_asset)` without post-loop `required_sy_for_exact_pt_out`.
            let mut cached_post_rate: Option<U256> = None;
            let mut net_pt_out = bracket.lo;
            let mut req_sy_at_lo = bracket.f_lo;
            let mut fee_asset = bracket.lo_fee_asset;

            if !net_pt_out.is_zero() {
                let cand_treasury_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
                let cand_treasury =
                    div_wad_down(cand_treasury_asset, state.py_index_stored)?.min(amount_in);
                let cand_net_sy = amount_in.saturating_sub(cand_treasury);
                let rate_check = params
                    .total_pt
                    .checked_sub(net_pt_out)
                    .zip(params.total_sy.checked_add(cand_net_sy))
                    .and_then(|(pt_after, sy_after)| {
                        post_trade_exchange_rate(&params, state.py_index_stored, pt_after, sy_after)
                            .ok()
                    });
                if let Some(rate) = rate_check {
                    cached_post_rate = Some(rate);
                } else {
                    let (retry_lo, retry_req, retry_fee, retry_hi_eval) =
                        retry_sy_for_pt_on_post_rate_overflow(
                            &params,
                            state.py_index_stored,
                            amount_in,
                            reserve_pct,
                            net_pt_out,
                        )?;
                    net_pt_out = retry_lo;
                    req_sy_at_lo = retry_req;
                    fee_asset = retry_fee;
                    bracket.hi_eval = retry_hi_eval;
                }
            }

            if req_sy_at_lo < amount_in {
                let Some(next_pt) = net_pt_out.checked_add(one) else {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "Pendle SY->PT swap exceeds removable PT proportion bound",
                    });
                };
                if next_pt > max_pt_out {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "Pendle SY->PT swap exceeds removable PT proportion bound",
                    });
                }
                let already_over_budget = matches!(
                    bracket.hi_eval,
                    Some((x_hi, f_hi)) if x_hi == next_pt && f_hi > amount_in
                );
                if !already_over_budget {
                    match required_sy_for_exact_pt_out(&params, state.py_index_stored, next_pt) {
                        Ok((req_sy_next, _)) if req_sy_next > amount_in => {}
                        _ => {
                            return Err(ProtocolError::InsufficientLiquidity {
                                pool_id: None,
                                detail: "Pendle SY->PT swap hits logit domain / proportion limit before consuming amount_in",
                            });
                        }
                    }
                }
            }

            let treasury_fee_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
            let treasury_fee_sy =
                div_wad_down(treasury_fee_asset, state.py_index_stored)?.min(amount_in);
            let fee_sy = div_wad_up(fee_asset, state.py_index_stored)?;
            let net_sy_to_market = amount_in
                .checked_sub(treasury_fee_sy)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let new_total_pt = params
                .total_pt
                .checked_sub(net_pt_out)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let new_total_sy = params
                .total_sy
                .checked_add(net_sy_to_market)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let post_rate = match cached_post_rate {
                Some(rate) => rate,
                None => post_trade_exchange_rate(
                    &params,
                    state.py_index_stored,
                    new_total_pt,
                    new_total_sy,
                )?,
            };
            let new_ln_rate = updated_ln_implied_rate(post_rate, params.time_to_expiry)?;
            Ok(PendleSwapQuote {
                amount_in,
                amount_out: net_pt_out,
                fee_sy,
                treasury_fee_sy,
                post_state: PendleMarketState {
                    total_pt: i128::try_from(new_total_pt)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    total_sy: i128::try_from(new_total_sy)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    last_ln_implied_rate: new_ln_rate,
                    ..*state
                },
            })
        }
    }
}

#[derive(Clone, Copy)]
struct SyForPtPlateauMeta {
    proportion: U256,
    pre_fee_rate: U256,
    post_fee_rate: U256,
}

#[derive(Clone, Copy)]
enum SyForPtRichEval {
    Feasible {
        req_sy: U256,
        fee_asset: U256,
        meta: SyForPtPlateauMeta,
    },
    OverBudget {
        req_sy: U256,
        meta: SyForPtPlateauMeta,
    },
    Infeasible,
}

#[derive(Clone, Copy)]
enum PlateauInversion {
    ExactConverged {
        x: U256,
        req_sy: U256,
        fee_asset: U256,
        x_next: U256,
        req_sy_next: U256,
    },
    AdvanceLo {
        x: U256,
        req_sy: U256,
        fee_asset: U256,
    },
}

fn eval_sy_for_pt_rich(
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    reserve_pct: U256,
    cand_pt: U256,
) -> Result<SyForPtRichEval, ProtocolError> {
    let Some(new_total_pt) = params.total_pt.checked_sub(cand_pt) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(proportion) = div_wad_down(new_total_pt, sum_reserves) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    if proportion <= MIN_MARKET_PROPORTION || proportion >= MAX_MARKET_PROPORTION {
        return Ok(SyForPtRichEval::Infeasible);
    }
    let Some(one_minus_p) = WAD.checked_sub(proportion) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(ratio) = div_wad_down(proportion, one_minus_p) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(ln_p) = ln_wad(ratio) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(logit_shift) = div_signed_by_u256(ln_p, params.rate_scalar) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Some(rate_i) = params.rate_anchor.checked_add(logit_shift) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(wad_i) = I256::try_from(WAD) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    if rate_i < wad_i {
        return Ok(SyForPtRichEval::Infeasible);
    }
    let pre_fee_rate = rate_i.into_raw();
    let Ok(post_fee_rate) = div_wad_down(pre_fee_rate, params.fee_rate) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    if post_fee_rate < WAD {
        return Ok(SyForPtRichEval::Infeasible);
    }
    let Ok(net_asset_in) = div_wad_up(cand_pt, post_fee_rate) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(pre_fee_asset_in) = div_wad_down(cand_pt, pre_fee_rate) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let fee_asset = net_asset_in.saturating_sub(pre_fee_asset_in);
    let Ok(req_sy) = div_wad_up(net_asset_in, py_index_stored) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let meta = SyForPtPlateauMeta {
        proportion,
        pre_fee_rate,
        post_fee_rate,
    };
    if req_sy > amount_in {
        return Ok(SyForPtRichEval::OverBudget { req_sy, meta });
    }
    let hundred = U256::from(100u64);
    let cand_treasury_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
    let cand_treasury = div_wad_down(cand_treasury_asset, py_index_stored)?.min(amount_in);
    let cand_net_sy = amount_in.saturating_sub(cand_treasury);
    let cand_ok = params
        .total_sy
        .checked_add(cand_net_sy)
        .is_some_and(|sy_after| post_trade_proportion_ok(py_index_stored, new_total_pt, sy_after));
    if cand_ok {
        Ok(SyForPtRichEval::Feasible {
            req_sy,
            fee_asset,
            meta,
        })
    } else {
        Ok(SyForPtRichEval::Infeasible)
    }
}

fn estimate_rate_floor_cap(params: &DerivedLogitParams, sum_reserves: U256) -> Option<U256> {
    let fee_rate_i = I256::try_from(params.fee_rate).ok()?;
    let delta_rate = fee_rate_i.checked_sub(params.rate_anchor)?;
    let z_mag = mul_wad_down(delta_rate.unsigned_abs(), params.rate_scalar).ok()?;
    let z_pos = I256::try_from(z_mag).ok()?;
    let z_i = if delta_rate.is_negative() {
        z_pos.checked_neg()?
    } else {
        z_pos
    };
    let r = exp_wad(z_i, Rounding::Down).ok()?;
    let denom = r.checked_add(WAD)?;
    let min_pt_rate = mul_div_down(sum_reserves, r, denom).ok()?;
    Some(params.total_pt.saturating_sub(min_pt_rate))
}

#[expect(
    clippy::too_many_arguments,
    reason = "pure integer O(1) constant-proportion plateau inversion over precomputed Pendle parameters"
)]
fn try_plateau_inversion(
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    max_net_asset_in: U256,
    reserve_pct: U256,
    meta: SyForPtPlateauMeta,
    lo: U256,
    hi: U256,
    max_pt_out: U256,
) -> Option<PlateauInversion> {
    let x_plateau = mul_wad_down(max_net_asset_in, meta.post_fee_rate).ok()?;
    if x_plateau.is_zero() || x_plateau < lo || x_plateau > hi {
        return None;
    }
    let pt_after = params.total_pt.checked_sub(x_plateau)?;
    if div_wad_down(pt_after, sum_reserves).ok()? != meta.proportion {
        return None;
    }
    let net_asset_in = div_wad_up(x_plateau, meta.post_fee_rate).ok()?;
    let pre_fee_asset_in = div_wad_down(x_plateau, meta.pre_fee_rate).ok()?;
    let fee_asset = net_asset_in.saturating_sub(pre_fee_asset_in);
    let req_sy = div_wad_up(net_asset_in, py_index_stored).ok()?;
    if req_sy > amount_in {
        return None;
    }
    let hundred = U256::from(100u64);
    let cand_treasury_asset = mul_div_down(fee_asset, reserve_pct, hundred).ok()?;
    let cand_treasury = div_wad_down(cand_treasury_asset, py_index_stored)
        .ok()?
        .min(amount_in);
    let cand_net_sy = amount_in.saturating_sub(cand_treasury);
    let sy_after = params.total_sy.checked_add(cand_net_sy)?;
    if !post_trade_proportion_ok(py_index_stored, pt_after, sy_after) {
        return None;
    }
    if let Some(x_next) = x_plateau.checked_add(U256::ONE)
        && x_next <= max_pt_out
        && let Some(pt_next) = params.total_pt.checked_sub(x_next)
        && div_wad_down(pt_next, sum_reserves).ok() == Some(meta.proportion)
        && let Ok(net_asset_next) = div_wad_up(x_next, meta.post_fee_rate)
        && let Ok(req_sy_next) = div_wad_up(net_asset_next, py_index_stored)
        && req_sy_next > amount_in
    {
        return Some(PlateauInversion::ExactConverged {
            x: x_plateau,
            req_sy,
            fee_asset,
            x_next,
            req_sy_next,
        });
    }
    Some(PlateauInversion::AdvanceLo {
        x: x_plateau,
        req_sy,
        fee_asset,
    })
}

fn compute_sy_for_pt_newton_step(
    params: &DerivedLogitParams,
    sum_reserves: U256,
    x: U256,
    req_sy: U256,
    amount_in: U256,
    meta: SyForPtPlateauMeta,
) -> Option<U256> {
    if x.is_zero() || req_sy.is_zero() {
        return None;
    }
    let one_minus_p = WAD.checked_sub(meta.proportion)?;
    let p_1mp = mul_wad_down(meta.proportion, one_minus_p).ok()?;
    let pre_times_scalar = mul_wad_down(meta.pre_fee_rate, params.rate_scalar).ok()?;
    let rs_p_1mp = mul_wad_down(pre_times_scalar, p_1mp).ok()?;
    let denom_x = mul_wad_down(sum_reserves, rs_p_1mp).ok()?;
    if denom_x.is_zero() {
        return None;
    }
    let elasticity_wad = WAD.checked_add(div_wad_down(x, denom_x).ok()?)?;
    let f_prime_scaled = mul_wad_down(req_sy, elasticity_wad).ok()?;
    if f_prime_scaled.is_zero() {
        return None;
    }
    match amount_in.cmp(&req_sy) {
        core::cmp::Ordering::Greater => {
            let diff = amount_in.saturating_sub(req_sy);
            let step = mul_div_down(diff, x, f_prime_scaled).ok()?.max(U256::ONE);
            x.checked_add(step)
        }
        core::cmp::Ordering::Less => {
            let diff = req_sy.saturating_sub(amount_in);
            let step = mul_div_down(diff, x, f_prime_scaled).ok()?.max(U256::ONE);
            x.checked_sub(step)
        }
        core::cmp::Ordering::Equal => Some(x),
    }
}

struct SyForPtBracket {
    lo: U256,
    f_lo: U256,
    lo_fee_asset: U256,
    hi: U256,
    hi_eval: Option<(U256, U256)>,
    last_newton: Option<(U256, U256, SyForPtPlateauMeta)>,
}

fn exceeds_post_fee_floor_ceiling(hi: U256, py_index_stored: U256, amount_in: U256) -> bool {
    div_wad_up(hi, py_index_stored).is_ok_and(|max_possible_sy| max_possible_sy < amount_in)
}

#[expect(
    clippy::too_many_arguments,
    reason = "applies a verified probe evaluation and optional O(1) plateau inversion to the bracket"
)]
fn apply_rich_eval_to_bracket(
    bracket: &mut SyForPtBracket,
    cand: U256,
    eval: SyForPtRichEval,
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    max_net_asset_in: Option<U256>,
    reserve_pct: U256,
    max_pt_out: U256,
) -> Result<(), ProtocolError> {
    let one = U256::ONE;
    let meta_opt = match eval {
        SyForPtRichEval::Feasible {
            req_sy,
            fee_asset,
            meta,
        } => {
            if cand >= bracket.lo {
                bracket.lo = cand;
                bracket.f_lo = req_sy;
                bracket.lo_fee_asset = fee_asset;
            }
            bracket.last_newton = Some((cand, req_sy, meta));
            Some(meta)
        }
        SyForPtRichEval::OverBudget { req_sy, meta } => {
            bracket.hi = cand.saturating_sub(one);
            bracket.hi_eval = Some((cand, req_sy));
            bracket.last_newton = Some((cand, req_sy, meta));
            Some(meta)
        }
        SyForPtRichEval::Infeasible => {
            bracket.hi = cand.saturating_sub(one);
            bracket.hi_eval = None;
            bracket.last_newton = None;
            if exceeds_post_fee_floor_ceiling(bracket.hi, py_index_stored, amount_in) {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Pendle SY->PT swap hits logit domain / proportion limit before consuming amount_in",
                });
            }
            None
        }
    };

    if let (Some(meta), Some(max_asset)) = (meta_opt, max_net_asset_in)
        && bracket.lo < bracket.hi
        && let Some(hit) = try_plateau_inversion(
            params,
            sum_reserves,
            py_index_stored,
            amount_in,
            max_asset,
            reserve_pct,
            meta,
            bracket.lo,
            bracket.hi,
            max_pt_out,
        )
    {
        match hit {
            PlateauInversion::ExactConverged {
                x,
                req_sy,
                fee_asset,
                x_next,
                req_sy_next,
            } => {
                bracket.lo = x;
                bracket.f_lo = req_sy;
                bracket.lo_fee_asset = fee_asset;
                bracket.hi = x;
                bracket.hi_eval = Some((x_next, req_sy_next));
                bracket.last_newton = None;
            }
            PlateauInversion::AdvanceLo {
                x,
                req_sy,
                fee_asset,
            } if x > bracket.lo => {
                bracket.lo = x;
                bracket.f_lo = req_sy;
                bracket.lo_fee_asset = fee_asset;
                bracket.last_newton = Some((x, req_sy, meta));
            }
            PlateauInversion::AdvanceLo { .. } => {}
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "safeguarded integer Newton/secant/bisection convergence loop over SyForPtBracket"
)]
fn run_sy_for_pt_newton_loop(
    bracket: &mut SyForPtBracket,
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    max_net_asset_in: Option<U256>,
    reserve_pct: U256,
    max_pt_out: U256,
) -> Result<(), ProtocolError> {
    let one = U256::ONE;
    let mut stall_count: u8 = 0;
    while bracket.lo < bracket.hi {
        let width = bracket.hi.saturating_sub(bracket.lo);
        let bisection_mid = bracket
            .lo
            .checked_add(width.saturating_add(one) >> 1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let mut used_fast_step = false;
        let mid = if stall_count < 2 && width > U256::from(4u64) {
            let newton_cand = bracket
                .last_newton
                .and_then(|(x_n, req_n, meta_n)| {
                    compute_sy_for_pt_newton_step(
                        params,
                        sum_reserves,
                        x_n,
                        req_n,
                        amount_in,
                        meta_n,
                    )
                })
                .filter(|&c| c > bracket.lo && c <= bracket.hi);
            if let Some(cand) = newton_cand {
                used_fast_step = true;
                cand
            } else if let Some((x_hi, f_hi)) = bracket.hi_eval
                && f_hi > bracket.f_lo
                && amount_in >= bracket.f_lo
            {
                let dx = x_hi.saturating_sub(bracket.lo);
                let df = f_hi.saturating_sub(bracket.f_lo);
                let target = amount_in.saturating_sub(bracket.f_lo);
                mul_div_down(dx, target, df).map_or(bisection_mid, |step| {
                    used_fast_step = true;
                    bracket
                        .lo
                        .saturating_add(step)
                        .max(bracket.lo.saturating_add(one))
                        .min(bracket.hi)
                })
            } else {
                bisection_mid
            }
        } else {
            bisection_mid
        };

        let eval = eval_sy_for_pt_rich(
            params,
            sum_reserves,
            py_index_stored,
            amount_in,
            reserve_pct,
            mid,
        )?;
        apply_rich_eval_to_bracket(
            bracket,
            mid,
            eval,
            params,
            sum_reserves,
            py_index_stored,
            amount_in,
            max_net_asset_in,
            reserve_pct,
            max_pt_out,
        )?;

        let new_width = bracket.hi.saturating_sub(bracket.lo);
        if used_fast_step && new_width > (width >> 1) {
            stall_count = stall_count.saturating_add(1);
        } else {
            stall_count = 0;
        }
    }
    Ok(())
}

type RetrySyForPtResult = (U256, U256, U256, Option<(U256, U256)>);

fn retry_sy_for_pt_on_post_rate_overflow(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    amount_in: U256,
    reserve_pct: U256,
    upper_exclusive: U256,
) -> Result<RetrySyForPtResult, ProtocolError> {
    let one = U256::ONE;
    let hundred = U256::from(100u64);
    let mut retry_lo = U256::ZERO;
    let mut retry_hi = upper_exclusive.saturating_sub(one);
    let mut retry_hi_eval: Option<(U256, U256)> = None;
    while retry_lo < retry_hi {
        let mid = retry_lo
            .checked_add(retry_hi.saturating_sub(retry_lo).saturating_add(one) >> 1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        match eval_sy_for_pt_candidate(params, py_index_stored, amount_in, reserve_pct, mid)? {
            SyForPtEval::Feasible { req_sy } if req_sy <= amount_in => {
                let (_, cand_fee_asset) =
                    required_sy_for_exact_pt_out(params, py_index_stored, mid)?;
                let t_asset = mul_div_down(cand_fee_asset, reserve_pct, hundred)?;
                let t_sy = div_wad_down(t_asset, py_index_stored)?.min(amount_in);
                let net_sy = amount_in.saturating_sub(t_sy);
                let ok = params
                    .total_pt
                    .checked_sub(mid)
                    .zip(params.total_sy.checked_add(net_sy))
                    .is_some_and(|(pt_after, sy_after)| {
                        post_trade_exchange_rate(params, py_index_stored, pt_after, sy_after)
                            .is_ok()
                    });
                if ok {
                    retry_lo = mid;
                } else {
                    retry_hi = mid.saturating_sub(one);
                    retry_hi_eval = None;
                }
            }
            SyForPtEval::OverBudget { req_sy } => {
                retry_hi = mid.saturating_sub(one);
                retry_hi_eval = Some((mid, req_sy));
            }
            SyForPtEval::Feasible { .. } | SyForPtEval::Infeasible => {
                retry_hi = mid.saturating_sub(one);
                retry_hi_eval = None;
            }
        }
    }
    let (req, fee) = if retry_lo.is_zero() {
        (U256::ZERO, U256::ZERO)
    } else {
        required_sy_for_exact_pt_out(params, py_index_stored, retry_lo)?
    };
    Ok((retry_lo, req, fee, retry_hi_eval))
}

/// Computes post-maturity PT redemption into SY (`1 PT -> 1e18 / py_index_stored SY`, rounded down).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`] if `py_index_stored == 0`.
pub fn quote_pendle_post_maturity_redeem(
    pt_amount: U256,
    py_index_stored: U256,
) -> Result<U256, ProtocolError> {
    if pt_amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if py_index_stored.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Pendle py_index_stored must be non-zero",
        ));
    }
    div_wad_down(pt_amount, py_index_stored)
}

/// Computes the implied annualized fixed yield in basis points from `last_ln_implied_rate`
/// (`APY = exp(ln_implied_rate) - 1`).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on exponential overflow.
pub fn implied_apy_bps(last_ln_implied_rate: u64) -> Result<u32, ProtocolError> {
    let rate_i = I256::try_from(last_ln_implied_rate)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let growth = exp_wad(rate_i, Rounding::Down)?;
    let net_yield = growth.saturating_sub(WAD);
    let bps = mul_div_down(net_yield, U256::from(10_000u64), WAD)?;
    u32::try_from(bps).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

fn updated_ln_implied_rate(exchange_rate: U256, time_to_expiry: u64) -> Result<u64, ProtocolError> {
    if exchange_rate <= WAD || time_to_expiry == 0 {
        return Ok(0);
    }
    let ln_rate = ln_wad(exchange_rate)?;
    if ln_rate.is_negative() {
        return Ok(0);
    }
    let annualized = mul_div_down(
        ln_rate.into_raw(),
        U256::from(IMPLIED_RATE_TIME),
        U256::from(time_to_expiry),
    )?;
    u64::try_from(annualized).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

fn div_signed_by_u256(signed_wad: I256, denom_wad: U256) -> Result<I256, ProtocolError> {
    let neg = signed_wad.is_negative();
    let mag = mul_div_down(signed_wad.unsigned_abs(), WAD, denom_wad)?;
    let pos = I256::try_from(mag).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if neg {
        pos.checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        Ok(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sy_for_pt_over_capacity_returns_insufficient_liquidity_instead_of_swallowing_sy() {
        let now = 1_750_000_000u64;
        let expiry = now + (IMPLIED_RATE_TIME / 2);
        let state = PendleMarketState {
            total_pt: 1_000_000_000_000_000_000_000_000i128,
            total_sy: 1_000_000_000_000_000_000_000_000i128,
            total_lp: 1_000_000_000_000_000_000_000_000i128,
            expiry,
            scalar_root: 50_000_000_000_000_000_000i128,
            initial_anchor: 1_050_000_000_000_000_000i128,
            ln_fee_rate_root: 10_000_000_000_000_000u64,
            last_ln_implied_rate: 100_000_000_000_000_000u64,
            py_index_stored: WAD,
        };
        let huge_sy = U256::from(10_000_000u64) * WAD;
        let err = quote_pendle_exact_in(&state, PendleSwapDirection::SyForPt, huge_sy, now)
            .expect_err(
                "10M SY into 1M/1M Pendle market MUST fail closed with InsufficientLiquidity",
            );
        assert!(
            matches!(err, ProtocolError::InsufficientLiquidity { .. }),
            "expected InsufficientLiquidity, got {err:?}"
        );
    }

    #[test]
    fn sy_for_pt_matches_reference_across_normal_near_cap_and_infeasible_regimes() {
        let now = 1_750_000_000u64;
        for (depth_start, depth_span) in [(10u64, 1_490u64), (4_000, 5_500), (12_000, 38_000)] {
            for i in 0..48u64 {
                let days_left = 14u64.saturating_add(i.saturating_mul(37) % 330);
                let pt_units =
                    200_000i128.saturating_add(i128::from(i.saturating_mul(17_389) % 4_800_000));
                let sy_units =
                    200_000i128.saturating_add(i128::from(i.saturating_mul(29_173) % 4_800_000));
                let py_bps = 9_600u64.saturating_add(i.saturating_mul(13) % 2_800);
                let state = PendleMarketState {
                    total_pt: pt_units.saturating_mul(1_000_000_000_000_000_000i128),
                    total_sy: sy_units.saturating_mul(1_000_000_000_000_000_000i128),
                    total_lp: pt_units
                        .saturating_add(sy_units)
                        .saturating_mul(500_000_000_000_000_000i128),
                    expiry: now.saturating_add(days_left.saturating_mul(86_400)),
                    scalar_root: 50_000_000_000_000_000_000i128,
                    initial_anchor: 1_050_000_000_000_000_000i128,
                    ln_fee_rate_root: 5_000_000_000_000_000u64.saturating_add(
                        (i.saturating_mul(101) % 25).saturating_mul(1_000_000_000_000_000u64),
                    ),
                    last_ln_implied_rate: 30_000_000_000_000_000u64.saturating_add(
                        (i.saturating_mul(9_973) % 200_000).saturating_mul(1_000_000_000_000u64),
                    ),
                    py_index_stored: U256::from(py_bps).saturating_mul(WAD / U256::from(10_000u64)),
                };
                let pt_u256 = U256::from(state.total_pt.unsigned_abs());
                let depth_bps = depth_start.saturating_add(i.saturating_mul(113) % depth_span);
                let amount_in = mul_div_down(pt_u256, U256::from(depth_bps), U256::from(10_000u64))
                    .unwrap_or(WAD)
                    .max(U256::ONE);
                let reserve_pct = u8::try_from(i.saturating_mul(17) % 101).unwrap_or(80);
                let fast = quote_pendle_exact_in_with_reserve_fee(
                    &state,
                    PendleSwapDirection::SyForPt,
                    amount_in,
                    now,
                    reserve_pct,
                )
                .ok()
                .map(|q| q.amount_out);
                let reference = ref_pendle_sy_for_pt_net_out(&state, amount_in, now, reserve_pct);
                assert_eq!(
                    fast, reference,
                    "0-wei parity mismatch at depth_start={depth_start}, i={i}"
                );
            }
        }
    }

    #[test]
    fn sy_for_pt_matches_reference_at_py_index_and_plateau_boundaries() {
        let now = 1_750_000_000u64;
        let expiry = now.saturating_add(IMPLIED_RATE_TIME / 2);
        let py_indices = [
            WAD / U256::from(2u64),
            U256::from(9_500u64).saturating_mul(WAD / U256::from(10_000u64)),
            WAD,
            U256::from(25_000u64).saturating_mul(WAD / U256::from(10_000u64)),
        ];
        for py_index in py_indices {
            let state = PendleMarketState {
                total_pt: 1_000_000_000_000_000_000_000_000i128,
                total_sy: 1_000_000_000_000_000_000_000_000i128,
                total_lp: 1_000_000_000_000_000_000_000_000i128,
                expiry,
                scalar_root: 50_000_000_000_000_000_000i128,
                initial_anchor: 1_050_000_000_000_000_000i128,
                ln_fee_rate_root: 10_000_000_000_000_000u64,
                last_ln_implied_rate: 60_000_000_000_000_000u64,
                py_index_stored: py_index,
            };
            let Ok(params) = derive_logit_params(&state, now) else {
                continue;
            };
            let Some(sum_reserves) = params.total_pt.checked_add(params.total_asset) else {
                continue;
            };
            // Probe dust inputs, exact proportion-bucket edge transitions, and rate-floor boundary.
            let mut probe_pts = vec![U256::from(1u64), U256::from(2u64), U256::from(17u64)];
            let bucket_step = sum_reserves / WAD;
            if !bucket_step.is_zero() {
                let edge_x = bucket_step.saturating_mul(U256::from(1_000u64));
                for delta in 0..=4u64 {
                    probe_pts.push(
                        edge_x
                            .saturating_sub(U256::from(2u64))
                            .saturating_add(U256::from(delta)),
                    );
                }
            }
            if let Some(rate_cap) = estimate_rate_floor_cap(&params, sum_reserves) {
                for delta in 0..=8u64 {
                    probe_pts.push(
                        rate_cap
                            .saturating_sub(U256::from(4u64))
                            .saturating_add(U256::from(delta)),
                    );
                }
            }
            for x in probe_pts {
                if let Ok((req_sy, _)) = required_sy_for_exact_pt_out(&params, py_index, x) {
                    for adj in [
                        req_sy.saturating_sub(U256::ONE),
                        req_sy,
                        req_sy.saturating_add(U256::ONE),
                    ] {
                        if adj.is_zero() {
                            continue;
                        }
                        let fast =
                            quote_pendle_exact_in(&state, PendleSwapDirection::SyForPt, adj, now)
                                .ok()
                                .map(|q| q.amount_out);
                        let reference = ref_pendle_sy_for_pt_net_out(
                            &state,
                            adj,
                            now,
                            DEFAULT_RESERVE_FEE_PERCENT,
                        );
                        assert_eq!(
                            fast, reference,
                            "boundary parity mismatch for py_index={py_index}, adj={adj}"
                        );
                    }
                }
            }
        }
    }

    /// Reference 128-iter binary search for Pendle `SyForPt` matching the original implementation.
    fn ref_pendle_sy_for_pt_net_out(
        state: &PendleMarketState,
        amount_in: U256,
        now_timestamp: u64,
        reserve_fee_percent: u8,
    ) -> Option<U256> {
        let params = derive_logit_params(state, now_timestamp).ok()?;
        let reserve_pct = U256::from(reserve_fee_percent);
        let hundred = U256::from(100u64);
        let sum_reserves = params.total_pt.checked_add(params.total_asset)?;
        let min_pt = mul_wad_up(sum_reserves, MIN_MARKET_PROPORTION)
            .ok()?
            .checked_add(U256::ONE)?;
        let max_pt_out = params.total_pt.saturating_sub(min_pt);
        if max_pt_out.is_zero() {
            return None;
        }
        let one = U256::from(1u64);
        let mut lo = U256::ZERO;
        let mut hi = max_pt_out;
        while lo < hi {
            let mid = lo + ((hi - lo + one) >> 1);
            match required_sy_for_exact_pt_out(&params, state.py_index_stored, mid) {
                Ok((req_sy, cand_fee_asset)) if req_sy <= amount_in => {
                    let t_asset = mul_div_down(cand_fee_asset, reserve_pct, hundred).ok()?;
                    let t_sy = div_wad_down(t_asset, state.py_index_stored)
                        .ok()?
                        .min(amount_in);
                    let net_sy = amount_in.saturating_sub(t_sy);
                    let ok = params
                        .total_pt
                        .checked_sub(mid)
                        .zip(params.total_sy.checked_add(net_sy))
                        .is_some_and(|(pt_after, sy_after)| {
                            post_trade_exchange_rate(
                                &params,
                                state.py_index_stored,
                                pt_after,
                                sy_after,
                            )
                            .is_ok()
                        });
                    if ok {
                        lo = mid;
                    } else {
                        hi = mid.saturating_sub(one);
                    }
                }
                _ => {
                    hi = mid.saturating_sub(one);
                }
            }
        }
        let (req_sy_at_lo, _) = if lo.is_zero() {
            (U256::ZERO, U256::ZERO)
        } else {
            required_sy_for_exact_pt_out(&params, state.py_index_stored, lo).ok()?
        };
        if req_sy_at_lo < amount_in {
            let next_pt = lo.checked_add(one)?;
            if next_pt > max_pt_out {
                return None;
            }
            match required_sy_for_exact_pt_out(&params, state.py_index_stored, next_pt) {
                Ok((req_sy_next, _)) if req_sy_next > amount_in => {}
                _ => return None,
            }
        }
        Some(lo)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]

        /// Secant-bisection `SyForPt` solver matches reference binary search to 0 wei.
        #[test]
        fn sy_for_pt_secant_bisection_matches_reference_zero_wei(
            pt_units in 100_000i128..5_000_000i128,
            sy_units in 100_000i128..5_000_000i128,
            days_left in 7u64..365u64,
            amount_sy_milli in 1u128..500_000_000u128,
            py_index_bps in 9_500u64..12_500u64,
            reserve_pct in 0u8..=100u8,
        ) {
            let now = 1_750_000_000u64;
            let expiry = now + days_left * 86_400;
            let state = PendleMarketState {
                total_pt: pt_units * 1_000_000_000_000_000_000i128,
                total_sy: sy_units * 1_000_000_000_000_000_000i128,
                total_lp: (pt_units + sy_units) * 500_000_000_000_000_000i128,
                expiry,
                scalar_root: 50_000_000_000_000_000_000i128,
                initial_anchor: 1_050_000_000_000_000_000i128,
                ln_fee_rate_root: 10_000_000_000_000_000u64,
                last_ln_implied_rate: 100_000_000_000_000_000u64,
                py_index_stored: U256::from(py_index_bps) * (WAD / U256::from(10_000u64)),
            };
            let amount_in = U256::from(amount_sy_milli) * (WAD / U256::from(1_000u64));
            let fast = quote_pendle_exact_in_with_reserve_fee(
                &state,
                PendleSwapDirection::SyForPt,
                amount_in,
                now,
                reserve_pct,
            )
            .ok()
            .map(|q| q.amount_out);
            let reference = ref_pendle_sy_for_pt_net_out(&state, amount_in, now, reserve_pct);
            proptest::prop_assert_eq!(fast, reference);
        }
    }
}

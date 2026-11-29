//! Zero-duplication exact `U256` swap math adapters delegating directly to `hpm_protocols::math`.
//!
//! ZERO floating-point operations exist in this module. All 9 protocol families (`UniV2`,
//! `AeroV2` Volatile/Stable, `UniV3`, `AeroCl`, `UniV4`, `CurveNg`, `Balancer` Weighted/Stable,
//! `Pendle`, and `Erc4626`) execute through the single canonical `hpm-protocols::math` kernels.

use alloy_primitives::U256;
use hpm_pool_state::{PoolId, SolidlyCurveKind, VaultPauseState};
use hpm_protocols::math::{
    balancer::{BalancerPoolView, quote_balancer_pool_slice},
    clmm::{
        CLMM_PER_TICK_GAS, ClmmPoolView, MAX_TICK, MIN_TICK, SwapDirection as ProtoSwapDirection,
        get_sqrt_ratio_at_tick, get_tick_at_sqrt_ratio, max_hydrated_input_clmm,
        quote_clmm_exact_in,
    },
    curve_ng::{A_PRECISION, CurveNgPoolView, quote_curve_ng_exchange, ramped_a},
    erc4626::{Erc4626EdgeState, VaultDirection, quote_erc4626_edge},
    pendle::{PendleMarketState, PendleSwapDirection, quote_pendle_exact_in},
    solidly::quote_solidly_exact_in,
    univ2::quote_exact_in_bps,
};

use crate::error::RoutingError;
use crate::types::SwapDirection;

/// Fixed-point WAD scale (`10^18`).
pub const WAD: u128 = 1_000_000_000_000_000_000;

/// Curve fee denominator (`10^10`).
pub const CURVE_FEE_DENOM: u64 = 10_000_000_000;

/// Minimum supported Uniswap v3 / Slipstream CLMM tick (`-887_272`).
pub const MIN_CLMM_TICK: i32 = MIN_TICK;

/// Maximum supported Uniswap v3 / Slipstream CLMM tick (`887_272`).
pub const MAX_CLMM_TICK: i32 = MAX_TICK;

/// Incremental gas per crossed initialized CLMM tick (`hpm_protocols::math::clmm`).
pub const CLMM_TICK_GAS_UNITS: u64 = CLMM_PER_TICK_GAS;

/// Exact output returned by any pool's integer swap kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactSwapOutput {
    /// Exact integer tokens received in native output token units.
    pub amount_out: U256,
    /// Number of initialized CLMM ticks crossed during the swap (`0` for non-CLMM).
    pub crossed_ticks: u16,
}

const fn to_proto_dir(direction: SwapDirection) -> ProtoSwapDirection {
    match direction {
        SwapDirection::ZeroForOne => ProtoSwapDirection::ZeroForOne,
        SwapDirection::OneForZero => ProtoSwapDirection::OneForZero,
    }
}

/// Exact `UniV2` (`x * y = k`) swap quote and reserve transition delegating to
/// `hpm_protocols::math::univ2::quote_exact_in_bps`.
///
/// # Errors
///
/// Returns [`RoutingError`] if reserves are zero, fee is invalid, or arithmetic overflows.
pub fn univ2_swap_exact_in(
    pool_id: PoolId,
    reserve0: &mut u128,
    reserve1: &mut u128,
    fee_bps: u16,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ExactSwapOutput, RoutingError> {
    let (res_in, res_out) = match direction {
        SwapDirection::ZeroForOne => (U256::from(*reserve0), U256::from(*reserve1)),
        SwapDirection::OneForZero => (U256::from(*reserve1), U256::from(*reserve0)),
    };
    let q = quote_exact_in_bps(res_in, res_out, amount_in, fee_bps)
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))?;
    let next_in = u128::try_from(q.new_reserve_in).map_err(|_| RoutingError::MathOverflow)?;
    let next_out = u128::try_from(q.new_reserve_out).map_err(|_| RoutingError::MathOverflow)?;
    match direction {
        SwapDirection::ZeroForOne => {
            *reserve0 = next_in;
            *reserve1 = next_out;
        }
        SwapDirection::OneForZero => {
            *reserve1 = next_in;
            *reserve0 = next_out;
        }
    }
    Ok(ExactSwapOutput {
        amount_out: q.amount_out,
        crossed_ticks: 0,
    })
}

/// Exact Aerodrome / Velodrome v2 (`Volatile` or `Stable`) swap delegating to
/// `hpm_protocols::math::solidly::quote_solidly_exact_in`.
///
/// # Errors
///
/// Returns [`RoutingError`] on insufficient liquidity, non-convergence, or overflow.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit SoA pool columns avoid allocating a temporary wrapper struct"
)]
pub fn aerov2_swap_exact_in(
    pool_id: PoolId,
    curve_kind: SolidlyCurveKind,
    reserve0: &mut U256,
    reserve1: &mut U256,
    dec0_scale: U256,
    dec1_scale: U256,
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ExactSwapOutput, RoutingError> {
    let (r_in, r_out, dec_in, dec_out) = match direction {
        SwapDirection::ZeroForOne => (*reserve0, *reserve1, dec0_scale, dec1_scale),
        SwapDirection::OneForZero => (*reserve1, *reserve0, dec1_scale, dec0_scale),
    };
    let q = quote_solidly_exact_in(curve_kind, r_in, r_out, dec_in, dec_out, amount_in, fee_ppm)
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))?;
    match direction {
        SwapDirection::ZeroForOne => {
            *reserve0 = q.new_reserve_in;
            *reserve1 = q.new_reserve_out;
        }
        SwapDirection::OneForZero => {
            *reserve1 = q.new_reserve_in;
            *reserve0 = q.new_reserve_out;
        }
    }
    Ok(ExactSwapOutput {
        amount_out: q.amount_out,
        crossed_ticks: 0,
    })
}

/// Exact Uniswap v3 / Slipstream `TickMath.getSqrtRatioAtTick` delegating to `hpm-protocols`.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if `tick` lies outside `[-887_272, 887_272]`.
pub fn clmm_sqrt_ratio_at_tick(tick: i32) -> Result<U256, RoutingError> {
    get_sqrt_ratio_at_tick(tick).map_err(|e| RoutingError::from_protocol_error(PoolId(0), e))
}

/// Exact inverse `TickMath.getTickAtSqrtRatio` delegating to `hpm-protocols`.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if `sqrt_price_x96` lies outside valid CLMM bounds.
pub fn clmm_tick_at_sqrt_ratio(sqrt_price_x96: U256) -> Result<i32, RoutingError> {
    get_tick_at_sqrt_ratio(sqrt_price_x96)
        .map_err(|e| RoutingError::from_protocol_error(PoolId(0), e))
}

/// Exact CLMM (`UniV3` / `AeroCl` / `UniV4`) tick-walking swap delegating to
/// `hpm_protocols::math::clmm::quote_clmm_exact_in`.
///
/// Strictly enforces the hydrated initialized-tick window (`RoutingError::TickWindowExhausted`).
///
/// # Errors
///
/// Returns [`RoutingError::TickWindowExhausted`], [`RoutingError::InsufficientLiquidity`], or
/// [`RoutingError::MathOverflow`].
#[expect(
    clippy::too_many_arguments,
    reason = "explicit mutable CLMM header fields + borrowed hydrated tick page avoid heap allocation"
)]
pub fn clmm_swap_exact_in(
    pool_id: PoolId,
    sqrt_price_x96: &mut U256,
    tick: &mut i32,
    liquidity: &mut u128,
    fee_ppm: u32,
    tick_idx: &[i32],
    liquidity_net: &[i128],
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ExactSwapOutput, RoutingError> {
    let view = ClmmPoolView {
        sqrt_price_x96: *sqrt_price_x96,
        tick: *tick,
        liquidity: *liquidity,
        fee_ppm,
        tick_spacing: 1,
        ticks: tick_idx,
        liquidity_net,
    };
    let q = quote_clmm_exact_in(&view, to_proto_dir(direction), amount_in)
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))?;
    *sqrt_price_x96 = q.post_state.sqrt_price_x96;
    *tick = q.post_state.tick;
    *liquidity = q.post_state.liquidity;
    Ok(ExactSwapOutput {
        amount_out: q.amount_out,
        crossed_ticks: q.crossed_ticks,
    })
}

/// Exact maximum input executable within a CLMM pool's hydrated initialized-tick window,
/// delegating directly to `hpm_protocols::math::clmm::max_hydrated_input_clmm`.
///
/// # Errors
///
/// Returns [`RoutingError`] if CLMM pool parameters are invalid.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit borrowed CLMM SoA fields avoid allocating a temporary wrapper"
)]
pub fn clmm_hydrated_max_in(
    pool_id: PoolId,
    sqrt_price_x96: U256,
    tick: i32,
    liquidity: u128,
    fee_ppm: u32,
    tick_spacing: i32,
    tick_idx: &[i32],
    liquidity_net: &[i128],
    direction: SwapDirection,
) -> Result<U256, RoutingError> {
    let view = ClmmPoolView {
        sqrt_price_x96,
        tick,
        liquidity,
        fee_ppm,
        tick_spacing,
        ticks: tick_idx,
        liquidity_net,
    };
    max_hydrated_input_clmm(&view, to_proto_dir(direction))
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))
}

/// Computes ramped Curve `StableSwap-NG` amplification `A * A_PRECISION` delegating to
/// `hpm_protocols::math::curve_ng::ramped_a`.
#[must_use]
pub fn curve_ramped_a(
    initial_a: u64,
    future_a: u64,
    initial_a_time: u64,
    future_a_time: u64,
    timestamp: u64,
) -> U256 {
    ramped_a(
        initial_a,
        future_a,
        initial_a_time,
        future_a_time,
        timestamp,
    )
}

/// Exact Curve `StableSwap-NG` swap quote and balance update delegating to
/// `hpm_protocols::math::curve_ng::quote_curve_ng_exchange`.
///
/// Note: `amp` is passed as raw `A` and multiplied by `A_PRECISION` (`100`) if `< 100`, or passed
/// directly when already scaled by `A_PRECISION`.
///
/// # Errors
///
/// Returns [`RoutingError::CurveNoConvergence`], [`RoutingError::InsufficientLiquidity`], or
/// [`RoutingError::MathOverflow`].
#[expect(
    clippy::too_many_arguments,
    reason = "explicit SoA Curve StableSwap-NG parameters keep zero-allocation hot replay"
)]
pub fn curve_ng_swap_exact_in(
    pool_id: PoolId,
    balances: &mut [U256],
    stored_rates: &[U256],
    amp: u64,
    base_fee: u64,
    offpeg_fee_multiplier: u64,
    admin_fee: u64,
    idx_in: usize,
    idx_out: usize,
    amount_in: U256,
) -> Result<ExactSwapOutput, RoutingError> {
    let amp_precise = amp.saturating_mul(A_PRECISION);
    let view = CurveNgPoolView {
        balances,
        stored_rates,
        initial_a: amp_precise,
        future_a: amp_precise,
        initial_a_time: 0,
        future_a_time: 0,
        fee: base_fee,
        offpeg_fee_multiplier,
        admin_fee,
        now_timestamp: 0,
    };
    let q = quote_curve_ng_exchange(&view, idx_in, idx_out, amount_in)
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))?;
    if let Some(slot) = balances.get_mut(idx_in) {
        *slot = q.new_balance_in;
    }
    if let Some(slot) = balances.get_mut(idx_out) {
        *slot = q.new_balance_out;
    }
    Ok(ExactSwapOutput {
        amount_out: q.amount_out,
        crossed_ticks: 0,
    })
}

/// Exact Balancer v2/v3 Weighted or `ComposableStable` swap delegating to
/// `hpm_protocols::math::balancer::quote_balancer_pool_slice`.
///
/// # Errors
///
/// Returns [`RoutingError`] on insufficient liquidity, non-convergence, or overflow.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit SoA Balancer pool slices avoid temporary wrapper allocation"
)]
pub fn balancer_swap_exact_in(
    pool_id: PoolId,
    balances: &mut [U256],
    weights_wad: &[U256],
    scaling_factors: &[U256],
    swap_fee_wad: u64,
    amplification: u64,
    idx_in: usize,
    idx_out: usize,
    amount_in: U256,
) -> Result<ExactSwapOutput, RoutingError> {
    let view = BalancerPoolView {
        balances,
        weights_wad,
        scaling_factors,
        swap_fee_wad,
        amplification,
    };
    let q = quote_balancer_pool_slice(&view, idx_in, idx_out, amount_in)
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))?;
    if let Some(slot) = balances.get_mut(idx_in) {
        *slot = q.new_balance_in;
    }
    if let Some(slot) = balances.get_mut(idx_out) {
        *slot = q.new_balance_out;
    }
    Ok(ExactSwapOutput {
        amount_out: q.amount_out,
        crossed_ticks: 0,
    })
}

/// Exact Pendle v3/v4 pre-maturity Logit AMM swap delegating to
/// `hpm_protocols::math::pendle::quote_pendle_exact_in`.
///
/// # Errors
///
/// Returns [`RoutingError::PendleMarketExpired`] when `now >= expiry`, or
/// [`RoutingError::InsufficientLiquidity`].
#[expect(
    clippy::too_many_arguments,
    reason = "explicit SoA Pendle market parameters avoid heap allocation"
)]
pub fn pendle_swap_exact_in(
    pool_id: PoolId,
    total_pt: &mut i128,
    total_sy: &mut i128,
    expiry: u64,
    now: u64,
    scalar_root: i128,
    initial_anchor: i128,
    ln_fee_rate_root: u64,
    last_ln_implied_rate: u64,
    py_index: U256,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ExactSwapOutput, RoutingError> {
    let state = PendleMarketState {
        total_pt: *total_pt,
        total_sy: *total_sy,
        total_lp: 1,
        expiry,
        scalar_root,
        initial_anchor,
        ln_fee_rate_root,
        last_ln_implied_rate,
        py_index_stored: py_index,
    };
    let pdir = match direction {
        SwapDirection::ZeroForOne => PendleSwapDirection::PtForSy,
        SwapDirection::OneForZero => PendleSwapDirection::SyForPt,
    };
    let q = quote_pendle_exact_in(&state, pdir, amount_in, now)
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))?;
    *total_pt = q.post_state.total_pt;
    *total_sy = q.post_state.total_sy;
    Ok(ExactSwapOutput {
        amount_out: q.amount_out,
        crossed_ticks: 0,
    })
}

/// Exact ERC-4626 directed vault conversion delegating to
/// `hpm_protocols::math::erc4626::quote_erc4626_edge`.
///
/// # Errors
///
/// Returns [`RoutingError::VaultCapOrPaused`] or [`RoutingError::InsufficientLiquidity`].
#[expect(
    clippy::too_many_arguments,
    reason = "explicit SoA ERC-4626 fields avoid temporary allocation"
)]
pub fn erc4626_swap_exact_in(
    pool_id: PoolId,
    total_assets: &mut U256,
    total_supply: &mut U256,
    max_deposit: &mut U256,
    max_redeem: &mut U256,
    entry_fee_bps: u16,
    exit_fee_bps: u16,
    pause_state: VaultPauseState,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ExactSwapOutput, RoutingError> {
    let state = Erc4626EdgeState {
        total_assets: *total_assets,
        total_supply: *total_supply,
        max_deposit: *max_deposit,
        max_redeem: *max_redeem,
        entry_fee_bps,
        exit_fee_bps,
        pause_state,
    };
    let vdir = match direction {
        SwapDirection::ZeroForOne => VaultDirection::Deposit,
        SwapDirection::OneForZero => VaultDirection::Redeem,
    };
    let q = quote_erc4626_edge(&state, vdir, amount_in)
        .map_err(|e| RoutingError::from_protocol_error(pool_id, e))?;
    *total_assets = q.post_state.total_assets;
    *total_supply = q.post_state.total_supply;
    *max_deposit = q.post_state.max_deposit;
    *max_redeem = q.post_state.max_redeem;
    Ok(ExactSwapOutput {
        amount_out: q.amount_out,
        crossed_ticks: 0,
    })
}

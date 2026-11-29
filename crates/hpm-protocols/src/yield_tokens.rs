//! Deep Tier-1 Yield Tokenization helpers & calldata encoders for Pendle v4 & Spectra v2
//! (`SPEC-05 §4.7, §4.8`).
//!
//! Includes:
//! - Pendle v4 pre- vs post-maturity state machine, offchain bracketed `ApproxParams` computation
//!   (NEVER hardcoding unbounded `(0, U256::MAX)`!), `SY <-> PT + YT` mint/redeem math, and
//!   `PendleRouterV4` calldata encoders.
//! - Spectra v2 ERC-4626 IBT -> PT/YT `getIBTRate()` yield index accounting, Curve pool swap
//!   calldata integration, and maturity redemption encoders.

use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_kernel::{BPS_DENOMINATOR, KernelMathError};

use crate::abi::{pendle as pendle_abi, spectra as spectra_abi, tier2 as tier2_abi};
use crate::error::ProtocolError;
use crate::math::fixed::{BPS_DENOM, WAD, div_wad_down, mul_div_down, mul_div_up, mul_wad_down};
use crate::math::pendle::{
    PendleMarketState, PendleSwapDirection, quote_pendle_exact_in,
    quote_pendle_post_maturity_redeem,
};

/// Yield-tokenization market maturity lifecycle phase (`SPEC-05 §4.7, §4.8`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-phase pre/post maturity state machine for Pendle and Spectra"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MaturityPhase {
    /// Market is live (`now < maturity_timestamp`); AMM swaps active.
    PreMaturity {
        /// Remaining seconds until maturity (`> 0`).
        seconds_remaining: u64,
    },
    /// Market has matured (`now >= maturity_timestamp`); AMM swaps halted, PT redeems 1:1.
    PostMaturity,
}

/// Evaluates whether a Pendle or Spectra market is pre-maturity or post-maturity at `now`.
#[must_use]
pub const fn maturity_phase(expiry_or_maturity: u64, now_timestamp: u64) -> MaturityPhase {
    if now_timestamp < expiry_or_maturity {
        MaturityPhase::PreMaturity {
            seconds_remaining: expiry_or_maturity.saturating_sub(now_timestamp),
        }
    } else {
        MaturityPhase::PostMaturity
    }
}

/// Computes tight offchain `PendleRouterV4.ApproxParams` bracket bounds for `SY -> PT` swaps
/// from the exact integer logit AMM (`SPEC-05 §4.7` — NEVER passing `(0, U256::MAX)`!).
///
/// `bracket_bps` sets the symmetric bracket half-width around `guess_offchain` (e.g., `200` = ±2%).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::MarketExpired`], or any
/// underlying logit AMM error from [`quote_pendle_exact_in`].
pub fn compute_pendle_approx_params(
    state: &PendleMarketState,
    sy_in: U256,
    now_timestamp: u64,
    bracket_bps: u32,
) -> Result<pendle_abi::ApproxParams, ProtocolError> {
    if bracket_bps == 0 || bracket_bps >= BPS_DENOMINATOR {
        return Err(ProtocolError::InvalidParameters(
            "Pendle ApproxParams bracket_bps must be in 1..10_000",
        ));
    }
    let quote = quote_pendle_exact_in(state, PendleSwapDirection::SyForPt, sy_in, now_timestamp)?;
    let guess = quote.amount_out;
    let delta = mul_div_up(guess, U256::from(bracket_bps), BPS_DENOM)?;
    let guess_min = guess.saturating_sub(delta);
    let max_pt = U256::from(state.total_pt.unsigned_abs());
    let guess_max = guess
        .checked_add(delta)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .min(max_pt);

    Ok(pendle_abi::ApproxParams {
        guessMin: guess_min,
        guessMax: guess_max,
        guessOffchain: guess,
        maxIteration: U256::from(32u64),
        // 1e14 = 0.01% relative precision convergence tolerance matching Pendle SDK default.
        eps: U256::from(100_000_000_000_000u64),
    })
}

/// Computes exact Pendle `mintPyFromSy` output: `1 SY -> py_index_stored PT + py_index_stored YT`
/// (rounded DOWN).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`] or [`ProtocolError::InvalidParameters`].
pub fn pendle_py_minted_from_sy(sy_in: U256, py_index_stored: U256) -> Result<U256, ProtocolError> {
    if sy_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if py_index_stored.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Pendle py_index_stored must be non-zero",
        ));
    }
    mul_wad_down(sy_in, py_index_stored)
}

/// Computes exact Pendle `redeemPyToSy` output (`net_py_in / py_index_stored`, rounded DOWN).
///
/// Pre-maturity requires matching `PT + YT`; post-maturity redeems `PT` alone.
///
/// # Errors
///
/// Propagates [`quote_pendle_post_maturity_redeem`] errors.
pub fn pendle_sy_redeemed_from_py(
    py_in: U256,
    py_index_stored: U256,
) -> Result<U256, ProtocolError> {
    quote_pendle_post_maturity_redeem(py_in, py_index_stored)
}

/// Encodes `PendleRouterV4.swapExactSyForPtSimple`.
#[must_use]
pub fn encode_pendle_swap_sy_for_pt_simple(
    receiver: Address,
    market: Address,
    exact_sy_in: U256,
    min_pt_out: U256,
) -> Bytes {
    Bytes::from(
        pendle_abi::swapExactSyForPtSimpleCall {
            receiver,
            market,
            exactSyIn: exact_sy_in,
            minPtOut: min_pt_out,
        }
        .abi_encode(),
    )
}

/// Encodes `PendleRouterV4.addLiquidityDualSyAndPt`.
#[must_use]
pub fn encode_pendle_add_liquidity_dual(
    receiver: Address,
    market: Address,
    net_sy_desired: U256,
    net_pt_desired: U256,
    min_lp_out: U256,
) -> Bytes {
    Bytes::from(
        pendle_abi::addLiquidityDualSyAndPtCall {
            receiver,
            market,
            netSyDesired: net_sy_desired,
            netPtDesired: net_pt_desired,
            minLpOut: min_lp_out,
        }
        .abi_encode(),
    )
}

/// Encodes `PendleRouterV4.removeLiquidityDualSyAndPt`.
#[must_use]
pub fn encode_pendle_remove_liquidity_dual(
    receiver: Address,
    market: Address,
    net_lp_to_remove: U256,
    min_sy_out: U256,
    min_pt_out: U256,
) -> Bytes {
    Bytes::from(
        pendle_abi::removeLiquidityDualSyAndPtCall {
            receiver,
            market,
            netLpToRemove: net_lp_to_remove,
            minSyOut: min_sy_out,
            minPtOut: min_pt_out,
        }
        .abi_encode(),
    )
}

/// Encodes `PendleRouterV4.mintPyFromSy`.
#[must_use]
pub fn encode_pendle_mint_py_from_sy(
    receiver: Address,
    yt: Address,
    net_sy_in: U256,
    min_py_out: U256,
) -> Bytes {
    Bytes::from(
        pendle_abi::mintPyFromSyCall {
            receiver,
            yt,
            netSyIn: net_sy_in,
            minPyOut: min_py_out,
        }
        .abi_encode(),
    )
}

/// Encodes `PendleRouterV4.redeemPyToSy`.
#[must_use]
pub fn encode_pendle_redeem_py_to_sy(
    receiver: Address,
    yt: Address,
    net_py_in: U256,
    min_sy_out: U256,
) -> Bytes {
    Bytes::from(
        pendle_abi::redeemPyToSyCall {
            receiver,
            yt,
            netPyIn: net_py_in,
            minSyOut: min_sy_out,
        }
        .abi_encode(),
    )
}

/// Encodes `PendleRouterV4.redeemDueInterestAndRewards(user, sys, yts, markets)`.
#[must_use]
pub fn encode_pendle_claim_interest_and_rewards(
    user: Address,
    sys: &[Address],
    yts: &[Address],
    markets: &[Address],
) -> Bytes {
    Bytes::from(
        pendle_abi::redeemDueInterestAndRewardsCall {
            user,
            sys: sys.to_vec(),
            yts: yts.to_vec(),
            markets: markets.to_vec(),
        }
        .abi_encode(),
    )
}

// ============================================================================
// Spectra v2 (ERC-4626 IBT -> PT/YT PrincipalToken + Curve Pool)
// ============================================================================

/// Spectra v2 `PrincipalToken` state snapshot (`SPEC-05 §4.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpectraPrincipalState {
    /// Maturity Unix timestamp in seconds (`pt.maturity()`).
    pub maturity: u64,
    /// Current `getIBTRate()` (`1e18` scaled underlying-per-IBT rate).
    pub ibt_rate_wad: U256,
    /// Initial `ibt_rate` recorded when the YT holder minted / last claimed.
    pub user_index_ibt_rate_wad: U256,
    /// Protocol yield fee in basis points (`0..=10_000`).
    pub yield_fee_bps: u32,
}

/// Converts Spectra ERC-4626 `IBT` amount into minted `PT` (= `YT`) principal units using
/// `getIBTRate()` (`1e18` scale), rounded DOWN.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`] or [`ProtocolError::InvalidParameters`].
pub fn spectra_ibt_to_principal(
    ibt_amount: U256,
    ibt_rate_wad: U256,
) -> Result<U256, ProtocolError> {
    if ibt_amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if ibt_rate_wad.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Spectra getIBTRate() must be non-zero",
        ));
    }
    mul_wad_down(ibt_amount, ibt_rate_wad)
}

/// Computes post-maturity Spectra `PT` redemption into `IBT` (`pt / ibt_rate_wad`, rounded DOWN).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if called pre-maturity or with zero rate.
pub fn spectra_post_maturity_redeem_for_ibt(
    state: &SpectraPrincipalState,
    pt_amount: U256,
    now_timestamp: u64,
) -> Result<U256, ProtocolError> {
    if pt_amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if now_timestamp < state.maturity {
        return Err(ProtocolError::InvalidParameters(
            "Spectra post-maturity PT-only redemption requires now >= maturity",
        ));
    }
    if state.ibt_rate_wad.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Spectra getIBTRate() must be non-zero",
        ));
    }
    div_wad_down(pt_amount, state.ibt_rate_wad)
}

/// Computes accrued net YT claimable yield in `IBT` units from `ibt_rate` appreciation between
/// `user_index_ibt_rate_wad` and `ibt_rate_wad`, net of Spectra's `yield_fee_bps`.
///
/// Formula: `gross_ibt = yt_balance * (1/rate_old - 1/rate_new) = yt * (rate_new - rate_old) * 1e18 / (rate_old * rate_new)`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`].
pub fn spectra_yt_accrued_yield_ibt(
    state: &SpectraPrincipalState,
    yt_balance: U256,
) -> Result<U256, ProtocolError> {
    if state.yield_fee_bps > BPS_DENOMINATOR {
        return Err(ProtocolError::InvalidParameters(
            "Spectra yield_fee_bps must be <= 10_000",
        ));
    }
    if yt_balance.is_zero()
        || state.user_index_ibt_rate_wad.is_zero()
        || state.ibt_rate_wad <= state.user_index_ibt_rate_wad
    {
        return Ok(U256::ZERO);
    }
    let rate_delta = state
        .ibt_rate_wad
        .checked_sub(state.user_index_ibt_rate_wad)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    // Step 1: yt * rate_delta / rate_old (rounded down)
    let step1 = mul_div_down(yt_balance, rate_delta, state.user_index_ibt_rate_wad)?;
    // Step 2: step1 * WAD / rate_new (rounded down) -> exact IBT yield accrued!
    let gross_ibt = mul_div_down(step1, WAD, state.ibt_rate_wad)?;
    let fee_ibt = mul_div_up(gross_ibt, U256::from(state.yield_fee_bps), BPS_DENOM)?;
    Ok(gross_ibt.saturating_sub(fee_ibt))
}

/// Encodes `SpectraPrincipalToken.depositIBT(ibts, ptReceiver, ytReceiver)`.
#[must_use]
pub fn encode_spectra_deposit_ibt(ibts: U256, pt_receiver: Address, yt_receiver: Address) -> Bytes {
    Bytes::from(
        spectra_abi::depositIBTCall {
            ibts,
            ptReceiver: pt_receiver,
            ytReceiver: yt_receiver,
        }
        .abi_encode(),
    )
}

/// Encodes `SpectraPrincipalToken.deposit(assets, ptReceiver, ytReceiver)`.
#[must_use]
pub fn encode_spectra_deposit_underlying(
    assets: U256,
    pt_receiver: Address,
    yt_receiver: Address,
) -> Bytes {
    Bytes::from(
        spectra_abi::depositCall {
            assets,
            ptReceiver: pt_receiver,
            ytReceiver: yt_receiver,
        }
        .abi_encode(),
    )
}

/// Encodes `SpectraPrincipalToken.redeem(shares, receiver, owner)`.
#[must_use]
pub fn encode_spectra_redeem(shares: U256, receiver: Address, owner: Address) -> Bytes {
    Bytes::from(
        spectra_abi::redeemCall {
            shares,
            receiver,
            owner,
        }
        .abi_encode(),
    )
}

/// Encodes `SpectraPrincipalToken.redeemForIBT(shares, receiver, owner)`.
#[must_use]
pub fn encode_spectra_redeem_for_ibt(shares: U256, receiver: Address, owner: Address) -> Bytes {
    Bytes::from(
        spectra_abi::redeemForIBTCall {
            shares,
            receiver,
            owner,
        }
        .abi_encode(),
    )
}

/// Encodes `SpectraPrincipalToken.claimYield(receiver, minAssets)`.
#[must_use]
pub fn encode_spectra_claim_yield(receiver: Address, min_assets: U256) -> Bytes {
    Bytes::from(
        spectra_abi::claimYieldCall {
            receiver,
            minAssets: min_assets,
        }
        .abi_encode(),
    )
}

/// Encodes Curve StableSwap-NG / Spectra pool `exchange(i, j, dx, minDy, receiver)`.
#[must_use]
pub fn encode_curve_exchange(i: i128, j: i128, dx: U256, min_dy: U256, receiver: Address) -> Bytes {
    Bytes::from(
        tier2_abi::exchangeCall {
            i,
            j,
            dx,
            minDy: min_dy,
            receiver,
        }
        .abi_encode(),
    )
}

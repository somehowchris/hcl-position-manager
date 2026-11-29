//! Exact `U256` constant-product AMM (`x * y = k`) swap & reserve-update math
//! (Uniswap v2, `SushiSwap` v2, `PancakeSwap` v2, Aerodrome/Velodrome volatile pools).

use alloy_primitives::U256;
use hpm_kernel::KernelMathError;

use crate::error::ProtocolError;
use crate::math::fixed::{BPS_DENOM, PPM_DENOM, mul_div_down, mul_div_up};

/// Estimated gas for a single constant-product AMM swap leg.
pub const UNIV2_SWAP_GAS: u64 = 105_000;

/// Exact constant-product swap quote and post-swap reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstantProductQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output amount received (strictly rounded down).
    pub amount_out: U256,
    /// Fee retained by the pool in input-token units.
    pub fee_paid: U256,
    /// Post-swap input reserve (`reserve_in + amount_in`).
    pub new_reserve_in: U256,
    /// Post-swap output reserve (`reserve_out - amount_out`).
    pub new_reserve_out: U256,
}

/// Quotes an exact-input constant-product swap parameterized by fee in basis points (`30` = 0.30%).
///
/// Guarantees strict directional rounding (`Rounding::Down` on output) so `k_post >= k_pre`
/// always holds and the trader never gains a rounding advantage.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], or [`ProtocolError::Math`].
pub fn quote_exact_in_bps(
    reserve_in: U256,
    reserve_out: U256,
    amount_in: U256,
    fee_bps: u16,
) -> Result<ConstantProductQuote, ProtocolError> {
    if u32::from(fee_bps) >= 10_000 {
        return Err(ProtocolError::InvalidParameters(
            "constant-product fee_bps must be < 10_000",
        ));
    }
    let fee_ppm = u32::from(fee_bps)
        .checked_mul(100)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    quote_exact_in_ppm(reserve_in, reserve_out, amount_in, fee_ppm)
}

/// Quotes an exact-input constant-product swap parameterized by fee in parts-per-million
/// (`3_000` = 0.30%, `1_000_000` = 100%).
///
/// Matches exact Solidity formula:
/// `amountOut = floor((amountIn * (1_000_000 - feePpm) * reserveOut) / (reserveIn * 1_000_000 + amountIn * (1_000_000 - feePpm)))`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], or [`ProtocolError::Math`].
pub fn quote_exact_in_ppm(
    reserve_in: U256,
    reserve_out: U256,
    amount_in: U256,
    fee_ppm: u32,
) -> Result<ConstantProductQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if reserve_in.is_zero() || reserve_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero reserve in constant-product pool",
        });
    }
    if fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "constant-product fee_ppm must be < 1_000_000",
        ));
    }

    let fee_factor = U256::from(1_000_000u32.saturating_sub(fee_ppm));
    let fee_paid = mul_div_up(amount_in, U256::from(fee_ppm), PPM_DENOM)?;

    // Prefer exact unrounded Uniswap v2 formula when scaled intermediates fit in U256; fall back
    // to conservative post-fee reserve math if `reserve_in` or `amount_in` is near U256::MAX.
    let amount_out = if let (Some(amount_in_with_fee), Some(res_in_scaled)) = (
        amount_in.checked_mul(fee_factor),
        reserve_in.checked_mul(PPM_DENOM),
    ) && let Some(denom) = res_in_scaled.checked_add(amount_in_with_fee)
    {
        mul_div_down(amount_in_with_fee, reserve_out, denom)?
    } else {
        let dx_net = amount_in
            .checked_sub(fee_paid)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        let denom = reserve_in
            .checked_add(dx_net)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        mul_div_down(dx_net, reserve_out, denom)?
    };

    if amount_out >= reserve_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "constant-product swap cannot drain entire reserve",
        });
    }

    let new_reserve_in = reserve_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_reserve_out = reserve_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    let _ = BPS_DENOM;
    Ok(ConstantProductQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_reserve_in,
        new_reserve_out,
    })
}

/// Quotes and applies a constant-product swap in place, mutating `reserve_in` and `reserve_out`.
///
/// # Errors
///
/// Propagates any error from [`quote_exact_in_bps`].
pub fn apply_exact_in_bps(
    reserve_in: &mut U256,
    reserve_out: &mut U256,
    amount_in: U256,
    fee_bps: u16,
) -> Result<ConstantProductQuote, ProtocolError> {
    let quote = quote_exact_in_bps(*reserve_in, *reserve_out, amount_in, fee_bps)?;
    *reserve_in = quote.new_reserve_in;
    *reserve_out = quote.new_reserve_out;
    Ok(quote)
}

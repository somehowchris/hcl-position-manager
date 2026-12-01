//! Exact `U256` Balancer v2 / v3 Weighted & Stable pool math (zero floats, strict directional
//! rounding matching Balancer `WeightedMath.calcOutGivenIn`).

use alloy_primitives::U256;
use hpm_kernel::KernelMathError;

use crate::error::ProtocolError;
use crate::math::curve_ng::{A_PRECISION, CurveNgPoolView, quote_curve_ng_exchange};
use crate::math::fixed::{
    WAD, div_wad_down, div_wad_up, mul_div_down, mul_wad_down, mul_wad_up, pow_wad_up,
};

/// Balancer `MAX_IN_RATIO = 0.30 * 1e18` (single swap cannot exceed 30% of `balance_in`).
pub const MAX_IN_RATIO_WAD: U256 = U256::from_limbs([300_000_000_000_000_000u64, 0, 0, 0]);
/// Estimated gas for a Balancer v3 singleton `Vault.swap` leg.
pub const BALANCER_SWAP_GAS: u64 = 155_000;

/// Exact Balancer weighted or stable swap quote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalancerSwapQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output amount received (strictly rounded down).
    pub amount_out: U256,
    /// Swap fee paid in input-token units (weighted) or output-token units (stable).
    pub fee_paid: U256,
    /// Post-swap balance of input token.
    pub new_balance_in: U256,
    /// Post-swap balance of output token.
    pub new_balance_out: U256,
}

/// Parameters for a single Balancer v2/v3 weighted swap leg.
#[derive(Clone, Copy, Debug)]
pub struct WeightedSwapParams {
    /// Current raw balance of input token.
    pub balance_in: U256,
    /// Normalized weight of input token (`1e18` WAD).
    pub weight_in: U256,
    /// Scaling factor of input token (`1e18` WAD, e.g. `1e30` for 6-dec token -> 18-dec).
    pub scale_in: U256,
    /// Current raw balance of output token.
    pub balance_out: U256,
    /// Normalized weight of output token (`1e18` WAD).
    pub weight_out: U256,
    /// Scaling factor of output token (`1e18` WAD).
    pub scale_out: U256,
    /// Swap fee percentage (`1e18` WAD, e.g. `3e15` = 0.30%).
    pub swap_fee_wad: u64,
}

/// Quotes an exact-input Balancer Weighted swap (`out = B_out * (1 - (B_in / (B_in + dx_net))^(w_in / w_out))`).
///
/// Every rounding direction is provably conservative against the trader:
/// - `fee` rounds UP -> `dx_net` rounds DOWN
/// - `base = B_in / (B_in + dx_net)` rounds UP (closer to `1`)
/// - `exp = w_in / w_out` rounds DOWN (since `base <= 1`, smaller exponent yields larger power)
/// - `power = pow_wad_up(base, exp)` rounds UP
/// - `1 - power` and `B_out * (1 - power)` round DOWN.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
pub fn quote_weighted_exact_in(
    params: WeightedSwapParams,
    amount_in: U256,
) -> Result<BalancerSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if params.balance_in.is_zero() || params.balance_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero reserve in Balancer weighted pool",
        });
    }
    if params.weight_in.is_zero()
        || params.weight_out.is_zero()
        || params.scale_in.is_zero()
        || params.scale_out.is_zero()
    {
        return Err(ProtocolError::InvalidParameters(
            "Balancer weights and scaling factors must be non-zero",
        ));
    }
    let fee_wad = U256::from(params.swap_fee_wad);
    if fee_wad >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "Balancer swap_fee_wad must be < 1e18",
        ));
    }

    let fee_paid = mul_wad_up(amount_in, fee_wad)?;
    let dx_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    let b_in = mul_wad_down(params.balance_in, params.scale_in)?;
    let b_out = mul_wad_down(params.balance_out, params.scale_out)?;
    let dx_scaled = mul_wad_down(dx_net, params.scale_in)?;

    if dx_scaled.is_zero() {
        let new_balance_in = params
            .balance_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok(BalancerSwapQuote {
            amount_in,
            amount_out: U256::ZERO,
            fee_paid,
            new_balance_in,
            new_balance_out: params.balance_out,
        });
    }

    // Enforce Balancer Vault `MAX_IN_RATIO` (30% of `balance_in`).
    let max_in = mul_wad_down(b_in, MAX_IN_RATIO_WAD)?;
    if dx_scaled > max_in {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Balancer weighted input exceeds MAX_IN_RATIO (30% of balance_in)",
        });
    }

    let denom = b_in
        .checked_add(dx_scaled)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let base = div_wad_up(b_in, denom)?;
    let exponent = div_wad_down(params.weight_in, params.weight_out)?;
    let power = pow_wad_up(base, exponent)?;
    let complement = WAD.saturating_sub(power);
    let out_scaled = mul_wad_down(b_out, complement)?;
    let amount_out = div_wad_down(out_scaled, params.scale_out)?;

    if amount_out >= params.balance_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Balancer weighted swap cannot drain output reserve",
        });
    }

    let new_balance_in = params
        .balance_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_balance_out = params
        .balance_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok(BalancerSwapQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_balance_in,
        new_balance_out,
    })
}

/// Borrowed Balancer v2/v3 pool slice parameters matching `hpm_pool_state::BalancerSoA`.
#[derive(Clone, Copy, Debug)]
pub struct BalancerPoolView<'a> {
    /// Raw per-token pool balances.
    pub balances: &'a [U256],
    /// Normalized token weights (`1e18` WAD).
    pub weights_wad: &'a [U256],
    /// Per-token scaling factors (`1e18` WAD).
    pub scaling_factors: &'a [U256],
    /// Swap fee percentage (`1e18` WAD).
    pub swap_fee_wad: u64,
    /// Optional stable-pool amplification (`0` for weighted pools).
    pub amplification: u64,
}

/// Quotes an exact-input Balancer pool row (dispatches to [`quote_weighted_exact_in`] when
/// `amplification == 0` or `StableSwap` when `amplification > 0`).
///
/// # Errors
///
/// Propagates underlying weighted or stable swap errors.
pub fn quote_balancer_pool_slice(
    view: &BalancerPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
    amount_in: U256,
) -> Result<BalancerSwapQuote, ProtocolError> {
    if idx_in == idx_out {
        return Err(ProtocolError::InvalidParameters(
            "Balancer idx_in and idx_out must be distinct",
        ));
    }
    if view.amplification > 0 {
        // Balancer ComposableStable / Stable v3 uses StableSwap invariant with `A_PRECISION = 100`
        // and `fee` mapped from 1e18 WAD -> 1e10 Curve fee units (rounded UP).
        let fee_e10_u256 = mul_div_down(
            U256::from(view.swap_fee_wad).saturating_add(U256::from(99_999_999u64)),
            U256::from(1u64),
            U256::from(100_000_000u64),
        )?;
        let fee_e10 = u64::try_from(fee_e10_u256)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let amp_precise = view
            .amplification
            .checked_mul(A_PRECISION)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let curve_view = CurveNgPoolView {
            balances: view.balances,
            stored_rates: view.scaling_factors,
            initial_a: amp_precise,
            future_a: amp_precise,
            initial_a_time: 0,
            future_a_time: 0,
            fee: fee_e10,
            offpeg_fee_multiplier: 0,
            admin_fee: 0,
            now_timestamp: 0,
        };
        let q = quote_curve_ng_exchange(&curve_view, idx_in, idx_out, amount_in)?;
        return Ok(BalancerSwapQuote {
            amount_in: q.amount_in,
            amount_out: q.amount_out,
            fee_paid: q.fee_paid,
            new_balance_in: q.new_balance_in,
            new_balance_out: q.new_balance_out,
        });
    }

    let balance_in = view
        .balances
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Balancer idx_in out of bounds",
        ))?;
    let balance_out =
        view.balances
            .get(idx_out)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "Balancer idx_out out of bounds",
            ))?;
    let weight_in =
        view.weights_wad
            .get(idx_in)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "Balancer weight_in out of bounds",
            ))?;
    let weight_out =
        view.weights_wad
            .get(idx_out)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "Balancer weight_out out of bounds",
            ))?;
    let scale_in =
        view.scaling_factors
            .get(idx_in)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "Balancer scale_in out of bounds",
            ))?;
    let scale_out =
        view.scaling_factors
            .get(idx_out)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "Balancer scale_out out of bounds",
            ))?;

    quote_weighted_exact_in(
        WeightedSwapParams {
            balance_in,
            weight_in,
            scale_in,
            balance_out,
            weight_out,
            scale_out,
            swap_fee_wad: view.swap_fee_wad,
        },
        amount_in,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weighted_balancer_rejects_self_swap_idx_in_eq_idx_out() {
        let wad = U256::from(1_000_000_000_000_000_000u64);
        let bals = [U256::from(100u64) * wad, U256::from(100u64) * wad];
        let weights = [
            U256::from(500_000_000_000_000_000u64),
            U256::from(500_000_000_000_000_000u64),
        ];
        let scales = [wad, wad];
        let view = BalancerPoolView {
            balances: &bals,
            weights_wad: &weights,
            scaling_factors: &scales,
            swap_fee_wad: 3_000_000_000_000_000,
            amplification: 0,
        };
        let err = quote_balancer_pool_slice(&view, 0, 0, wad)
            .expect_err("self-swap idx_in == idx_out MUST fail closed");
        assert!(matches!(err, ProtocolError::InvalidParameters(_)));
    }
}

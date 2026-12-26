//! Exact `U256` Aerodrome & Velodrome v2 Solidly AMM math:
//! - Volatile (`x * y >= k`)
//! - Stable (`x^3 * y + y^3 * x >= k` in 18-decimal normalized units, exact integer Newton solver
//!   matching `Pool.sol::_get_y` with strict invariant preservation `k_post >= k_pre`).

use alloy_primitives::U256;
use hpm_kernel::KernelMathError;
use hpm_pool_state::SolidlyCurveKind;

use crate::error::ProtocolError;
use crate::math::fixed::{PPM_DENOM, WAD, mul_div_down, mul_div_up, mul_wad_down};
use crate::math::univ2::ConstantProductQuote;

/// Estimated gas for a Solidly v2 swap leg (slightly higher for stable curve `Newton` math).
pub const SOLIDLY_VOLATILE_SWAP_GAS: u64 = 110_000;
/// Estimated gas for a Solidly v2 stable swap leg.
pub const SOLIDLY_STABLE_SWAP_GAS: u64 = 135_000;
/// Maximum Newton-Raphson iterations for `_get_y` matching `Pool.sol`.
const MAX_SOLIDLY_ITERS: u16 = 255;

/// Computes the Solidly stable invariant `k(x, y) = (x*y/1e18) * ((x^2 + y^2)/1e18) / 1e18`
/// where `x` and `y` are already normalized to 18-decimal WAD units.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 256-bit overflow.
pub fn stable_k_wad(x_wad: U256, y_wad: U256) -> Result<U256, ProtocolError> {
    let x2 = mul_wad_down(x_wad, x_wad)?;
    stable_k_wad_with_x2(x_wad, x2, y_wad)
}

/// Computes `k(x0, y)` reusing precomputed `x2 = mul_wad_down(x0, x0)`.
#[inline]
fn stable_k_wad_with_x2(x0: U256, x2: U256, y: U256) -> Result<U256, ProtocolError> {
    let a = mul_wad_down(x0, y)?;
    let y2 = mul_wad_down(y, y)?;
    let b = x2
        .checked_add(y2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    mul_wad_down(a, b)
}

/// Solves for the smallest `y >= 1` (in 18-decimal WAD units) satisfying `k(x0, y) >= xy` using
/// checked integer Newton-Raphson iteration matching Aerodrome/Velodrome `Pool.sol::_get_y`.
///
/// Strictly rounds `y` UP at convergence so the resulting output `y_old - y` NEVER favors the
/// trader (`k(x0, y) >= xy` invariant enforced unconditionally).
///
/// # Errors
///
/// Returns [`ProtocolError::InsufficientLiquidity`] or [`ProtocolError::Math`] if the pool cannot
/// satisfy the invariant or the solver fails to converge.
pub fn solve_stable_y(x0: U256, xy: U256, y_init: U256) -> Result<U256, ProtocolError> {
    if x0.is_zero() || y_init.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero normalized reserve in Solidly stable solver",
        });
    }

    // Hoist loop-invariant `x0^2` and `x0^3` in WAD once before the Newton loop (bit-identical to
    // evaluating `stable_k_wad` and `stable_d_wad` separately on each iteration).
    let x2 = mul_wad_down(x0, x0)?;
    let x3 = mul_wad_down(x0, x2)?;

    let mut y = y_init;
    let one = U256::from(1u64);
    let three = U256::from(3u64);
    let mut converged = false;

    for _ in 0..MAX_SOLIDLY_ITERS {
        let xy_wad = mul_wad_down(x0, y)?;
        let y2 = mul_wad_down(y, y)?;
        let sq_sum = x2
            .checked_add(y2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let k = mul_wad_down(xy_wad, sq_sum)?;
        let deriv = mul_wad_down(x0, y2)?
            .checked_mul(three)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_add(x3)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if deriv.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "zero derivative in Solidly stable solver",
            });
        }

        let y_prev = y;
        if k < xy {
            let diff = xy
                .checked_sub(k)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let step = mul_div_up(diff, WAD, deriv)?.max(one);
            y = y
                .checked_add(step)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        } else {
            let diff = k
                .checked_sub(xy)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let step = mul_div_down(diff, WAD, deriv)?;
            y = y.saturating_sub(step).max(one);
        }

        let delta = if y >= y_prev {
            y.checked_sub(y_prev)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
        } else {
            y_prev
                .checked_sub(y)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
        };
        if delta <= one {
            converged = true;
            break;
        }
    }

    if !converged {
        return Err(ProtocolError::CurveNoConvergence {
            iterations: MAX_SOLIDLY_ITERS,
        });
    }

    // Strict post-convergence upward repair: guarantee k(x0, y) >= xy so rounding NEVER favors trader.
    let mut k_final = stable_k_wad_with_x2(x0, x2, y)?;
    for _ in 0..8u8 {
        if k_final >= xy {
            return Ok(y);
        }
        y = y
            .checked_add(one)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        k_final = stable_k_wad_with_x2(x0, x2, y)?;
    }
    if k_final < xy {
        return Err(ProtocolError::CurveNoConvergence {
            iterations: MAX_SOLIDLY_ITERS,
        });
    }
    Ok(y)
}

/// Quotes an exact-input swap on a Solidly v2 pool (volatile or stable).
///
/// Matches `Aerodrome Pool.sol:339-352`: swap fees are floored and transferred out to `PoolFees`,
/// so post-swap `new_reserve_in == reserve_in + (amount_in - fee)`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_solidly_exact_in(
    curve_kind: SolidlyCurveKind,
    reserve_in: U256,
    reserve_out: U256,
    dec_in_scale: U256,
    dec_out_scale: U256,
    amount_in: U256,
    fee_ppm: u32,
) -> Result<ConstantProductQuote, ProtocolError> {
    match curve_kind {
        SolidlyCurveKind::Volatile => {
            quote_volatile_exact_in(reserve_in, reserve_out, amount_in, fee_ppm)
        }
        SolidlyCurveKind::Stable => quote_stable_exact_in(
            reserve_in,
            reserve_out,
            dec_in_scale,
            dec_out_scale,
            amount_in,
            fee_ppm,
        ),
    }
}

/// Quotes an exact-input swap on an Aerodrome / Velodrome v2 **volatile** pool (`x * y >= k`).
///
/// Matches `Aerodrome Pool.sol:339-352`: the floored fee is transferred out to `PoolFees` rather
/// than retained in pool reserves (`new_reserve_in = reserve_in + (amount_in - fee)`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], or [`ProtocolError::Math`].
pub fn quote_volatile_exact_in(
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
            detail: "zero reserve in Solidly volatile pool",
        });
    }
    if fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "Solidly fee_ppm must be < 1_000_000",
        ));
    }

    // Match Aerodrome `Pool.sol:339-352`: fee is floored and transferred out to `PoolFees`.
    let fee_paid = mul_div_down(amount_in, U256::from(fee_ppm), PPM_DENOM)?;
    let amount_in_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let denom = reserve_in
        .checked_add(amount_in_net)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let amount_out = mul_div_down(amount_in_net, reserve_out, denom)?;
    if amount_out >= reserve_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Solidly volatile swap cannot drain entire reserve",
        });
    }

    let new_reserve_in = denom;
    let new_reserve_out = reserve_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok(ConstantProductQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_reserve_in,
        new_reserve_out,
    })
}

/// Quotes an exact-input swap on an Aerodrome / Velodrome v2 **stable** pool (`x^3*y + y^3*x >= k`).
///
/// Matches `Aerodrome Pool.sol:339-352`: the floored fee is transferred out to `PoolFees`
/// (`new_reserve_in = reserve_in + (amount_in - fee)`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_stable_exact_in(
    reserve_in: U256,
    reserve_out: U256,
    dec_in_scale: U256,
    dec_out_scale: U256,
    amount_in: U256,
    fee_ppm: u32,
) -> Result<ConstantProductQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if reserve_in.is_zero() || reserve_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero reserve in Solidly stable pool",
        });
    }
    if dec_in_scale.is_zero() || dec_out_scale.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Solidly decimal scale must be non-zero",
        ));
    }
    if fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "Solidly fee_ppm must be < 1_000_000",
        ));
    }

    // Match Aerodrome `Pool.sol:339-352`: fee is floored and transferred out to `PoolFees`.
    let fee_paid = mul_div_down(amount_in, U256::from(fee_ppm), PPM_DENOM)?;
    let amount_in_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    let x_norm = mul_div_down(reserve_in, WAD, dec_in_scale)?;
    let y_norm = mul_div_down(reserve_out, WAD, dec_out_scale)?;
    let dx_norm = mul_div_down(amount_in_net, WAD, dec_in_scale)?;

    if dx_norm.is_zero() {
        let new_reserve_in = reserve_in
            .checked_add(amount_in_net)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok(ConstantProductQuote {
            amount_in,
            amount_out: U256::ZERO,
            fee_paid,
            new_reserve_in,
            new_reserve_out: reserve_out,
        });
    }

    let xy = stable_k_wad(x_norm, y_norm)?;
    let x_new = x_norm
        .checked_add(dx_norm)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let y_new = solve_stable_y(x_new, xy, y_norm)?;

    let out_norm = y_norm.saturating_sub(y_new);
    let amount_out = mul_div_down(out_norm, dec_out_scale, WAD)?;
    if amount_out >= reserve_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Solidly stable swap cannot drain entire reserve",
        });
    }

    // Only net input (`amount_in - fee_paid`) remains in pool reserves; `fee_paid` is transferred
    // out to `PoolFees` (`Aerodrome Pool.sol:339-352`).
    let new_reserve_in = reserve_in
        .checked_add(amount_in_net)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_reserve_out = reserve_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok(ConstantProductQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_reserve_in,
        new_reserve_out,
    })
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use hpm_pool_state::{AeroV2SoA, SolidlyCurveKind};
    use proptest::prelude::{
        Just, ProptestConfig, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{MAX_SOLIDLY_ITERS, quote_solidly_exact_in, solve_stable_y, stable_k_wad};
    use crate::error::ProtocolError;
    use crate::math::fixed::{WAD, mul_div_down, mul_div_up, mul_wad_down};

    /// Unoptimized reference Newton solver matching the original pre-hoist implementation.
    fn ref_solve_stable_y(x0: U256, xy: U256, y_init: U256) -> Result<U256, ProtocolError> {
        let mut y = y_init;
        let one = U256::from(1u64);
        let mut converged = false;
        for _ in 0..MAX_SOLIDLY_ITERS {
            let k = stable_k_wad(x0, y)?;
            let y2 = mul_wad_down(y, y)?;
            let term1 = mul_wad_down(x0, y2)?.checked_mul(U256::from(3u64)).unwrap();
            let x2 = mul_wad_down(x0, x0)?;
            let term2 = mul_wad_down(x0, x2)?;
            let d = term1.checked_add(term2).unwrap();
            let y_prev = y;
            if k < xy {
                let step = mul_div_up(xy - k, WAD, d)?.max(one);
                y += step;
            } else {
                let step = mul_div_down(k - xy, WAD, d)?;
                y = y.saturating_sub(step).max(one);
            }
            if y.abs_diff(y_prev) <= one {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err(ProtocolError::CurveNoConvergence {
                iterations: MAX_SOLIDLY_ITERS,
            });
        }
        for _ in 0..8u8 {
            if stable_k_wad(x0, y)? >= xy {
                break;
            }
            y += one;
        }
        Ok(y)
    }

    fn quote(kind: SolidlyCurveKind, amount_in: U256, fee_ppm: u32) -> U256 {
        let reserve = U256::from(1_000_000u64) * WAD;
        quote_solidly_exact_in(kind, reserve, reserve, WAD, WAD, amount_in, fee_ppm)
            .unwrap()
            .amount_out
    }

    #[test]
    fn solidly_live_fee_is_independent_of_slippage_bound() {
        let table = AeroV2SoA {
            fee_ppm: vec![500],
            fee_cap_ppm: vec![10_000],
            ..AeroV2SoA::default()
        };
        let live = table.replay_fee_ppm(0).unwrap();
        let bound = table.fee_caps().replay_fee_ppm(0).unwrap();
        assert_eq!((live, bound), (500, 10_000));
        let amount_in = U256::from(1_000u64) * WAD;
        for kind in [SolidlyCurveKind::Volatile, SolidlyCurveKind::Stable] {
            assert!(quote(kind, amount_in, live) > quote(kind, amount_in, bound));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Floors replayed at a pool's fee cap hold under any lower fee: a Solidly exact-input
        /// swap never yields more output at a higher fee, on either curve.
        #[test]
        fn solidly_output_never_rises_with_the_fee(
            fee_lo in 0u32..200_000,
            fee_step in 0u32..200_000,
            amount_in in 1u128..100_000_000_000_000_000_000_000,
            kind in prop_oneof![Just(SolidlyCurveKind::Volatile), Just(SolidlyCurveKind::Stable)],
        ) {
            let fee_hi = fee_lo.saturating_add(fee_step);
            let amount_in = U256::from(amount_in);
            let lo = quote(kind, amount_in, fee_lo);
            let hi = quote(kind, amount_in, fee_hi);
            prop_assert!(hi <= lo, "fee {fee_hi} out {hi} > fee {fee_lo} out {lo}");
        }

        /// Hoisted Solidly stable Newton solver matches the unoptimized reference bit-for-bit.
        #[test]
        fn solidly_hoisted_newton_matches_reference_bit_for_bit(
            rx in 1_000u128..10_000_000u128,
            ry in 1_000u128..10_000_000u128,
            dx in 1u128..500_000u128,
        ) {
            let x_old = U256::from(rx) * WAD;
            let y_old = U256::from(ry) * WAD;
            let x_new = x_old + U256::from(dx) * WAD;
            let xy = stable_k_wad(x_old, y_old).unwrap();
            let fast = solve_stable_y(x_new, xy, y_old).unwrap();
            let reference = ref_solve_stable_y(x_new, xy, y_old).unwrap();
            prop_assert_eq!(fast, reference);
        }
    }
}

//! Exact `U256` constant-product AMM (`x * y = k`) swap & reserve-update math
//! (Uniswap v2, `SushiSwap` v2, `PancakeSwap` v2, Aerodrome/Velodrome volatile pools).

use alloy_primitives::U256;
use hpm_kernel::KernelMathError;
use hpm_pool_state::UniV2Flavor;

use crate::error::ProtocolError;
use crate::math::clmm::SwapDirection;
use crate::math::fixed::{BPS_DENOM, PPM_DENOM, mul_div_down, mul_div_up};

/// Parts-per-million denominator in `u128` (`1_000_000 = 100%`).
const PPM_DENOM_U128: u128 = 1_000_000;

/// Extracts a `u128` from a [`U256`] when the upper 128 bits are zero (zero `as` casts).
#[inline]
pub(super) fn u256_to_u128(v: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    if (l2 | l3) == 0 {
        Some(u128::from(l0) | (u128::from(l1) << 64))
    } else {
        None
    }
}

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

/// Fast overflow-checked `u128` quote path for [`quote_exact_in_ppm`], returning `None`
/// when reserves/scaled intermediates exceed `u128::MAX` so the caller falls back identically
/// to exact `U256` arithmetic.
#[inline]
fn quote_exact_in_ppm_u128(
    reserve_in: U256,
    reserve_out: U256,
    amount_in: U256,
    fee_ppm: u32,
    fee_paid: U256,
) -> Option<Result<ConstantProductQuote, ProtocolError>> {
    let res_in_u128 = u256_to_u128(reserve_in)?;
    let res_out_u128 = u256_to_u128(reserve_out)?;
    let amt_in_u128 = u256_to_u128(amount_in)?;

    let (num_lhs, denom_u128) = if fee_ppm == 0 {
        (amt_in_u128, res_in_u128.checked_add(amt_in_u128)?)
    } else {
        let fee_factor_u128 = u128::from(1_000_000u32.saturating_sub(fee_ppm));
        let amt_with_fee = amt_in_u128.checked_mul(fee_factor_u128)?;
        let res_in_scaled = res_in_u128.checked_mul(PPM_DENOM_U128)?;
        let denom = res_in_scaled.checked_add(amt_with_fee)?;
        (amt_with_fee, denom)
    };

    // Pure `u128` division when `num_lhs * res_out` fits in `u128`; otherwise reuse the
    // already-computed `(num_lhs, denom_u128)` directly in `mul_div_down` (which hits
    // `hpm-kernel`'s fast 256-by-128 path without recomputing scaled intermediates).
    let amount_out = if let Some(prod) = num_lhs.checked_mul(res_out_u128) {
        U256::from(prod / denom_u128)
    } else {
        match mul_div_down(U256::from(num_lhs), reserve_out, U256::from(denom_u128)) {
            Ok(out) => out,
            Err(err) => return Some(Err(err)),
        }
    };

    if amount_out >= reserve_out {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "constant-product swap cannot drain entire reserve",
        }));
    }
    let new_reserve_in = if let Some(sum) = res_in_u128.checked_add(amt_in_u128) {
        U256::from(sum)
    } else {
        let Some(sum) = reserve_in.checked_add(amount_in) else {
            return Some(Err(ProtocolError::Math(KernelMathError::Overflow)));
        };
        sum
    };
    let Some(new_reserve_out) = reserve_out.checked_sub(amount_out) else {
        return Some(Err(ProtocolError::Math(KernelMathError::Underflow)));
    };
    let _ = BPS_DENOM;
    Some(Ok(ConstantProductQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_reserve_in,
        new_reserve_out,
    }))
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

    let fee_paid = if fee_ppm == 0 {
        U256::ZERO
    } else if let Some(amt_u128) = u256_to_u128(amount_in)
        && let Some(prod) = amt_u128.checked_mul(u128::from(fee_ppm))
    {
        U256::from(prod.div_ceil(PPM_DENOM_U128))
    } else {
        mul_div_up(amount_in, U256::from(fee_ppm), PPM_DENOM)?
    };

    if let Some(fast_res) =
        quote_exact_in_ppm_u128(reserve_in, reserve_out, amount_in, fee_ppm, fee_paid)
    {
        return fast_res;
    }

    let fee_factor = U256::from(1_000_000u32.saturating_sub(fee_ppm));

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

/// Applies a signed Fraxswap TWAMM virtual-order reserve offset to a raw reserve before quoting.
///
/// Fails closed with [`ProtocolError::InsufficientLiquidity`] if a negative offset would reduce
/// the effective reserve to zero or below.
///
/// # Errors
///
/// Returns [`ProtocolError::InsufficientLiquidity`] or [`ProtocolError::Math`].
pub fn apply_twamm_virtual_offset(reserve: U256, offset: i128) -> Result<U256, ProtocolError> {
    if offset >= 0 {
        let add = U256::from(offset.unsigned_abs());
        reserve
            .checked_add(add)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        let sub = U256::from(offset.unsigned_abs());
        if sub >= reserve {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Fraxswap TWAMM virtual offset drains effective reserve",
            });
        }
        reserve
            .checked_sub(sub)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))
    }
}

/// Quotes an exact-input `UniV2` swap honoring directional asymmetric fees (`fee_ppm_01` /
/// `fee_ppm_10`, e.g., Camelot v2) and optional Fraxswap TWAMM virtual-order reserve pre-step.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], or [`ProtocolError::Math`].
#[expect(
    clippy::too_many_arguments,
    reason = "complete UniV2 flavor + asymmetric fee + TWAMM virtual offset swap parameters"
)]
pub fn quote_univ2_with_flavor(
    reserve0: U256,
    reserve1: U256,
    direction: SwapDirection,
    amount_in: U256,
    fee_ppm_01: u32,
    fee_ppm_10: u32,
    flavor: UniV2Flavor,
    twamm_offset0: i128,
    twamm_offset1: i128,
) -> Result<ConstantProductQuote, ProtocolError> {
    let (eff_r0, eff_r1) = match flavor {
        UniV2Flavor::FraxswapTwamm => (
            apply_twamm_virtual_offset(reserve0, twamm_offset0)?,
            apply_twamm_virtual_offset(reserve1, twamm_offset1)?,
        ),
        UniV2Flavor::Standard | UniV2Flavor::AsymmetricFee => (reserve0, reserve1),
    };
    let (res_in, res_out, fee_ppm) = match direction {
        SwapDirection::ZeroForOne => (eff_r0, eff_r1, fee_ppm_01),
        SwapDirection::OneForZero => (eff_r1, eff_r0, fee_ppm_10),
    };
    quote_exact_in_ppm(res_in, res_out, amount_in, fee_ppm)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use hpm_kernel::KernelMathError;

    use super::{ConstantProductQuote, quote_exact_in_ppm};
    use crate::error::ProtocolError;
    use crate::math::fixed::{PPM_DENOM, mul_div_down, mul_div_up};

    fn quote_exact_in_ppm_reference(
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
        Ok(ConstantProductQuote {
            amount_in,
            amount_out,
            fee_paid,
            new_reserve_in,
            new_reserve_out,
        })
    }

    fn verify_univ2_slice(
        fee: u32,
        r_in: U256,
        values: &[U256],
        amounts: &[U256],
        actual_err_buf: &mut String,
        expected_err_buf: &mut String,
    ) {
        use core::fmt::Write as _;

        for &r_out in values {
            for &amt in amounts {
                let actual = quote_exact_in_ppm(r_in, r_out, amt, fee);
                let expected = quote_exact_in_ppm_reference(r_in, r_out, amt, fee);
                match (actual, expected) {
                    (Ok(got), Ok(want)) => {
                        assert_eq!(
                            got, want,
                            "UniV2 parity mismatch for r_in={r_in}, r_out={r_out}, amt={amt}, fee={fee}"
                        );
                    }
                    (Err(got_err), Err(want_err)) => {
                        actual_err_buf.clear();
                        expected_err_buf.clear();
                        let _ = write!(actual_err_buf, "{got_err:?}");
                        let _ = write!(expected_err_buf, "{want_err:?}");
                        assert_eq!(
                            actual_err_buf, expected_err_buf,
                            "UniV2 parity mismatch for r_in={r_in}, r_out={r_out}, amt={amt}, fee={fee}"
                        );
                    }
                    (got, want) => {
                        assert_eq!(
                            got.is_ok(),
                            want.is_ok(),
                            "UniV2 parity mismatch for r_in={r_in}, r_out={r_out}, amt={amt}, fee={fee}: actual={got:?}, expected={want:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn univ2_fast_path_matches_u256_reference_across_boundaries() {
        let u112_max = (1u128 << 112) - 1;
        let u128_ppm_edge = u128::MAX / 1_000_000;
        let values = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(2u64),
            U256::from(999u64),
            U256::from(1_000_000u64),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(u64::MAX),
            U256::from(u128::from(u64::MAX) + 1),
            U256::from(100_000_000_000_000_000_000_000_000u128),
            U256::from(u128_ppm_edge),
            U256::from(u128_ppm_edge + 1),
            U256::from(u112_max),
            U256::from(u128::MAX - 1),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::from(1u64),
            U256::MAX / U256::from(2u64),
            U256::MAX - U256::from(1u64),
            U256::MAX,
        ];
        let fees = [0u32, 1, 100, 3_000, 10_000, 999_999, 1_000_000];
        let amounts = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(1_000_001u64),
            U256::from(10_000_000_000_000_000_000u128),
            U256::from(u128_ppm_edge),
            U256::from(u112_max),
            U256::from(u128::MAX),
            U256::MAX / U256::from(4u64),
        ];

        let total_jobs = fees.len().saturating_mul(values.len());
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(8)
            .min(total_jobs.max(1));
        let next_job = std::sync::atomic::AtomicUsize::new(0);
        let run_worker = || {
            let mut actual_err_buf = String::with_capacity(128);
            let mut expected_err_buf = String::with_capacity(128);
            loop {
                let job = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if job >= total_jobs {
                    break;
                }
                let fee_idx = job / values.len();
                let r_in_idx = job % values.len();
                if let (Some(&fee), Some(&r_in)) = (fees.get(fee_idx), values.get(r_in_idx)) {
                    verify_univ2_slice(
                        fee,
                        r_in,
                        &values,
                        &amounts,
                        &mut actual_err_buf,
                        &mut expected_err_buf,
                    );
                }
            }
        };

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 1..workers {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            run_worker();
            for handle in handles {
                if let Err(payload) = handle.join() {
                    std::panic::resume_unwind(payload);
                }
            }
        });
    }
}

//! Exact `U256` Balancer v2 / v3 Weighted & Stable pool math (zero floats, strict directional
//! rounding matching Balancer `WeightedMath.calcOutGivenIn`).

use alloy_primitives::U256;
use hpm_kernel::{KernelMathError, mul_div_floor_u128};
use hpm_pool_state::BalancerFlavor;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::curve_ng::{MAX_STACK_COINS, compute_d_with_precision, compute_y_with_precision};
use crate::math::fixed::{
    WAD, WAD_U128, div_5pow18_u128, div_wad_down, div_wad_u128, div_wad_up, mul_div_down,
    mul_wad_down, mul_wad_up, pow_wad_up, u128_to_u256, u256_to_u128_opt, wide_mul_u128,
};
use crate::math::shifted_cp::quote_shifted_cp_wad_fee;

/// Balancer `MAX_IN_RATIO = 0.30 * 1e18` (single swap cannot exceed 30% of `balance_in`).
pub const MAX_IN_RATIO_WAD: U256 = U256::from_limbs([300_000_000_000_000_000u64, 0, 0, 0]);
/// Balancer `getAmplificationParameter()` canonical precision (`1_000`, distinct from Curve's `100`).
pub const BALANCER_AMP_PRECISION: u64 = 1_000;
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

    let b_in = if params.scale_in == WAD {
        params.balance_in
    } else {
        mul_wad_down(params.balance_in, params.scale_in)?
    };
    let b_out = if params.scale_out == WAD {
        params.balance_out
    } else {
        mul_wad_down(params.balance_out, params.scale_out)?
    };
    let dx_scaled = if params.scale_in == WAD {
        dx_net
    } else {
        mul_wad_down(dx_net, params.scale_in)?
    };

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
    let amount_out = if params.scale_out == WAD {
        out_scaled
    } else {
        div_wad_down(out_scaled, params.scale_out)?
    };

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

const COW_MAX_IN_RATIO: U256 = U256::from_limbs([500_000_000_000_000_000, 0, 0, 0]);
const COW_POW_PRECISION: U256 = U256::from_limbs([100_000_000, 0, 0, 0]);
const COW_POW_PRECISION_U128: u128 = 100_000_000;
const HALF_WAD_U128: u128 = 500_000_000_000_000_000;

// BPool's fixed-point operations round half up. The Vault kernels use directed rounding.
#[inline]
fn bpool_mul_div(a: U256, b: U256, denominator: U256) -> Result<U256, ProtocolError> {
    if let (Some(a_u), Some(b_u), Some(d_u)) = (
        u256_to_u128_opt(a),
        u256_to_u128_opt(b),
        u256_to_u128_opt(denominator),
    ) {
        if d_u == 0 {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        if let Some(num) = a_u.checked_mul(b_u).and_then(|p| p.checked_add(d_u >> 1)) {
            return Ok(u128_to_u256(num / d_u));
        }
        // Wide u128*u128 / u128 exact half-up: a*b = q*d + r with 0 <= r < d,
        // and r = (a*b - q*d) mod 2^128 since r < d < 2^128.
        if let Ok(q) = mul_div_floor_u128(a_u, b_u, d_u) {
            let rem = a_u.wrapping_mul(b_u).wrapping_sub(q.wrapping_mul(d_u));
            let half_ceil = d_u.wrapping_sub(d_u >> 1);
            if rem >= half_ceil {
                if let Some(inc) = q.checked_add(1) {
                    return Ok(u128_to_u256(inc));
                }
            } else {
                return Ok(u128_to_u256(q));
            }
        }
    }
    let numerator = a
        .checked_mul(b)
        .and_then(|product| product.checked_add(denominator >> 1))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    numerator
        .checked_div(denominator)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))
}

/// Exact half-up `floor((a * b + WAD/2) / WAD)` using zero-division `10^18 = 2^18 * 5^18`
/// fast path when `(a * b + WAD/2) >> 18 < 2^128` (covers balances up to ~89M tokens).
#[inline]
fn bpool_mul_div_wad(a: U256, b: U256) -> Result<U256, ProtocolError> {
    if let (Some(a_u), Some(b_u)) = (u256_to_u128_opt(a), u256_to_u128_opt(b)) {
        let (hi, lo) = wide_mul_u128(a_u, b_u);
        let (lo_adj, carry) = lo.overflowing_add(HALF_WAD_U128);
        let hi_adj = hi.wrapping_add(u128::from(carry));
        if (hi_adj >> 18) == 0 {
            let shifted = (lo_adj >> 18) | (hi_adj << 110);
            return Ok(u128_to_u256(div_5pow18_u128(shifted)));
        }
    }
    bpool_mul_div(a, b, WAD)
}

#[inline]
const fn bpool_mul_div_wad_u128(a: u128, b: u128) -> Option<u128> {
    let Some(prod) = a.checked_mul(b) else {
        return None;
    };
    let Some(num) = prod.checked_add(HALF_WAD_U128) else {
        return None;
    };
    Some(div_wad_u128(num))
}

#[inline]
const fn div_u64_small_step(q: u64, step: u64) -> u64 {
    match step {
        1 => q,
        2 => q >> 1,
        3 => q / 3,
        4 => q >> 2,
        5 => q / 5,
        6 => q / 6,
        7 => q / 7,
        8 => q >> 3,
        9 => q / 9,
        10 => q / 10,
        11 => q / 11,
        12 => q / 12,
        13 => q / 13,
        14 => q / 14,
        15 => q / 15,
        16 => q >> 4,
        _ => q / step,
    }
}

/// Checked `u128` fast path for the fractional binomial loop `(1 - x)^remainder` in [`bpool_pow`].
///
/// Returns `None` on any `u128` intermediate overflow so the caller falls back seamlessly to the
/// exact `U256` loop, or `Some(Err(Underflow))` if `sum - term` underflows identically to `U256`.
fn bpool_pow_fractional_u128(base: u128, remainder: u128) -> Option<Result<u128, ProtocolError>> {
    let x = WAD_U128.checked_sub(base)?;
    let mut term = WAD_U128;
    let mut sum = WAD_U128;
    let mut step: u64 = 1;
    let mut k = WAD_U128;
    while term >= COW_POW_PRECISION_U128 {
        let k_minus_wad = k.checked_sub(WAD_U128)?;
        let coefficient = remainder.abs_diff(k_minus_wad);
        let inner = bpool_mul_div_wad_u128(coefficient, x)?;
        let term_num = term.checked_mul(inner)?.checked_add(k >> 1)?;
        // Exact integer identity: floor(term_num / (step * WAD)) == floor(floor(term_num / WAD) / step).
        let q_wad = div_wad_u128(term_num);
        term = u64::try_from(q_wad).map_or_else(
            |_| q_wad / u128::from(step),
            |q64| u128::from(div_u64_small_step(q64, step)),
        );
        let Some(next_sum) = sum.checked_sub(term) else {
            return Some(Err(ProtocolError::Math(KernelMathError::Underflow)));
        };
        sum = next_sum;
        step = step.checked_add(1)?;
        k = k.checked_add(WAD_U128)?;
    }
    Some(Ok(sum))
}

fn bpool_pow_u128_fast(base: u128, exponent: u128) -> Option<Result<U256, ProtocolError>> {
    let mut whole = div_wad_u128(exponent);
    let remainder = exponent.wrapping_sub(whole.wrapping_mul(WAD_U128));
    let mut factor = base;
    let mut whole_pow = WAD_U128;
    while whole != 0 {
        if (whole & 1) != 0 {
            whole_pow = bpool_mul_div_wad_u128(whole_pow, factor)?;
        }
        whole >>= 1;
        if whole != 0 {
            factor = bpool_mul_div_wad_u128(factor, factor)?;
        }
    }
    if remainder == 0 || base == WAD_U128 {
        return Some(Ok(u128_to_u256(whole_pow)));
    }
    let sum = match bpool_pow_fractional_u128(base, remainder)? {
        Ok(s) => s,
        Err(err) => return Some(Err(err)),
    };
    let res = bpool_mul_div_wad_u128(whole_pow, sum)?;
    Some(Ok(u128_to_u256(res)))
}

fn bpool_pow(base: U256, exponent: U256) -> Result<U256, ProtocolError> {
    if let (Some(base_u), Some(exp_u)) = (u256_to_u128_opt(base), u256_to_u128_opt(exponent))
        && let Some(res) = bpool_pow_u128_fast(base_u, exp_u)
    {
        return res;
    }

    let mut whole = exponent / WAD;
    let remainder = exponent % WAD;
    let mut factor = base;
    let mut whole_pow = WAD;
    while !whole.is_zero() {
        if whole.bit(0) {
            whole_pow = bpool_mul_div_wad(whole_pow, factor)?;
        }
        whole >>= 1;
        if !whole.is_zero() {
            factor = bpool_mul_div_wad(factor, factor)?;
        }
    }
    if remainder.is_zero() || base == WAD {
        return Ok(whole_pow);
    }

    // Within MAX_IN_RATIO the base is in [2/3, 1]. For a fractional exponent every
    // nonconstant binomial term in (1 - x)^exponent is negative on this interval.
    let x = WAD - base;
    let mut term = WAD;
    let mut sum = WAD;
    let mut k = WAD;
    while term >= COW_POW_PRECISION {
        let coefficient = remainder.abs_diff(k - WAD);
        term = bpool_mul_div(term, bpool_mul_div_wad(coefficient, x)?, k)?;
        sum = sum
            .checked_sub(term)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        k += WAD;
    }
    bpool_mul_div_wad(whole_pow, sum)
}

pub(crate) fn quote_cow_bpool_exact_in(
    params: WeightedSwapParams,
    amount_in: U256,
) -> Result<BalancerSwapQuote, ProtocolError> {
    if params.balance_in.is_zero()
        || params.balance_out.is_zero()
        || params.weight_in.is_zero()
        || params.weight_out.is_zero()
        || U256::from(params.swap_fee_wad) >= WAD
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid CoW BPool balance, weight or swap fee",
        ));
    }
    // COW_MAX_IN_RATIO == WAD / 2, so floor((B * (WAD/2) + WAD/2) / WAD) == (B + 1) >> 1
    // whenever B fits in u128 (far below the U256 overflow threshold of ~2^196).
    let max_in = if let Some(b_u) = u256_to_u128_opt(params.balance_in)
        && let Some(b_plus_1) = b_u.checked_add(1)
    {
        u128_to_u256(b_plus_1 >> 1)
    } else {
        bpool_mul_div_wad(params.balance_in, COW_MAX_IN_RATIO)?
    };
    if amount_in > max_in {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "CoW BPool input exceeds MAX_IN_RATIO (half the input reserve)",
        });
    }

    let adjusted_in = bpool_mul_div_wad(amount_in, WAD - U256::from(params.swap_fee_wad))?;
    let denominator = params
        .balance_in
        .checked_add(adjusted_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let base = bpool_mul_div(params.balance_in, WAD, denominator)?;
    let exponent = bpool_mul_div(params.weight_in, WAD, params.weight_out)?;
    let amount_out = bpool_mul_div_wad(params.balance_out, WAD - bpool_pow(base, exponent)?)?;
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
        fee_paid: amount_in - adjusted_in,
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

/// Extended Balancer v2 / v3 / `CoW` AMM pool view supporting all [`BalancerFlavor`] variants
/// (`Weighted`, `Stable` with exact `amp_precision`, `StableSurge` dynamic surge fee, and
/// `ReClamm` virtual balances).
#[derive(Clone, Copy, Debug)]
pub struct BalancerExtendedView<'a> {
    /// Curve flavor discriminator.
    pub flavor: BalancerFlavor,
    /// Raw per-token pool balances.
    pub balances: &'a [U256],
    /// Normalized token weights (`1e18` WAD; used for `Weighted`).
    pub weights_wad: &'a [U256],
    /// Per-token scaling factors (`1e18` WAD).
    pub scaling_factors: &'a [U256],
    /// Static base swap fee percentage (`1e18` WAD).
    pub swap_fee_wad: u64,
    /// Amplification parameter `A * amp_precision` (for `Stable` / `StableSurge`).
    pub amplification: u64,
    /// Amplification precision divisor (`1_000` for Balancer `getAmplificationParameter()`, `1` for
    /// legacy unscaled rows).
    pub amp_precision: u64,
    /// Maximum surge fee (`1e18` WAD, for [`BalancerFlavor::StableSurge`]).
    pub max_surge_fee_wad: u64,
    /// Imbalance threshold triggering surge fee (`1e18` WAD, for [`BalancerFlavor::StableSurge`]).
    pub surge_threshold_wad: u64,
    /// Virtual token 0 balance (for [`BalancerFlavor::ReClamm`]).
    pub virtual_balance_0: U256,
    /// Virtual token 1 balance (for [`BalancerFlavor::ReClamm`]).
    pub virtual_balance_1: U256,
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
    let flavor = if view.amplification > 0 {
        BalancerFlavor::Stable
    } else {
        BalancerFlavor::Weighted
    };
    let ext = BalancerExtendedView {
        flavor,
        balances: view.balances,
        weights_wad: view.weights_wad,
        scaling_factors: view.scaling_factors,
        swap_fee_wad: view.swap_fee_wad,
        amplification: view.amplification,
        amp_precision: 1,
        max_surge_fee_wad: 0,
        surge_threshold_wad: 0,
        virtual_balance_0: U256::ZERO,
        virtual_balance_1: U256::ZERO,
    };
    quote_balancer_with_flavor(&ext, idx_in, idx_out, amount_in)
}

/// Quotes an exact-input Balancer v2/v3/`CoW` AMM swap honoring [`BalancerFlavor`] and exact
/// `amp_precision` (e.g. `1_000` for Balancer v2/v3 `getAmplificationParameter()` vs Curve's `100`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
#[expect(
    clippy::too_many_lines,
    reason = "dispatch across weighted, StableSwap, ReClamm and CoW BPool layouts"
)]
pub fn quote_balancer_with_flavor(
    view: &BalancerExtendedView<'_>,
    idx_in: usize,
    idx_out: usize,
    amount_in: U256,
) -> Result<BalancerSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if idx_in == idx_out {
        return Err(ProtocolError::InvalidParameters(
            "Balancer idx_in and idx_out must be distinct",
        ));
    }

    match view.flavor {
        BalancerFlavor::Weighted | BalancerFlavor::CowBPool => {
            let balance_in =
                view.balances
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
            let scale_in = view.scaling_factors.get(idx_in).copied().ok_or(
                ProtocolError::InvalidParameters("Balancer scale_in out of bounds"),
            )?;
            let scale_out = view.scaling_factors.get(idx_out).copied().ok_or(
                ProtocolError::InvalidParameters("Balancer scale_out out of bounds"),
            )?;
            let params = WeightedSwapParams {
                balance_in,
                weight_in,
                scale_in,
                balance_out,
                weight_out,
                scale_out,
                swap_fee_wad: view.swap_fee_wad,
            };
            if view.flavor == BalancerFlavor::CowBPool {
                quote_cow_bpool_exact_in(params, amount_in)
            } else {
                quote_weighted_exact_in(params, amount_in)
            }
        }
        BalancerFlavor::Stable => quote_balancer_stable_exact_in(
            view.balances,
            view.scaling_factors,
            view.amplification,
            view.amp_precision,
            view.swap_fee_wad,
            idx_in,
            idx_out,
            amount_in,
        ),
        BalancerFlavor::StableSurge => {
            // Prepare scaled balances `xp` and invariant `D` ONCE and reuse them across the
            // zero-fee gross preview, surge imbalance fee calculation, and fee-adjusted solve.
            let ctx = prepare_balancer_stable_context(
                view.balances,
                view.scaling_factors,
                view.amplification,
                view.amp_precision,
                (idx_in, idx_out),
            )?;
            let preview = quote_balancer_stable_with_context(&ctx, 0, amount_in)?;
            let eff_fee_wad = compute_stable_surge_fee_from_xp(
                &ctx.xp,
                (ctx.scale_in, ctx.scale_out),
                (idx_in, idx_out),
                (preview.new_balance_in, preview.new_balance_out),
                SurgeFeeConfig {
                    base_fee: view.swap_fee_wad,
                    max_surge_fee: view.max_surge_fee_wad,
                    surge_threshold: view.surge_threshold_wad,
                },
            )?;
            if eff_fee_wad == 0 {
                return Ok(preview);
            }
            quote_balancer_stable_with_context(&ctx, eff_fee_wad, amount_in)
        }
        BalancerFlavor::ReClamm => {
            if view.balances.len() != 2 || idx_in >= 2 || idx_out >= 2 {
                return Err(ProtocolError::InvalidParameters(
                    "Balancer ReClamm requires exactly 2 tokens",
                ));
            }
            let bal0 = view
                .balances
                .first()
                .copied()
                .ok_or(ProtocolError::InvalidParameters("ReClamm balance0 missing"))?;
            let bal1 = view
                .balances
                .get(1)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("ReClamm balance1 missing"))?;
            let (real_in, real_out, virt_in, virt_out) = if idx_in == 0 {
                (bal0, bal1, view.virtual_balance_0, view.virtual_balance_1)
            } else {
                (bal1, bal0, view.virtual_balance_1, view.virtual_balance_0)
            };
            let (amount_out, fee_paid, new_balance_in, new_balance_out) = quote_shifted_cp_wad_fee(
                real_in,
                real_out,
                virt_in,
                virt_out,
                amount_in,
                view.swap_fee_wad,
            )?;
            Ok(BalancerSwapQuote {
                amount_in,
                amount_out,
                fee_paid,
                new_balance_in,
                new_balance_out,
            })
        }
    }
}

/// Computes Balancer v3 `StableSurgeHook` dynamic fee in `1e18` WAD (`[base_fee, max_surge_fee]`).
///
/// Surge activates ONLY when `new_imbalance > surge_threshold_wad` AND `new_imbalance > old_imbalance`
/// (trade pushes the pool further off-peg past threshold).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`].
#[expect(
    clippy::too_many_arguments,
    reason = "pure Balancer v3 StableSurgeHook dynamic fee formula over pre/post balances"
)]
pub fn compute_stable_surge_fee_wad(
    balances: &[U256],
    scaling_factors: &[U256],
    idx_in: usize,
    idx_out: usize,
    post_bal_in: U256,
    post_bal_out: U256,
    base_fee_wad: u64,
    max_surge_fee_wad: u64,
    surge_threshold_wad: u64,
) -> Result<u64, ProtocolError> {
    if max_surge_fee_wad <= base_fee_wad {
        return Ok(base_fee_wad);
    }
    let threshold = U256::from(surge_threshold_wad);
    let max_fee = U256::from(max_surge_fee_wad);
    if max_fee >= WAD || threshold >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "StableSurge max_surge_fee_wad and surge_threshold_wad must be < 1e18",
        ));
    }

    let n = balances.len();
    if n < 2 || n != scaling_factors.len() {
        return Err(ProtocolError::InvalidParameters(
            "StableSurge requires >= 2 tokens with matching scaling_factors",
        ));
    }

    let mut pre_xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(n);
    let mut post_xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(n);
    for (i, (&b, &s)) in balances.iter().zip(scaling_factors.iter()).enumerate() {
        let pre = mul_wad_down(b, s)?;
        pre_xp.push(pre);
        let post = if i == idx_in {
            mul_wad_down(post_bal_in, s)?
        } else if i == idx_out {
            mul_wad_down(post_bal_out, s)?
        } else {
            pre
        };
        post_xp.push(post);
    }

    finalize_stable_surge_fee(
        &mut pre_xp,
        &mut post_xp,
        SurgeFeeConfig {
            base_fee: base_fee_wad,
            max_surge_fee: max_surge_fee_wad,
            surge_threshold: surge_threshold_wad,
        },
    )
}

#[derive(Clone, Copy, Debug)]
struct SurgeFeeConfig {
    base_fee: u64,
    max_surge_fee: u64,
    surge_threshold: u64,
}

fn compute_stable_surge_fee_from_xp(
    pre_xp_slice: &[U256],
    (scale_in, scale_out): (U256, U256),
    (idx_in, idx_out): (usize, usize),
    (post_bal_in, post_bal_out): (U256, U256),
    cfg: SurgeFeeConfig,
) -> Result<u64, ProtocolError> {
    if cfg.max_surge_fee <= cfg.base_fee {
        return Ok(cfg.base_fee);
    }
    let threshold = U256::from(cfg.surge_threshold);
    let max_fee = U256::from(cfg.max_surge_fee);
    if max_fee >= WAD || threshold >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "StableSurge max_surge_fee_wad and surge_threshold_wad must be < 1e18",
        ));
    }
    let mut pre_xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::from_slice(pre_xp_slice);
    let mut post_xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::from_slice(pre_xp_slice);
    if let Some(slot) = post_xp.get_mut(idx_in) {
        *slot = mul_wad_down(post_bal_in, scale_in)?;
    }
    if let Some(slot) = post_xp.get_mut(idx_out) {
        *slot = mul_wad_down(post_bal_out, scale_out)?;
    }
    finalize_stable_surge_fee(&mut pre_xp, &mut post_xp, cfg)
}

fn finalize_stable_surge_fee(
    pre_xp: &mut [U256],
    post_xp: &mut [U256],
    cfg: SurgeFeeConfig,
) -> Result<u64, ProtocolError> {
    let old_imb = stable_imbalance_wad(pre_xp)?;
    finalize_stable_surge_fee_with_old_imb(old_imb, post_xp, cfg)
}

fn finalize_stable_surge_fee_with_old_imb(
    old_imb: U256,
    post_xp: &mut [U256],
    cfg: SurgeFeeConfig,
) -> Result<u64, ProtocolError> {
    let threshold = U256::from(cfg.surge_threshold);
    let max_fee = U256::from(cfg.max_surge_fee);
    let new_imb = stable_imbalance_wad(post_xp)?;
    if new_imb <= threshold || new_imb <= old_imb {
        return Ok(cfg.base_fee);
    }

    // SurgeHookCommon divides down in WAD and then multiplies down.
    let excess = new_imb.saturating_sub(threshold);
    let span = WAD.saturating_sub(threshold);
    let delta_fee = U256::from(cfg.max_surge_fee.saturating_sub(cfg.base_fee));
    let boost = mul_wad_down(delta_fee, div_wad_down(excess, span)?)?;
    let eff = U256::from(cfg.base_fee)
        .checked_add(boost)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .min(max_fee);
    u64::try_from(eff).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

/// Prepared immutable Balancer `Stable` / `StableSurge` context caching scaled balances `xp`,
/// invariant `D`, and (for `StableSurge`) the pre-trade imbalance `old_imb`.
#[derive(Debug)]
pub(crate) struct PreparedBalancerStable {
    ctx: BalancerStableContext,
    flavor: BalancerFlavor,
    swap_fee_wad: u64,
    surge: Option<(SurgeFeeConfig, U256)>,
}

impl PreparedBalancerStable {
    pub(crate) fn prepare(
        view: &BalancerExtendedView<'_>,
        idx_in: usize,
        idx_out: usize,
    ) -> Result<Self, ProtocolError> {
        if idx_in == idx_out {
            return Err(ProtocolError::InvalidParameters(
                "Balancer idx_in and idx_out must be distinct",
            ));
        }
        let ctx = prepare_balancer_stable_context(
            view.balances,
            view.scaling_factors,
            view.amplification,
            view.amp_precision,
            (idx_in, idx_out),
        )?;
        let surge = if view.flavor == BalancerFlavor::StableSurge {
            let cfg = SurgeFeeConfig {
                base_fee: view.swap_fee_wad,
                max_surge_fee: view.max_surge_fee_wad,
                surge_threshold: view.surge_threshold_wad,
            };
            if cfg.max_surge_fee > cfg.base_fee {
                let threshold = U256::from(cfg.surge_threshold);
                let max_fee = U256::from(cfg.max_surge_fee);
                if max_fee >= WAD || threshold >= WAD {
                    return Err(ProtocolError::InvalidParameters(
                        "StableSurge max_surge_fee_wad and surge_threshold_wad must be < 1e18",
                    ));
                }
                let mut pre_xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::from_slice(&ctx.xp);
                let old_imb = stable_imbalance_wad(&mut pre_xp)?;
                Some((cfg, old_imb))
            } else {
                None
            }
        } else {
            if U256::from(view.swap_fee_wad) >= WAD {
                return Err(ProtocolError::InvalidParameters(
                    "Balancer Stable swap_fee_wad must be < 1e18",
                ));
            }
            None
        };
        Ok(Self {
            ctx,
            flavor: view.flavor,
            swap_fee_wad: view.swap_fee_wad,
            surge,
        })
    }

    pub(crate) fn quote(&self, amount_in: U256) -> Result<BalancerSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        match self.flavor {
            BalancerFlavor::Stable => {
                quote_balancer_stable_with_context(&self.ctx, self.swap_fee_wad, amount_in)
            }
            BalancerFlavor::StableSurge => {
                let preview = quote_balancer_stable_with_context(&self.ctx, 0, amount_in)?;
                let eff_fee_wad = if let Some((cfg, old_imb)) = self.surge {
                    let mut post_xp: SmallVec<[U256; MAX_STACK_COINS]> =
                        SmallVec::from_slice(&self.ctx.xp);
                    if let Some(slot) = post_xp.get_mut(self.ctx.idx_in) {
                        *slot = mul_wad_down(preview.new_balance_in, self.ctx.scale_in)?;
                    }
                    if let Some(slot) = post_xp.get_mut(self.ctx.idx_out) {
                        *slot = mul_wad_down(preview.new_balance_out, self.ctx.scale_out)?;
                    }
                    finalize_stable_surge_fee_with_old_imb(old_imb, &mut post_xp, cfg)?
                } else {
                    self.swap_fee_wad
                };
                if eff_fee_wad == 0 {
                    return Ok(preview);
                }
                quote_balancer_stable_with_context(&self.ctx, eff_fee_wad, amount_in)
            }
            _ => Err(ProtocolError::InvalidParameters(
                "PreparedBalancerStable supports only Stable and StableSurge",
            )),
        }
    }
}

/// Computes `sum(|xp_k - median|) / sum(xp)` in WAD.
fn stable_imbalance_wad(xp: &mut [U256]) -> Result<U256, ProtocolError> {
    xp.sort_unstable();
    let mid = xp.len() / 2;
    let mut median = xp.get(mid).copied().unwrap_or_default();
    if xp.len().is_multiple_of(2)
        && let Some(&lower) = xp.get(mid.saturating_sub(1))
    {
        median = lower + (median - lower) / U256::from(2);
    }
    let mut total = U256::ZERO;
    let mut diff_sum = U256::ZERO;
    for &x in xp.iter() {
        total = total
            .checked_add(x)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        diff_sum = diff_sum
            .checked_add(x.abs_diff(median))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    }
    if total.is_zero() {
        return Ok(U256::ZERO);
    }
    mul_div_down(diff_sum, WAD, total)
}

#[derive(Debug)]
struct BalancerStableContext {
    xp: SmallVec<[U256; MAX_STACK_COINS]>,
    bal_in: U256,
    bal_out: U256,
    scale_in: U256,
    scale_out: U256,
    xp_in: U256,
    xp_out: U256,
    idx_in: usize,
    idx_out: usize,
    amp: U256,
    amp_precision: u64,
    invariant_d: U256,
}

fn prepare_balancer_stable_context(
    balances: &[U256],
    scaling_factors: &[U256],
    amplification: u64,
    amp_precision: u64,
    (idx_in, idx_out): (usize, usize),
) -> Result<BalancerStableContext, ProtocolError> {
    let n = balances.len();
    if n < 2 || n != scaling_factors.len() || idx_in >= n || idx_out >= n {
        return Err(ProtocolError::InvalidParameters(
            "invalid Balancer Stable pool dimensions or token indices",
        ));
    }
    if amplification == 0 || amp_precision == 0 {
        return Err(ProtocolError::InvalidParameters(
            "Balancer Stable amplification and amp_precision must be > 0",
        ));
    }
    let bal_in = balances
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Balancer balance_in missing",
        ))?;
    let bal_out = balances
        .get(idx_out)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Balancer balance_out missing",
        ))?;
    let scale_in = scaling_factors
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Balancer scale_in missing",
        ))?;
    let scale_out =
        scaling_factors
            .get(idx_out)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "Balancer scale_out missing",
            ))?;
    if scale_in.is_zero() || scale_out.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Balancer scaling factors must be non-zero",
        ));
    }

    let mut xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(n);
    for (&b, &s) in balances.iter().zip(scaling_factors.iter()) {
        if s.is_zero() {
            return Err(ProtocolError::InvalidParameters(
                "Balancer scaling factor must be non-zero",
            ));
        }
        xp.push(mul_wad_down(b, s)?);
    }

    let xp_in = xp
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Balancer xp_in missing"))?;
    let xp_out = xp
        .get(idx_out)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Balancer xp_out missing"))?;
    let amp = U256::from(amplification);
    let invariant_d = compute_d_with_precision(&xp, amp, amp_precision)?;
    if invariant_d.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Balancer Stable invariant D == 0",
        });
    }

    Ok(BalancerStableContext {
        xp,
        bal_in,
        bal_out,
        scale_in,
        scale_out,
        xp_in,
        xp_out,
        idx_in,
        idx_out,
        amp,
        amp_precision,
        invariant_d,
    })
}

fn quote_balancer_stable_with_context(
    ctx: &BalancerStableContext,
    swap_fee_wad: u64,
    amount_in: U256,
) -> Result<BalancerSwapQuote, ProtocolError> {
    let fee_wad = U256::from(swap_fee_wad);
    if fee_wad >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "Balancer Stable swap_fee_wad must be < 1e18",
        ));
    }
    let fee_paid = mul_wad_up(amount_in, fee_wad)?;
    let dx_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    if dx_net.is_zero() {
        let new_balance_in = ctx
            .bal_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok(BalancerSwapQuote {
            amount_in,
            amount_out: U256::ZERO,
            fee_paid,
            new_balance_in,
            new_balance_out: ctx.bal_out,
        });
    }
    let dx_scaled = mul_wad_down(dx_net, ctx.scale_in)?;
    let x_new = ctx
        .xp_in
        .checked_add(dx_scaled)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let post_y = compute_y_with_precision(
        ctx.idx_in,
        ctx.idx_out,
        x_new,
        &ctx.xp,
        ctx.amp,
        ctx.invariant_d,
        ctx.amp_precision,
    )?;
    let out_scaled = ctx.xp_out.saturating_sub(post_y);
    let amount_out = div_wad_down(out_scaled, ctx.scale_out)?;

    if amount_out >= ctx.bal_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Balancer Stable swap cannot drain output reserve",
        });
    }

    let new_balance_in = ctx
        .bal_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_balance_out = ctx
        .bal_out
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

/// Exact Balancer v2/v3 `StableMath` honoring `amp_precision` (e.g. `1_000`) and WAD swap fees.
#[expect(
    clippy::too_many_arguments,
    reason = "Balancer StableMath exchange helper parameterized by amp_precision and WAD swap fee"
)]
fn quote_balancer_stable_exact_in(
    balances: &[U256],
    scaling_factors: &[U256],
    amplification: u64,
    amp_precision: u64,
    swap_fee_wad: u64,
    idx_in: usize,
    idx_out: usize,
    amount_in: U256,
) -> Result<BalancerSwapQuote, ProtocolError> {
    let n = balances.len();
    if n < 2 || n != scaling_factors.len() || idx_in >= n || idx_out >= n {
        return Err(ProtocolError::InvalidParameters(
            "invalid Balancer Stable pool dimensions or token indices",
        ));
    }
    if amplification == 0 || amp_precision == 0 {
        return Err(ProtocolError::InvalidParameters(
            "Balancer Stable amplification and amp_precision must be > 0",
        ));
    }
    let fee_wad = U256::from(swap_fee_wad);
    if fee_wad >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "Balancer Stable swap_fee_wad must be < 1e18",
        ));
    }

    let bal_in = balances
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Balancer balance_in missing",
        ))?;
    let bal_out = balances
        .get(idx_out)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Balancer balance_out missing",
        ))?;
    let scale_in = scaling_factors
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Balancer scale_in missing",
        ))?;
    let scale_out =
        scaling_factors
            .get(idx_out)
            .copied()
            .ok_or(ProtocolError::InvalidParameters(
                "Balancer scale_out missing",
            ))?;
    if scale_in.is_zero() || scale_out.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Balancer scaling factors must be non-zero",
        ));
    }

    // Balancer charges swap fee on input (rounded UP conservatively).
    let fee_paid = mul_wad_up(amount_in, fee_wad)?;
    let dx_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    if dx_net.is_zero() {
        let new_balance_in = bal_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok(BalancerSwapQuote {
            amount_in,
            amount_out: U256::ZERO,
            fee_paid,
            new_balance_in,
            new_balance_out: bal_out,
        });
    }

    let ctx = prepare_balancer_stable_context(
        balances,
        scaling_factors,
        amplification,
        amp_precision,
        (idx_in, idx_out),
    )?;
    quote_balancer_stable_with_context(&ctx, swap_fee_wad, amount_in)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_surge_measures_median_and_requires_worsening() {
        let mut balances = [400, 100, 100].map(U256::from);
        assert_eq!(
            stable_imbalance_wad(&mut balances).unwrap(),
            WAD / U256::from(2)
        );
        let mut even = [400, 100, 100, 200].map(U256::from);
        assert_eq!(
            stable_imbalance_wad(&mut even).unwrap(),
            WAD / U256::from(2)
        );

        let fee = 1_000_000_000_000_000;
        let max_fee = 10 * fee;
        let threshold = 550_000_000_000_000_000;
        let scales = [WAD; 3];
        assert_eq!(
            compute_stable_surge_fee_wad(
                &balances,
                &scales,
                2,
                0,
                U256::from(410),
                U256::from(90),
                fee,
                max_fee,
                threshold,
            )
            .unwrap(),
            fee
        );
        assert_eq!(
            compute_stable_surge_fee_wad(
                &balances,
                &scales,
                0,
                2,
                U256::from(101),
                U256::from(399),
                fee,
                max_fee,
                0,
            )
            .unwrap(),
            fee
        );
        assert!(
            compute_stable_surge_fee_wad(
                &balances,
                &scales,
                2,
                0,
                U256::from(480),
                U256::from(20),
                fee,
                max_fee,
                threshold,
            )
            .unwrap()
                > fee
        );
    }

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

#[cfg(test)]
mod bpool_tests {
    use super::*;

    #[test]
    fn composable_stable_quotes_with_only_its_swap_tokens() {
        let balances = [U256::from(1_000_000u32) * WAD; 2];
        let view = BalancerExtendedView {
            flavor: BalancerFlavor::Stable,
            balances: &balances,
            weights_wad: &[],
            scaling_factors: &[WAD; 2],
            swap_fee_wad: 10_000_000_000_000_000,
            amplification: 100_000,
            amp_precision: BALANCER_AMP_PRECISION,
            surge_threshold_wad: 0,
            max_surge_fee_wad: 0,
            virtual_balance_0: U256::ZERO,
            virtual_balance_1: U256::ZERO,
        };
        let input = U256::from(1_000u16) * WAD;
        let quote = quote_balancer_with_flavor(&view, 0, 1, input).unwrap();
        assert!(quote.amount_out > U256::from(989u16) * WAD);
        assert!(quote.amount_out < U256::from(990u16) * WAD);
        assert!(quote_balancer_with_flavor(&view, 0, 2, input).is_err());
    }

    #[test]
    fn cow_bpool_charges_its_fee_and_guards_gross_input_at_one_half() {
        let balances = [U256::from(1_000u16); 2];
        let factors = [WAD; 2];
        let view = BalancerExtendedView {
            flavor: BalancerFlavor::CowBPool,
            balances: &balances,
            weights_wad: &factors,
            scaling_factors: &factors,
            swap_fee_wad: 10_000_000_000_000_000,
            amplification: 0,
            amp_precision: BALANCER_AMP_PRECISION,
            surge_threshold_wad: 0,
            max_surge_fee_wad: 0,
            virtual_balance_0: U256::ZERO,
            virtual_balance_1: U256::ZERO,
        };
        let q = quote_balancer_with_flavor(&view, 0, 1, U256::from(500u16)).unwrap();
        assert_eq!(q.fee_paid, U256::from(5u8));
        assert_eq!(q.amount_out, U256::from(331u16));
        assert!(quote_balancer_with_flavor(&view, 0, 1, U256::from(501u16)).is_err());
        assert!(
            quote_balancer_with_flavor(
                &BalancerExtendedView {
                    flavor: BalancerFlavor::Weighted,
                    ..view
                },
                0,
                1,
                U256::from(500u16)
            )
            .is_err()
        );
    }

    #[test]
    fn stable_surge_context_reuse_matches_two_pass_reference_zero_wei() {
        let balances = [
            U256::from(1_500_000u64) * WAD,
            U256::from(1_000_000u64) * WAD,
            U256::from(1_000_000u64) * WAD,
        ];
        let scales = [WAD; 3];
        for (base_fee, max_surge, threshold, amount_in) in [
            (
                0u64,
                50_000_000_000_000_000u64,
                500_000_000_000_000_000u64,
                U256::from(1_000u64) * WAD,
            ),
            (
                1_000_000_000_000_000,
                100_000_000_000_000_000,
                50_000_000_000_000_000,
                U256::from(250_000u64) * WAD,
            ),
            (
                2_000_000_000_000_000,
                80_000_000_000_000_000,
                10_000_000_000_000_000,
                U256::from(500_000u64) * WAD,
            ),
        ] {
            let view = BalancerExtendedView {
                flavor: BalancerFlavor::StableSurge,
                balances: &balances,
                weights_wad: &[],
                scaling_factors: &scales,
                swap_fee_wad: base_fee,
                amplification: 200_000,
                amp_precision: BALANCER_AMP_PRECISION,
                max_surge_fee_wad: max_surge,
                surge_threshold_wad: threshold,
                virtual_balance_0: U256::ZERO,
                virtual_balance_1: U256::ZERO,
            };
            let fast = quote_balancer_with_flavor(&view, 0, 1, amount_in).unwrap();
            let preview = quote_balancer_stable_exact_in(
                &balances,
                &scales,
                200_000,
                BALANCER_AMP_PRECISION,
                0,
                0,
                1,
                amount_in,
            )
            .unwrap();
            let eff_fee = compute_stable_surge_fee_wad(
                &balances,
                &scales,
                0,
                1,
                preview.new_balance_in,
                preview.new_balance_out,
                base_fee,
                max_surge,
                threshold,
            )
            .unwrap();
            let reference = quote_balancer_stable_exact_in(
                &balances,
                &scales,
                200_000,
                BALANCER_AMP_PRECISION,
                eff_fee,
                0,
                1,
                amount_in,
            )
            .unwrap();
            assert_eq!(
                fast, reference,
                "StableSurge context reuse must match two-pass exactly"
            );
        }
    }

    #[test]
    fn weighted_75_25_unit_input_preserves_balancer_pow_up_error_allowance() {
        // Regression test (A-01): zero-fee 75/25 Balancer weighted pool with unit scaling,
        // balance_in = 10^18 - 1, balance_out = 10^18, amount_in = 1.
        // Exponent is 0.75 / 0.25 = 3.0, which does NOT skip `MAX_POW_RELATIVE_ERROR` in
        // Balancer FixedPoint.powUp; on-chain output MUST be 0 (never 1).
        let params = WeightedSwapParams {
            balance_in: WAD - U256::ONE,
            weight_in: U256::from(750_000_000_000_000_000u64),
            scale_in: WAD,
            balance_out: WAD,
            weight_out: U256::from(250_000_000_000_000_000u64),
            scale_out: WAD,
            swap_fee_wad: 0,
        };
        let quote = quote_weighted_exact_in(params, U256::ONE).unwrap();
        assert_eq!(
            quote.amount_out,
            U256::ZERO,
            "75/25 weighted pool must match Balancer on-chain powUp rounding (0, not 1)"
        );
        assert_eq!(quote.new_balance_in, WAD);
        assert_eq!(quote.new_balance_out, WAD);
    }

    // === Exact pre-optimization U256 references for 0-wei parity proofs ===

    fn res_key<T>(r: Result<T, ProtocolError>) -> Result<T, String> {
        r.map_err(|e| e.to_string())
    }

    fn ref_bpool_mul_div(a: U256, b: U256, denominator: U256) -> Result<U256, ProtocolError> {
        let numerator = a
            .checked_mul(b)
            .and_then(|product| product.checked_add(denominator >> 1))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        numerator
            .checked_div(denominator)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))
    }

    fn ref_bpool_pow(base: U256, exponent: U256) -> Result<U256, ProtocolError> {
        let mut whole = exponent / WAD;
        let remainder = exponent % WAD;
        let mut factor = base;
        let mut whole_pow = WAD;
        while !whole.is_zero() {
            if whole.bit(0) {
                whole_pow = ref_bpool_mul_div(whole_pow, factor, WAD)?;
            }
            whole >>= 1;
            if !whole.is_zero() {
                factor = ref_bpool_mul_div(factor, factor, WAD)?;
            }
        }
        if remainder.is_zero() || base == WAD {
            return Ok(whole_pow);
        }
        let x = WAD - base;
        let mut term = WAD;
        let mut sum = WAD;
        let mut k = WAD;
        while term >= COW_POW_PRECISION {
            let coefficient = remainder.abs_diff(k - WAD);
            term = ref_bpool_mul_div(term, ref_bpool_mul_div(coefficient, x, WAD)?, k)?;
            sum = sum
                .checked_sub(term)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            k += WAD;
        }
        ref_bpool_mul_div(whole_pow, sum, WAD)
    }

    fn ref_quote_cow_bpool_exact_in(
        params: WeightedSwapParams,
        amount_in: U256,
    ) -> Result<BalancerSwapQuote, ProtocolError> {
        if params.balance_in.is_zero()
            || params.balance_out.is_zero()
            || params.weight_in.is_zero()
            || params.weight_out.is_zero()
            || U256::from(params.swap_fee_wad) >= WAD
        {
            return Err(ProtocolError::InvalidParameters(
                "invalid CoW BPool balance, weight or swap fee",
            ));
        }
        let max_in = ref_bpool_mul_div(params.balance_in, COW_MAX_IN_RATIO, WAD)?;
        if amount_in > max_in {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "CoW BPool input exceeds MAX_IN_RATIO (half the input reserve)",
            });
        }
        let adjusted_in = ref_bpool_mul_div(amount_in, WAD - U256::from(params.swap_fee_wad), WAD)?;
        let denominator = params
            .balance_in
            .checked_add(adjusted_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let base = ref_bpool_mul_div(params.balance_in, WAD, denominator)?;
        let exponent = ref_bpool_mul_div(params.weight_in, WAD, params.weight_out)?;
        let amount_out = ref_bpool_mul_div(
            params.balance_out,
            WAD - ref_bpool_pow(base, exponent)?,
            WAD,
        )?;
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
            fee_paid: amount_in - adjusted_in,
            new_balance_in,
            new_balance_out,
        })
    }

    fn ref_quote_weighted_exact_in(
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

    #[test]
    fn bpool_pow_and_cow_swap_zero_wei_parity_boundaries_dense_and_fallbacks() {
        // Canonical weight ratios: 50/50, 60/40, 40/60, 80/20, 20/80, 98/2, 2/98
        let weight_pairs = [
            (500_000_000_000_000_000u64, 500_000_000_000_000_000u64),
            (600_000_000_000_000_000, 400_000_000_000_000_000),
            (400_000_000_000_000_000, 600_000_000_000_000_000),
            (800_000_000_000_000_000, 200_000_000_000_000_000),
            (200_000_000_000_000_000, 800_000_000_000_000_000),
            (980_000_000_000_000_000, 20_000_000_000_000_000),
            (20_000_000_000_000_000, 980_000_000_000_000_000),
        ];
        // Include balances triggering every fast-path and U256 fallback boundary:
        // small (< WAD), medium, > 89M*WAD (hi_adj>>18 != 0), > u128::MAX.
        let balances = [
            U256::from(1_000u64),
            WAD - U256::ONE,
            WAD,
            WAD + U256::ONE,
            U256::from(100_000u64) * WAD,
            U256::from(200_000_000u64) * WAD,
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::from(1_000u64),
        ];
        for (w_in, w_out) in weight_pairs {
            for bal in balances {
                let params = WeightedSwapParams {
                    balance_in: bal,
                    weight_in: U256::from(w_in),
                    scale_in: WAD,
                    balance_out: bal,
                    weight_out: U256::from(w_out),
                    scale_out: WAD,
                    swap_fee_wad: 3_000_000_000_000_000,
                };
                for amt in [
                    U256::ONE,
                    bal / U256::from(100u64),
                    bal / U256::from(4u64),
                    bal / U256::from(2u64),
                    bal / U256::from(2u64) + U256::ONE,
                ] {
                    if amt.is_zero() {
                        continue;
                    }
                    assert_eq!(
                        res_key(quote_cow_bpool_exact_in(params, amt)),
                        res_key(ref_quote_cow_bpool_exact_in(params, amt)),
                        "CoW BPool 0-wei mismatch for weights=({w_in},{w_out}), bal={bal}, amt={amt}"
                    );
                }
            }
        }

        // Dense grid for bpool_pow across [2/3*WAD, WAD] x [0, 49.99*WAD], plus boundary & fallback.
        let bases = [
            U256::from(666_666_666_666_666_667u64),
            U256::from(700_000_000_000_000_000u64),
            U256::from(800_000_000_000_000_000u64),
            U256::from(900_000_000_000_000_000u64),
            U256::from(999_000_000_000_000_000u64),
            WAD - U256::ONE,
            WAD,
        ];
        let exps = [
            U256::ZERO,
            U256::ONE,
            U256::from(20_408_163_265_306_122u64),  // 2/98
            U256::from(250_000_000_000_000_000u64), // 20/80
            U256::from(666_666_666_666_666_667u64), // 40/60
            WAD - U256::ONE,
            WAD,
            WAD + U256::ONE,
            U256::from(1_500_000_000_000_000_000u64), // 60/40
            U256::from(4u64) * WAD,                   // 80/20
            U256::from(49u64) * WAD + U256::from(999_999_999_999_999_999u64),
        ];
        for base in bases {
            for exp in exps {
                assert_eq!(
                    res_key(bpool_pow(base, exp)),
                    res_key(ref_bpool_pow(base, exp)),
                    "bpool_pow mismatch for base={base}, exp={exp}"
                );
            }
        }
        assert_bpool_pow_u256_fallbacks();
    }

    fn assert_bpool_pow_u256_fallbacks() {
        // Exercise the exact `bpool_pow_fractional_u128` -> U256 fallback path (`coefficient * x >
        // u128::MAX` at step 345, 1,118 U256 iterations vs 1,996,482 iterations for `base = 1`,
        // which does not underflow), plus tiny-base `base = 1` and `exponent > u128::MAX`
        // fractional fallback parity.
        let fallback_base = U256::from(10_000_000_000_000_000u64); // 0.01 * WAD
        let half_wad = U256::from(500_000_000_000_000_000u64);
        assert!(
            bpool_pow_fractional_u128(10_000_000_000_000_000u128, 500_000_000_000_000_000u128)
                .is_none(),
            "0.01 * WAD with 0.5 exponent must exercise the u128 -> U256 fractional fallback"
        );
        assert_eq!(
            res_key(bpool_pow(fallback_base, half_wad)),
            res_key(ref_bpool_pow(fallback_base, half_wad)),
            "bpool_pow u128 -> U256 fractional fallback must match reference"
        );
        assert_eq!(
            res_key(bpool_pow(U256::ONE, WAD - U256::ONE)),
            res_key(ref_bpool_pow(U256::ONE, WAD - U256::ONE)),
            "bpool_pow tiny-base fractional boundary must match reference"
        );
        // Overflow fallback when exponent > u128::MAX (both integer and fractional exponents).
        let huge_exp = (U256::from(u128::MAX) + U256::ONE) * WAD;
        assert_eq!(
            res_key(bpool_pow(WAD, huge_exp)),
            res_key(ref_bpool_pow(WAD, huge_exp)),
            "bpool_pow huge exponent fallback mismatch"
        );
        let huge_exp_frac = huge_exp + half_wad;
        assert_eq!(
            res_key(bpool_pow(
                U256::from(666_666_666_666_666_667u64),
                huge_exp_frac
            )),
            res_key(ref_bpool_pow(
                U256::from(666_666_666_666_666_667u64),
                huge_exp_frac
            )),
            "bpool_pow huge fractional exponent U256 fallback mismatch"
        );
    }

    #[test]
    fn balancer_weighted_zero_wei_parity_canonical_weights_and_mixed_scales() {
        let weight_pairs = [
            (500_000_000_000_000_000u64, 500_000_000_000_000_000u64),
            (600_000_000_000_000_000, 400_000_000_000_000_000),
            (400_000_000_000_000_000, 600_000_000_000_000_000),
            (800_000_000_000_000_000, 200_000_000_000_000_000),
            (200_000_000_000_000_000, 800_000_000_000_000_000),
            (980_000_000_000_000_000, 20_000_000_000_000_000),
            (20_000_000_000_000_000, 980_000_000_000_000_000),
        ];
        let usdc_scale = U256::from(1_000_000_000_000u64) * WAD; // 10^30 (6-dec token)
        let wbtc_scale = U256::from(10_000_000_000u64) * WAD; // 10^28 (8-dec token)
        let scale_pairs = [(WAD, WAD), (usdc_scale, WAD), (WAD, wbtc_scale)];
        for (w_in, w_out) in weight_pairs {
            for (s_in, s_out) in scale_pairs {
                let bal_in = if s_in == WAD {
                    U256::from(500_000u64) * WAD
                } else {
                    U256::from(500_000_000_000u64)
                };
                let bal_out = if s_out == WAD {
                    U256::from(500_000u64) * WAD
                } else {
                    U256::from(50_000_000_000u64)
                };
                let params = WeightedSwapParams {
                    balance_in: bal_in,
                    weight_in: U256::from(w_in),
                    scale_in: s_in,
                    balance_out: bal_out,
                    weight_out: U256::from(w_out),
                    scale_out: s_out,
                    swap_fee_wad: 3_000_000_000_000_000,
                };
                for amt in [
                    U256::ONE,
                    bal_in / U256::from(1_000u64),
                    bal_in / U256::from(10u64),
                    bal_in / U256::from(4u64),
                    bal_in / U256::from(3u64), // exceeds MAX_IN_RATIO (30%)
                ] {
                    assert_eq!(
                        res_key(quote_weighted_exact_in(params, amt)),
                        res_key(ref_quote_weighted_exact_in(params, amt)),
                        "Balancer weighted 0-wei mismatch for weights=({w_in},{w_out}), amt={amt}"
                    );
                }
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        #[test]
        fn proptest_bpool_pow_zero_wei_parity(
            base in 666_666_666_666_666_667u128..=WAD_U128,
            exponent in 0u128..=(50u128 * WAD_U128),
        ) {
            let b = U256::from(base);
            let e = U256::from(exponent);
            proptest::prop_assert_eq!(
                res_key(bpool_pow(b, e)),
                res_key(ref_bpool_pow(b, e)),
                "proptest bpool_pow mismatch for base={}, exp={}",
                base,
                exponent
            );
        }

        #[test]
        fn proptest_cow_bpool_swap_zero_wei_parity(
            bal_in_units in 100u64..1_000_000_000u64,
            bal_out_units in 100u64..1_000_000_000u64,
            w_in_pct in 2u64..=98u64,
            fee_bps in 0u64..=500u64,
            trade_bps in 1u64..=4_999u64,
        ) {
            let bal_in = U256::from(bal_in_units) * WAD;
            let bal_out = U256::from(bal_out_units) * WAD;
            let w_in = U256::from(w_in_pct) * U256::from(10_000_000_000_000_000u64);
            let w_out = U256::from(100 - w_in_pct) * U256::from(10_000_000_000_000_000u64);
            let amt = (bal_in * U256::from(trade_bps)) / U256::from(10_000u64);
            let params = WeightedSwapParams {
                balance_in: bal_in,
                weight_in: w_in,
                scale_in: WAD,
                balance_out: bal_out,
                weight_out: w_out,
                scale_out: WAD,
                swap_fee_wad: fee_bps * 100_000_000_000_000,
            };
            proptest::prop_assert_eq!(
                res_key(quote_cow_bpool_exact_in(params, amt)),
                res_key(ref_quote_cow_bpool_exact_in(params, amt)),
                "proptest CoW BPool mismatch"
            );
        }

        #[test]
        fn proptest_balancer_weighted_swap_zero_wei_parity(
            bal_in_units in 100u64..10_000_000u64,
            bal_out_units in 100u64..10_000_000u64,
            w_in_pct in 2u64..=98u64,
            fee_bps in 0u64..=500u64,
            trade_bps in 1u64..=2_999u64,
            mixed_scale in 0u8..3u8,
        ) {
            let (scale_in, scale_out) = match mixed_scale {
                0 => (WAD, WAD),
                1 => (U256::from(1_000_000_000_000u64) * WAD, WAD),
                _ => (WAD, U256::from(10_000_000_000u64) * WAD),
            };
            let bal_in = if scale_in == WAD {
                U256::from(bal_in_units) * WAD
            } else {
                U256::from(bal_in_units) * U256::from(1_000_000u64)
            };
            let bal_out = if scale_out == WAD {
                U256::from(bal_out_units) * WAD
            } else {
                U256::from(bal_out_units) * U256::from(100_000_000u64)
            };
            let w_in = U256::from(w_in_pct) * U256::from(10_000_000_000_000_000u64);
            let w_out = U256::from(100 - w_in_pct) * U256::from(10_000_000_000_000_000u64);
            let amt = (bal_in * U256::from(trade_bps)) / U256::from(10_000u64);
            let params = WeightedSwapParams {
                balance_in: bal_in,
                weight_in: w_in,
                scale_in,
                balance_out: bal_out,
                weight_out: w_out,
                scale_out,
                swap_fee_wad: fee_bps * 100_000_000_000_000,
            };
            proptest::prop_assert_eq!(
                res_key(quote_weighted_exact_in(params, amt)),
                res_key(ref_quote_weighted_exact_in(params, amt)),
                "proptest Balancer weighted mismatch"
            );
        }
    }
}

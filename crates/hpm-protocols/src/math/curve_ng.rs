//! Exact Vyper-parity Curve StableSwap-NG integer Newton solver (`get_D`, `get_y`, ramped `A`,
//! dynamic off-peg fee, and directional floor rounding).
//!
//! Enforces the Vyper 255-iteration convergence limit: non-convergence returns
//! [`ProtocolError::CurveNoConvergence`] cleanly instead of looping or panicking.

use alloy_primitives::U256;
use hpm_kernel::KernelMathError;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::fixed::{WAD, mul_div_down, mul_div_up};

/// Curve StableSwap-NG `A_PRECISION` scaling factor (`100`).
pub const A_PRECISION: u64 = 100;
/// Curve StableSwap-NG `FEE_DENOMINATOR` (`1e10`).
pub const FEE_DENOM: U256 = U256::from_limbs([10_000_000_000u64, 0, 0, 0]);
/// Maximum Newton-Raphson iterations matching Vyper `StableSwapNG`.
pub const MAX_NEWTON_ITERS: u16 = 255;
/// Estimated execution gas for a Curve StableSwap-NG `exchange` call.
pub const CURVE_NG_SWAP_GAS: u64 = 165_000;
/// Maximum coins stack-allocated per Curve pool without heap allocation.
pub const MAX_STACK_COINS: usize = 8;

/// Borrowed Curve StableSwap-NG pool parameters matching `hpm_pool_state::CurveNgSoA`.
#[derive(Clone, Copy, Debug)]
pub struct CurveNgPoolView<'a> {
    /// Raw per-coin token balances.
    pub balances: &'a [U256],
    /// Per-coin rate multipliers scaled by `1e18` (`WAD`).
    pub stored_rates: &'a [U256],
    /// Initial amplification parameter (`A * A_PRECISION`).
    pub initial_a: u64,
    /// Future ramped amplification parameter (`A * A_PRECISION`).
    pub future_a: u64,
    /// Ramp start timestamp.
    pub initial_a_time: u64,
    /// Ramp end timestamp.
    pub future_a_time: u64,
    /// Base swap fee (`1e10` scale).
    pub fee: u64,
    /// Dynamic off-peg fee multiplier (`1e10` scale; `<= 1e10` disables off-peg boost).
    pub offpeg_fee_multiplier: u64,
    /// Admin fee fraction of swap fee (`1e10` scale).
    pub admin_fee: u64,
    /// Current snapshot block timestamp in seconds.
    pub now_timestamp: u64,
}

/// Exact Curve StableSwap-NG exchange quote and post-swap balance deltas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurveNgSwapQuote {
    /// Exact input amount consumed in coin `i`.
    pub amount_in: U256,
    /// Exact net output amount received in coin `j` (strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee charged in coin `j` units.
    pub fee_paid: U256,
    /// Admin fee portion deducted from pool balance `j`.
    pub admin_fee_paid: U256,
    /// Updated pool balance for coin `i`.
    pub new_balance_in: U256,
    /// Updated pool balance for coin `j`.
    pub new_balance_out: U256,
}

/// Computes the linearly ramped amplification parameter `A * A_PRECISION` at `now_timestamp`
/// matching Vyper `StableSwapNG._A()`.
#[must_use]
pub fn ramped_a(
    initial_a: u64,
    future_a: u64,
    initial_a_time: u64,
    future_a_time: u64,
    now_timestamp: u64,
) -> U256 {
    if now_timestamp >= future_a_time || future_a_time <= initial_a_time {
        return U256::from(future_a);
    }
    if now_timestamp <= initial_a_time {
        return U256::from(initial_a);
    }
    let elapsed = U256::from(now_timestamp.saturating_sub(initial_a_time));
    let duration = U256::from(future_a_time.saturating_sub(initial_a_time));
    let a0 = U256::from(initial_a);
    let a1 = U256::from(future_a);
    if a1 > a0 {
        let diff = a1.saturating_sub(a0);
        let delta = mul_div_down(diff, elapsed, duration).unwrap_or(U256::ZERO);
        a0.saturating_add(delta)
    } else {
        let diff = a0.saturating_sub(a1);
        let delta = mul_div_down(diff, elapsed, duration).unwrap_or(U256::ZERO);
        a0.saturating_sub(delta)
    }
}

/// Computes the Curve StableSwap-NG dynamic off-peg swap fee (`1e10` scale) matching Vyper
/// `_dynamic_fee(xpi, xpj, fee, offpeg_fee_multiplier)`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `base_fee >= FEE_DENOM` or
/// [`ProtocolError::Math`] on arithmetic overflow.
pub fn dynamic_fee(
    xpi: U256,
    xpj: U256,
    base_fee: u64,
    offpeg_fee_multiplier: u64,
) -> Result<U256, ProtocolError> {
    let fee_u = U256::from(base_fee);
    if fee_u >= FEE_DENOM {
        return Err(ProtocolError::InvalidParameters(
            "Curve base_fee must be < FEE_DENOM",
        ));
    }
    let mult = U256::from(offpeg_fee_multiplier);
    if mult <= FEE_DENOM {
        return Ok(fee_u);
    }
    let xps2 = xpi
        .checked_add(xpj)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if xps2.is_zero() {
        return Ok(fee_u);
    }
    // xps2 = (xpi + xpj)^2; prod = 4 * xpi * xpj.
    // To stay overflow-safe for large 18-dec balances, compute ratio = (4 * xpi * xpj) / (xpi + xpj)^2
    // via two checked mul_divs in WAD precision!
    let four = U256::from(4u64);
    let step1 = mul_div_down(four.saturating_mul(xpi), WAD, xps2)?;
    let balance_ratio_wad = mul_div_down(step1, xpj, xps2)?;
    let mult_minus_one = mult.saturating_sub(FEE_DENOM);
    let denom_boost = mul_div_down(mult_minus_one, balance_ratio_wad, WAD)?;
    let denom = FEE_DENOM
        .checked_add(denom_boost)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    // Dynamic fee = (mult * base_fee) / (FEE_DENOM + (mult - FEE_DENOM) * 4*xpi*xpj/(xpi+xpj)^2)
    // Round UP so fee is conservative.
    let dyn_fee = mul_div_up(mult, fee_u, denom)?;
    Ok(dyn_fee.max(fee_u).min(FEE_DENOM))
}

/// Computes the Curve `StableSwap` invariant `D` via Newton-Raphson iteration (max 255 iterations),
/// matching Vyper `StableSwapNG.get_D(xp, amp)`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_d(xp: &[U256], amp_precise: U256) -> Result<U256, ProtocolError> {
    let n_usize = xp.len();
    if n_usize < 2 {
        return Err(ProtocolError::InvalidParameters(
            "Curve pool requires at least 2 coins",
        ));
    }
    let n = U256::from(
        u64::try_from(n_usize).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
    );
    let ann = amp_precise
        .checked_mul(n)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let a_prec = U256::from(A_PRECISION);
    if amp_precise.is_zero() || ann < a_prec {
        return Err(ProtocolError::InvalidParameters(
            "Curve amplification A must be non-zero with Ann >= A_PRECISION",
        ));
    }

    let mut sum = U256::ZERO;
    for &x in xp {
        if x.is_zero() {
            return Ok(U256::ZERO);
        }
        sum = sum
            .checked_add(x)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    }
    if sum.is_zero() {
        return Ok(U256::ZERO);
    }

    let one = U256::from(1u64);
    let ann_minus = ann
        .checked_sub(a_prec)
        .ok_or(ProtocolError::InvalidParameters(
            "Curve Ann must be >= A_PRECISION",
        ))?;

    let mut d = sum;
    for _ in 0..MAX_NEWTON_ITERS {
        let mut d_p = d;
        for &x in xp {
            let denom = x
                .checked_mul(n)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            d_p = mul_div_down(d_p, d, denom)?;
        }
        let d_prev = d;
        // D = (Ann * S / A_PRECISION + D_P * N) * D / ((Ann - A_PRECISION) * D / A_PRECISION + (N + 1) * D_P)
        let term_s = mul_div_down(ann, sum, a_prec)?;
        let term_dp_n = d_p
            .checked_mul(n)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let numerator_factor = term_s
            .checked_add(term_dp_n)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        let denom_a = mul_div_down(ann_minus, d, a_prec)?;
        let n_plus_one = n
            .checked_add(one)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom_b = n_plus_one
            .checked_mul(d_p)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom = denom_a
            .checked_add(denom_b)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        d = mul_div_down(numerator_factor, d, denom)?;

        let diff = if d >= d_prev {
            d.saturating_sub(d_prev)
        } else {
            d_prev.saturating_sub(d)
        };
        if diff <= one {
            return Ok(d);
        }
    }

    Err(ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    })
}

/// Computes post-swap normalized balance `y` of coin `j` when coin `i` has normalized balance `x`,
/// matching Vyper `StableSwapNG.get_y(i, j, x, xp, amp, D)`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_y(
    coin_in_idx: usize,
    coin_out_idx: usize,
    x_new_scaled: U256,
    xp: &[U256],
    amp_precise: U256,
    invariant_d: U256,
) -> Result<U256, ProtocolError> {
    let n_usize = xp.len();
    if n_usize < 2
        || coin_in_idx == coin_out_idx
        || coin_in_idx >= n_usize
        || coin_out_idx >= n_usize
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Curve coin indices (i, j)",
        ));
    }
    let coin_count = U256::from(
        u64::try_from(n_usize).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
    );
    let ann = amp_precise
        .checked_mul(coin_count)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if ann.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Curve amplification A must be non-zero",
        ));
    }
    let a_prec = U256::from(A_PRECISION);
    let one = U256::from(1u64);
    let two = U256::from(2u64);

    let mut coeff_c = invariant_d;
    let mut sum_other = U256::ZERO;
    for (idx, &bal) in xp.iter().enumerate() {
        if idx == coin_out_idx {
            continue;
        }
        let x_k = if idx == coin_in_idx {
            x_new_scaled
        } else {
            bal
        };
        if x_k.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "zero coin balance in Curve get_y",
            });
        }
        sum_other = sum_other
            .checked_add(x_k)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom = x_k
            .checked_mul(coin_count)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        coeff_c = mul_div_up(coeff_c, invariant_d, denom)?;
    }
    coeff_c = mul_div_up(
        coeff_c,
        invariant_d
            .checked_mul(a_prec)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        ann.checked_mul(coin_count)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
    )?;
    let coeff_b = sum_other
        .checked_add(mul_div_down(invariant_d, a_prec, ann)?)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let mut bal_y = invariant_d;
    for _ in 0..MAX_NEWTON_ITERS {
        let y_prev = bal_y;
        // y = (y^2 + c) / (2 * y + b - D)
        let y_sq = bal_y
            .checked_mul(bal_y)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let num = y_sq
            .checked_add(coeff_c)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom = two
            .checked_mul(bal_y)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_add(coeff_b)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_sub(invariant_d)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        if denom.is_zero() {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        bal_y = num
            .checked_div(denom)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;

        let diff = if bal_y >= y_prev {
            bal_y.saturating_sub(y_prev)
        } else {
            y_prev.saturating_sub(bal_y)
        };
        if diff <= one {
            // Round UP conservatively by 1 wei matching Vyper's `dy = xp[j] - y - 1`.
            return bal_y
                .checked_add(one)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow));
        }
    }

    Err(ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    })
}

/// Quotes an exact-input Curve StableSwap-NG swap `coin[i] -> coin[j]`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
#[expect(
    clippy::too_many_lines,
    reason = "single sequential Vyper-parity Curve StableSwap-NG exchange quote and balance update"
)]
pub fn quote_curve_ng_exchange(
    pool: &CurveNgPoolView<'_>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
) -> Result<CurveNgSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if U256::from(pool.fee) >= FEE_DENOM || U256::from(pool.admin_fee) >= FEE_DENOM {
        return Err(ProtocolError::InvalidParameters(
            "Curve fee and admin_fee must be < FEE_DENOM",
        ));
    }
    let coin_count = pool.balances.len();
    if coin_count < 2
        || coin_count != pool.stored_rates.len()
        || coin_in_idx == coin_out_idx
        || coin_in_idx >= coin_count
        || coin_out_idx >= coin_count
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Curve StableSwap-NG pool dimensions or coin indices",
        ));
    }

    let mut xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(coin_count);
    for (bal, rate) in pool.balances.iter().zip(pool.stored_rates.iter()) {
        if rate.is_zero() {
            return Err(ProtocolError::InvalidParameters(
                "Curve stored_rate must be non-zero",
            ));
        }
        xp.push(mul_div_down(*bal, *rate, WAD)?);
    }

    let rate_in = pool
        .stored_rates
        .get(coin_in_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing stored_rate i"))?;
    let rate_out = pool
        .stored_rates
        .get(coin_out_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing stored_rate j"))?;
    let bal_in = pool
        .balances
        .get(coin_in_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing balance i"))?;
    let bal_out = pool
        .balances
        .get(coin_out_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing balance j"))?;
    let xp_in = xp
        .get(coin_in_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing xp i"))?;
    let xp_out = xp
        .get(coin_out_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing xp j"))?;

    let in_scaled = mul_div_down(amount_in, rate_in, WAD)?;
    let x_new = xp_in
        .checked_add(in_scaled)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let amp = ramped_a(
        pool.initial_a,
        pool.future_a,
        pool.initial_a_time,
        pool.future_a_time,
        pool.now_timestamp,
    );
    let invariant_d = compute_d(&xp, amp)?;
    if invariant_d.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Curve pool invariant D == 0",
        });
    }
    let post_y = compute_y(coin_in_idx, coin_out_idx, x_new, &xp, amp, invariant_d)?;
    let out_scaled = xp_out.saturating_sub(post_y);

    // Evaluate dynamic fee at mid-state matching Vyper StableSwapNG.
    let mid_in = xp_in
        .checked_add(x_new)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        >> 1;
    let mid_out = xp_out
        .checked_add(post_y)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        >> 1;
    let eff_fee = dynamic_fee(mid_in, mid_out, pool.fee, pool.offpeg_fee_multiplier)?;

    // Fee rounds UP; output after fee rounds DOWN.
    let fee_out_scaled = mul_div_up(out_scaled, eff_fee, FEE_DENOM)?;
    let net_out_scaled = out_scaled.saturating_sub(fee_out_scaled);

    let amount_out = mul_div_down(net_out_scaled, WAD, rate_out)?;
    let fee_paid = mul_div_up(fee_out_scaled, WAD, rate_out)?;
    let admin_fee_paid = mul_div_down(fee_paid, U256::from(pool.admin_fee), FEE_DENOM)?;

    let total_out_from_pool = amount_out
        .checked_add(admin_fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if total_out_from_pool >= bal_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Curve swap cannot drain coin reserve",
        });
    }

    let new_balance_in = bal_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_balance_out = bal_out
        .checked_sub(total_out_from_pool)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok(CurveNgSwapQuote {
        amount_in,
        amount_out,
        fee_paid,
        admin_fee_paid,
        new_balance_in,
        new_balance_out,
    })
}

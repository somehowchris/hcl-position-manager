//! Exact Vyper-parity Curve StableSwap-NG integer Newton solver (`get_D`, `get_y`, ramped `A`,
//! dynamic off-peg fee, and directional floor rounding).
//!
//! Enforces the Vyper 255-iteration convergence limit: non-convergence returns
//! [`ProtocolError::CurveNoConvergence`] cleanly instead of looping or panicking.

use alloy_primitives::U256;
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::CurveStableFlavor;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::fixed::{WAD, mul_div_down, mul_div_up, mul_wad_down};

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
/// matching Vyper `StableSwapNG.get_D(xp, amp)` with `A_PRECISION = 100`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_d(xp: &[U256], amp_precise: U256) -> Result<U256, ProtocolError> {
    compute_d_with_precision(xp, amp_precise, A_PRECISION)
}

/// Computes the Curve / Balancer `StableSwap` invariant `D` with explicit `a_precision` divisor
/// (`1` for Curve v1 unscaled `A`, `100` for Curve StableSwap-NG, `1_000` for Balancer Stable).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_d_with_precision(
    xp: &[U256],
    amp_precise: U256,
    a_precision: u64,
) -> Result<U256, ProtocolError> {
    let n_usize = xp.len();
    if n_usize < 2 {
        return Err(ProtocolError::InvalidParameters(
            "Curve pool requires at least 2 coins",
        ));
    }
    if a_precision == 0 {
        return Err(ProtocolError::InvalidParameters(
            "StableSwap a_precision must be > 0",
        ));
    }
    let n = U256::from(
        u64::try_from(n_usize).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
    );
    let ann = amp_precise
        .checked_mul(n)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let a_prec = U256::from(a_precision);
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
    let n_plus_one = n
        .checked_add(one)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let term_s = if a_precision == 1 {
        ann.checked_mul(sum)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
    } else {
        mul_div_down(ann, sum, a_prec)?
    };
    let mut xp_n: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(n_usize);
    for &x in xp {
        xp_n.push(
            x.checked_mul(n)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        );
    }

    let mut d = sum;
    for _ in 0..MAX_NEWTON_ITERS {
        let mut d_p = d;
        for &denom in &xp_n {
            d_p = mul_div_down(d_p, d, denom)?;
        }
        let d_prev = d;
        // D = (Ann * S / a_prec + D_P * N) * D / ((Ann - a_prec) * D / a_prec + (N + 1) * D_P)
        let term_dp_n = d_p
            .checked_mul(n)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let numerator_factor = term_s
            .checked_add(term_dp_n)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        let denom_a = if a_precision == 1 {
            ann_minus
                .checked_mul(d)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        } else {
            mul_div_down(ann_minus, d, a_prec)?
        };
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
/// matching Vyper `StableSwapNG.get_y(i, j, x, xp, amp, D)` with `A_PRECISION = 100`.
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
    compute_y_with_precision(
        coin_in_idx,
        coin_out_idx,
        x_new_scaled,
        xp,
        amp_precise,
        invariant_d,
        A_PRECISION,
    )
}

/// Computes post-swap normalized balance `y` with explicit `a_precision` divisor (`1`, `100`, or `1_000`).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_y_with_precision(
    coin_in_idx: usize,
    coin_out_idx: usize,
    x_new_scaled: U256,
    xp: &[U256],
    amp_precise: U256,
    invariant_d: U256,
    a_precision: u64,
) -> Result<U256, ProtocolError> {
    let y = solve_curve_y(
        Some((coin_in_idx, x_new_scaled)),
        coin_out_idx,
        xp,
        amp_precise,
        invariant_d,
        a_precision,
        Rounding::Up,
    )?;
    y.checked_add(U256::ONE)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

fn solve_curve_y(
    input: Option<(usize, U256)>,
    coin_out_idx: usize,
    xp: &[U256],
    amp_precise: U256,
    invariant_d: U256,
    a_precision: u64,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let n_usize = xp.len();
    if n_usize < 2
        || input.is_some_and(|(i, _)| i >= n_usize || i == coin_out_idx)
        || coin_out_idx >= n_usize
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Curve coin indices (i, j)",
        ));
    }
    if a_precision == 0 {
        return Err(ProtocolError::InvalidParameters(
            "StableSwap a_precision must be > 0",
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
    let a_prec = U256::from(a_precision);
    let one = U256::from(1u64);
    let two = U256::from(2u64);

    let mul_div = match rounding {
        Rounding::Up => mul_div_up,
        Rounding::Down => mul_div_down,
    };
    let mut coeff_c = invariant_d;
    let mut sum_other = U256::ZERO;
    for (idx, &bal) in xp.iter().enumerate() {
        if idx == coin_out_idx {
            continue;
        }
        let x_k = input.filter(|&(i, _)| i == idx).map_or(bal, |(_, x)| x);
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
        coeff_c = mul_div(coeff_c, invariant_d, denom)?;
    }
    coeff_c = mul_div(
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
            return Ok(bal_y);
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
pub fn quote_curve_ng_exchange(
    pool: &CurveNgPoolView<'_>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
) -> Result<CurveNgSwapQuote, ProtocolError> {
    quote_curve_with_flavor(
        pool,
        CurveStableFlavor::StableNg,
        A_PRECISION,
        None,
        coin_in_idx,
        coin_out_idx,
        amount_in,
    )
}

/// Quotes an exact-input Curve `StableSwap` exchange parameterized by [`CurveStableFlavor`]:
/// - [`CurveStableFlavor::V1Plain`]: static fee (ignores `offpeg_fee_multiplier`), custom `a_precision` (`1` or `100`)
/// - [`CurveStableFlavor::StableNg`]: dynamic `offpeg_fee_multiplier`, `a_precision = 100`
/// - [`CurveStableFlavor::MetaPool`]: scales the trailing base-pool LP token rate by `base_virtual_price` when supplied
/// - [`CurveStableFlavor::LendingUnderlying`]: uses on-chain accrual `stored_rates` + `a_precision`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_curve_with_flavor(
    pool: &CurveNgPoolView<'_>,
    flavor: CurveStableFlavor,
    a_precision: u64,
    base_virtual_price: Option<U256>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
) -> Result<CurveNgSwapQuote, ProtocolError> {
    quote_curve_swap(
        pool,
        flavor,
        a_precision,
        base_virtual_price,
        (coin_in_idx, coin_out_idx),
        amount_in,
        Rounding::Up,
    )
}

/// Prepared immutable Curve `StableSwap` quote context caching normalized effective rates,
/// scaled balances `xp`, ramped amplification `A`, and solved invariant `D`.
#[derive(Debug)]
pub(crate) struct PreparedCurveSwap {
    flavor: CurveStableFlavor,
    a_precision: u64,
    fee: u64,
    offpeg_fee_multiplier: u64,
    admin_fee: u64,
    coin_in_idx: usize,
    coin_out_idx: usize,
    rate_in: U256,
    rate_out: U256,
    bal_in: U256,
    bal_out: U256,
    xp_in: U256,
    xp_out: U256,
    xp: SmallVec<[U256; MAX_STACK_COINS]>,
    amp: U256,
    invariant_d: U256,
    rounding: Rounding,
}

impl PreparedCurveSwap {
    /// Prepares a read-only Curve `StableSwap` context once against an immutable pool view.
    #[expect(
        clippy::too_many_lines,
        reason = "validates parameters, normalizes coin rates, and computes invariant D once"
    )]
    pub(crate) fn prepare(
        pool: &CurveNgPoolView<'_>,
        flavor: CurveStableFlavor,
        a_precision: u64,
        base_virtual_price: Option<U256>,
        (coin_in_idx, coin_out_idx): (usize, usize),
        rounding: Rounding,
    ) -> Result<Self, ProtocolError> {
        if a_precision == 0 {
            return Err(ProtocolError::InvalidParameters(
                "Curve a_precision must be > 0",
            ));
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

        let mut eff_rates: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(coin_count);
        for (idx, &rate) in pool.stored_rates.iter().enumerate() {
            if rate.is_zero() {
                return Err(ProtocolError::InvalidParameters(
                    "Curve stored_rate must be non-zero",
                ));
            }
            let adjusted = if flavor == CurveStableFlavor::MetaPool
                && idx + 1 == coin_count
                && let Some(vp) = base_virtual_price
                && !vp.is_zero()
            {
                mul_wad_down(rate, vp)?
            } else {
                rate
            };
            if adjusted.is_zero() {
                return Err(ProtocolError::InvalidParameters(
                    "Curve effective rate must be non-zero",
                ));
            }
            eff_rates.push(adjusted);
        }

        let mut xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(coin_count);
        for (bal, rate) in pool.balances.iter().zip(eff_rates.iter()) {
            xp.push(mul_div_down(*bal, *rate, WAD)?);
        }

        let rate_in = eff_rates
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing stored_rate i"))?;
        let rate_out = eff_rates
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

        let amp = ramped_a(
            pool.initial_a,
            pool.future_a,
            pool.initial_a_time,
            pool.future_a_time,
            pool.now_timestamp,
        );
        let invariant_d = compute_d_with_precision(&xp, amp, a_precision)?;
        if invariant_d.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve pool invariant D == 0",
            });
        }

        Ok(Self {
            flavor,
            a_precision,
            fee: pool.fee,
            offpeg_fee_multiplier: pool.offpeg_fee_multiplier,
            admin_fee: pool.admin_fee,
            coin_in_idx,
            coin_out_idx,
            rate_in,
            rate_out,
            bal_in,
            bal_out,
            xp_in,
            xp_out,
            xp,
            amp,
            invariant_d,
            rounding,
        })
    }

    /// Evaluates an exact Curve `StableSwap` quote reusing cached `xp`, `amp`, and invariant `D`.
    pub(crate) fn quote(&self, amount_in: U256) -> Result<CurveNgSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        let in_scaled = mul_div_down(amount_in, self.rate_in, WAD)?;
        let x_new = self
            .xp_in
            .checked_add(in_scaled)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        let y = solve_curve_y(
            Some((self.coin_in_idx, x_new)),
            self.coin_out_idx,
            &self.xp,
            self.amp,
            self.invariant_d,
            self.a_precision,
            self.rounding,
        )?;
        let post_y = curve_add(y, U256::ONE)?;
        let out_scaled = self.xp_out.saturating_sub(post_y);

        // V1 plain pools charge static fee; NG / Meta / Lending support offpeg_fee_multiplier.
        let eff_fee = match self.flavor {
            CurveStableFlavor::V1Plain => U256::from(self.fee),
            CurveStableFlavor::StableNg
            | CurveStableFlavor::MetaPool
            | CurveStableFlavor::LendingUnderlying => {
                let mid_in = self
                    .xp_in
                    .checked_add(x_new)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                    >> 1;
                let mid_out = self
                    .xp_out
                    .checked_add(post_y)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                    >> 1;
                match self.rounding {
                    Rounding::Up => {
                        dynamic_fee(mid_in, mid_out, self.fee, self.offpeg_fee_multiplier)?
                    }
                    Rounding::Down => curve_native_dynamic_fee(
                        mid_in,
                        curve_add(self.xp_out, y)? >> 1,
                        self.fee,
                        self.offpeg_fee_multiplier,
                    )?,
                }
            }
        };

        let scale_fee = match self.rounding {
            Rounding::Up => mul_div_up,
            Rounding::Down => mul_div_down,
        };
        let fee_out_scaled = scale_fee(out_scaled, eff_fee, FEE_DENOM)?;
        let net_out_scaled = out_scaled.saturating_sub(fee_out_scaled);

        let amount_out = mul_div_down(net_out_scaled, WAD, self.rate_out)?;
        let fee_paid = scale_fee(fee_out_scaled, WAD, self.rate_out)?;
        let admin_fee_paid = mul_div_down(fee_paid, U256::from(self.admin_fee), FEE_DENOM)?;

        let total_out_from_pool = amount_out
            .checked_add(admin_fee_paid)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if total_out_from_pool >= self.bal_out {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve swap cannot drain coin reserve",
            });
        }

        let new_balance_in = self
            .bal_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let new_balance_out = self
            .bal_out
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
}

fn quote_curve_swap(
    pool: &CurveNgPoolView<'_>,
    flavor: CurveStableFlavor,
    a_precision: u64,
    base_virtual_price: Option<U256>,
    indices: (usize, usize),
    amount_in: U256,
    rounding: Rounding,
) -> Result<CurveNgSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let prepared = PreparedCurveSwap::prepare(
        pool,
        flavor,
        a_precision,
        base_virtual_price,
        indices,
        rounding,
    )?;
    prepared.quote(amount_in)
}

/// Pinned state needed to mint or redeem the LP token of a Curve base pool.
#[derive(Clone, Copy, Debug)]
pub struct CurveBasePoolView<'a> {
    /// The base pool in its native coin order.
    pub pool: CurveNgPoolView<'a>,
    /// Native base pool flavor.
    pub flavor: CurveStableFlavor,
    /// Amplification precision for the base pool.
    pub a_precision: u64,
    /// ERC-20 LP supply at the snapshot block.
    pub lp_total_supply: U256,
}

/// Result and reserve changes of a metapool underlying swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurveMetaUnderlyingQuote {
    /// Amount of the final underlying coin received.
    pub amount_out: U256,
    /// Fee charged by the metapool, in that leg's output token.
    pub meta_fee_paid: U256,
    /// Fee charged by the base withdrawal or base-only swap, in the final output token.
    pub base_fee_paid: U256,
    /// Updated native balances in the metapool.
    pub meta_balances: [U256; 2],
    /// Updated native balances of the base pool.
    pub base_balances: SmallVec<[U256; MAX_STACK_COINS]>,
    /// Updated base LP supply after a deposit or withdrawal.
    pub base_lp_total_supply: U256,
}

/// Quotes `exchange_underlying` for a two-coin Curve metapool.
///
/// Underlying index 0 is the metacoin. Indices starting at 1 are the pinned base pool's
/// coins. The virtual price is applied to the LP slot, with the base pool LP supply used to
/// price its single-sided deposit or withdrawal. The metapool's LP rate must exclude the
/// virtual price supplied separately here.
///
/// # Errors
///
/// Returns an error for missing or invalid pool parameters, invalid indices, or insufficient
/// liquidity in either pool.
pub fn quote_curve_metapool_underlying(
    meta: &CurveNgPoolView<'_>,
    meta_a_precision: u64,
    base_virtual_price: U256,
    base: CurveBasePoolView<'_>,
    i: usize,
    j: usize,
    amount_in: U256,
) -> Result<CurveMetaUnderlyingQuote, ProtocolError> {
    let [meta_coin, lp] = meta.balances else {
        return Err(ProtocolError::InvalidParameters(
            "Curve metapool must have two balances",
        ));
    };
    let n = base.pool.balances.len();
    if i == j
        || i > n
        || j > n
        || !(2..=MAX_STACK_COINS).contains(&n)
        || n != base.pool.stored_rates.len()
        || base_virtual_price.is_zero()
        || base.flavor == CurveStableFlavor::MetaPool
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Curve metapool indices or base state",
        ));
    }
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let mut result = CurveMetaUnderlyingQuote {
        amount_out: U256::ZERO,
        meta_fee_paid: U256::ZERO,
        base_fee_paid: U256::ZERO,
        meta_balances: [*meta_coin, *lp],
        base_balances: SmallVec::from_slice(base.pool.balances),
        base_lp_total_supply: base.lp_total_supply,
    };
    if let (Some(i), Some(j)) = (i.checked_sub(1), j.checked_sub(1)) {
        let quote = quote_curve_swap(
            &base.pool,
            base.flavor,
            base.a_precision,
            None,
            (i, j),
            amount_in,
            Rounding::Down,
        )?;
        *curve_coin_mut(&mut result.base_balances, i)? = quote.new_balance_in;
        *curve_coin_mut(&mut result.base_balances, j)? = quote.new_balance_out;
        result.base_fee_paid = quote.fee_paid;
        result.amount_out = quote.amount_out;
        return Ok(result);
    }

    let rounded_base = CurveBaseLpMath::new(base)?;
    if let Some(base_i) = i.checked_sub(1) {
        let minted = rounded_base.deposit_one(&mut result.base_balances, base_i, amount_in)?;
        let quote = quote_curve_swap(
            meta,
            CurveStableFlavor::MetaPool,
            meta_a_precision,
            Some(base_virtual_price),
            (1, 0),
            minted,
            Rounding::Down,
        )?;
        result.meta_balances = [quote.new_balance_out, quote.new_balance_in];
        result.meta_fee_paid = quote.fee_paid;
        result.amount_out = quote.amount_out;
        result.base_lp_total_supply = curve_add(base.lp_total_supply, minted)?;
    } else if let Some(base_j) = j.checked_sub(1) {
        let quote = quote_curve_swap(
            meta,
            CurveStableFlavor::MetaPool,
            meta_a_precision,
            Some(base_virtual_price),
            (0, 1),
            amount_in,
            Rounding::Down,
        )?;
        let (received, withdrawal_fee) =
            rounded_base.withdraw_one(&mut result.base_balances, base_j, quote.amount_out)?;
        result.meta_balances = [quote.new_balance_in, quote.new_balance_out];
        result.meta_fee_paid = quote.fee_paid;
        result.base_fee_paid = withdrawal_fee;
        result.amount_out = received;
        result.base_lp_total_supply = curve_sub(base.lp_total_supply, quote.amount_out)?;
    }
    Ok(result)
}

const INVALID_COIN: ProtocolError =
    ProtocolError::InvalidParameters("Curve coin index out of bounds");

fn curve_coin(coins: &[U256], i: usize) -> Result<U256, ProtocolError> {
    coins.get(i).copied().ok_or(INVALID_COIN)
}

fn curve_coin_mut(coins: &mut [U256], i: usize) -> Result<&mut U256, ProtocolError> {
    coins.get_mut(i).ok_or(INVALID_COIN)
}

fn curve_add(a: U256, b: U256) -> Result<U256, ProtocolError> {
    a.checked_add(b)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

fn curve_sub(a: U256, b: U256) -> Result<U256, ProtocolError> {
    a.checked_sub(b)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))
}

struct CurveBaseLpMath<'a> {
    base: CurveBasePoolView<'a>,
    xp: SmallVec<[U256; MAX_STACK_COINS]>,
    amp: U256,
    d0: U256,
    n: U256,
    fee: u64,
}

impl<'a> CurveBaseLpMath<'a> {
    fn new(base: CurveBasePoolView<'a>) -> Result<Self, ProtocolError> {
        let pool = base.pool;
        let n_coins = u64::try_from(pool.balances.len())
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let xp = Self::scaled_balances(pool.stored_rates, pool.balances)?;
        let amp = ramped_a(
            pool.initial_a,
            pool.future_a,
            pool.initial_a_time,
            pool.future_a_time,
            pool.now_timestamp,
        );
        let d0 = compute_d_with_precision(&xp, amp, base.a_precision)?;
        if d0.is_zero() || base.lp_total_supply.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve base invariant or LP supply is zero",
            });
        }
        let fee = pool
            .fee
            .checked_mul(n_coins)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            / (4 * (n_coins - 1));
        Ok(Self {
            base,
            xp,
            amp,
            d0,
            n: U256::from(n_coins),
            fee,
        })
    }

    fn scaled_balances(
        rates: &[U256],
        balances: &[U256],
    ) -> Result<SmallVec<[U256; MAX_STACK_COINS]>, ProtocolError> {
        rates
            .iter()
            .zip(balances)
            .map(|(&r, &b)| mul_div_down(b, r, WAD))
            .collect()
    }

    fn fee_rate(&self, xs: U256, ys: U256) -> Result<U256, ProtocolError> {
        if self.base.flavor == CurveStableFlavor::V1Plain {
            return Ok(U256::from(self.fee));
        }
        curve_native_dynamic_fee(xs, ys, self.fee, self.base.pool.offpeg_fee_multiplier)
    }

    fn deposit_one(
        &self,
        balances: &mut [U256],
        i: usize,
        amount: U256,
    ) -> Result<U256, ProtocolError> {
        let slot = curve_coin_mut(balances, i)?;
        *slot = curve_add(*slot, amount)?;
        let rates = self.base.pool.stored_rates;
        let next_xp = Self::scaled_balances(rates, balances)?;
        let d1 = compute_d_with_precision(&next_xp, self.amp, self.base.a_precision)?;
        let ys = curve_add(self.d0, d1)? / self.n;
        let mut after_fees = SmallVec::<[U256; MAX_STACK_COINS]>::new();
        for ((raw, &old), &rate) in balances.iter_mut().zip(self.base.pool.balances).zip(rates) {
            let ideal = mul_div_down(d1, old, self.d0)?;
            let xs = mul_div_down(curve_add(old, *raw)?, rate, WAD)?;
            let fee = mul_div_down(self.fee_rate(xs, ys)?, ideal.abs_diff(*raw), FEE_DENOM)?;
            after_fees.push(mul_div_down(curve_sub(*raw, fee)?, rate, WAD)?);
            let admin = mul_div_down(fee, U256::from(self.base.pool.admin_fee), FEE_DENOM)?;
            *raw = curve_sub(*raw, admin)?;
        }
        let d2 = compute_d_with_precision(&after_fees, self.amp, self.base.a_precision)?;
        mul_div_down(self.base.lp_total_supply, curve_sub(d2, self.d0)?, self.d0)
    }

    fn withdraw_one(
        &self,
        balances: &mut [U256],
        i: usize,
        burn: U256,
    ) -> Result<(U256, U256), ProtocolError> {
        if burn.is_zero() || burn >= self.base.lp_total_supply {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve base withdrawal requires a partial LP burn",
            });
        }
        let d1 = curve_sub(
            self.d0,
            mul_div_down(burn, self.d0, self.base.lp_total_supply)?,
        )?;
        let solve = |xp| {
            solve_curve_y(
                None,
                i,
                xp,
                self.amp,
                d1,
                self.base.a_precision,
                Rounding::Down,
            )
        };
        let new_y = solve(&self.xp)?;
        let ys = curve_add(self.d0, d1)? / (self.n * U256::from(2u8));
        let mut reduced = SmallVec::<[U256; MAX_STACK_COINS]>::new();
        for (j, &xp) in self.xp.iter().enumerate() {
            let ideal = mul_div_down(xp, d1, self.d0)?;
            let (expected, xavg) = if i == j {
                (curve_sub(ideal, new_y)?, curve_add(xp, new_y)? >> 1)
            } else {
                (curve_sub(xp, ideal)?, xp)
            };
            let fee = mul_div_down(self.fee_rate(xavg, ys)?, expected, FEE_DENOM)?;
            reduced.push(curve_sub(xp, fee)?);
        }
        let dy = curve_sub(
            curve_sub(curve_coin(&reduced, i)?, solve(&reduced)?)?,
            U256::ONE,
        )?;
        let rate = curve_coin(self.base.pool.stored_rates, i)?;
        let out = mul_div_down(dy, WAD, rate)?;
        let gross = mul_div_down(curve_sub(curve_coin(&self.xp, i)?, new_y)?, WAD, rate)?;
        let fee = curve_sub(gross, out)?;
        let admin = mul_div_down(fee, U256::from(self.base.pool.admin_fee), FEE_DENOM)?;
        let slot = curve_coin_mut(balances, i)?;
        *slot = curve_sub(*slot, curve_add(out, admin)?)?;
        Ok((out, fee))
    }
}

fn curve_native_dynamic_fee(
    xs: U256,
    ys: U256,
    fee: u64,
    multiplier: u64,
) -> Result<U256, ProtocolError> {
    let multiplier = U256::from(multiplier);
    if multiplier <= FEE_DENOM {
        return Ok(U256::from(fee));
    }
    let sum = curve_add(xs, ys)?;
    let denom = sum
        .checked_mul(sum)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let product = xs
        .checked_mul(ys)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let boost = mul_div_down((multiplier - FEE_DENOM) * U256::from(4u8), product, denom)?;
    mul_div_down(multiplier, U256::from(fee), curve_add(FEE_DENOM, boost)?)
}

#[cfg(test)]
mod metapool_tests {
    use super::*;

    #[test]
    fn underlying_swap_composes_lp_mint_and_burn_against_the_pinned_base_pool() {
        let base_balances = [U256::from(1_000_000u64) * WAD; 3];
        let base_rates = [WAD; 3];
        let meta_balances = [U256::from(1_000_000u64) * WAD; 2];
        let meta_rates = [WAD; 2];
        let meta = CurveNgPoolView {
            balances: &meta_balances,
            stored_rates: &meta_rates,
            initial_a: 10_000,
            future_a: 10_000,
            initial_a_time: 0,
            future_a_time: 0,
            fee: 4_000_000,
            offpeg_fee_multiplier: 0,
            admin_fee: 5_000_000_000,
            now_timestamp: 1,
        };
        let base = CurveBasePoolView {
            pool: CurveNgPoolView {
                balances: &base_balances,
                stored_rates: &base_rates,
                ..meta
            },
            flavor: CurveStableFlavor::V1Plain,
            a_precision: 100,
            lp_total_supply: U256::from(3_000_000u64) * WAD,
        };
        let dx = U256::from(1_000u16) * WAD;
        let mint = quote_curve_metapool_underlying(&meta, 100, WAD, base, 2, 0, dx).unwrap();
        let burn = quote_curve_metapool_underlying(&meta, 100, WAD, base, 0, 2, dx).unwrap();
        let base_only = quote_curve_metapool_underlying(&meta, 100, WAD, base, 2, 3, dx).unwrap();
        for q in [&mint, &burn, &base_only] {
            assert!(q.amount_out > U256::from(999u16) * WAD);
            assert!(q.amount_out < dx);
        }
        assert!(mint.base_lp_total_supply > base.lp_total_supply);
        assert!(mint.meta_balances[1] > meta_balances[1]);
        assert!(burn.base_lp_total_supply < base.lp_total_supply);
        assert!(burn.base_balances.get(1).unwrap() < &base_balances[1]);
        assert_eq!(base_only.base_lp_total_supply, base.lp_total_supply);
        assert_eq!(base_only.meta_balances, meta_balances);
        assert!(quote_curve_metapool_underlying(&meta, 100, WAD, base, 0, 4, dx).is_err());
    }

    #[test]
    fn compute_d_with_precision_hoisted_matches_unhoisted_for_all_precisions() {
        let xp = [
            U256::from(1_200_000u64) * WAD,
            U256::from(950_000u64) * WAD,
            U256::from(1_050_000u64) * WAD,
        ];
        for (amp, prec) in [(200u64, 1u64), (20_000, 100), (200_000, 1_000)] {
            let fast = compute_d_with_precision(&xp, U256::from(amp), prec).unwrap();
            let n = U256::from(3u64);
            let ann = U256::from(amp) * n;
            let a_prec = U256::from(prec);
            let sum = xp.iter().copied().fold(U256::ZERO, |acc, x| acc + x);
            let mut d = sum;
            for _ in 0..MAX_NEWTON_ITERS {
                let mut d_p = d;
                for &x in &xp {
                    d_p = mul_div_down(d_p, d, x * n).unwrap();
                }
                let d_prev = d;
                let num = mul_div_down(ann, sum, a_prec).unwrap() + d_p * n;
                let den = mul_div_down(ann - a_prec, d, a_prec).unwrap() + (n + U256::ONE) * d_p;
                d = mul_div_down(num, d, den).unwrap();
                if d.abs_diff(d_prev) <= U256::ONE {
                    break;
                }
            }
            assert_eq!(fast, d, "compute_d mismatch for amp={amp} prec={prec}");
        }
    }
}

//! Exact `U256`/`I256`/`U512`/`I512` Gyroscope elliptic concentrated-liquidity pool math for
//! Balancer v2 & v3 Vaults:
//! - `GyroFlavor::Gyro2` (2-CLP concentrated constant product `(x + L/sqrt_beta)(y + L*sqrt_alpha) = L^2`)
//! - `GyroFlavor::Gyro3` (3-CLP symmetric cubic `(x + aL)(y + aL)(z + aL) = L^3`)
//! - `GyroFlavor::GyroE` (E-CLP asymmetric rotated & stretched ellipse over `c, s, alpha, beta, lambda`
//!   and `1e38`-scaled derived constants `tau_alpha, tau_beta, u, v, w, z, d_sq`).
//!
//! Zero floats, strict conservative rounding against the trader, and real-reserve depletion guards.

use alloy_primitives::{I256, U256, U512};
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::GyroFlavor;

use crate::error::ProtocolError;
use crate::math::fixed::{
    I512, WAD, WAD_U512, div_ceil_u512, div_wad_down, i256_to_i512, isqrt_u512, isqrt_u512_ceil,
    mul_div_u512, mul_wad_down, mul_wad_up, u256_to_u512, u512_to_u256,
};

/// Estimated gas for a Balancer v2/v3 Gyroscope swap leg.
pub const GYRO_SWAP_GAS: u64 = 175_000;
/// `10^38` extended precision denominator (`ONE_XP` in `GyroEMath.sol`).
pub const ONE_XP_U512: U512 = one_xp_u512();

/// Exact `10^38` (`ONE_XP`) as `U512` (`10^18 * 10^18 * 100`).
#[inline]
#[must_use]
pub const fn one_xp_u512() -> U512 {
    // 10^38 = 0x4b3b4ca85a86c47a098a224000000000
    U512::from_limbs([
        0x098a_2240_0000_0000_u64,
        0x4b3b_4ca8_5a86_c47a_u64,
        0,
        0,
        0,
        0,
        0,
        0,
    ])
}

/// Exact `10^36` (`WAD^2`) as `U512`.
#[inline]
#[must_use]
pub const fn wad_sq_u512() -> U512 {
    // 10^36 = 0xc097ce7bc90715b34b9f1000000000
    U512::from_limbs([
        0xb34b_9f10_0000_0000_u64,
        0x00c0_97ce_7bc9_0715_u64,
        0,
        0,
        0,
        0,
        0,
        0,
    ])
}

/// Gyroscope E-CLP parameters (`1e18` base + `1e38` derived constants matching `GyroEMath.sol`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GyroEParams {
    /// Rotation cosine `c` (`1e18`).
    pub c: I256,
    /// Rotation sine `s` (`1e18`).
    pub s: I256,
    /// Lower price bound `alpha` (`1e18`; `sqrt_alpha` for `Gyro2`, `root3_alpha` for `Gyro3`).
    pub alpha: I256,
    /// Upper price bound `beta` (`1e18`; `sqrt_beta` for `Gyro2`).
    pub beta: I256,
    /// Stretching factor `lambda` (`1e18`, `>= 1e18`).
    pub lambda: I256,
    /// Derived `tauAlpha.x` (`1e38`).
    pub tau_alpha_x: I256,
    /// Derived `tauAlpha.y` (`1e38`).
    pub tau_alpha_y: I256,
    /// Derived `tauBeta.x` (`1e38`).
    pub tau_beta_x: I256,
    /// Derived `tauBeta.y` (`1e38`).
    pub tau_beta_y: I256,
    /// Derived `u = s * c * (tauBeta.x - tauAlpha.x)` (`1e38`).
    pub u: I256,
    /// Derived `v = s^2 * tauBeta.y + c^2 * tauAlpha.y` (`1e38`).
    pub v: I256,
    /// Derived `w = s * c * (tauBeta.y - tauAlpha.y)` (`1e38`).
    pub w: I256,
    /// Derived `z = c^2 * tauBeta.x + s^2 * tauAlpha.x` (`1e38`).
    pub z: I256,
    /// Derived `dSq = (c^2 + s^2) * 100` (`1e38`).
    pub d_sq: I256,
}

impl GyroEParams {
    /// Returns an all-zero parameter struct (used to skip unpacking GyroE-only columns for
    /// `Gyro2` and `Gyro3`).
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            c: I256::ZERO,
            s: I256::ZERO,
            alpha: I256::ZERO,
            beta: I256::ZERO,
            lambda: I256::ZERO,
            tau_alpha_x: I256::ZERO,
            tau_alpha_y: I256::ZERO,
            tau_beta_x: I256::ZERO,
            tau_beta_y: I256::ZERO,
            u: I256::ZERO,
            v: I256::ZERO,
            w: I256::ZERO,
            z: I256::ZERO,
            d_sq: I256::ZERO,
        }
    }
}

/// Borrowed Gyroscope pool state matching `hpm_pool_state::GyroSoA`.
#[derive(Clone, Copy, Debug)]
pub struct GyroPoolView<'a> {
    /// Gyroscope curve flavor (`Gyro2`, `Gyro3`, or `GyroE`).
    pub flavor: GyroFlavor,
    /// Raw token balances (`2` for `Gyro2`/`GyroE`, `3` for `Gyro3`).
    pub balances: &'a [U256],
    /// Per-token scaling factors (`1e18` WAD).
    pub scaling_factors: &'a [U256],
    /// Swap fee percentage (`1e18` WAD).
    pub swap_fee_wad: u64,
    /// Geometric & derived E-CLP/2-CLP/3-CLP parameters.
    pub params: GyroEParams,
}

/// Exact output and updated balances of a Gyroscope swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GyroSwapQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output amount received (strictly rounded down).
    pub amount_out: U256,
    /// Swap fee paid in input-token units (rounded up).
    pub fee_paid: U256,
    /// Updated raw balance of input token.
    pub new_balance_in: U256,
    /// Updated raw balance of output token.
    pub new_balance_out: U256,
}

#[derive(Clone, Copy, Debug)]
struct PreparedGyroLinear {
    flavor: GyroFlavor,
    bal_out_scaled: U512,
    eff_in: U512,
    eff_out: U512,
}

#[derive(Clone, Copy, Debug)]
struct PreparedGyroE {
    bal_in_u512: U512,
    bal_out_u512: U512,
    off_in_i512: I512,
    off_out_u512: U512,
    a_e36: U512,
    cs_factor_e36: U512,
    d2_u: U512,
    lam_512: U512,
    term1: U512,
    zero_for_one: bool,
}

#[expect(
    clippy::large_enum_variant,
    reason = "PreparedGyro is boxed once inside PreparedPoolQuoteInner::Gyro to avoid double indirection"
)]
#[derive(Debug)]
enum PreparedGyroInner {
    Linear(PreparedGyroLinear),
    Elliptic(PreparedGyroE),
}

/// Prepared immutable read-only Gyroscope (`Gyro2`, `Gyro3`, `GyroE`) quote context.
///
/// Precomputes all input-independent pool invariants (`inv_l` & virtual reserves for 2-CLP/3-CLP;
/// `chi`, `A^-1 t`, ellipse radius `r`, virtual offsets `off_a`/`off_b`, rotation coefficients,
/// and `term1 = a_e36 * r_scaled^2` for E-CLP) once per pool state, matching
/// [`quote_gyro_exact_in`] to 0 wei across repeated read-only quotes.
#[derive(Debug)]
pub(crate) struct PreparedGyro {
    bal_in_raw: U256,
    bal_out_raw: U256,
    scale_in: U256,
    scale_out: U256,
    fee_wad: U256,
    inner: PreparedGyroInner,
}

impl PreparedGyro {
    /// Prepares a reusable read-only Gyroscope quote handle matching [`quote_gyro_exact_in`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::InsufficientLiquidity`], or
    /// [`ProtocolError::Math`] if the pool configuration or reserves are invalid.
    pub(crate) fn prepare(
        view: &GyroPoolView<'_>,
        idx_in: usize,
        idx_out: usize,
    ) -> Result<Self, ProtocolError> {
        let (bal_in_raw, bal_out_raw, scale_in, scale_out, fee_wad) =
            validate_gyro_common(view, idx_in, idx_out)?;
        let inner = match view.flavor {
            GyroFlavor::Gyro2 => {
                PreparedGyroInner::Linear(prepare_gyro2_linear(view, idx_in, idx_out)?)
            }
            GyroFlavor::Gyro3 => {
                PreparedGyroInner::Linear(prepare_gyro3_linear(view, idx_in, idx_out)?)
            }
            GyroFlavor::GyroE => {
                PreparedGyroInner::Elliptic(prepare_gyroe_state(view, idx_in, idx_out)?)
            }
        };
        Ok(Self {
            bal_in_raw,
            bal_out_raw,
            scale_in,
            scale_out,
            fee_wad,
            inner,
        })
    }

    /// Quotes an exact-input Gyroscope swap reusing precomputed invariants with 0-wei bit-exact
    /// parity against [`quote_gyro_exact_in`].
    ///
    /// # Errors
    ///
    /// Returns the exact same [`ProtocolError`] variants as [`quote_gyro_exact_in`].
    pub(crate) fn quote(&self, amount_in: U256) -> Result<GyroSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        let fee_paid = mul_wad_up(amount_in, self.fee_wad)?;
        let dx_net_raw = amount_in
            .checked_sub(fee_paid)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        let dx_scaled = mul_wad_down(dx_net_raw, self.scale_in)?;

        if dx_scaled.is_zero() {
            let new_balance_in = self
                .bal_in_raw
                .checked_add(amount_in)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            return Ok(GyroSwapQuote {
                amount_in,
                amount_out: U256::ZERO,
                fee_paid,
                new_balance_in,
                new_balance_out: self.bal_out_raw,
            });
        }

        let out_scaled = match &self.inner {
            PreparedGyroInner::Linear(linear) => eval_gyro_linear(*linear, dx_scaled)?,
            PreparedGyroInner::Elliptic(eclp) => eval_gyroe_prepared(eclp, dx_scaled)?,
        };

        let amount_out = div_wad_down(out_scaled, self.scale_out)?;
        if amount_out >= self.bal_out_raw {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Gyro swap cannot drain output reserve",
            });
        }

        let new_balance_in = self
            .bal_in_raw
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let new_balance_out = self
            .bal_out_raw
            .checked_sub(amount_out)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

        Ok(GyroSwapQuote {
            amount_in,
            amount_out,
            fee_paid,
            new_balance_in,
            new_balance_out,
        })
    }
}

fn validate_gyro_common(
    view: &GyroPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
) -> Result<(U256, U256, U256, U256, U256), ProtocolError> {
    let expected_tokens = usize::try_from(view.flavor.expected_token_count())
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if view.balances.len() != expected_tokens
        || view.scaling_factors.len() != expected_tokens
        || idx_in == idx_out
        || idx_in >= expected_tokens
        || idx_out >= expected_tokens
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Gyro pool token count or swap indices",
        ));
    }
    let fee_wad = U256::from(view.swap_fee_wad);
    if fee_wad >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "Gyro swap_fee_wad must be < 1e18",
        ));
    }

    let bal_in_raw = view
        .balances
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Gyro balance_in missing"))?;
    let bal_out_raw = view
        .balances
        .get(idx_out)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Gyro balance_out missing"))?;
    let scale_in = view
        .scaling_factors
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Gyro scale_in missing"))?;
    let scale_out = view
        .scaling_factors
        .get(idx_out)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Gyro scale_out missing"))?;
    if scale_in.is_zero() || scale_out.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Gyro scaling factors must be non-zero",
        ));
    }
    if bal_out_raw.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Gyro output reserve is zero",
        });
    }
    Ok((bal_in_raw, bal_out_raw, scale_in, scale_out, fee_wad))
}

/// Derives exact `1e38`-scaled Gyroscope E-CLP `DerivedParams` from base `(c, s, alpha, beta, lambda)`
/// (`1e18` WAD) using pure `U512`/`I512` integer arithmetic (zero floats).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`].
pub fn derive_eclp_params(
    c: I256,
    s: I256,
    alpha: I256,
    beta: I256,
    lambda: I256,
) -> Result<GyroEParams, ProtocolError> {
    if c.is_negative() || s.is_negative() || (c.is_zero() && s.is_zero()) {
        return Err(ProtocolError::InvalidParameters(
            "GyroE c and s must be non-negative and not both zero",
        ));
    }
    if alpha <= I256::ZERO || beta <= alpha {
        return Err(ProtocolError::InvalidParameters(
            "GyroE requires 0 < alpha < beta",
        ));
    }
    let wad_i = I256::try_from(WAD).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if lambda < wad_i {
        return Err(ProtocolError::InvalidParameters(
            "GyroE stretching factor lambda must be >= 1e18",
        ));
    }

    let c512 = i256_to_i512(c);
    let s512 = i256_to_i512(s);
    let l512 = i256_to_i512(lambda);
    let wad_i512 = I512::from_raw(WAD_U512);
    let wad_sq_i512 = I512::from_raw(wad_sq_u512());
    let xp_u512 = one_xp_u512();

    let (alpha_x, alpha_y) = compute_tau_xp(c512, s512, i256_to_i512(alpha), l512)?;
    let (beta_x, beta_y) = compute_tau_xp(c512, s512, i256_to_i512(beta), l512)?;

    let c2 = c512
        .checked_mul(c512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let s2 = s512
        .checked_mul(s512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let sc = s512
        .checked_mul(c512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // d_sq in 1e38 = (c^2 + s^2) * 100
    let d_sq_512 = c2
        .checked_add(s2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_mul(I512::from_raw(U512::from(100u64)))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // u = s * c * (tauBeta.x - tauAlpha.x) / WAD^2
    let u_512 = signed_mul_div_i512(
        sc,
        beta_x
            .checked_sub(alpha_x)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        wad_sq_i512,
    )?;
    // v = (s^2 * tauBeta.y + c^2 * tauAlpha.y) / WAD^2
    let v_512 = signed_mul_div_i512(s2, beta_y, wad_sq_i512)?
        .checked_add(signed_mul_div_i512(c2, alpha_y, wad_sq_i512)?)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    // w = s * c * (tauBeta.y - tauAlpha.y) / WAD^2
    let w_512 = signed_mul_div_i512(
        sc,
        beta_y
            .checked_sub(alpha_y)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        wad_sq_i512,
    )?;
    // z = (c^2 * tauBeta.x + s^2 * tauAlpha.x) / WAD^2
    let z_512 = signed_mul_div_i512(c2, beta_x, wad_sq_i512)?
        .checked_add(signed_mul_div_i512(s2, alpha_x, wad_sq_i512)?)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let _ = (wad_i512, xp_u512);
    Ok(GyroEParams {
        c,
        s,
        alpha,
        beta,
        lambda,
        tau_alpha_x: i512_to_i256(alpha_x)?,
        tau_alpha_y: i512_to_i256(alpha_y)?,
        tau_beta_x: i512_to_i256(beta_x)?,
        tau_beta_y: i512_to_i256(beta_y)?,
        u: i512_to_i256(u_512)?,
        v: i512_to_i256(v_512)?,
        w: i512_to_i256(w_512)?,
        z: i512_to_i256(z_512)?,
        d_sq: i512_to_i256(d_sq_512)?,
    })
}

/// Computes `tau(p) = (lambda * (c * p - s), c + p * s) / norm` scaled by `1e38` (`ONE_XP`).
fn compute_tau_xp(c: I512, s: I512, p: I512, lambda: I512) -> Result<(I512, I512), ProtocolError> {
    let wad_i = I512::from_raw(WAD_U512);
    // d0 = (c * p / WAD) - s  (1e18)
    let cp = signed_mul_div_i512(c, p, wad_i)?;
    let d0 = cp
        .checked_sub(s)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    // raw_x = lambda * d0 / WAD  (1e18)
    let raw_x = signed_mul_div_i512(lambda, d0, wad_i)?;
    // raw_y = c + (s * p / WAD)  (1e18, strictly > 0)
    let sp = signed_mul_div_i512(s, p, wad_i)?;
    let raw_y = c
        .checked_add(sp)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let abs_x = raw_x.unsigned_abs();
    let abs_y = raw_y.unsigned_abs();
    let norm_sq = abs_x
        .checked_mul(abs_x)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_add(
            abs_y
                .checked_mul(abs_y)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let norm = isqrt_u512(norm_sq);
    if norm.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }

    let xp_u = one_xp_u512();
    let mag_x = mul_div_u512(abs_x, xp_u, norm, Rounding::Down)?;
    let mag_y = mul_div_u512(abs_y, xp_u, norm, Rounding::Down)?;
    let tx = if raw_x.is_negative() {
        I512::from_raw(mag_x).wrapping_neg()
    } else {
        I512::from_raw(mag_x)
    };
    let ty = if raw_y.is_negative() {
        I512::from_raw(mag_y).wrapping_neg()
    } else {
        I512::from_raw(mag_y)
    };
    Ok((tx, ty))
}

/// Quotes an exact-input Balancer v2/v3 Gyroscope swap (`Gyro2`, `Gyro3`, or `GyroE`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
pub fn quote_gyro_exact_in(
    view: &GyroPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
    amount_in: U256,
) -> Result<GyroSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let (bal_in_raw, bal_out_raw, scale_in, scale_out, fee_wad) =
        validate_gyro_common(view, idx_in, idx_out)?;

    let fee_paid = mul_wad_up(amount_in, fee_wad)?;
    let dx_net_raw = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let dx_scaled = mul_wad_down(dx_net_raw, scale_in)?;

    if dx_scaled.is_zero() {
        let new_balance_in = bal_in_raw
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok(GyroSwapQuote {
            amount_in,
            amount_out: U256::ZERO,
            fee_paid,
            new_balance_in,
            new_balance_out: bal_out_raw,
        });
    }

    let out_scaled = match view.flavor {
        GyroFlavor::Gyro2 => {
            eval_gyro_linear(prepare_gyro2_linear(view, idx_in, idx_out)?, dx_scaled)?
        }
        GyroFlavor::Gyro3 => {
            eval_gyro_linear(prepare_gyro3_linear(view, idx_in, idx_out)?, dx_scaled)?
        }
        GyroFlavor::GyroE => {
            eval_gyroe_prepared(&prepare_gyroe_state(view, idx_in, idx_out)?, dx_scaled)?
        }
    };

    let amount_out = div_wad_down(out_scaled, scale_out)?;
    if amount_out >= bal_out_raw {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Gyro swap cannot drain output reserve",
        });
    }

    let new_balance_in = bal_in_raw
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_balance_out = bal_out_raw
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok(GyroSwapQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_balance_in,
        new_balance_out,
    })
}

fn eval_gyro_linear(state: PreparedGyroLinear, dx_scaled: U256) -> Result<U256, ProtocolError> {
    let in_512 = u256_to_u512(dx_scaled);
    let denom = state
        .eff_in
        .checked_add(in_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let out_512 = mul_div_u512(state.eff_out, in_512, denom, Rounding::Down)?;

    if out_512 >= state.bal_out_scaled {
        let detail = match state.flavor {
            GyroFlavor::Gyro2 => "Gyro2 swap exceeds real scaled output balance",
            GyroFlavor::Gyro3 => "Gyro3 swap exceeds real scaled output balance",
            GyroFlavor::GyroE => "Gyro swap exceeds real scaled output balance",
        };
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail,
        });
    }
    u512_to_u256(out_512)
}

/// Exact Gyro2 (2-CLP) invariant & effective virtual reserves:
/// `(x + L / sqrt_beta)(y + L * sqrt_alpha) = L^2`.
fn prepare_gyro2_linear(
    view: &GyroPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
) -> Result<PreparedGyroLinear, ProtocolError> {
    if view.params.alpha <= I256::ZERO || view.params.beta <= view.params.alpha {
        return Err(ProtocolError::InvalidParameters(
            "Gyro2 requires 0 < sqrt_alpha < sqrt_beta",
        ));
    }
    let sqrt_alpha = u256_to_u512(view.params.alpha.unsigned_abs());
    let sqrt_beta = u256_to_u512(view.params.beta.unsigned_abs());

    let b0 = scaled_balance(view, 0)?;
    let b1 = scaled_balance(view, 1)?;
    if b0.is_zero() && b1.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Gyro2 pool has zero balances",
        });
    }

    // Solve A * L^2 - B * L - C = 0 where:
    //   A = WAD - (sqrt_alpha * WAD / sqrt_beta) > 0
    //   B = (b1 * WAD / sqrt_beta) + (b0 * sqrt_alpha / WAD)
    //   C = b0 * b1
    // In WAD-scaled quadratic: a_wad * L^2 - b * WAD * L - c * WAD = 0.
    let alpha_over_beta = mul_div_u512(sqrt_alpha, WAD_U512, sqrt_beta, Rounding::Up)?;
    if alpha_over_beta >= WAD_U512 {
        return Err(ProtocolError::InvalidParameters(
            "Gyro2 sqrt_alpha / sqrt_beta must be < 1",
        ));
    }
    let a_wad = WAD_U512.saturating_sub(alpha_over_beta);
    let b_term1 = mul_div_u512(b1, WAD_U512, sqrt_beta, Rounding::Down)?;
    let b_term2 = mul_div_u512(b0, sqrt_alpha, WAD_U512, Rounding::Down)?;
    let b_val = b_term1
        .checked_add(b_term2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let b_wad = b_val
        .checked_mul(WAD_U512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // disc = (b_val * WAD)^2 + 4 * a_wad * (b0 * b1 * WAD)
    let c_prod = b0
        .checked_mul(b1)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let four_a_c = U512::from(4u64)
        .checked_mul(a_wad)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_mul(WAD_U512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_mul(c_prod)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let b_wad_sq = b_wad
        .checked_mul(b_wad)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let disc = b_wad_sq
        .checked_add(four_a_c)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let sqrt_disc = isqrt_u512(disc);
    let two_a = U512::from(2u64)
        .checked_mul(a_wad)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let inv_l = b_wad
        .checked_add(sqrt_disc)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_div(two_a)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;

    // Virtual offsets: a = L / sqrt_beta, b = L * sqrt_alpha.
    // Round virt_in UP and virt_out DOWN conservatively against trader!
    let (bal_in, bal_out, virt_in, virt_out) = if idx_in == 0 && idx_out == 1 {
        let a_up = mul_div_u512(inv_l, WAD_U512, sqrt_beta, Rounding::Up)?;
        let b_down = mul_div_u512(inv_l, sqrt_alpha, WAD_U512, Rounding::Down)?;
        (b0, b1, a_up, b_down)
    } else {
        let b_up = mul_div_u512(inv_l, sqrt_alpha, WAD_U512, Rounding::Up)?;
        let a_down = mul_div_u512(inv_l, WAD_U512, sqrt_beta, Rounding::Down)?;
        (b1, b0, b_up, a_down)
    };

    let eff_in = bal_in
        .checked_add(virt_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let eff_out = bal_out
        .checked_add(virt_out)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    Ok(PreparedGyroLinear {
        flavor: GyroFlavor::Gyro2,
        bal_out_scaled: bal_out,
        eff_in,
        eff_out,
    })
}

/// Exact Gyro3 (3-CLP) invariant & effective virtual reserves:
/// `(x + aL)(y + aL)(z + aL) = L^3` where `a = root3_alpha`.
fn prepare_gyro3_linear(
    view: &GyroPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
) -> Result<PreparedGyroLinear, ProtocolError> {
    let wad_i = I256::try_from(WAD).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if view.params.alpha <= I256::ZERO || view.params.alpha >= wad_i {
        return Err(ProtocolError::InvalidParameters(
            "Gyro3 requires 0 < root3_alpha < 1e18",
        ));
    }
    let a = u256_to_u512(view.params.alpha.unsigned_abs());
    let one_minus_a = WAD_U512.saturating_sub(a);

    let b0 = scaled_balance(view, 0)?;
    let b1 = scaled_balance(view, 1)?;
    let b2 = scaled_balance(view, 2)?;
    let b_min = b0.min(b1).min(b2);
    let b_max = b0.max(b1).max(b2);
    if b_max.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Gyro3 pool has zero balances",
        });
    }

    // Exact bracket: L* in [b_min / (1 - a), b_max / (1 - a)] where
    // F(L) = (WAD * L)^3 - (WAD * b0 + a * L)(WAD * b1 + a * L)(WAD * b2 + a * L)
    // is strictly increasing and strictly convex for all L >= L*, with F(lo) <= 0 <= F(hi).
    let lo_bound =
        mul_div_u512(b_min, WAD_U512, one_minus_a, Rounding::Down)?.max(U512::from(1u64));
    let hi_bound = mul_div_u512(b_max, WAD_U512, one_minus_a, Rounding::Up)?.max(lo_bound);
    let (lo, hi) = solve_gyro3_invariant(a, [b0, b1, b2], lo_bound, hi_bound)?;

    let bal_in = scaled_balance(view, idx_in)?;
    let bal_out = scaled_balance(view, idx_out)?;
    // Round virt_in UP (using hi) and virt_out DOWN (using lo) conservatively!
    let virt_in = mul_div_u512(hi, a, WAD_U512, Rounding::Up)?;
    let virt_out = mul_div_u512(lo, a, WAD_U512, Rounding::Down)?;

    let eff_in = bal_in
        .checked_add(virt_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let eff_out = bal_out
        .checked_add(virt_out)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    Ok(PreparedGyroLinear {
        flavor: GyroFlavor::Gyro3,
        bal_out_scaled: bal_out,
        eff_in,
        eff_out,
    })
}

/// Evaluates whether exact scaled Gyro3 polynomial
/// `F(L) = (WAD * L)^3 - (WAD * b0 + a * L)(WAD * b1 + a * L)(WAD * b2 + a * L) >= 0`.
#[inline]
fn gyro3_exact_nonneg(l: U512, a: U512, [wb0, wb1, wb2]: [U512; 3]) -> Option<bool> {
    let al = a.checked_mul(l)?;
    let p0 = wb0.checked_add(al)?;
    let p1 = wb1.checked_add(al)?;
    let p2 = wb2.checked_add(al)?;
    let rhs = p0.checked_mul(p1)?.checked_mul(p2)?;
    let wl = WAD_U512.checked_mul(l)?;
    let lhs = wl.checked_mul(wl)?.checked_mul(wl)?;
    Some(lhs >= rhs)
}

/// Checked integer Newton-Raphson solver for the exact Gyro3 cubic `F(L) = 0`, returning the exact
/// 1-wei bracket `(lo, hi)` where `hi` is the smallest integer in `[lo_bound, hi_bound]` with
/// `F(hi) >= 0`, or `None` on intermediate 512-bit overflow (caller falls back to binary search).
fn solve_gyro3_newton(
    a: U512,
    [b0, b1, b2]: [U512; 3],
    lo_bound: U512,
    hi_bound: U512,
) -> Option<(U512, U512)> {
    let one = U512::from(1u64);
    let three_wad = WAD_U512.checked_mul(U512::from(3u64))?;
    let wb0 = WAD_U512.checked_mul(b0)?;
    let wb1 = WAD_U512.checked_mul(b1)?;
    let wb2 = WAD_U512.checked_mul(b2)?;
    let wb = [wb0, wb1, wb2];
    // Quick overflow pre-check: ensure `(WAD * hi_bound)^3` fits in `U512`.
    let wl_hi = WAD_U512.checked_mul(hi_bound)?;
    let _ = wl_hi.checked_mul(wl_hi)?.checked_mul(wl_hi)?;

    let mut l = hi_bound;
    for _ in 0..32u8 {
        let al = a.checked_mul(l)?;
        let p0 = wb0.checked_add(al)?;
        let p1 = wb1.checked_add(al)?;
        let p2 = wb2.checked_add(al)?;
        let p01 = p0.checked_mul(p1)?;
        let rhs = p01.checked_mul(p2)?;
        let wl = WAD_U512.checked_mul(l)?;
        let wl_sq = wl.checked_mul(wl)?;
        let lhs = wl_sq.checked_mul(wl)?;

        if lhs < rhs {
            break;
        }
        let f_val = lhs.checked_sub(rhs)?;
        if f_val.is_zero() {
            break;
        }
        // F'(L) = 3 * WAD * (WAD * L)^2 - a * (p0*p1 + p0*p2 + p1*p2) > 0 for all L >= L*.
        let p02 = p0.checked_mul(p2)?;
        let p12 = p1.checked_mul(p2)?;
        let sum_pairs = p01.checked_add(p02)?.checked_add(p12)?;
        let deriv = three_wad
            .checked_mul(wl_sq)?
            .checked_sub(a.checked_mul(sum_pairs)?)?;
        if deriv.is_zero() {
            return None;
        }
        let step = f_val.checked_div(deriv)?;
        if step.is_zero() {
            break;
        }
        let next = l.saturating_sub(step).max(lo_bound);
        if next >= l {
            break;
        }
        l = next;
    }

    // Exact integer bracket verification guaranteeing smallest `l >= lo_bound` with `F(l) >= 0`.
    for _ in 0..8u8 {
        if l >= hi_bound || gyro3_exact_nonneg(l, a, wb)? {
            break;
        }
        l = l.checked_add(one)?;
    }
    for _ in 0..8u8 {
        if l <= lo_bound {
            break;
        }
        let prev = l.checked_sub(one)?;
        if !gyro3_exact_nonneg(prev, a, wb)? {
            break;
        }
        l = prev;
    }

    if !gyro3_exact_nonneg(l, a, wb)? {
        return None;
    }
    if l > lo_bound && gyro3_exact_nonneg(l.checked_sub(one)?, a, wb)? {
        return None;
    }
    let lo_out = l.saturating_sub(one).max(lo_bound);
    Some((lo_out, l))
}

/// Sign-magnitude 512-bit integer preserving the full `[0, 2^512 - 1]` magnitude range
/// (twice `I512`'s headroom) for exact overflow-checked Gyro3 cancelled-cubic arithmetic.
#[derive(Clone, Copy)]
struct SignedU512 {
    neg: bool,
    mag: U512,
}

impl SignedU512 {
    #[inline]
    const fn from_u512(mag: U512) -> Self {
        Self { neg: false, mag }
    }

    #[inline]
    fn from_diff(lhs: U512, rhs: U512) -> Self {
        if lhs >= rhs {
            Self {
                neg: false,
                mag: lhs.saturating_sub(rhs),
            }
        } else {
            Self {
                neg: true,
                mag: rhs.saturating_sub(lhs),
            }
        }
    }

    #[inline]
    fn neg(self) -> Self {
        Self {
            neg: !self.neg && !self.mag.is_zero(),
            mag: self.mag,
        }
    }

    #[inline]
    fn is_nonneg(self) -> bool {
        !self.neg || self.mag.is_zero()
    }

    #[inline]
    fn checked_add(self, rhs: Self) -> Option<Self> {
        if self.neg == rhs.neg {
            let mag = self.mag.checked_add(rhs.mag)?;
            Some(Self {
                neg: self.neg && !mag.is_zero(),
                mag,
            })
        } else if self.mag >= rhs.mag {
            let mag = self.mag.saturating_sub(rhs.mag);
            Some(Self {
                neg: self.neg && !mag.is_zero(),
                mag,
            })
        } else {
            let mag = rhs.mag.saturating_sub(self.mag);
            Some(Self {
                neg: rhs.neg && !mag.is_zero(),
                mag,
            })
        }
    }

    /// Exact 3-term sum `a + b + c`, combining an opposite-sign pair first whenever one exists
    /// so intermediate cancellation never causes spurious `U512` overflow.
    #[inline]
    fn checked_sum3(a: Self, b: Self, c: Self) -> Option<Self> {
        if a.neg != b.neg {
            a.checked_add(b)?.checked_add(c)
        } else if a.neg != c.neg {
            a.checked_add(c)?.checked_add(b)
        } else {
            a.checked_add(b)?.checked_add(c)
        }
    }

    #[inline]
    fn checked_mul(self, rhs: Self) -> Option<Self> {
        let mag = self.mag.checked_mul(rhs.mag)?;
        Some(Self {
            neg: (self.neg ^ rhs.neg) && !mag.is_zero(),
            mag,
        })
    }

    #[inline]
    fn checked_mul_u512(self, rhs: U512) -> Option<Self> {
        let mag = self.mag.checked_mul(rhs)?;
        Some(Self {
            neg: self.neg && !mag.is_zero(),
            mag,
        })
    }
}

/// Evaluates the exact cancelled-cubic Gyro3 polynomial `F(L)` using `p_i = WAD*L - d_i`,
/// `d_i = (WAD - a)*L - WAD*b_i`, eliminating the leading `(WAD*L)^3` term identically:
/// `F(L) = (WAD*L)^2*(d0 + d1 + d2) - (WAD*L)*(d0*d1 + d0*d2 + d1*d2) + d0*d1*d2`.
///
/// Returns `(F(L), wl, wl_sq, s1, s2)` or `None` on intermediate 512-bit overflow.
#[inline]
fn gyro3_cancelled_cubic_terms(
    l: U512,
    one_minus_a: U512,
    [wb0, wb1, wb2]: [U512; 3],
) -> Option<(SignedU512, U512, U512, SignedU512, SignedU512)> {
    let oma_l = one_minus_a.checked_mul(l)?;
    let d0 = SignedU512::from_diff(oma_l, wb0);
    let d1 = SignedU512::from_diff(oma_l, wb1);
    let d2 = SignedU512::from_diff(oma_l, wb2);

    let s1 = SignedU512::checked_sum3(d0, d1, d2)?;
    let d01 = d0.checked_mul(d1)?;
    let d02 = d0.checked_mul(d2)?;
    let d12 = d1.checked_mul(d2)?;
    let s2 = SignedU512::checked_sum3(d01, d02, d12)?;
    let s3 = d01.checked_mul(d2)?;

    let wl = WAD_U512.checked_mul(l)?;
    let wl_sq = wl.checked_mul(wl)?;
    let term1 = s1.checked_mul_u512(wl_sq)?;
    let term2 = s2.checked_mul_u512(wl)?.neg();
    let f_val = SignedU512::checked_sum3(term1, term2, s3)?;
    Some((f_val, wl, wl_sq, s1, s2))
}

#[inline]
fn gyro3_cancelled_exact_nonneg(l: U512, one_minus_a: U512, wb: [U512; 3]) -> Option<bool> {
    let (f_val, _, _, _, _) = gyro3_cancelled_cubic_terms(l, one_minus_a, wb)?;
    Some(f_val.is_nonneg())
}

/// Stage-2 cancelled-cubic Newton-Raphson solver for the exact Gyro3 cubic `F(L) = 0` when
/// Stage 1 overflows `U512` (`(WAD * L)^3 >= 2^512`, e.g. tight-peg `$5B` or `1e14` supply pools).
///
/// Uses `p_i = WAD*L - d_i` with `d_i = (WAD - a)*L - WAD*b_i` so `(WAD*L)^3` cancels identically,
/// starts from the AM-GM upper bound `L_mean = ceil(WAD*(b0+b1+b2) / (3*(WAD-a))) >= L*` (keeping
/// `|d0+d1+d2|` small), and verifies the exact 1-wei bracket `(lo, hi)` before returning.
fn solve_gyro3_cancelled_cubic_newton(
    a: U512,
    [b0, b1, b2]: [U512; 3],
    lo_bound: U512,
    hi_bound: U512,
) -> Option<(U512, U512)> {
    let one = U512::from(1u64);
    let one_minus_a = WAD_U512.checked_sub(a)?;
    if one_minus_a.is_zero() {
        return None;
    }
    let three_oma = one_minus_a.checked_mul(U512::from(3u64))?;
    let two_a = a.checked_mul(U512::from(2u64))?;
    let wb0 = WAD_U512.checked_mul(b0)?;
    let wb1 = WAD_U512.checked_mul(b1)?;
    let wb2 = WAD_U512.checked_mul(b2)?;
    let wb = [wb0, wb1, wb2];

    let b_sum = b0.checked_add(b1)?.checked_add(b2)?;
    let hi_mean = mul_div_u512(b_sum, WAD_U512, three_oma, Rounding::Up).ok()?;
    let mut l = hi_mean.min(hi_bound).max(lo_bound);

    for _ in 0..64u8 {
        let (f_val, wl, wl_sq, s1, s2) = gyro3_cancelled_cubic_terms(l, one_minus_a, wb)?;
        if f_val.neg || f_val.mag.is_zero() {
            break;
        }
        // F'(L) = 3*(WAD - a)*(WAD*L)^2 + 2*a*(WAD*L)*S1 - a*S2 > 0 for all L >= L*.
        let d_term1 = SignedU512::from_u512(three_oma.checked_mul(wl_sq)?);
        let d_term2 = s1.checked_mul_u512(two_a.checked_mul(wl)?)?;
        let d_term3 = s2.checked_mul_u512(a)?.neg();
        let deriv = SignedU512::checked_sum3(d_term1, d_term2, d_term3)?;
        if deriv.neg || deriv.mag.is_zero() {
            return None;
        }
        let step = f_val.mag.checked_div(deriv.mag)?;
        if step.is_zero() {
            break;
        }
        let next = l.saturating_sub(step).max(lo_bound);
        if next >= l {
            break;
        }
        l = next;
    }

    // Exact integer bracket verification guaranteeing smallest `l >= lo_bound` with `F(l) >= 0`.
    for _ in 0..8u8 {
        if l >= hi_bound || gyro3_cancelled_exact_nonneg(l, one_minus_a, wb)? {
            break;
        }
        l = l.checked_add(one)?;
    }
    for _ in 0..8u8 {
        if l <= lo_bound {
            break;
        }
        let prev = l.checked_sub(one)?;
        if !gyro3_cancelled_exact_nonneg(prev, one_minus_a, wb)? {
            break;
        }
        l = prev;
    }

    if !gyro3_cancelled_exact_nonneg(l, one_minus_a, wb)? {
        return None;
    }
    if l > lo_bound && gyro3_cancelled_exact_nonneg(l.checked_sub(one)?, one_minus_a, wb)? {
        return None;
    }
    let lo_out = l.saturating_sub(one).max(lo_bound);
    Some((lo_out, l))
}

fn solve_gyro3_invariant(
    a: U512,
    b: [U512; 3],
    lo_bound: U512,
    hi_bound: U512,
) -> Result<(U512, U512), ProtocolError> {
    let one = U512::from(1u64);
    if hi_bound.saturating_sub(lo_bound) <= one {
        return Ok((lo_bound, hi_bound));
    }
    if let Some(bracket) = solve_gyro3_newton(a, b, lo_bound, hi_bound) {
        return Ok(bracket);
    }
    if let Some(bracket) = solve_gyro3_cancelled_cubic_newton(a, b, lo_bound, hi_bound) {
        return Ok(bracket);
    }

    // Stage 3 fallback: WAD-scaled 160-iteration binary search for extreme balances where even
    // the cancelled-cubic intermediate terms exceed 512 bits.
    let [b0, b1, b2] = b;
    let mut lo = lo_bound;
    let mut hi = hi_bound;
    for _ in 0..160u16 {
        if hi.saturating_sub(lo) <= one {
            break;
        }
        let mid = lo
            .checked_add(hi)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            >> 1;
        let v = mul_div_u512(mid, a, WAD_U512, Rounding::Down)?;
        let r0 = mul_div_u512(b0.saturating_add(v), WAD_U512, mid, Rounding::Down)?;
        let r1 = mul_div_u512(b1.saturating_add(v), WAD_U512, mid, Rounding::Down)?;
        let r2 = mul_div_u512(b2.saturating_add(v), WAD_U512, mid, Rounding::Down)?;
        let r01 = mul_div_u512(r0, r1, WAD_U512, Rounding::Down)?;
        let prod_wad = mul_div_u512(r01, r2, WAD_U512, Rounding::Down)?;
        if prod_wad > WAD_U512 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok((lo, hi))
}

/// Precomputes all input-independent `GyroE` (E-CLP) invariant & rotated-ellipse constants in
/// `I512`/`U512` (Steps 1-4 + direction coefficients + `term1 = a_e36 * r_scaled^2`).
#[expect(
    clippy::too_many_lines,
    reason = "complete exact E-CLP invariant r, virtual offsets (a, b), and direction ellipse setup"
)]
fn prepare_gyroe_state(
    view: &GyroPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
) -> Result<PreparedGyroE, ProtocolError> {
    let p = &view.params;
    if p.c.is_negative() || p.s.is_negative() || (p.c.is_zero() && p.s.is_zero()) {
        return Err(ProtocolError::InvalidParameters(
            "GyroE c and s must be non-negative and not both zero",
        ));
    }
    let wad_i = I256::try_from(WAD).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if p.lambda < wad_i || p.d_sq <= I256::ZERO {
        return Err(ProtocolError::InvalidParameters(
            "GyroE requires lambda >= 1e18 and d_sq > 0",
        ));
    }

    let x_u = scaled_balance(view, 0)?;
    let y_u = scaled_balance(view, 1)?;
    if x_u.is_zero() && y_u.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "GyroE pool has zero balances",
        });
    }

    let c_i = i256_to_i512(p.c);
    let s_i = i256_to_i512(p.s);
    let l_i = i256_to_i512(p.lambda);
    let u_i = i256_to_i512(p.u);
    let v_i = i256_to_i512(p.v);
    let w_i = i256_to_i512(p.w);
    let z_i = i256_to_i512(p.z);
    let d_sq_i = i256_to_i512(p.d_sq);
    let alpha_x = i256_to_i512(p.tau_alpha_x);
    let alpha_y = i256_to_i512(p.tau_alpha_y);
    let beta_x = i256_to_i512(p.tau_beta_x);
    let beta_y = i256_to_i512(p.tau_beta_y);

    let wad_i512 = I512::from_raw(WAD_U512);
    let xp_scale_u = one_xp_u512();
    let xp_scale_i = I512::from_raw(xp_scale_u);

    // 1. Compute chi = A^-1 * (a_bar, b_bar) in 1e38 precision:
    //    chi_x = (z + w * WAD / lambda) * ONE_XP / d_sq
    //    chi_y = (lambda * u / WAD + v) * ONE_XP / d_sq
    let w_div_l = signed_mul_div_i512(w_i, wad_i512, l_i)?;
    let num_chi_x = z_i
        .checked_add(w_div_l)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let chi_x = signed_mul_div_i512(num_chi_x, xp_scale_i, d_sq_i)?;

    let lu = signed_mul_div_i512(l_i, u_i, wad_i512)?;
    let num_chi_y = lu
        .checked_add(v_i)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let chi_y = signed_mul_div_i512(num_chi_y, xp_scale_i, d_sq_i)?;

    // 2. Compute A^-1 * t in units of t (1e18):
    //    at_x = ((c * x - s * y) * ONE_XP / d_sq) / lambda
    //    at_y = ((s * x + c * y) * ONE_XP / d_sq) / WAD
    let x_i = I512::try_from(x_u).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let y_i = I512::try_from(y_u).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let cx_minus_sy = c_i
        .checked_mul(x_i)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_sub(
            s_i.checked_mul(y_i)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let sx_plus_cy = s_i
        .checked_mul(x_i)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_add(
            c_i.checked_mul(y_i)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let at_x = signed_mul_div_i512(cx_minus_sy, xp_scale_i, d_sq_i)?
        .checked_div(l_i)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    let at_y = signed_mul_div_i512(sx_plus_cy, xp_scale_i, d_sq_i)?
        .checked_div(wad_i512)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;

    // 3. Solve invariant quadratic: (chi.chi - 1) * r^2 - 2 * (at.chi) * r + (at.at) = 0
    //    a_quad = (chi_x^2 + chi_y^2) / ONE_XP - ONE_XP  (1e38, > 0)
    //    b_quad = at_x * chi_x + at_y * chi_y            (t * 1e38)
    //    c_quad = (at_x^2 + at_y^2) * ONE_XP             (t^2 * 1e38)
    let chi_sq_u = chi_x
        .unsigned_abs()
        .checked_mul(chi_x.unsigned_abs())
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_add(
            chi_y
                .unsigned_abs()
                .checked_mul(chi_y.unsigned_abs())
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let chi_dot_xp = chi_sq_u
        .checked_div(xp_scale_u)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    if chi_dot_xp <= xp_scale_u {
        return Err(ProtocolError::InvalidParameters(
            "GyroE derived params have chi^T chi <= 1 (invalid alpha < beta range)",
        ));
    }
    let a_quad_u = chi_dot_xp.saturating_sub(xp_scale_u);

    let b_quad_i = at_x
        .checked_mul(chi_x)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_add(
            at_y.checked_mul(chi_y)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if b_quad_i <= I512::ZERO {
        return Err(ProtocolError::InvalidParameters(
            "GyroE invariant linear term <= 0",
        ));
    }
    let b_quad_u = b_quad_i.unsigned_abs();

    let at_sq_u = at_x
        .unsigned_abs()
        .checked_mul(at_x.unsigned_abs())
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_add(
            at_y.unsigned_abs()
                .checked_mul(at_y.unsigned_abs())
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let c_quad_u = at_sq_u
        .checked_mul(xp_scale_u)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let b_sq = b_quad_u
        .checked_mul(b_quad_u)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let a_c = a_quad_u
        .checked_mul(c_quad_u)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let disc = b_sq.saturating_sub(a_c);
    // Round r UP conservatively so the post-swap ellipse radius is >= pre-swap radius!
    let sqrt_disc = isqrt_u512_ceil(disc);
    let r = div_ceil_u512(
        b_quad_u
            .checked_add(sqrt_disc)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        a_quad_u,
    )?;

    // 4. Virtual offsets a = r * (c * lambda * tauBeta.x / WAD^2 + s * tauBeta.y / WAD) / ONE_XP
    //                    b = r * (-s * lambda * tauAlpha.x / WAD^2 + c * tauAlpha.y / WAD) / ONE_XP
    let cl_tbx = signed_mul_div_i512(
        c_i.checked_mul(l_i)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        beta_x,
        I512::from_raw(wad_sq_u512()),
    )?;
    let s_tby = signed_mul_div_i512(s_i, beta_y, wad_i512)?;
    let a_bar_xp = cl_tbx
        .checked_add(s_tby)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let neg_sl_tax = signed_mul_div_i512(
        s_i.checked_mul(l_i)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        alpha_x,
        I512::from_raw(wad_sq_u512()),
    )?;
    let c_tay = signed_mul_div_i512(c_i, alpha_y, wad_i512)?;
    let b_bar_xp = neg_sl_tax
        .checked_add(c_tay)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    if a_bar_xp <= I512::ZERO || b_bar_xp <= I512::ZERO {
        return Err(ProtocolError::InvalidParameters(
            "GyroE virtual offsets must be positive",
        ));
    }
    let off_a = mul_div_u512(r, a_bar_xp.unsigned_abs(), xp_scale_u, Rounding::Up)?;
    let off_b = mul_div_u512(r, b_bar_xp.unsigned_abs(), xp_scale_u, Rounding::Up)?;

    // 5. Solve rotated ellipse quadratic for new output reserve (rounded UP -> output DOWN).
    let cos_512 = u256_to_u512(p.c.unsigned_abs());
    let sin_512 = u256_to_u512(p.s.unsigned_abs());
    let lam_512 = u256_to_u512(p.lambda.unsigned_abs());
    let cos_sq = cos_512
        .checked_mul(cos_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let sin_sq = sin_512
        .checked_mul(sin_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let lam_sq = lam_512
        .checked_mul(lam_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let w2_u = wad_sq_u512();
    let d2_u = cos_sq
        .checked_add(sin_sq)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let cs_factor_e36 = mul_div_u512(
        cos_512
            .checked_mul(sin_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        lam_sq.saturating_sub(w2_u),
        lam_sq,
        Rounding::Down,
    )?;
    // r_scaled = r * (c^2 + s^2) / WAD^2
    let r_scaled = mul_div_u512(r, d2_u, w2_u, Rounding::Up)?;
    let zero_for_one = idx_in == 0 && idx_out == 1;
    let (bal_in_u512, bal_out_u512, off_in, off_out_u512, a_e36) = if zero_for_one {
        let a_y_e36 = mul_div_u512(sin_sq, w2_u, lam_sq, Rounding::Down)?
            .checked_add(cos_sq)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        (x_u, y_u, off_a, off_b, a_y_e36)
    } else {
        let a_x_e36 = mul_div_u512(cos_sq, w2_u, lam_sq, Rounding::Down)?
            .checked_add(sin_sq)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        (y_u, x_u, off_b, off_a, a_x_e36)
    };
    if a_e36.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    let off_in_i512 =
        I512::try_from(off_in).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let r_sq = r_scaled
        .checked_mul(r_scaled)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let term1 = a_e36
        .checked_mul(r_sq)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    Ok(PreparedGyroE {
        bal_in_u512,
        bal_out_u512,
        off_in_i512,
        off_out_u512,
        a_e36,
        cs_factor_e36,
        d2_u,
        lam_512,
        term1,
        zero_for_one,
    })
}

/// Evaluates the input-dependent final rotated ellipse quadratic step on [`PreparedGyroE`].
fn eval_gyroe_prepared(state: &PreparedGyroE, dx_scaled: U256) -> Result<U256, ProtocolError> {
    let dx_512 = u256_to_u512(dx_scaled);
    let in_new = state
        .bal_in_u512
        .checked_add(dx_512)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let cap_in = state
        .off_in_i512
        .checked_sub(
            I512::try_from(in_new).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    let other_abs = cap_in.unsigned_abs();
    // term2 = (d2_u * |other| / lambda_u)^2 (scale 1e36 * t^2)
    let dx_div_l = mul_div_u512(state.d2_u, other_abs, state.lam_512, Rounding::Up)?;
    let term2 = dx_div_l
        .checked_mul(dx_div_l)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if term2 > state.term1 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "GyroE swap exceeds ellipse price boundary",
        });
    }
    let sqrt_disc_e18 = isqrt_u512(state.term1.saturating_sub(term2));
    // q_e18 = cs_factor_e36 * other / WAD (signed!)
    let q_mag_e18 = mul_div_u512(state.cs_factor_e36, other_abs, WAD_U512, Rounding::Up)?;
    let numer_e18 = if cap_in.is_negative() {
        sqrt_disc_e18
            .checked_add(q_mag_e18)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
    } else if sqrt_disc_e18 > q_mag_e18 {
        sqrt_disc_e18.saturating_sub(q_mag_e18)
    } else {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "GyroE swap crossed beyond ellipse tangent boundary",
        });
    };
    // Round U DOWN so new_balance = offset - U rounds UP (conservative against trader).
    let cap_out = mul_div_u512(numer_e18, WAD_U512, state.a_e36, Rounding::Down)?;

    let out_new = state
        .off_out_u512
        .checked_sub(cap_out)
        .ok_or(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: if state.zero_for_one {
                "GyroE swap exceeds lower price bound alpha"
            } else {
                "GyroE swap exceeds upper price bound beta"
            },
        })?
        .checked_add(U512::from(1u64))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if out_new >= state.bal_out_u512 {
        return Ok(U256::ZERO);
    }
    let d_out = state.bal_out_u512.saturating_sub(out_new);
    if d_out >= state.bal_out_u512 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: if state.zero_for_one {
                "GyroE swap exceeds token1 scaled reserve"
            } else {
                "GyroE swap exceeds token0 scaled reserve"
            },
        });
    }
    u512_to_u256(d_out)
}

fn scaled_balance(view: &GyroPoolView<'_>, idx: usize) -> Result<U512, ProtocolError> {
    let bal = view
        .balances
        .get(idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Gyro balance out of bounds",
        ))?;
    let scale = view
        .scaling_factors
        .get(idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("Gyro scale out of bounds"))?;
    Ok(u256_to_u512(mul_wad_down(bal, scale)?))
}

fn signed_mul_div_i512(a: I512, b: I512, d: I512) -> Result<I512, ProtocolError> {
    if d.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    let neg = (a.is_negative() ^ b.is_negative()) ^ d.is_negative();
    let mag = mul_div_u512(
        a.unsigned_abs(),
        b.unsigned_abs(),
        d.unsigned_abs(),
        Rounding::Down,
    )?;
    let pos = I512::try_from(mag).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if neg {
        pos.checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        Ok(pos)
    }
}

fn i512_to_i256(val: I512) -> Result<I256, ProtocolError> {
    let mag_u256 = u512_to_u256(val.unsigned_abs())?;
    let pos =
        I256::try_from(mag_u256).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if val.is_negative() {
        pos.checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        Ok(pos)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{I256, U256, U512, Uint};
    use hpm_kernel::Rounding;
    use hpm_pool_state::GyroFlavor;
    use proptest::prelude::{ProptestConfig, prop_assert, prop_assert_eq, proptest};

    use super::{
        GyroEParams, GyroPoolView, WAD, WAD_U512, gyro3_exact_nonneg, mul_div_u512,
        quote_gyro_exact_in, solve_gyro3_cancelled_cubic_newton, solve_gyro3_invariant,
        solve_gyro3_newton,
    };

    type U1024 = Uint<1024, 16>;

    fn u512_to_u1024(v: U512) -> U1024 {
        let [l0, l1, l2, l3, l4, l5, l6, l7] = *v.as_limbs();
        U1024::from_limbs([l0, l1, l2, l3, l4, l5, l6, l7, 0, 0, 0, 0, 0, 0, 0, 0])
    }

    /// Exact 1024-bit evaluation of `(WAD * L)^3 >= (WAD*b0 + a*L)(WAD*b1 + a*L)(WAD*b2 + a*L)`
    /// (zero overflow across all realistic and Stage-1-overflowing balances).
    fn gyro3_u1024_exact_nonneg(l: U512, a: U512, [b0, b1, b2]: [U512; 3]) -> bool {
        let w = u512_to_u1024(WAD_U512);
        let l_1024 = u512_to_u1024(l);
        let a_1024 = u512_to_u1024(a);
        let al = a_1024 * l_1024;
        let p0 = w * u512_to_u1024(b0) + al;
        let p1 = w * u512_to_u1024(b1) + al;
        let p2 = w * u512_to_u1024(b2) + al;
        let wl = w * l_1024;
        wl * wl * wl >= p0 * p1 * p2
    }

    /// Exact 1024-bit binary search reference for the unique 1-wei Gyro3 cubic bracket.
    fn ref_gyro3_u1024_exact_bsearch(
        a: U512,
        b: [U512; 3],
        lo_bound: U512,
        hi_bound: U512,
    ) -> (U512, U512) {
        let one = U512::from(1u64);
        let mut lo = lo_bound;
        let mut hi = hi_bound;
        for _ in 0..256u16 {
            if hi.saturating_sub(lo) <= one {
                break;
            }
            let mid = (lo + hi) >> 1;
            if gyro3_u1024_exact_nonneg(mid, a, b) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        if gyro3_u1024_exact_nonneg(lo, a, b) {
            (lo, lo)
        } else {
            (lo, hi)
        }
    }

    fn gyro3_bounds(a: U512, [b0, b1, b2]: [U512; 3]) -> (U512, U512) {
        let one_minus_a = WAD_U512 - a;
        let b_min = b0.min(b1).min(b2);
        let b_max = b0.max(b1).max(b2);
        let lo_bound = mul_div_u512(b_min, WAD_U512, one_minus_a, Rounding::Down)
            .unwrap()
            .max(U512::ONE);
        let hi_bound = mul_div_u512(b_max, WAD_U512, one_minus_a, Rounding::Up)
            .unwrap()
            .max(lo_bound);
        (lo_bound, hi_bound)
    }

    /// Exact 160-iteration binary search reference over the exact Gyro3 cubic `F(L) >= 0`.
    fn ref_gyro3_exact_bsearch(
        a: U512,
        b: [U512; 3],
        lo_bound: U512,
        hi_bound: U512,
    ) -> (U512, U512) {
        let one = U512::from(1u64);
        let [b0, b1, b2] = b;
        let wb = [WAD_U512 * b0, WAD_U512 * b1, WAD_U512 * b2];
        let mut lo = lo_bound;
        let mut hi = hi_bound;
        for _ in 0..160u16 {
            if hi.saturating_sub(lo) <= one {
                break;
            }
            let mid = (lo + hi) >> 1;
            if gyro3_exact_nonneg(mid, a, wb).unwrap() {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        if gyro3_exact_nonneg(lo, a, wb).unwrap() {
            (lo, lo)
        } else {
            (lo, hi)
        }
    }

    #[derive(Clone, Copy)]
    enum Stage1Expect {
        FitsU512,
        OverflowsU512,
    }

    fn assert_gyro3_stage2_case(label: &str, b: [U512; 3], a: U512, expect_stage1: Stage1Expect) {
        let (lo_bound, hi_bound) = gyro3_bounds(a, b);
        let reference = ref_gyro3_u1024_exact_bsearch(a, b, lo_bound, hi_bound);
        let s1 = solve_gyro3_newton(a, b, lo_bound, hi_bound);
        assert_eq!(
            s1.is_some(),
            matches!(expect_stage1, Stage1Expect::FitsU512),
            "{label}: Stage 1 overflow expectation mismatch"
        );
        let s2 = solve_gyro3_cancelled_cubic_newton(a, b, lo_bound, hi_bound);
        assert!(
            s2.is_some(),
            "{label}: Stage 2 should converge without U512 overflow"
        );
        assert_eq!(
            s2.unwrap(),
            reference,
            "{label}: Stage 2 mismatch vs exact U1024"
        );
        let solved = solve_gyro3_invariant(a, b, lo_bound, hi_bound).unwrap();
        assert_eq!(solved, reference, "{label}: solve_gyro3_invariant mismatch");
        assert!(
            gyro3_u1024_exact_nonneg(solved.1, a, b),
            "{label}: F(hi) must be >= 0"
        );
        if solved.1 > lo_bound {
            assert!(
                !gyro3_u1024_exact_nonneg(solved.0, a, b),
                "{label}: F(lo) must be < 0"
            );
            assert_eq!(solved.1 - solved.0, U512::ONE, "{label}: 1-wei bracket");
        }
    }

    #[test]
    fn gyro3_cancelled_cubic_stage2_eliminates_overflow_cliff_and_matches_u1024_zero_wei() {
        let b5 = U512::from(5_000_000_000u128) * WAD_U512;
        let b14 = U512::from(100_000_000_000_000u128) * WAD_U512;
        let a_95 = U512::from(950_000_000_000_000_000u64);
        let a_99 = U512::from(990_000_000_000_000_000u64);
        let a_tight = U512::from(999_999_900_000_000_000u64);
        let cases: [(&str, [U512; 3], U512, Stage1Expect); 9] = [
            (
                "$100k a=0.95",
                [
                    U512::from(100_000u128) * WAD_U512,
                    U512::from(105_000u128) * WAD_U512,
                    U512::from(95_000u128) * WAD_U512,
                ],
                a_95,
                Stage1Expect::FitsU512,
            ),
            (
                "$5B a=0.9999999",
                [
                    b5,
                    U512::from(5_100_000_000u128) * WAD_U512,
                    U512::from(4_900_000_000u128) * WAD_U512,
                ],
                a_tight,
                Stage1Expect::OverflowsU512,
            ),
            (
                "1e14 a=0.99",
                [
                    b14,
                    U512::from(105_000_000_000_000u128) * WAD_U512,
                    U512::from(95_000_000_000_000u128) * WAD_U512,
                ],
                a_99,
                Stage1Expect::OverflowsU512,
            ),
            (
                "two-zero $5B a=0.9999999",
                [U512::ZERO, U512::ZERO, b5],
                a_tight,
                Stage1Expect::OverflowsU512,
            ),
            (
                "one-zero $5B a=0.9999999",
                [U512::ZERO, b5, b5],
                a_tight,
                Stage1Expect::OverflowsU512,
            ),
            (
                "two-zero 1e14 a=0.99",
                [U512::ZERO, U512::ZERO, b14],
                a_99,
                Stage1Expect::OverflowsU512,
            ),
            (
                "extreme-imbalance 1e14 a=0.99",
                [U512::from(1u64), b14, b14],
                a_99,
                Stage1Expect::OverflowsU512,
            ),
            (
                "tiny two-zero 1 wei",
                [U512::ZERO, U512::ZERO, U512::from(1u64)],
                a_95,
                Stage1Expect::FitsU512,
            ),
            (
                "balanced $5B a=0.9999999",
                [b5, b5, b5],
                a_tight,
                Stage1Expect::OverflowsU512,
            ),
        ];

        for (label, b, a, expect_stage1) in cases {
            assert_gyro3_stage2_case(label, b, a, expect_stage1);
        }
    }

    #[test]
    fn gyro3_stage3_fallback_and_tight_peg_quote_sanity() {
        // Ultra-large balances where even Stage 2 overflows U512 must fall back cleanly to Stage 3.
        let huge_scale = WAD_U512 * WAD_U512 * U512::from(10u64);
        let huge_b = [
            U512::from(100u64) * huge_scale,
            U512::from(110u64) * huge_scale,
            U512::from(90u64) * huge_scale,
        ];
        let huge_a = U512::from(999_999_900_000_000_000u64);
        let (lo_h, hi_h) = gyro3_bounds(huge_a, huge_b);
        assert!(
            solve_gyro3_newton(huge_a, huge_b, lo_h, hi_h).is_none(),
            "Stage 1 must overflow on 1e39 balances"
        );
        assert!(
            solve_gyro3_cancelled_cubic_newton(huge_a, huge_b, lo_h, hi_h).is_none(),
            "Stage 2 must overflow cleanly on 1e39 balances"
        );
        let (lo_s3, hi_s3) = solve_gyro3_invariant(huge_a, huge_b, lo_h, hi_h).unwrap();
        assert!(
            lo_s3 >= lo_h && lo_s3 <= hi_s3 && hi_s3 <= hi_h && hi_s3 - lo_s3 <= U512::ONE,
            "Stage 3 fallback must return a valid 1-wei bracket"
        );

        // End-to-end quote_gyro_exact_in sanity on $5B tight peg.
        let scales = [WAD, WAD, WAD];
        let bals_5b = [
            U256::from(5_000_000_000u128) * WAD,
            U256::from(5_100_000_000u128) * WAD,
            U256::from(4_900_000_000u128) * WAD,
        ];
        let view_5b = GyroPoolView {
            flavor: GyroFlavor::Gyro3,
            balances: &bals_5b,
            scaling_factors: &scales,
            swap_fee_wad: 1_000_000_000_000_000,
            params: GyroEParams {
                alpha: I256::try_from(999_999_900_000_000_000i128).unwrap(),
                beta: I256::ZERO,
                c: I256::ZERO,
                s: I256::ZERO,
                lambda: I256::ZERO,
                tau_alpha_x: I256::ZERO,
                tau_alpha_y: I256::ZERO,
                tau_beta_x: I256::ZERO,
                tau_beta_y: I256::ZERO,
                u: I256::ZERO,
                v: I256::ZERO,
                w: I256::ZERO,
                z: I256::ZERO,
                d_sq: I256::ZERO,
            },
        };
        let q = quote_gyro_exact_in(&view_5b, 0, 1, U256::from(10_000_000u128) * WAD).unwrap();
        assert!(
            q.amount_out > U256::from(9_980_000u128) * WAD
                && q.amount_out < U256::from(10_000_000u128) * WAD,
            "$5B tight-peg quote must be near 1:1 minus fee"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Checked integer Newton-Raphson (Stage 1 & Stage 2) for Gyro3 matches exact 160-iter
        /// binary search to 0 wei.
        #[test]
        fn gyro3_newton_matches_exact_binary_search_zero_wei(
            b0_u in 1_000u128..10_000_000_000u128,
            b1_u in 1_000u128..10_000_000_000u128,
            b2_u in 1_000u128..10_000_000_000u128,
            alpha_bps in 1_000u64..9_990u64,
        ) {
            let scale = U512::from(1_000_000_000_000u64);
            let b0 = U512::from(b0_u) * scale;
            let b1 = U512::from(b1_u) * scale;
            let b2 = U512::from(b2_u) * scale;
            let a = U512::from(alpha_bps) * (WAD_U512 / U512::from(10_000u64));
            let (lo_bound, hi_bound) = gyro3_bounds(a, [b0, b1, b2]);

            let newton = solve_gyro3_newton(a, [b0, b1, b2], lo_bound, hi_bound).unwrap();
            let cancelled =
                solve_gyro3_cancelled_cubic_newton(a, [b0, b1, b2], lo_bound, hi_bound).unwrap();
            let reference = ref_gyro3_exact_bsearch(a, [b0, b1, b2], lo_bound, hi_bound);
            prop_assert_eq!(newton, reference);
            prop_assert_eq!(cancelled, reference);
            prop_assert_eq!(
                solve_gyro3_invariant(a, [b0, b1, b2], lo_bound, hi_bound).unwrap(),
                reference
            );
        }

        /// Stage-2 cancelled-cubic Newton matches exact 1024-bit cubic root to 0 wei across
        /// large Stage-1-overflowing tight-peg and high-supply pools.
        #[test]
        fn gyro3_stage2_matches_u1024_exact_on_overflow_pools(
            b0_m in 1_000u128..100_000_000u128,
            b1_m in 1_000u128..100_000_000u128,
            b2_m in 1_000u128..100_000_000u128,
            oma_exp in 11u32..17u32,
        ) {
            let scale = U512::from(1_000_000u64) * WAD_U512;
            let b = [
                U512::from(b0_m) * scale,
                U512::from(b1_m) * scale,
                U512::from(b2_m) * scale,
            ];
            let oma = U512::from(10u64).pow(U512::from(oma_exp));
            let a = WAD_U512 - oma;
            let (lo_bound, hi_bound) = gyro3_bounds(a, b);
            if let Some(stage2) = solve_gyro3_cancelled_cubic_newton(a, b, lo_bound, hi_bound) {
                let reference = ref_gyro3_u1024_exact_bsearch(a, b, lo_bound, hi_bound);
                prop_assert_eq!(stage2, reference);
                prop_assert!(gyro3_u1024_exact_nonneg(stage2.1, a, b));
                if stage2.1 > lo_bound {
                    prop_assert!(!gyro3_u1024_exact_nonneg(stage2.0, a, b));
                }
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across GyroE, Gyro2, and Gyro3 over 1,000 randomized inputs"
    )]
    fn gyro_prepared_matches_unprepared_across_1000_randomized_inputs() {
        use alloy_primitives::{I256, U256};
        use hpm_pool_state::GyroFlavor;

        use super::{
            GyroEParams, GyroPoolView, PreparedGyro, derive_eclp_params, quote_gyro_exact_in,
        };
        use crate::math::fixed::WAD;

        let mut rng: u64 = 0xD1B5_4A32_D192_ED03;
        let gen_amounts = |state: &mut u64| -> Vec<U256> {
            let mut out = vec![
                U256::ZERO,
                U256::ONE,
                U256::from(100u64),
                U256::from(1_000_000u64),
                U256::from(10_000_000u64) * WAD,
            ];
            for i in 0..1_000usize {
                *state ^= *state << 13;
                *state ^= *state >> 7;
                *state ^= *state << 17;
                let r = *state;
                let amt = match i % 5 {
                    0 => U256::from(1 + (r % 10_000)),
                    1 => U256::from(1 + (r % 1_000_000)) * U256::from(1_000_000_000_000u64),
                    2 => U256::from(1 + (r % 200_000)) * WAD,
                    3 => U256::from(1 + (r % 1_500_000)) * WAD,
                    _ => U256::from(1 + (r % 6_000_000)) * WAD,
                };
                out.push(amt);
            }
            out
        };

        // 1. GyroE (with asymmetric balances and non-unit scaling factors)
        let c = I256::try_from(707_106_781_186_547_524i128).unwrap();
        let s = I256::try_from(707_106_781_186_547_524i128).unwrap();
        let alpha = I256::try_from(950_000_000_000_000_000i128).unwrap();
        let beta = I256::try_from(1_050_000_000_000_000_000i128).unwrap();
        let lambda = I256::try_from(2_000_000_000_000_000_000i128).unwrap();
        let eclp = derive_eclp_params(c, s, alpha, beta, lambda).unwrap();
        let bal_e = [
            U256::from(1_200_000u64) * WAD,
            U256::from(950_000u64) * U256::from(1_000_000u64),
        ];
        let scales_e = [WAD, U256::from(1_000_000_000_000u64) * WAD];
        let view_e = GyroPoolView {
            flavor: GyroFlavor::GyroE,
            balances: &bal_e,
            scaling_factors: &scales_e,
            swap_fee_wad: 1_000_000_000_000_000,
            params: eclp,
        };
        for (idx_in, idx_out) in [(0usize, 1usize), (1, 0)] {
            let prepared = PreparedGyro::prepare(&view_e, idx_in, idx_out).expect("prepare gyroe");
            let amts = gen_amounts(&mut rng);
            for (i, &raw) in amts.iter().enumerate() {
                let amt = if idx_in == 1 {
                    raw / U256::from(1_000_000_000_000u64)
                } else {
                    raw
                };
                let unprep = quote_gyro_exact_in(&view_e, idx_in, idx_out, amt);
                let prep = prepared.quote(amt);
                assert_eq!(
                    (
                        prep.as_ref().ok(),
                        prep.as_ref().err().map(core::mem::discriminant),
                    ),
                    (
                        unprep.as_ref().ok(),
                        unprep.as_ref().err().map(core::mem::discriminant),
                    ),
                    "GyroE mismatch dir={idx_in}->{idx_out} i={i} amt={amt}"
                );
            }
        }

        // 2. Gyro2
        let mut params2 = GyroEParams::zeroed();
        params2.alpha = I256::try_from(950_000_000_000_000_000i128).unwrap();
        params2.beta = I256::try_from(1_050_000_000_000_000_000i128).unwrap();
        let bal_2 = [
            U256::from(1_000_000u64) * WAD,
            U256::from(1_100_000u64) * WAD,
        ];
        let scales_2 = [WAD, WAD];
        let view_2 = GyroPoolView {
            flavor: GyroFlavor::Gyro2,
            balances: &bal_2,
            scaling_factors: &scales_2,
            swap_fee_wad: 500_000_000_000_000,
            params: params2,
        };
        for (idx_in, idx_out) in [(0usize, 1usize), (1, 0)] {
            let prepared = PreparedGyro::prepare(&view_2, idx_in, idx_out).expect("prepare gyro2");
            let amts = gen_amounts(&mut rng);
            for (i, &amt) in amts.iter().enumerate() {
                let unprep = quote_gyro_exact_in(&view_2, idx_in, idx_out, amt);
                let prep = prepared.quote(amt);
                assert_eq!(
                    (
                        prep.as_ref().ok(),
                        prep.as_ref().err().map(core::mem::discriminant),
                    ),
                    (
                        unprep.as_ref().ok(),
                        unprep.as_ref().err().map(core::mem::discriminant),
                    ),
                    "Gyro2 mismatch dir={idx_in}->{idx_out} i={i} amt={amt}"
                );
            }
        }

        // 3. Gyro3
        let mut params3 = GyroEParams::zeroed();
        params3.alpha = I256::try_from(980_000_000_000_000_000i128).unwrap();
        let bal_3 = [
            U256::from(1_000_000u64) * WAD,
            U256::from(1_200_000u64) * WAD,
            U256::from(900_000u64) * WAD,
        ];
        let scales_3 = [WAD, WAD, WAD];
        let view_3 = GyroPoolView {
            flavor: GyroFlavor::Gyro3,
            balances: &bal_3,
            scaling_factors: &scales_3,
            swap_fee_wad: 800_000_000_000_000,
            params: params3,
        };
        for (idx_in, idx_out) in [(0usize, 1usize), (1, 2), (2, 0)] {
            let prepared = PreparedGyro::prepare(&view_3, idx_in, idx_out).expect("prepare gyro3");
            let amts = gen_amounts(&mut rng);
            for (i, &amt) in amts.iter().enumerate() {
                let unprep = quote_gyro_exact_in(&view_3, idx_in, idx_out, amt);
                let prep = prepared.quote(amt);
                assert_eq!(
                    (
                        prep.as_ref().ok(),
                        prep.as_ref().err().map(core::mem::discriminant),
                    ),
                    (
                        unprep.as_ref().ok(),
                        unprep.as_ref().err().map(core::mem::discriminant),
                    ),
                    "Gyro3 mismatch dir={idx_in}->{idx_out} i={i} amt={amt}"
                );
            }
        }
    }
}

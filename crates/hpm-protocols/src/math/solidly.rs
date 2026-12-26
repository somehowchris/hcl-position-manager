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
const WAD_U64: u64 = 1_000_000_000_000_000_000;

#[derive(Clone, Copy)]
struct Recip64 {
    shift: u32,
    d_norm: u64,
    v: u64,
}

const RECIP_PPM: Recip64 = Recip64 {
    shift: 44,
    d_norm: 0xf424_0000_0000_0000,
    v: 0x0c6f_7a0b_5ed8_d36b,
};
const RECIP_WAD: Recip64 = Recip64 {
    shift: 4,
    d_norm: 0xde0b_6b3a_7640_0000,
    v: 0x2725_dd1d_243a_ba0e,
};

#[inline]
const fn split_u128(value: u128) -> (u64, u64) {
    let bytes = value.to_le_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    (lo, hi)
}

#[inline]
fn join_u128(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
fn udiv_2by1_norm(u1: u64, u0: u64, d: u64, v: u64) -> (u64, u64) {
    let (p_lo, p_hi) = split_u128(u128::from(u1).wrapping_mul(u128::from(v)));
    let (q0, carry) = p_lo.overflowing_add(u0);
    let mut q1 = p_hi
        .wrapping_add(u1)
        .wrapping_add(u64::from(carry))
        .wrapping_add(1);
    let mut rem = u0.wrapping_sub(q1.wrapping_mul(d));
    if rem > q0 {
        q1 = q1.wrapping_sub(1);
        rem = rem.wrapping_add(d);
    }
    if rem >= d {
        q1 = q1.wrapping_add(1);
        rem = rem.wrapping_sub(d);
    }
    (q1, rem)
}

#[inline]
const fn shl_limbs_4([l0, l1, l2, l3]: [u64; 4], shift: u32) -> [u64; 5] {
    if shift == 0 {
        return [l0, l1, l2, l3, 0];
    }
    let inv = 64u32.wrapping_sub(shift);
    [
        l0.wrapping_shl(shift),
        l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
        l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
        l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
        l3.wrapping_shr(inv),
    ]
}

#[inline]
fn mul_u128_wide(lhs: u128, rhs: u128) -> [u64; 4] {
    let (a0, a1) = split_u128(lhs);
    let (b0, b1) = split_u128(rhs);
    let (p00_lo, p00_hi) = split_u128(u128::from(a0).wrapping_mul(u128::from(b0)));
    let p01 = u128::from(a0).wrapping_mul(u128::from(b1));
    let p10 = u128::from(a1).wrapping_mul(u128::from(b0));
    let (p11_lo, p11_hi) = split_u128(u128::from(a1).wrapping_mul(u128::from(b1)));
    let (mid1, c1) = p01.overflowing_add(p10);
    let (mid2, c2) = mid1.overflowing_add(u128::from(p00_hi));
    let (r1, mid_hi) = split_u128(mid2);
    let (r2, c3) = p11_lo.overflowing_add(mid_hi);
    let r3 = p11_hi
        .wrapping_add(u64::from(c1))
        .wrapping_add(u64::from(c2))
        .wrapping_add(u64::from(c3));
    [p00_lo, r1, r2, r3]
}

impl Recip64 {
    #[inline]
    fn div_u256_limbs(self, limbs: [u64; 4]) -> U256 {
        let [l0, l1, l2, l3] = limbs;
        if (l2 | l3) == 0 {
            let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
            let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
                (0, u1)
            } else {
                udiv_2by1_norm(u2, u1, self.d_norm, self.v)
            };
            let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
            return U256::from_limbs([q0, q1, 0, 0]);
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, self.shift);
        let (q3, r3) = if u4 == 0 && u3 < self.d_norm {
            (0, u3)
        } else {
            udiv_2by1_norm(u4, u3, self.d_norm, self.v)
        };
        let (q2, r2) = if r3 == 0 && u2 < self.d_norm {
            (0, u2)
        } else {
            udiv_2by1_norm(r3, u2, self.d_norm, self.v)
        };
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        U256::from_limbs([q0, q1, q2, q3])
    }
}

/// Exact `floor(lhs * rhs / WAD)` using compile-time `RECIP_WAD` (zero hardware `div`s).
#[inline]
fn mul_wad_down_fast(lhs: U256, rhs: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *lhs.as_limbs();
    let [b0, b1, b2, b3] = *rhs.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        if (a1 | b1) == 0 {
            let prod = u128::from(a0).wrapping_mul(u128::from(b0));
            let (p0, p1) = split_u128(prod);
            return Ok(RECIP_WAD.div_u256_limbs([p0, p1, 0, 0]));
        }
        let prod = mul_u128_wide(join_u128(a0, a1), join_u128(b0, b1));
        return Ok(RECIP_WAD.div_u256_limbs(prod));
    }
    mul_wad_down(lhs, rhs)
}

#[inline]
fn mul_ppm_down_fast(amount: U256, fee_ppm: u32) -> Result<U256, ProtocolError> {
    if fee_ppm == 0 {
        return Ok(U256::ZERO);
    }
    let [a0, a1, a2, a3] = *amount.as_limbs();
    if (a2 | a3) == 0 {
        let prod = mul_u128_wide(join_u128(a0, a1), u128::from(fee_ppm));
        return Ok(RECIP_PPM.div_u256_limbs(prod));
    }
    mul_div_down(amount, U256::from(fee_ppm), PPM_DENOM)
}

#[inline]
fn mul_wad_div_down_fast(diff: U256, deriv: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *diff.as_limbs();
    let [d0, d1, d2, d3] = *deriv.as_limbs();
    if (a2 | a3 | d2 | d3) == 0 && (d0 | d1) != 0 {
        if let Some(num) = join_u128(a0, a1).checked_mul(u128::from(WAD_U64)) {
            let den = join_u128(d0, d1);
            return Ok(U256::from(num.checked_div(den).unwrap_or(0)));
        }
        if let Some(num) = diff.checked_mul(WAD) {
            return Ok(num.checked_div(deriv).unwrap_or(U256::ZERO));
        }
    }
    mul_div_down(diff, WAD, deriv)
}

#[inline]
fn mul_wad_div_up_fast(diff: U256, deriv: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *diff.as_limbs();
    let [d0, d1, d2, d3] = *deriv.as_limbs();
    if (a2 | a3 | d2 | d3) == 0 && (d0 | d1) != 0 {
        if let Some(num) = join_u128(a0, a1).checked_mul(u128::from(WAD_U64)) {
            let den = join_u128(d0, d1);
            return Ok(U256::from(num.div_ceil(den)));
        }
        if let Some(num) = diff.checked_mul(WAD) {
            let (q, r) = num.div_rem(deriv);
            return if r.is_zero() {
                Ok(q)
            } else {
                q.checked_add(U256::ONE)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))
            };
        }
    }
    mul_div_up(diff, WAD, deriv)
}

#[inline]
fn scale_to_wad_fast(val: U256, dec_scale: U256) -> Result<U256, ProtocolError> {
    if dec_scale == WAD {
        return Ok(val);
    }
    let [s0, s1, s2, s3] = *dec_scale.as_limbs();
    if (s1 | s2 | s3) == 0 && s0 != 0 && WAD_U64.wrapping_rem(s0) == 0 {
        let factor = WAD_U64.checked_div(s0).unwrap_or(1);
        if let Some(scaled) = val.checked_mul(U256::from(factor)) {
            return Ok(scaled);
        }
    }
    mul_div_down(val, WAD, dec_scale)
}

/// Computes the Solidly stable invariant `k(x, y) = (x*y/1e18) * ((x^2 + y^2)/1e18) / 1e18`
/// where `x` and `y` are already normalized to 18-decimal WAD units.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 256-bit overflow.
pub fn stable_k_wad(x_wad: U256, y_wad: U256) -> Result<U256, ProtocolError> {
    let x2 = mul_wad_down_fast(x_wad, x_wad)?;
    stable_k_wad_with_x2(x_wad, x2, y_wad)
}

/// Computes `k(x0, y)` reusing precomputed `x2 = mul_wad_down(x0, x0)`.
#[inline]
fn stable_k_wad_with_x2(x0: U256, x2: U256, y: U256) -> Result<U256, ProtocolError> {
    let a = mul_wad_down_fast(x0, y)?;
    let y2 = mul_wad_down_fast(y, y)?;
    let b = x2
        .checked_add(y2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    mul_wad_down_fast(a, b)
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
    let x2 = mul_wad_down_fast(x0, x0)?;
    let x3 = mul_wad_down_fast(x0, x2)?;

    let mut y = y_init;
    let one = U256::from(1u64);
    let three = U256::from(3u64);
    let mut converged = false;

    for _ in 0..MAX_SOLIDLY_ITERS {
        let xy_wad = mul_wad_down_fast(x0, y)?;
        let y2 = mul_wad_down_fast(y, y)?;
        let sq_sum = x2
            .checked_add(y2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let k = mul_wad_down_fast(xy_wad, sq_sum)?;
        let deriv = mul_wad_down_fast(x0, y2)?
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
            let step = mul_wad_div_up_fast(diff, deriv)?.max(one);
            y = y
                .checked_add(step)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        } else {
            let diff = k
                .checked_sub(xy)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let step = mul_wad_div_down_fast(diff, deriv)?;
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
    let fee_paid = mul_ppm_down_fast(amount_in, fee_ppm)?;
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
    let fee_paid = mul_ppm_down_fast(amount_in, fee_ppm)?;
    let amount_in_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    let x_norm = scale_to_wad_fast(reserve_in, dec_in_scale)?;
    let y_norm = scale_to_wad_fast(reserve_out, dec_out_scale)?;
    let dx_norm = scale_to_wad_fast(amount_in_net, dec_in_scale)?;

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
    let amount_out = if dec_out_scale == WAD {
        out_norm
    } else {
        mul_wad_down_fast(out_norm, dec_out_scale)?
    };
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

    #[test]
    fn solidly_scale_to_wad_non_standard_decimals_and_extreme_drain_match_reference() {
        let val = U256::from(987_654_321_012_345_678u64);
        // Test 10^0, 10^6, 10^8, 10^18, 10^24 (> WAD), and non-power-of-10 scale 3*10^6.
        for scale in [
            U256::from(1u64),
            U256::from(1_000_000u64),
            U256::from(100_000_000u64),
            WAD,
            U256::from(10u64).pow(U256::from(24u64)),
            U256::from(3_000_000u64),
        ] {
            assert_eq!(
                super::scale_to_wad_fast(val, scale).unwrap(),
                mul_div_down(val, WAD, scale).unwrap(),
                "scale_to_wad mismatch for scale={scale}"
            );
        }

        // Extreme 50:1 imbalance and 95% drain parity across mixed decimal scales.
        let r0 = U256::from(50_000_000u64) * U256::from(1_000_000u64); // 6 dec
        let r1 = U256::from(1_000_000u64) * WAD; // 18 dec
        let dx = U256::from(80_000_000u64) * U256::from(1_000_000u64);
        let q = quote_solidly_exact_in(
            SolidlyCurveKind::Stable,
            r0,
            r1,
            U256::from(1_000_000u64),
            WAD,
            dx,
            500,
        )
        .unwrap();
        let fee_ref = mul_div_down(dx, U256::from(500u64), super::PPM_DENOM).unwrap();
        let x0 = mul_div_down(r0, WAD, U256::from(1_000_000u64)).unwrap();
        let y0 = r1;
        let dx_norm = mul_div_down(dx - fee_ref, WAD, U256::from(1_000_000u64)).unwrap();
        let xy = stable_k_wad(x0, y0).unwrap();
        let y_ref = ref_solve_stable_y(x0 + dx_norm, xy, y0).unwrap();
        assert_eq!(q.fee_paid, fee_ref);
        assert_eq!(q.amount_out, y0 - y_ref);
    }
}

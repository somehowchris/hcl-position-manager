//! Integer arithmetic for the deployed TwoCrypto-NG and TriCrypto-NG swap views.

use alloy_primitives::{U256, U512};
use hpm_kernel::{KernelMathError, Rounding};
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::curve_ng::{FEE_DENOM, MAX_NEWTON_ITERS};
use crate::math::fixed::{
    I512, WAD, WAD_U512, isqrt_u512, mul_div_down, mul_div_u512, u256_to_u512, u512_to_u256,
};

/// Curve `CryptoSwap` amplification multiplier (`A_MULTIPLIER = 10_000`).
pub const CRYPTO_A_MULTIPLIER: u64 = 10_000;
/// Estimated execution gas for a Curve `CryptoSwap` / TwoCrypto-NG / TriCrypto-NG swap.
pub const CURVE_CRYPTO_SWAP_GAS: u64 = 210_000;
/// Maximum coins supported by Curve `CryptoSwap` (`2` for `TwoCrypto`, `3` for `TriCrypto`).
pub const MAX_CRYPTO_COINS: usize = 3;

/// Borrowed Curve `CryptoSwap` / TwoCrypto-NG / TriCrypto-NG pool state matching `CurveCryptoSoA`.
#[derive(Clone, Copy, Debug)]
pub struct CurveCryptoPoolView<'a> {
    /// Raw per-coin token balances (`len` must be `2` or `3`).
    pub balances: &'a [U256],
    /// Per-coin price scales (`1e18` precision; coin 0 = `1e18`, coin `k >= 1` = `price_scale(k - 1)`).
    pub price_scale: &'a [U256],
    /// Per-coin decimal precision multipliers (`10^(18 - decimals)`).
    pub precisions: &'a [U256],
    /// Hydrated `A()`, already scaled by `N^N * A_MULTIPLIER` (Vyper `ANN`).
    pub a: U256,
    /// `CryptoSwap` `gamma` parameter (`1e18` precision).
    pub gamma: U256,
    /// Cached invariant `D` (`1e18` precision; recomputed via [`newton_d`] when zero).
    pub d: U256,
    /// Mid-peg swap fee (`1e10` scale).
    pub mid_fee: u64,
    /// Out-of-peg swap fee (`1e10` scale).
    pub out_fee: u64,
    /// Dynamic fee transition parameter `fee_gamma` (`1e18` precision).
    pub fee_gamma: U256,
    /// Admin fee fraction of swap fee (`1e10` scale).
    pub admin_fee: u64,
}

/// Exact output and updated coin balances for a Curve `CryptoSwap` exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurveCryptoSwapQuote {
    /// Exact input amount consumed in coin `i`.
    pub amount_in: U256,
    /// Exact net output amount received in coin `j` (strictly rounded down).
    pub amount_out: U256,
    /// Dynamic swap fee charged in coin `j` raw units (rounded down).
    pub fee_paid: U256,
    /// Notional admin share of the fee, retained in the reserve during the swap.
    pub admin_fee_paid: U256,
    /// Effective dynamic fee rate (`1e10` scale) applied to this swap.
    pub effective_fee_e10: u64,
    /// Updated pool balance for coin `i`.
    pub new_balance_in: U256,
    /// Updated pool balance for coin `j`.
    pub new_balance_out: U256,
}

/// Computes the invariant with the deployed NG `newton_D` arithmetic and a zero K0 seed.
///
/// # Errors
///
/// Returns a parameter, arithmetic, or convergence error when the invariant cannot be solved.
pub fn newton_d(ann: U256, gamma: U256, xp: &[U256]) -> Result<U256, ProtocolError> {
    check_amplification(ann, gamma, xp.len())?;
    let mut sorted: SmallVec<[U512; MAX_CRYPTO_COINS]> =
        xp.iter().copied().map(u256_to_u512).collect();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    if sorted.contains(&U512::ZERO) {
        return Ok(U256::ZERO);
    }
    let n = U512::from(sorted.len());
    let mut d = match sorted.as_slice() {
        [x, y]
            if *x >= U512::from(1_000_000_000u64)
                && *x <= MAX_D
                && *y * WAD_U512 / *x >= U512::from(100_000_000_000_000u64) =>
        {
            n * isqrt_u512(*x * *y)
        }
        [x, y, z] if *x <= MAX_D * U512::from(100) => {
            n * curve_cbrt(*x * *y / WAD_U512 * *z / WAD_U512)
        }
        _ => return Err(UNSAFE_BALANCES),
    };
    let sum: U512 = sorted.iter().copied().sum();
    let ann = u256_to_u512(ann);
    let gamma = u256_to_u512(gamma);
    let tolerance = U512::from(100_000_000_000_000u64);
    for _ in 0..MAX_NEWTON_ITERS {
        if d.is_zero() {
            return Err(UNSAFE_BALANCES);
        }
        let previous = d;
        // TwoCrypto applies N² before the first division. TriCrypto applies N at each coin.
        let k0 = if let [x, y] = sorted.as_slice() {
            WAD_U512 * n * n * *x / d * *y / d
        } else {
            sorted.iter().fold(WAD_U512, |k, x| k * n * *x / d)
        };
        // The deployed iteration assumes the invariant is near the geometric mean.
        if k0.is_zero() || k0 > U512::from(100) * WAD_U512 {
            return Err(UNSAFE_BALANCES);
        }
        let g = (gamma + WAD_U512).abs_diff(k0) + U512::ONE;
        let mul1 = invariant_multiplier(d, gamma, g, ann);
        let mul2 = U512::from(2) * WAD_U512 * n * k0 / g;
        let derivative = (sum + sum * mul2 / WAD_U512 + mul1 * n / k0)
            .checked_sub(mul2 * d / WAD_U512)
            .filter(|value| !value.is_zero())
            .ok_or(UNSAFE_BALANCES)?;
        let plus = d * (derivative + sum) / derivative;
        let shift = d * (mul1 / derivative) / WAD_U512 * WAD_U512.abs_diff(k0) / k0;
        let minus = d * d / derivative;
        let minus = if k0 < WAD_U512 {
            minus + shift
        } else {
            minus.checked_sub(shift).ok_or(UNSAFE_BALANCES)?
        };
        d = if plus > minus {
            plus - minus
        } else {
            (minus - plus) / U512::from(2)
        };
        if d.abs_diff(previous) * tolerance < d.max(U512::from(10_000_000_000_000_000u64)) {
            if d.is_zero() {
                return Err(UNSAFE_BALANCES);
            }
            let bounds = if sorted.len() == 2 {
                (
                    U512::from(10_000_000_000_000_000u64) / n,
                    WAD_U512 * U512::from(100) / n,
                )
            } else {
                (
                    U512::from(9_999_999_999_999_999u64),
                    WAD_U512 * U512::from(100),
                )
            };
            for &x in &sorted {
                check_fraction(x * WAD_U512 / d, bounds)?;
            }
            return u512_to_u256(d);
        }
    }
    Err(non_convergence())
}

// 10^33, the upper bound for the deployed get_y solvers.
const MAX_D: U512 = U512::from_limbs([
    4_089_650_035_136_921_600,
    54_210_108_624_275,
    0,
    0,
    0,
    0,
    0,
    0,
]);
const UNSAFE_BALANCES: ProtocolError =
    ProtocolError::InvalidParameters("Curve CryptoSwap balances outside the math domain");

fn check_amplification(ann: U256, gamma: U256, coins: usize) -> Result<(), ProtocolError> {
    let (min_a, max_a, max_gamma) = match coins {
        2 => (4_000u64, 40_000_000u64, 199_000_000_000_000_000u64),
        3 => (2_700u64, 270_000_000u64, 50_000_000_000_000_000u64),
        _ => {
            return Err(ProtocolError::InvalidParameters(
                "Curve CryptoSwap supports 2 or 3 coins only",
            ));
        }
    };
    if !(U256::from(min_a)..=U256::from(max_a)).contains(&ann)
        || !(U256::from(10_000_000_000u64)..=U256::from(max_gamma)).contains(&gamma)
    {
        return Err(ProtocolError::InvalidParameters(
            "Curve CryptoSwap A or gamma outside the math domain",
        ));
    }
    Ok(())
}

fn check_fraction(value: U512, (lower, upper): (U512, U512)) -> Result<(), ProtocolError> {
    if (lower..=upper).contains(&value) {
        Ok(())
    } else {
        Err(UNSAFE_BALANCES)
    }
}

const fn non_convergence() -> ProtocolError {
    ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    }
}

fn invariant_multiplier(d: U512, gamma: U512, g: U512, ann: U512) -> U512 {
    WAD_U512 * d / gamma * g / gamma * g * U512::from(CRYPTO_A_MULTIPLIER) / ann
}

// Curve's scaled cube root uses seven iterations and rescales large inputs after rounding.
fn curve_cbrt(value: U512) -> U512 {
    let cutoff = U512::from_limbs([
        14_562_287_877_669_245_909,
        5_208_750_325_433_214_395,
        340,
        0,
        0,
        0,
        0,
        0,
    ]);
    let (scaled, scale) = if value >= cutoff * WAD_U512 {
        (value, U512::from(1_000_000_000_000u64))
    } else if value >= cutoff {
        (value * WAD_U512, U512::from(1_000_000u64))
    } else {
        (value * WAD_U512 * WAD_U512, U512::ONE)
    };
    let log2 = scaled.bit_len().saturating_sub(1);
    let mantissa = match log2 % 3 {
        0 => 1_000_000u64,
        1 => 1_260_000,
        _ => 1_587_600,
    };
    let mut root = (U512::ONE << (log2 / 3)) * U512::from(mantissa) / U512::from(1_000_000);
    for _ in 0..7 {
        if root.is_zero() {
            return U512::ZERO;
        }
        root = (root * U512::from(2) + scaled / (root * root)) / U512::from(3);
    }
    root * scale
}

/// Computes the post-swap normalized balance using the deployed NG `get_y` solver.
///
/// # Errors
///
/// Returns a parameter, arithmetic, or convergence error for an invalid state.
pub fn newton_y(
    ann: U256,
    gamma: U256,
    xp: &[U256],
    d: U256,
    coin_out_idx: usize,
) -> Result<U256, ProtocolError> {
    check_amplification(ann, gamma, xp.len())?;
    let d = u256_to_u512(d);
    if !(U512::from(100_000_000_000_000_000u64)..=MAX_D).contains(&d) || coin_out_idx >= xp.len() {
        return Err(UNSAFE_BALANCES);
    }
    let mut other: SmallVec<[U512; 2]> = xp
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != coin_out_idx)
        .map(|(_, x)| u256_to_u512(*x))
        .collect();
    let ann = u256_to_u512(ann);
    let gamma = u256_to_u512(gamma);
    let wad_sq = WAD_U512 * WAD_U512;
    let three_bounds = (
        U512::from(10_000_000_000_000_000u64),
        WAD_U512 * U512::from(100),
    );
    let (y, bounds) = match other.as_slice() {
        [x] => {
            let limit = WAD_U512 * U512::from(100) * U512::from(20_000_000_000_000_000u64)
                / gamma.max(U512::from(20_000_000_000_000_000u64));
            check_fraction(WAD_U512 * U512::from(2) * *x / d, (wad_sq / limit, limit))?;
            (
                cubic_y(twocrypto_coefficients(ann, gamma, d, *x)?, d, *x, None)?,
                (wad_sq / U512::from(2) / limit, limit / U512::from(2)),
            )
        }
        [x, z] => {
            for value in [*x, *z] {
                check_fraction(WAD_U512 * value / d, three_bounds)?;
            }
            (
                cubic_y(
                    tricrypto_coefficients(ann, gamma, d, *x, *z)?,
                    d,
                    *x,
                    Some(*z),
                )?,
                three_bounds,
            )
        }
        _ => return Err(UNSAFE_BALANCES),
    };
    let (y, bounds) = if let Some(y) = y {
        let bounds = if xp.len() == 3 {
            (three_bounds.0 - U512::ONE, three_bounds.1)
        } else {
            bounds
        };
        (y, bounds)
    } else {
        other.sort_unstable();
        (iterative_y(ann, gamma, &other, d)?, bounds)
    };
    check_fraction(y * WAD_U512 / d, bounds)?;
    u512_to_u256(y)
}

fn iterative_y(ann: U512, gamma: U512, ascending: &[U512], d: U512) -> Result<U512, ProtocolError> {
    let n = U512::from(ascending.len() + 1);
    let mut y = match ascending {
        [x] => d * d / (*x * n * n),
        [x, z] => (d / n * d / (*x * n)) * d / (*z * n),
        _ => return Err(UNSAFE_BALANCES),
    };
    let largest = ascending.last().copied().ok_or(UNSAFE_BALANCES)?;
    let precision = U512::from(100_000_000_000_000u64);
    let tolerance = (largest.max(d) / precision).max(U512::from(100));
    let sum: U512 = ascending.iter().copied().sum();
    let k0_initial = ascending.iter().rev().fold(WAD_U512, |k, x| k * *x * n / d);
    for _ in 0..MAX_NEWTON_ITERS {
        let previous = y;
        let k0 = k0_initial * y * n / d;
        if k0.is_zero() || k0 > U512::from(100) * WAD_U512 {
            return Err(UNSAFE_BALANCES);
        }
        let current_sum = sum + y;
        let gamma_distance = (gamma + WAD_U512).abs_diff(k0) + U512::ONE;
        let mul1 = invariant_multiplier(d, gamma, gamma_distance, ann);
        let mul2 = WAD_U512 + U512::from(2) * WAD_U512 * k0 / gamma_distance;
        let Some(y_derivative) = (WAD_U512 * y + current_sum * mul2 + mul1).checked_sub(d * mul2)
        else {
            y = previous / U512::from(2);
            continue;
        };
        let derivative = y_derivative / y;
        if derivative.is_zero() {
            return Err(UNSAFE_BALANCES);
        }
        let base = mul1 / derivative;
        let plus = (y_derivative + WAD_U512 * d) / derivative + base * WAD_U512 / k0;
        let minus = base + WAD_U512 * current_sum / derivative;
        y = plus
            .checked_sub(minus)
            .unwrap_or_else(|| previous / U512::from(2));
        if previous.abs_diff(y) < tolerance.max(y / precision) {
            return Ok(y);
        }
    }
    Err(non_convergence())
}

#[derive(Clone, Copy)]
enum CryptoFlavor {
    Two,
    Three,
}

struct Cubic {
    a: I512,
    b: I512,
    c: I512,
    d: I512,
}

fn signed(value: U512) -> Result<I512, ProtocolError> {
    I512::try_from(value).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

fn positive(value: I512) -> Result<U512, ProtocolError> {
    U512::try_from(value).map_err(|_| UNSAFE_BALANCES)
}

const fn shl1_limbs(limbs: [u64; 8]) -> [u64; 8] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = limbs;
    [
        a0 << 1,
        (a1 << 1) | (a0 >> 63),
        (a2 << 1) | (a1 >> 63),
        (a3 << 1) | (a2 >> 63),
        (a4 << 1) | (a3 >> 63),
        (a5 << 1) | (a4 >> 63),
        (a6 << 1) | (a5 >> 63),
        (a7 << 1) | (a6 >> 63),
    ]
}

const fn add_limbs(a: [u64; 8], b: [u64; 8]) -> [u64; 8] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b;
    let (r0, c0) = a0.overflowing_add(b0);
    let (s1, c1a) = a1.overflowing_add(b1);
    let (r1, c1b) = s1.overflowing_add(if c0 { 1 } else { 0 });
    let (s2, c2a) = a2.overflowing_add(b2);
    let (r2, c2b) = s2.overflowing_add(if c1a || c1b { 1 } else { 0 });
    let (s3, c3a) = a3.overflowing_add(b3);
    let (r3, c3b) = s3.overflowing_add(if c2a || c2b { 1 } else { 0 });
    let (s4, c4a) = a4.overflowing_add(b4);
    let (r4, c4b) = s4.overflowing_add(if c3a || c3b { 1 } else { 0 });
    let (s5, c5a) = a5.overflowing_add(b5);
    let (r5, c5b) = s5.overflowing_add(if c4a || c4b { 1 } else { 0 });
    let (s6, c6a) = a6.overflowing_add(b6);
    let (r6, c6b) = s6.overflowing_add(if c5a || c5b { 1 } else { 0 });
    let (s7, _) = a7.overflowing_add(b7);
    let (r7, _) = s7.overflowing_add(if c6a || c6b { 1 } else { 0 });
    [r0, r1, r2, r3, r4, r5, r6, r7]
}

const fn pow10_u512_const(mut exp: usize) -> U512 {
    let mut acc = [1u64, 0, 0, 0, 0, 0, 0, 0];
    while exp > 0 {
        let x2 = shl1_limbs(acc);
        let x4 = shl1_limbs(x2);
        let x8 = shl1_limbs(x4);
        acc = add_limbs(x8, x2);
        exp -= 1;
    }
    U512::from_limbs(acc)
}

const fn pow10_i512_const(exp: usize) -> I512 {
    I512::from_raw(pow10_u512_const(exp))
}

/// Compile-time powers of 10 (`10^0..=10^48`) as `U512` for zero-cost threshold comparisons.
const POW10_U512: [U512; 49] = [
    pow10_u512_const(0),
    pow10_u512_const(1),
    pow10_u512_const(2),
    pow10_u512_const(3),
    pow10_u512_const(4),
    pow10_u512_const(5),
    pow10_u512_const(6),
    pow10_u512_const(7),
    pow10_u512_const(8),
    pow10_u512_const(9),
    pow10_u512_const(10),
    pow10_u512_const(11),
    pow10_u512_const(12),
    pow10_u512_const(13),
    pow10_u512_const(14),
    pow10_u512_const(15),
    pow10_u512_const(16),
    pow10_u512_const(17),
    pow10_u512_const(18),
    pow10_u512_const(19),
    pow10_u512_const(20),
    pow10_u512_const(21),
    pow10_u512_const(22),
    pow10_u512_const(23),
    pow10_u512_const(24),
    pow10_u512_const(25),
    pow10_u512_const(26),
    pow10_u512_const(27),
    pow10_u512_const(28),
    pow10_u512_const(29),
    pow10_u512_const(30),
    pow10_u512_const(31),
    pow10_u512_const(32),
    pow10_u512_const(33),
    pow10_u512_const(34),
    pow10_u512_const(35),
    pow10_u512_const(36),
    pow10_u512_const(37),
    pow10_u512_const(38),
    pow10_u512_const(39),
    pow10_u512_const(40),
    pow10_u512_const(41),
    pow10_u512_const(42),
    pow10_u512_const(43),
    pow10_u512_const(44),
    pow10_u512_const(45),
    pow10_u512_const(46),
    pow10_u512_const(47),
    pow10_u512_const(48),
];

/// Compile-time powers of 10 (`10^0..=10^48`) as `I512` avoiding runtime `U512::pow`.
const POW10_I512: [I512; 49] = [
    pow10_i512_const(0),
    pow10_i512_const(1),
    pow10_i512_const(2),
    pow10_i512_const(3),
    pow10_i512_const(4),
    pow10_i512_const(5),
    pow10_i512_const(6),
    pow10_i512_const(7),
    pow10_i512_const(8),
    pow10_i512_const(9),
    pow10_i512_const(10),
    pow10_i512_const(11),
    pow10_i512_const(12),
    pow10_i512_const(13),
    pow10_i512_const(14),
    pow10_i512_const(15),
    pow10_i512_const(16),
    pow10_i512_const(17),
    pow10_i512_const(18),
    pow10_i512_const(19),
    pow10_i512_const(20),
    pow10_i512_const(21),
    pow10_i512_const(22),
    pow10_i512_const(23),
    pow10_i512_const(24),
    pow10_i512_const(25),
    pow10_i512_const(26),
    pow10_i512_const(27),
    pow10_i512_const(28),
    pow10_i512_const(29),
    pow10_i512_const(30),
    pow10_i512_const(31),
    pow10_i512_const(32),
    pow10_i512_const(33),
    pow10_i512_const(34),
    pow10_i512_const(35),
    pow10_i512_const(36),
    pow10_i512_const(37),
    pow10_i512_const(38),
    pow10_i512_const(39),
    pow10_i512_const(40),
    pow10_i512_const(41),
    pow10_i512_const(42),
    pow10_i512_const(43),
    pow10_i512_const(44),
    pow10_i512_const(45),
    pow10_i512_const(46),
    pow10_i512_const(47),
    pow10_i512_const(48),
];

#[inline]
fn pow10(exp: usize) -> I512 {
    POW10_I512
        .get(exp)
        .copied()
        .unwrap_or_else(|| I512::from_raw(U512::from(10u64).pow(U512::from(exp))))
}

#[inline]
fn pow10_u512(exp: usize) -> U512 {
    POW10_U512
        .get(exp)
        .copied()
        .unwrap_or_else(|| U512::from(10u64).pow(U512::from(exp)))
}

/// O(1) `bit_len()`-guided divisor lookup matching the descending exponent table in `Cubic::scaled`.
fn cubic_scale_divisor(threshold: U512, flavor: CryptoFlavor) -> I512 {
    let bits = threshold.bit_len();
    // 2^66 < 10^20 < 2^67; 2^159 < 10^48 < 2^160.
    if bits <= 66 {
        return I512::ONE;
    }
    if bits >= 161 {
        return pow10(30);
    }
    // 1233 / 4096 = 0.301025390625 <= log10(2), so floor(log10(threshold)) in {est_dec, est_dec + 1}.
    let est_dec = (bits.saturating_sub(1).saturating_mul(1233)) >> 12;
    let max_dec = est_dec.saturating_add(1).min(48);
    match flavor {
        CryptoFlavor::Three => {
            // Thresholds: 48, 44, 40, 36, 32, 28, 24, 20.
            let hi = (max_dec / 4) * 4;
            if hi >= 20 && threshold > pow10_u512(hi) {
                return pow10(hi - 18);
            }
            if hi >= 24 {
                let lo = hi - 4;
                if threshold > pow10_u512(lo) {
                    return pow10(lo - 18);
                }
            }
        }
        CryptoFlavor::Two => {
            // Thresholds: 48, 46, 44, 42, 40, 38, 36, 34, 32, 30, 28, 26, 24, 20 (note gap at 22).
            let raw_hi = max_dec & !1;
            let hi = if raw_hi == 22 { 20 } else { raw_hi };
            if hi >= 20 && threshold > pow10_u512(hi) {
                return pow10(hi - 18);
            }
            let prev = match hi.cmp(&24) {
                core::cmp::Ordering::Equal => 20,
                core::cmp::Ordering::Greater => hi - 2,
                core::cmp::Ordering::Less => 0,
            };
            if prev >= 20 && threshold > pow10_u512(prev) {
                return pow10(prev - 18);
            }
        }
    }
    I512::ONE
}

fn twocrypto_coefficients(
    ann: U512,
    gamma: U512,
    d: U512,
    x: U512,
) -> Result<Cubic, ProtocolError> {
    let [ann, gamma, d, x] = [signed(ann)?, signed(gamma)?, signed(d)?, signed(x)?];
    let gamma_sq = gamma * gamma;
    let a = pow10(32);
    let scaled = I512::unchecked_from(4) * ann * gamma_sq / I512::unchecked_from(400_000_000);
    Ok(Cubic {
        a,
        b: d * ann * gamma_sq / I512::unchecked_from(400_000_000) / x
            - I512::unchecked_from(3) * a
            - I512::unchecked_from(2) * gamma * pow10(14),
        c: I512::unchecked_from(3) * a
            + I512::unchecked_from(4) * gamma * pow10(14)
            + gamma_sq / pow10(4)
            + scaled * x / d
            - scaled,
        d: -(pow10(18) + gamma) * (pow10(18) + gamma) / pow10(4),
    })
}

fn tricrypto_coefficients(
    ann: U512,
    gamma: U512,
    d: U512,
    x: U512,
    z: U512,
) -> Result<Cubic, ProtocolError> {
    let [ann, gamma, d, x, z] = [
        signed(ann)?,
        signed(gamma)?,
        signed(d)?,
        signed(x)?,
        signed(z)?,
    ];
    let gamma_sq = gamma * gamma;
    let n_cubed = I512::unchecked_from(27);
    Ok(Cubic {
        a: pow10(36) / n_cubed,
        b: pow10(36) / I512::unchecked_from(9)
            + I512::unchecked_from(2) * pow10(18) * gamma / n_cubed
            - (d * d / x) * gamma_sq * ann / (n_cubed * n_cubed) / pow10(4) / z,
        c: pow10(36) / I512::unchecked_from(9)
            + gamma * (gamma + I512::unchecked_from(4) * pow10(18)) / n_cubed
            + (gamma_sq * (x + z - d) / d) * ann / n_cubed / pow10(4),
        d: (pow10(18) + gamma) * (pow10(18) + gamma) / n_cubed,
    })
}

impl Cubic {
    fn deltas(&self, flavor: CryptoFlavor) -> (I512, I512) {
        let three = I512::unchecked_from(3);
        let three_ac = three * self.a * self.c;
        let delta0 = three_ac / self.b - self.b;
        let term = I512::unchecked_from(27) * self.a * self.a / self.b * self.d / self.b;
        let delta1 = if matches!(flavor, CryptoFlavor::Three) {
            three * three_ac / self.b - I512::unchecked_from(2) * self.b - term
        } else {
            three * delta0 + self.b - term
        };
        (delta0, delta1)
    }

    fn scaled(self, flavor: CryptoFlavor) -> Self {
        let (delta0, delta1) = self.deltas(flavor);
        let threshold = if matches!(flavor, CryptoFlavor::Three) {
            delta0.unsigned_abs()
        } else {
            delta0
                .unsigned_abs()
                .min(delta1.unsigned_abs())
                .min(self.a.unsigned_abs())
        };
        let divisor = cubic_scale_divisor(threshold, flavor);
        let (mult, div) = if matches!(flavor, CryptoFlavor::Two) {
            (I512::ONE, I512::ONE)
        } else if self.a.unsigned_abs() > self.b.unsigned_abs() {
            ((self.a / self.b).abs(), I512::ONE)
        } else {
            (I512::ONE, (self.b / self.a).abs())
        };
        let scale = |coefficient| coefficient * mult / div / divisor;
        Self {
            a: scale(self.a),
            b: scale(self.b),
            c: scale(self.c),
            d: scale(self.d),
        }
    }
}

fn cubic_y(cubic: Cubic, d: U512, x: U512, z: Option<U512>) -> Result<Option<U512>, ProtocolError> {
    if cubic.b.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let flavor = if z.is_some() {
        CryptoFlavor::Three
    } else {
        CryptoFlavor::Two
    };
    let cubic = cubic.scaled(flavor);
    if cubic.a.is_zero() || cubic.b.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let (delta0, delta1) = cubic.deltas(flavor);
    let left = delta1.checked_mul(delta1).ok_or(UNSAFE_BALANCES)?;
    let right = I512::unchecked_from(4)
        .checked_mul(delta0)
        .and_then(|product| product.checked_mul(delta0))
        .and_then(|product| (product / cubic.b).checked_mul(delta0))
        .ok_or(UNSAFE_BALANCES)?;
    let discriminant = left.checked_add(right).ok_or(UNSAFE_BALANCES)?;
    if discriminant <= I512::ZERO {
        return Ok(None);
    }
    let discriminant = u512_to_u256(discriminant.unsigned_abs())?;
    let sqrt = u256_to_u512(crate::math::fixed::isqrt_u256(discriminant));
    let signed_cbrt = |magnitude, negative| -> Result<I512, ProtocolError> {
        let root = signed(curve_cbrt(magnitude))?;
        Ok(if negative { -root } else { root })
    };
    let b_root = signed_cbrt(cubic.b.unsigned_abs(), cubic.b.is_negative())?;
    let other_root = signed_cbrt(
        (sqrt + delta1.unsigned_abs()) / U512::from(2),
        delta1 <= I512::ZERO,
    )?;
    let wad = pow10(18);
    let term = b_root * b_root / wad * other_root / wad;
    if term.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let three = I512::unchecked_from(3);
    let y = if let Some(z) = z {
        let root = (cubic.b + cubic.b * delta0 / term - term) / three;
        signed(d * d / U512::from(27) / z * d / x)?
            .checked_mul(root)
            .ok_or(UNSAFE_BALANCES)?
            / cubic.a
    } else {
        let root = (wad * term - wad * cubic.b - wad * cubic.b / term * delta0) / (three * cubic.a);
        signed(d * d / x)?
            .checked_mul(root)
            .ok_or(UNSAFE_BALANCES)?
            / I512::unchecked_from(4)
            / wad
    };
    positive(y).map(Some)
}

/// Computes the Curve `CryptoSwap` dynamic swap fee (`1e10` scale) interpolating between
/// `mid_fee` (near peg) and `out_fee` (off peg) via `fee_gamma` using the deployed reduction coefficient.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`].
pub fn crypto_dynamic_fee(
    xp: &[U256],
    mid_fee: u64,
    out_fee: u64,
    fee_gamma: U256,
) -> Result<u64, ProtocolError> {
    let n_usize = xp.len();
    if !(2..=MAX_CRYPTO_COINS).contains(&n_usize) {
        return Err(ProtocolError::InvalidParameters(
            "Curve CryptoSwap dynamic fee requires 2 or 3 coins",
        ));
    }
    if U256::from(mid_fee) >= FEE_DENOM || U256::from(out_fee) >= FEE_DENOM {
        return Err(ProtocolError::InvalidParameters(
            "Curve CryptoSwap mid_fee and out_fee must be < 1e10",
        ));
    }
    if mid_fee == out_fee {
        return Ok(mid_fee);
    }
    let n = U512::from(n_usize);
    let sum: U512 = xp.iter().copied().map(u256_to_u512).sum();
    if sum.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let k = if let [x, y] = xp {
        WAD_U512 * n * n * u256_to_u512(*x) / sum * u256_to_u512(*y) / sum
    } else {
        xp.iter()
            .fold(WAD_U512, |weight, x| weight * n * u256_to_u512(*x) / sum)
    };
    let gamma = u256_to_u512(fee_gamma);
    let weight = if n_usize == 3 && gamma.is_zero() {
        k
    } else {
        let denominator = (gamma + WAD_U512)
            .checked_sub(k)
            .filter(|value| !value.is_zero())
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
        gamma * WAD_U512 / denominator
    };
    let fee = (U512::from(mid_fee) * weight + U512::from(out_fee) * (WAD_U512 - weight)) / WAD_U512;
    u64::try_from(fee).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

/// Quotes an exact-input Curve `CryptoSwap` / TwoCrypto-NG / TriCrypto-NG exchange
/// `coin[coin_in_idx] -> coin[coin_out_idx]`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_curve_crypto_exchange(
    pool: &CurveCryptoPoolView<'_>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
) -> Result<CurveCryptoSwapQuote, ProtocolError> {
    quote_curve_crypto_exchange_at_time(pool, coin_in_idx, coin_out_idx, amount_in, 0, 0)
}

/// Prepared immutable Curve `CryptoSwap` quote context caching scaled balances `xp` and
/// invariant `D` (recomputed once when `pool.d == 0 || block_timestamp < future_a_gamma_time`).
#[derive(Debug)]
pub(crate) struct PreparedCurveCrypto {
    xp: SmallVec<[U256; MAX_CRYPTO_COINS]>,
    ann: U256,
    gamma: U256,
    invariant_d: U256,
    coin_in_idx: usize,
    coin_out_idx: usize,
    bal_in: U256,
    bal_out: U256,
    prec_in: U256,
    ps_in: U256,
    out_denom: U512,
    xp_out_old: U256,
    mid_fee: u64,
    out_fee: u64,
    fee_gamma: U256,
    admin_fee: u64,
}

impl PreparedCurveCrypto {
    #[expect(
        clippy::too_many_lines,
        reason = "validates CryptoSwap parameters, scales balances, and computes invariant D once"
    )]
    pub(crate) fn prepare(
        pool: &CurveCryptoPoolView<'_>,
        coin_in_idx: usize,
        coin_out_idx: usize,
        block_timestamp: u64,
        future_a_gamma_time: u64,
    ) -> Result<Self, ProtocolError> {
        let coin_count = pool.balances.len();
        if !(2..=MAX_CRYPTO_COINS).contains(&coin_count)
            || pool.price_scale.len() != coin_count
            || pool.precisions.len() != coin_count
            || coin_in_idx == coin_out_idx
            || coin_in_idx >= coin_count
            || coin_out_idx >= coin_count
        {
            return Err(ProtocolError::InvalidParameters(
                "invalid Curve CryptoSwap pool dimensions or coin indices",
            ));
        }
        if U256::from(pool.mid_fee) >= FEE_DENOM
            || U256::from(pool.out_fee) >= FEE_DENOM
            || U256::from(pool.admin_fee) >= FEE_DENOM
        {
            return Err(ProtocolError::InvalidParameters(
                "Curve CryptoSwap fee parameters must be < 1e10",
            ));
        }

        // Scale balances to 1e18 USD/coin0-equivalent units: xp[k] = bal[k] * precisions[k] * price_scale[k] / WAD.
        let mut xp: SmallVec<[U256; MAX_CRYPTO_COINS]> = SmallVec::with_capacity(coin_count);
        for k in 0..coin_count {
            let bal = pool
                .balances
                .get(k)
                .copied()
                .ok_or(ProtocolError::InvalidParameters(
                    "missing CryptoSwap balance",
                ))?;
            let prec = pool
                .precisions
                .get(k)
                .copied()
                .ok_or(ProtocolError::InvalidParameters(
                    "missing CryptoSwap precision",
                ))?;
            let ps = pool
                .price_scale
                .get(k)
                .copied()
                .ok_or(ProtocolError::InvalidParameters(
                    "missing CryptoSwap price_scale",
                ))?;
            if prec.is_zero() || ps.is_zero() || (k == 0 && ps != WAD) {
                return Err(ProtocolError::InvalidParameters(
                    "invalid Curve CryptoSwap precisions or price scale",
                ));
            }
            let scaled = u512_to_u256(mul_div_u512(
                u256_to_u512(bal)
                    .checked_mul(u256_to_u512(prec))
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                u256_to_u512(ps),
                WAD_U512,
                Rounding::Down,
            )?)?;
            xp.push(scaled);
        }

        let ann = pool.a;
        let invariant_d = if pool.d.is_zero() || block_timestamp < future_a_gamma_time {
            newton_d(ann, pool.gamma, &xp)?
        } else {
            pool.d
        };
        if invariant_d.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve CryptoSwap invariant D == 0",
            });
        }

        let bal_in = pool
            .balances
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing balance_in"))?;
        let bal_out = pool
            .balances
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing balance_out"))?;
        let prec_in = pool
            .precisions
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing precision_in"))?;
        let ps_in = pool
            .price_scale
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing price_scale_in"))?;
        let prec_out = pool
            .precisions
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing precision_out"))?;
        let ps_out = pool
            .price_scale
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing price_scale_out"))?;
        let xp_out_old = xp
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing xp_out"))?;
        let out_denom = u256_to_u512(prec_out)
            .checked_mul(u256_to_u512(ps_out))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        Ok(Self {
            xp,
            ann,
            gamma: pool.gamma,
            invariant_d,
            coin_in_idx,
            coin_out_idx,
            bal_in,
            bal_out,
            prec_in,
            ps_in,
            out_denom,
            xp_out_old,
            mid_fee: pool.mid_fee,
            out_fee: pool.out_fee,
            fee_gamma: pool.fee_gamma,
            admin_fee: pool.admin_fee,
        })
    }

    pub(crate) fn quote(&self, amount_in: U256) -> Result<CurveCryptoSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }

        let new_balance_in = self
            .bal_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let x_new_scaled = u512_to_u256(mul_div_u512(
            u256_to_u512(new_balance_in)
                .checked_mul(u256_to_u512(self.prec_in))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            u256_to_u512(self.ps_in),
            WAD_U512,
            Rounding::Down,
        )?)?;

        let mut xp = SmallVec::<[U256; MAX_CRYPTO_COINS]>::from_slice(&self.xp);
        if let Some(slot) = xp.get_mut(self.coin_in_idx) {
            *slot = x_new_scaled;
        }

        let y_post = newton_y(
            self.ann,
            self.gamma,
            &xp,
            self.invariant_d,
            self.coin_out_idx,
        )?;
        let dy_xp = self
            .xp_out_old
            .checked_sub(y_post)
            .and_then(|delta| delta.checked_sub(U256::ONE))
            .ok_or(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve CryptoSwap normalized output cannot cover the one-unit offset",
            })?;

        // Convert dy_xp back to raw coin_out units (rounded DOWN).
        let dy_raw = u512_to_u256(mul_div_u512(
            u256_to_u512(dy_xp),
            WAD_U512,
            self.out_denom,
            Rounding::Down,
        )?)?;

        // Compute dynamic fee on post-trade state matching Vyper `_fee(xp)`.
        if let Some(slot) = xp.get_mut(self.coin_out_idx) {
            *slot = y_post;
        }
        let eff_fee_e10 = crypto_dynamic_fee(&xp, self.mid_fee, self.out_fee, self.fee_gamma)?;

        let fee_paid = mul_div_down(dy_raw, U256::from(eff_fee_e10), FEE_DENOM)?;
        let amount_out = dy_raw.saturating_sub(fee_paid);
        let admin_fee_paid = mul_div_down(fee_paid, U256::from(self.admin_fee), FEE_DENOM)?;

        // CryptoSwap accounts for admin profit through LP value, outside the swap transfer.
        if amount_out >= self.bal_out {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve CryptoSwap cannot drain coin reserve",
            });
        }

        let new_balance_out = self
            .bal_out
            .checked_sub(amount_out)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

        Ok(CurveCryptoSwapQuote {
            amount_in,
            amount_out,
            fee_paid,
            admin_fee_paid,
            effective_fee_e10: eff_fee_e10,
            new_balance_in,
            new_balance_out,
        })
    }
}

/// Quotes an exchange using the pinned block timestamp to determine whether to recompute D.
///
/// # Errors
///
/// Returns the same validation, arithmetic and liquidity errors as [`quote_curve_crypto_exchange`].
pub fn quote_curve_crypto_exchange_at_time(
    pool: &CurveCryptoPoolView<'_>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
    block_timestamp: u64,
    future_a_gamma_time: u64,
) -> Result<CurveCryptoSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let prepared = PreparedCurveCrypto::prepare(
        pool,
        coin_in_idx,
        coin_out_idx,
        block_timestamp,
        future_a_gamma_time,
    )?;
    prepared.quote(amount_in)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U512;

    use super::{CryptoFlavor, POW10_I512, POW10_U512, cubic_scale_divisor, pow10};
    use crate::math::fixed::I512;

    fn ref_cubic_scale_divisor(threshold: U512, flavor: CryptoFlavor) -> I512 {
        let exponents: &[usize] = if matches!(flavor, CryptoFlavor::Three) {
            &[48, 44, 40, 36, 32, 28, 24, 20]
        } else {
            &[48, 46, 44, 42, 40, 38, 36, 34, 32, 30, 28, 26, 24, 20]
        };
        exponents
            .iter()
            .find(|&&exp| threshold > U512::from(10u64).pow(U512::from(exp)))
            .map_or(I512::ONE, |&exp| {
                I512::from_raw(U512::from(10u64).pow(U512::from(exp - 18)))
            })
    }

    #[test]
    fn pow10_const_tables_and_bit_len_scale_divisor_match_reference_exhaustively() {
        for exp in 0usize..=48 {
            let expected_u = U512::from(10u64).pow(U512::from(exp));
            let expected_i = I512::from_raw(expected_u);
            assert_eq!(POW10_U512.get(exp).copied().unwrap(), expected_u);
            assert_eq!(POW10_I512.get(exp).copied().unwrap(), expected_i);
            assert_eq!(pow10(exp), expected_i);
        }

        let mut samples: Vec<U512> = vec![U512::ZERO, U512::ONE];
        for exp in 0usize..=50 {
            let p = U512::from(10u64).pow(U512::from(exp));
            samples.push(p.saturating_sub(U512::ONE));
            samples.push(p);
            samples.push(p + U512::ONE);
        }
        for bits in 0usize..=200 {
            let p2 = U512::ONE << bits;
            samples.push(p2.saturating_sub(U512::ONE));
            samples.push(p2);
            samples.push(p2 + U512::ONE);
        }
        for threshold in samples {
            for flavor in [CryptoFlavor::Two, CryptoFlavor::Three] {
                assert_eq!(
                    cubic_scale_divisor(threshold, flavor),
                    ref_cubic_scale_divisor(threshold, flavor),
                    "divisor mismatch at threshold={threshold}"
                );
            }
        }
    }
}

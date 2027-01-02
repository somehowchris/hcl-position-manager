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

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const WAD_U128: u128 = 1_000_000_000_000_000_000;
const WAD_SQ_U128: u128 = 1_000_000_000_000_000_000_000_000_000_000_000_000;
const ONE_XP_U128: u128 = 100_000_000_000_000_000_000_000_000_000_000_000_000;

/// Compile-time invariant reciprocal for `3` (`shift = 62`).
const RECIP_3: Recip64 = Recip64 {
    d: 3,
    dn: 0xc000_0000_0000_0000_u64,
    v: 0x5555_5555_5555_5555_u64,
    shift: 62,
};

/// Compile-time invariant reciprocal for `10^18` (`WAD`, `shift = 4`).
const RECIP_WAD: Recip64 = Recip64 {
    d: WAD_U64,
    dn: 0xde0b_6b3a_7640_0000_u64,
    v: 0x2725_dd1d_243a_ba0e_u64,
    shift: 4,
};

/// Compile-time invariant reciprocal for `10^12` (`6`-dec scaling factor, `shift = 24`).
const RECIP_1E12: Recip64 = Recip64 {
    d: 1_000_000_000_000,
    dn: 0xe8d4_a510_0000_0000_u64,
    v: 0x1979_9812_dea1_1197_u64,
    shift: 24,
};

const SCALE_DEC6_U128: u128 = 1_000_000_000_000_u128 * WAD_U128;

/// Compile-time invariant reciprocal for `10^36` (`WAD^2`, `shift = 8`).
const RECIP_WAD_SQ: Recip128 = Recip128 {
    d: WAD_SQ_U128,
    dn_hi: 0xc097_ce7b_c907_15b3_u64,
    dn_lo: 0x4b9f_1000_0000_0000_u64,
    v: 0x5448_4932_d2e7_25a5_u64,
    shift: 8,
};

/// Compile-time invariant reciprocal for `10^38` (`ONE_XP`, `shift = 1`).
const RECIP_ONE_XP: Recip128 = Recip128 {
    d: ONE_XP_U128,
    dn_hi: 0x9676_9950_b50d_88f4_u64,
    dn_lo: 0x1314_4480_0000_0000_u64,
    v: 0xb38f_b9da_a78e_44ab_u64,
    shift: 1,
};

// ============================================================================
// Private fast exact narrow-limb, division-free, and Moller-Granlund helpers
// ============================================================================

#[expect(
    clippy::inline_always,
    reason = "zero-instruction 128-bit register pair extraction"
)]
#[inline(always)]
fn split_u128(v: u128) -> (u64, u64) {
    let lo = u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0);
    let hi = u64::try_from(v >> 64).unwrap_or(0);
    (lo, hi)
}

#[expect(
    clippy::inline_always,
    reason = "zero-instruction 128-bit register pair assembly"
)]
#[inline(always)]
fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
fn u256_as_u128(v: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    ((l2 | l3) == 0).then(|| u128_from_limbs(l0, l1))
}

#[inline]
fn u512_as_u128(v: U512) -> Option<u128> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *v.as_limbs();
    ((l2 | l3 | l4 | l5 | l6 | l7) == 0).then(|| u128_from_limbs(l0, l1))
}

#[inline]
const fn u512_as_u256(v: U512) -> Option<U256> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *v.as_limbs();
    if (l4 | l5 | l6 | l7) == 0 {
        Some(U256::from_limbs([l0, l1, l2, l3]))
    } else {
        None
    }
}

#[inline]
const fn u512_as_u64(v: U512) -> Option<u64> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *v.as_limbs();
    if (l1 | l2 | l3 | l4 | l5 | l6 | l7) == 0 {
        Some(l0)
    } else {
        None
    }
}

#[inline]
fn u128_to_u256(v: u128) -> U256 {
    let (lo, hi) = split_u128(v);
    U256::from_limbs([lo, hi, 0, 0])
}

#[inline]
fn u128_to_u512(v: u128) -> U512 {
    let (lo, hi) = split_u128(v);
    U512::from_limbs([lo, hi, 0, 0, 0, 0, 0, 0])
}

#[inline]
fn u256_from_u128_pair(hi: u128, lo: u128) -> U256 {
    let (l0, l1) = split_u128(lo);
    let (l2, l3) = split_u128(hi);
    U256::from_limbs([l0, l1, l2, l3])
}

#[inline]
fn i128_to_i256(v: i128) -> I256 {
    let mag = u128_to_u256(v.unsigned_abs());
    let pos = I256::from_raw(mag);
    if v < 0 { pos.wrapping_neg() } else { pos }
}

/// Exact 256-bit product `(hi, lo)` of two `u128` values (4 `mulq` instructions).
#[expect(
    clippy::inline_always,
    reason = "4-mulq widening product inlined into every fixed-point fast path"
)]
#[inline(always)]
fn wide_mul_u128(a: u128, b: u128) -> (u128, u128) {
    let (a_lo, a_hi) = split_u128(a);
    let (b_lo, b_hi) = split_u128(b);
    let a0 = u128::from(a_lo);
    let a1 = u128::from(a_hi);
    let b0 = u128::from(b_lo);
    let b1 = u128::from(b_hi);

    let p00 = a0.wrapping_mul(b0);
    let p01 = a0.wrapping_mul(b1);
    let p10 = a1.wrapping_mul(b0);
    let p11 = a1.wrapping_mul(b1);

    let (p00_lo, p00_hi) = split_u128(p00);
    let (p01_lo, p01_hi) = split_u128(p01);
    let (p10_lo, p10_hi) = split_u128(p10);

    let mid = u128::from(p00_hi)
        .wrapping_add(u128::from(p01_lo))
        .wrapping_add(u128::from(p10_lo));
    let (mid_lo, mid_hi) = split_u128(mid);

    let lo = u128_from_limbs(p00_lo, mid_lo);
    let hi = p11
        .wrapping_add(u128::from(p01_hi))
        .wrapping_add(u128::from(p10_hi))
        .wrapping_add(u128::from(mid_hi));
    (hi, lo)
}

/// Exact 192-bit product `(hi: u64, lo: u128)` of `a: u128` and `b: u64` (2 `mulq`s).
#[inline]
fn wide_mul_u128_u64(a: u128, b: u64) -> (u64, u128) {
    let (a0, a1) = split_u128(a);
    let b128 = u128::from(b);
    let p0 = u128::from(a0).wrapping_mul(b128);
    let (lo0, c0) = split_u128(p0);
    let p1 = u128::from(a1)
        .wrapping_mul(b128)
        .wrapping_add(u128::from(c0));
    let (lo1, hi) = split_u128(p1);
    (hi, u128_from_limbs(lo0, lo1))
}

/// Exact 384-bit product `[u64; 6]` of `a: U256` and `b: u128` (4–8 `mulq`s vs 64).
#[inline]
fn mul_u256_by_u128_limbs6(a: U256, b: u128) -> [u64; 6] {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let (p0_hi, p0_lo) = wide_mul_u128(u128_from_limbs(a0, a1), b);
    let (l0, l1) = split_u128(p0_lo);
    if (a2 | a3) == 0 {
        let (l2, l3) = split_u128(p0_hi);
        return [l0, l1, l2, l3, 0, 0];
    }
    let (p1_hi, p1_lo) = wide_mul_u128(u128_from_limbs(a2, a3), b);
    let (mid, carry) = p0_hi.overflowing_add(p1_lo);
    let (l2, l3) = split_u128(mid);
    let (l4, l5) = split_u128(p1_hi.wrapping_add(u128::from(carry)));
    [l0, l1, l2, l3, l4, l5]
}

/// Exact 320-bit product `[u64; 5]` of `a: U256` and `b: u64` (4 `mulq`s).
#[inline]
fn mul_u256_by_u64_limbs5(a: U256, b: u64) -> [u64; 5] {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let (c1, lo) = wide_mul_u128_u64(u128_from_limbs(a0, a1), b);
    let (l0, l1) = split_u128(lo);
    if (a2 | a3) == 0 {
        return [l0, l1, c1, 0, 0];
    }
    let (hi_c, hi_lo) = wide_mul_u128_u64(u128_from_limbs(a2, a3), b);
    let (hi_sum, carry) = hi_lo.overflowing_add(u128::from(c1));
    let (l2, l3) = split_u128(hi_sum);
    [l0, l1, l2, l3, hi_c.wrapping_add(u64::from(carry))]
}

/// Exact 256-bit checked sum of two `(hi, lo)` `u128` pairs.
#[inline]
fn add_u128_pairs((a_hi, a_lo): (u128, u128), (b_hi, b_lo): (u128, u128)) -> Option<(u128, u128)> {
    let (lo, carry) = a_lo.overflowing_add(b_lo);
    let hi = a_hi.checked_add(b_hi)?.checked_add(u128::from(carry))?;
    Some((hi, lo))
}

/// Exact 3-limb squaring (`192 -> 384` bits, 6 `mulq`s) for `isqrt_u320_fast` and `GyroE`.
#[inline]
fn square_u192_to_u512([a0, a1, a2]: [u64; 3]) -> U512 {
    let (u0, u1, u2) = (u128::from(a0), u128::from(a1), u128::from(a2));
    let ((d0l, d0h), (d1l, d1h), (d2l, d2h)) = (
        split_u128(u0 * u0),
        split_u128(u1 * u1),
        split_u128(u2 * u2),
    );
    let ((p01_lo, p01_hi), (p02_lo, p02_hi), (p12_lo, p12_hi)) = (
        split_u128(u0 * u1),
        split_u128(u0 * u2),
        split_u128(u1 * u2),
    );
    let (x2, k2) = split_u128(u128::from(p01_hi) + u128::from(p02_lo));
    let (x3, k3) = split_u128(u128::from(p02_hi) + u128::from(p12_lo) + u128::from(k2));
    let (x4, x5) = split_u128(u128::from(p12_hi) + u128::from(k3));
    let (r1, c1) = split_u128(u128::from(d0h) + (u128::from(p01_lo) << 1));
    let (r2, c2) = split_u128(u128::from(d1l) + (u128::from(x2) << 1) + u128::from(c1));
    let (r3, c3) = split_u128(u128::from(d1h) + (u128::from(x3) << 1) + u128::from(c2));
    let (r4, c4) = split_u128(u128::from(d2l) + (u128::from(x4) << 1) + u128::from(c3));
    U512::from_limbs([
        d0l,
        r1,
        r2,
        r3,
        r4,
        d2h.wrapping_add(x5 << 1).wrapping_add(c4),
        0,
        0,
    ])
}

/// Certified exact `floor(sqrt(n))` for `n < 2^320` (`limbs[5..8] == 0`).
#[inline]
fn isqrt_u320_fast(n: U512) -> U256 {
    if let Some(n256) = u512_as_u256(n) {
        return u128_to_u256(isqrt_u256_fast(n256));
    }
    let [_n0, n1, n2, n3, n4, n5, n6, n7] = *n.as_limbs();
    if (n5 | n6 | n7) != 0 {
        return u512_as_u256(isqrt_u512(n)).unwrap_or(U256::MAX);
    }
    let bits = 256 + (64 - usize::try_from(n4.leading_zeros()).unwrap_or(0));
    let s0 = (bits - 127) / 2;
    let sh2 = 2 * s0 - 128;
    let top = if sh2 == 64 {
        u128_from_limbs(n3, n4)
    } else {
        u128_from_limbs(
            (n2 >> sh2) | (n3 << (64 - sh2)),
            (n3 >> sh2) | (n4 << (64 - sh2)),
        )
    };
    let (r0, _) = split_u128(top.isqrt());
    let b0 = u32::try_from(s0 - 64).unwrap_or(0);
    let rb0 = 64 - b0;
    let (u0, u1, u2, u3) = (
        (n1 >> b0) | (n2 << rb0),
        (n2 >> b0) | (n3 << rb0),
        (n3 >> b0) | (n4 << rb0),
        n4 >> b0,
    );
    let x1 = if r0 == u64::MAX {
        (U256::ONE << (63 + s0)).wrapping_add(U256::from_limbs([u1, u2, u3, 0]) >> 1usize)
    } else {
        let d = r0 + 1;
        let v = reciprocal_2by1(d);
        let (q2, r2) = udiv_2by1_norm(u3, u2, d, v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, d, v);
        let (q0, _) = udiv_2by1_norm(r1, u0, d, v);
        let (x0, q) = (U256::from(d) << s0, U256::from_limbs([q0, q1, q2, 0]));
        (x0 >> 1usize)
            .wrapping_add(q >> 1usize)
            .wrapping_add((x0 & q) & U256::ONE)
    };
    let xl = *x1.as_limbs();
    let sq = square_u192_to_u512([xl[0], xl[1], xl[2]]);
    let b1 = u32::try_from(bits.div_ceil(2) - 126).unwrap_or(0);
    let rb1 = 64 - b1;
    let two_x = u256_to_u512(x1) << 1usize;
    let tl = *two_x.as_limbs();
    let denom = u128::from(((tl[1] >> b1) | (tl[2] << rb1)).max(1));
    let mut x2 = if let Some(rem) = u512_sub_ge(n, sq) {
        if !u512_gt(rem, two_x) {
            return x1;
        }
        let rl = *rem.as_limbs();
        let hi = u128_from_limbs(
            (rl[1] >> b1) | (rl[2] << rb1),
            (rl[2] >> b1) | (rl[3] << rb1),
        );
        x1.wrapping_add(U256::from(hi / denom))
    } else {
        let el = *u512_sub_ge(sq, n).unwrap_or(U512::ZERO).as_limbs();
        let hi = u128_from_limbs(
            (el[1] >> b1) | (el[2] << rb1),
            (el[2] >> b1) | (el[3] << rb1),
        );
        x1.saturating_sub(U256::from(hi / denom))
    };
    for _ in 0..3usize {
        let l = *x2.as_limbs();
        if l[3] != 0 {
            break;
        }
        let sq2 = square_u192_to_u512([l[0], l[1], l[2]]);
        if let Some(rem) = u512_sub_ge(n, sq2) {
            if !u512_gt(rem, u256_to_u512(x2) << 1usize) {
                return x2;
            }
            x2 = x2.wrapping_add(U256::ONE);
        } else {
            x2 = x2.saturating_sub(U256::ONE);
        }
    }
    u512_as_u256(isqrt_u512(n)).unwrap_or(U256::MAX)
}

#[inline]
fn i256_mag_neg(v: I256) -> Option<(u128, bool)> {
    let mag = u256_as_u128(v.unsigned_abs())?;
    Some((mag, v.is_negative() && mag != 0))
}

#[inline]
fn signed_add_u128((am, an): (u128, bool), (bm, bn): (u128, bool)) -> Option<(u128, bool)> {
    if an == bn {
        let m = am.checked_add(bm)?;
        Some((m, an && m != 0))
    } else if am >= bm {
        let m = am.wrapping_sub(bm);
        Some((m, an && m != 0))
    } else {
        Some((bm.wrapping_sub(am), bn))
    }
}

/// Runtime divisor dispatching 64-bit divisors to [`Recip64`] and 65..128-bit divisors
/// to [`Recip128`] (guaranteeing `Recip128.shift <= 63`).
#[derive(Clone, Copy, Debug)]
enum RecipSmall {
    U64(Recip64),
    U128(Recip128),
}

impl RecipSmall {
    #[inline]
    fn new(d: u128) -> Self {
        let (lo, hi) = split_u128(d);
        if hi == 0 {
            Self::U64(Recip64::new(lo))
        } else {
            Self::U128(Recip128::new(d))
        }
    }

    #[inline]
    fn mul_wad_div_u128(self, a: u128, rounding: Rounding) -> Option<u128> {
        match self {
            Self::U64(r) => r.mul_wad_div_u128(a, rounding),
            Self::U128(r) => r.mul_div_u128(a, WAD_U128, rounding),
        }
    }

    #[inline]
    fn div_rem_u256(self, n: U256) -> (U256, u128) {
        match self {
            Self::U64(r) => {
                let (q, rem) = r.div_rem_u256(n);
                (q, u128::from(rem))
            }
            Self::U128(r) => {
                let [a0, a1, a2, a3] = *n.as_limbs();
                r.div_rem_u384_to_u256([a0, a1, a2, a3, 0, 0])
                    .unwrap_or((U256::ZERO, 0))
            }
        }
    }

    #[inline]
    fn div_rem_u256_to_u128(self, n: U256) -> Option<(u128, u128)> {
        let [a0, a1, a2, a3] = *n.as_limbs();
        match self {
            Self::U64(r) if a3 == 0 && a2 < r.d => {
                let (q, rem) = r.div_rem_u192_to_u128(a2, u128_from_limbs(a0, a1));
                Some((q, u128::from(rem)))
            }
            Self::U64(_) => None,
            Self::U128(r) => {
                r.div_rem_u256_to_u128(u128_from_limbs(a2, a3), u128_from_limbs(a0, a1))
            }
        }
    }

    #[inline]
    fn div_rem_u320_to_u128(self, [a0, a1, a2, a3, a4]: [u64; 5]) -> Option<u128> {
        if a4 == 0 {
            return self
                .div_rem_u256_to_u128(U256::from_limbs([a0, a1, a2, a3]))
                .map(|(q, _)| q);
        }
        match self {
            Self::U64(_) => None,
            Self::U128(r) => u256_as_u128(r.div_rem_u384_to_u256([a0, a1, a2, a3, a4, 0])?.0),
        }
    }
}

/// Exact checked `a * b` for `U512` and `u64` (4–8 `mulq`s instead of 64).
#[inline]
fn checked_mul_u512_by_u64(a: U512, b: u64) -> Option<U512> {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *a.as_limbs();
    let b128 = u128::from(b);
    let (w0, c0) = split_u128(u128::from(a0).wrapping_mul(b128));
    let (w1, c1) = split_u128(
        u128::from(a1)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c0)),
    );
    let (w2, c2) = split_u128(
        u128::from(a2)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c1)),
    );
    let (w3, c3) = split_u128(
        u128::from(a3)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c2)),
    );
    if (a4 | a5 | a6 | a7) == 0 {
        return Some(U512::from_limbs([w0, w1, w2, w3, c3, 0, 0, 0]));
    }
    let (w4, c4) = split_u128(
        u128::from(a4)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c3)),
    );
    let (w5, c5) = split_u128(
        u128::from(a5)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c4)),
    );
    let (w6, c6) = split_u128(
        u128::from(a6)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c5)),
    );
    let (w7, c7) = split_u128(
        u128::from(a7)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(c6)),
    );
    (c7 == 0).then_some(U512::from_limbs([w0, w1, w2, w3, w4, w5, w6, w7]))
}

/// Exact checked `a * b` for `U512` and `u128` (12–16 `mulq`s vs 64 in `U512::checked_mul`).
#[inline]
fn checked_mul_u512_by_u128(a: U512, b: u128) -> Option<U512> {
    let (b_lo, b_hi) = split_u128(b);
    let p_lo = checked_mul_u512_by_u64(a, b_lo)?;
    if b_hi == 0 {
        return Some(p_lo);
    }
    let p_hi = checked_mul_u512_by_u64(a, b_hi)?;
    let hl = *p_hi.as_limbs();
    if hl[7] != 0 {
        return None;
    }
    let shifted = U512::from_limbs([0, hl[0], hl[1], hl[2], hl[3], hl[4], hl[5], hl[6]]);
    p_lo.checked_add(shifted)
}

/// Fast `U256 * U256 -> U512` using 4-`mulq` `wide_mul_u128` when both operands fit in `u128`.
#[inline]
fn mul_u256_fast_to_u512(a: U256, b: U256) -> U512 {
    if let (Some(au), Some(bu)) = (u256_as_u128(a), u256_as_u128(b)) {
        let (hi, lo) = wide_mul_u128(au, bu);
        return u256_to_u512(u256_from_u128_pair(hi, lo));
    }
    a.widening_mul(b)
}

/// Fast checked `U512 * U512` dispatching `wide_mul_u128`, `U256::widening_mul`, `u64`, and `u128`.
#[inline]
fn checked_mul_u512_fast(a: U512, b: U512) -> Option<U512> {
    if let (Some(a256), Some(b256)) = (u512_as_u256(a), u512_as_u256(b)) {
        return Some(mul_u256_fast_to_u512(a256, b256));
    }
    if let Some(b64) = u512_as_u64(b) {
        return checked_mul_u512_by_u64(a, b64);
    }
    if let Some(a64) = u512_as_u64(a) {
        return checked_mul_u512_by_u64(b, a64);
    }
    if let Some(b128) = u512_as_u128(b) {
        return checked_mul_u512_by_u128(a, b128);
    }
    if let Some(a128) = u512_as_u128(a) {
        return checked_mul_u512_by_u128(b, a128);
    }
    a.checked_mul(b)
}

/// Exact division-free `(floor((hi * 2^128 + lo) / 10^18), exact)` when `hi < 10^18`.
#[inline]
fn div_u256_by_wad_u128(hi: u128, lo: u128) -> Option<(u128, bool)> {
    if hi >= WAD_U128 {
        return None;
    }
    let (hi_u64, _) = split_u128(hi);
    let (q, rem) = RECIP_WAD.div_rem_u192_to_u128(hi_u64, lo);
    Some((q, rem == 0))
}

/// Exact division-free `(floor((hi * 2^128 + lo) / 10^36), exact)` when `hi < 10^36`.
#[inline]
fn div_u256_by_wad_sq_u128(hi: u128, lo: u128) -> Option<(u128, bool)> {
    let (q, rem) = RECIP_WAD_SQ.div_rem_u256_to_u128(hi, lo)?;
    Some((q, rem == 0))
}

/// Exact `floor((2^128 - 1) / d) - 2^64` for normalized `d >= 2^63` (`!d < d`).
#[inline]
fn reciprocal_2by1(d: u64) -> u64 {
    split_u128(
        u128_from_limbs(u64::MAX, !d)
            .checked_div(u128::from(d))
            .unwrap_or(0),
    )
    .0
}

/// Moller & Granlund (2011) Algorithm 4: exact `(u1 * 2^64 + u0) / d` for `u1 < d`, `d >= 2^63`.
#[expect(
    clippy::inline_always,
    reason = "2-by-1 normalized division primitive inlined into invariant-divisor loops"
)]
#[inline(always)]
fn udiv_2by1_norm(u1: u64, u0: u64, d: u64, v: u64) -> (u64, u64) {
    let q = u128::from(v)
        .wrapping_mul(u128::from(u1))
        .wrapping_add(u128_from_limbs(u0, u1));
    let (q0, q1_raw) = split_u128(q);
    let mut q1 = q1_raw.wrapping_add(1);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    if r > q0 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(d);
    }
    if r >= d {
        q1 = q1.wrapping_add(1);
        r = r.wrapping_sub(d);
    }
    (q1, r)
}

/// Moller & Granlund (2011) Algorithm 6: exact `floor((2^192 - 1) / (d1*2^64 + d0)) - 2^64`
/// for `d1 >= 2^63`.
#[inline]
fn reciprocal_3by2(d1: u64, d0: u64) -> u64 {
    let mut v = reciprocal_2by1(d1);
    let mut p = d1.wrapping_mul(v);
    p = p.wrapping_add(d0);
    if p < d0 {
        v = v.wrapping_sub(1);
        if p >= d1 {
            v = v.wrapping_sub(1);
            p = p.wrapping_sub(d1);
        }
        p = p.wrapping_sub(d1);
    }
    let (t0, t1) = split_u128(u128::from(v).wrapping_mul(u128::from(d0)));
    p = p.wrapping_add(t1);
    if p < t1 {
        v = v.wrapping_sub(1);
        if p > d1 || (p == d1 && t0 >= d0) {
            v = v.wrapping_sub(1);
        }
    }
    v
}

/// Moller & Granlund (2011) Algorithm 5: exact `(u2*2^128 + u1*2^64 + u0) / (d1*2^64 + d0)`
/// for `(u2, u1) < (d1, d0)` and `d1 >= 2^63`.
#[expect(
    clippy::inline_always,
    reason = "3-by-2 normalized division primitive inlined into narrow-limb GyroE fixed-point paths"
)]
#[inline(always)]
fn udiv_3by2_norm(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64, recip: u64) -> (u64, u128) {
    let div = u128_from_limbs(d0, d1);
    if u2 == d1 {
        let u_lo = u128_from_limbs(u0, u1);
        let sub = u128::from(d0) << 64;
        let (s_lo, s_carry) = u_lo.overflowing_add(div);
        let (r0, borrow) = s_lo.overflowing_sub(sub);
        if s_carry == borrow {
            return (u64::MAX, r0);
        }
        return (u64::MAX - 1, r0.wrapping_add(div));
    }
    let est = u128::from(recip)
        .wrapping_mul(u128::from(u2))
        .wrapping_add(u128_from_limbs(u1, u2));
    let (q0, q1_raw) = split_u128(est);
    let r1_init = u1.wrapping_sub(q1_raw.wrapping_mul(d1));
    let prod_lo = u128::from(d0).wrapping_mul(u128::from(q1_raw));
    let mut rem = u128_from_limbs(u0, r1_init)
        .wrapping_sub(prod_lo)
        .wrapping_sub(div);
    let mut q1 = q1_raw.wrapping_add(1);
    let (_, r1_new) = split_u128(rem);
    if r1_new >= q0 {
        q1 = q1.wrapping_sub(1);
        rem = rem.wrapping_add(div);
    }
    if rem >= div {
        q1 = q1.wrapping_add(1);
        rem = rem.wrapping_sub(div);
    }
    (q1, rem)
}

/// Precomputed invariant 64-bit divisor reciprocal (zero hardware `div` per quotient limb).
#[derive(Clone, Copy, Debug)]
struct Recip64 {
    d: u64,
    dn: u64,
    v: u64,
    shift: u32,
}

impl Recip64 {
    #[inline]
    fn new(d: u64) -> Self {
        let shift = d.leading_zeros();
        let dn = d << shift;
        let v = reciprocal_2by1(dn);
        Self { d, dn, v, shift }
    }

    #[inline]
    fn div_rem_u256(self, n: U256) -> (U256, u64) {
        let [a0, a1, a2, a3] = *n.as_limbs();
        let s = self.shift;
        let (u4, u3, u2, u1, u0) = if s == 0 {
            (0u64, a3, a2, a1, a0)
        } else {
            let rs = 64 - s;
            (
                a3 >> rs,
                (a3 << s) | (a2 >> rs),
                (a2 << s) | (a1 >> rs),
                (a1 << s) | (a0 >> rs),
                a0 << s,
            )
        };
        let (q3, r3) = udiv_2by1_norm(u4, u3, self.dn, self.v);
        let (q2, r2) = udiv_2by1_norm(r3, u2, self.dn, self.v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.dn, self.v);
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.dn, self.v);
        (U256::from_limbs([q0, q1, q2, q3]), r0 >> s)
    }

    #[inline]
    fn div_rem_u192_to_u128(self, hi_u64: u64, lo: u128) -> (u128, u64) {
        let s = self.shift;
        let (l0, l1) = split_u128(lo);
        let (u2, u1, u0) = if s == 0 {
            (hi_u64, l1, l0)
        } else {
            let rs = 64 - s;
            ((hi_u64 << s) | (l1 >> rs), (l1 << s) | (l0 >> rs), l0 << s)
        };
        let (q1, r1) = udiv_2by1_norm(u2, u1, self.dn, self.v);
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.dn, self.v);
        (u128_from_limbs(q0, q1), r0 >> s)
    }

    #[inline]
    fn mul_div_u128(self, a: u128, b: u128, rounding: Rounding) -> Option<u128> {
        let (hi, lo) = wide_mul_u128(a, b);
        if hi >= u128::from(self.d) {
            return None;
        }
        let (hi_u64, _) = split_u128(hi);
        let (q, rem) = self.div_rem_u192_to_u128(hi_u64, lo);
        if matches!(rounding, Rounding::Up) && rem != 0 {
            q.checked_add(1)
        } else {
            Some(q)
        }
    }

    #[inline]
    fn mul_wad_div_u128(self, a: u128, rounding: Rounding) -> Option<u128> {
        let (hi_u64, lo) = wide_mul_u128_u64(a, WAD_U64);
        if hi_u64 >= self.d {
            return None;
        }
        let (q, rem) = self.div_rem_u192_to_u128(hi_u64, lo);
        if matches!(rounding, Rounding::Up) && rem != 0 {
            q.checked_add(1)
        } else {
            Some(q)
        }
    }
}

/// Precomputed invariant 128-bit divisor reciprocal (zero hardware `div` per quotient limb).
#[derive(Clone, Copy, Debug)]
struct Recip128 {
    d: u128,
    dn_hi: u64,
    dn_lo: u64,
    v: u64,
    shift: u32,
}

impl Recip128 {
    #[inline]
    fn new(d: u128) -> Self {
        let shift = d.leading_zeros();
        let dn = d << shift;
        let (dn_lo, dn_hi) = split_u128(dn);
        let v = reciprocal_3by2(dn_hi, dn_lo);
        Self {
            d,
            dn_hi,
            dn_lo,
            v,
            shift,
        }
    }

    /// Exact `(floor((hi * 2^128 + lo) / d), rem)` when `hi < d`.
    #[expect(
        clippy::inline_always,
        reason = "hot 256-by-128 reciprocal division inlined across GyroE setup and eval"
    )]
    #[inline(always)]
    fn div_rem_u256_to_u128(self, hi: u128, lo: u128) -> Option<(u128, u128)> {
        if hi >= self.d {
            return None;
        }
        let s = self.shift;
        let (u_hi, u_lo) = if s == 0 {
            (hi, lo)
        } else {
            ((hi << s) | (lo >> (128 - s)), lo << s)
        };
        let (u2, u3) = split_u128(u_hi);
        let (u0, u1) = split_u128(u_lo);
        let (q1, r_mid) = udiv_3by2_norm(u3, u2, u1, self.dn_hi, self.dn_lo, self.v);
        let (rm_lo, rm_hi) = split_u128(r_mid);
        let (q0, r_norm) = udiv_3by2_norm(rm_hi, rm_lo, u0, self.dn_hi, self.dn_lo, self.v);
        Some((u128_from_limbs(q0, q1), r_norm >> s))
    }

    #[inline]
    fn div_rem_u384_to_u256(self, [a0, a1, a2, a3, a4, a5]: [u64; 6]) -> Option<(U256, u128)> {
        let s = self.shift;
        if s >= 64 {
            return None;
        }
        let (u6, u5, u4, u3, u2, u1, u0) = if s == 0 {
            (0u64, a5, a4, a3, a2, a1, a0)
        } else {
            let rs = 64 - s;
            (
                a5 >> rs,
                (a5 << s) | (a4 >> rs),
                (a4 << s) | (a3 >> rs),
                (a3 << s) | (a2 >> rs),
                (a2 << s) | (a1 >> rs),
                (a1 << s) | (a0 >> rs),
                a0 << s,
            )
        };
        if u6 != 0 || u5 > self.dn_hi || (u5 == self.dn_hi && u4 >= self.dn_lo) {
            return None;
        }
        let (q3, r3) = if (u5 | u4 | u3) == 0 {
            (0, 0)
        } else {
            udiv_3by2_norm(u5, u4, u3, self.dn_hi, self.dn_lo, self.v)
        };
        let (r3l, r3h) = split_u128(r3);
        let (q2, r2) = if (r3h | r3l | u2) == 0 {
            (0, 0)
        } else {
            udiv_3by2_norm(r3h, r3l, u2, self.dn_hi, self.dn_lo, self.v)
        };
        let (r2l, r2h) = split_u128(r2);
        let (q1, r1) = udiv_3by2_norm(r2h, r2l, u1, self.dn_hi, self.dn_lo, self.v);
        let (r1l, r1h) = split_u128(r1);
        let (q0, r0) = udiv_3by2_norm(r1h, r1l, u0, self.dn_hi, self.dn_lo, self.v);
        Some((U256::from_limbs([q0, q1, q2, q3]), r0 >> s))
    }

    #[expect(
        clippy::inline_always,
        reason = "hot 128x128/128 multiply-divide inlined into GyroE setup"
    )]
    #[inline(always)]
    fn mul_div_u128(self, a: u128, b: u128, rounding: Rounding) -> Option<u128> {
        let (hi, lo) = wide_mul_u128(a, b);
        let (q, rem) = self.div_rem_u256_to_u128(hi, lo)?;
        if matches!(rounding, Rounding::Up) && rem != 0 {
            q.checked_add(1)
        } else {
            Some(q)
        }
    }
}

#[inline]
const fn u512_is_zero(v: U512) -> bool {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *v.as_limbs();
    (l0 | l1 | l2 | l3 | l4 | l5 | l6 | l7) == 0
}

#[inline]
const fn u512_eq(a: U512, b: U512) -> bool {
    let a = *a.as_limbs();
    let b = *b.as_limbs();
    ((a[0] ^ b[0])
        | (a[1] ^ b[1])
        | (a[2] ^ b[2])
        | (a[3] ^ b[3])
        | (a[4] ^ b[4])
        | (a[5] ^ b[5])
        | (a[6] ^ b[6])
        | (a[7] ^ b[7]))
        == 0
}

#[inline]
fn u512_gt(a: U512, b: U512) -> bool {
    let a = *a.as_limbs();
    let b = *b.as_limbs();
    for i in (0..8usize).rev() {
        let ai = a.get(i).copied().unwrap_or(0);
        let bi = b.get(i).copied().unwrap_or(0);
        if ai != bi {
            return ai > bi;
        }
    }
    false
}

/// Inline exact `a - b` returning `Some(a - b)` iff `a >= b` (zero `bcmp`, zero out-of-line call).
#[inline]
fn u512_sub_ge(a: U512, b: U512) -> Option<U512> {
    let a = *a.as_limbs();
    let b = *b.as_limbs();
    let mut out = [0u64; 8];
    let mut borrow = false;
    for i in 0..8usize {
        let ai = a.get(i).copied().unwrap_or(0);
        let bi = b.get(i).copied().unwrap_or(0);
        let (d0, b0) = ai.overflowing_sub(bi);
        let (d1, b1) = d0.overflowing_sub(u64::from(borrow));
        if let Some(slot) = out.get_mut(i) {
            *slot = d1;
        }
        borrow = b0 || b1;
    }
    (!borrow).then_some(U512::from_limbs(out))
}

#[inline]
fn u512_bit_len_fast(v: U512) -> usize {
    let limbs = *v.as_limbs();
    for i in (0..8usize).rev() {
        let w = limbs.get(i).copied().unwrap_or(0);
        if w != 0 {
            return i * 64 + (64 - usize::try_from(w.leading_zeros()).unwrap_or(0));
        }
    }
    0
}

#[inline]
fn shr_u512_limb(limbs: [u64; 8], word: usize, bit: u32, offset: usize) -> u64 {
    let idx = word + offset;
    let lo = limbs.get(idx).copied().unwrap_or(0);
    if bit == 0 {
        lo
    } else {
        let hi = limbs.get(idx + 1).copied().unwrap_or(0);
        (lo >> bit) | (hi << (64 - bit))
    }
}

#[inline]
fn shr_u512_to_u64(v: U512, shift: usize) -> u64 {
    let limbs = *v.as_limbs();
    let word = shift / 64;
    let bit = u32::try_from(shift % 64).unwrap_or(0);
    shr_u512_limb(limbs, word, bit, 0)
}

#[inline]
fn shr_u512_to_u128(v: U512, shift: usize) -> u128 {
    let limbs = *v.as_limbs();
    let word = shift / 64;
    let bit = u32::try_from(shift % 64).unwrap_or(0);
    let w0 = shr_u512_limb(limbs, word, bit, 0);
    let w1 = shr_u512_limb(limbs, word, bit, 1);
    u128_from_limbs(w0, w1)
}

#[inline]
fn shr_u512_to_u256(v: U512, shift: usize) -> U256 {
    let limbs = *v.as_limbs();
    let word = shift / 64;
    let bit = u32::try_from(shift % 64).unwrap_or(0);
    U256::from_limbs([
        shr_u512_limb(limbs, word, bit, 0),
        shr_u512_limb(limbs, word, bit, 1),
        shr_u512_limb(limbs, word, bit, 2),
        shr_u512_limb(limbs, word, bit, 3),
    ])
}

/// Fast inline `floor(sqrt(n))` over `U256` using `u128::isqrt` + 1 `Recip64` Newton step.
#[inline]
fn isqrt_u256_fast(n: U256) -> u128 {
    if let Some(low) = u256_as_u128(n) {
        return low.isqrt();
    }
    let limbs = *n.as_limbs();
    let bits = if limbs[3] != 0 {
        192 + (64 - usize::try_from(limbs[3].leading_zeros()).unwrap_or(0))
    } else {
        128 + (64 - usize::try_from(limbs[2].leading_zeros()).unwrap_or(0))
    };
    let shift = (bits - 127) / 2;
    let n512 = u256_to_u512(n);
    let top = shr_u512_to_u128(n512, shift * 2);
    let r = top.isqrt();
    let (r_u64, _) = split_u128(r);
    let x1 = if r_u64 == u64::MAX {
        let q = shr_u512_to_u128(n512, shift + 64);
        if shift == 64 {
            (1u128 << 127) | (q >> 1)
        } else {
            u128::midpoint(1u128 << (64 + shift), q)
        }
    } else {
        let d = r_u64 + 1;
        let recip = Recip64::new(d);
        let shifted = shr_u512_to_u256(n512, shift);
        let [s0, s1, s2, _] = *shifted.as_limbs();
        let (q, _) = recip.div_rem_u192_to_u128(s2, u128_from_limbs(s0, s1));
        let x0 = (r + 1) << shift;
        u128::midpoint(x0, q)
    };
    let (sq_hi, sq_lo) = wide_mul_u128(x1, x1);
    if u256_from_u128_pair(sq_hi, sq_lo) > n {
        x1 - 1
    } else {
        x1
    }
}

/// Fast division-free `mul_wad_up(a, b)` for `u128` inputs with cold fallback to `fixed::mul_wad_up`.
#[inline]
fn mul_wad_up_fast(a: U256, b: U256) -> Result<U256, ProtocolError> {
    if b == WAD {
        return Ok(a);
    }
    if let (Some(au), Some(bu)) = (u256_as_u128(a), u256_as_u128(b)) {
        let (hi, lo) = wide_mul_u128(au, bu);
        if let Some((q, exact)) = div_u256_by_wad_u128(hi, lo) {
            if exact {
                return Ok(u128_to_u256(q));
            }
            if let Some(q_up) = q.checked_add(1) {
                return Ok(u128_to_u256(q_up));
            }
        }
    }
    mul_wad_up(a, b)
}

/// Fast division-free `mul_wad_down(a, b)` for `u128` inputs with cold fallback.
#[inline]
fn mul_wad_down_fast(a: U256, b: U256) -> Result<U256, ProtocolError> {
    if b == WAD {
        return Ok(a);
    }
    if let (Some(au), Some(bu)) = (u256_as_u128(a), u256_as_u128(b)) {
        if bu == SCALE_DEC6_U128
            && let Some(prod) = au.checked_mul(1_000_000_000_000)
        {
            return Ok(u128_to_u256(prod));
        }
        let (hi, lo) = wide_mul_u128(au, bu);
        if let Some((q, _)) = div_u256_by_wad_u128(hi, lo) {
            return Ok(u128_to_u256(q));
        }
    }
    mul_wad_down(a, b)
}

/// Fast `div_wad_down(a, b)` using optional precomputed [`Recip128`] with cold fallback.
#[inline]
fn div_wad_down_fast(a: U256, b: U256, b_recip: Option<Recip128>) -> Result<U256, ProtocolError> {
    if b == WAD {
        return Ok(a);
    }
    if let Some(au) = u256_as_u128(a) {
        if u256_as_u128(b) == Some(SCALE_DEC6_U128) {
            return Ok(u128_to_u256(RECIP_1E12.div_rem_u192_to_u128(0, au).0));
        }
        let (hi64, lo) = wide_mul_u128_u64(au, WAD_U64);
        if let Some(recip) = b_recip {
            if let Some((q, _)) = recip.div_rem_u256_to_u128(u128::from(hi64), lo) {
                return Ok(u128_to_u256(q));
            }
        } else if let Some(bu) = u256_as_u128(b)
            && bu != 0
            && u128::from(hi64) < bu
            && let Some((q, _)) = Recip128::new(bu).div_rem_u256_to_u128(u128::from(hi64), lo)
        {
            return Ok(u128_to_u256(q));
        }
    }
    div_wad_down(a, b)
}

/// Fast exact lower-bounded Newton step `step` satisfying `0 <= step <= floor(f_val / deriv)` and
/// `step >= 1` whenever `f_val >= deriv`, delivering `>= 62` bits per iteration with zero
/// 512-bit variable shifts and zero `__udivti3`.
#[inline]
fn fast_newton_step_u512(f_val: U512, deriv: U512) -> Option<U512> {
    if u512_is_zero(deriv) {
        return None;
    }
    if u512_gt(deriv, f_val) {
        return Some(U512::ZERO);
    }
    let d_bits = u512_bit_len_fast(deriv);
    let f_bits = u512_bit_len_fast(f_val);
    let shift = if f_bits <= d_bits + 64 {
        d_bits.saturating_sub(63)
    } else {
        let s = f_bits - 127;
        if d_bits <= s {
            return f_val.checked_div(deriv);
        }
        s
    };
    let d_top = shr_u512_to_u64(deriv, shift);
    let d_div = d_top.checked_add(1)?;
    let f_top = shr_u512_to_u128(f_val, shift);
    let step_lo = u64::try_from(f_top).map_or_else(
        |_| Recip64::new(d_div).div_rem_u192_to_u128(0, f_top).0,
        |f64| u128::from(f64 / d_div),
    );
    Some(u128_to_u512(step_lo.max(1)))
}

/// Dimensionless Q56 cancelled-cubic seed for `L*` in Gyro3, strictly `<= hi_mean` and accurate to
/// ~48+ bits across arbitrary balance scales and tight pegs (`a = 0.9999999`), reducing exact
/// 512-bit Newton to 1–2 iterations.
#[expect(
    clippy::too_many_lines,
    reason = "self-contained dimensionless Q56 cancelled-cubic Newton seed"
)]
fn gyro3_cancelled_seed_u128(
    oma_u64: u64,
    [b0, b1, b2]: [U512; 3],
    lo_bound: U512,
    hi_mean: U512,
) -> U512 {
    const S_SHIFT: u32 = 56;
    const S_U128: u128 = 1u128 << S_SHIFT;
    const S_I128: i128 = 1i128 << S_SHIFT;

    if u512_gt(lo_bound.saturating_add(U512::from(4u64)), hi_mean) {
        return hi_mean;
    }
    let b_max = b0.max(b1).max(b2);
    let b_bits = u512_bit_len_fast(b_max);
    if b_bits == 0 {
        return hi_mean;
    }
    let sh = b_bits.saturating_sub(58);
    let bs0 = shr_u512_to_u64(b0, sh);
    let bs1 = shr_u512_to_u64(b1, sh);
    let bs2 = shr_u512_to_u64(b2, sh);
    let bs_sum = bs0.wrapping_add(bs1).wrapping_add(bs2);
    if bs_sum == 0 {
        return hi_mean;
    }
    let sum_recip = Recip64::new(bs_sum);
    let to_z = |bs: u64| -> i128 {
        let num = u128::from(bs).wrapping_mul(3) << S_SHIFT;
        let (q, _) = sum_recip.div_rem_u192_to_u128(0, num);
        i128::try_from(q).unwrap_or(0).wrapping_sub(S_I128)
    };
    let z0 = to_z(bs0);
    let z1 = to_z(bs1);
    let z2 = to_z(bs2);

    // Z2 = (z0*z1 + z0*z2 + z1*z2) / S <= 0; Z3 = (z0*z1/S * z2) / S.
    let z01 = z0.wrapping_mul(z1);
    let z2_q = z01
        .wrapping_add(z0.wrapping_mul(z2))
        .wrapping_add(z1.wrapping_mul(z2))
        >> S_SHIFT;
    let z3_q = (z01 >> S_SHIFT).wrapping_mul(z2) >> S_SHIFT;

    // g = floor(oma * 2^56 / 10^18) via compile-time RECIP_WAD (zero div).
    let oma_sh = u128::from(oma_u64) << S_SHIFT;
    let g_u = RECIP_WAD.div_rem_u192_to_u128(0, oma_sh).0;
    let g_i = i128::try_from(g_u).unwrap_or(0);
    let one_m_g = S_I128.wrapping_sub(g_i);

    let c0_i = z2_q
        .wrapping_neg()
        .wrapping_sub(g_i.wrapping_mul(z3_q) >> S_SHIFT);
    if c0_i <= 0 {
        return hi_mean;
    }
    let c0 = c0_i.unsigned_abs();
    let g_om = g_i.wrapping_mul(one_m_g) >> S_SHIFT;
    let c1_i = (3 * S_I128).wrapping_sub(g_om.wrapping_mul(z2_q) >> S_SHIFT);
    if c1_i <= 0 {
        return hi_mean;
    }
    let c1 = c1_i.unsigned_abs();
    let c2 = (3 * g_u).wrapping_mul((2 * S_U128).wrapping_sub(g_u)) >> S_SHIFT;
    let g2 = g_u.wrapping_mul(g_u) >> S_SHIFT;
    let c3 = g2.wrapping_mul((3 * S_U128).wrapping_sub(3 * g_u).wrapping_add(g2)) >> S_SHIFT;

    let den_init_hi = u64::try_from(c1 >> 28).unwrap_or(1).max(1);
    let mut x = u64::try_from(c0 << 28)
        .map_or_else(
            |_| {
                let den_init_lo = u64::try_from(c1 >> 44).unwrap_or(1).max(1);
                u128::from(u64::try_from(c0 << 12).unwrap_or(u64::MAX) / den_init_lo)
            },
            |c0_sh| u128::from(c0_sh / den_init_hi),
        )
        .min(S_U128);
    for _ in 0..6u8 {
        let x2 = x.wrapping_mul(x) >> S_SHIFT;
        let x3 = x2.wrapping_mul(x) >> S_SHIFT;
        let pos = c0.wrapping_add(c2.wrapping_mul(x2) >> S_SHIFT);
        let neg = (c1.wrapping_mul(x) >> S_SHIFT).wrapping_add(c3.wrapping_mul(x3) >> S_SHIFT);
        let dh_pos = c1.wrapping_add(3u128.wrapping_mul(c3.wrapping_mul(x2) >> S_SHIFT));
        let dh_neg = 2u128.wrapping_mul(c2.wrapping_mul(x) >> S_SHIFT);
        if dh_pos <= dh_neg {
            break;
        }
        let dh = dh_pos.wrapping_sub(dh_neg);
        let h_abs = pos.abs_diff(neg);
        let dx = u64::try_from(h_abs << 28).map_or_else(
            |_| {
                u64::try_from(h_abs << 12).map_or_else(
                    |_| h_abs.min(S_U128),
                    |h64| {
                        let dh_hi = u64::try_from(dh >> 44).unwrap_or(1).max(1);
                        u128::from(h64 / dh_hi)
                    },
                )
            },
            |h64| {
                let dh_hi = u64::try_from(dh >> 28).unwrap_or(1).max(1);
                u128::from(h64 / dh_hi)
            },
        );
        if pos > neg {
            x = x.saturating_add(dx).min(S_U128);
        } else {
            x = x.saturating_sub(dx);
        }
        if dx <= 4 {
            break;
        }
    }

    // Back off slightly so L_seed = hi_mean - eps is strictly >= L* (preserving monotonic descent).
    let margin = (x >> 44).wrapping_add(64);
    let x_safe = x.saturating_sub(margin);
    if x_safe == 0 {
        return hi_mean;
    }
    let Some(b_sum_512) = b0.checked_add(b1).and_then(|s| s.checked_add(b2)) else {
        return hi_mean;
    };
    let Some(p512) = checked_mul_u512_by_u128(b_sum_512, x_safe) else {
        return hi_mean;
    };
    // eps = floor(b_sum * x_safe / (3 * 2^56))
    let shifted = shr_u512_to_u256(p512, usize::try_from(S_SHIFT).unwrap_or(56));
    let (eps_256, _) = RECIP_3.div_rem_u256(shifted);
    let eps = u256_to_u512(eps_256);
    let Some(seed) = u512_sub_ge(hi_mean, eps) else {
        return hi_mean;
    };
    if u512_gt(lo_bound, seed) {
        lo_bound
    } else {
        seed
    }
}

/// Exact 3-limb (`< 2^192`) times 3-limb product `[u64; 6]` (9 `mulq`s vs 64 in `U512`).
#[inline]
fn mul_3x3(a: [u64; 3], b: [u64; 3]) -> [u64; 6] {
    let mut out = [0u64; 6];
    let b0 = u128::from(b[0]);
    let b1 = u128::from(b[1]);
    let b2 = u128::from(b[2]);

    // i = 0
    let a0 = u128::from(a[0]);
    let (w0, c0) = split_u128(a0.wrapping_mul(b0));
    let (w1, c1) = split_u128(a0.wrapping_mul(b1).wrapping_add(u128::from(c0)));
    let (w2, w3) = split_u128(a0.wrapping_mul(b2).wrapping_add(u128::from(c1)));
    out[0] = w0;
    out[1] = w1;
    out[2] = w2;
    out[3] = w3;

    // i = 1
    let a1 = u128::from(a[1]);
    let (w1, c0) = split_u128(a1.wrapping_mul(b0).wrapping_add(u128::from(out[1])));
    let (w2, c1) = split_u128(
        a1.wrapping_mul(b1)
            .wrapping_add(u128::from(out[2]))
            .wrapping_add(u128::from(c0)),
    );
    let (w3, w4) = split_u128(
        a1.wrapping_mul(b2)
            .wrapping_add(u128::from(out[3]))
            .wrapping_add(u128::from(c1)),
    );
    out[1] = w1;
    out[2] = w2;
    out[3] = w3;
    out[4] = w4;

    // i = 2
    let a2 = u128::from(a[2]);
    let (w2, c0) = split_u128(a2.wrapping_mul(b0).wrapping_add(u128::from(out[2])));
    let (w3, c1) = split_u128(
        a2.wrapping_mul(b1)
            .wrapping_add(u128::from(out[3]))
            .wrapping_add(u128::from(c0)),
    );
    let (w4, w5) = split_u128(
        a2.wrapping_mul(b2)
            .wrapping_add(u128::from(out[4]))
            .wrapping_add(u128::from(c1)),
    );
    out[2] = w2;
    out[3] = w3;
    out[4] = w4;
    out[5] = w5;
    out
}

/// Checked 6-limb times 3-limb product returning `U512` (18 `mulq`s vs 64 in `U512::checked_mul`).
#[expect(
    clippy::too_many_lines,
    reason = "fully unrolled 6x3 limb multiplication for Gyro3 Stage-1 cubic Newton"
)]
#[inline]
fn checked_mul_6x3_to_u512(a: [u64; 6], b: [u64; 3]) -> Option<U512> {
    let mut out = [0u64; 8];
    let [a0, a1, a2, a3, a4, a5] = a;

    // j = 0
    let b0 = u128::from(b[0]);
    let (w0, c0) = split_u128(u128::from(a0).wrapping_mul(b0));
    let (w1, c1) = split_u128(u128::from(a1).wrapping_mul(b0).wrapping_add(u128::from(c0)));
    let (w2, c2) = split_u128(u128::from(a2).wrapping_mul(b0).wrapping_add(u128::from(c1)));
    let (w3, c3) = split_u128(u128::from(a3).wrapping_mul(b0).wrapping_add(u128::from(c2)));
    let (w4, c4) = split_u128(u128::from(a4).wrapping_mul(b0).wrapping_add(u128::from(c3)));
    let (w5, w6) = split_u128(u128::from(a5).wrapping_mul(b0).wrapping_add(u128::from(c4)));
    out[0] = w0;
    out[1] = w1;
    out[2] = w2;
    out[3] = w3;
    out[4] = w4;
    out[5] = w5;
    out[6] = w6;

    // j = 1
    let b1 = u128::from(b[1]);
    if b1 != 0 {
        let (w1, c0) = split_u128(
            u128::from(a0)
                .wrapping_mul(b1)
                .wrapping_add(u128::from(out[1])),
        );
        let (w2, c1) = split_u128(
            u128::from(a1)
                .wrapping_mul(b1)
                .wrapping_add(u128::from(out[2]))
                .wrapping_add(u128::from(c0)),
        );
        let (w3, c2) = split_u128(
            u128::from(a2)
                .wrapping_mul(b1)
                .wrapping_add(u128::from(out[3]))
                .wrapping_add(u128::from(c1)),
        );
        let (w4, c3) = split_u128(
            u128::from(a3)
                .wrapping_mul(b1)
                .wrapping_add(u128::from(out[4]))
                .wrapping_add(u128::from(c2)),
        );
        let (w5, c4) = split_u128(
            u128::from(a4)
                .wrapping_mul(b1)
                .wrapping_add(u128::from(out[5]))
                .wrapping_add(u128::from(c3)),
        );
        let (w6, w7) = split_u128(
            u128::from(a5)
                .wrapping_mul(b1)
                .wrapping_add(u128::from(out[6]))
                .wrapping_add(u128::from(c4)),
        );
        out[1] = w1;
        out[2] = w2;
        out[3] = w3;
        out[4] = w4;
        out[5] = w5;
        out[6] = w6;
        out[7] = w7;
    }

    // j = 2
    let b2 = u128::from(b[2]);
    if b2 != 0 {
        let (w2, c0) = split_u128(
            u128::from(a0)
                .wrapping_mul(b2)
                .wrapping_add(u128::from(out[2])),
        );
        let (w3, c1) = split_u128(
            u128::from(a1)
                .wrapping_mul(b2)
                .wrapping_add(u128::from(out[3]))
                .wrapping_add(u128::from(c0)),
        );
        let (w4, c2) = split_u128(
            u128::from(a2)
                .wrapping_mul(b2)
                .wrapping_add(u128::from(out[4]))
                .wrapping_add(u128::from(c1)),
        );
        let (w5, c3) = split_u128(
            u128::from(a3)
                .wrapping_mul(b2)
                .wrapping_add(u128::from(out[5]))
                .wrapping_add(u128::from(c2)),
        );
        let (w6, c4) = split_u128(
            u128::from(a4)
                .wrapping_mul(b2)
                .wrapping_add(u128::from(out[6]))
                .wrapping_add(u128::from(c3)),
        );
        let (w7, c5) = split_u128(
            u128::from(a5)
                .wrapping_mul(b2)
                .wrapping_add(u128::from(out[7]))
                .wrapping_add(u128::from(c4)),
        );
        if c5 != 0 {
            return None;
        }
        out[2] = w2;
        out[3] = w3;
        out[4] = w4;
        out[5] = w5;
        out[6] = w6;
        out[7] = w7;
    }

    Some(U512::from_limbs(out))
}

#[inline]
fn add_3limbs(a: [u64; 3], b: [u64; 3]) -> Option<[u64; 3]> {
    let (w0, c0) = a[0].overflowing_add(b[0]);
    let s1 = u128::from(a[1])
        .wrapping_add(u128::from(b[1]))
        .wrapping_add(u128::from(c0));
    let (w1, c1) = split_u128(s1);
    let s2 = u128::from(a[2])
        .wrapping_add(u128::from(b[2]))
        .wrapping_add(u128::from(c1));
    let (w2, c2) = split_u128(s2);
    (c2 == 0).then_some([w0, w1, w2])
}

#[inline]
fn mul_u128_by_u64_to_3limbs(a: u128, b: u64) -> [u64; 3] {
    let (hi, lo) = wide_mul_u128_u64(a, b);
    let (l0, l1) = split_u128(lo);
    [l0, l1, hi]
}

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
struct PreparedGyroEFast {
    bal_in: u128,
    bal_out: u128,
    off_in: u128,
    off_out: u128,
    a_e36: u128,
    a_e36_recip: RecipSmall,
    cs_factor_e36: u128,
    d2_u: u128,
    lam: u128,
    lam_recip: RecipSmall,
    term1: U512,
    zero_for_one: bool,
}

#[derive(Clone, Copy, Debug)]
struct PreparedGyroEWide {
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
    reason = "PreparedGyro is boxed once inside PreparedPoolQuoteInner::Gyro; Fast avoids wide init"
)]
#[derive(Clone, Copy, Debug)]
enum PreparedGyroE {
    Fast(PreparedGyroEFast),
    Wide(PreparedGyroEWide),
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
    scale_out_recip: Option<Recip128>,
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
        let scale_out_recip = if scale_out == WAD {
            None
        } else {
            u256_as_u128(scale_out)
                .filter(|&s| s != 0)
                .map(Recip128::new)
        };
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
            scale_out_recip,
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
        let fee_paid = mul_wad_up_fast(amount_in, self.fee_wad)?;
        let dx_net_raw = amount_in
            .checked_sub(fee_paid)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        let dx_scaled = mul_wad_down_fast(dx_net_raw, self.scale_in)?;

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
            PreparedGyroInner::Elliptic(elliptic) => eval_gyroe_prepared(elliptic, dx_scaled)?,
        };

        let amount_out = div_wad_down_fast(out_scaled, self.scale_out, self.scale_out_recip)?;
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

/// Fast `i128` path for `derive_eclp_params`, returning `None` if any intermediate exceeds `i128`
/// (caller falls back to exact `I512` cold path).
fn derive_eclp_params_i128(
    c: I256,
    s: I256,
    alpha: I256,
    beta: I256,
    lambda: I256,
) -> Option<GyroEParams> {
    let cu = u256_as_u128(c.unsigned_abs())?;
    let su = u256_as_u128(s.unsigned_abs())?;
    let au = u256_as_u128(alpha.unsigned_abs())?;
    let bu = u256_as_u128(beta.unsigned_abs())?;
    let lu = u256_as_u128(lambda.unsigned_abs())?;

    let (alpha_x, alpha_y) = compute_tau_xp_u128(cu, su, au, lu)?;
    let (beta_x, beta_y) = compute_tau_xp_u128(cu, su, bu, lu)?;

    let c2 = cu.checked_mul(cu)?;
    let s2 = su.checked_mul(su)?;
    let sc = su.checked_mul(cu)?;
    let d_sq_u = c2.checked_add(s2)?.checked_mul(100)?;
    let d_sq_i = i128::try_from(d_sq_u).ok()?;

    let diff_x = beta_x.checked_sub(alpha_x)?;
    let u_i = signed_mul_div_wad_sq_i128(sc, diff_x)?;
    let v_i = signed_mul_div_wad_sq_i128(s2, beta_y)?
        .checked_add(signed_mul_div_wad_sq_i128(c2, alpha_y)?)?;
    let diff_y = beta_y.checked_sub(alpha_y)?;
    let w_i = signed_mul_div_wad_sq_i128(sc, diff_y)?;
    let z_i = signed_mul_div_wad_sq_i128(c2, beta_x)?
        .checked_add(signed_mul_div_wad_sq_i128(s2, alpha_x)?)?;

    Some(GyroEParams {
        c,
        s,
        alpha,
        beta,
        lambda,
        tau_alpha_x: i128_to_i256(alpha_x),
        tau_alpha_y: i128_to_i256(alpha_y),
        tau_beta_x: i128_to_i256(beta_x),
        tau_beta_y: i128_to_i256(beta_y),
        u: i128_to_i256(u_i),
        v: i128_to_i256(v_i),
        w: i128_to_i256(w_i),
        z: i128_to_i256(z_i),
        d_sq: i128_to_i256(d_sq_i),
    })
}

#[inline]
fn signed_mul_div_wad_sq_i128(pos_a: u128, signed_b: i128) -> Option<i128> {
    let (hi, lo) = wide_mul_u128(pos_a, signed_b.unsigned_abs());
    let (q, _) = div_u256_by_wad_sq_u128(hi, lo)?;
    let q_i = i128::try_from(q).ok()?;
    if signed_b < 0 {
        q_i.checked_neg()
    } else {
        Some(q_i)
    }
}

/// Fast exact `u128`/`Recip128` `compute_tau_xp` with single shared reciprocal for `norm`.
fn compute_tau_xp_u128(c: u128, s: u128, p: u128, lambda: u128) -> Option<(i128, i128)> {
    let (cp_hi, cp_lo) = wide_mul_u128(c, p);
    let (cp, _) = div_u256_by_wad_u128(cp_hi, cp_lo)?;
    let d0_neg = cp < s;
    let d0_abs = cp.abs_diff(s);

    let (rx_hi, rx_lo) = wide_mul_u128(lambda, d0_abs);
    let (abs_x, _) = div_u256_by_wad_u128(rx_hi, rx_lo)?;

    let (sp_hi, sp_lo) = wide_mul_u128(s, p);
    let (sp, _) = div_u256_by_wad_u128(sp_hi, sp_lo)?;
    let abs_y = c.checked_add(sp)?;

    let norm = if let Some(x2_u) = abs_x.checked_mul(abs_x)
        && let Some(y2_u) = abs_y.checked_mul(abs_y)
        && let Some(nsq_u) = x2_u.checked_add(y2_u)
    {
        nsq_u.isqrt()
    } else {
        let (x2_hi, x2_lo) = wide_mul_u128(abs_x, abs_x);
        let (y2_hi, y2_lo) = wide_mul_u128(abs_y, abs_y);
        let x2 = u256_from_u128_pair(x2_hi, x2_lo);
        let y2 = u256_from_u128_pair(y2_hi, y2_lo);
        let norm_sq = x2.checked_add(y2)?;
        isqrt_u256_fast(norm_sq)
    };
    if norm == 0 {
        return None;
    }

    let (mag_x, mag_y) = if let Ok(norm_u64) = u64::try_from(norm) {
        let norm_recip = Recip64::new(norm_u64);
        (
            norm_recip.mul_div_u128(abs_x, ONE_XP_U128, Rounding::Down)?,
            norm_recip.mul_div_u128(abs_y, ONE_XP_U128, Rounding::Down)?,
        )
    } else {
        let norm_recip = Recip128::new(norm);
        (
            norm_recip.mul_div_u128(abs_x, ONE_XP_U128, Rounding::Down)?,
            norm_recip.mul_div_u128(abs_y, ONE_XP_U128, Rounding::Down)?,
        )
    };
    let tau_x_mag = i128::try_from(mag_x).ok()?;
    let tau_y = i128::try_from(mag_y).ok()?;
    let tau_x = if d0_neg && abs_x != 0 {
        tau_x_mag.checked_neg()?
    } else {
        tau_x_mag
    };
    Some((tau_x, tau_y))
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
    if let Some(fast) = derive_eclp_params_i128(c, s, alpha, beta, lambda) {
        return Ok(fast);
    }
    derive_eclp_params_cold(c, s, alpha, beta, lambda)
}

#[cold]
#[inline(never)]
fn derive_eclp_params_cold(
    c: I256,
    s: I256,
    alpha: I256,
    beta: I256,
    lambda: I256,
) -> Result<GyroEParams, ProtocolError> {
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

    let fee_paid = mul_wad_up_fast(amount_in, fee_wad)?;
    let dx_net_raw = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let dx_scaled = mul_wad_down_fast(dx_net_raw, scale_in)?;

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
        GyroFlavor::GyroE => quote_gyroe_direct(view, idx_in, idx_out, dx_scaled)?,
    };

    let amount_out = div_wad_down_fast(out_scaled, scale_out, None)?;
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
    if let (Some(dx_u), Some(eff_in_u), Some(eff_out_u), Some(bal_out_u)) = (
        u256_as_u128(dx_scaled),
        u512_as_u128(state.eff_in),
        u512_as_u128(state.eff_out),
        u512_as_u128(state.bal_out_scaled),
    ) && let Some(denom_u) = eff_in_u.checked_add(dx_u)
        && denom_u != 0
    {
        let (hi, lo) = wide_mul_u128(eff_out_u, dx_u);
        if let Some((out_u, _)) = Recip128::new(denom_u).div_rem_u256_to_u128(hi, lo) {
            if out_u >= bal_out_u {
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
            return Ok(u128_to_u256(out_u));
        }
    }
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
    let (lo_bound, hi_bound) = if let (Some(oma_u64), Some(b_min_u), Some(b_max_u)) = (
        u512_as_u64(one_minus_a),
        u512_as_u128(b_min),
        u512_as_u128(b_max),
    ) && oma_u64 != 0
    {
        let oma_recip = Recip64::new(oma_u64);
        if let (Some(lo_u), Some(hi_u)) = (
            oma_recip.mul_wad_div_u128(b_min_u, Rounding::Down),
            oma_recip.mul_wad_div_u128(b_max_u, Rounding::Up),
        ) {
            let lo_u = lo_u.max(1);
            let hi_u = hi_u.max(lo_u);
            (u128_to_u512(lo_u), u128_to_u512(hi_u))
        } else {
            let lo_b =
                mul_div_u512(b_min, WAD_U512, one_minus_a, Rounding::Down)?.max(U512::from(1u64));
            let hi_b = mul_div_u512(b_max, WAD_U512, one_minus_a, Rounding::Up)?.max(lo_b);
            (lo_b, hi_b)
        }
    } else {
        let lo_b =
            mul_div_u512(b_min, WAD_U512, one_minus_a, Rounding::Down)?.max(U512::from(1u64));
        let hi_b = mul_div_u512(b_max, WAD_U512, one_minus_a, Rounding::Up)?.max(lo_b);
        (lo_b, hi_b)
    };
    let (lo, hi) = solve_gyro3_invariant(a, [b0, b1, b2], lo_bound, hi_bound)?;

    let bals = [b0, b1, b2];
    let bal_in = bals
        .get(idx_in)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Gyro balance out of bounds",
        ))?;
    let bal_out = bals
        .get(idx_out)
        .copied()
        .ok_or(ProtocolError::InvalidParameters(
            "Gyro balance out of bounds",
        ))?;
    // Round virt_in UP (using hi) and virt_out DOWN (using lo) conservatively!
    let (virt_in, virt_out) = if let (Some(a_u64), Some(hi_u), Some(lo_u)) =
        (u512_as_u64(a), u512_as_u128(hi), u512_as_u128(lo))
    {
        let (hi_hi, hi_lo) = wide_mul_u128_u64(hi_u, a_u64);
        let (lo_hi, lo_lo) = wide_mul_u128_u64(lo_u, a_u64);
        if let (Some((vi_q, vi_ex)), Some((vo_q, _))) = (
            div_u256_by_wad_u128(u128::from(hi_hi), hi_lo),
            div_u256_by_wad_u128(u128::from(lo_hi), lo_lo),
        ) && let Some(vi) = if vi_ex {
            Some(vi_q)
        } else {
            vi_q.checked_add(1)
        } {
            (u128_to_u512(vi), u128_to_u512(vo_q))
        } else {
            (
                mul_div_u512(hi, a, WAD_U512, Rounding::Up)?,
                mul_div_u512(lo, a, WAD_U512, Rounding::Down)?,
            )
        }
    } else {
        (
            mul_div_u512(hi, a, WAD_U512, Rounding::Up)?,
            mul_div_u512(lo, a, WAD_U512, Rounding::Down)?,
        )
    };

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
#[cfg(test)]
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

/// Fast exact 3-limb check of `(WAD * L)^3 >= (WAD * b0 + a * L)(WAD * b1 + a * L)(WAD * b2 + a * L)`.
#[inline]
fn gyro3_exact_nonneg_3limb(l: u128, a_u64: u64, wb: [[u64; 3]; 3]) -> Option<bool> {
    let al = mul_u128_by_u64_to_3limbs(l, a_u64);
    let p0 = add_3limbs(wb[0], al)?;
    let p1 = add_3limbs(wb[1], al)?;
    let p2 = add_3limbs(wb[2], al)?;
    let rhs = checked_mul_6x3_to_u512(mul_3x3(p0, p1), p2)?;
    let wl = mul_u128_by_u64_to_3limbs(l, WAD_U64);
    let lhs = checked_mul_6x3_to_u512(mul_3x3(wl, wl), wl)?;
    Some(lhs >= rhs)
}

/// Checked integer Newton-Raphson solver for the exact Gyro3 cubic `F(L) = 0`, returning the exact
/// 1-wei bracket `(lo, hi)` where `hi` is the smallest integer in `[lo_bound, hi_bound]` with
/// `F(hi) >= 0`, or `None` on intermediate 512-bit overflow (caller falls back to binary search).
#[expect(
    clippy::too_many_lines,
    reason = "self-contained Stage-1 3-limb Newton solver with AM-GM seed and 1-wei bracket proof"
)]
fn solve_gyro3_newton(
    a: U512,
    [b0, b1, b2]: [U512; 3],
    lo_bound: U512,
    hi_bound: U512,
) -> Option<(U512, U512)> {
    let a_u64 = u512_as_u64(a)?;
    let three_wad_u64 = WAD_U64.checked_mul(3)?;
    // Quick overflow pre-check: ensure `(WAD * hi_bound)^3` fits in `U512`.
    // Any `wl_hi` whose cube fits in `U512` satisfies `wl_hi < 2^171`, so `hi_bound < 2^111 < 2^128`.
    let hi_u = u512_as_u128(hi_bound)?;
    let lo_u = u512_as_u128(lo_bound)?;
    let wl_hi = mul_u128_by_u64_to_3limbs(hi_u, WAD_U64);
    let _ = checked_mul_6x3_to_u512(mul_3x3(wl_hi, wl_hi), wl_hi)?;

    let b0_u = u512_as_u128(b0)?;
    let b1_u = u512_as_u128(b1)?;
    let b2_u = u512_as_u128(b2)?;
    let wb = [
        mul_u128_by_u64_to_3limbs(b0_u, WAD_U64),
        mul_u128_by_u64_to_3limbs(b1_u, WAD_U64),
        mul_u128_by_u64_to_3limbs(b2_u, WAD_U64),
    ];

    // Start from dimensionless Q56 cancelled-cubic seed (falling back to AM-GM hi_mean if ever < L*).
    let (hi_mean_u, mut l) = if let Some(oma_u64) = WAD_U64.checked_sub(a_u64).filter(|&v| v != 0)
        && let Some(three_oma) = oma_u64.checked_mul(3)
        && let Some(b_sum) = b0_u.checked_add(b1_u).and_then(|s| s.checked_add(b2_u))
        && let Some(hm) = Recip64::new(three_oma).mul_wad_div_u128(b_sum, Rounding::Up)
    {
        let hm_clamped = hm.min(hi_u).max(lo_u);
        let seed_512 =
            gyro3_cancelled_seed_u128(oma_u64, [b0, b1, b2], lo_bound, u128_to_u512(hm_clamped));
        let seed_u = u512_as_u128(seed_512).unwrap_or(hm_clamped);
        (hm_clamped, seed_u)
    } else {
        (hi_u, hi_u)
    };

    let mut verified_nonneg = false;
    let mut exact_zero = false;
    for iter in 0..32u8 {
        let al = mul_u128_by_u64_to_3limbs(l, a_u64);
        let p0 = add_3limbs(wb[0], al)?;
        let p1 = add_3limbs(wb[1], al)?;
        let p2 = add_3limbs(wb[2], al)?;
        let p01 = mul_3x3(p0, p1);
        let rhs = checked_mul_6x3_to_u512(p01, p2)?;
        let wl = mul_u128_by_u64_to_3limbs(l, WAD_U64);
        let wl_sq = mul_3x3(wl, wl);
        let lhs = checked_mul_6x3_to_u512(wl_sq, wl)?;

        let Some(f_val) = u512_sub_ge(lhs, rhs) else {
            if iter == 0 && l != hi_mean_u {
                l = hi_mean_u;
                continue;
            }
            verified_nonneg = false;
            break;
        };
        verified_nonneg = true;
        if u512_is_zero(f_val) {
            exact_zero = true;
            break;
        }

        // F'(L) = 3 * WAD * (WAD * L)^2 - a * (p0*p1 + p0*p2 + p1*p2) > 0 for all L >= L*.
        let p02 = mul_3x3(p0, p2);
        let p12 = mul_3x3(p1, p2);
        let u512_from_6 =
            |x: [u64; 6]| U512::from_limbs([x[0], x[1], x[2], x[3], x[4], x[5], 0, 0]);
        let sum_pairs = u512_from_6(p01)
            .checked_add(u512_from_6(p02))?
            .checked_add(u512_from_6(p12))?;
        let d_pos = checked_mul_u512_by_u64(u512_from_6(wl_sq), three_wad_u64)?;
        let d_neg = checked_mul_u512_by_u64(sum_pairs, a_u64)?;
        let deriv = u512_sub_ge(d_pos, d_neg)?;
        let step_512 = fast_newton_step_u512(f_val, deriv)?;
        if u512_is_zero(step_512) {
            break;
        }
        let step = u512_as_u128(step_512)?;
        let next = l.saturating_sub(step).max(lo_u);
        if next >= l {
            break;
        }
        l = next;
        verified_nonneg = false;
    }

    if exact_zero {
        let lo_out = l.saturating_sub(1).max(lo_u);
        return Some((u128_to_u512(lo_out), u128_to_u512(l)));
    }

    // Exact integer bracket verification guaranteeing smallest `l >= lo_bound` with `F(l) >= 0`.
    if !verified_nonneg {
        for _ in 0..8u8 {
            if gyro3_exact_nonneg_3limb(l, a_u64, wb)? {
                verified_nonneg = true;
                break;
            }
            if l >= hi_u {
                break;
            }
            l = l.checked_add(1)?;
        }
        if !verified_nonneg && !gyro3_exact_nonneg_3limb(l, a_u64, wb)? {
            return None;
        }
    }

    let mut prev_verified_neg = l <= lo_u;
    for _ in 0..8u8 {
        if l <= lo_u {
            prev_verified_neg = true;
            break;
        }
        let prev = l - 1;
        if !gyro3_exact_nonneg_3limb(prev, a_u64, wb)? {
            prev_verified_neg = true;
            break;
        }
        l = prev;
    }
    if !prev_verified_neg {
        return None;
    }

    let lo_out = l.saturating_sub(1).max(lo_u);
    Some((u128_to_u512(lo_out), u128_to_u512(l)))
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
        u512_sub_ge(lhs, rhs).map_or_else(
            || Self {
                neg: true,
                mag: u512_sub_ge(rhs, lhs).unwrap_or(U512::ZERO),
            },
            |d| Self { neg: false, mag: d },
        )
    }

    #[inline]
    const fn neg(self) -> Self {
        Self {
            neg: !self.neg && !u512_is_zero(self.mag),
            mag: self.mag,
        }
    }

    #[inline]
    const fn is_nonneg(self) -> bool {
        !self.neg || u512_is_zero(self.mag)
    }

    #[inline]
    fn checked_add(self, rhs: Self) -> Option<Self> {
        if self.neg == rhs.neg {
            let mag = self.mag.checked_add(rhs.mag)?;
            Some(Self {
                neg: self.neg && !u512_is_zero(mag),
                mag,
            })
        } else if let Some(mag) = u512_sub_ge(self.mag, rhs.mag) {
            Some(Self {
                neg: self.neg && !u512_is_zero(mag),
                mag,
            })
        } else {
            let mag = u512_sub_ge(rhs.mag, self.mag)?;
            Some(Self {
                neg: rhs.neg && !u512_is_zero(mag),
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
        let mag = checked_mul_u512_fast(self.mag, rhs.mag)?;
        Some(Self {
            neg: (self.neg ^ rhs.neg) && !u512_is_zero(mag),
            mag,
        })
    }

    #[inline]
    fn checked_mul_u512(self, rhs: U512) -> Option<Self> {
        let mag = checked_mul_u512_fast(self.mag, rhs)?;
        Some(Self {
            neg: self.neg && !u512_is_zero(mag),
            mag,
        })
    }

    #[inline]
    fn checked_mul_u64(self, rhs: u64) -> Option<Self> {
        let mag = checked_mul_u512_by_u64(self.mag, rhs)?;
        Some(Self {
            neg: self.neg && !u512_is_zero(mag),
            mag,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct SignedU256 {
    mag: U256,
    neg: bool,
}

impl SignedU256 {
    #[inline]
    fn from_diff(lhs: U256, rhs: U256) -> Self {
        if lhs >= rhs {
            Self {
                mag: lhs.wrapping_sub(rhs),
                neg: false,
            }
        } else {
            Self {
                mag: rhs.wrapping_sub(lhs),
                neg: true,
            }
        }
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
            let mag = self.mag.wrapping_sub(rhs.mag);
            Some(Self {
                neg: self.neg && !mag.is_zero(),
                mag,
            })
        } else {
            let mag = rhs.mag.wrapping_sub(self.mag);
            Some(Self {
                neg: rhs.neg && !mag.is_zero(),
                mag,
            })
        }
    }
}

/// Evaluates the exact cancelled-cubic Gyro3 polynomial `F(L)` using `p_i = WAD*L - d_i`,
/// `d_i = (WAD - a)*L - WAD*b_i`, eliminating the leading `(WAD*L)^3` term identically:
/// `F(L) = (WAD*L)^2*(d0 + d1 + d2) - (WAD*L)*(d0*d1 + d0*d2 + d1*d2) + d0*d1*d2`.
///
/// Uses compact `SignedU256` + `U256::widening_mul` whenever `l` fits in `u128` and `wb_i` fit in
/// `U256` (all pools up to `~10^20`), falling back seamlessly to `SignedU512`.
#[inline]
fn gyro3_cancelled_cubic_terms(
    l: U512,
    oma_u64: u64,
    [wb0, wb1, wb2]: [U512; 3],
) -> Option<(SignedU512, U512, U512, SignedU512, SignedU512)> {
    if let (Some(l_u), Some(w0), Some(w1), Some(w2)) = (
        u512_as_u128(l),
        u512_as_u256(wb0),
        u512_as_u256(wb1),
        u512_as_u256(wb2),
    ) {
        let (oma_hi, oma_lo) = wide_mul_u128_u64(l_u, oma_u64);
        let oma_l = u256_from_u128_pair(u128::from(oma_hi), oma_lo);
        let d0 = SignedU256::from_diff(oma_l, w0);
        let d1 = SignedU256::from_diff(oma_l, w1);
        let d2 = SignedU256::from_diff(oma_l, w2);
        let s1_256 = if d0.neg != d1.neg {
            d0.checked_add(d1)?.checked_add(d2)?
        } else if d0.neg != d2.neg {
            d0.checked_add(d2)?.checked_add(d1)?
        } else {
            d0.checked_add(d1)?.checked_add(d2)?
        };
        let mul_s256 = |a: SignedU256, b: SignedU256| -> SignedU512 {
            let mag: U512 = a.mag.widening_mul(b.mag);
            SignedU512 {
                neg: (a.neg ^ b.neg) && !u512_is_zero(mag),
                mag,
            }
        };
        let d01 = mul_s256(d0, d1);
        let d02 = mul_s256(d0, d2);
        let d12 = mul_s256(d1, d2);
        let s2 = SignedU512::checked_sum3(d01, d02, d12)?;
        let s3 = d01.checked_mul(SignedU512 {
            neg: d2.neg,
            mag: u256_to_u512(d2.mag),
        })?;
        let (wl_hi, wl_lo) = wide_mul_u128_u64(l_u, WAD_U64);
        let wl_256 = u256_from_u128_pair(u128::from(wl_hi), wl_lo);
        let wl = u256_to_u512(wl_256);
        let wl_sq: U512 = wl_256.widening_mul(wl_256);
        let s1 = SignedU512 {
            neg: s1_256.neg,
            mag: u256_to_u512(s1_256.mag),
        };
        let term1 = s1.checked_mul_u512(wl_sq)?;
        let term2 = s2.checked_mul_u512(wl)?.neg();
        let f_val = SignedU512::checked_sum3(term1, term2, s3)?;
        return Some((f_val, wl, wl_sq, s1, s2));
    }

    let oma_l = checked_mul_u512_by_u64(l, oma_u64)?;
    let d0 = SignedU512::from_diff(oma_l, wb0);
    let d1 = SignedU512::from_diff(oma_l, wb1);
    let d2 = SignedU512::from_diff(oma_l, wb2);

    let s1 = SignedU512::checked_sum3(d0, d1, d2)?;
    let d01 = d0.checked_mul(d1)?;
    let d02 = d0.checked_mul(d2)?;
    let d12 = d1.checked_mul(d2)?;
    let s2 = SignedU512::checked_sum3(d01, d02, d12)?;
    let s3 = d01.checked_mul(d2)?;

    let wl = checked_mul_u512_by_u64(l, WAD_U64)?;
    let wl_sq = checked_mul_u512_fast(wl, wl)?;
    let term1 = s1.checked_mul_u512(wl_sq)?;
    let term2 = s2.checked_mul_u512(wl)?.neg();
    let f_val = SignedU512::checked_sum3(term1, term2, s3)?;
    Some((f_val, wl, wl_sq, s1, s2))
}

#[inline]
fn gyro3_cancelled_exact_nonneg(l: U512, oma_u64: u64, wb: [U512; 3]) -> Option<bool> {
    let (f_val, _, _, _, _) = gyro3_cancelled_cubic_terms(l, oma_u64, wb)?;
    Some(f_val.is_nonneg())
}

/// Stage-2 cancelled-cubic Newton-Raphson solver for the exact Gyro3 cubic `F(L) = 0` when
/// Stage 1 overflows `U512` (`(WAD * L)^3 >= 2^512`, e.g. tight-peg `$5B` or `1e14` supply pools).
///
/// Uses `p_i = WAD*L - d_i` with `d_i = (WAD - a)*L - WAD*b_i` so `(WAD*L)^3` cancels identically,
/// starts from the dimensionless Q56 cancelled-cubic seed (falling back to AM-GM `L_mean`),
/// and verifies the exact 1-wei bracket `(lo, hi)` before returning.
fn solve_gyro3_cancelled_cubic_newton(
    a: U512,
    [b0, b1, b2]: [U512; 3],
    lo_bound: U512,
    hi_bound: U512,
) -> Option<(U512, U512)> {
    let one = U512::from(1u64);
    let a_u64 = u512_as_u64(a)?;
    let oma_u64 = WAD_U64.checked_sub(a_u64)?;
    if oma_u64 == 0 {
        return None;
    }
    let three_oma_u64 = oma_u64.checked_mul(3)?;
    let two_a_u64 = a_u64.checked_mul(2)?;
    let wb0 = checked_mul_u512_by_u64(b0, WAD_U64)?;
    let wb1 = checked_mul_u512_by_u64(b1, WAD_U64)?;
    let wb2 = checked_mul_u512_by_u64(b2, WAD_U64)?;
    let wb = [wb0, wb1, wb2];

    let b_sum = b0.checked_add(b1)?.checked_add(b2)?;
    let hi_mean_raw = if let Some(b_sum_u) = u512_as_u128(b_sum)
        && let Some(hm_u) = Recip64::new(three_oma_u64).mul_wad_div_u128(b_sum_u, Rounding::Up)
    {
        u128_to_u512(hm_u)
    } else {
        mul_div_u512(b_sum, WAD_U512, U512::from(three_oma_u64), Rounding::Up).ok()?
    };
    let hi_mean = hi_mean_raw.min(hi_bound).max(lo_bound);
    let mut l = gyro3_cancelled_seed_u128(oma_u64, [b0, b1, b2], lo_bound, hi_mean);

    let mut verified_nonneg = false;
    let mut exact_zero = false;
    for iter in 0..64u8 {
        let (f_val, wl, wl_sq, s1, s2) = gyro3_cancelled_cubic_terms(l, oma_u64, wb)?;
        if f_val.neg {
            if iter == 0 && !u512_eq(l, hi_mean) {
                l = hi_mean;
                continue;
            }
            verified_nonneg = false;
            break;
        }
        verified_nonneg = true;
        if u512_is_zero(f_val.mag) {
            exact_zero = true;
            break;
        }
        // F'(L) = 3*(WAD - a)*(WAD*L)^2 + 2*a*(WAD*L)*S1 - a*S2 > 0 for all L >= L*.
        let d_term1 = SignedU512::from_u512(checked_mul_u512_by_u64(wl_sq, three_oma_u64)?);
        let two_a_wl = checked_mul_u512_by_u64(wl, two_a_u64)?;
        let d_term2 = s1.checked_mul_u512(two_a_wl)?;
        let d_term3 = s2.checked_mul_u64(a_u64)?.neg();
        let deriv = SignedU512::checked_sum3(d_term1, d_term2, d_term3)?;
        if deriv.neg || u512_is_zero(deriv.mag) {
            return None;
        }
        let step = fast_newton_step_u512(f_val.mag, deriv.mag)?;
        if u512_is_zero(step) {
            break;
        }
        let next = l.saturating_sub(step).max(lo_bound);
        if !u512_gt(l, next) {
            break;
        }
        l = next;
        verified_nonneg = false;
    }

    if exact_zero {
        let lo_out = l.saturating_sub(one).max(lo_bound);
        return Some((lo_out, l));
    }

    // Exact integer bracket verification guaranteeing smallest `l >= lo_bound` with `F(l) >= 0`.
    if !verified_nonneg {
        for _ in 0..8u8 {
            if gyro3_cancelled_exact_nonneg(l, oma_u64, wb)? {
                verified_nonneg = true;
                break;
            }
            if l >= hi_bound {
                break;
            }
            l = l.checked_add(one)?;
        }
        if !verified_nonneg && !gyro3_cancelled_exact_nonneg(l, oma_u64, wb)? {
            return None;
        }
    }

    let mut prev_verified_neg = l <= lo_bound;
    for _ in 0..8u8 {
        if l <= lo_bound {
            prev_verified_neg = true;
            break;
        }
        let prev = l.checked_sub(one)?;
        if !gyro3_cancelled_exact_nonneg(prev, oma_u64, wb)? {
            prev_verified_neg = true;
            break;
        }
        l = prev;
    }
    if !prev_verified_neg {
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

/// Validates common `GyroE` parameter invariants and returns scaled `(x, y)` reserves.
fn validate_gyroe_balances(view: &GyroPoolView<'_>) -> Result<(U512, U512), ProtocolError> {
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
    if u512_is_zero(x_u) && u512_is_zero(y_u) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "GyroE pool has zero balances",
        });
    }
    Ok((x_u, y_u))
}

#[cold]
#[inline(never)]
fn quote_gyroe_wide_fallback(
    view: &GyroPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
    dx_scaled: U256,
) -> Result<U256, ProtocolError> {
    eval_gyroe_prepared(&prepare_gyroe_state(view, idx_in, idx_out)?, dx_scaled)
}

/// Direct narrow `GyroE` quote path avoiding 648-byte `PreparedGyroE` enum materialization.
fn quote_gyroe_direct(
    view: &GyroPoolView<'_>,
    idx_in: usize,
    idx_out: usize,
    dx_scaled: U256,
) -> Result<U256, ProtocolError> {
    let (x_u, y_u) = validate_gyroe_balances(view)?;
    if let (Some(x128), Some(y128)) = (u512_as_u128(x_u), u512_as_u128(y_u))
        && let Some(prep_res) = prepare_gyroe_state_fast(&view.params, x128, y128, idx_in, idx_out)
    {
        let fast = prep_res?;
        if let Some(eval_res) = eval_gyroe_prepared_fast(&fast, dx_scaled) {
            return eval_res;
        }
        return eval_gyroe_prepared(&PreparedGyroE::Fast(fast), dx_scaled);
    }
    quote_gyroe_wide_fallback(view, idx_in, idx_out, dx_scaled)
}

#[expect(
    clippy::too_many_lines,
    reason = "complete narrow-limb E-CLP invariant r, virtual offsets (a, b), and ellipse setup"
)]
#[inline]
fn prepare_gyroe_state_fast(
    p: &GyroEParams,
    x_u: u128,
    y_u: u128,
    idx_in: usize,
    idx_out: usize,
) -> Option<Result<PreparedGyroEFast, ProtocolError>> {
    let zero_for_one = idx_in == 0 && idx_out == 1;
    let c_u = u64::try_from(u256_as_u128(p.c.unsigned_abs())?).ok()?;
    let s_u = u64::try_from(u256_as_u128(p.s.unsigned_abs())?).ok()?;
    let lam_u = u256_as_u128(p.lambda.unsigned_abs())?;
    let d_sq_u = u256_as_u128(p.d_sq.unsigned_abs())?;
    if d_sq_u <= u128::from(u64::MAX) {
        return None;
    }
    let ((u_m, u_n), (v_m, v_n), (w_m, w_n), (z_m, z_n)) = (
        i256_mag_neg(p.u)?,
        i256_mag_neg(p.v)?,
        i256_mag_neg(p.w)?,
        i256_mag_neg(p.z)?,
    );
    let ((lower_horiz_m, lower_horiz_n), (lower_vert_m, lower_vert_n)) =
        (i256_mag_neg(p.tau_alpha_x)?, i256_mag_neg(p.tau_alpha_y)?);
    let ((upper_horiz_m, upper_horiz_n), (upper_vert_m, upper_vert_n)) =
        (i256_mag_neg(p.tau_beta_x)?, i256_mag_neg(p.tau_beta_y)?);
    let (lam_recip, d_sq_recip) = (RecipSmall::new(lam_u), Recip128::new(d_sq_u));

    let w_div_l = lam_recip.mul_wad_div_u128(w_m, Rounding::Down)?;
    let (num_chi_first_m, num_chi_first_n) =
        signed_add_u128((z_m, z_n), (w_div_l, w_n && w_div_l != 0))?;
    let chi_first_m = d_sq_recip.mul_div_u128(num_chi_first_m, ONE_XP_U128, Rounding::Down)?;
    let chi_first_n = num_chi_first_n && chi_first_m != 0;

    let lu = RECIP_WAD.mul_div_u128(lam_u, u_m, Rounding::Down)?;
    let (num_chi_second_m, num_chi_second_n) = signed_add_u128((v_m, v_n), (lu, u_n && lu != 0))?;
    let chi_second_m = d_sq_recip.mul_div_u128(num_chi_second_m, ONE_XP_U128, Rounding::Down)?;
    let chi_second_n = num_chi_second_n && chi_second_m != 0;

    let ((cx_hi, cx_lo), (sy_hi, sy_lo)) =
        (wide_mul_u128_u64(x_u, c_u), wide_mul_u128_u64(y_u, s_u));
    let (cx_sy_m, cx_sy_n) = if (cx_hi, cx_lo) >= (sy_hi, sy_lo) {
        let (lo, borrow) = cx_lo.overflowing_sub(sy_lo);
        let hi = cx_hi.wrapping_sub(sy_hi).wrapping_sub(u64::from(borrow));
        (u256_from_u128_pair(u128::from(hi), lo), false)
    } else {
        let (lo, borrow) = sy_lo.overflowing_sub(cx_lo);
        let hi = sy_hi.wrapping_sub(cx_hi).wrapping_sub(u64::from(borrow));
        (u256_from_u128_pair(u128::from(hi), lo), true)
    };
    let ((rot_sx_hi, rot_sx_lo), (rot_cy_hi, rot_cy_lo)) =
        (wide_mul_u128_u64(x_u, s_u), wide_mul_u128_u64(y_u, c_u));
    let (sum_lo, sum_c) = rot_sx_lo.overflowing_add(rot_cy_lo);
    let sum_hi = u128::from(rot_sx_hi)
        .wrapping_add(u128::from(rot_cy_hi))
        .wrapping_add(u128::from(sum_c));
    let sx_cy = u256_from_u128_pair(sum_hi, sum_lo);

    let (proj_first_mid, _) =
        d_sq_recip.div_rem_u384_to_u256(mul_u256_by_u128_limbs6(cx_sy_m, ONE_XP_U128))?;
    let at_first_m = lam_recip.div_rem_u256_to_u128(proj_first_mid)?.0;
    let at_first_n = cx_sy_n && at_first_m != 0;

    let (proj_second_mid, _) =
        d_sq_recip.div_rem_u384_to_u256(mul_u256_by_u128_limbs6(sx_cy, ONE_XP_U128))?;
    let at_second_m = u256_as_u128(RECIP_WAD.div_rem_u256(proj_second_mid).0)?;

    let (chi_sum_hi, chi_sum_lo) = add_u128_pairs(
        wide_mul_u128(chi_first_m, chi_first_m),
        wide_mul_u128(chi_second_m, chi_second_m),
    )?;
    let chi_dot_xp = RECIP_ONE_XP.div_rem_u256_to_u128(chi_sum_hi, chi_sum_lo)?.0;
    if chi_dot_xp <= ONE_XP_U128 {
        return Some(Err(ProtocolError::InvalidParameters(
            "GyroE derived params have chi^T chi <= 1 (invalid alpha < beta range)",
        )));
    }
    let a_quad_u = chi_dot_xp.wrapping_sub(ONE_XP_U128);

    let ((lin_first_hi, lin_first_lo), (lin_second_hi, lin_second_lo)) = (
        wide_mul_u128(at_first_m, chi_first_m),
        wide_mul_u128(at_second_m, chi_second_m),
    );
    let b_quad_s = SignedU256 {
        mag: u256_from_u128_pair(lin_first_hi, lin_first_lo),
        neg: (at_first_n ^ chi_first_n) && (lin_first_hi | lin_first_lo) != 0,
    }
    .checked_add(SignedU256 {
        mag: u256_from_u128_pair(lin_second_hi, lin_second_lo),
        neg: chi_second_n && (lin_second_hi | lin_second_lo) != 0,
    })?;
    if b_quad_s.neg || b_quad_s.mag.is_zero() {
        return Some(Err(ProtocolError::InvalidParameters(
            "GyroE invariant linear term <= 0",
        )));
    }
    let b_quad_u = b_quad_s.mag;
    let (at_sum_hi, at_sum_lo) = add_u128_pairs(
        wide_mul_u128(at_first_m, at_first_m),
        wide_mul_u128(at_second_m, at_second_m),
    )?;
    let at_sq = u256_from_u128_pair(at_sum_hi, at_sum_lo);
    let (ox_a_hi, ox_a_lo) = wide_mul_u128(ONE_XP_U128, a_quad_u);
    let disc = u512_sub_ge(
        b_quad_u.widening_mul(b_quad_u),
        at_sq.widening_mul(u256_from_u128_pair(ox_a_hi, ox_a_lo)),
    )
    .unwrap_or(U512::ZERO);
    let r_num = b_quad_u.checked_add(u512_as_u256(isqrt_u512_ceil(disc))?)?;
    let (r_q, r_rem) = RecipSmall::new(a_quad_u).div_rem_u256_to_u128(r_num)?;
    let r = if r_rem != 0 { r_q.checked_add(1)? } else { r_q };

    let (cl, sl) = (
        u128::from(c_u).checked_mul(lam_u)?,
        u128::from(s_u).checked_mul(lam_u)?,
    );
    let cl_tbx = RECIP_WAD_SQ.mul_div_u128(cl, upper_horiz_m, Rounding::Down)?;
    let s_tby = RECIP_WAD.mul_div_u128(u128::from(s_u), upper_vert_m, Rounding::Down)?;
    let (virt_first_m, virt_first_n) = signed_add_u128(
        (cl_tbx, upper_horiz_n && cl_tbx != 0),
        (s_tby, upper_vert_n && s_tby != 0),
    )?;
    let neg_sl_tax = RECIP_WAD_SQ.mul_div_u128(sl, lower_horiz_m, Rounding::Down)?;
    let c_tay = RECIP_WAD.mul_div_u128(u128::from(c_u), lower_vert_m, Rounding::Down)?;
    let (virt_second_m, virt_second_n) = signed_add_u128(
        (neg_sl_tax, !lower_horiz_n && neg_sl_tax != 0),
        (c_tay, lower_vert_n && c_tay != 0),
    )?;
    if virt_first_n || virt_first_m == 0 || virt_second_n || virt_second_m == 0 {
        return Some(Err(ProtocolError::InvalidParameters(
            "GyroE virtual offsets must be positive",
        )));
    }
    let off_a = RECIP_ONE_XP.mul_div_u128(r, virt_first_m, Rounding::Up)?;
    let off_b = RECIP_ONE_XP.mul_div_u128(r, virt_second_m, Rounding::Up)?;

    let (cos_sq, sin_sq) = (
        u128::from(c_u).wrapping_mul(u128::from(c_u)),
        u128::from(s_u).wrapping_mul(u128::from(s_u)),
    );
    let (d2_u, lam_sq) = (cos_sq.checked_add(sin_sq)?, lam_u.checked_mul(lam_u)?);
    let lam_sq_recip = Recip128::new(lam_sq);
    let cs_factor_e36 = lam_sq_recip.mul_div_u128(
        u128::from(c_u).wrapping_mul(u128::from(s_u)),
        lam_sq.saturating_sub(WAD_SQ_U128),
        Rounding::Down,
    )?;
    let r_scaled = RECIP_WAD_SQ.mul_div_u128(r, d2_u, Rounding::Up)?;
    let (bal_in, bal_out, off_in, off_out, a_e36) = if zero_for_one {
        let a_y = lam_sq_recip
            .mul_div_u128(sin_sq, WAD_SQ_U128, Rounding::Down)?
            .checked_add(cos_sq)?;
        (x_u, y_u, off_a, off_b, a_y)
    } else {
        let a_x = lam_sq_recip
            .mul_div_u128(cos_sq, WAD_SQ_U128, Rounding::Down)?
            .checked_add(sin_sq)?;
        (y_u, x_u, off_b, off_a, a_x)
    };
    if a_e36 == 0 {
        return Some(Err(ProtocolError::Math(KernelMathError::DivisionByZero)));
    }
    let (r_sq_hi, r_sq_lo) = wide_mul_u128(r_scaled, r_scaled);
    let [t0, t1, t2, t3, t4, t5] =
        mul_u256_by_u128_limbs6(u256_from_u128_pair(r_sq_hi, r_sq_lo), a_e36);
    Some(Ok(PreparedGyroEFast {
        bal_in,
        bal_out,
        off_in,
        off_out,
        a_e36,
        a_e36_recip: RecipSmall::new(a_e36),
        cs_factor_e36,
        d2_u,
        lam: lam_u,
        lam_recip,
        term1: U512::from_limbs([t0, t1, t2, t3, t4, t5, 0, 0]),
        zero_for_one,
    }))
}

#[inline]
fn eval_gyroe_prepared_fast(
    state: &PreparedGyroEFast,
    dx_scaled: U256,
) -> Option<Result<U256, ProtocolError>> {
    let dx_u = u256_as_u128(dx_scaled)?;
    let in_new = state.bal_in.checked_add(dx_u)?;
    let cap_in_neg = in_new > state.off_in;
    let other_abs = state.off_in.abs_diff(in_new);

    let (d2o_hi, d2o_lo) = wide_mul_u128(state.d2_u, other_abs);
    let (dx_div_l_q, dx_div_l_rem) = state
        .lam_recip
        .div_rem_u256(u256_from_u128_pair(d2o_hi, d2o_lo));
    let dx_div_l = if dx_div_l_rem != 0 {
        dx_div_l_q.checked_add(U256::ONE)?
    } else {
        dx_div_l_q
    };
    let term2 = {
        let dl = *dx_div_l.as_limbs();
        if dl[3] == 0 {
            square_u192_to_u512([dl[0], dl[1], dl[2]])
        } else {
            dx_div_l.widening_mul(dx_div_l)
        }
    };
    if u512_gt(term2, state.term1) {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "GyroE swap exceeds ellipse price boundary",
        }));
    }
    let sqrt_disc_e18 = isqrt_u320_fast(u512_sub_ge(state.term1, term2).unwrap_or(U512::ZERO));

    let (cso_hi, cso_lo) = wide_mul_u128(state.cs_factor_e36, other_abs);
    let (q_mag_q, q_mag_rem) = RECIP_WAD.div_rem_u256(u256_from_u128_pair(cso_hi, cso_lo));
    let q_mag_e18 = if q_mag_rem != 0 {
        q_mag_q.checked_add(U256::ONE)?
    } else {
        q_mag_q
    };
    let numer_e18 = if cap_in_neg {
        sqrt_disc_e18.checked_add(q_mag_e18)?
    } else if sqrt_disc_e18 > q_mag_e18 {
        sqrt_disc_e18.wrapping_sub(q_mag_e18)
    } else {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "GyroE swap crossed beyond ellipse tangent boundary",
        }));
    };

    let cap_out = state
        .a_e36_recip
        .div_rem_u320_to_u128(mul_u256_by_u64_limbs5(numer_e18, WAD_U64))?;
    let Some(out_new_base) = state.off_out.checked_sub(cap_out) else {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: if state.zero_for_one {
                "GyroE swap exceeds lower price bound alpha"
            } else {
                "GyroE swap exceeds upper price bound beta"
            },
        }));
    };
    let out_new = out_new_base.checked_add(1)?;
    if out_new >= state.bal_out {
        return Some(Ok(U256::ZERO));
    }
    Some(Ok(u128_to_u256(state.bal_out.wrapping_sub(out_new))))
}

/// Precomputes all input-independent `GyroE` (E-CLP) invariant & rotated-ellipse constants,
/// using narrow-limb arithmetic with exact `I512`/`U512` fallback.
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
    let (x_u, y_u) = validate_gyroe_balances(view)?;
    if let (Some(x128), Some(y128)) = (u512_as_u128(x_u), u512_as_u128(y_u))
        && let Some(res) = prepare_gyroe_state_fast(p, x128, y128, idx_in, idx_out)
    {
        return res.map(PreparedGyroE::Fast);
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

    Ok(PreparedGyroE::Wide(PreparedGyroEWide {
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
    }))
}

/// Evaluates the input-dependent final rotated ellipse quadratic step on [`PreparedGyroE`].
fn eval_gyroe_prepared(state: &PreparedGyroE, dx_scaled: U256) -> Result<U256, ProtocolError> {
    let wide_owned;
    let state = match state {
        PreparedGyroE::Fast(fast) => {
            if let Some(res) = eval_gyroe_prepared_fast(fast, dx_scaled) {
                return res;
            }
            wide_owned = PreparedGyroEWide {
                bal_in_u512: u128_to_u512(fast.bal_in),
                bal_out_u512: u128_to_u512(fast.bal_out),
                off_in_i512: I512::from_raw(u128_to_u512(fast.off_in)),
                off_out_u512: u128_to_u512(fast.off_out),
                a_e36: u128_to_u512(fast.a_e36),
                cs_factor_e36: u128_to_u512(fast.cs_factor_e36),
                d2_u: u128_to_u512(fast.d2_u),
                lam_512: u128_to_u512(fast.lam),
                term1: fast.term1,
                zero_for_one: fast.zero_for_one,
            };
            &wide_owned
        }
        PreparedGyroE::Wide(wide) => wide,
    };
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
    Ok(u256_to_u512(mul_wad_down_fast(bal, scale)?))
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
    use proptest::prelude::{ProptestConfig, Strategy};
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    use super::{
        GyroEParams, GyroPoolView, WAD, WAD_U512, gyro3_exact_nonneg, mul_div_u512,
        quote_gyro_exact_in, solve_gyro3_cancelled_cubic_newton, solve_gyro3_invariant,
        solve_gyro3_newton,
    };

    fn run_parallel_range(total: usize, batch: usize, work: impl Fn(usize) + Sync) {
        const MAX_WORKERS: usize = 8;
        let batch = batch.max(1);
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_WORKERS)
            .min(total.div_ceil(batch));
        if workers <= 1 {
            for idx in 0..total {
                work(idx);
            }
            return;
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let run_worker = || {
                loop {
                    let start = next.fetch_add(batch, std::sync::atomic::Ordering::Relaxed);
                    if start >= total {
                        break;
                    }
                    let end = start.saturating_add(batch).min(total);
                    for idx in start..end {
                        work(idx);
                    }
                }
            };
            for _ in 1..workers {
                let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
            }
            run_worker();
        });
    }

    fn run_proptest_parallel<S, F>(cases: u32, strategy: S, check: F)
    where
        S: Strategy,
        S::Value: Sync + core::fmt::Debug,
        F: Fn(&S::Value) -> Result<(), String> + Sync,
    {
        let mut runner = TestRunner::new(ProptestConfig {
            cases,
            failure_persistence: None,
            ..ProptestConfig::default()
        });
        let count = usize::try_from(cases).unwrap_or(0);
        let mut trees = Vec::with_capacity(count);
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let tree = strategy
                .new_tree(&mut runner)
                .expect("proptest strategy generation");
            values.push(tree.current());
            trees.push(tree);
        }
        let first_fail = std::sync::atomic::AtomicUsize::new(usize::MAX);
        run_parallel_range(values.len(), 4, |idx| {
            if let Some(val) = values.get(idx)
                && check(val).is_err()
            {
                first_fail.fetch_min(idx, std::sync::atomic::Ordering::Relaxed);
            }
        });
        let fail_idx = first_fail.load(std::sync::atomic::Ordering::Relaxed);
        if let Some(tree) = trees.get_mut(fail_idx) {
            let mut best = tree.current();
            let mut err = check(&best).unwrap_err();
            let max_shrink = runner.config().max_shrink_iters();
            let mut iters = 0u32;
            if tree.simplify() {
                while iters < max_shrink {
                    iters = iters.saturating_add(1);
                    let cand = tree.current();
                    match check(&cand) {
                        Err(e) => {
                            best = cand;
                            err = e;
                            if !tree.simplify() {
                                break;
                            }
                        }
                        Ok(()) => {
                            if !tree.complicate() {
                                break;
                            }
                        }
                    }
                }
            }
            assert_eq!(
                Ok(()),
                Err::<(), String>(err),
                "proptest failed on minimal input {best:?}"
            );
        }
    }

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

    /// Checked integer Newton-Raphson (Stage 1 & Stage 2) for Gyro3 matches exact 160-iter
    /// binary search to 0 wei.
    #[test]
    fn gyro3_newton_matches_exact_binary_search_zero_wei() {
        let strat = (
            1_000u128..10_000_000_000u128,
            1_000u128..10_000_000_000u128,
            1_000u128..10_000_000_000u128,
            1_000u64..9_990u64,
        );
        run_proptest_parallel(256, strat, |&(b0_u, b1_u, b2_u, alpha_bps)| {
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
            if newton != reference {
                return Err(format!(
                    "Stage 1 mismatch: got={newton:?} want={reference:?}"
                ));
            }
            if cancelled != reference {
                return Err(format!(
                    "Stage 2 mismatch: got={cancelled:?} want={reference:?}"
                ));
            }
            let solved = solve_gyro3_invariant(a, [b0, b1, b2], lo_bound, hi_bound).unwrap();
            if solved != reference {
                return Err(format!(
                    "solve_gyro3_invariant mismatch: got={solved:?} want={reference:?}"
                ));
            }
            Ok(())
        });
    }

    /// Stage-2 cancelled-cubic Newton matches exact 1024-bit cubic root to 0 wei across
    /// large Stage-1-overflowing tight-peg and high-supply pools.
    #[test]
    fn gyro3_stage2_matches_u1024_exact_on_overflow_pools() {
        let strat = (
            1_000u128..100_000_000u128,
            1_000u128..100_000_000u128,
            1_000u128..100_000_000u128,
            11u32..17u32,
        );
        run_proptest_parallel(256, strat, |&(b0_m, b1_m, b2_m, oma_exp)| {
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
                if stage2 != reference {
                    return Err(format!("stage2={stage2:?} != reference={reference:?}"));
                }
                if !gyro3_u1024_exact_nonneg(stage2.1, a, b) {
                    return Err("F(stage2.1) < 0".to_owned());
                }
                if stage2.1 > lo_bound && gyro3_u1024_exact_nonneg(stage2.0, a, b) {
                    return Err("F(stage2.0) >= 0".to_owned());
                }
            }
            Ok(())
        });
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

        struct PreparedSuite<'a> {
            label: &'static str,
            view: &'a GyroPoolView<'a>,
            idx_in: usize,
            idx_out: usize,
            prepared: PreparedGyro,
            amts: Vec<U256>,
        }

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

        // Pre-generate all 7 direction datasets serially so every RNG value is 100% bit-identical.
        let suites = [
            PreparedSuite {
                label: "GyroE",
                view: &view_e,
                idx_in: 0,
                idx_out: 1,
                prepared: PreparedGyro::prepare(&view_e, 0, 1).expect("prepare gyroe"),
                amts: gen_amounts(&mut rng),
            },
            PreparedSuite {
                label: "GyroE",
                view: &view_e,
                idx_in: 1,
                idx_out: 0,
                prepared: PreparedGyro::prepare(&view_e, 1, 0).expect("prepare gyroe"),
                amts: gen_amounts(&mut rng)
                    .into_iter()
                    .map(|raw| raw / U256::from(1_000_000_000_000u64))
                    .collect(),
            },
            PreparedSuite {
                label: "Gyro2",
                view: &view_2,
                idx_in: 0,
                idx_out: 1,
                prepared: PreparedGyro::prepare(&view_2, 0, 1).expect("prepare gyro2"),
                amts: gen_amounts(&mut rng),
            },
            PreparedSuite {
                label: "Gyro2",
                view: &view_2,
                idx_in: 1,
                idx_out: 0,
                prepared: PreparedGyro::prepare(&view_2, 1, 0).expect("prepare gyro2"),
                amts: gen_amounts(&mut rng),
            },
            PreparedSuite {
                label: "Gyro3",
                view: &view_3,
                idx_in: 0,
                idx_out: 1,
                prepared: PreparedGyro::prepare(&view_3, 0, 1).expect("prepare gyro3"),
                amts: gen_amounts(&mut rng),
            },
            PreparedSuite {
                label: "Gyro3",
                view: &view_3,
                idx_in: 1,
                idx_out: 2,
                prepared: PreparedGyro::prepare(&view_3, 1, 2).expect("prepare gyro3"),
                amts: gen_amounts(&mut rng),
            },
            PreparedSuite {
                label: "Gyro3",
                view: &view_3,
                idx_in: 2,
                idx_out: 0,
                prepared: PreparedGyro::prepare(&view_3, 2, 0).expect("prepare gyro3"),
                amts: gen_amounts(&mut rng),
            },
        ];

        let per_suite = 1_005usize;
        run_parallel_range(suites.len() * per_suite, 32, |work_idx| {
            let suite = suites.get(work_idx / per_suite).unwrap();
            let i = work_idx % per_suite;
            let amt = suite.amts.get(i).copied().unwrap();
            let unprep = quote_gyro_exact_in(suite.view, suite.idx_in, suite.idx_out, amt);
            let prep = suite.prepared.quote(amt);
            assert_eq!(
                (
                    prep.as_ref().ok(),
                    prep.as_ref().err().map(core::mem::discriminant),
                ),
                (
                    unprep.as_ref().ok(),
                    unprep.as_ref().err().map(core::mem::discriminant),
                ),
                "{} mismatch dir={}->{} i={i} amt={amt}",
                suite.label,
                suite.idx_in,
                suite.idx_out
            );
        });
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive adversarial Recip64/Recip128, isqrt_u256_fast, and constant-divisor zero-error parity test"
    )]
    fn gyro_recip_and_constant_divisors_adversarial_zero_error_parity() {
        use super::{
            RECIP_3, RECIP_WAD, RECIP_WAD_SQ, Recip64, Recip128, WAD_SQ_U128, WAD_U64,
            div_u256_by_wad_u128, isqrt_u256_fast, reciprocal_2by1, u128_from_limbs,
            udiv_3by2_norm,
        };
        use crate::math::fixed::isqrt_u256;

        // 0. Exact reciprocal_2by1 boundary sweep (including d = 2^63 where v3 == u64::MAX).
        for off in 0u64..64 {
            for d in [(1u64 << 63) + off, u64::MAX - off] {
                let got = reciprocal_2by1(d);
                let ex = u64::try_from((u128::MAX / u128::from(d)) - (1u128 << 64)).unwrap();
                assert_eq!(got, ex, "reciprocal_2by1 mismatch at d={d:#x}");
            }
        }
        for bucket in 0u64..256 {
            let base = (256u64 + bucket) << 55;
            for off in [0u64, 1, (1u64 << 24) - 1, 1u64 << 24, (1u64 << 55) - 1] {
                let d = base + off;
                let got = reciprocal_2by1(d);
                let ex = u64::try_from((u128::MAX / u128::from(d)) - (1u128 << 64)).unwrap();
                assert_eq!(got, ex, "reciprocal_2by1 bucket mismatch at d={d:#x}");
            }
        }

        // 1. Compile-time constants match Recip64::new / Recip128::new exactly.
        let r3 = Recip64::new(3);
        assert_eq!(
            (RECIP_3.dn, RECIP_3.v, RECIP_3.shift),
            (r3.dn, r3.v, r3.shift)
        );
        let rw = Recip64::new(WAD_U64);
        assert_eq!(
            (RECIP_WAD.dn, RECIP_WAD.v, RECIP_WAD.shift),
            (rw.dn, rw.v, rw.shift)
        );
        let rw2 = Recip128::new(WAD_SQ_U128);
        assert_eq!(
            (
                RECIP_WAD_SQ.d,
                RECIP_WAD_SQ.dn_hi,
                RECIP_WAD_SQ.dn_lo,
                RECIP_WAD_SQ.v,
                RECIP_WAD_SQ.shift
            ),
            (rw2.d, rw2.dn_hi, rw2.dn_lo, rw2.v, rw2.shift)
        );

        // 2. Adversarial udiv_3by2_norm cases including u2 == d1 and q1 == u64::MAX wraparound.
        let adv_3by2: [(u64, u64, u64, u64, u64); 8] = [
            (u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX, 0),
            (u64::MAX - 1, u64::MAX, 0, u64::MAX, 0),
            (u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX, 1),
            (u64::MAX, 0, u64::MAX, u64::MAX, 1),
            (u64::MAX, u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX),
            (1u64 << 63, 0, 0, 1u64 << 63, 1),
            (1u64 << 63, u64::MAX - 1, u64::MAX, 1u64 << 63, u64::MAX),
            ((1u64 << 63) - 1, u64::MAX, u64::MAX, 1u64 << 63, 0),
        ];
        for (u2, u1, u0, d1, d0) in adv_3by2 {
            let d = u128_from_limbs(d0, d1);
            let recip = Recip128::new(d);
            let (q, rem) = udiv_3by2_norm(u2, u1, u0, d1, d0, recip.v);
            let u_val = U512::from_limbs([u0, u1, u2, 0, 0, 0, 0, 0]);
            let d_val = U512::from(d);
            assert_eq!(U512::from(q), u_val / d_val, "udiv_3by2_norm q mismatch");
            assert_eq!(U512::from(rem), u_val % d_val, "udiv_3by2_norm r mismatch");
        }

        // 3. Adversarial constant-divisor carry & boundary checks (including hi = d - 1, lo = MAX).
        let (qw, exw) = div_u256_by_wad_u128(u128::from(WAD_U64) - 1, u128::MAX).unwrap();
        assert_eq!((qw, exw), (u128::MAX, false));
        let (qw2, rw2_rem) = RECIP_WAD_SQ
            .div_rem_u256_to_u128(WAD_SQ_U128 - 1, u128::MAX)
            .unwrap();
        assert_eq!((qw2, rw2_rem == 0), (u128::MAX, false));

        // 4. Recip128::div_rem_u256_to_u128 across all shift tiers (s=0, <64, ==64, >64).
        let divs = [
            1u128,
            3,
            (1u128 << 63) - 1,
            1u128 << 63,
            u128::from(u64::MAX),
            1u128 << 64,
            (1u128 << 64) + 12345,
            WAD_SQ_U128,
            1u128 << 127,
            u128::MAX - 1,
            u128::MAX,
        ];
        for d in divs {
            let r = Recip128::new(d);
            let d512 = U512::from(d);
            for hi in [0u128, 1.min(d - 1), d / 2, d - 1] {
                for lo in [0u128, 1, u128::MAX - 1, u128::MAX] {
                    let (q, rem) = r.div_rem_u256_to_u128(hi, lo).expect("hi < d");
                    let num = (U512::from(hi) << 128usize) | U512::from(lo);
                    assert_eq!(U512::from(q), num / d512, "div_rem_u256_to_u128 q d={d}");
                    assert_eq!(U512::from(rem), num % d512, "div_rem_u256_to_u128 r d={d}");
                }
            }
        }

        // 5. isqrt_u256_fast across all r == u64::MAX / shift == 64 boundaries.
        let roots_256 = [
            0u128,
            1,
            2,
            u128::from(u64::MAX),
            1u128 << 64,
            1u128 << 127,
            u128::MAX - 1,
            u128::MAX,
        ];
        for r in roots_256 {
            let sq = U256::from(r) * U256::from(r);
            for n in [
                sq.saturating_sub(U256::ONE),
                sq,
                sq.saturating_add(U256::ONE),
            ] {
                assert_eq!(
                    U256::from(isqrt_u256_fast(n)),
                    isqrt_u256(n),
                    "isqrt_u256_fast mismatch at {n}"
                );
            }
        }
        assert_eq!(
            U256::from(isqrt_u256_fast(U256::MAX)),
            isqrt_u256(U256::MAX)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "Pre-Codex 800-case randomized 0-wei differential audit across derive_eclp_params and Gyro3 Stage-1/Stage-2 solvers"
    )]
    fn gyro_pre_codex_randomized_edge_and_guard_miss_zero_wei_parity() {
        use super::{
            derive_eclp_params, derive_eclp_params_cold, gyro3_cancelled_exact_nonneg,
            gyro3_exact_nonneg, solve_gyro3_cancelled_cubic_newton, solve_gyro3_newton,
        };

        let mut seed = 0x517c_c1b7_2722_0a95u64;
        let mut next_u64 = || -> u64 {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        // 1. Fixed corner + 400 randomized derive_eclp_params fast-vs-cold 0-wei parity cases.
        let fixed_configs = [
            (
                707_106_781_186_547_524i128,
                707_106_781_186_547_524i128,
                950_000_000_000_000_000i128,
                1_050_000_000_000_000_000i128,
                2_000_000_000_000_000_000i128,
            ),
            (
                707_106_781_186_547_524i128,
                707_106_781_186_547_524i128,
                995_000_000_000_000_000i128,
                1_005_000_000_000_000_000i128,
                100_000_000_000_000_000_000i128,
            ),
            (
                316_227_766_016_837_933i128,
                948_683_298_050_513_799i128,
                1_000_000_000_000_000_000_000i128,
                5_000_000_000_000_000_000_000i128,
                2_000_000_000_000_000_000i128,
            ),
            (
                1_000_000_000_000_000_000i128,
                0i128,
                500_000_000_000_000_000i128,
                2_000_000_000_000_000_000i128,
                1_000_000_000_000_000_000i128,
            ),
        ];
        for (c, s, alpha, beta, lam) in fixed_configs {
            let ci = I256::try_from(c).unwrap();
            let si = I256::try_from(s).unwrap();
            let ai = I256::try_from(alpha).unwrap();
            let bi = I256::try_from(beta).unwrap();
            let li = I256::try_from(lam).unwrap();
            assert_eq!(
                derive_eclp_params(ci, si, ai, bi, li).unwrap(),
                derive_eclp_params_cold(ci, si, ai, bi, li).unwrap(),
                "fixed derive_eclp_params fast vs cold mismatch"
            );
        }

        let mut eclp_cases: Vec<(u32, I256, I256, I256, I256, I256)> = Vec::with_capacity(400);
        for case in 0..400u32 {
            let angle_steps = 1 + (next_u64() % 999_999);
            let c_u = angle_steps * 1_000_000_000_000;
            let s_sq = 1_000_000_000_000_000_000u128 * 1_000_000_000_000_000_000u128
                - u128::from(c_u) * u128::from(c_u);
            let s_u = s_sq.isqrt();
            let alpha_u =
                100_000_000_000_000_000u128 + u128::from(next_u64() % 900_000_000_000_000_000);
            let span_u =
                1_000_000_000_000_000u128 + u128::from(next_u64() % 2_000_000_000_000_000_000);
            let beta_u = alpha_u + span_u;
            let lam_u = 1_000_000_000_000_000_000u128
                + if case % 4 == 0 {
                    u128::from(next_u64() % 500) * 1_000_000_000_000_000_000u128
                } else {
                    u128::from(next_u64() % 5_000_000_000_000_000_000)
                };
            eclp_cases.push((
                case,
                I256::try_from(c_u).unwrap(),
                I256::try_from(s_u).unwrap(),
                I256::try_from(alpha_u).unwrap(),
                I256::try_from(beta_u).unwrap(),
                I256::try_from(lam_u).unwrap(),
            ));
        }

        // 2. Pre-generate 400 randomized Gyro3 Stage-1 & Stage-2 cases preserving exact RNG order.
        let mut gyro3_cases: Vec<(u64, u64, U512, U512, U512)> = Vec::with_capacity(400);
        for case in 0..400u32 {
            let a_u64 = match case % 4 {
                0 => 999_990_000_000_000_000u64 + (next_u64() % 9_999_000_000_000),
                1 => 950_000_000_000_000_000u64 + (next_u64() % 49_990_000_000_000_000),
                2 => 10_000_000_000_000_000u64 + (next_u64() % 490_000_000_000_000_000),
                _ => 500_000_000_000_000_000u64 + (next_u64() % 499_000_000_000_000_000),
            };
            let oma_u64 = 1_000_000_000_000_000_000u64 - a_u64;
            let scale_mult = if case % 3 == 0 {
                U512::from(1_000_000_000_000_000_000_000_000u128)
            } else {
                U512::from(1_000_000_000_000_000_000u64)
            };
            let b0 = U512::from(1 + (next_u64() % 5_000_000)) * scale_mult;
            let b1 = U512::from(1 + (next_u64() % 5_000_000)) * scale_mult;
            let b2 = U512::from(1 + (next_u64() % 5_000_000)) * scale_mult;
            gyro3_cases.push((a_u64, oma_u64, b0, b1, b2));
        }

        let eclp_len = eclp_cases.len();
        run_parallel_range(eclp_len + gyro3_cases.len(), 16, |work_idx| {
            if work_idx < eclp_len {
                let &(case, ci, si, ai, bi, li) = eclp_cases.get(work_idx).unwrap();
                let p_fast = derive_eclp_params(ci, si, ai, bi, li);
                let p_cold = derive_eclp_params_cold(ci, si, ai, bi, li);
                assert_eq!(
                    (
                        p_fast.as_ref().ok(),
                        p_fast.as_ref().err().map(core::mem::discriminant)
                    ),
                    (
                        p_cold.as_ref().ok(),
                        p_cold.as_ref().err().map(core::mem::discriminant)
                    ),
                    "derive_eclp_params mismatch case={case}"
                );
            } else {
                let &(a_u64, oma_u64, b0, b1, b2) = gyro3_cases.get(work_idx - eclp_len).unwrap();
                let a = U512::from(a_u64);
                let oma = U512::from(oma_u64);
                let b_min = b0.min(b1).min(b2);
                let b_max = b0.max(b1).max(b2);
                let lo_b = mul_div_u512(b_min, WAD_U512, oma, Rounding::Down)
                    .unwrap()
                    .max(U512::from(1u64));
                let hi_b = mul_div_u512(b_max, WAD_U512, oma, Rounding::Up)
                    .unwrap()
                    .max(lo_b);
                let wb = [b0 * WAD_U512, b1 * WAD_U512, b2 * WAD_U512];

                if let Some((lo, hi)) = solve_gyro3_newton(a, [b0, b1, b2], lo_b, hi_b) {
                    assert!(hi.saturating_sub(lo) <= U512::from(1u64));
                    assert_eq!(gyro3_exact_nonneg(hi, a, wb), Some(true));
                    if hi > lo_b {
                        assert_eq!(
                            gyro3_exact_nonneg(hi - U512::from(1u64), a, wb),
                            Some(false)
                        );
                    }
                }
                if let Some((lo, hi)) =
                    solve_gyro3_cancelled_cubic_newton(a, [b0, b1, b2], lo_b, hi_b)
                {
                    assert!(hi.saturating_sub(lo) <= U512::from(1u64));
                    assert_eq!(gyro3_cancelled_exact_nonneg(hi, oma_u64, wb), Some(true));
                    if hi > lo_b {
                        assert_eq!(
                            gyro3_cancelled_exact_nonneg(hi - U512::from(1u64), oma_u64, wb),
                            Some(false)
                        );
                    }
                }
            }
        });
    }

    #[test]
    fn isqrt_u320_fast_matches_isqrt_u512() {
        use super::{isqrt_u320_fast, isqrt_u512, u256_to_u512};

        let mut rng = 0x517c_c1b7_2722_0a95_u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for bits in [257usize, 258, 272, 288, 300, 319, 320] {
            for _ in 0..32u32 {
                let top_bits = bits - 256;
                let mask = if top_bits == 64 {
                    u64::MAX
                } else {
                    (1u64 << top_bits) - 1
                };
                let top = (next() & mask) | (1u64 << (top_bits - 1));
                let n = U512::from_limbs([next(), next(), next(), next(), top, 0, 0, 0]);
                let got = u256_to_u512(isqrt_u320_fast(n));
                let expected = isqrt_u512(n);
                assert_eq!(
                    got, expected,
                    "isqrt_u320_fast mismatch for {bits}-bit input"
                );
            }
        }
        for seed in 0..32u64 {
            let root = U256::from_limbs([
                next(),
                next(),
                (1u64 << 31) | (seed.wrapping_mul(0x9e37_79b9) & 0x7fff_ffff),
                0,
            ]);
            let sq: U512 = root.widening_mul(root);
            assert_eq!(
                isqrt_u320_fast(sq),
                root,
                "isqrt_u320_fast exact square mismatch"
            );
            assert_eq!(
                isqrt_u320_fast(sq - U512::ONE),
                root - U256::ONE,
                "isqrt_u320_fast square-1 mismatch"
            );
        }
    }

    #[test]
    fn gyroe_fast_matches_wide_parity() {
        use super::{
            PreparedGyro, PreparedGyroE, PreparedGyroEWide, derive_eclp_params,
            eval_gyroe_prepared, eval_gyroe_prepared_fast, prepare_gyroe_state_fast, u128_to_u512,
        };
        use crate::math::fixed::I512;
        let c = I256::try_from(707_106_781_186_547_524_i128).expect("c");
        let s = I256::try_from(707_106_781_186_547_524_i128).expect("s");
        let alpha = I256::try_from(950_000_000_000_000_000_i128).expect("alpha");
        let beta = I256::try_from(1_050_000_000_000_000_000_i128).expect("beta");
        let lambda = I256::try_from(2_000_000_000_000_000_000_i128).expect("lambda");
        let eclp = derive_eclp_params(c, s, alpha, beta, lambda).expect("eclp");
        let bal = [
            U256::from(1_200_000_u64) * WAD,
            U256::from(950_000_u64) * U256::from(1_000_000_u64),
        ];
        let scales = [WAD, U256::from(1_000_000_000_000_u64) * WAD];
        let view = GyroPoolView {
            flavor: GyroFlavor::GyroE,
            balances: &bal,
            scaling_factors: &scales,
            swap_fee_wad: 1_000_000_000_000_000,
            params: eclp,
        };
        for (idx_in, idx_out) in [(0usize, 1usize), (1usize, 0usize)] {
            let fast = prepare_gyroe_state_fast(
                &eclp,
                1_200_000_u128 * 1_000_000_000_000_000_000_u128,
                950_000_u128 * 1_000_000_000_000_000_000_u128,
                idx_in,
                idx_out,
            )
            .expect("fast path applies")
            .expect("fast state ok");
            let wide = PreparedGyroE::Wide(PreparedGyroEWide {
                bal_in_u512: u128_to_u512(fast.bal_in),
                bal_out_u512: u128_to_u512(fast.bal_out),
                off_in_i512: I512::from_raw(u128_to_u512(fast.off_in)),
                off_out_u512: u128_to_u512(fast.off_out),
                a_e36: u128_to_u512(fast.a_e36),
                cs_factor_e36: u128_to_u512(fast.cs_factor_e36),
                d2_u: u128_to_u512(fast.d2_u),
                lam_512: u128_to_u512(fast.lam),
                term1: fast.term1,
                zero_for_one: fast.zero_for_one,
            });
            let prep = PreparedGyro::prepare(&view, idx_in, idx_out).expect("prepare");
            for mult in [1u64, 50, 2_500, 50_000, 250_000] {
                let dx_scaled = U256::from(mult) * WAD;
                let fast_out = eval_gyroe_prepared_fast(&fast, dx_scaled).expect("fast eval");
                let wide_out = eval_gyroe_prepared(&wide, dx_scaled);
                assert_eq!(
                    fast_out.ok(),
                    wide_out.ok(),
                    "fast vs wide GyroE eval mismatch dir=({idx_in}->{idx_out}) mult={mult}"
                );
                let raw_in = if idx_in == 0 {
                    dx_scaled
                } else {
                    U256::from(mult) * U256::from(1_000_000_u64)
                };
                let direct_q = quote_gyro_exact_in(&view, idx_in, idx_out, raw_in).expect("direct");
                let prep_q = prep.quote(raw_in).expect("prepared");
                assert_eq!(
                    direct_q, prep_q,
                    "direct vs prepared GyroE mismatch dir=({idx_in}->{idx_out}) mult={mult}"
                );
            }
        }
    }
}

//! Integer arithmetic for the deployed TwoCrypto-NG and TriCrypto-NG swap views.

use alloy_primitives::{U256, U512};
use hpm_kernel::KernelMathError;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::curve_ng::{FEE_DENOM, MAX_NEWTON_ITERS};
use crate::math::fixed::{I512, WAD, WAD_U512, mul_div_down, u256_to_u512, u512_to_u256};

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const WAD_U128: u128 = 1_000_000_000_000_000_000;
const WAD_SQ_U128: u128 = 1_000_000_000_000_000_000_000_000_000_000_000_000;
const POW10_32_U128: u128 = 100_000_000_000_000_000_000_000_000_000_000;
const TRICRYPTO_A_U128: u128 = WAD_SQ_U128 / 27;
const TRICRYPTO_B_BASE_U128: u128 = WAD_SQ_U128 / 9;
const MAX_D_U128: u128 = 1_000_000_000_000_000_000_000_000_000_000_000;
const FEE_DENOM_U64: u64 = 10_000_000_000;
const PRECISION_U64: u64 = 100_000_000_000_000;

/// Inverse cube-root seed table (`round(a_mid^(-1/3) * 2^15)` for `rem = (bit_len - 1) % 3`
/// in `0..3` and top-6 mantissa bits `m` in `0..64`). Enables zero-division 256-bit `cbrt`.
const ICBRT_INV_TABLE: [u16; 192] = [
    32683, 32516, 32352, 32192, 32034, 31880, 31728, 31580, 31434, 31291, 31150, 31012, 30876,
    30743, 30612, 30483, 30356, 30231, 30109, 29988, 29869, 29752, 29637, 29524, 29412, 29302,
    29194, 29087, 28982, 28878, 28776, 28675, 28576, 28478, 28381, 28286, 28192, 28099, 28007,
    27917, 27827, 27739, 27652, 27566, 27481, 27397, 27314, 27232, 27151, 27071, 26992, 26914,
    26837, 26761, 26685, 26611, 26537, 26464, 26392, 26320, 26249, 26180, 26110, 26042, 25941,
    25808, 25678, 25550, 25426, 25303, 25183, 25065, 24949, 24835, 24724, 24614, 24506, 24401,
    24296, 24194, 24094, 23995, 23897, 23802, 23707, 23614, 23523, 23433, 23345, 23257, 23171,
    23087, 23003, 22921, 22840, 22760, 22681, 22603, 22526, 22450, 22376, 22302, 22229, 22157,
    22087, 22017, 21947, 21879, 21812, 21745, 21679, 21614, 21550, 21487, 21424, 21362, 21301,
    21240, 21180, 21121, 21062, 21004, 20947, 20890, 20834, 20779, 20724, 20669, 20589, 20484,
    20381, 20279, 20180, 20083, 19988, 19894, 19802, 19712, 19623, 19536, 19451, 19367, 19284,
    19203, 19123, 19045, 18967, 18891, 18816, 18743, 18670, 18599, 18529, 18459, 18391, 18324,
    18258, 18192, 18128, 18064, 18002, 17940, 17879, 17819, 17760, 17701, 17643, 17586, 17530,
    17475, 17420, 17365, 17312, 17259, 17207, 17155, 17104, 17054, 17004, 16955, 16906, 16858,
    16811, 16764, 16717, 16671, 16626, 16581, 16536, 16492, 16449, 16405,
];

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
fn reciprocal_2by1(d: u64) -> u64 {
    // `d >= 2^63` implies `!d < d`, so `(2^128 - 1) / d - 2^64 == (!d * 2^64 + u64::MAX) / d`.
    split_u128(
        join_u128(u64::MAX, !d)
            .checked_div(u128::from(d))
            .unwrap_or(0),
    )
    .0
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
fn udiv_3by2_norm(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64, v: u64) -> (u64, u128) {
    let d128 = join_u128(d0, d1);
    if u2 == d1 {
        let u_lo = join_u128(u0, u1);
        let (pos_lo, pos_carry) = u_lo.overflowing_add(d128);
        let neg = u128::from(d0) << 64;
        if pos_carry || pos_lo >= neg {
            return (u64::MAX, pos_lo.wrapping_sub(neg));
        }
        let deficit = neg.wrapping_sub(pos_lo);
        return (u64::MAX - 1, d128.wrapping_sub(deficit));
    }
    let (q, rem_hi) = udiv_2by1_norm(u2, u1, d1, v);
    let lhs = join_u128(u0, rem_hi);
    let prod = u128::from(q).wrapping_mul(u128::from(d0));
    if lhs >= prod {
        return (q, lhs.wrapping_sub(prod));
    }
    let deficit = prod.wrapping_sub(lhs);
    if deficit <= d128 {
        (q.wrapping_sub(1), d128.wrapping_sub(deficit))
    } else {
        (
            q.wrapping_sub(2),
            d128.wrapping_sub(deficit.wrapping_sub(d128)),
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct Recip64 {
    shift: u32,
    d_norm: u64,
    v: u64,
}

const fn u128_from_u64_pair(lo: u64, hi: u64) -> u128 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = lo.to_le_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = hi.to_le_bytes();
    u128::from_le_bytes([
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
    ])
}

const fn const_recip64(d: u64) -> Recip64 {
    let shift = d.leading_zeros();
    let d_norm = d.wrapping_shl(shift);
    let num = u128_from_u64_pair(u64::MAX, !d_norm);
    let v = split_u128(num / u128_from_u64_pair(d_norm, 0)).0;
    Recip64 { shift, d_norm, v }
}

const fn const_recip128(raw: u128) -> Recip128 {
    let shift = raw.leading_zeros();
    let (d0, d1) = split_u128(raw.wrapping_shl(shift));
    let num = u128_from_u64_pair(u64::MAX, !d1);
    let v = split_u128(num / u128_from_u64_pair(d1, 0)).0;
    Recip128 {
        shift,
        d1,
        d0,
        v,
        raw,
    }
}

const RECIP_3: Recip64 = const_recip64(3);
const RECIP_9: Recip64 = const_recip64(9);
const RECIP_27: Recip64 = const_recip64(27);
const RECIP_729: Recip64 = const_recip64(729);
const RECIP_10K: Recip64 = const_recip64(10_000);
const RECIP_270K: Recip64 = const_recip64(270_000);
const RECIP_1M: Recip64 = const_recip64(1_000_000);
const RECIP_7_29M: Recip64 = const_recip64(7_290_000);
const RECIP_100M: Recip64 = const_recip64(100_000_000);
const RECIP_400M: Recip64 = const_recip64(400_000_000);
const RECIP_FEE_DENOM: Recip64 = const_recip64(FEE_DENOM_U64);
const RECIP_1E14: Recip64 = const_recip64(PRECISION_U64);
const RECIP_WAD: Recip64 = const_recip64(WAD_U64);
const RECIP_TRICRYPTO_A: Recip128 = const_recip128(TRICRYPTO_A_U128);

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
const fn shl_limbs_8([l0, l1, l2, l3, l4, l5, l6, l7]: [u64; 8], shift: u32) -> [u64; 9] {
    if shift == 0 {
        return [l0, l1, l2, l3, l4, l5, l6, l7, 0];
    }
    let inv = 64u32.wrapping_sub(shift);
    [
        l0.wrapping_shl(shift),
        l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
        l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
        l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
        l4.wrapping_shl(shift) | l3.wrapping_shr(inv),
        l5.wrapping_shl(shift) | l4.wrapping_shr(inv),
        l6.wrapping_shl(shift) | l5.wrapping_shr(inv),
        l7.wrapping_shl(shift) | l6.wrapping_shr(inv),
        l7.wrapping_shr(inv),
    ]
}

#[inline]
const fn signed_i512(mag: U512, sign: Sign) -> I512 {
    match sign {
        Sign::Neg => I512::ZERO.wrapping_sub(I512::from_raw(mag)),
        Sign::Pos => I512::from_raw(mag),
    }
}

impl Recip64 {
    #[inline]
    fn from_runtime(d: u64) -> Self {
        let shift = d.leading_zeros();
        let d_norm = d.wrapping_shl(shift);
        Self {
            shift,
            d_norm,
            v: reciprocal_2by1(d_norm),
        }
    }

    #[inline]
    fn new(d: u64) -> Self {
        match d {
            3 => RECIP_3,
            9 => RECIP_9,
            27 => RECIP_27,
            729 => RECIP_729,
            10_000 => RECIP_10K,
            1_000_000 => RECIP_1M,
            400_000_000 => RECIP_400M,
            PRECISION_U64 => RECIP_1E14,
            FEE_DENOM_U64 => RECIP_FEE_DENOM,
            WAD_U64 => RECIP_WAD,
            _ => Self::from_runtime(d),
        }
    }

    #[inline]
    fn div_u128(self, n: u128) -> u128 {
        let (l0, l1) = split_u128(n);
        let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
        let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
            (0, u1)
        } else {
            udiv_2by1_norm(u2, u1, self.d_norm, self.v)
        };
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        join_u128(q0, q1)
    }

    #[inline]
    fn div_limbs4_to_u128(self, [l0, l1, l2, l3]: [u64; 4]) -> Option<u128> {
        if (l2 | l3) == 0 {
            return Some(self.div_u128(join_u128(l0, l1)));
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
        if u4 != 0 || u3 != 0 || u2 >= self.d_norm {
            return None;
        }
        let (q1, r1) = udiv_2by1_norm(u2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        Some(join_u128(q0, q1))
    }

    #[inline]
    fn mul_div_u128(self, a: u128, b: u128) -> Option<u128> {
        self.div_limbs4_to_u128(mul_u128_wide_limbs(a, b))
    }

    #[inline]
    fn div_u256_to_u128(self, n: U256) -> Option<u128> {
        self.div_limbs4_to_u128(*n.as_limbs())
    }

    #[inline]
    fn div_i128(self, n: i128) -> i128 {
        let q = i128::try_from(self.div_u128(n.unsigned_abs())).unwrap_or(0);
        if n < 0 { -q } else { q }
    }

    #[inline]
    fn div_u256(self, n: U256) -> U256 {
        let [l0, l1, l2, l3] = *n.as_limbs();
        if (l2 | l3) == 0 {
            return U256::from(self.div_u128(join_u128(l0, l1)));
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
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

    #[inline]
    fn div_u512(self, n: U512) -> U512 {
        let [l0, l1, l2, l3, l4, l5, l6, l7] = *n.as_limbs();
        if (l4 | l5 | l6 | l7) == 0 {
            return u256_to_u512(self.div_u256(U256::from_limbs([l0, l1, l2, l3])));
        }
        self.div_u512_wide([l0, l1, l2, l3, l4, l5, l6, l7])
    }

    #[cold]
    #[inline(never)]
    fn div_u512_wide(self, limbs: [u64; 8]) -> U512 {
        let [u0, u1, u2, u3, u4, u5, u6, u7, u8] = shl_limbs_8(limbs, self.shift);
        let (q7, r7) = if u8 == 0 && u7 < self.d_norm {
            (0, u7)
        } else {
            udiv_2by1_norm(u8, u7, self.d_norm, self.v)
        };
        let (q6, r6) = if r7 == 0 && u6 < self.d_norm {
            (0, u6)
        } else {
            udiv_2by1_norm(r7, u6, self.d_norm, self.v)
        };
        let (q5, r5) = if r6 == 0 && u5 < self.d_norm {
            (0, u5)
        } else {
            udiv_2by1_norm(r6, u5, self.d_norm, self.v)
        };
        let (q4, r4) = if r5 == 0 && u4 < self.d_norm {
            (0, u4)
        } else {
            udiv_2by1_norm(r5, u4, self.d_norm, self.v)
        };
        let (q3, r3) = udiv_2by1_norm(r4, u3, self.d_norm, self.v);
        let (q2, r2) = udiv_2by1_norm(r3, u2, self.d_norm, self.v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        U512::from_limbs([q0, q1, q2, q3, q4, q5, q6, q7])
    }

    #[inline]
    fn div_i512(self, n: I512) -> I512 {
        signed_i512(self.div_u512(n.unsigned_abs()), Sign::of_i512(n))
    }
}

#[derive(Clone, Copy, Debug)]
struct Recip128 {
    shift: u32,
    d1: u64,
    d0: u64,
    v: u64,
    raw: u128,
}

impl Recip128 {
    #[inline]
    fn new(raw: u128) -> Self {
        let shift = raw.leading_zeros();
        let norm = raw.wrapping_shl(shift);
        let (d0, d1) = split_u128(norm);
        Self {
            shift,
            d1,
            d0,
            v: reciprocal_2by1(d1),
            raw,
        }
    }

    #[inline]
    fn step(self, rem1: u64, rem0: u64, limb: u64) -> (u64, u64, u64) {
        let (q, rem) = udiv_3by2_norm(rem1, rem0, limb, self.d1, self.d0, self.v);
        let (lo, hi) = split_u128(rem);
        (q, hi, lo)
    }

    #[inline]
    fn div_u128(self, n: u128) -> u128 {
        if n < self.raw {
            return 0;
        }
        let (l0, l1) = split_u128(n);
        let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
        let (q0, _) = udiv_3by2_norm(u2, u1, u0, self.d1, self.d0, self.v);
        u128::from(q0)
    }

    #[inline]
    fn div_u256(self, n: U256) -> U256 {
        let [l0, l1, l2, l3] = *n.as_limbs();
        if (l2 | l3) == 0 {
            return U256::from(self.div_u128(join_u128(l0, l1)));
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
        let (q2, r1, r0) = if l3 == 0 {
            (0, u3, u2)
        } else {
            self.step(u4, u3, u2)
        };
        let (q1, r1, r0) = self.step(r1, r0, u1);
        let (q0, _, _) = self.step(r1, r0, u0);
        U256::from_limbs([q0, q1, q2, 0])
    }

    #[inline]
    fn div_limbs4_to_u128(self, [l0, l1, l2, l3]: [u64; 4]) -> Option<u128> {
        if (l2 | l3) == 0 {
            return Some(self.div_u128(join_u128(l0, l1)));
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
        if u4 != 0 || u3 > self.d1 || (u3 == self.d1 && u2 >= self.d0) {
            return None;
        }
        let (q1, r1, r0) = self.step(u3, u2, u1);
        let (q0, _, _) = self.step(r1, r0, u0);
        Some(join_u128(q0, q1))
    }

    #[inline]
    fn div_u512(self, n: U512) -> U512 {
        let [l0, l1, l2, l3, l4, l5, l6, l7] = *n.as_limbs();
        if (l4 | l5 | l6 | l7) == 0 {
            return u256_to_u512(self.div_u256(U256::from_limbs([l0, l1, l2, l3])));
        }
        self.div_u512_wide([l0, l1, l2, l3, l4, l5, l6, l7])
    }

    #[cold]
    #[inline(never)]
    fn div_u512_wide(self, limbs: [u64; 8]) -> U512 {
        let l7 = limbs[7];
        let [u0, u1, u2, u3, u4, u5, u6, u7, u8] = shl_limbs_8(limbs, self.shift);
        let (q6, r1, r0) = if l7 == 0 {
            (0, u7, u6)
        } else {
            self.step(u8, u7, u6)
        };
        let (q5, r1, r0) = if r1 == 0 && r0 == 0 && u5 == 0 {
            (0, 0, 0)
        } else {
            self.step(r1, r0, u5)
        };
        let (q4, r1, r0) = if r1 == 0 && r0 == 0 && u4 == 0 {
            (0, 0, 0)
        } else {
            self.step(r1, r0, u4)
        };
        let (q3, r1, r0) = self.step(r1, r0, u3);
        let (q2, r1, r0) = self.step(r1, r0, u2);
        let (q1, r1, r0) = self.step(r1, r0, u1);
        let (q0, _, _) = self.step(r1, r0, u0);
        U512::from_limbs([q0, q1, q2, q3, q4, q5, q6, 0])
    }
}

#[derive(Clone, Copy, Debug)]
enum RecipSmall {
    One,
    U64(Recip64),
    U128(Recip128),
}

#[expect(
    clippy::indexing_slicing,
    reason = "compile-time fixed 0..16 power-of-10 reciprocal table initialization"
)]
const fn build_pow10_recip_small(mult: u128) -> [RecipSmall; 16] {
    let mut out = [RecipSmall::One; 16];
    let mut k = 0usize;
    let mut exp = 0u32;
    while k < 16 {
        let val = 10u128.pow(exp) * mult;
        let (lo, hi) = split_u128(val);
        out[k] = if hi == 0 && lo == 1 {
            RecipSmall::One
        } else if hi == 0 {
            RecipSmall::U64(const_recip64(lo))
        } else {
            RecipSmall::U128(const_recip128(val))
        };
        k += 1;
        exp += 2;
    }
    out
}

/// Compile-time `RecipSmall` table for `10^(2*k)` (`k in 0..=15`, covering `1` and `10^2..=10^30`).
const POW10_RECIP_SMALL: [RecipSmall; 16] = build_pow10_recip_small(1);
/// Compile-time `RecipSmall` table for `3 * 10^(32 - 2*s)` (`s in 0..=15`) used in `TwoCrypto` `cubic_y`.
const POW10_3X_RECIP_SMALL: [RecipSmall; 16] = build_pow10_recip_small(3);
const RECIP_3E32: Recip128 = const_recip128(POW10_32_U128 * 3);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sign {
    Pos,
    Neg,
}

impl Sign {
    #[inline]
    const fn of(val: i128) -> Self {
        if val < 0 { Self::Neg } else { Self::Pos }
    }
    #[inline]
    const fn of_i512(val: I512) -> Self {
        if val.is_negative() {
            Self::Neg
        } else {
            Self::Pos
        }
    }
    #[inline]
    const fn xor(self, other: Self) -> Self {
        if matches!(
            (self, other),
            (Self::Pos, Self::Pos) | (Self::Neg, Self::Neg)
        ) {
            Self::Pos
        } else {
            Self::Neg
        }
    }
}

impl RecipSmall {
    #[inline]
    fn new(d: u128) -> Self {
        let (lo, hi) = split_u128(d);
        if hi == 0 {
            if lo == 1 {
                Self::One
            } else {
                Self::U64(Recip64::from_runtime(lo))
            }
        } else {
            Self::U128(Recip128::new(d))
        }
    }
    #[inline]
    fn div_u128(self, n: u128) -> u128 {
        match self {
            Self::One => n,
            Self::U64(r) => r.div_u128(n),
            Self::U128(r) => r.div_u128(n),
        }
    }
    #[inline]
    fn div_i128(self, n: i128) -> i128 {
        match self {
            Self::One => n,
            Self::U64(r) => r.div_i128(n),
            Self::U128(r) => {
                let q = i128::try_from(r.div_u128(n.unsigned_abs())).unwrap_or(0);
                if n < 0 { -q } else { q }
            }
        }
    }
    #[inline]
    fn div_limbs4_to_u128(self, limbs: [u64; 4]) -> Option<u128> {
        match self {
            Self::One => ((limbs[2] | limbs[3]) == 0).then(|| join_u128(limbs[0], limbs[1])),
            Self::U64(r) => r.div_limbs4_to_u128(limbs),
            Self::U128(r) => r.div_limbs4_to_u128(limbs),
        }
    }
    #[inline]
    fn div_u256_to_u128(self, n: U256) -> Option<u128> {
        self.div_limbs4_to_u128(*n.as_limbs())
    }
    #[inline]
    fn mul_div_u128(self, a: u128, b: u128) -> Option<u128> {
        self.div_limbs4_to_u128(mul_u128_wide_limbs(a, b))
    }
    #[inline]
    fn mul_div_i128(self, a: u128, b: u128, sign: Sign) -> Option<i128> {
        signed_from_u128(self.mul_div_u128(a, b)?, sign)
    }
    #[inline]
    fn div_u256_to_i128(self, mag: U256, sign: Sign) -> Option<i128> {
        signed_from_u128(self.div_u256_to_u128(mag)?, sign)
    }
    #[inline]
    const fn into_recip_div(self) -> RecipDiv {
        match self {
            Self::One => RecipDiv::One,
            Self::U64(r) => RecipDiv::U64(r),
            Self::U128(r) => RecipDiv::U128(r),
        }
    }
}

#[inline]
fn u256_to_u128(v: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *v.as_limbs();
    ((l2 | l3) == 0).then(|| join_u128(l0, l1))
}

#[inline]
fn signed_from_u128(mag: u128, sign: Sign) -> Option<i128> {
    let v = i128::try_from(mag).ok()?;
    Some(if sign == Sign::Neg { -v } else { v })
}

#[inline]
fn signed_u256_sub(lhs: (U256, Sign), rhs: (U256, Sign)) -> Option<(U256, Sign)> {
    let (a, a_sign) = lhs;
    let (b, b_sign) = (rhs.0, rhs.1.xor(Sign::Neg));
    if a_sign == b_sign {
        a.checked_add(b).map(|s| (s, a_sign))
    } else if a >= b {
        let d = a.wrapping_sub(b);
        Some((d, if d.is_zero() { Sign::Pos } else { a_sign }))
    } else {
        Some((b.wrapping_sub(a), b_sign))
    }
}

#[inline]
fn mul_u256_u64_checked(lhs: U256, rhs: u64) -> Option<U256> {
    let [a0, a1, a2, a3] = *lhs.as_limbs();
    let r = u128::from(rhs);
    let (o0, c0) = split_u128(u128::from(a0).wrapping_mul(r));
    let (o1, c1) = split_u128(u128::from(a1).wrapping_mul(r).wrapping_add(u128::from(c0)));
    let (o2, c2) = split_u128(u128::from(a2).wrapping_mul(r).wrapping_add(u128::from(c1)));
    let (o3, c3) = split_u128(u128::from(a3).wrapping_mul(r).wrapping_add(u128::from(c2)));
    (c3 == 0).then(|| U256::from_limbs([o0, o1, o2, o3]))
}

#[inline]
fn mul_u256_u128_checked(lhs: U256, rhs: u128) -> Option<U256> {
    let (b0, b1) = split_u128(rhs);
    if b1 == 0 {
        return mul_u256_u64_checked(lhs, b0);
    }
    let lo = mul_u256_u64_checked(lhs, b0)?;
    let [q0, q1, q2, q3] = *mul_u256_u64_checked(lhs, b1)?.as_limbs();
    if q3 != 0 {
        return None;
    }
    lo.checked_add(U256::from_limbs([0, q0, q1, q2]))
}

#[derive(Clone, Copy, Debug)]
enum RecipDiv {
    One,
    U64(Recip64),
    U128(Recip128),
    Large(U512),
}

impl RecipDiv {
    #[inline]
    fn new(den: U512) -> Self {
        let [l0, l1, l2, l3, l4, l5, l6, l7] = *den.as_limbs();
        if (l2 | l3 | l4 | l5 | l6 | l7) == 0 {
            if l1 == 0 {
                if l0 == 1 {
                    Self::One
                } else {
                    Self::U64(Recip64::new(l0))
                }
            } else {
                Self::U128(Recip128::new(join_u128(l0, l1)))
            }
        } else {
            Self::Large(den)
        }
    }

    #[inline]
    fn div_u512(self, num: U512) -> U512 {
        match self {
            Self::One => num,
            Self::U64(r) => r.div_u512(num),
            Self::U128(r) => r.div_u512(num),
            Self::Large(d) => div_u512_large(num, d),
        }
    }

    #[inline]
    fn div_i512(self, num: I512) -> I512 {
        signed_i512(self.div_u512(num.unsigned_abs()), Sign::of_i512(num))
    }
}

#[inline]
fn mul_u128_wide_limbs(lhs: u128, rhs: u128) -> [u64; 4] {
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

#[inline]
fn mul_u128_wide(lhs: u128, rhs: u128) -> U256 {
    U256::from_limbs(mul_u128_wide_limbs(lhs, rhs))
}

#[inline]
fn mul_u512_u64(lhs: U512, rhs: u64) -> U512 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *lhs.as_limbs();
    let r = u128::from(rhs);
    let (o0, c0) = split_u128(u128::from(a0).wrapping_mul(r));
    let (o1, c1) = split_u128(u128::from(a1).wrapping_mul(r).wrapping_add(u128::from(c0)));
    let (o2, c2) = split_u128(u128::from(a2).wrapping_mul(r).wrapping_add(u128::from(c1)));
    let (o3, c3) = split_u128(u128::from(a3).wrapping_mul(r).wrapping_add(u128::from(c2)));
    if (a4 | a5 | a6 | a7) == 0 {
        return U512::from_limbs([o0, o1, o2, o3, c3, 0, 0, 0]);
    }
    let (o4, c4) = split_u128(u128::from(a4).wrapping_mul(r).wrapping_add(u128::from(c3)));
    let (o5, c5) = split_u128(u128::from(a5).wrapping_mul(r).wrapping_add(u128::from(c4)));
    let (o6, c6) = split_u128(u128::from(a6).wrapping_mul(r).wrapping_add(u128::from(c5)));
    let (o7, _) = split_u128(u128::from(a7).wrapping_mul(r).wrapping_add(u128::from(c6)));
    U512::from_limbs([o0, o1, o2, o3, o4, o5, o6, o7])
}

#[inline]
fn mul_u512_narrow(lhs: U512, rhs: U512) -> U512 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *lhs.as_limbs();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = *rhs.as_limbs();
    if (a2 | a3 | a4 | a5 | a6 | a7 | b2 | b3 | b4 | b5 | b6 | b7) == 0 {
        return u256_to_u512(mul_u128_wide(join_u128(a0, a1), join_u128(b0, b1)));
    }
    if (b1 | b2 | b3 | b4 | b5 | b6 | b7) == 0 {
        return mul_u512_u64(lhs, b0);
    }
    if (a1 | a2 | a3 | a4 | a5 | a6 | a7) == 0 {
        return mul_u512_u64(rhs, a0);
    }
    lhs.wrapping_mul(rhs)
}

#[inline]
fn mul_i512_narrow(lhs: I512, rhs: I512) -> I512 {
    signed_i512(
        mul_u512_narrow(lhs.unsigned_abs(), rhs.unsigned_abs()),
        Sign::of_i512(lhs).xor(Sign::of_i512(rhs)),
    )
}

#[inline]
fn div_u512_large(num: U512, den: U512) -> U512 {
    let [n0, n1, n2, n3, n4, n5, n6, n7] = *num.as_limbs();
    let [d0, d1, d2, d3, d4, d5, d6, d7] = *den.as_limbs();
    if (n4 | n5 | n6 | n7 | d4 | d5 | d6 | d7) == 0 {
        let q = U256::from_limbs([n0, n1, n2, n3])
            .checked_div(U256::from_limbs([d0, d1, d2, d3]))
            .unwrap_or(U256::ZERO);
        return u256_to_u512(q);
    }
    num.checked_div(den).unwrap_or(U512::ZERO)
}

#[inline]
fn div_u512_fast(num: U512, den: U512) -> U512 {
    if num < den {
        return U512::ZERO;
    }
    let [d0, d1, d2, d3, d4, d5, d6, d7] = *den.as_limbs();
    if (d2 | d3 | d4 | d5 | d6 | d7) == 0 {
        let nl = num.as_limbs();
        if d1 == 0 {
            if (nl[1] | nl[2] | nl[3] | nl[4] | nl[5] | nl[6] | nl[7]) == 0 {
                return U512::from(nl[0].checked_div(d0).unwrap_or(0));
            }
            return Recip64::new(d0).div_u512(num);
        }
        let d128 = join_u128(d0, d1);
        if (nl[2] | nl[3] | nl[4] | nl[5] | nl[6] | nl[7]) == 0 {
            return U512::from(join_u128(nl[0], nl[1]).checked_div(d128).unwrap_or(0));
        }
        return Recip128::new(d128).div_u512(num);
    }
    div_u512_large(num, den)
}

#[inline]
fn div_i512_fast(num: I512, den: I512) -> I512 {
    signed_i512(
        div_u512_fast(num.unsigned_abs(), den.unsigned_abs()),
        Sign::of_i512(num).xor(Sign::of_i512(den)),
    )
}

#[inline]
fn div_u256_fast(num: U256, den: U256) -> U256 {
    if num < den {
        return U256::ZERO;
    }
    let [d0, d1, d2, d3] = *den.as_limbs();
    if (d2 | d3) == 0 {
        let nl = num.as_limbs();
        if d1 == 0 {
            if (nl[1] | nl[2] | nl[3]) == 0 {
                return U256::from(nl[0].checked_div(d0).unwrap_or(0));
            }
            return Recip64::new(d0).div_u256(num);
        }
        let d128 = join_u128(d0, d1);
        if (nl[2] | nl[3]) == 0 {
            return U256::from(Recip128::new(d128).div_u128(join_u128(nl[0], nl[1])));
        }
        return Recip128::new(d128).div_u256(num);
    }
    num.checked_div(den).unwrap_or(U256::ZERO)
}

/// Exact integer `floor(sqrt(n))` over `U256` using `core::u128::isqrt` + 1 single division.
#[inline]
fn isqrt_u256_fast(n: U256) -> U256 {
    let [l0, l1, l2, l3] = *n.as_limbs();
    if (l2 | l3) == 0 {
        if l1 == 0 {
            return U256::from(l0.isqrt());
        }
        return U256::from(join_u128(l0, l1).isqrt());
    }
    let bits = n.bit_len();
    let shift = bits.saturating_sub(127) / 2;
    let hi = n >> (shift * 2);
    let hl = hi.as_limbs();
    let seed = join_u128(hl[0], hl[1]).isqrt();
    let x0 = U256::from(seed.wrapping_add(1)) << shift;
    let q = div_u256_fast(n, x0);
    let mut x1: U256 = x0.wrapping_add(q) >> 1usize;
    if x1.checked_mul(x1).is_none_or(|sq| sq > n) {
        x1 = x1.wrapping_sub(U256::ONE);
    }
    x1
}

/// Exact integer `floor(sqrt(n))` over `U512` using `isqrt_u256_fast` + at most 1 `U512` division.
#[inline]
fn isqrt_u512_fast(n: U512) -> U512 {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *n.as_limbs();
    if (l4 | l5 | l6 | l7) == 0 {
        return u256_to_u512(isqrt_u256_fast(U256::from_limbs([l0, l1, l2, l3])));
    }
    let bits = n.bit_len();
    let shift = bits.saturating_sub(255) / 2;
    let hi = n >> (shift * 2);
    let hl = hi.as_limbs();
    let seed = isqrt_u256_fast(U256::from_limbs([hl[0], hl[1], hl[2], hl[3]]));
    let x0 = u256_to_u512(seed).wrapping_add(U512::ONE) << shift;
    let q = n.checked_div(x0).unwrap_or(U512::ZERO);
    let mut x1: U512 = x0.wrapping_add(q) >> 1usize;
    if x1.checked_mul(x1).is_none_or(|sq| sq > n) {
        x1 = x1.wrapping_sub(U512::ONE);
    }
    x1
}

#[inline]
fn mul_shr_u64(lhs: u64, rhs: u64, shift: u32) -> u64 {
    split_u128(u128::from(lhs).wrapping_mul(u128::from(rhs)) >> shift).0
}

#[inline]
fn mul_shr_u128(lhs: u128, rhs: u128, shift_lo: u32, shift_hi: u32) -> u128 {
    let [_, l1, l2, l3] = *mul_u128_wide(lhs, rhs).as_limbs();
    join_u128(
        (l1 >> shift_lo) | (l2 << shift_hi),
        (l2 >> shift_lo) | (l3 << shift_hi),
    )
}

/// Zero-division approximation of `floor(cbrt(val))` over `U256` guaranteed within `[-1, +1]`
/// across all `1..=256` bits via inverse cube-root Newton `y_{k+1} = y_k * (4 - a * y_k^3) / 3`.
#[inline]
fn cbrt_divfree_u256(val: U256) -> u128 {
    let msb = val.bit_len().saturating_sub(1);
    let grp = msb / 3;
    let rem = msb - grp * 3;
    let a64 = if grp * 3 >= 60 {
        (val >> (grp * 3 - 60)).as_limbs()[0]
    } else {
        val.as_limbs()[0] << (60 - grp * 3)
    };
    let mant = (a64 >> (54 + rem)) & 63;
    let idx = rem
        .wrapping_mul(64)
        .wrapping_add(usize::from(mant.to_le_bytes()[0]));
    let mut inv = u64::from(ICBRT_INV_TABLE.get(idx).copied().unwrap_or(16_405)) << 46;
    for _ in 0..3 {
        let inv2 = mul_shr_u64(inv, inv, 61);
        let inv3 = mul_shr_u64(inv2, inv, 61);
        let diff = (1u64 << 63).wrapping_sub(mul_shr_u64(a64, inv3, 60));
        inv = mul_shr_u64(inv, diff, 61) / 3;
    }
    if grp < 55 {
        let inv2 = mul_shr_u64(inv, inv, 61);
        return u128::from(mul_shr_u64(a64, inv2, 60) >> (61 - grp));
    }
    let hi128 = val >> (grp * 3 - 124);
    let hl = hi128.as_limbs();
    let a128 = join_u128(hl[0], hl[1]);
    let mut inv128 = u128::from(inv) << 64;
    let inv2 = mul_shr_u128(inv128, inv128, 61, 3);
    let inv3 = mul_shr_u128(inv2, inv128, 61, 3);
    let diff = (1u128 << 127).wrapping_sub(mul_shr_u128(a128, inv3, 60, 4));
    inv128 = RECIP_3.div_u128(mul_shr_u128(inv128, diff, 61, 3));
    let inv2_final = mul_shr_u128(inv128, inv128, 61, 3);
    mul_shr_u128(a128, inv2_final, 60, 4) >> (125 - grp)
}

/// Zero-division certified exact Vyper `curve_cbrt` over `U256`: computes `r = floor(cbrt(scaled))`
/// via [`cbrt_divfree_u256`] and returns `Some(r)` ONLY when `scaled - r^3 < 3 * r^2`
/// (algebraically certifying Vyper's 7-iter loop terminates at `r` with 0-wei exact parity).
#[inline]
fn curve_cbrt_u256_certified(scaled: U256) -> Option<u128> {
    if scaled.is_zero() {
        return Some(0);
    }
    let mut cand = cbrt_divfree_u256(scaled);
    let mut r_sq = mul_u128_wide(cand, cand);
    let mut r_cube = mul_u256_u128_checked(r_sq, cand);
    while r_cube.is_none_or(|c| c > scaled) {
        cand = cand.saturating_sub(1);
        r_sq = mul_u128_wide(cand, cand);
        r_cube = mul_u256_u128_checked(r_sq, cand);
    }
    if cand == 0 {
        return None;
    }
    let mut rem = scaled.checked_sub(r_cube?)?;
    let mut three_r_sq = mul_u256_u64_checked(r_sq, 3)?;
    if rem < three_r_sq {
        return Some(cand);
    }
    // Handle rare err == -1 via (r + 1)^3 = r^3 + 3*r^2 + 3*r + 1 without extra U256 muls.
    loop {
        let step = three_r_sq.checked_add(U256::from(cand.wrapping_mul(3).wrapping_add(1)))?;
        if rem < step {
            break;
        }
        rem = rem.wrapping_sub(step);
        r_sq = r_sq.checked_add(U256::from((cand << 1).wrapping_add(1)))?;
        cand = cand.wrapping_add(1);
        three_r_sq = mul_u256_u64_checked(r_sq, 3)?;
    }
    (rem < three_r_sq).then_some(cand)
}

const CBRT_CUTOFF: U512 = U512::from_limbs([
    14_562_287_877_669_245_909,
    5_208_750_325_433_214_395,
    340,
    0,
    0,
    0,
    0,
    0,
]);
const CBRT_CUTOFF_X_WAD: U512 = U512::from_limbs([
    1_420_005_376_000_000_000,
    13_298_093_716_252_839_182,
    4_452_046_393_666_305_351,
    18,
    0,
    0,
    0,
    0,
]);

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

#[inline]
fn sort_xp_desc(xp: &[U256]) -> Result<([U512; MAX_CRYPTO_COINS], usize), ProtocolError> {
    match xp {
        [x0, x1] => {
            let (a, b) = (u256_to_u512(*x0), u256_to_u512(*x1));
            Ok(([a.max(b), a.min(b), U512::ZERO], 2))
        }
        [x0, x1, x2] => {
            let (mut a, mut b, mut c) = (u256_to_u512(*x0), u256_to_u512(*x1), u256_to_u512(*x2));
            if a < b {
                core::mem::swap(&mut a, &mut b);
            }
            if b < c {
                core::mem::swap(&mut b, &mut c);
            }
            if a < b {
                core::mem::swap(&mut a, &mut b);
            }
            Ok(([a, b, c], 3))
        }
        _ => Err(UNSAFE_BALANCES),
    }
}

/// Computes the invariant with the deployed NG `newton_D` arithmetic and a zero K0 seed.
///
/// # Errors
///
/// Returns a parameter, arithmetic, or convergence error when the invariant cannot be solved.
pub fn newton_d(ann: U256, gamma: U256, xp: &[U256]) -> Result<U256, ProtocolError> {
    check_amplification(ann, gamma, xp.len())?;
    let (sorted_buf, coin_count) = sort_xp_desc(xp)?;
    let sorted = sorted_buf.get(..coin_count).ok_or(UNSAFE_BALANCES)?;
    if sorted.contains(&U512::ZERO) {
        return Ok(U256::ZERO);
    }
    let n_u64 = u64::try_from(sorted.len()).unwrap_or(2);
    let mut d = match sorted {
        [x, y]
            if *x >= U512::from(1_000_000_000u64)
                && *x <= MAX_D
                && div_u512_fast(mul_u512_u64(*y, WAD_U64), *x) >= U512::from(PRECISION_U64) =>
        {
            mul_u512_u64(isqrt_u512_fast(mul_u512_narrow(*x, *y)), n_u64)
        }
        [x, y, z] if *x <= mul_u512_u64(MAX_D, 100) => {
            let pair_wad = RECIP_WAD.div_u512(mul_u512_narrow(*x, *y));
            let triple_wad = RECIP_WAD.div_u512(mul_u512_narrow(pair_wad, *z));
            mul_u512_u64(curve_cbrt(triple_wad), n_u64)
        }
        _ => return Err(UNSAFE_BALANCES),
    };
    let sum: U512 = sorted.iter().copied().sum();
    let ann_recip = Recip64::new(ann.as_limbs()[0]);
    let gamma_u64 = gamma.as_limbs()[0];
    let gamma_recip = Recip64::new(gamma_u64);
    let gamma_wide = U512::from(gamma_u64);
    for _ in 0..MAX_NEWTON_ITERS {
        if d.is_zero() {
            return Err(UNSAFE_BALANCES);
        }
        let previous = d;
        let d_recip = RecipDiv::new(d);
        // TwoCrypto applies N² before the first division. TriCrypto applies N at each coin.
        let k0 = if let [x, y] = sorted {
            let step1 = d_recip.div_u512(mul_u512_u64(*x, WAD_U64.wrapping_mul(4)));
            d_recip.div_u512(mul_u512_narrow(step1, *y))
        } else {
            sorted.iter().fold(WAD_U512, |k, x| {
                d_recip.div_u512(mul_u512_narrow(mul_u512_u64(k, n_u64), *x))
            })
        };
        // The deployed iteration assumes the invariant is near the geometric mean.
        if k0.is_zero() || k0 > mul_u512_u64(WAD_U512, 100) {
            return Err(UNSAFE_BALANCES);
        }
        let g = (gamma_wide + WAD_U512).abs_diff(k0) + U512::ONE;
        let mul1 = invariant_multiplier_fast(d, gamma_recip, g, ann_recip);
        let mul2 = div_u512_fast(mul_u512_u64(k0, WAD_U64.wrapping_mul(2 * n_u64)), g);
        let k0_recip = RecipDiv::new(k0);
        let derivative = (sum
            + RECIP_WAD.div_u512(mul_u512_narrow(sum, mul2))
            + k0_recip.div_u512(mul_u512_u64(mul1, n_u64)))
        .checked_sub(RECIP_WAD.div_u512(mul_u512_narrow(mul2, d)))
        .filter(|value| !value.is_zero())
        .ok_or(UNSAFE_BALANCES)?;
        let deriv_recip = RecipDiv::new(derivative);
        let plus = deriv_recip.div_u512(mul_u512_narrow(d, derivative + sum));
        let shift = k0_recip.div_u512(mul_u512_narrow(
            RECIP_WAD.div_u512(mul_u512_narrow(d, deriv_recip.div_u512(mul1))),
            WAD_U512.abs_diff(k0),
        ));
        let minus = deriv_recip.div_u512(mul_u512_narrow(d, d));
        let minus = if k0 < WAD_U512 {
            minus + shift
        } else {
            minus.checked_sub(shift).ok_or(UNSAFE_BALANCES)?
        };
        d = if plus > minus {
            plus - minus
        } else {
            (minus - plus) >> 1usize
        };
        if mul_u512_u64(d.abs_diff(previous), PRECISION_U64)
            < d.max(U512::from(10_000_000_000_000_000u64))
        {
            if d.is_zero() {
                return Err(UNSAFE_BALANCES);
            }
            let final_d_recip = RecipDiv::new(d);
            let bounds = if sorted.len() == 2 {
                (
                    U512::from(5_000_000_000_000_000u64),
                    mul_u512_u64(WAD_U512, 50),
                )
            } else {
                (
                    U512::from(9_999_999_999_999_999u64),
                    mul_u512_u64(WAD_U512, 100),
                )
            };
            for &x in sorted {
                check_fraction(final_d_recip.div_u512(mul_u512_u64(x, WAD_U64)), bounds)?;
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

#[inline]
fn invariant_multiplier_fast(d: U512, gamma_recip: Recip64, g: U512, ann_recip: Recip64) -> U512 {
    let step1 = gamma_recip.div_u512(mul_u512_u64(d, WAD_U64));
    let step2 = gamma_recip.div_u512(mul_u512_narrow(step1, g));
    let step3 = mul_u512_u64(mul_u512_narrow(step2, g), CRYPTO_A_MULTIPLIER);
    ann_recip.div_u512(step3)
}

/// Exact Vyper 7-iter scaled cube root for a `U256` already-scaled operand (trying certified
/// zero-division fast path first, then cold 7-iter `U256` Newton fallback on boundary remainders).
#[inline]
fn curve_cbrt_u256_exact(scaled_256: U256) -> u128 {
    curve_cbrt_u256_certified(scaled_256)
        .unwrap_or_else(|| curve_cbrt_u256_vyper_fallback(scaled_256))
}

#[cold]
#[inline(never)]
fn curve_cbrt_u256_vyper_fallback(scaled_256: U256) -> u128 {
    let log2 = scaled_256.bit_len().saturating_sub(1);
    let mantissa: u64 = match log2 % 3 {
        0 => 1_000_000,
        1 => 1_260_000,
        _ => 1_587_600,
    };
    let shift = u32::try_from(log2 / 3).unwrap_or(0);
    let mut root = RECIP_1M.div_u128((1u128 << shift).wrapping_mul(u128::from(mantissa)));
    for _ in 0..7 {
        if root == 0 {
            return 0;
        }
        let q = div_u256_fast(scaled_256, mul_u128_wide(root, root));
        let ql = q.as_limbs();
        let next = if (ql[2] | ql[3]) == 0 {
            RECIP_3.div_u128((root << 1).wrapping_add(join_u128(ql[0], ql[1])))
        } else {
            let nl = *RECIP_3
                .div_u256((U256::from(root) << 1usize).wrapping_add(q))
                .as_limbs();
            join_u128(nl[0], nl[1])
        };
        if next == root {
            break;
        }
        root = next;
    }
    root
}

/// Exact Vyper `curve_cbrt` for any `u128` input (strictly `< CBRT_CUTOFF`, so `scale == 1`).
#[inline]
fn curve_cbrt_u128_exact(value: u128) -> u128 {
    curve_cbrt_u256_exact(mul_u128_wide(value, WAD_SQ_U128))
}

// Curve's scaled cube root uses seven iterations and rescales large inputs after rounding.
fn curve_cbrt(value: U512) -> U512 {
    let (scaled, scale_u64) = if value >= CBRT_CUTOFF_X_WAD {
        (value, 1_000_000_000_000u64)
    } else if value >= CBRT_CUTOFF {
        (mul_u512_u64(value, WAD_U64), 1_000_000u64)
    } else {
        (mul_u512_u64(mul_u512_u64(value, WAD_U64), WAD_U64), 1u64)
    };
    let sl = scaled.as_limbs();
    if (sl[4] | sl[5] | sl[6] | sl[7]) == 0 {
        let root_512 = U512::from(curve_cbrt_u256_exact(U256::from_limbs([
            sl[0], sl[1], sl[2], sl[3],
        ])));
        return if scale_u64 == 1 {
            root_512
        } else {
            mul_u512_u64(root_512, scale_u64)
        };
    }
    let log2 = scaled.bit_len().saturating_sub(1);
    let mantissa: u64 = match log2 % 3 {
        0 => 1_000_000,
        1 => 1_260_000,
        _ => 1_587_600,
    };
    let mut root = RECIP_1M.div_u512(mul_u512_u64(U512::ONE << (log2 / 3), mantissa));
    for _ in 0..7 {
        if root.is_zero() {
            return U512::ZERO;
        }
        let root_sq = mul_u512_narrow(root, root);
        let next = RECIP_3.div_u512((root << 1usize) + div_u512_fast(scaled, root_sq));
        if next == root {
            break;
        }
        root = next;
    }
    if scale_u64 == 1 {
        root
    } else {
        mul_u512_u64(root, scale_u64)
    }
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
    newton_y_inner(ann, gamma, xp, d, coin_out_idx, None)
}

fn newton_y_inner(
    ann: U256,
    gamma: U256,
    xp: &[U256],
    d: U256,
    coin_out_idx: usize,
    d_recip_hint: Option<RecipSmall>,
) -> Result<U256, ProtocolError> {
    check_amplification(ann, gamma, xp.len())?;
    let Some(d_u128) = u256_to_u128(d) else {
        return Err(UNSAFE_BALANCES);
    };
    if !(100_000_000_000_000_000u128..=MAX_D_U128).contains(&d_u128) || coin_out_idx >= xp.len() {
        return Err(UNSAFE_BALANCES);
    }
    let ann_u64 = ann.as_limbs()[0];
    let gamma_u64 = gamma.as_limbs()[0];
    let d_recip_small = d_recip_hint.unwrap_or_else(|| RecipSmall::new(d_u128));
    if let Some(res) = newton_y_u128(ann_u64, gamma_u64, xp, d_u128, coin_out_idx, d_recip_small) {
        return res;
    }
    newton_y_u512(ann_u64, gamma_u64, xp, d_u128, coin_out_idx, d_recip_small)
}

#[cold]
#[inline(never)]
fn newton_y_u512(
    ann_u64: u64,
    gamma_u64: u64,
    xp: &[U256],
    d_u128: u128,
    coin_out_idx: usize,
    d_recip_small: RecipSmall,
) -> Result<U256, ProtocolError> {
    let d = U512::from(d_u128);
    let mut other: SmallVec<[U512; 2]> = xp
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != coin_out_idx)
        .map(|(_, x)| u256_to_u512(*x))
        .collect();
    let ann = U512::from(ann_u64);
    let gamma = U512::from(gamma_u64);
    let wad_sq = POW10_U512[36];
    let three_bounds = (
        U512::from(10_000_000_000_000_000u64),
        WAD_U512 * U512::from(100),
    );
    let d_recip = d_recip_small.into_recip_div();
    let (y, bounds) = match other.as_slice() {
        [x] => {
            let gamma_clamped = gamma.max(U512::from(20_000_000_000_000_000u64));
            let limit = div_u512_fast(
                mul_u512_u64(mul_u512_u64(WAD_U512, 100), 20_000_000_000_000_000u64),
                gamma_clamped,
            );
            check_fraction(
                d_recip.div_u512(mul_u512_u64(*x, WAD_U64.wrapping_mul(2))),
                (div_u512_fast(wad_sq, limit), limit),
            )?;
            (
                cubic_y(twocrypto_coefficients(ann, gamma, d, *x)?, d, *x, None)?,
                (div_u512_fast(wad_sq >> 1usize, limit), limit >> 1usize),
            )
        }
        [x, z] => {
            for value in [*x, *z] {
                check_fraction(d_recip.div_u512(mul_u512_u64(value, WAD_U64)), three_bounds)?;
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
        (iterative_y(ann, gamma, &other, d, d_recip)?, bounds)
    };
    check_fraction(d_recip.div_u512(mul_u512_u64(y, WAD_U64)), bounds)?;
    u512_to_u256(y)
}

#[cold]
#[inline(never)]
fn iterative_y(
    ann: U512,
    gamma: U512,
    ascending: &[U512],
    d: U512,
    d_recip: RecipDiv,
) -> Result<U512, ProtocolError> {
    let n_u64 = u64::try_from(ascending.len().saturating_add(1)).unwrap_or(2);
    let mut y = match ascending {
        [x] => div_u512_fast(mul_u512_narrow(d, d), mul_u512_u64(*x, n_u64 * n_u64)),
        [x, z] => {
            let n_recip = Recip64::new(n_u64);
            let step1 = div_u512_fast(
                mul_u512_narrow(n_recip.div_u512(d), d),
                mul_u512_u64(*x, n_u64),
            );
            div_u512_fast(mul_u512_narrow(step1, d), mul_u512_u64(*z, n_u64))
        }
        _ => return Err(UNSAFE_BALANCES),
    };
    let largest = ascending.last().copied().ok_or(UNSAFE_BALANCES)?;
    let tolerance = RECIP_1E14.div_u512(largest.max(d)).max(U512::from(100));
    let sum: U512 = ascending.iter().copied().sum();
    let k0_initial = ascending.iter().rev().fold(WAD_U512, |k, x| {
        d_recip.div_u512(mul_u512_u64(mul_u512_narrow(k, *x), n_u64))
    });
    let ann_recip = Recip64::new(ann.as_limbs()[0]);
    let gamma_recip = Recip64::new(gamma.as_limbs()[0]);
    for _ in 0..MAX_NEWTON_ITERS {
        let previous = y;
        let k0 = d_recip.div_u512(mul_u512_u64(mul_u512_narrow(k0_initial, y), n_u64));
        if k0.is_zero() || k0 > mul_u512_u64(WAD_U512, 100) {
            return Err(UNSAFE_BALANCES);
        }
        let current_sum = sum + y;
        let gamma_distance = (gamma + WAD_U512).abs_diff(k0) + U512::ONE;
        let mul1 = invariant_multiplier_fast(d, gamma_recip, gamma_distance, ann_recip);
        let mul2 =
            WAD_U512 + div_u512_fast(mul_u512_u64(k0, WAD_U64.wrapping_mul(2)), gamma_distance);
        let Some(y_derivative) =
            (mul_u512_u64(y, WAD_U64) + mul_u512_narrow(current_sum, mul2) + mul1)
                .checked_sub(mul_u512_narrow(d, mul2))
        else {
            y = previous >> 1usize;
            continue;
        };
        let derivative = div_u512_fast(y_derivative, y);
        if derivative.is_zero() {
            return Err(UNSAFE_BALANCES);
        }
        let deriv_recip = RecipDiv::new(derivative);
        let base = deriv_recip.div_u512(mul1);
        let plus = deriv_recip.div_u512(y_derivative + mul_u512_u64(d, WAD_U64))
            + div_u512_fast(mul_u512_u64(base, WAD_U64), k0);
        let minus = base + deriv_recip.div_u512(mul_u512_u64(current_sum, WAD_U64));
        y = plus
            .checked_sub(minus)
            .unwrap_or_else(|| previous >> 1usize);
        if previous.abs_diff(y) < tolerance.max(RECIP_1E14.div_u512(y)) {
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

#[expect(
    clippy::indexing_slicing,
    reason = "compile-time fixed 0..49 power-of-10 table initialization"
)]
const fn build_pow10_u512() -> [U512; 49] {
    let mut out = [U512::ZERO; 49];
    let mut acc = [1u64, 0, 0, 0, 0, 0, 0, 0];
    let mut i = 0usize;
    while i < 49 {
        out[i] = U512::from_limbs(acc);
        let mut carry = 0u64;
        let mut j = 0usize;
        while j < 8 {
            let (lo, hi) = split_u128(
                u128_from_u64_pair(acc[j], 0)
                    .wrapping_mul(10)
                    .wrapping_add(u128_from_u64_pair(carry, 0)),
            );
            acc[j] = lo;
            carry = hi;
            j += 1;
        }
        i += 1;
    }
    out
}

#[expect(
    clippy::indexing_slicing,
    reason = "compile-time fixed 0..49 signed power-of-10 table initialization"
)]
const fn build_pow10_i512() -> [I512; 49] {
    let mut out = [I512::ZERO; 49];
    let mut i = 0usize;
    while i < 49 {
        out[i] = I512::from_raw(POW10_U512[i]);
        i += 1;
    }
    out
}

/// Compile-time powers of 10 (`10^0..=10^48`) as `U512` for zero-cost threshold comparisons.
const POW10_U512: [U512; 49] = build_pow10_u512();
/// Compile-time powers of 10 (`10^0..=10^48`) as `I512` avoiding runtime `U512::pow`.
const POW10_I512: [I512; 49] = build_pow10_i512();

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

#[inline]
fn pow10_u128(exp: usize) -> u128 {
    let limbs = POW10_U512.get(exp).copied().unwrap_or(U512::ZERO);
    let arr = limbs.as_limbs();
    join_u128(arr[0], arr[1])
}

/// Shared O(1) `bit_len()`-guided exponent index (`k` for `10^(2*k)`) matching `Cubic::scaled`.
#[inline]
fn cubic_scale_idx(
    bits: usize,
    max_cap: usize,
    gt_pow10: impl Fn(usize) -> bool,
    flavor: CryptoFlavor,
) -> usize {
    if bits <= 66 {
        return 0;
    }
    if bits >= 161 {
        return 15;
    }
    let max_dec = ((bits.saturating_sub(1).saturating_mul(1233)) >> 12)
        .saturating_add(1)
        .min(max_cap);
    match flavor {
        CryptoFlavor::Three => {
            let hi = (max_dec / 4) * 4;
            if hi >= 20 && gt_pow10(hi) {
                return (hi - 18) >> 1;
            }
            if hi >= 24 && gt_pow10(hi - 4) {
                return (hi - 22) >> 1;
            }
        }
        CryptoFlavor::Two => {
            let raw_hi = max_dec & !1;
            let hi = if raw_hi == 22 { 20 } else { raw_hi };
            if hi >= 20 && gt_pow10(hi) {
                return (hi - 18) >> 1;
            }
            let prev = match hi.cmp(&24) {
                core::cmp::Ordering::Equal => 20,
                core::cmp::Ordering::Greater => hi - 2,
                core::cmp::Ordering::Less => 0,
            };
            if prev >= 20 && gt_pow10(prev) {
                return (prev - 18) >> 1;
            }
        }
    }
    0
}

#[derive(Clone, Copy)]
struct Cubic128 {
    a: i128,
    b: i128,
    c: i128,
    d: i128,
}

#[inline]
fn twocrypto_coefficients_128(
    ann: u64,
    gamma: u64,
    inv_d: u128,
    bal_x: u128,
    d_recip: RecipSmall,
    x_recip: RecipSmall,
) -> Option<Cubic128> {
    let g = u128::from(gamma);
    let g_sq = g.wrapping_mul(g);
    let ann_gsq = mul_u128_wide(u128::from(ann), g_sq);
    let scaled_u = RECIP_100M.div_u256_to_u128(ann_gsq)?;
    let b_first =
        x_recip.div_u256_to_u128(RECIP_400M.div_u256(mul_u256_u128_checked(ann_gsq, inv_d)?))?;
    let c_scaled_x = d_recip.mul_div_u128(scaled_u, bal_x)?;
    let coeff_a = i128::try_from(POW10_32_U128).ok()?;
    let three_a = coeff_a.checked_mul(3)?;
    let coeff_b = i128::try_from(b_first)
        .ok()?
        .checked_sub(three_a)?
        .checked_sub(i128::try_from(g.wrapping_mul(u128::from(2 * PRECISION_U64))).ok()?)?;
    let coeff_c = three_a
        .checked_add(i128::try_from(g.wrapping_mul(u128::from(4 * PRECISION_U64))).ok()?)?
        .checked_add(i128::try_from(RECIP_10K.div_u128(g_sq)).ok()?)?
        .checked_add(i128::try_from(c_scaled_x).ok()?)?
        .checked_sub(i128::try_from(scaled_u).ok()?)?;
    let gp = WAD_U128.wrapping_add(g);
    let coeff_d = signed_from_u128(RECIP_10K.div_u128(gp.wrapping_mul(gp)), Sign::Neg)?;
    Some(Cubic128 {
        a: coeff_a,
        b: coeff_b,
        c: coeff_c,
        d: coeff_d,
    })
}

#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "passes precomputed reciprocals for d, x, and z without recomputing"
)]
fn tricrypto_coefficients_128(
    ann: u64,
    gamma: u64,
    inv_d: u128,
    bal_x: u128,
    bal_z: u128,
    d_recip: RecipSmall,
    x_recip: RecipSmall,
    z_recip: RecipSmall,
) -> Option<Cubic128> {
    let g = u128::from(gamma);
    let g_sq = g.wrapping_mul(g);
    let gp = WAD_U128.wrapping_add(g);
    let d_sq_div_x = x_recip.mul_div_u128(inv_d, inv_d)?;
    let b_neg_num = mul_u256_u64_checked(mul_u128_wide(d_sq_div_x, g_sq), ann)?;
    let b_neg = z_recip.div_u256_to_u128(RECIP_7_29M.div_u256(b_neg_num))?;
    let xz = bal_x.checked_add(bal_z)?;
    let (diff_mag, diff_sign) = if xz >= inv_d {
        (xz - inv_d, Sign::Pos)
    } else {
        (inv_d - xz, Sign::Neg)
    };
    let c_div_d = d_recip.mul_div_u128(g_sq, diff_mag)?;
    let c_var = signed_from_u128(
        RECIP_270K.mul_div_u128(c_div_d, u128::from(ann))?,
        diff_sign,
    )?;
    let b_base = i128::try_from(TRICRYPTO_B_BASE_U128).ok()?;
    let coeff_b = b_base
        .checked_add(
            i128::try_from(RECIP_27.div_u128(g.wrapping_mul(WAD_U128.wrapping_mul(2)))).ok()?,
        )?
        .checked_sub(i128::try_from(b_neg).ok()?)?;
    let coeff_c = b_base
        .checked_add(
            i128::try_from(
                RECIP_27.div_u128(g.wrapping_mul(g.wrapping_add(WAD_U128.wrapping_mul(4)))),
            )
            .ok()?,
        )?
        .checked_add(c_var)?;
    let coeff_d = i128::try_from(RECIP_27.div_u128(gp.wrapping_mul(gp))).ok()?;
    Some(Cubic128 {
        a: i128::try_from(TRICRYPTO_A_U128).ok()?,
        b: coeff_b,
        c: coeff_c,
        d: coeff_d,
    })
}

impl Cubic128 {
    #[inline]
    fn div_all(self, r: RecipSmall) -> Self {
        Self {
            a: r.div_i128(self.a),
            b: r.div_i128(self.b),
            c: r.div_i128(self.c),
            d: r.div_i128(self.d),
        }
    }

    #[inline]
    fn deltas(&self, flavor: CryptoFlavor) -> Option<(i128, i128, RecipSmall)> {
        let b_recip = RecipSmall::new(self.b.unsigned_abs());
        let a_abs = self.a.unsigned_abs();
        let ac_sign = Sign::of(self.a).xor(Sign::of(self.c)).xor(Sign::of(self.b));
        let three_ac = mul_u128_wide(a_abs.checked_mul(3)?, self.c.unsigned_abs());
        let delta0 = b_recip
            .div_u256_to_i128(three_ac, ac_sign)?
            .checked_sub(self.b)?;
        let a_sq_27_div_b = b_recip.mul_div_u128(a_abs.checked_mul(27)?, a_abs)?;
        let term = b_recip.mul_div_i128(a_sq_27_div_b, self.d.unsigned_abs(), Sign::of(self.d))?;
        let delta1 = if matches!(flavor, CryptoFlavor::Three) {
            b_recip
                .div_u256_to_i128(mul_u256_u64_checked(three_ac, 3)?, ac_sign)?
                .checked_sub(self.b.checked_mul(2)?)?
                .checked_sub(term)?
        } else {
            delta0
                .checked_mul(3)?
                .checked_add(self.b)?
                .checked_sub(term)?
        };
        Some((delta0, delta1, b_recip))
    }

    #[inline]
    fn scaled(self, flavor: CryptoFlavor) -> Option<(Self, usize)> {
        let th = if matches!(flavor, CryptoFlavor::Three) {
            // TriCrypto threshold depends only on delta0 — skip all 3 delta1 divisions.
            let b_recip = RecipSmall::new(self.b.unsigned_abs());
            let ac_sign = Sign::of(self.a).xor(Sign::of(self.c)).xor(Sign::of(self.b));
            b_recip
                .mul_div_i128(
                    self.a.unsigned_abs().checked_mul(3)?,
                    self.c.unsigned_abs(),
                    ac_sign,
                )?
                .checked_sub(self.b)?
                .unsigned_abs()
        } else {
            let (d0, d1, _) = self.deltas(flavor)?;
            d0.unsigned_abs()
                .min(d1.unsigned_abs())
                .min(self.a.unsigned_abs())
        };
        let bits = usize::try_from(128u32.saturating_sub(th.leading_zeros())).unwrap_or(0);
        let idx = cubic_scale_idx(bits, 38, |exp| th > pow10_u128(exp), flavor);
        let div_recip = POW10_RECIP_SMALL
            .get(idx)
            .copied()
            .unwrap_or(RecipSmall::One);
        if matches!(flavor, CryptoFlavor::Two) {
            if idx == 0 {
                return Some((self, 0));
            }
            return Some((
                Self {
                    a: i128::try_from(pow10_u128(32 - (idx << 1))).ok()?,
                    b: div_recip.div_i128(self.b),
                    c: div_recip.div_i128(self.c),
                    d: div_recip.div_i128(self.d),
                },
                idx,
            ));
        }
        let (a_abs, b_abs) = (self.a.unsigned_abs(), self.b.unsigned_abs());
        if a_abs > b_abs {
            let mult = a_abs.checked_div(b_abs)?;
            let scale = |c: i128| div_recip.mul_div_i128(c.unsigned_abs(), mult, Sign::of(c));
            return Some((
                Self {
                    a: scale(self.a)?,
                    b: scale(self.b)?,
                    c: scale(self.c)?,
                    d: scale(self.d)?,
                },
                idx,
            ));
        }
        if a_abs == 0 {
            return None;
        }
        let ratio = if a_abs == TRICRYPTO_A_U128 {
            RECIP_TRICRYPTO_A.div_u128(b_abs)
        } else {
            b_abs.checked_div(a_abs)?
        };
        let scaled = if ratio <= 1 {
            self.div_all(div_recip)
        } else if let Some(combined) = ratio.checked_mul(pow10_u128(idx << 1)) {
            self.div_all(RecipSmall::new(combined))
        } else {
            self.div_all(RecipSmall::new(ratio)).div_all(div_recip)
        };
        Some((scaled, idx))
    }
}

/// Pure-`i128`/`U256` cubic solver returning `Some(Ok(y))` for the exact 0-wei cubic root,
/// `None` when `discriminant <= 0` or any intermediate exceeds `i128`/`U256` (fallback),
/// or `Some(Err(..))` on domain errors matching `cubic_y`.
fn cubic_y_128(
    cubic: Cubic128,
    d: u128,
    x_recip: RecipSmall,
    z_recip: Option<RecipSmall>,
) -> Option<Result<u128, ProtocolError>> {
    if cubic.b == 0 {
        return Some(Err(UNSAFE_BALANCES));
    }
    let flavor = if z_recip.is_some() {
        CryptoFlavor::Three
    } else {
        CryptoFlavor::Two
    };
    let (cubic, scale_idx) = cubic.scaled(flavor)?;
    if cubic.a == 0 || cubic.b == 0 {
        return Some(Err(UNSAFE_BALANCES));
    }
    let (delta0, delta1, b_recip) = cubic.deltas(flavor)?;
    let (d0_abs, d1_abs) = (delta0.unsigned_abs(), delta1.unsigned_abs());
    let left = mul_u128_wide(d1_abs, d1_abs);
    let q_mag =
        b_recip.div_u256_to_u128(mul_u256_u64_checked(mul_u128_wide(d0_abs, d0_abs), 4)?)?;
    let right_mag = mul_u128_wide(q_mag, d0_abs);
    let disc = if ((cubic.b < 0) == (delta0 < 0)) || right_mag.is_zero() {
        let sum = left.checked_add(right_mag)?;
        (!sum.is_zero()).then_some(sum)?
    } else if left <= right_mag {
        return None;
    } else {
        left.wrapping_sub(right_mag)
    };
    let sl = *isqrt_u256_fast(disc).as_limbs();
    let b_root_mag = curve_cbrt_u128_exact(cubic.b.unsigned_abs());
    let (other_sum, other_carry) = join_u128(sl[0], sl[1]).overflowing_add(d1_abs);
    let other_root_mag =
        curve_cbrt_u128_exact((other_sum >> 1) | if other_carry { 1u128 << 127 } else { 0 });
    let term_sign = if delta1 <= 0 { Sign::Neg } else { Sign::Pos };
    let b_sq_wad = RECIP_WAD.mul_div_u128(b_root_mag, b_root_mag)?;
    let term_mag = RECIP_WAD.mul_div_u128(b_sq_wad, other_root_mag)?;
    if term_mag == 0 {
        return Some(Err(UNSAFE_BALANCES));
    }
    let term_recip = RecipSmall::new(term_mag);
    let (b_sign, a_sign, d0_sign) = (Sign::of(cubic.b), Sign::of(cubic.a), Sign::of(delta0));
    if let Some(z_r) = z_recip {
        let term = signed_from_u128(term_mag, term_sign)?;
        let b_d0 = term_recip.mul_div_i128(
            cubic.b.unsigned_abs(),
            d0_abs,
            b_sign.xor(d0_sign).xor(term_sign),
        )?;
        let root = RECIP_3.div_i128(cubic.b.checked_add(b_d0)?.checked_sub(term)?);
        let d_sq_27 = RECIP_27.div_u256(mul_u128_wide(d, d));
        let factor = x_recip.mul_div_u128(z_r.div_u256_to_u128(d_sq_27)?, d)?;
        let y_signed = RecipSmall::new(cubic.a.unsigned_abs()).mul_div_i128(
            factor,
            root.unsigned_abs(),
            Sign::of(root).xor(a_sign),
        )?;
        return Some(if y_signed < 0 {
            Err(UNSAFE_BALANCES)
        } else {
            Ok(y_signed.unsigned_abs())
        });
    }
    let wad_b = mul_u128_wide(WAD_U128, cubic.b.unsigned_abs());
    let wad_b_div_term = term_recip.div_u256_to_u128(wad_b)?;
    let step1 = signed_u256_sub(
        (mul_u128_wide(WAD_U128, term_mag), term_sign),
        (wad_b, b_sign),
    )?;
    let (rn_mag, rn_sign) = signed_u256_sub(
        step1,
        (
            mul_u128_wide(wad_b_div_term, d0_abs),
            b_sign.xor(term_sign).xor(d0_sign),
        ),
    )?;
    let root = if (1..=15).contains(&scale_idx) {
        POW10_3X_RECIP_SMALL
            .get(16 - scale_idx)?
            .div_u256_to_i128(rn_mag, rn_sign.xor(a_sign))?
    } else {
        RecipSmall::U128(RECIP_3E32).div_u256_to_i128(rn_mag, rn_sign.xor(a_sign))?
    };
    let factor = x_recip.mul_div_u128(d, d)?;
    let y_mag = RECIP_WAD.div_u256_to_u128(mul_u128_wide(factor, root.unsigned_abs()) >> 2usize)?;
    Some(if root < 0 && y_mag != 0 {
        Err(UNSAFE_BALANCES)
    } else {
        Ok(y_mag)
    })
}

fn newton_y_u128(
    ann_u64: u64,
    gamma_u64: u64,
    xp: &[U256],
    d_u128: u128,
    coin_out_idx: usize,
    d_recip: RecipSmall,
) -> Option<Result<U256, ProtocolError>> {
    match xp.len() {
        2 => {
            let x_u128 = u256_to_u128(*xp.get(1 - coin_out_idx)?)?;
            let (lower_in, limit, lo_out, hi_out) = if gamma_u64 <= 20_000_000_000_000_000u64 {
                (
                    10_000_000_000_000_000u128,
                    100 * WAD_U128,
                    5_000_000_000_000_000u128,
                    50 * WAD_U128,
                )
            } else {
                let lim = Recip64::from_runtime(gamma_u64).div_u128(WAD_SQ_U128.wrapping_mul(2));
                let lr = RecipSmall::new(lim);
                (
                    lr.div_u128(WAD_SQ_U128),
                    lim,
                    lr.div_u128(WAD_SQ_U128 >> 1),
                    lim >> 1,
                )
            };
            if !(lower_in..=limit)
                .contains(&d_recip.mul_div_u128(x_u128, WAD_U128.wrapping_mul(2))?)
            {
                return Some(Err(UNSAFE_BALANCES));
            }
            let x_recip = RecipSmall::new(x_u128);
            let cubic =
                twocrypto_coefficients_128(ann_u64, gamma_u64, d_u128, x_u128, d_recip, x_recip)?;
            let y_u128 = match cubic_y_128(cubic, d_u128, x_recip, None)? {
                Ok(y) => y,
                Err(e) => return Some(Err(e)),
            };
            if !(lo_out..=hi_out).contains(&d_recip.mul_div_u128(y_u128, WAD_U128)?) {
                return Some(Err(UNSAFE_BALANCES));
            }
            Some(Ok(U256::from(y_u128)))
        }
        3 => {
            let (i0, i1) = match coin_out_idx {
                0 => (1, 2),
                1 => (0, 2),
                _ => (0, 1),
            };
            let (x_u128, z_u128) = (u256_to_u128(*xp.get(i0)?)?, u256_to_u128(*xp.get(i1)?)?);
            let (lo_in, hi_in) = (10_000_000_000_000_000u128, WAD_U128.wrapping_mul(100));
            for v in [x_u128, z_u128] {
                if !(lo_in..=hi_in).contains(&d_recip.mul_div_u128(v, WAD_U128)?) {
                    return Some(Err(UNSAFE_BALANCES));
                }
            }
            let (x_recip, z_recip) = (RecipSmall::new(x_u128), RecipSmall::new(z_u128));
            let cubic = tricrypto_coefficients_128(
                ann_u64, gamma_u64, d_u128, x_u128, z_u128, d_recip, x_recip, z_recip,
            )?;
            let y_u128 = match cubic_y_128(cubic, d_u128, x_recip, Some(z_recip))? {
                Ok(y) => y,
                Err(e) => return Some(Err(e)),
            };
            if !((lo_in - 1)..=hi_in).contains(&d_recip.mul_div_u128(y_u128, WAD_U128)?) {
                return Some(Err(UNSAFE_BALANCES));
            }
            Some(Ok(U256::from(y_u128)))
        }
        _ => Some(Err(UNSAFE_BALANCES)),
    }
}

/// O(1) `bit_len()`-guided divisor lookup matching the descending exponent table in `Cubic::scaled`.
fn cubic_scale_divisor(threshold: U512, flavor: CryptoFlavor) -> I512 {
    let idx = cubic_scale_idx(
        threshold.bit_len(),
        48,
        |exp| threshold > pow10_u512(exp),
        flavor,
    );
    pow10(idx << 1)
}

#[cold]
#[inline(never)]
fn twocrypto_coefficients(
    ann: U512,
    gamma: U512,
    d: U512,
    x: U512,
) -> Result<Cubic, ProtocolError> {
    let _ = [signed(ann)?, signed(gamma)?, signed(d)?, signed(x)?];
    let gamma_sq_u = mul_u512_narrow(gamma, gamma);
    let a = pow10(32);
    let ann_gsq = mul_u512_narrow(ann, gamma_sq_u);
    let scaled_u = RECIP_400M.div_u512(mul_u512_u64(ann_gsq, 4));
    let scaled = I512::from_raw(scaled_u);
    let g_plus_wad = WAD_U512 + gamma;
    // Keep `d` in the numerator before dividing by `400_000_000` so integer rounding matches
    // `floor(floor(d * ann * gamma^2 / 400_000_000) / x)` bit-for-bit when `400_000_000 ∤ ann*gamma^2`.
    let b_first = div_u512_fast(RECIP_400M.div_u512(mul_u512_narrow(d, ann_gsq)), x);
    let c_scaled_x = div_u512_fast(mul_u512_narrow(scaled_u, x), d);
    Ok(Cubic {
        a,
        b: I512::from_raw(b_first)
            - I512::unchecked_from(3) * a
            - I512::from_raw(mul_u512_u64(gamma, 2 * PRECISION_U64)),
        c: I512::unchecked_from(3) * a
            + I512::from_raw(mul_u512_u64(gamma, 4 * PRECISION_U64))
            + I512::from_raw(RECIP_10K.div_u512(gamma_sq_u))
            + I512::from_raw(c_scaled_x)
            - scaled,
        d: I512::ZERO.wrapping_sub(I512::from_raw(
            RECIP_10K.div_u512(mul_u512_narrow(g_plus_wad, g_plus_wad)),
        )),
    })
}

#[cold]
#[inline(never)]
fn tricrypto_coefficients(
    ann: U512,
    gamma: U512,
    d: U512,
    x: U512,
    z: U512,
) -> Result<Cubic, ProtocolError> {
    let [ann_i, d_i, x_i, z_i] = [signed(ann)?, signed(d)?, signed(x)?, signed(z)?];
    let gamma_sq_u = mul_u512_narrow(gamma, gamma);
    let g_plus_wad = WAD_U512 + gamma;
    let d_sq_div_x = div_u512_fast(mul_u512_narrow(d, d), x);
    let b_neg_num = mul_u512_narrow(mul_u512_narrow(d_sq_div_x, gamma_sq_u), ann);
    let b_neg = div_u512_fast(RECIP_7_29M.div_u512(b_neg_num), z);
    let c_var_div_d = div_i512_fast(I512::from_raw(gamma_sq_u) * (x_i + z_i - d_i), d_i);
    let c_var = RECIP_270K.div_i512(c_var_div_d * ann_i);
    Ok(Cubic {
        a: I512::from_raw(RECIP_27.div_u512(POW10_U512[36])),
        b: I512::from_raw(RECIP_9.div_u512(POW10_U512[36]))
            + I512::from_raw(RECIP_27.div_u512(mul_u512_u64(gamma, 2 * WAD_U64)))
            - I512::from_raw(b_neg),
        c: I512::from_raw(RECIP_9.div_u512(POW10_U512[36]))
            + I512::from_raw(
                RECIP_27.div_u512(mul_u512_narrow(gamma, gamma + mul_u512_u64(WAD_U512, 4))),
            )
            + c_var,
        d: I512::from_raw(RECIP_27.div_u512(mul_u512_narrow(g_plus_wad, g_plus_wad))),
    })
}

impl Cubic {
    fn deltas(&self, flavor: CryptoFlavor) -> (I512, I512) {
        let b_recip = RecipDiv::new(self.b.unsigned_abs());
        let b_neg = self.b.is_negative();
        let div_by_b = |val: I512| -> I512 {
            let q = b_recip.div_i512(val);
            if b_neg { I512::ZERO.wrapping_sub(q) } else { q }
        };
        let three = I512::unchecked_from(3);
        let three_ac = mul_i512_narrow(mul_i512_narrow(three, self.a), self.c);
        let delta0 = div_by_b(three_ac) - self.b;
        let a_sq_27 = mul_i512_narrow(mul_i512_narrow(I512::unchecked_from(27), self.a), self.a);
        let term = div_by_b(mul_i512_narrow(div_by_b(a_sq_27), self.d));
        let delta1 = if matches!(flavor, CryptoFlavor::Three) {
            div_by_b(mul_i512_narrow(three, three_ac)) - (self.b << 1usize) - term
        } else {
            mul_i512_narrow(three, delta0) + self.b - term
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
        let div_recip = RecipDiv::new(divisor.unsigned_abs());
        if matches!(flavor, CryptoFlavor::Two) {
            return Self {
                a: div_recip.div_i512(self.a),
                b: div_recip.div_i512(self.b),
                c: div_recip.div_i512(self.c),
                d: div_recip.div_i512(self.d),
            };
        }
        let (mult, ratio_recip) = if self.a.unsigned_abs() > self.b.unsigned_abs() {
            (
                I512::from_raw(div_u512_fast(self.a.unsigned_abs(), self.b.unsigned_abs())),
                RecipDiv::One,
            )
        } else {
            (
                I512::ONE,
                RecipDiv::new(div_u512_fast(self.b.unsigned_abs(), self.a.unsigned_abs())),
            )
        };
        let scale = |coefficient| div_recip.div_i512(ratio_recip.div_i512(coefficient * mult));
        Self {
            a: scale(self.a),
            b: scale(self.b),
            c: scale(self.c),
            d: scale(self.d),
        }
    }
}

#[cold]
#[inline(never)]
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
        .and_then(|product| div_i512_fast(product, cubic.b).checked_mul(delta0))
        .ok_or(UNSAFE_BALANCES)?;
    let discriminant = left.checked_add(right).ok_or(UNSAFE_BALANCES)?;
    if discriminant <= I512::ZERO {
        return Ok(None);
    }
    let discriminant = u512_to_u256(discriminant.unsigned_abs())?;
    let sqrt = u256_to_u512(isqrt_u256_fast(discriminant));
    let signed_cbrt = |magnitude, negative| -> Result<I512, ProtocolError> {
        let root = signed(curve_cbrt(magnitude))?;
        Ok(if negative { -root } else { root })
    };
    let b_root = signed_cbrt(cubic.b.unsigned_abs(), cubic.b.is_negative())?;
    let other_root = signed_cbrt(
        (sqrt + delta1.unsigned_abs()) >> 1usize,
        delta1 <= I512::ZERO,
    )?;
    let term = RECIP_WAD.div_i512(mul_i512_narrow(
        RECIP_WAD.div_i512(mul_i512_narrow(b_root, b_root)),
        other_root,
    ));
    if term.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let three = I512::unchecked_from(3);
    let y = if let Some(z) = z {
        let root = RECIP_3
            .div_i512(cubic.b + div_i512_fast(mul_i512_narrow(cubic.b, delta0), term) - term);
        let d_sq_27 = RECIP_27.div_u512(mul_u512_narrow(d, d));
        let factor = div_u512_fast(mul_u512_narrow(div_u512_fast(d_sq_27, z), d), x);
        div_i512_fast(
            signed(factor)?.checked_mul(root).ok_or(UNSAFE_BALANCES)?,
            cubic.a,
        )
    } else {
        let wad = pow10(18);
        let wad_b = mul_i512_narrow(wad, cubic.b);
        let root = div_i512_fast(
            mul_i512_narrow(wad, term)
                - wad_b
                - mul_i512_narrow(div_i512_fast(wad_b, term), delta0),
            mul_i512_narrow(three, cubic.a),
        );
        let factor = div_u512_fast(mul_u512_narrow(d, d), x);
        let scaled_y = signed(factor)?.checked_mul(root).ok_or(UNSAFE_BALANCES)?;
        signed_i512(
            RECIP_WAD.div_u512(scaled_y.unsigned_abs() >> 2usize),
            Sign::of_i512(scaled_y),
        )
    };
    positive(y).map(Some)
}

#[inline]
fn crypto_dynamic_fee_u128(
    xp: &[U256],
    mid_fee: u64,
    out_fee: u64,
    fee_gamma: U256,
) -> Option<Result<u64, ProtocolError>> {
    let gamma = u256_to_u128(fee_gamma)?;
    let k = match xp {
        [x0, x1] => {
            let (a, b) = (u256_to_u128(*x0)?, u256_to_u128(*x1)?);
            let sum = a.checked_add(b)?;
            if sum == 0 {
                return Some(Err(UNSAFE_BALANCES));
            }
            let sr = RecipSmall::new(sum);
            let s1 = sr.mul_div_u128(a, u128::from(WAD_U64.wrapping_mul(4)))?;
            sr.mul_div_u128(s1, b)?
        }
        [x0, x1, x2] => {
            let (a, b, c) = (u256_to_u128(*x0)?, u256_to_u128(*x1)?, u256_to_u128(*x2)?);
            let sum = a.checked_add(b)?.checked_add(c)?;
            if sum == 0 {
                return Some(Err(UNSAFE_BALANCES));
            }
            let sr = RecipSmall::new(sum);
            let k1 = sr.mul_div_u128(WAD_U128.wrapping_mul(3), a)?;
            let k2 = sr.mul_div_u128(k1.checked_mul(3)?, b)?;
            sr.mul_div_u128(k2.checked_mul(3)?, c)?
        }
        _ => return None,
    };
    let weight = if xp.len() == 3 && gamma == 0 {
        k
    } else {
        let Some(den) = gamma
            .checked_add(WAD_U128)?
            .checked_sub(k)
            .filter(|&v| v != 0)
        else {
            return Some(Err(ProtocolError::Math(KernelMathError::DivisionByZero)));
        };
        if let Some(num) = gamma.checked_mul(WAD_U128) {
            num.checked_div(den).unwrap_or(0)
        } else {
            RecipSmall::new(den).mul_div_u128(gamma, WAD_U128)?
        }
    };
    let num = weight.wrapping_mul(u128::from(mid_fee)).wrapping_add(
        WAD_U128
            .checked_sub(weight)?
            .wrapping_mul(u128::from(out_fee)),
    );
    Some(
        u64::try_from(RECIP_WAD.div_u128(num))
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow)),
    )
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
    if mid_fee >= FEE_DENOM_U64 || out_fee >= FEE_DENOM_U64 {
        return Err(ProtocolError::InvalidParameters(
            "Curve CryptoSwap mid_fee and out_fee must be < 1e10",
        ));
    }
    if mid_fee == out_fee {
        return Ok(mid_fee);
    }
    if let Some(res) = crypto_dynamic_fee_u128(xp, mid_fee, out_fee, fee_gamma) {
        return res;
    }
    crypto_dynamic_fee_u512(xp, mid_fee, out_fee, fee_gamma)
}

#[cold]
#[inline(never)]
fn crypto_dynamic_fee_u512(
    xp: &[U256],
    mid_fee: u64,
    out_fee: u64,
    fee_gamma: U256,
) -> Result<u64, ProtocolError> {
    let n_usize = xp.len();
    let n_u64 = u64::try_from(n_usize).unwrap_or(2);
    let sum: U512 = xp.iter().copied().map(u256_to_u512).sum();
    if sum.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let sum_recip = RecipDiv::new(sum);
    let k = if let [x, y] = xp {
        let step1 = sum_recip.div_u512(mul_u512_u64(u256_to_u512(*x), WAD_U64.wrapping_mul(4)));
        sum_recip.div_u512(mul_u512_narrow(step1, u256_to_u512(*y)))
    } else {
        xp.iter().fold(WAD_U512, |weight, x| {
            sum_recip.div_u512(mul_u512_narrow(
                mul_u512_u64(weight, n_u64),
                u256_to_u512(*x),
            ))
        })
    };
    let gamma = u256_to_u512(fee_gamma);
    let weight = if n_usize == 3 && gamma.is_zero() {
        k
    } else {
        let denominator = (gamma + WAD_U512)
            .checked_sub(k)
            .filter(|value| !value.is_zero())
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
        div_u512_fast(mul_u512_u64(gamma, WAD_U64), denominator)
    };
    let fee = RECIP_WAD
        .div_u512(mul_u512_u64(weight, mid_fee) + mul_u512_u64(WAD_U512 - weight, out_fee));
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

#[inline]
fn scale_balance_wad(bal: U256, prec: U256, ps: U256) -> Result<U256, ProtocolError> {
    if ps == WAD {
        if prec == U256::ONE {
            return Ok(bal);
        }
        return bal
            .checked_mul(prec)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow));
    }
    if let (Some(b), Some(p), Some(s)) = (u256_to_u128(bal), u256_to_u128(prec), u256_to_u128(ps))
        && let Some(bp) = b.checked_mul(p)
    {
        return Ok(RECIP_WAD.div_u256(mul_u128_wide(bp, s)));
    }
    let scaled_prod = u256_to_u512(bal)
        .checked_mul(u256_to_u512(prec))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        .checked_mul(u256_to_u512(ps))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    u512_to_u256(RECIP_WAD.div_u512(scaled_prod))
}

#[inline]
fn mul_fee_div_denom(value: U256, rate_e10: u64) -> Result<U256, ProtocolError> {
    if let Some(v128) = u256_to_u128(value)
        && let Some(prod) = v128.checked_mul(u128::from(rate_e10))
    {
        return Ok(U256::from(RECIP_FEE_DENOM.div_u128(prod)));
    }
    if let Some(prod) = value.checked_mul(U256::from(rate_e10)) {
        return Ok(RECIP_FEE_DENOM.div_u256(prod));
    }
    mul_div_down(value, U256::from(rate_e10), FEE_DENOM)
}

#[inline]
fn slice_u256(slice: &[U256], idx: usize) -> Result<U256, ProtocolError> {
    slice
        .get(idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing CryptoSwap state"))
}

/// Prepared immutable Curve `CryptoSwap` quote context caching scaled balances `xp`,
/// invariant `D`, and precomputed division reciprocals.
#[derive(Debug)]
pub(crate) struct PreparedCurveCrypto {
    xp: [U256; MAX_CRYPTO_COINS],
    coin_count: usize,
    ann: U256,
    gamma: U256,
    invariant_d: U256,
    d_recip_small: Option<RecipSmall>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    bal_in: U256,
    bal_out: U256,
    prec_in: U256,
    ps_in: U256,
    out_denom_recip: RecipDiv,
    xp_out_old: U256,
    mid_fee: u64,
    out_fee: u64,
    fee_gamma: U256,
    admin_fee: u64,
}

impl PreparedCurveCrypto {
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
        if pool.mid_fee >= FEE_DENOM_U64
            || pool.out_fee >= FEE_DENOM_U64
            || pool.admin_fee >= FEE_DENOM_U64
        {
            return Err(ProtocolError::InvalidParameters(
                "Curve CryptoSwap fee parameters must be < 1e10",
            ));
        }

        // Scale balances to 1e18 USD/coin0-equivalent units: xp[k] = bal[k] * precisions[k] * price_scale[k] / WAD.
        let mut xp = [U256::ZERO; MAX_CRYPTO_COINS];
        for (k, slot) in xp.iter_mut().enumerate().take(coin_count) {
            let (bal, prec, ps) = (
                slice_u256(pool.balances, k)?,
                slice_u256(pool.precisions, k)?,
                slice_u256(pool.price_scale, k)?,
            );
            if prec.is_zero() || ps.is_zero() || (k == 0 && ps != WAD) {
                return Err(ProtocolError::InvalidParameters(
                    "invalid Curve CryptoSwap precisions or price scale",
                ));
            }
            *slot = scale_balance_wad(bal, prec, ps)?;
        }

        let ann = pool.a;
        let xp_view = xp
            .get(..coin_count)
            .ok_or(ProtocolError::InvalidParameters(
                "invalid Curve CryptoSwap coin count",
            ))?;
        let invariant_d = if pool.d.is_zero() || block_timestamp < future_a_gamma_time {
            newton_d(ann, pool.gamma, xp_view)?
        } else {
            pool.d
        };
        if invariant_d.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve CryptoSwap invariant D == 0",
            });
        }
        let d_recip_small = u256_to_u128(invariant_d).map(RecipSmall::new);
        let (bal_in, bal_out) = (
            slice_u256(pool.balances, coin_in_idx)?,
            slice_u256(pool.balances, coin_out_idx)?,
        );
        let (prec_in, prec_out) = (
            slice_u256(pool.precisions, coin_in_idx)?,
            slice_u256(pool.precisions, coin_out_idx)?,
        );
        let (ps_in, ps_out) = (
            slice_u256(pool.price_scale, coin_in_idx)?,
            slice_u256(pool.price_scale, coin_out_idx)?,
        );
        let xp_out_old = slice_u256(&xp, coin_out_idx)?;
        let out_denom_recip = if let (Some(po), Some(so)) =
            (u256_to_u128(prec_out), u256_to_u128(ps_out))
            && let Some(prod) = po.checked_mul(so)
        {
            RecipSmall::new(prod).into_recip_div()
        } else {
            RecipDiv::new(
                u256_to_u512(prec_out)
                    .checked_mul(u256_to_u512(ps_out))
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            )
        };

        Ok(Self {
            xp,
            coin_count,
            ann,
            gamma: pool.gamma,
            invariant_d,
            d_recip_small,
            coin_in_idx,
            coin_out_idx,
            bal_in,
            bal_out,
            prec_in,
            ps_in,
            out_denom_recip,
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
        let x_new_scaled = scale_balance_wad(new_balance_in, self.prec_in, self.ps_in)?;

        let mut xp = self.xp;
        if let Some(slot) = xp.get_mut(self.coin_in_idx) {
            *slot = x_new_scaled;
        }
        let xp_slice = xp
            .get_mut(..self.coin_count)
            .ok_or(ProtocolError::InvalidParameters(
                "invalid Curve CryptoSwap coin count",
            ))?;

        let y_post = newton_y_inner(
            self.ann,
            self.gamma,
            xp_slice,
            self.invariant_d,
            self.coin_out_idx,
            self.d_recip_small,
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
        let dy_raw = match (u256_to_u128(dy_xp), self.out_denom_recip) {
            (Some(dy_128), RecipDiv::One) => mul_u128_wide(dy_128, WAD_U128),
            (Some(dy_128), RecipDiv::U64(r)) => r.div_u256(mul_u128_wide(dy_128, WAD_U128)),
            (Some(dy_128), RecipDiv::U128(r)) => r.div_u256(mul_u128_wide(dy_128, WAD_U128)),
            _ => u512_to_u256(
                self.out_denom_recip
                    .div_u512(mul_u512_u64(u256_to_u512(dy_xp), WAD_U64)),
            )?,
        };

        // Compute dynamic fee on post-trade state matching Vyper `_fee(xp)`.
        if let Some(slot) = xp_slice.get_mut(self.coin_out_idx) {
            *slot = y_post;
        }
        let eff_fee_e10 = crypto_dynamic_fee(xp_slice, self.mid_fee, self.out_fee, self.fee_gamma)?;
        let fee_paid = mul_fee_div_denom(dy_raw, eff_fee_e10)?;
        let amount_out = dy_raw.saturating_sub(fee_paid);
        let admin_fee_paid = mul_fee_div_denom(fee_paid, self.admin_fee)?;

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
        run_parallel_range(samples.len(), 16, |idx| {
            let threshold = samples.get(idx).copied().unwrap();
            for flavor in [CryptoFlavor::Two, CryptoFlavor::Three] {
                assert_eq!(
                    cubic_scale_divisor(threshold, flavor),
                    ref_cubic_scale_divisor(threshold, flavor),
                    "divisor mismatch at threshold={threshold}"
                );
            }
        });

        // Verify every compile-time `Recip64` constant matches `reciprocal_2by1`.
        for (d, r) in [
            (3u64, super::RECIP_3),
            (9, super::RECIP_9),
            (27, super::RECIP_27),
            (729, super::RECIP_729),
            (10_000, super::RECIP_10K),
            (1_000_000, super::RECIP_1M),
            (400_000_000, super::RECIP_400M),
            (super::PRECISION_U64, super::RECIP_1E14),
            (super::FEE_DENOM_U64, super::RECIP_FEE_DENOM),
            (super::WAD_U64, super::RECIP_WAD),
        ] {
            let shift = d.leading_zeros();
            let d_norm = d << shift;
            assert_eq!(r.shift, shift);
            assert_eq!(r.d_norm, d_norm);
            assert_eq!(r.v, super::reciprocal_2by1(d_norm));
        }
    }

    fn ref_curve_cbrt_vyper(value: U512) -> U512 {
        use super::{CBRT_CUTOFF, CBRT_CUTOFF_X_WAD};
        use crate::math::fixed::WAD_U512;

        let (scaled, scale) = if value >= CBRT_CUTOFF_X_WAD {
            (value, U512::from(1_000_000_000_000u64))
        } else if value >= CBRT_CUTOFF {
            (value * WAD_U512, U512::from(1_000_000u64))
        } else {
            (value * WAD_U512 * WAD_U512, U512::ONE)
        };
        let log2 = scaled.bit_len().saturating_sub(1);
        let mantissa: u64 = match log2 % 3 {
            0 => 1_000_000,
            1 => 1_260_000,
            _ => 1_587_600,
        };
        let mut root =
            ((U512::ONE << (log2 / 3)) * U512::from(mantissa)) / U512::from(1_000_000u64);
        for _ in 0..7 {
            if root.is_zero() {
                return U512::ZERO;
            }
            root = ((root << 1usize) + scaled / (root * root)) / U512::from(3u64);
        }
        root * scale
    }

    #[test]
    fn curve_cbrt_matches_vyper_reference_across_all_certificate_boundaries() {
        use alloy_primitives::U256;

        use super::curve_cbrt_u256_certified;
        use crate::math::fixed::u256_to_u512;

        // Verify `curve_cbrt_u256_certified` certificate exactness and fallback triggers on
        // small integers, near `r^3 - 1`, `r^3`, `r^3 + 3r^2 - 1`, `r^3 + 3r^2`, and 256-bit maxima.
        let mut cbrt_u256_cases: Vec<U256> = (0u64..=512).map(U256::from).collect();
        for r in [
            1u128,
            2,
            3,
            10,
            1_000,
            1_000_000,
            u128::from(u64::MAX),
            1u128 << 70,
            1u128 << 84,
            // Largest r such that r^3 <= U256::MAX is ~4.87e25 (< 2^86)
            48_740_834_812_604_277_979_424_521u128,
        ] {
            let r_u256 = U256::from(r);
            if let Some(r_sq) = r_u256.checked_mul(r_u256)
                && let Some(r_cube) = r_sq.checked_mul(r_u256)
            {
                let three_r_sq = r_sq.saturating_mul(U256::from(3u64));
                for cand in [
                    r_cube.saturating_sub(U256::ONE),
                    r_cube,
                    r_cube.saturating_add(U256::ONE),
                    r_cube.saturating_add(three_r_sq.saturating_sub(U256::ONE)),
                    r_cube.saturating_add(three_r_sq),
                    r_cube.saturating_add(three_r_sq.saturating_add(U256::ONE)),
                ] {
                    cbrt_u256_cases.push(cand);
                }
            }
        }
        cbrt_u256_cases.push(U256::from(u64::MAX));
        cbrt_u256_cases.push(U256::from(u128::MAX));
        cbrt_u256_cases.push(U256::MAX - U256::ONE);
        cbrt_u256_cases.push(U256::MAX);

        // Ensure both certified fast path and Vyper fallback path are exercised.
        let mut saw_certified = false;
        let mut saw_fallback = false;
        for scaled in cbrt_u256_cases {
            if let Some(cert) = curve_cbrt_u256_certified(scaled) {
                saw_certified = true;
                let s512 = u256_to_u512(scaled);
                let log2 = s512.bit_len().saturating_sub(1);
                let mantissa: u64 = match log2 % 3 {
                    0 => 1_000_000,
                    1 => 1_260_000,
                    _ => 1_587_600,
                };
                let mut root =
                    ((U512::ONE << (log2 / 3)) * U512::from(mantissa)) / U512::from(1_000_000u64);
                for _ in 0..7 {
                    if root.is_zero() {
                        break;
                    }
                    root = ((root << 1usize) + s512 / (root * root)) / U512::from(3u64);
                }
                assert_eq!(
                    U512::from(cert),
                    root,
                    "certified cbrt mismatch at scaled={scaled}"
                );
            } else {
                saw_fallback = true;
            }
        }
        assert!(saw_certified && saw_fallback);
    }

    #[test]
    fn curve_cbrt_u512_cutoffs_and_large_values_match_vyper_reference() {
        use super::{CBRT_CUTOFF, CBRT_CUTOFF_X_WAD, curve_cbrt};

        let mut cbrt_u512_cases: Vec<U512> = vec![
            U512::ZERO,
            U512::ONE,
            U512::from(2u64),
            U512::from(7u64),
            U512::from(8u64),
            U512::from(26u64),
            U512::from(27u64),
            U512::from(u64::MAX),
            U512::from(u128::MAX),
            CBRT_CUTOFF - U512::ONE,
            CBRT_CUTOFF,
            CBRT_CUTOFF + U512::ONE,
            CBRT_CUTOFF_X_WAD - U512::ONE,
            CBRT_CUTOFF_X_WAD,
            CBRT_CUTOFF_X_WAD + U512::ONE,
            U512::ONE << 255usize,
            U512::ONE << 256usize,
            U512::ONE << 320usize,
            U512::ONE << 380usize,
        ];
        for shift in (10usize..=360).step_by(17) {
            let base = U512::ONE << shift;
            cbrt_u512_cases.push(base - U512::ONE);
            cbrt_u512_cases.push(base);
            cbrt_u512_cases.push(base + U512::from(123_456_789u64));
        }
        for value in cbrt_u512_cases {
            assert_eq!(
                curve_cbrt(value),
                ref_curve_cbrt_vyper(value),
                "curve_cbrt mismatch at value={value}"
            );
        }
    }

    #[test]
    fn isqrt_fast_matches_exact_floor_sqrt_across_boundaries() {
        use alloy_primitives::U256;

        use super::{isqrt_u256_fast, isqrt_u512_fast};

        for k in [
            U256::ZERO,
            U256::ONE,
            U256::from(2u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            (U256::ONE << 127usize) - U256::ONE,
            U256::ONE << 127usize,
        ] {
            if let Some(sq) = k.checked_mul(k) {
                for n in [
                    sq.saturating_sub(U256::ONE),
                    sq,
                    sq.saturating_add(U256::ONE),
                ] {
                    let r = isqrt_u256_fast(n);
                    assert!(r.checked_mul(r).is_some_and(|rr| rr <= n));
                    if let Some(r1) = r.checked_add(U256::ONE) {
                        assert!(r1.checked_mul(r1).is_none_or(|rr| rr > n));
                    }
                }
            }
        }
        for n in [U256::MAX - U256::ONE, U256::MAX] {
            let r = isqrt_u256_fast(n);
            assert!(r.checked_mul(r).is_some_and(|rr| rr <= n));
            let r1 = r + U256::ONE;
            assert!(r1.checked_mul(r1).is_none_or(|rr| rr > n));
        }
        for shift in [0usize, 1, 63, 64, 127, 128, 255, 256, 384, 510] {
            let base = U512::ONE << shift;
            for n in [
                base.saturating_sub(U512::ONE),
                base,
                base.saturating_add(U512::ONE),
            ] {
                let r = isqrt_u512_fast(n);
                assert!(r.checked_mul(r).is_some_and(|rr| rr <= n));
                let r1 = r + U512::ONE;
                assert!(r1.checked_mul(r1).is_none_or(|rr| rr > n));
            }
        }
        let r_max = isqrt_u512_fast(U512::MAX);
        assert!(r_max.checked_mul(r_max).is_some_and(|rr| rr <= U512::MAX));
        assert!((r_max + U512::ONE).checked_mul(r_max + U512::ONE).is_none());
    }

    #[test]
    fn high_gamma_twocrypto_and_tricrypto_quotes_maintain_invariant_and_prepared_parity() {
        use alloy_primitives::U256;

        use super::{
            CurveCryptoPoolView, PreparedCurveCrypto, newton_d, newton_y,
            quote_curve_crypto_exchange,
        };
        use crate::math::fixed::WAD;

        // High-gamma TwoCrypto (exercises cubic & iterative_y paths and dynamic fee).
        let balances_2 = [U256::from(5_000_000u64) * WAD, U256::from(2_100u64) * WAD];
        let prices_2 = [WAD, U256::from(2_400u64) * WAD];
        let prec_2 = [U256::from(1u64), U256::from(1u64)];
        let ann_2 = U256::from(400_000u64);
        for gamma_val in [
            145_000_000_000_000u64,     // standard 0.000145
            10_000_000_000_000_000u64,  // 0.01
            150_000_000_000_000_000u64, // high gamma 0.15 (triggers iterative_y on large swaps)
        ] {
            let gamma = U256::from(gamma_val);
            let pool = CurveCryptoPoolView {
                balances: &balances_2,
                price_scale: &prices_2,
                precisions: &prec_2,
                a: ann_2,
                gamma,
                d: U256::ZERO,
                mid_fee: 3_000_000,
                out_fee: 45_000_000,
                fee_gamma: U256::from(2_300_000_000_000_000u64),
                admin_fee: 5_000_000_000,
            };
            let prepared = PreparedCurveCrypto::prepare(&pool, 0, 1, 0, 0).unwrap();
            for amount_in in [
                U256::from(1_000u64) * WAD,
                U256::from(250_000u64) * WAD,
                U256::from(1_500_000u64) * WAD,
            ] {
                let q_single = quote_curve_crypto_exchange(&pool, 0, 1, amount_in).unwrap();
                let q_prep = prepared.quote(amount_in).unwrap();
                assert_eq!(q_single, q_prep);
                assert!(q_single.amount_out > U256::ZERO);
                assert!(q_single.new_balance_out < balances_2[1]);
            }
        }

        // High-gamma & standard TriCrypto (exercises curve_cbrt, newton_d, tricrypto cubic & iterative_y).
        let balances_3 = [
            U256::from(12_000_000u64) * U256::from(1_000_000u64), // 6-dec USDT
            U256::from(180u64) * U256::from(100_000_000u64),      // 8-dec WBTC
            U256::from(4_800u64) * WAD,                           // 18-dec WETH
        ];
        let prices_3 = [WAD, U256::from(65_000u64) * WAD, U256::from(2_500u64) * WAD];
        let prec_3 = [
            U256::from(1_000_000_000_000u64),
            U256::from(10_000_000_000u64),
            U256::from(1u64),
        ];
        let ann_3 = U256::from(1_707_629u64) * U256::from(27u64);
        for gamma_val in [11_809_167_828_997u64, 10_000_000_000_000_000u64] {
            let gamma = U256::from(gamma_val);
            let xp = [
                balances_3[0] * prec_3[0],
                (balances_3[1] * prec_3[1] * prices_3[1]) / WAD,
                (balances_3[2] * prec_3[2] * prices_3[2]) / WAD,
            ];
            let d = newton_d(ann_3, gamma, &xp).unwrap();
            assert!(d > U256::ZERO);
            let mut xp_after = xp;
            xp_after[0] += U256::from(500_000u64) * WAD;
            let y_out = newton_y(ann_3, gamma, &xp_after, d, 2).unwrap();
            assert!(y_out < xp[2]);

            let pool = CurveCryptoPoolView {
                balances: &balances_3,
                price_scale: &prices_3,
                precisions: &prec_3,
                a: ann_3,
                gamma,
                d,
                mid_fee: 3_000_000,
                out_fee: 30_000_000,
                fee_gamma: U256::from(500_000_000_000_000u64),
                admin_fee: 5_000_000_000,
            };
            let prepared = PreparedCurveCrypto::prepare(&pool, 0, 2, 0, 0).unwrap();
            let amt = U256::from(500_000u64) * U256::from(1_000_000u64);
            let q_single = quote_curve_crypto_exchange(&pool, 0, 2, amt).unwrap();
            let q_prep = prepared.quote(amt).unwrap();
            assert_eq!(q_single, q_prep);
            assert!(q_single.amount_out > U256::ZERO);
        }
    }

    #[test]
    fn twocrypto_and_tricrypto_coefficients_preserve_exact_integer_rounding_order() {
        use alloy_primitives::U256;

        use super::{
            CurveCryptoPoolView, MAX_D, cubic_y, newton_y, quote_curve_crypto_exchange,
            twocrypto_coefficients,
        };
        use crate::math::fixed::{WAD, u512_to_u256};

        // Regression test for non-divisible `ann * gamma^2` (where `400_000_000 ∤ ann * gamma^2`):
        // `floor(floor(d * ann * gamma^2 / 400_000_000) / x) = 26_180_510_033_900_000_000_000_001`,
        // whereas dividing before multiplying by `d` would yield `...000_000` (off by 1 wei).
        let ann_u = U512::from(400_001u64);
        let gamma_u = U512::from(123_456_789_012_345u64);
        let d_u = MAX_D; // 10^33
        let x_u = U512::from(582_174_176_035_907_919_655_420_057_611_736u128);

        let ann_i = I512::from_raw(ann_u);
        let gamma_i = I512::from_raw(gamma_u);
        let d_i = I512::from_raw(d_u);
        let x_i = I512::from_raw(x_u);
        let g_sq_i = gamma_i * gamma_i;
        let a_ref = pow10(32);
        let scaled_ref =
            I512::unchecked_from(4) * ann_i * g_sq_i / I512::unchecked_from(400_000_000);
        let b_first_ref = d_i * ann_i * g_sq_i / I512::unchecked_from(400_000_000) / x_i;
        assert_eq!(
            b_first_ref,
            I512::from_raw(U512::from(26_180_510_033_900_000_000_000_001u128))
        );
        let b_ref = b_first_ref
            - I512::unchecked_from(3) * a_ref
            - I512::unchecked_from(2) * gamma_i * pow10(14);
        let c_ref = I512::unchecked_from(3) * a_ref
            + I512::unchecked_from(4) * gamma_i * pow10(14)
            + g_sq_i / pow10(4)
            + scaled_ref * x_i / d_i
            - scaled_ref;
        let d_ref = -(pow10(18) + gamma_i) * (pow10(18) + gamma_i) / pow10(4);

        let fast_two = twocrypto_coefficients(ann_u, gamma_u, d_u, x_u).unwrap();
        assert_eq!(fast_two.a, a_ref);
        assert_eq!(fast_two.b, b_ref);
        assert_eq!(fast_two.c, c_ref);
        assert_eq!(fast_two.d, d_ref);

        // Verify full `newton_y` and `quote_curve_crypto_exchange` parity on the exact same state.
        let ref_y = cubic_y(
            super::Cubic {
                a: a_ref,
                b: b_ref,
                c: c_ref,
                d: d_ref,
            },
            d_u,
            x_u,
            None,
        )
        .unwrap()
        .unwrap();
        let ann_256 = u512_to_u256(ann_u).unwrap();
        let gamma_256 = u512_to_u256(gamma_u).unwrap();
        let d_256 = u512_to_u256(d_u).unwrap();
        let x_256 = u512_to_u256(x_u).unwrap();
        let ref_y_256 = u512_to_u256(ref_y).unwrap();
        let dx = U256::from(10_000_000_000_000_000_000_000_000_000_000u128); // 1e31
        let y_start = ref_y_256 + dx;
        let fast_y = newton_y(ann_256, gamma_256, &[x_256, y_start], d_256, 1).unwrap();
        assert_eq!(fast_y, ref_y_256);

        let bals = [x_256 - dx, y_start];
        let scales = [WAD, WAD];
        let precs = [U256::ONE, U256::ONE];
        let view = CurveCryptoPoolView {
            balances: &bals,
            price_scale: &scales,
            precisions: &precs,
            a: ann_256,
            gamma: gamma_256,
            d: d_256,
            mid_fee: 3_000_000,
            out_fee: 3_000_000,
            fee_gamma: WAD,
            admin_fee: 5_000_000_000,
        };
        let quote = quote_curve_crypto_exchange(&view, 0, 1, dx).unwrap();
        let expected_gross = y_start - ref_y_256 - U256::ONE;
        let expected_fee =
            expected_gross * U256::from(3_000_000u64) / U256::from(10_000_000_000u64);
        assert_eq!(quote.amount_out, expected_gross - expected_fee);
    }

    #[test]
    fn tricrypto_coefficients_preserve_exact_integer_rounding_order() {
        use super::tricrypto_coefficients;

        // Verify TriCrypto coefficients preserve exact rounding order on non-divisible inputs.
        let tri_ann = U512::from(46_105_987u64);
        let tri_gamma = U512::from(11_809_167_828_999u64);
        let tri_d = U512::from(305_025_218_640_597_297_313_701u128);
        let tri_x = U512::from(160_000_000_000_000_000_000_003u128);
        let tri_z = U512::from(70_000_000_000_000_000_000_007u128);
        let fast_tri = tricrypto_coefficients(tri_ann, tri_gamma, tri_d, tri_x, tri_z).unwrap();
        let [ta, tg, td, tx, tz] = [tri_ann, tri_gamma, tri_d, tri_x, tri_z].map(I512::from_raw);
        let tg2 = tg * tg;
        let n3 = I512::unchecked_from(27);
        assert_eq!(fast_tri.a, pow10(36) / n3);
        assert_eq!(
            fast_tri.b,
            pow10(36) / I512::unchecked_from(9) + I512::unchecked_from(2) * pow10(18) * tg / n3
                - (td * td / tx) * tg2 * ta / (n3 * n3) / pow10(4) / tz
        );
        assert_eq!(
            fast_tri.c,
            pow10(36) / I512::unchecked_from(9)
                + tg * (tg + I512::unchecked_from(4) * pow10(18)) / n3
                + (tg2 * (tx + tz - td) / td) * ta / n3 / pow10(4)
        );
        assert_eq!(fast_tri.d, (pow10(18) + tg) * (pow10(18) + tg) / n3);
    }

    #[test]
    fn const_recip_tables_and_reciprocal_2by1_match_exact_division() {
        use alloy_primitives::U256;

        use super::{
            POW10_3X_RECIP_SMALL, POW10_32_U128, POW10_RECIP_SMALL, RECIP_3E32, RECIP_7_29M,
            RECIP_100M, RECIP_270K, RECIP_TRICRYPTO_A, TRICRYPTO_A_U128, reciprocal_2by1,
        };

        // Verify `reciprocal_2by1` against exact `(2^128 - 1) / d - 2^64` across edges & PRNG.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut d_samples = vec![1u64 << 63, (1u64 << 63) + 1, u64::MAX - 1, u64::MAX];
        for _ in 0..512 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            d_samples.push(state | (1u64 << 63));
        }
        for d in d_samples {
            let expected = u64::try_from((u128::MAX / u128::from(d)) - (1u128 << 64)).unwrap();
            assert_eq!(
                reciprocal_2by1(d),
                expected,
                "reciprocal_2by1 failed for {d}"
            );
        }

        // Verify fused & 128-bit compile-time reciprocals across boundary and wide U256 dividends.
        for (d, r64) in [
            (270_000u64, RECIP_270K),
            (7_290_000u64, RECIP_7_29M),
            (100_000_000u64, RECIP_100M),
        ] {
            for n in [
                U256::ZERO,
                U256::from(d - 1),
                U256::from(d),
                U256::from(d + 1),
                U256::from(u128::MAX),
                U256::MAX,
            ] {
                assert_eq!(r64.div_u256(n), n / U256::from(d));
            }
        }
        for (d128, r128) in [
            (TRICRYPTO_A_U128, RECIP_TRICRYPTO_A),
            (POW10_32_U128 * 3, RECIP_3E32),
        ] {
            for n in [
                U256::ZERO,
                U256::from(d128 - 1),
                U256::from(d128),
                U256::from(d128 + 1),
                U256::from(u128::MAX),
                (U256::from(d128) << 64usize) - U256::ONE,
                U256::MAX,
            ] {
                assert_eq!(r128.div_u256(n), n / U256::from(d128));
            }
        }
        for (k, (r, r3)) in POW10_RECIP_SMALL
            .iter()
            .zip(POW10_3X_RECIP_SMALL.iter())
            .enumerate()
        {
            let d = 10u128.pow(u32::try_from(k * 2).unwrap());
            let d3 = d * 3;
            for n in [
                0u128,
                d.saturating_sub(1),
                d,
                d.saturating_add(1),
                u128::MAX,
            ] {
                assert_eq!(r.div_u128(n), n / d);
                assert_eq!(r3.div_u128(n), n / d3);
            }
            let wide = U256::from(d) * U256::from(123_456_789_012_345_678u128) + U256::from(d - 1);
            assert_eq!(
                r.div_u256_to_u128(wide),
                Some(123_456_789_012_345_678u128),
                "POW10_RECIP_SMALL[{k}] mismatch"
            );
            let wide3 =
                U256::from(d3) * U256::from(123_456_789_012_345_678u128) + U256::from(d3 - 1);
            assert_eq!(
                r3.div_u256_to_u128(wide3),
                Some(123_456_789_012_345_678u128),
                "POW10_3X_RECIP_SMALL[{k}] mismatch"
            );
        }
    }

    #[test]
    fn cbrt_divfree_u256_bounded_within_one_and_exact_across_all_256_bits() {
        use alloy_primitives::U256;

        use super::{cbrt_divfree_u256, curve_cbrt_u256_exact};
        use crate::math::fixed::u256_to_u512;

        let mut prng: u64 = 0xD1B5_4A32_D192_ED03;
        let mut next_u64 = || -> u64 {
            prng = prng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            prng
        };

        let mut all_cases: Vec<(usize, U256)> = Vec::with_capacity(256 * 20);
        for bits in 1usize..=256 {
            let lo = U256::ONE << (bits - 1);
            let hi = if bits == 256 {
                U256::MAX
            } else {
                (U256::ONE << bits) - U256::ONE
            };
            all_cases.push((bits, lo));
            all_cases.push((bits, hi));
            if lo > U256::ONE {
                all_cases.push((bits, lo + U256::ONE));
            }
            if hi > lo {
                all_cases.push((bits, hi - U256::ONE));
            }
            for _ in 0..16 {
                let raw = U256::from_limbs([next_u64(), next_u64(), next_u64(), next_u64()]);
                let masked = (raw >> (256 - bits)) | lo;
                all_cases.push((bits, masked));
            }
        }
        run_parallel_range(all_cases.len(), 64, |idx| {
            let (bits, val) = all_cases.get(idx).copied().unwrap();
            let approx = cbrt_divfree_u256(val);
            let lo_cand = U256::from(approx.saturating_sub(1));
            let hi_cand = U256::from(approx.saturating_add(2));
            assert!(
                lo_cand
                    .checked_mul(lo_cand)
                    .and_then(|s| s.checked_mul(lo_cand))
                    .is_some_and(|c| c <= val),
                "cbrt_divfree_u256 too high (> +1) at bits={bits}, val={val}, approx={approx}"
            );
            assert!(
                hi_cand
                    .checked_mul(hi_cand)
                    .and_then(|s| s.checked_mul(hi_cand))
                    .is_none_or(|c| c > val),
                "cbrt_divfree_u256 too low (< -1) at bits={bits}, val={val}, approx={approx}"
            );

            // Verify 0-wei parity with Vyper's 7-iteration scaled Newton cbrt on the same scaled input.
            let s512 = u256_to_u512(val);
            let log2 = s512.bit_len().saturating_sub(1);
            let mantissa: u64 = match log2 % 3 {
                0 => 1_000_000,
                1 => 1_260_000,
                _ => 1_587_600,
            };
            let mut ref_root =
                ((U512::ONE << (log2 / 3)) * U512::from(mantissa)) / U512::from(1_000_000u64);
            for _ in 0..7 {
                if ref_root.is_zero() {
                    break;
                }
                ref_root = ((ref_root << 1usize) + s512 / (ref_root * ref_root)) / U512::from(3u64);
            }
            assert_eq!(
                U512::from(curve_cbrt_u256_exact(val)),
                ref_root,
                "curve_cbrt_u256_exact diverged from Vyper at bits={bits}, val={val}"
            );
        });
    }

    #[test]
    fn twocrypto_newton_y_u128_matches_u512_zero_wei_across_grid() {
        use alloy_primitives::U256;

        use super::{MAX_D_U128, RecipSmall, WAD_U128, newton_y, newton_y_u128, newton_y_u512};

        let anns = [4_000u64, 400_000, 400_001, 40_000_000];
        let gammas = [
            10_000_000_000u64,
            145_000_000_000_000,
            19_999_999_999_999_999,
            20_000_000_000_000_000,
            20_000_000_000_000_001,
            150_000_000_000_000_000,
        ];
        let ds = [
            (
                1_000_000_000_000_000_000u128,
                RecipSmall::new(1_000_000_000_000_000_000u128),
            ),
            (
                10_000_000u128 * WAD_U128,
                RecipSmall::new(10_000_000u128 * WAD_U128),
            ),
            (MAX_D_U128, RecipSmall::new(MAX_D_U128)),
        ];
        let ratios = [500u128, 2_500, 5_000, 10_000, 20_000, 80_000];
        let total = anns.len() * gammas.len() * ds.len() * ratios.len() * 2;
        let fast_two_hits = std::sync::atomic::AtomicUsize::new(0);
        let fallback_two_hits = std::sync::atomic::AtomicUsize::new(0);

        run_parallel_range(total, 16, |mut idx| {
            let out_idx = idx % 2;
            idx /= 2;
            let ratio_bps = ratios.get(idx % ratios.len()).copied().unwrap();
            idx /= ratios.len();
            let (d_u128, d_recip) = ds.get(idx % ds.len()).copied().unwrap();
            idx /= ds.len();
            let gamma = gammas.get(idx % gammas.len()).copied().unwrap();
            idx /= gammas.len();
            let ann = anns.get(idx).copied().unwrap();

            let x_val = (d_u128 / 10_000).saturating_mul(ratio_bps) + 7;
            let xp = if out_idx == 1 {
                [U256::from(x_val), U256::from(d_u128 / 2)]
            } else {
                [U256::from(d_u128 / 2), U256::from(x_val)]
            };
            let ref_res =
                newton_y_u512(ann, gamma, &xp, d_u128, out_idx, d_recip).map_err(|e| e.to_string());
            let fast_opt = newton_y_u128(ann, gamma, &xp, d_u128, out_idx, d_recip)
                .map(|r| r.map_err(|e| e.to_string()));
            if let Some(fast_res) = fast_opt {
                fast_two_hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                assert_eq!(
                    fast_res, ref_res,
                    "TwoCrypto u128/u512 mismatch ann={ann} gamma={gamma} d={d_u128} x={x_val}"
                );
            } else {
                fallback_two_hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            assert_eq!(
                newton_y(
                    U256::from(ann),
                    U256::from(gamma),
                    &xp,
                    U256::from(d_u128),
                    out_idx
                )
                .map_err(|e| e.to_string()),
                ref_res
            );
        });
        assert!(
            fast_two_hits.load(std::sync::atomic::Ordering::Relaxed) > 100
                && fallback_two_hits.load(std::sync::atomic::Ordering::Relaxed) > 0
        );
    }

    #[test]
    fn tricrypto_newton_y_u128_matches_u512_zero_wei_across_grid() {
        use alloy_primitives::U256;

        use super::{MAX_D_U128, RecipSmall, WAD_U128, newton_y, newton_y_u128, newton_y_u512};

        let anns = [2_700u64, 2_000_000, 46_105_987, 270_000_000];
        let gammas = [
            10_000_000_000u64,
            11_809_167_828_999,
            10_000_000_000_000_000,
            50_000_000_000_000_000,
        ];
        let ds = [
            (
                1_000_000_000_000_000_000u128,
                RecipSmall::new(1_000_000_000_000_000_000u128),
            ),
            (
                30_000_000u128 * WAD_U128,
                RecipSmall::new(30_000_000u128 * WAD_U128),
            ),
            (MAX_D_U128 / 10, RecipSmall::new(MAX_D_U128 / 10)),
        ];
        let ratio_pairs = [
            (3_333u128, 3_333u128),
            (1_000, 6_000),
            (6_500, 5_500),
            (500, 500),
            (20_000, 20_000),
        ];
        let total = anns.len() * gammas.len() * ds.len() * ratio_pairs.len() * 3;
        let fast_tri_hits = std::sync::atomic::AtomicUsize::new(0);

        run_parallel_range(total, 16, |mut idx| {
            let out_idx = idx % 3;
            idx /= 3;
            let (rx, rz) = ratio_pairs.get(idx % ratio_pairs.len()).copied().unwrap();
            idx /= ratio_pairs.len();
            let (d_u128, d_recip) = ds.get(idx % ds.len()).copied().unwrap();
            idx /= ds.len();
            let gamma = gammas.get(idx % gammas.len()).copied().unwrap();
            idx /= gammas.len();
            let ann = anns.get(idx).copied().unwrap();

            let x_val = U256::from((d_u128 / 10_000).saturating_mul(rx) + 3);
            let z_val = U256::from((d_u128 / 10_000).saturating_mul(rz) + 7);
            let fill = U256::from(d_u128 / 3);
            let xp = match out_idx {
                0 => [fill, x_val, z_val],
                1 => [x_val, fill, z_val],
                _ => [x_val, z_val, fill],
            };
            let ref_res =
                newton_y_u512(ann, gamma, &xp, d_u128, out_idx, d_recip).map_err(|e| e.to_string());
            let fast_opt = newton_y_u128(ann, gamma, &xp, d_u128, out_idx, d_recip)
                .map(|r| r.map_err(|e| e.to_string()));
            if let Some(fast_res) = fast_opt {
                fast_tri_hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                assert_eq!(
                    fast_res, ref_res,
                    "TriCrypto u128/u512 mismatch ann={ann} gamma={gamma} d={d_u128} rx={rx} rz={rz}"
                );
            }
            assert_eq!(
                newton_y(
                    U256::from(ann),
                    U256::from(gamma),
                    &xp,
                    U256::from(d_u128),
                    out_idx
                )
                .map_err(|e| e.to_string()),
                ref_res
            );
        });
        assert!(fast_tri_hits.load(std::sync::atomic::Ordering::Relaxed) > 100);
    }

    #[test]
    fn dynamic_fee_u128_matches_u512_zero_wei_across_grid() {
        use alloy_primitives::U256;

        use super::{
            WAD_U128, crypto_dynamic_fee, crypto_dynamic_fee_u128, crypto_dynamic_fee_u512,
        };

        let fee_xp_cases: Vec<Vec<U256>> = vec![
            vec![U256::ZERO, U256::ZERO],
            vec![
                U256::from(5_000_000u128 * WAD_U128),
                U256::from(5_000_000u128 * WAD_U128),
            ],
            vec![
                U256::from(100u128 * WAD_U128),
                U256::from(99_999_999u128 * WAD_U128),
            ],
            vec![U256::from(u128::MAX / 2), U256::from(u128::MAX / 2)],
            vec![U256::from(u128::MAX), U256::from(u128::MAX)],
            vec![U256::ZERO, U256::ZERO, U256::ZERO],
            vec![
                U256::from(10_000_000u128 * WAD_U128),
                U256::from(10_000_000u128 * WAD_U128),
                U256::from(10_000_000u128 * WAD_U128),
            ],
            vec![
                U256::from(123_456u128 * WAD_U128 + 13),
                U256::from(9_876_543u128 * WAD_U128 + 29),
                U256::from(4_567_890u128 * WAD_U128 + 41),
            ],
        ];
        for xp in &fee_xp_cases {
            for fee_gamma in [
                U256::ZERO,
                U256::ONE,
                U256::from(230_000_000_000_000u64),
                U256::from(WAD_U128),
                U256::from(u128::MAX / 2),
                U256::ONE << 140usize,
            ] {
                for (mid, out) in [(3_000_000u64, 45_000_000u64), (45_000_000, 3_000_000)] {
                    let ref_fee =
                        crypto_dynamic_fee_u512(xp, mid, out, fee_gamma).map_err(|e| e.to_string());
                    if let Some(fast_fee) = crypto_dynamic_fee_u128(xp, mid, out, fee_gamma) {
                        assert_eq!(
                            fast_fee.map_err(|e| e.to_string()),
                            ref_fee,
                            "dynamic_fee u128/u512 mismatch xp={xp:?} fg={fee_gamma}"
                        );
                    }
                    assert_eq!(
                        crypto_dynamic_fee(xp, mid, out, fee_gamma).map_err(|e| e.to_string()),
                        ref_fee
                    );
                }
            }
        }
    }
}

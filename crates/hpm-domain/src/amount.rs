//! Typed economic units (`Quantity<AssetId>`, `Shares`, `Debt`, `BaseValue`), normalized
//! `Ratio`, and `Health` without implicit zero fallbacks or unchecked operator overloading.
//!
//! First-principles algebraic and deserialization invariants:
//! - `Ratio` normalizes `(num, den)` by `gcd_u256` on construction so `Eq`, `Hash`, and `Ord`
//!   agree mathematically (`1/2 == 2/4`, identical hash, `Ordering::Equal`).
//! - `Ratio` and `Health` deserialize strictly through `#[serde(deny_unknown_fields)]` wire
//!   structs rejecting `den == 0`.

use core::cmp::Ordering;
use core::fmt;

use alloy_primitives::U256;
use hpm_kernel::{
    BPS_DENOMINATOR, Rounding, apply_bps_u256, checked_mul_div_u256, gcd_u256, health_ratio_ge_bps,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::error::DomainError;
use crate::ids::AssetId;

/// Validated basis-point fraction in `[0, 10_000]` (`10_000 = 100%`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Bps(u32);

impl Bps {
    /// Zero basis points (`0%`).
    pub const ZERO: Self = Self(0);
    /// Full basis points (`100%`).
    pub const FULL: Self = Self(BPS_DENOMINATOR);

    /// Creates a validated [`Bps`] value in `0..=10_000`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidBps`] if `raw > 10_000`.
    pub const fn new(raw: u32) -> Result<Self, DomainError> {
        if raw > BPS_DENOMINATOR {
            return Err(DomainError::InvalidBps(raw));
        }
        Ok(Self(raw))
    }

    /// Returns the raw basis-point integer.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl<'de> Deserialize<'de> for Bps {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u32::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

/// Checked `U256` `mul_div` delegating directly to `hpm-kernel::checked_mul_div_u256`.
///
/// # Errors
///
/// Returns [`DomainError::Math`] on division by zero or 256-bit overflow.
pub fn mul_div_u256(a: U256, b: U256, d: U256, rounding: Rounding) -> Result<U256, DomainError> {
    let limbs = checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *d.as_limbs(), rounding)?;
    Ok(U256::from_limbs(limbs))
}

/// Typed smallest-unit quantity parameterized by its asset identifier (defaults to [`AssetId`]).
///
/// Deliberately forbids `+`, `-`, `*`, `/` operator overloading: callers must use explicit checked
/// methods requiring matching assets and explicit [`Rounding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Quantity<A = AssetId> {
    asset: A,
    raw: U256,
}

impl<A: Copy + Eq + fmt::Display> Quantity<A> {
    /// Constructs a new typed quantity.
    #[must_use]
    pub const fn new(asset: A, raw: U256) -> Self {
        Self { asset, raw }
    }

    /// Returns the asset identifier.
    #[must_use]
    pub const fn asset(&self) -> A {
        self.asset
    }

    /// Returns the raw smallest-unit 256-bit integer.
    #[must_use]
    pub const fn raw(&self) -> U256 {
        self.raw
    }

    /// Checked addition requiring identical assets.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::AssetMismatch`] if assets differ, or [`DomainError::Math`] on
    /// 256-bit overflow.
    pub fn checked_add(self, rhs: Self) -> Result<Self, DomainError> {
        if self.asset != rhs.asset {
            return Err(DomainError::AssetMismatch {
                expected: self.asset.to_string(),
                actual: rhs.asset.to_string(),
            });
        }
        let sum = self
            .raw
            .checked_add(rhs.raw)
            .ok_or(hpm_kernel::KernelMathError::Overflow)?;
        Ok(Self {
            asset: self.asset,
            raw: sum,
        })
    }

    /// Checked subtraction requiring identical assets.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::AssetMismatch`] if assets differ, or [`DomainError::Math`] on
    /// underflow.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, DomainError> {
        if self.asset != rhs.asset {
            return Err(DomainError::AssetMismatch {
                expected: self.asset.to_string(),
                actual: rhs.asset.to_string(),
            });
        }
        let diff = self
            .raw
            .checked_sub(rhs.raw)
            .ok_or(hpm_kernel::KernelMathError::Underflow)?;
        Ok(Self {
            asset: self.asset,
            raw: diff,
        })
    }

    /// Checked `self * num / den` with explicit [`Rounding`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Math`] on zero denominator or overflow.
    pub fn mul_div(self, num: U256, den: U256, rounding: Rounding) -> Result<Self, DomainError> {
        let scaled = mul_div_u256(self.raw, num, den, rounding)?;
        Ok(Self {
            asset: self.asset,
            raw: scaled,
        })
    }

    /// Applies a basis-point fraction (`bps / 10_000`) with explicit [`Rounding`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Math`] on overflow.
    pub fn apply_bps(self, bps: Bps, rounding: Rounding) -> Result<Self, DomainError> {
        let limbs = *self.raw.as_limbs();
        if let [lo, 0, 0, 0] = limbs {
            let b = bps.raw();
            let raw = if b == 0 {
                0
            } else if b == BPS_DENOMINATOR {
                lo
            } else {
                apply_bps_u64_nonzero(lo, b, rounding)
            };
            return Ok(Self {
                asset: self.asset,
                raw: U256::from(raw),
            });
        }
        let scaled = apply_bps_u256(limbs, bps.raw(), rounding)?;
        Ok(Self {
            asset: self.asset,
            raw: U256::from_limbs(scaled),
        })
    }
}

/// Typed protocol vault/LP/gauge receipt shares (distinct from underlying [`Quantity`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Shares {
    /// Vault or LP receipt token identifier.
    pub vault_asset: AssetId,
    /// Raw smallest-unit share balance.
    pub raw: U256,
}

/// Typed protocol debt liability unit (distinct from collateral [`Quantity`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Debt {
    /// Borrowed underlying asset identifier.
    pub asset: AssetId,
    /// Raw smallest-unit liability balance.
    pub raw: U256,
}

/// Unsigned value denominated in an explicit portfolio/position `base_currency`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BaseValue {
    /// Denominator currency asset identifier.
    pub denom: AssetId,
    /// Raw smallest-unit magnitude in `denom`.
    pub raw: U256,
}

/// Explicit sign for signed base-currency deltas and `PnL`.
#[expect(clippy::exhaustive_enums, reason = "closed arithmetic sign ontology")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sign {
    /// Non-negative (`>= 0`).
    Positive,
    /// Strictly negative (`< 0`).
    Negative,
}

/// Signed exact base-currency quantity (zero floating point).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SignedBaseValue {
    /// Denominator currency asset identifier.
    pub denom: AssetId,
    /// Sign of the value (`Positive` whenever `magnitude == 0`).
    pub sign: Sign,
    /// Exact unsigned 256-bit magnitude in smallest units of `denom`.
    pub magnitude: U256,
}

/// Two-digit ASCII decimal lookup table (`["00", "01", ..., "99"]`).
const DEC_DIGITS_PAIRS: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

/// Multiplicative inverse of `625` modulo `2^64`.
const INV_625_MOD_2_64: u64 = 0xd288_ce70_3afb_7e91;

/// `2^64 mod 625`.
const POW2_64_MOD_625: u64 = 366;

/// Single-limb Hensel basis-point scaling `lo * bps / 10_000` for `0 < bps < 10_000`.
#[inline]
fn apply_bps_u64_nonzero(lo: u64, bps: u32, rounding: Rounding) -> u64 {
    let prod = u128::from(lo).wrapping_mul(u128::from(bps));
    let low4 = split_u128(prod).0 & 15;
    let (x_lo, x_hi) = split_u128(prod >> 4);
    let rem625 = x_lo
        .checked_rem(625)
        .unwrap_or(0)
        .wrapping_add(x_hi.wrapping_mul(POW2_64_MOD_625))
        .checked_rem(625)
        .unwrap_or(0);
    let q = x_lo.wrapping_sub(rem625).wrapping_mul(INV_625_MOD_2_64);
    match rounding {
        Rounding::Down => q,
        Rounding::Up => {
            if (rem625 | low4) == 0 {
                q
            } else {
                q.wrapping_add(1)
            }
        }
    }
}

/// Base-`10^19` chunk divisor (`0x8ac7_2304_89e8_0000 >= 2^63`, already normalized).
const TEN_19: u64 = 10_000_000_000_000_000_000;

/// Möller–Granlund 2-by-1 reciprocal `floor((2^128 - 1) / 10^19) - 2^64`.
const RECIP_TEN_19: u64 = 0xd83c_94fb_6d2a_c34a;

/// Exact division-free Möller–Granlund 2-by-1 division of `(u1 * 2^64 + u0)` by `10^19`.
///
/// Precondition: `u1 < TEN_19`.
#[inline]
fn div_rem_2by1_ten19(u1: u64, u0: u64) -> (u64, u64) {
    let (lo, hi) = split_u128(u128::from(RECIP_TEN_19).wrapping_mul(u128::from(u1)));
    let (q0, carry0) = lo.overflowing_add(u0);
    let mut q1 = hi
        .wrapping_add(u1)
        .wrapping_add(u64::from(carry0))
        .wrapping_add(1);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(TEN_19));
    if r > q0 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(TEN_19);
    }
    if r >= TEN_19 {
        q1 = q1.wrapping_add(1);
        r = r.wrapping_sub(TEN_19);
    }
    (q1, r)
}

#[inline]
fn digits_pair(val: u32) -> [u8; 2] {
    let idx = usize::try_from(val).unwrap_or(0);
    DEC_DIGITS_PAIRS.get(idx).copied().unwrap_or(*b"00")
}

#[inline]
fn write_u32_8digits(val: u32) -> [u8; 8] {
    let hi4 = val.checked_div(10_000).unwrap_or(0);
    let lo4 = val.checked_rem(10_000).unwrap_or(0);
    let [a0, a1] = digits_pair(hi4.checked_div(100).unwrap_or(0));
    let [a2, a3] = digits_pair(hi4.checked_rem(100).unwrap_or(0));
    let [a4, a5] = digits_pair(lo4.checked_div(100).unwrap_or(0));
    let [a6, a7] = digits_pair(lo4.checked_rem(100).unwrap_or(0));
    [a0, a1, a2, a3, a4, a5, a6, a7]
}

#[inline]
fn write_u64_digits_backwards(mut val: u64, buf: &mut [u8; 80], mut pos: usize) -> usize {
    while val >= 100 {
        let rem = u32::try_from(val.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(100).unwrap_or(0);
        let pair = digits_pair(rem);
        pos = pos.saturating_sub(2);
        if let Some(dst) = buf.get_mut(pos..pos.saturating_add(2)) {
            dst.copy_from_slice(&pair);
        }
    }
    if val >= 10 {
        let pair = digits_pair(u32::try_from(val).unwrap_or(0));
        pos = pos.saturating_sub(2);
        if let Some(dst) = buf.get_mut(pos..pos.saturating_add(2)) {
            dst.copy_from_slice(&pair);
        }
    } else {
        let d = u8::try_from(val).unwrap_or(0);
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(d);
        }
    }
    pos
}

#[inline]
fn write_u64_fixed_19_backwards(val: u64, buf: &mut [u8; 80], pos: usize) -> usize {
    let q_hi = val.checked_div(100_000_000).unwrap_or(0);
    let lo8 = u32::try_from(val.checked_rem(100_000_000).unwrap_or(0)).unwrap_or(0);
    let top3 = u32::try_from(q_hi.checked_div(100_000_000).unwrap_or(0)).unwrap_or(0);
    let mid8 = u32::try_from(q_hi.checked_rem(100_000_000).unwrap_or(0)).unwrap_or(0);
    let start = pos.saturating_sub(19);
    if let Some(dst) = buf.get_mut(start..pos)
        && let Ok(chunk) = <&mut [u8; 19]>::try_from(dst)
    {
        let top_d = u8::try_from(top3.checked_div(100).unwrap_or(0)).unwrap_or(0);
        let [t1, t2] = digits_pair(top3.checked_rem(100).unwrap_or(0));
        let [m0, m1, m2, m3, m4, m5, m6, m7] = write_u32_8digits(mid8);
        let [l0, l1, l2, l3, l4, l5, l6, l7] = write_u32_8digits(lo8);
        *chunk = [
            b'0'.wrapping_add(top_d),
            t1,
            t2,
            m0,
            m1,
            m2,
            m3,
            m4,
            m5,
            m6,
            m7,
            l0,
            l1,
            l2,
            l3,
            l4,
            l5,
            l6,
            l7,
        ];
    }
    start
}

/// Formats a 2-limb `(lo, hi)` `u128` magnitude backwards into `buf[..pos]`.
#[inline]
fn write_u128_limbs_backwards(lo: u64, hi: u64, buf: &mut [u8; 80], mut pos: usize) -> usize {
    if hi == 0 {
        return write_u64_digits_backwards(lo, buf, pos);
    }
    if hi < TEN_19 {
        let (q0, rem0) = div_rem_2by1_ten19(hi, lo);
        pos = write_u64_fixed_19_backwards(rem0, buf, pos);
        return write_u64_digits_backwards(q0, buf, pos);
    }
    let (q0, rem0) = div_rem_2by1_ten19(hi.wrapping_sub(TEN_19), lo);
    pos = write_u64_fixed_19_backwards(rem0, buf, pos);
    let (q1, rem1) = div_rem_2by1_ten19(1, q0);
    pos = write_u64_fixed_19_backwards(rem1, buf, pos);
    write_u64_digits_backwards(q1, buf, pos)
}

/// Formats any 4-limb `U256` magnitude with explicit [`Sign`] into a single allocated `String`
/// via an 80-byte stack buffer (max 78 decimal digits + optional `'-'`), using division-free
/// Möller–Granlund `10^19` limb reduction and zero `core::fmt` overhead.
#[inline]
fn format_signed_u256_stack(sign: Sign, limbs: [u64; 4]) -> String {
    let [mut q0, mut q1, mut q2, mut q3] = limbs;
    let mut buf = [0u8; 80];
    let mut pos: usize = 80;
    if (q2 | q3) != 0 {
        let (nq3, r3) = if q3 >= TEN_19 {
            (1u64, q3.wrapping_sub(TEN_19))
        } else {
            (0u64, q3)
        };
        let (nq2, r2) = if (r3 | q2) == 0 {
            (0, 0)
        } else {
            div_rem_2by1_ten19(r3, q2)
        };
        let (nq1, r1) = div_rem_2by1_ten19(r2, q1);
        let (nq0, c0) = div_rem_2by1_ten19(r1, q0);
        pos = write_u64_fixed_19_backwards(c0, &mut buf, pos);
        q3 = nq3;
        q2 = nq2;
        q1 = nq1;
        q0 = nq0;
        while (q2 | q3) != 0 {
            // `q3 <= 1 < TEN_19` after the first pass.
            let (mq2, mr2) = div_rem_2by1_ten19(q3, q2);
            let (mq1, mr1) = div_rem_2by1_ten19(mr2, q1);
            let (mq0, mc) = div_rem_2by1_ten19(mr1, q0);
            pos = write_u64_fixed_19_backwards(mc, &mut buf, pos);
            q3 = 0;
            q2 = mq2;
            q1 = mq1;
            q0 = mq0;
        }
    }
    pos = write_u128_limbs_backwards(q0, q1, &mut buf, pos);
    if matches!(sign, Sign::Negative) {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'-';
        }
    }
    if let Some(bytes) = buf.get(pos..)
        && let Ok(s) = core::str::from_utf8(bytes)
    {
        return String::from(s);
    }
    String::new()
}

/// Branchless Stein binary GCD for odd `u64` inputs (caller guarantees `a > 0`, `b > 0`, and
/// at least one operand is odd; strips remaining powers of 2 from the other).
#[inline]
const fn gcd_u64_odd(mut a: u64, mut b: u64) -> u64 {
    a = a.wrapping_shr(a.trailing_zeros());
    b = b.wrapping_shr(b.trailing_zeros());
    while a != b {
        // Compute trailing zeros of `a - b` in parallel with `abs_diff` to shorten critical path.
        let tz = a.wrapping_sub(b).trailing_zeros();
        let diff = a.abs_diff(b);
        a = if a < b { a } else { b };
        b = diff.wrapping_shr(tz);
    }
    a
}

/// Computes the exact 2-adic modular inverse `g^(-1) mod 2^64` for any odd `g` via 4 Newton
/// iterations (zero division instructions).
#[inline]
const fn inv_odd_u64(g: u64) -> u64 {
    let mut x = g.wrapping_mul(3) ^ 2;
    x = x.wrapping_mul(2u64.wrapping_sub(g.wrapping_mul(x)));
    x = x.wrapping_mul(2u64.wrapping_sub(g.wrapping_mul(x)));
    x = x.wrapping_mul(2u64.wrapping_sub(g.wrapping_mul(x)));
    x = x.wrapping_mul(2u64.wrapping_sub(g.wrapping_mul(x)));
    x
}

/// Computes the exact 2-adic modular inverse `g^(-1) mod 2^128` for any odd `g`.
#[inline]
fn inv_odd_u128(g: u128) -> u128 {
    let (g_lo, _) = split_u128(g);
    let x = u128::from(inv_odd_u64(g_lo));
    x.wrapping_mul(2u128.wrapping_sub(g.wrapping_mul(x)))
}

/// Computes the exact 2-adic modular inverse `g^(-1) mod 2^256` for any odd `g`.
#[inline]
fn inv_odd_u256(g: U256) -> U256 {
    let [g0, g1, _, _] = *g.as_limbs();
    let g_lo128 = u128::from(g0) | u128::from(g1).wrapping_shl(64);
    let x = U256::from(inv_odd_u128(g_lo128));
    x.wrapping_mul(U256::from(2u64).wrapping_sub(g.wrapping_mul(x)))
}

/// Branchless Stein binary GCD for `u128` inputs where at least one operand is odd, reducing
/// directly into native `gcd_u64_odd` whenever either operand fits in `u64`.
#[inline]
fn gcd_u128_odd(mut a: u128, mut b: u128) -> u128 {
    a = a.wrapping_shr(a.trailing_zeros());
    b = b.wrapping_shr(b.trailing_zeros());
    if a == b {
        return a;
    }
    let (big, small) = if a > b { (a, b) } else { (b, a) };
    if (small >> 64) == 0 {
        let (s64, _) = split_u128(small);
        if (big >> 64) == 0 {
            let (b64, _) = split_u128(big);
            return u128::from(gcd_u64_odd(b64, s64));
        }
        let rem = big.checked_rem(small).unwrap_or(0);
        if rem == 0 {
            return small;
        }
        let (r64, _) = split_u128(rem);
        return u128::from(gcd_u64_odd(s64, r64));
    }
    while a != b {
        if ((a | b) >> 64) == 0 {
            let (a64, _) = split_u128(a);
            let (b64, _) = split_u128(b);
            return u128::from(gcd_u64_odd(a64, b64));
        }
        let tz = a.wrapping_sub(b).trailing_zeros();
        let diff = a.abs_diff(b);
        a = if a < b { a } else { b };
        b = diff.wrapping_shr(tz);
    }
    a
}

#[inline]
const fn bit_len_u256(limbs: [u64; 4]) -> u32 {
    let [l0, l1, l2, l3] = limbs;
    if l3 != 0 {
        256u32.wrapping_sub(l3.leading_zeros())
    } else if l2 != 0 {
        192u32.wrapping_sub(l2.leading_zeros())
    } else if l1 != 0 {
        128u32.wrapping_sub(l1.leading_zeros())
    } else {
        64u32.wrapping_sub(l0.leading_zeros())
    }
}

#[inline]
const fn trailing_zeros_u256_limbs(limbs: [u64; 4]) -> u32 {
    let [l0, l1, l2, l3] = limbs;
    if l0 != 0 {
        l0.trailing_zeros()
    } else if l1 != 0 {
        64u32.wrapping_add(l1.trailing_zeros())
    } else if l2 != 0 {
        128u32.wrapping_add(l2.trailing_zeros())
    } else {
        192u32.wrapping_add(l3.trailing_zeros())
    }
}

/// Returns `(bit_len, top63)` for a non-zero `U256` where `1 <= bit_len <= 256`,
/// `2^62 <= top63 < 2^63`, and strictly `top63 * 2^(bit_len - 63) <= x < (top63 + 1) * 2^(bit_len - 63)`.
#[inline]
const fn top63_u256(limbs: [u64; 4]) -> (u32, u64) {
    let [l0, l1, l2, l3] = limbs;
    if l3 != 0 {
        let lz = l3.leading_zeros();
        let inv = 63u32.wrapping_sub(lz);
        let norm = l3.wrapping_shl(lz) | l2.wrapping_shr(1).wrapping_shr(inv);
        (256u32.wrapping_sub(lz), norm.wrapping_shr(1))
    } else if l2 != 0 {
        let lz = l2.leading_zeros();
        let inv = 63u32.wrapping_sub(lz);
        let norm = l2.wrapping_shl(lz) | l1.wrapping_shr(1).wrapping_shr(inv);
        (192u32.wrapping_sub(lz), norm.wrapping_shr(1))
    } else if l1 != 0 {
        let lz = l1.leading_zeros();
        let inv = 63u32.wrapping_sub(lz);
        let norm = l1.wrapping_shl(lz) | l0.wrapping_shr(1).wrapping_shr(inv);
        (128u32.wrapping_sub(lz), norm.wrapping_shr(1))
    } else {
        let lz = l0.leading_zeros();
        (64u32.wrapping_sub(lz), l0.wrapping_shl(lz).wrapping_shr(1))
    }
}

/// Exact 128x128 -> 256-bit multiplication returning little-endian `[u64; 4]`.
#[inline]
fn mul_u128_to_u256(a0: u64, a1: u64, b0: u64, b1: u64) -> [u64; 4] {
    let (r0, c0) = split_u128(u128::from(a0).wrapping_mul(u128::from(b0)));
    let p01 = u128::from(a0).wrapping_mul(u128::from(b1));
    let p10 = u128::from(a1).wrapping_mul(u128::from(b0));
    let (p01_lo, p01_hi) = split_u128(p01);
    let (p10_lo, p10_hi) = split_u128(p10);
    let mid_sum = u128::from(c0)
        .wrapping_add(u128::from(p01_lo))
        .wrapping_add(u128::from(p10_lo));
    let (r1, c1) = split_u128(mid_sum);
    let hi_sum = u128::from(a1)
        .wrapping_mul(u128::from(b1))
        .wrapping_add(u128::from(p01_hi))
        .wrapping_add(u128::from(p10_hi))
        .wrapping_add(u128::from(c1));
    let (r2, r3) = split_u128(hi_sum);
    [r0, r1, r2, r3]
}

/// Splits a `u128` into little-endian `(lo, hi)` `u64` limbs without `as` casts.
#[inline]
const fn split_u128(v: u128) -> (u64, u64) {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = v.to_le_bytes();
    (
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

/// Exact 4x1-limb multiplication `limbs * rhs` producing a 5-limb little-endian integer.
#[inline]
fn mul_u256_u32(limbs: [u64; 4], rhs: u32) -> [u64; 5] {
    let [l0, l1, l2, l3] = limbs;
    let m = u128::from(rhs);
    let (r0, c0) = split_u128(u128::from(l0).wrapping_mul(m));
    let (r1, c1) = split_u128(u128::from(l1).wrapping_mul(m).wrapping_add(u128::from(c0)));
    let (r2, c2) = split_u128(u128::from(l2).wrapping_mul(m).wrapping_add(u128::from(c1)));
    let (r3, r4) = split_u128(u128::from(l3).wrapping_mul(m).wrapping_add(u128::from(c2)));
    [r0, r1, r2, r3, r4]
}

impl SignedBaseValue {
    /// Constructs a canonical [`SignedBaseValue`] normalizing `-0` to `+0`.
    #[must_use]
    pub fn new(denom: AssetId, sign: Sign, magnitude: U256) -> Self {
        let canonical_sign = if magnitude.is_zero() {
            Sign::Positive
        } else {
            sign
        };
        Self {
            denom,
            sign: canonical_sign,
            magnitude,
        }
    }

    /// Formats the exact signed decimal integer string (e.g. `"-125000"` or `"420000"`).
    #[must_use]
    pub fn to_raw_signed_string(&self) -> String {
        format_signed_u256_stack(self.sign, *self.magnitude.as_limbs())
    }
}

/// Exact non-negative rational number `num / den` with `den > 0`, always reduced to lowest terms
/// via `gcd(num, den)`.
///
/// Guarantees full Rust `Eq`/`Hash`/`Ord` contract consistency (`Ratio(1, 2) == Ratio(2, 4)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ratio {
    num: U256,
    den: U256,
}

impl Ratio {
    /// Constructs a reduced rational `num / den`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ZeroDenominator`] if `den == 0`.
    pub fn new(num: U256, den: U256) -> Result<Self, DomainError> {
        if den.is_zero() {
            return Err(DomainError::ZeroDenominator);
        }
        if num.is_zero() {
            return Ok(Self {
                num: U256::ZERO,
                den: U256::from(1u64),
            });
        }
        if num == den {
            return Ok(Self {
                num: U256::from(1u64),
                den: U256::from(1u64),
            });
        }
        let mut n = *num.as_limbs();
        let mut d = *den.as_limbs();
        let [mut n0, mut n1, mut n2, mut n3] = n;
        let [mut d0, mut d1, mut d2, mut d3] = d;
        if (n0 == 1 && (n1 | n2 | n3) == 0) || (d0 == 1 && (d1 | d2 | d3) == 0) {
            return Ok(Self { num, den });
        }

        // Strip common powers of 2 upfront before limb-width dispatch: collapses Q96/Q128/2^k
        // ratios directly into smaller limbs and guarantees `gcd(num, den)` is strictly odd for
        // division-free Hensel 2-adic exact division.
        let mut num_red = num;
        let mut den_red = den;
        if ((n0 | d0) & 1) == 0 {
            let common_tz = trailing_zeros_u256_limbs([n0 | d0, n1 | d1, n2 | d2, n3 | d3]);
            let shift = usize::from(u8::try_from(common_tz).unwrap_or(0));
            num_red = num.wrapping_shr(shift);
            den_red = den.wrapping_shr(shift);
            n = *num_red.as_limbs();
            d = *den_red.as_limbs();
            [n0, n1, n2, n3] = n;
            [d0, d1, d2, d3] = d;
            if (n0 == 1 && (n1 | n2 | n3) == 0) || (d0 == 1 && (d1 | d2 | d3) == 0) {
                return Ok(Self {
                    num: num_red,
                    den: den_red,
                });
            }
        }
        if (n1 | n2 | n3 | d1 | d2 | d3) == 0 {
            let g = gcd_u64_odd(n0, d0);
            if g == 1 {
                return Ok(Self {
                    num: num_red,
                    den: den_red,
                });
            }
            let inv = inv_odd_u64(g);
            return Ok(Self {
                num: U256::from(n0.wrapping_mul(inv)),
                den: U256::from(d0.wrapping_mul(inv)),
            });
        }
        if (n2 | n3 | d2 | d3) == 0 {
            let n128 = u128::from(n0) | u128::from(n1).wrapping_shl(64);
            let d128 = u128::from(d0) | u128::from(d1).wrapping_shl(64);
            let g = gcd_u128_odd(n128, d128);
            if g == 1 {
                return Ok(Self {
                    num: num_red,
                    den: den_red,
                });
            }
            let inv = inv_odd_u128(g);
            return Ok(Self {
                num: U256::from(n128.wrapping_mul(inv)),
                den: U256::from(d128.wrapping_mul(inv)),
            });
        }
        let g_limbs = gcd_u256(n, d);
        if g_limbs == [1, 0, 0, 0] {
            return Ok(Self {
                num: num_red,
                den: den_red,
            });
        }
        let inv = inv_odd_u256(U256::from_limbs(g_limbs));
        Ok(Self {
            num: num_red.wrapping_mul(inv),
            den: den_red.wrapping_mul(inv),
        })
    }

    /// Reduced numerator.
    #[must_use]
    pub const fn num(&self) -> U256 {
        self.num
    }

    /// Reduced strictly positive denominator.
    #[must_use]
    pub const fn den(&self) -> U256 {
        self.den
    }

    /// Compares this ratio against `bps / 10_000` via exact cross-multiplication.
    #[must_use]
    pub fn cmp_bps(&self, bps: u32) -> Ordering {
        if bps == 0 {
            return if self.num.is_zero() {
                Ordering::Equal
            } else {
                Ordering::Greater
            };
        }
        let sn = *self.num.as_limbs();
        let sd = *self.den.as_limbs();
        let [sn0, sn1, sn2, sn3] = sn;
        let [sd0, sd1, sd2, sd3] = sd;
        if (sn1 | sn2 | sn3 | sd1 | sd2 | sd3) == 0 {
            let lhs = u128::from(sn0).wrapping_mul(u128::from(BPS_DENOMINATOR));
            let rhs = u128::from(sd0).wrapping_mul(u128::from(bps));
            return lhs.cmp(&rhs);
        }
        let [l0, l1, l2, l3, l4] = mul_u256_u32(sn, BPS_DENOMINATOR);
        let [r0, r1, r2, r3, r4] = mul_u256_u32(sd, bps);
        (l4, l3, l2, l1, l0).cmp(&(r4, r3, r2, r1, r0))
    }
}

impl Ord for Ratio {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.den == other.den {
            return self.num.cmp(&other.num);
        }
        if self.num == other.num {
            return if self.num.is_zero() {
                Ordering::Equal
            } else {
                other.den.cmp(&self.den)
            };
        }
        if self.num.is_zero() {
            return Ordering::Less;
        }
        if other.num.is_zero() {
            return Ordering::Greater;
        }
        let sn = *self.num.as_limbs();
        let sd = *self.den.as_limbs();
        let on = *other.num.as_limbs();
        let od = *other.den.as_limbs();
        let [sn0, sn1, sn2, sn3] = sn;
        let [sd0, sd1, sd2, sd3] = sd;
        let [on0, on1, on2, on3] = on;
        let [od0, od1, od2, od3] = od;
        if (sn1 | sn2 | sn3 | sd1 | sd2 | sd3 | on1 | on2 | on3 | od1 | od2 | od3) == 0 {
            let lhs = u128::from(sn0).wrapping_mul(u128::from(od0));
            let rhs = u128::from(on0).wrapping_mul(u128::from(sd0));
            return lhs.cmp(&rhs);
        }
        if (sn2 | sn3 | sd2 | sd3 | on2 | on3 | od2 | od3) == 0 {
            let [l0, l1, l2, l3] = mul_u128_to_u256(sn0, sn1, od0, od1);
            let [r0, r1, r2, r3] = mul_u128_to_u256(on0, on1, sd0, sd1);
            return (l3, l2, l1, l0).cmp(&(r3, r2, r1, r0));
        }

        // Fast bit-length exponent filter before extracting top-63-bit mantissas: resolves any
        // ratio pair differing by >= 2x using 4 `leading_zeros` instructions (zero multiplies).
        let lhs_exp = bit_len_u256(sn).wrapping_add(bit_len_u256(od));
        let rhs_exp = bit_len_u256(on).wrapping_add(bit_len_u256(sd));
        if lhs_exp >= rhs_exp.wrapping_add(2) {
            return Ordering::Greater;
        }
        if rhs_exp >= lhs_exp.wrapping_add(2) {
            return Ordering::Less;
        }

        // Exact zero-overflow top-63-bit interval filter for 3..4-limb ratios: resolves > 1 - 2^-61
        // of distinct ratios with 4 64x64->128 multiplies instead of 32-mul U512 widening_mul.
        let (_, self_num_top) = top63_u256(sn);
        let (_, other_den_top) = top63_u256(od);
        let (_, other_num_top) = top63_u256(on);
        let (_, self_den_top) = top63_u256(sd);
        let mut lhs_lo = u128::from(self_num_top).wrapping_mul(u128::from(other_den_top));
        let mut lhs_hi = u128::from(self_num_top.wrapping_add(1))
            .wrapping_mul(u128::from(other_den_top.wrapping_add(1)));
        let mut rhs_lo = u128::from(other_num_top).wrapping_mul(u128::from(self_den_top));
        let mut rhs_hi = u128::from(other_num_top.wrapping_add(1))
            .wrapping_mul(u128::from(self_den_top.wrapping_add(1)));
        if lhs_exp > rhs_exp {
            lhs_lo = lhs_lo.wrapping_shl(1);
            lhs_hi = lhs_hi.wrapping_shl(1);
        } else if rhs_exp > lhs_exp {
            rhs_lo = rhs_lo.wrapping_shl(1);
            rhs_hi = rhs_hi.wrapping_shl(1);
        }
        if lhs_lo >= rhs_hi {
            return Ordering::Greater;
        }
        if rhs_lo >= lhs_hi {
            return Ordering::Less;
        }

        let lhs = self.num.widening_mul::<256, 4, 512, 8>(other.den);
        let rhs = other.num.widening_mul::<256, 4, 512, 8>(self.den);
        lhs.cmp(&rhs)
    }
}

impl PartialOrd for Ratio {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RatioWire {
    num: U256,
    den: U256,
}

impl Serialize for Ratio {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RatioWire {
            num: self.num,
            den: self.den,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Ratio {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = RatioWire::deserialize(deserializer)?;
        Self::new(wire.num, wire.den).map_err(de::Error::custom)
    }
}

/// Lending account health representation with explicit [`Health::NoDebt`] (never division by zero
/// or fake infinity).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed health-factor representation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Account holds zero debt liabilities.
    NoDebt,
    /// Exact collateral-to-debt health ratio (`>= 1` means healthy).
    Ratio(Ratio),
}

impl Health {
    /// Returns `true` iff this health value is at least `min_bps / 10_000`.
    #[must_use]
    pub fn is_at_least_bps(&self, min_bps: u32) -> bool {
        match self {
            Self::NoDebt => true,
            Self::Ratio(r) => r.cmp_bps(min_bps) != Ordering::Less,
        }
    }

    /// Evaluates whether a `u128` `(collateral, debt)` pair meets `min_bps` via `hpm-kernel`.
    ///
    /// # Errors
    ///
    /// Propagates [`DomainError::Math`] if the kernel guard reports an error.
    pub fn check_u128_ge_bps(
        collateral: u128,
        debt: u128,
        min_bps: u32,
    ) -> Result<bool, DomainError> {
        Ok(health_ratio_ge_bps(collateral, debt, min_bps)?)
    }
}

mod health_wire {
    #![expect(
        clippy::empty_enums,
        reason = "serde Deserialize derive generates an internal uninhabited __Field enum for zero-field struct variant NoDebt {}"
    )]

    use alloy_primitives::U256;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub(super) enum HealthWire {
        NoDebt {},
        Ratio { num: U256, den: U256 },
    }
}

use health_wire::HealthWire;

impl Serialize for Health {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::NoDebt => HealthWire::NoDebt {}.serialize(serializer),
            Self::Ratio(r) => HealthWire::Ratio {
                num: r.num(),
                den: r.den(),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Health {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match HealthWire::deserialize(deserializer)? {
            HealthWire::NoDebt {} => Ok(Self::NoDebt),
            HealthWire::Ratio { num, den } => {
                let ratio = Ratio::new(num, den).map_err(de::Error::custom)?;
                Ok(Self::Ratio(ratio))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Chain;

    fn reference_ratio(num: U256, den: U256) -> Result<(U256, U256), DomainError> {
        if den.is_zero() {
            return Err(DomainError::ZeroDenominator);
        }
        if num.is_zero() {
            return Ok((U256::ZERO, U256::from(1u64)));
        }
        let g = U256::from_limbs(gcd_u256(*num.as_limbs(), *den.as_limbs()));
        let red_num = num.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
        let red_den = den.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
        Ok((red_num, red_den))
    }

    fn reference_cmp(a: Ratio, b: Ratio) -> Ordering {
        let lhs = a.num().widening_mul::<256, 4, 512, 8>(b.den());
        let rhs = b.num().widening_mul::<256, 4, 512, 8>(a.den());
        lhs.cmp(&rhs)
    }

    fn reference_cmp_bps(a: Ratio, bps: u32) -> Ordering {
        let lhs = a
            .num()
            .widening_mul::<256, 4, 512, 8>(U256::from(BPS_DENOMINATOR));
        let rhs = a.den().widening_mul::<256, 4, 512, 8>(U256::from(bps));
        lhs.cmp(&rhs)
    }

    #[test]
    fn ratio_new_cmp_and_cmp_bps_differential_boundaries() {
        let u128_max = U256::from(u128::MAX);
        let u128_plus_one = u128_max.saturating_add(U256::from(1u64));
        let samples: [U256; 15] = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(2u64),
            U256::from(10_000u64),
            U256::from(1u64 << 32),
            U256::from(u64::MAX),
            U256::from(u64::MAX).saturating_sub(U256::from(1u64)),
            U256::from(1u128 << 64),
            U256::from(1u128 << 100),
            u128_max,
            u128_plus_one,
            U256::from_limbs([0, 0, 1, 0]),
            U256::from_limbs([0xFFFF_FFFF_FFFF_FFFE, u64::MAX, u64::MAX, u64::MAX]),
            U256::from_limbs([1, 3, 7, 15]),
            U256::MAX,
        ];

        let mut ratios = Vec::new();
        for &n in &samples {
            for &d in &samples {
                let got = Ratio::new(n, d);
                let expected = reference_ratio(n, d);
                assert_eq!(
                    got.as_ref().map(|r| (r.num(), r.den())),
                    expected.as_ref().map(|&(en, ed)| (en, ed)),
                    "Ratio::new({n}, {d}) mismatch"
                );
                if let Ok(r) = got {
                    ratios.push(r);
                }
            }
        }

        // Large shared GCDs across u64, u128, and U256 ranges.
        for &(base_n, base_d, factor) in &[
            (U256::from(3u64), U256::from(5u64), U256::from(1u64 << 50)),
            (
                U256::from(17u64),
                U256::from(29u64),
                U256::from(1_000_000_000_000_000_000u128),
            ),
            (
                U256::from(13u64),
                U256::from(31u64),
                U256::from_limbs([7, 11, 13, 0]),
            ),
        ] {
            let n = base_n.saturating_mul(factor);
            let d = base_d.saturating_mul(factor);
            let r = Ratio::new(n, d).expect("non-zero factor");
            assert_eq!(
                (r.num(), r.den()),
                (base_n, base_d),
                "shared factor reduction for ({base_n}, {base_d})"
            );
            ratios.push(r);
        }

        let bps_probes: [u32; 8] = [0, 1, 50, 9_999, 10_000, 10_001, 15_000, u32::MAX];
        for &a in &ratios {
            for &bps in &bps_probes {
                assert_eq!(
                    a.cmp_bps(bps),
                    reference_cmp_bps(a, bps),
                    "cmp_bps mismatch for ({}/{}, {bps})",
                    a.num(),
                    a.den()
                );
            }
        }
        // Sample pairwise Ord differential across representative subset.
        for &a in ratios.iter().step_by(3) {
            for &b in ratios.iter().step_by(3) {
                assert_eq!(
                    a.cmp(&b),
                    reference_cmp(a, b),
                    "Ord::cmp mismatch for ({}/{}) vs ({}/{})",
                    a.num(),
                    a.den(),
                    b.num(),
                    b.den()
                );
            }
        }
    }

    #[test]
    fn signed_base_value_to_raw_signed_string_differential() {
        let denom = AssetId::native(Chain::Base);
        let ten_19 = U256::from(10_000_000_000_000_000_000u64);
        let u128_max = U256::from(u128::MAX);
        let magnitudes = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(9u64),
            U256::from(10u64),
            U256::from(99u64),
            U256::from(100u64),
            U256::from(999_999_999u64),
            ten_19.saturating_sub(U256::from(1u64)),
            ten_19,
            ten_19.saturating_add(U256::from(1u64)),
            U256::from(u64::MAX),
            U256::from(u64::MAX).saturating_add(U256::from(1u64)),
            u128_max.saturating_sub(U256::from(1u64)),
            u128_max,
            u128_max.saturating_add(U256::from(1u64)),
            U256::MAX,
        ];
        for mag in magnitudes {
            for sign in [Sign::Positive, Sign::Negative] {
                let direct = SignedBaseValue {
                    denom,
                    sign,
                    magnitude: mag,
                };
                let expected = match sign {
                    Sign::Positive => mag.to_string(),
                    Sign::Negative => format!("-{mag}"),
                };
                assert_eq!(
                    direct.to_raw_signed_string(),
                    expected,
                    "direct SignedBaseValue({sign:?}, {mag}) formatting mismatch"
                );
                let normalized = SignedBaseValue::new(denom, sign, mag);
                let expected_norm = match normalized.sign {
                    Sign::Positive => mag.to_string(),
                    Sign::Negative => format!("-{mag}"),
                };
                assert_eq!(
                    normalized.to_raw_signed_string(),
                    expected_norm,
                    "normalized SignedBaseValue({sign:?}, {mag}) formatting mismatch"
                );
            }
        }
    }

    #[test]
    fn signed_base_value_to_raw_signed_string_pow10_and_prng() {
        let denom = AssetId::native(Chain::Base);
        let ten = U256::from(10u64);
        let mut pow10 = U256::from(1u64);
        for _ in 0..=77 {
            for delta in [0u64, 1, 2] {
                if let Some(m) = pow10.checked_sub(U256::from(delta)) {
                    let s = SignedBaseValue::new(denom, Sign::Negative, m);
                    let expected = if m.is_zero() {
                        String::from("0")
                    } else {
                        format!("-{m}")
                    };
                    assert_eq!(s.to_raw_signed_string(), expected, "pow10 sub mismatch");
                }
                if let Some(m) = pow10.checked_add(U256::from(delta)) {
                    let s = SignedBaseValue::new(denom, Sign::Positive, m);
                    assert_eq!(
                        s.to_raw_signed_string(),
                        m.to_string(),
                        "pow10 add mismatch"
                    );
                }
            }
            pow10 = pow10.saturating_mul(ten);
        }
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            state ^ (state >> 30)
        };
        for limbs_count in 1..=4 {
            for _ in 0..512 {
                let l0 = next_u64();
                let l1 = if limbs_count >= 2 { next_u64() } else { 0 };
                let l2 = if limbs_count >= 3 { next_u64() } else { 0 };
                let l3 = if limbs_count >= 4 { next_u64() } else { 0 };
                let mag = U256::from_limbs([l0, l1, l2, l3]);
                let sign = if (l0 & 1) == 0 {
                    Sign::Positive
                } else {
                    Sign::Negative
                };
                let v = SignedBaseValue::new(denom, sign, mag);
                let expected = match v.sign {
                    Sign::Positive => mag.to_string(),
                    Sign::Negative => format!("-{mag}"),
                };
                assert_eq!(
                    v.to_raw_signed_string(),
                    expected,
                    "prng SignedBaseValue formatting mismatch for {mag}"
                );
            }
        }
    }

    #[test]
    fn quantity_apply_bps_prng_parity() {
        let asset = AssetId::native(Chain::Base);
        let mut state: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u64 = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state ^ (state >> 29)
        };
        let edge_bps = [0u32, 1, 5, 30, 500, 9_999, 10_000];
        for i in 0..1_024usize {
            let mag = match i % 5 {
                0 => U256::from(next_u64()),
                1 => U256::from_limbs([next_u64(), next_u64(), 0, 0]),
                2 => U256::from_limbs([next_u64(), next_u64(), next_u64(), 0]),
                3 => U256::from_limbs([next_u64(), next_u64(), next_u64(), next_u64()]),
                _ => U256::MAX.saturating_sub(U256::from(u64::try_from(i).unwrap_or(0))),
            };
            let bps_raw = if i < edge_bps.len() {
                edge_bps.get(i).copied().unwrap_or(0)
            } else {
                u32::try_from(next_u64() % 10_001).unwrap_or(0)
            };
            let bps = Bps::new(bps_raw).expect("valid bps");
            let qty = Quantity::new(asset, mag);
            for rounding in [Rounding::Down, Rounding::Up] {
                let got = qty.apply_bps(bps, rounding).expect("apply_bps ok");
                let expected = qty
                    .mul_div(U256::from(bps_raw), U256::from(BPS_DENOMINATOR), rounding)
                    .expect("mul_div ok");
                assert_eq!(
                    got, expected,
                    "apply_bps mismatch for ({mag}, {bps_raw}, {rounding:?})"
                );
            }
        }
    }

    fn assert_ratio_new_parity(num: U256, den: U256) -> Ratio {
        let ratio = Ratio::new(num, den).expect("ratio");
        let gcd = U256::from_limbs(gcd_u256(*num.as_limbs(), *den.as_limbs()));
        let (exp_num, exp_den) = if num.is_zero() {
            (U256::ZERO, U256::from(1u64))
        } else {
            (
                num.checked_div(gcd).expect("div"),
                den.checked_div(gcd).expect("div"),
            )
        };
        assert_eq!(
            (ratio.num(), ratio.den()),
            (exp_num, exp_den),
            "Ratio::new mismatch for ({num}, {den})"
        );
        ratio
    }

    fn edge_parity_ratios() -> Vec<Ratio> {
        let mut fib_a = 1u128;
        let mut fib_b = 1u128;
        while let Some(next) = fib_a.checked_add(fib_b) {
            fib_a = fib_b;
            fib_b = next;
        }
        let edge_pairs = [
            (U256::ZERO, U256::from(1u64)),
            (U256::ZERO, U256::MAX),
            (U256::from(1u64), U256::from(1u64)),
            (U256::MAX, U256::MAX),
            (U256::from(fib_a), U256::from(fib_b)),
            (
                U256::from(fib_a).wrapping_shl(1),
                U256::from(fib_b).wrapping_shl(1),
            ),
            (
                U256::from(1u64).wrapping_shl(127),
                U256::from(3u64).wrapping_shl(125),
            ),
            (
                U256::from(1u64).wrapping_shl(255),
                U256::from(1u64).wrapping_shl(200),
            ),
            (
                U256::from_limbs([1, 0, 1 << 63, 0]),
                U256::from_limbs([2, 0, 1 << 63, 0]),
            ),
            (
                U256::from_limbs([u64::MAX, u64::MAX, 0, 0]),
                U256::from_limbs([u64::MAX.saturating_sub(1), u64::MAX, 0, 0]),
            ),
            (
                U256::from_limbs([0, 0, 0, 1 << 63]),
                U256::from_limbs([1, 0, 0, 1 << 63]),
            ),
            (U256::MAX, U256::MAX.saturating_sub(U256::from(1u64))),
        ];
        edge_pairs
            .into_iter()
            .map(|(num, den)| assert_ratio_new_parity(num, den))
            .collect()
    }

    fn sample_parity_ratios() -> Vec<Ratio> {
        let mut ratios = edge_parity_ratios();
        ratios.reserve(2048);
        let mut rng_state: u64 = 0x243f_6a88_85a3_08d3;
        let mut next = || -> u64 {
            rng_state = rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = rng_state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        for idx in 0..2048usize {
            let (num, den) = match idx % 6 {
                0 => (U256::from(next() | 1), U256::from(next() | 1)),
                1 => {
                    let factor = U256::from((next() % 1_000_000) | 1);
                    let lhs = U256::from_limbs([next(), next() >> 16, 0, 0]);
                    let rhs = U256::from_limbs([next(), next() >> 16, 0, 0]).max(U256::from(1u64));
                    (lhs.wrapping_mul(factor), rhs.wrapping_mul(factor))
                }
                2 => (
                    U256::from_limbs([next(), next(), 0, 0]),
                    U256::from(1_000_000_000_000_000_000u64),
                ),
                3 => {
                    let shift = usize::try_from((next() % 160).saturating_add(1)).expect("shift");
                    (
                        U256::from(next() | 1).wrapping_shl(shift),
                        U256::from(next() | 1).wrapping_shl(shift),
                    )
                }
                4 => {
                    let hi = next() | (1u64 << 63);
                    let mid = next();
                    (
                        U256::from_limbs([next(), mid, hi, 0]),
                        U256::from_limbs([next(), mid, hi, 0]).max(U256::from(1u64)),
                    )
                }
                _ => {
                    let factor = U256::from_limbs([(next() | 1) & 0xFFFF, 0, 0, 0]);
                    let lhs = U256::from_limbs([next(), next(), next(), next() >> 20]);
                    let rhs = U256::from_limbs([next(), next(), next(), next() >> 20])
                        .max(U256::from(1u64));
                    (lhs.wrapping_mul(factor), rhs.wrapping_mul(factor))
                }
            };
            ratios.push(assert_ratio_new_parity(num, den));
        }
        ratios
    }

    #[test]
    fn ratio_new_and_cmp_exhaustive_parity_across_64_128_256_bits() {
        let ratios = sample_parity_ratios();
        for (idx, &lhs) in ratios.iter().enumerate() {
            for stride in [1usize, 2, 7, 13, 64] {
                let target = idx
                    .saturating_add(stride)
                    .checked_rem(ratios.len())
                    .expect("non-empty");
                let rhs = ratios.get(target).copied().expect("ratio in bounds");
                let exp_ab = lhs
                    .num()
                    .widening_mul::<256, 4, 512, 8>(rhs.den())
                    .cmp(&rhs.num().widening_mul::<256, 4, 512, 8>(lhs.den()));
                assert_eq!(lhs.cmp(&rhs), exp_ab, "cmp mismatch idx={idx} s={stride}");
                assert_eq!(rhs.cmp(&lhs), exp_ab.reverse(), "rev cmp mismatch");
            }
            if lhs.num() > U256::from(2u64) {
                let near = Ratio::new(lhs.num().saturating_sub(U256::from(1u64)), lhs.den())
                    .expect("near");
                let exp = lhs
                    .num()
                    .widening_mul::<256, 4, 512, 8>(near.den())
                    .cmp(&near.num().widening_mul::<256, 4, 512, 8>(lhs.den()));
                assert_eq!(lhs.cmp(&near), exp, "near cmp mismatch");
                assert_eq!(near.cmp(&lhs), exp.reverse(), "near rev cmp mismatch");
            }
        }
    }
}

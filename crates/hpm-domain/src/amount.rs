//! Typed economic units (`Quantity<AssetId>`, `Shares`, `Debt`, `BaseValue`), normalized
//! `Ratio`, and `Health` without implicit zero fallbacks or unchecked operator overloading.
//!
//! First-principles algebraic and deserialization invariants:
//! - `Ratio` normalizes `(num, den)` by `gcd_u256` on construction so `Eq`, `Hash`, and `Ord`
//!   agree mathematically (`1/2 == 2/4`, identical hash, `Ordering::Equal`).
//! - `Ratio` and `Health` deserialize strictly through `#[serde(deny_unknown_fields)]` wire
//!   structs rejecting `den == 0`.

use core::cmp::Ordering;
use core::fmt::{self, Write as _};

use alloy_primitives::U256;
use hpm_kernel::{BPS_DENOMINATOR, Rounding, checked_mul_div_u256, gcd_u256, health_ratio_ge_bps};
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
        self.mul_div(U256::from(bps.raw()), U256::from(BPS_DENOMINATOR), rounding)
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

/// Two-digit ASCII decimal lookup table (`"00"`, `"01"`, ..., `"99"`).
const DEC_DIGITS_LUT: [u8; 200] = *b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn write_u64_digits_backwards(mut val: u64, buf: &mut [u8; 40], mut pos: usize) -> usize {
    while val >= 100 {
        let rem = usize::try_from(val.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(100).unwrap_or(0);
        let lut_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if val >= 10 {
        let lut_idx = usize::try_from(val).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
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
fn write_u64_fixed_19_backwards(mut val: u64, buf: &mut [u8; 40], mut pos: usize) -> usize {
    for _ in 0..9 {
        let rem = usize::try_from(val.checked_rem(100).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(100).unwrap_or(0);
        let lut_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    let d = u8::try_from(val).unwrap_or(0);
    pos = pos.saturating_sub(1);
    if let Some(slot) = buf.get_mut(pos) {
        *slot = b'0'.saturating_add(d);
    }
    pos
}

/// Formats a `u128` magnitude with explicit [`Sign`] into a single allocated `String` via a
/// 40-byte stack buffer (max 39 decimal digits + optional `'-'`).
#[inline]
fn format_signed_u128_stack(sign: Sign, mut val: u128) -> String {
    const CHUNK_U128: u128 = 10_000_000_000_000_000_000; // 10^19
    let mut buf = [0u8; 40];
    let mut pos: usize = 40;
    while val >= CHUNK_U128 {
        let chunk = u64::try_from(val.checked_rem(CHUNK_U128).unwrap_or(0)).unwrap_or(0);
        val = val.checked_div(CHUNK_U128).unwrap_or(0);
        pos = write_u64_fixed_19_backwards(chunk, &mut buf, pos);
    }
    let lo = u64::try_from(val).unwrap_or(0);
    pos = write_u64_digits_backwards(lo, &mut buf, pos);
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

/// Branchless Stein binary GCD for `u64` inputs.
#[inline]
const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    if a == 0 {
        return b;
    }
    if b == 0 {
        return a;
    }
    let shift = (a | b).trailing_zeros();
    a = a.wrapping_shr(a.trailing_zeros());
    b = b.wrapping_shr(b.trailing_zeros());
    while a != b {
        let diff = a.abs_diff(b);
        a = if a < b { a } else { b };
        b = diff.wrapping_shr(diff.trailing_zeros());
    }
    a.wrapping_shl(shift)
}

/// Branchless Stein binary GCD for `u128` inputs, dropping into native `u64` as soon as the top
/// 64 bits of both operands clear.
#[inline]
fn gcd_u128_fast(mut a: u128, mut b: u128) -> u128 {
    if a == 0 {
        return b;
    }
    if b == 0 {
        return a;
    }
    let shift = (a | b).trailing_zeros();
    a = a.wrapping_shr(a.trailing_zeros());
    b = b.wrapping_shr(b.trailing_zeros());
    while a != b {
        if ((a | b) >> 64) == 0 {
            let [a0, a1, a2, a3, a4, a5, a6, a7, ..] = a.to_le_bytes();
            let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = b.to_le_bytes();
            let a64 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
            let b64 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
            let g64 = gcd_u64(a64, b64);
            return u128::from(g64).wrapping_shl(shift);
        }
        let diff = a.abs_diff(b);
        a = if a < b { a } else { b };
        b = diff.wrapping_shr(diff.trailing_zeros());
    }
    a.wrapping_shl(shift)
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
        if let [lo, hi, 0, 0] = *self.magnitude.as_limbs() {
            let val = u128::from(lo) | u128::from(hi).wrapping_shl(64);
            return format_signed_u128_stack(self.sign, val);
        }
        match self.sign {
            Sign::Positive => self.magnitude.to_string(),
            Sign::Negative => {
                let mut out = String::with_capacity(79);
                out.push('-');
                let _ = write!(out, "{}", self.magnitude);
                out
            }
        }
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
        let n = *num.as_limbs();
        let d = *den.as_limbs();
        let [n0, n1, n2, n3] = n;
        let [d0, d1, d2, d3] = d;
        if (n0 == 1 && (n1 | n2 | n3) == 0) || (d0 == 1 && (d1 | d2 | d3) == 0) {
            return Ok(Self { num, den });
        }
        if (n1 | n2 | n3 | d1 | d2 | d3) == 0 {
            let g = gcd_u64(n0, d0);
            if g == 1 {
                return Ok(Self { num, den });
            }
            let red_num = n0.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
            let red_den = d0.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
            return Ok(Self {
                num: U256::from(red_num),
                den: U256::from(red_den),
            });
        }
        if (n2 | n3 | d2 | d3) == 0 {
            let n128 = u128::from(n0) | u128::from(n1).wrapping_shl(64);
            let d128 = u128::from(d0) | u128::from(d1).wrapping_shl(64);
            let g = gcd_u128_fast(n128, d128);
            if g == 1 {
                return Ok(Self { num, den });
            }
            let red_num = n128.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
            let red_den = d128.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
            return Ok(Self {
                num: U256::from(red_num),
                den: U256::from(red_den),
            });
        }
        let g_limbs = gcd_u256(n, d);
        if g_limbs == [1, 0, 0, 0] {
            return Ok(Self { num, den });
        }
        let g = U256::from_limbs(g_limbs);
        let red_num = num.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
        let red_den = den.checked_div(g).ok_or(DomainError::ZeroDenominator)?;
        Ok(Self {
            num: red_num,
            den: red_den,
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
        let [sn0, sn1, sn2, sn3] = *self.num.as_limbs();
        let [sd0, sd1, sd2, sd3] = *self.den.as_limbs();
        let [on0, on1, on2, on3] = *other.num.as_limbs();
        let [od0, od1, od2, od3] = *other.den.as_limbs();
        if (sn1 | sn2 | sn3 | sd1 | sd2 | sd3 | on1 | on2 | on3 | od1 | od2 | od3) == 0 {
            let lhs = u128::from(sn0).wrapping_mul(u128::from(od0));
            let rhs = u128::from(on0).wrapping_mul(u128::from(sd0));
            return lhs.cmp(&rhs);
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
}

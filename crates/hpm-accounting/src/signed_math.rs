//! Exact checked signed 256-bit base-currency arithmetic (zero floats, zero unchecked operators).

use core::cmp::Ordering;

use alloy_primitives::U256;
use hpm_domain::{AssetId, Sign, SignedBaseAmountDto, SignedBaseValue};
use hpm_kernel::{KernelMathError, Rounding, checked_mul_div_u256};

use crate::error::AccountingError;

/// Exact signed 256-bit integer with canonical zero sign (`Sign::Positive` when `magnitude == 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignedU256 {
    sign: Sign,
    magnitude: U256,
}

impl SignedU256 {
    /// Zero (`+0`).
    pub const ZERO: Self = Self {
        sign: Sign::Positive,
        magnitude: U256::ZERO,
    };

    /// Constructs a canonical [`SignedU256`], normalizing `-0` to `+0`.
    #[must_use]
    pub fn new(sign: Sign, magnitude: U256) -> Self {
        let canonical_sign = if magnitude.is_zero() {
            Sign::Positive
        } else {
            sign
        };
        Self {
            sign: canonical_sign,
            magnitude,
        }
    }

    /// Constructs a non-negative [`SignedU256`] from an unsigned `U256`.
    #[must_use]
    pub const fn positive(magnitude: U256) -> Self {
        Self {
            sign: Sign::Positive,
            magnitude,
        }
    }

    /// Constructs a non-positive [`SignedU256`] from an unsigned magnitude.
    #[must_use]
    pub fn negative(magnitude: U256) -> Self {
        Self::new(Sign::Negative, magnitude)
    }

    /// Exact difference `post - pre` over unsigned `U256` values.
    #[must_use]
    pub fn from_diff(post: U256, pre: U256) -> Self {
        if post >= pre {
            Self::positive(post.saturating_sub(pre))
        } else {
            Self::negative(pre.saturating_sub(post))
        }
    }

    /// Returns the canonical [`Sign`].
    #[must_use]
    pub const fn sign(self) -> Sign {
        self.sign
    }

    /// Returns the unsigned 256-bit magnitude.
    #[must_use]
    pub const fn magnitude(self) -> U256 {
        self.magnitude
    }

    /// Returns `true` iff magnitude is zero.
    #[must_use]
    pub fn is_zero(self) -> bool {
        self.magnitude.is_zero()
    }

    /// Returns `true` iff strictly negative.
    #[must_use]
    pub fn is_negative(self) -> bool {
        self.sign == Sign::Negative && !self.magnitude.is_zero()
    }

    /// Negates this value (`-0` stays `+0`).
    #[must_use]
    pub fn negate(self) -> Self {
        if self.magnitude.is_zero() {
            Self::ZERO
        } else {
            let flipped = match self.sign {
                Sign::Positive => Sign::Negative,
                Sign::Negative => Sign::Positive,
            };
            Self {
                sign: flipped,
                magnitude: self.magnitude,
            }
        }
    }

    /// Checked signed addition.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] (`KernelMathError::Overflow`) if same-sign magnitudes
    /// overflow `U256`.
    pub fn checked_add(self, rhs: Self) -> Result<Self, AccountingError> {
        if self.sign == rhs.sign {
            let sum = self
                .magnitude
                .checked_add(rhs.magnitude)
                .ok_or(KernelMathError::Overflow)?;
            Ok(Self::new(self.sign, sum))
        } else if self.magnitude >= rhs.magnitude {
            let diff = self
                .magnitude
                .checked_sub(rhs.magnitude)
                .ok_or(KernelMathError::Underflow)?;
            Ok(Self::new(self.sign, diff))
        } else {
            let diff = rhs
                .magnitude
                .checked_sub(self.magnitude)
                .ok_or(KernelMathError::Underflow)?;
            Ok(Self::new(rhs.sign, diff))
        }
    }

    /// Checked signed subtraction (`self - rhs`).
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::Math`] on 256-bit overflow.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, AccountingError> {
        self.checked_add(rhs.negate())
    }

    /// Converts to a domain [`SignedBaseValue`] denominated in `denom`.
    #[must_use]
    pub fn into_signed_base_value(self, denom: AssetId) -> SignedBaseValue {
        SignedBaseValue::new(denom, self.sign, self.magnitude)
    }

    /// Formats the exact signed base-10 integer string (e.g. `"-125000"` or `"420000"`).
    #[must_use]
    pub fn to_raw_signed_string(self) -> String {
        if self.magnitude.is_zero() {
            return String::from("0");
        }
        let mut buf = [0u8; 78];
        let start = format_u256_digits_stack(self.magnitude, &mut buf);
        let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
        let neg = self.is_negative();
        let mut out = String::with_capacity(digits.len().saturating_add(usize::from(neg)));
        if neg {
            out.push('-');
        }
        out.push_str(digits);
        out
    }

    /// Converts to canonical [`SignedBaseAmountDto`] with exact integer decimal formatting (zero
    /// floating-point rounding).
    #[must_use]
    pub fn to_dto(self, denom: AssetId, decimals: u8, symbol: &str) -> SignedBaseAmountDto {
        if self.magnitude.is_zero() {
            let display = if symbol.is_empty() {
                String::from("0")
            } else {
                let mut out = String::with_capacity(2usize.saturating_add(symbol.len()));
                out.push_str("0 ");
                out.push_str(symbol);
                out
            };
            return SignedBaseAmountDto {
                denom,
                raw_signed: String::from("0"),
                display,
            };
        }
        self.to_dto_nonzero(denom, decimals, symbol)
    }

    /// Converts to canonical [`SignedBaseAmountDto`] reusing a pre-formatted `zero_display` string
    /// (`"0"` or `"0 <symbol>"`) to avoid repeated zero string construction in tight loops.
    #[must_use]
    pub(crate) fn to_dto_with_zero_display(
        self,
        denom: AssetId,
        decimals: u8,
        symbol: &str,
        zero_display: &str,
    ) -> SignedBaseAmountDto {
        if self.magnitude.is_zero() {
            return SignedBaseAmountDto {
                denom,
                raw_signed: String::from("0"),
                display: String::from(zero_display),
            };
        }
        self.to_dto_nonzero(denom, decimals, symbol)
    }

    fn to_dto_nonzero(self, denom: AssetId, decimals: u8, symbol: &str) -> SignedBaseAmountDto {
        let mut buf = [0u8; 78];
        let start = format_u256_digits_stack(self.magnitude, &mut buf);
        let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
        let neg = self.is_negative();

        let mut raw_signed = String::with_capacity(digits.len().saturating_add(usize::from(neg)));
        if neg {
            raw_signed.push('-');
        }
        raw_signed.push_str(digits);

        let parts = DecimalParts::from_digits(digits, decimals);
        let sym_extra = if symbol.is_empty() {
            0
        } else {
            1usize.saturating_add(symbol.len())
        };
        let display_cap = usize::from(neg)
            .saturating_add(parts.formatted_len())
            .saturating_add(sym_extra);
        let mut display = String::with_capacity(display_cap);
        if neg {
            display.push('-');
        }
        parts.write_into(&mut display);
        if !symbol.is_empty() {
            display.push(' ');
            display.push_str(symbol);
        }

        SignedBaseAmountDto {
            denom,
            raw_signed,
            display,
        }
    }

    /// Converts to `i128` when within signed 128-bit range.
    #[must_use]
    pub fn to_i128(self) -> Option<i128> {
        let mag_u128 = u128::try_from(self.magnitude).ok()?;
        match self.sign {
            Sign::Positive => i128::try_from(mag_u128).ok(),
            Sign::Negative => {
                if mag_u128 == i128::MIN.unsigned_abs() {
                    Some(i128::MIN)
                } else {
                    let pos = i128::try_from(mag_u128).ok()?;
                    pos.checked_neg()
                }
            }
        }
    }

    /// Constructs from a signed `i128`.
    #[must_use]
    pub fn from_i128(v: i128) -> Self {
        if v >= 0 {
            Self::positive(U256::from(v.unsigned_abs()))
        } else {
            Self::negative(U256::from(v.unsigned_abs()))
        }
    }
}

impl Default for SignedU256 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Ord for SignedU256 {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.sign, other.sign) {
            (Sign::Positive, Sign::Negative) => Ordering::Greater,
            (Sign::Negative, Sign::Positive) => Ordering::Less,
            (Sign::Positive, Sign::Positive) => self.magnitude.cmp(&other.magnitude),
            (Sign::Negative, Sign::Negative) => other.magnitude.cmp(&self.magnitude),
        }
    }
}

impl PartialOrd for SignedU256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Checked `U256` `mul_div` delegating directly to `hpm-kernel::checked_mul_div_u256`.
///
/// # Errors
///
/// Returns [`AccountingError::Math`] on division by zero or 256-bit overflow.
pub fn checked_mul_div_u256_val(
    a: U256,
    b: U256,
    d: U256,
    rounding: Rounding,
) -> Result<U256, AccountingError> {
    let limbs = checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *d.as_limbs(), rounding)?;
    Ok(U256::from_limbs(limbs))
}

/// Two-digit ASCII decimal lookup table (`"00"`, `"01"`, ..., `"99"`).
const DEC_DIGITS_LUT: [u8; 200] = *b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
fn write_u64_digits_backwards(mut val: u64, buf: &mut [u8; 78], mut pos: usize) -> usize {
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
fn write_u64_fixed_19_backwards(mut val: u64, buf: &mut [u8; 78], mut pos: usize) -> usize {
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

/// Formats `magnitude` into the tail of `buf` as canonical ASCII base-10 digits, returning the
/// starting byte offset (`0..78`) so `buf[start..]` holds the exact digits with zero heap
/// allocations.
#[inline]
fn format_u256_digits_stack(magnitude: U256, buf: &mut [u8; 78]) -> usize {
    const CHUNK_DIVISOR: u64 = 10_000_000_000_000_000_000; // 10^19
    const CHUNK_U128: u128 = 10_000_000_000_000_000_000;
    const CHUNK_U256: U256 = U256::from_limbs([CHUNK_DIVISOR, 0, 0, 0]);

    if let [lo, 0, 0, 0] = *magnitude.as_limbs() {
        return write_u64_digits_backwards(lo, buf, 78);
    }

    let mut pos: usize = 78;
    let mut rem = magnitude;
    while !matches!(*rem.as_limbs(), [_, _, 0, 0]) {
        let (q, r) = rem.div_rem(CHUNK_U256);
        let [chunk, _, _, _] = *r.as_limbs();
        rem = q;
        pos = write_u64_fixed_19_backwards(chunk, buf, pos);
    }
    let [lo, hi, _, _] = *rem.as_limbs();
    let mut v128 = u128::from(lo) | u128::from(hi).wrapping_shl(64);
    while v128 >= CHUNK_U128 {
        let chunk = u64::try_from(v128.checked_rem(CHUNK_U128).unwrap_or(0)).unwrap_or(0);
        v128 = v128.checked_div(CHUNK_U128).unwrap_or(0);
        pos = write_u64_fixed_19_backwards(chunk, buf, pos);
    }
    let last_lo = u64::try_from(v128).unwrap_or(0);
    write_u64_digits_backwards(last_lo, buf, pos)
}

#[inline]
fn push_zeros(out: &mut String, mut count: usize) {
    const ZEROS: &str = "00000000000000000000000000000000";
    while count > 0 {
        let step = count.min(ZEROS.len());
        if let Some(chunk) = ZEROS.get(..step) {
            out.push_str(chunk);
        }
        count = count.saturating_sub(step);
    }
}

#[derive(Clone, Copy)]
enum DecimalParts<'a> {
    Whole(&'a str),
    SubUnit { pad_zeros: usize, frac: &'a str },
    WholeAndFrac { whole: &'a str, frac: &'a str },
}

impl<'a> DecimalParts<'a> {
    #[inline]
    fn from_digits(digits: &'a str, decimals: u8) -> Self {
        let dec = usize::from(decimals);
        if dec == 0 {
            return Self::Whole(digits);
        }
        if digits.len() <= dec {
            let trimmed = digits.trim_end_matches('0');
            if trimmed.is_empty() {
                Self::Whole("0")
            } else {
                Self::SubUnit {
                    pad_zeros: dec.saturating_sub(digits.len()),
                    frac: trimmed,
                }
            }
        } else {
            let split_idx = digits.len().saturating_sub(dec);
            let whole = digits.get(..split_idx).unwrap_or("0");
            let frac = digits.get(split_idx..).unwrap_or("").trim_end_matches('0');
            if frac.is_empty() {
                Self::Whole(whole)
            } else {
                Self::WholeAndFrac { whole, frac }
            }
        }
    }

    #[inline]
    const fn formatted_len(self) -> usize {
        match self {
            Self::Whole(w) => w.len(),
            Self::SubUnit { pad_zeros, frac } => {
                2usize.saturating_add(pad_zeros).saturating_add(frac.len())
            }
            Self::WholeAndFrac { whole, frac } => {
                whole.len().saturating_add(1).saturating_add(frac.len())
            }
        }
    }

    #[inline]
    fn write_into(self, out: &mut String) {
        match self {
            Self::Whole(w) => out.push_str(w),
            Self::SubUnit { pad_zeros, frac } => {
                out.push_str("0.");
                push_zeros(out, pad_zeros);
                out.push_str(frac);
            }
            Self::WholeAndFrac { whole, frac } => {
                out.push_str(whole);
                out.push('.');
                out.push_str(frac);
            }
        }
    }
}

/// Formats an unsigned `U256` into a single exact-capacity base-10 `String`.
#[inline]
pub(crate) fn format_u256_raw(magnitude: U256) -> String {
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(magnitude, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    let mut out = String::with_capacity(digits.len());
    out.push_str(digits);
    out
}

/// Appends the exact base-10 ASCII digits of `magnitude` directly into `out` without intermediate
/// allocations.
#[inline]
pub(crate) fn write_u256_into(out: &mut String, magnitude: U256) {
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(magnitude, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    out.push_str(digits);
}

/// Appends the exact signed base-10 integer string of `value` directly into `out` without
/// intermediate allocations.
#[inline]
pub(crate) fn write_signed_u256_raw_into(out: &mut String, value: SignedU256) {
    if value.is_negative() {
        out.push('-');
    }
    write_u256_into(out, value.magnitude());
}

/// Appends an exact [`SignedU256`] formatted with `decimals` fractional places directly into
/// `out` without intermediate heap allocations.
pub fn write_signed_decimal_into(out: &mut String, value: SignedU256, decimals: u8, symbol: &str) {
    if value.is_negative() {
        out.push('-');
    }
    write_unsigned_decimal_into(out, value.magnitude(), decimals);
    if !symbol.is_empty() {
        out.push(' ');
        out.push_str(symbol);
    }
}

/// Appends an exact unsigned `U256` formatted with `decimals` fractional places directly into
/// `out` without intermediate heap allocations.
pub fn write_unsigned_decimal_into(out: &mut String, magnitude: U256, decimals: u8) {
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(magnitude, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    DecimalParts::from_digits(digits, decimals).write_into(out);
}

/// Formats an exact [`SignedU256`] using `decimals` fractional places without any floating-point
/// conversion, allocating a single exact-capacity `String`.
#[must_use]
pub fn format_signed_decimal(value: SignedU256, decimals: u8, symbol: &str) -> String {
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(value.magnitude(), &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    let neg = value.is_negative();
    let parts = DecimalParts::from_digits(digits, decimals);
    let sym_extra = if symbol.is_empty() {
        0
    } else {
        1usize.saturating_add(symbol.len())
    };
    let cap = usize::from(neg)
        .saturating_add(parts.formatted_len())
        .saturating_add(sym_extra);
    let mut out = String::with_capacity(cap);
    if neg {
        out.push('-');
    }
    parts.write_into(&mut out);
    if !symbol.is_empty() {
        out.push(' ');
        out.push_str(symbol);
    }
    out
}

/// Formats an exact unsigned `U256` with `decimals` decimal places using stack digit extraction,
/// allocating a single exact-capacity `String`.
#[must_use]
pub fn format_unsigned_decimal(magnitude: U256, decimals: u8) -> String {
    let mut buf = [0u8; 78];
    let start = format_u256_digits_stack(magnitude, &mut buf);
    let digits = core::str::from_utf8(buf.get(start..).unwrap_or(b"0")).unwrap_or("0");
    let parts = DecimalParts::from_digits(digits, decimals);
    let mut out = String::with_capacity(parts.formatted_len());
    parts.write_into(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use hpm_domain::Chain;

    use super::*;

    fn reference_format_unsigned_decimal(magnitude: U256, decimals: u8) -> String {
        let digits = magnitude.to_string();
        let dec = usize::from(decimals);
        if dec == 0 {
            return digits;
        }
        if digits.len() <= dec {
            let pad = dec.saturating_sub(digits.len());
            let zeros = "0".repeat(pad);
            let frac = format!("{zeros}{digits}");
            let trimmed = frac.trim_end_matches('0');
            if trimmed.is_empty() {
                "0".to_owned()
            } else {
                format!("0.{trimmed}")
            }
        } else {
            let split_idx = digits.len().saturating_sub(dec);
            let whole = digits.get(0..split_idx).unwrap_or("0");
            let frac = digits.get(split_idx..).unwrap_or("");
            let trimmed = frac.trim_end_matches('0');
            if trimmed.is_empty() {
                whole.to_owned()
            } else {
                format!("{whole}.{trimmed}")
            }
        }
    }

    #[test]
    fn stack_decimal_formatter_matches_reference_across_full_u256_range() {
        let magnitudes = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(9u64),
            U256::from(10u64),
            U256::from(99u64),
            U256::from(100u64),
            U256::from(1_000_000u64),
            U256::from(1_250_000u64),
            U256::from(9_999_999_999_999_999_999u64),
            U256::from(10_000_000_000_000_000_000u64),
            U256::from(10_000_000_000_000_000_001u64),
            U256::from(u64::MAX),
            U256::from_limbs([0, 1, 0, 0]),
            U256::from(u128::MAX),
            U256::from_limbs([0, 0, 1, 0]),
            U256::from_limbs([123_456_789, 987_654_321, 555_555_555, 111_111_111]),
            U256::MAX,
        ];
        let decimals_list = [0u8, 1, 2, 6, 8, 18, 19, 38, 77, 78, 79, 255];
        let denom = AssetId::native(Chain::Base);

        for mag in magnitudes {
            assert_eq!(
                format_u256_raw(mag),
                mag.to_string(),
                "raw U256 decimal parity for {mag}"
            );
            for dec in decimals_list {
                let expected_u = reference_format_unsigned_decimal(mag, dec);
                let actual_u = format_unsigned_decimal(mag, dec);
                assert_eq!(
                    actual_u, expected_u,
                    "format_unsigned_decimal parity for mag={mag}, dec={dec}"
                );
                assert_eq!(
                    actual_u.capacity(),
                    actual_u.len(),
                    "format_unsigned_decimal must allocate exact capacity"
                );

                let mut streamed_u = String::new();
                write_unsigned_decimal_into(&mut streamed_u, mag, dec);
                assert_eq!(
                    streamed_u, expected_u,
                    "write_unsigned_decimal_into parity for mag={mag}, dec={dec}"
                );

                for (val, expected_prefix) in [
                    (SignedU256::positive(mag), ""),
                    (
                        SignedU256::negative(mag),
                        if mag.is_zero() { "" } else { "-" },
                    ),
                ] {
                    for sym in ["", "USDC", "WETH"] {
                        let expected_s = if sym.is_empty() {
                            format!("{expected_prefix}{expected_u}")
                        } else {
                            format!("{expected_prefix}{expected_u} {sym}")
                        };
                        let actual_s = format_signed_decimal(val, dec, sym);
                        assert_eq!(
                            actual_s, expected_s,
                            "format_signed_decimal parity for val={val:?}, dec={dec}, sym={sym}"
                        );
                        assert_eq!(
                            actual_s.capacity(),
                            actual_s.len(),
                            "format_signed_decimal must allocate exact capacity"
                        );

                        let mut streamed_s = String::new();
                        write_signed_decimal_into(&mut streamed_s, val, dec, sym);
                        assert_eq!(
                            streamed_s, expected_s,
                            "write_signed_decimal_into parity for val={val:?}, dec={dec}, sym={sym}"
                        );

                        let dto = val.to_dto(denom, dec, sym);
                        assert_eq!(dto.raw_signed, val.to_raw_signed_string(), "dto raw parity");
                        assert_eq!(dto.display, expected_s, "dto display parity");
                    }
                }
            }
        }
    }

    #[test]
    fn dec_digits_lut_encodes_all_hundred_pairs() {
        for n in 0usize..100usize {
            let expected = format!("{n:02}");
            let pair = DEC_DIGITS_LUT
                .get(n * 2..n * 2 + 2)
                .expect("pair in bounds");
            assert_eq!(pair, expected.as_bytes(), "DEC_DIGITS_LUT mismatch at {n}");
        }
    }
}

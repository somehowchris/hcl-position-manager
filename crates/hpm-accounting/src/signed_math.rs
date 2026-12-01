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
        match self.sign {
            Sign::Positive => self.magnitude.to_string(),
            Sign::Negative => format!("-{}", self.magnitude),
        }
    }

    /// Converts to canonical [`SignedBaseAmountDto`] with exact integer decimal formatting (zero
    /// floating-point rounding).
    #[must_use]
    pub fn to_dto(self, denom: AssetId, decimals: u8, symbol: &str) -> SignedBaseAmountDto {
        let raw_signed = self.to_raw_signed_string();
        let display = format_signed_decimal(self, decimals, symbol);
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

/// Formats an exact [`SignedU256`] using `decimals` fractional places without any floating-point
/// conversion.
#[must_use]
pub fn format_signed_decimal(value: SignedU256, decimals: u8, symbol: &str) -> String {
    let prefix = if value.is_negative() { "-" } else { "" };
    let formatted_mag = format_unsigned_decimal(value.magnitude(), decimals);
    if symbol.is_empty() {
        format!("{prefix}{formatted_mag}")
    } else {
        format!("{prefix}{formatted_mag} {symbol}")
    }
}

/// Formats an exact unsigned `U256` with `decimals` decimal places purely via string slicing.
#[must_use]
pub fn format_unsigned_decimal(magnitude: U256, decimals: u8) -> String {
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

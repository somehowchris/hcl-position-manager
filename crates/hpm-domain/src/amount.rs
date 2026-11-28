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
        match self.sign {
            Sign::Positive => self.magnitude.to_string(),
            Sign::Negative => format!("-{}", self.magnitude),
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
        let g_limbs = gcd_u256(*num.as_limbs(), *den.as_limbs());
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

    /// Compares this ratio against `bps / 10_000` via exact 512-bit cross-multiplication.
    #[must_use]
    pub fn cmp_bps(&self, bps: u32) -> Ordering {
        let lhs = self
            .num
            .widening_mul::<256, 4, 512, 8>(U256::from(BPS_DENOMINATOR));
        let rhs = self.den.widening_mul::<256, 4, 512, 8>(U256::from(bps));
        lhs.cmp(&rhs)
    }
}

impl Ord for Ratio {
    fn cmp(&self, other: &Self) -> Ordering {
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

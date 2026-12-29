//! Flexible JSON serde helpers for `i128` / `u128` fields inside internally-tagged enums.
//!
//! `AppCommand` uses `#[serde(tag = "cmd", rename_all = "snake_case")]`, which causes `serde` to
//! buffer input tokens into `serde::__private::de::Content`. `ContentDeserializer` rejects
//! `deserialize_i128` / `deserialize_u128` unconditionally with `"i128 is not supported"`.
//!
//! These modules deserialize via `deserialize_any` / `deserialize_option`, accepting JSON integers
//! (`i64` / `u64` / `i128` / `u128`) as well as decimal string-encoded 128-bit integers (rejecting
//! floating-point values fail-closed), and serialize 64-bit-representable values as exact JSON
//! integers while encoding wider 128-bit values as lossless decimal strings.

/// Serde module for `i128` fields inside internally-tagged enums.
pub mod i128_flex {
    use core::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    struct I128Visitor;

    impl Visitor<'_> for I128Visitor {
        type Value = i128;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a signed 128-bit integer or base-10 decimal integer string")
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(i128::from(value))
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(i128::from(value))
        }

        fn visit_i128<E>(self, value: i128) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value)
        }

        fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            i128::try_from(value).map_err(|_| E::custom("u128 value exceeds i128::MAX"))
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            value
                .trim()
                .parse::<i128>()
                .map_err(|_| E::custom("invalid i128 decimal string"))
        }
    }

    /// Serializes `value` as an exact JSON integer when representable in 64 bits, or as a
    /// lossless decimal string otherwise.
    ///
    /// # Errors
    ///
    /// Propagates any underlying serializer error.
    pub fn serialize<S>(value: &i128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Ok(v) = i64::try_from(*value) {
            serializer.serialize_i64(v)
        } else if let Ok(v) = u64::try_from(*value) {
            serializer.serialize_u64(v)
        } else {
            serializer.collect_str(value)
        }
    }

    /// Deserializes an `i128` from a JSON integer or decimal string, compatible with
    /// `#[serde(tag = "...")]` buffered `Content` deserializers.
    ///
    /// # Errors
    ///
    /// Returns a deserialization error for floats, booleans, non-decimal strings, or out-of-range
    /// values.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<i128, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(I128Visitor)
    }
}

/// Serde module for `Option<i128>` fields inside internally-tagged enums.
pub mod opt_i128_flex {
    use core::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serialize, Serializer};

    use super::i128_flex;

    struct I128FlexRef(i128);

    impl Serialize for I128FlexRef {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            i128_flex::serialize(&self.0, serializer)
        }
    }

    struct OptI128Visitor;

    impl<'de> Visitor<'de> for OptI128Visitor {
        type Value = Option<i128>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("null, a signed 128-bit integer, or a base-10 decimal integer string")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            i128_flex::deserialize(deserializer).map(Some)
        }
    }

    /// Serializes `Option<i128>` using [`i128_flex::serialize`] when `Some`.
    ///
    /// # Errors
    ///
    /// Propagates any underlying serializer error.
    pub fn serialize<S>(value: &Option<i128>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(v) => serializer.serialize_some(&I128FlexRef(*v)),
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes `Option<i128>` from `null`, JSON integer, or decimal string.
    ///
    /// # Errors
    ///
    /// Returns a deserialization error for invalid non-null inputs.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<i128>, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_option(OptI128Visitor)
    }
}

/// Serde module for `u128` fields inside internally-tagged enums.
pub mod u128_flex {
    use core::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    struct U128Visitor;

    impl Visitor<'_> for U128Visitor {
        type Value = u128;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an unsigned 128-bit integer or base-10 decimal integer string")
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(u128::from(value))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            u128::try_from(value).map_err(|_| E::custom("negative integer not allowed for u128"))
        }

        fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value)
        }

        fn visit_i128<E>(self, value: i128) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            u128::try_from(value).map_err(|_| E::custom("negative integer not allowed for u128"))
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            value
                .trim()
                .parse::<u128>()
                .map_err(|_| E::custom("invalid u128 decimal string"))
        }
    }

    /// Serializes `value` as an exact JSON `u64` integer when representable, or as a lossless
    /// decimal string otherwise.
    ///
    /// # Errors
    ///
    /// Propagates any underlying serializer error.
    pub fn serialize<S>(value: &u128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Ok(v) = u64::try_from(*value) {
            serializer.serialize_u64(v)
        } else {
            serializer.collect_str(value)
        }
    }

    /// Deserializes a `u128` from a JSON integer or decimal string, compatible with
    /// `#[serde(tag = "...")]` buffered `Content` deserializers.
    ///
    /// # Errors
    ///
    /// Returns a deserialization error for negative values, floats, or invalid strings.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<u128, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(U128Visitor)
    }
}

/// Serde module for `Option<u128>` fields inside internally-tagged enums.
pub mod opt_u128_flex {
    use core::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serialize, Serializer};

    use super::u128_flex;

    struct U128FlexRef(u128);

    impl Serialize for U128FlexRef {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            u128_flex::serialize(&self.0, serializer)
        }
    }

    struct OptU128Visitor;

    impl<'de> Visitor<'de> for OptU128Visitor {
        type Value = Option<u128>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("null, an unsigned 128-bit integer, or a base-10 decimal integer string")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            u128_flex::deserialize(deserializer).map(Some)
        }
    }

    /// Serializes `Option<u128>` using [`u128_flex::serialize`] when `Some`.
    ///
    /// # Errors
    ///
    /// Propagates any underlying serializer error.
    pub fn serialize<S>(value: &Option<u128>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(v) => serializer.serialize_some(&U128FlexRef(*v)),
            None => serializer.serialize_none(),
        }
    }

    /// Deserializes `Option<u128>` from `null`, JSON integer, or decimal string.
    ///
    /// # Errors
    ///
    /// Returns a deserialization error for invalid non-null inputs.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<u128>, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_option(OptU128Visitor)
    }
}

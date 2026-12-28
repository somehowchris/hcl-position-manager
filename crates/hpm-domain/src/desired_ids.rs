//! Identifiers of the schema 2.0.0 desired-state engine (design §4.1).
//!
//! - Digest ids key intents, sealed executables, apply runs and compound policies.
//! - [`ResourceTypeRef`] names the provider resource a position instantiates.
//! - [`ResourceAddress`] is the text address of one position instance (`position.<name>` or
//!   `position.<name>["<key>"]`) used by the CLI, the state store and the intent id.
//! - [`EarmarkKey`] keys one leg part of a harvest proceed.
//!
//! [`ids`](crate::ids) keeps `ProtocolArchetype` and the schema 1.x identifiers.

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

use alloy_primitives::B256;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::canonical::CanonicalWriter;
use crate::chain::Chain;
use crate::diag::DiagCode;

/// Maximum length of a `for_each` instance key (design §3.2).
pub const MAX_INSTANCE_KEY_LEN: usize = 64;

/// Text prefix of every [`ResourceAddress`].
const ADDRESS_PREFIX: &str = "position.";

/// Maximum canonical display length stored inline inside [`ResourceAddress`] with zero heap
/// allocations while keeping `size_of::<ResourceAddress>() == 48` bytes (identical to the
/// previous `(String, Option<String>)` representation).
const INLINE_CAP: usize = 45;

/// Pre-initialized inline buffer with `"position."` already populated in bytes `0..9`.
const INLINE_PREFIX_INIT: [u8; INLINE_CAP] =
    *b"position.\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

const CHAR_IDENT_START: u8 = 1 << 0;
const CHAR_IDENT_CONT: u8 = 1 << 1;
const CHAR_KEY: u8 = 1 << 2;

/// 256-byte ASCII character-class table for single-load identifier and instance-key checks.
const CHAR_CLASS: [u8; 256] = {
    const N: u8 = 0;
    const K: u8 = CHAR_KEY;
    const D: u8 = CHAR_IDENT_CONT | CHAR_KEY;
    const S: u8 = CHAR_IDENT_START | CHAR_IDENT_CONT | CHAR_KEY;
    [
        // 0x00..=0x1F: control chars
        N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
        N, // 0x20..=0x2F: '-' is 0x2D
        N, N, N, N, N, N, N, N, N, N, N, N, N, K, N, N, // 0x30..=0x3F: '0'..='9'
        D, D, D, D, D, D, D, D, D, D, N, N, N, N, N, N, // 0x40..=0x4F: '@' then 'A'..='O'
        N, S, S, S, S, S, S, S, S, S, S, S, S, S, S, S,
        // 0x50..=0x5F: 'P'..='Z', then '_' is 0x5F
        S, S, S, S, S, S, S, S, S, S, S, N, N, N, N, S, // 0x60..=0x6F: '`' then 'a'..='o'
        N, S, S, S, S, S, S, S, S, S, S, S, S, S, S, S, // 0x70..=0x7F: 'p'..='z'
        S, S, S, S, S, S, S, S, S, S, S, N, N, N, N, N, // 0x80..=0xFF: non-ASCII
        N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
        N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
        N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
        N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N, N,
        N, N, N, N, N, N, N, N,
    ]
};

macro_rules! digest_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub B256);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }
    };
}

digest_id! {
    /// Identity of a planned intent set: a pure function of the plan inputs (INV-DS-10).
    IntentId
}

digest_id! {
    /// Identity of one sealed executable: exact bytes, nonce, plan block and enforcement modes,
    /// excluding fees and gas limit (DD-05).
    ExecutableId
}

digest_id! {
    /// Identity of an apply run: the plan approval digest. Keys runs, earmark reservations and
    /// inventory holds (DD-38).
    RunId
}

digest_id! {
    /// Identity of one compound-policy version: `H("hpm.dev/v2/policy", name, version, legs)`.
    PolicyId
}

/// Failure to build or parse a schema 2.0.0 identifier.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed identifier validation failures; each maps to one diagnostic code"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The position name is not an identifier `[A-Za-z_][A-Za-z0-9_]*`.
    #[error("invalid resource name `{0}`: expected [A-Za-z_][A-Za-z0-9_]*")]
    InvalidName(String),
    /// The instance key is empty, too long or has a character outside `[A-Za-z0-9_-]`.
    #[error("invalid instance key `{0}`: expected 1 to {max} characters of [A-Za-z0-9_-]", max = MAX_INSTANCE_KEY_LEN)]
    InvalidKey(String),
    /// The text is not `position.<name>` or `position.<name>["<key>"]`.
    #[error(
        "malformed resource address `{0}`: expected position.<name> or position.<name>[\"<key>\"]"
    )]
    MalformedAddress(String),
}

impl IdError {
    /// Stable diagnostic code for this failure.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::InvalidName(_) | Self::MalformedAddress(_) => DiagCode::E2002,
            Self::InvalidKey(_) => DiagCode::E2103,
        }
    }
}

/// Provider resource a position instantiates: one `resource` block of a pinned provider module.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceTypeRef {
    /// Module `source` path of the provider file (for example `protocols/<slug>/provider.hcl`).
    pub module_source: String,
    /// SHA-256 digest of the provider file's content.
    pub module_sha256: B256,
    /// Resource name inside the module.
    pub resource: String,
}

impl ResourceTypeRef {
    /// Writes this reference into a canonical digest: source, content digest, resource name.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_str(&self.module_source)
            .write_b256(self.module_sha256)
            .write_str(&self.resource);
    }
}

#[derive(Clone)]
enum ResourceAddressRepr {
    /// Canonical display bytes (`position.<name>` or `position.<name>["<key>"]`) stored inline
    /// when `len <= INLINE_CAP` (zero heap allocations, zero pointer chases in `BTreeMap`).
    Inline {
        len: u8,
        name_end: u8,
        bytes: [u8; INLINE_CAP],
    },
    /// Single heap-allocated canonical display string for addresses exceeding [`INLINE_CAP`].
    Heap { text: Box<str>, name_end: usize },
}

/// Address of one position instance: `position.<name>` or `position.<name>["<key>"]`.
///
/// Built only through [`ResourceAddress::new`] or [`FromStr`], so the name is always an
/// identifier and the key always 1 to [`MAX_INSTANCE_KEY_LEN`] characters of `[A-Za-z0-9_-]`.
/// Serialises as its display text and is ordered by the bytes of that text, so a
/// `BTreeMap<ResourceAddress, _>`, a sort of the written strings and a store keyed by the text
/// all agree (`position.a` < `position.a0` < `position.a["k"]` < `position.a_`).
#[derive(Clone)]
pub struct ResourceAddress {
    repr: ResourceAddressRepr,
}

impl ResourceAddress {
    /// Builds a validated address from a position name and an optional `for_each` key.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::InvalidName`] if `name` is not `[A-Za-z_][A-Za-z0-9_]*`, and
    /// [`IdError::InvalidKey`] if `key` is empty, longer than [`MAX_INSTANCE_KEY_LEN`] or has a
    /// character outside `[A-Za-z0-9_-]`.
    pub fn new(name: &str, key: Option<&str>) -> Result<Self, IdError> {
        if !is_identifier(name) {
            return Err(IdError::InvalidName(name.to_owned()));
        }
        if let Some(key) = key
            && !is_instance_key(key)
        {
            return Err(IdError::InvalidKey(key.to_owned()));
        }
        let name_end = ADDRESS_PREFIX.len().saturating_add(name.len());
        let total_len = key.map_or(name_end, |k| {
            name_end.saturating_add(4).saturating_add(k.len())
        });

        if total_len <= INLINE_CAP
            && let (Ok(len_u8), Ok(name_end_u8)) = (u8::try_from(total_len), u8::try_from(name_end))
        {
            let mut bytes = INLINE_PREFIX_INIT;
            if let Some(after_prefix) = bytes.get_mut(ADDRESS_PREFIX.len()..total_len)
                && let Some((name_dst, tail_dst)) = after_prefix.split_at_mut_checked(name.len())
            {
                name_dst.copy_from_slice(name.as_bytes());
                if let Some(k) = key
                    && let Some((open_dst, rest)) = tail_dst.split_at_mut_checked(2)
                    && let Some((key_dst, close_dst)) = rest.split_at_mut_checked(k.len())
                {
                    open_dst.copy_from_slice(b"[\"");
                    key_dst.copy_from_slice(k.as_bytes());
                    close_dst.copy_from_slice(b"\"]");
                }
                return Ok(Self {
                    repr: ResourceAddressRepr::Inline {
                        len: len_u8,
                        name_end: name_end_u8,
                        bytes,
                    },
                });
            }
        }

        let mut text = String::with_capacity(total_len);
        text.push_str(ADDRESS_PREFIX);
        text.push_str(name);
        if let Some(k) = key {
            text.push_str("[\"");
            text.push_str(k);
            text.push_str("\"]");
        }
        Ok(Self {
            repr: ResourceAddressRepr::Heap {
                text: text.into_boxed_str(),
                name_end,
            },
        })
    }

    #[inline]
    fn from_validated_str(text: &str, name_end: usize) -> Self {
        let src = text.as_bytes();
        if src.len() <= INLINE_CAP
            && let (Ok(len_u8), Ok(name_end_u8)) = (u8::try_from(src.len()), u8::try_from(name_end))
        {
            let mut bytes = [0u8; INLINE_CAP];
            if let Some(dst) = bytes.get_mut(..src.len()) {
                dst.copy_from_slice(src);
                return Self {
                    repr: ResourceAddressRepr::Inline {
                        len: len_u8,
                        name_end: name_end_u8,
                        bytes,
                    },
                };
            }
        }
        Self {
            repr: ResourceAddressRepr::Heap {
                text: Box::from(text),
                name_end,
            },
        }
    }

    #[inline]
    fn from_validated_string(text: String, name_end: usize) -> Self {
        if text.len() <= INLINE_CAP {
            return Self::from_validated_str(&text, name_end);
        }
        Self {
            repr: ResourceAddressRepr::Heap {
                text: text.into_boxed_str(),
                name_end,
            },
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match &self.repr {
            ResourceAddressRepr::Inline { len, bytes, .. } => {
                bytes.get(..usize::from(*len)).unwrap_or(&[])
            }
            ResourceAddressRepr::Heap { text, .. } => text.as_bytes(),
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        match &self.repr {
            ResourceAddressRepr::Inline { len, bytes, .. } => bytes
                .get(..usize::from(*len))
                .and_then(|slice| core::str::from_utf8(slice).ok())
                .unwrap_or(""),
            ResourceAddressRepr::Heap { text, .. } => text,
        }
    }

    /// Position name (the block label).
    #[must_use]
    pub fn name(&self) -> &str {
        match &self.repr {
            ResourceAddressRepr::Inline {
                name_end, bytes, ..
            } => bytes
                .get(ADDRESS_PREFIX.len()..usize::from(*name_end))
                .and_then(|slice| core::str::from_utf8(slice).ok())
                .unwrap_or(""),
            ResourceAddressRepr::Heap { text, name_end } => {
                text.get(ADDRESS_PREFIX.len()..*name_end).unwrap_or("")
            }
        }
    }

    /// `for_each` instance key, if this address names one instance of a set.
    #[must_use]
    pub fn key(&self) -> Option<&str> {
        match &self.repr {
            ResourceAddressRepr::Inline {
                len,
                name_end,
                bytes,
            } => {
                let total = usize::from(*len);
                let end = usize::from(*name_end);
                if end == total {
                    None
                } else {
                    bytes
                        .get(end.saturating_add(2)..total.saturating_sub(2))
                        .and_then(|slice| core::str::from_utf8(slice).ok())
                }
            }
            ResourceAddressRepr::Heap { text, name_end } => {
                if *name_end == text.len() {
                    None
                } else {
                    text.get(name_end.saturating_add(2)..text.len().saturating_sub(2))
                }
            }
        }
    }

    /// Writes the display text into a canonical digest.
    #[inline]
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_bytes(self.as_bytes());
    }
}

impl fmt::Debug for ResourceAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceAddress")
            .field("name", &self.name())
            .field("key", &self.key())
            .finish()
    }
}

impl PartialEq for ResourceAddress {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        let lhs = self.as_bytes().get(ADDRESS_PREFIX.len()..).unwrap_or(&[]);
        let rhs = other.as_bytes().get(ADDRESS_PREFIX.len()..).unwrap_or(&[]);
        lhs == rhs
    }
}

impl Eq for ResourceAddress {}

impl Hash for ResourceAddress {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl Ord for ResourceAddress {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // Every address starts with the identical `"position."` prefix, so comparing the suffix
        // bytes matches lexicographical ordering of the full display text bit-for-bit.
        let lhs = self.as_bytes().get(ADDRESS_PREFIX.len()..).unwrap_or(&[]);
        let rhs = other.as_bytes().get(ADDRESS_PREFIX.len()..).unwrap_or(&[]);
        lhs.cmp(rhs)
    }
}

impl PartialOrd for ResourceAddress {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Cold-path error classifier preserving exact `FromStr` [`IdError`] variant & payload
/// precedence for every malformed, invalid-name, or invalid-key input.
#[cold]
#[inline(never)]
fn validate_address_text_error(text: &str) -> IdError {
    let malformed = || IdError::MalformedAddress(text.to_owned());
    let Some(rest) = text.strip_prefix(ADDRESS_PREFIX) else {
        return malformed();
    };
    let Some((name, index)) = rest.split_once('[') else {
        return IdError::InvalidName(rest.to_owned());
    };
    let Some((key, tail)) = index
        .strip_prefix('"')
        .and_then(|quoted| quoted.split_once('"'))
    else {
        return malformed();
    };
    if tail != "]" {
        return malformed();
    }
    if !is_identifier(name) {
        return IdError::InvalidName(name.to_owned());
    }
    IdError::InvalidKey(key.to_owned())
}

/// Single-pass ASCII validator for `position.<name>` and `position.<name>["<key>"]`.
///
/// Returns `name_end` (byte index immediately after `<name>`, equal to `text.len()` when unkeyed)
/// in one forward scan; any rejection delegates to [`validate_address_text_error`] so error
/// variants and precedence match the baseline parser bit-for-bit.
#[inline]
fn validate_address_text(text: &str) -> Result<usize, IdError> {
    let Some(rest) = text.as_bytes().strip_prefix(ADDRESS_PREFIX.as_bytes()) else {
        return Err(validate_address_text_error(text));
    };
    let Some((&first, after_first)) = rest.split_first() else {
        return Err(validate_address_text_error(text));
    };
    if (CHAR_CLASS.get(usize::from(first)).copied().unwrap_or(0) & CHAR_IDENT_START) == 0 {
        return Err(validate_address_text_error(text));
    }
    let mut name_len = 1usize;
    for &b in after_first {
        if (CHAR_CLASS.get(usize::from(b)).copied().unwrap_or(0) & CHAR_IDENT_CONT) != 0 {
            name_len = name_len.saturating_add(1);
        } else if b == b'[' {
            let Some(after_open) = rest.get(name_len..) else {
                return Err(validate_address_text_error(text));
            };
            let Some(after_quote) = after_open.strip_prefix(b"[\"") else {
                return Err(validate_address_text_error(text));
            };
            let Some(key_bytes) = after_quote.strip_suffix(b"\"]") else {
                return Err(validate_address_text_error(text));
            };
            if (1..=MAX_INSTANCE_KEY_LEN).contains(&key_bytes.len())
                && key_bytes.iter().all(|&kb| {
                    (CHAR_CLASS.get(usize::from(kb)).copied().unwrap_or(0) & CHAR_KEY) != 0
                })
            {
                return Ok(ADDRESS_PREFIX.len().saturating_add(name_len));
            }
            return Err(validate_address_text_error(text));
        } else {
            return Err(validate_address_text_error(text));
        }
    }
    Ok(text.len())
}

impl FromStr for ResourceAddress {
    type Err = IdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let name_end = validate_address_text(text)?;
        Ok(Self::from_validated_str(text, name_end))
    }
}

impl fmt::Display for ResourceAddress {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ResourceAddress {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ResourceAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ResourceAddressVisitor;

        impl de::Visitor<'_> for ResourceAddressVisitor {
            type Value = ResourceAddress;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a resource address string")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
                let name_end = validate_address_text(text).map_err(de::Error::custom)?;
                Ok(ResourceAddress::from_validated_str(text, name_end))
            }

            fn visit_string<E: de::Error>(self, text: String) -> Result<Self::Value, E> {
                let name_end = validate_address_text(&text).map_err(de::Error::custom)?;
                Ok(ResourceAddress::from_validated_string(text, name_end))
            }
        }

        deserializer.deserialize_str(ResourceAddressVisitor)
    }
}

/// `[A-Za-z_][A-Za-z0-9_]*`.
#[inline]
fn is_identifier(name: &str) -> bool {
    let Some((&first, rest)) = name.as_bytes().split_first() else {
        return false;
    };
    (CHAR_CLASS.get(usize::from(first)).copied().unwrap_or(0) & CHAR_IDENT_START) != 0
        && rest
            .iter()
            .all(|&b| (CHAR_CLASS.get(usize::from(b)).copied().unwrap_or(0) & CHAR_IDENT_CONT) != 0)
}

/// 1 to [`MAX_INSTANCE_KEY_LEN`] characters of `[A-Za-z0-9_-]`.
#[inline]
fn is_instance_key(key: &str) -> bool {
    (1..=MAX_INSTANCE_KEY_LEN).contains(&key.len())
        && key
            .as_bytes()
            .iter()
            .all(|&b| (CHAR_CLASS.get(usize::from(b)).copied().unwrap_or(0) & CHAR_KEY) != 0)
}

/// Key of one earmark: one leg part of one proceed log of a settled harvest receipt.
///
/// Ordered by numeric chain id, then transaction hash, log index, leg and part, which is the
/// order the intent id and the state store write earmarks in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EarmarkKey {
    /// Chain the harvest receipt landed on.
    pub chain: Chain,
    /// Hash of the harvest transaction.
    pub tx_hash: B256,
    /// Index of the proceed log in the receipt.
    pub log_index: u32,
    /// Distribution leg of the policy that split the proceed.
    pub leg: u16,
    /// Part of the leg's share (a leg may split one proceed across several destinations).
    pub part: u16,
}

impl EarmarkKey {
    /// Writes this key into a canonical digest: chain id, transaction hash, log index, leg, part.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u64(self.chain.chain_id().0)
            .write_b256(self.tx_hash)
            .write_u32(self.log_index)
            .write_u16(self.leg)
            .write_u16(self.part);
    }

    const fn sort_key(&self) -> (u64, B256, u32, u16, u16) {
        (
            self.chain.chain_id().0,
            self.tx_hash,
            self.log_index,
            self.leg,
            self.part,
        )
    }
}

impl Ord for EarmarkKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for EarmarkKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod resource_address_tests {
    use alloy_primitives::b256;
    use proptest::prelude::*;
    use serde::de::DeserializeOwned;

    use super::*;

    fn json_round_trip<T>(value: &T) -> T
    where
        T: Serialize + DeserializeOwned,
    {
        let text = serde_json::to_string(value).expect("serialises");
        serde_json::from_str(&text).expect("deserialises")
    }

    fn address(name: &str, key: Option<&str>) -> ResourceAddress {
        ResourceAddress::new(name, key).expect("valid address")
    }

    fn earmark(chain: Chain, tx: u8, log_index: u32, leg: u16, part: u16) -> EarmarkKey {
        EarmarkKey {
            chain,
            tx_hash: B256::repeat_byte(tx),
            log_index,
            leg,
            part,
        }
    }

    proptest! {
        #[test]
        fn resource_address_text_round_trip(
            name in "[A-Za-z_][A-Za-z0-9_]{0,48}",
            key in proptest::option::of("[A-Za-z0-9_-]{1,64}"),
        ) {
            let addr = ResourceAddress::new(&name, key.as_deref()).expect("valid by construction");
            let text = addr.to_string();
            let parsed: ResourceAddress = text.parse().expect("display text parses");
            prop_assert_eq!(&parsed, &addr);
            prop_assert_eq!(parsed.name(), name.as_str());
            prop_assert_eq!(parsed.key(), key.as_deref());
            prop_assert_eq!(json_round_trip(&addr), addr);
        }

        #[test]
        fn resource_address_order_is_display_text_order(
            a in "[a-c_][a-c0-9_]{0,3}",
            b in "[a-c_][a-c0-9_]{0,3}",
            ka in proptest::option::of("[a-c0-9_-]{1,3}"),
            kb in proptest::option::of("[a-c0-9_-]{1,3}"),
        ) {
            let left = ResourceAddress::new(&a, ka.as_deref()).expect("valid by construction");
            let right = ResourceAddress::new(&b, kb.as_deref()).expect("valid by construction");
            prop_assert_eq!(left.cmp(&right), left.to_string().cmp(&right.to_string()));
            prop_assert_eq!(left == right, left.to_string() == right.to_string());
        }

        #[test]
        fn resource_address_rejects_keys_outside_the_alphabet(
            key in "[A-Za-z0-9_-]{0,8}[^A-Za-z0-9_-][A-Za-z0-9_-]{0,8}",
        ) {
            prop_assert_eq!(
                ResourceAddress::new("mag7", Some(&key)),
                Err(IdError::InvalidKey(key))
            );
        }
    }

    #[test]
    fn resource_address_displays_both_forms() {
        assert_eq!(
            address("usdc_supply", None).to_string(),
            "position.usdc_supply"
        );
        assert_eq!(
            address("mag7", Some("nvda")).to_string(),
            "position.mag7[\"nvda\"]"
        );
    }

    #[test]
    fn resource_address_rejects_invalid_names() {
        for name in [
            "",
            "9lives",
            "usdc-supply",
            "a.b",
            "a b",
            "é",
            "a[\"k\"]",
            "_ok\n",
        ] {
            assert_eq!(
                ResourceAddress::new(name, None),
                Err(IdError::InvalidName(name.to_owned())),
                "name {name:?}"
            );
        }
        assert!(ResourceAddress::new("_private", None).is_ok());
        assert!(ResourceAddress::new("A1_b2", None).is_ok());
    }

    #[test]
    fn resource_address_rejects_invalid_keys() {
        let at_limit = "k".repeat(MAX_INSTANCE_KEY_LEN);
        let too_long = "k".repeat(MAX_INSTANCE_KEY_LEN + 1);
        assert!(ResourceAddress::new("set", Some(&at_limit)).is_ok());
        assert_eq!(
            ResourceAddress::new("set", Some(&too_long)),
            Err(IdError::InvalidKey(too_long.clone()))
        );
        for key in ["", "a b", "a\"b", "a]b", "a.b", "ü", "a/b"] {
            assert_eq!(
                ResourceAddress::new("set", Some(key)),
                Err(IdError::InvalidKey(key.to_owned())),
                "key {key:?}"
            );
        }
        assert!(ResourceAddress::new("set", Some("AAPL-x_1")).is_ok());
    }

    #[test]
    fn resource_address_rejects_malformed_text() {
        for text in [
            "",
            "mag7",
            "positions.mag7",
            "position.mag7[nvda]",
            "position.mag7[\"nvda\"",
            "position.mag7[\"nvda\"]x",
            "position.mag7['nvda']",
            "position.a[\"b\"][\"c\"]",
            "position.a[\"b\"]\"]",
            "position.a[\"b\"]]\"]",
        ] {
            assert_eq!(
                text.parse::<ResourceAddress>(),
                Err(IdError::MalformedAddress(text.to_owned())),
                "text {text:?}"
            );
        }
        assert_eq!(
            "position.9x".parse::<ResourceAddress>(),
            Err(IdError::InvalidName("9x".to_owned()))
        );
        assert_eq!(
            "position.mag7[\"\"]".parse::<ResourceAddress>(),
            Err(IdError::InvalidKey(String::new()))
        );
        assert!(
            serde_json::from_str::<ResourceAddress>("\"position.a[\\\"b c\\\"]\"").is_err(),
            "serde rejects an invalid key"
        );
    }

    #[test]
    fn resource_address_errors_carry_diag_codes() {
        assert_eq!(
            IdError::InvalidName(String::new()).diag_code(),
            DiagCode::E2002
        );
        assert_eq!(
            IdError::MalformedAddress(String::new()).diag_code(),
            DiagCode::E2002
        );
        assert_eq!(
            IdError::InvalidKey(String::new()).diag_code(),
            DiagCode::E2103
        );
    }

    #[test]
    fn resource_address_orders_by_display_text() {
        let mut addrs = [
            address("b", None),
            address("a_", None),
            address("a", Some("z")),
            address("a0", None),
            address("a", None),
            address("a", Some("b")),
            address("pool", Some("x")),
            address("pool2", None),
            address("aZ", None),
        ];
        addrs.sort();
        let texts: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            [
                "position.a",
                "position.a0",
                "position.aZ",
                "position.a[\"b\"]",
                "position.a[\"z\"]",
                "position.a_",
                "position.b",
                "position.pool2",
                "position.pool[\"x\"]",
            ]
        );
        let mut by_text = texts.clone();
        by_text.sort();
        assert_eq!(texts, by_text, "struct order is text order");
    }

    #[test]
    fn resource_address_is_a_json_map_key() {
        let map = std::collections::BTreeMap::from([
            (address("mag7", Some("nvda")), 1_u8),
            (address("usdc", None), 2_u8),
        ]);
        let text = serde_json::to_string(&map).expect("serialises");
        assert_eq!(text, r#"{"position.mag7[\"nvda\"]":1,"position.usdc":2}"#);
        assert_eq!(json_round_trip(&map), map);
    }

    #[test]
    fn earmark_key_orders_by_chain_id_then_fields() {
        let ordered = [
            earmark(Chain::EthereumMainnet, 9, 9, 9, 9),
            earmark(Chain::Optimism, 0, 0, 0, 0),
            earmark(Chain::Base, 1, 0, 0, 0),
            earmark(Chain::Base, 2, 0, 0, 0),
            earmark(Chain::Base, 2, 1, 0, 0),
            earmark(Chain::Base, 2, 1, 1, 0),
            earmark(Chain::Base, 2, 1, 1, 1),
            earmark(Chain::ArbitrumOne, 0, 0, 0, 0),
        ];
        for pair in ordered.windows(2) {
            if let [lower, higher] = pair {
                assert!(lower < higher, "{lower:?} < {higher:?}");
                assert_eq!(lower.partial_cmp(higher), Some(Ordering::Less));
            }
        }
        let mut shuffled = ordered;
        shuffled.reverse();
        shuffled.sort();
        assert_eq!(shuffled, ordered);
    }

    #[test]
    fn digest_ids_serde_json_round_trip_and_display_hex() {
        let digest = b256!("0x00000000000000000000000000000000000000000000000000000000000000ab");
        let hex = "\"0x00000000000000000000000000000000000000000000000000000000000000ab\"";
        assert_eq!(serde_json::to_string(&IntentId(digest)).expect("json"), hex);
        assert_eq!(json_round_trip(&IntentId(digest)), IntentId(digest));
        assert_eq!(json_round_trip(&ExecutableId(digest)), ExecutableId(digest));
        assert_eq!(json_round_trip(&RunId(digest)), RunId(digest));
        assert_eq!(json_round_trip(&PolicyId(digest)), PolicyId(digest));
        assert_eq!(RunId(digest).to_string(), hex.trim_matches('"'));
    }

    #[test]
    fn resource_type_ref_and_earmark_key_serde_json_round_trip() {
        let type_ref = ResourceTypeRef {
            module_source: "protocols/vault/provider.hcl".to_owned(),
            module_sha256: B256::repeat_byte(0x11),
            resource: "vault_position".to_owned(),
        };
        assert_eq!(json_round_trip(&type_ref), type_ref);
        let key = earmark(Chain::Base, 7, 3, 1, 2);
        assert_eq!(json_round_trip(&key), key);
    }

    fn digest(write: impl Fn(&mut CanonicalWriter)) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/test/desired-ids");
        write(&mut w);
        w.finalize()
    }

    #[test]
    fn canonical_writes_cover_every_field() {
        let type_ref = ResourceTypeRef {
            module_source: "a".to_owned(),
            module_sha256: B256::ZERO,
            resource: "b".to_owned(),
        };
        let mut other_ref = type_ref.clone();
        other_ref.module_sha256 = B256::repeat_byte(1);
        assert_ne!(
            digest(|w| type_ref.write_canonical(w)),
            digest(|w| other_ref.write_canonical(w))
        );

        let base = earmark(Chain::Base, 1, 2, 3, 4);
        let variants = [
            EarmarkKey {
                chain: Chain::Optimism,
                ..base
            },
            EarmarkKey {
                tx_hash: B256::ZERO,
                ..base
            },
            EarmarkKey {
                log_index: 0,
                ..base
            },
            EarmarkKey { leg: 0, ..base },
            EarmarkKey { part: 0, ..base },
        ];
        let base_digest = digest(|w| base.write_canonical(w));
        for variant in variants {
            assert_ne!(
                base_digest,
                digest(|w| variant.write_canonical(w)),
                "{variant:?}"
            );
        }

        let unindexed = address("mag7", None);
        let indexed = address("mag7", Some("nvda"));
        assert_ne!(
            digest(|w| unindexed.write_canonical(w)),
            digest(|w| indexed.write_canonical(w))
        );
    }

    /// Reference byte-iterator ordering matching the canonical `{name}` / `{name}["{key}"]` text.
    fn reference_text_bytes_cmp(left: &ResourceAddress, right: &ResourceAddress) -> Ordering {
        fn bytes(addr: &ResourceAddress) -> impl Iterator<Item = u8> + '_ {
            let index = addr.key().into_iter().flat_map(|key| {
                b"[\""
                    .iter()
                    .copied()
                    .chain(key.bytes())
                    .chain(b"\"]".iter().copied())
            });
            addr.name().bytes().chain(index)
        }
        bytes(left).cmp(bytes(right))
    }

    #[test]
    fn resource_address_slice_cmp_matches_reference_edge_cases() {
        let max_key_a = "k".repeat(MAX_INSTANCE_KEY_LEN);
        let mut max_key_b = "k".repeat(MAX_INSTANCE_KEY_LEN - 1);
        max_key_b.push('l');
        let prefix_63 = "k".repeat(MAX_INSTANCE_KEY_LEN - 1);
        let cases = [
            address("a", None),
            address("a", Some("-")),
            address("a", Some("--")),
            address("a", Some("0")),
            address("a", Some("A")),
            address("a", Some("Z")),
            address("a", Some("_")),
            address("a", Some("a")),
            address("a", Some("a-")),
            address("a", Some("a0")),
            address("a", Some("aa")),
            address("a", Some(&prefix_63)),
            address("a", Some(&max_key_a)),
            address("a", Some(&max_key_b)),
            // Prefix collisions around ASCII '[' (0x5B): '0'=0x30, 'Z'=0x5A < '[' < '_'=0x5F, 'a'=0x61.
            address("a0", None),
            address("a0", Some("-")),
            address("a9", None),
            address("aA", None),
            address("aZ", None),
            address("aZ", Some("-")),
            address("a_", None),
            address("a_", Some("-")),
            address("aa", None),
            address("aa", Some("z")),
            address("az", None),
            address("_a", None),
            address("_a", Some("0")),
            address("Z", None),
            address("Z", Some("-")),
        ];

        for left in &cases {
            for right in &cases {
                let actual = left.cmp(right);
                let ref_iter = reference_text_bytes_cmp(left, right);
                let ref_display = left.to_string().cmp(&right.to_string());
                assert_eq!(actual, ref_iter, "slice vs iter: {left} vs {right}");
                assert_eq!(actual, ref_display, "slice vs display: {left} vs {right}");
                assert_eq!(actual, right.cmp(left).reverse(), "antisymmetry");
            }
        }
        // Check transitivity on sorted edge-case table.
        let mut sorted = cases.to_vec();
        sorted.sort();
        for pair in sorted.windows(2) {
            if let [first, second] = pair {
                assert_eq!(first.cmp(second), Ordering::Less);
                assert!(first.to_string() < second.to_string());
            }
        }
    }

    proptest! {
        #[test]
        fn resource_address_slice_cmp_matches_reference_byte_iterator_wide(
            a in "[A-Za-z_][A-Za-z0-9_]{0,24}",
            b in "[A-Za-z_][A-Za-z0-9_]{0,24}",
            ka in proptest::option::of("[A-Za-z0-9_-]{1,64}"),
            kb in proptest::option::of("[A-Za-z0-9_-]{1,64}"),
        ) {
            let left = ResourceAddress::new(&a, ka.as_deref()).expect("valid by construction");
            let right = ResourceAddress::new(&b, kb.as_deref()).expect("valid by construction");
            let actual = left.cmp(&right);
            prop_assert_eq!(actual, reference_text_bytes_cmp(&left, &right));
            prop_assert_eq!(actual, left.to_string().cmp(&right.to_string()));
            prop_assert_eq!(actual, right.cmp(&left).reverse());
        }
    }

    #[test]
    fn resource_address_inline_heap_boundary_and_size_invariants() {
        assert_eq!(
            size_of::<ResourceAddress>(),
            48,
            "ResourceAddress must preserve exact 48-byte footprint"
        );

        // Unkeyed addresses across INLINE_CAP boundary: total len = 9 + name.len()
        // 44 (inline), 45 (exact inline cap), 46 (heap spill), 80 (heap).
        let unkeyed_lens = [1usize, 35, 36, 37, 71];
        // Keyed addresses across INLINE_CAP boundary: total len = 9 + name.len() + 4 + key.len()
        // name="vault" (len 5) => overhead 18 => key lens 26 (44B), 27 (45B), 28 (46B), 64 (82B).
        let keyed_lens = [1usize, 26, 27, 28, MAX_INSTANCE_KEY_LEN];

        let mut all = Vec::new();
        for len in unkeyed_lens {
            let name = "a".repeat(len);
            let constructed = ResourceAddress::new(&name, None).expect("valid unkeyed");
            let text = constructed.to_string();
            assert_eq!(text, format!("position.{name}"));
            let parsed: ResourceAddress = text.parse().expect("FromStr parses");
            let via_json_str: ResourceAddress =
                serde_json::from_str(&serde_json::to_string(&constructed).expect("ser"))
                    .expect("visit_str");
            // `from_value` exercises `Visitor::visit_string` with an owned String.
            let via_json_val: ResourceAddress =
                serde_json::from_value(serde_json::Value::String(text.clone()))
                    .expect("visit_string");
            assert_eq!(constructed, parsed);
            assert_eq!(constructed, via_json_str);
            assert_eq!(constructed, via_json_val);
            assert_eq!(constructed.name(), name.as_str());
            assert_eq!(constructed.key(), None);
            assert_eq!(
                format!("{constructed:?}"),
                format!("ResourceAddress {{ name: {name:?}, key: None }}")
            );
            let mut w_fast = CanonicalWriter::new("boundary");
            constructed.write_canonical(&mut w_fast);
            let mut w_ref = CanonicalWriter::new("boundary");
            w_ref.write_str(&text);
            assert_eq!(w_fast.finalize(), w_ref.finalize());
            all.push(constructed);
        }

        for klen in keyed_lens {
            let name = "vault";
            let key = "k".repeat(klen);
            let constructed = ResourceAddress::new(name, Some(&key)).expect("valid keyed");
            let text = constructed.to_string();
            assert_eq!(text, format!("position.{name}[\"{key}\"]"));
            let parsed: ResourceAddress = text.parse().expect("FromStr parses");
            let via_json_str: ResourceAddress =
                serde_json::from_str(&serde_json::to_string(&constructed).expect("ser"))
                    .expect("visit_str");
            let via_json_val: ResourceAddress =
                serde_json::from_value(serde_json::Value::String(text.clone()))
                    .expect("visit_string");
            assert_eq!(constructed, parsed);
            assert_eq!(constructed, via_json_str);
            assert_eq!(constructed, via_json_val);
            assert_eq!(constructed.name(), name);
            assert_eq!(constructed.key(), Some(key.as_str()));
            assert_eq!(
                format!("{constructed:?}"),
                format!("ResourceAddress {{ name: {name:?}, key: Some({key:?}) }}")
            );
            let mut w_fast = CanonicalWriter::new("boundary");
            constructed.write_canonical(&mut w_fast);
            let mut w_ref = CanonicalWriter::new("boundary");
            w_ref.write_str(&text);
            assert_eq!(w_fast.finalize(), w_ref.finalize());
            all.push(constructed);
        }

        // Pairwise cross-variant (Inline vs Heap) Ord/Eq/Hash parity.
        for left in &all {
            for right in &all {
                assert_eq!(left.cmp(right), left.to_string().cmp(&right.to_string()));
                assert_eq!(left == right, left.to_string() == right.to_string());
            }
        }
    }

    #[test]
    fn resource_address_error_precedence_and_utf8_parity() {
        let too_long_key = "k".repeat(MAX_INSTANCE_KEY_LEN + 1);
        let too_long_text = format!("position.set[\"{too_long_key}\"]");
        let expected_errors = [
            ("position.", IdError::InvalidName(String::new())),
            ("position.9x", IdError::InvalidName("9x".to_owned())),
            ("position.9x[\"k\"]", IdError::InvalidName("9x".to_owned())),
            ("position.9x[\"\"]", IdError::InvalidName("9x".to_owned())),
            (
                "position.9x[bad",
                IdError::MalformedAddress("position.9x[bad".to_owned()),
            ),
            ("position.a[\"\"]", IdError::InvalidKey(String::new())),
            ("position.a[\"é\"]", IdError::InvalidKey("é".to_owned())),
            ("position.é", IdError::InvalidName("é".to_owned())),
            ("position.é[\"k\"]", IdError::InvalidName("é".to_owned())),
            (
                "position.a[\"b\"c\"]",
                IdError::MalformedAddress("position.a[\"b\"c\"]".to_owned()),
            ),
            (
                "position.a[\"k\"]extra",
                IdError::MalformedAddress("position.a[\"k\"]extra".to_owned()),
            ),
            (too_long_text.as_str(), IdError::InvalidKey(too_long_key)),
        ];
        for (input, expected) in expected_errors {
            assert_eq!(
                input.parse::<ResourceAddress>(),
                Err(expected),
                "FromStr error parity for {input:?}"
            );
            let json = serde_json::to_string(input).expect("json string");
            assert!(
                serde_json::from_str::<ResourceAddress>(&json).is_err(),
                "visit_str must reject {input:?}"
            );
            assert!(
                serde_json::from_value::<ResourceAddress>(serde_json::Value::String(
                    input.to_owned()
                ))
                .is_err(),
                "visit_string must reject {input:?}"
            );
        }
        // Non-string JSON values are rejected cleanly.
        for bad_json in ["null", "123", "true", "{}", "[]"] {
            assert!(
                serde_json::from_str::<ResourceAddress>(bad_json).is_err(),
                "must reject non-string JSON {bad_json}"
            );
        }
        // Unicode escape sequences decode cleanly through serde_json.
        let escaped: ResourceAddress =
            serde_json::from_str(r#""\u0070osition.mag7[\"nvda\"]""#).expect("escaped");
        assert_eq!(escaped, address("mag7", Some("nvda")));
    }
}

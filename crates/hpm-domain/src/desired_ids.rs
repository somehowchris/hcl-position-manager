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

/// Address of one position instance: `position.<name>` or `position.<name>["<key>"]`.
///
/// Built only through [`ResourceAddress::new`] or [`FromStr`], so the name is always an
/// identifier and the key always 1 to [`MAX_INSTANCE_KEY_LEN`] characters of `[A-Za-z0-9_-]`.
/// Serialises as its display text and is ordered by the bytes of that text, so a
/// `BTreeMap<ResourceAddress, _>`, a sort of the written strings and a store keyed by the text
/// all agree (`position.a` < `position.a0` < `position.a["k"]` < `position.a_`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResourceAddress {
    name: String,
    key: Option<String>,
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
        Ok(Self {
            name: name.to_owned(),
            key: key.map(str::to_owned),
        })
    }

    /// Position name (the block label).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `for_each` instance key, if this address names one instance of a set.
    #[must_use]
    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    /// Writes the display text into a canonical digest.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_display(self);
    }
}

impl Ord for ResourceAddress {
    fn cmp(&self, other: &Self) -> Ordering {
        // Equivalent to lexicographical ordering of `{name}` or `{name}["{key}"]`:
        // - `name` is validated as `[A-Za-z_][A-Za-z0-9_]*`, so it never contains `b'['` (0x5B).
        // - `key` is validated as `[A-Za-z0-9_-]{1..=64}`, so every byte is `>= b'-'` (0x2D),
        //   strictly greater than the closing quote `b'"'` (0x22).
        let a = self.name.as_bytes();
        let b = other.name.as_bytes();
        match a.len().cmp(&b.len()) {
            Ordering::Equal => match a.cmp(b) {
                Ordering::Equal => match (self.key.as_deref(), other.key.as_deref()) {
                    (None, None) => Ordering::Equal,
                    (None, Some(_)) => Ordering::Less,
                    (Some(_), None) => Ordering::Greater,
                    (Some(ka), Some(kb)) => ka.as_bytes().cmp(kb.as_bytes()),
                },
                ord => ord,
            },
            Ordering::Less => {
                if let Some((b_prefix, b_rest)) = b.split_at_checked(a.len()) {
                    match a.cmp(b_prefix) {
                        Ordering::Equal => {
                            if self.key.is_some() {
                                b_rest
                                    .first()
                                    .map_or(Ordering::Greater, |next_b| b'['.cmp(next_b))
                            } else {
                                Ordering::Less
                            }
                        }
                        ord => ord,
                    }
                } else {
                    a.cmp(b)
                }
            }
            Ordering::Greater => {
                if let Some((a_prefix, a_rest)) = a.split_at_checked(b.len()) {
                    match a_prefix.cmp(b) {
                        Ordering::Equal => {
                            if other.key.is_some() {
                                a_rest
                                    .first()
                                    .map_or(Ordering::Less, |next_a| next_a.cmp(&b'['))
                            } else {
                                Ordering::Greater
                            }
                        }
                        ord => ord,
                    }
                } else {
                    a.cmp(b)
                }
            }
        }
    }
}

impl PartialOrd for ResourceAddress {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl FromStr for ResourceAddress {
    type Err = IdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let malformed = || IdError::MalformedAddress(text.to_owned());
        let rest = text.strip_prefix(ADDRESS_PREFIX).ok_or_else(malformed)?;
        let Some((name, index)) = rest.split_once('[') else {
            return Self::new(rest, None);
        };
        let (key, tail) = index
            .strip_prefix('"')
            .and_then(|quoted| quoted.split_once('"'))
            .ok_or_else(malformed)?;
        if tail != "]" {
            return Err(malformed());
        }
        Self::new(name, Some(key))
    }
}

impl fmt::Display for ResourceAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ADDRESS_PREFIX}{}", self.name)?;
        if let Some(key) = &self.key {
            write!(f, "[\"{key}\"]")?;
        }
        Ok(())
    }
}

impl Serialize for ResourceAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ResourceAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(de::Error::custom)
    }
}

/// `[A-Za-z_][A-Za-z0-9_]*`.
fn is_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// 1 to [`MAX_INSTANCE_KEY_LEN`] characters of `[A-Za-z0-9_-]`.
fn is_instance_key(key: &str) -> bool {
    (1..=MAX_INSTANCE_KEY_LEN).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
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
}

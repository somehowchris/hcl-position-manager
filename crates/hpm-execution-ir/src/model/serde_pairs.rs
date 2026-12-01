//! Serde codec for a `BTreeMap` whose keys are not strings (design §4 "JSON-safe maps").
//!
//! JSON objects have string keys only, so a map keyed by a tuple, a struct, an address, a
//! `U256`, a chain or an asset is written as a list of `[key, value]` pairs in ascending key
//! order. Reading accepts the pairs in any order and refuses a repeated key, which a plain
//! `collect` into a map would let overwrite the earlier value silently. A map keyed by text
//! stays a JSON object and is read through [`unique_object`], which refuses a repeated key the
//! same way.
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! #[derive(serde::Serialize, serde::Deserialize)]
//! struct Totals {
//!     #[serde(with = "hpm_execution_ir::model::serde_pairs")]
//!     by_pair: BTreeMap<(u8, u8), u64>,
//! }
//!
//! let totals = Totals { by_pair: BTreeMap::from([((2, 1), 7), ((1, 9), 3)]) };
//! let text = serde_json::to_string(&totals)?;
//! assert_eq!(text, r#"{"by_pair":[[[1,9],3],[[2,1],7]]}"#);
//! assert!(serde_json::from_str::<Totals>(r#"{"by_pair":[[[1,9],3],[[1,9],4]]}"#).is_err());
//! # Ok::<(), serde_json::Error>(())
//! ```

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Writes `map` as a list of `[key, value]` pairs in ascending key order.
///
/// # Errors
///
/// Returns the serializer's error if a key or value fails to serialise.
pub fn serialize<K, V, S>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
where
    K: Serialize,
    V: Serialize,
    S: Serializer,
{
    serializer.collect_seq(map)
}

/// Reads a list of `[key, value]` pairs, in any order, into a map.
///
/// # Errors
///
/// Returns a deserialisation error if the input is not a list of pairs or names a key twice.
pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
where
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    deserializer.deserialize_seq(PairsVisitor(PhantomData))
}

/// Builds the map pair by pair, so a repeated key fails at the pair that repeats it.
struct PairsVisitor<K, V>(PhantomData<fn() -> (K, V)>);

impl<'de, K, V> Visitor<'de> for PairsVisitor<K, V>
where
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    type Value = BTreeMap<K, V>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of [key, value] pairs with distinct keys")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut map = BTreeMap::new();
        while let Some((key, value)) = seq.next_element::<(K, V)>()? {
            let position = map.len();
            match map.entry(key) {
                Entry::Vacant(slot) => {
                    slot.insert(value);
                }
                Entry::Occupied(_) => {
                    return Err(de::Error::custom(format_args!(
                        "pair {position} repeats an earlier key"
                    )));
                }
            }
        }
        Ok(map)
    }
}

pub mod unique_object {
    //! Reads a JSON object into a `BTreeMap`, refusing a repeated key.
    //!
    //! serde's own map visitor keeps the last value of a repeated key. Every model map keyed by
    //! text is read with `#[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]`
    //! and written as a plain object.
    //!
    //! ```
    //! use std::collections::BTreeMap;
    //!
    //! #[derive(serde::Deserialize)]
    //! struct Named {
    //!     #[serde(deserialize_with = "hpm_execution_ir::model::serde_pairs::unique_object::deserialize")]
    //!     by_name: BTreeMap<String, u64>,
    //! }
    //!
    //! assert!(serde_json::from_str::<Named>(r#"{"by_name":{"a":1,"b":2}}"#).is_ok());
    //! assert!(serde_json::from_str::<Named>(r#"{"by_name":{"a":1,"a":2}}"#).is_err());
    //! ```

    use std::collections::BTreeMap;
    use std::collections::btree_map::Entry;
    use std::fmt;
    use std::marker::PhantomData;

    use serde::de::{self, MapAccess, Visitor};
    use serde::{Deserialize, Deserializer};

    /// Reads a JSON object into a map.
    ///
    /// # Errors
    ///
    /// Returns a deserialisation error if the input is not an object or names a key twice.
    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }

    /// Builds the map entry by entry, so a repeated key fails at the entry that repeats it.
    struct ObjectVisitor<K, V>(PhantomData<fn() -> (K, V)>);

    impl<'de, K, V> Visitor<'de> for ObjectVisitor<K, V>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object with distinct keys")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut map = BTreeMap::new();
            while let Some((key, value)) = access.next_entry::<K, V>()? {
                let position = map.len();
                match map.entry(key) {
                    Entry::Vacant(slot) => {
                        slot.insert(value);
                    }
                    Entry::Occupied(_) => {
                        return Err(de::Error::custom(format_args!(
                            "entry {position} repeats an earlier key"
                        )));
                    }
                }
            }
            Ok(map)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, U256, address};
    use proptest::prelude::*;
    use serde::{Deserialize, Serialize};

    use crate::model::json::{refuses, round_trip};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Keyed {
        #[serde(with = "super")]
        map: BTreeMap<(Address, U256), u64>,
    }

    const LOW: Address = address!("0x00000000000000000000000000000000000000a1");
    const HIGH: Address = address!("0x00000000000000000000000000000000000000b2");

    #[test]
    fn serde_pairs_writes_sorted_pairs() {
        let keyed = Keyed {
            map: BTreeMap::from([((HIGH, U256::from(1)), 2), ((LOW, U256::from(9)), 3)]),
        };
        let text = serde_json::to_string(&keyed).expect("serialises");
        assert_eq!(
            text,
            format!(r#"{{"map":[[["{LOW}","0x9"],3],[["{HIGH}","0x1"],2]]}}"#).to_lowercase()
        );
        assert_eq!(round_trip(&keyed), keyed);
    }

    #[test]
    fn serde_pairs_accepts_any_pair_order() {
        let text = format!(r#"{{"map":[[["{HIGH}","0x1"],2],[["{LOW}","0x9"],3]]}}"#);
        let keyed: Keyed = serde_json::from_str(&text).expect("deserialises");
        assert_eq!(keyed.map.len(), 2);
    }

    #[test]
    fn serde_pairs_refuses_a_repeated_key_and_a_json_object() {
        assert!(refuses::<Keyed>(&format!(
            r#"{{"map":[[["{LOW}","0x1"],2],[["{LOW}","0x1"],3]]}}"#
        )));
        assert!(refuses::<Keyed>(r#"{"map":{"a":1}}"#));
        assert!(refuses::<Keyed>(r#"{"map":[[1,2,3]]}"#));
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Named {
        #[serde(deserialize_with = "super::unique_object::deserialize")]
        map: BTreeMap<String, u64>,
    }

    #[test]
    fn serde_pairs_unique_object_refuses_a_repeated_key() {
        let named = Named {
            map: BTreeMap::from([("b".to_owned(), 2), ("a".to_owned(), 1)]),
        };
        assert_eq!(
            serde_json::to_string(&named).expect("serialises"),
            r#"{"map":{"a":1,"b":2}}"#
        );
        assert_eq!(round_trip(&named), named);
        let unordered: Named = serde_json::from_str(r#"{"map":{"b":2,"a":1}}"#).expect("reads");
        assert_eq!(unordered, named);
        assert!(refuses::<Named>(r#"{"map":{"a":1,"b":2,"a":3}}"#));
        assert!(refuses::<Named>(r#"{"map":[["a",1]]}"#));
    }

    proptest! {
        #[test]
        fn serde_pairs_round_trips_any_map(
            map in proptest::collection::btree_map((any::<[u8; 20]>(), any::<u64>()), any::<u64>(), 0..8),
        ) {
            let keyed = Keyed {
                map: map
                    .into_iter()
                    .map(|((addr, id), value)| ((Address::from(addr), U256::from(id)), value))
                    .collect(),
            };
            prop_assert_eq!(round_trip(&keyed), keyed);
        }
    }
}

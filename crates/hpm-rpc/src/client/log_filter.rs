//! `eth_getLogs` filter with a fixed value order.
//!
//! Alloy keeps addresses and topics in hash sets, whose order changes with every process. The
//! gateway caches by request text, so the same scan would never find its own earlier answer.

use alloy_primitives::{Address, B256};
use alloy_rpc_types_eth::{Filter, FilterBlockOption};
use serde::ser::{Serialize, SerializeStruct, Serializer};

/// A [`Filter`] that serializes its addresses and the values of each topic in ascending order.
///
/// Apart from the order, the JSON is the same as alloy's. A node treats the values of one list as
/// alternatives, so their order never changes which logs match.
#[derive(Clone, Debug)]
pub(super) struct Ordered {
    pub(super) block_option: FilterBlockOption,
    addresses: Vec<Address>,
    topics: [Vec<B256>; 4],
}

impl Ordered {
    pub(super) fn new(filter: &Filter) -> Self {
        Self {
            block_option: filter.block_option,
            addresses: ascending(filter.address.iter()),
            topics: filter
                .topics
                .each_ref()
                .map(|topic| ascending(topic.iter())),
        }
    }
}

fn ascending<'a, T: Copy + Ord + 'a>(values: impl Iterator<Item = &'a T>) -> Vec<T> {
    let mut values: Vec<T> = values.copied().collect();
    values.sort_unstable();
    values
}

/// Writes no value as `null` (any), one value on its own, and several as an array.
struct AnyOf<'a, T>(&'a [T]);

impl<T: Serialize> Serialize for AnyOf<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            [] => serializer.serialize_none(),
            [value] => value.serialize(serializer),
            values => values.serialize(serializer),
        }
    }
}

impl Serialize for Ordered {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_struct("Filter", 4)?;
        match &self.block_option {
            FilterBlockOption::Range {
                from_block,
                to_block,
            } => {
                if let Some(from_block) = from_block {
                    out.serialize_field("fromBlock", from_block)?;
                }
                if let Some(to_block) = to_block {
                    out.serialize_field("toBlock", to_block)?;
                }
            }
            FilterBlockOption::AtBlockHash(hash) => out.serialize_field("blockHash", hash)?,
        }
        if !self.addresses.is_empty() {
            out.serialize_field("address", &AnyOf(&self.addresses))?;
        }
        let used = self
            .topics
            .iter()
            .rposition(|topic| !topic.is_empty())
            .map_or(0, |last| last + 1);
        let topics: Vec<AnyOf<'_, B256>> = self
            .topics
            .iter()
            .take(used)
            .map(|topic| AnyOf(topic))
            .collect();
        out.serialize_field("topics", &topics)?;
        out.end()
    }
}

#[cfg(test)]
mod tests {
    use alloy_eips::BlockNumberOrTag;
    use serde_json::Value;

    use super::*;

    fn topic(byte: u8) -> B256 {
        B256::repeat_byte(byte)
    }

    #[test]
    fn json_differs_from_alloy_only_in_order() {
        let range = FilterBlockOption::Range {
            from_block: Some(BlockNumberOrTag::Number(7)),
            to_block: Some(BlockNumberOrTag::Latest),
        };
        let open = FilterBlockOption::Range {
            from_block: None,
            to_block: None,
        };
        let sets: [&[u8]; 3] = [&[], &[9], &[9, 1, 200, 30]];
        for block_option in [range, open, FilterBlockOption::AtBlockHash(topic(3))] {
            // Every mix of empty, single and multiple values over the address and four topics.
            for case in 0..3_usize.pow(5) {
                let pick = |place: u32| *sets.get(case / 3_usize.pow(place) % 3).unwrap();
                let values = |place| pick(place).iter().copied().map(topic).collect();
                let filter = Filter {
                    block_option,
                    address: pick(0).iter().copied().map(Address::repeat_byte).collect(),
                    topics: [values(1), values(2), values(3), values(4)],
                };
                let ours = serde_json::to_value(Ordered::new(&filter)).unwrap();
                let mut alloys = serde_json::to_value(&filter).unwrap();
                let mut lists = Vec::new();
                for (name, value) in alloys.as_object_mut().unwrap() {
                    match name.as_str() {
                        "address" => lists.push(value),
                        "topics" => lists.extend(value.as_array_mut().unwrap()),
                        _ => {}
                    }
                }
                for list in lists.into_iter().filter_map(Value::as_array_mut) {
                    list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                }
                assert_eq!(ours, alloys);
                assert_eq!(serde_json::from_value::<Filter>(ours).unwrap(), filter);
            }
        }
    }
}

//! Reads: what the sans-IO observation planner asks the runtime to fetch at a pinned block,
//! and the ABI values it decodes from the answers (design §4.2 "Observation").

use std::fmt;

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use hpm_domain::{BlockRef, CanonicalWriter, Chain, UnavailableReason};
use serde::{Deserialize, Serialize};

use super::WriteCanonical;

/// The reads of one round for one chain, all at one pinned block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBatch {
    /// Chain the reads go to.
    pub chain: Chain,
    /// Block every read is pinned to.
    pub block: BlockRef,
    /// Reads, deduplicated by id.
    pub calls: Vec<ReadCall>,
}

/// One read and its identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCall {
    /// `H(chain, kind)`: equal for equal reads, whichever resource asked.
    pub id: ReadCallId,
    /// What to read.
    pub kind: ReadKind,
}

impl ReadCall {
    /// A read with its id computed from `chain` and `kind`.
    #[must_use]
    pub fn new(chain: Chain, kind: ReadKind) -> Self {
        Self {
            id: ReadCallId::of(chain, &kind),
            kind,
        }
    }
}

/// Identity of one read: `H("hpm.dev/v2/read-call", chain id, kind, target, calldata or slot)`.
///
/// Two resources that need the same value share one read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReadCallId(pub B256);

impl ReadCallId {
    /// The id of reading `kind` on `chain`.
    #[must_use]
    pub fn of(chain: Chain, kind: &ReadKind) -> Self {
        let mut w = CanonicalWriter::new("hpm.dev/v2/read-call");
        chain.write_canonical(&mut w);
        kind.write_canonical(&mut w);
        Self(w.finalize())
    }
}

impl fmt::Display for ReadCallId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl WriteCanonical for ReadCallId {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_b256(self.0);
    }
}

/// What a read fetches.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of pinned RPC reads the runtime executes (design §5.3.1)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadKind {
    /// `eth_call`.
    EthCall {
        /// Called contract.
        target: Address,
        /// ABI-encoded call.
        calldata: Bytes,
    },
    /// `eth_getCode`.
    Code {
        /// Account read.
        address: Address,
    },
    /// The native balance.
    NativeBalance {
        /// Account read.
        address: Address,
    },
    /// `eth_getTransactionCount`.
    Nonce {
        /// Account read.
        address: Address,
    },
    /// `eth_getStorageAt`.
    Storage {
        /// Contract read.
        address: Address,
        /// Storage slot.
        slot: B256,
    },
    /// `eth_getLogs` from `from_block` through the pinned block, range-checked as canonical.
    Logs {
        /// Emitting contract.
        address: Address,
        /// Topic filter; `None` matches any topic. Boxed so rare `Logs` variants do not bloat
        /// every `ReadKind` and `ReadCall` by 104 bytes.
        topics: Box<[Option<B256>; 4]>,
        /// First block scanned.
        from_block: u64,
    },
}

impl WriteCanonical for ReadKind {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::EthCall { target, calldata } => {
                w.write_u8(0).write_address(*target).write_bytes(calldata);
            }
            Self::Code { address } => {
                w.write_u8(1).write_address(*address);
            }
            Self::NativeBalance { address } => {
                w.write_u8(2).write_address(*address);
            }
            Self::Nonce { address } => {
                w.write_u8(3).write_address(*address);
            }
            Self::Storage { address, slot } => {
                w.write_u8(4).write_address(*address).write_b256(*slot);
            }
            Self::Logs {
                address,
                topics,
                from_block,
            } => {
                w.write_u8(5).write_address(*address);
                for topic in topics.as_ref() {
                    topic.write_canonical(w);
                }
                w.write_u64(*from_block);
            }
        }
    }
}

/// The raw answer to one read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadResult {
    /// The read answered.
    pub id: ReadCallId,
    /// Its outcome.
    pub outcome: ReadOutcome,
}

/// Outcome of one read.
#[expect(
    clippy::exhaustive_enums,
    reason = "a read returns, reverts or is unavailable"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadOutcome {
    /// Return data (or code, balance, nonce, slot or encoded logs).
    Returned(Bytes),
    /// The call reverted with this data.
    Reverted(Bytes),
    /// The read failed; never read as zero.
    Unavailable(UnavailableReason),
}

/// A decoded ABI value.
#[expect(clippy::exhaustive_enums, reason = "closed Solidity ABI value kinds")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AbiValue {
    /// `bool`.
    Bool(bool),
    /// `uintN`, with its bit width.
    Uint(U256, u16),
    /// `intN`, with its bit width.
    Int(I256, u16),
    /// `address`.
    Address(Address),
    /// `bytesN`, left-aligned, with its byte width.
    FixedBytes(B256, u8),
    /// `bytes`.
    Bytes(Bytes),
    /// `string`.
    Text(String),
    /// `T[]` or `T[N]`.
    Array(Vec<Self>),
    /// A tuple, with each component's name if the ABI gives one.
    Tuple(Vec<(Option<String>, Self)>),
}

impl WriteCanonical for AbiValue {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Bool(value) => {
                w.write_u8(0);
                value.write_canonical(w);
            }
            Self::Uint(value, bits) => {
                w.write_u8(1).write_u256(*value).write_u16(*bits);
            }
            Self::Int(value, bits) => {
                w.write_u8(2);
                value.write_canonical(w);
                w.write_u16(*bits);
            }
            Self::Address(address) => {
                w.write_u8(3).write_address(*address);
            }
            Self::FixedBytes(value, size) => {
                w.write_u8(4).write_b256(*value).write_u8(*size);
            }
            Self::Bytes(bytes) => {
                w.write_u8(5).write_bytes(bytes);
            }
            Self::Text(text) => {
                w.write_u8(6).write_str(text);
            }
            Self::Array(items) => {
                w.write_u8(7);
                items.write_canonical(w);
            }
            Self::Tuple(components) => {
                w.write_u8(8);
                components.write_canonical(w);
            }
        }
    }
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use alloy_primitives::{address, b256};
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;

    use super::*;
    use crate::model::json::{refuses, round_trip};
    use crate::model::strategies::{address, b256, bytes, text, u256};

    const TARGET: Address = address!("0x00000000000000000000000000000000000000a1");

    pub(in crate::model) fn abi_value() -> impl Strategy<Value = AbiValue> {
        let leaf = prop_oneof![
            any::<bool>().prop_map(AbiValue::Bool),
            (u256(), any::<u16>()).prop_map(|(value, bits)| AbiValue::Uint(value, bits)),
            (any::<[u8; 32]>(), any::<u16>()).prop_map(|(raw, bits)| AbiValue::Int(
                I256::from_raw(U256::from_be_bytes(raw)),
                bits
            )),
            address().prop_map(AbiValue::Address),
            (b256(), any::<u8>()).prop_map(|(value, size)| AbiValue::FixedBytes(value, size)),
            bytes().prop_map(AbiValue::Bytes),
            text().prop_map(AbiValue::Text),
        ];
        leaf.prop_recursive(3, 16, 4, |inner| {
            prop_oneof![
                vec(inner.clone(), 0..4).prop_map(AbiValue::Array),
                vec((option::of(text()), inner), 0..4).prop_map(AbiValue::Tuple),
            ]
        })
    }

    /// One read of every kind.
    pub(in crate::model) fn every_read_kind() -> Vec<ReadKind> {
        vec![
            ReadKind::EthCall {
                target: TARGET,
                calldata: Bytes::from_static(&[0x70, 0xa0, 0x82, 0x31]),
            },
            ReadKind::Code { address: TARGET },
            ReadKind::NativeBalance { address: TARGET },
            ReadKind::Nonce { address: TARGET },
            ReadKind::Storage {
                address: TARGET,
                slot: B256::repeat_byte(0x01),
            },
            ReadKind::Logs {
                address: TARGET,
                topics: Box::new([Some(B256::repeat_byte(0x02)), None, Some(B256::ZERO), None]),
                from_block: 64_184_800,
            },
        ]
    }

    proptest! {
        #[test]
        fn model_read_abi_value_round_trips(value in abi_value()) {
            prop_assert_eq!(round_trip(&value), value);
        }
    }

    #[test]
    fn model_read_kinds_and_results_round_trip() {
        for kind in every_read_kind() {
            let call = ReadCall::new(Chain::Base, kind);
            assert_eq!(round_trip(&call), call);
            for outcome in [
                ReadOutcome::Returned(Bytes::from_static(&[1, 2])),
                ReadOutcome::Reverted(Bytes::new()),
                ReadOutcome::Unavailable(UnavailableReason::RpcTimeout),
            ] {
                let result = ReadResult {
                    id: call.id,
                    outcome,
                };
                assert_eq!(round_trip(&result), result);
            }
        }
        let batch = ReadBatch {
            chain: Chain::Base,
            block: BlockRef {
                chain: Chain::Base,
                number: 64_184_800,
                hash: B256::repeat_byte(0x0a),
                parent_hash: B256::repeat_byte(0x0b),
                state_root: B256::repeat_byte(0x0c),
                timestamp: 1_794_000_000,
            },
            calls: every_read_kind()
                .into_iter()
                .map(|kind| ReadCall::new(Chain::Base, kind))
                .collect(),
        };
        assert_eq!(round_trip(&batch), batch);
    }

    #[test]
    fn model_read_call_id_golden() {
        let id = ReadCallId::of(
            Chain::Base,
            &ReadKind::Storage {
                address: TARGET,
                slot: B256::ZERO,
            },
        );
        let mut manual = CanonicalWriter::new("hpm.dev/v2/read-call");
        manual
            .write_u64(8453)
            .write_u8(4)
            .write_address(TARGET)
            .write_b256(B256::ZERO);
        assert_eq!(id.0, manual.finalize());
        assert_eq!(
            id.0,
            b256!("0x74ac17b9bf9e90b483d0a54ead4a96a2e091063a6a64edb3764f5fb77623fbec")
        );
    }

    #[test]
    fn model_read_refuses_unknown_shapes() {
        assert!(refuses::<ReadKind>(
            r#"{"code":{"address":"0x00000000000000000000000000000000000000a1","slot":"0x01"}}"#
        ));
        assert!(refuses::<ReadKind>(r#"{"trace":{}}"#));
        assert!(refuses::<ReadOutcome>(r#"{"unavailable":"gave_up"}"#));
    }

    #[test]
    fn model_read_kind_and_read_call_sizes_stay_compact() {
        assert!(
            size_of::<ReadKind>() <= 64,
            "ReadKind must stay <= 64 bytes (got {} bytes)",
            size_of::<ReadKind>()
        );
        assert!(
            size_of::<ReadCall>() <= 96,
            "ReadCall must stay <= 96 bytes (got {} bytes)",
            size_of::<ReadCall>()
        );
    }

    #[test]
    fn model_read_logs_boxed_topics_preserves_wire_json_and_canonical_id_parity() {
        let topic0 = B256::repeat_byte(0x02);
        let topic2 = B256::ZERO;
        let kind = ReadKind::Logs {
            address: TARGET,
            topics: Box::new([Some(topic0), None, Some(topic2), None]),
            from_block: 64_184_800,
        };

        let expected_json = format!(
            r#"{{"logs":{{"address":"{TARGET:#x}","topics":["{topic0:#x}",null,"{topic2:#x}",null],"from_block":64184800}}}}"#
        );
        let actual_json = serde_json::to_string(&kind).ok();
        assert_eq!(
            actual_json.as_deref(),
            Some(expected_json.as_str()),
            "boxed ReadKind::Logs topics must serialize to the exact flat JSON array wire format"
        );
        let decoded: Option<ReadKind> = serde_json::from_str(&expected_json).ok();
        assert_eq!(
            decoded,
            Some(kind.clone()),
            "flat JSON topics array must deserialize cleanly into boxed ReadKind::Logs"
        );

        let id = ReadCallId::of(Chain::Base, &kind);
        let mut manual = CanonicalWriter::new("hpm.dev/v2/read-call");
        manual.write_u64(8453).write_u8(5).write_address(TARGET);
        Some(topic0).write_canonical(&mut manual);
        Option::<B256>::None.write_canonical(&mut manual);
        Some(topic2).write_canonical(&mut manual);
        Option::<B256>::None.write_canonical(&mut manual);
        manual.write_u64(64_184_800);
        assert_eq!(
            id.0,
            manual.finalize(),
            "ReadCallId BLAKE3 digest for boxed ReadKind::Logs must stay bit-identical"
        );
    }
}

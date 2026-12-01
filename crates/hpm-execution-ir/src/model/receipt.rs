//! Receipt rules: how a step's logs are read back into bound ids, proceeds and residual
//! earmarks (design §4.2 "Receipt rules").
//!
//! Data only. `hpm-hcl` compiles the rules, `hpm-runtime` persists them in the pending record,
//! and one pure decoder (`model::receipt_decode`, PR-40) serves both settlement and simulation.

use std::collections::BTreeMap;

use alloy_json_abi::Event;
use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, PolicyId, ResourceAddress};
use serde::{Deserialize, Serialize};

use super::{AbiValue, BucketId, serde_pairs};

/// How one step's receipt is read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRules {
    /// The id a create mints, if it binds one.
    pub binds: Option<IdBindingRule>,
    /// Proceed events.
    pub yields: Vec<YieldRule>,
    /// Swap outputs whose surplus becomes a residual earmark.
    pub outputs: Vec<OutputRule>,
}

/// The ERC-721 `Transfer(0, to, id)` a create emits: exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdBindingRule {
    /// The collection.
    pub emitter: Address,
    /// The receiver (the holder).
    pub to: Address,
}

/// One kind of proceed event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YieldRule {
    /// The harvested position.
    pub source: ResourceAddress,
    /// The policy that splits the proceeds, if any.
    pub policy: Option<PolicyId>,
    /// The event, from a manifest ABI.
    pub event: Event,
    /// Accepted emitters, each with the origin it attributes proceeds to.
    #[serde(with = "serde_pairs")]
    pub emitters: BTreeMap<Address, Address>,
    /// Field values an event must have (for example `tokenId = id`).
    pub filter: Vec<(String, AbiValue)>,
    /// Field naming the token, if the event carries it.
    pub asset_field: Option<String>,
    /// Field carrying the amount.
    pub amount_field: String,
    /// Token whose value is booked as the native asset.
    pub native_alias: Option<Address>,
    /// Token of each `(emitter, program id)`.
    #[serde(with = "serde_pairs")]
    pub program_assets: BTreeMap<(Address, U256), AssetId>,
}

/// A swap output whose surplus over the enforced minimum becomes a residual earmark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputRule {
    /// The output token.
    pub token: AssetId,
    /// Its receiver.
    pub to: Address,
    /// The bucket the swap spends.
    pub bucket: BucketId,
    /// The enforced minimum.
    pub enforced_min: U256,
}

/// One proceed read from a receipt or a simulated trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proceed {
    /// The harvested position.
    pub source: ResourceAddress,
    /// The origin it is attributed to.
    pub origin: Address,
    /// The asset.
    pub asset: AssetId,
    /// The amount.
    pub amount: U256,
    /// Index of the log.
    pub log_index: u32,
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use alloy_primitives::{B256, address};
    use hpm_domain::Chain;

    use super::*;
    use crate::model::json::{refuses, round_trip};

    const EMITTER: Address = address!("0x00000000000000000000000000000000000000a1");
    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");

    fn source() -> ResourceAddress {
        ResourceAddress::new("stake", None).expect("valid")
    }

    /// Receipt rules touching every receipt type.
    pub(in crate::model) fn receipt_rules() -> ReceiptRules {
        let event = Event::parse(
            "event ClaimRewards(address indexed from, address indexed reward, uint256 amount)",
        )
        .expect("valid event");
        ReceiptRules {
            binds: Some(IdBindingRule {
                emitter: EMITTER,
                to: HOLDER,
            }),
            yields: vec![YieldRule {
                source: source(),
                policy: Some(PolicyId(B256::repeat_byte(0x0d))),
                event,
                emitters: BTreeMap::from([(EMITTER, HOLDER)]),
                filter: vec![("from".into(), AbiValue::Address(HOLDER))],
                asset_field: Some("reward".into()),
                amount_field: "amount".into(),
                native_alias: Some(EMITTER),
                program_assets: BTreeMap::from([(
                    (EMITTER, U256::from(3_u8)),
                    AssetId::native(Chain::Base),
                )]),
            }],
            outputs: vec![OutputRule {
                token: AssetId::erc20(Chain::Base, EMITTER),
                to: HOLDER,
                bucket: BucketId(B256::repeat_byte(0x0b)),
                enforced_min: U256::from(9_u8),
            }],
        }
    }

    #[test]
    fn model_receipt_rules_round_trip() {
        let rules = receipt_rules();
        assert_eq!(round_trip(&rules), rules);
        assert_eq!(
            round_trip(&ReceiptRules::default()),
            ReceiptRules::default()
        );
        let proceed = Proceed {
            source: source(),
            origin: EMITTER,
            asset: AssetId::native(Chain::Base),
            amount: U256::from(12_u8),
            log_index: 4,
        };
        assert_eq!(round_trip(&proceed), proceed);
    }

    #[test]
    fn model_receipt_rules_refuse_repeated_emitters() {
        let rules = receipt_rules();
        let text = serde_json::to_string(&rules).expect("serialises");
        let pair = format!(r#"[["{EMITTER}","{HOLDER}"]]"#).to_lowercase();
        assert!(text.contains(&pair), "{text}");
        let repeated = text.replacen(
            &pair,
            &format!(r#"[["{EMITTER}","{HOLDER}"],["{EMITTER}","{EMITTER}"]]"#).to_lowercase(),
            1,
        );
        assert!(refuses::<ReceiptRules>(&repeated));
    }
}

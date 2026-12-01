//! Resource specs: the data part of a provider `resource` block that `hpm-flow` needs to diff
//! and plan without reading HCL (design §4.2 "Resource specs").
//!
//! Every yes/no property is a two-variant enum, so a spec can never hold an ambiguous `bool`.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::U256;
use hpm_domain::{Bps, Chain, ResourceTypeRef};
use serde::{Deserialize, Serialize};

use super::{AttrName, serde_pairs};

/// Specs of every resource a strategy's providers declare, by type.
///
/// The key is a struct, which `serde_json` cannot write as an object key: every field of this
/// type needs `#[serde(with = "serde_pairs")]`, or serialising it fails at run time with "key
/// must be a string".
pub type ResourceSpecs = BTreeMap<ResourceTypeRef, ResourceSpec>;

/// The plan-relevant declaration of one provider resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    /// The resource this spec describes.
    pub type_ref: ResourceTypeRef,
    /// How an instance's on-chain identity is obtained.
    pub identity: IdentityKind,
    /// Whether instances are fungible balances or individual tokens.
    pub fungibility: Fungibility,
    /// Chains the resource is available on.
    pub chains: BTreeSet<Chain>,
    /// Schema attributes by name.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub attrs: BTreeMap<AttrName, AttrSpec>,
    /// Actions the resource declares.
    pub transitions: BTreeSet<TransitionKey>,
    /// Attributes each action leaves to be updated next.
    #[serde(with = "serde_pairs")]
    pub followed_by: BTreeMap<TransitionKey, Vec<AttrName>>,
    /// What removing a position does.
    pub destroy: DestroyMode,
    /// Whether the resource declares `absorbs` (its value is per instance).
    pub absorbs: AbsorbsDecl,
    /// Whether `observe.discover` exists (required for a bound resource with `create`, DD-40).
    pub discovery: Discovery,
    /// Whether the schema accepts `initial`.
    pub initial: InitialPolicy,
    /// How `initial` funding is split.
    pub funding: FundingMode,
}

/// Whether instances are fungible balances or individual tokens.
#[expect(clippy::exhaustive_enums, reason = "a resource is fungible or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fungibility {
    /// A balance: whole-balance rules apply.
    Fungible,
    /// An individual token (for example an ERC-721 position).
    NonFungible,
}

/// Whether a resource declares `absorbs`.
#[expect(clippy::exhaustive_enums, reason = "absorbs is declared or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbsorbsDecl {
    /// Declared; the absorbed asset is evaluated per instance.
    Declared,
    /// Not declared: the resource cannot receive distributed proceeds.
    Undeclared,
}

/// Whether a resource declares `observe.discover`.
#[expect(clippy::exhaustive_enums, reason = "discover is declared or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Discovery {
    /// Declared.
    Declared,
    /// Not declared.
    Absent,
}

/// Whether a resource schema accepts `initial`.
#[expect(clippy::exhaustive_enums, reason = "initial is accepted or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialPolicy {
    /// The schema declares `initial`.
    Accepted,
    /// It does not (`E1207`).
    Refused,
}

/// How a resource's `initial` funding is split.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed funding grammar (design §3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FundingMode {
    /// One asset funds the position.
    Single,
    /// A concentrated-liquidity pair, split at the pinned price (DD-21).
    ClmmPair,
}

/// How an instance's on-chain identity is obtained.
#[expect(clippy::exhaustive_enums, reason = "identity is derived or bound")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    /// Derived from identity attributes (for example a vault and the holder).
    Derived,
    /// Bound to an id minted by `create` or imported (for example an NFT id).
    Bound,
}

/// Declaration of one schema attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttrSpec {
    /// What the attribute is for.
    pub role: AttrRole,
    /// How it is compared with the observation.
    pub kind: AttrKind,
    /// Whether a position must declare it.
    pub required: bool,
}

/// What a schema attribute is for.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed attribute roles (design §3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttrRole {
    /// Part of the instance's identity; a change replaces the instance.
    Identity,
    /// A target the engine converges to.
    Target,
    /// Owned by a policy.
    Policy,
}

/// How a schema attribute's drift is computed.
#[expect(clippy::exhaustive_enums, reason = "closed attribute comparison kinds")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AttrKind {
    /// An amount, compared with a tolerance.
    Quantity {
        /// Drift tolerance.
        tolerance_bps: Bps,
        /// Smallest change worth a transaction.
        min_change: U256,
        /// Whether the amount grows by itself (DD-30).
        accrual: Accrual,
    },
    /// A weight map, compared entry by entry.
    Weights {
        /// Drift tolerance per entry.
        tolerance_bps: Bps,
        /// Most entries the schema allows.
        max_items: u16,
    },
    /// Compared for equality: asset, address, flag, enum, object, tick range or pool key.
    Exact,
    /// Drift computed by the provider's `drift` block.
    Term,
}

/// Whether a quantity grows by itself.
#[expect(clippy::exhaustive_enums, reason = "closed accrual grammar (DD-30)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accrual {
    /// It accrues (an interest-bearing balance): surplus never triggers a decrease.
    Up,
    /// It does not.
    None,
}

/// What removing a position block does.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed destroy grammar (design §3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestroyMode {
    /// Run the resource's `destroy` action.
    Action,
    /// Stop managing the position and leave it on chain.
    Unmanage,
}

/// A provider action, by kind.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed provider action kinds (design §3.3)"
)]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TransitionKey {
    /// `action "create"`.
    Create,
    /// `action "increase"`.
    Increase,
    /// `action "decrease"`.
    Decrease,
    /// `action "update" "<attr>"`.
    Update(AttrName),
    /// `action "harvest"`.
    Harvest,
    /// `action "destroy"`.
    Destroy,
}

#[cfg(test)]
mod tests {
    use proptest::collection::{btree_map, btree_set, vec};
    use proptest::prelude::*;

    use super::*;
    use crate::model::json::{refuses, round_trip};
    use crate::model::strategies::{attr_name, bps, chain, type_ref, u256};

    /// `ResourceSpecs` as a field, the way consumers embed it.
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Library {
        #[serde(with = "serde_pairs")]
        specs: ResourceSpecs,
    }

    fn transition_key() -> impl Strategy<Value = TransitionKey> {
        prop_oneof![
            Just(TransitionKey::Create),
            Just(TransitionKey::Increase),
            Just(TransitionKey::Decrease),
            attr_name().prop_map(TransitionKey::Update),
            Just(TransitionKey::Harvest),
            Just(TransitionKey::Destroy),
        ]
    }

    fn attr_kind() -> impl Strategy<Value = AttrKind> {
        prop_oneof![
            (
                bps(),
                u256(),
                prop_oneof![Just(Accrual::Up), Just(Accrual::None)]
            )
                .prop_map(|(tolerance_bps, min_change, accrual)| AttrKind::Quantity {
                    tolerance_bps,
                    min_change,
                    accrual,
                }),
            (bps(), any::<u16>()).prop_map(|(tolerance_bps, max_items)| AttrKind::Weights {
                tolerance_bps,
                max_items,
            }),
            Just(AttrKind::Exact),
            Just(AttrKind::Term),
        ]
    }

    fn attr_spec() -> impl Strategy<Value = AttrSpec> {
        (
            prop_oneof![
                Just(AttrRole::Identity),
                Just(AttrRole::Target),
                Just(AttrRole::Policy)
            ],
            attr_kind(),
            any::<bool>(),
        )
            .prop_map(|(role, kind, required)| AttrSpec {
                role,
                kind,
                required,
            })
    }

    fn resource_spec() -> impl Strategy<Value = ResourceSpec> {
        (
            type_ref(),
            (
                prop_oneof![Just(IdentityKind::Derived), Just(IdentityKind::Bound)],
                prop_oneof![Just(Fungibility::Fungible), Just(Fungibility::NonFungible)],
                prop_oneof![Just(DestroyMode::Action), Just(DestroyMode::Unmanage)],
                prop_oneof![Just(AbsorbsDecl::Declared), Just(AbsorbsDecl::Undeclared)],
                prop_oneof![Just(Discovery::Declared), Just(Discovery::Absent)],
                prop_oneof![Just(InitialPolicy::Accepted), Just(InitialPolicy::Refused)],
                prop_oneof![Just(FundingMode::Single), Just(FundingMode::ClmmPair)],
            ),
            btree_set(chain(), 0..3),
            btree_map(attr_name(), attr_spec(), 0..4),
            btree_set(transition_key(), 0..4),
            btree_map(transition_key(), vec(attr_name(), 0..3), 0..3),
        )
            .prop_map(
                |(type_ref, flags, chains, attrs, transitions, followed_by)| ResourceSpec {
                    type_ref,
                    identity: flags.0,
                    fungibility: flags.1,
                    chains,
                    attrs,
                    transitions,
                    followed_by,
                    destroy: flags.2,
                    absorbs: flags.3,
                    discovery: flags.4,
                    initial: flags.5,
                    funding: flags.6,
                },
            )
    }

    proptest! {
        #[test]
        fn model_resource_spec_round_trips(spec in resource_spec()) {
            prop_assert_eq!(round_trip(&spec), spec);
        }

        #[test]
        fn model_resource_specs_round_trip_as_pairs(specs in vec(resource_spec(), 0..3)) {
            let library = Library {
                specs: specs.into_iter().map(|spec| (spec.type_ref.clone(), spec)).collect(),
            };
            prop_assert_eq!(round_trip(&library), library);
        }

        #[test]
        fn model_resource_transition_key_round_trips(key in transition_key()) {
            prop_assert_eq!(round_trip(&key), key);
        }
    }

    #[test]
    fn model_resource_transition_key_json_forms() {
        let update = TransitionKey::Update(AttrName::new("term").expect("valid"));
        assert_eq!(
            serde_json::to_string(&update).expect("serialises"),
            r#"{"update":"term"}"#
        );
        assert_eq!(
            serde_json::to_string(&TransitionKey::Harvest).expect("serialises"),
            r#""harvest""#
        );
        assert!(refuses::<TransitionKey>(r#"{"update":"not-a-name"}"#));
        assert!(refuses::<TransitionKey>(r#""mint""#));
    }

    proptest! {
        #[test]
        fn model_resource_spec_refuses_a_repeated_attribute(spec in resource_spec()) {
            let text = serde_json::to_string(&spec).expect("serialises");
            if let Some((name, attr)) = spec.attrs.iter().next() {
                let attr = serde_json::to_string(attr).expect("serialises");
                let repeated =
                    text.replacen(r#""attrs":{"#, &format!(r#""attrs":{{"{name}":{attr},"#), 1);
                prop_assert!(refuses::<ResourceSpec>(&repeated), "{}", repeated);
            }
        }
    }

    #[test]
    fn model_resource_followed_by_needs_pairs() {
        // A newtype-variant key is not a JSON object key: the map must go through serde_pairs.
        let map = BTreeMap::from([(TransitionKey::Create, Vec::<AttrName>::new())]);
        assert!(serde_json::to_string(&map).is_ok());
        let keyed = BTreeMap::from([(
            TransitionKey::Update(AttrName::new("term").expect("valid")),
            Vec::<AttrName>::new(),
        )]);
        assert!(serde_json::to_string(&keyed).is_err());
    }
}

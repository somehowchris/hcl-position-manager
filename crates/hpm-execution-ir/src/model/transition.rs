//! Transitions: what `hpm-flow` asks a resource to do, and what `hpm-hcl` resolves it to
//! (design §4.2 "Transitions").

use alloy_primitives::{Address, U256};
use hpm_domain::{AssetId, Chain, PolicyId, ResourceAddress, ResourceTypeRef};
use serde::{Deserialize, Serialize};

use super::{AttrName, BucketId, Observed, ReadCallId, ReceiptRules, TransitionKey};

/// A transition the diff or a policy asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionRequest {
    /// The position.
    pub resource: ResourceAddress,
    /// The provider action.
    pub transition: TransitionKey,
    /// Why it is asked for.
    pub reason: ChangeReason,
    /// How much.
    pub quantity: RequestQuantity,
}

/// Why a transition is asked for.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed diff and policy causes (design §5.4)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeReason {
    /// The position is desired and absent.
    Create,
    /// An attribute drifted beyond its tolerance.
    Drift {
        /// The attribute.
        attr: AttrName,
    },
    /// An identity attribute changed: destroy, then create.
    Replace {
        /// The attribute.
        attr: AttrName,
    },
    /// The position is no longer desired.
    Destroy,
    /// An action's `followed_by` attribute is updated next.
    FollowUp {
        /// The action that leaves it.
        of: TransitionKey,
    },
    /// A compound policy is due.
    Policy {
        /// The policy version.
        policy: PolicyId,
        /// The distribution leg, if the transition spends one.
        leg: Option<u16>,
    },
}

/// The amount a transition request carries.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed request quantity kinds (DD-21)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestQuantity {
    /// No amount (harvest, update, destroy).
    None,
    /// The difference to the target.
    Delta(U256),
    /// A policy bucket's amount, known after routing.
    Bucket(BucketId),
    /// The whole observed amount.
    Whole(U256),
    /// The declared `initial` amount.
    Initial(U256),
    /// A concentrated-liquidity pair from `initial` or a drift.
    Pair {
        /// Amount of the first token.
        amount0: U256,
        /// Amount of the second token.
        amount1: U256,
    },
    /// A concentrated-liquidity pair funded by a policy bucket.
    PairBucket {
        /// The bucket.
        bucket: BucketId,
        /// Amount of the first token.
        amount0: U256,
        /// Amount of the second token.
        amount1: U256,
    },
}

/// The runtime's split of a pair request at the pinned price and reference prices (DD-21).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairSplit {
    /// Amount of the first token.
    pub amount0: U256,
    /// Amount of the second token.
    pub amount1: U256,
}

/// A transition resolved against its provider recipe at the pinned block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedTransition {
    /// The request it resolves.
    pub request: TransitionRequest,
    /// Chain it runs on.
    pub chain: Chain,
    /// Holder of the position.
    pub holder: Address,
    /// Assets it spends.
    pub consumes: Vec<FlowSpec>,
    /// Assets it yields.
    pub yields: Vec<YieldSpec>,
    /// Approvals its calls need.
    pub approvals: Vec<ApprovalSpec>,
    /// Evaluated preconditions.
    pub preconditions: Vec<PreconditionOutcome>,
    /// Evaluated time gate.
    pub gate: GateOutcome,
    /// Attributes to update after it.
    pub followed_by: Vec<AttrName>,
    /// Whether it completes in its own transaction.
    pub completion: Completion,
    /// What it locks, committed in the intent id (DD-46).
    pub reversibility: Reversibility,
    /// How its receipt is read.
    pub receipt_rules: ReceiptRules,
    /// The provider's gas estimate.
    pub gas_hint: u64,
    /// Where `hpm-hcl` finds the action to bind later.
    pub recipe: RecipeHandle,
}

/// An asset a transition spends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowSpec {
    /// The asset.
    pub asset: AssetId,
    /// The amount.
    pub amount: FlowAmount,
    /// Where the amount comes from (INV-DS-02; not in the intent id).
    pub source: AmountSource,
}

/// An exact amount or a bucket.
#[expect(clippy::exhaustive_enums, reason = "an amount is exact or a bucket")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FlowAmount {
    /// An exact amount.
    Exact(U256),
    /// A bucket's amount.
    Bucket(BucketId),
}

/// Provenance of an amount (INV-DS-02).
#[expect(clippy::exhaustive_enums, reason = "closed amount provenance kinds")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AmountSource {
    /// A declared attribute.
    Attribute {
        /// The attribute.
        attr: AttrName,
    },
    /// The declared `initial` amount.
    Initial,
    /// A pinned read.
    Read {
        /// The read.
        id: ReadCallId,
    },
    /// A named sans-IO quote.
    Quote {
        /// Quote name.
        name: String,
    },
    /// A simulated step's measured output.
    Simulated {
        /// The step.
        step: u16,
    },
    /// An earmark.
    Earmark,
    /// A projected proceed (DD-32).
    Projected,
    /// A recipe expression over the sources above.
    Derived,
}

/// An asset a transition yields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YieldSpec {
    /// The asset.
    pub asset: YieldAsset,
    /// Its yield class, which sets the mandatory bounds (§6.1).
    pub class: YieldClass,
    /// The bound the step enforces on it.
    pub enforced: Enforced,
    /// Whether the conversion rate is fixed by code (DD-42).
    pub rate: RateKind,
}

/// Whether a yield's conversion rate is fixed by code.
#[expect(clippy::exhaustive_enums, reason = "a rate is fixed or variable")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateKind {
    /// A code-fixed conversion on a manifest-pinned target (DD-42).
    Fixed,
    /// Any other rate.
    Variable,
}

/// A yielded asset, known or discovered from the receipt.
#[expect(
    clippy::exhaustive_enums,
    reason = "a yield asset is known or discovered"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum YieldAsset {
    /// A known asset.
    Known(AssetId),
    /// Discovered by a `yields_discovered` rule.
    Discovered {
        /// Index of the rule.
        rule: u16,
    },
}

/// Yield class of a yielded asset (DD-18).
#[expect(clippy::exhaustive_enums, reason = "closed yield classes (DD-18)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YieldClass {
    /// A market conversion (a swap): price-bounded.
    Market,
    /// A protocol rate (a vault share or receipt token).
    ProtocolRate,
    /// Discovered from logs (rewards, fees).
    Discovered,
}

/// The bound a step enforces on a yield.
#[expect(
    clippy::exhaustive_enums,
    reason = "a minimum, an exact amount or none"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Enforced {
    /// At least this much.
    MinOut(U256),
    /// Exactly this much.
    ExactOut(U256),
    /// No bound.
    None,
}

/// An approval a call needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSpec {
    /// Token or collection.
    pub token: Address,
    /// Approved spender.
    pub spender: Address,
    /// Token standard.
    pub standard: TokenStandard,
    /// Amount (ERC-20) or token id (ERC-721).
    pub amount: U256,
}

/// Token standard of an approval.
#[expect(
    clippy::exhaustive_enums,
    reason = "approvals exist for ERC-20 and ERC-721"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenStandard {
    /// `approve(spender, amount)`.
    Erc20,
    /// `approve(spender, id)`.
    Erc721,
}

/// An evaluated provider precondition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreconditionOutcome {
    /// Precondition name.
    pub name: String,
    /// `for_each` key, if it is evaluated per key.
    pub key: Option<String>,
    /// Whether it holds; unavailable blocks with `E6001`.
    pub holds: Observed<bool>,
    /// The provider's reason text.
    pub reason: String,
}

/// An evaluated provider time gate.
#[expect(clippy::exhaustive_enums, reason = "a gate is open or deferred")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GateOutcome {
    /// The action may run now.
    Open,
    /// Not before `earliest_unix`.
    Deferred {
        /// Earliest time.
        earliest_unix: u64,
        /// The provider's reason text.
        reason: String,
    },
}

/// Whether a transition completes in its own transaction.
#[expect(
    clippy::exhaustive_enums,
    reason = "completion is immediate or deferred"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    /// It does.
    Immediate,
    /// A later request settles it (a queued exit).
    Deferred,
}

/// What a transition locks (DD-46).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed reversibility grammar (DD-46)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reversibility {
    /// It can be undone at any time.
    Reversible,
    /// Locked until this time.
    LockedUntil(u64),
    /// Permanent.
    Permanent,
    /// Exit is queued for a delay.
    QueuedExit {
        /// Queue delay.
        delay_secs: u64,
    },
}

/// Where `hpm-hcl` finds an action's recipe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeHandle {
    /// The resource.
    pub resource: ResourceTypeRef,
    /// The action.
    pub action: TransitionKey,
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use alloy_primitives::{B256, address};
    use hpm_domain::UnavailableReason;

    use super::*;
    use crate::model::json::round_trip;
    use crate::model::receipt::tests::receipt_rules;

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const VAULT: Address = address!("0x00000000000000000000000000000000000000a1");

    pub(in crate::model) fn position() -> ResourceAddress {
        ResourceAddress::new("supply", None).expect("valid")
    }

    fn attr() -> AttrName {
        AttrName::new("amount").expect("valid")
    }

    pub(in crate::model) fn approval() -> ApprovalSpec {
        ApprovalSpec {
            token: VAULT,
            spender: HOLDER,
            standard: TokenStandard::Erc20,
            amount: U256::from(10_u8),
        }
    }

    /// A resolved transition touching every transition type.
    pub(in crate::model) fn resolved_transition() -> ResolvedTransition {
        let usdc = AssetId::erc20(Chain::Base, VAULT);
        ResolvedTransition {
            request: TransitionRequest {
                resource: position(),
                transition: TransitionKey::Increase,
                reason: ChangeReason::Drift { attr: attr() },
                quantity: RequestQuantity::Delta(U256::from(10_u8)),
            },
            chain: Chain::Base,
            holder: HOLDER,
            consumes: vec![FlowSpec {
                asset: usdc,
                amount: FlowAmount::Exact(U256::from(10_u8)),
                source: AmountSource::Attribute { attr: attr() },
            }],
            yields: vec![
                YieldSpec {
                    asset: YieldAsset::Known(AssetId::erc20(Chain::Base, HOLDER)),
                    class: YieldClass::ProtocolRate,
                    enforced: Enforced::ExactOut(U256::from(10_u8)),
                    rate: RateKind::Fixed,
                },
                YieldSpec {
                    asset: YieldAsset::Discovered { rule: 0 },
                    class: YieldClass::Discovered,
                    enforced: Enforced::None,
                    rate: RateKind::Variable,
                },
            ],
            approvals: vec![approval()],
            preconditions: vec![PreconditionOutcome {
                name: "not_paused".into(),
                key: Some("a".into()),
                holds: Observed::Unavailable(UnavailableReason::ViewCallReverted),
                reason: "the reserve is paused".into(),
            }],
            gate: GateOutcome::Deferred {
                earliest_unix: 1_794_000_000,
                reason: "epoch flip".into(),
            },
            followed_by: vec![AttrName::new("term").expect("valid")],
            completion: Completion::Deferred,
            reversibility: Reversibility::QueuedExit { delay_secs: 86_400 },
            receipt_rules: receipt_rules(),
            gas_hint: 250_000,
            recipe: RecipeHandle {
                resource: ResourceTypeRef {
                    module_source: "protocols/example/provider.hcl".into(),
                    module_sha256: B256::repeat_byte(0x01),
                    resource: "supply".into(),
                },
                action: TransitionKey::Increase,
            },
        }
    }

    #[test]
    fn model_transition_resolved_round_trips() {
        let resolved = resolved_transition();
        assert_eq!(round_trip(&resolved), resolved);
    }

    #[test]
    fn model_transition_every_variant_round_trips() {
        let bucket = BucketId(B256::repeat_byte(0x0b));
        for reason in [
            ChangeReason::Create,
            ChangeReason::Drift { attr: attr() },
            ChangeReason::Replace { attr: attr() },
            ChangeReason::Destroy,
            ChangeReason::FollowUp {
                of: TransitionKey::Update(attr()),
            },
            ChangeReason::Policy {
                policy: PolicyId(B256::repeat_byte(0x0d)),
                leg: Some(1),
            },
        ] {
            assert_eq!(round_trip(&reason), reason);
        }
        for quantity in [
            RequestQuantity::None,
            RequestQuantity::Delta(U256::from(1_u8)),
            RequestQuantity::Bucket(bucket),
            RequestQuantity::Whole(U256::MAX),
            RequestQuantity::Initial(U256::from(2_u8)),
            RequestQuantity::Pair {
                amount0: U256::from(3_u8),
                amount1: U256::from(4_u8),
            },
            RequestQuantity::PairBucket {
                bucket,
                amount0: U256::from(5_u8),
                amount1: U256::ZERO,
            },
        ] {
            assert_eq!(round_trip(&quantity), quantity);
        }
        for source in [
            AmountSource::Attribute { attr: attr() },
            AmountSource::Initial,
            AmountSource::Read {
                id: ReadCallId(B256::repeat_byte(0x0e)),
            },
            AmountSource::Quote {
                name: "swap_out".into(),
            },
            AmountSource::Simulated { step: 2 },
            AmountSource::Earmark,
            AmountSource::Projected,
            AmountSource::Derived,
        ] {
            assert_eq!(round_trip(&source), source);
        }
        for amount in [FlowAmount::Exact(U256::ZERO), FlowAmount::Bucket(bucket)] {
            assert_eq!(round_trip(&amount), amount);
        }
        for enforced in [
            Enforced::MinOut(U256::from(1_u8)),
            Enforced::ExactOut(U256::from(2_u8)),
            Enforced::None,
        ] {
            assert_eq!(round_trip(&enforced), enforced);
        }
        for reversibility in [
            Reversibility::Reversible,
            Reversibility::LockedUntil(1_794_000_000),
            Reversibility::Permanent,
            Reversibility::QueuedExit { delay_secs: 60 },
        ] {
            assert_eq!(round_trip(&reversibility), reversibility);
        }
        let split = PairSplit {
            amount0: U256::from(1_u8),
            amount1: U256::from(2_u8),
        };
        assert_eq!(round_trip(&split), split);
        for standard in [TokenStandard::Erc20, TokenStandard::Erc721] {
            let spec = ApprovalSpec {
                standard,
                ..approval()
            };
            assert_eq!(round_trip(&spec), spec);
        }
        for (class, rate, completion) in [
            (
                YieldClass::Market,
                RateKind::Variable,
                Completion::Immediate,
            ),
            (
                YieldClass::ProtocolRate,
                RateKind::Fixed,
                Completion::Deferred,
            ),
        ] {
            assert_eq!(
                round_trip(&(class, rate, completion)),
                (class, rate, completion)
            );
        }
        assert_eq!(round_trip(&GateOutcome::Open), GateOutcome::Open);
    }
}

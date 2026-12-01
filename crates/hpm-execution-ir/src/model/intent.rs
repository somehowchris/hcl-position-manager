//! Intents: the units of work `hpm-flow` builds from resolved transitions and policy buckets,
//! and the round plan that orders them (design §4.2 "Intents").

use std::collections::BTreeMap;
use std::fmt;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, CanonicalWriter, Chain, DiagCode, EarmarkKey, PolicyId, ResourceAddress,
};
use serde::{Deserialize, Serialize};

use super::{
    ApprovalSpec, BalanceCheckSpec, ResolvedTransition, SwapLegSpec, WriteCanonical, serde_pairs,
    serde_u128,
};

/// Position of an intent in its [`IntentSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IntentIndex(pub u32);

impl fmt::Display for IntentIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Identity of a policy bucket: `H(policy name, leg, destination, sorted input keys)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BucketId(pub B256);

impl fmt::Display for BucketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl WriteCanonical for BucketId {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_b256(self.0);
    }
}

/// One unit of planned work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    /// Its index.
    pub index: IntentIndex,
    /// What it does.
    pub kind: IntentKind,
    /// Whether it runs this round.
    pub status: IntentStatus,
    /// Bucket inputs it spends.
    pub inputs: Vec<BucketInput>,
}

/// An input of a policy bucket (DD-32).
#[expect(
    clippy::exhaustive_enums,
    reason = "an input is settled or projected (DD-32)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BucketInput {
    /// A settled earmark.
    Earmark {
        /// The earmark.
        key: EarmarkKey,
        /// Its asset.
        asset: AssetId,
        /// Amount spent from it.
        #[serde(with = "serde_u128")]
        amount: u128,
    },
    /// A harvest proceed projected by a preview simulation (atomic holder only).
    Projected {
        /// Where it comes from.
        key: ProjectedKey,
        /// Its asset.
        asset: AssetId,
        /// Amount, already net of the haircut.
        #[serde(with = "serde_u128")]
        amount: u128,
    },
}

/// Origin of a projected proceed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedKey {
    /// The harvest intent.
    pub harvest: IntentIndex,
    /// The harvested position.
    pub source: ResourceAddress,
    /// The origin the proceed is attributed to.
    pub origin: Address,
    /// The distribution leg.
    pub leg: u16,
}

/// What an intent does.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed intent kinds (design §5.4.3)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IntentKind {
    /// A resource transition (boxed: the large variant).
    Transition(Box<ResolvedTransition>),
    /// Set an allowance to the round's need.
    Approve(ApprovalSpec),
    /// Set a leftover allowance to zero.
    Revoke(ApprovalSpec),
    /// A swap leg.
    Swap(SwapIntent),
    /// A distribution leg to a recipient.
    Transfer(TransferIntent),
    /// A change to the records only.
    StateOnly(StateOp),
}

/// A swap leg of one venue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapIntent {
    /// Venue name.
    pub venue: String,
    /// The leg.
    pub leg: SwapLegSpec,
    /// The bucket it spends, if any.
    pub bucket: Option<BucketId>,
}

/// A transfer to a declared recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferIntent {
    /// Recipient name.
    pub recipient: String,
    /// Recipient address.
    pub to: Address,
    /// The asset.
    pub asset: AssetId,
    /// The amount.
    pub amount: U256,
}

/// A change to the records only.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed record-only operations (DD-39)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StateOp {
    /// Stop managing a position and leave it on chain.
    Unmanage {
        /// The position.
        resource: ResourceAddress,
        /// When it ends, if the provider says.
        ends_at: Option<u64>,
    },
    /// Drop a position's binding.
    Forget {
        /// The position.
        resource: ResourceAddress,
    },
    /// Re-split a policy's unspent earmarks by its new legs (DD-39).
    ResplitEarmarks {
        /// Policy name.
        policy: String,
        /// Version that split them.
        from: PolicyId,
        /// Version that re-splits them.
        to: PolicyId,
    },
    /// Release a policy's earmarks to free inventory (`W6114`).
    ReleaseEarmarks {
        /// Policy name.
        policy: String,
        /// Why.
        reason: ReleaseReason,
    },
}

/// Why earmarks are released.
#[expect(clippy::exhaustive_enums, reason = "closed release causes (DD-39)")]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReleaseReason {
    /// The policy was removed.
    PolicyRemoved,
    /// A source position was removed or no longer attaches the policy.
    SourceRemoved {
        /// The removed or detached source position.
        source: ResourceAddress,
    },
}

/// Whether an intent runs this round.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed intent statuses (design §5.4.3)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IntentStatus {
    /// It runs.
    Executable,
    /// Not before a time.
    Deferred {
        /// Earliest time.
        earliest_unix: u64,
        /// Why.
        reason: String,
    },
    /// It cannot run.
    Blocked {
        /// The diagnostic.
        code: DiagCode,
        /// Why.
        reason: String,
    },
    /// It depends on a receipt of this round (DD-07).
    NextRound {
        /// The dependency.
        reason: NextRoundReason,
    },
}

/// What a next-round intent waits for (DD-07).
#[expect(clippy::exhaustive_enums, reason = "closed next-round causes (DD-07)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextRoundReason {
    /// An id a create of this plan mints.
    AwaitsBoundId,
    /// A yield that is not enforced on this holder.
    AwaitsUnenforcedProceeds,
    /// Earmarks that are not settled yet.
    AwaitsSettlement,
}

/// One leg of one policy, with its inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bucket {
    /// Its id.
    pub id: BucketId,
    /// Policy name.
    pub policy: String,
    /// Policy version.
    pub policy_id: PolicyId,
    /// Distribution leg.
    pub leg: u16,
    /// Where it goes.
    pub destination: BucketDestination,
    /// What it spends.
    pub inputs: Vec<BucketInput>,
    /// What it is converted to.
    pub target: BucketTarget,
    /// What opened the round.
    pub opened_by: RoundOpener,
}

/// What opened a policy round (DD-39).
#[expect(clippy::exhaustive_enums, reason = "closed round openers (DD-39)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundOpener {
    /// A harvest that is due.
    DueHarvest,
    /// Harvest earmarks waiting to be spent.
    HarvestEarmarks,
}

/// What a bucket is converted to.
#[expect(
    clippy::exhaustive_enums,
    reason = "one asset or a concentrated-liquidity pair"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BucketTarget {
    /// One asset.
    Single(AssetId),
    /// A pair, split by the `clmm_pair` funding rule.
    Pair {
        /// First asset.
        token0: AssetId,
        /// Second asset.
        token1: AssetId,
    },
}

/// Where a bucket goes.
#[expect(clippy::exhaustive_enums, reason = "closed bucket destinations")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BucketDestination {
    /// A position.
    Position(ResourceAddress),
    /// A recipient, by name.
    Recipient(String),
    /// Free inventory.
    Hold,
}

/// The intents and buckets of one plan, in the canonical form the intent id is computed from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSet {
    /// Intents by index.
    pub intents: Vec<Intent>,
    /// Policy buckets.
    pub buckets: Vec<Bucket>,
    /// Most of each `(chain, asset)` the plan may spend.
    #[serde(with = "serde_pairs")]
    pub spend_ceilings: BTreeMap<(Chain, AssetId), U256>,
}

/// One round's execution order, from `FlowPlanner::finish`, for the binder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundPlan {
    /// Executable intents in execution order.
    pub order: Vec<IntentIndex>,
    /// Earmarked inputs already in the target asset plus the enforced swap minimums.
    #[serde(with = "serde_pairs")]
    pub bucket_amounts: BTreeMap<BucketId, U256>,
    /// Increase of each position coupled to a bucket.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub coupled_increase: BTreeMap<ResourceAddress, U256>,
    /// One swap group per venue.
    pub swap_groups: Vec<SwapGroup>,
}

/// The swap legs of one venue in one round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapGroup {
    /// Venue name.
    pub venue: String,
    /// The swap intents.
    pub legs: Vec<IntentIndex>,
    /// Balance checks that close the group.
    pub checks: Vec<BalanceCheckSpec>,
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use alloy_primitives::address;

    use super::*;
    use crate::model::enforcement::tests::every_mode;
    use crate::model::executable::tests::swap_leg;
    use crate::model::json::{refuses, round_trip};
    use crate::model::transition::tests::{approval, position, resolved_transition};
    use crate::model::{EnforcementMode, SimOnlyReason};

    const RECIPIENT: Address = address!("0x00000000000000000000000000000000000000c3");

    fn bucket_id() -> BucketId {
        BucketId(B256::repeat_byte(0x0b))
    }

    fn usdc() -> AssetId {
        AssetId::erc20(Chain::Base, RECIPIENT)
    }

    fn every_input() -> Vec<BucketInput> {
        vec![
            BucketInput::Earmark {
                key: EarmarkKey {
                    chain: Chain::Base,
                    tx_hash: B256::repeat_byte(0x0e),
                    log_index: 3,
                    leg: 0,
                    part: 1,
                },
                asset: usdc(),
                amount: u128::MAX,
            },
            BucketInput::Projected {
                key: ProjectedKey {
                    harvest: IntentIndex(0),
                    source: position(),
                    origin: RECIPIENT,
                    leg: 1,
                },
                asset: AssetId::native(Chain::Base),
                amount: 7,
            },
        ]
    }

    fn every_status() -> Vec<IntentStatus> {
        vec![
            IntentStatus::Executable,
            IntentStatus::Deferred {
                earliest_unix: 1_794_000_000,
                reason: "epoch flip".into(),
            },
            IntentStatus::Blocked {
                code: DiagCode::E6103,
                reason: "paused".into(),
            },
            IntentStatus::NextRound {
                reason: NextRoundReason::AwaitsBoundId,
            },
        ]
    }

    fn every_kind() -> Vec<IntentKind> {
        vec![
            IntentKind::Transition(Box::new(resolved_transition())),
            IntentKind::Approve(approval()),
            IntentKind::Revoke(approval()),
            IntentKind::Swap(SwapIntent {
                venue: "router".into(),
                leg: swap_leg(),
                bucket: Some(bucket_id()),
            }),
            IntentKind::Transfer(TransferIntent {
                recipient: "treasury".into(),
                to: RECIPIENT,
                asset: usdc(),
                amount: U256::from(5_u8),
            }),
            IntentKind::StateOnly(StateOp::Unmanage {
                resource: position(),
                ends_at: Some(1_900_000_000),
            }),
            IntentKind::StateOnly(StateOp::Forget {
                resource: position(),
            }),
            IntentKind::StateOnly(StateOp::ResplitEarmarks {
                policy: "revenue".into(),
                from: PolicyId(B256::repeat_byte(1)),
                to: PolicyId(B256::repeat_byte(2)),
            }),
            IntentKind::StateOnly(StateOp::ReleaseEarmarks {
                policy: "revenue".into(),
                reason: ReleaseReason::SourceRemoved { source: position() },
            }),
        ]
    }

    /// An intent set touching every intent type and variant.
    pub(in crate::model) fn intent_set() -> IntentSet {
        let statuses = every_status();
        let intents = every_kind()
            .into_iter()
            .zip(statuses.into_iter().cycle())
            .zip(0_u32..)
            .map(|((kind, status), index)| Intent {
                index: IntentIndex(index),
                kind,
                status,
                inputs: every_input(),
            })
            .collect();
        let buckets = [
            (
                BucketDestination::Position(position()),
                BucketTarget::Single(usdc()),
            ),
            (
                BucketDestination::Recipient("treasury".into()),
                BucketTarget::Pair {
                    token0: usdc(),
                    token1: AssetId::native(Chain::Base),
                },
            ),
            (BucketDestination::Hold, BucketTarget::Single(usdc())),
        ]
        .into_iter()
        .zip(
            [RoundOpener::DueHarvest, RoundOpener::HarvestEarmarks]
                .into_iter()
                .cycle(),
        )
        .map(|((destination, target), opened_by)| Bucket {
            id: bucket_id(),
            policy: "revenue".into(),
            policy_id: PolicyId(B256::repeat_byte(1)),
            leg: 0,
            destination,
            inputs: every_input(),
            target,
            opened_by,
        })
        .collect();
        IntentSet {
            intents,
            buckets,
            spend_ceilings: BTreeMap::from([
                ((Chain::Base, usdc()), U256::from(100_u8)),
                (
                    (Chain::Optimism, AssetId::native(Chain::Optimism)),
                    U256::MAX,
                ),
            ]),
        }
    }

    /// Exhaustive: a new mode must be named here.
    const fn mode_tag(mode: &EnforcementMode) -> u8 {
        match mode {
            EnforcementMode::BatchGuard { .. } => 0,
            EnforcementMode::NativeArg { .. } => 1,
            EnforcementMode::NativeCheck { .. } => 2,
            EnforcementMode::Allowance { .. } => 3,
            EnforcementMode::SimulationGateOnly(_) => 4,
        }
    }

    /// Exhaustive: a new reason must be named here.
    const fn reason_tag(reason: SimOnlyReason) -> u8 {
        match reason {
            SimOnlyReason::CodeIdentityOnEoa => 0,
            SimOnlyReason::ProxyImplementationSlot => 1,
            SimOnlyReason::NativePrecompile => 2,
            SimOnlyReason::NonTokenReceipt => 3,
            SimOnlyReason::ProtocolRateOnEoa => 4,
            SimOnlyReason::NoDeadlineArg => 5,
        }
    }

    /// Exhaustive: a new input must be named here.
    const fn input_tag(input: &BucketInput) -> u8 {
        match input {
            BucketInput::Earmark { .. } => 0,
            BucketInput::Projected { .. } => 1,
        }
    }

    /// Exhaustive: a new status must be named here.
    const fn status_tag(status: &IntentStatus) -> u8 {
        match status {
            IntentStatus::Executable => 0,
            IntentStatus::Deferred { .. } => 1,
            IntentStatus::Blocked { .. } => 2,
            IntentStatus::NextRound { .. } => 3,
        }
    }

    #[test]
    fn model_intent_enforcement_modes_are_exhaustive() {
        let tags: Vec<u8> = every_mode().iter().map(mode_tag).collect();
        assert_eq!(tags, [0, 1, 2, 3, 4], "every mode, Allowance included");
        let reasons = [
            SimOnlyReason::CodeIdentityOnEoa,
            SimOnlyReason::ProxyImplementationSlot,
            SimOnlyReason::NativePrecompile,
            SimOnlyReason::NonTokenReceipt,
            SimOnlyReason::ProtocolRateOnEoa,
            SimOnlyReason::NoDeadlineArg,
        ];
        let tags: Vec<u8> = reasons.into_iter().map(reason_tag).collect();
        assert_eq!(tags, [0, 1, 2, 3, 4, 5]);
        for mode in every_mode()
            .into_iter()
            .chain(reasons.map(EnforcementMode::SimulationGateOnly))
        {
            assert_eq!(round_trip(&mode), mode);
        }
    }

    #[test]
    fn model_intent_inputs_and_statuses_are_exhaustive() {
        let tags: Vec<u8> = every_input().iter().map(input_tag).collect();
        assert_eq!(tags, [0, 1]);
        let tags: Vec<u8> = every_status().iter().map(status_tag).collect();
        assert_eq!(tags, [0, 1, 2, 3]);
        for reason in [
            NextRoundReason::AwaitsBoundId,
            NextRoundReason::AwaitsUnenforcedProceeds,
            NextRoundReason::AwaitsSettlement,
        ] {
            let status = IntentStatus::NextRound { reason };
            assert_eq!(round_trip(&status), status);
        }
    }

    #[test]
    fn model_intent_set_round_trips() {
        let set = intent_set();
        assert_eq!(round_trip(&set), set);
        let text = serde_json::to_string(&set).expect("serialises");
        assert!(
            text.contains(r#""spend_ceilings":[[["base","#),
            "ceilings are a list of pairs: {text}"
        );
        for release in [
            ReleaseReason::PolicyRemoved,
            ReleaseReason::SourceRemoved { source: position() },
        ] {
            let op = StateOp::ReleaseEarmarks {
                policy: "p".into(),
                reason: release,
            };
            assert_eq!(round_trip(&op), op);
        }
    }

    #[test]
    fn model_intent_round_plan_round_trips() {
        let plan = RoundPlan {
            order: vec![IntentIndex(2), IntentIndex(0)],
            bucket_amounts: BTreeMap::from([(bucket_id(), U256::from(9_u8))]),
            coupled_increase: BTreeMap::from([(position(), U256::from(9_u8))]),
            swap_groups: vec![SwapGroup {
                venue: "router".into(),
                legs: vec![IntentIndex(3)],
                checks: vec![BalanceCheckSpec {
                    asset: usdc(),
                    owner: RECIPIENT,
                    min_balance: U256::from(9_u8),
                }],
            }],
        };
        assert_eq!(round_trip(&plan), plan);
        let text = serde_json::to_string(&plan).expect("serialises");
        let repeated = text.replacen(
            r#""coupled_increase":{"#,
            &format!(r#""coupled_increase":{{"{}":"0x1","#, position()),
            1,
        );
        assert_ne!(repeated, text);
        assert!(refuses::<RoundPlan>(&repeated), "{repeated}");
    }

    #[test]
    fn model_intent_bucket_amounts_are_quantities() {
        let text = serde_json::to_string(&intent_set()).expect("serialises");
        assert!(
            text.contains(r#""amount":"0xffffffffffffffffffffffffffffffff""#),
            "{text}"
        );
        let wide = text.replacen(
            r#""amount":"0xffffffffffffffffffffffffffffffff""#,
            r#""amount":"0x100000000000000000000000000000000""#,
            1,
        );
        assert!(refuses::<IntentSet>(&wide));
    }

    #[test]
    fn model_intent_crafted_arg_path_json_fails() {
        let valid = r#"{"native_arg":{"call":1,"path":"params.amount0Min"}}"#;
        assert!(serde_json::from_str::<EnforcementMode>(valid).is_ok());
        for crafted in [
            r#"{"native_arg":{"call":1,"path":"params..amount0Min"}}"#,
            r#"{"native_arg":{"call":1,"path":""}}"#,
            r#"{"native_arg":{"call":1,"path":"params[x]"}}"#,
            r#"{"native_arg":{"call":1,"path":"params[0]]"}}"#,
        ] {
            assert!(refuses::<EnforcementMode>(crafted), "{crafted}");
        }
    }

    #[test]
    fn model_intent_refuses_unknown_shapes() {
        assert!(refuses::<IntentStatus>(
            r#"{"blocked":{"code":"E9999","reason":"x"}}"#
        ));
        assert!(refuses::<IntentStatus>(r#""pending""#));
        assert!(refuses::<IntentKind>(r#"{"mint":{}}"#));
    }
}

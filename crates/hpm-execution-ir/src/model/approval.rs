//! Approval: the plan artefact `hpm plan` writes, the approval `hpm apply` asks for, and the
//! certificate of one gate (design §4.2 "Executables and approval", §7.1).
//!
//! `hpm apply` reads a [`PlanArtifact`] from a file it does not trust. It recomputes the intent
//! id from [`PlanArtifact::intent_set`], every executable id and the approval digest, and
//! compares them with what the artefact claims (DD-36). The views and simulation results are
//! render-oriented copies for the CLI: nothing the intent id depends on is only in them.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AccountStack, AssetId, BlockRef, Chain, ExecutableId, IntentId, ResourceAddress, RunId,
};
use serde::{Deserialize, Deserializer, Serialize, de};

use super::{
    ChangeReason, EnforcementMode, IntentIndex, IntentSet, IntentStatus, Proceed, Reversibility,
    SealedExecutable, StateOp, TransitionKey, serde_pairs, serde_u128,
};

/// The `schema` of every plan artefact this version writes.
pub const PLAN_ARTIFACT_SCHEMA: &str = "hpm.plan/2";

/// Everything `hpm plan` proposes, written by `--out` and read back by `hpm apply`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanArtifact {
    /// [`PLAN_ARTIFACT_SCHEMA`]; an artefact of any other schema fails to deserialise.
    #[serde(deserialize_with = "plan_schema")]
    pub schema: String,
    /// The intent id the plan claims; `apply` recomputes it from [`Self::intent_set`].
    pub intent_id: IntentId,
    /// Workspace label.
    pub workspace: String,
    /// `DesiredState::digest` of the strategy file.
    pub desired_digest: B256,
    /// Canonical hash of the risk mandate the plan ran under.
    pub mandate_hash: B256,
    /// `(module source, sha256)` of every provider module the strategy loads, by source.
    pub providers: Vec<(String, B256)>,
    /// The holder's account stack at the plan block.
    pub account: AccountStack,
    /// Pinned block of each chain the plan touches; each block is on its key's chain.
    #[serde(
        serialize_with = "serde_pairs::serialize",
        deserialize_with = "blocks_on_their_chains"
    )]
    pub blocks: BTreeMap<Chain, BlockRef>,
    /// `PlanInputs::digest`, over which INV-DS-10 is stated (§5.3.7).
    pub inputs_digest: B256,
    /// The intents and buckets in canonical form: `apply` recomputes the intent id from it.
    pub intent_set: IntentSet,
    /// This round's intents, for display.
    pub intents: Vec<IntentView>,
    /// Intents that wait for this round's receipts, for display.
    pub next_round: Vec<IntentView>,
    /// The sealed transactions, in execution order.
    pub executables: Vec<SealedExecutable>,
    /// Simulation of each step at the plan block, for display.
    pub simulation: Vec<StepSimulation>,
    /// What the user approves.
    pub approval: PlanApproval,
}

/// Reads [`PlanArtifact::schema`], refusing every schema but [`PLAN_ARTIFACT_SCHEMA`] before
/// anything else in the untrusted file is trusted.
fn plan_schema<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let schema = String::deserialize(deserializer)?;
    if schema == PLAN_ARTIFACT_SCHEMA {
        Ok(schema)
    } else {
        Err(de::Error::custom(format_args!(
            "plan artefact schema `{schema}` is not `{PLAN_ARTIFACT_SCHEMA}`"
        )))
    }
}

/// Reads [`PlanArtifact::blocks`], refusing a block that is on another chain than its key.
fn blocks_on_their_chains<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<Chain, BlockRef>, D::Error> {
    let blocks: BTreeMap<Chain, BlockRef> = serde_pairs::deserialize(deserializer)?;
    match blocks.iter().find(|&(chain, block)| block.chain != *chain) {
        Some((chain, block)) => Err(de::Error::custom(format_args!(
            "the block of {chain} is a block of {}",
            block.chain
        ))),
        None => Ok(blocks),
    }
}

/// The approval of one plan: its digest is the run id (DD-38).
///
/// `digest = H("hpm.dev/v2/approval", intent id, executable ids in order, fee ceilings per
/// chain, gas ceilings in order, cancel fee ceilings per chain, expires_at_unix)` (§7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanApproval {
    /// The intent id approved.
    pub intent_id: IntentId,
    /// The executables approved, in execution order.
    pub executables: Vec<ApprovedExecutable>,
    /// Highest fees each chain's transactions may pay.
    #[serde(with = "serde_pairs")]
    pub fee_ceilings: BTreeMap<Chain, FeeCeiling>,
    /// Highest fees of the zero-value self-send that cancels an expired EOA transaction
    /// (DD-42).
    #[serde(with = "serde_pairs")]
    pub cancel_fee_ceilings: BTreeMap<Chain, FeeCeiling>,
    /// When the approval expires (the plan block's timestamp plus the validity).
    pub expires_at_unix: u64,
    /// The approval digest, which is the run id.
    pub digest: RunId,
}

/// One approved executable and the gas it may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedExecutable {
    /// The executable.
    pub id: ExecutableId,
    /// Highest gas limit it may be sent with.
    pub gas_ceiling: u64,
}

/// Highest EIP-1559 fees a transaction may pay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeCeiling {
    /// `maxFeePerGas`.
    #[serde(with = "serde_u128")]
    pub max_fee_per_gas: u128,
    /// `maxPriorityFeePerGas`.
    #[serde(with = "serde_u128")]
    pub max_priority_fee_per_gas: u128,
}

/// The result of simulating one executable's exact signed bytes at a gate block after the plan
/// block (§7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateCertificate {
    /// The executable simulated.
    pub executable: ExecutableId,
    /// The intent id it serves.
    pub intent: IntentId,
    /// The plan block.
    pub plan_block: BlockRef,
    /// The block the gate simulated at.
    pub gate_block: BlockRef,
    /// Hash of the signed transaction, once it is signed.
    pub signed_tx_hash: Option<B256>,
    /// Gas the simulation used.
    pub gas_used: u64,
    /// Digest of the simulated outcome.
    pub outcome_digest: B256,
}

/// A render-oriented copy of one intent (§5.12 row markers and labels).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentView {
    /// The intent.
    pub index: IntentIndex,
    /// What it does.
    pub kind: IntentViewKind,
    /// Whether it runs this round.
    pub status: IntentStatus,
    /// Amounts it spends and receives.
    pub flows: Vec<FlowView>,
    /// Enforcement mode of each of its bounds.
    pub modes: Vec<EnforcementMode>,
    /// What it locks, for the "irreversible until", "permanent" and "exit is queued" labels.
    pub reversibility: Reversibility,
    /// Estimated gas.
    pub gas: u64,
}

/// What a viewed intent does.
#[expect(
    clippy::exhaustive_enums,
    reason = "one view per intent kind (design §4.2 IntentKind)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IntentViewKind {
    /// A resource transition.
    Transition {
        /// The position.
        resource: ResourceAddress,
        /// The provider action.
        transition: TransitionKey,
        /// Why it runs.
        reason: ChangeReason,
    },
    /// An exact approval.
    Approve {
        /// Token or collection.
        token: Address,
        /// Approved spender.
        spender: Address,
    },
    /// A leftover allowance set to zero.
    Revoke {
        /// Token or collection.
        token: Address,
        /// Spender whose allowance is cleared.
        spender: Address,
    },
    /// A swap leg.
    Swap {
        /// Venue name.
        venue: String,
    },
    /// A transfer to a declared recipient, shown with its full address.
    Transfer {
        /// Recipient name.
        recipient: String,
        /// Recipient address.
        to: Address,
    },
    /// A change to the records only.
    StateOnly(StateOp),
}

/// An amount a viewed intent spends or receives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowView {
    /// Spent or received.
    pub direction: FlowDirection,
    /// The asset.
    pub asset: AssetId,
    /// The amount spent, or the enforced minimum received.
    pub amount: U256,
}

/// Whether a viewed amount leaves or reaches the holder.
#[expect(clippy::exhaustive_enums, reason = "an amount is spent or received")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    /// It leaves the holder.
    Spend,
    /// It reaches the holder.
    Receive,
}

/// A render-oriented copy of one step's simulation at the plan block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepSimulation {
    /// The step.
    pub step: u16,
    /// Its executable.
    pub executable: ExecutableId,
    /// Gas the simulation used.
    pub gas_used: u64,
    /// Predicted balance changes.
    pub deltas: Vec<BalanceChange>,
    /// Predicted proceeds.
    pub proceeds: Vec<Proceed>,
}

/// A predicted balance change of one account in one asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BalanceChange {
    /// The account.
    pub owner: Address,
    /// The asset.
    pub asset: AssetId,
    /// Balance before the step.
    pub before: U256,
    /// Balance after the step.
    pub after: U256,
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use std::collections::BTreeSet;

    use alloy_primitives::address;
    use hpm_domain::{AccountCode, EoaAccount, EoaCode, SafeAccount, SafePin, SafeVersion};

    use super::*;
    use crate::model::enforcement::tests::every_mode;
    use crate::model::executable::tests::executables;
    use crate::model::intent::tests::intent_set;
    use crate::model::json::{refuses, round_trip};
    use crate::model::transition::tests::position;
    use crate::model::{AttrName, NextRoundReason, ReleaseReason};

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const TOKEN: Address = address!("0x00000000000000000000000000000000000000a1");
    const SAFE: Address = address!("0x3333333333333333333333333333333333333333");

    fn block(chain: Chain, number: u64) -> BlockRef {
        BlockRef {
            chain,
            number,
            hash: B256::repeat_byte(0xb1),
            parent_hash: B256::repeat_byte(0xb0),
            state_root: B256::repeat_byte(0x5e),
            timestamp: 1_794_000_000,
        }
    }

    fn ceiling(base: u128) -> FeeCeiling {
        FeeCeiling {
            max_fee_per_gas: base,
            max_priority_fee_per_gas: 1_000_000,
        }
    }

    fn every_view_kind() -> Vec<IntentViewKind> {
        vec![
            IntentViewKind::Transition {
                resource: position(),
                transition: TransitionKey::Update(AttrName::new("term").expect("valid")),
                reason: ChangeReason::Drift {
                    attr: AttrName::new("term").expect("valid"),
                },
            },
            IntentViewKind::Approve {
                token: TOKEN,
                spender: HOLDER,
            },
            IntentViewKind::Revoke {
                token: TOKEN,
                spender: HOLDER,
            },
            IntentViewKind::Swap {
                venue: "router".into(),
            },
            IntentViewKind::Transfer {
                recipient: "treasury".into(),
                to: SAFE,
            },
            IntentViewKind::StateOnly(StateOp::ReleaseEarmarks {
                policy: "revenue".into(),
                reason: ReleaseReason::PolicyRemoved,
            }),
        ]
    }

    fn view(index: u32, kind: IntentViewKind) -> IntentView {
        IntentView {
            index: IntentIndex(index),
            kind,
            status: IntentStatus::Executable,
            flows: vec![
                FlowView {
                    direction: FlowDirection::Spend,
                    asset: AssetId::erc20(Chain::Base, TOKEN),
                    amount: U256::from(10_u8),
                },
                FlowView {
                    direction: FlowDirection::Receive,
                    asset: AssetId::native(Chain::Base),
                    amount: U256::from(9_u8),
                },
            ],
            modes: every_mode(),
            reversibility: Reversibility::LockedUntil(1_920_000_000),
            gas: 180_000,
        }
    }

    fn safe_stack() -> AccountStack {
        let safe = SafeAccount::new(
            SafePin {
                address: SAFE,
                version: SafeVersion::V1_4_1,
                singleton: TOKEN,
                singleton_codehash: B256::repeat_byte(0x51),
                proxy_codehash: B256::repeat_byte(0x52),
                owners: BTreeMap::from([(HOLDER, AccountCode::Empty)]),
                threshold: 1,
                tx_guard: Address::ZERO,
                modules: BTreeSet::new(),
                fallback_handler: Address::ZERO,
                nonce: U256::from(4_u8),
            },
            EoaAccount {
                address: HOLDER,
                code: EoaCode::Empty,
            },
        )
        .expect("valid Safe fixture");
        AccountStack::Safe(Box::new(safe))
    }

    /// A plan artefact touching every approval type.
    pub(in crate::model) fn artifact() -> PlanArtifact {
        let executables = executables();
        let approved = executables
            .iter()
            .map(|executable| ApprovedExecutable {
                id: executable.id,
                gas_ceiling: executable.gas_ceiling,
            })
            .collect();
        let intents = every_view_kind()
            .into_iter()
            .zip(0_u32..)
            .map(|(kind, index)| view(index, kind))
            .collect();
        let intent_id = IntentId(B256::repeat_byte(0x1d));
        PlanArtifact {
            schema: PLAN_ARTIFACT_SCHEMA.into(),
            intent_id,
            workspace: "golden".into(),
            desired_digest: B256::repeat_byte(0xde),
            mandate_hash: B256::repeat_byte(0x3a),
            providers: vec![(
                "protocols/example/provider.hcl".into(),
                B256::repeat_byte(0x01),
            )],
            account: safe_stack(),
            blocks: BTreeMap::from([
                (Chain::Base, block(Chain::Base, 64_184_800)),
                (Chain::Optimism, block(Chain::Optimism, 140_000_000)),
            ]),
            inputs_digest: B256::repeat_byte(0x1a),
            intent_set: intent_set(),
            intents,
            next_round: vec![IntentView {
                status: IntentStatus::NextRound {
                    reason: NextRoundReason::AwaitsBoundId,
                },
                ..view(
                    9,
                    IntentViewKind::Swap {
                        venue: "router".into(),
                    },
                )
            }],
            executables,
            simulation: vec![StepSimulation {
                step: 0,
                executable: ExecutableId(B256::repeat_byte(0x01)),
                gas_used: 151_000,
                deltas: vec![BalanceChange {
                    owner: SAFE,
                    asset: AssetId::erc20(Chain::Base, TOKEN),
                    before: U256::from(10_u8),
                    after: U256::ZERO,
                }],
                proceeds: vec![Proceed {
                    source: position(),
                    origin: TOKEN,
                    asset: AssetId::native(Chain::Base),
                    amount: U256::from(3_u8),
                    log_index: 2,
                }],
            }],
            approval: PlanApproval {
                intent_id,
                executables: approved,
                fee_ceilings: BTreeMap::from([(Chain::Base, ceiling(30_000_000))]),
                cancel_fee_ceilings: BTreeMap::from([(Chain::Base, ceiling(60_000_000))]),
                expires_at_unix: 1_794_086_400,
                digest: RunId(B256::repeat_byte(0xa9)),
            },
        }
    }

    /// Exhaustive: a new view kind must be named here.
    const fn view_kind_tag(kind: &IntentViewKind) -> u8 {
        match kind {
            IntentViewKind::Transition { .. } => 0,
            IntentViewKind::Approve { .. } => 1,
            IntentViewKind::Revoke { .. } => 2,
            IntentViewKind::Swap { .. } => 3,
            IntentViewKind::Transfer { .. } => 4,
            IntentViewKind::StateOnly(_) => 5,
        }
    }

    #[test]
    fn model_approval_plan_artifact_refuses_crafted_content() {
        let text = serde_json::to_string(&artifact()).expect("serialises");
        let address = r#""resource":"position.supply""#;
        assert!(text.contains(address), "{text}");
        for crafted in [
            text.replacen(address, r#""resource":"position.supply[\"k\"""#, 1),
            text.replacen(address, r#""resource":"supply""#, 1),
            text.replacen(r#"{"schema""#, r#"{"extra":0,"schema""#, 1),
            text.replacen(r#""path":"params."#, r#""path":"params.."#, 1),
            text.replacen(r#""schema":"hpm.plan/2""#, r#""schema":"hpm.plan/1""#, 1),
            text.replacen(r#""blocks":[["base","#, r#""blocks":[["arbitrum","#, 1),
            text.replacen(
                r#""blocks":[["base",{"chain":"base""#,
                r#""blocks":[["base",{"chain":"optimism""#,
                1,
            ),
        ] {
            assert_ne!(crafted, text, "the crafted text differs");
            assert!(refuses::<PlanArtifact>(&crafted), "{crafted}");
        }
    }

    #[test]
    fn model_approval_ceilings_and_blocks_are_lists_of_pairs() {
        let artifact = artifact();
        let text = serde_json::to_string(&artifact).expect("serialises");
        assert!(text.contains(r#""blocks":[[""#), "{text}");
        let text = serde_json::to_string(&artifact.approval).expect("serialises");
        assert!(
            text.contains(r#""fee_ceilings":[["base",{"max_fee_per_gas":"0x1c9c380","#),
            "{text}"
        );
        assert!(
            text.contains(r#""cancel_fee_ceilings":[["base",{"#),
            "{text}"
        );
        let repeated = text.replacen(
            r#""fee_ceilings":[["base","#,
            r#""fee_ceilings":[["base",{"max_fee_per_gas":"0x1","max_priority_fee_per_gas":"0x1"}],["base","#,
            1,
        );
        assert!(refuses::<PlanApproval>(&repeated), "{repeated}");
    }

    #[test]
    fn model_approval_views_and_certificates_round_trip() {
        let kinds = every_view_kind();
        let tags: Vec<u8> = kinds.iter().map(view_kind_tag).collect();
        assert_eq!(tags, [0, 1, 2, 3, 4, 5]);
        for kind in kinds {
            let view = view(0, kind);
            assert_eq!(round_trip(&view), view);
        }
        for direction in [FlowDirection::Spend, FlowDirection::Receive] {
            assert_eq!(round_trip(&direction), direction);
        }
        for signed_tx_hash in [None, Some(B256::repeat_byte(0x7e))] {
            let certificate = GateCertificate {
                executable: ExecutableId(B256::repeat_byte(0x01)),
                intent: IntentId(B256::repeat_byte(0x1d)),
                plan_block: block(Chain::Base, 64_184_800),
                gate_block: block(Chain::Base, 64_184_812),
                signed_tx_hash,
                gas_used: 151_000,
                outcome_digest: B256::repeat_byte(0x0d),
            };
            assert_eq!(round_trip(&certificate), certificate);
        }
    }
}

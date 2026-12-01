//! Records: what `hpm-runtime::state` stores in `state.redb` between plans (design §4.2
//! "Records", §8).
//!
//! Every record carries its own `schema_version`, written as [`RECORD_SCHEMA_VERSION`]; the
//! store refuses another version (`E8105`). Earmarks obey `received = remaining + reserved +
//! Σ spent` with `remaining ≥ 0`, which the store checks on every write; a re-split or a release
//! records a spend, so the invariant also covers policy edits.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, Chain, DiagCode, EarmarkKey, ExecutableId, IntentId, PolicyId, ResourceAddress,
    ResourceTypeRef, RunId,
};
use serde::{Deserialize, Serialize};

use super::{BucketDestination, BucketId, PlanArtifact, ReceiptRules, serde_pairs, serde_u128};

/// The `schema_version` every record of this version is written with.
pub const RECORD_SCHEMA_VERSION: u16 = 1;

/// The binding of one desired position to what it is on chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingRecord {
    /// [`RECORD_SCHEMA_VERSION`].
    pub schema_version: u16,
    /// Workspace label when it was written (renaming the workspace keeps the binding, DD-40).
    pub workspace: String,
    /// The position.
    pub address: ResourceAddress,
    /// The provider resource it instantiates.
    pub type_ref: ResourceTypeRef,
    /// Chain it sits on.
    pub chain: Chain,
    /// Its holder.
    pub holder: Address,
    /// Its on-chain identity.
    pub identity: BindingIdentity,
    /// Whether `hpm` still manages it.
    pub management: Management,
    /// How the binding came to be.
    pub origin: BindingOrigin,
    /// Cost basis of an accruing quantity, if it has one.
    pub basis: Option<U256>,
    /// The last intent that changed it.
    pub last_intent: Option<IntentId>,
    /// How final the binding is.
    pub finality: Finality,
    /// Block of the last update.
    pub updated_at_block: u64,
    /// The last operator scan of a bound NFT (DD-45); `None` for a derived resource.
    pub operators: Option<OperatorScan>,
}

/// Whether `hpm` manages a bound position.
#[expect(clippy::exhaustive_enums, reason = "a binding is managed or not")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Management {
    /// Planned and changed by `hpm`.
    Managed,
    /// Left on chain; `hpm` only remembers it (`state forget`, `unmanage`).
    Unmanaged,
}

/// Who besides the holder could move a bound NFT at the last scan (DD-45).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorScan {
    /// The collection.
    pub collection: Address,
    /// Approved addresses and operators found.
    pub approved: Vec<Address>,
    /// Last block the scan covered.
    pub scanned_to_block: u64,
}

/// The on-chain identity of a bound position.
#[expect(
    clippy::exhaustive_enums,
    reason = "identity is derived or bound (design §4.2 IdentityKind)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BindingIdentity {
    /// Derived from identity attributes.
    Derived {
        /// Digest of the identity attributes.
        key_digest: B256,
    },
    /// An id minted by `create` or imported.
    Bound {
        /// The id.
        id: U256,
    },
}

/// How a binding came to be.
#[expect(clippy::exhaustive_enums, reason = "a binding is imported or created")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BindingOrigin {
    /// `hpm import`.
    Imported {
        /// Block it was imported at.
        block: u64,
    },
    /// A `create` of this engine.
    Created {
        /// The creating transaction.
        tx_hash: B256,
    },
}

/// How final a record is.
#[expect(
    clippy::exhaustive_enums,
    reason = "a record is settled in a block or final"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Finality {
    /// Settled in a block that may still be reorganised.
    Settled {
        /// Block number.
        block: u64,
        /// Block hash, re-verified as canonical.
        block_hash: B256,
    },
    /// Deep enough never to be reorganised.
    Final,
}

/// One executable written before it is signed (INV-DS-09) and followed until it settles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRecord {
    /// [`RECORD_SCHEMA_VERSION`].
    pub schema_version: u16,
    /// The executable.
    pub executable: ExecutableId,
    /// The run it belongs to.
    pub run: RunId,
    /// The intent id of the plan.
    pub intent: IntentId,
    /// Its step in the run.
    pub step: u16,
    /// Chain it runs on.
    pub chain: Chain,
    /// The holder.
    pub holder: Address,
    /// What it does.
    pub kind: PendingKind,
    /// How its receipt is read.
    pub rules: ReceiptRules,
    /// The most of each asset it may spend.
    pub spends: Vec<(AssetId, U256)>,
    /// Where it is in its lifecycle (§8.2).
    pub state: PendingState,
}

/// What a pending executable does.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed pending kinds (design §8.2)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PendingKind {
    /// Creates a position.
    Create {
        /// The position.
        resource: ResourceAddress,
    },
    /// Changes a position.
    Update {
        /// The position.
        resource: ResourceAddress,
    },
    /// Removes a position.
    Destroy {
        /// The position.
        resource: ResourceAddress,
    },
    /// Harvests positions.
    Harvest {
        /// The positions.
        resources: Vec<ResourceAddress>,
    },
    /// Swaps for policy buckets.
    Swap {
        /// The buckets.
        buckets: Vec<BucketId>,
    },
    /// Sets an exact approval.
    Approval,
    /// Clears a leftover allowance.
    Revoke,
    /// Pays a declared recipient.
    Transfer {
        /// Recipient name.
        recipient: String,
    },
    /// Requests a deferred exit, settled by a later transaction.
    DeferredRequest {
        /// The position.
        resource: ResourceAddress,
    },
    /// A Safe batch.
    SafeBatch {
        /// The Safe.
        safe: Address,
        /// Its nonce.
        safe_nonce: U256,
    },
    /// An owner's on-chain `approveHash`.
    ApproveHash {
        /// The Safe.
        safe: Address,
        /// The approved transaction hash.
        safe_tx_hash: B256,
    },
}

/// The lifecycle of a pending executable (§8.2).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed pending state machine (design §8.2)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PendingState {
    /// Written before signing.
    Written {
        /// Hash of the signed transaction; `None` for a Safe batch whose signatures are not
        /// complete.
        signed_tx_hash: Option<B256>,
    },
    /// Handed out unsigned (`--unsigned-out`) or as a signed Safe transaction; recovered by
    /// nonce or by `ExecutionSuccess` logs.
    Exported {
        /// The nonce it was exported at.
        nonce: ExportNonce,
        /// Block it was exported at.
        exported_at_block: u64,
    },
    /// Sent to the network.
    Broadcast {
        /// Transaction hash.
        tx_hash: B256,
        /// Account nonce.
        nonce: u64,
    },
    /// Included in a block.
    Included {
        /// Transaction hash.
        tx_hash: B256,
        /// Block number.
        block: u64,
        /// Block hash.
        block_hash: B256,
        /// Whether the transaction succeeded.
        success: bool,
    },
    /// Settled: receipts decoded, records written.
    Settled {
        /// Block number.
        block: u64,
    },
    /// Included and reverted.
    Reverted {
        /// Transaction hash.
        tx_hash: B256,
        /// Block number.
        block: u64,
    },
    /// Never included.
    Dropped {
        /// Why.
        reason: DropReason,
    },
    /// Given up before it was sent.
    Abandoned,
}

/// The nonce an executable was exported at.
#[expect(
    clippy::exhaustive_enums,
    reason = "an export is an EOA transaction or a Safe transaction"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExportNonce {
    /// The account nonce of an EOA envelope.
    Eoa(u64),
    /// The Safe nonce of a Safe transaction.
    Safe(U256),
}

/// Why a pending executable was never included.
#[expect(clippy::exhaustive_enums, reason = "closed drop causes (design §8.2)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Another transaction used its nonce.
    NonceConsumedByOther,
    /// Its block was reorganised away and it was not re-included.
    ReorgedOut,
    /// The cancelling self-send at its nonce landed after the approval expired (DD-42).
    Expired,
}

/// One leg part of one settled proceed, set aside for a policy (DD-32, DD-39).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarmarkRecord {
    /// [`RECORD_SCHEMA_VERSION`].
    pub schema_version: u16,
    /// Its key.
    pub key: EarmarkKey,
    /// Policy name.
    pub policy: String,
    /// Policy version that split it.
    pub policy_id: PolicyId,
    /// The harvested position.
    pub source: ResourceAddress,
    /// The origin the proceed is attributed to.
    pub origin: Address,
    /// Assets the origin yields.
    pub origin_assets: Vec<AssetId>,
    /// The asset received.
    pub asset: AssetId,
    /// Amount received.
    #[serde(with = "serde_u128")]
    pub received: u128,
    /// Distribution leg.
    pub leg: u16,
    /// A harvest share or a swap surplus.
    pub kind: EarmarkKind,
    /// The destination a swap-surplus residual is already bound to.
    pub locked_to: Option<BucketDestination>,
    /// The amount an active run reserved.
    #[serde(with = "run_amount")]
    pub reserved: Option<(RunId, u128)>,
    /// Spends, in order.
    pub spent: Vec<EarmarkSpend>,
    /// Lifecycle.
    pub state: EarmarkState,
    /// Block of the receipt.
    pub block: u64,
    /// Hash of that block.
    pub block_hash: B256,
    /// Timestamp of that block.
    pub timestamp: u64,
}

mod run_amount {
    //! Serde codec of [`EarmarkRecord::reserved`](super::EarmarkRecord::reserved): the amount is
    //! a [`serde_u128`](super::serde_u128) quantity.

    use alloy_primitives::U256;
    use hpm_domain::RunId;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    #[expect(clippy::ref_option, reason = "the signature serde's `with` calls")]
    pub(super) fn serialize<S: Serializer>(
        reserved: &Option<(RunId, u128)>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        reserved
            .map(|(run, amount)| (run, U256::from(amount)))
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<(RunId, u128)>, D::Error> {
        Option::<(RunId, U256)>::deserialize(deserializer)?
            .map(|(run, amount)| {
                u128::try_from(amount)
                    .map(|amount| (run, amount))
                    .map_err(|_| de::Error::custom(format_args!("quantity {amount} exceeds u128")))
            })
            .transpose()
    }
}

/// Where an earmark comes from (DD-39).
#[expect(
    clippy::exhaustive_enums,
    reason = "an earmark is a harvest share or a residual"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EarmarkKind {
    /// A leg's share of a harvest proceed.
    Harvest,
    /// A swap surplus over its enforced minimum, or a projection's excess.
    Residual,
}

/// The lifecycle of an earmark.
#[expect(clippy::exhaustive_enums, reason = "closed earmark lifecycle (§8.4)")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EarmarkState {
    /// Its block is not yet deep enough.
    Unsettled,
    /// It can be spent.
    Spendable,
    /// Nothing remains.
    Exhausted,
}

/// One spend of an earmark.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EarmarkSpend {
    /// The run that spent it.
    pub run: RunId,
    /// The executable that spent it.
    pub executable: ExecutableId,
    /// Amount spent.
    #[serde(with = "serde_u128")]
    pub amount: u128,
    /// The spending transaction.
    pub tx_hash: B256,
    /// Timestamp of its block.
    pub timestamp: u64,
    /// Where the amount went.
    pub destination: SpendDestination,
}

/// Where an earmark spend went.
#[expect(
    clippy::exhaustive_enums,
    reason = "a spend funds a bucket, is re-split or is released (DD-39)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SpendDestination {
    /// A bucket's destination.
    Bucket(BucketDestination),
    /// Re-split by a new policy version.
    Resplit {
        /// The new version.
        to: PolicyId,
    },
    /// Released to free inventory (`W6114`).
    Released,
}

/// One approved run of `hpm apply`, keyed by its run id (the approval digest, DD-38).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyRun {
    /// [`RECORD_SCHEMA_VERSION`].
    pub schema_version: u16,
    /// The run id.
    pub run: RunId,
    /// The intent id approved.
    pub intent: IntentId,
    /// The approved plan.
    pub artifact: PlanArtifact,
    /// The next step to execute.
    pub next_step: u16,
    /// Where the run is.
    pub state: RunState,
    /// When it started (local clock; display only, never planned on).
    pub started_at_unix: u64,
}

/// Where a run is.
#[expect(clippy::exhaustive_enums, reason = "closed run lifecycle (design §8)")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RunState {
    /// Executing.
    Active,
    /// Waiting for Safe signatures.
    AwaitingSignatures,
    /// Every step settled.
    Finished,
    /// Stopped by a failed gate or check.
    Aborted {
        /// The diagnostic.
        code: DiagCode,
        /// Why.
        reason: String,
    },
}

/// The records of one holder on one chain, loaded before a plan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSnapshot {
    /// Bindings by position.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub bindings: BTreeMap<ResourceAddress, BindingRecord>,
    /// Pending executables.
    pub pending: Vec<PendingRecord>,
    /// Earmarks.
    pub earmarks: Vec<EarmarkRecord>,
    /// Runs.
    pub runs: Vec<ApplyRun>,
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use hpm_domain::Chain;

    use super::*;
    use crate::model::approval::tests::artifact;
    use crate::model::json::{refuses, round_trip};
    use crate::model::receipt::tests::receipt_rules;
    use crate::model::transition::tests::position;

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const NFT: Address = address!("0x00000000000000000000000000000000000000c3");
    const SAFE: Address = address!("0x3333333333333333333333333333333333333333");

    fn run_id() -> RunId {
        RunId(B256::repeat_byte(0xa9))
    }

    fn executable() -> ExecutableId {
        ExecutableId(B256::repeat_byte(0x01))
    }

    fn binding() -> BindingRecord {
        BindingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            workspace: "golden".into(),
            address: position(),
            type_ref: ResourceTypeRef {
                module_source: "protocols/example/provider.hcl".into(),
                module_sha256: B256::repeat_byte(0x01),
                resource: "position".into(),
            },
            chain: Chain::Base,
            holder: HOLDER,
            identity: BindingIdentity::Bound {
                id: U256::from(77_u8),
            },
            management: Management::Managed,
            origin: BindingOrigin::Created {
                tx_hash: B256::repeat_byte(0x7c),
            },
            basis: Some(U256::from(1_000_u32)),
            last_intent: Some(IntentId(B256::repeat_byte(0x1d))),
            finality: Finality::Settled {
                block: 64_184_801,
                block_hash: B256::repeat_byte(0xb1),
            },
            updated_at_block: 64_184_801,
            operators: Some(OperatorScan {
                collection: NFT,
                approved: Vec::new(),
                scanned_to_block: 64_184_800,
            }),
        }
    }

    fn every_pending_kind() -> Vec<PendingKind> {
        vec![
            PendingKind::Create {
                resource: position(),
            },
            PendingKind::Update {
                resource: position(),
            },
            PendingKind::Destroy {
                resource: position(),
            },
            PendingKind::Harvest {
                resources: vec![position()],
            },
            PendingKind::Swap {
                buckets: vec![BucketId(B256::repeat_byte(0x0b))],
            },
            PendingKind::Approval,
            PendingKind::Revoke,
            PendingKind::Transfer {
                recipient: "treasury".into(),
            },
            PendingKind::DeferredRequest {
                resource: position(),
            },
            PendingKind::SafeBatch {
                safe: SAFE,
                safe_nonce: U256::from(4_u8),
            },
            PendingKind::ApproveHash {
                safe: SAFE,
                safe_tx_hash: B256::repeat_byte(0x5a),
            },
        ]
    }

    fn every_pending_state() -> Vec<PendingState> {
        let tx_hash = B256::repeat_byte(0x7c);
        vec![
            PendingState::Written {
                signed_tx_hash: None,
            },
            PendingState::Exported {
                nonce: ExportNonce::Eoa(7),
                exported_at_block: 64_184_800,
            },
            PendingState::Exported {
                nonce: ExportNonce::Safe(U256::from(4_u8)),
                exported_at_block: 64_184_800,
            },
            PendingState::Broadcast { tx_hash, nonce: 7 },
            PendingState::Included {
                tx_hash,
                block: 64_184_801,
                block_hash: B256::repeat_byte(0xb1),
                success: true,
            },
            PendingState::Settled { block: 64_184_801 },
            PendingState::Reverted {
                tx_hash,
                block: 64_184_801,
            },
            PendingState::Dropped {
                reason: DropReason::NonceConsumedByOther,
            },
            PendingState::Dropped {
                reason: DropReason::ReorgedOut,
            },
            PendingState::Dropped {
                reason: DropReason::Expired,
            },
            PendingState::Abandoned,
        ]
    }

    fn pending(kind: PendingKind, state: PendingState) -> PendingRecord {
        PendingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            executable: executable(),
            run: run_id(),
            intent: IntentId(B256::repeat_byte(0x1d)),
            step: 0,
            chain: Chain::Base,
            holder: HOLDER,
            kind,
            rules: receipt_rules(),
            spends: vec![(AssetId::native(Chain::Base), U256::from(5_u8))],
            state,
        }
    }

    fn earmark() -> EarmarkRecord {
        EarmarkRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            key: EarmarkKey {
                chain: Chain::Base,
                tx_hash: B256::repeat_byte(0x7c),
                log_index: 3,
                leg: 0,
                part: 1,
            },
            policy: "revenue".into(),
            policy_id: PolicyId(B256::repeat_byte(0x0d)),
            source: position(),
            origin: NFT,
            origin_assets: vec![AssetId::native(Chain::Base)],
            asset: AssetId::native(Chain::Base),
            received: u128::MAX,
            leg: 0,
            kind: EarmarkKind::Residual,
            locked_to: Some(BucketDestination::Recipient("treasury".into())),
            reserved: Some((run_id(), 5)),
            spent: [
                SpendDestination::Bucket(BucketDestination::Hold),
                SpendDestination::Resplit {
                    to: PolicyId(B256::repeat_byte(0x0e)),
                },
                SpendDestination::Released,
            ]
            .into_iter()
            .map(|destination| EarmarkSpend {
                run: run_id(),
                executable: executable(),
                amount: 1,
                tx_hash: B256::repeat_byte(0x7d),
                timestamp: 1_794_000_012,
                destination,
            })
            .collect(),
            state: EarmarkState::Spendable,
            block: 64_184_801,
            block_hash: B256::repeat_byte(0xb1),
            timestamp: 1_794_000_002,
        }
    }

    fn run(state: RunState) -> ApplyRun {
        ApplyRun {
            schema_version: RECORD_SCHEMA_VERSION,
            run: run_id(),
            intent: IntentId(B256::repeat_byte(0x1d)),
            artifact: artifact(),
            next_step: 1,
            state,
            started_at_unix: 1_794_000_100,
        }
    }

    /// Exhaustive: a new pending state must be named here.
    const fn pending_state_tag(state: &PendingState) -> u8 {
        match state {
            PendingState::Written { .. } => 0,
            PendingState::Exported { .. } => 1,
            PendingState::Broadcast { .. } => 2,
            PendingState::Included { .. } => 3,
            PendingState::Settled { .. } => 4,
            PendingState::Reverted { .. } => 5,
            PendingState::Dropped { .. } => 6,
            PendingState::Abandoned => 7,
        }
    }

    #[test]
    fn model_state_records_round_trip_with_their_schema_version() {
        let binding = binding();
        assert_eq!(round_trip(&binding), binding);
        let earmark = earmark();
        assert_eq!(round_trip(&earmark), earmark);
        for state in [
            RunState::Active,
            RunState::AwaitingSignatures,
            RunState::Finished,
            RunState::Aborted {
                code: DiagCode::E8102,
                reason: "gate failed".into(),
            },
        ] {
            let run = run(state);
            assert_eq!(round_trip(&run), run);
        }
        for text in [
            serde_json::to_string(&binding).expect("serialises"),
            serde_json::to_string(&earmark).expect("serialises"),
            serde_json::to_string(&run(RunState::Active)).expect("serialises"),
        ] {
            assert!(
                text.starts_with(r#"{"schema_version":1,"#),
                "the version leads every record: {text}"
            );
        }
    }

    #[test]
    fn model_state_pending_records_cover_every_kind_and_state() {
        let states = every_pending_state();
        let tags: Vec<u8> = states.iter().map(pending_state_tag).collect();
        assert_eq!(tags, [0, 1, 1, 2, 3, 4, 5, 6, 6, 6, 7]);
        let kinds = every_pending_kind();
        assert_eq!(kinds.len(), 11);
        for (kind, state) in kinds.into_iter().zip(states.into_iter().cycle()) {
            let record = pending(kind, state);
            assert_eq!(round_trip(&record), record);
        }
        let exported = pending(
            PendingKind::SafeBatch {
                safe: SAFE,
                safe_nonce: U256::from(4_u8),
            },
            PendingState::Exported {
                nonce: ExportNonce::Safe(U256::from(4_u8)),
                exported_at_block: 64_184_800,
            },
        );
        let text = serde_json::to_string(&exported).expect("serialises");
        assert!(
            text.contains(
                r#""state":{"exported":{"nonce":{"safe":"0x4"},"exported_at_block":64184800}}"#
            ),
            "{text}"
        );
    }

    #[test]
    fn model_state_records_refuse_a_missing_version_and_unknown_fields() {
        let text = serde_json::to_string(&binding()).expect("serialises");
        let unversioned = text.replacen(r#""schema_version":1,"#, "", 1);
        assert_ne!(unversioned, text);
        assert!(refuses::<BindingRecord>(&unversioned));
        assert!(refuses::<BindingRecord>(&text.replacen(
            '{',
            r#"{"owner":"x","#,
            1
        )));
        assert!(refuses::<BindingRecord>(&text.replacen(
            r#""address":"position.supply""#,
            r#""address":"supply""#,
            1
        )));
        let earmark = serde_json::to_string(&earmark()).expect("serialises");
        assert!(refuses::<EarmarkRecord>(&earmark.replacen(
            r#""kind":"residual""#,
            r#""kind":"bonus""#,
            1
        )));
    }

    #[test]
    fn model_state_snapshot_round_trips() {
        let snapshot = StateSnapshot {
            bindings: BTreeMap::from([(position(), binding())]),
            pending: vec![pending(PendingKind::Approval, PendingState::Abandoned)],
            earmarks: vec![earmark()],
            runs: vec![run(RunState::Finished)],
        };
        assert_eq!(round_trip(&snapshot), snapshot);
        assert_eq!(
            round_trip(&StateSnapshot::default()),
            StateSnapshot::default()
        );
        let unbound = BindingRecord {
            identity: BindingIdentity::Derived {
                key_digest: B256::repeat_byte(0x4b),
            },
            management: Management::Unmanaged,
            origin: BindingOrigin::Imported { block: 64_184_000 },
            finality: Finality::Final,
            operators: None,
            basis: None,
            last_intent: None,
            ..binding()
        };
        assert_eq!(round_trip(&unbound), unbound);
    }

    #[test]
    fn model_state_snapshot_refuses_a_repeated_binding() {
        let snapshot = StateSnapshot {
            bindings: BTreeMap::from([(position(), binding())]),
            ..StateSnapshot::default()
        };
        let text = serde_json::to_string(&snapshot).expect("serialises");
        let record = serde_json::to_string(&binding()).expect("serialises");
        let repeated = text.replacen(
            r#""bindings":{"#,
            &format!(r#""bindings":{{"position.supply":{record},"#),
            1,
        );
        assert_ne!(repeated, text);
        assert!(refuses::<StateSnapshot>(&repeated), "{repeated}");
    }

    #[test]
    fn model_state_earmark_amounts_are_quantities() {
        let earmark = earmark();
        let text = serde_json::to_string(&earmark).expect("serialises");
        for quantity in [
            r#""received":"0xffffffffffffffffffffffffffffffff""#,
            r#""reserved":["0xa9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9","0x5"]"#,
            r#""amount":"0x1""#,
        ] {
            assert!(text.contains(quantity), "{quantity} in {text}");
        }
        let value: serde_json::Value = serde_json::from_str(&text).expect("parses");
        let back: EarmarkRecord = serde_json::from_value(value).expect("deserialises");
        assert_eq!(back, earmark);
        let unreserved = EarmarkRecord {
            reserved: None,
            ..earmark
        };
        assert_eq!(round_trip(&unreserved), unreserved);
        assert!(refuses::<EarmarkRecord>(&text.replacen(
            r#""received":"0xffffffffffffffffffffffffffffffff""#,
            r#""received":"0x100000000000000000000000000000000""#,
            1
        )));
        assert!(refuses::<EarmarkRecord>(&text.replacen(
            r#","0x5"]"#,
            r#","0x100000000000000000000000000000000"]"#,
            1
        )));
    }

    /// The inventory's tests, here so that task 13.4's Verify filter (`test(model::state)`)
    /// selects them.
    mod inventory {
        use std::collections::BTreeMap;

        use alloy_primitives::{Address, B256, U256, U512, address};
        use hpm_domain::{AssetId, Chain, ExecutableId, RunId, UnavailableReason};
        use proptest::prelude::*;

        use crate::model::Observed;
        use crate::model::inventory::*;
        use crate::model::json::round_trip;
        use crate::model::strategies::{u256, unavailable_reason};

        const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
        const TOKEN: Address = address!("0x00000000000000000000000000000000000000a1");

        fn key(chain: Chain) -> InventoryKey {
            InventoryKey {
                chain,
                account: HOLDER,
                asset: AssetId::erc20(chain, TOKEN),
            }
        }

        fn known(amount: u64) -> Observed<U256> {
            Observed::Known(U256::from(amount))
        }

        fn entry(
            observed: Observed<U256>,
            reserved: u64,
            held: u64,
            earmarked: u64,
        ) -> InventoryEntry {
            InventoryEntry::new(
                observed,
                U256::from(reserved),
                U256::from(held),
                U256::from(earmarked),
            )
        }

        #[test]
        fn model_inventory_free_is_balance_minus_claims() {
            assert_eq!(
                entry(known(100), 10, 20, 30).free(),
                &Free::Available(U256::from(40_u8))
            );
            assert_eq!(
                entry(known(60), 10, 20, 30).free(),
                &Free::Available(U256::ZERO)
            );
            assert_eq!(
                entry(known(0), 0, 0, 0).free(),
                &Free::Available(U256::ZERO)
            );
            let full = InventoryEntry::new(
                Observed::Known(U256::MAX),
                U256::ZERO,
                U256::ZERO,
                U256::ZERO,
            );
            assert_eq!(full.free(), &Free::Available(U256::MAX));
        }

        #[test]
        fn model_inventory_claims_above_the_balance_are_overcommitted() {
            assert_eq!(
                entry(known(59), 10, 20, 30).free(),
                &Free::Overcommitted {
                    deficit: U256::from(1_u8)
                }
            );
            assert_eq!(
                entry(known(0), 0, 0, 7).free(),
                &Free::Overcommitted {
                    deficit: U256::from(7_u8)
                }
            );
            let one_too_many = InventoryEntry::new(
                Observed::Known(U256::from(5_u8)),
                U256::MAX,
                U256::ZERO,
                U256::ZERO,
            );
            assert_eq!(
                one_too_many.free(),
                &Free::Overcommitted {
                    deficit: U256::MAX.saturating_sub(U256::from(5_u8))
                }
            );
        }

        #[test]
        fn model_inventory_an_overflowing_sum_saturates_the_deficit() {
            let overflowing = InventoryEntry::new(
                Observed::Known(U256::MAX),
                U256::MAX,
                U256::from(1_u8),
                U256::ZERO,
            );
            assert_eq!(
                overflowing.free(),
                &Free::Overcommitted { deficit: U256::MAX }
            );
            let late_overflow = InventoryEntry::new(
                Observed::Known(U256::from(1_u8)),
                U256::from(1_u8),
                U256::MAX.saturating_sub(U256::from(1_u8)),
                U256::from(1_u8),
            );
            assert_eq!(
                late_overflow.free(),
                &Free::Overcommitted { deficit: U256::MAX }
            );
        }

        #[test]
        fn model_inventory_an_unavailable_balance_is_unavailable() {
            let unread = entry(
                Observed::Unavailable(UnavailableReason::RpcTimeout),
                0,
                0,
                0,
            );
            assert_eq!(unread.free(), &Free::Unavailable);
            assert_eq!(
                unread.observed(),
                &Observed::Unavailable(UnavailableReason::RpcTimeout)
            );
        }

        #[test]
        fn model_inventory_entry_keeps_its_inputs() {
            let entry = entry(known(100), 10, 20, 30);
            assert_eq!(entry.observed(), &known(100));
            assert_eq!(entry.reserved(), U256::from(10_u8));
            assert_eq!(entry.held(), U256::from(20_u8));
            assert_eq!(entry.earmarked(), U256::from(30_u8));
        }

        #[test]
        fn model_inventory_serialises_as_pairs_with_its_free_amount() {
            let inventory = Inventory::from(BTreeMap::from([
                (key(Chain::Base), entry(known(100), 10, 0, 0)),
                (
                    key(Chain::Optimism),
                    entry(
                        Observed::Unavailable(UnavailableReason::ArchiveUnavailable),
                        0,
                        0,
                        0,
                    ),
                ),
            ]));
            assert_eq!(inventory.len(), 2);
            assert!(!inventory.is_empty());
            assert!(Inventory::default().is_empty());
            assert_eq!(
                inventory.get(&key(Chain::Base)).map(InventoryEntry::free),
                Some(&Free::Available(U256::from(90_u8)))
            );
            assert_eq!(inventory.get(&key(Chain::EthereumMainnet)), None);
            assert_eq!(inventory.iter().count(), 2);
            assert_eq!((&inventory).into_iter().count(), 2);

            let text = serde_json::to_string(&inventory).expect("serialises");
            assert!(text.starts_with(r#"{"entries":[[{"chain":"#), "{text}");
            assert!(text.contains(r#""free":{"available":"0x5a"}"#), "{text}");
            assert!(text.contains(r#""free":"unavailable""#), "{text}");
        }

        #[test]
        fn model_inventory_holds_and_reserves_round_trip() {
            let key = key(Chain::Base);
            for hold in [
                InventoryHold::InFlight {
                    executable: ExecutableId(B256::repeat_byte(0x01)),
                    key,
                    amount: U256::from(5_u8),
                    broadcast_block: 64_184_801,
                },
                InventoryHold::ActiveRun {
                    run: RunId(B256::repeat_byte(0x02)),
                    key,
                    amount: U256::from(6_u8),
                },
                InventoryHold::OutstandingSafeTx {
                    safe_tx_hash: B256::repeat_byte(0x03),
                    key,
                    amount: U256::from(7_u8),
                },
            ] {
                assert_eq!(round_trip(&hold), hold);
            }
            let reserves = ReservePolicy {
                reserves: BTreeMap::from([
                    (key, U256::from(2_000_000_000_000_000_u64)),
                    (
                        InventoryKey {
                            asset: AssetId::native(Chain::Base),
                            ..key
                        },
                        U256::from(1_u8),
                    ),
                ]),
            };
            assert_eq!(round_trip(&reserves), reserves);
            for free in [
                Free::Available(U256::from(1_u8)),
                Free::Overcommitted { deficit: U256::MAX },
                Free::Unavailable,
            ] {
                assert_eq!(round_trip(&free), free);
            }
        }

        /// The exact sum of `values` in 512 bits, where three 256-bit values cannot overflow.
        fn wide_sum<const N: usize>(values: [U256; N]) -> U512 {
            values
                .into_iter()
                .map(U512::from)
                .fold(U512::ZERO, U512::saturating_add)
        }

        proptest! {
            #[test]
            fn model_inventory_free_never_wraps(
                balance in u256(),
                reserved in u256(),
                held in u256(),
                earmarked in u256(),
            ) {
                let entry = InventoryEntry::new(Observed::Known(balance), reserved, held, earmarked);
                let claims = wide_sum([reserved, held, earmarked]);
                match *entry.free() {
                    Free::Available(free) => {
                        prop_assert_eq!(wide_sum([free]).checked_add(claims), Some(wide_sum([balance])));
                    }
                    Free::Overcommitted { deficit } if claims > wide_sum([U256::MAX]) => {
                        // Only a sum of claims that overflows 256 bits saturates the deficit.
                        prop_assert_eq!(deficit, U256::MAX);
                    }
                    Free::Overcommitted { deficit } => {
                        prop_assert_eq!(wide_sum([balance, deficit]), claims);
                    }
                    Free::Unavailable => prop_assert!(false, "a known balance is never unavailable"),
                }
            }

            #[test]
            fn model_inventory_unavailable_balance_ignores_the_claims(
                reason in unavailable_reason(),
                reserved in u256(),
            ) {
                let entry = InventoryEntry::new(Observed::Unavailable(reason), reserved, U256::ZERO, U256::ZERO);
                prop_assert_eq!(entry.free(), &Free::Unavailable);
            }
        }
    }
}

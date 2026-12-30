//! Durable ACID `redb` Journal-Before-Broadcast & [`NonceLease`] manager (`SPEC-02 §4.3`,
//! `OFFCHAIN_EVM_DEVSECOPS §1.2`, `TM-19`).
//!
//! Atomically persists `(ExecutionId, tx_index, chain, sender, nonce, tx_envelope_hash,
//! state = ReservedPendingBroadcast)` with [`redb::Durability::Immediate`] BEFORE calling
//! `eth_sendRawTransaction`, preventing duplicate-nonce races and crash double-spends.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_bridge::{BoundarySubmissionClaim, CrossChainSagaStore};
use hpm_domain::{BoundaryId, Chain, ExecutableId, ExecutionId, IntentId, SimulationCertificate};
use hpm_execution_ir::LoweredBundle;
use hpm_execution_ir::model::FeeCeiling;
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    TableError,
};
use serde::{Deserialize, Serialize};

use crate::error::{ExecError, FeeKind};
use crate::gate::{AuthorisedAttempt, VerifiedExecutionTicket, verify_pre_broadcast_gate};
use crate::signer::{Eip1559FeeParams, SignedEnvelope, TxFees, verify_signed_tx_matches_sealed};

/// Current durable schema version persisted in [`JournalEntry::schema_version`].
///
/// Version 2 (`R2-M10`) added the raw signed bytes and the persisted deadlines. Version 3 (design
/// §5.10) adds [`JournalEntry::executable`] and the receipt logs of [`TxJournalState::Confirmed`].
/// [`ExecutionJournal::open`] migrates every version-2 row to version 3 (with no executable
/// record and no logs: only bundle rows existed before); rows below version 2 still need an
/// authorized backfill.
pub const CURRENT_JOURNAL_SCHEMA_VERSION: u32 = 3;

/// The schema version [`ExecutionJournal::open`] migrates to [`CURRENT_JOURNAL_SCHEMA_VERSION`].
const MIGRATED_JOURNAL_SCHEMA_VERSION: u32 = 2;

/// One log of a confirmed receipt: what the runtime decodes proceeds and bound ids from
/// (design §5.3.5).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptLog {
    /// Index of the log in its block.
    pub log_index: u64,
    /// Emitting contract.
    pub address: Address,
    /// Topics, `topic0` first.
    pub topics: Vec<B256>,
    /// Unindexed data.
    pub data: Bytes,
}

/// What the signed bytes of one attempt at an executable's nonce are.
#[expect(
    clippy::exhaustive_enums,
    reason = "an executable is submitted, re-priced or cancelled (design §5.10, DD-42)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptKind {
    /// The approved bytes, as first submitted.
    Submit,
    /// The same bytes and nonce with higher fees within the approval's ceiling.
    Reprice,
    /// A zero-value self-send at the nonce, after the approval expired.
    Cancel,
}

/// An attempt a later one replaced at the same nonce; it can still be the one that lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupersededAttempt {
    /// Its transaction hash.
    pub tx_hash: B256,
    /// What it was.
    pub kind: AttemptKind,
    /// Its `maxFeePerGas`.
    pub max_fee_per_gas: u128,
    /// Its `maxPriorityFeePerGas`.
    pub max_priority_fee_per_gas: u128,
}

/// What a schema-3 row of one sealed executable records beyond a bundle row (design §5.10).
///
/// An executable has exactly one row, keyed `executable_id ‖ 0`, and one nonce lease. A re-price
/// or a cancel replaces the row's signed bytes at the same nonce in one write transaction and
/// keeps every hash it replaced, so reconciliation still finds an earlier attempt that wins the
/// race.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableRecord {
    /// The intent id of the approved plan.
    pub intent_id: IntentId,
    /// The executable's step in its run.
    pub step: u16,
    /// What the row's current signed bytes are.
    pub attempt: AttemptKind,
    /// Attempts the current one replaced, oldest first.
    pub superseded: Vec<SupersededAttempt>,
}

impl ExecutableRecord {
    /// Whether a cancel was ever sent at the executable's nonce. A cancel is one-way: the
    /// approved bytes are never re-priced after it (DD-42).
    #[must_use]
    pub fn was_cancelled(&self) -> bool {
        self.attempt == AttemptKind::Cancel
            || self
                .superseded
                .iter()
                .any(|attempt| attempt.kind == AttemptKind::Cancel)
    }
}

/// Persisted store-backed boundary submission claim reference inside [`JournalEntry`] (`R2-B1`).
///
/// Enables crash-before-send recovery and multi-envelope settlement (`R2-M1`) to verify the exact
/// live saga approval and deadlines durably recorded at reservation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PersistedBoundaryClaimRef {
    /// Required async boundary ID.
    pub boundary_id: BoundaryId,
    /// Owning saga ID in `CrossChainSagaStore`.
    pub saga_id: B256,
    /// Unique active `submission_claims` BLAKE3 claim ID.
    pub claim_id: B256,
    /// Governing post-async saga approval expiry Unix seconds.
    pub approval_expires_at_unix_secs: u64,
    /// Approved post-async spend amount bound to this saga.
    pub approved_spend_amount: U256,
}

/// Authorized backfill request upgrading a pre-v2 pending [`JournalEntry`] whose `raw_eip2718`
/// or persisted authorization deadlines were empty (`R2-M10`).
#[derive(Clone, Debug)]
pub struct BackfillPendingTxRequest<'a> {
    /// Owning bundle [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Zero-based transaction index inside `bundle.transactions`.
    pub tx_index: u32,
    /// Signed EIP-2718 wire bytes whose `keccak256` MUST match the journaled `raw_tx_digest` AND
    /// whose decoded/recovered fields MUST match `bundle.transactions[tx_index]`.
    pub raw_eip2718: Vec<u8>,
    /// Concrete lowered bundle matching `execution_id`.
    pub bundle: &'a LoweredBundle,
    /// Concrete REVM simulation certificate bound to `bundle`.
    pub certificate: &'a SimulationCertificate,
    /// Externally supplied operator-approved digest.
    pub expected_approval_digest: B256,
    /// Live `CrossChainSagaStore` (mandatory when `bundle.wave > 0 || !required_boundaries.is_empty()`).
    pub saga_store: Option<&'a CrossChainSagaStore>,
    /// Store-minted active submission claims for Wave 1+ bundles.
    pub boundary_claims: &'a [BoundarySubmissionClaim],
    /// Live current Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// Authorized metadata backfill request for pre-v2 broadcast or confirmed journal entries (`R3-M10`).
///
/// Upgrades legacy `Broadcasted`, `Confirmed`, or `Reorged` rows (`schema_version < 2`) so legacy
/// Wave 1+ bundles can bind their verified tx hashes and settle cleanly without rebroadcasting.
#[derive(Clone, Copy, Debug)]
pub struct BackfillLegacyBroadcastRequest<'a> {
    /// Owning bundle [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Zero-based transaction index inside `bundle.transactions` to backfill.
    pub tx_index: u32,
    /// Complete ordered signed EIP-2718 raw wire bytes for ALL transactions in the bundle
    /// (`0..bundle.transactions.len()`); EVERY envelope is cryptographically verified against
    /// `bundle.transactions[i]` before binding Wave 1+ claims or upgrading the journal row.
    pub all_bundle_raw_eip2718: &'a [Vec<u8>],
    /// Concrete lowered bundle matching `execution_id`.
    pub bundle: &'a LoweredBundle,
    /// Concrete REVM simulation certificate bound to `bundle` (historical expiry permitted since
    /// the transaction was already broadcast/confirmed onchain).
    pub certificate: &'a SimulationCertificate,
    /// Externally supplied operator-approved digest matching `certificate`.
    pub expected_approval_digest: B256,
    /// Live `CrossChainSagaStore` (mandatory when `bundle.wave > 0 || !required_boundaries.is_empty()`).
    pub saga_store: Option<&'a CrossChainSagaStore>,
    /// Store-minted linear submission claims for Wave 1+ bundles (bound atomically to the verified
    /// legacy transaction hashes so `verify_and_settle_post_async_saga` can settle!).
    pub boundary_claims: &'a [BoundarySubmissionClaim],
    /// Live current Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// `redb` table mapping `[execution_id(32) || tx_index_be(4)]` -> canonical JSON [`JournalEntry`].
const EXECUTION_JOURNAL_TABLE: TableDefinition<'_, &[u8; 36], &[u8]> =
    TableDefinition::new("execution_journal");

/// `redb` table mapping `[chain_id_be(8) || sender(20) || nonce_be(8)]` -> canonical JSON
/// [`NonceLeaseRecord`].
const NONCE_LEASES_TABLE: TableDefinition<'_, &[u8; 36], &[u8]> =
    TableDefinition::new("nonce_leases");

/// `redb` metadata table storing durable schema/index versions (`#36`).
const JOURNAL_META_TABLE: TableDefinition<'_, &str, u64> = TableDefinition::new("journal_meta");

/// Key inside [`JOURNAL_META_TABLE`] storing the fully migrated journal schema version.
const META_SCHEMA_VERSION_KEY: &str = "schema_version";

/// `redb` secondary index mapping pending `[execution_id(32) || tx_index_be(4)]` -> `()`
/// for rows where [`TxJournalState::is_pending_reconciliation`] is `true` (`#36`).
const PENDING_JOURNAL_INDEX: TableDefinition<'_, &[u8; 36], ()> =
    TableDefinition::new("pending_journal_index");

/// Compact `"0x..."` hex serialization for `Vec<u8>` fields with seamless backward-compatible
/// deserialization of legacy JSON integer arrays (`[2, 249, ...]`) (`#36`).
mod hex_or_byte_array {
    use std::fmt;

    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = alloy_primitives::hex::encode_prefixed(bytes);
        serializer.serialize_str(&encoded)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesOrHexVisitor;

        impl<'de> Visitor<'de> for BytesOrHexVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 0x-prefixed hex string or byte array")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let stripped = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .unwrap_or(value);
                alloy_primitives::hex::decode(stripped).map_err(E::custom)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let cap = seq.size_hint().unwrap_or(0).min(1_048_576);
                let mut out = Vec::with_capacity(cap);
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(out)
            }

            fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(value.to_vec())
            }
        }

        deserializer.deserialize_any(BytesOrHexVisitor)
    }
}

/// Conditioning mode for a private Ethereum L1 PBS bundle submission rail persisted inside
/// [`JournalEntry::submission_rail`] (`C2-11`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed three-mode Ethereum L1 private PBS bundle conditioning ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PbsBundleConditioning {
    /// Atomic backrun `[T_threat, T_exit]` (`canRevert: false`).
    AtomicBackrun,
    /// Atomic frontrun `[T_exit, T_threat]` requiring `T_threat` to succeed.
    AtomicFrontrunIfPreserving,
    /// Private standalone exit `[T_exit]`.
    PrivateStandaloneCredible,
}

/// Persisted submission rail attached to a [`JournalEntry`] so crash recovery never broadcasts a
/// private Ethereum L1 PBS bundle over a public `eth_sendRawTransaction` RPC rail (`C2-11`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-rail submission ontology: public RPC vs private Ethereum L1 PBS bundle"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubmissionRail {
    /// Standard direct or L2 sequencer `eth_sendRawTransaction` rail.
    #[default]
    PublicRpc,
    /// Private Ethereum L1 PBS builder bundle rail (`eth_sendBundle` / `mev_sendBundle`).
    PrivatePbsBundle {
        /// Atomic bundle conditioning mode.
        conditioning: PbsBundleConditioning,
        /// Optional raw EIP-2718 bytes of `T_threat` required by backrun/frontrun conditioning.
        #[serde(default, with = "opt_hex_or_byte_array")]
        threat_tx_raw: Option<Vec<u8>>,
        /// Target Ethereum L1 block number for bundle inclusion.
        target_block: u64,
        /// Optional RFC-4122 builder `replacementUuid` bytes.
        #[serde(default)]
        replacement_uuid: Option<[u8; 16]>,
        /// Originating short-lived intent expiry timestamp in Unix seconds.
        intent_expires_at_unix: u64,
    },
}

impl SubmissionRail {
    /// Returns `true` iff this journal entry is restricted to a private Ethereum L1 PBS bundle
    /// rail and MUST NEVER be submitted over public `eth_sendRawTransaction`.
    #[must_use]
    pub const fn is_private_pbs(&self) -> bool {
        matches!(self, Self::PrivatePbsBundle { .. })
    }
}

/// Optional `"0x..."` hex serialization for `Option<Vec<u8>>` fields (`C2-11`).
mod opt_hex_or_byte_array {
    use serde::{Deserializer, Serializer};

    use super::hex_or_byte_array;

    #[expect(
        clippy::ref_option,
        reason = "serde(with) serialize hook requires &Option<Vec<u8>>"
    )]
    pub(super) fn serialize<S>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(buf) => hex_or_byte_array::serialize(buf.as_slice(), serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptHexVisitor;

        impl<'de> serde::de::Visitor<'de> for OptHexVisitor {
            type Value = Option<Vec<u8>>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("null, a 0x-prefixed hex string, or a byte array")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(None)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(None)
            }

            fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                hex_or_byte_array::deserialize(deserializer).map(Some)
            }
        }

        deserializer.deserialize_option(OptHexVisitor)
    }
}

/// Closed EVM receipt execution status persisted inside [`TxJournalState::Confirmed`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed EIP-658 transaction receipt execution status ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptExecutionStatus {
    /// Transaction executed without EVM revert (`status == 1`).
    Succeeded,
    /// Transaction included onchain but reverted (`status == 0`).
    Reverted,
}

impl ReceiptExecutionStatus {
    /// Returns `true` iff execution succeeded (`Self::Succeeded`).
    #[must_use]
    pub const fn is_succeeded(self) -> bool {
        matches!(self, Self::Succeeded)
    }
}

/// Verified onchain confirmation metadata passed to [`ExecutionJournal::mark_confirmed`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TxConfirmation {
    /// Canonical EIP-2718 transaction hash.
    pub tx_hash: B256,
    /// Canonical block hash containing the transaction.
    pub block_hash: B256,
    /// Canonical block height.
    pub block_number: u64,
    /// Persisted EIP-658 execution status (`Succeeded` vs `Reverted`).
    pub execution_status: ReceiptExecutionStatus,
    /// Reconciliation Unix timestamp in seconds.
    pub now_unix_secs: u64,
    /// Every log of the receipt, in block order.
    pub logs: Vec<ReceiptLog>,
}

/// Closed lifecycle states of a journaled transaction entry.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed execution journal transaction lifecycle ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxJournalState {
    /// Persisted atomically with an active [`NonceLease`] BEFORE calling `eth_sendRawTransaction`.
    ReservedPendingBroadcast,
    /// Accepted by RPC node via `eth_sendRawTransaction`; awaiting canonical block inclusion.
    Broadcasted {
        /// Canonical EIP-2718 transaction hash.
        tx_hash: B256,
    },
    /// Included in a verified canonical block with persisted EVM execution status.
    Confirmed {
        /// Canonical EIP-2718 transaction hash.
        tx_hash: B256,
        /// Canonical block hash containing this transaction.
        block_hash: B256,
        /// Canonical block height.
        block_number: u64,
        /// Persisted EIP-658 EVM receipt execution status (`Succeeded` or `Reverted`).
        execution_status: ReceiptExecutionStatus,
        /// Every log of the receipt, in block order (schema 3). A row confirmed before schema 3
        /// carries none; such a row is always a bundle row, never an executable row.
        #[serde(default)]
        logs: Vec<ReceiptLog>,
    },
    /// Previously confirmed block was evicted by a chain reorg; nonce lease remains locked until
    /// re-confirmed or explicitly replaced!
    Reorged {
        /// Canonical EIP-2718 transaction hash.
        tx_hash: B256,
        /// Evicted non-canonical block hash.
        evicted_block_hash: B256,
    },
    /// Explicitly replaced at the exact same `(chain, sender, nonce)` with a `>= 12.5%` fee bump.
    Replaced {
        /// Original transaction hash that was superseded.
        original_tx_hash: B256,
        /// Superseding replacement transaction hash.
        replacement_tx_hash: B256,
        /// Replacement EIP-1559 `maxFeePerGas` in wei.
        replacement_max_fee_per_gas: u128,
    },
}

impl TxJournalState {
    /// Returns `true` iff this entry requires reconciliation on crash recovery.
    #[must_use]
    pub const fn is_pending_reconciliation(&self) -> bool {
        matches!(
            self,
            Self::ReservedPendingBroadcast | Self::Broadcasted { .. } | Self::Reorged { .. }
        )
    }
}

/// Closed status of a durable per-`(chain, sender, nonce)` lease record (zero `bool` fields).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed nonce lease lifecycle status ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseStatus {
    /// Nonce is actively leased and cannot be allocated to any other transaction.
    Active,
    /// Transaction confirmed canonically; nonce is permanently consumed onchain.
    ReleasedConfirmed,
    /// Original transaction was explicitly replaced at the same nonce.
    ReleasedReplaced,
}

/// Durable transaction journal record persisted in `redb` BEFORE broadcast.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Durable record schema version ([`CURRENT_JOURNAL_SCHEMA_VERSION`]; legacy v1 rows
    /// deserialize as `0` and require authorized backfill before recovery, `R2-M10`).
    #[serde(default)]
    pub schema_version: u32,
    /// Owning bundle [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Zero-based transaction index inside `LoweredBundle::transactions`.
    pub tx_index: u32,
    /// Total sealed transactions in the owning bundle (`R2-M1`: settlement verifies ALL envelopes!).
    #[serde(default)]
    pub total_bundle_txs: u32,
    /// Target chain.
    pub chain: Chain,
    /// Sender EOA address.
    pub sender: Address,
    /// Leased transaction nonce.
    pub nonce: u64,
    /// Domain-separated BLAKE3 digest of the [`hpm_execution_ir::SealedTxEnvelope`].
    pub tx_envelope_hash: B256,
    /// Canonical Ethereum transaction hash (`keccak256(raw_eip2718)`).
    pub raw_tx_digest: B256,
    /// Exact signed EIP-2718 raw RLP wire bytes persisted BEFORE RPC submission so crash-before-send
    /// recovery can resume the exact original transaction without stranding the nonce (`M3`).
    #[serde(default, with = "hex_or_byte_array")]
    pub raw_eip2718: Vec<u8>,
    /// Persisted bundle / certificate expiration Unix timestamp in seconds (`R2-B1`).
    #[serde(default)]
    pub bundle_expires_at_unix_secs: u64,
    /// Persisted effective approval expiration Unix timestamp (`min(bundle, boundary)`, `R2-B1`).
    #[serde(default)]
    pub approval_expires_at_unix_secs: u64,
    /// Execution wave (`0` = pre-async, `>= 1` = post-async, `R2-B1`).
    #[serde(default)]
    pub wave: u16,
    /// Required upstream async boundary IDs (`R2-B1`).
    #[serde(default)]
    pub required_boundaries: Vec<BoundaryId>,
    /// Store-backed boundary submission claim references verified before every send (`R2-B1`).
    #[serde(default)]
    pub boundary_claim_refs: Vec<PersistedBoundaryClaimRef>,
    /// EIP-1559 `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Approved EIP-1559 fee ceiling persisted at initial reservation (`R2-P0-#4`).
    ///
    /// Legacy rows serialized before this field existed deserialize as `None` and fail closed on
    /// replacement (`replace_unconfirmed_entry`) so a caller can never supply an uncapped ceiling.
    #[serde(default)]
    pub approved_fee_ceiling: Option<FeeCeiling>,
    /// Creation Unix timestamp in seconds.
    pub created_at_unix_secs: u64,
    /// Last state update Unix timestamp in seconds.
    pub updated_at_unix_secs: u64,
    /// Current durable journal state.
    pub state: TxJournalState,
    /// The executable this row sends (schema 3); `None` for a bundle row.
    #[serde(default)]
    pub executable: Option<ExecutableRecord>,
    /// Prior bundle attempts replaced at the exact same `(chain, sender, nonce)` (oldest first),
    /// retained across repricing so reconciliation confirms whichever attempt lands onchain and
    /// the nonce lease stays `Active` until a canonical outcome is verified.
    #[serde(default)]
    pub superseded_attempts: Vec<SupersededAttempt>,
    /// Persisted submission rail (`PublicRpc` vs `PrivatePbsBundle`) preventing standard public
    /// recovery APIs from ever leaking a private L1 PBS bundle onto public mempools (`C2-11`).
    #[serde(default)]
    pub submission_rail: SubmissionRail,
}

impl JournalEntry {
    /// What the attempt that sent `tx_hash` was: the row's current signed bytes or an attempt they
    /// replaced (for either an executable row or a repriced bundle row).
    #[must_use]
    pub fn attempt_of(&self, tx_hash: B256) -> Option<AttemptKind> {
        let record = self.executable.as_ref();
        if tx_hash == self.raw_tx_digest {
            return Some(record.map_or_else(
                || {
                    if self.superseded_attempts.is_empty() {
                        AttemptKind::Submit
                    } else {
                        AttemptKind::Reprice
                    }
                },
                |rec| rec.attempt,
            ));
        }
        if let Some(kind) = record.and_then(|rec| {
            rec.superseded
                .iter()
                .find(|attempt| attempt.tx_hash == tx_hash)
                .map(|attempt| attempt.kind)
        }) {
            return Some(kind);
        }
        self.superseded_attempts
            .iter()
            .find(|attempt| attempt.tx_hash == tx_hash)
            .map(|attempt| attempt.kind)
    }
}

/// Durable nonce lease record enforcing strict mutual exclusion per `(chain, sender, nonce)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceLeaseRecord {
    /// Target chain.
    pub chain: Chain,
    /// Sender EOA address.
    pub sender: Address,
    /// Exclusively leased nonce.
    pub nonce: u64,
    /// Execution ID owning this lease.
    pub execution_id: ExecutionId,
    /// Transaction index within the owning bundle.
    pub tx_index: u32,
    /// Sealed transaction envelope digest bound to this nonce.
    pub tx_envelope_hash: B256,
    /// Current lease status.
    pub status: LeaseStatus,
    /// Timestamp when this lease was acquired.
    pub leased_at_unix_secs: u64,
}

/// Proof token returned when [`crate::Broadcaster`] atomically commits a
/// `ReservedPendingBroadcast` entry + active nonce lease to disk (`Durability::Immediate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceLease {
    /// Target chain.
    pub chain: Chain,
    /// Sender EOA address.
    pub sender: Address,
    /// Exclusively leased nonce.
    pub nonce: u64,
    /// Owning bundle [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Zero-based transaction index inside the bundle.
    pub tx_index: u32,
    /// Sealed transaction envelope digest.
    pub tx_envelope_hash: B256,
    /// Expected Ethereum transaction hash (`keccak256(raw_eip2718)`).
    pub raw_tx_digest: B256,
}

/// Crate-private per-transaction reservation details paired strictly with a sealed
/// [`VerifiedExecutionTicket`] (`R3-B1`: ZERO public journal insertion backdoor!).
pub(crate) struct SealedTxReservation {
    pub tx_index: u32,
    pub nonce: u64,
    pub tx_envelope_hash: B256,
    pub raw_tx_digest: B256,
    pub raw_eip2718: Vec<u8>,
    pub fees: Eip1559FeeParams,
    pub approved_fee_ceiling: FeeCeiling,
    pub now_unix_secs: u64,
}

/// Internal validated input parameters derived exclusively from [`VerifiedExecutionTicket`] +
/// [`SealedTxReservation`].
struct ReserveTxRequest {
    execution_id: ExecutionId,
    tx_index: u32,
    total_bundle_txs: u32,
    chain: Chain,
    sender: Address,
    nonce: u64,
    tx_envelope_hash: B256,
    raw_tx_digest: B256,
    raw_eip2718: Vec<u8>,
    bundle_expires_at_unix_secs: u64,
    approval_expires_at_unix_secs: u64,
    wave: u16,
    required_boundaries: Vec<BoundaryId>,
    boundary_claim_refs: Vec<PersistedBoundaryClaimRef>,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    approved_fee_ceiling: Option<FeeCeiling>,
    now_unix_secs: u64,
    executable: Option<ExecutableRecord>,
    submission_rail: SubmissionRail,
}

/// Crate-private reservation of one attempt at a sealed executable's nonce (design §5.10).
///
/// Only the broadcaster and guardian build one, from the [`AuthorisedAttempt`] of a sealed
/// `ExecutableAuthorization` or `ReplacementAuthorization` (`R3-B1`: no public journal
/// insertion).
pub(crate) struct ExecutableReservation<'a> {
    pub attempt: &'a AuthorisedAttempt,
    pub signed: &'a SignedEnvelope,
    pub now_unix_secs: u64,
    pub submission_rail: SubmissionRail,
}

/// Crate-private replacement transition descriptor for
/// [`ExecutionJournal::mark_replaced_batch_in_write_txn`] (`C2-14`).
pub(crate) struct ReplacedEntryUpdate {
    pub execution_id: ExecutionId,
    pub tx_index: u32,
    pub replacement_tx_hash: B256,
    pub replacement_max_fee_per_gas: u128,
    pub replacement_max_priority_fee_per_gas: u128,
    pub now_unix_secs: u64,
}

/// The journal key of an executable's row (`executable_id ‖ 0`), as a bundle id and index.
#[must_use]
pub const fn executable_row(executable: ExecutableId) -> (ExecutionId, u32) {
    (ExecutionId(executable.0), 0)
}

/// Durable ACID `redb` store managing [`NonceLease`] locks and Journal-Before-Broadcast records.
pub struct ExecutionJournal {
    db: Database,
}

impl fmt::Debug for ExecutionJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionJournal").finish_non_exhaustive()
    }
}

impl ExecutionJournal {
    /// Opens or creates a durable [`ExecutionJournal`] database at `path` and initializes all
    /// tables atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] if `redb` cannot open or initialize `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ExecError> {
        let db = Database::create(path.as_ref())
            .map_err(|e| ExecError::JournalStorage(format!("failed opening redb journal: {e}")))?;
        if is_journal_up_to_date(&db)? {
            return Ok(Self { db });
        }
        let mut write_txn = db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;
        {
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal table failed: {e}"))
            })?;
            let _ = write_txn.open_table(NONCE_LEASES_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open nonce_leases table failed: {e}"))
            })?;
            let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
                ExecError::JournalStorage(format!("open pending_journal_index table failed: {e}"))
            })?;
            let mut meta = write_txn.open_table(JOURNAL_META_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open journal_meta table failed: {e}"))
            })?;
            migrate_v2_rows_and_backfill_pending_index(&mut journal, &mut pending_idx)?;
            let _ = meta
                .insert(
                    META_SCHEMA_VERSION_KEY,
                    u64::from(CURRENT_JOURNAL_SCHEMA_VERSION),
                )
                .map_err(|e| {
                    ExecError::JournalStorage(format!("write journal schema_version failed: {e}"))
                })?;
        }
        write_txn.commit().map_err(|e| {
            ExecError::JournalStorage(format!("initial journal commit failed: {e}"))
        })?;
        Ok(Self { db })
    }

    /// Borrows the underlying durable `redb` [`Database`] for crate-internal guardian tables.
    pub(crate) const fn database(&self) -> &Database {
        &self.db
    }

    /// Atomically acquires durable [`NonceLease`]s AND persists
    /// `TxJournalState::ReservedPendingBroadcast` for EVERY transaction (`0..N`) in a bundle inside
    /// a SINGLE `Durability::Immediate` `redb` write transaction BEFORE Wave 1+ claim binding and
    /// BEFORE `eth_sendRawTransaction` (`R3-B1`, `R4-M1`).
    ///
    /// Strictly crate-private and derives ALL authorization metadata (`execution_id`,
    /// `total_bundle_txs`, `chain`, `sender`, deadlines, `wave`, `required_boundaries`,
    /// `boundary_claim_refs`) EXCLUSIVELY from the sealed [`VerifiedExecutionTicket`] minted by
    /// [`verify_pre_broadcast_gate`].
    pub(crate) fn reserve_bundle_nonces_and_journal_txs(
        &self,
        ticket: &VerifiedExecutionTicket,
        txs: Vec<SealedTxReservation>,
    ) -> Result<Vec<NonceLease>, ExecError> {
        let (reqs, leases_out) = build_bundle_reserve_requests(ticket, txs)?;
        self.commit_reservations(reqs)?;
        Ok(leases_out)
    }

    /// Journals one attempt at a sealed executable's nonce (design §5.10), durably, before it is
    /// sent: the executable's single row (`executable_id ‖ 0`) and its nonce lease.
    ///
    /// A first `Submit`, or a `Cancel` of a nonce that was only exported, inserts the row; an
    /// identical `Submit` of a row still `ReservedPendingBroadcast` resumes it. A `Reprice` or a
    /// `Cancel` of an unconfirmed row replaces its signed bytes in place, keeping the replaced
    /// hash, and needs both fees bumped by [`min_replacement_fee_bump`].
    pub(crate) fn reserve_attempt(&self, res: ExecutableReservation<'_>) -> Result<(), ExecError> {
        let (execution_id, tx_index) = executable_row(res.attempt.executable());
        let existing = self.load_entry(execution_id, tx_index)?;
        match (res.attempt.kind(), existing) {
            (AttemptKind::Reprice, None) => Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("nothing was submitted at this executable's nonce"),
            }),
            (AttemptKind::Submit, Some(prev))
                if prev.state == TxJournalState::ReservedPendingBroadcast
                    && prev.submission_rail.is_private_pbs()
                    && res.submission_rail.is_private_pbs() =>
            {
                self.resume_pending_pbs_attempt(res)
            }
            (AttemptKind::Submit, _) | (AttemptKind::Cancel, None) => {
                self.commit_reservations(vec![executable_reserve_request(res)?])
            }
            (AttemptKind::Reprice | AttemptKind::Cancel, Some(_)) => self.replace_attempt(&res),
        }
    }

    /// Updates an unbroadcasted `ReservedPendingBroadcast` `PrivatePbsBundle` executable row on a
    /// guardian PBS retry/resume without tripping `AlreadySubmitted`, retaining any prior raw tx
    /// hash in `superseded` whenever fees/bytes change (`C2-11`).
    pub(crate) fn resume_pending_pbs_attempt(
        &self,
        res: ExecutableReservation<'_>,
    ) -> Result<(), ExecError> {
        let attempt = res.attempt;
        let (execution_id, tx_index) = executable_row(attempt.executable());
        let raw = res.signed.raw_eip2718();
        let fees = res.signed.fees();
        let new_rail = res.submission_rail;
        let new_hash = res.signed.tx_hash();
        self.update_entry_atomic(execution_id, tx_index, |entry, lease| {
            let fail = |detail| ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed(detail),
            };
            if entry.state != TxJournalState::ReservedPendingBroadcast
                || !entry.submission_rail.is_private_pbs()
                || lease.status != LeaseStatus::Active
            {
                return Err(fail(
                    "PBS retry requires an active ReservedPendingBroadcast PrivatePbsBundle row",
                ));
            }
            if entry.chain != attempt.chain()
                || entry.sender != attempt.sender()
                || entry.nonce != attempt.nonce()
                || entry.tx_envelope_hash != attempt.executable().0
            {
                return Err(fail(
                    "PBS retry disagrees with the journaled chain, sender, nonce, or executable",
                ));
            }
            let Some(record) = entry.executable.as_mut() else {
                return Err(fail("PBS retry requires an executable journal row"));
            };
            if record.intent_id != attempt.intent() || record.step != attempt.step() {
                return Err(fail("PBS retry disagrees with journaled intent or step"));
            }
            if record.was_cancelled() {
                return Err(fail("a cancelled nonce is never retried on PBS"));
            }
            if entry.raw_tx_digest != new_hash {
                record.superseded.push(SupersededAttempt {
                    tx_hash: entry.raw_tx_digest,
                    kind: record.attempt,
                    max_fee_per_gas: entry.max_fee_per_gas,
                    max_priority_fee_per_gas: entry.max_priority_fee_per_gas,
                });
                entry.raw_tx_digest = new_hash;
                entry.raw_eip2718 = raw.to_vec();
                entry.max_fee_per_gas = fees.max_fee_per_gas;
                entry.max_priority_fee_per_gas = fees.max_priority_fee_per_gas;
            }
            entry.submission_rail = new_rail;
            entry.updated_at_unix_secs = res.now_unix_secs;
            Ok(())
        })
        .map(drop)
    }

    /// Replaces the signed bytes of an executable's unconfirmed row with a re-price or a cancel.
    fn replace_attempt(&self, res: &ExecutableReservation<'_>) -> Result<(), ExecError> {
        let attempt = res.attempt;
        let (execution_id, tx_index) = executable_row(attempt.executable());
        let raw = res.signed.raw_eip2718();
        let fees = res.signed.fees();
        self.update_entry_atomic(execution_id, tx_index, |entry, _lease| {
            let fail = |detail| ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed(detail),
            };
            if entry.chain != attempt.chain()
                || entry.sender != attempt.sender()
                || entry.nonce != attempt.nonce()
            {
                return Err(fail(
                    "replacement disagrees with the journaled chain, sender or nonce",
                ));
            }
            let Some(record) = entry.executable.as_mut() else {
                return Err(fail("only an executable row can be re-priced or cancelled"));
            };
            if record.intent_id != attempt.intent() || record.step != attempt.step() {
                return Err(fail(
                    "replacement disagrees with the journaled intent or step",
                ));
            }
            if attempt.kind() == AttemptKind::Reprice && record.was_cancelled() {
                return Err(fail("a cancelled nonce is never re-priced"));
            }
            if entry.raw_tx_digest == res.signed.tx_hash()
                && record.attempt == attempt.kind()
                && entry.state == TxJournalState::ReservedPendingBroadcast
            {
                return Ok(());
            }
            if !matches!(
                entry.state,
                TxJournalState::ReservedPendingBroadcast
                    | TxJournalState::Broadcasted { .. }
                    | TxJournalState::Reorged { .. }
            ) {
                return Err(fail("only an unconfirmed attempt can be replaced"));
            }
            if attempt.kind() == AttemptKind::Reprice
                && let Some(persisted_ceiling) = entry.approved_fee_ceiling
            {
                fees.within(&persisted_ceiling)
                    .map_err(|breach| ExecError::AboveCeiling {
                        executable: attempt.executable(),
                        breach,
                    })?;
            }
            check_fee_bump(
                TxFees {
                    max_fee_per_gas: entry.max_fee_per_gas,
                    max_priority_fee_per_gas: entry.max_priority_fee_per_gas,
                },
                fees,
            )?;
            record.superseded.push(SupersededAttempt {
                tx_hash: entry.raw_tx_digest,
                kind: record.attempt,
                max_fee_per_gas: entry.max_fee_per_gas,
                max_priority_fee_per_gas: entry.max_priority_fee_per_gas,
            });
            record.attempt = attempt.kind();
            entry.raw_tx_digest = res.signed.tx_hash();
            entry.raw_eip2718 = raw.to_vec();
            entry.max_fee_per_gas = fees.max_fee_per_gas;
            entry.max_priority_fee_per_gas = fees.max_priority_fee_per_gas;
            entry.state = TxJournalState::ReservedPendingBroadcast;
            entry.updated_at_unix_secs = res.now_unix_secs;
            Ok(())
        })
        .map(drop)
    }

    /// Stages a fee-bumped re-price of an unconfirmed bundle row in a recoverable pending state
    /// (`ReservedPendingBroadcast`) BEFORE calling `eth_sendRawTransaction`, keeping the nonce
    /// lease `Active` and retaining every superseded attempt hash so reconciliation confirms
    /// whichever attempt wins onchain and RPC failures never strand the row or leak the lease.
    pub(crate) fn stage_bundle_replacement(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        replacement: &SignedEnvelope,
        now_unix_secs: u64,
    ) -> Result<JournalEntry, ExecError> {
        let fees = replacement.fees();
        let replacement_hash = replacement.tx_hash();
        let raw = replacement.raw_eip2718();
        self.update_entry_atomic(execution_id, tx_index, |entry, lease| {
            let fail = |detail| ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed(detail),
            };
            if entry.executable.is_some() {
                return Err(fail(
                    "executable rows must be replaced via submit_replacement with a ReplacementAuthorization",
                ));
            }
            if entry.chain != replacement.chain()
                || entry.sender != replacement.sender()
                || entry.nonce != replacement.nonce()
            {
                return Err(fail(
                    "replacement disagrees with the journaled chain, sender or nonce",
                ));
            }
            if lease.status != LeaseStatus::Active {
                return Err(fail(
                    "cannot stage bundle replacement when nonce lease is not Active",
                ));
            }
            if entry.raw_tx_digest == replacement_hash
                && entry.state == TxJournalState::ReservedPendingBroadcast
                && let Some(prev) = entry.superseded_attempts.last()
            {
                let Some(persisted_ceiling) = entry.approved_fee_ceiling else {
                    return Err(fail(
                        "legacy journal entry lacks persisted approved_fee_ceiling; refusing uncapped fee replacement",
                    ));
                };
                fees.within(&persisted_ceiling)
                    .map_err(|breach| ExecError::AboveCeiling {
                        executable: ExecutableId(entry.execution_id.0),
                        breach,
                    })?;
                check_fee_bump(
                    TxFees {
                        max_fee_per_gas: prev.max_fee_per_gas,
                        max_priority_fee_per_gas: prev.max_priority_fee_per_gas,
                    },
                    fees,
                )?;
                return Ok(());
            }
            if !entry.state.is_pending_reconciliation() {
                return Err(fail("cannot replace Confirmed or already-Replaced tx"));
            }
            if replacement_hash == entry.raw_tx_digest
                || entry
                    .superseded_attempts
                    .iter()
                    .any(|prev| prev.tx_hash == replacement_hash)
            {
                return Err(fail(
                    "replacement_tx_hash cannot self-replace an existing attempt hash",
                ));
            }
            let Some(persisted_ceiling) = entry.approved_fee_ceiling else {
                return Err(fail(
                    "legacy journal entry lacks persisted approved_fee_ceiling; refusing uncapped fee replacement",
                ));
            };
            fees.within(&persisted_ceiling)
                .map_err(|breach| ExecError::AboveCeiling {
                    executable: ExecutableId(entry.execution_id.0),
                    breach,
                })?;
            check_fee_bump(
                TxFees {
                    max_fee_per_gas: entry.max_fee_per_gas,
                    max_priority_fee_per_gas: entry.max_priority_fee_per_gas,
                },
                fees,
            )?;
            let prev_kind = if entry.superseded_attempts.is_empty() {
                AttemptKind::Submit
            } else {
                AttemptKind::Reprice
            };
            entry.superseded_attempts.push(SupersededAttempt {
                tx_hash: entry.raw_tx_digest,
                kind: prev_kind,
                max_fee_per_gas: entry.max_fee_per_gas,
                max_priority_fee_per_gas: entry.max_priority_fee_per_gas,
            });
            entry.raw_tx_digest = replacement_hash;
            entry.raw_eip2718 = raw.to_vec();
            entry.max_fee_per_gas = fees.max_fee_per_gas;
            entry.max_priority_fee_per_gas = fees.max_priority_fee_per_gas;
            entry.state = TxJournalState::ReservedPendingBroadcast;
            entry.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// Commits the leases and `ReservedPendingBroadcast` rows of `reqs` in one
    /// `Durability::Immediate` write transaction; an identical pending row is resumed.
    fn commit_reservations(&self, reqs: Vec<ReserveTxRequest>) -> Result<(), ExecError> {
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;

        let any_inserted = {
            let mut leases = write_txn
                .open_table(NONCE_LEASES_TABLE)
                .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
            })?;
            let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
                ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
            })?;
            let mut inserted = false;
            let mut scratch = JournalEncodeScratch::new();
            for req in reqs {
                let journal_key = encode_journal_key(req.execution_id, req.tx_index);
                let lease_key = encode_nonce_key(req.chain, req.sender, req.nonce);
                match check_reserve_conflicts(&leases, &journal, &lease_key, &journal_key, &req)? {
                    ReserveDecision::ResumeExistingPending => {}
                    ReserveDecision::InsertNew => {
                        encode_initial_reserve_records_into(req, &mut scratch);
                        leases
                            .insert(&lease_key, scratch.lease_buf.as_slice())
                            .map_err(|e| {
                                ExecError::JournalStorage(format!(
                                    "nonce_leases insert failed: {e}"
                                ))
                            })?;
                        journal
                            .insert(&journal_key, scratch.entry_buf.as_slice())
                            .map_err(|e| {
                                ExecError::JournalStorage(format!(
                                    "execution_journal insert failed: {e}"
                                ))
                            })?;
                        let _ = pending_idx.insert(&journal_key, ()).map_err(|e| {
                            ExecError::JournalStorage(format!(
                                "pending_journal_index insert failed: {e}"
                            ))
                        })?;
                        inserted = true;
                    }
                }
            }
            inserted
        };

        if any_inserted {
            write_txn
                .commit()
                .map_err(|e| ExecError::JournalStorage(format!("reserve commit failed: {e}")))?;
        } else {
            write_txn
                .abort()
                .map_err(|e| ExecError::JournalStorage(format!("reserve abort failed: {e}")))?;
        }
        Ok(())
    }

    /// Transitions a journaled entry from `ReservedPendingBroadcast` to `Broadcasted(tx_hash)`.
    ///
    /// Idempotent when already `Broadcasted` with the identical `tx_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalTransitionError`] on missing entry, mismatched `tx_hash`, or
    /// illegal prior state.
    pub fn mark_broadcasted(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        tx_hash: B256,
        now_unix_secs: u64,
    ) -> Result<JournalEntry, ExecError> {
        self.update_entry_atomic(execution_id, tx_index, |entry, _lease| {
            let _changed = apply_broadcasted_transition(
                execution_id,
                tx_index,
                tx_hash,
                now_unix_secs,
                entry,
            )?;
            Ok(())
        })
    }

    /// Atomically transitions all `(tx_index, tx_hash)` entries for `execution_id` from
    /// `ReservedPendingBroadcast` (or `Reorged`) to `Broadcasted(tx_hash)` inside a SINGLE
    /// `Durability::Immediate` `redb` write transaction (`1 + N -> 2` total fsyncs per bundle).
    ///
    /// Returns an empty `Vec` with zero write transactions when `broadcasted` is empty, and is
    /// idempotent for entries already in `Broadcasted { tx_hash }` with the identical `tx_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalTransitionError`] or [`ExecError::JournalStorage`] if any entry
    /// is missing, lacks an owned nonce lease, has a mismatched `tx_hash`, or is in an illegal
    /// prior state (aborting the entire write transaction atomically).
    pub fn mark_broadcasted_batch(
        &self,
        execution_id: ExecutionId,
        broadcasted: &[(u32, B256)],
        now_unix_secs: u64,
    ) -> Result<Vec<JournalEntry>, ExecError> {
        if broadcasted.is_empty() {
            return Ok(Vec::new());
        }

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;

        let (updated_entries, any_changed) = {
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
            })?;
            let leases = write_txn
                .open_table(NONCE_LEASES_TABLE)
                .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
            let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
                ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
            })?;

            let mut out = Vec::with_capacity(broadcasted.len());
            let mut any_mutated = false;
            let mut entry_buf = Vec::new();

            for &(tx_index, tx_hash) in broadcasted {
                let journal_key = encode_journal_key(execution_id, tx_index);
                let mut entry = load_owned_journal_entry_in_txn(
                    &journal,
                    &leases,
                    &journal_key,
                    execution_id,
                    tx_index,
                )?;
                let changed = apply_broadcasted_transition(
                    execution_id,
                    tx_index,
                    tx_hash,
                    now_unix_secs,
                    &mut entry,
                )?;
                if changed {
                    fast_json::encode_journal_entry_into(&entry, &mut entry_buf);
                    journal
                        .insert(&journal_key, entry_buf.as_slice())
                        .map_err(|e| {
                            ExecError::JournalStorage(format!(
                                "execution_journal insert failed: {e}"
                            ))
                        })?;
                    sync_pending_index_entry(&mut pending_idx, &journal_key, &entry.state)?;
                    any_mutated = true;
                }
                out.push(entry);
            }

            (out, any_mutated)
        };

        if any_changed {
            write_txn.commit().map_err(|e| {
                ExecError::JournalStorage(format!("mark_broadcasted_batch commit failed: {e}"))
            })?;
        } else {
            write_txn.abort().map_err(|e| {
                ExecError::JournalStorage(format!("mark_broadcasted_batch abort failed: {e}"))
            })?;
        }

        Ok(updated_entries)
    }

    /// Transitions a journaled entry to `Confirmed(block_hash, block_number, logs)` and updates
    /// the associated nonce lease to [`LeaseStatus::ReleasedConfirmed`].
    ///
    /// Allowed from `ReservedPendingBroadcast` (crash immediately after send before marking
    /// broadcasted), `Broadcasted`, or `Reorged` (re-included on canonical branch). The confirmed
    /// hash is the row's current attempt or, for an executable row, an attempt it superseded that
    /// won the race ([`JournalEntry::attempt_of`]).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalTransitionError`] on zero `block_hash` or illegal state.
    pub fn mark_confirmed(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        confirmation: TxConfirmation,
    ) -> Result<JournalEntry, ExecError> {
        if confirmation.block_hash.is_zero() {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("confirmed block_hash must be non-zero"),
            });
        }
        self.update_entry_atomic(execution_id, tx_index, |entry, lease| {
            let _ = apply_confirmed_transition(execution_id, tx_index, confirmation, entry, lease)?;
            Ok(())
        })
    }

    /// Atomically transitions multiple journal entries to `Confirmed` and updates their
    /// associated nonce leases to [`LeaseStatus::ReleasedConfirmed`] inside a SINGLE
    /// `Durability::Immediate` `redb` write transaction (1 fsync instead of `N`).
    ///
    /// Strictly all-or-nothing: if ANY entry fails validation (zero `block_hash`, missing row or
    /// lease, stale lease ownership, mismatched `tx_hash`, or illegal state transition), the
    /// entire write transaction aborts without mutating any row.
    ///
    /// Returns the updated [`JournalEntry`] records in exact input order.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalTransitionError`] or [`ExecError::JournalStorage`].
    pub fn mark_confirmed_batch(
        &self,
        confirmations: Vec<(ExecutionId, u32, TxConfirmation)>,
    ) -> Result<Vec<JournalEntry>, ExecError> {
        if confirmations.is_empty() {
            return Ok(Vec::new());
        }
        for &(execution_id, tx_index, ref confirmation) in &confirmations {
            if confirmation.block_hash.is_zero() {
                return Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index,
                    detail: Cow::Borrowed("confirmed block_hash must be non-zero"),
                });
            }
        }

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;

        let (updated, any_mutated) = {
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
            })?;
            let mut leases = write_txn
                .open_table(NONCE_LEASES_TABLE)
                .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
            let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
                ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
            })?;

            let mut out = Vec::with_capacity(confirmations.len());
            let mut mutated_any = false;
            let mut scratch = JournalEncodeScratch::new();

            for (execution_id, tx_index, confirmation) in confirmations {
                let journal_key = encode_journal_key(execution_id, tx_index);
                let (mut entry, lease_key, mut lease) = load_owned_entry_and_lease_in_txn(
                    &journal,
                    &leases,
                    &journal_key,
                    execution_id,
                    tx_index,
                )?;

                let changed = apply_confirmed_transition(
                    execution_id,
                    tx_index,
                    confirmation,
                    &mut entry,
                    &mut lease,
                )?;
                if changed {
                    scratch.persist_entry_and_lease(
                        &mut journal,
                        &mut leases,
                        &mut pending_idx,
                        (&journal_key, &lease_key),
                        &entry,
                        &lease,
                    )?;
                    mutated_any = true;
                }
                out.push(entry);
            }
            (out, mutated_any)
        };

        if any_mutated {
            write_txn.commit().map_err(|e| {
                ExecError::JournalStorage(format!("journal batch confirm commit failed: {e}"))
            })?;
        } else {
            write_txn.abort().map_err(|e| {
                ExecError::JournalStorage(format!("journal batch confirm abort failed: {e}"))
            })?;
        }

        Ok(updated)
    }

    /// Atomically transitions multiple previously `Confirmed` entries to `Reorged` and re-locks
    /// their [`NonceLeaseRecord`]s as [`LeaseStatus::Active`] inside a SINGLE
    /// `Durability::Immediate` `redb` write transaction (1 fsync instead of `N`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalTransitionError`] or [`ExecError::JournalStorage`].
    pub fn mark_reorged_batch(
        &self,
        reorgs: Vec<(ExecutionId, u32, B256, u64)>,
    ) -> Result<Vec<JournalEntry>, ExecError> {
        if reorgs.is_empty() {
            return Ok(Vec::new());
        }
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;

        let updated = {
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
            })?;
            let mut leases = write_txn
                .open_table(NONCE_LEASES_TABLE)
                .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
            let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
                ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
            })?;

            let mut out = Vec::with_capacity(reorgs.len());
            let mut scratch = JournalEncodeScratch::new();
            for (execution_id, tx_index, evicted_block_hash, now_unix_secs) in reorgs {
                let journal_key = encode_journal_key(execution_id, tx_index);
                let (mut entry, lease_key, mut lease) = load_owned_entry_and_lease_in_txn(
                    &journal,
                    &leases,
                    &journal_key,
                    execution_id,
                    tx_index,
                )?;

                match entry.state {
                    TxJournalState::Confirmed {
                        tx_hash,
                        block_hash,
                        ..
                    } if block_hash == evicted_block_hash => {
                        entry.state = TxJournalState::Reorged {
                            tx_hash,
                            evicted_block_hash,
                        };
                        entry.updated_at_unix_secs = now_unix_secs;
                        lease.status = LeaseStatus::Active;
                    }
                    _ => {
                        return Err(ExecError::JournalTransitionError {
                            execution_id,
                            tx_index,
                            detail: Cow::Borrowed(
                                "mark_reorged requires Confirmed entry matching evicted_block_hash",
                            ),
                        });
                    }
                }

                scratch.persist_entry_and_lease(
                    &mut journal,
                    &mut leases,
                    &mut pending_idx,
                    (&journal_key, &lease_key),
                    &entry,
                    &lease,
                )?;
                out.push(entry);
            }
            out
        };

        write_txn.commit().map_err(|e| {
            ExecError::JournalStorage(format!("journal batch reorg commit failed: {e}"))
        })?;
        Ok(updated)
    }

    /// Transitions a previously `Confirmed` entry to `Reorged` when its block hash is evicted off
    /// the canonical chain, immediately re-locking the [`NonceLeaseRecord`] as
    /// [`LeaseStatus::Active`] so the nonce cannot be silently reused.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalTransitionError`] if the entry is not currently `Confirmed`.
    pub fn mark_reorged(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        evicted_block_hash: B256,
        now_unix_secs: u64,
    ) -> Result<JournalEntry, ExecError> {
        self.update_entry_atomic(execution_id, tx_index, |entry, lease| match entry.state {
            TxJournalState::Confirmed {
                tx_hash,
                block_hash,
                ..
            } if block_hash == evicted_block_hash => {
                entry.state = TxJournalState::Reorged {
                    tx_hash,
                    evicted_block_hash,
                };
                entry.updated_at_unix_secs = now_unix_secs;
                lease.status = LeaseStatus::Active;
                Ok(())
            }
            _ => Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed(
                    "mark_reorged requires Confirmed entry matching evicted_block_hash",
                ),
            }),
        })
    }

    /// Transitions an unconfirmed (`ReservedPendingBroadcast` | `Broadcasted` | `Reorged`) entry
    /// to `Replaced`, strictly enforcing non-self-replacement (`replacement_tx_hash` differs from
    /// the current and any superseded attempt hashes) and the `>= 12.5%` checked integer EIP-1559
    /// fee bump rule on BOTH `max_fee_per_gas` AND `max_priority_fee_per_gas`, and releasing the
    /// lease as [`LeaseStatus::ReleasedReplaced`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::FeeBumpInsufficient`] or [`ExecError::JournalTransitionError`].
    pub fn mark_replaced(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        replacement_tx_hash: B256,
        replacement_max_fee_per_gas: u128,
        replacement_max_priority_fee_per_gas: u128,
        now_unix_secs: u64,
    ) -> Result<JournalEntry, ExecError> {
        if replacement_tx_hash.is_zero() {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("replacement_tx_hash must be non-zero"),
            });
        }
        self.update_entry_atomic(execution_id, tx_index, |entry, lease| {
            apply_replaced_transition(
                execution_id,
                tx_index,
                replacement_tx_hash,
                replacement_max_fee_per_gas,
                replacement_max_priority_fee_per_gas,
                now_unix_secs,
                entry,
                lease,
            )
        })
    }

    /// Applies one or more `Replaced` transitions (enforcing non-self-replacement, `>= 12.5%`
    /// EIP-1559 fee bump, lease ownership, `LeaseStatus::ReleasedReplaced`, and
    /// `PENDING_JOURNAL_INDEX` removal) inside a caller-owned `redb::WriteTransaction`.
    ///
    /// Allows `guardian` to commit all `N` `mark_replaced` transitions together with
    /// `GUARDIAN_L2_EXITS_TABLE` deletions inside ONE `Durability::Immediate` commit (`2N -> 1`
    /// fsyncs, `C2-14`).
    pub(crate) fn mark_replaced_batch_in_write_txn(
        write_txn: &redb::WriteTransaction,
        updates: &[ReplacedEntryUpdate],
    ) -> Result<Vec<JournalEntry>, ExecError> {
        if updates.is_empty() {
            return Ok(Vec::new());
        }
        let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let mut leases = write_txn
            .open_table(NONCE_LEASES_TABLE)
            .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
        let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
            ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
        })?;

        let mut updated_entries = Vec::with_capacity(updates.len());
        let mut scratch = JournalEncodeScratch::new();
        for upd in updates {
            if upd.replacement_tx_hash.is_zero() {
                return Err(ExecError::JournalTransitionError {
                    execution_id: upd.execution_id,
                    tx_index: upd.tx_index,
                    detail: Cow::Borrowed("replacement_tx_hash must be non-zero"),
                });
            }
            let journal_key = encode_journal_key(upd.execution_id, upd.tx_index);
            let (mut entry, lease_key, mut lease) = load_owned_entry_and_lease_in_txn(
                &journal,
                &leases,
                &journal_key,
                upd.execution_id,
                upd.tx_index,
            )?;

            apply_replaced_transition(
                upd.execution_id,
                upd.tx_index,
                upd.replacement_tx_hash,
                upd.replacement_max_fee_per_gas,
                upd.replacement_max_priority_fee_per_gas,
                upd.now_unix_secs,
                &mut entry,
                &mut lease,
            )?;

            scratch.persist_entry_and_lease(
                &mut journal,
                &mut leases,
                &mut pending_idx,
                (&journal_key, &lease_key),
                &entry,
                &lease,
            )?;
            updated_entries.push(entry);
        }

        Ok(updated_entries)
    }

    /// Loads a single journal entry by `(execution_id, tx_index)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on read or deserialization failure.
    pub fn load_entry(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
    ) -> Result<Option<JournalEntry>, ExecError> {
        let key = encode_journal_key(execution_id, tx_index);
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
        let table = read_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let Some(guard) = table
            .get(&key)
            .map_err(|e| ExecError::JournalStorage(format!("journal get failed: {e}")))?
        else {
            return Ok(None);
        };
        let entry = fast_json::decode_journal_entry(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?;
        Ok(Some(entry))
    }

    /// Loads multiple journal rows by `(execution_id, tx_index)` inside a SINGLE `redb` read
    /// transaction and table handle.
    ///
    /// Returns entries in the exact input order of `targets`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on read or deserialization failure.
    pub fn load_entries_batch(
        &self,
        targets: &[(ExecutionId, u32)],
    ) -> Result<Vec<Option<JournalEntry>>, ExecError> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
        let table = read_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let mut out = Vec::with_capacity(targets.len());
        for &(execution_id, tx_index) in targets {
            let key = encode_journal_key(execution_id, tx_index);
            let entry = match table
                .get(&key)
                .map_err(|e| ExecError::JournalStorage(format!("journal get failed: {e}")))?
            {
                Some(guard) => {
                    Some(fast_json::decode_journal_entry(guard.value()).map_err(|e| {
                        ExecError::JournalStorage(format!("corrupt journal entry: {e}"))
                    })?)
                }
                None => None,
            };
            out.push(entry);
        }
        Ok(out)
    }

    /// Loads multiple executable journal rows (`executable_id ‖ 0`) inside a SINGLE `redb` read
    /// transaction and table handle (`#74`).
    ///
    /// Returns entries in the exact input order of `ids`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on read or deserialization failure.
    pub fn load_executable_entries_batch(
        &self,
        ids: &[ExecutableId],
    ) -> Result<Vec<Option<JournalEntry>>, ExecError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
        let table = read_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let mut out = Vec::with_capacity(ids.len());
        for &exe_id in ids {
            let (execution_id, tx_index) = executable_row(exe_id);
            let key = encode_journal_key(execution_id, tx_index);
            let entry = match table
                .get(&key)
                .map_err(|e| ExecError::JournalStorage(format!("journal get failed: {e}")))?
            {
                Some(guard) => {
                    Some(fast_json::decode_journal_entry(guard.value()).map_err(|e| {
                        ExecError::JournalStorage(format!("corrupt journal entry: {e}"))
                    })?)
                }
                None => None,
            };
            out.push(entry);
        }
        Ok(out)
    }

    /// Loads the durable [`NonceLeaseRecord`] for `(chain, sender, nonce)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on read or deserialization failure.
    pub fn load_nonce_lease(
        &self,
        chain: Chain,
        sender: Address,
        nonce: u64,
    ) -> Result<Option<NonceLeaseRecord>, ExecError> {
        let key = encode_nonce_key(chain, sender, nonce);
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(NONCE_LEASES_TABLE)
            .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
        let Some(guard) = table
            .get(&key)
            .map_err(|e| ExecError::JournalStorage(format!("nonce_leases get failed: {e}")))?
        else {
            return Ok(None);
        };
        let rec = fast_json::decode_nonce_lease(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt nonce lease: {e}")))?;
        Ok(Some(rec))
    }

    /// Returns entries for an optional execution and all pending entries.
    /// Read clean, current journals with a shared lock. A journal requiring
    /// recovery or migration still goes through [`Self::open`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on open, migration or read failure.
    pub fn inspect_status(
        path: &Path,
        execution_id: Option<ExecutionId>,
    ) -> Result<(Vec<JournalEntry>, Vec<JournalEntry>), ExecError> {
        if let Ok(db) = redb::ReadOnlyDatabase::open(path)
            && is_journal_up_to_date(&db)?
        {
            let read_txn = db
                .begin_read()
                .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
            let queried = match execution_id {
                Some(id) => Self::load_entries_for_execution_in(&read_txn, id)?,
                None => Vec::new(),
            };
            return Ok((queried, Self::list_pending_entries_in(&read_txn)?));
        }
        let journal = Self::open(path)?;
        let queried = match execution_id {
            Some(id) => journal.load_entries_for_execution(id)?,
            None => Vec::new(),
        };
        Ok((queried, journal.list_pending_entries()?))
    }

    /// Loads ALL journal entries belonging to `execution_id`, sorted ascending by `tx_index`
    /// (`R2-M1`: enables multi-envelope canonical settlement verification).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on iteration or deserialization failure.
    pub fn load_entries_for_execution(
        &self,
        execution_id: ExecutionId,
    ) -> Result<Vec<JournalEntry>, ExecError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
        Self::load_entries_for_execution_in(&read_txn, execution_id)
    }

    fn load_entries_for_execution_in(
        read_txn: &redb::ReadTransaction,
        execution_id: ExecutionId,
    ) -> Result<Vec<JournalEntry>, ExecError> {
        let table = read_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let start_key = encode_journal_key(execution_id, 0);
        let end_key = encode_journal_key(execution_id, u32::MAX);
        let mut out = Vec::new();
        for row in table
            .range(&start_key..=&end_key)
            .map_err(|e| ExecError::JournalStorage(format!("journal range failed: {e}")))?
        {
            let (_k, v) = row.map_err(|e| {
                ExecError::JournalStorage(format!("journal range entry failed: {e}"))
            })?;
            let entry: JournalEntry = fast_json::decode_journal_entry(v.value())
                .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?;
            if entry.execution_id == execution_id {
                out.push(entry);
            }
        }
        out.sort_unstable_by_key(|e| e.tx_index);
        Ok(out)
    }

    /// Explicitly upgrades a legacy pre-v2 `ReservedPendingBroadcast` journal row whose
    /// `raw_eip2718` or persisted deadlines were empty (`R2-M10`), preventing stranded nonce leases
    /// across upgrades without EVER relaxing cryptographic or live saga authorization.
    ///
    /// Strictly verifies:
    /// - Full [`verify_pre_broadcast_gate`] on `(bundle, certificate, expected_approval_digest,
    ///   saga_store, boundary_claims, now_unix_secs)`.
    /// - `keccak256(req.raw_eip2718) == entry.raw_tx_digest`.
    /// - Full decoded EIP-1559 wire-byte & `k256` signer recovery parity via
    ///   [`verify_signed_tx_matches_sealed`] against `bundle.transactions[tx_index]` and the
    ///   entry's `(chain, sender, nonce, tx_envelope_hash)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if the entry is missing, not legacy `ReservedPendingBroadcast`,
    /// unauthorized, expired, or fails digest/wire-byte parity.
    pub fn backfill_legacy_pending_entry(
        &self,
        req: BackfillPendingTxRequest<'_>,
    ) -> Result<JournalEntry, ExecError> {
        let ticket = verify_pre_broadcast_gate(
            req.bundle,
            req.certificate,
            req.expected_approval_digest,
            req.now_unix_secs,
            req.saga_store,
            req.boundary_claims,
        )?;
        if ticket.execution_id() != req.execution_id {
            return Err(ExecError::CertificateMismatch {
                expected_execution_id: req.execution_id,
                certificate_execution_id: ticket.execution_id().0,
            });
        }
        let idx = usize::try_from(req.tx_index).map_err(|_| ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed("tx_index exceeds usize"),
        })?;
        let sealed = req
            .bundle
            .transactions
            .get(idx)
            .ok_or(ExecError::JournalTransitionError {
                execution_id: req.execution_id,
                tx_index: req.tx_index,
                detail: Cow::Borrowed("tx_index out of bounds for bundle.transactions"),
            })?;
        let fees = Eip1559FeeParams {
            max_fee_per_gas: req.bundle.max_fee_per_gas,
            max_priority_fee_per_gas: req.bundle.max_priority_fee_per_gas,
            gas_limit: req.bundle.gas_limit,
        };
        let verified_tx_hash = verify_signed_tx_matches_sealed(
            &req.raw_eip2718,
            req.tx_index,
            ticket.chain(),
            ticket.sender(),
            sealed,
            fees,
        )?;
        let expected_env_hash = sealed.tx_digest(ticket.chain(), ticket.sender());
        let effective_approval_exp = ticket.effective_approval_expires_at();
        let req_boundaries = req.bundle.required_boundaries.as_slice().to_vec();
        let claim_refs = ticket.boundary_claim_refs().to_vec();
        let raw_bytes = req.raw_eip2718;

        self.update_entry_atomic(req.execution_id, req.tx_index, |entry, _lease| {
            if entry.state != TxJournalState::ReservedPendingBroadcast {
                return Err(ExecError::JournalTransitionError {
                    execution_id: req.execution_id,
                    tx_index: req.tx_index,
                    detail: Cow::Borrowed("backfill requires ReservedPendingBroadcast state"),
                });
            }
            if !entry.raw_eip2718.is_empty()
                && entry.schema_version >= CURRENT_JOURNAL_SCHEMA_VERSION
            {
                return Err(ExecError::JournalTransitionError {
                    execution_id: req.execution_id,
                    tx_index: req.tx_index,
                    detail: Cow::Borrowed("journal entry already populated under current schema"),
                });
            }
            if entry.chain != ticket.chain()
                || entry.sender != ticket.sender()
                || entry.nonce != sealed.nonce
                || entry.tx_envelope_hash != expected_env_hash
                || entry.raw_tx_digest != verified_tx_hash
            {
                return Err(ExecError::JournalTransitionError {
                    execution_id: req.execution_id,
                    tx_index: req.tx_index,
                    detail: Cow::Borrowed(
                        "backfill payload disagrees with persisted journal identity or raw_tx_digest",
                    ),
                });
            }
            entry.schema_version = CURRENT_JOURNAL_SCHEMA_VERSION;
            entry.total_bundle_txs = ticket.tx_count();
            entry.raw_eip2718 = raw_bytes;
            entry.bundle_expires_at_unix_secs = ticket.expires_at_unix_secs();
            entry.approval_expires_at_unix_secs = effective_approval_exp;
            entry.wave = ticket.wave();
            entry.required_boundaries = req_boundaries;
            entry.boundary_claim_refs = claim_refs;
            if entry.approved_fee_ceiling.is_none() {
                entry.approved_fee_ceiling = Some(FeeCeiling {
                    max_fee_per_gas: req.bundle.max_fee_per_gas,
                    max_priority_fee_per_gas: req.bundle.max_priority_fee_per_gas,
                });
            }
            entry.updated_at_unix_secs = req.now_unix_secs;
            Ok(())
        })
    }

    /// Explicitly upgrades a legacy pre-v2 ALREADY-`Broadcasted` / `Confirmed` / `Reorged` journal
    /// row (`schema_version < 2`) so already-dispatched legacy Wave 1+ bundles can bind their
    /// verified transaction hashes into `CrossChainSagaStore` and settle cleanly WITHOUT
    /// rebroadcasting (`R3-M10`).
    ///
    /// Strictly rejects current v2 rows (`schema_version >= 2`), verifies full sealed bundle +
    /// certificate authenticity + wire-byte/signer recovery parity across ALL bundle envelopes,
    /// binds verified tx hashes into any Wave 1+ submission claims, and upgrades the journal row
    /// atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] if the entry is missing, not in a broadcast/confirmed/reorged legacy
    /// state, already on schema v2+, fails bundle/cert/wire-byte parity, or fails Wave 1+ claim
    /// binding.
    pub fn backfill_legacy_broadcast_metadata(
        &self,
        req: BackfillLegacyBroadcastRequest<'_>,
    ) -> Result<JournalEntry, ExecError> {
        let (verified_hashes, expected_env_hash, target_nonce, target_raw) =
            verify_legacy_broadcast_envelopes(&req)?;
        let target_idx =
            usize::try_from(req.tx_index).map_err(|_| ExecError::JournalTransitionError {
                execution_id: req.execution_id,
                tx_index: req.tx_index,
                detail: Cow::Borrowed("tx_index exceeds usize"),
            })?;
        let target_tx_hash =
            verified_hashes
                .get(target_idx)
                .copied()
                .ok_or(ExecError::JournalTransitionError {
                    execution_id: req.execution_id,
                    tx_index: req.tx_index,
                    detail: Cow::Borrowed("tx_index out of bounds"),
                })?;
        let total_txs = u32::try_from(req.bundle.transactions.len())
            .map_err(|_| ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded))?;
        let req_boundaries = Vec::from(req.bundle.required_boundaries.as_slice());
        let journal_key = encode_journal_key(req.execution_id, req.tx_index);

        // R5-M5: Acquire redb's exclusive write transaction FIRST (serializing against any
        // concurrent in-process OR cross-process `mark_replaced`), validate the persisted legacy
        // row + lease ownership INSIDE that exclusive write txn, THEN bind/reauthenticate claims
        // in CrossChainSagaStore, write the upgraded row in the SAME write txn, and commit!
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;

        let updated = {
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
            })?;
            let leases = write_txn
                .open_table(NONCE_LEASES_TABLE)
                .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
            let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
                ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
            })?;

            let mut entry = load_owned_journal_entry_in_txn(
                &journal,
                &leases,
                &journal_key,
                req.execution_id,
                req.tx_index,
            )?;

            validate_legacy_broadcast_target_entry(
                &entry,
                &req,
                target_tx_hash,
                target_nonce,
                expected_env_hash,
            )?;

            let (min_boundary_exp, claim_refs) = bind_legacy_broadcast_claims(&req)?;
            let effective_approval_exp = min_boundary_exp
                .map_or(req.bundle.expires_at_unix_secs, |b| {
                    b.min(req.bundle.expires_at_unix_secs)
                });
            entry.schema_version = CURRENT_JOURNAL_SCHEMA_VERSION;
            entry.total_bundle_txs = total_txs;
            entry.raw_eip2718 = target_raw;
            entry.bundle_expires_at_unix_secs = req.bundle.expires_at_unix_secs;
            entry.approval_expires_at_unix_secs = effective_approval_exp;
            entry.wave = req.bundle.wave;
            entry.required_boundaries = req_boundaries;
            entry.boundary_claim_refs = claim_refs;
            if entry.approved_fee_ceiling.is_none() {
                entry.approved_fee_ceiling = Some(FeeCeiling {
                    max_fee_per_gas: req.bundle.max_fee_per_gas,
                    max_priority_fee_per_gas: req.bundle.max_priority_fee_per_gas,
                });
            }
            entry.updated_at_unix_secs = req.now_unix_secs;

            let new_entry_bytes = fast_json::encode_journal_entry(&entry);
            journal
                .insert(&journal_key, new_entry_bytes.as_slice())
                .map_err(|e| ExecError::JournalStorage(format!("journal insert failed: {e}")))?;
            sync_pending_index_entry(&mut pending_idx, &journal_key, &entry.state)?;
            entry
        };

        write_txn
            .commit()
            .map_err(|e| ExecError::JournalStorage(format!("commit failed: {e}")))?;
        Ok(updated)
    }

    /// Lists every journal entry currently pending crash-recovery reconciliation
    /// (`ReservedPendingBroadcast`, `Broadcasted`, or `Reorged`).
    ///
    /// Uses the internal `PENDING_JOURNAL_INDEX` table for `O(K_pending)` lookups instead of
    /// scanning all historical confirmed/replaced rows (`#36`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on iteration or deserialization failure.
    pub fn list_pending_entries(&self) -> Result<Vec<JournalEntry>, ExecError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
        Self::list_pending_entries_in(&read_txn)
    }

    fn list_pending_entries_in(
        read_txn: &redb::ReadTransaction,
    ) -> Result<Vec<JournalEntry>, ExecError> {
        let pending_idx = read_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
            ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
        })?;
        let table = read_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let pending_cap = usize::try_from(pending_idx.len().unwrap_or(0)).unwrap_or(0);
        let mut out = Vec::with_capacity(pending_cap);
        let iter = pending_idx.iter().map_err(|e| {
            ExecError::JournalStorage(format!("pending_journal_index iter failed: {e}"))
        })?;
        for row in iter {
            let (key, _unit) = row.map_err(|e| {
                ExecError::JournalStorage(format!("pending_journal_index entry failed: {e}"))
            })?;
            let Some(v) = table
                .get(key.value())
                .map_err(|e| ExecError::JournalStorage(format!("journal get failed: {e}")))?
            else {
                continue;
            };
            let entry: JournalEntry = fast_json::decode_journal_entry(v.value())
                .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?;
            if entry.state.is_pending_reconciliation() {
                out.push(entry);
            }
        }
        Ok(out)
    }

    fn update_entry_atomic<F>(
        &self,
        execution_id: ExecutionId,
        tx_index: u32,
        mutate: F,
    ) -> Result<JournalEntry, ExecError>
    where
        F: FnOnce(&mut JournalEntry, &mut NonceLeaseRecord) -> Result<(), ExecError>,
    {
        let journal_key = encode_journal_key(execution_id, tx_index);

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;

        let updated = {
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
            })?;
            let mut leases = write_txn
                .open_table(NONCE_LEASES_TABLE)
                .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
            let mut pending_idx = write_txn.open_table(PENDING_JOURNAL_INDEX).map_err(|e| {
                ExecError::JournalStorage(format!("open pending_journal_index failed: {e}"))
            })?;

            let mut entry: JournalEntry = {
                let Some(guard) = journal
                    .get(&journal_key)
                    .map_err(|e| ExecError::JournalStorage(format!("journal get failed: {e}")))?
                else {
                    return Err(ExecError::JournalTransitionError {
                        execution_id,
                        tx_index,
                        detail: Cow::Borrowed("journal entry not found"),
                    });
                };
                fast_json::decode_journal_entry(guard.value())
                    .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?
            };

            let lease_key = encode_nonce_key(entry.chain, entry.sender, entry.nonce);
            let mut lease: NonceLeaseRecord = {
                let Some(guard) = leases.get(&lease_key).map_err(|e| {
                    ExecError::JournalStorage(format!("nonce_leases get failed: {e}"))
                })?
                else {
                    return Err(ExecError::JournalTransitionError {
                        execution_id,
                        tx_index,
                        detail: Cow::Borrowed("matching nonce lease record missing"),
                    });
                };
                fast_json::decode_nonce_lease(guard.value())
                    .map_err(|e| ExecError::JournalStorage(format!("corrupt nonce lease: {e}")))?
            };

            if lease.execution_id != entry.execution_id || lease.tx_index != entry.tx_index {
                return Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index,
                    detail: Cow::Borrowed(
                        "nonce lease is owned by a superseding execution entry; refusing to mutate stale lease",
                    ),
                });
            }

            mutate(&mut entry, &mut lease)?;

            let new_entry_bytes = fast_json::encode_journal_entry(&entry);
            let new_lease_bytes = fast_json::encode_nonce_lease(&lease);

            journal
                .insert(&journal_key, new_entry_bytes.as_slice())
                .map_err(|e| {
                    ExecError::JournalStorage(format!("execution_journal insert failed: {e}"))
                })?;
            leases
                .insert(&lease_key, new_lease_bytes.as_slice())
                .map_err(|e| {
                    ExecError::JournalStorage(format!("nonce_leases insert failed: {e}"))
                })?;
            sync_pending_index_entry(&mut pending_idx, &journal_key, &entry.state)?;
            entry
        };

        write_txn
            .commit()
            .map_err(|e| ExecError::JournalStorage(format!("journal update commit failed: {e}")))?;

        Ok(updated)
    }
}

enum ReserveDecision {
    InsertNew,
    ResumeExistingPending,
}

fn apply_broadcasted_transition(
    execution_id: ExecutionId,
    tx_index: u32,
    tx_hash: B256,
    now_unix_secs: u64,
    entry: &mut JournalEntry,
) -> Result<bool, ExecError> {
    if tx_hash != entry.raw_tx_digest {
        return Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed("broadcasted tx_hash disagrees with journaled raw_tx_digest"),
        });
    }
    match entry.state {
        TxJournalState::ReservedPendingBroadcast => {
            entry.state = TxJournalState::Broadcasted { tx_hash };
            entry.updated_at_unix_secs = now_unix_secs;
            Ok(true)
        }
        TxJournalState::Reorged {
            tx_hash: existing, ..
        } if entry.attempt_of(existing).is_some() => {
            entry.state = TxJournalState::Broadcasted { tx_hash };
            entry.updated_at_unix_secs = now_unix_secs;
            Ok(true)
        }
        TxJournalState::Broadcasted { tx_hash: existing } if existing == tx_hash => Ok(false),
        _ => Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed("cannot mark_broadcasted from current state"),
        }),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit typed replacement transition fields shared by single and atomic batch updates"
)]
fn apply_replaced_transition(
    execution_id: ExecutionId,
    tx_index: u32,
    replacement_tx_hash: B256,
    replacement_max_fee_per_gas: u128,
    replacement_max_priority_fee_per_gas: u128,
    now_unix_secs: u64,
    entry: &mut JournalEntry,
    lease: &mut NonceLeaseRecord,
) -> Result<(), ExecError> {
    if !matches!(
        entry.state,
        TxJournalState::ReservedPendingBroadcast
            | TxJournalState::Broadcasted { .. }
            | TxJournalState::Reorged { .. }
    ) {
        return Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed("cannot replace Confirmed or already-Replaced tx"),
        });
    }
    if replacement_tx_hash == entry.raw_tx_digest
        || entry.executable.as_ref().is_some_and(|rec| {
            rec.superseded
                .iter()
                .any(|prev| prev.tx_hash == replacement_tx_hash)
        })
        || entry
            .superseded_attempts
            .iter()
            .any(|prev| prev.tx_hash == replacement_tx_hash)
    {
        return Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed(
                "replacement_tx_hash cannot self-replace an existing attempt hash",
            ),
        });
    }
    check_fee_bump(
        TxFees {
            max_fee_per_gas: entry.max_fee_per_gas,
            max_priority_fee_per_gas: entry.max_priority_fee_per_gas,
        },
        TxFees {
            max_fee_per_gas: replacement_max_fee_per_gas,
            max_priority_fee_per_gas: replacement_max_priority_fee_per_gas,
        },
    )?;
    let original_tx_hash = entry.raw_tx_digest;
    entry.state = TxJournalState::Replaced {
        original_tx_hash,
        replacement_tx_hash,
        replacement_max_fee_per_gas,
    };
    entry.updated_at_unix_secs = now_unix_secs;
    lease.status = LeaseStatus::ReleasedReplaced;
    Ok(())
}

fn load_owned_entry_and_lease_in_txn(
    journal: &redb::Table<'_, &[u8; 36], &[u8]>,
    leases: &redb::Table<'_, &[u8; 36], &[u8]>,
    journal_key: &[u8; 36],
    execution_id: ExecutionId,
    tx_index: u32,
) -> Result<(JournalEntry, [u8; 36], NonceLeaseRecord), ExecError> {
    let entry: JournalEntry = {
        let Some(guard) = journal
            .get(journal_key)
            .map_err(|e| ExecError::JournalStorage(format!("journal get failed: {e}")))?
        else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("journal entry not found"),
            });
        };
        fast_json::decode_journal_entry(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?
    };

    let lease_key = encode_nonce_key(entry.chain, entry.sender, entry.nonce);
    let lease: NonceLeaseRecord = {
        let Some(guard) = leases
            .get(&lease_key)
            .map_err(|e| ExecError::JournalStorage(format!("nonce_leases get failed: {e}")))?
        else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("matching nonce lease record missing"),
            });
        };
        fast_json::decode_nonce_lease(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt nonce lease: {e}")))?
    };

    if lease.execution_id != entry.execution_id || lease.tx_index != entry.tx_index {
        return Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed(
                "nonce lease is owned by a superseding execution entry; refusing to mutate stale lease",
            ),
        });
    }
    Ok((entry, lease_key, lease))
}

struct JournalEncodeScratch {
    entry_buf: Vec<u8>,
    lease_buf: Vec<u8>,
}

impl JournalEncodeScratch {
    const fn new() -> Self {
        Self {
            entry_buf: Vec::new(),
            lease_buf: Vec::new(),
        }
    }

    fn persist_entry_and_lease(
        &mut self,
        journal: &mut redb::Table<'_, &[u8; 36], &[u8]>,
        leases: &mut redb::Table<'_, &[u8; 36], &[u8]>,
        pending_idx: &mut redb::Table<'_, &[u8; 36], ()>,
        keys: (&[u8; 36], &[u8; 36]),
        entry: &JournalEntry,
        lease: &NonceLeaseRecord,
    ) -> Result<(), ExecError> {
        let (journal_key, lease_key) = keys;
        fast_json::encode_journal_entry_into(entry, &mut self.entry_buf);
        fast_json::encode_nonce_lease_into(lease, &mut self.lease_buf);
        journal
            .insert(journal_key, self.entry_buf.as_slice())
            .map_err(|e| {
                ExecError::JournalStorage(format!("execution_journal insert failed: {e}"))
            })?;
        leases
            .insert(lease_key, self.lease_buf.as_slice())
            .map_err(|e| ExecError::JournalStorage(format!("nonce_leases insert failed: {e}")))?;
        sync_pending_index_entry(pending_idx, journal_key, &entry.state)?;
        Ok(())
    }
}

fn apply_confirmed_transition(
    execution_id: ExecutionId,
    tx_index: u32,
    confirmation: TxConfirmation,
    entry: &mut JournalEntry,
    lease: &mut NonceLeaseRecord,
) -> Result<bool, ExecError> {
    if entry.attempt_of(confirmation.tx_hash).is_none() {
        return Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed("confirmed tx_hash disagrees with journaled raw_tx_digest"),
        });
    }
    let confirmed = TxJournalState::Confirmed {
        tx_hash: confirmation.tx_hash,
        block_hash: confirmation.block_hash,
        block_number: confirmation.block_number,
        execution_status: confirmation.execution_status,
        logs: confirmation.logs,
    };
    if entry.state.is_pending_reconciliation() {
        entry.state = confirmed;
        entry.updated_at_unix_secs = confirmation.now_unix_secs;
        lease.status = LeaseStatus::ReleasedConfirmed;
        Ok(true)
    } else if entry.state == confirmed {
        Ok(false)
    } else {
        Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed("cannot mark_confirmed from current state"),
        })
    }
}
fn validate_reserve_tx_request(req: &ReserveTxRequest) -> Result<(), ExecError> {
    if req.raw_eip2718.is_empty()
        || alloy_primitives::keccak256(&req.raw_eip2718) != req.raw_tx_digest
    {
        return Err(ExecError::RlpDecodeError(Cow::Borrowed(
            "raw_eip2718 must be non-empty and match keccak256 == raw_tx_digest",
        )));
    }
    if req.total_bundle_txs == 0 || req.tx_index >= req.total_bundle_txs {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed("total_bundle_txs must be >= 1 and strictly > tx_index"),
        });
    }
    if req.bundle_expires_at_unix_secs == 0
        || req.approval_expires_at_unix_secs == 0
        || req.approval_expires_at_unix_secs > req.bundle_expires_at_unix_secs
    {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed(
                "persisted bundle and approval deadlines must be non-zero with approval <= bundle",
            ),
        });
    }
    if (req.wave > 0 || !req.required_boundaries.is_empty())
        && (req.required_boundaries.is_empty()
            || req.boundary_claim_refs.len() != req.required_boundaries.len())
    {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed(
                "Wave 1+ journal reservation must persist store-backed boundary_claim_refs",
            ),
        });
    }
    Ok(())
}

fn encode_initial_reserve_records_into(req: ReserveTxRequest, scratch: &mut JournalEncodeScratch) {
    let lease_record = NonceLeaseRecord {
        chain: req.chain,
        sender: req.sender,
        nonce: req.nonce,
        execution_id: req.execution_id,
        tx_index: req.tx_index,
        tx_envelope_hash: req.tx_envelope_hash,
        status: LeaseStatus::Active,
        leased_at_unix_secs: req.now_unix_secs,
    };
    fast_json::encode_nonce_lease_into(&lease_record, &mut scratch.lease_buf);

    let entry = JournalEntry {
        schema_version: CURRENT_JOURNAL_SCHEMA_VERSION,
        execution_id: req.execution_id,
        tx_index: req.tx_index,
        total_bundle_txs: req.total_bundle_txs,
        chain: req.chain,
        sender: req.sender,
        nonce: req.nonce,
        tx_envelope_hash: req.tx_envelope_hash,
        raw_tx_digest: req.raw_tx_digest,
        raw_eip2718: req.raw_eip2718,
        bundle_expires_at_unix_secs: req.bundle_expires_at_unix_secs,
        approval_expires_at_unix_secs: req.approval_expires_at_unix_secs,
        wave: req.wave,
        required_boundaries: req.required_boundaries,
        boundary_claim_refs: req.boundary_claim_refs,
        max_fee_per_gas: req.max_fee_per_gas,
        max_priority_fee_per_gas: req.max_priority_fee_per_gas,
        approved_fee_ceiling: req.approved_fee_ceiling,
        created_at_unix_secs: req.now_unix_secs,
        updated_at_unix_secs: req.now_unix_secs,
        state: TxJournalState::ReservedPendingBroadcast,
        executable: req.executable,
        superseded_attempts: Vec::new(),
        submission_rail: req.submission_rail,
    };
    fast_json::encode_journal_entry_into(&entry, &mut scratch.entry_buf);
}

/// The reservation request of the first attempt at an executable's nonce: one row
/// (`executable_id ‖ 0`, one transaction, wave 0, no boundaries) whose envelope hash is the
/// executable id and whose deadlines are the approval's expiry.
fn executable_reserve_request(
    res: ExecutableReservation<'_>,
) -> Result<ReserveTxRequest, ExecError> {
    let attempt = res.attempt;
    let (execution_id, tx_index) = executable_row(attempt.executable());
    let fees = res.signed.fees();
    let req = ReserveTxRequest {
        execution_id,
        tx_index,
        total_bundle_txs: 1,
        chain: attempt.chain(),
        sender: attempt.sender(),
        nonce: attempt.nonce(),
        tx_envelope_hash: attempt.executable().0,
        raw_tx_digest: res.signed.tx_hash(),
        raw_eip2718: res.signed.raw_eip2718().to_vec(),
        bundle_expires_at_unix_secs: attempt.expires_at_unix(),
        approval_expires_at_unix_secs: attempt.expires_at_unix(),
        wave: 0,
        required_boundaries: Vec::new(),
        boundary_claim_refs: Vec::new(),
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        approved_fee_ceiling: Some(attempt.approved_fee_ceiling()),
        now_unix_secs: res.now_unix_secs,
        executable: Some(ExecutableRecord {
            intent_id: attempt.intent(),
            step: attempt.step(),
            attempt: attempt.kind(),
            superseded: Vec::new(),
        }),
        submission_rail: res.submission_rail,
    };
    validate_reserve_tx_request(&req)?;
    Ok(req)
}

/// Checks that `offered` bumps both fees of `current` by [`min_replacement_fee_bump`], which a
/// node requires to replace a pending transaction at the same nonce.
pub(crate) fn check_fee_bump(current: TxFees, offered: TxFees) -> Result<(), ExecError> {
    for (fee, current, replacement) in [
        (
            FeeKind::MaxFee,
            current.max_fee_per_gas,
            offered.max_fee_per_gas,
        ),
        (
            FeeKind::PriorityFee,
            current.max_priority_fee_per_gas,
            offered.max_priority_fee_per_gas,
        ),
    ] {
        let min_required = min_replacement_fee_bump(current)?;
        if replacement < min_required {
            return Err(ExecError::FeeBumpInsufficient {
                fee,
                current,
                replacement,
                min_required,
            });
        }
    }
    Ok(())
}

/// Checks in a single read-only transaction (zero write txn, zero `fsync`) whether `db` already
/// has all journal tables initialized and `journal_meta["schema_version"] == CURRENT`.
fn is_journal_up_to_date(db: &impl ReadableDatabase) -> Result<bool, ExecError> {
    let read_txn = db
        .begin_read()
        .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
    let meta = match read_txn.open_table(JOURNAL_META_TABLE) {
        Ok(table) => table,
        Err(TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(e) => {
            return Err(ExecError::JournalStorage(format!(
                "open journal_meta failed: {e}"
            )));
        }
    };
    let Some(version_guard) = meta.get(META_SCHEMA_VERSION_KEY).map_err(|e| {
        ExecError::JournalStorage(format!("read journal schema_version failed: {e}"))
    })?
    else {
        return Ok(false);
    };
    let current = u64::from(CURRENT_JOURNAL_SCHEMA_VERSION);
    let stored = version_guard.value();
    if stored > current {
        return Err(ExecError::JournalStorage(format!(
            "journal schema_version {stored} is newer than supported {current}"
        )));
    }
    if stored != current {
        return Ok(false);
    }
    for check in [
        read_txn.open_table(EXECUTION_JOURNAL_TABLE).map(drop),
        read_txn.open_table(NONCE_LEASES_TABLE).map(drop),
        read_txn.open_table(PENDING_JOURNAL_INDEX).map(drop),
    ] {
        match check {
            Ok(()) => {}
            Err(TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(e) => {
                return Err(ExecError::JournalStorage(format!(
                    "open journal table during boot check failed: {e}"
                )));
            }
        }
    }
    Ok(true)
}

/// Atomically keeps [`PENDING_JOURNAL_INDEX`] in lockstep with `state` inside a write transaction.
fn sync_pending_index_entry(
    pending_idx: &mut redb::Table<'_, &[u8; 36], ()>,
    journal_key: &[u8; 36],
    state: &TxJournalState,
) -> Result<(), ExecError> {
    if state.is_pending_reconciliation() {
        let _ = pending_idx.insert(journal_key, ()).map_err(|e| {
            ExecError::JournalStorage(format!("pending_journal_index insert failed: {e}"))
        })?;
    } else {
        let _ = pending_idx.remove(journal_key).map_err(|e| {
            ExecError::JournalStorage(format!("pending_journal_index remove failed: {e}"))
        })?;
    }
    Ok(())
}

/// Rewrites every row of schema [`MIGRATED_JOURNAL_SCHEMA_VERSION`] as
/// [`CURRENT_JOURNAL_SCHEMA_VERSION`] and backfills [`PENDING_JOURNAL_INDEX`] for all pending
/// entries (including pre-v2 legacy pending rows).
///
/// Fails closed (`C2-17`) if ANY row in `EXECUTION_JOURNAL_TABLE` cannot be decoded so recovery
/// never silently skips an unreadable reservation holding an active nonce lease and never marks
/// `schema_version` current over corrupt state.
fn migrate_v2_rows_and_backfill_pending_index(
    journal: &mut redb::Table<'_, &[u8; 36], &[u8]>,
    pending_idx: &mut redb::Table<'_, &[u8; 36], ()>,
) -> Result<(), ExecError> {
    let mut migrated: Vec<([u8; 36], Vec<u8>)> = Vec::new();
    let mut pending_keys: Vec<[u8; 36]> = Vec::new();
    for row in journal
        .iter()
        .map_err(|e| ExecError::JournalStorage(format!("journal iter failed: {e}")))?
    {
        let (key, value) =
            row.map_err(|e| ExecError::JournalStorage(format!("journal iter entry failed: {e}")))?;
        let mut entry: JournalEntry =
            fast_json::decode_journal_entry(value.value()).map_err(|e| {
                ExecError::JournalStorage(format!(
                    "corrupt journal entry during migration/backfill (key={}): {e}",
                    hex::encode(key.value())
                ))
            })?;
        if entry.state.is_pending_reconciliation() {
            pending_keys.push(*key.value());
        }
        if entry.schema_version == MIGRATED_JOURNAL_SCHEMA_VERSION {
            entry.schema_version = CURRENT_JOURNAL_SCHEMA_VERSION;
            let bytes = fast_json::encode_journal_entry(&entry);
            migrated.push((*key.value(), bytes));
        }
    }
    for (key, bytes) in migrated {
        journal
            .insert(&key, bytes.as_slice())
            .map_err(|e| ExecError::JournalStorage(format!("journal migration failed: {e}")))?;
    }
    let stale_keys: Vec<[u8; 36]> = pending_idx
        .iter()
        .map_err(|e| ExecError::JournalStorage(format!("pending_journal_index iter failed: {e}")))?
        .map(|row| {
            row.map(|(k, _)| *k.value()).map_err(|e| {
                ExecError::JournalStorage(format!("pending_journal_index entry failed: {e}"))
            })
        })
        .collect::<Result<_, _>>()?;
    for key in stale_keys {
        let _ = pending_idx.remove(&key).map_err(|e| {
            ExecError::JournalStorage(format!("pending_journal_index clear failed: {e}"))
        })?;
    }
    for key in pending_keys {
        let _ = pending_idx.insert(&key, ()).map_err(|e| {
            ExecError::JournalStorage(format!("pending_journal_index backfill failed: {e}"))
        })?;
    }
    Ok(())
}

fn check_reserve_conflicts(
    leases: &redb::Table<'_, &[u8; 36], &[u8]>,
    journal: &redb::Table<'_, &[u8; 36], &[u8]>,
    lease_key: &[u8; 36],
    journal_key: &[u8; 36],
    req: &ReserveTxRequest,
) -> Result<ReserveDecision, ExecError> {
    if let Some(existing_raw) = leases
        .get(lease_key)
        .map_err(|e| ExecError::JournalStorage(format!("nonce_leases get failed: {e}")))?
    {
        let existing: NonceLeaseRecord = fast_json::decode_nonce_lease(existing_raw.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt nonce lease record: {e}")))?;
        if existing.status == LeaseStatus::Active
            && existing.execution_id == req.execution_id
            && existing.tx_index == req.tx_index
        {
            return check_same_execution_resume(journal, journal_key, req);
        }
        if matches!(
            existing.status,
            LeaseStatus::Active | LeaseStatus::ReleasedConfirmed
        ) {
            return Err(ExecError::NonceLeaseConflict {
                chain: req.chain,
                sender: req.sender,
                requested_nonce: req.nonce,
                held_by: existing.execution_id,
            });
        }
    }

    if journal
        .get(journal_key)
        .map_err(|e| ExecError::JournalStorage(format!("execution_journal get failed: {e}")))?
        .is_some()
    {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed(
                "journal entry already exists; reconcile existing entry instead of re-reserving",
            ),
        });
    }
    Ok(ReserveDecision::InsertNew)
}

fn check_same_execution_resume(
    journal: &redb::Table<'_, &[u8; 36], &[u8]>,
    journal_key: &[u8; 36],
    req: &ReserveTxRequest,
) -> Result<ReserveDecision, ExecError> {
    let Some(existing_entry_raw) = journal
        .get(journal_key)
        .map_err(|e| ExecError::JournalStorage(format!("execution_journal get failed: {e}")))?
    else {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed("active lease exists without matching journal entry"),
        });
    };
    let existing_entry: JournalEntry = fast_json::decode_journal_entry(existing_entry_raw.value())
        .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?;
    let identical_pending = existing_entry.state == TxJournalState::ReservedPendingBroadcast
        && existing_entry.schema_version >= CURRENT_JOURNAL_SCHEMA_VERSION
        && existing_entry.chain == req.chain
        && existing_entry.sender == req.sender
        && existing_entry.nonce == req.nonce
        && existing_entry.tx_envelope_hash == req.tx_envelope_hash
        && existing_entry.raw_tx_digest == req.raw_tx_digest
        && existing_entry.raw_eip2718 == req.raw_eip2718
        && existing_entry.bundle_expires_at_unix_secs == req.bundle_expires_at_unix_secs
        && existing_entry.approval_expires_at_unix_secs == req.approval_expires_at_unix_secs
        && existing_entry.boundary_claim_refs == req.boundary_claim_refs
        && existing_entry.approved_fee_ceiling == req.approved_fee_ceiling
        && existing_entry.executable == req.executable
        && existing_entry.submission_rail == req.submission_rail;
    if identical_pending {
        return Ok(ReserveDecision::ResumeExistingPending);
    }
    Err(ExecError::JournalTransitionError {
        execution_id: req.execution_id,
        tx_index: req.tx_index,
        detail: Cow::Borrowed(
            "existing journal entry is not an identical ReservedPendingBroadcast; reconcile instead",
        ),
    })
}

/// Computes the exact ceiling-rounded `>= 12.5%` (`* 9 / 8`) EIP-1559 replacement fee bump using
/// checked integer arithmetic (zero floats).
///
/// # Errors
///
/// Returns [`ExecError::JournalStorage`] if `u128` arithmetic overflows.
pub fn min_replacement_fee_bump(current_max_fee_per_gas: u128) -> Result<u128, ExecError> {
    let extra = current_max_fee_per_gas
        .checked_add(7)
        .and_then(|v| v.checked_div(8))
        .ok_or_else(|| ExecError::JournalStorage("fee bump ceiling overflow".to_owned()))?;
    let bumped = current_max_fee_per_gas
        .checked_add(extra.max(1))
        .ok_or_else(|| ExecError::JournalStorage("fee bump addition overflow".to_owned()))?;
    Ok(bumped)
}

fn verify_legacy_broadcast_envelopes(
    req: &BackfillLegacyBroadcastRequest<'_>,
) -> Result<(Vec<B256>, B256, u64, Vec<u8>), ExecError> {
    req.bundle.validate_sealed_invariants()?;
    let exec_id = req.bundle.compute_execution_id();
    if exec_id != req.execution_id {
        return Err(ExecError::CertificateMismatch {
            expected_execution_id: req.execution_id,
            certificate_execution_id: exec_id.0,
        });
    }
    if !req.certificate.verify_against_metadata(
        exec_id.0,
        req.expected_approval_digest,
        req.bundle.block_ref,
        req.bundle.mandate_hash,
        req.bundle.expires_at_unix_secs,
    ) {
        return Err(ExecError::CertificateMismatch {
            expected_execution_id: exec_id,
            certificate_execution_id: req.certificate.execution_id,
        });
    }
    if req.all_bundle_raw_eip2718.len() != req.bundle.transactions.len() {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed(
                "legacy broadcast backfill must supply raw EIP-2718 bytes for ALL bundle transactions",
            ),
        });
    }
    let fees = Eip1559FeeParams {
        max_fee_per_gas: req.bundle.max_fee_per_gas,
        max_priority_fee_per_gas: req.bundle.max_priority_fee_per_gas,
        gas_limit: req.bundle.gas_limit,
    };
    let mut hashes = Vec::with_capacity(req.bundle.transactions.len());
    for (idx, (sealed, raw)) in req
        .bundle
        .transactions
        .iter()
        .zip(req.all_bundle_raw_eip2718.iter())
        .enumerate()
    {
        let idx_u32 = u32::try_from(idx)
            .map_err(|_| ExecError::IrValidation(hpm_execution_ir::IrError::CapacityExceeded))?;
        let tx_hash = verify_signed_tx_matches_sealed(
            raw,
            idx_u32,
            req.bundle.chain,
            req.bundle.sender,
            sealed,
            fees,
        )?;
        hashes.push(tx_hash);
    }
    let target_idx =
        usize::try_from(req.tx_index).map_err(|_| ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed("tx_index exceeds usize"),
        })?;
    let target_sealed =
        req.bundle
            .transactions
            .get(target_idx)
            .ok_or(ExecError::JournalTransitionError {
                execution_id: req.execution_id,
                tx_index: req.tx_index,
                detail: Cow::Borrowed("tx_index out of bounds for bundle.transactions"),
            })?;
    let target_raw =
        req.all_bundle_raw_eip2718
            .get(target_idx)
            .ok_or(ExecError::JournalTransitionError {
                execution_id: req.execution_id,
                tx_index: req.tx_index,
                detail: Cow::Borrowed("tx_index out of bounds for all_bundle_raw_eip2718"),
            })?;
    let env_hash = target_sealed.tx_digest(req.bundle.chain, req.bundle.sender);
    Ok((
        hashes,
        env_hash,
        target_sealed.nonce,
        Vec::from(target_raw.as_slice()),
    ))
}

fn build_bundle_reserve_requests(
    ticket: &VerifiedExecutionTicket,
    txs: Vec<SealedTxReservation>,
) -> Result<(Vec<ReserveTxRequest>, Vec<NonceLease>), ExecError> {
    let expected_len = usize::try_from(ticket.tx_count()).unwrap_or(0);
    if expected_len == 0 || txs.len() != expected_len {
        return Err(ExecError::JournalTransitionError {
            execution_id: ticket.execution_id(),
            tx_index: 0,
            detail: Cow::Borrowed(
                "atomic bundle reservation count disagrees with sealed ticket tx_count",
            ),
        });
    }
    let mut seen_nonces = std::collections::BTreeSet::new();
    let mut reqs = Vec::with_capacity(expected_len);
    let mut leases_out = Vec::with_capacity(expected_len);
    for (idx, tx) in txs.into_iter().enumerate() {
        if u32::try_from(idx) != Ok(tx.tx_index) {
            return Err(ExecError::JournalTransitionError {
                execution_id: ticket.execution_id(),
                tx_index: tx.tx_index,
                detail: Cow::Borrowed("atomic bundle reservation tx_index out of sequence"),
            });
        }
        if !seen_nonces.insert(tx.nonce) {
            return Err(ExecError::NonceLeaseConflict {
                chain: ticket.chain(),
                sender: ticket.sender(),
                requested_nonce: tx.nonce,
                held_by: ticket.execution_id(),
            });
        }
        let req = ReserveTxRequest {
            execution_id: ticket.execution_id(),
            tx_index: tx.tx_index,
            total_bundle_txs: ticket.tx_count(),
            chain: ticket.chain(),
            sender: ticket.sender(),
            nonce: tx.nonce,
            tx_envelope_hash: tx.tx_envelope_hash,
            raw_tx_digest: tx.raw_tx_digest,
            raw_eip2718: tx.raw_eip2718,
            bundle_expires_at_unix_secs: ticket.expires_at_unix_secs(),
            approval_expires_at_unix_secs: ticket.effective_approval_expires_at(),
            wave: ticket.wave(),
            required_boundaries: Vec::from(ticket.required_boundaries()),
            boundary_claim_refs: Vec::from(ticket.boundary_claim_refs()),
            max_fee_per_gas: tx.fees.max_fee_per_gas,
            max_priority_fee_per_gas: tx.fees.max_priority_fee_per_gas,
            approved_fee_ceiling: Some(tx.approved_fee_ceiling),
            now_unix_secs: tx.now_unix_secs,
            executable: None,
            submission_rail: SubmissionRail::PublicRpc,
        };
        validate_reserve_tx_request(&req)?;
        leases_out.push(NonceLease {
            chain: req.chain,
            sender: req.sender,
            nonce: req.nonce,
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            tx_envelope_hash: req.tx_envelope_hash,
            raw_tx_digest: req.raw_tx_digest,
        });
        reqs.push(req);
    }
    Ok((reqs, leases_out))
}

fn load_owned_journal_entry_in_txn<TJ, TL>(
    journal: &TJ,
    leases: &TL,
    journal_key: &[u8; 36],
    execution_id: ExecutionId,
    tx_index: u32,
) -> Result<JournalEntry, ExecError>
where
    TJ: ReadableTable<&'static [u8; 36], &'static [u8]>,
    TL: ReadableTable<&'static [u8; 36], &'static [u8]>,
{
    let entry: JournalEntry = {
        let Some(guard) = journal
            .get(journal_key)
            .map_err(|e| ExecError::JournalStorage(format!("journal get failed: {e}")))?
        else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("journal entry not found"),
            });
        };
        fast_json::decode_journal_entry(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?
    };
    let lease_key = encode_nonce_key(entry.chain, entry.sender, entry.nonce);
    let lease: NonceLeaseRecord = {
        let Some(guard) = leases
            .get(&lease_key)
            .map_err(|e| ExecError::JournalStorage(format!("nonce_leases get failed: {e}")))?
        else {
            return Err(ExecError::JournalTransitionError {
                execution_id,
                tx_index,
                detail: Cow::Borrowed("matching nonce lease record missing"),
            });
        };
        fast_json::decode_nonce_lease(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt nonce lease: {e}")))?
    };
    if lease.execution_id != entry.execution_id || lease.tx_index != entry.tx_index {
        return Err(ExecError::JournalTransitionError {
            execution_id,
            tx_index,
            detail: Cow::Borrowed(
                "nonce lease is owned by a superseding execution entry; refusing to backfill stale lease",
            ),
        });
    }
    Ok(entry)
}

fn validate_legacy_broadcast_target_entry(
    entry: &JournalEntry,
    req: &BackfillLegacyBroadcastRequest<'_>,
    target_tx_hash: B256,
    target_nonce: u64,
    expected_env_hash: B256,
) -> Result<(), ExecError> {
    if entry.schema_version >= CURRENT_JOURNAL_SCHEMA_VERSION {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed(
                "legacy broadcast backfill rejected: entry already on current schema version",
            ),
        });
    }
    let state_tx_hash = match entry.state {
        TxJournalState::Broadcasted { tx_hash }
        | TxJournalState::Confirmed { tx_hash, .. }
        | TxJournalState::Reorged { tx_hash, .. } => tx_hash,
        TxJournalState::ReservedPendingBroadcast | TxJournalState::Replaced { .. } => {
            return Err(ExecError::JournalTransitionError {
                execution_id: req.execution_id,
                tx_index: req.tx_index,
                detail: Cow::Borrowed(
                    "legacy broadcast backfill requires Broadcasted, Confirmed, or Reorged state",
                ),
            });
        }
    };
    if state_tx_hash != target_tx_hash
        || entry.raw_tx_digest != target_tx_hash
        || entry.chain != req.bundle.chain
        || entry.sender != req.bundle.sender
        || entry.nonce != target_nonce
        || entry.tx_envelope_hash != expected_env_hash
    {
        return Err(ExecError::JournalTransitionError {
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            detail: Cow::Borrowed(
                "legacy broadcast backfill disagrees with persisted journal identity or tx_hash",
            ),
        });
    }
    Ok(())
}

fn bind_legacy_broadcast_claims(
    req: &BackfillLegacyBroadcastRequest<'_>,
) -> Result<(Option<u64>, Vec<PersistedBoundaryClaimRef>), ExecError> {
    if req.bundle.wave == 0 && req.bundle.required_boundaries.is_empty() {
        return Ok((None, Vec::new()));
    }
    if req.bundle.required_boundaries.is_empty() {
        return Err(ExecError::InvalidBoundaryReservation {
            boundary_id: BoundaryId(0),
            detail: Cow::Borrowed("wave > 0 legacy bundle must declare required_boundaries"),
        });
    }
    let Some(store) = req.saga_store else {
        return Err(ExecError::MissingBoundaryReservation {
            boundary_id: req
                .bundle
                .required_boundaries
                .first()
                .copied()
                .unwrap_or(BoundaryId(0)),
        });
    };
    let mut by_boundary: BTreeMap<BoundaryId, &BoundarySubmissionClaim> = BTreeMap::new();
    for claim in req.boundary_claims {
        if let Some(prev) = by_boundary.insert(claim.boundary_id(), claim)
            && *prev != *claim
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: claim.boundary_id(),
                detail: Cow::Borrowed("conflicting duplicate BoundarySubmissionClaim entries"),
            });
        }
    }
    // R6-M2: Validate ALL required boundaries BEFORE touching CrossChainSagaStore, then bind
    // and/or reauthenticate ALL required boundaries in ONE single atomic redb write transaction!
    let mut min_exp: Option<u64> = None;
    let mut ordered_claims: Vec<&BoundarySubmissionClaim> =
        Vec::with_capacity(req.bundle.required_boundaries.len());
    let mut refs = Vec::with_capacity(req.bundle.required_boundaries.len());
    for &req_b in &req.bundle.required_boundaries {
        let Some(&claim) = by_boundary.get(&req_b) else {
            return Err(ExecError::MissingBoundaryReservation { boundary_id: req_b });
        };
        if claim.reserved_for_execution_id() != req.execution_id
            || claim.expected_sender() != req.bundle.sender
            || usize::try_from(claim.total_bundle_txs()) != Ok(req.bundle.transactions.len())
            || claim.simulation_outcome_digest() != req.certificate.simulation_outcome_digest
        {
            return Err(ExecError::InvalidBoundaryReservation {
                boundary_id: req_b,
                detail: Cow::Borrowed(
                    "submission claim disagrees with legacy broadcast bundle or certificate",
                ),
            });
        }
        let exp = claim.approval_expires_at_unix_secs();
        min_exp = Some(min_exp.map_or(exp, |cur| cur.min(exp)));
        ordered_claims.push(claim);
        refs.push(PersistedBoundaryClaimRef {
            boundary_id: req_b,
            saga_id: claim.saga_id(),
            claim_id: claim.claim_id(),
            approval_expires_at_unix_secs: exp,
            approved_spend_amount: claim.approved_spend_amount(),
        });
    }
    store.bind_or_reauthenticate_legacy_claims_atomic(
        &ordered_claims,
        req.bundle,
        req.all_bundle_raw_eip2718,
        req.now_unix_secs,
    )?;
    Ok((min_exp, refs))
}

const fn encode_journal_key(execution_id: ExecutionId, tx_index: u32) -> [u8; 36] {
    let mut key = [0u8; 36];
    let (head, tail) = key.split_at_mut(32);
    head.copy_from_slice(&execution_id.0.0);
    tail.copy_from_slice(&tx_index.to_be_bytes());
    key
}

fn encode_nonce_key(chain: Chain, sender: Address, nonce: u64) -> [u8; 36] {
    let mut key = [0u8; 36];
    let (chain_slice, rest) = key.split_at_mut(8);
    let (sender_slice, nonce_slice) = rest.split_at_mut(20);
    chain_slice.copy_from_slice(&chain.chain_id().0.to_be_bytes());
    sender_slice.copy_from_slice(sender.as_slice());
    nonce_slice.copy_from_slice(&nonce.to_be_bytes());
    key
}

/// Zero-DOM single-pass codec for canonical compact `serde_json::to_vec` encodings of
/// [`JournalEntry`] and [`NonceLeaseRecord`]:
/// - Encoders write exact byte-for-byte identical canonical compact JSON directly into a single
///   pre-sized (or scratch-reused) `Vec<u8>` via SIMD `alloy_primitives::hex` and a 2-digit
///   decimal lookup table, eliminating intermediate `String` allocations and `serde_json` escape
///   scanning across every journal write.
/// - Decoders parse canonical rows (including `SubmissionRail::PrivatePbsBundle`) in one pass and
///   fall back seamlessly to `serde_json::from_slice` on any legacy v1/v2, pretty-printed,
///   non-canonical, or corrupt row.
mod fast_json {
    use alloy_primitives::{Address, B256, Bytes, U256};
    use hpm_domain::{BoundaryId, Chain, ExecutionId, IntentId};
    use hpm_execution_ir::model::FeeCeiling;

    use super::{
        AttemptKind, ExecutableRecord, JournalEntry, LeaseStatus, NonceLeaseRecord,
        PbsBundleConditioning, PersistedBoundaryClaimRef, ReceiptExecutionStatus, ReceiptLog,
        SubmissionRail, SupersededAttempt, TxJournalState,
    };

    const NONCE_LEASE_JSON_CAPACITY: usize = 336;
    const DEC_PAIRS: &[[u8; 2]] = concat!(
        "0001020304050607080910111213141516171819",
        "2021222324252627282930313233343536373839",
        "4041424344454647484950515253545556575859",
        "6061626364656667686970717273747576777879",
        "8081828384858687888990919293949596979899",
    )
    .as_bytes()
    .as_chunks::<2>()
    .0;

    pub(super) fn encode_nonce_lease(lease: &NonceLeaseRecord) -> Vec<u8> {
        let mut out = Vec::with_capacity(NONCE_LEASE_JSON_CAPACITY);
        encode_nonce_lease_into(lease, &mut out);
        out
    }

    pub(super) fn encode_nonce_lease_into(lease: &NonceLeaseRecord, out: &mut Vec<u8>) {
        out.clear();
        out.reserve(NONCE_LEASE_JSON_CAPACITY);
        out.extend_from_slice(b"{\"chain\":");
        out.extend_from_slice(chain_json(lease.chain));
        out.extend_from_slice(b",\"sender\":");
        push_address(out, lease.sender);
        out.extend_from_slice(b",\"nonce\":");
        push_u64(out, lease.nonce);
        out.extend_from_slice(b",\"execution_id\":");
        push_b256(out, lease.execution_id.0);
        out.extend_from_slice(b",\"tx_index\":");
        push_u64(out, u64::from(lease.tx_index));
        out.extend_from_slice(b",\"tx_envelope_hash\":");
        push_b256(out, lease.tx_envelope_hash);
        out.extend_from_slice(b",\"status\":");
        out.extend_from_slice(lease_status_json(lease.status));
        out.extend_from_slice(b",\"leased_at_unix_secs\":");
        push_u64(out, lease.leased_at_unix_secs);
        out.push(b'}');
    }

    pub(super) fn encode_journal_entry(entry: &JournalEntry) -> Vec<u8> {
        let mut out = Vec::with_capacity(estimate_journal_entry_json_len(entry));
        encode_journal_entry_into(entry, &mut out);
        out
    }

    pub(super) fn encode_journal_entry_into(entry: &JournalEntry, out: &mut Vec<u8>) {
        out.clear();
        out.reserve(estimate_journal_entry_json_len(entry));
        out.extend_from_slice(b"{\"schema_version\":");
        push_u64(out, u64::from(entry.schema_version));
        out.extend_from_slice(b",\"execution_id\":");
        push_b256(out, entry.execution_id.0);
        out.extend_from_slice(b",\"tx_index\":");
        push_u64(out, u64::from(entry.tx_index));
        out.extend_from_slice(b",\"total_bundle_txs\":");
        push_u64(out, u64::from(entry.total_bundle_txs));
        out.extend_from_slice(b",\"chain\":");
        out.extend_from_slice(chain_json(entry.chain));
        out.extend_from_slice(b",\"sender\":");
        push_address(out, entry.sender);
        out.extend_from_slice(b",\"nonce\":");
        push_u64(out, entry.nonce);
        out.extend_from_slice(b",\"tx_envelope_hash\":");
        push_b256(out, entry.tx_envelope_hash);
        out.extend_from_slice(b",\"raw_tx_digest\":");
        push_b256(out, entry.raw_tx_digest);
        out.extend_from_slice(b",\"raw_eip2718\":");
        push_hex_bytes(out, &entry.raw_eip2718);
        out.extend_from_slice(b",\"bundle_expires_at_unix_secs\":");
        push_u64(out, entry.bundle_expires_at_unix_secs);
        out.extend_from_slice(b",\"approval_expires_at_unix_secs\":");
        push_u64(out, entry.approval_expires_at_unix_secs);
        out.extend_from_slice(b",\"wave\":");
        push_u64(out, u64::from(entry.wave));
        out.extend_from_slice(b",\"required_boundaries\":");
        push_boundary_ids(out, &entry.required_boundaries);
        out.extend_from_slice(b",\"boundary_claim_refs\":");
        push_boundary_claim_refs(out, &entry.boundary_claim_refs);
        out.extend_from_slice(b",\"max_fee_per_gas\":");
        push_u128(out, entry.max_fee_per_gas);
        out.extend_from_slice(b",\"max_priority_fee_per_gas\":");
        push_u128(out, entry.max_priority_fee_per_gas);
        out.extend_from_slice(b",\"approved_fee_ceiling\":");
        match entry.approved_fee_ceiling {
            None => out.extend_from_slice(b"null"),
            Some(ceiling) => push_fee_ceiling(out, ceiling),
        }
        out.extend_from_slice(b",\"created_at_unix_secs\":");
        push_u64(out, entry.created_at_unix_secs);
        out.extend_from_slice(b",\"updated_at_unix_secs\":");
        push_u64(out, entry.updated_at_unix_secs);
        out.extend_from_slice(b",\"state\":");
        push_state(out, &entry.state);
        out.extend_from_slice(b",\"executable\":");
        match &entry.executable {
            None => out.extend_from_slice(b"null"),
            Some(exec) => push_executable(out, exec),
        }
        out.extend_from_slice(b",\"superseded_attempts\":");
        push_superseded_attempts(out, &entry.superseded_attempts);
        out.extend_from_slice(b",\"submission_rail\":");
        push_submission_rail(out, &entry.submission_rail);
        out.push(b'}');
    }

    fn estimate_journal_entry_json_len(entry: &JournalEntry) -> usize {
        let mut cap = 840usize
            .saturating_add(entry.raw_eip2718.len().saturating_mul(2))
            .saturating_add(entry.required_boundaries.len().saturating_mul(11))
            .saturating_add(entry.boundary_claim_refs.len().saturating_mul(320))
            .saturating_add(entry.superseded_attempts.len().saturating_mul(176));
        if entry.approved_fee_ceiling.is_some() {
            cap = cap.saturating_add(120);
        }
        cap = cap.saturating_add(match &entry.state {
            TxJournalState::ReservedPendingBroadcast => 32,
            TxJournalState::Broadcasted { .. } => 96,
            TxJournalState::Reorged { .. } => 192,
            TxJournalState::Replaced { .. } => 240,
            TxJournalState::Confirmed { logs, .. } => {
                let mut logs_cap = 240usize;
                for log in logs {
                    logs_cap = logs_cap
                        .saturating_add(112)
                        .saturating_add(log.topics.len().saturating_mul(68))
                        .saturating_add(log.data.len().saturating_mul(2));
                }
                logs_cap
            }
        });
        if let Some(exec) = &entry.executable {
            cap = cap
                .saturating_add(144)
                .saturating_add(exec.superseded.len().saturating_mul(176));
        }
        if let SubmissionRail::PrivatePbsBundle { threat_tx_raw, .. } = &entry.submission_rail {
            cap = cap.saturating_add(240).saturating_add(
                threat_tx_raw
                    .as_ref()
                    .map_or(0, |raw| raw.len().saturating_mul(2)),
            );
        }
        cap
    }

    #[inline]
    const fn chain_json(chain: Chain) -> &'static [u8] {
        match chain {
            Chain::EthereumMainnet => b"\"mainnet\"",
            Chain::Base => b"\"base\"",
            Chain::Optimism => b"\"optimism\"",
            Chain::ArbitrumOne => b"\"arbitrum\"",
        }
    }

    #[inline]
    const fn lease_status_json(status: LeaseStatus) -> &'static [u8] {
        match status {
            LeaseStatus::Active => b"\"active\"",
            LeaseStatus::ReleasedConfirmed => b"\"released_confirmed\"",
            LeaseStatus::ReleasedReplaced => b"\"released_replaced\"",
        }
    }

    #[inline]
    const fn attempt_kind_json(kind: AttemptKind) -> &'static [u8] {
        match kind {
            AttemptKind::Submit => b"\"submit\"",
            AttemptKind::Reprice => b"\"reprice\"",
            AttemptKind::Cancel => b"\"cancel\"",
        }
    }

    #[inline]
    const fn receipt_status_json(status: ReceiptExecutionStatus) -> &'static [u8] {
        match status {
            ReceiptExecutionStatus::Succeeded => b"\"succeeded\"",
            ReceiptExecutionStatus::Reverted => b"\"reverted\"",
        }
    }

    #[inline]
    const fn pbs_conditioning_json(conditioning: PbsBundleConditioning) -> &'static [u8] {
        match conditioning {
            PbsBundleConditioning::AtomicBackrun => b"\"atomic_backrun\"",
            PbsBundleConditioning::AtomicFrontrunIfPreserving => {
                b"\"atomic_frontrun_if_preserving\""
            }
            PbsBundleConditioning::PrivateStandaloneCredible => b"\"private_standalone_credible\"",
        }
    }

    #[inline]
    fn push_u64(out: &mut Vec<u8>, mut val: u64) {
        if val < 10 {
            out.push(u8::try_from(val).unwrap_or(0).wrapping_add(b'0'));
            return;
        }
        if val < 100 {
            if let Some(pair) = DEC_PAIRS.get(usize::try_from(val).unwrap_or(0)) {
                out.extend_from_slice(pair);
            }
            return;
        }
        let mut buf = [0u8; 20];
        let mut rem = buf.as_mut_slice();
        while val >= 100 {
            let pair_idx = usize::try_from(val % 100).unwrap_or(0);
            val /= 100;
            if let Some((init, last2)) = std::mem::take(&mut rem).split_last_chunk_mut::<2>() {
                if let Some(&digits) = DEC_PAIRS.get(pair_idx) {
                    *last2 = digits;
                }
                rem = init;
            } else {
                break;
            }
        }
        let start = if val >= 10 {
            if let Some((init, last2)) = rem.split_last_chunk_mut::<2>() {
                if let Some(&digits) = DEC_PAIRS.get(usize::try_from(val).unwrap_or(0)) {
                    *last2 = digits;
                }
                init.len()
            } else {
                buf.len()
            }
        } else if let Some((last, init)) = rem.split_last_mut() {
            *last = u8::try_from(val).unwrap_or(0).wrapping_add(b'0');
            init.len()
        } else {
            buf.len()
        };
        if let Some(written) = buf.get(start..) {
            out.extend_from_slice(written);
        }
    }

    #[inline]
    fn push_u64_fixed_18(out: &mut Vec<u8>, mut val: u64) {
        let mut buf = [b'0'; 18];
        let mut rem = buf.as_mut_slice();
        while let Some((init, last2)) = std::mem::take(&mut rem).split_last_chunk_mut::<2>() {
            let pair_idx = usize::try_from(val % 100).unwrap_or(0);
            val /= 100;
            if let Some(&digits) = DEC_PAIRS.get(pair_idx) {
                *last2 = digits;
            }
            rem = init;
        }
        out.extend_from_slice(&buf);
    }

    #[inline]
    fn push_u128(out: &mut Vec<u8>, val: u128) {
        const P18: u128 = 1_000_000_000_000_000_000;
        if let Ok(small) = u64::try_from(val) {
            push_u64(out, small);
            return;
        }
        let q1 = val / P18;
        let r0 = u64::try_from(val % P18).unwrap_or(0);
        if let Ok(q1_u64) = u64::try_from(q1) {
            push_u64(out, q1_u64);
        } else {
            let q2 = u64::try_from(q1 / P18).unwrap_or(0);
            let r1 = u64::try_from(q1 % P18).unwrap_or(0);
            push_u64(out, q2);
            push_u64_fixed_18(out, r1);
        }
        push_u64_fixed_18(out, r0);
    }

    #[inline]
    fn push_b256(out: &mut Vec<u8>, value: B256) {
        let mut buf = [b'"'; 68];
        if let Some((prefix, rest)) = buf.split_at_mut_checked(3)
            && let Some((hex_dst, _quote)) = rest.split_at_mut_checked(64)
        {
            prefix.copy_from_slice(b"\"0x");
            let _ = alloy_primitives::hex::encode_to_slice(value.as_slice(), hex_dst);
        }
        out.extend_from_slice(&buf);
    }

    #[inline]
    fn push_address(out: &mut Vec<u8>, value: Address) {
        let mut buf = [b'"'; 44];
        if let Some((prefix, rest)) = buf.split_at_mut_checked(3)
            && let Some((hex_dst, _quote)) = rest.split_at_mut_checked(40)
        {
            prefix.copy_from_slice(b"\"0x");
            let _ = alloy_primitives::hex::encode_to_slice(value.as_slice(), hex_dst);
        }
        out.extend_from_slice(&buf);
    }

    #[inline]
    fn push_hex_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        if bytes.is_empty() {
            out.extend_from_slice(b"\"0x\"");
            return;
        }
        out.extend_from_slice(b"\"0x");
        let mut chunk_hex = [0u8; 512];
        for chunk in bytes.chunks(256) {
            let hex_len = chunk.len().saturating_mul(2);
            if let Some(dst) = chunk_hex.get_mut(..hex_len) {
                let _ = alloy_primitives::hex::encode_to_slice(chunk, dst);
                out.extend_from_slice(dst);
            }
        }
        out.push(b'"');
    }

    #[inline]
    fn push_hex_quantity_be(out: &mut Vec<u8>, be: &[u8]) {
        let Some(first_nz) = be.iter().position(|&b| b != 0) else {
            out.extend_from_slice(b"\"0x0\"");
            return;
        };
        let Some(tail) = be.get(first_nz..) else {
            out.extend_from_slice(b"\"0x0\"");
            return;
        };
        let hex_len = tail.len().saturating_mul(2);
        let mut hex = [0u8; 64];
        if let Some(dst) = hex.get_mut(..hex_len) {
            let _ = alloy_primitives::hex::encode_to_slice(tail, dst);
            let trimmed = dst.strip_prefix(b"0").unwrap_or(dst);
            out.extend_from_slice(b"\"0x");
            out.extend_from_slice(trimmed);
            out.push(b'"');
        }
    }

    fn push_boundary_ids(out: &mut Vec<u8>, boundaries: &[BoundaryId]) {
        out.push(b'[');
        for (idx, boundary) in boundaries.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            push_u64(out, u64::from(boundary.0));
        }
        out.push(b']');
    }

    fn push_boundary_claim_refs(out: &mut Vec<u8>, claims: &[PersistedBoundaryClaimRef]) {
        out.push(b'[');
        for (idx, claim) in claims.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"{\"boundary_id\":");
            push_u64(out, u64::from(claim.boundary_id.0));
            out.extend_from_slice(b",\"saga_id\":");
            push_b256(out, claim.saga_id);
            out.extend_from_slice(b",\"claim_id\":");
            push_b256(out, claim.claim_id);
            out.extend_from_slice(b",\"approval_expires_at_unix_secs\":");
            push_u64(out, claim.approval_expires_at_unix_secs);
            out.extend_from_slice(b",\"approved_spend_amount\":");
            let be = claim.approved_spend_amount.to_be_bytes::<32>();
            push_hex_quantity_be(out, &be);
            out.push(b'}');
        }
        out.push(b']');
    }

    fn push_fee_ceiling(out: &mut Vec<u8>, ceiling: FeeCeiling) {
        out.extend_from_slice(b"{\"max_fee_per_gas\":");
        push_hex_quantity_be(out, &ceiling.max_fee_per_gas.to_be_bytes());
        out.extend_from_slice(b",\"max_priority_fee_per_gas\":");
        push_hex_quantity_be(out, &ceiling.max_priority_fee_per_gas.to_be_bytes());
        out.push(b'}');
    }

    fn push_superseded_attempts(out: &mut Vec<u8>, attempts: &[SupersededAttempt]) {
        out.push(b'[');
        for (idx, attempt) in attempts.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"{\"tx_hash\":");
            push_b256(out, attempt.tx_hash);
            out.extend_from_slice(b",\"kind\":");
            out.extend_from_slice(attempt_kind_json(attempt.kind));
            out.extend_from_slice(b",\"max_fee_per_gas\":");
            push_u128(out, attempt.max_fee_per_gas);
            out.extend_from_slice(b",\"max_priority_fee_per_gas\":");
            push_u128(out, attempt.max_priority_fee_per_gas);
            out.push(b'}');
        }
        out.push(b']');
    }

    fn push_receipt_logs(out: &mut Vec<u8>, logs: &[ReceiptLog]) {
        out.push(b'[');
        for (idx, log) in logs.iter().enumerate() {
            if idx > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"{\"log_index\":");
            push_u64(out, log.log_index);
            out.extend_from_slice(b",\"address\":");
            push_address(out, log.address);
            out.extend_from_slice(b",\"topics\":[");
            for (t_idx, &topic) in log.topics.iter().enumerate() {
                if t_idx > 0 {
                    out.push(b',');
                }
                push_b256(out, topic);
            }
            out.extend_from_slice(b"],\"data\":");
            push_hex_bytes(out, log.data.as_ref());
            out.push(b'}');
        }
        out.push(b']');
    }

    fn push_state(out: &mut Vec<u8>, state: &TxJournalState) {
        match state {
            TxJournalState::ReservedPendingBroadcast => {
                out.extend_from_slice(b"\"reserved_pending_broadcast\"");
            }
            TxJournalState::Broadcasted { tx_hash } => {
                out.extend_from_slice(b"{\"broadcasted\":{\"tx_hash\":");
                push_b256(out, *tx_hash);
                out.extend_from_slice(b"}}");
            }
            TxJournalState::Confirmed {
                tx_hash,
                block_hash,
                block_number,
                execution_status,
                logs,
            } => {
                out.extend_from_slice(b"{\"confirmed\":{\"tx_hash\":");
                push_b256(out, *tx_hash);
                out.extend_from_slice(b",\"block_hash\":");
                push_b256(out, *block_hash);
                out.extend_from_slice(b",\"block_number\":");
                push_u64(out, *block_number);
                out.extend_from_slice(b",\"execution_status\":");
                out.extend_from_slice(receipt_status_json(*execution_status));
                out.extend_from_slice(b",\"logs\":");
                push_receipt_logs(out, logs);
                out.extend_from_slice(b"}}");
            }
            TxJournalState::Reorged {
                tx_hash,
                evicted_block_hash,
            } => {
                out.extend_from_slice(b"{\"reorged\":{\"tx_hash\":");
                push_b256(out, *tx_hash);
                out.extend_from_slice(b",\"evicted_block_hash\":");
                push_b256(out, *evicted_block_hash);
                out.extend_from_slice(b"}}");
            }
            TxJournalState::Replaced {
                original_tx_hash,
                replacement_tx_hash,
                replacement_max_fee_per_gas,
            } => {
                out.extend_from_slice(b"{\"replaced\":{\"original_tx_hash\":");
                push_b256(out, *original_tx_hash);
                out.extend_from_slice(b",\"replacement_tx_hash\":");
                push_b256(out, *replacement_tx_hash);
                out.extend_from_slice(b",\"replacement_max_fee_per_gas\":");
                push_u128(out, *replacement_max_fee_per_gas);
                out.extend_from_slice(b"}}");
            }
        }
    }

    fn push_executable(out: &mut Vec<u8>, exec: &ExecutableRecord) {
        out.extend_from_slice(b"{\"intent_id\":");
        push_b256(out, exec.intent_id.0);
        out.extend_from_slice(b",\"step\":");
        push_u64(out, u64::from(exec.step));
        out.extend_from_slice(b",\"attempt\":");
        out.extend_from_slice(attempt_kind_json(exec.attempt));
        out.extend_from_slice(b",\"superseded\":");
        push_superseded_attempts(out, &exec.superseded);
        out.push(b'}');
    }

    fn push_submission_rail(out: &mut Vec<u8>, rail: &SubmissionRail) {
        match rail {
            SubmissionRail::PublicRpc => {
                out.extend_from_slice(b"{\"kind\":\"public_rpc\"}");
            }
            SubmissionRail::PrivatePbsBundle {
                conditioning,
                threat_tx_raw,
                target_block,
                replacement_uuid,
                intent_expires_at_unix,
            } => {
                out.extend_from_slice(b"{\"kind\":\"private_pbs_bundle\",\"conditioning\":");
                out.extend_from_slice(pbs_conditioning_json(*conditioning));
                out.extend_from_slice(b",\"threat_tx_raw\":");
                match threat_tx_raw {
                    None => out.extend_from_slice(b"null"),
                    Some(raw) => push_hex_bytes(out, raw),
                }
                out.extend_from_slice(b",\"target_block\":");
                push_u64(out, *target_block);
                out.extend_from_slice(b",\"replacement_uuid\":");
                match replacement_uuid {
                    None => out.extend_from_slice(b"null"),
                    Some(uuid) => {
                        out.push(b'[');
                        for (idx, &byte) in uuid.iter().enumerate() {
                            if idx > 0 {
                                out.push(b',');
                            }
                            push_u64(out, u64::from(byte));
                        }
                        out.push(b']');
                    }
                }
                out.extend_from_slice(b",\"intent_expires_at_unix\":");
                push_u64(out, *intent_expires_at_unix);
                out.push(b'}');
            }
        }
    }

    pub(super) fn decode_journal_entry(bytes: &[u8]) -> Result<JournalEntry, serde_json::Error> {
        if let Some(entry) = try_decode_journal_entry(bytes) {
            return Ok(entry);
        }
        serde_json::from_slice(bytes)
    }

    pub(super) fn decode_nonce_lease(bytes: &[u8]) -> Result<NonceLeaseRecord, serde_json::Error> {
        if let Some(rec) = try_decode_nonce_lease(bytes) {
            return Ok(rec);
        }
        serde_json::from_slice(bytes)
    }

    struct Cursor<'a>(&'a [u8]);

    impl Cursor<'_> {
        #[inline]
        fn eat(&mut self, lit: &[u8]) -> Option<()> {
            self.0 = self.0.strip_prefix(lit)?;
            Some(())
        }

        #[inline]
        fn eat_byte(&mut self, expected: u8) -> Option<()> {
            let (&first, tail) = self.0.split_first()?;
            if first == expected {
                self.0 = tail;
                Some(())
            } else {
                None
            }
        }

        #[inline]
        const fn peek(&self) -> Option<u8> {
            self.0.first().copied()
        }

        #[inline]
        fn read_u128(&mut self) -> Option<u128> {
            let (&first, mut rest) = self.0.split_first()?;
            if first == b'0' {
                if rest.first().is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                self.0 = rest;
                return Some(0);
            }
            if !matches!(first, b'1'..=b'9') {
                return None;
            }
            let mut acc = u128::from(first.wrapping_sub(b'0'));
            while let Some((&digit, tail)) = rest.split_first() {
                if digit.is_ascii_digit() {
                    acc = acc
                        .checked_mul(10)?
                        .checked_add(u128::from(digit.wrapping_sub(b'0')))?;
                    rest = tail;
                } else {
                    break;
                }
            }
            self.0 = rest;
            Some(acc)
        }

        #[inline]
        fn read_u64(&mut self) -> Option<u64> {
            u64::try_from(self.read_u128()?).ok()
        }

        #[inline]
        fn read_u32(&mut self) -> Option<u32> {
            u32::try_from(self.read_u128()?).ok()
        }

        #[inline]
        fn read_u16(&mut self) -> Option<u16> {
            u16::try_from(self.read_u128()?).ok()
        }

        #[inline]
        fn read_fixed_hex<const N: usize>(&mut self) -> Option<[u8; N]> {
            self.eat(b"\"0x")?;
            let (hex_part, after) = self.0.split_at_checked(N.saturating_mul(2))?;
            let tail = after.strip_prefix(b"\"")?;
            let mut buf = [0u8; N];
            alloy_primitives::hex::decode_to_slice(hex_part, &mut buf).ok()?;
            self.0 = tail;
            Some(buf)
        }

        #[inline]
        fn read_b256(&mut self) -> Option<B256> {
            self.read_fixed_hex::<32>().map(B256::from)
        }

        #[inline]
        fn read_address(&mut self) -> Option<Address> {
            self.read_fixed_hex::<20>().map(Address::from)
        }

        #[inline]
        fn read_hex_vec(&mut self) -> Option<Vec<u8>> {
            self.eat(b"\"0x")?;
            let end = self.0.iter().position(|&b| b == b'"')?;
            if (end & 1) != 0 {
                return None;
            }
            let (hex_part, after) = self.0.split_at_checked(end)?;
            let tail = after.strip_prefix(b"\"")?;
            let byte_len = end >> 1;
            if byte_len == 0 {
                self.0 = tail;
                return Some(Vec::new());
            }
            let mut out = vec![0u8; byte_len];
            alloy_primitives::hex::decode_to_slice(hex_part, &mut out).ok()?;
            self.0 = tail;
            Some(out)
        }

        #[inline]
        fn read_hex_be<const N: usize>(&mut self) -> Option<[u8; N]> {
            self.eat(b"\"0x")?;
            let max_hex = N.saturating_mul(2);
            let end = self.0.iter().position(|&b| b == b'"')?;
            if end == 0 || end > max_hex || max_hex > 64 {
                return None;
            }
            let (hex_part, after) = self.0.split_at_checked(end)?;
            let tail = after.strip_prefix(b"\"")?;
            let mut padded = [b'0'; 64];
            let window = padded.get_mut(..max_hex)?;
            let start = max_hex.saturating_sub(end);
            window.get_mut(start..)?.copy_from_slice(hex_part);
            let mut bytes = [0u8; N];
            alloy_primitives::hex::decode_to_slice(window, &mut bytes).ok()?;
            self.0 = tail;
            Some(bytes)
        }

        #[inline]
        fn read_enum<T: Copy>(&mut self, variants: &[(&[u8], T)]) -> Option<T> {
            for &(lit, val) in variants {
                if let Some(tail) = self.0.strip_prefix(lit) {
                    self.0 = tail;
                    return Some(val);
                }
            }
            None
        }

        #[inline]
        fn read_chain(&mut self) -> Option<Chain> {
            self.read_enum(&[
                (b"\"mainnet\"", Chain::EthereumMainnet),
                (b"\"base\"", Chain::Base),
                (b"\"optimism\"", Chain::Optimism),
                (b"\"arbitrum\"", Chain::ArbitrumOne),
            ])
        }

        #[inline]
        fn read_lease_status(&mut self) -> Option<LeaseStatus> {
            self.read_enum(&[
                (b"\"active\"", LeaseStatus::Active),
                (b"\"released_confirmed\"", LeaseStatus::ReleasedConfirmed),
                (b"\"released_replaced\"", LeaseStatus::ReleasedReplaced),
            ])
        }

        #[inline]
        fn read_attempt_kind(&mut self) -> Option<AttemptKind> {
            self.read_enum(&[
                (b"\"submit\"", AttemptKind::Submit),
                (b"\"reprice\"", AttemptKind::Reprice),
                (b"\"cancel\"", AttemptKind::Cancel),
            ])
        }

        #[inline]
        fn read_receipt_status(&mut self) -> Option<ReceiptExecutionStatus> {
            self.read_enum(&[
                (b"\"succeeded\"", ReceiptExecutionStatus::Succeeded),
                (b"\"reverted\"", ReceiptExecutionStatus::Reverted),
            ])
        }

        fn read_array<T, F>(&mut self, mut parse_elem: F) -> Option<Vec<T>>
        where
            F: FnMut(&mut Self) -> Option<T>,
        {
            self.eat_byte(b'[')?;
            if self.eat_byte(b']').is_some() {
                return Some(Vec::new());
            }
            let mut out = Vec::new();
            loop {
                out.push(parse_elem(self)?);
                match self.peek()? {
                    b',' => {
                        self.eat_byte(b',')?;
                    }
                    b']' => {
                        self.eat_byte(b']')?;
                        return Some(out);
                    }
                    _ => return None,
                }
            }
        }

        fn read_superseded_attempt(&mut self) -> Option<SupersededAttempt> {
            self.eat(b"{\"tx_hash\":")?;
            let tx_hash = self.read_b256()?;
            self.eat(b",\"kind\":")?;
            let kind = self.read_attempt_kind()?;
            self.eat(b",\"max_fee_per_gas\":")?;
            let max_fee_per_gas = self.read_u128()?;
            self.eat(b",\"max_priority_fee_per_gas\":")?;
            let max_priority_fee_per_gas = self.read_u128()?;
            self.eat_byte(b'}')?;
            Some(SupersededAttempt {
                tx_hash,
                kind,
                max_fee_per_gas,
                max_priority_fee_per_gas,
            })
        }

        fn read_receipt_log(&mut self) -> Option<ReceiptLog> {
            self.eat(b"{\"log_index\":")?;
            let log_index = self.read_u64()?;
            self.eat(b",\"address\":")?;
            let address = self.read_address()?;
            self.eat(b",\"topics\":")?;
            let topics = self.read_array(Self::read_b256)?;
            self.eat(b",\"data\":")?;
            let data = Bytes::from(self.read_hex_vec()?);
            self.eat_byte(b'}')?;
            Some(ReceiptLog {
                log_index,
                address,
                topics,
                data,
            })
        }

        fn read_boundary_claim_ref(&mut self) -> Option<PersistedBoundaryClaimRef> {
            self.eat(b"{\"boundary_id\":")?;
            let boundary_id = BoundaryId(self.read_u32()?);
            self.eat(b",\"saga_id\":")?;
            let saga_id = self.read_b256()?;
            self.eat(b",\"claim_id\":")?;
            let claim_id = self.read_b256()?;
            self.eat(b",\"approval_expires_at_unix_secs\":")?;
            let approval_expires_at_unix_secs = self.read_u64()?;
            self.eat(b",\"approved_spend_amount\":")?;
            let approved_spend_amount = U256::from_be_bytes(self.read_hex_be::<32>()?);
            self.eat_byte(b'}')?;
            Some(PersistedBoundaryClaimRef {
                boundary_id,
                saga_id,
                claim_id,
                approval_expires_at_unix_secs,
                approved_spend_amount,
            })
        }

        fn read_fee_ceiling(&mut self) -> Option<FeeCeiling> {
            self.eat(b"{\"max_fee_per_gas\":")?;
            let max_fee_per_gas = u128::from_be_bytes(self.read_hex_be::<16>()?);
            self.eat(b",\"max_priority_fee_per_gas\":")?;
            let max_priority_fee_per_gas = u128::from_be_bytes(self.read_hex_be::<16>()?);
            self.eat_byte(b'}')?;
            Some(FeeCeiling {
                max_fee_per_gas,
                max_priority_fee_per_gas,
            })
        }

        fn read_state(&mut self) -> Option<TxJournalState> {
            if self.eat(b"\"reserved_pending_broadcast\"").is_some() {
                return Some(TxJournalState::ReservedPendingBroadcast);
            }
            if self.eat(b"{\"broadcasted\":{\"tx_hash\":").is_some() {
                let tx_hash = self.read_b256()?;
                self.eat(b"}}")?;
                return Some(TxJournalState::Broadcasted { tx_hash });
            }
            if self.eat(b"{\"confirmed\":{\"tx_hash\":").is_some() {
                let tx_hash = self.read_b256()?;
                self.eat(b",\"block_hash\":")?;
                let block_hash = self.read_b256()?;
                self.eat(b",\"block_number\":")?;
                let block_number = self.read_u64()?;
                self.eat(b",\"execution_status\":")?;
                let execution_status = self.read_receipt_status()?;
                self.eat(b",\"logs\":")?;
                let logs = self.read_array(Self::read_receipt_log)?;
                self.eat(b"}}")?;
                return Some(TxJournalState::Confirmed {
                    tx_hash,
                    block_hash,
                    block_number,
                    execution_status,
                    logs,
                });
            }
            if self.eat(b"{\"reorged\":{\"tx_hash\":").is_some() {
                let tx_hash = self.read_b256()?;
                self.eat(b",\"evicted_block_hash\":")?;
                let evicted_block_hash = self.read_b256()?;
                self.eat(b"}}")?;
                return Some(TxJournalState::Reorged {
                    tx_hash,
                    evicted_block_hash,
                });
            }
            if self.eat(b"{\"replaced\":{\"original_tx_hash\":").is_some() {
                let original_tx_hash = self.read_b256()?;
                self.eat(b",\"replacement_tx_hash\":")?;
                let replacement_tx_hash = self.read_b256()?;
                self.eat(b",\"replacement_max_fee_per_gas\":")?;
                let replacement_max_fee_per_gas = self.read_u128()?;
                self.eat(b"}}")?;
                return Some(TxJournalState::Replaced {
                    original_tx_hash,
                    replacement_tx_hash,
                    replacement_max_fee_per_gas,
                });
            }
            None
        }

        fn read_executable(&mut self) -> Option<ExecutableRecord> {
            self.eat(b"{\"intent_id\":")?;
            let intent_id = IntentId(self.read_b256()?);
            self.eat(b",\"step\":")?;
            let step = self.read_u16()?;
            self.eat(b",\"attempt\":")?;
            let attempt = self.read_attempt_kind()?;
            self.eat(b",\"superseded\":")?;
            let superseded = self.read_array(Self::read_superseded_attempt)?;
            self.eat_byte(b'}')?;
            Some(ExecutableRecord {
                intent_id,
                step,
                attempt,
                superseded,
            })
        }

        #[inline]
        fn read_pbs_conditioning(&mut self) -> Option<PbsBundleConditioning> {
            self.read_enum(&[
                (b"\"atomic_backrun\"", PbsBundleConditioning::AtomicBackrun),
                (
                    b"\"atomic_frontrun_if_preserving\"",
                    PbsBundleConditioning::AtomicFrontrunIfPreserving,
                ),
                (
                    b"\"private_standalone_credible\"",
                    PbsBundleConditioning::PrivateStandaloneCredible,
                ),
            ])
        }

        #[inline]
        fn read_u8(&mut self) -> Option<u8> {
            let (&first, mut rest) = self.0.split_first()?;
            if first == b'0' {
                if rest.first().is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                self.0 = rest;
                return Some(0);
            }
            if !matches!(first, b'1'..=b'9') {
                return None;
            }
            let mut acc = u16::from(first.wrapping_sub(b'0'));
            while let Some((&digit, tail)) = rest.split_first() {
                if digit.is_ascii_digit() {
                    acc = acc
                        .checked_mul(10)?
                        .checked_add(u16::from(digit.wrapping_sub(b'0')))?;
                    if acc > u16::from(u8::MAX) {
                        return None;
                    }
                    rest = tail;
                } else {
                    break;
                }
            }
            self.0 = rest;
            u8::try_from(acc).ok()
        }

        fn read_uuid_bytes(&mut self) -> Option<[u8; 16]> {
            self.eat_byte(b'[')?;
            let mut out = [0u8; 16];
            for (idx, slot) in out.iter_mut().enumerate() {
                if idx > 0 {
                    self.eat_byte(b',')?;
                }
                *slot = self.read_u8()?;
            }
            self.eat_byte(b']')?;
            Some(out)
        }

        fn read_submission_rail(&mut self) -> Option<SubmissionRail> {
            if self.eat(b"{\"kind\":\"public_rpc\"}").is_some() {
                return Some(SubmissionRail::PublicRpc);
            }
            self.eat(b"{\"kind\":\"private_pbs_bundle\",\"conditioning\":")?;
            let conditioning = self.read_pbs_conditioning()?;
            self.eat(b",\"threat_tx_raw\":")?;
            let threat_tx_raw = if self.eat(b"null").is_some() {
                None
            } else {
                Some(self.read_hex_vec()?)
            };
            self.eat(b",\"target_block\":")?;
            let target_block = self.read_u64()?;
            self.eat(b",\"replacement_uuid\":")?;
            let replacement_uuid = if self.eat(b"null").is_some() {
                None
            } else {
                Some(self.read_uuid_bytes()?)
            };
            self.eat(b",\"intent_expires_at_unix\":")?;
            let intent_expires_at_unix = self.read_u64()?;
            self.eat_byte(b'}')?;
            Some(SubmissionRail::PrivatePbsBundle {
                conditioning,
                threat_tx_raw,
                target_block,
                replacement_uuid,
                intent_expires_at_unix,
            })
        }
    }

    pub(super) fn try_decode_nonce_lease(bytes: &[u8]) -> Option<NonceLeaseRecord> {
        let mut cur = Cursor(bytes);
        cur.eat(b"{\"chain\":")?;
        let chain = cur.read_chain()?;
        cur.eat(b",\"sender\":")?;
        let sender = cur.read_address()?;
        cur.eat(b",\"nonce\":")?;
        let nonce = cur.read_u64()?;
        cur.eat(b",\"execution_id\":")?;
        let execution_id = ExecutionId(cur.read_b256()?);
        cur.eat(b",\"tx_index\":")?;
        let tx_index = cur.read_u32()?;
        cur.eat(b",\"tx_envelope_hash\":")?;
        let tx_envelope_hash = cur.read_b256()?;
        cur.eat(b",\"status\":")?;
        let status = cur.read_lease_status()?;
        cur.eat(b",\"leased_at_unix_secs\":")?;
        let leased_at_unix_secs = cur.read_u64()?;
        cur.eat_byte(b'}')?;
        if !cur.0.is_empty() {
            return None;
        }
        Some(NonceLeaseRecord {
            chain,
            sender,
            nonce,
            execution_id,
            tx_index,
            tx_envelope_hash,
            status,
            leased_at_unix_secs,
        })
    }

    pub(super) fn try_decode_journal_entry(bytes: &[u8]) -> Option<JournalEntry> {
        let mut cur = Cursor(bytes);
        cur.eat(b"{\"schema_version\":")?;
        let schema_version = cur.read_u32()?;
        cur.eat(b",\"execution_id\":")?;
        let execution_id = ExecutionId(cur.read_b256()?);
        cur.eat(b",\"tx_index\":")?;
        let tx_index = cur.read_u32()?;
        cur.eat(b",\"total_bundle_txs\":")?;
        let total_bundle_txs = cur.read_u32()?;
        cur.eat(b",\"chain\":")?;
        let chain = cur.read_chain()?;
        cur.eat(b",\"sender\":")?;
        let sender = cur.read_address()?;
        cur.eat(b",\"nonce\":")?;
        let nonce = cur.read_u64()?;
        cur.eat(b",\"tx_envelope_hash\":")?;
        let tx_envelope_hash = cur.read_b256()?;
        cur.eat(b",\"raw_tx_digest\":")?;
        let raw_tx_digest = cur.read_b256()?;
        cur.eat(b",\"raw_eip2718\":")?;
        let raw_eip2718 = cur.read_hex_vec()?;
        cur.eat(b",\"bundle_expires_at_unix_secs\":")?;
        let bundle_expires_at_unix_secs = cur.read_u64()?;
        cur.eat(b",\"approval_expires_at_unix_secs\":")?;
        let approval_expires_at_unix_secs = cur.read_u64()?;
        cur.eat(b",\"wave\":")?;
        let wave = cur.read_u16()?;
        cur.eat(b",\"required_boundaries\":")?;
        let required_boundaries = cur.read_array(|c| c.read_u32().map(BoundaryId))?;
        cur.eat(b",\"boundary_claim_refs\":")?;
        let boundary_claim_refs = cur.read_array(Cursor::read_boundary_claim_ref)?;
        cur.eat(b",\"max_fee_per_gas\":")?;
        let max_fee_per_gas = cur.read_u128()?;
        cur.eat(b",\"max_priority_fee_per_gas\":")?;
        let max_priority_fee_per_gas = cur.read_u128()?;
        cur.eat(b",\"approved_fee_ceiling\":")?;
        let approved_fee_ceiling = if cur.eat(b"null").is_some() {
            None
        } else {
            Some(cur.read_fee_ceiling()?)
        };
        cur.eat(b",\"created_at_unix_secs\":")?;
        let created_at_unix_secs = cur.read_u64()?;
        cur.eat(b",\"updated_at_unix_secs\":")?;
        let updated_at_unix_secs = cur.read_u64()?;
        cur.eat(b",\"state\":")?;
        let state = cur.read_state()?;
        cur.eat(b",\"executable\":")?;
        let executable = if cur.eat(b"null").is_some() {
            None
        } else {
            Some(cur.read_executable()?)
        };
        cur.eat(b",\"superseded_attempts\":")?;
        let superseded_attempts = cur.read_array(Cursor::read_superseded_attempt)?;
        cur.eat(b",\"submission_rail\":")?;
        let submission_rail = cur.read_submission_rail()?;
        cur.eat_byte(b'}')?;
        if !cur.0.is_empty() {
            return None;
        }
        Some(JournalEntry {
            schema_version,
            execution_id,
            tx_index,
            total_bundle_txs,
            chain,
            sender,
            nonce,
            tx_envelope_hash,
            raw_tx_digest,
            raw_eip2718,
            bundle_expires_at_unix_secs,
            approval_expires_at_unix_secs,
            wave,
            required_boundaries,
            boundary_claim_refs,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            approved_fee_ceiling,
            created_at_unix_secs,
            updated_at_unix_secs,
            state,
            executable,
            superseded_attempts,
            submission_rail,
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "fixtures shared with the gate and broadcaster tests; `pub` would trip unreachable_pub"
)]
pub(crate) mod tests {
    use alloy_primitives::{address, bytes};
    use hpm_execution_ir::model::SealedExecutable;
    use serde_json::Value;

    use super::*;
    use crate::gate::tests::attempt;
    use crate::signer::tests::{FEES, eoa_executable, local_signer};
    use crate::signer::{ExecutionSigner, sign_cancel, sign_eoa_executable};

    const SENDER: Address = address!("0x1111111111111111111111111111111111111111");
    const ORIGINAL: B256 = B256::repeat_byte(0x0a);
    const REPRICED: B256 = B256::repeat_byte(0x0b);

    fn journal() -> (tempfile::TempDir, ExecutionJournal) {
        let dir = tempfile::tempdir().expect("tempdir");
        let journal = ExecutionJournal::open(dir.path().join("journal.redb")).expect("open");
        (dir, journal)
    }

    /// A re-priced executable row: `REPRICED` replaced `ORIGINAL` at nonce 4.
    pub(crate) fn executable_entry() -> JournalEntry {
        JournalEntry {
            schema_version: CURRENT_JOURNAL_SCHEMA_VERSION,
            execution_id: ExecutionId(B256::repeat_byte(0xe1)),
            tx_index: 0,
            total_bundle_txs: 1,
            chain: Chain::Base,
            sender: SENDER,
            nonce: 4,
            tx_envelope_hash: B256::repeat_byte(0xe1),
            raw_tx_digest: REPRICED,
            raw_eip2718: vec![0x02, 0x01],
            bundle_expires_at_unix_secs: 1_794_001_800,
            approval_expires_at_unix_secs: 1_794_001_800,
            wave: 0,
            required_boundaries: Vec::new(),
            boundary_claim_refs: Vec::new(),
            max_fee_per_gas: 3_000_000_000,
            max_priority_fee_per_gas: 2_000_000,
            approved_fee_ceiling: None,
            created_at_unix_secs: 1_794_000_000,
            updated_at_unix_secs: 1_794_000_100,
            state: TxJournalState::Broadcasted { tx_hash: REPRICED },
            executable: Some(ExecutableRecord {
                intent_id: IntentId(B256::repeat_byte(0x1d)),
                step: 1,
                attempt: AttemptKind::Reprice,
                superseded: vec![SupersededAttempt {
                    tx_hash: ORIGINAL,
                    kind: AttemptKind::Submit,
                    max_fee_per_gas: 2_000_000_000,
                    max_priority_fee_per_gas: 1_000_000,
                }],
            }),
            superseded_attempts: Vec::new(),
            submission_rail: SubmissionRail::PublicRpc,
        }
    }

    /// Writes `entry` and an active lease for it straight into the tables.
    pub(crate) fn put_entry(journal: &ExecutionJournal, entry: &JournalEntry) {
        put_row(journal, entry, &serde_json::to_value(entry).expect("json"));
        let write = journal.db.begin_write().expect("write");
        {
            let mut pending = write
                .open_table(PENDING_JOURNAL_INDEX)
                .expect("pending index");
            let key = encode_journal_key(entry.execution_id, entry.tx_index);
            sync_pending_index_entry(&mut pending, &key, &entry.state).expect("sync pending");
        }
        write.commit().expect("commit");
    }

    /// Removes schema metadata and secondary pending index to simulate a pre-v3 on-disk DB.
    fn clear_meta_and_pending_index(journal: &ExecutionJournal) {
        let write = journal.db.begin_write().expect("write");
        let _ = write.delete_table(JOURNAL_META_TABLE);
        let _ = write.delete_table(PENDING_JOURNAL_INDEX);
        write.commit().expect("commit");
    }

    /// Writes `row` (any JSON) and an active lease for `entry` straight into the tables.
    fn put_row(journal: &ExecutionJournal, entry: &JournalEntry, row: &Value) {
        let lease = NonceLeaseRecord {
            chain: entry.chain,
            sender: entry.sender,
            nonce: entry.nonce,
            execution_id: entry.execution_id,
            tx_index: entry.tx_index,
            tx_envelope_hash: entry.tx_envelope_hash,
            status: LeaseStatus::Active,
            leased_at_unix_secs: entry.created_at_unix_secs,
        };
        let write = journal.db.begin_write().expect("write");
        {
            let mut rows = write.open_table(EXECUTION_JOURNAL_TABLE).expect("rows");
            let bytes = serde_json::to_vec(row).expect("row json");
            let _ = rows
                .insert(
                    &encode_journal_key(entry.execution_id, entry.tx_index),
                    bytes.as_slice(),
                )
                .expect("insert row");
            let mut leases = write.open_table(NONCE_LEASES_TABLE).expect("leases");
            let bytes = serde_json::to_vec(&lease).expect("lease json");
            let _ = leases
                .insert(
                    &encode_nonce_key(entry.chain, entry.sender, entry.nonce),
                    bytes.as_slice(),
                )
                .expect("insert lease");
        }
        write.commit().expect("commit");
    }

    fn log(index: u64) -> ReceiptLog {
        ReceiptLog {
            log_index: index,
            address: address!("0x00000000000000000000000000000000000000a1"),
            topics: vec![B256::repeat_byte(0xdd), B256::with_last_byte(1)],
            data: bytes!("0x000000000000000000000000000000000000000000000000000000000000002a"),
        }
    }

    fn confirmation(tx_hash: B256, logs: Vec<ReceiptLog>) -> TxConfirmation {
        TxConfirmation {
            tx_hash,
            block_hash: B256::repeat_byte(0xb1),
            block_number: 25_000_010,
            execution_status: ReceiptExecutionStatus::Succeeded,
            now_unix_secs: 1_794_000_200,
            logs,
        }
    }

    /// The JSON of `entry` as schema 2 wrote it: no executable record and no receipt logs.
    fn as_v2_row(entry: &JournalEntry) -> Value {
        let mut row = serde_json::to_value(entry).expect("json");
        let object = row.as_object_mut().expect("object");
        let _ = object.insert("schema_version".into(), Value::from(2_u32));
        let _ = object.remove("executable");
        if let Some(confirmed) = object
            .get_mut("state")
            .and_then(|state| state.get_mut("confirmed"))
            .and_then(Value::as_object_mut)
        {
            let _ = confirmed.remove("logs");
        }
        row
    }

    #[test]
    fn status_rebuilds_the_pending_index_then_shares_a_read_lock() {
        let (dir, journal) = journal();
        let path = dir.path().join("journal.redb");
        let entry = executable_entry();
        let id = entry.execution_id;
        put_entry(&journal, &entry);
        assert!(ExecutionJournal::inspect_status(&path, Some(id)).is_err());
        clear_meta_and_pending_index(&journal);
        drop(journal);

        let (queried, pending) =
            ExecutionJournal::inspect_status(&path, Some(id)).expect("migrate");
        assert_eq!(queried, [entry]);
        assert_eq!(queried, pending);
        let _reader = redb::ReadOnlyDatabase::open(&path).expect("reader");
        assert_eq!(
            ExecutionJournal::inspect_status(&path, Some(id)).expect("shared"),
            (queried, pending)
        );
    }

    #[test]
    fn journal_v2_rows_migrate_to_v3_on_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("journal.redb");
        let pending = JournalEntry {
            executable: None,
            state: TxJournalState::ReservedPendingBroadcast,
            ..executable_entry()
        };
        let confirmed = JournalEntry {
            execution_id: ExecutionId(B256::repeat_byte(0xe2)),
            nonce: 5,
            state: TxJournalState::Confirmed {
                tx_hash: REPRICED,
                block_hash: B256::repeat_byte(0xb1),
                block_number: 25_000_010,
                execution_status: ReceiptExecutionStatus::Succeeded,
                logs: Vec::new(),
            },
            ..pending.clone()
        };
        let legacy = JournalEntry {
            schema_version: 0,
            execution_id: ExecutionId(B256::repeat_byte(0xe3)),
            nonce: 6,
            ..pending.clone()
        };
        {
            let journal = ExecutionJournal::open(&path).expect("create");
            put_row(&journal, &pending, &as_v2_row(&pending));
            put_row(&journal, &confirmed, &as_v2_row(&confirmed));
            put_row(
                &journal,
                &legacy,
                &serde_json::to_value(&legacy).expect("json"),
            );
            // Simulate a genuine pre-v3 on-disk DB created before `journal_meta` and
            // `pending_journal_index` existed.
            clear_meta_and_pending_index(&journal);
        }

        let journal = ExecutionJournal::open(&path).expect("reopen migrates");
        for expected in [&pending, &confirmed] {
            let migrated = journal
                .load_entry(expected.execution_id, 0)
                .expect("load")
                .expect("row");
            assert_eq!(
                &migrated, expected,
                "a v2 row reads back as v3, nothing else changes"
            );
        }
        let untouched = journal
            .load_entry(legacy.execution_id, 0)
            .expect("load")
            .expect("row");
        assert_eq!(
            untouched.schema_version, 0,
            "a pre-v2 row still needs its backfill"
        );
        assert_eq!(
            journal.list_pending_entries().expect("list").len(),
            2,
            "both pending rows are still listed for recovery"
        );
    }

    #[test]
    fn journal_confirmed_rows_carry_receipt_logs() {
        let (_dir, journal) = journal();
        let entry = executable_entry();
        put_entry(&journal, &entry);
        let logs = vec![log(3), log(4)];

        let confirmed = journal
            .mark_confirmed(entry.execution_id, 0, confirmation(REPRICED, logs.clone()))
            .expect("confirm");
        let reloaded = journal
            .load_entry(entry.execution_id, 0)
            .expect("load")
            .expect("row");
        assert_eq!(reloaded, confirmed, "the confirmation is durable");
        assert!(
            matches!(&reloaded.state, TxJournalState::Confirmed { logs: kept, .. } if *kept == logs),
            "{reloaded:?}"
        );
        let lease = journal
            .load_nonce_lease(Chain::Base, SENDER, 4)
            .expect("load lease")
            .expect("lease");
        assert_eq!(
            lease.status,
            LeaseStatus::ReleasedConfirmed,
            "the nonce is spent"
        );

        journal
            .mark_confirmed(entry.execution_id, 0, confirmation(REPRICED, logs))
            .expect("the same confirmation again is idempotent");
        let other_logs = journal
            .mark_confirmed(entry.execution_id, 0, confirmation(REPRICED, vec![log(9)]))
            .expect_err("other logs for the same receipt are refused");
        assert!(
            matches!(other_logs, ExecError::JournalTransitionError { .. }),
            "{other_logs:?}"
        );
    }

    #[test]
    fn journal_confirms_a_superseded_attempt_that_won_the_race() {
        let (_dir, journal) = journal();
        let entry = executable_entry();
        put_entry(&journal, &entry);
        assert_eq!(entry.attempt_of(REPRICED), Some(AttemptKind::Reprice));
        assert_eq!(entry.attempt_of(ORIGINAL), Some(AttemptKind::Submit));
        assert_eq!(entry.attempt_of(B256::repeat_byte(0x0c)), None);

        let stranger = journal
            .mark_confirmed(
                entry.execution_id,
                0,
                confirmation(B256::repeat_byte(0x0c), Vec::new()),
            )
            .expect_err("a hash no attempt sent is refused");
        assert!(
            matches!(stranger, ExecError::JournalTransitionError { .. }),
            "{stranger:?}"
        );
        let confirmed = journal
            .mark_confirmed(entry.execution_id, 0, confirmation(ORIGINAL, vec![log(0)]))
            .expect("the original attempt landed first");
        assert!(
            matches!(confirmed.state, TxJournalState::Confirmed { tx_hash, .. } if tx_hash == ORIGINAL),
            "{confirmed:?}"
        );

        let bundle_row = JournalEntry {
            executable: None,
            ..executable_entry()
        };
        assert_eq!(bundle_row.attempt_of(REPRICED), Some(AttemptKind::Submit));
        assert_eq!(
            bundle_row.attempt_of(ORIGINAL),
            None,
            "a bundle row has one attempt"
        );
    }

    /// The executable of the reservation tests.
    const EXECUTABLE: ExecutableId = ExecutableId(B256::repeat_byte(0xe1));

    /// Reserves attempt `kind` sending `signed` for `executable` at step 0.
    fn reserve(
        store: &ExecutionJournal,
        executable: ExecutableId,
        signed: &SignedEnvelope,
        kind: AttemptKind,
    ) -> Result<(), ExecError> {
        store.reserve_attempt(ExecutableReservation {
            attempt: &attempt(executable, kind, signed),
            signed,
            now_unix_secs: 1_794_000_100,
            submission_rail: SubmissionRail::PublicRpc,
        })
    }

    /// The durable row of `EXECUTABLE`.
    fn row(store: &ExecutionJournal) -> JournalEntry {
        let (id, index) = executable_row(EXECUTABLE);
        store.load_entry(id, index).expect("load").expect("row")
    }

    #[test]
    fn journal_reserves_one_row_and_one_lease_per_executable() {
        let (_dir, journal) = journal();
        let key = local_signer(6);
        let exe = eoa_executable(key.address(), 0, 4);
        let signed = sign_eoa_executable(&key, &exe, &FEES, 90_000).expect("sign");

        reserve(&journal, EXECUTABLE, &signed, AttemptKind::Submit).expect("reserve");
        let reserved = row(&journal);
        let (id, index) = executable_row(EXECUTABLE);
        assert_eq!((reserved.execution_id, reserved.tx_index), (id, index));
        assert_eq!(
            reserved.raw_eip2718.as_slice(),
            signed.raw_eip2718().as_ref()
        );
        assert_eq!(reserved.raw_tx_digest, signed.tx_hash());
        assert_eq!(reserved.state, TxJournalState::ReservedPendingBroadcast);
        assert_eq!(
            reserved.executable.as_ref().map(|record| record.attempt),
            Some(AttemptKind::Submit)
        );
        let lease = journal
            .load_nonce_lease(Chain::Base, key.address(), 4)
            .expect("load")
            .expect("lease");
        assert_eq!(
            (lease.execution_id, lease.status),
            (id, LeaseStatus::Active)
        );

        reserve(&journal, EXECUTABLE, &signed, AttemptKind::Submit)
            .expect("the same reservation again resumes it");
        assert_eq!(row(&journal), reserved, "resuming rewrites nothing");
        assert_eq!(
            journal.load_entries_for_execution(id).expect("rows").len(),
            1,
            "one row per executable"
        );
        let rival = ExecutableId(B256::repeat_byte(0xe2));
        assert!(
            matches!(
                reserve(&journal, rival, &signed, AttemptKind::Submit),
                Err(ExecError::NonceLeaseConflict { .. })
            ),
            "another executable cannot take the nonce"
        );
    }

    /// Submits and broadcasts `exe` with `FEES`, signed by `key`, as `EXECUTABLE`.
    fn submitted(
        store: &ExecutionJournal,
        key: &ExecutionSigner,
        exe: &SealedExecutable,
    ) -> SignedEnvelope {
        let original = sign_eoa_executable(key, exe, &FEES, 90_000).expect("sign");
        let (id, index) = executable_row(EXECUTABLE);
        assert!(
            matches!(
                reserve(store, EXECUTABLE, &original, AttemptKind::Reprice),
                Err(ExecError::JournalTransitionError { .. })
            ),
            "nothing to re-price yet"
        );
        reserve(store, EXECUTABLE, &original, AttemptKind::Submit).expect("submit");
        let _sent = store
            .mark_broadcasted(id, index, original.tx_hash(), 1_794_000_101)
            .expect("broadcast");
        original
    }

    #[test]
    fn journal_replacement_needs_both_fees_bumped_and_names_the_one_that_is_not() {
        let (_dir, store) = journal();
        let key = local_signer(6);
        let exe = eoa_executable(key.address(), 0, 4);
        let _original = submitted(&store, &key, &exe);
        let reprice = |fees: TxFees| sign_eoa_executable(&key, &exe, &fees, 90_000);

        let timid = reprice(TxFees {
            max_fee_per_gas: 2_100_000_000,
            ..FEES
        })
        .expect("sign");
        assert!(
            matches!(
                reserve(&store, EXECUTABLE, &timid, AttemptKind::Reprice),
                Err(ExecError::FeeBumpInsufficient {
                    fee: FeeKind::MaxFee,
                    current: 2_000_000_000,
                    replacement: 2_100_000_000,
                    min_required: 2_250_000_000,
                })
            ),
            "a 5% bump is too small"
        );
        let tip_only = reprice(TxFees {
            max_fee_per_gas: 2_250_000_000,
            ..FEES
        })
        .expect("sign");
        let tip_refused = reserve(&store, EXECUTABLE, &tip_only, AttemptKind::Reprice)
            .expect_err("the priority fee must rise too");
        assert!(
            matches!(
                tip_refused,
                ExecError::FeeBumpInsufficient {
                    fee: FeeKind::PriorityFee,
                    current: 1_000_000,
                    replacement: 1_000_000,
                    min_required: 1_125_000,
                }
            ),
            "the refusal names the priority fee: {tip_refused:?}"
        );
        assert_eq!(
            tip_refused.to_string(),
            "replacement max priority fee per gas 1000000 below the 12.5% bump (1125000) over \
             1000000"
        );
    }

    #[test]
    fn journal_replacement_keeps_superseded_attempts() {
        let (_dir, store) = journal();
        let key = local_signer(6);
        let exe = eoa_executable(key.address(), 0, 4);
        let original = submitted(&store, &key, &exe);
        let (id, index) = executable_row(EXECUTABLE);
        let reprice = |fees: TxFees| sign_eoa_executable(&key, &exe, &fees, 90_000);

        let bumped = reprice(TxFees {
            max_fee_per_gas: 2_250_000_000,
            max_priority_fee_per_gas: 1_125_000,
        })
        .expect("sign");
        reserve(&store, EXECUTABLE, &bumped, AttemptKind::Reprice).expect("re-price");
        let repriced = row(&store);
        assert_eq!(repriced.raw_tx_digest, bumped.tx_hash());
        assert_eq!(repriced.state, TxJournalState::ReservedPendingBroadcast);
        assert_eq!(
            repriced.attempt_of(original.tx_hash()),
            Some(AttemptKind::Submit)
        );
        assert_eq!(
            repriced.attempt_of(bumped.tx_hash()),
            Some(AttemptKind::Reprice)
        );
        assert_eq!(
            store.load_entries_for_execution(id).expect("rows").len(),
            1,
            "a re-price keeps the one row"
        );

        let cancel = sign_cancel(
            &key,
            &exe,
            &TxFees {
                max_fee_per_gas: 2_600_000_000,
                max_priority_fee_per_gas: 1_300_000,
            },
        )
        .expect("sign");
        reserve(&store, EXECUTABLE, &cancel, AttemptKind::Cancel).expect("cancel");
        let superseded: Vec<AttemptKind> = row(&store)
            .executable
            .iter()
            .flat_map(|record| record.superseded.iter().map(|attempt| attempt.kind))
            .collect();
        assert_eq!(superseded, [AttemptKind::Submit, AttemptKind::Reprice]);
        let late = reprice(TxFees {
            max_fee_per_gas: 2_950_000_000,
            max_priority_fee_per_gas: 1_500_000,
        })
        .expect("sign");
        assert!(
            matches!(
                reserve(&store, EXECUTABLE, &late, AttemptKind::Reprice),
                Err(ExecError::JournalTransitionError { .. })
            ),
            "a cancel is one-way: the approved bytes never replace it"
        );
        let _confirmed = store
            .mark_confirmed(id, index, confirmation(original.tx_hash(), Vec::new()))
            .expect("the original won the race");
        assert!(
            matches!(
                reserve(&store, EXECUTABLE, &cancel, AttemptKind::Cancel),
                Err(ExecError::JournalTransitionError { .. })
            ),
            "a confirmed nonce is never replaced"
        );

        let (_other_dir, fresh) = journal();
        reserve(&fresh, EXECUTABLE, &cancel, AttemptKind::Cancel)
            .expect("an exported nonce is cancelled without a row");
        assert_eq!(
            row(&fresh).executable.map(|record| record.attempt),
            Some(AttemptKind::Cancel)
        );
    }

    #[test]
    fn journal_v3_rows_round_trip_through_json() {
        let entry = executable_entry();
        let text = serde_json::to_string(&entry).expect("serialise");
        let back: JournalEntry = serde_json::from_str(&text).expect("deserialise");
        assert_eq!(back, entry, "{text}");
        let crafted = text.replacen(r#""step":1"#, r#""step":1,"extra":0"#, 1);
        assert_ne!(crafted, text, "the crafted text differs");
        assert!(
            serde_json::from_str::<JournalEntry>(&crafted).is_err(),
            "an executable record refuses unknown fields"
        );
    }

    #[test]
    fn raw_eip2718_serializes_compact_hex_and_deserializes_legacy_byte_arrays() {
        let entry = executable_entry();
        let value = serde_json::to_value(&entry).expect("to_value");
        assert_eq!(
            value.get("raw_eip2718").and_then(Value::as_str),
            Some("0x0201"),
            "new writes must serialize raw_eip2718 as compact 0x-prefixed hex"
        );
        let from_hex: JournalEntry = serde_json::from_value(value.clone()).expect("from hex");
        assert_eq!(from_hex, entry, "compact hex round-trips identically");

        // Legacy v2/v3 JSON array `[2, 1]` must also deserialize identically.
        let mut legacy_val = value.clone();
        let _ = legacy_val
            .as_object_mut()
            .expect("object")
            .insert("raw_eip2718".to_owned(), serde_json::json!([2, 1]));
        let from_array: JournalEntry = serde_json::from_value(legacy_val).expect("from byte array");
        assert_eq!(
            from_array, entry,
            "legacy integer array round-trips identically"
        );

        // Pre-v2 rows omitting raw_eip2718 default to empty vec.
        let mut omitted_val = value;
        let _ = omitted_val
            .as_object_mut()
            .expect("object")
            .remove("raw_eip2718");
        let from_omitted: JournalEntry = serde_json::from_value(omitted_val).expect("from omitted");
        assert!(
            from_omitted.raw_eip2718.is_empty(),
            "missing raw_eip2718 must default to empty"
        );
    }

    #[test]
    fn pending_index_tracks_full_lifecycle_and_batch_loader_preserves_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lifecycle.redb");
        let store = ExecutionJournal::open(&path).expect("open");
        let key = local_signer(9);
        let exe0 = eoa_executable(key.address(), 0, 10);
        let exe1 = eoa_executable(key.address(), 1, 11);
        let id0 = ExecutableId(B256::repeat_byte(0xa1));
        let id1 = ExecutableId(B256::repeat_byte(0xa2));
        let id_missing = ExecutableId(B256::repeat_byte(0xa3));
        let s0 = sign_eoa_executable(&key, &exe0, &FEES, 90_000).expect("sign 0");
        let s1 = sign_eoa_executable(&key, &exe1, &FEES, 90_000).expect("sign 1");

        reserve(&store, id0, &s0, AttemptKind::Submit).expect("reserve 0");
        reserve(&store, id1, &s1, AttemptKind::Submit).expect("reserve 1");
        assert_eq!(
            store.list_pending_entries().expect("pending").len(),
            2,
            "both reserved rows indexed as pending"
        );

        let (row_a, row_a_tx_idx) = executable_row(id0);
        let (row_b, _row_b_tx_idx) = executable_row(id1);
        let _ = store
            .mark_broadcasted(row_a, row_a_tx_idx, s0.tx_hash(), 1_794_000_110)
            .expect("broadcast 0");
        assert_eq!(
            store.list_pending_entries().expect("pending").len(),
            2,
            "broadcasted rows remain in pending index"
        );

        let _ = store
            .mark_confirmed(row_a, row_a_tx_idx, confirmation(s0.tx_hash(), Vec::new()))
            .expect("confirm 0");
        let pending = store.list_pending_entries().expect("pending");
        assert_eq!(pending.len(), 1, "confirmed row removed from pending index");
        assert_eq!(
            pending.first().map(|e| e.execution_id),
            Some(row_b),
            "only unconfirmed row remains pending"
        );

        // Reorging a confirmed entry must re-insert it into PENDING_JOURNAL_INDEX.
        let _ = store
            .mark_reorged(row_a, row_a_tx_idx, B256::repeat_byte(0xb1), 1_794_000_250)
            .expect("reorg 0");
        assert_eq!(
            store.list_pending_entries().expect("pending").len(),
            2,
            "reorged row re-added to pending index"
        );

        // Replacing removes the row from PENDING_JOURNAL_INDEX.
        let _ = store
            .mark_replaced(
                row_a,
                row_a_tx_idx,
                B256::repeat_byte(0xcc),
                3_000_000_000,
                2_000_000,
                1_794_000_260,
            )
            .expect("replace 0");
        assert_eq!(
            store.list_pending_entries().expect("pending").len(),
            1,
            "replaced row removed from pending index"
        );

        // Batch load preserves exact input order and returns None for missing IDs.
        let batch = store
            .load_executable_entries_batch(&[id1, id_missing, id0])
            .expect("batch load");
        assert_eq!(batch.len(), 3, "batch length matches input");
        assert_eq!(
            batch
                .first()
                .and_then(|e| e.as_ref())
                .map(|e| e.execution_id),
            Some(row_b),
            "slot 0 matches id1"
        );
        assert!(
            batch.get(1).is_some_and(Option::is_none),
            "slot 1 is None for missing executable"
        );
        assert_eq!(
            batch
                .get(2)
                .and_then(|e| e.as_ref())
                .map(|e| e.execution_id),
            Some(row_a),
            "slot 2 matches id0"
        );

        // Reopen hits O(1) read-only fast path and preserves pending index intact.
        drop(store);
        let reopened = ExecutionJournal::open(&path).expect("reopen fast path");
        assert!(
            is_journal_up_to_date(reopened.database()).expect("meta check"),
            "journal_meta schema_version is current"
        );
        assert_eq!(
            reopened.list_pending_entries().expect("pending").len(),
            1,
            "pending index intact across fast-path reopen"
        );
    }

    #[test]
    fn corrupt_journal_row_surfaces_error_during_pending_index_migration_and_does_not_mark_current()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("corrupt-migration.redb");
        {
            let store = ExecutionJournal::open(&path).expect("create journal");
            // Write raw undecodable bytes into execution_journal and clear schema_version so the
            // next open triggers migrate_v2_rows_and_backfill_pending_index (C2-17).
            let key = encode_journal_key(ExecutionId(B256::repeat_byte(0x99)), 0);
            let write = store.db.begin_write().expect("begin write");
            {
                let mut table = write
                    .open_table(EXECUTION_JOURNAL_TABLE)
                    .expect("open journal");
                let _ = table
                    .insert(&key, b"{corrupt-not-json".as_slice())
                    .expect("insert corrupt bytes");
            }
            write.commit().expect("commit corrupt row");
            clear_meta_and_pending_index(&store);
        }

        let err = ExecutionJournal::open(&path)
            .expect_err("corrupt journal row MUST fail closed during migration");
        assert!(
            matches!(err, ExecError::JournalStorage(ref msg) if msg.contains("corrupt journal entry during migration")),
            "expected JournalStorage decode error, got {err:?}"
        );

        // Opening a second time must STILL fail (schema_version was NOT marked current!).
        let err2 = ExecutionJournal::open(&path)
            .expect_err("aborted migration must not advance journal_meta schema_version");
        assert!(
            matches!(err2, ExecError::JournalStorage(_)),
            "expected persistent JournalStorage error, got {err2:?}"
        );
    }

    #[test]
    fn private_pbs_submission_rail_persists_and_supports_unbroadcasted_retry() {
        let (_dir, store) = journal();
        let key = local_signer(11);
        let exe = eoa_executable(key.address(), 0, 7);
        let signed1 = sign_eoa_executable(&key, &exe, &FEES, 90_000).expect("sign 1");
        let rail1 = SubmissionRail::PrivatePbsBundle {
            conditioning: PbsBundleConditioning::AtomicBackrun,
            threat_tx_raw: Some(vec![0x02, 0xf8, 0xaa, 0xbb]),
            target_block: 25_000_101,
            replacement_uuid: Some([0x11u8; 16]),
            intent_expires_at_unix: 1_794_000_112,
        };
        store
            .reserve_attempt(ExecutableReservation {
                attempt: &attempt(EXECUTABLE, AttemptKind::Submit, &signed1),
                signed: &signed1,
                now_unix_secs: 1_794_000_100,
                submission_rail: rail1.clone(),
            })
            .expect("reserve private pbs");
        let saved = row(&store);
        assert_eq!(saved.submission_rail, rail1);
        assert!(saved.submission_rail.is_private_pbs());

        // Retrying an unbroadcasted ReservedPendingBroadcast PBS entry with updated block/fees
        // succeeds and preserves prior attempt hash in `superseded`.
        let bumped_fees = TxFees {
            max_fee_per_gas: 2_500_000_000,
            max_priority_fee_per_gas: 1_500_000,
        };
        let signed2 = sign_eoa_executable(&key, &exe, &bumped_fees, 90_000).expect("sign 2");
        let rail2 = SubmissionRail::PrivatePbsBundle {
            conditioning: PbsBundleConditioning::AtomicBackrun,
            threat_tx_raw: Some(vec![0x02, 0xf8, 0xaa, 0xbb]),
            target_block: 25_000_102,
            replacement_uuid: Some([0x22u8; 16]),
            intent_expires_at_unix: 1_794_000_120,
        };
        store
            .reserve_attempt(ExecutableReservation {
                attempt: &attempt(EXECUTABLE, AttemptKind::Submit, &signed2),
                signed: &signed2,
                now_unix_secs: 1_794_000_105,
                submission_rail: rail2.clone(),
            })
            .expect("retry unbroadcasted private pbs");
        let updated = row(&store);
        assert_eq!(updated.submission_rail, rail2);
        assert_eq!(updated.raw_tx_digest, signed2.tx_hash());
        assert_eq!(
            updated.attempt_of(signed1.tx_hash()),
            Some(AttemptKind::Submit)
        );
    }

    #[test]
    fn fast_json_nonce_lease_roundtrip_all_variants() {
        let chains = [
            Chain::EthereumMainnet,
            Chain::Optimism,
            Chain::Base,
            Chain::ArbitrumOne,
        ];
        let statuses = [
            LeaseStatus::Active,
            LeaseStatus::ReleasedConfirmed,
            LeaseStatus::ReleasedReplaced,
        ];
        for (idx, &chain) in chains.iter().enumerate() {
            for &status in &statuses {
                let lease = NonceLeaseRecord {
                    chain,
                    sender: address!("0xAbCdEf0123456789aBcDeF0123456789AbCdEf01"),
                    nonce: u64::try_from(idx)
                        .unwrap_or(0)
                        .saturating_mul(1_000_000_007),
                    execution_id: ExecutionId(B256::repeat_byte(0x11)),
                    tx_index: u32::try_from(idx).unwrap_or(0),
                    tx_envelope_hash: B256::repeat_byte(0x22),
                    status,
                    leased_at_unix_secs: 1_796_300_000,
                };
                let raw = serde_json::to_vec(&lease).expect("serialize lease");
                assert_eq!(
                    fast_json::encode_nonce_lease(&lease),
                    raw,
                    "fast encoder must match serde_json::to_vec byte-for-byte ({chain:?}, {status:?})"
                );
                assert_eq!(
                    fast_json::try_decode_nonce_lease(&raw),
                    Some(lease),
                    "fast path must handle canonical NonceLeaseRecord ({chain:?}, {status:?})"
                );
                assert_eq!(
                    fast_json::decode_nonce_lease(&raw).expect("decode lease"),
                    serde_json::from_slice::<NonceLeaseRecord>(&raw).expect("ref lease")
                );
            }
        }
    }

    fn sample_journal_states() -> [TxJournalState; 6] {
        [
            TxJournalState::ReservedPendingBroadcast,
            TxJournalState::Broadcasted {
                tx_hash: B256::repeat_byte(0x44),
            },
            TxJournalState::Confirmed {
                tx_hash: B256::repeat_byte(0x44),
                block_hash: B256::repeat_byte(0x77),
                block_number: 22_000_000,
                execution_status: ReceiptExecutionStatus::Succeeded,
                logs: vec![
                    ReceiptLog {
                        log_index: 0,
                        address: address!("0x1111111111111111111111111111111111111111"),
                        topics: vec![B256::repeat_byte(0xAA), B256::repeat_byte(0xBB)],
                        data: bytes!("0xdeadbeef"),
                    },
                    ReceiptLog {
                        log_index: 42,
                        address: address!("0x2222222222222222222222222222222222222222"),
                        topics: Vec::new(),
                        data: Bytes::new(),
                    },
                ],
            },
            TxJournalState::Confirmed {
                tx_hash: B256::repeat_byte(0x45),
                block_hash: B256::repeat_byte(0x78),
                block_number: 0,
                execution_status: ReceiptExecutionStatus::Reverted,
                logs: Vec::new(),
            },
            TxJournalState::Reorged {
                tx_hash: B256::repeat_byte(0x46),
                evicted_block_hash: B256::repeat_byte(0x99),
            },
            TxJournalState::Replaced {
                original_tx_hash: B256::repeat_byte(0x47),
                replacement_tx_hash: B256::repeat_byte(0x48),
                replacement_max_fee_per_gas: u128::MAX,
            },
        ]
    }

    fn sample_boundary_claims(i: usize) -> Vec<PersistedBoundaryClaimRef> {
        if (i & 1) == 0 {
            return Vec::new();
        }
        vec![
            PersistedBoundaryClaimRef {
                boundary_id: BoundaryId(1),
                saga_id: B256::repeat_byte(0x55),
                claim_id: B256::repeat_byte(0x66),
                approval_expires_at_unix_secs: 1_796_399_000,
                approved_spend_amount: U256::ZERO,
            },
            PersistedBoundaryClaimRef {
                boundary_id: BoundaryId(2),
                saga_id: B256::repeat_byte(0x57),
                claim_id: B256::repeat_byte(0x68),
                approval_expires_at_unix_secs: u64::MAX,
                approved_spend_amount: U256::MAX,
            },
            PersistedBoundaryClaimRef {
                boundary_id: BoundaryId(3),
                saga_id: B256::repeat_byte(0x59),
                claim_id: B256::repeat_byte(0x6A),
                approval_expires_at_unix_secs: 123,
                approved_spend_amount: U256::from(0x0F_u64),
            },
        ]
    }

    fn sample_executable_record(i: usize) -> Option<ExecutableRecord> {
        if (i & 1) == 0 {
            return None;
        }
        Some(ExecutableRecord {
            intent_id: IntentId(B256::repeat_byte(0x88)),
            step: u16::try_from(i).unwrap_or(0),
            attempt: match i.checked_rem(3).unwrap_or(0) {
                0 => AttemptKind::Submit,
                1 => AttemptKind::Reprice,
                _ => AttemptKind::Cancel,
            },
            superseded: vec![SupersededAttempt {
                tx_hash: B256::repeat_byte(0x91),
                kind: AttemptKind::Submit,
                max_fee_per_gas: 50_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
            }],
        })
    }

    #[test]
    fn fast_json_journal_entry_roundtrip_all_variants() {
        let chains = [
            Chain::EthereumMainnet,
            Chain::Optimism,
            Chain::Base,
            Chain::ArbitrumOne,
        ];
        for (i, state) in sample_journal_states().iter().enumerate() {
            let entry = JournalEntry {
                schema_version: CURRENT_JOURNAL_SCHEMA_VERSION,
                execution_id: ExecutionId(B256::repeat_byte(0x10)),
                tx_index: u32::try_from(i).unwrap_or(0),
                total_bundle_txs: 6,
                chain: chains.get(i & 3).copied().unwrap_or(Chain::Base),
                sender: address!("0x3333333333333333333333333333333333333333"),
                nonce: if i == 0 { 0 } else { u64::MAX },
                tx_envelope_hash: B256::repeat_byte(0x31),
                raw_tx_digest: B256::repeat_byte(0x32),
                raw_eip2718: if i == 0 {
                    Vec::new()
                } else {
                    vec![0x02, 0xf8, 0xaa, 0xbb, 0xcc]
                },
                bundle_expires_at_unix_secs: 1_796_400_000,
                approval_expires_at_unix_secs: 0,
                wave: if i == 0 { 0 } else { u16::MAX },
                required_boundaries: if (i & 1) == 0 {
                    Vec::new()
                } else {
                    vec![BoundaryId(0), BoundaryId(7), BoundaryId(u32::MAX)]
                },
                boundary_claim_refs: sample_boundary_claims(i),
                max_fee_per_gas: if i == 0 { 0 } else { u128::MAX },
                max_priority_fee_per_gas: 1_500_000_000,
                approved_fee_ceiling: match i.checked_rem(3).unwrap_or(0) {
                    0 => None,
                    1 => Some(FeeCeiling {
                        max_fee_per_gas: 0,
                        max_priority_fee_per_gas: 0xF,
                    }),
                    _ => Some(FeeCeiling {
                        max_fee_per_gas: u128::MAX,
                        max_priority_fee_per_gas: 12_345_678_901_234,
                    }),
                },
                created_at_unix_secs: 1_796_300_000,
                updated_at_unix_secs: 1_796_300_010,
                state: state.clone(),
                executable: sample_executable_record(i),
                superseded_attempts: vec![SupersededAttempt {
                    tx_hash: B256::repeat_byte(0x92),
                    kind: AttemptKind::Reprice,
                    max_fee_per_gas: 75_000_000_000,
                    max_priority_fee_per_gas: 2_000_000_000,
                }],
                submission_rail: SubmissionRail::PublicRpc,
            };
            let raw = serde_json::to_vec(&entry).expect("serialize canonical entry");
            assert_eq!(
                fast_json::encode_journal_entry(&entry),
                raw,
                "fast encoder must match serde_json::to_vec byte-for-byte on variant {i}"
            );
            assert_eq!(
                fast_json::try_decode_journal_entry(&raw),
                Some(entry.clone()),
                "fast path must handle canonical JournalEntry variant {i}"
            );
            assert_eq!(
                fast_json::decode_journal_entry(&raw).expect("decode canonical entry"),
                entry
            );

            let pretty = serde_json::to_vec_pretty(&entry).expect("pretty");
            assert!(fast_json::try_decode_journal_entry(&pretty).is_none());
            assert_eq!(
                fast_json::decode_journal_entry(&pretty).expect("decode pretty"),
                entry
            );

            assert_fast_json_pbs_rails(&entry, i);
        }
    }

    fn assert_fast_json_pbs_rails(base_entry: &JournalEntry, variant_idx: usize) {
        let pbs_rails = [
            SubmissionRail::PrivatePbsBundle {
                conditioning: PbsBundleConditioning::AtomicBackrun,
                threat_tx_raw: Some(vec![0x02, 0xaa]),
                target_block: 25_000_001,
                replacement_uuid: Some([0x33u8; 16]),
                intent_expires_at_unix: 1_796_400_500,
            },
            SubmissionRail::PrivatePbsBundle {
                conditioning: PbsBundleConditioning::AtomicFrontrunIfPreserving,
                threat_tx_raw: None,
                target_block: 0,
                replacement_uuid: None,
                intent_expires_at_unix: u64::MAX,
            },
            SubmissionRail::PrivatePbsBundle {
                conditioning: PbsBundleConditioning::PrivateStandaloneCredible,
                threat_tx_raw: Some(Vec::new()),
                target_block: 99,
                replacement_uuid: Some([
                    0, 1, 9, 10, 99, 100, 199, 200, 250, 255, 7, 42, 88, 128, 177, 244,
                ]),
                intent_expires_at_unix: 10,
            },
        ];
        for (rail_idx, rail) in pbs_rails.into_iter().enumerate() {
            let mut pbs = base_entry.clone();
            pbs.submission_rail = rail;
            let pbs_raw = serde_json::to_vec(&pbs).expect("serialize pbs");
            assert_eq!(
                fast_json::encode_journal_entry(&pbs),
                pbs_raw,
                "fast encoder must match serde_json::to_vec on PBS rail {rail_idx} variant {variant_idx}"
            );
            assert_eq!(
                fast_json::try_decode_journal_entry(&pbs_raw),
                Some(pbs.clone()),
                "fast decoder must handle canonical PrivatePbsBundle rail {rail_idx} variant {variant_idx}"
            );
            assert_eq!(
                fast_json::decode_journal_entry(&pbs_raw).expect("decode pbs"),
                pbs
            );
            let pbs_pretty = serde_json::to_vec_pretty(&pbs).expect("pretty pbs");
            assert!(
                fast_json::try_decode_journal_entry(&pbs_pretty).is_none(),
                "pretty PBS must fall back to serde_json"
            );
            assert_eq!(
                fast_json::decode_journal_entry(&pbs_pretty).expect("decode pretty pbs"),
                pbs
            );
        }
    }

    #[test]
    fn fast_json_encode_boundary_integers_and_scratch_reuse_parity() {
        let edge_u128s: [u128; 10] = [
            0,
            1,
            9,
            10,
            99,
            100,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            1_000_000_000_000_000_000_000_000_000_000_000_000,
            u128::MAX,
        ];
        let mut entry_buf = Vec::new();
        let mut lease_buf = Vec::new();
        for (idx, &fee) in edge_u128s.iter().enumerate() {
            let mut entry = executable_entry();
            entry.sender = address!("0xdAC17F958D2ee523a2206206994597C13D831ec7");
            entry.nonce = u64::try_from(idx).unwrap_or(0);
            entry.max_fee_per_gas = fee;
            entry.max_priority_fee_per_gas = fee / 2;
            entry.approved_fee_ceiling = Some(FeeCeiling {
                max_fee_per_gas: fee,
                max_priority_fee_per_gas: fee.saturating_sub(1),
            });
            entry.raw_eip2718 = vec![0xab; idx.saturating_mul(137)];
            fast_json::encode_journal_entry_into(&entry, &mut entry_buf);
            assert_eq!(
                entry_buf,
                serde_json::to_vec(&entry).expect("serde entry"),
                "scratch-reused journal entry encoding diverged on edge fee {fee}"
            );
            assert_eq!(
                fast_json::try_decode_journal_entry(&entry_buf),
                Some(entry.clone()),
                "roundtrip decode diverged on edge fee {fee}"
            );

            let lease = NonceLeaseRecord {
                chain: Chain::EthereumMainnet,
                sender: entry.sender,
                nonce: if idx == 0 {
                    0
                } else {
                    u64::MAX.saturating_sub(entry.nonce)
                },
                execution_id: entry.execution_id,
                tx_index: u32::try_from(idx).unwrap_or(0),
                tx_envelope_hash: entry.tx_envelope_hash,
                status: LeaseStatus::Active,
                leased_at_unix_secs: 999_999_999_999,
            };
            fast_json::encode_nonce_lease_into(&lease, &mut lease_buf);
            assert_eq!(
                lease_buf,
                serde_json::to_vec(&lease).expect("serde lease"),
                "scratch-reused lease encoding diverged on idx {idx}"
            );
            assert_eq!(
                fast_json::try_decode_nonce_lease(&lease_buf),
                Some(lease),
                "roundtrip lease decode diverged on idx {idx}"
            );
        }
    }

    #[test]
    fn fast_json_mutated_and_legacy_rows_match_serde_parity() {
        let sample = JournalEntry {
            schema_version: CURRENT_JOURNAL_SCHEMA_VERSION,
            execution_id: ExecutionId(B256::repeat_byte(0x11)),
            tx_index: 0,
            total_bundle_txs: 1,
            chain: Chain::ArbitrumOne,
            sender: address!("0x2222222222222222222222222222222222222222"),
            nonce: 7,
            tx_envelope_hash: B256::repeat_byte(0x33),
            raw_tx_digest: B256::repeat_byte(0x44),
            raw_eip2718: vec![0x02, 0x01],
            bundle_expires_at_unix_secs: 100,
            approval_expires_at_unix_secs: 100,
            wave: 0,
            required_boundaries: Vec::new(),
            boundary_claim_refs: Vec::new(),
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 10,
            approved_fee_ceiling: Some(FeeCeiling {
                max_fee_per_gas: 200,
                max_priority_fee_per_gas: 20,
            }),
            created_at_unix_secs: 50,
            updated_at_unix_secs: 50,
            state: TxJournalState::ReservedPendingBroadcast,
            executable: None,
            superseded_attempts: Vec::new(),
            submission_rail: SubmissionRail::PublicRpc,
        };
        let valid_str = serde_json::to_string(&sample).expect("to_string");
        let mutated_cases = [
            valid_str.replace("\"tx_index\":0", "\"tx_index\":00"),
            valid_str.replace("\"raw_eip2718\":\"0x0201\"", "\"raw_eip2718\":\"0x021\""),
            valid_str.replace("\"raw_eip2718\":\"0x0201\"", "\"raw_eip2718\":[2,1]"),
            format!("{valid_str} "),
            format!("{valid_str}x"),
            valid_str.replace(
                "\"max_fee_per_gas\":\"0xc8\"",
                "\"max_fee_per_gas\":\"0x100000000000000000000000000000000\"",
            ),
            valid_str.replace(
                "\"max_priority_fee_per_gas\":\"0x14\"}",
                "\"max_priority_fee_per_gas\":\"0x14\",\"extra\":1}",
            ),
            valid_str
                .get(..valid_str.len().saturating_sub(5))
                .unwrap_or("")
                .to_owned(),
        ];
        for (case_idx, raw) in mutated_cases.iter().enumerate() {
            let fast_res = fast_json::decode_journal_entry(raw.as_bytes());
            let ref_res: Result<JournalEntry, _> = serde_json::from_slice(raw.as_bytes());
            assert_eq!(
                fast_res.is_ok(),
                ref_res.is_ok(),
                "Ok/Err parity mismatch on mutated case {case_idx}: {raw}"
            );
            if let (Ok(f_val), Ok(r_val)) = (fast_res, ref_res) {
                assert_eq!(f_val, r_val, "value mismatch on mutated case {case_idx}");
            }
        }
    }
}

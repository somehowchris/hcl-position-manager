//! Durable ACID `redb` [`CrossChainSagaStore`] enforcing 1:1 parity with
//! `verification/tla/CrossChainSaga.tla` (`SPEC-07 §5`, `FC-07`).
//!
//! Enforces ALL TLC-verified safety invariants at runtime:
//! 1. **`AtMostOnceReservation`**: single-transaction `redb` global cross-saga `receipt_res` CAS
//!    (`Durability::Immediate`) ensuring at most one saga ever reserves a destination receipt
//!    (losing concurrent sagas transition cleanly to [`SagaState::DuplicateSuperseded`]).
//! 2. **`NoUnreservedSpend`**: post-async approval & settlement require verified finalized credit
//!    owned by the saga and strictly enforce `0 < spend_amt <= verified_delivered_amount`.
//! 3. **`AuthorizedBroadcastOnly`**: exact `(exec_id, spend_amt)` live approval binding.
//! 4. **`JournalBeforeBroadcast`**: `SourceBroadcasted` requires a durable source nonce lease.
//! 5. **`RefundAndReservationExclusive`**: refunded sagas never reserve or spend destination
//!    credit; irreversible `CctpV2` burns transition to `NeedsManualRelay`, NEVER `Refunded`.
//! 6. **`SequentialModeIsolation`** & **`ParallelPreAsyncPreconditions`**: all 5 `SPEC-02 §4.2`
//!    checks.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_consensus::{Signed, TxEip1559};
use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Keccak256, TxKind, U256, keccak256};
use hpm_domain::{
    AssetId, AssetKind, AsyncExecutionStrategy, BoundaryId, CanonicalWriter, Chain, ExecutionId,
};
use hpm_execution_ir::LoweredBundle;
use hpm_rpc::{CanonicalReceipt, ErpcClient, RpcError, SnapshotHeader};
use hpm_sim::CertifiedWaveSpendAttestation;
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    TableError,
};
use serde::{Deserialize, Serialize};

use crate::adapters::BridgeProtocol;
use crate::error::BridgeError;
use crate::verifier::{
    ArrivalVerificationRequest, SourceBridgeCorrelationId, VerifiedArrival,
    VerifiedSourceConfirmation,
};

/// `redb` table storing per-saga durable records keyed by `saga_id: [u8; 32]`.
const BRIDGE_SAGAS_TABLE: TableDefinition<'_, &[u8; 32], &[u8]> =
    TableDefinition::new("bridge_sagas");

/// `redb` table storing GLOBAL cross-saga receipt reservations (`receipt_res` CAS table!) keyed
/// by `receipt_key: [u8; 32]`.
const RECEIPT_RES_TABLE: TableDefinition<'_, &[u8; 32], &[u8]> =
    TableDefinition::new("receipt_res");

/// `redb` table storing active serialized submission claims (`R2-B2`) keyed by `saga_id: [u8; 32]`.
///
/// Serializes broadcast submission against `enter_recoverable_custody_hold` and `approve_post_async`
/// inside a single `redb` ACID write transaction so a custody hold can NEVER slip in between claim
/// acquisition and `eth_sendRawTransaction`!
const SUBMISSION_CLAIMS_TABLE: TableDefinition<'_, &[u8; 32], &[u8]> =
    TableDefinition::new("submission_claims");

/// Secondary `redb` index storing non-terminal/active sagas keyed by `(boundary_id, saga_id)` ->
/// `state_tag` for `O(log N + K)` boundary lookups without full-table scans (`#36`).
const SAGA_BY_BOUNDARY_TABLE: TableDefinition<'_, (u32, [u8; 32]), u8> =
    TableDefinition::new("saga_by_boundary");

/// Secondary `redb` index storing strictly non-terminal (`!is_terminal_or_custody_safe`) saga IDs
/// for `O(log N + A)` [`CrossChainSagaStore::list_active_sagas`] without deserializing historical
/// terminal rows (`#36`).
const ACTIVE_SAGAS_INDEX: TableDefinition<'_, &[u8; 32], ()> =
    TableDefinition::new("active_sagas_index");

/// Secondary `redb` index mapping every non-strictly-terminal saga ID (all active states plus
/// resumable `NeedsManualRelay` and `RecoverableCustodyHold`) to the low 64 bits of its
/// `saga_row_fingerprint`. Warm `open()` verifies every live/resumable entry directly against raw
/// `bridge_sagas` bytes in `O(K_live)` without scanning historical terminal rows, guaranteeing
/// detection of same-cardinality older-writer transitions (e.g. `CreditReserved ->
/// PostAsyncApproved`, `RecoverableCustodyHold -> PostAsyncApproved`).
const LIVE_SAGAS_FP_INDEX: TableDefinition<'_, &[u8; 32], u64> =
    TableDefinition::new("live_sagas_fp_index");

/// Metadata table tracking secondary index schema version, indexed primary table counts
/// (`bridge_sagas`, `receipt_res`, `submission_claims`), and a 128-bit XOR-homomorphic Keccak-256
/// fingerprint over all `bridge_sagas` `(saga_id, raw_bytes)` rows. Warm `open()` validates all
/// counts/schema markers in `O(1)` and live/resumable row fingerprints in `O(K_live)` without
/// scanning historical terminal rows; full 128-bit table-wide fingerprint integrity is audited by
/// [`CrossChainSagaStore::verify_store_invariants`] (`#36`).
const SAGA_META_TABLE: TableDefinition<'_, &str, u64> = TableDefinition::new("saga_meta");

const CURRENT_INDEX_SCHEMA_VERSION: u64 = 1;
const META_INDEX_VERSION_KEY: &str = "secondary_index_version";
const META_INDEXED_SAGA_COUNT_KEY: &str = "indexed_saga_count";
const META_INDEXED_RECEIPT_COUNT_KEY: &str = "indexed_receipt_count";
const META_INDEXED_CLAIM_COUNT_KEY: &str = "indexed_claim_count";
const META_INDEX_FP_LO_KEY: &str = "indexed_sagas_fp_lo";
const META_INDEX_FP_HI_KEY: &str = "indexed_sagas_fp_hi";
const SAGA_STATE_TAG_POST_ASYNC_APPROVED: u8 = 9;

const fn saga_state_tag(state: SagaState) -> u8 {
    match state {
        SagaState::Created => 0,
        SagaState::SourceBroadcasted => 1,
        SagaState::SourceConfirmed => 2,
        SagaState::SourceReorged => 3,
        SagaState::SourceFailed => 4,
        SagaState::TimeoutReconcile => 5,
        SagaState::DestFillObserved => 6,
        SagaState::DestReorged => 7,
        SagaState::CreditReserved => 8,
        SagaState::PostAsyncApproved => SAGA_STATE_TAG_POST_ASYNC_APPROVED,
        SagaState::Settled => 10,
        SagaState::Refunded => 11,
        SagaState::DuplicateSuperseded => 12,
        SagaState::NeedsManualRelay => 13,
        SagaState::RecoverableCustodyHold => 14,
    }
}

/// Current durable schema version persisted in [`SagaRecord::schema_version`] (`R2-M10`, `R4-M6`).
///
/// Version 3 requires persisted non-zero `expected_src_emitter` alongside verified source-receipt
/// correlation metadata, enabling both legacy v1 (`0`/`1`) and baseline `4d18abd` v2 (`2`) rows
/// to migrate cleanly via [`CrossChainSagaStore::reverify_legacy_saga_from_source`].
pub const CURRENT_SAGA_SCHEMA_VERSION: u32 = 3;

/// Canonical BLAKE3 domain matching `BoundaryProofEnvelope` informational digests.
pub const SAGA_BOUNDARY_PROOF_DOMAIN: &str = "hpm.dev/v1/boundary-reservation-proof";

/// Canonical BLAKE3 domain minting durable [`BoundarySubmissionClaim`] IDs (`R2-B2`).
pub const SUBMISSION_CLAIM_DOMAIN: &str = "hpm.dev/v1/boundary-submission-claim";

const fn legacy_unverified_dst_asset() -> AssetId {
    AssetId::erc20(Chain::EthereumMainnet, Address::ZERO)
}

/// Closed cross-chain settlement saga state machine aligned 1:1 with `CrossChainSaga.tla` and
/// `SPEC-07`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed cross-chain saga state machine ontology aligned 1:1 with CrossChainSaga.tla"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SagaState {
    /// Initial persisted saga prior to source broadcast (`Planned` in TLA+).
    Created,
    /// Source bridge transaction journaled with durable nonce lease and broadcasted.
    SourceBroadcasted,
    /// Source bridge transaction observed onchain (`SourceConfirmed` in TLA+).
    SourceConfirmed,
    /// Unfinalized source transaction evicted by a source-chain reorg; reconciles under existing
    /// durable nonce lease without re-leasing blindly.
    SourceReorged,
    /// Source transaction reverted or nonce was consumed externally with zero reserved credit.
    SourceFailed,
    /// Fill deadline reached on a refundable bridge; awaiting either late fill or source refund.
    TimeoutReconcile,
    /// Destination fill log observed onchain, awaiting confirmation depth / finality.
    DestFillObserved,
    /// Unfinalized destination fill evicted by a destination-chain reorg before finality.
    DestReorged,
    /// Destination fill finalized AND global `receipt_res` CAS won at most once!
    CreditReserved,
    /// Fresh post-arrival REVM simulation succeeded and operator approved exact `(exec_id,
    /// spend_amt)`.
    PostAsyncApproved,
    /// Post-async destination bundle broadcast & settled against reserved credit (`Completed`).
    Settled,
    /// Canonical source-chain refund verified (FORBIDDEN for `CctpV2`!).
    Refunded,
    /// Losing concurrent saga cleanly superseded after another saga won global `receipt_res` CAS.
    DuplicateSuperseded,
    /// Irreversible burn / failed destination execution stalled past SLA (e.g., CCTP v2 relayer
    /// stall or CCIP `OffRamp` failure); requires explicit manual relay/execution.
    NeedsManualRelay,
    /// Post-async approval withheld or expired; delivered destination funds remain safely held in
    /// user custody and resumable upon fresh re-simulation + approval.
    RecoverableCustodyHold,
}

impl SagaState {
    /// Returns `true` iff this state is terminal or custody-safe (`TerminalOrCustodySafe` in
    /// `CrossChainSaga.tla`).
    #[must_use]
    pub const fn is_terminal_or_custody_safe(self) -> bool {
        matches!(
            self,
            Self::Settled
                | Self::RecoverableCustodyHold
                | Self::Refunded
                | Self::SourceFailed
                | Self::DuplicateSuperseded
                | Self::NeedsManualRelay
        )
    }

    /// Returns `true` iff this state has zero outgoing transitions in `CrossChainSaga.tla`.
    ///
    /// Unlike [`Self::is_terminal_or_custody_safe`], `NeedsManualRelay` and
    /// `RecoverableCustodyHold` remain resumable and stay tracked in `live_sagas_fp_index`.
    #[must_use]
    pub const fn is_strictly_terminal(self) -> bool {
        matches!(
            self,
            Self::Settled | Self::Refunded | Self::SourceFailed | Self::DuplicateSuperseded
        )
    }
}

/// Evaluation status for one of the five mandatory `SPEC-02 §4.2` `ParallelPreAsync` checks.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed precondition check status avoiding boolean fields"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreconditionStatus {
    /// Precondition verified satisfied.
    Satisfied,
    /// Precondition violated for the given static reason.
    Violated(&'static str),
}

/// All five mandatory preconditions required before admitting a destination bundle to Wave 0 under
/// [`AsyncExecutionStrategy::ParallelPreAsync`] (`SPEC-02 §4.2`, `SPEC-07 §6.2`, `B07-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreAsyncEligibilityChecks {
    /// 1. Executes strictly against pre-existing destination inventory and reserved native gas.
    pub pre_existing_inventory_and_gas: PreconditionStatus,
    /// 2. Remains safe & policy-compliant if the source bridge fails, reverts, or refunds.
    pub safe_under_source_failure_or_refund: PreconditionStatus,
    /// 3. Zero overlapping ERC-20 approval slots or `Permit2` nonces with post-async bundles.
    pub disjoint_approvals_and_permit2: PreconditionStatus,
    /// 4. Zero shared executor nonce lane or Makina policy cooldown conflict.
    pub disjoint_nonce_lane_and_cooldowns: PreconditionStatus,
    /// 5. Zero shared AMM pool slippage collision or portfolio health-factor violation.
    pub disjoint_pool_slippage_and_health: PreconditionStatus,
}

impl PreAsyncEligibilityChecks {
    /// Convenience constructor where all 5 checks are [`PreconditionStatus::Satisfied`].
    #[must_use]
    pub const fn all_satisfied() -> Self {
        Self {
            pre_existing_inventory_and_gas: PreconditionStatus::Satisfied,
            safe_under_source_failure_or_refund: PreconditionStatus::Satisfied,
            disjoint_approvals_and_permit2: PreconditionStatus::Satisfied,
            disjoint_nonce_lane_and_cooldowns: PreconditionStatus::Satisfied,
            disjoint_pool_slippage_and_health: PreconditionStatus::Satisfied,
        }
    }

    /// Returns the first violated precondition reason, or `None` if all 5 hold.
    #[must_use]
    pub const fn first_violation(&self) -> Option<&'static str> {
        if let PreconditionStatus::Violated(r) = self.pre_existing_inventory_and_gas {
            return Some(r);
        }
        if let PreconditionStatus::Violated(r) = self.safe_under_source_failure_or_refund {
            return Some(r);
        }
        if let PreconditionStatus::Violated(r) = self.disjoint_approvals_and_permit2 {
            return Some(r);
        }
        if let PreconditionStatus::Violated(r) = self.disjoint_nonce_lane_and_cooldowns {
            return Some(r);
        }
        if let PreconditionStatus::Violated(r) = self.disjoint_pool_slippage_and_health {
            return Some(r);
        }
        None
    }
}

/// Decision returned by [`evaluate_pre_async_admission`] enforcing `SequentialModeIsolation` and
/// `ParallelPreAsyncPreconditions`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Wave-0 pre-async admission decision ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreAsyncDecision {
    /// Safe to execute in Wave 0 concurrently with source bridge dispatch.
    AdmitWave0,
    /// Must be held behind the `AsyncBoundary` until `CreditReserved`.
    HoldBehindAsyncBoundary {
        /// Exact static reason.
        reason: &'static str,
    },
}

/// Evaluates whether a destination bundle may execute in Wave 0 (`SPEC-02 §4.2`, `B07-03`).
#[must_use]
pub const fn evaluate_pre_async_admission(
    strategy: AsyncExecutionStrategy,
    checks: &PreAsyncEligibilityChecks,
) -> PreAsyncDecision {
    match strategy {
        AsyncExecutionStrategy::SequentialSourceFirst => {
            PreAsyncDecision::HoldBehindAsyncBoundary {
                reason: "SequentialSourceFirst isolates all destination bundles behind AsyncBoundary",
            }
        }
        AsyncExecutionStrategy::ParallelPreAsync => match checks.first_violation() {
            None => PreAsyncDecision::AdmitWave0,
            Some(reason) => PreAsyncDecision::HoldBehindAsyncBoundary { reason },
        },
    }
}

/// Durable global cross-saga reservation row inside `redb` `receipt_res`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptReservationRecord {
    /// Global canonical receipt key.
    pub receipt_key: B256,
    /// Unique owning saga ID that won the atomic CAS.
    pub owner_saga_id: B256,
    /// Monotonic claim count (invariant: ALWAYS `== 1`!).
    pub claim_count: u32,
    /// Bridge protocol.
    pub protocol: BridgeProtocol,
    /// Finalized destination block hash.
    pub dst_block_hash: B256,
    /// Finalized destination block number.
    pub dst_block_number: u64,
    /// Verified finalized delivered amount.
    pub verified_delivered_amount: U256,
    /// Reservation timestamp in Unix seconds.
    pub reserved_at_unix_secs: u64,
}

/// Active post-async approval binding BOTH exact `exec_id` AND exact `spend_amt`
/// (`CrossChainSaga.tla` `ApprovePostAsync`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostAsyncApprovalRecord {
    /// Monotonically increasing post-async approval version (`1, 2, ...`).
    pub version: u32,
    /// Exact lowered destination `ExecutionId`.
    pub exec_id: ExecutionId,
    /// Exact approved spend amount (`0 < spend_amt <= verified_delivered_amount`).
    pub spend_amt: U256,
    /// Approval expiration Unix timestamp in seconds.
    pub expires_at_unix_secs: u64,
    /// Timestamp when approval was recorded.
    pub approved_at_unix_secs: u64,
}

/// Authenticated boundary proof emitted by [`CrossChainSagaStore::approve_post_async`] and
/// [`CrossChainSagaStore::verify_live_post_async_boundary`] (`B1`).
///
/// Uses the exact BLAKE3 domain (`"hpm.dev/v1/boundary-reservation-proof"`) and field layout
/// verified by `hpm-exec::BoundaryReservationProof`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BoundaryProofEnvelope {
    /// Async boundary identifier.
    pub boundary_id: BoundaryId,
    /// Owning saga identifier.
    pub saga_id: B256,
    /// Global `receipt_res` key owned by `saga_id`.
    pub receipt_key: B256,
    /// Exact downstream post-async `ExecutionId`.
    pub reserved_for_execution_id: ExecutionId,
    /// Verified destination asset reserved by this saga (`B2`).
    pub dst_asset: AssetId,
    /// Verified finalized delivered amount on destination chain.
    pub verified_delivered_amount: U256,
    /// Approved post-async spend amount (`0 < spend <= delivered`).
    pub approved_spend_amount: U256,
    /// Actual destination bundle spend debit verified against live saga approval (`B1`).
    pub actual_bundle_spend_amount: U256,
    /// Active monotonic post-async approval version (`> 0`).
    pub approval_version: u32,
    /// Active post-async approval expiration Unix timestamp in seconds (`B1`).
    pub approval_expires_at_unix_secs: u64,
    /// Unix timestamp when live `CrossChainSagaStore` attested `PostAsyncApproved` (`B1`).
    pub store_verified_at_unix_secs: u64,
    /// Canonical finalized destination block hash.
    pub dst_block_hash: B256,
    /// Canonical finalized destination block height.
    pub dst_block_number: u64,
    /// Canonical BLAKE3 commitment over all fields above.
    pub reservation_digest: B256,
}

impl BoundaryProofEnvelope {
    /// Computes the canonical BLAKE3 proof digest aligned 1:1 with `hpm-exec`.
    #[must_use]
    pub fn compute_digest(&self) -> B256 {
        let mut w = CanonicalWriter::new(SAGA_BOUNDARY_PROOF_DOMAIN);
        w.write_u32(self.boundary_id.0)
            .write_b256(self.saga_id)
            .write_b256(self.receipt_key)
            .write_b256(self.reserved_for_execution_id.0)
            .write_u64(self.dst_asset.chain.chain_id().0);
        match self.dst_asset.kind {
            AssetKind::Native => {
                w.write_u8(0);
            }
            AssetKind::Erc20(token) => {
                w.write_u8(1).write_address(token);
            }
        }
        w.write_u256(self.verified_delivered_amount)
            .write_u256(self.approved_spend_amount)
            .write_u256(self.actual_bundle_spend_amount)
            .write_u32(self.approval_version)
            .write_u64(self.approval_expires_at_unix_secs)
            .write_u64(self.store_verified_at_unix_secs)
            .write_b256(self.dst_block_hash)
            .write_u64(self.dst_block_number);
        w.finalize()
    }
}

/// Durable active submission claim persisted in `redb` `submission_claims` (`R3-B2`, `R3-M1`).
///
/// Serializes Wave 1+ broadcast submission against `enter_recoverable_custody_hold` and
/// `approve_post_async` inside a single `redb` ACID write transaction, and durably binds the
/// REVM-attested bundle identity (`exec_id`, `expected_sender`, `total_bundle_txs`,
/// `sealed_bundle_digest`) plus exact signed `bound_tx_hashes` verified on settlement.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActiveSubmissionClaimRecord {
    /// Deterministic BLAKE3 claim identifier binding all immutable acquisition fields below.
    pub claim_id: B256,
    /// Owning saga identifier.
    pub saga_id: B256,
    /// Async boundary identifier.
    pub boundary_id: BoundaryId,
    /// Global `receipt_res` key owned exclusively by `saga_id`.
    pub receipt_key: B256,
    /// Exact authorized destination bundle [`ExecutionId`].
    pub exec_id: ExecutionId,
    /// Expected destination sender EOA attested by `hpm-sim` (`R3-B2`, `R3-M1`).
    #[serde(default)]
    pub expected_sender: Address,
    /// Total sealed transactions in the destination bundle attested by `hpm-sim` (`R3-M1`).
    #[serde(default)]
    pub total_bundle_txs: u32,
    /// Canonical BLAKE3 digest of all sealed transaction envelopes attested by `hpm-sim`.
    #[serde(default)]
    pub sealed_bundle_digest: B256,
    /// Exact signed destination transaction hashes bound once prior to broadcast (`R3-M1`).
    ///
    /// Empty until [`CrossChainSagaStore::bind_submission_claim_envelopes`] or
    /// [`CrossChainSagaStore::bind_persisted_claim_envelopes_for_recovery`] commits the full
    /// `0..total_bundle_txs` set; once non-empty, `release_submission_claim` refuses release and
    /// `verify_and_commit_post_async_settled` verifies EVERY hash directly from this row!
    #[serde(default)]
    pub bound_tx_hashes: Vec<B256>,
    /// Exact destination transaction nonces bound alongside `bound_tx_hashes` so canonical
    /// nonce-supersession recovery can verify `finalized_nonce > max(bound_nonces)` cleanly.
    #[serde(default)]
    pub bound_nonces: Vec<u64>,
    /// Additional authorized fee-bump replacement tx hashes bound per `tx_index` alongside
    /// `bound_tx_hashes` for the EXACT same `(exec_id, sealed_bundle_digest, tx_envelope_hash)`.
    #[serde(default)]
    pub bound_replacement_tx_hashes: Vec<Vec<B256>>,
    /// Cryptographic envelope authentication bit (`R5-M2`).
    ///
    /// Set to `true` EXCLUSIVELY by [`CrossChainSagaStore::bind_submission_claim_envelopes`],
    /// [`CrossChainSagaStore::bind_persisted_claim_envelopes_for_recovery`], and
    /// [`CrossChainSagaStore::reauthenticate_legacy_claim_envelopes`] AFTER full sealed
    /// `LoweredBundle` + EIP-2718 `Signed<TxEip1559>` + `k256` ECDSA recovery + 1:1 field parity
    /// verification across all `0..total_bundle_txs` envelopes. Defaults to `false` for legacy
    /// pre-`R4-M1` rows so unauthenticated hash-only claims fail closed on settlement until
    /// reauthenticated!
    #[serde(default)]
    pub envelopes_authenticated: bool,
    /// Verified destination asset reserved by this saga.
    pub dst_asset: AssetId,
    /// Destination recipient verified onchain.
    pub recipient: Address,
    /// Verified finalized delivered amount on destination chain.
    pub verified_delivered_amount: U256,
    /// Approved post-async spend amount (`0 < spend <= delivered`).
    pub approved_spend_amount: U256,
    /// Certified bundle debit amount attested by `hpm_sim::CertifiedWaveSpendAttestation`.
    pub certified_debit_amount: U256,
    /// `SimulationCertificate::simulation_outcome_digest` binding the certified debit to REVM deltas.
    pub simulation_outcome_digest: B256,
    /// Active monotonic post-async approval version.
    pub approval_version: u32,
    /// Active post-async approval expiration Unix timestamp in seconds.
    pub approval_expires_at_unix_secs: u64,
    /// Unix timestamp in seconds when the claim was acquired.
    pub claimed_at_unix_secs: u64,
    /// Canonical destination block hash where the bridge fill finalized.
    pub dst_block_hash: B256,
    /// Canonical destination block height where the bridge fill finalized.
    pub dst_block_number: u64,
}

impl ActiveSubmissionClaimRecord {
    /// Returns `true` iff `tx_hash` is cryptographically authenticated and bound at `tx_index`
    /// (either as the primary bound hash or as an authorized fee-bump replacement hash).
    #[must_use]
    pub fn is_tx_hash_bound_at(&self, tx_index: u32, tx_hash: B256) -> bool {
        if !self.envelopes_authenticated || tx_hash.is_zero() {
            return false;
        }
        let Ok(idx) = usize::try_from(tx_index) else {
            return false;
        };
        if self.bound_tx_hashes.get(idx) == Some(&tx_hash) {
            return true;
        }
        self.bound_replacement_tx_hashes
            .get(idx)
            .is_some_and(|alts| alts.contains(&tx_hash))
    }

    /// Returns `true` iff every hash in `tx_hashes` is authenticated and bound at its matching
    /// `tx_index` on this claim.
    #[must_use]
    pub fn matches_authenticated_tx_hashes(&self, tx_hashes: &[B256]) -> bool {
        if !self.envelopes_authenticated || self.bound_tx_hashes.len() != tx_hashes.len() {
            return false;
        }
        tx_hashes.iter().enumerate().all(|(idx, &hash)| {
            u32::try_from(idx).is_ok_and(|tx_idx| self.is_tx_hash_bound_at(tx_idx, hash))
        })
    }

    /// Recomputes the canonical BLAKE3 `claim_id` over all immutable acquisition fields of this
    /// submission claim (`bound_tx_hashes` and `envelopes_authenticated` are set post-acquisition
    /// without mutating `claim_id`).
    #[must_use]
    pub fn compute_claim_id(&self) -> B256 {
        let mut w = CanonicalWriter::new(SUBMISSION_CLAIM_DOMAIN);
        w.write_b256(self.saga_id)
            .write_u32(self.boundary_id.0)
            .write_b256(self.receipt_key)
            .write_b256(self.exec_id.0)
            .write_address(self.expected_sender)
            .write_u32(self.total_bundle_txs)
            .write_b256(self.sealed_bundle_digest)
            .write_u64(self.dst_asset.chain.chain_id().0);
        match self.dst_asset.kind {
            AssetKind::Native => {
                w.write_u8(0);
            }
            AssetKind::Erc20(token) => {
                w.write_u8(1).write_address(token);
            }
        }
        w.write_address(self.recipient)
            .write_u256(self.verified_delivered_amount)
            .write_u256(self.approved_spend_amount)
            .write_u256(self.certified_debit_amount)
            .write_b256(self.simulation_outcome_digest)
            .write_u32(self.approval_version)
            .write_u64(self.approval_expires_at_unix_secs)
            .write_u64(self.claimed_at_unix_secs)
            .write_b256(self.dst_block_hash)
            .write_u64(self.dst_block_number);
        w.finalize()
    }
}

/// Sealed, **non-`Clone` linear** store-backed submission authorization handle minted EXCLUSIVELY
/// by [`CrossChainSagaStore::acquire_submission_claim`] (`R3-B2`, `R3-M1`).
///
/// All fields are private and `Clone`, `Copy`, and `Deserialize` are intentionally omitted: ONLY
/// the exclusive owner holding this handle can bind signed transaction hashes via
/// [`CrossChainSagaStore::bind_submission_claim_envelopes`] or release an unbound claim by value
/// via [`CrossChainSagaStore::release_submission_claim`]!
#[derive(Debug, PartialEq, Eq)]
pub struct BoundarySubmissionClaim {
    inner: ActiveSubmissionClaimRecord,
}

impl BoundarySubmissionClaim {
    /// Unique BLAKE3 submission claim identifier persisted in `redb` `submission_claims`.
    #[must_use]
    pub const fn claim_id(&self) -> B256 {
        self.inner.claim_id
    }

    /// Owning saga identifier.
    #[must_use]
    pub const fn saga_id(&self) -> B256 {
        self.inner.saga_id
    }

    /// Required async boundary identifier.
    #[must_use]
    pub const fn boundary_id(&self) -> BoundaryId {
        self.inner.boundary_id
    }

    /// Global `receipt_res` key owned by `saga_id`.
    #[must_use]
    pub const fn receipt_key(&self) -> B256 {
        self.inner.receipt_key
    }

    /// Exact authorized downstream [`ExecutionId`].
    #[must_use]
    pub const fn reserved_for_execution_id(&self) -> ExecutionId {
        self.inner.exec_id
    }

    /// Expected destination sender EOA attested by `hpm-sim`.
    #[must_use]
    pub const fn expected_sender(&self) -> Address {
        self.inner.expected_sender
    }

    /// Total sealed transactions in the destination bundle attested by `hpm-sim`.
    #[must_use]
    pub const fn total_bundle_txs(&self) -> u32 {
        self.inner.total_bundle_txs
    }

    /// Canonical BLAKE3 digest of all sealed transactions attested by `hpm-sim`.
    #[must_use]
    pub const fn sealed_bundle_digest(&self) -> B256 {
        self.inner.sealed_bundle_digest
    }

    /// Verified destination asset reserved by this saga.
    #[must_use]
    pub const fn dst_asset(&self) -> AssetId {
        self.inner.dst_asset
    }

    /// Destination recipient verified onchain.
    #[must_use]
    pub const fn recipient(&self) -> Address {
        self.inner.recipient
    }

    /// Verified finalized delivered amount on destination chain.
    #[must_use]
    pub const fn verified_delivered_amount(&self) -> U256 {
        self.inner.verified_delivered_amount
    }

    /// Approved post-async spend amount.
    #[must_use]
    pub const fn approved_spend_amount(&self) -> U256 {
        self.inner.approved_spend_amount
    }

    /// Certified bundle debit amount bound to `simulation_outcome_digest`.
    #[must_use]
    pub const fn certified_debit_amount(&self) -> U256 {
        self.inner.certified_debit_amount
    }

    /// `SimulationCertificate::simulation_outcome_digest` committed into this claim.
    #[must_use]
    pub const fn simulation_outcome_digest(&self) -> B256 {
        self.inner.simulation_outcome_digest
    }

    /// Active monotonic approval version.
    #[must_use]
    pub const fn approval_version(&self) -> u32 {
        self.inner.approval_version
    }

    /// Active post-async approval expiration Unix timestamp in seconds.
    #[must_use]
    pub const fn approval_expires_at_unix_secs(&self) -> u64 {
        self.inner.approval_expires_at_unix_secs
    }

    /// Timestamp when the claim was acquired in `CrossChainSagaStore`.
    #[must_use]
    pub const fn claimed_at_unix_secs(&self) -> u64 {
        self.inner.claimed_at_unix_secs
    }

    /// Finalized destination block hash.
    #[must_use]
    pub const fn dst_block_hash(&self) -> B256 {
        self.inner.dst_block_hash
    }

    /// Finalized destination block height.
    #[must_use]
    pub const fn dst_block_number(&self) -> u64 {
        self.inner.dst_block_number
    }
}

/// Single claim-verification query passed to
/// [`CrossChainSagaStore::verify_active_submission_claims_batch`] (`#36`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubmissionClaimVerificationQuery {
    /// Expected active submission claim identifier (`ActiveSubmissionClaimRecord::claim_id`).
    pub claim_id: B256,
    /// Owning cross-chain saga identifier.
    pub saga_id: B256,
    /// Expected async boundary identifier bound to the saga and submission claim.
    pub expected_boundary: BoundaryId,
}

/// Typed failure returned by [`CrossChainSagaStore::verify_active_submission_claims_batch`]
/// identifying the exact failing [`BoundaryId`] alongside the underlying [`BridgeError`].
#[derive(Debug, thiserror::Error)]
#[error("boundary {boundary_id:?} active submission claim verification failed: {error}")]
pub struct BatchClaimVerificationError {
    /// Failing async boundary identifier (`BoundaryId(0)` if opening the read snapshot failed).
    pub boundary_id: BoundaryId,
    /// Underlying [`BridgeError`] from live `redb` verification.
    #[source]
    pub error: Box<BridgeError>,
}

/// Atomic reservation grant returned to the winning saga in
/// [`CrossChainSagaStore::finalize_and_reserve_credit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservationGrant {
    /// Winning saga ID.
    pub saga_id: B256,
    /// Globally claimed receipt key in `receipt_res`.
    pub receipt_key: B256,
    /// Verified finalized delivered amount.
    pub verified_delivered_amount: U256,
    /// Canonical destination block hash.
    pub dst_block_hash: B256,
    /// Canonical destination block height.
    pub dst_block_number: u64,
}

/// Outcome of the single-transaction `redb` global cross-saga `receipt_res` CAS.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed global cross-saga CAS outcome ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationCasOutcome {
    /// This saga won the atomic CAS, claimed `receipt_res[receipt_key]`, and transitioned to
    /// [`SagaState::CreditReserved`].
    Reserved(ReservationGrant),
    /// Idempotent replay for the saga that already owns `receipt_res[receipt_key]`.
    AlreadyReservedBySelf(ReservationGrant),
    /// A competing saga already won `receipt_res[receipt_key]`; this saga transitioned cleanly to
    /// [`SagaState::DuplicateSuperseded`] with zero credit reserved.
    SupersededBy {
        /// Owning saga ID recorded in `receipt_res`.
        winner_saga_id: B256,
    },
}

/// Complete durable cross-chain saga record persisted in `redb` `bridge_sagas`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SagaRecord {
    /// Durable record schema version (`CURRENT_SAGA_SCHEMA_VERSION == 2`; pre-upgrade v1 rows
    /// deserialize as `0` and fail closed until re-verified from canonical source receipts, `R2-M10`).
    #[serde(default)]
    pub schema_version: u32,
    /// Unique saga identifier.
    pub saga_id: B256,
    /// Associated execution DAG async boundary ID.
    pub boundary_id: BoundaryId,
    /// Bridge protocol executing this transfer.
    pub protocol: BridgeProtocol,
    /// Async execution strategy (`ParallelPreAsync` or `SequentialSourceFirst`).
    pub strategy: AsyncExecutionStrategy,
    /// Whether an eligible Wave-0 pre-async destination bundle executed for this saga.
    pub pre_async_executed: bool,
    /// Source EVM chain.
    pub src_chain: Chain,
    /// Destination EVM chain.
    pub dst_chain: Chain,
    /// Source sender EOA address.
    pub sender: Address,
    /// Destination recipient address.
    pub recipient: Address,
    /// Expected primary source bridge emitter contract persisted at saga creation (`R3-B3`;
    /// legacy pre-v2 rows default to `Address::ZERO` and require re-verification).
    #[serde(default)]
    pub expected_src_emitter: Address,
    /// Expected destination asset delivered on `dst_chain` (`B2`; legacy v1 rows default to an
    /// unverified zero-address sentinel and fail closed until re-verified, `R2-M10`).
    #[serde(default = "legacy_unverified_dst_asset")]
    pub expected_dst_asset: AssetId,
    /// Expected primary destination bridge contract emitting the fill (`B2`; legacy v1 rows
    /// default to `Address::ZERO` and fail closed until re-verified, `R2-M10`).
    #[serde(default)]
    pub expected_dst_emitter: Address,
    /// Expected source-to-destination bridge correlation ID bound to this saga (`B2`, `R2-B3`).
    #[serde(default)]
    pub expected_source_bridge_id: Option<SourceBridgeCorrelationId>,
    /// `true` iff `expected_source_bridge_id` was extracted & verified directly from the canonical
    /// source-chain receipt (`R2-B3`).
    #[serde(default)]
    pub source_receipt_verified: bool,
    /// Input amount locked/burned on source chain.
    pub amount_in: U256,
    /// Minimum acceptable delivered output amount on destination chain.
    pub min_amount_out: U256,
    /// Bridge fill deadline Unix seconds.
    pub fill_deadline_unix_secs: u64,
    /// Relayer SLA timeout Unix seconds (triggers `NeedsManualRelay` for `CctpV2`).
    pub sla_timeout_unix_secs: u64,
    /// Current durable saga state.
    pub state: SagaState,
    /// Source bundle `ExecutionId` recorded on broadcast.
    pub source_exec_id: Option<ExecutionId>,
    /// Durable source nonce lease digest (`JournalBeforeBroadcast` invariant!).
    pub source_nonce_lease_digest: Option<B256>,
    /// Broadcast source transaction hash.
    pub source_tx_hash: Option<B256>,
    /// Observed canonical source block hash.
    pub source_block_hash: Option<B256>,
    /// Observed canonical source block height.
    pub source_block_number: Option<u64>,
    /// Last unfinalized observed destination receipt key.
    pub observed_receipt_key: Option<B256>,
    /// Last unfinalized observed destination block hash (eviction target for `DestReorged`).
    pub observed_dst_block_hash: Option<B256>,
    /// Last unfinalized observed destination block height.
    pub observed_dst_block_number: Option<u64>,
    /// Globally reserved destination receipt key (invariant: `reserve_count <= 1`).
    pub reserved_receipt_key: Option<B256>,
    /// Monotonic per-saga reservation count (`0` or `1`).
    pub reserve_count: u32,
    /// Verified finalized delivered amount on destination (`0` until `CreditReserved`).
    pub verified_delivered_amount: U256,
    /// Finalized destination block hash.
    pub dst_block_hash: Option<B256>,
    /// Finalized destination block height.
    pub dst_block_number: Option<u64>,
    /// Winning saga ID if this saga transitioned to [`SagaState::DuplicateSuperseded`].
    pub superseded_by: Option<B256>,
    /// Active post-async approval record binding exact `(exec_id, spend_amt, expires_at)`.
    pub post_async_approval: Option<PostAsyncApprovalRecord>,
    /// Monotonic post-async approval version counter.
    pub post_async_approval_version: u32,
    /// Amount spent by settled post-async destination bundle (`<= verified_delivered_amount`).
    pub post_async_spent: U256,
    /// Settled post-async destination transaction hash.
    pub post_async_tx_hash: Option<B256>,
    /// Canonical destination block hash where the settled post-async tx confirmed (`M2`).
    #[serde(default)]
    pub post_async_block_hash: Option<B256>,
    /// Canonical destination block height where the settled post-async tx confirmed (`M2`).
    #[serde(default)]
    pub post_async_block_number: Option<u64>,
    /// Canonical source refund transaction hash (`None` forever for `CctpV2`).
    pub refund_tx_hash: Option<B256>,
    /// Human-readable reason if transitioned to `NeedsManualRelay` or `RecoverableCustodyHold`.
    pub status_note: Option<String>,
    /// Creation Unix timestamp in seconds.
    pub created_at_unix_secs: u64,
    /// Last state update Unix timestamp in seconds.
    pub updated_at_unix_secs: u64,
}

impl SagaRecord {
    /// Returns `true` iff this record was persisted under a legacy pre-v2 schema lacking verified
    /// source-receipt correlation metadata (`R2-M10`, `R3-B3`: must be upgraded via
    /// [`CrossChainSagaStore::reverify_legacy_saga_from_source`] before arrival/approval/broadcast!).
    #[must_use]
    pub fn needs_reverification(&self) -> bool {
        self.schema_version < CURRENT_SAGA_SCHEMA_VERSION
            || self.expected_src_emitter.is_zero()
            || self.expected_dst_emitter.is_zero()
            || self.recipient.is_zero()
            || self.expected_dst_asset.chain != self.dst_chain
            || matches!(self.expected_dst_asset.kind, AssetKind::Erc20(tok) if tok.is_zero())
    }
}

/// Input specification for [`CrossChainSagaStore::create_saga`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateSagaRequest {
    /// Unique saga ID.
    pub saga_id: B256,
    /// Async boundary ID in the execution DAG.
    pub boundary_id: BoundaryId,
    /// Bridge protocol.
    pub protocol: BridgeProtocol,
    /// Async execution strategy.
    pub strategy: AsyncExecutionStrategy,
    /// Source chain.
    pub src_chain: Chain,
    /// Destination chain.
    pub dst_chain: Chain,
    /// Source sender address.
    pub sender: Address,
    /// Destination recipient address (non-zero, persisted for source/dest verification, `R3-B3`).
    pub recipient: Address,
    /// Expected primary source bridge emitter contract (non-zero, persisted at creation, `R3-B3`).
    pub expected_src_emitter: Address,
    /// Expected destination asset delivered on `dst_chain` (`B2`: must match `dst_chain`).
    pub expected_dst_asset: AssetId,
    /// Expected primary destination bridge emitter contract (`B2`: non-zero!).
    pub expected_dst_emitter: Address,
    /// Optional pre-known source-to-destination bridge correlation ID (`B2`: e.g. Relay
    /// `request_id`; otherwise bound immutably on [`CrossChainSagaStore::record_source_confirmed`]).
    pub expected_source_bridge_id: Option<SourceBridgeCorrelationId>,
    /// Input amount.
    pub amount_in: U256,
    /// Minimum acceptable output amount.
    pub min_amount_out: U256,
    /// Bridge fill deadline Unix seconds.
    pub fill_deadline_unix_secs: u64,
    /// Relayer SLA timeout Unix seconds.
    pub sla_timeout_unix_secs: u64,
    /// Creation Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// Input specification for [`CrossChainSagaStore::record_source_broadcasted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceBroadcastRecord {
    /// Exact approved source bundle `ExecutionId`.
    pub source_exec_id: ExecutionId,
    /// Approval expiration Unix seconds (`now_unix_secs < expires_at_unix_secs` enforced!).
    pub approval_expires_at_unix_secs: u64,
    /// Non-zero digest of the durable `hpm-exec` `NonceLease` (`JournalBeforeBroadcast`!).
    pub source_nonce_lease_digest: B256,
    /// Broadcast source transaction hash.
    pub source_tx_hash: B256,
    /// Current Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// Input specification for [`CrossChainSagaStore::approve_post_async`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovePostAsyncRequest {
    /// Saga ID.
    pub saga_id: B256,
    /// Exact freshly simulated & lowered post-async `ExecutionId`.
    pub post_exec_id: ExecutionId,
    /// Exact approved spend amount (`0 < spend_amt <= verified_delivered_amount`).
    pub spend_amt: U256,
    /// Approval expiry Unix seconds (`now_unix_secs < expires_at_unix_secs`).
    pub expires_at_unix_secs: u64,
    /// Current Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

/// Durable ACID `redb` cross-chain settlement saga store (`FC-07`, `CrossChainSaga.tla`).
pub struct CrossChainSagaStore {
    db: Database,
    write_epoch: AtomicU64,
}

impl fmt::Debug for CrossChainSagaStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrossChainSagaStore")
            .field("write_epoch", &self.write_epoch())
            .finish_non_exhaustive()
    }
}

impl CrossChainSagaStore {
    /// Opens or creates a durable [`CrossChainSagaStore`] at `path` and ensures all primary and
    /// secondary index tables are initialized with [`Durability::Immediate`].
    ///
    /// Existing up-to-date stores open strictly in read-only mode (zero write transactions),
    /// verifying metadata/table counts in `O(1)` and live/resumable saga row fingerprints in
    /// `O(K_live)` without scanning terminal historical rows; legacy or drifted pre-index stores
    /// backfill secondary indexes once atomically on open (`#36`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Storage`] on `redb` open, table creation, or backfill failure.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, BridgeError> {
        let db = Database::create(path.as_ref())
            .map_err(|e| BridgeError::Storage(format!("failed opening saga redb: {e}")))?;
        let needs_init_or_backfill = {
            let read_txn = db
                .begin_read()
                .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
            check_needs_index_init_or_backfill(&read_txn)?
        };
        if needs_init_or_backfill {
            let mut write_txn = db
                .begin_write()
                .map_err(|e| BridgeError::Storage(format!("begin_write failed: {e}")))?;
            write_txn
                .set_durability(Durability::Immediate)
                .map_err(|e| BridgeError::Storage(format!("set_durability failed: {e}")))?;
            init_and_backfill_tables(&write_txn)?;
            write_txn
                .commit()
                .map_err(|e| BridgeError::Storage(format!("initial saga commit failed: {e}")))?;
        }
        Ok(Self {
            db,
            write_epoch: AtomicU64::new(1),
        })
    }

    /// Returns the monotonic write-epoch counter bumped after every committed write transaction
    /// on this store.
    ///
    /// Because `redb::Database::create` acquires an exclusive OS file lock for the lifetime of
    /// [`CrossChainSagaStore`], no external `redb` handle can mutate the underlying file while
    /// this store is open; every write method commits through `commit_write`, advancing
    /// this counter with `AcqRel` ordering AFTER `redb::WriteTransaction::commit` so readers
    /// observing an epoch with `Acquire` are guaranteed to see the committed MVCC snapshot in
    /// subsequent read transactions.
    #[must_use]
    pub fn write_epoch(&self) -> u64 {
        self.write_epoch.load(Ordering::Acquire)
    }

    /// Creates a new durable saga in [`SagaState::Created`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::SagaAlreadyExists`] or [`BridgeError::InvalidQuoteRequest`].
    pub fn create_saga(&self, req: CreateSagaRequest) -> Result<SagaRecord, BridgeError> {
        validate_create_saga_request(&req)?;

        let write_txn = self.begin_immediate_write()?;
        let record = {
            let mut sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let mut indexes = open_write_secondary_indexes(&write_txn)?;
            if sagas
                .get(&req.saga_id.0)
                .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
                .is_some()
            {
                return Err(BridgeError::SagaAlreadyExists(req.saga_id));
            }
            let rec = SagaRecord {
                schema_version: CURRENT_SAGA_SCHEMA_VERSION,
                saga_id: req.saga_id,
                boundary_id: req.boundary_id,
                protocol: req.protocol,
                strategy: req.strategy,
                pre_async_executed: false,
                src_chain: req.src_chain,
                dst_chain: req.dst_chain,
                sender: req.sender,
                recipient: req.recipient,
                expected_src_emitter: req.expected_src_emitter,
                expected_dst_asset: req.expected_dst_asset,
                expected_dst_emitter: req.expected_dst_emitter,
                expected_source_bridge_id: req.expected_source_bridge_id,
                source_receipt_verified: false,
                amount_in: req.amount_in,
                min_amount_out: req.min_amount_out,
                fill_deadline_unix_secs: req.fill_deadline_unix_secs,
                sla_timeout_unix_secs: req.sla_timeout_unix_secs,
                state: SagaState::Created,
                source_exec_id: None,
                source_nonce_lease_digest: None,
                source_tx_hash: None,
                source_block_hash: None,
                source_block_number: None,
                observed_receipt_key: None,
                observed_dst_block_hash: None,
                observed_dst_block_number: None,
                reserved_receipt_key: None,
                reserve_count: 0,
                verified_delivered_amount: U256::ZERO,
                dst_block_hash: None,
                dst_block_number: None,
                superseded_by: None,
                post_async_approval: None,
                post_async_approval_version: 0,
                post_async_spent: U256::ZERO,
                post_async_tx_hash: None,
                post_async_block_hash: None,
                post_async_block_number: None,
                refund_tx_hash: None,
                status_note: None,
                created_at_unix_secs: req.now_unix_secs,
                updated_at_unix_secs: req.now_unix_secs,
            };
            let bytes = serialize_json(&rec);
            put_saga_and_sync_indexes(&mut sagas, &mut indexes, None, &rec, bytes.as_slice())?;
            let total_sagas = sagas
                .len()
                .map_err(|e| BridgeError::Storage(format!("bridge_sagas len failed: {e}")))?;
            let _ = indexes
                .meta
                .insert(META_INDEXED_SAGA_COUNT_KEY, total_sagas)
                .map_err(|e| BridgeError::Storage(format!("saga_meta count insert failed: {e}")))?;
            rec
        };
        self.commit_write(write_txn)?;
        Ok(record)
    }

    /// Records execution of a Wave-0 pre-async destination bundle, enforcing BOTH
    /// `SequentialModeIsolation` and all 5 `ParallelPreAsyncPreconditions` (`CrossChainSaga.tla`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if strategy is `SequentialSourceFirst`, any
    /// of the 5 preconditions is violated, or the saga is not in `Created`.
    pub fn record_pre_async_executed(
        &self,
        saga_id: B256,
        checks: &PreAsyncEligibilityChecks,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        self.mutate_saga(saga_id, |rec| {
            if rec.state != SagaState::Created {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_pre_async_executed",
                    detail: Cow::Borrowed("pre-async bundle may only execute while Created"),
                });
            }
            if rec.pre_async_executed {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_pre_async_executed",
                    detail: Cow::Borrowed("pre-async bundle already executed"),
                });
            }
            match evaluate_pre_async_admission(rec.strategy, checks) {
                PreAsyncDecision::AdmitWave0 => {
                    rec.pre_async_executed = true;
                    rec.updated_at_unix_secs = now_unix_secs;
                    Ok(())
                }
                PreAsyncDecision::HoldBehindAsyncBoundary { reason } => {
                    Err(BridgeError::IllegalSagaTransition {
                        saga_id,
                        from: rec.state,
                        attempted: "record_pre_async_executed",
                        detail: Cow::Borrowed(reason),
                    })
                }
            }
        })
    }

    /// Transitions `Created` -> [`SagaState::SourceBroadcasted`], enforcing
    /// `JournalBeforeBroadcast` (non-zero `source_nonce_lease_digest`) and live approval
    /// (`now_unix_secs < approval_expires_at_unix_secs`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::ApprovalInvalid`] or [`BridgeError::IllegalSagaTransition`].
    pub fn record_source_broadcasted(
        &self,
        saga_id: B256,
        info: SourceBroadcastRecord,
    ) -> Result<SagaRecord, BridgeError> {
        if info.source_exec_id.0.is_zero() || info.source_tx_hash.is_zero() {
            return Err(BridgeError::ApprovalInvalid {
                saga_id,
                detail: Cow::Borrowed("source_exec_id and source_tx_hash must be non-zero"),
            });
        }
        if info.source_nonce_lease_digest.is_zero() {
            return Err(BridgeError::ApprovalInvalid {
                saga_id,
                detail: Cow::Borrowed(
                    "JournalBeforeBroadcast violated: source_nonce_lease_digest must be non-zero",
                ),
            });
        }
        if info.now_unix_secs >= info.approval_expires_at_unix_secs {
            return Err(BridgeError::ApprovalInvalid {
                saga_id,
                detail: Cow::Borrowed("source broadcast approval expired"),
            });
        }

        self.mutate_saga(saga_id, |rec| {
            if !matches!(
                rec.state,
                SagaState::Created | SagaState::SourceBroadcasted | SagaState::SourceReorged
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_source_broadcasted",
                    detail: Cow::Borrowed(
                        "source broadcast/RBF requires Created, SourceBroadcasted, or SourceReorged state",
                    ),
                });
            }
            rec.state = SagaState::SourceBroadcasted;
            rec.source_exec_id = Some(info.source_exec_id);
            rec.source_nonce_lease_digest = Some(info.source_nonce_lease_digest);
            rec.source_tx_hash = Some(info.source_tx_hash);
            rec.updated_at_unix_secs = info.now_unix_secs;
            Ok(())
        })
    }

    /// Transitions `SourceBroadcasted` | `SourceReorged` -> [`SagaState::SourceConfirmed`] using
    /// ONLY a sealed [`VerifiedSourceConfirmation`] minted by
    /// [`crate::ArrivalVerifier::verify_source_tx_confirmation`] from the canonical onchain source
    /// transaction receipt (`R2-B3`: NEVER trusts caller-asserted correlation IDs!).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] or
    /// [`BridgeError::LegacySagaNeedsReverification`] if confirmation metadata disagrees with the
    /// persisted saga or the prior state is invalid.
    pub fn record_source_confirmed(
        &self,
        confirmation: &VerifiedSourceConfirmation,
    ) -> Result<SagaRecord, BridgeError> {
        let saga_id = confirmation.saga_id();
        self.mutate_saga(saga_id, |rec| {
            if rec.needs_reverification() {
                return Err(BridgeError::LegacySagaNeedsReverification { saga_id });
            }
            if !matches!(
                rec.state,
                SagaState::SourceBroadcasted | SagaState::SourceReorged
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_source_confirmed",
                    detail: Cow::Borrowed(
                        "record_source_confirmed requires SourceBroadcasted or SourceReorged",
                    ),
                });
            }
            validate_verified_source_confirmation_matches_saga(
                rec,
                confirmation,
                SourceConfirmMode::Standard,
            )?;
            rec.state = SagaState::SourceConfirmed;
            rec.source_block_hash = Some(confirmation.source_block_hash());
            rec.source_block_number = Some(confirmation.source_block_number());
            let keep_prebound_legacy = rec.expected_source_bridge_id.is_some()
                && rec.expected_source_bridge_id == confirmation.legacy_source_bridge_id();
            if !keep_prebound_legacy {
                rec.expected_source_bridge_id = Some(confirmation.source_bridge_id());
            }
            rec.source_receipt_verified = true;
            rec.updated_at_unix_secs = confirmation.verified_at_unix_secs();
            Ok(())
        })
    }

    /// Explicitly upgrades and re-verifies a legacy pre-v2 saga row (`schema_version < 2`, `R3-M10`)
    /// using a sealed [`VerifiedSourceConfirmation`] minted from its canonical onchain source
    /// receipt by [`crate::ArrivalVerifier::verify_legacy_source_tx_confirmation`].
    ///
    /// Strictly rejects any saga already on `CURRENT_SAGA_SCHEMA_VERSION` (`>= 2`) and preserves
    /// any already-pinned non-zero identity fields (`expected_src_emitter`, `expected_dst_asset`,
    /// `expected_dst_emitter`, `recipient`) instead of overwriting them!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if the saga is already current (`>= v2`),
    /// `confirmation` disagrees with any already-pinned identity field, or a previously reserved
    /// receipt conflicts with the verified canonical key.
    pub fn reverify_legacy_saga_from_source(
        &self,
        confirmation: &VerifiedSourceConfirmation,
    ) -> Result<SagaRecord, BridgeError> {
        let saga_id = confirmation.saga_id();
        self.mutate_saga(saga_id, |rec| {
            if rec.schema_version >= CURRENT_SAGA_SCHEMA_VERSION {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "reverify_legacy_saga_from_source",
                    detail: Cow::Borrowed(
                        "legacy saga migration rejected: record is already on current schema version",
                    ),
                });
            }
            validate_verified_source_confirmation_matches_saga(
                rec,
                confirmation,
                SourceConfirmMode::LegacyMigration,
            )?;
            let canonical_key = confirmation
                .source_bridge_id()
                .canonical_receipt_key(rec.src_chain, rec.dst_chain);
            let legacy_key = confirmation
                .legacy_source_bridge_id()
                .map(|id| id.canonical_receipt_key(rec.src_chain, rec.dst_chain));
            let matched_legacy_reservation =
                rec.reserved_receipt_key.is_some() && rec.reserved_receipt_key == legacy_key;
            if let Some(reserved) = rec.reserved_receipt_key
                && reserved != canonical_key
                && !matched_legacy_reservation
            {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "reverify_legacy_saga_from_source",
                    detail: Cow::Borrowed(
                        "legacy saga reserved_receipt_key disagrees with verified source canonical key",
                    ),
                });
            }
            if rec.expected_src_emitter.is_zero() {
                rec.expected_src_emitter = confirmation.verified_src_emitter();
            }
            if matches!(rec.expected_dst_asset.kind, AssetKind::Erc20(tok) if tok.is_zero()) {
                rec.expected_dst_asset = confirmation.verified_dst_asset();
            }
            if rec.expected_dst_emitter.is_zero() {
                rec.expected_dst_emitter = confirmation.verified_dst_emitter();
            }
            rec.expected_source_bridge_id = if matched_legacy_reservation {
                confirmation
                    .legacy_source_bridge_id()
                    .or_else(|| Some(confirmation.source_bridge_id()))
            } else {
                Some(confirmation.source_bridge_id())
            };
            rec.source_block_hash = Some(confirmation.source_block_hash());
            rec.source_block_number = Some(confirmation.source_block_number());
            rec.source_receipt_verified = true;
            rec.schema_version = CURRENT_SAGA_SCHEMA_VERSION;
            rec.updated_at_unix_secs = confirmation.verified_at_unix_secs();
            Ok(())
        })
    }

    /// Records an independent source-chain reorg evicting an unfinalized source tx inclusion
    /// (`SourceConfirmed` | `TimeoutReconcile` -> [`SagaState::SourceReorged`]).
    ///
    /// Preserves the durable `source_nonce_lease_digest` so reconciliation never allocates a fresh
    /// nonce blindly (`CrossChainSaga.tla` `DetectSourceReorg`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if not in `SourceConfirmed` or
    /// `TimeoutReconcile`.
    pub fn record_source_reorged(
        &self,
        saga_id: B256,
        evicted_source_block_hash: B256,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        self.mutate_saga(saga_id, |rec| {
            if !matches!(
                rec.state,
                SagaState::SourceConfirmed | SagaState::TimeoutReconcile
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_source_reorged",
                    detail: Cow::Borrowed(
                        "source reorg transition valid only from SourceConfirmed or TimeoutReconcile",
                    ),
                });
            }
            if rec.source_block_hash != Some(evicted_source_block_hash) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_source_reorged",
                    detail: Cow::Borrowed(
                        "evicted_source_block_hash does not match tracked source_block_hash",
                    ),
                });
            }
            rec.state = SagaState::SourceReorged;
            rec.source_block_hash = None;
            rec.source_block_number = None;
            rec.status_note = Some(format!(
                "source block {evicted_source_block_hash} evicted by reorg; reconciling under leased nonce"
            ));
            rec.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// Transitions a reverted/dropped source transaction to [`SagaState::SourceFailed`], strictly
    /// verifying `reserved_receipt_key.is_none()`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if credit was already reserved or state is
    /// invalid.
    pub fn record_source_failed(
        &self,
        saga_id: B256,
        reason: impl Into<String>,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        let note = reason.into();
        self.mutate_saga(saga_id, |rec| {
            if rec.reserved_receipt_key.is_some() {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_source_failed",
                    detail: Cow::Borrowed("cannot mark SourceFailed after credit was reserved"),
                });
            }
            if !matches!(
                rec.state,
                SagaState::SourceBroadcasted
                    | SagaState::SourceConfirmed
                    | SagaState::SourceReorged
                    | SagaState::TimeoutReconcile
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_source_failed",
                    detail: Cow::Borrowed("invalid prior state for SourceFailed"),
                });
            }
            rec.state = SagaState::SourceFailed;
            rec.status_note = Some(note);
            rec.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// Records an observed destination fill minted by [`crate::ArrivalVerifier::verify_arrival`]
    /// (`SourceConfirmed` | `TimeoutReconcile` | `DestReorged` -> [`SagaState::DestFillObserved`],
    /// `R3-B3`).
    ///
    /// Requires a sealed [`VerifiedArrival`] token (zero publicly constructible `ObservedDestFill`
    /// bypass!).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] or [`BridgeError::ArrivalVerificationFailed`]
    /// on mismatched protocol/recipient/correlation or invalid prior state.
    pub fn record_dest_fill_observed(
        &self,
        saga_id: B256,
        arrival: &VerifiedArrival,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        if arrival.receipt_key().is_zero()
            || arrival.dst_block_hash().is_zero()
            || arrival.source_bridge_id().is_zero()
            || arrival.dst_emitter().is_zero()
        {
            return Err(BridgeError::IllegalSagaTransition {
                saga_id,
                from: SagaState::SourceConfirmed,
                attempted: "record_dest_fill_observed",
                detail: Cow::Borrowed(
                    "receipt_key, source_bridge_id, dst_emitter, and dst_block_hash must be non-zero",
                ),
            });
        }
        self.mutate_saga(saga_id, |rec| {
            if !matches!(
                rec.state,
                SagaState::SourceConfirmed
                    | SagaState::TimeoutReconcile
                    | SagaState::DestReorged
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_dest_fill_observed",
                    detail: Cow::Borrowed(
                        "record_dest_fill_observed requires SourceConfirmed, TimeoutReconcile, or DestReorged",
                    ),
                });
            }
            validate_arrival_against_saga(rec, arrival)?;
            rec.state = SagaState::DestFillObserved;
            rec.observed_receipt_key = Some(arrival.receipt_key());
            rec.observed_dst_block_hash = Some(arrival.dst_block_hash());
            rec.observed_dst_block_number = Some(arrival.dst_block_number());
            rec.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// Records an independent destination-chain reorg evicting an unfinalized fill before
    /// finality (`DestFillObserved` -> [`SagaState::DestReorged`]), scrubbing unfinalized fill
    /// evidence so it can NEVER be reserved (`CrossChainSaga.tla` `DetectDestReorg`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if the saga is not in `DestFillObserved` or
    /// `evicted_dst_block_hash` disagrees with the recorded unfinalized block hash.
    pub fn record_dest_reorged(
        &self,
        saga_id: B256,
        evicted_dst_block_hash: B256,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        self.mutate_saga(saga_id, |rec| {
            if rec.state != SagaState::DestFillObserved {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_dest_reorged",
                    detail: Cow::Borrowed(
                        "DestReorged valid only from unfinalized DestFillObserved",
                    ),
                });
            }
            if rec.observed_dst_block_hash != Some(evicted_dst_block_hash) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_dest_reorged",
                    detail: Cow::Borrowed(
                        "evicted_dst_block_hash does not match observed unfinalized block",
                    ),
                });
            }
            rec.state = SagaState::DestReorged;
            rec.observed_receipt_key = None;
            rec.observed_dst_block_hash = None;
            rec.observed_dst_block_number = None;
            rec.status_note = Some(format!(
                "unfinalized destination block {evicted_dst_block_hash} evicted by reorg"
            ));
            rec.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// **Single-Transaction `redb` Global Cross-Saga `receipt_res` CAS (`FC-07`):**
    ///
    /// Atomically verifies finalized `arrival` and attempts to claim `receipt_res[arrival.receipt_key]`
    /// inside ONE [`Durability::Immediate`] write transaction:
    /// - If `receipt_res[r]` is vacant: inserts `{ owner_saga_id: saga_id, claim_count: 1, ... }`,
    ///   transitions `saga_id` -> [`SagaState::CreditReserved`] (`reserve_count = 1`), and returns
    ///   [`ReservationCasOutcome::Reserved`].
    /// - If `receipt_res[r]` is already owned by `saga_id`: idempotent no-op returning
    ///   [`ReservationCasOutcome::AlreadyReservedBySelf`] (zero double-counting!).
    /// - If `receipt_res[r]` is already owned by ANOTHER saga `winner`: transitions `saga_id` ->
    ///   [`SagaState::DuplicateSuperseded`] (`reserve_count = 0`, `reserved_receipt_key = None`)
    ///   and returns [`ReservationCasOutcome::SupersededBy { winner_saga_id }`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the saga is not found, `arrival` is invalid or below
    /// `min_amount_out`, or saga is in an illegal state (e.g. `Refunded`).
    pub fn finalize_and_reserve_credit(
        &self,
        saga_id: B256,
        arrival: &VerifiedArrival,
        now_unix_secs: u64,
    ) -> Result<ReservationCasOutcome, BridgeError> {
        if !arrival.is_finalized() {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: arrival.protocol(),
                detail: Cow::Borrowed(
                    "cannot reserve credit from unfinalized VerifiedArrival; finality/depth not met",
                ),
            });
        }
        if arrival.receipt_key().is_zero()
            || arrival.dst_block_hash().is_zero()
            || arrival.delivered_amount().is_zero()
        {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: arrival.protocol(),
                detail: Cow::Borrowed(
                    "finalized arrival requires non-zero receipt_key, dst_block_hash, and delivered_amount",
                ),
            });
        }

        let write_txn = self.begin_immediate_write()?;
        let outcome = {
            let mut sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let mut receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut indexes = open_write_secondary_indexes(&write_txn)?;

            let mut saga = load_saga_from_table(&sagas, saga_id)?;
            validate_arrival_against_saga(&saga, arrival)?;

            let existing_owner = load_optional_receipt_res(&receipt_res, arrival.receipt_key())?;
            if let Some(existing) = existing_owner {
                handle_existing_receipt_cas(
                    &mut sagas,
                    &mut indexes,
                    &mut saga,
                    existing,
                    saga_id,
                    now_unix_secs,
                )?
            } else {
                claim_vacant_receipt_cas(
                    &mut sagas,
                    &mut receipt_res,
                    &mut indexes,
                    &mut saga,
                    arrival,
                    saga_id,
                    now_unix_secs,
                )?
            }
        };

        self.commit_write(write_txn)?;
        Ok(outcome)
    }

    /// Handles bridge deadline / SLA timeout deterministically:
    /// - For **`CctpV2`** (attestation-honest irreversible burn): when `now_unix_secs >=
    ///   sla_timeout_unix_secs`, transitions strictly to [`SagaState::NeedsManualRelay`] — NEVER
    ///   claiming automatic refund!
    /// - For automatic-refund protocols (`AcrossV3`, `Everclear`, `Relay`): when `now_unix_secs >=
    ///   fill_deadline_unix_secs`, transitions to [`SagaState::TimeoutReconcile`].
    /// - For manual-retry bridges (`StargateV2`, `ChainlinkCcip`, `Hyperlane`): transitions to
    ///   [`SagaState::NeedsManualRelay`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if timeout has not elapsed or saga state is
    /// ineligible.
    pub fn handle_timeout(
        &self,
        saga_id: B256,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        self.mutate_saga(saga_id, |rec| {
            if !matches!(
                rec.state,
                SagaState::SourceConfirmed | SagaState::DestReorged
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "handle_timeout",
                    detail: Cow::Borrowed(
                        "timeout transition requires SourceConfirmed or DestReorged",
                    ),
                });
            }
            if rec.protocol == BridgeProtocol::CctpV2 {
                if now_unix_secs < rec.sla_timeout_unix_secs {
                    return Err(BridgeError::IllegalSagaTransition {
                        saga_id,
                        from: rec.state,
                        attempted: "handle_timeout",
                        detail: Cow::Borrowed("CCTP v2 sla_timeout has not elapsed yet"),
                    });
                }
                rec.state = SagaState::NeedsManualRelay;
                rec.status_note = Some(
                    "CCTP v2 burn is permanent; external relayer stalled past sla_timeout — opt-in manual receiveMessage relay required"
                        .to_owned(),
                );
                rec.updated_at_unix_secs = now_unix_secs;
                return Ok(());
            }

            if rec.protocol.supports_automatic_source_refund() {
                if now_unix_secs < rec.fill_deadline_unix_secs {
                    return Err(BridgeError::IllegalSagaTransition {
                        saga_id,
                        from: rec.state,
                        attempted: "handle_timeout",
                        detail: Cow::Borrowed("fill_deadline_unix_secs has not elapsed yet"),
                    });
                }
                rec.state = SagaState::TimeoutReconcile;
                rec.updated_at_unix_secs = now_unix_secs;
                return Ok(());
            }

            if now_unix_secs < rec.sla_timeout_unix_secs {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "handle_timeout",
                    detail: Cow::Borrowed("bridge sla_timeout has not elapsed yet"),
                });
            }
            rec.state = SagaState::NeedsManualRelay;
            rec.status_note = Some(
                "cross-chain executor stalled past sla_timeout; manual retry or execution required"
                    .to_owned(),
            );
            rec.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// Explicitly marks an unreserved saga as [`SagaState::NeedsManualRelay`] (e.g., when
    /// `ArrivalVerifier` observes Chainlink CCIP `OffRamp` `ExecutionStateChanged(state=3 FAILURE)`
    /// or CCTP v2 stall).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if credit was already reserved or state is
    /// terminal.
    pub fn record_needs_manual_relay(
        &self,
        saga_id: B256,
        reason: impl Into<String>,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        let note = reason.into();
        self.mutate_saga(saga_id, |rec| {
            if rec.reserved_receipt_key.is_some() {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_needs_manual_relay",
                    detail: Cow::Borrowed("credit already reserved; manual relay not applicable"),
                });
            }
            if !matches!(
                rec.state,
                SagaState::SourceConfirmed
                    | SagaState::DestFillObserved
                    | SagaState::DestReorged
                    | SagaState::TimeoutReconcile
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_needs_manual_relay",
                    detail: Cow::Borrowed("invalid prior state for NeedsManualRelay"),
                });
            }
            rec.state = SagaState::NeedsManualRelay;
            rec.status_note = Some(note);
            rec.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// Transitions `TimeoutReconcile` -> [`SagaState::Refunded`] after RPC-verified canonical
    /// source-chain refund.
    ///
    /// **Enforces TWO critical invariants fail-closed:**
    /// 1. **CCTP v2 Attestation Honesty**: ALWAYS rejects `BridgeProtocol::CctpV2` with
    ///    [`BridgeError::ProtocolDoesNotSupportAutomaticRefund`]!
    /// 2. **`RefundAndReservationExclusive`**: ALWAYS rejects if `reserved_receipt_key.is_some()`
    ///    or `post_async_spent > 0`!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::ProtocolDoesNotSupportAutomaticRefund`] or
    /// [`BridgeError::IllegalSagaTransition`].
    pub fn record_refunded(
        &self,
        saga_id: B256,
        refund_tx_hash: B256,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        if refund_tx_hash.is_zero() {
            return Err(BridgeError::IllegalSagaTransition {
                saga_id,
                from: SagaState::TimeoutReconcile,
                attempted: "record_refunded",
                detail: Cow::Borrowed("refund_tx_hash must be non-zero"),
            });
        }
        self.mutate_saga(saga_id, |rec| {
            if rec.protocol == BridgeProtocol::CctpV2 {
                return Err(BridgeError::ProtocolDoesNotSupportAutomaticRefund(
                    BridgeProtocol::CctpV2,
                ));
            }
            if !rec.protocol.supports_automatic_source_refund() {
                return Err(BridgeError::ProtocolDoesNotSupportAutomaticRefund(
                    rec.protocol,
                ));
            }
            if rec.reserved_receipt_key.is_some() || !rec.post_async_spent.is_zero() {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_refunded",
                    detail: Cow::Borrowed(
                        "RefundAndReservationExclusive violated: saga already reserved or spent credit",
                    ),
                });
            }
            if rec.state != SagaState::TimeoutReconcile {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "record_refunded",
                    detail: Cow::Borrowed("record_refunded requires TimeoutReconcile state"),
                });
            }
            rec.state = SagaState::Refunded;
            rec.refund_tx_hash = Some(refund_tx_hash);
            rec.updated_at_unix_secs = now_unix_secs;
            Ok(())
        })
    }

    /// Binds an exact post-async operator approval `(post_exec_id, spend_amt, expires_at)` to a
    /// reserved saga (`CreditReserved` | `RecoverableCustodyHold` ->
    /// [`SagaState::PostAsyncApproved`]) and returns an authenticated [`BoundaryProofEnvelope`]
    /// whose BLAKE3 digest matches `hpm-exec::BoundaryReservationProof` 1:1.
    ///
    /// Enforces `NoUnreservedSpend` (verifying ownership inside global `receipt_res` and `0 <
    /// spend_amt <= verified_delivered_amount`) and live expiry (`now < expires_at`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::InsufficientDeliveredCredit`], [`BridgeError::ApprovalInvalid`], or
    /// [`BridgeError::IllegalSagaTransition`].
    pub fn approve_post_async(
        &self,
        req: ApprovePostAsyncRequest,
    ) -> Result<BoundaryProofEnvelope, BridgeError> {
        validate_approve_post_async_request(&req)?;

        let write_txn = self.begin_immediate_write()?;
        let proof = {
            let mut sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
            let mut indexes = open_write_secondary_indexes(&write_txn)?;

            let mut saga = load_saga_from_table(&sagas, req.saga_id)?;
            let prev = (saga.boundary_id, saga.state);
            if saga.needs_reverification() || !saga.source_receipt_verified {
                return Err(BridgeError::LegacySagaNeedsReverification {
                    saga_id: req.saga_id,
                });
            }
            if !matches!(
                saga.state,
                SagaState::CreditReserved | SagaState::RecoverableCustodyHold
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id: req.saga_id,
                    from: saga.state,
                    attempted: "approve_post_async",
                    detail: Cow::Borrowed(
                        "approve_post_async requires CreditReserved or RecoverableCustodyHold",
                    ),
                });
            }
            ensure_no_unexpired_submission_claim(
                &mut claims,
                &mut indexes.meta,
                req.saga_id,
                saga.state,
                "approve_post_async",
                req.now_unix_secs,
            )?;
            let Some(receipt_key) = saga.reserved_receipt_key else {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id: req.saga_id,
                    from: saga.state,
                    attempted: "approve_post_async",
                    detail: Cow::Borrowed("NoUnreservedSpend: saga holds no reserved receipt"),
                });
            };
            verify_global_receipt_ownership(&receipt_res, receipt_key, req.saga_id)?;

            if req.spend_amt > saga.verified_delivered_amount {
                return Err(BridgeError::InsufficientDeliveredCredit {
                    saga_id: req.saga_id,
                    requested_spend: req.spend_amt,
                    verified_delivered: saga.verified_delivered_amount,
                });
            }

            let next_ver = saga
                .post_async_approval_version
                .checked_add(1)
                .ok_or_else(|| BridgeError::Storage("approval version overflow".to_owned()))?;
            saga.post_async_approval_version = next_ver;
            saga.post_async_approval = Some(PostAsyncApprovalRecord {
                version: next_ver,
                exec_id: req.post_exec_id,
                spend_amt: req.spend_amt,
                expires_at_unix_secs: req.expires_at_unix_secs,
                approved_at_unix_secs: req.now_unix_secs,
            });
            saga.state = SagaState::PostAsyncApproved;
            saga.updated_at_unix_secs = req.now_unix_secs;

            let dst_block_hash = saga.dst_block_hash.ok_or_else(|| {
                BridgeError::Storage("CreditReserved saga missing dst_block_hash".to_owned())
            })?;
            let dst_block_number = saga.dst_block_number.ok_or_else(|| {
                BridgeError::Storage("CreditReserved saga missing dst_block_number".to_owned())
            })?;

            let saga_bytes = serialize_json(&saga);
            put_saga_and_sync_indexes(
                &mut sagas,
                &mut indexes,
                Some(prev),
                &saga,
                saga_bytes.as_slice(),
            )?;

            build_authenticated_boundary_envelope(
                &saga,
                receipt_key,
                req.post_exec_id,
                req.spend_amt,
                req.spend_amt,
                next_ver,
                req.expires_at_unix_secs,
                req.now_unix_secs,
                dst_block_hash,
                dst_block_number,
            )
        };

        self.commit_write(write_txn)?;
        Ok(proof)
    }

    /// Reads the live durable `redb` `bridge_sagas` AND `receipt_res` tables inside a single read
    /// transaction to prove that `saga_id` is STILL actively [`SagaState::PostAsyncApproved`],
    /// holds exclusive `receipt_res` ownership (`claim_count == 1`), has an unexpired active
    /// approval matching `(expected_boundary, expected_exec_id, actual_bundle_spend)`, and has NOT
    /// been spent, held, or refunded (`B1` / `FC-07`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the saga is missing, not `PostAsyncApproved`, expired, spent,
    /// mismatched, or lacks global `receipt_res` ownership.
    pub fn verify_live_post_async_saga(
        &self,
        saga_id: B256,
        expected_boundary: BoundaryId,
        expected_exec_id: ExecutionId,
        actual_bundle_spend: U256,
        now_unix_secs: u64,
    ) -> Result<BoundaryProofEnvelope, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let sagas = read_txn
            .open_table(BRIDGE_SAGAS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
        let receipt_res = read_txn
            .open_table(RECEIPT_RES_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;

        let Some(guard) = sagas
            .get(&saga_id.0)
            .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
        else {
            return Err(BridgeError::SagaNotFound(saga_id));
        };
        let saga = fast_json::decode_saga_record(guard.value())
            .map_err(|e| BridgeError::Storage(format!("corrupt saga record: {e}")))?;
        build_verified_live_boundary_envelope(
            &saga,
            &receipt_res,
            expected_boundary,
            expected_exec_id,
            actual_bundle_spend,
            now_unix_secs,
        )
    }

    /// Locates and live-verifies the unique active [`SagaState::PostAsyncApproved`] saga owning
    /// `boundary_id` directly from `redb` (`B1` — never trusts detached caller envelopes!).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if zero or multiple `PostAsyncApproved` sagas match `boundary_id`,
    /// or if live approval/spend/ownership validation fails.
    pub fn verify_live_post_async_boundary(
        &self,
        boundary_id: BoundaryId,
        expected_exec_id: ExecutionId,
        actual_bundle_spend: U256,
        now_unix_secs: u64,
    ) -> Result<BoundaryProofEnvelope, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let sagas = read_txn
            .open_table(BRIDGE_SAGAS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
        let receipt_res = read_txn
            .open_table(RECEIPT_RES_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
        let by_boundary = read_txn
            .open_table(SAGA_BY_BOUNDARY_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open saga_by_boundary failed: {e}")))?;

        let saga = find_unique_approved_saga_for_boundary(&sagas, &by_boundary, boundary_id)?;

        build_verified_live_boundary_envelope(
            &saga,
            &receipt_res,
            boundary_id,
            expected_exec_id,
            actual_bundle_spend,
            now_unix_secs,
        )
    }

    /// Atomically acquires an exclusive, non-`Clone` linear [`BoundarySubmissionClaim`] inside
    /// `redb` `submission_claims` strictly from a REVM-sealed
    /// [`hpm_sim::CertifiedWaveSpendAttestation`] (`Durability::Immediate`, `R3-B2`, `R3-M1`).
    ///
    /// Accepts ZERO caller-supplied debit amount, outcome digest, sender, or envelope count —
    /// EVERY field is read from the sealed `hpm-sim` attestation after
    /// `attestation.verify_integrity()`. Rejects any concurrent acquisition while an unexpired
    /// claim is already in flight so ONLY ONE exclusive linear handle ever exists per active saga
    /// approval!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] on tampered attestation, mismatched `asset/chain/exec_id/spend`,
    /// missing/ambiguous/expired/legacy/held saga, or an already in-flight submission claim.
    pub fn acquire_submission_claim(
        &self,
        boundary_id: BoundaryId,
        attestation: &CertifiedWaveSpendAttestation,
        now_unix_secs: u64,
    ) -> Result<BoundarySubmissionClaim, BridgeError> {
        let mut claims = self.acquire_submission_claims_inner(
            core::iter::once((boundary_id, attestation)),
            now_unix_secs,
        )?;
        claims.pop().ok_or_else(|| {
            BridgeError::Storage(String::from(
                "acquire_submission_claims_inner returned empty result for single boundary",
            ))
        })
    }

    /// Atomically acquires exclusive linear [`BoundarySubmissionClaim`] handles for ALL
    /// `(boundary_id, attestation)` pairs in `requests` inside **ONE** `Durability::Immediate`
    /// `redb` write transaction.
    ///
    /// Guarantees strict all-or-nothing atomicity: EVERY attestation, approved saga, receipt
    /// reservation, and in-flight claim conflict (including duplicate boundaries/sagas within the
    /// same batch) is validated BEFORE committing any row. If any boundary fails, the write
    /// transaction aborts cleanly with ZERO partial claims persisted and ZERO rollback fsyncs.
    ///
    /// Returns acquired [`BoundarySubmissionClaim`] handles in the exact input order of `requests`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] on tampered attestation, mismatched `asset/chain/exec_id/spend`,
    /// missing/ambiguous/expired/legacy/held saga, duplicate boundary/saga within `requests`, or
    /// an already in-flight/bound submission claim.
    pub fn acquire_submission_claims_batch(
        &self,
        requests: &[(BoundaryId, CertifiedWaveSpendAttestation)],
        now_unix_secs: u64,
    ) -> Result<Vec<BoundarySubmissionClaim>, BridgeError> {
        self.acquire_submission_claims_inner(
            requests
                .iter()
                .map(|(boundary_id, attestation)| (*boundary_id, attestation)),
            now_unix_secs,
        )
    }

    fn acquire_submission_claims_inner<'a, I>(
        &self,
        requests: I,
        now_unix_secs: u64,
    ) -> Result<Vec<BoundarySubmissionClaim>, BridgeError>
    where
        I: ExactSizeIterator<Item = (BoundaryId, &'a CertifiedWaveSpendAttestation)>,
    {
        if requests.len() == 0 {
            return Ok(Vec::new());
        }
        let items: Vec<(BoundaryId, &'a CertifiedWaveSpendAttestation)> = requests.collect();
        for &(_, attestation) in &items {
            if !attestation.verify_integrity()
                || attestation.execution_id().0.is_zero()
                || attestation.simulation_outcome_digest().is_zero()
                || attestation.expected_sender().is_zero()
                || attestation.total_bundle_txs() == 0
            {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id: B256::ZERO,
                    detail: Cow::Borrowed(
                        "invalid or tampered CertifiedWaveSpendAttestation for submission claim",
                    ),
                });
            }
        }

        let write_txn = self.begin_immediate_write()?;
        let acquired = {
            let sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
            let by_boundary = write_txn
                .open_table(SAGA_BY_BOUNDARY_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open saga_by_boundary failed: {e}")))?;

            let mut batch_claimed_sagas: BTreeSet<B256> = BTreeSet::new();
            let mut staged: Vec<(B256, Vec<u8>, BoundarySubmissionClaim)> =
                Vec::with_capacity(items.len());

            for &(boundary_id, attestation) in &items {
                let saga =
                    find_unique_approved_saga_for_boundary(&sagas, &by_boundary, boundary_id)?;
                if let Some(existing) = load_optional_submission_claim(&claims, saga.saga_id)? {
                    if !existing.bound_tx_hashes.is_empty() {
                        return Err(BridgeError::IllegalSagaTransition {
                            saga_id: saga.saga_id,
                            from: saga.state,
                            attempted: "acquire_submission_claim",
                            detail: Cow::Borrowed(
                                "a bound submission claim with signed destination tx hashes is already persisted for this saga; settle on-chain txs first",
                            ),
                        });
                    }
                    if now_unix_secs < existing.approval_expires_at_unix_secs {
                        return Err(BridgeError::IllegalSagaTransition {
                            saga_id: saga.saga_id,
                            from: saga.state,
                            attempted: "acquire_submission_claim",
                            detail: Cow::Borrowed(
                                "an unexpired exclusive submission claim is already in flight for this saga",
                            ),
                        });
                    }
                }
                if !batch_claimed_sagas.insert(saga.saga_id) {
                    return Err(BridgeError::IllegalSagaTransition {
                        saga_id: saga.saga_id,
                        from: saga.state,
                        attempted: "acquire_submission_claim",
                        detail: Cow::Borrowed(
                            "an unexpired exclusive submission claim is already in flight for this saga",
                        ),
                    });
                }
                let record = build_validated_submission_claim(
                    &saga,
                    &receipt_res,
                    boundary_id,
                    attestation,
                    now_unix_secs,
                )?;
                let claim_bytes = serialize_json(&record);
                staged.push((
                    saga.saga_id,
                    claim_bytes,
                    BoundarySubmissionClaim { inner: record },
                ));
            }

            let mut out = Vec::with_capacity(staged.len());
            for (saga_id, claim_bytes, claim) in staged {
                claims
                    .insert(&saga_id.0, claim_bytes.as_slice())
                    .map_err(|e| {
                        BridgeError::Storage(format!("submission_claims insert failed: {e}"))
                    })?;
                out.push(claim);
            }
            sync_indexed_claim_count_in_txn(&write_txn, &claims)?;
            out
        };
        self.commit_write(write_txn)?;
        Ok(acquired)
    }

    /// Durably authenticates and binds the exact signed EIP-1559 destination envelopes
    /// (`0..total_bundle_txs`) onto the active `submission_claims` row using the owned linear
    /// [`BoundarySubmissionClaim`] (`R3-M1`, `R4-M1`).
    ///
    /// Before persisting a single hash, verifies:
    /// 1. `bundle.validate_sealed_invariants()`, `bundle.compute_execution_id() == claim.reserved_for_execution_id()`,
    ///    `bundle.chain == claim.dst_asset().chain`, `bundle.sender == claim.expected_sender()`,
    ///    `bundle.transactions_digest() == claim.sealed_bundle_digest()`, and
    ///    `signed_raw_txs.len() == bundle.transactions.len() == claim.total_bundle_txs()`.
    /// 2. For EVERY index `i`, decodes `Signed<TxEip1559>` via EIP-2718 (rejecting trailing bytes),
    ///    ECDSA-recovers `signer == bundle.sender`, verifies 1:1 parity on `(chain_id, nonce, to,
    ///    value, input, gas_limit, max_fee_per_gas, max_priority_fee_per_gas, empty access_list)`
    ///    against `bundle.transactions[i]`, and derives `keccak256(&signed_raw_txs[i])`.
    ///
    /// Bind-once semantics: once bound, `release_submission_claim` refuses release and
    /// [`Self::verify_and_commit_post_async_settled`] verifies EVERY hash directly from this row!
    /// Re-binding the exact identical authenticated hash vector (crash retry) is idempotent; binding
    /// any different envelope set fails closed!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if `bundle` or any signed wire envelope fails cryptographic
    /// authentication, the saga left `PostAsyncApproved`, the claim expired/mismatched, or a
    /// different envelope set was already bound.
    pub fn bind_submission_claim_envelopes(
        &self,
        claim: &BoundarySubmissionClaim,
        bundle: &LoweredBundle,
        signed_raw_txs: &[Vec<u8>],
        now_unix_secs: u64,
    ) -> Result<(), BridgeError> {
        self.bind_submission_claims_envelopes_atomic(
            &[claim],
            bundle,
            signed_raw_txs,
            now_unix_secs,
        )
    }

    /// Atomically authenticates and binds signed EIP-1559 destination envelopes onto ALL
    /// `claims_to_bind` in a **single `redb` ACID write transaction** (`R6-M2`).
    ///
    /// Authenticates `(bundle, signed_raw_txs)` ONCE (sealed invariants, EIP-2718 decode, `k256`
    /// ECDSA recovery, 1:1 field parity), validates EVERY saga/claim in `claims_to_bind` BEFORE
    /// writing ANY row (aborting with ZERO partial mutations if any boundary fails), then persists
    /// `bound_tx_hashes` and `envelopes_authenticated = true` for all boundaries atomically.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if `bundle`/envelopes fail cryptographic authentication, duplicate
    /// `saga_id`s are supplied, or ANY claim/saga in the batch is absent, expired, mismatched,
    /// non-`PostAsyncApproved`, or already bound to a different hash set.
    pub fn bind_submission_claims_envelopes_atomic(
        &self,
        claims_to_bind: &[&BoundarySubmissionClaim],
        bundle: &LoweredBundle,
        signed_raw_txs: &[Vec<u8>],
        now_unix_secs: u64,
    ) -> Result<(), BridgeError> {
        let Some(&first_claim) = claims_to_bind.first() else {
            return Ok(());
        };
        let auth = authenticate_bundle_signed_envelopes_once(
            first_claim.saga_id(),
            bundle,
            signed_raw_txs,
        )?;
        validate_unique_claim_batch_against_bundle(claims_to_bind, &auth)?;

        let write_txn = self.begin_immediate_write()?;
        let pending_writes = {
            let sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;

            let mut staged: Vec<(B256, Vec<u8>)> = Vec::with_capacity(claims_to_bind.len());
            for &claim in claims_to_bind {
                let saga_id = claim.saga_id();
                let saga = load_saga_from_table(&sagas, saga_id)?;
                let Some(mut stored) = load_optional_submission_claim(&claims, saga_id)? else {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed("no active submission claim found in store to bind"),
                    });
                };
                validate_active_submission_claim(
                    &saga,
                    &receipt_res,
                    &stored,
                    claim.claim_id(),
                    claim.boundary_id(),
                    claim.reserved_for_execution_id(),
                    now_unix_secs,
                )?;
                validate_claim_record_matches_auth(&stored, &auth)?;
                if let Some(bytes) =
                    stage_bound_claim_update(&mut stored, &auth.tx_hashes, &auth.nonces)?
                {
                    staged.push((saga_id, bytes));
                }
            }
            for (saga_id, bytes) in &staged {
                claims.insert(&saga_id.0, bytes.as_slice()).map_err(|e| {
                    BridgeError::Storage(format!("submission_claims bind insert failed: {e}"))
                })?;
            }
            !staged.is_empty()
        };
        if pending_writes {
            self.commit_write(write_txn)?;
        }
        Ok(())
    }

    /// Crash-recovery counterpart to [`Self::bind_submission_claim_envelopes`] (`R5-M1`).
    ///
    /// Used when a process crashes AFTER committing `ExecutionJournal` pending rows and BEFORE
    /// binding the persisted `submission_claims` row, dropping the in-memory linear
    /// [`BoundarySubmissionClaim`] handle. Delegates to
    /// [`Self::bind_persisted_claims_envelopes_for_recovery_atomic`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the claim is absent, expired, mismatched, already bound, the
    /// saga left `PostAsyncApproved`, or ANY signed wire envelope fails cryptographic
    /// authentication against the persisted claim.
    pub fn bind_persisted_claim_envelopes_for_recovery(
        &self,
        saga_id: B256,
        claim_id: B256,
        bundle: &LoweredBundle,
        signed_raw_txs: &[Vec<u8>],
        now_unix_secs: u64,
    ) -> Result<(), BridgeError> {
        self.bind_persisted_claims_envelopes_for_recovery_atomic(
            &[(saga_id, claim_id)],
            bundle,
            signed_raw_txs,
            now_unix_secs,
        )
    }

    /// Atomically authenticates and binds persisted crash-recovery submission claims
    /// (`(saga_id, claim_id)` pairs) across ALL required boundaries in **one single `redb` ACID
    /// write transaction** (`R5-M1`, `R6-M2`).
    ///
    /// Validates `(bundle, signed_raw_txs)` ONCE, verifies EVERY `(saga_id, claim_id)` is live,
    /// unexpired, `PostAsyncApproved`, and matches the authenticated bundle BEFORE writing ANY row:
    /// - Unbound claims (`bound_tx_hashes.is_empty()`) are staged with `bound_tx_hashes` and
    ///   `envelopes_authenticated = true`.
    /// - Already-bound claims (`!bound_tx_hashes.is_empty()`) MUST ALREADY have
    ///   `envelopes_authenticated == true` AND `bound_tx_hashes == authenticated_hashes` — if ANY
    ///   already-bound claim in the batch is unauthenticated or bound to a different signature set,
    ///   the entire single write transaction aborts leaving EVERY unbound boundary 100% untouched!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if `bundle`/envelopes fail cryptographic authentication, duplicate
    /// `saga_id`s are supplied, or ANY persisted claim is absent, expired, mismatched,
    /// unauthenticated/conflictingly bound, or no longer `PostAsyncApproved`.
    pub fn bind_persisted_claims_envelopes_for_recovery_atomic(
        &self,
        refs: &[(B256, B256)],
        bundle: &LoweredBundle,
        signed_raw_txs: &[Vec<u8>],
        now_unix_secs: u64,
    ) -> Result<(), BridgeError> {
        let Some(&(first_saga_id, _)) = refs.first() else {
            return Ok(());
        };
        let mut seen: BTreeSet<B256> = BTreeSet::new();
        for &(saga_id, _) in refs {
            if !seen.insert(saga_id) {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id,
                    detail: Cow::Borrowed("duplicate saga_id in atomic recovery claim batch"),
                });
            }
        }
        let auth =
            authenticate_bundle_signed_envelopes_once(first_saga_id, bundle, signed_raw_txs)?;

        let write_txn = self.begin_immediate_write()?;
        let has_writes = {
            let sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;

            let mut staged: Vec<(B256, Vec<u8>)> = Vec::with_capacity(refs.len());
            for &(saga_id, claim_id) in refs {
                let saga = load_saga_from_table(&sagas, saga_id)?;
                let Some(mut stored) = load_optional_submission_claim(&claims, saga_id)? else {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed(
                            "no persisted submission claim found in store for crash recovery",
                        ),
                    });
                };
                validate_active_submission_claim(
                    &saga,
                    &receipt_res,
                    &stored,
                    claim_id,
                    stored.boundary_id,
                    stored.exec_id,
                    now_unix_secs,
                )?;
                validate_claim_record_matches_auth(&stored, &auth)?;
                if stored.bound_tx_hashes.is_empty() {
                    stored.bound_tx_hashes = Vec::from(auth.tx_hashes.as_slice());
                    stored.bound_nonces = Vec::from(auth.nonces.as_slice());
                    stored.envelopes_authenticated = true;
                    staged.push((saga_id, serialize_json(&stored)));
                } else if !stored.matches_authenticated_tx_hashes(&auth.tx_hashes) {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed(
                            "already-bound persisted claim in recovery batch is unauthenticated or disagrees with signed envelope hashes",
                        ),
                    });
                }
            }
            for (saga_id, bytes) in &staged {
                claims.insert(&saga_id.0, bytes.as_slice()).map_err(|e| {
                    BridgeError::Storage(format!(
                        "submission_claims recovery bind insert failed: {e}"
                    ))
                })?;
            }
            !staged.is_empty()
        };
        if has_writes {
            self.commit_write(write_txn)?;
        }
        Ok(())
    }

    /// Atomically binds a fee-bumped replacement signed EIP-1559 transaction for `tx_index` onto
    /// ALL already-bound live claims in `claim_refs` (`&[(saga_id, claim_id)]`) in ONE ACID `redb`
    /// write transaction, strictly verifying `(execution_id, sealed_bundle_digest, tx_envelope_hash)`
    /// parity and retaining the original bound tx hash alongside the replacement hash!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if `claim_refs` is empty/duplicated, the replacement envelope alters
    /// any non-fee field (`chain_id`, `sender`, `nonce`, `to`, `value`, `input`, `gas_limit`,
    /// `access_list`), `bundle` disagrees with any claim's `(exec_id, sealed_bundle_digest)`, or
    /// any claim is expired/unbound/inactive.
    #[expect(
        clippy::too_many_lines,
        reason = "single atomic redb ACID write transaction binding fee-bump replacement across all active claims"
    )]
    pub fn bind_fee_bump_replacement_atomic(
        &self,
        claim_refs: &[(B256, B256)],
        bundle: &LoweredBundle,
        tx_index: u32,
        expected_tx_envelope_hash: B256,
        replacement_raw_eip2718: &[u8],
        now_unix_secs: u64,
    ) -> Result<B256, BridgeError> {
        let Some(&(first_saga_id, _)) = claim_refs.first() else {
            return Err(BridgeError::ApprovalInvalid {
                saga_id: B256::ZERO,
                detail: Cow::Borrowed(
                    "fee-bump replacement requires at least one submission claim",
                ),
            });
        };
        let mut seen: BTreeSet<B256> = BTreeSet::new();
        for &(saga_id, _) in claim_refs {
            if !seen.insert(saga_id) {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id,
                    detail: Cow::Borrowed("duplicate saga_id in fee-bump claim replacement batch"),
                });
            }
        }
        let replacement_tx_hash = authenticate_fee_bump_replacement_envelope(
            first_saga_id,
            bundle,
            tx_index,
            expected_tx_envelope_hash,
            replacement_raw_eip2718,
        )?;
        let exec_id = bundle.compute_execution_id();
        let sealed_bundle_digest = bundle.transactions_digest();
        let total_bundle_txs = u32::try_from(bundle.transactions.len()).unwrap_or(0);
        let idx = usize::try_from(tx_index).map_err(|_| BridgeError::ApprovalInvalid {
            saga_id: first_saga_id,
            detail: Cow::Borrowed("tx_index exceeds usize"),
        })?;

        let write_txn = self.begin_immediate_write()?;
        let has_writes = {
            let sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;

            let mut staged: Vec<(B256, Vec<u8>)> = Vec::with_capacity(claim_refs.len());
            for &(saga_id, claim_id) in claim_refs {
                let saga = load_saga_from_table(&sagas, saga_id)?;
                let Some(mut stored) = load_optional_submission_claim(&claims, saga_id)? else {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed(
                            "no active submission claim found in store for fee-bump binding",
                        ),
                    });
                };
                validate_active_submission_claim(
                    &saga,
                    &receipt_res,
                    &stored,
                    claim_id,
                    stored.boundary_id,
                    exec_id,
                    now_unix_secs,
                )?;
                if !stored.envelopes_authenticated
                    || stored.bound_tx_hashes.len() != bundle.transactions.len()
                    || stored.total_bundle_txs != total_bundle_txs
                    || stored.sealed_bundle_digest.is_zero()
                    || stored.sealed_bundle_digest != sealed_bundle_digest
                    || stored.expected_sender != bundle.sender
                    || stored.dst_asset.chain != bundle.chain
                {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed(
                            "fee-bump replacement bundle disagrees with bound submission claim identity or payload",
                        ),
                    });
                }
                if stored.is_tx_hash_bound_at(tx_index, replacement_tx_hash) {
                    continue;
                }
                if stored.bound_tx_hashes.contains(&replacement_tx_hash)
                    || stored
                        .bound_replacement_tx_hashes
                        .iter()
                        .any(|alts| alts.contains(&replacement_tx_hash))
                {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed(
                            "fee-bump replacement tx hash collides with another tx_index on this claim",
                        ),
                    });
                }
                if stored.bound_replacement_tx_hashes.len() < stored.bound_tx_hashes.len() {
                    stored
                        .bound_replacement_tx_hashes
                        .resize_with(stored.bound_tx_hashes.len(), Vec::new);
                }
                let Some(slot) = stored.bound_replacement_tx_hashes.get_mut(idx) else {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed("tx_index out of bounds for bound claim slots"),
                    });
                };
                slot.push(replacement_tx_hash);
                staged.push((saga_id, serialize_json(&stored)));
            }
            for (saga_id, bytes) in &staged {
                claims.insert(&saga_id.0, bytes.as_slice()).map_err(|e| {
                    BridgeError::Storage(format!(
                        "submission_claims fee-bump bind insert failed: {e}"
                    ))
                })?;
            }
            !staged.is_empty()
        };
        if has_writes {
            self.commit_write(write_txn)?;
        }
        Ok(replacement_tx_hash)
    }

    /// Atomically binds unbound claims and/or cryptographically reauthenticates legacy pre-`R4-M1`
    /// already-bound claims across ALL required boundaries of a legacy broadcast backfill in **one
    /// single `redb` ACID write transaction** (`R5-M2`, `R5-M5`, `R6-M2`).
    ///
    /// Unbound claims require live unexpired `PostAsyncApproved` authorization (`now_unix_secs <
    /// approval_expires_at_unix_secs`); already-bound legacy claims permit post-expiry
    /// reauthentication strictly when the authenticated envelope hashes match persisted
    /// `bound_tx_hashes` byte-for-byte. If ANY boundary in `claims_to_bind` fails validation, the
    /// single write transaction aborts with ZERO partial mutations.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if envelope authentication fails, duplicate `saga_id`s are
    /// supplied, or ANY claim/saga in the batch fails live-binding or legacy-reauthentication
    /// invariants.
    pub fn bind_or_reauthenticate_legacy_claims_atomic(
        &self,
        claims_to_bind: &[&BoundarySubmissionClaim],
        bundle: &LoweredBundle,
        signed_raw_txs: &[Vec<u8>],
        now_unix_secs: u64,
    ) -> Result<(), BridgeError> {
        let Some(&first_claim) = claims_to_bind.first() else {
            return Ok(());
        };
        let auth = authenticate_bundle_signed_envelopes_once(
            first_claim.saga_id(),
            bundle,
            signed_raw_txs,
        )?;
        validate_unique_claim_batch_against_bundle(claims_to_bind, &auth)?;

        let write_txn = self.begin_immediate_write()?;
        let pending_writes = {
            let sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;

            let mut staged: Vec<(B256, Vec<u8>)> = Vec::with_capacity(claims_to_bind.len());
            for &claim in claims_to_bind {
                let saga_id = claim.saga_id();
                let saga = load_saga_from_table(&sagas, saga_id)?;
                let Some(mut stored) = load_optional_submission_claim(&claims, saga_id)? else {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed(
                            "no active submission claim found in store for legacy backfill",
                        ),
                    });
                };
                if stored.bound_tx_hashes.is_empty() {
                    validate_active_submission_claim(
                        &saga,
                        &receipt_res,
                        &stored,
                        claim.claim_id(),
                        claim.boundary_id(),
                        claim.reserved_for_execution_id(),
                        now_unix_secs,
                    )?;
                    validate_claim_record_matches_auth(&stored, &auth)?;
                    stored.bound_tx_hashes = Vec::from(auth.tx_hashes.as_slice());
                    stored.bound_nonces = Vec::from(auth.nonces.as_slice());
                    stored.envelopes_authenticated = true;
                    staged.push((saga_id, serialize_json(&stored)));
                } else {
                    let mut validated = validate_legacy_reauth_claim_record(
                        &saga,
                        &receipt_res,
                        &claims,
                        claim.claim_id(),
                    )?;
                    validate_claim_record_matches_auth(&validated, &auth)?;
                    if validated.bound_tx_hashes != auth.tx_hashes {
                        return Err(BridgeError::ApprovalInvalid {
                            saga_id,
                            detail: Cow::Borrowed(
                                "authenticated signed envelopes disagree with persisted legacy bound_tx_hashes",
                            ),
                        });
                    }
                    if !validated.envelopes_authenticated || validated.bound_nonces.is_empty() {
                        validated.envelopes_authenticated = true;
                        validated.bound_nonces = Vec::from(auth.nonces.as_slice());
                        staged.push((saga_id, serialize_json(&validated)));
                    }
                }
            }
            for (saga_id, bytes) in &staged {
                claims.insert(&saga_id.0, bytes.as_slice()).map_err(|e| {
                    BridgeError::Storage(format!(
                        "submission_claims legacy bind insert failed: {e}"
                    ))
                })?;
            }
            !staged.is_empty()
        };
        if pending_writes {
            self.commit_write(write_txn)?;
        }
        Ok(())
    }

    /// Cryptographically reauthenticates a legacy pre-`R4-M1` (`fb7f43a`) bound
    /// `submission_claims` row whose `bound_tx_hashes` were persisted without wire-envelope
    /// verification (`envelopes_authenticated == false`) (`R5-M2`).
    ///
    /// Runs full `LoweredBundle` sealed-invariant + `transactions_digest()` + EIP-2718
    /// `Signed<TxEip1559>` + `k256` ECDSA recovery + 1:1 field parity across all
    /// `0..total_bundle_txs` envelopes and requires the computed hashes to match the persisted
    /// `bound_tx_hashes` byte-for-byte before setting `envelopes_authenticated = true`.
    /// Permitted even after `approval_expires_at_unix_secs` for already-bound legacy transactions
    /// so confirmed on-chain txs can complete settlement cleanly after reauthentication!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the saga needs source reverification, is not unsettled
    /// `PostAsyncApproved`, the claim is absent/unbound/mismatched, or ANY signed envelope fails
    /// cryptographic authentication or disagrees with persisted `bound_tx_hashes`.
    pub fn reauthenticate_legacy_claim_envelopes(
        &self,
        saga_id: B256,
        claim_id: B256,
        bundle: &LoweredBundle,
        signed_raw_txs: &[Vec<u8>],
    ) -> Result<(), BridgeError> {
        let write_txn = self.begin_immediate_write()?;
        let should_commit = {
            let sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;

            let saga = load_saga_from_table(&sagas, saga_id)?;
            let mut stored =
                validate_legacy_reauth_claim_record(&saga, &receipt_res, &claims, claim_id)?;
            let authenticated_hashes =
                authenticate_signed_bundle_envelopes_for_record(&stored, bundle, signed_raw_txs)?;
            if authenticated_hashes != stored.bound_tx_hashes {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id,
                    detail: Cow::Borrowed(
                        "authenticated signed envelopes disagree with persisted legacy bound_tx_hashes",
                    ),
                });
            }
            if stored.envelopes_authenticated {
                false
            } else {
                stored.envelopes_authenticated = true;
                let bytes = serialize_json(&stored);
                claims.insert(&saga_id.0, bytes.as_slice()).map_err(|e| {
                    BridgeError::Storage(format!(
                        "submission_claims reauthentication insert failed: {e}"
                    ))
                })?;
                true
            }
        };
        if should_commit {
            self.commit_write(write_txn)?;
        }
        Ok(())
    }

    /// Reads `bridge_sagas`, `receipt_res`, AND `submission_claims` inside a single `redb` read
    /// transaction to prove that `claim_id` is STILL active, unexpired, owned by `saga_id` in
    /// [`SagaState::PostAsyncApproved`], and backed by exclusive `receipt_res` ownership (`R3-B1`,
    /// `R3-B2`).
    ///
    /// Returns a read-only [`ActiveSubmissionClaimRecord`] snapshot (NEVER minting a second
    /// releasable linear [`BoundarySubmissionClaim`] handle!).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the claim is absent/revoked/expired/mismatched or if the saga
    /// transitioned out of `PostAsyncApproved` (e.g., `RecoverableCustodyHold` or `Settled`).
    pub fn verify_active_submission_claim(
        &self,
        claim_id: B256,
        saga_id: B256,
        expected_boundary: BoundaryId,
        expected_exec_id: ExecutionId,
        now_unix_secs: u64,
    ) -> Result<ActiveSubmissionClaimRecord, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let sagas = read_txn
            .open_table(BRIDGE_SAGAS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
        let receipt_res = read_txn
            .open_table(RECEIPT_RES_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
        let claims = read_txn
            .open_table(SUBMISSION_CLAIMS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;

        verify_active_submission_claim_in_tables(
            &sagas,
            &receipt_res,
            &claims,
            claim_id,
            saga_id,
            expected_boundary,
            expected_exec_id,
            now_unix_secs,
        )
    }

    /// Live-verifies multiple active submission claims inside ONE shared `redb` read snapshot
    /// (`#36`), avoiding repeated `begin_read` and table-open overhead for multi-boundary Wave 1+
    /// bundles while guaranteeing atomic MVCC snapshot consistency across all boundaries.
    ///
    /// Returns verified [`ActiveSubmissionClaimRecord`] snapshots in the exact input order of
    /// `queries`.
    ///
    /// # Errors
    ///
    /// Returns [`BatchClaimVerificationError`] naming the first failing [`BoundaryId`] and its
    /// underlying [`BridgeError`].
    pub fn verify_active_submission_claims_batch(
        &self,
        queries: &[SubmissionClaimVerificationQuery],
        expected_exec_id: ExecutionId,
        now_unix_secs: u64,
    ) -> Result<Vec<ActiveSubmissionClaimRecord>, BatchClaimVerificationError> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let first_boundary = queries
            .first()
            .map_or(BoundaryId(0), |q| q.expected_boundary);
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BatchClaimVerificationError {
                boundary_id: first_boundary,
                error: Box::new(BridgeError::Storage(format!("begin_read failed: {e}"))),
            })?;
        let sagas =
            read_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BatchClaimVerificationError {
                    boundary_id: first_boundary,
                    error: Box::new(BridgeError::Storage(format!(
                        "open bridge_sagas failed: {e}"
                    ))),
                })?;
        let receipt_res =
            read_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BatchClaimVerificationError {
                    boundary_id: first_boundary,
                    error: Box::new(BridgeError::Storage(format!(
                        "open receipt_res failed: {e}"
                    ))),
                })?;
        let claims = read_txn.open_table(SUBMISSION_CLAIMS_TABLE).map_err(|e| {
            BatchClaimVerificationError {
                boundary_id: first_boundary,
                error: Box::new(BridgeError::Storage(format!(
                    "open submission_claims failed: {e}"
                ))),
            }
        })?;

        let mut verified = Vec::with_capacity(queries.len());
        for q in queries {
            let claim = verify_active_submission_claim_in_tables(
                &sagas,
                &receipt_res,
                &claims,
                q.claim_id,
                q.saga_id,
                q.expected_boundary,
                expected_exec_id,
                now_unix_secs,
            )
            .map_err(|err| BatchClaimVerificationError {
                boundary_id: q.expected_boundary,
                error: Box::new(err),
            })?;
            verified.push(claim);
        }
        Ok(verified)
    }

    /// Consumes the owned linear [`BoundarySubmissionClaim`] handle and releases it ONLY IF no
    /// signed destination transaction hashes have been bound for broadcast yet (`R3-B2`).
    ///
    /// Prevents any parallel retry or unrelated caller from releasing an in-flight submission's
    /// claim: once [`Self::bind_submission_claim_envelopes`] has succeeded, release is REFUSED
    /// fail-closed!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if `bound_tx_hashes` is already non-empty,
    /// or [`BridgeError::Storage`] on `redb` write failure.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "linear ownership: release consumes the exclusive BoundarySubmissionClaim handle by value"
    )]
    pub fn release_submission_claim(
        &self,
        claim: BoundarySubmissionClaim,
    ) -> Result<(), BridgeError> {
        let saga_id = claim.saga_id();
        let claim_id = claim.claim_id();
        let write_txn = self.begin_immediate_write()?;
        {
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
            if let Some(existing) = load_optional_submission_claim(&claims, saga_id)?
                && existing.claim_id == claim_id
            {
                if !existing.bound_tx_hashes.is_empty() {
                    return Err(BridgeError::IllegalSagaTransition {
                        saga_id,
                        from: SagaState::PostAsyncApproved,
                        attempted: "release_submission_claim",
                        detail: Cow::Borrowed(
                            "cannot release submission claim after signed transaction hashes have been bound for broadcast",
                        ),
                    });
                }
                let _ = claims.remove(&saga_id.0).map_err(|e| {
                    BridgeError::Storage(format!("submission_claims remove failed: {e}"))
                })?;
                let claims_len = claims.len().map_err(|e| {
                    BridgeError::Storage(format!("submission_claims len failed: {e}"))
                })?;
                let mut meta = write_txn
                    .open_table(SAGA_META_TABLE)
                    .map_err(|e| BridgeError::Storage(format!("open saga_meta failed: {e}")))?;
                let _ = meta
                    .insert(META_INDEXED_CLAIM_COUNT_KEY, claims_len)
                    .map_err(|e| {
                        BridgeError::Storage(format!("saga_meta claim_count insert failed: {e}"))
                    })?;
            }
        }
        self.commit_write(write_txn)
    }

    /// Loads the currently persisted [`ActiveSubmissionClaimRecord`] for `saga_id`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Storage`] on read or deserialization failure.
    pub fn load_active_submission_claim(
        &self,
        saga_id: B256,
    ) -> Result<Option<ActiveSubmissionClaimRecord>, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let claims = read_txn
            .open_table(SUBMISSION_CLAIMS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
        let Some(guard) = claims
            .get(&saga_id.0)
            .map_err(|e| BridgeError::Storage(format!("submission_claims get failed: {e}")))?
        else {
            return Ok(None);
        };
        let rec = fast_json::decode_submission_claim(guard.value())
            .map_err(|e| BridgeError::Storage(format!("corrupt submission_claims record: {e}")))?;
        Ok(Some(rec))
    }

    /// Transitions `CreditReserved` or `PostAsyncApproved` -> [`SagaState::RecoverableCustodyHold`]
    /// when operator withholds approval or approval expires (`CrossChainSaga.tla`
    /// `EnterRecoverableCustodyHold`).
    ///
    /// Serialized atomically against `submission_claims` (`R2-B2`): while an unexpired
    /// [`BoundarySubmissionClaim`] is actively in flight (`now_unix_secs <
    /// claim.approval_expires_at_unix_secs`), custody hold is REJECTED fail-closed so an async hold
    /// can NEVER race between claim acquisition and `eth_sendRawTransaction`! Once expired, the
    /// expired claim is cleared and funds remain safely resumable in `RecoverableCustodyHold`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::IllegalSagaTransition`] if not in `CreditReserved` /
    /// `PostAsyncApproved`, or if an unexpired submission claim is actively in flight.
    pub fn enter_recoverable_custody_hold(
        &self,
        saga_id: B256,
        reason: impl Into<String>,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        let note = reason.into();
        let write_txn = self.begin_immediate_write()?;
        let updated = {
            let mut sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
            let mut indexes = open_write_secondary_indexes(&write_txn)?;

            let mut rec = load_saga_from_table(&sagas, saga_id)?;
            let prev = (rec.boundary_id, rec.state);
            if !matches!(
                rec.state,
                SagaState::CreditReserved | SagaState::PostAsyncApproved
            ) {
                return Err(BridgeError::IllegalSagaTransition {
                    saga_id,
                    from: rec.state,
                    attempted: "enter_recoverable_custody_hold",
                    detail: Cow::Borrowed(
                        "RecoverableCustodyHold requires CreditReserved or PostAsyncApproved",
                    ),
                });
            }
            ensure_no_unexpired_submission_claim(
                &mut claims,
                &mut indexes.meta,
                saga_id,
                rec.state,
                "enter_recoverable_custody_hold",
                now_unix_secs,
            )?;

            rec.state = SagaState::RecoverableCustodyHold;
            rec.status_note = Some(note);
            rec.updated_at_unix_secs = now_unix_secs;
            let bytes = serialize_json(&rec);
            put_saga_and_sync_indexes(
                &mut sagas,
                &mut indexes,
                Some(prev),
                &rec,
                bytes.as_slice(),
            )?;
            rec
        };
        self.commit_write(write_txn)?;
        Ok(updated)
    }

    /// Store-authoritative canonical receipt probe for every bound destination transaction slot of
    /// `saga_id` (`R3-M1`).
    ///
    /// Reads `(dst_chain, arrival_blk, expected_sender, bound_tx_hashes,
    /// bound_replacement_tx_hashes)` strictly from `bridge_sagas` + `submission_claims` (**ZERO
    /// caller-supplied tx hashes, senders, counts, or spend amounts!**) and fetches all canonical
    /// receipts once via [`ErpcClient::get_receipts_canonical_batch`] (2 batched RTTs total).
    ///
    /// Callers can inspect the returned [`PostAsyncReceiptProbe`] to confirm their local
    /// execution journal and then pass it back to [`Self::commit_probed_post_async_settled`]
    /// without issuing duplicate RPC receipt fetches!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the saga/claim fails precheck or live RPC receipt fetching fails.
    pub async fn probe_post_async_settlement_receipts(
        &self,
        saga_id: B256,
        claim_id: B256,
        erpc: &ErpcClient,
    ) -> Result<PostAsyncReceiptProbe, BridgeError> {
        let pre = self.precheck_settlement_state(saga_id, claim_id)?;
        let mut all_hashes: Vec<B256> = Vec::with_capacity(pre.bound_tx_hashes.len());
        for (idx, &primary_hash) in pre.bound_tx_hashes.iter().enumerate() {
            all_hashes.push(primary_hash);
            if let Some(replacements) = pre.bound_replacement_tx_hashes.get(idx) {
                all_hashes.extend(replacements.iter().copied());
            }
        }
        let receipts = erpc
            .get_receipts_canonical_batch(pre.dst_chain, &all_hashes)
            .await
            .map_err(|error| match error {
                RpcError::InvalidReceipt { .. } => BridgeError::Storage(error.to_string()),
                _ => error.into(),
            })?;
        Ok(PostAsyncReceiptProbe {
            saga_id,
            claim_id,
            pre,
            receipts,
        })
    }

    /// Validates EVERY bound destination transaction slot inside a store-minted
    /// [`PostAsyncReceiptProbe`] (`status == 1`, `receipt.from == expected_sender`,
    /// `block_number >= saga.dst_block_number`) and atomically commits
    /// `PostAsyncApproved` -> [`SagaState::Settled`] while clearing the submission claim (`R3-M1`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if ANY persisted slot lacks a succeeded canonical receipt, has a
    /// wrong sender, precedes arrival height, or if store state changed concurrently.
    pub fn commit_probed_post_async_settled(
        &self,
        probe: PostAsyncReceiptProbe,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        let PostAsyncReceiptProbe {
            saga_id,
            claim_id,
            pre,
            receipts,
        } = probe;

        let (last_tx_hash, last_blk_hash, max_blk_num) =
            verify_probed_settlement_slots(saga_id, &pre, &receipts)?;

        // Phase 3: atomically commit `Settled` using store-derived `appr.spend_amt` and delete claim!
        let write_txn = self.begin_immediate_write()?;
        let updated = {
            let mut sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
            let mut indexes = open_write_secondary_indexes(&write_txn)?;

            let mut saga = load_saga_from_table(&sagas, saga_id)?;
            let prev = (saga.boundary_id, saga.state);
            let (settled_spend, verified_claim) = validate_settlement_commit_ready(
                &saga,
                &receipt_res,
                &claims,
                claim_id,
                max_blk_num,
            )?;
            if verified_claim.bound_tx_hashes != pre.bound_tx_hashes
                || verified_claim.bound_replacement_tx_hashes != pre.bound_replacement_tx_hashes
                || verified_claim.expected_sender != pre.expected_sender
            {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id,
                    detail: Cow::Borrowed(
                        "submission claim changed concurrently during settlement receipt verification",
                    ),
                });
            }

            saga.post_async_spent = settled_spend;
            saga.post_async_tx_hash = Some(last_tx_hash);
            saga.post_async_block_hash = Some(last_blk_hash);
            saga.post_async_block_number = Some(max_blk_num);
            saga.state = SagaState::Settled;
            saga.updated_at_unix_secs = now_unix_secs;

            let saga_bytes = serialize_json(&saga);
            put_saga_and_sync_indexes(
                &mut sagas,
                &mut indexes,
                Some(prev),
                &saga,
                saga_bytes.as_slice(),
            )?;
            let _ = claims.remove(&saga_id.0).map_err(|e| {
                BridgeError::Storage(format!("submission_claims remove failed: {e}"))
            })?;
            let claims_len = claims
                .len()
                .map_err(|e| BridgeError::Storage(format!("submission_claims len failed: {e}")))?;
            let _ = indexes
                .meta
                .insert(META_INDEXED_CLAIM_COUNT_KEY, claims_len)
                .map_err(|e| {
                    BridgeError::Storage(format!("saga_meta claim_count insert failed: {e}"))
                })?;
            saga
        };

        self.commit_write(write_txn)?;
        Ok(updated)
    }

    /// Verifies EVERY persisted destination transaction hash (`0..total_bundle_txs`) stored inside
    /// `submission_claims[saga_id]` directly against live canonical RPC receipts (`status == 1`,
    /// `receipt.from == expected_sender`, `block_number >= saga.dst_block_number`, and
    /// `erpc.verify_header_canonical`), derives the settled spend strictly from the store's active
    /// `PostAsyncApprovalRecord` + `ActiveSubmissionClaimRecord` (**ZERO caller-supplied envelope
    /// count, tx hashes, senders, or spend amounts!**), and atomically transitions
    /// `PostAsyncApproved` -> [`SagaState::Settled`] while clearing the submission claim (`R3-M1`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the claim is missing/unbound/mismatched, ANY persisted tx hash is
    /// missing/pending/reverted/reorged/wrong-sender, precedes the bridge arrival height, or fails
    /// store invariants.
    pub async fn verify_and_commit_post_async_settled(
        &self,
        saga_id: B256,
        claim_id: B256,
        erpc: &ErpcClient,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        let probe = self
            .probe_post_async_settlement_receipts(saga_id, claim_id, erpc)
            .await?;
        self.commit_probed_post_async_settled(probe, now_unix_secs)
    }

    /// Deterministically recovers a stuck `PostAsyncApproved` saga whose bound destination
    /// transaction(s) canonically reverted onchain (`status == 0`) or were permanently
    /// nonce-superseded (`finalized_nonce > max(bound_nonces)` with zero canonical receipts for
    /// any bound hash), eliminating permanent saga deadlocks without EVER releasing credit while
    /// a bound transaction is still pending or succeeded!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the claim is missing/unauthenticated, ANY bound tx succeeded
    /// canonically, no canonical revert or finalized nonce-supersession is proven onchain, or
    /// concurrent store state changed.
    pub async fn reconcile_failed_bound_claim_to_hold(
        &self,
        saga_id: B256,
        claim_id: B256,
        erpc: &ErpcClient,
        note: String,
        now_unix_secs: u64,
    ) -> Result<SagaRecord, BridgeError> {
        let pre = self.precheck_settlement_state(saga_id, claim_id)?;
        verify_bound_claim_failed_or_superseded(saga_id, &pre, erpc).await?;

        let write_txn = self.begin_immediate_write()?;
        let updated = {
            let mut sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let receipt_res = write_txn
                .open_table(RECEIPT_RES_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
            let mut claims = write_txn
                .open_table(SUBMISSION_CLAIMS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
            let mut indexes = open_write_secondary_indexes(&write_txn)?;

            let mut saga = load_saga_from_table(&sagas, saga_id)?;
            let prev = (saga.boundary_id, saga.state);
            let (_, verified_claim) = validate_settlement_commit_ready(
                &saga,
                &receipt_res,
                &claims,
                claim_id,
                pre.arrival_blk,
            )?;
            if verified_claim.bound_tx_hashes != pre.bound_tx_hashes
                || verified_claim.bound_replacement_tx_hashes != pre.bound_replacement_tx_hashes
                || verified_claim.expected_sender != pre.expected_sender
            {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id,
                    detail: Cow::Borrowed(
                        "submission claim changed concurrently during failed-claim recovery",
                    ),
                });
            }

            saga.state = SagaState::RecoverableCustodyHold;
            saga.status_note = Some(note);
            saga.updated_at_unix_secs = now_unix_secs;
            let saga_bytes = serialize_json(&saga);
            put_saga_and_sync_indexes(
                &mut sagas,
                &mut indexes,
                Some(prev),
                &saga,
                saga_bytes.as_slice(),
            )?;
            let _ = claims.remove(&saga_id.0).map_err(|e| {
                BridgeError::Storage(format!("submission_claims remove failed: {e}"))
            })?;
            let claims_len = claims
                .len()
                .map_err(|e| BridgeError::Storage(format!("submission_claims len failed: {e}")))?;
            let _ = indexes
                .meta
                .insert(META_INDEXED_CLAIM_COUNT_KEY, claims_len)
                .map_err(|e| {
                    BridgeError::Storage(format!("saga_meta claim_count insert failed: {e}"))
                })?;
            saga
        };
        self.commit_write(write_txn)?;
        Ok(updated)
    }

    fn precheck_settlement_state(
        &self,
        saga_id: B256,
        claim_id: B256,
    ) -> Result<SettlementPrecheck, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let sagas = read_txn
            .open_table(BRIDGE_SAGAS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
        let receipt_res = read_txn
            .open_table(RECEIPT_RES_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
        let claims = read_txn
            .open_table(SUBMISSION_CLAIMS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;

        let Some(guard) = sagas
            .get(&saga_id.0)
            .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
        else {
            return Err(BridgeError::SagaNotFound(saga_id));
        };
        let saga = fast_json::decode_saga_record(guard.value())
            .map_err(|e| BridgeError::Storage(format!("corrupt saga record: {e}")))?;
        let arrival_blk = saga.dst_block_number.unwrap_or(0);
        let (_, claim) =
            validate_settlement_commit_ready(&saga, &receipt_res, &claims, claim_id, arrival_blk)?;
        Ok(SettlementPrecheck {
            dst_chain: saga.dst_chain,
            arrival_blk,
            expected_sender: claim.expected_sender,
            bound_tx_hashes: claim.bound_tx_hashes,
            bound_replacement_tx_hashes: claim.bound_replacement_tx_hashes,
            bound_nonces: claim.bound_nonces,
        })
    }

    /// Loads a single saga record by `saga_id`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Storage`] on read or deserialization failure.
    pub fn load_saga(&self, saga_id: B256) -> Result<Option<SagaRecord>, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(BRIDGE_SAGAS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
        let Some(guard) = table
            .get(&saga_id.0)
            .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
        else {
            return Ok(None);
        };
        let rec = fast_json::decode_saga_record(guard.value())
            .map_err(|e| BridgeError::Storage(format!("corrupt saga record: {e}")))?;
        Ok(Some(rec))
    }

    /// Loads a global cross-saga reservation row from `receipt_res`.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Storage`] on read or deserialization failure.
    pub fn load_receipt_reservation(
        &self,
        receipt_key: B256,
    ) -> Result<Option<ReceiptReservationRecord>, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let table = read_txn
            .open_table(RECEIPT_RES_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
        let Some(guard) = table
            .get(&receipt_key.0)
            .map_err(|e| BridgeError::Storage(format!("receipt_res get failed: {e}")))?
        else {
            return Ok(None);
        };
        let rec = fast_json::decode_receipt_reservation(guard.value())
            .map_err(|e| BridgeError::Storage(format!("corrupt receipt_res record: {e}")))?;
        Ok(Some(rec))
    }

    /// Lists all non-terminal sagas requiring ongoing monitoring or crash-recovery reconciliation
    /// via `ACTIVE_SAGAS_INDEX` (`O(log N + A)` without reading historical terminal rows, `#36`).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Storage`] on iteration or deserialization failure.
    pub fn list_active_sagas(&self) -> Result<Vec<SagaRecord>, BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let sagas = read_txn
            .open_table(BRIDGE_SAGAS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
        let active_index = read_txn
            .open_table(ACTIVE_SAGAS_INDEX)
            .map_err(|e| BridgeError::Storage(format!("open active_sagas_index failed: {e}")))?;

        let active_len = active_index
            .len()
            .map_err(|e| BridgeError::Storage(format!("active_sagas_index len failed: {e}")))?;
        let mut out = Vec::with_capacity(usize::try_from(active_len).unwrap_or(0));
        if active_len == 0 {
            return Ok(out);
        }
        for row in active_index
            .iter()
            .map_err(|e| BridgeError::Storage(format!("active_sagas_index iter failed: {e}")))?
        {
            let (k, _v) = row
                .map_err(|e| BridgeError::Storage(format!("active_sagas_index row error: {e}")))?;
            let saga_id = B256::from(*k.value());
            let Some(guard) = sagas
                .get(&saga_id.0)
                .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
            else {
                return Err(BridgeError::Storage(format!(
                    "active_sagas_index references missing saga {saga_id}"
                )));
            };
            let rec = fast_json::decode_saga_record(guard.value())
                .map_err(|e| BridgeError::Storage(format!("corrupt saga record: {e}")))?;
            if !rec.state.is_terminal_or_custody_safe() {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// Audits EVERY `CrossChainSaga.tla` safety invariant (`AtMostOnceReservation`,
    /// `NoUnreservedSpend`, `JournalBeforeBroadcast`, `RefundAndReservationExclusive`,
    /// `SequentialModeIsolation`, CCTP v2 honesty) AND secondary index 1:1 parity across all
    /// persisted `bridge_sagas`, `receipt_res`, `submission_claims`, `saga_by_boundary`, and
    /// `active_sagas_index` rows!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Storage`] describing the exact violated invariant if any corruption
    /// or violation is detected.
    pub fn verify_store_invariants(&self) -> Result<(), BridgeError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| BridgeError::Storage(format!("begin_read failed: {e}")))?;
        let sagas_tbl = read_txn
            .open_table(BRIDGE_SAGAS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
        let res_tbl = read_txn
            .open_table(RECEIPT_RES_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
        let claims_tbl = read_txn
            .open_table(SUBMISSION_CLAIMS_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
        let by_boundary_tbl = read_txn
            .open_table(SAGA_BY_BOUNDARY_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open saga_by_boundary failed: {e}")))?;
        let active_tbl = read_txn
            .open_table(ACTIVE_SAGAS_INDEX)
            .map_err(|e| BridgeError::Storage(format!("open active_sagas_index failed: {e}")))?;
        let live_fp_tbl = read_txn
            .open_table(LIVE_SAGAS_FP_INDEX)
            .map_err(|e| BridgeError::Storage(format!("open live_sagas_fp_index failed: {e}")))?;
        let meta_tbl = read_txn
            .open_table(SAGA_META_TABLE)
            .map_err(|e| BridgeError::Storage(format!("open saga_meta failed: {e}")))?;

        let mut sagas = Vec::new();
        let mut expected_live_fps: BTreeMap<B256, u64> = BTreeMap::new();
        let mut computed_fp_lo = 0u64;
        let mut computed_fp_hi = 0u64;
        for row in sagas_tbl
            .iter()
            .map_err(|e| BridgeError::Storage(format!("bridge_sagas iter failed: {e}")))?
        {
            let (k, v) =
                row.map_err(|e| BridgeError::Storage(format!("bridge_sagas row error: {e}")))?;
            let (row_lo, row_hi) = saga_row_fingerprint(k.value(), v.value());
            computed_fp_lo ^= row_lo;
            computed_fp_hi ^= row_hi;
            let rec = fast_json::decode_saga_record(v.value())
                .map_err(|e| BridgeError::Storage(format!("corrupt saga: {e}")))?;
            if !rec.state.is_strictly_terminal() {
                let _ = expected_live_fps.insert(rec.saga_id, row_lo);
            }
            sagas.push((rec.saga_id, SagaAudit::from(&rec)));
        }

        order_audit_rows(&mut sagas);
        let mut receipts = Vec::new();
        for row in res_tbl
            .iter()
            .map_err(|e| BridgeError::Storage(format!("receipt_res iter failed: {e}")))?
        {
            let (_k, v) =
                row.map_err(|e| BridgeError::Storage(format!("receipt_res row error: {e}")))?;
            let rec = fast_json::decode_receipt_reservation(v.value())
                .map_err(|e| BridgeError::Storage(format!("corrupt receipt_res: {e}")))?;
            audit_receipt_row(&rec, &sagas)?;
            receipts.push((
                rec.receipt_key,
                ReceiptAudit {
                    owner_saga_id: rec.owner_saga_id,
                    claimed: false,
                },
            ));
        }
        order_audit_rows(&mut receipts);

        let mut claims_count = 0u64;
        for row in claims_tbl
            .iter()
            .map_err(|e| BridgeError::Storage(format!("submission_claims iter failed: {e}")))?
        {
            let (_k, v) =
                row.map_err(|e| BridgeError::Storage(format!("submission_claims row error: {e}")))?;
            let claim = fast_json::decode_submission_claim(v.value())
                .map_err(|e| BridgeError::Storage(format!("corrupt submission_claims: {e}")))?;
            audit_submission_claim_row(&claim, &sagas)?;
            claims_count = claims_count.saturating_add(1);
        }

        for (id, saga) in &sagas {
            audit_saga_row(*id, saga, &mut receipts)?;
        }

        audit_secondary_indexes(
            &sagas,
            &expected_live_fps,
            &by_boundary_tbl,
            &active_tbl,
            &live_fp_tbl,
        )?;
        audit_saga_meta(
            &meta_tbl,
            u64::try_from(receipts.len()).ok(),
            claims_count,
            computed_fp_lo,
            computed_fp_hi,
        )
    }

    fn mutate_saga<F>(&self, saga_id: B256, f: F) -> Result<SagaRecord, BridgeError>
    where
        F: FnOnce(&mut SagaRecord) -> Result<(), BridgeError>,
    {
        let write_txn = self.begin_immediate_write()?;
        let updated = {
            let mut sagas = write_txn
                .open_table(BRIDGE_SAGAS_TABLE)
                .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
            let mut indexes = open_write_secondary_indexes(&write_txn)?;
            let mut rec = load_saga_from_table(&sagas, saga_id)?;
            let prev = (rec.boundary_id, rec.state);
            f(&mut rec)?;
            let bytes = serialize_json(&rec);
            put_saga_and_sync_indexes(
                &mut sagas,
                &mut indexes,
                Some(prev),
                &rec,
                bytes.as_slice(),
            )?;
            rec
        };
        self.commit_write(write_txn)?;
        Ok(updated)
    }

    fn begin_immediate_write(&self) -> Result<redb::WriteTransaction, BridgeError> {
        let mut txn = self
            .db
            .begin_write()
            .map_err(|e| BridgeError::Storage(format!("begin_write failed: {e}")))?;
        txn.set_durability(Durability::Immediate)
            .map_err(|e| BridgeError::Storage(format!("set_durability failed: {e}")))?;
        Ok(txn)
    }

    fn commit_write(&self, txn: redb::WriteTransaction) -> Result<(), BridgeError> {
        let res = txn
            .commit()
            .map_err(|e| BridgeError::Storage(format!("redb commit failed: {e}")));
        let _ = self.write_epoch.fetch_add(1, Ordering::AcqRel);
        res
    }
}

fn validate_create_saga_request(req: &CreateSagaRequest) -> Result<(), BridgeError> {
    if req.saga_id.is_zero() || req.amount_in.is_zero() || req.min_amount_out.is_zero() {
        return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
            "saga_id, amount_in, and min_amount_out must be non-zero",
        )));
    }
    if req.src_chain == req.dst_chain {
        return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
            "saga src_chain and dst_chain must differ",
        )));
    }
    if req.expected_dst_asset.chain != req.dst_chain
        || req.expected_src_emitter.is_zero()
        || req.expected_dst_emitter.is_zero()
        || req.recipient.is_zero()
    {
        return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
            "expected_dst_asset.chain must match dst_chain and expected_src_emitter, expected_dst_emitter, recipient must be non-zero",
        )));
    }
    if let Some(corr) = req.expected_source_bridge_id
        && (corr.is_zero() || corr.protocol() != req.protocol)
    {
        return Err(BridgeError::InvalidQuoteRequest(Cow::Borrowed(
            "expected_source_bridge_id must be non-zero and match saga protocol",
        )));
    }
    Ok(())
}

type SagaBoundaryWriteTable<'txn> = redb::Table<'txn, (u32, [u8; 32]), u8>;
type ActiveSagasWriteTable<'txn> = redb::Table<'txn, &'static [u8; 32], ()>;
type LiveSagasFpWriteTable<'txn> = redb::Table<'txn, &'static [u8; 32], u64>;
type SagaMetaWriteTable<'txn> = redb::Table<'txn, &'static str, u64>;

struct SagaIndexWriteTables<'txn> {
    by_boundary: SagaBoundaryWriteTable<'txn>,
    active_index: ActiveSagasWriteTable<'txn>,
    live_fp_index: LiveSagasFpWriteTable<'txn>,
    meta: SagaMetaWriteTable<'txn>,
}

fn open_write_secondary_indexes(
    write_txn: &redb::WriteTransaction,
) -> Result<SagaIndexWriteTables<'_>, BridgeError> {
    let by_boundary = write_txn
        .open_table(SAGA_BY_BOUNDARY_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open saga_by_boundary failed: {e}")))?;
    let active_index = write_txn
        .open_table(ACTIVE_SAGAS_INDEX)
        .map_err(|e| BridgeError::Storage(format!("open active_sagas_index failed: {e}")))?;
    let live_fp_index = write_txn
        .open_table(LIVE_SAGAS_FP_INDEX)
        .map_err(|e| BridgeError::Storage(format!("open live_sagas_fp_index failed: {e}")))?;
    let meta = write_txn
        .open_table(SAGA_META_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open saga_meta failed: {e}")))?;
    Ok(SagaIndexWriteTables {
        by_boundary,
        active_index,
        live_fp_index,
        meta,
    })
}

/// Computes a 128-bit domain-separated Keccak-256 fingerprint for a single primary `bridge_sagas`
/// row `(saga_id, raw_bytes)`. Combined across rows via XOR, this gives an O(1)-updatable,
/// order-independent table content digest detecting ANY pre-index writer mutation (even when row
/// count is unchanged).
fn saga_row_fingerprint(saga_id: &[u8; 32], row_bytes: &[u8]) -> (u64, u64) {
    let mut hasher = Keccak256::new();
    hasher.update(b"hpm.bridge.saga.index.fp.v1:");
    hasher.update(saga_id);
    hasher.update(row_bytes);
    let digest = hasher.finalize();
    let bytes = digest.as_slice();
    let lo = bytes
        .get(0..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_le_bytes);
    let hi = bytes
        .get(8..16)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_le_bytes);
    (lo, hi)
}

fn put_saga_and_sync_indexes(
    sagas: &mut redb::Table<'_, &[u8; 32], &[u8]>,
    indexes: &mut SagaIndexWriteTables<'_>,
    prev_boundary_and_state: Option<(BoundaryId, SagaState)>,
    rec: &SagaRecord,
    bytes: &[u8],
) -> Result<(), BridgeError> {
    let prev_raw = sagas
        .insert(&rec.saga_id.0, bytes)
        .map_err(|e| BridgeError::Storage(format!("bridge_sagas insert failed: {e}")))?;
    let (new_lo, new_hi) = saga_row_fingerprint(&rec.saga_id.0, bytes);
    sync_saga_indexes(
        &mut indexes.by_boundary,
        &mut indexes.active_index,
        &mut indexes.live_fp_index,
        prev_boundary_and_state,
        rec,
        new_lo,
    )?;
    let mut fp_lo = indexes
        .meta
        .get(META_INDEX_FP_LO_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_lo read failed: {e}")))?
        .map_or(0, |v| v.value());
    let mut fp_hi = indexes
        .meta
        .get(META_INDEX_FP_HI_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_hi read failed: {e}")))?
        .map_or(0, |v| v.value());
    if let Some(old_guard) = prev_raw {
        let (old_lo, old_hi) = saga_row_fingerprint(&rec.saga_id.0, old_guard.value());
        fp_lo ^= old_lo;
        fp_hi ^= old_hi;
    }
    fp_lo ^= new_lo;
    fp_hi ^= new_hi;
    let _ = indexes
        .meta
        .insert(META_INDEX_FP_LO_KEY, fp_lo)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_lo insert failed: {e}")))?;
    let _ = indexes
        .meta
        .insert(META_INDEX_FP_HI_KEY, fp_hi)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_hi insert failed: {e}")))?;
    Ok(())
}

fn open_optional_read_table<K, V>(
    read_txn: &redb::ReadTransaction,
    def: TableDefinition<'_, K, V>,
) -> Result<Option<redb::ReadOnlyTable<K, V>>, BridgeError>
where
    K: redb::Key + 'static,
    V: redb::Value + 'static,
{
    match read_txn.open_table(def) {
        Ok(table) => Ok(Some(table)),
        Err(TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(BridgeError::Storage(format!("open table failed: {e}"))),
    }
}

fn check_needs_index_init_or_backfill(
    read_txn: &redb::ReadTransaction,
) -> Result<bool, BridgeError> {
    let Some(sagas) = open_optional_read_table(read_txn, BRIDGE_SAGAS_TABLE)? else {
        return Ok(true);
    };
    let Some(receipt_res) = open_optional_read_table(read_txn, RECEIPT_RES_TABLE)? else {
        return Ok(true);
    };
    let Some(claims) = open_optional_read_table(read_txn, SUBMISSION_CLAIMS_TABLE)? else {
        return Ok(true);
    };
    let Some(by_boundary) = open_optional_read_table(read_txn, SAGA_BY_BOUNDARY_TABLE)? else {
        return Ok(true);
    };
    let Some(active_index) = open_optional_read_table(read_txn, ACTIVE_SAGAS_INDEX)? else {
        return Ok(true);
    };
    let Some(live_fp_index) = open_optional_read_table(read_txn, LIVE_SAGAS_FP_INDEX)? else {
        return Ok(true);
    };
    let Some(meta) = open_optional_read_table(read_txn, SAGA_META_TABLE)? else {
        return Ok(true);
    };
    let version_ok = meta
        .get(META_INDEX_VERSION_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta version read failed: {e}")))?
        .is_some_and(|v| v.value() == CURRENT_INDEX_SCHEMA_VERSION);
    if !version_ok {
        return Ok(true);
    }
    let saga_len = sagas
        .len()
        .map_err(|e| BridgeError::Storage(format!("bridge_sagas len failed: {e}")))?;
    let count_ok = meta
        .get(META_INDEXED_SAGA_COUNT_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta count read failed: {e}")))?
        .is_some_and(|v| v.value() == saga_len);
    if !count_ok {
        return Ok(true);
    }
    let receipt_len = receipt_res
        .len()
        .map_err(|e| BridgeError::Storage(format!("receipt_res len failed: {e}")))?;
    let receipt_count_ok = meta
        .get(META_INDEXED_RECEIPT_COUNT_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta receipt_count read failed: {e}")))?
        .is_some_and(|v| v.value() == receipt_len);
    if !receipt_count_ok {
        return Ok(true);
    }
    let claims_len = claims
        .len()
        .map_err(|e| BridgeError::Storage(format!("submission_claims len failed: {e}")))?;
    let claim_count_ok = meta
        .get(META_INDEXED_CLAIM_COUNT_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta claim_count read failed: {e}")))?
        .is_some_and(|v| v.value() == claims_len);
    if !claim_count_ok {
        return Ok(true);
    }
    let has_fp = meta
        .get(META_INDEX_FP_LO_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_lo read failed: {e}")))?
        .is_some()
        && meta
            .get(META_INDEX_FP_HI_KEY)
            .map_err(|e| BridgeError::Storage(format!("saga_meta fp_hi read failed: {e}")))?
            .is_some();
    if !has_fp {
        return Ok(true);
    }
    let active_len = active_index
        .len()
        .map_err(|e| BridgeError::Storage(format!("active_sagas_index len failed: {e}")))?;
    let by_boundary_len = by_boundary
        .len()
        .map_err(|e| BridgeError::Storage(format!("saga_by_boundary len failed: {e}")))?;
    let live_fp_len = live_fp_index
        .len()
        .map_err(|e| BridgeError::Storage(format!("live_sagas_fp_index len failed: {e}")))?;
    if active_len != by_boundary_len || live_fp_len < active_len {
        return Ok(true);
    }

    // Verify the exact row fingerprint of every live/resumable saga (`O(K_live)`, skipping all
    // strictly terminal historical rows). Because strictly terminal states (`Settled`, `Refunded`,
    // `SourceFailed`, `DuplicateSuperseded`) have zero outgoing transitions, any pre-index writer
    // mutation — including same-cardinality transitions like `CreditReserved -> PostAsyncApproved`
    // or `RecoverableCustodyHold -> PostAsyncApproved` — flips at least one live/resumable row's
    // fingerprint and triggers atomic backfill.
    for row in live_fp_index
        .iter()
        .map_err(|e| BridgeError::Storage(format!("live_sagas_fp_index iter failed: {e}")))?
    {
        let (k, expected_lo) =
            row.map_err(|e| BridgeError::Storage(format!("live_sagas_fp_index row failed: {e}")))?;
        let Some(raw_saga) = sagas
            .get(k.value())
            .map_err(|e| BridgeError::Storage(format!("bridge_sagas live lookup failed: {e}")))?
        else {
            return Ok(true);
        };
        let (actual_lo, _) = saga_row_fingerprint(k.value(), raw_saga.value());
        if actual_lo != expected_lo.value() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn init_and_backfill_tables(write_txn: &redb::WriteTransaction) -> Result<(), BridgeError> {
    let _ = write_txn
        .delete_table(SAGA_BY_BOUNDARY_TABLE)
        .map_err(|e| BridgeError::Storage(format!("delete saga_by_boundary failed: {e}")))?;
    let _ = write_txn
        .delete_table(ACTIVE_SAGAS_INDEX)
        .map_err(|e| BridgeError::Storage(format!("delete active_sagas_index failed: {e}")))?;
    let _ = write_txn
        .delete_table(LIVE_SAGAS_FP_INDEX)
        .map_err(|e| BridgeError::Storage(format!("delete live_sagas_fp_index failed: {e}")))?;

    let sagas = write_txn
        .open_table(BRIDGE_SAGAS_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open bridge_sagas failed: {e}")))?;
    let receipt_res = write_txn
        .open_table(RECEIPT_RES_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open receipt_res failed: {e}")))?;
    let claims = write_txn
        .open_table(SUBMISSION_CLAIMS_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open submission_claims failed: {e}")))?;
    let mut by_boundary = write_txn
        .open_table(SAGA_BY_BOUNDARY_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open saga_by_boundary failed: {e}")))?;
    let mut active_index = write_txn
        .open_table(ACTIVE_SAGAS_INDEX)
        .map_err(|e| BridgeError::Storage(format!("open active_sagas_index failed: {e}")))?;
    let mut live_fp_index = write_txn
        .open_table(LIVE_SAGAS_FP_INDEX)
        .map_err(|e| BridgeError::Storage(format!("open live_sagas_fp_index failed: {e}")))?;
    let mut meta = write_txn
        .open_table(SAGA_META_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open saga_meta failed: {e}")))?;

    let mut indexed_count = 0u64;
    let mut fp_lo = 0u64;
    let mut fp_hi = 0u64;
    for row in sagas
        .iter()
        .map_err(|e| BridgeError::Storage(format!("bridge_sagas backfill iter failed: {e}")))?
    {
        let (k, v) = row
            .map_err(|e| BridgeError::Storage(format!("bridge_sagas backfill row failed: {e}")))?;
        let (row_lo, row_hi) = saga_row_fingerprint(k.value(), v.value());
        fp_lo ^= row_lo;
        fp_hi ^= row_hi;
        let rec = fast_json::decode_saga_record(v.value()).map_err(|e| {
            BridgeError::Storage(format!("corrupt saga record during backfill: {e}"))
        })?;
        sync_saga_indexes(
            &mut by_boundary,
            &mut active_index,
            &mut live_fp_index,
            None,
            &rec,
            row_lo,
        )?;
        indexed_count = indexed_count
            .checked_add(1)
            .ok_or_else(|| BridgeError::Storage("indexed_count overflow".to_owned()))?;
    }
    let receipt_count = receipt_res
        .len()
        .map_err(|e| BridgeError::Storage(format!("receipt_res len failed: {e}")))?;
    let claim_count = claims
        .len()
        .map_err(|e| BridgeError::Storage(format!("submission_claims len failed: {e}")))?;
    let _ = meta
        .insert(META_INDEX_VERSION_KEY, CURRENT_INDEX_SCHEMA_VERSION)
        .map_err(|e| BridgeError::Storage(format!("saga_meta version insert failed: {e}")))?;
    let _ = meta
        .insert(META_INDEXED_SAGA_COUNT_KEY, indexed_count)
        .map_err(|e| BridgeError::Storage(format!("saga_meta count insert failed: {e}")))?;
    let _ = meta
        .insert(META_INDEXED_RECEIPT_COUNT_KEY, receipt_count)
        .map_err(|e| BridgeError::Storage(format!("saga_meta receipt_count insert failed: {e}")))?;
    let _ = meta
        .insert(META_INDEXED_CLAIM_COUNT_KEY, claim_count)
        .map_err(|e| BridgeError::Storage(format!("saga_meta claim_count insert failed: {e}")))?;
    let _ = meta
        .insert(META_INDEX_FP_LO_KEY, fp_lo)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_lo insert failed: {e}")))?;
    let _ = meta
        .insert(META_INDEX_FP_HI_KEY, fp_hi)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_hi insert failed: {e}")))?;
    Ok(())
}

fn sync_saga_indexes(
    by_boundary: &mut redb::Table<'_, (u32, [u8; 32]), u8>,
    active_index: &mut redb::Table<'_, &[u8; 32], ()>,
    live_fp_index: &mut redb::Table<'_, &[u8; 32], u64>,
    prev_boundary_and_state: Option<(BoundaryId, SagaState)>,
    rec: &SagaRecord,
    row_fp_lo: u64,
) -> Result<(), BridgeError> {
    if rec.state.is_strictly_terminal() {
        let _ = live_fp_index
            .remove(&rec.saga_id.0)
            .map_err(|e| BridgeError::Storage(format!("live_sagas_fp_index remove failed: {e}")))?;
    } else {
        let _ = live_fp_index
            .insert(&rec.saga_id.0, row_fp_lo)
            .map_err(|e| BridgeError::Storage(format!("live_sagas_fp_index insert failed: {e}")))?;
    }
    if let Some((prev_boundary, prev_state)) = prev_boundary_and_state {
        if prev_boundary != rec.boundary_id && !prev_state.is_terminal_or_custody_safe() {
            let _ = by_boundary
                .remove((prev_boundary.0, rec.saga_id.0))
                .map_err(|e| {
                    BridgeError::Storage(format!("saga_by_boundary remove failed: {e}"))
                })?;
        }
        if prev_boundary == rec.boundary_id && prev_state == rec.state {
            return Ok(());
        }
    }
    if rec.state.is_terminal_or_custody_safe() {
        let _ = by_boundary
            .remove((rec.boundary_id.0, rec.saga_id.0))
            .map_err(|e| BridgeError::Storage(format!("saga_by_boundary remove failed: {e}")))?;
        let _ = active_index
            .remove(&rec.saga_id.0)
            .map_err(|e| BridgeError::Storage(format!("active_sagas_index remove failed: {e}")))?;
    } else {
        let _ = by_boundary
            .insert(
                (rec.boundary_id.0, rec.saga_id.0),
                saga_state_tag(rec.state),
            )
            .map_err(|e| BridgeError::Storage(format!("saga_by_boundary insert failed: {e}")))?;
        let _ = active_index
            .insert(&rec.saga_id.0, ())
            .map_err(|e| BridgeError::Storage(format!("active_sagas_index insert failed: {e}")))?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared live claim verifier invoked by both single-claim and batched single-snapshot verification paths"
)]
fn verify_active_submission_claim_in_tables<S, R, C>(
    sagas: &S,
    receipt_res: &R,
    claims: &C,
    claim_id: B256,
    saga_id: B256,
    expected_boundary: BoundaryId,
    expected_exec_id: ExecutionId,
    now_unix_secs: u64,
) -> Result<ActiveSubmissionClaimRecord, BridgeError>
where
    S: ReadableTable<&'static [u8; 32], &'static [u8]>,
    R: ReadableTable<&'static [u8; 32], &'static [u8]>,
    C: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    let Some(saga_guard) = sagas
        .get(&saga_id.0)
        .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
    else {
        return Err(BridgeError::SagaNotFound(saga_id));
    };
    let saga = fast_json::decode_saga_record(saga_guard.value())
        .map_err(|e| BridgeError::Storage(format!("corrupt saga record: {e}")))?;

    let Some(claim_guard) = claims
        .get(&saga_id.0)
        .map_err(|e| BridgeError::Storage(format!("submission_claims get failed: {e}")))?
    else {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("no active submission claim found in store for saga"),
        });
    };
    let claim = fast_json::decode_submission_claim(claim_guard.value())
        .map_err(|e| BridgeError::Storage(format!("corrupt submission_claims record: {e}")))?;

    validate_active_submission_claim(
        &saga,
        receipt_res,
        &claim,
        claim_id,
        expected_boundary,
        expected_exec_id,
        now_unix_secs,
    )?;
    Ok(claim)
}

fn audit_secondary_indexes<B, A, L>(
    sagas: &[(B256, SagaAudit)],
    expected_live_fps: &BTreeMap<B256, u64>,
    by_boundary_tbl: &B,
    active_tbl: &A,
    live_fp_tbl: &L,
) -> Result<(), BridgeError>
where
    B: ReadableTable<(u32, [u8; 32]), u8>,
    A: ReadableTable<&'static [u8; 32], ()>,
    L: ReadableTable<&'static [u8; 32], u64>,
{
    let mut expected_by_boundary: Vec<((u32, [u8; 32]), u8)> = Vec::with_capacity(sagas.len());
    {
        let mut expected_active_iter = sagas
            .iter()
            .filter(|(_, saga)| !saga.state.is_terminal_or_custody_safe())
            .inspect(|(saga_id, saga)| {
                expected_by_boundary
                    .push(((saga.boundary_id.0, saga_id.0), saga_state_tag(saga.state)));
            })
            .map(|(saga_id, _)| *saga_id);

        for row in active_tbl
            .iter()
            .map_err(|e| BridgeError::Storage(format!("active_sagas_index iter failed: {e}")))?
        {
            let (k, _v) = row
                .map_err(|e| BridgeError::Storage(format!("active_sagas_index row error: {e}")))?;
            if expected_active_iter.next() != Some(B256::from(*k.value())) {
                return Err(BridgeError::Storage(String::from(
                    "active_sagas_index disagrees with non-terminal bridge_sagas rows",
                )));
            }
        }
        if expected_active_iter.next().is_some() {
            return Err(BridgeError::Storage(String::from(
                "active_sagas_index disagrees with non-terminal bridge_sagas rows",
            )));
        }
    }

    expected_by_boundary.sort_unstable_by_key(|&(k, _)| k);
    let mut expected_boundary_iter = expected_by_boundary.into_iter();
    for row in by_boundary_tbl
        .iter()
        .map_err(|e| BridgeError::Storage(format!("saga_by_boundary iter failed: {e}")))?
    {
        let (k, v) =
            row.map_err(|e| BridgeError::Storage(format!("saga_by_boundary row error: {e}")))?;
        if expected_boundary_iter.next() != Some((k.value(), v.value())) {
            return Err(BridgeError::Storage(String::from(
                "saga_by_boundary disagrees with active bridge_sagas rows",
            )));
        }
    }
    if expected_boundary_iter.next().is_some() {
        return Err(BridgeError::Storage(String::from(
            "saga_by_boundary disagrees with active bridge_sagas rows",
        )));
    }

    let mut expected_live_iter = expected_live_fps.iter();
    for row in live_fp_tbl
        .iter()
        .map_err(|e| BridgeError::Storage(format!("live_sagas_fp_index iter failed: {e}")))?
    {
        let (k, v) =
            row.map_err(|e| BridgeError::Storage(format!("live_sagas_fp_index row error: {e}")))?;
        if expected_live_iter.next() != Some((&B256::from(*k.value()), &v.value())) {
            return Err(BridgeError::Storage(String::from(
                "live_sagas_fp_index disagrees with live/resumable bridge_sagas rows",
            )));
        }
    }
    if expected_live_iter.next().is_some() {
        return Err(BridgeError::Storage(String::from(
            "live_sagas_fp_index disagrees with live/resumable bridge_sagas rows",
        )));
    }

    Ok(())
}

fn audit_saga_meta<M>(
    meta_tbl: &M,
    expected_receipts: Option<u64>,
    expected_claims: u64,
    computed_fp_lo: u64,
    computed_fp_hi: u64,
) -> Result<(), BridgeError>
where
    M: ReadableTable<&'static str, u64>,
{
    let stored_receipt_count = meta_tbl
        .get(META_INDEXED_RECEIPT_COUNT_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta receipt_count read failed: {e}")))?
        .map(|v| v.value());
    let stored_claim_count = meta_tbl
        .get(META_INDEXED_CLAIM_COUNT_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta claim_count read failed: {e}")))?
        .map(|v| v.value());
    if stored_receipt_count != expected_receipts || stored_claim_count != Some(expected_claims) {
        return Err(BridgeError::Storage(
            "saga_meta indexed receipt/claim counts disagree with primary tables".to_owned(),
        ));
    }
    let stored_fp_lo = meta_tbl
        .get(META_INDEX_FP_LO_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_lo read failed: {e}")))?
        .map(|v| v.value());
    let stored_fp_hi = meta_tbl
        .get(META_INDEX_FP_HI_KEY)
        .map_err(|e| BridgeError::Storage(format!("saga_meta fp_hi read failed: {e}")))?
        .map(|v| v.value());
    if stored_fp_lo != Some(computed_fp_lo) || stored_fp_hi != Some(computed_fp_hi) {
        return Err(BridgeError::Storage(
            "saga_meta index fingerprint disagrees with primary bridge_sagas rows".to_owned(),
        ));
    }
    Ok(())
}

fn serialize_json<T: fast_json::FastJsonEncode>(val: &T) -> Vec<u8> {
    val.encode_fast_json()
}

fn load_saga_from_table(
    table: &redb::Table<'_, &[u8; 32], &[u8]>,
    saga_id: B256,
) -> Result<SagaRecord, BridgeError> {
    let Some(guard) = table
        .get(&saga_id.0)
        .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
    else {
        return Err(BridgeError::SagaNotFound(saga_id));
    };
    fast_json::decode_saga_record(guard.value())
        .map_err(|e| BridgeError::Storage(format!("corrupt saga record: {e}")))
}

fn verify_global_receipt_ownership<T>(
    receipt_res: &T,
    receipt_key: B256,
    expected_owner: B256,
) -> Result<(), BridgeError>
where
    T: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    let Some(guard) = receipt_res
        .get(&receipt_key.0)
        .map_err(|e| BridgeError::Storage(format!("receipt_res get failed: {e}")))?
    else {
        return Err(BridgeError::Storage(format!(
            "global receipt_res missing key {receipt_key}"
        )));
    };
    let rec = fast_json::decode_receipt_reservation(guard.value())
        .map_err(|e| BridgeError::Storage(format!("corrupt receipt_res record: {e}")))?;
    if rec.owner_saga_id != expected_owner || rec.claim_count != 1 {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id: expected_owner,
            from: SagaState::CreditReserved,
            attempted: "verify_global_receipt_ownership",
            detail: Cow::Borrowed("global receipt_res ownership or claim_count invariant violated"),
        });
    }
    Ok(())
}

/// Zero-DOM single-pass canonical JSON encoder & decoder for durable `redb` rows
/// ([`SagaRecord`], [`ReceiptReservationRecord`], and [`ActiveSubmissionClaimRecord`]).
///
/// Encoding is 100% byte-for-byte identical to `serde_json::to_vec` in a single pre-sized
/// allocation. Decoding parses canonical compact rows directly with zero intermediate DOM or hex
/// allocations and falls back seamlessly to `serde_json::from_slice` on any legacy, pretty-printed,
/// reordered, escaped, or malformed input.
mod fast_json {
    use std::fmt::{self, Write as _};

    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{AssetId, AsyncExecutionStrategy, BoundaryId, Chain, ExecutionId};
    use serde::de::DeserializeOwned;

    use super::{
        ActiveSubmissionClaimRecord, BridgeProtocol, PostAsyncApprovalRecord,
        ReceiptReservationRecord, SagaRecord, SagaState, SourceBridgeCorrelationId,
    };

    pub(super) trait FastJsonEncode: JsonField {
        fn encode_capacity(&self) -> usize;

        fn encode_fast_json(&self) -> Vec<u8> {
            let mut w = Writer(Vec::with_capacity(self.encode_capacity()));
            self.write_json(&mut w);
            w.0
        }
    }

    impl FastJsonEncode for SagaRecord {
        fn encode_capacity(&self) -> usize {
            let extra = self
                .status_note
                .as_deref()
                .map_or(4, |s| s.len().saturating_add(8));
            3_072usize.saturating_add(extra)
        }
    }

    impl FastJsonEncode for ReceiptReservationRecord {
        fn encode_capacity(&self) -> usize {
            512
        }
    }

    impl FastJsonEncode for ActiveSubmissionClaimRecord {
        fn encode_capacity(&self) -> usize {
            let repl: usize = self.bound_replacement_tx_hashes.iter().map(Vec::len).sum();
            1_408usize
                .saturating_add(self.bound_tx_hashes.len().saturating_mul(69))
                .saturating_add(self.bound_nonces.len().saturating_mul(21))
                .saturating_add(self.bound_replacement_tx_hashes.len().saturating_mul(3))
                .saturating_add(repl.saturating_mul(69))
        }
    }

    pub(super) fn decode_saga_record(bytes: &[u8]) -> Result<SagaRecord, serde_json::Error> {
        decode_json(bytes)
    }

    pub(super) fn decode_receipt_reservation(
        bytes: &[u8],
    ) -> Result<ReceiptReservationRecord, serde_json::Error> {
        decode_json(bytes)
    }

    pub(super) fn decode_submission_claim(
        bytes: &[u8],
    ) -> Result<ActiveSubmissionClaimRecord, serde_json::Error> {
        decode_json(bytes)
    }

    #[inline]
    pub(super) fn try_decode_exact<T: JsonField>(bytes: &[u8]) -> Option<T> {
        let mut c = Cursor(bytes);
        let val = T::read_json(&mut c)?;
        c.0.is_empty().then_some(val)
    }

    #[inline]
    fn decode_json<T: JsonField + DeserializeOwned>(bytes: &[u8]) -> Result<T, serde_json::Error> {
        if let Some(val) = try_decode_exact(bytes) {
            return Ok(val);
        }
        decode_json_fallback(bytes)
    }

    #[cold]
    #[inline(never)]
    fn decode_json_fallback<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, serde_json::Error> {
        serde_json::from_slice(bytes)
    }

    struct StackStr64([u8; 64], usize);

    impl fmt::Write for StackStr64 {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let end = self.1.checked_add(s.len()).ok_or(fmt::Error)?;
            self.0
                .get_mut(self.1..end)
                .ok_or(fmt::Error)?
                .copy_from_slice(s.as_bytes());
            self.1 = end;
            Ok(())
        }
    }

    pub(super) struct Writer(Vec<u8>);

    impl Writer {
        #[inline]
        fn raw(&mut self, lit: &[u8]) {
            self.0.extend_from_slice(lit);
        }

        #[cold]
        #[inline(never)]
        fn push_escaped_str_bytes(&mut self, bytes: &[u8]) {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for &b in bytes {
                match b {
                    b'"' => self.raw(b"\\\""),
                    b'\\' => self.raw(b"\\\\"),
                    0x08 => self.raw(b"\\b"),
                    0x0C => self.raw(b"\\f"),
                    b'\n' => self.raw(b"\\n"),
                    b'\r' => self.raw(b"\\r"),
                    b'\t' => self.raw(b"\\t"),
                    0x00..=0x1F => {
                        self.raw(b"\\u00");
                        self.0
                            .push(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'));
                        self.0
                            .push(HEX.get(usize::from(b & 0x0F)).copied().unwrap_or(b'0'));
                    }
                    _ => self.0.push(b),
                }
            }
        }
    }

    pub(super) struct Cursor<'a>(&'a [u8]);

    impl<'a> Cursor<'a> {
        #[inline]
        fn eat(&mut self, lit: &[u8]) -> Option<()> {
            self.0 = self.0.strip_prefix(lit)?;
            Some(())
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
        fn read_plain_str_slice(&mut self) -> Option<&'a str> {
            self.eat(b"\"")?;
            for (idx, &b) in self.0.iter().enumerate() {
                if b == b'"' {
                    let text = str::from_utf8(self.0.get(..idx)?).ok()?;
                    self.0 = self.0.get(idx.saturating_add(1)..)?;
                    return Some(text);
                }
                if b == b'\\' || b < 0x20 {
                    return None;
                }
            }
            None
        }
    }

    #[inline]
    fn parse_hex_nibble_lower(ch: u8) -> Option<u64> {
        match ch {
            b'0'..=b'9' => Some(u64::from(ch.wrapping_sub(b'0'))),
            b'a'..=b'f' => Some(u64::from(ch.wrapping_sub(b'a').wrapping_add(10))),
            _ => None,
        }
    }

    pub(super) trait JsonField: Sized {
        fn write_json(&self, w: &mut Writer);
        fn read_json(c: &mut Cursor<'_>) -> Option<Self>;
    }

    impl JsonField for bool {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            w.raw(if *self { b"true" } else { b"false" });
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            if let Some(rest) = c.0.strip_prefix(b"true") {
                c.0 = rest;
                Some(true)
            } else if let Some(rest) = c.0.strip_prefix(b"false") {
                c.0 = rest;
                Some(false)
            } else {
                None
            }
        }
    }

    impl JsonField for u64 {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            let mut val = *self;
            let mut buf = [0u8; 20];
            let mut pos = buf.len();
            loop {
                pos = pos.saturating_sub(1);
                if let Some(slot) = buf.get_mut(pos) {
                    let [low, ..] = (val % 10).to_le_bytes();
                    *slot = b'0'.wrapping_add(low);
                }
                val /= 10;
                if val == 0 {
                    break;
                }
            }
            if let Some(slice) = buf.get(pos..) {
                w.raw(slice);
            }
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            let (&first, mut rest) = c.0.split_first()?;
            if first == b'0' {
                if rest.first().is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                c.0 = rest;
                return Some(0);
            }
            if !matches!(first, b'1'..=b'9') {
                return None;
            }
            let mut acc = Self::from(first.wrapping_sub(b'0'));
            while let Some((&digit, tail)) = rest.split_first() {
                if digit.is_ascii_digit() {
                    acc = acc
                        .checked_mul(10)?
                        .checked_add(Self::from(digit.wrapping_sub(b'0')))?;
                    rest = tail;
                } else {
                    break;
                }
            }
            c.0 = rest;
            Some(acc)
        }
    }

    impl JsonField for u32 {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            u64::from(*self).write_json(w);
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            Self::try_from(u64::read_json(c)?).ok()
        }
    }

    macro_rules! impl_json_fixed_hex {
        ($ty:ty, $bytes:literal, $quoted:literal) => {
            impl JsonField for $ty {
                #[inline]
                fn write_json(&self, w: &mut Writer) {
                    const { assert!($quoted == $bytes * 2 + 4) };
                    let mut buf = [0u8; $quoted];
                    let [b0, b1, b2, hex @ .., end] = &mut buf;
                    *b0 = b'"';
                    *b1 = b'0';
                    *b2 = b'x';
                    *end = b'"';
                    let _ = alloy_primitives::hex::encode_to_slice(self.as_slice(), hex);
                    w.raw(&buf);
                }

                #[inline]
                fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
                    c.read_fixed_hex::<$bytes>().map(Self::from)
                }
            }
        };
    }

    impl_json_fixed_hex!(B256, 32, 68);
    impl_json_fixed_hex!(Address, 20, 44);

    impl JsonField for U256 {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            if self.is_zero() {
                w.raw(b"\"0x0\"");
                return;
            }
            let be = self.to_be_bytes::<32>();
            let first = be.iter().position(|&b| b != 0).unwrap_or(31);
            let Some(nz) = be.get(first..) else { return };
            let mut hex_buf = [0u8; 64];
            if let Some(dst) = hex_buf.get_mut(..nz.len().saturating_mul(2)) {
                let _ = alloy_primitives::hex::encode_to_slice(nz, dst);
                let skip = usize::from(dst.first() == Some(&b'0'));
                w.raw(b"\"0x");
                if let Some(trimmed) = dst.get(skip..) {
                    w.raw(trimmed);
                }
                w.0.push(b'"');
            }
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            if let Some(rest) = c.0.strip_prefix(b"\"0x0\"") {
                c.0 = rest;
                return Some(Self::ZERO);
            }
            c.eat(b"\"0x")?;
            let end = c.0.iter().position(|&b| b == b'"')?;
            let hex_part = c.0.get(..end)?;
            let tail = c.0.get(end.saturating_add(1)..)?;
            if hex_part.is_empty() || hex_part.len() > 64 || hex_part.first() == Some(&b'0') {
                return None;
            }
            let val = if hex_part.len() <= 16 {
                let mut acc = 0u64;
                for &ch in hex_part {
                    acc = (acc << 4) | parse_hex_nibble_lower(ch)?;
                }
                Self::from(acc)
            } else {
                let (mut l0, mut l1, mut l2, mut l3) = (0u64, 0u64, 0u64, 0u64);
                for &ch in hex_part {
                    let nib = parse_hex_nibble_lower(ch)?;
                    let (c0, c1, c2) = (l0 >> 60, l1 >> 60, l2 >> 60);
                    l0 = (l0 << 4) | nib;
                    l1 = (l1 << 4) | c0;
                    l2 = (l2 << 4) | c1;
                    l3 = (l3 << 4) | c2;
                }
                Self::from_limbs([l0, l1, l2, l3])
            };
            c.0 = tail;
            Some(val)
        }
    }

    impl JsonField for String {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            w.0.push(b'"');
            let bytes = self.as_bytes();
            if bytes.iter().all(|&b| b >= 0x20 && b != b'"' && b != b'\\') {
                w.raw(bytes);
            } else {
                w.push_escaped_str_bytes(bytes);
            }
            w.0.push(b'"');
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            c.read_plain_str_slice().map(Self::from)
        }
    }

    impl JsonField for AssetId {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            let mut s = StackStr64([0u8; 64], 0);
            let _ = write!(&mut s, "{self}");
            w.0.push(b'"');
            if let Some(slice) = s.0.get(..s.1) {
                w.raw(slice);
            }
            w.0.push(b'"');
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            Self::parse(c.read_plain_str_slice()?).ok()
        }
    }

    macro_rules! impl_json_newtype {
        ($ty:ty, $inner:ty) => {
            impl JsonField for $ty {
                #[inline]
                fn write_json(&self, w: &mut Writer) {
                    self.0.write_json(w);
                }

                #[inline]
                fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
                    <$inner>::read_json(c).map(Self)
                }
            }
        };
    }

    impl_json_newtype!(BoundaryId, u32);
    impl_json_newtype!(ExecutionId, B256);

    impl<T: JsonField> JsonField for Option<T> {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            match self {
                Some(v) => v.write_json(w),
                None => w.raw(b"null"),
            }
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            if let Some(rest) = c.0.strip_prefix(b"null") {
                c.0 = rest;
                return Some(None);
            }
            T::read_json(c).map(Some)
        }
    }

    impl<T: JsonField> JsonField for Vec<T> {
        #[inline]
        fn write_json(&self, w: &mut Writer) {
            w.0.push(b'[');
            for (idx, item) in self.iter().enumerate() {
                if idx > 0 {
                    w.0.push(b',');
                }
                item.write_json(w);
            }
            w.0.push(b']');
        }

        #[inline]
        fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
            c.eat(b"[")?;
            let mut out = Self::new();
            if let Some(rest) = c.0.strip_prefix(b"]") {
                c.0 = rest;
                return Some(out);
            }
            loop {
                out.push(T::read_json(c)?);
                if let Some(rest) = c.0.strip_prefix(b",") {
                    c.0 = rest;
                } else {
                    c.eat(b"]")?;
                    return Some(out);
                }
            }
        }
    }

    macro_rules! impl_json_corr_id {
        ($($var:ident = $lit:literal),+ $(,)?) => {
            impl JsonField for SourceBridgeCorrelationId {
                #[inline]
                fn write_json(&self, w: &mut Writer) {
                    match *self {
                        Self::AcrossDepositId(id) => {
                            w.raw(b"{\"across_deposit_id\":");
                            id.write_json(w);
                        }
                        $(Self::$var(h) => {
                            w.raw(concat!("{\"", $lit, "\":").as_bytes());
                            h.write_json(w);
                        })+
                    }
                    w.0.push(b'}');
                }

                #[inline]
                fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
                    let id = if let Some(rest) = c.0.strip_prefix(b"{\"across_deposit_id\":") {
                        c.0 = rest;
                        Self::AcrossDepositId(U256::read_json(c)?)
                    } else {
                        const TAGS: &[(&[u8], fn(B256) -> SourceBridgeCorrelationId)] = &[
                            $((concat!("{\"", $lit, "\":").as_bytes(), SourceBridgeCorrelationId::$var),)+
                        ];
                        let mut ctor = None;
                        for &(tag, f) in TAGS {
                            if let Some(rest) = c.0.strip_prefix(tag) {
                                c.0 = rest;
                                ctor = Some(f);
                                break;
                            }
                        }
                        ctor?(B256::read_json(c)?)
                    };
                    c.eat(b"}")?;
                    Some(id)
                }
            }
        };
    }

    impl_json_corr_id! {
        CctpMessageNonce = "cctp_message_nonce", StargateGuid = "stargate_guid",
        CcipMessageId = "ccip_message_id", EverclearIntentId = "everclear_intent_id",
        RelayRequestId = "relay_request_id", HyperlaneMessageId = "hyperlane_message_id",
        SuperchainMessageHash = "superchain_message_hash",
        OpStackMessageHash = "op_stack_message_hash",
    }

    macro_rules! impl_json_enum {
        ($ty:ty => $($var:ident = $lit:literal),+ $(,)?) => {
            impl JsonField for $ty {
                #[inline]
                fn write_json(&self, w: &mut Writer) {
                    w.raw(match self {
                        $(Self::$var => concat!("\"", $lit, "\"").as_bytes(),)+
                    });
                }

                #[inline]
                fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
                    $(
                        if let Some(rest) = c.0.strip_prefix(concat!("\"", $lit, "\"").as_bytes()) {
                            c.0 = rest;
                            return Some(Self::$var);
                        }
                    )+
                    None
                }
            }
        };
    }

    impl_json_enum!(BridgeProtocol =>
        AcrossV3 = "across_v3", CctpV2 = "cctp_v2", StargateV2 = "stargate_v2",
        ChainlinkCcip = "chainlink_ccip", Everclear = "everclear", Relay = "relay",
        Hyperlane = "hyperlane", SuperchainErc20 = "superchain_erc20",
        NativeOpStack = "native_op_stack",
    );
    impl_json_enum!(Chain =>
        EthereumMainnet = "mainnet", Base = "base", Optimism = "optimism", ArbitrumOne = "arbitrum",
    );
    impl_json_enum!(AsyncExecutionStrategy =>
        ParallelPreAsync = "parallel_pre_async", SequentialSourceFirst = "sequential_source_first",
    );
    impl_json_enum!(SagaState =>
        Created = "created", SourceBroadcasted = "source_broadcasted",
        SourceConfirmed = "source_confirmed", SourceReorged = "source_reorged",
        SourceFailed = "source_failed", TimeoutReconcile = "timeout_reconcile",
        DestFillObserved = "dest_fill_observed", DestReorged = "dest_reorged",
        CreditReserved = "credit_reserved", PostAsyncApproved = "post_async_approved",
        Settled = "settled", Refunded = "refunded", DuplicateSuperseded = "duplicate_superseded",
        NeedsManualRelay = "needs_manual_relay",
        RecoverableCustodyHold = "recoverable_custody_hold",
    );

    macro_rules! impl_json_object {
        ($ty:ty => $first:ident $(, $field:ident)* $(,)?) => {
            impl JsonField for $ty {
                fn write_json(&self, w: &mut Writer) {
                    w.raw(concat!("{\"", stringify!($first), "\":").as_bytes());
                    self.$first.write_json(w);
                    $(
                        w.raw(concat!(",\"", stringify!($field), "\":").as_bytes());
                        self.$field.write_json(w);
                    )*
                    w.0.push(b'}');
                }

                fn read_json(c: &mut Cursor<'_>) -> Option<Self> {
                    c.eat(concat!("{\"", stringify!($first), "\":").as_bytes())?;
                    let $first = JsonField::read_json(c)?;
                    $(
                        c.eat(concat!(",\"", stringify!($field), "\":").as_bytes())?;
                        let $field = JsonField::read_json(c)?;
                    )*
                    c.eat(b"}")?;
                    Some(Self { $first $(, $field)* })
                }
            }
        };
    }

    impl_json_object!(PostAsyncApprovalRecord =>
        version, exec_id, spend_amt, expires_at_unix_secs, approved_at_unix_secs,
    );
    impl_json_object!(ReceiptReservationRecord =>
        receipt_key, owner_saga_id, claim_count, protocol, dst_block_hash, dst_block_number,
        verified_delivered_amount, reserved_at_unix_secs,
    );
    impl_json_object!(ActiveSubmissionClaimRecord =>
        claim_id, saga_id, boundary_id, receipt_key, exec_id, expected_sender, total_bundle_txs,
        sealed_bundle_digest, bound_tx_hashes, bound_nonces, bound_replacement_tx_hashes,
        envelopes_authenticated, dst_asset, recipient, verified_delivered_amount,
        approved_spend_amount, certified_debit_amount, simulation_outcome_digest, approval_version,
        approval_expires_at_unix_secs, claimed_at_unix_secs, dst_block_hash, dst_block_number,
    );
    impl_json_object!(SagaRecord =>
        schema_version, saga_id, boundary_id, protocol, strategy, pre_async_executed, src_chain,
        dst_chain, sender, recipient, expected_src_emitter, expected_dst_asset,
        expected_dst_emitter, expected_source_bridge_id, source_receipt_verified, amount_in,
        min_amount_out, fill_deadline_unix_secs, sla_timeout_unix_secs, state, source_exec_id,
        source_nonce_lease_digest, source_tx_hash, source_block_hash, source_block_number,
        observed_receipt_key, observed_dst_block_hash, observed_dst_block_number,
        reserved_receipt_key, reserve_count, verified_delivered_amount, dst_block_hash,
        dst_block_number, superseded_by, post_async_approval, post_async_approval_version,
        post_async_spent, post_async_tx_hash, post_async_block_hash, post_async_block_number,
        refund_tx_hash, status_note, created_at_unix_secs, updated_at_unix_secs,
    );
}

/// Validates an [`ArrivalVerificationRequest`] upfront against a durable [`SagaRecord`] BEFORE
/// executing any RPC scan (`B2`: prevents Transfer #1 from ever being scanned/applied to Saga #2).
///
/// # Errors
///
/// Returns [`BridgeError::ArrivalVerificationFailed`] if chain, recipient, protocol, minimum
/// output, destination asset, destination emitter, or persisted `expected_source_bridge_id`
/// disagrees with `saga`.
pub fn validate_arrival_request_against_saga(
    arrival: &ArrivalVerificationRequest,
    saga: &SagaRecord,
) -> Result<(), BridgeError> {
    let protocol = arrival.probe.protocol();
    if arrival.src_chain != saga.src_chain || arrival.dst_chain != saga.dst_chain {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol,
            detail: Cow::Borrowed("arrival request chains disagree with saga"),
        });
    }
    if protocol != saga.protocol {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol,
            detail: Cow::Borrowed("arrival request protocol disagrees with saga"),
        });
    }
    if arrival.recipient != saga.recipient {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol,
            detail: Cow::Borrowed("arrival request recipient disagrees with saga"),
        });
    }
    if arrival.min_amount_out < saga.min_amount_out {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol,
            detail: Cow::Borrowed("arrival request min_amount_out is below saga.min_amount_out"),
        });
    }
    let corr_id = arrival.probe.correlation_id();
    let expected_key = corr_id.canonical_receipt_key(saga.src_chain, saga.dst_chain);
    validate_correlation_parity(
        saga,
        corr_id,
        arrival.dst_asset,
        arrival.probe.primary_emitter(),
        expected_key,
    )
}

fn validate_correlation_parity(
    saga: &SagaRecord,
    observed_bridge_id: SourceBridgeCorrelationId,
    observed_dst_asset: AssetId,
    observed_dst_emitter: Address,
    observed_receipt_key: B256,
) -> Result<(), BridgeError> {
    if saga.needs_reverification() || !saga.source_receipt_verified {
        return Err(BridgeError::LegacySagaNeedsReverification {
            saga_id: saga.saga_id,
        });
    }
    let Some(expected_bridge_id) = saga.expected_source_bridge_id else {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: saga.protocol,
            detail: Cow::Borrowed(
                "saga has no persisted expected_source_bridge_id; confirm source tx before crediting destination fill",
            ),
        });
    };
    if observed_bridge_id != expected_bridge_id {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: saga.protocol,
            detail: Cow::Borrowed(
                "observed fill source_bridge_id does not match saga.expected_source_bridge_id",
            ),
        });
    }
    if observed_dst_asset != saga.expected_dst_asset {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: saga.protocol,
            detail: Cow::Borrowed("observed fill dst_asset disagrees with saga.expected_dst_asset"),
        });
    }
    if observed_dst_emitter != saga.expected_dst_emitter {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: saga.protocol,
            detail: Cow::Borrowed(
                "observed fill dst_emitter disagrees with saga.expected_dst_emitter",
            ),
        });
    }
    let canonical_key = expected_bridge_id.canonical_receipt_key(saga.src_chain, saga.dst_chain);
    if observed_receipt_key != canonical_key {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: saga.protocol,
            detail: Cow::Borrowed(
                "observed receipt_key disagrees with canonical correlation receipt key",
            ),
        });
    }
    Ok(())
}

fn validate_arrival_against_saga(
    saga: &SagaRecord,
    arrival: &VerifiedArrival,
) -> Result<(), BridgeError> {
    if saga.protocol != arrival.protocol() || saga.dst_chain != arrival.dst_chain() {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: arrival.protocol(),
            detail: Cow::Borrowed("arrival protocol or dst_chain disagrees with saga"),
        });
    }
    if arrival.recipient() != saga.recipient {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: arrival.protocol(),
            detail: Cow::Borrowed("arrival recipient disagrees with saga recipient"),
        });
    }
    if arrival.delivered_amount() < saga.min_amount_out {
        return Err(BridgeError::ArrivalVerificationFailed {
            protocol: arrival.protocol(),
            detail: Cow::Borrowed("finalized delivered_amount < saga.min_amount_out"),
        });
    }
    validate_correlation_parity(
        saga,
        arrival.source_bridge_id(),
        arrival.dst_asset(),
        arrival.dst_emitter(),
        arrival.receipt_key(),
    )
}

fn build_verified_live_boundary_envelope<T>(
    saga: &SagaRecord,
    receipt_res: &T,
    expected_boundary: BoundaryId,
    expected_exec_id: ExecutionId,
    actual_bundle_spend: U256,
    now_unix_secs: u64,
) -> Result<BoundaryProofEnvelope, BridgeError>
where
    T: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    if saga.needs_reverification() || !saga.source_receipt_verified {
        return Err(BridgeError::LegacySagaNeedsReverification {
            saga_id: saga.saga_id,
        });
    }
    if saga.boundary_id != expected_boundary {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed("saga boundary_id disagrees with required boundary"),
        });
    }
    if saga.state != SagaState::PostAsyncApproved {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id: saga.saga_id,
            from: saga.state,
            attempted: "verify_live_post_async_boundary",
            detail: Cow::Borrowed("live boundary verification requires PostAsyncApproved state"),
        });
    }
    if !saga.post_async_spent.is_zero() {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id: saga.saga_id,
            from: saga.state,
            attempted: "verify_live_post_async_boundary",
            detail: Cow::Borrowed("post-async proceeds already spent"),
        });
    }
    let Some(receipt_key) = saga.reserved_receipt_key else {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id: saga.saga_id,
            from: saga.state,
            attempted: "verify_live_post_async_boundary",
            detail: Cow::Borrowed("NoUnreservedSpend: missing reserved receipt"),
        });
    };
    verify_global_receipt_ownership(receipt_res, receipt_key, saga.saga_id)?;

    let Some(appr) = saga.post_async_approval else {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed("missing active PostAsyncApprovalRecord"),
        });
    };
    if now_unix_secs >= appr.expires_at_unix_secs {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed("post-async saga approval expired"),
        });
    }
    if expected_exec_id != appr.exec_id {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed("bundle ExecutionId disagrees with live saga approval exec_id"),
        });
    }
    if actual_bundle_spend.is_zero() || actual_bundle_spend != appr.spend_amt {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed(
                "actual_bundle_spend must be non-zero and match live saga approved spend_amt",
            ),
        });
    }
    if actual_bundle_spend > saga.verified_delivered_amount {
        return Err(BridgeError::InsufficientDeliveredCredit {
            saga_id: saga.saga_id,
            requested_spend: actual_bundle_spend,
            verified_delivered: saga.verified_delivered_amount,
        });
    }
    let dst_block_hash = saga.dst_block_hash.ok_or_else(|| {
        BridgeError::Storage("PostAsyncApproved saga missing dst_block_hash".to_owned())
    })?;
    let dst_block_number = saga.dst_block_number.ok_or_else(|| {
        BridgeError::Storage("PostAsyncApproved saga missing dst_block_number".to_owned())
    })?;

    Ok(build_authenticated_boundary_envelope(
        saga,
        receipt_key,
        appr.exec_id,
        appr.spend_amt,
        actual_bundle_spend,
        appr.version,
        appr.expires_at_unix_secs,
        now_unix_secs,
        dst_block_hash,
        dst_block_number,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper assembling authenticated BoundaryProofEnvelope fields"
)]
fn build_authenticated_boundary_envelope(
    saga: &SagaRecord,
    receipt_key: B256,
    reserved_for_execution_id: ExecutionId,
    approved_spend_amount: U256,
    actual_bundle_spend_amount: U256,
    approval_version: u32,
    approval_expires_at_unix_secs: u64,
    store_verified_at_unix_secs: u64,
    dst_block_hash: B256,
    dst_block_number: u64,
) -> BoundaryProofEnvelope {
    let mut env = BoundaryProofEnvelope {
        boundary_id: saga.boundary_id,
        saga_id: saga.saga_id,
        receipt_key,
        reserved_for_execution_id,
        dst_asset: saga.expected_dst_asset,
        verified_delivered_amount: saga.verified_delivered_amount,
        approved_spend_amount,
        actual_bundle_spend_amount,
        approval_version,
        approval_expires_at_unix_secs,
        store_verified_at_unix_secs,
        dst_block_hash,
        dst_block_number,
        reservation_digest: B256::ZERO,
    };
    env.reservation_digest = env.compute_digest();
    env
}

fn validate_approve_post_async_request(req: &ApprovePostAsyncRequest) -> Result<(), BridgeError> {
    if req.post_exec_id.0.is_zero() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: req.saga_id,
            detail: Cow::Borrowed("post_exec_id must be non-zero"),
        });
    }
    if req.spend_amt.is_zero() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: req.saga_id,
            detail: Cow::Borrowed("approved post-async spend_amt must be > 0"),
        });
    }
    if req.now_unix_secs >= req.expires_at_unix_secs {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: req.saga_id,
            detail: Cow::Borrowed("post-async approval is already expired"),
        });
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceConfirmMode {
    Standard,
    LegacyMigration,
}

fn validate_verified_source_confirmation_matches_saga(
    rec: &SagaRecord,
    confirmation: &VerifiedSourceConfirmation,
    mode: SourceConfirmMode,
) -> Result<(), BridgeError> {
    let saga_id = rec.saga_id;
    let attempted = match mode {
        SourceConfirmMode::Standard => "record_source_confirmed",
        SourceConfirmMode::LegacyMigration => "reverify_legacy_saga_from_source",
    };
    if confirmation.saga_id() != saga_id
        || confirmation.protocol() != rec.protocol
        || confirmation.src_chain() != rec.src_chain
        || confirmation.dst_chain() != rec.dst_chain
        || confirmation.verified_recipient() != rec.recipient
        || rec.source_tx_hash != Some(confirmation.source_tx_hash())
    {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: rec.state,
            attempted,
            detail: Cow::Borrowed(
                "VerifiedSourceConfirmation identity, recipient, or source_tx_hash disagrees with saga",
            ),
        });
    }
    let src_emitter_mismatch = !rec.expected_src_emitter.is_zero()
        && confirmation.verified_src_emitter() != rec.expected_src_emitter;
    let dst_emitter_mismatch = !rec.expected_dst_emitter.is_zero()
        && confirmation.verified_dst_emitter() != rec.expected_dst_emitter;
    let dst_asset_pinned =
        !matches!(rec.expected_dst_asset.kind, AssetKind::Erc20(tok) if tok.is_zero());
    let dst_asset_mismatch =
        dst_asset_pinned && confirmation.verified_dst_asset() != rec.expected_dst_asset;
    if src_emitter_mismatch || dst_emitter_mismatch || dst_asset_mismatch {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: rec.state,
            attempted,
            detail: Cow::Borrowed(
                "VerifiedSourceConfirmation disagrees with pinned src_emitter, dst_asset, or dst_emitter",
            ),
        });
    }
    if mode == SourceConfirmMode::Standard
        && (confirmation.verified_src_emitter() != rec.expected_src_emitter
            || confirmation.verified_dst_asset() != rec.expected_dst_asset
            || confirmation.verified_dst_emitter() != rec.expected_dst_emitter)
    {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: rec.state,
            attempted,
            detail: Cow::Borrowed(
                "VerifiedSourceConfirmation src_emitter, dst_asset, or dst_emitter disagrees with saga",
            ),
        });
    }
    if confirmation.source_block_hash().is_zero() || confirmation.source_bridge_id().is_zero() {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: rec.state,
            attempted,
            detail: Cow::Borrowed("source_block_hash and source_bridge_id must be non-zero"),
        });
    }
    if let Some(existing) = rec.expected_source_bridge_id
        && rec.state != SagaState::SourceReorged
        && existing != confirmation.source_bridge_id()
        && confirmation.legacy_source_bridge_id() != Some(existing)
    {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: rec.state,
            attempted,
            detail: Cow::Borrowed(
                "source_bridge_id disagrees with previously persisted correlation ID",
            ),
        });
    }
    Ok(())
}

fn find_unique_approved_saga_for_boundary<S, I>(
    sagas: &S,
    by_boundary: &I,
    boundary_id: BoundaryId,
) -> Result<SagaRecord, BridgeError>
where
    S: ReadableTable<&'static [u8; 32], &'static [u8]>,
    I: ReadableTable<(u32, [u8; 32]), u8>,
{
    let lo = (boundary_id.0, [0u8; 32]);
    let hi = (boundary_id.0, [0xFFu8; 32]);
    let mut matched: Option<SagaRecord> = None;
    for row in by_boundary
        .range(lo..=hi)
        .map_err(|e| BridgeError::Storage(format!("saga_by_boundary range failed: {e}")))?
    {
        let (k, v) = row
            .map_err(|e| BridgeError::Storage(format!("saga_by_boundary iter row failed: {e}")))?;
        if v.value() != SAGA_STATE_TAG_POST_ASYNC_APPROVED {
            continue;
        }
        let (_b, saga_id_bytes) = k.value();
        let saga_id = B256::from(saga_id_bytes);
        let Some(guard) = sagas
            .get(&saga_id_bytes)
            .map_err(|e| BridgeError::Storage(format!("bridge_sagas get failed: {e}")))?
        else {
            return Err(BridgeError::Storage(format!(
                "saga_by_boundary references missing saga {saga_id}"
            )));
        };
        let saga = fast_json::decode_saga_record(guard.value())
            .map_err(|e| BridgeError::Storage(format!("corrupt saga record: {e}")))?;
        if saga.boundary_id == boundary_id && saga.state == SagaState::PostAsyncApproved {
            if matched.is_some() {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id: saga.saga_id,
                    detail: Cow::Borrowed(
                        "multiple live PostAsyncApproved sagas found for same boundary_id",
                    ),
                });
            }
            matched = Some(saga);
        }
    }
    matched.ok_or(BridgeError::ApprovalInvalid {
        saga_id: B256::ZERO,
        detail: Cow::Borrowed(
            "no live PostAsyncApproved saga found in store for required boundary_id",
        ),
    })
}

fn build_validated_submission_claim<T>(
    saga: &SagaRecord,
    receipt_res: &T,
    boundary_id: BoundaryId,
    attestation: &CertifiedWaveSpendAttestation,
    now_unix_secs: u64,
) -> Result<ActiveSubmissionClaimRecord, BridgeError>
where
    T: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    if saga.needs_reverification() || !saga.source_receipt_verified {
        return Err(BridgeError::LegacySagaNeedsReverification {
            saga_id: saga.saga_id,
        });
    }
    if saga.dst_chain != attestation.chain()
        || saga.expected_dst_asset != attestation.target_asset()
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed(
                "CertifiedWaveSpendAttestation chain or target_asset disagrees with saga",
            ),
        });
    }
    if attestation.attested_custody_account().is_zero()
        || attestation.attested_custody_account() != saga.recipient
    {
        return Err(BridgeError::ArrivalCorrelationMismatch {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed(
                "CertifiedWaveSpendAttestation attested_custody_account disagrees with saga.recipient",
            ),
        });
    }
    let env = build_verified_live_boundary_envelope(
        saga,
        receipt_res,
        boundary_id,
        attestation.execution_id(),
        attestation.certified_debit_amount(),
        now_unix_secs,
    )?;
    let mut rec = ActiveSubmissionClaimRecord {
        claim_id: B256::ZERO,
        saga_id: saga.saga_id,
        boundary_id: saga.boundary_id,
        receipt_key: env.receipt_key,
        exec_id: attestation.execution_id(),
        expected_sender: attestation.expected_sender(),
        total_bundle_txs: attestation.total_bundle_txs(),
        sealed_bundle_digest: attestation.sealed_bundle_digest(),
        bound_tx_hashes: Vec::new(),
        bound_nonces: Vec::new(),
        bound_replacement_tx_hashes: Vec::new(),
        envelopes_authenticated: false,
        dst_asset: saga.expected_dst_asset,
        recipient: saga.recipient,
        verified_delivered_amount: saga.verified_delivered_amount,
        approved_spend_amount: env.approved_spend_amount,
        certified_debit_amount: attestation.certified_debit_amount(),
        simulation_outcome_digest: attestation.simulation_outcome_digest(),
        approval_version: env.approval_version,
        approval_expires_at_unix_secs: env.approval_expires_at_unix_secs,
        claimed_at_unix_secs: now_unix_secs,
        dst_block_hash: env.dst_block_hash,
        dst_block_number: env.dst_block_number,
    };
    rec.claim_id = rec.compute_claim_id();
    Ok(rec)
}

fn sync_indexed_claim_count_in_txn(
    write_txn: &redb::WriteTransaction,
    claims: &redb::Table<'_, &[u8; 32], &[u8]>,
) -> Result<(), BridgeError> {
    let claims_len = claims
        .len()
        .map_err(|e| BridgeError::Storage(format!("submission_claims len failed: {e}")))?;
    let mut meta = write_txn
        .open_table(SAGA_META_TABLE)
        .map_err(|e| BridgeError::Storage(format!("open saga_meta failed: {e}")))?;
    let _ = meta
        .insert(META_INDEXED_CLAIM_COUNT_KEY, claims_len)
        .map_err(|e| BridgeError::Storage(format!("saga_meta claim_count insert failed: {e}")))?;
    Ok(())
}

fn validate_active_submission_claim<T>(
    saga: &SagaRecord,
    receipt_res: &T,
    claim: &ActiveSubmissionClaimRecord,
    expected_claim_id: B256,
    expected_boundary: BoundaryId,
    expected_exec_id: ExecutionId,
    now_unix_secs: u64,
) -> Result<(), BridgeError>
where
    T: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    if saga.needs_reverification() || !saga.source_receipt_verified {
        return Err(BridgeError::LegacySagaNeedsReverification {
            saga_id: saga.saga_id,
        });
    }
    if claim.claim_id != expected_claim_id
        || claim.claim_id != claim.compute_claim_id()
        || claim.saga_id != saga.saga_id
        || claim.boundary_id != expected_boundary
        || claim.exec_id != expected_exec_id
        || claim.expected_sender.is_zero()
        || claim.total_bundle_txs == 0
        || claim.sealed_bundle_digest.is_zero()
        || claim.simulation_outcome_digest.is_zero()
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed("active submission claim identity or digest mismatch"),
        });
    }
    let env = build_verified_live_boundary_envelope(
        saga,
        receipt_res,
        expected_boundary,
        expected_exec_id,
        claim.certified_debit_amount,
        now_unix_secs,
    )?;
    if claim.approval_version != env.approval_version
        || claim.approval_expires_at_unix_secs != env.approval_expires_at_unix_secs
        || claim.approved_spend_amount != env.approved_spend_amount
        || claim.receipt_key != env.receipt_key
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: saga.saga_id,
            detail: Cow::Borrowed(
                "active submission claim no longer matches live PostAsyncApprovalRecord",
            ),
        });
    }
    Ok(())
}

fn load_optional_submission_claim<T>(
    claims: &T,
    saga_id: B256,
) -> Result<Option<ActiveSubmissionClaimRecord>, BridgeError>
where
    T: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    let Some(guard) = claims
        .get(&saga_id.0)
        .map_err(|e| BridgeError::Storage(format!("submission_claims get failed: {e}")))?
    else {
        return Ok(None);
    };
    let rec = fast_json::decode_submission_claim(guard.value())
        .map_err(|e| BridgeError::Storage(format!("corrupt submission_claims record: {e}")))?;
    Ok(Some(rec))
}

fn ensure_no_unexpired_submission_claim(
    claims: &mut redb::Table<'_, &[u8; 32], &[u8]>,
    meta: &mut redb::Table<'_, &str, u64>,
    saga_id: B256,
    current_state: SagaState,
    attempted: &'static str,
    now_unix_secs: u64,
) -> Result<(), BridgeError> {
    if let Some(active) = load_optional_submission_claim(claims, saga_id)? {
        if !active.bound_tx_hashes.is_empty() {
            return Err(BridgeError::IllegalSagaTransition {
                saga_id,
                from: current_state,
                attempted,
                detail: Cow::Borrowed(
                    "bound submission claim with signed destination tx hashes cannot be cleared or invalidated after approval expiry; settle on-chain txs first",
                ),
            });
        }
        if now_unix_secs < active.approval_expires_at_unix_secs {
            return Err(BridgeError::IllegalSagaTransition {
                saga_id,
                from: current_state,
                attempted,
                detail: Cow::Borrowed(
                    "unexpired submission claim is actively in flight; cannot invalidate approval until released or expired",
                ),
            });
        }
        let _ = claims
            .remove(&saga_id.0)
            .map_err(|e| BridgeError::Storage(format!("submission_claims remove failed: {e}")))?;
        let claims_len = claims
            .len()
            .map_err(|e| BridgeError::Storage(format!("submission_claims len failed: {e}")))?;
        let _ = meta
            .insert(META_INDEXED_CLAIM_COUNT_KEY, claims_len)
            .map_err(|e| {
                BridgeError::Storage(format!("saga_meta claim_count insert failed: {e}"))
            })?;
    }
    Ok(())
}

/// Store-authoritative canonical receipt probe minted exclusively by
/// [`CrossChainSagaStore::probe_post_async_settlement_receipts`] (`R3-M1`).
///
/// Captures the store's own bound destination transaction hashes alongside their live canonical
/// RPC receipts fetched once via [`ErpcClient::get_receipts_canonical_batch`]. Because all fields
/// are private, callers can never forge or inject unverified receipts; they can inspect verified
/// receipts to confirm local execution journals and then pass the probe back to
/// [`CrossChainSagaStore::commit_probed_post_async_settled`] without issuing duplicate RPC calls.
#[derive(Debug)]
pub struct PostAsyncReceiptProbe {
    saga_id: B256,
    claim_id: B256,
    pre: SettlementPrecheck,
    receipts: BTreeMap<B256, Option<CanonicalReceipt>>,
}

impl PostAsyncReceiptProbe {
    /// Returns the owning saga ID verified by this probe.
    #[must_use]
    pub const fn saga_id(&self) -> B256 {
        self.saga_id
    }

    /// Returns the verified submission claim ID bound to this probe.
    #[must_use]
    pub const fn claim_id(&self) -> B256 {
        self.claim_id
    }

    /// Returns the destination chain recorded on the saga.
    #[must_use]
    pub const fn dst_chain(&self) -> Chain {
        self.pre.dst_chain
    }

    /// Returns `true` iff `tx_hash` was included in the store-authoritative batch receipt query.
    #[must_use]
    pub fn was_queried(&self, tx_hash: B256) -> bool {
        self.receipts.contains_key(&tx_hash)
    }

    /// Borrows the verified [`CanonicalReceipt`] for `tx_hash`, if mined and canonical.
    #[must_use]
    pub fn receipt(&self, tx_hash: B256) -> Option<&CanonicalReceipt> {
        self.receipts.get(&tx_hash).and_then(Option::as_ref)
    }
}

fn verify_probed_settlement_slots(
    saga_id: B256,
    pre: &SettlementPrecheck,
    receipts: &BTreeMap<B256, Option<CanonicalReceipt>>,
) -> Result<(B256, B256, u64), BridgeError> {
    let mut last_tx_hash = B256::ZERO;
    let mut last_blk_hash = B256::ZERO;
    let mut max_blk_num = 0u64;
    for (idx, &primary_hash) in pre.bound_tx_hashes.iter().enumerate() {
        let replacements = pre
            .bound_replacement_tx_hashes
            .get(idx)
            .map_or(&[][..], Vec::as_slice);
        let mut matched_receipt: Option<(B256, SnapshotHeader)> = None;
        for &tx_hash in std::iter::once(&primary_hash).chain(replacements.iter()) {
            let Some(canonical) = receipts.get(&tx_hash).and_then(Option::as_ref) else {
                continue;
            };
            if !canonical.receipt.status() {
                return Err(BridgeError::Storage(format!(
                    "transaction {tx_hash} reverted onchain (status == 0)"
                )));
            }
            if canonical.receipt.from != pre.expected_sender {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id,
                    detail: Cow::Borrowed(
                        "destination receipt sender disagrees with REVM-attested expected_sender",
                    ),
                });
            }
            if canonical.header.block_number < pre.arrival_blk {
                return Err(BridgeError::ApprovalInvalid {
                    saga_id,
                    detail: Cow::Borrowed(
                        "destination receipt block_number precedes bridge arrival block height",
                    ),
                });
            }
            matched_receipt = Some((tx_hash, canonical.header));
            break;
        }
        let Some((settled_tx_hash, header)) = matched_receipt else {
            return Err(BridgeError::Storage(format!(
                "transaction receipt {primary_hash} not found on {}",
                pre.dst_chain
            )));
        };
        if header.block_number >= max_blk_num {
            max_blk_num = header.block_number;
            last_tx_hash = settled_tx_hash;
            last_blk_hash = header.block_hash;
        }
    }
    Ok((last_tx_hash, last_blk_hash, max_blk_num))
}

#[derive(Debug)]
struct SettlementPrecheck {
    dst_chain: Chain,
    arrival_blk: u64,
    expected_sender: Address,
    bound_tx_hashes: Vec<B256>,
    bound_replacement_tx_hashes: Vec<Vec<B256>>,
    bound_nonces: Vec<u64>,
}

async fn verify_bound_claim_failed_or_superseded(
    saga_id: B256,
    pre: &SettlementPrecheck,
    erpc: &ErpcClient,
) -> Result<(), BridgeError> {
    let mut any_reverted = false;
    let mut all_missing = true;
    let total_hashes = pre
        .bound_replacement_tx_hashes
        .iter()
        .fold(pre.bound_tx_hashes.len(), |acc, alts| {
            acc.saturating_add(alts.len())
        });
    if total_hashes > 0 {
        let mut all_hashes = Vec::with_capacity(total_hashes);
        all_hashes.extend(pre.bound_tx_hashes.iter().copied());
        for alts in &pre.bound_replacement_tx_hashes {
            all_hashes.extend(alts.iter().copied());
        }
        let receipts = erpc
            .get_receipts_canonical_batch(pre.dst_chain, &all_hashes)
            .await?;
        for tx_hash in all_hashes {
            if let Some(canonical) = receipts.get(&tx_hash).and_then(Option::as_ref) {
                all_missing = false;
                if canonical.receipt.from != pre.expected_sender {
                    return Err(BridgeError::ApprovalInvalid {
                        saga_id,
                        detail: Cow::Borrowed(
                            "destination receipt sender disagrees with REVM-attested expected_sender",
                        ),
                    });
                }
                if canonical.receipt.status() {
                    return Err(BridgeError::IllegalSagaTransition {
                        saga_id,
                        from: SagaState::PostAsyncApproved,
                        attempted: "reconcile_failed_bound_claim_to_hold",
                        detail: Cow::Borrowed(
                            "bound destination transaction succeeded onchain; settle or audit instead of releasing to hold",
                        ),
                    });
                }
                any_reverted = true;
            }
        }
    }
    if any_reverted {
        return Ok(());
    }
    let Some(max_nonce) = pre.bound_nonces.iter().copied().max() else {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: SagaState::PostAsyncApproved,
            attempted: "reconcile_failed_bound_claim_to_hold",
            detail: Cow::Borrowed(
                "bound destination transaction has not reverted and lacks bound_nonces for nonce-supersession proof",
            ),
        });
    };
    if !all_missing {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: SagaState::PostAsyncApproved,
            attempted: "reconcile_failed_bound_claim_to_hold",
            detail: Cow::Borrowed("bound destination bundle is still pending settlement"),
        });
    }
    let finalized_hdr = erpc
        .fetch_snapshot_header(pre.dst_chain, BlockNumberOrTag::Finalized)
        .await?;
    let finalized_nonce = erpc
        .get_transaction_count_pinned(&finalized_hdr, pre.expected_sender)
        .await?;
    if finalized_nonce <= max_nonce {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: SagaState::PostAsyncApproved,
            attempted: "reconcile_failed_bound_claim_to_hold",
            detail: Cow::Borrowed(
                "bound destination transaction is still pending (finalized sender nonce has not surpassed bound nonce)",
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod verify_bound_claim_receipt_batch_tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::{Address, B256, address};
    use hpm_domain::Chain;
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RpcError};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex as AsyncMutex;
    use url::Url;

    use super::{SettlementPrecheck, verify_bound_claim_failed_or_superseded};
    use crate::error::BridgeError;

    const EXPECTED_SENDER: Address = address!("0x1111111111111111111111111111111111111111");
    const WRONG_SENDER: Address = address!("0x9999999999999999999999999999999999999999");
    const RECIPIENT: Address = address!("0x2222222222222222222222222222222222222222");

    struct MockBatchRpcState {
        finalized_number: u64,
        finalized_nonce: u64,
        block_hashes: BTreeMap<u64, B256>,
        receipts: BTreeMap<B256, Value>,
        http_requests: AtomicUsize,
        receipt_rpc_calls: AtomicUsize,
    }

    impl MockBatchRpcState {
        fn new(finalized_number: u64, finalized_hash: B256, finalized_nonce: u64) -> Self {
            let mut block_hashes = BTreeMap::new();
            block_hashes.insert(finalized_number, finalized_hash);
            Self {
                finalized_number,
                finalized_nonce,
                block_hashes,
                receipts: BTreeMap::new(),
                http_requests: AtomicUsize::new(0),
                receipt_rpc_calls: AtomicUsize::new(0),
            }
        }
    }

    fn mock_block_json(number: u64, hash: B256) -> Value {
        json!({
            "number": format!("0x{number:x}"),
            "hash": format!("{hash:#x}"),
            "parentHash": "0x2222222222222222222222222222222222222222222222222222222222222222",
            "nonce": "0x0000000000000000",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "stateRoot": "0x3333333333333333333333333333333333333333333333333333333333333333",
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "miner": "0x0000000000000000000000000000000000000000",
            "difficulty": "0x0",
            "extraData": "0x",
            "size": "0x100",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x5208",
            "timestamp": "0x692a0000",
            "baseFeePerGas": "0x3b9aca00",
            "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
            "transactions": [],
            "uncles": []
        })
    }

    #[derive(Clone, Copy)]
    enum ReceiptOutcome {
        Succeeded,
        Reverted,
    }

    fn mock_receipt_json(
        tx_hash: B256,
        blk_hash: B256,
        blk_num: u64,
        sender: Address,
        outcome: ReceiptOutcome,
    ) -> Value {
        let status = match outcome {
            ReceiptOutcome::Succeeded => "0x1",
            ReceiptOutcome::Reverted => "0x0",
        };
        json!({
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "blockHash": format!("{blk_hash:#x}"),
            "blockNumber": format!("0x{blk_num:x}"),
            "from": format!("{sender:#x}"),
            "to": format!("{RECIPIENT:#x}"),
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x3b9aca00",
            "contractAddress": Value::Null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "type": "0x2",
            "status": status
        })
    }

    fn handle_single_rpc(req: &Value, state: &MockBatchRpcState) -> Value {
        let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req
            .get("params")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        match method {
            "eth_getTransactionReceipt" => {
                state.receipt_rpc_calls.fetch_add(1, Ordering::Relaxed);
                let result = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<B256>().ok())
                    .and_then(|hash| state.receipts.get(&hash).cloned())
                    .unwrap_or(Value::Null);
                json!({ "jsonrpc": "2.0", "id": id, "result": result })
            }
            "eth_getBlockByHash" => {
                let target = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<B256>().ok());
                let result = target
                    .and_then(|hash| {
                        state
                            .block_hashes
                            .iter()
                            .find_map(|(&num, &h)| (h == hash).then_some((num, h)))
                    })
                    .map_or(Value::Null, |(num, hash)| mock_block_json(num, hash));
                json!({ "jsonrpc": "2.0", "id": id, "result": result })
            }
            "eth_getBlockByNumber" => {
                let tag = params
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or("finalized");
                let num = match tag {
                    "finalized" | "safe" | "latest" => state.finalized_number,
                    hex_num => u64::from_str_radix(hex_num.trim_start_matches("0x"), 16)
                        .unwrap_or(state.finalized_number),
                };
                let result = state
                    .block_hashes
                    .get(&num)
                    .copied()
                    .map_or(Value::Null, |hash| mock_block_json(num, hash));
                json!({ "jsonrpc": "2.0", "id": id, "result": result })
            }
            "eth_getTransactionCount" => {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": format!("0x{:x}", state.finalized_nonce)
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unsupported method {method}") }
            }),
        }
    }

    async fn read_http_body(socket: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut content_length = 0usize;
        loop {
            let n = socket.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(tmp.get(..n)?);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos.saturating_add(4);
                header_end = Some(end);
                let headers = String::from_utf8_lossy(buf.get(..pos)?);
                for line in headers.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end {
                let body_end = end.saturating_add(content_length);
                if buf.len() >= body_end {
                    return Some(buf.get(end..body_end)?.to_vec());
                }
            }
        }
        None
    }

    async fn spawn_mock_rpc(state: Arc<AsyncMutex<MockBatchRpcState>>) -> ErpcClient {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local_addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    while let Some(body) = read_http_body(&mut socket).await {
                        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let resp = {
                            let guard = st.lock().await;
                            guard.http_requests.fetch_add(1, Ordering::Relaxed);
                            match &parsed {
                                Value::Array(items) => Value::Array(
                                    items
                                        .iter()
                                        .map(|item| handle_single_rpc(item, &guard))
                                        .collect(),
                                ),
                                _ => handle_single_rpc(&parsed, &guard),
                            }
                        };
                        let payload = resp.to_string();
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        if socket.write_all(http_resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).expect("valid url");
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("erpc config");
        ErpcClient::new(cfg).expect("erpc client")
    }

    fn make_tx_hash(tag: u8, idx: u8) -> B256 {
        let mut raw = [0u8; 32];
        raw[0] = tag;
        raw[31] = idx;
        B256::from(raw)
    }

    fn make_10x2_precheck() -> SettlementPrecheck {
        let bound_tx_hashes: Vec<B256> = (1u8..=10).map(|i| make_tx_hash(0xA0, i)).collect();
        let bound_replacement_tx_hashes: Vec<Vec<B256>> = (1u8..=10)
            .map(|i| vec![make_tx_hash(0xB1, i), make_tx_hash(0xB2, i)])
            .collect();
        let bound_nonces: Vec<u64> = (10u64..20).collect();
        SettlementPrecheck {
            dst_chain: Chain::Base,
            arrival_blk: 1_000,
            expected_sender: EXPECTED_SENDER,
            bound_tx_hashes,
            bound_replacement_tx_hashes,
            bound_nonces,
        }
    }

    #[tokio::test]
    async fn batch_10tx_x_2rep_reverted_collapses_32_to_2_http_requests() {
        let blk_num = 1_005u64;
        let blk_hash = B256::repeat_byte(0xD1);
        let state = Arc::new(AsyncMutex::new(MockBatchRpcState::new(
            blk_num, blk_hash, 15,
        )));
        let pre = make_10x2_precheck();
        let reverted_hash = pre
            .bound_replacement_tx_hashes
            .get(9)
            .and_then(|alts| alts.get(1))
            .copied()
            .expect("10th slot has 2nd replacement");
        state.lock().await.receipts.insert(
            reverted_hash,
            mock_receipt_json(
                reverted_hash,
                blk_hash,
                blk_num,
                EXPECTED_SENDER,
                ReceiptOutcome::Reverted,
            ),
        );

        let erpc = spawn_mock_rpc(Arc::clone(&state)).await;
        verify_bound_claim_failed_or_superseded(B256::repeat_byte(0x55), &pre, &erpc)
            .await
            .expect("reverted replacement receipt allows recovery");

        let guard = state.lock().await;
        assert_eq!(
            guard.http_requests.load(Ordering::Relaxed),
            2,
            "10 primary + 20 replacement hashes must collapse to 2 HTTP requests (receipt batch + canonicality batch)"
        );
        assert_eq!(
            guard.receipt_rpc_calls.load(Ordering::Relaxed),
            30,
            "all 30 unique hashes must be queried inside the batch"
        );
    }

    async fn run_precedence_case(
        pre: &SettlementPrecheck,
        entries: &[(B256, Address, ReceiptOutcome)],
    ) -> BridgeError {
        let blk_num = 2_000u64;
        let blk_hash = B256::repeat_byte(0xD2);
        let state = Arc::new(AsyncMutex::new(MockBatchRpcState::new(
            blk_num, blk_hash, 10,
        )));
        {
            let mut guard = state.lock().await;
            for &(tx_hash, sender, outcome) in entries {
                guard.receipts.insert(
                    tx_hash,
                    mock_receipt_json(tx_hash, blk_hash, blk_num, sender, outcome),
                );
            }
        }
        let erpc = spawn_mock_rpc(state).await;
        verify_bound_claim_failed_or_superseded(B256::repeat_byte(0x56), pre, &erpc)
            .await
            .expect_err("precedence case must fail")
    }

    #[tokio::test]
    async fn preserves_exact_primary_then_replacement_error_precedence() {
        let p0 = make_tx_hash(0x10, 1);
        let p1 = make_tx_hash(0x10, 2);
        let r0 = make_tx_hash(0x20, 1);
        let r1 = make_tx_hash(0x20, 2);
        let pre = SettlementPrecheck {
            dst_chain: Chain::Base,
            arrival_blk: 1_990,
            expected_sender: EXPECTED_SENDER,
            bound_tx_hashes: vec![p0, p1],
            bound_replacement_tx_hashes: vec![vec![r0], vec![r1]],
            bound_nonces: vec![5, 6],
        };

        // Case 1: primary[0] wrong sender precedes primary[1] succeeded.
        let err1 = run_precedence_case(
            &pre,
            &[
                (p0, WRONG_SENDER, ReceiptOutcome::Succeeded),
                (p1, EXPECTED_SENDER, ReceiptOutcome::Succeeded),
            ],
        )
        .await;
        assert!(
            matches!(err1, BridgeError::ApprovalInvalid { .. }),
            "expected ApprovalInvalid sender mismatch, got {err1:?}"
        );

        // Case 2: primary[0] succeeded precedes replacement[0] wrong sender (primary-before-replacement order!).
        let err2 = run_precedence_case(
            &pre,
            &[
                (p0, EXPECTED_SENDER, ReceiptOutcome::Succeeded),
                (r0, WRONG_SENDER, ReceiptOutcome::Reverted),
            ],
        )
        .await;
        assert!(
            matches!(err2, BridgeError::IllegalSagaTransition { .. }),
            "expected primary succeeded IllegalSagaTransition ahead of replacement sender mismatch, got {err2:?}"
        );

        // Case 3: primary[0] reverted, replacement[0] wrong sender precedes replacement[1] succeeded.
        let err3 = run_precedence_case(
            &pre,
            &[
                (p0, EXPECTED_SENDER, ReceiptOutcome::Reverted),
                (r0, WRONG_SENDER, ReceiptOutcome::Reverted),
                (r1, EXPECTED_SENDER, ReceiptOutcome::Succeeded),
            ],
        )
        .await;
        assert!(
            matches!(err3, BridgeError::ApprovalInvalid { .. }),
            "expected replacement ApprovalInvalid ahead of later succeeded replacement, got {err3:?}"
        );

        // Case 4: primary[0] reverted, replacement[0] succeeded -> IllegalSagaTransition.
        let err4 = run_precedence_case(
            &pre,
            &[
                (p0, EXPECTED_SENDER, ReceiptOutcome::Reverted),
                (r0, EXPECTED_SENDER, ReceiptOutcome::Succeeded),
            ],
        )
        .await;
        assert!(
            matches!(err4, BridgeError::IllegalSagaTransition { .. }),
            "expected replacement succeeded IllegalSagaTransition, got {err4:?}"
        );
    }

    #[tokio::test]
    async fn maps_zero_tx_hash_to_rpc_invalid_receipt_error() {
        let blk_num = 2_000u64;
        let blk_hash = B256::repeat_byte(0xD2);
        let saga_id = B256::repeat_byte(0x56);
        let state = Arc::new(AsyncMutex::new(MockBatchRpcState::new(
            blk_num, blk_hash, 10,
        )));
        let erpc = spawn_mock_rpc(Arc::clone(&state)).await;
        let pre_zero = SettlementPrecheck {
            dst_chain: Chain::Base,
            arrival_blk: 1_990,
            expected_sender: EXPECTED_SENDER,
            bound_tx_hashes: vec![B256::ZERO],
            bound_replacement_tx_hashes: Vec::new(),
            bound_nonces: vec![5],
        };
        let err_zero = verify_bound_claim_failed_or_superseded(saga_id, &pre_zero, &erpc)
            .await
            .expect_err("zero hash must fail");
        assert!(
            matches!(
                err_zero,
                BridgeError::Rpc(RpcError::InvalidReceipt {
                    tx_hash,
                    ..
                }) if tx_hash.is_zero()
            ),
            "expected BridgeError::Rpc(InvalidReceipt), got {err_zero:?}"
        );
    }

    #[tokio::test]
    async fn superseded_batch_path_uses_three_http_requests_and_rejects_pending() {
        let blk_num = 3_000u64;
        let blk_hash = B256::repeat_byte(0xD3);
        let saga_id = B256::repeat_byte(0x57);
        let pre = make_10x2_precheck(); // max_nonce = 19

        // Finalized nonce 20 > 19 -> superseded succeeds in 3 HTTP requests (1 batch + header + nonce).
        let state_sup = Arc::new(AsyncMutex::new(MockBatchRpcState::new(
            blk_num, blk_hash, 20,
        )));
        let erpc_sup = spawn_mock_rpc(Arc::clone(&state_sup)).await;
        verify_bound_claim_failed_or_superseded(saga_id, &pre, &erpc_sup)
            .await
            .expect("superseded nonce allows recovery");
        assert_eq!(
            state_sup.lock().await.http_requests.load(Ordering::Relaxed),
            3,
            "superseded 30-hash batch must issue exactly 3 HTTP requests (batch receipts + finalized header + pinned nonce)"
        );

        // Finalized nonce 19 <= 19 -> still pending fails closed.
        let state_pend = Arc::new(AsyncMutex::new(MockBatchRpcState::new(
            blk_num, blk_hash, 19,
        )));
        let erpc_pend = spawn_mock_rpc(Arc::clone(&state_pend)).await;
        let err = verify_bound_claim_failed_or_superseded(saga_id, &pre, &erpc_pend)
            .await
            .expect_err("unsuperseded pending bundle must fail");
        assert!(
            matches!(err, BridgeError::IllegalSagaTransition { .. }),
            "expected IllegalSagaTransition when pending, got {err:?}"
        );
        assert_eq!(
            state_pend
                .lock()
                .await
                .http_requests
                .load(Ordering::Relaxed),
            3
        );
    }

    #[tokio::test]
    async fn empty_hashes_fast_path_skips_receipt_http_calls() {
        let blk_num = 4_000u64;
        let blk_hash = B256::repeat_byte(0xD4);
        let saga_id = B256::repeat_byte(0x58);

        // No hashes and no bound_nonces -> fails before ANY HTTP request!
        let state_no_bounds = Arc::new(AsyncMutex::new(MockBatchRpcState::new(
            blk_num, blk_hash, 10,
        )));
        let erpc_no_bounds = spawn_mock_rpc(Arc::clone(&state_no_bounds)).await;
        let pre_empty_no_nonce = SettlementPrecheck {
            dst_chain: Chain::Base,
            arrival_blk: 3_990,
            expected_sender: EXPECTED_SENDER,
            bound_tx_hashes: Vec::new(),
            bound_replacement_tx_hashes: Vec::new(),
            bound_nonces: Vec::new(),
        };
        let err =
            verify_bound_claim_failed_or_superseded(saga_id, &pre_empty_no_nonce, &erpc_no_bounds)
                .await
                .expect_err("missing hashes and nonces must fail");
        assert!(matches!(err, BridgeError::IllegalSagaTransition { .. }));
        assert_eq!(
            state_no_bounds
                .lock()
                .await
                .http_requests
                .load(Ordering::Relaxed),
            0,
            "empty hashes with no bound_nonces must issue 0 HTTP requests"
        );

        // No hashes with superseded nonce -> skips receipt RPC completely (0 receipt calls, 2 HTTP reqs).
        let state_superseded = Arc::new(AsyncMutex::new(MockBatchRpcState::new(
            blk_num, blk_hash, 10,
        )));
        let erpc_superseded = spawn_mock_rpc(Arc::clone(&state_superseded)).await;
        let pre_empty_with_nonce = SettlementPrecheck {
            dst_chain: Chain::Base,
            arrival_blk: 3_990,
            expected_sender: EXPECTED_SENDER,
            bound_tx_hashes: Vec::new(),
            bound_replacement_tx_hashes: Vec::new(),
            bound_nonces: vec![9],
        };
        verify_bound_claim_failed_or_superseded(saga_id, &pre_empty_with_nonce, &erpc_superseded)
            .await
            .expect("empty hashes with superseded nonce passes");
        let guard = state_superseded.lock().await;
        assert_eq!(
            guard.receipt_rpc_calls.load(Ordering::Relaxed),
            0,
            "empty hashes must issue 0 receipt RPC calls"
        );
        assert_eq!(
            guard.http_requests.load(Ordering::Relaxed),
            2,
            "empty hashes superseded check issues only finalized header + pinned nonce"
        );
    }
}

struct AuthenticatedBundleEnvelopes {
    exec_id: ExecutionId,
    chain: Chain,
    sender: Address,
    sealed_bundle_digest: B256,
    total_bundle_txs: u32,
    tx_hashes: Vec<B256>,
    nonces: Vec<u64>,
}

fn authenticate_bundle_signed_envelopes_once(
    context_saga_id: B256,
    bundle: &LoweredBundle,
    signed_raw_txs: &[Vec<u8>],
) -> Result<AuthenticatedBundleEnvelopes, BridgeError> {
    bundle
        .validate_sealed_invariants()
        .map_err(|_| BridgeError::ApprovalInvalid {
            saga_id: context_saga_id,
            detail: Cow::Borrowed("bundle failed sealed invariant validation during claim bind"),
        })?;
    let total_bundle_txs = u32::try_from(bundle.transactions.len()).unwrap_or(0);
    if total_bundle_txs == 0 || signed_raw_txs.len() != bundle.transactions.len() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: context_saga_id,
            detail: Cow::Borrowed(
                "signed_raw_txs length disagrees with LoweredBundle transaction count",
            ),
        });
    }
    let sealed_bundle_digest = bundle.transactions_digest();
    if sealed_bundle_digest.is_zero() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: context_saga_id,
            detail: Cow::Borrowed("sealed_bundle_digest cannot be zero"),
        });
    }
    let mut tx_hashes = Vec::with_capacity(bundle.transactions.len());
    let mut nonces = Vec::with_capacity(bundle.transactions.len());
    for (sealed, raw) in bundle.transactions.iter().zip(signed_raw_txs.iter()) {
        let tx_hash = authenticate_single_signed_envelope(context_saga_id, bundle, sealed, raw)?;
        tx_hashes.push(tx_hash);
        nonces.push(sealed.nonce);
    }
    validate_bound_tx_hashes_slice(context_saga_id, total_bundle_txs, &tx_hashes)?;
    Ok(AuthenticatedBundleEnvelopes {
        exec_id: bundle.compute_execution_id(),
        chain: bundle.chain,
        sender: bundle.sender,
        sealed_bundle_digest,
        total_bundle_txs,
        tx_hashes,
        nonces,
    })
}

fn validate_claim_record_matches_auth(
    claim: &ActiveSubmissionClaimRecord,
    auth: &AuthenticatedBundleEnvelopes,
) -> Result<(), BridgeError> {
    if claim.total_bundle_txs != auth.total_bundle_txs
        || claim.sealed_bundle_digest.is_zero()
        || claim.exec_id != auth.exec_id
        || claim.dst_asset.chain != auth.chain
        || claim.expected_sender != auth.sender
        || claim.sealed_bundle_digest != auth.sealed_bundle_digest
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id: claim.saga_id,
            detail: Cow::Borrowed(
                "LoweredBundle or signed_raw_txs disagrees with sealed submission claim",
            ),
        });
    }
    Ok(())
}

fn validate_unique_claim_batch_against_bundle(
    claims_to_bind: &[&BoundarySubmissionClaim],
    auth: &AuthenticatedBundleEnvelopes,
) -> Result<(), BridgeError> {
    let mut seen: BTreeSet<B256> = BTreeSet::new();
    for &claim in claims_to_bind {
        if !seen.insert(claim.saga_id()) {
            return Err(BridgeError::ApprovalInvalid {
                saga_id: claim.saga_id(),
                detail: Cow::Borrowed("duplicate saga_id in atomic submission claim batch"),
            });
        }
        validate_claim_record_matches_auth(&claim.inner, auth)?;
    }
    Ok(())
}

fn stage_bound_claim_update(
    stored: &mut ActiveSubmissionClaimRecord,
    authenticated_hashes: &[B256],
    authenticated_nonces: &[u64],
) -> Result<Option<Vec<u8>>, BridgeError> {
    if stored.bound_tx_hashes.is_empty() {
        stored.bound_tx_hashes = Vec::from(authenticated_hashes);
        stored.bound_nonces = Vec::from(authenticated_nonces);
        stored.envelopes_authenticated = true;
        Ok(Some(serialize_json(stored)))
    } else if stored.bound_tx_hashes.as_slice() != authenticated_hashes {
        Err(BridgeError::ApprovalInvalid {
            saga_id: stored.saga_id,
            detail: Cow::Borrowed(
                "submission claim already bound to a different transaction hash set",
            ),
        })
    } else if stored.envelopes_authenticated && !stored.bound_nonces.is_empty() {
        Ok(None)
    } else {
        stored.envelopes_authenticated = true;
        if stored.bound_nonces.is_empty() {
            stored.bound_nonces = Vec::from(authenticated_nonces);
        }
        Ok(Some(serialize_json(stored)))
    }
}

fn authenticate_signed_bundle_envelopes_for_record(
    claim: &ActiveSubmissionClaimRecord,
    bundle: &LoweredBundle,
    signed_raw_txs: &[Vec<u8>],
) -> Result<Vec<B256>, BridgeError> {
    let auth = authenticate_bundle_signed_envelopes_once(claim.saga_id, bundle, signed_raw_txs)?;
    validate_claim_record_matches_auth(claim, &auth)?;
    Ok(auth.tx_hashes)
}

fn authenticate_single_signed_envelope(
    saga_id: B256,
    bundle: &LoweredBundle,
    sealed: &hpm_execution_ir::SealedTxEnvelope,
    raw_eip2718: &[u8],
) -> Result<B256, BridgeError> {
    if raw_eip2718.is_empty() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("empty signed EIP-2718 transaction buffer"),
        });
    }
    let mut cursor = raw_eip2718;
    let signed = Signed::<TxEip1559>::eip2718_decode(&mut cursor).map_err(|_| {
        BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("failed decoding signed EIP-1559 envelope for claim bind"),
        }
    })?;
    if !cursor.is_empty() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("trailing bytes after signed EIP-1559 envelope"),
        });
    }
    let recovered_sender = signed
        .recover_signer()
        .map_err(|_| BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("ECDSA signer recovery failed on signed EIP-1559 envelope"),
        })?;
    let tx_hash = keccak256(raw_eip2718);
    let (tx, _sig, cached_hash) = signed.into_parts();
    if tx_hash != cached_hash
        || tx_hash.is_zero()
        || recovered_sender != bundle.sender
        || tx.chain_id != bundle.chain.chain_id().0
        || tx.nonce != sealed.nonce
        || tx.to != TxKind::Call(sealed.to)
        || tx.value != sealed.value
        || tx.input.as_ref() != sealed.data.as_ref()
        || tx.gas_limit != bundle.gas_limit
        || tx.max_fee_per_gas != bundle.max_fee_per_gas
        || tx.max_priority_fee_per_gas != bundle.max_priority_fee_per_gas
        || !tx.access_list.0.is_empty()
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "signed EIP-1559 envelope disagrees with sealed LoweredBundle transaction or sender",
            ),
        });
    }
    Ok(tx_hash)
}

fn authenticate_fee_bump_replacement_envelope(
    saga_id: B256,
    bundle: &LoweredBundle,
    tx_index: u32,
    expected_tx_envelope_hash: B256,
    raw_eip2718: &[u8],
) -> Result<B256, BridgeError> {
    bundle
        .validate_sealed_invariants()
        .map_err(|_| BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("bundle failed sealed invariant validation during fee-bump bind"),
        })?;
    let idx = usize::try_from(tx_index).map_err(|_| BridgeError::ApprovalInvalid {
        saga_id,
        detail: Cow::Borrowed("tx_index exceeds usize"),
    })?;
    let Some(sealed) = bundle.transactions.get(idx) else {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("tx_index out of bounds for LoweredBundle"),
        });
    };
    if sealed.tx_digest(bundle.chain, bundle.sender) != expected_tx_envelope_hash {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "LoweredBundle tx_envelope_hash disagrees with journaled expected_tx_envelope_hash",
            ),
        });
    }
    if raw_eip2718.is_empty() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("empty signed EIP-2718 replacement transaction buffer"),
        });
    }
    let mut cursor = raw_eip2718;
    let signed = Signed::<TxEip1559>::eip2718_decode(&mut cursor).map_err(|_| {
        BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("failed decoding signed EIP-1559 replacement envelope"),
        }
    })?;
    if !cursor.is_empty() {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("trailing bytes after signed EIP-1559 replacement envelope"),
        });
    }
    let recovered_sender = signed
        .recover_signer()
        .map_err(|_| BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("ECDSA signer recovery failed on signed EIP-1559 replacement"),
        })?;
    let tx_hash = keccak256(raw_eip2718);
    let (tx, _sig, cached_hash) = signed.into_parts();
    if tx_hash != cached_hash
        || tx_hash.is_zero()
        || recovered_sender != bundle.sender
        || tx.chain_id != bundle.chain.chain_id().0
        || tx.nonce != sealed.nonce
        || tx.to != TxKind::Call(sealed.to)
        || tx.value != sealed.value
        || tx.input.as_ref() != sealed.data.as_ref()
        || tx.gas_limit != bundle.gas_limit
        || tx.max_fee_per_gas == 0
        || tx.max_priority_fee_per_gas > tx.max_fee_per_gas
        || !tx.access_list.0.is_empty()
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "fee-bump replacement envelope alters sealed payload, sender, nonce, gas_limit, or chain",
            ),
        });
    }
    Ok(tx_hash)
}

fn validate_bound_tx_hashes_slice(
    saga_id: B256,
    total_bundle_txs: u32,
    tx_hashes: &[B256],
) -> Result<(), BridgeError> {
    let expected_len = usize::try_from(total_bundle_txs).unwrap_or(0);
    if total_bundle_txs == 0 || tx_hashes.len() != expected_len {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "bound destination tx hashes must match REVM-attested total_bundle_txs exactly",
            ),
        });
    }
    let mut seen: BTreeSet<B256> = BTreeSet::new();
    for &tx_hash in tx_hashes {
        if tx_hash.is_zero() || !seen.insert(tx_hash) {
            return Err(BridgeError::ApprovalInvalid {
                saga_id,
                detail: Cow::Borrowed(
                    "bound destination tx hashes must be non-zero and pairwise distinct",
                ),
            });
        }
    }
    Ok(())
}

fn validate_settlement_commit_ready<TR, TC>(
    saga: &SagaRecord,
    receipt_res: &TR,
    claims: &TC,
    claim_id: B256,
    confirmed_block_number: u64,
) -> Result<(U256, ActiveSubmissionClaimRecord), BridgeError>
where
    TR: ReadableTable<&'static [u8; 32], &'static [u8]>,
    TC: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    let saga_id = saga.saga_id;
    if saga.needs_reverification() || !saga.source_receipt_verified {
        return Err(BridgeError::LegacySagaNeedsReverification { saga_id });
    }
    if saga.state != SagaState::PostAsyncApproved {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "verify_and_commit_post_async_settled",
            detail: Cow::Borrowed("settlement requires PostAsyncApproved state"),
        });
    }
    if !saga.post_async_spent.is_zero() {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "verify_and_commit_post_async_settled",
            detail: Cow::Borrowed("post-async proceeds already spent"),
        });
    }
    if let Some(arrived_blk) = saga.dst_block_number
        && confirmed_block_number < arrived_blk
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "settlement destination block_number precedes bridge arrival block height",
            ),
        });
    }
    let Some(receipt_key) = saga.reserved_receipt_key else {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "verify_and_commit_post_async_settled",
            detail: Cow::Borrowed("NoUnreservedSpend: missing reserved receipt"),
        });
    };
    verify_global_receipt_ownership(receipt_res, receipt_key, saga_id)?;

    let Some(appr) = saga.post_async_approval else {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("missing active PostAsyncApprovalRecord"),
        });
    };
    if appr.spend_amt.is_zero() || appr.spend_amt > saga.verified_delivered_amount {
        return Err(BridgeError::InsufficientDeliveredCredit {
            saga_id,
            requested_spend: appr.spend_amt,
            verified_delivered: saga.verified_delivered_amount,
        });
    }
    let Some(active_claim) = load_optional_submission_claim(claims, saga_id)? else {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "cannot settle saga without an active store-backed submission claim",
            ),
        });
    };
    if active_claim.claim_id != claim_id
        || active_claim.exec_id != appr.exec_id
        || active_claim.expected_sender.is_zero()
        || active_claim.sealed_bundle_digest.is_zero()
        || active_claim.approval_version != appr.version
        || active_claim.approved_spend_amount != appr.spend_amt
        || active_claim.certified_debit_amount != appr.spend_amt
        || active_claim.claim_id != active_claim.compute_claim_id()
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "active submission claim disagrees with settlement claim_id, execution, or approved spend",
            ),
        });
    }
    validate_bound_tx_hashes_slice(
        saga_id,
        active_claim.total_bundle_txs,
        &active_claim.bound_tx_hashes,
    )?;
    if !active_claim.envelopes_authenticated {
        return Err(BridgeError::LegacySagaNeedsReverification { saga_id });
    }
    Ok((appr.spend_amt, active_claim))
}

fn validate_legacy_reauth_claim_record<TR, TC>(
    saga: &SagaRecord,
    receipt_res: &TR,
    claims: &TC,
    claim_id: B256,
) -> Result<ActiveSubmissionClaimRecord, BridgeError>
where
    TR: ReadableTable<&'static [u8; 32], &'static [u8]>,
    TC: ReadableTable<&'static [u8; 32], &'static [u8]>,
{
    let saga_id = saga.saga_id;
    if saga.needs_reverification() || !saga.source_receipt_verified {
        return Err(BridgeError::LegacySagaNeedsReverification { saga_id });
    }
    if saga.state != SagaState::PostAsyncApproved || !saga.post_async_spent.is_zero() {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "reauthenticate_legacy_claim_envelopes",
            detail: Cow::Borrowed(
                "legacy claim reauthentication requires unsettled PostAsyncApproved state",
            ),
        });
    }
    let Some(receipt_key) = saga.reserved_receipt_key else {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "reauthenticate_legacy_claim_envelopes",
            detail: Cow::Borrowed("NoUnreservedSpend: missing reserved receipt"),
        });
    };
    verify_global_receipt_ownership(receipt_res, receipt_key, saga_id)?;
    let Some(appr) = saga.post_async_approval else {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("missing active PostAsyncApprovalRecord"),
        });
    };
    if appr.spend_amt.is_zero() || appr.spend_amt > saga.verified_delivered_amount {
        return Err(BridgeError::InsufficientDeliveredCredit {
            saga_id,
            requested_spend: appr.spend_amt,
            verified_delivered: saga.verified_delivered_amount,
        });
    }
    let Some(stored) = load_optional_submission_claim(claims, saga_id)? else {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed("no active submission claim found in store to reauthenticate"),
        });
    };
    if stored.claim_id != claim_id
        || stored.claim_id != stored.compute_claim_id()
        || stored.saga_id != saga_id
        || stored.boundary_id != saga.boundary_id
        || stored.receipt_key != receipt_key
        || stored.exec_id != appr.exec_id
        || stored.expected_sender.is_zero()
        || stored.total_bundle_txs == 0
        || stored.sealed_bundle_digest.is_zero()
        || stored.simulation_outcome_digest.is_zero()
        || stored.approval_version != appr.version
        || stored.approval_expires_at_unix_secs != appr.expires_at_unix_secs
        || stored.approved_spend_amount != appr.spend_amt
        || stored.certified_debit_amount != appr.spend_amt
        || stored.dst_asset != saga.expected_dst_asset
        || stored.recipient != saga.recipient
    {
        return Err(BridgeError::ApprovalInvalid {
            saga_id,
            detail: Cow::Borrowed(
                "persisted submission claim disagrees with saga, approval, or claim_id",
            ),
        });
    }
    validate_bound_tx_hashes_slice(saga_id, stored.total_bundle_txs, &stored.bound_tx_hashes)?;
    Ok(stored)
}

fn audit_submission_claim_row(
    claim: &ActiveSubmissionClaimRecord,
    sagas: &[(B256, SagaAudit)],
) -> Result<(), BridgeError> {
    if claim.claim_id != claim.compute_claim_id() {
        return Err(BridgeError::Storage(format!(
            "submission_claims row for saga {} has corrupted claim_id",
            claim.saga_id
        )));
    }
    let Some(saga) = audit_saga_by_id(sagas, claim.saga_id) else {
        return Err(BridgeError::Storage(format!(
            "submission_claims references missing saga {}",
            claim.saga_id
        )));
    };
    if saga.state != SagaState::PostAsyncApproved {
        return Err(BridgeError::Storage(format!(
            "submission_claims row exists for saga {} in non-PostAsyncApproved state {:?}",
            claim.saga_id, saga.state
        )));
    }
    if saga.reserved_receipt_key != Some(claim.receipt_key) {
        return Err(BridgeError::Storage(format!(
            "submission_claims row for saga {} disagrees on reserved_receipt_key",
            claim.saga_id
        )));
    }
    Ok(())
}

fn load_optional_receipt_res(
    receipt_res: &redb::Table<'_, &[u8; 32], &[u8]>,
    receipt_key: B256,
) -> Result<Option<ReceiptReservationRecord>, BridgeError> {
    let Some(guard) = receipt_res
        .get(&receipt_key.0)
        .map_err(|e| BridgeError::Storage(format!("receipt_res get failed: {e}")))?
    else {
        return Ok(None);
    };
    let rec = fast_json::decode_receipt_reservation(guard.value())
        .map_err(|e| BridgeError::Storage(format!("corrupt receipt_res record: {e}")))?;
    Ok(Some(rec))
}

fn handle_existing_receipt_cas(
    sagas: &mut redb::Table<'_, &[u8; 32], &[u8]>,
    indexes: &mut SagaIndexWriteTables<'_>,
    saga: &mut SagaRecord,
    existing: ReceiptReservationRecord,
    saga_id: B256,
    now_unix_secs: u64,
) -> Result<ReservationCasOutcome, BridgeError> {
    if existing.owner_saga_id == saga_id {
        return Ok(ReservationCasOutcome::AlreadyReservedBySelf(
            ReservationGrant {
                saga_id,
                receipt_key: existing.receipt_key,
                verified_delivered_amount: existing.verified_delivered_amount,
                dst_block_hash: existing.dst_block_hash,
                dst_block_number: existing.dst_block_number,
            },
        ));
    }
    if !matches!(
        saga.state,
        SagaState::SourceConfirmed
            | SagaState::DestFillObserved
            | SagaState::DestReorged
            | SagaState::TimeoutReconcile
            | SagaState::NeedsManualRelay
            | SagaState::DuplicateSuperseded
    ) {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "observe_receipt_claimed_by_other_saga",
            detail: Cow::Borrowed("cannot transition to DuplicateSuperseded from current state"),
        });
    }
    if saga.reserved_receipt_key.is_some() {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "observe_receipt_claimed_by_other_saga",
            detail: Cow::Borrowed("saga already owns a reserved receipt; cannot supersede"),
        });
    }
    let prev = (saga.boundary_id, saga.state);
    saga.state = SagaState::DuplicateSuperseded;
    saga.superseded_by = Some(existing.owner_saga_id);
    saga.updated_at_unix_secs = now_unix_secs;
    let saga_bytes = serialize_json(saga);
    put_saga_and_sync_indexes(sagas, indexes, Some(prev), saga, saga_bytes.as_slice())?;
    Ok(ReservationCasOutcome::SupersededBy {
        winner_saga_id: existing.owner_saga_id,
    })
}

fn claim_vacant_receipt_cas(
    sagas: &mut redb::Table<'_, &[u8; 32], &[u8]>,
    receipt_res: &mut redb::Table<'_, &[u8; 32], &[u8]>,
    indexes: &mut SagaIndexWriteTables<'_>,
    saga: &mut SagaRecord,
    arrival: &VerifiedArrival,
    saga_id: B256,
    now_unix_secs: u64,
) -> Result<ReservationCasOutcome, BridgeError> {
    if !matches!(
        saga.state,
        SagaState::SourceConfirmed
            | SagaState::DestFillObserved
            | SagaState::DestReorged
            | SagaState::TimeoutReconcile
            | SagaState::NeedsManualRelay
    ) {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "finalize_and_reserve_credit",
            detail: Cow::Borrowed(
                "saga state is ineligible for credit reservation (e.g. Refunded or Created)",
            ),
        });
    }
    if saga.reserved_receipt_key.is_some() || saga.reserve_count != 0 {
        return Err(BridgeError::IllegalSagaTransition {
            saga_id,
            from: saga.state,
            attempted: "finalize_and_reserve_credit",
            detail: Cow::Borrowed("AtMostOnceReservation: saga already reserved credit"),
        });
    }

    let res_record = ReceiptReservationRecord {
        receipt_key: arrival.receipt_key(),
        owner_saga_id: saga_id,
        claim_count: 1,
        protocol: arrival.protocol(),
        dst_block_hash: arrival.dst_block_hash(),
        dst_block_number: arrival.dst_block_number(),
        verified_delivered_amount: arrival.delivered_amount(),
        reserved_at_unix_secs: now_unix_secs,
    };
    let res_bytes = serialize_json(&res_record);
    receipt_res
        .insert(&arrival.receipt_key().0, res_bytes.as_slice())
        .map_err(|e| BridgeError::Storage(format!("receipt_res insert failed: {e}")))?;
    let receipt_count = receipt_res
        .len()
        .map_err(|e| BridgeError::Storage(format!("receipt_res len failed: {e}")))?;
    let _ = indexes
        .meta
        .insert(META_INDEXED_RECEIPT_COUNT_KEY, receipt_count)
        .map_err(|e| BridgeError::Storage(format!("saga_meta receipt_count insert failed: {e}")))?;

    let prev = (saga.boundary_id, saga.state);
    saga.state = SagaState::CreditReserved;
    saga.reserved_receipt_key = Some(arrival.receipt_key());
    saga.reserve_count = 1;
    saga.verified_delivered_amount = arrival.delivered_amount();
    saga.dst_block_hash = Some(arrival.dst_block_hash());
    saga.dst_block_number = Some(arrival.dst_block_number());
    saga.updated_at_unix_secs = now_unix_secs;
    let saga_bytes = serialize_json(saga);
    put_saga_and_sync_indexes(sagas, indexes, Some(prev), saga, saga_bytes.as_slice())?;

    Ok(ReservationCasOutcome::Reserved(ReservationGrant {
        saga_id,
        receipt_key: arrival.receipt_key(),
        verified_delivered_amount: arrival.delivered_amount(),
        dst_block_hash: arrival.dst_block_hash(),
        dst_block_number: arrival.dst_block_number(),
    }))
}

fn audit_receipt_row(
    rec: &ReceiptReservationRecord,
    sagas: &[(B256, SagaAudit)],
) -> Result<(), BridgeError> {
    if rec.claim_count != 1 {
        return Err(BridgeError::Storage(format!(
            "AtMostOnceReservation violated: receipt {} has claim_count {}",
            rec.receipt_key, rec.claim_count
        )));
    }
    let Some(owner) = audit_saga_by_id(sagas, rec.owner_saga_id) else {
        return Err(BridgeError::Storage(format!(
            "receipt {} references missing owner saga {}",
            rec.receipt_key, rec.owner_saga_id
        )));
    };
    if owner.reserved_receipt_key != Some(rec.receipt_key) {
        return Err(BridgeError::Storage(format!(
            "receipt {} owner {} disagrees on reserved_receipt_key",
            rec.receipt_key, rec.owner_saga_id
        )));
    }
    Ok(())
}

// redb supplies strictly increasing keys. A malformed value may contain a different
// id or repeat an earlier one. Preserve BTreeMap insertion semantics for those rows.
fn order_audit_rows<T>(rows: &mut Vec<(B256, T)>) {
    if !rows.is_sorted_by(|a, b| a.0 < b.0) {
        rows.sort_by_key(|(key, _)| *key);
        rows.dedup_by(|next, prev| {
            if next.0 != prev.0 {
                return false;
            }
            std::mem::swap(next, prev);
            true
        });
    }
}

fn audit_saga_by_id(sagas: &[(B256, SagaAudit)], id: B256) -> Option<&SagaAudit> {
    let index = sagas.binary_search_by_key(&id, |(key, _)| *key).ok()?;
    sagas.get(index).map(|(_, saga)| saga)
}

// Keep only the evidence used by the later checks. Decode every field first, then
// report errors in the original order (receipts, claims, sagas, indexes, metadata).
struct SagaAudit {
    boundary_id: BoundaryId,
    protocol: BridgeProtocol,
    strategy: AsyncExecutionStrategy,
    pre_async_executed: bool,
    state: SagaState,
    has_nonce_lease: bool,
    reserved_receipt_key: Option<B256>,
    reserve_count: u32,
    spend: SpendAudit,
}

#[derive(PartialEq, Eq)]
enum SpendAudit {
    None,
    WithoutApproval,
    AmountMismatch,
    Approved,
}

impl From<&SagaRecord> for SagaAudit {
    fn from(row: &SagaRecord) -> Self {
        let amount = row.post_async_spent;
        let spend = if amount.is_zero() {
            SpendAudit::None
        } else if let Some(approval) = row.post_async_approval {
            if amount != approval.spend_amt || amount > row.verified_delivered_amount {
                SpendAudit::AmountMismatch
            } else {
                SpendAudit::Approved
            }
        } else {
            SpendAudit::WithoutApproval
        };
        Self {
            boundary_id: row.boundary_id,
            protocol: row.protocol,
            strategy: row.strategy,
            pre_async_executed: row.pre_async_executed,
            state: row.state,
            has_nonce_lease: row.source_nonce_lease_digest.is_some(),
            reserved_receipt_key: row.reserved_receipt_key,
            reserve_count: row.reserve_count,
            spend,
        }
    }
}

struct ReceiptAudit {
    owner_saga_id: B256,
    claimed: bool,
}

fn audit_saga_row(
    saga_id: B256,
    saga: &SagaAudit,
    receipts: &mut [(B256, ReceiptAudit)],
) -> Result<(), BridgeError> {
    if saga.strategy == AsyncExecutionStrategy::SequentialSourceFirst && saga.pre_async_executed {
        return Err(BridgeError::Storage(format!(
            "SequentialModeIsolation violated for saga {saga_id}"
        )));
    }
    if saga.state != SagaState::Created && !saga.has_nonce_lease {
        return Err(BridgeError::Storage(format!(
            "JournalBeforeBroadcast violated for saga {saga_id}"
        )));
    }
    if saga.reserve_count > 1 {
        return Err(BridgeError::Storage(format!(
            "AtMostOnceReservation violated: saga {} reserve_count {}",
            saga_id, saga.reserve_count
        )));
    }
    if let Some(rk) = saga.reserved_receipt_key {
        if saga.reserve_count != 1 {
            return Err(BridgeError::Storage(format!(
                "saga {saga_id} holds receipt {rk} with reserve_count != 1"
            )));
        }
        let Some((_, res_rec)) = receipts
            .binary_search_by_key(&rk, |(k, _)| *k)
            .ok()
            .and_then(|i| receipts.get_mut(i))
        else {
            return Err(BridgeError::Storage(format!(
                "saga {saga_id} references missing receipt_res entry {rk}"
            )));
        };
        if res_rec.owner_saga_id != saga_id {
            return Err(BridgeError::Storage(format!(
                "cross-saga ownership mismatch on receipt {rk}"
            )));
        }
        if std::mem::replace(&mut res_rec.claimed, true) {
            let prev = res_rec.owner_saga_id;
            return Err(BridgeError::Storage(format!(
                "cross-saga duplicate reservation on receipt {rk}: {prev} and {saga_id}"
            )));
        }
    }
    if saga.state == SagaState::Refunded {
        if saga.protocol == BridgeProtocol::CctpV2 {
            return Err(BridgeError::Storage(format!(
                "CCTP v2 saga {saga_id} illegally in Refunded state"
            )));
        }
        if saga.reserved_receipt_key.is_some() || saga.spend != SpendAudit::None {
            return Err(BridgeError::Storage(format!(
                "RefundAndReservationExclusive violated for saga {saga_id}"
            )));
        }
    }
    if saga.spend != SpendAudit::None {
        let Some(rk) = saga.reserved_receipt_key else {
            return Err(BridgeError::Storage(format!(
                "NoUnreservedSpend violated: saga {saga_id} spent without receipt"
            )));
        };
        if saga.spend == SpendAudit::WithoutApproval {
            return Err(BridgeError::Storage(format!(
                "AuthorizedBroadcastOnly violated: saga {saga_id} spent without approval"
            )));
        }
        if saga.spend == SpendAudit::AmountMismatch {
            return Err(BridgeError::Storage(format!(
                "NoUnreservedSpend amount mismatch for saga {saga_id} on receipt {rk}"
            )));
        }
    }
    Ok(())
}

impl CrossChainSagaStore {
    /// Opens an ephemeral in-memory [`CrossChainSagaStore`] backed by `redb`'s
    /// [`InMemoryBackend`](redb::backends::InMemoryBackend) with all primary and secondary index
    /// tables initialized identically to [`CrossChainSagaStore::open`].
    ///
    /// Intended for high-throughput stateless simulations, property tests, and ephemeral dry runs
    /// that exercise the same `redb` ACID transaction and TLA+ invariant semantics without
    /// per-transaction filesystem `fdatasync` overhead. Production execution paths must continue
    /// to use [`CrossChainSagaStore::open`] for crash-durable persistence.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Storage`] on in-memory `redb` creation or table initialization
    /// failure.
    pub fn open_in_memory() -> Result<Self, BridgeError> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(|e| {
                BridgeError::Storage(format!("failed opening in-memory saga redb: {e}"))
            })?;
        let mut write_txn = db
            .begin_write()
            .map_err(|e| BridgeError::Storage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| BridgeError::Storage(format!("set_durability failed: {e}")))?;
        init_and_backfill_tables(&write_txn)?;
        write_txn
            .commit()
            .map_err(|e| BridgeError::Storage(format!("initial saga commit failed: {e}")))?;
        Ok(Self {
            db,
            write_epoch: AtomicU64::new(1),
        })
    }
}

#[cfg(test)]
mod write_epoch_tests {
    use alloy_primitives::{B256, U256, address};
    use hpm_domain::{AssetId, AsyncExecutionStrategy, BoundaryId, Chain, ExecutionId};
    use tempfile::TempDir;

    use super::{CreateSagaRequest, CrossChainSagaStore, SourceBroadcastRecord};
    use crate::adapters::BridgeProtocol;

    fn sample_create_req(saga_id: B256) -> CreateSagaRequest {
        let wallet = address!("0x1111111111111111111111111111111111111111");
        let emitter = address!("0x2222222222222222222222222222222222222222");
        let usdc = AssetId::erc20(
            Chain::Base,
            address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        );
        CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(1),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: wallet,
            recipient: wallet,
            expected_src_emitter: emitter,
            expected_dst_asset: usdc,
            expected_dst_emitter: emitter,
            expected_source_bridge_id: None,
            amount_in: U256::from(10_000u64),
            min_amount_out: U256::from(9_900u64),
            fill_deadline_unix_secs: 1_800_000_000,
            sla_timeout_unix_secs: 1_800_003_600,
            now_unix_secs: 1_795_000_000,
        }
    }

    #[test]
    fn open_in_memory_matches_on_disk_round_trip_and_invariants() {
        let tmp = TempDir::new().expect("temp dir");
        let disk = CrossChainSagaStore::open(tmp.path().join("parity.redb")).expect("open disk");
        let mem = CrossChainSagaStore::open_in_memory().expect("open in-memory");

        assert_eq!(mem.write_epoch(), disk.write_epoch());
        assert!(disk.verify_store_invariants().is_ok());
        assert!(mem.verify_store_invariants().is_ok());
        assert_eq!(
            mem.list_active_sagas().expect("mem active"),
            disk.list_active_sagas().expect("disk active")
        );

        let saga_a = B256::repeat_byte(0x41);
        let saga_b = B256::repeat_byte(0x42);
        let created_disk_a = disk
            .create_saga(sample_create_req(saga_a))
            .expect("disk create a");
        let created_mem_a = mem
            .create_saga(sample_create_req(saga_a))
            .expect("mem create a");
        assert_eq!(created_mem_a, created_disk_a);
        assert!(disk.create_saga(sample_create_req(saga_a)).is_err());
        assert!(mem.create_saga(sample_create_req(saga_a)).is_err());

        let _ = disk
            .create_saga(sample_create_req(saga_b))
            .expect("disk create b");
        let _ = mem
            .create_saga(sample_create_req(saga_b))
            .expect("mem create b");
        assert_eq!(
            mem.list_active_sagas().expect("mem active after create"),
            disk.list_active_sagas().expect("disk active after create")
        );

        let broadcast = SourceBroadcastRecord {
            source_exec_id: ExecutionId(B256::repeat_byte(0x19)),
            approval_expires_at_unix_secs: 1_800_000_000,
            source_nonce_lease_digest: B256::repeat_byte(0x29),
            source_tx_hash: B256::repeat_byte(0x39),
            now_unix_secs: 1_795_000_120,
        };
        let bcast_disk = disk
            .record_source_broadcasted(saga_a, broadcast)
            .expect("disk broadcast");
        let bcast_mem = mem
            .record_source_broadcasted(saga_a, broadcast)
            .expect("mem broadcast");
        assert_eq!(bcast_mem, bcast_disk);
        assert!(disk.verify_store_invariants().is_ok());
        assert!(mem.verify_store_invariants().is_ok());

        let failed_disk = disk
            .record_source_failed(saga_a, "reverted onchain", 1_795_000_240)
            .expect("disk fail");
        let failed_mem = mem
            .record_source_failed(saga_a, "reverted onchain", 1_795_000_240)
            .expect("mem fail");
        assert_eq!(failed_mem, failed_disk);

        assert_eq!(mem.write_epoch(), disk.write_epoch());
        assert_eq!(
            mem.load_saga(saga_a).expect("mem load a"),
            disk.load_saga(saga_a).expect("disk load a")
        );
        assert_eq!(
            mem.load_saga(saga_b).expect("mem load b"),
            disk.load_saga(saga_b).expect("disk load b")
        );
        assert_eq!(
            mem.list_active_sagas().expect("mem final active"),
            disk.list_active_sagas().expect("disk final active")
        );
        assert!(disk.verify_store_invariants().is_ok());
        assert!(mem.verify_store_invariants().is_ok());
    }

    #[test]
    fn write_epoch_advances_monotonically_on_mutations_and_is_stable_across_reads() {
        let tmp = TempDir::new().expect("temp dir");
        let store = CrossChainSagaStore::open(tmp.path().join("epoch.redb")).expect("open store");
        let e0 = store.write_epoch();
        assert!(e0 >= 1, "initial write_epoch must be non-zero");

        assert!(
            store.verify_store_invariants().is_ok(),
            "empty store invariants must pass"
        );
        assert!(
            store.list_active_sagas().expect("list active").is_empty(),
            "empty store must list 0 active sagas"
        );
        assert_eq!(
            store.write_epoch(),
            e0,
            "read-only operations must leave write_epoch unchanged"
        );

        let saga_id = B256::repeat_byte(0xAA);
        let _ = store
            .create_saga(sample_create_req(saga_id))
            .expect("create saga");
        let e1 = store.write_epoch();
        assert!(e1 > e0, "create_saga must bump write_epoch");

        assert!(
            store.create_saga(sample_create_req(saga_id)).is_err(),
            "duplicate saga creation must fail"
        );
        assert_eq!(
            store.write_epoch(),
            e1,
            "aborted write transaction must not advance write_epoch"
        );

        let _ = store
            .record_source_broadcasted(
                saga_id,
                SourceBroadcastRecord {
                    source_exec_id: ExecutionId(B256::repeat_byte(0x11)),
                    approval_expires_at_unix_secs: 1_800_000_000,
                    source_nonce_lease_digest: B256::repeat_byte(0x22),
                    source_tx_hash: B256::repeat_byte(0x33),
                    now_unix_secs: 1_795_000_100,
                },
            )
            .expect("record broadcast");
        let e2 = store.write_epoch();
        assert!(e2 > e1, "record_source_broadcasted must bump write_epoch");

        let _ = store
            .record_source_failed(saga_id, "reverted onchain", 1_795_000_200)
            .expect("record failed");
        let e3 = store.write_epoch();
        assert!(e3 > e2, "record_source_failed must bump write_epoch");
        assert!(
            store
                .list_active_sagas()
                .expect("list after fail")
                .is_empty(),
            "terminal SourceFailed saga must no longer appear in active sagas"
        );
        assert!(
            store.load_saga(saga_id).expect("load saga").is_some(),
            "load_saga must still return terminal saga"
        );
        assert_eq!(
            store.write_epoch(),
            e3,
            "subsequent reads must keep write_epoch constant"
        );
    }
}

#[cfg(test)]
mod rollback_drift_tests {
    use alloy_primitives::address;

    use super::*;

    const TEST_SENDER: Address = address!("0x1111111111111111111111111111111111111111");
    const TEST_RECIPIENT: Address = address!("0x2222222222222222222222222222222222222222");
    const TEST_SRC_EMITTER: Address = address!("0x3333333333333333333333333333333333333333");
    const TEST_DST_EMITTER: Address = address!("0x4444444444444444444444444444444444444444");
    const TEST_DST_TOKEN: Address = address!("0x5555555555555555555555555555555555555555");

    fn build_saga_record(
        saga_id: B256,
        boundary_id: BoundaryId,
        state: SagaState,
        receipt_key: Option<B256>,
    ) -> SagaRecord {
        let reserved = receipt_key.is_some();
        SagaRecord {
            schema_version: CURRENT_SAGA_SCHEMA_VERSION,
            saga_id,
            boundary_id,
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            pre_async_executed: false,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: TEST_SENDER,
            recipient: TEST_RECIPIENT,
            expected_src_emitter: TEST_SRC_EMITTER,
            expected_dst_asset: AssetId::erc20(Chain::Base, TEST_DST_TOKEN),
            expected_dst_emitter: TEST_DST_EMITTER,
            expected_source_bridge_id: None,
            source_receipt_verified: true,
            amount_in: U256::from(10_000_000u64),
            min_amount_out: U256::from(9_900_000u64),
            fill_deadline_unix_secs: 2_000,
            sla_timeout_unix_secs: 3_000,
            state,
            source_exec_id: Some(ExecutionId(B256::repeat_byte(0x11))),
            source_nonce_lease_digest: Some(B256::repeat_byte(0x22)),
            source_tx_hash: Some(B256::repeat_byte(0x33)),
            source_block_hash: Some(B256::repeat_byte(0x44)),
            source_block_number: Some(21_000_000),
            observed_receipt_key: receipt_key,
            observed_dst_block_hash: reserved.then_some(B256::repeat_byte(0x55)),
            observed_dst_block_number: reserved.then_some(64_000_000),
            reserved_receipt_key: receipt_key,
            reserve_count: u32::from(reserved),
            verified_delivered_amount: if reserved {
                U256::from(9_950_000u64)
            } else {
                U256::ZERO
            },
            dst_block_hash: reserved.then_some(B256::repeat_byte(0x55)),
            dst_block_number: reserved.then_some(64_000_000),
            superseded_by: None,
            post_async_approval: None,
            post_async_approval_version: 0,
            post_async_spent: U256::ZERO,
            post_async_tx_hash: None,
            post_async_block_hash: None,
            post_async_block_number: None,
            refund_tx_hash: None,
            status_note: None,
            created_at_unix_secs: 1_000,
            updated_at_unix_secs: 1_050,
        }
    }

    #[test]
    fn audit_checks_receipts_before_spend_and_keeps_the_last_row_for_a_repeated_id() {
        let store = CrossChainSagaStore::open_in_memory().expect("store");
        let id = B256::repeat_byte(0x51);
        let key = B256::repeat_byte(0x72);
        let mut saga = build_saga_record(id, BoundaryId(1), SagaState::Settled, Some(key));
        let mut receipt = ReceiptReservationRecord {
            receipt_key: key,
            owner_saga_id: id,
            claim_count: 2,
            protocol: saga.protocol,
            dst_block_hash: B256::repeat_byte(0x55),
            dst_block_number: 64_000_000,
            verified_delivered_amount: saga.verified_delivered_amount,
            reserved_at_unix_secs: 1_050,
        };
        let txn = store.db.begin_write().expect("write");
        {
            let mut sagas = txn.open_table(BRIDGE_SAGAS_TABLE).expect("sagas");
            let first = serde_json::to_vec(&saga).expect("first");
            let _ = sagas.insert(&id.0, first.as_slice()).expect("first row");
            saga.post_async_spent = U256::from(9);
            saga.post_async_approval = Some(PostAsyncApprovalRecord {
                version: 1,
                exec_id: ExecutionId(B256::repeat_byte(0x66)),
                spend_amt: U256::from(8),
                expires_at_unix_secs: 1_900,
                approved_at_unix_secs: 1_100,
            });
            let last = serde_json::to_vec(&saga).expect("last");
            let _ = sagas
                .insert(&[0x99; 32], last.as_slice())
                .expect("repeated id");
        }
        txn.commit().expect("commit sagas");
        for expected in ["AtMostOnceReservation", "NoUnreservedSpend amount mismatch"] {
            let txn = store.db.begin_write().expect("write receipt");
            {
                let mut table = txn.open_table(RECEIPT_RES_TABLE).expect("receipts");
                let bytes = serde_json::to_vec(&receipt).expect("receipt");
                let _ = table.insert(&key.0, bytes.as_slice()).expect("insert");
            }
            txn.commit().expect("commit receipt");
            let error = store
                .verify_store_invariants()
                .expect_err("invalid history");
            assert!(error.to_string().contains(expected), "{error}");
            receipt.claim_count = 1;
        }
    }

    fn seed_store_with_terminal_history_and_target(
        path: &Path,
        terminal_count: u32,
        target_saga: &SagaRecord,
        receipt_key: B256,
    ) {
        let db = Database::create(path).expect("raw create");
        let wtxn = db.begin_write().expect("begin write");
        {
            let mut sagas = wtxn.open_table(BRIDGE_SAGAS_TABLE).expect("sagas");
            let mut receipts = wtxn.open_table(RECEIPT_RES_TABLE).expect("receipts");
            for idx in 0..terminal_count {
                let id = keccak256([b"hist-term".as_slice(), &idx.to_be_bytes()].concat());
                let rec = build_saga_record(
                    id,
                    BoundaryId(idx.saturating_add(1_000)),
                    SagaState::SourceFailed,
                    None,
                );
                let bytes = serde_json::to_vec(&rec).expect("encode hist");
                let _ = sagas.insert(&id.0, bytes.as_slice()).expect("insert hist");
            }
            let target_bytes = serde_json::to_vec(target_saga).expect("encode target");
            let _ = sagas
                .insert(&target_saga.saga_id.0, target_bytes.as_slice())
                .expect("insert target");
            let res = ReceiptReservationRecord {
                receipt_key,
                owner_saga_id: target_saga.saga_id,
                claim_count: 1,
                protocol: BridgeProtocol::AcrossV3,
                dst_block_hash: B256::repeat_byte(0x55),
                dst_block_number: 64_000_000,
                verified_delivered_amount: U256::from(9_950_000u64),
                reserved_at_unix_secs: 1_050,
            };
            let res_bytes = serde_json::to_vec(&res).expect("encode receipt");
            let _ = receipts
                .insert(&receipt_key.0, res_bytes.as_slice())
                .expect("insert receipt");
        }
        wtxn.commit().expect("commit raw seed");
        drop(db);

        // First open backfills all secondary indexes cleanly (including `live_sagas_fp_index`).
        let store = CrossChainSagaStore::open(path).expect("initial indexed open");
        store.verify_store_invariants().expect("initial invariants");
        let rtxn = store.db.begin_read().expect("read");
        assert!(
            !check_needs_index_init_or_backfill(&rtxn).expect("warm check"),
            "warm store must skip backfill on next open"
        );
        assert_eq!(
            rtxn.open_table(LIVE_SAGAS_FP_INDEX)
                .expect("live_fp")
                .len()
                .expect("len"),
            1,
            "strictly terminal historical sagas must not inflate live_sagas_fp_index"
        );
    }

    fn simulate_pre_index_approve_in_place(
        path: &Path,
        saga_id: B256,
        exec_id: ExecutionId,
        spend_amt: U256,
    ) {
        let db = Database::open(path).expect("raw open");
        let wtxn = db.begin_write().expect("raw write");
        {
            let mut sagas = wtxn.open_table(BRIDGE_SAGAS_TABLE).expect("sagas");
            let raw = sagas
                .get(&saga_id.0)
                .expect("get")
                .expect("target exists")
                .value()
                .to_vec();
            let mut saga: SagaRecord = serde_json::from_slice(&raw).expect("decode");
            saga.post_async_approval_version = saga.post_async_approval_version.saturating_add(1);
            saga.post_async_approval = Some(PostAsyncApprovalRecord {
                version: saga.post_async_approval_version,
                exec_id,
                spend_amt,
                expires_at_unix_secs: 1_900,
                approved_at_unix_secs: 1_100,
            });
            saga.state = SagaState::PostAsyncApproved;
            saga.updated_at_unix_secs = 1_100;
            let updated = serde_json::to_vec(&saga).expect("encode");
            let _ = sagas
                .insert(&saga_id.0, updated.as_slice())
                .expect("overwrite saga without updating indexes or meta");
        }
        wtxn.commit().expect("commit pre-index mutation");
    }

    #[test]
    fn reopen_detects_pre_index_credit_reserved_to_post_async_approved_with_unchanged_counts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rollback_credit_reserved_approve.redb");
        let saga_id = B256::repeat_byte(0xA1);
        let receipt_key = B256::repeat_byte(0xB1);
        let boundary = BoundaryId(88);
        let exec_id = ExecutionId(B256::repeat_byte(0xE8));
        let spend = U256::from(9_900_000u64);

        let target = build_saga_record(
            saga_id,
            boundary,
            SagaState::CreditReserved,
            Some(receipt_key),
        );
        seed_store_with_terminal_history_and_target(&path, 500, &target, receipt_key);

        // Simulate a pre-index writer transitioning `CreditReserved -> PostAsyncApproved` in-place
        // in `bridge_sagas` with ZERO changes to saga/receipt/claim/index cardinalities or meta.
        simulate_pre_index_approve_in_place(&path, saga_id, exec_id, spend);

        // Verify stale `saga_by_boundary` tag before reopen.
        {
            let db = Database::open(&path).expect("raw inspect");
            let rtxn = db.begin_read().expect("read");
            let by_boundary = rtxn
                .open_table(SAGA_BY_BOUNDARY_TABLE)
                .expect("by_boundary");
            assert_eq!(
                by_boundary
                    .get((boundary.0, saga_id.0))
                    .expect("get")
                    .map(|v| v.value()),
                Some(saga_state_tag(SagaState::CreditReserved)),
                "stale secondary index must still carry CreditReserved tag before reopen"
            );
        }

        // Reopen MUST detect the live-row fingerprint drift, rebuild indexes, and surface the
        // approved saga through `find_unique_approved_saga_for_boundary` / boundary verification!
        let reopened = CrossChainSagaStore::open(&path).expect("reopen detects drift");
        reopened
            .verify_store_invariants()
            .expect("rebuilt store satisfies all invariants");
        let verified = reopened
            .verify_live_post_async_boundary(boundary, exec_id, spend, 1_120)
            .expect("approved saga must be found via rebuilt saga_by_boundary index");
        assert_eq!(verified.saga_id, saga_id);
        assert_eq!(verified.boundary_id, boundary);
        assert_eq!(
            reopened.load_saga(saga_id).expect("load").map(|s| s.state),
            Some(SagaState::PostAsyncApproved)
        );

        // Subsequent warm open takes the fast read-only path (zero backfill needed).
        let rtxn = reopened.db.begin_read().expect("read");
        assert!(
            !check_needs_index_init_or_backfill(&rtxn).expect("warm reopen check"),
            "clean reopened store must stay on fast read-only path"
        );
    }

    #[test]
    fn reopen_detects_pre_index_custody_hold_to_post_async_approved_with_unchanged_counts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rollback_custody_hold_approve.redb");
        let saga_id = B256::repeat_byte(0xA2);
        let receipt_key = B256::repeat_byte(0xB2);
        let boundary = BoundaryId(89);
        let exec_id = ExecutionId(B256::repeat_byte(0xE9));
        let spend = U256::from(9_900_000u64);

        let target = build_saga_record(
            saga_id,
            boundary,
            SagaState::RecoverableCustodyHold,
            Some(receipt_key),
        );
        seed_store_with_terminal_history_and_target(&path, 500, &target, receipt_key);

        // `RecoverableCustodyHold` is absent from `active_sagas_index` and `saga_by_boundary`,
        // yet MUST remain tracked in `live_sagas_fp_index` so an in-place pre-index transition to
        // `PostAsyncApproved` is detected on reopen!
        simulate_pre_index_approve_in_place(&path, saga_id, exec_id, spend);

        let reopened = CrossChainSagaStore::open(&path).expect("reopen detects hold drift");
        reopened
            .verify_store_invariants()
            .expect("rebuilt store satisfies all invariants");
        assert_eq!(reopened.list_active_sagas().expect("active").len(), 1);
        let verified = reopened
            .verify_live_post_async_boundary(boundary, exec_id, spend, 1_120)
            .expect("re-approved custody-hold saga must be found via rebuilt saga_by_boundary");
        assert_eq!(verified.saga_id, saga_id);
    }
}

#[cfg(test)]
mod fast_json_parity_tests {
    use alloy_primitives::{Address, B256, U256, address};
    use hpm_domain::{AssetId, AsyncExecutionStrategy, BoundaryId, Chain, ExecutionId};
    use serde_json::{Map, Value};

    use super::{
        ActiveSubmissionClaimRecord, BridgeProtocol, PostAsyncApprovalRecord,
        ReceiptReservationRecord, SagaRecord, SagaState, SourceBridgeCorrelationId, fast_json,
        fast_json::FastJsonEncode as _,
    };

    const ALL_STATES: [SagaState; 15] = [
        SagaState::Created,
        SagaState::SourceBroadcasted,
        SagaState::SourceConfirmed,
        SagaState::SourceReorged,
        SagaState::SourceFailed,
        SagaState::TimeoutReconcile,
        SagaState::DestFillObserved,
        SagaState::DestReorged,
        SagaState::CreditReserved,
        SagaState::PostAsyncApproved,
        SagaState::Settled,
        SagaState::Refunded,
        SagaState::DuplicateSuperseded,
        SagaState::NeedsManualRelay,
        SagaState::RecoverableCustodyHold,
    ];

    #[derive(Clone, Copy)]
    enum FixtureKind {
        Minimal,
        Populated,
    }

    fn sample_saga(kind: FixtureKind) -> SagaRecord {
        let populated = matches!(kind, FixtureKind::Populated);
        let usdc_eth = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
        let usdc_base = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
        SagaRecord {
            schema_version: 2,
            saga_id: B256::repeat_byte(0x11),
            boundary_id: BoundaryId(7),
            protocol: BridgeProtocol::AcrossV3,
            strategy: if populated {
                AsyncExecutionStrategy::SequentialSourceFirst
            } else {
                AsyncExecutionStrategy::ParallelPreAsync
            },
            pre_async_executed: populated,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: usdc_eth,
            recipient: usdc_base,
            expected_src_emitter: Address::repeat_byte(0x33),
            expected_dst_asset: if populated {
                AssetId::erc20(Chain::Base, usdc_base)
            } else {
                AssetId::native(Chain::EthereumMainnet)
            },
            expected_dst_emitter: Address::repeat_byte(0x55),
            expected_source_bridge_id: populated.then_some(
                SourceBridgeCorrelationId::AcrossDepositId(U256::from(0x0123_4567_89ab_cdef_u64)),
            ),
            source_receipt_verified: populated,
            amount_in: if populated { U256::MAX } else { U256::ZERO },
            min_amount_out: U256::from(0x0fu64),
            fill_deadline_unix_secs: if populated { u64::MAX } else { 0 },
            sla_timeout_unix_secs: 1_760_007_200,
            state: SagaState::PostAsyncApproved,
            source_exec_id: populated.then_some(ExecutionId(B256::repeat_byte(0x61))),
            source_nonce_lease_digest: populated.then_some(B256::repeat_byte(0x62)),
            source_tx_hash: populated.then_some(B256::repeat_byte(0x63)),
            source_block_hash: populated.then_some(B256::repeat_byte(0x64)),
            source_block_number: populated.then_some(21_000_001),
            observed_receipt_key: populated.then_some(B256::repeat_byte(0x65)),
            observed_dst_block_hash: populated.then_some(B256::repeat_byte(0x66)),
            observed_dst_block_number: populated.then_some(25_000_002),
            reserved_receipt_key: populated.then_some(B256::repeat_byte(0x67)),
            reserve_count: u32::from(populated),
            verified_delivered_amount: U256::from(0x10u64),
            dst_block_hash: populated.then_some(B256::repeat_byte(0x68)),
            dst_block_number: populated.then_some(25_000_003),
            superseded_by: populated.then_some(B256::repeat_byte(0x69)),
            post_async_approval: populated.then_some(PostAsyncApprovalRecord {
                version: 3,
                exec_id: ExecutionId(B256::repeat_byte(0x71)),
                spend_amt: U256::from(4_990_000_000u64),
                expires_at_unix_secs: 1_760_010_000,
                approved_at_unix_secs: 1_760_001_000,
            }),
            post_async_approval_version: 3,
            post_async_spent: U256::from_limbs([0, 0, 1, 0]),
            post_async_tx_hash: populated.then_some(B256::repeat_byte(0x72)),
            post_async_block_hash: populated.then_some(B256::repeat_byte(0x73)),
            post_async_block_number: populated.then_some(25_000_004),
            refund_tx_hash: populated.then_some(B256::repeat_byte(0x74)),
            status_note: populated.then(|| String::from("settled clean")),
            created_at_unix_secs: 1_760_000_000,
            updated_at_unix_secs: 1_760_001_500,
        }
    }

    #[test]
    fn encode_and_decode_saga_record_parity_across_all_enums_u256_and_notes() {
        let correlations = [
            None,
            Some(SourceBridgeCorrelationId::AcrossDepositId(U256::ZERO)),
            Some(SourceBridgeCorrelationId::AcrossDepositId(U256::from(1u64))),
            Some(SourceBridgeCorrelationId::AcrossDepositId(U256::from(
                0x0fu64,
            ))),
            Some(SourceBridgeCorrelationId::AcrossDepositId(U256::from(
                0x10u64,
            ))),
            Some(SourceBridgeCorrelationId::AcrossDepositId(U256::MAX)),
            Some(SourceBridgeCorrelationId::CctpMessageNonce(
                B256::repeat_byte(0xA1),
            )),
            Some(SourceBridgeCorrelationId::StargateGuid(B256::repeat_byte(
                0xA2,
            ))),
            Some(SourceBridgeCorrelationId::CcipMessageId(B256::repeat_byte(
                0xA3,
            ))),
            Some(SourceBridgeCorrelationId::EverclearIntentId(
                B256::repeat_byte(0xA4),
            )),
            Some(SourceBridgeCorrelationId::RelayRequestId(
                B256::repeat_byte(0xA5),
            )),
            Some(SourceBridgeCorrelationId::HyperlaneMessageId(
                B256::repeat_byte(0xA6),
            )),
            Some(SourceBridgeCorrelationId::SuperchainMessageHash(
                B256::repeat_byte(0xA7),
            )),
            Some(SourceBridgeCorrelationId::OpStackMessageHash(
                B256::repeat_byte(0xA8),
            )),
        ];

        for kind in [FixtureKind::Minimal, FixtureKind::Populated] {
            for (idx, state) in ALL_STATES.iter().copied().enumerate() {
                let mut rec = sample_saga(kind);
                rec.state = state;
                rec.protocol = BridgeProtocol::ALL
                    .get(idx % BridgeProtocol::ALL.len())
                    .copied()
                    .expect("protocol index");
                rec.src_chain = Chain::ALL
                    .get(idx % Chain::ALL.len())
                    .copied()
                    .expect("src chain index");
                rec.dst_chain = Chain::ALL
                    .get(idx.saturating_add(1) % Chain::ALL.len())
                    .copied()
                    .expect("dst chain index");
                rec.expected_source_bridge_id = correlations
                    .get(idx % correlations.len())
                    .copied()
                    .expect("corr index");

                let fast = rec.encode_fast_json();
                let reference = serde_json::to_vec(&rec).expect("serde_json::to_vec");
                assert_eq!(fast, reference, "encode mismatch for state={state:?}");
                assert_eq!(
                    fast_json::try_decode_exact::<SagaRecord>(&fast),
                    Some(rec.clone()),
                    "strict fast-path decode must succeed for canonical row"
                );
                assert_eq!(
                    fast_json::decode_saga_record(&reference).expect("decode"),
                    rec
                );
            }
        }

        let notes = [
            "",
            "plain ascii",
            "utf8: € 🚀 日本語",
            "quote \" slash \\ controls \x08\x0c\n\r\t\x00\x01\x1f\x7f",
        ];
        for note in notes {
            let mut rec = sample_saga(FixtureKind::Populated);
            rec.status_note = Some(String::from(note));
            let fast = rec.encode_fast_json();
            let reference = serde_json::to_vec(&rec).expect("serde_json::to_vec");
            assert_eq!(fast, reference, "status_note encode mismatch for {note:?}");
            assert_eq!(
                fast_json::decode_saga_record(&fast).expect("decode status_note"),
                rec
            );
        }
    }

    #[test]
    fn encode_and_decode_receipt_and_claim_parity() {
        for (idx, &protocol) in BridgeProtocol::ALL.iter().enumerate() {
            let res = ReceiptReservationRecord {
                receipt_key: B256::repeat_byte(0x21),
                owner_saga_id: B256::repeat_byte(0x22),
                claim_count: 1,
                protocol,
                dst_block_hash: B256::repeat_byte(0x23),
                dst_block_number: u64::try_from(idx).unwrap_or(0),
                verified_delivered_amount: match idx % 4 {
                    0 => U256::ZERO,
                    1 => U256::from(15u64),
                    2 => U256::from(u64::MAX),
                    _ => U256::MAX,
                },
                reserved_at_unix_secs: 1_760_000_000,
            };
            let fast = res.encode_fast_json();
            let reference = serde_json::to_vec(&res).expect("serde_json receipt");
            assert_eq!(fast, reference, "receipt mismatch for {protocol:?}");
            assert_eq!(
                fast_json::try_decode_exact::<ReceiptReservationRecord>(&fast),
                Some(res)
            );
        }

        for empty in [true, false] {
            let claim = ActiveSubmissionClaimRecord {
                claim_id: B256::repeat_byte(0xC1),
                saga_id: B256::repeat_byte(0xC2),
                boundary_id: BoundaryId(4),
                receipt_key: B256::repeat_byte(0xC3),
                exec_id: ExecutionId(B256::repeat_byte(0xC4)),
                expected_sender: address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
                total_bundle_txs: if empty { 0 } else { 3 },
                sealed_bundle_digest: B256::repeat_byte(0xC5),
                bound_tx_hashes: if empty {
                    Vec::new()
                } else {
                    vec![B256::repeat_byte(0xE1), B256::repeat_byte(0xE2)]
                },
                bound_nonces: if empty {
                    Vec::new()
                } else {
                    vec![0, 1, u64::MAX]
                },
                bound_replacement_tx_hashes: if empty {
                    Vec::new()
                } else {
                    vec![
                        Vec::new(),
                        vec![B256::repeat_byte(0xE3), B256::repeat_byte(0xE4)],
                    ]
                },
                envelopes_authenticated: !empty,
                dst_asset: AssetId::erc20(
                    Chain::Base,
                    address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                ),
                recipient: address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
                verified_delivered_amount: U256::MAX,
                approved_spend_amount: U256::from(123_456u64),
                certified_debit_amount: U256::ZERO,
                simulation_outcome_digest: B256::repeat_byte(0xF1),
                approval_version: 2,
                approval_expires_at_unix_secs: 1_760_010_000,
                claimed_at_unix_secs: 1_760_001_000,
                dst_block_hash: B256::repeat_byte(0xF2),
                dst_block_number: 25_123_456,
            };
            let fast = claim.encode_fast_json();
            let reference = serde_json::to_vec(&claim).expect("serde_json claim");
            assert_eq!(fast, reference, "claim mismatch for empty={empty}");
            assert_eq!(
                fast_json::try_decode_exact::<ActiveSubmissionClaimRecord>(&fast),
                Some(claim)
            );
        }
    }

    #[test]
    fn decode_fallback_matches_serde_json_on_legacy_reordered_and_malformed_inputs() {
        let rec = sample_saga(FixtureKind::Populated);
        let canonical = rec.encode_fast_json();
        let pretty = serde_json::to_vec_pretty(&rec).expect("pretty");
        let mut with_ws = canonical.clone();
        with_ws.extend_from_slice(b" \n\t");
        let mut with_trailing = canonical.clone();
        with_trailing.extend_from_slice(b" garbage");

        // Reordered keys.
        let val = serde_json::to_value(&rec).expect("to_value");
        let map = val.as_object().expect("expected object").clone();
        let reversed: Map<String, Value> = map
            .iter()
            .rev()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let reordered = serde_json::to_vec(&Value::Object(reversed)).expect("reordered");

        // Legacy v1 missing #[serde(default)] fields.
        let mut legacy = map;
        for key in [
            "schema_version",
            "expected_src_emitter",
            "expected_dst_asset",
            "expected_dst_emitter",
            "expected_source_bridge_id",
            "source_receipt_verified",
        ] {
            let _ = legacy.remove(key);
        }
        let legacy_bytes = serde_json::to_vec(&Value::Object(legacy)).expect("legacy");

        // Leading-zero U256, leading-zero integer, bad checksum, truncated.
        let canonical_str = String::from_utf8(canonical).expect("utf8");
        let upper_u256 = canonical_str.replace("\"0x10\"", "\"0x0010\"").into_bytes();
        let leading_zero_int = canonical_str
            .replace("\"schema_version\":2", "\"schema_version\":02")
            .into_bytes();
        let bad_eip55 = canonical_str
            .replace(
                "833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            )
            .into_bytes();
        let truncated = canonical_str.as_bytes().get(..40).expect("prefix").to_vec();

        let cases: &[(&str, &[u8])] = &[
            ("pretty", &pretty),
            ("trailing_ws", &with_ws),
            ("trailing_garbage", &with_trailing),
            ("reordered", &reordered),
            ("legacy_v1", &legacy_bytes),
            ("leading_zero_u256", &upper_u256),
            ("leading_zero_int", &leading_zero_int),
            ("bad_eip55", &bad_eip55),
            ("truncated", &truncated),
            ("empty", b""),
        ];

        for &(label, raw) in cases {
            assert!(
                fast_json::try_decode_exact::<SagaRecord>(raw).is_none(),
                "case {label} must fall back instead of matching strict fast path"
            );
            let fast_res = fast_json::decode_saga_record(raw);
            let ref_res: Result<SagaRecord, _> = serde_json::from_slice(raw);
            assert_eq!(
                fast_res.is_ok(),
                ref_res.is_ok(),
                "Ok/Err mismatch on case {label}: fast={fast_res:?} ref={ref_res:?}"
            );
            if let (Ok(a), Ok(b)) = (fast_res, ref_res) {
                assert_eq!(a, b, "decoded value mismatch on case {label}");
            }
        }
    }
}

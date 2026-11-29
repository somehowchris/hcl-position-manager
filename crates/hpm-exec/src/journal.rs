//! Durable ACID `redb` Journal-Before-Broadcast & [`NonceLease`] manager (`SPEC-02 §4.3`,
//! `OFFCHAIN_EVM_DEVSECOPS §1.2`, `TM-19`).
//!
//! Atomically persists `(ExecutionId, tx_index, chain, sender, nonce, tx_envelope_hash,
//! state = ReservedPendingBroadcast)` with [`redb::Durability::Immediate`] BEFORE calling
//! `eth_sendRawTransaction`, preventing duplicate-nonce races and crash double-spends.

use std::borrow::Cow;
use std::fmt;
use std::path::Path;

use alloy_primitives::{Address, B256, U256};
use hpm_bridge::{BoundarySubmissionClaim, CrossChainSagaStore};
use hpm_domain::{BoundaryId, Chain, ExecutionId, SimulationCertificate};
use hpm_execution_ir::LoweredBundle;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::error::ExecError;
use crate::gate::verify_pre_broadcast_gate;
use crate::signer::{Eip1559FeeParams, verify_signed_tx_matches_sealed};

/// Current durable schema version persisted in [`JournalEntry::schema_version`] (`R2-M10`).
pub const CURRENT_JOURNAL_SCHEMA_VERSION: u32 = 2;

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

/// `redb` table mapping `[execution_id(32) || tx_index_be(4)]` -> canonical JSON [`JournalEntry`].
const EXECUTION_JOURNAL_TABLE: TableDefinition<'_, &[u8; 36], &[u8]> =
    TableDefinition::new("execution_journal");

/// `redb` table mapping `[chain_id_be(8) || sender(20) || nonce_be(8)]` -> canonical JSON
/// [`NonceLeaseRecord`].
const NONCE_LEASES_TABLE: TableDefinition<'_, &[u8; 36], &[u8]> =
    TableDefinition::new("nonce_leases");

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
}

/// Closed lifecycle states of a journaled transaction entry.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed execution journal transaction lifecycle ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    pub const fn is_pending_reconciliation(self) -> bool {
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
    /// Durable record schema version (`CURRENT_JOURNAL_SCHEMA_VERSION == 2`; legacy v1 rows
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
    #[serde(default)]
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
    /// Creation Unix timestamp in seconds.
    pub created_at_unix_secs: u64,
    /// Last state update Unix timestamp in seconds.
    pub updated_at_unix_secs: u64,
    /// Current durable journal state.
    pub state: TxJournalState,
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

/// Proof token returned when [`ExecutionJournal::reserve_nonce_and_journal_tx`] atomically commits
/// a `ReservedPendingBroadcast` entry + active nonce lease to disk (`Durability::Immediate`).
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

/// Input parameters for [`ExecutionJournal::reserve_nonce_and_journal_tx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveTxRequest {
    /// Owning bundle [`ExecutionId`].
    pub execution_id: ExecutionId,
    /// Transaction index within the bundle.
    pub tx_index: u32,
    /// Total sealed transactions in the owning bundle (`>= 1`, `tx_index < total_bundle_txs`).
    pub total_bundle_txs: u32,
    /// Target chain.
    pub chain: Chain,
    /// Sender EOA address.
    pub sender: Address,
    /// Exact transaction nonce to lease.
    pub nonce: u64,
    /// `SealedTxEnvelope::tx_digest(chain, sender)`.
    pub tx_envelope_hash: B256,
    /// Expected EIP-2718 transaction hash (`keccak256(raw_eip2718)`).
    pub raw_tx_digest: B256,
    /// Exact signed EIP-2718 raw RLP bytes persisted atomically BEFORE `eth_sendRawTransaction`
    /// (`M3`: enables deterministic crash-before-send resumption without stranding the nonce).
    pub raw_eip2718: Vec<u8>,
    /// Authenticated bundle / certificate expiration Unix timestamp in seconds (`R2-B1`).
    pub bundle_expires_at_unix_secs: u64,
    /// Authenticated effective approval expiration Unix timestamp (`<= bundle_expires_at`, `R2-B1`).
    pub approval_expires_at_unix_secs: u64,
    /// Bundle execution wave (`0` = pre-async, `>= 1` = post-async).
    pub wave: u16,
    /// Required upstream async boundary IDs.
    pub required_boundaries: Vec<BoundaryId>,
    /// Store-backed boundary submission claim references persisted for recovery & settlement.
    pub boundary_claim_refs: Vec<PersistedBoundaryClaimRef>,
    /// EIP-1559 `maxFeePerGas` in wei.
    pub max_fee_per_gas: u128,
    /// EIP-1559 `maxPriorityFeePerGas` in wei.
    pub max_priority_fee_per_gas: u128,
    /// Current Unix timestamp in seconds.
    pub now_unix_secs: u64,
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
        let mut write_txn = db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;
        {
            let _ = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal table failed: {e}"))
            })?;
            let _ = write_txn.open_table(NONCE_LEASES_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open nonce_leases table failed: {e}"))
            })?;
        }
        write_txn.commit().map_err(|e| {
            ExecError::JournalStorage(format!("initial journal commit failed: {e}"))
        })?;
        Ok(Self { db })
    }

    /// Atomically acquires a durable [`NonceLease`] for `(req.chain, req.sender, req.nonce)` AND
    /// persists `TxJournalState::ReservedPendingBroadcast` in a single `Durability::Immediate`
    /// `redb` write transaction BEFORE `eth_sendRawTransaction`.
    ///
    /// Rejects ANY conflicting active or already-confirmed nonce lease on `(chain, sender, nonce)`
    /// with [`ExecError::NonceLeaseConflict`] (`E8020`), and rejects duplicate `(execution_id,
    /// tx_index)` journal entries with [`ExecError::JournalTransitionError`].
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::NonceLeaseConflict`], [`ExecError::JournalTransitionError`], or
    /// [`ExecError::JournalStorage`].
    pub fn reserve_nonce_and_journal_tx(
        &self,
        req: ReserveTxRequest,
    ) -> Result<NonceLease, ExecError> {
        validate_reserve_tx_request(&req)?;
        let journal_key = encode_journal_key(req.execution_id, req.tx_index);
        let lease_key = encode_nonce_key(req.chain, req.sender, req.nonce);
        let lease_return = NonceLease {
            chain: req.chain,
            sender: req.sender,
            nonce: req.nonce,
            execution_id: req.execution_id,
            tx_index: req.tx_index,
            tx_envelope_hash: req.tx_envelope_hash,
            raw_tx_digest: req.raw_tx_digest,
        };

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| ExecError::JournalStorage(format!("begin_write failed: {e}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| ExecError::JournalStorage(format!("set_durability failed: {e}")))?;

        let should_commit = {
            let mut leases = write_txn
                .open_table(NONCE_LEASES_TABLE)
                .map_err(|e| ExecError::JournalStorage(format!("open nonce_leases failed: {e}")))?;
            let mut journal = write_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
                ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
            })?;

            match check_reserve_conflicts(&leases, &journal, &lease_key, &journal_key, &req)? {
                ReserveDecision::ResumeExistingPending => false,
                ReserveDecision::InsertNew => {
                    let (lease_bytes, entry_bytes) = serialize_initial_reserve_records(req)?;
                    leases
                        .insert(&lease_key, lease_bytes.as_slice())
                        .map_err(|e| {
                            ExecError::JournalStorage(format!("nonce_leases insert failed: {e}"))
                        })?;
                    journal
                        .insert(&journal_key, entry_bytes.as_slice())
                        .map_err(|e| {
                            ExecError::JournalStorage(format!(
                                "execution_journal insert failed: {e}"
                            ))
                        })?;
                    true
                }
            }
        };

        if should_commit {
            write_txn
                .commit()
                .map_err(|e| ExecError::JournalStorage(format!("reserve commit failed: {e}")))?;
        } else {
            write_txn
                .abort()
                .map_err(|e| ExecError::JournalStorage(format!("reserve abort failed: {e}")))?;
        }

        Ok(lease_return)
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
            if tx_hash != entry.raw_tx_digest {
                return Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index,
                    detail: Cow::Borrowed(
                        "broadcasted tx_hash disagrees with journaled raw_tx_digest",
                    ),
                });
            }
            match entry.state {
                TxJournalState::ReservedPendingBroadcast => {
                    entry.state = TxJournalState::Broadcasted { tx_hash };
                    entry.updated_at_unix_secs = now_unix_secs;
                    Ok(())
                }
                TxJournalState::Broadcasted { tx_hash: existing } if existing == tx_hash => Ok(()),
                _ => Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index,
                    detail: Cow::Borrowed("cannot mark_broadcasted from current state"),
                }),
            }
        })
    }

    /// Transitions a journaled entry to `Confirmed(block_hash, block_number)` and updates the
    /// associated nonce lease to [`LeaseStatus::ReleasedConfirmed`].
    ///
    /// Allowed from `ReservedPendingBroadcast` (crash immediately after send before marking
    /// broadcasted), `Broadcasted`, or `Reorged` (re-included on canonical branch).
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
            if confirmation.tx_hash != entry.raw_tx_digest {
                return Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index,
                    detail: Cow::Borrowed(
                        "confirmed tx_hash disagrees with journaled raw_tx_digest",
                    ),
                });
            }
            match entry.state {
                TxJournalState::ReservedPendingBroadcast
                | TxJournalState::Broadcasted { .. }
                | TxJournalState::Reorged { .. } => {
                    entry.state = TxJournalState::Confirmed {
                        tx_hash: confirmation.tx_hash,
                        block_hash: confirmation.block_hash,
                        block_number: confirmation.block_number,
                        execution_status: confirmation.execution_status,
                    };
                    entry.updated_at_unix_secs = confirmation.now_unix_secs;
                    lease.status = LeaseStatus::ReleasedConfirmed;
                    Ok(())
                }
                TxJournalState::Confirmed {
                    tx_hash: existing_tx,
                    block_hash: existing_blk,
                    block_number: existing_num,
                    execution_status: existing_status,
                } if existing_tx == confirmation.tx_hash
                    && existing_blk == confirmation.block_hash
                    && existing_num == confirmation.block_number
                    && existing_status == confirmation.execution_status =>
                {
                    Ok(())
                }
                _ => Err(ExecError::JournalTransitionError {
                    execution_id,
                    tx_index,
                    detail: Cow::Borrowed("cannot mark_confirmed from current state"),
                }),
            }
        })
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
    /// to `Replaced`, strictly enforcing the `>= 12.5%` checked integer EIP-1559 fee bump rule
    /// (`replacement_max_fee_per_gas * 8 >= current_max_fee_per_gas * 9`) and releasing the lease
    /// as [`LeaseStatus::ReleasedReplaced`].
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
            let min_required = min_replacement_fee_bump(entry.max_fee_per_gas)?;
            if replacement_max_fee_per_gas < min_required {
                return Err(ExecError::FeeBumpInsufficient {
                    current_max_fee: entry.max_fee_per_gas,
                    replacement_max_fee: replacement_max_fee_per_gas,
                    min_required,
                });
            }
            let original_tx_hash = entry.raw_tx_digest;
            entry.state = TxJournalState::Replaced {
                original_tx_hash,
                replacement_tx_hash,
                replacement_max_fee_per_gas,
            };
            entry.updated_at_unix_secs = now_unix_secs;
            lease.status = LeaseStatus::ReleasedReplaced;
            Ok(())
        })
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
        let entry = serde_json::from_slice(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?;
        Ok(Some(entry))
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
        let rec = serde_json::from_slice(guard.value())
            .map_err(|e| ExecError::JournalStorage(format!("corrupt nonce lease: {e}")))?;
        Ok(Some(rec))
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
        let table = read_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let mut out = Vec::new();
        for row in table
            .iter()
            .map_err(|e| ExecError::JournalStorage(format!("journal iter failed: {e}")))?
        {
            let (_k, v) = row.map_err(|e| {
                ExecError::JournalStorage(format!("journal iter entry failed: {e}"))
            })?;
            let entry: JournalEntry = serde_json::from_slice(v.value())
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
            entry.updated_at_unix_secs = req.now_unix_secs;
            Ok(())
        })
    }

    /// Lists every journal entry currently pending crash-recovery reconciliation
    /// (`ReservedPendingBroadcast`, `Broadcasted`, or `Reorged`).
    ///
    /// # Errors
    ///
    /// Returns [`ExecError::JournalStorage`] on iteration or deserialization failure.
    pub fn list_pending_entries(&self) -> Result<Vec<JournalEntry>, ExecError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| ExecError::JournalStorage(format!("begin_read failed: {e}")))?;
        let table = read_txn.open_table(EXECUTION_JOURNAL_TABLE).map_err(|e| {
            ExecError::JournalStorage(format!("open execution_journal failed: {e}"))
        })?;
        let mut out = Vec::new();
        let iter = table
            .iter()
            .map_err(|e| ExecError::JournalStorage(format!("journal iter failed: {e}")))?;
        for row in iter {
            let (_k, v) = row.map_err(|e| {
                ExecError::JournalStorage(format!("journal iter entry failed: {e}"))
            })?;
            let entry: JournalEntry = serde_json::from_slice(v.value())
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

            let existing_entry_bytes = {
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
                guard.value().to_vec()
            };
            let mut entry: JournalEntry = serde_json::from_slice(&existing_entry_bytes)
                .map_err(|e| ExecError::JournalStorage(format!("corrupt journal entry: {e}")))?;

            let lease_key = encode_nonce_key(entry.chain, entry.sender, entry.nonce);
            let existing_lease_bytes = {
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
                guard.value().to_vec()
            };
            let mut lease: NonceLeaseRecord = serde_json::from_slice(&existing_lease_bytes)
                .map_err(|e| ExecError::JournalStorage(format!("corrupt nonce lease: {e}")))?;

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

            let new_entry_bytes = serde_json::to_vec(&entry).map_err(|e| {
                ExecError::JournalStorage(format!("serialize journal entry failed: {e}"))
            })?;
            let new_lease_bytes = serde_json::to_vec(&lease).map_err(|e| {
                ExecError::JournalStorage(format!("serialize nonce lease failed: {e}"))
            })?;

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

fn serialize_initial_reserve_records(
    req: ReserveTxRequest,
) -> Result<(Vec<u8>, Vec<u8>), ExecError> {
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
    let lease_bytes = serde_json::to_vec(&lease_record)
        .map_err(|e| ExecError::JournalStorage(format!("serialize nonce lease failed: {e}")))?;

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
        created_at_unix_secs: req.now_unix_secs,
        updated_at_unix_secs: req.now_unix_secs,
        state: TxJournalState::ReservedPendingBroadcast,
    };
    let entry_bytes = serde_json::to_vec(&entry)
        .map_err(|e| ExecError::JournalStorage(format!("serialize journal entry failed: {e}")))?;
    Ok((lease_bytes, entry_bytes))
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
        let existing: NonceLeaseRecord = serde_json::from_slice(existing_raw.value())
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
    let existing_entry: JournalEntry = serde_json::from_slice(existing_entry_raw.value())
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
        && existing_entry.boundary_claim_refs == req.boundary_claim_refs;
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

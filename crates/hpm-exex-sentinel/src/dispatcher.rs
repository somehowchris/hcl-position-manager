//! Zero-custody guardian IPC dispatcher, Tier-0 unsigned webhook sink, and durable `redb 5.0.0`
//! (`Durability::Immediate`) Sentinel state store (`SPEC-14 §2.4, §3.6 & §5.3`, `ADR-030`,
//! `INV-CLI-06`, `E9130`, `E9001`).
//!
//! Strictly ZERO EVM private keys, ZERO keystores, ZERO `hpm-exec` / `alloy-signer-*`
//! dependencies:
//! - Persists `ExExCheckpoint`, strictly monotonic `intent_seq` per chain, rolling 24-hour
//!   [`GriefingCostCharge`]s, and pending L1 `replacementUuid`s atomically in `redb`
//!   (`Durability::Immediate`) strictly BEFORE emitting `ExExEvent::FinishedHeight` or sending
//!   any outbound intent.
//! - Authenticates outbound [`ProtectionTriggerIntent`] and [`ProtectionIntentCancel`] frames over
//!   `/run/hpm/sentinel-exec.sock` (`HPMX` + `SO_PEERCRED`) with session-scoped RFC-2104
//!   HMAC-SHA256 (`>= 32 B` key stored in `Zeroizing<Vec<u8>>`) and hard `expires_at <= now + 12s`.
//! - Supports default zero-custody [`GuardianCustodyTier::Tier0UnsignedWebhook`] export via
//!   [`Tier0IntentSink`].

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use hashbrown::HashSet;
use hpm_domain::{CanonicalWriter, Chain};
use hpm_exex_core::{
    BundleConditioningMode, DEFAULT_GUARDIAN_SOCKET_PATH, ExExCheckpoint, ExExCoreError,
    GUARDIAN_LANE_INTENT_ACK, GUARDIAN_LANE_INTENT_CANCEL, GUARDIAN_LANE_TRIGGER_INTENT,
    GuardianConfirmationTier, GuardianCustodyTier, HPMX_FLAG_REQUEST, HpmxAlignedBuf, HpmxHeader,
    MAX_GUARDIAN_FRAME_BYTES, MAX_GUARDIAN_INTENT_TTL_SECS, MIN_GUARDIAN_HMAC_KEY_LEN, OverlayPin,
    OverlayPinWire, PeerUidAllowlist, ProtectionIntentAck, ProtectionIntentCancel,
    ProtectionTriggerIntent, deserialize_rkyv_payload, read_hpmx_frame_into, rkyv_to_aligned_bytes,
    sign_intent_cancel, sign_trigger_intent, verify_peer_cred, write_hpmx_frame_vectored,
};
use hpm_pool_state::{AddressBytes, B256Bytes};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use crate::antibait::{GRIEFING_BUDGET_WINDOW_SECS, GriefingCostCharge};
use crate::error::SentinelError;

/// `redb` table mapping `chain_id -> rkyv(ExExCheckpoint)`.
const CHECKPOINTS_TABLE: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("exex_checkpoints");

/// `redb` table mapping `chain_id -> monotonic u64 intent_seq`.
const INTENT_SEQ_TABLE: TableDefinition<'_, u64, u64> = TableDefinition::new("guardian_intent_seq");

/// `redb` table mapping `[position_key(32) || block_number_be(8) || seq_be(8)] ->
/// [timestamp_be(8) || cost_base_be(32)]`.
const GRIEFING_CHARGES_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("griefing_charges_24h");

/// `redb` table mapping `[block_hash(32) || replacement_uuid(16)] -> chain_id`.
const PENDING_UUIDS_TABLE: TableDefinition<'_, &[u8], u64> =
    TableDefinition::new("pending_replacement_uuids");

/// Canonical BLAKE3 domain separator for deterministic L1 builder `replacementUuid` derivation.
const REPLACEMENT_UUID_DOMAIN: &str = "hpm.dev/v2.1/sentinel-replacement-uuid";

/// Default guardian UDS RPC timeout (`500 ms`).
pub const DEFAULT_GUARDIAN_DISPATCH_TIMEOUT: Duration = Duration::from_millis(500);

/// Default short hard expiry TTL (`10 s`, strictly `<= MAX_GUARDIAN_INTENT_TTL_SECS = 12 s`).
pub const DEFAULT_GUARDIAN_INTENT_TTL_SECS: u64 = 10;

/// Controls whether [`SentinelStateStore::commit_exit_dispatch_state`] persists a deterministic
/// L1 builder `replacementUuid` in the same atomic `Durability::Immediate` transaction.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-variant replacement-UUID persistence mode (zero bool params)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplacementUuidCommitMode {
    /// Derive and persist an Ethereum L1 RFC-4122 `replacementUuid` keyed by `block_hash`.
    RecordForEthereum,
    /// Do not record a builder `replacementUuid` (L2 PGA / FCFS lanes).
    Skip,
}

/// Parameters for [`SentinelStateStore::commit_exit_dispatch_state`].
///
/// Coalesces monotonic `intent_seq` allocation, Layer-4 griefing charge recording (+ expired-row
/// pruning), and optional L1 `replacementUuid` persistence into ONE `Durability::Immediate` `redb`
/// commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtomicExitCommitParams {
    /// Active network chain.
    pub chain: Chain,
    /// Protected position identifier.
    pub position_key: B256,
    /// Canonical block height at which the exit was triggered.
    pub block_number: u64,
    /// Canonical block hash at which the exit was triggered.
    pub block_hash: B256,
    /// Current Unix timestamp in seconds (also used to prune charges older than 24 hours).
    pub timestamp_secs: u64,
    /// Total exit cost charged against the 24h anti-griefing budget in `base_currency` units.
    pub cost_base: U256,
    /// Canonical `HotExitPlan::plan_digest` (feeds deterministic `replacementUuid` derivation).
    pub exit_plan_digest: B256,
    /// Whether to derive and persist a pending L1 builder `replacementUuid`.
    pub uuid_mode: ReplacementUuidCommitMode,
}

/// Result returned by [`SentinelStateStore::commit_exit_dispatch_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtomicExitCommitResult {
    /// Strictly monotonic 1-based `intent_seq` allocated in this atomic transaction.
    pub intent_seq: u64,
    /// Recorded Layer-4 [`GriefingCostCharge`] ready to insert into in-memory `AntiGriefingLedger`.
    pub charge: GriefingCostCharge,
    /// Derived & persisted RFC-4122 builder `replacementUuid`, when requested.
    pub replacement_uuid: Option<[u8; 16]>,
}

/// Result returned by [`SentinelStateStore::reserve_exit_dispatch_seq`].
///
/// Reserves strictly monotonic `intent_seq` and optional Ethereum `replacementUuid` durably
/// BEFORE transport delivery, while deferring Layer-4 cooldown and 24-hour spend budget
/// charging until transport delivery outcome is reconciled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchSeqReservation {
    /// Strictly monotonic 1-based `intent_seq` durably allocated before transport dispatch.
    pub intent_seq: u64,
    /// Derived & persisted RFC-4122 builder `replacementUuid`, when requested.
    pub replacement_uuid: Option<[u8; 16]>,
}

/// Transport delivery classification for [`GuardianIntentDispatcher::dispatch_trigger_intent_classified`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-variant transport delivery outcome distinguishing pre-send vs in-flight failures"
)]
#[derive(Debug)]
pub enum DispatchFailureDisposition {
    /// Transport failed strictly before any frame bytes were sent to the guardian (e.g., socket
    /// connection refused, missing socket, `SO_PEERCRED` mismatch, or connect timeout).
    /// Cooldown and 24-hour spend budget MUST NOT be charged.
    DefinitelyNotDelivered(SentinelError),
    /// Frame bytes began transmitting (or read ack failed/timed out after write), so the guardian
    /// may have received and acted on the intent. Cooldown and 24-hour spend budget MUST be
    /// charged conservatively.
    AmbiguousInFlight(SentinelError),
}

impl DispatchFailureDisposition {
    /// Consumes this disposition and returns the underlying [`SentinelError`].
    #[must_use]
    pub fn into_error(self) -> SentinelError {
        match self {
            Self::DefinitelyNotDelivered(err) | Self::AmbiguousInFlight(err) => err,
        }
    }
}

/// Crash-atomic durable `redb 5.0.0` store backing `ExExCheckpoint`, monotonic `intent_seq`,
/// Layer-4 anti-griefing charges, and pending L1 `replacementUuid`s (`SPEC-14 §2.4 & §5.2`).
#[derive(Debug)]
pub struct SentinelStateStore {
    db: Database,
}

impl SentinelStateStore {
    /// Opens or creates `sentinel_state.redb` at `path` and initializes all tables durably.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on database creation or table init
    /// failure.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SentinelError> {
        let db = Database::create(path.as_ref())
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("open redb failed: {err}")))?;
        let write_txn = db
            .begin_write()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("begin init write: {err}")))?;
        {
            let _ = write_txn.open_table(CHECKPOINTS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open checkpoints table: {err}"))
            })?;
            let _ = write_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
            })?;
            let _ = write_txn
                .open_table(GRIEFING_CHARGES_TABLE)
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
                })?;
            let _ = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
            })?;
        }
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit init tables: {err}")))?;
        Ok(Self { db })
    }

    /// Persists `checkpoint` atomically with [`Durability::Immediate`] (`fsync`) strictly BEFORE
    /// `ExExEvent::FinishedHeight` is emitted (`SPEC-14 §5.2`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) if serialization or commit fails.
    pub fn save_checkpoint(&self, checkpoint: &ExExCheckpoint) -> Result<(), SentinelError> {
        let bytes = checkpoint.to_rkyv_bytes()?;
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin checkpoint write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        {
            let mut table = write_txn.open_table(CHECKPOINTS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open checkpoints table: {err}"))
            })?;
            table
                .insert(checkpoint.chain_id, bytes.as_slice())
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("insert checkpoint: {err}"))
                })?;
        }
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit checkpoint: {err}")))?;
        Ok(())
    }

    /// Loads and `bytecheck`-validates the persisted [`ExExCheckpoint`] for `chain_id`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on read or `bytecheck` failure.
    pub fn load_checkpoint(&self, chain_id: u64) -> Result<Option<ExExCheckpoint>, SentinelError> {
        let read_txn = self.db.begin_read().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin checkpoint read: {err}"))
        })?;
        let table = read_txn.open_table(CHECKPOINTS_TABLE).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open checkpoints table: {err}"))
        })?;
        let Some(guard) = table
            .get(chain_id)
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("read checkpoint: {err}")))?
        else {
            return Ok(None);
        };
        let ckpt = ExExCheckpoint::from_rkyv_bytes(guard.value())?;
        Ok(Some(ckpt))
    }

    /// Atomically allocates and durably commits (`Durability::Immediate`) the next strictly
    /// monotonic 1-based `intent_seq` for `chain_id` (`SPEC-14 §3.6`, anti-replay).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on overflow or storage commit error.
    pub fn next_intent_seq(&self, chain_id: u64) -> Result<u64, SentinelError> {
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin intent_seq write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let next = {
            let mut table = write_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
            })?;
            let current = table
                .get(chain_id)
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("read intent_seq: {err}")))?
                .map_or(0, |g| g.value());
            let next_val = current.checked_add(1).ok_or_else(|| {
                SentinelError::WalOrCheckpoint("guardian intent_seq overflowed u64::MAX".to_owned())
            })?;
            table.insert(chain_id, next_val).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("write intent_seq: {err}"))
            })?;
            next_val
        };
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit intent_seq: {err}")))?;
        Ok(next)
    }

    /// Atomically reserves a contiguous range of `count` strictly monotonic 1-based `intent_seq`
    /// values (`[first, first + count - 1]`) for `chain_id` in ONE `Durability::Immediate` `redb`
    /// commit (`SPEC-14 §3.6`, anti-replay).
    ///
    /// Returns the first reserved sequence number (`first`), or `Ok(0)` with zero write
    /// transactions when `count == 0`. Fails closed on `u64::MAX` overflow.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on overflow or storage commit error.
    pub fn reserve_intent_seq_range(
        &self,
        chain_id: u64,
        count: u64,
    ) -> Result<u64, SentinelError> {
        if count == 0 {
            return Ok(0);
        }
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin intent_seq range write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let first = {
            let mut table = write_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
            })?;
            let current = table
                .get(chain_id)
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("read intent_seq: {err}")))?
                .map_or(0, |g| g.value());
            let new_tip = current.checked_add(count).ok_or_else(|| {
                SentinelError::WalOrCheckpoint("guardian intent_seq overflowed u64::MAX".to_owned())
            })?;
            let first_val = current.checked_add(1).ok_or_else(|| {
                SentinelError::WalOrCheckpoint("guardian intent_seq overflowed u64::MAX".to_owned())
            })?;
            table.insert(chain_id, new_tip).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("write intent_seq range: {err}"))
            })?;
            first_val
        };
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit intent_seq range: {err}"))
        })?;
        Ok(first)
    }

    /// Reads the last durably persisted `intent_seq` for `chain_id` (`0` if none yet).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on read failure.
    pub fn current_intent_seq(&self, chain_id: u64) -> Result<u64, SentinelError> {
        let read_txn = self.db.begin_read().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin intent_seq read: {err}"))
        })?;
        let table = read_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
        })?;
        let val = table
            .get(chain_id)
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("get intent_seq: {err}")))?
            .map_or(0, |g| g.value());
        Ok(val)
    }

    /// Durably records a Layer-4 [`GriefingCostCharge`] keyed by `(position_key, block_number, seq)`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on commit failure.
    pub fn record_griefing_charge(
        &self,
        intent_seq: u64,
        charge: GriefingCostCharge,
    ) -> Result<(), SentinelError> {
        let mut key = [0u8; 48];
        if let Some(dst) = key.get_mut(0..32) {
            dst.copy_from_slice(charge.position_key.as_slice());
        }
        if let Some(dst) = key.get_mut(32..40) {
            dst.copy_from_slice(&charge.block_number.to_be_bytes());
        }
        if let Some(dst) = key.get_mut(40..48) {
            dst.copy_from_slice(&intent_seq.to_be_bytes());
        }

        let mut val = [0u8; 40];
        if let Some(dst) = val.get_mut(0..8) {
            dst.copy_from_slice(&charge.timestamp_secs.to_be_bytes());
        }
        if let Some(dst) = val.get_mut(8..40) {
            dst.copy_from_slice(&charge.cost_base.to_be_bytes::<32>());
        }

        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin griefing charge write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        {
            let mut table = write_txn
                .open_table(GRIEFING_CHARGES_TABLE)
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
                })?;
            table
                .insert(key.as_slice(), val.as_slice())
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("insert griefing charge: {err}"))
                })?;
        }
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit griefing charge: {err}"))
        })?;
        Ok(())
    }

    /// Loads all persisted [`GriefingCostCharge`] rows to rehydrate [`crate::antibait::AntiGriefingLedger`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on read or malformed row error.
    pub fn load_griefing_charges(&self) -> Result<Vec<GriefingCostCharge>, SentinelError> {
        let read_txn = self.db.begin_read().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin griefing charges read: {err}"))
        })?;
        let table = read_txn.open_table(GRIEFING_CHARGES_TABLE).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
        })?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("iter griefing_charges: {err}"))
        })? {
            let (k_guard, v_guard) = entry.map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("read griefing_charges row: {err}"))
            })?;
            let k = k_guard.value();
            let v = v_guard.value();
            let (Some(pos_slice), Some(blk_slice), Some(ts_slice), Some(cost_slice)) =
                (k.get(0..32), k.get(32..40), v.get(0..8), v.get(8..40))
            else {
                return Err(SentinelError::WalOrCheckpoint(
                    "corrupt griefing_charges row length".to_owned(),
                ));
            };
            let blk_arr = <[u8; 8]>::try_from(blk_slice).map_err(|_| {
                SentinelError::WalOrCheckpoint("corrupt block_number bytes".to_owned())
            })?;
            let ts_arr = <[u8; 8]>::try_from(ts_slice).map_err(|_| {
                SentinelError::WalOrCheckpoint("corrupt timestamp bytes".to_owned())
            })?;
            out.push(GriefingCostCharge {
                position_key: B256::from_slice(pos_slice),
                block_number: u64::from_be_bytes(blk_arr),
                timestamp_secs: u64::from_be_bytes(ts_arr),
                cost_base: U256::from_be_slice(cost_slice),
            });
        }
        Ok(out)
    }

    /// Deletes persisted [`GriefingCostCharge`] rows belonging to orphaned blocks strictly above
    /// `reverted_to_block`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn rollback_griefing_charges_above(
        &self,
        reverted_to_block: u64,
    ) -> Result<usize, SentinelError> {
        let mut to_remove: Vec<[u8; 48]> = Vec::new();
        {
            let read_txn = self.db.begin_read().map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("begin rollback read: {err}"))
            })?;
            let table = read_txn.open_table(GRIEFING_CHARGES_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
            })?;
            for entry in table.iter().map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("iter griefing_charges: {err}"))
            })? {
                let (k_guard, _) = entry.map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("read row during rollback: {err}"))
                })?;
                let k = k_guard.value();
                if let (Ok(full_key), Some(blk_slice)) = (<[u8; 48]>::try_from(k), k.get(32..40))
                    && let Ok(blk_arr) = <[u8; 8]>::try_from(blk_slice)
                    && u64::from_be_bytes(blk_arr) > reverted_to_block
                {
                    to_remove.push(full_key);
                }
            }
        }

        if to_remove.is_empty() {
            return Ok(0);
        }

        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin rollback write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        {
            let mut table = write_txn
                .open_table(GRIEFING_CHARGES_TABLE)
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
                })?;
            for key in &to_remove {
                let _ = table.remove(key.as_slice()).map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("remove orphaned charge: {err}"))
                })?;
            }
        }
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit rollback: {err}")))?;
        Ok(to_remove.len())
    }

    /// Records a pending L1 builder `replacementUuid` tied to `block_hash` so a subsequent reorg
    /// can emit an authenticated [`ProtectionIntentCancel`] (`SPEC-14 §2.4`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn record_pending_replacement_uuid(
        &self,
        chain_id: u64,
        block_hash: B256,
        uuid: [u8; 16],
    ) -> Result<(), SentinelError> {
        let mut key = [0u8; 48];
        if let Some(dst) = key.get_mut(0..32) {
            dst.copy_from_slice(block_hash.as_slice());
        }
        if let Some(dst) = key.get_mut(32..48) {
            dst.copy_from_slice(&uuid);
        }

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("begin uuid write: {err}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        {
            let mut table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
            })?;
            table
                .insert(key.as_slice(), chain_id)
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("insert uuid: {err}")))?;
        }
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit uuid: {err}")))?;
        Ok(())
    }

    /// Atomically allocates `intent_seq`, records the Layer-4 [`GriefingCostCharge`] (pruning
    /// expired entries strictly older than `24h`), and optionally persists the deterministic L1
    /// `replacementUuid` in **ONE** `Durability::Immediate` `redb` transaction (1 `fdatasync`
    /// instead of 3).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on `redb` commit failure.
    pub fn commit_exit_dispatch_state(
        &self,
        params: &AtomicExitCommitParams,
    ) -> Result<AtomicExitCommitResult, SentinelError> {
        let chain_id = params.chain.chain_id().0;
        let prune_cutoff_secs = params
            .timestamp_secs
            .saturating_sub(GRIEFING_BUDGET_WINDOW_SECS);

        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin atomic exit dispatch write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;

        let intent_seq = {
            let mut seq_table = write_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
            })?;
            let current = seq_table
                .get(chain_id)
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("read intent_seq: {err}")))?
                .map_or(0, |g| g.value());
            let next = current.checked_add(1).ok_or_else(|| {
                SentinelError::WalOrCheckpoint("guardian intent_seq u64 overflow".to_owned())
            })?;
            seq_table.insert(chain_id, next).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("write intent_seq: {err}"))
            })?;
            next
        };

        let charge = GriefingCostCharge {
            position_key: params.position_key,
            block_number: params.block_number,
            timestamp_secs: params.timestamp_secs,
            cost_base: params.cost_base,
        };
        let (charge_key, charge_val) = encode_griefing_charge_row(intent_seq, charge);

        {
            let mut charges_table =
                write_txn
                    .open_table(GRIEFING_CHARGES_TABLE)
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "open griefing_charges table: {err}"
                        ))
                    })?;
            prune_expired_griefing_charges(&mut charges_table, prune_cutoff_secs)?;
            charges_table
                .insert(charge_key.as_slice(), charge_val.as_slice())
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("insert griefing charge: {err}"))
                })?;
        }

        let replacement_uuid = match params.uuid_mode {
            ReplacementUuidCommitMode::RecordForEthereum => {
                let uuid = derive_replacement_uuid(
                    params.chain,
                    intent_seq,
                    params.position_key,
                    params.exit_plan_digest,
                );
                let mut uuid_key = [0u8; 48];
                if let Some(dst) = uuid_key.get_mut(0..32) {
                    dst.copy_from_slice(params.block_hash.as_slice());
                }
                if let Some(dst) = uuid_key.get_mut(32..48) {
                    dst.copy_from_slice(&uuid);
                }
                let mut uuid_table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
                })?;
                uuid_table
                    .insert(uuid_key.as_slice(), chain_id)
                    .map_err(|err| SentinelError::WalOrCheckpoint(format!("insert uuid: {err}")))?;
                Some(uuid)
            }
            ReplacementUuidCommitMode::Skip => None,
        };

        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit atomic exit dispatch state: {err}"))
        })?;

        Ok(AtomicExitCommitResult {
            intent_seq,
            charge,
            replacement_uuid,
        })
    }

    /// Durably allocates monotonic `intent_seq` and optionally persists the deterministic L1
    /// `replacementUuid` in one `Durability::Immediate` transaction **without** charging the
    /// Layer-4 cooldown or 24-hour protection spend budget yet.
    ///
    /// Call [`Self::record_griefing_charge_pruned`] after transport dispatch succeeds or enters
    /// an ambiguous in-flight state; if transport fails strictly before delivery or the guardian
    /// rejects the intent pre-submission, call [`Self::ack_pending_replacement_uuids`] to remove
    /// any unused `replacement_uuid` while preserving monotonic `intent_seq`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on `redb` commit failure.
    pub fn reserve_exit_dispatch_seq(
        &self,
        params: &AtomicExitCommitParams,
    ) -> Result<DispatchSeqReservation, SentinelError> {
        let chain_id = params.chain.chain_id().0;
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin reserve exit seq write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;

        let intent_seq = {
            let mut seq_table = write_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
            })?;
            let current = seq_table
                .get(chain_id)
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("read intent_seq: {err}")))?
                .map_or(0, |g| g.value());
            let next = current.checked_add(1).ok_or_else(|| {
                SentinelError::WalOrCheckpoint("guardian intent_seq u64 overflow".to_owned())
            })?;
            seq_table.insert(chain_id, next).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("write intent_seq: {err}"))
            })?;
            next
        };

        let replacement_uuid = match params.uuid_mode {
            ReplacementUuidCommitMode::RecordForEthereum => {
                let uuid = derive_replacement_uuid(
                    params.chain,
                    intent_seq,
                    params.position_key,
                    params.exit_plan_digest,
                );
                let uuid_key = encode_pending_uuid_key(params.block_hash, uuid);
                let mut uuid_table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
                })?;
                uuid_table
                    .insert(uuid_key.as_slice(), chain_id)
                    .map_err(|err| SentinelError::WalOrCheckpoint(format!("insert uuid: {err}")))?;
                Some(uuid)
            }
            ReplacementUuidCommitMode::Skip => None,
        };

        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit reserve exit seq: {err}"))
        })?;

        Ok(DispatchSeqReservation {
            intent_seq,
            replacement_uuid,
        })
    }

    /// Durably records a Layer-4 [`GriefingCostCharge`] and prunes entries strictly older than
    /// 24 hours in a single `Durability::Immediate` `redb` transaction.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn record_griefing_charge_pruned(
        &self,
        intent_seq: u64,
        charge: GriefingCostCharge,
    ) -> Result<(), SentinelError> {
        let prune_cutoff_secs = charge
            .timestamp_secs
            .saturating_sub(GRIEFING_BUDGET_WINDOW_SECS);
        let (charge_key, charge_val) = encode_griefing_charge_row(intent_seq, charge);

        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin pruned charge write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        {
            let mut charges_table =
                write_txn
                    .open_table(GRIEFING_CHARGES_TABLE)
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "open griefing_charges table: {err}"
                        ))
                    })?;
            prune_expired_griefing_charges(&mut charges_table, prune_cutoff_secs)?;
            charges_table
                .insert(charge_key.as_slice(), charge_val.as_slice())
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("insert griefing charge: {err}"))
                })?;
        }
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit pruned charge: {err}"))
        })?;
        Ok(())
    }

    /// Non-destructively peeks all pending L1 builder `replacementUuid` values tied to
    /// `orphaned_block_hash` using an exact B-tree prefix range scan (`O(log N + K)`).
    ///
    /// Pair with [`Self::ack_pending_replacement_uuids`] AFTER the guardian returns
    /// `GuardianIntentStatus::Cancelled` so unacknowledged UUIDs remain durable across crashes
    /// and transport timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn peek_pending_replacement_uuids(
        &self,
        orphaned_block_hash: B256,
    ) -> Result<Vec<[u8; 16]>, SentinelError> {
        let (range_start, range_end) = pending_uuid_block_range(orphaned_block_hash);
        let mut uuids: Vec<[u8; 16]> = Vec::new();
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("begin uuid peek: {err}")))?;
        let table = read_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
        })?;
        for entry in table
            .range(range_start.as_slice()..=range_end.as_slice())
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("range peek uuids: {err}")))?
        {
            let (k_guard, _) = entry
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("read uuid row: {err}")))?;
            let k = k_guard.value();
            if let Some(u_slice) = k.get(32..48)
                && let Ok(uuid) = <[u8; 16]>::try_from(u_slice)
            {
                uuids.push(uuid);
            }
        }
        Ok(uuids)
    }

    /// Durably removes ONLY the acknowledged `replacementUuid` entries tied to
    /// `orphaned_block_hash` in a `Durability::Immediate` transaction, leaving any other pending
    /// UUIDs intact. Returns the number of entries actually removed.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn ack_pending_replacement_uuids(
        &self,
        orphaned_block_hash: B256,
        acknowledged_uuids: &[[u8; 16]],
    ) -> Result<usize, SentinelError> {
        if acknowledged_uuids.is_empty() {
            return Ok(0);
        }
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("begin uuid ack: {err}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let mut removed: usize = 0;
        {
            let mut table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
            })?;
            for &uuid in acknowledged_uuids {
                let key = encode_pending_uuid_key(orphaned_block_hash, uuid);
                if table
                    .remove(key.as_slice())
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!("remove ack uuid: {err}"))
                    })?
                    .is_some()
                {
                    removed = removed.saturating_add(1);
                }
            }
        }
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit uuid ack: {err}")))?;
        Ok(removed)
    }

    /// Non-destructively peeks pending L1 builder `replacementUuid` values for every block in
    /// `orphaned_block_hashes` inside ONE single `redb` read transaction.
    ///
    /// Preserves first-occurrence input ordering, deduplicates repeated block hashes cleanly,
    /// omits blocks with zero pending UUIDs, and performs zero transactions when
    /// `orphaned_block_hashes` is empty.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    #[expect(
        clippy::type_complexity,
        reason = "returns ordered (block_hash, replacement_uuids) pairs directly"
    )]
    pub fn peek_pending_replacement_uuids_batch(
        &self,
        orphaned_block_hashes: &[B256],
    ) -> Result<Vec<(B256, Vec<[u8; 16]>)>, SentinelError> {
        if orphaned_block_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let read_txn = self.db.begin_read().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin batch uuid peek: {err}"))
        })?;
        let table = read_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
        })?;
        let mut seen: HashSet<B256> = HashSet::with_capacity(orphaned_block_hashes.len());
        let mut results: Vec<(B256, Vec<[u8; 16]>)> = Vec::new();
        for &block_hash in orphaned_block_hashes {
            if !seen.insert(block_hash) {
                continue;
            }
            let (range_start, range_end) = pending_uuid_block_range(block_hash);
            let mut uuids: Vec<[u8; 16]> = Vec::new();
            for entry in table
                .range(range_start.as_slice()..=range_end.as_slice())
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("range batch peek uuids: {err}"))
                })?
            {
                let (k_guard, _) = entry.map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("read batch uuid row: {err}"))
                })?;
                let k = k_guard.value();
                if let Some(u_slice) = k.get(32..48)
                    && let Ok(uuid) = <[u8; 16]>::try_from(u_slice)
                {
                    uuids.push(uuid);
                }
            }
            if !uuids.is_empty() {
                results.push((block_hash, uuids));
            }
        }
        Ok(results)
    }

    /// Durably removes all acknowledged `(block_hash, replacementUuid)` entries across multiple
    /// orphaned blocks in ONE single `Durability::Immediate` `redb` commit.
    ///
    /// Performs zero write transactions and returns `Ok(0)` when `acks` contains no UUIDs.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn ack_pending_replacement_uuids_batch(
        &self,
        acks: &[(B256, &[[u8; 16]])],
    ) -> Result<usize, SentinelError> {
        if acks.is_empty() || acks.iter().all(|(_, uuids)| uuids.is_empty()) {
            return Ok(0);
        }
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin batch uuid ack: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let mut removed: usize = 0;
        {
            let mut table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
            })?;
            for &(block_hash, uuids) in acks {
                for &uuid in uuids {
                    let key = encode_pending_uuid_key(block_hash, uuid);
                    if table
                        .remove(key.as_slice())
                        .map_err(|err| {
                            SentinelError::WalOrCheckpoint(format!("remove batch ack uuid: {err}"))
                        })?
                        .is_some()
                    {
                        removed = removed.saturating_add(1);
                    }
                }
            }
        }
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit batch uuid ack: {err}"))
        })?;
        Ok(removed)
    }

    /// Atomically reserves `count` strictly monotonic 1-based `intent_seq` values for `chain_id`
    /// AND removes all acknowledged `(block_hash, replacementUuid)` entries in ONE single
    /// `Durability::Immediate` `redb` commit (`1` `fsync`).
    ///
    /// **Security (`D2-08`):** Callers MUST use this combined transaction ONLY for local non-IPC
    /// modes (e.g., [`GuardianDispatchTransport::Tier0UnsignedOnly`]) where no external guardian
    /// IPC round-trip can fail. Authenticated UDS IPC paths MUST use the two-phase
    /// [`Self::reserve_intent_seq_range`] followed by [`Self::ack_pending_replacement_uuids_batch`]
    /// strictly after `GuardianIntentStatus::Cancelled` acknowledgement!
    ///
    /// Performs zero write transactions and returns `Ok((0, 0))` when `count == 0` and `acks`
    /// contains no UUIDs. Fails closed on `u64::MAX` sequence overflow without deleting any UUIDs.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on overflow or storage failure.
    pub fn reserve_seq_and_ack_pending_uuids_atomic(
        &self,
        chain_id: u64,
        count: u64,
        acks: &[(B256, &[[u8; 16]])],
    ) -> Result<(u64, usize), SentinelError> {
        let has_acks = acks.iter().any(|(_, uuids)| !uuids.is_empty());
        if count == 0 && !has_acks {
            return Ok((0, 0));
        }
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin atomic seq+ack write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let first_seq = if count > 0 {
            let mut seq_table = write_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
            })?;
            let current = seq_table
                .get(chain_id)
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("read intent_seq: {err}")))?
                .map_or(0, |g| g.value());
            let new_tip = current.checked_add(count).ok_or_else(|| {
                SentinelError::WalOrCheckpoint("guardian intent_seq overflowed u64::MAX".to_owned())
            })?;
            let first = current.checked_add(1).ok_or_else(|| {
                SentinelError::WalOrCheckpoint("guardian intent_seq overflowed u64::MAX".to_owned())
            })?;
            seq_table.insert(chain_id, new_tip).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("write intent_seq range: {err}"))
            })?;
            first
        } else {
            0
        };
        let mut removed: usize = 0;
        if has_acks {
            let mut uuid_table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
            })?;
            for &(block_hash, uuids) in acks {
                for &uuid in uuids {
                    let key = encode_pending_uuid_key(block_hash, uuid);
                    if uuid_table
                        .remove(key.as_slice())
                        .map_err(|err| {
                            SentinelError::WalOrCheckpoint(format!("remove atomic ack uuid: {err}"))
                        })?
                        .is_some()
                    {
                        removed = removed.saturating_add(1);
                    }
                }
            }
        }
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit atomic seq+ack: {err}"))
        })?;
        Ok((first_seq, removed))
    }

    /// Drains all pending L1 builder `replacementUuid` values tied to `orphaned_block_hash` using
    /// an exact B-tree prefix range scan (`O(log N + K)`).
    ///
    /// Prefer [`Self::peek_pending_replacement_uuids`] followed by
    /// [`Self::ack_pending_replacement_uuids`] when dispatching over IPC so cancellations remain
    /// durable until guardian acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn take_pending_replacement_uuids(
        &self,
        orphaned_block_hash: B256,
    ) -> Result<Vec<[u8; 16]>, SentinelError> {
        let uuids = self.peek_pending_replacement_uuids(orphaned_block_hash)?;
        if !uuids.is_empty() {
            let _ = self.ack_pending_replacement_uuids(orphaned_block_hash, &uuids)?;
        }
        Ok(uuids)
    }
}

fn encode_pending_uuid_key(block_hash: B256, uuid: [u8; 16]) -> [u8; 48] {
    let mut key = [0u8; 48];
    if let Some(dst) = key.get_mut(0..32) {
        dst.copy_from_slice(block_hash.as_slice());
    }
    if let Some(dst) = key.get_mut(32..48) {
        dst.copy_from_slice(&uuid);
    }
    key
}

fn pending_uuid_block_range(block_hash: B256) -> ([u8; 48], [u8; 48]) {
    let mut range_start = [0u8; 48];
    let mut range_end = [0xffu8; 48];
    if let Some(dst) = range_start.get_mut(0..32) {
        dst.copy_from_slice(block_hash.as_slice());
    }
    if let Some(dst) = range_end.get_mut(0..32) {
        dst.copy_from_slice(block_hash.as_slice());
    }
    (range_start, range_end)
}

fn encode_griefing_charge_row(intent_seq: u64, charge: GriefingCostCharge) -> ([u8; 48], [u8; 40]) {
    let mut charge_key = [0u8; 48];
    if let Some(dst) = charge_key.get_mut(0..32) {
        dst.copy_from_slice(charge.position_key.as_slice());
    }
    if let Some(dst) = charge_key.get_mut(32..40) {
        dst.copy_from_slice(&charge.block_number.to_be_bytes());
    }
    if let Some(dst) = charge_key.get_mut(40..48) {
        dst.copy_from_slice(&intent_seq.to_be_bytes());
    }
    let mut charge_val = [0u8; 40];
    if let Some(dst) = charge_val.get_mut(0..8) {
        dst.copy_from_slice(&charge.timestamp_secs.to_be_bytes());
    }
    if let Some(dst) = charge_val.get_mut(8..40) {
        dst.copy_from_slice(&charge.cost_base.to_be_bytes::<32>());
    }
    (charge_key, charge_val)
}

fn prune_expired_griefing_charges(
    charges_table: &mut redb::Table<'_, &[u8], &[u8]>,
    prune_cutoff_secs: u64,
) -> Result<(), SentinelError> {
    let mut expired_keys: Vec<[u8; 48]> = Vec::new();
    for entry in charges_table.iter().map_err(|err| {
        SentinelError::WalOrCheckpoint(format!("iter griefing_charges for prune: {err}"))
    })? {
        let (k_guard, v_guard) = entry.map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("read griefing_charges row: {err}"))
        })?;
        if let (Ok(full_key), Some(ts_slice)) = (
            <[u8; 48]>::try_from(k_guard.value()),
            v_guard.value().get(0..8),
        ) && let Ok(ts_arr) = <[u8; 8]>::try_from(ts_slice)
            && u64::from_be_bytes(ts_arr) < prune_cutoff_secs
        {
            expired_keys.push(full_key);
        }
    }
    for old_key in &expired_keys {
        let _ = charges_table.remove(old_key.as_slice()).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("prune expired griefing charge: {err}"))
        })?;
    }
    Ok(())
}

/// Derives a deterministic RFC-4122-shaped 16-byte builder `replacementUuid` from
/// `(chain, intent_seq, position_key, exit_plan_digest)`.
#[must_use]
pub fn derive_replacement_uuid(
    chain: Chain,
    intent_seq: u64,
    position_key: B256,
    exit_plan_digest: B256,
) -> [u8; 16] {
    let mut w = CanonicalWriter::new(REPLACEMENT_UUID_DOMAIN);
    w.write_u64(chain.chain_id().0)
        .write_u64(intent_seq)
        .write_b256(position_key)
        .write_b256(exit_plan_digest);
    let digest = w.finalize();
    let mut uuid = [0u8; 16];
    if let Some(src) = digest.as_slice().get(..16) {
        uuid.copy_from_slice(src);
    }
    // Set RFC-4122 v4 / variant 1 marker bits deterministically.
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

/// Configuration for the zero-custody [`GuardianIntentDispatcher`].
#[derive(Clone, Debug)]
pub struct GuardianDispatcherConfig {
    /// Unix domain socket path for the isolated out-of-process `hpm-exec` guardian daemon.
    pub socket_path: PathBuf,
    /// Session-scoped HMAC-SHA256 shared secret (`>= 32` bytes; zeroized on drop — NOT an EVM key).
    pub hmac_secret: Zeroizing<Vec<u8>>,
    /// Optional `SO_PEERCRED` peer UID allowlist enforced before transmitting any frame.
    pub allowed_peer_uids: Option<PeerUidAllowlist>,
    /// Hard socket connect + round-trip timeout.
    pub request_timeout: Duration,
    /// Short hard intent expiry TTL in seconds (`1..=12`, `SPEC-14 §3.6`).
    pub intent_ttl_secs: u64,
}

impl GuardianDispatcherConfig {
    /// Validates HMAC key length (`>= 32 B`) and intent TTL (`1..=12 s`) fail-closed (`E9130`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) on weak key or out-of-range TTL.
    pub fn validate(&self) -> Result<(), SentinelError> {
        if self.hmac_secret.len() < MIN_GUARDIAN_HMAC_KEY_LEN {
            return Err(SentinelError::GuardianIpcAuthFailed(format!(
                "guardian HMAC session key length {} < required {MIN_GUARDIAN_HMAC_KEY_LEN} bytes",
                self.hmac_secret.len()
            )));
        }
        if self.intent_ttl_secs == 0 || self.intent_ttl_secs > MAX_GUARDIAN_INTENT_TTL_SECS {
            return Err(SentinelError::GuardianIpcAuthFailed(format!(
                "guardian intent TTL {}s must lie in 1..={MAX_GUARDIAN_INTENT_TTL_SECS}s",
                self.intent_ttl_secs
            )));
        }
        Ok(())
    }

    /// Creates a validated configuration targeting [`DEFAULT_GUARDIAN_SOCKET_PATH`] with
    /// fail-closed `SO_PEERCRED` peer verification restricted to the current effective UID.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) if `hmac_secret.len() < 32` or
    /// if the effective process UID cannot be resolved.
    pub fn with_default_socket(hmac_secret: Zeroizing<Vec<u8>>) -> Result<Self, SentinelError> {
        let allowlist = PeerUidAllowlist::same_effective_uid()
            .map_err(|err| SentinelError::GuardianIpcAuthFailed(err.to_string()))?;
        let cfg = Self {
            socket_path: PathBuf::from(DEFAULT_GUARDIAN_SOCKET_PATH),
            hmac_secret,
            allowed_peer_uids: Some(allowlist),
            request_timeout: DEFAULT_GUARDIAN_DISPATCH_TIMEOUT,
            intent_ttl_secs: DEFAULT_GUARDIAN_INTENT_TTL_SECS,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Structured input parameters for constructing an authenticated [`ProtectionTriggerIntent`].
#[derive(Clone, Copy, Debug)]
pub struct TriggerIntentBuildParams {
    /// Strictly monotonic 1-based sequence counter from [`SentinelStateStore::next_intent_seq`].
    pub intent_seq: u64,
    /// Active `FC-08` overlay pin at simulation time.
    pub overlay_pin: OverlayPin,
    /// Canonical policy digest (`ProtectPolicySpec::policy_id()`).
    pub policy_id: B256,
    /// Position holder custody address.
    pub holder: Address,
    /// Protected position identifier.
    pub position_key: B256,
    /// Confirmation tier governing `M_tier`.
    pub confirmation_tier: GuardianConfirmationTier,
    /// Governing zero-custody or delegated custody tier.
    pub custody_tier: GuardianCustodyTier,
    /// BLAKE3 digest over the deterministic trigger evidence bundle.
    pub trigger_evidence_blake3: B256,
    /// Optional threat transaction hash (for mempool / preconf triggers).
    pub threat_tx_hash: Option<B256>,
    /// Canonical `HotExitPlan::plan_digest`.
    pub exit_plan_digest: B256,
    /// Authorized unwind percentage in basis points (`1..=10_000`).
    pub unwind_pct_bps: u16,
    /// Joint `(I3)` maximum allowable priority fee / bribe in native wei.
    pub c_bribe_max_wei: u128,
    /// Selected Layer-1 bundle conditioning or L2 PGA mode.
    pub bundle_conditioning: BundleConditioningMode,
    /// Optional deterministic RFC-4122 builder `replacementUuid`.
    pub replacement_uuid: Option<[u8; 16]>,
    /// Current Unix timestamp in seconds.
    pub now_unix_secs: u64,
}

struct PooledGuardianConn {
    stream: UnixStream,
    read_buf: HpmxAlignedBuf,
}

impl std::fmt::Debug for PooledGuardianConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledGuardianConn")
            .field("read_buf_cap", &self.read_buf.capacity())
            .finish_non_exhaustive()
    }
}

/// Zero-custody HMAC-SHA256 `HPMX` UDS dispatcher crossing the OS process boundary to the
/// isolated `hpm-exec` guardian daemon (`/run/hpm/sentinel-exec.sock`, `SPEC-14 §3.6 & §5.3`).
///
/// Reuses a persistent `SO_PEERCRED`-verified [`UnixStream`] and 16-byte-aligned read scratch
/// buffer across dispatches, transparently reconnecting once if the peer closes an idle socket.
#[derive(Clone, Debug)]
pub struct GuardianIntentDispatcher {
    config: GuardianDispatcherConfig,
    pool: Arc<tokio::sync::Mutex<Option<PooledGuardianConn>>>,
}

impl GuardianIntentDispatcher {
    /// Constructs a validated [`GuardianIntentDispatcher`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) on invalid HMAC key or TTL.
    pub fn new(config: GuardianDispatcherConfig) -> Result<Self, SentinelError> {
        config.validate()?;
        Ok(Self {
            config,
            pool: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    /// Returns a reference to [`GuardianDispatcherConfig`].
    #[must_use]
    pub const fn config(&self) -> &GuardianDispatcherConfig {
        &self.config
    }

    /// Builds and RFC-2104 HMAC-SHA256-authenticates a [`ProtectionTriggerIntent`] with hard
    /// `expires_at <= now + 12s`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) if `intent_seq == 0`,
    /// `unwind_pct_bps` is outside `1..=10_000`, or HMAC computation fails.
    pub fn build_signed_trigger_intent(
        &self,
        params: &TriggerIntentBuildParams,
    ) -> Result<ProtectionTriggerIntent, SentinelError> {
        if params.intent_seq == 0 {
            return Err(SentinelError::GuardianIpcAuthFailed(
                "intent_seq must be >= 1".to_owned(),
            ));
        }
        if params.unwind_pct_bps == 0 || params.unwind_pct_bps > 10_000 {
            return Err(SentinelError::GuardianIpcAuthFailed(format!(
                "unwind_pct_bps {} must lie in 1..=10_000",
                params.unwind_pct_bps
            )));
        }
        let expires_at_unix_secs = params
            .now_unix_secs
            .saturating_add(self.config.intent_ttl_secs);

        let mut intent = ProtectionTriggerIntent {
            intent_seq: params.intent_seq,
            chain_id: params.overlay_pin.chain.chain_id().0,
            overlay_pin: OverlayPinWire::from(params.overlay_pin),
            policy_id: B256Bytes(params.policy_id.0),
            holder: AddressBytes(params.holder.0.0),
            position_key: B256Bytes(params.position_key.0),
            confirmation_tier: params.confirmation_tier,
            custody_tier: params.custody_tier,
            trigger_evidence_blake3: B256Bytes(params.trigger_evidence_blake3.0),
            threat_tx_hash: params.threat_tx_hash.map(|h| B256Bytes(h.0)),
            exit_plan_digest: B256Bytes(params.exit_plan_digest.0),
            unwind_pct_bps: params.unwind_pct_bps,
            c_bribe_max_wei: params.c_bribe_max_wei,
            expires_at_unix_secs,
            bundle_conditioning: params.bundle_conditioning,
            replacement_uuid: params.replacement_uuid,
            ipc_auth_hmac: [0u8; 32],
        };
        sign_trigger_intent(self.config.hmac_secret.as_slice(), &mut intent)
            .map_err(|err| SentinelError::GuardianIpcAuthFailed(err.to_string()))?;
        Ok(intent)
    }

    /// Builds and RFC-2104 HMAC-SHA256-authenticates a reorg [`ProtectionIntentCancel`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) if `intent_seq == 0` or HMAC
    /// signing fails.
    pub fn build_signed_cancel_intent(
        &self,
        intent_seq: u64,
        chain: Chain,
        reorg_epoch: u64,
        orphaned_block_hash: B256,
        replacement_uuids: Vec<[u8; 16]>,
        now_unix_secs: u64,
    ) -> Result<ProtectionIntentCancel, SentinelError> {
        if intent_seq == 0 {
            return Err(SentinelError::GuardianIpcAuthFailed(
                "cancel intent_seq must be >= 1".to_owned(),
            ));
        }
        let mut cancel = ProtectionIntentCancel {
            intent_seq,
            chain_id: chain.chain_id().0,
            reorg_epoch,
            orphaned_block_hash: B256Bytes(orphaned_block_hash.0),
            replacement_uuids,
            expires_at_unix_secs: now_unix_secs.saturating_add(self.config.intent_ttl_secs),
            ipc_auth_hmac: [0u8; 32],
        };
        sign_intent_cancel(self.config.hmac_secret.as_slice(), &mut cancel)
            .map_err(|err| SentinelError::GuardianIpcAuthFailed(err.to_string()))?;
        Ok(cancel)
    }

    /// Transmits an authenticated [`ProtectionTriggerIntent`] over `/run/hpm/sentinel-exec.sock`
    /// (`HPMX` + `SO_PEERCRED`) and returns the guardian's [`ProtectionIntentAck`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) on peer auth / seq mismatch,
    /// or [`SentinelError::Core`] / [`SentinelError::Io`] on UDS framing or transport errors.
    pub async fn dispatch_trigger_intent(
        &self,
        intent: &ProtectionTriggerIntent,
    ) -> Result<ProtectionIntentAck, SentinelError> {
        self.dispatch_trigger_intent_classified(intent)
            .await
            .map_err(DispatchFailureDisposition::into_error)
    }

    /// Transmits an authenticated [`ProtectionTriggerIntent`] and classifies any transport error
    /// as [`DispatchFailureDisposition::DefinitelyNotDelivered`] vs
    /// [`DispatchFailureDisposition::AmbiguousInFlight`].
    ///
    /// # Errors
    ///
    /// Returns [`DispatchFailureDisposition`] indicating whether any intent bytes reached the
    /// transport socket before the error occurred.
    pub async fn dispatch_trigger_intent_classified(
        &self,
        intent: &ProtectionTriggerIntent,
    ) -> Result<ProtectionIntentAck, DispatchFailureDisposition> {
        let payload = rkyv_to_aligned_bytes(intent).map_err(|err| {
            DispatchFailureDisposition::DefinitelyNotDelivered(SentinelError::Core(err))
        })?;
        self.dispatch_raw_frame_classified(
            GUARDIAN_LANE_TRIGGER_INTENT,
            intent.intent_seq,
            intent.chain_id,
            payload.as_slice(),
        )
        .await
    }

    /// Transmits an authenticated [`ProtectionIntentCancel`] over `/run/hpm/sentinel-exec.sock`
    /// (`HPMX` + `SO_PEERCRED`) and returns the guardian's [`ProtectionIntentAck`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::GuardianIpcAuthFailed`] (`E9130`) on peer auth / seq mismatch,
    /// or [`SentinelError::Core`] / [`SentinelError::Io`] on UDS framing or transport errors.
    pub async fn dispatch_cancel_intent(
        &self,
        cancel: &ProtectionIntentCancel,
    ) -> Result<ProtectionIntentAck, SentinelError> {
        let payload = rkyv_to_aligned_bytes(cancel)?;
        self.dispatch_raw_frame_classified(
            GUARDIAN_LANE_INTENT_CANCEL,
            cancel.intent_seq,
            cancel.chain_id,
            payload.as_slice(),
        )
        .await
        .map_err(DispatchFailureDisposition::into_error)
    }

    async fn connect_verified_stream(&self) -> Result<UnixStream, SentinelError> {
        let stream = UnixStream::connect(&self.config.socket_path).await?;
        if let Some(allowlist) = &self.config.allowed_peer_uids {
            verify_peer_cred(&stream, allowlist)
                .map_err(|err| SentinelError::GuardianIpcAuthFailed(err.to_string()))?;
        }
        Ok(stream)
    }

    async fn exchange_once_tracked(
        conn: &mut PooledGuardianConn,
        lane_id: u8,
        payload: &[u8],
        stage: &mut DeliveryStage,
    ) -> Result<HpmxHeader, ExExCoreError> {
        *stage = DeliveryStage::WriteStarted;
        write_hpmx_frame_vectored(
            &mut conn.stream,
            lane_id,
            HPMX_FLAG_REQUEST,
            payload,
            MAX_GUARDIAN_FRAME_BYTES,
        )
        .await?;
        read_hpmx_frame_into(
            &mut conn.stream,
            &mut conn.read_buf,
            MAX_GUARDIAN_FRAME_BYTES,
        )
        .await
    }

    async fn dispatch_raw_frame_classified(
        &self,
        lane_id: u8,
        expected_seq: u64,
        expected_chain_id: u64,
        payload: &[u8],
    ) -> Result<ProtectionIntentAck, DispatchFailureDisposition> {
        let mut pooled = self.pool.lock().await.take();
        let mut stage = DeliveryStage::BeforeWrite;

        let exchange = async {
            let (mut conn, header) = if let Some(mut existing) = pooled.take() {
                match Self::exchange_once_tracked(&mut existing, lane_id, payload, &mut stage).await
                {
                    Ok(hdr) => (existing, hdr),
                    Err(err) if is_retryable_stale_conn_error(&err) => {
                        stage = DeliveryStage::BeforeWrite;
                        let stream = self.connect_verified_stream().await?;
                        let mut fresh = PooledGuardianConn {
                            stream,
                            read_buf: existing.read_buf,
                        };
                        let hdr =
                            Self::exchange_once_tracked(&mut fresh, lane_id, payload, &mut stage)
                                .await?;
                        (fresh, hdr)
                    }
                    Err(err) => return Err(SentinelError::Core(err)),
                }
            } else {
                let stream = self.connect_verified_stream().await?;
                let mut fresh = PooledGuardianConn {
                    stream,
                    read_buf: HpmxAlignedBuf::with_capacity(512),
                };
                let hdr =
                    Self::exchange_once_tracked(&mut fresh, lane_id, payload, &mut stage).await?;
                (fresh, hdr)
            };

            if header.lane_id != GUARDIAN_LANE_INTENT_ACK {
                return Err(SentinelError::GuardianIpcAuthFailed(format!(
                    "expected guardian ack lane {GUARDIAN_LANE_INTENT_ACK}, got {}",
                    header.lane_id
                )));
            }
            let ack: ProtectionIntentAck = deserialize_rkyv_payload(&conn.read_buf)?;
            if ack.intent_seq != expected_seq || ack.chain_id != expected_chain_id {
                return Err(SentinelError::GuardianIpcAuthFailed(format!(
                    "guardian ack mismatch: expected seq={expected_seq} chain={expected_chain_id}, got seq={} chain={}",
                    ack.intent_seq, ack.chain_id
                )));
            }
            // Return healthy verified connection + aligned buffer to the pool for next dispatch.
            conn.read_buf.clear();
            *self.pool.lock().await = Some(conn);
            Ok(ack)
        };

        let result = tokio::time::timeout(self.config.request_timeout, exchange)
            .await
            .unwrap_or_else(|_| {
                Err(SentinelError::GuardianIpcAuthFailed(
                    "guardian UDS dispatch timed out waiting for ProtectionIntentAck".to_owned(),
                ))
            });

        result.map_err(|err| match stage {
            DeliveryStage::BeforeWrite => DispatchFailureDisposition::DefinitelyNotDelivered(err),
            DeliveryStage::WriteStarted => DispatchFailureDisposition::AmbiguousInFlight(err),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeliveryStage {
    BeforeWrite,
    WriteStarted,
}

fn is_retryable_stale_conn_error(err: &ExExCoreError) -> bool {
    match err {
        ExExCoreError::PeerClosed => true,
        ExExCoreError::Io(io_err) => matches!(
            io_err.kind(),
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

/// Zero-custody unsigned Tier-0 webhook / `SealedExecutable` notification payload
/// (`GuardianCustodyTier::Tier0UnsignedWebhook`, `SPEC-14 §3.6`, `INV-CLI-06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier0UnsignedWebhookPayload {
    /// Strictly monotonic 1-based intent sequence counter.
    pub intent_seq: u64,
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Canonical block height at which the threat was simulated.
    pub canonical_block_number: u64,
    /// Hex-encoded canonical block hash.
    pub canonical_block_hash: String,
    /// Policy label and digest.
    pub policy_label: String,
    /// Hex-encoded `policy_id`.
    pub policy_id: String,
    /// EIP-55 checksummed holder address.
    pub holder: String,
    /// Hex-encoded monitored `position_key`.
    pub position_key: String,
    /// Hex-encoded unsigned `HotExitPlan::plan_digest`.
    pub exit_plan_digest: String,
    /// Hex-encoded trigger evidence BLAKE3 digest.
    pub trigger_evidence_blake3: String,
    /// Optional hex-encoded threat transaction hash.
    pub threat_tx_hash: Option<String>,
    /// Recommended unwind percentage in basis points.
    pub unwind_pct_bps: u16,
    /// Joint `(I3)` maximum allowable priority fee / bribe in wei (decimal string for lossless JSON).
    pub c_bribe_max_wei: String,
    /// Short hard expiry timestamp in Unix seconds.
    pub expires_at_unix_secs: u64,
}

impl Tier0UnsignedWebhookPayload {
    /// Builds a deterministic zero-custody unsigned Tier-0 payload from trigger parameters.
    #[must_use]
    pub fn from_params(
        policy_label: &str,
        params: &TriggerIntentBuildParams,
        ttl_secs: u64,
    ) -> Self {
        Self {
            intent_seq: params.intent_seq,
            chain_id: params.overlay_pin.chain.chain_id().0,
            canonical_block_number: params.overlay_pin.canonical_block_number,
            canonical_block_hash: format!("{:#x}", params.overlay_pin.canonical_block_hash),
            policy_label: policy_label.to_owned(),
            policy_id: format!("{:#x}", params.policy_id),
            holder: params.holder.to_checksum(None),
            position_key: format!("{:#x}", params.position_key),
            exit_plan_digest: format!("{:#x}", params.exit_plan_digest),
            trigger_evidence_blake3: format!("{:#x}", params.trigger_evidence_blake3),
            threat_tx_hash: params.threat_tx_hash.map(|h| format!("{h:#x}")),
            unwind_pct_bps: params.unwind_pct_bps,
            c_bribe_max_wei: params.c_bribe_max_wei.to_string(),
            expires_at_unix_secs: params.now_unix_secs.saturating_add(ttl_secs),
        }
    }

    /// Serializes this payload to deterministic canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] if JSON serialization fails.
    pub fn to_json_string(&self) -> Result<String, SentinelError> {
        serde_json::to_string(self).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("serialize Tier-0 payload: {err}"))
        })
    }
}

/// Closed zero-`dyn` sink recording unsigned Tier-0 protection notifications (`INV-CLI-06`).
#[derive(Clone, Debug, Default)]
pub struct Tier0IntentSink {
    emitted: Vec<Tier0UnsignedWebhookPayload>,
}

impl Tier0IntentSink {
    /// Creates an empty [`Tier0IntentSink`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an unsigned Tier-0 webhook payload.
    pub fn emit(&mut self, payload: Tier0UnsignedWebhookPayload) {
        self.emitted.push(payload);
    }

    /// Returns all emitted unsigned payloads in chronological order.
    #[must_use]
    pub fn emitted(&self) -> &[Tier0UnsignedWebhookPayload] {
        &self.emitted
    }

    /// Drains all buffered unsigned payloads.
    pub fn drain(&mut self) -> Vec<Tier0UnsignedWebhookPayload> {
        core::mem::take(&mut self.emitted)
    }
}

/// Closed zero-`dyn` outbound intent transport embedded inside [`crate::engine::SentinelEngine`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed zero-custody guardian transport ontology (Tier0UnsignedOnly vs AuthenticatedUds)"
)]
#[derive(Clone, Debug)]
pub enum GuardianDispatchTransport {
    /// Pure zero-custody unsigned webhook/alert mode (no guardian UDS connected).
    Tier0UnsignedOnly,
    /// Authenticated zero-custody `HPMX` UDS client targeting isolated `hpm-exec` guardian daemon.
    AuthenticatedUds(GuardianIntentDispatcher),
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use hpm_domain::{BlockRef, DiagCode};
    use hpm_exex_core::{
        GuardianIntentStatus, GuardianIntentVerifier, HPMX_FLAG_RESPONSE, SecureUdsListener,
        read_hpmx_frame, write_hpmx_rkyv,
    };

    use super::*;

    fn sample_pin() -> OverlayPin {
        OverlayPin::from_block_ref(
            BlockRef {
                chain: Chain::Base,
                number: 25_000_000,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x22),
                timestamp: 1_793_901_700,
            },
            10_000_000,
            B256::repeat_byte(0x33),
            0,
        )
    }

    #[test]
    fn redb_state_store_persists_checkpoint_monotonic_seq_charges_and_uuids_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("sentinel_state.redb");

        let ckpt = ExExCheckpoint {
            chain_id: Chain::Base.chain_id().0,
            block_number: 25_000_000,
            block_hash: B256Bytes([0x11; 32]),
            parent_hash: B256Bytes([0x10; 32]),
            state_root: B256Bytes([0x22; 32]),
            reorg_epoch: 1,
            wal_generation: 9,
            finished_height: 25_000_000,
            rkyv_snapshot_file: "/run/hpm/snapshots/base-9.rkyv".to_owned(),
            watchlist_revision: 4,
        };
        let uuid = derive_replacement_uuid(
            Chain::Base,
            1,
            B256::repeat_byte(0xaa),
            B256::repeat_byte(0xbb),
        );

        {
            let store = SentinelStateStore::open(&db_path).expect("open store");
            store.save_checkpoint(&ckpt).expect("save ckpt");
            assert_eq!(store.next_intent_seq(8453).expect("seq 1"), 1);
            assert_eq!(store.next_intent_seq(8453).expect("seq 2"), 2);
            store
                .record_griefing_charge(
                    1,
                    GriefingCostCharge {
                        position_key: B256::repeat_byte(0xaa),
                        block_number: 25_000_000,
                        timestamp_secs: 1_793_901_700,
                        cost_base: U256::from(5_000u64),
                    },
                )
                .expect("record charge");
            store
                .record_pending_replacement_uuid(8453, B256::repeat_byte(0x11), uuid)
                .expect("record uuid");
        }

        // Reopen cleanly and verify durability + rollback.
        let store = SentinelStateStore::open(&db_path).expect("reopen store");
        assert_eq!(store.load_checkpoint(8453).expect("load ckpt"), Some(ckpt));
        assert_eq!(store.current_intent_seq(8453).expect("curr seq"), 2);
        assert_eq!(store.next_intent_seq(8453).expect("seq 3"), 3);
        let charges = store.load_griefing_charges().expect("load charges");
        assert_eq!(charges.len(), 1);
        assert_eq!(
            store
                .rollback_griefing_charges_above(24_999_999)
                .expect("rollback"),
            1
        );
        assert_eq!(store.load_griefing_charges().expect("empty"), Vec::new());

        let drained = store
            .take_pending_replacement_uuids(B256::repeat_byte(0x11))
            .expect("drain uuids");
        assert_eq!(drained, vec![uuid]);
    }

    #[test]
    fn dispatcher_rejects_short_hmac_key_and_ttl_above_12s_with_e9130() {
        let short_key = Zeroizing::new(vec![0x11u8; 16]);
        let err = GuardianDispatcherConfig::with_default_socket(short_key)
            .expect_err("short HMAC key must fail");
        assert_eq!(err.diag_code(), DiagCode::E9130);

        let bad_ttl = GuardianDispatcherConfig {
            socket_path: PathBuf::from("/tmp/unused.sock"),
            hmac_secret: Zeroizing::new(vec![0x22u8; 32]),
            allowed_peer_uids: None,
            request_timeout: DEFAULT_GUARDIAN_DISPATCH_TIMEOUT,
            intent_ttl_secs: 13, // > 12s ceiling
        };
        assert_eq!(
            GuardianIntentDispatcher::new(bad_ttl)
                .expect_err("TTL > 12s must fail")
                .diag_code(),
            DiagCode::E9130
        );
    }

    async fn serve_mock_guardian_trigger_and_cancel(
        listener: SecureUdsListener,
        server_secret: Vec<u8>,
        now_secs: u64,
    ) {
        let mut verifier = GuardianIntentVerifier::new(None);

        let (mut s1, _) = listener.accept_verified().await.expect("accept trigger");
        let frame1 = read_hpmx_frame(&mut s1, MAX_GUARDIAN_FRAME_BYTES)
            .await
            .expect("read trigger frame");
        assert_eq!(frame1.header.lane_id, GUARDIAN_LANE_TRIGGER_INTENT);
        let intent: ProtectionTriggerIntent =
            frame1.deserialize_payload().expect("deserialize trigger");
        verifier
            .verify_and_advance_trigger(&server_secret, &intent, now_secs)
            .expect("HMAC + monotonic seq + TTL must verify");

        let ack1 = ProtectionIntentAck {
            intent_seq: intent.intent_seq,
            chain_id: intent.chain_id,
            status: GuardianIntentStatus::Submitted,
            diag_code: None,
            tx_hash: Some(B256Bytes([0xee; 32])),
            detail: "submitted via Base 200ms PGA".to_owned(),
        };
        write_hpmx_rkyv(
            &mut s1,
            GUARDIAN_LANE_INTENT_ACK,
            HPMX_FLAG_RESPONSE,
            &ack1,
            MAX_GUARDIAN_FRAME_BYTES,
        )
        .await
        .expect("write trigger ack");
        drop(s1);

        let (mut s2, _) = listener.accept_verified().await.expect("accept cancel");
        let frame2 = read_hpmx_frame(&mut s2, MAX_GUARDIAN_FRAME_BYTES)
            .await
            .expect("read cancel frame");
        assert_eq!(frame2.header.lane_id, GUARDIAN_LANE_INTENT_CANCEL);
        let cancel: ProtectionIntentCancel =
            frame2.deserialize_payload().expect("deserialize cancel");
        verifier
            .verify_and_advance_cancel(&server_secret, &cancel, now_secs)
            .expect("cancel HMAC + seq + TTL must verify");

        let ack2 = ProtectionIntentAck {
            intent_seq: cancel.intent_seq,
            chain_id: cancel.chain_id,
            status: GuardianIntentStatus::Cancelled,
            diag_code: None,
            tx_hash: None,
            detail: "cancelled orphaned intents".to_owned(),
        };
        write_hpmx_rkyv(
            &mut s2,
            GUARDIAN_LANE_INTENT_ACK,
            HPMX_FLAG_RESPONSE,
            &ack2,
            MAX_GUARDIAN_FRAME_BYTES,
        )
        .await
        .expect("write cancel ack");
    }

    #[tokio::test]
    async fn zero_custody_hmac_trigger_and_cancel_round_trip_over_uds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("sentinel-exec.sock");
        let allowlist = PeerUidAllowlist::same_effective_uid().expect("euid");
        let secret = vec![0x5au8; 32];
        let listener =
            SecureUdsListener::bind(&sock_path, allowlist.clone()).expect("bind mock guardian");
        let now_secs: u64 = 1_793_901_700;
        let server = tokio::spawn(serve_mock_guardian_trigger_and_cancel(
            listener,
            secret.clone(),
            now_secs,
        ));

        let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
            socket_path: sock_path,
            hmac_secret: Zeroizing::new(secret),
            allowed_peer_uids: Some(allowlist),
            request_timeout: Duration::from_secs(2),
            intent_ttl_secs: 10,
        })
        .expect("valid dispatcher");

        let params = TriggerIntentBuildParams {
            intent_seq: 1,
            overlay_pin: sample_pin(),
            policy_id: B256::repeat_byte(0x01),
            holder: address!("0x1111111111111111111111111111111111111111"),
            position_key: B256::repeat_byte(0x02),
            confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
            custody_tier: GuardianCustodyTier::Tier2SafePresigned,
            trigger_evidence_blake3: B256::repeat_byte(0x03),
            threat_tx_hash: Some(B256::repeat_byte(0x04)),
            exit_plan_digest: B256::repeat_byte(0x05),
            unwind_pct_bps: 10_000,
            c_bribe_max_wei: 500_000_000_000_000,
            bundle_conditioning: BundleConditioningMode::L2SequencerPga,
            replacement_uuid: None,
            now_unix_secs: now_secs,
        };
        let intent = dispatcher
            .build_signed_trigger_intent(&params)
            .expect("sign trigger");
        let ack1 = dispatcher
            .dispatch_trigger_intent(&intent)
            .await
            .expect("dispatch trigger");
        assert_eq!(ack1.status, GuardianIntentStatus::Submitted);
        assert_eq!(ack1.intent_seq, 1);

        let cancel = dispatcher
            .build_signed_cancel_intent(
                2,
                Chain::Base,
                1,
                B256::repeat_byte(0x11),
                vec![[0xaa; 16]],
                now_secs,
            )
            .expect("sign cancel");
        let ack2 = dispatcher
            .dispatch_cancel_intent(&cancel)
            .await
            .expect("dispatch cancel");
        assert_eq!(ack2.status, GuardianIntentStatus::Cancelled);
        assert_eq!(ack2.intent_seq, 2);

        server.await.expect("mock guardian clean exit");
    }

    #[test]
    fn with_default_socket_enforces_same_effective_uid_peer_allowlist() {
        let expected = PeerUidAllowlist::same_effective_uid().expect("resolve current euid");
        let cfg = GuardianDispatcherConfig::with_default_socket(Zeroizing::new(vec![0x77u8; 32]))
            .expect("valid default socket config");
        assert_eq!(cfg.allowed_peer_uids, Some(expected));
        assert_eq!(cfg.socket_path, PathBuf::from(DEFAULT_GUARDIAN_SOCKET_PATH));
    }

    #[test]
    fn peek_and_ack_pending_replacement_uuids_preserves_unacknowledged_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SentinelStateStore::open(dir.path().join("peek_ack.redb")).expect("open store");
        let block_hash = B256::repeat_byte(0x42);
        let u1 = derive_replacement_uuid(
            Chain::EthereumMainnet,
            1,
            B256::repeat_byte(0x01),
            B256::repeat_byte(0x10),
        );
        let u2 = derive_replacement_uuid(
            Chain::EthereumMainnet,
            2,
            B256::repeat_byte(0x02),
            B256::repeat_byte(0x20),
        );
        store
            .record_pending_replacement_uuid(1, block_hash, u1)
            .expect("record u1");
        store
            .record_pending_replacement_uuid(1, block_hash, u2)
            .expect("record u2");

        // Peek is non-destructive across repeated reads.
        let peek1 = store
            .peek_pending_replacement_uuids(block_hash)
            .expect("peek 1");
        let peek2 = store
            .peek_pending_replacement_uuids(block_hash)
            .expect("peek 2");
        assert_eq!(peek1.len(), 2);
        assert_eq!(peek1, peek2);

        // Acking only u1 preserves u2 durably.
        assert_eq!(
            store
                .ack_pending_replacement_uuids(block_hash, &[u1])
                .expect("ack u1"),
            1
        );
        let remaining = store
            .peek_pending_replacement_uuids(block_hash)
            .expect("peek remaining");
        assert_eq!(remaining, vec![u2]);

        // Acking u2 clears the rest.
        assert_eq!(
            store
                .ack_pending_replacement_uuids(block_hash, &[u2])
                .expect("ack u2"),
            1
        );
        assert_eq!(
            store
                .peek_pending_replacement_uuids(block_hash)
                .expect("peek empty")
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn reserve_seq_without_charge_and_refused_socket_classifies_not_delivered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SentinelStateStore::open(dir.path().join("reserve.redb")).expect("open store");
        let params = AtomicExitCommitParams {
            chain: Chain::EthereumMainnet,
            position_key: B256::repeat_byte(0xaa),
            block_number: 22_000_000,
            block_hash: B256::repeat_byte(0xbb),
            timestamp_secs: 1_800_000_000,
            cost_base: U256::from(5_000u64),
            exit_plan_digest: B256::repeat_byte(0xcc),
            uuid_mode: ReplacementUuidCommitMode::RecordForEthereum,
        };
        let reserved = store
            .reserve_exit_dispatch_seq(&params)
            .expect("reserve seq");
        assert_eq!(reserved.intent_seq, 1);
        assert!(reserved.replacement_uuid.is_some());
        assert!(
            store
                .load_griefing_charges()
                .expect("load charges")
                .is_empty(),
            "reservation must not charge griefing budget before dispatch"
        );

        let missing_sock = dir.path().join("nonexistent-guardian.sock");
        let dispatcher = GuardianIntentDispatcher::new(GuardianDispatcherConfig {
            socket_path: missing_sock,
            hmac_secret: Zeroizing::new(vec![0x5au8; 32]),
            allowed_peer_uids: Some(PeerUidAllowlist::same_effective_uid().expect("euid")),
            request_timeout: Duration::from_millis(250),
            intent_ttl_secs: 10,
        })
        .expect("valid dispatcher");
        let intent = dispatcher
            .build_signed_trigger_intent(&TriggerIntentBuildParams {
                intent_seq: reserved.intent_seq,
                overlay_pin: sample_pin(),
                policy_id: B256::repeat_byte(0x01),
                holder: address!("0x1111111111111111111111111111111111111111"),
                position_key: params.position_key,
                confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
                custody_tier: GuardianCustodyTier::Tier2SafePresigned,
                trigger_evidence_blake3: B256::repeat_byte(0x03),
                threat_tx_hash: Some(B256::repeat_byte(0x04)),
                exit_plan_digest: params.exit_plan_digest,
                unwind_pct_bps: 10_000,
                c_bribe_max_wei: 500_000_000_000_000,
                bundle_conditioning: BundleConditioningMode::L1AtomicBackrun,
                replacement_uuid: reserved.replacement_uuid,
                now_unix_secs: params.timestamp_secs,
            })
            .expect("sign trigger");
        let err = dispatcher
            .dispatch_trigger_intent_classified(&intent)
            .await
            .expect_err("missing socket must fail");
        assert!(matches!(
            err,
            DispatchFailureDisposition::DefinitelyNotDelivered(_)
        ));
    }

    #[test]
    fn batch_peek_reserve_ack_and_atomic_match_single_apis_and_dedup_duplicates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SentinelStateStore::open(dir.path().join("batch_api.redb")).expect("open");
        let chain_id = Chain::Base.chain_id().0;

        // Empty / zero-count fast paths perform zero mutations.
        assert_eq!(
            store
                .peek_pending_replacement_uuids_batch(&[])
                .expect("empty peek")
                .len(),
            0
        );
        assert_eq!(
            store
                .reserve_intent_seq_range(chain_id, 0)
                .expect("zero reserve"),
            0
        );
        assert_eq!(store.current_intent_seq(chain_id).expect("seq 0"), 0);
        assert_eq!(
            store
                .ack_pending_replacement_uuids_batch(&[])
                .expect("empty ack"),
            0
        );
        assert_eq!(
            store
                .reserve_seq_and_ack_pending_uuids_atomic(chain_id, 0, &[])
                .expect("empty atomic"),
            (0, 0)
        );

        let b1 = B256::repeat_byte(0x11);
        let b2 = B256::repeat_byte(0x22);
        let b3 = B256::repeat_byte(0x33);
        let b_empty = B256::repeat_byte(0x44);
        let u1a = [0x01u8; 16];
        let u1b = [0x02u8; 16];
        let u2a = [0x03u8; 16];
        let u3a = [0x04u8; 16];
        for (b, u) in [(b1, u1a), (b1, u1b), (b2, u2a), (b3, u3a)] {
            store
                .record_pending_replacement_uuid(chain_id, b, u)
                .expect("record");
        }

        // Batch peek preserves first-occurrence input order, skips empty blocks, deduplicates duplicates.
        let batch = store
            .peek_pending_replacement_uuids_batch(&[b3, b_empty, b1, b3, b2, b1])
            .expect("batch peek");
        assert_eq!(
            batch,
            vec![
                (b3, store.peek_pending_replacement_uuids(b3).expect("p3")),
                (b1, store.peek_pending_replacement_uuids(b1).expect("p1")),
                (b2, store.peek_pending_replacement_uuids(b2).expect("p2")),
            ]
        );

        // Contiguous sequence reservation matches sequential next_intent_seq.
        let first = store
            .reserve_intent_seq_range(chain_id, 3)
            .expect("reserve 3");
        assert_eq!(first, 1);
        assert_eq!(store.current_intent_seq(chain_id).expect("seq 3"), 3);
        assert_eq!(store.next_intent_seq(chain_id).expect("next 4"), 4);

        // Partial batch ack removes only targeted blocks/UUIDs.
        let removed = store
            .ack_pending_replacement_uuids_batch(&[(b1, &[u1a]), (b2, &[u2a])])
            .expect("batch ack");
        assert_eq!(removed, 2);
        assert_eq!(
            store.peek_pending_replacement_uuids(b1).expect("rem b1"),
            vec![u1b]
        );
        assert_eq!(
            store
                .peek_pending_replacement_uuids(b2)
                .expect("rem b2")
                .len(),
            0
        );

        // Atomic reserve + ack clears remaining blocks in one commit.
        let (atomic_first, atomic_removed) = store
            .reserve_seq_and_ack_pending_uuids_atomic(chain_id, 2, &[(b1, &[u1b]), (b3, &[u3a])])
            .expect("atomic");
        assert_eq!(atomic_first, 5);
        assert_eq!(atomic_removed, 2);
        assert_eq!(store.current_intent_seq(chain_id).expect("seq 6"), 6);
        assert_eq!(
            store
                .peek_pending_replacement_uuids_batch(&[b1, b2, b3])
                .expect("all cleared")
                .len(),
            0
        );
    }

    #[test]
    fn batch_seq_reservation_overflow_fails_closed_without_deleting_uuids() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SentinelStateStore::open(dir.path().join("overflow.redb")).expect("open");
        let chain_id = Chain::Base.chain_id().0;
        let b1 = B256::repeat_byte(0x91);
        let u1 = [0x99u8; 16];
        store
            .record_pending_replacement_uuid(chain_id, b1, u1)
            .expect("record uuid");

        // Seed INTENT_SEQ_TABLE to u64::MAX - 1 so reserving 2 overflows.
        {
            let wtxn = store.db.begin_write().expect("wtxn");
            {
                let mut tbl = wtxn.open_table(INTENT_SEQ_TABLE).expect("tbl");
                let _ = tbl.insert(chain_id, u64::MAX - 1).expect("seed near max");
            }
            wtxn.commit().expect("commit seed");
        }

        assert!(
            store.reserve_intent_seq_range(chain_id, 2).is_err(),
            "range reservation overflowing u64::MAX must fail closed"
        );
        assert!(
            store
                .reserve_seq_and_ack_pending_uuids_atomic(chain_id, 2, &[(b1, &[u1])])
                .is_err(),
            "atomic seq+ack overflowing u64::MAX must fail closed"
        );
        assert_eq!(
            store
                .peek_pending_replacement_uuids(b1)
                .expect("uuid intact"),
            vec![u1],
            "failed atomic overflow must roll back and leave pending UUID durable"
        );
        assert_eq!(
            store.current_intent_seq(chain_id).expect("seq unchanged"),
            u64::MAX - 1
        );
    }
}

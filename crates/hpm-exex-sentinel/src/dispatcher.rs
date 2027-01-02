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

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use hashbrown::{HashMap, HashSet};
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
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    TableError,
};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use tokio::net::UnixStream;
use tokio::sync::{
    Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, RwLock as AsyncRwLock,
    RwLockReadGuard as AsyncRwLockReadGuard, RwLockWriteGuard as AsyncRwLockWriteGuard,
};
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

/// Secondary `redb` index over `griefing_charges_24h` mapping
/// `[timestamp_be(8) || primary_key(48)] -> ()` for `O(log N + K)` 24-hour window pruning.
const GRIEFING_CHARGES_BY_TS_TABLE: TableDefinition<'_, &[u8], ()> =
    TableDefinition::new("griefing_charges_by_ts");

/// Secondary `redb` index over `griefing_charges_24h` mapping
/// `[block_number_be(8) || primary_key(48)] -> ()` for `O(log N + K)` reorg rollback.
const GRIEFING_CHARGES_BY_BLOCK_TABLE: TableDefinition<'_, &[u8], ()> =
    TableDefinition::new("griefing_charges_by_block");

/// `redb` metadata table tracking store schema and secondary-index migration versions.
const STORE_META_TABLE: TableDefinition<'_, &str, u64> =
    TableDefinition::new("sentinel_store_meta");

/// Metadata key recording the backfilled schema version of the griefing-charge secondary indexes.
const META_KEY_GRIEFING_INDEX_VERSION: &str = "griefing_charges_index_version";

/// Current schema version for `griefing_charges_by_ts` and `griefing_charges_by_block`.
const CURRENT_GRIEFING_INDEX_VERSION: u64 = 1;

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

type PendingUuidEntry = (B256, [u8; 16]);
type PendingUuidBatch = SmallVec<[PendingUuidEntry; 16]>;
type GriefingKey = [u8; 48];
type GriefingKeyBatch = SmallVec<[GriefingKey; 16]>;
type PrunedGriefingKeys = SmallVec<[GriefingKey; 8]>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CachedBound {
    #[default]
    Unknown,
    Empty,
    Value(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PruneCheckMode {
    CheckAndPrune,
    SkipKnownFresh,
}

struct PruneUpsertOutcome {
    pruned_keys: PrunedGriefingKeys,
    observed_min_ts: CachedBound,
    charge_key: GriefingKey,
    prev_ts: Option<u64>,
}

#[inline]
fn lock_mutex<T>(mutex: &AsyncMutex<T>) -> AsyncMutexGuard<'_, T> {
    let mut spins: u32 = 0;
    loop {
        if let Ok(guard) = mutex.try_lock() {
            return guard;
        }
        if spins < 16 {
            std::hint::spin_loop();
        } else {
            std::thread::yield_now();
        }
        spins = spins.saturating_add(1);
    }
}

#[inline]
fn read_lock<T>(lock: &AsyncRwLock<T>) -> AsyncRwLockReadGuard<'_, T> {
    let mut spins: u32 = 0;
    loop {
        if let Ok(guard) = lock.try_read() {
            return guard;
        }
        if spins < 16 {
            std::hint::spin_loop();
        } else {
            std::thread::yield_now();
        }
        spins = spins.saturating_add(1);
    }
}

#[inline]
fn write_lock<T>(lock: &AsyncRwLock<T>) -> AsyncRwLockWriteGuard<'_, T> {
    let mut spins: u32 = 0;
    loop {
        if let Ok(guard) = lock.try_write() {
            return guard;
        }
        if spins < 16 {
            std::hint::spin_loop();
        } else {
            std::thread::yield_now();
        }
        spins = spins.saturating_add(1);
    }
}

fn copy_checkpoint(ckpt: &ExExCheckpoint) -> ExExCheckpoint {
    ExExCheckpoint {
        chain_id: ckpt.chain_id,
        block_number: ckpt.block_number,
        block_hash: ckpt.block_hash,
        parent_hash: ckpt.parent_hash,
        state_root: ckpt.state_root,
        reorg_epoch: ckpt.reorg_epoch,
        wal_generation: ckpt.wal_generation,
        finished_height: ckpt.finished_height,
        rkyv_snapshot_file: String::from(ckpt.rkyv_snapshot_file.as_str()),
        watchlist_revision: ckpt.watchlist_revision,
    }
}

#[derive(Debug, Default)]
struct CachedGriefingCharges {
    /// Exact `GRIEFING_CHARGES_TABLE` mirror in canonical lexicographic B-tree key order.
    rows: BTreeMap<GriefingKey, GriefingCostCharge>,
    /// Flat copy in canonical key order for single-memcpy `load_griefing_charges`.
    flat: Vec<GriefingCostCharge>,
    flat_valid: bool,
}

impl CachedGriefingCharges {
    const fn empty() -> Self {
        Self {
            rows: BTreeMap::new(),
            flat: Vec::new(),
            flat_valid: true,
        }
    }
}

/// Coherent in-memory state mirror for [`SentinelStateStore`].
///
/// Every entry is populated lazily on first read (or seeded as empty at `open` when O(1) table
/// metadata proves emptiness) and updated strictly AFTER `Durability::Immediate` `redb` commits
/// succeed under `SentinelStateStore::write_guard`.
#[derive(Debug, Default)]
struct SentinelStateCache {
    checkpoints: SmallVec<[(u64, Option<ExExCheckpoint>); 4]>,
    intent_seqs: SmallVec<[(u64, u64); 4]>,
    min_griefing_ts: CachedBound,
    max_griefing_block: CachedBound,
    griefing_charges: Option<CachedGriefingCharges>,
    pending_uuids: Option<HashMap<B256, Vec<[u8; 16]>>>,
}

impl SentinelStateCache {
    fn seed_empty_charges(&mut self) {
        self.griefing_charges = Some(CachedGriefingCharges::empty());
        self.min_griefing_ts = CachedBound::Empty;
        self.max_griefing_block = CachedBound::Empty;
    }

    fn get_checkpoint(&self, chain_id: u64) -> Option<&Option<ExExCheckpoint>> {
        self.checkpoints
            .iter()
            .find(|(cid, _)| *cid == chain_id)
            .map(|(_, ckpt)| ckpt)
    }

    fn set_checkpoint(&mut self, chain_id: u64, ckpt: Option<ExExCheckpoint>) {
        if let Some((_, slot)) = self
            .checkpoints
            .iter_mut()
            .find(|(cid, _)| *cid == chain_id)
        {
            *slot = ckpt;
        } else {
            self.checkpoints.push((chain_id, ckpt));
        }
    }

    fn get_intent_seq(&self, chain_id: u64) -> Option<u64> {
        self.intent_seqs
            .iter()
            .find(|(cid, _)| *cid == chain_id)
            .map(|(_, seq)| *seq)
    }

    fn set_intent_seq(&mut self, chain_id: u64, seq: u64) {
        if let Some((_, slot)) = self
            .intent_seqs
            .iter_mut()
            .find(|(cid, _)| *cid == chain_id)
        {
            *slot = seq;
        } else {
            self.intent_seqs.push((chain_id, seq));
        }
    }

    const fn prune_mode_for(&self, prune_cutoff_secs: u64) -> PruneCheckMode {
        if prune_cutoff_secs == 0 {
            return PruneCheckMode::SkipKnownFresh;
        }
        match self.min_griefing_ts {
            CachedBound::Empty => PruneCheckMode::SkipKnownFresh,
            CachedBound::Value(min_ts) if min_ts >= prune_cutoff_secs => {
                PruneCheckMode::SkipKnownFresh
            }
            CachedBound::Unknown | CachedBound::Value(_) => PruneCheckMode::CheckAndPrune,
        }
    }

    fn apply_griefing_upsert(
        &mut self,
        key: GriefingKey,
        charge: GriefingCostCharge,
        prev_ts: Option<u64>,
    ) {
        match self.max_griefing_block {
            CachedBound::Empty => {
                self.max_griefing_block = CachedBound::Value(charge.block_number);
            }
            CachedBound::Value(m) => {
                self.max_griefing_block = CachedBound::Value(m.max(charge.block_number));
            }
            CachedBound::Unknown => {}
        }
        if let Some(old_ts) = prev_ts
            && old_ts != charge.timestamp_secs
            && self.min_griefing_ts == CachedBound::Value(old_ts)
        {
            self.min_griefing_ts = CachedBound::Unknown;
        } else {
            match self.min_griefing_ts {
                CachedBound::Empty => {
                    self.min_griefing_ts = CachedBound::Value(charge.timestamp_secs);
                }
                CachedBound::Value(m) => {
                    self.min_griefing_ts = CachedBound::Value(m.min(charge.timestamp_secs));
                }
                CachedBound::Unknown => {}
            }
        }
        if let Some(g) = &mut self.griefing_charges {
            let _ = g.rows.insert(key, charge);
            g.flat_valid = false;
        }
    }

    fn apply_griefing_prune_and_upsert(
        &mut self,
        outcome: &PruneUpsertOutcome,
        charge: GriefingCostCharge,
    ) {
        if outcome.pruned_keys.is_empty() {
            if outcome.observed_min_ts != CachedBound::Unknown {
                self.min_griefing_ts = outcome.observed_min_ts;
            }
            self.apply_griefing_upsert(outcome.charge_key, charge, outcome.prev_ts);
            return;
        }
        if let Some(g) = &mut self.griefing_charges {
            for pk in &outcome.pruned_keys {
                let _ = g.rows.remove(pk);
            }
            let _ = g.rows.insert(outcome.charge_key, charge);
            g.flat_valid = false;
            if g.rows.len() == 1 {
                self.min_griefing_ts = CachedBound::Value(charge.timestamp_secs);
                self.max_griefing_block = CachedBound::Value(charge.block_number);
                return;
            }
        }
        self.min_griefing_ts = CachedBound::Unknown;
        self.max_griefing_block = CachedBound::Unknown;
    }

    fn apply_griefing_deletes(&mut self, deleted_keys: &[GriefingKey]) {
        if deleted_keys.is_empty() {
            return;
        }
        if let Some(g) = &mut self.griefing_charges {
            for pk in deleted_keys {
                let _ = g.rows.remove(pk);
            }
            g.flat_valid = false;
            if g.rows.is_empty() {
                self.min_griefing_ts = CachedBound::Empty;
                self.max_griefing_block = CachedBound::Empty;
                return;
            }
        }
        self.min_griefing_ts = CachedBound::Unknown;
        self.max_griefing_block = CachedBound::Unknown;
    }

    fn insert_pending_uuid(&mut self, block_hash: B256, uuid: [u8; 16]) {
        if let Some(map) = &mut self.pending_uuids {
            let list = map.entry(block_hash).or_default();
            if let Err(pos) = list.binary_search(&uuid) {
                list.insert(pos, uuid);
            }
        }
    }

    fn remove_pending_uuids(&mut self, removed: &[PendingUuidEntry]) {
        if let Some(map) = &mut self.pending_uuids {
            for &(block_hash, uuid) in removed {
                let remove_entry = map.get_mut(&block_hash).is_some_and(|list| {
                    if let Ok(pos) = list.binary_search(&uuid) {
                        let _ = list.remove(pos);
                    }
                    list.is_empty()
                });
                if remove_entry {
                    let _ = map.remove(&block_hash);
                }
            }
        }
    }
}

/// Crash-atomic durable `redb 5.0.0` store backing `ExExCheckpoint`, monotonic `intent_seq`,
/// Layer-4 anti-griefing charges, and pending L1 `replacementUuid`s (`SPEC-14 §2.4 & §5.2`).
#[derive(Debug)]
pub struct SentinelStateStore {
    db: Database,
    write_guard: AsyncMutex<()>,
    cache: AsyncRwLock<SentinelStateCache>,
}

impl SentinelStateStore {
    /// Opens or creates `sentinel_state.redb` at `path` and initializes all tables durably.
    ///
    /// Already-migrated healthy databases return after a read-only verification pass with zero
    /// write transactions. Legacy databases (or databases with secondary-index cardinality drift)
    /// are upgraded and backfilled atomically in a single `Durability::Immediate` write
    /// transaction. Unknown future schema versions fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on database creation, unsupported
    /// future schema version, corrupt primary row during backfill, or table init failure.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SentinelError> {
        let (store, _) = Self::open_with_migration_flag(path)?;
        Ok(store)
    }

    /// Opens or creates `sentinel_state.redb`, returning `(store, ran_write_txn)` where
    /// `ran_write_txn` is `false` when an already-migrated healthy database took the read-only
    /// verification fast path.
    #[expect(
        clippy::too_many_lines,
        reason = "atomic schema init, secondary-index backfill, and initial cache seeding"
    )]
    fn open_with_migration_flag(path: impl AsRef<Path>) -> Result<(Self, bool), SentinelError> {
        let db = Database::create(path.as_ref())
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("open redb failed: {err}")))?;

        if let Some(cache) = Self::verify_ready_read_only(&db)? {
            return Ok((
                Self {
                    db,
                    write_guard: AsyncMutex::new(()),
                    cache: AsyncRwLock::new(cache),
                },
                false,
            ));
        }

        let mut write_txn = db
            .begin_write()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("begin init write: {err}")))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let (charges_empty, pending_empty) = {
            let _ = write_txn.open_table(CHECKPOINTS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open checkpoints table: {err}"))
            })?;
            let _ = write_txn.open_table(INTENT_SEQ_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open intent_seq table: {err}"))
            })?;
            let charges_table = write_txn
                .open_table(GRIEFING_CHARGES_TABLE)
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
                })?;
            let mut by_ts_table =
                write_txn
                    .open_table(GRIEFING_CHARGES_BY_TS_TABLE)
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "open griefing_charges_by_ts table: {err}"
                        ))
                    })?;
            let mut by_block_table = write_txn
                .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!(
                        "open griefing_charges_by_block table: {err}"
                    ))
                })?;
            let mut meta_table = write_txn.open_table(STORE_META_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open sentinel_store_meta table: {err}"))
            })?;
            let pending_table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
            })?;

            let index_version = meta_table
                .get(META_KEY_GRIEFING_INDEX_VERSION)
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("read griefing index version: {err}"))
                })?
                .map(|guard| guard.value());
            if let Some(version) = index_version
                && version > CURRENT_GRIEFING_INDEX_VERSION
            {
                return Err(SentinelError::WalOrCheckpoint(format!(
                    "unsupported future griefing index schema version {version} (max supported {CURRENT_GRIEFING_INDEX_VERSION})"
                )));
            }

            let primary_len = charges_table.len().map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("count griefing_charges rows: {err}"))
            })?;
            let by_ts_len = by_ts_table.len().map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("count griefing_charges_by_ts rows: {err}"))
            })?;
            let by_block_len = by_block_table.len().map_err(|err| {
                SentinelError::WalOrCheckpoint(format!(
                    "count griefing_charges_by_block rows: {err}"
                ))
            })?;
            let secondary_len_mismatch = primary_len != by_ts_len || primary_len != by_block_len;

            if index_version != Some(CURRENT_GRIEFING_INDEX_VERSION) || secondary_len_mismatch {
                backfill_griefing_secondary_indexes(
                    &charges_table,
                    &mut by_ts_table,
                    &mut by_block_table,
                )?;
                let _ = meta_table
                    .insert(
                        META_KEY_GRIEFING_INDEX_VERSION,
                        CURRENT_GRIEFING_INDEX_VERSION,
                    )
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "write griefing index version: {err}"
                        ))
                    })?;
            }
            let pending_is_empty = pending_table.is_empty().map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("check pending_uuids empty: {err}"))
            })?;
            (primary_len == 0, pending_is_empty)
        };
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit init tables: {err}")))?;
        let mut cache = SentinelStateCache::default();
        if charges_empty {
            cache.seed_empty_charges();
        }
        if pending_empty {
            cache.pending_uuids = Some(HashMap::new());
        }
        Ok((
            Self {
                db,
                write_guard: AsyncMutex::new(()),
                cache: AsyncRwLock::new(cache),
            },
            true,
        ))
    }

    /// Checks in a single read-only transaction whether all 7 store tables exist, the griefing
    /// index schema version matches [`CURRENT_GRIEFING_INDEX_VERSION`], and both secondary
    /// indexes match the primary table's `O(1)` row count.
    fn verify_ready_read_only(db: &Database) -> Result<Option<SentinelStateCache>, SentinelError> {
        fn open_opt<T>(res: Result<T, TableError>, name: &str) -> Result<Option<T>, SentinelError> {
            match res {
                Ok(table) => Ok(Some(table)),
                Err(TableError::TableDoesNotExist(_)) => Ok(None),
                Err(err) => Err(SentinelError::WalOrCheckpoint(format!(
                    "open {name} table for read verification: {err}"
                ))),
            }
        }

        let read_txn = db.begin_read().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin init read verification: {err}"))
        })?;
        if open_opt(read_txn.open_table(CHECKPOINTS_TABLE), "exex_checkpoints")?.is_none()
            || open_opt(read_txn.open_table(INTENT_SEQ_TABLE), "guardian_intent_seq")?.is_none()
        {
            return Ok(None);
        }
        let Some(pending_table) = open_opt(
            read_txn.open_table(PENDING_UUIDS_TABLE),
            "pending_replacement_uuids",
        )?
        else {
            return Ok(None);
        };
        let Some(charges_table) = open_opt(
            read_txn.open_table(GRIEFING_CHARGES_TABLE),
            "griefing_charges_24h",
        )?
        else {
            return Ok(None);
        };
        let Some(by_ts_table) = open_opt(
            read_txn.open_table(GRIEFING_CHARGES_BY_TS_TABLE),
            "griefing_charges_by_ts",
        )?
        else {
            return Ok(None);
        };
        let Some(by_block_table) = open_opt(
            read_txn.open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE),
            "griefing_charges_by_block",
        )?
        else {
            return Ok(None);
        };
        let Some(meta_table) =
            open_opt(read_txn.open_table(STORE_META_TABLE), "sentinel_store_meta")?
        else {
            return Ok(None);
        };

        let index_version = meta_table
            .get(META_KEY_GRIEFING_INDEX_VERSION)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("read griefing index version: {err}"))
            })?
            .map(|guard| guard.value());
        match index_version {
            Some(version) if version > CURRENT_GRIEFING_INDEX_VERSION => {
                return Err(SentinelError::WalOrCheckpoint(format!(
                    "unsupported future griefing index schema version {version} (max supported {CURRENT_GRIEFING_INDEX_VERSION})"
                )));
            }
            Some(CURRENT_GRIEFING_INDEX_VERSION) => {}
            _ => return Ok(None),
        }

        let primary_len = charges_table.len().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("count griefing_charges rows: {err}"))
        })?;
        let by_ts_len = by_ts_table.len().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("count griefing_charges_by_ts rows: {err}"))
        })?;
        let by_block_len = by_block_table.len().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("count griefing_charges_by_block rows: {err}"))
        })?;
        if primary_len != by_ts_len || primary_len != by_block_len {
            return Ok(None);
        }
        let pending_is_empty = pending_table.is_empty().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("check pending_uuids empty: {err}"))
        })?;
        let mut cache = SentinelStateCache::default();
        if primary_len == 0 {
            cache.seed_empty_charges();
        }
        if pending_is_empty {
            cache.pending_uuids = Some(HashMap::new());
        }
        Ok(Some(cache))
    }

    fn load_pending_uuids_from_db(&self) -> Result<HashMap<B256, Vec<[u8; 16]>>, SentinelError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("begin uuid load: {err}")))?;
        let table = read_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
        })?;
        let mut map: HashMap<B256, Vec<[u8; 16]>> = HashMap::new();
        for entry in table.iter().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("iter pending_uuids table: {err}"))
        })? {
            let (k_guard, _) = entry
                .map_err(|err| SentinelError::WalOrCheckpoint(format!("read uuid row: {err}")))?;
            let k = k_guard.value();
            if let (Some(bh_slice), Some(u_slice)) = (k.get(0..32), k.get(32..48))
                && let Ok(uuid) = <[u8; 16]>::try_from(u_slice)
            {
                let block_hash = B256::from_slice(bh_slice);
                map.entry(block_hash).or_default().push(uuid);
            }
        }
        Ok(map)
    }

    fn ensure_pending_uuids_loaded_locked(&self) -> Result<(), SentinelError> {
        if read_lock(&self.cache).pending_uuids.is_some() {
            return Ok(());
        }
        let loaded = self.load_pending_uuids_from_db()?;
        write_lock(&self.cache).pending_uuids = Some(loaded);
        Ok(())
    }

    fn ensure_pending_uuids_loaded(&self) -> Result<(), SentinelError> {
        if read_lock(&self.cache).pending_uuids.is_some() {
            return Ok(());
        }
        let _wg = lock_mutex(&self.write_guard);
        self.ensure_pending_uuids_loaded_locked()
    }

    /// Persists `checkpoint` atomically with [`Durability::Immediate`] (`fsync`) strictly BEFORE
    /// `ExExEvent::FinishedHeight` is emitted (`SPEC-14 §5.2`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) if serialization or commit fails.
    pub fn save_checkpoint(&self, checkpoint: &ExExCheckpoint) -> Result<(), SentinelError> {
        let bytes = checkpoint.to_rkyv_bytes()?;
        let _wg = lock_mutex(&self.write_guard);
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
        write_lock(&self.cache)
            .set_checkpoint(checkpoint.chain_id, Some(copy_checkpoint(checkpoint)));
        Ok(())
    }

    /// Loads and `bytecheck`-validates the persisted [`ExExCheckpoint`] for `chain_id`.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on read or `bytecheck` failure.
    pub fn load_checkpoint(&self, chain_id: u64) -> Result<Option<ExExCheckpoint>, SentinelError> {
        {
            let cache = read_lock(&self.cache);
            if let Some(cached) = cache.get_checkpoint(chain_id) {
                return Ok(cached.as_ref().map(copy_checkpoint));
            }
        }
        let _wg = lock_mutex(&self.write_guard);
        {
            let cache = read_lock(&self.cache);
            if let Some(cached) = cache.get_checkpoint(chain_id) {
                return Ok(cached.as_ref().map(copy_checkpoint));
            }
        }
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
            write_lock(&self.cache).set_checkpoint(chain_id, None);
            return Ok(None);
        };
        let ckpt = ExExCheckpoint::from_rkyv_bytes(guard.value())?;
        write_lock(&self.cache).set_checkpoint(chain_id, Some(copy_checkpoint(&ckpt)));
        Ok(Some(ckpt))
    }

    /// Atomically allocates and durably commits (`Durability::Immediate`) the next strictly
    /// monotonic 1-based `intent_seq` for `chain_id` (`SPEC-14 §3.6`, anti-replay).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on overflow or storage commit error.
    pub fn next_intent_seq(&self, chain_id: u64) -> Result<u64, SentinelError> {
        let _wg = lock_mutex(&self.write_guard);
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
        write_lock(&self.cache).set_intent_seq(chain_id, next);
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
        let _wg = lock_mutex(&self.write_guard);
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin intent_seq range write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let (first, new_tip) = {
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
            (first_val, new_tip)
        };
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit intent_seq range: {err}"))
        })?;
        write_lock(&self.cache).set_intent_seq(chain_id, new_tip);
        Ok(first)
    }

    /// Reads the last durably persisted `intent_seq` for `chain_id` (`0` if none yet).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on read failure.
    pub fn current_intent_seq(&self, chain_id: u64) -> Result<u64, SentinelError> {
        let cached = read_lock(&self.cache).get_intent_seq(chain_id);
        if let Some(seq) = cached {
            return Ok(seq);
        }
        let _wg = lock_mutex(&self.write_guard);
        let cached_again = read_lock(&self.cache).get_intent_seq(chain_id);
        if let Some(seq) = cached_again {
            return Ok(seq);
        }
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
        write_lock(&self.cache).set_intent_seq(chain_id, val);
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
        let _wg = lock_mutex(&self.write_guard);
        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin griefing charge write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let (charge_key, prev_ts) = {
            let mut charges_table =
                write_txn
                    .open_table(GRIEFING_CHARGES_TABLE)
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "open griefing_charges table: {err}"
                        ))
                    })?;
            let mut by_ts_table =
                write_txn
                    .open_table(GRIEFING_CHARGES_BY_TS_TABLE)
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "open griefing_charges_by_ts table: {err}"
                        ))
                    })?;
            let mut by_block_table = write_txn
                .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
                .map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!(
                        "open griefing_charges_by_block table: {err}"
                    ))
                })?;
            upsert_griefing_charge_indexed(
                &mut charges_table,
                &mut by_ts_table,
                &mut by_block_table,
                intent_seq,
                charge,
            )?
        };
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit griefing charge: {err}"))
        })?;
        write_lock(&self.cache).apply_griefing_upsert(charge_key, charge, prev_ts);
        Ok(())
    }

    /// Loads all persisted [`GriefingCostCharge`] rows to rehydrate [`crate::antibait::AntiGriefingLedger`].
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on read or malformed row error.
    pub fn load_griefing_charges(&self) -> Result<Vec<GriefingCostCharge>, SentinelError> {
        {
            let cache = read_lock(&self.cache);
            if let Some(cached) = &cache.griefing_charges
                && cached.flat_valid
            {
                return Ok(Vec::from(cached.flat.as_slice()));
            }
        }
        let _wg = lock_mutex(&self.write_guard);
        {
            let mut cache = write_lock(&self.cache);
            if let Some(cached) = &mut cache.griefing_charges {
                if !cached.flat_valid {
                    cached.flat.clear();
                    cached.flat.reserve(cached.rows.len());
                    cached.flat.extend(cached.rows.values().copied());
                    cached.flat_valid = true;
                }
                return Ok(Vec::from(cached.flat.as_slice()));
            }
        }
        let read_txn = self.db.begin_read().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin griefing charges read: {err}"))
        })?;
        let table = read_txn.open_table(GRIEFING_CHARGES_TABLE).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
        })?;
        let row_count = usize::try_from(table.len().unwrap_or(0)).unwrap_or(0);
        let mut rows = BTreeMap::new();
        let mut flat = Vec::with_capacity(row_count);
        let mut min_ts: Option<u64> = None;
        let mut max_blk: Option<u64> = None;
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
            let primary_key = <[u8; 48]>::try_from(k).map_err(|_| {
                SentinelError::WalOrCheckpoint("corrupt griefing_charges row length".to_owned())
            })?;
            let blk_arr = <[u8; 8]>::try_from(blk_slice).map_err(|_| {
                SentinelError::WalOrCheckpoint("corrupt block_number bytes".to_owned())
            })?;
            let ts_arr = <[u8; 8]>::try_from(ts_slice).map_err(|_| {
                SentinelError::WalOrCheckpoint("corrupt timestamp bytes".to_owned())
            })?;
            let block_number = u64::from_be_bytes(blk_arr);
            let timestamp_secs = u64::from_be_bytes(ts_arr);
            let charge = GriefingCostCharge {
                position_key: B256::from_slice(pos_slice),
                block_number,
                timestamp_secs,
                cost_base: U256::from_be_slice(cost_slice),
            };
            min_ts = Some(min_ts.map_or(timestamp_secs, |m| m.min(timestamp_secs)));
            max_blk = Some(max_blk.map_or(block_number, |m| m.max(block_number)));
            let _ = rows.insert(primary_key, charge);
            flat.push(charge);
        }
        let out = Vec::from(flat.as_slice());
        let mut cache = write_lock(&self.cache);
        cache.min_griefing_ts = min_ts.map_or(CachedBound::Empty, CachedBound::Value);
        cache.max_griefing_block = max_blk.map_or(CachedBound::Empty, CachedBound::Value);
        cache.griefing_charges = Some(CachedGriefingCharges {
            rows,
            flat,
            flat_valid: true,
        });
        drop(cache);
        Ok(out)
    }

    /// Deletes persisted [`GriefingCostCharge`] rows belonging to orphaned blocks strictly above
    /// `reverted_to_block` using the `griefing_charges_by_block` secondary index (`O(log N + K)`).
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] (`E9001`) on storage failure.
    pub fn rollback_griefing_charges_above(
        &self,
        reverted_to_block: u64,
    ) -> Result<usize, SentinelError> {
        let Some(first_orphaned_block) = reverted_to_block.checked_add(1) else {
            return Ok(0);
        };

        // O(1) in-memory fast path: avoids opening a redb read transaction when cached max_block
        // already proves zero orphaned charges exist above `reverted_to_block`.
        let cached_max = read_lock(&self.cache).max_griefing_block;
        match cached_max {
            CachedBound::Empty => return Ok(0),
            CachedBound::Value(max_block) if max_block < first_orphaned_block => return Ok(0),
            CachedBound::Unknown | CachedBound::Value(_) => {}
        }

        let _wg = lock_mutex(&self.write_guard);
        let max_bound = {
            let current = read_lock(&self.cache).max_griefing_block;
            if current == CachedBound::Unknown {
                let read_txn = self.db.begin_read().map_err(|err| {
                    SentinelError::WalOrCheckpoint(format!("begin rollback read: {err}"))
                })?;
                let by_block_table = read_txn
                    .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
                    .map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "open griefing_charges_by_block table: {err}"
                        ))
                    })?;
                let observed = if let Some((last_key_guard, _)) =
                    by_block_table.last().map_err(|err| {
                        SentinelError::WalOrCheckpoint(format!(
                            "read last griefing_charges_by_block: {err}"
                        ))
                    })? {
                    CachedBound::Value(decode_griefing_index_prefix_u64(last_key_guard.value())?)
                } else {
                    CachedBound::Empty
                };
                write_lock(&self.cache).max_griefing_block = observed;
                observed
            } else {
                current
            }
        };

        match max_bound {
            CachedBound::Empty => return Ok(0),
            CachedBound::Value(max_block) if max_block < first_orphaned_block => return Ok(0),
            CachedBound::Unknown | CachedBound::Value(_) => {}
        }

        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin rollback write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let (removed, deleted_keys) =
            delete_orphaned_griefing_charges_from(&write_txn, first_orphaned_block)?;
        write_txn
            .commit()
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("commit rollback: {err}")))?;
        write_lock(&self.cache).apply_griefing_deletes(&deleted_keys);
        Ok(removed)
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
        let key = encode_pending_uuid_key(block_hash, uuid);
        let _wg = lock_mutex(&self.write_guard);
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
        write_lock(&self.cache).insert_pending_uuid(block_hash, uuid);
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
        let _wg = lock_mutex(&self.write_guard);
        let prune_mode = read_lock(&self.cache).prune_mode_for(prune_cutoff_secs);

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
        let outcome = prune_and_upsert_griefing_charge(
            &write_txn,
            intent_seq,
            charge,
            prune_cutoff_secs,
            prune_mode,
        )?;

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
            SentinelError::WalOrCheckpoint(format!("commit atomic exit dispatch state: {err}"))
        })?;

        let mut cache = write_lock(&self.cache);
        cache.set_intent_seq(chain_id, intent_seq);
        cache.apply_griefing_prune_and_upsert(&outcome, charge);
        if let Some(uuid) = replacement_uuid {
            cache.insert_pending_uuid(params.block_hash, uuid);
        }
        drop(cache);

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
        let _wg = lock_mutex(&self.write_guard);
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

        let mut cache = write_lock(&self.cache);
        cache.set_intent_seq(chain_id, intent_seq);
        if let Some(uuid) = replacement_uuid {
            cache.insert_pending_uuid(params.block_hash, uuid);
        }
        drop(cache);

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
        let _wg = lock_mutex(&self.write_guard);
        let prune_mode = read_lock(&self.cache).prune_mode_for(prune_cutoff_secs);

        let mut write_txn = self.db.begin_write().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("begin pruned charge write: {err}"))
        })?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("set Durability::Immediate: {err}"))
            })?;
        let outcome = prune_and_upsert_griefing_charge(
            &write_txn,
            intent_seq,
            charge,
            prune_cutoff_secs,
            prune_mode,
        )?;
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit pruned charge: {err}"))
        })?;
        write_lock(&self.cache).apply_griefing_prune_and_upsert(&outcome, charge);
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
        self.ensure_pending_uuids_loaded()?;
        let cache = read_lock(&self.cache);
        let out = cache
            .pending_uuids
            .as_ref()
            .and_then(|map| map.get(&orphaned_block_hash))
            .map_or_else(Vec::new, |uuids| Vec::from(uuids.as_slice()));
        Ok(out)
    }

    fn collect_present_pending_uuids_locked(
        &self,
        acks: &[(B256, &[[u8; 16]])],
    ) -> Result<PendingUuidBatch, SentinelError> {
        self.ensure_pending_uuids_loaded_locked()?;
        let mut to_remove: PendingUuidBatch = SmallVec::new();
        {
            let cache = read_lock(&self.cache);
            if let Some(map) = cache.pending_uuids.as_ref()
                && !map.is_empty()
            {
                for &(block_hash, uuids) in acks {
                    if let Some(list) = map.get(&block_hash) {
                        for &uuid in uuids {
                            if list.binary_search(&uuid).is_ok() {
                                to_remove.push((block_hash, uuid));
                            }
                        }
                    }
                }
            }
        }
        if to_remove.len() > 1 {
            to_remove.sort_unstable();
            to_remove.dedup();
        }
        Ok(to_remove)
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
        self.ack_pending_replacement_uuids_batch(&[(orphaned_block_hash, acknowledged_uuids)])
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
        self.ensure_pending_uuids_loaded()?;
        let cache = read_lock(&self.cache);
        let Some(map) = cache.pending_uuids.as_ref() else {
            return Ok(Vec::new());
        };
        if map.is_empty() {
            return Ok(Vec::new());
        }
        let mut results: Vec<(B256, Vec<[u8; 16]>)> =
            Vec::with_capacity(orphaned_block_hashes.len().min(map.len()));
        if orphaned_block_hashes.len() <= 8 {
            let mut seen: SmallVec<[B256; 8]> = SmallVec::new();
            for &block_hash in orphaned_block_hashes {
                if seen.contains(&block_hash) {
                    continue;
                }
                seen.push(block_hash);
                if let Some(uuids) = map.get(&block_hash)
                    && !uuids.is_empty()
                {
                    results.push((block_hash, Vec::from(uuids.as_slice())));
                }
            }
        } else {
            let mut seen: HashSet<B256> = HashSet::with_capacity(orphaned_block_hashes.len());
            for &block_hash in orphaned_block_hashes {
                if !seen.insert(block_hash) {
                    continue;
                }
                if let Some(uuids) = map.get(&block_hash)
                    && !uuids.is_empty()
                {
                    results.push((block_hash, Vec::from(uuids.as_slice())));
                }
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
        let _wg = lock_mutex(&self.write_guard);
        let to_remove = self.collect_present_pending_uuids_locked(acks)?;
        if to_remove.is_empty() {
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
        let removed = remove_pending_uuids_in_txn(&write_txn, &to_remove)?;
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit batch uuid ack: {err}"))
        })?;
        write_lock(&self.cache).remove_pending_uuids(&to_remove);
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
        let _wg = lock_mutex(&self.write_guard);
        let to_remove = if has_acks {
            self.collect_present_pending_uuids_locked(acks)?
        } else {
            SmallVec::new()
        };
        if count == 0 && to_remove.is_empty() {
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
        let (first_seq, new_tip_opt) = if count > 0 {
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
            (first, Some(new_tip))
        } else {
            (0, None)
        };
        let removed = if to_remove.is_empty() {
            0
        } else {
            remove_pending_uuids_in_txn(&write_txn, &to_remove)?
        };
        write_txn.commit().map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("commit atomic seq+ack: {err}"))
        })?;
        let mut cache = write_lock(&self.cache);
        if let Some(new_tip) = new_tip_opt {
            cache.set_intent_seq(chain_id, new_tip);
        }
        if !to_remove.is_empty() {
            cache.remove_pending_uuids(&to_remove);
        }
        drop(cache);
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

fn remove_pending_uuids_in_txn(
    write_txn: &redb::WriteTransaction,
    entries: &[(B256, [u8; 16])],
) -> Result<usize, SentinelError> {
    let mut table = write_txn.open_table(PENDING_UUIDS_TABLE).map_err(|err| {
        SentinelError::WalOrCheckpoint(format!("open pending_uuids table: {err}"))
    })?;
    let mut removed: usize = 0;
    for &(block_hash, uuid) in entries {
        let key = encode_pending_uuid_key(block_hash, uuid);
        if table
            .remove(key.as_slice())
            .map_err(|err| SentinelError::WalOrCheckpoint(format!("remove ack uuid: {err}")))?
            .is_some()
        {
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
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

fn encode_griefing_ts_index_key(timestamp_secs: u64, primary_key: &[u8; 48]) -> [u8; 56] {
    let mut key = [0u8; 56];
    if let Some(dst) = key.get_mut(0..8) {
        dst.copy_from_slice(&timestamp_secs.to_be_bytes());
    }
    if let Some(dst) = key.get_mut(8..56) {
        dst.copy_from_slice(primary_key);
    }
    key
}

fn encode_griefing_block_index_key(block_number: u64, primary_key: &[u8; 48]) -> [u8; 56] {
    let mut key = [0u8; 56];
    if let Some(dst) = key.get_mut(0..8) {
        dst.copy_from_slice(&block_number.to_be_bytes());
    }
    if let Some(dst) = key.get_mut(8..56) {
        dst.copy_from_slice(primary_key);
    }
    key
}

fn encode_griefing_index_bound(prefix_be: u64) -> [u8; 56] {
    let mut bound = [0u8; 56];
    if let Some(dst) = bound.get_mut(0..8) {
        dst.copy_from_slice(&prefix_be.to_be_bytes());
    }
    bound
}

fn decode_griefing_index_prefix_u64(index_key: &[u8]) -> Result<u64, SentinelError> {
    let slice = index_key.get(0..8).ok_or_else(|| {
        SentinelError::WalOrCheckpoint("corrupt griefing secondary index key length".to_owned())
    })?;
    let arr = <[u8; 8]>::try_from(slice).map_err(|_| {
        SentinelError::WalOrCheckpoint("corrupt griefing secondary index prefix bytes".to_owned())
    })?;
    Ok(u64::from_be_bytes(arr))
}

fn decode_griefing_index_primary_key(index_key: &[u8]) -> Result<[u8; 48], SentinelError> {
    let slice = index_key.get(8..56).ok_or_else(|| {
        SentinelError::WalOrCheckpoint("corrupt griefing secondary index key length".to_owned())
    })?;
    <[u8; 48]>::try_from(slice).map_err(|_| {
        SentinelError::WalOrCheckpoint("corrupt griefing secondary index primary key".to_owned())
    })
}

fn decode_griefing_primary_key_block(primary_key: &[u8]) -> Result<([u8; 48], u64), SentinelError> {
    let full_key = <[u8; 48]>::try_from(primary_key).map_err(|_| {
        SentinelError::WalOrCheckpoint("corrupt griefing_charges key length".to_owned())
    })?;
    let blk_slice = full_key.get(32..40).ok_or_else(|| {
        SentinelError::WalOrCheckpoint("corrupt griefing_charges block slice".to_owned())
    })?;
    let blk_arr = <[u8; 8]>::try_from(blk_slice).map_err(|_| {
        SentinelError::WalOrCheckpoint("corrupt griefing_charges block_number bytes".to_owned())
    })?;
    Ok((full_key, u64::from_be_bytes(blk_arr)))
}

fn decode_griefing_timestamp_secs(val: &[u8]) -> Result<u64, SentinelError> {
    let ts_slice = val.get(0..8).ok_or_else(|| {
        SentinelError::WalOrCheckpoint("corrupt griefing_charges value length".to_owned())
    })?;
    let ts_arr = <[u8; 8]>::try_from(ts_slice).map_err(|_| {
        SentinelError::WalOrCheckpoint("corrupt griefing_charges timestamp bytes".to_owned())
    })?;
    Ok(u64::from_be_bytes(ts_arr))
}

fn backfill_griefing_secondary_indexes(
    charges_table: &redb::Table<'_, &[u8], &[u8]>,
    by_ts_table: &mut redb::Table<'_, &[u8], ()>,
    by_block_table: &mut redb::Table<'_, &[u8], ()>,
) -> Result<(), SentinelError> {
    if !by_ts_table.is_empty().map_err(|err| {
        SentinelError::WalOrCheckpoint(format!("check griefing_charges_by_ts empty: {err}"))
    })? {
        by_ts_table.retain(|_, ()| false).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("clear griefing_charges_by_ts: {err}"))
        })?;
    }
    if !by_block_table.is_empty().map_err(|err| {
        SentinelError::WalOrCheckpoint(format!("check griefing_charges_by_block empty: {err}"))
    })? {
        by_block_table.retain(|_, ()| false).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("clear griefing_charges_by_block: {err}"))
        })?;
    }
    for entry in charges_table.iter().map_err(|err| {
        SentinelError::WalOrCheckpoint(format!("iter griefing_charges for backfill: {err}"))
    })? {
        let (k_guard, v_guard) = entry.map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("read griefing_charges backfill row: {err}"))
        })?;
        let (primary_key, block_number) = decode_griefing_primary_key_block(k_guard.value())?;
        let timestamp_secs = decode_griefing_timestamp_secs(v_guard.value())?;
        let ts_key = encode_griefing_ts_index_key(timestamp_secs, &primary_key);
        let blk_key = encode_griefing_block_index_key(block_number, &primary_key);
        let _ = by_ts_table.insert(ts_key.as_slice(), ()).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("backfill griefing_charges_by_ts: {err}"))
        })?;
        let _ = by_block_table
            .insert(blk_key.as_slice(), ())
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("backfill griefing_charges_by_block: {err}"))
            })?;
    }
    Ok(())
}

fn upsert_griefing_charge_indexed(
    charges_table: &mut redb::Table<'_, &[u8], &[u8]>,
    by_ts_table: &mut redb::Table<'_, &[u8], ()>,
    by_block_table: &mut redb::Table<'_, &[u8], ()>,
    intent_seq: u64,
    charge: GriefingCostCharge,
) -> Result<([u8; 48], Option<u64>), SentinelError> {
    let (charge_key, charge_val) = encode_griefing_charge_row(intent_seq, charge);
    let prev_ts = {
        let prev_guard = charges_table
            .insert(charge_key.as_slice(), charge_val.as_slice())
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("insert griefing charge: {err}"))
            })?;
        if let Some(guard) = prev_guard {
            Some(decode_griefing_timestamp_secs(guard.value())?)
        } else {
            None
        }
    };

    if let Some(old_ts) = prev_ts
        && old_ts != charge.timestamp_secs
    {
        let old_ts_key = encode_griefing_ts_index_key(old_ts, &charge_key);
        let _ = by_ts_table.remove(old_ts_key.as_slice()).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!(
                "remove superseded griefing_charges_by_ts entry: {err}"
            ))
        })?;
    }

    let new_ts_key = encode_griefing_ts_index_key(charge.timestamp_secs, &charge_key);
    let _ = by_ts_table
        .insert(new_ts_key.as_slice(), ())
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("insert griefing_charges_by_ts entry: {err}"))
        })?;

    let blk_key = encode_griefing_block_index_key(charge.block_number, &charge_key);
    let _ = by_block_table
        .insert(blk_key.as_slice(), ())
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("insert griefing_charges_by_block entry: {err}"))
        })?;
    Ok((charge_key, prev_ts))
}

fn delete_orphaned_griefing_charges_from(
    write_txn: &redb::WriteTransaction,
    first_orphaned_block: u64,
) -> Result<(usize, GriefingKeyBatch), SentinelError> {
    let lower_bound = encode_griefing_index_bound(first_orphaned_block);
    let mut charges_table = write_txn
        .open_table(GRIEFING_CHARGES_TABLE)
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
        })?;
    let mut by_ts_table = write_txn
        .open_table(GRIEFING_CHARGES_BY_TS_TABLE)
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges_by_ts table: {err}"))
        })?;
    let mut by_block_table = write_txn
        .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges_by_block table: {err}"))
        })?;

    let mut orphaned_blk_keys: SmallVec<[[u8; 56]; 16]> = SmallVec::new();
    for entry in by_block_table
        .range(lower_bound.as_slice()..)
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("range scan griefing_charges_by_block: {err}"))
        })?
    {
        let (blk_key_guard, _) = entry.map_err(|err| {
            SentinelError::WalOrCheckpoint(format!(
                "read orphaned griefing_charges_by_block row: {err}"
            ))
        })?;
        let blk_key = <[u8; 56]>::try_from(blk_key_guard.value()).map_err(|_| {
            SentinelError::WalOrCheckpoint(
                "corrupt griefing_charges_by_block key length".to_owned(),
            )
        })?;
        orphaned_blk_keys.push(blk_key);
    }

    let mut removed: usize = 0;
    let mut deleted_keys: SmallVec<[[u8; 48]; 16]> =
        SmallVec::with_capacity(orphaned_blk_keys.len());
    for blk_key in &orphaned_blk_keys {
        let primary_key = decode_griefing_index_primary_key(blk_key)?;
        let _ = by_block_table.remove(blk_key.as_slice()).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!(
                "remove orphaned griefing_charges_by_block entry: {err}"
            ))
        })?;
        let removed_val = charges_table
            .remove(primary_key.as_slice())
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("remove orphaned charge: {err}"))
            })?;
        if let Some(val_guard) = removed_val {
            let ts = decode_griefing_timestamp_secs(val_guard.value())?;
            let ts_key = encode_griefing_ts_index_key(ts, &primary_key);
            let _ = by_ts_table.remove(ts_key.as_slice()).map_err(|err| {
                SentinelError::WalOrCheckpoint(format!(
                    "remove orphaned griefing_charges_by_ts entry: {err}"
                ))
            })?;
            deleted_keys.push(primary_key);
            removed = removed.saturating_add(1);
        }
    }
    Ok((removed, deleted_keys))
}

fn prune_and_upsert_griefing_charge(
    write_txn: &redb::WriteTransaction,
    intent_seq: u64,
    charge: GriefingCostCharge,
    prune_cutoff_secs: u64,
    prune_mode: PruneCheckMode,
) -> Result<PruneUpsertOutcome, SentinelError> {
    let mut charges_table = write_txn
        .open_table(GRIEFING_CHARGES_TABLE)
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges table: {err}"))
        })?;
    let mut by_ts_table = write_txn
        .open_table(GRIEFING_CHARGES_BY_TS_TABLE)
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges_by_ts table: {err}"))
        })?;
    let mut by_block_table = write_txn
        .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
        .map_err(|err| {
            SentinelError::WalOrCheckpoint(format!("open griefing_charges_by_block table: {err}"))
        })?;
    let (pruned_keys, observed_min_ts) = match prune_mode {
        PruneCheckMode::SkipKnownFresh => (SmallVec::new(), CachedBound::Unknown),
        PruneCheckMode::CheckAndPrune => prune_expired_griefing_charges(
            &mut charges_table,
            &mut by_ts_table,
            &mut by_block_table,
            prune_cutoff_secs,
        )?,
    };
    let (charge_key, prev_ts) = upsert_griefing_charge_indexed(
        &mut charges_table,
        &mut by_ts_table,
        &mut by_block_table,
        intent_seq,
        charge,
    )?;
    Ok(PruneUpsertOutcome {
        pruned_keys,
        observed_min_ts,
        charge_key,
        prev_ts,
    })
}

fn prune_expired_griefing_charges(
    charges_table: &mut redb::Table<'_, &[u8], &[u8]>,
    by_ts_table: &mut redb::Table<'_, &[u8], ()>,
    by_block_table: &mut redb::Table<'_, &[u8], ()>,
    prune_cutoff_secs: u64,
) -> Result<(PrunedGriefingKeys, CachedBound), SentinelError> {
    if prune_cutoff_secs == 0 {
        return Ok((SmallVec::new(), CachedBound::Unknown));
    }
    let first_ts = if let Some((first_key_guard, _)) = by_ts_table.first().map_err(|err| {
        SentinelError::WalOrCheckpoint(format!("read first griefing_charges_by_ts: {err}"))
    })? {
        CachedBound::Value(decode_griefing_index_prefix_u64(first_key_guard.value())?)
    } else {
        CachedBound::Empty
    };
    match first_ts {
        CachedBound::Empty => return Ok((SmallVec::new(), CachedBound::Empty)),
        CachedBound::Value(ts) if ts >= prune_cutoff_secs => {
            return Ok((SmallVec::new(), CachedBound::Value(ts)));
        }
        CachedBound::Unknown | CachedBound::Value(_) => {}
    }

    let upper_bound = encode_griefing_index_bound(prune_cutoff_secs);
    let mut expired_ts_keys: SmallVec<[[u8; 56]; 8]> = SmallVec::new();
    for entry in by_ts_table.range(..upper_bound.as_slice()).map_err(|err| {
        SentinelError::WalOrCheckpoint(format!("range scan griefing_charges_by_ts: {err}"))
    })? {
        let (ts_key_guard, _) = entry.map_err(|err| {
            SentinelError::WalOrCheckpoint(format!(
                "read expired griefing_charges_by_ts row: {err}"
            ))
        })?;
        let ts_key = <[u8; 56]>::try_from(ts_key_guard.value()).map_err(|_| {
            SentinelError::WalOrCheckpoint("corrupt griefing_charges_by_ts key length".to_owned())
        })?;
        expired_ts_keys.push(ts_key);
    }
    let mut pruned_primary_keys: PrunedGriefingKeys =
        SmallVec::with_capacity(expired_ts_keys.len());
    for ts_key in &expired_ts_keys {
        let primary_key = decode_griefing_index_primary_key(ts_key)?;
        let (_, block_number) = decode_griefing_primary_key_block(&primary_key)?;
        let _ = by_ts_table.remove(ts_key.as_slice()).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!(
                "prune expired griefing_charges_by_ts entry: {err}"
            ))
        })?;
        let _ = charges_table
            .remove(primary_key.as_slice())
            .map_err(|err| {
                SentinelError::WalOrCheckpoint(format!("prune expired griefing charge: {err}"))
            })?;
        let blk_key = encode_griefing_block_index_key(block_number, &primary_key);
        let _ = by_block_table.remove(blk_key.as_slice()).map_err(|err| {
            SentinelError::WalOrCheckpoint(format!(
                "prune expired griefing_charges_by_block entry: {err}"
            ))
        })?;
        pruned_primary_keys.push(primary_key);
    }
    Ok((pruned_primary_keys, CachedBound::Unknown))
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
        let mut payload_buf = [0u8; ProtectionTriggerIntent::ARCHIVED_LEN];
        let payload = intent.encode_rkyv_into(&mut payload_buf).map_err(|err| {
            DispatchFailureDisposition::DefinitelyNotDelivered(SentinelError::Core(err))
        })?;
        self.dispatch_raw_frame_classified(
            GUARDIAN_LANE_TRIGGER_INTENT,
            intent.intent_seq,
            intent.chain_id,
            payload,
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

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const DEC_PAIRS: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

#[inline]
fn push_u64_decimal(out: &mut String, mut value: u64) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while value >= 100 {
        let rem = usize::try_from(value % 100).unwrap_or(0);
        value /= 100;
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(pair)) =
            (buf.get_mut(pos..pos.saturating_add(2)), DEC_PAIRS.get(rem))
        {
            dst.copy_from_slice(pair);
        }
    }
    if value >= 10 {
        let rem = usize::try_from(value).unwrap_or(0);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(pair)) =
            (buf.get_mut(pos..pos.saturating_add(2)), DEC_PAIRS.get(rem))
        {
            dst.copy_from_slice(pair);
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(u8::try_from(value).unwrap_or(0));
        }
    }
    if let Some(slice) = buf.get(pos..)
        && let Ok(digits) = core::str::from_utf8(slice)
    {
        out.push_str(digits);
    }
}

#[inline]
const fn json_word_needs_escape(word: u64) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const SPACE: u64 = 0x2020_2020_2020_2020;
    const QUOTE: u64 = 0x2222_2222_2222_2222;
    const BACKSLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;

    let has_ctrl = word.wrapping_sub(SPACE) & !word & HI;
    let xq = word ^ QUOTE;
    let has_quote = xq.wrapping_sub(LO) & !xq & HI;
    let xb = word ^ BACKSLASH;
    let has_backslash = xb.wrapping_sub(LO) & !xb & HI;
    (has_ctrl | has_quote | has_backslash) != 0
}

#[inline]
const fn json_byte_needs_escape(byte: u8) -> bool {
    byte < 0x20 || byte == b'"' || byte == b'\\'
}

#[inline]
fn first_json_escape_offset(bytes: &[u8]) -> Option<usize> {
    let (chunks, tail) = bytes.as_chunks::<8>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        if json_word_needs_escape(u64::from_ne_bytes(*chunk)) {
            for (lane, &byte) in chunk.iter().enumerate() {
                if json_byte_needs_escape(byte) {
                    return Some(chunk_idx.saturating_mul(8).saturating_add(lane));
                }
            }
        }
    }
    let base = chunks.len().saturating_mul(8);
    for (lane, &byte) in tail.iter().enumerate() {
        if json_byte_needs_escape(byte) {
            return Some(base.saturating_add(lane));
        }
    }
    None
}

fn push_json_escaped_byte(out: &mut String, byte: u8) {
    match byte {
        b'"' => out.push_str("\\\""),
        b'\\' => out.push_str("\\\\"),
        0x08 => out.push_str("\\b"),
        0x09 => out.push_str("\\t"),
        0x0a => out.push_str("\\n"),
        0x0c => out.push_str("\\f"),
        0x0d => out.push_str("\\r"),
        _ => {
            out.push('\\');
            out.push('u');
            out.push('0');
            out.push('0');
            let hi = usize::from(byte >> 4);
            let lo = usize::from(byte & 0x0f);
            if let (Some(&h), Some(&l)) = (HEX_LOWER.get(hi), HEX_LOWER.get(lo)) {
                out.push(char::from(h));
                out.push(char::from(l));
            }
        }
    }
}

#[inline]
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let Some(first_esc) = first_json_escape_offset(bytes) else {
        out.push_str(s);
        out.push('"');
        return;
    };
    let mut cursor = 0usize;
    let mut esc_pos = first_esc;
    loop {
        if let Some(clean) = s.get(cursor..esc_pos) {
            out.push_str(clean);
        }
        if let Some(&byte) = bytes.get(esc_pos) {
            push_json_escaped_byte(out, byte);
        }
        cursor = esc_pos.saturating_add(1);
        let Some(rest) = bytes.get(cursor..) else {
            break;
        };
        if let Some(rel) = first_json_escape_offset(rest) {
            esc_pos = cursor.saturating_add(rel);
        } else {
            if let Some(tail) = s.get(cursor..) {
                out.push_str(tail);
            }
            break;
        }
    }
    out.push('"');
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

    fn release_heap_buffers(&mut self) {
        self.canonical_block_hash = String::new();
        self.policy_label = String::new();
        self.policy_id = String::new();
        self.holder = String::new();
        self.position_key = String::new();
        self.exit_plan_digest = String::new();
        self.trigger_evidence_blake3 = String::new();
        self.threat_tx_hash = None;
        self.c_bribe_max_wei = String::new();
    }

    /// Serializes this payload to deterministic canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::WalOrCheckpoint`] if JSON serialization fails.
    pub fn to_json_string(&self) -> Result<String, SentinelError> {
        // 258 static JSON key/punctuation bytes + 16 mandatory quote bytes + up to 85 decimal
        // digits across the five integer fields (4 * u64 + u16).
        const BASE_CAPACITY: usize = 359;
        let threat_len = self
            .threat_tx_hash
            .as_ref()
            .map_or(4, |tx| tx.len().saturating_add(2));
        let cap = BASE_CAPACITY
            .saturating_add(self.canonical_block_hash.len())
            .saturating_add(self.policy_label.len())
            .saturating_add(self.policy_id.len())
            .saturating_add(self.holder.len())
            .saturating_add(self.position_key.len())
            .saturating_add(self.exit_plan_digest.len())
            .saturating_add(self.trigger_evidence_blake3.len())
            .saturating_add(threat_len)
            .saturating_add(self.c_bribe_max_wei.len());
        let mut out = String::with_capacity(cap);
        out.push_str("{\"intent_seq\":");
        push_u64_decimal(&mut out, self.intent_seq);
        out.push_str(",\"chain_id\":");
        push_u64_decimal(&mut out, self.chain_id);
        out.push_str(",\"canonical_block_number\":");
        push_u64_decimal(&mut out, self.canonical_block_number);
        out.push_str(",\"canonical_block_hash\":");
        push_json_string(&mut out, &self.canonical_block_hash);
        out.push_str(",\"policy_label\":");
        push_json_string(&mut out, &self.policy_label);
        out.push_str(",\"policy_id\":");
        push_json_string(&mut out, &self.policy_id);
        out.push_str(",\"holder\":");
        push_json_string(&mut out, &self.holder);
        out.push_str(",\"position_key\":");
        push_json_string(&mut out, &self.position_key);
        out.push_str(",\"exit_plan_digest\":");
        push_json_string(&mut out, &self.exit_plan_digest);
        out.push_str(",\"trigger_evidence_blake3\":");
        push_json_string(&mut out, &self.trigger_evidence_blake3);
        out.push_str(",\"threat_tx_hash\":");
        match &self.threat_tx_hash {
            Some(tx_hash) => push_json_string(&mut out, tx_hash),
            None => out.push_str("null"),
        }
        out.push_str(",\"unwind_pct_bps\":");
        push_u64_decimal(&mut out, u64::from(self.unwind_pct_bps));
        out.push_str(",\"c_bribe_max_wei\":");
        push_json_string(&mut out, &self.c_bribe_max_wei);
        out.push_str(",\"expires_at_unix_secs\":");
        push_u64_decimal(&mut out, self.expires_at_unix_secs);
        out.push('}');
        Ok(out)
    }
}

/// Default bounded ring capacity for [`Tier0IntentSink`] preventing unbounded daemon heap growth
/// when callers inspect recent alerts without polling [`Tier0IntentSink::drain`].
pub const DEFAULT_MAX_RETAINED_TIER0_INTENTS: usize = 1_024;

/// Closed zero-`dyn` bounded sink recording unsigned Tier-0 protection notifications (`INV-CLI-06`).
#[derive(Clone, Debug)]
pub struct Tier0IntentSink {
    emitted: Vec<Tier0UnsignedWebhookPayload>,
    head: usize,
    max_retained: usize,
    evicted_count: u64,
}

impl Default for Tier0IntentSink {
    fn default() -> Self {
        Self::with_max_retained(DEFAULT_MAX_RETAINED_TIER0_INTENTS)
    }
}

impl Tier0IntentSink {
    /// Creates an empty [`Tier0IntentSink`] with [`DEFAULT_MAX_RETAINED_TIER0_INTENTS`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`Tier0IntentSink`] retaining at most `max_retained.max(1)` most-recent
    /// unsigned payloads in chronological order.
    #[must_use]
    pub const fn with_max_retained(max_retained: usize) -> Self {
        Self {
            emitted: Vec::new(),
            head: 0,
            max_retained: if max_retained == 0 { 1 } else { max_retained },
            evicted_count: 0,
        }
    }

    /// Returns the maximum number of unsigned payloads retained before oldest entries are evicted.
    #[must_use]
    pub const fn max_retained(&self) -> usize {
        self.max_retained
    }

    /// Returns the cumulative number of oldest unsigned payloads evicted due to capacity bounds.
    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    /// Records an unsigned Tier-0 webhook payload, evicting the oldest retained entry if full.
    pub fn emit(&mut self, payload: Tier0UnsignedWebhookPayload) {
        let cap = self.max_retained.max(1);
        let retained = self.emitted.len().saturating_sub(self.head);
        if retained >= cap {
            let drop_count = retained.saturating_add(1).saturating_sub(cap);
            let new_head = self.head.saturating_add(drop_count).min(self.emitted.len());
            if let Some(evicted_slice) = self.emitted.get_mut(self.head..new_head) {
                for stale in evicted_slice {
                    stale.release_heap_buffers();
                }
            }
            self.head = new_head;
            self.evicted_count = self
                .evicted_count
                .saturating_add(u64::try_from(drop_count).unwrap_or(u64::MAX));
            if self.head >= cap {
                let _ = self.emitted.drain(..self.head);
                self.head = 0;
            }
        }
        self.emitted.push(payload);
    }

    /// Returns all retained emitted unsigned payloads in chronological order.
    #[must_use]
    pub fn emitted(&self) -> &[Tier0UnsignedWebhookPayload] {
        self.emitted.get(self.head..).unwrap_or(&[])
    }

    /// Drains all buffered unsigned payloads.
    pub fn drain(&mut self) -> Vec<Tier0UnsignedWebhookPayload> {
        let head = self.head;
        self.head = 0;
        if head == 0 {
            return core::mem::take(&mut self.emitted);
        }
        if head >= self.emitted.len() {
            self.emitted.clear();
            return Vec::new();
        }
        let retained = self.emitted.split_off(head);
        self.emitted.clear();
        retained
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

    fn assert_griefing_indexes_consistent(store: &SentinelStateStore) {
        use std::collections::BTreeSet;

        let read_txn = store.db.begin_read().expect("begin consistency read");
        let meta = read_txn.open_table(STORE_META_TABLE).expect("open meta");
        assert_eq!(
            meta.get(META_KEY_GRIEFING_INDEX_VERSION)
                .expect("get version")
                .map(|g| g.value()),
            Some(CURRENT_GRIEFING_INDEX_VERSION),
            "griefing index schema version must be set"
        );

        let charges = read_txn
            .open_table(GRIEFING_CHARGES_TABLE)
            .expect("open primary");
        let by_ts = read_txn
            .open_table(GRIEFING_CHARGES_BY_TS_TABLE)
            .expect("open by_ts");
        let by_block = read_txn
            .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
            .expect("open by_block");

        let mut expected_ts = BTreeSet::new();
        let mut expected_blk = BTreeSet::new();
        for entry in charges.iter().expect("iter primary") {
            let (k_guard, v_guard) = entry.expect("row");
            let (pk, blk) = decode_griefing_primary_key_block(k_guard.value()).expect("decode pk");
            let ts = decode_griefing_timestamp_secs(v_guard.value()).expect("decode ts");
            expected_ts.insert(encode_griefing_ts_index_key(ts, &pk));
            expected_blk.insert(encode_griefing_block_index_key(blk, &pk));
        }

        let mut actual_ts = BTreeSet::new();
        for entry in by_ts.iter().expect("iter by_ts") {
            let (k_guard, _) = entry.expect("by_ts row");
            actual_ts.insert(<[u8; 56]>::try_from(k_guard.value()).expect("56B ts key"));
        }
        let mut actual_blk = BTreeSet::new();
        for entry in by_block.iter().expect("iter by_block") {
            let (k_guard, _) = entry.expect("by_block row");
            actual_blk.insert(<[u8; 56]>::try_from(k_guard.value()).expect("56B blk key"));
        }

        assert_eq!(
            actual_ts, expected_ts,
            "by_ts secondary index must be a 1:1 bijection with primary table"
        );
        assert_eq!(
            actual_blk, expected_blk,
            "by_block secondary index must be a 1:1 bijection with primary table"
        );
    }

    #[test]
    fn legacy_pre_index_db_backfills_secondary_tables_atomically_on_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy_sentinel_state.redb");

        // Build a pre-index legacy DB containing ONLY the original 4 tables and 20 rows.
        let mut expected_rows = Vec::new();
        {
            let legacy_db = Database::create(&db_path).expect("create legacy db");
            let write_txn = legacy_db.begin_write().expect("begin legacy write");
            {
                let _ = write_txn.open_table(CHECKPOINTS_TABLE).expect("ckpt");
                let _ = write_txn.open_table(INTENT_SEQ_TABLE).expect("seq");
                let _ = write_txn.open_table(PENDING_UUIDS_TABLE).expect("uuids");
                let mut charges = write_txn
                    .open_table(GRIEFING_CHARGES_TABLE)
                    .expect("charges");
                for i in 0u64..20u64 {
                    let pos_byte = u8::try_from(i.saturating_add(1)).expect("fits u8");
                    let charge = GriefingCostCharge {
                        position_key: B256::repeat_byte(pos_byte),
                        block_number: 1_000u64.saturating_add(i),
                        timestamp_secs: 100_000u64.saturating_add(i.saturating_mul(1_000)),
                        cost_base: U256::from(500u64.saturating_add(i)),
                    };
                    let (k, v) = encode_griefing_charge_row(i.saturating_add(1), charge);
                    charges
                        .insert(k.as_slice(), v.as_slice())
                        .expect("insert legacy row");
                    expected_rows.push(charge);
                }
            }
            write_txn.commit().expect("commit legacy db");
        }

        // Open through SentinelStateStore: must backfill both secondary tables atomically.
        let store = SentinelStateStore::open(&db_path).expect("upgrade legacy db");
        assert_griefing_indexes_consistent(&store);
        let loaded = store.load_griefing_charges().expect("load legacy rows");
        assert_eq!(loaded, expected_rows);

        // Indexed rollback_above must delete blocks 1015..=1019 (5 rows).
        assert_eq!(
            store
                .rollback_griefing_charges_above(1_014)
                .expect("rollback legacy"),
            5
        );
        assert_griefing_indexes_consistent(&store);
        assert_eq!(
            store.load_griefing_charges().expect("after rollback").len(),
            15
        );

        // Indexed prune at ts = 191_400 => cutoff = 105_000: prunes ts 100k..104k (5 rows),
        // keeps exact boundary ts == 105_000 and above (10 rows + 1 newly inserted = 11 rows).
        let new_charge = GriefingCostCharge {
            position_key: B256::repeat_byte(0xf0),
            block_number: 1_015,
            timestamp_secs: 105_000u64.saturating_add(GRIEFING_BUDGET_WINDOW_SECS),
            cost_base: U256::from(7_777u64),
        };
        store
            .record_griefing_charge_pruned(99, new_charge)
            .expect("prune legacy rows");
        assert_griefing_indexes_consistent(&store);
        let after_prune = store.load_griefing_charges().expect("after prune");
        assert_eq!(after_prune.len(), 11);
        assert!(
            after_prune.iter().any(|c| c.timestamp_secs == 105_000),
            "exact cutoff boundary row must be preserved"
        );
        assert!(
            after_prune.iter().all(|c| c.timestamp_secs >= 105_000),
            "all rows strictly below cutoff must be pruned"
        );

        // Drain all rows and reopen: empty-after-backfill DB must reopen cleanly with version intact.
        assert_eq!(
            store
                .rollback_griefing_charges_above(0)
                .expect("drain all rows"),
            11
        );
        assert_griefing_indexes_consistent(&store);
        drop(store);

        let reopened = SentinelStateStore::open(&db_path).expect("reopen empty migrated db");
        assert_griefing_indexes_consistent(&reopened);
        assert_eq!(reopened.load_griefing_charges().expect("empty"), Vec::new());
    }

    #[test]
    fn idempotent_reopen_after_permanent_migration_skips_redundant_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("idempotent_migration.redb");

        let mut expected_rows = Vec::new();
        {
            let legacy_db = Database::create(&db_path).expect("create legacy db");
            let write_txn = legacy_db.begin_write().expect("begin legacy write");
            {
                let _ = write_txn.open_table(CHECKPOINTS_TABLE).expect("ckpt");
                let _ = write_txn.open_table(INTENT_SEQ_TABLE).expect("seq");
                let _ = write_txn.open_table(PENDING_UUIDS_TABLE).expect("uuids");
                let mut charges = write_txn
                    .open_table(GRIEFING_CHARGES_TABLE)
                    .expect("charges");
                for i in 0u64..8u64 {
                    let pos_byte = u8::try_from(i.saturating_add(1)).expect("fits u8");
                    let charge = GriefingCostCharge {
                        position_key: B256::repeat_byte(pos_byte),
                        block_number: 5_000u64.saturating_add(i),
                        timestamp_secs: 1_700_000_000u64.saturating_add(i.saturating_mul(60)),
                        cost_base: U256::from(1_234u64.saturating_add(i)),
                    };
                    let (k, v) = encode_griefing_charge_row(i.saturating_add(1), charge);
                    charges
                        .insert(k.as_slice(), v.as_slice())
                        .expect("insert legacy row");
                    expected_rows.push(charge);
                }
            }
            write_txn.commit().expect("commit legacy db");
        }

        // First open performs permanent atomic migration.
        {
            let (migrated, ran_write_txn) =
                SentinelStateStore::open_with_migration_flag(&db_path).expect("migrate legacy db");
            assert!(
                ran_write_txn,
                "first open of legacy db must run atomic backfill write transaction"
            );
            assert_griefing_indexes_consistent(&migrated);
            assert_eq!(
                migrated.load_griefing_charges().expect("loaded"),
                expected_rows
            );
        }

        // Verify the migrated DB is permanently consistent even when opened strictly read-only.
        {
            let ro_db = redb::ReadOnlyDatabase::open(&db_path).expect("open migrated db read-only");
            let ro_txn = ro_db.begin_read().expect("begin ro read");
            let meta = ro_txn.open_table(STORE_META_TABLE).expect("ro meta");
            assert_eq!(
                meta.get(META_KEY_GRIEFING_INDEX_VERSION)
                    .expect("ro version")
                    .map(|g| g.value()),
                Some(CURRENT_GRIEFING_INDEX_VERSION)
            );
            let charges = ro_txn
                .open_table(GRIEFING_CHARGES_TABLE)
                .expect("ro charges");
            let by_ts = ro_txn
                .open_table(GRIEFING_CHARGES_BY_TS_TABLE)
                .expect("ro by_ts");
            let by_block = ro_txn
                .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
                .expect("ro by_block");
            assert_eq!(charges.len().expect("charges len"), 8);
            assert_eq!(by_ts.len().expect("by_ts len"), 8);
            assert_eq!(by_block.len().expect("by_block len"), 8);
        }

        // Repeated reopens must take the read-only verification fast path (zero write txns).
        for _ in 0..3 {
            let (reopened, ran_write_txn) =
                SentinelStateStore::open_with_migration_flag(&db_path).expect("idempotent reopen");
            assert!(
                !ran_write_txn,
                "idempotent reopen of migrated healthy db must skip write transactions"
            );
            assert_griefing_indexes_consistent(&reopened);
            assert_eq!(
                reopened.load_griefing_charges().expect("reload"),
                expected_rows
            );
        }
    }

    #[test]
    fn crash_safe_aborted_migration_rolls_back_atomically_and_retries_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("crash_safe_migration.redb");

        let corrupt_key = [0xeeu8; 12]; // invalid length != 48B triggers backfill error
        let valid_charge = GriefingCostCharge {
            position_key: B256::repeat_byte(0x11),
            block_number: 7_777,
            timestamp_secs: 1_750_000_000,
            cost_base: U256::from(4_200u64),
        };
        let (valid_k, valid_v) = encode_griefing_charge_row(1, valid_charge);

        // Seed a legacy DB with one valid row and one corrupt row so migration aborts mid-way.
        {
            let legacy_db = Database::create(&db_path).expect("create legacy db");
            let write_txn = legacy_db.begin_write().expect("begin legacy write");
            {
                let _ = write_txn.open_table(CHECKPOINTS_TABLE).expect("ckpt");
                let _ = write_txn.open_table(INTENT_SEQ_TABLE).expect("seq");
                let _ = write_txn.open_table(PENDING_UUIDS_TABLE).expect("uuids");
                let mut charges = write_txn
                    .open_table(GRIEFING_CHARGES_TABLE)
                    .expect("charges");
                charges
                    .insert(valid_k.as_slice(), valid_v.as_slice())
                    .expect("insert valid row");
                charges
                    .insert(corrupt_key.as_slice(), valid_v.as_slice())
                    .expect("insert corrupt row");
            }
            write_txn.commit().expect("commit legacy db");
        }

        // Open must fail closed and atomically roll back the entire migration transaction.
        let err = SentinelStateStore::open(&db_path)
            .expect_err("corrupt primary row must abort migration atomically");
        assert_eq!(err.diag_code(), DiagCode::E9001);

        // Verify meta table and secondary tables were NOT partially committed.
        {
            let raw_db = Database::create(&db_path).expect("reopen raw db");
            let read_txn = raw_db.begin_read().expect("read txn");
            assert!(
                matches!(
                    read_txn.open_table(STORE_META_TABLE),
                    Err(TableError::TableDoesNotExist(_))
                ),
                "aborted migration must not persist sentinel_store_meta"
            );
            assert!(
                matches!(
                    read_txn.open_table(GRIEFING_CHARGES_BY_TS_TABLE),
                    Err(TableError::TableDoesNotExist(_))
                ),
                "aborted migration must not persist partial by_ts index"
            );
            drop(read_txn);

            // Repair corrupt row, simulating clean recovery before retry.
            let write_txn = raw_db.begin_write().expect("repair write");
            {
                let mut charges = write_txn
                    .open_table(GRIEFING_CHARGES_TABLE)
                    .expect("charges");
                let _ = charges
                    .remove(corrupt_key.as_slice())
                    .expect("remove corrupt row");
            }
            write_txn.commit().expect("commit repair");
        }

        // Retry open: migration succeeds atomically and permanently.
        let store = SentinelStateStore::open(&db_path).expect("retry migration");
        assert_griefing_indexes_consistent(&store);
        assert_eq!(
            store.load_griefing_charges().expect("load"),
            vec![valid_charge]
        );
    }

    #[test]
    fn partial_index_drift_self_heals_and_future_schema_version_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("drift_and_future_version.redb");

        let first_charge = GriefingCostCharge {
            position_key: B256::repeat_byte(0x11),
            block_number: 7_777,
            timestamp_secs: 1_750_000_000,
            cost_base: U256::from(4_200u64),
        };
        let (first_k, _) = encode_griefing_charge_row(1, first_charge);

        {
            let store = SentinelStateStore::open(&db_path).expect("open store");
            store
                .record_griefing_charge(1, first_charge)
                .expect("seed first row");
            for i in 2u64..=5u64 {
                let pos_byte = u8::try_from(i.saturating_add(0x10)).expect("fits u8");
                store
                    .record_griefing_charge(
                        i,
                        GriefingCostCharge {
                            position_key: B256::repeat_byte(pos_byte),
                            block_number: 7_777u64.saturating_add(i),
                            timestamp_secs: 1_750_000_000u64.saturating_add(i.saturating_mul(10)),
                            cost_base: U256::from(100u64.saturating_mul(i)),
                        },
                    )
                    .expect("seed extra row");
            }
            assert_griefing_indexes_consistent(&store);

            // Simulate partial secondary-index drift while version == 1 remains stamped:
            // by_ts misses 1 row and by_block holds an extra stale row.
            let drift_txn = store.db.begin_write().expect("drift write");
            {
                let mut by_ts = drift_txn
                    .open_table(GRIEFING_CHARGES_BY_TS_TABLE)
                    .expect("by_ts");
                let drop_ts_key =
                    encode_griefing_ts_index_key(first_charge.timestamp_secs, &first_k);
                let _ = by_ts
                    .remove(drop_ts_key.as_slice())
                    .expect("drop one ts row");

                let mut by_block = drift_txn
                    .open_table(GRIEFING_CHARGES_BY_BLOCK_TABLE)
                    .expect("by_block");
                let stale_blk_key = encode_griefing_block_index_key(999_999, &[0xaau8; 48]);
                let _ = by_block
                    .insert(stale_blk_key.as_slice(), ())
                    .expect("insert stale blk row");
            }
            drift_txn.commit().expect("commit simulated drift");
        }

        // Reopen must detect O(1) row-count drift and self-heal both secondary indexes atomically.
        {
            let healed = SentinelStateStore::open(&db_path).expect("self-heal drifted indexes");
            assert_griefing_indexes_consistent(&healed);
            assert_eq!(
                healed.load_griefing_charges().expect("all 5 intact").len(),
                5
            );

            // Stamp a future schema version: reopen must fail closed without clobbering metadata.
            let future_txn = healed.db.begin_write().expect("future write");
            {
                let mut meta = future_txn.open_table(STORE_META_TABLE).expect("meta");
                let _ = meta
                    .insert(
                        META_KEY_GRIEFING_INDEX_VERSION,
                        CURRENT_GRIEFING_INDEX_VERSION.saturating_add(1),
                    )
                    .expect("stamp future version");
            }
            future_txn.commit().expect("commit future version");
        }

        let future_err = SentinelStateStore::open(&db_path)
            .expect_err("unknown future griefing index schema version must fail closed");
        assert_eq!(future_err.diag_code(), DiagCode::E9001);
    }

    #[test]
    fn overwrite_same_primary_key_updates_secondary_ts_index_without_stale_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            SentinelStateStore::open(dir.path().join("overwrite.redb")).expect("open store");
        let pos = B256::repeat_byte(0x42);

        // Initial insert at ts = 1_000.
        store
            .record_griefing_charge(
                1,
                GriefingCostCharge {
                    position_key: pos,
                    block_number: 500,
                    timestamp_secs: 1_000,
                    cost_base: U256::from(100u64),
                },
            )
            .expect("initial insert");
        assert_griefing_indexes_consistent(&store);

        // Overwrite exact same primary key (pos, block 500, seq 1) with newer ts = 200_000.
        let updated = GriefingCostCharge {
            position_key: pos,
            block_number: 500,
            timestamp_secs: 200_000,
            cost_base: U256::from(999u64),
        };
        store
            .record_griefing_charge(1, updated)
            .expect("overwrite newer ts");
        assert_griefing_indexes_consistent(&store);

        // Prune with cutoff = 200_010 - 86_400 = 113_610 MUST NOT delete the updated row!
        let second = GriefingCostCharge {
            position_key: B256::repeat_byte(0x43),
            block_number: 501,
            timestamp_secs: 200_010,
            cost_base: U256::from(200u64),
        };
        store
            .record_griefing_charge_pruned(2, second)
            .expect("prune after overwrite");
        assert_griefing_indexes_consistent(&store);
        let rows = store.load_griefing_charges().expect("load rows");
        assert_eq!(rows, vec![updated, second]);

        // Overwrite same primary key back to older ts = 50_000, then prune with cutoff = 113_620.
        store
            .record_griefing_charge(
                1,
                GriefingCostCharge {
                    position_key: pos,
                    block_number: 500,
                    timestamp_secs: 50_000,
                    cost_base: U256::from(300u64),
                },
            )
            .expect("overwrite older ts");
        assert_griefing_indexes_consistent(&store);

        let third = GriefingCostCharge {
            position_key: B256::repeat_byte(0x44),
            block_number: 502,
            timestamp_secs: 200_020,
            cost_base: U256::from(400u64),
        };
        store
            .record_griefing_charge_pruned(3, third)
            .expect("prune older overwritten row");
        assert_griefing_indexes_consistent(&store);
        assert_eq!(
            store.load_griefing_charges().expect("remaining"),
            vec![second, third]
        );
    }

    #[test]
    fn rollback_above_zero_and_multi_orphan_parity_and_boundaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            SentinelStateStore::open(dir.path().join("rollback_parity.redb")).expect("open store");

        // Empty DB and u64::MAX rollback.
        assert_eq!(store.rollback_griefing_charges_above(0).expect("empty"), 0);
        assert_eq!(
            store
                .rollback_griefing_charges_above(u64::MAX)
                .expect("u64::MAX"),
            0
        );

        let mut reference = Vec::new();
        for i in 0u64..40u64 {
            let pos_byte = u8::try_from((i % 7).saturating_add(1)).expect("fits u8");
            let charge = GriefingCostCharge {
                position_key: B256::repeat_byte(pos_byte),
                block_number: 10_000u64.saturating_add(i / 2), // blocks 10_000..=10_019, 2 per block
                timestamp_secs: 1_800_000_000u64.saturating_add(i.saturating_mul(10)),
                cost_base: U256::from(1_000u64.saturating_add(i)),
            };
            store
                .record_griefing_charge(i.saturating_add(1), charge)
                .expect("seed charge");
            reference.push(charge);
        }
        assert_griefing_indexes_consistent(&store);

        // 0-orphan rollback at tip and above tip.
        assert_eq!(
            store
                .rollback_griefing_charges_above(10_019)
                .expect("at tip"),
            0
        );
        assert_eq!(
            store
                .rollback_griefing_charges_above(99_999)
                .expect("above tip"),
            0
        );
        assert_griefing_indexes_consistent(&store);

        // Multi-orphan rollback strictly above 10_014 removes blocks 10_015..=10_019 (10 rows).
        assert_eq!(
            store
                .rollback_griefing_charges_above(10_014)
                .expect("rollback 10"),
            10
        );
        assert_griefing_indexes_consistent(&store);
        reference.retain(|c| c.block_number <= 10_014);
        let mut actual = store.load_griefing_charges().expect("load remaining");
        let mut expected = reference;
        actual.sort_by_key(|c| (c.position_key, c.block_number, c.timestamp_secs));
        expected.sort_by_key(|c| (c.position_key, c.block_number, c.timestamp_secs));
        assert_eq!(actual, expected);
        assert!(
            actual.iter().any(|c| c.block_number == 10_014),
            "exact reverted_to_block boundary must be preserved"
        );
    }

    #[test]
    fn record_griefing_charge_pruned_boundary_high_volume_and_reopen_durability() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("prune_high_volume.redb");

        let cutoff: u64 = 1_800_000_000;
        let now_ts: u64 = cutoff.saturating_add(GRIEFING_BUDGET_WINDOW_SECS);
        let mut reference = Vec::new();

        {
            let store = SentinelStateStore::open(&db_path).expect("open store");
            // Seed 240 rows spanning below, exactly at, and above `cutoff`.
            for i in 0u64..240u64 {
                let pos_byte = u8::try_from((i % 32).saturating_add(1)).expect("fits u8");
                let ts = cutoff.saturating_sub(120).saturating_add(i); // 120 rows < cutoff, 1 row == cutoff, 119 rows > cutoff
                let charge = GriefingCostCharge {
                    position_key: B256::repeat_byte(pos_byte),
                    block_number: 20_000u64.saturating_add(i),
                    timestamp_secs: ts,
                    cost_base: U256::from(10_000u64.saturating_add(i)),
                };
                store
                    .record_griefing_charge(i.saturating_add(1), charge)
                    .expect("seed charge");
                reference.push(charge);
            }
            assert_griefing_indexes_consistent(&store);

            // Atomic commit_exit_dispatch_state prunes all 120 rows strictly < cutoff and adds 1.
            let commit_res = store
                .commit_exit_dispatch_state(&AtomicExitCommitParams {
                    chain: Chain::Base,
                    position_key: B256::repeat_byte(0xfe),
                    block_number: 20_500,
                    block_hash: B256::repeat_byte(0xab),
                    timestamp_secs: now_ts,
                    cost_base: U256::from(55_555u64),
                    exit_plan_digest: B256::repeat_byte(0xcd),
                    uuid_mode: ReplacementUuidCommitMode::Skip,
                })
                .expect("atomic commit with prune");
            assert_eq!(commit_res.intent_seq, 1);
            assert_griefing_indexes_consistent(&store);

            reference.retain(|c| c.timestamp_secs >= cutoff);
            reference.push(commit_res.charge);

            let mut actual = store.load_griefing_charges().expect("load after prune");
            let mut expected = reference.clone();
            actual.sort_by_key(|c| (c.position_key, c.block_number, c.timestamp_secs));
            expected.sort_by_key(|c| (c.position_key, c.block_number, c.timestamp_secs));
            assert_eq!(actual.len(), 121);
            assert_eq!(actual, expected);
            assert!(
                actual.iter().any(|c| c.timestamp_secs == cutoff),
                "row with timestamp == cutoff must survive pruning"
            );
        }

        // Reopen and verify full durability + index consistency + post-reopen rollback.
        let reopened = SentinelStateStore::open(&db_path).expect("reopen durable store");
        assert_griefing_indexes_consistent(&reopened);
        let mut reloaded = reopened.load_griefing_charges().expect("reload");
        reloaded.sort_by_key(|c| (c.position_key, c.block_number, c.timestamp_secs));
        reference.sort_by_key(|c| (c.position_key, c.block_number, c.timestamp_secs));
        assert_eq!(reloaded, reference);
        assert_eq!(
            reopened
                .rollback_griefing_charges_above(20_499)
                .expect("rollback after reopen"),
            1
        );
        assert_griefing_indexes_consistent(&reopened);
        assert_eq!(
            reopened
                .load_griefing_charges()
                .expect("after post-reopen rollback")
                .len(),
            120
        );
    }

    #[test]
    fn tier0_intent_sink_bounds_retained_payloads_and_tracks_evictions() {
        let mut sink = Tier0IntentSink::with_max_retained(4);
        let pin = sample_pin();
        for seq in 1u64..=10 {
            let params = TriggerIntentBuildParams {
                intent_seq: seq,
                overlay_pin: pin,
                policy_id: B256::repeat_byte(0xaa),
                holder: address!("0x1111111111111111111111111111111111111111"),
                position_key: B256::repeat_byte(0xbb),
                confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
                custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
                trigger_evidence_blake3: B256::repeat_byte(0xcc),
                threat_tx_hash: None,
                exit_plan_digest: B256::repeat_byte(0xdd),
                unwind_pct_bps: 10_000,
                c_bribe_max_wei: 0,
                bundle_conditioning: BundleConditioningMode::L2SequencerPga,
                replacement_uuid: None,
                now_unix_secs: 1_793_901_700u64.saturating_add(seq),
            };
            sink.emit(Tier0UnsignedWebhookPayload::from_params(
                "bounded_test",
                &params,
                DEFAULT_GUARDIAN_INTENT_TTL_SECS,
            ));
        }

        assert_eq!(sink.max_retained(), 4);
        assert_eq!(sink.evicted_count(), 6);
        let seqs: Vec<u64> = sink.emitted().iter().map(|p| p.intent_seq).collect();
        assert_eq!(seqs, vec![7, 8, 9, 10]);

        let drained = sink.drain();
        assert_eq!(drained.len(), 4);
        assert_eq!(sink.emitted().len(), 0);
    }

    #[test]
    fn tier0_payload_json_and_from_params_match_serde_reference_byte_for_byte() {
        let pin = sample_pin();
        let bribe_cases = [
            0u128,
            1,
            9,
            10,
            99,
            100,
            999,
            1_000_000_000_000_000_000,
            u128::MAX,
        ];
        for (idx, &bribe) in bribe_cases.iter().enumerate() {
            let params = TriggerIntentBuildParams {
                intent_seq: if idx == 0 {
                    0
                } else if idx == 1 {
                    u64::MAX
                } else {
                    u64::try_from(idx).unwrap_or(0).saturating_mul(9_876_543)
                },
                overlay_pin: pin,
                policy_id: B256::repeat_byte(u8::try_from(idx.wrapping_mul(17)).unwrap_or(0)),
                holder: address!("0x1111111111111111111111111111111111111111"),
                position_key: B256::repeat_byte(0xab),
                confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
                custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
                trigger_evidence_blake3: B256::repeat_byte(0x0f),
                threat_tx_hash: idx.is_multiple_of(2).then_some(B256::repeat_byte(0xf0)),
                exit_plan_digest: B256::repeat_byte(0x5a),
                unwind_pct_bps: if idx == 0 {
                    0
                } else if idx == 1 {
                    u16::MAX
                } else {
                    10_000
                },
                c_bribe_max_wei: bribe,
                bundle_conditioning: BundleConditioningMode::L2SequencerPga,
                replacement_uuid: None,
                now_unix_secs: if idx == 1 { u64::MAX } else { 1_793_901_700 },
            };
            let payload = Tier0UnsignedWebhookPayload::from_params("prod-policy", &params, 30);
            assert_eq!(
                payload.canonical_block_hash,
                format!("{:#x}", params.overlay_pin.canonical_block_hash)
            );
            assert_eq!(payload.policy_id, format!("{:#x}", params.policy_id));
            assert_eq!(payload.position_key, format!("{:#x}", params.position_key));
            assert_eq!(
                payload.exit_plan_digest,
                format!("{:#x}", params.exit_plan_digest)
            );
            assert_eq!(
                payload.trigger_evidence_blake3,
                format!("{:#x}", params.trigger_evidence_blake3)
            );
            assert_eq!(
                payload.threat_tx_hash,
                params.threat_tx_hash.map(|h| format!("{h:#x}"))
            );
            assert_eq!(payload.c_bribe_max_wei, bribe.to_string());

            let fast = payload.to_json_string().expect("fast json");
            let expected = serde_json::to_string(&payload).expect("serde reference");
            assert_eq!(fast, expected);
        }
    }

    #[test]
    fn tier0_payload_json_escapes_control_bytes_utf8_and_swar_boundaries() {
        let pin = sample_pin();
        // Exhaustive RFC 8259 control bytes (0x00..=0x1f), DEL (0x7f), quotes, backslashes,
        // multi-byte UTF-8, and SWAR 8-byte lane boundaries (0..=24).
        let mut all_ctrl = String::new();
        for code in 0u8..=0x25 {
            all_ctrl.push(char::from(code));
        }
        all_ctrl.push('\\');
        all_ctrl.push(char::from(0x7f));
        all_ctrl.push_str("café-λ-🚀-\u{2028}-\u{2029}");

        let base_params = TriggerIntentBuildParams {
            intent_seq: 42,
            overlay_pin: pin,
            policy_id: B256::repeat_byte(0x12),
            holder: address!("0x1111111111111111111111111111111111111111"),
            position_key: B256::repeat_byte(0x34),
            confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
            custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
            trigger_evidence_blake3: B256::repeat_byte(0x56),
            threat_tx_hash: Some(B256::repeat_byte(0x78)),
            exit_plan_digest: B256::repeat_byte(0x9a),
            unwind_pct_bps: 7_500,
            c_bribe_max_wei: 123_456_789,
            bundle_conditioning: BundleConditioningMode::L2SequencerPga,
            replacement_uuid: None,
            now_unix_secs: 1_793_901_700,
        };
        let mut special = Tier0UnsignedWebhookPayload::from_params(&all_ctrl, &base_params, 15);
        special.threat_tx_hash = Some(format!("\"quoted\\{all_ctrl}\""));
        assert_eq!(
            special.to_json_string().expect("special fast json"),
            serde_json::to_string(&special).expect("special serde reference")
        );

        for pad_len in 0usize..=24 {
            for esc_char in [
                '"',
                '\\',
                '\n',
                '\r',
                '\t',
                char::from(0x00),
                char::from(0x08),
                char::from(0x0c),
                char::from(0x1f),
            ] {
                let mut label = "a".repeat(pad_len);
                label.push(esc_char);
                label.push_str("tail0123456789");
                let p = Tier0UnsignedWebhookPayload::from_params(&label, &base_params, 15);
                assert_eq!(
                    p.to_json_string().expect("boundary fast json"),
                    serde_json::to_string(&p).expect("boundary serde reference")
                );
            }
        }
    }

    #[test]
    fn tier0_intent_sink_sliding_window_compaction_clone_and_drain_parity() {
        let pin = sample_pin();
        let make_payload = |seq: u64| {
            let params = TriggerIntentBuildParams {
                intent_seq: seq,
                overlay_pin: pin,
                policy_id: B256::repeat_byte(0xaa),
                holder: address!("0x1111111111111111111111111111111111111111"),
                position_key: B256::repeat_byte(0xbb),
                confirmation_tier: GuardianConfirmationTier::Tier2CanonicalBlock,
                custody_tier: GuardianCustodyTier::Tier0UnsignedWebhook,
                trigger_evidence_blake3: B256::repeat_byte(0xcc),
                threat_tx_hash: seq.is_multiple_of(2).then_some(B256::repeat_byte(0xee)),
                exit_plan_digest: B256::repeat_byte(0xdd),
                unwind_pct_bps: 10_000,
                c_bribe_max_wei: u128::from(seq),
                bundle_conditioning: BundleConditioningMode::L2SequencerPga,
                replacement_uuid: None,
                now_unix_secs: 1_793_901_700u64.saturating_add(seq),
            };
            Tier0UnsignedWebhookPayload::from_params("ring_test", &params, 30)
        };

        for raw_cap in [0usize, 1, 4, 64] {
            let eff_cap = raw_cap.max(1);
            let mut sink = Tier0IntentSink::with_max_retained(raw_cap);
            assert_eq!(sink.max_retained(), eff_cap);

            let total_emits = eff_cap.saturating_mul(3).saturating_add(3);
            for seq_idx in 1..=total_emits {
                let seq = u64::try_from(seq_idx).unwrap_or(0);
                sink.emit(make_payload(seq));
                let expected_len = seq_idx.min(eff_cap);
                let expected_evicted = u64::try_from(seq_idx.saturating_sub(eff_cap)).unwrap_or(0);
                assert_eq!(sink.evicted_count(), expected_evicted);
                assert_eq!(sink.emitted().len(), expected_len);
                let first_seq =
                    u64::try_from(seq_idx.saturating_add(1).saturating_sub(expected_len))
                        .unwrap_or(0);
                let last_seq = seq;
                assert_eq!(
                    sink.emitted().first().map(|p| p.intent_seq),
                    Some(first_seq)
                );
                assert_eq!(sink.emitted().last().map(|p| p.intent_seq), Some(last_seq));
            }

            // Clone while head > 0 (uncompacted prefix) must preserve exact visible window.
            let mut cloned = sink.clone();
            assert_eq!(cloned.emitted(), sink.emitted());
            assert_eq!(cloned.evicted_count(), sink.evicted_count());
            let drained_clone = cloned.drain();
            assert_eq!(drained_clone, sink.emitted());
            assert_eq!(cloned.emitted(), []);

            // Drain original, then emit again after reset.
            let drained = sink.drain();
            assert_eq!(drained.len(), eff_cap);
            assert_eq!(sink.emitted(), []);
            sink.emit(make_payload(999_999));
            assert_eq!(sink.emitted().len(), 1);
            assert_eq!(sink.emitted().first().map(|p| p.intent_seq), Some(999_999));
        }
    }

    #[test]
    fn state_store_cache_coherence_griefing_overwrite_prune_and_rollback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("cache_griefing.redb");

        let pos_a = B256::repeat_byte(0x11);
        let pos_b = B256::repeat_byte(0x22);
        let expected_charges;
        {
            let store = SentinelStateStore::open(&db_path).expect("open");
            assert_eq!(
                store.rollback_griefing_charges_above(0).expect("empty rb"),
                0
            );
            store
                .record_griefing_charge(
                    1,
                    GriefingCostCharge {
                        position_key: pos_a,
                        block_number: 100,
                        timestamp_secs: 1_000,
                        cost_base: U256::from(10u64),
                    },
                )
                .expect("charge1");
            store
                .record_griefing_charge(
                    2,
                    GriefingCostCharge {
                        position_key: pos_b,
                        block_number: 101,
                        timestamp_secs: 2_000,
                        cost_base: U256::from(20u64),
                    },
                )
                .expect("charge2");
            assert_eq!(store.load_griefing_charges().expect("load2").len(), 2);
            // Overwrite (pos_a, 100, 1) with newer timestamp so pos_b (2_000) becomes minimum.
            store
                .record_griefing_charge(
                    1,
                    GriefingCostCharge {
                        position_key: pos_a,
                        block_number: 100,
                        timestamp_secs: 95_000,
                        cost_base: U256::from(15u64),
                    },
                )
                .expect("overwrite charge1");
            store
                .record_griefing_charge_pruned(
                    3,
                    GriefingCostCharge {
                        position_key: pos_a,
                        block_number: 105,
                        timestamp_secs: 100_000,
                        cost_base: U256::from(30u64),
                    },
                )
                .expect("pruned charge3");
            let charges_after_prune = store.load_griefing_charges().expect("after prune");
            assert_eq!(charges_after_prune.len(), 2);
            assert!(charges_after_prune.iter().all(|c| c.position_key == pos_a));
            assert_griefing_indexes_consistent(&store);

            assert_eq!(
                store.rollback_griefing_charges_above(102).expect("rb 102"),
                1
            );
            assert_eq!(
                store.rollback_griefing_charges_above(102).expect("rb2 102"),
                0
            );
            assert_griefing_indexes_consistent(&store);
            expected_charges = store.load_griefing_charges().expect("load charges");
        }
        let reopened = SentinelStateStore::open(&db_path).expect("reopen");
        assert_eq!(
            reopened.load_griefing_charges().expect("reopen charges"),
            expected_charges
        );
        assert_griefing_indexes_consistent(&reopened);
    }

    #[test]
    fn state_store_cache_coherence_uuids_idempotent_acks_and_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("cache_uuids.redb");

        let blk_a = B256::repeat_byte(0xa1);
        let blk_b = B256::repeat_byte(0xb2);
        let u1 = [0x01u8; 16];
        let u2 = [0x02u8; 16];
        let u3 = [0x03u8; 16];

        let expected_ckpt;
        let expected_seq;
        let expected_first_uuids;
        let expected_second_uuids;
        {
            let store = SentinelStateStore::open(&db_path).expect("open");
            assert_eq!(store.load_checkpoint(1).expect("empty ckpt"), None);
            assert_eq!(store.current_intent_seq(1).expect("empty seq"), 0);
            assert_eq!(
                store
                    .ack_pending_replacement_uuids_batch(&[(blk_a, &[u1])])
                    .expect("idempotent empty ack"),
                0
            );
            store
                .record_pending_replacement_uuid(1, blk_a, u3)
                .expect("u3");
            store
                .record_pending_replacement_uuid(1, blk_a, u1)
                .expect("u1");
            store
                .record_pending_replacement_uuid(1, blk_b, u2)
                .expect("u2");
            assert_eq!(
                store.peek_pending_replacement_uuids(blk_a).expect("peek a"),
                vec![u1, u3]
            );
            assert_eq!(
                store
                    .ack_pending_replacement_uuids(blk_a, &[u1, u1, u2])
                    .expect("ack dup"),
                1
            );
            assert_eq!(
                store
                    .ack_pending_replacement_uuids(blk_a, &[u1])
                    .expect("ack idempotent"),
                0
            );
            let (first_seq, removed) = store
                .reserve_seq_and_ack_pending_uuids_atomic(1, 3, &[(blk_b, &[u2, u3])])
                .expect("atomic seq+ack");
            assert_eq!(first_seq, 1);
            assert_eq!(removed, 1);
            assert_eq!(store.current_intent_seq(1).expect("seq"), 3);

            let ckpt = ExExCheckpoint {
                chain_id: 1,
                block_number: 100,
                block_hash: B256Bytes([0x55; 32]),
                parent_hash: B256Bytes([0x44; 32]),
                state_root: B256Bytes([0x33; 32]),
                reorg_epoch: 2,
                wal_generation: 5,
                finished_height: 100,
                rkyv_snapshot_file: String::from("snap_100.rkyv"),
                watchlist_revision: 9,
            };
            store.save_checkpoint(&ckpt).expect("save ckpt");

            expected_ckpt = store.load_checkpoint(1).expect("load ckpt");
            expected_seq = store.current_intent_seq(1).expect("load seq");
            expected_first_uuids = store
                .peek_pending_replacement_uuids(blk_a)
                .expect("peek a final");
            expected_second_uuids = store
                .peek_pending_replacement_uuids(blk_b)
                .expect("peek b final");
        }

        let reopened = SentinelStateStore::open(&db_path).expect("reopen");
        assert_eq!(
            reopened.load_checkpoint(1).expect("reopen ckpt"),
            expected_ckpt
        );
        assert_eq!(
            reopened.current_intent_seq(1).expect("reopen seq"),
            expected_seq
        );
        assert_eq!(
            reopened
                .peek_pending_replacement_uuids(blk_a)
                .expect("reopen a"),
            expected_first_uuids
        );
        assert_eq!(
            reopened
                .peek_pending_replacement_uuids(blk_b)
                .expect("reopen b"),
            expected_second_uuids
        );
    }

    #[test]
    fn state_store_concurrent_readers_and_writers_remain_linearizable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            Arc::new(SentinelStateStore::open(dir.path().join("concurrent.redb")).expect("open"));
        let blk = B256::repeat_byte(0xc1);

        let writer_store = Arc::clone(&store);
        let writer = std::thread::spawn(move || {
            for i in 1u64..=16 {
                let seq = writer_store.next_intent_seq(1).expect("next seq");
                assert_eq!(seq, i);
                let mut u = [0u8; 16];
                u[8..16].copy_from_slice(&i.to_be_bytes());
                writer_store
                    .record_pending_replacement_uuid(1, blk, u)
                    .expect("record uuid");
            }
        });

        let mut last_seq = 0u64;
        for _ in 0..64 {
            let cur = store.current_intent_seq(1).expect("cur seq");
            assert!(cur >= last_seq, "intent_seq must be monotonic");
            last_seq = cur;
            let _ = store.peek_pending_replacement_uuids(blk).expect("peek");
        }
        writer.join().expect("writer join");
        assert_eq!(store.current_intent_seq(1).expect("final seq"), 16);
        assert_eq!(
            store
                .peek_pending_replacement_uuids(blk)
                .expect("final uuids")
                .len(),
            16
        );
    }
}

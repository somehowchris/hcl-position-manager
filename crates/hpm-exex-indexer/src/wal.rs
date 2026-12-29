//! Unified 3-table single-transaction `redb` reversible undo WAL & `FinishedHeight` safety barrier
//! (`SPEC-15 §4.3`, `ADR-030` Decision A1).
//!
//! Coalesces all per-block undo tables into a single `exex_block_wal` B-tree table alongside
//! `exex_ts_to_block` and `exex_checkpoints` (**3 tables total**, down from 7), committed
//! atomically inside **ONE** `redb` write transaction.
//!
//! Supports two durability policies via [`WalDurabilityPolicy`]:
//! - [`WalDurabilityPolicy::Immediate`] (**default**): every block commits with
//!   [`redb::Durability::Immediate`] (`fdatasync`) and mints [`FinishedHeightBarrier`] strictly
//!   **after** `write_txn.commit()` returns `Ok(())`.
//! - [`WalDurabilityPolicy::GroupCommit`] (**opt-in**, e.g.
//!   [`WalDurabilityPolicy::group_commit_catchup`] with `DEFAULT_GROUP_COMMIT_BLOCKS = 64` for
//!   historical catch-up/backfill where Reth replays un-barriered blocks): intermediate blocks are
//!   buffered in-memory with zero `redb` write amplification and return `None` for
//!   [`FinishedHeightBarrier`] (so Reth's `ExExEvent::FinishedHeight` NEVER advances past fsynced
//!   disk!), while every `fsync_every_blocks`-th block — plus genesis, every unwind/reorg,
//!   explicit [`ExExUndoWal::flush_durable`], and graceful shutdown — flushes the entire pending
//!   batch atomically inside **ONE** [`redb::Durability::Immediate`] transaction.

use std::path::Path;

use alloy_primitives::B256;
use hashbrown::{HashMap, HashSet};
use hpm_domain::Chain;
use hpm_exex_core::ExExCheckpoint;
use hpm_pool_state::{
    AuxDeltaPresencePolicy, B256Bytes, BlockHeaderRecord, PoolSnapshotHeader, ReversibleBlockDelta,
};
use parking_lot::Mutex;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::bridges::{
    BridgeBlockUndo, BridgeCorridorState, BridgeIndexerStateSnapshot, BridgeMetaSnapshot,
    InFlightBridgeMessage,
};
use crate::discovery::{
    DiscoveredEntityRecord, DiscoveryBlockUndo, DiscoveryMetaSnapshot, DiscoveryStateSnapshot,
    RejectedContractRecord,
};
use crate::error::ExExIndexerError;
use crate::protocols::{
    LendingMarketState, OracleFeedState, ProtocolBlockUndo, ProtocolIndexerStateSnapshot,
    ProtocolMetaSnapshot, StakingGaugeState, TimelockOperationState, VaultProtocolState,
    lending_key, oracle_key, timelock_key,
};

/// Canonical rolling reversible undo window in blocks (`SPEC-15 §4.3`, `ADR-030`).
pub const DEFAULT_EXEX_UNDO_DEPTH: u64 = 256;

/// Default bounded sequential blocks per durable `fdatasync` barrier under
/// [`WalDurabilityPolicy::GroupCommit`] (1/4 of [`DEFAULT_EXEX_UNDO_DEPTH`]).
pub const DEFAULT_GROUP_COMMIT_BLOCKS: u64 = 64;

/// Unified `(chain_id, block_number) -> 16-byte-aligned framed BlockWalBundle` table replacing
/// the five legacy per-subsystem tables (`exex_blocks`, `exex_pool_undo`, `exex_discovery_undo`,
/// `exex_bridge_undo`, `exex_protocol_undo`).
const EXEX_BLOCK_WAL_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("exex_block_wal");

/// `(chain_id, timestamp_unix_secs) -> block_number`.
const EXEX_TS_TO_BLOCK_TABLE: TableDefinition<'static, (u64, u64), u64> =
    TableDefinition::new("exex_ts_to_block");

/// `chain_id -> rkyv ExExCheckpoint`.
const EXEX_CHECKPOINTS_TABLE: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("exex_checkpoints");

/// `chain_id -> rkyv ExExSubsystemStateSnapshot` persisted atomically alongside `exex_checkpoints`
/// so warm restarts restore dynamic factories, proxy bindings, bridge corridors/transfers, and
/// extended protocol/oracle baselines intact (`D1-05`). Kept as backwards-compatible read fallback
/// when reading legacy single-blob WAL databases.
const EXEX_SUBSYSTEM_STATE_TABLE: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("exex_subsystem_state");

/// `chain_id -> rkyv ExExSubsystemMetaSnapshot` holding small subsystem config/metadata while
/// large entity/bridge/protocol maps live in O(delta) keyed tables below.
const EXEX_SUBSYSTEM_META_TABLE: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("exex_subsystem_meta");

const EXEX_DISC_ENTITIES_TABLE: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]> =
    TableDefinition::new("exex_disc_entities");
const EXEX_DISC_REJECTED_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new("exex_disc_rejected");
const EXEX_BRIDGE_CORRIDORS_TABLE: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]> =
    TableDefinition::new("exex_bridge_corridors");
const EXEX_BRIDGE_MESSAGES_TABLE: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]> =
    TableDefinition::new("exex_bridge_messages");
const EXEX_PROTO_LENDING_TABLE: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]> =
    TableDefinition::new("exex_proto_lending");
const EXEX_PROTO_VAULTS_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new("exex_proto_vaults");
const EXEX_PROTO_GAUGES_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new("exex_proto_gauges");
const EXEX_PROTO_ORACLES_TABLE: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]> =
    TableDefinition::new("exex_proto_oracles");
const EXEX_PROTO_TIMELOCKS_TABLE: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]> =
    TableDefinition::new("exex_proto_timelocks");

/// Magic prefix for the 32-byte header of a unified [`EXEX_BLOCK_WAL_TABLE`] record.
const WAL_BUNDLE_MAGIC: [u8; 4] = *b"HPMW";

/// Fixed 16-byte-aligned header length for [`EXEX_BLOCK_WAL_TABLE`] binary framing.
const WAL_BUNDLE_HEADER_LEN: usize = 32;

/// Controls `redb` WAL `fdatasync` durability and [`FinishedHeightBarrier`] emission cadence
/// (`ADR-030` Decision A1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WalDurabilityPolicy {
    /// Default: every committed block executes [`redb::Durability::Immediate`] (`fdatasync`) and
    /// immediately emits a [`FinishedHeightBarrier`], preserving strict per-block crash durability.
    #[default]
    Immediate,
    /// Opt-in bounded group commit (recommended for historical catch-up/backfill where Reth
    /// replays un-barriered blocks): intermediate blocks are buffered in memory with zero `redb`
    /// write amplification and emit **NO** [`FinishedHeightBarrier`] (Reth's `FinishedHeight`
    /// NEVER advances past fsynced disk!), while every `fsync_every_blocks`-th block — as well as
    /// genesis, unwind/reorg, structural admissions, critical risk signals,
    /// [`ExExUndoWal::flush_durable`], and graceful shutdown — flushes the pending batch
    /// atomically inside one [`redb::Durability::Immediate`] transaction and emits
    /// `Some(FinishedHeightBarrier)`.
    GroupCommit {
        /// Number of sequential block commits per durable `fdatasync` barrier (clamped `>= 1`).
        fsync_every_blocks: u64,
    },
}

impl WalDurabilityPolicy {
    /// Opt-in [`WalDurabilityPolicy::GroupCommit`] preset for historical catch-up/backfill
    /// batching (`fsync_every_blocks =` [`DEFAULT_GROUP_COMMIT_BLOCKS`], i.e. `64` blocks).
    #[must_use]
    pub const fn group_commit_catchup() -> Self {
        Self::GroupCommit {
            fsync_every_blocks: DEFAULT_GROUP_COMMIT_BLOCKS,
        }
    }
}

/// Type-level proof that WAL records for `(chain_id, block_number)` were committed atomically to
/// `redb` with [`Durability::Immediate`].
///
/// Only [`ExExUndoWal::commit_genesis_checkpoint`], [`ExExUndoWal::commit_block_atomic`],
/// [`ExExUndoWal::commit_block_with_policy`] (on a durable `Durability::Immediate` commit), and
/// [`ExExUndoWal::flush_durable`] can construct this token strictly **after** `write_txn.commit()`
/// returns `Ok(())`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FinishedHeightBarrier {
    chain_id: u64,
    block_number: u64,
    block_hash: B256Bytes,
    wal_generation: u64,
}

impl FinishedHeightBarrier {
    /// Numeric EVM chain ID covered by this durable commit.
    #[must_use]
    pub const fn chain_id(self) -> u64 {
        self.chain_id
    }

    /// Safe canonical block height that may now be emitted to Reth `ExExEvent::FinishedHeight`.
    #[must_use]
    pub const fn block_number(self) -> u64 {
        self.block_number
    }

    /// Canonical block hash at [`Self::block_number`] (`D1-14`), ensuring Reth `FinishedHeight`
    /// notification receives the exact durable `(number, hash)` even when a mid-batch barrier was
    /// reached under `GroupCommit`.
    #[must_use]
    pub const fn block_hash(self) -> B256Bytes {
        self.block_hash
    }

    /// Canonical block hash at [`Self::block_number`] as an [`alloy_primitives::B256`].
    #[must_use]
    pub const fn block_hash_b256(self) -> B256 {
        self.block_hash.to_b256()
    }

    /// Monotonic WAL generation produced by this commit.
    #[must_use]
    pub const fn wal_generation(self) -> u64 {
        self.wal_generation
    }
}

/// Compact metadata companion for keyed subsystem tables (`EXEX_SUBSYSTEM_META_TABLE`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub(crate) struct ExExSubsystemMetaSnapshot {
    pub(crate) chain_id: u64,
    pub(crate) block_number: u64,
    pub(crate) block_hash: B256Bytes,
    pub(crate) discovery: DiscoveryMetaSnapshot,
    pub(crate) bridges: BridgeMetaSnapshot,
    pub(crate) protocols: ProtocolMetaSnapshot,
}

/// Borrowed O(delta) incremental keyed subsystem patch applied atomically inside a WAL transaction.
#[derive(Debug, Default)]
pub(crate) struct WalSubsystemDelta<'a> {
    pub(crate) meta: Option<ExExSubsystemMetaSnapshot>,
    pub(crate) disc_entities_upserts: Vec<([u8; 32], &'a DiscoveredEntityRecord)>,
    pub(crate) disc_entities_deletes: Vec<[u8; 32]>,
    pub(crate) disc_rejected_upserts: Vec<([u8; 20], &'a RejectedContractRecord)>,
    pub(crate) disc_rejected_deletes: Vec<[u8; 20]>,
    pub(crate) bridge_corridors_upserts: Vec<([u8; 32], BridgeCorridorState)>,
    pub(crate) bridge_corridors_deletes: Vec<[u8; 32]>,
    pub(crate) bridge_messages_upserts: Vec<([u8; 32], InFlightBridgeMessage)>,
    pub(crate) bridge_messages_deletes: Vec<[u8; 32]>,
    pub(crate) proto_lending_upserts: Vec<([u8; 32], LendingMarketState)>,
    pub(crate) proto_lending_deletes: Vec<[u8; 32]>,
    pub(crate) proto_vaults_upserts: Vec<([u8; 20], VaultProtocolState)>,
    pub(crate) proto_vaults_deletes: Vec<[u8; 20]>,
    pub(crate) proto_gauges_upserts: Vec<([u8; 20], StakingGaugeState)>,
    pub(crate) proto_gauges_deletes: Vec<[u8; 20]>,
    pub(crate) proto_oracles_upserts: Vec<([u8; 32], OracleFeedState)>,
    pub(crate) proto_oracles_deletes: Vec<[u8; 32]>,
    pub(crate) proto_timelocks_upserts: Vec<([u8; 32], TimelockOperationState)>,
    pub(crate) proto_timelocks_deletes: Vec<[u8; 32]>,
}

/// Subsystem state write mode passed to internal WAL commit/flush/revert paths.
#[derive(Debug)]
pub(crate) enum WalSubsystemWrite<'a> {
    /// Legacy single-blob write into `EXEX_SUBSYSTEM_STATE_TABLE` (public API compatibility).
    LegacyBlob(&'a ExExSubsystemStateSnapshot),
    /// Full authoritative replacement into keyed tables (genesis, legacy migration, out-of-band).
    FullKeyed {
        full: &'a ExExSubsystemStateSnapshot,
        meta: &'a ExExSubsystemMetaSnapshot,
    },
    /// O(delta) incremental keyed patch against already-synced keyed tables.
    Incremental(&'a WalSubsystemDelta<'a>),
}

/// Complete serializable snapshot of discovery, bridge, and extended protocol indexer state
/// persisted atomically inside `EXEX_SUBSYSTEM_STATE_TABLE` alongside `exex_checkpoints` (`D1-05`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ExExSubsystemStateSnapshot {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
    /// Block height when this subsystem snapshot was captured.
    pub block_number: u64,
    /// Block hash when this subsystem snapshot was captured.
    pub block_hash: B256Bytes,
    /// Complete [`crate::discovery::UniversalDiscoveryEngine`] state.
    pub discovery: DiscoveryStateSnapshot,
    /// Complete [`crate::bridges::BridgeStateIndexer`] state.
    pub bridges: BridgeIndexerStateSnapshot,
    /// Complete [`crate::protocols::ProtocolStateIndexer`] state.
    pub protocols: ProtocolIndexerStateSnapshot,
}

/// Read-only validated revert plan produced by [`ExExUndoWal::prepare_revert_blocks`] (`D1-04`).
///
/// Loaded BEFORE mutating the WAL so callers can stage and `fsync` the ancestor `.rkyv` snapshot
/// prior to committing the ancestor checkpoint and removing reverted undo rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalRevertPlan {
    /// Committed tip checkpoint immediately prior to revert.
    pub prev_checkpoint: ExExCheckpoint,
    /// Reverted block undo entries strictly ordered descending (`old_tip` down to `target + 1`).
    pub entries_desc: Vec<WalBlockRevertEntry>,
    /// Surviving canonical ancestor header at `target_block_number`.
    pub restored_header: BlockHeaderRecord,
}

/// Complete reversible pool-state undo payload committed atomically per canonical block.
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PoolBlockUndoRecord {
    /// Primary reversible `UniV2` / CLMM delta for this block.
    pub block_delta: ReversibleBlockDelta,
    /// `rkyv`-archived `hpm_indexer::ReversibleAuxiliaryDelta` bytes (always non-empty under
    /// [`AuxDeltaPresencePolicy::RequirePresent`] -> `E9204`).
    pub aux_delta_rkyv: Vec<u8>,
    /// Previous canonical [`PoolSnapshotHeader`] immediately prior to this block.
    pub prev_header: PoolSnapshotHeader,
    /// Optional full pre-block `PoolSnapshot` `rkyv` archive captured whenever structural CSR,
    /// token, or pool admissions mutated the graph topology during this block so reorg rollback
    /// restores the pre-block `PoolSnapshot` bit-for-bit.
    pub pre_block_snapshot_rkyv: Option<Vec<u8>>,
}

/// Borrowed per-block payload passed into [`ExExUndoWal::commit_block_atomic`].
#[derive(Debug)]
pub struct WalBlockCommitInput<'a> {
    /// Active chain.
    pub chain: Chain,
    /// Canonical block header record for the newly committed block.
    pub header: BlockHeaderRecord,
    /// Reversible pool-state undo record (must include non-empty `aux_delta_rkyv`).
    pub pool_undo: &'a PoolBlockUndoRecord,
    /// Reversible entity discovery undo record.
    pub discovery_undo: &'a DiscoveryBlockUndo,
    /// Reversible bridge state undo record.
    pub bridge_undo: &'a BridgeBlockUndo,
    /// Reversible extended protocol state undo record.
    pub protocol_undo: &'a ProtocolBlockUndo,
    /// Path or filename of the crash-atomic `.rkyv` snapshot file associated with this block.
    pub rkyv_snapshot_file: &'a str,
    /// Active acknowledged `SentinelWatchlistSync` revision.
    pub watchlist_revision: u64,
}

/// Complete per-block undo bundle extracted during a canonical revert or reorg unwind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalBlockRevertEntry {
    /// Reverted block height.
    pub block_number: u64,
    /// Reverted canonical block header.
    pub header: BlockHeaderRecord,
    /// Reversible pool-state undo record.
    pub pool_undo: PoolBlockUndoRecord,
    /// Reversible discovery undo record.
    pub discovery_undo: DiscoveryBlockUndo,
    /// Reversible bridge undo record.
    pub bridge_undo: BridgeBlockUndo,
    /// Reversible protocol undo record.
    pub protocol_undo: ProtocolBlockUndo,
}

/// Atomic output returned by [`ExExUndoWal::revert_blocks_atomic`].
///
/// Intentionally carries **NO** [`FinishedHeightBarrier`]: canonical reverts MUST NEVER advance
/// `ExExEvent::FinishedHeight` (`SPEC-15 §4.3.2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalRevertBundle {
    /// Reverted block undo entries strictly ordered descending (`old_tip` down to `target + 1`).
    pub entries_desc: Vec<WalBlockRevertEntry>,
    /// Surviving canonical ancestor header restored at `target_block_number`.
    pub restored_header: BlockHeaderRecord,
    /// Updated durable [`ExExCheckpoint`] committed with `Durability::Immediate`.
    pub checkpoint: ExExCheckpoint,
}

#[derive(Debug)]
struct PendingWalBlock {
    block_number: u64,
    timestamp: u64,
    bundle_bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct WalRuntimeState {
    checkpoints: HashMap<u64, ExExCheckpoint>,
    durable_finished_heights: HashMap<u64, u64>,
    unflushed_commits: HashMap<u64, u64>,
    pending_blocks: HashMap<u64, Vec<PendingWalBlock>>,
    pending_subsystem_state: HashMap<u64, Vec<u8>>,
    free_bundle_bufs: Vec<Vec<u8>>,
    last_pruned_height: HashMap<u64, u64>,
    initial_prune_done: HashSet<u64>,
    bundle_scratch: AlignedVec<16>,
    section_scratch: AlignedVec<16>,
    ckpt_scratch: AlignedVec<16>,
    subsystem_scratch: AlignedVec<16>,
}

impl WalRuntimeState {
    fn take_bundle_buf_from_scratch(&mut self) -> Vec<u8> {
        let data = self.bundle_scratch.as_slice();
        let mut buf = self
            .free_bundle_bufs
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(data.len()));
        buf.clear();
        buf.extend_from_slice(data);
        buf
    }

    fn recycle_pending_blocks(&mut self, blocks: Vec<PendingWalBlock>) {
        for mut blk in blocks {
            if self.free_bundle_bufs.len() < 512 && blk.bundle_bytes.capacity() <= 65_536 {
                blk.bundle_bytes.clear();
                self.free_bundle_bufs.push(blk.bundle_bytes);
            }
        }
    }

    fn find_pending_block(&self, cid: u64, block_number: u64) -> Option<&PendingWalBlock> {
        let list = self.pending_blocks.get(&cid)?;
        let idx = list
            .binary_search_by_key(&block_number, |b| b.block_number)
            .ok()?;
        list.get(idx)
    }
}

/// Unified 3-table single-transaction `redb` reversible undo WAL.
///
/// Enforces `256`-block rolling undo retention, [`AuxDeltaPresencePolicy::RequirePresent`]
/// (`E9204`), configurable [`WalDurabilityPolicy`], and the `FinishedHeight` safety barrier.
#[derive(Debug)]
pub struct ExExUndoWal {
    db: Database,
    max_undo_depth: u64,
    aux_policy: AuxDeltaPresencePolicy,
    durability_policy: WalDurabilityPolicy,
    runtime: Mutex<WalRuntimeState>,
}

impl ExExUndoWal {
    /// Opens or creates an [`ExExUndoWal`] database at `path`, initializes all three unified WAL
    /// tables inside a single [`Durability::Immediate`] transaction, and preloads/verifies any
    /// existing checkpoints into the in-memory cache.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) if `redb` cannot open or
    /// initialize the WAL.
    pub fn open(path: &Path) -> Result<Self, ExExIndexerError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path).map_err(|e| wal_err("open redb WAL", &e))?;
        let mut write_txn = db
            .begin_write()
            .map_err(|e| wal_err("begin init txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;
        {
            let _ = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let _ = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let _ = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            let _ = write_txn
                .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
            let _ = write_txn
                .open_table(EXEX_SUBSYSTEM_META_TABLE)
                .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
            let _ = write_txn
                .open_table(EXEX_DISC_ENTITIES_TABLE)
                .map_err(|e| wal_err("open exex_disc_entities", &e))?;
            let _ = write_txn
                .open_table(EXEX_DISC_REJECTED_TABLE)
                .map_err(|e| wal_err("open exex_disc_rejected", &e))?;
            let _ = write_txn
                .open_table(EXEX_BRIDGE_CORRIDORS_TABLE)
                .map_err(|e| wal_err("open exex_bridge_corridors", &e))?;
            let _ = write_txn
                .open_table(EXEX_BRIDGE_MESSAGES_TABLE)
                .map_err(|e| wal_err("open exex_bridge_messages", &e))?;
            let _ = write_txn
                .open_table(EXEX_PROTO_LENDING_TABLE)
                .map_err(|e| wal_err("open exex_proto_lending", &e))?;
            let _ = write_txn
                .open_table(EXEX_PROTO_VAULTS_TABLE)
                .map_err(|e| wal_err("open exex_proto_vaults", &e))?;
            let _ = write_txn
                .open_table(EXEX_PROTO_GAUGES_TABLE)
                .map_err(|e| wal_err("open exex_proto_gauges", &e))?;
            let _ = write_txn
                .open_table(EXEX_PROTO_ORACLES_TABLE)
                .map_err(|e| wal_err("open exex_proto_oracles", &e))?;
            let _ = write_txn
                .open_table(EXEX_PROTO_TIMELOCKS_TABLE)
                .map_err(|e| wal_err("open exex_proto_timelocks", &e))?;
        }
        write_txn
            .commit()
            .map_err(|e| wal_err("commit init txn", &e))?;

        // Preload and verify existing checkpoints from DB so steady-state commits avoid per-block
        // checkpoint reads & deserialization.
        let mut runtime = WalRuntimeState::default();
        {
            let read_txn = db
                .begin_read()
                .map_err(|e| wal_err("begin init checkpoint read", &e))?;
            let ckpts = read_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            let iter = ckpts
                .iter()
                .map_err(|e| wal_err("iter exex_checkpoints", &e))?;
            for entry in iter {
                let (cid_guard, val_guard) =
                    entry.map_err(|e| wal_err("read init checkpoint", &e))?;
                let cid = cid_guard.value();
                let ckpt = ExExCheckpoint::from_rkyv_bytes(val_guard.value())?;
                if ckpt.chain_id != cid {
                    return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                        "checkpoint chain_id {} != key {cid}",
                        ckpt.chain_id
                    )));
                }
                runtime
                    .durable_finished_heights
                    .insert(cid, ckpt.finished_height);
                runtime
                    .unflushed_commits
                    .insert(cid, ckpt.block_number.saturating_sub(ckpt.finished_height));
                runtime.checkpoints.insert(cid, ckpt);
            }
        }

        Ok(Self {
            db,
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            aux_policy: AuxDeltaPresencePolicy::RequirePresent,
            durability_policy: WalDurabilityPolicy::default(),
            runtime: Mutex::new(runtime),
        })
    }

    /// Configures the rolling reversible undo retention depth (minimum `1`, default `256`).
    #[must_use]
    pub fn with_max_undo_depth(mut self, max_undo_depth: u64) -> Self {
        self.max_undo_depth = max_undo_depth.max(1);
        self
    }

    /// Configures the [`WalDurabilityPolicy`] (default [`WalDurabilityPolicy::Immediate`]; opt
    /// into [`WalDurabilityPolicy::group_commit_catchup`] or [`WalDurabilityPolicy::GroupCommit`]
    /// for historical catch-up/backfill).
    #[must_use]
    pub const fn with_durability_policy(mut self, policy: WalDurabilityPolicy) -> Self {
        self.durability_policy = policy;
        self
    }

    /// Flushes any pending `GroupCommit` writes across all chains and compacts the underlying
    /// `redb` file using [`redb::CompactionMode::Balanced`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on flush or compaction
    /// failure.
    pub fn compact(&mut self) -> Result<bool, ExExIndexerError> {
        self.flush_all_durable()?;
        self.db
            .compact(redb::CompactionMode::Balanced)
            .map_err(|e| wal_err("compact redb WAL", &e))
    }

    /// Returns the number of entries currently stored in `exex_block_wal` for `chain` (including
    /// any buffered `GroupCommit` blocks not yet flushed to disk).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on read failure.
    pub fn wal_block_len(&self, chain: Chain) -> Result<usize, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let rt = self.runtime.lock();
        let pending = rt.pending_blocks.get(&cid).map_or(&[][..], Vec::as_slice);
        let tip = rt.checkpoints.get(&cid).map(|c| c.block_number);
        let anchor_floor = tip.and_then(|h| h.checked_sub(self.max_undo_depth));
        let mut heights = HashSet::new();
        {
            let read_txn = self
                .db
                .begin_read()
                .map_err(|e| wal_err("begin read wal_block_len", &e))?;
            let table = read_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let range = table
                .range((cid, 0u64)..=(cid, u64::MAX))
                .map_err(|e| wal_err("range exex_block_wal", &e))?;
            for entry in range {
                let (k, _v) = entry.map_err(|e| wal_err("iter exex_block_wal", &e))?;
                let h = k.value().1;
                if anchor_floor.is_none_or(|f| h >= f) {
                    heights.insert(h);
                }
            }
        }
        for blk in pending {
            if anchor_floor.is_none_or(|f| blk.block_number >= f) {
                heights.insert(blk.block_number);
            }
        }
        Ok(heights.len())
    }

    /// Returns the number of entries currently stored in `exex_ts_to_block` for `chain` (including
    /// any buffered `GroupCommit` blocks not yet flushed to disk).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on read failure.
    pub fn ts_to_block_len(&self, chain: Chain) -> Result<usize, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let rt = self.runtime.lock();
        let pending = rt.pending_blocks.get(&cid).map_or(&[][..], Vec::as_slice);
        let tip = rt.checkpoints.get(&cid).map(|c| c.block_number);
        let anchor_floor = tip.and_then(|h| h.checked_sub(self.max_undo_depth));
        let mut timestamps = HashSet::new();
        {
            let read_txn = self
                .db
                .begin_read()
                .map_err(|e| wal_err("begin read ts_to_block_len", &e))?;
            let table = read_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let range = table
                .range((cid, 0u64)..=(cid, u64::MAX))
                .map_err(|e| wal_err("range exex_ts_to_block", &e))?;
            for entry in range {
                let (k, v) = entry.map_err(|e| wal_err("iter exex_ts_to_block", &e))?;
                if anchor_floor.is_none_or(|f| v.value() >= f) {
                    timestamps.insert(k.value().1);
                }
            }
        }
        for blk in pending {
            if anchor_floor.is_none_or(|f| blk.block_number >= f) {
                timestamps.insert(blk.timestamp);
            }
        }
        Ok(timestamps.len())
    }

    /// Returns the active [`WalDurabilityPolicy`].
    #[must_use]
    pub const fn durability_policy(&self) -> WalDurabilityPolicy {
        self.durability_policy
    }

    /// Returns the active rolling reversible undo retention depth in blocks.
    #[must_use]
    pub const fn max_undo_depth(&self) -> u64 {
        self.max_undo_depth
    }

    /// Returns the active auxiliary delta presence enforcement policy
    /// (always [`AuxDeltaPresencePolicy::RequirePresent`] in `SPEC-15`).
    #[must_use]
    pub const fn aux_policy(&self) -> AuxDeltaPresencePolicy {
        self.aux_policy
    }

    /// Loads the latest [`ExExCheckpoint`] for `chain`, if initialized.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on read or `bytecheck`
    /// failure.
    pub fn load_checkpoint(
        &self,
        chain: Chain,
    ) -> Result<Option<ExExCheckpoint>, ExExIndexerError> {
        let cid = chain.chain_id().0;
        {
            let rt = self.runtime.lock();
            if let Some(ckpt) = rt.checkpoints.get(&cid) {
                return Ok(Some(copy_checkpoint(ckpt)));
            }
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read checkpoint", &e))?;
        let table = read_txn
            .open_table(EXEX_CHECKPOINTS_TABLE)
            .map_err(|e| wal_err("open exex_checkpoints", &e))?;
        let Some(guard) = table
            .get(cid)
            .map_err(|e| wal_err("get exex_checkpoints", &e))?
        else {
            return Ok(None);
        };
        let ckpt = ExExCheckpoint::from_rkyv_bytes(guard.value())?;
        if ckpt.chain_id != cid {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "checkpoint chain_id {} != requested {cid}",
                ckpt.chain_id
            )));
        }
        Ok(Some(ckpt))
    }

    /// Loads the latest persisted [`ExExSubsystemStateSnapshot`] (discovery, bridges, protocols)
    /// for `chain`, if present (`D1-05`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on read or `bytecheck`
    /// failure.
    pub fn load_subsystem_state(
        &self,
        chain: Chain,
    ) -> Result<Option<ExExSubsystemStateSnapshot>, ExExIndexerError> {
        let cid = chain.chain_id().0;
        {
            let rt = self.runtime.lock();
            if let Some(bytes) = rt.pending_subsystem_state.get(&cid) {
                let state: ExExSubsystemStateSnapshot =
                    decode_rkyv(bytes.as_slice(), "ExExSubsystemStateSnapshot")?;
                if state.chain_id != cid {
                    return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                        "subsystem state chain_id {} != requested {cid}",
                        state.chain_id
                    )));
                }
                return Ok(Some(state));
            }
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read subsystem state", &e))?;
        let meta_tbl = read_txn
            .open_table(EXEX_SUBSYSTEM_META_TABLE)
            .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
        if let Some(meta_guard) = meta_tbl
            .get(cid)
            .map_err(|e| wal_err("get exex_subsystem_meta", &e))?
        {
            let meta: ExExSubsystemMetaSnapshot =
                decode_rkyv(meta_guard.value(), "ExExSubsystemMetaSnapshot")?;
            if meta.chain_id != cid {
                return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "subsystem meta chain_id {} != requested {cid}",
                    meta.chain_id
                )));
            }
            let state = load_keyed_subsystem_state(&read_txn, cid, meta)?;
            return Ok(Some(state));
        }

        let table = read_txn
            .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
            .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
        let Some(guard) = table
            .get(cid)
            .map_err(|e| wal_err("get exex_subsystem_state", &e))?
        else {
            return Ok(None);
        };
        let state: ExExSubsystemStateSnapshot =
            decode_rkyv(guard.value(), "ExExSubsystemStateSnapshot")?;
        if state.chain_id != cid {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "subsystem state chain_id {} != requested {cid}",
                state.chain_id
            )));
        }
        Ok(Some(state))
    }

    /// Returns `true` iff `chain` currently stores its persisted subsystem state in the O(delta)
    /// keyed tables (`EXEX_SUBSYSTEM_META_TABLE`), vs legacy single-blob or absent state.
    pub(crate) fn has_keyed_subsystem_state(&self, chain: Chain) -> Result<bool, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read subsystem meta check", &e))?;
        let meta_tbl = read_txn
            .open_table(EXEX_SUBSYSTEM_META_TABLE)
            .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
        Ok(meta_tbl
            .get(cid)
            .map_err(|e| wal_err("get exex_subsystem_meta", &e))?
            .is_some())
    }

    /// Returns `true` iff the next policy-governed block commit on `chain` will execute a
    /// durable `Durability::Immediate` `redb` write transaction (vs buffering in memory under
    /// `GroupCommit`).
    #[must_use]
    pub(crate) fn will_flush_next_policy_commit(&self, chain: Chain) -> bool {
        match self.durability_policy {
            WalDurabilityPolicy::Immediate => true,
            WalDurabilityPolicy::GroupCommit { fsync_every_blocks } => {
                let cid = chain.chain_id().0;
                let rt = self.runtime.lock();
                let pending_after = rt
                    .unflushed_commits
                    .get(&cid)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                pending_after >= fsync_every_blocks.max(1)
            }
        }
    }

    /// Loads the stored canonical [`BlockHeaderRecord`] at exact `(chain, block_number)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on read/decode/key mismatch.
    pub fn load_block_header(
        &self,
        chain: Chain,
        block_number: u64,
    ) -> Result<Option<BlockHeaderRecord>, ExExIndexerError> {
        let cid = chain.chain_id().0;
        {
            let rt = self.runtime.lock();
            if let Some(pending) = rt.find_pending_block(cid, block_number) {
                let sections = parse_wal_bundle_sections(pending.bundle_bytes.as_slice())?;
                let header: BlockHeaderRecord = decode_rkyv(sections.header, "BlockHeaderRecord")?;
                if header.block_number != block_number {
                    return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                        "stored BlockHeaderRecord height {} != key {block_number}",
                        header.block_number
                    )));
                }
                return Ok(Some(header));
            }
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read block", &e))?;
        let table = read_txn
            .open_table(EXEX_BLOCK_WAL_TABLE)
            .map_err(|e| wal_err("open exex_block_wal", &e))?;
        let Some(guard) = table
            .get((cid, block_number))
            .map_err(|e| wal_err("get exex_block_wal", &e))?
        else {
            return Ok(None);
        };
        let sections = parse_wal_bundle_sections(guard.value())?;
        let header: BlockHeaderRecord = decode_rkyv(sections.header, "BlockHeaderRecord")?;
        if header.block_number != block_number {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "stored BlockHeaderRecord height {} != key {block_number}",
                header.block_number
            )));
        }
        Ok(Some(header))
    }

    /// Loads ascending `(BlockHeaderRecord, PoolBlockUndoRecord)` entries in the inclusive range
    /// `(from_exclusive + 1)..=to_inclusive` for warm-restart forward WAL replay (`SPEC-15 §4.3.3`)
    /// when cadenced `.rkyv` disk checkpoints trail `exex_checkpoints` by `< cadence` blocks.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) if any header or undo record
    /// in the range is missing, corrupt, or has a mismatched block number, or
    /// [`ExExIndexerError::UndoJournalAuxDeltaMissing`] (`E9204`) if `aux_delta_rkyv` is missing.
    pub fn load_forward_pool_deltas(
        &self,
        chain: Chain,
        from_exclusive: u64,
        to_inclusive: u64,
    ) -> Result<Vec<(BlockHeaderRecord, PoolBlockUndoRecord)>, ExExIndexerError> {
        if to_inclusive <= from_exclusive {
            return Ok(Vec::new());
        }
        let cid = chain.chain_id().0;
        let rt = self.runtime.lock();
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read forward deltas", &e))?;
        let wal_tbl = read_txn
            .open_table(EXEX_BLOCK_WAL_TABLE)
            .map_err(|e| wal_err("open exex_block_wal", &e))?;

        let start = from_exclusive.checked_add(1).ok_or_else(|| {
            ExExIndexerError::WalOrCheckpointCorrupt("forward replay height overflow".to_owned())
        })?;
        let count = usize::try_from(to_inclusive.saturating_sub(from_exclusive)).unwrap_or(0);
        let mut out = Vec::with_capacity(count);

        for h in start..=to_inclusive {
            let (header, pool_undo) = if let Some(pending) = rt.find_pending_block(cid, h) {
                decode_forward_entry(chain, h, pending.bundle_bytes.as_slice())?
            } else {
                let guard = wal_tbl
                    .get((cid, h))
                    .map_err(|e| wal_err("get exex_block_wal", &e))?
                    .ok_or_else(|| {
                        ExExIndexerError::WalOrCheckpointCorrupt(format!(
                            "missing WAL bundle for chain {cid} block {h} during warm-restart replay"
                        ))
                    })?;
                decode_forward_entry(chain, h, guard.value())?
            };
            out.push((header, pool_undo));
        }

        Ok(out)
    }

    /// Looks up the highest indexed canonical block at or before `timestamp_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on `redb` read failure.
    pub fn block_at_or_before_timestamp(
        &self,
        chain: Chain,
        timestamp_unix_secs: u64,
    ) -> Result<Option<u64>, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let rt = self.runtime.lock();
        let anchor_floor = rt
            .checkpoints
            .get(&cid)
            .and_then(|c| c.block_number.checked_sub(self.max_undo_depth));
        let mut best: Option<(u64, u64)> = None;
        if let Some(pending) = rt.pending_blocks.get(&cid) {
            for blk in pending {
                if blk.timestamp <= timestamp_unix_secs
                    && anchor_floor.is_none_or(|f| blk.block_number >= f)
                    && best.is_none_or(|(best_ts, best_h)| {
                        blk.timestamp > best_ts
                            || (blk.timestamp == best_ts && blk.block_number >= best_h)
                    })
                {
                    best = Some((blk.timestamp, blk.block_number));
                }
            }
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read ts_to_block", &e))?;
        let table = read_txn
            .open_table(EXEX_TS_TO_BLOCK_TABLE)
            .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
        let mut range = table
            .range((cid, 0u64)..=(cid, timestamp_unix_secs))
            .map_err(|e| wal_err("range exex_ts_to_block", &e))?;
        while let Some(entry) = range.next_back() {
            let (k, v) = entry.map_err(|e| wal_err("read exex_ts_to_block", &e))?;
            let ts = k.value().1;
            let h = v.value();
            if anchor_floor.is_none_or(|f| h >= f) {
                if best
                    .is_none_or(|(best_ts, best_h)| ts > best_ts || (ts == best_ts && h > best_h))
                {
                    best = Some((ts, h));
                }
                break;
            }
        }
        Ok(best.map(|(_, h)| h))
    }

    /// Atomically seeds the initial baseline anchor block and checkpoint for `chain` inside one
    /// [`Durability::Immediate`] transaction, returning the initial [`FinishedHeightBarrier`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on serialization or commit
    /// failure.
    pub fn commit_genesis_checkpoint(
        &self,
        chain: Chain,
        anchor_header: BlockHeaderRecord,
        rkyv_snapshot_file: &str,
        watchlist_revision: u64,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        self.commit_genesis_checkpoint_with_subsystem_state(
            chain,
            anchor_header,
            rkyv_snapshot_file,
            watchlist_revision,
            None,
        )
    }

    /// Atomically seeds the initial baseline anchor block, checkpoint, and optional
    /// [`ExExSubsystemStateSnapshot`] for `chain` inside one [`Durability::Immediate`] transaction
    /// (`D1-05`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on serialization or commit
    /// failure.
    pub fn commit_genesis_checkpoint_with_subsystem_state(
        &self,
        chain: Chain,
        anchor_header: BlockHeaderRecord,
        rkyv_snapshot_file: &str,
        watchlist_revision: u64,
        subsystem_state: Option<&ExExSubsystemStateSnapshot>,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        let write = subsystem_state.map(WalSubsystemWrite::LegacyBlob);
        self.commit_genesis_checkpoint_with_subsystem_write(
            chain,
            anchor_header,
            rkyv_snapshot_file,
            watchlist_revision,
            write.as_ref(),
        )
    }

    pub(crate) fn commit_genesis_checkpoint_with_subsystem_write(
        &self,
        chain: Chain,
        anchor_header: BlockHeaderRecord,
        rkyv_snapshot_file: &str,
        watchlist_revision: u64,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        let cid = chain.chain_id().0;
        let checkpoint = ExExCheckpoint {
            chain_id: cid,
            block_number: anchor_header.block_number,
            block_hash: anchor_header.block_hash,
            parent_hash: anchor_header.parent_hash,
            state_root: anchor_header.state_root,
            reorg_epoch: 0,
            wal_generation: 1,
            finished_height: anchor_header.block_number,
            rkyv_snapshot_file: rkyv_snapshot_file.to_owned(),
            watchlist_revision,
        };

        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        encode_wal_bundle_into(
            &mut rt.bundle_scratch,
            &mut rt.section_scratch,
            &anchor_header,
            None,
            None,
            None,
            None,
        )?;
        encode_rkyv_into(&checkpoint, "ExExCheckpoint", &mut rt.ckpt_scratch)?;

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin genesis txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;
        {
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            wal_tbl
                .insert(
                    (cid, anchor_header.block_number),
                    rt.bundle_scratch.as_slice(),
                )
                .map_err(|e| wal_err("insert genesis wal bundle", &e))?;

            let mut ts = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            ts.insert((cid, anchor_header.timestamp), anchor_header.block_number)
                .map_err(|e| wal_err("insert genesis ts_to_block", &e))?;

            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            ckpts
                .insert(cid, rt.ckpt_scratch.as_slice())
                .map_err(|e| wal_err("insert genesis checkpoint", &e))?;
        }
        if let Some(sub_write) = subsystem_write {
            apply_subsystem_write_to_txn(
                &write_txn,
                cid,
                sub_write,
                &mut rt.section_scratch,
                &mut rt.subsystem_scratch,
            )?;
        }
        write_txn
            .commit()
            .map_err(|e| wal_err("commit genesis txn", &e))?;

        rt.durable_finished_heights
            .insert(cid, checkpoint.finished_height);
        rt.unflushed_commits.insert(cid, 0);
        rt.checkpoints.insert(cid, copy_checkpoint(&checkpoint));

        let barrier = FinishedHeightBarrier {
            chain_id: cid,
            block_number: checkpoint.finished_height,
            block_hash: checkpoint.block_hash,
            wal_generation: checkpoint.wal_generation,
        };
        Ok((checkpoint, barrier))
    }

    /// Atomically commits all per-block undo records, header linkage, timestamp index, rolling
    /// `256`-block pruning, and updated [`ExExCheckpoint`] inside **ONE** `redb` write transaction
    /// configured with [`Durability::Immediate`], unconditionally minting [`FinishedHeightBarrier`]
    /// strictly **after** `commit()` succeeds (`SPEC-15 §4.3.2`).
    ///
    /// # Errors
    ///
    /// - [`ExExIndexerError::OverlayPinContinuityMismatch`] (`E9003`) if height or parent hash
    ///   does not continue the committed checkpoint.
    /// - [`ExExIndexerError::UndoJournalAuxDeltaMissing`] (`E9204`) if `aux_delta_rkyv` is empty
    ///   under [`AuxDeltaPresencePolicy::RequirePresent`].
    /// - [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on serialization or storage error.
    pub fn commit_block_atomic(
        &self,
        input: &WalBlockCommitInput<'_>,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        let (ckpt, barrier_opt) =
            self.commit_block_internal(input, CommitDurabilityOverride::ForceImmediate, None)?;
        let barrier = barrier_opt.ok_or_else(|| {
            ExExIndexerError::WalOrCheckpointCorrupt(
                "ForceImmediate commit did not emit FinishedHeightBarrier".to_owned(),
            )
        })?;
        Ok((ckpt, barrier))
    }

    /// Atomically commits one block honoring [`Self::durability_policy`]:
    /// - Under [`WalDurabilityPolicy::Immediate`]: executes `Durability::Immediate` and returns
    ///   `Some(FinishedHeightBarrier)`.
    /// - Under [`WalDurabilityPolicy::GroupCommit`]: commits intermediate blocks with
    ///   `Durability::None` and returns `None` (NEVER advancing `FinishedHeight` past fsynced
    ///   disk!), and commits every `fsync_every_blocks`-th block with `Durability::Immediate`
    ///   returning `Some(FinishedHeightBarrier)`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on continuity (`E9003`), missing aux delta (`E9204`), or WAL
    /// storage errors (`E9001`).
    pub fn commit_block_with_policy(
        &self,
        input: &WalBlockCommitInput<'_>,
    ) -> Result<(ExExCheckpoint, Option<FinishedHeightBarrier>), ExExIndexerError> {
        self.commit_block_internal(input, CommitDurabilityOverride::UsePolicy, None)
    }

    /// Atomically commits one block honoring [`Self::durability_policy`] and optionally persisting
    /// an updated [`ExExSubsystemStateSnapshot`] in the exact same `redb` transaction (`D1-05`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on continuity (`E9003`), missing aux delta (`E9204`), or WAL
    /// storage errors (`E9001`).
    pub fn commit_block_with_policy_and_subsystem_state(
        &self,
        input: &WalBlockCommitInput<'_>,
        subsystem_state: Option<&ExExSubsystemStateSnapshot>,
    ) -> Result<(ExExCheckpoint, Option<FinishedHeightBarrier>), ExExIndexerError> {
        let write = subsystem_state.map(WalSubsystemWrite::LegacyBlob);
        self.commit_block_internal(input, CommitDurabilityOverride::UsePolicy, write.as_ref())
    }

    pub(crate) fn commit_block_with_policy_and_subsystem_write(
        &self,
        input: &WalBlockCommitInput<'_>,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<(ExExCheckpoint, Option<FinishedHeightBarrier>), ExExIndexerError> {
        self.commit_block_internal(input, CommitDurabilityOverride::UsePolicy, subsystem_write)
    }

    /// Atomically commits one block forcing [`Durability::Immediate`] (`fdatasync`) and optionally
    /// persisting an updated [`ExExSubsystemStateSnapshot`] in the same `redb` transaction
    /// (used for structural AMM admissions and critical risk-signal barriers).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on continuity (`E9003`), missing aux delta (`E9204`), or WAL
    /// storage errors (`E9001`).
    pub fn commit_block_atomic_with_subsystem_state(
        &self,
        input: &WalBlockCommitInput<'_>,
        subsystem_state: Option<&ExExSubsystemStateSnapshot>,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        let write = subsystem_state.map(WalSubsystemWrite::LegacyBlob);
        self.commit_block_atomic_with_subsystem_write(input, write.as_ref())
    }

    pub(crate) fn commit_block_atomic_with_subsystem_write(
        &self,
        input: &WalBlockCommitInput<'_>,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        let (ckpt, barrier_opt) = self.commit_block_internal(
            input,
            CommitDurabilityOverride::ForceImmediate,
            subsystem_write,
        )?;
        let barrier = barrier_opt.ok_or_else(|| {
            ExExIndexerError::WalOrCheckpointCorrupt(
                "ForceImmediate commit did not emit FinishedHeightBarrier".to_owned(),
            )
        })?;
        Ok((ckpt, barrier))
    }

    /// Flushes all chains with pending `GroupCommit` writes in a single [`Durability::Immediate`]
    /// transaction (invoked on graceful shutdown / compaction).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on storage failure.
    pub fn flush_all_durable(&self) -> Result<(), ExExIndexerError> {
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        let dirty_cids: Vec<u64> = rt
            .checkpoints
            .iter()
            .filter_map(|(&cid, ckpt)| {
                let unflushed = rt.unflushed_commits.get(&cid).copied().unwrap_or(0);
                let has_pending = rt.pending_blocks.get(&cid).is_some_and(|v| !v.is_empty());
                (unflushed > 0 || has_pending || ckpt.finished_height < ckpt.block_number)
                    .then_some(cid)
            })
            .collect();
        if dirty_cids.is_empty() {
            return Ok(());
        }

        let mut updated_ckpts = Vec::with_capacity(dirty_cids.len());
        let mut flushed_prunes: Vec<(u64, u64, bool)> = Vec::new();
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin flush_all_durable txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;
        {
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            let mut sub_tbl = write_txn
                .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                .map_err(|e| wal_err("open exex_subsystem_state", &e))?;

            for &cid in &dirty_cids {
                let Some(existing) = rt.checkpoints.get(&cid) else {
                    continue;
                };
                let mut flushed = copy_checkpoint(existing);
                flushed.finished_height = flushed.block_number;
                flushed.wal_generation = flushed.wal_generation.saturating_add(1);
                let prune_rec = flush_pending_chain_into_tables(
                    rt,
                    cid,
                    &flushed,
                    self.max_undo_depth,
                    &mut wal_tbl,
                    &mut ts_tbl,
                    &mut ckpts,
                    &mut sub_tbl,
                )?;
                if let Some((prune_floor, ran_initial)) = prune_rec {
                    flushed_prunes.push((cid, prune_floor, ran_initial));
                }
                updated_ckpts.push((cid, flushed));
            }
        }
        write_txn
            .commit()
            .map_err(|e| wal_err("commit flush_all_durable txn", &e))?;

        for (cid, prune_floor, ran_initial) in flushed_prunes {
            if ran_initial {
                rt.initial_prune_done.insert(cid);
            }
            rt.last_pruned_height.insert(cid, prune_floor);
        }
        for (cid, flushed) in updated_ckpts {
            if let Some(pending) = rt.pending_blocks.remove(&cid) {
                rt.recycle_pending_blocks(pending);
            }
            rt.pending_subsystem_state.remove(&cid);
            rt.durable_finished_heights
                .insert(cid, flushed.finished_height);
            rt.unflushed_commits.insert(cid, 0);
            rt.checkpoints.insert(cid, flushed);
        }
        Ok(())
    }

    /// Forces an explicit [`Durability::Immediate`] `fdatasync` barrier for `chain`, durably
    /// persisting all buffered `GroupCommit` blocks inside ONE write transaction and advancing
    /// `ExExCheckpoint::finished_height` to the current committed tip.
    ///
    /// Returns `Ok(None)` if no checkpoint exists yet for `chain`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on storage failure.
    pub fn flush_durable(
        &self,
        chain: Chain,
    ) -> Result<Option<(ExExCheckpoint, FinishedHeightBarrier)>, ExExIndexerError> {
        self.flush_durable_with_subsystem_write(chain, None)
    }

    pub(crate) fn flush_durable_with_subsystem_write(
        &self,
        chain: Chain,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<Option<(ExExCheckpoint, FinishedHeightBarrier)>, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        let Some(existing) = rt.checkpoints.get(&cid) else {
            return Ok(None);
        };
        let mut flushed = copy_checkpoint(existing);
        let unflushed = rt.unflushed_commits.get(&cid).copied().unwrap_or(0);
        let has_pending = rt.pending_blocks.get(&cid).is_some_and(|v| !v.is_empty());
        if unflushed == 0
            && !has_pending
            && flushed.finished_height == flushed.block_number
            && subsystem_write.is_none()
        {
            let barrier = FinishedHeightBarrier {
                chain_id: cid,
                block_number: flushed.finished_height,
                block_hash: flushed.block_hash,
                wal_generation: flushed.wal_generation,
            };
            return Ok(Some((flushed, barrier)));
        }

        flushed.finished_height = flushed.block_number;
        flushed.wal_generation = flushed.wal_generation.saturating_add(1);

        let prune_rec = self.commit_flushed_checkpoint_txn(
            rt,
            cid,
            &flushed,
            "flush_durable",
            subsystem_write,
        )?;
        finalize_flushed_chain_runtime(rt, cid, &flushed, prune_rec);

        let barrier = FinishedHeightBarrier {
            chain_id: cid,
            block_number: flushed.finished_height,
            block_hash: flushed.block_hash,
            wal_generation: flushed.wal_generation,
        };
        Ok(Some((flushed, barrier)))
    }

    fn commit_flushed_checkpoint_txn(
        &self,
        rt: &mut WalRuntimeState,
        cid: u64,
        ckpt: &ExExCheckpoint,
        label: &str,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<Option<(u64, bool)>, ExExIndexerError> {
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err(&format!("begin {label} txn"), &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;
        let prune_rec = {
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            let mut sub_tbl = write_txn
                .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
            flush_pending_chain_into_tables(
                rt,
                cid,
                ckpt,
                self.max_undo_depth,
                &mut wal_tbl,
                &mut ts_tbl,
                &mut ckpts,
                &mut sub_tbl,
            )?
        };
        if let Some(sub_write) = subsystem_write {
            apply_subsystem_write_to_txn(
                &write_txn,
                cid,
                sub_write,
                &mut rt.section_scratch,
                &mut rt.subsystem_scratch,
            )?;
        }
        write_txn
            .commit()
            .map_err(|e| wal_err(&format!("commit {label} txn"), &e))?;
        Ok(prune_rec)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single atomic ACID redb commit with cached checkpoint continuity check, direct single-key pruning, keyed subsystem writes, and GroupCommit barrier safety"
    )]
    fn commit_block_internal(
        &self,
        input: &WalBlockCommitInput<'_>,
        durability_override: CommitDurabilityOverride,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<(ExExCheckpoint, Option<FinishedHeightBarrier>), ExExIndexerError> {
        let cid = input.chain.chain_id().0;
        let h = input.header.block_number;

        if self.aux_policy == AuxDeltaPresencePolicy::RequirePresent
            && input.pool_undo.aux_delta_rkyv.is_empty()
        {
            return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
                chain: input.chain,
                block_number: h,
            });
        }
        if input.pool_undo.block_delta.block_number != h
            || input.pool_undo.block_delta.block_hash != input.header.block_hash
            || input.pool_undo.block_delta.parent_hash != input.header.parent_hash
        {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "pool_undo block_delta header mismatch at block {h}"
            )));
        }

        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;

        // Check continuity against the in-memory cached checkpoint (verified at open() and kept
        // strictly synchronized with every WAL write transaction).
        let (reorg_epoch, wal_generation, prev_durable_finished) =
            if let Some(prev) = rt.checkpoints.get(&cid) {
                let expected_block = prev.block_number.checked_add(1).ok_or_else(|| {
                    ExExIndexerError::WalOrCheckpointCorrupt(
                        "block_number u64::MAX overflow".to_owned(),
                    )
                })?;
                if h != expected_block || input.header.parent_hash != prev.block_hash {
                    return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                        chain: input.chain,
                        expected_block,
                        observed_block: h,
                        expected_parent: prev.block_hash.to_b256(),
                        observed_parent: input.header.parent_hash.to_b256(),
                    });
                }
                let durable_h = rt
                    .durable_finished_heights
                    .get(&cid)
                    .copied()
                    .unwrap_or(prev.finished_height);
                (
                    prev.reorg_epoch,
                    prev.wal_generation.saturating_add(1),
                    durable_h,
                )
            } else {
                (0u64, 1u64, 0u64)
            };

        let pending_after = rt
            .unflushed_commits
            .get(&cid)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let is_durable_commit = match (durability_override, self.durability_policy) {
            (CommitDurabilityOverride::ForceImmediate, _)
            | (CommitDurabilityOverride::UsePolicy, WalDurabilityPolicy::Immediate) => true,
            (
                CommitDurabilityOverride::UsePolicy,
                WalDurabilityPolicy::GroupCommit { fsync_every_blocks },
            ) => pending_after >= fsync_every_blocks.max(1),
        };

        let next_finished_height = if is_durable_commit {
            h
        } else {
            prev_durable_finished
        };

        let next_ckpt = ExExCheckpoint {
            chain_id: cid,
            block_number: h,
            block_hash: input.header.block_hash,
            parent_hash: input.header.parent_hash,
            state_root: input.header.state_root,
            reorg_epoch,
            wal_generation,
            finished_height: next_finished_height,
            rkyv_snapshot_file: input.rkyv_snapshot_file.to_owned(),
            watchlist_revision: input.watchlist_revision,
        };

        // Omit empty optional subsystem undos so common reserve-only blocks serialize only header +
        // pool_undo into the reusable AlignedVec<16> scratch buffer!
        let disc_opt =
            (!is_discovery_undo_empty(input.discovery_undo)).then_some(input.discovery_undo);
        let bridge_opt =
            (!is_bridge_undo_trivially_empty(input.bridge_undo, &input.pool_undo.prev_header))
                .then_some(input.bridge_undo);
        let proto_opt =
            (!is_protocol_undo_trivially_empty(input.protocol_undo, &input.pool_undo.prev_header))
                .then_some(input.protocol_undo);

        encode_wal_bundle_into(
            &mut rt.bundle_scratch,
            &mut rt.section_scratch,
            &input.header,
            Some(input.pool_undo),
            disc_opt,
            bridge_opt,
            proto_opt,
        )?;

        if !is_durable_commit {
            // Bounded GroupCommit fast path: buffer in-memory with zero `redb` write amplification
            // and return `None` for FinishedHeightBarrier (on-disk DB remains strictly at the last
            // durable barrier until the next `Durability::Immediate` flush!).
            let bundle_bytes = rt.take_bundle_buf_from_scratch();
            rt.pending_blocks
                .entry(cid)
                .or_default()
                .push(PendingWalBlock {
                    block_number: h,
                    timestamp: input.header.timestamp,
                    bundle_bytes,
                });
            if let Some(WalSubsystemWrite::LegacyBlob(sub_state)) = subsystem_write {
                encode_rkyv_into(
                    *sub_state,
                    "ExExSubsystemStateSnapshot",
                    &mut rt.subsystem_scratch,
                )?;
                let sub_bytes = rt.subsystem_scratch.as_slice().to_vec();
                rt.pending_subsystem_state.insert(cid, sub_bytes);
            }
            rt.unflushed_commits.insert(cid, pending_after);
            rt.checkpoints.insert(cid, copy_checkpoint(&next_ckpt));
            return Ok((next_ckpt, None));
        }

        encode_rkyv_into(&next_ckpt, "ExExCheckpoint", &mut rt.ckpt_scratch)?;

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin commit_block txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set durability", &e))?;

        let anchor_floor = h.checked_sub(self.max_undo_depth);
        let prune_floor_opt = anchor_floor.and_then(|a| a.checked_sub(1));
        let need_initial_range_prune = !rt.initial_prune_done.contains(&cid);
        let prev_pruned = rt.last_pruned_height.get(&cid).copied();
        let mut ran_initial_prune = false;
        {
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;

            // Flush any buffered GroupCommit blocks alongside the current block in ONE atomic
            // B-tree mutation pass!
            if let Some(pending) = rt.pending_blocks.get(&cid) {
                for blk in pending {
                    if anchor_floor.is_none_or(|f| blk.block_number >= f) {
                        wal_tbl
                            .insert((cid, blk.block_number), blk.bundle_bytes.as_slice())
                            .map_err(|e| wal_err("insert buffered exex_block_wal", &e))?;
                        ts_tbl
                            .insert((cid, blk.timestamp), blk.block_number)
                            .map_err(|e| wal_err("insert buffered exex_ts_to_block", &e))?;
                    }
                }
            }

            wal_tbl
                .insert((cid, h), rt.bundle_scratch.as_slice())
                .map_err(|e| wal_err("insert exex_block_wal", &e))?;
            ts_tbl
                .insert((cid, input.header.timestamp), h)
                .map_err(|e| wal_err("insert exex_ts_to_block", &e))?;
            ckpts
                .insert(cid, rt.ckpt_scratch.as_slice())
                .map_err(|e| wal_err("insert exex_checkpoints", &e))?;
            if subsystem_write.is_none()
                && let Some(pending_sub) = rt.pending_subsystem_state.get(&cid)
            {
                let mut sub_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
                sub_tbl
                    .insert(cid, pending_sub.as_slice())
                    .map_err(|e| wal_err("insert buffered exex_subsystem_state", &e))?;
                let mut meta_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_META_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
                let _ = meta_tbl
                    .remove(cid)
                    .map_err(|e| wal_err("clear exex_subsystem_meta", &e))?;
            }

            if let Some(prune_floor) = prune_floor_opt {
                let prune_mode = if need_initial_range_prune {
                    WalPruneMode::InitialRange
                } else {
                    WalPruneMode::Incremental { prev_pruned }
                };
                prune_wal_and_ts_tables(
                    &mut wal_tbl,
                    &mut ts_tbl,
                    cid,
                    prune_floor,
                    prune_mode,
                    &mut rt.section_scratch,
                )?;
                ran_initial_prune = need_initial_range_prune;
            }
        }
        if let Some(sub_write) = subsystem_write {
            apply_subsystem_write_to_txn(
                &write_txn,
                cid,
                sub_write,
                &mut rt.section_scratch,
                &mut rt.subsystem_scratch,
            )?;
        }

        // Durability barrier: FinishedHeightBarrier is minted strictly AFTER commit() succeeds on
        // a Durability::Immediate transaction!
        write_txn
            .commit()
            .map_err(|e| wal_err("commit_block_atomic", &e))?;

        if ran_initial_prune {
            rt.initial_prune_done.insert(cid);
        }
        if let Some(prune_floor) = prune_floor_opt {
            rt.last_pruned_height.insert(cid, prune_floor);
        }
        if let Some(pending) = rt.pending_blocks.remove(&cid) {
            rt.recycle_pending_blocks(pending);
        }
        rt.pending_subsystem_state.remove(&cid);
        rt.durable_finished_heights.insert(cid, h);
        rt.unflushed_commits.insert(cid, 0);
        rt.checkpoints.insert(cid, copy_checkpoint(&next_ckpt));

        let barrier = Some(FinishedHeightBarrier {
            chain_id: cid,
            block_number: next_ckpt.finished_height,
            block_hash: next_ckpt.block_hash,
            wal_generation: next_ckpt.wal_generation,
        });
        Ok((next_ckpt, barrier))
    }

    /// Atomically commits a contiguous batch of blocks (all per-block undo bundles, timestamp
    /// index rows, final checkpoint, optional subsystem state snapshot, and rolling undo pruning)
    /// inside **ONE** `redb` [`Durability::Immediate`] write transaction, minting a single
    /// [`FinishedHeightBarrier`] strictly after `commit()` succeeds.
    ///
    /// Preserves identical per-block undo rows so partial tip reverts (`D1-03`) work identically
    /// to committing each block individually while eliminating `K - 1` redundant `fdatasync`s and
    /// B-tree transaction commits on multi-block `ChainCommitted` batches.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on empty batch, continuity mismatch (`E9003`), missing aux
    /// delta (`E9204`), or WAL storage errors (`E9001`).
    pub fn commit_blocks_batch_atomic_with_subsystem_state(
        &self,
        inputs: &[WalBlockCommitInput<'_>],
        subsystem_state: Option<&ExExSubsystemStateSnapshot>,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        let write = subsystem_state.map(WalSubsystemWrite::LegacyBlob);
        self.commit_blocks_batch_atomic_with_subsystem_write(inputs, write.as_ref())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single atomic multi-block ACID redb commit with upfront fail-closed continuity validation, keyed subsystem writes, and single-txn pruning"
    )]
    pub(crate) fn commit_blocks_batch_atomic_with_subsystem_write(
        &self,
        inputs: &[WalBlockCommitInput<'_>],
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<(ExExCheckpoint, FinishedHeightBarrier), ExExIndexerError> {
        let Some(first) = inputs.first() else {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(
                "commit_blocks_batch_atomic_with_subsystem_state called with empty batch"
                    .to_owned(),
            ));
        };
        if inputs.len() == 1 {
            let (ckpt, barrier_opt) = self.commit_block_internal(
                first,
                CommitDurabilityOverride::ForceImmediate,
                subsystem_write,
            )?;
            let barrier = barrier_opt.ok_or_else(|| {
                ExExIndexerError::WalOrCheckpointCorrupt(
                    "ForceImmediate commit did not emit FinishedHeightBarrier".to_owned(),
                )
            })?;
            return Ok((ckpt, barrier));
        }

        let chain = first.chain;
        let cid = chain.chain_id().0;

        for input in inputs {
            if input.chain != chain {
                return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "mixed chains in WAL batch commit: expected {chain}, observed {}",
                    input.chain
                )));
            }
            let h = input.header.block_number;
            if self.aux_policy == AuxDeltaPresencePolicy::RequirePresent
                && input.pool_undo.aux_delta_rkyv.is_empty()
            {
                return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
                    chain,
                    block_number: h,
                });
            }
            if input.pool_undo.block_delta.block_number != h
                || input.pool_undo.block_delta.block_hash != input.header.block_hash
                || input.pool_undo.block_delta.parent_hash != input.header.parent_hash
            {
                return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "pool_undo block_delta header mismatch at block {h}"
                )));
            }
        }

        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;

        let (reorg_epoch, base_wal_generation, mut prev_block_opt) =
            rt.checkpoints.get(&cid).map_or((0u64, 0u64, None), |prev| {
                (
                    prev.reorg_epoch,
                    prev.wal_generation,
                    Some((prev.block_number, prev.block_hash)),
                )
            });

        for input in inputs {
            let h = input.header.block_number;
            if let Some((prev_h, prev_hash)) = prev_block_opt {
                let expected_block = prev_h.checked_add(1).ok_or_else(|| {
                    ExExIndexerError::WalOrCheckpointCorrupt(
                        "block_number u64::MAX overflow".to_owned(),
                    )
                })?;
                if h != expected_block || input.header.parent_hash != prev_hash {
                    return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                        chain,
                        expected_block,
                        observed_block: h,
                        expected_parent: prev_hash.to_b256(),
                        observed_parent: input.header.parent_hash.to_b256(),
                    });
                }
            }
            prev_block_opt = Some((h, input.header.block_hash));
        }

        let Some(last) = inputs.last() else {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(
                "commit_blocks_batch_atomic_with_subsystem_state missing tip".to_owned(),
            ));
        };
        let batch_len_u64 = u64::try_from(inputs.len()).unwrap_or(u64::MAX);
        let next_ckpt = ExExCheckpoint {
            chain_id: cid,
            block_number: last.header.block_number,
            block_hash: last.header.block_hash,
            parent_hash: last.header.parent_hash,
            state_root: last.header.state_root,
            reorg_epoch,
            wal_generation: base_wal_generation.saturating_add(batch_len_u64),
            finished_height: last.header.block_number,
            rkyv_snapshot_file: last.rkyv_snapshot_file.to_owned(),
            watchlist_revision: last.watchlist_revision,
        };

        encode_rkyv_into(&next_ckpt, "ExExCheckpoint", &mut rt.ckpt_scratch)?;

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin commit_blocks_batch txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;

        let need_initial_range_prune = !rt.initial_prune_done.contains(&cid);
        let anchor_floor = last.header.block_number.checked_sub(self.max_undo_depth);
        let prune_floor_opt = anchor_floor.and_then(|f| f.checked_sub(1));
        let prev_pruned = rt.last_pruned_height.get(&cid).copied();
        let mut ran_initial_prune = false;
        {
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;

            if let Some(pending) = rt.pending_blocks.get(&cid) {
                for blk in pending {
                    if anchor_floor.is_none_or(|f| blk.block_number >= f) {
                        wal_tbl
                            .insert((cid, blk.block_number), blk.bundle_bytes.as_slice())
                            .map_err(|e| wal_err("insert buffered exex_block_wal batch", &e))?;
                        ts_tbl
                            .insert((cid, blk.timestamp), blk.block_number)
                            .map_err(|e| wal_err("insert buffered exex_ts_to_block batch", &e))?;
                    }
                }
            }

            for input in inputs {
                let disc_opt = (!is_discovery_undo_empty(input.discovery_undo))
                    .then_some(input.discovery_undo);
                let bridge_opt = (!is_bridge_undo_trivially_empty(
                    input.bridge_undo,
                    &input.pool_undo.prev_header,
                ))
                .then_some(input.bridge_undo);
                let proto_opt = (!is_protocol_undo_trivially_empty(
                    input.protocol_undo,
                    &input.pool_undo.prev_header,
                ))
                .then_some(input.protocol_undo);

                encode_wal_bundle_into(
                    &mut rt.bundle_scratch,
                    &mut rt.section_scratch,
                    &input.header,
                    Some(input.pool_undo),
                    disc_opt,
                    bridge_opt,
                    proto_opt,
                )?;
                wal_tbl
                    .insert(
                        (cid, input.header.block_number),
                        rt.bundle_scratch.as_slice(),
                    )
                    .map_err(|e| wal_err("insert exex_block_wal batch", &e))?;
                ts_tbl
                    .insert((cid, input.header.timestamp), input.header.block_number)
                    .map_err(|e| wal_err("insert exex_ts_to_block batch", &e))?;
            }

            ckpts
                .insert(cid, rt.ckpt_scratch.as_slice())
                .map_err(|e| wal_err("insert exex_checkpoints batch", &e))?;
            if subsystem_write.is_none()
                && let Some(pending_sub) = rt.pending_subsystem_state.get(&cid)
            {
                let mut sub_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
                sub_tbl
                    .insert(cid, pending_sub.as_slice())
                    .map_err(|e| wal_err("insert buffered exex_subsystem_state batch", &e))?;
                let mut meta_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_META_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
                let _ = meta_tbl
                    .remove(cid)
                    .map_err(|e| wal_err("clear exex_subsystem_meta batch", &e))?;
            }

            if let Some(prune_floor) = prune_floor_opt {
                let prune_mode = if need_initial_range_prune {
                    WalPruneMode::InitialRange
                } else {
                    WalPruneMode::Incremental { prev_pruned }
                };
                prune_wal_and_ts_tables(
                    &mut wal_tbl,
                    &mut ts_tbl,
                    cid,
                    prune_floor,
                    prune_mode,
                    &mut rt.section_scratch,
                )?;
                ran_initial_prune = need_initial_range_prune;
            }
        }
        if let Some(sub_write) = subsystem_write {
            apply_subsystem_write_to_txn(
                &write_txn,
                cid,
                sub_write,
                &mut rt.section_scratch,
                &mut rt.subsystem_scratch,
            )?;
        }

        write_txn
            .commit()
            .map_err(|e| wal_err("commit_blocks_batch_atomic", &e))?;

        if ran_initial_prune {
            rt.initial_prune_done.insert(cid);
        }
        if let Some(prune_floor) = prune_floor_opt {
            rt.last_pruned_height.insert(cid, prune_floor);
        }
        if let Some(pending) = rt.pending_blocks.remove(&cid) {
            rt.recycle_pending_blocks(pending);
        }
        rt.pending_subsystem_state.remove(&cid);
        rt.durable_finished_heights
            .insert(cid, last.header.block_number);
        rt.unflushed_commits.insert(cid, 0);
        rt.checkpoints.insert(cid, copy_checkpoint(&next_ckpt));

        let barrier = FinishedHeightBarrier {
            chain_id: cid,
            block_number: next_ckpt.finished_height,
            block_hash: next_ckpt.block_hash,
            wal_generation: next_ckpt.wal_generation,
        };
        Ok((next_ckpt, barrier))
    }

    /// Updates only the persisted `watchlist_revision` in `exex_checkpoints` inside a
    /// [`Durability::Immediate`] write transaction without altering canonical block height or
    /// `finished_height`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) if no checkpoint exists or
    /// persistence fails.
    pub fn persist_watchlist_revision(
        &self,
        chain: Chain,
        watchlist_revision: u64,
    ) -> Result<ExExCheckpoint, ExExIndexerError> {
        self.persist_watchlist_revision_with_subsystem_write(chain, watchlist_revision, None)
    }

    pub(crate) fn persist_watchlist_revision_with_subsystem_write(
        &self,
        chain: Chain,
        watchlist_revision: u64,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<ExExCheckpoint, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        let mut ckpt = rt
            .checkpoints
            .get(&cid)
            .map(copy_checkpoint)
            .ok_or_else(|| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "missing checkpoint for {chain} during watchlist revision update"
                ))
            })?;
        ckpt.watchlist_revision = watchlist_revision;
        ckpt.wal_generation = ckpt.wal_generation.saturating_add(1);
        let prune_rec = self.commit_flushed_checkpoint_txn(
            rt,
            cid,
            &ckpt,
            "watchlist_revision",
            subsystem_write,
        )?;
        finalize_flushed_chain_runtime(rt, cid, &ckpt, prune_rec);
        Ok(ckpt)
    }

    /// Updates only the persisted `rkyv_snapshot_file` in `exex_checkpoints` inside a
    /// [`Durability::Immediate`] write transaction without altering canonical block height or
    /// `finished_height`.
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) if no checkpoint exists or
    /// persistence fails.
    pub fn persist_snapshot_file(
        &self,
        chain: Chain,
        rkyv_snapshot_file: &str,
    ) -> Result<ExExCheckpoint, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        let mut ckpt = rt
            .checkpoints
            .get(&cid)
            .map(copy_checkpoint)
            .ok_or_else(|| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "missing checkpoint for {chain} during snapshot file update"
                ))
            })?;
        rkyv_snapshot_file.clone_into(&mut ckpt.rkyv_snapshot_file);
        let prune_rec =
            self.commit_flushed_checkpoint_txn(rt, cid, &ckpt, "persist_snapshot_file", None)?;
        finalize_flushed_chain_runtime(rt, cid, &ckpt, prune_rec);
        Ok(ckpt)
    }

    /// Read-only phase of crash-atomic reorg unwind (`D1-04`): validates depth, surviving ancestor
    /// hash, and complete undo records for `(target_block_number + 1)..=tip` WITHOUT modifying
    /// `redb`.
    ///
    /// Callers compute the unwound ancestor state and stage + `fsync` its new `.rkyv` snapshot
    /// files FIRST, then call [`Self::revert_blocks_atomic_with_subsystem_state`] pointing at the
    /// already-durable ancestor `.rkyv` path!
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on depth overflow (`E9002`), anchor hash mismatch (`E9003`),
    /// missing undo records (`E9204`), or WAL corruption (`E9001`).
    pub fn prepare_revert_blocks(
        &self,
        chain: Chain,
        target_block_number: u64,
        expected_target_hash: B256,
    ) -> Result<WalRevertPlan, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let rt = self.runtime.lock();
        let prev_ckpt = rt
            .checkpoints
            .get(&cid)
            .map(copy_checkpoint)
            .ok_or_else(|| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "missing checkpoint for {chain} during prepare_revert"
                ))
            })?;

        if target_block_number > prev_ckpt.block_number {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain,
                expected_block: prev_ckpt.block_number,
                observed_block: target_block_number,
                expected_parent: prev_ckpt.block_hash.to_b256(),
                observed_parent: expected_target_hash,
            });
        }

        let reorg_depth = prev_ckpt.block_number.saturating_sub(target_block_number);
        if reorg_depth > self.max_undo_depth {
            return Err(ExExIndexerError::ReorgDepthExceeded {
                requested_depth: reorg_depth,
                max_depth: self.max_undo_depth,
            });
        }

        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin prepare_revert_blocks txn", &e))?;
        let wal_tbl = read_txn
            .open_table(EXEX_BLOCK_WAL_TABLE)
            .map_err(|e| wal_err("open exex_block_wal", &e))?;

        let restored_header: BlockHeaderRecord =
            if let Some(pending) = rt.find_pending_block(cid, target_block_number) {
                let sections = parse_wal_bundle_sections(pending.bundle_bytes.as_slice())?;
                decode_rkyv(sections.header, "BlockHeaderRecord")?
            } else {
                let Some(guard) = wal_tbl
                    .get((cid, target_block_number))
                    .map_err(|e| wal_err("get ancestor wal bundle", &e))?
                else {
                    return Err(ExExIndexerError::ReorgDepthExceeded {
                        requested_depth: reorg_depth,
                        max_depth: self.max_undo_depth,
                    });
                };
                let sections = parse_wal_bundle_sections(guard.value())?;
                decode_rkyv(sections.header, "BlockHeaderRecord")?
            };
        if restored_header.block_hash.to_b256() != expected_target_hash {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain,
                expected_block: target_block_number,
                observed_block: target_block_number,
                expected_parent: restored_header.block_hash.to_b256(),
                observed_parent: expected_target_hash,
            });
        }

        let capacity = usize::try_from(reorg_depth).unwrap_or(0);
        let mut entries_desc = Vec::with_capacity(capacity);
        let mut cursor = prev_ckpt.block_number;
        while cursor > target_block_number {
            let entry = if let Some(pending) = rt.find_pending_block(cid, cursor) {
                decode_revert_entry(
                    chain,
                    cursor,
                    self.aux_policy,
                    pending.bundle_bytes.as_slice(),
                )?
            } else {
                let Some(guard) = wal_tbl
                    .get((cid, cursor))
                    .map_err(|e| wal_err("get reverted wal bundle", &e))?
                else {
                    return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
                        chain,
                        block_number: cursor,
                    });
                };
                decode_revert_entry(chain, cursor, self.aux_policy, guard.value())?
            };
            entries_desc.push(entry);
            cursor = cursor.saturating_sub(1);
        }

        Ok(WalRevertPlan {
            prev_checkpoint: prev_ckpt,
            entries_desc,
            restored_header,
        })
    }

    /// Atomically unwinds canonical blocks `(target_block_number + 1)..=tip` inside **ONE**
    /// `redb` write transaction (`Durability::Immediate`).
    ///
    /// Guarantees:
    /// 1. Fails closed with [`ExExIndexerError::ReorgDepthExceeded`] (`E9002`) when
    ///    `tip - target_block_number > max_undo_depth` or the surviving ancestor header is gone.
    /// 2. Fails closed with [`ExExIndexerError::OverlayPinContinuityMismatch`] (`E9003`) if the
    ///    surviving ancestor header hash disagrees with `expected_target_hash`.
    /// 3. Fails closed with [`ExExIndexerError::UndoJournalAuxDeltaMissing`] (`E9204`) if ANY
    ///    reverted block is missing its pool/aux undo payload.
    /// 4. **NEVER** advances `ExExCheckpoint::finished_height` (monotonically clamped to
    ///    `prev.finished_height.min(target_block_number)`) and mints **NO**
    ///    [`FinishedHeightBarrier`].
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on depth overflow (`E9002`), anchor hash mismatch (`E9003`),
    /// missing undo records (`E9204`), or WAL corruption (`E9001`).
    pub fn revert_blocks_atomic(
        &self,
        chain: Chain,
        target_block_number: u64,
        expected_target_hash: B256,
        rkyv_snapshot_file: &str,
    ) -> Result<WalRevertBundle, ExExIndexerError> {
        self.revert_blocks_atomic_with_subsystem_state(
            chain,
            target_block_number,
            expected_target_hash,
            rkyv_snapshot_file,
            None,
        )
    }

    /// Atomically unwinds canonical blocks `(target_block_number + 1)..=tip`, updates the ancestor
    /// checkpoint pointing at the already-fsynced `rkyv_snapshot_file`, deletes reverted undo rows,
    /// and optionally writes the unwound [`ExExSubsystemStateSnapshot`] in ONE
    /// [`Durability::Immediate`] `redb` transaction (`D1-04`, `D1-05`).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError`] on depth overflow (`E9002`), anchor hash mismatch (`E9003`),
    /// missing undo records (`E9204`), or WAL corruption (`E9001`).
    #[expect(
        clippy::too_many_lines,
        reason = "single atomic ACID 4-table redb revert transaction reading, validating, pruning WAL bundles, and persisting unwound subsystem state"
    )]
    pub fn revert_blocks_atomic_with_subsystem_state(
        &self,
        chain: Chain,
        target_block_number: u64,
        expected_target_hash: B256,
        rkyv_snapshot_file: &str,
        subsystem_state: Option<&ExExSubsystemStateSnapshot>,
    ) -> Result<WalRevertBundle, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        if let Some(sub_state) = subsystem_state {
            encode_rkyv_into(
                sub_state,
                "ExExSubsystemStateSnapshot",
                &mut rt.subsystem_scratch,
            )?;
        }
        let prev_ckpt = rt
            .checkpoints
            .get(&cid)
            .map(copy_checkpoint)
            .ok_or_else(|| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "missing checkpoint for {chain} during revert"
                ))
            })?;

        if target_block_number > prev_ckpt.block_number {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain,
                expected_block: prev_ckpt.block_number,
                observed_block: target_block_number,
                expected_parent: prev_ckpt.block_hash.to_b256(),
                observed_parent: expected_target_hash,
            });
        }

        let reorg_depth = prev_ckpt.block_number.saturating_sub(target_block_number);
        if reorg_depth > self.max_undo_depth {
            return Err(ExExIndexerError::ReorgDepthExceeded {
                requested_depth: reorg_depth,
                max_depth: self.max_undo_depth,
            });
        }

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin revert_blocks txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;

        let bundle = {
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;

            // Validate surviving ancestor block exists and matches expected_target_hash.
            let restored_header: BlockHeaderRecord =
                if let Some(pending) = rt.find_pending_block(cid, target_block_number) {
                    let sections = parse_wal_bundle_sections(pending.bundle_bytes.as_slice())?;
                    decode_rkyv(sections.header, "BlockHeaderRecord")?
                } else {
                    let Some(guard) = wal_tbl
                        .get((cid, target_block_number))
                        .map_err(|e| wal_err("get ancestor wal bundle", &e))?
                    else {
                        return Err(ExExIndexerError::ReorgDepthExceeded {
                            requested_depth: reorg_depth,
                            max_depth: self.max_undo_depth,
                        });
                    };
                    let sections = parse_wal_bundle_sections(guard.value())?;
                    decode_rkyv(sections.header, "BlockHeaderRecord")?
                };
            if restored_header.block_hash.to_b256() != expected_target_hash {
                return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                    chain,
                    expected_block: target_block_number,
                    observed_block: target_block_number,
                    expected_parent: restored_header.block_hash.to_b256(),
                    observed_parent: expected_target_hash,
                });
            }

            let capacity = usize::try_from(reorg_depth).unwrap_or(0);
            let mut entries_desc = Vec::with_capacity(capacity);
            let mut heights_to_remove = Vec::with_capacity(capacity);
            let mut reverted_timestamps = Vec::with_capacity(capacity);

            let mut cursor = prev_ckpt.block_number;
            while cursor > target_block_number {
                let entry = if let Some(pending) = rt.find_pending_block(cid, cursor) {
                    decode_revert_entry(
                        chain,
                        cursor,
                        self.aux_policy,
                        pending.bundle_bytes.as_slice(),
                    )?
                } else {
                    let Some(guard) = wal_tbl
                        .get((cid, cursor))
                        .map_err(|e| wal_err("get reverted wal bundle", &e))?
                    else {
                        return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
                            chain,
                            block_number: cursor,
                        });
                    };
                    let decoded =
                        decode_revert_entry(chain, cursor, self.aux_policy, guard.value())?;
                    heights_to_remove.push(cursor);
                    decoded
                };

                reverted_timestamps.push(entry.header.timestamp);
                entries_desc.push(entry);
                cursor = cursor.saturating_sub(1);
            }

            // Persist any surviving buffered GroupCommit blocks `<= target_block_number` into
            // `redb` so the surviving ancestor chain is 100% durable on disk.
            let surviving_anchor_floor = target_block_number.checked_sub(self.max_undo_depth);
            if let Some(pending) = rt.pending_blocks.get(&cid) {
                for blk in pending {
                    if blk.block_number <= target_block_number
                        && surviving_anchor_floor.is_none_or(|f| blk.block_number >= f)
                    {
                        wal_tbl
                            .insert((cid, blk.block_number), blk.bundle_bytes.as_slice())
                            .map_err(|e| wal_err("persist surviving buffered wal bundle", &e))?;
                        ts_tbl
                            .insert((cid, blk.timestamp), blk.block_number)
                            .map_err(|e| wal_err("persist surviving buffered ts_to_block", &e))?;
                    }
                }
            }

            // Delete reverted rows atomically now that all validations succeeded.
            for h in heights_to_remove {
                let _ = wal_tbl
                    .remove((cid, h))
                    .map_err(|e| wal_err("remove exex_block_wal", &e))?;
            }
            for ts in reverted_timestamps {
                let should_remove = ts_tbl
                    .get((cid, ts))
                    .map_err(|e| wal_err("get reverted ts_to_block", &e))?
                    .is_some_and(|blk_guard| blk_guard.value() > target_block_number);
                if should_remove {
                    let _ = ts_tbl
                        .remove((cid, ts))
                        .map_err(|e| wal_err("remove exex_ts_to_block", &e))?;
                }
            }
            ts_tbl
                .insert(
                    (cid, restored_header.timestamp),
                    restored_header.block_number,
                )
                .map_err(|e| wal_err("restore ancestor ts_to_block", &e))?;

            let next_ckpt = ExExCheckpoint {
                chain_id: cid,
                block_number: restored_header.block_number,
                block_hash: restored_header.block_hash,
                parent_hash: restored_header.parent_hash,
                state_root: restored_header.state_root,
                reorg_epoch: prev_ckpt.reorg_epoch.saturating_add(1),
                wal_generation: prev_ckpt.wal_generation.saturating_add(1),
                // CRITICAL SAFETY INVARIANT: revert NEVER advances finished_height!
                finished_height: prev_ckpt.finished_height.min(restored_header.block_number),
                rkyv_snapshot_file: rkyv_snapshot_file.to_owned(),
                watchlist_revision: prev_ckpt.watchlist_revision,
            };
            encode_rkyv_into(&next_ckpt, "ExExCheckpoint", &mut rt.ckpt_scratch)?;
            ckpts
                .insert(cid, rt.ckpt_scratch.as_slice())
                .map_err(|e| wal_err("update reverted exex_checkpoints", &e))?;
            if subsystem_state.is_some() {
                let mut sub_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
                sub_tbl
                    .insert(cid, rt.subsystem_scratch.as_slice())
                    .map_err(|e| wal_err("update reverted exex_subsystem_state", &e))?;
                let mut meta_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_META_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
                let _ = meta_tbl
                    .remove(cid)
                    .map_err(|e| wal_err("clear exex_subsystem_meta revert", &e))?;
            }

            WalRevertBundle {
                entries_desc,
                restored_header,
                checkpoint: next_ckpt,
            }
        };

        write_txn
            .commit()
            .map_err(|e| wal_err("commit revert_blocks_atomic", &e))?;

        if let Some(pending) = rt.pending_blocks.remove(&cid) {
            rt.recycle_pending_blocks(pending);
        }
        rt.pending_subsystem_state.remove(&cid);
        rt.durable_finished_heights
            .insert(cid, bundle.checkpoint.finished_height);
        rt.unflushed_commits.insert(cid, 0);
        rt.checkpoints
            .insert(cid, copy_checkpoint(&bundle.checkpoint));
        Ok(bundle)
    }

    /// Commits Phase 4 of a crash-atomic revert directly from an already-validated
    /// [`WalRevertPlan`] without re-reading or re-decoding every reverted WAL bundle, while
    /// applying an O(delta) keyed subsystem patch in the same `Durability::Immediate` transaction.
    #[expect(
        clippy::too_many_lines,
        reason = "single atomic Durability::Immediate revert commit reusing validated WalRevertPlan and keyed subsystem delta"
    )]
    pub(crate) fn commit_prepared_revert_with_subsystem_write(
        &self,
        chain: Chain,
        plan: &WalRevertPlan,
        expected_target_hash: B256,
        rkyv_snapshot_file: &str,
        subsystem_write: Option<&WalSubsystemWrite<'_>>,
    ) -> Result<ExExCheckpoint, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let target_block_number = plan.restored_header.block_number;
        if plan.restored_header.block_hash.to_b256() != expected_target_hash {
            return Err(ExExIndexerError::OverlayPinContinuityMismatch {
                chain,
                expected_block: target_block_number,
                observed_block: target_block_number,
                expected_parent: plan.restored_header.block_hash.to_b256(),
                observed_parent: expected_target_hash,
            });
        }

        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        let prev_ckpt = rt
            .checkpoints
            .get(&cid)
            .map(copy_checkpoint)
            .ok_or_else(|| {
                ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "missing checkpoint for {chain} during prepared revert"
                ))
            })?;
        if prev_ckpt != plan.prev_checkpoint {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "checkpoint diverged between prepare_revert_blocks and commit for {chain}"
            )));
        }

        let next_ckpt = ExExCheckpoint {
            chain_id: cid,
            block_number: plan.restored_header.block_number,
            block_hash: plan.restored_header.block_hash,
            parent_hash: plan.restored_header.parent_hash,
            state_root: plan.restored_header.state_root,
            reorg_epoch: prev_ckpt.reorg_epoch.saturating_add(1),
            wal_generation: prev_ckpt.wal_generation.saturating_add(1),
            finished_height: prev_ckpt
                .finished_height
                .min(plan.restored_header.block_number),
            rkyv_snapshot_file: rkyv_snapshot_file.to_owned(),
            watchlist_revision: prev_ckpt.watchlist_revision,
        };
        encode_rkyv_into(&next_ckpt, "ExExCheckpoint", &mut rt.ckpt_scratch)?;

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin prepared revert txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;

        {
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;

            let surviving_anchor_floor = target_block_number.checked_sub(self.max_undo_depth);
            if let Some(pending) = rt.pending_blocks.get(&cid) {
                for blk in pending {
                    if blk.block_number <= target_block_number
                        && surviving_anchor_floor.is_none_or(|f| blk.block_number >= f)
                    {
                        wal_tbl
                            .insert((cid, blk.block_number), blk.bundle_bytes.as_slice())
                            .map_err(|e| wal_err("persist surviving buffered wal bundle", &e))?;
                        ts_tbl
                            .insert((cid, blk.timestamp), blk.block_number)
                            .map_err(|e| wal_err("persist surviving buffered ts_to_block", &e))?;
                    }
                }
            }

            for entry in &plan.entries_desc {
                if rt.find_pending_block(cid, entry.block_number).is_none() {
                    let _ = wal_tbl
                        .remove((cid, entry.block_number))
                        .map_err(|e| wal_err("remove reverted exex_block_wal", &e))?;
                }
            }
            for entry in &plan.entries_desc {
                let ts = entry.header.timestamp;
                let should_remove = ts_tbl
                    .get((cid, ts))
                    .map_err(|e| wal_err("get reverted ts_to_block", &e))?
                    .is_some_and(|blk_guard| blk_guard.value() > target_block_number);
                if should_remove {
                    let _ = ts_tbl
                        .remove((cid, ts))
                        .map_err(|e| wal_err("remove reverted ts_to_block", &e))?;
                }
            }
            ts_tbl
                .insert(
                    (cid, plan.restored_header.timestamp),
                    plan.restored_header.block_number,
                )
                .map_err(|e| wal_err("restore ancestor ts_to_block", &e))?;
            ckpts
                .insert(cid, rt.ckpt_scratch.as_slice())
                .map_err(|e| wal_err("update reverted exex_checkpoints", &e))?;
        }
        if let Some(sub_write) = subsystem_write {
            apply_subsystem_write_to_txn(
                &write_txn,
                cid,
                sub_write,
                &mut rt.section_scratch,
                &mut rt.subsystem_scratch,
            )?;
        }

        write_txn
            .commit()
            .map_err(|e| wal_err("commit prepared revert txn", &e))?;

        if let Some(pending) = rt.pending_blocks.remove(&cid) {
            rt.recycle_pending_blocks(pending);
        }
        rt.pending_subsystem_state.remove(&cid);
        rt.durable_finished_heights
            .insert(cid, next_ckpt.finished_height);
        rt.unflushed_commits.insert(cid, 0);
        rt.checkpoints.insert(cid, copy_checkpoint(&next_ckpt));
        Ok(next_ckpt)
    }
}

impl Drop for ExExUndoWal {
    fn drop(&mut self) {
        let _ = self.flush_all_durable();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitDurabilityOverride {
    UsePolicy,
    ForceImmediate,
}

struct WalBundleSections<'a> {
    header: &'a [u8],
    pool_undo: Option<&'a [u8]>,
    discovery_undo: Option<&'a [u8]>,
    bridge_undo: Option<&'a [u8]>,
    protocol_undo: Option<&'a [u8]>,
}

#[inline]
fn pad_to_16(buf: &mut AlignedVec<16>) {
    let rem = buf.len() & 15;
    if rem != 0 {
        let pad = 16usize.saturating_sub(rem);
        buf.resize(buf.len().saturating_add(pad), 0u8);
    }
}

#[inline]
const fn align_up_16(n: usize) -> Option<usize> {
    match n.checked_add(15) {
        Some(v) => Some(v & !15usize),
        None => None,
    }
}

fn encode_rkyv_into<T>(
    value: &T,
    label: &str,
    dst: &mut AlignedVec<16>,
) -> Result<(), ExExIndexerError>
where
    T: for<'a> RkyvSerialize<
        rkyv::api::high::HighSerializer<
            AlignedVec<16>,
            rkyv::ser::allocator::ArenaHandle<'a>,
            RkyvError,
        >,
    >,
{
    let mut buf = core::mem::take(dst);
    buf.clear();
    let written =
        rkyv::api::high::to_bytes_in::<AlignedVec<16>, RkyvError>(value, buf).map_err(|err| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("serialize {label}: {err}"))
        })?;
    *dst = written;
    Ok(())
}

fn encode_wal_bundle_into(
    bundle: &mut AlignedVec<16>,
    section_scratch: &mut AlignedVec<16>,
    header: &BlockHeaderRecord,
    pool_undo: Option<&PoolBlockUndoRecord>,
    discovery_undo: Option<&DiscoveryBlockUndo>,
    bridge_undo: Option<&BridgeBlockUndo>,
    protocol_undo: Option<&ProtocolBlockUndo>,
) -> Result<(), ExExIndexerError> {
    bundle.clear();
    bundle.resize(WAL_BUNDLE_HEADER_LEN, 0u8);

    // Section 0: BlockHeaderRecord (mandatory)
    encode_rkyv_into(header, "BlockHeaderRecord", section_scratch)?;
    let len_header = u32::try_from(section_scratch.len()).map_err(|_| {
        ExExIndexerError::WalOrCheckpointCorrupt("BlockHeaderRecord exceeds u32::MAX".to_owned())
    })?;
    bundle.extend_from_slice(section_scratch.as_slice());
    pad_to_16(bundle);

    // Section 1: PoolBlockUndoRecord (present on committed blocks, omitted on genesis anchor)
    let len_pool = if let Some(p) = pool_undo {
        encode_rkyv_into(p, "PoolBlockUndoRecord", section_scratch)?;
        let len = u32::try_from(section_scratch.len()).map_err(|_| {
            ExExIndexerError::WalOrCheckpointCorrupt(
                "PoolBlockUndoRecord exceeds u32::MAX".to_owned(),
            )
        })?;
        bundle.extend_from_slice(section_scratch.as_slice());
        pad_to_16(bundle);
        len
    } else {
        0u32
    };

    // Section 2: DiscoveryBlockUndo (omitted when empty)
    let len_disc = if let Some(d) = discovery_undo {
        encode_rkyv_into(d, "DiscoveryBlockUndo", section_scratch)?;
        let len = u32::try_from(section_scratch.len()).map_err(|_| {
            ExExIndexerError::WalOrCheckpointCorrupt(
                "DiscoveryBlockUndo exceeds u32::MAX".to_owned(),
            )
        })?;
        bundle.extend_from_slice(section_scratch.as_slice());
        pad_to_16(bundle);
        len
    } else {
        0u32
    };

    // Section 3: BridgeBlockUndo (omitted when empty & prev header matches pool_undo)
    let len_bridge = if let Some(b) = bridge_undo {
        encode_rkyv_into(b, "BridgeBlockUndo", section_scratch)?;
        let len = u32::try_from(section_scratch.len()).map_err(|_| {
            ExExIndexerError::WalOrCheckpointCorrupt("BridgeBlockUndo exceeds u32::MAX".to_owned())
        })?;
        bundle.extend_from_slice(section_scratch.as_slice());
        pad_to_16(bundle);
        len
    } else {
        0u32
    };

    // Section 4: ProtocolBlockUndo (omitted when empty & prev header matches pool_undo)
    let len_proto = if let Some(p) = protocol_undo {
        encode_rkyv_into(p, "ProtocolBlockUndo", section_scratch)?;
        let len = u32::try_from(section_scratch.len()).map_err(|_| {
            ExExIndexerError::WalOrCheckpointCorrupt(
                "ProtocolBlockUndo exceeds u32::MAX".to_owned(),
            )
        })?;
        bundle.extend_from_slice(section_scratch.as_slice());
        pad_to_16(bundle);
        len
    } else {
        0u32
    };

    // Patch 32-byte header
    let hdr_slice = bundle.as_mut_slice();
    if let Some(s) = hdr_slice.get_mut(0..4) {
        s.copy_from_slice(&WAL_BUNDLE_MAGIC);
    }
    if let Some(s) = hdr_slice.get_mut(4..8) {
        s.copy_from_slice(&len_header.to_le_bytes());
    }
    if let Some(s) = hdr_slice.get_mut(8..12) {
        s.copy_from_slice(&len_pool.to_le_bytes());
    }
    if let Some(s) = hdr_slice.get_mut(12..16) {
        s.copy_from_slice(&len_disc.to_le_bytes());
    }
    if let Some(s) = hdr_slice.get_mut(16..20) {
        s.copy_from_slice(&len_bridge.to_le_bytes());
    }
    if let Some(s) = hdr_slice.get_mut(20..24) {
        s.copy_from_slice(&len_proto.to_le_bytes());
    }
    Ok(())
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<usize, ExExIndexerError> {
    let end = offset.checked_add(4).ok_or_else(|| {
        ExExIndexerError::WalOrCheckpointCorrupt("WAL bundle header offset overflow".to_owned())
    })?;
    let slice = bytes.get(offset..end).ok_or_else(|| {
        ExExIndexerError::WalOrCheckpointCorrupt("truncated WAL bundle header".to_owned())
    })?;
    let arr = <[u8; 4]>::try_from(slice).map_err(|_| {
        ExExIndexerError::WalOrCheckpointCorrupt("invalid WAL bundle length field".to_owned())
    })?;
    usize::try_from(u32::from_le_bytes(arr)).map_err(|_| {
        ExExIndexerError::WalOrCheckpointCorrupt("WAL section length exceeds usize".to_owned())
    })
}

fn take_aligned_section<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<Option<&'a [u8]>, ExExIndexerError> {
    if len == 0 {
        return Ok(None);
    }
    let end = cursor.checked_add(len).ok_or_else(|| {
        ExExIndexerError::WalOrCheckpointCorrupt("WAL bundle section end overflow".to_owned())
    })?;
    let slice = bytes.get(*cursor..end).ok_or_else(|| {
        ExExIndexerError::WalOrCheckpointCorrupt("truncated WAL bundle section".to_owned())
    })?;
    *cursor = align_up_16(end).ok_or_else(|| {
        ExExIndexerError::WalOrCheckpointCorrupt("WAL bundle alignment overflow".to_owned())
    })?;
    Ok(Some(slice))
}

fn parse_wal_bundle_sections(bytes: &[u8]) -> Result<WalBundleSections<'_>, ExExIndexerError> {
    if bytes.len() < WAL_BUNDLE_HEADER_LEN {
        return Err(ExExIndexerError::WalOrCheckpointCorrupt(
            "WAL bundle shorter than 32-byte header".to_owned(),
        ));
    }
    let magic = bytes.get(0..4).ok_or_else(|| {
        ExExIndexerError::WalOrCheckpointCorrupt("missing WAL bundle magic".to_owned())
    })?;
    if magic != WAL_BUNDLE_MAGIC {
        return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
            "invalid WAL bundle magic {magic:?}"
        )));
    }
    let len_header = read_u32_le(bytes, 4)?;
    let len_pool = read_u32_le(bytes, 8)?;
    let len_disc = read_u32_le(bytes, 12)?;
    let len_bridge = read_u32_le(bytes, 16)?;
    let len_proto = read_u32_le(bytes, 20)?;

    let mut cursor = WAL_BUNDLE_HEADER_LEN;
    let header = take_aligned_section(bytes, &mut cursor, len_header)?.ok_or_else(|| {
        ExExIndexerError::WalOrCheckpointCorrupt("WAL bundle missing header section".to_owned())
    })?;
    let pool_undo = take_aligned_section(bytes, &mut cursor, len_pool)?;
    let discovery_undo = take_aligned_section(bytes, &mut cursor, len_disc)?;
    let bridge_undo = take_aligned_section(bytes, &mut cursor, len_bridge)?;
    let protocol_undo = take_aligned_section(bytes, &mut cursor, len_proto)?;

    Ok(WalBundleSections {
        header,
        pool_undo,
        discovery_undo,
        bridge_undo,
        protocol_undo,
    })
}

const fn is_discovery_undo_empty(u: &DiscoveryBlockUndo) -> bool {
    u.inserted_entity_keys.is_empty()
        && u.overwritten_entities.is_empty()
        && u.inserted_factories.is_empty()
        && u.inserted_rejections.is_empty()
        && u.overwritten_proxy_bindings.is_empty()
}

fn is_bridge_undo_trivially_empty(u: &BridgeBlockUndo, prev_header: &PoolSnapshotHeader) -> bool {
    u.corridor_diffs.is_empty()
        && u.message_diffs.is_empty()
        && (u.prev_block_number, u.prev_block_hash)
            == (prev_header.block_number, prev_header.block_hash)
}

fn is_protocol_undo_trivially_empty(
    u: &ProtocolBlockUndo,
    prev_header: &PoolSnapshotHeader,
) -> bool {
    u.lending_diffs.is_empty()
        && u.vault_diffs.is_empty()
        && u.gauge_diffs.is_empty()
        && u.oracle_diffs.is_empty()
        && u.timelock_diffs.is_empty()
        && (u.prev_block_number, u.prev_block_hash)
            == (prev_header.block_number, prev_header.block_hash)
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

fn decode_forward_entry(
    chain: Chain,
    expected_height: u64,
    bytes: &[u8],
) -> Result<(BlockHeaderRecord, PoolBlockUndoRecord), ExExIndexerError> {
    let sections = parse_wal_bundle_sections(bytes)?;
    let header: BlockHeaderRecord = decode_rkyv(sections.header, "BlockHeaderRecord")?;
    if header.block_number != expected_height {
        return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
            "stored BlockHeaderRecord height {} != key {expected_height}",
            header.block_number
        )));
    }
    let Some(pool_slice) = sections.pool_undo else {
        return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
            "missing PoolBlockUndoRecord for chain {} block {expected_height} during warm-restart replay",
            chain.chain_id().0
        )));
    };
    let pool_undo: PoolBlockUndoRecord = decode_rkyv(pool_slice, "PoolBlockUndoRecord")?;
    if pool_undo.pre_block_snapshot_rkyv.is_none() && pool_undo.aux_delta_rkyv.is_empty() {
        return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
            chain,
            block_number: expected_height,
        });
    }
    Ok((header, pool_undo))
}

fn decode_revert_entry(
    chain: Chain,
    cursor: u64,
    aux_policy: AuxDeltaPresencePolicy,
    bytes: &[u8],
) -> Result<WalBlockRevertEntry, ExExIndexerError> {
    let sections = parse_wal_bundle_sections(bytes)?;
    let header: BlockHeaderRecord = decode_rkyv(sections.header, "BlockHeaderRecord")?;
    let Some(pool_slice) = sections.pool_undo else {
        return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
            chain,
            block_number: cursor,
        });
    };
    let pool_undo: PoolBlockUndoRecord = decode_rkyv(pool_slice, "PoolBlockUndoRecord")?;
    if aux_policy == AuxDeltaPresencePolicy::RequirePresent && pool_undo.aux_delta_rkyv.is_empty() {
        return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
            chain,
            block_number: cursor,
        });
    }
    let discovery_undo = match sections.discovery_undo {
        Some(slice) => decode_rkyv(slice, "DiscoveryBlockUndo")?,
        None => DiscoveryBlockUndo {
            block_number: cursor,
            ..DiscoveryBlockUndo::default()
        },
    };
    let bridge_undo = match sections.bridge_undo {
        Some(slice) => decode_rkyv(slice, "BridgeBlockUndo")?,
        None => BridgeBlockUndo {
            block_number: cursor,
            prev_block_number: pool_undo.prev_header.block_number,
            prev_block_hash: pool_undo.prev_header.block_hash,
            corridor_diffs: Vec::new(),
            message_diffs: Vec::new(),
        },
    };
    let protocol_undo = match sections.protocol_undo {
        Some(slice) => decode_rkyv(slice, "ProtocolBlockUndo")?,
        None => ProtocolBlockUndo {
            block_number: cursor,
            prev_block_number: pool_undo.prev_header.block_number,
            prev_block_hash: pool_undo.prev_header.block_hash,
            ..ProtocolBlockUndo::default()
        },
    };
    Ok(WalBlockRevertEntry {
        block_number: cursor,
        header,
        pool_undo,
        discovery_undo,
        bridge_undo,
        protocol_undo,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalPruneMode {
    InitialRange,
    Incremental { prev_pruned: Option<u64> },
}

#[expect(
    clippy::too_many_arguments,
    reason = "flushes one chain's pending GroupCommit buffer, checkpoint, subsystem state, and rolling prune into an active redb write transaction"
)]
fn flush_pending_chain_into_tables(
    rt: &mut WalRuntimeState,
    cid: u64,
    ckpt: &ExExCheckpoint,
    max_undo_depth: u64,
    wal_tbl: &mut redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_tbl: &mut redb::Table<'_, (u64, u64), u64>,
    ckpts: &mut redb::Table<'_, u64, &'static [u8]>,
    sub_tbl: &mut redb::Table<'_, u64, &'static [u8]>,
) -> Result<Option<(u64, bool)>, ExExIndexerError> {
    let anchor_floor = ckpt.block_number.checked_sub(max_undo_depth);
    if let Some(pending) = rt.pending_blocks.get(&cid) {
        for blk in pending {
            if anchor_floor.is_none_or(|f| blk.block_number >= f) {
                wal_tbl
                    .insert((cid, blk.block_number), blk.bundle_bytes.as_slice())
                    .map_err(|e| wal_err("flush exex_block_wal", &e))?;
                ts_tbl
                    .insert((cid, blk.timestamp), blk.block_number)
                    .map_err(|e| wal_err("flush exex_ts_to_block", &e))?;
            }
        }
    }
    if let Some(sub_bytes) = rt.pending_subsystem_state.get(&cid) {
        sub_tbl
            .insert(cid, sub_bytes.as_slice())
            .map_err(|e| wal_err("flush exex_subsystem_state", &e))?;
    }
    encode_rkyv_into(ckpt, "ExExCheckpoint", &mut rt.ckpt_scratch)?;
    ckpts
        .insert(cid, rt.ckpt_scratch.as_slice())
        .map_err(|e| wal_err("update exex_checkpoints", &e))?;

    if let Some(prune_floor) = anchor_floor.and_then(|a| a.checked_sub(1)) {
        let need_initial = !rt.initial_prune_done.contains(&cid);
        let prune_mode = if need_initial {
            WalPruneMode::InitialRange
        } else {
            WalPruneMode::Incremental {
                prev_pruned: rt.last_pruned_height.get(&cid).copied(),
            }
        };
        prune_wal_and_ts_tables(
            wal_tbl,
            ts_tbl,
            cid,
            prune_floor,
            prune_mode,
            &mut rt.section_scratch,
        )?;
        Ok(Some((prune_floor, need_initial)))
    } else {
        Ok(None)
    }
}

fn finalize_flushed_chain_runtime(
    rt: &mut WalRuntimeState,
    cid: u64,
    ckpt: &ExExCheckpoint,
    prune_rec: Option<(u64, bool)>,
) {
    if let Some((prune_floor, ran_initial)) = prune_rec {
        if ran_initial {
            rt.initial_prune_done.insert(cid);
        }
        rt.last_pruned_height.insert(cid, prune_floor);
    }
    if let Some(pending) = rt.pending_blocks.remove(&cid) {
        rt.recycle_pending_blocks(pending);
    }
    rt.pending_subsystem_state.remove(&cid);
    rt.durable_finished_heights
        .insert(cid, ckpt.finished_height);
    rt.unflushed_commits.insert(cid, 0);
    rt.checkpoints.insert(cid, copy_checkpoint(ckpt));
}

fn prune_wal_and_ts_tables(
    wal_tbl: &mut redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_tbl: &mut redb::Table<'_, (u64, u64), u64>,
    cid: u64,
    prune_floor: u64,
    mode: WalPruneMode,
    section_scratch: &mut AlignedVec<16>,
) -> Result<(), ExExIndexerError> {
    let prev_pruned_height = match mode {
        WalPruneMode::InitialRange => {
            prune_u64_keyed_table_inclusive(wal_tbl, cid, prune_floor)?;
            prune_ts_table_by_block_inclusive(ts_tbl, cid, prune_floor)?;
            return Ok(());
        }
        WalPruneMode::Incremental { prev_pruned } => prev_pruned,
    };
    let start_h = prev_pruned_height.map_or(prune_floor, |p| p.saturating_add(1));
    if start_h > prune_floor {
        return Ok(());
    }
    for exp_h in start_h..=prune_floor {
        let expired_ts = wal_tbl
            .remove((cid, exp_h))
            .map_err(|e| wal_err("remove expired wal bundle", &e))?
            .and_then(|guard| extract_bundle_header_timestamp(guard.value(), section_scratch).ok());
        if let Some(ts) = expired_ts {
            let ts_expired = ts_tbl
                .get((cid, ts))
                .map_err(|e| wal_err("get expired ts_to_block", &e))?
                .is_some_and(|blk_guard| blk_guard.value() <= prune_floor);
            if ts_expired {
                let _ = ts_tbl
                    .remove((cid, ts))
                    .map_err(|e| wal_err("remove expired ts_to_block", &e))?;
            }
        }
    }
    Ok(())
}

fn prune_u64_keyed_table_inclusive(
    table: &mut redb::Table<'_, (u64, u64), &'static [u8]>,
    chain_id: u64,
    max_height_inclusive: u64,
) -> Result<(), ExExIndexerError> {
    let mut keys_to_prune = Vec::new();
    {
        let range = table
            .range((chain_id, 0u64)..=(chain_id, max_height_inclusive))
            .map_err(|e| wal_err("range prune", &e))?;
        for item in range {
            let (k, _v) = item.map_err(|e| wal_err("iter prune", &e))?;
            keys_to_prune.push(k.value());
        }
    }
    for key in keys_to_prune {
        let _ = table
            .remove(key)
            .map_err(|e| wal_err("remove pruned row", &e))?;
    }
    Ok(())
}

fn prune_ts_table_by_block_inclusive(
    table: &mut redb::Table<'_, (u64, u64), u64>,
    chain_id: u64,
    max_block_inclusive: u64,
) -> Result<(), ExExIndexerError> {
    let mut keys_to_prune = Vec::new();
    {
        let range = table
            .range((chain_id, 0u64)..=(chain_id, u64::MAX))
            .map_err(|e| wal_err("range prune ts_to_block", &e))?;
        for item in range {
            let (k, v) = item.map_err(|e| wal_err("iter prune ts_to_block", &e))?;
            if v.value() <= max_block_inclusive {
                keys_to_prune.push(k.value());
            }
        }
    }
    for key in keys_to_prune {
        let _ = table
            .remove(key)
            .map_err(|e| wal_err("remove pruned ts_to_block row", &e))?;
    }
    Ok(())
}

fn extract_bundle_header_timestamp(
    bytes: &[u8],
    scratch: &mut AlignedVec<16>,
) -> Result<u64, ExExIndexerError> {
    let sections = parse_wal_bundle_sections(bytes)?;
    let slice = if sections.header.as_ptr().align_offset(16) == 0 {
        sections.header
    } else {
        scratch.clear();
        scratch.extend_from_slice(sections.header);
        scratch.as_slice()
    };
    let archived =
        rkyv::access::<rkyv::Archived<BlockHeaderRecord>, RkyvError>(slice).map_err(|err| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "bytecheck expired BlockHeaderRecord: {err}"
            ))
        })?;
    Ok(archived.timestamp.to_native())
}

fn decode_rkyv<T>(bytes: &[u8], label: &str) -> Result<T, ExExIndexerError>
where
    T: Archive,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>
        + RkyvDeserialize<T, rkyv::api::high::HighDeserializer<RkyvError>>,
{
    if bytes.as_ptr().align_offset(16) == 0 {
        return decode_aligned_rkyv(bytes, label);
    }
    let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
    aligned.extend_from_slice(bytes);
    decode_aligned_rkyv(aligned.as_slice(), label)
}

fn decode_aligned_rkyv<T>(bytes: &[u8], label: &str) -> Result<T, ExExIndexerError>
where
    T: Archive,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>
        + RkyvDeserialize<T, rkyv::api::high::HighDeserializer<RkyvError>>,
{
    let archived = rkyv::access::<T::Archived, RkyvError>(bytes).map_err(|err| {
        ExExIndexerError::WalOrCheckpointCorrupt(format!("bytecheck {label}: {err}"))
    })?;
    rkyv::deserialize::<T, RkyvError>(archived).map_err(|err| {
        ExExIndexerError::WalOrCheckpointCorrupt(format!("deserialize {label}: {err}"))
    })
}

fn wal_err(op: &str, err: &impl core::fmt::Display) -> ExExIndexerError {
    ExExIndexerError::WalOrCheckpointCorrupt(format!("{op}: {err}"))
}

/// Converts a [`BlockHeaderRecord`] into a [`PoolSnapshotHeader`] for `chain`.
#[must_use]
pub const fn block_header_to_snapshot_header(
    chain: Chain,
    header: BlockHeaderRecord,
) -> PoolSnapshotHeader {
    PoolSnapshotHeader {
        chain_id: chain.chain_id().0,
        block_number: header.block_number,
        block_hash: header.block_hash,
        parent_hash: header.parent_hash,
        state_root: header.state_root,
        timestamp: header.timestamp,
    }
}

fn clear_chain_keyed_table_32(
    write_txn: &redb::WriteTransaction,
    def: TableDefinition<'static, (u64, [u8; 32]), &'static [u8]>,
    cid: u64,
    label: &str,
) -> Result<(), ExExIndexerError> {
    let mut tbl = write_txn
        .open_table(def)
        .map_err(|e| wal_err(&format!("open {label}"), &e))?;
    let mut keys = Vec::new();
    {
        let range = tbl
            .range((cid, [0u8; 32])..=(cid, [0xffu8; 32]))
            .map_err(|e| wal_err(&format!("range {label}"), &e))?;
        for item in range {
            let (k, _) = item.map_err(|e| wal_err(&format!("iter {label}"), &e))?;
            keys.push(k.value());
        }
    }
    for k in keys {
        let _ = tbl
            .remove(k)
            .map_err(|e| wal_err(&format!("clear {label}"), &e))?;
    }
    Ok(())
}

fn clear_chain_keyed_table_20(
    write_txn: &redb::WriteTransaction,
    def: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]>,
    cid: u64,
    label: &str,
) -> Result<(), ExExIndexerError> {
    let mut tbl = write_txn
        .open_table(def)
        .map_err(|e| wal_err(&format!("open {label}"), &e))?;
    let mut keys = Vec::new();
    {
        let range = tbl
            .range((cid, [0u8; 20])..=(cid, [0xffu8; 20]))
            .map_err(|e| wal_err(&format!("range {label}"), &e))?;
        for item in range {
            let (k, _) = item.map_err(|e| wal_err(&format!("iter {label}"), &e))?;
            keys.push(k.value());
        }
    }
    for k in keys {
        let _ = tbl
            .remove(k)
            .map_err(|e| wal_err(&format!("clear {label}"), &e))?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "applies legacy blob, full keyed replacement, or O(delta) incremental keyed subsystem writes in one ACID redb transaction"
)]
fn apply_subsystem_write_to_txn(
    write_txn: &redb::WriteTransaction,
    cid: u64,
    write: &WalSubsystemWrite<'_>,
    section_scratch: &mut AlignedVec<16>,
    subsystem_scratch: &mut AlignedVec<16>,
) -> Result<(), ExExIndexerError> {
    match write {
        WalSubsystemWrite::LegacyBlob(snap) => {
            encode_rkyv_into(*snap, "ExExSubsystemStateSnapshot", subsystem_scratch)?;
            let mut sub_tbl = write_txn
                .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
            sub_tbl
                .insert(cid, subsystem_scratch.as_slice())
                .map_err(|e| wal_err("insert exex_subsystem_state", &e))?;
            let mut meta_tbl = write_txn
                .open_table(EXEX_SUBSYSTEM_META_TABLE)
                .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
            let _ = meta_tbl
                .remove(cid)
                .map_err(|e| wal_err("remove exex_subsystem_meta", &e))?;
            Ok(())
        }
        WalSubsystemWrite::FullKeyed { full: snap, meta } => {
            encode_rkyv_into(*meta, "ExExSubsystemMetaSnapshot", subsystem_scratch)?;
            {
                let mut meta_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_META_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
                meta_tbl
                    .insert(cid, subsystem_scratch.as_slice())
                    .map_err(|e| wal_err("insert exex_subsystem_meta", &e))?;
                let mut legacy_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
                let _ = legacy_tbl
                    .remove(cid)
                    .map_err(|e| wal_err("remove legacy exex_subsystem_state", &e))?;
            }

            clear_chain_keyed_table_32(write_txn, EXEX_DISC_ENTITIES_TABLE, cid, "disc_entities")?;
            clear_chain_keyed_table_20(write_txn, EXEX_DISC_REJECTED_TABLE, cid, "disc_rejected")?;
            clear_chain_keyed_table_32(
                write_txn,
                EXEX_BRIDGE_CORRIDORS_TABLE,
                cid,
                "bridge_corridors",
            )?;
            clear_chain_keyed_table_32(
                write_txn,
                EXEX_BRIDGE_MESSAGES_TABLE,
                cid,
                "bridge_messages",
            )?;
            clear_chain_keyed_table_32(write_txn, EXEX_PROTO_LENDING_TABLE, cid, "proto_lending")?;
            clear_chain_keyed_table_20(write_txn, EXEX_PROTO_VAULTS_TABLE, cid, "proto_vaults")?;
            clear_chain_keyed_table_20(write_txn, EXEX_PROTO_GAUGES_TABLE, cid, "proto_gauges")?;
            clear_chain_keyed_table_32(write_txn, EXEX_PROTO_ORACLES_TABLE, cid, "proto_oracles")?;
            clear_chain_keyed_table_32(
                write_txn,
                EXEX_PROTO_TIMELOCKS_TABLE,
                cid,
                "proto_timelocks",
            )?;

            if !snap.discovery.entities.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_DISC_ENTITIES_TABLE)
                    .map_err(|e| wal_err("open exex_disc_entities", &e))?;
                for (k, rec) in &snap.discovery.entities {
                    encode_rkyv_into(rec, "DiscoveredEntityRecord", section_scratch)?;
                    tbl.insert((cid, k.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_disc_entities", &e))?;
                }
            }
            if !snap.discovery.rejected.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_DISC_REJECTED_TABLE)
                    .map_err(|e| wal_err("open exex_disc_rejected", &e))?;
                for rec in &snap.discovery.rejected {
                    encode_rkyv_into(rec, "RejectedContractRecord", section_scratch)?;
                    tbl.insert((cid, rec.address.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_disc_rejected", &e))?;
                }
            }
            if !snap.bridges.corridors.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_BRIDGE_CORRIDORS_TABLE)
                    .map_err(|e| wal_err("open exex_bridge_corridors", &e))?;
                for (k, val) in &snap.bridges.corridors {
                    encode_rkyv_into(val, "BridgeCorridorState", section_scratch)?;
                    tbl.insert((cid, k.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_bridge_corridors", &e))?;
                }
            }
            if !snap.bridges.messages.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_BRIDGE_MESSAGES_TABLE)
                    .map_err(|e| wal_err("open exex_bridge_messages", &e))?;
                for (k, val) in &snap.bridges.messages {
                    encode_rkyv_into(val, "InFlightBridgeMessage", section_scratch)?;
                    tbl.insert((cid, k.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_bridge_messages", &e))?;
                }
            }
            if !snap.protocols.lending_markets.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_LENDING_TABLE)
                    .map_err(|e| wal_err("open exex_proto_lending", &e))?;
                for val in &snap.protocols.lending_markets {
                    let k = lending_key(
                        val.market_address.to_address(),
                        val.market_id.map(B256Bytes::to_b256),
                        val.asset.to_address(),
                    );
                    encode_rkyv_into(val, "LendingMarketState", section_scratch)?;
                    tbl.insert((cid, k.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_proto_lending", &e))?;
                }
            }
            if !snap.protocols.vaults.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_VAULTS_TABLE)
                    .map_err(|e| wal_err("open exex_proto_vaults", &e))?;
                for val in &snap.protocols.vaults {
                    encode_rkyv_into(val, "VaultProtocolState", section_scratch)?;
                    tbl.insert((cid, val.vault.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_proto_vaults", &e))?;
                }
            }
            if !snap.protocols.staking_gauges.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_GAUGES_TABLE)
                    .map_err(|e| wal_err("open exex_proto_gauges", &e))?;
                for val in &snap.protocols.staking_gauges {
                    encode_rkyv_into(val, "StakingGaugeState", section_scratch)?;
                    tbl.insert((cid, val.gauge_or_escrow.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_proto_gauges", &e))?;
                }
            }
            if !snap.protocols.oracles.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_ORACLES_TABLE)
                    .map_err(|e| wal_err("open exex_proto_oracles", &e))?;
                for val in &snap.protocols.oracles {
                    let k = oracle_key(
                        val.contract.to_address(),
                        val.feed_id.map(B256Bytes::to_b256),
                    );
                    encode_rkyv_into(val, "OracleFeedState", section_scratch)?;
                    tbl.insert((cid, k.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_proto_oracles", &e))?;
                }
            }
            if !snap.protocols.timelock_ops.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_TIMELOCKS_TABLE)
                    .map_err(|e| wal_err("open exex_proto_timelocks", &e))?;
                for val in &snap.protocols.timelock_ops {
                    let k = timelock_key(val.timelock.to_address(), val.op_id.to_b256());
                    encode_rkyv_into(val, "TimelockOperationState", section_scratch)?;
                    tbl.insert((cid, k.0), section_scratch.as_slice())
                        .map_err(|e| wal_err("insert exex_proto_timelocks", &e))?;
                }
            }
            Ok(())
        }
        WalSubsystemWrite::Incremental(delta) => {
            if let Some(meta) = delta.meta.as_ref() {
                encode_rkyv_into(meta, "ExExSubsystemMetaSnapshot", subsystem_scratch)?;
                let mut meta_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_META_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_meta", &e))?;
                meta_tbl
                    .insert(cid, subsystem_scratch.as_slice())
                    .map_err(|e| wal_err("update exex_subsystem_meta", &e))?;
            }
            if !delta.disc_entities_upserts.is_empty() || !delta.disc_entities_deletes.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_DISC_ENTITIES_TABLE)
                    .map_err(|e| wal_err("open exex_disc_entities", &e))?;
                for &(k, rec) in &delta.disc_entities_upserts {
                    encode_rkyv_into(rec, "DiscoveredEntityRecord", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_disc_entities", &e))?;
                }
                for &k in &delta.disc_entities_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_disc_entities", &e))?;
                }
            }
            if !delta.disc_rejected_upserts.is_empty() || !delta.disc_rejected_deletes.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_DISC_REJECTED_TABLE)
                    .map_err(|e| wal_err("open exex_disc_rejected", &e))?;
                for &(k, rec) in &delta.disc_rejected_upserts {
                    encode_rkyv_into(rec, "RejectedContractRecord", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_disc_rejected", &e))?;
                }
                for &k in &delta.disc_rejected_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_disc_rejected", &e))?;
                }
            }
            if !delta.bridge_corridors_upserts.is_empty()
                || !delta.bridge_corridors_deletes.is_empty()
            {
                let mut tbl = write_txn
                    .open_table(EXEX_BRIDGE_CORRIDORS_TABLE)
                    .map_err(|e| wal_err("open exex_bridge_corridors", &e))?;
                for &(k, ref val) in &delta.bridge_corridors_upserts {
                    encode_rkyv_into(val, "BridgeCorridorState", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_bridge_corridors", &e))?;
                }
                for &k in &delta.bridge_corridors_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_bridge_corridors", &e))?;
                }
            }
            if !delta.bridge_messages_upserts.is_empty()
                || !delta.bridge_messages_deletes.is_empty()
            {
                let mut tbl = write_txn
                    .open_table(EXEX_BRIDGE_MESSAGES_TABLE)
                    .map_err(|e| wal_err("open exex_bridge_messages", &e))?;
                for &(k, ref val) in &delta.bridge_messages_upserts {
                    encode_rkyv_into(val, "InFlightBridgeMessage", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_bridge_messages", &e))?;
                }
                for &k in &delta.bridge_messages_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_bridge_messages", &e))?;
                }
            }
            if !delta.proto_lending_upserts.is_empty() || !delta.proto_lending_deletes.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_LENDING_TABLE)
                    .map_err(|e| wal_err("open exex_proto_lending", &e))?;
                for &(k, ref val) in &delta.proto_lending_upserts {
                    encode_rkyv_into(val, "LendingMarketState", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_proto_lending", &e))?;
                }
                for &k in &delta.proto_lending_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_proto_lending", &e))?;
                }
            }
            if !delta.proto_vaults_upserts.is_empty() || !delta.proto_vaults_deletes.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_VAULTS_TABLE)
                    .map_err(|e| wal_err("open exex_proto_vaults", &e))?;
                for &(k, ref val) in &delta.proto_vaults_upserts {
                    encode_rkyv_into(val, "VaultProtocolState", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_proto_vaults", &e))?;
                }
                for &k in &delta.proto_vaults_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_proto_vaults", &e))?;
                }
            }
            if !delta.proto_gauges_upserts.is_empty() || !delta.proto_gauges_deletes.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_GAUGES_TABLE)
                    .map_err(|e| wal_err("open exex_proto_gauges", &e))?;
                for &(k, ref val) in &delta.proto_gauges_upserts {
                    encode_rkyv_into(val, "StakingGaugeState", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_proto_gauges", &e))?;
                }
                for &k in &delta.proto_gauges_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_proto_gauges", &e))?;
                }
            }
            if !delta.proto_oracles_upserts.is_empty() || !delta.proto_oracles_deletes.is_empty() {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_ORACLES_TABLE)
                    .map_err(|e| wal_err("open exex_proto_oracles", &e))?;
                for &(k, ref val) in &delta.proto_oracles_upserts {
                    encode_rkyv_into(val, "OracleFeedState", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_proto_oracles", &e))?;
                }
                for &k in &delta.proto_oracles_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_proto_oracles", &e))?;
                }
            }
            if !delta.proto_timelocks_upserts.is_empty()
                || !delta.proto_timelocks_deletes.is_empty()
            {
                let mut tbl = write_txn
                    .open_table(EXEX_PROTO_TIMELOCKS_TABLE)
                    .map_err(|e| wal_err("open exex_proto_timelocks", &e))?;
                for &(k, ref val) in &delta.proto_timelocks_upserts {
                    encode_rkyv_into(val, "TimelockOperationState", section_scratch)?;
                    tbl.insert((cid, k), section_scratch.as_slice())
                        .map_err(|e| wal_err("upsert exex_proto_timelocks", &e))?;
                }
                for &k in &delta.proto_timelocks_deletes {
                    let _ = tbl
                        .remove((cid, k))
                        .map_err(|e| wal_err("delete exex_proto_timelocks", &e))?;
                }
            }
            Ok(())
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "reconstructs exact ExExSubsystemStateSnapshot from keyed redb tables during warm restart"
)]
fn load_keyed_subsystem_state(
    read_txn: &redb::ReadTransaction,
    cid: u64,
    meta: ExExSubsystemMetaSnapshot,
) -> Result<ExExSubsystemStateSnapshot, ExExIndexerError> {
    let mut entities = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_DISC_ENTITIES_TABLE)
            .map_err(|e| wal_err("open exex_disc_entities", &e))?;
        let range = tbl
            .range((cid, [0u8; 32])..=(cid, [0xffu8; 32]))
            .map_err(|e| wal_err("range exex_disc_entities", &e))?;
        for item in range {
            let (k, v) = item.map_err(|e| wal_err("iter exex_disc_entities", &e))?;
            let rec: DiscoveredEntityRecord = decode_rkyv(v.value(), "DiscoveredEntityRecord")?;
            entities.push((B256Bytes(k.value().1), rec));
        }
    }
    let mut rejected = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_DISC_REJECTED_TABLE)
            .map_err(|e| wal_err("open exex_disc_rejected", &e))?;
        let range = tbl
            .range((cid, [0u8; 20])..=(cid, [0xffu8; 20]))
            .map_err(|e| wal_err("range exex_disc_rejected", &e))?;
        for item in range {
            let (_k, v) = item.map_err(|e| wal_err("iter exex_disc_rejected", &e))?;
            let rec: RejectedContractRecord = decode_rkyv(v.value(), "RejectedContractRecord")?;
            rejected.push(rec);
        }
    }
    let mut corridors = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_BRIDGE_CORRIDORS_TABLE)
            .map_err(|e| wal_err("open exex_bridge_corridors", &e))?;
        let range = tbl
            .range((cid, [0u8; 32])..=(cid, [0xffu8; 32]))
            .map_err(|e| wal_err("range exex_bridge_corridors", &e))?;
        for item in range {
            let (k, v) = item.map_err(|e| wal_err("iter exex_bridge_corridors", &e))?;
            let val: BridgeCorridorState = decode_rkyv(v.value(), "BridgeCorridorState")?;
            corridors.push((B256Bytes(k.value().1), val));
        }
    }
    let mut messages = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_BRIDGE_MESSAGES_TABLE)
            .map_err(|e| wal_err("open exex_bridge_messages", &e))?;
        let range = tbl
            .range((cid, [0u8; 32])..=(cid, [0xffu8; 32]))
            .map_err(|e| wal_err("range exex_bridge_messages", &e))?;
        for item in range {
            let (k, v) = item.map_err(|e| wal_err("iter exex_bridge_messages", &e))?;
            let val: InFlightBridgeMessage = decode_rkyv(v.value(), "InFlightBridgeMessage")?;
            messages.push((B256Bytes(k.value().1), val));
        }
    }
    let mut lending_markets = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_PROTO_LENDING_TABLE)
            .map_err(|e| wal_err("open exex_proto_lending", &e))?;
        let range = tbl
            .range((cid, [0u8; 32])..=(cid, [0xffu8; 32]))
            .map_err(|e| wal_err("range exex_proto_lending", &e))?;
        for item in range {
            let (_k, v) = item.map_err(|e| wal_err("iter exex_proto_lending", &e))?;
            let val: LendingMarketState = decode_rkyv(v.value(), "LendingMarketState")?;
            lending_markets.push(val);
        }
    }
    let mut vaults = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_PROTO_VAULTS_TABLE)
            .map_err(|e| wal_err("open exex_proto_vaults", &e))?;
        let range = tbl
            .range((cid, [0u8; 20])..=(cid, [0xffu8; 20]))
            .map_err(|e| wal_err("range exex_proto_vaults", &e))?;
        for item in range {
            let (_k, v) = item.map_err(|e| wal_err("iter exex_proto_vaults", &e))?;
            let val: VaultProtocolState = decode_rkyv(v.value(), "VaultProtocolState")?;
            vaults.push(val);
        }
    }
    let mut staking_gauges = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_PROTO_GAUGES_TABLE)
            .map_err(|e| wal_err("open exex_proto_gauges", &e))?;
        let range = tbl
            .range((cid, [0u8; 20])..=(cid, [0xffu8; 20]))
            .map_err(|e| wal_err("range exex_proto_gauges", &e))?;
        for item in range {
            let (_k, v) = item.map_err(|e| wal_err("iter exex_proto_gauges", &e))?;
            let val: StakingGaugeState = decode_rkyv(v.value(), "StakingGaugeState")?;
            staking_gauges.push(val);
        }
    }
    let mut oracles = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_PROTO_ORACLES_TABLE)
            .map_err(|e| wal_err("open exex_proto_oracles", &e))?;
        let range = tbl
            .range((cid, [0u8; 32])..=(cid, [0xffu8; 32]))
            .map_err(|e| wal_err("range exex_proto_oracles", &e))?;
        for item in range {
            let (_k, v) = item.map_err(|e| wal_err("iter exex_proto_oracles", &e))?;
            let val: OracleFeedState = decode_rkyv(v.value(), "OracleFeedState")?;
            oracles.push(val);
        }
    }
    let mut timelock_ops = Vec::new();
    {
        let tbl = read_txn
            .open_table(EXEX_PROTO_TIMELOCKS_TABLE)
            .map_err(|e| wal_err("open exex_proto_timelocks", &e))?;
        let range = tbl
            .range((cid, [0u8; 32])..=(cid, [0xffu8; 32]))
            .map_err(|e| wal_err("range exex_proto_timelocks", &e))?;
        for item in range {
            let (_k, v) = item.map_err(|e| wal_err("iter exex_proto_timelocks", &e))?;
            let val: TimelockOperationState = decode_rkyv(v.value(), "TimelockOperationState")?;
            timelock_ops.push(val);
        }
    }

    Ok(ExExSubsystemStateSnapshot {
        chain_id: meta.chain_id,
        block_number: meta.block_number,
        block_hash: meta.block_hash,
        discovery: DiscoveryStateSnapshot {
            chain_id: meta.discovery.chain_id,
            factories: meta.discovery.factories,
            entities,
            rejected,
            proxy_impl_bindings: meta.discovery.proxy_impl_bindings,
            beacon_reverse_index: meta.discovery.beacon_reverse_index,
            explicitly_allowlisted_pools: meta.discovery.explicitly_allowlisted_pools,
            authorized_solidly_registries: meta.discovery.authorized_solidly_registries,
            authorized_curve_registries: meta.discovery.authorized_curve_registries,
            verified_codehashes: meta.discovery.verified_codehashes,
        },
        bridges: BridgeIndexerStateSnapshot {
            chain_id: meta.bridges.chain_id,
            block_number: meta.bridges.block_number,
            block_hash: meta.bridges.block_hash,
            contract_protocols: meta.bridges.contract_protocols,
            corridors,
            messages,
            reserved_receipts: meta.bridges.reserved_receipts,
        },
        protocols: ProtocolIndexerStateSnapshot {
            chain_id: meta.protocols.chain_id,
            block_number: meta.protocols.block_number,
            block_hash: meta.protocols.block_hash,
            lending_markets,
            vaults,
            staking_gauges,
            oracles,
            timelock_ops,
            morpho_watched_markets: meta.protocols.morpho_watched_markets,
        },
    })
}

/// Converts a [`PoolSnapshotHeader`] into a [`BlockHeaderRecord`].
#[must_use]
pub const fn snapshot_header_to_block_header(
    header: PoolSnapshotHeader,
    base_fee_per_gas: u128,
) -> BlockHeaderRecord {
    BlockHeaderRecord {
        block_number: header.block_number,
        block_hash: header.block_hash,
        parent_hash: header.parent_hash,
        state_root: header.state_root,
        timestamp: header.timestamp,
        base_fee_per_gas,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_domain::DiagCode;
    use hpm_pool_state::B256Bytes;
    use tempfile::tempdir;

    fn mk_header(height: u64, parent_seed: u8, hash_seed: u8) -> BlockHeaderRecord {
        BlockHeaderRecord {
            block_number: height,
            block_hash: B256Bytes([hash_seed; 32]),
            parent_hash: B256Bytes([parent_seed; 32]),
            state_root: B256Bytes([hash_seed.wrapping_add(100); 32]),
            timestamp: 1_750_000_000u64.saturating_add(height.saturating_mul(2)),
            base_fee_per_gas: 1_000_000,
        }
    }

    fn mk_pool_undo(header: BlockHeaderRecord, prev: BlockHeaderRecord) -> PoolBlockUndoRecord {
        PoolBlockUndoRecord {
            block_delta: ReversibleBlockDelta {
                block_number: header.block_number,
                block_hash: header.block_hash,
                parent_hash: header.parent_hash,
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            },
            aux_delta_rkyv: vec![1, 2, 3, 4],
            prev_header: block_header_to_snapshot_header(Chain::Base, prev),
            pre_block_snapshot_rkyv: None,
        }
    }

    #[test]
    fn wal_commit_revert_enforces_depth_limit_and_never_advances_finished_height() {
        let dir = tempdir().expect("tempdir");
        let wal = ExExUndoWal::open(&dir.path().join("exex.redb"))
            .expect("open wal")
            .with_max_undo_depth(4);

        let h0 = mk_header(100, 0, 1);
        let (ckpt0, barrier0) = wal
            .commit_genesis_checkpoint(Chain::Base, h0, "snap-0.rkyv", 0)
            .expect("genesis");
        assert_eq!(barrier0.block_number(), 100);
        assert_eq!(ckpt0.finished_height, 100);

        let mut prev = h0;
        for step in 1u64..=6u64 {
            let h = mk_header(
                100u64.saturating_add(step),
                u8::try_from(step).unwrap_or(0),
                u8::try_from(step.saturating_add(1)).unwrap_or(0),
            );
            let pool_undo = mk_pool_undo(h, prev);
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 1,
            };
            let (ckpt, barrier) = wal.commit_block_atomic(&input).expect("commit block");
            assert_eq!(barrier.block_number(), h.block_number);
            assert_eq!(ckpt.finished_height, h.block_number);
            prev = h;
        }

        // Depth 5 exceeds configured max_undo_depth = 4 -> fail closed with E9002.
        let err = wal
            .revert_blocks_atomic(Chain::Base, 101, B256::repeat_byte(2), "snap-rev.rkyv")
            .unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9002);

        // Depth 4 (106 -> 102) succeeds and clamps finished_height <= 102 (never advances).
        let bundle = wal
            .revert_blocks_atomic(Chain::Base, 102, B256::repeat_byte(3), "snap-rev.rkyv")
            .expect("revert 4 blocks");
        assert_eq!(bundle.entries_desc.len(), 4);
        assert_eq!(
            bundle.entries_desc.first().map(|e| e.block_number),
            Some(106)
        );
        assert_eq!(
            bundle.entries_desc.get(3).map(|e| e.block_number),
            Some(103)
        );
        assert_eq!(bundle.restored_header.block_number, 102);
        assert_eq!(bundle.checkpoint.block_number, 102);
        assert_eq!(bundle.checkpoint.finished_height, 102);
        assert_eq!(bundle.checkpoint.reorg_epoch, 1);

        // Reloading checkpoint confirms Durability::Immediate persistence.
        let reloaded = wal
            .load_checkpoint(Chain::Base)
            .expect("reload")
            .expect("present");
        assert_eq!(reloaded, bundle.checkpoint);
    }

    #[test]
    fn wal_rejects_empty_aux_delta_with_e9204() {
        let dir = tempdir().expect("tempdir");
        let wal = ExExUndoWal::open(&dir.path().join("exex-aux.redb")).expect("open wal");
        let h0 = mk_header(10, 0, 1);
        wal.commit_genesis_checkpoint(Chain::Base, h0, "snap-0.rkyv", 0)
            .expect("genesis");
        let h1 = mk_header(11, 1, 2);
        let mut pool_undo = mk_pool_undo(h1, h0);
        pool_undo.aux_delta_rkyv.clear();

        let input = WalBlockCommitInput {
            chain: Chain::Base,
            header: h1,
            pool_undo: &pool_undo,
            discovery_undo: &DiscoveryBlockUndo::default(),
            bridge_undo: &BridgeBlockUndo::default(),
            protocol_undo: &ProtocolBlockUndo::default(),
            rkyv_snapshot_file: "snap-1.rkyv",
            watchlist_revision: 0,
        };
        let err = wal.commit_block_atomic(&input).unwrap_err();
        assert_eq!(err.diag_code(), DiagCode::E9204);
    }

    #[test]
    fn group_commit_wal_never_advances_finished_height_ahead_of_fsync_and_flushes_cleanly() {
        let dir = tempdir().expect("tempdir");
        let wal = ExExUndoWal::open(&dir.path().join("exex-group.redb"))
            .expect("open wal")
            .with_max_undo_depth(16)
            .with_durability_policy(WalDurabilityPolicy::GroupCommit {
                fsync_every_blocks: 4,
            });

        let h0 = mk_header(100, 0, 1);
        let (ckpt0, barrier0) = wal
            .commit_genesis_checkpoint(Chain::Base, h0, "snap-0.rkyv", 0)
            .expect("genesis");
        assert_eq!(barrier0.block_number(), 100);
        assert_eq!(ckpt0.finished_height, 100);

        let mut prev = h0;
        for step in 1u64..=6u64 {
            let h = mk_header(
                100u64.saturating_add(step),
                u8::try_from(step).unwrap_or(0),
                u8::try_from(step.saturating_add(1)).unwrap_or(0),
            );
            let pool_undo = mk_pool_undo(h, prev);
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 1,
            };
            let (ckpt, barrier_opt) = wal.commit_block_with_policy(&input).expect("commit block");
            if step == 4 {
                let barrier = barrier_opt.expect("4th block must fsync and emit barrier");
                assert_eq!(barrier.block_number(), 104);
                assert_eq!(ckpt.finished_height, 104);
            } else {
                assert!(
                    barrier_opt.is_none(),
                    "intermediate GroupCommit step {step} must NEVER emit FinishedHeightBarrier"
                );
                let expected_durable = if step < 4 { 100 } else { 104 };
                assert_eq!(ckpt.finished_height, expected_durable);
            }
            prev = h;
        }

        // Explicit flush_durable fsyncs blocks 105..=106 and emits barrier 106.
        let (flushed_ckpt, flushed_barrier) = wal
            .flush_durable(Chain::Base)
            .expect("flush")
            .expect("present");
        assert_eq!(flushed_barrier.block_number(), 106);
        assert_eq!(flushed_ckpt.finished_height, 106);

        // Reopen WAL from disk and confirm all 6 blocks + durable checkpoint persisted cleanly.
        drop(wal);
        let reopened = ExExUndoWal::open(&dir.path().join("exex-group.redb")).expect("reopen");
        let reloaded = reopened
            .load_checkpoint(Chain::Base)
            .expect("load")
            .expect("present");
        assert_eq!(reloaded.block_number, 106);
        assert_eq!(reloaded.finished_height, 106);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end abrupt crash snapshot, reopen, replay, and cross-crash revert test"
    )]
    fn group_commit_abrupt_crash_before_flush_recovers_exact_durable_barrier_and_replays_cleanly() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("exex-crash.redb");
        let crashed_copy = dir.path().join("exex-crash-copy.redb");

        let wal = ExExUndoWal::open(&wal_path)
            .expect("open wal")
            .with_max_undo_depth(32)
            .with_durability_policy(WalDurabilityPolicy::GroupCommit {
                fsync_every_blocks: 4,
            });
        assert_eq!(
            WalDurabilityPolicy::default(),
            WalDurabilityPolicy::Immediate,
            "default WAL durability policy must remain per-block fsync Immediate"
        );
        assert_eq!(
            WalDurabilityPolicy::group_commit_catchup(),
            WalDurabilityPolicy::GroupCommit {
                fsync_every_blocks: DEFAULT_GROUP_COMMIT_BLOCKS,
            }
        );

        let h0 = mk_header(100, 0, 1);
        let (_ckpt0, barrier0) = wal
            .commit_genesis_checkpoint(Chain::Base, h0, "snap-0.rkyv", 0)
            .expect("genesis");
        let mut emitted_barriers = vec![barrier0.block_number()];

        // Commit 6 blocks: block 104 hits durable barrier; blocks 105..=106 remain unflushed in memory.
        let mut prev = h0;
        let mut saved_headers = vec![h0];
        for step in 1u64..=6u64 {
            let h = mk_header(
                100u64.saturating_add(step),
                u8::try_from(step).unwrap_or(0),
                u8::try_from(step.saturating_add(1)).unwrap_or(0),
            );
            let pool_undo = mk_pool_undo(h, prev);
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 1,
            };
            let (ckpt, barrier_opt) = wal.commit_block_with_policy(&input).expect("commit block");
            if let Some(barrier) = barrier_opt {
                emitted_barriers.push(barrier.block_number());
            }
            assert!(
                ckpt.finished_height <= *emitted_barriers.last().expect("barrier"),
                "checkpoint finished_height must never exceed last durable barrier"
            );
            saved_headers.push(h);
            prev = h;
        }
        assert_eq!(emitted_barriers, vec![100, 104]);

        // Simulate abrupt power loss / SIGKILL BEFORE flush_durable and BEFORE Drop by snapshotting
        // the exact on-disk `.redb` bytes while `wal` is still open and unflushed!
        std::fs::copy(&wal_path, &crashed_copy).expect("snapshot raw on-disk redb before flush");

        // Reopen crashed snapshot: MUST land strictly on durable barrier 104 with ZERO corruption!
        let recovered = ExExUndoWal::open(&crashed_copy)
            .expect("reopen crashed WAL")
            .with_max_undo_depth(32)
            .with_durability_policy(WalDurabilityPolicy::GroupCommit {
                fsync_every_blocks: 4,
            });
        let rec_ckpt = recovered
            .load_checkpoint(Chain::Base)
            .expect("load recovered checkpoint")
            .expect("checkpoint present");
        assert_eq!(
            rec_ckpt.block_number, 104,
            "abrupt crash before flush must recover exact last durable barrier height 104"
        );
        assert_eq!(rec_ckpt.finished_height, 104);
        assert!(
            recovered
                .load_block_header(Chain::Base, 105)
                .expect("read 105")
                .is_none(),
            "unflushed block 105 must not appear on crashed disk image"
        );

        // Reth cleanly replays un-barriered blocks 105..=106 from FinishedHeight = 104!
        let mut replay_prev = *saved_headers.get(4).expect("h104");
        for step in 5usize..=6usize {
            let h = *saved_headers.get(step).expect("saved header");
            let pool_undo = mk_pool_undo(h, replay_prev);
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 1,
            };
            let (_ckpt, barrier_opt) = recovered
                .commit_block_with_policy(&input)
                .expect("replay un-barriered block");
            assert!(barrier_opt.is_none());
            replay_prev = h;
        }
        let (flushed_ckpt, flushed_barrier) = recovered
            .flush_durable(Chain::Base)
            .expect("flush replayed blocks")
            .expect("checkpoint present");
        assert_eq!(flushed_barrier.block_number(), 106);
        assert_eq!(flushed_ckpt.finished_height, 106);
        assert!(flushed_barrier.block_number() > 104);

        // Verify reorg unwind works cleanly across pre-crash + post-crash replayed blocks (106 -> 102)!
        let rev = recovered
            .revert_blocks_atomic(Chain::Base, 102, B256::repeat_byte(3), "snap-rev.rkyv")
            .expect("revert across crash boundary");
        assert_eq!(rev.entries_desc.len(), 4);
        assert_eq!(rev.checkpoint.block_number, 102);
        assert_eq!(rev.checkpoint.finished_height, 102);
    }

    #[test]
    fn ts_to_block_prunes_strictly_within_undo_window_including_duplicate_timestamps() {
        let dir = tempdir().expect("tempdir");
        let mut wal = ExExUndoWal::open(&dir.path().join("exex-ts-prune.redb"))
            .expect("open wal")
            .with_max_undo_depth(8)
            .with_durability_policy(WalDurabilityPolicy::GroupCommit {
                fsync_every_blocks: 6,
            });

        let mut h0 = mk_header(100, 0, 1);
        h0.timestamp = 1_750_000_000;
        wal.commit_genesis_checkpoint(Chain::Base, h0, "snap-0.rkyv", 0)
            .expect("genesis");

        let mut prev = h0;
        let mut headers = vec![h0];
        for step in 1u64..=60u64 {
            let mut h = mk_header(
                100u64.saturating_add(step),
                u8::try_from(step % 250).unwrap_or(1),
                u8::try_from(step.saturating_add(1) % 250).unwrap_or(2),
            );
            // Simulate Base 200ms blocks where 3 consecutive blocks share the same 1-second timestamp!
            h.timestamp = 1_750_000_000u64.saturating_add(step / 3);
            h.parent_hash = prev.block_hash;
            let pool_undo = mk_pool_undo(h, prev);
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 1,
            };
            let _ = wal.commit_block_with_policy(&input).expect("commit");
            headers.push(h);
            prev = h;
        }
        let _ = wal.flush_durable(Chain::Base).expect("flush");

        let wal_rows = wal.wal_block_len(Chain::Base).expect("wal_block_len");
        let ts_rows = wal.ts_to_block_len(Chain::Base).expect("ts_to_block_len");
        assert!(
            wal_rows <= 9,
            "exex_block_wal must stay bounded <= max_undo_depth + 1 (got {wal_rows})"
        );
        assert!(
            ts_rows <= 9,
            "exex_ts_to_block must stay bounded <= max_undo_depth + 1 (got {ts_rows})"
        );

        // Old genesis timestamp (block 100) was pruned cleanly!
        assert_eq!(
            wal.block_at_or_before_timestamp(Chain::Base, h0.timestamp)
                .expect("old ts lookup"),
            None
        );
        // Tip timestamp (block 160) resolves accurately!
        assert_eq!(
            wal.block_at_or_before_timestamp(Chain::Base, prev.timestamp)
                .expect("tip ts lookup"),
            Some(160)
        );
        // Surviving anchor timestamp (block 152) is still present!
        let anchor_hdr = headers.get(52).expect("block 152");
        assert!(
            wal.block_at_or_before_timestamp(Chain::Base, anchor_hdr.timestamp)
                .expect("anchor ts lookup")
                .is_some_and(|h| h >= 152)
        );

        // Explicit compaction succeeds cleanly.
        let _ = wal.compact().expect("compact wal");
        assert_eq!(
            wal.load_checkpoint(Chain::Base)
                .expect("load after compact")
                .expect("present")
                .block_number,
            160
        );
    }

    #[test]
    fn group_commit_revert_mid_batch_persists_surviving_buffered_blocks_and_never_advances_barrier()
    {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("exex-mid-revert.redb");
        let wal = ExExUndoWal::open(&wal_path)
            .expect("open wal")
            .with_max_undo_depth(16)
            .with_durability_policy(WalDurabilityPolicy::GroupCommit {
                fsync_every_blocks: 8,
            });

        let h0 = mk_header(100, 0, 1);
        wal.commit_genesis_checkpoint(Chain::Base, h0, "snap-0.rkyv", 0)
            .expect("genesis");

        let mut prev = h0;
        let mut h102_hash = B256::ZERO;
        for step in 1u64..=5u64 {
            let h = mk_header(
                100u64.saturating_add(step),
                u8::try_from(step).unwrap_or(0),
                u8::try_from(step.saturating_add(1)).unwrap_or(0),
            );
            if step == 2 {
                h102_hash = h.block_hash.to_b256();
            }
            let pool_undo = mk_pool_undo(h, prev);
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 1,
            };
            let (_ckpt, barrier) = wal.commit_block_with_policy(&input).expect("commit");
            assert!(barrier.is_none());
            prev = h;
        }

        // Revert 105 -> 102 while 101..=105 are ALL still buffered in memory!
        let plan = wal
            .prepare_revert_blocks(Chain::Base, 102, h102_hash)
            .expect("prepare mid-batch revert");
        assert_eq!(plan.entries_desc.len(), 3);
        let bundle = wal
            .revert_blocks_atomic(Chain::Base, 102, h102_hash, "snap-102.rkyv")
            .expect("revert mid-batch");
        assert_eq!(bundle.checkpoint.block_number, 102);
        // FinishedHeight was 100 before revert -> MUST NOT advance to 102 on revert!
        assert_eq!(bundle.checkpoint.finished_height, 100);
        assert_eq!(bundle.checkpoint.reorg_epoch, 1);

        // Copy raw on-disk file right after revert (without Drop!) to confirm revert itself is
        // immediately durable (`Durability::Immediate`) with blocks 100..=102 intact and 103..=105 gone!
        let copy_path = dir.path().join("exex-mid-revert-disk.redb");
        std::fs::copy(&wal_path, &copy_path).expect("copy");
        let reopened = ExExUndoWal::open(&copy_path).expect("reopen");
        let ckpt = reopened
            .load_checkpoint(Chain::Base)
            .expect("load")
            .expect("present");
        assert_eq!(ckpt.block_number, 102);
        assert_eq!(ckpt.finished_height, 100);
        assert!(
            reopened
                .load_block_header(Chain::Base, 101)
                .expect("101")
                .is_some()
        );
        assert!(
            reopened
                .load_block_header(Chain::Base, 102)
                .expect("102")
                .is_some()
        );
        assert!(
            reopened
                .load_block_header(Chain::Base, 103)
                .expect("103")
                .is_none()
        );
    }

    #[test]
    fn default_immediate_policy_fsyncs_every_block_and_bounds_ts_table() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("exex-default-immediate.redb");
        let wal = ExExUndoWal::open(&wal_path)
            .expect("open default wal")
            .with_max_undo_depth(8);
        assert_eq!(wal.durability_policy(), WalDurabilityPolicy::Immediate);

        let mut h0 = mk_header(100, 0, 1);
        h0.timestamp = 1_750_000_000;
        let (_ckpt0, b0) = wal
            .commit_genesis_checkpoint(Chain::Base, h0, "snap-0.rkyv", 0)
            .expect("genesis");
        assert_eq!(b0.block_number(), 100);

        let mut prev = h0;
        for step in 1u64..=20u64 {
            let bn = 100u64.saturating_add(step);
            let mut h = mk_header(
                bn,
                u8::try_from(step % 250).unwrap_or(1),
                u8::try_from(step.saturating_add(1) % 250).unwrap_or(2),
            );
            h.timestamp = 1_750_000_000u64.saturating_add(step.saturating_mul(2));
            h.parent_hash = prev.block_hash;
            let pool_undo = mk_pool_undo(h, prev);
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 1,
            };
            let (ckpt, barrier_opt) = wal.commit_block_with_policy(&input).expect("commit");
            let barrier =
                barrier_opt.expect("default Immediate policy must emit barrier per block");
            assert_eq!(barrier.block_number(), bn);
            assert_eq!(ckpt.finished_height, bn);
            prev = h;
        }

        // Snapshot raw on-disk file without Drop/flush: tip 120 must already be durable on disk!
        let snap_path = dir.path().join("exex-default-immediate-snap.redb");
        std::fs::copy(&wal_path, &snap_path).expect("copy");
        let reopened = ExExUndoWal::open(&snap_path).expect("reopen");
        let rec = reopened
            .load_checkpoint(Chain::Base)
            .expect("load")
            .expect("present");
        assert_eq!(rec.block_number, 120);
        assert_eq!(rec.finished_height, 120);

        // Rolling undo window bounds both WAL and timestamp tables under default Immediate too.
        assert!(wal.wal_block_len(Chain::Base).expect("wal_len") <= 9);
        assert!(wal.ts_to_block_len(Chain::Base).expect("ts_len") <= 9);
    }
}

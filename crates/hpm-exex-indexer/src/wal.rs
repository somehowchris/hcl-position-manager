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

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use alloy_primitives::B256;
use hashbrown::{HashMap, HashSet};
use hpm_domain::Chain;
use hpm_exex_core::ExExCheckpoint;
use hpm_pool_state::{
    AuxDeltaPresencePolicy, B256Bytes, BlockHeaderRecord, PoolSnapshotHeader, ReversibleBlockDelta,
};
use parking_lot::Mutex;
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};
use rkyv::rancor::Error as RkyvError;
use rkyv::ser::Serializer;
use rkyv::ser::allocator::{Arena, ArenaHandle};
use rkyv::ser::sharing::Share;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use smallvec::SmallVec;

use crate::bridges::{BridgeBlockUndo, BridgeIndexerStateSnapshot};
use crate::discovery::{DiscoveryBlockUndo, DiscoveryStateSnapshot};
use crate::error::ExExIndexerError;
use crate::protocols::{ProtocolBlockUndo, ProtocolIndexerStateSnapshot};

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
/// extended protocol/oracle baselines intact (`D1-05`).
const EXEX_SUBSYSTEM_STATE_TABLE: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("exex_subsystem_state");

/// Magic prefix for the 32-byte header of a unified [`EXEX_BLOCK_WAL_TABLE`] record.
const WAL_BUNDLE_MAGIC: [u8; 4] = *b"HPMW";

/// Fixed 16-byte-aligned header length for [`EXEX_BLOCK_WAL_TABLE`] binary framing.
const WAL_BUNDLE_HEADER_LEN: usize = 32;

/// Maximum retained capacity for the reusable `rkyv` scratch [`Arena`] (`64 KiB`); one-off
/// oversized serializations reset back to [`Arena::DEFAULT_CAPACITY`] after encoding.
const MAX_RETAINED_WAL_ARENA_BYTES: usize = 64 * 1024;

/// Maximum retained capacity for the reusable alignment scratch buffer (`256 KiB`).
const MAX_RETAINED_DECODE_SCRATCH_BYTES: usize = 256 * 1024;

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

const EMPTY_WAL_BIT: u8 = 1 << 0;
const EMPTY_TS_BIT: u8 = 1 << 1;
const EMPTY_SUB_BIT: u8 = 1 << 2;

struct WalRkyvArena(Arena);

impl Default for WalRkyvArena {
    fn default() -> Self {
        Self(Arena::new())
    }
}

impl core::fmt::Debug for WalRkyvArena {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("WalRkyvArena")
            .field(&self.0.capacity())
            .finish()
    }
}

#[derive(Debug)]
struct PendingWalBlock {
    block_number: u64,
    timestamp: u64,
    header: BlockHeaderRecord,
    bundle_bytes: AlignedVec<16>,
}

#[derive(Debug, Default)]
enum CachedSubsystemBytes {
    #[default]
    Unknown,
    Absent,
    Present(AlignedVec<16>),
}

#[derive(Debug)]
struct ChainWalCache {
    wal_heights: Option<BTreeSet<u64>>,
    ts_to_block: Option<VecDeque<(u64, u64)>>,
    ts_min_block_lb: u64,
    headers: VecDeque<BlockHeaderRecord>,
    headers_complete: bool,
    subsystem_bytes: CachedSubsystemBytes,
}

impl ChainWalCache {
    fn new(empty_bits: u8) -> Self {
        let wal_empty = (empty_bits & EMPTY_WAL_BIT) != 0;
        let ts_empty = (empty_bits & EMPTY_TS_BIT) != 0;
        let sub_empty = (empty_bits & EMPTY_SUB_BIT) != 0;
        let hdr_cap = if wal_empty { 264 } else { 0 };
        Self {
            wal_heights: None,
            ts_to_block: ts_empty.then(|| VecDeque::with_capacity(264)),
            ts_min_block_lb: u64::MAX,
            headers: VecDeque::with_capacity(hdr_cap),
            headers_complete: wal_empty,
            subsystem_bytes: if sub_empty {
                CachedSubsystemBytes::Absent
            } else {
                CachedSubsystemBytes::Unknown
            },
        }
    }

    fn get_header(&self, block_number: u64) -> Option<BlockHeaderRecord> {
        let first = self.headers.front()?;
        if block_number < first.block_number {
            return None;
        }
        if let Ok(off) = usize::try_from(block_number.saturating_sub(first.block_number))
            && let Some(&hdr) = self.headers.get(off)
            && hdr.block_number == block_number
        {
            return Some(hdr);
        }
        let idx = self
            .headers
            .binary_search_by_key(&block_number, |h| h.block_number)
            .ok()?;
        self.headers.get(idx).copied()
    }

    fn insert_header(&mut self, header: BlockHeaderRecord) {
        upsert_sorted_deque(&mut self.headers, header, |h| h.block_number);
    }

    fn remove_header(&mut self, block_number: u64) {
        remove_sorted_deque(&mut self.headers, block_number, |h| h.block_number);
    }

    fn insert_ts(&mut self, ts: u64, block_number: u64) {
        if let Some(ts_vec) = &mut self.ts_to_block {
            upsert_sorted_deque(ts_vec, (ts, block_number), |&(t, _)| t);
            self.ts_min_block_lb = self.ts_min_block_lb.min(block_number);
        }
    }

    fn remove_ts(&mut self, ts: u64) {
        if let Some(ts_vec) = &mut self.ts_to_block {
            remove_sorted_deque(ts_vec, ts, |&(t, _)| t);
        }
    }

    fn record_block(&mut self, header: BlockHeaderRecord) {
        if let Some(heights) = &mut self.wal_heights {
            heights.insert(header.block_number);
        }
        self.insert_ts(header.timestamp, header.block_number);
        self.insert_header(header);
    }

    fn apply_prune(&mut self, outcome: &WalPruneOutcome) {
        let floor = outcome.prune_floor;
        if let Some(heights) = &mut self.wal_heights {
            while heights.first().is_some_and(|&h| h <= floor) {
                let _ = heights.pop_first();
            }
        }
        while self
            .headers
            .front()
            .is_some_and(|h| h.block_number <= floor)
        {
            let _ = self.headers.pop_front();
        }
        if outcome.ran_initial {
            if let Some(ts_vec) = &mut self.ts_to_block {
                let mut min_b = u64::MAX;
                ts_vec.retain(|&(_, b)| {
                    let keep = b > floor;
                    if keep {
                        min_b = min_b.min(b);
                    }
                    keep
                });
                self.ts_min_block_lb = min_b;
            }
        } else {
            for &ts in &outcome.removed_timestamps {
                self.remove_ts(ts);
            }
        }
    }

    fn store_subsystem_slice(&mut self, bytes: &[u8]) {
        if let CachedSubsystemBytes::Present(buf) = &mut self.subsystem_bytes {
            buf.clear();
            buf.extend_from_slice(bytes);
        } else {
            self.subsystem_bytes = CachedSubsystemBytes::Present(aligned_from_slice(bytes));
        }
    }
}

#[derive(Debug, Default)]
struct WalRuntimeState {
    checkpoints: HashMap<u64, ExExCheckpoint>,
    durable_finished_heights: HashMap<u64, u64>,
    unflushed_commits: HashMap<u64, u64>,
    pending_blocks: HashMap<u64, Vec<PendingWalBlock>>,
    pending_subsystem_state: HashMap<u64, AlignedVec<16>>,
    free_bundle_bufs: Vec<AlignedVec<16>>,
    last_pruned_height: HashMap<u64, u64>,
    initial_prune_done: HashSet<u64>,
    chains: HashMap<u64, ChainWalCache>,
    initial_empty_bits: u8,
    rkyv_arena: WalRkyvArena,
    bundle_scratch: AlignedVec<16>,
    section_scratch: AlignedVec<16>,
    ckpt_scratch: AlignedVec<16>,
    subsystem_scratch: AlignedVec<16>,
    decode_scratch: AlignedVec<16>,
}

impl WalRuntimeState {
    fn chain_cache_mut(&mut self, cid: u64) -> &mut ChainWalCache {
        let bits = self.initial_empty_bits;
        self.chains
            .entry(cid)
            .or_insert_with(|| ChainWalCache::new(bits))
    }

    fn take_bundle_buf_from_scratch(&mut self) -> AlignedVec<16> {
        let replacement = self
            .free_bundle_bufs
            .pop()
            .unwrap_or_else(|| AlignedVec::<16>::with_capacity(self.bundle_scratch.len()));
        core::mem::replace(&mut self.bundle_scratch, replacement)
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
        find_pending_in_slice(self.pending_blocks.get(&cid)?, block_number)
    }

    fn trim_decode_scratch(&mut self) {
        if self.decode_scratch.capacity() > MAX_RETAINED_DECODE_SCRATCH_BYTES {
            self.decode_scratch = AlignedVec::<16>::new();
        }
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
        let mut runtime = WalRuntimeState::default();
        let existing_loaded = {
            let read_txn = db
                .begin_read()
                .map_err(|e| wal_err("begin init checkpoint read", &e))?;
            if let (Ok(wal_tbl), Ok(ts_tbl), Ok(ckpts), Ok(sub_tbl)) = (
                read_txn.open_table(EXEX_BLOCK_WAL_TABLE),
                read_txn.open_table(EXEX_TS_TO_BLOCK_TABLE),
                read_txn.open_table(EXEX_CHECKPOINTS_TABLE),
                read_txn.open_table(EXEX_SUBSYSTEM_STATE_TABLE),
            ) {
                load_runtime_from_tables(&mut runtime, &wal_tbl, &ts_tbl, &ckpts, &sub_tbl)?;
                true
            } else {
                false
            }
        };
        if !existing_loaded {
            let mut write_txn = db
                .begin_write()
                .map_err(|e| wal_err("begin init txn", &e))?;
            write_txn
                .set_durability(Durability::Immediate)
                .map_err(|e| wal_err("set immediate durability", &e))?;
            {
                let wal_tbl = write_txn
                    .open_table(EXEX_BLOCK_WAL_TABLE)
                    .map_err(|e| wal_err("open exex_block_wal", &e))?;
                let ts_tbl = write_txn
                    .open_table(EXEX_TS_TO_BLOCK_TABLE)
                    .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
                let ckpts = write_txn
                    .open_table(EXEX_CHECKPOINTS_TABLE)
                    .map_err(|e| wal_err("open exex_checkpoints", &e))?;
                let sub_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
                load_runtime_from_tables(&mut runtime, &wal_tbl, &ts_tbl, &ckpts, &sub_tbl)?;
            }
            write_txn
                .commit()
                .map_err(|e| wal_err("commit init txn", &e))?;
        }

        Ok(Self {
            db,
            max_undo_depth: DEFAULT_EXEX_UNDO_DEPTH,
            aux_policy: AuxDeltaPresencePolicy::RequirePresent,
            durability_policy: WalDurabilityPolicy::default(),
            runtime: Mutex::new(runtime),
        })
    }

    fn ensure_wal_heights(
        &self,
        rt: &mut WalRuntimeState,
        cid: u64,
    ) -> Result<(), ExExIndexerError> {
        let cache = rt.chain_cache_mut(cid);
        if cache.headers_complete || cache.wal_heights.is_some() {
            return Ok(());
        }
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
        let mut heights = BTreeSet::new();
        for entry in range {
            let (k, _v) = entry.map_err(|e| wal_err("iter exex_block_wal", &e))?;
            heights.insert(k.value().1);
        }
        rt.chain_cache_mut(cid).wal_heights = Some(heights);
        Ok(())
    }

    fn ensure_ts_to_block(
        &self,
        rt: &mut WalRuntimeState,
        cid: u64,
    ) -> Result<(), ExExIndexerError> {
        if rt.chain_cache_mut(cid).ts_to_block.is_some() {
            return Ok(());
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read ts_to_block", &e))?;
        let table = read_txn
            .open_table(EXEX_TS_TO_BLOCK_TABLE)
            .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
        let range = table
            .range((cid, 0u64)..=(cid, u64::MAX))
            .map_err(|e| wal_err("range exex_ts_to_block", &e))?;
        let mut entries = VecDeque::with_capacity(264);
        let mut min_b = u64::MAX;
        for entry in range {
            let (k, v) = entry.map_err(|e| wal_err("iter exex_ts_to_block", &e))?;
            let b = v.value();
            min_b = min_b.min(b);
            entries.push_back((k.value().1, b));
        }
        let cache = rt.chain_cache_mut(cid);
        cache.ts_to_block = Some(entries);
        cache.ts_min_block_lb = min_b;
        Ok(())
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
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        self.ensure_wal_heights(rt, cid)?;
        let anchor_floor = rt
            .checkpoints
            .get(&cid)
            .and_then(|c| c.block_number.checked_sub(self.max_undo_depth));
        let pending = rt.pending_blocks.get(&cid).map_or(&[][..], Vec::as_slice);
        let Some(cache) = rt.chains.get(&cid) else {
            return Ok(0);
        };
        let mut total = if cache.headers_complete {
            match anchor_floor {
                None => cache.headers.len(),
                Some(floor)
                    if cache
                        .headers
                        .front()
                        .is_none_or(|h| h.block_number >= floor) =>
                {
                    cache.headers.len()
                }
                Some(floor) => cache
                    .headers
                    .len()
                    .saturating_sub(cache.headers.partition_point(|h| h.block_number < floor)),
            }
        } else {
            let Some(heights) = cache.wal_heights.as_ref() else {
                return Ok(0);
            };
            match anchor_floor {
                None => heights.len(),
                Some(floor) if heights.first().is_none_or(|&min_h| min_h >= floor) => heights.len(),
                Some(floor) => heights.range(floor..).count(),
            }
        };
        for blk in pending {
            let on_disk = if cache.headers_complete {
                cache.get_header(blk.block_number).is_some()
            } else {
                cache
                    .wal_heights
                    .as_ref()
                    .is_some_and(|h| h.contains(&blk.block_number))
            };
            if anchor_floor.is_none_or(|f| blk.block_number >= f) && !on_disk {
                total = total.saturating_add(1);
            }
        }
        Ok(total)
    }

    /// Returns the number of entries currently stored in `exex_ts_to_block` for `chain` (including
    /// any buffered `GroupCommit` blocks not yet flushed to disk).
    ///
    /// # Errors
    ///
    /// Returns [`ExExIndexerError::WalOrCheckpointCorrupt`] (`E9001`) on read failure.
    pub fn ts_to_block_len(&self, chain: Chain) -> Result<usize, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        self.ensure_ts_to_block(rt, cid)?;
        let anchor_floor = rt
            .checkpoints
            .get(&cid)
            .and_then(|c| c.block_number.checked_sub(self.max_undo_depth));
        let pending = rt.pending_blocks.get(&cid).map_or(&[][..], Vec::as_slice);
        let Some(cache) = rt.chains.get_mut(&cid) else {
            return Ok(0);
        };
        let Some(ts_vec) = cache.ts_to_block.as_ref() else {
            return Ok(0);
        };
        let disk_count = match anchor_floor {
            None => ts_vec.len(),
            Some(floor) if cache.ts_min_block_lb >= floor => ts_vec.len(),
            Some(floor) => {
                let mut count = 0usize;
                let mut min_b = u64::MAX;
                for &(_, b) in ts_vec {
                    min_b = min_b.min(b);
                    if b >= floor {
                        count = count.saturating_add(1);
                    }
                }
                cache.ts_min_block_lb = min_b;
                count
            }
        };
        if pending.is_empty() {
            return Ok(disk_count);
        }
        let mut extra_ts: SmallVec<[u64; 32]> = SmallVec::new();
        for blk in pending {
            if anchor_floor.is_none_or(|f| blk.block_number >= f) {
                let already_counted = ts_vec
                    .binary_search_by_key(&blk.timestamp, |&(t, _)| t)
                    .ok()
                    .and_then(|idx| ts_vec.get(idx))
                    .is_some_and(|&(_, b)| anchor_floor.is_none_or(|f| b >= f));
                if !already_counted {
                    extra_ts.push(blk.timestamp);
                }
            }
        }
        extra_ts.sort_unstable();
        extra_ts.dedup();
        Ok(disk_count.saturating_add(extra_ts.len()))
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
        let rt = self.runtime.lock();
        Ok(rt.checkpoints.get(&cid).map(copy_checkpoint))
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
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        if let Some(bytes) = rt.pending_subsystem_state.get(&cid) {
            return Ok(Some(decode_verified_subsystem_state(
                cid,
                bytes.as_slice(),
            )?));
        }
        match &rt.chain_cache_mut(cid).subsystem_bytes {
            CachedSubsystemBytes::Present(aligned) => {
                return Ok(Some(decode_verified_subsystem_state(
                    cid,
                    aligned.as_slice(),
                )?));
            }
            CachedSubsystemBytes::Absent => return Ok(None),
            CachedSubsystemBytes::Unknown => {}
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read subsystem state", &e))?;
        let table = read_txn
            .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
            .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
        let Some(guard) = table
            .get(cid)
            .map_err(|e| wal_err("get exex_subsystem_state", &e))?
        else {
            rt.chain_cache_mut(cid).subsystem_bytes = CachedSubsystemBytes::Absent;
            return Ok(None);
        };
        let aligned = aligned_from_slice(guard.value());
        let state = decode_verified_subsystem_state(cid, aligned.as_slice())?;
        rt.chain_cache_mut(cid).subsystem_bytes = CachedSubsystemBytes::Present(aligned);
        Ok(Some(state))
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
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        if let Some(pending) = rt.find_pending_block(cid, block_number) {
            if pending.header.block_number != block_number {
                return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                    "stored BlockHeaderRecord height {} != key {block_number}",
                    pending.header.block_number
                )));
            }
            return Ok(Some(pending.header));
        }
        let cache = rt.chain_cache_mut(cid);
        if let Some(header) = cache.get_header(block_number) {
            return Ok(Some(header));
        }
        if cache.headers_complete
            || cache
                .wal_heights
                .as_ref()
                .is_some_and(|heights| !heights.contains(&block_number))
        {
            return Ok(None);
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
        let header: BlockHeaderRecord =
            decode_rkyv_with_scratch(sections.header, "BlockHeaderRecord", &mut rt.decode_scratch)?;
        if header.block_number != block_number {
            return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                "stored BlockHeaderRecord height {} != key {block_number}",
                header.block_number
            )));
        }
        rt.chain_cache_mut(cid).insert_header(header);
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
        let start = from_exclusive.checked_add(1).ok_or_else(|| {
            ExExIndexerError::WalOrCheckpointCorrupt("forward replay height overflow".to_owned())
        })?;
        let count = usize::try_from(to_inclusive.saturating_sub(from_exclusive)).unwrap_or(0);
        let mut out = Vec::with_capacity(count);

        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        let pending = rt.pending_blocks.get(&cid).map_or(&[][..], Vec::as_slice);

        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin read forward deltas", &e))?;
        let wal_tbl = read_txn
            .open_table(EXEX_BLOCK_WAL_TABLE)
            .map_err(|e| wal_err("open exex_block_wal", &e))?;

        if pending
            .first()
            .is_none_or(|f| f.block_number > to_inclusive)
        {
            let mut range = wal_tbl
                .range((cid, start)..=(cid, to_inclusive))
                .map_err(|e| wal_err("range exex_block_wal", &e))?;
            for h in start..=to_inclusive {
                let (k, guard) = range
                    .next()
                    .ok_or_else(|| {
                        ExExIndexerError::WalOrCheckpointCorrupt(format!(
                            "missing WAL bundle for chain {cid} block {h} during warm-restart replay"
                        ))
                    })?
                    .map_err(|e| wal_err("get exex_block_wal", &e))?;
                if k.value().1 != h {
                    return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
                        "missing WAL bundle for chain {cid} block {h} during warm-restart replay"
                    )));
                }
                out.push(decode_forward_entry_with_scratch(
                    chain,
                    h,
                    guard.value(),
                    &mut rt.decode_scratch,
                )?);
            }
            rt.trim_decode_scratch();
            return Ok(out);
        }

        for h in start..=to_inclusive {
            let entry = if let Some(pending_blk) = find_pending_in_slice(pending, h) {
                decode_forward_entry_with_scratch(
                    chain,
                    h,
                    pending_blk.bundle_bytes.as_slice(),
                    &mut rt.decode_scratch,
                )?
            } else {
                let guard = wal_tbl
                    .get((cid, h))
                    .map_err(|e| wal_err("get exex_block_wal", &e))?
                    .ok_or_else(|| {
                        ExExIndexerError::WalOrCheckpointCorrupt(format!(
                            "missing WAL bundle for chain {cid} block {h} during warm-restart replay"
                        ))
                    })?;
                decode_forward_entry_with_scratch(chain, h, guard.value(), &mut rt.decode_scratch)?
            };
            out.push(entry);
        }
        rt.trim_decode_scratch();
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
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        self.ensure_ts_to_block(rt, cid)?;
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
        if let Some(ts_vec) = rt.chains.get(&cid).and_then(|c| c.ts_to_block.as_ref()) {
            let end = ts_vec.partition_point(|&(ts, _)| ts <= timestamp_unix_secs);
            for idx in (0..end).rev() {
                if let Some(&(ts, h)) = ts_vec.get(idx)
                    && anchor_floor.is_none_or(|f| h >= f)
                {
                    if best.is_none_or(|(best_ts, best_h)| {
                        ts > best_ts || (ts == best_ts && h > best_h)
                    }) {
                        best = Some((ts, h));
                    }
                    break;
                }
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
            &mut rt.rkyv_arena.0,
            &anchor_header,
            None,
            None,
            None,
            None,
        )?;
        encode_checkpoint_into(&checkpoint, &mut rt.ckpt_scratch)?;
        if let Some(sub_state) = subsystem_state {
            encode_rkyv_with_arena_into(
                sub_state,
                "ExExSubsystemStateSnapshot",
                &mut rt.subsystem_scratch,
                &mut rt.rkyv_arena.0,
            )?;
        }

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

            if subsystem_state.is_some() {
                let mut sub_tbl = write_txn
                    .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
                    .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
                sub_tbl
                    .insert(cid, rt.subsystem_scratch.as_slice())
                    .map_err(|e| wal_err("insert genesis subsystem state", &e))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| wal_err("commit genesis txn", &e))?;

        let sub_slice_present = subsystem_state.is_some();
        {
            let bits = rt.initial_empty_bits;
            let cache = rt
                .chains
                .entry(cid)
                .or_insert_with(|| ChainWalCache::new(bits));
            cache.record_block(anchor_header);
            if sub_slice_present {
                cache.store_subsystem_slice(rt.subsystem_scratch.as_slice());
            }
        }
        rt.durable_finished_heights
            .insert(cid, checkpoint.finished_height);
        rt.unflushed_commits.insert(cid, 0);
        store_cached_checkpoint(&mut rt.checkpoints, &checkpoint);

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
        self.commit_block_internal(input, CommitDurabilityOverride::UsePolicy, subsystem_state)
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
        let (ckpt, barrier_opt) = self.commit_block_internal(
            input,
            CommitDurabilityOverride::ForceImmediate,
            subsystem_state,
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

        let mut updated_ckpts: Vec<(u64, ExExCheckpoint, Option<WalPruneOutcome>)> =
            Vec::with_capacity(dirty_cids.len());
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
                updated_ckpts.push((cid, flushed, prune_rec));
            }
        }
        write_txn
            .commit()
            .map_err(|e| wal_err("commit flush_all_durable txn", &e))?;

        for (cid, flushed, prune_rec) in updated_ckpts {
            finalize_flushed_runtime(rt, cid, &flushed, self.max_undo_depth, prune_rec);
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
        let cid = chain.chain_id().0;
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
        let Some(existing) = rt.checkpoints.get(&cid) else {
            return Ok(None);
        };
        let mut flushed = copy_checkpoint(existing);
        let unflushed = rt.unflushed_commits.get(&cid).copied().unwrap_or(0);
        let has_pending = rt.pending_blocks.get(&cid).is_some_and(|v| !v.is_empty());
        if unflushed == 0 && !has_pending && flushed.finished_height == flushed.block_number {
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

        let prune_rec = self.commit_flushed_checkpoint_txn(rt, cid, &flushed, "flush_durable")?;
        finalize_flushed_runtime(rt, cid, &flushed, self.max_undo_depth, prune_rec);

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
    ) -> Result<Option<WalPruneOutcome>, ExExIndexerError> {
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
        write_txn
            .commit()
            .map_err(|e| wal_err(&format!("commit {label} txn"), &e))?;
        Ok(prune_rec)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single atomic ACID 4-table redb commit with cached checkpoint continuity check, direct single-key pruning, and GroupCommit barrier safety"
    )]
    fn commit_block_internal(
        &self,
        input: &WalBlockCommitInput<'_>,
        durability_override: CommitDurabilityOverride,
        subsystem_state: Option<&ExExSubsystemStateSnapshot>,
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
            &mut rt.rkyv_arena.0,
            &input.header,
            Some(input.pool_undo),
            disc_opt,
            bridge_opt,
            proto_opt,
        )?;
        if let Some(sub_state) = subsystem_state {
            encode_rkyv_with_arena_into(
                sub_state,
                "ExExSubsystemStateSnapshot",
                &mut rt.subsystem_scratch,
                &mut rt.rkyv_arena.0,
            )?;
        }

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
                    header: input.header,
                    bundle_bytes,
                });
            if subsystem_state.is_some() {
                store_aligned_map_slice(
                    &mut rt.pending_subsystem_state,
                    cid,
                    rt.subsystem_scratch.as_slice(),
                );
            }
            rt.unflushed_commits.insert(cid, pending_after);
            store_cached_checkpoint(&mut rt.checkpoints, &next_ckpt);
            return Ok((next_ckpt, None));
        }

        encode_checkpoint_into(&next_ckpt, &mut rt.ckpt_scratch)?;

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin commit_block txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set durability", &e))?;

        let anchor_floor = h.checked_sub(self.max_undo_depth);
        let sub_source = if subsystem_state.is_some() {
            SubsystemWriteSource::Scratch
        } else {
            SubsystemWriteSource::PendingOnly
        };
        let prune_outcome = {
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;

            flush_pending_blocks_into_tables(rt, cid, anchor_floor, &mut wal_tbl, &mut ts_tbl)?;
            wal_tbl
                .insert((cid, h), rt.bundle_scratch.as_slice())
                .map_err(|e| wal_err("insert exex_block_wal", &e))?;
            ts_tbl
                .insert((cid, input.header.timestamp), h)
                .map_err(|e| wal_err("insert exex_ts_to_block", &e))?;
            ckpts
                .insert(cid, rt.ckpt_scratch.as_slice())
                .map_err(|e| wal_err("insert exex_checkpoints", &e))?;
            write_optional_subsystem_row(&write_txn, rt, cid, sub_source)?;
            prune_chain_if_needed(rt, cid, anchor_floor, &mut wal_tbl, &mut ts_tbl)?
        };

        // Durability barrier: FinishedHeightBarrier is minted strictly AFTER commit() succeeds on
        // a Durability::Immediate transaction!
        write_txn
            .commit()
            .map_err(|e| wal_err("commit_block_atomic", &e))?;

        finalize_durable_commit_runtime(
            rt,
            cid,
            &next_ckpt,
            self.max_undo_depth,
            core::iter::once(input.header),
            sub_source,
            prune_outcome,
        );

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
    #[expect(
        clippy::too_many_lines,
        reason = "single atomic multi-block ACID 4-table redb commit with upfront fail-closed continuity validation and single-txn pruning"
    )]
    pub fn commit_blocks_batch_atomic_with_subsystem_state(
        &self,
        inputs: &[WalBlockCommitInput<'_>],
        subsystem_state: Option<&ExExSubsystemStateSnapshot>,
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
                subsystem_state,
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

        encode_checkpoint_into(&next_ckpt, &mut rt.ckpt_scratch)?;
        if let Some(sub_state) = subsystem_state {
            encode_rkyv_with_arena_into(
                sub_state,
                "ExExSubsystemStateSnapshot",
                &mut rt.subsystem_scratch,
                &mut rt.rkyv_arena.0,
            )?;
        }

        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| wal_err("begin commit_blocks_batch txn", &e))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| wal_err("set immediate durability", &e))?;

        let anchor_floor = last.header.block_number.checked_sub(self.max_undo_depth);
        let sub_source = if subsystem_state.is_some() {
            SubsystemWriteSource::Scratch
        } else {
            SubsystemWriteSource::PendingOnly
        };
        let prune_outcome = {
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;

            flush_pending_blocks_into_tables(rt, cid, anchor_floor, &mut wal_tbl, &mut ts_tbl)?;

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
                    &mut rt.rkyv_arena.0,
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
            write_optional_subsystem_row(&write_txn, rt, cid, sub_source)?;
            prune_chain_if_needed(rt, cid, anchor_floor, &mut wal_tbl, &mut ts_tbl)?
        };

        write_txn
            .commit()
            .map_err(|e| wal_err("commit_blocks_batch_atomic", &e))?;

        finalize_durable_commit_runtime(
            rt,
            cid,
            &next_ckpt,
            self.max_undo_depth,
            inputs.iter().map(|i| i.header),
            sub_source,
            prune_outcome,
        );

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
        let prune_rec = self.commit_flushed_checkpoint_txn(rt, cid, &ckpt, "watchlist_revision")?;
        finalize_flushed_runtime(rt, cid, &ckpt, self.max_undo_depth, prune_rec);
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
            self.commit_flushed_checkpoint_txn(rt, cid, &ckpt, "persist_snapshot_file")?;
        finalize_flushed_runtime(rt, cid, &ckpt, self.max_undo_depth, prune_rec);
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
    #[expect(
        clippy::too_many_lines,
        reason = "read-only revert validation with cached ancestor check, pending fast path, and single range cursor scan"
    )]
    pub fn prepare_revert_blocks(
        &self,
        chain: Chain,
        target_block_number: u64,
        expected_target_hash: B256,
    ) -> Result<WalRevertPlan, ExExIndexerError> {
        let cid = chain.chain_id().0;
        let mut rt_guard = self.runtime.lock();
        let rt = &mut *rt_guard;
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

        let pending = rt.pending_blocks.get(&cid).map_or(&[][..], Vec::as_slice);
        let cached_restored = find_pending_in_slice(pending, target_block_number)
            .map(|blk| blk.header)
            .or_else(|| {
                rt.chains
                    .get(&cid)
                    .and_then(|c| c.get_header(target_block_number))
            });
        if let Some(restored_header) = cached_restored {
            let restored_header = verify_ancestor_hash(
                chain,
                target_block_number,
                restored_header,
                expected_target_hash,
            )?;
            if reorg_depth == 0 {
                return Ok(WalRevertPlan {
                    prev_checkpoint: prev_ckpt,
                    entries_desc: Vec::new(),
                    restored_header,
                });
            }
        }

        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| wal_err("begin prepare_revert_blocks txn", &e))?;
        let wal_tbl = read_txn
            .open_table(EXEX_BLOCK_WAL_TABLE)
            .map_err(|e| wal_err("open exex_block_wal", &e))?;

        let restored_header = if let Some(hdr) = cached_restored {
            hdr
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
            let hdr: BlockHeaderRecord = decode_rkyv_with_scratch(
                sections.header,
                "BlockHeaderRecord",
                &mut rt.decode_scratch,
            )?;
            verify_ancestor_hash(chain, target_block_number, hdr, expected_target_hash)?
        };

        let capacity = usize::try_from(reorg_depth).unwrap_or(0);
        let mut entries_desc = Vec::with_capacity(capacity);
        let mut cursor = prev_ckpt.block_number;
        if pending.is_empty() && reorg_depth > 0 {
            let range_start = target_block_number.saturating_add(1);
            let mut range = wal_tbl
                .range((cid, range_start)..=(cid, prev_ckpt.block_number))
                .map_err(|e| wal_err("range exex_block_wal", &e))?;
            while cursor > target_block_number {
                let Some(item) = range.next_back() else {
                    return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
                        chain,
                        block_number: cursor,
                    });
                };
                let (k, guard) = item.map_err(|e| wal_err("get reverted wal bundle", &e))?;
                if k.value().1 != cursor {
                    return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
                        chain,
                        block_number: cursor,
                    });
                }
                entries_desc.push(decode_revert_entry_with_scratch(
                    chain,
                    cursor,
                    self.aux_policy,
                    guard.value(),
                    &mut rt.decode_scratch,
                )?);
                cursor = cursor.saturating_sub(1);
            }
            rt.trim_decode_scratch();
            return Ok(WalRevertPlan {
                prev_checkpoint: prev_ckpt,
                entries_desc,
                restored_header,
            });
        }
        while cursor > target_block_number {
            let entry = if let Some(pending_blk) = find_pending_in_slice(pending, cursor) {
                decode_revert_entry_with_scratch(
                    chain,
                    cursor,
                    self.aux_policy,
                    pending_blk.bundle_bytes.as_slice(),
                    &mut rt.decode_scratch,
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
                decode_revert_entry_with_scratch(
                    chain,
                    cursor,
                    self.aux_policy,
                    guard.value(),
                    &mut rt.decode_scratch,
                )?
            };
            entries_desc.push(entry);
            cursor = cursor.saturating_sub(1);
        }
        rt.trim_decode_scratch();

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
            encode_rkyv_with_arena_into(
                sub_state,
                "ExExSubsystemStateSnapshot",
                &mut rt.subsystem_scratch,
                &mut rt.rkyv_arena.0,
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

        let surviving_anchor_floor = target_block_number.checked_sub(self.max_undo_depth);
        let (bundle, heights_to_remove, actually_removed_ts) = {
            let mut ckpts = write_txn
                .open_table(EXEX_CHECKPOINTS_TABLE)
                .map_err(|e| wal_err("open exex_checkpoints", &e))?;
            let mut wal_tbl = write_txn
                .open_table(EXEX_BLOCK_WAL_TABLE)
                .map_err(|e| wal_err("open exex_block_wal", &e))?;
            let mut ts_tbl = write_txn
                .open_table(EXEX_TS_TO_BLOCK_TABLE)
                .map_err(|e| wal_err("open exex_ts_to_block", &e))?;

            let pending = rt.pending_blocks.get(&cid).map_or(&[][..], Vec::as_slice);
            let capacity = usize::try_from(reorg_depth).unwrap_or(0);
            let mut entries_desc = Vec::with_capacity(capacity);
            let mut heights_to_remove = Vec::with_capacity(capacity);
            let mut reverted_timestamps = Vec::with_capacity(capacity);

            let restored_header: BlockHeaderRecord =
                if let Some(pending_blk) = find_pending_in_slice(pending, target_block_number) {
                    verify_ancestor_hash(
                        chain,
                        target_block_number,
                        pending_blk.header,
                        expected_target_hash,
                    )?
                } else if let Some(hdr) = rt
                    .chains
                    .get(&cid)
                    .and_then(|c| c.get_header(target_block_number))
                {
                    verify_ancestor_hash(chain, target_block_number, hdr, expected_target_hash)?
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
                    let hdr: BlockHeaderRecord = decode_rkyv_with_scratch(
                        sections.header,
                        "BlockHeaderRecord",
                        &mut rt.decode_scratch,
                    )?;
                    verify_ancestor_hash(chain, target_block_number, hdr, expected_target_hash)?
                };

            let mut cursor = prev_ckpt.block_number;
            while cursor > target_block_number {
                let entry = if let Some(pending_blk) = find_pending_in_slice(pending, cursor) {
                    decode_revert_entry_with_scratch(
                        chain,
                        cursor,
                        self.aux_policy,
                        pending_blk.bundle_bytes.as_slice(),
                        &mut rt.decode_scratch,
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
                    let decoded = decode_revert_entry_with_scratch(
                        chain,
                        cursor,
                        self.aux_policy,
                        guard.value(),
                        &mut rt.decode_scratch,
                    )?;
                    heights_to_remove.push(cursor);
                    decoded
                };

                reverted_timestamps.push(entry.header.timestamp);
                entries_desc.push(entry);
                cursor = cursor.saturating_sub(1);
            }
            rt.trim_decode_scratch();

            // Persist any surviving buffered GroupCommit blocks `<= target_block_number` into
            // `redb` so the surviving ancestor chain is 100% durable on disk.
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
            for &h in &heights_to_remove {
                let _ = wal_tbl
                    .remove((cid, h))
                    .map_err(|e| wal_err("remove exex_block_wal", &e))?;
            }
            let mut actually_removed_ts = Vec::with_capacity(reverted_timestamps.len());
            for ts in reverted_timestamps {
                let should_remove = ts_tbl
                    .get((cid, ts))
                    .map_err(|e| wal_err("get reverted ts_to_block", &e))?
                    .is_some_and(|blk_guard| blk_guard.value() > target_block_number);
                if should_remove {
                    let _ = ts_tbl
                        .remove((cid, ts))
                        .map_err(|e| wal_err("remove exex_ts_to_block", &e))?;
                    actually_removed_ts.push(ts);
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
            encode_checkpoint_into(&next_ckpt, &mut rt.ckpt_scratch)?;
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
            }

            (
                WalRevertBundle {
                    entries_desc,
                    restored_header,
                    checkpoint: next_ckpt,
                },
                heights_to_remove,
                actually_removed_ts,
            )
        };

        write_txn
            .commit()
            .map_err(|e| wal_err("commit revert_blocks_atomic", &e))?;

        let pending = rt.pending_blocks.remove(&cid);
        rt.pending_subsystem_state.remove(&cid);
        {
            let bits = rt.initial_empty_bits;
            let cache = rt
                .chains
                .entry(cid)
                .or_insert_with(|| ChainWalCache::new(bits));
            if let Some(ref blocks) = pending {
                for blk in blocks {
                    if blk.block_number <= target_block_number
                        && surviving_anchor_floor.is_none_or(|f| blk.block_number >= f)
                    {
                        cache.record_block(blk.header);
                    }
                }
            }
            for &h in &heights_to_remove {
                if let Some(heights) = &mut cache.wal_heights {
                    heights.remove(&h);
                }
                cache.remove_header(h);
            }
            for ts in actually_removed_ts {
                cache.remove_ts(ts);
            }
            cache.insert_ts(
                bundle.restored_header.timestamp,
                bundle.restored_header.block_number,
            );
            cache.insert_header(bundle.restored_header);
            if subsystem_state.is_some() {
                cache.store_subsystem_slice(rt.subsystem_scratch.as_slice());
            }
        }
        if let Some(blocks) = pending {
            rt.recycle_pending_blocks(blocks);
        }
        rt.durable_finished_heights
            .insert(cid, bundle.checkpoint.finished_height);
        rt.unflushed_commits.insert(cid, 0);
        store_cached_checkpoint(&mut rt.checkpoints, &bundle.checkpoint);
        Ok(bundle)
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

fn load_runtime_from_tables<W, T, C, S>(
    runtime: &mut WalRuntimeState,
    wal_tbl: &W,
    ts_tbl: &T,
    ckpts: &C,
    sub_tbl: &S,
) -> Result<(), ExExIndexerError>
where
    W: ReadableTableMetadata,
    T: ReadableTableMetadata,
    C: ReadableTable<u64, &'static [u8]>,
    S: ReadableTableMetadata,
{
    let mut empty_bits = 0u8;
    if wal_tbl.is_empty().map_err(|e| wal_err("empty wal", &e))? {
        empty_bits |= EMPTY_WAL_BIT;
    }
    if ts_tbl.is_empty().map_err(|e| wal_err("empty ts", &e))? {
        empty_bits |= EMPTY_TS_BIT;
    }
    if sub_tbl.is_empty().map_err(|e| wal_err("empty sub", &e))? {
        empty_bits |= EMPTY_SUB_BIT;
    }
    runtime.initial_empty_bits = empty_bits;
    for entry in ckpts
        .iter()
        .map_err(|e| wal_err("iter exex_checkpoints", &e))?
    {
        let (cid_guard, val_guard) = entry.map_err(|e| wal_err("read init checkpoint", &e))?;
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
    Ok(())
}

fn upsert_sorted_deque<T>(deque: &mut VecDeque<T>, item: T, key: impl Fn(&T) -> u64) {
    let k = key(&item);
    if deque.back().is_none_or(|last| k > key(last)) {
        deque.push_back(item);
    } else if let Some(last) = deque.back_mut()
        && key(last) == k
    {
        *last = item;
    } else {
        match deque.binary_search_by_key(&k, &key) {
            Ok(idx) => {
                if let Some(slot) = deque.get_mut(idx) {
                    *slot = item;
                }
            }
            Err(idx) => deque.insert(idx, item),
        }
    }
}

fn remove_sorted_deque<T>(deque: &mut VecDeque<T>, target: u64, key: impl Fn(&T) -> u64) {
    if deque.front().is_some_and(|first| key(first) == target) {
        let _ = deque.pop_front();
    } else if deque.back().is_some_and(|last| key(last) == target) {
        let _ = deque.pop_back();
    } else if let Ok(idx) = deque.binary_search_by_key(&target, &key) {
        let _ = deque.remove(idx);
    }
}

fn aligned_from_slice(bytes: &[u8]) -> AlignedVec<16> {
    let mut buf = AlignedVec::<16>::with_capacity(bytes.len());
    buf.extend_from_slice(bytes);
    buf
}

fn decode_verified_subsystem_state(
    cid: u64,
    aligned_bytes: &[u8],
) -> Result<ExExSubsystemStateSnapshot, ExExIndexerError> {
    let state: ExExSubsystemStateSnapshot =
        decode_aligned_rkyv(aligned_bytes, "ExExSubsystemStateSnapshot")?;
    if state.chain_id != cid {
        return Err(ExExIndexerError::WalOrCheckpointCorrupt(format!(
            "subsystem state chain_id {} != requested {cid}",
            state.chain_id
        )));
    }
    Ok(state)
}

fn find_pending_in_slice(
    pending: &[PendingWalBlock],
    block_number: u64,
) -> Option<&PendingWalBlock> {
    let idx = pending
        .binary_search_by_key(&block_number, |b| b.block_number)
        .ok()?;
    pending.get(idx)
}

fn verify_ancestor_hash(
    chain: Chain,
    target_block_number: u64,
    header: BlockHeaderRecord,
    expected_target_hash: B256,
) -> Result<BlockHeaderRecord, ExExIndexerError> {
    if header.block_hash.to_b256() != expected_target_hash {
        return Err(ExExIndexerError::OverlayPinContinuityMismatch {
            chain,
            expected_block: target_block_number,
            observed_block: target_block_number,
            expected_parent: header.block_hash.to_b256(),
            observed_parent: expected_target_hash,
        });
    }
    Ok(header)
}

fn store_aligned_map_slice(map: &mut HashMap<u64, AlignedVec<16>>, cid: u64, bytes: &[u8]) {
    if let Some(existing) = map.get_mut(&cid) {
        existing.clear();
        existing.extend_from_slice(bytes);
    } else {
        map.insert(cid, aligned_from_slice(bytes));
    }
}

fn store_cached_checkpoint(checkpoints: &mut HashMap<u64, ExExCheckpoint>, ckpt: &ExExCheckpoint) {
    if let Some(existing) = checkpoints.get_mut(&ckpt.chain_id) {
        existing.block_number = ckpt.block_number;
        existing.block_hash = ckpt.block_hash;
        existing.parent_hash = ckpt.parent_hash;
        existing.state_root = ckpt.state_root;
        existing.reorg_epoch = ckpt.reorg_epoch;
        existing.wal_generation = ckpt.wal_generation;
        existing.finished_height = ckpt.finished_height;
        existing.rkyv_snapshot_file.clear();
        existing
            .rkyv_snapshot_file
            .push_str(ckpt.rkyv_snapshot_file.as_str());
        existing.watchlist_revision = ckpt.watchlist_revision;
    } else {
        checkpoints.insert(ckpt.chain_id, copy_checkpoint(ckpt));
    }
}

fn encode_checkpoint_into(
    ckpt: &ExExCheckpoint,
    dst: &mut AlignedVec<16>,
) -> Result<(), ExExIndexerError> {
    ckpt.encode_rkyv_into(dst)
        .map_err(|err| wal_err("serialize ExExCheckpoint", &err))
}

fn encode_header_no_arena_into(
    header: &BlockHeaderRecord,
    dst: &mut AlignedVec<16>,
) -> Result<(), ExExIndexerError> {
    dst.clear();
    let cap = align_up_16(size_of::<rkyv::Archived<BlockHeaderRecord>>()).unwrap_or(128);
    if dst.capacity() < cap {
        dst.reserve(cap);
    }
    let mut serializer = Serializer::new(&mut *dst, (), ());
    rkyv::api::serialize_using::<_, RkyvError>(header, &mut serializer)
        .map(|_| ())
        .map_err(|err| wal_err("serialize BlockHeaderRecord", &err))
}

fn encode_rkyv_with_arena_into<T>(
    value: &T,
    label: &str,
    dst: &mut AlignedVec<16>,
    arena: &mut Arena,
) -> Result<(), ExExIndexerError>
where
    T: for<'a> RkyvSerialize<
        rkyv::api::high::HighSerializer<&'a mut AlignedVec<16>, ArenaHandle<'a>, RkyvError>,
    >,
{
    dst.clear();
    let mut serializer = Serializer::new(&mut *dst, arena.acquire(), Share::new());
    let res = rkyv::api::serialize_using::<_, RkyvError>(value, &mut serializer)
        .map(|_| ())
        .map_err(|err| {
            ExExIndexerError::WalOrCheckpointCorrupt(format!("serialize {label}: {err}"))
        });
    if arena.capacity() > MAX_RETAINED_WAL_ARENA_BYTES {
        *arena = Arena::new();
    }
    res
}

fn append_optional_rkyv_section<T>(
    bundle: &mut AlignedVec<16>,
    section_scratch: &mut AlignedVec<16>,
    arena: &mut Arena,
    value: Option<&T>,
    label: &str,
) -> Result<u32, ExExIndexerError>
where
    T: for<'a> RkyvSerialize<
        rkyv::api::high::HighSerializer<&'a mut AlignedVec<16>, ArenaHandle<'a>, RkyvError>,
    >,
{
    let Some(val) = value else {
        return Ok(0);
    };
    encode_rkyv_with_arena_into(val, label, section_scratch, arena)?;
    let len = u32::try_from(section_scratch.len()).map_err(|_| {
        ExExIndexerError::WalOrCheckpointCorrupt(format!("{label} exceeds u32::MAX"))
    })?;
    bundle.extend_from_slice(section_scratch.as_slice());
    pad_to_16(bundle);
    Ok(len)
}

#[expect(
    clippy::too_many_arguments,
    reason = "packs 1-5 optional WAL sections into a single 16-byte-aligned bundle buffer"
)]
fn encode_wal_bundle_into(
    bundle: &mut AlignedVec<16>,
    section_scratch: &mut AlignedVec<16>,
    arena: &mut Arena,
    header: &BlockHeaderRecord,
    pool_undo: Option<&PoolBlockUndoRecord>,
    discovery_undo: Option<&DiscoveryBlockUndo>,
    bridge_undo: Option<&BridgeBlockUndo>,
    protocol_undo: Option<&ProtocolBlockUndo>,
) -> Result<(), ExExIndexerError> {
    bundle.clear();
    bundle.resize(WAL_BUNDLE_HEADER_LEN, 0u8);

    // Section 0: BlockHeaderRecord (mandatory; fixed POD, zero-Arena serialize)
    encode_header_no_arena_into(header, section_scratch)?;
    let len_header = u32::try_from(section_scratch.len()).map_err(|_| {
        ExExIndexerError::WalOrCheckpointCorrupt("BlockHeaderRecord exceeds u32::MAX".to_owned())
    })?;
    bundle.extend_from_slice(section_scratch.as_slice());
    pad_to_16(bundle);

    let len_pool = append_optional_rkyv_section(
        bundle,
        section_scratch,
        arena,
        pool_undo,
        "PoolBlockUndoRecord",
    )?;
    let len_disc = append_optional_rkyv_section(
        bundle,
        section_scratch,
        arena,
        discovery_undo,
        "DiscoveryBlockUndo",
    )?;
    let len_bridge = append_optional_rkyv_section(
        bundle,
        section_scratch,
        arena,
        bridge_undo,
        "BridgeBlockUndo",
    )?;
    let len_proto = append_optional_rkyv_section(
        bundle,
        section_scratch,
        arena,
        protocol_undo,
        "ProtocolBlockUndo",
    )?;

    // Patch 32-byte header
    let hdr_fields = [
        WAL_BUNDLE_MAGIC,
        len_header.to_le_bytes(),
        len_pool.to_le_bytes(),
        len_disc.to_le_bytes(),
        len_bridge.to_le_bytes(),
        len_proto.to_le_bytes(),
    ];
    for (dst_chunk, src_chunk) in bundle
        .as_mut_slice()
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(hdr_fields)
    {
        *dst_chunk = src_chunk;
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

fn decode_forward_entry_with_scratch(
    chain: Chain,
    expected_height: u64,
    bytes: &[u8],
    scratch: &mut AlignedVec<16>,
) -> Result<(BlockHeaderRecord, PoolBlockUndoRecord), ExExIndexerError> {
    let sections = parse_wal_bundle_sections(bytes)?;
    let header: BlockHeaderRecord =
        decode_rkyv_with_scratch(sections.header, "BlockHeaderRecord", scratch)?;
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
    let pool_undo: PoolBlockUndoRecord =
        decode_rkyv_with_scratch(pool_slice, "PoolBlockUndoRecord", scratch)?;
    if pool_undo.pre_block_snapshot_rkyv.is_none() && pool_undo.aux_delta_rkyv.is_empty() {
        return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
            chain,
            block_number: expected_height,
        });
    }
    Ok((header, pool_undo))
}

fn decode_revert_entry_with_scratch(
    chain: Chain,
    cursor: u64,
    aux_policy: AuxDeltaPresencePolicy,
    bytes: &[u8],
    scratch: &mut AlignedVec<16>,
) -> Result<WalBlockRevertEntry, ExExIndexerError> {
    let sections = parse_wal_bundle_sections(bytes)?;
    let header: BlockHeaderRecord =
        decode_rkyv_with_scratch(sections.header, "BlockHeaderRecord", scratch)?;
    let Some(pool_slice) = sections.pool_undo else {
        return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
            chain,
            block_number: cursor,
        });
    };
    let pool_undo: PoolBlockUndoRecord =
        decode_rkyv_with_scratch(pool_slice, "PoolBlockUndoRecord", scratch)?;
    if aux_policy == AuxDeltaPresencePolicy::RequirePresent && pool_undo.aux_delta_rkyv.is_empty() {
        return Err(ExExIndexerError::UndoJournalAuxDeltaMissing {
            chain,
            block_number: cursor,
        });
    }
    let discovery_undo = match sections.discovery_undo {
        Some(slice) => decode_rkyv_with_scratch(slice, "DiscoveryBlockUndo", scratch)?,
        None => DiscoveryBlockUndo {
            block_number: cursor,
            ..DiscoveryBlockUndo::default()
        },
    };
    let bridge_undo = match sections.bridge_undo {
        Some(slice) => decode_rkyv_with_scratch(slice, "BridgeBlockUndo", scratch)?,
        None => BridgeBlockUndo {
            block_number: cursor,
            prev_block_number: pool_undo.prev_header.block_number,
            prev_block_hash: pool_undo.prev_header.block_hash,
            corridor_diffs: Vec::new(),
            message_diffs: Vec::new(),
        },
    };
    let protocol_undo = match sections.protocol_undo {
        Some(slice) => decode_rkyv_with_scratch(slice, "ProtocolBlockUndo", scratch)?,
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

#[derive(Debug)]
struct WalPruneOutcome {
    prune_floor: u64,
    ran_initial: bool,
    removed_timestamps: SmallVec<[u64; 8]>,
}

fn flush_pending_blocks_into_tables(
    rt: &WalRuntimeState,
    cid: u64,
    anchor_floor: Option<u64>,
    wal_tbl: &mut redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_tbl: &mut redb::Table<'_, (u64, u64), u64>,
) -> Result<(), ExExIndexerError> {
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
    Ok(())
}

fn write_optional_subsystem_row(
    write_txn: &redb::WriteTransaction,
    rt: &WalRuntimeState,
    cid: u64,
    sub_source: SubsystemWriteSource,
) -> Result<(), ExExIndexerError> {
    let bytes = match sub_source {
        SubsystemWriteSource::Scratch => Some(rt.subsystem_scratch.as_slice()),
        SubsystemWriteSource::PendingOnly => rt
            .pending_subsystem_state
            .get(&cid)
            .map(AlignedVec::as_slice),
    };
    if let Some(slice) = bytes {
        let mut sub_tbl = write_txn
            .open_table(EXEX_SUBSYSTEM_STATE_TABLE)
            .map_err(|e| wal_err("open exex_subsystem_state", &e))?;
        sub_tbl
            .insert(cid, slice)
            .map_err(|e| wal_err("insert exex_subsystem_state", &e))?;
    }
    Ok(())
}

fn prune_chain_if_needed(
    rt: &mut WalRuntimeState,
    cid: u64,
    anchor_floor: Option<u64>,
    wal_tbl: &mut redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_tbl: &mut redb::Table<'_, (u64, u64), u64>,
) -> Result<Option<WalPruneOutcome>, ExExIndexerError> {
    let Some(prune_floor) = anchor_floor.and_then(|a| a.checked_sub(1)) else {
        return Ok(None);
    };
    let prune_mode = if rt.initial_prune_done.contains(&cid) {
        WalPruneMode::Incremental {
            prev_pruned: rt.last_pruned_height.get(&cid).copied(),
        }
    } else {
        WalPruneMode::InitialRange
    };
    let cached = rt.chains.get(&cid);
    let outcome = prune_wal_and_ts_tables(
        wal_tbl,
        ts_tbl,
        cid,
        prune_floor,
        prune_mode,
        cached,
        &mut rt.section_scratch,
    )?;
    Ok(Some(outcome))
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
) -> Result<Option<WalPruneOutcome>, ExExIndexerError> {
    let anchor_floor = ckpt.block_number.checked_sub(max_undo_depth);
    flush_pending_blocks_into_tables(rt, cid, anchor_floor, wal_tbl, ts_tbl)?;
    if let Some(sub_bytes) = rt.pending_subsystem_state.get(&cid) {
        sub_tbl
            .insert(cid, sub_bytes.as_slice())
            .map_err(|e| wal_err("flush exex_subsystem_state", &e))?;
    }
    encode_checkpoint_into(ckpt, &mut rt.ckpt_scratch)?;
    ckpts
        .insert(cid, rt.ckpt_scratch.as_slice())
        .map_err(|e| wal_err("update exex_checkpoints", &e))?;
    prune_chain_if_needed(rt, cid, anchor_floor, wal_tbl, ts_tbl)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubsystemWriteSource {
    Scratch,
    PendingOnly,
}

fn finalize_flushed_runtime(
    rt: &mut WalRuntimeState,
    cid: u64,
    ckpt: &ExExCheckpoint,
    max_undo_depth: u64,
    prune_rec: Option<WalPruneOutcome>,
) {
    finalize_durable_commit_runtime(
        rt,
        cid,
        ckpt,
        max_undo_depth,
        core::iter::empty(),
        SubsystemWriteSource::PendingOnly,
        prune_rec,
    );
}

fn finalize_durable_commit_runtime(
    rt: &mut WalRuntimeState,
    cid: u64,
    ckpt: &ExExCheckpoint,
    max_undo_depth: u64,
    committed_headers: impl IntoIterator<Item = BlockHeaderRecord>,
    sub_source: SubsystemWriteSource,
    prune_rec: Option<WalPruneOutcome>,
) {
    let anchor_floor = ckpt.block_number.checked_sub(max_undo_depth);
    let pending = rt.pending_blocks.remove(&cid);
    let pending_sub = rt.pending_subsystem_state.remove(&cid);
    {
        let bits = rt.initial_empty_bits;
        let cache = rt
            .chains
            .entry(cid)
            .or_insert_with(|| ChainWalCache::new(bits));
        if let Some(ref blocks) = pending {
            for blk in blocks {
                if anchor_floor.is_none_or(|f| blk.block_number >= f) {
                    cache.record_block(blk.header);
                }
            }
        }
        for hdr in committed_headers {
            cache.record_block(hdr);
        }
        match sub_source {
            SubsystemWriteSource::Scratch => {
                cache.store_subsystem_slice(rt.subsystem_scratch.as_slice());
            }
            SubsystemWriteSource::PendingOnly => {
                if let Some(sub_buf) = pending_sub {
                    cache.subsystem_bytes = CachedSubsystemBytes::Present(sub_buf);
                }
            }
        }
        if let Some(ref outcome) = prune_rec {
            cache.apply_prune(outcome);
        }
    }
    if let Some(blocks) = pending {
        rt.recycle_pending_blocks(blocks);
    }
    if let Some(outcome) = prune_rec {
        if outcome.ran_initial {
            rt.initial_prune_done.insert(cid);
        }
        rt.last_pruned_height.insert(cid, outcome.prune_floor);
    }
    rt.durable_finished_heights
        .insert(cid, ckpt.finished_height);
    rt.unflushed_commits.insert(cid, 0);
    store_cached_checkpoint(&mut rt.checkpoints, ckpt);
}

fn prune_wal_and_ts_tables(
    wal_tbl: &mut redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_tbl: &mut redb::Table<'_, (u64, u64), u64>,
    cid: u64,
    prune_floor: u64,
    mode: WalPruneMode,
    cached: Option<&ChainWalCache>,
    section_scratch: &mut AlignedVec<16>,
) -> Result<WalPruneOutcome, ExExIndexerError> {
    let prev_pruned_height = match mode {
        WalPruneMode::InitialRange => {
            prune_u64_keyed_table_inclusive(wal_tbl, cid, prune_floor)?;
            prune_ts_table_by_block_inclusive(ts_tbl, cid, prune_floor)?;
            return Ok(WalPruneOutcome {
                prune_floor,
                ran_initial: true,
                removed_timestamps: SmallVec::new(),
            });
        }
        WalPruneMode::Incremental { prev_pruned } => prev_pruned,
    };
    let start_h = prev_pruned_height.map_or(prune_floor, |p| p.saturating_add(1));
    let mut removed_timestamps = SmallVec::new();
    if start_h > prune_floor {
        return Ok(WalPruneOutcome {
            prune_floor,
            ran_initial: false,
            removed_timestamps,
        });
    }
    for exp_h in start_h..=prune_floor {
        let cached_ts = cached.and_then(|c| c.get_header(exp_h).map(|hdr| hdr.timestamp));
        let removed = wal_tbl
            .remove((cid, exp_h))
            .map_err(|e| wal_err("remove expired wal bundle", &e))?;
        let expired_ts = removed.and_then(|guard| {
            cached_ts
                .or_else(|| extract_bundle_header_timestamp(guard.value(), section_scratch).ok())
        });
        if let Some(ts) = expired_ts {
            let ts_expired = ts_tbl
                .get((cid, ts))
                .map_err(|e| wal_err("get expired ts_to_block", &e))?
                .is_some_and(|blk_guard| blk_guard.value() <= prune_floor);
            if ts_expired {
                let _ = ts_tbl
                    .remove((cid, ts))
                    .map_err(|e| wal_err("remove expired ts_to_block", &e))?;
                removed_timestamps.push(ts);
            }
        }
    }
    Ok(WalPruneOutcome {
        prune_floor,
        ran_initial: false,
        removed_timestamps,
    })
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

fn decode_rkyv_with_scratch<T>(
    bytes: &[u8],
    label: &str,
    scratch: &mut AlignedVec<16>,
) -> Result<T, ExExIndexerError>
where
    T: Archive,
    for<'a> T::Archived: rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>
        + RkyvDeserialize<T, rkyv::api::high::HighDeserializer<RkyvError>>,
{
    if bytes.as_ptr().align_offset(16) == 0 {
        return decode_aligned_rkyv(bytes, label);
    }
    scratch.clear();
    scratch.extend_from_slice(bytes);
    decode_aligned_rkyv(scratch.as_slice(), label)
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

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end cache coherence check across batch commit, duplicate timestamps, GroupCommit, revert, subsystem state, and warm reopen"
    )]
    fn coherent_window_index_matches_reopened_disk_across_prune_revert_and_subsystem_updates() {
        let dir = tempdir().expect("tempdir");
        let wal_path = dir.path().join("exex-cache-coherence.redb");
        let snap_path = dir.path().join("exex-cache-coherence-snap.redb");

        let wal = ExExUndoWal::open(&wal_path)
            .expect("open wal")
            .with_max_undo_depth(8)
            .with_durability_policy(WalDurabilityPolicy::GroupCommit {
                fsync_every_blocks: 5,
            });

        let mut h0 = mk_header(500, 0, 1);
        h0.timestamp = 1_760_000_000;
        let init_sub = ExExSubsystemStateSnapshot {
            chain_id: Chain::Base.chain_id().0,
            block_number: 500,
            block_hash: h0.block_hash,
            ..ExExSubsystemStateSnapshot::default()
        };
        let _ = wal
            .commit_genesis_checkpoint_with_subsystem_state(
                Chain::Base,
                h0,
                "snap-500.rkyv",
                1,
                Some(&init_sub),
            )
            .expect("genesis");
        assert_eq!(wal.wal_block_len(Chain::Base).expect("wal_len 0"), 1);
        assert_eq!(wal.ts_to_block_len(Chain::Base).expect("ts_len 0"), 1);
        assert_eq!(
            wal.load_subsystem_state(Chain::Base).expect("sub 0"),
            Some(init_sub)
        );
        assert!(
            wal.load_checkpoint(Chain::EthereumMainnet)
                .expect("other chain ckpt")
                .is_none(),
            "uninitialized chain must report None checkpoint"
        );
        assert!(
            wal.load_subsystem_state(Chain::EthereumMainnet)
                .expect("other chain sub")
                .is_none(),
            "uninitialized chain must report None subsystem state"
        );

        let mut headers = vec![h0];
        let mut prev = h0;
        for step in 1u64..=14u64 {
            let bn = 500u64.saturating_add(step);
            let mut h = mk_header(
                bn,
                u8::try_from(step % 250).unwrap_or(1),
                u8::try_from(step.saturating_add(1) % 250).unwrap_or(2),
            );
            // Share timestamps across pairs of 200ms blocks to test duplicate-ts coherence.
            h.timestamp = 1_760_000_000u64.saturating_add(step / 2);
            h.parent_hash = prev.block_hash;
            let pool_undo = mk_pool_undo(h, prev);
            let sub = ExExSubsystemStateSnapshot {
                chain_id: Chain::Base.chain_id().0,
                block_number: bn,
                block_hash: h.block_hash,
                ..ExExSubsystemStateSnapshot::default()
            };
            let input = WalBlockCommitInput {
                chain: Chain::Base,
                header: h,
                pool_undo: &pool_undo,
                discovery_undo: &DiscoveryBlockUndo::default(),
                bridge_undo: &BridgeBlockUndo::default(),
                protocol_undo: &ProtocolBlockUndo::default(),
                rkyv_snapshot_file: "snap.rkyv",
                watchlist_revision: 3,
            };
            let _ = wal
                .commit_block_with_policy_and_subsystem_state(&input, Some(&sub))
                .expect("commit");
            headers.push(h);
            prev = h;
        }

        // Blocks 511..=514 are still buffered (pending); verify pending + durable reads & forward replay.
        assert_eq!(wal.wal_block_len(Chain::Base).expect("pending wal_len"), 9);
        let fwd = wal
            .load_forward_pool_deltas(Chain::Base, 510, 514)
            .expect("pending forward replay");
        assert_eq!(fwd.len(), 4);
        assert_eq!(fwd.first().map(|(h, _)| h.block_number), Some(511));
        assert_eq!(fwd.last().map(|(h, _)| h.block_number), Some(514));
        assert_eq!(
            wal.load_block_header(Chain::Base, 513).expect("hdr 513"),
            headers.get(13).copied()
        );
        assert_eq!(
            wal.load_subsystem_state(Chain::Base)
                .expect("pending sub")
                .map(|s| s.block_number),
            Some(514)
        );

        // Flush durable, then revert 514 -> 511 (crossing duplicate timestamp boundary).
        let _ = wal.flush_durable(Chain::Base).expect("flush");
        let target_hdr = headers.get(11).copied().expect("hdr 511");
        let rev_sub = ExExSubsystemStateSnapshot {
            chain_id: Chain::Base.chain_id().0,
            block_number: 511,
            block_hash: target_hdr.block_hash,
            ..ExExSubsystemStateSnapshot::default()
        };
        let plan = wal
            .prepare_revert_blocks(Chain::Base, 511, target_hdr.block_hash.to_b256())
            .expect("prepare revert");
        assert_eq!(plan.entries_desc.len(), 3);
        let _ = wal
            .revert_blocks_atomic_with_subsystem_state(
                Chain::Base,
                511,
                target_hdr.block_hash.to_b256(),
                "snap-511.rkyv",
                Some(&rev_sub),
            )
            .expect("revert");

        // Snapshot disk image and confirm EVERY cached read matches a fresh warm-reopened WAL bit-for-bit!
        std::fs::copy(&wal_path, &snap_path).expect("copy db");
        let reopened = ExExUndoWal::open(&snap_path)
            .expect("reopen")
            .with_max_undo_depth(8);

        assert_eq!(
            wal.wal_block_len(Chain::Base).expect("live wal_len"),
            reopened.wal_block_len(Chain::Base).expect("re wal_len")
        );
        assert_eq!(
            wal.ts_to_block_len(Chain::Base).expect("live ts_len"),
            reopened.ts_to_block_len(Chain::Base).expect("re ts_len")
        );
        assert_eq!(
            wal.load_subsystem_state(Chain::Base).expect("live sub"),
            reopened.load_subsystem_state(Chain::Base).expect("re sub")
        );
        for h in 500u64..=515u64 {
            assert_eq!(
                wal.load_block_header(Chain::Base, h).expect("live hdr"),
                reopened.load_block_header(Chain::Base, h).expect("re hdr")
            );
        }
        for ts_off in 0u64..=10u64 {
            let ts = 1_760_000_000u64.saturating_add(ts_off);
            assert_eq!(
                wal.block_at_or_before_timestamp(Chain::Base, ts)
                    .expect("live ts"),
                reopened
                    .block_at_or_before_timestamp(Chain::Base, ts)
                    .expect("re ts")
            );
        }
        // Re-querying reopened WAL exercises warm-populated lazy caches too.
        assert_eq!(
            wal.wal_block_len(Chain::Base).expect("live wal_len 2"),
            reopened.wal_block_len(Chain::Base).expect("re wal_len 2")
        );
        assert_eq!(
            wal.ts_to_block_len(Chain::Base).expect("live ts_len 2"),
            reopened.ts_to_block_len(Chain::Base).expect("re ts_len 2")
        );
    }
}

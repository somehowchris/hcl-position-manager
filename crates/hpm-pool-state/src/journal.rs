//! Pure-Rust ACID `redb` journal storing canonical block headers, timestamp->block indices,
//! and reversible per-block pool deltas for instant L1/L2 reorg rollback (`SPEC-06 §3.5`).

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use hashbrown::HashMap;
use hpm_domain::Chain;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::ids::{B256Bytes, PoolKindTag, PoolStateError, U256Bytes};
use crate::snapshot::{PoolSnapshot, SnapshotHandle};
use crate::soa::{ClmmSoA, UniV2SoA};

mod retention;

pub use retention::{JournalRetention, SnapshotCleanup};

/// `(chain_id, block_number) -> rkyv BlockHeaderRecord`.
const BLOCKS_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("blocks");

/// `(chain_id, block_number) -> rkyv ReversibleBlockDelta`.
const DELTAS_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("block_deltas");

/// `(chain_id, timestamp_unix_secs) -> block_number`.
const TS_TO_BLOCK_TABLE: TableDefinition<'static, (u64, u64), u64> =
    TableDefinition::new("ts_to_block");

/// `chain_id -> rkyv JournalGeneration` recording the latest atomically committed snapshot &
/// journal tip generation.
const GENERATION_TABLE: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("generations");

/// `(chain_id, block_number) -> opaque auxiliary delta bytes` committed atomically in the SAME
/// `redb` ACID write transaction as [`BLOCKS_TABLE`] and [`DELTAS_TABLE`] (`R2-M3`).
const AUX_DELTAS_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("aux_deltas");

/// Policy governing whether every block unwound or replayed by [`RedbJournal`] must carry a
/// committed row in `AUX_DELTAS_TABLE` (`R2-M3`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-variant auxiliary delta presence enforcement policy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuxDeltaPresencePolicy {
    /// Auxiliary rows are optional (for legacy callers using [`RedbJournal::append_block_delta`]).
    Optional,
    /// Every unwound/replayed block MUST have a committed auxiliary row; missing rows fail closed!
    RequirePresent,
}

/// Paired primary and optional atomic auxiliary delta for a single journaled block (`R2-M3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedBlockUnwind {
    /// Primary reversible block delta (`UniV2` & CLMM header state).
    pub delta: ReversibleBlockDelta,
    /// Atomically paired auxiliary delta bytes from `AUX_DELTAS_TABLE`, if present.
    pub aux_bytes: Option<Vec<u8>>,
}

/// Recoverable generation record linking a durably published snapshot file to the committed
/// journal tip under a single ACID `redb` transaction (`SPEC-06 §3.5`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct JournalGeneration {
    /// Monotonically increasing committed generation number (`1, 2, ...`).
    pub generation: u64,
    /// Committed canonical tip block height.
    pub tip_block_number: u64,
    /// Committed canonical tip block hash.
    pub tip_block_hash: B256Bytes,
    /// Published snapshot filename within the configured snapshot directory (empty if in-memory).
    pub snapshot_file: String,
}

/// Stored canonical block header metadata for parent-hash linkage checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BlockHeaderRecord {
    /// Block height.
    pub block_number: u64,
    /// Canonical block hash.
    pub block_hash: B256Bytes,
    /// Parent block hash.
    pub parent_hash: B256Bytes,
    /// State root.
    pub state_root: B256Bytes,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
    /// Block EIP-1559 base fee in wei.
    pub base_fee_per_gas: u128,
}

/// Reversible before/after diff for one `UniV2SoA` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct UniV2Delta {
    /// Row index inside `UniV2SoA`.
    pub row_index: u32,
    /// Pre-block reserve0.
    pub prev_reserve0: u128,
    /// Pre-block reserve1.
    pub prev_reserve1: u128,
    /// Post-block reserve0.
    pub next_reserve0: u128,
    /// Post-block reserve1.
    pub next_reserve1: u128,
}

/// Reversible before/after diff for one `ClmmSoA` row (`UniV3`, `AeroCL`, or `UniV4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ClmmDelta {
    /// Which CLMM table (`UniV3`, `AeroCl`, or `UniV4`).
    pub protocol: PoolKindTag,
    /// Row index inside that CLMM table.
    pub row_index: u32,
    /// Pre-block `sqrtPriceX96`.
    pub prev_sqrt_price_x96: U256Bytes,
    /// Pre-block active tick.
    pub prev_tick: i32,
    /// Pre-block active liquidity.
    pub prev_liquidity: u128,
    /// Post-block `sqrtPriceX96`.
    pub next_sqrt_price_x96: U256Bytes,
    /// Post-block active tick.
    pub next_tick: i32,
    /// Post-block active liquidity.
    pub next_liquidity: u128,
}

/// Complete reversible delta recorded for one mined block (`SPEC-06 §3.5`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ReversibleBlockDelta {
    /// Block number.
    pub block_number: u64,
    /// Block hash.
    pub block_hash: B256Bytes,
    /// Parent block hash.
    pub parent_hash: B256Bytes,
    /// `UniV2` reserve diffs.
    pub uni_v2_deltas: Vec<UniV2Delta>,
    /// CLMM state diffs.
    pub clmm_deltas: Vec<ClmmDelta>,
}

/// ACID embedded `redb` pool-state & reorg rollback journal.
#[derive(Debug)]
pub struct RedbJournal {
    db: Database,
    cleanup_directory: Option<retention::CleanupDirectory>,
    // A scan samples finished resets before reading its pin, then compares against
    // started resets under the writer slot. This also rejects scans begun mid-commit.
    // No scan outlives the open journal, so neither counter needs to be persisted.
    resets_started: AtomicU64,
    resets_finished: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReverseAuxOrder {
    BatchBeforePrimary,
    PerBlockReverse,
}

impl RedbJournal {
    /// Opens or creates a `redb` journal at `path`, atomically initializing any missing tables.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on database creation or table initialization failure.
    pub fn open(path: &Path) -> Result<Self, PoolStateError> {
        let db = Database::create(path).map_err(|e| PoolStateError::Journal(e.to_string()))?;
        match Self::check_tables(&db) {
            Ok(()) => Ok(Self::from_db(db)),
            Err(redb::Error::TableDoesNotExist(_)) => Self::init_tables(db),
            Err(e) => Err(PoolStateError::Journal(e.to_string())),
        }
    }

    // Validate the same types as init_tables without a durable commit on every reopen.
    fn check_tables(db: &Database) -> Result<(), redb::Error> {
        let read_txn = db.begin_read()?;
        read_txn.open_table(BLOCKS_TABLE)?;
        read_txn.open_table(DELTAS_TABLE)?;
        read_txn.open_table(TS_TO_BLOCK_TABLE)?;
        read_txn.open_table(GENERATION_TABLE)?;
        read_txn.open_table(AUX_DELTAS_TABLE)?;
        Ok(())
    }

    /// Opens an ephemeral in-memory `redb` journal backed by [`redb::backends::InMemoryBackend`],
    /// creating zero filesystem entries and performing zero `fsync` syscalls.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on database creation or table initialization failure.
    pub fn open_in_memory() -> Result<Self, PoolStateError> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Self::init_tables(db)
    }

    fn init_tables(db: Database) -> Result<Self, PoolStateError> {
        let write_txn = db
            .begin_write()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        {
            let _ = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let _ = write_txn
                .open_table(DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let _ = write_txn
                .open_table(TS_TO_BLOCK_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let _ = write_txn
                .open_table(GENERATION_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let _ = write_txn
                .open_table(AUX_DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
        }
        write_txn
            .commit()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Ok(Self::from_db(db))
    }

    const fn from_db(db: Database) -> Self {
        Self {
            db,
            cleanup_directory: None,
            resets_started: AtomicU64::new(0),
            resets_finished: AtomicU64::new(0),
        }
    }

    /// Returns the latest committed recoverable [`JournalGeneration`] for `chain`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] or [`PoolStateError::Archive`] on read/decode failure.
    pub fn current_generation(
        &self,
        chain: Chain,
    ) -> Result<Option<JournalGeneration>, PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let table = read_txn
            .open_table(GENERATION_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let Some(guard) = table
            .get(cid)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?
        else {
            return Ok(None);
        };
        Ok(Some(decode_generation(guard.value())?))
    }

    /// Looks up the journaled [`BlockHeaderRecord`] at exact `(chain, block_number)`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`], [`PoolStateError::Archive`], or
    /// [`PoolStateError::JournalIntegrity`] if the stored header disagrees with `block_number`.
    pub fn block_header(
        &self,
        chain: Chain,
        block_number: u64,
    ) -> Result<Option<BlockHeaderRecord>, PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let table = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let Some(guard) = table
            .get((cid, block_number))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?
        else {
            return Ok(None);
        };
        let header = decode_header(guard.value())?;
        if header.block_number != block_number {
            return Err(PoolStateError::JournalIntegrity(format!(
                "stored header block_number {} != key {block_number}",
                header.block_number
            )));
        }
        Ok(Some(header))
    }

    /// Loads all journaled [`BlockHeaderRecord`] entries for `chain` within the inclusive range
    /// `from_block..=to_block` in ascending block-number order using a single `redb` read
    /// transaction.
    ///
    /// Returns an empty vector immediately without scanning when `from_block > to_block`. Any
    /// missing heights (gaps) inside `from_block..=to_block` are omitted.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`], [`PoolStateError::Archive`], or
    /// [`PoolStateError::JournalIntegrity`] if a stored entry violates chain/height bounds or its
    /// archived `block_number` disagrees with its table key.
    pub fn block_headers_range(
        &self,
        chain: Chain,
        from_block: u64,
        to_block: u64,
    ) -> Result<Vec<BlockHeaderRecord>, PoolStateError> {
        if from_block > to_block {
            return Ok(Vec::new());
        }
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let table = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        let cap = usize::try_from(to_block.saturating_sub(from_block).saturating_add(1))
            .unwrap_or(256)
            .min(256);
        let mut headers = Vec::with_capacity(cap);
        let range = table
            .range((cid, from_block)..=(cid, to_block))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        for entry_res in range {
            let (k, v) = entry_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let (stored_cid, stored_height) = k.value();
            if stored_cid != cid || stored_height < from_block || stored_height > to_block {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "block_headers_range key ({stored_cid}, {stored_height}) outside ({cid}, {from_block}..={to_block})"
                )));
            }
            let header = decode_header(v.value())?;
            if header.block_number != stored_height {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "stored header block_number {} != key {stored_height}",
                    header.block_number
                )));
            }
            headers.push(header);
        }
        Ok(headers)
    }

    /// Returns the latest journaled [`BlockHeaderRecord`] for `chain`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`], [`PoolStateError::Archive`], or
    /// [`PoolStateError::JournalIntegrity`] on read/decode/key-mismatch failure.
    pub fn latest_block(&self, chain: Chain) -> Result<Option<BlockHeaderRecord>, PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let table = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let mut range = table
            .range((cid, 0u64)..=(cid, u64::MAX))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let Some(last_res) = range.next_back() else {
            return Ok(None);
        };
        let (k, v) = last_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let header = decode_header(v.value())?;
        if header.block_number != k.value().1 {
            return Err(PoolStateError::JournalIntegrity(format!(
                "stored tip header block_number {} != key {}",
                header.block_number,
                k.value().1
            )));
        }
        Ok(Some(header))
    }

    /// Returns the number of the oldest block still journaled for `chain`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on storage failure.
    pub fn oldest_block_number(&self, chain: Chain) -> Result<Option<u64>, PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let table = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let first = table
            .range((cid, 0u64)..=(cid, u64::MAX))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?
            .next()
            .transpose()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Ok(first.map(|(key, _)| key.value().1))
    }

    /// Atomically appends a validated `(BlockHeaderRecord, ReversibleBlockDelta)` tuple and
    /// timestamp mapping.
    ///
    /// Enforces:
    /// 1. Exact header/delta tuple agreement (`block_number`, `block_hash`, `parent_hash`) and
    ///    valid CLMM protocol tags BEFORE mutating storage.
    /// 2. Strict canonical parent-hash and height continuity (`header.block_number == tip + 1`
    ///    and `header.parent_hash == tip.block_hash`) inside the ACID write transaction.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::JournalIntegrity`] on header/delta mismatch,
    /// [`PoolStateError::ParentHashMismatch`] on reorg or height discontinuity,
    /// [`PoolStateError::CapacityExceeded`] on `u64::MAX` height overflow, or
    /// [`PoolStateError::Journal`] / [`PoolStateError::Archive`] on storage error.
    pub fn append_block_delta(
        &self,
        chain: Chain,
        header: BlockHeaderRecord,
        delta: &ReversibleBlockDelta,
    ) -> Result<(), PoolStateError> {
        self.append_block_delta_inner(chain, header, delta, None, None)
    }

    /// Atomically appends `(BlockHeaderRecord, ReversibleBlockDelta, aux_bytes)` and timestamp
    /// mapping inside **ONE** `redb` ACID write transaction (`R2-M3`).
    ///
    /// Guarantees zero window between writing auxiliary rollback data and committing the primary
    /// journal block — concurrent readers/syncs can NEVER truncate or observe a torn pair.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on tuple mismatch, parent-hash/height discontinuity, capacity
    /// overflow, or storage/serialization failure.
    pub fn append_block_delta_with_aux(
        &self,
        chain: Chain,
        header: BlockHeaderRecord,
        delta: &ReversibleBlockDelta,
        aux_bytes: &[u8],
    ) -> Result<(), PoolStateError> {
        self.append_block_delta_inner(chain, header, delta, Some(aux_bytes), None)
    }

    /// Atomically appends a contiguous batch of validated `(BlockHeaderRecord, ReversibleBlockDelta)`
    /// entries and timestamp mappings inside **ONE** `redb` ACID write transaction with
    /// [`Durability::Immediate`].
    ///
    /// Enforces:
    /// 1. Exact header/delta tuple agreement (`block_number`, `block_hash`, `parent_hash`) and
    ///    valid CLMM protocol tags for EVERY entry BEFORE opening the write transaction.
    /// 2. Strict canonical parent-hash and height continuity both across adjacent batch entries
    ///    and between the existing journal tip and `entries[0]` inside the ACID write transaction.
    /// 3. Full all-or-nothing atomicity: if ANY entry fails validation or continuity checks, the
    ///    write transaction is aborted and ZERO rows from the batch are persisted.
    ///
    /// An empty slice is a no-op returning `Ok(())` without issuing a write transaction or
    /// `fdatasync`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::JournalIntegrity`] on header/delta mismatch,
    /// [`PoolStateError::ParentHashMismatch`] on reorg or height discontinuity,
    /// [`PoolStateError::CapacityExceeded`] on `u64::MAX` height overflow, or
    /// [`PoolStateError::Journal`] / [`PoolStateError::Archive`] on storage or serialization
    /// failure.
    pub fn append_block_deltas_batch(
        &self,
        chain: Chain,
        entries: &[(BlockHeaderRecord, ReversibleBlockDelta)],
    ) -> Result<(), PoolStateError> {
        if entries.is_empty() {
            return Ok(());
        }

        let mut encoded = Vec::with_capacity(entries.len());
        let mut prev_header: Option<BlockHeaderRecord> = None;
        for (header, delta) in entries {
            validate_header_delta_tuple(header.block_number, header, delta)?;
            if let Some(prev) = prev_header {
                validate_next_block_linkage(prev, *header)?;
            }
            encoded.push(EncodedBatchRow {
                header: *header,
                header_bytes: rkyv::to_bytes::<RkyvError>(header)
                    .map_err(|e| PoolStateError::Archive(e.to_string()))?,
                delta_bytes: rkyv::to_bytes::<RkyvError>(delta)
                    .map_err(|e| PoolStateError::Archive(e.to_string()))?,
                aux_bytes: None,
            });
            prev_header = Some(*header);
        }

        self.commit_encoded_batch(chain, &encoded, None)
    }

    /// Atomically appends a contiguous batch of validated
    /// `(BlockHeaderRecord, &ReversibleBlockDelta, &[u8])` entries and timestamp mappings inside
    /// **ONE** `redb` ACID write transaction with [`Durability::Immediate`] (`R2-M3`).
    ///
    /// Guarantees zero window between writing auxiliary rollback data and committing primary
    /// journal blocks while amortizing `fdatasync` cost to a single durable commit.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on tuple mismatch, parent-hash/height discontinuity, capacity
    /// overflow, or storage/serialization failure — persisting ZERO rows on error.
    pub fn append_block_deltas_batch_with_aux(
        &self,
        chain: Chain,
        entries: &[(BlockHeaderRecord, &ReversibleBlockDelta, &[u8])],
    ) -> Result<(), PoolStateError> {
        self.append_block_deltas_batch_inner(chain, entries, None)
    }

    fn append_block_deltas_batch_inner(
        &self,
        chain: Chain,
        entries: &[(BlockHeaderRecord, &ReversibleBlockDelta, &[u8])],
        retention: Option<&JournalRetention>,
    ) -> Result<(), PoolStateError> {
        if entries.is_empty() {
            return Ok(());
        }

        let mut encoded = Vec::with_capacity(entries.len());
        let mut prev_header: Option<BlockHeaderRecord> = None;
        for &(header, delta, aux) in entries {
            validate_header_delta_tuple(header.block_number, &header, delta)?;
            if let Some(prev) = prev_header {
                validate_next_block_linkage(prev, header)?;
            }
            encoded.push(EncodedBatchRow {
                header,
                header_bytes: rkyv::to_bytes::<RkyvError>(&header)
                    .map_err(|e| PoolStateError::Archive(e.to_string()))?,
                delta_bytes: rkyv::to_bytes::<RkyvError>(delta)
                    .map_err(|e| PoolStateError::Archive(e.to_string()))?,
                aux_bytes: Some(aux),
            });
            prev_header = Some(header);
        }

        self.commit_encoded_batch(chain, &encoded, retention)
    }

    /// Loads ascending `(BlockHeaderRecord, ReversibleBlockDelta)` entries in the inclusive range
    /// `(from_exclusive + 1)..=to_inclusive` using bounded B-tree `range()` cursors on
    /// `BLOCKS_TABLE` and `DELTAS_TABLE` (zero full-table scan and zero per-block root-to-leaf
    /// point lookups).
    ///
    /// Enforces strict contiguous height coverage across `(from_exclusive + 1)..=to_inclusive`,
    /// canonical parent-hash linkage across consecutive blocks (including against `from_exclusive`
    /// when present in the journal), and exact header/delta tuple agreement.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::CapacityExceeded`] if `from_exclusive == u64::MAX`,
    /// [`PoolStateError::JournalIntegrity`] if any header or delta in the range is missing,
    /// non-contiguous, or disagrees with its key/tuple, [`PoolStateError::ParentHashMismatch`] on
    /// broken parent-hash linkage, or [`PoolStateError::Journal`] / [`PoolStateError::Archive`] on
    /// storage or decode failure.
    pub fn load_forward_pool_deltas(
        &self,
        chain: Chain,
        from_exclusive: u64,
        to_inclusive: u64,
    ) -> Result<Vec<(BlockHeaderRecord, ReversibleBlockDelta)>, PoolStateError> {
        if to_inclusive <= from_exclusive {
            return Ok(Vec::new());
        }
        let start = from_exclusive
            .checked_add(1)
            .ok_or(PoolStateError::CapacityExceeded)?;

        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let blocks = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let deltas = read_txn
            .open_table(DELTAS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        let mut scratch = AlignedVec::<16>::new();
        let mut prev_hash = match blocks
            .get((cid, from_exclusive))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?
        {
            Some(guard) => {
                let anchor = decode_header_into(guard.value(), &mut scratch)?;
                if anchor.block_number != from_exclusive {
                    return Err(PoolStateError::JournalIntegrity(format!(
                        "anchor header block_number {} != key {from_exclusive}",
                        anchor.block_number
                    )));
                }
                Some(anchor.block_hash)
            }
            None => None,
        };

        let mut blocks_iter = blocks
            .range((cid, start)..=(cid, to_inclusive))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let mut deltas_iter = deltas
            .range((cid, start)..=(cid, to_inclusive))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        let cap = usize::try_from(to_inclusive.saturating_sub(from_exclusive))
            .unwrap_or(16_384)
            .min(16_384);
        let mut out = Vec::with_capacity(cap);

        for expected_blk in start..=to_inclusive {
            let Some(block_res) = blocks_iter.next() else {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "missing journal header for block {expected_blk}"
                )));
            };
            let (bk, bv) = block_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let found_blk = bk.value().1;
            if found_blk != expected_blk {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "non-contiguous journal height during forward load: expected {expected_blk}, found {found_blk}"
                )));
            }

            let Some(delta_res) = deltas_iter.next() else {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "missing reversible delta row for journaled block {expected_blk}"
                )));
            };
            let (dk, dv) = delta_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let found_delta_blk = dk.value().1;
            if found_delta_blk != expected_blk {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "missing reversible delta row for journaled block {expected_blk} (next delta key is {found_delta_blk})"
                )));
            }

            let hdr = decode_header_into(bv.value(), &mut scratch)?;
            let delta = decode_delta_into(dv.value(), &mut scratch)?;
            validate_header_delta_tuple(expected_blk, &hdr, &delta)?;

            if let Some(expected_parent) = prev_hash
                && hdr.parent_hash != expected_parent
            {
                return Err(PoolStateError::ParentHashMismatch {
                    block_number: expected_blk,
                    expected_parent,
                    observed_parent: hdr.parent_hash,
                });
            }

            prev_hash = Some(hdr.block_hash);
            out.push((hdr, delta));
        }

        Ok(out)
    }

    fn append_block_delta_inner(
        &self,
        chain: Chain,
        header: BlockHeaderRecord,
        delta: &ReversibleBlockDelta,
        aux_bytes: Option<&[u8]>,
        retention: Option<&JournalRetention>,
    ) -> Result<(), PoolStateError> {
        validate_header_delta_tuple(header.block_number, &header, delta)?;
        let row = EncodedBatchRow {
            header,
            header_bytes: rkyv::to_bytes::<RkyvError>(&header)
                .map_err(|e| PoolStateError::Archive(e.to_string()))?,
            delta_bytes: rkyv::to_bytes::<RkyvError>(delta)
                .map_err(|e| PoolStateError::Archive(e.to_string()))?,
            aux_bytes,
        };
        self.commit_encoded_batch(chain, std::slice::from_ref(&row), retention)
    }

    fn commit_encoded_batch(
        &self,
        chain: Chain,
        rows: &[EncodedBatchRow<'_>],
        retention: Option<&JournalRetention>,
    ) -> Result<(), PoolStateError> {
        let (Some(first), Some(last)) = (rows.first(), rows.last()) else {
            return Ok(());
        };
        let cid = chain.chain_id().0;
        let mut write_txn = self
            .db
            .begin_write()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        write_txn
            .set_durability(Durability::Immediate)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        {
            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;

            // Check tip parent-hash & height continuity INSIDE the ACID write transaction.
            let tip_opt = {
                let mut range = blocks
                    .range((cid, 0u64)..=(cid, u64::MAX))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                match range.next_back() {
                    Some(last_res) => {
                        let (k, v) =
                            last_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
                        let tip = decode_header(v.value())?;
                        if tip.block_number != k.value().1 {
                            return Err(PoolStateError::JournalIntegrity(format!(
                                "journal tip key {} disagrees with header block_number {}",
                                k.value().1,
                                tip.block_number
                            )));
                        }
                        Some(tip)
                    }
                    None => None,
                }
            };
            if let Some(tip) = tip_opt {
                validate_next_block_linkage(tip, first.header)?;
            }

            let mut deltas = write_txn
                .open_table(DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let mut ts_idx = write_txn
                .open_table(TS_TO_BLOCK_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let mut aux_table = write_txn
                .open_table(AUX_DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(format!("{e}")))?;

            for row in rows {
                blocks
                    .insert((cid, row.header.block_number), row.header_bytes.as_slice())
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                deltas
                    .insert((cid, row.header.block_number), row.delta_bytes.as_slice())
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                ts_idx
                    .insert((cid, row.header.timestamp), row.header.block_number)
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                if let Some(aux) = row.aux_bytes {
                    aux_table
                        .insert((cid, row.header.block_number), aux)
                        .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
                }
            }
        }
        if let Some(retention) = retention {
            retention::prune_expired_rows(
                &write_txn,
                cid,
                last.header.block_number,
                rows.len(),
                retention,
            )?;
        }
        write_txn
            .commit()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Ok(())
    }

    /// Reads the atomically committed auxiliary delta bytes for `(chain, block_number)`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on storage read error.
    pub fn aux_delta_bytes(
        &self,
        chain: Chain,
        block_number: u64,
    ) -> Result<Option<Vec<u8>>, PoolStateError> {
        self.map_aux_delta(chain, block_number, <[u8]>::to_vec)
    }

    /// Checks the committed auxiliary row against all candidate prefixes in one read,
    /// without copying the payload. A missing row or an empty list of prefixes returns false.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on storage read error.
    pub fn aux_delta_starts_with_any(
        &self,
        chain: Chain,
        block_number: u64,
        prefixes: &[&[u8]],
    ) -> Result<bool, PoolStateError> {
        Ok(self
            .map_aux_delta(chain, block_number, |raw| {
                prefixes.iter().any(|prefix| raw.starts_with(prefix))
            })?
            .unwrap_or(false))
    }

    fn map_aux_delta<T>(
        &self,
        chain: Chain,
        block_number: u64,
        read: impl FnOnce(&[u8]) -> T,
    ) -> Result<Option<T>, PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
        let table = read_txn
            .open_table(AUX_DELTAS_TABLE)
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
        Ok(table
            .get((cid, block_number))
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?
            .map(|g| read(g.value())))
    }

    /// Non-destructive read-only rollback preview returning paired [`PlannedBlockUnwind`] entries
    /// in reverse block order (highest block first).
    ///
    /// When `aux_policy == AuxDeltaPresencePolicy::RequirePresent`, fails closed with
    /// [`PoolStateError::JournalIntegrity`] if ANY unwound block is missing its atomic
    /// `AUX_DELTAS_TABLE` row (`R2-M3`).
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on validation, hash-chain, or missing-aux integrity failure.
    pub fn plan_rollback_to_block_with_aux(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
        aux_policy: AuxDeltaPresencePolicy,
    ) -> Result<Vec<PlannedBlockUnwind>, PoolStateError> {
        let (plan, aux_rows) = self.read_unwind_with_aux(
            chain,
            common_ancestor_block,
            expected_ancestor_hash,
            aux_policy,
            <[u8]>::to_vec,
        )?;
        let mut paired = Vec::with_capacity(plan.reverse_deltas.len());
        let mut aux_iter = aux_rows.into_iter().peekable();
        for delta in plan.reverse_deltas {
            let aux_bytes = if aux_iter
                .peek()
                .is_some_and(|(blk, _)| *blk == delta.block_number)
            {
                aux_iter.next().map(|(_, raw)| raw)
            } else {
                None
            };
            paired.push(PlannedBlockUnwind { delta, aux_bytes });
        }
        Ok(paired)
    }

    /// Checks a rollback and counts the blocks to unwind without copying auxiliary payloads.
    ///
    /// As with [`Self::plan_rollback_to_block_with_aux`], the header chain, primary deltas and
    /// presence of every auxiliary row are checked in one read transaction. The writer still
    /// validates its own view and applies the auxiliary data before committing.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on validation, hash-chain, or missing-aux integrity failure.
    pub fn validate_rollback_to_block_with_aux(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
    ) -> Result<usize, PoolStateError> {
        let (plan, _) = self.read_unwind_with_aux(
            chain,
            common_ancestor_block,
            expected_ancestor_hash,
            AuxDeltaPresencePolicy::RequirePresent,
            |_| (),
        )?;
        Ok(plan.reverse_deltas.len())
    }

    fn read_unwind_with_aux<T>(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
        aux_policy: AuxDeltaPresencePolicy,
        read: impl Fn(&[u8]) -> T,
    ) -> Result<(ValidatedUnwindPlan, Vec<(u64, T)>), PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
        let blocks = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
        let deltas = read_txn
            .open_table(DELTAS_TABLE)
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
        let aux_table = read_txn
            .open_table(AUX_DELTAS_TABLE)
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?;

        let plan = load_and_validate_unwind_plan_tables(
            &blocks,
            &deltas,
            cid,
            common_ancestor_block,
            Some(expected_ancestor_hash),
        )?;
        let aux_rows = load_reverse_aux_rows(
            &aux_table,
            cid,
            &plan.reverse_deltas,
            aux_policy,
            "journaled block",
            read,
        )?;
        Ok((plan, aux_rows))
    }

    /// Non-destructive read-only rollback preview validating ancestor hash continuity, contiguous
    /// block heights, and header/delta tuple integrity WITHOUT mutating or deleting any journal
    /// rows.
    ///
    /// To actually execute and persist a reorg rollback, call [`Self::rollback_snapshot_to_block`]
    /// so snapshot publication and journal truncation commit atomically under one recoverable
    /// [`JournalGeneration`] (eliminating split-state rollback).
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::JournalIntegrity`], [`PoolStateError::ParentHashMismatch`],
    /// [`PoolStateError::Journal`], or [`PoolStateError::Archive`] on validation failure.
    pub fn plan_rollback_to_block(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
    ) -> Result<Vec<ReversibleBlockDelta>, PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let blocks = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let deltas = read_txn
            .open_table(DELTAS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        let plan = load_and_validate_unwind_plan_tables(
            &blocks,
            &deltas,
            cid,
            common_ancestor_block,
            Some(expected_ancestor_hash),
        )?;
        Ok(plan.reverse_deltas)
    }

    /// Fully staged, crash-atomic reorg rollback coordinating BOTH `snapshot` AND `redb` journal
    /// under a single recoverable [`JournalGeneration`].
    ///
    /// 1. Validates `snapshot_publish_dir` is a non-empty existing directory so a durable journal
    ///    truncation can NEVER commit with an empty snapshot filename (`M16`).
    /// 2. Validates the ancestor block exists and matches `expected_ancestor_hash`, every unwound
    ///    block has a matching delta with identical `(block_number, block_hash, parent_hash)`,
    ///    and parent-hash continuity holds up to `snapshot.header`.
    /// 3. Stages the complete reverse-delta application on a clone of `snapshot`, verifying EVERY
    ///    row bound, EVERY expected post-value (`next_*`), and all routing invariants BEFORE
    ///    mutating `snapshot` or deleting any journal row.
    /// 4. Durably writes the new generation snapshot file (`fsync` file + atomic `rename` +
    ///    `fsync` directory) BEFORE committing the journal.
    /// 5. Deletes unwound journal rows and updates `GENERATION_TABLE` in ONE ACID `redb` commit,
    ///    then swaps the staged snapshot into `snapshot`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on any validation, hash mismatch, post-value mismatch, snapshot
    /// invariant error, invalid publish directory, disk I/O error, or journal error — leaving BOTH
    /// `snapshot` and `redb` completely unchanged on failure.
    pub fn rollback_snapshot_to_block(
        &self,
        chain: Chain,
        snapshot: &mut PoolSnapshot,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
        snapshot_publish_dir: &Path,
    ) -> Result<(JournalGeneration, Vec<ReversibleBlockDelta>), PoolStateError> {
        self.rollback_snapshot_to_block_inner(
            chain,
            snapshot,
            common_ancestor_block,
            expected_ancestor_hash,
            snapshot_publish_dir,
            AuxDeltaPresencePolicy::Optional,
            ReverseAuxOrder::BatchBeforePrimary,
            |_staged, _aux| Ok(()),
        )
    }

    /// Fully staged, crash-atomic reorg rollback coordinating primary deltas, atomic auxiliary
    /// deltas (`AUX_DELTAS_TABLE`), `.rkyv` snapshot publication, and journal truncation inside
    /// **ONE** exclusive `redb` ACID write transaction (`R2-M3`).
    ///
    /// Fails closed with [`PoolStateError::JournalIntegrity`] if ANY unwound block is missing its
    /// atomic auxiliary delta row!
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on any validation, missing-aux, reverse-application, invariant,
    /// disk I/O, or journal error — leaving BOTH `snapshot` and `redb` completely unmodified.
    pub fn rollback_snapshot_to_block_with_aux<F>(
        &self,
        chain: Chain,
        snapshot: &mut PoolSnapshot,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
        snapshot_publish_dir: &Path,
        apply_reverse_aux: F,
    ) -> Result<(JournalGeneration, Vec<ReversibleBlockDelta>), PoolStateError>
    where
        F: FnOnce(&mut PoolSnapshot, &[(u64, Vec<u8>)]) -> Result<(), PoolStateError>,
    {
        let mut cb = Some(apply_reverse_aux);
        self.rollback_snapshot_to_block_inner(
            chain,
            snapshot,
            common_ancestor_block,
            expected_ancestor_hash,
            snapshot_publish_dir,
            AuxDeltaPresencePolicy::RequirePresent,
            ReverseAuxOrder::BatchBeforePrimary,
            move |staged, aux| {
                if let Some(f) = cb.take() {
                    f(staged, aux)?;
                }
                Ok(())
            },
        )
    }

    /// Fully staged, crash-atomic reorg rollback applying each unwound block's atomic auxiliary
    /// delta and primary delta strictly **one block at a time in reverse chronological order**
    /// (`tip` down to `common_ancestor_block + 1`).
    ///
    /// Required when an unwound block structurally added newly created pools to `PoolSnapshot`
    /// (so later blocks' swaps on those pools unwind BEFORE the earlier block removes them).
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError`] on any validation, missing-aux, reverse-application, invariant,
    /// disk I/O, or journal error — leaving BOTH `snapshot` and `redb` completely unmodified.
    pub fn rollback_snapshot_to_block_per_block_with_aux<F>(
        &self,
        chain: Chain,
        snapshot: &mut PoolSnapshot,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
        snapshot_publish_dir: &Path,
        mut apply_reverse_aux_block: F,
    ) -> Result<(JournalGeneration, Vec<ReversibleBlockDelta>), PoolStateError>
    where
        F: FnMut(&mut PoolSnapshot, u64, &[u8]) -> Result<(), PoolStateError>,
    {
        self.rollback_snapshot_to_block_inner(
            chain,
            snapshot,
            common_ancestor_block,
            expected_ancestor_hash,
            snapshot_publish_dir,
            AuxDeltaPresencePolicy::RequirePresent,
            ReverseAuxOrder::PerBlockReverse,
            move |staged, aux_slice| {
                if let Some((blk, raw)) = aux_slice.first() {
                    apply_reverse_aux_block(staged, *blk, raw.as_slice())?;
                }
                Ok(())
            },
        )
    }

    /// Atomically clears ALL journaled headers, primary deltas, auxiliary deltas, timestamp index
    /// entries, and committed generation records for `chain` inside an existing `redb`
    /// `WriteTransaction`, leaving all other chains untouched.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on storage failure.
    pub fn reset_chain_in_txn(
        write_txn: &redb::WriteTransaction,
        chain: Chain,
    ) -> Result<(), PoolStateError> {
        let cid = chain.chain_id().0;
        clear_chain_u64_table(write_txn, BLOCKS_TABLE, cid)?;
        clear_chain_u64_table(write_txn, DELTAS_TABLE, cid)?;
        clear_chain_u64_table(write_txn, AUX_DELTAS_TABLE, cid)?;
        clear_chain_u64_table(write_txn, TS_TO_BLOCK_TABLE, cid)?;
        retention::forget_snapshot_files(write_txn, cid)?;

        let mut gen_table = write_txn
            .open_table(GENERATION_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let _ = gen_table
            .remove(cid)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Ok(())
    }

    /// Atomically clears ALL journaled headers, primary deltas, auxiliary deltas, timestamp index
    /// entries, and committed generation records for `chain` in ONE ACID `redb` write transaction,
    /// leaving all other chains untouched.
    ///
    /// Called before full rehydration or deep-reorg recovery so reopening `IndexerStore` after
    /// publishing a fresh baseline snapshot never encounters stale `JournalIntegrity` mismatches.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on storage failure.
    pub fn reset_chain(&self, chain: Chain) -> Result<(), PoolStateError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Self::reset_chain_in_txn(&write_txn, chain)?;
        // Invalidate scans before releasing the writer slot, even if the next rollbacks
        // recreate the very same generation number, block height and hash.
        self.resets_started.fetch_add(1, Ordering::Release);
        let result = write_txn.commit();
        self.resets_finished.fetch_add(1, Ordering::Release);
        result.map_err(|e| PoolStateError::Journal(e.to_string()))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "private shared helper backing public 5/6-arg rollback entry points"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "single-transaction ACID rollback verifying plan, auxiliary rows, staged snapshot, durable rkyv write, and deletion"
    )]
    fn rollback_snapshot_to_block_inner<F>(
        &self,
        chain: Chain,
        snapshot: &mut PoolSnapshot,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
        snapshot_publish_dir: &Path,
        aux_policy: AuxDeltaPresencePolicy,
        aux_order: ReverseAuxOrder,
        mut apply_reverse_aux: F,
    ) -> Result<(JournalGeneration, Vec<ReversibleBlockDelta>), PoolStateError>
    where
        F: FnMut(&mut PoolSnapshot, &[(u64, Vec<u8>)]) -> Result<(), PoolStateError>,
    {
        if snapshot_publish_dir.as_os_str().is_empty() || !snapshot_publish_dir.is_dir() {
            return Err(PoolStateError::JournalIntegrity(format!(
                "snapshot_publish_dir '{}' must be a non-empty existing directory for durable rollback",
                snapshot_publish_dir.display()
            )));
        }

        let cid = chain.chain_id().0;
        if snapshot.header.chain_id != cid {
            return Err(PoolStateError::JournalIntegrity(format!(
                "snapshot chain_id {} != requested chain {}",
                snapshot.header.chain_id, cid
            )));
        }

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        // Phase 1: validate ancestor, contiguous chain, every delta, and snapshot tip alignment.
        let plan = load_and_validate_unwind_plan(
            &write_txn,
            cid,
            common_ancestor_block,
            Some(expected_ancestor_hash),
        )?;
        let Some(ancestor_hdr) = plan.ancestor_header else {
            return Err(PoolStateError::JournalIntegrity(format!(
                "common ancestor block {common_ancestor_block} not found in journal"
            )));
        };

        if let Some(tip_hdr) = plan.tip_header
            && (snapshot.header.block_number != tip_hdr.block_number
                || snapshot.header.block_hash != tip_hdr.block_hash)
        {
            return Err(PoolStateError::JournalIntegrity(format!(
                "snapshot tip ({}, {}) != journal tip ({}, {})",
                snapshot.header.block_number,
                snapshot.header.block_hash,
                tip_hdr.block_number,
                tip_hdr.block_hash
            )));
        }
        if plan.tip_header.is_none()
            && (snapshot.header.block_number != ancestor_hdr.block_number
                || snapshot.header.block_hash != ancestor_hdr.block_hash)
        {
            return Err(PoolStateError::JournalIntegrity(format!(
                "snapshot ({}, {}) != verified ancestor ({}, {})",
                snapshot.header.block_number,
                snapshot.header.block_hash,
                ancestor_hdr.block_number,
                ancestor_hdr.block_hash
            )));
        }

        // Load atomic auxiliary rows in exact reverse block order INSIDE the exclusive write_txn.
        let reverse_aux_rows = {
            let aux_table = write_txn
                .open_table(AUX_DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
            load_reverse_aux_rows(
                &aux_table,
                cid,
                &plan.reverse_deltas,
                aux_policy,
                "journaled block during rollback",
                <[u8]>::to_vec,
            )?
        };

        // Phase 2: stage full rollback (aux + primary) on cloned snapshot (zero mutation on failure!).
        let mut staged_snapshot = snapshot.clone();
        match aux_order {
            ReverseAuxOrder::BatchBeforePrimary => {
                apply_reverse_aux(&mut staged_snapshot, &reverse_aux_rows)?;
                apply_reverse_deltas(&mut staged_snapshot, &plan.reverse_deltas)?;
            }
            ReverseAuxOrder::PerBlockReverse => {
                if reverse_aux_rows.len() != plan.reverse_deltas.len() {
                    return Err(PoolStateError::JournalIntegrity(format!(
                        "per-block rollback aux count ({}) != primary delta count ({})",
                        reverse_aux_rows.len(),
                        plan.reverse_deltas.len()
                    )));
                }
                for (delta, aux_row) in plan.reverse_deltas.iter().zip(reverse_aux_rows.iter()) {
                    if aux_row.0 != delta.block_number {
                        return Err(PoolStateError::JournalIntegrity(format!(
                            "per-block rollback aux block {} != primary delta block {}",
                            aux_row.0, delta.block_number
                        )));
                    }
                    apply_reverse_aux(&mut staged_snapshot, std::slice::from_ref(aux_row))?;
                    apply_reverse_deltas(&mut staged_snapshot, std::slice::from_ref(delta))?;
                }
            }
        }
        staged_snapshot.header.block_number = ancestor_hdr.block_number;
        staged_snapshot.header.block_hash = ancestor_hdr.block_hash;
        staged_snapshot.header.parent_hash = ancestor_hdr.parent_hash;
        staged_snapshot.header.state_root = ancestor_hdr.state_root;
        staged_snapshot.header.timestamp = ancestor_hdr.timestamp;
        staged_snapshot.validate_invariants()?;

        // Compute next monotonic generation counter inside the exclusive write transaction.
        let next_gen_num = {
            let gen_table = write_txn
                .open_table(GENERATION_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            match gen_table
                .get(cid)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?
            {
                Some(prev) => decode_generation(prev.value())?
                    .generation
                    .checked_add(1)
                    .ok_or(PoolStateError::CapacityExceeded)?,
                None => 1,
            }
        };

        // Phase 3: durably publish staged snapshot file BEFORE committing journal tip truncation.
        let snapshot_file = format!("snapshot-chain-{cid}-gen-{next_gen_num}.rkyv");
        let path = snapshot_publish_dir.join(&snapshot_file);
        let handle = if cfg!(unix) && self.cleanup_directory.is_some() {
            SnapshotHandle::KeepUntilSynced
        } else {
            SnapshotHandle::CloseBeforeRename
        };
        if let Some(file) =
            PoolSnapshot::publish_rkyv_bytes(&staged_snapshot.to_rkyv_bytes()?, &path, handle)?
            && self.can_prune_snapshots_in(snapshot_publish_dir)
        {
            retention::record_snapshot_file(&write_txn, cid, next_gen_num, &file)?;
        }

        let generation = JournalGeneration {
            generation: next_gen_num,
            tip_block_number: ancestor_hdr.block_number,
            tip_block_hash: ancestor_hdr.block_hash,
            snapshot_file,
        };
        let gen_bytes = rkyv::to_bytes::<RkyvError>(&generation)
            .map_err(|e| PoolStateError::Archive(e.to_string()))?;

        // Phase 4: single ACID commit deleting unwound primary+aux rows and publishing generation.
        delete_unwound_rows(&write_txn, cid, common_ancestor_block, &plan)?;
        {
            let mut gen_table = write_txn
                .open_table(GENERATION_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            gen_table
                .insert(cid, gen_bytes.as_slice())
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        // Phase 5: commit staged in-memory snapshot only after ACID journal commit succeeded.
        *snapshot = staged_snapshot;
        Ok((generation, plan.reverse_deltas))
    }

    /// Looks up the latest journaled block number at or before `target_timestamp_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on storage failure.
    pub fn block_at_or_before_timestamp(
        &self,
        chain: Chain,
        target_timestamp_unix_secs: u64,
    ) -> Result<Option<u64>, PoolStateError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let ts_idx = read_txn
            .open_table(TS_TO_BLOCK_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let blocks = read_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let range = ts_idx
            .range((cid, 0u64)..=(cid, target_timestamp_unix_secs))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        // Pruning a row whose header does not decode leaves its timestamp entry behind.
        for entry in range.rev() {
            let block = entry
                .map_err(|e| PoolStateError::Journal(e.to_string()))?
                .1
                .value();
            if blocks
                .get((cid, block))
                .map_err(|e| PoolStateError::Journal(e.to_string()))?
                .is_some()
            {
                return Ok(Some(block));
            }
        }
        Ok(None)
    }
}

struct EncodedBatchRow<'a> {
    header: BlockHeaderRecord,
    header_bytes: AlignedVec,
    delta_bytes: AlignedVec,
    aux_bytes: Option<&'a [u8]>,
}

fn validate_next_block_linkage(
    prev: BlockHeaderRecord,
    next: BlockHeaderRecord,
) -> Result<(), PoolStateError> {
    let expected_next = prev
        .block_number
        .checked_add(1)
        .ok_or(PoolStateError::CapacityExceeded)?;
    if next.block_number != expected_next || next.parent_hash != prev.block_hash {
        return Err(PoolStateError::ParentHashMismatch {
            block_number: next.block_number,
            expected_parent: prev.block_hash,
            observed_parent: next.parent_hash,
        });
    }
    Ok(())
}

fn load_reverse_aux_rows<A, T>(
    aux_table: &A,
    cid: u64,
    reverse_deltas: &[ReversibleBlockDelta],
    aux_policy: AuxDeltaPresencePolicy,
    missing_context: &str,
    read: impl Fn(&[u8]) -> T,
) -> Result<Vec<(u64, T)>, PoolStateError>
where
    A: ReadableTable<(u64, u64), &'static [u8]>,
{
    let (Some(tip_delta), Some(lowest_delta)) = (reverse_deltas.first(), reverse_deltas.last())
    else {
        return Ok(Vec::new());
    };
    let mut aux_iter = aux_table
        .range((cid, lowest_delta.block_number)..=(cid, tip_delta.block_number))
        .map_err(|e| PoolStateError::Journal(format!("{e}")))?
        .rev();

    let mut next_aux: Option<(u64, T)> = None;
    let mut rows = Vec::with_capacity(reverse_deltas.len());
    for d in reverse_deltas {
        if next_aux.is_none()
            && let Some(entry_res) = aux_iter.next()
        {
            let (k, v) = entry_res.map_err(|e| PoolStateError::Journal(format!("{e}")))?;
            next_aux = Some((k.value().1, read(v.value())));
        }
        if let Some((aux_blk, _)) = next_aux.as_ref()
            && *aux_blk == d.block_number
            && let Some(pair) = next_aux.take()
        {
            rows.push(pair);
            continue;
        }
        if aux_policy == AuxDeltaPresencePolicy::RequirePresent {
            return Err(PoolStateError::JournalIntegrity(format!(
                "missing atomic auxiliary delta row for {missing_context} {}",
                d.block_number
            )));
        }
    }
    Ok(rows)
}

struct ValidatedUnwindPlan {
    ancestor_header: Option<BlockHeaderRecord>,
    tip_header: Option<BlockHeaderRecord>,
    keys_to_remove: Vec<u64>,
    ts_to_remove: Vec<u64>,
    reverse_deltas: Vec<ReversibleBlockDelta>,
}

fn clear_chain_u64_table<V: redb::Value + 'static>(
    write_txn: &redb::WriteTransaction,
    table_def: TableDefinition<'static, (u64, u64), V>,
    cid: u64,
) -> Result<(), PoolStateError> {
    write_txn
        .open_table(table_def)
        .map_err(|e| PoolStateError::Journal(e.to_string()))?
        .retain_in((cid, 0)..=(cid, u64::MAX), |_, _| false)
        .map_err(|e| PoolStateError::Journal(e.to_string()))
}

fn validate_header_delta_tuple(
    expected_block_num: u64,
    header: &BlockHeaderRecord,
    delta: &ReversibleBlockDelta,
) -> Result<(), PoolStateError> {
    if header.block_number != expected_block_num {
        return Err(PoolStateError::JournalIntegrity(format!(
            "header block_number {} != expected block_number {expected_block_num}",
            header.block_number
        )));
    }
    if delta.block_number != header.block_number {
        return Err(PoolStateError::JournalIntegrity(format!(
            "delta block_number {} != header block_number {}",
            delta.block_number, header.block_number
        )));
    }
    if delta.block_hash != header.block_hash {
        return Err(PoolStateError::JournalIntegrity(format!(
            "delta block_hash {} != header block_hash {} at block {}",
            delta.block_hash, header.block_hash, header.block_number
        )));
    }
    if delta.parent_hash != header.parent_hash {
        return Err(PoolStateError::JournalIntegrity(format!(
            "delta parent_hash {} != header parent_hash {} at block {}",
            delta.parent_hash, header.parent_hash, header.block_number
        )));
    }
    for d in &delta.clmm_deltas {
        if !matches!(
            d.protocol,
            PoolKindTag::UniV3 | PoolKindTag::AeroCl | PoolKindTag::UniV4
        ) {
            return Err(PoolStateError::InvalidReference(format!(
                "non-CLMM protocol {:?} in ClmmDelta at block {}",
                d.protocol, header.block_number
            )));
        }
    }
    Ok(())
}

fn load_ancestor_header<B>(
    blocks: &B,
    cid: u64,
    common_ancestor_block: u64,
    expected_ancestor_hash: Option<B256Bytes>,
) -> Result<Option<BlockHeaderRecord>, PoolStateError>
where
    B: ReadableTable<(u64, u64), &'static [u8]>,
{
    let ancestor_header = match blocks
        .get((cid, common_ancestor_block))
        .map_err(|e| PoolStateError::Journal(e.to_string()))?
    {
        Some(guard) => {
            let hdr = decode_header(guard.value())?;
            if hdr.block_number != common_ancestor_block {
                return Err(PoolStateError::JournalIntegrity(format!(
                    "ancestor header block_number {} != key {common_ancestor_block}",
                    hdr.block_number
                )));
            }
            Some(hdr)
        }
        None => None,
    };

    if let Some(exp_hash) = expected_ancestor_hash {
        let Some(anc) = ancestor_header else {
            return Err(PoolStateError::JournalIntegrity(format!(
                "common ancestor block {common_ancestor_block} missing from journal"
            )));
        };
        if anc.block_hash != exp_hash {
            return Err(PoolStateError::ParentHashMismatch {
                block_number: common_ancestor_block,
                expected_parent: exp_hash,
                observed_parent: anc.block_hash,
            });
        }
    }
    Ok(ancestor_header)
}

fn load_and_validate_unwind_plan(
    write_txn: &redb::WriteTransaction,
    cid: u64,
    common_ancestor_block: u64,
    expected_ancestor_hash: Option<B256Bytes>,
) -> Result<ValidatedUnwindPlan, PoolStateError> {
    let blocks = write_txn
        .open_table(BLOCKS_TABLE)
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    let deltas = write_txn
        .open_table(DELTAS_TABLE)
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    load_and_validate_unwind_plan_tables(
        &blocks,
        &deltas,
        cid,
        common_ancestor_block,
        expected_ancestor_hash,
    )
}

fn load_and_validate_unwind_plan_tables<B, D>(
    blocks: &B,
    deltas: &D,
    cid: u64,
    common_ancestor_block: u64,
    expected_ancestor_hash: Option<B256Bytes>,
) -> Result<ValidatedUnwindPlan, PoolStateError>
where
    B: ReadableTable<(u64, u64), &'static [u8]>,
    D: ReadableTable<(u64, u64), &'static [u8]>,
{
    let ancestor_header =
        load_ancestor_header(blocks, cid, common_ancestor_block, expected_ancestor_hash)?;

    let Some(start_block) = common_ancestor_block.checked_add(1) else {
        return Ok(ValidatedUnwindPlan {
            ancestor_header,
            tip_header: None,
            keys_to_remove: Vec::new(),
            ts_to_remove: Vec::new(),
            reverse_deltas: Vec::new(),
        });
    };

    let mut keys_to_remove = Vec::new();
    let mut ts_to_remove = Vec::new();
    let mut forward_deltas = Vec::new();
    let mut prev_block = common_ancestor_block;
    let mut prev_hash = ancestor_header.map(|h| h.block_hash);
    let mut tip_header: Option<BlockHeaderRecord> = None;
    let mut scratch = AlignedVec::<16>::new();

    let mut deltas_iter = deltas
        .range((cid, start_block)..=(cid, u64::MAX))
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;

    for entry in blocks
        .range((cid, start_block)..=(cid, u64::MAX))
        .map_err(|e| PoolStateError::Journal(e.to_string()))?
    {
        let (k, v) = entry.map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let blk_num = k.value().1;
        let hdr = decode_header_into(v.value(), &mut scratch)?;

        let Some(expected_prev_hash) = prev_hash else {
            return Err(PoolStateError::JournalIntegrity(format!(
                "cannot roll back block {blk_num}: common ancestor block {common_ancestor_block} missing from journal"
            )));
        };
        let expected_blk = prev_block
            .checked_add(1)
            .ok_or(PoolStateError::CapacityExceeded)?;
        if blk_num != expected_blk {
            return Err(PoolStateError::JournalIntegrity(format!(
                "non-contiguous journal height during rollback: expected {expected_blk}, found {blk_num}"
            )));
        }
        if hdr.parent_hash != expected_prev_hash {
            return Err(PoolStateError::ParentHashMismatch {
                block_number: blk_num,
                expected_parent: expected_prev_hash,
                observed_parent: hdr.parent_hash,
            });
        }

        let Some(delta_entry) = deltas_iter.next() else {
            return Err(PoolStateError::JournalIntegrity(format!(
                "missing reversible delta row for journaled block {blk_num}"
            )));
        };
        let (dk, dv) = delta_entry.map_err(|e| PoolStateError::Journal(e.to_string()))?;
        if dk.value().1 != blk_num {
            return Err(PoolStateError::JournalIntegrity(format!(
                "missing reversible delta row for journaled block {blk_num}"
            )));
        }
        let delta = decode_delta_into(dv.value(), &mut scratch)?;
        validate_header_delta_tuple(blk_num, &hdr, &delta)?;

        keys_to_remove.push(blk_num);
        ts_to_remove.push(hdr.timestamp);
        forward_deltas.push(delta);
        prev_block = hdr.block_number;
        prev_hash = Some(hdr.block_hash);
        tip_header = Some(hdr);
    }

    forward_deltas.reverse();
    Ok(ValidatedUnwindPlan {
        ancestor_header,
        tip_header,
        keys_to_remove,
        ts_to_remove,
        reverse_deltas: forward_deltas,
    })
}

#[repr(C, align(16))]
struct AlignedHeaderScratch([u8; 256]);

#[derive(Clone, Copy)]
enum AncestorTipState {
    Empty,
    Present { block_number: u64, timestamp: u64 },
}

#[derive(Clone, Copy)]
enum TsBulkRangeMode {
    BulkRetainIn,
    ExactPointOnly,
}

fn read_header_timestamp(
    raw: &[u8],
    scratch: &mut AlignedHeaderScratch,
) -> Result<u64, PoolStateError> {
    if let Some(dst) = scratch.0.get_mut(..raw.len()) {
        dst.copy_from_slice(raw);
        let archived = rkyv::access::<ArchivedBlockHeaderRecord, RkyvError>(dst)
            .map_err(|e| PoolStateError::Archive(e.to_string()))?;
        return Ok(archived.timestamp.to_native());
    }
    Ok(decode_header(raw)?.timestamp)
}

fn contiguous_u64_bounds(keys: &[u64]) -> Option<(u64, u64)> {
    let first = *keys.first()?;
    let last = *keys.last()?;
    let expected_span = u64::try_from(keys.len().saturating_sub(1)).ok()?;
    if last.checked_sub(first)? != expected_span {
        return None;
    }
    if keys
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a.checked_add(1) == Some(*b)))
    {
        Some((first, last))
    } else {
        None
    }
}

fn resolve_surviving_tip<B>(
    blocks: &B,
    cid: u64,
    common_ancestor_block: u64,
    cached_ancestor: Option<BlockHeaderRecord>,
    scratch: &mut AlignedHeaderScratch,
) -> Result<AncestorTipState, PoolStateError>
where
    B: ReadableTable<(u64, u64), &'static [u8]>,
{
    if let Some(anc) = cached_ancestor
        && anc.block_number == common_ancestor_block
    {
        return Ok(AncestorTipState::Present {
            block_number: anc.block_number,
            timestamp: anc.timestamp,
        });
    }
    let mut range = blocks
        .range((cid, 0u64)..=(cid, common_ancestor_block))
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    match range.next_back() {
        Some(entry_res) => {
            let (k, v) = entry_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let ts = read_header_timestamp(v.value(), scratch)?;
            Ok(AncestorTipState::Present {
                block_number: k.value().1,
                timestamp: ts,
            })
        }
        None => Ok(AncestorTipState::Empty),
    }
}

fn find_surviving_block_with_ts<B>(
    blocks: &B,
    cid: u64,
    common_ancestor_block: u64,
    ts: u64,
    scratch: &mut AlignedHeaderScratch,
) -> Result<Option<u64>, PoolStateError>
where
    B: ReadableTable<(u64, u64), &'static [u8]>,
{
    let rev_iter = blocks
        .range((cid, 0u64)..=(cid, common_ancestor_block))
        .map_err(|e| PoolStateError::Journal(e.to_string()))?
        .rev();
    for entry_res in rev_iter {
        let (k, v) = entry_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let hdr_ts = read_header_timestamp(v.value(), scratch)?;
        if hdr_ts == ts {
            return Ok(Some(k.value().1));
        }
        if hdr_ts < ts {
            break;
        }
    }
    Ok(None)
}

fn restore_or_remove_ts_entry(
    blocks: &redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_idx: &mut redb::Table<'_, (u64, u64), u64>,
    cid: u64,
    common_ancestor_block: u64,
    ts: u64,
    scratch: &mut AlignedHeaderScratch,
) -> Result<(), PoolStateError> {
    let should_remove = ts_idx
        .get((cid, ts))
        .map_err(|e| PoolStateError::Journal(e.to_string()))?
        .is_some_and(|g| g.value() > common_ancestor_block);
    if should_remove {
        if let Some(ancestor_blk) =
            find_surviving_block_with_ts(blocks, cid, common_ancestor_block, ts, scratch)?
        {
            let _ = ts_idx
                .insert((cid, ts), ancestor_blk)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        } else {
            let _ = ts_idx
                .remove((cid, ts))
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        }
    }
    Ok(())
}

fn remove_point_ts_if_unwound(
    ts_idx: &mut redb::Table<'_, (u64, u64), u64>,
    cid: u64,
    common_ancestor_block: u64,
    ts: u64,
) -> Result<(), PoolStateError> {
    if ts_idx
        .get((cid, ts))
        .map_err(|e| PoolStateError::Journal(e.to_string()))?
        .is_some_and(|g| g.value() > common_ancestor_block)
    {
        let _ = ts_idx
            .remove((cid, ts))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "private internal helper passing open redb tables and scratch buffer"
)]
fn reconcile_unwound_ts_index(
    blocks: &redb::Table<'_, (u64, u64), &'static [u8]>,
    ts_idx: &mut redb::Table<'_, (u64, u64), u64>,
    cid: u64,
    common_ancestor_block: u64,
    ts_to_remove: &[u64],
    tip_state: AncestorTipState,
    range_mode: TsBulkRangeMode,
    scratch: &mut AlignedHeaderScratch,
) -> Result<(), PoolStateError> {
    match tip_state {
        AncestorTipState::Empty => match range_mode {
            TsBulkRangeMode::BulkRetainIn => {
                let mut bounds: Option<(u64, u64)> = None;
                for &ts in ts_to_remove {
                    bounds = Some(match bounds {
                        Some((lo, hi)) => (lo.min(ts), hi.max(ts)),
                        None => (ts, ts),
                    });
                }
                if let Some((lo_ts, hi_ts)) = bounds {
                    ts_idx
                        .retain_in((cid, lo_ts)..=(cid, hi_ts), |_, blk| {
                            blk <= common_ancestor_block
                        })
                        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                }
            }
            TsBulkRangeMode::ExactPointOnly => {
                let mut prev_ts: Option<u64> = None;
                for &ts in ts_to_remove {
                    if prev_ts == Some(ts) {
                        continue;
                    }
                    prev_ts = Some(ts);
                    remove_point_ts_if_unwound(ts_idx, cid, common_ancestor_block, ts)?;
                }
            }
        },
        AncestorTipState::Present {
            block_number: tip_blk,
            timestamp: tip_ts,
        } => {
            let mut gt_bounds: Option<(u64, u64)> = None;
            let mut saw_eq_tip_ts = false;
            let mut prev_ts: Option<u64> = None;

            for &ts in ts_to_remove {
                if prev_ts == Some(ts) {
                    continue;
                }
                prev_ts = Some(ts);
                match ts.cmp(&tip_ts) {
                    core::cmp::Ordering::Greater => match range_mode {
                        TsBulkRangeMode::BulkRetainIn => {
                            gt_bounds = Some(match gt_bounds {
                                Some((lo, hi)) => (lo.min(ts), hi.max(ts)),
                                None => (ts, ts),
                            });
                        }
                        TsBulkRangeMode::ExactPointOnly => {
                            remove_point_ts_if_unwound(ts_idx, cid, common_ancestor_block, ts)?;
                        }
                    },
                    core::cmp::Ordering::Equal => {
                        saw_eq_tip_ts = true;
                    }
                    core::cmp::Ordering::Less => {
                        restore_or_remove_ts_entry(
                            blocks,
                            ts_idx,
                            cid,
                            common_ancestor_block,
                            ts,
                            scratch,
                        )?;
                    }
                }
            }

            if saw_eq_tip_ts
                && ts_idx
                    .get((cid, tip_ts))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?
                    .is_some_and(|g| g.value() > common_ancestor_block)
            {
                let _ = ts_idx
                    .insert((cid, tip_ts), tip_blk)
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            }

            if let Some((lo_ts, hi_ts)) = gt_bounds {
                ts_idx
                    .retain_in((cid, lo_ts)..=(cid, hi_ts), |_, blk| {
                        blk <= common_ancestor_block
                    })
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            }
        }
    }
    Ok(())
}

fn delete_unwound_rows(
    write_txn: &redb::WriteTransaction,
    cid: u64,
    common_ancestor_block: u64,
    plan: &ValidatedUnwindPlan,
) -> Result<(), PoolStateError> {
    let mut blocks = write_txn
        .open_table(BLOCKS_TABLE)
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    let mut deltas = write_txn
        .open_table(DELTAS_TABLE)
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    let mut ts_idx = write_txn
        .open_table(TS_TO_BLOCK_TABLE)
        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    let mut aux_table = write_txn
        .open_table(AUX_DELTAS_TABLE)
        .map_err(|e| PoolStateError::Journal(format!("{e}")))?;

    let (keys_clear_of_ancestor, contiguous_suffix) =
        if let Some((first, last)) = contiguous_u64_bounds(&plan.keys_to_remove) {
            blocks
                .retain_in((cid, first)..=(cid, last), |_, _| false)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            deltas
                .retain_in((cid, first)..=(cid, last), |_, _| false)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            aux_table
                .retain_in((cid, first)..=(cid, last), |_, _| false)
                .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
            (
                first > common_ancestor_block,
                common_ancestor_block
                    .checked_add(1)
                    .is_some_and(|next_blk| first == next_blk),
            )
        } else {
            for &blk_num in &plan.keys_to_remove {
                let _ = blocks
                    .remove((cid, blk_num))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                let _ = deltas
                    .remove((cid, blk_num))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                let _ = aux_table
                    .remove((cid, blk_num))
                    .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
            }
            (
                plan.keys_to_remove
                    .iter()
                    .all(|&blk_num| blk_num > common_ancestor_block),
                false,
            )
        };

    if plan.ts_to_remove.is_empty() {
        return Ok(());
    }

    let range_mode = if contiguous_suffix
        && let Some(after_ancestor) = common_ancestor_block.checked_add(1)
        && blocks
            .range((cid, after_ancestor)..=(cid, u64::MAX))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?
            .next()
            .is_none()
    {
        TsBulkRangeMode::BulkRetainIn
    } else {
        TsBulkRangeMode::ExactPointOnly
    };

    let cached_ancestor = if keys_clear_of_ancestor {
        plan.ancestor_header
    } else {
        None
    };
    let mut scratch = AlignedHeaderScratch([0u8; 256]);
    let tip_state = resolve_surviving_tip(
        &blocks,
        cid,
        common_ancestor_block,
        cached_ancestor,
        &mut scratch,
    )?;
    reconcile_unwound_ts_index(
        &blocks,
        &mut ts_idx,
        cid,
        common_ancestor_block,
        &plan.ts_to_remove,
        tip_state,
        range_mode,
        &mut scratch,
    )
}

fn decode_header(raw: &[u8]) -> Result<BlockHeaderRecord, PoolStateError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    decode_header_into(raw, &mut aligned)
}

fn decode_header_into(
    raw: &[u8],
    scratch: &mut AlignedVec<16>,
) -> Result<BlockHeaderRecord, PoolStateError> {
    scratch.clear();
    scratch.extend_from_slice(raw);
    rkyv::from_bytes::<BlockHeaderRecord, RkyvError>(scratch.as_slice())
        .map_err(|e| PoolStateError::Archive(e.to_string()))
}

fn decode_delta_into(
    raw: &[u8],
    scratch: &mut AlignedVec<16>,
) -> Result<ReversibleBlockDelta, PoolStateError> {
    scratch.clear();
    scratch.extend_from_slice(raw);
    rkyv::from_bytes::<ReversibleBlockDelta, RkyvError>(scratch.as_slice())
        .map_err(|e| PoolStateError::Archive(e.to_string()))
}

fn decode_generation(raw: &[u8]) -> Result<JournalGeneration, PoolStateError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    let generation = rkyv::from_bytes::<JournalGeneration, RkyvError>(aligned.as_slice())
        .map_err(|e| PoolStateError::Archive(e.to_string()))?;
    if generation.snapshot_file.is_empty() {
        return Err(PoolStateError::JournalIntegrity(format!(
            "generation {} has empty snapshot_file",
            generation.generation
        )));
    }
    Ok(generation)
}

const SMALL_DUPLICATE_SCAN_LIMIT: usize = 64;

fn clmm_table_ref(
    snapshot: &PoolSnapshot,
    protocol: PoolKindTag,
) -> Result<(usize, &ClmmSoA), PoolStateError> {
    match protocol {
        PoolKindTag::UniV3 => Ok((0, &snapshot.uni_v3)),
        PoolKindTag::AeroCl => Ok((1, &snapshot.aero_cl)),
        PoolKindTag::UniV4 => Ok((2, &snapshot.uni_v4.clmm)),
        other => Err(PoolStateError::InvalidReference(format!(
            "non-CLMM protocol {other:?} in ClmmDelta"
        ))),
    }
}

fn clmm_table_mut(
    snapshot: &mut PoolSnapshot,
    protocol: PoolKindTag,
) -> Result<&mut ClmmSoA, PoolStateError> {
    match protocol {
        PoolKindTag::UniV3 => Ok(&mut snapshot.uni_v3),
        PoolKindTag::AeroCl => Ok(&mut snapshot.aero_cl),
        PoolKindTag::UniV4 => Ok(&mut snapshot.uni_v4.clmm),
        other => Err(PoolStateError::InvalidReference(format!(
            "non-CLMM protocol {other:?} in ClmmDelta"
        ))),
    }
}

type ClmmOverlayKey = (PoolKindTag, u32);
type ClmmSlotState = (U256Bytes, i32, u128);

fn validate_forward_uni_v2(
    uni_v2: &UniV2SoA,
    deltas: &[UniV2Delta],
    block_number: u64,
) -> Result<(), PoolStateError> {
    let mut max_seen: Option<u32> = None;
    let mut overlay: Option<HashMap<u32, (u128, u128)>> = None;

    for (idx, d) in deltas.iter().enumerate() {
        let row = usize::try_from(d.row_index)
            .map_err(|_| PoolStateError::InvalidReference("uni_v2 row_index".to_owned()))?;
        let snap_r0 = *uni_v2
            .reserve0
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
        let snap_r1 = *uni_v2
            .reserve1
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;

        let (cur_r0, cur_r1) = match overlay.as_ref() {
            Some(map) => map.get(&d.row_index).copied().unwrap_or((snap_r0, snap_r1)),
            None if max_seen.is_none_or(|prev| d.row_index > prev) => {
                max_seen = Some(d.row_index);
                (snap_r0, snap_r1)
            }
            None if deltas.len() <= SMALL_DUPLICATE_SCAN_LIMIT => deltas
                .get(..idx)
                .and_then(|prefix| {
                    prefix
                        .iter()
                        .rev()
                        .find(|prev| prev.row_index == d.row_index)
                })
                .map_or((snap_r0, snap_r1), |prev| {
                    (prev.next_reserve0, prev.next_reserve1)
                }),
            None => {
                let mut map = HashMap::with_capacity(deltas.len());
                if let Some(prefix) = deltas.get(..idx) {
                    for prev in prefix {
                        map.insert(prev.row_index, (prev.next_reserve0, prev.next_reserve1));
                    }
                }
                let cur = map.get(&d.row_index).copied().unwrap_or((snap_r0, snap_r1));
                overlay = Some(map);
                cur
            }
        };

        if cur_r0 != d.prev_reserve0 || cur_r1 != d.prev_reserve1 {
            return Err(PoolStateError::JournalIntegrity(format!(
                "uni_v2 row {row} pre-value mismatch before forward block {block_number}: expected ({}, {}), found ({cur_r0}, {cur_r1})",
                d.prev_reserve0, d.prev_reserve1
            )));
        }

        if let Some(map) = overlay.as_mut() {
            map.insert(d.row_index, (d.next_reserve0, d.next_reserve1));
        }
    }

    Ok(())
}

fn validate_forward_clmm(
    snapshot: &PoolSnapshot,
    deltas: &[ClmmDelta],
    block_number: u64,
) -> Result<(), PoolStateError> {
    let mut max_seen: [Option<u32>; 3] = [None; 3];
    let mut overlay: Option<HashMap<ClmmOverlayKey, ClmmSlotState>> = None;

    for (idx, d) in deltas.iter().enumerate() {
        let row = usize::try_from(d.row_index)
            .map_err(|_| PoolStateError::InvalidReference("clmm row_index".to_owned()))?;
        let (table_idx, clmm) = clmm_table_ref(snapshot, d.protocol)?;
        let snap_sp = *clmm
            .sqrt_price_x96
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
        let snap_tick = *clmm
            .tick
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
        let snap_liq = *clmm
            .liquidity
            .get(row)
            .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;

        let (cur_sp, cur_tick, cur_liq) = match overlay.as_ref() {
            Some(map) => map
                .get(&(d.protocol, d.row_index))
                .copied()
                .unwrap_or((snap_sp, snap_tick, snap_liq)),
            None if max_seen
                .get(table_idx)
                .copied()
                .flatten()
                .is_none_or(|prev| d.row_index > prev) =>
            {
                if let Some(slot) = max_seen.get_mut(table_idx) {
                    *slot = Some(d.row_index);
                }
                (snap_sp, snap_tick, snap_liq)
            }
            None if deltas.len() <= SMALL_DUPLICATE_SCAN_LIMIT => deltas
                .get(..idx)
                .and_then(|prefix| {
                    prefix
                        .iter()
                        .rev()
                        .find(|prev| prev.protocol == d.protocol && prev.row_index == d.row_index)
                })
                .map_or((snap_sp, snap_tick, snap_liq), |prev| {
                    (
                        prev.next_sqrt_price_x96,
                        prev.next_tick,
                        prev.next_liquidity,
                    )
                }),
            None => {
                let mut map = HashMap::with_capacity(deltas.len());
                if let Some(prefix) = deltas.get(..idx) {
                    for prev in prefix {
                        map.insert(
                            (prev.protocol, prev.row_index),
                            (
                                prev.next_sqrt_price_x96,
                                prev.next_tick,
                                prev.next_liquidity,
                            ),
                        );
                    }
                }
                let cur = map
                    .get(&(d.protocol, d.row_index))
                    .copied()
                    .unwrap_or((snap_sp, snap_tick, snap_liq));
                overlay = Some(map);
                cur
            }
        };

        if cur_sp != d.prev_sqrt_price_x96 || cur_tick != d.prev_tick || cur_liq != d.prev_liquidity
        {
            return Err(PoolStateError::JournalIntegrity(format!(
                "clmm {:?} row {row} pre-value mismatch before forward block {block_number}",
                d.protocol
            )));
        }

        if let Some(map) = overlay.as_mut() {
            map.insert(
                (d.protocol, d.row_index),
                (d.next_sqrt_price_x96, d.next_tick, d.next_liquidity),
            );
        }
    }

    Ok(())
}

/// Applies a single [`ReversibleBlockDelta`] forward onto `snapshot` in place using strict 2-pass
/// validation (zero full-table cloning):
/// 1. Pass 1 (read-only): verifies every row index, protocol tag, and expected `prev_*` pre-value
///    (including sequential chaining when the same pool appears multiple times in one block)
///    BEFORE touching `snapshot`.
/// 2. Pass 2 (infallible): writes all validated `next_*` values directly in place.
///
/// # Errors
///
/// Returns [`PoolStateError::InvalidReference`] or [`PoolStateError::JournalIntegrity`] if any
/// row is out of bounds or the current snapshot state disagrees with `prev_*`, leaving `snapshot`
/// completely unmodified.
pub fn apply_forward_delta(
    snapshot: &mut PoolSnapshot,
    delta: &ReversibleBlockDelta,
) -> Result<(), PoolStateError> {
    // Pass 1: strictly read-only validation of every UniV2 and CLMM delta entry.
    validate_forward_uni_v2(&snapshot.uni_v2, &delta.uni_v2_deltas, delta.block_number)?;
    validate_forward_clmm(snapshot, &delta.clmm_deltas, delta.block_number)?;

    // Pass 2: infallible in-place mutation (all bounds, protocols, and pre-values verified above).
    for d in &delta.uni_v2_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let (Some(r0), Some(r1)) = (
                snapshot.uni_v2.reserve0.get_mut(row),
                snapshot.uni_v2.reserve1.get_mut(row),
            )
        {
            *r0 = d.next_reserve0;
            *r1 = d.next_reserve1;
        }
    }

    for d in &delta.clmm_deltas {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Ok(clmm) = clmm_table_mut(snapshot, d.protocol)
            && let (Some(sp), Some(tick), Some(liq)) = (
                clmm.sqrt_price_x96.get_mut(row),
                clmm.tick.get_mut(row),
                clmm.liquidity.get_mut(row),
            )
        {
            *sp = d.next_sqrt_price_x96;
            *tick = d.next_tick;
            *liq = d.next_liquidity;
        }
    }

    Ok(())
}

fn try_reverse_one_uni_v2(
    uni_v2: &mut UniV2SoA,
    d: &UniV2Delta,
    block_number: u64,
) -> Result<(), PoolStateError> {
    let row = usize::try_from(d.row_index)
        .map_err(|_| PoolStateError::InvalidReference("uni_v2 row_index".to_owned()))?;
    let r0 = uni_v2
        .reserve0
        .get_mut(row)
        .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
    let r1 = uni_v2
        .reserve1
        .get_mut(row)
        .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
    if *r0 != d.next_reserve0 || *r1 != d.next_reserve1 {
        return Err(PoolStateError::JournalIntegrity(format!(
            "uni_v2 row {row} expected post-value ({}, {}) != snapshot ({}, {}) rolling back block {block_number}",
            d.next_reserve0, d.next_reserve1, *r0, *r1
        )));
    }
    *r0 = d.prev_reserve0;
    *r1 = d.prev_reserve1;
    Ok(())
}

fn try_reverse_one_clmm(
    snapshot: &mut PoolSnapshot,
    d: &ClmmDelta,
    block_number: u64,
) -> Result<(), PoolStateError> {
    let row = usize::try_from(d.row_index)
        .map_err(|_| PoolStateError::InvalidReference("clmm row_index".to_owned()))?;
    let clmm = clmm_table_mut(snapshot, d.protocol)?;
    let sp = clmm
        .sqrt_price_x96
        .get_mut(row)
        .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
    let tick = clmm
        .tick
        .get_mut(row)
        .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
    let liq = clmm
        .liquidity
        .get_mut(row)
        .ok_or_else(|| PoolStateError::InvalidReference(format!("clmm row {row}")))?;
    if *sp != d.next_sqrt_price_x96 || *tick != d.next_tick || *liq != d.next_liquidity {
        return Err(PoolStateError::JournalIntegrity(format!(
            "clmm {:?} row {row} expected post-value mismatch rolling back block {block_number}",
            d.protocol
        )));
    }
    *sp = d.prev_sqrt_price_x96;
    *tick = d.prev_tick;
    *liq = d.prev_liquidity;
    Ok(())
}

fn restore_uni_v2_next(uni_v2: &mut UniV2SoA, slice: &[UniV2Delta]) {
    for d in slice {
        if let Ok(row) = usize::try_from(d.row_index)
            && let (Some(r0), Some(r1)) =
                (uni_v2.reserve0.get_mut(row), uni_v2.reserve1.get_mut(row))
        {
            *r0 = d.next_reserve0;
            *r1 = d.next_reserve1;
        }
    }
}

fn restore_clmm_next(snapshot: &mut PoolSnapshot, slice: &[ClmmDelta]) {
    for d in slice {
        if let Ok(row) = usize::try_from(d.row_index)
            && let Ok(clmm) = clmm_table_mut(snapshot, d.protocol)
            && let (Some(sp), Some(tick), Some(liq)) = (
                clmm.sqrt_price_x96.get_mut(row),
                clmm.tick.get_mut(row),
                clmm.liquidity.get_mut(row),
            )
        {
            *sp = d.next_sqrt_price_x96;
            *tick = d.next_tick;
            *liq = d.next_liquidity;
        }
    }
}

fn rollback_applied_reverse_blocks(
    snapshot: &mut PoolSnapshot,
    applied_blocks: &[ReversibleBlockDelta],
) {
    for blk in applied_blocks.iter().rev() {
        restore_clmm_next(snapshot, &blk.clmm_deltas);
        restore_uni_v2_next(&mut snapshot.uni_v2, &blk.uni_v2_deltas);
    }
}

/// Reverses a slice of [`ReversibleBlockDelta`]s (highest block first) onto `snapshot` atomically
/// and in place (zero full-table cloning, `O(changed)` work).
///
/// Validates inter-block hash continuity first, then applies each reverse delta in place after
/// verifying every `SoA` row bound, protocol tag, and expected post-value (`next_*`). Because
/// every mutated row was verified equal to its own `next_*` immediately prior to overwriting with
/// `prev_*`, if ANY block or row fails validation, all previously mutated rows are restored in
/// exact LIFO order — leaving `snapshot` 100% byte-for-byte unmodified on error.
///
/// # Errors
///
/// Returns [`PoolStateError::InvalidReference`], [`PoolStateError::ParentHashMismatch`], or
/// [`PoolStateError::JournalIntegrity`] on any out-of-bounds row, broken chain link, or
/// mismatched expected post-value.
pub fn apply_reverse_deltas(
    snapshot: &mut PoolSnapshot,
    reverse_deltas: &[ReversibleBlockDelta],
) -> Result<(), PoolStateError> {
    // Pass 1 (read-only): verify contiguous reverse chain linkage across all supplied block deltas.
    for pair in reverse_deltas.windows(2) {
        if let (Some(newer), Some(older)) = (pair.first(), pair.get(1)) {
            let expected_newer = older
                .block_number
                .checked_add(1)
                .ok_or(PoolStateError::CapacityExceeded)?;
            if newer.block_number != expected_newer || newer.parent_hash != older.block_hash {
                return Err(PoolStateError::ParentHashMismatch {
                    block_number: newer.block_number,
                    expected_parent: older.block_hash,
                    observed_parent: newer.parent_hash,
                });
            }
        }
    }

    // Pass 2: zero-clone in-place reverse application with exact O(touched) LIFO rollback on error.
    for (blk_idx, block_delta) in reverse_deltas.iter().enumerate() {
        let v2_len = block_delta.uni_v2_deltas.len();
        for (applied, d) in block_delta.uni_v2_deltas.iter().rev().enumerate() {
            if let Err(err) =
                try_reverse_one_uni_v2(&mut snapshot.uni_v2, d, block_delta.block_number)
            {
                let restore_start = v2_len.saturating_sub(applied);
                if let Some(applied_slice) = block_delta.uni_v2_deltas.get(restore_start..) {
                    restore_uni_v2_next(&mut snapshot.uni_v2, applied_slice);
                }
                if let Some(prev_blocks) = reverse_deltas.get(..blk_idx) {
                    rollback_applied_reverse_blocks(snapshot, prev_blocks);
                }
                return Err(err);
            }
        }

        let clmm_len = block_delta.clmm_deltas.len();
        for (applied, d) in block_delta.clmm_deltas.iter().rev().enumerate() {
            if let Err(err) = try_reverse_one_clmm(snapshot, d, block_delta.block_number) {
                let restore_start = clmm_len.saturating_sub(applied);
                if let Some(applied_slice) = block_delta.clmm_deltas.get(restore_start..) {
                    restore_clmm_next(snapshot, applied_slice);
                }
                restore_uni_v2_next(&mut snapshot.uni_v2, &block_delta.uni_v2_deltas);
                if let Some(prev_blocks) = reverse_deltas.get(..blk_idx) {
                    rollback_applied_reverse_blocks(snapshot, prev_blocks);
                }
                return Err(err);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod unwind_retain_range_tests {
    use std::collections::BTreeMap;

    use super::*;

    type RawTableDump = BTreeMap<(u64, u64), Vec<u8>>;
    type TsTableDump = BTreeMap<(u64, u64), u64>;

    #[derive(Debug, PartialEq, Eq)]
    struct FullJournalDump {
        blocks: RawTableDump,
        deltas: RawTableDump,
        aux: RawTableDump,
        ts_idx: TsTableDump,
    }

    fn mk_hash(n: u64) -> B256Bytes {
        let mut b = [0u8; 32];
        if let Some(tail) = b.get_mut(24..32) {
            tail.copy_from_slice(&n.to_be_bytes());
        }
        B256Bytes(b)
    }

    fn seed_in_memory_db(chain_rows: &[(u64, &[(u64, u64)])]) -> Database {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .unwrap();
        let w = db.begin_write().unwrap();
        {
            let mut blocks = w.open_table(BLOCKS_TABLE).unwrap();
            let mut deltas = w.open_table(DELTAS_TABLE).unwrap();
            let mut ts_idx = w.open_table(TS_TO_BLOCK_TABLE).unwrap();
            let mut aux = w.open_table(AUX_DELTAS_TABLE).unwrap();
            for &(cid, rows) in chain_rows {
                for &(blk, ts) in rows {
                    let hdr = BlockHeaderRecord {
                        block_number: blk,
                        block_hash: mk_hash(blk),
                        parent_hash: mk_hash(blk.saturating_sub(1)),
                        state_root: mk_hash(blk ^ 0x5555),
                        timestamp: ts,
                        base_fee_per_gas: 1_000_000_000,
                    };
                    let delta = ReversibleBlockDelta {
                        block_number: blk,
                        block_hash: hdr.block_hash,
                        parent_hash: hdr.parent_hash,
                        uni_v2_deltas: Vec::new(),
                        clmm_deltas: Vec::new(),
                    };
                    let hb = rkyv::to_bytes::<RkyvError>(&hdr).unwrap();
                    let db_bytes = rkyv::to_bytes::<RkyvError>(&delta).unwrap();
                    let aux_tag = u8::try_from(blk % 251).unwrap_or(0);
                    let aux_payload = [aux_tag; 16];
                    let _ = blocks.insert((cid, blk), hb.as_slice()).unwrap();
                    let _ = deltas.insert((cid, blk), db_bytes.as_slice()).unwrap();
                    let _ = ts_idx.insert((cid, ts), blk).unwrap();
                    let _ = aux.insert((cid, blk), aux_payload.as_slice()).unwrap();
                }
            }
        }
        w.commit().unwrap();
        db
    }

    fn dump_all_tables(db: &Database) -> FullJournalDump {
        let r = db.begin_read().unwrap();
        let dump_raw = |def: TableDefinition<'static, (u64, u64), &'static [u8]>| -> RawTableDump {
            let mut map = BTreeMap::new();
            let t = r.open_table(def).unwrap();
            for row in t.iter().unwrap() {
                let (k, v) = row.unwrap();
                map.insert(k.value(), v.value().to_vec());
            }
            map
        };
        let mut ts_idx = BTreeMap::new();
        let t_ts = r.open_table(TS_TO_BLOCK_TABLE).unwrap();
        for row in t_ts.iter().unwrap() {
            let (k, v) = row.unwrap();
            ts_idx.insert(k.value(), v.value());
        }
        FullJournalDump {
            blocks: dump_raw(BLOCKS_TABLE),
            deltas: dump_raw(DELTAS_TABLE),
            aux: dump_raw(AUX_DELTAS_TABLE),
            ts_idx,
        }
    }

    #[test]
    fn reset_chain_clears_only_target_rows_including_range_ends() {
        let target = Chain::Base;
        let cid = target.chain_id().0;
        let lower = Chain::Optimism.chain_id().0;
        let upper = Chain::ArbitrumOne.chain_id().0;
        let ends = [(0, 0), (1, 0), (u64::MAX, u64::MAX)];
        let neighbors = [(lower, ends.as_slice()), (upper, ends.as_slice())];
        let expected = dump_all_tables(&seed_in_memory_db(&neighbors));
        let db = seed_in_memory_db(&[(lower, &ends), (cid, &ends), (upper, &ends)]);
        let before = dump_all_tables(&db);

        let write = db.begin_write().unwrap();
        {
            let mut generations = write.open_table(GENERATION_TABLE).unwrap();
            for id in [lower, cid, upper] {
                generations.insert(id, id.to_be_bytes().as_slice()).unwrap();
            }
        }
        write.commit().unwrap();

        let write = db.begin_write().unwrap();
        RedbJournal::reset_chain_in_txn(&write, target).unwrap();
        write.abort().unwrap();
        assert_eq!(dump_all_tables(&db), before);
        let journal = RedbJournal::init_tables(db).expect("initialize seeded journal");
        for _ in 0..2 {
            journal.reset_chain(target).unwrap();
            assert_eq!(dump_all_tables(&journal.db), expected);
            let read = journal.db.begin_read().unwrap();
            let generations = read.open_table(GENERATION_TABLE).unwrap();
            assert!(generations.get(cid).unwrap().is_none());
            for id in [lower, upper] {
                assert_eq!(
                    generations.get(id).unwrap().unwrap().value(),
                    id.to_be_bytes()
                );
            }
        }
    }

    /// Exact pre-optimization point-remove + reverse-scan reference implementation.
    fn delete_unwound_rows_reference(
        write_txn: &redb::WriteTransaction,
        cid: u64,
        common_ancestor_block: u64,
        plan: &ValidatedUnwindPlan,
    ) -> Result<(), PoolStateError> {
        let mut blocks = write_txn
            .open_table(BLOCKS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let mut deltas = write_txn
            .open_table(DELTAS_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let mut ts_idx = write_txn
            .open_table(TS_TO_BLOCK_TABLE)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let mut aux_table = write_txn
            .open_table(AUX_DELTAS_TABLE)
            .map_err(|e| PoolStateError::Journal(format!("{e}")))?;

        for &blk_num in &plan.keys_to_remove {
            let _ = blocks
                .remove((cid, blk_num))
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let _ = deltas
                .remove((cid, blk_num))
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let _ = aux_table
                .remove((cid, blk_num))
                .map_err(|e| PoolStateError::Journal(format!("{e}")))?;
        }
        for &ts in &plan.ts_to_remove {
            let should_remove = ts_idx
                .get((cid, ts))
                .map_err(|e| PoolStateError::Journal(e.to_string()))?
                .is_some_and(|g| g.value() > common_ancestor_block);
            if should_remove {
                let mut restored_ancestor: Option<u64> = None;
                {
                    let rev_iter = blocks
                        .range((cid, 0u64)..=(cid, common_ancestor_block))
                        .map_err(|e| PoolStateError::Journal(e.to_string()))?
                        .rev();
                    for entry_res in rev_iter {
                        let (k, v) =
                            entry_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
                        let hdr = decode_header(v.value())?;
                        if hdr.timestamp == ts {
                            restored_ancestor = Some(k.value().1);
                            break;
                        }
                        if hdr.timestamp < ts {
                            break;
                        }
                    }
                }
                if let Some(ancestor_blk) = restored_ancestor {
                    let _ = ts_idx
                        .insert((cid, ts), ancestor_blk)
                        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                } else {
                    let _ = ts_idx
                        .remove((cid, ts))
                        .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                }
            }
        }
        Ok(())
    }

    fn assert_unwind_matches_reference(
        chain_rows: &[(u64, &[(u64, u64)])],
        cid: u64,
        common_ancestor_block: u64,
        plan: &ValidatedUnwindPlan,
    ) -> FullJournalDump {
        let db_ref = seed_in_memory_db(chain_rows);
        let w_ref = db_ref.begin_write().unwrap();
        delete_unwound_rows_reference(&w_ref, cid, common_ancestor_block, plan).unwrap();
        w_ref.commit().unwrap();
        let expected = dump_all_tables(&db_ref);

        let db_opt = seed_in_memory_db(chain_rows);
        let w_opt = db_opt.begin_write().unwrap();
        delete_unwound_rows(&w_opt, cid, common_ancestor_block, plan).unwrap();
        w_opt.commit().unwrap();
        let actual = dump_all_tables(&db_opt);

        assert_eq!(
            actual, expected,
            "optimized delete_unwound_rows diverged from reference across redb tables"
        );
        actual
    }

    #[test]
    fn delete_unwound_rows_matches_reference_when_ancestor_is_none_empty_chain() {
        let rows: Vec<(u64, u64)> = (1u64..=16).map(|b| (b, 1_700_000_000 + b / 2)).collect();
        let other_chain: Vec<(u64, u64)> = vec![(1, 1_700_000_000), (2, 1_700_000_001)];
        let plan = ValidatedUnwindPlan {
            ancestor_header: None,
            tip_header: None,
            keys_to_remove: rows.iter().map(|&(b, _)| b).collect(),
            ts_to_remove: rows.iter().map(|&(_, ts)| ts).collect(),
            reverse_deltas: Vec::new(),
        };
        let dump = assert_unwind_matches_reference(
            &[(8453, &rows), (42161, &other_chain)],
            8453,
            0,
            &plan,
        );
        assert!(
            dump.blocks.keys().all(|&(c, _)| c == 42161),
            "every unwound block on cid 8453 must be removed while cid 42161 stays intact"
        );
        assert!(
            dump.ts_idx.keys().all(|&(c, _)| c == 42161),
            "every unwound timestamp on cid 8453 must be removed when ancestor_header is None"
        );
    }

    #[test]
    fn delete_unwound_rows_matches_reference_on_same_second_l2_and_arb250ms() {
        let base_ts = 1_764_000_000u64;
        let rows: Vec<(u64, u64)> = (1u64..=128)
            .map(|b| (b, base_ts + (b.saturating_add(1) / 4)))
            .collect();
        let db = seed_in_memory_db(&[(42161, &rows)]);
        let plan = {
            let w = db.begin_write().unwrap();
            let p = load_and_validate_unwind_plan(&w, 42161, 64, None).unwrap();
            w.abort().unwrap();
            p
        };
        let dump = assert_unwind_matches_reference(&[(42161, &rows)], 42161, 64, &plan);
        let anc_ts = plan.ancestor_header.unwrap().timestamp;
        assert_eq!(
            dump.ts_idx.get(&(42161, anc_ts)),
            Some(&64),
            "same-second L2 boundary block 64 must remain indexed at anc_ts"
        );
    }

    #[test]
    fn delete_unwound_rows_matches_reference_on_adversarial_non_monotonic_timestamps() {
        // Surviving blocks 1..=6 with non-monotonic timestamps:
        //   blk 1: ts 100
        //   blk 2: ts 150 (surviving > anc_ts, untouched by unwind -> MUST survive!)
        //   blk 3: ts 170 (surviving > anc_ts, ALSO overwritten by unwound blk 8 -> removed per BEFORE!)
        //   blk 4: ts 110 (surviving < anc_ts, ALSO overwritten by unwound blk 9 -> restored to blk 4!)
        //   blk 5: ts 115 (surviving < anc_ts, no unwound overlap)
        //   blk 6 (common ancestor): ts 120
        // Unwound blocks 7..=11:
        //   blk 7: ts 120 (same-second boundary == anc_ts -> restored to blk 6!)
        //   blk 8: ts 170 (collides with non-monotonic surviving blk 3, > anc_ts)
        //   blk 9: ts 110 (non-monotonic unwound < anc_ts, matches surviving blk 4)
        //   blk 10: ts 112 (non-monotonic unwound < anc_ts, NO surviving match -> removed)
        //   blk 11: ts 190 (normal monotonic > anc_ts -> removed)
        let rows: Vec<(u64, u64)> = vec![
            (1, 100),
            (2, 150),
            (3, 170),
            (4, 110),
            (5, 115),
            (6, 120),
            (7, 120),
            (8, 170),
            (9, 110),
            (10, 112),
            (11, 190),
        ];
        let db = seed_in_memory_db(&[(8453, &rows)]);
        let plan = {
            let w = db.begin_write().unwrap();
            let p = load_and_validate_unwind_plan(&w, 8453, 6, None).unwrap();
            w.abort().unwrap();
            p
        };
        let dump = assert_unwind_matches_reference(&[(8453, &rows)], 8453, 6, &plan);
        assert_eq!(
            dump.ts_idx.get(&(8453, 150)),
            Some(&2),
            "untouched non-monotonic surviving block 2 (ts 150 > anc_ts) must stay indexed"
        );
        assert_eq!(
            dump.ts_idx.get(&(8453, 170)),
            None,
            "unwound block 8 at ts 170 > anc_ts matches BEFORE early-break removal"
        );
        assert_eq!(
            dump.ts_idx.get(&(8453, 110)),
            Some(&4),
            "non-monotonic unwound ts 110 < anc_ts must restore surviving block 4"
        );
        assert_eq!(
            dump.ts_idx.get(&(8453, 112)),
            None,
            "non-monotonic unwound ts 112 with no surviving block must be removed"
        );
        assert_eq!(
            dump.ts_idx.get(&(8453, 120)),
            Some(&6),
            "same-second boundary ts 120 must restore ancestor block 6"
        );
    }

    #[test]
    fn delete_unwound_rows_matches_reference_on_non_contiguous_keys_fallback() {
        let rows: Vec<(u64, u64)> = (1u64..=10).map(|b| (b, 1_750_000_000 + b)).collect();
        let anc_hdr = BlockHeaderRecord {
            block_number: 4,
            block_hash: mk_hash(4),
            parent_hash: mk_hash(3),
            state_root: mk_hash(4 ^ 0x5555),
            timestamp: 1_750_000_004,
            base_fee_per_gas: 1_000_000_000,
        };
        let plan = ValidatedUnwindPlan {
            ancestor_header: Some(anc_hdr),
            tip_header: None,
            // Deliberately non-contiguous keys (skips 6 and 8) to exercise fallback loop
            keys_to_remove: vec![5, 7, 9, 10],
            ts_to_remove: vec![1_750_000_005, 1_750_000_007, 1_750_000_009, 1_750_000_010],
            reverse_deltas: Vec::new(),
        };
        let dump = assert_unwind_matches_reference(&[(8453, &rows)], 8453, 4, &plan);
        assert!(
            dump.blocks.contains_key(&(8453, 6)) && dump.blocks.contains_key(&(8453, 8)),
            "non-contiguous fallback must not delete unrequested blocks 6 and 8"
        );
    }

    #[test]
    fn delete_unwound_rows_matches_reference_on_deep_1024_block_unwind() {
        let base_ts = 1_765_000_000u64;
        let rows: Vec<(u64, u64)> = (1u64..=1_280).map(|b| (b, base_ts + b)).collect();
        let db = seed_in_memory_db(&[(1, &rows)]);
        let plan = {
            let w = db.begin_write().unwrap();
            let p = load_and_validate_unwind_plan(&w, 1, 256, None).unwrap();
            w.abort().unwrap();
            p
        };
        let dump = assert_unwind_matches_reference(&[(1, &rows)], 1, 256, &plan);
        assert_eq!(dump.blocks.len(), 256, "exactly 256 blocks must survive");
        assert_eq!(dump.deltas.len(), 256, "exactly 256 deltas must survive");
        assert_eq!(dump.aux.len(), 256, "exactly 256 aux rows must survive");
        assert_eq!(
            dump.ts_idx.len(),
            256,
            "exactly 256 ts_idx rows must survive"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_without_aux(path: &Path) -> Result<Database, redb::Error> {
        let db = Database::create(path)?;
        let write = db.begin_write()?;
        write.open_table(BLOCKS_TABLE)?;
        write.open_table(DELTAS_TABLE)?;
        write.open_table(TS_TO_BLOCK_TABLE)?;
        write.open_table(GENERATION_TABLE)?;
        write.commit()?;
        Ok(db)
    }

    #[test]
    fn open_initializes_missing_aux_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.redb");
        drop(create_without_aux(&path).unwrap());

        let journal = RedbJournal::open(&path).unwrap();
        assert_eq!(journal.aux_delta_bytes(Chain::Base, 100).unwrap(), None);
    }

    #[test]
    fn open_rejects_incompatible_aux_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.redb");
        let db = create_without_aux(&path).unwrap();
        let write = db.begin_write().unwrap();
        write
            .open_table(TableDefinition::<u64, u64>::new("aux_deltas"))
            .unwrap();
        write.commit().unwrap();
        drop(db);

        assert!(
            matches!(RedbJournal::open(&path), Err(PoolStateError::Journal(e)) if e.contains("aux_deltas")),
            "opening all five table names must still validate their types"
        );
    }

    #[test]
    fn aux_prefixes_match_owned_reads_in_memory_and_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let chain = Chain::Base;
        let rows: &[&[u8]] = &[
            b"",
            b"HPM-AUX-7",
            b"HPM-AUX-8L",
            b"HPM-AUX-8L\xff",
            b"other-HPM-AUX-5\0",
            b"HPM-AUX-5\0",
            b"HPM-AUX-7\0\xff",
            b"HPM-AUX-8L\0",
            b"HPM-AUX-8L\0payload",
            b"HPM-AUX-8\0payload",
        ];
        for journal in [
            RedbJournal::open_in_memory().unwrap(),
            RedbJournal::open(&dir.path().join("index.redb")).unwrap(),
        ] {
            let write = journal.db.begin_write().unwrap();
            {
                let mut table = write.open_table(AUX_DELTAS_TABLE).unwrap();
                for (block, &raw) in (1_u64..).zip(rows) {
                    table.insert((chain.chain_id().0, block), raw).unwrap();
                }
            }
            write.commit().unwrap();

            // Block zero has no row. An empty prefix matches even an empty row, but never a miss.
            let probes: &[&[&[u8]]] = &[
                &[],
                &[b""],
                &[b"HPM-AUX-5\0", b"HPM-AUX-7\0"],
                &[b"HPM-AUX-8L\0"],
            ];
            let expected_rows = std::iter::once(None).chain(rows.iter().copied().map(Some));
            for (block, expected) in (0_u64..).zip(expected_rows) {
                let owned = journal.aux_delta_bytes(chain, block).unwrap();
                assert_eq!(owned.as_deref(), expected, "block {block}");
                for &prefixes in probes {
                    assert_eq!(
                        journal
                            .aux_delta_starts_with_any(chain, block, prefixes)
                            .unwrap(),
                        expected.is_some_and(|raw| prefixes.iter().any(|p| raw.starts_with(p))),
                        "block {block}, prefixes {prefixes:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn aux_prefix_check_propagates_the_same_table_error_as_an_owned_read() {
        let journal = RedbJournal::open_in_memory().unwrap();
        let write = journal.db.begin_write().unwrap();
        assert!(write.delete_table(AUX_DELTAS_TABLE).unwrap());
        write.commit().unwrap();

        let owned = journal.aux_delta_bytes(Chain::Base, 1).unwrap_err();
        let probe = journal
            .aux_delta_starts_with_any(Chain::Base, 1, &[b"x"])
            .unwrap_err();
        assert!(matches!(probe, PoolStateError::Journal(_)));
        assert_eq!(probe.to_string(), owned.to_string());
    }

    #[test]
    fn open_in_memory_matches_on_disk_journal_headers_and_deltas() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.redb");
        let disk = RedbJournal::open(&path).unwrap();
        let mem = RedbJournal::open_in_memory().unwrap();

        let h1 = BlockHeaderRecord {
            block_number: 100,
            block_hash: B256Bytes([0x11; 32]),
            parent_hash: B256Bytes([0x10; 32]),
            state_root: B256Bytes([0xAA; 32]),
            timestamp: 1_700_000_200,
            base_fee_per_gas: 1_000_000,
        };
        let d1 = ReversibleBlockDelta {
            block_number: 100,
            block_hash: h1.block_hash,
            parent_hash: h1.parent_hash,
            uni_v2_deltas: vec![UniV2Delta {
                row_index: 0,
                prev_reserve0: 10,
                prev_reserve1: 20,
                next_reserve0: 15,
                next_reserve1: 25,
            }],
            clmm_deltas: Vec::new(),
        };

        disk.append_block_delta(Chain::Base, h1, &d1).unwrap();
        mem.append_block_delta(Chain::Base, h1, &d1).unwrap();
        drop(disk);
        let disk = RedbJournal::open(&path).unwrap();

        assert_eq!(
            disk.block_header(Chain::Base, 100).unwrap(),
            mem.block_header(Chain::Base, 100).unwrap()
        );
        assert_eq!(
            disk.latest_block(Chain::Base).unwrap(),
            mem.latest_block(Chain::Base).unwrap()
        );
        assert_eq!(
            disk.current_generation(Chain::Base).unwrap(),
            mem.current_generation(Chain::Base).unwrap()
        );
    }
}

#[cfg(test)]
mod block_headers_range_tests {
    use alloy_primitives::B256;

    use super::*;

    fn test_hash(tag: u8, height: u64) -> B256Bytes {
        let mut raw = [0_u8; 32];
        raw[0] = tag;
        let bytes = height.to_be_bytes();
        let mut idx = 0_usize;
        while idx < bytes.len() {
            if let (Some(dst), Some(src)) = (raw.get_mut(24 + idx), bytes.get(idx)) {
                *dst = *src;
            }
            idx += 1;
        }
        B256Bytes::from(B256::from(raw))
    }

    fn append_chain_headers(journal: &RedbJournal, chain: Chain, tag: u8, start: u64, end: u64) {
        for blk in start..=end {
            let hash = test_hash(tag, blk);
            let parent = test_hash(tag, blk.saturating_sub(1));
            let hdr = BlockHeaderRecord {
                block_number: blk,
                block_hash: hash,
                parent_hash: parent,
                state_root: B256Bytes::from(B256::repeat_byte(0x22)),
                timestamp: 1_700_000_000 + blk * 12,
                base_fee_per_gas: 1_000_000_000,
            };
            let delta = ReversibleBlockDelta {
                block_number: blk,
                block_hash: hash,
                parent_hash: parent,
                uni_v2_deltas: Vec::new(),
                clmm_deltas: Vec::new(),
            };
            journal.append_block_delta(chain, hdr, &delta).unwrap();
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "unit test verifying multi-chain isolation, empty/inverted bounds, gaps, and integrity failures"
    )]
    fn block_headers_range_enforces_multichain_isolation_bounds_and_gaps() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = RedbJournal::open(&tmp.path().join("range.redb")).unwrap();

        // Empty journal & inverted bounds return empty cleanly.
        assert!(
            journal
                .block_headers_range(Chain::EthereumMainnet, 0, 100)
                .unwrap()
                .is_empty(),
            "empty journal must return empty range"
        );
        assert!(
            journal
                .block_headers_range(Chain::EthereumMainnet, 50, 49)
                .unwrap()
                .is_empty(),
            "inverted bounds must return empty range"
        );

        // Populate all four chains across overlapping heights to verify strict chain_id boundaries.
        append_chain_headers(&journal, Chain::EthereumMainnet, 0x01, 100, 110);
        append_chain_headers(&journal, Chain::Optimism, 0x0a, 95, 115);
        append_chain_headers(&journal, Chain::Base, 0x84, 100, 105);
        append_chain_headers(&journal, Chain::ArbitrumOne, 0xa4, 102, 108);

        // Inverted bounds still return empty even when rows exist.
        assert!(
            journal
                .block_headers_range(Chain::EthereumMainnet, 108, 102)
                .unwrap()
                .is_empty(),
            "inverted bounds on populated journal must return empty"
        );

        // Full-range scan (0..=u64::MAX) must never bleed adjacent chain_ids in.
        let eth_all = journal
            .block_headers_range(Chain::EthereumMainnet, 0, u64::MAX)
            .unwrap();
        assert_eq!(eth_all.len(), 11);
        assert_eq!(
            eth_all.iter().map(|h| h.block_number).collect::<Vec<_>>(),
            (100_u64..=110).collect::<Vec<_>>()
        );
        for hdr in &eth_all {
            assert_eq!(hdr.block_hash, test_hash(0x01, hdr.block_number));
        }

        let base_slice = journal.block_headers_range(Chain::Base, 101, 104).unwrap();
        assert_eq!(
            base_slice
                .iter()
                .map(|h| h.block_number)
                .collect::<Vec<_>>(),
            vec![101, 102, 103, 104]
        );
        for hdr in &base_slice {
            assert_eq!(hdr.block_hash, test_hash(0x84, hdr.block_number));
        }

        // Exact single-block range & out-of-bounds range.
        let single = journal
            .block_headers_range(Chain::ArbitrumOne, 105, 105)
            .unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single.first().map(|h| h.block_number), Some(105));
        assert!(
            journal
                .block_headers_range(Chain::ArbitrumOne, 200, 300)
                .unwrap()
                .is_empty(),
            "disjoint range must return empty"
        );

        // Introduce an explicit interior gap (remove block 104 and 107 from EthereumMainnet).
        {
            let wtxn = journal.db.begin_write().unwrap();
            {
                let mut blocks = wtxn.open_table(BLOCKS_TABLE).unwrap();
                let cid = Chain::EthereumMainnet.chain_id().0;
                let _ = blocks.remove((cid, 104)).unwrap();
                let _ = blocks.remove((cid, 107)).unwrap();
            }
            wtxn.commit().unwrap();
        }
        let with_gaps = journal
            .block_headers_range(Chain::EthereumMainnet, 102, 109)
            .unwrap();
        assert_eq!(
            with_gaps.iter().map(|h| h.block_number).collect::<Vec<_>>(),
            vec![102, 103, 105, 106, 108, 109]
        );

        // Corrupt a stored header's internal block_number -> must fail closed with JournalIntegrity.
        {
            let corrupt = BlockHeaderRecord {
                block_number: 999,
                block_hash: test_hash(0x01, 106),
                parent_hash: test_hash(0x01, 105),
                state_root: B256Bytes::from(B256::repeat_byte(0x22)),
                timestamp: 1_700_000_000,
                base_fee_per_gas: 1_000_000_000,
            };
            let raw = rkyv::to_bytes::<RkyvError>(&corrupt).unwrap();
            let wtxn = journal.db.begin_write().unwrap();
            {
                let mut blocks = wtxn.open_table(BLOCKS_TABLE).unwrap();
                let _ = blocks
                    .insert((Chain::EthereumMainnet.chain_id().0, 106), raw.as_slice())
                    .unwrap();
            }
            wtxn.commit().unwrap();
        }
        let err = journal
            .block_headers_range(Chain::EthereumMainnet, 105, 108)
            .unwrap_err();
        assert!(
            matches!(err, PoolStateError::JournalIntegrity(_)),
            "mismatched archived block_number must return JournalIntegrity, got {err:?}"
        );
    }
}

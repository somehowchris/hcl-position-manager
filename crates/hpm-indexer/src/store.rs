//! Durable `redb` + crash-atomic `rkyv` storage and lock-free `scc::HashMap` live snapshot
//! registry (`SPEC-06 §3.5`, `SPEC-08 §4`).
//!
//! Strictly enforces:
//! - Lock-free per-chain `Arc<PoolSnapshot>` publication via `scc::HashMap` (ZERO `dashmap`,
//!   ZERO `std::sync::Mutex`, ZERO `.await` while holding any lock/guard).
//! - Crash-atomic `rkyv` snapshot writes (`temp file + fsync + rename + parent dir fsync`) via
//!   [`PoolSnapshot::write_rkyv_file`].
//! - Persistent `redb` tables for `RedbJournal`, timestamp-to-block binary-search caching,
//!   resumable `eth_getLogs` watermarks, and historical wallet checkpoints.

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use hpm_domain::Chain;
use hpm_pool_state::{B256Bytes, PoolSnapshot, RedbJournal};
use hpm_rpc::SnapshotHeader;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::error::IndexerError;

/// `(chain_id, block_number) -> rkyv CachedHeaderRecord` for archive binary-search reuse.
const BLOCK_HEADER_CACHE_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("block_header_cache");

/// `(chain_id, target_timestamp_unix_secs) -> rkyv CachedHeaderRecord` for O(1) `ts_to_block` hits.
const TS_RESOLUTION_CACHE_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("ts_to_block");

/// `(chain_id, owner_bytes, topic_set_hash) -> last_finalized_block` for resumable `eth_getLogs`.
const LOG_WATERMARK_TABLE: TableDefinition<'static, (u64, [u8; 20], [u8; 32]), u64> =
    TableDefinition::new("log_scan_watermarks");

/// `(chain_id, owner_bytes, block_number) -> rkyv bytes` for cached historical checkpoints.
const HISTORICAL_CHECKPOINT_TABLE: TableDefinition<'static, (u64, [u8; 20], u64), &'static [u8]> =
    TableDefinition::new("historical_checkpoints");

/// `(chain_id, block_number) -> rkyv ReversibleAuxiliaryDelta` for `AeroV2` & `Erc4626` reorg unwind.
const AUX_DELTAS_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("auxiliary_block_deltas");

/// Reversible before/after diff for one `AeroV2SoA` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct AeroV2AuxDelta {
    /// Row index inside `AeroV2SoA`.
    pub row_index: u32,
    /// Pre-block reserve0.
    pub prev_reserve0: hpm_pool_state::U256Bytes,
    /// Pre-block reserve1.
    pub prev_reserve1: hpm_pool_state::U256Bytes,
    /// Post-block reserve0.
    pub next_reserve0: hpm_pool_state::U256Bytes,
    /// Post-block reserve1.
    pub next_reserve1: hpm_pool_state::U256Bytes,
}

/// Reversible before/after diff for one `Erc4626EdgeSoA` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct Erc4626AuxDelta {
    /// Row index inside `Erc4626EdgeSoA`.
    pub row_index: u32,
    /// Pre-block `totalAssets`.
    pub prev_total_assets: hpm_pool_state::U256Bytes,
    /// Pre-block `totalSupply`.
    pub prev_total_supply: hpm_pool_state::U256Bytes,
    /// Post-block `totalAssets`.
    pub next_total_assets: hpm_pool_state::U256Bytes,
    /// Post-block `totalSupply`.
    pub next_total_supply: hpm_pool_state::U256Bytes,
}

/// Reversible before/after diff for one hydrated CLMM `TickPageStore` `liquidity_net` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ClmmTickNetAuxDelta {
    /// Owning CLMM partition (`UniV3`, `AeroCl`, or `UniV4`).
    pub protocol: hpm_pool_state::PoolKindTag,
    /// Flat index inside `ClmmSoA::ticks.liquidity_net`.
    pub tick_entry_index: u32,
    /// Pre-block `liquidity_net`.
    pub prev_liquidity_net: i128,
    /// Post-block `liquidity_net`.
    pub next_liquidity_net: i128,
}

/// Complete reversible auxiliary-pool delta for one mined block (`AeroV2` + `Erc4626` + CLMM
/// hydrated `TickPageStore` `liquidity_net` updates).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ReversibleAuxiliaryDelta {
    /// Block number.
    pub block_number: u64,
    /// Block hash.
    pub block_hash: B256Bytes,
    /// `AeroV2` reserve diffs.
    pub aero_v2_deltas: Vec<AeroV2AuxDelta>,
    /// `Erc4626` asset/supply diffs.
    pub erc4626_deltas: Vec<Erc4626AuxDelta>,
    /// Hydrated CLMM tick-page `liquidity_net` diffs (`Mint` / `Burn` / `ModifyLiquidity`).
    pub clmm_tick_net_deltas: Vec<ClmmTickNetAuxDelta>,
}

/// Compact `rkyv`-archived block header stored in `redb` caches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CachedHeaderRecord {
    /// Numeric EVM chain ID.
    pub chain_id: u64,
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

impl CachedHeaderRecord {
    /// Converts a [`SnapshotHeader`] into a persistent [`CachedHeaderRecord`].
    #[must_use]
    pub fn from_snapshot_header(header: &SnapshotHeader) -> Self {
        Self {
            chain_id: header.chain.chain_id().0,
            block_number: header.block_number,
            block_hash: B256Bytes::from(header.block_hash),
            parent_hash: B256Bytes::from(header.parent_hash),
            state_root: B256Bytes::from(header.state_root),
            timestamp: header.timestamp,
            base_fee_per_gas: header.base_fee_per_gas,
        }
    }

    /// Converts back to a validated [`SnapshotHeader`].
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::PoolState`] if `chain_id` is unsupported.
    pub fn to_snapshot_header(self) -> Result<SnapshotHeader, IndexerError> {
        let chain =
            Chain::from_chain_id(self.chain_id).map_err(hpm_pool_state::PoolStateError::from)?;
        Ok(SnapshotHeader {
            chain,
            block_number: self.block_number,
            block_hash: self.block_hash.to_b256(),
            parent_hash: self.parent_hash.to_b256(),
            state_root: self.state_root.to_b256(),
            timestamp: self.timestamp,
            base_fee_per_gas: self.base_fee_per_gas,
            excess_blob_gas: None,
            prevrandao: None,
        })
    }
}

/// Tightest cached `(lower_bound, upper_bound)` block headers bracketing a target timestamp.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CachedTimestampBracket {
    /// Highest cached block in `[low_block, high_block]` with `timestamp <= target_unix_secs`.
    pub lower: Option<SnapshotHeader>,
    /// Lowest cached block in `[low_block, high_block]` with `timestamp > target_unix_secs`.
    pub upper: Option<SnapshotHeader>,
}

/// Durable storage & lock-free active snapshot registry backing `hpm-indexer`.
#[derive(Debug)]
pub struct IndexerStore {
    data_dir: PathBuf,
    snapshot_dir: PathBuf,
    journal: RedbJournal,
    meta_db: Database,
    active_snapshots: scc::HashMap<Chain, Arc<PoolSnapshot>>,
}

impl IndexerStore {
    /// Opens (or initializes) an [`IndexerStore`] rooted at `data_dir`.
    ///
    /// Layout created under `data_dir`:
    /// - `index.redb`: ACID `hpm_pool_state::RedbJournal` (blocks, reversible deltas, generations)
    /// - `history_cache.redb`: `ts_to_block`, archive header cache, log watermarks, checkpoints
    /// - `snapshots/`: crash-atomic `rkyv` [`PoolSnapshot`] files
    ///
    /// Automatically recovers any previously committed `JournalGeneration` snapshots into the
    /// lock-free `scc::HashMap` on startup.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on filesystem, `redb`, or snapshot validation failure.
    pub fn open(data_dir: &Path) -> Result<Self, IndexerError> {
        fs::create_dir_all(data_dir)?;
        let snapshot_dir = data_dir.join("snapshots");
        fs::create_dir_all(&snapshot_dir)?;

        let journal = RedbJournal::open(&data_dir.join("index.redb"))?;
        let meta_db = Database::create(data_dir.join("history_cache.redb")).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open history_cache.redb: {e}")))
        })?;

        let write_txn = meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin init txn: {e}"))))?;
        {
            let _ = write_txn
                .open_table(BLOCK_HEADER_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("init block cache: {e}"))))?;
            let _ = write_txn
                .open_table(TS_RESOLUTION_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("init ts_to_block: {e}"))))?;
            let _ = write_txn
                .open_table(LOG_WATERMARK_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("init watermarks: {e}"))))?;
            let _ = write_txn
                .open_table(HISTORICAL_CHECKPOINT_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("init checkpoints: {e}"))))?;
            let _ = write_txn
                .open_table(AUX_DELTAS_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("init aux deltas: {e}"))))?;
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit init txn: {e}"))))?;

        let active_snapshots = scc::HashMap::new();
        let store = Self {
            data_dir: data_dir.to_path_buf(),
            snapshot_dir,
            journal,
            meta_db,
            active_snapshots,
        };
        store.recover_published_snapshots()?;
        Ok(store)
    }

    /// Root data directory containing `index.redb`, `history_cache.redb`, and `snapshots/`.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Directory containing crash-atomically published `.rkyv` [`PoolSnapshot`] files.
    #[must_use]
    pub fn snapshot_dir(&self) -> &Path {
        &self.snapshot_dir
    }

    /// Borrows the underlying ACID [`RedbJournal`].
    #[must_use]
    pub const fn journal(&self) -> &RedbJournal {
        &self.journal
    }

    /// Returns the currently active immutable `Arc<PoolSnapshot>` for `chain` without locking
    /// across async boundaries.
    #[must_use]
    pub fn active_snapshot(&self, chain: Chain) -> Option<Arc<PoolSnapshot>> {
        self.active_snapshots
            .read_sync(&chain, |_, v| Arc::clone(v))
    }

    /// Publishes an in-memory `Arc<PoolSnapshot>` into the lock-free `scc::HashMap` without
    /// writing a new disk file (used after `RedbJournal::rollback_snapshot_to_block` has already
    /// durably persisted the rolled-back generation file).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::PoolState`] if `snapshot` violates any routing invariant.
    pub fn set_active_snapshot_in_memory(
        &self,
        chain: Chain,
        snapshot: PoolSnapshot,
    ) -> Result<Arc<PoolSnapshot>, IndexerError> {
        snapshot.validate_invariants()?;
        let arc = Arc::new(snapshot);
        let _ = self.active_snapshots.upsert_sync(chain, Arc::clone(&arc));
        Ok(arc)
    }

    /// Validates `snapshot`, writes it crash-atomically to disk (`temp file + fsync + rename +
    /// parent dir fsync`) as both a content-labeled `.rkyv` snapshot and `latest-chain-<id>.rkyv`,
    /// and publishes `Arc<PoolSnapshot>` into the lock-free `scc::HashMap`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on invariant validation, `rkyv` encoding, or disk write failure.
    pub fn publish_snapshot(
        &self,
        chain: Chain,
        snapshot: PoolSnapshot,
    ) -> Result<(Arc<PoolSnapshot>, PathBuf), IndexerError> {
        snapshot.validate_invariants()?;
        let cid = chain.chain_id().0;
        if snapshot.header.chain_id != cid {
            return Err(IndexerError::InvalidInput(Cow::Owned(format!(
                "snapshot chain_id {} != target chain {chain} ({cid})",
                snapshot.header.chain_id
            ))));
        }

        let hash_hex = format!("{:x}", snapshot.header.block_hash.to_b256());
        let hash_prefix = hash_hex.get(..16).unwrap_or(hash_hex.as_str());
        let file_name = format!(
            "chain-{cid}-block-{}-{hash_prefix}.rkyv",
            snapshot.header.block_number
        );
        let versioned_path = self.snapshot_dir.join(&file_name);
        let latest_path = self.snapshot_dir.join(format!("latest-chain-{cid}.rkyv"));

        snapshot.write_rkyv_file(&versioned_path)?;
        snapshot.write_rkyv_file(&latest_path)?;

        let arc = Arc::new(snapshot);
        let _ = self.active_snapshots.upsert_sync(chain, Arc::clone(&arc));
        Ok((arc, versioned_path))
    }

    /// Loads and validates a [`PoolSnapshot`] directly from an `.rkyv` file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::PoolState`] on I/O, alignment, or invariant validation failure.
    pub fn load_snapshot_file(path: &Path) -> Result<PoolSnapshot, IndexerError> {
        let aligned = PoolSnapshot::read_aligned_file(path)?;
        Ok(PoolSnapshot::from_rkyv_bytes(aligned.as_slice())?)
    }

    /// Persists a fetched archive [`SnapshotHeader`] into `block_header_cache`.
    ///
    /// Does **not** write to `ts_to_block`: timestamp upper-bound entries are recorded strictly
    /// by [`Self::cache_ts_resolution`] after `block + 1` is proven to exceed the target timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn cache_block_header(&self, header: &SnapshotHeader) -> Result<(), IndexerError> {
        let cid = header.chain.chain_id().0;
        let record = CachedHeaderRecord::from_snapshot_header(header);
        let encoded = rkyv::to_bytes::<RkyvError>(&record)
            .map_err(|e| IndexerError::Archive(Cow::Owned(format!("encode header cache: {e}"))))?;

        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin header write: {e}"))))?;
        {
            let mut blk_table = write_txn
                .open_table(BLOCK_HEADER_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open header cache: {e}"))))?;
            blk_table
                .insert((cid, header.block_number), encoded.as_slice())
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("insert header cache: {e}")))
                })?;
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit header write: {e}"))))?;
        Ok(())
    }

    /// Looks up a cached archive [`SnapshotHeader`] by exact `(chain, block_number)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_cached_block_header(
        &self,
        chain: Chain,
        block_number: u64,
    ) -> Result<Option<SnapshotHeader>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin header read: {e}"))))?;
        let table = read_txn
            .open_table(BLOCK_HEADER_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open header cache: {e}"))))?;
        let Some(guard) = table
            .get((cid, block_number))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get header cache: {e}"))))?
        else {
            return Ok(None);
        };
        Ok(Some(
            decode_cached_header(guard.value())?.to_snapshot_header()?,
        ))
    }

    /// Persists a resolved `(chain, target_unix_secs) -> SnapshotHeader` mapping in `ts_to_block`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on write failure.
    pub fn cache_ts_resolution(
        &self,
        chain: Chain,
        target_unix_secs: u64,
        header: &SnapshotHeader,
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let record = CachedHeaderRecord::from_snapshot_header(header);
        let encoded = rkyv::to_bytes::<RkyvError>(&record)
            .map_err(|e| IndexerError::Archive(Cow::Owned(format!("encode ts resolution: {e}"))))?;

        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin ts write: {e}"))))?;
        {
            let mut ts_table = write_txn
                .open_table(TS_RESOLUTION_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open ts table: {e}"))))?;
            ts_table
                .insert((cid, target_unix_secs), encoded.as_slice())
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert ts table: {e}"))))?;
            let mut blk_table = write_txn
                .open_table(BLOCK_HEADER_CACHE_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open blk table: {e}"))))?;
            blk_table
                .insert((cid, header.block_number), encoded.as_slice())
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert blk table: {e}"))))?;
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit ts write: {e}"))))?;
        Ok(())
    }

    /// Looks up a previously resolved timestamp entry in `ts_to_block`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_cached_ts_resolution(
        &self,
        chain: Chain,
        target_unix_secs: u64,
    ) -> Result<Option<SnapshotHeader>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin ts read: {e}"))))?;
        let table = read_txn
            .open_table(TS_RESOLUTION_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open ts table: {e}"))))?;
        let Some(guard) = table
            .get((cid, target_unix_secs))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get ts table: {e}"))))?
        else {
            return Ok(None);
        };
        Ok(Some(
            decode_cached_header(guard.value())?.to_snapshot_header()?,
        ))
    }

    /// Scans cached block headers in `[low_block, high_block]` to return the tightest cached
    /// `(lower, upper)` bracket around `target_unix_secs`, allowing monotonic binary search to
    /// skip already-known ranges or prove exact adjacency with zero RPC calls.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn cached_timestamp_bracket(
        &self,
        chain: Chain,
        target_unix_secs: u64,
        low_block: u64,
        high_block: u64,
    ) -> Result<CachedTimestampBracket, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin bracket read: {e}"))))?;
        let table = read_txn
            .open_table(BLOCK_HEADER_CACHE_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open blk table: {e}"))))?;

        let mut bracket = CachedTimestampBracket::default();
        for entry in table
            .range((cid, low_block)..=(cid, high_block))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range blk table: {e}"))))?
        {
            let (_k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter blk table: {e}"))))?;
            let hdr = decode_cached_header(v.value())?.to_snapshot_header()?;
            if hdr.timestamp <= target_unix_secs {
                bracket.lower = Some(hdr);
            } else {
                bracket.upper = Some(hdr);
                break;
            }
        }
        Ok(bracket)
    }

    /// Reads the last finalized log-scan block watermark for `(chain, owner, topic_set_hash)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` read failure.
    pub fn get_log_watermark(
        &self,
        chain: Chain,
        owner: Address,
        topic_set_hash: B256,
    ) -> Result<Option<u64>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin watermark read: {e}"))))?;
        let table = read_txn
            .open_table(LOG_WATERMARK_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open watermark table: {e}"))))?;
        let val = table
            .get((cid, owner.into_array(), topic_set_hash.0))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get watermark: {e}"))))?
            .map(|g| g.value());
        Ok(val)
    }

    /// Updates the log-scan watermark for `(chain, owner, topic_set_hash)` monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn set_log_watermark(
        &self,
        chain: Chain,
        owner: Address,
        topic_set_hash: B256,
        last_scanned_block: u64,
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin watermark write: {e}"))))?;
        {
            let mut table = write_txn.open_table(LOG_WATERMARK_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open watermark table: {e}")))
            })?;
            table
                .insert(
                    (cid, owner.into_array(), topic_set_hash.0),
                    last_scanned_block,
                )
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert watermark: {e}"))))?;
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit watermark: {e}"))))?;
        Ok(())
    }

    /// Stores raw serialized bytes for a historical checkpoint at `(chain, owner, block_number)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` write failure.
    pub fn put_raw_historical_checkpoint(
        &self,
        chain: Chain,
        owner: Address,
        block_number: u64,
        encoded: &[u8],
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin checkpoint write: {e}"))))?;
        {
            let mut table = write_txn
                .open_table(HISTORICAL_CHECKPOINT_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open checkpoint table: {e}")))
                })?;
            table
                .insert((cid, owner.into_array(), block_number), encoded)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert checkpoint: {e}"))))?;
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit checkpoint: {e}"))))?;
        Ok(())
    }

    /// Reads raw serialized bytes for a cached historical checkpoint at `(chain, owner, block_number)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` read failure.
    pub fn get_raw_historical_checkpoint(
        &self,
        chain: Chain,
        owner: Address,
        block_number: u64,
    ) -> Result<Option<Vec<u8>>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin checkpoint read: {e}"))))?;
        let table = read_txn
            .open_table(HISTORICAL_CHECKPOINT_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open checkpoint table: {e}"))))?;
        let found = table
            .get((cid, owner.into_array(), block_number))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get checkpoint: {e}"))))?
            .map(|g| g.value().to_vec());
        Ok(found)
    }

    /// Persists a reversible auxiliary-pool delta (`AeroV2`, `Erc4626`, and CLMM `TickPageStore`
    /// `liquidity_net`) for `(chain, block)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on persistence failure.
    pub fn put_auxiliary_delta(
        &self,
        chain: Chain,
        delta: &ReversibleAuxiliaryDelta,
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let encoded = rkyv::to_bytes::<RkyvError>(delta)
            .map_err(|e| IndexerError::Archive(Cow::Owned(format!("encode aux delta: {e}"))))?;
        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin aux delta write: {e}"))))?;
        {
            let mut table = write_txn
                .open_table(AUX_DELTAS_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open aux deltas: {e}"))))?;
            table
                .insert((cid, delta.block_number), encoded.as_slice())
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("insert aux delta: {e}"))))?;
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit aux delta: {e}"))))?;
        Ok(())
    }

    /// Loads all reversible auxiliary-pool deltas for blocks strictly above `common_ancestor_block`
    /// in reverse block order (highest block first) without mutating storage.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn plan_auxiliary_rollback(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
    ) -> Result<Vec<ReversibleAuxiliaryDelta>, IndexerError> {
        let Some(start) = common_ancestor_block.checked_add(1) else {
            return Ok(Vec::new());
        };
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin aux plan read: {e}"))))?;
        let table = read_txn
            .open_table(AUX_DELTAS_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open aux deltas: {e}"))))?;
        let mut out = Vec::new();
        for entry in table
            .range((cid, start)..=(cid, u64::MAX))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("range aux deltas: {e}"))))?
        {
            let (_k, v) = entry
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("iter aux deltas: {e}"))))?;
            out.push(decode_aux_delta(v.value())?);
        }
        out.reverse();
        Ok(out)
    }

    /// Deletes all reversible auxiliary-pool deltas strictly above `common_ancestor_block`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] on `redb` delete failure.
    pub fn truncate_auxiliary_deltas_above(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
    ) -> Result<(), IndexerError> {
        let Some(start) = common_ancestor_block.checked_add(1) else {
            return Ok(());
        };
        let cid = chain.chain_id().0;
        let write_txn = self
            .meta_db
            .begin_write()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin aux truncate: {e}"))))?;
        {
            let mut table = write_txn
                .open_table(AUX_DELTAS_TABLE)
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("open aux deltas: {e}"))))?;
            let mut keys = Vec::new();
            for entry in table
                .range((cid, start)..=(cid, u64::MAX))
                .map_err(|e| IndexerError::Store(Cow::Owned(format!("range aux deltas: {e}"))))?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter aux deltas: {e}")))
                })?;
                keys.push(k.value());
            }
            for k in keys {
                let _ = table.remove(k).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove aux delta: {e}")))
                })?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit aux truncate: {e}"))))?;
        Ok(())
    }

    fn recover_published_snapshots(&self) -> Result<(), IndexerError> {
        for chain in [
            Chain::EthereumMainnet,
            Chain::Base,
            Chain::Optimism,
            Chain::ArbitrumOne,
        ] {
            let journal_tip = self.journal.latest_block(chain)?;
            let latest_path = self
                .snapshot_dir
                .join(format!("latest-chain-{}.rkyv", chain.chain_id().0));
            let gen_path = self
                .journal
                .current_generation(chain)?
                .map(|g| self.snapshot_dir.join(&g.snapshot_file));

            // Prefer whichever durable snapshot matches the committed RedbJournal tip
            // (handling both post-rollback and post-reorg-resync restarts crash-atomically).
            let mut candidates: [Option<&Path>; 2] = [None, None];
            if latest_path.is_file() {
                candidates[0] = Some(latest_path.as_path());
            }
            if let Some(ref gp) = gen_path
                && gp.is_file()
            {
                candidates[1] = Some(gp.as_path());
            }

            let mut loaded_fallback: Option<PoolSnapshot> = None;
            let mut matched_tip = false;
            for cand in candidates.into_iter().flatten() {
                let snap = Self::load_snapshot_file(cand)?;
                let is_tip_match = journal_tip.is_some_and(|tip| {
                    snap.header.block_number == tip.block_number
                        && snap.header.block_hash == tip.block_hash
                });
                if is_tip_match {
                    let _ = self.active_snapshots.upsert_sync(chain, Arc::new(snap));
                    matched_tip = true;
                    break;
                }
                if loaded_fallback.is_none() {
                    loaded_fallback = Some(snap);
                }
            }

            if !matched_tip && let Some(snap) = loaded_fallback {
                let _ = self.active_snapshots.upsert_sync(chain, Arc::new(snap));
            }
        }
        Ok(())
    }
}

fn decode_cached_header(raw: &[u8]) -> Result<CachedHeaderRecord, IndexerError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<CachedHeaderRecord, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode cached header: {e}"))))
}

fn decode_aux_delta(raw: &[u8]) -> Result<ReversibleAuxiliaryDelta, IndexerError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<ReversibleAuxiliaryDelta, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode aux delta: {e}"))))
}

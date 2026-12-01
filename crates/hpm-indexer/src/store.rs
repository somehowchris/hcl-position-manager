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
use hpm_pool_state::{
    AuxDeltaPresencePolicy, B256Bytes, BlockHeaderRecord, PoolSnapshot, RedbJournal,
    ReversibleBlockDelta, U256Bytes, apply_forward_delta,
};
use hpm_rpc::SnapshotHeader;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::error::IndexerError;
use crate::hydration::{BalancerVaultBinding, PoolSeed};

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

/// `(chain_id, pool_address) -> rkyv PoolRefreshMetaRecord` (Balancer Vault bindings & Pendle
/// routers used during pinned `M10` delta refresh).
const POOL_REFRESH_META_TABLE: TableDefinition<'static, (u64, [u8; 20]), &'static [u8]> =
    TableDefinition::new("pool_refresh_meta");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
enum PoolRefreshMetaRecord {
    BalancerV2 { vault: [u8; 20], pool_id: [u8; 32] },
    BalancerV3 { vault: [u8; 20] },
    PendleRouter { router: [u8; 20] },
}

/// Reversible before/after diff for one `AeroV2SoA` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct AeroV2AuxDelta {
    /// Row index inside `AeroV2SoA`.
    pub row_index: u32,
    /// Pre-block reserve0.
    pub prev_reserve0: U256Bytes,
    /// Pre-block reserve1.
    pub prev_reserve1: U256Bytes,
    /// Post-block reserve0.
    pub next_reserve0: U256Bytes,
    /// Post-block reserve1.
    pub next_reserve1: U256Bytes,
}

/// Reversible before/after diff for one `Erc4626EdgeSoA` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct Erc4626AuxDelta {
    /// Row index inside `Erc4626EdgeSoA`.
    pub row_index: u32,
    /// Pre-block `totalAssets`.
    pub prev_total_assets: U256Bytes,
    /// Pre-block `totalSupply`.
    pub prev_total_supply: U256Bytes,
    /// Pre-block `maxDeposit`.
    pub prev_max_deposit: U256Bytes,
    /// Pre-block vault-wide `maxRedeem`.
    pub prev_max_redeem: U256Bytes,
    /// Post-block `totalAssets`.
    pub next_total_assets: U256Bytes,
    /// Post-block `totalSupply`.
    pub next_total_supply: U256Bytes,
    /// Post-block `maxDeposit`.
    pub next_max_deposit: U256Bytes,
    /// Post-block vault-wide `maxRedeem`.
    pub next_max_redeem: U256Bytes,
}

/// Reversible before/after diff for one CLMM `TickPageStore` `(pool_row, tick_idx)` entry
/// (`M11` / `R2-M4`).
///
/// Tracks BOTH `liquidity_net` and `liquidity_gross` symmetrically with zero bool fields:
/// - `prev_liquidity_gross == 0 && next_liquidity_gross > 0`: inserts tick in sorted order on
///   forward replay, removes on reverse rollback.
/// - `prev_liquidity_gross > 0 && next_liquidity_gross > 0`: updates `(net, gross)` in-place.
/// - `prev_liquidity_gross > 0 && next_liquidity_gross == 0`: removes cleared tick on forward
///   replay (eliminating ghost swap steps), re-inserts on reverse rollback!
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ClmmTickNetAuxDelta {
    /// Owning CLMM partition (`UniV3`, `AeroCl`, or `UniV4`).
    pub protocol: hpm_pool_state::PoolKindTag,
    /// Owning pool row index inside `ClmmSoA`.
    pub pool_row_index: u32,
    /// Tick index (`int24`).
    pub tick_idx: i32,
    /// Pre-block `liquidity_net` (`0` when `prev_liquidity_gross == 0`).
    pub prev_liquidity_net: i128,
    /// Pre-block `liquidity_gross` (`0` iff the tick was absent before this block).
    pub prev_liquidity_gross: u128,
    /// Post-block `liquidity_net` (`0` when `next_liquidity_gross == 0`).
    pub next_liquidity_net: i128,
    /// Post-block `liquidity_gross` (`0` iff the tick was cleared and removed in this block).
    pub next_liquidity_gross: u128,
}

/// Reversible before/after diff for one `CurveNgSoA` row (`M10`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct CurveNgAuxDelta {
    /// Row index inside `CurveNgSoA`.
    pub row_index: u32,
    /// Pre-block coin balances slice.
    pub prev_balances: Vec<U256Bytes>,
    /// Pre-block stored rate multipliers slice.
    pub prev_stored_rates: Vec<U256Bytes>,
    /// Pre-block `[initial_a, future_a, initial_a_time, future_a_time, fee, offpeg_fee_multiplier, admin_fee]`.
    pub prev_params: [u64; 7],
    /// Post-block coin balances slice.
    pub next_balances: Vec<U256Bytes>,
    /// Post-block stored rate multipliers slice.
    pub next_stored_rates: Vec<U256Bytes>,
    /// Post-block `[initial_a, future_a, initial_a_time, future_a_time, fee, offpeg_fee_multiplier, admin_fee]`.
    pub next_params: [u64; 7],
}

/// Reversible before/after diff for one `BalancerSoA` row (`M10`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct BalancerAuxDelta {
    /// Row index inside `BalancerSoA`.
    pub row_index: u32,
    /// Pre-block token balances slice.
    pub prev_balances: Vec<U256Bytes>,
    /// Pre-block WAD scaling factors slice.
    pub prev_scaling_factors: Vec<U256Bytes>,
    /// Pre-block swap fee (`1e18` WAD).
    pub prev_swap_fee_wad: u64,
    /// Pre-block normalized amplification `A`.
    pub prev_amplification: u64,
    /// Post-block token balances slice.
    pub next_balances: Vec<U256Bytes>,
    /// Post-block WAD scaling factors slice.
    pub next_scaling_factors: Vec<U256Bytes>,
    /// Post-block swap fee (`1e18` WAD).
    pub next_swap_fee_wad: u64,
    /// Post-block normalized amplification `A`.
    pub next_amplification: u64,
}

/// Reversible before/after diff for one `PendleLogitSoA` row (`M10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PendleAuxDelta {
    /// Row index inside `PendleLogitSoA`.
    pub row_index: u32,
    /// Pre-block `total_pt`.
    pub prev_total_pt: i128,
    /// Pre-block `total_sy`.
    pub prev_total_sy: i128,
    /// Pre-block `total_lp`.
    pub prev_total_lp: i128,
    /// Pre-block `scalar_root`.
    pub prev_scalar_root: i128,
    /// Pre-block `expiry`.
    pub prev_expiry: u64,
    /// Pre-block `ln_fee_rate_root`.
    pub prev_ln_fee_rate_root: u64,
    /// Pre-block pinned treasury `reserve_fee_percent` (`0..=100`).
    pub prev_reserve_fee_percent: u8,
    /// Pre-block `last_ln_implied_rate`.
    pub prev_last_ln_implied_rate: u64,
    /// Pre-block `py_index_stored`.
    pub prev_py_index_stored: U256Bytes,
    /// Pre-block `py_index_last_updated`.
    pub prev_py_index_last_updated: u64,
    /// Post-block `total_pt`.
    pub next_total_pt: i128,
    /// Post-block `total_sy`.
    pub next_total_sy: i128,
    /// Post-block `total_lp`.
    pub next_total_lp: i128,
    /// Post-block `scalar_root`.
    pub next_scalar_root: i128,
    /// Post-block `expiry`.
    pub next_expiry: u64,
    /// Post-block `ln_fee_rate_root`.
    pub next_ln_fee_rate_root: u64,
    /// Post-block pinned treasury `reserve_fee_percent` (`0..=100`).
    pub next_reserve_fee_percent: u8,
    /// Post-block `last_ln_implied_rate`.
    pub next_last_ln_implied_rate: u64,
    /// Post-block `py_index_stored`.
    pub next_py_index_stored: U256Bytes,
    /// Post-block `py_index_last_updated`.
    pub next_py_index_last_updated: u64,
}

/// Complete reversible auxiliary-pool delta for one mined block (`AeroV2`, `Erc4626`, CLMM
/// `TickPageStore` `liquidity_net`, `CurveNg`, `Balancer`, and `Pendle`).
#[derive(Clone, Debug, PartialEq, Eq, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct ReversibleAuxiliaryDelta {
    /// Block number.
    pub block_number: u64,
    /// Block hash.
    pub block_hash: B256Bytes,
    /// `AeroV2` reserve diffs.
    pub aero_v2_deltas: Vec<AeroV2AuxDelta>,
    /// `Erc4626` asset/supply/cap diffs.
    pub erc4626_deltas: Vec<Erc4626AuxDelta>,
    /// Hydrated CLMM tick-page `liquidity_net` & dynamic tick-insertion diffs.
    pub clmm_tick_net_deltas: Vec<ClmmTickNetAuxDelta>,
    /// `CurveNg` pinned refresh diffs.
    pub curve_ng_deltas: Vec<CurveNgAuxDelta>,
    /// `Balancer` pinned refresh diffs.
    pub balancer_deltas: Vec<BalancerAuxDelta>,
    /// `Pendle` pinned refresh diffs.
    pub pendle_deltas: Vec<PendleAuxDelta>,
}

impl ReversibleAuxiliaryDelta {
    /// Returns the total count of individual pool/tick updates inside this auxiliary delta.
    #[must_use]
    pub const fn total_updates(&self) -> usize {
        self.aero_v2_deltas
            .len()
            .saturating_add(self.erc4626_deltas.len())
            .saturating_add(self.clmm_tick_net_deltas.len())
            .saturating_add(self.curve_ng_deltas.len())
            .saturating_add(self.balancer_deltas.len())
            .saturating_add(self.pendle_deltas.len())
    }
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
    chain_sync_locks: scc::HashMap<Chain, Arc<AsyncMutex<()>>>,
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
            let _ = write_txn.open_table(POOL_REFRESH_META_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("init pool refresh meta: {e}")))
            })?;
        }
        write_txn
            .commit()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("commit init txn: {e}"))))?;

        let active_snapshots = scc::HashMap::new();
        let chain_sync_locks = scc::HashMap::new();
        let store = Self {
            data_dir: data_dir.to_path_buf(),
            snapshot_dir,
            journal,
            meta_db,
            active_snapshots,
            chain_sync_locks,
        };
        store.recover_published_snapshots()?;
        Ok(store)
    }

    /// Returns the per-chain async synchronization lock serializing delta sync, journal
    /// reconciliation, reorg rollbacks, and snapshot commits (`R2-M3`).
    #[must_use]
    pub fn chain_sync_lock(&self, chain: Chain) -> Arc<AsyncMutex<()>> {
        if let Some(lock) = self
            .chain_sync_locks
            .read_sync(&chain, |_, v| Arc::clone(v))
        {
            return lock;
        }
        let created = Arc::new(AsyncMutex::new(()));
        match self
            .chain_sync_locks
            .insert_sync(chain, Arc::clone(&created))
        {
            Ok(()) => created,
            Err(_) => self
                .chain_sync_locks
                .read_sync(&chain, |_, v| Arc::clone(v))
                .unwrap_or(created),
        }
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

    pub(crate) fn write_snapshot_files(
        &self,
        chain: Chain,
        snapshot: &PoolSnapshot,
    ) -> Result<PathBuf, IndexerError> {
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
        Ok(versioned_path)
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
        let versioned_path = self.write_snapshot_files(chain, &snapshot)?;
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

    /// Atomically persists `(BlockHeaderRecord, ReversibleBlockDelta, ReversibleAuxiliaryDelta)`
    /// inside **ONE** `RedbJournal` ACID write transaction (`R2-M3`), eliminating any crash or
    /// concurrency window between primary and auxiliary rollback data.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on header/aux block mismatch, parent-hash continuity failure,
    /// `rkyv` serialization failure, or `redb` commit failure.
    pub fn append_block_delta_atomic(
        &self,
        chain: Chain,
        header: BlockHeaderRecord,
        delta: &ReversibleBlockDelta,
        aux: &ReversibleAuxiliaryDelta,
    ) -> Result<(), IndexerError> {
        if aux.block_number != header.block_number || aux.block_hash != header.block_hash {
            return Err(IndexerError::PoolState(
                hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                    "auxiliary delta ({}, {}) disagrees with header ({}, {})",
                    aux.block_number, aux.block_hash, header.block_number, header.block_hash
                )),
            ));
        }
        let encoded_aux = rkyv::to_bytes::<RkyvError>(aux)
            .map_err(|e| IndexerError::Archive(Cow::Owned(format!("encode aux delta: {e}"))))?;
        self.journal
            .append_block_delta_with_aux(chain, header, delta, encoded_aux.as_slice())?;
        Ok(())
    }

    /// Decodes a raw `rkyv`-archived [`ReversibleAuxiliaryDelta`] payload from `RedbJournal`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Archive`] if `raw` is corrupted.
    pub fn decode_auxiliary_delta_bytes(
        raw: &[u8],
    ) -> Result<ReversibleAuxiliaryDelta, IndexerError> {
        decode_aux_delta(raw)
    }

    /// Loads all atomically committed reversible auxiliary-pool deltas strictly above
    /// `common_ancestor_block` in reverse block order (highest block first), failing closed if ANY
    /// journaled block is missing its atomic auxiliary row (`R2-M3`).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on missing ancestor, hash-chain failure, missing auxiliary row, or
    /// decode failure.
    pub fn plan_auxiliary_rollback(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
        expected_ancestor_hash: B256Bytes,
    ) -> Result<Vec<ReversibleAuxiliaryDelta>, IndexerError> {
        let planned = self.journal.plan_rollback_to_block_with_aux(
            chain,
            common_ancestor_block,
            expected_ancestor_hash,
            AuxDeltaPresencePolicy::RequirePresent,
        )?;
        let mut out = Vec::with_capacity(planned.len());
        for item in planned {
            let raw = item.aux_bytes.ok_or_else(|| {
                IndexerError::PoolState(hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                    "missing atomic auxiliary delta row for block {}",
                    item.delta.block_number
                )))
            })?;
            let aux = decode_aux_delta(&raw)?;
            if aux.block_number != item.delta.block_number
                || aux.block_hash != item.delta.block_hash
            {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "auxiliary delta header mismatch at block {}",
                        item.delta.block_number
                    )),
                ));
            }
            out.push(aux);
        }
        Ok(out)
    }

    /// Persists Balancer Vault bindings (`V2` / `V3`) and Pendle router addresses extracted from
    /// [`PoolSeed`]s so subsequent `DeltaSyncEngine` pinned refreshes (`M10`) can re-query live
    /// balances and market state without extra discovery calls.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on write failure.
    pub fn register_refresh_metadata_from_seeds(
        &self,
        chain: Chain,
        seeds: &[PoolSeed],
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let mut records: Vec<([u8; 20], PoolRefreshMetaRecord)> = Vec::new();
        for seed in seeds {
            match seed {
                PoolSeed::Balancer {
                    address,
                    vault_binding,
                    ..
                } => {
                    let rec = match *vault_binding {
                        BalancerVaultBinding::V2 { vault, pool_id } => {
                            PoolRefreshMetaRecord::BalancerV2 {
                                vault: vault.into_array(),
                                pool_id: pool_id.0,
                            }
                        }
                        BalancerVaultBinding::V3 { vault } => PoolRefreshMetaRecord::BalancerV3 {
                            vault: vault.into_array(),
                        },
                    };
                    records.push((address.into_array(), rec));
                }
                PoolSeed::Pendle { market, router, .. } => {
                    records.push((
                        market.into_array(),
                        PoolRefreshMetaRecord::PendleRouter {
                            router: router.into_array(),
                        },
                    ));
                }
                _ => {}
            }
        }
        if records.is_empty() {
            return Ok(());
        }

        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin refresh meta write: {e}")))
        })?;
        {
            let mut table = write_txn.open_table(POOL_REFRESH_META_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open refresh meta table: {e}")))
            })?;
            for (addr_bytes, rec) in records {
                let encoded = rkyv::to_bytes::<RkyvError>(&rec).map_err(|e| {
                    IndexerError::Archive(Cow::Owned(format!("encode refresh meta: {e}")))
                })?;
                table
                    .insert((cid, addr_bytes), encoded.as_slice())
                    .map_err(|e| {
                        IndexerError::Store(Cow::Owned(format!("insert refresh meta: {e}")))
                    })?;
            }
        }
        write_txn.commit().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("commit refresh meta write: {e}")))
        })?;
        Ok(())
    }

    /// Looks up a previously registered [`BalancerVaultBinding`] for `(chain, pool_address)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_balancer_vault_binding(
        &self,
        chain: Chain,
        pool_address: Address,
    ) -> Result<Option<BalancerVaultBinding>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self.meta_db.begin_read().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin refresh meta read: {e}")))
        })?;
        let table = read_txn.open_table(POOL_REFRESH_META_TABLE).map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("open refresh meta table: {e}")))
        })?;
        let Some(guard) = table
            .get((cid, pool_address.into_array()))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get refresh meta: {e}"))))?
        else {
            return Ok(None);
        };
        let binding = match decode_refresh_meta(guard.value())? {
            PoolRefreshMetaRecord::BalancerV2 { vault, pool_id } => {
                Some(BalancerVaultBinding::V2 {
                    vault: Address::new(vault),
                    pool_id: B256::new(pool_id),
                })
            }
            PoolRefreshMetaRecord::BalancerV3 { vault } => Some(BalancerVaultBinding::V3 {
                vault: Address::new(vault),
            }),
            PoolRefreshMetaRecord::PendleRouter { .. } => None,
        };
        Ok(binding)
    }

    /// Looks up a previously registered Pendle router address for `(chain, market_address)`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on read/decode failure.
    pub fn get_pendle_router(
        &self,
        chain: Chain,
        market_address: Address,
    ) -> Result<Option<Address>, IndexerError> {
        let cid = chain.chain_id().0;
        let read_txn = self
            .meta_db
            .begin_read()
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("begin pendle meta read: {e}"))))?;
        let table = read_txn
            .open_table(POOL_REFRESH_META_TABLE)
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("open pendle meta table: {e}"))))?;
        let Some(guard) = table
            .get((cid, market_address.into_array()))
            .map_err(|e| IndexerError::Store(Cow::Owned(format!("get pendle meta: {e}"))))?
        else {
            return Ok(None);
        };
        let router = match decode_refresh_meta(guard.value())? {
            PoolRefreshMetaRecord::PendleRouter { router } => Some(Address::new(router)),
            PoolRefreshMetaRecord::BalancerV2 { .. } | PoolRefreshMetaRecord::BalancerV3 { .. } => {
                None
            }
        };
        Ok(router)
    }

    /// Purges cached block headers, `ts_to_block` entries, and historical wallet checkpoints at or
    /// above `from_block` on `chain` after detecting an L1/L2 chain reorg (`M12`).
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError::Store`] or [`IndexerError::Archive`] on `redb` update failure.
    #[expect(
        clippy::too_many_lines,
        reason = "purges block headers, ts_to_block, historical checkpoints, and log watermarks atomically on reorg"
    )]
    pub fn invalidate_history_caches_from_block(
        &self,
        chain: Chain,
        from_block: u64,
    ) -> Result<(), IndexerError> {
        let cid = chain.chain_id().0;
        let write_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin history invalidation: {e}")))
        })?;
        {
            // 1. Purge block_header_cache rows >= from_block.
            let mut blk_table = write_txn
                .open_table(BLOCK_HEADER_CACHE_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open blk cache invalidate: {e}")))
                })?;
            let mut blk_keys = Vec::new();
            for entry in blk_table
                .range((cid, from_block)..=(cid, u64::MAX))
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("range blk cache invalidate: {e}")))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter blk cache invalidate: {e}")))
                })?;
                blk_keys.push(k.value());
            }
            for k in blk_keys {
                let _ = blk_table.remove(k).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove blk cache invalidate: {e}")))
                })?;
            }

            // 2. Purge ts_to_block rows resolving to any block >= from_block - 1!
            //    A cached `ts_to_block(T) == from_block - 1` depended on `block[from_block].ts > T`,
            //    so if `from_block` reorged and its timestamp dropped, `from_block - 1` is stale!
            let ts_cutoff = from_block.saturating_sub(1);
            let mut ts_table = write_txn
                .open_table(TS_RESOLUTION_CACHE_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open ts cache invalidate: {e}")))
                })?;
            let mut ts_keys = Vec::new();
            for entry in ts_table.range((cid, 0u64)..=(cid, u64::MAX)).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("range ts cache invalidate: {e}")))
            })? {
                let (k, v) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter ts cache invalidate: {e}")))
                })?;
                if decode_cached_header(v.value())?.block_number >= ts_cutoff {
                    ts_keys.push(k.value());
                }
            }
            for k in ts_keys {
                let _ = ts_table.remove(k).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove ts cache invalidate: {e}")))
                })?;
            }

            // 3. Purge historical checkpoints >= from_block across all wallets on `chain`.
            let mut cp_table = write_txn
                .open_table(HISTORICAL_CHECKPOINT_TABLE)
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("open cp cache invalidate: {e}")))
                })?;
            let mut cp_keys = Vec::new();
            for entry in cp_table
                .range((cid, [0u8; 20], 0u64)..=(cid, [0xFFu8; 20], u64::MAX))
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("range cp cache invalidate: {e}")))
                })?
            {
                let (k, _) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter cp cache invalidate: {e}")))
                })?;
                let key = k.value();
                if key.2 >= from_block {
                    cp_keys.push(key);
                }
            }
            for k in cp_keys {
                let _ = cp_table.remove(k).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove cp cache invalidate: {e}")))
                })?;
            }
        }
        write_txn.commit().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("commit history invalidation: {e}")))
        })?;

        // 4. Purge log watermarks >= from_block in `meta_db` so reorged blocks are re-scanned!
        let meta_txn = self.meta_db.begin_write().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("begin watermark invalidation: {e}")))
        })?;
        {
            let mut wm_table = meta_txn.open_table(LOG_WATERMARK_TABLE).map_err(|e| {
                IndexerError::Store(Cow::Owned(format!("open watermark invalidate: {e}")))
            })?;
            let mut wm_keys = Vec::new();
            for entry in wm_table
                .range((cid, [0u8; 20], [0u8; 32])..=(cid, [0xFFu8; 20], [0xFFu8; 32]))
                .map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("range watermark invalidate: {e}")))
                })?
            {
                let (k, v) = entry.map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("iter watermark invalidate: {e}")))
                })?;
                if v.value() >= from_block {
                    wm_keys.push(k.value());
                }
            }
            for k in wm_keys {
                let _ = wm_table.remove(k).map_err(|e| {
                    IndexerError::Store(Cow::Owned(format!("remove watermark invalidate: {e}")))
                })?;
            }
        }
        meta_txn.commit().map_err(|e| {
            IndexerError::Store(Cow::Owned(format!("commit watermark invalidation: {e}")))
        })?;
        Ok(())
    }

    /// Reconciles the active snapshot for `chain` with committed `RedbJournal` + atomic auxiliary
    /// deltas (`M8` / `R2-M3`):
    /// - If `journal_tip.block_number > active.header.block_number`, replays the validated
    ///   contiguous `(ReversibleBlockDelta, ReversibleAuxiliaryDelta)` pairs forward onto the
    ///   snapshot, requiring an atomic auxiliary row for EVERY replayed block (failing closed if
    ///   missing!), validates invariants, and durably publishes the caught-up snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`IndexerError`] on journal continuity, missing auxiliary row, hash mismatch, or
    /// disk publication failure.
    pub fn reconcile_snapshot_with_journal(
        &self,
        chain: Chain,
    ) -> Result<Option<Arc<PoolSnapshot>>, IndexerError> {
        let Some(tip) = self.journal.latest_block(chain)? else {
            return Ok(self.active_snapshot(chain));
        };
        let Some(active) = self.active_snapshot(chain) else {
            return Ok(None);
        };
        if tip.block_number == active.header.block_number
            && tip.block_hash == active.header.block_hash
        {
            return Ok(Some(active));
        }
        if tip.block_number <= active.header.block_number {
            // Active snapshot is either ahead of a rolled-back journal tip OR on an orphaned fork
            // hash at the same height! Try recovering from the committed generation snapshot first;
            // otherwise fail closed (NEVER serve an orphaned fork snapshot!).
            if let Some(generation) = self.journal.current_generation(chain)? {
                let gen_path = self.snapshot_dir.join(&generation.snapshot_file);
                if gen_path.is_file() {
                    let recovered = Self::load_snapshot_file(&gen_path)?;
                    if recovered.header.block_number == tip.block_number
                        && recovered.header.block_hash == tip.block_hash
                    {
                        let (arc, _) = self.publish_snapshot(chain, recovered)?;
                        return Ok(Some(arc));
                    }
                }
            }
            return Err(IndexerError::PoolState(
                hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                    "active snapshot ({}, {}) disagrees with committed journal tip ({}, {})",
                    active.header.block_number,
                    active.header.block_hash,
                    tip.block_number,
                    tip.block_hash
                )),
            ));
        }

        let working = PoolSnapshot::clone(active.as_ref());
        let caught_up = self.replay_ahead_of_snapshot_journal(chain, working, tip.block_number)?;
        let (arc, _) = self.publish_snapshot(chain, caught_up)?;
        Ok(Some(arc))
    }

    fn replay_ahead_of_snapshot_journal(
        &self,
        chain: Chain,
        mut working: PoolSnapshot,
        journal_tip_block: u64,
    ) -> Result<PoolSnapshot, IndexerError> {
        if journal_tip_block <= working.header.block_number {
            return Ok(working);
        }
        // `plan_rollback_to_block_with_aux` validates ancestor hash, contiguous parent hashes,
        // AND fails closed if ANY replayed block is missing its atomic `AUX_DELTAS_TABLE` row!
        let mut forward_items = self.journal.plan_rollback_to_block_with_aux(
            chain,
            working.header.block_number,
            working.header.block_hash,
            AuxDeltaPresencePolicy::RequirePresent,
        )?;
        forward_items.reverse();

        for item in forward_items {
            let delta = item.delta;
            let raw_aux = item.aux_bytes.ok_or_else(|| {
                IndexerError::PoolState(hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                    "missing atomic auxiliary delta row for block {} during snapshot reconciliation",
                    delta.block_number
                )))
            })?;
            let aux = decode_aux_delta(&raw_aux)?;
            if aux.block_number != delta.block_number || aux.block_hash != delta.block_hash {
                return Err(IndexerError::PoolState(
                    hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                        "auxiliary delta block_hash mismatch at block {} during reconciliation",
                        delta.block_number
                    )),
                ));
            }

            let hdr = self
                .journal
                .block_header(chain, delta.block_number)?
                .ok_or_else(|| {
                    IndexerError::PoolState(hpm_pool_state::PoolStateError::JournalIntegrity(
                        format!(
                            "missing journal header for block {} during snapshot reconciliation",
                            delta.block_number
                        ),
                    ))
                })?;
            apply_forward_delta(&mut working, &delta)?;
            crate::delta_sync::apply_forward_auxiliary_delta(&mut working, &aux)?;
            working.header.block_number = hdr.block_number;
            working.header.block_hash = hdr.block_hash;
            working.header.parent_hash = hdr.parent_hash;
            working.header.state_root = hdr.state_root;
            working.header.timestamp = hdr.timestamp;
            working.validate_invariants()?;
        }

        Ok(working)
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

            let mut best_canonical_ancestor: Option<PoolSnapshot> = None;
            let mut no_journal_fallback: Option<PoolSnapshot> = None;
            let mut saw_any_candidate = false;
            let mut matched_tip = false;

            for cand in candidates.into_iter().flatten() {
                saw_any_candidate = true;
                let snap = Self::load_snapshot_file(cand)?;
                if let Some(tip) = journal_tip {
                    if snap.header.block_number == tip.block_number
                        && snap.header.block_hash == tip.block_hash
                    {
                        // If the matching snapshot came from `gen_path` (e.g. crash right after
                        // rollback committed `gen-N.rkyv` before updating `latest-chain-N.rkyv`),
                        // atomically repair `latest-chain-{cid}.rkyv` so the orphaned file cannot
                        // linger on disk!
                        if cand != latest_path.as_path() {
                            snap.write_rkyv_file(&latest_path)?;
                        }
                        let _ = self.active_snapshots.upsert_sync(chain, Arc::new(snap));
                        matched_tip = true;
                        break;
                    }
                    // Only consider a candidate as a replay base if its `(block_number, block_hash)`
                    // actually matches a surviving canonical block in `RedbJournal` (NEVER pick an
                    // orphaned fork snapshot from stale `latest-chain-{cid}.rkyv`!).
                    if snap.header.block_number < tip.block_number
                        && self
                            .journal
                            .block_header(chain, snap.header.block_number)?
                            .is_some_and(|hdr| hdr.block_hash == snap.header.block_hash)
                        && best_canonical_ancestor
                            .as_ref()
                            .is_none_or(|prev| snap.header.block_number > prev.header.block_number)
                    {
                        best_canonical_ancestor = Some(snap);
                    }
                } else if no_journal_fallback.is_none() {
                    no_journal_fallback = Some(snap);
                }
            }

            if !matched_tip {
                if let Some(tip) = journal_tip {
                    if let Some(snap) = best_canonical_ancestor {
                        let caught_up =
                            self.replay_ahead_of_snapshot_journal(chain, snap, tip.block_number)?;
                        let _ = self.publish_snapshot(chain, caught_up)?;
                    } else if saw_any_candidate {
                        return Err(IndexerError::PoolState(
                            hpm_pool_state::PoolStateError::JournalIntegrity(format!(
                                "no on-disk snapshot for {chain} matches committed journal tip ({}, {}) or any surviving ancestor",
                                tip.block_number, tip.block_hash
                            )),
                        ));
                    }
                } else if let Some(snap) = no_journal_fallback {
                    let _ = self.active_snapshots.upsert_sync(chain, Arc::new(snap));
                }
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

fn decode_refresh_meta(raw: &[u8]) -> Result<PoolRefreshMetaRecord, IndexerError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<PoolRefreshMetaRecord, RkyvError>(aligned.as_slice())
        .map_err(|e| IndexerError::Archive(Cow::Owned(format!("decode refresh meta: {e}"))))
}

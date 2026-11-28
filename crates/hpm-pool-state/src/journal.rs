//! Pure-Rust ACID `redb` journal storing canonical block headers, timestamp->block indices,
//! and reversible per-block pool deltas for instant L1/L2 reorg rollback (`SPEC-06 §3.5`).

use std::path::Path;

use hpm_domain::Chain;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::ids::{B256Bytes, PoolKindTag, PoolStateError, U256Bytes};
use crate::snapshot::PoolSnapshot;

/// `(chain_id, block_number) -> rkyv BlockHeaderRecord`.
const BLOCKS_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("blocks");

/// `(chain_id, block_number) -> rkyv ReversibleBlockDelta`.
const DELTAS_TABLE: TableDefinition<'static, (u64, u64), &'static [u8]> =
    TableDefinition::new("block_deltas");

/// `(chain_id, timestamp_unix_secs) -> block_number`.
const TS_TO_BLOCK_TABLE: TableDefinition<'static, (u64, u64), u64> =
    TableDefinition::new("ts_to_block");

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
}

impl RedbJournal {
    /// Opens or creates a `redb` journal database at `path` and initializes all tables atomically.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] on database creation or table initialization failure.
    pub fn open(path: &Path) -> Result<Self, PoolStateError> {
        let db = Database::create(path).map_err(|e| PoolStateError::Journal(e.to_string()))?;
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
        }
        write_txn
            .commit()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Ok(Self { db })
    }

    /// Returns the latest journaled [`BlockHeaderRecord`] for `chain`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] or [`PoolStateError::Archive`] on read/decode failure.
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
        let (_k, v) = last_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let header = decode_header(v.value())?;
        Ok(Some(header))
    }

    /// Atomically appends a new block header, timestamp mapping, and reversible delta.
    ///
    /// Enforces strict canonical parent-hash continuity: if a prior tip exists at `block_number - 1`
    /// (or any prior tip exists) and `header.parent_hash != tip.block_hash`, returns
    /// [`PoolStateError::ParentHashMismatch`] without mutating the database!
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::ParentHashMismatch`] on reorg, or [`PoolStateError::Journal`] /
    /// [`PoolStateError::Archive`] on storage error.
    pub fn append_block_delta(
        &self,
        chain: Chain,
        header: BlockHeaderRecord,
        delta: &ReversibleBlockDelta,
    ) -> Result<(), PoolStateError> {
        let cid = chain.chain_id().0;
        let header_bytes = rkyv::to_bytes::<RkyvError>(&header)
            .map_err(|e| PoolStateError::Archive(e.to_string()))?;
        let delta_bytes = rkyv::to_bytes::<RkyvError>(delta)
            .map_err(|e| PoolStateError::Archive(e.to_string()))?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        {
            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;

            // Check tip parent-hash continuity INSIDE the ACID write transaction (zero TOCTOU).
            let tip_opt = {
                let mut range = blocks
                    .range((cid, 0u64)..=(cid, u64::MAX))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                match range.next_back() {
                    Some(last_res) => {
                        let (_k, v) =
                            last_res.map_err(|e| PoolStateError::Journal(e.to_string()))?;
                        Some(decode_header(v.value())?)
                    }
                    None => None,
                }
            };
            if let Some(tip) = tip_opt
                && (header.block_number != tip.block_number.saturating_add(1)
                    || header.parent_hash != tip.block_hash)
            {
                return Err(PoolStateError::ParentHashMismatch {
                    block_number: header.block_number,
                    expected_parent: tip.block_hash,
                    observed_parent: header.parent_hash,
                });
            }

            let mut deltas = write_txn
                .open_table(DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let mut ts_idx = write_txn
                .open_table(TS_TO_BLOCK_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;

            blocks
                .insert((cid, header.block_number), header_bytes.as_slice())
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            deltas
                .insert((cid, header.block_number), delta_bytes.as_slice())
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            ts_idx
                .insert((cid, header.timestamp), header.block_number)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Ok(())
    }

    /// Atomically unwinds all journaled blocks strictly greater than `common_ancestor_block`,
    /// returning their [`ReversibleBlockDelta`]s in **reverse block order** (highest block first)
    /// ready to pass directly into [`apply_reverse_deltas`].
    ///
    /// # Errors
    ///
    /// Returns [`PoolStateError::Journal`] or [`PoolStateError::Archive`] on storage failure.
    pub fn rollback_to_block(
        &self,
        chain: Chain,
        common_ancestor_block: u64,
    ) -> Result<Vec<ReversibleBlockDelta>, PoolStateError> {
        let cid = chain.chain_id().0;
        let start_block = common_ancestor_block.saturating_add(1);
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        let mut popped_deltas = Vec::new();
        let mut keys_to_remove = Vec::new();
        let mut ts_to_remove = Vec::new();

        {
            let blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let deltas = write_txn
                .open_table(DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;

            for entry in blocks
                .range((cid, start_block)..=(cid, u64::MAX))
                .map_err(|e| PoolStateError::Journal(e.to_string()))?
            {
                let (k, v) = entry.map_err(|e| PoolStateError::Journal(e.to_string()))?;
                let blk_num = k.value().1;
                let hdr = decode_header(v.value())?;
                keys_to_remove.push(blk_num);
                ts_to_remove.push(hdr.timestamp);

                if let Some(delta_guard) = deltas
                    .get((cid, blk_num))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?
                {
                    let delta = decode_delta(delta_guard.value())?;
                    popped_deltas.push(delta);
                }
            }
        }

        {
            let mut blocks = write_txn
                .open_table(BLOCKS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let mut deltas = write_txn
                .open_table(DELTAS_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            let mut ts_idx = write_txn
                .open_table(TS_TO_BLOCK_TABLE)
                .map_err(|e| PoolStateError::Journal(e.to_string()))?;

            for blk_num in keys_to_remove {
                let _ = blocks
                    .remove((cid, blk_num))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
                let _ = deltas
                    .remove((cid, blk_num))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            }
            for ts in ts_to_remove {
                let _ = ts_idx
                    .remove((cid, ts))
                    .map_err(|e| PoolStateError::Journal(e.to_string()))?;
            }
        }

        write_txn
            .commit()
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;

        // Highest block first so snapshot rollback unwinds in exact reverse chronological order.
        popped_deltas.reverse();
        Ok(popped_deltas)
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
        let mut range = ts_idx
            .range((cid, 0u64)..=(cid, target_timestamp_unix_secs))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
        let Some(entry) = range.next_back() else {
            return Ok(None);
        };
        let (_k, v) = entry.map_err(|e| PoolStateError::Journal(e.to_string()))?;
        Ok(Some(v.value()))
    }
}

fn decode_header(raw: &[u8]) -> Result<BlockHeaderRecord, PoolStateError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<BlockHeaderRecord, RkyvError>(aligned.as_slice())
        .map_err(|e| PoolStateError::Archive(e.to_string()))
}

fn decode_delta(raw: &[u8]) -> Result<ReversibleBlockDelta, PoolStateError> {
    let mut aligned = AlignedVec::<16>::with_capacity(raw.len());
    aligned.extend_from_slice(raw);
    rkyv::from_bytes::<ReversibleBlockDelta, RkyvError>(aligned.as_slice())
        .map_err(|e| PoolStateError::Archive(e.to_string()))
}

/// Reverses a slice of [`ReversibleBlockDelta`]s (ordered highest block first) onto `snapshot`,
/// restoring exact pre-reorg pool reserves and CLMM state without a full resync.
///
/// # Errors
///
/// Returns [`PoolStateError::InvalidReference`] if any delta references an out-of-bounds `SoA` row.
pub fn apply_reverse_deltas(
    snapshot: &mut PoolSnapshot,
    reverse_deltas: &[ReversibleBlockDelta],
) -> Result<(), PoolStateError> {
    for block_delta in reverse_deltas {
        for d in block_delta.uni_v2_deltas.iter().rev() {
            let row = usize::try_from(d.row_index)
                .map_err(|_| PoolStateError::InvalidReference("uni_v2 row_index".to_owned()))?;
            let r0 = snapshot
                .uni_v2
                .reserve0
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
            let r1 = snapshot
                .uni_v2
                .reserve1
                .get_mut(row)
                .ok_or_else(|| PoolStateError::InvalidReference(format!("uni_v2 row {row}")))?;
            *r0 = d.prev_reserve0;
            *r1 = d.prev_reserve1;
        }

        for d in block_delta.clmm_deltas.iter().rev() {
            let row = usize::try_from(d.row_index)
                .map_err(|_| PoolStateError::InvalidReference("clmm row_index".to_owned()))?;
            let clmm = match d.protocol {
                PoolKindTag::UniV3 => &mut snapshot.uni_v3,
                PoolKindTag::AeroCl => &mut snapshot.aero_cl,
                PoolKindTag::UniV4 => &mut snapshot.uni_v4.clmm,
                other => {
                    return Err(PoolStateError::InvalidReference(format!(
                        "non-CLMM protocol {other:?} in ClmmDelta"
                    )));
                }
            };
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
            *sp = d.prev_sqrt_price_x96;
            *tick = d.prev_tick;
            *liq = d.prev_liquidity;
        }
    }
    Ok(())
}

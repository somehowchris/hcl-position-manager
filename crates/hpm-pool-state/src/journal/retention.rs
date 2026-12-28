//! Bounded per-chain retention for [`RedbJournal`]: expired rows are deleted in the same `redb`
//! write transaction as the append that expires them (`SPEC-06 §3.5`).

use std::path::Path;

use redb::ReadableTable;

use super::{
    AUX_DELTAS_TABLE, BLOCKS_TABLE, BlockHeaderRecord, DELTAS_TABLE, JournalGeneration,
    RedbJournal, ReversibleBlockDelta, TS_TO_BLOCK_TABLE, decode_header,
};
use crate::ids::{B256Bytes, PoolStateError};
use hpm_domain::Chain;

/// Deepest reorgs in a row that the retained rows cover.
///
/// A rollback moves the tip down but cannot bring deleted rows back, so a second reorg, arriving
/// before the chain regrows, needs ancestors of its own. A third needs the chain to regrow.
const RETAINED_REORGS: u64 = 2;

/// Most blocks a sync may apply from one read of pool state.
///
/// Such a sync knows exact state only at the last block of each window, so a rollback stops there:
/// up to one block less than this below the common ancestor.
const MAX_BLOCKS_PER_STATE_READ: u64 = 64;

/// Expired blocks one append may delete beyond the number it appends. An append always deletes
/// at least as many expired blocks as it adds, so the journal never grows while a backlog drains.
const MAX_BACKLOG_BLOCKS_PER_APPEND: u64 = 1_024;

/// Stored bytes of those extra blocks after which an append stops draining the backlog, so large rows (whole-snapshot
/// swaps of pool-creation blocks) cannot pull the backlog into memory.
const MAX_BACKLOG_BYTES_PER_APPEND: usize = 8 * 1024 * 1024;

/// Which rows of one chain an append must keep.
///
/// Rows at or above `min(tip - window_blocks, durable snapshot block)` always survive, including
/// the row at that height: it is the ancestor a rollback or snapshot replay starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalRetention {
    window_blocks: u64,
    durable_snapshot_block: u64,
    durable_snapshot_hash: B256Bytes,
}

impl JournalRetention {
    /// Keeps `window_blocks` below the tip, and every row from the given durable on-disk snapshot
    /// upwards. Nothing is deleted unless that snapshot is on the journaled chain.
    #[must_use]
    pub const fn new(
        window_blocks: u64,
        durable_snapshot_block: u64,
        durable_snapshot_hash: B256Bytes,
    ) -> Self {
        Self {
            window_blocks,
            durable_snapshot_block,
            durable_snapshot_hash,
        }
    }

    /// Smallest window that is safe for callers searching up to `max_reorg_depth` blocks back:
    /// two such reorgs in a row, each stopping up to 63 blocks below its common ancestor.
    #[must_use]
    pub const fn window_for_reorg_depth(max_reorg_depth: u64) -> u64 {
        max_reorg_depth
            .saturating_add(MAX_BLOCKS_PER_STATE_READ - 1)
            .saturating_mul(RETAINED_REORGS)
    }
}

impl RedbJournal {
    /// Best-effort removal of expired rollback files in this journal's exclusive snapshot
    /// directory. `observed` is the committed generation seen before collecting `expired`.
    /// Skips a busy journal, a changed or missing pin, and anything except regular files.
    pub fn prune_snapshot_generations(
        &self,
        chain: Chain,
        snapshot_dir: &Path,
        observed: &JournalGeneration,
        expired: &[u64],
    ) {
        if !snapshot_dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return;
        }
        // Rollback takes the writer slot before publishing its file. Reset also needs it to
        // clear the generation counter. Hold it from the pin recheck through the last unlink
        // so a reset cannot turn an old name into a pending or committed generation 1.
        // Dropping this empty transaction releases the slot without committing anything.
        let Ok(_writer) = self.db.try_begin_write() else {
            return;
        };
        let Ok(Some(current)) = self.current_generation(chain) else {
            return;
        };
        let cid = chain.chain_id().0;
        let filename = |n: u64| format!("snapshot-chain-{cid}-gen-{n}.rkyv");
        let regular = |path: &Path| path.symlink_metadata().is_ok_and(|m| m.is_file());
        if current != *observed
            || current.snapshot_file != filename(current.generation)
            || !regular(&snapshot_dir.join(&current.snapshot_file))
        {
            return;
        }
        for &n in expired {
            if n > 0 && n < current.generation {
                let path = snapshot_dir.join(filename(n));
                if regular(&path) {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    /// [`Self::append_block_delta_with_aux`], also deleting rows expired under `retention` in the
    /// same write transaction. `None` keeps every row.
    ///
    /// # Errors
    ///
    /// As [`Self::append_block_delta_with_aux`]; on failure nothing is appended or deleted.
    pub fn append_block_delta_with_aux_retaining(
        &self,
        chain: Chain,
        header: BlockHeaderRecord,
        delta: &ReversibleBlockDelta,
        aux_bytes: &[u8],
        retention: Option<&JournalRetention>,
    ) -> Result<(), PoolStateError> {
        self.append_block_delta_inner(chain, header, delta, Some(aux_bytes), retention)
    }

    /// [`Self::append_block_deltas_batch_with_aux`], also deleting rows expired under `retention`
    /// in the same write transaction. `None` keeps every row.
    ///
    /// # Errors
    ///
    /// As [`Self::append_block_deltas_batch_with_aux`]; on failure nothing is appended or deleted.
    pub fn append_block_deltas_batch_with_aux_retaining(
        &self,
        chain: Chain,
        entries: &[(BlockHeaderRecord, &ReversibleBlockDelta, &[u8])],
        retention: Option<&JournalRetention>,
    ) -> Result<(), PoolStateError> {
        self.append_block_deltas_batch_inner(chain, entries, retention)
    }
}

/// Deletes the oldest expired rows of chain `cid`, oldest first, so the surviving rows stay one
/// contiguous run ending at `tip_block` even when the backlog needs several appends.
pub(super) fn prune_expired_rows(
    write_txn: &redb::WriteTransaction,
    cid: u64,
    tip_block: u64,
    appended_blocks: usize,
    retention: &JournalRetention,
) -> Result<(), PoolStateError> {
    let storage = |e: redb::StorageError| PoolStateError::Journal(e.to_string());
    let open = |e: redb::TableError| PoolStateError::Journal(e.to_string());

    let floor = tip_block
        .saturating_sub(retention.window_blocks)
        .min(retention.durable_snapshot_block);
    let mut blocks = write_txn.open_table(BLOCKS_TABLE).map_err(open)?;
    let oldest = match blocks
        .range((cid, 0)..(cid, floor))
        .map_err(storage)?
        .next()
    {
        Some(entry) => entry.map_err(storage)?.0.value().1,
        None => return Ok(()),
    };
    // A snapshot that is not on the journaled chain says nothing about what recovery can replay.
    let snapshot_on_chain = match blocks
        .get((cid, retention.durable_snapshot_block))
        .map_err(storage)?
    {
        Some(row) => decode_header(row.value())?.block_hash == retention.durable_snapshot_hash,
        None => false,
    };
    if !snapshot_on_chain {
        return Ok(());
    }

    let mut deltas = write_txn.open_table(DELTAS_TABLE).map_err(open)?;
    let mut aux_table = write_txn.open_table(AUX_DELTAS_TABLE).map_err(open)?;
    let mut ts_idx = write_txn.open_table(TS_TO_BLOCK_TABLE).map_err(open)?;
    let always = u64::try_from(appended_blocks).unwrap_or(u64::MAX);
    let at_most = always.saturating_add(MAX_BACKLOG_BLOCKS_PER_APPEND);
    let mut backlog_bytes: usize = 0;
    for (done, block) in (0..at_most).zip(oldest..floor) {
        if done >= always && backlog_bytes >= MAX_BACKLOG_BYTES_PER_APPEND {
            break;
        }
        // Nothing reads an expired row again, so a missing or undecodable one must not fail the
        // append: it only leaves its timestamp entry behind, which lookups skip.
        let expired_header = blocks
            .remove((cid, block))
            .map_err(storage)?
            .and_then(|row| decode_header(row.value()).ok());
        for table in [&mut deltas, &mut aux_table] {
            if let Some(row) = table.remove((cid, block)).map_err(storage)?
                && done >= always
            {
                backlog_bytes = backlog_bytes.saturating_add(row.value().len());
            }
        }
        let Some(header) = expired_header else {
            continue;
        };
        // Blocks can share a second, and the index keeps the newest: leave it to that block.
        let ts_key = (cid, header.timestamp);
        let expired_ts = ts_idx
            .get(ts_key)
            .map_err(storage)?
            .is_some_and(|newest| newest.value() <= block);
        if expired_ts {
            let _ = ts_idx.remove(ts_key).map_err(storage)?;
        }
    }
    Ok(())
}

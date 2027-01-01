//! Recovery and invariants (design §8.4 to §8.6): which blocks to re-verify, what a reorged
//! block leaves behind, finality, and the store-wide invariants.
//!
//! Every plan re-verifies the blocks [`StateStore::unsettled_sources`] lists against the
//! canonical chain; for a block that is no longer canonical it calls
//! [`StateStore::drop_reorged`], and for blocks at or below the chain's `safe` head it calls
//! [`StateStore::mark_final`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::{Address, B256};
use hpm_domain::{Chain, EarmarkKey, PolicyId, RunId};
use hpm_execution_ir::model::{
    ApplyRun, BindingRecord, Finality, PendingState, RunState, SpendDestination,
};
use parking_lot::Mutex;
use redb::{ReadableTable, Table as RedbTable};

use super::codec::{
    ACTIVE_RUN_KEY_LEN, EARMARK_KEY_LEN, EarmarkRow, FinalEntry, ID_KEY_LEN, PendingRow,
    STORE_SCHEMA_VERSION, active_run_id_from_key, active_run_key, binding_key, binding_prefix,
    chain_prefix, check_version, decode, earmark_key, final_key, landed_pending_block_bounds,
    parse_landed_pending_key, pending_key, run_key,
};
use super::store::{
    EarmarkTables, PendingMove, active_earmark_above_bounds, check_earmark, decode_row,
    earmark_block_bounds, earmark_key_from_block_index, get_row, is_open, keyed_address, landed_at,
    landed_pending_above_bounds, normalized, parse_active_earmark_block_key,
    parse_landed_pending_by_block_key, parse_unsettled_binding_key, pending_move, put,
    release_held, run_holder, stored_version, sync_pending_indexes, sync_unsettled_binding,
    unsettled_binding_block_prefix,
};
use super::tables::{
    ACTIVE_EARMARK_BLOCK_KEY_LEN, BINDINGS, EARMARKS, IDX_ACTIVE_EARMARK_BLOCKS, IDX_ACTIVE_RUNS,
    IDX_EARMARKS_BY_BLOCK, IDX_INFLIGHT_PENDING, IDX_LANDED_PENDING, IDX_LANDED_PENDING_BY_BLOCK,
    IDX_UNSETTLED_BINDINGS, META, PENDING, RUNS,
};
use super::{ConservationBreach, PendingStateKind, StateError, StateStore, StoreItem, Table};

/// A successful recovery scan. Keep at most 256 distinct blocks per store,
/// regardless of the number of records or the size of the unverified backlog.
#[derive(Debug)]
struct SourceScan {
    generation: usize,
    blocks: Box<[(Chain, B256, u64)]>,
}

const MAX_CACHED_SOURCES: usize = 256;

/// Highest safe head scanned without work per chain and last successful
/// recovery scan, both tagged by commit.
/// Readers release both locks before storage I/O. Writers take neither.
#[derive(Debug, Default)]
pub(super) struct FinalityChecks {
    started: AtomicUsize,
    finished: AtomicUsize,
    through: Mutex<BTreeMap<Chain, (usize, u64)>>,
    sources: Mutex<Option<SourceScan>>,
}

impl FinalityChecks {
    /// Commits start in redb writer order. Saturation disables reuse permanently.
    pub(super) fn begin_commit(&self) -> usize {
        self.started
            .update(Ordering::AcqRel, Ordering::Acquire, |n| n.saturating_add(1))
            .saturating_add(1)
    }

    /// A newer writer can already have committed before its predecessor returns.
    pub(super) fn finish_commit(&self, generation: usize) {
        self.finished.fetch_max(generation, Ordering::Release);
    }

    fn current(&self, generation: usize) -> bool {
        generation != usize::MAX && self.started.load(Ordering::Acquire) == generation
    }

    fn cached_sources(&self, generation: usize) -> Option<Vec<(Chain, B256, u64)>> {
        let sources = self.sources.try_lock()?;
        let scan = sources.as_ref()?;
        (scan.generation == generation && self.current(generation)).then(|| scan.blocks.to_vec())
    }

    fn remember_sources(&self, generation: usize, blocks: &[(Chain, B256, u64)]) {
        if blocks.len() <= MAX_CACHED_SOURCES
            && let Some(mut sources) = self.sources.try_lock()
            && self.current(generation)
        {
            *sources = Some(SourceScan {
                generation,
                blocks: blocks.into(),
            });
        }
    }

    fn covers(&self, generation: usize, chain: Chain, head: u64) -> bool {
        self.current(generation)
            && self.through.try_lock().is_some_and(|through| {
                through
                    .get(&chain)
                    .is_some_and(|&(seen, block)| seen == generation && head <= block)
            })
    }

    fn remember(&self, generation: usize, chain: Chain, head: u64) {
        if let Some(mut through) = self.through.try_lock()
            && self.current(generation)
        {
            through.insert(chain, (generation, head));
        }
    }
}

impl StateStore {
    /// `(chain, block hash, block number)` of every record whose block may still be
    /// reorganised: bindings not yet final, included and settled transactions, and earmarks
    /// that still hold something, each above the highest block [`Self::mark_final`] was given
    /// on its chain. Sorted by chain id, then number and hash, without repeats.
    ///
    /// The caller re-verifies each hash, calls [`Self::drop_reorged`] for one that is no longer
    /// canonical, and [`Self::mark_final`] once the chain's `safe` head passes it.
    ///
    /// # Errors
    ///
    /// Storage, decoding and version failures.
    pub fn unsettled_sources(&self) -> Result<Vec<(Chain, B256, u64)>, StateError> {
        use std::ops::Bound::{Excluded, Included};

        const PREFIX_LEN: usize = ACTIVE_EARMARK_BLOCK_KEY_LEN - EARMARK_KEY_LEN;

        // Bracket the redb snapshot as in mark_final_has_work. A commit
        // invalidates every source, including the finality cutoffs. Callers
        // still re-verify the returned block hashes against the chain.
        let checks = &self.finality_checks;
        let generation = checks.finished.load(Ordering::Acquire);
        self.read(|txn| {
            if let Some(sources) = checks.cached_sources(generation) {
                return Ok(sources);
            }
            let meta = txn.open_table(META)?;
            let mut finals = BTreeMap::new();
            for chain in Chain::ALL {
                if let Some(entry) = final_entry(&meta, chain)? {
                    finals.insert(chain, entry.block);
                }
            }
            let is_unsettled =
                |chain: Chain, number: u64| finals.get(&chain).is_none_or(|&safe| number > safe);

            let mut sources = Vec::new();
            // One receipt can produce many rows under the same block prefix.
            // Coalesce adjacent equal triples before growing the result. Keep the
            // final sort and dedup for overlaps between indexes and other repeats.
            let mut record_source = |source| {
                if sources.last() != Some(&source) {
                    sources.push(source);
                }
            };
            let unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
            for entry in unsettled_bindings.iter()? {
                let (idx_key, block) = entry?;
                let block_number = block.value();
                if let Some((chain, block_hash, _)) = parse_unsettled_binding_key(idx_key.value())
                    && is_unsettled(chain, block_number)
                {
                    record_source((chain, block_hash, block_number));
                }
            }

            let landed_by_block = txn.open_table(IDX_LANDED_PENDING_BY_BLOCK)?;
            let active_earmarks = txn.open_table(IDX_ACTIVE_EARMARK_BLOCKS)?;
            for chain in Chain::ALL {
                let Some(min_block) = finals
                    .get(&chain)
                    .map_or(Some(0), |&safe| safe.checked_add(1))
                else {
                    continue;
                };
                let (p_first, p_last) = landed_pending_above_bounds(chain, min_block);
                for entry in landed_by_block.range(&p_first..=&p_last)? {
                    let (idx_key, _) = entry?;
                    if let Some((c, block_hash, block_number)) =
                        parse_landed_pending_by_block_key(idx_key.value())
                    {
                        record_source((c, block_hash, block_number));
                    }
                }
                let (e_first, e_last) = active_earmark_above_bounds(chain, min_block);
                let mut rows = active_earmarks.range(&e_first..=&e_last)?;
                let mut previous = None;
                let mut count = 0_u8;
                let mut dense = false;
                while let Some(entry) = rows.next() {
                    let (idx_key, _) = entry?;
                    // The entire source is in the (chain, block, hash) prefix. A
                    // single receipt can fill many pages with identical sources.
                    // Walk short runs in place and seek past the rest of long runs.
                    let prefix = idx_key.value().first_chunk::<PREFIX_LEN>();
                    if previous.as_ref() == prefix {
                        count = count.saturating_add(1);
                        // After seeing a long run, seek earlier once, then
                        // sample again. At exactly 48 keys per block the
                        // earlier seek still skips 32 rows every other block.
                        if count == 48 || (dense && count == 16) {
                            dense = count == 48;
                            let mut last = *idx_key.value();
                            if let Some(suffix) = last.last_chunk_mut::<EARMARK_KEY_LEN>() {
                                suffix.fill(0xff);
                                rows =
                                    active_earmarks.range((Excluded(&last), Included(&e_last)))?;
                            }
                        }
                        continue;
                    }
                    previous = prefix.copied();
                    count = 1;
                    if let Some((c, block_hash, block_number)) =
                        parse_active_earmark_block_key(idx_key.value())
                    {
                        record_source((c, block_hash, block_number));
                    }
                }
            }
            sources
                .sort_unstable_by_key(|&(chain, hash, number)| (chain.chain_id().0, number, hash));
            sources.dedup();
            checks.remember_sources(generation, &sources);
            Ok(sources)
        })
    }

    /// Undoes what block `block_hash` of `chain` settled, after a reorg removed it (§8.2's last
    /// row, §8.6), in one transaction:
    ///
    /// - every pending record included or settled in it returns to `Broadcast` with the
    ///   transaction hash and nonce it was sent with, since the same transaction may land again
    ///   (a Safe transaction exported without an account nonce returns to its `Exported` state,
    ///   to be watched for again from its export block, §8.5);
    /// - every run whose pending records were reorged rewinds `next_step` to the earliest reorged
    ///   step, and if a `Finished` run now has in-flight transactions (and no other higher-priority
    ///   open run holds the holder's active slot), it re-opens to `Active` deterministically so
    ///   reorged branch drops remain order-independent and preserve the at-most-one-open-run
    ///   invariant;
    /// - a binding that one of those records destroyed is written back;
    /// - every spend those transactions recorded is removed, and spends belonging to an open run
    ///   are restored back into `reserved` for that run (preventing double-counting between the
    ///   re-broadcast `InFlight` hold and unreserved earmark `remaining`);
    /// - every earmark the block created is removed, with whatever spends it holds: a
    ///   transaction that spent it sits in a later block of the same reorganised branch, whose
    ///   own drop returns that transaction to `Broadcast`, and the receipt that lands again
    ///   creates the earmark afresh;
    /// - every binding settled or imported in the block is removed.
    ///
    /// Blocks of one reorganised branch can therefore be dropped in any order. A basis that a
    /// reorged update or withdrawal moved is not restored: the diff lowers a basis to
    /// `min(basis, observed)` at every plan (§8.3). Dropping a block that left nothing is a
    /// no-op.
    ///
    /// # Errors
    ///
    /// [`StateError::ReorgUntracked`] for a record whose transaction hash, nonce and export the
    /// store never saw; storage, decoding and version failures. Nothing is written on error.
    pub fn drop_reorged(&self, chain: Chain, block_hash: B256) -> Result<(), StateError> {
        if !self.block_has_reorg_work(chain, block_hash)? {
            return Ok(());
        }

        self.write(|txn| {
            let mut pending = txn.open_table(PENDING)?;
            let mut inflight_idx = txn.open_table(IDX_INFLIGHT_PENDING)?;
            let mut landed_idx = txn.open_table(IDX_LANDED_PENDING)?;
            let mut landed_by_block = txn.open_table(IDX_LANDED_PENDING_BY_BLOCK)?;
            let (first, last) = landed_pending_block_bounds(chain, block_hash);
            let mut reorged = Vec::new();
            for entry in landed_idx.range(&first..=&last)? {
                let (idx_key, _) = entry?;
                if let Some((_, _, pk)) = parse_landed_pending_key(idx_key.value())
                    && let Some(row) = get_row::<_, PendingRow>(&pending, &pk)?
                    && row.record.chain == chain
                    && landed_in(&row, block_hash)
                {
                    reorged.push(row);
                }
            }
            let txs: BTreeSet<B256> = reorged.iter().filter_map(|row| row.trail.tx_hash).collect();
            let mut reorged_min_step: BTreeMap<RunId, u16> = BTreeMap::new();
            let mut bindings = txn.open_table(BINDINGS)?;
            let mut unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
            for mut row in reorged {
                let old_landed = landed_at(&row);
                let state = rebroadcast(&row)?;
                if pending_move(&row.record.state, &state) != PendingMove::Allowed {
                    return Err(StateError::PendingTransition {
                        executable: row.record.executable,
                        from: PendingStateKind::of(&row.record.state),
                        to: PendingStateKind::of(&state),
                    });
                }
                if let Some(destroyed) = row.destroyed.take() {
                    restore_binding(&mut bindings, &mut unsettled_bindings, &destroyed)?;
                }
                reorged_min_step
                    .entry(row.record.run)
                    .and_modify(|step| *step = (*step).min(row.record.step))
                    .or_insert(row.record.step);
                row.trail = row.trail.follow(&state);
                row.record.state = state;
                put(
                    &mut pending,
                    Table::Pending,
                    &pending_key(&row.record.executable),
                    &row,
                )?;
                sync_pending_indexes(
                    &mut inflight_idx,
                    &mut landed_idx,
                    &mut landed_by_block,
                    old_landed,
                    &row,
                )?;
            }
            drop(pending);
            drop(landed_idx);
            drop(landed_by_block);

            let mut earmarks = EarmarkTables::open(txn)?;
            let mut active_runs = txn.open_table(IDX_ACTIVE_RUNS)?;
            let open_runs = if reorged_min_step.is_empty() {
                if txs.is_empty() {
                    BTreeSet::new()
                } else {
                    open_run_ids(&active_runs)?
                }
            } else {
                let mut runs_with_inflight: BTreeSet<RunId> = BTreeSet::new();
                for entry in inflight_idx.iter()? {
                    let (_, run_bytes) = entry?;
                    runs_with_inflight.insert(RunId(B256::from(*run_bytes.value())));
                }
                reconcile_reorged_runs(
                    &mut txn.open_table(RUNS)?,
                    &mut active_runs,
                    &mut earmarks,
                    &reorged_min_step,
                    &runs_with_inflight,
                )?
            };
            drop(active_runs);
            drop(inflight_idx);
            drop_earmarks(&mut earmarks, chain, block_hash, &txs, &open_runs)?;
            drop_bindings(&mut bindings, &mut unsettled_bindings, chain, block_hash)
        })
    }

    /// Marks every binding on `chain` settled at or below `safe_block` as `Final`, and records
    /// `safe_block` as the chain's final block (`meta` key [`final_key`], never lowered): from
    /// then on no record of the chain at or below it is re-verified (§8.3, §8.6).
    ///
    /// # Errors
    ///
    /// Storage, decoding and version failures.
    pub fn mark_final(&self, chain: Chain, safe_block: u64) -> Result<(), StateError> {
        if !self.mark_final_has_work(chain, safe_block)? {
            return Ok(());
        }

        self.write(|txn| {
            let mut meta = txn.open_table(META)?;
            let existing = final_entry(&meta, chain)?;
            let known = existing.map_or(0, |entry| entry.block);
            if existing.is_none() || safe_block > known {
                let entry = FinalEntry {
                    schema_version: STORE_SCHEMA_VERSION,
                    block: known.max(safe_block),
                };
                put(&mut meta, Table::Meta, final_key(chain).as_str(), &entry)?;
            }
            let mut bindings = txn.open_table(BINDINGS)?;
            let mut unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
            let prefix = chain_prefix(chain);
            let mut to_finalize: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for entry in unsettled_bindings.range(prefix.as_slice()..)? {
                let (idx_key, block) = entry?;
                if !idx_key.value().starts_with(&prefix) {
                    break;
                }
                if block.value() <= safe_block
                    && let Some((_, _, primary_key)) = parse_unsettled_binding_key(idx_key.value())
                {
                    to_finalize.push((idx_key.value().to_vec(), primary_key.to_vec()));
                }
            }
            for (idx_key, primary_key) in to_finalize {
                if let Some(mut binding) =
                    get_row::<_, BindingRecord>(&bindings, primary_key.as_slice())?
                    && matches!(binding.finality, Finality::Settled { block, .. } if block <= safe_block)
                {
                    binding.finality = Finality::Final;
                    put(&mut bindings, Table::Bindings, primary_key.as_slice(), &binding)?;
                }
                unsettled_bindings.remove(idx_key.as_slice())?;
            }
            Ok(())
        })
    }

    /// Cheap read-only precheck mirroring [`Self::block_has_reorg_work`]: skips opening a durable
    /// `redb` write transaction (and synchronous `fsync`) when `final:<chain>` is already at or
    /// above `safe_block` and zero unsettled bindings on `chain` settle at or below `safe_block`.
    fn mark_final_has_work(&self, chain: Chain, safe_block: u64) -> Result<bool, StateError> {
        // Bracket the redb snapshot. A commit in progress or a changed generation
        // forces the original scan, as does contention for the reader cache.
        let checks = &self.finality_checks;
        let generation = checks.finished.load(Ordering::Acquire);
        self.read(|txn| {
            let meta = txn.open_table(META)?;
            let Some(existing) = final_entry(&meta, chain)? else {
                return Ok(true);
            };
            if safe_block > existing.block {
                return Ok(true);
            }
            let unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
            if checks.covers(generation, chain, safe_block) {
                return Ok(false);
            }
            let prefix = chain_prefix(chain);
            for entry in unsettled_bindings.range(prefix.as_slice()..)? {
                let (idx_key, block) = entry?;
                if !idx_key.value().starts_with(&prefix) {
                    break;
                }
                if block.value() <= safe_block
                    && parse_unsettled_binding_key(idx_key.value()).is_some()
                {
                    return Ok(true);
                }
            }
            checks.remember(generation, chain, safe_block);
            Ok(false)
        })
    }

    fn block_has_reorg_work(&self, chain: Chain, block_hash: B256) -> Result<bool, StateError> {
        self.read(|txn| {
            let landed_idx = txn.open_table(IDX_LANDED_PENDING)?;
            let (p_first, p_last) = landed_pending_block_bounds(chain, block_hash);
            if landed_idx.range(&p_first..=&p_last)?.next().is_some() {
                return Ok(true);
            }
            let earmarks_by_block = txn.open_table(IDX_EARMARKS_BY_BLOCK)?;
            let (e_first, e_last) = earmark_block_bounds(chain, block_hash);
            if earmarks_by_block
                .range(&e_first..=&e_last)?
                .next()
                .is_some()
            {
                return Ok(true);
            }
            let unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
            let b_prefix = unsettled_binding_block_prefix(chain, block_hash);
            if let Some(entry) = unsettled_bindings.range(b_prefix.as_slice()..)?.next() {
                let (idx_key, _) = entry?;
                if idx_key.value().starts_with(&b_prefix) {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    /// Checks the whole store: its version; every key against its record; every earmark's
    /// `received = remaining + reserved + Σ spent` with `hpm_kernel::verify_round_conservation`,
    /// its state against what remains, and that its reservation is held by an open run; for
    /// every earmark that was re-split, that its children received exactly what it re-split
    /// (again with `verify_round_conservation`, across records); every pending record's run; and
    /// at most one open run per holder.
    ///
    /// # Errors
    ///
    /// The first violation found: [`StateError::VersionMismatch`] (a store without a version
    /// reports version 0), [`StateError::InvalidRecord`], [`StateError::Conservation`],
    /// [`StateError::RunNotFound`] or [`StateError::RunActive`].
    pub fn verify_invariants(&self) -> Result<(), StateError> {
        self.read(|txn| {
            let version = stored_version(&txn.open_table(META)?)?.unwrap_or(0);
            check_version(StoreItem::Store, version)?;
            let runs = verify_runs(&txn.open_table(RUNS)?)?;
            verify_bindings(&txn.open_table(BINDINGS)?)?;
            verify_pending(&txn.open_table(PENDING)?, &runs)?;
            verify_earmarks(&txn.open_table(EARMARKS)?, &runs)
        })
    }
}

/// The final block of `chain` that [`StateStore::mark_final`] recorded, if any.
fn final_entry(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
    chain: Chain,
) -> Result<Option<FinalEntry>, StateError> {
    let entry: Option<FinalEntry> = meta
        .get(final_key(chain).as_str())?
        .map(|stored| decode(Table::Meta, stored.value()))
        .transpose()?;
    if let Some(entry) = entry {
        check_version(StoreItem::Record(Table::Meta), entry.schema_version)?;
    }
    Ok(entry)
}

/// Every currently open `RunId` read directly from `IDX_ACTIVE_RUNS` without JSON decoding.
fn open_run_ids(
    active_runs: &impl ReadableTable<&'static [u8; ACTIVE_RUN_KEY_LEN], ()>,
) -> Result<BTreeSet<RunId>, StateError> {
    let mut ids = BTreeSet::new();
    for entry in active_runs.iter()? {
        let (idx_key, _) = entry?;
        if let Some(run_id) = active_run_id_from_key(idx_key.value()) {
            ids.insert(run_id);
        }
    }
    Ok(ids)
}

/// Whether a pending record was included or settled in block `block_hash`.
fn landed_in(row: &PendingRow, block_hash: B256) -> bool {
    landed_at(row).is_some_and(|(_, landed, _)| landed == block_hash)
}

/// The state a reorged record returns to: `Broadcast` with the transaction and nonce it was
/// sent with, or the `Exported` state of a transaction that was exported without an account
/// nonce.
const fn rebroadcast(row: &PendingRow) -> Result<PendingState, StateError> {
    match (row.trail.tx_hash, row.trail.nonce, row.trail.export) {
        (Some(tx_hash), Some(nonce), _) => Ok(PendingState::Broadcast { tx_hash, nonce }),
        (_, _, Some(export)) => Ok(export.state()),
        _ => Err(StateError::ReorgUntracked {
            executable: row.record.executable,
        }),
    }
}

/// Writes back a binding a reorged destroy removed, unless the position is bound again.
fn restore_binding(
    bindings: &mut RedbTable<'_, &'static [u8], &'static [u8]>,
    unsettled_bindings: &mut RedbTable<'_, &'static [u8], u64>,
    destroyed: &BindingRecord,
) -> Result<(), StateError> {
    let key = binding_key(destroyed.chain, destroyed.holder, &destroyed.address);
    if get_row::<_, BindingRecord>(&*bindings, key.as_slice())?.is_none() {
        put(bindings, Table::Bindings, key.as_slice(), destroyed)?;
        sync_unsettled_binding(
            unsettled_bindings,
            destroyed.chain,
            key.as_slice(),
            None,
            Some(destroyed.finality),
        )?;
    }
    Ok(())
}

/// Rewinds `next_step` for runs whose pending rows were reorged, and deterministically keeps at
/// most one open run per holder across all currently open runs and `Finished` runs that now have
/// in-flight pending records. Returns the set of open `RunId`s after reconciliation.
fn reconcile_reorged_runs(
    runs_table: &mut RedbTable<'_, &'static [u8; ID_KEY_LEN], &'static [u8]>,
    active_runs: &mut RedbTable<'_, &'static [u8; ACTIVE_RUN_KEY_LEN], ()>,
    earmarks: &mut EarmarkTables<'_>,
    reorged_min_step: &BTreeMap<RunId, u16>,
    runs_with_inflight: &BTreeSet<RunId>,
) -> Result<BTreeSet<RunId>, StateError> {
    let mut relevant_ids = open_run_ids(&*active_runs)?;
    relevant_ids.extend(reorged_min_step.keys().copied());
    relevant_ids.extend(runs_with_inflight.iter().copied());

    let mut all = Vec::with_capacity(relevant_ids.len());
    for run_id in relevant_ids {
        if let Some(run) = get_row::<_, ApplyRun>(&*runs_table, &run_key(&run_id))? {
            all.push(run);
        }
    }
    let mut modified: BTreeSet<RunId> = BTreeSet::new();

    for run in &mut all {
        if let Some(&earliest_step) = reorged_min_step.get(&run.run)
            && earliest_step < run.next_step
        {
            run.next_step = earliest_step;
            modified.insert(run.run);
        }
    }

    // Group candidate indices per holder: every already-open run plus every `Finished` run that
    // currently has at least one in-flight pending record.
    let mut candidates_by_holder: BTreeMap<Address, Vec<usize>> = BTreeMap::new();
    for (idx, run) in all.iter().enumerate() {
        let candidate = is_open(&run.state)
            || (run.state == RunState::Finished && runs_with_inflight.contains(&run.run));
        if candidate {
            candidates_by_holder
                .entry(run_holder(run))
                .or_default()
                .push(idx);
        }
    }

    let mut closed_runs: Vec<RunId> = Vec::new();
    for indices in candidates_by_holder.values() {
        let Some(&winner_idx) = indices.iter().max_by_key(|&&idx| {
            all.get(idx).map(|run| {
                // A non-reopened open run (either in a non-Active open state like
                // AwaitingSignatures or an Active run with no in-flight tx) strictly outranks
                // reorg-reopened candidates; among competing reorged runs, immutable
                // `(max_plan_block, run_id)` guarantees drop-order independence!
                let non_reopen_open = is_open(&run.state)
                    && (run.state != RunState::Active || !runs_with_inflight.contains(&run.run));
                let max_plan_block = run
                    .artifact
                    .blocks
                    .values()
                    .map(|block| block.number)
                    .max()
                    .unwrap_or(0);
                (non_reopen_open, max_plan_block, run.run)
            })
        }) else {
            continue;
        };

        for &idx in indices {
            let Some(run) = all.get_mut(idx) else {
                continue;
            };
            if idx == winner_idx {
                if run.state == RunState::Finished {
                    run.state = RunState::Active;
                    modified.insert(run.run);
                }
            } else if run.state == RunState::Active {
                run.state = RunState::Finished;
                closed_runs.push(run.run);
                modified.insert(run.run);
            }
        }
    }

    let mut open_runs = BTreeSet::new();
    for run in &all {
        let open = is_open(&run.state);
        if open {
            open_runs.insert(run.run);
        }
        if modified.contains(&run.run) {
            put(runs_table, Table::Runs, &run_key(&run.run), run)?;
            let key = active_run_key(run_holder(run), run.run);
            if open {
                active_runs.insert(&key, ())?;
            } else {
                active_runs.remove(&key)?;
            }
        }
    }

    for closed in closed_runs {
        release_held(earmarks, closed)?;
    }

    Ok(open_runs)
}

/// Removes the spends of the reorged transactions `txs`, restoring removed spends belonging to an
/// open run back into `reserved` so re-broadcast `InFlight` holds and earmark `remaining` never
/// double-count, and removes every earmark block `block_hash` created (a re-split or release of
/// tokens that never arrived keeps no earmark, and a transaction that spent one sits in a later
/// block of the same branch: the receipt that lands again recreates it).
fn drop_earmarks(
    earmarks: &mut EarmarkTables<'_>,
    chain: Chain,
    block_hash: B256,
    txs: &BTreeSet<B256>,
    open_runs: &BTreeSet<RunId>,
) -> Result<(), StateError> {
    let (e_first, e_last) = earmark_block_bounds(chain, block_hash);
    let mut created_keys: Vec<[u8; EARMARK_KEY_LEN]> = Vec::new();
    for entry in earmarks.by_block.range(&e_first..=&e_last)? {
        let (idx_key, _) = entry?;
        if let Some(ek) = earmark_key_from_block_index(idx_key.value()) {
            created_keys.push(ek);
        }
    }
    for ek in created_keys {
        if let Some(row) = get_row::<_, EarmarkRow>(&earmarks.primary, &ek)?
            && row.record.block_hash == block_hash
        {
            earmarks.remove_row(&row)?;
        }
    }

    if txs.is_empty() {
        return Ok(());
    }

    let mut spent_keys: BTreeSet<[u8; EARMARK_KEY_LEN]> = BTreeSet::new();
    for &tx_hash in txs {
        let (tx_first, tx_last) = earmark_block_bounds(chain, tx_hash);
        for entry in earmarks.by_spend_tx.range(&tx_first..=&tx_last)? {
            let (idx_key, _) = entry?;
            if let Some(ek) = earmark_key_from_block_index(idx_key.value()) {
                spent_keys.insert(ek);
            }
        }
    }

    for ek in spent_keys {
        let Some(mut row) = get_row::<_, EarmarkRow>(&earmarks.primary, &ek)? else {
            continue;
        };
        let prev_reserved = row.record.reserved.map(|(by, _)| by);
        let mut removed_by_run: BTreeMap<RunId, u128> = BTreeMap::new();
        let mut removed_txs: BTreeSet<B256> = BTreeSet::new();
        let mut kept = Vec::with_capacity(row.record.spent.len());
        for spend in row.record.spent.drain(..) {
            if txs.contains(&spend.tx_hash) {
                removed_txs.insert(spend.tx_hash);
                let entry = removed_by_run.entry(spend.run).or_default();
                *entry = entry
                    .checked_add(spend.amount)
                    .ok_or(StateError::Conservation {
                        key: row.record.key,
                        reason: ConservationBreach::ClaimsExceedReceived,
                    })?;
            } else {
                kept.push(spend);
            }
        }
        row.record.spent = kept;
        if !removed_txs.is_empty() {
            for (spend_run, amt) in removed_by_run {
                if amt == 0 || !open_runs.contains(&spend_run) {
                    continue;
                }
                match row.record.reserved {
                    None => {
                        row.record.reserved = Some((spend_run, amt));
                    }
                    Some((by, held)) if by == spend_run => {
                        let total = held.checked_add(amt).ok_or(StateError::Conservation {
                            key: row.record.key,
                            reason: ConservationBreach::ClaimsExceedReceived,
                        })?;
                        row.record.reserved = Some((by, total));
                    }
                    Some(_) => {}
                }
            }
            earmarks.remove_spend_txs(chain, &row.record.key, &removed_txs)?;
            row.record = normalized(row.record)?;
            earmarks.put_row(&row, prev_reserved)?;
        }
    }
    Ok(())
}

/// Removes the bindings settled or imported in block `block_hash` of `chain`.
fn drop_bindings(
    bindings: &mut RedbTable<'_, &'static [u8], &'static [u8]>,
    unsettled_bindings: &mut RedbTable<'_, &'static [u8], u64>,
    chain: Chain,
    block_hash: B256,
) -> Result<(), StateError> {
    let prefix = unsettled_binding_block_prefix(chain, block_hash);
    let mut to_remove: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for entry in unsettled_bindings.range(prefix.as_slice()..)? {
        let (idx_key, _) = entry?;
        if !idx_key.value().starts_with(&prefix) {
            break;
        }
        if let Some((_, _, primary_key)) = parse_unsettled_binding_key(idx_key.value()) {
            to_remove.push((idx_key.value().to_vec(), primary_key.to_vec()));
        }
    }
    for (idx_key, primary_key) in to_remove {
        bindings.remove(primary_key.as_slice())?;
        unsettled_bindings.remove(idx_key.as_slice())?;
    }
    Ok(())
}

/// Checks every run's key and approval digest and that no holder has two open runs; returns
/// every run id and whether that run is open.
fn verify_runs(
    runs: &impl ReadableTable<&'static [u8; ID_KEY_LEN], &'static [u8]>,
) -> Result<BTreeMap<RunId, bool>, StateError> {
    let mut ids = BTreeMap::new();
    let mut open_by_holder = BTreeMap::new();
    for entry in runs.iter()? {
        let (key, value) = entry?;
        let run: ApplyRun = decode_row(value.value())?;
        if *key.value() != run_key(&run.run) || run.run != run.artifact.approval.digest {
            return Err(StateError::Misfiled { table: Table::Runs });
        }
        let open = is_open(&run.state);
        if open && let Some(&active) = open_by_holder.get(&run_holder(&run)) {
            return Err(StateError::RunActive {
                holder: run_holder(&run),
                active,
            });
        }
        if open {
            open_by_holder.insert(run_holder(&run), run.run);
        }
        ids.insert(run.run, open);
    }
    Ok(ids)
}

/// Checks every binding's key against its chain, holder and address.
fn verify_bindings(
    bindings: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<(), StateError> {
    for entry in bindings.iter()? {
        let (key, value) = entry?;
        let binding: BindingRecord = decode_row(value.value())?;
        let prefix = binding_prefix(binding.chain, binding.holder);
        let text = key
            .value()
            .strip_prefix(prefix.as_slice())
            .ok_or(StateError::Misfiled {
                table: Table::Bindings,
            })?;
        keyed_address(text, &binding)?;
    }
    Ok(())
}

/// Checks every pending record's key and run.
fn verify_pending(
    pending: &impl ReadableTable<&'static [u8; ID_KEY_LEN], &'static [u8]>,
    runs: &BTreeMap<RunId, bool>,
) -> Result<(), StateError> {
    for entry in pending.iter()? {
        let (key, value) = entry?;
        let row: PendingRow = decode_row(value.value())?;
        if *key.value() != pending_key(&row.record.executable) {
            return Err(StateError::Misfiled {
                table: Table::Pending,
            });
        }
        if !runs.contains_key(&row.record.run) {
            return Err(StateError::RunNotFound(row.record.run));
        }
    }
    Ok(())
}

/// Checks every earmark's key, conservation and reservation, and every re-split family.
fn verify_earmarks(
    earmarks: &impl ReadableTable<&'static [u8; EARMARK_KEY_LEN], &'static [u8]>,
    runs: &BTreeMap<RunId, bool>,
) -> Result<(), StateError> {
    let mut families = Families::default();
    for entry in earmarks.iter()? {
        let (key, value) = entry?;
        let row: EarmarkRow = decode_row(value.value())?;
        if *key.value() != earmark_key(&row.record.key) {
            return Err(StateError::Misfiled {
                table: Table::Earmarks,
            });
        }
        check_earmark(&row.record)?;
        if let Some((by, _)) = row.record.reserved
            && runs.get(&by) != Some(&true)
        {
            return Err(StateError::Conservation {
                key: row.record.key,
                reason: ConservationBreach::ReservedByEndedRun,
            });
        }
        families.add(&row)?;
    }
    families.verify()
}

/// What each re-split parent moved to a version, and what its children of that version
/// received: `ResplitEarmarks` spends a parent's remainder to version `to` and gives the same
/// amount to its children of version `to`, split by the legs.
#[derive(Default)]
struct Families {
    /// Σ of a parent's `Resplit { to }` spends, per parent and `to`.
    split: BTreeMap<(EarmarkKey, PolicyId), u128>,
    /// What each child received, per parent and the child's version.
    children: BTreeMap<(EarmarkKey, PolicyId), Vec<u128>>,
}

impl Families {
    /// Adds an earmark row as a parent of its re-split spends and as a child of its parent.
    fn add(&mut self, row: &EarmarkRow) -> Result<(), StateError> {
        let record = &row.record;
        for spend in &record.spent {
            if let SpendDestination::Resplit { to } = spend.destination {
                let total = self.split.entry((record.key, to)).or_default();
                *total = total
                    .checked_add(spend.amount)
                    .ok_or(StateError::Conservation {
                        key: record.key,
                        reason: ConservationBreach::ResplitOverflow,
                    })?;
            }
        }
        if let Some(parent) = row.resplit_from {
            self.children
                .entry((parent, record.policy_id))
                .or_default()
                .push(record.received);
        }
        Ok(())
    }

    /// Checks with the kernel that every parent's children received exactly what it re-split.
    fn verify(self) -> Result<(), StateError> {
        let Self {
            split,
            mut children,
        } = self;
        for ((parent, to), total) in split {
            let received = children.remove(&(parent, to)).unwrap_or_default();
            hpm_kernel::verify_round_conservation(total, &received, 0).map_err(|_| {
                StateError::Conservation {
                    key: parent,
                    reason: ConservationBreach::ResplitChildren,
                }
            })?;
        }
        match children.into_keys().next() {
            Some((parent, _)) => Err(StateError::Conservation {
                key: parent,
                reason: ConservationBreach::OrphanChildren,
            }),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod mark_final_tests {
    use alloy_primitives::{Address, B256, Keccak256};
    use hpm_domain::{Chain, ResourceAddress, ResourceTypeRef};
    use hpm_execution_ir::model::{
        BindingIdentity, BindingOrigin, BindingRecord, Finality, Management, RECORD_SCHEMA_VERSION,
    };
    use redb::ReadableTable;

    use super::super::codec::final_key;
    use super::super::tables::{BINDINGS, IDX_UNSETTLED_BINDINGS, META};
    use super::{StateError, StateStore, final_entry};

    fn test_binding(name: &str, finality: Finality) -> BindingRecord {
        BindingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            workspace: "suite".to_owned(),
            address: ResourceAddress::new(name, None).expect("valid resource address"),
            type_ref: ResourceTypeRef {
                module_source: "protocols/weth/provider.hcl".to_owned(),
                module_sha256: B256::repeat_byte(0xaa),
                resource: "wrap".to_owned(),
            },
            chain: Chain::Base,
            holder: Address::repeat_byte(0x11),
            identity: BindingIdentity::Derived {
                key_digest: B256::repeat_byte(0x44),
            },
            management: Management::Managed,
            origin: BindingOrigin::Imported { block: 100 },
            basis: None,
            last_intent: None,
            finality,
            updated_at_block: 100,
            operators: None,
        }
    }

    fn store_digest(store: &StateStore) -> B256 {
        store
            .read(|txn| {
                let mut hasher = Keccak256::new();
                let meta = txn.open_table(META)?;
                for entry in meta.iter()? {
                    let (k, v) = entry?;
                    hasher.update(b"M");
                    hasher.update(k.value().as_bytes());
                    hasher.update(v.value());
                }
                let bindings = txn.open_table(BINDINGS)?;
                for entry in bindings.iter()? {
                    let (k, v) = entry?;
                    hasher.update(b"B");
                    hasher.update(k.value());
                    hasher.update(v.value());
                }
                let unsettled = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
                for entry in unsettled.iter()? {
                    let (k, v) = entry?;
                    hasher.update(b"U");
                    hasher.update(k.value());
                    hasher.update(v.value().to_be_bytes());
                }
                Ok(hasher.finalize())
            })
            .expect("digest read")
    }

    #[derive(Debug)]
    struct FailSync {
        inner: redb::backends::FileBackend,
        armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl redb::StorageBackend for FailSync {
        fn len(&self) -> Result<u64, redb::BackendError> {
            self.inner.len()
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
            self.inner.read(offset, out)
        }

        fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
            self.inner.set_len(len)
        }

        fn write(&self, offset: u64, data: &[u8]) -> Result<(), redb::BackendError> {
            self.inner.write(offset, data)
        }

        fn sync_data(&self) -> Result<(), redb::BackendError> {
            self.inner.sync_data()?;
            // A commit can reach storage even if its caller receives an I/O error.
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("injected sync failure").into());
            }
            Ok(())
        }
    }

    #[test]
    fn finality_scan_invalidates_before_failed_commit_and_reopens_cleanly() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.redb");
        let file = std::fs::File::create_new(&path).expect("new fixture");
        let armed = Arc::new(AtomicBool::new(false));
        let db = redb::Database::builder()
            .create_with_backend(FailSync {
                inner: redb::backends::FileBackend::new(file),
                armed: Arc::clone(&armed),
            })
            .expect("fault backend");
        let store = StateStore::open_database(db).expect("open");
        let chain = Chain::Base;
        store.mark_final(chain, 100).expect("set head");
        assert!(!store.mark_final_has_work(chain, 100).expect("warm"));
        let checks = &store.finality_checks;
        let before = checks.finished.load(Ordering::Acquire);
        assert!(checks.covers(before, chain, 100));

        let late = test_binding(
            "late",
            Finality::Settled {
                block: 80,
                block_hash: B256::repeat_byte(0x11),
            },
        );
        armed.store(true, Ordering::SeqCst);
        let failure = store.import_binding(&late).expect_err("commit failed");
        assert!(
            matches!(failure, StateError::Storage(redb::Error::Io(ref e))
            if e.to_string() == "injected sync failure"),
            "{failure}"
        );
        assert!(!armed.load(Ordering::SeqCst));
        assert_eq!(checks.finished.load(Ordering::Acquire), before);
        checks.remember(before, chain, 100);
        assert!(!checks.covers(before, chain, 100));
        // redb still serves its old in-memory snapshot after this error.
        // Scanning that snapshot must not make the old result reusable.
        assert!(!store.mark_final_has_work(chain, 100).expect("old snapshot"));
        assert!(!checks.covers(before, chain, 100));
        drop(store);

        let store = StateStore::open(&path).expect("recover");
        assert!(
            store
                .mark_final_has_work(chain, 100)
                .expect("recovered import")
        );
        store.mark_final(chain, 100).expect("finalize");
        assert_eq!(
            store
                .snapshot(chain, late.holder)
                .expect("snapshot")
                .bindings
                .get(&late.address)
                .map(|row| row.finality),
            Some(Finality::Final)
        );
        store.verify_invariants().expect("invariants");
    }

    #[test]
    fn source_scan_follows_commits_and_ignores_late_readers() {
        use super::Ordering;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
        let checks = &store.finality_checks;
        let chain = Chain::Base;
        let hash = B256::repeat_byte(0x23);
        let record = test_binding(
            "new",
            Finality::Settled {
                block: 100,
                block_hash: hash,
            },
        );
        let expected = vec![(chain, hash, 100)];
        let old = checks.finished.load(Ordering::Acquire);
        assert_eq!(store.unsettled_sources().expect("empty"), vec![]);
        assert_eq!(checks.cached_sources(old), Some(vec![]));

        store.import_binding(&record).expect("import");
        assert_eq!(checks.cached_sources(old), None);
        let current = checks.finished.load(Ordering::Acquire);
        assert_eq!(store.unsettled_sources().expect("scan"), expected);
        checks.remember_sources(old, &[]);
        assert_eq!(checks.cached_sources(current).as_ref(), Some(&expected));
        let mut caller = store.unsettled_sources().expect("repeat");
        assert_eq!(caller.pop(), Some((chain, hash, 100)));
        assert_eq!(
            store.unsettled_sources().expect("independent result"),
            expected
        );

        {
            // Contention must not block a commit or an uncached read.
            let _busy = checks.sources.lock();
            store.mark_final(chain, 100).expect("advance");
            assert_eq!(store.unsettled_sources().expect("uncached"), vec![]);
        }
        assert_eq!(store.unsettled_sources().expect("after advance"), vec![]);
        store
            .write(|txn| {
                txn.open_table(META)?
                    .insert(final_key(chain).as_str(), b"{invalid".as_slice())?;
                Ok(())
            })
            .expect("inject bad final entry");
        for _ in 0..2 {
            assert!(matches!(
                store.unsettled_sources(),
                Err(StateError::Corrupt { .. })
            ));
        }
    }

    #[test]
    fn source_scan_is_bounded_and_requires_a_completed_commit() {
        use super::{FinalityChecks, MAX_CACHED_SOURCES, Ordering};

        let checks = FinalityChecks::default();
        let mut blocks = (0..=MAX_CACHED_SOURCES)
            .map(|i| {
                (
                    Chain::Base,
                    B256::ZERO,
                    u64::try_from(i).expect("small block"),
                )
            })
            .collect::<Vec<_>>();
        checks.remember_sources(0, &blocks);
        assert_eq!(checks.cached_sources(0), None);
        blocks.pop();
        checks.remember_sources(0, &blocks);
        assert_eq!(checks.cached_sources(0), Some(blocks));

        // A failed commit never calls finish_commit. Its old snapshot
        // cannot be reused even if a late reader attempts to publish it.
        let _failed = checks.begin_commit();
        checks.remember_sources(0, &[]);
        assert_eq!(checks.cached_sources(0), None);
        checks.started.store(usize::MAX, Ordering::Release);
        checks.finish_commit(usize::MAX);
        checks.remember_sources(usize::MAX, &[]);
        assert_eq!(checks.cached_sources(usize::MAX), None);
    }

    #[test]
    fn finality_scan_rejects_stale_results_and_saturated_generations() {
        use super::{FinalityChecks, Ordering};

        let checks = FinalityChecks::default();
        let chain = Chain::Base;
        checks.remember(0, chain, 100);
        assert!(checks.covers(0, chain, 99));
        assert!(!checks.covers(0, chain, 101));
        assert!(!checks.covers(0, Chain::ArbitrumOne, 99));

        let first = checks.begin_commit();
        assert!(!checks.covers(0, chain, 100));
        let second = checks.begin_commit();
        checks.finish_commit(second);
        checks.remember(second, chain, 80);
        // The first writer returns late, followed by a reader of its old snapshot.
        checks.finish_commit(first);
        checks.remember(0, chain, 100);
        assert_eq!(checks.finished.load(Ordering::Acquire), second);
        assert!(checks.covers(second, chain, 80));
        assert!(!checks.covers(second, chain, 81));

        checks.started.store(usize::MAX - 1, Ordering::Release);
        for _ in 0..2 {
            let last = checks.begin_commit();
            assert_eq!(last, usize::MAX);
            checks.finish_commit(last);
            checks.remember(last, chain, 100);
            assert!(!checks.covers(last, chain, 100));
        }
    }

    #[test]
    fn finality_scan_pinned_before_import_cannot_replace_a_newer_check() {
        use super::Ordering;

        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
        let chain = Chain::Base;
        store.mark_final(chain, 100).expect("set head");
        let late = test_binding(
            "late",
            Finality::Settled {
                block: 80,
                block_hash: B256::repeat_byte(0x11),
            },
        );
        let checks = &store.finality_checks;
        let before = checks.finished.load(Ordering::Acquire);
        store
            .read(|old| {
                store.import_binding(&late)?;
                assert!(!store.mark_final_has_work(chain, 79)?);
                // The pinned reader still sees an empty index and finishes last.
                assert!(
                    old.open_table(IDX_UNSETTLED_BINDINGS)?
                        .iter()?
                        .next()
                        .is_none()
                );
                checks.remember(before, chain, 100);
                Ok(())
            })
            .expect("overlapping snapshots");
        assert!(checks.covers(checks.finished.load(Ordering::Acquire), chain, 79));
        assert!(store.mark_final_has_work(chain, 80).expect("late import"));
    }

    #[test]
    fn finality_cache_contention_does_not_block_import_or_hide_a_late_binding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
        let chain = Chain::Base;
        store.mark_final(chain, u64::MAX).expect("set head");
        store.mark_final(chain, u64::MAX).expect("check head");
        let late = test_binding(
            "late",
            Finality::Settled {
                block: 80,
                block_hash: B256::repeat_byte(0x11),
            },
        );
        {
            let checks = store.finality_checks.through.lock();
            assert!(checks.contains_key(&chain));
            store.import_binding(&late).expect("import while busy");
            assert!(store.mark_final_has_work(chain, 80).expect("busy"));
        }
        store.mark_final(chain, 80).expect("finalize late import");
        let snapshot = store.snapshot(chain, late.holder).expect("snapshot");
        assert_eq!(
            snapshot.bindings.get(&late.address).map(|row| row.finality),
            Some(Finality::Final)
        );
    }

    #[test]
    fn mark_final_noop_fast_path_preserves_initial_zero_late_bindings_and_corrupt_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(&dir.path().join("state.redb")).expect("open store");

        // 1. Absent META["final:base"] with safe_block == 0 MUST still write the initial entry.
        assert!(store.mark_final_has_work(Chain::Base, 0).expect("precheck"));
        store.mark_final(Chain::Base, 0).expect("initial mark 0");
        assert!(
            !store.mark_final_has_work(Chain::Base, 0).expect("noop"),
            "second mark_final(0) must hit read-only fast path"
        );
        let d0 = store_digest(&store);
        store.mark_final(Chain::Base, 0).expect("repeat mark 0");
        assert_eq!(store_digest(&store), d0);

        // 2. Advance safe_block to 100 with an unsettled binding at block 150 (above safe_block).
        let above = test_binding(
            "above",
            Finality::Settled {
                block: 150,
                block_hash: B256::repeat_byte(0x01),
            },
        );
        store.import_binding(&above).expect("import above");
        assert!(
            store
                .mark_final_has_work(Chain::Base, 100)
                .expect("advance check")
        );
        store.mark_final(Chain::Base, 100).expect("mark 100");
        assert!(
            !store.mark_final_has_work(Chain::Base, 100).expect("eq"),
            "equal safe_block with only above-safe unsettled binding must skip write"
        );
        assert!(
            !store.mark_final_has_work(Chain::Base, 50).expect("lower"),
            "lower safe_block must skip write"
        );
        let d100 = store_digest(&store);
        store.mark_final(Chain::Base, 100).expect("noop 100");
        store.mark_final(Chain::Base, 50).expect("noop 50");
        assert_eq!(store_digest(&store), d100);

        // 3. Late-imported unsettled binding at block 80 <= known safe_block 100 MUST still finalize!
        let late = test_binding(
            "late",
            Finality::Settled {
                block: 80,
                block_hash: B256::repeat_byte(0x02),
            },
        );
        store.import_binding(&late).expect("import late");
        assert!(
            store
                .mark_final_has_work(Chain::Base, 100)
                .expect("late binding needs work")
        );
        store.mark_final(Chain::Base, 100).expect("finalize late");
        assert!(
            !store
                .mark_final_has_work(Chain::Base, 100)
                .expect("post-late noop")
        );
        let recorded = store
            .read(|txn| final_entry(&txn.open_table(META)?, Chain::Base))
            .expect("read final entry")
            .expect("final entry present");
        assert_eq!(recorded.block, 100);
        store.verify_invariants().expect("invariants hold");

        // 4. Corrupt META entry propagates error identically through mark_final_has_work.
        store
            .write(|txn| {
                let mut meta = txn.open_table(META)?;
                meta.insert(final_key(Chain::Base).as_str(), b"{bad json".as_slice())?;
                Ok(())
            })
            .expect("inject corrupt meta");
        assert!(matches!(
            store.mark_final(Chain::Base, 100),
            Err(StateError::Corrupt { .. })
        ));
    }
}

#[cfg(test)]
mod active_source_tests {
    use alloy_primitives::B256;
    use hpm_domain::{Chain, EarmarkKey};

    use super::super::store::active_earmark_block_key;
    use super::{IDX_ACTIVE_EARMARK_BLOCKS, StateStore};

    #[test]
    fn dense_earmark_scan_preserves_neighboring_hashes_heights_and_chains() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.redb");
        let store = StateStore::open(&path).expect("open");
        let lo = B256::ZERO;
        let next = B256::with_last_byte(1);
        let hi = B256::repeat_byte(0xff);
        let expected = [
            (Chain::EthereumMainnet, hi, 0),
            (Chain::Base, lo, 9),
            (Chain::Base, next, 9),
            (Chain::Base, hi, 9),
            (Chain::Base, lo, 10),
            (Chain::Base, hi, u64::MAX),
        ];
        // Populate just this index so a matching pending row cannot mask a missing source.
        store
            .write(|txn| {
                let mut table = txn.open_table(IDX_ACTIVE_EARMARK_BLOCKS)?;
                for ((chain, hash, block), width) in
                    expected.into_iter().zip([48, 200, 1, 49, 15, 100])
                {
                    for log_index in 0..width {
                        let key = EarmarkKey {
                            chain,
                            tx_hash: hash,
                            log_index,
                            leg: 0,
                            part: 0,
                        };
                        table.insert(&active_earmark_block_key(chain, block, hash, &key), ())?;
                    }
                }
                Ok(())
            })
            .expect("seed active earmarks");
        drop(store);
        let store = StateStore::open(&path).expect("reopen");
        assert_eq!(store.unsettled_sources().expect("all"), expected);
        store.mark_final(Chain::Base, 9).expect("advance");
        assert_eq!(
            store.unsettled_sources().expect("above safe"),
            [
                (Chain::EthereumMainnet, hi, 0),
                (Chain::Base, lo, 10),
                (Chain::Base, hi, u64::MAX)
            ]
        );
        store.mark_final(Chain::Base, u64::MAX).expect("max");
        assert_eq!(
            store.unsettled_sources().expect("other chain"),
            [(Chain::EthereumMainnet, hi, 0)]
        );
    }
}

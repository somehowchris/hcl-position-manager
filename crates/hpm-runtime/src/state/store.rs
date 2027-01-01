//! [`StateStore`]: the seam over `state.redb` (design §5.3.4), with the pending state machine
//! (§8.2), bindings (§8.3), runs (DD-38) and earmarks (§8.4).
//!
//! Every mutation commits atomically in a single redb write transaction.
//! [`StateStore::settle`] in particular writes the pending state, the binding, the basis, the
//! new earmarks and the spends of one receipt together. Every write repeats safely: writing the
//! same record or state again changes nothing, which makes recovery idempotent (§8.1).

mod transactions;

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{Chain, EarmarkKey, ExecutableId, PolicyId, ResourceAddress, RunId};
use hpm_execution_ir::model::{
    ApplyRun, BindingOrigin, BindingRecord, CompiledPolicy, DropReason, EarmarkRecord,
    EarmarkSpend, EarmarkState, ExportNonce, Finality, Management, PendingKind, PendingRecord,
    PendingState, ReleaseReason, RunState, SpendDestination, StateOp, StateSnapshot,
};
use redb::{DatabaseError, Key, ReadableTable, TableHandle as _, WriteTransaction};
use serde::de::DeserializeOwned;

use self::transactions::Database;
use super::codec::{
    CHAIN_PREFIX_LEN, EARMARK_KEY_LEN, EarmarkRow, HOLDER_EARMARK_KEY_LEN, HOLDER_ID_KEY_LEN,
    ID_KEY_LEN, INDEX_SCHEMA_VERSION, INDEX_VERSION_KEY, LANDED_PENDING_KEY_LEN, PendingRow,
    RESERVED_EARMARK_KEY_LEN, SCHEMA_VERSION_KEY, STORE_SCHEMA_VERSION, WorkspaceEntry,
    active_run_holder_bounds, active_run_id_from_key, active_run_key, binding_key, binding_prefix,
    chain_prefix, check_version, decode, earmark_key, earmark_key_from_holder_index,
    earmark_key_from_reserved_index, encode, holder_earmark_bounds, holder_earmark_key,
    holder_id_bounds, holder_id_key, id_from_holder_id_key, landed_pending_key, pending_key,
    reserved_earmark_bounds, reserved_earmark_key, run_key, workspace_key,
};
use super::recover::FinalityChecks;
use super::tables::{
    ACTIVE_EARMARK_BLOCK_KEY_LEN, BINDINGS, EARMARK_BLOCK_KEY_LEN, EARMARKS,
    IDX_ACTIVE_EARMARK_BLOCKS, IDX_ACTIVE_EARMARKS, IDX_ACTIVE_RUNS, IDX_EARMARKS_BY_BLOCK,
    IDX_EARMARKS_BY_SPEND_TX, IDX_HOLDER_EARMARKS, IDX_HOLDER_PENDING, IDX_HOLDER_RUNS,
    IDX_INFLIGHT_PENDING, IDX_LANDED_PENDING, IDX_LANDED_PENDING_BY_BLOCK, IDX_RESERVED_EARMARKS,
    IDX_UNSETTLED_BINDINGS, LANDED_PENDING_BLOCK_KEY_LEN, META, PENDING, RUNS, create_all,
};
use super::{
    ConservationBreach, PendingStateKind, PolicyRefusal, RecordRefusal, RunRefusal, StateError,
    StoreItem, Table,
};

/// The records a receipt settles, written in one transaction with the pending record's
/// `Settled` state (§8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettleOutcome {
    /// Block of the receipt.
    pub block: u64,
    /// Hash of that block.
    pub block_hash: B256,
    /// Timestamp of that block.
    pub timestamp: u64,
    /// The binding a create writes, or the updated binding of an existing position.
    pub binding: Option<BindingRecord>,
    /// The new cost basis of a position's accruing quantity.
    pub basis: Option<(ResourceAddress, U256)>,
    /// Earmarks the receipt's proceeds create.
    pub earmarks: Vec<EarmarkRecord>,
    /// Spends of existing earmarks by this executable.
    pub spends: Vec<(EarmarkKey, EarmarkSpend)>,
}

/// Current derived secondary-index schema version written to `meta.index_version`.
///
/// Bumped from `INDEX_SCHEMA_VERSION` (1) to 2 to add `IDX_UNSETTLED_BINDINGS`,
/// `IDX_LANDED_PENDING_BY_BLOCK`, `IDX_EARMARKS_BY_BLOCK`, `IDX_EARMARKS_BY_SPEND_TX`, and
/// `IDX_ACTIVE_EARMARK_BLOCKS`, triggering automatic one-time backfill when opening v1 stores.
const CURRENT_INDEX_SCHEMA_VERSION: u16 = INDEX_SCHEMA_VERSION + 1;

/// Length of a `(chain_id, hash)` prefix (`chain_id[8] ‖ hash[32]`).
pub(super) const BLOCK_PREFIX_LEN: usize = CHAIN_PREFIX_LEN + B256::len_bytes();

/// The durable store of one data directory (`<data-dir>/state.redb`).
#[derive(Debug)]
pub struct StateStore {
    db: Database,
    earmark_types_checked: AtomicBool,
    pub(super) finality_checks: FinalityChecks,
}

impl StateStore {
    /// Opens or creates the store at `path`.
    ///
    /// Existing up-to-date stores open strictly in read-only mode (zero write transaction). A fresh
    /// file gets all tables and `meta.schema_version = 1` in one transaction, and legacy stores
    /// lacking current secondary indexes backfill once atomically with `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// [`StateError::Locked`] when another process (or another handle) holds the file,
    /// [`StateError::VersionMismatch`] (`E8105`) when the store has another schema version, or
    /// holds tables but no version (reported as version 0: another program's redb file), and
    /// [`StateError::Storage`] or [`StateError::Corrupt`] when it cannot be read.
    pub fn open(path: &Path) -> Result<Self, StateError> {
        let db = redb::Database::create(path).map_err(|error| match error {
            DatabaseError::DatabaseAlreadyOpen => StateError::Locked {
                path: path.to_path_buf(),
            },
            other => other.into(),
        })?;
        Self::open_database(db)
    }

    fn initialize(db: Database) -> Result<Self, StateError> {
        let store = Self {
            db,
            earmark_types_checked: AtomicBool::new(false),
            finality_checks: FinalityChecks::default(),
        };
        let fast_open_ready = store.read(|txn| {
            let existing_tables: BTreeSet<String> = txn
                .list_tables()?
                .map(|handle| handle.name().to_owned())
                .collect();
            let has_all_tables = Table::ALL
                .iter()
                .map(|table| table.name())
                .chain(Table::INDEX_NAMES)
                .all(|name| existing_tables.contains(name));
            if !has_all_tables {
                return Ok(false);
            }
            let meta = txn.open_table(META)?;
            let Some(version) = stored_version(&meta)? else {
                check_version(StoreItem::Store, 0)?;
                return Ok(false);
            };
            check_version(StoreItem::Store, version)?;
            Ok(stored_index_version(&meta)? == Some(CURRENT_INDEX_SCHEMA_VERSION))
        })?;
        if fast_open_ready {
            return Ok(store);
        }
        store.write(|txn| {
            let existing_tables: BTreeSet<String> = txn
                .list_tables()?
                .map(|handle| handle.name().to_owned())
                .collect();
            let fresh = existing_tables.is_empty() && txn.list_multimap_tables()?.next().is_none();
            let missing_index_table = Table::INDEX_NAMES
                .iter()
                .any(|&name| !existing_tables.contains(name));
            create_all(txn)?;
            let needs_backfill = {
                let mut meta = txn.open_table(META)?;
                match stored_version(&meta)? {
                    Some(version) => {
                        check_version(StoreItem::Store, version)?;
                        stored_index_version(&meta)? != Some(CURRENT_INDEX_SCHEMA_VERSION)
                            || missing_index_table
                    }
                    None if fresh => {
                        put(
                            &mut meta,
                            Table::Meta,
                            SCHEMA_VERSION_KEY,
                            &STORE_SCHEMA_VERSION,
                        )?;
                        put(
                            &mut meta,
                            Table::Meta,
                            INDEX_VERSION_KEY,
                            &CURRENT_INDEX_SCHEMA_VERSION,
                        )?;
                        false
                    }
                    None => {
                        check_version(StoreItem::Store, 0)?;
                        false
                    }
                }
            };
            if needs_backfill {
                backfill_indexes(txn)?;
                let mut meta = txn.open_table(META)?;
                put(
                    &mut meta,
                    Table::Meta,
                    INDEX_VERSION_KEY,
                    &CURRENT_INDEX_SCHEMA_VERSION,
                )?;
            }
            Ok(())
        })?;
        Ok(store)
    }

    /// The records of `holder` on `chain`: its bindings, its pending records, its earmarks on
    /// `chain`, and its runs that touch `chain`.
    ///
    /// # Errors
    ///
    /// Storage, decoding and version failures.
    pub fn snapshot(&self, chain: Chain, holder: Address) -> Result<StateSnapshot, StateError> {
        self.read(|txn| {
            let pending_table = txn.open_table(PENDING)?;
            let pending_idx = txn.open_table(IDX_HOLDER_PENDING)?;
            let (p_first, p_last) = holder_id_bounds(chain, holder);
            let mut pending = Vec::new();
            for entry in pending_idx.range(&p_first..=&p_last)? {
                let (idx_key, _) = entry?;
                if let Some(pk) = id_from_holder_id_key(idx_key.value())
                    && let Some(row) = get_row::<_, PendingRow>(&pending_table, &pk)?
                {
                    pending.push(row.record);
                }
            }

            let earmarks_table = txn.open_table(EARMARKS)?;
            let earmarks_idx = txn.open_table(IDX_HOLDER_EARMARKS)?;
            let (e_first, e_last) = holder_earmark_bounds(chain, holder);
            let mut earmarks = Vec::new();
            for entry in earmarks_idx.range(&e_first..=&e_last)? {
                let (idx_key, _) = entry?;
                if let Some(ek) = earmark_key_from_holder_index(idx_key.value())
                    && let Some(row) = get_row::<_, EarmarkRow>(&earmarks_table, &ek)?
                {
                    earmarks.push(row.record);
                }
            }

            let runs_table = txn.open_table(RUNS)?;
            let runs_idx = txn.open_table(IDX_HOLDER_RUNS)?;
            let (r_first, r_last) = holder_id_bounds(chain, holder);
            let mut runs = Vec::new();
            for entry in runs_idx.range(&r_first..=&r_last)? {
                let (idx_key, _) = entry?;
                if let Some(rk) = id_from_holder_id_key(idx_key.value())
                    && let Some(run) = get_row::<_, ApplyRun>(&runs_table, &rk)?
                {
                    runs.push(run);
                }
            }

            Ok(StateSnapshot {
                bindings: holder_bindings(&txn.open_table(BINDINGS)?, chain, holder)?,
                pending,
                earmarks,
                runs,
            })
        })
    }

    /// Records an approved run before its first step (`runs: Written`, §8.1).
    ///
    /// # Errors
    ///
    /// [`StateError::InvalidRecord`] unless the run is new (step 0, active), of this schema
    /// version and keyed by its approval digest; [`StateError::RunExists`] when another run is
    /// stored under its id; [`StateError::RunActive`] (`E6106`) when its holder already has a run
    /// that has not finished or aborted.
    pub fn begin_run(&self, run: &ApplyRun) -> Result<(), StateError> {
        check_new_run(run)?;
        self.write(|txn| {
            let mut runs = txn.open_table(RUNS)?;
            let rk = run_key(&run.run);
            if let Some(stored) = get_row::<_, ApplyRun>(&runs, &rk)? {
                return if stored == *run {
                    Ok(())
                } else {
                    Err(StateError::RunExists(run.run))
                };
            }
            let holder = run_holder(run);
            let mut active_runs = txn.open_table(IDX_ACTIVE_RUNS)?;
            let (first, last) = active_run_holder_bounds(holder);
            if let Some(entry) = active_runs.range(&first..=&last)?.next() {
                let (idx_key, _) = entry?;
                if let Some(active) = active_run_id_from_key(idx_key.value()) {
                    return Err(StateError::RunActive { holder, active });
                }
            }
            put(&mut runs, Table::Runs, &rk, run)?;
            active_runs.insert(&active_run_key(holder, run.run), ())?;
            let mut holder_runs = txn.open_table(IDX_HOLDER_RUNS)?;
            for &chain in run.artifact.blocks.keys() {
                holder_runs.insert(&holder_id_key(chain, holder, rk), ())?;
            }
            Ok(())
        })
    }

    /// Moves a run to `next_step` and `state`.
    ///
    /// A run passes a step once that step's executable is included (§5.3.8: the next executable
    /// waits only for `proceed_confirmations`), and finishes once every executable has settled.
    /// A run that finishes or aborts releases every earmark reservation it still holds in the
    /// same transaction (§8.4), so no reservation outlives its run. Moving to the step and
    /// state it already has is a no-op.
    ///
    /// # Errors
    ///
    /// [`StateError::RunNotFound`], and [`StateError::RunTransition`] (`E8103`) when the run has
    /// ended, the step goes back or past the last executable, a step it passes has no included
    /// executable, or it would finish before every executable has settled.
    pub fn advance_run(
        &self,
        run: RunId,
        next_step: u16,
        state: RunState,
    ) -> Result<(), StateError> {
        self.write(|txn| {
            let mut runs = txn.open_table(RUNS)?;
            let mut stored = get_row::<_, ApplyRun>(&runs, &run_key(&run))?
                .ok_or(StateError::RunNotFound(run))?;
            if stored.next_step == next_step && stored.state == state {
                return Ok(());
            }
            check_run_advance(&stored, next_step, &state)?;
            check_steps_landed(&txn.open_table(PENDING)?, &stored, next_step, &state)?;
            let ended = !is_open(&state);
            let holder = run_holder(&stored);
            stored.next_step = next_step;
            stored.state = state;
            put(&mut runs, Table::Runs, &run_key(&run), &stored)?;
            if ended {
                txn.open_table(IDX_ACTIVE_RUNS)?
                    .remove(&active_run_key(holder, run))?;
                let mut earmarks = EarmarkTables::open(txn)?;
                release_held(&mut earmarks, run)?;
            }
            Ok(())
        })
    }

    /// Writes an executable's pending record before it is signed, sent or exported (INV-DS-09).
    ///
    /// The record must be `Written` or `Exported` and be the next step of its open run. Writing
    /// the same record again is a no-op; an `Abandoned` record is replaced, because a step that
    /// recovery abandoned resumes in the same run with a fresh gate (§8.5).
    ///
    /// # Errors
    ///
    /// [`StateError::PendingTransition`] for another state, [`StateError::InvalidRecord`] when the
    /// record contradicts its run, [`StateError::RunNotFound`],
    /// [`StateError::RunTransition`] when the run has ended, and [`StateError::PendingExists`]
    /// when the executable already has a live record.
    pub fn write_pending(&self, rec: &PendingRecord) -> Result<(), StateError> {
        if !matches!(
            rec.state,
            PendingState::Written { .. } | PendingState::Exported { .. }
        ) {
            return Err(StateError::PendingTransition {
                executable: rec.executable,
                from: PendingStateKind::Absent,
                to: PendingStateKind::of(&rec.state),
            });
        }
        check_record_version(Table::Pending, rec.schema_version)?;
        self.write(|txn| {
            let run = get_row::<_, ApplyRun>(&txn.open_table(RUNS)?, &run_key(&rec.run))?
                .ok_or(StateError::RunNotFound(rec.run))?;
            check_pending_in_run(rec, &run)?;
            let mut pending = txn.open_table(PENDING)?;
            let key = pending_key(&rec.executable);
            match get_row::<_, PendingRow>(&pending, &key)? {
                Some(stored) if stored.record == *rec => Ok(()),
                Some(stored) if stored.record.state != PendingState::Abandoned => {
                    Err(StateError::PendingExists(rec.executable))
                }
                Some(_) | None => {
                    put(&mut pending, Table::Pending, &key, &PendingRow::new(rec))?;
                    let hk = holder_id_key(rec.chain, rec.holder, key);
                    txn.open_table(IDX_HOLDER_PENDING)?.insert(&hk, ())?;
                    txn.open_table(IDX_INFLIGHT_PENDING)?
                        .insert(&hk, &run_key(&rec.run))?;
                    Ok(())
                }
            }
        })
    }

    /// Moves a pending record along §8.2.
    ///
    /// Marking the state it already has is a no-op. `Settled` is written only by
    /// [`Self::settle`] and left only through [`Self::drop_reorged`]; `Exported` is written only
    /// by [`Self::write_pending`] and returned to only through [`Self::drop_reorged`].
    ///
    /// # Errors
    ///
    /// [`StateError::PendingNotFound`], and [`StateError::PendingTransition`] for a move §8.2
    /// does not have.
    pub fn mark_pending(&self, exec: ExecutableId, state: PendingState) -> Result<(), StateError> {
        self.write(|txn| {
            let mut pending = txn.open_table(PENDING)?;
            let key = pending_key(&exec);
            let mut row = get_row::<_, PendingRow>(&pending, &key)?
                .ok_or(StateError::PendingNotFound(exec))?;
            if row.record.state == state {
                return Ok(());
            }
            let settled = |state: &PendingState| matches!(state, PendingState::Settled { .. });
            if settled(&row.record.state)
                || settled(&state)
                || matches!(state, PendingState::Exported { .. })
                || pending_move(&row.record.state, &state) != PendingMove::Allowed
            {
                return Err(StateError::PendingTransition {
                    executable: exec,
                    from: PendingStateKind::of(&row.record.state),
                    to: PendingStateKind::of(&state),
                });
            }
            let old_landed = landed_at(&row);
            row.trail = row.trail.follow(&state);
            row.record.state = state;
            put(&mut pending, Table::Pending, &key, &row)?;
            let mut inflight = txn.open_table(IDX_INFLIGHT_PENDING)?;
            let mut landed = txn.open_table(IDX_LANDED_PENDING)?;
            let mut landed_by_block = txn.open_table(IDX_LANDED_PENDING_BY_BLOCK)?;
            sync_pending_indexes(
                &mut inflight,
                &mut landed,
                &mut landed_by_block,
                old_landed,
                &row,
            )
        })
    }

    /// Settles an included executable: its pending record becomes `Settled`, and the binding,
    /// the basis, the new earmarks and the spends of `outcome` are written in the same
    /// transaction. A destroy removes its position's binding and keeps it in the pending row, so
    /// a reorg of the destroy's block restores it.
    ///
    /// Settling an executable that is already settled at `outcome`'s block is a no-op.
    ///
    /// # Errors
    ///
    /// [`StateError::PendingNotFound`]; [`StateError::PendingTransition`] unless the record is
    /// `Included` successfully in `outcome`'s block; [`StateError::InvalidRecord`] when a record
    /// of `outcome` contradicts the executable or its receipt; earmark errors from the spends.
    /// Nothing is written on error.
    pub fn settle(&self, exec: ExecutableId, outcome: &SettleOutcome) -> Result<(), StateError> {
        self.write(|txn| {
            let mut pending = txn.open_table(PENDING)?;
            let key = pending_key(&exec);
            let mut row = get_row::<_, PendingRow>(&pending, &key)?
                .ok_or(StateError::PendingNotFound(exec))?;
            let to = PendingState::Settled {
                block: outcome.block,
            };
            let tx_hash = match row.record.state {
                PendingState::Settled { .. }
                    if row.record.state == to
                        && row.trail.block_hash == Some(outcome.block_hash) =>
                {
                    return Ok(());
                }
                PendingState::Included {
                    tx_hash,
                    block_hash,
                    ..
                } if block_hash == outcome.block_hash
                    && pending_move(&row.record.state, &to) == PendingMove::Allowed =>
                {
                    tx_hash
                }
                other => {
                    return Err(StateError::PendingTransition {
                        executable: exec,
                        from: PendingStateKind::of(&other),
                        to: PendingStateKind::of(&to),
                    });
                }
            };
            let old_landed = landed_at(&row);
            let receipt = Receipt {
                record: &row.record,
                tx_hash,
                outcome,
            };
            row.destroyed = settle_bindings(txn, &receipt)?;
            {
                let mut earmarks = EarmarkTables::open(txn)?;
                settle_earmarks(&mut earmarks, &receipt)?;
            }
            row.record.state = to;
            row.trail.block_hash = Some(outcome.block_hash);
            put(&mut pending, Table::Pending, &key, &row)?;
            let mut inflight = txn.open_table(IDX_INFLIGHT_PENDING)?;
            let mut landed = txn.open_table(IDX_LANDED_PENDING)?;
            let mut landed_by_block = txn.open_table(IDX_LANDED_PENDING_BY_BLOCK)?;
            sync_pending_indexes(
                &mut inflight,
                &mut landed,
                &mut landed_by_block,
                old_landed,
                &row,
            )
        })
    }

    /// Binds a position that `hpm import` verified on chain (§5.3.9).
    ///
    /// # Errors
    ///
    /// [`StateError::InvalidRecord`] unless the record is of this version and imported;
    /// [`StateError::BindingExists`] (`E6108`) when the position is already bound otherwise.
    pub fn import_binding(&self, rec: &BindingRecord) -> Result<(), StateError> {
        check_record_version(Table::Bindings, rec.schema_version)?;
        if !matches!(rec.origin, BindingOrigin::Imported { .. }) {
            return Err(invalid(RecordRefusal::NotImported));
        }
        self.write(|txn| {
            let mut bindings = txn.open_table(BINDINGS)?;
            let mut unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
            let key = binding_key(rec.chain, rec.holder, &rec.address);
            match get_row::<_, BindingRecord>(&bindings, key.as_slice())? {
                Some(stored) if stored == *rec => Ok(()),
                Some(_) => Err(StateError::BindingExists {
                    chain: rec.chain,
                    holder: rec.holder,
                    address: rec.address.to_string(),
                }),
                None => {
                    put(&mut bindings, Table::Bindings, key.as_slice(), rec)?;
                    sync_unsettled_binding(
                        &mut unsettled_bindings,
                        rec.chain,
                        key.as_slice(),
                        None,
                        Some(rec.finality),
                    )?;
                    register_workspace(txn, &rec.workspace)
                }
            }
        })
    }

    /// Sets whether `hpm` manages a bound position (§8.3).
    ///
    /// # Errors
    ///
    /// [`StateError::BindingNotFound`] (`E6102`).
    pub fn set_managed(
        &self,
        chain: Chain,
        holder: Address,
        addr: &ResourceAddress,
        management: Management,
    ) -> Result<(), StateError> {
        self.write(|txn| {
            set_management(
                &mut txn.open_table(BINDINGS)?,
                chain,
                holder,
                addr,
                management,
            )
        })
    }

    /// Drops a position's binding; dropping an absent binding is a no-op.
    ///
    /// A binding that an executable in flight may still settle is kept: its settlement needs it.
    ///
    /// # Errors
    ///
    /// [`StateError::BindingInFlight`] (`E6106`) while a pending record of `holder` on `chain`
    /// that is written, exported, broadcast or included may touch the position; storage
    /// failures.
    pub fn forget(
        &self,
        chain: Chain,
        holder: Address,
        addr: &ResourceAddress,
    ) -> Result<(), StateError> {
        self.write(|txn| drop_binding(txn, chain, holder, addr, |_, _| {}))
    }

    /// Reserves the exact earmark amounts a run consumes, when it starts (§8.4).
    ///
    /// Reserving what the run already holds is a no-op.
    ///
    /// # Errors
    ///
    /// [`StateError::RunNotFound`] or [`StateError::RunTransition`] for an unknown or ended
    /// run; [`StateError::InvalidRecord`] for a zero amount or a key listed twice;
    /// [`StateError::EarmarkNotFound`] for an earmark of another holder;
    /// [`StateError::EarmarkUnsettled`]; [`StateError::EarmarkReserved`] and
    /// [`StateError::EarmarkOvercommitted`] (`E6105`). Nothing is reserved on error.
    pub fn reserve_earmarks(
        &self,
        run: RunId,
        take: &[(EarmarkKey, u128)],
    ) -> Result<(), StateError> {
        let mut keys = BTreeSet::new();
        if take
            .iter()
            .any(|&(key, amount)| amount == 0 || !keys.insert(key))
        {
            return Err(invalid(RecordRefusal::ReservationShape));
        }
        self.write(|txn| {
            let holder = open_run_holder(txn, run)?;
            let mut earmarks = EarmarkTables::open(txn)?;
            for &(key, amount) in take {
                let mut row = holder_earmark(&earmarks.primary, holder, &key)?;
                let prev_reserved = row.record.reserved.map(|(by, _)| by);
                row.record = reserve(row.record, run, amount)?;
                earmarks.put_row(&row, prev_reserved)?;
            }
            Ok(())
        })
    }

    /// Releases every reservation `run` holds, and no other (§8.4: an aborted run releases only
    /// its own).
    ///
    /// # Errors
    ///
    /// Storage, decoding and version failures.
    pub fn release_reservations(&self, run: RunId) -> Result<(), StateError> {
        let empty = self.read(|txn| {
            // Fast open checks only the names of the earmark tables. Preserve the type
            // checks in EarmarkTables::open order. The store owns the file exclusively
            // and never changes table types, so racing callers can repeat the checks.
            let index = if self.earmark_types_checked.load(Ordering::Relaxed) {
                txn.open_table(IDX_RESERVED_EARMARKS)?
            } else {
                txn.open_table(EARMARKS)?;
                txn.open_table(IDX_HOLDER_EARMARKS)?;
                txn.open_table(IDX_ACTIVE_EARMARKS)?;
                let index = txn.open_table(IDX_RESERVED_EARMARKS)?;
                txn.open_table(IDX_EARMARKS_BY_BLOCK)?;
                txn.open_table(IDX_EARMARKS_BY_SPEND_TX)?;
                txn.open_table(IDX_ACTIVE_EARMARK_BLOCKS)?;
                self.earmark_types_checked.store(true, Ordering::Relaxed);
                index
            };
            let (first, last) = reserved_earmark_bounds(run);
            Ok(index.range(&first..=&last)?.next().transpose()?.is_none())
        })?;
        // An empty release takes effect at the snapshot. On a hit, release_held must
        // scan again under the writer lock, since reservations may have changed.
        if empty {
            return Ok(());
        }
        self.write(|txn| {
            let mut earmarks = EarmarkTables::open(txn)?;
            release_held(&mut earmarks, run)
        })
    }

    /// Applies a run's state-only operations in one transaction (DD-39): `Unmanage` marks a
    /// binding unmanaged, `Forget` drops it (as [`Self::forget`]), `ResplitEarmarks` re-splits a
    /// policy's unspent earmarks by the legs of its current version in `policies`, and
    /// `ReleaseEarmarks` releases them to free inventory: every unspent earmark of a removed
    /// policy, or of a policy whose `scope` no longer holds the earmark's source. Every earmark
    /// change is a recorded spend of the
    /// unreserved remainder, stamped with the run's pinned block time, so conservation holds
    /// across policy edits and the run's own reservations stay as they are; a re-split
    /// creates one earmark per new leg with a positive share, keyed by the same receipt log and
    /// the next free part of that leg.
    ///
    /// `policies` is the desired state's policy table: a `ResplitEarmarks` carries no shares.
    /// Applying the same operations again is a no-op, because nothing they touch stays unspent.
    ///
    /// # Errors
    ///
    /// [`StateError::RunNotFound`] or [`StateError::RunTransition`]; [`StateError::BindingNotFound`]
    /// for an `Unmanage` of an unbound position; [`StateError::BindingInFlight`] for a `Forget`
    /// of a position in flight; [`StateError::PolicyOp`] (`E5038`) when the desired state does not
    /// hold the target version, still holds a policy released as removed, or no longer holds a
    /// policy released for a removed source; [`StateError::InvalidRecord`] when the run has no
    /// pinned block on an earmark's chain. Nothing is written on error.
    pub fn apply_state_ops(
        &self,
        run: RunId,
        ops: &[StateOp],
        policies: &BTreeMap<String, CompiledPolicy>,
    ) -> Result<(), StateError> {
        self.write(|txn| {
            let stored = get_row::<_, ApplyRun>(&txn.open_table(RUNS)?, &run_key(&run))?
                .ok_or(StateError::RunNotFound(run))?;
            check_open(&stored)?;
            let scope = OpScope::of(&stored);
            // A re-split can create new matches for a release. Never plan across another kind.
            for group in
                ops.chunk_by(|a, b| core::mem::discriminant(a) == core::mem::discriminant(b))
            {
                if let [StateOp::Forget { resource }, rest @ ..] = group
                    && !rest.is_empty()
                {
                    forget_batch(txn, &scope, resource, rest)?;
                    continue;
                }
                // Short runs avoid building a lookup and rereading the selected rows.
                if group.len() >= 4 {
                    let applied = match group.first() {
                        Some(StateOp::ReleaseEarmarks { .. }) => {
                            try_release_batch(txn, &scope, group, policies)?
                        }
                        Some(StateOp::ResplitEarmarks { .. }) => {
                            // Bound the target lookup as well as the sparse key lists.
                            resplit_batches(txn, &scope, group, policies, 256)?;
                            true
                        }
                        _ => false,
                    };
                    if applied {
                        continue;
                    }
                }
                for op in group {
                    apply_op(txn, &scope, op, policies)?;
                }
            }
            Ok(())
        })
    }
}

/// Where a pending record may go from its current state (§8.2).
#[expect(
    clippy::exhaustive_enums,
    reason = "a move repeats, is allowed or is refused"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PendingMove {
    /// The record is already in the state; marking it again changes nothing.
    Repeat,
    /// §8.2 has this transition.
    Allowed,
    /// §8.2 has no such transition.
    Refused,
}

/// The pending state machine of design §8.2, as one closed function.
///
/// Where a row names the same transaction on both sides, the transaction must be the same:
/// a signed `Written` record is broadcast under its signed hash, an included or reverted record
/// is the broadcast one, a record that returns to `Broadcast` from `Included` keeps its hash, and
/// an exported EOA envelope is sent or found at its exported nonce. A failed receipt is
/// `Reverted`, never `Included`, so `Included { success: false }` has no move in or out;
/// `Included` settles only in its own block. Leaving `Settled`
/// (a reorg before `safe`) is checked against the stored trail by
/// [`StateStore::drop_reorged`].
///
/// Two rows extend §8.2 for exported transactions: `Included` and `Settled` may return to
/// `Exported` when their block is reorganised, because a Safe transaction that was exported
/// and found by its `ExecutionSuccess` log has no account nonce to return to `Broadcast` with
/// (§8.5: it is watched for again from its export block). Only [`StateStore::drop_reorged`]
/// makes these moves, from the stored export.
#[must_use]
pub fn pending_move(from: &PendingState, to: &PendingState) -> PendingMove {
    use PendingState::{
        Abandoned, Broadcast, Dropped, Exported, Included, Reverted, Settled, Written,
    };
    if from == to {
        return PendingMove::Repeat;
    }
    let allowed = match (*from, *to) {
        (Written { signed_tx_hash }, Broadcast { tx_hash, .. }) => {
            signed_tx_hash.is_none_or(|signed| signed == tx_hash)
        }
        (Written { .. }, Abandoned)
        | (Settled { .. } | Included { success: true, .. }, Exported { .. })
        | (Settled { .. }, Broadcast { .. })
        | (Broadcast { .. }, Dropped { .. }) => true,
        (Exported { nonce, .. }, Broadcast { nonce: sent, .. }) => exported_at(nonce, sent),
        (Exported { .. }, Included { success, .. }) => success,
        (Exported { .. }, Dropped { reason }) => reason != DropReason::ReorgedOut,
        (
            Broadcast { tx_hash, .. },
            Included {
                tx_hash: included,
                success,
                ..
            },
        ) => success && included == tx_hash,
        (
            Broadcast { tx_hash, .. },
            Reverted {
                tx_hash: reverted, ..
            },
        )
        | (
            Included {
                tx_hash,
                success: true,
                ..
            },
            Broadcast {
                tx_hash: reverted, ..
            },
        ) => reverted == tx_hash,
        (
            Included {
                block,
                success: true,
                ..
            },
            Settled { block: settled },
        ) => settled == block,
        _ => false,
    };
    if allowed {
        PendingMove::Allowed
    } else {
        PendingMove::Refused
    }
}

/// Whether a record exported at `nonce` may be sent at account nonce `sent`: an EOA envelope
/// only at its own nonce; a Safe transaction's submitter nonce is not known at export.
const fn exported_at(nonce: ExportNonce, sent: u64) -> bool {
    match nonce {
        ExportNonce::Eoa(exported) => exported == sent,
        ExportNonce::Safe(_) => true,
    }
}

// --- Rows ---------------------------------------------------------------------------------

/// A value type of one table.
pub(super) trait Row: DeserializeOwned {
    /// Its table.
    const TABLE: Table;

    /// The `schema_version` of the row and of the model record inside it.
    fn versions(&self) -> [u16; 2];
}

impl Row for BindingRecord {
    const TABLE: Table = Table::Bindings;

    fn versions(&self) -> [u16; 2] {
        [self.schema_version; 2]
    }
}

impl Row for ApplyRun {
    const TABLE: Table = Table::Runs;

    fn versions(&self) -> [u16; 2] {
        [self.schema_version; 2]
    }
}

impl Row for PendingRow {
    const TABLE: Table = Table::Pending;

    fn versions(&self) -> [u16; 2] {
        [self.schema_version, self.record.schema_version]
    }
}

impl Row for EarmarkRow {
    const TABLE: Table = Table::Earmarks;

    fn versions(&self) -> [u16; 2] {
        [self.schema_version, self.record.schema_version]
    }
}

/// Decodes a row and refuses a row, or a model record inside it, of another version.
pub(super) fn decode_row<R: Row>(bytes: &[u8]) -> Result<R, StateError> {
    let row: R = decode(R::TABLE, bytes)?;
    row.versions()
        .into_iter()
        .try_for_each(|version| check_record_version(R::TABLE, version))?;
    Ok(row)
}

/// The row under `key`, if any.
pub(super) fn get_row<'k, K: Key + 'static, R: Row>(
    table: &impl ReadableTable<K, &'static [u8]>,
    key: impl Borrow<K::SelfType<'k>>,
) -> Result<Option<R>, StateError> {
    table
        .get(key)?
        .map(|value| decode_row(value.value()))
        .transpose()
}

/// Every row of a table, in key order.
pub(super) fn all_rows<K: Key + 'static, R: Row>(
    table: &impl ReadableTable<K, &'static [u8]>,
) -> Result<Vec<R>, StateError> {
    table
        .iter()?
        .map(|entry| {
            let (_, value) = entry?;
            decode_row(value.value())
        })
        .collect()
}

/// Encodes `value` and stores it under `key`.
pub(super) fn put<'k, K: Key + 'static, T: serde::Serialize>(
    table: &mut redb::Table<'_, K, &'static [u8]>,
    which: Table,
    key: impl Borrow<K::SelfType<'k>>,
    value: &T,
) -> Result<(), StateError> {
    table.insert(key, encode(which, value)?.as_slice())?;
    Ok(())
}

/// Stores an earmark row after checking its record's conservation and state.
pub(super) fn put_earmark<R: Borrow<EarmarkRecord> + serde::Serialize>(
    table: &mut redb::Table<'_, &'static [u8; EARMARK_KEY_LEN], &'static [u8]>,
    row: &EarmarkRow<R>,
) -> Result<(), StateError> {
    let record = row.record.borrow();
    check_earmark(record)?;
    put(table, Table::Earmarks, &earmark_key(&record.key), row)
}

/// Copies `bytes` into a fixed-width key array.
fn fixed_key<const N: usize>(bytes: impl Iterator<Item = u8>) -> [u8; N] {
    let mut key = [0_u8; N];
    key.iter_mut()
        .zip(bytes)
        .for_each(|(slot, byte)| *slot = byte);
    key
}

/// `chain_id[8 BE] ‖ block_hash[32]` prefix for block-scoped secondary index lookups.
pub(super) fn unsettled_binding_block_prefix(
    chain: Chain,
    block_hash: B256,
) -> [u8; BLOCK_PREFIX_LEN] {
    fixed_key(chain_prefix(chain).into_iter().chain(block_hash.0))
}

/// `chain_id[8 BE] ‖ block_hash[32] ‖ primary_binding_key[..]`.
pub(super) fn unsettled_binding_key(chain: Chain, block_hash: B256, primary_key: &[u8]) -> Vec<u8> {
    let prefix = unsettled_binding_block_prefix(chain, block_hash);
    let mut key = Vec::with_capacity(BLOCK_PREFIX_LEN.saturating_add(primary_key.len()));
    key.extend_from_slice(&prefix);
    key.extend_from_slice(primary_key);
    key
}

/// Parses `(chain, block_hash, primary_binding_key)` from an `IDX_UNSETTLED_BINDINGS` key.
pub(super) fn parse_unsettled_binding_key(key: &[u8]) -> Option<(Chain, B256, &[u8])> {
    let chain_raw: [u8; CHAIN_PREFIX_LEN] = key.get(..CHAIN_PREFIX_LEN)?.try_into().ok()?;
    let chain = Chain::from_chain_id(u64::from_be_bytes(chain_raw)).ok()?;
    let hash_raw: [u8; B256::len_bytes()] = key
        .get(CHAIN_PREFIX_LEN..BLOCK_PREFIX_LEN)?
        .try_into()
        .ok()?;
    let primary_key = key.get(BLOCK_PREFIX_LEN..)?;
    Some((chain, B256::from(hash_raw), primary_key))
}

/// Atomically keeps `IDX_UNSETTLED_BINDINGS` synchronized with a binding's `Finality`.
pub(super) fn sync_unsettled_binding(
    idx: &mut redb::Table<'_, &'static [u8], u64>,
    chain: Chain,
    primary_key: &[u8],
    old_finality: Option<Finality>,
    new_finality: Option<Finality>,
) -> Result<(), StateError> {
    if old_finality == new_finality {
        return Ok(());
    }
    if let Some(Finality::Settled { block_hash, .. }) = old_finality {
        let old_key = unsettled_binding_key(chain, block_hash, primary_key);
        idx.remove(old_key.as_slice())?;
    }
    if let Some(Finality::Settled { block, block_hash }) = new_finality {
        let new_key = unsettled_binding_key(chain, block_hash, primary_key);
        idx.insert(new_key.as_slice(), block)?;
    }
    Ok(())
}

/// `chain_id[8 BE] ‖ block[8 BE] ‖ block_hash[32] ‖ executable_id[32]`.
pub(super) fn landed_pending_by_block_key(
    chain: Chain,
    block: u64,
    block_hash: B256,
    executable: ExecutableId,
) -> [u8; LANDED_PENDING_BLOCK_KEY_LEN] {
    fixed_key(
        chain_prefix(chain)
            .into_iter()
            .chain(block.to_be_bytes())
            .chain(block_hash.0)
            .chain(executable.0.0),
    )
}

/// Inclusive range bounds of all landed pending records on `chain` with `block >= min_block`.
pub(super) fn landed_pending_above_bounds(
    chain: Chain,
    min_block: u64,
) -> (
    [u8; LANDED_PENDING_BLOCK_KEY_LEN],
    [u8; LANDED_PENDING_BLOCK_KEY_LEN],
) {
    let first = fixed_key(
        chain_prefix(chain)
            .into_iter()
            .chain(min_block.to_be_bytes())
            .chain(core::iter::repeat(0x00)),
    );
    let last = fixed_key(
        chain_prefix(chain)
            .into_iter()
            .chain(u64::MAX.to_be_bytes())
            .chain(core::iter::repeat(0xff)),
    );
    (first, last)
}

/// Parses `(chain, block_hash, block)` from an `IDX_LANDED_PENDING_BY_BLOCK` key.
pub(super) fn parse_landed_pending_by_block_key(
    key: &[u8; LANDED_PENDING_BLOCK_KEY_LEN],
) -> Option<(Chain, B256, u64)> {
    let chain_raw: [u8; CHAIN_PREFIX_LEN] = key.get(..CHAIN_PREFIX_LEN)?.try_into().ok()?;
    let chain = Chain::from_chain_id(u64::from_be_bytes(chain_raw)).ok()?;
    let block_end = CHAIN_PREFIX_LEN.saturating_add(size_of::<u64>());
    let block_raw: [u8; size_of::<u64>()] =
        key.get(CHAIN_PREFIX_LEN..block_end)?.try_into().ok()?;
    let hash_end = block_end.saturating_add(B256::len_bytes());
    let hash_raw: [u8; B256::len_bytes()] = key.get(block_end..hash_end)?.try_into().ok()?;
    Some((chain, B256::from(hash_raw), u64::from_be_bytes(block_raw)))
}

/// `chain_id[8 BE] ‖ hash[32] ‖ earmark_key[48]` for `IDX_EARMARKS_BY_BLOCK` and
/// `IDX_EARMARKS_BY_SPEND_TX`.
pub(super) fn earmark_block_key(
    chain: Chain,
    hash: B256,
    key: &EarmarkKey,
) -> [u8; EARMARK_BLOCK_KEY_LEN] {
    fixed_key(
        chain_prefix(chain)
            .into_iter()
            .chain(hash.0)
            .chain(earmark_key(key)),
    )
}

/// Inclusive range bounds of all earmarks indexed under `(chain, hash)`.
pub(super) fn earmark_block_bounds(
    chain: Chain,
    hash: B256,
) -> ([u8; EARMARK_BLOCK_KEY_LEN], [u8; EARMARK_BLOCK_KEY_LEN]) {
    let bound = |byte: u8| {
        fixed_key(
            chain_prefix(chain)
                .into_iter()
                .chain(hash.0)
                .chain(core::iter::repeat(byte)),
        )
    };
    (bound(0x00), bound(0xff))
}

/// Extracts the 48-byte primary earmark key from an earmark block/spend-tx index key.
pub(super) fn earmark_key_from_block_index(
    key: &[u8; EARMARK_BLOCK_KEY_LEN],
) -> Option<[u8; EARMARK_KEY_LEN]> {
    key.get(BLOCK_PREFIX_LEN..)?.try_into().ok()
}

/// `chain_id[8 BE] ‖ block[8 BE] ‖ block_hash[32] ‖ earmark_key[48]`.
pub(super) fn active_earmark_block_key(
    chain: Chain,
    block: u64,
    block_hash: B256,
    key: &EarmarkKey,
) -> [u8; ACTIVE_EARMARK_BLOCK_KEY_LEN] {
    fixed_key(
        chain_prefix(chain)
            .into_iter()
            .chain(block.to_be_bytes())
            .chain(block_hash.0)
            .chain(earmark_key(key)),
    )
}

/// Inclusive range bounds of all non-exhausted earmarks on `chain` with `block >= min_block`.
pub(super) fn active_earmark_above_bounds(
    chain: Chain,
    min_block: u64,
) -> (
    [u8; ACTIVE_EARMARK_BLOCK_KEY_LEN],
    [u8; ACTIVE_EARMARK_BLOCK_KEY_LEN],
) {
    let first = fixed_key(
        chain_prefix(chain)
            .into_iter()
            .chain(min_block.to_be_bytes())
            .chain(core::iter::repeat(0x00)),
    );
    let last = fixed_key(
        chain_prefix(chain)
            .into_iter()
            .chain(u64::MAX.to_be_bytes())
            .chain(core::iter::repeat(0xff)),
    );
    (first, last)
}

/// Parses `(chain, block_hash, block)` from an `IDX_ACTIVE_EARMARK_BLOCKS` key.
pub(super) fn parse_active_earmark_block_key(
    key: &[u8; ACTIVE_EARMARK_BLOCK_KEY_LEN],
) -> Option<(Chain, B256, u64)> {
    let chain_raw: [u8; CHAIN_PREFIX_LEN] = key.get(..CHAIN_PREFIX_LEN)?.try_into().ok()?;
    let chain = Chain::from_chain_id(u64::from_be_bytes(chain_raw)).ok()?;
    let block_end = CHAIN_PREFIX_LEN.saturating_add(size_of::<u64>());
    let block_raw: [u8; size_of::<u64>()] =
        key.get(CHAIN_PREFIX_LEN..block_end)?.try_into().ok()?;
    let hash_end = block_end.saturating_add(B256::len_bytes());
    let hash_raw: [u8; B256::len_bytes()] = key.get(block_end..hash_end)?.try_into().ok()?;
    Some((chain, B256::from(hash_raw), u64::from_be_bytes(block_raw)))
}

/// The bindings of `holder` on `chain`, by address.
fn holder_bindings(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    chain: Chain,
    holder: Address,
) -> Result<BTreeMap<ResourceAddress, BindingRecord>, StateError> {
    let prefix = binding_prefix(chain, holder);
    let mut bindings = BTreeMap::new();
    for entry in table.range(prefix.as_slice()..)? {
        let (key, value) = entry?;
        let Some(text) = key.value().strip_prefix(prefix.as_slice()) else {
            break;
        };
        let record: BindingRecord = decode_row(value.value())?;
        bindings.insert(keyed_address(text, &record)?, record);
    }
    Ok(bindings)
}

/// The address a binding key names after its prefix, which must be its record's.
pub(super) fn keyed_address(
    text: &[u8],
    record: &BindingRecord,
) -> Result<ResourceAddress, StateError> {
    core::str::from_utf8(text)
        .ok()
        .and_then(|text| text.parse::<ResourceAddress>().ok())
        .filter(|address| *address == record.address)
        .ok_or_else(|| StateError::Misfiled {
            table: Table::Bindings,
        })
}

/// The store's `meta.schema_version`, if it has one.
pub(super) fn stored_version(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<Option<u16>, StateError> {
    meta.get(SCHEMA_VERSION_KEY)?
        .map(|stored| {
            serde_json::from_slice(stored.value()).map_err(|source| StateError::Corrupt {
                table: Table::Meta,
                source,
            })
        })
        .transpose()
}

/// The store's `meta.index_version`, if it has one.
fn stored_index_version(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<Option<u16>, StateError> {
    meta.get(INDEX_VERSION_KEY)?
        .map(|stored| {
            serde_json::from_slice(stored.value()).map_err(|source| StateError::Corrupt {
                table: Table::Meta,
                source,
            })
        })
        .transpose()
}

/// One-time atomic backfill populating all derived secondary index tables from authoritative
/// primary tables (`runs`, `pending`, `earmarks`, `bindings`) when opening a store lacking the
/// current `meta.index_version` or any secondary index table.
fn backfill_indexes(txn: &WriteTransaction) -> Result<(), StateError> {
    let mut active_runs = txn.open_table(IDX_ACTIVE_RUNS)?;
    active_runs.retain(|_, ()| false)?;
    let mut holder_runs = txn.open_table(IDX_HOLDER_RUNS)?;
    holder_runs.retain(|_, ()| false)?;
    for run in all_rows::<_, ApplyRun>(&txn.open_table(RUNS)?)? {
        let holder = run_holder(&run);
        let rk = run_key(&run.run);
        if is_open(&run.state) {
            active_runs.insert(&active_run_key(holder, run.run), ())?;
        }
        for &chain in run.artifact.blocks.keys() {
            holder_runs.insert(&holder_id_key(chain, holder, rk), ())?;
        }
    }
    drop(active_runs);
    drop(holder_runs);

    let mut unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
    unsettled_bindings.retain(|_, _| false)?;
    for entry in txn.open_table(BINDINGS)?.iter()? {
        let (key, value) = entry?;
        let binding: BindingRecord = decode_row(value.value())?;
        if let Finality::Settled { block, block_hash } = binding.finality {
            let idx_key = unsettled_binding_key(binding.chain, block_hash, key.value());
            unsettled_bindings.insert(idx_key.as_slice(), block)?;
        }
    }
    drop(unsettled_bindings);

    let mut holder_pending = txn.open_table(IDX_HOLDER_PENDING)?;
    holder_pending.retain(|_, ()| false)?;
    let mut inflight_pending = txn.open_table(IDX_INFLIGHT_PENDING)?;
    inflight_pending.retain(|_, _| false)?;
    let mut landed_pending = txn.open_table(IDX_LANDED_PENDING)?;
    landed_pending.retain(|_, _| false)?;
    let mut landed_pending_by_block = txn.open_table(IDX_LANDED_PENDING_BY_BLOCK)?;
    landed_pending_by_block.retain(|_, ()| false)?;
    for row in all_rows::<_, PendingRow>(&txn.open_table(PENDING)?)? {
        let pk = pending_key(&row.record.executable);
        let hk = holder_id_key(row.record.chain, row.record.holder, pk);
        holder_pending.insert(&hk, ())?;
        if in_flight(&row.record.state) {
            inflight_pending.insert(&hk, &run_key(&row.record.run))?;
        }
        if let Some((chain, block_hash, block)) = landed_at(&row) {
            landed_pending.insert(
                &landed_pending_key(chain, block_hash, row.record.executable),
                block,
            )?;
            landed_pending_by_block.insert(
                &landed_pending_by_block_key(chain, block, block_hash, row.record.executable),
                (),
            )?;
        }
    }
    drop(holder_pending);
    drop(inflight_pending);
    drop(landed_pending);
    drop(landed_pending_by_block);

    let mut holder_earmarks = txn.open_table(IDX_HOLDER_EARMARKS)?;
    holder_earmarks.retain(|_, ()| false)?;
    let mut active_earmarks = txn.open_table(IDX_ACTIVE_EARMARKS)?;
    active_earmarks.retain(|_, ()| false)?;
    let mut reserved_earmarks = txn.open_table(IDX_RESERVED_EARMARKS)?;
    reserved_earmarks.retain(|_, ()| false)?;
    let mut earmarks_by_block = txn.open_table(IDX_EARMARKS_BY_BLOCK)?;
    earmarks_by_block.retain(|_, ()| false)?;
    let mut earmarks_by_spend_tx = txn.open_table(IDX_EARMARKS_BY_SPEND_TX)?;
    earmarks_by_spend_tx.retain(|_, ()| false)?;
    let mut active_earmark_blocks = txn.open_table(IDX_ACTIVE_EARMARK_BLOCKS)?;
    active_earmark_blocks.retain(|_, ()| false)?;
    for row in all_rows::<_, EarmarkRow>(&txn.open_table(EARMARKS)?)? {
        let key = &row.record.key;
        let hk = holder_earmark_key(row.holder, key);
        holder_earmarks.insert(&hk, ())?;
        earmarks_by_block.insert(
            &earmark_block_key(key.chain, row.record.block_hash, key),
            (),
        )?;
        if row.record.state != EarmarkState::Exhausted {
            active_earmarks.insert(&hk, ())?;
            active_earmark_blocks.insert(
                &active_earmark_block_key(key.chain, row.record.block, row.record.block_hash, key),
                (),
            )?;
        }
        if let Some((by, _)) = row.record.reserved {
            reserved_earmarks.insert(&reserved_earmark_key(by, key), ())?;
        }
        for spend in &row.record.spent {
            if !spend.tx_hash.is_zero() {
                earmarks_by_spend_tx
                    .insert(&earmark_block_key(key.chain, spend.tx_hash, key), ())?;
            }
        }
    }
    Ok(())
}

/// Primary `earmarks` table bundled with its atomically maintained secondary indexes.
pub(super) struct EarmarkTables<'txn> {
    pub(super) primary: redb::Table<'txn, &'static [u8; EARMARK_KEY_LEN], &'static [u8]>,
    pub(super) by_holder: redb::Table<'txn, &'static [u8; HOLDER_EARMARK_KEY_LEN], ()>,
    pub(super) active: redb::Table<'txn, &'static [u8; HOLDER_EARMARK_KEY_LEN], ()>,
    pub(super) reserved: redb::Table<'txn, &'static [u8; RESERVED_EARMARK_KEY_LEN], ()>,
    pub(super) by_block: redb::Table<'txn, &'static [u8; EARMARK_BLOCK_KEY_LEN], ()>,
    pub(super) by_spend_tx: redb::Table<'txn, &'static [u8; EARMARK_BLOCK_KEY_LEN], ()>,
    pub(super) active_by_block: redb::Table<'txn, &'static [u8; ACTIVE_EARMARK_BLOCK_KEY_LEN], ()>,
}

impl<'txn> EarmarkTables<'txn> {
    /// Opens the primary earmark table and all secondary earmark index tables.
    pub(super) fn open(txn: &'txn WriteTransaction) -> Result<Self, StateError> {
        Ok(Self {
            primary: txn.open_table(EARMARKS)?,
            by_holder: txn.open_table(IDX_HOLDER_EARMARKS)?,
            active: txn.open_table(IDX_ACTIVE_EARMARKS)?,
            reserved: txn.open_table(IDX_RESERVED_EARMARKS)?,
            by_block: txn.open_table(IDX_EARMARKS_BY_BLOCK)?,
            by_spend_tx: txn.open_table(IDX_EARMARKS_BY_SPEND_TX)?,
            active_by_block: txn.open_table(IDX_ACTIVE_EARMARK_BLOCKS)?,
        })
    }

    /// The primary row referenced by a holder index entry, if present.
    fn indexed_row(
        &self,
        index_key: &[u8; HOLDER_EARMARK_KEY_LEN],
    ) -> Result<Option<EarmarkRow>, StateError> {
        let Some(key) = earmark_key_from_holder_index(index_key) else {
            return Ok(None);
        };
        get_row(&self.primary, &key)
    }

    /// Writes `row` after checking conservation and atomically updates every earmark index.
    pub(super) fn put_row<R: Borrow<EarmarkRecord> + serde::Serialize>(
        &mut self,
        row: &EarmarkRow<R>,
        previous_reserved_by: Option<RunId>,
    ) -> Result<(), StateError> {
        let record = row.record.borrow();
        put_earmark(&mut self.primary, row)?;
        let hk = holder_earmark_key(row.holder, &record.key);
        self.by_holder.insert(&hk, ())?;
        self.by_block.insert(
            &earmark_block_key(record.key.chain, record.block_hash, &record.key),
            (),
        )?;
        let abk = active_earmark_block_key(
            record.key.chain,
            record.block,
            record.block_hash,
            &record.key,
        );
        if record.state == EarmarkState::Exhausted {
            self.active.remove(&hk)?;
            self.active_by_block.remove(&abk)?;
        } else {
            self.active.insert(&hk, ())?;
            self.active_by_block.insert(&abk, ())?;
        }
        let new_reserved_by = record.reserved.map(|(by, _)| by);
        if previous_reserved_by != new_reserved_by {
            if let Some(old_run) = previous_reserved_by {
                self.reserved
                    .remove(&reserved_earmark_key(old_run, &record.key))?;
            }
            if let Some(new_run) = new_reserved_by {
                self.reserved
                    .insert(&reserved_earmark_key(new_run, &record.key), ())?;
            }
        }
        for spend in &record.spent {
            if !spend.tx_hash.is_zero() {
                self.by_spend_tx.insert(
                    &earmark_block_key(record.key.chain, spend.tx_hash, &record.key),
                    (),
                )?;
            }
        }
        Ok(())
    }

    /// Removes spend-transaction index entries for transactions stripped from `key` during reorg.
    pub(super) fn remove_spend_txs(
        &mut self,
        chain: Chain,
        key: &EarmarkKey,
        removed_txs: &BTreeSet<B256>,
    ) -> Result<(), StateError> {
        for &tx_hash in removed_txs {
            if !tx_hash.is_zero() {
                self.by_spend_tx
                    .remove(&earmark_block_key(chain, tx_hash, key))?;
            }
        }
        Ok(())
    }

    /// Removes `row` from the primary table and all secondary earmark indexes.
    pub(super) fn remove_row(&mut self, row: &EarmarkRow) -> Result<(), StateError> {
        let key = &row.record.key;
        self.primary.remove(&earmark_key(key))?;
        let hk = holder_earmark_key(row.holder, key);
        self.by_holder.remove(&hk)?;
        self.active.remove(&hk)?;
        self.by_block
            .remove(&earmark_block_key(key.chain, row.record.block_hash, key))?;
        self.active_by_block.remove(&active_earmark_block_key(
            key.chain,
            row.record.block,
            row.record.block_hash,
            key,
        ))?;
        if let Some((by, _)) = row.record.reserved {
            self.reserved.remove(&reserved_earmark_key(by, key))?;
        }
        for spend in &row.record.spent {
            if !spend.tx_hash.is_zero() {
                self.by_spend_tx
                    .remove(&earmark_block_key(key.chain, spend.tx_hash, key))?;
            }
        }
        Ok(())
    }
}

/// `(chain, block hash, number)` of the block a pending record is included or settled in.
pub(super) fn landed_at(row: &PendingRow) -> Option<(Chain, B256, u64)> {
    match row.record.state {
        PendingState::Included {
            block, block_hash, ..
        } => Some((row.record.chain, block_hash, block)),
        PendingState::Settled { block } => row
            .trail
            .block_hash
            .map(|block_hash| (row.record.chain, block_hash, block)),
        PendingState::Written { .. }
        | PendingState::Exported { .. }
        | PendingState::Broadcast { .. }
        | PendingState::Reverted { .. }
        | PendingState::Dropped { .. }
        | PendingState::Abandoned => None,
    }
}

/// Synchronizes `IDX_INFLIGHT_PENDING`, `IDX_LANDED_PENDING`, and `IDX_LANDED_PENDING_BY_BLOCK`
/// for a mutated pending row.
pub(super) fn sync_pending_indexes(
    inflight: &mut redb::Table<'_, &'static [u8; HOLDER_ID_KEY_LEN], &'static [u8; ID_KEY_LEN]>,
    landed: &mut redb::Table<'_, &'static [u8; LANDED_PENDING_KEY_LEN], u64>,
    landed_by_block: &mut redb::Table<'_, &'static [u8; LANDED_PENDING_BLOCK_KEY_LEN], ()>,
    old_landed: Option<(Chain, B256, u64)>,
    row: &PendingRow,
) -> Result<(), StateError> {
    let hk = holder_id_key(
        row.record.chain,
        row.record.holder,
        pending_key(&row.record.executable),
    );
    if in_flight(&row.record.state) {
        inflight.insert(&hk, &run_key(&row.record.run))?;
    } else {
        inflight.remove(&hk)?;
    }
    let new_landed = landed_at(row);
    if old_landed != new_landed {
        if let Some((old_chain, old_hash, old_block)) = old_landed {
            landed.remove(&landed_pending_key(
                old_chain,
                old_hash,
                row.record.executable,
            ))?;
            landed_by_block.remove(&landed_pending_by_block_key(
                old_chain,
                old_block,
                old_hash,
                row.record.executable,
            ))?;
        }
        if let Some((new_chain, new_hash, new_block)) = new_landed {
            landed.insert(
                &landed_pending_key(new_chain, new_hash, row.record.executable),
                new_block,
            )?;
            landed_by_block.insert(
                &landed_pending_by_block_key(new_chain, new_block, new_hash, row.record.executable),
                (),
            )?;
        }
    }
    Ok(())
}

/// Refuses a model record of another version inside a row of `table` (`E8105`).
pub(super) const fn check_record_version(table: Table, found: u16) -> Result<(), StateError> {
    check_version(StoreItem::Record(table), found)
}

/// A [`StateError::InvalidRecord`] for `reason`.
pub(super) const fn invalid(reason: RecordRefusal) -> StateError {
    StateError::InvalidRecord { reason }
}

/// Records that `workspace` wrote a binding.
fn register_workspace(txn: &WriteTransaction, workspace: &str) -> Result<(), StateError> {
    let entry = encode(Table::Meta, &WorkspaceEntry::CURRENT)?;
    txn.open_table(META)?
        .insert(workspace_key(workspace).as_str(), entry.as_slice())?;
    Ok(())
}

// --- Runs ---------------------------------------------------------------------------------

/// The holder of a run's account.
pub(super) const fn run_holder(run: &ApplyRun) -> Address {
    run.artifact.account.holder()
}

/// Whether a run in `state` has neither finished nor aborted: it is `Active` or
/// `AwaitingSignatures`, holds its holder's one open-run slot and keeps its `ActiveRun` holds.
#[must_use]
pub const fn is_open(state: &RunState) -> bool {
    matches!(state, RunState::Active | RunState::AwaitingSignatures)
}

/// Refuses a run that has finished or aborted.
const fn check_open(run: &ApplyRun) -> Result<(), StateError> {
    if is_open(&run.state) {
        Ok(())
    } else {
        Err(StateError::RunTransition {
            run: run.run,
            reason: RunRefusal::Ended,
        })
    }
}

/// The holder of `run`, which must be stored and open.
fn open_run_holder(txn: &WriteTransaction, run: RunId) -> Result<Address, StateError> {
    let stored = get_row::<_, ApplyRun>(&txn.open_table(RUNS)?, &run_key(&run))?
        .ok_or(StateError::RunNotFound(run))?;
    check_open(&stored)?;
    Ok(run_holder(&stored))
}

/// A run [`StateStore::begin_run`] accepts: this version, keyed by its approval digest, open,
/// at step 0.
fn check_new_run(run: &ApplyRun) -> Result<(), StateError> {
    check_record_version(Table::Runs, run.schema_version)?;
    let reason = if run.run != run.artifact.approval.digest {
        RecordRefusal::RunNotKeyedByDigest
    } else if !is_open(&run.state) || run.next_step != 0 {
        RecordRefusal::RunNotNew
    } else {
        return Ok(());
    };
    Err(invalid(reason))
}

/// Refuses moving `run` to `next_step` and `state`.
fn check_run_advance(run: &ApplyRun, next_step: u16, state: &RunState) -> Result<(), StateError> {
    let steps = run.artifact.executables.len();
    let reason = if !is_open(&run.state) {
        RunRefusal::Ended
    } else if next_step < run.next_step {
        RunRefusal::Backwards
    } else if usize::from(next_step) > steps {
        RunRefusal::PastLastStep
    } else if *state == RunState::Finished && usize::from(next_step) != steps {
        RunRefusal::FinishBeforeLast
    } else {
        return Ok(());
    };
    Err(StateError::RunTransition {
        run: run.run,
        reason,
    })
}

/// Refuses moving `run` past a step whose executable is not included, and finishing it before
/// every executable has settled.
fn check_steps_landed(
    pending: &impl ReadableTable<&'static [u8; ID_KEY_LEN], &'static [u8]>,
    run: &ApplyRun,
    next_step: u16,
    state: &RunState,
) -> Result<(), StateError> {
    let finishing = *state == RunState::Finished;
    for sealed in &run.artifact.executables {
        let passed = (run.next_step..next_step).contains(&sealed.step);
        if !passed && !finishing {
            continue;
        }
        let landed = get_row::<_, PendingRow>(pending, &pending_key(&sealed.id))?
            .map(|row| row.record.state);
        let reason = match landed {
            Some(PendingState::Settled { .. }) => continue,
            Some(PendingState::Included { success: true, .. }) if !finishing => continue,
            _ if finishing => RunRefusal::NotAllSettled,
            _ => RunRefusal::StepNotIncluded,
        };
        return Err(StateError::RunTransition {
            run: run.run,
            reason,
        });
    }
    Ok(())
}

/// Refuses a pending record that is not the next executable of its open run, at its step, on
/// its chain and for its holder.
fn check_pending_in_run(rec: &PendingRecord, run: &ApplyRun) -> Result<(), StateError> {
    check_open(run)?;
    let sealed = run
        .artifact
        .executables
        .iter()
        .find(|sealed| sealed.id == rec.executable);
    let reason = match sealed {
        None => RecordRefusal::NotInRun,
        Some(sealed) if sealed.step != run.next_step => {
            return Err(StateError::RunTransition {
                run: run.run,
                reason: RunRefusal::NotNextStep,
            });
        }
        Some(_) if rec.intent != run.intent => RecordRefusal::IntentDiffers,
        Some(sealed) if sealed.step != rec.step || sealed.chain != rec.chain => {
            RecordRefusal::StepOrChainDiffers
        }
        Some(_) if rec.holder != run_holder(run) => RecordRefusal::HolderDiffers,
        Some(_) => return Ok(()),
    };
    Err(invalid(reason))
}

// --- Bindings -----------------------------------------------------------------------------

/// What one included executable settles.
struct Receipt<'a> {
    /// Its pending record.
    record: &'a PendingRecord,
    /// The included transaction.
    tx_hash: B256,
    /// What it settles.
    outcome: &'a SettleOutcome,
}

impl Receipt<'_> {
    /// Whether `spend` is this executable's, in its run and transaction, towards a bucket (a
    /// re-split or a release is a state operation, never a receipt's).
    fn owns(&self, spend: &EarmarkSpend) -> bool {
        spend.run == self.record.run
            && spend.executable == self.record.executable
            && spend.tx_hash == self.tx_hash
            && matches!(spend.destination, SpendDestination::Bucket(_))
    }
}

/// Writes the binding and the basis of a settled receipt, and drops a destroyed binding, which
/// it returns.
fn settle_bindings(
    txn: &WriteTransaction,
    receipt: &Receipt<'_>,
) -> Result<Option<BindingRecord>, StateError> {
    let Receipt {
        record, outcome, ..
    } = *receipt;
    let mut bindings = txn.open_table(BINDINGS)?;
    let mut unsettled_bindings = txn.open_table(IDX_UNSETTLED_BINDINGS)?;
    if let Some(binding) = &outcome.binding {
        let key = binding_key(record.chain, record.holder, &binding.address);
        let stored = get_row::<_, BindingRecord>(&bindings, key.as_slice())?;
        check_settled_binding(binding, stored.as_ref(), receipt)?;
        put(&mut bindings, Table::Bindings, key.as_slice(), binding)?;
        sync_unsettled_binding(
            &mut unsettled_bindings,
            record.chain,
            key.as_slice(),
            stored.as_ref().map(|item| item.finality),
            Some(binding.finality),
        )?;
        register_workspace(txn, &binding.workspace)?;
    }
    let destroyed = match &record.kind {
        PendingKind::Destroy { resource } => {
            let destroy_key = binding_key(record.chain, record.holder, resource);
            let removed = bindings
                .remove(destroy_key.as_slice())?
                .map(|removed| decode_row::<BindingRecord>(removed.value()))
                .transpose()?;
            if let Some(ref removed_binding) = removed {
                sync_unsettled_binding(
                    &mut unsettled_bindings,
                    record.chain,
                    destroy_key.as_slice(),
                    Some(removed_binding.finality),
                    None,
                )?;
            }
            removed
        }
        _ => None,
    };
    if let Some((address, basis)) = &outcome.basis {
        if !may_touch(&record.kind, address) {
            return Err(invalid(RecordRefusal::BasisNotNamed));
        }
        let key = binding_key(record.chain, record.holder, address);
        let mut binding =
            get_row::<_, BindingRecord>(&bindings, key.as_slice())?.ok_or_else(|| {
                StateError::BindingNotFound {
                    chain: record.chain,
                    holder: record.holder,
                    address: address.to_string(),
                }
            })?;
        binding.basis = Some(*basis);
        binding.last_intent = Some(record.intent);
        binding.updated_at_block = outcome.block;
        put(&mut bindings, Table::Bindings, key.as_slice(), &binding)?;
    }
    Ok(destroyed)
}

/// Refuses a settled binding of another holder, chain or version, or of a position its
/// executable does not name; a new binding must be created by this executable's transaction
/// and settled in the receipt's block, and an update must keep where the binding came from.
fn check_settled_binding(
    binding: &BindingRecord,
    stored: Option<&BindingRecord>,
    receipt: &Receipt<'_>,
) -> Result<(), StateError> {
    check_record_version(Table::Bindings, binding.schema_version)?;
    let record = receipt.record;
    let settled_here = Finality::Settled {
        block: receipt.outcome.block,
        block_hash: receipt.outcome.block_hash,
    };
    let created_here = BindingOrigin::Created {
        tx_hash: receipt.tx_hash,
    };
    let reason = if binding.chain != record.chain || binding.holder != record.holder {
        RecordRefusal::OtherAccount
    } else if !may_touch(&record.kind, &binding.address) {
        RecordRefusal::BindingNotNamed
    } else {
        match stored {
            None if binding.finality != settled_here => RecordRefusal::NewBindingElsewhere,
            None if binding.origin != created_here || !creates(&record.kind, &binding.address) => {
                RecordRefusal::NewBindingNotCreated
            }
            Some(stored)
                if stored.identity != binding.identity
                    || stored.origin != binding.origin
                    || stored.finality != binding.finality =>
            {
                RecordRefusal::BindingChanged
            }
            None | Some(_) => return Ok(()),
        }
    };
    Err(invalid(reason))
}

/// Marks a binding managed or unmanaged.
fn set_management(
    bindings: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    chain: Chain,
    holder: Address,
    addr: &ResourceAddress,
    management: Management,
) -> Result<(), StateError> {
    let key = binding_key(chain, holder, addr);
    let mut binding = get_row::<_, BindingRecord>(bindings, key.as_slice())?.ok_or_else(|| {
        StateError::BindingNotFound {
            chain,
            holder,
            address: addr.to_string(),
        }
    })?;
    if binding.management == management {
        return Ok(());
    }
    binding.management = management;
    put(bindings, Table::Bindings, key.as_slice(), &binding)
}

/// Drops the binding of `addr`, unless an executable in flight may still settle it.
fn drop_binding(
    txn: &WriteTransaction,
    chain: Chain,
    holder: Address,
    addr: &ResourceAddress,
    mut visit: impl FnMut(&PendingKind, ExecutableId),
) -> Result<(), StateError> {
    {
        let pending = txn.open_table(PENDING)?;
        let inflight_idx = txn.open_table(IDX_INFLIGHT_PENDING)?;
        let (first, last) = holder_id_bounds(chain, holder);
        for entry in inflight_idx.range(&first..=&last)? {
            let (idx_key, _) = entry?;
            let Some(pk) = id_from_holder_id_key(idx_key.value()) else {
                continue;
            };
            let Some(row) = get_row::<_, PendingRow>(&pending, &pk)? else {
                continue;
            };
            if !in_flight(&row.record.state) {
                continue;
            }
            if may_touch(&row.record.kind, addr) {
                return Err(StateError::BindingInFlight {
                    chain,
                    holder,
                    address: addr.to_string(),
                    executable: row.record.executable,
                });
            }
            visit(&row.record.kind, row.record.executable);
        }
    }
    remove_binding(txn, chain, holder, addr)
}

/// Forget only changes bindings and their secondary index. During the first
/// scan remember the earliest later conflict, breaking ties by chain and
/// pending index order. Defer reporting it until that exact removal so
/// corrupt rows and earlier operations still fail in their original order.
fn forget_batch(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    first: &ResourceAddress,
    rest: &[StateOp],
) -> Result<(), StateError> {
    let mut blocked_at = rest.len();
    let mut blocker = None;
    for chain in scope.chains() {
        drop_binding(txn, chain, scope.holder, first, |kind, executable| {
            if let Some(index) = rest.iter().take(blocked_at).position(
                |op| matches!(op, StateOp::Forget {resource} if may_touch(kind, resource)),
            ) {
                blocked_at = index;
                blocker = Some((chain, executable));
            }
        })?;
    }
    for (index, op) in rest.iter().enumerate() {
        let StateOp::Forget { resource } = op else {
            continue;
        };
        for chain in scope.chains() {
            if index == blocked_at
                && let Some((blocked_chain, executable)) = blocker
                && chain == blocked_chain
            {
                return Err(StateError::BindingInFlight {
                    chain,
                    holder: scope.holder,
                    address: resource.to_string(),
                    executable,
                });
            }
            remove_binding(txn, chain, scope.holder, resource)?;
        }
    }
    Ok(())
}

fn remove_binding(
    txn: &WriteTransaction,
    chain: Chain,
    holder: Address,
    addr: &ResourceAddress,
) -> Result<(), StateError> {
    let key = binding_key(chain, holder, addr);
    if let Some(removed) = txn.open_table(BINDINGS)?.remove(key.as_slice())? {
        let binding: BindingRecord = decode_row(removed.value())?;
        sync_unsettled_binding(
            &mut txn.open_table(IDX_UNSETTLED_BINDINGS)?,
            chain,
            key.as_slice(),
            Some(binding.finality),
            None,
        )?;
    }
    Ok(())
}

/// Whether a pending record in `state` may still settle: it is written, exported, broadcast or
/// included.
pub(super) const fn in_flight(state: &PendingState) -> bool {
    matches!(
        state,
        PendingState::Written { .. }
            | PendingState::Exported { .. }
            | PendingState::Broadcast { .. }
            | PendingState::Included { .. }
    )
}

/// Whether an executable of `kind` may create the binding of `address`: a create of it, or a
/// Safe batch, which names none of its positions.
fn creates(kind: &PendingKind, address: &ResourceAddress) -> bool {
    match kind {
        PendingKind::Create { resource } => resource == address,
        PendingKind::SafeBatch { .. } => true,
        PendingKind::Update { .. }
        | PendingKind::Destroy { .. }
        | PendingKind::DeferredRequest { .. }
        | PendingKind::Harvest { .. }
        | PendingKind::Swap { .. }
        | PendingKind::Approval
        | PendingKind::Revoke
        | PendingKind::Transfer { .. }
        | PendingKind::ApproveHash { .. } => false,
    }
}

/// Whether an executable of `kind` may settle a binding or basis of `address`. A Safe batch
/// names none of its positions, so it may touch any (fail closed).
pub(super) fn may_touch(kind: &PendingKind, address: &ResourceAddress) -> bool {
    match kind {
        PendingKind::Create { resource }
        | PendingKind::Update { resource }
        | PendingKind::Destroy { resource }
        | PendingKind::DeferredRequest { resource } => resource == address,
        PendingKind::Harvest { resources } => resources.contains(address),
        PendingKind::SafeBatch { .. } => true,
        PendingKind::Swap { .. }
        | PendingKind::Approval
        | PendingKind::Revoke
        | PendingKind::Transfer { .. }
        | PendingKind::ApproveHash { .. } => false,
    }
}

// --- Earmarks -----------------------------------------------------------------------------

/// Writes the earmarks a receipt creates and the spends it makes.
fn settle_earmarks(
    earmarks: &mut EarmarkTables<'_>,
    receipt: &Receipt<'_>,
) -> Result<(), StateError> {
    let holder = receipt.record.holder;
    for created in &receipt.outcome.earmarks {
        check_created_earmark(created, receipt)?;
        if get_row::<_, EarmarkRow>(&earmarks.primary, &earmark_key(&created.key))?.is_some() {
            return Err(StateError::EarmarkExists(created.key));
        }
        earmarks.put_row(&EarmarkRow::new(holder, None, created), None)?;
    }
    let mut spends = receipt.outcome.spends.iter().peekable();
    while let Some((key, first)) = spends.next() {
        if !receipt.owns(first) {
            return Err(invalid(RecordRefusal::SpendNotOwned));
        }
        let mut row = holder_earmark(&earmarks.primary, holder, key)?;
        let prev_reserved = row.record.reserved.map(|(by, _)| by);
        let mut spend = first;
        let mut staged = false;
        loop {
            if let Err(error) = debit(&mut row.record, spend) {
                // A failed debit leaves the valid prefix intact. Its write can
                // fail first, even though the transaction will roll back.
                if staged {
                    earmarks.put_row(&row, prev_reserved)?;
                }
                return Err(error);
            }
            row.record = normalized(row.record)?;
            // Flush before a foreign spend or a different lookup. A misfiled
            // row writes to its embedded key, so it must also be reloaded.
            let Some((_, next)) = spends.next_if(|(other, next)| {
                other == key && row.record.key == *key && receipt.owns(next)
            }) else {
                break;
            };
            check_earmark(&row.record)?;
            staged = true;
            spend = next;
        }
        earmarks.put_row(&row, prev_reserved)?;
    }
    Ok(())
}

/// Refuses an earmark that is not a fresh record of this receipt.
fn check_created_earmark(created: &EarmarkRecord, receipt: &Receipt<'_>) -> Result<(), StateError> {
    check_record_version(Table::Earmarks, created.schema_version)?;
    let outcome = receipt.outcome;
    let reason =
        if created.key.chain != receipt.record.chain || created.key.tx_hash != receipt.tx_hash {
            RecordRefusal::EarmarkNotOfReceipt
        } else if (created.block, created.block_hash, created.timestamp)
            != (outcome.block, outcome.block_hash, outcome.timestamp)
        {
            RecordRefusal::EarmarkNotInBlock
        } else if created.reserved.is_some() {
            RecordRefusal::NewEarmarkReserved
        } else if !created.spent.iter().all(|spend| receipt.owns(spend)) {
            RecordRefusal::NewEarmarkSpentElsewhere
        } else {
            return Ok(());
        };
    Err(invalid(reason))
}

/// The earmark under `key` if `holder` owns it.
pub(super) fn holder_earmark(
    table: &impl ReadableTable<&'static [u8; EARMARK_KEY_LEN], &'static [u8]>,
    holder: Address,
    key: &EarmarkKey,
) -> Result<EarmarkRow, StateError> {
    get_row::<_, EarmarkRow>(table, &earmark_key(key))?
        .filter(|row| row.holder == holder)
        .ok_or(StateError::EarmarkNotFound(*key))
}

/// Releases every reservation `run` holds.
pub(super) fn release_held(earmarks: &mut EarmarkTables<'_>, run: RunId) -> Result<(), StateError> {
    let (first, last) = reserved_earmark_bounds(run);
    let mut keys = Vec::new();
    for entry in earmarks.reserved.range(&first..=&last)? {
        let (idx_key, _) = entry?;
        if let Some(ek) = earmark_key_from_reserved_index(idx_key.value()) {
            keys.push(ek);
        }
    }
    for ek in keys {
        let Some(mut row) = get_row::<_, EarmarkRow>(&earmarks.primary, &ek)? else {
            continue;
        };
        if matches!(row.record.reserved, Some((by, _)) if by == run) {
            row.record.reserved = None;
            row.record = normalized(row.record)?;
            earmarks.put_row(&row, Some(run))?;
        }
    }
    Ok(())
}

/// What an earmark has left for a new reservation or spend: `received − reserved − Σ spent`.
///
/// # Errors
///
/// [`StateError::Conservation`] when the claims exceed what it received.
pub fn remaining(record: &EarmarkRecord) -> Result<u128, StateError> {
    record
        .spent
        .iter()
        .map(|spend| spend.amount)
        .chain(record.reserved.map(|(_, amount)| amount))
        .try_fold(record.received, u128::checked_sub)
        .ok_or(StateError::Conservation {
            key: record.key,
            reason: ConservationBreach::ClaimsExceedReceived,
        })
}

/// Checks `received = remaining + reserved + Σ spent` with the kernel, and that the state says
/// what remains: an earmark is `Exhausted` exactly when nothing remains and nothing is reserved,
/// and a reservation holds a positive amount.
pub(super) fn check_earmark(record: &EarmarkRecord) -> Result<(), StateError> {
    let left = remaining(record)?;
    let moved: Vec<u128> = record
        .reserved
        .map(|(_, amount)| amount)
        .into_iter()
        .chain(record.spent.iter().map(|spend| spend.amount))
        .collect();
    let broken = |reason| StateError::Conservation {
        key: record.key,
        reason,
    };
    hpm_kernel::verify_round_conservation(record.received, &moved, left)
        .map_err(|_| broken(ConservationBreach::KernelMismatch))?;
    let drained = left == 0 && record.reserved.is_none();
    if matches!(record.reserved, Some((_, 0))) {
        Err(broken(ConservationBreach::EmptyReservation))
    } else if drained != (record.state == EarmarkState::Exhausted) {
        Err(broken(ConservationBreach::StateMismatch))
    } else {
        Ok(())
    }
}

/// `record` with an empty reservation dropped and its state matching what remains: exhausted
/// when nothing remains or is reserved, spendable again when an exhausted earmark regains an
/// amount. Only a spendable earmark is ever spent or reserved (an unsettled one is refused), so
/// an exhausted earmark that regains an amount was spendable.
pub(super) fn normalized(mut record: EarmarkRecord) -> Result<EarmarkRecord, StateError> {
    if matches!(record.reserved, Some((_, 0))) {
        record.reserved = None;
    }
    let drained = remaining(&record)? == 0 && record.reserved.is_none();
    record.state = match record.state {
        _ if drained => EarmarkState::Exhausted,
        EarmarkState::Exhausted => EarmarkState::Spendable,
        live => live,
    };
    Ok(record)
}

/// `record` reserved by `run` for `amount`.
fn reserve(
    mut record: EarmarkRecord,
    run: RunId,
    amount: u128,
) -> Result<EarmarkRecord, StateError> {
    match record.reserved {
        Some((by, held)) if by == run && held == amount => return Ok(record),
        Some((by, _)) => {
            return Err(StateError::EarmarkReserved {
                key: record.key,
                by,
            });
        }
        None => {}
    }
    if record.state == EarmarkState::Unsettled {
        return Err(StateError::EarmarkUnsettled(record.key));
    }
    let available = remaining(&record)?;
    if amount > available {
        return Err(StateError::EarmarkOvercommitted {
            key: record.key,
            wanted: amount,
            available,
        });
    }
    record.reserved = Some((run, amount));
    normalized(record)
}

/// Debit the run's reservation first, then the remainder (§8.4). Validate before
/// mutating so a refused debit leaves any earlier spends available to write.
fn debit(record: &mut EarmarkRecord, spend: &EarmarkSpend) -> Result<(), StateError> {
    if record.state == EarmarkState::Unsettled {
        return Err(StateError::EarmarkUnsettled(record.key));
    }
    let wanted = spend.amount;
    let own = match record.reserved {
        Some((by, held)) if by == spend.run => held,
        _ => 0,
    };
    let from_reservation = own.min(wanted);
    let available = own.saturating_add(remaining(record)?);
    if wanted > available {
        return Err(StateError::EarmarkOvercommitted {
            key: record.key,
            wanted,
            available,
        });
    }
    if let Some((_, held)) = record.reserved.as_mut()
        && from_reservation > 0
    {
        *held = held.saturating_sub(from_reservation);
    }
    record.spent.push(spend.clone());
    Ok(())
}

/// `record` after a state-only `spend` of what remains, leaving every reservation as it is: a
/// re-split or a release moves only the unreserved part, so a run's own reservation survives
/// the state operations it applies.
fn drawn(mut record: EarmarkRecord, spend: EarmarkSpend) -> Result<EarmarkRecord, StateError> {
    let available = remaining(&record)?;
    if spend.amount > available {
        return Err(StateError::EarmarkOvercommitted {
            key: record.key,
            wanted: spend.amount,
            available,
        });
    }
    record.spent.push(spend);
    normalized(record)
}

// --- State-only operations ----------------------------------------------------------------

/// The executable a state-only spend names: it has none.
const STATE_ONLY_EXECUTABLE: ExecutableId = ExecutableId(B256::ZERO);

/// The transaction a state-only spend names: it has none.
const STATE_ONLY_TX: B256 = B256::ZERO;

/// The run a state-only operation belongs to.
struct OpScope<'a> {
    run: &'a ApplyRun,
    holder: Address,
}

impl<'a> OpScope<'a> {
    const fn of(run: &'a ApplyRun) -> Self {
        Self {
            run,
            holder: run_holder(run),
        }
    }

    /// The chains the run pinned, in key order.
    fn chains(&self) -> impl Iterator<Item = Chain> + '_ {
        self.run.artifact.blocks.keys().copied()
    }

    /// A state-only spend of `amount` towards `destination`, stamped with the run's pinned
    /// block time on `chain`. It has no executable and no transaction, so both are zero.
    fn spend(
        &self,
        chain: Chain,
        amount: u128,
        destination: SpendDestination,
    ) -> Result<EarmarkSpend, StateError> {
        let block = self
            .run
            .artifact
            .blocks
            .get(&chain)
            .ok_or_else(|| invalid(RecordRefusal::NoPinnedBlock))?;
        Ok(EarmarkSpend {
            run: self.run.run,
            executable: STATE_ONLY_EXECUTABLE,
            amount,
            tx_hash: STATE_ONLY_TX,
            timestamp: block.timestamp,
            destination,
        })
    }
}

/// Applies one state-only operation.
fn apply_op(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    op: &StateOp,
    policies: &BTreeMap<String, CompiledPolicy>,
) -> Result<(), StateError> {
    match op {
        StateOp::Unmanage { resource, .. } => unmanage(txn, scope, resource),
        StateOp::Forget { resource } => scope
            .chains()
            .try_for_each(|chain| drop_binding(txn, chain, scope.holder, resource, |_, _| {})),
        StateOp::ResplitEarmarks { policy, from, to } => {
            let target = resplit_target(policies, policy, *from, *to)?;
            let mut earmarks = EarmarkTables::open(txn)?;
            let selected = unspent_earmarks(&earmarks, scope, |record| {
                record.policy == target.name && record.policy_id == *from
            })?;
            resplit_rows(
                &mut earmarks,
                scope,
                target,
                ResplitParents::Selected(selected.into_iter()),
            )
        }
        StateOp::ReleaseEarmarks { policy, reason } => {
            let released = released_sources(policy, reason, policies)?;
            release(txn, scope, policy, released)
        }
    }
}

/// Marks the run's binding of `resource` unmanaged, on whichever of its chains holds it.
fn unmanage(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    resource: &ResourceAddress,
) -> Result<(), StateError> {
    let mut bindings = txn.open_table(BINDINGS)?;
    let mut bound = None;
    for chain in scope.chains() {
        let key = binding_key(chain, scope.holder, resource);
        if bindings.get(key.as_slice())?.is_some() {
            bound = Some(chain);
            break;
        }
    }
    // Unbound everywhere: refuse it on the first pinned chain.
    let chain = bound
        .or_else(|| scope.chains().next())
        .ok_or(invalid(RecordRefusal::NoPinnedChain))?;
    set_management(
        &mut bindings,
        chain,
        scope.holder,
        resource,
        Management::Unmanaged,
    )
}

/// The run holder's earmark rows on the run's chains that `keep` selects and that have
/// something left, with what they have left.
fn unspent_earmarks(
    earmarks: &EarmarkTables<'_>,
    scope: &OpScope<'_>,
    keep: impl Fn(&EarmarkRecord) -> bool,
) -> Result<Vec<(EarmarkRow, u128)>, StateError> {
    let mut found = Vec::new();
    for chain in scope.chains() {
        let (first, last) = holder_earmark_bounds(chain, scope.holder);
        for entry in earmarks.active.range(&first..=&last)? {
            let (idx_key, _) = entry?;
            let Some(row) = earmarks.indexed_row(idx_key.value())? else {
                continue;
            };
            if row.holder != scope.holder || !keep(&row.record) {
                continue;
            }
            let left = remaining(&row.record)?;
            if left > 0 {
                found.push((row, left));
            }
        }
    }
    Ok(found)
}

/// Which earmarks of a policy a release frees.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Released<'a> {
    /// Every earmark: the policy is removed.
    All,
    /// Earmarks of the named source that was removed or detached from the policy.
    Source(&'a ResourceAddress),
}

impl Released<'_> {
    /// Whether an earmark of the policy is released.
    fn covers(self, record: &EarmarkRecord) -> bool {
        match self {
            Self::All => true,
            Self::Source(source) => &record.source == source,
        }
    }
}

/// The earmarks of `policy` a release for `reason` frees, checked against the desired policies:
/// a removed policy must be gone from them, and the policy of a removed or detached source must
/// still be in them without listing that source.
fn released_sources<'a>(
    policy: &str,
    reason: &'a ReleaseReason,
    policies: &BTreeMap<String, CompiledPolicy>,
) -> Result<Released<'a>, StateError> {
    match (reason, policies.get(policy)) {
        (ReleaseReason::PolicyRemoved, None) => Ok(Released::All),
        (ReleaseReason::PolicyRemoved, Some(_)) => {
            Err(policy_refused(policy, PolicyRefusal::StillDesired))
        }
        (ReleaseReason::SourceRemoved { source }, Some(desired)) => {
            if desired.sources.contains(source) {
                return Err(policy_refused(policy, PolicyRefusal::SourceStillAttached));
            }
            Ok(Released::Source(source))
        }
        (ReleaseReason::SourceRemoved { .. }, None) => {
            Err(policy_refused(policy, PolicyRefusal::NotDesired))
        }
    }
}

/// Plan consecutive releases in one active-index scan. A validated policy removal and
/// a source removal cannot overlap: the latter requires the policy to still be desired.
/// The first release drains the unreserved remainder, so duplicates have no work left.
///
/// On a policy refusal, batch only the preceding valid releases. Any earlier
/// storage or conservation error takes precedence. Returning `false` still means
/// nothing was written and the caller should replay in operation order.
fn try_release_batch(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    group: &[StateOp],
    policies: &BTreeMap<String, CompiledPolicy>,
) -> Result<bool, StateError> {
    let mut targets = BTreeMap::new();
    let mut result = Ok(true);
    for op in group {
        let StateOp::ReleaseEarmarks { policy, reason } = op else {
            return Ok(false);
        };
        let released = match released_sources(policy, reason, policies) {
            Ok(released) => released,
            Err(_) if targets.len() < 4 => return Ok(false),
            Err(error) => {
                result = Err(error);
                break;
            }
        };
        let index = targets.len();
        targets.entry((policy.as_str(), released)).or_insert(index);
    }

    let mut earmarks = EarmarkTables::open(txn)?;
    let Some(ordered) = batch_earmark_keys(&earmarks, scope, targets.len(), Vec::push, |record| {
        let policy = record.policy.as_str();
        let released = if policies.contains_key(policy) {
            Released::Source(&record.source)
        } else {
            Released::All
        };
        targets.get(&(policy, released)).copied()
    })?
    else {
        return Ok(false);
    };
    drop(targets);
    for key in ordered.into_iter().flatten() {
        let row = holder_earmark(&earmarks.primary, scope.holder, &key)?;
        let left = remaining(&row.record)?;
        release_row(&mut earmarks, scope, row, left)?;
    }
    result
}

/// Collect primary keys for disjoint targets, in scan order within each target.
/// No other writer can change them in this transaction. On inconsistent rows,
/// defer to individual scans so each operation checks only its own matches.
fn batch_earmark_keys<K>(
    earmarks: &EarmarkTables<'_>,
    scope: &OpScope<'_>,
    count: usize,
    mut push: impl FnMut(&mut Vec<K>, EarmarkKey),
    mut target: impl FnMut(&EarmarkRecord) -> Option<usize>,
) -> Result<Option<Vec<Vec<K>>>, StateError> {
    let mut ordered = Vec::with_capacity(count);
    ordered.resize_with(count, Vec::new);
    for chain in scope.chains() {
        let (first, last) = holder_earmark_bounds(chain, scope.holder);
        for entry in earmarks.active.range(&first..=&last)? {
            let (idx_key, _) = entry?;
            let Some(row) = earmarks.indexed_row(idx_key.value())? else {
                continue;
            };
            let record = &row.record;
            if holder_earmark_key(row.holder, &record.key) != *idx_key.value() {
                return Ok(None);
            }
            if let Some(index) = target(record) {
                let Some(keys) = ordered.get_mut(index) else {
                    return Ok(None);
                };
                let Ok(left) = remaining(record) else {
                    return Ok(None);
                };
                if left > 0 {
                    // A single harvest can give each target just one key. Avoid
                    // reserving several slots per target on the first push.
                    if keys.is_empty() {
                        keys.reserve_exact(1);
                    }
                    push(keys, record.key);
                }
            }
        }
    }
    Ok(Some(ordered))
}

/// Releases the unspent earmarks of `policy` that `released` covers to free inventory
/// (`W6114`).
fn release(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    policy: &str,
    released: Released<'_>,
) -> Result<(), StateError> {
    let mut earmarks = EarmarkTables::open(txn)?;
    let selected = unspent_earmarks(&earmarks, scope, |record| {
        record.policy == policy && released.covers(record)
    })?;
    for (row, left) in selected {
        release_row(&mut earmarks, scope, row, left)?;
    }
    Ok(())
}

/// Record the release of an earmark's unreserved remainder.
fn release_row(
    earmarks: &mut EarmarkTables<'_>,
    scope: &OpScope<'_>,
    mut row: EarmarkRow,
    left: u128,
) -> Result<(), StateError> {
    let prev_reserved = row.record.reserved.map(|(by, _)| by);
    let spend = scope.spend(row.record.key.chain, left, SpendDestination::Released)?;
    row.record = drawn(row.record, spend)?;
    earmarks.put_row(&row, prev_reserved)
}

/// Check the requested transition against the desired policy (DD-39).
fn resplit_target<'a>(
    policies: &'a BTreeMap<String, CompiledPolicy>,
    policy: &str,
    from: PolicyId,
    to: PolicyId,
) -> Result<&'a CompiledPolicy, StateError> {
    let target = policies
        .get(policy)
        .ok_or_else(|| policy_refused(policy, PolicyRefusal::NotDesired))?;
    let refused = |reason| policy_refused(&target.name, reason);
    if target.id != to {
        return Err(refused(PolicyRefusal::OtherVersion));
    }
    if from == to {
        return Err(refused(PolicyRefusal::SameVersion));
    }
    Ok(target)
}

/// Only edits with matching policy names are independent. An alias could
/// select children written under a different target version.
fn independent_resplit<'a, 'b>(
    op: &'a StateOp,
    policies: &'b BTreeMap<String, CompiledPolicy>,
) -> Option<(&'b CompiledPolicy, &'a PolicyId)> {
    let StateOp::ResplitEarmarks { policy, from, to } = op else {
        return None;
    };
    let target = resplit_target(policies, policy, *from, *to).ok()?;
    (target.name == *policy).then_some((target, from))
}

/// If the first scan rules out parents for every desired policy, skip
/// validated independent edits up to the first alias or refusal. An alias
/// can select a current version and create new parents for later edits.
fn resplit_batches(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    group: &[StateOp],
    policies: &BTreeMap<String, CompiledPolicy>,
    width: usize,
) -> Result<(), StateError> {
    if group.len() >= 1_024
        && group.len() <= 4_096
        && try_sparse_resplits(txn, scope, group, policies)?
    {
        return Ok(());
    }
    let mut no_parents = false;
    for (index, mut chunk) in group.chunks(width).enumerate() {
        if no_parents {
            while let Some((op, rest)) = chunk.split_first()
                && independent_resplit(op, policies).is_some()
            {
                chunk = rest;
            }
            if chunk.is_empty() {
                continue;
            }
        }
        no_parents = index == 0 && group.len() > width;
        // Only the first scan can rule out work in later windows.
        let candidates = if no_parents { group } else { chunk };
        if !try_resplit_batch(txn, scope, chunk, policies, candidates, &mut no_parents)? {
            no_parents = false;
            // An alias or refusal must run in order, but need not force
            // every other edit to scan and retain its parents individually.
            // Run aliases alone and plan each side against its current rows.
            // An unsplit chunk already failed the row checks. Do not retry it.
            let independent = |op: &StateOp| independent_resplit(op, policies).is_some();
            for run in chunk.chunk_by(|a, b| independent(a) && independent(b)) {
                if run.len() >= 4
                    && run.len() < chunk.len()
                    && try_resplit_batch(txn, scope, run, policies, run, &mut false)?
                {
                    continue;
                }
                for op in run {
                    apply_op(txn, scope, op, policies)?;
                }
            }
        }
        // A hit or an oversized source index invalidates the proof for the
        // whole group. Probe each half of the remaining windows against
        // the rows left by earlier edits. Keep window boundaries intact.
        if index == 0
            && !no_parents
            && let Some(rest) = group.get(width..)
            && rest.len() > width
        {
            let half = rest.len().div_ceil(width).div_ceil(2).saturating_mul(width);
            for part in rest.chunks(half) {
                resplit_batches(txn, scope, part, policies, width)?;
            }
            break;
        }
    }
    Ok(())
}

/// Rule out a source only after checking every window. For many stale rows,
/// sort references once if they fit in the unused parent selection budget.
fn resplit_exclusions(candidates: &[StateOp], spare: usize) -> impl FnMut(PolicyId) -> bool + '_ {
    let mut probes_left = 32_u8;
    let mut index = None;
    let sources = move || {
        candidates.iter().filter_map(|op| match op {
            StateOp::ResplitEarmarks { from, .. } => Some(from),
            _ => None,
        })
    };
    move |id| {
        if probes_left != 0 {
            probes_left = probes_left.saturating_sub(1);
            return !sources().any(|from| *from == id);
        }
        if candidates.len().saturating_mul(size_of::<&PolicyId>()) > spare {
            return false;
        }
        let versions = index.get_or_insert_with(|| {
            let mut ids = Vec::with_capacity(candidates.len());
            ids.extend(sources());
            ids.sort_unstable();
            ids
        });
        if versions.binary_search(&&id).is_ok() {
            // Release the index before the first parent can consume spare bytes.
            index = None;
            return false;
        }
        true
    }
}

/// Several windows can each have just one live edit. Index the operations
/// by source and policy, but allocate parent lists only for actual matches.
/// A duplicate belongs to the first edit in input order, and an alias or
/// refusal requires the ordinary ordered path before any writes.
fn try_sparse_resplits(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    group: &[StateOp],
    policies: &BTreeMap<String, CompiledPolicy>,
) -> Result<bool, StateError> {
    // A compact slot lookup leaves room for up to eight full windows.
    // Charge its storage and the list headers to the selection budget.
    let count = group.len().min(2_048);
    let Ok(len) = u16::try_from(group.len()) else {
        return Ok(false);
    };
    if !group
        .iter()
        .all(|op| independent_resplit(op, policies).is_some())
    {
        return Ok(false);
    }
    let key = |i: u16| match group.get(usize::from(i)) {
        Some(StateOp::ResplitEarmarks { policy, from, .. }) => Some((from, policy.as_str())),
        _ => None,
    };
    let mut offsets: Vec<_> = (0..len).collect();
    offsets.sort_unstable_by_key(|&i| (key(i), i));
    let (mut slots, mut spare) = resplit_slots(count, &offsets);
    let mut next = 0_u16;
    let mut transactions = Vec::new();
    let mut overflow = false;
    let mut earmarks = EarmarkTables::open(txn)?;
    let push = |runs: &mut Vec<ParentRun>, key| {
        if !overflow {
            overflow = !ParentRun::push(runs, key, &mut transactions, &mut spare);
        }
    };
    let Some(mut ordered) = batch_earmark_keys(&earmarks, scope, count, push, |record| {
        let wanted = Some((&record.policy_id, record.policy.as_str()));
        let pos = offsets.partition_point(|&i| key(i) < wanted);
        let &i = offsets.get(pos)?;
        if key(i) != wanted {
            return None;
        }
        // An out-of-range slot makes the scan retry in windows.
        let slot = slots.get_mut(usize::from(i))?;
        if *slot == UNMATCHED {
            *slot = next;
            next = next.saturating_add(1);
        }
        Some(usize::from(*slot))
    })?
    else {
        return Ok(false);
    };
    if overflow {
        return Ok(false);
    }
    for (op, slot) in group.iter().zip(slots) {
        if slot == UNMATCHED {
            continue;
        }
        let (target, from) = independent_resplit(op, policies).ok_or(StateError::Misfiled {
            table: Table::Earmarks,
        })?;
        let keys = ordered
            .get_mut(usize::from(slot))
            .ok_or(StateError::Misfiled {
                table: Table::Earmarks,
            })?;
        resplit_selected(&mut earmarks, scope, target, *from, keys, &transactions)?;
    }
    Ok(true)
}

const RANGE_BYTES: usize = 128 * 1024;

// At most 2,048 slots can match. The unused value keeps each lookup
// entry at two bytes, leaving more of the budget for fragmented receipts.
const UNMATCHED: u16 = u16::MAX;

fn resplit_slots(count: usize, offsets: &Vec<u16>) -> (Vec<u16>, usize) {
    let slots = vec![UNMATCHED; offsets.len()];
    let spare = RANGE_BYTES
        .saturating_sub(size_of::<Vec<ParentRun>>().saturating_mul(count))
        .saturating_sub(size_of::<ParentRun>().saturating_mul(count))
        .saturating_sub(size_of::<u16>().saturating_mul(slots.capacity()))
        .saturating_sub(size_of::<u16>().saturating_mul(offsets.capacity()));
    (slots, spare)
}

/// Each policy has one desired version. With matching names and distinct source
/// and target versions, no child can match a later edit. A duplicate edit has
/// no unreserved remainder left. Replay individually on aliases or invalid ops.
fn try_resplit_batch(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    group: &[StateOp],
    policies: &BTreeMap<String, CompiledPolicy>,
    candidates: &[StateOp],
    no_parents: &mut bool,
) -> Result<bool, StateError> {
    let mut targets = BTreeMap::new();
    let mut splits = Vec::new();
    for op in group {
        let Some((target, from)) = independent_resplit(op, policies) else {
            return Ok(false);
        };
        targets
            .entry((target.name.as_str(), from))
            .or_insert_with(|| {
                let index = splits.len();
                splits.push((target, from));
                index
            });
    }

    let mut earmarks = EarmarkTables::open(txn)?;
    // The scan reserves one slot for each nonempty target. Charge all
    // possible first slots before growing any of the lists.
    let mut spare =
        RANGE_BYTES.saturating_sub(size_of::<ParentRun>().saturating_mul(targets.len()));
    let mut excludes = resplit_exclusions(candidates, spare);
    let mut transactions = Vec::new();
    let mut overflow = false;
    let mut first = None;
    let mut multiple = false;
    let push = |runs: &mut Vec<ParentRun>, key| {
        if !overflow {
            overflow = !ParentRun::push(runs, key, &mut transactions, &mut spare);
        }
    };
    let mut unrequested = None;
    let Some(ordered) = batch_earmark_keys(&earmarks, scope, targets.len(), push, |record| {
        if *no_parents {
            if policies.get(&record.policy)?.id == record.policy_id
                || unrequested == Some(record.policy_id)
            {
                return None;
            }
            if !matches!(remaining(record), Ok(0)) {
                if excludes(record.policy_id) {
                    unrequested = Some(record.policy_id);
                    return None;
                }
                *no_parents = false;
            }
        }
        let &index = targets.get(&(record.policy.as_str(), &record.policy_id))?;
        multiple |= *first.get_or_insert(index) != index;
        Some(index)
    })?
    else {
        return Ok(false);
    };
    drop(targets);
    // Halve the group before any writes if several targets need more
    // room. If only one matched, scan that edit in order with a cursor.
    // No child can match its own edit and the full scan already validated
    // every parent before the first write.
    if overflow {
        drop((ordered, transactions));
        if let Some(&(target, from)) = first.filter(|_| !multiple).and_then(|i| splits.get(i)) {
            for chain in scope.chains() {
                let parents = ResplitParents::Streaming {
                    chain,
                    from: *from,
                    after: None,
                    displaced: BTreeMap::new(),
                };
                resplit_rows(&mut earmarks, scope, target, parents)?;
            }
        } else {
            drop((splits, earmarks));
            resplit_batches(txn, scope, group, policies, group.len().div_ceil(2))?;
        }
        return Ok(true);
    }
    for ((target, from), mut keys) in splits.into_iter().zip(ordered) {
        resplit_selected(
            &mut earmarks,
            scope,
            target,
            *from,
            &mut keys,
            &transactions,
        )?;
    }
    Ok(true)
}

fn resplit_selected(
    earmarks: &mut EarmarkTables<'_>,
    scope: &OpScope<'_>,
    target: &CompiledPolicy,
    from: PolicyId,
    keys: &mut [ParentRun],
    transactions: &[(Chain, B256)],
) -> Result<(), StateError> {
    // Group by final log. Any earlier logs in a run have just one
    // selected key apiece. Only the final log can have more parents
    // that a child might displace, ordered by leg and then part.
    for log in keys.chunk_by_mut(|a, b| a.tx() == b.tx() && a.log_index == b.log_index) {
        let &transaction = log
            .first()
            .and_then(|run| transactions.get(usize::from(run.tx())))
            .ok_or(StateError::Misfiled {
                table: Table::Earmarks,
            })?;
        let parents = ResplitParents::Indexed {
            transaction,
            from,
            keys: log,
            displaced: BTreeMap::new(),
        };
        resplit_rows(earmarks, scope, target, parents)?;
    }
    Ok(())
}

/// Reserve space before a push without letting the next doubling exceed
/// the shared capacity budget. Only used for nonzero-sized elements.
fn reserve_parent_slot<T>(values: &mut Vec<T>, spare: &mut usize) -> bool {
    if values.len() == values.capacity() {
        let Some(remaining) = spare.checked_div(size_of::<T>()) else {
            return false;
        };
        let add = values.len().max(3).min(remaining);
        if add == 0 {
            return false;
        }
        values.reserve_exact(add);
        *spare = spare.saturating_sub(add.saturating_mul(size_of::<T>()));
    }
    true
}

/// An evenly spaced sequence of selected parts or receipt logs. Active keys
/// are grouped by chain and transaction, so all targets can share one
/// copy of the transaction hash without a second lookup map.
struct ParentRun {
    // Keep each run at 12 bytes. The low bits store stride minus one.
    tx_and_stride: u16,
    log_index: u32,
    leg: u16,
    first: u16,
    last: u16,
}

impl ParentRun {
    // A 128 KiB plan holds at most 3,971 transaction hashes. Tags for
    // indices 4,032 and up are free, so use those four high bytes for
    // the first four transactions with a full byte of stride per run.
    const WIDE: u16 = 0xfc00;

    const fn tx(&self) -> u16 {
        if self.tx_and_stride >= Self::WIDE {
            (self.tx_and_stride & !Self::WIDE) >> 8
        } else {
            self.tx_and_stride >> 4
        }
    }

    const fn stride(&self) -> u16 {
        let mask = if self.tx_and_stride >= Self::WIDE {
            0xff
        } else {
            0xf
        };
        (self.tx_and_stride & mask).saturating_add(1)
    }

    const fn key(&self, (chain, tx_hash): (Chain, B256), part: u16) -> EarmarkKey {
        EarmarkKey {
            chain,
            tx_hash,
            log_index: self.log_index,
            leg: self.leg,
            part,
        }
    }

    // Log runs store (distance to the first log, gap minus one) in
    // (first, last), so first > last distinguishes them from part runs.
    // Only combine leg 0, part 0. This is the first possible key of a log,
    // and extending it into the next log proves it was the only selection.
    fn extend_log(&mut self, key: EarmarkKey) -> bool {
        if self.leg != 0 || key.leg != 0 || key.part != 0 {
            return false;
        }
        let Some(gap) = key
            .log_index
            .checked_sub(self.log_index)
            .and_then(|gap| u16::try_from(gap).ok())
        else {
            return false;
        };
        if gap == 0
            || (self.first <= self.last && self.last != 0)
            || (self.first > self.last && gap != self.last.saturating_add(1))
        {
            return false;
        }
        let Some(distance) = self.first.checked_add(gap) else {
            return false;
        };
        self.log_index = key.log_index;
        self.first = distance;
        self.last = gap.saturating_sub(1);
        true
    }

    fn pop_log(&mut self, tx: (Chain, B256)) -> EarmarkKey {
        let mut key = self.key(tx, 0);
        key.log_index = self.log_index.saturating_sub(u32::from(self.first));
        self.first = self.first.saturating_sub(self.last.saturating_add(1));
        if self.first == 0 {
            self.last = 0;
        }
        key
    }

    fn push(
        runs: &mut Vec<Self>,
        key: EarmarkKey,
        transactions: &mut Vec<(Chain, B256)>,
        spare: &mut usize,
    ) -> bool {
        let transaction = (key.chain, key.tx_hash);
        if transactions.last() != Some(&transaction) {
            if !reserve_parent_slot(transactions, spare) {
                return false;
            }
            transactions.push(transaction);
        }
        let Ok(tx) = u16::try_from(transactions.len().saturating_sub(1)) else {
            return false;
        };
        let prefix = if tx < 4 {
            Self::WIDE | (tx << 8)
        } else if tx < Self::WIDE >> 4 {
            tx << 4
        } else {
            return false;
        };
        if let Some(run) = runs.last_mut()
            && run.tx() == tx
            && run.extend_log(key)
        {
            return true;
        }
        if let Some(run) = runs.last_mut()
            && run.tx() == tx
            && run.log_index == key.log_index
            && run.first <= run.last
            && run.leg == key.leg
            && let Some(stride @ 1..=256) = key.part.checked_sub(run.last)
            && (stride <= 16 || prefix >= Self::WIDE)
            && (run.first == run.last || run.stride() == stride)
        {
            run.tx_and_stride = prefix | stride.saturating_sub(1);
            run.last = key.part;
        } else {
            if !reserve_parent_slot(runs, spare) {
                return false;
            }
            runs.push(Self {
                tx_and_stride: prefix,
                log_index: key.log_index,
                leg: key.leg,
                first: key.part,
                last: key.part,
            });
        }
        true
    }

    /// Round down to a selected part. A child in a gap must not
    /// trigger a read or displace a nonexistent parent.
    fn compare(&self, tx: (Chain, B256), key: EarmarkKey) -> core::cmp::Ordering {
        if self.first > self.last {
            // The current log's sole parent has already been consumed.
            return core::cmp::Ordering::Greater;
        }
        let part = key.part.clamp(self.first, self.last);
        let gap = part
            .saturating_sub(self.first)
            .checked_rem(self.stride())
            .unwrap_or_default();
        self.key(tx, part.saturating_sub(gap)).cmp(&key)
    }
}

#[test]
fn parent_runs_do_not_alias_wide_strides_and_transaction_indices() {
    let mut transactions = Vec::new();
    let mut runs = Vec::with_capacity(2);
    let mut spare = 128 * 1024 - 2 * size_of::<ParentRun>();
    for tx in 0_u16..=3_970 {
        let hash = B256::left_padding_from(&tx.to_be_bytes());
        for gap in [1_u16, 16, 17, 255, 256, 257] {
            runs.clear();
            for part in [0, gap] {
                let key = EarmarkKey {
                    chain: Chain::Base,
                    tx_hash: hash,
                    log_index: u32::MAX,
                    leg: u16::MAX,
                    part,
                };
                assert!(
                    ParentRun::push(&mut runs, key, &mut transactions, &mut spare),
                    "selection fits"
                );
            }
            let fits = gap <= 16 || (tx < 4 && gap <= 256);
            assert_eq!(runs.len(), if fits { 1 } else { 2 });
            for run in &runs {
                assert_eq!(run.tx(), tx);
                assert_eq!(run.stride(), if fits { gap } else { 1 });
            }
        }
    }
}

#[test]
fn parent_runs_keep_gaps_and_transactions_distinct() {
    let mut transactions = Vec::with_capacity(2_049);
    transactions.resize(2_048, (Chain::Base, B256::ZERO));
    let mut runs = Vec::new();
    let mut spare = 128 * 1024 - transactions.capacity() * size_of::<(Chain, B256)>();
    let key = |part| EarmarkKey {
        chain: Chain::Base,
        tx_hash: B256::repeat_byte(3),
        log_index: u32::MAX,
        leg: u16::MAX,
        part,
    };
    for part in [0, 16, 32, 49, 51, 53, 65_534, 65_535] {
        assert!(
            ParentRun::push(&mut runs, key(part), &mut transactions, &mut spare),
            "small selection fits"
        );
    }
    assert_eq!(runs.len(), 3, "a stride of 17 starts a new run");
    assert!(
        runs.iter().all(|run| run.tx() == 2_048),
        "the stride must preserve the high bit of the transaction index"
    );
    let tx = (Chain::Base, B256::repeat_byte(3));
    for part in 0..=u16::MAX {
        let found = runs
            .binary_search_by(|run| run.compare(tx, key(part)))
            .is_ok();
        assert_eq!(
            found,
            matches!(part, 0 | 16 | 32 | 49 | 51 | 53 | 65_534 | 65_535)
        );
    }
}

#[test]
fn parent_runs_bound_the_log_span_and_preserve_changes_of_gap() {
    let mut transactions = Vec::new();
    let mut runs = Vec::with_capacity(1);
    let mut spare = 4096 - size_of::<ParentRun>();
    let key = |log_index| EarmarkKey {
        chain: Chain::Base,
        tx_hash: B256::ZERO,
        log_index,
        leg: 0,
        part: 0,
    };
    let logs = [0, 256, 512, 513, 65_535, 65_536, 131_071, 196_606, u32::MAX];
    for log in logs {
        assert!(
            ParentRun::push(&mut runs, key(log), &mut transactions, &mut spare),
            "small selection fits"
        );
    }
    assert_eq!(runs.len(), 5, "split on changes of gap and on overflow");
    let tx = (Chain::Base, B256::ZERO);
    let mut actual = Vec::new();
    for mut run in runs {
        while run.first > run.last {
            actual.push(run.pop_log(tx));
        }
        assert_eq!((run.first, run.last), (0, 0));
        actual.push(run.key(tx, 0));
    }
    assert_eq!(actual, logs.map(key));
}

#[test]
fn parent_run_sparse_budget_fits_four_receipts_for_1024_targets() {
    let offsets: Vec<_> = (0_u16..4_096).collect();
    let (slots, mut spare) = resplit_slots(2_048, &offsets);
    assert_eq!(slots.len(), offsets.len());
    assert!(slots.iter().all(|&slot| slot == UNMATCHED));

    // Half the available targets have work. Each receipt needs a
    // separate run per target, even for the same log index.
    let mut transactions = Vec::new();
    let mut lists: Vec<_> = (0..1_024).map(|_| Vec::with_capacity(1)).collect();
    for receipt in 1_u8..=4 {
        for (log_index, runs) in (0_u32..).zip(&mut lists) {
            let key = EarmarkKey {
                chain: Chain::Base,
                tx_hash: B256::repeat_byte(receipt),
                log_index,
                leg: 0,
                part: 0,
            };
            assert!(ParentRun::push(runs, key, &mut transactions, &mut spare));
        }
    }
    assert!(lists.iter().all(|runs| runs.len() == 4));
}

#[test]
fn parent_run_capacity_charges_hashes_and_intervals_before_growth() {
    const BUDGET: usize = 4096;
    for logs_per_transaction in [1, 8, 512] {
        let mut transactions = Vec::new();
        let mut runs = Vec::with_capacity(1);
        let mut spare = BUDGET - size_of::<ParentRun>();
        let mut limited = false;
        for log_index in 0_u32..512 {
            let key = EarmarkKey {
                chain: Chain::Base,
                tx_hash: B256::left_padding_from(&(log_index / logs_per_transaction).to_be_bytes()),
                log_index,
                leg: 1, // force separate runs even at regular log intervals
                part: 0,
            };
            limited = !ParentRun::push(&mut runs, key, &mut transactions, &mut spare);
            let used = transactions.capacity() * size_of::<(Chain, B256)>()
                + runs.capacity() * size_of::<ParentRun>();
            assert_eq!(used + spare, BUDGET, "reserve only charged slots");
            if limited {
                break;
            }
        }
        assert!(limited, "sparse intervals must stop growing at the budget");
    }
}

/// The parents as they were at the start of this edit. Individual scans already
/// hold the rows. A batch keeps the keys and reads each parent once on demand.
enum ResplitParents<'a> {
    Selected(std::vec::IntoIter<(EarmarkRow, u128)>),
    Streaming {
        chain: Chain,
        from: PolicyId,
        after: Option<EarmarkKey>,
        displaced: BTreeMap<EarmarkKey, EarmarkRow>,
    },
    Indexed {
        transaction: (Chain, B256),
        from: PolicyId,
        keys: &'a mut [ParentRun],
        displaced: BTreeMap<EarmarkKey, EarmarkRow>,
    },
}

impl ResplitParents<'_> {
    fn next_parent(
        &mut self,
        earmarks: &EarmarkTables<'_>,
        holder: Address,
        policy: &str,
    ) -> Result<Option<(EarmarkRow, u128)>, StateError> {
        match self {
            Self::Selected(rows) => Ok(rows.next()),
            Self::Streaming {
                chain,
                from,
                after,
                displaced,
            } => {
                use core::ops::Bound::{Excluded, Included};
                let (first, last) = holder_earmark_bounds(*chain, holder);
                let previous = after.map(|key| holder_earmark_key(holder, &key));
                let start = previous.as_ref().map_or(Included(&first), Excluded);
                for entry in earmarks.active.range((start, Included(&last)))? {
                    let (index, _) = entry?;
                    let Some(row) = earmarks.indexed_row(index.value())? else {
                        continue;
                    };
                    let key = row.record.key;
                    let row = displaced.remove(&key).unwrap_or(row);
                    if row.record.policy == policy && row.record.policy_id == *from {
                        let left = remaining(&row.record)?;
                        if left > 0 {
                            *after = Some(key);
                            return Ok(Some((row, left)));
                        }
                    }
                }
                Ok(None)
            }
            Self::Indexed {
                transaction,
                from,
                keys,
                displaced,
            } => {
                while let Some(run) = keys.first_mut() {
                    let key = if run.first > run.last {
                        run.pop_log(*transaction)
                    } else {
                        let key = run.key(*transaction, run.first);
                        if key.part == run.last {
                            let _ = keys.split_off_first_mut();
                        } else {
                            run.first = run.first.saturating_add(run.stride());
                        }
                        key
                    };
                    let row = match displaced.remove(&key) {
                        Some(saved) => saved,
                        None => holder_earmark(&earmarks.primary, holder, &key)?,
                    };
                    // A previous edit may have replaced the row at this key.
                    if row.record.policy == policy && row.record.policy_id == *from {
                        let left = remaining(&row.record)?;
                        if left > 0 {
                            return Ok(Some((row, left)));
                        }
                    }
                }
                Ok(None)
            }
        }
    }

    /// A malformed tail outside the active index can make a child overwrite
    /// a pending parent. Move that parent's read ahead of the first overwrite.
    /// A child that displaces a pending parent lies below the damaged tail,
    /// so the same leg keeps overwriting the same key. At most one pending
    /// parent per target leg in this log can be displaced. Normal children
    /// append, so no extra reads or saved rows are needed.
    fn before_child(
        &mut self,
        earmarks: &EarmarkTables<'_>,
        holder: Address,
        key: EarmarkKey,
    ) -> Result<(), StateError> {
        // Children remain active. A damaged tail can replace a row ahead
        // of the cursor: keep its original value until that key is visited.
        if let Self::Streaming {
            after: Some(after),
            displaced,
            ..
        } = self
            && key > *after
            && let idx = holder_earmark_key(holder, &key)
            && earmarks.active.get(&idx)?.is_some()
            && let std::collections::btree_map::Entry::Vacant(slot) = displaced.entry(key)
            && let Some(row) = earmarks.indexed_row(&idx)?
        {
            slot.insert(row);
        }
        if let Self::Indexed {
            transaction,
            keys,
            displaced,
            ..
        } = self
            && keys
                .binary_search_by(|run| run.compare(*transaction, key))
                .is_ok()
            && let std::collections::btree_map::Entry::Vacant(slot) = displaced.entry(key)
        {
            slot.insert(holder_earmark(&earmarks.primary, holder, &key)?);
        }
        Ok(())
    }
}

/// Each child row names its parent, so [`StateStore::verify_invariants`] checks
/// that the children received what the parent re-split.
fn resplit_rows(
    earmarks: &mut EarmarkTables<'_>,
    scope: &OpScope<'_>,
    target: &CompiledPolicy,
    mut parents: ResplitParents<'_>,
) -> Result<(), StateError> {
    let to = target.id;
    let shares: Vec<u128> = target
        .legs
        .iter()
        .map(|leg| u128::from(leg.share.raw()))
        .collect();
    let mut parts = vec![0_u128; shares.len()];
    while let Some((mut row, left)) = parents.next_parent(earmarks, scope.holder, &target.name)? {
        parts.fill(0);
        hpm_kernel::split_exact_u128(left, &shares, &mut parts)
            .map_err(|_| policy_refused(&target.name, PolicyRefusal::SharesCannotSplit))?;
        let prev_reserved = row.record.reserved.map(|(by, _)| by);
        // The children copy the parent's receipt fields, never its spends or reservation.
        let spends = core::mem::take(&mut row.record.spent);
        let reserved = row.record.reserved.take();
        for (leg, &amount) in target.legs.iter().zip(&parts) {
            if amount > 0 {
                let child = resplit_child(&earmarks.primary, &row.record, leg.index, amount, to)?;
                parents.before_child(earmarks, scope.holder, child.key)?;
                let child_row = EarmarkRow::new(scope.holder, Some(row.record.key), &child);
                earmarks.put_row(&child_row, None)?;
            }
        }
        row.record.spent = spends;
        row.record.reserved = reserved;
        let spend = scope.spend(row.record.key.chain, left, SpendDestination::Resplit { to })?;
        row.record = drawn(row.record, spend)?;
        earmarks.put_row(&row, prev_reserved)?;
    }
    Ok(())
}

/// A [`StateError::PolicyOp`] of `policy`.
fn policy_refused(policy: &str, reason: PolicyRefusal) -> StateError {
    StateError::PolicyOp {
        policy: policy.to_owned(),
        reason,
    }
}

/// The earmark a re-split gives leg `leg`: the same receipt log, policy and source, the next
/// free part of that leg, `amount` received, version `to`, nothing reserved or spent, and no
/// destination lock: the new leg decides where it goes, so a locked residual becomes an
/// ordinary residual of its new leg.
fn resplit_child(
    table: &impl ReadableTable<&'static [u8; EARMARK_KEY_LEN], &'static [u8]>,
    parent: &EarmarkRecord,
    leg: u16,
    amount: u128,
    to: PolicyId,
) -> Result<EarmarkRecord, StateError> {
    let first = EarmarkKey {
        leg,
        part: 0,
        ..parent.key
    };
    let last = EarmarkKey {
        part: u16::MAX,
        ..first
    };
    let next_part = match table
        .range(&earmark_key(&first)..=&earmark_key(&last))?
        .next_back()
    {
        None => Some(0),
        Some(entry) => {
            let (_, value) = entry?;
            decode_row::<EarmarkRow>(value.value())?
                .record
                .key
                .part
                .checked_add(1)
        }
    }
    .ok_or_else(|| invalid(RecordRefusal::LegFull))?;
    let state = match parent.state {
        EarmarkState::Unsettled => EarmarkState::Unsettled,
        EarmarkState::Spendable | EarmarkState::Exhausted => EarmarkState::Spendable,
    };
    Ok(EarmarkRecord {
        key: EarmarkKey {
            part: next_part,
            ..first
        },
        policy_id: to,
        received: amount,
        leg,
        locked_to: None,
        reserved: None,
        spent: Vec::new(),
        state,
        ..parent.clone()
    })
}

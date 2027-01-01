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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{Chain, EarmarkKey, ExecutableId, IntentId, PolicyId, ResourceAddress, RunId};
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
    earmark_key_from_reserved_index, encode, encode_into, holder_earmark_bounds,
    holder_earmark_key, holder_id_bounds, holder_id_key, id_from_holder_id_key, landed_pending_key,
    pending_key, reserved_earmark_bounds, reserved_earmark_key, run_key, workspace_key,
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

/// Encoded row size limit, also the threshold for trimming spare intent slots.
const MAX_CACHED_RUN_BYTES: usize = 1_048_576;

/// Four extra cursor digits plus the growth of the serialized state name.
const RUN_UPDATE_SLACK: usize = 4 + "awaiting_signatures".len() - "active".len();

/// Only redb writers use this slot. Keep one strictly decoded plan
/// and its complete row bytes. Never log either the plan or its encoded form.
#[derive(Default)]
struct RunCache(parking_lot::Mutex<Option<DecodedRun>>);

struct DecodedRun {
    bytes: Vec<u8>,
    run: CachedRun,
    contender: Option<RunId>,
}

/// The two open states carry no payload. Store either one inline when
/// retaining a refused write, without an allocation for a shared state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenState {
    Active,
    AwaitingSignatures,
}

impl OpenState {
    const fn of(state: &RunState) -> Option<Self> {
        match state {
            RunState::Active => Some(Self::Active),
            RunState::AwaitingSignatures => Some(Self::AwaitingSignatures),
            RunState::Finished | RunState::Aborted { .. } => None,
        }
    }
}

/// A rejected pending write need not pin a decoded plan. Retain only what
/// the open run requires of this executable. A missing id stays missing for
/// every retry against the exact same row, regardless of the other fields.
#[derive(Clone, Copy)]
struct PendingCheck {
    executable: ExecutableId,
    holder: Address,
    next_step: u16,
    state: OpenState,
    expected: Option<PendingFields>,
}

#[derive(Clone, Copy)]
struct PendingFields {
    intent: IntentId,
    step: u16,
    chain: Chain,
}

impl PendingCheck {
    fn of(executable: ExecutableId, run: &ApplyRun) -> Result<Self, StateError> {
        let state = OpenState::of(&run.state).ok_or(StateError::RunTransition {
            run: run.run,
            reason: RunRefusal::Ended,
        })?;
        let sealed = run
            .artifact
            .executables
            .iter()
            .find(|sealed| sealed.id == executable);
        if sealed.is_some_and(|sealed| sealed.step != run.next_step) {
            return Err(StateError::RunTransition {
                run: run.run,
                reason: RunRefusal::NotNextStep,
            });
        }
        Ok(Self {
            executable,
            holder: run_holder(run),
            next_step: run.next_step,
            state,
            expected: sealed.map(|sealed| PendingFields {
                intent: run.intent,
                step: sealed.step,
                chain: sealed.chain,
            }),
        })
    }

    fn validate(&self, rec: &PendingRecord) -> Result<(), RecordRefusal> {
        match self.expected {
            None => Err(RecordRefusal::NotInRun),
            Some(fields) if rec.intent != fields.intent => Err(RecordRefusal::IntentDiffers),
            Some(fields) if rec.step != fields.step || rec.chain != fields.chain => {
                Err(RecordRefusal::StepOrChainDiffers)
            }
            Some(_) if rec.holder != self.holder => Err(RecordRefusal::HolderDiffers),
            Some(_) => Ok(()),
        }
    }
}

/// Which part of an open run this writer needs.
#[derive(Clone, Copy)]
enum RunAccess<'a> {
    Pending(&'a PendingRecord),
    Holder,
    Advance(u16, &'a RunState),
    Full,
}

enum CachedRun {
    Open(Arc<ApplyRun>),
    Ended {
        id: RunId,
        next_step: u16,
        state: Arc<RunState>,
    },
    /// Only the cursor, holder and this executable's requirements are known.
    /// The original refusal keeps a partial entry from being used as a full plan.
    Refused {
        id: RunId,
        check: PendingCheck,
        reason: RecordRefusal,
    },
}

impl CachedRun {
    fn share(&self) -> Self {
        match self {
            Self::Open(run) => Self::Open(Arc::clone(run)),
            Self::Ended {
                id,
                next_step,
                state,
            } => Self::Ended {
                id: *id,
                next_step: *next_step,
                state: Arc::clone(state),
            },
            Self::Refused { id, check, reason } => Self::Refused {
                id: *id,
                check: *check,
                reason: *reason,
            },
        }
    }

    fn of(run: ApplyRun, pending: Option<&PendingRecord>) -> Self {
        if !is_open(&run.state) {
            return Self::Ended {
                id: run.run,
                next_step: run.next_step,
                state: Arc::new(run.state),
            };
        }
        if let Some(rec) = pending
            && let Ok(check) = PendingCheck::of(rec.executable, &run)
            && let Err(reason) = check.validate(rec)
        {
            return Self::Refused {
                id: run.run,
                check,
                reason,
            };
        }
        Self::Open(Arc::new(run))
    }

    /// An unchanged cursor may be the first read of a run. Release unusually
    /// large spare capacity before copying its row or sharing its plan.
    /// A real advance consumes the plan, so trimming it then would waste work.
    fn trim_on_retry(&mut self, access: RunAccess<'_>) {
        if let RunAccess::Advance(step, state) = access
            && self.at(step, state)
        {
            self.trim_intents();
        }
    }

    fn trim_intents(&mut self) {
        if let Self::Open(run) = self
            && let Some(run) = Arc::get_mut(run)
        {
            let intents = &mut run.artifact.intent_set.intents;
            if size_of_val(intents.spare_capacity_mut()) > MAX_CACHED_RUN_BYTES {
                intents.shrink_to_fit();
            }
        }
    }

    fn id(&self) -> RunId {
        match self {
            Self::Open(run) => run.run,
            Self::Ended { id, .. } | Self::Refused { id, .. } => *id,
        }
    }

    fn matches(&self, access: RunAccess<'_>) -> bool {
        let Self::Refused { check, .. } = self else {
            return true;
        };
        match access {
            RunAccess::Pending(rec) => rec.executable == check.executable,
            RunAccess::Holder => true,
            RunAccess::Advance(step, state) => self.at(step, state),
            RunAccess::Full => false,
        }
    }

    fn holder(self) -> Result<Address, StateError> {
        match self {
            Self::Refused { check, .. } => Ok(check.holder),
            entry => Ok(run_holder(&*entry.open()?)),
        }
    }

    /// Always recheck a retry or correction against the current requirements.
    fn validate_pending(self, rec: &PendingRecord) -> Result<(), StateError> {
        let check = match self {
            Self::Refused { check, .. } if check.executable == rec.executable => check,
            entry => PendingCheck::of(rec.executable, &*entry.open()?)?,
        };
        check.validate(rec).map_err(invalid)
    }

    fn open(self) -> Result<Arc<ApplyRun>, StateError> {
        match self {
            Self::Open(run) => Ok(run),
            Self::Ended { id, .. } => Err(StateError::RunTransition {
                run: id,
                reason: RunRefusal::Ended,
            }),
            Self::Refused { reason, .. } => Err(invalid(reason)),
        }
    }

    fn at(&self, step: u16, state: &RunState) -> bool {
        match self {
            Self::Open(run) => run.next_step == step && run.state == *state,
            Self::Ended {
                next_step,
                state: s,
                ..
            } => *next_step == step && **s == *state,
            Self::Refused { check, .. } => {
                check.next_step == step && Some(check.state) == OpenState::of(state)
            }
        }
    }
}

impl std::fmt::Debug for RunCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunCache").finish_non_exhaustive()
    }
}

impl RunCache {
    /// The key or approval digest alone cannot authenticate a persisted row. Always
    /// fetch it inside the current transaction, comparing every byte before reuse.
    /// Small rows are cheap to parse. Limit retention to one mid-sized plan.
    fn load(
        &self,
        runs: &impl ReadableTable<&'static [u8; ID_KEY_LEN], &'static [u8]>,
        id: RunId,
        access: RunAccess<'_>,
    ) -> Result<CachedRun, StateError> {
        let row = runs
            .get(&run_key(&id))?
            .ok_or(StateError::RunNotFound(id))?;
        let bytes = row.value();
        let mut slot = self.0.lock();
        if let Some(cached) = slot.as_mut() {
            if cached.bytes == bytes {
                cached.contender = None;
                // A different executable, changed cursor or state op needs the full plan.
                // Promote once so alternating inputs cannot thrash the cache.
                if !cached.run.matches(access) {
                    cached.run = CachedRun::of(decode_row(bytes)?, None);
                }
                cached.run.trim_on_retry(access);
                return Ok(cached.run.share());
            }
            // A terminal retry may repeat, but drop its plan on the first
            // different row. Only an open run gets a second chance.
            if matches!(cached.run, CachedRun::Ended { .. }) {
                *slot = None;
            } else if cached.run.id() != id && cached.contender.replace(id) != Some(id) {
                return decode_row(bytes).map(|run| CachedRun::of(run, None));
            }
        }
        if !(16_384..=MAX_CACHED_RUN_BYTES).contains(&bytes.len()) {
            *slot = None;
            return decode_row(bytes).map(|run| CachedRun::of(run, None));
        }
        let pending = match access {
            RunAccess::Pending(rec) => Some(rec),
            RunAccess::Holder | RunAccess::Advance(..) | RunAccess::Full => None,
        };
        let mut run = CachedRun::of(decode_row(bytes)?, pending);
        run.trim_on_retry(access);
        // Recycle the buffer when callers switch plans in short bursts.
        let mut encoded = slot.take().map_or_else(Vec::new, |cached| cached.bytes);
        encoded.clear();
        // A cursor update can grow from 1 to 5 digits, and from "active" to
        // "awaiting_signatures". Leave room for these common changes so a
        // two-byte growth on a contested rewind need not double the buffer.
        // This is only a hint: e.g. an abort reason can still grow the row.
        let capacity = bytes
            .len()
            .saturating_add(RUN_UPDATE_SLACK)
            .min(MAX_CACHED_RUN_BYTES);
        encoded.reserve_exact(capacity);
        encoded.extend_from_slice(bytes);
        if encoded.capacity() > bytes.len().saturating_mul(2) {
            encoded.shrink_to(capacity);
        }
        *slot = Some(DecodedRun {
            bytes: encoded,
            run: run.share(),
            contender: None,
        });
        Ok(run)
    }

    /// A refused advance also leaves the plan available for retries.
    /// Release this writer's reference before trimming the matching entry.
    fn trim_after_refusal(&self, rejected: Arc<ApplyRun>) {
        if let Some(entry) = self.0.lock().as_mut()
            && matches!(&entry.run, CachedRun::Open(run) if Arc::ptr_eq(run, &rejected))
        {
            drop(rejected);
            entry.run.trim_intents();
        }
    }

    /// Beginning a new plan ends the useful lifetime of a terminal retry.
    fn discard_ended(&self) {
        self.0
            .lock()
            .take_if(|cached| matches!(cached.run, CachedRun::Ended { .. }));
    }
}

/// The durable store of one data directory (`<data-dir>/state.redb`).
#[derive(Debug)]
pub struct StateStore {
    db: Database,
    run_cache: RunCache,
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
            run_cache: RunCache::default(),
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
            self.run_cache.discard_ended();
            Ok(())
        })
    }

    /// Share only the open plan that matches this transaction's entire row.
    pub(super) fn read_for_recovery(
        &self,
        id: RunId,
        bytes: &[u8],
    ) -> Result<Arc<ApplyRun>, StateError> {
        if let Some(entry) = self.run_cache.0.lock().as_ref()
            && let CachedRun::Open(run) = &entry.run
            && run.run == id
            && entry.bytes == bytes
        {
            return Ok(Arc::clone(run));
        }
        decode_row(bytes).map(Arc::new)
    }

    /// Release the matching cache reference before mutation and reuse its
    /// allocation for encoding. A failed transaction can leave the cache
    /// empty, never ahead of storage.
    pub(super) fn edit_run<'a>(
        &self,
        run: &'a mut Arc<ApplyRun>,
        buffer: &mut Vec<u8>,
    ) -> &'a mut ApplyRun {
        let cached =
            self.run_cache.0.lock().take_if(
                |slot| matches!(&slot.run, CachedRun::Open(entry) if Arc::ptr_eq(entry, run)),
            );
        if let Some(slot) = cached {
            *buffer = slot.bytes;
        }
        Arc::make_mut(run)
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
            let stored = self
                .run_cache
                .load(&runs, run, RunAccess::Advance(next_step, &state))?;
            if stored.at(next_step, &state) {
                return Ok(());
            }
            let mut stored = stored.open()?;
            if let Err(error) = check_run_advance(&stored, next_step, &state).and_then(|()| {
                check_steps_landed(&txn.open_table(PENDING)?, &stored, next_step, &state)
            }) {
                self.run_cache.trim_after_refusal(stored);
                return Err(error);
            }
            let ended = !is_open(&state);
            let holder = run_holder(&stored);
            let mut bytes = Vec::new();
            let stored = self.edit_run(&mut stored, &mut bytes);
            stored.next_step = next_step;
            stored.state = state;
            encode_into(Table::Runs, stored, &mut bytes)?;
            runs.insert(&run_key(&run), bytes.as_slice())?;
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
            self.run_cache
                .load(&txn.open_table(RUNS)?, rec.run, RunAccess::Pending(rec))?
                .validate_pending(rec)?;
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
            let holder = self
                .run_cache
                .load(&txn.open_table(RUNS)?, run, RunAccess::Holder)?
                .holder()?;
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
            let stored = self
                .run_cache
                .load(&txn.open_table(RUNS)?, run, RunAccess::Full)?
                .open()?;
            let scope = OpScope::of(&stored);
            // A re-split can create new matches. Never plan releases across another op.
            let is_release = |op: &StateOp| matches!(op, StateOp::ReleaseEarmarks { .. });
            let is_forget = |op: &StateOp| matches!(op, StateOp::Forget { .. });
            for group in ops
                .chunk_by(|a, b| (is_release(a) && is_release(b)) || (is_forget(a) && is_forget(b)))
            {
                if let [StateOp::Forget { resource }, rest @ ..] = group
                    && !rest.is_empty()
                {
                    forget_batch(txn, &scope, resource, rest)?;
                    continue;
                }
                // Short runs avoid building a lookup and rereading the selected rows.
                if group.len() >= 4 && try_release_batch(txn, &scope, group, policies)? {
                    continue;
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
    OpenState::of(state).is_some()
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
            let target = policies
                .get(policy)
                .ok_or_else(|| policy_refused(policy, PolicyRefusal::NotDesired))?;
            resplit(txn, scope, target, *from, *to)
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
    let mut ordered = Vec::new();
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
        targets
            .entry((policy.as_str(), released))
            .or_insert_with(|| {
                let index = ordered.len();
                ordered.push(Vec::new());
                index
            });
    }

    // Keep only primary keys, in scan order within each target. In this transaction
    // no other writer can change them, and each row belongs to at most one target.
    let mut earmarks = EarmarkTables::open(txn)?;
    for chain in scope.chains() {
        let (first, last) = holder_earmark_bounds(chain, scope.holder);
        for entry in earmarks.active.range(&first..=&last)? {
            let (idx_key, _) = entry?;
            let Some(row) = earmarks.indexed_row(idx_key.value())? else {
                continue;
            };
            let record = &row.record;
            if holder_earmark_key(row.holder, &record.key) != *idx_key.value() {
                return Ok(false);
            }
            let policy = record.policy.as_str();
            let released = if policies.contains_key(policy) {
                Released::Source(&record.source)
            } else {
                Released::All
            };
            if let Some(&index) = targets.get(&(policy, released)) {
                let Some(keys) = ordered.get_mut(index) else {
                    return Ok(false);
                };
                let Ok(left) = remaining(record) else {
                    return Ok(false);
                };
                if left > 0 {
                    // A single harvest can give each target just one key. Avoid
                    // reserving several slots per target on the first push.
                    if keys.is_empty() {
                        keys.reserve_exact(1);
                    }
                    keys.push(record.key);
                }
            }
        }
    }
    drop(targets);
    for key in ordered.into_iter().flatten() {
        let row = holder_earmark(&earmarks.primary, scope.holder, &key)?;
        let left = remaining(&row.record)?;
        release_row(&mut earmarks, scope, row, left)?;
    }
    result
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

/// Re-splits the unspent earmarks of `target`'s policy written by version `from` across the legs
/// of `target`, which must be version `to` (DD-39). Each child row names its parent, so
/// [`StateStore::verify_invariants`] checks that the children received what the parent re-split.
fn resplit(
    txn: &WriteTransaction,
    scope: &OpScope<'_>,
    target: &CompiledPolicy,
    from: PolicyId,
    to: PolicyId,
) -> Result<(), StateError> {
    let refused = |reason| policy_refused(&target.name, reason);
    if target.id != to {
        return Err(refused(PolicyRefusal::OtherVersion));
    }
    if from == to {
        return Err(refused(PolicyRefusal::SameVersion));
    }
    let shares: Vec<u128> = target
        .legs
        .iter()
        .map(|leg| u128::from(leg.share.raw()))
        .collect();
    let mut earmarks = EarmarkTables::open(txn)?;
    let selected = unspent_earmarks(&earmarks, scope, |record| {
        record.policy == target.name && record.policy_id == from
    })?;
    let mut parts = vec![0_u128; shares.len()];
    for (mut row, left) in selected {
        parts.fill(0);
        hpm_kernel::split_exact_u128(left, &shares, &mut parts)
            .map_err(|_| refused(PolicyRefusal::SharesCannotSplit))?;
        let prev_reserved = row.record.reserved.map(|(by, _)| by);
        // The children copy the parent's receipt fields, never its spends or reservation.
        let spends = core::mem::take(&mut row.record.spent);
        let reserved = row.record.reserved.take();
        for (leg, &amount) in target.legs.iter().zip(&parts) {
            if amount > 0 {
                let child = resplit_child(&earmarks.primary, &row.record, leg.index, amount, to)?;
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

#[cfg(test)]
fn large_run_with_pending() -> (ApplyRun, PendingRecord) {
    use hpm_execution_ir::model::{Intent, IntentIndex, IntentKind, IntentStatus};

    let (mut run, rec) = crate::inventory::test_run_with_pending(RunId(B256::repeat_byte(20)));
    // Just beyond a power of two, serde grows this vector to 8,192 slots.
    run.artifact.intent_set.intents = (0..4_097)
        .map(|index| Intent {
            index: IntentIndex(index),
            kind: IntentKind::StateOnly(StateOp::Forget {
                resource: format!("position.p{index}").parse().expect("resource"),
            }),
            status: IntentStatus::Executable,
            inputs: Vec::new(),
        })
        .collect();
    (run, rec)
}

#[test]
fn refused_advance_trims_only_the_matching_exclusive_plan() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let (run, _) = large_run_with_pending();
    store.begin_run(&run).expect("begin");
    let bytes = encode(Table::Runs, &run).expect("encoded row");
    let read = || store.read_for_recovery(run.run, &bytes).expect("read plan");
    let capacity = || read().artifact.intent_set.intents.capacity();

    // An earlier decode can have the same ID and bytes as the newly cached plan.
    let earlier = read();
    store.reserve_earmarks(run.run, &[]).expect("warm run");
    let initial = capacity();
    store.run_cache.trim_after_refusal(earlier);
    assert_eq!(capacity(), initial);

    let refuse = || {
        assert!(matches!(
            store.advance_run(run.run, 1, RunState::Active),
            Err(StateError::RunTransition {
                reason: RunRefusal::StepNotIncluded,
                ..
            })
        ));
    };
    // Trimming while recovery holds the plan would require a full copy.
    let reader = read();
    refuse();
    assert!(Arc::ptr_eq(&reader, &read()));
    assert_eq!(capacity(), initial);
    drop(reader);

    refuse();
    assert!(capacity() < initial);
    assert_eq!(*read(), run);
}

#[test]
fn retry_releases_oversized_spare_intent_capacity_without_changing_the_plan() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let (mut run, rec) = large_run_with_pending();
    store.begin_run(&run).expect("begin");
    store.reserve_earmarks(run.run, &[]).expect("warm run");
    store
        .advance_run(run.run, 0, RunState::Active)
        .expect("retry");
    let assert_trimmed = |expected: &ApplyRun| {
        let cached = store
            .run_cache
            .0
            .lock()
            .as_ref()
            .expect("cached")
            .run
            .share()
            .open()
            .expect("open run");
        assert_eq!(&*cached, expected);
        assert!(cached.artifact.intent_set.intents.capacity() < 8_192);
    };
    assert_trimmed(&run);
    store
        .advance_run(run.run, 0, RunState::AwaitingSignatures)
        .expect("advance");
    // The advance consumed the entry. This retry has to decode and admit it.
    store
        .advance_run(run.run, 0, RunState::AwaitingSignatures)
        .expect("retry on an empty cache");
    run.state = RunState::AwaitingSignatures;
    assert_trimmed(&run);
    store
        .advance_run(run.run, 0, RunState::Active)
        .expect("resume");
    run.state = RunState::Active;

    // A writer can retry a stale cursor after a rewind. Both the initial
    // refusal on a cold row and its retries must leave a usable, trimmed plan.
    for _ in 0..2 {
        assert!(matches!(
            store.advance_run(run.run, 1, RunState::Active),
            Err(StateError::RunTransition {
                reason: RunRefusal::StepNotIncluded,
                ..
            })
        ));
        assert_trimmed(&run);
    }
    store
        .advance_run(run.run, 0, RunState::AwaitingSignatures)
        .expect("consume the trimmed plan");
    run.state = RunState::AwaitingSignatures;
    store.reserve_earmarks(run.run, &[]).expect("warm run");
    assert!(matches!(
        store.advance_run(run.run, 2, RunState::AwaitingSignatures),
        Err(StateError::RunTransition {
            reason: RunRefusal::PastLastStep,
            ..
        })
    ));
    assert_trimmed(&run);
    store.write_pending(&rec).expect("valid step after refusal");
    store.verify_invariants().expect("valid store");
}

#[test]
fn terminal_run_retries_release_their_entry_when_the_next_run_begins() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let cached = || store.run_cache.0.lock().is_some();
    let run = |id| crate::inventory::empty_test_run(RunId(B256::repeat_byte(id)));
    let aborted = RunState::Aborted {
        code: hpm_domain::DiagCode::E8102,
        reason: "refused".to_owned(),
    };
    for (id, next, state) in [(1, 2, RunState::Finished), (3, 4, aborted)] {
        let mut current = run(id);
        current.artifact.workspace = "x".repeat(16_384);
        store.begin_run(&current).expect("begin");
        store
            .advance_run(current.run, 0, RunState::Active)
            .expect("warm active run");
        assert!(cached());
        store
            .advance_run(current.run, 0, state.clone())
            .expect("end");
        assert!(!cached());
        store
            .advance_run(current.run, 0, state.clone())
            .expect("retry end");
        store
            .advance_run(current.run, 0, state.clone())
            .expect("repeat retry");
        if let RunState::Aborted { code, .. } = state {
            let different = RunState::Aborted {
                code,
                reason: "changed".to_owned(),
            };
            assert!(matches!(
                store.advance_run(current.run, 0, different),
                Err(StateError::RunTransition {
                    reason: RunRefusal::Ended,
                    ..
                })
            ));
            store
                .advance_run(current.run, 0, state)
                .expect("retry after refusal");
        }
        assert!(cached());
        {
            let slot = store.run_cache.0.lock();
            let entry = slot.as_ref().expect("retry entry");
            assert!(matches!(entry.run, CachedRun::Ended { .. }));
        }
        let empty = run(next);
        store.begin_run(&empty).expect("begin empty run");
        assert!(!cached());
        store
            .advance_run(empty.run, 0, RunState::Finished)
            .expect("finish empty run");
        assert!(!cached());
    }
    store.verify_invariants().expect("valid store");
}

#[test]
fn refused_pending_retains_only_the_checked_fields_and_rechecks_a_changed_record() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let (mut run, rec) = crate::inventory::test_run_with_pending(RunId(B256::repeat_byte(17)));
    run.artifact.workspace = "x".repeat(16_384);
    store.begin_run(&run).expect("begin");
    let mut wrong = rec.clone();
    wrong.holder = Address::ZERO;
    for _ in 0..2 {
        assert!(matches!(
            store.write_pending(&wrong),
            Err(StateError::InvalidRecord {
                reason: RecordRefusal::HolderDiffers
            })
        ));
        let slot = store.run_cache.0.lock();
        assert!(matches!(
            slot.as_ref().expect("cached").run,
            CachedRun::Refused { .. }
        ));
    }
    wrong.intent = IntentId(B256::ZERO);
    assert!(matches!(
        store.write_pending(&wrong),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::IntentDiffers
        })
    ));
    wrong.intent = rec.intent;
    for (step, chain) in [(1, rec.chain), (rec.step, Chain::Optimism)] {
        wrong.step = step;
        wrong.chain = chain;
        assert!(matches!(
            store.write_pending(&wrong),
            Err(StateError::InvalidRecord {
                reason: RecordRefusal::StepOrChainDiffers
            })
        ));
    }
    assert!(matches!(
        store.run_cache.0.lock().as_ref().expect("cached").run,
        CachedRun::Refused { .. }
    ));
    store
        .write_pending(&rec)
        .expect("write corrected pending record");
    store.write_pending(&rec).expect("retry");
    wrong.chain = rec.chain;
    wrong.step = rec.step;
    assert!(matches!(
        store.write_pending(&wrong),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::HolderDiffers
        })
    ));
    assert!(matches!(
        store.run_cache.0.lock().as_ref().expect("retry entry").run,
        CachedRun::Refused { .. }
    ));
    store.reserve_earmarks(run.run, &[]).expect("open run");
    assert!(matches!(
        store.run_cache.0.lock().as_ref().expect("reservation").run,
        CachedRun::Refused { .. }
    ));
    store
        .advance_run(run.run, 0, RunState::Active)
        .expect("current cursor");
    assert!(matches!(
        store.run_cache.0.lock().as_ref().expect("same cursor").run,
        CachedRun::Refused { .. }
    ));
    store
        .advance_run(run.run, 0, RunState::AwaitingSignatures)
        .expect("different state");
    assert!(store.run_cache.0.lock().is_none());
    assert!(matches!(
        store.write_pending(&wrong),
        Err(StateError::InvalidRecord {
            reason: RecordRefusal::HolderDiffers
        })
    ));
    store
        .advance_run(run.run, 0, RunState::AwaitingSignatures)
        .expect("unchanged signature wait");
    assert!(matches!(
        store.run_cache.0.lock().as_ref().expect("same cursor").run,
        CachedRun::Refused { .. }
    ));
    assert!(matches!(
        store.advance_run(run.run, 1, RunState::AwaitingSignatures),
        Err(StateError::RunTransition {
            reason: RunRefusal::StepNotIncluded,
            ..
        })
    ));
    assert!(matches!(
        store.run_cache.0.lock().as_ref().expect("promoted").run,
        CachedRun::Open(_)
    ));
    store.verify_invariants().expect("valid store");
}

#[test]
fn a_missing_pending_executable_does_not_block_another_id() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let (mut run, rec) = crate::inventory::test_run_with_pending(RunId(B256::repeat_byte(18)));
    run.artifact.workspace = "x".repeat(16_384);
    store.begin_run(&run).expect("begin");
    let mut missing = rec.clone();
    missing.executable = ExecutableId(B256::ZERO);
    for intent in [rec.intent, IntentId(B256::ZERO)] {
        missing.intent = intent;
        assert!(matches!(
            store.write_pending(&missing),
            Err(StateError::InvalidRecord {
                reason: RecordRefusal::NotInRun
            })
        ));
    }
    store.write_pending(&rec).expect("present executable");
    store.verify_invariants().expect("valid store");
}

#[test]
fn switching_to_a_smaller_row_releases_oversized_capacity() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    for (id, width) in [(1, 512 * 1024), (2, 16384), (3, 1024 * 1024)] {
        let mut run = crate::inventory::empty_test_run(RunId(B256::repeat_byte(id)));
        run.artifact.workspace = "x".repeat(width);
        run.artifact.account = hpm_domain::AccountStack::Eoa(hpm_domain::EoaAccount {
            address: Address::repeat_byte(id),
            code: hpm_domain::EoaCode::Empty,
        });
        store.begin_run(&run).expect("begin");
        for _ in 0..2 {
            store.reserve_earmarks(run.run, &[]).expect("open run");
        }
        let slot = store.run_cache.0.lock();
        if width == 1024 * 1024 {
            assert!(slot.is_none());
        } else {
            let entry = slot.as_ref().expect("cached");
            assert_eq!(entry.run.id(), run.run);
            assert!(entry.bytes.capacity() <= 2 * entry.bytes.len());
        }
    }
    store.verify_invariants().expect("valid store");
}

#[test]
fn rewind_consumes_only_a_matching_open_plan_and_rechecks_the_row() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let (mut run, rec) = crate::inventory::test_run_with_pending(RunId(B256::repeat_byte(21)));
    run.artifact.workspace = "x".repeat(16_384);
    store.begin_run(&run).expect("begin");
    store.write_pending(&rec).expect("pending");
    let tx_hash = B256::repeat_byte(22);
    let block_hash = B256::repeat_byte(23);
    let broadcast = PendingState::Broadcast { tx_hash, nonce: 1 };
    store
        .mark_pending(rec.executable, broadcast)
        .expect("broadcast");
    let included = PendingState::Included {
        tx_hash,
        block: 2,
        block_hash,
        success: true,
    };
    store
        .mark_pending(rec.executable, included)
        .expect("included");
    store
        .advance_run(run.run, 1, RunState::Active)
        .expect("advance");
    store
        .advance_run(run.run, 1, RunState::Active)
        .expect("warm");
    assert!(store.run_cache.0.lock().is_some());

    // Same key and length, wrong record version. Recovery must still fail
    // and roll back the pending transition made before reading the run.
    let replace = |row: &ApplyRun| {
        store
            .write(|txn| {
                put(
                    &mut txn.open_table(RUNS)?,
                    Table::Runs,
                    &run_key(&row.run),
                    row,
                )
            })
            .expect("write test row");
    };
    let pending = || {
        store
            .read(|txn| {
                get_row::<_, PendingRow>(&txn.open_table(PENDING)?, &pending_key(&rec.executable))
            })
            .expect("read pending")
            .expect("pending row")
            .record
            .state
    };
    run.next_step = 1;
    let version = run.schema_version;
    run.schema_version = 0;
    replace(&run);
    assert!(matches!(
        store.drop_reorged(rec.chain, block_hash),
        Err(StateError::VersionMismatch { found: 0, .. })
    ));
    assert_eq!(pending(), included);
    assert!(store.run_cache.0.lock().is_some());
    run.schema_version = version;
    replace(&run);
    store.drop_reorged(rec.chain, block_hash).expect("rewind");
    assert!(store.run_cache.0.lock().is_none());
    assert_eq!(pending(), broadcast);
    run.next_step = 0;
    let expected = encode(Table::Runs, &run).expect("rewound row");
    store
        .read(|txn| {
            let runs = txn.open_table(RUNS)?;
            let row = runs.get(&run_key(&run.run))?.expect("run");
            assert_eq!(row.value(), expected.as_slice());
            Ok(())
        })
        .expect("check stored bytes");
    assert!(matches!(
        store.advance_run(run.run, 1, RunState::Active),
        Err(StateError::RunTransition {
            reason: RunRefusal::StepNotIncluded,
            ..
        })
    ));
    store.verify_invariants().expect("valid store");
}

#[test]
fn recovery_shares_only_the_current_open_row_and_isolates_a_holder_conflict() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let mut run = crate::inventory::empty_test_run(RunId(B256::repeat_byte(24)));
    run.artifact.workspace = "x".repeat(16_384);
    store.begin_run(&run).expect("begin");
    store.reserve_earmarks(run.run, &[]).expect("warm run");
    let bytes = encode(Table::Runs, &run).expect("encoded row");

    let mut candidate = store.read_for_recovery(run.run, &bytes).expect("match");
    let original = store
        .read_for_recovery(run.run, &bytes)
        .expect("second reader");
    assert!(Arc::ptr_eq(&candidate, &original));
    let different = store
        .read_for_recovery(RunId(B256::repeat_byte(25)), &bytes)
        .expect("decode independently under another key");
    assert!(!Arc::ptr_eq(&candidate, &different));
    let mut buffer = Vec::new();
    store.edit_run(&mut candidate, &mut buffer).state = RunState::Finished;
    assert_eq!(*original, run);
    assert!(store.run_cache.0.lock().is_none());
    assert_eq!(buffer, bytes);
    let allocation = buffer.as_ptr();
    encode_into(Table::Runs, candidate.as_ref(), &mut buffer).expect("closed row");
    assert_eq!(buffer.as_ptr(), allocation);
    assert_eq!(
        buffer,
        encode(Table::Runs, candidate.as_ref()).expect("fresh encoding")
    );
    store.reserve_earmarks(run.run, &[]).expect("warm again");

    // Keep the same ID and length. A different row must pass strict decoding.
    run.schema_version = 0;
    let changed = encode(Table::Runs, &run).expect("different version");
    assert_eq!(bytes.len(), changed.len());
    assert!(matches!(
        store.read_for_recovery(run.run, &changed),
        Err(StateError::VersionMismatch { found: 0, .. })
    ));
    store.verify_invariants().expect("valid store");
}

#[test]
fn cursor_changes_reuse_the_validated_row_without_mutating_an_unrelated_cache_entry() {
    let dir = tempfile::tempdir().expect("temporary state store");
    let store = StateStore::open(&dir.path().join("state.redb")).expect("open");
    let mut run = crate::inventory::empty_test_run(RunId(B256::repeat_byte(26)));
    run.artifact.workspace = "x".repeat(16_384);
    store.begin_run(&run).expect("begin");
    store.reserve_earmarks(run.run, &[]).expect("warm run");
    let bytes = encode(Table::Runs, &run).expect("initial row");
    let mut current = store.read_for_recovery(run.run, &bytes).expect("read");
    let mut unrelated = Arc::new(run);
    let mut buffer = Vec::new();
    store.edit_run(&mut unrelated, &mut buffer).state = RunState::Finished;
    assert_eq!(buffer.len(), 0);
    assert!(store.run_cache.0.lock().is_some());

    let plan = Arc::as_ptr(&current);
    let updated = store.edit_run(&mut current, &mut buffer);
    assert!(std::ptr::eq(plan, updated));
    assert_eq!(buffer, bytes);
    let allocation = buffer.as_ptr();
    updated.next_step = u16::MAX;
    updated.state = RunState::AwaitingSignatures;
    encode_into(Table::Runs, updated, &mut buffer).expect("larger row");
    assert_eq!(allocation, buffer.as_ptr());
    assert_eq!(buffer, encode(Table::Runs, updated).expect("new row"));
    assert!(store.run_cache.0.lock().is_none());
    store.verify_invariants().expect("storage unchanged");
}

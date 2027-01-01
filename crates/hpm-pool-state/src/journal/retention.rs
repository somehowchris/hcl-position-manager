//! Bounded per-chain retention for [`RedbJournal`]: expired rows are deleted in the same `redb`
//! write transaction as the append that expires them (`SPEC-06 §3.5`).

use std::collections::BTreeSet;
use std::fs::{File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::mem::offset_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};
use rkyv::rancor::Error as RkyvError;
use rkyv::util::Align;
#[cfg(unix)]
use rustix::fs::{AtFlags, CWD, Mode, OFlags, openat, unlinkat};

use super::{
    AUX_DELTAS_TABLE, BLOCKS_TABLE, BlockHeaderRecord, DELTAS_TABLE, JournalGeneration,
    RedbJournal, ReversibleBlockDelta, TS_TO_BLOCK_TABLE, decode_header,
};
use crate::ids::{B256Bytes, PoolStateError};
use crate::snapshot::{
    ArchivedPoolSnapshotArchive, ArchivedPoolSnapshotHeader, PoolSnapshot, PoolSnapshotHeader,
};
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

/// One new rollback can arrive per publication. Four attempts leave room to drain
/// a backlog without unlinking an entire directory under the global journal writer.
const MAX_UNLINKS: usize = 4;
const KEEP_OLDER: usize = 4;

// Keep at most 64 KiB of identity values per chain, including across restarts.
// An overwritten slot loses permission to prune the old file. Never infer ownership
// from a directory scan, even for a valid snapshot with the expected chain and name.
const FILE_SLOTS: u64 = 1_024;
type FileIdentity = (u64, u64, u64, i64, i64, i64, i64);
type FileRecord = (u64, FileIdentity);
type FileTable<'a> = redb::Table<'a, (u64, u64), FileRecord>;
const FILES: TableDefinition<'static, (u64, u64), FileRecord> =
    TableDefinition::new("rollback_snapshot_files_v1");

// A table with an unfamiliar layout cannot authorize cleanup. Leave it untouched
// without blocking a rollback or reset. Actual database write failures still abort.
fn file_table(txn: &redb::WriteTransaction) -> Result<Option<FileTable<'_>>, PoolStateError> {
    match txn.open_table(FILES) {
        Ok(table) => Ok(Some(table)),
        Err(
            redb::TableError::TableTypeMismatch(_)
            | redb::TableError::TypeDefinitionChanged(_)
            | redb::TableError::TableIsMultimap(_),
        ) => Ok(None),
        Err(e) => Err(PoolStateError::Journal(e.to_string())),
    }
}

#[cfg(unix)]
fn identity(file: &Metadata) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    (file.is_file() && file.ino() != 0 && file.nlink() == 1).then(|| {
        (
            file.dev(),
            file.ino(),
            file.len(),
            file.mtime(),
            file.mtime_nsec(),
            file.ctime(),
            file.ctime_nsec(),
        )
    })
}

#[cfg(not(unix))]
const fn identity(_: &Metadata) -> Option<FileIdentity> {
    None
}

/// Register only a file durably published by this rollback, in its existing transaction.
/// A failed transaction leaves no record authorizing deletion of the orphaned file.
pub(super) fn record_snapshot_file(
    txn: &redb::WriteTransaction,
    cid: u64,
    generation: u64,
    published: &File,
) -> Result<(), PoolStateError> {
    let Some(file) = published.metadata().ok().and_then(|m| identity(&m)) else {
        return Ok(());
    };
    if let Some(mut files) = file_table(txn)? {
        files
            .insert((cid, generation % FILE_SLOTS), (generation, file))
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    }
    Ok(())
}

pub(super) fn forget_snapshot_files(
    txn: &redb::WriteTransaction,
    cid: u64,
) -> Result<(), PoolStateError> {
    // Older and non-participating journals need no new table on reset.
    if !txn
        .list_tables()
        .map_err(|e| PoolStateError::Journal(e.to_string()))?
        .any(|table| table.name() == FILES.name())
    {
        return Ok(());
    }
    if let Some(mut files) = file_table(txn)? {
        files
            .retain_in((cid, 0)..=(cid, u64::MAX), |_, _| false)
            .map_err(|e| PoolStateError::Journal(e.to_string()))?;
    }
    Ok(())
}

/// A matching generation can exist in two independent stores. Anchor cleanup to
/// the original directory before any scans. On Unix the open handle also prevents
/// inode reuse if the directory is removed.
#[derive(Debug)]
pub(super) struct CleanupDirectory {
    path: PathBuf,
    #[cfg(unix)]
    handle: File,
    #[cfg(unix)]
    publication: std::sync::Arc<parking_lot::RwLock<()>>,
    #[cfg(not(unix))]
    created: std::time::SystemTime,
}

impl CleanupDirectory {
    fn capture(path: &Path) -> Option<Self> {
        let metadata = path.symlink_metadata().ok()?;
        #[cfg(unix)]
        let handle = {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            File::from(openat(CWD, path, flags, Mode::empty()).ok()?)
        };
        let root = Self {
            path: path.to_owned(),
            #[cfg(unix)]
            handle,
            #[cfg(unix)]
            publication: crate::snapshot::generation_gate(&metadata),
            #[cfg(not(unix))]
            created: metadata.created().ok()?,
        };
        // Refuse a directory swapped between the first lookup and openat.
        root.matches_metadata(&metadata).then_some(root)
    }

    fn matches(&self, path: &Path) -> bool {
        path == self.path
            && path
                .symlink_metadata()
                .is_ok_and(|m| self.matches_metadata(&m))
    }

    fn matches_metadata(&self, current: &Metadata) -> bool {
        if !current.is_dir() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            current.ino() != 0
                && self.handle.metadata().is_ok_and(|original| {
                    (current.dev(), current.ino()) == (original.dev(), original.ino())
                })
        }
        #[cfg(not(unix))]
        current
            .created()
            .is_ok_and(|created| created == self.created)
    }

    // Never resolve the directory path again to open a generation. Only the
    // canonical basename generated by prune may be used relative to the handle.
    fn open_generation(&self, path: &Path) -> Option<File> {
        #[cfg(unix)]
        let file = {
            let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
            File::from(openat(&self.handle, path.file_name()?, flags, Mode::empty()).ok()?)
        };
        #[cfg(not(unix))]
        let file = File::open(path).ok()?;
        Some(file)
    }

    // A publisher can replace a generation while we read the other headers.
    // Check the recorded identity again under the shared lock. A replaced
    // inode cannot serve as a backup even when its header is identical.
    fn lock_backup(&self, path: &Path, saved: FileIdentity) -> Option<File> {
        // A local publisher may already be retrying an exclusive lock on
        // this backup. Yield before taking a shared lock across header I/O.
        // This is only a hint. unlink_generation still takes the write guard.
        #[cfg(target_os = "linux")]
        if self.publication.is_locked() {
            return None;
        }
        self.lock_open_backup(self.open_generation(path)?, saved)
    }

    fn lock_open_backup(&self, file: File, saved: FileIdentity) -> Option<File> {
        file.try_lock_shared().ok()?;
        let file = verified_file(file, saved)?;
        // A publisher may have arrived during open or identity verification.
        // Release this lock before a slow header read can exhaust its retries.
        #[cfg(target_os = "linux")]
        if self.publication.is_locked() {
            return None;
        }
        Some(file)
    }

    #[cfg(unix)]
    fn lock_recorded(&self, path: &Path, saved: FileIdentity) -> Option<File> {
        let file = self.open_generation(path)?;
        // A cooperating rename between open and try_lock unlinks the old
        // inode. Check its single link and full identity under the lock.
        #[cfg(target_os = "linux")]
        file.try_lock().ok()?;
        verified_file(file, saved)
    }

    // Keep both verified inodes open through unlinkat. Swapping the parent
    // directory cannot redirect the unlink. Unix still requires exclusive
    // ownership of the leaf names within that directory.
    #[cfg(unix)]
    fn unlink_generation(
        &self,
        pin: &Path,
        pinned_file: FileIdentity,
        path: &Path,
        file: FileIdentity,
    ) -> Option<()> {
        // A PoolSnapshot publisher must rename before the final opens or after
        // unlinkat. Never wait for a publisher while holding the journal writer.
        // Direct writes and non-participating processes still require exclusive ownership.
        let _cleanup = self.publication.try_write()?;
        let _pin = self.lock_recorded(pin, pinned_file)?;
        let _candidate = self.lock_recorded(path, file)?;
        unlinkat(&self.handle, path.file_name()?, AtFlags::empty()).ok()
    }
}

/// One scan of the journal's exclusive snapshot directory, tied to the open journal.
///
/// Collect regular files with [`Self::consider`] and call [`Self::prune`] only after a
/// complete scan under the chain's publish lock.
#[derive(Debug)]
pub struct SnapshotCleanup<'a> {
    journal: &'a RedbJournal,
    directory: &'a Path,
    chain: Chain,
    completed_resets: u64,
    observed: JournalGeneration,
    newest: BTreeSet<u64>,
}

impl SnapshotCleanup<'_> {
    /// Filename pinned by the journal at the start of the scan.
    #[must_use]
    pub fn pinned_file(&self) -> &str {
        &self.observed.snapshot_file
    }

    /// Record a generation number from a canonical filename for this chain. Keep only
    /// the newest eight, so unreadable old files cannot block cleanup of new rollbacks.
    pub fn consider(&mut self, generation: u64) {
        if generation > 0 && generation < self.observed.generation {
            self.newest.insert(generation);
            if self.newest.len() > KEEP_OLDER + MAX_UNLINKS {
                self.newest.pop_first();
            }
        }
    }

    /// Best-effort cleanup. Skip contention, resets, changed pins and uncertain files.
    ///
    /// Only Unix files recorded by a successful rollback are eligible. Legacy,
    /// replaced and unrecorded files are neither removed nor counted as backups.
    pub fn prune(self) {
        let Some(root) = &self.journal.cleanup_directory else {
            return;
        };
        if !cfg!(unix) || self.newest.len() <= KEEP_OLDER || !root.matches(self.directory) {
            return;
        }
        let cid = self.chain.chain_id().0;
        let filename = |n: u64| format!("snapshot-chain-{cid}-gen-{n}.rkyv");
        if self.observed.snapshot_file != filename(self.observed.generation) {
            return;
        }
        let Ok(read) = self.journal.db.begin_read() else {
            return;
        };
        let Ok(files) = read.open_table(FILES) else {
            return;
        };
        let recorded = |n: u64, path: &Path| {
            let (number, saved) = files.get((cid, n % FILE_SLOTS)).ok()??.value();
            if number != n || !unchanged(path, saved) {
                return None;
            }
            let file = root.open_generation(path)?;
            let mut file = verified_file(file, saved)?;
            let header = snapshot_header(&mut file, cid)?;
            Some((header, saved))
        };
        let pin = self.directory.join(&self.observed.snapshot_file);
        let Some((header, pinned_file)) = recorded(self.observed.generation, &pin) else {
            return;
        };
        if header.block_number != self.observed.tip_block_number
            || header.block_hash != self.observed.tip_block_hash
        {
            return;
        }
        // Scan headers before taking backup locks, so a slow read of an expired
        // generation cannot hold up publishers of newer generations.
        // Only one archive needs to be open at a time during this scan.
        let candidates: Vec<_> = self
            .newest
            .iter()
            .rev()
            .filter_map(|&n| {
                let path = self.directory.join(filename(n));
                recorded(n, &path).map(|(_, file)| (path, file))
            })
            .collect();
        if candidates.len() <= KEEP_OLDER {
            return;
        }
        // Keep the newest four verified backups locked through every unlink.
        // A busy or replaced backup must not displace an older, usable one.
        let mut backups = Vec::new();
        let expired = candidates
            .into_iter()
            .filter_map(|(path, file)| {
                if cfg!(target_os = "linux") && backups.len() < KEEP_OLDER {
                    let mut backup = root.lock_backup(&path, file)?;
                    // Verify the header on the exact handle held through unlink.
                    snapshot_header(&mut backup, cid)?;
                    backups.push(backup);
                }
                Some((path, file))
            })
            .skip(KEEP_OLDER)
            .take(MAX_UNLINKS);
        for (path, file) in expired {
            // Release the writer after each unlink so a slow filesystem cannot hold
            // it across a batch. Reset and rollback may win it between files.
            let Ok(_writer) = self.journal.db.try_begin_write() else {
                return;
            };
            if self.journal.resets_started.load(Ordering::Acquire) != self.completed_resets
                || !matches!(self.journal.current_generation(self.chain), Ok(Some(pin)) if pin == self.observed)
                || !root.matches(self.directory)
                || !unchanged(&pin, pinned_file)
                || !unchanged(&path, file)
            {
                return;
            }
            #[cfg(unix)]
            if root
                .unlink_generation(&pin, pinned_file, &path, file)
                .is_none()
            {
                return;
            }
        }
    }
}

fn verified_file(file: File, saved: FileIdentity) -> Option<File> {
    (identity(&file.metadata().ok()?)? == saved).then_some(file)
}

fn unchanged(path: &Path, previous: FileIdentity) -> bool {
    path.symlink_metadata().ok().and_then(|m| identity(&m)) == Some(previous)
}

/// Check the fixed-size header at the start of the archive root at EOF. Recovery
/// still validates the entire snapshot.
fn snapshot_header(file: &mut File, cid: u64) -> Option<PoolSnapshotHeader> {
    const HEADER: usize = offset_of!(ArchivedPoolSnapshotArchive, header);
    const VERSION: usize = offset_of!(ArchivedPoolSnapshotArchive, format_version);
    let size = i64::try_from(size_of::<ArchivedPoolSnapshotArchive>()).ok()?;
    file.seek(SeekFrom::End(-size)).ok()?;
    let mut bytes = Align([0; HEADER + size_of::<ArchivedPoolSnapshotHeader>()]);
    file.read_exact(&mut bytes.0).ok()?;
    let version =
        rkyv::api::high::access_pos::<rkyv::Archived<u32>, RkyvError>(&bytes.0, VERSION).ok()?;
    let header = rkyv::from_bytes::<PoolSnapshotHeader, RkyvError>(bytes.0.get(HEADER..)?).ok()?;
    (version.to_native() == PoolSnapshot::FORMAT_VERSION && header.chain_id == cid)
        .then_some(header)
}

impl RedbJournal {
    /// Open a journal and opt in to cleanup of its exclusively owned snapshot directory.
    ///
    /// The caller must prevent other writers from modifying or replacing the directory.
    /// If its identity cannot be established, cleanup stays disabled for this open.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::open`].
    pub fn open_with_snapshot_cleanup(
        path: &Path,
        directory: &Path,
    ) -> Result<Self, PoolStateError> {
        let mut journal = Self::open(path)?;
        journal.cleanup_directory = CleanupDirectory::capture(directory);
        Ok(journal)
    }

    /// Whether `directory` still matches the directory registered when the journal opened.
    #[must_use]
    pub fn can_prune_snapshots_in(&self, directory: &Path) -> bool {
        self.cleanup_directory
            .as_ref()
            .is_some_and(|root| root.matches(directory))
    }

    /// Start collecting rollback files before scanning this journal's exclusive snapshot
    /// directory. A reset on any chain invalidates the scan, even if the pin repeats.
    ///
    /// # Errors
    ///
    /// Returns an error if the pin cannot be read or the registered directory changed.
    pub fn snapshot_cleanup<'a>(
        &'a self,
        chain: Chain,
        directory: &'a Path,
    ) -> Result<Option<SnapshotCleanup<'a>>, PoolStateError> {
        let completed_resets = self.resets_finished.load(Ordering::Acquire);
        if !self.can_prune_snapshots_in(directory) {
            return Err(PoolStateError::JournalIntegrity(
                "snapshot cleanup directory is unregistered or has changed".to_owned(),
            ));
        }
        Ok(self
            .current_generation(chain)?
            .map(|observed| SnapshotCleanup {
                journal: self,
                directory,
                chain,
                completed_resets,
                observed,
                newest: BTreeSet::new(),
            }))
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use redb::ReadableTableMetadata;
    use std::fs;

    #[test]
    fn parent_swap_after_the_last_path_check_cannot_redirect_an_unlink() {
        let dir = tempfile::tempdir().unwrap();
        let snapshots = dir.path().join("snapshots");
        let original = dir.path().join("original");
        fs::create_dir(&snapshots).unwrap();
        let root = CleanupDirectory::capture(&snapshots).unwrap();
        let pin = snapshots.join("snapshot-chain-8453-gen-6.rkyv");
        let expired = snapshots.join("snapshot-chain-8453-gen-1.rkyv");
        fs::write(&pin, b"pin").unwrap();
        fs::write(&expired, b"expired").unwrap();
        let current = identity(&pin.metadata().unwrap()).unwrap();
        let saved = identity(&expired.metadata().unwrap()).unwrap();
        assert!(root.matches(&snapshots) && unchanged(&pin, current) && unchanged(&expired, saved));

        // Simulate replacement after the last check in prune but before the syscall.
        fs::rename(&snapshots, &original).unwrap();
        fs::create_dir(&snapshots).unwrap();
        fs::write(&pin, b"pin").unwrap();
        fs::write(&expired, b"another store").unwrap();
        root.unlink_generation(&pin, current, &expired, saved)
            .unwrap();
        assert_eq!(fs::read(&expired).unwrap(), b"another store");
        assert!(!original.join(expired.file_name().unwrap()).exists());
        assert!(original.join(pin.file_name().unwrap()).is_file());
    }

    #[test]
    fn publication_through_an_alias_defers_only_its_own_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = CleanupDirectory::capture(dir.path()).unwrap();
        let pin = dir.path().join("snapshot-chain-8453-gen-6.rkyv");
        let expired = dir.path().join("snapshot-chain-8453-gen-1.rkyv");
        fs::write(&pin, b"pin").unwrap();
        fs::write(&expired, b"expired").unwrap();
        let saved = identity(&expired.metadata().unwrap()).unwrap();
        let current = identity(&pin.metadata().unwrap()).unwrap();

        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
        let gate = crate::snapshot::generation_gate(&alias.metadata().unwrap());
        let publisher = gate.read();
        assert!(
            root.unlink_generation(&pin, current, &expired, saved)
                .is_none()
        );
        assert_eq!(fs::read(&expired).unwrap(), b"expired");
        drop(publisher);
        let other = tempfile::tempdir().unwrap();
        let unrelated = crate::snapshot::generation_gate(&other.path().metadata().unwrap());
        let _other_publisher = unrelated.read();
        root.unlink_generation(&pin, current, &expired, saved)
            .unwrap();
        assert!(!expired.exists());
        assert_eq!(fs::read(pin).unwrap(), b"pin");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn backup_lock_yields_to_a_publisher_in_the_same_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = CleanupDirectory::capture(dir.path()).unwrap();
        let path = dir.path().join("snapshot-chain-8453-gen-2.rkyv");
        fs::write(&path, b"backup").unwrap();
        let saved = identity(&path.metadata().unwrap()).unwrap();

        // Another reader is compatible with cleanup but prevents the publisher
        // from acquiring the exclusive lock it needs to replace this backup.
        let reader = File::open(&path).unwrap();
        reader.try_lock_shared().unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
        let gate = crate::snapshot::generation_gate(&alias.metadata().unwrap());
        let publisher = gate.read();
        assert!(root.lock_backup(&path, saved).is_none());
        drop(publisher);

        let other = tempfile::tempdir().unwrap();
        let unrelated = crate::snapshot::generation_gate(&other.path().metadata().unwrap());
        let _other_publisher = unrelated.read();
        assert!(root.lock_backup(&path, saved).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn publisher_arriving_during_backup_open_can_take_the_file_lock() {
        let dir = tempfile::tempdir().unwrap();
        let root = CleanupDirectory::capture(dir.path()).unwrap();
        let path = dir.path().join("snapshot-chain-8453-gen-2.rkyv");
        fs::write(&path, b"backup").unwrap();
        let saved = identity(&path.metadata().unwrap()).unwrap();

        // Cleanup has passed its initial check and opened the file.
        let opened = root.open_generation(&path).unwrap();
        let publisher = root.publication.read();
        assert!(root.lock_open_backup(opened, saved).is_none());
        let writer = File::open(&path).unwrap();
        writer.try_lock().unwrap();
        drop(writer);
        drop(publisher);
        assert!(root.lock_backup(&path, saved).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn backup_replaced_between_header_scan_and_lock_cannot_count() {
        let dir = tempfile::tempdir().unwrap();
        let root = CleanupDirectory::capture(dir.path()).unwrap();
        let path = dir.path().join("snapshot-chain-8453-gen-2.rkyv");
        fs::write(&path, b"backup").unwrap();
        let scanned = identity(&path.metadata().unwrap()).unwrap();

        PoolSnapshot::write_preencoded_rkyv_file(b"backup", &path).unwrap();
        assert!(root.lock_backup(&path, scanned).is_none());

        let current = identity(&path.metadata().unwrap()).unwrap();
        let guard = root.lock_backup(&path, current).unwrap();
        let publisher = File::open(&path).unwrap();
        assert!(matches!(
            publisher.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(guard);
        publisher.try_lock().unwrap();
        assert!(root.lock_backup(&path, current).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_defers_when_a_publisher_holds_either_generation() {
        let dir = tempfile::tempdir().unwrap();
        let root = CleanupDirectory::capture(dir.path()).unwrap();
        let pin = dir.path().join("snapshot-chain-8453-gen-6.rkyv");
        let expired = dir.path().join("snapshot-chain-8453-gen-1.rkyv");
        fs::write(&pin, b"pin").unwrap();
        fs::write(&expired, b"expired").unwrap();
        let saved = identity(&expired.metadata().unwrap()).unwrap();
        let current = identity(&pin.metadata().unwrap()).unwrap();
        for path in [&pin, &expired] {
            let publisher = File::open(path).unwrap();
            publisher.try_lock().unwrap();
            assert!(
                root.unlink_generation(&pin, current, &expired, saved)
                    .is_none()
            );
            assert_eq!(fs::read(&expired).unwrap(), b"expired");
        }
        root.unlink_generation(&pin, current, &expired, saved)
            .unwrap();
        assert!(!expired.exists());
        assert_eq!(fs::read(&pin).unwrap(), b"pin");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busy_generation_leaves_the_old_file_and_no_staging_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot-chain-8453-gen-1.rkyv");
        let other = dir.path().join("snapshot-chain-8453-gen-2.rkyv");
        fs::write(&path, b"first").unwrap();
        let busy = File::open(&path).unwrap();
        busy.try_lock().unwrap();
        PoolSnapshot::write_preencoded_rkyv_file(b"other", &other).unwrap();
        let result = PoolSnapshot::write_preencoded_rkyv_file(b"second", &path);
        assert!(matches!(result, Err(PoolStateError::Io(ref err))
            if err.kind() == std::io::ErrorKind::WouldBlock));
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(fs::read(&other).unwrap(), b"other");
        assert_eq!(dir.path().read_dir().unwrap().count(), 2);
        drop(busy);
        PoolSnapshot::write_preencoded_rkyv_file(b"second", &path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
    }

    #[test]
    fn final_open_rejects_aliases_of_either_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = CleanupDirectory::capture(dir.path()).unwrap();
        let pin = dir.path().join("snapshot-chain-8453-gen-6.rkyv");
        let expired = dir.path().join("snapshot-chain-8453-gen-1.rkyv");
        fs::write(&pin, b"pin").unwrap();
        fs::write(&expired, b"expired").unwrap();
        let saved = identity(&expired.metadata().unwrap()).unwrap();
        let current = identity(&pin.metadata().unwrap()).unwrap();
        let alias = dir.path().join("alias");
        fs::hard_link(&pin, &alias).unwrap();
        assert!(
            root.unlink_generation(&pin, current, &expired, saved)
                .is_none()
        );
        fs::remove_file(&alias).unwrap();
        let current = identity(&pin.metadata().unwrap()).unwrap();
        fs::hard_link(&expired, &alias).unwrap();
        assert!(
            root.unlink_generation(&pin, current, &expired, saved)
                .is_none()
        );
        fs::remove_file(&expired).unwrap();
        std::os::unix::fs::symlink(&alias, &expired).unwrap();
        // Even if the target itself matches the recorded identity, never follow a symlink.
        let target = identity(&alias.metadata().unwrap()).unwrap();
        assert!(
            root.unlink_generation(&pin, current, &expired, target)
                .is_none()
        );
        assert!(expired.is_symlink());
        assert_eq!(fs::read(&alias).unwrap(), b"expired");

        // A replacement hard link may be the sole name of a different inode by now.
        let copy = dir.path().join("restored");
        fs::copy(&alias, &copy).unwrap();
        fs::remove_file(&expired).unwrap();
        fs::hard_link(&copy, &expired).unwrap();
        fs::remove_file(copy).unwrap();
        assert!(
            root.unlink_generation(&pin, current, &expired, saved)
                .is_none()
        );
        assert_eq!(fs::read(&expired).unwrap(), b"expired");
    }

    #[test]
    fn a_replacement_before_registration_never_becomes_owned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot-chain-8453-gen-1.rkyv");
        let writer = PoolSnapshot::publish_rkyv_bytes(
            b"snapshot",
            &path,
            crate::snapshot::SnapshotHandle::KeepUntilSynced,
        )
        .unwrap()
        .unwrap();
        let replacement = dir.path().join("copy");
        fs::copy(&path, &replacement).unwrap();
        fs::rename(replacement, &path).unwrap();
        let journal = RedbJournal::open_in_memory().unwrap();
        let txn = journal.db.begin_write().unwrap();
        record_snapshot_file(&txn, 8453, 1, &writer).unwrap();
        assert!(txn.open_table(FILES).unwrap().is_empty().unwrap());
    }

    #[test]
    fn identity_slots_wrap_per_chain_and_survive_an_aborted_overwrite() {
        let journal = RedbJournal::open_in_memory().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = File::create(dir.path().join("snapshot")).unwrap();
        let cid = Chain::Base.chain_id().0;
        let other = Chain::ArbitrumOne.chain_id().0;
        let txn = journal.db.begin_write().unwrap();
        record_snapshot_file(&txn, other, 1, &file).unwrap();
        for n in 1..=2 * FILE_SLOTS {
            record_snapshot_file(&txn, cid, n, &file).unwrap();
        }
        txn.commit().unwrap();
        let txn = journal.db.begin_write().unwrap();
        record_snapshot_file(&txn, cid, 2 * FILE_SLOTS + 1, &file).unwrap();
        txn.abort().unwrap();
        {
            let files = journal.db.begin_read().unwrap().open_table(FILES).unwrap();
            assert_eq!(files.len().unwrap(), FILE_SLOTS + 1);
            for n in FILE_SLOTS + 1..=2 * FILE_SLOTS {
                assert_eq!(
                    files.get((cid, n % FILE_SLOTS)).unwrap().unwrap().value().0,
                    n
                );
            }
        }
        journal.reset_chain(Chain::Base).unwrap();
        let files = journal.db.begin_read().unwrap().open_table(FILES).unwrap();
        assert_eq!(files.len().unwrap(), 1);
        assert!(files.get((other, 1)).unwrap().is_some());
    }
}

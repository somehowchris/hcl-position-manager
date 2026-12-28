//! Durable `redb` (`Durability::Immediate`) signing-intent journal driver (`P0-01`, `P0-06`, `NAT-004`).
//!
//! Wraps [`hpm_app_core::signing_journal::SigningIntentJournal`] for the native desktop shell so:
//! - Every `AppEffect::PersistSigningIntent` fsyncs durably to disk BEFORE launching any external wallet.
//! - On cold boot, [`load_pending_intents`] recovers unresolved intents and dispatches
//!   `AppCommand::RestorePendingIntents` so double-broadcast remains impossible across crashes.
//! - On-chain reconciliation updates are persisted back to `redb` so resolved intents never
//!   reappear spuriously on subsequent boots.
//!
//! Zero private keys, zero seeds, zero `unsafe`, zero `dyn`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hpm_app_core::signing_journal::{
    JournalError, NonceObservation, ReconciliationOutcome, SigningIntentJournal,
    SigningIntentRecord,
};
use parking_lot::Mutex;
use thiserror::Error;

/// Environment variable overriding the default durable `redb` signing-intent journal path.
pub const HPM_SIGNING_JOURNAL_PATH_ENV: &str = "HPM_SIGNING_JOURNAL_PATH";

/// Typed desktop signing-journal driver error.
#[derive(Debug, Error)]
pub enum DesktopJournalError {
    /// Failed preparing the parent directory for the durable `redb` database file.
    #[error("failed preparing signing journal directory `{path}`: {detail}")]
    PrepareDir {
        /// Target directory path.
        path: PathBuf,
        /// OS error detail.
        detail: String,
    },
    /// Underlying `hpm-app-core` durable `redb` journal error.
    #[error("{0}")]
    Core(#[from] JournalError),
}

/// Resolve the default durable `redb` signing-intent journal file path for Linux / Windows.
#[must_use]
pub fn default_journal_path() -> PathBuf {
    if let Ok(explicit) = std::env::var(HPM_SIGNING_JOURNAL_PATH_ENV) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("hpm-desktop")
                .join("signing_intents.redb");
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let trimmed = local_app_data.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("hpm-desktop")
                .join("signing_intents.redb");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("share")
                .join("hpm-desktop")
                .join("signing_intents.redb");
        }
    }
    std::env::temp_dir()
        .join("hpm-desktop")
        .join("signing_intents.redb")
}

fn ensure_parent_dir(path: &Path) -> Result<(), DesktopJournalError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| DesktopJournalError::PrepareDir {
            path: parent.to_path_buf(),
            detail: err.to_string(),
        })?;
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    /// FNV-1a fingerprint of the first 512 bytes (`redb` `DB_HEADER_SIZE` = 320 bytes, covering
    /// both primary and secondary transaction slots + root checksums). Catches same-inode,
    /// same-size, same-coarse-tick in-place overwrites (e.g. `fs::copy`) without releasing
    /// `redb`'s per-OFD/flock locks.
    header_fp: u64,
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    len: u64,
    modified: Option<std::time::SystemTime>,
    created: Option<std::time::SystemTime>,
}

#[cfg(unix)]
fn header_fingerprint(path: &Path) -> Option<u64> {
    use std::io::Read as _;
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let mut file = fs::File::open(path).ok()?;
    let mut buf = [0u8; 512];
    let mut filled = 0usize;
    while let Some(dst) = buf.get_mut(filled..) {
        if dst.is_empty() {
            break;
        }
        match file.read(dst) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let slice = buf.get(..filled)?;
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in slice {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    Some(hash)
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::metadata(path).ok()?;
    let header_fp = header_fingerprint(path)?;
    Some(FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
        header_fp,
    })
}

#[cfg(not(unix))]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    let meta = fs::metadata(path).ok()?;
    Some(FileIdentity {
        len: meta.len(),
        modified: meta.modified().ok(),
        created: meta.created().ok(),
    })
}

#[derive(Debug)]
struct OpenJournal {
    identity: Option<FileIdentity>,
    journal: SigningIntentJournal,
}

#[derive(Debug)]
struct CachedSlot {
    slot: Mutex<Option<OpenJournal>>,
}

static JOURNAL_CACHE: Mutex<BTreeMap<PathBuf, Arc<CachedSlot>>> = Mutex::new(BTreeMap::new());

fn canonical_cache_key(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let Some(parent) = path.parent()
        && let Some(file_name) = path.file_name()
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(file_name);
    }
    path.to_path_buf()
}

fn evict_missing_entries(target_key: &Path) {
    let stale_slots: Vec<Arc<CachedSlot>> = {
        let mut cache = JOURNAL_CACHE.lock();
        let mut removed = Vec::new();
        if let Some(slot) = cache.remove(target_key) {
            removed.push(slot);
        }
        let missing_keys: Vec<PathBuf> = cache
            .keys()
            .filter(|cached_path| !cached_path.exists())
            .cloned()
            .collect();
        for missing in missing_keys {
            if let Some(slot) = cache.remove(&missing) {
                removed.push(slot);
            }
        }
        removed
    };
    for slot_arc in stale_slots {
        if let Some(mut guard) = slot_arc.slot.try_lock() {
            *guard = None;
        }
    }
}

fn with_cached_journal<T, F>(
    path: &Path,
    create_if_missing: bool,
    mutates: bool,
    op: F,
) -> Result<Option<T>, DesktopJournalError>
where
    F: FnOnce(&SigningIntentJournal) -> Result<T, JournalError>,
{
    if !create_if_missing && !path.exists() {
        let key = canonical_cache_key(path);
        evict_missing_entries(&key);
        return Ok(None);
    }
    if create_if_missing {
        ensure_parent_dir(path)?;
    }

    let key = canonical_cache_key(path);
    let slot_arc = {
        let mut cache = JOURNAL_CACHE.lock();
        Arc::clone(cache.entry(key.clone()).or_insert_with(|| {
            Arc::new(CachedSlot {
                slot: Mutex::new(None),
            })
        }))
    };

    let mut slot = slot_arc.slot.lock();
    if !create_if_missing && !path.exists() {
        *slot = None;
        drop(slot);
        evict_missing_entries(&key);
        return Ok(None);
    }

    let current_id = file_identity(path);
    let reuse_existing = matches!(
        (&*slot, current_id),
        (Some(existing), Some(cur)) if existing.identity == Some(cur)
    );
    if !reuse_existing {
        // Drop the sole owned `SigningIntentJournal` BEFORE reopening so the old `redb` lock
        // releases cleanly even on same-inode in-place replacement.
        *slot = None;
        let journal = SigningIntentJournal::open(path)?;
        let opened_id = file_identity(path);
        *slot = Some(OpenJournal {
            identity: opened_id,
            journal,
        });
    }

    let Some(open) = slot.as_mut() else {
        return Err(DesktopJournalError::Core(JournalError::Storage(
            String::from("signing journal handle unavailable"),
        )));
    };
    let result = op(&open.journal);
    if mutates && result.is_ok() {
        // Refresh cached identity while still holding the per-path lock so our own write never
        // triggers a false stale-file reopen on the next call.
        open.identity = file_identity(path);
    }
    Ok(Some(result?))
}

#[cfg(test)]
fn evict_cached_journal(path: &Path) {
    let key = canonical_cache_key(path);
    let removed = {
        let mut cache = JOURNAL_CACHE.lock();
        cache.remove(&key)
    };
    if let Some(slot_arc) = removed {
        let mut guard = slot_arc.slot.lock();
        *guard = None;
    }
}

/// Load all unresolved signing intents from the durable `redb` journal for boot-time recovery.
///
/// Returns an empty list if the journal file does not yet exist. Reuses the process-wide cached
/// [`SigningIntentJournal`] handle so repeated reads issue zero `fdatasync` calls.
pub fn load_pending_intents(path: &Path) -> Result<Vec<SigningIntentRecord>, DesktopJournalError> {
    Ok(with_cached_journal(
        path,
        false,
        false,
        SigningIntentJournal::list_pending_intents,
    )?
    .unwrap_or_default())
}

/// Atomically persist a newly prepared unsigned signing intent (`Durability::Immediate`).
///
/// Fails closed if another unresolved intent already holds `(chain_id, submitter, nonce)`.
pub fn persist_prepared_intent(
    path: &Path,
    record: SigningIntentRecord,
) -> Result<SigningIntentRecord, DesktopJournalError> {
    let Some(persisted) =
        with_cached_journal(path, true, true, |journal| journal.record_prepared(record))?
    else {
        return Err(DesktopJournalError::Core(JournalError::Storage(
            String::from("signing journal handle unavailable"),
        )));
    };
    Ok(persisted)
}

/// Persist transition `Prepared -> HandedOffToExternalWallet` with `Durability::Immediate`.
pub fn persist_handoff_launched(
    path: &Path,
    intent_id: &str,
    now_unix_ms: u64,
) -> Result<SigningIntentRecord, DesktopJournalError> {
    let Some(updated) = with_cached_journal(path, true, true, |journal| {
        journal.record_handoff(intent_id, now_unix_ms)
    })?
    else {
        return Err(DesktopJournalError::Core(JournalError::Storage(
            String::from("signing journal handle unavailable"),
        )));
    };
    Ok(updated)
}

/// Persist an on-chain nonce reconciliation outcome with `Durability::Immediate`.
pub fn persist_reconciliation(
    path: &Path,
    intent_id: &str,
    observation: &NonceObservation,
) -> Result<(SigningIntentRecord, ReconciliationOutcome), DesktopJournalError> {
    let Some(reconciled) = with_cached_journal(path, true, true, |journal| {
        journal.reconcile_nonce_observation(intent_id, observation)
    })?
    else {
        return Err(DesktopJournalError::Core(JournalError::Storage(
            String::from("signing journal handle unavailable"),
        )));
    };
    Ok(reconciled)
}

#[cfg(test)]
mod tests {
    use hpm_app_core::ExternalSignerTransport;
    use hpm_app_core::fixtures::{
        DEMO_CLEAN_APPROVAL_DIGEST, DEMO_CLEAN_EXECUTION_ID, DEMO_HOLDER_ADDRESS,
        DEMO_SUBMITTER_ADDRESS,
    };
    use hpm_app_core::signing_journal::{
        AccountNonceObservation, NonceObservation, ObservedOnChainTx, SigningIntentStatus,
        WalletFeedback,
    };

    use super::*;

    fn sample_record(intent_id: &str, nonce: u64) -> SigningIntentRecord {
        SigningIntentRecord {
            intent_id: intent_id.to_owned(),
            run_id: "plan_journal_test".to_owned(),
            execution_id: DEMO_CLEAN_EXECUTION_ID.to_owned(),
            approval_digest: DEMO_CLEAN_APPROVAL_DIGEST.to_owned(),
            approval_digest_short: "bc8299".to_owned(),
            chain_id: 8453,
            holder: DEMO_HOLDER_ADDRESS.to_owned(),
            submitter: DEMO_SUBMITTER_ADDRESS.to_owned(),
            nonce,
            safe_tx_hash: None,
            expected_calldata_keccak:
                "0x1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            max_fee_ceiling_wei: "5000000000000000".to_owned(),
            gas_ceiling: 420_000,
            transport: ExternalSignerTransport::WalletConnectV2,
            wallet_name: "Rabby".to_owned(),
            exported_at_block: 54_218_400,
            created_at_unix_ms: 1_795_876_200_000,
            updated_at_unix_ms: 1_795_876_200_000,
            expires_at_unix_ms: 1_795_876_320_000,
            status: SigningIntentStatus::Prepared,
            observed_tx_hash: None,
            last_note: None,
        }
    }

    #[test]
    fn durable_redb_journal_roundtrip_blocks_double_broadcast_and_reconciles() {
        let dir =
            std::env::temp_dir().join(format!("hpm-desktop-journal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let db_path = dir.join("signing_intents.redb");

        assert_eq!(
            load_pending_intents(&db_path)
                .expect("missing file yields empty")
                .len(),
            0
        );

        let persisted = persist_prepared_intent(&db_path, sample_record("intent_0001_bc8299", 12))
            .expect("persist prepared");
        assert_eq!(persisted.status, SigningIntentStatus::Prepared);

        // Same (chain, submitter, nonce) must fail closed against double-broadcast!
        let dup_err = persist_prepared_intent(&db_path, sample_record("intent_0002_bc8299", 12))
            .expect_err("duplicate active nonce must be rejected");
        assert!(dup_err.to_string().contains("double-broadcast blocked"));

        // Mark handed off and simulate fresh cold boot recovery.
        let handed = persist_handoff_launched(&db_path, "intent_0001_bc8299", 1_795_876_205_000)
            .expect("record handoff");
        assert_eq!(
            handed.status,
            SigningIntentStatus::HandedOffToExternalWallet
        );

        let recovered = load_pending_intents(&db_path).expect("reload pending intents");
        assert_eq!(recovered.len(), 1);
        assert_eq!(
            recovered.first().map(|r| r.intent_id.as_str()),
            Some("intent_0001_bc8299")
        );

        // Reconcile matching on-chain tx -> terminal BroadcastConfirmed, no longer pending on boot!
        let obs = NonceObservation {
            now_unix_ms: 1_795_876_220_000,
            account: AccountNonceObservation::Eoa {
                pending_nonce: 13,
                tx_at_leased_nonce: Some(ObservedOnChainTx {
                    tx_hash: "0x2222222222222222222222222222222222222222222222222222222222222222"
                        .to_owned(),
                    calldata_keccak:
                        "0x1111111111111111111111111111111111111111111111111111111111111111"
                            .to_owned(),
                }),
            },
            wallet_feedback: WalletFeedback::None,
        };
        let (reconciled, outcome) =
            persist_reconciliation(&db_path, "intent_0001_bc8299", &obs).expect("reconcile");
        assert_eq!(reconciled.status, SigningIntentStatus::BroadcastConfirmed);
        assert!(matches!(
            outcome,
            ReconciliationOutcome::AttachedExistingBroadcast { .. }
        ));
        assert_eq!(
            load_pending_intents(&db_path)
                .expect("reload after confirm")
                .len(),
            0
        );

        evict_cached_journal(&db_path);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cached_journal_never_serves_stale_handle_across_delete_rename_copy_symlink_and_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "hpm-desktop-journal-lifecycle-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        let db_path = dir.join("signing_intents.redb");
        let replacement_path = dir.join("replacement.redb");
        let backup_path = dir.join("backup_larger.redb");

        // 1. Create and populate initial journal at `db_path` (warms process-wide cache).
        let _ = persist_prepared_intent(&db_path, sample_record("intent_orig_1", 10))
            .expect("persist original");
        assert_eq!(
            load_pending_intents(&db_path)
                .expect("load original")
                .iter()
                .map(|r| r.intent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["intent_orig_1"]
        );

        // 2. Delete the file on disk: must evict stale handle and report zero pending intents.
        fs::remove_file(&db_path).expect("remove db_path");
        assert_eq!(
            load_pending_intents(&db_path)
                .expect("load after delete")
                .len(),
            0
        );

        // 3. Re-create at the same path via `persist_prepared_intent` (new inode).
        let _ = persist_prepared_intent(&db_path, sample_record("intent_recreated_2", 20))
            .expect("persist recreated");
        assert_eq!(
            load_pending_intents(&db_path)
                .expect("load recreated")
                .iter()
                .map(|r| r.intent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["intent_recreated_2"]
        );

        // 4. Replace `db_path` atomically via `fs::rename` (new inode at exact same path).
        {
            let rep = SigningIntentJournal::open(&replacement_path).expect("open replacement");
            let _ = rep
                .record_prepared(sample_record("intent_renamed_3", 30))
                .expect("record renamed");
        }
        fs::rename(&replacement_path, &db_path).expect("atomic rename over db_path");
        let after_rename = load_pending_intents(&db_path).expect("load after rename");
        assert_eq!(
            after_rename
                .iter()
                .map(|r| r.intent_id.as_str())
                .collect::<Vec<_>>(),
            vec!["intent_renamed_3"]
        );

        // 5. Unlink + copy backup over `db_path` (new inode, simulating restore from backup while
        //    the prior cached handle is still held in memory).
        {
            let backup = SigningIntentJournal::open(&backup_path).expect("open backup");
            for idx in 0..40u64 {
                let _ = backup
                    .record_prepared(sample_record(&format!("intent_backup_{idx:02}"), 100 + idx))
                    .expect("record backup intent");
            }
        }
        fs::remove_file(&db_path).expect("unlink before restore");
        let _ = fs::copy(&backup_path, &db_path).expect("restore backup via fs::copy");
        let after_restore = load_pending_intents(&db_path).expect("load after restore");
        assert_eq!(after_restore.len(), 40);
        assert_eq!(
            after_restore.first().map(|r| r.intent_id.as_str()),
            Some("intent_backup_00")
        );

        // Double-broadcast protection must reflect the restored database, not the evicted one!
        assert!(persist_prepared_intent(&db_path, sample_record("dup_100", 100)).is_err());

        // 6. Process restart simulation: evict cached handle and reopen from disk.
        evict_cached_journal(&db_path);
        let after_restart = load_pending_intents(&db_path).expect("load after restart");
        assert_eq!(after_restart.len(), 40);
        assert!(persist_prepared_intent(&db_path, sample_record("dup_100_restart", 100)).is_err());

        // 7. Symlink retargeting on Unix must follow the new target, never serving the old target.
        #[cfg(unix)]
        {
            let link_path = dir.join("active_link.redb");
            let target_a = dir.join("target_a.redb");
            let target_b = dir.join("target_b.redb");
            {
                let ja = SigningIntentJournal::open(&target_a).expect("open target_a");
                let _ = ja
                    .record_prepared(sample_record("intent_sym_a", 701))
                    .expect("record a");
                let jb = SigningIntentJournal::open(&target_b).expect("open target_b");
                let _ = jb
                    .record_prepared(sample_record("intent_sym_b", 702))
                    .expect("record b");
            }
            std::os::unix::fs::symlink(&target_a, &link_path).expect("symlink a");
            assert_eq!(
                load_pending_intents(&link_path)
                    .expect("load link a")
                    .iter()
                    .map(|r| r.intent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["intent_sym_a"]
            );
            fs::remove_file(&link_path).expect("remove symlink a");
            std::os::unix::fs::symlink(&target_b, &link_path).expect("symlink b");
            assert_eq!(
                load_pending_intents(&link_path)
                    .expect("load link b")
                    .iter()
                    .map(|r| r.intent_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["intent_sym_b"]
            );
            evict_cached_journal(&target_a);
            evict_cached_journal(&target_b);
        }

        evict_cached_journal(&db_path);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cached_journal_concurrent_first_open_never_races_database_already_open() {
        let dir = std::env::temp_dir().join(format!(
            "hpm-desktop-journal-concurrency-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db_path = dir.join("concurrent.redb");

        let handles: Vec<_> = (0..6u64)
            .map(|idx| {
                let path = db_path.clone();
                std::thread::spawn(move || {
                    let rec = sample_record(&format!("concurrent_intent_{idx}"), 500 + idx);
                    persist_prepared_intent(&path, rec).expect("concurrent persist succeeds");
                    let _ = load_pending_intents(&path).expect("concurrent read succeeds");
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("worker panicked");
        }

        let all_pending = load_pending_intents(&db_path).expect("load all concurrent intents");
        assert_eq!(all_pending.len(), 6);

        evict_cached_journal(&db_path);
        let _ = fs::remove_dir_all(&dir);
    }
}

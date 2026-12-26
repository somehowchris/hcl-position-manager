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
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity;

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::metadata(path).ok()?;
    Some(FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[cfg(not(unix))]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    path.exists().then_some(FileIdentity)
}

#[derive(Debug)]
struct CachedJournal {
    identity: Option<FileIdentity>,
    journal: Arc<SigningIntentJournal>,
}

static JOURNAL_CACHE: Mutex<BTreeMap<PathBuf, CachedJournal>> = Mutex::new(BTreeMap::new());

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

fn open_cached_journal(
    path: &Path,
    create_if_missing: bool,
) -> Result<Option<Arc<SigningIntentJournal>>, DesktopJournalError> {
    if !create_if_missing && !path.exists() {
        let key = canonical_cache_key(path);
        let mut cache = JOURNAL_CACHE.lock();
        let _ = cache.remove(&key);
        return Ok(None);
    }
    if create_if_missing {
        ensure_parent_dir(path)?;
    }

    let key = canonical_cache_key(path);
    let current_id = file_identity(path);
    let mut cache = JOURNAL_CACHE.lock();
    if let Some(existing) = cache.get(&key)
        && current_id.is_some()
        && existing.identity == current_id
    {
        return Ok(Some(Arc::clone(&existing.journal)));
    }
    // Drop any stale handle BEFORE opening the replacement file so the old redb lock releases.
    let _ = cache.remove(&key);
    let journal = Arc::new(SigningIntentJournal::open(path)?);
    let opened_id = file_identity(path);
    let _ = cache.insert(
        key,
        CachedJournal {
            identity: opened_id,
            journal: Arc::clone(&journal),
        },
    );
    Ok(Some(journal))
}

#[cfg(test)]
fn evict_cached_journal(path: &Path) {
    let key = canonical_cache_key(path);
    let mut cache = JOURNAL_CACHE.lock();
    let _ = cache.remove(&key);
}

/// Load all unresolved signing intents from the durable `redb` journal for boot-time recovery.
///
/// Returns an empty list if the journal file does not yet exist. Reuses the process-wide cached
/// [`SigningIntentJournal`] handle so repeated reads issue zero `fdatasync` calls.
pub fn load_pending_intents(path: &Path) -> Result<Vec<SigningIntentRecord>, DesktopJournalError> {
    let Some(journal) = open_cached_journal(path, false)? else {
        return Ok(Vec::new());
    };
    Ok(journal.list_pending_intents()?)
}

/// Atomically persist a newly prepared unsigned signing intent (`Durability::Immediate`).
///
/// Fails closed if another unresolved intent already holds `(chain_id, submitter, nonce)`.
pub fn persist_prepared_intent(
    path: &Path,
    record: SigningIntentRecord,
) -> Result<SigningIntentRecord, DesktopJournalError> {
    let Some(journal) = open_cached_journal(path, true)? else {
        return Err(DesktopJournalError::Core(JournalError::Storage(
            String::from("signing journal handle unavailable"),
        )));
    };
    Ok(journal.record_prepared(record)?)
}

/// Persist transition `Prepared -> HandedOffToExternalWallet` with `Durability::Immediate`.
pub fn persist_handoff_launched(
    path: &Path,
    intent_id: &str,
    now_unix_ms: u64,
) -> Result<SigningIntentRecord, DesktopJournalError> {
    let Some(journal) = open_cached_journal(path, true)? else {
        return Err(DesktopJournalError::Core(JournalError::Storage(
            String::from("signing journal handle unavailable"),
        )));
    };
    Ok(journal.record_handoff(intent_id, now_unix_ms)?)
}

/// Persist an on-chain nonce reconciliation outcome with `Durability::Immediate`.
pub fn persist_reconciliation(
    path: &Path,
    intent_id: &str,
    observation: &NonceObservation,
) -> Result<(SigningIntentRecord, ReconciliationOutcome), DesktopJournalError> {
    let Some(journal) = open_cached_journal(path, true)? else {
        return Err(DesktopJournalError::Core(JournalError::Storage(
            String::from("signing journal handle unavailable"),
        )));
    };
    Ok(journal.reconcile_nonce_observation(intent_id, observation)?)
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
}

//! Opaque `UniFFI` handle wrapping durable `redb` `SigningIntentJournal` (`NAT-004`).

use std::sync::Arc;

use hpm_app_core::{NonceObservation, SigningIntentJournal, SigningIntentRecord};

use crate::error::HpmFfiError;
use crate::types::FfiReconciliationResult;

/// Thread-safe opaque `UniFFI` handle wrapping a durable `redb` (`Durability::Immediate`)
/// unsigned signing-intent journal (`NAT-004`, zero double-broadcast, zero key custody).
///
/// `SigningIntentJournal` wraps `redb::Database`, which is natively `Send + Sync`: readers run
/// lock-free over MVCC snapshots without blocking on in-flight `Durability::Immediate` fsync
/// commits, while write transactions remain strictly serialized by `redb`.
#[derive(Debug, uniffi::Object)]
pub struct HpmJournalHandle {
    journal: SigningIntentJournal,
}

#[uniffi::export]
impl HpmJournalHandle {
    /// Opens or creates a durable `redb` signing-intent journal at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalStorage`] if `redb` fails to open or initialize the database.
    #[uniffi::constructor]
    pub fn open(path: String) -> Result<Arc<Self>, HpmFfiError> {
        let journal = SigningIntentJournal::open(path)?;
        Ok(Arc::new(Self { journal }))
    }

    /// Persists a newly prepared unsigned `SigningIntentRecord` JSON with `Durability::Immediate`.
    ///
    /// Fails closed with [`HpmFfiError::DoubleBroadcastBlocked`] when any other intent for the same
    /// `(chain_id, submitter, nonce)` remains in a blocking state.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`], [`HpmFfiError::DoubleBroadcastBlocked`],
    /// [`HpmFfiError::JournalDuplicateIntent`], [`HpmFfiError::JournalInvalidRecord`], or
    /// [`HpmFfiError::JournalStorage`].
    pub fn record_prepared_json(&self, record_json: String) -> Result<String, HpmFfiError> {
        let record: SigningIntentRecord =
            serde_json::from_str(&record_json).map_err(|err| HpmFfiError::from_serde(&err))?;
        let saved = self.journal.record_prepared(record)?;
        serde_json::to_string(&saved).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Transitions a `Prepared` intent to `HandedOffToExternalWallet` with `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalNotFound`], [`HpmFfiError::JournalInvalidTransition`],
    /// [`HpmFfiError::JournalStorage`], or [`HpmFfiError::Serialization`].
    pub fn record_handoff(
        &self,
        intent_id: String,
        now_unix_ms: u64,
    ) -> Result<String, HpmFfiError> {
        let saved = self.journal.record_handoff(&intent_id, now_unix_ms)?;
        serde_json::to_string(&saved).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Records an external wallet rejection (`WalletRejected`); retries stay blocked until on-chain
    /// nonce reconciliation proves the nonce is strictly unused.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalNotFound`], [`HpmFfiError::JournalInvalidTransition`],
    /// [`HpmFfiError::JournalStorage`], or [`HpmFfiError::Serialization`].
    pub fn record_wallet_rejected(
        &self,
        intent_id: String,
        now_unix_ms: u64,
        reason: String,
    ) -> Result<String, HpmFfiError> {
        let saved = self
            .journal
            .record_wallet_rejected(&intent_id, now_unix_ms, &reason)?;
        serde_json::to_string(&saved).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Moves an active intent into `ReconcilingOnChain` (e.g. on foreground return / cold boot).
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalNotFound`], [`HpmFfiError::JournalInvalidTransition`],
    /// [`HpmFfiError::JournalStorage`], or [`HpmFfiError::Serialization`].
    pub fn begin_reconciliation(
        &self,
        intent_id: String,
        now_unix_ms: u64,
    ) -> Result<String, HpmFfiError> {
        let saved = self.journal.begin_reconciliation(&intent_id, now_unix_ms)?;
        serde_json::to_string(&saved).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Atomically evaluates a `NonceObservation` JSON payload and persists the reconciled state.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::Serialization`], [`HpmFfiError::JournalNotFound`], or
    /// [`HpmFfiError::JournalStorage`].
    pub fn reconcile_nonce_observation_json(
        &self,
        intent_id: String,
        observation_json: String,
    ) -> Result<FfiReconciliationResult, HpmFfiError> {
        let obs: NonceObservation =
            serde_json::from_str(&observation_json).map_err(|err| HpmFfiError::from_serde(&err))?;
        let (record, outcome) = self.journal.reconcile_nonce_observation(&intent_id, &obs)?;
        let allows_retry = outcome.allows_retry();
        let record_json =
            serde_json::to_string(&record).map_err(|err| HpmFfiError::from_serde(&err))?;
        let outcome_json =
            serde_json::to_string(&outcome).map_err(|err| HpmFfiError::from_serde(&err))?;
        Ok(FfiReconciliationResult {
            record_json,
            outcome_json,
            allows_retry,
        })
    }

    /// Records verified Safe multi-sig signature progress (`CollectingSignatures` / `ThresholdMet`)
    /// with `Durability::Immediate`.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalNotFound`], [`HpmFfiError::JournalInvalidTransition`],
    /// [`HpmFfiError::JournalInvalidRecord`], [`HpmFfiError::JournalStorage`], or
    /// [`HpmFfiError::Serialization`].
    pub fn record_multisig_progress(
        &self,
        intent_id: String,
        signed_count: u8,
        threshold: u8,
        shelf_life_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Result<String, HpmFfiError> {
        let saved = self.journal.record_multisig_progress(
            &intent_id,
            signed_count,
            threshold,
            shelf_life_unix_ms,
            now_unix_ms,
        )?;
        serde_json::to_string(&saved).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Marks an intent explicitly `Expired` (refused if already `BroadcastConfirmed`).
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalNotFound`], [`HpmFfiError::JournalInvalidTransition`],
    /// [`HpmFfiError::JournalStorage`], or [`HpmFfiError::Serialization`].
    pub fn mark_expired(
        &self,
        intent_id: String,
        now_unix_ms: u64,
        reason: String,
    ) -> Result<String, HpmFfiError> {
        let saved = self
            .journal
            .mark_expired(&intent_id, now_unix_ms, &reason)?;
        serde_json::to_string(&saved).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Asserts fail-closed that `intent_id` is in `AbandonedSafeToRetry`.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::DoubleBroadcastBlocked`] for any unverified or confirmed state,
    /// [`HpmFfiError::JournalNotFound`] if missing, or [`HpmFfiError::JournalStorage`].
    pub fn assert_safe_to_retry(&self, intent_id: String) -> Result<(), HpmFfiError> {
        self.journal.assert_safe_to_retry(&intent_id)?;
        Ok(())
    }

    /// Fetches a single serialized `SigningIntentRecord` JSON by `intent_id`, or `None` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalStorage`] or [`HpmFfiError::Serialization`].
    pub fn get_intent_json(&self, intent_id: String) -> Result<Option<String>, HpmFfiError> {
        Ok(self.journal.get_intent_raw_json(&intent_id)?)
    }

    /// Lists all non-terminal pending `SigningIntentRecord` entries as a compact JSON array.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalStorage`] or [`HpmFfiError::Serialization`].
    pub fn list_pending_intents_json(&self) -> Result<String, HpmFfiError> {
        Ok(self.journal.list_pending_intents_raw_json()?)
    }

    /// Lists all persisted `SigningIntentRecord` entries deterministically as a compact JSON array.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalStorage`] or [`HpmFfiError::Serialization`].
    pub fn list_all_intents_json(&self) -> Result<String, HpmFfiError> {
        Ok(self.journal.list_all_intents_raw_json()?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};

    use hpm_app_core::{
        ExternalSignerTransport, SigningIntentJournal, SigningIntentRecord, SigningIntentStatus,
    };

    use super::HpmJournalHandle;
    use crate::error::HpmFfiError;

    fn make_record(intent_id: &str, nonce: u64, created_at_unix_ms: u64) -> SigningIntentRecord {
        SigningIntentRecord {
            intent_id: String::from(intent_id),
            run_id: String::from("run-parity"),
            execution_id: format!("0x{:064x}", nonce.saturating_add(1)),
            approval_digest: String::from(
                "0x0123456789abcdef0123456789abcdef0123456789abcdef012345678939b4f2",
            ),
            approval_digest_short: String::from("39b4f2"),
            chain_id: 8453,
            holder: String::from("0x1111111111111111111111111111111111111111"),
            submitter: String::from("0x2222222222222222222222222222222222222222"),
            nonce,
            safe_tx_hash: (nonce.checked_rem(2) == Some(0))
                .then(|| format!("0x{:064x}", nonce.saturating_add(1000))),
            expected_calldata_keccak: String::from(
                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            max_fee_ceiling_wei: String::from("5000000000000000"),
            gas_ceiling: 350_000,
            transport: ExternalSignerTransport::WalletConnectV2,
            wallet_name: String::from("Safe Mobile"),
            exported_at_block: 24_000_000u64.saturating_add(nonce),
            created_at_unix_ms,
            updated_at_unix_ms: created_at_unix_ms,
            expires_at_unix_ms: created_at_unix_ms.saturating_add(300_000),
            status: SigningIntentStatus::Prepared,
            observed_tx_hash: None,
            last_note: None,
        }
    }

    #[test]
    fn raw_json_reads_handle_empty_and_all_terminal_journals() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let db_path = dir.path().join("empty.redb");
        let db_str = db_path
            .to_str()
            .ok_or_else(|| String::from("non-utf8 tempdir path"))?;
        let handle = HpmJournalHandle::open(String::from(db_str))
            .map_err(|e| format!("open handle: {e}"))?;
        if handle
            .get_intent_json(String::from("missing"))
            .map_err(|e| format!("get missing: {e}"))?
            .is_some()
        {
            return Err(String::from("missing intent must return None"));
        }
        if handle
            .list_all_intents_json()
            .map_err(|e| format!("list all empty: {e}"))?
            != "[]"
        {
            return Err(String::from("empty list_all_intents_json must return []"));
        }
        if handle
            .list_pending_intents_json()
            .map_err(|e| format!("list pending empty: {e}"))?
            != "[]"
        {
            return Err(String::from(
                "empty list_pending_intents_json must return []",
            ));
        }

        let rec = make_record("intent-only", 1, 1_795_876_200_100);
        let json = serde_json::to_string(&rec).map_err(|e| format!("encode: {e}"))?;
        let _ = handle
            .record_prepared_json(json)
            .map_err(|e| format!("record: {e}"))?;
        let _ = handle
            .mark_expired(
                String::from("intent-only"),
                1_795_876_200_900,
                String::from("done"),
            )
            .map_err(|e| format!("expire: {e}"))?;
        if handle
            .list_pending_intents_json()
            .map_err(|e| format!("list pending all terminal: {e}"))?
            != "[]"
        {
            return Err(String::from(
                "all-terminal journal must return [] for list_pending_intents_json",
            ));
        }
        Ok(())
    }

    #[test]
    fn raw_json_reads_match_roundtrip_serialization_byte_for_byte() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let db_path = dir.path().join("parity.redb");
        let db_str = db_path
            .to_str()
            .ok_or_else(|| String::from("non-utf8 tempdir path"))?;
        let handle = HpmJournalHandle::open(String::from(db_str))
            .map_err(|e| format!("open handle: {e}"))?;

        // Seed mixed timestamps, tied timestamps, escaped JSON intent_id, and terminal rows.
        let specs = [
            ("intent-z", 1, 1_795_876_200_300u64, false),
            ("intent-a", 2, 1_795_876_200_100u64, true),
            ("intent-b", 3, 1_795_876_200_100u64, false),
            ("intent-\"escaped\"\\id", 4, 1_795_876_200_100u64, true),
            ("intent-mid", 5, 1_795_876_200_200u64, false),
        ];
        for (id, nonce, ts, expire) in specs {
            let rec = make_record(id, nonce, ts);
            let json = serde_json::to_string(&rec).map_err(|e| format!("encode: {e}"))?;
            let _ = handle
                .record_prepared_json(json)
                .map_err(|e| format!("record {id}: {e}"))?;
            if expire {
                let _ = handle
                    .mark_expired(
                        String::from(id),
                        ts.saturating_add(500),
                        String::from("ttl"),
                    )
                    .map_err(|e| format!("expire {id}: {e}"))?;
            }
        }

        let got_all = handle
            .list_all_intents_json()
            .map_err(|e| format!("list_all_intents_json: {e}"))?;
        let got_pending = handle
            .list_pending_intents_json()
            .map_err(|e| format!("list_pending_intents_json: {e}"))?;
        let got_single = handle
            .get_intent_json(String::from("intent-\"escaped\"\\id"))
            .map_err(|e| format!("get_intent_json: {e}"))?;
        drop(handle);

        let core = SigningIntentJournal::open(db_str).map_err(|e| format!("open core: {e}"))?;
        let exp_all = serde_json::to_string(
            &core
                .list_all_intents()
                .map_err(|e| format!("core list_all: {e}"))?,
        )
        .map_err(|e| format!("encode exp_all: {e}"))?;
        let exp_pending = serde_json::to_string(
            &core
                .list_pending_intents()
                .map_err(|e| format!("core list_pending: {e}"))?,
        )
        .map_err(|e| format!("encode exp_pending: {e}"))?;
        let exp_single = core
            .get_intent("intent-\"escaped\"\\id")
            .map_err(|e| format!("core get: {e}"))?
            .map(|r| serde_json::to_string(&r))
            .transpose()
            .map_err(|e| format!("encode exp_single: {e}"))?;

        if got_all != exp_all {
            return Err(format!(
                "list_all byte mismatch:\ngot={got_all}\nexp={exp_all}"
            ));
        }
        if got_pending != exp_pending {
            return Err(format!(
                "list_pending byte mismatch:\ngot={got_pending}\nexp={exp_pending}"
            ));
        }
        if got_single != exp_single {
            return Err(format!(
                "get_intent byte mismatch:\ngot={got_single:?}\nexp={exp_single:?}"
            ));
        }
        Ok(())
    }

    #[test]
    fn concurrent_mvcc_readers_see_consistent_snapshots_during_immediate_writes()
    -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let db_path = dir.path().join("mvcc.redb");
        let db_str = db_path
            .to_str()
            .ok_or_else(|| String::from("non-utf8 tempdir path"))?;
        let handle = HpmJournalHandle::open(String::from(db_str))
            .map_err(|e| format!("open handle: {e}"))?;

        let seed = make_record("seed-0", 1, 1_795_876_200_000);
        let seed_json = serde_json::to_string(&seed).map_err(|e| format!("encode seed: {e}"))?;
        let _ = handle
            .record_prepared_json(seed_json)
            .map_err(|e| format!("record seed: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(5));
        let mut readers = Vec::with_capacity(4);
        for _ in 0u8..4 {
            let h = Arc::clone(&handle);
            let b = Arc::clone(&barrier);
            let s = Arc::clone(&stop);
            readers.push(std::thread::spawn(move || -> Result<usize, String> {
                let _ = b.wait();
                let mut count = 0usize;
                while !s.load(Ordering::Acquire) {
                    let one = h
                        .get_intent_json(String::from("seed-0"))
                        .map_err(|e| format!("get_intent: {e}"))?;
                    if one.is_none() {
                        return Err(String::from("seed-0 disappeared during concurrent read"));
                    }
                    let all_raw = h
                        .list_all_intents_json()
                        .map_err(|e| format!("list_all: {e}"))?;
                    let parsed: Vec<SigningIntentRecord> = serde_json::from_str(&all_raw)
                        .map_err(|e| format!("parse list_all: {e}"))?;
                    if parsed.is_empty() {
                        return Err(String::from("list_all returned empty snapshot"));
                    }
                    count = count.saturating_add(1);
                }
                Ok(count)
            }));
        }

        let _ = barrier.wait();
        for w in 0u64..16 {
            let id = format!("writer-{w}");
            let rec = make_record(
                &id,
                100u64.saturating_add(w),
                1_795_876_300_000u64.saturating_add(w),
            );
            let json = serde_json::to_string(&rec).map_err(|e| format!("encode {id}: {e}"))?;
            let _ = handle
                .record_prepared_json(json)
                .map_err(|e| format!("record {id}: {e}"))?;
            if w.checked_rem(2) == Some(0) {
                let _ = handle
                    .mark_expired(
                        id,
                        1_795_876_400_000u64.saturating_add(w),
                        String::from("done"),
                    )
                    .map_err(|e| format!("expire: {e}"))?;
            }
        }
        stop.store(true, Ordering::Release);

        for r in readers {
            let _ = r
                .join()
                .map_err(|_| String::from("reader thread panicked"))??;
        }

        let final_all: Vec<SigningIntentRecord> = serde_json::from_str(
            &handle
                .list_all_intents_json()
                .map_err(|e| format!("final list_all: {e}"))?,
        )
        .map_err(|e| format!("parse final list_all: {e}"))?;
        if final_all.len() != 17 {
            return Err(format!("expected 17 rows, got {}", final_all.len()));
        }
        Ok(())
    }

    #[test]
    fn concurrent_same_nonce_writes_fail_closed_single_winner() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let db_path = dir.path().join("race.redb");
        let db_str = db_path
            .to_str()
            .ok_or_else(|| String::from("non-utf8 tempdir path"))?;
        let handle = HpmJournalHandle::open(String::from(db_str))
            .map_err(|e| format!("open handle: {e}"))?;

        let barrier = Arc::new(Barrier::new(4));
        let mut workers = Vec::with_capacity(4);
        for tid in 0u64..4 {
            let h = Arc::clone(&handle);
            let b = Arc::clone(&barrier);
            let rec = make_record(
                &format!("race-intent-{tid}"),
                777,
                1_795_876_500_000u64.saturating_add(tid),
            );
            let json = serde_json::to_string(&rec).map_err(|e| format!("encode: {e}"))?;
            workers.push(std::thread::spawn(move || {
                let _ = b.wait();
                h.record_prepared_json(json)
            }));
        }

        let mut winners = 0u8;
        let mut blocked = 0u8;
        for w in workers {
            let res = w
                .join()
                .map_err(|_| String::from("worker thread panicked"))?;
            match res {
                Ok(_) => winners = winners.saturating_add(1),
                Err(HpmFfiError::DoubleBroadcastBlocked { .. }) => {
                    blocked = blocked.saturating_add(1);
                }
                Err(other) => return Err(format!("unexpected error on nonce race: {other}")),
            }
        }
        if winners != 1 || blocked != 3 {
            return Err(format!(
                "expected 1 winner + 3 DoubleBroadcastBlocked, got winners={winners} blocked={blocked}"
            ));
        }
        Ok(())
    }
}

//! Opaque `UniFFI` handle wrapping durable `redb` `SigningIntentJournal` (`NAT-004`).

use std::sync::Arc;

use hpm_app_core::{NonceObservation, SigningIntentJournal, SigningIntentRecord};
use parking_lot::Mutex;

use crate::error::HpmFfiError;
use crate::types::FfiReconciliationResult;

/// Thread-safe opaque `UniFFI` handle wrapping a durable `redb` (`Durability::Immediate`)
/// unsigned signing-intent journal (`NAT-004`, zero double-broadcast, zero key custody).
#[derive(Debug, uniffi::Object)]
pub struct HpmJournalHandle {
    journal: Mutex<SigningIntentJournal>,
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
        Ok(Arc::new(Self {
            journal: Mutex::new(journal),
        }))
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
        let saved = self.journal.lock().record_prepared(record)?;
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
        let saved = self
            .journal
            .lock()
            .record_handoff(&intent_id, now_unix_ms)?;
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
            .lock()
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
        let saved = self
            .journal
            .lock()
            .begin_reconciliation(&intent_id, now_unix_ms)?;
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
        let (record, outcome) = self
            .journal
            .lock()
            .reconcile_nonce_observation(&intent_id, &obs)?;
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
        let saved = self.journal.lock().record_multisig_progress(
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
            .lock()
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
        self.journal.lock().assert_safe_to_retry(&intent_id)?;
        Ok(())
    }

    /// Fetches a single serialized `SigningIntentRecord` JSON by `intent_id`, or `None` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalStorage`] or [`HpmFfiError::Serialization`].
    pub fn get_intent_json(&self, intent_id: String) -> Result<Option<String>, HpmFfiError> {
        let maybe = self.journal.lock().get_intent(&intent_id)?;
        maybe
            .map(|rec| serde_json::to_string(&rec).map_err(|err| HpmFfiError::from_serde(&err)))
            .transpose()
    }

    /// Lists all non-terminal pending `SigningIntentRecord` entries as a compact JSON array.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalStorage`] or [`HpmFfiError::Serialization`].
    pub fn list_pending_intents_json(&self) -> Result<String, HpmFfiError> {
        let items = self.journal.lock().list_pending_intents()?;
        serde_json::to_string(&items).map_err(|err| HpmFfiError::from_serde(&err))
    }

    /// Lists all persisted `SigningIntentRecord` entries deterministically as a compact JSON array.
    ///
    /// # Errors
    ///
    /// Returns [`HpmFfiError::JournalStorage`] or [`HpmFfiError::Serialization`].
    pub fn list_all_intents_json(&self) -> Result<String, HpmFfiError> {
        let items = self.journal.lock().list_all_intents()?;
        serde_json::to_string(&items).map_err(|err| HpmFfiError::from_serde(&err))
    }
}

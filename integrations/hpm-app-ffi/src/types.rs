//! `UniFFI` records and callback interfaces shared across Swift and Kotlin bindings.

/// Result returned synchronously by [`crate::HpmCoreHandle::dispatch_json`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDispatchResult {
    /// New monotonic global `ViewModelSnapshot.revision`.
    pub revision: u64,
    /// Raw 10-bit `DirtySlices` bitmask (`bit 0` = `review` .. `bit 9` = `shell`).
    pub dirty_mask: u16,
    /// Compact JSON array of dirty canonical `snake_case` slice names (e.g. `["review","shell"]`).
    pub dirty_slices_json: String,
    /// Compact JSON array of typed `AppEffect` values emitted by the pure reducer.
    pub effects_json: String,
}

/// Minimal wakeup notification delivered to [`RevisionListener::on_revision`].
///
/// Payloads are intentionally omitted so foreign shells pull only dirty slices by revision,
/// eliminating callback re-entrancy races and unnecessary marshaling (`ADR-031 §3`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRevisionEvent {
    /// New monotonic global `ViewModelSnapshot.revision`.
    pub revision: u64,
    /// Raw 10-bit `DirtySlices` bitmask (`bit 0` = `review` .. `bit 9` = `shell`).
    pub dirty_mask: u16,
    /// Compact JSON array of dirty canonical `snake_case` slice names.
    pub dirty_slices_json: String,
}

/// Result returned by [`crate::HpmJournalHandle::reconcile_nonce_observation_json`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiReconciliationResult {
    /// Updated serialized `SigningIntentRecord` JSON persisted with `Durability::Immediate`.
    pub record_json: String,
    /// Serialized `ReconciliationOutcome` JSON (`{"outcome":"...", ...}`).
    pub outcome_json: String,
    /// `true` strictly when on-chain nonce/log verification proved a retry cannot double-broadcast.
    pub allows_retry: bool,
}

/// Foreign-language revision listener for waking Swift `actor` / Kotlin `StateFlow` loops.
///
/// Confined strictly inside the excluded `integrations/hpm-app-ffi` boundary (`ADR-031 §3`).
#[uniffi::export(callback_interface)]
pub trait RevisionListener: Send + Sync {
    /// Invoked after `AppCore::dispatch` commits a transition with all Rust mutexes unlocked.
    fn on_revision(&self, event: FfiRevisionEvent);
}

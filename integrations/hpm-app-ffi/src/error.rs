//! Typed `UniFFI` error surface preserving stable HPM diagnostic & policy error codes.

use hpm_app_core::{JournalError, LinkError, NotifyError, WatchError};

mod def {
    #![expect(
        clippy::disallowed_types,
        reason = "uniffi::Error derive emits sibling impls referencing uniffi_core's internal anyhow::Error re-export"
    )]

    use thiserror::Error;

    /// Closed, typed FFI error enum exported to Swift (`HpmFfiError`) and Kotlin (`HpmFfiException`).
    ///
    /// Every variant preserves deterministic HPM error identifiers (`E8100`, `E8101`,
    /// `WatchSnapshotTooLarge`, `DoubleBroadcastBlocked`, `InvalidCommand`, etc.).
    #[derive(Debug, Error, PartialEq, Eq, uniffi::Error)]
    pub enum HpmFfiError {
        /// Failed parsing startup/fixture configuration JSON.
        #[error("[HPM-FFI-CONFIG] invalid configuration JSON: {detail}")]
        InvalidConfig {
            /// Human-readable parse error detail.
            detail: String,
        },
        /// Failed parsing an `AppCommand` JSON payload passed to `dispatch_json`.
        #[error("[HPM-FFI-CMD] invalid command JSON: {detail}")]
        InvalidCommand {
            /// Human-readable parse error detail.
            detail: String,
        },
        /// Requested coarse slice name does not match any of the 10 canonical `snake_case` slices.
        #[error(
            "[HPM-FFI-SLICE] unknown slice `{slice_name}` (expected one of: review, rail_map, strata, fleet, history, score, sentinel, saga, signing_handoff, shell)"
        )]
        UnknownSlice {
            /// Caller-supplied unrecognized slice identifier.
            slice_name: String,
        },
        /// Failed serializing or deserializing a JSON DTO across the FFI boundary.
        #[error("[HPM-FFI-CODEC] JSON codec error: {detail}")]
        Serialization {
            /// Human-readable `serde_json` error detail.
            detail: String,
        },
        /// Serialized `WatchSnapshotV1` exceeded the hard `16,384`-byte wire ceiling (`NAT-007`).
        #[error(
            "[HPM-WATCH-SIZE] WatchSnapshotV1 size {actual_bytes} bytes exceeds hard cap of {max_bytes} bytes"
        )]
        WatchSnapshotTooLarge {
            /// Actual serialized byte count.
            actual_bytes: u64,
            /// Hard wire cap (`16_384`).
            max_bytes: u64,
        },
        /// Watch companion codec, frame integrity, or capability error (`NAT-007`).
        #[error("[HPM-WATCH] {detail}")]
        WatchError {
            /// Underlying `WatchError` description.
            detail: String,
        },
        /// Retry or duplicate export refused fail-closed to guarantee zero double-broadcast (`NAT-004`).
        #[error(
            "[HPM-JOURNAL-DOUBLE-BROADCAST] double-broadcast blocked for intent `{intent_id}`: {reason}"
        )]
        DoubleBroadcastBlocked {
            /// Blocking `SigningIntentRecord` identifier.
            intent_id: String,
            /// Fail-closed explanation requiring on-chain reconciliation.
            reason: String,
        },
        /// Requested `intent_id` was not found in the durable `redb` journal.
        #[error("[HPM-JOURNAL-NOT-FOUND] signing intent `{intent_id}` not found")]
        JournalNotFound {
            /// Missing intent identifier.
            intent_id: String,
        },
        /// Attempted to record a duplicate `intent_id` in the durable `redb` journal.
        #[error("[HPM-JOURNAL-DUPLICATE] signing intent `{intent_id}` already exists")]
        JournalDuplicateIntent {
            /// Conflicting intent identifier.
            intent_id: String,
        },
        /// Illegal `SigningIntentStatus` state machine transition refused fail-closed.
        #[error(
            "[HPM-JOURNAL-TRANSITION] invalid signing intent transition from `{from}` to `{to}`"
        )]
        JournalInvalidTransition {
            /// Existing persisted status.
            from: String,
            /// Rejected target status.
            to: String,
        },
        /// Supplied `SigningIntentRecord` failed basic sanity validation.
        #[error("[HPM-JOURNAL-RECORD] invalid signing intent record: {detail}")]
        JournalInvalidRecord {
            /// Validation failure detail.
            detail: String,
        },
        /// Underlying `redb` I/O, fsync durability, or row codec error.
        #[error("[HPM-JOURNAL-IO] signing intent journal storage error: {detail}")]
        JournalStorage {
            /// Storage failure detail.
            detail: String,
        },
        /// `HPM-LINK/1` integrity, tamper, key length, replay, SAS, or `approval_digest` failure (`E8100`).
        #[error("[E8100] {detail}")]
        E8100 {
            /// Stable diagnostic code (`"E8100"`).
            code: String,
            /// Fail-closed verification error detail.
            detail: String,
        },
        /// `HPM-LINK/1` handshake or handoff exceeded expiration timestamp (`E8101`).
        #[error("[E8101] {detail}")]
        E8101 {
            /// Stable diagnostic code (`"E8101"`).
            code: String,
            /// Expiration detail.
            detail: String,
        },
        /// Zero-PII push notification envelope validation rejected cleartext address/amount (`NAT-008`).
        #[error("[HPM-NOTIFY-PII] {detail}")]
        ZeroPiiViolation {
            /// Underlying `NotifyError` description.
            detail: String,
        },
        /// Caller-supplied fixed-length byte array or argument had invalid length/format.
        #[error("[HPM-FFI-ARG] {detail}")]
        InvalidArgument {
            /// Argument validation detail.
            detail: String,
        },
    }
}

pub use def::HpmFfiError;

impl HpmFfiError {
    /// Returns the canonical stable error code string for telemetry-free logging and tests.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "HPM-FFI-CONFIG",
            Self::InvalidCommand { .. } => "HPM-FFI-CMD",
            Self::UnknownSlice { .. } => "HPM-FFI-SLICE",
            Self::Serialization { .. } => "HPM-FFI-CODEC",
            Self::WatchSnapshotTooLarge { .. } => "HPM-WATCH-SIZE",
            Self::WatchError { .. } => "HPM-WATCH",
            Self::DoubleBroadcastBlocked { .. } => "HPM-JOURNAL-DOUBLE-BROADCAST",
            Self::JournalNotFound { .. } => "HPM-JOURNAL-NOT-FOUND",
            Self::JournalDuplicateIntent { .. } => "HPM-JOURNAL-DUPLICATE",
            Self::JournalInvalidTransition { .. } => "HPM-JOURNAL-TRANSITION",
            Self::JournalInvalidRecord { .. } => "HPM-JOURNAL-RECORD",
            Self::JournalStorage { .. } => "HPM-JOURNAL-IO",
            Self::E8100 { .. } => "E8100",
            Self::E8101 { .. } => "E8101",
            Self::ZeroPiiViolation { .. } => "HPM-NOTIFY-PII",
            Self::InvalidArgument { .. } => "HPM-FFI-ARG",
        }
    }

    /// Maps a `serde_json::Error` into [`Self::Serialization`].
    pub(crate) fn from_serde(err: &serde_json::Error) -> Self {
        Self::Serialization {
            detail: err.to_string(),
        }
    }
}

impl From<WatchError> for HpmFfiError {
    fn from(err: WatchError) -> Self {
        match err {
            WatchError::WatchSnapshotTooLarge {
                actual_bytes,
                max_bytes,
            } => Self::WatchSnapshotTooLarge {
                actual_bytes: usize_to_u64(actual_bytes),
                max_bytes: usize_to_u64(max_bytes),
            },
            other => Self::WatchError {
                detail: other.to_string(),
            },
        }
    }
}

impl From<JournalError> for HpmFfiError {
    fn from(err: JournalError) -> Self {
        match err {
            JournalError::DoubleBroadcastBlocked { intent_id, reason } => {
                Self::DoubleBroadcastBlocked { intent_id, reason }
            }
            JournalError::NotFound { intent_id } => Self::JournalNotFound { intent_id },
            JournalError::DuplicateIntent { intent_id } => {
                Self::JournalDuplicateIntent { intent_id }
            }
            JournalError::InvalidTransition { from, to } => Self::JournalInvalidTransition {
                from: format!("{from:?}"),
                to: format!("{to:?}"),
            },
            JournalError::InvalidRecord(detail) => Self::JournalInvalidRecord { detail },
            JournalError::Storage(detail) | JournalError::Codec(detail) => {
                Self::JournalStorage { detail }
            }
        }
    }
}

impl From<LinkError> for HpmFfiError {
    fn from(err: LinkError) -> Self {
        let code = String::from(err.code_str());
        let detail = err.to_string();
        match err {
            LinkError::Expired => Self::E8101 { code, detail },
            LinkError::InvalidKeyLength { .. }
            | LinkError::MalformedEnvelope(_)
            | LinkError::IntegrityCheckFailed
            | LinkError::DigestMismatch { .. }
            | LinkError::ReplaySequenceRejected { .. }
            | LinkError::SasMismatch
            | LinkError::InvalidStateTransition { .. } => Self::E8100 { code, detail },
        }
    }
}

impl From<NotifyError> for HpmFfiError {
    fn from(err: NotifyError) -> Self {
        Self::ZeroPiiViolation {
            detail: err.to_string(),
        }
    }
}

/// Lossless `usize -> u64` conversion without `as` casts.
#[expect(
    clippy::redundant_pub_crate,
    reason = "crate-internal helper inside private module without triggering unreachable_pub"
)]
pub(crate) fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

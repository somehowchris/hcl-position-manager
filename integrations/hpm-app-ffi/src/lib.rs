//! Thin, zero-business-logic `UniFFI` 0.31 bridge wrapping `hpm-app-core` (`ADR-031`).
//!
//! All domain logic, state transitions, fail-closed signing gates, offline HCL language
//! intelligence, durable `redb` double-broadcast prevention, bounded `WatchSnapshotV1` projection,
//! zero-PII push validation, and `HPM-LINK/1` authenticated envelope verification live exclusively
//! in `crates/hpm-app-core`. This excluded workspace isolates `UniFFI` proc-macro scaffolding and
//! callback interfaces from the root workspace while preserving strict `INV-CLI-06` zero-custody
//! isolation.

mod core_handle;
mod error;
mod helpers;
mod journal_handle;
mod types;

pub use core_handle::HpmCoreHandle;
pub use error::HpmFfiError;
pub use helpers::{
    analyze_hcl_standalone_json, classify_saga_horizon_json, derive_hpm_link_sas,
    encode_watch_snapshot_v1_strict, evaluate_pipeline_heartbeat_json, ffi_abi_version,
    format_monetary_amount_json, journal_open, log_exit_gap_position_bps, overnight_summary_json,
    seal_hpm_link_envelope, validate_evm_address, validate_zero_pii_push_json,
    verify_hpm_link_envelope, verify_hpm_link_envelope_with_aad, watch_snapshot_max_bytes,
};
pub use journal_handle::HpmJournalHandle;
pub use types::{FfiDispatchResult, FfiReconciliationResult, FfiRevisionEvent, RevisionListener};

uniffi::setup_scaffolding!();

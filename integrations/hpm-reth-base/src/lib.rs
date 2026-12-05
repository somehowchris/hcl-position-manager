#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Standalone Base Denim (`200 ms` canonical blocks) Reth `ExEx` host workspace
//! (`SPEC-14`, `SPEC-15`, `ADR-030`).
//!
//! Confines Reth's `Box<dyn StateProvider + Send>` strictly inside [`mdbx_bridge`] and installs
//! dual `"hpm-indexer"` + `"hpm-sentinel"` Execution Extensions onto `base-node-runner` (`BaseNode`)
//! with zero retired Base Flashblocks and zero signer custody (`INV-CLI-06`).

pub mod exex;
pub mod mdbx_bridge;

pub use exex::{
    BASE_CHAIN, BASE_DENIM_BLOCK_INTERVAL_MS, BASE_DENIM_RKYV_CADENCE_BLOCKS, BASE_DENIM_TIMESTAMP,
    BASE_INDEXER_EXEX_ID, BASE_SENTINEL_EXEX_ID, BASE_TIME_PREDEPLOY, BaseExExError,
    BaseIndexerExExDriver, BaseIndexerNotificationOutcome, BaseSentinelExExDriver,
    BaseSentinelNotificationOutcome, HpmBaseExExExtension, HpmBaseHostConfig, SharedBaseExExBus,
    build_empty_base_snapshot, chain_to_block_frames, chain_to_bundle_diff,
    default_base_denim_protect_policy, execution_outcome_to_bundle_diff, extract_base_timestamp_ms,
    header_to_block_ref, install_hpm_base_exexes, install_hpm_exexes_on_hooks,
    recovered_block_to_ref, run_base_indexer_exex, run_base_sentinel_exex, translate_notification,
    translate_notification_with_provider,
};
pub use mdbx_bridge::{BaseMdbxStateBridge, MdbxBridgeError, serve_state_read_request};

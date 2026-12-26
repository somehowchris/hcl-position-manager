#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Standalone Base Denim (`200 ms` canonical blocks) Reth `ExEx` host workspace
//! (`SPEC-14`, `SPEC-15`, `ADR-030`).
//!
//! Confines Reth's `Box<dyn StateProvider + Send>` strictly inside [`mdbx_bridge`] and installs
//! dual `"hpm-indexer"` + `"hpm-sentinel"` Execution Extensions onto `base-node-runner` (`BaseNode`)
//! strictly bound to Base Mainnet (`chain_id = 8453`) with zero retired Base Flashblocks and zero
//! signer custody (`INV-CLI-06`).

pub mod bootstrap;
pub mod exex;
pub mod mdbx_bridge;
pub mod transitions;

pub use exex::{
    BASE_CHAIN, BASE_DENIM_BLOCK_INTERVAL_MS, BASE_DENIM_RKYV_CADENCE_BLOCKS, BASE_DENIM_TIMESTAMP,
    BASE_INDEXER_EXEX_ID, BASE_SENTINEL_EXEX_ID, BASE_TIME_PREDEPLOY, BaseBootstrapPoolSeed,
    BaseExExError, BaseIndexerExExDriver, BaseIndexerNotificationOutcome, BaseMonitoredPosition,
    BaseSentinelExExDriver, BaseSentinelNotificationOutcome, BaseSentinelSignalAction,
    DEFAULT_MAX_BOOTSTRAP_POOLS_PER_FACTORY, HpmBaseExExExtension, HpmBaseHostConfig,
    SharedBaseExExBus, build_base_onnx_client_config, build_empty_base_snapshot,
    chain_to_block_frames, chain_to_block_frames_filtered, chain_to_bundle_diff,
    chain_to_committed_transitions, chain_to_committed_transitions_filtered,
    chain_to_committed_transitions_for_sentinel, chain_to_committed_transitions_for_watch,
    default_base_bid_tiers, default_base_denim_protect_policy, default_base_post_denim_da_model,
    execution_outcome_to_bundle_diff, extract_base_timestamp_ms, header_to_block_ref,
    hydrate_base_bootstrap_snapshot_from_mdbx, install_hpm_base_exexes,
    install_hpm_exexes_on_hooks, load_and_verify_seed_snapshot,
    load_and_verify_seed_snapshot_at_anchor, open_pinned_state_reader, recovered_block_to_ref,
    run_base_indexer_exex, run_base_sentinel_exex, translate_notification,
    translate_notification_with_provider, validate_base_chain_spec, validate_base_mainnet_chain_id,
};
pub use mdbx_bridge::{
    BaseMdbxStateBridge, MdbxBridgeError, PersistentBaseMdbxBridge, serve_state_read_request,
};

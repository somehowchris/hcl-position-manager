#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

//! Isolated Optimism Mainnet `op-reth` Execution Extension host + 200 ms Flashblocks client
//! (`SPEC-14`, `SPEC-15`, `ADR-030`).

pub mod exex;
pub mod flashblocks;
pub mod mdbx_bridge;

use reth_db::DatabaseEnv;
use reth_node_builder::{NodeBuilder, WithLaunchContext};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::OpNode;
use tracing::info;

pub use exex::{
    DEFAULT_FLASHBLOCKS_CHANNEL_CAPACITY, FlashblocksApplyResult, INDEXER_EXEX_ID, OpExExConfig,
    OpHostExtArgs, OpHpmArgs, OpIndexerEventDispatchResult, OpMonitoredPosition, OpPoolSeedEntry,
    OpPoolSeedManifest, OpSentinelEvalConfig, OpSentinelEvalRecord, SENTINEL_EXEX_ID,
    SharedOpExExBus, apply_flashblock_to_sentinel, apply_flashblock_to_sentinel_with_eval,
    bootstrap_op_initial_pools, build_op_flashblocks_fee_env, build_op_onnx_backend,
    build_op_onnx_client_config, build_op_preconf_simulator, build_op_preconf_system_context,
    checkpoint_to_exex_head, clear_sentinel_flashblock_overlay, default_optimism_protect_policy,
    derive_op_flashblock_overlay, empty_pool_snapshot, ensure_optimism_mainnet_chain_id,
    extract_bundle_state_diffs, extract_op_block_frames, extract_op_block_frames_filtered,
    extract_op_block_refs, extract_op_block_transitions, extract_op_block_transitions_filtered,
    extract_op_block_transitions_for_watch, extract_op_chain_bundle_diff,
    handle_op_indexer_event_with_sentinel, hydrate_manifest_pools_from_mdbx, indexer_prestate_pin,
    load_protect_policy_file, load_seed_pool_snapshot, map_account_status, notification_state_pin,
    process_op_indexer_notification, process_op_indexer_notification_with_bridge,
    run_op_indexer_exex, run_op_sentinel_exex, translate_op_notification,
    translate_op_notification_with_lookup,
};
pub use flashblocks::{
    DEFAULT_OP_FLASHBLOCKS_WS_URL, DEFAULT_WS_IDLE_TIMEOUT, DEFAULT_WS_RECONNECT_BACKOFF,
    ExecutionPayloadBaseV1, ExecutionPayloadFlashblockDeltaV1, FLASHBLOCKS_BASE_MISMATCH_BUFFER_MS,
    FlashblocksError, FlashblocksPayloadV1, FlashblocksSequenceValidator,
    FlashblocksValidationOutcome, FlashblocksWsConfig, MAX_WS_RECONNECT_BACKOFF,
    OP_FLASHBLOCK_CADENCE_MS, parse_flashblock_json, run_flashblocks_ws_loop,
    stream_flashblocks_once,
};
pub use mdbx_bridge::{
    MdbxBridgeError, MdbxStateBridge, PersistentMdbxBridge, pin_canonical_mdbx_reader,
};

/// Launches an Optimism [`OpNode`] with both [`INDEXER_EXEX_ID`] (`"hpm-indexer"`) and
/// [`SENTINEL_EXEX_ID`] (`"hpm-sentinel"`) installed and wired via [`SharedOpExExBus`].
///
/// # Errors
///
/// Returns an error if the configured chain spec is not Optimism Mainnet (`chain_id = 10`),
/// or if `op-reth` node launch or either Execution Extension exits with an error.
pub async fn launch_op_node_with_exexes(
    builder: WithLaunchContext<NodeBuilder<DatabaseEnv, OpChainSpec>>,
    node: OpNode,
    config: OpExExConfig,
) -> eyre::Result<()> {
    ensure_optimism_mainnet_chain_id(builder.config().chain.chain.id())?;

    let bus = SharedOpExExBus::new();
    let indexer_cfg = config.clone();
    let indexer_bus = bus.clone();
    let sentinel_cfg = config;
    let sentinel_bus = bus;

    info!(
        target: "hpm::op_reth",
        data_dir = %indexer_cfg.data_dir.display(),
        flashblocks_enabled = sentinel_cfg.flashblocks.is_some(),
        "installing hpm-indexer and hpm-sentinel ExExes on OpNode"
    );

    let handle = builder
        .node(node)
        .install_exex(INDEXER_EXEX_ID, async move |ctx| {
            Ok(run_op_indexer_exex(ctx, indexer_cfg, indexer_bus))
        })
        .install_exex(SENTINEL_EXEX_ID, async move |ctx| {
            Ok(run_op_sentinel_exex(ctx, sentinel_cfg, sentinel_bus))
        })
        .launch_with_debug_capabilities()
        .await?;

    handle.wait_for_node_exit().await
}

#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

//! Isolated Ethereum Mainnet L1 Reth Execution Extension host (`SPEC-14`, `SPEC-15`, `ADR-030`).

pub mod exex;
pub mod mdbx_bridge;

use reth_chainspec::ChainSpec;
use reth_db::DatabaseEnv;
use reth_node_builder::{NodeBuilder, WithLaunchContext};
use reth_node_ethereum::EthereumNode;
use tracing::info;

pub use exex::{
    BootstrapPoolSpec, INDEXER_EXEX_ID, MainnetExExConfig, MainnetHostArgs, MonitoredPositionSpec,
    SENTINEL_EXEX_ID, SentinelHostOutcome, SharedMainnetExExBus, bootstrap_pool_snapshot_from_mdbx,
    build_mainnet_onnx_client_config, canonical_mainnet_bootstrap_pools, checkpoint_to_exex_head,
    default_mainnet_protect_policy, empty_pool_snapshot, extract_block_frames,
    extract_block_frames_filtered, extract_block_refs, extract_bundle_state_diffs,
    extract_chain_bundle_diff, extract_committed_transitions,
    extract_committed_transitions_filtered, extract_committed_transitions_for_watch,
    load_protect_policy_file, load_verified_seed_snapshot, map_account_status,
    notification_pre_state_pin, notification_state_pin, run_indexer_exex, run_sentinel_exex,
    translate_notification, translate_notification_with_lookup, translate_pool_transaction,
    validate_mainnet_chain_id, validate_mainnet_chain_spec,
};
pub use mdbx_bridge::{
    MdbxBridgeError, MdbxStateBridge, PersistentMdbxBridge, pin_canonical_mdbx_reader,
};

/// Launches an Ethereum Mainnet [`EthereumNode`] with both [`INDEXER_EXEX_ID`] (`"hpm-indexer"`)
/// and [`SENTINEL_EXEX_ID`] (`"hpm-sentinel"`) installed and wired via [`SharedMainnetExExBus`].
///
/// Strictly validates that `builder.config().chain` targets Ethereum Mainnet (`chain_id = 1`)
/// before installing any Execution Extensions (`W2-09`).
///
/// # Errors
///
/// Returns an error if the configured chain spec is not Ethereum Mainnet (`1`), or if node launch
/// or either Execution Extension exits with an error.
pub async fn launch_mainnet_node_with_exexes(
    builder: WithLaunchContext<NodeBuilder<DatabaseEnv, ChainSpec>>,
    config: MainnetExExConfig,
) -> eyre::Result<()> {
    validate_mainnet_chain_spec(builder.config().chain.as_ref())?;

    let bus = SharedMainnetExExBus::new();
    let indexer_cfg = config.clone();
    let indexer_bus = bus.clone();
    let sentinel_cfg = config;
    let sentinel_bus = bus;

    info!(
        target: "hpm::reth_mainnet",
        data_dir = %indexer_cfg.data_dir.display(),
        "installing hpm-indexer and hpm-sentinel ExExes on EthereumNode"
    );

    let handle = builder
        .node(EthereumNode::default())
        .install_exex(INDEXER_EXEX_ID, async move |ctx| {
            Ok(run_indexer_exex(ctx, indexer_cfg, indexer_bus))
        })
        .install_exex(SENTINEL_EXEX_ID, async move |ctx| {
            Ok(run_sentinel_exex(ctx, sentinel_cfg, sentinel_bus))
        })
        .launch_with_debug_capabilities()
        .await?;

    handle.wait_for_node_exit().await
}

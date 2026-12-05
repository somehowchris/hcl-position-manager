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
    INDEXER_EXEX_ID, MainnetExExConfig, MainnetHostArgs, SENTINEL_EXEX_ID, SharedMainnetExExBus,
    checkpoint_to_exex_head, default_mainnet_protect_policy, empty_pool_snapshot,
    extract_block_frames, extract_block_refs, extract_bundle_state_diffs,
    extract_chain_bundle_diff, load_protect_policy_file, map_account_status,
    notification_state_pin, run_indexer_exex, run_sentinel_exex, translate_notification,
    translate_notification_with_lookup, translate_pool_transaction,
};
pub use mdbx_bridge::{
    MdbxBridgeError, MdbxStateBridge, pin_canonical_mdbx_reader,
    pin_canonical_mdbx_reader_or_latest,
};

/// Launches an Ethereum Mainnet [`EthereumNode`] with both [`INDEXER_EXEX_ID`] (`"hpm-indexer"`)
/// and [`SENTINEL_EXEX_ID`] (`"hpm-sentinel"`) installed and wired via [`SharedMainnetExExBus`].
///
/// # Errors
///
/// Returns an error if node launch or either Execution Extension exits with an error.
pub async fn launch_mainnet_node_with_exexes(
    builder: WithLaunchContext<NodeBuilder<DatabaseEnv, ChainSpec>>,
    config: MainnetExExConfig,
) -> eyre::Result<()> {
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

#![forbid(unsafe_code)]

//! Binary entrypoint for the isolated Optimism Mainnet HPM `op-reth` Execution Extension host.
//!
//! Launches `ethereum-optimism/optimism` (`op-reth`, [`OpNode`]) with `"hpm-indexer"`,
//! `"hpm-sentinel"`, and the 200 ms Flashblocks WebSocket client installed in-process and zero
//! signing custody dependencies (`INV-CLI-06`, `ADR-030`).

use hpm_op_reth::{
    OpExExConfig, OpHostExtArgs, ensure_optimism_mainnet_chain_id, launch_op_node_with_exexes,
};
use reth_optimism_chainspec::superchain_block_time;
use reth_optimism_cli::Cli;
use reth_optimism_node::OpNode;

fn main() -> eyre::Result<()> {
    reth_cli_util::sigsegv_handler::install();

    Cli::<OpHostExtArgs>::parse_with_denied_args().run(async move |builder, mut ext| {
        let chain_id = builder.config().chain.chain.id();
        ensure_optimism_mainnet_chain_id(chain_id)?;
        ext.rollup.block_time = ext
            .rollup
            .block_time
            .or_else(|| superchain_block_time(chain_id));
        let config = OpExExConfig::from_args(&ext.hpm)?;
        Box::pin(launch_op_node_with_exexes(
            builder,
            OpNode::new(ext.rollup),
            config,
        ))
        .await
    })
}

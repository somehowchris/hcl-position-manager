#![forbid(unsafe_code)]

//! Binary entrypoint for the isolated Ethereum Mainnet L1 HPM Reth Execution Extension host.
//!
//! Launches `paradigmxyz/reth` (`EthereumNode`) with `"hpm-indexer"` and `"hpm-sentinel"`
//! installed in-process and zero signing custody dependencies (`INV-CLI-06`, `ADR-030`).

use clap::Parser;
use hpm_reth_mainnet::{MainnetExExConfig, MainnetHostArgs, launch_mainnet_node_with_exexes};
use reth_ethereum_cli::Cli;
use reth_ethereum_cli::chainspec::EthereumChainSpecParser;

fn main() -> eyre::Result<()> {
    reth_cli_util::sigsegv_handler::install();

    Cli::<EthereumChainSpecParser, MainnetHostArgs>::parse().run(async move |builder, host_args| {
        let config = MainnetExExConfig::from_args(&host_args)?;
        launch_mainnet_node_with_exexes(builder, config).await
    })
}

//! Standalone Base Denim (`200 ms` canonical blocks) Reth `ExEx` node binary installing
//! `"hpm-indexer"` (`SPEC-15`) and `"hpm-sentinel"` (`SPEC-14`) onto `base-node-runner`
//! (`ADR-030`).
//!
//! Strictly bound to Base Mainnet (`chain_id = 8453`, `W2-09`), zero-custody (`INV-CLI-06`):
//! accepts no private keys, mnemonics, or keystores, and links zero retired Base Flashblocks
//! crates.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::path::PathBuf;
use std::sync::Arc;

use base_common_chains::ChainConfig;
use base_execution_chainspec::BaseChainSpec;
use base_node_core::args::RollupArgs;
use base_node_runner::BaseNodeRunner;
use clap::{Args, Parser};
use hpm_exex_core::DEFAULT_INDEXER_SOCKET_PATH;
use hpm_exex_sentinel::parse_protect_policies_hcl;
use hpm_reth_base::{
    BASE_DENIM_RKYV_CADENCE_BLOCKS, HpmBaseHostConfig, install_hpm_base_exexes,
    validate_base_chain_spec, validate_base_mainnet_chain_id,
};
use reth_cli::chainspec::{ChainSpecParser, parse_genesis};
use reth_cli_commands::launcher::FnLauncher;
use reth_cli_commands::node::NodeCommand;
use reth_cli_runner::CliRunner;

/// Base chain specification parser wired to `base-execution-chainspec` (`base/base@990694f`),
/// failing closed on any non-Base-Mainnet chain ID (`chain_id != 8453`, `W2-09`).
#[derive(Debug, Clone, Default)]
struct BaseChainSpecParser;

impl ChainSpecParser for BaseChainSpecParser {
    type ChainSpec = BaseChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] = ChainConfig::SUPPORTED_NAMES;

    fn parse(s: &str) -> eyre::Result<Arc<Self::ChainSpec>> {
        let spec = if let Some(spec) = BaseChainSpec::parse_chain(s) {
            spec
        } else {
            Arc::new(BaseChainSpec::try_from_genesis(parse_genesis(s)?)?)
        };
        validate_base_chain_spec(spec.as_ref())?;
        Ok(spec)
    }
}

/// Zero-custody CLI arguments extending Base's `RollupArgs` for HPM's dual Reth `ExEx` host.
#[derive(Debug, Clone, Args)]
struct HpmBaseCliArgs {
    /// Standard Base rollup node arguments (zero retired Flashblocks flags).
    #[command(flatten)]
    rollup: RollupArgs,

    /// Directory storing `redb` ACID undo WALs, Sentinel state, and crash-atomic `.rkyv` snapshots.
    #[arg(
        long = "hpm.data-dir",
        env = "HPM_BASE_EXEX_DATA_DIR",
        default_value = "/var/lib/hpm/reth-base"
    )]
    hpm_data_dir: PathBuf,

    /// Optional crash-atomic `.rkyv` seed `PoolSnapshot` file used to bootstrap a fresh HPM data
    /// directory at a non-genesis Base head (`W2-05b`).
    #[arg(long = "hpm.seed-snapshot", env = "HPM_BASE_SEED_SNAPSHOT")]
    hpm_seed_snapshot: Option<PathBuf>,

    /// Crash-atomic `.rkyv` disk publication cadence in canonical blocks (`5` blocks = `1 s` on
    /// post-Denim Base 200 ms cadence; `redb` undo WAL commits every block).
    #[arg(
        long = "hpm.snapshot-cadence-blocks",
        env = "HPM_BASE_SNAPSHOT_CADENCE_BLOCKS",
        default_value_t = BASE_DENIM_RKYV_CADENCE_BLOCKS
    )]
    hpm_snapshot_cadence_blocks: u64,

    /// Expose the `HPMX` Unix-domain-socket server (`0600` + `SO_PEERCRED`) for out-of-process
    /// HPM consumers (`hpm-api`, `hpm-runtime`, `hpm-routing`).
    #[arg(long = "hpm.enable-uds-server", env = "HPM_BASE_ENABLE_UDS_SERVER")]
    hpm_enable_uds_server: bool,

    /// Unix-domain-socket path for the `ExEx` #2 `HPMX` indexer stream.
    #[arg(
        long = "hpm.indexer-socket",
        env = "HPM_EXEX_INDEXER_SOCKET",
        default_value = DEFAULT_INDEXER_SOCKET_PATH
    )]
    hpm_indexer_socket: PathBuf,

    /// Optional Unix-domain-socket path for the OS-isolated ONNX sidecar
    /// (`integrations/hpm-onnx-sidecar`). Omit to run deterministic-only mode.
    #[arg(long = "hpm.onnx-socket", env = "HPM_ONNX_SIDECAR_SOCKET")]
    hpm_onnx_socket: Option<PathBuf>,

    /// Optional path to `models/manifest.toml` pinning Tier-A and Tier-B ONNX model SHA-256
    /// digests and rollout stage (`W2-08`). When omitted, uses compile-time pinned digests.
    #[arg(long = "hpm.models-manifest", env = "HPM_ONNX_MODELS_MANIFEST")]
    hpm_models_manifest: Option<PathBuf>,

    /// Optional HCL schema 2.1 `policy "protect"` file governing `"hpm-sentinel"`.
    #[arg(long = "hpm.policy-file", env = "HPM_BASE_PROTECT_POLICY_FILE")]
    hpm_policy_file: Option<PathBuf>,

    /// Disable Channel-3 selective `evm2` `HpmInspector` deep-call replay (keeps Channels 1 & 2).
    #[arg(long = "hpm.disable-ch3-replay", env = "HPM_BASE_DISABLE_CH3_REPLAY")]
    hpm_disable_ch3_replay: bool,
}

impl HpmBaseCliArgs {
    fn into_parts(self) -> eyre::Result<(RollupArgs, HpmBaseHostConfig)> {
        let mut config = HpmBaseHostConfig::new(self.hpm_data_dir);
        config.seed_snapshot_path = self.hpm_seed_snapshot;
        config.rkyv_checkpoint_cadence_blocks = self.hpm_snapshot_cadence_blocks.max(1);
        config.enable_uds_server = self.hpm_enable_uds_server;
        config.indexer_socket_path = self.hpm_indexer_socket;
        config.onnx_socket_path = self.hpm_onnx_socket;
        config.onnx_models_manifest_path = self.hpm_models_manifest;
        config.enable_channel3_replay = !self.hpm_disable_ch3_replay;

        if let Some(policy_path) = self.hpm_policy_file {
            let source = std::fs::read_to_string(&policy_path)?;
            let policies = parse_protect_policies_hcl(&source)?;
            let first = policies.into_iter().next().ok_or_else(|| {
                eyre::eyre!(
                    "policy file {} did not declare any `policy \"protect\"` block",
                    policy_path.display()
                )
            })?;
            config.policy = first;
        }

        // Validate ONNX model digest & peer-UID configuration eagerly at CLI startup if enabled.
        let _ = config.build_onnx_client_config()?;

        Ok((self.rollup, config))
    }
}

/// Standalone Base Denim Reth `ExEx` node CLI.
#[derive(Debug, Parser)]
#[command(
    name = "hpm-reth-base",
    about = "Standalone Base Denim (200 ms) Reth ExEx host installing hpm-indexer and hpm-sentinel"
)]
struct HpmBaseNodeCli {
    /// Reth node configuration extended with Base rollup and HPM `ExEx` flags.
    #[command(flatten)]
    node: NodeCommand<BaseChainSpecParser, HpmBaseCliArgs>,
}

fn main() -> eyre::Result<()> {
    let cli = HpmBaseNodeCli::parse();
    let runner = CliRunner::try_default_runtime()?;
    let node_cmd = cli.node;

    runner.run_command_until_exit(|ctx| {
        node_cmd.execute(
            ctx,
            FnLauncher::new::<BaseChainSpecParser, HpmBaseCliArgs>(async move |builder, ext| {
                // W2-09: Fail closed before installing ExExes if any non-8453 chain spec is supplied.
                validate_base_mainnet_chain_id(builder.config().chain.chain.id())?;
                let (rollup_args, host_config) = ext.into_parts()?;
                let mut base_runner = BaseNodeRunner::new(rollup_args);
                install_hpm_base_exexes(&mut base_runner, host_config);
                Box::pin(base_runner.run(builder)).await
            }),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_reth_base::BASE_CHAIN;

    #[test]
    fn chain_spec_parser_accepts_base_mainnet_and_rejects_sepolia() -> eyre::Result<()> {
        let mainnet = BaseChainSpecParser::parse("mainnet")?;
        assert_eq!(mainnet.chain.id(), BASE_CHAIN.chain_id().0);

        let sepolia_err = BaseChainSpecParser::parse("sepolia");
        assert!(
            sepolia_err.is_err(),
            "Base Sepolia (84532) must be rejected fail-closed"
        );
        let msg = sepolia_err.err().map_or_default(|e| e.to_string());
        assert!(
            msg.contains("8453"),
            "error should cite expected chain_id: {msg}"
        );
        Ok(())
    }

    #[test]
    fn cli_wires_seed_snapshot_and_models_manifest_flags() -> eyre::Result<()> {
        let cli = HpmBaseNodeCli::try_parse_from([
            "hpm-reth-base",
            "--chain",
            "mainnet",
            "--hpm.data-dir",
            "/tmp/hpm-base-cli-test",
            "--hpm.seed-snapshot",
            "/tmp/seed-pools.rkyv",
            "--hpm.onnx-socket",
            "/tmp/onnx.sock",
            "--hpm.models-manifest",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../models/manifest.toml"),
        ])?;
        assert_eq!(cli.node.chain.chain.id(), BASE_CHAIN.chain_id().0);
        let (_rollup, cfg) = cli.node.ext.into_parts()?;
        assert_eq!(
            cfg.seed_snapshot_path,
            Some(PathBuf::from("/tmp/seed-pools.rkyv"))
        );
        assert!(cfg.onnx_models_manifest_path.is_some());
        let (onnx_cfg, manifest) = cfg
            .build_onnx_client_config()?
            .ok_or_else(|| eyre::eyre!("expected ONNX client config"))?;
        assert!(onnx_cfg.allowed_peer_uids.is_some());
        assert!(onnx_cfg.expected_tier_a_sha256.is_some());
        assert!(onnx_cfg.expected_tier_b_sha256.is_some());
        assert!(manifest.is_some());
        Ok(())
    }
}

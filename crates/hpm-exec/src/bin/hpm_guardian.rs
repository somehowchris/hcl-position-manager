//! Isolated `hpm-guardian` Daemon Binary (`SPEC-14 §3.6–§3.8`, `ADR-030 §3`, `INV-CLI-06`).
//!
//! Process-isolated execution guardian serving `/run/hpm/sentinel-exec.sock` (`0600` +
//! `SO_PEERCRED`). Strictly enforces keystore-only signing custody via
//! [`hpm_exec::KeystorePassphraseSource`] (zero raw key CLI arguments) and `ZeroizeOnDrop`
//! session HMAC authentication.

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use alloy_primitives::{Address, B256};
use clap::{Parser, ValueEnum};
use hpm_domain::{Chain, MakinaDialect};
use hpm_exec::{
    ArbitrumTipMode, ExecutionJournal, ExecutionSigner, GuardianBroadcaster,
    GuardianBroadcasterConfig, GuardianCustodyPolicy, GuardianDaemon, GuardianDaemonConfig,
    GuardianError, GuardianHmacKey, KeystorePassphraseSource, KeystoreSigner, L1BuilderMethod,
    MakinaLeafGuardConfig, SafePinnedModuleConfig, SafePreSignedConfig, SecretPassphrase,
};
use hpm_exex_core::{DEFAULT_GUARDIAN_SOCKET_PATH, PeerUidAllowlist, SecureUdsListener};
use hpm_registry::ContractRegistry;
use hpm_sim::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use url::Url;

/// CLI custody tier selection (`ADR-030 §3`, defaults to Tier 0 unsigned export).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum CliCustodyTier {
    /// Tier 0 default: emits unsigned `SealedExecutable` + `SimulationCertificate` JSON payload.
    #[default]
    #[value(name = "tier0-unsigned")]
    Tier0Unsigned,
    /// Tier 1: Makina Caliber Merkle leaf + paired accounting verification.
    #[value(name = "tier1-makina")]
    Tier1Makina,
    /// Tier 2 Safe Path A: rolling owner-pre-signed EIP-712 `SafeTx` (zero modules).
    #[value(name = "tier2-safe-presigned")]
    Tier2SafePresigned,
    /// Tier 2 Safe Path B: explicitly opted-in, manifest-pinned Safe Sentinel Exit Module.
    #[value(name = "tier2-safe-module")]
    Tier2SafeModule,
    /// Tier 2 EOA: strictly enforces protocol-native `NativeArg` bounds (`E7100` fail-closed).
    #[value(name = "tier2-eoa-native")]
    Tier2EoaNative,
}

/// CLI selector for Ethereum Mainnet PBS builder JSON-RPC submission method.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum CliL1BuilderMethod {
    /// Standard `eth_sendBundle` + `eth_cancelBundle`.
    #[default]
    #[value(name = "eth-send-bundle")]
    EthSendBundle,
    /// MEV-Share `mev_sendBundle` v0.1.
    #[value(name = "mev-send-bundle")]
    MevSendBundle,
}

impl From<CliL1BuilderMethod> for L1BuilderMethod {
    fn from(value: CliL1BuilderMethod) -> Self {
        match value {
            CliL1BuilderMethod::EthSendBundle => Self::EthSendBundle,
            CliL1BuilderMethod::MevSendBundle => Self::MevSendBundle,
        }
    }
}

/// Isolated `hpm-exec` protection guardian daemon (`INV-CLI-06`: encrypted keystore custody only).
#[derive(Debug, Parser)]
#[command(
    name = "hpm-guardian",
    version,
    about = "Isolated hpm-exec protection guardian daemon with UDS SO_PEERCRED + HMAC-SHA256 + ADR-030 custody-tier enforcement"
)]
struct GuardianCli {
    /// Unix domain socket path bound with strict `0600` permissions and `SO_PEERCRED` verification.
    #[arg(long, default_value = DEFAULT_GUARDIAN_SOCKET_PATH)]
    socket: PathBuf,

    /// Durable `redb` execution journal, nonce-lease, and anti-replay sequence database path.
    #[arg(long)]
    journal_db: PathBuf,

    /// Owner-only (`0600`/`0400`) session HMAC-SHA256 shared keyfile (`>= 32` bytes).
    #[arg(long)]
    hmac_key_file: PathBuf,

    /// Encrypted Web3 V3 / EIP-2335 JSON keystore file path (required for Tier 1 / Tier 2).
    #[arg(long)]
    keystore: Option<PathBuf>,

    /// Expected EOA signer address pinned to `--keystore` (required when `--keystore` is set).
    #[arg(long)]
    keystore_address: Option<Address>,

    /// Environment variable name holding the encrypted keystore passphrase (never pass secret on argv).
    #[arg(long, conflicts_with = "passphrase_file")]
    passphrase_env: Option<String>,

    /// Path to a mounted `0400`/`0600` secret file holding the encrypted keystore passphrase.
    #[arg(long, conflicts_with = "passphrase_env")]
    passphrase_file: Option<PathBuf>,

    /// Execution sequencer/local JSON-RPC URL (`base=https://...`, `optimism=https://...`,
    /// `arbitrum=https://...`, `ethereum=https://...`, or plain URL applied to Base by default).
    #[arg(long = "rpc-url")]
    rpc_urls: Vec<String>,

    /// Ethereum Mainnet PBS builder JSON-RPC URL (`eth_sendBundle` / `mev_sendBundle`).
    #[arg(long = "builder-url")]
    builder_urls: Vec<Url>,

    /// Active custody tier enforced by this guardian daemon (defaults to Tier 0 unsigned export).
    #[arg(long, value_enum, default_value_t = CliCustodyTier::Tier0Unsigned)]
    tier: CliCustodyTier,

    /// Permitted Unix peer UIDs enforced via Linux `SO_PEERCRED` (defaults to current effective UID).
    #[arg(long = "allow-uid")]
    allow_uids: Vec<u32>,

    /// Contracts manifest directory (`contracts/`) required for Safe Path B manifest codehash pinning.
    #[arg(long)]
    contracts_dir: Option<PathBuf>,

    /// Optional directory where Tier 0 unsigned JSON payloads are written atomically.
    #[arg(long)]
    unsigned_out_dir: Option<PathBuf>,

    /// Explicit opt-in enabling the `ADR-030` Safe Path B `E7106` carve-out (disabled by default).
    #[arg(long, default_value_t = false)]
    enable_safe_module_carveout: bool,

    /// Expected Gnosis Safe address (required for `tier2-safe-presigned` and `tier2-safe-module`).
    #[arg(long)]
    safe_address: Option<Address>,

    /// Manifest-pinned Safe Sentinel Exit Module address (required for `tier2-safe-module`).
    #[arg(long)]
    safe_module_address: Option<Address>,

    /// Manifest-pinned Safe Sentinel Exit Module runtime `codehash` (required for `tier2-safe-module`).
    #[arg(long)]
    safe_module_codehash: Option<B256>,

    /// Optional manifest-pinned Safe Sentinel Exit Module proxy implementation `codehash`.
    #[arg(long)]
    safe_module_impl_codehash: Option<B256>,

    /// Pinned Makina Caliber contract address (required for `tier1-makina`).
    #[arg(long)]
    caliber_address: Option<Address>,

    /// Active Makina Caliber Merkle root (required for `tier1-makina`).
    #[arg(long)]
    makina_root: Option<B256>,

    /// Expected holder / vault address for Tier 1 Makina policy verification.
    #[arg(long)]
    holder_address: Option<Address>,

    /// Ethereum L1 PBS builder JSON-RPC submission format.
    #[arg(long, value_enum, default_value_t = CliL1BuilderMethod::EthSendBundle)]
    l1_builder_method: CliL1BuilderMethod,

    /// Force Arbitrum One zero-tip FCFS submission mode instead of 125 ms Priority Gas Auction.
    #[arg(long, default_value_t = false)]
    arbitrum_fcfs: bool,
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

fn parse_chain_rpc_entry(spec: &str) -> Result<(Chain, Url), GuardianError> {
    if let Some((prefix, raw_url)) = spec.split_once('=')
        && !prefix.contains(':')
    {
        let chain = match prefix.trim().to_ascii_lowercase().as_str() {
            "ethereum" | "mainnet" | "eth" | "1" => Chain::EthereumMainnet,
            "base" | "8453" => Chain::Base,
            "optimism" | "op" | "10" => Chain::Optimism,
            "arbitrum" | "arb" | "42161" => Chain::ArbitrumOne,
            other => {
                return Err(GuardianError::Io(format!(
                    "unknown chain prefix '{other}' in --rpc-url '{spec}'"
                )));
            }
        };
        let url = Url::parse(raw_url.trim()).map_err(|err| {
            GuardianError::Io(format!("invalid URL in --rpc-url '{spec}': {err}"))
        })?;
        return Ok((chain, url));
    }
    let url = Url::parse(spec.trim())
        .map_err(|err| GuardianError::Io(format!("invalid URL in --rpc-url '{spec}': {err}")))?;
    Ok((Chain::Base, url))
}

fn build_signer(cli: &mut GuardianCli) -> Result<Option<ExecutionSigner>, GuardianError> {
    let Some(keystore_path) = cli.keystore.take() else {
        if cli.tier != CliCustodyTier::Tier0Unsigned {
            return Err(GuardianError::MissingSigner(
                "--keystore is required for custody-enabled tiers (Tier 1 / Tier 2)".to_owned(),
            ));
        }
        return Ok(None);
    };
    let expected_address = cli.keystore_address.ok_or_else(|| {
        GuardianError::MissingSigner(
            "--keystore-address must pin the expected EOA address of --keystore".to_owned(),
        )
    })?;
    let passphrase_source = match (cli.passphrase_file.take(), cli.passphrase_env.as_deref()) {
        (Some(path), None) => KeystorePassphraseSource::SecretFile(path),
        (None, Some(var_name)) => {
            let value = env::var(var_name).map_err(|err| {
                GuardianError::MissingSigner(format!(
                    "failed reading keystore passphrase env var '{var_name}': {err}"
                ))
            })?;
            KeystorePassphraseSource::InMemory(SecretPassphrase::from_string(value))
        }
        (None, None) => {
            return Err(GuardianError::MissingSigner(
                "supply either --passphrase-file or --passphrase-env alongside --keystore"
                    .to_owned(),
            ));
        }
        (Some(_), Some(_)) => {
            return Err(GuardianError::MissingSigner(
                "--passphrase-file and --passphrase-env are mutually exclusive".to_owned(),
            ));
        }
    };
    let ks = KeystoreSigner::new(keystore_path, expected_address, passphrase_source)?;
    Ok(Some(ExecutionSigner::KeystoreFile(ks)))
}

fn build_custody_policy(cli: &GuardianCli) -> Result<GuardianCustodyPolicy, GuardianError> {
    match cli.tier {
        CliCustodyTier::Tier0Unsigned => Ok(GuardianCustodyPolicy::UnsignedOnly {
            output_dir: cli.unsigned_out_dir.as_deref().map(PathBuf::from),
        }),
        CliCustodyTier::Tier1Makina => {
            let caliber_address = cli.caliber_address.ok_or_else(|| {
                GuardianError::MakinaLeafInvalid(
                    "--caliber-address is required for tier1-makina".to_owned(),
                )
            })?;
            let active_merkle_root = cli.makina_root.ok_or_else(|| {
                GuardianError::MakinaLeafInvalid(
                    "--makina-root is required for tier1-makina".to_owned(),
                )
            })?;
            let expected_holder = cli.holder_address.unwrap_or(caliber_address);
            Ok(GuardianCustodyPolicy::MakinaCaliberLeaf(
                MakinaLeafGuardConfig {
                    caliber_address,
                    active_merkle_root,
                    dialect: MakinaDialect::MakinaCoreV2,
                    expected_holder,
                    require_paired_accounting: true,
                    allowed_position_ids: BTreeSet::new(),
                },
            ))
        }
        CliCustodyTier::Tier2SafePresigned => {
            let safe_address = cli.safe_address.ok_or_else(|| {
                GuardianError::SafeModuleOrGuardPolicy(
                    "--safe-address is required for tier2-safe-presigned".to_owned(),
                )
            })?;
            Ok(GuardianCustodyPolicy::SafePreSignedPathA(
                SafePreSignedConfig::new(safe_address),
            ))
        }
        CliCustodyTier::Tier2SafeModule => {
            let safe_address = cli.safe_address.ok_or_else(|| {
                GuardianError::SafeModuleOrGuardPolicy(
                    "--safe-address is required for tier2-safe-module (E7106)".to_owned(),
                )
            })?;
            let module_address = cli.safe_module_address.ok_or_else(|| {
                GuardianError::SafeModuleOrGuardPolicy(
                    "--safe-module-address is required for tier2-safe-module (E7106)".to_owned(),
                )
            })?;
            let module_codehash = cli.safe_module_codehash.ok_or_else(|| {
                GuardianError::SafeModuleOrGuardPolicy(
                    "--safe-module-codehash is required for tier2-safe-module (E7106)".to_owned(),
                )
            })?;
            let mut cfg =
                SafePinnedModuleConfig::disabled(safe_address, module_address, module_codehash);
            cfg.enabled = cli.enable_safe_module_carveout;
            cfg.allowed_module_impl_codehash = cli.safe_module_impl_codehash;
            Ok(GuardianCustodyPolicy::SafePinnedModulePathB(cfg))
        }
        CliCustodyTier::Tier2EoaNative => Ok(GuardianCustodyPolicy::EoaNativeArgOnly),
    }
}

async fn run_guardian(mut cli: GuardianCli) -> Result<(), GuardianError> {
    let policy = build_custody_policy(&cli)?;
    let signer = build_signer(&mut cli)?;
    let hmac_key = GuardianHmacKey::from_secret_file(&cli.hmac_key_file)?;
    let journal = ExecutionJournal::open(&cli.journal_db)?;

    let registry = if let Some(dir) = cli.contracts_dir.as_deref() {
        Some(ContractRegistry::load_from_dir(dir)?)
    } else {
        if cli.tier == CliCustodyTier::Tier2SafeModule {
            return Err(GuardianError::SafeModuleOrGuardPolicy(
                "--contracts-dir is mandatory for tier2-safe-module manifest verification (E7106)"
                    .to_owned(),
            ));
        }
        None
    };

    let mut sequencer_rpcs: BTreeMap<Chain, Url> = BTreeMap::new();
    for spec in &cli.rpc_urls {
        let (chain, url) = parse_chain_rpc_entry(spec)?;
        sequencer_rpcs.insert(chain, url);
    }
    let broadcaster_cfg = GuardianBroadcasterConfig {
        ethereum_builders: cli.builder_urls,
        ethereum_bundle_method: cli.l1_builder_method.into(),
        sequencer_rpcs,
        arbitrum_tip_mode: if cli.arbitrum_fcfs {
            ArbitrumTipMode::FcfsZeroTip
        } else {
            ArbitrumTipMode::PriorityGasAuction
        },
        connect_timeout_ms: 3_000,
        request_timeout_ms: 8_000,
    };
    let broadcaster = GuardianBroadcaster::new(broadcaster_cfg)?;

    let allowlist = if cli.allow_uids.is_empty() {
        PeerUidAllowlist::same_effective_uid()?
    } else {
        PeerUidAllowlist::from_uids(cli.allow_uids)
    };
    let listener = SecureUdsListener::bind(&cli.socket, allowlist)?;

    let state_db =
        OfflineWitnessDb::new(OfflineWitnessSnapshot::new(), WitnessMissPolicy::FailClosed);
    let mut daemon = GuardianDaemon::new(
        GuardianDaemonConfig::default(),
        hmac_key,
        journal,
        policy,
        state_db,
        broadcaster,
    )?;
    if let Some(active_signer) = signer {
        daemon = daemon.with_signer(active_signer);
    }
    if let Some(active_registry) = registry {
        daemon = daemon.with_registry(active_registry);
    }

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    tracing::info!(
        socket = %listener.socket_path().display(),
        tier = ?daemon.policy().wire_tier(),
        persisted_seq = ?daemon.last_accepted_seq(),
        "hpm-guardian daemon ready"
    );

    daemon.run_until_shutdown(&listener, &mut shutdown_rx).await
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = GuardianCli::parse();
    match run_guardian(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(
                diag_code = err.diag_code().as_str(),
                error = %err,
                "hpm-guardian terminated with error"
            );
            ExitCode::FAILURE
        }
    }
}

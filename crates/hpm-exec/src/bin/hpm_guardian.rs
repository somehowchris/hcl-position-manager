//! Isolated `hpm-guardian` Daemon Binary (`SPEC-14 §3.6–§3.8`, `ADR-030 §3`, `INV-CLI-06`).
//!
//! Process-isolated execution guardian serving `/run/hpm/sentinel-exec.sock` (`0600` +
//! `SO_PEERCRED`). Strictly enforces:
//! - Keystore-only signing custody via [`hpm_exec::KeystorePassphraseSource`] (zero raw key CLI
//!   arguments) and `ZeroizeOnDrop` session HMAC authentication.
//! - Fail-closed startup loading and cryptographic authentication of authorized
//!   [`hpm_exec::RegisteredExitPlan`] manifests (`--exit-plans`, `C2-01`).
//! - Overlay-pin-bound live RPC/eRPC replay state backend (`--replay-rpc-url` / `--erpc-config`,
//!   `C2-01`, `C2-02`).
//! - Explicit least-privilege Safe Path B `(target, selector)` allowlist configuration
//!   (`--safe-module-allowlist` / `--safe-module-allowlist-file`, `C2-21`).

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use clap::{Parser, ValueEnum};
use hpm_domain::{Chain, MakinaDialect};
use hpm_exec::{
    ArbitrumTipMode, ErpcReplayStateProvider, ExecutionJournal, ExecutionSigner,
    GuardianBroadcaster, GuardianBroadcasterConfig, GuardianCustodyPolicy, GuardianDaemon,
    GuardianDaemonConfig, GuardianError, GuardianHmacKey, GuardianReplayBackend,
    KeystorePassphraseSource, KeystoreSigner, L1BuilderMethod, MakinaLeafGuardConfig,
    RegisteredExitPlan, SafePinnedModuleConfig, SafePreSignedConfig, SecretPassphrase,
};
use hpm_exex_core::{DEFAULT_GUARDIAN_SOCKET_PATH, PeerUidAllowlist, SecureUdsListener};
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
use serde::Deserialize;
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

    /// Path(s) to authorized JSON [`RegisteredExitPlan`] file(s) or directory of `*.json` plan
    /// files validated and registered before reporting ready (`C2-01`).
    #[arg(long = "exit-plans", required = true)]
    exit_plans: Vec<PathBuf>,

    /// Pinned read-only replay JSON-RPC URL (`ethereum=http://...`, `base=http://...`,
    /// `optimism=http://...`, `arbitrum=http://...`, or plain loopback/eRPC URL applied to
    /// configured plan chains; `C2-01`, `C2-02`).
    #[arg(long = "replay-rpc-url")]
    replay_rpc_urls: Vec<String>,

    /// Optional eRPC gateway config file (`infra/erpc/erpc.yaml` or JSON endpoint manifest) used
    /// to construct pinned replay state clients (`C2-01`, `C2-02`).
    #[arg(long = "erpc-config")]
    erpc_config: Option<PathBuf>,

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

    /// Comma-delimited or repeatable least-privilege Safe Path B inner-call allowlist entries in
    /// `0xTARGET:0xSELECTOR` format (required when `tier2-safe-module` is enabled; `C2-21`).
    #[arg(long = "safe-module-allowlist", value_delimiter = ',')]
    safe_module_allowlist: Vec<String>,

    /// Optional file containing Safe Path B `(target, selector)` allowlist entries (JSON array of
    /// `"0xTARGET:0xSELECTOR"` / `{"target":"0x...","selector":"0x..."}` or newline-delimited
    /// `0xTARGET:0xSELECTOR`; `C2-21`).
    #[arg(long = "safe-module-allowlist-file")]
    safe_module_allowlist_file: Option<PathBuf>,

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

fn parse_chain_slug(raw: &str, flag_name: &str) -> Result<Chain, GuardianError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ethereum" | "mainnet" | "eth" | "1" => Ok(Chain::EthereumMainnet),
        "base" | "8453" => Ok(Chain::Base),
        "optimism" | "op" | "10" => Ok(Chain::Optimism),
        "arbitrum" | "arb" | "42161" => Ok(Chain::ArbitrumOne),
        other => Err(GuardianError::Io(format!(
            "unknown chain prefix '{other}' in {flag_name}"
        ))),
    }
}

fn parse_chain_rpc_entry(
    spec: &str,
    flag_name: &str,
) -> Result<(Option<Chain>, Url), GuardianError> {
    if let Some((prefix, raw_url)) = spec.split_once('=')
        && !prefix.contains(':')
    {
        let chain = parse_chain_slug(prefix, flag_name)?;
        let url = Url::parse(raw_url.trim()).map_err(|err| {
            GuardianError::Io(format!("invalid URL in {flag_name} '{spec}': {err}"))
        })?;
        return Ok((Some(chain), url));
    }
    let url = Url::parse(spec.trim())
        .map_err(|err| GuardianError::Io(format!("invalid URL in {flag_name} '{spec}': {err}")))?;
    Ok((None, url))
}

fn read_non_symlink_file_to_string(path: &Path, label: &str) -> Result<String, GuardianError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        GuardianError::Io(format!(
            "failed reading metadata for {label} {}: {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(GuardianError::Io(format!(
            "refusing to read {label} through symlink {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(GuardianError::Io(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    fs::read_to_string(path).map_err(|err| {
        GuardianError::Io(format!("failed reading {label} {}: {err}", path.display()))
    })
}

fn parse_selector_hex(raw: &str) -> Result<[u8; 4], GuardianError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() != 8 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "invalid 4-byte function selector '{raw}' in Safe module allowlist (expected 0x followed by 8 hex chars; E7106)"
        )));
    }
    let decoded = hex::decode(hex_part).map_err(|err| {
        GuardianError::SafeModuleOrGuardPolicy(format!(
            "failed decoding selector '{raw}' in Safe module allowlist: {err} (E7106)"
        ))
    })?;
    let sel: [u8; 4] = decoded.as_slice().try_into().map_err(|_| {
        GuardianError::SafeModuleOrGuardPolicy(format!(
            "selector '{raw}' did not decode to 4 bytes (E7106)"
        ))
    })?;
    Ok(sel)
}

fn parse_target_selector_entry(entry: &str) -> Result<(Address, [u8; 4]), GuardianError> {
    let trimmed = entry.trim();
    let Some((addr_str, sel_str)) = trimmed.split_once(':') else {
        return Err(GuardianError::SafeModuleOrGuardPolicy(format!(
            "invalid Safe module allowlist entry '{trimmed}': expected ADDRESS:0xSELECTOR (E7106)"
        )));
    };
    let addr: Address = addr_str.trim().parse().map_err(|err| {
        GuardianError::SafeModuleOrGuardPolicy(format!(
            "invalid target address '{addr_str}' in Safe module allowlist: {err} (E7106)"
        ))
    })?;
    if addr.is_zero() {
        return Err(GuardianError::SafeModuleOrGuardPolicy(
            "Safe module allowlist forbids zero target address (E7106)".to_owned(),
        ));
    }
    let sel = parse_selector_hex(sel_str)?;
    Ok((addr, sel))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AllowlistJsonItem {
    PairString(String),
    Object { target: Address, selector: String },
}

fn load_safe_module_allowlist(
    cli: &GuardianCli,
) -> Result<BTreeSet<(Address, [u8; 4])>, GuardianError> {
    let mut allowlist = BTreeSet::new();
    for raw in &cli.safe_module_allowlist {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        allowlist.insert(parse_target_selector_entry(trimmed)?);
    }

    if let Some(path) = cli.safe_module_allowlist_file.as_deref() {
        let text = read_non_symlink_file_to_string(path, "safe-module-allowlist-file")?;
        let trimmed = text.trim();
        if trimmed.starts_with('[') {
            let items: Vec<AllowlistJsonItem> = serde_json::from_str(trimmed).map_err(|err| {
                GuardianError::SafeModuleOrGuardPolicy(format!(
                    "invalid JSON in safe-module-allowlist-file {}: {err} (E7106)",
                    path.display()
                ))
            })?;
            for item in items {
                match item {
                    AllowlistJsonItem::PairString(pair) => {
                        allowlist.insert(parse_target_selector_entry(&pair)?);
                    }
                    AllowlistJsonItem::Object { target, selector } => {
                        if target.is_zero() {
                            return Err(GuardianError::SafeModuleOrGuardPolicy(
                                "Safe module allowlist file forbids zero target address (E7106)"
                                    .to_owned(),
                            ));
                        }
                        let sel = parse_selector_hex(&selector)?;
                        allowlist.insert((target, sel));
                    }
                }
            }
        } else {
            for line in text.lines() {
                let cleaned = line.split('#').next().unwrap_or("").trim();
                if cleaned.is_empty() {
                    continue;
                }
                for token in cleaned.split(',') {
                    let tok = token.trim();
                    if !tok.is_empty() {
                        allowlist.insert(parse_target_selector_entry(tok)?);
                    }
                }
            }
        }
    }

    Ok(allowlist)
}

fn load_exit_plans_from_file(path: &Path) -> Result<Vec<RegisteredExitPlan>, GuardianError> {
    let content = read_non_symlink_file_to_string(path, "exit-plan file")?;
    let trimmed = content.trim();
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<RegisteredExitPlan>>(trimmed).map_err(|err| {
            GuardianError::IntentMismatch(format!(
                "failed parsing authorized exit plan array {}: {err}",
                path.display()
            ))
        })
    } else {
        let plan = serde_json::from_str::<RegisteredExitPlan>(trimmed).map_err(|err| {
            GuardianError::IntentMismatch(format!(
                "failed parsing authorized exit plan file {}: {err}",
                path.display()
            ))
        })?;
        Ok(vec![plan])
    }
}

fn load_authorized_exit_plans(paths: &[PathBuf]) -> Result<Vec<RegisteredExitPlan>, GuardianError> {
    let mut loaded = Vec::new();
    for path in paths {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            GuardianError::Io(format!(
                "failed reading metadata for --exit-plans path {}: {err}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(GuardianError::Io(format!(
                "refusing to load --exit-plans through symlink {}",
                path.display()
            )));
        }
        if meta.file_type().is_file() {
            loaded.extend(load_exit_plans_from_file(path)?);
        } else if meta.file_type().is_dir() {
            let mut entries: Vec<PathBuf> = Vec::new();
            let dir_iter = fs::read_dir(path).map_err(|err| {
                GuardianError::Io(format!(
                    "failed listing --exit-plans directory {}: {err}",
                    path.display()
                ))
            })?;
            for entry_res in dir_iter {
                let entry = entry_res.map_err(|err| {
                    GuardianError::Io(format!(
                        "failed reading entry in --exit-plans directory {}: {err}",
                        path.display()
                    ))
                })?;
                let entry_path = entry.path();
                if entry_path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                    entries.push(entry_path);
                }
            }
            entries.sort();
            for file_path in entries {
                loaded.extend(load_exit_plans_from_file(&file_path)?);
            }
        } else {
            return Err(GuardianError::Io(format!(
                "--exit-plans path {} is neither a regular file nor a directory",
                path.display()
            )));
        }
    }

    if loaded.is_empty() {
        return Err(GuardianError::IntentMismatch(
            "no authorized exit plans loaded from --exit-plans; refusing to start with an empty plan registry"
                .to_owned(),
        ));
    }
    Ok(loaded)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErpcJsonConfig {
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    endpoints: BTreeMap<String, String>,
}

fn parse_erpc_config_endpoints(path: &Path) -> Result<BTreeMap<Chain, Url>, GuardianError> {
    let text = read_non_symlink_file_to_string(path, "--erpc-config")?;
    let trimmed = text.trim();
    let mut endpoints = BTreeMap::new();

    if trimmed.starts_with('{') {
        let parsed: ErpcJsonConfig = serde_json::from_str(trimmed).map_err(|err| {
            GuardianError::Io(format!(
                "invalid JSON in --erpc-config {}: {err}",
                path.display()
            ))
        })?;
        if let Some(base_url) = parsed.base_url {
            let base = base_url.trim_end_matches('/');
            for chain in Chain::ALL {
                let full = format!("{base}/main/evm/{}", chain.chain_id().0);
                let url = Url::parse(&full).map_err(|err| {
                    GuardianError::Io(format!("invalid eRPC base_url '{base_url}': {err}"))
                })?;
                endpoints.insert(chain, url);
            }
        }
        for (chain_key, raw_url) in parsed.endpoints {
            let chain = parse_chain_slug(&chain_key, "--erpc-config")?;
            let url = Url::parse(raw_url.trim()).map_err(|err| {
                GuardianError::Io(format!(
                    "invalid URL for chain '{chain_key}' in --erpc-config: {err}"
                ))
            })?;
            endpoints.insert(chain, url);
        }
        if endpoints.is_empty() {
            return Err(GuardianError::Io(format!(
                "--erpc-config {} declared zero replay endpoints",
                path.display()
            )));
        }
        return Ok(endpoints);
    }

    // Minimal deterministic YAML extractor for `infra/erpc/erpc.yaml` (`httpHostV4`, `httpPortV4`,
    // and first project `id`).
    let mut host = String::from("127.0.0.1");
    let mut port: Option<u16> = None;
    let mut project_id = String::from("main");
    let mut in_projects = false;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "projects:" {
            in_projects = true;
            continue;
        }
        if let Some(val) = line.strip_prefix("httpHostV4:") {
            let unquoted = val.trim().trim_matches('"').trim_matches('\'');
            if !unquoted.is_empty() && unquoted != "0.0.0.0" {
                host.clear();
                host.push_str(unquoted);
            }
        } else if let Some(val) = line.strip_prefix("httpPortV4:") {
            let unquoted = val.trim().trim_matches('"').trim_matches('\'');
            port = Some(unquoted.parse::<u16>().map_err(|err| {
                GuardianError::Io(format!(
                    "invalid httpPortV4 '{unquoted}' in --erpc-config {}: {err}",
                    path.display()
                ))
            })?);
        } else if in_projects
            && let Some(val) = line
                .strip_prefix("- id:")
                .or_else(|| line.strip_prefix("id:"))
        {
            let unquoted = val.trim().trim_matches('"').trim_matches('\'');
            if !unquoted.is_empty() {
                project_id.clear();
                project_id.push_str(unquoted);
                in_projects = false;
            }
        }
    }

    let listen_port = port.ok_or_else(|| {
        GuardianError::Io(format!(
            "--erpc-config {} missing httpPortV4 (or JSON base_url/endpoints)",
            path.display()
        ))
    })?;
    for chain in Chain::ALL {
        let full = format!(
            "http://{host}:{listen_port}/{project_id}/evm/{}",
            chain.chain_id().0
        );
        let url = Url::parse(&full).map_err(|err| {
            GuardianError::Io(format!(
                "failed building eRPC URL from --erpc-config {}: {err}",
                path.display()
            ))
        })?;
        endpoints.insert(chain, url);
    }
    Ok(endpoints)
}

fn build_replay_backend(
    cli: &GuardianCli,
    required_chains: &BTreeSet<Chain>,
) -> Result<GuardianReplayBackend, GuardianError> {
    let mut endpoints: BTreeMap<Chain, Url> = BTreeMap::new();
    if let Some(cfg_path) = cli.erpc_config.as_deref() {
        endpoints.extend(parse_erpc_config_endpoints(cfg_path)?);
    }

    let mut untagged_urls: Vec<Url> = Vec::new();
    for spec in &cli.replay_rpc_urls {
        match parse_chain_rpc_entry(spec, "--replay-rpc-url")? {
            (Some(chain), url) => {
                endpoints.insert(chain, url);
            }
            (None, url) => {
                untagged_urls.push(url);
            }
        }
    }
    if let Some(default_url) = untagged_urls.last() {
        for &chain in required_chains {
            if let std::collections::btree_map::Entry::Vacant(slot) = endpoints.entry(chain) {
                let parsed = Url::parse(default_url.as_str())
                    .map_err(|err| GuardianError::Io(format!("invalid --replay-rpc-url: {err}")))?;
                slot.insert(parsed);
            }
        }
    }

    if endpoints.is_empty() {
        return Err(GuardianError::Io(
            "no pinned replay RPC source configured; supply --replay-rpc-url or --erpc-config"
                .to_owned(),
        ));
    }

    for &chain in required_chains {
        if !endpoints.contains_key(&chain) {
            return Err(GuardianError::Io(format!(
                "loaded exit plan targets {chain} but no --replay-rpc-url / --erpc-config endpoint is configured for {chain}"
            )));
        }
    }

    let erpc_cfg = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .map_err(|err| {
        GuardianError::Io(format!(
            "replay RPC endpoint rejected by ADR-001 endpoint guard: {err}"
        ))
    })?;
    let client = ErpcClient::new(erpc_cfg).map_err(|err| {
        GuardianError::Io(format!("failed constructing replay ErpcClient: {err}"))
    })?;

    Ok(GuardianReplayBackend::ErpcPinned(
        ErpcReplayStateProvider::new(Arc::new(client)),
    ))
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
            let allowlist = load_safe_module_allowlist(cli)?;
            if cli.enable_safe_module_carveout && allowlist.is_empty() {
                return Err(GuardianError::SafeModuleOrGuardPolicy(
                    "--safe-module-allowlist or --safe-module-allowlist-file must supply at least one ADDRESS:0xSELECTOR entry when --enable-safe-module-carveout is set (E7106)"
                        .to_owned(),
                ));
            }
            let mut cfg =
                SafePinnedModuleConfig::disabled(safe_address, module_address, module_codehash);
            cfg.enabled = cli.enable_safe_module_carveout;
            cfg.allowed_module_impl_codehash = cli.safe_module_impl_codehash;
            cfg.allowed_targets_and_selectors = allowlist;
            Ok(GuardianCustodyPolicy::SafePinnedModulePathB(cfg))
        }
        CliCustodyTier::Tier2EoaNative => Ok(GuardianCustodyPolicy::EoaNativeArgOnly),
    }
}

fn initialize_guardian_daemon(
    mut cli: GuardianCli,
) -> Result<(GuardianDaemon<GuardianReplayBackend>, SecureUdsListener), GuardianError> {
    let policy = build_custody_policy(&cli)?;
    let signer = build_signer(&mut cli)?;
    let hmac_key = GuardianHmacKey::from_secret_file(&cli.hmac_key_file)?;
    let journal = ExecutionJournal::open(&cli.journal_db)?;

    // `C2-01`: Load all authorized exit plans BEFORE binding the UDS listener or reporting ready.
    let loaded_plans = load_authorized_exit_plans(&cli.exit_plans)?;
    let required_chains: BTreeSet<Chain> = loaded_plans.iter().map(|p| p.chain).collect();

    // `C2-01` & `C2-02`: Build pinned eRPC/RPC replay backend covering every loaded plan's chain.
    let state_db = build_replay_backend(&cli, &required_chains)?;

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
        let (maybe_chain, url) = parse_chain_rpc_entry(spec, "--rpc-url")?;
        sequencer_rpcs.insert(maybe_chain.unwrap_or(Chain::Base), url);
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

    // `C2-01` & `C2-04`: Authenticate & register every loaded exit plan before binding UDS.
    for plan in loaded_plans {
        daemon.register_exit_plan(plan)?;
    }

    let allowlist = if cli.allow_uids.is_empty() {
        PeerUidAllowlist::same_effective_uid()?
    } else {
        PeerUidAllowlist::from_uids(cli.allow_uids)
    };
    let listener = SecureUdsListener::bind(&cli.socket, allowlist)?;

    Ok((daemon, listener))
}

async fn run_guardian(cli: GuardianCli) -> Result<(), GuardianError> {
    let (mut daemon, listener) = initialize_guardian_daemon(cli)?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    tracing::info!(
        socket = %listener.socket_path().display(),
        tier = ?daemon.policy().wire_tier(),
        registered_plans = daemon.registered_plan_count(),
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::OpenOptions;
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    use alloy_primitives::{B256, Bytes as AlloyBytes, U256, address};
    use hpm_domain::{BlockRef, Chain, ExecutableId, IntentId, RunId, SimulationCertificate};
    use hpm_exec::{
        CustodyExitArtifact, GuardianCustodyPolicy, RegisteredExitPlan,
        compute_plan_approval_digest, compute_registered_exit_plan_digest,
        compute_sealed_executable_id,
    };
    use hpm_execution_ir::model::{
        ApprovedExecutable, Envelope, EoaTx, FeeCeiling, PlanApproval, SealedExecutable,
    };
    use tempfile::TempDir;

    use super::*;

    fn write_hmac_keyfile(dir: &Path) -> PathBuf {
        let key_path = dir.join("hmac.key");
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&key_path).expect("open hmac keyfile");
        f.write_all(hex::encode([0x42u8; 32]).as_bytes())
            .expect("write hmac key");
        key_path
    }

    fn build_valid_tier0_plan(chain: Chain) -> RegisteredExitPlan {
        let holder = address!("0x1111111111111111111111111111111111111111");
        let target = address!("0x2222222222222222222222222222222222222222");
        let plan_block = BlockRef {
            chain,
            number: 25_000_000,
            hash: B256::repeat_byte(0x11),
            parent_hash: B256::repeat_byte(0x10),
            state_root: B256::repeat_byte(0x12),
            timestamp: 1_780_000_000,
        };
        let mut exe = SealedExecutable {
            id: ExecutableId(B256::ZERO),
            step: 0,
            chain,
            envelope: Envelope::Eoa(EoaTx {
                from: holder,
                nonce: 0,
                to: target,
                value: U256::ZERO,
                data: AlloyBytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd]),
            }),
            deadline: 1_780_000_600,
            gas_ceiling: 150_000,
            bounds: Vec::new(),
            code_pins: Vec::new(),
            verify: Vec::new(),
            intents: Vec::new(),
        };
        exe.id = compute_sealed_executable_id(&exe, &plan_block);

        let mut fee_ceilings = BTreeMap::new();
        fee_ceilings.insert(
            chain,
            FeeCeiling {
                max_fee_per_gas: 5_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
            },
        );
        let mut approval = PlanApproval {
            digest: RunId(B256::ZERO),
            intent_id: IntentId(B256::repeat_byte(0x77)),
            executables: vec![ApprovedExecutable {
                id: exe.id,
                gas_ceiling: exe.gas_ceiling,
            }],
            fee_ceilings: fee_ceilings.clone(),
            cancel_fee_ceilings: fee_ceilings,
            expires_at_unix: 1_780_000_600,
        };
        approval.digest = compute_plan_approval_digest(&approval);

        let base_simulation_certificate = SimulationCertificate {
            execution_id: exe.id.0,
            approval_digest: approval.digest.0,
            block_ref: plan_block,
            mandate_hash: B256::repeat_byte(0x22),
            expires_at_unix_secs: 1_780_000_600,
            simulation_outcome_digest: B256::repeat_byte(0x33),
        };

        let mut plan = RegisteredExitPlan {
            policy_id: B256::repeat_byte(0xaa),
            exit_plan_digest: B256::ZERO,
            holder,
            chain,
            plan_block,
            outer_executable: exe,
            approval,
            base_simulation_certificate,
            custody_artifact: CustodyExitArtifact::Unsigned,
            default_gas_limit: 100_000,
            default_max_fee_per_gas: 2_000_000_000,
            default_max_priority_fee_per_gas: 100_000_000,
            hot_exit_commitment: None,
        };
        plan.exit_plan_digest = compute_registered_exit_plan_digest(&plan);
        plan
    }

    #[test]
    fn cli_parses_safe_module_allowlist_and_rejects_empty_when_enabled() {
        let dir = TempDir::new().expect("tempdir");
        let allow_file = dir.path().join("allowlist.json");
        fs::write(
            &allow_file,
            r#"[
                "0x2222222222222222222222222222222222222222:0x38ed1739",
                {"target": "0x3333333333333333333333333333333333333333", "selector": "0x414bf389"}
            ]"#,
        )
        .expect("write allowlist file");

        let cli = GuardianCli::try_parse_from([
            "hpm-guardian",
            "--journal-db",
            "/tmp/j.redb",
            "--hmac-key-file",
            "/tmp/h.key",
            "--exit-plans",
            "/tmp/plans.json",
            "--tier",
            "tier2-safe-module",
            "--enable-safe-module-carveout",
            "--safe-address",
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--safe-module-address",
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "--safe-module-codehash",
            "0x1111111111111111111111111111111111111111111111111111111111111111",
            "--safe-module-allowlist",
            "0x1111111111111111111111111111111111111111:0xdeadbeef",
            "--safe-module-allowlist-file",
            allow_file.to_str().expect("allow_file"),
        ])
        .expect("parse CLI with safe-module-allowlist");

        let policy = build_custody_policy(&cli).expect("build Safe Path B policy");
        let cfg = match policy {
            GuardianCustodyPolicy::SafePinnedModulePathB(cfg) => Some(cfg),
            _ => None,
        }
        .expect("expected SafePinnedModulePathB");
        assert!(cfg.enabled);
        assert_eq!(cfg.allowed_targets_and_selectors.len(), 3);
        assert!(cfg.allowed_targets_and_selectors.contains(&(
            address!("0x1111111111111111111111111111111111111111"),
            [0xde, 0xad, 0xbe, 0xef]
        )));
        assert!(cfg.allowed_targets_and_selectors.contains(&(
            address!("0x2222222222222222222222222222222222222222"),
            [0x38, 0xed, 0x17, 0x39]
        )));
        assert!(cfg.allowed_targets_and_selectors.contains(&(
            address!("0x3333333333333333333333333333333333333333"),
            [0x41, 0x4b, 0xf3, 0x89]
        )));

        // Enabled Safe Path B without any allowlist entries MUST fail closed!
        let empty_cli = GuardianCli::try_parse_from([
            "hpm-guardian",
            "--journal-db",
            "/tmp/j.redb",
            "--hmac-key-file",
            "/tmp/h.key",
            "--exit-plans",
            "/tmp/plans.json",
            "--tier",
            "tier2-safe-module",
            "--enable-safe-module-carveout",
            "--safe-address",
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--safe-module-address",
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "--safe-module-codehash",
            "0x1111111111111111111111111111111111111111111111111111111111111111",
        ])
        .expect("parse CLI");
        let err = build_custody_policy(&empty_cli)
            .expect_err("enabled Safe Path B with empty allowlist must fail closed");
        assert!(matches!(err, GuardianError::SafeModuleOrGuardPolicy(_)));
    }

    #[tokio::test]
    async fn startup_loads_and_authenticates_exit_plans_and_replay_rpc_before_ready() {
        let dir = TempDir::new().expect("tempdir");
        let key_path = write_hmac_keyfile(dir.path());
        let journal_path = dir.path().join("journal.redb");
        let socket_path = dir.path().join("guardian.sock");
        let plans_path = dir.path().join("exit_plans.json");

        let valid_plan = build_valid_tier0_plan(Chain::Base);
        fs::write(
            &plans_path,
            serde_json::to_string_pretty(&vec![valid_plan.clone()]).expect("serialize plans"),
        )
        .expect("write plans");

        // 1. Missing replay RPC source MUST fail closed.
        let no_rpc_cli = GuardianCli::try_parse_from([
            "hpm-guardian",
            "--socket",
            socket_path.to_str().expect("sock"),
            "--journal-db",
            journal_path.to_str().expect("journal"),
            "--hmac-key-file",
            key_path.to_str().expect("key"),
            "--exit-plans",
            plans_path.to_str().expect("plans"),
        ])
        .expect("parse CLI");
        let err = initialize_guardian_daemon(no_rpc_cli)
            .expect_err("missing replay RPC source must fail closed on startup");
        assert!(
            matches!(err, GuardianError::Io(_)),
            "expected GuardianError::Io for missing replay RPC, got: {err:?}"
        );

        // 2. Tampered exit plan digest MUST fail closed on startup BEFORE binding UDS.
        let mut tampered_plan = valid_plan;
        tampered_plan.exit_plan_digest = B256::repeat_byte(0xff);
        let tampered_path = dir.path().join("tampered.json");
        fs::write(
            &tampered_path,
            serde_json::to_string_pretty(&tampered_plan).expect("serialize tampered"),
        )
        .expect("write tampered");
        let tampered_cli = GuardianCli::try_parse_from([
            "hpm-guardian",
            "--socket",
            socket_path.to_str().expect("sock"),
            "--journal-db",
            journal_path.to_str().expect("journal"),
            "--hmac-key-file",
            key_path.to_str().expect("key"),
            "--exit-plans",
            tampered_path.to_str().expect("tampered"),
            "--replay-rpc-url",
            "base=http://127.0.0.1:4000/main/evm/8453",
        ])
        .expect("parse tampered CLI");
        let err = initialize_guardian_daemon(tampered_cli)
            .expect_err("tampered exit plan digest must be rejected during startup");
        assert!(matches!(err, GuardianError::IntentMismatch(_)));
        assert!(
            !socket_path.exists(),
            "UDS socket must NOT be bound when plan authentication fails"
        );

        // 3. Valid exit plan + eRPC YAML config loads and authenticates BEFORE ready!
        let erpc_yaml = dir.path().join("erpc.yaml");
        fs::write(
            &erpc_yaml,
            "server:\n  httpHostV4: \"127.0.0.1\"\n  httpPortV4: 4000\nprojects:\n  - id: main\n",
        )
        .expect("write erpc.yaml");
        let ok_cli = GuardianCli::try_parse_from([
            "hpm-guardian",
            "--socket",
            socket_path.to_str().expect("sock"),
            "--journal-db",
            journal_path.to_str().expect("journal"),
            "--hmac-key-file",
            key_path.to_str().expect("key"),
            "--exit-plans",
            plans_path.to_str().expect("plans"),
            "--erpc-config",
            erpc_yaml.to_str().expect("erpc.yaml"),
        ])
        .expect("parse valid CLI");
        let (daemon, listener) =
            initialize_guardian_daemon(ok_cli).expect("startup with valid plans + eRPC succeeds");
        assert_eq!(
            daemon.registered_plan_count(),
            1,
            "authorized exit plan must be registered before reporting ready"
        );
        assert!(
            listener.socket_path().exists(),
            "UDS socket must be bound once plans and replay backend are validated"
        );
    }
}

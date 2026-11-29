//! Workspace discovery, `hpm.toml` configuration, verified `ContractRegistry` &
//! `ProtocolModuleRegistry` loading, and canonical asset/chain parsing.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::Arc;

use alloy_primitives::{Address, address};
use hpm_domain::{AssetId, AsyncExecutionStrategy, Chain, ExecutionTarget, MakinaDialect};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;
use serde::{Deserialize, Serialize};

use crate::error::CliError;

/// Canonical Ethereum Mainnet USDC address (`6` decimals).
pub const MAINNET_USDC: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
/// Canonical Base Mainnet USDC address (`6` decimals).
pub const BASE_USDC: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
/// Canonical Ethereum Mainnet WETH9 address (`18` decimals).
pub const MAINNET_WETH: Address = address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
/// Canonical Base & Optimism OP-Stack WETH9 predeploy address (`18` decimals).
pub const BASE_WETH: Address = address!("0x4200000000000000000000000000000000000006");
/// Canonical Arbitrum One WETH9 address (`18` decimals).
pub const ARBITRUM_WETH: Address = address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1");

/// Returns the canonical wrapped-native WETH9 contract address for `chain`.
#[must_use]
pub const fn canonical_weth_for_chain(chain: Chain) -> Address {
    match chain {
        Chain::EthereumMainnet => MAINNET_WETH,
        Chain::Base | Chain::Optimism => BASE_WETH,
        Chain::ArbitrumOne => ARBITRUM_WETH,
    }
}
/// Canonical Ethereum Mainnet cbBTC address (`8` decimals).
pub const MAINNET_CBBTC: Address = address!("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf");
/// Canonical Base Mainnet cbBTC address (`8` decimals).
pub const BASE_CBBTC: Address = address!("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf");

/// Project-level `hpm.toml` configuration file (`SPEC-09 §3.2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpmProjectConfig {
    /// Canonical schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Local `erpc` base URL.
    pub erpc_url: String,
    /// Enabled chain slugs (e.g. `["mainnet", "base"]`).
    pub chains: Vec<String>,
    /// Accounting denominator symbol (`"USDC"`, `"ETH"`, `"cbBTC"`, or `0x...`).
    pub base_currency: String,
    /// Default execution backend (`"weiroll"`, `"makina"`, `"multicall3"`, `"raw_calldata"`).
    pub default_backend: String,
    /// Default cross-chain async execution strategy (`"parallel_pre_async"` or `"sequential_source_first"`).
    pub async_strategy: String,
    /// Risk & scam-drain mandate parameters.
    pub risk: HpmRiskConfig,
}

/// Risk & scam-drain caps serialized in `hpm.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpmRiskConfig {
    /// Max tolerated swap slippage in basis points.
    pub max_slippage_bps: u32,
    /// Spread warning threshold in basis points.
    pub inefficiency_warn_bps: u32,
    /// Hard fail-closed drain block threshold in basis points.
    pub max_net_loss_block_bps: u32,
    /// Whether verified contract codehashes are mandatory.
    pub require_verified_codehash: bool,
}

impl Default for HpmProjectConfig {
    fn default() -> Self {
        Self {
            schema_version: String::from(hpm_domain::SCHEMA_VERSION),
            erpc_url: String::from(hpm_rpc::DEFAULT_ERPC_BASE_URL),
            chains: vec![String::from("mainnet"), String::from("base")],
            base_currency: String::from("USDC"),
            default_backend: String::from("weiroll"),
            async_strategy: String::from("parallel_pre_async"),
            risk: HpmRiskConfig {
                max_slippage_bps: 50,
                inefficiency_warn_bps: 100,
                max_net_loss_block_bps: 250,
                require_verified_codehash: true,
            },
        }
    }
}

/// Loaded workspace registries (`contracts/manifest.toml` + `protocols/manifest.toml`).
#[derive(Debug)]
pub struct WorkspaceRegistries {
    /// Canonical workspace root path containing `contracts/` and `protocols/`.
    pub root: PathBuf,
    /// Verified onchain contract & ABI registry (`118` contracts / `80` ABIs).
    pub contracts: Arc<ContractRegistry>,
    /// Verified `ADR-025` content-addressed `.hcl` protocol module registry (`35` modules).
    pub protocols: ProtocolModuleRegistry,
}

impl WorkspaceRegistries {
    /// Discovers the workspace root (preferring `explicit_root`, then `HPM_WORKSPACE_ROOT`, then
    /// walking ancestors of cwd, then checking `CARGO_MANIFEST_DIR` parent during cargo runs) and
    /// loads both [`ContractRegistry`] and [`ProtocolModuleRegistry`].
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Usage`] if workspace manifests cannot be located, or
    /// [`CliError::Compile`] if manifest/SHA-256 verification fails.
    pub fn load(explicit_root: Option<&Path>) -> Result<Self, CliError> {
        let root = resolve_workspace_root(explicit_root)?;
        let contracts_dir = root.join("contracts");
        let contracts = Arc::new(ContractRegistry::load_from_dir(&contracts_dir)?);
        let protocols = ProtocolModuleRegistry::load_from_workspace(&root)?;
        Ok(Self {
            root,
            contracts,
            protocols,
        })
    }
}

/// Resolves the HPM workspace root containing `contracts/manifest.toml` and `protocols/manifest.toml`.
///
/// # Errors
///
/// Returns [`CliError::Usage`] if no valid workspace root is found.
pub fn resolve_workspace_root(explicit_root: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(dir) = explicit_root {
        if has_workspace_manifests(dir) {
            return Ok(PathBuf::from(dir));
        }
        return Err(CliError::usage(format!(
            "workspace root '{}' missing contracts/manifest.toml or protocols/manifest.toml",
            dir.display()
        )));
    }

    if let Ok(env_root) = env::var("HPM_WORKSPACE_ROOT") {
        let candidate = PathBuf::from(&env_root);
        if has_workspace_manifests(&candidate) {
            return Ok(candidate);
        }
    }

    if let Ok(cwd) = env::current_dir()
        && let Some(found) = walk_up_for_manifests(&cwd)
    {
        return Ok(found);
    }

    if let Ok(exe) = env::current_exe()
        && let Some(found) = walk_up_for_manifests(&exe)
    {
        return Ok(found);
    }

    let compile_time_crate = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(found) = walk_up_for_manifests(&compile_time_crate) {
        return Ok(found);
    }

    Err(CliError::usage(
        "could not locate HPM workspace root (contracts/manifest.toml & protocols/manifest.toml); pass --workspace-root <PATH> or set HPM_WORKSPACE_ROOT",
    ))
}

fn walk_up_for_manifests(start: &Path) -> Option<PathBuf> {
    let mut cursor = Some(start);
    while let Some(dir) = cursor {
        if has_workspace_manifests(dir) {
            return Some(PathBuf::from(dir));
        }
        cursor = dir.parent();
    }
    None
}

fn has_workspace_manifests(dir: &Path) -> bool {
    dir.join("contracts").join("manifest.toml").is_file()
        && dir.join("protocols").join("manifest.toml").is_file()
}

/// Loads `hpm.toml` when present, returning [`HpmProjectConfig::default`] if the default file
/// does not exist.
///
/// # Errors
///
/// Returns [`CliError::Codec`] if the TOML file exists but cannot be parsed.
pub fn load_project_config(path: &Path) -> Result<HpmProjectConfig, CliError> {
    if !path.exists() {
        return Ok(HpmProjectConfig::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| CliError::io("read hpm.toml", e))?;
    toml::from_str(&raw).map_err(|e| CliError::Codec {
        detail: format!("failed parsing {}: {e}", path.display()),
    })
}

/// Parses a chain CLI argument (`mainnet`, `ethereum`, `1`, `base`, `8453`, `optimism`, `10`,
/// `arbitrum`, `42161`).
///
/// # Errors
///
/// Returns [`CliError::Usage`] for unrecognized chain names.
pub fn parse_chain_arg(raw: &str) -> Result<Chain, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "ethereum" | "eth" | "1" => Ok(Chain::EthereumMainnet),
        "base" | "8453" => Ok(Chain::Base),
        "optimism" | "op" | "10" => Ok(Chain::Optimism),
        "arbitrum" | "arb" | "42161" => Ok(Chain::ArbitrumOne),
        other => Err(CliError::usage(format!(
            "unsupported chain '{other}'; expected mainnet, base, optimism, or arbitrum"
        ))),
    }
}

/// Returns the canonical lowercase CLI slug for `chain`.
#[must_use]
pub const fn chain_slug(chain: Chain) -> &'static str {
    match chain {
        Chain::EthereumMainnet => "mainnet",
        Chain::Base => "base",
        Chain::Optimism => "optimism",
        Chain::ArbitrumOne => "arbitrum",
    }
}

/// Parses an execution backend CLI flag (`weiroll`, `makina`, `makina-medici`, `makina-core-v2`,
/// `makina-x`, `multicall3`, `raw_calldata`).
///
/// # Errors
///
/// Returns [`CliError::Usage`] on unknown backend strings.
pub fn parse_backend_arg(raw: &str) -> Result<ExecutionTarget, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "weiroll" => Ok(ExecutionTarget::Weiroll),
        "makina" | "makina-core-v2" | "makina_core_v2" => Ok(ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        }),
        "makina-medici" | "medici" | "medici_v1" => Ok(ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        }),
        "makina-x" | "makina_x" => Ok(ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX,
        }),
        "multicall3" | "mc3" => Ok(ExecutionTarget::Multicall3),
        "raw_calldata" | "raw-calldata" | "raw" => Ok(ExecutionTarget::RawCalldata),
        other => Err(CliError::usage(format!(
            "unsupported backend '{other}'; expected weiroll, makina, multicall3, or raw_calldata"
        ))),
    }
}

/// Parses a cross-chain async execution strategy CLI flag.
///
/// # Errors
///
/// Returns [`CliError::Usage`] on unknown strategy names.
pub fn parse_async_strategy_arg(raw: &str) -> Result<AsyncExecutionStrategy, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "parallel_pre_async" | "parallel-pre-async" | "parallel" => {
            Ok(AsyncExecutionStrategy::ParallelPreAsync)
        }
        "sequential_source_first" | "sequential-source-first" | "sequential" => {
            Ok(AsyncExecutionStrategy::SequentialSourceFirst)
        }
        other => Err(CliError::usage(format!(
            "unsupported async strategy '{other}'; expected parallel_pre_async or sequential_source_first"
        ))),
    }
}

/// Resolved accounting denominator currency metadata (zero floats).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedBaseCurrency {
    /// Canonical domain asset identifier.
    pub asset_id: AssetId,
    /// Explicit denomination label (e.g. `"USDC"`, `"ETH"`, `"cbBTC"`).
    pub symbol: &'static str,
    /// Decimal scaling exponent (`6`, `18`, `8`).
    pub decimals: u8,
}

/// Resolves `--base-currency` (`USDC`, `ETH`, `WETH`, `cbBTC`, or explicit `0x...` ERC-20) on `chain`.
///
/// # Errors
///
/// Returns [`CliError::Usage`] for unrecognized symbols or malformed hex addresses.
pub fn resolve_base_currency(raw: &str, chain: Chain) -> Result<ResolvedBaseCurrency, CliError> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "USDC" => {
            let addr = match chain {
                Chain::Base => BASE_USDC,
                Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne => MAINNET_USDC,
            };
            Ok(ResolvedBaseCurrency {
                asset_id: AssetId::erc20(chain, addr),
                symbol: "USDC",
                decimals: 6,
            })
        }
        "ETH" => Ok(ResolvedBaseCurrency {
            asset_id: AssetId::native(chain),
            symbol: "ETH",
            decimals: 18,
        }),
        "WETH" => Ok(ResolvedBaseCurrency {
            asset_id: AssetId::erc20(chain, canonical_weth_for_chain(chain)),
            symbol: "WETH",
            decimals: 18,
        }),
        "CBBTC" => {
            let addr = match chain {
                Chain::Base => BASE_CBBTC,
                Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne => MAINNET_CBBTC,
            };
            Ok(ResolvedBaseCurrency {
                asset_id: AssetId::erc20(chain, addr),
                symbol: "cbBTC",
                decimals: 8,
            })
        }
        _ => {
            let addr = Address::from_str(trimmed).map_err(|_| {
                CliError::usage(format!(
                    "unsupported base currency '{trimmed}'; expected USDC, ETH, WETH, cbBTC, or a 0x-prefixed EVM address"
                ))
            })?;
            Ok(ResolvedBaseCurrency {
                asset_id: AssetId::erc20(chain, addr),
                symbol: "BASE",
                decimals: 18,
            })
        }
    }
}

/// Parses key=value variable overrides from `--var k=v` arguments.
///
/// # Errors
///
/// Returns [`CliError::Usage`] if an entry lacks `=` or has an empty key.
pub fn parse_var_bindings(
    vars: &[String],
) -> Result<std::collections::BTreeMap<String, String>, CliError> {
    let mut out = std::collections::BTreeMap::new();
    for entry in vars {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(CliError::usage(format!(
                "invalid --var '{entry}'; expected KEY=VALUE"
            )));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(CliError::usage(format!(
                "empty variable name in --var '{entry}'"
            )));
        }
        out.insert(String::from(key), String::from(v.trim()));
    }
    Ok(out)
}

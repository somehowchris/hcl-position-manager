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
/// Canonical Optimism Mainnet native USDC address (`6` decimals).
pub const OP_USDC: Address = address!("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85");
/// Canonical Arbitrum One native USDC address (`6` decimals).
pub const ARB_USDC: Address = address!("0xaf88d065e77c8cC2239327C5EDb3A432268e5831");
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

const MAINNET_CANONICAL_ERC20S: &[(Address, &str, u8)] = &[
    (MAINNET_USDC, "USDC", 6),
    (
        address!("0xdAC17F958D2ee523a2206206994597C13D831ec7"),
        "USDT",
        6,
    ),
    (MAINNET_WETH, "WETH", 18),
    (
        address!("0x6B175474E89094C44Da98b954EedeAC495271d0F"),
        "DAI",
        18,
    ),
    (
        address!("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"),
        "wstETH",
        18,
    ),
    (MAINNET_CBBTC, "cbBTC", 8),
    (
        address!("0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"),
        "WBTC",
        8,
    ),
];

const BASE_CANONICAL_ERC20S: &[(Address, &str, u8)] = &[
    (BASE_USDC, "USDC", 6),
    (
        address!("0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA"),
        "USDbC",
        6,
    ),
    (BASE_WETH, "WETH", 18),
    (
        address!("0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb"),
        "DAI",
        18,
    ),
    (
        address!("0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452"),
        "wstETH",
        18,
    ),
    (BASE_CBBTC, "cbBTC", 8),
];

const OP_CANONICAL_ERC20S: &[(Address, &str, u8)] = &[
    (OP_USDC, "USDC", 6),
    (
        address!("0x7F5c764cBc14f9669B88837ca1490cCa17c31607"),
        "USDC.e",
        6,
    ),
    (
        address!("0x94b008aA00579c1307B0EF2c499aD98a8ce58e58"),
        "USDT",
        6,
    ),
    (BASE_WETH, "WETH", 18),
    (
        address!("0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1"),
        "DAI",
        18,
    ),
    (
        address!("0x1F32b1c2345538c0c6f582fCB022739c4A194Ebb"),
        "wstETH",
        18,
    ),
    (
        address!("0x68f180fcCe6836688e9084f035309E29Bf0A2095"),
        "WBTC",
        8,
    ),
];

const ARB_CANONICAL_ERC20S: &[(Address, &str, u8)] = &[
    (ARB_USDC, "USDC", 6),
    (
        address!("0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8"),
        "USDC.e",
        6,
    ),
    (
        address!("0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9"),
        "USDT",
        6,
    ),
    (ARBITRUM_WETH, "WETH", 18),
    (
        address!("0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1"),
        "DAI",
        18,
    ),
    (
        address!("0x5979D7b546E38E414F7E9822514be443A4800529"),
        "wstETH",
        18,
    ),
    (
        address!("0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f"),
        "WBTC",
        8,
    ),
];

/// Looks up canonical `(symbol, decimals)` for a known ERC-20 denominator on `chain`.
#[must_use]
pub fn canonical_erc20_base_metadata(chain: Chain, addr: Address) -> Option<(&'static str, u8)> {
    let table = match chain {
        Chain::EthereumMainnet => MAINNET_CANONICAL_ERC20S,
        Chain::Base => BASE_CANONICAL_ERC20S,
        Chain::Optimism => OP_CANONICAL_ERC20S,
        Chain::ArbitrumOne => ARB_CANONICAL_ERC20S,
    };
    table
        .iter()
        .find(|(known, _, _)| *known == addr)
        .map(|(_, sym, dec)| (*sym, *dec))
}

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

    /// Discovers the workspace root identically to [`Self::load`], loads [`ContractRegistry`], and
    /// loads only the transitive [`ProtocolModuleRegistry`] closure referenced by
    /// `strategy_source` (falling back to the full manifest when `strategy_source` has syntax
    /// errors or a non-literal `module.source` expression).
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Usage`] if workspace manifests cannot be located, or
    /// [`CliError::Compile`] if manifest/SHA-256 verification fails.
    pub fn load_for_strategy_source(
        explicit_root: Option<&Path>,
        strategy_source: &str,
    ) -> Result<Self, CliError> {
        let root = resolve_workspace_root(explicit_root)?;
        let contracts_dir = root.join("contracts");
        let contracts = Arc::new(ContractRegistry::load_from_dir(&contracts_dir)?);
        let protocols = ProtocolModuleRegistry::load_for_strategy_source(&root, strategy_source)?;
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
                Chain::EthereumMainnet => MAINNET_USDC,
                Chain::Base => BASE_USDC,
                Chain::Optimism => OP_USDC,
                Chain::ArbitrumOne => ARB_USDC,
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
                Chain::EthereumMainnet => MAINNET_CBBTC,
                Chain::Base => BASE_CBBTC,
                Chain::Optimism | Chain::ArbitrumOne => {
                    return Err(CliError::usage(format!(
                        "cbBTC does not have a canonical deployment registered on chain '{}'; use USDC, ETH, WETH, or a canonical ERC-20 address on that chain",
                        chain_slug(chain)
                    )));
                }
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
                    "unsupported base currency '{trimmed}'; expected USDC, ETH, WETH, cbBTC, or a canonical 0x-prefixed ERC-20 address"
                ))
            })?;
            let Some((symbol, decimals)) = canonical_erc20_base_metadata(chain, addr) else {
                return Err(CliError::usage(format!(
                    "unrecognized ERC-20 base currency '{addr:#x}' on chain '{}' (cannot safely infer decimals without fabricating 18); use USDC, ETH, WETH, cbBTC, or a canonical base token on that chain",
                    chain_slug(chain)
                )));
            };
            Ok(ResolvedBaseCurrency {
                asset_id: AssetId::erc20(chain, addr),
                symbol,
                decimals,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_base_currency_maps_optimism_and_arbitrum_usdc_and_rejects_unknown_erc20()
    -> Result<(), String> {
        let op = resolve_base_currency("USDC", Chain::Optimism)
            .map_err(|e| format!("OP USDC failed: {e}"))?;
        if op.asset_id != AssetId::erc20(Chain::Optimism, OP_USDC) || op.decimals != 6 {
            return Err(format!("unexpected OP USDC resolution: {op:?}"));
        }
        let arb = resolve_base_currency("USDC", Chain::ArbitrumOne)
            .map_err(|e| format!("ARB USDC failed: {e}"))?;
        if arb.asset_id != AssetId::erc20(Chain::ArbitrumOne, ARB_USDC) || arb.decimals != 6 {
            return Err(format!("unexpected ARB USDC resolution: {arb:?}"));
        }
        let arb_by_addr = resolve_base_currency(
            "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
            Chain::ArbitrumOne,
        )
        .map_err(|e| format!("ARB USDC explicit addr failed: {e}"))?;
        if arb_by_addr.decimals != 6 || arb_by_addr.symbol != "USDC" {
            return Err(format!("unexpected ARB explicit USDC: {arb_by_addr:?}"));
        }
        if resolve_base_currency("0x1111111111111111111111111111111111111111", Chain::Base).is_ok()
        {
            return Err(String::from(
                "unknown arbitrary ERC-20 base currency must fail closed instead of fabricating 18 decimals",
            ));
        }
        Ok(())
    }

    #[test]
    fn load_for_strategy_source_loads_only_referenced_closure() -> Result<(), String> {
        let full = WorkspaceRegistries::load(None).map_err(|e| format!("full load: {e}"))?;
        let ex06_path = full
            .root
            .join("examples/06-base-weth-concrete-revm-call.hcl");
        let ex06_src = fs::read_to_string(&ex06_path).map_err(|e| format!("read ex06: {e}"))?;
        let on_demand =
            WorkspaceRegistries::load_for_strategy_source(Some(&full.root), ex06_src.as_str())
                .map_err(|e| format!("on-demand load: {e}"))?;
        if on_demand.protocols.len() != 2 || on_demand.protocols.len() >= full.protocols.len() {
            return Err(format!(
                "expected 2 protocol modules for ex06 (< {}), got {}",
                full.protocols.len(),
                on_demand.protocols.len()
            ));
        }
        if on_demand.contracts.abi_count() != full.contracts.abi_count()
            || on_demand.root != full.root
        {
            return Err(format!(
                "workspace/contract registry mismatch: abi_count {} vs {}",
                on_demand.contracts.abi_count(),
                full.contracts.abi_count()
            ));
        }
        Ok(())
    }
}

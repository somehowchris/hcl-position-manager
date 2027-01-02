//! Workspace discovery, `hpm.toml` configuration, verified `ContractRegistry` &
//! `ProtocolModuleRegistry` loading, and canonical asset/chain parsing.

use std::env;
use std::fs::File;
use std::io::{self, Read as _};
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

impl HpmProjectConfig {
    /// Parses an `hpm.toml` document with a zero-DOM single-pass fast path for canonical layouts,
    /// falling back to `toml::from_str` on any non-canonical syntax or validation error so all
    /// valid TOML and `toml::de::Error` diagnostics stay 100% identical.
    ///
    /// # Errors
    ///
    /// Returns a `toml::de::Error` if the TOML syntax or schema is invalid.
    pub fn from_toml_str(raw: &str) -> Result<Self, toml::de::Error> {
        if let Some(parsed) = try_parse_project_config_fast(raw) {
            return Ok(parsed);
        }
        toml::from_str(raw)
    }
}

#[inline]
const fn is_toml_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

#[inline]
fn trim_toml_ws(s: &str) -> &str {
    let bytes = s.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return "";
    };
    if !is_toml_ws(first) && !is_toml_ws(last) {
        return s;
    }
    let Some(start) = bytes.iter().position(|&b| !is_toml_ws(b)) else {
        return "";
    };
    let Some(end) = bytes.iter().rposition(|&b| !is_toml_ws(b)) else {
        return "";
    };
    s.get(start..=end).unwrap_or("")
}

#[inline]
fn is_valid_toml_comment(comment: &str) -> bool {
    comment
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

#[inline]
fn has_valid_toml_trailing(rest: &str) -> bool {
    let trimmed = trim_toml_ws(rest);
    if trimmed.is_empty() {
        return true;
    }
    trimmed.strip_prefix('#').is_some_and(is_valid_toml_comment)
}

/// Scans a plain TOML basic string `"..."` (without escapes or control bytes) or single-line
/// literal string `'...'` (rejecting `'''` multiline literals and disallowed control bytes) from
/// the start of `s`, returning `(inner, remainder_after_closing_quote)`.
#[inline]
fn scan_plain_str(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('"') {
        let bytes = rest.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                let inner = rest.get(..idx)?;
                let after = rest.get(idx.saturating_add(1)..)?;
                return Some((inner, after));
            }
            if b == b'\\' || b < 0x20 || b == 0x7f {
                return None;
            }
        }
        return None;
    }
    let rest = s.strip_prefix('\'')?;
    if rest.starts_with("''") {
        return None;
    }
    let bytes = rest.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\'' {
            let inner = rest.get(..idx)?;
            let after = rest.get(idx.saturating_add(1)..)?;
            return Some((inner, after));
        }
        if (b < 0x20 && b != b'\t') || b == 0x7f {
            return None;
        }
    }
    None
}

#[inline]
fn parse_basic_str_line(val: &str) -> Option<&str> {
    let (inner, after) = scan_plain_str(val)?;
    has_valid_toml_trailing(after).then_some(inner)
}

#[inline]
fn parse_plain_u32_line(val: &str) -> Option<u32> {
    let bytes = val.as_bytes();
    let end = bytes
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    let digits = val.get(..end)?;
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    if !has_valid_toml_trailing(val.get(end..)?) {
        return None;
    }
    let mut acc = 0_u32;
    for &b in digits.as_bytes() {
        let d = u32::from(b.wrapping_sub(b'0'));
        acc = acc.checked_mul(10)?.checked_add(d)?;
    }
    Some(acc)
}

#[inline]
fn parse_bool_line(val: &str) -> Option<bool> {
    if let Some(after) = val.strip_prefix("true")
        && has_valid_toml_trailing(after)
    {
        return Some(true);
    }
    if let Some(after) = val.strip_prefix("false")
        && has_valid_toml_trailing(after)
    {
        return Some(false);
    }
    None
}

/// Yields the next line slice and remaining input; strips a single trailing `\r` ONLY when
/// terminated by `\n` (standalone `\r` at EOF or mid-line returns `None` to trigger fallback).
#[inline]
fn next_toml_line(rest: &str) -> Option<(&str, &str)> {
    let bytes = rest.as_bytes();
    let (line, next) = match bytes.iter().position(|&b| b == b'\n') {
        Some(nl) => {
            let raw_line = rest.get(..nl)?;
            let stripped = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            (stripped, rest.get(nl.saturating_add(1)..)?)
        }
        None => (rest, ""),
    };
    if line.as_bytes().contains(&b'\r') {
        return None;
    }
    Some((line, next))
}

/// Parses a single-line or multi-line TOML string array (`[...]`) starting at `[`, returning the
/// parsed strings and the remaining unconsumed document after the closing line.
fn parse_str_array<'a>(first_val: &'a str, mut rest: &'a str) -> Option<(Vec<String>, &'a str)> {
    let mut cur = first_val.strip_prefix('[')?;
    let mut items = Vec::with_capacity(4);
    let mut expect_comma_or_end = false;

    loop {
        cur = trim_toml_ws(cur);
        if cur.is_empty() || cur.starts_with('#') {
            if let Some(comment) = cur.strip_prefix('#')
                && !is_valid_toml_comment(comment)
            {
                return None;
            }
            if rest.is_empty() {
                return None;
            }
            let (next_line, next_rest) = next_toml_line(rest)?;
            cur = next_line;
            rest = next_rest;
            continue;
        }
        if let Some(after_close) = cur.strip_prefix(']') {
            return has_valid_toml_trailing(after_close).then_some((items, rest));
        }
        if expect_comma_or_end {
            cur = cur.strip_prefix(',')?;
            expect_comma_or_end = false;
            continue;
        }
        let (item, after_item) = scan_plain_str(cur)?;
        items.push(String::from(item));
        cur = after_item;
        expect_comma_or_end = true;
    }
}

fn try_parse_project_config_fast(raw: &str) -> Option<HpmProjectConfig> {
    let mut schema_version: Option<&str> = None;
    let mut erpc_url: Option<&str> = None;
    let mut chains: Option<Vec<String>> = None;
    let mut base_currency: Option<&str> = None;
    let mut default_backend: Option<&str> = None;
    let mut async_strategy: Option<&str> = None;

    let mut saw_risk = false;
    let mut in_risk = false;
    let mut max_slippage_bps: Option<u32> = None;
    let mut inefficiency_warn_bps: Option<u32> = None;
    let mut max_net_loss_block_bps: Option<u32> = None;
    let mut require_verified_codehash: Option<bool> = None;

    let mut rest = raw;
    while !rest.is_empty() {
        let (line, next_rest) = next_toml_line(rest)?;
        rest = next_rest;
        let trimmed = trim_toml_ws(line);
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            if !is_valid_toml_comment(comment) {
                return None;
            }
            continue;
        }
        if let Some(after_open) = trimmed.strip_prefix('[') {
            let close = after_open.find(']')?;
            let header = trim_toml_ws(after_open.get(..close)?);
            let after_close = after_open.get(close.saturating_add(1)..)?;
            if header != "risk" || !has_valid_toml_trailing(after_close) || saw_risk {
                return None;
            }
            saw_risk = true;
            in_risk = true;
            continue;
        }

        let eq = trimmed.find('=')?;
        let key = trim_toml_ws(trimmed.get(..eq)?);
        let val = trim_toml_ws(trimmed.get(eq.saturating_add(1)..)?);

        if in_risk {
            match key {
                "max_slippage_bps" if max_slippage_bps.is_none() => {
                    max_slippage_bps = Some(parse_plain_u32_line(val)?);
                }
                "inefficiency_warn_bps" if inefficiency_warn_bps.is_none() => {
                    inefficiency_warn_bps = Some(parse_plain_u32_line(val)?);
                }
                "max_net_loss_block_bps" if max_net_loss_block_bps.is_none() => {
                    max_net_loss_block_bps = Some(parse_plain_u32_line(val)?);
                }
                "require_verified_codehash" if require_verified_codehash.is_none() => {
                    require_verified_codehash = Some(parse_bool_line(val)?);
                }
                _ => return None,
            }
        } else {
            match key {
                "schema_version" if schema_version.is_none() => {
                    schema_version = Some(parse_basic_str_line(val)?);
                }
                "erpc_url" if erpc_url.is_none() => {
                    erpc_url = Some(parse_basic_str_line(val)?);
                }
                "chains" if chains.is_none() => {
                    let (parsed_chains, after_arr) = parse_str_array(val, rest)?;
                    chains = Some(parsed_chains);
                    rest = after_arr;
                }
                "base_currency" if base_currency.is_none() => {
                    base_currency = Some(parse_basic_str_line(val)?);
                }
                "default_backend" if default_backend.is_none() => {
                    default_backend = Some(parse_basic_str_line(val)?);
                }
                "async_strategy" if async_strategy.is_none() => {
                    async_strategy = Some(parse_basic_str_line(val)?);
                }
                _ => return None,
            }
        }
    }

    if !saw_risk {
        return None;
    }
    Some(HpmProjectConfig {
        schema_version: String::from(schema_version?),
        erpc_url: String::from(erpc_url?),
        chains: chains?,
        base_currency: String::from(base_currency?),
        default_backend: String::from(default_backend?),
        async_strategy: String::from(async_strategy?),
        risk: HpmRiskConfig {
            max_slippage_bps: max_slippage_bps?,
            inefficiency_warn_bps: inefficiency_warn_bps?,
            max_net_loss_block_bps: max_net_loss_block_bps?,
            require_verified_codehash: require_verified_codehash?,
        },
    })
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
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HpmProjectConfig::default()),
        Err(e) => return Err(CliError::io("read hpm.toml", e)),
    };

    let mut stack = [0_u8; 4096];
    let mut len = 0_usize;
    while len < stack.len() {
        let Some(dst) = stack.get_mut(len..) else {
            break;
        };
        match file.read(dst) {
            Ok(0) => {
                let bytes = stack.get(..len).unwrap_or(&[]);
                let raw = core::str::from_utf8(bytes).map_err(|_| {
                    CliError::io(
                        "read hpm.toml",
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "stream did not contain valid UTF-8",
                        ),
                    )
                })?;
                return HpmProjectConfig::from_toml_str(raw).map_err(|e| CliError::Codec {
                    detail: format!("failed parsing {}: {e}", path.display()),
                });
            }
            Ok(n) => len = len.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(CliError::io("read hpm.toml", e)),
        }
    }

    let mut buf = Vec::with_capacity(stack.len().saturating_mul(2));
    buf.extend_from_slice(&stack);
    file.read_to_end(&mut buf)
        .map_err(|e| CliError::io("read hpm.toml", e))?;
    let raw = String::from_utf8(buf).map_err(|_| {
        CliError::io(
            "read hpm.toml",
            io::Error::new(
                io::ErrorKind::InvalidData,
                "stream did not contain valid UTF-8",
            ),
        )
    })?;
    HpmProjectConfig::from_toml_str(&raw).map_err(|e| CliError::Codec {
        detail: format!("failed parsing {}: {e}", path.display()),
    })
}

#[cold]
#[inline(never)]
fn unsupported_chain_err(trimmed: &str) -> CliError {
    let other = trimmed.to_ascii_lowercase();
    CliError::usage(format!(
        "unsupported chain '{other}'; expected mainnet, base, optimism, or arbitrum"
    ))
}

/// Parses a chain CLI argument (`mainnet`, `ethereum`, `1`, `base`, `8453`, `optimism`, `10`,
/// `arbitrum`, `42161`).
///
/// # Errors
///
/// Returns [`CliError::Usage`] for unrecognized chain names.
pub fn parse_chain_arg(raw: &str) -> Result<Chain, CliError> {
    let trimmed = raw.trim();
    match trimmed.len() {
        1 if trimmed == "1" => Ok(Chain::EthereumMainnet),
        2 if trimmed == "10" || trimmed.eq_ignore_ascii_case("op") => Ok(Chain::Optimism),
        3 if trimmed.eq_ignore_ascii_case("eth") => Ok(Chain::EthereumMainnet),
        3 if trimmed.eq_ignore_ascii_case("arb") => Ok(Chain::ArbitrumOne),
        4 if trimmed.eq_ignore_ascii_case("base") || trimmed == "8453" => Ok(Chain::Base),
        5 if trimmed == "42161" => Ok(Chain::ArbitrumOne),
        7 if trimmed.eq_ignore_ascii_case("mainnet") => Ok(Chain::EthereumMainnet),
        8 if trimmed.eq_ignore_ascii_case("ethereum") => Ok(Chain::EthereumMainnet),
        8 if trimmed.eq_ignore_ascii_case("optimism") => Ok(Chain::Optimism),
        8 if trimmed.eq_ignore_ascii_case("arbitrum") => Ok(Chain::ArbitrumOne),
        _ => Err(unsupported_chain_err(trimmed)),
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

#[cold]
#[inline(never)]
fn unsupported_backend_err(trimmed: &str) -> CliError {
    let other = trimmed.to_ascii_lowercase();
    CliError::usage(format!(
        "unsupported backend '{other}'; expected weiroll, makina, multicall3, or raw_calldata"
    ))
}

/// Parses an execution backend CLI flag (`weiroll`, `makina`, `makina-medici`, `makina-core-v2`,
/// `makina-x`, `multicall3`, `raw_calldata`).
///
/// # Errors
///
/// Returns [`CliError::Usage`] on unknown backend strings.
pub fn parse_backend_arg(raw: &str) -> Result<ExecutionTarget, CliError> {
    let trimmed = raw.trim();
    match trimmed.len() {
        3 if trimmed.eq_ignore_ascii_case("mc3") => Ok(ExecutionTarget::Multicall3),
        3 if trimmed.eq_ignore_ascii_case("raw") => Ok(ExecutionTarget::RawCalldata),
        6 if trimmed.eq_ignore_ascii_case("makina") => Ok(ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        }),
        6 if trimmed.eq_ignore_ascii_case("medici") => Ok(ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        }),
        7 if trimmed.eq_ignore_ascii_case("weiroll") => Ok(ExecutionTarget::Weiroll),
        8 if trimmed.eq_ignore_ascii_case("makina-x")
            || trimmed.eq_ignore_ascii_case("makina_x") =>
        {
            Ok(ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaX,
            })
        }
        9 if trimmed.eq_ignore_ascii_case("medici_v1") => Ok(ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        }),
        10 if trimmed.eq_ignore_ascii_case("multicall3") => Ok(ExecutionTarget::Multicall3),
        12 if trimmed.eq_ignore_ascii_case("raw_calldata")
            || trimmed.eq_ignore_ascii_case("raw-calldata") =>
        {
            Ok(ExecutionTarget::RawCalldata)
        }
        13 if trimmed.eq_ignore_ascii_case("makina-medici") => Ok(ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        }),
        14 if trimmed.eq_ignore_ascii_case("makina-core-v2")
            || trimmed.eq_ignore_ascii_case("makina_core_v2") =>
        {
            Ok(ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
            })
        }
        _ => Err(unsupported_backend_err(trimmed)),
    }
}

#[cold]
#[inline(never)]
fn unsupported_async_strategy_err(trimmed: &str) -> CliError {
    let other = trimmed.to_ascii_lowercase();
    CliError::usage(format!(
        "unsupported async strategy '{other}'; expected parallel_pre_async or sequential_source_first"
    ))
}

/// Parses a cross-chain async execution strategy CLI flag.
///
/// # Errors
///
/// Returns [`CliError::Usage`] on unknown strategy names.
pub fn parse_async_strategy_arg(raw: &str) -> Result<AsyncExecutionStrategy, CliError> {
    let trimmed = raw.trim();
    match trimmed.len() {
        8 if trimmed.eq_ignore_ascii_case("parallel") => {
            Ok(AsyncExecutionStrategy::ParallelPreAsync)
        }
        10 if trimmed.eq_ignore_ascii_case("sequential") => {
            Ok(AsyncExecutionStrategy::SequentialSourceFirst)
        }
        18 if trimmed.eq_ignore_ascii_case("parallel_pre_async")
            || trimmed.eq_ignore_ascii_case("parallel-pre-async") =>
        {
            Ok(AsyncExecutionStrategy::ParallelPreAsync)
        }
        23 if trimmed.eq_ignore_ascii_case("sequential_source_first")
            || trimmed.eq_ignore_ascii_case("sequential-source-first") =>
        {
            Ok(AsyncExecutionStrategy::SequentialSourceFirst)
        }
        _ => Err(unsupported_async_strategy_err(trimmed)),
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

#[cold]
#[inline(never)]
fn unsupported_cbbtc_chain_err(chain: Chain) -> CliError {
    CliError::usage(format!(
        "cbBTC does not have a canonical deployment registered on chain '{}'; use USDC, ETH, WETH, or a canonical ERC-20 address on that chain",
        chain_slug(chain)
    ))
}

/// Resolves `--base-currency` (`USDC`, `ETH`, `WETH`, `cbBTC`, or explicit `0x...` ERC-20) on `chain`.
///
/// # Errors
///
/// Returns [`CliError::Usage`] for unrecognized symbols or malformed hex addresses.
pub fn resolve_base_currency(raw: &str, chain: Chain) -> Result<ResolvedBaseCurrency, CliError> {
    let trimmed = raw.trim();
    match trimmed.len() {
        3 if trimmed.eq_ignore_ascii_case("ETH") => {
            return Ok(ResolvedBaseCurrency {
                asset_id: AssetId::native(chain),
                symbol: "ETH",
                decimals: 18,
            });
        }
        4 if trimmed.eq_ignore_ascii_case("USDC") => {
            let addr = match chain {
                Chain::EthereumMainnet => MAINNET_USDC,
                Chain::Base => BASE_USDC,
                Chain::Optimism => OP_USDC,
                Chain::ArbitrumOne => ARB_USDC,
            };
            return Ok(ResolvedBaseCurrency {
                asset_id: AssetId::erc20(chain, addr),
                symbol: "USDC",
                decimals: 6,
            });
        }
        4 if trimmed.eq_ignore_ascii_case("WETH") => {
            return Ok(ResolvedBaseCurrency {
                asset_id: AssetId::erc20(chain, canonical_weth_for_chain(chain)),
                symbol: "WETH",
                decimals: 18,
            });
        }
        5 if trimmed.eq_ignore_ascii_case("cbBTC") => {
            let addr = match chain {
                Chain::EthereumMainnet => MAINNET_CBBTC,
                Chain::Base => BASE_CBBTC,
                Chain::Optimism | Chain::ArbitrumOne => {
                    return Err(unsupported_cbbtc_chain_err(chain));
                }
            };
            return Ok(ResolvedBaseCurrency {
                asset_id: AssetId::erc20(chain, addr),
                symbol: "cbBTC",
                decimals: 8,
            });
        }
        _ => {}
    }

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
    use std::fs;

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

    #[test]
    fn from_toml_str_fast_path_and_fallback_match_toml_crate() -> Result<(), String> {
        let default_cfg = HpmProjectConfig::default();
        let pretty = toml::to_string_pretty(&default_cfg).map_err(|e| e.to_string())?;
        let crlf_with_comments = concat!(
            "# leading comment\r\n",
            "schema_version = \"1.0.0\" # \"quoted\" comment\r\n",
            "erpc_url = \"http://127.0.0.1:4000\"\r\n",
            "chains = [\r\n",
            "  # chain comment\r\n",
            "  \"mainnet\",\r\n",
            "  \"base\", # trailing comma ok\r\n",
            "] # end array\r\n",
            "base_currency = \"USDC\"\r\n",
            "default_backend = \"weiroll\"\r\n",
            "async_strategy = \"parallel_pre_async\"\r\n",
            "\r\n",
            "[risk] # table comment\r\n",
            "max_slippage_bps = 0\r\n",
            "inefficiency_warn_bps = 100\r\n",
            "max_net_loss_block_bps = 250\r\n",
            "require_verified_codehash = false\r\n",
        );
        let inline_empty_chains = "schema_version = \"1.0.0\"\nerpc_url = \"http://localhost:4000\"\nchains = [ ] # empty\nbase_currency = \"ETH\"\ndefault_backend = \"multicall3\"\nasync_strategy = \"sequential_source_first\"\n[risk]\nmax_slippage_bps = 50\ninefficiency_warn_bps = 100\nmax_net_loss_block_bps = 250\nrequire_verified_codehash = true";

        for (label, doc) in [
            ("pretty", pretty.as_str()),
            ("crlf_comments", crlf_with_comments),
            ("inline_empty", inline_empty_chains),
        ] {
            let fast = try_parse_project_config_fast(doc)
                .ok_or_else(|| format!("{label}: expected fast path hit"))?;
            let via_api = HpmProjectConfig::from_toml_str(doc)
                .map_err(|e| format!("{label}: from_toml_str failed: {e}"))?;
            let reference: HpmProjectConfig =
                toml::from_str(doc).map_err(|e| format!("{label}: toml::from_str failed: {e}"))?;
            if fast != reference {
                return Err(format!("{label}: fast path diverged"));
            }
            if via_api != reference {
                return Err(format!("{label}: public api diverged"));
            }
        }

        // Valid TOML using fallback syntax (literal strings, underscores, dotted keys, extra key).
        let fallback_docs = [
            "schema_version = '1.0.0'\nerpc_url = 'http://127.0.0.1:4000'\nchains = ['base']\nbase_currency = 'USDC'\ndefault_backend = 'weiroll'\nasync_strategy = 'parallel_pre_async'\n[risk]\nmax_slippage_bps = 5_0\ninefficiency_warn_bps = 100\nmax_net_loss_block_bps = 250\nrequire_verified_codehash = true\n",
            "schema_version = \"1.0.0\"\nerpc_url = \"http://127.0.0.1:4000\"\nchains = [\"base\"]\nbase_currency = \"USDC\"\ndefault_backend = \"weiroll\"\nasync_strategy = \"parallel_pre_async\"\nextra_key = \"ignored\"\nrisk.max_slippage_bps = 50\nrisk.inefficiency_warn_bps = 100\nrisk.max_net_loss_block_bps = 250\nrisk.require_verified_codehash = true\n",
        ];
        for (idx, doc) in fallback_docs.iter().enumerate() {
            if try_parse_project_config_fast(doc).is_some() {
                return Err(format!("fallback_doc[{idx}] must defer to toml::from_str"));
            }
            let via_api = HpmProjectConfig::from_toml_str(doc)
                .map_err(|e| format!("fallback_doc[{idx}] api failed: {e}"))?;
            let reference: HpmProjectConfig =
                toml::from_str(doc).map_err(|e| format!("fallback_doc[{idx}] ref failed: {e}"))?;
            if via_api != reference {
                return Err(format!("fallback_doc[{idx}] mismatch"));
            }
        }

        Ok(())
    }

    #[test]
    fn from_toml_str_rejects_malformed_and_adversarial_inputs() {
        let base = "schema_version = \"1.0.0\"\nerpc_url = \"http://127.0.0.1:4000\"\nchains = [\"mainnet\"]\nbase_currency = \"USDC\"\ndefault_backend = \"weiroll\"\nasync_strategy = \"parallel_pre_async\"\n[risk]\nmax_slippage_bps = 50\ninefficiency_warn_bps = 100\nmax_net_loss_block_bps = 250\nrequire_verified_codehash = true";
        let trailing_cr = format!("{base}\r");
        let ctrl_comment = format!("# bad{}\n{base}\n", char::from(0x07));
        let ctrl_string = base.replace("USDC", &format!("US{}DC", char::from(0x00)));
        let leading_zero = base.replace("max_slippage_bps = 50", "max_slippage_bps = 050");
        let u32_overflow = base.replace("max_slippage_bps = 50", "max_slippage_bps = 4294967296");
        let dup_key = format!("base_currency = \"ETH\"\n{base}\n");
        let dup_risk = format!("{base}\n[risk]\n");
        let bad_arr_1 = base.replace("[\"mainnet\"]", "[,]");
        let bad_arr_2 = base.replace("[\"mainnet\"]", "[\"mainnet\",,]");
        let bad_arr_3 = base.replace("[\"mainnet\"]", "[\"mainnet\" \"base\"]");
        let trailing_junk = base.replace("true", "true junk");

        for (label, doc) in [
            ("trailing_cr", trailing_cr.as_str()),
            ("ctrl_comment", ctrl_comment.as_str()),
            ("ctrl_string", ctrl_string.as_str()),
            ("leading_zero", leading_zero.as_str()),
            ("u32_overflow", u32_overflow.as_str()),
            ("dup_key", dup_key.as_str()),
            ("dup_risk", dup_risk.as_str()),
            ("bad_arr_1", bad_arr_1.as_str()),
            ("bad_arr_2", bad_arr_2.as_str()),
            ("bad_arr_3", bad_arr_3.as_str()),
            ("trailing_junk", trailing_junk.as_str()),
        ] {
            assert!(
                try_parse_project_config_fast(doc).is_none(),
                "{label}: fast path must reject malformed input"
            );
            assert!(
                HpmProjectConfig::from_toml_str(doc).is_err(),
                "{label}: from_toml_str must reject malformed input"
            );
            assert!(
                toml::from_str::<HpmProjectConfig>(doc).is_err(),
                "{label}: reference toml::from_str expected to reject"
            );
        }
    }

    #[test]
    fn load_project_config_handles_missing_stack_spill_and_errors() -> Result<(), String> {
        let dir = env::temp_dir().join(format!("hpm-ws-test-{}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        // Missing file returns default without error.
        let missing = dir.join("does-not-exist.toml");
        let loaded_missing = load_project_config(&missing).map_err(|e| e.to_string())?;
        if loaded_missing != HpmProjectConfig::default() {
            let _ = fs::remove_dir_all(&dir);
            return Err(String::from("missing file did not return default"));
        }

        // > 4096-byte valid config exercises the heap spill reader path cleanly.
        let default_pretty =
            toml::to_string_pretty(&HpmProjectConfig::default()).map_err(|e| e.to_string())?;
        let mut large_doc = String::with_capacity(5120);
        for _ in 0..80 {
            large_doc.push_str("# padding comment line to exceed the 4096-byte stack buffer\n");
        }
        large_doc.push_str(&default_pretty);
        if large_doc.len() <= 4096 {
            let _ = fs::remove_dir_all(&dir);
            return Err(String::from("large_doc must exceed 4096 bytes"));
        }
        let large_path = dir.join("large_hpm.toml");
        fs::write(&large_path, &large_doc).map_err(|e| e.to_string())?;
        let loaded_large = load_project_config(&large_path).map_err(|e| e.to_string())?;
        if loaded_large != HpmProjectConfig::default() {
            let _ = fs::remove_dir_all(&dir);
            return Err(String::from("large_doc did not decode to default"));
        }

        // Non-UTF-8 file fails with CliError::Io.
        let bad_utf8_path = dir.join("bad_utf8.toml");
        fs::write(&bad_utf8_path, [0xff_u8, 0xfe_u8, 0xfd_u8]).map_err(|e| e.to_string())?;
        if !matches!(
            load_project_config(&bad_utf8_path),
            Err(CliError::Io { .. })
        ) {
            let _ = fs::remove_dir_all(&dir);
            return Err(String::from("invalid UTF-8 must return CliError::Io"));
        }

        // Malformed TOML fails with CliError::Codec.
        let bad_toml_path = dir.join("bad_toml.toml");
        fs::write(&bad_toml_path, "schema_version = [unclosed").map_err(|e| e.to_string())?;
        if !matches!(
            load_project_config(&bad_toml_path),
            Err(CliError::Codec { .. })
        ) {
            let _ = fs::remove_dir_all(&dir);
            return Err(String::from("malformed TOML must return CliError::Codec"));
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn single_quoted_toml_literal_fast_path_matches_reference() -> Result<(), String> {
        let literal_doc = concat!(
            "schema_version = '1.0.0'\n",
            "erpc_url = 'http://127.0.0.1:4000\\raw\\path'\n",
            "chains = ['mainnet', \"base\", '']\n",
            "base_currency = 'USDC'\n",
            "default_backend = 'weiroll'\n",
            "async_strategy = 'parallel_pre_async'\n",
            "[risk]\n",
            "max_slippage_bps = 50\n",
            "inefficiency_warn_bps = 100\n",
            "max_net_loss_block_bps = 250\n",
            "require_verified_codehash = true\n",
        );
        let fast = try_parse_project_config_fast(literal_doc)
            .ok_or_else(|| String::from("expected single-quoted literal fast path hit"))?;
        let reference: HpmProjectConfig =
            toml::from_str(literal_doc).map_err(|e| format!("ref parse: {e}"))?;
        if fast != reference {
            return Err(String::from("single-quoted literal fast path diverged"));
        }

        let multiline_lit = literal_doc.replace("'1.0.0'", "'''1.0.0'''");
        if try_parse_project_config_fast(&multiline_lit).is_some() {
            return Err(String::from(
                "multiline literal must defer to toml::from_str",
            ));
        }
        let via_api = HpmProjectConfig::from_toml_str(&multiline_lit)
            .map_err(|e| format!("multiline fallback failed: {e}"))?;
        let ref_ml: HpmProjectConfig =
            toml::from_str(&multiline_lit).map_err(|e| format!("ref ml: {e}"))?;
        if via_api != ref_ml {
            return Err(String::from("multiline literal mismatch"));
        }
        let ctrl_lit = literal_doc.replace("USDC", &format!("US{}DC", char::from(0x07)));
        if try_parse_project_config_fast(&ctrl_lit).is_some()
            || HpmProjectConfig::from_toml_str(&ctrl_lit).is_ok()
        {
            return Err(String::from("control char in literal string must fail"));
        }
        Ok(())
    }

    #[test]
    fn zero_alloc_arg_parsers_and_base_currency_preserve_case_and_errors() -> Result<(), String> {
        if parse_chain_arg("  MaInNeT ").map_err(|e| e.to_string())? != Chain::EthereumMainnet
            || parse_chain_arg("8453").map_err(|e| e.to_string())? != Chain::Base
            || parse_chain_arg("OP").map_err(|e| e.to_string())? != Chain::Optimism
            || parse_chain_arg("42161").map_err(|e| e.to_string())? != Chain::ArbitrumOne
        {
            return Err(String::from("chain arg parsing mismatch"));
        }
        if !parse_chain_arg("  SoLaNa ")
            .err()
            .is_some_and(|e| e.to_string().contains("unsupported chain 'solana'"))
        {
            return Err(String::from("chain arg error diagnostic mismatch"));
        }
        if parse_backend_arg("MAKINA-CORE-V2").map_err(|e| e.to_string())?
            != (ExecutionTarget::Makina {
                dialect: MakinaDialect::MakinaCoreV2,
            })
            || parse_backend_arg("MC3").map_err(|e| e.to_string())? != ExecutionTarget::Multicall3
            || parse_backend_arg("Raw-Calldata").map_err(|e| e.to_string())?
                != ExecutionTarget::RawCalldata
        {
            return Err(String::from("backend arg parsing mismatch"));
        }
        if !parse_backend_arg("BAD_BE")
            .err()
            .is_some_and(|e| e.to_string().contains("unsupported backend 'bad_be'"))
        {
            return Err(String::from("backend arg error diagnostic mismatch"));
        }
        if parse_async_strategy_arg("PARALLEL-PRE-ASYNC").map_err(|e| e.to_string())?
            != AsyncExecutionStrategy::ParallelPreAsync
            || parse_async_strategy_arg("Sequential").map_err(|e| e.to_string())?
                != AsyncExecutionStrategy::SequentialSourceFirst
        {
            return Err(String::from("async strategy parsing mismatch"));
        }
        if !parse_async_strategy_arg("NOPE")
            .err()
            .is_some_and(|e| e.to_string().contains("unsupported async strategy 'nope'"))
        {
            return Err(String::from("async strategy error diagnostic mismatch"));
        }
        if resolve_base_currency("usdc", Chain::Base)
            .map_err(|e| e.to_string())?
            .symbol
            != "USDC"
            || resolve_base_currency("cBbTc", Chain::Base)
                .map_err(|e| e.to_string())?
                .decimals
                != 8
            || resolve_base_currency("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", Chain::Base)
                .map_err(|e| e.to_string())?
                .symbol
                != "USDC"
            || resolve_base_currency("cbBTC", Chain::Optimism).is_ok()
        {
            return Err(String::from("base currency resolution mismatch"));
        }
        Ok(())
    }
}

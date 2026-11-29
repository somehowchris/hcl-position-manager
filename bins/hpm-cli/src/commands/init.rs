//! `hpm init` — Scaffolds a clean project (`hpm.toml` + verified `ADR-025` `.hcl` strategy).

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_line,
};
use crate::workspace::{
    HpmProjectConfig, HpmRiskConfig, WorkspaceRegistries, chain_slug, parse_async_strategy_arg,
    parse_backend_arg, parse_chain_arg,
};

/// Arguments for `hpm init`.
#[derive(Args, Debug)]
pub struct InitArgs {
    /// Target directory to scaffold (`hpm.toml` and `strategies/main.hcl`).
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Primary chain for the starter strategy (`mainnet` or `base`).
    #[arg(long, default_value = "base")]
    pub chain: String,
    /// Default execution backend (`weiroll`, `makina`, `multicall3`, `raw_calldata`).
    #[arg(long, default_value = "weiroll")]
    pub backend: String,
    /// Default cross-chain async mode (`parallel_pre_async` or `sequential_source_first`).
    #[arg(long, default_value = "parallel_pre_async")]
    pub async_mode: String,
    /// Default base accounting currency (`USDC`, `ETH`, `cbBTC`).
    #[arg(long, default_value = "USDC")]
    pub base_currency: String,
    /// Overwrite existing `hpm.toml` / `strategies/main.hcl` if present.
    #[arg(long)]
    pub force: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct InitReport {
    schema_version: &'static str,
    directory: String,
    config_path: String,
    strategy_path: String,
    chain: &'static str,
    backend: String,
    async_strategy: String,
    base_currency: String,
    imported_modules: Vec<String>,
}

/// Executes `hpm init`.
///
/// # Errors
///
/// Returns [`CliError`] if flags are invalid, workspace protocol modules cannot be loaded, or
/// output files already exist without `--force`.
pub fn run(
    args: &InitArgs,
    workspace_root: Option<&Path>,
    erpc_url: &str,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let chain = parse_chain_arg(&args.chain)?;
    let _backend_validated = parse_backend_arg(&args.backend)?;
    let _async_validated = parse_async_strategy_arg(&args.async_mode)?;
    let regs = WorkspaceRegistries::load(workspace_root)?;

    let weth_sha = lookup_sha(&regs, "protocols/weth/protocol.hcl")?;
    let aero_sha = lookup_sha(&regs, "protocols/aerodrome_cl/protocol.hcl")?;
    let clm_sha = lookup_sha(&regs, "protocols/beefy_clm/protocol.hcl")?;
    let pendle_sha = lookup_sha(&regs, "protocols/pendle_v4/protocol.hcl")?;

    let target_dir = &args.dir;
    let strategies_dir = target_dir.join("strategies");
    let config_path = target_dir.join("hpm.toml");
    let strategy_path = strategies_dir.join("main.hcl");

    if !args.force && (config_path.exists() || strategy_path.exists()) {
        return Err(CliError::usage(format!(
            "refusing to overwrite existing files in '{}' (pass --force to overwrite)",
            target_dir.display()
        )));
    }

    fs::create_dir_all(&strategies_dir).map_err(|e| CliError::io("create strategies dir", e))?;

    let project_cfg = HpmProjectConfig {
        schema_version: String::from(hpm_domain::SCHEMA_VERSION),
        erpc_url: String::from(erpc_url),
        chains: vec![String::from("mainnet"), String::from("base")],
        base_currency: String::from(args.base_currency.as_str()),
        default_backend: String::from(args.backend.as_str()),
        async_strategy: String::from(args.async_mode.as_str()),
        risk: HpmRiskConfig {
            max_slippage_bps: 50,
            inefficiency_warn_bps: 100,
            max_net_loss_block_bps: 250,
            require_verified_codehash: true,
        },
    };
    let toml_text = toml::to_string_pretty(&project_cfg).map_err(|e| CliError::Codec {
        detail: format!("failed encoding hpm.toml: {e}"),
    })?;
    fs::write(&config_path, toml_text).map_err(|e| CliError::io("write hpm.toml", e))?;

    let strategy_hcl = build_starter_strategy_hcl(
        chain,
        &args.backend,
        &args.async_mode,
        &weth_sha,
        &aero_sha,
        &clm_sha,
        &pendle_sha,
    );
    fs::write(&strategy_path, strategy_hcl)
        .map_err(|e| CliError::io("write strategies/main.hcl", e))?;

    let imported = if chain == hpm_domain::Chain::Base {
        vec![
            String::from("protocols/weth/protocol.hcl"),
            String::from("protocols/aerodrome_cl/protocol.hcl"),
            String::from("protocols/beefy_clm/protocol.hcl"),
            String::from("protocols/pendle_v4/protocol.hcl"),
        ]
    } else {
        vec![String::from("protocols/weth/protocol.hcl")]
    };

    let report = InitReport {
        schema_version: hpm_domain::SCHEMA_VERSION,
        directory: format!("{}", target_dir.display()),
        config_path: format!("{}", config_path.display()),
        strategy_path: format!("{}", strategy_path.display()),
        chain: chain_slug(chain),
        backend: String::from(args.backend.as_str()),
        async_strategy: String::from(args.async_mode.as_str()),
        base_currency: String::from(args.base_currency.as_str()),
        imported_modules: imported,
    };

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        return write_stdout_json(&report, fmt);
    }

    write_stdout_line(&format!(
        "{} Initialized HPM workspace in {}",
        style.signal(glyphs::PASS),
        report.directory
    ))?;
    write_stdout_line(&format!("  config   : {}", report.config_path))?;
    write_stdout_line(&format!("  strategy : {}", report.strategy_path))?;
    write_stdout_line(&format!(
        "  chain={} · backend={} · async={} · base={}",
        report.chain, report.backend, report.async_strategy, report.base_currency
    ))?;
    write_stdout_line("  next     : run `hpm check`, `hpm plan`, and `hpm simulate`")
}

fn lookup_sha(regs: &WorkspaceRegistries, path: &str) -> Result<String, CliError> {
    let hex = regs.protocols.module_sha256(path).ok_or_else(|| {
        CliError::usage(format!(
            "required ADR-025 protocol module '{path}' missing from protocols/manifest.toml"
        ))
    })?;
    Ok(format!("sha256:{hex}"))
}

#[expect(
    clippy::too_many_lines,
    reason = "generates complete multi-line starter HCL strategy importing verified ADR-025 protocol modules"
)]
fn build_starter_strategy_hcl(
    chain: hpm_domain::Chain,
    backend: &str,
    async_mode: &str,
    weth_sha: &str,
    aero_sha: &str,
    clm_sha: &str,
    pendle_sha: &str,
) -> String {
    if chain == hpm_domain::Chain::Base {
        format!(
            r#"# HPM Starter Strategy — 4-Layer Base Composition (ADR-025 Content-Addressed HCL Modules)
workspace "hpm_starter_base" {{
  schema_version  = "1.0.0"
  default_backend = "{backend}"
  async_strategy  = "{async_mode}"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "{weth_sha}"
}}

module "aero_cl" {{
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "{aero_sha}"
}}

module "beefy_clm" {{
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "1.0.0"
  sha256  = "{clm_sha}"
}}

module "pendle" {{
  source  = "protocols/pendle_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "{pendle_sha}"
}}

asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "moo_aero_weth_usdc" {{
  chain            = "base"
  address          = "0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41"
  decimals         = 18
  receipt_standard = "erc20"
}}

asset "pt_moo_aero_base" {{
  chain            = "base"
  address          = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}

use "wrap_eth" {{
  template = "weth.wrap_and_transfer_base"
  params = {{
    amount    = 10000000000000000
    recipient = address("0x1111111111111111111111111111111111111111")
  }}
}}

use "clm_pos" {{
  template = "beefy_clm.position"
  params = {{
    parent          = position.weth_pos.inner.wrapped
    clm_share_asset = asset.moo_aero_weth_usdc
    base_currency   = asset.usdc_base
  }}
}}

use "pt_pos" {{
  template = "pendle.position"
  params = {{
    parent        = position.clm_pos.wrap.clm
    chain         = "base"
    pt_asset      = asset.pt_moo_aero_base
    base_currency = asset.usdc_base
  }}
}}
"#
        )
    } else {
        format!(
            r#"# HPM Starter Strategy — Ethereum Mainnet WETH9 Module Composition (ADR-025)
workspace "hpm_starter_mainnet" {{
  schema_version  = "1.0.0"
  default_backend = "{backend}"
  async_strategy  = "{async_mode}"
  base_currency   = asset.usdc_eth
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "{weth_sha}"
}}

asset "eth_mainnet" {{
  chain    = "mainnet"
  native   = true
  decimals = 18
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
}}

asset "usdc_eth" {{
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
}}

position "eth_root" {{
  chain            = "mainnet"
  receipt_standard = "native"
  receipt_asset    = asset.eth_mainnet
  base_currency    = asset.usdc_eth
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "mainnet"
    wrapped_asset = asset.weth_mainnet
    base_currency = asset.usdc_eth
  }}
}}

use "wrap_eth" {{
  template = "weth.wrap_and_transfer_mainnet"
  params = {{
    amount    = 10000000000000000
    recipient = address("0x1111111111111111111111111111111111111111")
  }}
}}
"#
        )
    }
}

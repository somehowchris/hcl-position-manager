//! `hpm init` — Scaffolds a clean project (`hpm.toml` + verified `ADR-025` `.hcl` strategy).

use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use hpm_protocols::ProtocolModuleRegistry;
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_line,
};
use crate::workspace::{
    HpmProjectConfig, HpmRiskConfig, chain_slug, parse_async_strategy_arg, parse_backend_arg,
    parse_chain_arg, resolve_workspace_root,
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
    base_currency: &str,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let chain = parse_chain_arg(&args.chain)?;
    let _backend_validated = parse_backend_arg(&args.backend)?;
    let _async_validated = parse_async_strategy_arg(&args.async_mode)?;
    let root = resolve_workspace_root(workspace_root)?;
    let protocols = ProtocolModuleRegistry::load_from_workspace(&root)?;

    let weth_sha = lookup_sha(&protocols, "protocols/weth/protocol.hcl")?;
    let aero_sha = lookup_sha(&protocols, "protocols/aerodrome_cl/protocol.hcl")?;
    let clm_sha = lookup_sha(&protocols, "protocols/beefy_clm/protocol.hcl")?;
    let pendle_sha = lookup_sha(&protocols, "protocols/pendle_v4/protocol.hcl")?;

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
        base_currency: String::from(base_currency),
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
        base_currency: String::from(base_currency),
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

    for line in format_init_human_lines(&report, style) {
        write_stdout_line(&line)?;
    }
    Ok(())
}

fn format_init_human_lines(report: &InitReport, style: TerminalStyle) -> [String; 5] {
    [
        format!(
            "{} Initialized HPM workspace in {}",
            style.signal(glyphs::PASS),
            report.directory
        ),
        format!("  config   : {}", report.config_path),
        format!("  strategy : {}", report.strategy_path),
        format!(
            "  chain={} · backend={} · async={} · base={}",
            report.chain, report.backend, report.async_strategy, report.base_currency
        ),
        String::from("  next     : run `hpm check`, `hpm plan`, and `hpm simulate`"),
    ]
}

fn lookup_sha(protocols: &ProtocolModuleRegistry, path: &str) -> Result<String, CliError> {
    let _verified_src = protocols.try_module_source(path).map_err(|err| match err {
        hpm_protocols::ProtocolError::ProtocolModuleNotFound { .. } => CliError::usage(format!(
            "required ADR-025 protocol module '{path}' missing from protocols/manifest.toml"
        )),
        other => CliError::from(other),
    })?;
    let hex = protocols.module_sha256(path).ok_or_else(|| {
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::{InitArgs, InitReport, format_init_human_lines, run};
    use crate::error::{EXIT_COMPILE_ERROR, EXIT_USAGE_ERROR};
    use crate::output::{CliTheme, ColorMode, OutputFormat, TerminalStyle};
    use crate::workspace::{HpmProjectConfig, WorkspaceRegistries};

    fn real_workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("bins/")
            .parent()
            .expect("workspace root")
            .to_path_buf()
    }

    fn no_color_style() -> TerminalStyle {
        TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark)
    }

    #[test]
    fn init_generates_byte_exact_scaffold_matching_full_workspace_registries() {
        let ws = real_workspace_root();
        let full_regs = WorkspaceRegistries::load(Some(&ws)).unwrap();
        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("starter_base");

        let args = InitArgs {
            dir: target.clone(),
            chain: String::from("base"),
            backend: String::from("weiroll"),
            async_mode: String::from("parallel_pre_async"),
            force: true,
            json: true,
        };
        run(
            &args,
            Some(&ws),
            "http://127.0.0.1:4000",
            "USDC",
            OutputFormat::Human,
            no_color_style(),
        )
        .unwrap();

        let cfg_raw = fs::read_to_string(target.join("hpm.toml")).unwrap();
        let parsed_cfg: HpmProjectConfig = toml::from_str(&cfg_raw).unwrap();
        assert_eq!(
            parsed_cfg.schema_version,
            hpm_domain::SCHEMA_VERSION,
            "hpm.toml schema_version must match domain constant"
        );
        assert_eq!(
            parsed_cfg.default_backend, "weiroll",
            "hpm.toml backend must match CLI flag"
        );

        let hcl_raw = fs::read_to_string(target.join("strategies").join("main.hcl")).unwrap();
        for rel_path in [
            "protocols/weth/protocol.hcl",
            "protocols/aerodrome_cl/protocol.hcl",
            "protocols/beefy_clm/protocol.hcl",
            "protocols/pendle_v4/protocol.hcl",
        ] {
            let expected_sha = full_regs
                .protocols
                .module_sha256(rel_path)
                .expect("required module must exist in full registry");
            assert!(
                hcl_raw.contains(&format!("sha256:{expected_sha}")),
                "generated strategies/main.hcl must embed exact verified sha256 for {rel_path}"
            );
        }

        // Without --force, existing scaffold files must be rejected with EXIT_USAGE_ERROR.
        let no_force = InitArgs {
            force: false,
            ..args
        };
        let err = run(
            &no_force,
            Some(&ws),
            "http://127.0.0.1:4000",
            "USDC",
            OutputFormat::Json,
            no_color_style(),
        )
        .expect_err("init without --force must refuse overwriting existing files");
        assert_eq!(
            err.exit_code_u8(),
            EXIT_USAGE_ERROR,
            "overwrite refusal must yield EXIT_USAGE_ERROR"
        );

        // Verify InitReport human lines remain byte-exact.
        let report = InitReport {
            schema_version: hpm_domain::SCHEMA_VERSION,
            directory: format!("{}", target.display()),
            config_path: format!("{}", target.join("hpm.toml").display()),
            strategy_path: format!("{}", target.join("strategies").join("main.hcl").display()),
            chain: "base",
            backend: String::from("weiroll"),
            async_strategy: String::from("parallel_pre_async"),
            base_currency: String::from("USDC"),
            imported_modules: vec![
                String::from("protocols/weth/protocol.hcl"),
                String::from("protocols/aerodrome_cl/protocol.hcl"),
                String::from("protocols/beefy_clm/protocol.hcl"),
                String::from("protocols/pendle_v4/protocol.hcl"),
            ],
        };
        let lines = format_init_human_lines(&report, no_color_style());
        assert_eq!(
            lines,
            [
                format!("● Initialized HPM workspace in {}", target.display()),
                format!("  config   : {}", target.join("hpm.toml").display()),
                format!(
                    "  strategy : {}",
                    target.join("strategies").join("main.hcl").display()
                ),
                String::from(
                    "  chain=base · backend=weiroll · async=parallel_pre_async · base=USDC"
                ),
                String::from("  next     : run `hpm check`, `hpm plan`, and `hpm simulate`"),
            ],
            "init human output lines must remain byte-exact"
        );
    }

    #[test]
    fn init_fails_closed_on_corrupt_or_tampered_protocol_manifest() {
        // Case 1: Syntactically corrupt protocols/manifest.toml must fail closed (EXIT_COMPILE_ERROR).
        let corrupt_ws = tempfile::TempDir::new().unwrap();
        fs::create_dir_all(corrupt_ws.path().join("contracts")).unwrap();
        fs::create_dir_all(corrupt_ws.path().join("protocols")).unwrap();
        fs::write(
            corrupt_ws.path().join("contracts").join("manifest.toml"),
            "schema_version = \"1.0.0\"\n",
        )
        .unwrap();
        fs::write(
            corrupt_ws.path().join("protocols").join("manifest.toml"),
            "not valid toml = [[[\n",
        )
        .unwrap();

        let out_tmp = tempfile::TempDir::new().unwrap();
        let args = InitArgs {
            dir: out_tmp.path().join("proj"),
            chain: String::from("base"),
            backend: String::from("weiroll"),
            async_mode: String::from("parallel_pre_async"),
            force: true,
            json: true,
        };
        let err = run(
            &args,
            Some(corrupt_ws.path()),
            "http://127.0.0.1:4000",
            "USDC",
            OutputFormat::Json,
            no_color_style(),
        )
        .expect_err("corrupt protocols/manifest.toml must fail hpm init");
        assert_eq!(
            err.exit_code_u8(),
            EXIT_COMPILE_ERROR,
            "corrupt protocol manifest must return EXIT_COMPILE_ERROR"
        );

        // Case 2: Valid manifest TOML with tampered protocol .hcl SHA-256 digest must fail closed.
        let tampered_ws = tempfile::TempDir::new().unwrap();
        fs::create_dir_all(tampered_ws.path().join("contracts")).unwrap();
        fs::create_dir_all(tampered_ws.path().join("protocols").join("weth")).unwrap();
        fs::write(
            tampered_ws.path().join("contracts").join("manifest.toml"),
            "schema_version = \"1.0.0\"\n",
        )
        .unwrap();
        fs::write(
            tampered_ws
                .path()
                .join("protocols")
                .join("weth")
                .join("protocol.hcl"),
            "# tampered module content\n",
        )
        .unwrap();
        fs::write(
            tampered_ws.path().join("protocols").join("manifest.toml"),
            concat!(
                "schema_version = \"1.0.0\"\n",
                "hash_algorithm = \"sha256\"\n\n",
                "[[modules]]\n",
                "id = \"weth\"\n",
                "kind = \"protocol\"\n",
                "path = \"protocols/weth/protocol.hcl\"\n",
                "version = \"1.0.0\"\n",
                "sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n",
                "depends_on = []\n",
                "protocols = [\"weth\"]\n",
            ),
        )
        .unwrap();

        let tampered_err = run(
            &args,
            Some(tampered_ws.path()),
            "http://127.0.0.1:4000",
            "USDC",
            OutputFormat::Json,
            no_color_style(),
        )
        .expect_err("SHA-256 mismatch in protocol module must fail closed during hpm init");
        assert_eq!(
            tampered_err.exit_code_u8(),
            EXIT_COMPILE_ERROR,
            "tampered protocol SHA-256 must return EXIT_COMPILE_ERROR"
        );
    }
}

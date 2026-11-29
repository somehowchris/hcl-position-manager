//! Generates CLI reference MDX (`apps/docs/docs/pages/reference/cli/*.mdx`), machine-readable
//! `/data/commands.json` via `clap::CommandFactory`, and deterministic `NO_COLOR=1` offline golden
//! terminal snapshots (`apps/docs/docs/snippets/golden/*.txt`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use alloy_primitives::bytes::Bytes;
use alloy_primitives::{B256, U256, address};
use clap::{Arg, Command, CommandFactory as _};
use hpm_cli::Cli;
use hpm_cli::error::EXIT_CODES;
use hpm_cli::lowering_bridge::{GuardVerificationStatus, SimulationMode};
use hpm_cli::output::{CliTheme, ColorMode, TerminalStyle, glyphs};
use hpm_cli::render_dag::render_plan_dag;
use hpm_cli::render_safety::{SafetyScreenProvenance, render_safety_screen};
use hpm_cli::rpc_bridge::BANNED_NON_RPC_HOSTS;
use hpm_cli::workspace::{HpmProjectConfig, ResolvedBaseCurrency, WorkspaceRegistries};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BlockRef, Chain, DualValuation, ExecutionTarget, FileId,
    FrictionBreakdown, GasBreakdown, InefficiencyStatus, PlanId, ProgramId, SCHEMA_VERSION,
    SimulationCertificate, SimulationReport, SourceFile, StateDiffSummary, ValuationCompleteness,
    ValuationOutcome,
};
use hpm_execution_ir::{LoweredBundle, LoweredPayload, SealedTxEnvelope};
use hpm_flow::{FlowDagArena, FlowPlanner, FlowPlannerConfig};
use hpm_hcl::{CompileMode, CompileOptions, RenderTheme, compile_str, render_envelope};
use serde_json::{Value, json};

use super::{GeneratedFiles, insert_unique, mdx_escape_cell};

/// Maps a CLI subcommand name to a non-colliding docs slug (`index` would otherwise overwrite
/// `reference/cli/index.mdx`, which holds the CLI overview page).
pub(super) fn subcommand_slug(name: &str) -> &str {
    if name == "index" { "index-cmd" } else { name }
}

pub(super) fn generate(
    workspace_root: &Path,
    files: &mut GeneratedFiles,
) -> Result<Vec<String>, String> {
    let root_cmd = Cli::command();
    let global_args: Vec<Value> = root_cmd
        .get_arguments()
        .filter(|a| !a.is_hide_set() && a.get_id() != "help" && a.get_id() != "version")
        .map(serialize_arg)
        .collect();

    let mut subcommand_names = Vec::new();
    let mut subcommand_specs = Vec::new();

    for sub in root_cmd.get_subcommands() {
        let name = sub.get_name();
        if name == "help" {
            continue;
        }
        subcommand_names.push(name.to_owned());
        subcommand_specs.push(serialize_command(sub));
        emit_subcommand_mdx(sub, files)?;
    }

    let exit_codes_json: Vec<Value> = EXIT_CODES
        .iter()
        .map(|ec| {
            json!({
                "code": ec.code,
                "name": ec.name,
                "description": ec.description,
            })
        })
        .collect();

    let default_cfg = HpmProjectConfig::default();
    let commands_doc = json!({
        "schema_version": SCHEMA_VERSION,
        "binary": root_cmd.get_name(),
        "about": root_cmd.get_about().map_or_default(ToString::to_string),
        "global_args": global_args,
        "exit_codes": exit_codes_json,
        "default_hpm_toml": default_cfg,
        "banned_non_rpc_hosts": BANNED_NON_RPC_HOSTS,
        "subcommands": subcommand_specs,
    });

    let mut commands_json = serde_json::to_string_pretty(&commands_doc)
        .map_err(|e| format!("failed encoding commands.json: {e}"))?;
    commands_json.push('\n');
    files.insert(
        String::from("docs/public/data/commands.json"),
        commands_json,
    );

    emit_cli_index_mdx(&root_cmd, &subcommand_names, &default_cfg, files)?;
    emit_golden_snippets(workspace_root, files)?;

    Ok(subcommand_names)
}

fn serialize_arg(arg: &Arg) -> Value {
    let long = arg.get_long().map(|l| format!("--{l}"));
    let short = arg.get_short().map(|s| format!("-{s}"));
    let env = arg.get_env().map(|e| e.to_string_lossy().into_owned());
    let defaults: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    let possible: Vec<String> = arg
        .get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .map(|v| v.get_name().to_owned())
        .collect();

    json!({
        "id": arg.get_id().as_str(),
        "positional": arg.is_positional(),
        "short": short,
        "long": long,
        "required": arg.is_required_set(),
        "global": arg.is_global_set(),
        "env": env,
        "defaults": defaults,
        "possible_values": possible,
        "help": arg.get_help().map_or_default(ToString::to_string),
    })
}

fn serialize_command(cmd: &Command) -> Value {
    let args: Vec<Value> = cmd
        .get_arguments()
        .filter(|a| {
            !a.is_hide_set()
                && !a.is_global_set()
                && a.get_id() != "help"
                && a.get_id() != "version"
        })
        .map(serialize_arg)
        .collect();
    let subcommands: Vec<Value> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .map(serialize_command)
        .collect();

    json!({
        "name": cmd.get_name(),
        "about": cmd.get_about().map_or_default(ToString::to_string),
        "args": args,
        "subcommands": subcommands,
    })
}

fn emit_cli_index_mdx(
    root_cmd: &Command,
    subcommands: &[String],
    default_cfg: &HpmProjectConfig,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let toml_example = toml::to_string_pretty(default_cfg)
        .map_err(|e| format!("failed encoding default hpm.toml: {e}"))?;

    let mut out = String::with_capacity(12_288);
    out.push_str(
        "---\n\
         title: CLI Reference Overview\n\
         description: Global flags, environment variables, exit codes 0-7, hpm.toml defaults, and CLI-to-API/UI crosswalk generated from hpm-cli.\n\
         ---\n\n\
         import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # `hpm` CLI Reference\n\n\
         > Generated directly from `hpm_cli::Cli::command()`, `hpm_cli::error::EXIT_CODES`, `HpmProjectConfig::default()`, and `BANNED_NON_RPC_HOSTS`.\n\n\
         - **Machine-readable command tree:** <StaticAssetLink path=\"/data/commands.json\">`/data/commands.json`</StaticAssetLink>\n\
         - **Zero key custody flags (`INV-CLI-06`):** `hpm` intentionally provides **zero** `--private-key`, `--mnemonic`, or `--passphrase` CLI flags.\n\n\
         ## Subcommands & Surface Crosswalk\n\n\
         | CLI Command | HTTP API Endpoint(s) | Glacier Web UI Route | Purpose |\n\
         | :--- | :--- | :--- | :--- |\n",
    );

    let crosswalk = [
        (
            "init",
            "— (local scaffold)",
            "`/score`",
            "Scaffold `hpm.toml` + starter SHA-256-pinned strategy",
        ),
        (
            "check",
            "`POST /v1/compile`",
            "`/score`",
            "Stage-1 HCL compile, typecheck & `miette` diagnostics",
        ),
        (
            "protocols",
            "`GET /v1/protocols`",
            "`/score`",
            "List & SHA-256 verify all 35 ADR-025 protocol modules",
        ),
        (
            "index",
            "`GET /healthz`, `GET /readyz`",
            "`/fleet`",
            "Strictly RPC-only pool state hydration & `IndexerStore`",
        ),
        (
            "plan",
            "`POST /v1/plan`",
            "`/rails`",
            "5-pass Flow DAG optimizer, convex routing & ASCII DAG",
        ),
        (
            "simulate",
            "`POST /v1/simulate`",
            "`/` (Review Desk)",
            "Lower concrete bytes + local REVM 42 + 6-Zone Safety Screen",
        ),
        (
            "diff",
            "`GET /v1/positions`",
            "`/positions`",
            "Desired HCL vs live observed onchain position diff",
        ),
        (
            "execute",
            "`POST /v1/execute`",
            "`/` (Sign Rail)",
            "Approval-gated unsigned export or encrypted `--keystore`",
        ),
        (
            "status",
            "`GET /v1/events`, `/v1/ws`",
            "`/rails`",
            "Inspect durable `ExecutionJournal` & `CrossChainSagaStore`",
        ),
        (
            "serve",
            "All 18 `/v1/*` routes",
            "All 6 routes",
            "Run hardened Axum + OpenAPI 3.1 backend for Glacier UI",
        ),
        (
            "analyze",
            "`POST /v1/analyze`",
            "`/analytics/history`",
            "RPC-only historical wallet TWR/MWR/PnL & tax-lot ledger",
        ),
    ];

    for name in subcommands {
        if let Some((_, api, ui, purpose)) = crosswalk.iter().find(|(n, _, _, _)| n == name) {
            let slug = subcommand_slug(name);
            let _ = writeln!(
                out,
                "| [`hpm {name}`](/reference/cli/{slug}) | {api} | {ui} | {purpose} |"
            );
        }
    }

    out.push_str("\n## Global Flags & Environment Variables\n\n| Flag | Env Var | Default | Description |\n| :--- | :--- | :--- | :--- |\n");
    for arg in root_cmd.get_arguments() {
        if arg.is_hide_set() || arg.get_id() == "help" || arg.get_id() == "version" {
            continue;
        }
        let mut flag = String::new();
        if let Some(s) = arg.get_short() {
            let _ = write!(flag, "`-{s}`, ");
        }
        if let Some(l) = arg.get_long() {
            let _ = write!(flag, "`--{l}`");
        }
        let env_str = arg.get_env().map_or_else(
            || String::from("—"),
            |e| format!("`{}`", e.to_string_lossy()),
        );
        let def_str = if arg.get_default_values().is_empty() {
            String::from("—")
        } else {
            arg.get_default_values()
                .iter()
                .map(|v| format!("`{}`", v.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let help = arg.get_help().map_or_default(ToString::to_string);
        let _ = writeln!(
            out,
            "| {flag} | {env_str} | {def_str} | {} |",
            mdx_escape_cell(&help)
        );
    }

    out.push_str("\n## Canonical Exit Codes (`0`–`7`)\n\n| Code | Constant | Meaning |\n| :---: | :--- | :--- |\n");
    for ec in EXIT_CODES {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | {} |",
            ec.code,
            ec.name,
            mdx_escape_cell(ec.description)
        );
    }

    out.push_str("\n## Glacier Ledger Terminal Glyph Legend\n\n");
    out.push_str("| Glyph | Meaning | Glyph | Meaning |\n| :---: | :--- | :---: | :--- |\n");
    let _ = writeln!(
        out,
        "| `{}` | Succeeded / verified pass | `{}` | Caution / warning |",
        glyphs::PASS,
        glyphs::WARN
    );
    let _ = writeln!(
        out,
        "| `{}` | Idle / not started | `{}` | Reverted / failed |",
        glyphs::IDLE,
        glyphs::FAIL
    );
    let _ = writeln!(
        out,
        "| `{}` | Queued / pending | `{}` | Hazard (`DO NOT SIGN`) |",
        glyphs::QUEUED,
        glyphs::HAZARD
    );
    let _ = writeln!(
        out,
        "| `{}` | Active / live | `{}` | Bridge checkpoint (filled) |",
        glyphs::LIVE,
        glyphs::BRIDGE_SOLID
    );
    let _ = writeln!(
        out,
        "| `{}` | Awaiting approval / paused | `{}` | Bridge checkpoint (pending) |",
        glyphs::PAUSED,
        glyphs::BRIDGE_OPEN
    );
    let _ = writeln!(
        out,
        "| `{}` | Incomplete / unpriced | `{}` | Skipped / no-op |",
        glyphs::INCOMPLETE,
        glyphs::SKIPPED
    );

    out.push_str("\n## Default `hpm.toml`\n\n```toml\n");
    out.push_str(&toml_example);
    out.push_str("```\n\n## Permanently Banned Non-RPC Vendors (`INV-CLI-04`)\n\n");
    out.push_str("Any RPC URL containing one of these 15 non-RPC data/simulation vendor host patterns is rejected fail-closed with exit code `5` before opening any socket:\n\n");
    let banned_list = BANNED_NON_RPC_HOSTS
        .iter()
        .map(|h| format!("`{h}`"))
        .collect::<Vec<_>>()
        .join(" · ");
    let _ = writeln!(out, "{banned_list}");

    insert_unique(
        files,
        String::from("docs/pages/reference/cli/index.mdx"),
        out,
    )?;
    Ok(())
}

fn emit_subcommand_mdx(cmd: &Command, files: &mut GeneratedFiles) -> Result<(), String> {
    let name = cmd.get_name();
    let slug = subcommand_slug(name);
    let about = cmd.get_about().map_or_default(ToString::to_string);

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "---\n\
         title: hpm {name}\n\
         description: {}\n\
         ---\n\n\
         # `hpm {name}`\n\n\
         {}\n\n\
         ```bash\n\
         hpm {name} [OPTIONS]\n\
         ```\n",
        about.replace(':', " -"),
        mdx_escape_cell(&about),
    );

    let local_args: Vec<&Arg> = cmd
        .get_arguments()
        .filter(|a| {
            !a.is_hide_set()
                && !a.is_global_set()
                && a.get_id() != "help"
                && a.get_id() != "version"
        })
        .collect();

    if !local_args.is_empty() {
        out.push_str("## Options & Arguments\n\n| Argument / Flag | Required | Default | Possible Values | Description |\n| :--- | :---: | :--- | :--- | :--- |\n");
        for arg in local_args {
            let label = if arg.is_positional() {
                format!("`<{}>`", arg.get_id().as_str().to_ascii_uppercase())
            } else {
                let mut s = String::new();
                if let Some(sh) = arg.get_short() {
                    let _ = write!(s, "`-{sh}`, ");
                }
                if let Some(lg) = arg.get_long() {
                    let _ = write!(s, "`--{lg}`");
                }
                s
            };
            let req = if arg.is_required_set() { "yes" } else { "no" };
            let def = if arg.get_default_values().is_empty() {
                String::from("—")
            } else {
                arg.get_default_values()
                    .iter()
                    .map(|v| format!("`{}`", v.to_string_lossy()))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let vals: Vec<String> = arg
                .get_possible_values()
                .into_iter()
                .filter(|v| !v.is_hide_set())
                .map(|v| format!("`{}`", v.get_name()))
                .collect();
            let vals_str = if vals.is_empty() {
                String::from("—")
            } else {
                vals.join(", ")
            };
            let help = arg.get_help().map_or_default(ToString::to_string);
            let _ = writeln!(
                out,
                "| {label} | {req} | {def} | {vals_str} | {} |",
                mdx_escape_cell(&help)
            );
        }
        out.push('\n');
    }

    let nested: Vec<&Command> = cmd
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .collect();
    if !nested.is_empty() {
        out.push_str("## Subcommands\n\n| Subcommand | Description |\n| :--- | :--- |\n");
        for sub in nested {
            let sub_about = sub.get_about().map_or_default(ToString::to_string);
            let _ = writeln!(
                out,
                "| `hpm {name} {}` | {} |",
                sub.get_name(),
                mdx_escape_cell(&sub_about)
            );
        }
        out.push('\n');
    }

    out.push_str("See [CLI Overview & Global Flags](/reference/cli) for inherited global flags, environment variables, and exit codes.\n");

    insert_unique(files, format!("docs/pages/reference/cli/{slug}.mdx"), out)
}

#[expect(
    clippy::too_many_lines,
    reason = "emits deterministic offline Flow DAG, 6-Zone Safety Screen, and miette diagnostic snapshots"
)]
fn emit_golden_snippets(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
    let regs = WorkspaceRegistries::load(Some(workspace_root))
        .map_err(|e| format!("failed loading workspace registries for golden snippets: {e}"))?;

    // 1. Golden Flow DAG from examples/03-base-stablecoin-portfolio.hcl (100% offline, deterministic).
    let ex03_path = workspace_root.join("examples/03-base-stablecoin-portfolio.hcl");
    let ex03_src = fs::read_to_string(&ex03_path)
        .map_err(|e| format!("failed reading {}: {e}", ex03_path.display()))?;
    let mut opts = regs.protocols.build_compile_options(CompileMode::Plan);
    opts.input_bindings
        .insert(String::from("total_capital_usdc"), String::from("100000"));
    let outcome = compile_str(
        "examples/03-base-stablecoin-portfolio.hcl",
        ex03_src,
        Some(&regs.contracts),
        &opts,
    );
    let Some(program) = outcome.program else {
        return Err(String::from(
            "examples/03-base-stablecoin-portfolio.hcl failed to compile",
        ));
    };

    let base_usdc = AssetId::erc20(
        Chain::Base,
        address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    );
    let default_sender = address!("0x1111111111111111111111111111111111111111");
    let arena = FlowDagArena::from_program_ir(
        &program.ir,
        ExecutionTarget::Weiroll,
        default_sender,
        default_sender,
    )
    .map_err(|e| format!("failed building FlowDagArena for golden DAG: {e}"))?;
    let planner = FlowPlanner::new(FlowPlannerConfig::new(base_usdc));
    let plan_out = planner
        .plan(arena, Vec::new())
        .map_err(|e| format!("failed planning examples/03 for golden DAG: {e}"))?;
    let dag_text = render_plan_dag(&plan_out.response, None, style);
    files.insert(
        String::from("docs/snippets/golden/plan-03-dag.txt"),
        dag_text,
    );

    // 2. Golden 6-Zone Pre-Execution Safety Screen (deterministic offline render from real Rust renderer).
    let block_ref = BlockRef {
        chain: Chain::Base,
        number: 63_456_538,
        hash: B256::repeat_byte(0x2a),
        parent_hash: B256::repeat_byte(0x29),
        state_root: B256::repeat_byte(0x2b),
        timestamp: 1_764_400_000,
    };
    let mandate_hash = B256::repeat_byte(0x33);
    let expires_at = 1_764_400_300u64;
    let multicall3 = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
    let bundle = LoweredBundle {
        bundle_id: 0,
        program_id: ProgramId(B256::repeat_byte(0xc7)),
        wave: 0,
        chain: Chain::Base,
        target: ExecutionTarget::Multicall3,
        sender: default_sender,
        executor: multicall3,
        target_address: multicall3,
        native_value: U256::ZERO,
        nonce: 7,
        max_fee_per_gas: 12_000_000,
        max_priority_fee_per_gas: 2_000_000,
        gas_limit: 260_000,
        block_ref,
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash,
        expires_at_unix_secs: expires_at,
        transactions: vec![SealedTxEnvelope {
            to: multicall3,
            value: U256::ZERO,
            nonce: 7,
            data: Bytes::from_static(&[0x82, 0xad, 0x56, 0xcb]),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: Vec::new(),
        postcondition_commitment: None,
        payload: LoweredPayload::Multicall3 { calls: Vec::new() },
    };
    let exec_id = bundle.compute_execution_id().0;
    let outcome_digest = B256::repeat_byte(0x55);
    let approval_digest = SimulationCertificate::compute_authenticated_digest_parts(
        exec_id,
        &block_ref,
        mandate_hash,
        expires_at,
        outcome_digest,
    );
    let dual = DualValuation {
        base_currency: base_usdc,
        mark_outcome: ValuationOutcome::Valued,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: Some(String::from("42804010000")),
        swap_realizable_base: Some(String::from("42630500000")),
        joint_realizable_base: Some(String::from("42692150000")),
        inefficiency_gap_base: Some(String::from("173510000")),
        inefficiency_gap_bps: Some(41),
        friction_breakdown: FrictionBreakdown {
            slippage_base: String::from("134200000"),
            protocol_exit_fees_base: String::from("34490000"),
            gas_cost_base: String::from("4820000"),
            unexplained_leak_base: String::from("0"),
        },
        status: InefficiencyStatus::Nominal,
        completeness: ValuationCompleteness::Complete,
    };
    let report = SimulationReport {
        schema_version: String::from(SCHEMA_VERSION),
        plan_id: PlanId(B256::repeat_byte(0xfe)),
        bundle_id: 0,
        block_ref,
        success: true,
        revert_reason: None,
        token_deltas: Vec::new(),
        approval_deltas: Vec::new(),
        dual_valuation: dual.clone(),
        gas_breakdown: GasBreakdown {
            chain: Chain::Base,
            tx_gas_used: 218_400,
            gas_limit: 260_000,
            base_fee_wei: String::from("10000000"),
            priority_fee_wei: String::from("2000000"),
            effective_gas_price_wei: String::from("12000000"),
            execution_fee_wei: String::from("2620800000000"),
            l1_data_fee_wei: String::from("14200000000000"),
            operator_fee_wei: String::from("420000000000"),
            total_native_fee_wei: String::from("17240800000000"),
            total_fee_base_raw: String::from("4820000"),
        },
        decoded_events: Vec::new(),
        state_diff_summary: StateDiffSummary {
            touched_accounts: 4,
            storage_writes: 6,
            emitted_logs: 3,
        },
        risk_alerts: Vec::new(),
        approval_digest,
        certificate: Some(SimulationCertificate {
            execution_id: exec_id,
            approval_digest,
            block_ref,
            mandate_hash,
            expires_at_unix_secs: expires_at,
            simulation_outcome_digest: outcome_digest,
        }),
    };
    let resolved_base = ResolvedBaseCurrency {
        asset_id: base_usdc,
        symbol: "USDC",
        decimals: 6,
    };
    let screen = render_safety_screen(
        &bundle,
        &report,
        &dual,
        resolved_base,
        AsyncExecutionStrategy::ParallelPreAsync,
        SafetyScreenProvenance {
            simulation_mode: SimulationMode::OfflineWitness,
            guard_status: GuardVerificationStatus::VerifiedOnchain,
        },
        style,
    );
    files.insert(
        String::from("docs/snippets/golden/safety-6zone.txt"),
        screen,
    );

    // 3. Golden miette diagnostic span (E3023: ERC-721 CLMM NFT passed into ERC-20 Pendle SY).
    let bad_hcl = r#"workspace "e3023_demo" {
  schema_version = "1.0.0"
  base_currency  = asset.usdc_base
  owner          = "0x1111111111111111111111111111111111111111"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

asset "aero_nft" {
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  symbol           = "AERO-POS"
  receipt_standard = "erc721_nft"
}

position "clmm_lp" {
  chain            = "base"
  protocol         = "aerodrome_slipstream"
  receipt_standard = "erc721_nft"
  receipt_asset    = asset.aero_nft
}

position "pendle_wrap" {
  parent           = position.clmm_lp
  chain            = "base"
  protocol         = "pendle_v4"
  receipt_standard = "erc20_fungible"
  receipt_asset    = asset.usdc_base
}
"#;
    let source_file = SourceFile::new(FileId(0), "invalid_e3023.hcl", bad_hcl)
        .map_err(|e| format!("failed creating SourceFile for golden diagnostic: {e}"))?;
    let bad_outcome = compile_str(
        "invalid_e3023.hcl",
        bad_hcl,
        None,
        &CompileOptions::default(),
    );
    let rendered_diag = render_envelope(
        &bad_outcome.diagnostics,
        &source_file,
        RenderTheme::UnicodeNoColor,
    );
    files.insert(
        String::from("docs/snippets/golden/miette-diagnostic.txt"),
        rendered_diag,
    );

    Ok(())
}

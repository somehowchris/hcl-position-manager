//! `hpm simulate` — Lowers concrete bytes, runs 100% local REVM 43 certification, and renders the
//! 6-Zone Pre-Execution Safety Screen (`SPEC-09 §3.2 #5 & §3.3`).

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::Arc;

use alloy_primitives::Address;
use clap::Args;
use hpm_domain::{DualValuation, FileId, SimulationReport, SourceFile};
use hpm_execution_ir::PostConditionCommitment;
use hpm_hcl::{CompileMode, compile_source, render_envelope};
use serde::Serialize;

use crate::error::CliError;
use crate::lowering_bridge::{
    GuardVerificationStatus, SimulateStrategyParams, SimulationMode, plan_lower_and_simulate,
};
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, write_stderr_line,
    write_stdout_json, write_stdout_line,
};
use crate::render_safety::{
    RequestedExecution, SafetyScreenGate, SafetyScreenProvenance, render_safety_screen,
};
use crate::workspace::{WorkspaceRegistries, chain_slug, parse_backend_arg, parse_var_bindings};

/// Arguments for `hpm simulate`.
#[derive(Args, Debug)]
pub struct SimulateArgs {
    /// Path to the `.hcl` strategy file to lower and simulate in local REVM 43.
    pub file: PathBuf,
    /// Optional execution backend override (`weiroll`, `makina`, `multicall3`, `raw_calldata`).
    #[arg(long)]
    pub backend: Option<String>,
    /// Backend deployment and route validation options.
    #[command(flatten)]
    pub execution: crate::lowering_bridge::ExecutionOptions,
    /// Optional sender EOA address override (`0x...`).
    #[arg(long)]
    pub sender: Option<String>,
    /// Optional deployed `HpmPostConditionGuard` contract address (`0x...`) for live fork verification.
    #[arg(long)]
    pub guard_address: Option<String>,
    /// Optional explicit RPC URL for live EIP-1898 fork simulation (default: deterministic local REVM witness).
    #[arg(long)]
    pub rpc_url: Option<String>,
    /// Input variable bindings (`KEY=VALUE`).
    #[arg(long = "var")]
    pub vars: Vec<String>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct SimulateJsonOutput<'a> {
    schema_version: &'static str,
    file: String,
    chain: &'static str,
    simulation_mode: SimulationMode,
    guard_address: Address,
    guard_status: GuardVerificationStatus,
    execution_id: String,
    approval_digest: String,
    certified: bool,
    can_approve: bool,
    postcondition_commitment: Option<&'a PostConditionCommitment>,
    dual_valuation: &'a DualValuation,
    report: &'a SimulationReport,
}

/// Executes `hpm simulate`.
///
/// # Errors
///
/// Returns [`CliError::Compile`] (exit 1) on HCL errors, [`CliError::PolicyBlocked`] (exit 2) if
/// blocking hazard alerts prevent certification, or [`CliError::SimulationRevert`] (exit 3) if
/// local REVM 43 execution reverts.
pub async fn run(
    args: &SimulateArgs,
    workspace_root: Option<&Path>,
    erpc_base_url: &str,
    base_currency_raw: &str,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;
    let input_bindings = parse_var_bindings(&args.vars)?;
    let backend_override = match &args.backend {
        Some(raw) => Some(parse_backend_arg(raw)?),
        None => None,
    };
    let sender_override = match &args.sender {
        Some(raw) => Some(
            Address::from_str(raw.trim())
                .map_err(|_| CliError::usage(format!("invalid --sender address '{raw}'")))?,
        ),
        None => None,
    };
    let guard_address_override = match &args.guard_address {
        Some(raw) => Some(
            Address::from_str(raw.trim())
                .map_err(|_| CliError::usage(format!("invalid --guard-address '{raw}'")))?,
        ),
        None => None,
    };

    let regs = WorkspaceRegistries::load_for_strategy_source(workspace_root, source_text.as_str())?;
    let mut opts = regs.protocols.build_compile_options(CompileMode::Plan);
    opts.input_bindings = input_bindings;

    let outcome = compile_source(&source, Some(regs.contracts.as_ref()), &opts);
    if outcome.diagnostics.has_errors() {
        let rendered = render_envelope(&outcome.diagnostics, &source, style.miette_theme());
        write_stderr_line(&rendered)?;
        return Err(CliError::Compile {
            detail: format!(
                "HCL compilation failed with {} diagnostic(s)",
                outcome.diagnostics.diagnostics.len()
            ),
        });
    }
    let Some(program) = outcome.program else {
        return Err(CliError::Compile {
            detail: String::from("compiler returned no CompiledProgram"),
        });
    };

    let simulated = plan_lower_and_simulate(SimulateStrategyParams {
        workspace_root: &regs.root,
        contracts: Arc::clone(&regs.contracts),
        program: &program,
        backend_override,
        sender_override,
        guard_address_override,
        rpc_url: args.rpc_url.as_deref(),
        erpc_base_url,
        base_currency_raw,
        nonce_override: None,
        execution: Some(&args.execution),
    })
    .await?;

    emit_simulation_output(args, file_display, &simulated, global_format, style)
}

fn emit_simulation_output(
    args: &SimulateArgs,
    file_display: String,
    simulated: &crate::lowering_bridge::SimulatedStrategyBundle,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let report = &simulated.sim.simulation.report;
    let dual = simulated.sim.dual_valuation();
    let report_succeeded = report.success;
    let has_blocking = report.risk_alerts.iter().any(|a| a.blocks_approval);
    let certified = report_succeeded && report.certificate.is_some() && !has_blocking;

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        let out = SimulateJsonOutput {
            schema_version: hpm_domain::SCHEMA_VERSION,
            file: file_display,
            chain: chain_slug(simulated.chain),
            simulation_mode: simulated.simulation_mode,
            guard_address: simulated.guard_address,
            guard_status: simulated.guard_status,
            execution_id: format!("{:#x}", simulated.sim.sealed.execution_id.0),
            approval_digest: format!("{:#x}", report.approval_digest),
            certified,
            can_approve: simulated.plan.response.can_approve,
            postcondition_commitment: simulated
                .sim
                .sealed
                .bundle
                .postcondition_commitment
                .as_ref(),
            dual_valuation: dual,
            report,
        };
        write_stdout_json(&out, fmt)?;
    } else {
        let screen = render_safety_screen(
            &simulated.sim.sealed.bundle,
            report,
            dual,
            simulated.base,
            simulated.plan.response.async_strategy,
            SafetyScreenGate {
                provenance: SafetyScreenProvenance {
                    simulation_mode: simulated.simulation_mode,
                    guard_status: simulated.guard_status,
                },
                requested: RequestedExecution::SimulateOnly,
            },
            style,
        );
        write_stdout_line(&screen)?;
    }

    if !certified {
        if !report_succeeded {
            return Err(CliError::sim_revert(
                "local REVM 43 execution reverted or failed post-condition guard",
            ));
        }
        return Err(CliError::policy_blocked(
            "blocking risk/safety alert prevented simulation certification",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lowering_bridge::ExecutionOptions;
    use crate::output::{CliTheme, ColorMode};

    fn test_execution_options() -> ExecutionOptions {
        ExecutionOptions {
            finalists: hpm_routing::FinalistLimit::DEFAULT.get(),
            executor: None,
            makina_context: None,
            delta_math: None,
        }
    }

    #[tokio::test]
    async fn simulate_fails_fast_on_missing_file_and_bad_var_without_touching_workspace() {
        let broken_workspace = tempfile::tempdir().expect("tempdir");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);

        // Missing file fails with CliError::Io (exit 7) before workspace/protocols loading.
        let missing_args = SimulateArgs {
            file: broken_workspace.path().join("does-not-exist.hcl"),
            backend: None,
            execution: test_execution_options(),
            sender: None,
            guard_address: None,
            rpc_url: None,
            vars: Vec::new(),
            json: false,
        };
        let missing_err = run(
            &missing_args,
            Some(broken_workspace.path()),
            hpm_rpc::DEFAULT_ERPC_BASE_URL,
            "USDC",
            OutputFormat::Human,
            style,
        )
        .await
        .expect_err("missing file must fail fast");
        assert!(matches!(missing_err, CliError::Io { .. }));
        assert_eq!(missing_err.exit_code_u8(), 7);

        // Invalid --var fails with CliError::Usage (exit 7) before workspace/protocols loading.
        let existing_file = broken_workspace.path().join("minimal.hcl");
        fs::write(&existing_file, "# empty\n").expect("write minimal.hcl");
        let bad_var_args = SimulateArgs {
            file: existing_file,
            backend: None,
            execution: test_execution_options(),
            sender: None,
            guard_address: None,
            rpc_url: None,
            vars: vec![String::from("BAD")],
            json: false,
        };
        let bad_var_err = run(
            &bad_var_args,
            Some(broken_workspace.path()),
            hpm_rpc::DEFAULT_ERPC_BASE_URL,
            "USDC",
            OutputFormat::Human,
            style,
        )
        .await
        .expect_err("invalid --var must fail fast");
        assert!(matches!(
            bad_var_err,
            CliError::Usage { ref detail } if detail.contains("invalid --var 'BAD'")
        ));
        assert_eq!(bad_var_err.exit_code_u8(), 7);
    }

    #[tokio::test]
    async fn simulate_fails_fast_on_bad_backend_sender_and_guard_address_without_touching_workspace()
     {
        let broken_workspace = tempfile::tempdir().expect("tempdir");
        let contracts_dir = broken_workspace.path().join("contracts");
        fs::create_dir_all(&contracts_dir).expect("mkdir contracts");
        fs::write(contracts_dir.join("manifest.toml"), "not valid toml {{{")
            .expect("write corrupt manifest");
        let existing_file = broken_workspace.path().join("minimal.hcl");
        fs::write(&existing_file, "# empty\n").expect("write minimal.hcl");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);

        // 1. Unsupported --backend fails fast with CliError::Usage (exit 7) before workspace load.
        let bad_backend = SimulateArgs {
            file: existing_file.clone(),
            backend: Some(String::from("bogus")),
            execution: test_execution_options(),
            sender: None,
            guard_address: None,
            rpc_url: None,
            vars: Vec::new(),
            json: false,
        };
        let err = run(
            &bad_backend,
            Some(broken_workspace.path()),
            hpm_rpc::DEFAULT_ERPC_BASE_URL,
            "USDC",
            OutputFormat::Human,
            style,
        )
        .await
        .expect_err("bad --backend must fail fast");
        assert!(matches!(
            err,
            CliError::Usage { ref detail } if detail.contains("unsupported backend")
        ));
        assert_eq!(err.exit_code_u8(), 7);

        // 2. Malformed --sender fails fast with CliError::Usage (exit 7) before workspace load.
        let bad_sender = SimulateArgs {
            file: existing_file.clone(),
            backend: None,
            execution: test_execution_options(),
            sender: Some(String::from("not-an-address")),
            guard_address: None,
            rpc_url: None,
            vars: Vec::new(),
            json: false,
        };
        let err = run(
            &bad_sender,
            Some(broken_workspace.path()),
            hpm_rpc::DEFAULT_ERPC_BASE_URL,
            "USDC",
            OutputFormat::Human,
            style,
        )
        .await
        .expect_err("bad --sender must fail fast");
        assert!(matches!(
            err,
            CliError::Usage { ref detail } if detail.contains("invalid --sender address")
        ));
        assert_eq!(err.exit_code_u8(), 7);

        // 3. Malformed --guard-address fails fast with CliError::Usage (exit 7) before workspace load.
        let bad_guard = SimulateArgs {
            file: existing_file,
            backend: None,
            execution: test_execution_options(),
            sender: None,
            guard_address: Some(String::from("not-a-guard")),
            rpc_url: None,
            vars: Vec::new(),
            json: false,
        };
        let err = run(
            &bad_guard,
            Some(broken_workspace.path()),
            hpm_rpc::DEFAULT_ERPC_BASE_URL,
            "USDC",
            OutputFormat::Human,
            style,
        )
        .await
        .expect_err("bad --guard-address must fail fast");
        assert!(matches!(
            err,
            CliError::Usage { ref detail } if detail.contains("invalid --guard-address")
        ));
        assert_eq!(err.exit_code_u8(), 7);
    }
}

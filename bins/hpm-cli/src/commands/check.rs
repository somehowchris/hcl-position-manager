//! `hpm check` — Stage 1 static verification & `miette` source-annotated diagnostics (`SPEC-09 §3.2 #2`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use hpm_domain::{DiagnosticEnvelope, FileId, Severity, SourceFile};
use hpm_hcl::{CompileMode, compile_source, render_envelope};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    EvaluatedOutputJson, JsonMode, OutputFormat, TerminalStyle, build_evaluated_outputs_json,
    effective_output_format, glyphs, render_evaluated_outputs_human, write_stderr_line,
    write_stdout_json, write_stdout_line,
};
use crate::workspace::{WorkspaceRegistries, parse_var_bindings};

/// Arguments for `hpm check`.
#[derive(Args, Debug)]
pub struct CheckArgs {
    /// Path to the `.hcl` strategy file to verify.
    pub file: PathBuf,
    /// Input variable bindings (`KEY=VALUE`).
    #[arg(long = "var")]
    pub vars: Vec<String>,
    /// Treat warnings as compilation errors (`exit 1`).
    #[arg(long)]
    pub strict: bool,
    /// Emit machine-readable JSON diagnostics and summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct CheckJsonReport {
    schema_version: &'static str,
    file: String,
    ok: bool,
    program_id: Option<String>,
    positions_count: usize,
    protocols_count: usize,
    contracts_count: usize,
    contract_calls_count: usize,
    error_count: usize,
    warning_count: usize,
    outputs: BTreeMap<String, EvaluatedOutputJson>,
    diagnostics: DiagnosticEnvelope,
}

/// Executes `hpm check`.
///
/// # Errors
///
/// Returns [`CliError::Compile`] when compilation produces errors (or warnings under `--strict`).
pub fn run(
    args: &CheckArgs,
    workspace_root: Option<&Path>,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let regs = WorkspaceRegistries::load(workspace_root)?;
    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;

    let mut opts = regs.protocols.build_compile_options(CompileMode::Check);
    opts.input_bindings = parse_var_bindings(&args.vars)?;

    let outcome = compile_source(&source, Some(regs.contracts.as_ref()), &opts);
    let error_count = outcome
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    let warning_count = outcome
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    let failed = error_count > 0 || (args.strict && warning_count > 0);

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        let (
            program_id,
            positions_count,
            protocols_count,
            contracts_count,
            contract_calls_count,
            outputs,
        ) = outcome.program.as_ref().map_or_else(
            || (None, 0, 0, 0, 0, BTreeMap::new()),
            |p| {
                (
                    Some(format!("{:#x}", p.program_id.0)),
                    p.positions.len(),
                    p.protocols.len(),
                    p.contracts.len(),
                    p.contract_calls.len(),
                    build_evaluated_outputs_json(p),
                )
            },
        );
        let report = CheckJsonReport {
            schema_version: hpm_domain::SCHEMA_VERSION,
            file: file_display,
            ok: !failed,
            program_id,
            positions_count,
            protocols_count,
            contracts_count,
            contract_calls_count,
            error_count,
            warning_count,
            outputs,
            diagnostics: outcome.diagnostics,
        };
        write_stdout_json(&report, fmt)?;
    } else {
        if !outcome.diagnostics.diagnostics.is_empty() {
            let rendered = render_envelope(&outcome.diagnostics, &source, style.miette_theme());
            write_stderr_line(&rendered)?;
        }
        if let Some(ref prog) = outcome.program
            && !failed
        {
            write_stdout_line(&format!(
                "{} {} OK — program_id={:#x} · positions={} · protocols={} · contracts={} · calls={} · outputs={} · warnings={}",
                style.signal(glyphs::PASS),
                file_display,
                prog.program_id.0,
                prog.positions.len(),
                prog.protocols.len(),
                prog.contracts.len(),
                prog.contract_calls.len(),
                prog.outputs.len(),
                warning_count,
            ))?;
            if let Some(outputs_block) = render_evaluated_outputs_human(prog, style) {
                write_stdout_line(&outputs_block)?;
            }
        }
    }

    if failed {
        return Err(CliError::Compile {
            detail: format!("{error_count} error(s), {warning_count} warning(s)"),
        });
    }
    Ok(())
}

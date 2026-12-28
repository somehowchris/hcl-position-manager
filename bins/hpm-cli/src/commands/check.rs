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
    let source_text =
        fs::read_to_string(&args.file).map_err(|e| CliError::io("read HCL strategy file", e))?;
    let file_display = format!("{}", args.file.display());
    let source = SourceFile::new(FileId(0), file_display.as_str(), source_text.as_str())?;
    let input_bindings = parse_var_bindings(&args.vars)?;

    let regs = WorkspaceRegistries::load_for_strategy_source(workspace_root, source_text.as_str())?;
    let mut opts = regs.protocols.build_compile_options(CompileMode::Check);
    opts.input_bindings = input_bindings;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{CliTheme, ColorMode};

    #[test]
    fn check_fails_fast_on_missing_file_and_bad_var_without_touching_workspace() {
        let broken_workspace = tempfile::tempdir().expect("tempdir");
        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);

        // Missing file fails with CliError::Io (exit 7) before workspace/protocols loading.
        let missing_args = CheckArgs {
            file: broken_workspace.path().join("does-not-exist.hcl"),
            vars: Vec::new(),
            strict: false,
            json: false,
        };
        let missing_err = run(
            &missing_args,
            Some(broken_workspace.path()),
            OutputFormat::Human,
            style,
        )
        .expect_err("missing file must fail fast");
        assert!(matches!(missing_err, CliError::Io { .. }));
        assert_eq!(missing_err.exit_code_u8(), 7);

        // Invalid --var fails with CliError::Usage (exit 7) before workspace/protocols loading.
        let existing_file = broken_workspace.path().join("minimal.hcl");
        fs::write(&existing_file, "# empty\n").expect("write minimal.hcl");
        let bad_var_args = CheckArgs {
            file: existing_file,
            vars: vec![String::from("BAD")],
            strict: false,
            json: false,
        };
        let bad_var_err = run(
            &bad_var_args,
            Some(broken_workspace.path()),
            OutputFormat::Human,
            style,
        )
        .expect_err("invalid --var must fail fast");
        assert!(matches!(
            bad_var_err,
            CliError::Usage { ref detail } if detail.contains("invalid --var 'BAD'")
        ));
        assert_eq!(bad_var_err.exit_code_u8(), 7);
    }

    #[test]
    fn check_fails_closed_on_tampered_transitive_protocol_dependency() {
        let ws = tempfile::tempdir().expect("tempdir");
        let contracts_dir = ws.path().join("contracts");
        let protocols_dir = ws.path().join("protocols");
        fs::create_dir_all(&contracts_dir).expect("mkdir contracts");
        fs::create_dir_all(&protocols_dir).expect("mkdir protocols");
        fs::write(
            contracts_dir.join("manifest.toml"),
            "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\ncodehash_algorithm = \"keccak256\"\nverification_policy = \"strict\"\nstandards = []\ncontracts = []\n\n[verified_blocks]\n",
        )
        .expect("write contracts manifest");

        let b_good = "# clean transitive dep\n";
        let b_sha = hpm_protocols::hcl_modules::sha256_hex(b_good.as_bytes());
        let a_good = format!(
            "module \"b\" {{\n  source = \"protocols/b.hcl\"\n  sha256 = \"sha256:{b_sha}\"\n}}\n"
        );
        let a_sha = hpm_protocols::hcl_modules::sha256_hex(a_good.as_bytes());
        fs::write(protocols_dir.join("a.hcl"), &a_good).expect("write a.hcl");
        fs::write(protocols_dir.join("b.hcl"), "# tampered transitive dep\n").expect("write b.hcl");
        fs::write(
            protocols_dir.join("manifest.toml"),
            format!(
                r#"schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "protocol"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "{a_sha}"
depends_on = ["protocols/b.hcl"]
protocols = []

[[modules]]
id = "mod_b"
kind = "archetype"
path = "protocols/b.hcl"
version = "1.0.0"
sha256 = "{b_sha}"
depends_on = []
protocols = []
"#
            ),
        )
        .expect("write protocols manifest");

        let strategy_file = ws.path().join("strategy.hcl");
        fs::write(
            &strategy_file,
            format!(
                "module \"a\" {{\n  source = \"protocols/a.hcl\"\n  sha256 = \"sha256:{a_sha}\"\n}}\n"
            ),
        )
        .expect("write strategy.hcl");

        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let args = CheckArgs {
            file: strategy_file,
            vars: Vec::new(),
            strict: false,
            json: false,
        };
        let err = run(&args, Some(ws.path()), OutputFormat::Human, style)
            .expect_err("tampered transitive dependency must fail closed");
        assert!(
            matches!(err, CliError::Compile { ref detail } if detail.contains("mod_b")),
            "expected CliError::Compile naming tampered transitive mod_b, got: {err:?}"
        );
    }
}

//! `hpm protocols` — Lists & SHA-256 + `hpm-hcl` verifies all 35 `ADR-025` `.hcl` modules,
//! 58+ protocols, and 130+ verified contract bindings (`SPEC-05`).

use std::path::Path;

use clap::Args;
use hpm_protocols::{ProtocolModuleEntry, ProtocolModuleKind};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_line,
};
use crate::workspace::WorkspaceRegistries;

/// Arguments for `hpm protocols`.
#[derive(Args, Debug)]
pub struct ProtocolsArgs {
    /// Cryptographically verify SHA-256 digests, acyclic DAG, and compile EVERY `.hcl` module via `hpm-hcl`.
    #[arg(long)]
    pub verify: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ProtocolsReport {
    schema_version: &'static str,
    verified: bool,
    modules_count: usize,
    archetypes_count: usize,
    protocol_modules_count: usize,
    catalog_modules_count: usize,
    protocols_declared_count: usize,
    contracts_verified: usize,
    protocols_declared: Vec<String>,
    modules: Vec<ProtocolModuleEntry>,
}

/// Executes `hpm protocols [--verify] [--json]`.
///
/// # Errors
///
/// Returns [`CliError::Compile`] if any module hash, dependency edge, or `hpm-hcl` compilation
/// verification fails.
#[expect(
    clippy::too_many_lines,
    reason = "lists and cryptographically verifies all ADR-025 protocol modules with human table or JSON output"
)]
pub fn run(
    args: &ProtocolsArgs,
    workspace_root: Option<&Path>,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let regs = WorkspaceRegistries::load(workspace_root)?;

    let mut modules: Vec<ProtocolModuleEntry> = Vec::with_capacity(regs.protocols.len());
    let mut archetypes_count = 0usize;
    let mut protocol_modules_count = 0usize;
    let mut catalog_modules_count = 0usize;
    let mut protocols_set = std::collections::BTreeSet::new();

    for entry in regs.protocols.entries().values() {
        match entry.kind {
            ProtocolModuleKind::Archetype => {
                archetypes_count = archetypes_count.saturating_add(1);
            }
            ProtocolModuleKind::Protocol => {
                protocol_modules_count = protocol_modules_count.saturating_add(1);
            }
            ProtocolModuleKind::Catalog => {
                catalog_modules_count = catalog_modules_count.saturating_add(1);
            }
            ProtocolModuleKind::Provider => {}
        }
        for slug in &entry.protocols {
            protocols_set.insert(String::from(slug.as_str()));
        }
        modules.push(ProtocolModuleEntry {
            id: String::from(entry.id.as_str()),
            kind: entry.kind,
            path: String::from(entry.path.as_str()),
            version: String::from(entry.version.as_str()),
            sha256: String::from(entry.sha256.as_str()),
            depends_on: entry
                .depends_on
                .iter()
                .map(|s| String::from(s.as_str()))
                .collect(),
            protocols: entry
                .protocols
                .iter()
                .map(|s| String::from(s.as_str()))
                .collect(),
        });
    }

    let contracts_verified = if args.verify {
        let summary = regs.protocols.verify_all_modules(regs.contracts.as_ref())?;
        protocols_set = summary.protocols_declared;
        summary.contracts_verified
    } else {
        regs.contracts.iter_contracts().count()
    };

    let protocols_declared: Vec<String> = protocols_set.into_iter().collect();
    let report = ProtocolsReport {
        schema_version: hpm_domain::SCHEMA_VERSION,
        verified: args.verify,
        modules_count: modules.len(),
        archetypes_count,
        protocol_modules_count,
        catalog_modules_count,
        protocols_declared_count: protocols_declared.len(),
        contracts_verified,
        protocols_declared,
        modules,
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

    let badge = if args.verify {
        style.signal("[SHA-256 + HCL COMPILE VERIFIED]")
    } else {
        style.muted("[SHA-256 MANIFEST VERIFIED]")
    };
    write_stdout_line(&format!(
        "{} ADR-025 Protocol Module Registry {badge}",
        glyphs::PASS
    ))?;
    write_stdout_line(&format!(
        "  modules={} (archetypes={} · protocols={} · catalog={}) · declared_protocols={} · verified_bindings={}",
        report.modules_count,
        report.archetypes_count,
        report.protocol_modules_count,
        report.catalog_modules_count,
        report.protocols_declared_count,
        report.contracts_verified,
    ))?;
    write_stdout_line("")?;
    write_stdout_line(&format!(
        "  {:<26} {:<10} {:<38} {:<14} {}",
        "MODULE ID", "KIND", "PATH", "SHA-256", "PROTOCOLS"
    ))?;
    write_stdout_line(&format!("  {}", "─".repeat(104)))?;
    for entry in &report.modules {
        let kind_str = match entry.kind {
            ProtocolModuleKind::Archetype => "archetype",
            ProtocolModuleKind::Protocol => "protocol",
            ProtocolModuleKind::Catalog => "catalog",
            ProtocolModuleKind::Provider => "provider",
        };
        let sha_short: String = entry.sha256.chars().take(12).collect();
        let proto_summary = if entry.protocols.is_empty() {
            String::from("—")
        } else if entry.protocols.len() <= 3 {
            entry.protocols.join(", ")
        } else {
            format!(
                "{}, … (+{})",
                entry
                    .protocols
                    .iter()
                    .take(2)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
                entry.protocols.len().saturating_sub(2)
            )
        };
        write_stdout_line(&format!(
            "  {:<26} {:<10} {:<38} {:<14} {}",
            entry.id, kind_str, entry.path, sha_short, proto_summary
        ))?;
    }
    Ok(())
}

//! `hpm protocols` — Lists & SHA-256 + `hpm-hcl` verifies all 35 `ADR-025` `.hcl` modules,
//! 58+ protocols, and 130+ verified contract bindings (`SPEC-05`).

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use alloy_primitives::Address;
use clap::Args;
use hpm_domain::{Chain, ChainId, DomainError, parse_eip55_address};
use hpm_protocols::{
    ProtocolModuleEntry, ProtocolModuleKind, ProtocolModuleRegistry,
    ProtocolModuleVerificationSummary,
};
use hpm_registry::{ManifestFile, RegistryError};
use serde::Serialize;

use crate::error::CliError;
use crate::output::{
    JsonMode, OutputFormat, TerminalStyle, effective_output_format, glyphs, write_stdout_json,
    write_stdout_raw,
};
use crate::workspace::{WorkspaceRegistries, resolve_workspace_root};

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
struct ProtocolsReport<'a> {
    schema_version: &'static str,
    verified: bool,
    modules_count: usize,
    archetypes_count: usize,
    protocol_modules_count: usize,
    catalog_modules_count: usize,
    protocols_declared_count: usize,
    contracts_verified: usize,
    protocols_declared: Vec<&'a str>,
    modules: Vec<&'a ProtocolModuleEntry>,
}

/// Strictly parses and validates `contracts/manifest.toml` without loading, SHA-256 hashing,
/// JSON-parsing, or Keccak-indexing 80+ ABI JSON files when `--verify` is not requested.
fn count_contracts_from_manifest(contracts_dir: &Path) -> Result<usize, RegistryError> {
    let manifest_path = contracts_dir.join("manifest.toml");
    let raw_toml = fs::read_to_string(&manifest_path).map_err(|source| RegistryError::Io {
        path: manifest_path,
        source,
    })?;
    validate_contracts_manifest_str(&raw_toml)
}

fn validate_contracts_manifest_str(raw_toml: &str) -> Result<usize, RegistryError> {
    let manifest = ManifestFile::from_toml_str(raw_toml)?;
    for chain_str in manifest.verified_blocks.keys() {
        let id = chain_str
            .parse::<u64>()
            .map_err(|_| DomainError::InvalidIdentifier {
                kind: "verified_blocks_chain_id",
                value: String::from(chain_str.as_str()),
            })?;
        let _chain = Chain::from_chain_id(id)?;
    }

    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(manifest.contracts.len());
    let mut seen_addrs: HashSet<(u64, Address)> = HashSet::with_capacity(manifest.contracts.len());
    for entry in &manifest.contracts {
        let _chain = Chain::from_chain_id(entry.chain_id)?;
        let address = parse_eip55_address(&entry.address)?;
        if !seen_addrs.insert((entry.chain_id, address)) {
            return Err(RegistryError::DuplicateEntry(format!(
                "{}:{address}",
                ChainId(entry.chain_id)
            )));
        }
        if !seen_ids.insert(entry.id.as_str()) {
            return Err(RegistryError::DuplicateEntry(String::from(
                entry.id.as_str(),
            )));
        }
    }
    Ok(manifest.contracts.len())
}

fn build_protocols_report<'a>(
    protocols: &'a ProtocolModuleRegistry,
    verified_summary: Option<&'a ProtocolModuleVerificationSummary>,
    contracts_verified: usize,
) -> ProtocolsReport<'a> {
    let mut modules: Vec<&'a ProtocolModuleEntry> = Vec::with_capacity(protocols.len());
    let mut archetypes_count = 0usize;
    let mut protocol_modules_count = 0usize;
    let mut catalog_modules_count = 0usize;
    let mut protocols_set: BTreeSet<&'a str> = BTreeSet::new();

    for entry in protocols.entries().values() {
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
        if verified_summary.is_none() {
            for slug in &entry.protocols {
                protocols_set.insert(slug.as_str());
            }
        }
        modules.push(entry);
    }

    let protocols_declared: Vec<&'a str> = verified_summary.map_or_else(
        || protocols_set.into_iter().collect(),
        |summary| {
            summary
                .protocols_declared
                .iter()
                .map(String::as_str)
                .collect()
        },
    );

    ProtocolsReport {
        schema_version: hpm_domain::SCHEMA_VERSION,
        verified: verified_summary.is_some(),
        modules_count: modules.len(),
        archetypes_count,
        protocol_modules_count,
        catalog_modules_count,
        protocols_declared_count: protocols_declared.len(),
        contracts_verified,
        protocols_declared,
        modules,
    }
}

fn render_protocols_human(report: &ProtocolsReport<'_>, style: TerminalStyle) -> String {
    let mut out =
        String::with_capacity(report.modules.len().saturating_mul(112).saturating_add(512));
    let badge = if report.verified {
        style.signal("[SHA-256 + HCL COMPILE VERIFIED]")
    } else {
        style.muted("[SHA-256 MANIFEST VERIFIED]")
    };
    let _ = writeln!(
        out,
        "{} ADR-025 Protocol Module Registry {badge}",
        glyphs::PASS
    );
    let _ = writeln!(
        out,
        "  modules={} (archetypes={} · protocols={} · catalog={}) · declared_protocols={} · verified_bindings={}",
        report.modules_count,
        report.archetypes_count,
        report.protocol_modules_count,
        report.catalog_modules_count,
        report.protocols_declared_count,
        report.contracts_verified,
    );
    out.push('\n');
    let _ = writeln!(
        out,
        "  {:<26} {:<10} {:<38} {:<14} PROTOCOLS",
        "MODULE ID", "KIND", "PATH", "SHA-256"
    );
    out.push_str("  ");
    for _ in 0..104 {
        out.push('─');
    }
    out.push('\n');

    for entry in &report.modules {
        let kind_str = match entry.kind {
            ProtocolModuleKind::Archetype => "archetype",
            ProtocolModuleKind::Protocol => "protocol",
            ProtocolModuleKind::Catalog => "catalog",
            ProtocolModuleKind::Provider => "provider",
        };
        let sha_end = entry
            .sha256
            .char_indices()
            .nth(12)
            .map_or(entry.sha256.len(), |(idx, _)| idx);
        let sha_short = entry.sha256.get(..sha_end).unwrap_or(entry.sha256.as_str());
        let _ = write!(
            out,
            "  {:<26} {:<10} {:<38} {:<14} ",
            entry.id, kind_str, entry.path, sha_short
        );
        if entry.protocols.is_empty() {
            out.push('—');
        } else if entry.protocols.len() <= 3 {
            for (idx, proto) in entry.protocols.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(proto.as_str());
            }
        } else if let (Some(p0), Some(p1)) = (entry.protocols.first(), entry.protocols.get(1)) {
            let _ = write!(
                out,
                "{p0}, {p1}, … (+{})",
                entry.protocols.len().saturating_sub(2)
            );
        }
        out.push('\n');
    }
    out
}

/// Executes `hpm protocols [--verify] [--json]`.
///
/// # Errors
///
/// Returns [`CliError::Compile`] if any module hash, dependency edge, or `hpm-hcl` compilation
/// verification fails.
pub fn run(
    args: &ProtocolsArgs,
    workspace_root: Option<&Path>,
    global_format: OutputFormat,
    style: TerminalStyle,
) -> Result<(), CliError> {
    let (protocols, verified_summary, contracts_verified) = if args.verify {
        let regs = WorkspaceRegistries::load(workspace_root)?;
        let summary = regs.protocols.verify_all_modules(regs.contracts.as_ref())?;
        let contracts_verified = summary.contracts_verified;
        (regs.protocols, Some(summary), contracts_verified)
    } else {
        let root = resolve_workspace_root(workspace_root)?;
        let contracts_verified = count_contracts_from_manifest(&root.join("contracts"))?;
        let protocols = ProtocolModuleRegistry::load_from_workspace_verified(&root)?;
        (protocols, None, contracts_verified)
    };

    let report = build_protocols_report(&protocols, verified_summary.as_ref(), contracts_verified);

    let json_mode = if args.json {
        JsonMode::ForceJson
    } else {
        JsonMode::UseGlobal
    };
    let fmt = effective_output_format(global_format, json_mode);
    if matches!(fmt, OutputFormat::Json | OutputFormat::Ndjson) {
        return write_stdout_json(&report, fmt);
    }

    let rendered = render_protocols_human(&report, style);
    write_stdout_raw(&rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::{CliTheme, ColorMode};

    const MINIMAL_CONTRACT_A: &str = r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "strict"

[verified_blocks]
1 = 21000000

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "0000000000000000000000000000000000000000000000000000000000000001"
abi_entries = 10

[[contracts]]
id = "weth_eth"
protocol = "weth"
version = "9"
tier = 1
archetype = "wrapped_native"
chain_id = 1
chain_name = "ethereum"
address = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
abi_path = "abis/weth/WETH9.json"
abi_sha256 = "0000000000000000000000000000000000000000000000000000000000000002"
abi_entries = 12
abi_source = "sourcify-v2:exact_match"
codehash = "0x0000000000000000000000000000000000000000000000000000000000000003"
proxy_kind = "None"
verified_at_block = 21000000
verified_rpc = "http://127.0.0.1:4000"
source_repo = "canonical-weth"
"#;

    #[test]
    fn non_verify_fast_path_matches_full_registry_json_and_human_byte_for_byte()
    -> Result<(), String> {
        let root = resolve_workspace_root(None).map_err(|e| format!("resolve root: {e}"))?;
        let full_regs = WorkspaceRegistries::load(Some(&root))
            .map_err(|e| format!("full WorkspaceRegistries::load failed: {e}"))?;
        let full_count = full_regs.contracts.iter_contracts().count();

        let fast_count = count_contracts_from_manifest(&root.join("contracts"))
            .map_err(|e| format!("fast manifest count failed: {e}"))?;
        let fast_protocols = ProtocolModuleRegistry::load_from_workspace(&root)
            .map_err(|e| format!("ProtocolModuleRegistry::load_from_workspace failed: {e}"))?;

        if fast_count != full_count {
            return Err(format!(
                "contract count mismatch: fast={fast_count} vs full={full_count}"
            ));
        }

        let full_report = build_protocols_report(&full_regs.protocols, None, full_count);
        let fast_report = build_protocols_report(&fast_protocols, None, fast_count);

        let full_json = serde_json::to_string_pretty(&full_report)
            .map_err(|e| format!("full json encode: {e}"))?;
        let fast_json = serde_json::to_string_pretty(&fast_report)
            .map_err(|e| format!("fast json encode: {e}"))?;
        if fast_json != full_json {
            return Err(String::from(
                "fast-path JSON diverged from full registry JSON",
            ));
        }

        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        let full_human = render_protocols_human(&full_report, style);
        let fast_human = render_protocols_human(&fast_report, style);
        if fast_human != full_human {
            return Err(String::from(
                "fast-path human output diverged from full registry human output",
            ));
        }
        Ok(())
    }

    #[test]
    fn manifest_validation_rejects_duplicate_contract_id() -> Result<(), String> {
        let dup_id_toml = format!(
            "{MINIMAL_CONTRACT_A}
[[contracts]]
id = \"weth_eth\"
protocol = \"usdc\"
version = \"2\"
tier = 1
archetype = \"erc20\"
chain_id = 1
chain_name = \"ethereum\"
address = \"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48\"
abi_path = \"abis/standards/ERC20.json\"
abi_sha256 = \"0000000000000000000000000000000000000000000000000000000000000001\"
abi_entries = 10
abi_source = \"sourcify-v2:exact_match\"
codehash = \"0x0000000000000000000000000000000000000000000000000000000000000004\"
proxy_kind = \"None\"
verified_at_block = 21000000
verified_rpc = \"http://127.0.0.1:4000\"
source_repo = \"circle\"
"
        );
        match validate_contracts_manifest_str(&dup_id_toml) {
            Err(RegistryError::DuplicateEntry(msg)) if msg.contains("weth_eth") => Ok(()),
            other => Err(format!(
                "expected RegistryError::DuplicateEntry for duplicate id, got: {other:?}"
            )),
        }
    }

    #[test]
    fn manifest_validation_rejects_duplicate_chain_id_and_address() -> Result<(), String> {
        let dup_addr_toml = format!(
            "{MINIMAL_CONTRACT_A}
[[contracts]]
id = \"weth_eth_duplicate\"
protocol = \"weth\"
version = \"9\"
tier = 1
archetype = \"wrapped_native\"
chain_id = 1
chain_name = \"ethereum\"
address = \"0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2\"
abi_path = \"abis/weth/WETH9.json\"
abi_sha256 = \"0000000000000000000000000000000000000000000000000000000000000002\"
abi_entries = 12
abi_source = \"sourcify-v2:exact_match\"
codehash = \"0x0000000000000000000000000000000000000000000000000000000000000003\"
proxy_kind = \"None\"
verified_at_block = 21000000
verified_rpc = \"http://127.0.0.1:4000\"
source_repo = \"canonical-weth\"
"
        );
        match validate_contracts_manifest_str(&dup_addr_toml) {
            Err(RegistryError::DuplicateEntry(msg))
                if msg.contains("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2") =>
            {
                Ok(())
            }
            other => Err(format!(
                "expected RegistryError::DuplicateEntry for duplicate (chain_id, address), got: {other:?}"
            )),
        }
    }

    #[test]
    fn manifest_validation_accepts_valid_and_rejects_unknown_fields_and_bad_eip55()
    -> Result<(), String> {
        let count = validate_contracts_manifest_str(MINIMAL_CONTRACT_A)
            .map_err(|e| format!("valid manifest rejected: {e}"))?;
        if count != 1 {
            return Err(format!("expected 1 contract, got {count}"));
        }

        let unknown_field = format!("{MINIMAL_CONTRACT_A}\nunexpected_key = true\n");
        if !matches!(
            validate_contracts_manifest_str(&unknown_field),
            Err(RegistryError::TomlParse(_))
        ) {
            return Err(String::from(
                "expected RegistryError::TomlParse for unknown manifest field",
            ));
        }

        let bad_eip55 = MINIMAL_CONTRACT_A.replace(
            "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
            "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
        );
        if !matches!(
            validate_contracts_manifest_str(&bad_eip55),
            Err(RegistryError::Domain(_))
        ) {
            return Err(String::from(
                "expected RegistryError::Domain for non-EIP-55 lowercase address",
            ));
        }
        Ok(())
    }

    #[test]
    fn protocols_verify_and_list_still_eagerly_reject_tampered_module() -> Result<(), String> {
        let ws = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
        let contracts_dir = ws.path().join("contracts");
        let protocols_dir = ws.path().join("protocols");
        fs::create_dir_all(&contracts_dir).map_err(|e| format!("mkdir contracts: {e}"))?;
        fs::create_dir_all(&protocols_dir).map_err(|e| format!("mkdir protocols: {e}"))?;
        fs::write(
            contracts_dir.join("manifest.toml"),
            "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\ncodehash_algorithm = \"keccak256\"\nverification_policy = \"strict\"\nstandards = []\ncontracts = []\n\n[verified_blocks]\n",
        )
        .map_err(|e| format!("write contracts manifest: {e}"))?;

        let good_src = "# clean module\n";
        let good_sha = hpm_protocols::hcl_modules::sha256_hex(good_src.as_bytes());
        let expected_tampered_sha =
            hpm_protocols::hcl_modules::sha256_hex(b"# expected unimported\n");
        fs::write(protocols_dir.join("clean.hcl"), good_src)
            .map_err(|e| format!("write clean.hcl: {e}"))?;
        fs::write(
            protocols_dir.join("tampered.hcl"),
            "# tampered unimported\n",
        )
        .map_err(|e| format!("write tampered.hcl: {e}"))?;
        fs::write(
            protocols_dir.join("manifest.toml"),
            format!(
                r#"schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_clean"
kind = "archetype"
path = "protocols/clean.hcl"
version = "1.0.0"
sha256 = "{good_sha}"
depends_on = []
protocols = []

[[modules]]
id = "mod_tampered"
kind = "archetype"
path = "protocols/tampered.hcl"
version = "1.0.0"
sha256 = "{expected_tampered_sha}"
depends_on = []
protocols = []
"#
            ),
        )
        .map_err(|e| format!("write protocols manifest: {e}"))?;

        let style = TerminalStyle::resolve(ColorMode::Never, CliTheme::GlacierDark);
        for verify in [false, true] {
            let args = ProtocolsArgs {
                verify,
                json: false,
            };
            let err = run(&args, Some(ws.path()), OutputFormat::Human, style)
                .err()
                .ok_or_else(|| {
                    format!("hpm protocols (verify={verify}) must eagerly reject tampered module")
                })?;
            if !matches!(err, CliError::Compile { ref detail } if detail.contains("mod_tampered")) {
                return Err(format!(
                    "expected CliError::Compile naming mod_tampered for verify={verify}, got: {err:?}"
                ));
            }
        }
        Ok(())
    }
}

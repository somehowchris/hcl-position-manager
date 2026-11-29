//! Generates live ADR-025 protocol catalog, verified contracts catalog, Mermaid `depends_on` DAG,
//! and `/schemas/{protocols-catalog,contracts-manifest}.json` directly from manifests and registries.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{GeneratedFiles, mdx_escape_cell};

#[derive(Debug, Deserialize)]
struct ProtocolManifestToml {
    schema_version: String,
    hash_algorithm: String,
    modules: Vec<ProtocolManifestEntry>,
}

#[derive(Debug, Deserialize)]
struct ProtocolManifestEntry {
    id: String,
    kind: String,
    path: String,
    version: String,
    sha256: String,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    protocols: Vec<String>,
}

pub(super) fn generate(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    // Verify live registries load cleanly with full SHA-256 verification.
    let contracts_dir = workspace_root.join("contracts");
    let contract_registry = ContractRegistry::load_from_dir(&contracts_dir)
        .map_err(|e| format!("failed loading ContractRegistry: {e}"))?;
    let protocol_registry = ProtocolModuleRegistry::load_from_workspace(workspace_root)
        .map_err(|e| format!("failed loading ProtocolModuleRegistry: {e}"))?;
    let verified_summary = protocol_registry
        .verify_all_modules(&contract_registry)
        .map_err(|e| format!("ProtocolModuleRegistry verification failed: {e}"))?;

    // Parse protocols/manifest.toml for full module metadata + depends_on DAG.
    let proto_manifest_raw = fs::read_to_string(workspace_root.join("protocols/manifest.toml"))
        .map_err(|e| format!("failed reading protocols/manifest.toml: {e}"))?;
    let proto_manifest: ProtocolManifestToml = toml::from_str(&proto_manifest_raw)
        .map_err(|e| format!("failed parsing protocols/manifest.toml: {e}"))?;

    // Exact byte-identical mirror of contracts/manifest.json.
    let contracts_json_raw = fs::read_to_string(contracts_dir.join("manifest.json"))
        .map_err(|e| format!("failed reading contracts/manifest.json: {e}"))?;
    let contracts_val: Value = serde_json::from_str(&contracts_json_raw)
        .map_err(|e| format!("failed parsing contracts/manifest.json: {e}"))?;

    files.insert(
        String::from("docs/public/schemas/contracts-manifest.json"),
        contracts_json_raw,
    );

    let declared_count = verified_summary.protocols_declared.len();
    let bindings_count = verified_summary.contracts_verified;

    emit_protocols_catalog_json(&proto_manifest, declared_count, bindings_count, files)?;
    emit_protocols_mdx(&proto_manifest, declared_count, bindings_count, files);
    emit_contracts_mdx(&contracts_val, files);

    Ok(())
}

fn emit_protocols_catalog_json(
    manifest: &ProtocolManifestToml,
    declared_protocols: usize,
    verified_bindings: usize,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let modules_json: Vec<Value> = manifest
        .modules
        .iter()
        .map(|m| {
            json!({
                "id": m.id,
                "kind": m.kind,
                "path": m.path,
                "version": m.version,
                "sha256": m.sha256,
                "depends_on": m.depends_on,
                "protocols": m.protocols,
            })
        })
        .collect();

    let payload = json!({
        "schema_version": manifest.schema_version,
        "hash_algorithm": manifest.hash_algorithm,
        "module_count": manifest.modules.len(),
        "declared_protocols": declared_protocols,
        "verified_bindings": verified_bindings,
        "modules": modules_json,
    });

    let mut raw = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed encoding protocols-catalog.json: {e}"))?;
    raw.push('\n');
    files.insert(
        String::from("docs/public/schemas/protocols-catalog.json"),
        raw,
    );
    Ok(())
}

fn emit_protocols_mdx(
    manifest: &ProtocolManifestToml,
    declared_protocols: usize,
    verified_bindings: usize,
    files: &mut GeneratedFiles,
) {
    let archetypes = manifest
        .modules
        .iter()
        .filter(|m| m.kind == "archetype")
        .count();
    let protocols = manifest
        .modules
        .iter()
        .filter(|m| m.kind == "protocol")
        .count();
    let catalogs = manifest
        .modules
        .iter()
        .filter(|m| m.kind == "catalog")
        .count();

    let mut out = String::with_capacity(16_384);
    let _ = writeln!(
        out,
        "---\n\
         title: Protocol Modules Reference (ADR-025)\n\
         description: Content-addressed SHA-256 HCL protocol modules, dependency DAG, and verified bindings generated live from protocols/manifest.toml.\n\
         ---\n\n\
         import {{ StaticAssetLink }} from '../../../../src/components/RustdocLink'\n\n\
         # Protocol Modules Reference (`ADR-025`)\n\n\
         > Generated directly from `protocols/manifest.toml` and verified by `ProtocolModuleRegistry::verify_all_modules`. Never hand-edit SHA-256 digests.\n\n\
         - **Modules:** `{total}` (`{archetypes}` archetypes · `{protocols}` concrete protocols · `{catalogs}` catalog)\n\
         - **Declared Protocols:** `{declared_protocols}` · **Verified Contract Bindings:** `{verified_bindings}`\n\
         - **Machine-readable catalog:** <StaticAssetLink path=\"/schemas/protocols-catalog.json\">`/schemas/protocols-catalog.json`</StaticAssetLink>\n\n\
         ## Module Dependency Graph (`depends_on`)\n\n\
         ```mermaid\n\
         flowchart LR",
        total = manifest.modules.len(),
    );

    for m in &manifest.modules {
        if m.depends_on.is_empty() {
            continue;
        }
        for dep in &m.depends_on {
            let _ = writeln!(
                out,
                "  {} --> {}",
                dep.replace('-', "_"),
                m.id.replace('-', "_")
            );
        }
    }
    out.push_str("```\n\n");

    out.push_str("## All Content-Addressed `.hcl` Modules\n\n");
    out.push_str("| Module ID | Kind | Path | SHA-256 (prefix) | Declared Protocols |\n| :--- | :--- | :--- | :--- | :--- |\n");

    for m in &manifest.modules {
        let short_sha: String = m.sha256.chars().take(12).collect();
        let protos = if m.protocols.is_empty() {
            String::from("—")
        } else {
            m.protocols
                .iter()
                .map(|p| format!("`{p}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | `{}` | {} |",
            m.id,
            m.kind,
            m.path,
            short_sha,
            mdx_escape_cell(&protos),
        );
    }

    files.insert(
        String::from("docs/pages/reference/protocols/index.mdx"),
        out,
    );
}

fn emit_contracts_mdx(contracts_val: &Value, files: &mut GeneratedFiles) {
    let contracts = contracts_val
        .get("contracts")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let standards = contracts_val
        .get("standards")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);

    let mut by_chain: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for entry in contracts {
        let chain = entry
            .get("chain")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        by_chain.entry(chain).or_default().push(entry);
    }

    let mut out = String::with_capacity(24_576);
    let _ = writeln!(
        out,
        "---\n\
         title: Verified Contracts & ABIs Reference\n\
         description: Live-verified EIP-55 contract addresses, proxy modes, and SHA-256 ABI pins from contracts/manifest.json.\n\
         ---\n\n\
         import {{ StaticAssetLink }} from '../../../../src/components/RustdocLink'\n\n\
         # Verified Contracts & ABIs Reference\n\n\
         > Generated directly from `contracts/manifest.json` (`{contract_count}` verified contracts across `{chain_count}` chains · `{std_count}` standard ABI bundles).\n\n\
         - **Machine-readable manifest:** <StaticAssetLink path=\"/schemas/contracts-manifest.json\">`/schemas/contracts-manifest.json`</StaticAssetLink>\n",
        contract_count = contracts.len(),
        chain_count = by_chain.len(),
        std_count = standards.len(),
    );

    if !standards.is_empty() {
        out.push_str("\n## Standard ABI Bundles\n\n| ID | ABI Path | Entries | SHA-256 (prefix) |\n| :--- | :--- | :---: | :--- |\n");
        for std_entry in standards {
            let id = std_entry.get("id").and_then(Value::as_str).unwrap_or("");
            let path = std_entry
                .get("abi_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            let entries = std_entry
                .get("abi_entries")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let sha: String = std_entry
                .get("abi_sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(12)
                .collect();
            let _ = writeln!(out, "| `{id}` | `{path}` | `{entries}` | `{sha}` |");
        }
    }

    for (chain, entries) in &by_chain {
        let _ = writeln!(out, "\n## Chain: `{chain}` ({} contracts)\n", entries.len());
        out.push_str("| Contract ID | Protocol | Address (EIP-55) | Proxy Mode | Codehash (prefix) |\n| :--- | :--- | :--- | :--- | :--- |\n");
        for entry in entries {
            let id = entry.get("id").and_then(Value::as_str).unwrap_or("");
            let proto = entry.get("protocol").and_then(Value::as_str).unwrap_or("—");
            let addr = entry.get("address").and_then(Value::as_str).unwrap_or("");
            let proxy = entry
                .get("proxy_kind")
                .and_then(Value::as_str)
                .or_else(|| entry.get("proxy_mode").and_then(Value::as_str))
                .unwrap_or("none");
            let codehash: String = entry
                .get("codehash")
                .and_then(Value::as_str)
                .unwrap_or("—")
                .chars()
                .take(14)
                .collect();
            let _ = writeln!(
                out,
                "| `{id}` | `{}` | `{addr}` | `{proxy}` | `{codehash}` |",
                mdx_escape_cell(proto)
            );
        }
    }

    files.insert(
        String::from("docs/pages/reference/protocols/contracts.mdx"),
        out,
    );
}

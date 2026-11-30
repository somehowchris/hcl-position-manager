//! Generates the protocol modules page (grouped by module kind, with the modules each one builds
//! on), the contracts page (grouped by chain), and
//! `/schemas/{protocols-catalog,contracts-manifest}.json` directly from manifests and registries.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{GeneratedFiles, SearchIndexing, mdx_escape_cell, page_frontmatter};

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
    emit_protocols_mdx(&proto_manifest, files);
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

/// How one known module kind renders on the protocol modules page.
struct ModuleKindSection {
    kind: &'static str,
    heading: &'static str,
    /// Sentence under the heading, or `None` when the module list lead-in already says it.
    intro: Option<&'static str>,
    /// The intro claims each module declares exactly one protocol, so it is left out when a
    /// module of this kind declares none or several.
    intro_needs_single_protocol: bool,
}

/// Display order and wording for each known module kind.
/// Kinds missing from this table still render, after these, under their raw kind name.
const MODULE_KIND_SECTIONS: [ModuleKindSection; 3] = [
    ModuleKindSection {
        kind: "archetype",
        heading: "Archetypes",
        intro: Some("Archetypes are reusable templates that other modules build on."),
        intro_needs_single_protocol: false,
    },
    ModuleKindSection {
        kind: "protocol",
        heading: "Protocols",
        intro: Some("Each of these modules defines one concrete protocol."),
        intro_needs_single_protocol: true,
    },
    ModuleKindSection {
        kind: "catalog",
        heading: "Catalog",
        intro: None,
        intro_needs_single_protocol: false,
    },
];

/// Module kind whose modules are reusable templates; a module built only on these declares its
/// protocols directly from archetypes.
const ARCHETYPE_KIND: &str = "archetype";

fn emit_protocols_mdx(manifest: &ProtocolManifestToml, files: &mut GeneratedFiles) {
    let mut out = String::with_capacity(16_384);
    out.push_str(&page_frontmatter(
        "Protocol Modules",
        Some(
            "Built-in HCL protocol modules, the protocols each one declares, and how the modules depend on each other.",
        ),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # Protocol Modules\n\n\
         Each module is an `.hcl` file pinned by version and SHA-256. \
         The <StaticAssetLink path=\"/schemas/protocols-catalog.json\">catalog JSON</StaticAssetLink> lists the full digest a `module` block needs. \
         [Built-in Protocols](/guides/protocols) shows an import, and [Contracts](/reference/protocols/contracts) lists addresses.\n",
    );

    let modules_by_path: BTreeMap<&str, &ProtocolManifestEntry> = manifest
        .modules
        .iter()
        .map(|m| (m.path.as_str(), m))
        .collect();

    let mut kinds: Vec<&str> = MODULE_KIND_SECTIONS.iter().map(|s| s.kind).collect();
    let extra_kinds: BTreeSet<&str> = manifest
        .modules
        .iter()
        .map(|m| m.kind.as_str())
        .filter(|k| !kinds.contains(k))
        .collect();
    kinds.extend(extra_kinds);

    for kind in kinds {
        let modules: Vec<&ProtocolManifestEntry> =
            manifest.modules.iter().filter(|m| m.kind == kind).collect();
        if modules.is_empty() {
            continue;
        }
        let section = MODULE_KIND_SECTIONS.iter().find(|s| s.kind == kind);
        let heading = section.map_or(kind, |s| s.heading);
        let intro = section
            .filter(|s| {
                !s.intro_needs_single_protocol || modules.iter().all(|m| m.protocols.len() == 1)
            })
            .and_then(|s| s.intro);
        let _ = writeln!(out, "\n## {}\n", mdx_escape_cell(heading));
        emit_module_group(&modules, intro, &modules_by_path, &mut out);
    }

    out.push_str(
        "\nGenerated from `protocols/manifest.toml` after verifying each module's SHA-256 pin.\n",
    );

    files.insert(
        String::from("docs/pages/reference/protocols/index.mdx"),
        out,
    );
}

/// Returns true when `module` lives at `protocols/<module id>/protocol.hcl`.
fn has_conventional_source(module: &ProtocolManifestEntry) -> bool {
    module
        .path
        .strip_prefix("protocols/")
        .and_then(|rest| rest.strip_suffix("/protocol.hcl"))
        .is_some_and(|dir| dir == module.id)
}

/// Module IDs that `module` depends on, sorted and MDX-escaped. The manifest records dependencies
/// as module paths, so each one is mapped back to the ID of the module at that path; a path that
/// matches no module is shown as written.
fn dependency_ids(
    module: &ProtocolManifestEntry,
    modules_by_path: &BTreeMap<&str, &ProtocolManifestEntry>,
) -> Vec<String> {
    let ids: BTreeSet<String> = module
        .depends_on
        .iter()
        .map(|dep| {
            let id = modules_by_path
                .get(dep.as_str())
                .map_or(dep.as_str(), |m| m.id.as_str());
            mdx_escape_cell(id)
        })
        .collect();
    ids.into_iter().collect()
}

/// Joins prose list items as "a, b and c".
pub(super) fn join_with_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// The sentence that replaces a Protocol column: each tabled module declares the protocol named
/// after its own ID, except the renamed ones and those that declare none, which it names. When no
/// module keeps its own ID, it names only the exceptions.
fn protocol_sentence(tabled: &[&ProtocolManifestEntry]) -> String {
    let renamed: Vec<String> = tabled
        .iter()
        .filter_map(|m| {
            m.protocols
                .first()
                .filter(|p| **p != m.id)
                .map(|p| format!("`{}` declares `{}`", m.id, mdx_escape_cell(p)))
        })
        .collect();
    let bare: Vec<String> = tabled
        .iter()
        .filter(|m| m.protocols.is_empty())
        .map(|m| format!("`{}`", m.id))
        .collect();

    let keeps_own_id = tabled
        .iter()
        .any(|m| m.protocols.first().is_some_and(|p| *p == m.id));
    let mut parts: Vec<String> = Vec::new();
    if keeps_own_id {
        let mut lead = String::from("Each module declares the protocol with its own ID");
        if !renamed.is_empty() {
            let _ = write!(lead, ", except that {}", join_with_and(&renamed));
        }
        lead.push('.');
        parts.push(lead);
    } else if !renamed.is_empty() {
        parts.push(format!("{}.", join_with_and(&renamed)));
    }
    if !bare.is_empty() {
        let verb = if bare.len() > 1 {
            "declare"
        } else {
            "declares"
        };
        parts.push(format!("{} {verb} no protocol.", join_with_and(&bare)));
    }
    parts.join(" ")
}

/// Renders one module kind: `intro` (plus the shared source path when every module follows it,
/// and one sentence naming each protocol that differs from its module ID), a short table keyed
/// by module for modules that declare at most one protocol, then a paragraph for each module
/// that declares several, so no table cell ever holds a long list. A module's dependencies are
/// shown as the module IDs it builds on.
fn emit_module_group(
    modules: &[&ProtocolManifestEntry],
    intro: Option<&str>,
    modules_by_path: &BTreeMap<&str, &ProtocolManifestEntry>,
    out: &mut String,
) {
    let (listed, tabled): (Vec<&ProtocolManifestEntry>, Vec<&ProtocolManifestEntry>) =
        modules.iter().copied().partition(|m| m.protocols.len() > 1);

    let show_protocol = tabled.iter().any(|m| !m.protocols.is_empty());
    let show_builds_on = tabled.iter().any(|m| !m.depends_on.is_empty());
    // The Source column is replaced by one sentence only when every row follows the pattern.
    let conventional_sources = show_protocol && tabled.iter().all(|m| has_conventional_source(m));

    let mut lead: Vec<String> = intro.into_iter().map(String::from).collect();
    if conventional_sources {
        lead.push(String::from(
            "A module's `source` is `protocols/<module>/protocol.hcl`.",
        ));
    }
    if show_protocol {
        lead.push(protocol_sentence(&tabled));
    }
    if !lead.is_empty() {
        let _ = writeln!(out, "{}\n", lead.join(" "));
    }

    if !tabled.is_empty() {
        let mut headers: Vec<&str> = Vec::with_capacity(3);
        headers.push("Module");
        if !conventional_sources {
            headers.push("Source");
        }
        if show_builds_on {
            headers.push("Builds on");
        }
        let _ = writeln!(
            out,
            "| {} |\n|{}",
            headers.join(" | "),
            " :--- |".repeat(headers.len())
        );

        for m in &tabled {
            let mut cells: Vec<String> = Vec::with_capacity(headers.len());
            cells.push(format!("`{}`", m.id));
            if !conventional_sources {
                cells.push(format!("`{}`", m.path));
            }
            if show_builds_on {
                let deps = dependency_ids(m, modules_by_path);
                cells.push(if deps.is_empty() {
                    String::from("—")
                } else {
                    deps.join(", ")
                });
            }
            let _ = writeln!(out, "| {} |", cells.join(" | "));
        }
    }

    for (idx, m) in listed.iter().enumerate() {
        if idx > 0 || !tabled.is_empty() {
            out.push('\n');
        }
        let deps = dependency_ids(m, modules_by_path);
        let only_archetypes = !m.depends_on.is_empty()
            && m.depends_on.iter().all(|dep| {
                modules_by_path
                    .get(dep.as_str())
                    .is_some_and(|d| d.kind == ARCHETYPE_KIND)
            });
        let lead = if only_archetypes {
            "declares these protocols directly from archetypes"
        } else {
            "declares these protocols"
        };
        let mut protocols: Vec<String> = m.protocols.iter().map(|p| mdx_escape_cell(p)).collect();
        protocols.sort_unstable();
        let _ = writeln!(
            out,
            "The `{}` module (`{}`) {lead}: {}.",
            m.id,
            m.path,
            protocols.join(", ")
        );
        if !deps.is_empty() {
            let _ = writeln!(out, "\nIt builds on {}.", join_with_and(&deps));
        }
    }
}

/// Uppercases the first character of a manifest chain name for use as a section heading.
fn chain_heading(chain_name: &str) -> String {
    let mut chars = chain_name.chars();
    let heading: String = chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    });
    mdx_escape_cell(&heading)
}

/// Reader-facing name for a manifest `proxy_kind`, or `None` when the contract is not a proxy.
/// Unknown kinds are shown as written.
fn proxy_label(kind: &str) -> Option<String> {
    let label = match kind {
        k if k.is_empty() || k.eq_ignore_ascii_case("none") => return None,
        "Eip1967" => "EIP-1967",
        "Eip1967Beacon" => "EIP-1967 beacon",
        "Eip1167Clone" => "EIP-1167 clone",
        "Eip2535Diamond" => "EIP-2535 diamond",
        "CompoundMTokenDelegator" => "Compound delegator",
        "CompoundUnitroller" => "Compound unitroller",
        other => return Some(mdx_escape_cell(other)),
    };
    Some(String::from(label))
}

/// Proxy label of one contract entry, read from `proxy_kind` (or the older `proxy_mode`).
fn entry_proxy(entry: &Value) -> Option<String> {
    entry
        .get("proxy_kind")
        .and_then(Value::as_str)
        .or_else(|| entry.get("proxy_mode").and_then(Value::as_str))
        .and_then(proxy_label)
}

/// Component around each chain's address table (`src/components/RustdocLink.tsx`). It renders
/// `div.hpm-address-table`, which `_root.css` stacks as records whenever its column is narrower
/// than the table needs (a tablet's, too), not only below Vocs' md breakpoint like other keyed
/// tables. Its Markdown renderer keeps only the table in the page's Markdown twin.
const ADDRESS_TABLE: &str = "AddressTable";

fn emit_contracts_mdx(contracts_val: &Value, files: &mut GeneratedFiles) {
    let contracts = contracts_val
        .get("contracts")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let standards = contracts_val
        .get("standards")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);

    // Keyed by numeric chain ID first so sections follow chain order (1, 10, 8453, ...).
    let mut by_chain: BTreeMap<(u64, String), Vec<&Value>> = BTreeMap::new();
    for entry in contracts {
        let chain_id = entry
            .get("chain_id")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX);
        let chain_name = entry
            .get("chain_name")
            .or_else(|| entry.get("chain"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        by_chain
            .entry((chain_id, chain_name))
            .or_default()
            .push(entry);
    }

    // A chain table shows a Proxy column only when at least one of its contracts is a proxy.
    let has_empty_proxy_cell = by_chain.values().any(|entries| {
        entries.iter().any(|e| entry_proxy(e).is_some())
            && entries.iter().any(|e| entry_proxy(e).is_none())
    });

    let mut out = String::with_capacity(24_576);
    out.push_str(&page_frontmatter(
        "Contracts",
        Some(
            "Verified contract addresses and proxy types, grouped by chain, plus the shared standard ABIs.",
        ),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { AddressTable, StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # Contracts\n\n\
         Addresses are EIP-55 checksummed. ",
    );
    if has_empty_proxy_cell {
        out.push_str("An empty Proxy cell means the contract is not a proxy. ");
    }
    out.push_str(
        "The <StaticAssetLink path=\"/schemas/contracts-manifest.json\">manifest JSON</StaticAssetLink> \
         also records each contract's protocol and pins its codehash and ABI SHA-256.\n",
    );

    for ((chain_id, chain_name), entries) in &by_chain {
        let _ = writeln!(out, "\n## {}\n", chain_heading(chain_name));
        let show_proxy = entries.iter().any(|e| entry_proxy(e).is_some());
        let mut lead: Vec<String> = Vec::with_capacity(2);
        if *chain_id != u64::MAX {
            lead.push(format!("Chain ID {chain_id}."));
        }
        if !show_proxy {
            lead.push(String::from("None of these contracts is a proxy."));
        }
        let _ = writeln!(out, "{}\n", lead.join(" "));
        let _ = writeln!(out, "<{ADDRESS_TABLE}>\n");
        if show_proxy {
            out.push_str("| Contract | Address | Proxy |\n| :--- | :--- | :--- |\n");
        } else {
            out.push_str("| Contract | Address |\n| :--- | :--- |\n");
        }
        for entry in entries {
            let id = entry.get("id").and_then(Value::as_str).unwrap_or("");
            let addr = entry.get("address").and_then(Value::as_str).unwrap_or("");
            let _ = write!(out, "| `{id}` | `{addr}` |");
            if show_proxy {
                let _ = write!(out, " {} |", entry_proxy(entry).unwrap_or_default());
            }
            out.push('\n');
        }
        let _ = writeln!(out, "\n</{ADDRESS_TABLE}>");
    }

    if !standards.is_empty() {
        out.push_str(
            "\n## Standard ABIs\n\n\
             Shared ABIs for common token standards.\n\n\
             | Standard | ABI file |\n| :--- | :--- |\n",
        );
        for std_entry in standards {
            let id = std_entry.get("id").and_then(Value::as_str).unwrap_or("");
            let path = std_entry
                .get("abi_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            let _ = writeln!(out, "| `{id}` | `{path}` |");
        }
    }

    out.push_str("\nGenerated from `contracts/manifest.json`.\n");

    files.insert(
        String::from("docs/pages/reference/protocols/contracts.mdx"),
        out,
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::{
        ProtocolManifestEntry, chain_heading, emit_contracts_mdx, emit_module_group, join_with_and,
        protocol_sentence, proxy_label,
    };

    fn module(id: &str, protocols: &[&str], depends_on: &[&str]) -> ProtocolManifestEntry {
        ProtocolManifestEntry {
            id: id.to_owned(),
            kind: String::from("protocol"),
            path: format!("protocols/{id}/protocol.hcl"),
            version: String::from("1.0.0"),
            sha256: String::from("00"),
            depends_on: depends_on.iter().map(|d| (*d).to_owned()).collect(),
            protocols: protocols.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    #[test]
    fn protocol_tables_are_keyed_by_module() {
        let renamed = module("aerodrome_cl", &["aerodrome_slipstream"], &[]);
        let same = module("weth", &["weth"], &[]);
        let dependent = module("aave_v3", &["aave_v3"], &["protocols/weth/protocol.hcl"]);
        let bare = module("helpers", &[], &[]);
        let modules = [&renamed, &same, &dependent, &bare];
        let by_path: BTreeMap<&str, &ProtocolManifestEntry> =
            modules.iter().map(|m| (m.path.as_str(), *m)).collect();
        let mut out = String::new();
        emit_module_group(&modules, None, &by_path, &mut out);
        assert!(
            out.contains("| Module | Builds on |\n| :--- | :--- |\n"),
            "the table is keyed by module: {out}"
        );
        assert!(!out.contains("| Protocol |"), "no Protocol column: {out}");
        assert!(
            out.contains("| `aave_v3` | weth |"),
            "dependencies show module IDs: {out}"
        );
        assert!(
            out.contains(
                "Each module declares the protocol with its own ID, except that `aerodrome_cl` declares `aerodrome_slipstream`. `helpers` declares no protocol."
            ),
            "the sentence names the renamed pair and the bare module: {out}"
        );
    }

    #[test]
    fn protocol_sentence_uses_the_plural_for_several_bare_modules() {
        let same = module("weth", &["weth"], &[]);
        let helpers = module("helpers", &[], &[]);
        let math = module("math", &[], &[]);
        assert_eq!(
            protocol_sentence(&[&same, &helpers, &math]),
            "Each module declares the protocol with its own ID. `helpers` and `math` declare no protocol.",
            "two bare modules take `declare`"
        );
        assert_eq!(
            protocol_sentence(&[&same]),
            "Each module declares the protocol with its own ID.",
            "no exception, no tail"
        );
    }

    #[test]
    fn protocol_sentence_has_no_lead_when_no_module_keeps_its_id() {
        let helpers = module("helpers", &[], &[]);
        let math = module("math", &[], &[]);
        let renamed = module("aerodrome_cl", &["aerodrome_slipstream"], &[]);
        assert_eq!(
            protocol_sentence(&[&helpers, &math]),
            "`helpers` and `math` declare no protocol.",
            "every module bare"
        );
        assert_eq!(
            protocol_sentence(&[&renamed, &helpers]),
            "`aerodrome_cl` declares `aerodrome_slipstream`. `helpers` declares no protocol.",
            "every protocol renamed"
        );
    }

    #[test]
    fn chain_headings_are_capitalized() {
        assert_eq!(
            chain_heading("ethereum"),
            "Ethereum",
            "first letter is uppercased"
        );
        assert_eq!(chain_heading(""), "", "empty names stay empty");
    }

    #[test]
    fn proxy_labels_are_readable() {
        assert_eq!(proxy_label("None"), None, "non-proxies get an empty cell");
        assert_eq!(proxy_label(""), None, "a missing kind is not a proxy");
        assert_eq!(
            proxy_label("Eip1967Beacon").as_deref(),
            Some("EIP-1967 beacon"),
            "known kinds use their standard name"
        );
        assert_eq!(
            proxy_label("Custom<Kind>").as_deref(),
            Some("Custom&lt;Kind&gt;"),
            "unknown kinds are shown as written, MDX-escaped"
        );
    }

    #[test]
    fn prose_lists_join_with_and() {
        let items = |xs: &[&str]| xs.iter().map(|x| String::from(*x)).collect::<Vec<_>>();
        assert_eq!(join_with_and(&[]), "", "no items");
        assert_eq!(join_with_and(&items(&["a"])), "a", "one item");
        assert_eq!(join_with_and(&items(&["a", "b"])), "a and b", "two items");
        assert_eq!(
            join_with_and(&items(&["a", "b", "c"])),
            "a, b and c",
            "commas before the final and"
        );
    }

    #[test]
    fn address_tables_are_wrapped_for_the_ledger_container() {
        let manifest = json!({
            "contracts": [
                {"id": "pool_eth", "chain_id": 1, "chain_name": "ethereum",
                 "address": "0x00000000000000000000000000000000000000a1", "proxy_kind": "Eip1967"},
                {"id": "router_eth", "chain_id": 1, "chain_name": "ethereum",
                 "address": "0x00000000000000000000000000000000000000a2"},
                {"id": "router_op", "chain_id": 10, "chain_name": "optimism",
                 "address": "0x00000000000000000000000000000000000000a3"}
            ],
            "standards": [{"id": "erc20", "abi_path": "abis/standards/ERC20.json"}]
        });
        let mut files = BTreeMap::new();
        emit_contracts_mdx(&manifest, &mut files);
        let page = files
            .get("docs/pages/reference/protocols/contracts.mdx")
            .expect("contracts page");
        assert_eq!(
            page.matches("<AddressTable>\n\n| Contract | Address")
                .count(),
            2,
            "both chain tables, with and without a Proxy column, are wrapped:\n{page}"
        );
        assert_eq!(
            page.matches("|\n\n</AddressTable>\n").count(),
            2,
            "a blank line keeps each table Markdown inside its JSX wrapper:\n{page}"
        );
        assert!(
            page.contains("import { AddressTable, StaticAssetLink } from"),
            "the page imports the wrapper:\n{page}"
        );
        assert!(
            page.contains("Shared ABIs for common token standards.\n\n| Standard | ABI file |"),
            "the standard ABI table is a plain lookup, not an address table:\n{page}"
        );
    }
}

//! Generates HCL block/attribute reference, 19 Stage-0 builtins, 56 `DiagCode` diagnostics,
//! and machine-readable `/schemas/{hcl.schema,diagnostics}.json` directly from Rust constants.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hpm_domain::{DiagCode, SCHEMA_VERSION};
use hpm_hcl::{
    BLOCK_SCHEMAS, BUILTIN_SPECS, MAX_COMPREHENSION_ITEMS, MAX_EXPANDED_NODES, MAX_TEMPLATE_DEPTH,
};
use serde_json::{Value, json};

use super::{GeneratedFiles, mdx_escape_cell};

pub(super) fn generate(files: &mut GeneratedFiles) -> Result<(), String> {
    emit_hcl_schema_json(files)?;
    emit_diagnostics_json(files)?;
    emit_hcl_blocks_mdx(files);
    emit_hcl_builtins_mdx(files);
    emit_hcl_diagnostics_mdx(files);
    Ok(())
}

fn emit_hcl_schema_json(files: &mut GeneratedFiles) -> Result<(), String> {
    let blocks: Vec<Value> = BLOCK_SCHEMAS
        .iter()
        .map(|spec| {
            json!({
                "kind": spec.kind,
                "category": spec.category,
                "summary": spec.summary,
                "allowed_attrs": spec.allowed_attrs,
            })
        })
        .collect();

    let builtins: Vec<Value> = BUILTIN_SPECS
        .iter()
        .map(|b| {
            json!({
                "name": b.name,
                "signature": b.signature,
                "return_type": b.return_type,
                "stage": b.stage,
                "summary": b.summary,
            })
        })
        .collect();

    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "HCL Position Manager (hpm) Strategy Language Schema",
        "schema_version": SCHEMA_VERSION,
        "limits": {
            "max_template_depth": MAX_TEMPLATE_DEPTH,
            "max_expanded_nodes": MAX_EXPANDED_NODES,
            "max_comprehension_items": MAX_COMPREHENSION_ITEMS,
        },
        "chains": ["mainnet", "base", "optimism", "arbitrum"],
        "execution_backends": ["weiroll", "makina", "makina-core-v2", "makina-medici", "makina-x", "multicall3", "raw_calldata"],
        "async_strategies": ["parallel_pre_async", "sequential_source_first"],
        "contract_binding_modes": ["JsonAbi (Mode A)", "RawBytecode (Mode B)", "VerifiedHash (Mode C)"],
        "proxy_kinds": ["none", "eip1967_transparent", "eip1967_uups", "eip1967_beacon", "eip1167_clone", "eip2535_diamond", "compound_unitroller"],
        "blocks": blocks,
        "builtins": builtins,
    });

    let mut json_str = serde_json::to_string_pretty(&schema)
        .map_err(|e| format!("failed encoding hcl.schema.json: {e}"))?;
    json_str.push('\n');
    files.insert(
        String::from("docs/public/schemas/hcl.schema.json"),
        json_str,
    );
    Ok(())
}

fn emit_diagnostics_json(files: &mut GeneratedFiles) -> Result<(), String> {
    let entries: Vec<Value> = DiagCode::ALL
        .iter()
        .map(|code| {
            json!({
                "code": code.as_str(),
                "severity": code.default_severity(),
                "category": code.category(),
                "summary": code.summary(),
            })
        })
        .collect();

    let doc = json!({
        "schema_version": SCHEMA_VERSION,
        "count": entries.len(),
        "diagnostics": entries,
    });
    let mut json_str = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("failed encoding diagnostics.json: {e}"))?;
    json_str.push('\n');
    files.insert(
        String::from("docs/public/schemas/diagnostics.json"),
        json_str,
    );
    Ok(())
}

fn emit_hcl_blocks_mdx(files: &mut GeneratedFiles) {
    let mut out = String::with_capacity(8192);
    out.push_str(
        "---\n\
         title: HCL Blocks & Attributes Reference\n\
         description: Exhaustive compiler-enforced block kinds, action verbs, and attribute allowlists generated from hpm-hcl.\n\
         ---\n\n\
         import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # HCL Blocks & Attributes Reference\n\n\
         > Generated directly from `hpm_hcl::BLOCK_SCHEMAS`. Any unrecognized attribute inside a block fails compilation with `E1002`.\n\n\
         - **Machine-readable schema:** <StaticAssetLink path=\"/schemas/hcl.schema.json\">`/schemas/hcl.schema.json`</StaticAssetLink>\n\
         - **Compiler bounds:** `MAX_TEMPLATE_DEPTH = 16`, `MAX_EXPANDED_NODES = 65_536`, `MAX_COMPREHENSION_ITEMS = 4_096`\n\n",
    );

    for (heading, cat) in [
        ("Top-Level Blocks", "top_level"),
        ("Nested Configuration Blocks", "nested"),
        ("Action Verbs (9)", "action"),
    ] {
        let _ = writeln!(out, "## {heading}\n");
        out.push_str("| Block | Allowed Attributes | Summary |\n| :--- | :--- | :--- |\n");
        for spec in BLOCK_SCHEMAS.iter().filter(|s| s.category == cat) {
            let attrs = if spec.allowed_attrs.is_empty() {
                String::from("*(dynamic bindings)*")
            } else {
                spec.allowed_attrs
                    .iter()
                    .map(|a| format!("`{a}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | {} |",
                spec.kind,
                attrs,
                mdx_escape_cell(spec.summary)
            );
        }
        out.push('\n');
    }

    files.insert(String::from("docs/pages/reference/hcl/index.mdx"), out);
}

fn emit_hcl_builtins_mdx(files: &mut GeneratedFiles) {
    let mut out = String::with_capacity(6144);
    let _ = writeln!(
        out,
        "---\n\
         title: Stage-0 Builtins Reference ({count})\n\
         description: All {count} pure compile-time checked integer & economic-unit builtins exported by hpm-hcl.\n\
         ---\n\n\
         # Stage-0 Builtins Reference ({count})\n\n\
         > Generated directly from `hpm_hcl::BUILTIN_SPECS`. Every builtin is pure Stage-0 (`Const`), zero-float, and backed by `hpm-kernel` checked arithmetic.\n\n\
         | Builtin | Signature | Return Type | Summary |\n\
         | :--- | :--- | :--- | :--- |",
        count = BUILTIN_SPECS.len()
    );

    for spec in BUILTIN_SPECS {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | {} |",
            spec.name,
            mdx_escape_cell(spec.signature),
            mdx_escape_cell(spec.return_type),
            mdx_escape_cell(spec.summary),
        );
    }

    files.insert(String::from("docs/pages/reference/hcl/builtins.mdx"), out);
}

fn emit_hcl_diagnostics_mdx(files: &mut GeneratedFiles) {
    let mut grouped: BTreeMap<&'static str, Vec<DiagCode>> = BTreeMap::new();
    for &code in DiagCode::ALL {
        grouped.entry(code.category()).or_default().push(code);
    }

    let mut out = String::with_capacity(8192);
    let _ = writeln!(
        out,
        "---\n\
         title: Diagnostic Codes Reference ({count})\n\
         description: Complete registry of all {count} stable hpm diagnostic codes (E0xxx–E8xxx, W2xxx, W3xxx).\n\
         ---\n\n\
         import {{ StaticAssetLink }} from '../../../../src/components/RustdocLink'\n\n\
         # Diagnostic Codes Reference ({count})\n\n\
         > Generated directly from `hpm_domain::DiagCode::ALL`. Machine-readable mirror: <StaticAssetLink path=\"/schemas/diagnostics.json\">`/schemas/diagnostics.json`</StaticAssetLink>.\n",
        count = DiagCode::ALL.len()
    );

    let ordered_categories = [
        "Parse & Lex",
        "Schema",
        "Resolution & Templates",
        "Types, ABI & Contracts",
        "Stage, Availability & Effects",
        "Risk Mandate & Policy",
        "Offchain Runtime & Routing",
        "Simulation & Fork Proofs",
        "I/O, CLI & Execution",
    ];

    for cat in ordered_categories {
        if let Some(codes) = grouped.get(cat) {
            let _ = writeln!(out, "\n## {cat}\n");
            out.push_str("| Code | Default Severity | Summary |\n| :--- | :--- | :--- |\n");
            for &code in codes {
                let sev = match code.default_severity() {
                    hpm_domain::Severity::Error => "error",
                    hpm_domain::Severity::Warning => "warning",
                    hpm_domain::Severity::Note => "note",
                };
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | {} |",
                    code.as_str(),
                    sev,
                    mdx_escape_cell(code.summary())
                );
            }
        }
    }

    files.insert(
        String::from("docs/pages/reference/hcl/diagnostics.mdx"),
        out,
    );
}

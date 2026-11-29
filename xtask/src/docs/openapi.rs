//! Emits canonical `/data/openapi.json` (byte-equal to `fixtures/ui/openapi.json`) and
//! cycle-bounded `apps/docs/openapi/openapi.vocs.json` for Vocs native `OpenAPI` rendering.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde_json::{Map, Value, json};

use super::GeneratedFiles;

pub(super) fn generate(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    let fixture_path = workspace_root
        .join("fixtures")
        .join("ui")
        .join("openapi.json");
    let canonical_raw = fs::read_to_string(&fixture_path)
        .map_err(|e| format!("failed reading {}: {e}", fixture_path.display()))?;

    // 1. Byte-identical canonical OpenAPI 3.1.0 for clients & agents.
    files.insert(
        String::from("docs/public/data/openapi.json"),
        canonical_raw.clone(),
    );

    // 2. Cycle-bounded OpenAPI spec for Vocs (`@scalar/openapi-parser` creates JS object cycles
    //    on self-referential `$ref` like `PositionNodeDto.properties.children`, crashing
    //    `JSON.stringify` during production `vocs build`).
    let mut parsed: Value = serde_json::from_str(&canonical_raw)
        .map_err(|e| format!("failed parsing {}: {e}", fixture_path.display()))?;

    break_schema_cycles(&mut parsed);
    clean_vocs_operation_summaries(&mut parsed);

    let mut vocs_json = serde_json::to_string_pretty(&parsed)
        .map_err(|e| format!("failed encoding openapi.vocs.json: {e}"))?;
    vocs_json.push('\n');
    files.insert(String::from("openapi/openapi.vocs.json"), vocs_json);

    Ok(())
}

/// Shortens verbose utoipa summaries (normalizing newlines, stripping trailing `(METHOD /...)`
/// parentheticals, backticks, and rustdoc intra-doc brackets) for crisp sidebar labels in Vocs's
/// `OpenAPI` nav without altering `/data/openapi.json`.
fn clean_vocs_operation_summaries(doc: &mut Value) {
    let Some(paths) = doc.get_mut("paths").and_then(Value::as_object_mut) else {
        return;
    };
    for path_item in paths.values_mut() {
        let Some(ops) = path_item.as_object_mut() else {
            continue;
        };
        for op in ops.values_mut() {
            let Some(summary_val) = op.get_mut("summary") else {
                continue;
            };
            let Some(raw) = summary_val.as_str() else {
                continue;
            };
            let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            let before_paren = normalized
                .split(" (`")
                .next()
                .unwrap_or(&normalized)
                .split(" (")
                .next()
                .unwrap_or(&normalized);
            let stripped = strip_rustdoc_brackets(&before_paren.replace('`', ""));
            let clean = stripped.trim().trim_end_matches('.');
            *summary_val = Value::String(clean.to_owned());
        }
    }
}

/// Replaces rustdoc intra-doc links like `[hpm_bridge::CrossChainSagaStore]` with `CrossChainSagaStore`.
fn strip_rustdoc_brackets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('[') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open.saturating_add(1)..];
        if let Some(close) = after_open.find(']') {
            let inner = &after_open[..close];
            let short = inner.rsplit("::").next().unwrap_or(inner);
            out.push_str(short);
            rest = &after_open[close.saturating_add(1)..];
        } else {
            out.push('[');
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

fn break_schema_cycles(doc: &mut Value) {
    let Some(schemas_val) = doc
        .pointer_mut("/components/schemas")
        .and_then(Value::as_object_mut)
    else {
        return;
    };

    // Snapshot schema map for read-only cycle traversal, then rewrite cyclic back-edges.
    let snapshot: Map<String, Value> = schemas_val.clone();
    let schema_names: Vec<String> = snapshot.keys().cloned().collect();

    for root_name in schema_names {
        let mut stack = BTreeSet::new();
        stack.insert(root_name.clone());
        if let Some(root_schema) = schemas_val.get_mut(&root_name) {
            rewrite_cyclic_refs(root_schema, &snapshot, &mut stack);
        }
    }
}

fn rewrite_cyclic_refs(
    node: &mut Value,
    all_schemas: &Map<String, Value>,
    ancestors: &mut BTreeSet<String>,
) {
    match node {
        Value::Object(map) => {
            if let Some(ref_str) = map.get("$ref").and_then(Value::as_str)
                && let Some(target_name) = ref_str.strip_prefix("#/components/schemas/")
            {
                if ancestors.contains(target_name) {
                    let replacement = json!({
                        "type": "object",
                        "description": format!(
                            "Recursive `{target_name}` layer (cycle-bounded for static docs rendering; see canonical `/data/openapi.json` for unbounded OpenAPI 3.1 schema)."
                        )
                    });
                    *node = replacement;
                    return;
                }
                if let Some(target_schema) = all_schemas.get(target_name) {
                    ancestors.insert(target_name.to_owned());
                    let mut clone_probe = target_schema.clone();
                    rewrite_cyclic_refs(&mut clone_probe, all_schemas, ancestors);
                    ancestors.remove(target_name);
                }
                return;
            }

            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(child) = map.get_mut(&key) {
                    rewrite_cyclic_refs(child, all_schemas, ancestors);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_cyclic_refs(item, all_schemas, ancestors);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

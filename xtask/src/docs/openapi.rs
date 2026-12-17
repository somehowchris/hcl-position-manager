//! Emits canonical `/data/openapi.json` (byte-equal to `fixtures/ui/openapi.json`),
//! cycle-bounded `apps/docs/openapi/openapi.vocs.json` for Vocs native `OpenAPI` rendering, and
//! the `docs/pages/api/` override pages that turn off Ask AI on every `OpenAPI` route.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde_json::{Map, Value, json};

use super::{GeneratedFiles, SearchIndexing, insert_unique, mdx_escape_cell, page_frontmatter};

/// Vocs' `OpenAPI` method order (`internal/openapi/parser.ts` `methods`).
const VOCS_METHODS: [&str; 8] = [
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];
/// Tag extensions that change a Vocs group's route, name or kind.
const ROUTE_TAG_EXTENSIONS: [&str; 3] = ["x-traitTag", "x-displayName", "x-pagePath"];
/// Directory of the override pages, relative to `apps/docs/`.
pub(super) const OVERRIDE_DIR: &str = "docs/pages/api";

pub(super) fn generate(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    let fixture_path = workspace_root
        .join("fixtures")
        .join("ui")
        .join("openapi.json");
    let canonical_raw = fs::read_to_string(&fixture_path)
        .map_err(|e| format!("failed reading {}: {e}", fixture_path.display()))?;

    // 1. Byte-identical canonical OpenAPI 3.1.0 for clients & agents.
    insert_unique(
        files,
        String::from("docs/public/data/openapi.json"),
        canonical_raw.clone(),
    )?;

    // 2. Cycle-bounded OpenAPI spec for Vocs (`@scalar/openapi-parser` creates JS object cycles
    //    on self-referential `$ref` like `PositionNodeDto.properties.children`, crashing
    //    `JSON.stringify` during production `vocs build`).
    let mut parsed: Value = serde_json::from_str(&canonical_raw)
        .map_err(|e| format!("failed parsing {}: {e}", fixture_path.display()))?;

    pin_playground_server(&mut parsed)?;
    break_schema_cycles(&mut parsed);
    clean_vocs_operation_summaries(&mut parsed);
    clean_vocs_operation_descriptions(&mut parsed);
    emit_override_pages(&parsed, files)?;

    let mut vocs_json = serde_json::to_string_pretty(&parsed)
        .map_err(|e| format!("failed encoding openapi.vocs.json: {e}"))?;
    vocs_json.push('\n');
    insert_unique(files, String::from("openapi/openapi.vocs.json"), vocs_json)?;

    Ok(())
}

/// Keep Vocs samples on loopback even if the live client is re-enabled. Path and
/// operation servers take precedence over the document server in `OpenAPI`.
fn pin_playground_server(spec: &mut Value) -> Result<(), String> {
    let paths = spec
        .get_mut("paths")
        .and_then(Value::as_object_mut)
        .ok_or("missing OpenAPI paths")?;
    for (path, item) in paths {
        if !path.starts_with('/') || path.starts_with("//") || path.contains('\\') {
            return Err(format!("invalid local API path {path}"));
        }
        let item = item.as_object_mut().ok_or("invalid OpenAPI path item")?;
        item.remove("servers");
        for method in VOCS_METHODS {
            if let Some(operation) = item.get_mut(method).and_then(Value::as_object_mut) {
                operation.remove("servers");
            }
        }
    }
    spec["servers"] = json!([{ "url": "http://127.0.0.1:8080" }]);
    Ok(())
}

/// One `OpenAPI` group as Vocs 2.14.1 builds it: the operations sharing a first tag.
#[derive(Debug)]
struct ApiGroup<'a> {
    name: &'a str,
    description: Option<&'a str>,
}

/// A group while operations are still being assigned to it.
struct GroupDraft<'a> {
    group: ApiGroup<'a>,
    operations: usize,
}

/// Override pages exist only to carry `showAskAi: false` (Vocs reads `OpenAPI` page frontmatter
/// only from a page at the exact route). They render the group header with Vocs'
/// `# title [subtitle]` syntax, the index re-adds `<OpenApi.Endpoints />`, and
/// `searchPriority: 0` keeps them out of search.
///
/// Vocs assigns the group fragment to the intro wrapper. The heading's API label gives it a
/// distinct slug while keeping that group fragment stable.
fn emit_override_pages(spec: &Value, files: &mut GeneratedFiles) -> Result<(), String> {
    let title = info_text(spec, "title")?;
    let description = info_text(spec, "description")?;

    let mut index = page_frontmatter(frontmatter_scalar(title)?, None, SearchIndexing::Unindexed);
    let _ = write!(
        index,
        "import {{ OpenApi }} from 'vocs'\n\n# {} [{}]\n\n<OpenApi.Endpoints />\n",
        subheading(title)?,
        subheading(description)?
    );
    insert_unique(files, format!("{OVERRIDE_DIR}/index.mdx"), index)?;

    for group in api_groups(spec)? {
        let page_title = format!("{} · {title}", group.name);
        let mut page = page_frontmatter(
            frontmatter_scalar(&page_title)?,
            None,
            SearchIndexing::Unindexed,
        );
        let _ = write!(page, "# {} API", group.name);
        if let Some(text) = group.description {
            let _ = write!(page, " [{}]", subheading(text)?);
        }
        page.push('\n');
        insert_unique(files, format!("{OVERRIDE_DIR}/{}.mdx", group.name), page)?;
    }
    Ok(())
}

/// Strips JS/TS `// ...` and `/* ... */` comments outside quoted strings/template literals.
pub(super) fn strip_ts_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(ch) = chars.next() {
        if let Some(open) = quote {
            out.push(ch);
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if ch == open {
                quote = None;
            }
            continue;
        }
        if matches!(ch, '"' | '\'' | '`') {
            quote = Some(ch);
            out.push(ch);
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'/') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if next == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            let _ = chars.next();
            out.push(' ');
            while let Some(next) = chars.next() {
                if next == '*' && chars.peek() == Some(&'/') {
                    let _ = chars.next();
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// What [`api_groups`] assumes about the `openapi` entry of `vocs.config.ts`: exactly one spec,
/// mounted at `/api` (where the override pages live), without an `exclude` filter. Vocs drops the
/// excluded operations before it builds its groups, so an override page could lose its group and
/// mount as a guide page.
pub(super) fn vocs_config_violations(vocs_config: &str) -> Vec<String> {
    let stripped = strip_ts_comments(vocs_config);
    let vocs_config = stripped.as_str();
    let Some(entries) = vocs_config.match_indices("openapi").find_map(|(idx, _)| {
        let after = vocs_config.get(idx.saturating_add("openapi".len())..)?;
        let list = after
            .trim_start()
            .strip_prefix(':')?
            .trim_start()
            .strip_prefix('[')?;
        let mut depth = 0_usize;
        for (at, ch) in list.char_indices() {
            match ch {
                '[' | '{' | '(' => depth = depth.saturating_add(1),
                ']' if depth == 0 => return list.get(..at),
                ']' | '}' | ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        None
    }) else {
        return vec![String::from(
            "no `openapi: [...]` entry, but the OpenAPI override pages under docs/pages/api assume one",
        )];
    };
    let mut violations = Vec::new();
    if entries.matches("spec:").count() != 1 {
        violations.push(String::from(
            "the `openapi` entry must mount exactly one spec; `api_groups` derives the override pages for one",
        ));
    }
    if !(entries.contains("path: '/api'") || entries.contains("path: \"/api\"")) {
        violations.push(String::from(
            "the `openapi` entry must mount at `path: '/api'`, where the override pages live (docs/pages/api)",
        ));
    }
    let has_exclude = entries.match_indices("exclude").any(|(idx, _)| {
        let before = entries.get(..idx).and_then(|text| text.chars().next_back());
        let after = entries
            .get(idx.saturating_add("exclude".len())..)
            .and_then(|text| text.chars().next());
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    if has_exclude {
        violations.push(String::from(
            "the `openapi` entry sets `exclude`, which drops operations before Vocs builds its groups, so an override page could lose its group; extend `api_groups` first",
        ));
    }
    violations
}

/// The required string `info.{field}` of the spec.
fn info_text<'a>(spec: &'a Value, field: &str) -> Result<&'a str, String> {
    spec.get("info")
        .and_then(|info| info.get(field))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("openapi.json: `info.{field}` must be a string"))
}

/// The `OpenAPI` groups Vocs 2.14.1 mounts: declared tags first, in order, then undeclared first
/// tags; each operation joins the group of its first tag (or `default`), and groups without
/// operations are dropped. Vocs walks `paths` in document order, but `serde_json` (built without
/// `preserve_order`) yields them sorted by key here. That changes only the order of undeclared
/// groups and of error reports, never the output: pages are keyed by group name, and every id
/// collision fails closed in any order. Fails closed on everything that would give a group a
/// different route or id than its name.
fn api_groups(spec: &Value) -> Result<Vec<ApiGroup<'_>>, String> {
    if spec.get("webhooks").is_some() {
        return Err(String::from(
            "openapi.json: top-level `webhooks` add Vocs groups this derivation does not model; extend `api_groups`",
        ));
    }
    let mut drafts = declared_groups(spec)?;
    let operation_ids = assign_operations(spec, &mut drafts)?;
    drafts.retain(|draft| draft.operations > 0);
    let groups: Vec<ApiGroup<'_>> = drafts.into_iter().map(|draft| draft.group).collect();
    check_vocs_ids(&groups, &operation_ids)?;
    Ok(groups)
}

/// Groups seeded from the document-level `tags`, in order. A tag without a name is skipped.
fn declared_groups(spec: &Value) -> Result<Vec<GroupDraft<'_>>, String> {
    let mut drafts: Vec<GroupDraft<'_>> = Vec::new();
    let tags = spec
        .get("tags")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for tag in tags {
        let Some(name) = tag
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        if let Some(extension) = ROUTE_TAG_EXTENSIONS
            .iter()
            .find(|ext| tag.get(**ext).is_some())
        {
            return Err(format!(
                "openapi.json: tag `{name}` sets `{extension}`, which changes its Vocs route; extend `api_groups`"
            ));
        }
        if drafts.iter().all(|draft| draft.group.name != name) {
            drafts.push(GroupDraft {
                group: ApiGroup {
                    name,
                    description: tag
                        .get("description")
                        .and_then(Value::as_str)
                        .filter(|d| !d.trim().is_empty()),
                },
                operations: 0,
            });
        }
    }
    Ok(drafts)
}

/// Assigns every operation to the group of its first tag and returns the operation ids, with
/// `paths` in key order (see [`api_groups`]).
fn assign_operations<'a>(
    spec: &'a Value,
    drafts: &mut Vec<GroupDraft<'a>>,
) -> Result<Vec<&'a str>, String> {
    let mut operation_ids = Vec::new();
    let Some(paths) = spec.get("paths").and_then(Value::as_object) else {
        return Ok(operation_ids);
    };
    for (pathname, item) in paths {
        if item.get("$ref").is_some() {
            return Err(format!(
                "openapi.json: path `{pathname}` is a `$ref` path item, which Vocs dereferences before grouping and this derivation does not; extend `api_groups`"
            ));
        }
        for method in VOCS_METHODS {
            let Some(operation) = item.get(method).filter(|op| !op.is_null()) else {
                continue;
            };
            let label = format!("{} {pathname}", method.to_ascii_uppercase());
            if operation.get("x-openrpc").is_some() {
                return Err(format!(
                    "openapi.json: {label} sets `x-openrpc`, which expands into Vocs operations this derivation does not model; extend `api_groups`"
                ));
            }
            let id = operation
                .get("operationId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!("openapi.json: {label} has no `operationId`, so its Vocs id is derived from the path; extend `api_groups`")
                })?;
            operation_ids.push(id);
            let group = match operation
                .get("tags")
                .and_then(Value::as_array)
                .and_then(|tags| tags.first())
            {
                None => "default",
                Some(first) => first.as_str().ok_or_else(|| {
                    format!("openapi.json: {label} has a first tag that is not a string")
                })?,
            };
            if let Some(draft) = drafts.iter_mut().find(|draft| draft.group.name == group) {
                draft.operations = draft.operations.saturating_add(1);
            } else {
                drafts.push(GroupDraft {
                    group: ApiGroup {
                        name: group,
                        description: None,
                    },
                    operations: 1,
                });
            }
        }
    }
    Ok(operation_ids)
}

/// Vocs slugs every operation id, then every group name, with one shared github-slugger. Its
/// group id (and so the route `/api/{name}`) equals the name only when every operation id matches
/// `[a-z0-9_-]+`, every group name matches `[a-z0-9-]+`, and all of them are distinct.
fn check_vocs_ids(groups: &[ApiGroup<'_>], operation_ids: &[&str]) -> Result<(), String> {
    let is_slug = |text: &str, underscore: bool| {
        !text.is_empty()
            && text.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || (underscore && c == '_')
            })
    };
    if let Some(id) = operation_ids.iter().find(|id| !is_slug(id, true)) {
        return Err(format!(
            "openapi.json: operationId `{id}` is not a github-slugger fixed point ([a-z0-9_-]+); extend `api_groups`"
        ));
    }
    if let Some(group) = groups.iter().find(|group| !is_slug(group.name, false)) {
        return Err(format!(
            "openapi.json: tag `{}` is not a github-slugger fixed point ([a-z0-9-]+), so its Vocs route differs from its name; extend `api_groups`",
            group.name
        ));
    }
    let mut seen = BTreeSet::new();
    for name in operation_ids
        .iter()
        .copied()
        .chain(groups.iter().map(|group| group.name))
    {
        if !seen.insert(name) {
            return Err(format!(
                "openapi.json: `{name}` is used twice among operation ids and tags, so Vocs suffixes its slug; extend `api_groups`"
            ));
        }
    }
    Ok(())
}

/// Spec text for a Vocs `# title [subtitle]` heading, MDX-escaped. Brackets and line breaks would
/// end the subtitle early, so they are rejected.
fn subheading(text: &str) -> Result<String, String> {
    if text.contains(['[', ']', '\n', '\r']) {
        return Err(format!(
            "openapi.json: `{text}` cannot be a Vocs subtitle (brackets or line breaks)"
        ));
    }
    Ok(mdx_escape_cell(text))
}

/// `text` when it is safe as an unquoted YAML scalar on a `title:` line.
fn frontmatter_scalar(text: &str) -> Result<&str, String> {
    const YAML_INDICATORS: &[char] = &[
        '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@',
        '`',
    ];
    let unsafe_scalar = text.trim().is_empty()
        || text.trim() != text
        || text.starts_with(YAML_INDICATORS)
        || text.ends_with(':')
        || text.contains(": ")
        || text.contains(" #")
        || text.contains(['\'', '"', '\n', '\r']);
    if unsafe_scalar {
        return Err(format!(
            "openapi.json: `{text}` is not a plain YAML scalar for a page title"
        ));
    }
    Ok(text)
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

/// Sanitizes Rustdoc-derived operation descriptions for public Vocs rendering (`#580 §4`):
/// - Converts Rustdoc intra-doc brackets `[`Type`]` / `[hpm_api::Type]` -> `` `Type` `` (preserving
///   genuine Markdown links `[label](url)`).
/// - Demotes H1 headings (`# Errors`, `# Panics`, etc.) -> `#### Errors` so they never render
///   larger than endpoint titles.
/// - Strips internal audit/spec parenthetical tags like `(SPEC-09)`, `(Minor 2)`, `(Major 1)`.
/// - Normalizes stale `REVM 42` references to `REVM 43`.
fn clean_vocs_operation_descriptions(doc: &mut Value) {
    let Some(paths) = doc.get_mut("paths").and_then(Value::as_object_mut) else {
        return;
    };
    for path_item in paths.values_mut() {
        let Some(ops) = path_item.as_object_mut() else {
            continue;
        };
        for op in ops.values_mut() {
            if let Some(desc_val) = op.get_mut("description")
                && let Some(raw) = desc_val.as_str()
            {
                *desc_val = Value::String(sanitize_vocs_description(raw));
            }
        }
    }
}

fn sanitize_vocs_description(raw: &str) -> String {
    let mut lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_start();
        let demoted = trimmed
            .strip_prefix("# ")
            .or_else(|| trimmed.strip_prefix("## "))
            .map_or_else(|| String::from(line), |heading| format!("#### {heading}"));
        let no_brackets = sanitize_rustdoc_links_to_code(&demoted);
        let no_tags = strip_internal_audit_tags(&no_brackets).replace("REVM 42", "REVM 43");
        lines.push(no_tags);
    }
    lines.join("\n").trim().to_owned()
}

/// Converts Rustdoc intra-doc links ``[`Foo::Bar`]`` or `[Foo::Bar]` into `` `Bar` `` while leaving
/// real Markdown links `[text](https://...)` untouched.
fn sanitize_rustdoc_links_to_code(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('[') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open.saturating_add(1)..];
        if let Some(close) = after_open.find(']') {
            let inner = &after_open[..close];
            let after_close = &after_open[close.saturating_add(1)..];
            let is_md_link = after_close.starts_with('(');
            if is_md_link || inner.is_empty() {
                out.push('[');
                out.push_str(inner);
                out.push(']');
            } else {
                let unquoted = inner.trim().trim_matches('`');
                let looks_like_ident = unquoted
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-' | '.'));
                if looks_like_ident {
                    let short = unquoted.rsplit("::").next().unwrap_or(unquoted);
                    out.push('`');
                    out.push_str(short);
                    out.push('`');
                } else {
                    out.push('[');
                    out.push_str(inner);
                    out.push(']');
                }
            }
            rest = after_close;
        } else {
            out.push('[');
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

/// Strips internal specification/review tags such as `(SPEC-09)`, `(SPEC-09 §4.1)`, `(Minor 2)`,
/// `(New Major 1)`, `(Blocker 1)` from public `OpenAPI` descriptions.
fn strip_internal_audit_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open.saturating_add(1)..];
        if let Some(close) = after_open.find(')') {
            let inner = after_open[..close].trim();
            let unquoted = inner.trim_matches('`');
            let is_internal = unquoted.starts_with("SPEC-")
                || unquoted.starts_with("Minor ")
                || unquoted.starts_with("Major ")
                || unquoted.starts_with("New Major ")
                || unquoted.starts_with("Blocker ")
                || unquoted.starts_with("R2-")
                || unquoted.starts_with("R3-")
                || unquoted.starts_with("R4-")
                || unquoted.starts_with("R5-");
            if is_internal {
                let before = &rest[..open];
                let after = &after_open[close.saturating_add(1)..];
                if before.ends_with(' ')
                    && (after.is_empty() || after.starts_with([' ', '.', ',', ';', ':']))
                {
                    out.push_str(before.trim_end_matches(' '));
                } else {
                    out.push_str(before);
                }
                rest = after;
                continue;
            }
        }
        out.push_str(&rest[..open.saturating_add(1)]);
        rest = after_open;
    }
    out.push_str(rest);
    out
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

/// Breaks both direct (`A -> A`) and indirect mutual (`A -> B -> A`) `$ref` cycles in
/// `/components/schemas` via a single in-place DFS (`visiting` + `visited`), mutating the live
/// schema map rather than a discarded clone (`#582` #12).
fn break_schema_cycles(doc: &mut Value) {
    let Some(schemas_val) = doc
        .pointer_mut("/components/schemas")
        .and_then(Value::as_object_mut)
    else {
        return;
    };

    let schema_names: Vec<String> = schemas_val.keys().cloned().collect();
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();

    for name in schema_names {
        if !visited.contains(&name) {
            dfs_break_schema_cycles(&name, schemas_val, &mut visiting, &mut visited);
        }
    }
}

fn dfs_break_schema_cycles(
    schema_name: &str,
    schemas: &mut Map<String, Value>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) {
    let Some(mut schema) = schemas.remove(schema_name) else {
        return;
    };
    visiting.insert(schema_name.to_owned());
    rewrite_cyclic_refs_in_place(&mut schema, schemas, visiting, visited);
    visiting.remove(schema_name);
    visited.insert(schema_name.to_owned());
    schemas.insert(schema_name.to_owned(), schema);
}

fn rewrite_cyclic_refs_in_place(
    node: &mut Value,
    schemas: &mut Map<String, Value>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) {
    match node {
        Value::Object(map) => {
            if let Some(target_name) = map
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("#/components/schemas/"))
                .map(ToOwned::to_owned)
            {
                if visiting.contains(&target_name) {
                    *node = json!({
                        "type": "object",
                        "description": format!(
                            "Recursive `{target_name}` layer (cycle-bounded for static docs rendering; see canonical `/data/openapi.json` for unbounded OpenAPI 3.1 schema)."
                        )
                    });
                    return;
                }
                if !visited.contains(&target_name) && schemas.contains_key(&target_name) {
                    dfs_break_schema_cycles(&target_name, schemas, visiting, visited);
                }
                return;
            }

            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(child) = map.get_mut(&key) {
                    rewrite_cyclic_refs_in_place(child, schemas, visiting, visited);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_cyclic_refs_in_place(item, schemas, visiting, visited);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        GeneratedFiles, api_groups, emit_override_pages, frontmatter_scalar, mdx_escape_cell,
        subheading, vocs_config_violations,
    };

    fn spec(tags: &Value, paths: &Value) -> Value {
        json!({
            "openapi": "3.1.0",
            "info": { "title": "Demo API (demo)", "description": "Demo service, see ADR-025." },
            "tags": tags,
            "paths": paths,
        })
    }

    #[test]
    fn playground_uses_only_loopback_even_with_operation_overrides() {
        let mut doc = json!({
            "servers": [{"url": "/"}],
            "paths": {"/v1/compile": {
                "servers": [{"url": "/api"}],
                "post": {"servers": [{"url": "https://example.org"}], "security": [{"session": []}]}
            }}
        });
        let res = super::pin_playground_server(&mut doc);
        assert!(res.is_ok(), "pin_playground_server failed: {res:?}");
        assert_eq!(
            doc.get("servers"),
            Some(&json!([{"url": "http://127.0.0.1:8080"}]))
        );
        assert_eq!(
            doc.get("paths").and_then(|p| p.get("/v1/compile")),
            Some(&json!({"post": {"security": [{"session": []}]}}))
        );
        assert!(
            super::pin_playground_server(&mut json!({"paths": {"//example.org": {}}})).is_err()
        );
    }

    fn sample() -> Value {
        spec(
            &json!([
                { "name": "alpha", "description": "Alpha routes (FC-07)" },
                { "name": "beta", "description": "Beta <routes> {x}" },
                { "name": "empty", "description": "No operations" }
            ]),
            &json!({
                "/a": { "get": { "operationId": "get_a", "tags": ["alpha"] } },
                "/b": { "post": { "operationId": "post_b", "tags": ["beta", "extra"] } },
                "/c": { "get": { "operationId": "get_c", "tags": ["gamma"] } }
            }),
        )
    }

    fn pages(spec: &Value) -> GeneratedFiles {
        let mut files = GeneratedFiles::new();
        emit_override_pages(spec, &mut files).expect("override pages render");
        files
    }

    #[test]
    fn override_pages_follow_vocs_groups() {
        let files = pages(&sample());
        let keys: Vec<&str> = files.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "docs/pages/api/alpha.mdx",
                "docs/pages/api/beta.mdx",
                "docs/pages/api/gamma.mdx",
                "docs/pages/api/index.mdx"
            ],
            "the index plus one page per group with operations; none for an empty tag or a second tag"
        );
        for (path, page) in &files {
            assert!(
                page.contains("\nshowAskAi: false\nsearchPriority: 0\n---\n"),
                "{path}: Ask AI off and kept out of search"
            );
        }
        assert_eq!(
            files.get("docs/pages/api/gamma.mdx").map(String::as_str),
            Some(
                "---\ntitle: gamma · Demo API (demo)\nshowAskAi: false\nsearchPriority: 0\n---\n\n# gamma API\n"
            ),
            "an undeclared tag has no subtitle"
        );
        assert_eq!(
            files.get("docs/pages/api/index.mdx").map(String::as_str),
            Some(
                "---\ntitle: Demo API (demo)\nshowAskAi: false\nsearchPriority: 0\n---\n\nimport { OpenApi } from 'vocs'\n\n# Demo API (demo) [Demo service, see ADR-025.]\n\n<OpenApi.Endpoints />\n"
            ),
            "the index re-adds the endpoint list"
        );
    }

    #[test]
    fn override_pages_keep_tag_descriptions_verbatim() {
        let files = pages(&sample());
        for (name, description) in [
            ("alpha", "Alpha routes (FC-07)"),
            ("beta", "Beta <routes> {x}"),
        ] {
            let page = files
                .get(&format!("docs/pages/api/{name}.mdx"))
                .expect("group page");
            assert!(
                page.ends_with(&format!(
                    "\n# {name} API [{}]\n",
                    mdx_escape_cell(description)
                )),
                "{name}: subtitle is the escaped tag description, ids included: {page}"
            );
        }
        assert!(
            files
                .get("docs/pages/api/alpha.mdx")
                .is_some_and(|p| p.starts_with("---\ntitle: alpha · Demo API (demo)\n")),
            "the title equals Vocs' default group title"
        );
    }

    #[test]
    fn api_groups_fail_closed() {
        let op = |id: &str, tag: &str| json!({ "operationId": id, "tags": [tag] });
        let cases = [
            (
                "used twice",
                spec(
                    &json!([{ "name": "alpha" }]),
                    &json!({ "/a": { "get": op("alpha", "alpha") } }),
                ),
            ),
            (
                "is not a github-slugger fixed point",
                spec(
                    &json!([{ "name": "Foo Bar" }]),
                    &json!({ "/a": { "get": op("get_a", "Foo Bar") } }),
                ),
            ),
            (
                "x-pagePath",
                spec(
                    &json!([{ "name": "alpha", "x-pagePath": "a" }]),
                    &json!({ "/a": { "get": op("get_a", "alpha") } }),
                ),
            ),
            (
                "x-displayName",
                spec(
                    &json!([{ "name": "alpha", "x-displayName": "Alpha" }]),
                    &json!({ "/a": { "get": op("get_a", "alpha") } }),
                ),
            ),
            (
                "x-traitTag",
                spec(
                    &json!([{ "name": "alpha", "x-traitTag": true }]),
                    &json!({ "/a": { "get": op("get_a", "alpha") } }),
                ),
            ),
            (
                "x-openrpc",
                spec(
                    &json!([]),
                    &json!({ "/a": { "post": { "operationId": "rpc", "tags": ["alpha"], "x-openrpc": {} } } }),
                ),
            ),
            (
                "has no `operationId`",
                spec(
                    &json!([]),
                    &json!({ "/a": { "get": { "tags": ["alpha"] } } }),
                ),
            ),
            (
                "is a `$ref` path item",
                spec(
                    &json!([{ "name": "alpha" }]),
                    &json!({ "/a": { "$ref": "#/components/pathItems/A" } }),
                ),
            ),
        ];
        for (reason, case) in cases {
            let err = api_groups(&case).expect_err("the case fails closed");
            assert!(err.contains(reason), "expected `{reason}`: {err}");
        }
        let mut webhooks = sample();
        if let Some(obj) = webhooks.as_object_mut() {
            obj.insert(String::from("webhooks"), json!({}));
        }
        let err = api_groups(&webhooks).expect_err("webhooks fail closed");
        assert!(err.contains("`webhooks`"), "{err}");
        assert!(api_groups(&sample()).is_ok(), "the sample itself passes");
    }

    #[test]
    fn frontmatter_scalar_and_subheading_fail_closed() {
        assert_eq!(
            frontmatter_scalar("alpha · Demo API (demo)").ok(),
            Some("alpha · Demo API (demo)"),
            "a plain title passes"
        );
        for bad in ["a: b", "a #b", "'a'", "-a", "[a]", "a:", " a", ""] {
            assert!(frontmatter_scalar(bad).is_err(), "`{bad}` rejected");
        }
        assert_eq!(
            subheading("a <b> {c}").ok().as_deref(),
            Some("a &lt;b&gt; \\{c\\}"),
            "MDX-escaped"
        );
        assert!(subheading("a [b]").is_err(), "brackets rejected");
        assert!(subheading("a\nb").is_err(), "line breaks rejected");
    }

    #[test]
    fn the_vocs_openapi_entry_must_match_the_derivation() {
        let ok = "openapi: [\n    {\n      spec: path.join(CONFIG_DIR, 'openapi/openapi.vocs.json'),\n      path: '/api',\n    },\n  ],";
        assert!(
            vocs_config_violations(ok).is_empty(),
            "one spec at /api passes"
        );
        let excluded = ok.replace(
            "path: '/api',",
            "path: '/api',\n      exclude: ['/internal'],",
        );
        let violations = vocs_config_violations(&excluded);
        assert!(
            violations.len() == 1 && violations.first().is_some_and(|v| v.contains("`exclude`")),
            "{violations:?}"
        );
        assert_eq!(
            vocs_config_violations(&ok.replace("'/api'", "'/reference/api'")).len(),
            1,
            "another mount path"
        );
        assert_eq!(
            vocs_config_violations(
                &ok.replace("},\n  ],", "},\n    { spec: 'b.json', path: '/b' },\n  ],")
            )
            .len(),
            1,
            "a second spec"
        );
        assert_eq!(
            vocs_config_violations("export default {}").len(),
            1,
            "no entry"
        );
    }

    #[test]
    fn break_schema_cycles_breaks_mutual_a_b_a_cycles_in_place() {
        let mut doc = json!({
            "components": {
                "schemas": {
                    "Alpha": {
                        "type": "object",
                        "properties": {
                            "beta": { "$ref": "#/components/schemas/Beta" }
                        }
                    },
                    "Beta": {
                        "type": "object",
                        "properties": {
                            "alpha": { "$ref": "#/components/schemas/Alpha" }
                        }
                    }
                }
            }
        });
        super::break_schema_cycles(&mut doc);
        let beta_alpha_ref = doc.pointer("/components/schemas/Beta/properties/alpha/$ref");
        assert!(
            beta_alpha_ref.is_none(),
            "mutual cycle A -> B -> A must break back-edge in place: {doc}"
        );
        let desc = doc
            .pointer("/components/schemas/Beta/properties/alpha/description")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            desc.contains("Recursive `Alpha`"),
            "broken cycle must describe Alpha: {desc}"
        );
    }

    #[test]
    fn sanitize_vocs_description_cleans_rustdoc_brackets_headings_and_internal_tags() {
        let raw = "Runs local REVM 42 simulation (SPEC-09 §4.1) and returns [`SimulateResponse`].\n\n\
                   # Errors\n\n\
                   Returns [ApiError::BadRequest] on invalid input (Minor 2). See [guide](https://example.com).";
        let clean = super::sanitize_vocs_description(raw);
        assert!(clean.contains("REVM 43"), "{clean}");
        assert!(!clean.contains("REVM 42"), "{clean}");
        assert!(!clean.contains("SPEC-09"), "{clean}");
        assert!(!clean.contains("Minor 2"), "{clean}");
        assert!(clean.contains("`SimulateResponse`"), "{clean}");
        assert!(clean.contains("`BadRequest`"), "{clean}");
        assert!(!clean.contains("[ApiError::BadRequest]"), "{clean}");
        assert!(clean.contains("#### Errors"), "{clean}");
        assert!(!clean.contains("\n# Errors"), "{clean}");
        assert!(
            clean.contains("[guide](https://example.com)"),
            "real Markdown links must stay intact: {clean}"
        );
    }
}

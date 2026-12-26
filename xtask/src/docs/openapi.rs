//! Emits canonical `/data/openapi.json` (byte-equal to `fixtures/ui/openapi.json`),
//! cycle-bounded `apps/docs/openapi/openapi.vocs.json` for Vocs native `OpenAPI` rendering, and
//! the `docs/pages/api/` override pages that turn off Ask AI on every `OpenAPI` route.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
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

    // 1. Parse canonical OpenAPI before moving `canonical_raw` directly into GeneratedFiles
    //    (avoiding a 168 KB clone), then emit cycle-bounded `openapi.vocs.json`.
    let mut parsed: Value = serde_json::from_str(&canonical_raw)
        .map_err(|e| format!("failed parsing {}: {e}", fixture_path.display()))?;

    // Byte-identical canonical OpenAPI 3.1.0 for clients & agents.
    insert_unique(
        files,
        String::from("docs/public/data/openapi.json"),
        canonical_raw,
    )?;

    // 2. Cycle-bounded OpenAPI spec for Vocs (`@scalar/openapi-parser` creates JS object cycles
    //    on self-referential `$ref` like `PositionNodeDto.properties.children`, crashing
    //    `JSON.stringify` during production `vocs build`).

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
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut copy_start = 0_usize;
    let mut i = 0_usize;

    while let Some(rest) = bytes.get(i..) {
        let Some(offset) = rest
            .iter()
            .position(|&b| matches!(b, b'"' | b'\'' | b'`' | b'/'))
        else {
            break;
        };
        i = i.saturating_add(offset);
        let Some(&b) = bytes.get(i) else {
            break;
        };
        match b {
            b'"' | b'\'' | b'`' => {
                let open = b;
                i = i.saturating_add(1);
                while let Some(qrest) = bytes.get(i..) {
                    let Some(qoff) = qrest.iter().position(|&c| c == open || c == b'\\') else {
                        i = len;
                        break;
                    };
                    i = i.saturating_add(qoff);
                    if bytes.get(i) == Some(&b'\\') {
                        i = i.saturating_add(2).min(len);
                    } else {
                        i = i.saturating_add(1);
                        break;
                    }
                }
            }
            b'/' if bytes.get(i.saturating_add(1)) == Some(&b'/') => {
                if let Some(chunk) = source.get(copy_start..i) {
                    out.push_str(chunk);
                }
                let body_start = i.saturating_add(2);
                if let Some(rel_nl) = source.get(body_start..).and_then(|s| s.find('\n')) {
                    let nl = body_start.saturating_add(rel_nl);
                    copy_start = nl;
                    i = nl.saturating_add(1);
                } else {
                    copy_start = len;
                    break;
                }
            }
            b'/' if bytes.get(i.saturating_add(1)) == Some(&b'*') => {
                if let Some(chunk) = source.get(copy_start..i) {
                    out.push_str(chunk);
                }
                out.push(' ');
                let body_start = i.saturating_add(2);
                if let Some(rel_end) = source.get(body_start..).and_then(|s| s.find("*/")) {
                    i = body_start.saturating_add(rel_end).saturating_add(2);
                    copy_start = i;
                } else {
                    copy_start = len;
                    break;
                }
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }

    if let Some(tail) = source.get(copy_start..) {
        out.push_str(tail);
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
    let (mut drafts, mut group_index) = declared_groups(spec)?;
    let operation_ids = assign_operations(spec, &mut drafts, &mut group_index)?;
    drafts.retain(|draft| draft.operations > 0);
    let groups: Vec<ApiGroup<'_>> = drafts.into_iter().map(|draft| draft.group).collect();
    check_vocs_ids(&groups, &operation_ids)?;
    Ok(groups)
}

/// Groups seeded from the document-level `tags`, in order. A tag without a name is skipped.
fn declared_groups(spec: &Value) -> Result<(Vec<GroupDraft<'_>>, HashMap<&'_ str, usize>), String> {
    let tags = spec
        .get("tags")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let mut drafts: Vec<GroupDraft<'_>> = Vec::with_capacity(tags.len());
    let mut group_index: HashMap<&'_ str, usize> = HashMap::with_capacity(tags.len());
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
        if let Entry::Vacant(entry) = group_index.entry(name) {
            entry.insert(drafts.len());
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
    Ok((drafts, group_index))
}

/// Assigns every operation to the group of its first tag and returns the operation ids, with
/// `paths` in key order (see [`api_groups`]).
fn assign_operations<'a>(
    spec: &'a Value,
    drafts: &mut Vec<GroupDraft<'a>>,
    group_index: &mut HashMap<&'a str, usize>,
) -> Result<Vec<&'a str>, String> {
    let mut operation_ids = Vec::new();
    let Some(paths) = spec.get("paths").and_then(Value::as_object) else {
        return Ok(operation_ids);
    };
    operation_ids.reserve(paths.len());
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
            let format_label = || format!("{} {pathname}", method.to_ascii_uppercase());
            if operation.get("x-openrpc").is_some() {
                return Err(format!(
                    "openapi.json: {} sets `x-openrpc`, which expands into Vocs operations this derivation does not model; extend `api_groups`",
                    format_label()
                ));
            }
            let id = operation
                .get("operationId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!(
                        "openapi.json: {} has no `operationId`, so its Vocs id is derived from the path; extend `api_groups`",
                        format_label()
                    )
                })?;
            operation_ids.push(id);
            let group = match operation
                .get("tags")
                .and_then(Value::as_array)
                .and_then(|tags| tags.first())
            {
                None => "default",
                Some(first) => first.as_str().ok_or_else(|| {
                    format!(
                        "openapi.json: {} has a first tag that is not a string",
                        format_label()
                    )
                })?,
            };
            if let Some(&idx) = group_index.get(group) {
                if let Some(draft) = drafts.get_mut(idx) {
                    draft.operations = draft.operations.saturating_add(1);
                }
            } else {
                group_index.insert(group, drafts.len());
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
    let mut seen = HashSet::with_capacity(operation_ids.len().saturating_add(groups.len()));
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
    let mut norm_buf = String::new();
    let mut no_ticks_buf = String::new();
    let mut strip_buf = String::new();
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
            norm_buf.clear();
            for (idx, word) in raw.split_whitespace().enumerate() {
                if idx > 0 {
                    norm_buf.push(' ');
                }
                norm_buf.push_str(word);
            }
            let before_paren = norm_buf
                .split(" (`")
                .next()
                .unwrap_or(&norm_buf)
                .split(" (")
                .next()
                .unwrap_or(&norm_buf);
            let no_ticks = if before_paren.contains('`') {
                no_ticks_buf.clear();
                for part in before_paren.split('`') {
                    no_ticks_buf.push_str(part);
                }
                no_ticks_buf.as_str()
            } else {
                before_paren
            };
            let stripped = if no_ticks.contains('[') {
                strip_buf.clear();
                strip_rustdoc_brackets_into(no_ticks, &mut strip_buf);
                strip_buf.as_str()
            } else {
                no_ticks
            };
            let clean = stripped.trim().trim_end_matches('.');
            if clean != raw {
                *summary_val = Value::String(clean.to_owned());
            }
        }
    }
}

#[derive(Default)]
struct DescriptionScratch {
    buf_demote: String,
    buf_links: String,
    buf_tags: String,
    out: String,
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
    let mut scratch = DescriptionScratch::default();
    for path_item in paths.values_mut() {
        let Some(ops) = path_item.as_object_mut() else {
            continue;
        };
        for op in ops.values_mut() {
            if let Some(desc_val) = op.get_mut("description")
                && let Some(raw) = desc_val.as_str()
            {
                let clean = sanitize_vocs_description_into(raw, &mut scratch);
                if clean != raw {
                    *desc_val = Value::String(clean.to_owned());
                }
            }
        }
    }
}

#[cfg(test)]
fn sanitize_vocs_description(raw: &str) -> String {
    let mut scratch = DescriptionScratch::default();
    sanitize_vocs_description_into(raw, &mut scratch).to_owned()
}

fn sanitize_vocs_description_into<'a>(raw: &str, scratch: &'a mut DescriptionScratch) -> &'a str {
    scratch.out.clear();
    scratch.out.reserve(raw.len());
    for (line_idx, line) in raw.lines().enumerate() {
        if line_idx > 0 {
            scratch.out.push('\n');
        }
        let trimmed = line.trim_start();
        let step_a = if let Some(heading) = trimmed
            .strip_prefix("# ")
            .or_else(|| trimmed.strip_prefix("## "))
        {
            scratch.buf_demote.clear();
            scratch.buf_demote.push_str("#### ");
            scratch.buf_demote.push_str(heading);
            scratch.buf_demote.as_str()
        } else {
            line
        };
        let step_b = if step_a.contains('[') {
            scratch.buf_links.clear();
            sanitize_rustdoc_links_to_code_into(step_a, &mut scratch.buf_links);
            scratch.buf_links.as_str()
        } else {
            step_a
        };
        let step_c = if step_b.contains('(') {
            scratch.buf_tags.clear();
            strip_internal_audit_tags_into(step_b, &mut scratch.buf_tags);
            scratch.buf_tags.as_str()
        } else {
            step_b
        };
        if step_c.contains("REVM 42") {
            let mut first = true;
            for segment in step_c.split("REVM 42") {
                if !first {
                    scratch.out.push_str("REVM 43");
                }
                scratch.out.push_str(segment);
                first = false;
            }
        } else {
            scratch.out.push_str(step_c);
        }
    }
    scratch.out.trim()
}

/// Converts Rustdoc intra-doc links ``[`Foo::Bar`]`` or `[Foo::Bar]` into `` `Bar` `` while leaving
/// real Markdown links `[text](https://...)` untouched.
fn sanitize_rustdoc_links_to_code_into(input: &str, out: &mut String) {
    out.reserve(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('[') {
        if let Some(prefix) = rest.get(..open) {
            out.push_str(prefix);
        }
        let after_open = rest.get(open.saturating_add(1)..).unwrap_or("");
        if let Some(close) = after_open.find(']') {
            let inner = after_open.get(..close).unwrap_or("");
            let after_close = after_open.get(close.saturating_add(1)..).unwrap_or("");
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
}

/// Strips internal specification/review tags such as `(SPEC-09)`, `(SPEC-09 §4.1)`, `(Minor 2)`,
/// `(New Major 1)`, `(Blocker 1)` from public `OpenAPI` descriptions.
fn strip_internal_audit_tags_into(input: &str, out: &mut String) {
    out.reserve(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('(') {
        let after_open = rest.get(open.saturating_add(1)..).unwrap_or("");
        if let Some(close) = after_open.find(')') {
            let inner = after_open.get(..close).unwrap_or("").trim();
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
                let before = rest.get(..open).unwrap_or("");
                let after = after_open.get(close.saturating_add(1)..).unwrap_or("");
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
        if let Some(prefix) = rest.get(..open.saturating_add(1)) {
            out.push_str(prefix);
        }
        rest = after_open;
    }
    out.push_str(rest);
}

/// Replaces rustdoc intra-doc links like `[hpm_bridge::CrossChainSagaStore]` with `CrossChainSagaStore`.
fn strip_rustdoc_brackets_into(input: &str, out: &mut String) {
    out.reserve(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('[') {
        if let Some(prefix) = rest.get(..open) {
            out.push_str(prefix);
        }
        let after_open = rest.get(open.saturating_add(1)..).unwrap_or("");
        if let Some(close) = after_open.find(']') {
            let inner = after_open.get(..close).unwrap_or("");
            let short = inner.rsplit("::").next().unwrap_or(inner);
            out.push_str(short);
            rest = after_open.get(close.saturating_add(1)..).unwrap_or("");
        } else {
            out.push('[');
            rest = after_open;
        }
    }
    out.push_str(rest);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SchemaVisitState {
    Unvisited,
    Visiting,
    Visited,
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
    let mut index_by_name: HashMap<&str, usize> = HashMap::with_capacity(schema_names.len());
    for (idx, name) in schema_names.iter().enumerate() {
        index_by_name.insert(name.as_str(), idx);
    }
    let mut states = vec![SchemaVisitState::Unvisited; schema_names.len()];

    for (idx, name) in schema_names.iter().enumerate() {
        if states.get(idx) == Some(&SchemaVisitState::Unvisited) {
            dfs_break_schema_cycles(idx, name, schemas_val, &index_by_name, &mut states);
        }
    }
}

fn dfs_break_schema_cycles(
    idx: usize,
    schema_name: &str,
    schemas: &mut Map<String, Value>,
    index_by_name: &HashMap<&str, usize>,
    states: &mut [SchemaVisitState],
) {
    let Some((key, mut schema)) = schemas.remove_entry(schema_name) else {
        return;
    };
    if let Some(slot) = states.get_mut(idx) {
        *slot = SchemaVisitState::Visiting;
    }
    rewrite_cyclic_refs_in_place(&mut schema, schemas, index_by_name, states);
    if let Some(slot) = states.get_mut(idx) {
        *slot = SchemaVisitState::Visited;
    }
    schemas.insert(key, schema);
}

fn rewrite_cyclic_refs_in_place(
    node: &mut Value,
    schemas: &mut Map<String, Value>,
    index_by_name: &HashMap<&str, usize>,
    states: &mut [SchemaVisitState],
) {
    match node {
        Value::Object(map) => {
            if let Some(target_name) = map
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("#/components/schemas/"))
            {
                if let Some(&target_idx) = index_by_name.get(target_name) {
                    match states.get(target_idx).copied() {
                        Some(SchemaVisitState::Visiting) => {
                            let desc = format!(
                                "Recursive `{target_name}` layer (cycle-bounded for static docs rendering; see canonical `/data/openapi.json` for unbounded OpenAPI 3.1 schema)."
                            );
                            *node = json!({
                                "type": "object",
                                "description": desc,
                            });
                        }
                        Some(SchemaVisitState::Unvisited) => {
                            dfs_break_schema_cycles(
                                target_idx,
                                target_name,
                                schemas,
                                index_by_name,
                                states,
                            );
                        }
                        Some(SchemaVisitState::Visited) | None => {}
                    }
                }
                return;
            }

            for child in map.values_mut() {
                rewrite_cyclic_refs_in_place(child, schemas, index_by_name, states);
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_cyclic_refs_in_place(item, schemas, index_by_name, states);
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

    fn reference_strip_ts_comments(source: &str) -> String {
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

    fn cyclic_schema_fixture() -> Value {
        json!({
            "components": {
                "schemas": {
                    "Diamond": {
                        "type": "object",
                        "properties": {
                            "left": { "$ref": "#/components/schemas/Leaf" },
                            "right": { "$ref": "#/components/schemas/Leaf" }
                        }
                    },
                    "Leaf": {
                        "type": "object",
                        "properties": {
                            "external": { "$ref": "#/components/parameters/SkipMe" },
                            "missing": { "$ref": "#/components/schemas/DoesNotExist" }
                        }
                    },
                    "RingA": {
                        "type": "object",
                        "properties": { "b": { "$ref": "#/components/schemas/RingB" } }
                    },
                    "RingB": {
                        "type": "object",
                        "properties": { "c": { "$ref": "#/components/schemas/RingC" } }
                    },
                    "RingC": {
                        "type": "object",
                        "properties": {
                            "back": { "$ref": "#/components/schemas/RingA" },
                            "self_items": {
                                "type": "array",
                                "items": { "$ref": "#/components/schemas/RingC" }
                            }
                        }
                    },
                    "User": {
                        "type": "object",
                        "properties": {
                            "ring_b": { "$ref": "#/components/schemas/RingB" },
                            "children": {
                                "type": "array",
                                "items": { "$ref": "#/components/schemas/User" }
                            }
                        }
                    }
                }
            }
        })
    }

    #[test]
    fn break_schema_cycles_handles_direct_indirect_diamonds_arrays_and_dangling_refs() {
        let mut doc = cyclic_schema_fixture();
        super::break_schema_cycles(&mut doc);

        // Non-cyclic diamond preserves both `$ref` edges to `Leaf`.
        assert_eq!(
            doc.pointer("/components/schemas/Diamond/properties/left/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/Leaf"),
            "first diamond branch stays a $ref"
        );
        assert_eq!(
            doc.pointer("/components/schemas/Diamond/properties/right/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/Leaf"),
            "second diamond branch stays a $ref (visited != visiting)"
        );
        // External and missing refs stay untouched.
        assert_eq!(
            doc.pointer("/components/schemas/Leaf/properties/external/$ref")
                .and_then(Value::as_str),
            Some("#/components/parameters/SkipMe"),
            "non-schema $ref stays intact"
        );
        assert_eq!(
            doc.pointer("/components/schemas/Leaf/properties/missing/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/DoesNotExist"),
            "dangling schema $ref stays intact"
        );
        // 3-node cycle breaks RingC -> RingA back-edge and RingC -> RingC self-edge in array.
        assert!(
            doc.pointer("/components/schemas/RingC/properties/back/$ref")
                .is_none(),
            "RingC -> RingA back-edge broken: {doc}"
        );
        assert!(
            doc.pointer("/components/schemas/RingC/properties/back/description")
                .and_then(Value::as_str)
                .is_some_and(|d| d.contains("Recursive `RingA`")),
            "RingC -> RingA description names RingA"
        );
        assert!(
            doc.pointer("/components/schemas/RingC/properties/self_items/items/$ref")
                .is_none(),
            "RingC -> RingC array self-cycle broken"
        );
        assert!(
            doc.pointer("/components/schemas/RingC/properties/self_items/items/description")
                .and_then(Value::as_str)
                .is_some_and(|d| d.contains("Recursive `RingC`")),
            "RingC self-cycle description names RingC"
        );
        // Already-visited RingB referenced from User remains a $ref, while User -> User breaks.
        assert_eq!(
            doc.pointer("/components/schemas/User/properties/ring_b/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/RingB"),
            "non-cyclic ref to already-broken RingB remains intact"
        );
        assert!(
            doc.pointer("/components/schemas/User/properties/children/items/$ref")
                .is_none(),
            "User self-cycle in array broken"
        );
    }

    #[test]
    fn strip_ts_comments_matches_reference_on_quotes_templates_and_comments() {
        let cases = [
            "",
            "const ratio = a / b / c;",
            "const x = 1; // trailing comment without newline",
            "const x = 1; // line comment\nconst y = 2;\r\n// second\nconst z = 3;",
            "const a = /* block */ 1 + /**/ 2 + /* multi\nline */ 3;",
            "const u1 = 1; /* unterminated",
            "const u2 = 1; /*/",
            "const s = \"// not a comment /* also not */ \\\" still string //\"; // real",
            "const s = '// not /* not */ \\' still'; /* real // comment */",
            "const t = `template // keep /* keep */ \\` keep //`; // real /* not block\nconst ok = 1;",
            "const utf8 = \"é — // /*\"; /* — é */ const end = '—';",
            "const unclosed = \"abc\\",
        ];
        for case in cases {
            assert_eq!(
                super::strip_ts_comments(case),
                reference_strip_ts_comments(case),
                "bulk strip_ts_comments must match char-by-char reference on: {case:?}"
            );
        }

        let vocs_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../apps/docs/vocs.config.ts");
        let vocs_src = std::fs::read_to_string(vocs_path).expect("vocs.config.ts readable");
        assert_eq!(
            super::strip_ts_comments(&vocs_src),
            reference_strip_ts_comments(&vocs_src),
            "real vocs.config.ts comment stripping must be byte-exact"
        );
    }

    #[test]
    fn clean_vocs_operations_reuse_scratch_without_bleeding_state() {
        let mut doc = json!({
            "paths": {
                "/v1/first": {
                    "post": {
                        "summary": "Run [`hpm_api::Sim`] check (POST /v1/first).",
                        "description": "Uses REVM 42 (SPEC-09 §4.1) with [`SimReq`].\n\n# Errors\n\nReturns [ApiError::Bad] (Minor 1)."
                    }
                },
                "/v1/second": {
                    "get": {
                        "summary": "Already clean summary",
                        "description": "Plain unchanged description with [docs](https://example.com)."
                    }
                }
            }
        });
        super::clean_vocs_operation_summaries(&mut doc);
        super::clean_vocs_operation_descriptions(&mut doc);

        assert_eq!(
            doc.pointer("/paths/~1v1~1first/post/summary")
                .and_then(Value::as_str),
            Some("Run Sim check"),
            "first summary cleaned"
        );
        assert_eq!(
            doc.pointer("/paths/~1v1~1second/get/summary")
                .and_then(Value::as_str),
            Some("Already clean summary"),
            "second summary untouched without scratch bleed"
        );
        assert_eq!(
            doc.pointer("/paths/~1v1~1first/post/description")
                .and_then(Value::as_str),
            Some("Uses REVM 43 with `SimReq`.\n\n#### Errors\n\nReturns `Bad`."),
            "first description sanitized"
        );
        assert_eq!(
            doc.pointer("/paths/~1v1~1second/get/description")
                .and_then(Value::as_str),
            Some("Plain unchanged description with [docs](https://example.com)."),
            "second description untouched without scratch bleed"
        );
    }
}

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
    emit_override_pages(&parsed, files)?;

    let mut vocs_json = serde_json::to_string_pretty(&parsed)
        .map_err(|e| format!("failed encoding openapi.vocs.json: {e}"))?;
    vocs_json.push('\n');
    files.insert(String::from("openapi/openapi.vocs.json"), vocs_json);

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
/// only from a page at the exact route). They mirror the generated header with Vocs'
/// `# title [subtitle]` syntax, the index re-adds `<OpenApi.Endpoints />`, and
/// `searchPriority: 0` keeps them out of search.
///
/// Known Vocs artefact: Vocs wraps an override in `<div data-v-openapi-intro id={group.id}>` and
/// slugs the `# {name}` heading to the same id, so each group page carries `id="{name}"` twice.
/// `#{name}` still lands on the group header, and nothing links to it.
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
        let _ = write!(page, "# {}", group.name);
        if let Some(text) = group.description {
            let _ = write!(page, " [{}]", subheading(text)?);
        }
        page.push('\n');
        insert_unique(files, format!("{OVERRIDE_DIR}/{}.mdx", group.name), page)?;
    }
    Ok(())
}

/// What [`api_groups`] assumes about the `openapi` entry of `vocs.config.ts`: exactly one spec,
/// mounted at `/api` (where the override pages live), without an `exclude` filter. Vocs drops the
/// excluded operations before it builds its groups, so an override page could lose its group and
/// mount as a guide page.
pub(super) fn vocs_config_violations(vocs_config: &str) -> Vec<String> {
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
                "---\ntitle: gamma · Demo API (demo)\nshowAskAi: false\nsearchPriority: 0\n---\n\n# gamma\n"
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
    fn override_pages_mirror_the_spec_text_verbatim() {
        let files = pages(&sample());
        for (name, description) in [
            ("alpha", "Alpha routes (FC-07)"),
            ("beta", "Beta <routes> {x}"),
        ] {
            let page = files
                .get(&format!("docs/pages/api/{name}.mdx"))
                .expect("group page");
            assert!(
                page.ends_with(&format!("\n# {name} [{}]\n", mdx_escape_cell(description))),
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
}

//! Generates `/data/crates-index.json` via `cargo metadata` + `syn 2.0` and writes
//! `apps/docs/docs/pages/reference/crates/*.mdx`. Each crate page points at the items the compiled
//! Rust SDK examples import from it, linked to their Rustdoc pages.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::{Value, json};
use syn::visit::{self, Visit};
use syn::{
    ItemConst, ItemEnum, ItemFn, ItemMod, ItemStruct, ItemTrait, ItemType, ItemUse, UseTree,
    Visibility,
};

use super::protocols::join_with_and;
use super::{GeneratedFiles, SearchIndexing, mdx_escape_cell, page_frontmatter};

/// Where a public item is defined: its Rustdoc page prefix (`struct`, `fn`, ...) and the path of
/// the module that holds it, from the crate root.
struct ItemLocation {
    page_prefix: &'static str,
    module: Vec<String>,
}

/// Public items of one crate, plus what is needed to find each item's Rustdoc page.
#[derive(Default)]
struct PublicApi {
    structs: BTreeSet<String>,
    enums: BTreeSet<String>,
    fns: BTreeSet<String>,
    consts: BTreeSet<String>,
    types: BTreeSet<String>,
    traits: BTreeSet<String>,
    /// Every place each public item name is defined.
    locations: BTreeMap<String, Vec<ItemLocation>>,
    /// Whether each declared module is `pub`, keyed by its path from the crate root.
    module_is_pub: BTreeMap<Vec<String>, bool>,
    /// Names the crate root re-exports with `pub use`.
    root_reexports: BTreeSet<String>,
    /// Modules whose items the crate root re-exports with `pub use module::*`.
    root_glob_reexports: BTreeSet<Vec<String>>,
    /// Module of the item being visited.
    current_module: Vec<String>,
    /// Function bodies being visited; items declared inside them have no Rustdoc page.
    fn_depth: usize,
}

/// Rustdoc page that lists every public item of a crate.
const ALL_ITEMS_PAGE: &str = "all.html";

impl PublicApi {
    fn merge(&mut self, other: Self) {
        self.structs.extend(other.structs);
        self.enums.extend(other.enums);
        self.fns.extend(other.fns);
        self.consts.extend(other.consts);
        self.types.extend(other.types);
        self.traits.extend(other.traits);
        for (name, mut locs) in other.locations {
            self.locations.entry(name).or_default().append(&mut locs);
        }
        self.module_is_pub.extend(other.module_is_pub);
        self.root_reexports.extend(other.root_reexports);
        self.root_glob_reexports.extend(other.root_glob_reexports);
    }

    fn record(&mut self, page_prefix: &'static str, name: &str) {
        if self.fn_depth == 0 {
            self.locations
                .entry(name.to_owned())
                .or_default()
                .push(ItemLocation {
                    page_prefix,
                    module: self.current_module.clone(),
                });
        }
    }

    /// Whether every module on the path from the crate root to `module` is `pub`.
    fn module_is_reachable(&self, module: &[String]) -> bool {
        (1..=module.len()).all(|end| {
            module
                .get(..end)
                .and_then(|prefix| self.module_is_pub.get(prefix))
                .copied()
                .unwrap_or(false)
        })
    }

    /// Rustdoc page of the item `name` defined at `location`, relative to the crate's Rustdoc
    /// root. Rustdoc documents an item in its own module when every module on the way is public,
    /// and inlines it at the crate root when it is only reachable through a root re-export.
    fn page_at(&self, name: &str, location: &ItemLocation) -> Option<String> {
        if self.module_is_reachable(&location.module) {
            let mut page = String::new();
            for segment in &location.module {
                page.push_str(segment);
                page.push('/');
            }
            let _ = write!(page, "{}.{name}.html", location.page_prefix);
            Some(page)
        } else if self.root_reexports.contains(name)
            || self.root_glob_reexports.contains(&location.module)
        {
            Some(format!("{}.{name}.html", location.page_prefix))
        } else {
            None
        }
    }

    /// Rustdoc page of the public item `name`, imported through `import_module`. Falls back to
    /// the all-items page when the page cannot be pinned down, and returns `None` when the crate
    /// defines no public item of that name (for example a module or a foreign re-export).
    fn rustdoc_page(&self, name: &str, import_module: &[String]) -> Option<String> {
        let candidates = self.locations.get(name)?;
        let pages: BTreeSet<String> = candidates
            .iter()
            .filter_map(|location| self.page_at(name, location))
            .collect();
        let page = if pages.len() == 1 {
            pages.into_iter().next()
        } else {
            candidates
                .iter()
                .find(|location| location.module == import_module)
                .and_then(|location| self.page_at(name, location))
        };
        Some(page.unwrap_or_else(|| String::from(ALL_ITEMS_PAGE)))
    }
}

fn has_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut is_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                is_test = true;
                return Ok(());
            }
            if meta.path.is_ident("all") {
                let _ = meta.parse_nested_meta(|inner| {
                    if inner.path.is_ident("test") {
                        is_test = true;
                        return Ok(());
                    }
                    if inner.input.peek(syn::Token![=]) {
                        let _ = inner.value()?.parse::<syn::Expr>()?;
                    } else if inner.input.peek(syn::token::Paren) {
                        let content;
                        let _ = syn::parenthesized!(content in inner.input);
                        let _ = content.parse::<proc_macro2::TokenStream>()?;
                    }
                    Ok(())
                });
                return Ok(());
            }
            if meta.input.peek(syn::Token![=]) {
                let _ = meta.value()?.parse::<syn::Expr>()?;
            } else if meta.input.peek(syn::token::Paren) {
                let content;
                let _ = syn::parenthesized!(content in meta.input);
                let _ = content.parse::<proc_macro2::TokenStream>()?;
            }
            Ok(())
        });
        is_test
    })
}

impl<'ast> Visit<'ast> for PublicApi {
    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if matches!(node.vis, Visibility::Public(_)) {
            let name = node.ident.to_string();
            self.record("struct", &name);
            self.structs.insert(name);
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if matches!(node.vis, Visibility::Public(_)) {
            let name = node.ident.to_string();
            self.record("enum", &name);
            self.enums.insert(name);
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if matches!(node.vis, Visibility::Public(_)) {
            let name = node.sig.ident.to_string();
            self.record("fn", &name);
            self.fns.insert(name);
        }
        self.fn_depth = self.fn_depth.saturating_add(1);
        visit::visit_item_fn(self, node);
        self.fn_depth = self.fn_depth.saturating_sub(1);
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if matches!(node.vis, Visibility::Public(_)) {
            let name = node.ident.to_string();
            self.record("constant", &name);
            self.consts.insert(name);
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if matches!(node.vis, Visibility::Public(_)) {
            let name = node.ident.to_string();
            self.record("type", &name);
            self.types.insert(name);
        }
        visit::visit_item_type(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if matches!(node.vis, Visibility::Public(_)) {
            let name = node.ident.to_string();
            self.record("trait", &name);
            self.traits.insert(name);
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        let mut path = self.current_module.clone();
        path.push(node.ident.to_string());
        self.module_is_pub
            .insert(path.clone(), matches!(node.vis, Visibility::Public(_)));
        let parent = std::mem::replace(&mut self.current_module, path);
        visit::visit_item_mod(self, node);
        self.current_module = parent;
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        if self.current_module.is_empty()
            && self.fn_depth == 0
            && matches!(node.vis, Visibility::Public(_))
        {
            collect_root_reexports(&node.tree, &mut Vec::new(), self);
        }
        visit::visit_item_use(self, node);
    }
}

/// Records what one root `pub use` tree re-exports; `prefix` is the module path walked so far.
fn collect_root_reexports(tree: &UseTree, prefix: &mut Vec<String>, api: &mut PublicApi) {
    match tree {
        UseTree::Path(path) => {
            let segment = path.ident.to_string();
            let pushed = !(prefix.is_empty() && (segment == "crate" || segment == "self"));
            if pushed {
                prefix.push(segment);
            }
            collect_root_reexports(&path.tree, prefix, api);
            if pushed {
                prefix.pop();
            }
        }
        UseTree::Name(name) => {
            api.root_reexports.insert(name.ident.to_string());
        }
        UseTree::Rename(rename) => {
            api.root_reexports.insert(rename.rename.to_string());
        }
        UseTree::Glob(_) => {
            api.root_glob_reexports.insert(prefix.clone());
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_root_reexports(item, prefix, api);
            }
        }
    }
}

struct PendingCrate {
    name: String,
    version: String,
    workspace_deps: Vec<String>,
    readme_lead: String,
    job_count: usize,
}

struct CrateSummary {
    name: String,
    rustdoc_ident: String,
    version: String,
    workspace_deps: Vec<String>,
    readme_lead: String,
    api: PublicApi,
    excluded_from_rustdoc: bool,
}

#[expect(
    clippy::too_many_lines,
    reason = "parses cargo metadata and syn API summaries across all 19 workspace crates"
)]
pub(super) fn generate(
    workspace_root: &Path,
    files: &mut GeneratedFiles,
) -> Result<Vec<String>, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed executing cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let meta: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("failed parsing cargo metadata JSON: {e}"))?;
    let packages = meta
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| String::from("cargo metadata missing packages"))?;

    let mut pending: Vec<PendingCrate> = Vec::new();
    let mut all_jobs: Vec<FileScanJob> = Vec::new();

    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(manifest_path) = pkg.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        let rel_manifest = Path::new(manifest_path)
            .strip_prefix(workspace_root)
            .unwrap_or_else(|_| Path::new(manifest_path));
        if !rel_manifest.starts_with("crates") && !rel_manifest.starts_with("bins/hpm-cli") {
            continue;
        }
        let version = pkg
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("0.1.0")
            .to_owned();

        let mut ws_deps: Vec<String> = pkg
            .get("dependencies")
            .and_then(Value::as_array)
            .map_or_default(|deps| {
                deps.iter()
                    .filter(|d| d.get("kind").is_none_or(Value::is_null))
                    .filter_map(|d| d.get("name").and_then(Value::as_str))
                    .filter(|n| n.starts_with("hpm-"))
                    .map(ToOwned::to_owned)
                    .collect()
            });
        ws_deps.sort();
        ws_deps.dedup();

        let crate_dir = Path::new(manifest_path).parent().unwrap_or(workspace_root);
        let src_dir = crate_dir.join("src");
        let job_start = all_jobs.len();
        collect_crate_scan_jobs(&src_dir, &mut all_jobs)?;
        let job_count = all_jobs.len().saturating_sub(job_start);

        let readme_lead = if name == "hpm-cli" {
            String::from(
                "11-subcommand clap CLI binary and library (init, check, protocols, index, plan, simulate, diff, execute, status, serve, analyze).",
            )
        } else {
            extract_readme_lead(&crate_dir.join("README.md"))
        };

        pending.push(PendingCrate {
            name: name.to_owned(),
            version,
            workspace_deps: ws_deps,
            readme_lead,
            job_count,
        });
    }

    let mut parsed_iter = scan_file_jobs_parallel(&all_jobs)?.into_iter();
    let mut crates: BTreeMap<String, CrateSummary> = BTreeMap::new();
    for item in pending {
        let mut api = PublicApi::default();
        for file_api in parsed_iter.by_ref().take(item.job_count) {
            api.merge(file_api);
        }
        let excluded_from_rustdoc = item.name == "hpm-fork-proofs";
        let rustdoc_ident = item.name.replace('-', "_");
        crates.insert(
            item.name.clone(),
            CrateSummary {
                name: item.name,
                rustdoc_ident,
                version: item.version,
                workspace_deps: item.workspace_deps,
                readme_lead: item.readme_lead,
                api,
                excluded_from_rustdoc,
            },
        );
    }

    let example_imports = collect_example_imports(workspace_root)?;
    let example_headings = rust_sdk_example_headings(workspace_root)?;

    let mut total_pub_traits = 0usize;
    let mut index_entries = Vec::new();
    let mut crate_names = Vec::new();

    for summary in crates.values() {
        total_pub_traits = total_pub_traits.saturating_add(summary.api.traits.len());
        crate_names.push(summary.name.clone());

        let rustdoc_path = if summary.excluded_from_rustdoc {
            Value::Null
        } else {
            Value::String(format!("/rustdoc/{}/index.html", summary.rustdoc_ident))
        };

        index_entries.push(json!({
            "name": summary.name,
            "version": summary.version,
            "summary": summary.readme_lead,
            "workspace_deps": summary.workspace_deps,
            "rustdoc_path": rustdoc_path,
            "public_api_counts": {
                "structs": summary.api.structs.len(),
                "enums": summary.api.enums.len(),
                "functions": summary.api.fns.len(),
                "consts": summary.api.consts.len(),
                "type_aliases": summary.api.types.len(),
                "traits": summary.api.traits.len(),
            },
            "key_structs": summary.api.structs.iter().take(12).cloned().collect::<Vec<_>>(),
            "key_enums": summary.api.enums.iter().take(10).cloned().collect::<Vec<_>>(),
            "key_functions": summary.api.fns.iter().take(12).cloned().collect::<Vec<_>>(),
        }));

        let start = api_start(summary, example_imports.get(&summary.rustdoc_ident));
        emit_crate_mdx(summary, &start, &example_headings, files);
    }

    let index_doc = json!({
        "schema_version": hpm_domain::SCHEMA_VERSION,
        "crate_count": crates.len(),
        "first_party_pub_traits": total_pub_traits,
        "crates": index_entries,
    });
    let mut index_json = serde_json::to_string_pretty(&index_doc)
        .map_err(|e| format!("failed encoding crates-index.json: {e}"))?;
    index_json.push('\n');
    files.insert(
        String::from("docs/public/data/crates-index.json"),
        index_json,
    );

    check_crate_layers(&crates)?;
    emit_crates_index_mdx(&crates, files);
    emit_rust_sdk_snippets(workspace_root, files)?;
    Ok(crate_names)
}

/// Rust SDK example files under `examples/rust/src/`, in guide order, and the `// #region` each one
/// embeds in the Rust SDK guide.
const SDK_EXAMPLES: [(&str, &str); 6] = [
    ("ex01_compile_hcl.rs", "compile_hcl"),
    ("ex02_plan_arena.rs", "plan_arena"),
    ("ex03_offline_routing.rs", "offline_routing"),
    ("ex04_local_revm_sim.rs", "local_revm_sim"),
    ("ex05_external_signing.rs", "external_signing"),
    ("ex06_embed_axum_api.rs", "embed_axum_api"),
];

/// The Rust SDK guide that embeds the examples, relative to the workspace root, and its route.
const RUST_SDK_GUIDE: &str = "apps/docs/docs/pages/guides/rust-sdk.mdx";
const RUST_SDK_ROUTE: &str = "/guides/rust-sdk";

fn emit_rust_sdk_snippets(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    for (filename, region) in SDK_EXAMPLES {
        let src_path = workspace_root.join("examples/rust/src").join(filename);
        let raw = fs::read_to_string(&src_path)
            .map_err(|e| format!("failed reading {}: {e}", src_path.display()))?;
        let start_marker = format!("// #region {region}");
        let end_marker = format!("// #endregion {region}");
        let mut inside = false;
        let mut extracted = String::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if !inside && trimmed == start_marker {
                inside = true;
                continue;
            }
            if inside && trimmed == end_marker {
                break;
            }
            if inside {
                extracted.push_str(line);
                extracted.push('\n');
            }
        }
        if extracted.trim().is_empty() {
            return Err(format!(
                "missing region `{region}` in {}",
                src_path.display()
            ));
        }
        files.insert(format!("docs/snippets/rust/{filename}"), extracted);
    }
    Ok(())
}

/// What one crate's Rust SDK examples import from it: each item name with the module path it was
/// imported through and the example files that import it.
#[derive(Default)]
struct ExampleImports {
    items: BTreeMap<String, (Vec<String>, BTreeSet<&'static str>)>,
}

/// Collects every `use` path leaf in one source file as (path before the leaf, leaf name).
#[derive(Default)]
struct UseCollector {
    leaves: Vec<(Vec<String>, String)>,
}

impl<'ast> Visit<'ast> for UseCollector {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        collect_use_leaves(&node.tree, &mut Vec::new(), &mut self.leaves);
        visit::visit_item_use(self, node);
    }
}

fn collect_use_leaves(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, String)>,
) {
    match tree {
        UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            collect_use_leaves(&path.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(name) => push_use_leaf(prefix, name.ident.to_string(), out),
        UseTree::Rename(rename) => push_use_leaf(prefix, rename.ident.to_string(), out),
        UseTree::Glob(_) => {}
        UseTree::Group(group) => {
            for item in &group.items {
                collect_use_leaves(item, prefix, out);
            }
        }
    }
}

fn push_use_leaf(prefix: &[String], name: String, out: &mut Vec<(Vec<String>, String)>) {
    if !prefix.is_empty() && name != "self" {
        out.push((prefix.to_vec(), name));
    }
}

/// Collects the items each Rust SDK example imports, keyed by the crate's Rustdoc ident.
fn collect_example_imports(
    workspace_root: &Path,
) -> Result<BTreeMap<String, ExampleImports>, String> {
    let mut imports: BTreeMap<String, ExampleImports> = BTreeMap::new();
    for (filename, _) in SDK_EXAMPLES {
        let path = workspace_root.join("examples/rust/src").join(filename);
        let src = fs::read_to_string(&path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        let parsed = syn::parse_file(&src)
            .map_err(|e| format!("syn parse failed on {}: {e}", path.display()))?;
        let mut collector = UseCollector::default();
        collector.visit_file(&parsed);
        for (path, name) in collector.leaves {
            let Some((crate_ident, module)) = path.split_first() else {
                continue;
            };
            let (_, examples) = imports
                .entry(crate_ident.clone())
                .or_default()
                .items
                .entry(name)
                .or_insert_with(|| (module.to_vec(), BTreeSet::new()));
            examples.insert(filename);
        }
    }
    Ok(imports)
}

/// Where to start in one crate's API: the items its Rust SDK examples import, with their Rustdoc
/// pages, and the example files that import them.
#[derive(Default)]
struct ApiStart {
    items: Vec<(String, String)>,
    examples: BTreeSet<&'static str>,
}

fn api_start(summary: &CrateSummary, imports: Option<&ExampleImports>) -> ApiStart {
    let mut start = ApiStart::default();
    if summary.excluded_from_rustdoc {
        return start;
    }
    for (name, (module, examples)) in imports.map(|i| &i.items).into_iter().flatten() {
        if let Some(page) = summary.api.rustdoc_page(name, module) {
            start.items.push((name.clone(), page));
            start.examples.extend(examples.iter().copied());
        }
    }
    start
}

/// Heading text and anchor of the Rust SDK guide section that embeds each example, keyed by
/// example file name. An example whose heading has no predictable anchor is left out.
fn rust_sdk_example_headings(
    workspace_root: &Path,
) -> Result<BTreeMap<String, (String, String)>, String> {
    let guide = workspace_root.join(RUST_SDK_GUIDE);
    let raw = fs::read_to_string(&guide)
        .map_err(|e| format!("failed reading {}: {e}", guide.display()))?;
    let mut slugger = HeadingSlugger::default();
    let mut current: Option<(String, String)> = None;
    let mut in_fence = false;
    let mut headings = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(marker) = trimmed
            .strip_prefix("{/* hpm:snippet-start ")
            .and_then(|s| s.strip_suffix(" */}"))
        {
            let file = marker
                .split_whitespace()
                .next()
                .and_then(|p| p.strip_prefix("snippets/rust/"));
            if let (Some(file), Some(heading)) = (file, current.as_ref()) {
                headings.insert(file.to_owned(), heading.clone());
            }
            continue;
        }
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(text) = markdown_heading(trimmed) {
            current = slugger.slug(text).map(|anchor| (text.to_owned(), anchor));
        }
    }
    Ok(headings)
}

/// Text of an ATX Markdown heading line (`#` to `######` then a space), if `line` is one.
fn markdown_heading(line: &str) -> Option<&str> {
    let hashes = line
        .len()
        .saturating_sub(line.trim_start_matches('#').len());
    if !(1..=6).contains(&hashes) {
        return None;
    }
    line.get(hashes..)
        .and_then(|rest| rest.strip_prefix(' '))
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

/// Reproduces the heading anchors that Vocs assigns through rehype-slug (github-slugger),
/// including the `-1`, `-2` suffixes for repeated headings.
#[derive(Default)]
struct HeadingSlugger {
    seen: BTreeMap<String, usize>,
}

impl HeadingSlugger {
    /// Anchor for a plain ASCII heading, or `None` when the heading holds characters (inline
    /// Markdown, JSX, non-ASCII text) whose slug this does not reproduce.
    fn slug(&mut self, text: &str) -> Option<String> {
        if !text.is_ascii() || text.contains(['`', '[', ']', '*', '<', '{', '\\', '&']) {
            return None;
        }
        let base: String = text
            .chars()
            .filter_map(|c| {
                if c == ' ' {
                    Some('-')
                } else if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    Some(c.to_ascii_lowercase())
                } else {
                    None
                }
            })
            .collect();
        let mut slug = base.clone();
        while self.seen.contains_key(&slug) {
            let count = self.seen.entry(base.clone()).or_insert(0);
            *count = count.saturating_add(1);
            slug = format!("{base}-{count}");
        }
        self.seen.insert(slug.clone(), 0);
        Some(slug)
    }
}

/// Module path of a source file under `src/`: `lib.rs` and `main.rs` are the crate root, `a.rs`
/// and `a/mod.rs` are module `a`, and `a/b.rs` is module `a::b`.
fn file_module_path(src_dir: &Path, file: &Path) -> Vec<String> {
    let Ok(rel) = file.strip_prefix(src_dir) else {
        return Vec::new();
    };
    let mut parts: Vec<String> = rel
        .with_extension("")
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .map(ToOwned::to_owned)
        .collect();
    let is_root_file = matches!(parts.as_slice(), [only] if only == "lib" || only == "main");
    if is_root_file || parts.last().is_some_and(|last| last == "mod") {
        parts.pop();
    }
    parts
}

/// Cap worker concurrency to avoid SMT cache thrashing and per-thread syn AST arena bloat.
const MAX_WORKERS: usize = 16;

struct FileScanJob {
    path: PathBuf,
    module_path: Vec<String>,
    size: u64,
}

fn collect_crate_scan_jobs(src_dir: &Path, out: &mut Vec<FileScanJob>) -> Result<(), String> {
    let mut rs_files = Vec::new();
    collect_rs_files(src_dir, &mut rs_files)?;
    rs_files.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, size) in rs_files {
        let module_path = file_module_path(src_dir, &path);
        out.push(FileScanJob {
            path,
            module_path,
            size,
        });
    }
    Ok(())
}

fn scan_file_single(path: &Path, module_path: Vec<String>) -> Result<PublicApi, String> {
    let src =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let parsed = syn::parse_file(&src)
        .map_err(|e| format!("syn parse failed on {}: {e}", path.display()))?;
    let mut api = PublicApi {
        current_module: module_path,
        ..PublicApi::default()
    };
    api.visit_file(&parsed);
    api.current_module.clear();
    Ok(api)
}

/// Parses and visits `jobs` in parallel using LPT (largest-file-first) scheduling, returning
/// per-file [`PublicApi`] summaries in the exact deterministic order of `jobs`.
fn scan_file_jobs_parallel(jobs: &[FileScanJob]) -> Result<Vec<PublicApi>, String> {
    if jobs.len() <= 1 {
        let mut out = Vec::with_capacity(jobs.len());
        for job in jobs {
            out.push(scan_file_single(&job.path, job.module_path.clone())?);
        }
        return Ok(out);
    }

    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_by(|a, b| {
        let size_a = jobs.get(*a).map_or(0, |j| j.size);
        let size_b = jobs.get(*b).map_or(0, |j| j.size);
        size_b.cmp(&size_a).then_with(|| a.cmp(b))
    });

    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(jobs.len());
    let next_job = AtomicUsize::new(0);
    let order_ref = order.as_slice();

    let per_worker: Vec<Vec<(usize, Result<PublicApi, String>)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let pos = next_job.fetch_add(1, Ordering::Relaxed);
                    let Some(&orig_idx) = order_ref.get(pos) else {
                        break;
                    };
                    if let Some(job) = jobs.get(orig_idx) {
                        let res = scan_file_single(&job.path, job.module_path.clone());
                        local.push((orig_idx, res));
                    }
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    vec![(
                        0,
                        Err(String::from("crates API scanner worker thread panicked")),
                    )]
                })
            })
            .collect()
    });

    let mut slots: Vec<Option<Result<PublicApi, String>>> = (0..jobs.len()).map(|_| None).collect();
    for batch in per_worker {
        for (idx, res) in batch {
            if let Some(slot) = slots.get_mut(idx) {
                *slot = Some(res);
            }
        }
    }

    let mut out = Vec::with_capacity(jobs.len());
    for slot in slots {
        let api = slot.ok_or_else(|| String::from("missing parallel crate API scan result"))??;
        out.push(api);
    }
    Ok(out)
}

#[cfg(test)]
fn scan_crate_public_api(src_dir: &Path) -> Result<PublicApi, String> {
    let mut jobs = Vec::new();
    collect_crate_scan_jobs(src_dir, &mut jobs)?;
    let parsed = scan_file_jobs_parallel(&jobs)?;
    let mut api = PublicApi::default();
    for file_api in parsed {
        api.merge(file_api);
    }
    Ok(api)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<(PathBuf, u64)>) -> Result<(), String> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("metadata {}: {e}", dir.display())),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden in source tree: {}",
            dir.display()
        ));
    }
    if !dir_meta.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden in source tree: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

fn extract_readme_lead(path: &Path) -> String {
    let Ok(raw) = fs::read_to_string(path) else {
        return String::from("Workspace crate");
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("```") {
            return trimmed.to_owned();
        }
    }
    String::from("Workspace crate")
}

/// Short plain-language summary per crate for the generated pages, condensed from each crate's
/// README lead. Crates missing here fall back to their README lead.
/// Each entry must be one sentence with no colon, so it is also a valid frontmatter description.
const CRATE_SUMMARIES: [(&str, &str); 26] = [
    (
        "hpm-accounting",
        "Nested position accounting, Accounting NAV and Realizable Exit valuations, tax lots, and historical returns.",
    ),
    (
        "hpm-api",
        "Axum HTTP, SSE, and WebSocket server with an OpenAPI 3.1 spec, backing the Glacier Ledger web UI.",
    ),
    (
        "hpm-app-core",
        "Shared sans-IO native application core with view-model slices, fail-closed signing gate, HCL intel, and durable intent journal.",
    ),
    (
        "hpm-bridge",
        "Cross-chain bridge adapters, arrival checks, and a durable store for cross-chain sagas.",
    ),
    (
        "hpm-cli",
        "The hpm command-line tool, built as a binary and a library.",
    ),
    (
        "hpm-domain",
        "Core domain types, stable diagnostic codes, risk mandate guardrails, and versioned JSON DTOs.",
    ),
    (
        "hpm-exec",
        "Isolated transaction signer and broadcaster, with a journal-before-broadcast store and nonce leases.",
    ),
    (
        "hpm-execution-ir",
        "Typed execution IR for the action graph and lowered bundle envelopes.",
    ),
    (
        "hpm-exex-core",
        "Shared Reth ExEx feed events, three-layer CoW state overlays, HPMX framing, and zero-custody guardian wire schemas.",
    ),
    (
        "hpm-exex-indexer",
        "In-process Reth ExEx live pool discovery, hybrid state materialization, and reorg-safe redb snapshot publication.",
    ),
    (
        "hpm-exex-sentinel",
        "In-process Reth ExEx threat prefiltering, counterfactual evm2 simulation, hot-exit planning, and zero-custody alerts.",
    ),
    (
        "hpm-flow",
        "Terraform-style planner and optimizer for many positions at once.",
    ),
    (
        "hpm-fork-proofs",
        "Test-only proofs that settle EOA-signed transactions on ephemeral Anvil forks of Ethereum and Base.",
    ),
    (
        "hpm-hcl",
        "HCL compiler frontend with a pure evaluator, a contract and ABI resolver, a type checker, and an SSA IR emitter.",
    ),
    (
        "hpm-indexer",
        "Pool state hydration, reorg-safe incremental sync, and wallet history reconstruction.",
    ),
    (
        "hpm-kernel",
        "Pure no_std financial verification kernels with no dependencies.",
    ),
    (
        "hpm-lowering",
        "Compiles planned bundles to Weiroll, Makina, Multicall3, or policy-gated raw calldata, with onchain post-condition guards.",
    ),
    (
        "hpm-nitro-adapter",
        "Arbitrum Nitro WebSocket feed decoder, sequencer signature verification, and Stylus state reconciliation.",
    ),
    (
        "hpm-pool-state",
        "Pool state snapshots and token-pool graphs that need no RPC, with reorg journals.",
    ),
    (
        "hpm-protocols",
        "Protocol module registry, exact U256 protocol math, ABI descriptors, and protocol discovery.",
    ),
    (
        "hpm-registry",
        "Contract registry with SHA-256 ABI checks and bytecode and proxy verification.",
    ),
    (
        "hpm-routing",
        "Deterministic optimizer for gas-aware multi-hop swaps, with exact U256 replay.",
    ),
    (
        "hpm-rpc",
        "Alloy provider for the local eRPC gateway, with block-hash pinning, Multicall3 batching, and chunked log queries.",
    ),
    (
        "hpm-runtime",
        "Top-level runtime that coordinates compile, plan, simulate, approve, execute, cross-chain sagas, and wallet analytics.",
    ),
    (
        "hpm-sim",
        "Simulates transactions on a local fork (REVM) with chain hardfork selection, ABI revert decoding, and scam and drain guards.",
    ),
    (
        "hpm-wasm",
        "Sans-IO WebAssembly HCL language intelligence engine and solved Flow DAG analyzer for the browser editor.",
    ),
];

/// Sentence after "`<crate>` is test-only and not in Rustdoc." on the crates index, for test-only
/// crates. Test-only crates missing here get that first sentence alone.
const TEST_ONLY_NOTES: [(&str, &str); 1] = [(
    "hpm-fork-proofs",
    "It holds proofs that settle EOA-signed transactions on ephemeral Anvil forks of Ethereum and Base.",
)];

/// Extra sentence appended to the summary paragraph on a crate's own page only. Unlike
/// `CRATE_SUMMARIES`, these may hold links, since they never reach frontmatter or the index list.
const CRATE_PAGE_EXTRAS: [(&str, &str); 1] = [(
    "hpm-cli",
    "Subcommands and flags are in the [CLI reference](/reference/cli).",
)];

/// Layer headings and their crates, lowest layer first. Each crate depends only on crates in its
/// own layer or an earlier one. Crates not listed render after these layers.
const CRATE_LAYERS: [(&str, &[&str]); 4] = [
    (
        "Foundations",
        &[
            "hpm-kernel",
            "hpm-domain",
            "hpm-registry",
            "hpm-execution-ir",
            "hpm-pool-state",
            "hpm-rpc",
        ],
    ),
    (
        "Compiler, planner and routing",
        &[
            "hpm-hcl",
            "hpm-protocols",
            "hpm-flow",
            "hpm-routing",
            "hpm-lowering",
        ],
    ),
    (
        "Simulation, accounting and settlement",
        &[
            "hpm-sim",
            "hpm-accounting",
            "hpm-indexer",
            "hpm-bridge",
            "hpm-exex-core",
            "hpm-nitro-adapter",
            "hpm-exex-indexer",
            "hpm-exex-sentinel",
            "hpm-exec",
        ],
    ),
    (
        "Runtime, API and CLI",
        &[
            "hpm-runtime",
            "hpm-api",
            "hpm-wasm",
            "hpm-app-core",
            "hpm-cli",
        ],
    ),
];

/// Returns the curated one-sentence summary for `summary`, or its MDX-escaped README lead.
fn crate_summary_text(summary: &CrateSummary) -> String {
    CRATE_SUMMARIES
        .iter()
        .find(|(name, _)| *name == summary.name)
        .map_or_else(
            || mdx_escape_cell(&summary.readme_lead),
            |(_, text)| (*text).to_owned(),
        )
}

/// Returns a frontmatter-safe description: the curated summary, or a generic sentence.
fn crate_description(summary: &CrateSummary) -> String {
    CRATE_SUMMARIES
        .iter()
        .find(|(name, _)| *name == summary.name)
        .map_or_else(
            || format!("Dependencies and public API of the {} crate.", summary.name),
            |(_, text)| (*text).to_owned(),
        )
}

/// Returns the index of the `CRATE_LAYERS` entry that lists `name`, if any.
fn crate_layer(name: &str) -> Option<usize> {
    CRATE_LAYERS
        .iter()
        .position(|(_, members)| members.contains(&name))
}

/// Fails generation if a layered crate depends on a crate in a later layer (or an unlayered one),
/// which would make the layer grouping and its one-line explanation untrue.
fn check_crate_layers(crates: &BTreeMap<String, CrateSummary>) -> Result<(), String> {
    for summary in crates.values() {
        let Some(layer) = crate_layer(&summary.name) else {
            continue;
        };
        for dep in &summary.workspace_deps {
            if crate_layer(dep).is_none_or(|dep_layer| dep_layer > layer) {
                return Err(format!(
                    "crate layering violated: {} depends on {dep}, which is not in the same or an earlier CRATE_LAYERS entry (update xtask/src/docs/crates.rs)",
                    summary.name
                ));
            }
        }
    }
    Ok(())
}

fn emit_crates_index_mdx(crates: &BTreeMap<String, CrateSummary>, files: &mut GeneratedFiles) {
    let mut out = String::with_capacity(12_288);
    out.push_str(&page_frontmatter(
        "Workspace Crates",
        Some("The Rust crates in the hpm workspace, how they are layered, and what each one does."),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { RustdocLink, StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # Workspace Crates\n\n\
         Crates are grouped into the layers below. \
         A crate depends only on crates in its own layer or the layers above it. \
         All chain reads go through JSON-RPC.\n\n",
    );
    if crates.values().any(|summary| summary.excluded_from_rustdoc) {
        out.push_str(
            "<RustdocLink>Rustdoc</RustdocLink> covers the full API of every crate except the test-only ones. ",
        );
    } else {
        out.push_str("<RustdocLink>Rustdoc</RustdocLink> covers the full API of every crate. ");
    }
    out.push_str("Each crate page lists its dependencies and where to start in its API.\n");

    let mut layered: BTreeSet<&str> = BTreeSet::new();
    let mut groups: Vec<(&str, Vec<&CrateSummary>)> = Vec::new();
    for (heading, members) in CRATE_LAYERS {
        let present: Vec<&CrateSummary> = members
            .iter()
            .filter_map(|name| crates.get(*name))
            .collect();
        layered.extend(members.iter().copied());
        if !present.is_empty() {
            groups.push((heading, present));
        }
    }

    let (test_only, other): (Vec<&CrateSummary>, Vec<&CrateSummary>) = crates
        .values()
        .filter(|summary| !layered.contains(summary.name.as_str()))
        .partition(|summary| summary.excluded_from_rustdoc);
    if !other.is_empty() {
        groups.push(("Other crates", other));
    }

    for (heading, members) in &groups {
        let _ = writeln!(out, "\n## {heading}\n");
        for member in members {
            push_crate_list_item(member, &mut out);
        }
    }

    for member in &test_only {
        let _ = write!(
            out,
            "\n[{name}](/reference/crates/{name}) is test-only and not in Rustdoc.",
            name = member.name
        );
        if let Some((_, note)) = TEST_ONLY_NOTES
            .iter()
            .find(|(name, _)| *name == member.name)
        {
            let _ = write!(out, " {note}");
        }
        out.push('\n');
    }

    out.push_str(
        "\nGenerated from `cargo metadata` and the crate sources. \
         Also published as <StaticAssetLink path=\"/data/crates-index.json\">crates-index.json</StaticAssetLink>.\n",
    );

    files.insert(String::from("docs/pages/reference/crates/index.mdx"), out);
}

fn push_crate_list_item(summary: &CrateSummary, out: &mut String) {
    let _ = writeln!(
        out,
        "- [{name}](/reference/crates/{name}): {}",
        crate_summary_text(summary),
        name = summary.name,
    );
}

fn emit_crate_mdx(
    summary: &CrateSummary,
    start: &ApiStart,
    example_headings: &BTreeMap<String, (String, String)>,
    files: &mut GeneratedFiles,
) {
    let mut out = page_frontmatter(
        &summary.name,
        Some(&crate_description(summary)),
        SearchIndexing::Indexed,
    );
    if !summary.excluded_from_rustdoc {
        out.push_str("import { RustdocLink } from '../../../../src/components/RustdocLink'\n\n");
    }
    let _ = write!(out, "# {}\n\n{}", summary.name, crate_summary_text(summary));
    if let Some((_, extra)) = CRATE_PAGE_EXTRAS
        .iter()
        .find(|(name, _)| *name == summary.name)
    {
        let _ = write!(out, " {extra}");
    }
    out.push_str("\n\n");

    let _ = write!(out, "Version `{}`.", summary.version);
    if summary.excluded_from_rustdoc {
        out.push_str(" Rustdoc does not include this crate.");
    }
    if summary.workspace_deps.is_empty() {
        out.push_str(" No workspace dependencies.\n");
    } else {
        let deps: Vec<String> = summary
            .workspace_deps
            .iter()
            .map(|dep| format!("[{dep}](/reference/crates/{dep})"))
            .collect();
        let _ = writeln!(out, " Depends on {}.", join_with_and(&deps));
    }

    if summary.excluded_from_rustdoc {
        push_source_only_api(summary, &mut out);
    } else {
        push_api_start(summary, start, example_headings, &mut out);
    }

    if start.items.is_empty() {
        out.push_str("\nGenerated from `cargo metadata` and the crate's public items.\n");
    } else {
        out.push_str(
            "\nGenerated from `cargo metadata`, the crate's public items, and the Rust SDK examples.\n",
        );
    }

    files.insert(
        format!("docs/pages/reference/crates/{}.mdx", summary.name),
        out,
    );
}

/// Points a Rustdoc-covered crate's readers at the items its Rust SDK examples import, the guide
/// sections that use them, and the crate's full item list in Rustdoc.
fn push_api_start(
    summary: &CrateSummary,
    start: &ApiStart,
    example_headings: &BTreeMap<String, (String, String)>,
    out: &mut String,
) {
    out.push_str("\n## Public API\n\n");
    if !start.items.is_empty() {
        let links: Vec<String> = start
            .items
            .iter()
            .map(|(name, page)| {
                format!(
                    "<RustdocLink crate=\"{}\" item=\"{page}\">{name}</RustdocLink>",
                    summary.rustdoc_ident
                )
            })
            .collect();
        let _ = write!(out, "Start with {}.", join_with_and(&links));
        let sections: Vec<String> = SDK_EXAMPLES
            .iter()
            .filter(|(file, _)| start.examples.contains(file))
            .filter_map(|(file, _)| example_headings.get(*file))
            .map(|(text, anchor)| format!("[{text}]({RUST_SDK_ROUTE}#{anchor})"))
            .collect();
        if sections.is_empty() {
            let _ = writeln!(out, " See the [Rust SDK]({RUST_SDK_ROUTE}) examples.\n");
        } else {
            let _ = writeln!(
                out,
                " See {} in the Rust SDK guide.\n",
                join_with_and(&sections)
            );
        }
    }
    let _ = writeln!(
        out,
        "Every public item is listed in <RustdocLink crate=\"{}\" item=\"{ALL_ITEMS_PAGE}\">Rustdoc</RustdocLink>.",
        summary.rustdoc_ident
    );
}

/// Lists every public struct, enum and function of a crate that Rustdoc does not cover, one
/// line per kind, so the names are not only in the source.
fn push_source_only_api(summary: &CrateSummary, out: &mut String) {
    let kinds = [
        ("Structs", &summary.api.structs),
        ("Enums", &summary.api.enums),
        ("Functions", &summary.api.fns),
    ];
    if kinds.iter().all(|(_, items)| items.is_empty()) {
        return;
    }
    out.push_str("\n## Public API\n\n");
    for (label, items) in kinds {
        if items.is_empty() {
            continue;
        }
        let names: Vec<String> = items.iter().map(|item| mdx_escape_cell(item)).collect();
        let _ = writeln!(out, "- **{label}**: {}.", names.join(", "));
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        CRATE_LAYERS, CRATE_PAGE_EXTRAS, CRATE_SUMMARIES, HeadingSlugger, PublicApi,
        TEST_ONLY_NOTES, collect_crate_scan_jobs, file_module_path, markdown_heading,
        scan_crate_public_api, scan_file_single,
    };
    use crate::scratch::Scratch;

    #[test]
    fn every_page_extra_names_a_summarized_crate() {
        for (member, _) in CRATE_PAGE_EXTRAS {
            assert!(
                CRATE_SUMMARIES.iter().any(|(name, _)| *name == member),
                "{member}: page extra names a crate without a summary"
            );
        }
    }

    #[test]
    fn test_only_notes_name_summarized_crates_in_plain_sentences() {
        for (member, note) in TEST_ONLY_NOTES {
            assert!(
                CRATE_SUMMARIES.iter().any(|(name, _)| *name == member),
                "{member}: test-only note names a crate without a summary"
            );
            assert!(
                note.ends_with('.') && !note.contains('`'),
                "{member}: test-only note must be a plain sentence"
            );
        }
    }

    #[test]
    fn crate_summaries_are_frontmatter_safe_sentences() {
        for (name, text) in CRATE_SUMMARIES {
            assert!(text.len() <= 160, "{name}: summary exceeds 160 characters");
            assert!(text.ends_with('.'), "{name}: summary must be a sentence");
            assert!(
                !text.contains(':') && !text.contains('`') && !text.contains('#'),
                "{name}: summary must stay valid plain YAML and plain prose"
            );
        }
    }

    #[test]
    fn every_layered_crate_has_a_summary() {
        for (_, members) in CRATE_LAYERS {
            for member in members {
                assert!(
                    CRATE_SUMMARIES.iter().any(|(name, _)| name == member),
                    "{member}: layered crate is missing a summary"
                );
            }
        }
    }

    #[test]
    fn heading_slugs_match_github_slugger() {
        let mut slugger = HeadingSlugger::default();
        assert_eq!(
            slugger.slug("Check a drain guard").as_deref(),
            Some("check-a-drain-guard"),
            "lowercased, spaces become hyphens"
        );
        assert_eq!(
            slugger.slug("Plan a flow DAG, v2.").as_deref(),
            Some("plan-a-flow-dag-v2"),
            "punctuation is dropped"
        );
        assert_eq!(
            slugger.slug("Check a drain guard").as_deref(),
            Some("check-a-drain-guard-1"),
            "repeated headings get a numeric suffix"
        );
        assert_eq!(
            slugger.slug("Use `hpm`"),
            None,
            "inline Markdown is not reproduced"
        );
    }

    #[test]
    fn markdown_headings_are_recognized() {
        assert_eq!(
            markdown_heading("### Embed the HTTP API"),
            Some("Embed the HTTP API"),
            "h3"
        );
        assert_eq!(
            markdown_heading("#[derive(Debug)]"),
            None,
            "attributes are not headings"
        );
        assert_eq!(
            markdown_heading("####### Too deep"),
            None,
            "at most six hashes"
        );
    }

    #[test]
    fn source_files_map_to_module_paths() {
        let src = Path::new("crates/x/src");
        let module = |file: &str| file_module_path(src, &src.join(file));
        assert!(module("lib.rs").is_empty(), "lib.rs is the crate root");
        assert_eq!(module("pipeline.rs"), ["pipeline"], "a file is a module");
        assert_eq!(module("db/mod.rs"), ["db"], "mod.rs names its directory");
        assert_eq!(module("db/witness.rs"), ["db", "witness"], "nested modules");
    }

    fn assert_public_api_eq(actual: &PublicApi, expected: &PublicApi) {
        assert_eq!(actual.structs, expected.structs);
        assert_eq!(actual.enums, expected.enums);
        assert_eq!(actual.fns, expected.fns);
        assert_eq!(actual.consts, expected.consts);
        assert_eq!(actual.types, expected.types);
        assert_eq!(actual.traits, expected.traits);
        assert_eq!(actual.module_is_pub, expected.module_is_pub);
        assert_eq!(actual.root_reexports, expected.root_reexports);
        assert_eq!(actual.root_glob_reexports, expected.root_glob_reexports);
        assert_eq!(actual.locations.len(), expected.locations.len());
        for (name, exp_locs) in &expected.locations {
            let act_locs = actual
                .locations
                .get(name)
                .expect("location key present in parallel scan");
            let act_pairs: Vec<_> = act_locs
                .iter()
                .map(|l| (l.page_prefix, l.module.as_slice()))
                .collect();
            let exp_pairs: Vec<_> = exp_locs
                .iter()
                .map(|l| (l.page_prefix, l.module.as_slice()))
                .collect();
            assert_eq!(
                act_pairs, exp_pairs,
                "deterministic location order for {name}"
            );
        }
    }

    #[test]
    fn parallel_crate_api_scan_matches_sequential_deterministically() {
        let scratch = Scratch::new("crates-parallel-parity");
        scratch.write(
            "src/lib.rs",
            "pub mod alpha;\nmod internal;\npub mod nested;\n\
             pub use internal::HiddenStruct;\npub use internal::glob_mod::*;\n\
             pub struct RootStruct;\npub const ROOT_CONST: u8 = 1;\n\
             pub fn root_fn() { pub struct InsideFnIgnored; }\n\
             #[cfg(test)]\nmod tests { pub struct TestOnlyIgnored; }\n",
        );
        scratch.write(
            "src/alpha.rs",
            &format!(
                "// {}\npub struct SharedName;\npub enum AlphaKind {{ A, B }}\n\
                 pub type AlphaAlias = u64;\npub trait AlphaTrait {{}}\n",
                "x".repeat(4096)
            ),
        );
        scratch.write(
            "src/internal.rs",
            "pub mod glob_mod { pub fn glob_fn() {} }\npub struct HiddenStruct;\n\
             pub struct SharedName;\n",
        );
        scratch.write(
            "src/nested/mod.rs",
            "pub mod leaf;\npub fn nested_fn() {}\n",
        );
        scratch.write(
            "src/nested/leaf.rs",
            &format!(
                "// {}\npub struct SharedName;\npub const LEAF_C: usize = 7;\n",
                "y".repeat(8192)
            ),
        );
        for i in 0..10usize {
            let pad = "z".repeat(i.saturating_mul(700));
            scratch.write(
                &format!("src/extra_{i:02}.rs"),
                &format!("// {pad}\npub struct Extra{i};\npub fn extra_fn_{i}() {{}}\n"),
            );
        }

        let src_dir = scratch.root().join("src");
        let mut jobs = Vec::new();
        collect_crate_scan_jobs(&src_dir, &mut jobs).expect("collect jobs");
        let mut sequential = PublicApi::default();
        for job in &jobs {
            let one = scan_file_single(&job.path, job.module_path.clone()).expect("seq scan");
            sequential.merge(one);
        }

        for _ in 0..3 {
            let parallel = scan_crate_public_api(&src_dir).expect("parallel scan");
            assert_public_api_eq(&parallel, &sequential);
            assert_eq!(
                parallel.rustdoc_page("HiddenStruct", &[]),
                sequential.rustdoc_page("HiddenStruct", &[])
            );
            assert_eq!(
                parallel.rustdoc_page(
                    "SharedName",
                    &[String::from("nested"), String::from("leaf")]
                ),
                sequential.rustdoc_page(
                    "SharedName",
                    &[String::from("nested"), String::from("leaf")]
                )
            );
            assert!(!parallel.structs.contains("TestOnlyIgnored"));
        }

        // Also verify parity on a real workspace crate (`hpm-domain`).
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ws_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let domain_src = ws_root.join("crates/hpm-domain/src");
        let mut domain_jobs = Vec::new();
        collect_crate_scan_jobs(&domain_src, &mut domain_jobs).expect("domain jobs");
        let mut domain_seq = PublicApi::default();
        for job in &domain_jobs {
            let one = scan_file_single(&job.path, job.module_path.clone()).expect("domain seq");
            domain_seq.merge(one);
        }
        let domain_par = scan_crate_public_api(&domain_src).expect("domain par");
        assert_public_api_eq(&domain_par, &domain_seq);
    }
}

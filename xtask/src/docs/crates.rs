//! Generates `/data/crates-index.json` via `cargo metadata` + `syn 2.0` and writes
//! `apps/docs/docs/pages/reference/crates/*.mdx`. Each crate page points at the items the compiled
//! Rust SDK examples import from it, linked to their Rustdoc pages.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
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

struct CrateSummary {
    name: String,
    rustdoc_ident: String,
    version: String,
    workspace_deps: Vec<String>,
    readme_lead: String,
    api: PublicApi,
    excluded_from_rustdoc: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum VersionSpec {
    Literal(String),
    Workspace { workspace: bool },
}

#[derive(Deserialize)]
struct DepTableSpec {
    path: Option<String>,
    package: Option<String>,
    workspace: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DepSpec {
    Version(String),
    Table(DepTableSpec),
}

#[derive(Default, Deserialize)]
struct DepTables {
    #[serde(default)]
    dependencies: HashMap<String, DepSpec>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: HashMap<String, DepSpec>,
    #[serde(default, rename = "build-dependencies")]
    build_dependencies: HashMap<String, DepSpec>,
}

#[derive(Deserialize)]
struct RootCargoManifest {
    package: Option<IgnoredAny>,
    patch: Option<IgnoredAny>,
    replace: Option<IgnoredAny>,
    workspace: Option<RootWorkspaceSection>,
}

#[derive(Deserialize)]
struct RootWorkspacePackage {
    version: Option<String>,
}

#[derive(Deserialize)]
struct RootWorkspaceSection {
    members: Option<Vec<String>>,
    #[serde(default)]
    exclude: Vec<String>,
    package: Option<RootWorkspacePackage>,
    #[serde(default)]
    dependencies: HashMap<String, DepSpec>,
}

#[derive(Deserialize)]
struct MemberCargoManifest {
    workspace: Option<IgnoredAny>,
    package: Option<MemberPackageSection>,
    #[serde(flatten)]
    deps: DepTables,
    #[serde(default)]
    target: HashMap<String, DepTables>,
}

#[derive(Deserialize)]
struct MemberPackageSection {
    name: Option<String>,
    version: Option<VersionSpec>,
    workspace: Option<IgnoredAny>,
}

enum WsDepPath {
    NonPath,
    Path(PathBuf),
    Invalid,
}

struct WsDepInfo {
    path_target: WsDepPath,
    package_name: Option<String>,
}

struct DirectWorkspacePlan {
    ws_version: Option<String>,
    members: Vec<(String, PathBuf)>,
    known_members: HashSet<PathBuf>,
    ws_deps: HashMap<String, WsDepInfo>,
}

struct DiscoveredCrate {
    name: String,
    version: String,
    workspace_deps: Vec<String>,
    readme_lead: String,
    jobs: Vec<FileScanJob>,
}

enum MemberLoadOutcome {
    Fallback,
    Err(String),
    Skipped(String),
    Included(DiscoveredCrate),
}

enum DirectLoadOutcome {
    Fallback,
    Err(String),
    Ready(Vec<DiscoveredCrate>),
}

fn crate_readme_lead(name: &str, crate_dir: &Path) -> String {
    if name == "hpm-cli" {
        String::from(
            "11-subcommand clap CLI binary and library (init, check, protocols, index, plan, simulate, diff, execute, status, serve, analyze).",
        )
    } else {
        extract_readme_lead(&crate_dir.join("README.md"))
    }
}

fn is_plain_relative_member(member: &str) -> bool {
    let mut comps = Path::new(member).components();
    !member.is_empty()
        && !member.contains(['*', '?', '[', ']', '{', '}', '\\'])
        && comps
            .next()
            .is_some_and(|c| matches!(c, Component::Normal(_)))
        && comps.all(|c| matches!(c, Component::Normal(_)))
}

fn member_may_match_exclude(member: &str, exclude: &[String]) -> bool {
    exclude.iter().any(|pat| {
        let prefix = pat.strip_suffix("/*").unwrap_or(pat.as_str());
        prefix.contains(['*', '?', '[', ']', '{', '}'])
            || member == prefix
            || member
                .strip_prefix(prefix)
                .is_some_and(|r| r.starts_with('/'))
    })
}

fn resolve_dep_path(base_dir: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() {
        return None;
    }
    let candidate = base_dir.join(rel);
    if Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        Some(candidate)
    } else {
        fs::canonicalize(candidate).ok()
    }
}

fn resolve_member_dir_no_symlinks(canon_root: &Path, member: &str) -> Option<PathBuf> {
    let mut cur = canon_root.to_path_buf();
    for comp in Path::new(member).components() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    }
    Some(cur)
}

fn validate_dep_tables(
    tables: &DepTables,
    member_dir: &Path,
    known_members: &HashSet<PathBuf>,
    ws_deps: &HashMap<String, WsDepInfo>,
) -> bool {
    [
        &tables.dependencies,
        &tables.dev_dependencies,
        &tables.build_dependencies,
    ]
    .into_iter()
    .flat_map(HashMap::iter)
    .all(|(dep_key, spec)| match spec {
        DepSpec::Version(v) => !v.is_empty(),
        DepSpec::Table(tbl) => {
            if let Some(rel) = tbl.path.as_deref()
                && !resolve_dep_path(member_dir, rel).is_some_and(|p| known_members.contains(&p))
            {
                return false;
            }
            match tbl.workspace {
                None => true,
                Some(false) => false,
                Some(true) => match ws_deps.get(dep_key).map(|info| &info.path_target) {
                    Some(WsDepPath::NonPath) => true,
                    Some(WsDepPath::Path(p)) => known_members.contains(p),
                    Some(WsDepPath::Invalid) | None => false,
                },
            }
        }
    })
}

fn collect_normal_hpm_deps(
    deps: &HashMap<String, DepSpec>,
    ws_deps: &HashMap<String, WsDepInfo>,
    out: &mut Vec<String>,
) -> bool {
    for (dep_key, spec) in deps {
        let pkg_name = match spec {
            DepSpec::Version(_) => dep_key.as_str(),
            DepSpec::Table(tbl) => match tbl.package.as_deref() {
                Some(pkg) => pkg,
                None if tbl.workspace == Some(true) => {
                    let Some(info) = ws_deps.get(dep_key) else {
                        return false;
                    };
                    info.package_name.as_deref().unwrap_or(dep_key.as_str())
                }
                None => dep_key.as_str(),
            },
        };
        if pkg_name.starts_with("hpm-") {
            out.push(pkg_name.to_owned());
        }
    }
    true
}

fn parse_direct_workspace_plan(workspace_root: &Path) -> Option<DirectWorkspacePlan> {
    let canon_root = fs::canonicalize(workspace_root).ok()?;
    let root_path = canon_root.join("Cargo.toml");
    let root_meta = fs::symlink_metadata(&root_path).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.is_file() {
        return None;
    }
    let root_manifest: RootCargoManifest =
        toml::from_str(&fs::read_to_string(&root_path).ok()?).ok()?;
    if root_manifest.package.is_some()
        || root_manifest.patch.is_some()
        || root_manifest.replace.is_some()
    {
        return None;
    }
    let workspace = root_manifest.workspace?;
    let raw_members = workspace.members?;
    if raw_members.is_empty() {
        return None;
    }

    let mut members = Vec::with_capacity(raw_members.len());
    let mut known_members = HashSet::with_capacity(raw_members.len());
    for member in raw_members {
        if !is_plain_relative_member(&member)
            || member_may_match_exclude(&member, &workspace.exclude)
        {
            return None;
        }
        let dir = resolve_member_dir_no_symlinks(&canon_root, &member)?;
        if !known_members.insert(dir.clone()) {
            return None;
        }
        members.push((member, dir));
    }

    let ws_deps = workspace
        .dependencies
        .into_iter()
        .map(|(dep_key, spec)| {
            let info = match spec {
                DepSpec::Version(_) => WsDepInfo {
                    path_target: WsDepPath::NonPath,
                    package_name: None,
                },
                DepSpec::Table(tbl) => WsDepInfo {
                    path_target: tbl.path.as_deref().map_or(WsDepPath::NonPath, |rel| {
                        resolve_dep_path(&canon_root, rel)
                            .map_or(WsDepPath::Invalid, WsDepPath::Path)
                    }),
                    package_name: tbl.package,
                },
            };
            (dep_key, info)
        })
        .collect();

    Some(DirectWorkspacePlan {
        ws_version: workspace.package.and_then(|p| p.version),
        members,
        known_members,
        ws_deps,
    })
}

fn load_single_member_direct(
    rel_member: &str,
    dir: &Path,
    plan: &DirectWorkspacePlan,
) -> MemberLoadOutcome {
    let manifest_path = dir.join("Cargo.toml");
    let Some(parsed) = fs::symlink_metadata(&manifest_path)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .and_then(|_| fs::read_to_string(&manifest_path).ok())
        .and_then(|raw| toml::from_str::<MemberCargoManifest>(&raw).ok())
    else {
        return MemberLoadOutcome::Fallback;
    };
    let Some(pkg) = parsed
        .package
        .filter(|p| parsed.workspace.is_none() && p.workspace.is_none())
    else {
        return MemberLoadOutcome::Fallback;
    };
    let Some(name) = pkg.name.filter(|n| !n.is_empty()) else {
        return MemberLoadOutcome::Fallback;
    };
    if !validate_dep_tables(&parsed.deps, dir, &plan.known_members, &plan.ws_deps)
        || parsed
            .target
            .values()
            .any(|tgt| !validate_dep_tables(tgt, dir, &plan.known_members, &plan.ws_deps))
    {
        return MemberLoadOutcome::Fallback;
    }
    let rel_path = Path::new(rel_member);
    if !rel_path.starts_with("crates") && !rel_path.starts_with("bins/hpm-cli") {
        return MemberLoadOutcome::Skipped(name);
    }
    let version = match pkg.version {
        Some(VersionSpec::Literal(v)) => v,
        Some(VersionSpec::Workspace { workspace: true }) => match plan.ws_version.as_ref() {
            Some(v) => v.clone(),
            None => return MemberLoadOutcome::Fallback,
        },
        Some(VersionSpec::Workspace { workspace: false }) | None => {
            return MemberLoadOutcome::Fallback;
        }
    };
    let mut workspace_deps = Vec::new();
    if !collect_normal_hpm_deps(
        &parsed.deps.dependencies,
        &plan.ws_deps,
        &mut workspace_deps,
    ) || parsed
        .target
        .values()
        .any(|tgt| !collect_normal_hpm_deps(&tgt.dependencies, &plan.ws_deps, &mut workspace_deps))
    {
        return MemberLoadOutcome::Fallback;
    }
    workspace_deps.sort();
    workspace_deps.dedup();
    let mut jobs = Vec::new();
    if let Err(e) = collect_crate_scan_jobs(&dir.join("src"), &mut jobs) {
        return MemberLoadOutcome::Err(e);
    }
    MemberLoadOutcome::Included(DiscoveredCrate {
        readme_lead: crate_readme_lead(&name, dir),
        name,
        version,
        workspace_deps,
        jobs,
    })
}

/// Parallel zero-subprocess loader for standard virtual Cargo workspaces. Falls back transparently
/// to `cargo metadata --format-version 1 --no-deps --locked` on any glob, non-virtual layout,
/// out-of-member path dependency, symlink manifest, or parse edge case.
fn discover_workspace_crates_direct(workspace_root: &Path) -> DirectLoadOutcome {
    let Some(plan) = parse_direct_workspace_plan(workspace_root) else {
        return DirectLoadOutcome::Fallback;
    };
    let members = plan.members.as_slice();
    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(6)
        .min(members.len().max(1));
    let next_idx = AtomicUsize::new(0);

    let run_worker = || {
        let mut local = Vec::new();
        while let Some((rel, dir)) = members.get(next_idx.fetch_add(1, Ordering::Relaxed)) {
            local.push(load_single_member_direct(rel, dir, &plan));
        }
        local
    };

    let batches = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 0..workers.saturating_sub(1) {
            if let Ok(handle) = thread::Builder::new().spawn_scoped(scope, run_worker) {
                handles.push(handle);
            }
        }
        let mut out = Vec::with_capacity(handles.len().saturating_add(1));
        out.push(run_worker());
        for handle in handles {
            out.push(handle.join().unwrap_or_else(|_| {
                vec![MemberLoadOutcome::Err(String::from(
                    "crates manifest worker panicked",
                ))]
            }));
        }
        out
    });

    let mut seen_names = HashSet::with_capacity(members.len());
    let mut discovered = Vec::with_capacity(members.len());
    for item in batches.into_iter().flatten() {
        match item {
            MemberLoadOutcome::Fallback => return DirectLoadOutcome::Fallback,
            MemberLoadOutcome::Err(e) => return DirectLoadOutcome::Err(e),
            MemberLoadOutcome::Skipped(name) => {
                if !seen_names.insert(name) {
                    return DirectLoadOutcome::Fallback;
                }
            }
            MemberLoadOutcome::Included(krate) => {
                if !seen_names.insert(krate.name.clone()) {
                    return DirectLoadOutcome::Fallback;
                }
                discovered.push(krate);
            }
        }
    }
    discovered.sort_by(|a, b| a.name.cmp(&b.name));
    DirectLoadOutcome::Ready(discovered)
}

fn discover_workspace_crates_via_cargo(
    workspace_root: &Path,
) -> Result<Vec<DiscoveredCrate>, String> {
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

    let mut discovered = Vec::new();
    for pkg in packages {
        let (Some(name), Some(manifest_path)) = (
            pkg.get("name").and_then(Value::as_str),
            pkg.get("manifest_path").and_then(Value::as_str),
        ) else {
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
        let mut jobs = Vec::new();
        collect_crate_scan_jobs(&crate_dir.join("src"), &mut jobs)?;

        discovered.push(DiscoveredCrate {
            readme_lead: crate_readme_lead(name, crate_dir),
            name: name.to_owned(),
            version,
            workspace_deps: ws_deps,
            jobs,
        });
    }
    Ok(discovered)
}

pub(super) fn generate(
    workspace_root: &Path,
    files: &mut GeneratedFiles,
) -> Result<Vec<String>, String> {
    let mut discovered = match discover_workspace_crates_direct(workspace_root) {
        DirectLoadOutcome::Ready(items) => items,
        DirectLoadOutcome::Err(e) => return Err(e),
        DirectLoadOutcome::Fallback => discover_workspace_crates_via_cargo(workspace_root)?,
    };

    let mut all_jobs: Vec<FileScanJob> = Vec::with_capacity(512);
    let mut job_counts: Vec<usize> = Vec::with_capacity(discovered.len());
    for item in &mut discovered {
        job_counts.push(item.jobs.len());
        all_jobs.append(&mut item.jobs);
    }

    let mut parsed_iter = scan_file_jobs_parallel(&all_jobs)?.into_iter();
    let mut crates: BTreeMap<String, CrateSummary> = BTreeMap::new();
    for (item, job_count) in discovered.into_iter().zip(job_counts) {
        let mut api = PublicApi::default();
        for file_api in parsed_iter.by_ref().take(job_count) {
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

    let (example_imports, sdk_snippets) = collect_example_imports_and_snippets(workspace_root)?;
    let example_headings = rust_sdk_example_headings(workspace_root)?;

    let mut total_pub_traits = 0usize;
    let mut crate_names = Vec::with_capacity(crates.len());

    for summary in crates.values() {
        total_pub_traits = total_pub_traits.saturating_add(summary.api.traits.len());
        crate_names.push(summary.name.clone());

        let start = api_start(summary, example_imports.get(&summary.rustdoc_ident));
        emit_crate_mdx(summary, &start, &example_headings, files);
    }

    let index_json = encode_crates_index_json(&crates, total_pub_traits)?;
    files.insert(
        String::from("docs/public/data/crates-index.json"),
        index_json,
    );

    check_crate_layers(&crates)?;
    emit_crates_index_mdx(&crates, files);
    for (key, body) in sdk_snippets {
        files.insert(key, body);
    }
    Ok(crate_names)
}

#[inline]
fn push_json_str(out: &mut String, s: &str) -> Result<(), String> {
    if !s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push('"');
        out.push_str(s);
        out.push('"');
        return Ok(());
    }
    let escaped =
        serde_json::to_string(s).map_err(|e| format!("failed encoding crates-index.json: {e}"))?;
    out.push_str(&escaped);
    Ok(())
}

fn push_json_str_list<'a>(
    out: &mut String,
    items: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    let mut iter = items.peekable();
    if iter.peek().is_none() {
        out.push_str("[]");
        return Ok(());
    }
    out.push_str("[\n");
    for (idx, item) in iter.enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str("        ");
        push_json_str(out, item)?;
    }
    out.push_str("\n      ]");
    Ok(())
}

fn encode_crates_index_json(
    crates: &BTreeMap<String, CrateSummary>,
    total_pub_traits: usize,
) -> Result<String, String> {
    let mut out = String::with_capacity(crates.len().saturating_mul(1024).saturating_add(256));
    let _ = write!(
        out,
        "{{\n  \"crate_count\": {},\n  \"crates\": ",
        crates.len()
    );
    if crates.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for (idx, summary) in crates.values().enumerate() {
            if idx > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"key_enums\": ");
            push_json_str_list(
                &mut out,
                summary.api.enums.iter().take(10).map(String::as_str),
            )?;
            out.push_str(",\n      \"key_functions\": ");
            push_json_str_list(
                &mut out,
                summary.api.fns.iter().take(12).map(String::as_str),
            )?;
            out.push_str(",\n      \"key_structs\": ");
            push_json_str_list(
                &mut out,
                summary.api.structs.iter().take(12).map(String::as_str),
            )?;
            out.push_str(",\n      \"name\": ");
            push_json_str(&mut out, &summary.name)?;
            let _ = write!(
                out,
                ",\n      \"public_api_counts\": {{\n        \"consts\": {},\n        \"enums\": {},\n        \"functions\": {},\n        \"structs\": {},\n        \"traits\": {},\n        \"type_aliases\": {}\n      }},\n      \"rustdoc_path\": ",
                summary.api.consts.len(),
                summary.api.enums.len(),
                summary.api.fns.len(),
                summary.api.structs.len(),
                summary.api.traits.len(),
                summary.api.types.len(),
            );
            if summary.excluded_from_rustdoc {
                out.push_str("null");
            } else {
                out.push_str("\"/rustdoc/");
                out.push_str(&summary.rustdoc_ident);
                out.push_str("/index.html\"");
            }
            out.push_str(",\n      \"summary\": ");
            push_json_str(&mut out, &summary.readme_lead)?;
            out.push_str(",\n      \"version\": ");
            push_json_str(&mut out, &summary.version)?;
            out.push_str(",\n      \"workspace_deps\": ");
            push_json_str_list(&mut out, summary.workspace_deps.iter().map(String::as_str))?;
            out.push_str("\n    }");
        }
        out.push_str("\n  ],\n");
    }
    let _ = write!(
        out,
        "  \"first_party_pub_traits\": {total_pub_traits},\n  \"schema_version\": "
    );
    push_json_str(&mut out, hpm_domain::SCHEMA_VERSION)?;
    out.push_str("\n}\n");
    Ok(out)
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

type ExampleImportsAndSnippets = (BTreeMap<String, ExampleImports>, Vec<(String, String)>);

/// Reads each Rust SDK example file once to both extract its guide snippet and collect its `use`
/// imports keyed by crate Rustdoc ident.
fn collect_example_imports_and_snippets(
    workspace_root: &Path,
) -> Result<ExampleImportsAndSnippets, String> {
    let mut imports: BTreeMap<String, ExampleImports> = BTreeMap::new();
    let mut snippets = Vec::with_capacity(SDK_EXAMPLES.len());
    for (filename, region) in SDK_EXAMPLES {
        let path = workspace_root.join("examples/rust/src").join(filename);
        let src = fs::read_to_string(&path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        let start_marker = format!("// #region {region}");
        let end_marker = format!("// #endregion {region}");
        let mut inside = false;
        let mut extracted = String::new();
        for line in src.lines() {
            let trimmed = line.trim();
            if !inside && trimmed == start_marker {
                inside = true;
            } else if inside && trimmed == end_marker {
                break;
            } else if inside {
                extracted.push_str(line);
                extracted.push('\n');
            }
        }
        if extracted.trim().is_empty() {
            return Err(format!("missing region `{region}` in {}", path.display()));
        }
        snippets.push((format!("docs/snippets/rust/{filename}"), extracted));
        let leaves = if let Some(fast) = collect_example_uses_fast(&src) {
            fast
        } else {
            let parsed = syn::parse_file(&src)
                .map_err(|e| format!("syn parse failed on {}: {e}", path.display()))?;
            let mut collector = UseCollector::default();
            collector.visit_file(&parsed);
            collector.leaves
        };
        for (item_path, name) in leaves {
            if let Some((crate_ident, module)) = item_path.split_first() {
                imports
                    .entry(crate_ident.clone())
                    .or_default()
                    .items
                    .entry(name)
                    .or_insert_with(|| (module.to_vec(), BTreeSet::new()))
                    .1
                    .insert(filename);
            }
        }
    }
    Ok((imports, snippets))
}

/// Zero-`syn` collector for all `use` path leaves in an SDK example file; returns `None` to fall
/// back to `syn::parse_file` on any ambiguous or macro-adjacent form.
fn collect_example_uses_fast(src: &str) -> Option<Vec<(Vec<String>, String)>> {
    let mut lex = RustLexer::new(src);
    let mut leaves = Vec::new();
    let mut prev_ident = false;
    let mut prev_sep = false;
    let mut prefix = Vec::new();
    while let Some((_, _, tok)) = lex.next_token().ok()? {
        match tok {
            LexTok::Punct(b'!') if prev_ident => {
                if let Some((_, _, LexTok::Punct(open @ (b'(' | b'[' | b'{')))) =
                    lex.peek_token().ok()?
                {
                    let _ = lex.next_token().ok()?;
                    let _ = lex.skip_balanced_group(open).ok()?;
                }
                prev_ident = false;
                prev_sep = false;
            }
            LexTok::Ident("use") if !prev_sep => {
                if matches!(lex.peek_token().ok()?, Some((_, _, LexTok::Punct(b':')))) {
                    let _ = lex.next_token().ok()?;
                    if !matches!(lex.next_token().ok()?, Some((_, _, LexTok::Punct(b':')))) {
                        return None;
                    }
                }
                prefix.clear();
                parse_use_tree(&mut lex, &mut prefix, &mut UseSink::Example(&mut leaves)).ok()?;
                if !matches!(lex.next_token().ok()?, Some((_, _, LexTok::Punct(b';')))) {
                    return None;
                }
                prev_ident = false;
                prev_sep = false;
            }
            LexTok::Ident(_) => {
                prev_ident = true;
                prev_sep = false;
            }
            LexTok::Punct(b'.' | b':') => {
                prev_ident = false;
                prev_sep = true;
            }
            _ => {
                prev_ident = false;
                prev_sep = false;
            }
        }
    }
    Some(leaves)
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

fn scan_file_raw_syn(
    src: &str,
    module_path: Vec<String>,
    path: &Path,
) -> Result<PublicApi, String> {
    let parsed =
        syn::parse_file(src).map_err(|e| format!("syn parse failed on {}: {e}", path.display()))?;
    let mut api = PublicApi {
        current_module: module_path,
        ..PublicApi::default()
    };
    api.visit_file(&parsed);
    api.current_module.clear();
    Ok(api)
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

#[inline]
const fn swar_eq_mask(word: u64, byte: u8) -> u64 {
    let x = word ^ u64::from_le_bytes([byte; 8]);
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
fn first_lane(mask: u64) -> usize {
    usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0)
}

#[inline]
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let (chunks, tail) = haystack.as_chunks::<16>();
    for (
        ci,
        &[
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
        ],
    ) in chunks.iter().enumerate()
    {
        let w0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let m0 = swar_eq_mask(w0, needle);
        if m0 != 0 {
            return Some(ci.saturating_mul(16).saturating_add(first_lane(m0)));
        }
        let w1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
        let m1 = swar_eq_mask(w1, needle);
        if m1 != 0 {
            return Some(
                ci.saturating_mul(16)
                    .saturating_add(8)
                    .saturating_add(first_lane(m1)),
            );
        }
    }
    let base = chunks.len().saturating_mul(16);
    tail.iter()
        .position(|&byte| byte == needle)
        .map(|j| base.saturating_add(j))
}

#[inline]
fn find_either_byte_swar(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    let (chunks, tail) = haystack.as_chunks::<8>();
    for (ci, &arr) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(arr);
        let m = swar_eq_mask(word, a) | swar_eq_mask(word, b);
        if m != 0 {
            return Some(ci.saturating_mul(8).saturating_add(first_lane(m)));
        }
    }
    let base = chunks.len().saturating_mul(8);
    tail.iter()
        .position(|&byte| byte == a || byte == b)
        .map(|j| base.saturating_add(j))
}

/// True when `pos` is immediately preceded by a standalone `r#` raw-identifier prefix within
/// `bytes[code_run_start..]`.
#[inline]
fn has_raw_ident_prefix(bytes: &[u8], code_run_start: usize, pos: usize) -> bool {
    let Some(r_pos) = pos.checked_sub(2) else {
        return false;
    };
    r_pos >= code_run_start
        && bytes.get(r_pos..pos) == Some(b"r#")
        && (r_pos == code_run_start
            || !bytes
                .get(r_pos.saturating_sub(1))
                .copied()
                .is_some_and(RustLexer::is_ident_continue))
}

/// Returns `Some(hashes)` if `"` at `quote_pos` opens a Rust raw string (`r"`, `r#"..."#`,
/// `br#"..."#`, `cr#"..."#`) within the unquoted code run `bytes[code_run_start..]`.
#[inline]
fn raw_string_hashes_before_quote(
    bytes: &[u8],
    code_run_start: usize,
    quote_pos: usize,
) -> Option<usize> {
    let mut q = quote_pos;
    while q > code_run_start && bytes.get(q.saturating_sub(1)) == Some(&b'#') {
        q = q.saturating_sub(1);
    }
    let hashes = quote_pos.saturating_sub(q);
    let r_pos = q.checked_sub(1)?;
    if r_pos < code_run_start || bytes.get(r_pos) != Some(&b'r') {
        return None;
    }
    if r_pos == code_run_start {
        return Some(hashes);
    }
    let prev = bytes.get(r_pos.saturating_sub(1)).copied().unwrap_or(0);
    if !RustLexer::is_ident_continue(prev) {
        if has_raw_ident_prefix(bytes, code_run_start, r_pos) {
            return None;
        }
        return Some(hashes);
    }
    if matches!(prev, b'b' | b'c') {
        let bc_pos = r_pos.saturating_sub(1);
        if bc_pos == code_run_start {
            return Some(hashes);
        }
        if !bytes
            .get(bc_pos.saturating_sub(1))
            .copied()
            .is_some_and(RustLexer::is_ident_continue)
            && !has_raw_ident_prefix(bytes, code_run_start, bc_pos)
        {
            return Some(hashes);
        }
    }
    None
}

/// Reads `file` into a reusable byte buffer, pre-sizing once from `size_hint` when known.
fn read_file_bytes<'a>(
    file: &Path,
    size_hint: u64,
    buf: &'a mut Vec<u8>,
) -> Result<&'a str, String> {
    let mut f = File::open(file).map_err(|e| format!("failed reading {}: {e}", file.display()))?;
    let wanted = usize::try_from(size_hint)
        .ok()
        .map_or(64 * 1024, |n| n.saturating_add(1).max(64 * 1024));
    if buf.len() < wanted {
        buf.resize(wanted, 0);
    }
    let mut used = 0usize;
    loop {
        if used == buf.len() {
            let target = f
                .metadata()
                .ok()
                .and_then(|m| usize::try_from(m.len()).ok())
                .map(|len| len.saturating_add(1))
                .filter(|&len| len > buf.len())
                .unwrap_or_else(|| buf.len().saturating_add(64 * 1024));
            buf.resize(target, 0);
        }
        let Some(dst) = buf.get_mut(used..) else {
            return Err(format!("buffer slice error reading {}", file.display()));
        };
        match f.read(dst) {
            Ok(0) => break,
            Ok(n) => used = used.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("failed reading {}: {e}", file.display())),
        }
    }
    let slice = buf.get(..used).unwrap_or_default();
    std::str::from_utf8(slice).map_err(|e| format!("failed reading {}: {e}", file.display()))
}

fn scan_file_with_buf(
    path: &Path,
    module_path: &[String],
    size_hint: u64,
    buf: &mut Vec<u8>,
) -> Result<PublicApi, String> {
    let src = read_file_bytes(path, size_hint, buf)?;
    if let Some(api) = scan_source_fast(src, module_path) {
        return Ok(api);
    }
    scan_file_raw_syn(src, module_path.to_vec(), path)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NestedCheck {
    Check,
    Skip,
}

/// Token slice yielded by the zero-`unsafe` O(N) Rust lexical scanner.
#[derive(Clone, Copy)]
enum LexTok<'a> {
    Ident(&'a str),
    Punct(u8),
    Str,
    Other,
}

struct RustLexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RustLexer<'a> {
    fn new(src: &'a str) -> Self {
        let mut pos: usize = 0;
        let bytes = src.as_bytes();
        // Skip UTF-8 BOM if present.
        if bytes.get(0..3) == Some(&[0xEF, 0xBB, 0xBF]) {
            pos = 3;
        }
        // Skip optional Unix shebang line (`#!` not followed by `[`).
        if bytes.get(pos..pos.saturating_add(2)) == Some(b"#!")
            && bytes.get(pos.saturating_add(2)) != Some(&b'[')
        {
            pos = pos.saturating_add(2);
            while let Some(&b) = bytes.get(pos) {
                pos = pos.saturating_add(1);
                if b == b'\n' {
                    break;
                }
            }
        }
        Self { src, bytes, pos }
    }

    fn subslice(src: &'a str, start: usize, end: usize) -> Option<Self> {
        let slice = src.get(start..end)?;
        Some(Self {
            src: slice,
            bytes: slice.as_bytes(),
            pos: 0,
        })
    }

    fn peek_byte(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos.saturating_add(offset)).copied()
    }

    const fn is_ident_start(b: u8) -> bool {
        b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
    }

    const fn is_ident_continue(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
    }

    fn skip_block_comment(&mut self) -> bool {
        // Assumes `self.bytes[self.pos..self.pos + 2] == b"/*"`.
        self.pos = self.pos.saturating_add(2);
        let mut depth = 1usize;
        while depth > 0 {
            let Some(rest) = self.bytes.get(self.pos..) else {
                return false;
            };
            let Some(rel) = find_either_byte_swar(rest, b'*', b'/') else {
                return false;
            };
            self.pos = self.pos.saturating_add(rel);
            let b0 = self.peek_byte(0);
            let b1 = self.peek_byte(1);
            if b0 == Some(b'/') && b1 == Some(b'*') {
                depth = depth.saturating_add(1);
                self.pos = self.pos.saturating_add(2);
            } else if b0 == Some(b'*') && b1 == Some(b'/') {
                depth = depth.saturating_sub(1);
                self.pos = self.pos.saturating_add(2);
            } else {
                self.pos = self.pos.saturating_add(1);
            }
        }
        true
    }

    fn skip_ws_and_comments(&mut self) -> bool {
        loop {
            while self
                .bytes
                .get(self.pos)
                .is_some_and(u8::is_ascii_whitespace)
            {
                self.pos = self.pos.saturating_add(1);
            }
            if self.peek_byte(0) == Some(b'/')
                && let Some(res) = self.try_skip_comment()
            {
                if res.is_err() {
                    return false;
                }
                continue;
            }
            return true;
        }
    }

    fn skip_quoted_string(&mut self) -> bool {
        // Assumes `self.bytes[self.pos] == b'"'`.
        self.pos = self.pos.saturating_add(1);
        while let Some(rest) = self.bytes.get(self.pos..) {
            let Some(rel) = find_either_byte_swar(rest, b'"', b'\\') else {
                return false;
            };
            self.pos = self.pos.saturating_add(rel);
            let hit = self.peek_byte(0);
            self.pos = self.pos.saturating_add(1);
            if hit == Some(b'\\') {
                if self.pos >= self.bytes.len() {
                    return false;
                }
                self.pos = self.pos.saturating_add(1);
            } else {
                return true;
            }
        }
        false
    }

    fn skip_raw_string_body(&mut self, hashes: usize) -> bool {
        // Assumes `self.bytes[self.pos] == b'"'`.
        let mut p = self.pos.saturating_add(1);
        while let Some(rest) = self.bytes.get(p..) {
            let Some(rel) = find_byte_swar(rest, b'"') else {
                return false;
            };
            p = p.saturating_add(rel).saturating_add(1);
            let mut matched = 0usize;
            while matched < hashes && self.bytes.get(p.saturating_add(matched)) == Some(&b'#') {
                matched = matched.saturating_add(1);
            }
            if matched == hashes {
                self.pos = p.saturating_add(hashes);
                return true;
            }
        }
        false
    }

    #[inline]
    fn skip_string_at_quote(&mut self, code_run_start: usize) -> bool {
        if let Some(hashes) = raw_string_hashes_before_quote(self.bytes, code_run_start, self.pos) {
            self.skip_raw_string_body(hashes)
        } else {
            self.skip_quoted_string()
        }
    }

    fn try_skip_raw_string(&mut self, prefix_len: usize) -> Option<bool> {
        let mut p = self.pos.saturating_add(prefix_len);
        let mut hashes = 0usize;
        while self.bytes.get(p) == Some(&b'#') {
            hashes = hashes.saturating_add(1);
            p = p.saturating_add(1);
        }
        if self.bytes.get(p) != Some(&b'"') {
            return None;
        }
        self.pos = p;
        Some(self.skip_raw_string_body(hashes))
    }

    fn skip_char_or_lifetime(&mut self) -> bool {
        // Assumes `self.bytes[self.pos] == b'\''`.
        self.pos = self.pos.saturating_add(1);
        let Some(&first) = self.bytes.get(self.pos) else {
            return false;
        };
        if first == b'\\' {
            // Skip `\` and the immediately escaped byte (handles `'\''` and `'\\'`) before
            // scanning to the closing `'`.
            self.pos = self.pos.saturating_add(2);
            while let Some(&b) = self.bytes.get(self.pos) {
                self.pos = self.pos.saturating_add(1);
                if b == b'\'' {
                    return true;
                }
            }
            return false;
        }
        // Check if this is a single-scalar character literal `'x'` (ASCII fast path avoids UTF-8 decode).
        if first < 0x80 {
            if self.bytes.get(self.pos.saturating_add(1)) == Some(&b'\'') {
                self.pos = self.pos.saturating_add(2);
                return true;
            }
        } else if let Some(rest) = self.src.get(self.pos..)
            && let Some(ch) = rest.chars().next()
        {
            let ch_len = ch.len_utf8();
            if self.bytes.get(self.pos.saturating_add(ch_len)) == Some(&b'\'') {
                self.pos = self.pos.saturating_add(ch_len).saturating_add(1);
                return true;
            }
        }
        // Otherwise it is a lifetime (`'a`, `'static`, `'_`, or raw `'r#ident`).
        if self.bytes.get(self.pos..self.pos.saturating_add(2)) == Some(b"r#") {
            self.pos = self.pos.saturating_add(2);
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if Self::is_ident_continue(b) {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        true
    }

    /// Advances and returns `(token_start, token_end, token)`. Returns `Ok(None)` at EOF,
    /// `Err(())` on unclosed string/comment.
    fn next_token(&mut self) -> Result<Option<(usize, usize, LexTok<'a>)>, ()> {
        if !self.skip_ws_and_comments() {
            return Err(());
        }
        let start = self.pos;
        let Some(&b) = self.bytes.get(start) else {
            return Ok(None);
        };

        if b == b'"' {
            if !self.skip_quoted_string() {
                return Err(());
            }
            return Ok(Some((start, self.pos, LexTok::Str)));
        }
        if b == b'\'' {
            if !self.skip_char_or_lifetime() {
                return Err(());
            }
            return Ok(Some((start, self.pos, LexTok::Other)));
        }

        // Byte / C / raw string prefixes and raw identifiers (`r#ident`).
        if (b == b'b' || b == b'c') && self.peek_byte(1) == Some(b'"') {
            self.pos = start.saturating_add(1);
            if !self.skip_quoted_string() {
                return Err(());
            }
            return Ok(Some((start, self.pos, LexTok::Str)));
        }
        if b == b'b' && self.peek_byte(1) == Some(b'\'') {
            self.pos = start.saturating_add(1);
            if !self.skip_char_or_lifetime() {
                return Err(());
            }
            return Ok(Some((start, self.pos, LexTok::Other)));
        }
        if (b == b'b' || b == b'c')
            && self.peek_byte(1) == Some(b'r')
            && let Some(ok) = self.try_skip_raw_string(2)
        {
            return if ok {
                Ok(Some((start, self.pos, LexTok::Str)))
            } else {
                Err(())
            };
        }
        if b == b'r' {
            if let Some(ok) = self.try_skip_raw_string(1) {
                return if ok {
                    Ok(Some((start, self.pos, LexTok::Str)))
                } else {
                    Err(())
                };
            }
            if self.peek_byte(1) == Some(b'#')
                && self.peek_byte(2).is_some_and(Self::is_ident_start)
            {
                self.pos = start.saturating_add(2);
                while let Some(&c) = self.bytes.get(self.pos) {
                    if Self::is_ident_continue(c) {
                        self.pos = self.pos.saturating_add(1);
                    } else {
                        break;
                    }
                }
                let ident = self.src.get(start..self.pos).ok_or(())?;
                return Ok(Some((start, self.pos, LexTok::Ident(ident))));
            }
        }

        if Self::is_ident_start(b) {
            self.pos = start.saturating_add(1);
            while let Some(&c) = self.bytes.get(self.pos) {
                if Self::is_ident_continue(c) {
                    self.pos = self.pos.saturating_add(1);
                } else {
                    break;
                }
            }
            let ident = self.src.get(start..self.pos).ok_or(())?;
            return Ok(Some((start, self.pos, LexTok::Ident(ident))));
        }

        if b.is_ascii_digit() {
            self.pos = start.saturating_add(1);
            while let Some(&c) = self.bytes.get(self.pos) {
                if c.is_ascii_alphanumeric() || c == b'_' {
                    self.pos = self.pos.saturating_add(1);
                } else {
                    break;
                }
            }
            return Ok(Some((start, self.pos, LexTok::Other)));
        }

        self.pos = start.saturating_add(1);
        Ok(Some((start, self.pos, LexTok::Punct(b))))
    }

    fn peek_token(&self) -> Result<Option<(usize, usize, LexTok<'a>)>, ()> {
        let mut clone = Self {
            src: self.src,
            bytes: self.bytes,
            pos: self.pos,
        };
        clone.next_token()
    }

    /// If `b` begins a comment (`//`, `/*`), consumes it and returns `Some(Ok(()))` (or
    /// `Some(Err(()))` if unterminated). Returns `None` for a plain `/`.
    #[inline]
    fn try_skip_comment(&mut self) -> Option<Result<(), ()>> {
        match self.peek_byte(1) {
            Some(b'/') => {
                let body = self.pos.saturating_add(2);
                self.pos = self
                    .bytes
                    .get(body..)
                    .and_then(|rest| find_byte_swar(rest, b'\n'))
                    .map_or(self.bytes.len(), |rel| {
                        body.saturating_add(rel).saturating_add(1)
                    });
                Some(Ok(()))
            }
            Some(b'*') => Some(if self.skip_block_comment() {
                Ok(())
            } else {
                Err(())
            }),
            _ => None,
        }
    }

    /// Handles a `/`, `"`, or `'` hit at `abs` inside a SWAR scan. Returns `Ok(true)` when a
    /// comment/string/char was consumed (`self.pos` and `*code_run_start` advanced), `Ok(false)`
    /// for a lone `/` operator, and `Err(())` for unterminated comments/literals.
    #[inline]
    fn skip_comment_or_literal_at(
        &mut self,
        abs: usize,
        b: u8,
        code_run_start: &mut usize,
    ) -> Result<bool, ()> {
        match b {
            b'/' => {
                if !matches!(self.bytes.get(abs.saturating_add(1)), Some(b'/' | b'*')) {
                    return Ok(false);
                }
                self.pos = abs;
                if let Some(res) = self.try_skip_comment() {
                    res?;
                }
                *code_run_start = self.pos;
                Ok(true)
            }
            b'"' => {
                self.pos = abs;
                if !self.skip_string_at_quote(*code_run_start) {
                    return Err(());
                }
                *code_run_start = self.pos;
                Ok(true)
            }
            b'\'' => {
                self.pos = abs;
                if !self.skip_char_or_lifetime() {
                    return Err(());
                }
                *code_run_start = self.pos;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Skips a balanced group after its opening delimiter (`open`, e.g. `b'('`, `b'['`, `b'{'`)
    /// using inline 8-byte SWAR that drains delimiter hits within each word without restarting.
    fn skip_balanced_group(&mut self, open: u8) -> Result<(usize, usize), ()> {
        let close = match open {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            _ => return Err(()),
        };
        let inner_start = self.pos;
        let mut depth = 1usize;
        let mut code_run_start = self.pos;
        'outer: while let Some(rest) = self.bytes.get(self.pos..) {
            let base = self.pos;
            let (chunks, tail) = rest.as_chunks::<8>();
            for (ci, &arr) in chunks.iter().enumerate() {
                let word = u64::from_le_bytes(arr);
                let mut mask = swar_eq_mask(word, open)
                    | swar_eq_mask(word, close)
                    | swar_eq_mask(word, b'/')
                    | swar_eq_mask(word, b'"')
                    | swar_eq_mask(word, b'\'');
                if mask == 0 {
                    continue;
                }
                let chunk_pos = base.saturating_add(ci.saturating_mul(8));
                while mask != 0 {
                    let lane = first_lane(mask);
                    mask &= mask.wrapping_sub(1);
                    let b = arr.get(lane).copied().unwrap_or(0);
                    let abs = chunk_pos.saturating_add(lane);
                    if b == open {
                        depth = depth.saturating_add(1);
                    } else if b == close {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            self.pos = abs.saturating_add(1);
                            return Ok((inner_start, abs));
                        }
                    } else if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? {
                        continue 'outer;
                    }
                }
            }
            let tail_base = base.saturating_add(chunks.len().saturating_mul(8));
            for (j, &b) in tail.iter().enumerate() {
                let abs = tail_base.saturating_add(j);
                if b == open {
                    depth = depth.saturating_add(1);
                } else if b == close {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        self.pos = abs.saturating_add(1);
                        return Ok((inner_start, abs));
                    }
                } else if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? {
                    continue 'outer;
                }
            }
            return Err(());
        }
        Err(())
    }

    /// Checks whether a `pu`/`mo` bigram hit whose second byte is at `second_pos` is a standalone
    /// `pub` or `mod` keyword inside `self.bytes[code_run_start..]`.
    #[inline]
    fn is_pub_or_mod_at(&self, code_run_start: usize, second_pos: usize) -> bool {
        let Some(start) = second_pos.checked_sub(1) else {
            return false;
        };
        if start < code_run_start {
            return false;
        }
        let Some(word) = self.bytes.get(start..start.saturating_add(3)) else {
            return false;
        };
        if !matches!(word, b"pub" | b"mod") {
            return false;
        }
        let before_ok = start == code_run_start
            || (!self
                .bytes
                .get(start.saturating_sub(1))
                .copied()
                .is_some_and(Self::is_ident_continue)
                && !has_raw_ident_prefix(self.bytes, code_run_start, start));
        let after_ok = self
            .bytes
            .get(start.saturating_add(3))
            .copied()
            .is_none_or(|c| !Self::is_ident_continue(c));
        before_ok && after_ok
    }

    /// Scans a balanced `{ ... }` body (after the opening `{` has been consumed) using inline
    /// 8-byte SWAR without tracking `()`/`[]` (every nested `syn::Item` requires `{}`).
    /// Returns `Ok(true)` immediately on the first standalone `pub`/`mod` at
    /// `brace_depth >= min_nested_brace_depth` so the caller can fall back to `syn`.
    #[expect(
        clippy::too_many_lines,
        reason = "hot inline SWAR scanner split into no-keyword and keyword-checking loops"
    )]
    fn scan_braced_for_nested_items(&mut self, min_nested_brace_depth: usize) -> Result<bool, ()> {
        let mut brace_depth = 1usize;
        let mut code_run_start = self.pos;
        'outer: while let Some(rest) = self.bytes.get(self.pos..) {
            let base = self.pos;
            let (chunks, tail) = rest.as_chunks::<8>();
            if brace_depth < min_nested_brace_depth {
                for (ci, &arr) in chunks.iter().enumerate() {
                    let word = u64::from_le_bytes(arr);
                    let mut mask = swar_eq_mask(word, b'{')
                        | swar_eq_mask(word, b'}')
                        | swar_eq_mask(word, b'/')
                        | swar_eq_mask(word, b'"')
                        | swar_eq_mask(word, b'\'');
                    if mask == 0 {
                        continue;
                    }
                    let chunk_pos = base.saturating_add(ci.saturating_mul(8));
                    while mask != 0 {
                        let lane = first_lane(mask);
                        mask &= mask.wrapping_sub(1);
                        let b = arr.get(lane).copied().unwrap_or(0);
                        let abs = chunk_pos.saturating_add(lane);
                        if b == b'{' {
                            brace_depth = brace_depth.saturating_add(1);
                            if brace_depth >= min_nested_brace_depth {
                                self.pos = abs.saturating_add(1);
                                continue 'outer;
                            }
                        } else if b == b'}' {
                            brace_depth = brace_depth.saturating_sub(1);
                            if brace_depth == 0 {
                                self.pos = abs.saturating_add(1);
                                return Ok(false);
                            }
                        } else if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? {
                            continue 'outer;
                        }
                    }
                }
                let tail_base = base.saturating_add(chunks.len().saturating_mul(8));
                for (j, &b) in tail.iter().enumerate() {
                    let abs = tail_base.saturating_add(j);
                    if b == b'{' {
                        brace_depth = brace_depth.saturating_add(1);
                        if brace_depth >= min_nested_brace_depth {
                            self.pos = abs.saturating_add(1);
                            continue 'outer;
                        }
                    } else if b == b'}' {
                        brace_depth = brace_depth.saturating_sub(1);
                        if brace_depth == 0 {
                            self.pos = abs.saturating_add(1);
                            return Ok(false);
                        }
                    } else if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? {
                        continue 'outer;
                    }
                }
                return Err(());
            }

            let prev0 = if base > code_run_start {
                self.bytes.get(base.saturating_sub(1)).copied().unwrap_or(0)
            } else {
                0
            };
            let mut carry_p = u64::from(prev0 == b'p') << 7;
            let mut carry_m = u64::from(prev0 == b'm') << 7;
            for (ci, &arr) in chunks.iter().enumerate() {
                let word = u64::from_le_bytes(arr);
                let mp = swar_eq_mask(word, b'p');
                let mu = swar_eq_mask(word, b'u');
                let mm = swar_eq_mask(word, b'm');
                let mo = swar_eq_mask(word, b'o');
                let pm = (((mp << 8) | carry_p) & mu) | (((mm << 8) | carry_m) & mo);
                carry_p = mp >> 56;
                carry_m = mm >> 56;
                let mut mask = swar_eq_mask(word, b'{')
                    | swar_eq_mask(word, b'}')
                    | swar_eq_mask(word, b'/')
                    | swar_eq_mask(word, b'"')
                    | swar_eq_mask(word, b'\'')
                    | pm;
                if mask == 0 {
                    continue;
                }
                let chunk_pos = base.saturating_add(ci.saturating_mul(8));
                while mask != 0 {
                    let lane = first_lane(mask);
                    mask &= mask.wrapping_sub(1);
                    let b = arr.get(lane).copied().unwrap_or(0);
                    let abs = chunk_pos.saturating_add(lane);
                    if b == b'{' {
                        brace_depth = brace_depth.saturating_add(1);
                    } else if b == b'}' {
                        brace_depth = brace_depth.saturating_sub(1);
                        if brace_depth == 0 {
                            self.pos = abs.saturating_add(1);
                            return Ok(false);
                        }
                        if brace_depth < min_nested_brace_depth {
                            self.pos = abs.saturating_add(1);
                            continue 'outer;
                        }
                    } else if matches!(b, b'/' | b'"' | b'\'') {
                        if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? {
                            continue 'outer;
                        }
                    } else if self.is_pub_or_mod_at(code_run_start, abs) {
                        return Ok(true);
                    }
                }
            }
            let tail_base = base.saturating_add(chunks.len().saturating_mul(8));
            let mut prev = if carry_p != 0 {
                b'p'
            } else if carry_m != 0 {
                b'm'
            } else {
                0
            };
            for (j, &b) in tail.iter().enumerate() {
                let abs = tail_base.saturating_add(j);
                let prev_b = prev;
                prev = b;
                if b == b'{' {
                    brace_depth = brace_depth.saturating_add(1);
                } else if b == b'}' {
                    brace_depth = brace_depth.saturating_sub(1);
                    if brace_depth == 0 {
                        self.pos = abs.saturating_add(1);
                        return Ok(false);
                    }
                    if brace_depth < min_nested_brace_depth {
                        self.pos = abs.saturating_add(1);
                        continue 'outer;
                    }
                } else if matches!(b, b'/' | b'"' | b'\'') {
                    if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? {
                        continue 'outer;
                    }
                } else if ((prev_b == b'p' && b == b'u') || (prev_b == b'm' && b == b'o'))
                    && self.is_pub_or_mod_at(code_run_start, abs)
                {
                    return Ok(true);
                }
            }
            return Err(());
        }
        Err(())
    }

    /// Scans an item up to `;` at delimiter depth 0 (`body_depth = None`) or up to `;` / a
    /// `{ ... }` body (`body_depth = Some(min_nested_brace_depth)`) using inline 8-byte SWAR.
    #[expect(
        clippy::too_many_lines,
        reason = "hot inline SWAR scanner for item headers and semicolon-terminated items"
    )]
    fn scan_to_semi_or_body(
        &mut self,
        body_depth: Option<usize>,
        nested_check: NestedCheck,
    ) -> Result<(usize, bool), ()> {
        let check_nested = nested_check == NestedCheck::Check;
        let mut other_depth = 0usize;
        let mut code_run_start = self.pos;
        'outer: while let Some(rest) = self.bytes.get(self.pos..) {
            let base = self.pos;
            let (chunks, tail) = rest.as_chunks::<8>();
            for (ci, &arr) in chunks.iter().enumerate() {
                let word = u64::from_le_bytes(arr);
                let or20 = word | 0x2020_2020_2020_2020;
                let andfe = word & 0xFEFE_FEFE_FEFE_FEFE;
                let mut mask = swar_eq_mask(or20, b'{')
                    | swar_eq_mask(or20, b'}')
                    | swar_eq_mask(andfe, b'(')
                    | swar_eq_mask(word, b';')
                    | swar_eq_mask(word, b'/')
                    | swar_eq_mask(word, b'"')
                    | swar_eq_mask(word, b'\'');
                if mask == 0 {
                    continue;
                }
                let chunk_pos = base.saturating_add(ci.saturating_mul(8));
                while mask != 0 {
                    let lane = first_lane(mask);
                    mask &= mask.wrapping_sub(1);
                    let b = arr.get(lane).copied().unwrap_or(0);
                    let abs = chunk_pos.saturating_add(lane);
                    match b {
                        b';' if other_depth == 0 => {
                            self.pos = abs.saturating_add(1);
                            return Ok((self.pos, false));
                        }
                        b'{' => {
                            self.pos = abs.saturating_add(1);
                            if let Some(min_depth) = body_depth
                                && other_depth == 0
                            {
                                let nested = if check_nested {
                                    self.scan_braced_for_nested_items(min_depth)?
                                } else {
                                    let _ = self.skip_balanced_group(b'{')?;
                                    false
                                };
                                return Ok((self.pos, nested));
                            }
                            if check_nested {
                                if self.scan_braced_for_nested_items(1)? {
                                    return Ok((self.pos, true));
                                }
                            } else {
                                let _ = self.skip_balanced_group(b'{')?;
                            }
                            code_run_start = self.pos;
                            continue 'outer;
                        }
                        b'}' => return Err(()),
                        b'(' | b'[' => other_depth = other_depth.saturating_add(1),
                        b')' | b']' => {
                            if other_depth == 0 {
                                return Err(());
                            }
                            other_depth = other_depth.saturating_sub(1);
                        }
                        b'/' | b'"' | b'\''
                            if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? =>
                        {
                            continue 'outer;
                        }
                        _ => {}
                    }
                }
            }
            let tail_base = base.saturating_add(chunks.len().saturating_mul(8));
            for (j, &b) in tail.iter().enumerate() {
                let abs = tail_base.saturating_add(j);
                match b {
                    b';' if other_depth == 0 => {
                        self.pos = abs.saturating_add(1);
                        return Ok((self.pos, false));
                    }
                    b'{' => {
                        self.pos = abs.saturating_add(1);
                        if let Some(min_depth) = body_depth
                            && other_depth == 0
                        {
                            let nested = if check_nested {
                                self.scan_braced_for_nested_items(min_depth)?
                            } else {
                                let _ = self.skip_balanced_group(b'{')?;
                                false
                            };
                            return Ok((self.pos, nested));
                        }
                        if check_nested {
                            if self.scan_braced_for_nested_items(1)? {
                                return Ok((self.pos, true));
                            }
                        } else {
                            let _ = self.skip_balanced_group(b'{')?;
                        }
                        code_run_start = self.pos;
                        continue 'outer;
                    }
                    b'}' => return Err(()),
                    b'(' | b'[' => other_depth = other_depth.saturating_add(1),
                    b')' | b']' => {
                        if other_depth == 0 {
                            return Err(());
                        }
                        other_depth = other_depth.saturating_sub(1);
                    }
                    b'/' | b'"' | b'\''
                        if self.skip_comment_or_literal_at(abs, b, &mut code_run_start)? =>
                    {
                        continue 'outer;
                    }
                    _ => {}
                }
            }
            return Err(());
        }
        Err(())
    }

    fn scan_until_semicolon(&mut self, nested_check: NestedCheck) -> Result<(usize, bool), ()> {
        self.scan_to_semi_or_body(None, nested_check)
    }

    fn scan_header_and_body(
        &mut self,
        min_nested_brace_depth: usize,
        nested_check: NestedCheck,
    ) -> Result<bool, ()> {
        self.scan_to_semi_or_body(Some(min_nested_brace_depth), nested_check)
            .map(|(_, nested)| nested)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CfgAllMode {
    AllowAll,
    InnerOnly,
}

/// Checks whether the slice inside `#[...]` matches `has_cfg_test_attr` (`cfg(test)` or
/// `cfg(all(..., test, ...))`), handling comments and whitespace identically to `syn`.
fn attr_inner_is_cfg_test(src: &str, start: usize, end: usize) -> Result<bool, ()> {
    if let Some(&first) = src.as_bytes().get(start)
        && first != b'c'
        && first != b'/'
        && !first.is_ascii_whitespace()
    {
        return Ok(false);
    }
    let mut lex = RustLexer::subslice(src, start, end).ok_or(())?;
    let Some((_, _, LexTok::Ident("cfg"))) = lex.next_token()? else {
        return Ok(false);
    };
    let Some((_, _, LexTok::Punct(b'('))) = lex.next_token()? else {
        return Ok(false);
    };
    let (cfg_start, cfg_end) = lex.skip_balanced_group(b'(')?;
    // Must not have trailing tokens after `cfg(...)`.
    if lex.next_token()?.is_some() {
        return Ok(false);
    }
    meta_list_has_test(lex.src, cfg_start, cfg_end, CfgAllMode::AllowAll)
}

fn meta_list_has_test(src: &str, start: usize, end: usize, mode: CfgAllMode) -> Result<bool, ()> {
    let mut lex = RustLexer::subslice(src, start, end).ok_or(())?;
    while let Some((_, _, tok)) = lex.next_token()? {
        if matches!(tok, LexTok::Punct(b',')) {
            continue;
        }
        let LexTok::Ident(ident) = tok else {
            return Err(());
        };
        match lex.peek_token()? {
            None | Some((_, _, LexTok::Punct(b','))) => {
                if ident == "test" {
                    return Ok(true);
                }
                if lex.peek_token()?.is_some() {
                    let _ = lex.next_token()?;
                }
            }
            Some((_, _, LexTok::Punct(b'('))) => {
                let _ = lex.next_token()?;
                let (inner_s, inner_e) = lex.skip_balanced_group(b'(')?;
                if mode == CfgAllMode::AllowAll
                    && ident == "all"
                    && meta_list_has_test(lex.src, inner_s, inner_e, CfgAllMode::InnerOnly)?
                {
                    return Ok(true);
                }
            }
            Some((_, _, LexTok::Punct(b'='))) => {
                let _ = lex.next_token()?;
                // Skip value expression up to next top-level `,` or end of meta list.
                let mut depth = 0usize;
                while let Some((_, _, next_tok)) = lex.peek_token()? {
                    match next_tok {
                        LexTok::Punct(b',') if depth == 0 => break,
                        LexTok::Punct(b'(' | b'[' | b'{') => {
                            let _ = lex.next_token()?;
                            depth = depth.saturating_add(1);
                        }
                        LexTok::Punct(b')' | b']' | b'}') => {
                            let _ = lex.next_token()?;
                            depth = depth.saturating_sub(1);
                        }
                        _ => {
                            let _ = lex.next_token()?;
                        }
                    }
                }
            }
            Some((_, _, LexTok::Punct(b':'))) => {
                // Path meta like `foo::bar(...)` — skip rest of meta entry up to comma.
                let mut depth = 0usize;
                while let Some((_, _, next_tok)) = lex.peek_token()? {
                    match next_tok {
                        LexTok::Punct(b',') if depth == 0 => break,
                        LexTok::Punct(b'(' | b'[' | b'{') => {
                            let _ = lex.next_token()?;
                            depth = depth.saturating_add(1);
                        }
                        LexTok::Punct(b')' | b']' | b'}') => {
                            let _ = lex.next_token()?;
                            depth = depth.saturating_sub(1);
                        }
                        _ => {
                            let _ = lex.next_token()?;
                        }
                    }
                }
            }
            _ => return Err(()),
        }
    }
    Ok(false)
}

enum UseSink<'a> {
    Root(&'a mut PublicApi),
    Example(&'a mut Vec<(Vec<String>, String)>),
}

/// Direct zero-`syn` recursive parser for a `use <tree>` body (root re-exports or SDK examples).
fn parse_use_tree(
    lex: &mut RustLexer<'_>,
    prefix: &mut Vec<String>,
    sink: &mut UseSink<'_>,
) -> Result<(), ()> {
    let Some((_, _, tok)) = lex.next_token()? else {
        return Err(());
    };
    match tok {
        LexTok::Punct(b'*') => {
            if let UseSink::Root(api) = sink {
                api.root_glob_reexports.insert(prefix.clone());
            }
            Ok(())
        }
        LexTok::Punct(b'{') => {
            let (inner_s, inner_e) = lex.skip_balanced_group(b'{')?;
            let mut sub = RustLexer::subslice(lex.src, inner_s, inner_e).ok_or(())?;
            while sub.peek_token()?.is_some() {
                parse_use_tree(&mut sub, prefix, sink)?;
                match sub.peek_token()? {
                    Some((_, _, LexTok::Punct(b','))) => {
                        let _ = sub.next_token()?;
                    }
                    None => break,
                    _ => return Err(()),
                }
            }
            Ok(())
        }
        LexTok::Ident(ident) => match lex.peek_token()? {
            Some((_, _, LexTok::Punct(b':'))) => {
                let _ = lex.next_token()?;
                if !matches!(lex.next_token()?, Some((_, _, LexTok::Punct(b':')))) {
                    return Err(());
                }
                let skip_root_prefix = matches!(sink, UseSink::Root(_))
                    && prefix.is_empty()
                    && (ident == "crate" || ident == "self");
                if !skip_root_prefix {
                    prefix.push(ident.to_owned());
                }
                let res = parse_use_tree(lex, prefix, sink);
                if !skip_root_prefix {
                    prefix.pop();
                }
                res
            }
            Some((_, _, LexTok::Ident("as"))) => {
                let _ = lex.next_token()?;
                let Some((_, _, LexTok::Ident(rename))) = lex.next_token()? else {
                    return Err(());
                };
                match sink {
                    UseSink::Root(api) => {
                        api.root_reexports.insert(rename.to_owned());
                    }
                    UseSink::Example(out) => push_use_leaf(prefix, ident.to_owned(), out),
                }
                Ok(())
            }
            _ => {
                match sink {
                    UseSink::Root(api) => {
                        api.root_reexports.insert(ident.to_owned());
                    }
                    UseSink::Example(out) => push_use_leaf(prefix, ident.to_owned(), out),
                }
                Ok(())
            }
        },
        _ => Err(()),
    }
}

fn try_parse_root_use_body(body: &str, api: &mut PublicApi) -> bool {
    let mut lex = RustLexer::new(body);
    if matches!(lex.peek_token(), Ok(Some((_, _, LexTok::Punct(b':'))))) {
        let _ = lex.next_token();
        if !matches!(lex.next_token(), Ok(Some((_, _, LexTok::Punct(b':'))))) {
            return false;
        }
    }
    let mut prefix = Vec::new();
    let mut scratch = PublicApi::default();
    if parse_use_tree(&mut lex, &mut prefix, &mut UseSink::Root(&mut scratch)).is_err() {
        return false;
    }
    if !matches!(lex.next_token(), Ok(None)) {
        return false;
    }
    api.root_reexports.extend(scratch.root_reexports);
    api.root_glob_reexports.extend(scratch.root_glob_reexports);
    true
}

/// Fast zero-`unsafe` O(N) lexical scanner for [`PublicApi`].
///
/// Extracts `pub struct`/`enum`/`fn`/`const`/`type`/`trait`, `mod`/`pub mod` trees, and crate-root
/// `pub use` re-exports directly without constructing a full `syn::File` AST for function bodies,
/// `impl` blocks, comments, or `#[cfg(test)]` modules. Returns `None` on any construct where a
/// nested item inside an expression/body or exotic syntax requires full `syn::parse_file` fallback.
fn scan_source_fast(src: &str, module_path: &[String]) -> Option<PublicApi> {
    let mut api = PublicApi {
        current_module: module_path.to_vec(),
        ..PublicApi::default()
    };
    let mut root_uses = String::new();
    let mut lex = RustLexer::new(src);
    scan_module_items(&mut lex, &mut api, &mut root_uses).ok()?;

    if !root_uses.is_empty() {
        let parsed_uses = syn::parse_file(&root_uses).ok()?;
        let mut use_api = PublicApi::default();
        use_api.visit_file(&parsed_uses);
        api.root_reexports.extend(use_api.root_reexports);
        api.root_glob_reexports.extend(use_api.root_glob_reexports);
    }
    api.current_module.clear();
    Some(api)
}

fn child_module_path(parent: &[String], child: &str) -> Vec<String> {
    let mut path = Vec::with_capacity(parent.len().saturating_add(1));
    for seg in parent {
        path.push(seg.as_str().to_owned());
    }
    path.push(child.to_owned());
    path
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass Rust module-item dispatcher with explicit fallback on exotic forms"
)]
fn scan_module_items(
    lex: &mut RustLexer<'_>,
    api: &mut PublicApi,
    root_uses: &mut String,
) -> Result<(), ()> {
    loop {
        let mut is_cfg_test = false;
        // 1. Parse zero or more inner (`#![...]`) or outer (`#[...]`) attributes.
        loop {
            let Some((_, _, tok)) = lex.peek_token()? else {
                return Ok(());
            };
            if !matches!(tok, LexTok::Punct(b'#')) {
                break;
            }
            let _ = lex.next_token()?;
            let is_inner = matches!(lex.peek_token()?, Some((_, _, LexTok::Punct(b'!'))));
            if is_inner {
                let _ = lex.next_token()?;
            }
            let Some((_, _, LexTok::Punct(b'['))) = lex.next_token()? else {
                return Err(());
            };
            let (attr_s, attr_e) = lex.skip_balanced_group(b'[')?;
            if !is_inner && !is_cfg_test && attr_inner_is_cfg_test(lex.src, attr_s, attr_e)? {
                is_cfg_test = true;
            }
        }

        // Skip stray empty `;` item statements.
        if matches!(lex.peek_token()?, Some((_, _, LexTok::Punct(b';')))) {
            let _ = lex.next_token()?;
            continue;
        }
        let Some((item_start, _, first_tok)) = lex.next_token()? else {
            return Ok(());
        };

        // 2. Optional visibility (`pub` vs `pub(...)`).
        let mut is_public = false;
        let mut kw_tok = if matches!(first_tok, LexTok::Ident("pub")) {
            if matches!(lex.peek_token()?, Some((_, _, LexTok::Punct(b'(')))) {
                let _ = lex.next_token()?;
                let _ = lex.skip_balanced_group(b'(')?;
            } else {
                is_public = true;
            }
            let Some((_, _, next_kw)) = lex.next_token()? else {
                return Err(());
            };
            next_kw
        } else {
            first_tok
        };

        // 3. Optional item qualifiers (`default`, `const`, `async`, `unsafe`, `auto`, `extern`).
        loop {
            match kw_tok {
                LexTok::Ident("default" | "async" | "unsafe" | "auto") => {
                    let Some((_, _, next_kw)) = lex.next_token()? else {
                        return Err(());
                    };
                    kw_tok = next_kw;
                }
                LexTok::Ident("const") => {
                    // `const fn` / `const unsafe fn` vs `const NAME: T = ...;`
                    if matches!(
                        lex.peek_token()?,
                        Some((_, _, LexTok::Ident("fn" | "unsafe" | "extern")))
                    ) {
                        let Some((_, _, next_kw)) = lex.next_token()? else {
                            return Err(());
                        };
                        kw_tok = next_kw;
                    } else {
                        break;
                    }
                }
                LexTok::Ident("extern") => {
                    if matches!(lex.peek_token()?, Some((_, _, LexTok::Str))) {
                        let _ = lex.next_token()?;
                    }
                    match lex.peek_token()? {
                        Some((_, _, LexTok::Punct(b'{'))) => {
                            let _ = lex.next_token()?;
                            let _ = lex.skip_balanced_group(b'{')?;
                            kw_tok = LexTok::Punct(b';');
                            break;
                        }
                        Some((_, _, LexTok::Ident("crate"))) => {
                            let _ = lex.next_token()?;
                            let _ = lex.scan_until_semicolon(NestedCheck::Skip)?;
                            kw_tok = LexTok::Punct(b';');
                            break;
                        }
                        Some((_, _, LexTok::Ident("fn"))) => {
                            let Some((_, _, next_kw)) = lex.next_token()? else {
                                return Err(());
                            };
                            kw_tok = next_kw;
                        }
                        _ => return Err(()),
                    }
                }
                _ => break,
            }
        }

        if matches!(kw_tok, LexTok::Punct(b';')) {
            continue;
        }

        // 4. Dispatch by item keyword.
        let LexTok::Ident(kw) = kw_tok else {
            return Err(());
        };

        match kw {
            "struct" | "enum" | "trait" => {
                let Some((_, _, LexTok::Ident(raw_name))) = lex.next_token()? else {
                    return Err(());
                };
                let mode = if is_cfg_test {
                    NestedCheck::Skip
                } else {
                    NestedCheck::Check
                };
                let nested = lex.scan_header_and_body(2, mode)?;
                if is_cfg_test {
                    continue;
                }
                if nested {
                    return Err(());
                }
                if is_public {
                    match kw {
                        "struct" => {
                            api.record("struct", raw_name);
                            api.structs.insert(raw_name.to_owned());
                        }
                        "enum" => {
                            api.record("enum", raw_name);
                            api.enums.insert(raw_name.to_owned());
                        }
                        _ => {
                            api.record("trait", raw_name);
                            api.traits.insert(raw_name.to_owned());
                        }
                    }
                }
            }
            "fn" => {
                let Some((_, _, LexTok::Ident(raw_name))) = lex.next_token()? else {
                    return Err(());
                };
                let mode = if is_cfg_test {
                    NestedCheck::Skip
                } else {
                    NestedCheck::Check
                };
                let nested = lex.scan_header_and_body(1, mode)?;
                if is_cfg_test {
                    continue;
                }
                if nested {
                    return Err(());
                }
                if is_public {
                    api.record("fn", raw_name);
                    api.fns.insert(raw_name.to_owned());
                }
            }
            "const" | "type" => {
                let Some((_, _, LexTok::Ident(raw_name))) = lex.next_token()? else {
                    return Err(());
                };
                let mode = if is_cfg_test {
                    NestedCheck::Skip
                } else {
                    NestedCheck::Check
                };
                let (_, nested) = lex.scan_until_semicolon(mode)?;
                if is_cfg_test {
                    continue;
                }
                if nested {
                    return Err(());
                }
                if is_public {
                    if kw == "const" {
                        api.record("constant", raw_name);
                        api.consts.insert(raw_name.to_owned());
                    } else {
                        api.record("type", raw_name);
                        api.types.insert(raw_name.to_owned());
                    }
                }
            }
            "static" => {
                let (_, nested) = lex.scan_until_semicolon(NestedCheck::Check)?;
                if nested {
                    return Err(());
                }
            }
            "union" | "impl" => {
                let nested = lex.scan_header_and_body(2, NestedCheck::Check)?;
                if nested {
                    return Err(());
                }
            }
            "mod" => {
                let Some((_, _, LexTok::Ident(raw_name))) = lex.next_token()? else {
                    return Err(());
                };
                match lex.next_token()? {
                    Some((_, _, LexTok::Punct(b';'))) => {
                        if !is_cfg_test {
                            let path = child_module_path(&api.current_module, raw_name);
                            api.module_is_pub.insert(path, is_public);
                        }
                    }
                    Some((_, _, LexTok::Punct(b'{'))) => {
                        let (inner_s, inner_e) = lex.skip_balanced_group(b'{')?;
                        if !is_cfg_test {
                            let key = child_module_path(&api.current_module, raw_name);
                            api.module_is_pub.insert(key, is_public);
                            api.current_module.push(raw_name.to_owned());
                            let mut sub_lex =
                                RustLexer::subslice(lex.src, inner_s, inner_e).ok_or(())?;
                            let sub_res = scan_module_items(&mut sub_lex, api, root_uses);
                            api.current_module.pop();
                            sub_res?;
                        }
                    }
                    _ => return Err(()),
                }
            }
            "use" => {
                let use_body_start = lex.pos;
                let (end_pos, _) = lex.scan_until_semicolon(NestedCheck::Skip)?;
                if !is_cfg_test && is_public && api.current_module.is_empty() {
                    let body = lex
                        .src
                        .get(use_body_start..end_pos.saturating_sub(1))
                        .ok_or(())?;
                    if !try_parse_root_use_body(body, api) {
                        let slice = lex.src.get(item_start..end_pos).ok_or(())?;
                        root_uses.push_str(slice);
                        root_uses.push('\n');
                    }
                }
            }
            "macro_rules" => {
                if !matches!(lex.next_token()?, Some((_, _, LexTok::Punct(b'!')))) {
                    return Err(());
                }
                let Some((_, _, LexTok::Ident(_))) = lex.next_token()? else {
                    return Err(());
                };
                match lex.next_token()? {
                    Some((_, _, LexTok::Punct(b'{'))) => {
                        let _ = lex.skip_balanced_group(b'{')?;
                    }
                    Some((_, _, LexTok::Punct(open @ (b'(' | b'[')))) => {
                        let _ = lex.skip_balanced_group(open)?;
                        if !matches!(lex.next_token()?, Some((_, _, LexTok::Punct(b';')))) {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                }
            }
            _ => {
                // Path-qualified macro invocation (`foo::bar!(...);` or `foo! { ... }`).
                if is_public {
                    return Err(());
                }
                loop {
                    match lex.next_token()? {
                        Some((_, _, LexTok::Punct(b':'))) => {
                            if !matches!(lex.next_token()?, Some((_, _, LexTok::Punct(b':')))) {
                                return Err(());
                            }
                            if !matches!(lex.next_token()?, Some((_, _, LexTok::Ident(_)))) {
                                return Err(());
                            }
                        }
                        Some((_, _, LexTok::Punct(b'!'))) => {
                            // Optional macro_rules-like ident before delimiter (rare).
                            if matches!(lex.peek_token()?, Some((_, _, LexTok::Ident(_)))) {
                                let _ = lex.next_token()?;
                            }
                            match lex.next_token()? {
                                Some((_, _, LexTok::Punct(b'{'))) => {
                                    let _ = lex.skip_balanced_group(b'{')?;
                                }
                                Some((_, _, LexTok::Punct(open @ (b'(' | b'[')))) => {
                                    let _ = lex.skip_balanced_group(open)?;
                                    if !matches!(
                                        lex.next_token()?,
                                        Some((_, _, LexTok::Punct(b';')))
                                    ) {
                                        return Err(());
                                    }
                                }
                                _ => return Err(()),
                            }
                            break;
                        }
                        _ => return Err(()),
                    }
                }
            }
        }
    }
}

/// Parses and visits `jobs` in parallel using LPT (largest-file-first) atomic scheduling with
/// reusable per-worker byte buffers, returning per-file [`PublicApi`] summaries in the exact
/// deterministic order of `jobs`.
fn scan_file_jobs_parallel(jobs: &[FileScanJob]) -> Result<Vec<PublicApi>, String> {
    if jobs.len() <= 1 {
        let mut out = Vec::with_capacity(jobs.len());
        let mut buf = Vec::new();
        for job in jobs {
            out.push(scan_file_with_buf(
                &job.path,
                &job.module_path,
                job.size,
                &mut buf,
            )?);
        }
        return Ok(out);
    }

    let mut order: Vec<usize> = (0..jobs.len()).collect();
    order.sort_unstable_by(|&a, &b| {
        let sa = jobs.get(a).map_or(0, |j| j.size);
        let sb = jobs.get(b).map_or(0, |j| j.size);
        sb.cmp(&sa).then_with(|| a.cmp(&b))
    });

    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(jobs.len());
    let next_job = AtomicUsize::new(0);

    let run_worker = || {
        let mut local = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let slot = next_job.fetch_add(1, Ordering::Relaxed);
            let Some(&orig_idx) = order.get(slot) else {
                break;
            };
            let Some(job) = jobs.get(orig_idx) else {
                break;
            };
            let res = scan_file_with_buf(&job.path, &job.module_path, job.size, &mut buf);
            local.push((orig_idx, res));
        }
        local
    };

    let per_worker: Vec<Vec<(usize, Result<PublicApi, String>)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 0..workers.saturating_sub(1) {
            if let Ok(handle) = thread::Builder::new().spawn_scoped(scope, run_worker) {
                handles.push(handle);
            }
        }
        let mut batches = Vec::with_capacity(handles.len().saturating_add(1));
        batches.push(run_worker());
        for handle in handles {
            batches.push(handle.join().unwrap_or_else(|_| {
                vec![(
                    0,
                    Err(String::from("crates API scanner worker thread panicked")),
                )]
            }));
        }
        batches
    });

    let mut slots: Vec<Option<Result<PublicApi, String>>> = (0..jobs.len()).map(|_| None).collect();
    for (idx, res) in per_worker.into_iter().flatten() {
        if let Some(slot) = slots.get_mut(idx) {
            *slot = Some(res);
        }
    }
    slots
        .into_iter()
        .map(|slot| slot.ok_or_else(|| String::from("missing parallel crate API scan result"))?)
        .collect()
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
        let file_type = entry
            .file_type()
            .map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "symlink forbidden in source tree: {}",
                path.display()
            ));
        }
        if file_type.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            let size = entry.metadata().map_or(0, |m| m.len());
            out.push((path, size));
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
        scan_crate_public_api, scan_file_raw_syn, scan_file_with_buf, scan_source_fast,
    };
    use crate::scratch::Scratch;

    fn scan_file_single(path: &Path, module_path: &[String]) -> Result<PublicApi, String> {
        let mut buf = Vec::new();
        scan_file_with_buf(path, module_path, 0, &mut buf)
    }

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
            let one = scan_file_single(&job.path, &job.module_path).expect("seq scan");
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
            let one = scan_file_single(&job.path, &job.module_path).expect("domain seq");
            domain_seq.merge(one);
        }
        let domain_par = scan_crate_public_api(&domain_src).expect("domain par");
        assert_public_api_eq(&domain_par, &domain_seq);
    }

    #[test]
    fn fast_lexical_scanner_matches_raw_syn_on_edge_cases() {
        let edge_cases = [
            (
                "edge_cfg_and_literals.rs",
                vec![],
                r###"
                // pub struct CommentFake;
                /* outer /* nested pub struct NestedCommentFake; */ still comment */
                pub const RAW: &str = r##"pub struct FakeInRaw; } {"##;
                pub const BYTE_S: &[u8] = b"pub fn fake_in_bytes() {}";
                pub const C_S: &core::ffi::CStr = c"pub enum FakeInC {}";
                pub const CH1: char = '"';
                pub const CH2: char = '{';
                pub const CH3: char = '\'';
                pub struct LifetimeHolder<'a, const N: usize> {
                    pub field: &'a [u8; N],
                }
                pub(crate) struct CrateOnly;
                pub(super) fn super_only() {}
                #[cfg(test)]
                mod tests {
                    pub struct HiddenTestStruct;
                }
                #[cfg(all(unix, test))]
                pub fn hidden_all_test() {}
                #[cfg(not(test))]
                pub struct VisibleNotTest;
                #[cfg(all(not(test), feature = "x"))]
                pub fn visible_all_not_test() {}
                pub unsafe trait UnsafeApi {
                    fn default_method(&self) -> usize { 42 }
                }
                pub const unsafe fn const_unsafe_fn() {}
                pub async fn async_fn() {}
                pub extern "C" fn extern_fn() {}
                extern "C" {
                    pub fn foreign_fn_ignored();
                }
                pub mod inline_mod {
                    pub enum InnerEnum { A, B }
                    pub type InnerAlias = u32;
                    pub use crate::ignored_non_root::Thing;
                }
                pub use inline_mod::{InnerEnum as RenamedEnum, InnerAlias};
                pub use self::inline_mod::*;
                pub struct r#match;
                impl<'a, const N: usize> LifetimeHolder<'a, N> {
                    pub fn method_ignored(&self) -> usize { N }
                }
                macro_rules! ignore_me {
                    () => { pub struct InsideMacroIgnored; };
                }
                ignore_me!();
                "###,
            ),
            (
                "edge_nested_fallback.rs",
                vec![String::from("sub")],
                r"
                pub fn fn_with_nested_item() {
                    pub struct InsideFnStruct;
                }
                pub struct OuterStruct;
                ",
            ),
        ];

        for (name, module_path, src) in edge_cases {
            let raw = scan_file_raw_syn(src, module_path.clone(), Path::new(name))
                .expect("raw syn edge case");
            let fast_or_fallback = scan_source_fast(src, &module_path).unwrap_or_else(|| {
                scan_file_raw_syn(src, module_path.clone(), Path::new(name))
                    .expect("fallback syn edge case")
            });
            assert_public_api_eq(&fast_or_fallback, &raw);
        }
    }

    #[test]
    fn fast_lexical_scanner_matches_raw_syn_across_every_workspace_source_file() {
        use std::io::Read as _;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ws_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let mut all_jobs = Vec::new();
        for entry in std::fs::read_dir(ws_root.join("crates")).expect("read crates dir") {
            let dir = entry.expect("crate entry").path().join("src");
            collect_crate_scan_jobs(&dir, &mut all_jobs).expect("collect crate jobs");
        }
        collect_crate_scan_jobs(&ws_root.join("bins/hpm-cli/src"), &mut all_jobs)
            .expect("collect cli jobs");

        assert!(
            all_jobs.len() >= 250,
            "expected >= 250 workspace .rs files, found {}",
            all_jobs.len()
        );

        all_jobs.sort_by(|a, b| a.path.cmp(&b.path));
        let workers = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(super::MAX_WORKERS)
            .min(all_jobs.len());
        let cursor = AtomicUsize::new(0);
        let fast_hits = AtomicUsize::new(0);

        let run_worker = || {
            let mut src = String::with_capacity(64 * 1024);
            let mut local_hits = 0usize;
            loop {
                let idx = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(job) = all_jobs.get(idx) else {
                    break;
                };
                src.clear();
                let mut file = std::fs::File::open(&job.path).expect("open ws file");
                file.read_to_string(&mut src).expect("read ws file");
                let raw = scan_file_raw_syn(&src, job.module_path.clone(), &job.path)
                    .expect("raw syn ws file");
                let actual = scan_source_fast(&src, &job.module_path).map_or_else(
                    || {
                        scan_file_raw_syn(&src, job.module_path.clone(), &job.path)
                            .expect("fallback syn ws file")
                    },
                    |api| {
                        local_hits = local_hits.saturating_add(1);
                        api
                    },
                );
                assert_public_api_eq(&actual, &raw);
            }
            fast_hits.fetch_add(local_hits, Ordering::Relaxed);
        };
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 0..workers.saturating_sub(1) {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            run_worker();
            for handle in handles {
                handle.join().expect("syn parity worker panicked");
            }
        });

        let fast_hits = fast_hits.load(Ordering::Relaxed);
        assert!(
            fast_hits.saturating_mul(100) >= all_jobs.len().saturating_mul(95),
            "expected >= 95% fast lexical scan hit rate across workspace, got {fast_hits}/{}",
            all_jobs.len()
        );
    }

    #[test]
    fn direct_crates_discovery_matches_cargo_metadata_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ws_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let super::DirectLoadOutcome::Ready(direct) =
            super::discover_workspace_crates_direct(ws_root)
        else {
            assert!(
                matches!(
                    super::discover_workspace_crates_direct(ws_root),
                    super::DirectLoadOutcome::Ready(_)
                ),
                "direct crate discovery must succeed on workspace"
            );
            return;
        };
        let mut cargo = super::discover_workspace_crates_via_cargo(ws_root).expect("cargo crates");
        cargo.sort_by(|a, b| a.name.cmp(&b.name));

        assert_eq!(direct.len(), cargo.len(), "crate count parity");
        for (d, c) in direct.iter().zip(cargo.iter()) {
            assert_eq!(d.name, c.name);
            assert_eq!(d.version, c.version, "version mismatch for {}", d.name);
            assert_eq!(
                d.workspace_deps, c.workspace_deps,
                "workspace_deps mismatch for {}",
                d.name
            );
            assert_eq!(
                d.readme_lead, c.readme_lead,
                "readme_lead mismatch for {}",
                d.name
            );
            let d_paths: Vec<&Path> = d.jobs.iter().map(|j| j.path.as_path()).collect();
            let c_paths: Vec<&Path> = c.jobs.iter().map(|j| j.path.as_path()).collect();
            assert_eq!(d_paths, c_paths, "job paths mismatch for {}", d.name);
        }
    }

    #[test]
    fn direct_crates_discovery_handles_renames_targets_and_fallbacks() {
        let s = Scratch::new("crates-direct-renames");
        s.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/hpm-a\", \"crates/hpm-b\", \"xtask\"]\n\
             [workspace.package]\nversion = \"0.9.1\"\n\
             [workspace.dependencies]\n\
             aliased_b = { path = \"crates/hpm-b\", package = \"hpm-b\" }\n",
        );
        s.write(
            "crates/hpm-a/Cargo.toml",
            "[package]\nname = \"hpm-a\"\nversion.workspace = true\n\
             [dependencies]\naliased_b.workspace = true\n\
             [target.'cfg(unix)'.dependencies]\nrenamed = { path = \"../hpm-b\", package = \"hpm-b\" }\n\
             [dev-dependencies]\nhpm-dev-only = \"0.1\"\n\
             [build-dependencies]\nhpm-build-only = \"0.1\"\n",
        );
        s.write("crates/hpm-a/src/lib.rs", "pub struct A;\n");
        s.write(
            "crates/hpm-b/Cargo.toml",
            "[package]\nname = \"hpm-b\"\nversion = \"1.2.3\"\n",
        );
        s.write("crates/hpm-b/src/lib.rs", "pub struct B;\n");
        s.write(
            "xtask/Cargo.toml",
            "[package]\nname = \"xtask\"\nversion = \"0.1.0\"\n",
        );
        s.write("xtask/src/main.rs", "fn main() {}\n");

        let super::DirectLoadOutcome::Ready(found) =
            super::discover_workspace_crates_direct(s.root())
        else {
            assert!(
                matches!(
                    super::discover_workspace_crates_direct(s.root()),
                    super::DirectLoadOutcome::Ready(_)
                ),
                "expected direct Ready outcome"
            );
            return;
        };
        assert_eq!(found.len(), 2);
        assert_eq!(found.first().map(|c| c.name.as_str()), Some("hpm-a"));
        assert_eq!(found.first().map(|c| c.version.as_str()), Some("0.9.1"));
        assert_eq!(
            found.first().map(|c| c.workspace_deps.as_slice()),
            Some(&[String::from("hpm-b")][..])
        );
        assert_eq!(found.get(1).map(|c| c.version.as_str()), Some("1.2.3"));

        // Glob member falls back
        let s_glob = Scratch::new("crates-fb-glob");
        s_glob.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        s_glob.write(
            "crates/a/Cargo.toml",
            "[package]\nname = \"hpm-a\"\nversion = \"0.1.0\"\n",
        );
        assert!(matches!(
            super::discover_workspace_crates_direct(s_glob.root()),
            super::DirectLoadOutcome::Fallback
        ));

        // Out-of-member path dep falls back
        let s_out = Scratch::new("crates-fb-outpath");
        s_out.write("Cargo.toml", "[workspace]\nmembers = [\"crates/a\"]\n");
        s_out.write(
            "crates/a/Cargo.toml",
            "[package]\nname = \"hpm-a\"\nversion = \"0.1.0\"\n[dependencies]\nb = { path = \"../b\" }\n",
        );
        s_out.write(
            "crates/b/Cargo.toml",
            "[package]\nname = \"hpm-b\"\nversion = \"0.1.0\"\n",
        );
        assert!(matches!(
            super::discover_workspace_crates_direct(s_out.root()),
            super::DirectLoadOutcome::Fallback
        ));

        // Missing [workspace.package].version when version.workspace = true falls back
        let s_nover = Scratch::new("crates-fb-nover");
        s_nover.write("Cargo.toml", "[workspace]\nmembers = [\"crates/a\"]\n");
        s_nover.write(
            "crates/a/Cargo.toml",
            "[package]\nname = \"hpm-a\"\nversion.workspace = true\n",
        );
        assert!(matches!(
            super::discover_workspace_crates_direct(s_nover.root()),
            super::DirectLoadOutcome::Fallback
        ));
    }

    #[test]
    fn swar_scanner_handles_raw_strings_escaped_chars_raw_idents_and_nested_items() {
        let cases = [
            (
                "swar_literals_and_raw_idents.rs",
                true,
                r####"
                pub fn raw_and_escaped() {
                    let a = r#"pub struct NotAnItem; } {"#;
                    let b = br##"mod fake; \"##;
                    let c = cr###"pub fn nope() {}"###;
                    let ch1 = '\'';
                    let ch2 = '\\';
                    let ch3 = '"';
                    let r#mod = 1usize;
                    let r#pub = 2usize;
                    let r#r = 3usize;
                    let _ = (a, b, c, ch1, ch2, ch3, r#mod, r#pub, r#r, "pub fn fake() {}");
                }
                pub struct S {
                    pub a: usize,
                }
                impl S {
                    pub fn method(&self) -> usize {
                        let input = self.a;
                        let amount = input.saturating_add(1);
                        let _ = "mod hidden; }";
                        amount
                    }
                }
                pub use crate::alpha::{Beta as RenamedBeta, Gamma};
                pub use self::alpha::sub::*;
                pub use ::external_crate::Thing;
                "####,
            ),
            (
                "swar_nested_in_impl_method.rs",
                false,
                r"
                pub struct Outer;
                impl Outer {
                    fn inner() {
                        pub struct NestedInImplMethod;
                    }
                }
                ",
            ),
            (
                "swar_nested_in_struct_const_len.rs",
                false,
                r"
                pub struct WithConstBlock {
                    pub buf: [u8; { pub const N: usize = 4; N }],
                }
                ",
            ),
        ];

        for (name, expect_fast, src) in cases {
            let raw = scan_file_raw_syn(src, Vec::new(), Path::new(name)).expect("raw syn");
            let fast = scan_source_fast(src, &[]);
            assert_eq!(
                fast.is_some(),
                expect_fast,
                "unexpected fast-path outcome for {name}"
            );
            let actual = fast.unwrap_or_else(|| {
                scan_file_raw_syn(src, Vec::new(), Path::new(name)).expect("fb")
            });
            assert_public_api_eq(&actual, &raw);
        }
    }

    #[test]
    fn fast_example_use_collector_matches_syn_on_all_sdk_examples() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ws_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        for (filename, _) in super::SDK_EXAMPLES {
            let path = ws_root.join("examples/rust/src").join(filename);
            let src = std::fs::read_to_string(&path).expect("read sdk example");
            let parsed = syn::parse_file(&src).expect("syn parse example");
            let mut syn_col = super::UseCollector::default();
            syn::visit::Visit::visit_file(&mut syn_col, &parsed);
            let fast = super::collect_example_uses_fast(&src)
                .expect("fast example use scan must succeed on SDK example");
            assert_eq!(
                fast, syn_col.leaves,
                "use-leaf parity mismatch on {filename}"
            );
        }
    }

    #[test]
    fn zero_dom_crates_index_json_matches_serde_json_value_byte_for_byte() {
        let mut crates = std::collections::BTreeMap::new();
        let mut api = PublicApi::default();
        api.structs.insert(String::from("Alpha"));
        api.enums.insert(String::from("Kind"));
        api.fns.insert(String::from("run"));
        crates.insert(
            String::from("hpm-alpha"),
            super::CrateSummary {
                name: String::from("hpm-alpha"),
                rustdoc_ident: String::from("hpm_alpha"),
                version: String::from("0.1.0"),
                workspace_deps: vec![String::from("hpm-domain")],
                readme_lead: String::from("Quoted \"lead\" with \\slash\nand newline."),
                api,
                excluded_from_rustdoc: false,
            },
        );
        crates.insert(
            String::from("hpm-fork-proofs"),
            super::CrateSummary {
                name: String::from("hpm-fork-proofs"),
                rustdoc_ident: String::from("hpm_fork_proofs"),
                version: String::from("0.1.0"),
                workspace_deps: Vec::new(),
                readme_lead: String::from("Fork proofs."),
                api: PublicApi::default(),
                excluded_from_rustdoc: true,
            },
        );

        let fast_json = super::encode_crates_index_json(&crates, 0).expect("encode fast");
        let entries: Vec<serde_json::Value> = crates
            .values()
            .map(|summary| {
                serde_json::json!({
                    "name": summary.name,
                    "version": summary.version,
                    "summary": summary.readme_lead,
                    "workspace_deps": summary.workspace_deps,
                    "rustdoc_path": if summary.excluded_from_rustdoc {
                        serde_json::Value::Null
                    } else {
                        serde_json::Value::String(format!("/rustdoc/{}/index.html", summary.rustdoc_ident))
                    },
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
                })
            })
            .collect();
        let mut expected = serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": hpm_domain::SCHEMA_VERSION,
            "crate_count": crates.len(),
            "first_party_pub_traits": 0usize,
            "crates": entries,
        }))
        .expect("encode expected");
        expected.push('\n');
        assert_eq!(fast_json, expected);
    }
}

//! `xtask protocols pin [--check]`: re-pins the content-addressed protocol modules (design §5.1).
//!
//! Every module in `protocols/manifest.toml` is hashed in dependency order. Before a module is
//! hashed, the `sha256 = "sha256:…"` pin of each of its `module` imports is set to the fresh digest
//! of the module it names; then the module's own manifest `sha256` is set. A change to a leaf thus
//! ripples through every importer, and a second run changes nothing. `--check` computes the same
//! rewrite in memory and fails, listing the files, if any would change (the CI step). Both modes
//! first require the disk-to-manifest parity `verify-protocols` checks: every `.hcl` file under
//! `protocols/` is a manifest module and every module is on disk, over a non-empty inventory whose
//! disk paths are spelled as the manifest spells them, so an omitted or empty `modules` list, an
//! empty tree or a file whose name only looks like a listed module's cannot pass with nothing
//! hashed.
//!
//! Every pin is located by a real parser, never by a line scanner: the manifest's `sha256` values by
//! the spans `toml` reports, and the import pins by the spans `hpm-hcl`'s parser (the one
//! `verify-protocols` compiles with) reports for each top-level `module` block. What is rewritten is
//! therefore exactly the value the registry and the compiler read, whatever the layout, and a block
//! or key inside a comment or a string is not a pin. A pin must be a plain double-quoted string
//! without escape sequences, so the splice is exact; anything else fails closed.
//!
//! Pins are written as lowercase hex, the form `hpm_protocols::ProtocolModuleEntry::sha256`
//! documents. The registry compares case-insensitively, so an uppercase pin passes
//! `verify-protocols` but counts as drift here and is rewritten in lowercase. Every `kind` is pinned
//! the same way, including schema-2.0.0 providers (`kind = "provider"`), which import nothing
//! (DD-33).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hpm_domain::{FileId, SourceFile, SourceSpan};
use hpm_hcl::{AstArena, BlockKind, BlockNode, ExprKind};
use hpm_protocols::hcl_modules::{
    read_confined_regular_file_utf8, sha256_hex, validate_rel_module_path,
};
use hpm_protocols::{PROTOCOLS_MANIFEST_SCHEMA_VERSION, ProtocolModuleKind};
use serde::Deserialize;
use toml::Spanned;

use crate::verify_protocols::{ParityError, check_disk_parity};

/// Workspace-relative path of the protocol manifest.
const MANIFEST_PATH: &str = "protocols/manifest.toml";

/// Prefix of an import pin's value inside an `.hcl` module.
const PIN_PREFIX: &str = "sha256:";

/// Staging names tried before a write gives up; each attempt takes a fresh sequence number.
const STAGING_ATTEMPTS: u32 = 16;

/// Upper bound on worker threads for parallel `.hcl` module loading and disk-parity overlap.
const MAX_LOAD_WORKERS: usize = 8;

/// Upper bound on worker threads for parallel atomic staging/`fsync` and directory `fsync` in
/// `Mode::Write` so journaling filesystems (e.g. ext4 `jbd2`) group-commit concurrent flushes
/// while keeping simultaneous open file descriptors and thread creation overhead strictly bounded.
const MAX_WRITE_WORKERS: usize = 32;

/// Compact stack size for I/O-bound atomic-write worker threads (`write_all` + `sync_all`).
const WRITE_WORKER_STACK_BYTES: usize = 128 * 1024;

/// Minimum average per-file duration in Phase 1+2 before spawning a second parallel worker pool
/// for Phase 4 (`sync_dir`). On memory-backed filesystems (`tmpfs`), `sync_dir` is a sub-microsecond
/// no-op where sequential execution avoids redundant thread-spawn overhead; on journaling disks
/// (`ext4`/`xfs`/`apfs`), `fsync` takes milliseconds and benefits massively from parallel group commit.
const PARALLEL_DIR_SYNC_MIN_PER_FILE: Duration = Duration::from_micros(150);

/// What `xtask protocols pin` does with the computed pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Rewrite every file whose pins changed.
    Write,
    /// Change nothing; fail if any file would change.
    Check,
}

#[derive(Debug, Deserialize)]
struct RawManifest {
    schema_version: String,
    hash_algorithm: String,
    #[serde(default)]
    modules: Vec<RawModule>,
}

#[derive(Debug, Deserialize)]
struct RawModule {
    id: String,
    kind: ProtocolModuleKind,
    path: String,
    /// The pin, with the span of its literal in the manifest text.
    sha256: Spanned<String>,
    #[serde(default)]
    depends_on: Vec<String>,
}

/// One `module` import inside an `.hcl` module: the module it names and where its pin's value is.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ImportPin {
    source: String,
    /// Byte range of the text between the quotes of `sha256 = "…"`.
    value: Range<usize>,
}

/// One `[[modules]]` entry of the manifest: its path and where its `sha256` value is.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ManifestPin {
    path: String,
    value: Range<usize>,
}

/// A module as read from disk.
#[derive(Debug)]
struct Module {
    text: String,
    imports: Vec<ImportPin>,
}

/// The manifest and every module it lists, keyed by workspace-relative path.
#[derive(Debug)]
struct Tree {
    manifest: String,
    manifest_pins: Vec<ManifestPin>,
    modules: BTreeMap<String, Module>,
}

/// A file whose pins change.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rewrite {
    path: String,
    text: String,
}

/// Failure of `xtask protocols pin`. `xtask` has no diagnostic-code namespace, so its errors carry
/// none; each renders as one line of the command's output.
#[derive(Debug)]
enum PinError {
    /// The command line is not `protocols pin [--check]`.
    Usage(String),
    /// A file could not be read or written.
    Io { path: String, source: io::Error },
    /// A path is a symlink or has a component other than a plain name, so it is not followed.
    Confinement { path: String, detail: &'static str },
    /// `protocols/manifest.toml` is malformed or inconsistent.
    Manifest(String),
    /// A module does not parse, or one of its pins is not a plain string literal.
    Unpinnable { path: String, detail: String },
    /// A module's imports disagree with the manifest, or a provider imports (DD-33).
    Import { path: String, detail: String },
    /// Module imports form a cycle; the modules on it or downstream of it.
    Cycle(Vec<String>),
    /// The `.hcl` files under `protocols/` and the modules the manifest lists differ.
    Parity(ParityError),
    /// `--check` found stale pins in these files.
    Drift(Vec<String>),
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(detail) => write!(
                f,
                "{detail}; usage: cargo run -p xtask -- protocols pin [--check]"
            ),
            Self::Io { path, source } => write!(f, "{path}: {source}"),
            Self::Confinement { path, detail } => write!(f, "{path}: not followed: {detail}"),
            Self::Manifest(detail) => write!(f, "{MANIFEST_PATH}: {detail}"),
            Self::Unpinnable { path, detail } => write!(f, "{path}: cannot pin: {detail}"),
            Self::Import { path, detail } => write!(f, "{path}: {detail}"),
            Self::Parity(err) => write!(f, "{err}"),
            Self::Cycle(paths) => write!(
                f,
                "module imports form a cycle; these modules are on it or import it: {}",
                paths.join(", ")
            ),
            Self::Drift(paths) => write!(
                f,
                "{} file(s) carry stale SHA-256 pins (run `cargo run -p xtask -- protocols pin`):\n  - {}",
                paths.len(),
                paths.join("\n  - ")
            ),
        }
    }
}

impl std::error::Error for PinError {}

/// Entry point for `xtask protocols <args>`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path, args: &[String]) -> Result<String, String> {
    let mode = parse_args(args).map_err(|err| err.to_string())?;
    pin(workspace_root, mode).map_err(|err| err.to_string())
}

fn parse_args(args: &[String]) -> Result<Mode, PinError> {
    match args {
        [sub] if sub == "pin" => Ok(Mode::Write),
        [sub, flag] if sub == "pin" && flag == "--check" => Ok(Mode::Check),
        [] => Err(PinError::Usage(String::from("missing subcommand"))),
        _ => Err(PinError::Usage(format!(
            "unknown arguments `{}`",
            args.join(" ")
        ))),
    }
}

fn pin(workspace_root: &Path, mode: Mode) -> Result<String, PinError> {
    let tree = load(workspace_root)?;
    let rewrites = plan(&tree)?;
    let modules = tree.modules.len();
    match (mode, rewrites.is_empty()) {
        (_, true) => Ok(format!(
            "protocols pin{} PASS: {modules} modules (every .hcl file under protocols/) hashed in dependency order, every pin current",
            if mode == Mode::Check { " --check" } else { "" }
        )),
        (Mode::Check, false) => Err(PinError::Drift(
            rewrites.into_iter().map(|rewrite| rewrite.path).collect(),
        )),
        (Mode::Write, false) => {
            write_rewrites_atomically(workspace_root, &rewrites)?;
            let paths: Vec<&str> = rewrites.iter().map(|r| r.path.as_str()).collect();
            Ok(format!(
                "protocols pin: {modules} modules hashed in dependency order; re-pinned {} file(s):\n  - {}",
                paths.len(),
                paths.join("\n  - ")
            ))
        }
    }
}

/// Reads and parses a single protocol module and verifies its imports against its manifest entry.
fn load_one_module(workspace_root: &Path, entry: &RawModule) -> Result<Module, PinError> {
    let text = read_confined(workspace_root, &entry.path)?;
    let imports = import_pins(&entry.path, &text)?;
    check_imports(entry, &imports)?;
    Ok(Module { text, imports })
}

/// Zero-syscall LPT heuristic: schedule provider modules (largest files, e.g. `aero/provider.hcl`)
/// and high-fan-in catalog modules first so the critical-path parse starts at t=0 rather than
/// tail-stalling at the end of manifest order.
fn lpt_dispatch_order(entries: &[RawModule]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_unstable_by(|&a, &b| {
        let key = |idx: usize| {
            entries.get(idx).map_or((false, 0usize, 0usize), |e| {
                (
                    e.kind == ProtocolModuleKind::Provider,
                    e.depends_on.len(),
                    idx,
                )
            })
        };
        key(b).cmp(&key(a))
    });
    order
}

type ModuleResult = (usize, Result<Module, PinError>);
type WorkerOutput = (Vec<ModuleResult>, Option<Result<(), PinError>>);

/// Reassembles parallel worker outputs in exact manifest order, reporting the earliest failing
/// module before any overlapped disk-parity error.
fn collect_loaded_modules(
    count: usize,
    worker_results: Vec<WorkerOutput>,
) -> Result<Vec<Module>, PinError> {
    let mut ordered: Vec<Option<Result<Module, PinError>>> = (0..count).map(|_| None).collect();
    let mut parity_result: Option<Result<(), PinError>> = None;
    for (local, parity_part) in worker_results {
        if let Some(res) = parity_part {
            parity_result = Some(res);
        }
        for (idx, res) in local {
            if let Some(slot) = ordered.get_mut(idx) {
                *slot = Some(res);
            }
        }
    }
    let mut loaded = Vec::with_capacity(count);
    for slot in ordered {
        let res = slot.ok_or_else(|| {
            PinError::Manifest(String::from(
                "internal error: missing loaded protocol module",
            ))
        })?;
        loaded.push(res?);
    }
    if let Some(res) = parity_result {
        res?;
    }
    Ok(loaded)
}

/// Loads `entries` in parallel across bounded lock-free worker threads (with graceful sequential
/// fallback if spawning helpers fails), optionally overlapping `check_disk_parity` inside the
/// same `thread::scope`. Returns modules in manifest order, preserving exact sequential error
/// priority (earliest failing module before parity error).
fn load_modules_parallel(
    workspace_root: &Path,
    entries: &[RawModule],
    parity_listed: Option<&BTreeSet<String>>,
) -> Result<Vec<Module>, PinError> {
    let count = entries.len();
    let has_parity = parity_listed.is_some();
    let total_tasks = count.saturating_add(usize::from(has_parity));
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_LOAD_WORKERS)
        .min(total_tasks);

    if workers <= 1 || count <= 1 {
        let mut loaded = Vec::with_capacity(count);
        for entry in entries {
            loaded.push(load_one_module(workspace_root, entry)?);
        }
        if let Some(listed) = parity_listed {
            check_disk_parity(workspace_root, listed).map_err(PinError::Parity)?;
        }
        return Ok(loaded);
    }

    let dispatch_order = lpt_dispatch_order(entries);
    // Start the heaviest modules on the first workers, then overlap `check_disk_parity`.
    let parity_slot = count.min(4);
    let next_task = AtomicUsize::new(0);
    let run_worker = || -> WorkerOutput {
        let mut local = Vec::new();
        let mut parity_out: Option<Result<(), PinError>> = None;
        loop {
            let task = next_task.fetch_add(1, Ordering::Relaxed);
            if has_parity && task == parity_slot {
                if let Some(listed) = parity_listed {
                    parity_out = Some(
                        check_disk_parity(workspace_root, listed)
                            .map(|_| ())
                            .map_err(PinError::Parity),
                    );
                }
                continue;
            }
            let disp_idx = if has_parity && task > parity_slot {
                task.saturating_sub(1)
            } else {
                task
            };
            let Some(&idx) = dispatch_order.get(disp_idx) else {
                break;
            };
            let Some(entry) = entries.get(idx) else {
                break;
            };
            local.push((idx, load_one_module(workspace_root, entry)));
        }
        (local, parity_out)
    };

    let worker_results = thread::scope(|scope| {
        let helpers = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(helpers);
        for _ in 0..helpers {
            if let Ok(handle) = thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn_scoped(scope, run_worker)
            {
                handles.push(handle);
            }
        }
        let mut results = Vec::with_capacity(handles.len().saturating_add(1));
        results.push(run_worker());
        for handle in handles {
            match handle.join() {
                Ok(part) => results.push(part),
                Err(_) => results.push((
                    Vec::new(),
                    Some(Err(PinError::Manifest(String::from(
                        "protocols pin worker panicked",
                    )))),
                )),
            }
        }
        results
    });
    collect_loaded_modules(count, worker_results)
}

/// Reads the manifest and every module it lists, and locates every pin.
fn load(workspace_root: &Path) -> Result<Tree, PinError> {
    let manifest = read_confined(workspace_root, MANIFEST_PATH)?;
    let raw: RawManifest = toml::from_str(&manifest)
        .map_err(|err| PinError::Manifest(format!("invalid TOML: {err}")))?;
    if raw.schema_version != PROTOCOLS_MANIFEST_SCHEMA_VERSION {
        return Err(PinError::Manifest(format!(
            "schema_version is `{}`, expected `{PROTOCOLS_MANIFEST_SCHEMA_VERSION}`",
            raw.schema_version
        )));
    }
    if raw.hash_algorithm != "sha256" {
        return Err(PinError::Manifest(format!(
            "hash_algorithm is `{}`, expected `sha256`",
            raw.hash_algorithm
        )));
    }

    let mut ids = BTreeSet::new();
    let mut listed = BTreeSet::new();
    let mut manifest_pins = Vec::with_capacity(raw.modules.len());
    // Track the earliest manifest-level error and how many preceding entries must still be
    // loaded first to preserve exact sequential per-entry error priority.
    let mut meta_stop: Option<(usize, PinError)> = None;
    for (idx, entry) in raw.modules.iter().enumerate() {
        if let Err(err) = validate_module_path(&entry.path) {
            meta_stop = Some((idx, err));
            break;
        }
        if !ids.insert(entry.id.as_str()) {
            meta_stop = Some((
                idx,
                PinError::Manifest(format!("duplicate module id `{}`", entry.id)),
            ));
            break;
        }
        let Some(value) = unquoted(&manifest, entry.sha256.span(), entry.sha256.get_ref()) else {
            meta_stop = Some((
                idx,
                PinError::Manifest(format!(
                    "the `sha256` of `{}` must be a plain double-quoted string",
                    entry.path
                )),
            ));
            break;
        };
        if !listed.insert(entry.path.clone()) {
            // Sequential `load()` reads/parses this entry before `modules.insert` detects the
            // duplicate path, so include `idx` in the prefix loaded before reporting the error.
            meta_stop = Some((
                idx.saturating_add(1),
                PinError::Manifest(format!("duplicate module path `{}`", entry.path)),
            ));
            break;
        }
        manifest_pins.push(ManifestPin {
            path: entry.path.clone(),
            value,
        });
    }

    if let Some((prefix_len, err)) = meta_stop {
        let prefix = raw.modules.get(..prefix_len).unwrap_or(&[]);
        let _ = load_modules_parallel(workspace_root, prefix, None)?;
        return Err(err);
    }

    // Overlap parallel `.hcl` reads + `hpm-hcl` parses with `check_disk_parity` inside one scope.
    let loaded = load_modules_parallel(workspace_root, &raw.modules, Some(&listed))?;
    let mut modules = BTreeMap::new();
    for (entry, module) in raw.modules.into_iter().zip(loaded) {
        modules.insert(entry.path, module);
    }
    Ok(Tree {
        manifest,
        manifest_pins,
        modules,
    })
}

/// Checks a module's imports against its manifest `depends_on` and the provider rule (DD-33).
fn check_imports(entry: &RawModule, imports: &[ImportPin]) -> Result<(), PinError> {
    let import_err = |detail: String| PinError::Import {
        path: entry.path.clone(),
        detail,
    };
    if entry.kind == ProtocolModuleKind::Provider && !imports.is_empty() {
        return Err(import_err(String::from(
            "a provider module imports no other module (DD-33)",
        )));
    }
    let declared: BTreeSet<&str> = entry.depends_on.iter().map(String::as_str).collect();
    let imported: BTreeSet<&str> = imports.iter().map(|pin| pin.source.as_str()).collect();
    if declared != imported {
        return Err(import_err(format!(
            "manifest depends_on {declared:?} differs from the module's imports {imported:?}"
        )));
    }
    Ok(())
}

/// Validates splice ranges and checks whether every replacement already matches `text` verbatim.
/// Returns `Ok(None)` when `text` needs no rewrite (zero heap allocation), or `Ok(Some(spliced))`
/// when at least one pin changed.
fn splice_prefixed_if_changed(
    path: &str,
    text: &str,
    prefix: &str,
    replacements: &[(Range<usize>, &str)],
) -> Result<Option<String>, PinError> {
    let unpinnable = |detail: String| PinError::Unpinnable {
        path: String::from(path),
        detail,
    };
    let mut cursor = 0usize;
    let mut changed = false;
    for (range, digest) in replacements {
        if text.get(cursor..range.start).is_none() {
            return Err(unpinnable(format!(
                "pin at byte {} overlaps or precedes the previous one",
                range.start
            )));
        }
        let existing = text
            .get(range.clone())
            .ok_or_else(|| unpinnable(format!("pin ends past the file at byte {}", range.end)))?;
        if !changed
            && existing
                .strip_prefix(prefix)
                .is_none_or(|rest| rest != *digest)
        {
            changed = true;
        }
        cursor = range.end;
    }
    if text.get(cursor..).is_none() {
        return Err(unpinnable(format!(
            "pin ends past the file at byte {cursor}"
        )));
    }
    if !changed {
        return Ok(None);
    }

    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    for (range, digest) in replacements {
        if let Some(kept) = text.get(pos..range.start) {
            out.push_str(kept);
        }
        out.push_str(prefix);
        out.push_str(digest);
        pos = range.end;
    }
    if let Some(rest) = text.get(pos..) {
        out.push_str(rest);
    }
    Ok(Some(out))
}

/// Computes every file whose pins change, hashing modules in dependency order.
fn plan(tree: &Tree) -> Result<Vec<Rewrite>, PinError> {
    let mut digests: HashMap<&str, String> = HashMap::with_capacity(tree.modules.len());
    let mut rewrites = Vec::new();
    for (path, module) in dependency_order(&tree.modules)? {
        if module.imports.is_empty() {
            digests.insert(path, sha256_hex(module.text.as_bytes()));
            continue;
        }
        let rewritten = {
            let mut import_replacements: Vec<(Range<usize>, &str)> =
                Vec::with_capacity(module.imports.len());
            for pin in &module.imports {
                let digest = digests
                    .get(pin.source.as_str())
                    .ok_or_else(|| PinError::Import {
                        path: String::from(path),
                        detail: format!("imports `{}`, which is not hashed yet", pin.source),
                    })?;
                import_replacements.push((pin.value.clone(), digest.as_str()));
            }
            splice_prefixed_if_changed(path, &module.text, PIN_PREFIX, &import_replacements)?
        };
        if let Some(text) = rewritten {
            digests.insert(path, sha256_hex(text.as_bytes()));
            rewrites.push(Rewrite {
                path: String::from(path),
                text,
            });
        } else {
            digests.insert(path, sha256_hex(module.text.as_bytes()));
        }
    }

    let mut manifest_replacements: Vec<(Range<usize>, &str)> =
        Vec::with_capacity(tree.manifest_pins.len());
    for pin in &tree.manifest_pins {
        let digest = digests
            .get(pin.path.as_str())
            .ok_or_else(|| PinError::Manifest(format!("`{}` was not hashed", pin.path)))?;
        manifest_replacements.push((pin.value.clone(), digest.as_str()));
    }
    if let Some(manifest) =
        splice_prefixed_if_changed(MANIFEST_PATH, &tree.manifest, "", &manifest_replacements)?
    {
        rewrites.push(Rewrite {
            path: String::from(MANIFEST_PATH),
            text: manifest,
        });
    }
    Ok(rewrites)
}

/// Every module, ordered so that each comes after all modules it imports; ties are broken by path,
/// so the order is deterministic.
fn dependency_order(modules: &BTreeMap<String, Module>) -> Result<Vec<(&str, &Module)>, PinError> {
    let n = modules.len();
    if n == 0 {
        return Ok(Vec::new());
    }

    let entries: Vec<(&str, &Module)> = modules
        .iter()
        .map(|(path, module)| (path.as_str(), module))
        .collect();
    let mut path_to_idx: HashMap<&str, usize> = HashMap::with_capacity(n);
    for (idx, &(path, _)) in entries.iter().enumerate() {
        path_to_idx.insert(path, idx);
    }
    let total_imports: usize = entries.iter().map(|(_, module)| module.imports.len()).sum();

    let mut in_degree = vec![0usize; n];
    let mut dep_head = vec![usize::MAX; n];
    let mut dep_edges: Vec<(usize, usize)> = Vec::with_capacity(total_imports);

    for (idx, &(path, module)) in entries.iter().enumerate() {
        for pin in &module.imports {
            let Some(&dep_idx) = path_to_idx.get(pin.source.as_str()) else {
                return Err(PinError::Import {
                    path: String::from(path),
                    detail: format!(
                        "imports `{}`, which {MANIFEST_PATH} does not list",
                        pin.source
                    ),
                });
            };
            let edge_idx = dep_edges.len();
            if let Some(head) = dep_head.get_mut(dep_idx) {
                dep_edges.push((idx, *head));
                *head = edge_idx;
            }
            if let Some(deg) = in_degree.get_mut(idx) {
                *deg = deg.saturating_add(1);
            }
        }
    }

    let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(idx));
        }
    }

    let mut order = Vec::with_capacity(n);
    while let Some(Reverse(next)) = ready.pop() {
        if let Some(&entry) = entries.get(next) {
            order.push(entry);
        }
        let mut edge_idx = dep_head.get(next).copied().unwrap_or(usize::MAX);
        while let Some(&(dependent, next_edge)) = dep_edges.get(edge_idx) {
            if let Some(deg) = in_degree.get_mut(dependent) {
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    ready.push(Reverse(dependent));
                }
            }
            edge_idx = next_edge;
        }
    }

    if order.len() == n {
        Ok(order)
    } else {
        let cycle = entries
            .iter()
            .enumerate()
            .filter(|&(idx, _)| in_degree.get(idx).is_some_and(|&deg| deg > 0))
            .map(|(_, &(path, _))| String::from(path))
            .collect();
        Err(PinError::Cycle(cycle))
    }
}

/// Locates the pin of every top-level `module` block of an `.hcl` module, in file order, with
/// `hpm-hcl`'s parser:
///
/// ```hcl
/// module "lending" {
///   source  = "protocols/archetypes/lending_aave.hcl"
///   version = "1.0.0"
///   sha256  = "sha256:6152…"
/// }
/// ```
///
/// `source` and `sha256` must be plain string literals; `sha256` must start with `sha256:`.
fn import_pins(path: &str, text: &str) -> Result<Vec<ImportPin>, PinError> {
    let unpinnable = |detail: String| PinError::Unpinnable {
        path: String::from(path),
        detail,
    };
    let source = SourceFile::new(FileId(0), path, text)
        .map_err(|err| unpinnable(format!("cannot index the source: {err}")))?;
    let parsed = hpm_hcl::parse_source(&source);
    if parsed.diagnostics.has_errors() {
        return Err(unpinnable(String::from("the module does not parse as HCL")));
    }
    let arena = &parsed.arena;
    arena
        .top_blocks
        .iter()
        .filter_map(|&id| arena.get_block(id))
        .filter(|block| block.kind == BlockKind::Module)
        .map(|block| {
            let (source, _) = literal(arena, text, block, "source").map_err(unpinnable)?;
            let (pin, value) = literal(arena, text, block, "sha256").map_err(unpinnable)?;
            if !pin.starts_with(PIN_PREFIX) {
                return Err(unpinnable(format!(
                    "the `sha256` of the import of `{source}` must start with `{PIN_PREFIX}`"
                )));
            }
            Ok(ImportPin {
                source: String::from(source),
                value,
            })
        })
        .collect()
}

/// The value of a block's `key = "…"` attribute and the byte range between its quotes.
fn literal<'a>(
    arena: &'a AstArena,
    text: &str,
    block: &BlockNode,
    key: &str,
) -> Result<(&'a str, Range<usize>), String> {
    let not_literal = || format!("a module block's `{key}` must be a plain double-quoted string");
    let attr = arena
        .find_attr(block, key)
        .ok_or_else(|| format!("a module block has no `{key}`"))?;
    let expr = arena.get_expr(attr.value).ok_or_else(not_literal)?;
    let ExprKind::String(sym) = expr.kind else {
        return Err(not_literal());
    };
    let value = arena.resolve(sym).ok_or_else(not_literal)?;
    let range = span_range(expr.span)
        .and_then(|span| unquoted(text, span, value))
        .ok_or_else(not_literal)?;
    Ok((value, range))
}

fn span_range(span: SourceSpan) -> Option<Range<usize>> {
    Some(usize::try_from(span.start).ok()?..usize::try_from(span.end).ok()?)
}

/// The range between the quotes of the literal at `quoted` in `text`, if it is `"value"` exactly: a
/// double-quoted string whose raw text is its value (no escape sequence), so splicing a new value
/// in is exact.
fn unquoted(text: &str, quoted: Range<usize>, value: &str) -> Option<Range<usize>> {
    let inner = text
        .get(quoted.clone())?
        .strip_prefix('"')?
        .strip_suffix('"')?;
    (inner == value).then_some(quoted.start.checked_add(1)?..quoted.end.checked_sub(1)?)
}

/// A manifest module path: `protocols/…/<name>.hcl`, validated through `hpm_protocols`.
fn validate_module_path(path: &str) -> Result<(), PinError> {
    validate_rel_module_path(path)
        .map_err(|err| PinError::Manifest(format!("invalid module path `{path}`: {err}")))?;
    if path.starts_with("protocols/") && Path::new(path).extension().is_some_and(|ext| ext == "hcl")
    {
        Ok(())
    } else {
        Err(PinError::Manifest(format!("invalid module path `{path}`")))
    }
}

/// Reads a workspace-relative file as UTF-8 via `hpm_protocols`'s `O_NOFOLLOW` confined reader.
fn read_confined(workspace_root: &Path, rel: &str) -> Result<String, PinError> {
    read_confined_regular_file_utf8(workspace_root, rel).map_err(|err| PinError::Io {
        path: String::from(rel),
        source: io::Error::other(err.to_string()),
    })
}

/// The full path and permissions of a workspace-relative file, after checking that every
/// component is a plain name and that none of them, the file included, is a symlink.
///
/// Verified non-symlink intermediate directory prefixes may be recorded in `verified_dirs` to
/// avoid redundant ancestor `symlink_metadata` calls across a single batch write; the final
/// target component is always inspected directly so its permissions and non-symlink status are
/// fetched in one syscall.
fn confined_with_permissions(
    workspace_root: &Path,
    rel: &str,
    verified_dirs: Option<&mut HashSet<PathBuf>>,
) -> Result<(PathBuf, fs::Permissions), PinError> {
    let refuse = |detail: &'static str| PinError::Confinement {
        path: String::from(rel),
        detail,
    };
    let mut current = PathBuf::with_capacity(
        workspace_root
            .as_os_str()
            .len()
            .saturating_add(1)
            .saturating_add(rel.len()),
    );
    current.push(workspace_root);
    let mut components = Path::new(rel).components().peekable();
    let mut verified_dirs = verified_dirs;
    let mut target_permissions: Option<fs::Permissions> = None;

    while let Some(component) = components.next() {
        let Component::Normal(segment) = component else {
            return Err(refuse("every path component must be a plain name"));
        };
        current.push(segment);
        let is_last = components.peek().is_none();
        if !is_last
            && verified_dirs
                .as_deref()
                .is_some_and(|dirs| dirs.contains(&current))
        {
            continue;
        }
        let meta = fs::symlink_metadata(&current).map_err(|source| PinError::Io {
            path: String::from(rel),
            source,
        })?;
        if meta.is_symlink() {
            return Err(refuse("symlinks are not followed"));
        }
        if is_last {
            target_permissions = Some(meta.permissions());
        } else if let Some(dirs) = verified_dirs.as_deref_mut() {
            dirs.insert(PathBuf::from(current.as_path()));
        }
    }

    let permissions = target_permissions
        .ok_or_else(|| refuse("a module path names a file inside the workspace"))?;
    Ok((current, permissions))
}

/// Replaces a single file atomically. The new text goes to a fresh sibling in the file's own
/// (confined) directory, created exclusively (`O_CREAT | O_EXCL`, which never opens an existing
/// entry and never follows a symlink), given the file's permissions and flushed to disk; only then
/// is it renamed over the file and the directory flushed. An entry that already exists under a
/// staging name is never opened, written or replaced, and the staging file is removed if a step
/// fails.
fn write_atomically(workspace_root: &Path, rewrite: &Rewrite) -> Result<(), PinError> {
    let io_err = |source: io::Error| PinError::Io {
        path: String::from(rewrite.path.as_str()),
        source,
    };
    let (target, permissions) = confined_with_permissions(workspace_root, &rewrite.path, None)?;
    let (Some(dir), Some(name)) = (target.parent(), target.file_name()) else {
        return Err(PinError::Confinement {
            path: String::from(rewrite.path.as_str()),
            detail: "a module path names a file inside the workspace",
        });
    };
    let (staging, mut file) = create_staging(dir, name).map_err(io_err)?;
    let written = file
        .write_all(rewrite.text.as_bytes())
        .and_then(|()| file.set_permissions(permissions))
        .and_then(|()| file.sync_all());
    drop(file);
    let replaced = written
        .and_then(|()| fs::rename(&staging, &target))
        .and_then(|()| sync_dir(dir));
    if replaced.is_err() {
        // Best effort: after a successful rename the staging name no longer exists.
        let _ = fs::remove_file(&staging);
    }
    replaced.map_err(io_err)
}

struct PlannedWrite<'a> {
    rewrite: &'a Rewrite,
    target: PathBuf,
    #[cfg(unix)]
    mode: u32,
    #[cfg(not(unix))]
    readonly: bool,
}

type StagedResult = (usize, Result<PathBuf, PinError>);

#[cfg(unix)]
fn extract_mode(permissions: &fs::Permissions) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    permissions.mode()
}

#[cfg(unix)]
fn apply_planned_permissions(file: &File, item: &PlannedWrite<'_>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(item.mode))
}

#[cfg(not(unix))]
fn apply_planned_permissions(file: &File, item: &PlannedWrite<'_>) -> io::Result<()> {
    let mut perms = file.metadata()?.permissions();
    perms.set_readonly(item.readonly);
    file.set_permissions(perms)
}

/// Stages, writes, applies permissions, and calls `sync_all()` on one planned rewrite, removing
/// the staging file if any step fails.
fn stage_and_sync_file(item: &PlannedWrite<'_>) -> Result<PathBuf, PinError> {
    let io_err = |source: io::Error| PinError::Io {
        path: String::from(item.rewrite.path.as_str()),
        source,
    };
    let (Some(dir), Some(name)) = (item.target.parent(), item.target.file_name()) else {
        return Err(PinError::Confinement {
            path: String::from(item.rewrite.path.as_str()),
            detail: "a module path names a file inside the workspace",
        });
    };
    let (staging, mut file) = create_staging(dir, name).map_err(io_err)?;
    let written = file
        .write_all(item.rewrite.text.as_bytes())
        .and_then(|()| apply_planned_permissions(&file, item))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&staging);
        return Err(io_err(err));
    }
    Ok(staging)
}

/// Stages and durably `sync_all()`s all planned rewrites in parallel across bounded lock-free
/// worker threads, returning staging paths in exact `planned` order or cleaning up every created
/// staging file before reporting the earliest failing rewrite.
fn stage_files_parallel(planned: &[PlannedWrite<'_>]) -> Result<Vec<PathBuf>, PinError> {
    let count = planned.len();
    let workers = count.min(MAX_WRITE_WORKERS);
    let next_idx = AtomicUsize::new(0);
    let run_stage_worker = || -> Vec<StagedResult> {
        let mut local = Vec::new();
        loop {
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some(item) = planned.get(idx) else {
                break;
            };
            local.push((idx, stage_and_sync_file(item)));
        }
        local
    };

    let worker_results = thread::scope(|scope| {
        let helpers = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(helpers);
        for _ in 0..helpers {
            if let Ok(handle) = thread::Builder::new()
                .stack_size(WRITE_WORKER_STACK_BYTES)
                .spawn_scoped(scope, run_stage_worker)
            {
                handles.push(handle);
            }
        }
        let mut results = Vec::with_capacity(handles.len().saturating_add(1));
        results.push(run_stage_worker());
        for handle in handles {
            match handle.join() {
                Ok(part) => results.push(part),
                Err(_) => results.push(vec![(
                    count,
                    Err(PinError::Manifest(String::from(
                        "protocols pin write worker panicked",
                    ))),
                )]),
            }
        }
        results
    });

    let mut staged: Vec<Option<PathBuf>> = (0..count).map(|_| None).collect();
    let mut first_err: Option<(usize, PinError)> = None;
    for part in worker_results {
        for (idx, res) in part {
            match res {
                Ok(path) => {
                    if let Some(slot) = staged.get_mut(idx) {
                        *slot = Some(path);
                    }
                }
                Err(err) => {
                    if first_err.as_ref().is_none_or(|(prev, _)| idx < *prev) {
                        first_err = Some((idx, err));
                    }
                }
            }
        }
    }

    if let Some((_, err)) = first_err {
        for staging in staged.into_iter().flatten() {
            let _ = fs::remove_file(staging);
        }
        return Err(err);
    }

    let mut ready = Vec::with_capacity(count);
    for slot in staged {
        let Some(staging) = slot else {
            for prev in ready {
                let _ = fs::remove_file(prev);
            }
            return Err(PinError::Manifest(String::from(
                "internal error: missing staged protocol rewrite",
            )));
        };
        ready.push(staging);
    }
    Ok(ready)
}

/// Replaces a batch of files atomically via two-phase parallel staging + `sync_all`, deterministic
/// `fs::rename`, and deduplicated parallel `sync_dir`.
///
/// Every file's staging copy is still created with `O_CREAT | O_EXCL` in its confined parent
/// directory and durably `sync_all()`ed *before* `fs::rename`, and every modified parent directory
/// is `sync_dir()`ed *before* returning `Ok(())`. Grouping concurrent `fsync`s across bounded
/// worker threads allows journaling filesystems (e.g. ext4 `jbd2`) to coalesce dozens or hundreds
/// of serial journal commits into a handful of group commits while preserving exact confinement,
/// staging cleanup, and deterministic earliest-error reporting.
fn write_rewrites_atomically(workspace_root: &Path, rewrites: &[Rewrite]) -> Result<(), PinError> {
    if rewrites.is_empty() {
        return Ok(());
    }
    if let [single] = rewrites {
        return write_atomically(workspace_root, single);
    }

    // Phase 0: verify confinement and read target permissions up front in deterministic order so
    // any symlink or missing target fails closed before creating a single staging file.
    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();
    let mut planned = Vec::with_capacity(rewrites.len());
    for rewrite in rewrites {
        let (target, permissions) =
            confined_with_permissions(workspace_root, &rewrite.path, Some(&mut verified_dirs))?;
        if target.parent().is_none() || target.file_name().is_none() {
            return Err(PinError::Confinement {
                path: String::from(rewrite.path.as_str()),
                detail: "a module path names a file inside the workspace",
            });
        }
        planned.push(PlannedWrite {
            rewrite,
            target,
            #[cfg(unix)]
            mode: extract_mode(&permissions),
            #[cfg(not(unix))]
            readonly: permissions.readonly(),
        });
    }

    // Phase 1+2: create staging siblings, write bytes, restore permissions, and `file.sync_all()`
    // concurrently across bounded I/O workers so the OS filesystem can group-commit flushes.
    let stage_start = Instant::now();
    let ready = stage_files_parallel(&planned)?;
    let stage_elapsed = stage_start.elapsed();

    // Phase 3: atomically rename every durably synced staging file over its target.
    let mut rename_iter = ready.into_iter().zip(planned.iter());
    let mut unique_dirs: BTreeMap<PathBuf, &str> = BTreeMap::new();
    while let Some((staging, item)) = rename_iter.next() {
        if let Err(source) = fs::rename(&staging, &item.target) {
            let _ = fs::remove_file(&staging);
            for (leftover, _) in rename_iter {
                let _ = fs::remove_file(leftover);
            }
            return Err(PinError::Io {
                path: String::from(item.rewrite.path.as_str()),
                source,
            });
        }
        if let Some(dir) = item.target.parent()
            && !unique_dirs.contains_key(dir)
        {
            unique_dirs.insert(PathBuf::from(dir), item.rewrite.path.as_str());
        }
    }

    // Phase 4: flush each unique modified parent directory. When Phase 1+2 observed real disk
    // `fsync` latency, flush directories in parallel so directory `fsync`s also group-commit;
    // on memory-backed filesystems (`tmpfs`), flush sequentially to avoid unnecessary thread spawns.
    let dir_list: Vec<(PathBuf, &str)> = unique_dirs.into_iter().collect();
    let count_u32 = u32::try_from(planned.len()).unwrap_or(u32::MAX).max(1);
    let sync_mode = if stage_elapsed >= PARALLEL_DIR_SYNC_MIN_PER_FILE.saturating_mul(count_u32) {
        DirSyncMode::Parallel
    } else {
        DirSyncMode::Sequential
    };
    sync_dirs_batch(&dir_list, sync_mode)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirSyncMode {
    Sequential,
    Parallel,
}

#[cfg(unix)]
fn sync_dirs_batch(dirs: &[(PathBuf, &str)], mode: DirSyncMode) -> Result<(), PinError> {
    if dirs.is_empty() {
        return Ok(());
    }
    if mode == DirSyncMode::Sequential || dirs.len() == 1 {
        for (dir, path) in dirs {
            sync_dir(dir).map_err(|source| PinError::Io {
                path: String::from(*path),
                source,
            })?;
        }
        return Ok(());
    }
    let workers = dirs.len().min(MAX_WRITE_WORKERS);
    let next_idx = AtomicUsize::new(0);
    let run_dir_worker = || -> Option<(usize, PinError)> {
        let mut earliest: Option<(usize, PinError)> = None;
        loop {
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some((dir, path)) = dirs.get(idx) else {
                break;
            };
            if let Err(source) = sync_dir(dir)
                && earliest.as_ref().is_none_or(|(prev, _)| idx < *prev)
            {
                earliest = Some((
                    idx,
                    PinError::Io {
                        path: String::from(*path),
                        source,
                    },
                ));
            }
        }
        earliest
    };

    let worker_errs = thread::scope(|scope| {
        let helpers = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(helpers);
        for _ in 0..helpers {
            if let Ok(handle) = thread::Builder::new()
                .stack_size(WRITE_WORKER_STACK_BYTES)
                .spawn_scoped(scope, run_dir_worker)
            {
                handles.push(handle);
            }
        }
        let mut errs = Vec::with_capacity(handles.len().saturating_add(1));
        errs.push(run_dir_worker());
        for handle in handles {
            match handle.join() {
                Ok(err) => errs.push(err),
                Err(_) => errs.push(Some((
                    dirs.len(),
                    PinError::Manifest(String::from("protocols pin dir-sync worker panicked")),
                ))),
            }
        }
        errs
    });

    let mut first_err: Option<(usize, PinError)> = None;
    for (idx, err) in worker_errs.into_iter().flatten() {
        if first_err.as_ref().is_none_or(|(prev, _)| idx < *prev) {
            first_err = Some((idx, err));
        }
    }
    first_err.map_or(Ok(()), |(_, err)| Err(err))
}

#[cfg(not(unix))]
fn sync_dirs_batch(_dirs: &[(PathBuf, &str)], _mode: DirSyncMode) -> Result<(), PinError> {
    Ok(())
}

/// Formats `value` as ASCII decimal digits into `buf`, returning the written slice.
fn fmt_u64_stack(mut value: u64, buf: &mut [u8; 20]) -> &str {
    let mut idx = buf.len();
    loop {
        let digit = u8::try_from(value % 10).unwrap_or(0);
        value /= 10;
        idx = idx.saturating_sub(1);
        if let Some(slot) = buf.get_mut(idx) {
            *slot = b'0'.saturating_add(digit);
        }
        if value == 0 {
            break;
        }
    }
    buf.get(idx..)
        .and_then(|digits| core::str::from_utf8(digits).ok())
        .unwrap_or("0")
}

/// Creates a new, empty staging file next to `name` in `dir`, under a name no other entry has:
/// `.<name>.<pid>-<sequence>.pin-tmp`. A name already taken, by a file or a symlink, is skipped,
/// never reused.
fn create_staging(dir: &Path, name: &OsStr) -> io::Result<(PathBuf, File)> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let mut pid_buf = [0u8; 20];
    let pid_str = fmt_u64_stack(u64::from(process::id()), &mut pid_buf);
    let dir_os = dir.as_os_str();
    let sep = std::path::MAIN_SEPARATOR_STR;
    let needs_sep = !dir_os.is_empty() && !dir_os.as_encoded_bytes().ends_with(sep.as_bytes());
    let base_cap = dir_os
        .len()
        .saturating_add(usize::from(needs_sep))
        .saturating_add(1)
        .saturating_add(name.len())
        .saturating_add(1)
        .saturating_add(pid_str.len())
        .saturating_add(1)
        .saturating_add(20)
        .saturating_add(".pin-tmp".len());

    let mut seq_buf = [0u8; 20];
    for _ in 0..STAGING_ATTEMPTS {
        let seq_str = fmt_u64_stack(SEQUENCE.fetch_add(1, Ordering::Relaxed), &mut seq_buf);
        let mut raw = OsString::with_capacity(base_cap);
        if !dir_os.is_empty() {
            raw.push(dir_os);
            if needs_sep {
                raw.push(sep);
            }
        }
        raw.push(".");
        raw.push(name);
        raw.push(".");
        raw.push(pid_str);
        raw.push("-");
        raw.push(seq_str);
        raw.push(".pin-tmp");
        let staging = PathBuf::from(raw);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)
        {
            Ok(file) => return Ok((staging, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free staging name after {STAGING_ATTEMPTS} attempts"),
    ))
}

/// Flushes a directory entry change (the rename) to disk where the platform supports it.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Windows cannot open a directory as a file; its rename is flushed with the volume.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use hpm_protocols::ProtocolModuleRegistry;

    use super::{
        Mode, PinError, STAGING_ATTEMPTS, create_staging, parse_args, pin, sha256_hex, unquoted,
    };
    use crate::scratch::Scratch;
    use crate::verify_protocols::ParityError;

    const BASE: &str = "protocols/archetypes/base.hcl";
    const MID: &str = "protocols/mid/protocol.hcl";
    const TOP: &str = "protocols/top/protocol.hcl";
    const PROVIDER: &str = "protocols/aero/provider.hcl";
    const MANIFEST: &str = "protocols/manifest.toml";
    const STALE: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn import_block(name: &str, source: &str, pin: &str) -> String {
        format!(
            "module \"{name}\" {{\n  source  = \"{source}\"\n  version = \"1.0.0\"\n  sha256  = \"sha256:{pin}\"\n}}\n\n"
        )
    }

    fn base_text() -> String {
        String::from("# Base archetype.\ntemplate \"noop\" {\n  description = \"base\"\n}\n")
    }

    fn mid_text(base_pin: &str) -> String {
        format!(
            "# Mid protocol.\n{}protocol \"mid\" {{\n  display_name = \"Mid\"\n}}\n",
            import_block("base", BASE, base_pin)
        )
    }

    fn top_text(mid_pin: &str, base_pin: &str) -> String {
        format!(
            "# Top protocol.\n{}{}protocol \"top\" {{\n  display_name = \"Top\"\n}}\n",
            import_block("mid", MID, mid_pin),
            import_block("base", BASE, base_pin)
        )
    }

    fn manifest_entry(id: &str, kind: &str, path: &str, sha: &str, deps: &[&str]) -> String {
        let deps: Vec<String> = deps.iter().map(|d| format!("\"{d}\"")).collect();
        format!(
            "[[modules]]\nid = \"{id}\"\nkind = \"{kind}\"\npath = \"{path}\"\nversion = \"1.0.0\"\nsha256 = \"{sha}\"  # pinned by xtask\ndepends_on = [{}]\nprotocols = []\n\n",
            deps.join(", ")
        )
    }

    fn manifest(entries: &[String]) -> String {
        format!(
            "# Fixture manifest.\nschema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n\n{}",
            entries.concat()
        )
    }

    /// Three chained modules (top imports mid and base, mid imports base), every pin stale; the
    /// manifest lists the importer first so file order is not dependency order.
    fn chained(tag: &str) -> Scratch {
        let scratch = Scratch::new(&format!("pin-protocols-{tag}"));
        scratch.write(BASE, &base_text());
        scratch.write(MID, &mid_text("TO-BE-PINNED"));
        scratch.write(TOP, &top_text(STALE, STALE));
        scratch.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("top", "protocol", TOP, STALE, &[MID, BASE]),
                manifest_entry("mid", "protocol", MID, STALE, &[BASE]),
                manifest_entry("base", "archetype", BASE, STALE, &[]),
            ]),
        );
        scratch
    }

    fn manifest_sha(scratch: &Scratch, path: &str) -> String {
        let raw: toml::Value = toml::from_str(&scratch.read(MANIFEST)).expect("manifest TOML");
        raw.get("modules")
            .and_then(toml::Value::as_array)
            .and_then(|modules| {
                modules
                    .iter()
                    .find(|m| m.get("path").and_then(toml::Value::as_str) == Some(path))
            })
            .and_then(|m| m.get("sha256"))
            .and_then(toml::Value::as_str)
            .map(String::from)
            .expect("manifest entry")
    }

    #[test]
    fn pin_protocols_rehashes_chained_modules_in_topological_order() {
        let scratch = chained("chain");
        let summary = pin(scratch.root(), Mode::Write).expect("pin");
        assert!(summary.contains("re-pinned 3 file(s)"), "{summary}");

        let base = sha256_hex(base_text().as_bytes());
        let mid_text = mid_text(&base);
        let mid = sha256_hex(mid_text.as_bytes());
        let top_text = top_text(&mid, &base);
        let top = sha256_hex(top_text.as_bytes());

        assert_eq!(scratch.read(BASE), base_text(), "a leaf is never rewritten");
        assert_eq!(scratch.read(MID), mid_text);
        assert_eq!(scratch.read(TOP), top_text);
        assert_eq!(manifest_sha(&scratch, BASE), base);
        assert_eq!(manifest_sha(&scratch, MID), mid);
        assert_eq!(manifest_sha(&scratch, TOP), top);
        assert!(
            scratch.read(MANIFEST).contains("  # pinned by xtask"),
            "comments and layout survive"
        );

        // The registry `verify-protocols` uses agrees: hashes, import edges and DAG.
        let registry = ProtocolModuleRegistry::load_from_workspace(scratch.root());
        assert!(registry.is_ok(), "{registry:?}");
    }

    #[test]
    fn pin_protocols_is_idempotent_and_check_passes_after_pin() {
        let scratch = chained("idem");
        pin(scratch.root(), Mode::Write).expect("first pin");
        let snapshot: Vec<String> = [BASE, MID, TOP, MANIFEST]
            .iter()
            .map(|p| scratch.read(p))
            .collect();
        let again = pin(scratch.root(), Mode::Write).expect("second pin");
        assert!(again.contains("every pin current"), "{again}");
        let after: Vec<String> = [BASE, MID, TOP, MANIFEST]
            .iter()
            .map(|p| scratch.read(p))
            .collect();
        assert_eq!(snapshot, after);
        let check = pin(scratch.root(), Mode::Check).expect("check");
        assert!(check.starts_with("protocols pin --check PASS"), "{check}");
    }

    #[test]
    fn pin_protocols_check_fails_on_drift_and_writes_nothing() {
        let scratch = chained("drift");
        pin(scratch.root(), Mode::Write).expect("pin");
        scratch.write(BASE, &base_text().replace("base", "edited"));
        let before: Vec<String> = [MID, TOP, MANIFEST]
            .iter()
            .map(|p| scratch.read(p))
            .collect();

        let err = pin(scratch.root(), Mode::Check).expect_err("drift must fail");
        let message = err.to_string();
        assert!(
            message.contains("run `cargo run -p xtask -- protocols pin`"),
            "{message}"
        );
        let paths = match err {
            PinError::Drift(paths) => paths,
            _ => Vec::new(),
        };
        assert_eq!(
            paths,
            [MID, TOP, MANIFEST],
            "every importer up the chain: {message}"
        );

        let after: Vec<String> = [MID, TOP, MANIFEST]
            .iter()
            .map(|p| scratch.read(p))
            .collect();
        assert_eq!(before, after, "--check never writes");
    }

    #[test]
    fn pin_protocols_pins_a_provider_without_touching_v1_importers() {
        let scratch = chained("provider");
        pin(scratch.root(), Mode::Write).expect("pin the v1 chain");
        let v1_before: Vec<String> = [BASE, MID, TOP].iter().map(|p| scratch.read(p)).collect();

        let provider = "# Provider (schema 2.0.0).\nprotocol \"aero\" {\n  display_name = \"Aero\"\n}\n\nresource \"stake\" {\n  kind = \"bound\"\n}\n";
        scratch.write(PROVIDER, provider);
        let mut text = scratch.read(MANIFEST);
        text.push_str(&manifest_entry(
            "provider_aero",
            "provider",
            PROVIDER,
            STALE,
            &[],
        ));
        scratch.write(MANIFEST, &text);

        let summary = pin(scratch.root(), Mode::Write).expect("pin the provider");
        assert!(summary.contains("re-pinned 1 file(s)"), "{summary}");
        assert!(summary.ends_with(MANIFEST), "{summary}");
        let v1_after: Vec<String> = [BASE, MID, TOP].iter().map(|p| scratch.read(p)).collect();
        assert_eq!(v1_before, v1_after, "no v1 importer changes");
        assert_eq!(scratch.read(PROVIDER), provider);
        assert_eq!(
            manifest_sha(&scratch, PROVIDER),
            sha256_hex(provider.as_bytes())
        );
        assert!(pin(scratch.root(), Mode::Check).is_ok());

        // `ProtocolModuleRegistry` now accepts `kind = "provider"` entries directly.
        let registry = ProtocolModuleRegistry::load_from_workspace(scratch.root());
        assert!(
            registry.is_ok(),
            "the registry accepts pinned providers: {registry:?}"
        );
    }

    #[test]
    fn pin_protocols_rejects_a_provider_that_imports() {
        let scratch = Scratch::new("pin-protocols-provider-imports");
        scratch.write(BASE, &base_text());
        scratch.write(PROVIDER, &mid_text(STALE));
        scratch.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("base", "archetype", BASE, STALE, &[]),
                manifest_entry("provider_aero", "provider", PROVIDER, STALE, &[BASE]),
            ]),
        );
        let err = pin(scratch.root(), Mode::Write).expect_err("DD-33");
        assert!(err.to_string().contains("DD-33"), "{err}");
    }

    #[test]
    fn pin_protocols_rejects_cycles_unlisted_imports_and_depends_on_drift() {
        let cycle = Scratch::new("pin-protocols-cycle");
        cycle.write(BASE, &import_block("mid", MID, STALE));
        cycle.write(MID, &mid_text(STALE));
        cycle.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("base", "archetype", BASE, STALE, &[MID]),
                manifest_entry("mid", "protocol", MID, STALE, &[BASE]),
            ]),
        );
        let err = pin(cycle.root(), Mode::Write).expect_err("cycle");
        assert!(
            matches!(err, PinError::Cycle(ref paths) if paths.len() == 2),
            "{err}"
        );

        let unlisted = Scratch::new("pin-protocols-unlisted");
        unlisted.write(MID, &mid_text(STALE));
        unlisted.write(
            MANIFEST,
            &manifest(&[manifest_entry("mid", "protocol", MID, STALE, &[BASE])]),
        );
        let err = pin(unlisted.root(), Mode::Write).expect_err("unlisted import");
        assert!(err.to_string().contains("does not list"), "{err}");

        let drift = Scratch::new("pin-protocols-depends-on");
        drift.write(BASE, &base_text());
        drift.write(MID, &mid_text(STALE));
        drift.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("base", "archetype", BASE, STALE, &[]),
                manifest_entry("mid", "protocol", MID, STALE, &[]),
            ]),
        );
        let err = pin(drift.root(), Mode::Write).expect_err("depends_on mismatch");
        assert!(err.to_string().contains("depends_on"), "{err}");
    }

    fn base_and_mid(scratch: &Scratch, mid: &str) {
        scratch.write(BASE, &base_text());
        scratch.write(MID, mid);
        scratch.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("base", "archetype", BASE, STALE, &[]),
                manifest_entry("mid", "protocol", MID, STALE, &[BASE]),
            ]),
        );
    }

    #[test]
    fn pin_protocols_fails_closed_on_pins_it_cannot_splice() {
        for (tag, text) in [
            (
                "no-pin",
                format!("module \"base\" {{\n  source = \"{BASE}\"\n}}\n"),
            ),
            (
                "escaped",
                format!(
                    "module \"base\" {{\n  source = \"{BASE}\"\n  sha256 = \"sha256:\\u0030{}\"\n}}\n",
                    STALE.get(1..).expect("63 digits")
                ),
            ),
            (
                "template",
                format!(
                    "module \"base\" {{\n  source = \"{BASE}\"\n  sha256 = \"sha256:${{var.pin}}\"\n}}\n"
                ),
            ),
            (
                "no-prefix",
                format!("module \"base\" {{\n  source = \"{BASE}\"\n  sha256 = \"{STALE}\"\n}}\n"),
            ),
            (
                "unparsable",
                format!("module \"base\" {{\n  source = \"{BASE}\"\n"),
            ),
        ] {
            let scratch = Scratch::new(&format!("pin-protocols-{tag}"));
            base_and_mid(&scratch, &text);
            let err = pin(scratch.root(), Mode::Write).expect_err(tag);
            assert!(matches!(err, PinError::Unpinnable { .. }), "{tag}: {err}");
            assert_eq!(scratch.read(MID), text, "{tag}: nothing written");
        }

        // A block inside a comment is no import, so the manifest's depends_on disagrees.
        let scratch = Scratch::new("pin-protocols-commented");
        let text = format!("/*\n{}*/\n", import_block("base", BASE, STALE));
        base_and_mid(&scratch, &text);
        let err = pin(scratch.root(), Mode::Write).expect_err("commented-out import");
        assert!(matches!(err, PinError::Import { .. }), "{err}");
        assert_eq!(scratch.read(MID), text, "nothing written");
    }

    #[test]
    fn pin_protocols_rewrites_the_pin_the_compiler_reads_not_a_decoy() {
        let scratch = Scratch::new("pin-protocols-decoy");
        let base = sha256_hex(base_text().as_bytes());
        // The real block's header shares its line with a comment; a commented-out block above it
        // carries the correct digest.
        let mid = format!(
            "/*\n{}*/\n/* real */ {}",
            import_block("base", BASE, &base),
            import_block("base", BASE, STALE)
        );
        base_and_mid(&scratch, &mid);
        // In the manifest, a multi-line string holds a line that looks like the right pin.
        let decoy = format!("notes = \"\"\"\nsha256 = \"{base}\"\n\"\"\"\n");
        let text = scratch.read(MANIFEST).replacen(
            "depends_on = []",
            &format!("depends_on = []\n{decoy}"),
            1,
        );
        scratch.write(MANIFEST, &text);

        let err = pin(scratch.root(), Mode::Check).expect_err("both real pins are stale");
        assert!(
            matches!(err, PinError::Drift(ref paths) if paths == &[MID, MANIFEST]),
            "{err}"
        );
        pin(scratch.root(), Mode::Write).expect("pin");
        let mid_after = scratch.read(MID);
        assert_eq!(
            mid_after,
            format!(
                "/*\n{}*/\n/* real */ {}",
                import_block("base", BASE, &base),
                import_block("base", BASE, &base)
            )
        );
        assert!(
            scratch.read(MANIFEST).contains(&decoy),
            "the decoy is untouched"
        );
        assert_eq!(manifest_sha(&scratch, BASE), base);
        assert_eq!(
            manifest_sha(&scratch, MID),
            sha256_hex(mid_after.as_bytes())
        );
        assert!(pin(scratch.root(), Mode::Check).is_ok());
        let registry = ProtocolModuleRegistry::load_from_workspace(scratch.root());
        assert!(registry.is_ok(), "{registry:?}");
    }

    #[test]
    fn pin_protocols_writes_lowercase_hex() {
        let scratch = chained("case");
        pin(scratch.root(), Mode::Write).expect("pin");
        let base = sha256_hex(base_text().as_bytes());
        let text = scratch
            .read(MANIFEST)
            .replacen(&base, &base.to_uppercase(), 1);
        scratch.write(MANIFEST, &text);
        assert!(
            ProtocolModuleRegistry::load_from_workspace(scratch.root()).is_ok(),
            "the registry compares case-insensitively"
        );
        let err = pin(scratch.root(), Mode::Check).expect_err("uppercase is drift");
        assert!(
            matches!(err, PinError::Drift(ref paths) if paths == &[MANIFEST]),
            "{err}"
        );
        pin(scratch.root(), Mode::Write).expect("re-pin");
        assert_eq!(manifest_sha(&scratch, BASE), base);
    }

    #[test]
    fn pin_protocols_rejects_unknown_kinds_and_bad_paths() {
        let scratch = Scratch::new("pin-protocols-kind");
        scratch.write(BASE, &base_text());
        scratch.write(
            MANIFEST,
            &manifest(&[manifest_entry("base", "plugin", BASE, STALE, &[])]),
        );
        assert!(matches!(
            pin(scratch.root(), Mode::Write),
            Err(PinError::Manifest(_))
        ));
        scratch.write(
            MANIFEST,
            &manifest(&[manifest_entry(
                "x",
                "archetype",
                "protocols/../x.hcl",
                STALE,
                &[],
            )]),
        );
        assert!(matches!(
            pin(scratch.root(), Mode::Write),
            Err(PinError::Manifest(_))
        ));
        scratch.write(
            MANIFEST,
            &manifest(&[manifest_entry("base", "archetype", BASE, STALE, &[])])
                .replace("schema_version = \"1.0.0\"", "schema_version = \"9.9.9\""),
        );
        let err = pin(scratch.root(), Mode::Write).expect_err("schema_version");
        assert!(err.to_string().contains("schema_version"), "{err}");
    }

    #[test]
    fn pin_protocols_parses_literals_and_args() {
        let text = r#"sha256 = "abc"  # note"#;
        assert_eq!(unquoted(text, 9..14, "abc"), Some(10..13));
        assert_eq!(
            unquoted(text, 9..14, "abd"),
            None,
            "raw text must equal the value"
        );
        assert_eq!(
            unquoted(text, 10..13, "abc"),
            None,
            "the span covers the quotes"
        );
        assert_eq!(
            unquoted("x = 'abc'", 4..9, "abc"),
            None,
            "double quotes only"
        );
        assert_eq!(unquoted(text, 9..99, "abc"), None);

        let args = |a: &[&str]| parse_args(&a.iter().map(|s| String::from(*s)).collect::<Vec<_>>());
        assert_eq!(args(&["pin"]).ok(), Some(Mode::Write));
        assert_eq!(args(&["pin", "--check"]).ok(), Some(Mode::Check));
        assert!(args(&[]).is_err());
        assert!(args(&["pin", "--force"]).is_err());
        assert!(args(&["verify"]).is_err());
    }

    /// Every entry of the directory holding `rel`, by name.
    fn siblings(scratch: &Scratch, rel: &str) -> Vec<String> {
        let dir = scratch.root().join(rel);
        let dir = dir.parent().expect("a file path has a parent");
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read the module directory")
            .map(|entry| {
                entry
                    .expect("directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn pin_protocols_write_leaves_an_existing_sibling_alone() {
        let scratch = chained("sibling");
        // A file that happens to carry the name a fixed staging scheme would pick.
        let sibling = format!("{MID}.pin-tmp");
        scratch.write(&sibling, "not the pinner's\n");
        pin(scratch.root(), Mode::Write).expect("pin");
        assert_eq!(
            scratch.read(&sibling),
            "not the pinner's\n",
            "a pre-existing sibling is neither overwritten nor renamed over the module"
        );
        assert_eq!(
            siblings(&scratch, MID),
            ["protocol.hcl", "protocol.hcl.pin-tmp"]
        );
        assert!(
            pin(scratch.root(), Mode::Check).is_ok(),
            "the module itself was re-pinned"
        );
    }

    #[test]
    fn pin_protocols_write_leaves_no_staging_file_behind() {
        let scratch = chained("no-staging");
        pin(scratch.root(), Mode::Write).expect("pin");
        assert_eq!(siblings(&scratch, BASE), ["base.hcl"]);
        assert_eq!(siblings(&scratch, MID), ["protocol.hcl"]);
        assert_eq!(siblings(&scratch, TOP), ["protocol.hcl"]);
        assert_eq!(
            siblings(&scratch, MANIFEST),
            ["archetypes", "manifest.toml", "mid", "top"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn pin_protocols_write_never_follows_a_symlinked_sibling() {
        use std::os::unix::fs::symlink;

        let scratch = chained("symlinked-sibling");
        let outside = Scratch::new("pin-protocols-outside");
        outside.write("victim.txt", "outside the workspace\n");
        let sibling = scratch.root().join(format!("{MID}.pin-tmp"));
        symlink(outside.root().join("victim.txt"), &sibling).expect("plant the symlink");
        let mid_before = scratch.read(MID);

        // `protocols/` may hold no symlink (the `verify-protocols` parity walk), so the pin fails
        // closed before writing anything; `create_staging` skips a planted link on its own too
        // (`pin_protocols_staging_skips_taken_names_without_following_them`).
        let err = pin(scratch.root(), Mode::Write).expect_err("a symlink under protocols/");
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(
            outside.read("victim.txt"),
            "outside the workspace\n",
            "the write never follows a symlink out of the workspace"
        );
        assert!(
            fs::symlink_metadata(&sibling)
                .expect("the symlink is still there")
                .is_symlink(),
            "the planted symlink is left alone"
        );
        assert!(
            fs::symlink_metadata(scratch.root().join(MID))
                .expect("the module")
                .is_file(),
            "the module stays a regular file"
        );
        assert_eq!(scratch.read(MID), mid_before, "nothing is written");
    }

    #[cfg(unix)]
    #[test]
    fn pin_protocols_staging_skips_taken_names_without_following_them() {
        use std::ffi::OsStr;
        use std::os::unix::fs::symlink;

        let scratch = Scratch::new("pin-protocols-staging");
        let outside = Scratch::new("pin-protocols-staging-outside");
        outside.write("victim.txt", "outside the workspace\n");
        // Every name the next attempts of this process would try is already a symlink out.
        let planted: Vec<_> = (0..u64::from(STAGING_ATTEMPTS) * 4)
            .map(|sequence| {
                let link = scratch
                    .root()
                    .join(format!(".m.hcl.{}-{sequence}.pin-tmp", std::process::id()));
                symlink(outside.root().join("victim.txt"), &link).expect("plant");
                link
            })
            .collect();
        match create_staging(scratch.root(), OsStr::new("m.hcl")) {
            Ok((staging, _)) => assert!(!planted.contains(&staging), "{staging:?} was taken"),
            Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}"),
        }
        assert_eq!(outside.read("victim.txt"), "outside the workspace\n");
        assert!(
            planted
                .iter()
                .all(|link| fs::symlink_metadata(link).is_ok_and(|meta| meta.is_symlink())),
            "no planted link is opened or replaced"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pin_protocols_write_keeps_the_module_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = chained("permissions");
        let mid = scratch.root().join(MID);
        fs::set_permissions(&mid, fs::Permissions::from_mode(0o640)).expect("chmod");
        pin(scratch.root(), Mode::Write).expect("pin");
        assert_eq!(
            fs::metadata(&mid).expect("the module").permissions().mode() & 0o777,
            0o640,
            "a re-pinned module keeps its mode"
        );
    }

    #[test]
    fn pin_protocols_check_fails_on_a_module_the_manifest_does_not_list() {
        for (tag, modules) in [("omitted", ""), ("empty", "modules = []\n")] {
            let scratch = Scratch::new(&format!("pin-protocols-parity-{tag}"));
            scratch.write(BASE, &base_text());
            scratch.write(MANIFEST, &format!("{}{modules}", manifest(&[])));
            for mode in [Mode::Check, Mode::Write] {
                let err = pin(scratch.root(), mode)
                    .expect_err("a module on disk that the manifest omits is never current");
                let message = err.to_string();
                assert!(
                    message.contains("unpinned_on_disk") && message.contains(BASE),
                    "{tag} {mode:?}: {message}"
                );
            }
        }

        // A stray module beside a fully pinned chain fails too.
        let scratch = chained("parity-stray");
        pin(scratch.root(), Mode::Write).expect("pin the chain");
        scratch.write("protocols/stray/protocol.hcl", &base_text());
        let err = pin(scratch.root(), Mode::Check).expect_err("stray module");
        assert!(
            err.to_string().contains("protocols/stray/protocol.hcl"),
            "{err}"
        );
    }

    #[test]
    fn pin_protocols_refuses_an_empty_manifest_over_an_empty_tree() {
        for (tag, modules) in [("omitted", ""), ("empty", "modules = []\n")] {
            let scratch = Scratch::new(&format!("pin-protocols-empty-{tag}"));
            scratch.write(MANIFEST, &format!("{}{modules}", manifest(&[])));
            for mode in [Mode::Check, Mode::Write] {
                let err = pin(scratch.root(), mode)
                    .expect_err("zero modules pins and checks nothing; it never passes");
                assert!(
                    matches!(err, PinError::Parity(ParityError::Empty)),
                    "{tag} {mode:?}: {err}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn pin_protocols_check_refuses_a_module_whose_name_aliases_a_listed_one() {
        // A pinned chain of three modules, then a fourth file named `archetypes\base.hcl` directly
        // under protocols/: a backslash-to-slash rewrite made it the key of the listed base module,
        // so `--check` passed over a module nothing hashed.
        let scratch = chained("parity-backslash");
        pin(scratch.root(), Mode::Write).expect("pin the chain");
        pin(scratch.root(), Mode::Check).expect("the pinned chain is current");
        scratch.write("protocols/archetypes\\base.hcl", &base_text());
        for mode in [Mode::Check, Mode::Write] {
            let err = pin(scratch.root(), mode).expect_err("a module the manifest cannot name");
            assert!(
                matches!(err, PinError::Parity(ParityError::Unrepresentable(_))),
                "{mode:?}: {err}"
            );
        }
    }

    #[test]
    fn pin_protocols_check_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let summary = pin(root, Mode::Check);
        assert!(summary.is_ok(), "protocols pin --check failed: {summary:?}");
    }

    fn reference_dependency_order(
        modules: &std::collections::BTreeMap<String, super::Module>,
    ) -> Result<Vec<String>, String> {
        let mut pending: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
            std::collections::BTreeMap::new();
        for (path, module) in modules {
            let mut deps = std::collections::BTreeSet::new();
            for pin in &module.imports {
                let Some((dep, _)) = modules.get_key_value(pin.source.as_str()) else {
                    return Err(PinError::Import {
                        path: path.clone(),
                        detail: format!(
                            "imports `{}`, which {} does not list",
                            pin.source,
                            super::MANIFEST_PATH
                        ),
                    }
                    .to_string());
                };
                deps.insert(dep.as_str());
            }
            pending.insert(path.as_str(), deps);
        }
        let mut order = Vec::with_capacity(pending.len());
        while let Some(next) = pending
            .iter()
            .find_map(|(path, deps)| deps.is_empty().then_some(*path))
        {
            pending.remove(next);
            order.push(String::from(next));
            for deps in pending.values_mut() {
                deps.remove(next);
            }
        }
        if pending.is_empty() {
            Ok(order)
        } else {
            Err(
                PinError::Cycle(pending.keys().map(|path| String::from(*path)).collect())
                    .to_string(),
            )
        }
    }

    fn synthetic_module(deps: &[&str]) -> super::Module {
        super::Module {
            text: String::new(),
            imports: deps
                .iter()
                .map(|&source| super::ImportPin {
                    source: String::from(source),
                    value: 0..0,
                })
                .collect(),
        }
    }

    #[test]
    fn dependency_order_matches_reference_across_dags_duplicates_cycles_and_stress() {
        use std::collections::BTreeMap;

        // 1. Empty graph.
        let empty = BTreeMap::new();
        assert_eq!(
            super::dependency_order(&empty)
                .map(|v| v
                    .into_iter()
                    .map(|(p, _)| String::from(p))
                    .collect::<Vec<_>>())
                .map_err(|e| e.to_string()),
            reference_dependency_order(&empty),
            "empty graph parity"
        );

        // 2. Non-trivial tie-breaking (releasing leaf unlocks lexicographically smaller path) +
        //    duplicate imports of the same dependency inside one module.
        let mut tie_and_dup = BTreeMap::new();
        tie_and_dup.insert(String::from("protocols/m_leaf.hcl"), synthetic_module(&[]));
        tie_and_dup.insert(
            String::from("protocols/a_unlocked.hcl"),
            synthetic_module(&["protocols/m_leaf.hcl", "protocols/m_leaf.hcl"]),
        );
        tie_and_dup.insert(String::from("protocols/z_leaf.hcl"), synthetic_module(&[]));
        tie_and_dup.insert(
            String::from("protocols/b_join.hcl"),
            synthetic_module(&["protocols/a_unlocked.hcl", "protocols/z_leaf.hcl"]),
        );

        // 3. Partial cycle with both acyclic leaf and downstream importer.
        let mut partial_cycle = BTreeMap::new();
        partial_cycle.insert(String::from("protocols/a_ok.hcl"), synthetic_module(&[]));
        partial_cycle.insert(
            String::from("protocols/c_1.hcl"),
            synthetic_module(&["protocols/c_2.hcl", "protocols/a_ok.hcl"]),
        );
        partial_cycle.insert(
            String::from("protocols/c_2.hcl"),
            synthetic_module(&["protocols/c_1.hcl"]),
        );
        partial_cycle.insert(
            String::from("protocols/d_downstream.hcl"),
            synthetic_module(&["protocols/c_1.hcl"]),
        );

        // 4. Self-loop.
        let mut self_loop = BTreeMap::new();
        self_loop.insert(
            String::from("protocols/self.hcl"),
            synthetic_module(&["protocols/self.hcl"]),
        );

        // 5. Unlisted import error.
        let mut unlisted = BTreeMap::new();
        unlisted.insert(
            String::from("protocols/bad.hcl"),
            synthetic_module(&["protocols/missing.hcl"]),
        );

        // 6. Stress DAG (400 modules with pseudo-random back-edges & reversed path tie-breaking).
        let mut stress = BTreeMap::new();
        let n = 400usize;
        let names: Vec<String> = (0..n)
            .map(|i| {
                let rev = n.saturating_sub(1).saturating_sub(i);
                format!("protocols/m_{rev:04}_{i:04}.hcl")
            })
            .collect();
        for (i, name) in names.iter().enumerate() {
            let mut deps = Vec::new();
            if i > 0
                && let Some(prev) = names.get(i.saturating_sub(1))
            {
                deps.push(prev.as_str());
            }
            if i >= 7
                && let Some(back) = names.get(i.saturating_sub(7))
            {
                deps.push(back.as_str());
            }
            if i >= 23
                && let Some(back) = names.get(i.saturating_sub(23))
            {
                deps.push(back.as_str());
            }
            stress.insert(name.clone(), synthetic_module(&deps));
        }

        for (label, graph) in [
            ("tie-and-dup", tie_and_dup),
            ("partial-cycle", partial_cycle),
            ("self-loop", self_loop),
            ("unlisted", unlisted),
            ("stress-400", stress),
        ] {
            let expected = reference_dependency_order(&graph);
            let actual = super::dependency_order(&graph)
                .map(|v| {
                    v.into_iter()
                        .map(|(p, _)| String::from(p))
                        .collect::<Vec<_>>()
                })
                .map_err(|e| e.to_string());
            assert_eq!(actual, expected, "dependency_order parity for `{label}`");
        }
    }

    #[test]
    fn parallel_load_preserves_exact_manifest_error_priority_and_parity_ordering() {
        // 1. Multiple failing modules + disk-parity violation -> earliest manifest entry wins.
        let scratch = Scratch::new("pin-protocols-err-priority");
        scratch.write(BASE, "not valid hcl {{{");
        scratch.write(MID, "also broken {{{");
        scratch.write("protocols/unlisted/extra.hcl", &base_text());
        scratch.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("base", "archetype", BASE, STALE, &[]),
                manifest_entry("mid", "protocol", MID, STALE, &[]),
            ]),
        );
        let err = pin(scratch.root(), Mode::Check).expect_err("broken module fails first");
        assert!(
            matches!(err, PinError::Unpinnable { ref path, .. } if path == BASE),
            "expected earliest manifest entry error for {BASE}, got {err:?}"
        );

        // 2. Earlier module error beats later manifest duplicate-id error (exact sequential order).
        let scratch_meta = Scratch::new("pin-protocols-meta-priority");
        scratch_meta.write(BASE, "not valid hcl {{{");
        scratch_meta.write(MID, &base_text());
        scratch_meta.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("dup", "archetype", BASE, STALE, &[]),
                manifest_entry("dup", "protocol", MID, STALE, &[]),
            ]),
        );
        let err_meta =
            pin(scratch_meta.root(), Mode::Check).expect_err("earlier module beats later dup id");
        assert!(
            matches!(err_meta, PinError::Unpinnable { ref path, .. } if path == BASE),
            "expected {BASE} unpinnable before later duplicate id, got {err_meta:?}"
        );

        // 3. When all modules load cleanly, overlapped disk-parity failure is still surfaced.
        let scratch_parity = Scratch::new("pin-protocols-parity-overlap");
        scratch_parity.write(BASE, &base_text());
        scratch_parity.write(MID, &mid_text(STALE));
        scratch_parity.write("protocols/unlisted/stray.hcl", &base_text());
        scratch_parity.write(
            MANIFEST,
            &manifest(&[
                manifest_entry("base", "archetype", BASE, STALE, &[]),
                manifest_entry("mid", "protocol", MID, STALE, &[BASE]),
            ]),
        );
        let err_parity =
            pin(scratch_parity.root(), Mode::Check).expect_err("stray disk file must fail parity");
        assert!(
            matches!(err_parity, PinError::Parity(_)),
            "expected Parity error, got {err_parity:?}"
        );
    }

    #[test]
    fn parallel_batch_write_preserves_contents_permissions_and_leaves_no_staging_files() {
        let scratch = Scratch::new("pin-protocols-batch-write");
        let leaf = "protocols/archetypes/leaf.hcl";
        scratch.write(leaf, &base_text());
        let mut entries = vec![manifest_entry("leaf", "archetype", leaf, STALE, &[])];
        let mut mod_paths = Vec::new();
        for idx in 0..24usize {
            // Mix shared parent directories (`protocols/group_0`, `protocols/group_1`) and
            // distinct subdirectories so both directory deduplication and parallel `sync_dir`
            // are exercised.
            let rel = if idx < 8 {
                format!("protocols/shared/mod_{idx:02}.hcl")
            } else {
                format!("protocols/mod_{idx:02}/protocol.hcl")
            };
            let body = format!(
                "# Batch module {idx}.\n{}protocol \"m{idx:02}\" {{\n  display_name = \"M{idx}\"\n}}\n",
                import_block("leaf", leaf, STALE)
            );
            scratch.write(&rel, &body);
            entries.push(manifest_entry(
                &format!("m{idx:02}"),
                "protocol",
                &rel,
                STALE,
                &[leaf],
            ));
            mod_paths.push(rel);
        }
        scratch.write(MANIFEST, &manifest(&entries));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let first = mod_paths.first().expect("first module path");
            let sample_path = scratch.root().join(first);
            fs::set_permissions(&sample_path, fs::Permissions::from_mode(0o640))
                .expect("set 0640 mode");
        }

        let summary = pin(scratch.root(), Mode::Write).expect("batch pin write");
        assert!(summary.contains("re-pinned 25 file(s)"), "{summary}");
        let check = pin(scratch.root(), Mode::Check).expect("idempotent pin check");
        assert!(check.contains("PASS: 25 modules"), "{check}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let first = mod_paths.first().expect("first module path");
            let mode = fs::symlink_metadata(scratch.root().join(first))
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o640, "batch rewrite must preserve file mode bits");
        }

        // Verify exact SHA-256 parity for every rewritten module and zero stray `.pin-tmp` files.
        for rel in &mod_paths {
            let disk_sha = sha256_hex(scratch.read(rel).as_bytes());
            assert_eq!(
                manifest_sha(&scratch, rel),
                disk_sha,
                "manifest pin for {rel}"
            );
        }
        let mut stack = vec![scratch.root().join("protocols")];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("read_dir") {
                let entry = entry.expect("dir entry");
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    assert!(
                        !name.ends_with(".pin-tmp"),
                        "leftover staging file found: {}",
                        path.display()
                    );
                }
            }
        }
    }

    #[test]
    fn parallel_batch_write_confinement_error_aborts_before_modifying_earlier_files() {
        let scratch = Scratch::new("pin-protocols-batch-confinement");
        scratch.write(BASE, "original-base");
        scratch.write(MID, "original-mid");
        let rewrites = vec![
            super::Rewrite {
                path: String::from(BASE),
                text: String::from("updated-base"),
            },
            super::Rewrite {
                path: String::from("protocols/../escape.hcl"),
                text: String::from("bad"),
            },
        ];
        let err = super::write_rewrites_atomically(scratch.root(), &rewrites)
            .expect_err("parent traversal must fail confinement");
        assert!(matches!(err, PinError::Confinement { .. }), "got {err:?}");
        assert_eq!(
            scratch.read(BASE),
            "original-base",
            "earlier target must stay untouched when a later path fails confinement"
        );
    }
}

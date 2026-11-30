//! `xtask protocols pin [--check]`: re-pins the content-addressed protocol modules (design §5.1).
//!
//! Every module in `protocols/manifest.toml` is hashed in dependency order. Before a module is
//! hashed, the `sha256 = "sha256:…"` pin of each of its `module` imports is set to the fresh digest
//! of the module it names; then the module's own manifest `sha256` is set. A change to a leaf thus
//! ripples through every importer, and a second run changes nothing. `--check` computes the same
//! rewrite in memory and fails, listing the files, if any would change (the CI step).
//!
//! The manifest is read with `toml` and the imports with `hpm-hcl`'s parser; the pins are then
//! located line by line and cross-checked against both, so a layout the line scanner does not
//! understand fails closed instead of being rewritten blindly. Every `kind` is pinned the same
//! way, including schema-2.0.0 providers (`kind = "provider"`), which import nothing (DD-33).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Component, Path};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// Workspace-relative path of the protocol manifest.
const MANIFEST_PATH: &str = "protocols/manifest.toml";

/// Prefix of an import pin's value inside an `.hcl` module.
const PIN_PREFIX: &str = "sha256:";

/// What `xtask protocols pin` does with the computed pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Rewrite every file whose pins changed.
    Write,
    /// Change nothing; fail if any file would change.
    Check,
}

/// Classification of a manifest entry; any other `kind` is a manifest error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ModuleKind {
    Archetype,
    Protocol,
    Catalog,
    /// A schema-2.0.0 provider file; it imports no other module (DD-33).
    Provider,
}

#[derive(Debug, Deserialize)]
struct RawManifest {
    hash_algorithm: String,
    #[serde(default)]
    modules: Vec<RawModule>,
}

#[derive(Debug, Deserialize)]
struct RawModule {
    id: String,
    kind: ModuleKind,
    path: String,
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

/// Failure of `xtask protocols pin`.
#[derive(Debug)]
enum PinError {
    Usage(String),
    Io { path: String, source: io::Error },
    Manifest(String),
    Layout { path: String, detail: String },
    Import { path: String, detail: String },
    Cycle(Vec<String>),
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
            Self::Manifest(detail) => write!(f, "{MANIFEST_PATH}: {detail}"),
            Self::Layout { path, detail } => write!(f, "{path}: cannot locate the pins: {detail}"),
            Self::Import { path, detail } => write!(f, "{path}: {detail}"),
            Self::Cycle(paths) => write!(
                f,
                "module imports form a cycle through: {}",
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
            "protocols pin{} PASS: {modules} modules hashed in dependency order, every pin current",
            if mode == Mode::Check { " --check" } else { "" }
        )),
        (Mode::Check, false) => Err(PinError::Drift(
            rewrites.into_iter().map(|rewrite| rewrite.path).collect(),
        )),
        (Mode::Write, false) => {
            for rewrite in &rewrites {
                write_atomically(workspace_root, rewrite)?;
            }
            let paths: Vec<&str> = rewrites.iter().map(|r| r.path.as_str()).collect();
            Ok(format!(
                "protocols pin: {modules} modules hashed in dependency order; re-pinned {} file(s):\n  - {}",
                paths.len(),
                paths.join("\n  - ")
            ))
        }
    }
}

/// Reads the manifest and every module it lists, and locates every pin.
fn load(workspace_root: &Path) -> Result<Tree, PinError> {
    let manifest = read_confined(workspace_root, MANIFEST_PATH)?;
    let raw: RawManifest = toml::from_str(&manifest)
        .map_err(|err| PinError::Manifest(format!("invalid TOML: {err}")))?;
    if raw.hash_algorithm != "sha256" {
        return Err(PinError::Manifest(format!(
            "hash_algorithm is `{}`, expected `sha256`",
            raw.hash_algorithm
        )));
    }
    let manifest_pins = scan_manifest_pins(&manifest)?;
    let listed: Vec<&str> = raw.modules.iter().map(|m| m.path.as_str()).collect();
    let scanned: Vec<&str> = manifest_pins.iter().map(|p| p.path.as_str()).collect();
    if listed != scanned {
        return Err(PinError::Manifest(String::from(
            "every [[modules]] entry needs one `path = \"…\"` and one `sha256 = \"…\"` line",
        )));
    }

    let mut ids = BTreeSet::new();
    let mut modules = BTreeMap::new();
    for entry in raw.modules {
        validate_module_path(&entry.path)?;
        if !ids.insert(entry.id.clone()) {
            return Err(PinError::Manifest(format!(
                "duplicate module id `{}`",
                entry.id
            )));
        }
        let text = read_confined(workspace_root, &entry.path)?;
        let imports = scan_import_pins(&entry.path, &text)?;
        check_imports(&entry, &imports)?;
        let module = Module { text, imports };
        if modules.insert(entry.path.clone(), module).is_some() {
            return Err(PinError::Manifest(format!(
                "duplicate module path `{}`",
                entry.path
            )));
        }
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
    if entry.kind == ModuleKind::Provider && !imports.is_empty() {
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

/// Computes every file whose pins change, hashing modules in dependency order.
fn plan(tree: &Tree) -> Result<Vec<Rewrite>, PinError> {
    let mut digests: BTreeMap<&str, String> = BTreeMap::new();
    let mut rewrites = Vec::new();
    for path in dependency_order(&tree.modules)? {
        let Some(module) = tree.modules.get(path) else {
            continue;
        };
        let replacements = module
            .imports
            .iter()
            .map(|pin| {
                digests
                    .get(pin.source.as_str())
                    .map(|digest| (pin.value.clone(), format!("{PIN_PREFIX}{digest}")))
                    .ok_or_else(|| PinError::Import {
                        path: String::from(path),
                        detail: format!("imports `{}`, which is not hashed yet", pin.source),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let text = splice(path, &module.text, &replacements)?;
        digests.insert(path, sha256_hex(text.as_bytes()));
        if text != module.text {
            rewrites.push(Rewrite {
                path: String::from(path),
                text,
            });
        }
    }

    let replacements = tree
        .manifest_pins
        .iter()
        .map(|pin| {
            digests
                .get(pin.path.as_str())
                .map(|digest| (pin.value.clone(), digest.clone()))
                .ok_or_else(|| PinError::Manifest(format!("`{}` was not hashed", pin.path)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let manifest = splice(MANIFEST_PATH, &tree.manifest, &replacements)?;
    if manifest != tree.manifest {
        rewrites.push(Rewrite {
            path: String::from(MANIFEST_PATH),
            text: manifest,
        });
    }
    Ok(rewrites)
}

/// Module paths ordered so that every module comes after all modules it imports; ties are broken
/// by path, so the order is deterministic.
fn dependency_order(modules: &BTreeMap<String, Module>) -> Result<Vec<&str>, PinError> {
    let mut pending: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (path, module) in modules {
        let mut deps = BTreeSet::new();
        for pin in &module.imports {
            let Some((dep, _)) = modules.get_key_value(pin.source.as_str()) else {
                return Err(PinError::Import {
                    path: path.clone(),
                    detail: format!(
                        "imports `{}`, which {MANIFEST_PATH} does not list",
                        pin.source
                    ),
                });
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
        for deps in pending.values_mut() {
            deps.remove(next);
        }
        order.push(next);
    }
    if pending.is_empty() {
        Ok(order)
    } else {
        Err(PinError::Cycle(
            pending.keys().map(|path| String::from(*path)).collect(),
        ))
    }
}

/// Locates the pin of every top-level `module` block of an `.hcl` module, in file order.
///
/// The canonical layout is one attribute per line:
///
/// ```hcl
/// module "lending" {
///   source  = "protocols/archetypes/lending_aave.hcl"
///   version = "1.0.0"
///   sha256  = "sha256:6152…"
/// }
/// ```
///
/// The result is cross-checked against `hpm-hcl`'s parser, so a module block in any other layout
/// (or one hidden from the line scanner, such as inside a block comment) fails closed.
fn scan_import_pins(path: &str, text: &str) -> Result<Vec<ImportPin>, PinError> {
    let layout = |line: usize, detail: &str| PinError::Layout {
        path: String::from(path),
        detail: format!("line {line}: {detail}"),
    };
    let mut pins = Vec::new();
    let mut open: Option<OpenModule> = None;
    let mut line_start = 0usize;
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        let line_no = index.saturating_add(1);
        let trimmed = raw.trim();
        match open.as_mut() {
            None => {
                if let Some(header) = module_header(trimmed) {
                    if header != "{" {
                        return Err(layout(
                            line_no,
                            "a module block must open with `{` and put each attribute on its own line",
                        ));
                    }
                    open = Some(OpenModule::new(line_no));
                }
            }
            Some(block) if trimmed == "}" => {
                pins.push(
                    block
                        .finish()
                        .map_err(|detail| layout(block.line, detail))?,
                );
                open = None;
            }
            Some(_) if trimmed.contains(['{', '}']) => {
                return Err(layout(
                    line_no,
                    "nested blocks or braces inside a module block are not supported",
                ));
            }
            Some(block) => {
                if let Some(attribute) = Attribute::parse(raw) {
                    block
                        .record(attribute, line_start)
                        .map_err(|detail| layout(line_no, detail))?;
                }
            }
        }
        line_start = line_start.saturating_add(raw.len());
    }
    if let Some(block) = open {
        return Err(layout(block.line, "module block is never closed"));
    }

    let parsed =
        hpm_hcl::extract_module_import_sources(path, text).map_err(|detail| PinError::Layout {
            path: String::from(path),
            detail,
        })?;
    let scanned: Vec<&str> = pins.iter().map(|pin| pin.source.as_str()).collect();
    if parsed != scanned {
        return Err(PinError::Layout {
            path: String::from(path),
            detail: format!(
                "the parser sees module imports {parsed:?} but the line scanner sees {scanned:?}; \
                 write each module block in the canonical layout"
            ),
        });
    }
    Ok(pins)
}

/// The text after `module "<label>"` on a module header line, or `None` for any other line.
fn module_header(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("module")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let label_and_rest = rest.trim_start().strip_prefix('"')?;
    let (_, after_label) = label_and_rest.split_once('"')?;
    Some(after_label.trim())
}

/// A module block whose closing brace has not been seen yet.
#[derive(Debug)]
struct OpenModule {
    line: usize,
    source: Option<String>,
    pin: Option<Range<usize>>,
}

impl OpenModule {
    const fn new(line: usize) -> Self {
        Self {
            line,
            source: None,
            pin: None,
        }
    }

    fn record(&mut self, attribute: Attribute<'_>, line_start: usize) -> Result<(), &'static str> {
        match attribute.key {
            "source" if self.source.is_some() => Err("duplicate `source`"),
            "source" => {
                self.source = Some(String::from(attribute.value));
                Ok(())
            }
            "sha256" if self.pin.is_some() => Err("duplicate `sha256`"),
            "sha256" if !attribute.value.starts_with(PIN_PREFIX) => {
                Err("`sha256` must be a string starting with `sha256:`")
            }
            "sha256" => {
                self.pin = Some(attribute.span_in_file(line_start));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn finish(&self) -> Result<ImportPin, &'static str> {
        match (&self.source, &self.pin) {
            (Some(source), Some(value)) => Ok(ImportPin {
                source: source.clone(),
                value: value.clone(),
            }),
            (None, _) => Err("module block without a `source` string"),
            (Some(_), None) => Err("module block without a `sha256` pin"),
        }
    }
}

/// A `key = "value"` line, optionally followed by a `#` or `//` comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Attribute<'a> {
    key: &'a str,
    value: &'a str,
    /// Byte range of `value` within its line.
    span: (usize, usize),
}

impl<'a> Attribute<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (key, rest) = line.split_once('=')?;
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let open = line.len().checked_sub(rest.trim_start().len())?;
        let after_open = line.get(open..)?.strip_prefix('"')?;
        let (value, tail) = after_open.split_once('"')?;
        let tail = tail.trim();
        if !(tail.is_empty() || tail.starts_with('#') || tail.starts_with("//")) {
            return None;
        }
        let start = open.checked_add(1)?;
        Some(Self {
            key,
            value,
            span: (start, start.checked_add(value.len())?),
        })
    }

    const fn span_in_file(&self, line_start: usize) -> Range<usize> {
        line_start.saturating_add(self.span.0)..line_start.saturating_add(self.span.1)
    }
}

/// Locates the `sha256` value of every `[[modules]]` entry of the manifest, in file order.
fn scan_manifest_pins(manifest: &str) -> Result<Vec<ManifestPin>, PinError> {
    let mut pins = Vec::new();
    let mut entry: Option<(Option<String>, Option<Range<usize>>)> = None;
    let mut line_start = 0usize;
    for raw in manifest.split_inclusive('\n') {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') {
            if let Some(done) = entry.take() {
                pins.push(finish_manifest_entry(done)?);
            }
            if trimmed == "[[modules]]" {
                entry = Some((None, None));
            }
        } else if let Some((path, value)) = entry.as_mut()
            && let Some(attribute) = Attribute::parse(raw)
        {
            match attribute.key {
                "path" => *path = Some(String::from(attribute.value)),
                "sha256" => *value = Some(attribute.span_in_file(line_start)),
                _ => {}
            }
        }
        line_start = line_start.saturating_add(raw.len());
    }
    if let Some(done) = entry {
        pins.push(finish_manifest_entry(done)?);
    }
    Ok(pins)
}

fn finish_manifest_entry(
    (path, value): (Option<String>, Option<Range<usize>>),
) -> Result<ManifestPin, PinError> {
    match (path, value) {
        (Some(path), Some(value)) => Ok(ManifestPin { path, value }),
        (path, _) => Err(PinError::Manifest(format!(
            "[[modules]] entry {} lacks a one-line `path` or `sha256`",
            path.as_deref().unwrap_or("<no path>")
        ))),
    }
}

/// `text` with each byte range replaced, ranges given in increasing, non-overlapping order.
fn splice(
    path: &str,
    text: &str,
    replacements: &[(Range<usize>, String)],
) -> Result<String, PinError> {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (range, replacement) in replacements {
        let kept = text
            .get(cursor..range.start)
            .ok_or_else(|| PinError::Layout {
                path: String::from(path),
                detail: format!(
                    "pin at byte {} overlaps or precedes the previous one",
                    range.start
                ),
            })?;
        out.push_str(kept);
        out.push_str(replacement);
        cursor = range.end;
    }
    let rest = text.get(cursor..).ok_or_else(|| PinError::Layout {
        path: String::from(path),
        detail: format!("pin ends past the file at byte {cursor}"),
    })?;
    out.push_str(rest);
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// A manifest module path: `protocols/…/<name>.hcl`, forward slashes, no `.`, `..` or empty
/// segment.
fn validate_module_path(path: &str) -> Result<(), PinError> {
    let well_formed = path.starts_with("protocols/")
        && Path::new(path).extension().is_some_and(|ext| ext == "hcl")
        && path
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
        && !path.contains('\\');
    if well_formed {
        Ok(())
    } else {
        Err(PinError::Manifest(format!("invalid module path `{path}`")))
    }
}

/// Reads a workspace-relative file as UTF-8, refusing a symlink anywhere on its path.
fn read_confined(workspace_root: &Path, rel: &str) -> Result<String, PinError> {
    let io_err = |source: io::Error| PinError::Io {
        path: String::from(rel),
        source,
    };
    let mut current = workspace_root.to_path_buf();
    for component in Path::new(rel).components() {
        let Component::Normal(segment) = component else {
            return Err(PinError::Manifest(format!("invalid path `{rel}`")));
        };
        current.push(segment);
        if fs::symlink_metadata(&current).map_err(io_err)?.is_symlink() {
            return Err(PinError::Layout {
                path: String::from(rel),
                detail: String::from("symlinks are not followed"),
            });
        }
    }
    fs::read_to_string(&current).map_err(io_err)
}

/// Replaces a file by writing a sibling and renaming it over the original.
fn write_atomically(workspace_root: &Path, rewrite: &Rewrite) -> Result<(), PinError> {
    let io_err = |source: io::Error| PinError::Io {
        path: rewrite.path.clone(),
        source,
    };
    let target = workspace_root.join(&rewrite.path);
    let mut staging = target.clone().into_os_string();
    staging.push(".pin-tmp");
    fs::write(&staging, &rewrite.text).map_err(io_err)?;
    fs::rename(&staging, &target).map_err(io_err)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use hpm_protocols::ProtocolModuleRegistry;

    use super::{Attribute, Mode, PinError, module_header, parse_args, pin, sha256_hex};

    /// A scratch workspace removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("xtask-pin-protocols-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).expect("create scratch root");
            Self(root)
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
            fs::write(path, text).expect("write fixture");
        }

        fn read(&self, rel: &str) -> String {
            fs::read_to_string(self.0.join(rel)).expect("read fixture")
        }

        fn root(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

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
        let scratch = Scratch::new(tag);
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

        let provider = "# Provider (schema 2.0.0).\nprovider \"aero\" {\n  version = \"1.0.0\"\n}\n\nresource \"stake\" {\n  kind = \"bound\"\n}\n";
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
    }

    #[test]
    fn pin_protocols_rejects_a_provider_that_imports() {
        let scratch = Scratch::new("provider-imports");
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
        let cycle = Scratch::new("cycle");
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

        let unlisted = Scratch::new("unlisted");
        unlisted.write(MID, &mid_text(STALE));
        unlisted.write(
            MANIFEST,
            &manifest(&[manifest_entry("mid", "protocol", MID, STALE, &[BASE])]),
        );
        let err = pin(unlisted.root(), Mode::Write).expect_err("unlisted import");
        assert!(err.to_string().contains("does not list"), "{err}");

        let drift = Scratch::new("depends-on");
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

    #[test]
    fn pin_protocols_fails_closed_on_layouts_the_scanner_cannot_place() {
        for (tag, text) in [
            (
                "comment",
                format!("/*\n{}*/\n", import_block("base", BASE, STALE)),
            ),
            (
                "one-line",
                format!("module \"base\" {{ source = \"{BASE}\" }}\n"),
            ),
            (
                "no-pin",
                format!("module \"base\" {{\n  source = \"{BASE}\"\n}}\n"),
            ),
        ] {
            let scratch = Scratch::new(tag);
            scratch.write(BASE, &base_text());
            scratch.write(MID, &text);
            scratch.write(
                MANIFEST,
                &manifest(&[
                    manifest_entry("base", "archetype", BASE, STALE, &[]),
                    manifest_entry("mid", "protocol", MID, STALE, &[BASE]),
                ]),
            );
            let err = pin(scratch.root(), Mode::Write).expect_err(tag);
            assert!(matches!(err, PinError::Layout { .. }), "{tag}: {err}");
            assert_eq!(scratch.read(MID), text, "{tag}: nothing written");
        }
    }

    #[test]
    fn pin_protocols_rejects_unknown_kinds_and_bad_paths() {
        let scratch = Scratch::new("kind");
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
    }

    #[test]
    fn pin_protocols_parses_attributes_headers_and_args() {
        let attr = Attribute::parse("  sha256  = \"sha256:abc\"  # note\n").expect("attribute");
        assert_eq!(
            (attr.key, attr.value, attr.span),
            ("sha256", "sha256:abc", (13, 23))
        );
        assert_eq!(Attribute::parse("  source = protocols/x.hcl\n"), None);
        assert_eq!(Attribute::parse("  a.b = \"x\"\n"), None);
        assert_eq!(Attribute::parse("  x = \"a\" + \"b\"\n"), None);

        assert_eq!(module_header("module \"lending\" {"), Some("{"));
        assert_eq!(
            module_header("module \"x\" { source = \"y\" }"),
            Some("{ source = \"y\" }")
        );
        assert_eq!(module_header("modules = []"), None);
        assert_eq!(module_header("# module \"x\" {"), None);

        let args = |a: &[&str]| parse_args(&a.iter().map(|s| String::from(*s)).collect::<Vec<_>>());
        assert_eq!(args(&["pin"]).ok(), Some(Mode::Write));
        assert_eq!(args(&["pin", "--check"]).ok(), Some(Mode::Check));
        assert!(args(&[]).is_err());
        assert!(args(&["pin", "--force"]).is_err());
        assert!(args(&["verify"]).is_err());
    }

    #[test]
    fn pin_protocols_check_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let summary = pin(root, Mode::Check);
        assert!(summary.is_ok(), "protocols pin --check failed: {summary:?}");
    }
}

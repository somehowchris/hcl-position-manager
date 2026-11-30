//! `xtask protocols pin [--check]`: re-pins the content-addressed protocol modules (design §5.1).
//!
//! Every module in `protocols/manifest.toml` is hashed in dependency order. Before a module is
//! hashed, the `sha256 = "sha256:…"` pin of each of its `module` imports is set to the fresh digest
//! of the module it names; then the module's own manifest `sha256` is set. A change to a leaf thus
//! ripples through every importer, and a second run changes nothing. `--check` computes the same
//! rewrite in memory and fails, listing the files, if any would change (the CI step).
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Component, Path};

use hpm_domain::{FileId, SourceFile, SourceSpan};
use hpm_hcl::{AstArena, BlockKind, BlockNode, ExprKind};
use hpm_protocols::PROTOCOLS_MANIFEST_SCHEMA_VERSION;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use toml::Spanned;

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
///
/// `hpm_protocols::ProtocolModuleKind` has no `Provider` yet; the PR that adds it replaces this
/// copy of the manifest model with the registry's own types (see the provider test).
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
    schema_version: String,
    hash_algorithm: String,
    #[serde(default)]
    modules: Vec<RawModule>,
}

#[derive(Debug, Deserialize)]
struct RawModule {
    id: String,
    kind: ModuleKind,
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
    let mut manifest_pins = Vec::with_capacity(raw.modules.len());
    let mut modules = BTreeMap::new();
    for entry in raw.modules {
        validate_module_path(&entry.path)?;
        if !ids.insert(entry.id.clone()) {
            return Err(PinError::Manifest(format!(
                "duplicate module id `{}`",
                entry.id
            )));
        }
        let value =
            unquoted(&manifest, entry.sha256.span(), entry.sha256.get_ref()).ok_or_else(|| {
                PinError::Manifest(format!(
                    "the `sha256` of `{}` must be a plain double-quoted string",
                    entry.path
                ))
            })?;
        manifest_pins.push(ManifestPin {
            path: entry.path.clone(),
            value,
        });
        let text = read_confined(workspace_root, &entry.path)?;
        let imports = import_pins(&entry.path, &text)?;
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
    for (path, module) in dependency_order(&tree.modules)? {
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

/// Every module, ordered so that each comes after all modules it imports; ties are broken by path,
/// so the order is deterministic.
fn dependency_order(modules: &BTreeMap<String, Module>) -> Result<Vec<(&str, &Module)>, PinError> {
    let mut pending: BTreeMap<&str, (&Module, BTreeSet<&str>)> = BTreeMap::new();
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
        pending.insert(path.as_str(), (module, deps));
    }

    let mut order = Vec::with_capacity(pending.len());
    while let Some(next) = pending
        .iter()
        .find_map(|(path, (_, deps))| deps.is_empty().then_some(*path))
    {
        if let Some((module, _)) = pending.remove(next) {
            order.push((next, module));
        }
        for (_, deps) in pending.values_mut() {
            deps.remove(next);
        }
    }
    if pending.is_empty() {
        Ok(order)
    } else {
        Err(PinError::Cycle(
            pending.keys().map(|path| String::from(*path)).collect(),
        ))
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

/// `text` with each byte range replaced, ranges given in increasing, non-overlapping order.
fn splice(
    path: &str,
    text: &str,
    replacements: &[(Range<usize>, String)],
) -> Result<String, PinError> {
    let unpinnable = |detail: String| PinError::Unpinnable {
        path: String::from(path),
        detail,
    };
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (range, replacement) in replacements {
        let kept = text.get(cursor..range.start).ok_or_else(|| {
            unpinnable(format!(
                "pin at byte {} overlaps or precedes the previous one",
                range.start
            ))
        })?;
        out.push_str(kept);
        out.push_str(replacement);
        cursor = range.end;
    }
    let rest = text
        .get(cursor..)
        .ok_or_else(|| unpinnable(format!("pin ends past the file at byte {cursor}")))?;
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
    let refuse = |detail: &'static str| PinError::Confinement {
        path: String::from(rel),
        detail,
    };
    let io_err = |source: io::Error| PinError::Io {
        path: String::from(rel),
        source,
    };
    let mut current = workspace_root.to_path_buf();
    for component in Path::new(rel).components() {
        let Component::Normal(segment) = component else {
            return Err(refuse("every path component must be a plain name"));
        };
        current.push(segment);
        if fs::symlink_metadata(&current).map_err(io_err)?.is_symlink() {
            return Err(refuse("symlinks are not followed"));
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
    use std::path::PathBuf;

    use hpm_protocols::ProtocolModuleRegistry;

    use super::{Mode, PinError, parse_args, pin, sha256_hex, unquoted};
    use crate::scratch::Scratch;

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

        // `verify-protocols` has no provider kind yet. The PR that adds
        // `ProtocolModuleKind::Provider` flips this assertion and replaces xtask's copy of the
        // manifest model with the registry's types.
        let registry = ProtocolModuleRegistry::load_from_workspace(scratch.root());
        assert!(
            registry.is_err(),
            "the registry now accepts providers: {registry:?}"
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

    #[test]
    fn pin_protocols_check_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let summary = pin(root, Mode::Check);
        assert!(summary.is_ok(), "protocols pin --check failed: {summary:?}");
    }
}

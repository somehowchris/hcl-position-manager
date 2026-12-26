//! Verifies every Terraform-style `.hcl` protocol and archetype module under `protocols/`:
//! - 100% set parity between `.hcl` files on disk and `protocols/manifest.toml` (zero unpinned
//!   stray files, zero symlinks), over a non-empty inventory whose every on-disk path is spelled
//!   the way the manifest spells it (see [`check_disk_parity`])
//! - Exact SHA-256 content-address verification for every module
//! - Strictly acyclic `depends_on` module DAG
//! - Zero-error compilation of every `.hcl` module through `hpm-hcl` against `contracts/manifest.toml`.
#![expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module shared with `pin_protocols`; plain `pub` trips unreachable_pub"
)]

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;

const MIN_ARCHETYPES: usize = 13;
const MIN_PROTOCOL_MODULES: usize = 21;
const MIN_PROVIDERS: usize = 2;
const MIN_DECLARED_PROTOCOLS: usize = 50;

pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let contracts_dir = workspace_root.join("contracts");
    let (contract_res, protocol_res) = std::thread::scope(|scope| {
        let contracts_handle = scope.spawn(|| {
            ContractRegistry::load_from_dir(&contracts_dir)
                .map_err(|err| format!("failed loading ContractRegistry: {err}"))
        });
        let protocol_res = (|| {
            let protocol_registry = ProtocolModuleRegistry::load_from_workspace(workspace_root)
                .map_err(|err| format!("failed loading ProtocolModuleRegistry: {err}"))?;
            let manifest_hcl_files: BTreeSet<String> = protocol_registry
                .entries()
                .keys()
                .map(|k| String::from(k.as_str()))
                .collect();
            let disk_hcl_files = check_disk_parity(workspace_root, &manifest_hcl_files)
                .map_err(|err| err.to_string())?;
            Ok::<_, String>((protocol_registry, disk_hcl_files))
        })();
        let contract_res = match contracts_handle.join() {
            Ok(res) => res,
            Err(payload) => std::panic::resume_unwind(payload),
        };
        (contract_res, protocol_res)
    });
    let contract_registry = contract_res?;
    let (protocol_registry, disk_hcl_files) = protocol_res?;

    let summary = protocol_registry
        .verify_all_modules(&contract_registry)
        .map_err(|err| format!("protocol module verification failed: {err}"))?;

    if summary.archetypes_verified < MIN_ARCHETYPES {
        return Err(format!(
            "expected at least {MIN_ARCHETYPES} archetype modules, verified {}",
            summary.archetypes_verified
        ));
    }
    if summary.protocol_modules_verified < MIN_PROTOCOL_MODULES {
        return Err(format!(
            "expected at least {MIN_PROTOCOL_MODULES} concrete protocol modules, verified {}",
            summary.protocol_modules_verified
        ));
    }
    if summary.providers_verified < MIN_PROVIDERS {
        return Err(format!(
            "expected at least {MIN_PROVIDERS} schema-2.0.0 provider modules, verified {}",
            summary.providers_verified
        ));
    }
    if summary.protocols_declared.len() < MIN_DECLARED_PROTOCOLS {
        return Err(format!(
            "expected at least {MIN_DECLARED_PROTOCOLS} declared protocols across modules, found {}",
            summary.protocols_declared.len()
        ));
    }

    let mut report = format!(
        "verify-protocols OK: {}/{} HCL modules verified & compiled cleanly via hpm-hcl (v1: {} archetypes, {} protocol modules, {} catalog; v2 providers: {} providers, {} resources), {} protocols declared, {} verified contract bindings checked, acyclic DAG, 0 SHA-256 mismatches",
        summary.modules_verified,
        disk_hcl_files.len(),
        summary.archetypes_verified,
        summary.protocol_modules_verified,
        summary.catalog_modules_verified,
        summary.providers_verified,
        summary.provider_resources_verified,
        summary.protocols_declared.len(),
        summary.contracts_verified,
    );
    if !summary.provider_reports.is_empty() {
        report.push_str("\n  provider                  version  resources  executable  path");
        for row in &summary.provider_reports {
            use std::fmt::Write as _;
            let _ = write!(
                report,
                "\n  {:<24}  {:<7}  {:<9}  {:<10}  {}",
                row.id,
                row.version,
                row.resources,
                if row.executable { "yes" } else { "no" },
                row.path
            );
        }
    }
    Ok(report)
}

/// Failure of the disk-to-manifest parity check shared by `verify-protocols` and
/// `protocols pin [--check]`.
#[derive(Debug)]
pub(crate) enum ParityError {
    /// `protocols/` could not be walked, or holds a symlink.
    Walk(String),
    /// An `.hcl` file under `protocols/` has a path the manifest cannot spell: a component that is
    /// not valid UTF-8 or that holds a backslash, or a key another file already took.
    Unrepresentable(String),
    /// `protocols/` holds no `.hcl` module and the manifest lists none, so nothing would be checked.
    Empty,
    /// The `.hcl` files on disk and the modules the manifest lists differ.
    Mismatch {
        unpinned_on_disk: Vec<String>,
        missing_on_disk: Vec<String>,
    },
}

impl fmt::Display for ParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Walk(detail) => f.write_str(detail),
            Self::Unrepresentable(detail) => write!(f, "protocols/: {detail}"),
            Self::Empty => f.write_str(
                "protocols/ holds no .hcl module and protocols/manifest.toml lists none; an empty inventory verifies and pins nothing",
            ),
            Self::Mismatch {
                unpinned_on_disk,
                missing_on_disk,
            } => write!(
                f,
                "protocols/ disk vs manifest.toml mismatch: unpinned_on_disk={unpinned_on_disk:?}, missing_on_disk={missing_on_disk:?}"
            ),
        }
    }
}

impl std::error::Error for ParityError {}

/// Collects every `.hcl` file on disk under `protocols/` (rejecting symlinks) and requires 100% set
/// parity with `listed`, the workspace-relative module paths of `protocols/manifest.toml`: no
/// unpinned stray file, no listed module missing, and at least one module, so an empty manifest
/// over an empty tree cannot pass with nothing checked. Returns the files on disk.
///
/// Each file's key is built from its native path components joined with `/`, the separator the
/// manifest uses, never by rewriting a lossy string: a component that is not valid UTF-8, or that
/// holds a backslash (a literal character in a Unix file name, which a `\`-to-`/` rewrite would
/// turn into a second file's key), cannot be spelled in the manifest and fails the check, as does
/// a key that two files would share.
pub(crate) fn check_disk_parity(
    workspace_root: &Path,
    listed: &BTreeSet<String>,
) -> Result<BTreeSet<String>, ParityError> {
    let mut on_disk = BTreeSet::new();
    collect_hcl_files(
        &workspace_root.join("protocols"),
        workspace_root,
        &mut on_disk,
    )?;
    if on_disk.is_empty() && listed.is_empty() {
        return Err(ParityError::Empty);
    }
    if &on_disk == listed {
        return Ok(on_disk);
    }
    Err(ParityError::Mismatch {
        unpinned_on_disk: on_disk.difference(listed).cloned().collect(),
        missing_on_disk: listed.difference(&on_disk).cloned().collect(),
    })
}

/// The manifest key of a workspace-relative path: its components joined with `/`. Fails unless
/// every component is a plain name in valid UTF-8 without a backslash.
fn manifest_key(rel: &Path) -> Result<String, ParityError> {
    let mut segments = Vec::new();
    for component in rel.components() {
        let Component::Normal(name) = component else {
            return Err(ParityError::Unrepresentable(format!(
                "{}: every path component must be a plain name",
                rel.display()
            )));
        };
        let Some(name) = name.to_str() else {
            return Err(ParityError::Unrepresentable(format!(
                "{}: a path component is not valid UTF-8, so no manifest key can name it",
                rel.display()
            )));
        };
        if name.contains('\\') {
            return Err(ParityError::Unrepresentable(format!(
                "{}: the file name `{name}` holds a backslash, which a manifest path cannot spell",
                rel.display()
            )));
        }
        segments.push(name);
    }
    Ok(segments.join("/"))
}

fn collect_hcl_files(
    dir: &Path,
    workspace_root: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), ParityError> {
    let walk = ParityError::Walk;
    let dir_meta = fs::symlink_metadata(dir)
        .map_err(|err| walk(format!("failed to stat {}: {err}", dir.display())))?;
    if dir_meta.file_type().is_symlink() {
        return Err(walk(format!(
            "symlink directory forbidden in protocols/: {}",
            dir.display()
        )));
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| walk(format!("failed reading directory {}: {err}", dir.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            walk(format!(
                "failed iterating directory {}: {err}",
                dir.display()
            ))
        })?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| walk(format!("failed to stat {}: {err}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(walk(format!(
                "symlink forbidden in protocols/: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_hcl_files(&path, workspace_root, out)?;
        } else if path.extension().is_some_and(|ext| ext == "hcl") {
            let rel = path.strip_prefix(workspace_root).map_err(|err| {
                walk(format!("strip_prefix failed for {}: {err}", path.display()))
            })?;
            let key = manifest_key(rel)?;
            if !out.insert(key.clone()) {
                return Err(ParityError::Unrepresentable(format!(
                    "two files map to the manifest key `{key}`"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    fn listed(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|path| String::from(*path)).collect()
    }

    #[test]
    fn verify_protocols_parity_refuses_an_empty_inventory() {
        let scratch = Scratch::new("verify-protocols-empty");
        fs::create_dir_all(scratch.root().join("protocols")).expect("protocols dir");
        let err = check_disk_parity(scratch.root(), &BTreeSet::new())
            .expect_err("an empty manifest over an empty tree checks nothing");
        assert!(matches!(err, ParityError::Empty), "{err}");

        // A tree with only non-module files is empty too.
        scratch.write("protocols/manifest.toml", "schema_version = \"1.0.0\"\n");
        let err = check_disk_parity(scratch.root(), &BTreeSet::new()).expect_err("no modules");
        assert!(matches!(err, ParityError::Empty), "{err}");
    }

    #[test]
    fn verify_protocols_parity_passes_on_matching_inventory() {
        let scratch = Scratch::new("verify-protocols-match");
        scratch.write("protocols/archetypes/base.hcl", "# base\n");
        scratch.write("protocols/top/protocol.hcl", "# top\n");
        let expected = listed(&[
            "protocols/archetypes/base.hcl",
            "protocols/top/protocol.hcl",
        ]);
        let on_disk = check_disk_parity(scratch.root(), &expected).expect("parity");
        assert_eq!(on_disk, expected);
    }

    #[cfg(unix)]
    #[test]
    fn verify_protocols_parity_refuses_a_backslash_that_would_alias_a_listed_module() {
        // `protocols/archetypes\base.hcl` is one file named `archetypes\base.hcl` on Unix. A
        // backslash-to-slash rewrite turns it into the key of the real `archetypes/base.hcl`, so the
        // set did not grow and a 36th module passed unchecked.
        let scratch = Scratch::new("verify-protocols-backslash");
        scratch.write("protocols/archetypes/base.hcl", "# base\n");
        scratch.write("protocols/archetypes\\base.hcl", "# shadow\n");
        let err = check_disk_parity(scratch.root(), &listed(&["protocols/archetypes/base.hcl"]))
            .expect_err("a file the manifest cannot name");
        assert!(matches!(err, ParityError::Unrepresentable(_)), "{err}");
        assert!(err.to_string().contains("backslash"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn verify_protocols_parity_refuses_a_non_utf8_file_name() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        let scratch = Scratch::new("verify-protocols-non-utf8");
        scratch.write("protocols/archetypes/base.hcl", "# base\n");
        let name = OsStr::from_bytes(b"bas\xff.hcl");
        fs::write(
            scratch.root().join("protocols/archetypes").join(name),
            "# odd\n",
        )
        .expect("write a non-UTF-8 name");
        let err = check_disk_parity(scratch.root(), &listed(&["protocols/archetypes/base.hcl"]))
            .expect_err("a file the manifest cannot name");
        assert!(matches!(err, ParityError::Unrepresentable(_)), "{err}");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn verify_protocols_parity_reports_both_directions() {
        let scratch = Scratch::new("verify-protocols-mismatch");
        scratch.write("protocols/archetypes/base.hcl", "# base\n");
        scratch.write("protocols/stray.hcl", "# stray\n");
        let err = check_disk_parity(
            scratch.root(),
            &listed(&["protocols/archetypes/base.hcl", "protocols/gone.hcl"]),
        )
        .expect_err("mismatch");
        assert!(
            matches!(
                &err,
                ParityError::Mismatch { unpinned_on_disk, missing_on_disk }
                    if unpinned_on_disk == &["protocols/stray.hcl"]
                        && missing_on_disk == &["protocols/gone.hcl"]
            ),
            "{err}"
        );
    }

    #[test]
    fn verify_protocols_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let report_a = run(root).expect("verify-protocols run 1");
        let report_b = run(root).expect("verify-protocols run 2");
        assert_eq!(
            report_a, report_b,
            "parallel verify-protocols report must be byte-identical across runs"
        );
    }
}

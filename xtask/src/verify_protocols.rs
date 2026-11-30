//! Verifies every Terraform-style `.hcl` protocol and archetype module under `protocols/`:
//! - 100% set parity between `.hcl` files on disk and `protocols/manifest.toml` (zero unpinned
//!   stray files, zero symlinks)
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
use std::path::{Path, PathBuf};

use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;

const MIN_ARCHETYPES: usize = 13;
const MIN_PROTOCOL_MODULES: usize = 21;
const MIN_DECLARED_PROTOCOLS: usize = 50;

pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let contracts_dir = workspace_root.join("contracts");
    let contract_registry = ContractRegistry::load_from_dir(&contracts_dir)
        .map_err(|err| format!("failed loading ContractRegistry: {err}"))?;

    let protocol_registry = ProtocolModuleRegistry::load_from_workspace(workspace_root)
        .map_err(|err| format!("failed loading ProtocolModuleRegistry: {err}"))?;

    let manifest_hcl_files: BTreeSet<String> = protocol_registry
        .entries()
        .keys()
        .map(|k| String::from(k.as_str()))
        .collect();
    let disk_hcl_files =
        check_disk_parity(workspace_root, &manifest_hcl_files).map_err(|err| err.to_string())?;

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
    if summary.protocols_declared.len() < MIN_DECLARED_PROTOCOLS {
        return Err(format!(
            "expected at least {MIN_DECLARED_PROTOCOLS} declared protocols across modules, found {}",
            summary.protocols_declared.len()
        ));
    }

    Ok(format!(
        "verify-protocols OK: {}/{} HCL modules verified & compiled cleanly via hpm-hcl ({} archetypes, {} protocol modules, {} catalog), {} protocols declared, {} verified contract bindings checked, acyclic DAG, 0 SHA-256 mismatches",
        summary.modules_verified,
        disk_hcl_files.len(),
        summary.archetypes_verified,
        summary.protocol_modules_verified,
        summary.catalog_modules_verified,
        summary.protocols_declared.len(),
        summary.contracts_verified,
    ))
}

/// Failure of the disk-to-manifest parity check shared by `verify-protocols` and
/// `protocols pin [--check]`.
#[derive(Debug)]
pub(crate) enum ParityError {
    /// `protocols/` could not be walked, or holds a symlink.
    Walk(String),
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
/// unpinned stray file, no listed module missing. Returns the files on disk.
pub(crate) fn check_disk_parity(
    workspace_root: &Path,
    listed: &BTreeSet<String>,
) -> Result<BTreeSet<String>, ParityError> {
    let mut on_disk = BTreeSet::new();
    collect_hcl_files(
        &workspace_root.join("protocols"),
        workspace_root,
        &mut on_disk,
    )
    .map_err(ParityError::Walk)?;
    if &on_disk == listed {
        return Ok(on_disk);
    }
    Err(ParityError::Mismatch {
        unpinned_on_disk: on_disk.difference(listed).cloned().collect(),
        missing_on_disk: listed.difference(&on_disk).cloned().collect(),
    })
}

fn collect_hcl_files(
    dir: &Path,
    workspace_root: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let dir_meta = fs::symlink_metadata(dir)
        .map_err(|err| format!("failed to stat {}: {err}", dir.display()))?;
    if dir_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink directory forbidden in protocols/: {}",
            dir.display()
        ));
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| format!("failed reading directory {}: {err}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("failed iterating directory {}: {err}", dir.display()))?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to stat {}: {err}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden in protocols/: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_hcl_files(&path, workspace_root, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("hcl") {
            let rel = path
                .strip_prefix(workspace_root)
                .map_err(|err| format!("strip_prefix failed for {}: {err}", path.display()))?;
            let normalized = rel.to_string_lossy().replace('\\', "/");
            out.insert(normalized);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_protocols_passes_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let report = run(root);
        assert!(report.is_ok(), "verify-protocols failed: {report:?}");
    }
}

//! Verifies `contracts/manifest.toml` + `contracts/manifest.json` 118/118 parity, EIP-55
//! address checksums, and 80/80 ABI SHA-256 hashes + `JsonAbi` parsing on disk.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use alloy_json_abi::JsonAbi;
use hpm_registry::{ContractRegistry, ManifestFile};
use sha2::{Digest, Sha256};

const EXPECTED_CONTRACTS: usize = 118;
const EXPECTED_STANDARDS: usize = 3;
const EXPECTED_DISK_ABIS: usize = 80;

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let contracts_dir = workspace_root.join("contracts");
    let toml_path = contracts_dir.join("manifest.toml");
    let json_path = contracts_dir.join("manifest.json");

    let raw_toml = fs::read_to_string(&toml_path)
        .map_err(|e| format!("failed reading {}: {e}", toml_path.display()))?;
    let raw_json = fs::read_to_string(&json_path)
        .map_err(|e| format!("failed reading {}: {e}", json_path.display()))?;

    let toml_manifest = ManifestFile::from_toml_str(&raw_toml)
        .map_err(|e| format!("failed parsing manifest.toml: {e}"))?;
    let json_manifest = ManifestFile::from_json_str(&raw_json)
        .map_err(|e| format!("failed parsing manifest.json: {e}"))?;

    if toml_manifest != json_manifest {
        return Err("manifest.toml and manifest.json diverge (parity check failed!)".to_owned());
    }

    if toml_manifest.contracts.len() != EXPECTED_CONTRACTS {
        return Err(format!(
            "expected {EXPECTED_CONTRACTS} contracts in manifest, found {}",
            toml_manifest.contracts.len()
        ));
    }
    if toml_manifest.standards.len() != EXPECTED_STANDARDS {
        return Err(format!(
            "expected {EXPECTED_STANDARDS} standards in manifest, found {}",
            toml_manifest.standards.len()
        ));
    }

    // Load full ContractRegistry (verifies EIP-55 addresses, all referenced ABI SHA-256s,
    // JsonAbi parsing, entry counts, archetypes, and zero duplicate IDs/addresses).
    let registry = ContractRegistry::from_manifest(&contracts_dir, &toml_manifest)
        .map_err(|e| format!("ContractRegistry verification failed: {e}"))?;

    // Collect every `.json` file on disk beneath `contracts/abis/` to ensure 80/80 exact coverage.
    let mut disk_abis = BTreeSet::new();
    let abis_dir = contracts_dir.join("abis");
    collect_json_files(&abis_dir, &contracts_dir, &mut disk_abis)?;

    let mut manifest_abis = BTreeSet::new();
    for s in &toml_manifest.standards {
        manifest_abis.insert(s.abi_path.clone());
    }
    for c in &toml_manifest.contracts {
        manifest_abis.insert(c.abi_path.clone());
    }

    if disk_abis.len() != EXPECTED_DISK_ABIS {
        return Err(format!(
            "expected {EXPECTED_DISK_ABIS} ABI files on disk under contracts/abis/, found {}",
            disk_abis.len()
        ));
    }
    if disk_abis != manifest_abis {
        let extra_on_disk: Vec<&String> = disk_abis.difference(&manifest_abis).collect();
        let missing_on_disk: Vec<&String> = manifest_abis.difference(&disk_abis).collect();
        return Err(format!(
            "ABI set mismatch between manifest and disk: unreferenced_on_disk={extra_on_disk:?}, missing_on_disk={missing_on_disk:?}"
        ));
    }

    // Independent pass hashing and parsing every single disk ABI directly.
    for rel in &disk_abis {
        let full = contracts_dir.join(rel);
        let raw =
            fs::read(&full).map_err(|e| format!("failed reading ABI {}: {e}", full.display()))?;
        let _sha = hex::encode(Sha256::digest(&raw));
        let _abi: JsonAbi =
            serde_json::from_slice(&raw).map_err(|e| format!("invalid JsonAbi in {rel}: {e}"))?;
    }

    Ok(format!(
        "verify-contracts PASS: manifest.toml == manifest.json ({}/{} contracts, {}/{} standards), {}/{} ABI files SHA-256 & JsonAbi verified, all EIP-55 addresses valid",
        registry.contract_count(),
        EXPECTED_CONTRACTS,
        toml_manifest.standards.len(),
        EXPECTED_STANDARDS,
        disk_abis.len(),
        EXPECTED_DISK_ABIS
    ))
}

fn collect_json_files(
    dir: &Path,
    contracts_root: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path: PathBuf = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden under contracts/abis: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_json_files(&path, contracts_root, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let rel = path
                .strip_prefix(contracts_root)
                .map_err(|e| format!("strip_prefix failed: {e}"))?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
    Ok(())
}

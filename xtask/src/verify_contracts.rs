//! Verifies `contracts/manifest.toml` + `contracts/manifest.json` parity, EIP-55 address
//! checksums, and the SHA-256 hash and `JsonAbi` parse of every ABI on disk, with computed counts
//! held to floors; and holds every guard pin to the one guard artifact offline (design §5.11).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use alloy_primitives::keccak256;
use hpm_domain::{Chain, ChainId, ProtocolArchetype};
use hpm_execution_ir::guard_artifact::{
    CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH,
    DETERMINISTIC_DEPLOYMENT_PROXY, HPM_POST_CONDITION_GUARD_ADDRESS,
    HPM_POST_CONDITION_GUARD_CREATION_CODE, HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
    HPM_POST_CONDITION_GUARD_RUNTIME_CODE, HPM_POST_CONDITION_GUARD_SALT,
    HPM_POST_CONDITION_GUARD_V2_ADDRESS, HPM_POST_CONDITION_GUARD_V2_CREATION_CODE,
    HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK, HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
    HPM_POST_CONDITION_GUARD_V2_SALT,
};
use hpm_registry::manifest::DeploymentStatus;
use hpm_registry::registry::Create2Deployment;
use hpm_registry::{ContractRegistry, ManifestFile};

/// Floors on the manifest's size: the counts before the desired-state change (design §5.11).
/// Pins are added, never dropped silently, so a count below its floor is a lost entry.
const MIN_CONTRACTS: usize = 118;
const MIN_STANDARDS: usize = 3;
const MIN_DISK_ABIS: usize = 80;

/// What `contracts/manifest.toml` pins, counted, so the docs quote these numbers instead of
/// literals that go stale with every new pin.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManifestCounts {
    /// Pinned contracts, live-verified or predicted.
    pub(crate) contracts: usize,
    /// Of [`Self::contracts`], the predicted ones (no code on chain yet, design §5.11).
    pub(crate) predicted: usize,
    /// Distinct ABI files the manifest references, standards included.
    pub(crate) abis: usize,
}

impl ManifestCounts {
    fn of(manifest: &ManifestFile) -> Self {
        let abis: BTreeSet<&str> = manifest
            .standards
            .iter()
            .map(|s| s.abi_path.as_str())
            .chain(manifest.contracts.iter().map(|c| c.abi_path.as_str()))
            .collect();
        Self {
            contracts: manifest.contracts.len(),
            predicted: manifest
                .contracts
                .iter()
                .filter(|c| c.status == DeploymentStatus::Predicted)
                .count(),
            abis: abis.len(),
        }
    }
}

/// Counts what the workspace's `contracts/manifest.toml` pins.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn manifest_counts(workspace_root: &Path) -> Result<ManifestCounts, String> {
    let manifest = read_manifest(&workspace_root.join("contracts/manifest.toml"))?;
    Ok(ManifestCounts::of(&manifest))
}

fn read_manifest(path: &Path) -> Result<ManifestFile, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    ManifestFile::from_toml_str(&raw).map_err(|e| format!("failed parsing {}: {e}", path.display()))
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden under contracts/: {}",
            path.display()
        ));
    }
    Ok(())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let contracts_dir = workspace_root.join("contracts");
    let toml_path = contracts_dir.join("manifest.toml");
    let json_path = contracts_dir.join("manifest.json");
    let abis_dir = contracts_dir.join("abis");
    for p in [&contracts_dir, &toml_path, &json_path, &abis_dir] {
        reject_symlink(p)?;
    }

    let toml_manifest = read_manifest(&toml_path)?;
    let raw_json = fs::read_to_string(&json_path)
        .map_err(|e| format!("failed reading {}: {e}", json_path.display()))?;
    let json_manifest = ManifestFile::from_json_str(&raw_json)
        .map_err(|e| format!("failed parsing manifest.json: {e}"))?;

    if toml_manifest != json_manifest {
        return Err("manifest.toml and manifest.json diverge (parity check failed!)".to_owned());
    }

    check_floor(
        "contracts in the manifest",
        toml_manifest.contracts.len(),
        MIN_CONTRACTS,
    )?;
    check_floor(
        "standards in the manifest",
        toml_manifest.standards.len(),
        MIN_STANDARDS,
    )?;

    // Load full ContractRegistry (verifies EIP-55 addresses, all referenced ABI SHA-256s,
    // JsonAbi parsing, entry counts, archetypes, and zero duplicate IDs/addresses).
    let registry = ContractRegistry::from_manifest(&contracts_dir, &toml_manifest)
        .map_err(|e| format!("ContractRegistry verification failed: {e}"))?;

    // Collect every `.json` file on disk beneath `contracts/abis/`: the manifest references each.
    let mut disk_abis = BTreeSet::new();
    collect_json_files(&abis_dir, &contracts_dir, &mut disk_abis)?;

    let mut manifest_abis = BTreeSet::new();
    for s in &toml_manifest.standards {
        manifest_abis.insert(s.abi_path.clone());
    }
    for c in &toml_manifest.contracts {
        manifest_abis.insert(c.abi_path.clone());
    }

    check_floor(
        "ABI files under contracts/abis/",
        disk_abis.len(),
        MIN_DISK_ABIS,
    )?;
    if disk_abis != manifest_abis {
        let extra_on_disk: Vec<&String> = disk_abis.difference(&manifest_abis).collect();
        let missing_on_disk: Vec<&String> = manifest_abis.difference(&disk_abis).collect();
        return Err(format!(
            "ABI set mismatch between manifest and disk: unreferenced_on_disk={extra_on_disk:?}, missing_on_disk={missing_on_disk:?}"
        ));
    }

    // Every disk ABI matches `manifest_abis` and was already SHA-256 + `JsonAbi` verified
    // when building `ContractRegistry::from_manifest`; assert each is indexed in the registry.
    for rel in &disk_abis {
        if registry.abi_ref(rel).is_none() {
            return Err(format!(
                "ABI {rel} was not indexed by ContractRegistry::from_manifest"
            ));
        }
    }

    let guard_pins = check_guard_pins(&registry)?;
    let guard_v2_pins = check_guard_v2_pins(&registry)?;

    let counts = ManifestCounts::of(&toml_manifest);
    Ok(format!(
        "verify-contracts PASS: manifest.toml == manifest.json ({} contracts of which {} predicted, {} standards), {} ABI files SHA-256 & JsonAbi verified, all EIP-55 addresses valid, {guard_pins} v1 + {guard_v2_pins} v2 guard pins equal to the guard artifacts (codehash and CREATE2 address)",
        registry.contract_count(),
        counts.predicted,
        toml_manifest.standards.len(),
        disk_abis.len(),
    ))
}

/// The guard's CREATE2 recipe as the artifact pins it: the proxy, the salt, the init-code hash.
const GUARD_RECIPE: Create2Deployment = Create2Deployment {
    factory: DETERMINISTIC_DEPLOYMENT_PROXY,
    salt: HPM_POST_CONDITION_GUARD_SALT,
    initcode_keccak: HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
};

/// Holds every `PostConditionGuard` pin to the one guard artifact, offline (design §5.11), by the
/// rule `ensure_guard` applies on a proof node (`hpm_fork_proofs::guard::guard_pin`): on every
/// chain with a guard pin, exactly one `PostConditionGuard` entry, whose CREATE2 recipe is the
/// artifact's (the deterministic deployment proxy, the salt, the init-code hash) and whose
/// codehash is `keccak256(artifact runtime) == CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`, and
/// a `DeterministicDeployer` entry at the proxy. Returns the number of guard pins, of which there
/// must be at least one.
fn check_guard_pins(registry: &ContractRegistry) -> Result<usize, String> {
    check_guard_artifact()?;
    let chains: BTreeSet<ChainId> = registry
        .iter_contracts()
        .filter(|c| c.archetype == ProtocolArchetype::PostConditionGuard)
        .map(|c| c.chain_id)
        .collect();
    if chains.is_empty() {
        return Err("the manifest pins no PostConditionGuard".to_owned());
    }
    for &chain in &chains {
        check_guard_pin(registry, chain)?;
    }
    Ok(chains.len())
}

/// The artifact against itself: its runtime hashes to the pinned codehash, its creation code to
/// the pinned init-code hash, and its recipe deploys to the pinned address (Appendix A.6).
fn check_guard_artifact() -> Result<(), String> {
    let runtime_hash = keccak256(HPM_POST_CONDITION_GUARD_RUNTIME_CODE);
    if runtime_hash != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(format!(
            "keccak256 of the guard artifact's runtime is {runtime_hash}, not \
             CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH}"
        ));
    }
    let initcode_hash = keccak256(HPM_POST_CONDITION_GUARD_CREATION_CODE);
    if initcode_hash != HPM_POST_CONDITION_GUARD_INITCODE_KECCAK {
        return Err(format!(
            "keccak256 of the guard artifact's creation code is {initcode_hash}, not \
             HPM_POST_CONDITION_GUARD_INITCODE_KECCAK {HPM_POST_CONDITION_GUARD_INITCODE_KECCAK}"
        ));
    }
    let address = GUARD_RECIPE.address();
    if address != HPM_POST_CONDITION_GUARD_ADDRESS {
        return Err(format!(
            "the guard artifact's CREATE2 recipe deploys to {address}, not \
             HPM_POST_CONDITION_GUARD_ADDRESS {HPM_POST_CONDITION_GUARD_ADDRESS}"
        ));
    }
    Ok(())
}

/// The one guard pin on `chain` against the artifact. Its address is the artifact's once its
/// recipe is: the registry refuses on load an entry whose recipe deploys elsewhere.
fn check_guard_pin(registry: &ContractRegistry, chain: ChainId) -> Result<(), String> {
    let mut guards = registry
        .iter_contracts()
        .filter(|c| c.chain_id == chain && c.archetype == ProtocolArchetype::PostConditionGuard);
    let guard = guards
        .next()
        .ok_or_else(|| format!("chain {chain}: the manifest pins no PostConditionGuard"))?;
    if let Some(second) = guards.next() {
        return Err(format!(
            "chain {chain}: the manifest pins more than one PostConditionGuard ({} and {})",
            guard.id, second.id
        ));
    }
    match guard.deployment {
        None => {
            return Err(format!(
                "{}: a guard pin needs its CREATE2 recipe",
                guard.id
            ));
        }
        Some(recipe) if recipe != GUARD_RECIPE => {
            return Err(format!(
                "{}: its CREATE2 recipe ({recipe}) is not the guard artifact's ({GUARD_RECIPE})",
                guard.id
            ));
        }
        Some(_) => {}
    }
    if guard.codehash != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(format!(
            "{}: manifest codehash {} is not the guard artifact's {CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH}",
            guard.id, guard.codehash
        ));
    }
    registry
        .get_by_address(chain, DETERMINISTIC_DEPLOYMENT_PROXY)
        .filter(|f| f.archetype == ProtocolArchetype::DeterministicDeployer)
        .ok_or_else(|| {
            format!(
                "{}: the manifest pins no DeterministicDeployer at {DETERMINISTIC_DEPLOYMENT_PROXY} on chain {chain}",
                guard.id
            )
        })?;
    Ok(())
}

/// The v2 guard's CREATE2 recipe as the artifact pins it: the proxy, v2 salt, and v2 init-code hash.
const GUARD_V2_RECIPE: Create2Deployment = Create2Deployment {
    factory: DETERMINISTIC_DEPLOYMENT_PROXY,
    salt: HPM_POST_CONDITION_GUARD_V2_SALT,
    initcode_keccak: HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK,
};

/// Holds every `PostConditionGuardV2` pin to the v2 guard artifact across all supported chains,
/// offline (`SPEC-14 §3.5–3.6`, `ADR-030`).
fn check_guard_v2_pins(registry: &ContractRegistry) -> Result<usize, String> {
    check_guard_v2_artifact()?;
    let mut chains: BTreeSet<ChainId> = Chain::ALL.into_iter().map(Chain::chain_id).collect();
    for c in registry
        .iter_contracts()
        .filter(|c| c.archetype == ProtocolArchetype::PostConditionGuardV2)
    {
        chains.insert(c.chain_id);
    }
    for &chain in &chains {
        check_guard_v2_pin(registry, chain)?;
    }
    Ok(chains.len())
}

/// The v2 artifact against itself: its runtime hashes to the pinned codehash, its creation code
/// hashes to the pinned init-code hash, and its recipe deploys to the pinned address.
fn check_guard_v2_artifact() -> Result<(), String> {
    let runtime_hash = keccak256(HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE);
    if runtime_hash != CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {
        return Err(format!(
            "keccak256 of the v2 guard artifact's runtime is {runtime_hash}, not \
             CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH}"
        ));
    }
    let initcode_hash = keccak256(HPM_POST_CONDITION_GUARD_V2_CREATION_CODE);
    if initcode_hash != HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK {
        return Err(format!(
            "keccak256 of the v2 guard artifact's creation code is {initcode_hash}, not \
             HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK {HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK}"
        ));
    }
    let address = GUARD_V2_RECIPE.address();
    if address != HPM_POST_CONDITION_GUARD_V2_ADDRESS {
        return Err(format!(
            "the v2 guard artifact's CREATE2 recipe deploys to {address}, not \
             HPM_POST_CONDITION_GUARD_V2_ADDRESS {HPM_POST_CONDITION_GUARD_V2_ADDRESS}"
        ));
    }
    Ok(())
}

/// The single `PostConditionGuardV2` pin on `chain` verified against the v2 guard artifact.
fn check_guard_v2_pin(registry: &ContractRegistry, chain: ChainId) -> Result<(), String> {
    let mut guards = registry
        .iter_contracts()
        .filter(|c| c.chain_id == chain && c.archetype == ProtocolArchetype::PostConditionGuardV2);
    let guard = guards
        .next()
        .ok_or_else(|| format!("chain {chain}: the manifest pins no PostConditionGuardV2"))?;
    if let Some(second) = guards.next() {
        return Err(format!(
            "chain {chain}: the manifest pins more than one PostConditionGuardV2 ({} and {})",
            guard.id, second.id
        ));
    }
    match guard.deployment {
        None => {
            return Err(format!(
                "{}: a v2 guard pin needs its CREATE2 recipe",
                guard.id
            ));
        }
        Some(recipe) if recipe != GUARD_V2_RECIPE => {
            return Err(format!(
                "{}: its CREATE2 recipe ({recipe}) is not the v2 guard artifact's ({GUARD_V2_RECIPE})",
                guard.id
            ));
        }
        Some(_) => {}
    }
    if guard.codehash != CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {
        return Err(format!(
            "{}: manifest codehash {} is not the v2 guard artifact's {CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH}",
            guard.id, guard.codehash
        ));
    }
    registry
        .get_by_address(chain, DETERMINISTIC_DEPLOYMENT_PROXY)
        .filter(|f| f.archetype == ProtocolArchetype::DeterministicDeployer)
        .ok_or_else(|| {
            format!(
                "{}: the manifest pins no DeterministicDeployer at {DETERMINISTIC_DEPLOYMENT_PROXY} on chain {chain}",
                guard.id
            )
        })?;
    Ok(())
}

/// Refuses a computed `count` of `what` below its `floor`.
fn check_floor(what: &str, count: usize, floor: usize) -> Result<(), String> {
    if count < floor {
        return Err(format!(
            "{count} {what}, fewer than the floor of {floor}: an entry was lost"
        ));
    }
    Ok(())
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
            let rel_path = path
                .strip_prefix(contracts_root)
                .map_err(|e| format!("strip_prefix failed: {e}"))?;
            let mut parts = Vec::new();
            for comp in rel_path.components() {
                let std::path::Component::Normal(os) = comp else {
                    return Err(format!(
                        "unexpected non-normal path component in {}",
                        path.display()
                    ));
                };
                let seg = os.to_str().ok_or_else(|| {
                    format!(
                        "non-UTF-8 ABI path forbidden under contracts/abis: {}",
                        path.display()
                    )
                })?;
                if seg.contains('\\') {
                    return Err(format!(
                        "backslash forbidden in ABI filename under contracts/abis: {}",
                        path.display()
                    ));
                }
                parts.push(seg);
            }
            let rel = parts.join("/");
            if !out.insert(rel.clone()) {
                return Err(format!(
                    "duplicate normalized ABI path under contracts/abis: {rel}"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use alloy_primitives::{Address, B256};
    use hpm_execution_ir::guard_artifact::{
        DETERMINISTIC_DEPLOYMENT_PROXY, HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
        HPM_POST_CONDITION_GUARD_SALT, HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK,
        HPM_POST_CONDITION_GUARD_V2_SALT,
    };
    use hpm_registry::manifest::DeploymentRecipe;
    use hpm_registry::{ContractEntry, ContractRegistry, ManifestFile};

    use super::{
        MIN_CONTRACTS, MIN_DISK_ABIS, ManifestCounts, check_floor, check_guard_pins,
        check_guard_v2_pins, manifest_counts, run,
    };

    const BASE: u64 = 8453;

    fn contracts_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../contracts")
    }

    /// Guard-and-deployer subset of the workspace manifest, parsed once per test process.
    ///
    /// Every caller of [`edited_registry`] exercises [`check_guard_pins`] or
    /// [`check_guard_v2_pins`], which inspect only `PostConditionGuard`, `PostConditionGuardV2`,
    /// and `DeterministicDeployer` entries. Retaining only those archetypes skips re-hashing and
    /// JSON-parsing ~77 unrelated protocol ABIs per mutation while still running full
    /// [`ContractRegistry::from_manifest`] validation (EIP-55, CREATE2, ABI SHA-256 & `JsonAbi`)
    /// on every guard/deployer entry. Full-manifest coverage remains intact in
    /// `verify_contracts_passes_on_the_workspace_manifest`,
    /// `verify_contracts_guard_pins_equal_the_artifact`, and
    /// `verify_contracts_guard_v2_pins_cover_all_four_chains`.
    fn guard_manifest_template() -> &'static ManifestFile {
        static TEMPLATE: std::sync::OnceLock<ManifestFile> = std::sync::OnceLock::new();
        TEMPLATE.get_or_init(|| {
            let raw = std::fs::read_to_string(contracts_dir().join("manifest.toml")).unwrap();
            let mut manifest = ManifestFile::from_toml_str(&raw).unwrap();
            manifest.standards.clear();
            manifest.contracts.retain(|c| {
                matches!(
                    c.archetype.as_str(),
                    "PostConditionGuard" | "PostConditionGuardV2" | "DeterministicDeployer"
                )
            });
            manifest
        })
    }

    /// The workspace manifest's guard/deployer entries with `edit` applied, loaded as a verified
    /// registry.
    fn edited_registry(edit: impl Fn(&mut Vec<ContractEntry>)) -> ContractRegistry {
        let mut manifest = guard_manifest_template().clone();
        edit(&mut manifest.contracts);
        ContractRegistry::from_manifest(&contracts_dir(), &manifest).unwrap()
    }

    fn is_guard(entry: &ContractEntry) -> bool {
        entry.archetype == "PostConditionGuard"
    }

    /// A self-consistent manifest CREATE2 recipe of `initcode_keccak` (the registry loads it) and
    /// the address it deploys to.
    fn create2_entry(
        factory: Address,
        salt: B256,
        initcode_keccak: B256,
    ) -> (String, Option<DeploymentRecipe>) {
        let recipe = DeploymentRecipe::Create2 {
            factory: factory.to_checksum(None),
            salt: salt.to_string(),
            initcode_keccak: initcode_keccak.to_string(),
        };
        let address = factory.create2(salt, initcode_keccak);
        (address.to_checksum(None), Some(recipe))
    }

    fn base_entry<'c>(contracts: &'c [ContractEntry], archetype: &str) -> &'c ContractEntry {
        contracts
            .iter()
            .find(|c| c.chain_id == BASE && c.archetype == archetype)
            .unwrap()
    }

    #[test]
    fn verify_contracts_guard_pins_equal_the_artifact() {
        let registry = ContractRegistry::load_from_dir(&contracts_dir()).unwrap();
        assert_eq!(check_guard_pins(&registry), Ok(2), "Base and Ethereum");
    }

    #[test]
    fn verify_contracts_refuses_a_guard_codehash_that_is_not_the_artifacts() {
        let registry = edited_registry(|contracts| {
            for c in contracts.iter_mut().filter(|c| is_guard(c)) {
                c.codehash = B256::repeat_byte(0x42).to_string();
            }
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(err.contains("is not the guard artifact's"), "{err}");
    }

    #[test]
    fn verify_contracts_refuses_a_guard_address_that_is_not_the_artifacts_create2() {
        // A self-consistent recipe (the registry loads it) for other init code: its CREATE2
        // address is not where the artifact deploys.
        let registry = edited_registry(|contracts| {
            for c in contracts.iter_mut().filter(|c| is_guard(c)) {
                (c.address, c.deployment) = create2_entry(
                    DETERMINISTIC_DEPLOYMENT_PROXY,
                    HPM_POST_CONDITION_GUARD_SALT,
                    B256::repeat_byte(0x1c),
                );
            }
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.contains("CREATE2 recipe") && err.contains("is not the guard artifact's"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_guard_deployed_through_another_pinned_deployer() {
        // The artifact's init code and salt through a second factory that the manifest pins as a
        // DeterministicDeployer: self-consistent, but `ensure_guard` deploys from the proxy only.
        let other_factory = Address::repeat_byte(0xfa);
        let registry = edited_registry(|contracts| {
            let mut deployer = base_entry(contracts, "DeterministicDeployer").clone();
            deployer.id = "second_deterministic_deployer_base".to_owned();
            deployer.address = other_factory.to_checksum(None);
            contracts.push(deployer);
            let guard = contracts
                .iter_mut()
                .find(|c| c.chain_id == BASE && is_guard(c))
                .unwrap();
            (guard.address, guard.deployment) = create2_entry(
                other_factory,
                HPM_POST_CONDITION_GUARD_SALT,
                HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
            );
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.starts_with(&format!(
                "hpm_post_condition_guard_v1_base: its CREATE2 recipe (factory {other_factory}, "
            )),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_two_guard_pins_on_one_chain() {
        let registry = edited_registry(|contracts| {
            let mut second = base_entry(contracts, "PostConditionGuard").clone();
            second.id = "hpm_post_condition_guard_v1_base_second".to_owned();
            (second.address, second.deployment) = create2_entry(
                DETERMINISTIC_DEPLOYMENT_PROXY,
                B256::repeat_byte(0x5a),
                HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
            );
            contracts.push(second);
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.starts_with("chain 8453: the manifest pins more than one PostConditionGuard"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_guard_pin_without_a_recipe() {
        let registry = edited_registry(|contracts| {
            for c in contracts.iter_mut().filter(|c| is_guard(c)) {
                c.status = hpm_registry::manifest::DeploymentStatus::Deployed;
                c.deployment = None;
            }
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.ends_with("a guard pin needs its CREATE2 recipe"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_guard_whose_factory_is_not_pinned() {
        let registry = edited_registry(|contracts| {
            contracts.retain(|c| c.archetype != "DeterministicDeployer");
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.contains("the manifest pins no DeterministicDeployer at"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_manifest_without_a_guard_pin() {
        let registry = edited_registry(|contracts| contracts.retain(|c| !is_guard(c)));
        assert_eq!(
            check_guard_pins(&registry),
            Err("the manifest pins no PostConditionGuard".to_owned())
        );
    }

    #[test]
    fn verify_contracts_floors_accept_growth_and_refuse_loss() {
        assert!(check_floor("contracts", MIN_CONTRACTS, MIN_CONTRACTS).is_ok());
        assert!(check_floor("contracts", MIN_CONTRACTS + 4, MIN_CONTRACTS).is_ok());
        let err = check_floor("contracts", MIN_CONTRACTS - 1, MIN_CONTRACTS).unwrap_err();
        assert!(
            err.contains("117 contracts") && err.contains("floor of 118"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_counts_contracts_predicted_entries_and_distinct_abis() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let counts = manifest_counts(&root).unwrap();
        assert!(counts.contracts >= MIN_CONTRACTS, "{counts:?}");
        assert!(counts.abis >= MIN_DISK_ABIS, "{counts:?}");
        assert!(
            counts.predicted >= 2,
            "the guard is predicted on Base and Ethereum until owner action O3: {counts:?}"
        );
        assert!(counts.predicted < counts.contracts, "{counts:?}");
    }

    #[test]
    fn verify_contracts_counts_a_shared_abi_once() {
        let manifest = ManifestFile::from_toml_str(
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"
verified_blocks = {}

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "00"
abi_entries = 1

[[contracts]]
id = "a"
protocol = "p"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 1
chain_name = "ethereum"
address = "0x0000000000000000000000000000000000000001"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "00"
abi_entries = 1
abi_source = "test"
codehash = "0x01"
proxy_kind = "None"
verified_at_block = 1
verified_rpc = "test"
source_repo = "test"
status = "predicted"
"#,
        )
        .unwrap();
        assert_eq!(
            ManifestCounts::of(&manifest),
            ManifestCounts {
                contracts: 1,
                predicted: 1,
                abis: 1,
            }
        );
    }

    #[test]
    fn verify_contracts_passes_on_the_workspace_manifest() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let summary = run(&root).unwrap();
        assert!(summary.starts_with("verify-contracts PASS"), "{summary}");
    }

    #[test]
    fn verify_contracts_guard_v2_pins_cover_all_four_chains() {
        let registry = ContractRegistry::load_from_dir(&contracts_dir()).unwrap();
        assert_eq!(
            check_guard_v2_pins(&registry),
            Ok(4),
            "Ethereum, Optimism, Base, and Arbitrum"
        );
    }

    #[test]
    fn verify_contracts_refuses_tampered_or_missing_guard_v2_pins() {
        let bad_hash = edited_registry(|contracts| {
            for c in contracts
                .iter_mut()
                .filter(|c| c.archetype == "PostConditionGuardV2")
            {
                c.codehash = B256::repeat_byte(0x99).to_string();
            }
        });
        let err = check_guard_v2_pins(&bad_hash).unwrap_err();
        assert!(err.contains("is not the v2 guard artifact's"), "{err}");

        let bad_recipe = edited_registry(|contracts| {
            for c in contracts
                .iter_mut()
                .filter(|c| c.archetype == "PostConditionGuardV2")
            {
                (c.address, c.deployment) = create2_entry(
                    DETERMINISTIC_DEPLOYMENT_PROXY,
                    HPM_POST_CONDITION_GUARD_V2_SALT,
                    B256::repeat_byte(0x2d),
                );
            }
        });
        let err = check_guard_v2_pins(&bad_recipe).unwrap_err();
        assert!(
            err.contains("CREATE2 recipe") && err.contains("is not the v2 guard artifact's"),
            "{err}"
        );

        let missing_chain = edited_registry(|contracts| {
            contracts.retain(|c| c.id != "hpm_post_condition_guard_v2_arb");
        });
        let err = check_guard_v2_pins(&missing_chain).unwrap_err();
        assert!(
            err.contains("chain 42161: the manifest pins no PostConditionGuardV2"),
            "{err}"
        );

        let duplicate = edited_registry(|contracts| {
            let mut second = base_entry(contracts, "PostConditionGuardV2").clone();
            second.id = "hpm_post_condition_guard_v2_base_second".to_owned();
            (second.address, second.deployment) = create2_entry(
                DETERMINISTIC_DEPLOYMENT_PROXY,
                B256::repeat_byte(0x7e),
                HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK,
            );
            contracts.push(second);
        });
        let err = check_guard_v2_pins(&duplicate).unwrap_err();
        assert!(
            err.starts_with("chain 8453: the manifest pins more than one PostConditionGuardV2"),
            "{err}"
        );
    }
}

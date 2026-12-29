//! Direct production-loader integration tests verifying `hpm_protocols::hcl_modules`
//! (`ProtocolModuleRegistry::load_from_workspace`, `validate_rel_module_path`, and
//! `read_confined_regular_file_utf8`) directly on the workspace `protocols/manifest.toml` and
//! compiling `examples/desired-state/01..03` through the production loader.

use std::path::PathBuf;

#[cfg(unix)]
use hpm_domain::{FileId, SourceFile};
#[cfg(unix)]
use hpm_hcl::{CompileMode, CompiledFile, compile_any};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_protocols::hcl_modules::{read_confined_regular_file_utf8, validate_rel_module_path};
#[cfg(unix)]
use hpm_registry::{ContractRegistry, ManifestFile};

#[cfg(unix)]
const DESIRED_V2_EXAMPLES: [(&str, usize); 3] = [
    ("01-weth-wrap-v2.hcl", 1),
    ("02-aave-erc4626-treasury-v2.hcl", 2),
    ("03-uniswap-v3-aave-weth-v2.hcl", 4),
];

/// Canonical contract IDs referenced by desired-state examples `01..03` and their protocol
/// modules (`ManifestFile::from_json_str` + `ContractRegistry::from_manifest` runs full EIP-55,
/// codehash, proxy/beacon, SHA-256, `abi_entries`, and `JsonAbi` verification on every retained
/// contract without parsing unrelated protocol ABIs).
#[cfg(unix)]
const DESIRED_V2_CONTRACT_IDS: &[&str] = &[
    "weth_base",
    "weth_eth",
    "aave_v3_pool_base",
    "aave_v3_pool_eth",
    "aero_cl_dynamic_swap_fee_hook_base",
    "aero_cl_factory_base",
    "aero_cl_gauge_impl_base",
    "aero_cl_nfpm_base",
    "aero_cl_pool_impl_base",
    "aero_factory_registry_base",
    "aero_leaf_voter_base",
    "aero_metaquoter_base",
    "aero_metarouter_base",
    "aero_staking_escrow_base",
    "aero_token_base",
    "aero_voter_base",
    "uniswap_v3_factory_base",
    "uniswap_v3_factory_eth",
    "uniswap_v3_swap_router02_base",
    "uniswap_v3_swap_router02_eth",
    "uniswap_v3_pool_sample_eth",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(unix)]
fn load_filtered_contracts_registry(root: &std::path::Path) -> Result<ContractRegistry, String> {
    let contracts_dir = root.join("contracts");
    let manifest_json = std::fs::read_to_string(contracts_dir.join("manifest.json"))
        .map_err(|err| format!("failed to read contracts/manifest.json: {err}"))?;
    let mut manifest = ManifestFile::from_json_str(&manifest_json)
        .map_err(|err| format!("failed to parse contracts/manifest.json: {err}"))?;
    manifest
        .contracts
        .retain(|entry| DESIRED_V2_CONTRACT_IDS.contains(&entry.id.as_str()));

    let mut unique_paths: Vec<String> = Vec::new();
    let mut abis = std::collections::BTreeMap::new();
    for path in manifest
        .standards
        .iter()
        .map(|s| s.abi_path.as_str())
        .chain(manifest.contracts.iter().map(|c| c.abi_path.as_str()))
    {
        if !abis.contains_key(path) {
            let raw = std::fs::read_to_string(contracts_dir.join(path))
                .map_err(|err| format!("failed to read ABI `{path}`: {err}"))?;
            abis.insert(path.to_owned(), raw);
            unique_paths.push(path.to_owned());
        }
    }

    let filtered_json = serde_json::to_string(&manifest)
        .map_err(|err| format!("failed to serialize filtered manifest: {err}"))?;
    let reg = ContractRegistry::from_in_memory_lazy(&filtered_json, abis)
        .map_err(|err| format!("failed to load filtered contracts registry: {err}"))?;

    // Verify SHA-256, `abi_entries`, and parse `JsonAbi` for every unique ABI in parallel
    // (100% identical fail-closed verification to `ContractRegistry::from_manifest`).
    let workers = std::thread::available_parallelism()
        .map_or(2, std::num::NonZeroUsize::get)
        .clamp(2, 8)
        .min(unique_paths.len().max(1));
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let reg_ref = &reg;
            let paths_ref = &unique_paths;
            let idx_ref = &next_idx;
            handles.push(scope.spawn(move || {
                loop {
                    let i = idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(path) = paths_ref.get(i) else {
                        break;
                    };
                    if reg_ref.abi_ref(path).is_none() {
                        return Err(format!(
                            "ABI `{path}` failed SHA-256 or JsonAbi verification"
                        ));
                    }
                }
                Ok(())
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("parallel ABI verification thread panicked".to_owned()))
            })
            .collect()
    });
    for res in results {
        res?;
    }
    Ok(reg)
}

#[cfg(unix)]
#[test]
fn production_loader_compiles_desired_v2_examples_01_through_03() -> Result<(), String> {
    let root = repo_root();
    let (contracts, protocols) = std::thread::scope(|scope| {
        let contracts_handle = scope.spawn(|| load_filtered_contracts_registry(&root));
        let protocols = ProtocolModuleRegistry::load_from_workspace(&root)
            .map_err(|err| format!("failed to load production ProtocolModuleRegistry: {err}"));
        let contracts = contracts_handle.join().unwrap_or_else(|_| {
            Err("filtered contracts registry loader thread panicked".to_owned())
        });
        (contracts, protocols)
    });
    let contracts = contracts?;
    let protocols = protocols?;
    let options = protocols.build_compile_options(CompileMode::Check);

    let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(DESIRED_V2_EXAMPLES.len());
        for (idx, &(filename, expected_positions)) in DESIRED_V2_EXAMPLES.iter().enumerate() {
            let root_ref = &root;
            let contracts_ref = &contracts;
            let options_ref = &options;
            handles.push(scope.spawn(move || {
                let rel = format!("examples/desired-state/{filename}");
                let raw = read_confined_regular_file_utf8(root_ref, &rel)
                    .map_err(|err| format!("failed to read `{rel}` via confined loader: {err}"))?;
                let file_id = FileId(u32::try_from(idx).map_err(|err| err.to_string())?);
                let source = SourceFile::new(file_id, &rel, &raw)
                    .map_err(|err| format!("failed to index `{rel}`: {err}"))?;
                let outcome = compile_any(&source, Some(contracts_ref), options_ref);
                if !outcome.diagnostics.diagnostics.is_empty() {
                    return Err(format!(
                        "`{rel}` emitted unexpected diagnostics through production ProtocolModuleRegistry: {:?}",
                        outcome.diagnostics.diagnostics
                    ));
                }
                let Some(CompiledFile::V2(strategy)) = outcome.file else {
                    return Err(format!(
                        "expected `{rel}` to compile as CompiledFile::V2, got {:?}",
                        outcome.file
                    ));
                };
                if strategy.desired.resources.len() != expected_positions {
                    return Err(format!(
                        "`{rel}` expected {expected_positions} compiled positions, got {}",
                        strategy.desired.resources.len()
                    ));
                }
                if strategy.desired.accounts.is_empty() {
                    return Err(format!(
                        "`{rel}` compiled through production loader with zero accounts"
                    ));
                }
                Ok(())
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("example compilation thread panicked".to_owned()))
            })
            .collect()
    });
    for res in results {
        res?;
    }

    Ok(())
}

#[test]
fn production_validate_rel_module_path_enforces_workspace_confinement() -> Result<(), String> {
    for valid in [
        "protocols/manifest.toml",
        "protocols/weth/provider.hcl",
        "protocols/aave_v3/provider.hcl",
    ] {
        validate_rel_module_path(valid)
            .map_err(|err| format!("expected valid canonical path `{valid}` to pass: {err}"))?;
    }

    let root = repo_root();
    for (label, bad_path) in [
        ("empty path", ""),
        ("unix absolute path", "/etc/passwd"),
        ("unix root dir", "/"),
        ("leading parent traversal", "../Cargo.toml"),
        ("nested parent traversal", "protocols/../../Cargo.toml"),
        ("bare parent dir", ".."),
        ("leading curdir", "./protocols/weth/provider.hcl"),
        ("interior curdir", "protocols/./weth/provider.hcl"),
        ("bare curdir", "."),
        ("backslash separator", r"protocols\weth\provider.hcl"),
        ("backslash parent traversal", r"..\Cargo.toml"),
        ("windows drive backslash", r"C:\Windows\win.ini"),
        ("double slash empty segment", "protocols//weth/provider.hcl"),
        ("trailing slash", "protocols/weth/"),
        ("nul byte", "protocols/weth/provider.hcl\0"),
    ] {
        if validate_rel_module_path(bad_path).is_ok() {
            return Err(format!(
                "expected production validate_rel_module_path to reject `{label}` (`{bad_path:?}`)"
            ));
        }
        if read_confined_regular_file_utf8(&root, bad_path).is_ok() {
            return Err(format!(
                "expected production read_confined_regular_file_utf8 to reject `{label}` (`{bad_path:?}`)"
            ));
        }
    }

    Ok(())
}

#[cfg(not(unix))]
#[test]
fn production_loader_reports_requires_unix_on_non_unix_targets() -> Result<(), String> {
    let root = repo_root();
    match read_confined_regular_file_utf8(&root, "protocols/manifest.toml") {
        Err(err) if err.to_string().contains("requires Unix") => {}
        other => {
            return Err(format!(
                "expected non-Unix read_confined_regular_file_utf8 to fail with `requires Unix`, got {other:?}"
            ));
        }
    }
    match ProtocolModuleRegistry::load_from_workspace(&root) {
        Err(err) if err.to_string().contains("requires Unix") => Ok(()),
        other => Err(format!(
            "expected non-Unix ProtocolModuleRegistry::load_from_workspace to fail with `requires Unix`, got {other:?}"
        )),
    }
}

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
use hpm_registry::ContractRegistry;

#[cfg(unix)]
const DESIRED_V2_EXAMPLES: [(&str, usize); 3] = [
    ("01-weth-wrap-v2.hcl", 1),
    ("02-aave-erc4626-treasury-v2.hcl", 2),
    ("03-uniswap-v3-aave-weth-v2.hcl", 4),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(unix)]
#[test]
fn production_loader_compiles_desired_v2_examples_01_through_03() -> Result<(), String> {
    let root = repo_root();
    let contracts = ContractRegistry::load_from_dir(&root.join("contracts"))
        .map_err(|err| format!("failed to load contracts registry: {err}"))?;
    let protocols = ProtocolModuleRegistry::load_from_workspace(&root)
        .map_err(|err| format!("failed to load production ProtocolModuleRegistry: {err}"))?;
    let options = protocols.build_compile_options(CompileMode::Check);

    for (idx, (filename, expected_positions)) in DESIRED_V2_EXAMPLES.iter().enumerate() {
        let rel = format!("examples/desired-state/{filename}");
        let raw = read_confined_regular_file_utf8(&root, &rel)
            .map_err(|err| format!("failed to read `{rel}` via confined loader: {err}"))?;
        let file_id = FileId(u32::try_from(idx).map_err(|err| err.to_string())?);
        let source = SourceFile::new(file_id, &rel, &raw)
            .map_err(|err| format!("failed to index `{rel}`: {err}"))?;
        let outcome = compile_any(&source, Some(&contracts), &options);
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
        if strategy.desired.resources.len() != *expected_positions {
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

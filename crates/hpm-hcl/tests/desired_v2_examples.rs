//! Compilation, manifest-pin, conservation, and boundary regression tests for all
//! schema 2.0.0 desired-state examples under `examples/desired-state/`
//! (excluding the target-grammar north star `04-saero-revenue-split.hcl`).

#[cfg(unix)]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
#[cfg(unix)]
use std::path::PathBuf;
use std::path::{Component, Path};

use alloy_primitives::B256;
#[cfg(unix)]
use alloy_primitives::{Address, U256, address};
#[cfg(unix)]
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, CanonicalWriter, Chain, DiagCode, FileId, HealthBand,
    ResourceAddress, SourceFile,
};
#[cfg(unix)]
use hpm_execution_ir::model::{AccountDecl, AttrName, AttrValue, InitialFunding, Reserve};
#[cfg(unix)]
use hpm_hcl::{
    CompileMode, CompileOptions, CompiledFile, CompiledStrategy, ModuleResolutionPolicy,
    compile_any, compile_source,
};
#[cfg(unix)]
use std::sync::OnceLock;

#[cfg(unix)]
use hpm_registry::{ContractRegistry, ManifestFile};
#[cfg(unix)]
use sha2::{Digest, Sha256};

#[cfg(unix)]
const SYNTHETIC_EOA: Address = address!("0x1111111111111111111111111111111111111111");
#[cfg(unix)]
const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");
#[cfg(unix)]
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
#[cfg(unix)]
const MORPHO_USDC_VAULT_BASE: Address = address!("0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca");

#[cfg(unix)]
const EXCLUDED_NORTH_STAR: &str = "04-saero-revenue-split.hcl";
#[cfg(unix)]
const EXPECTED_EXAMPLES: [&str; 3] = [
    "01-weth-wrap-v2.hcl",
    "02-aave-erc4626-treasury-v2.hcl",
    "03-uniswap-v3-aave-weth-v2.hcl",
];

#[cfg(unix)]
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(unix)]
const V2_ALL_EXAMPLE_CONTRACT_IDS: &[&str] = &[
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

#[cfg(unix)]
fn load_filtered_contract_registry(ids: &[&str]) -> Result<ContractRegistry, String> {
    let contracts = repo_root().join("contracts");
    let raw = std::fs::read_to_string(contracts.join("manifest.toml"))
        .map_err(|err| format!("failed to read contracts/manifest.toml: {err}"))?;
    let mut manifest = ManifestFile::from_toml_str(&raw)
        .map_err(|err| format!("failed to parse contracts/manifest.toml: {err}"))?;
    manifest.contracts.retain(|c| ids.contains(&c.id.as_str()));
    ContractRegistry::from_manifest(&contracts, &manifest)
        .map_err(|err| format!("failed to load filtered canonical contracts registry: {err}"))
}

#[cfg(unix)]
fn load_contract_registry() -> Result<&'static ContractRegistry, String> {
    static REGISTRY: OnceLock<Result<ContractRegistry, String>> = OnceLock::new();
    let res = REGISTRY.get_or_init(|| load_filtered_contract_registry(V2_ALL_EXAMPLE_CONTRACT_IDS));
    res.as_ref().map_err(Clone::clone)
}

#[derive(Debug, PartialEq, Eq)]
struct ManifestModulePin {
    path: String,
    version: String,
    sha256: B256,
}

#[cfg(unix)]
#[derive(Debug)]
struct VerifiedProtocolModules {
    sources: BTreeMap<String, String>,
    hashes: BTreeMap<String, B256>,
}

fn required_manifest_string<'a>(
    table: &'a toml::Table,
    key: &str,
    entry_idx: usize,
) -> Result<&'a str, String> {
    let Some(value) = table.get(key) else {
        return Err(format!(
            "protocols/manifest.toml [[modules]] entry #{entry_idx} missing required `{key}`"
        ));
    };
    let Some(text) = value.as_str() else {
        return Err(format!(
            "protocols/manifest.toml [[modules]] entry #{entry_idx} `{key}` must be a string"
        ));
    };
    if text.trim().is_empty() {
        return Err(format!(
            "protocols/manifest.toml [[modules]] entry #{entry_idx} `{key}` must be non-empty"
        ));
    }
    Ok(text)
}

/// Mirrors `crates/hpm-protocols/src/hcl_modules.rs::validate_canonical_rel_module_path`
/// verbatim so manifest module paths are strictly confined to canonical forward-slash
/// workspace-relative paths before any filesystem I/O.
fn validate_canonical_rel_module_path(rel: &str) -> Result<Vec<&str>, String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
    {
        return Err(format!("non-canonical relative module path '{rel}'"));
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(format!("absolute module path '{rel}' rejected"));
    }
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!(
                "non-canonical component rejected in module path '{rel}'"
            ));
        }
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "non-canonical segment '{seg}' rejected in module path '{rel}'"
            ));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(format!("empty relative module path '{rel}'"));
    }
    Ok(segments)
}

fn validate_rel_module_path(rel: &str) -> Result<(), String> {
    let _ = validate_canonical_rel_module_path(rel)?;
    Ok(())
}

/// Reads a workspace-relative UTF-8 regular file without following symlinks (`O_NOFOLLOW` on
/// Unix), mirroring `crates/hpm-protocols/src/hcl_modules.rs::read_confined_regular_file_utf8`.
fn read_confined_regular_file_utf8(workspace_root: &Path, rel: &str) -> Result<String, String> {
    let segments = validate_canonical_rel_module_path(rel)?;
    read_confined_segments_utf8(workspace_root, rel, &segments)
}

#[cfg(unix)]
fn read_confined_segments_utf8(
    workspace_root: &Path,
    rel: &str,
    segments: &[&str],
) -> Result<String, String> {
    use std::fs::File;
    use std::io::Read as _;

    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir_fd = openat(CWD, workspace_root, dir_flags, Mode::empty()).map_err(|err| {
        format!(
            "failed to open workspace root '{}' without following symlinks: {err}",
            workspace_root.display()
        )
    })?;

    let Some((leaf, parents)) = segments.split_last() else {
        return Err(format!("empty relative module path '{rel}'"));
    };
    for seg in parents {
        dir_fd = openat(&dir_fd, *seg, dir_flags, Mode::empty()).map_err(|err| {
            format!(
                "confined directory open rejected component '{seg}' while resolving '{rel}': {err}"
            )
        })?;
    }

    let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file_fd = openat(&dir_fd, *leaf, leaf_flags, Mode::empty())
        .map_err(|err| format!("confined file open rejected '{rel}': {err}"))?;
    let stat = fstat(&file_fd).map_err(|err| format!("failed to fstat '{rel}': {err}"))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(format!(
            "protocol module path '{rel}' is not a regular file"
        ));
    }

    let mut file = File::from(file_fd);
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|err| format!("failed to read '{rel}': {err}"))?;
    Ok(text)
}

#[cfg(not(unix))]
fn read_confined_segments_utf8(
    _workspace_root: &Path,
    rel: &str,
    _segments: &[&str],
) -> Result<String, String> {
    Err(format!(
        "cannot read '{rel}': TOCTOU-free O_NOFOLLOW directory-relative open requires Unix; use in-memory RegistryOnly modules on non-Unix targets"
    ))
}

/// Parses `[[modules]]` records from raw TOML text using `toml::from_str::<toml::Value>`,
/// enforcing workspace-confined canonical relative paths, non-empty string `version`, and 32-byte
/// hex `sha256` fields on every entry while rejecting duplicate `path` entries before any I/O.
fn parse_manifest_module_pins(manifest_raw: &str) -> Result<Vec<ManifestModulePin>, String> {
    let doc: toml::Value = toml::from_str(manifest_raw)
        .map_err(|err| format!("failed to parse protocols/manifest.toml as TOML: {err}"))?;
    let Some(modules) = doc.get("modules").and_then(toml::Value::as_array) else {
        return Err(String::from(
            "protocols/manifest.toml missing `[[modules]]` array",
        ));
    };
    if modules.is_empty() {
        return Err(String::from(
            "no [[modules]] entries found in protocols/manifest.toml",
        ));
    }

    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut pins: Vec<ManifestModulePin> = Vec::with_capacity(modules.len());

    for (entry_idx, entry) in modules.iter().enumerate() {
        let Some(table) = entry.as_table() else {
            return Err(format!(
                "protocols/manifest.toml [[modules]] entry #{entry_idx} is not a TOML table"
            ));
        };
        let path = required_manifest_string(table, "path", entry_idx)?;
        validate_rel_module_path(path).map_err(|detail| {
            format!(
                "protocols/manifest.toml [[modules]] entry #{entry_idx} invalid `path`: {detail}"
            )
        })?;
        if let Some(deps_val) = table.get("depends_on") {
            let Some(deps) = deps_val.as_array() else {
                return Err(format!(
                    "protocols/manifest.toml [[modules]] entry #{entry_idx} `depends_on` must be an array"
                ));
            };
            for (dep_idx, dep_val) in deps.iter().enumerate() {
                let Some(dep_path) = dep_val.as_str() else {
                    return Err(format!(
                        "protocols/manifest.toml [[modules]] entry #{entry_idx} `depends_on[{dep_idx}]` must be a string"
                    ));
                };
                validate_rel_module_path(dep_path).map_err(|detail| {
                    format!(
                        "protocols/manifest.toml [[modules]] entry #{entry_idx} invalid `depends_on[{dep_idx}]`: {detail}"
                    )
                })?;
            }
        }
        let version = required_manifest_string(table, "version", entry_idx)?;
        let sha_hex = required_manifest_string(table, "sha256", entry_idx)?;

        if !seen_paths.insert(String::from(path)) {
            return Err(format!(
                "duplicate [[modules]] path `{path}` in protocols/manifest.toml (entry #{entry_idx})"
            ));
        }

        let decoded = hex::decode(sha_hex)
            .map_err(|err| format!("invalid sha256 hex for `{path}`: {err}"))?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| format!("sha256 digest for `{path}` is not 32 bytes"))?;

        pins.push(ManifestModulePin {
            path: String::from(path),
            version: String::from(version),
            sha256: B256::from(bytes),
        });
    }

    Ok(pins)
}

/// Parses `[[modules]]` entries from `<root>/protocols/manifest.toml` and verifies every pinned
/// module file on disk matches its declared SHA-256 digest verbatim using workspace-confined
/// `O_NOFOLLOW` reads (mirroring `ProtocolModuleRegistry` without introducing a crate cycle).
#[cfg(unix)]
fn load_verified_protocol_modules_from_root(
    root: &Path,
) -> Result<VerifiedProtocolModules, String> {
    let manifest_raw = read_confined_regular_file_utf8(root, "protocols/manifest.toml")?;
    let pins = parse_manifest_module_pins(&manifest_raw)?;

    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut hashes: BTreeMap<String, B256> = BTreeMap::new();

    for pin in pins {
        if pin.version.trim().is_empty() {
            return Err(format!("empty version for `{}`", pin.path));
        }
        let text = read_confined_regular_file_utf8(root, pin.path.as_str())?;
        let computed = B256::from(<[u8; 32]>::from(Sha256::digest(text.as_bytes())));
        if computed != pin.sha256 {
            return Err(format!(
                "protocols/manifest.toml SHA-256 mismatch for `{}`: manifest={}, disk={computed}",
                pin.path, pin.sha256
            ));
        }
        if hashes
            .insert(String::from(pin.path.as_str()), pin.sha256)
            .is_some()
            || sources.insert(pin.path, text).is_some()
        {
            return Err(String::from(
                "duplicate module path encountered while indexing verified modules",
            ));
        }
    }

    Ok(VerifiedProtocolModules { sources, hashes })
}

#[cfg(unix)]
fn load_verified_protocol_modules() -> Result<VerifiedProtocolModules, String> {
    load_verified_protocol_modules_from_root(&repo_root())
}

#[cfg(unix)]
fn v2_compile_options(modules: BTreeMap<String, String>) -> CompileOptions {
    CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        contracts_dir: Some(repo_root().join("contracts")),
        modules,
        ..CompileOptions::default()
    }
}

#[cfg(unix)]
fn discover_desired_v2_examples() -> Result<Vec<(String, PathBuf)>, String> {
    let dir = repo_root().join("examples/desired-state");
    let entries =
        std::fs::read_dir(&dir).map_err(|err| format!("read_dir {}: {err}", dir.display()))?;
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| format!("dir entry error: {err}"))?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("hcl") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == EXCLUDED_NORTH_STAR {
            continue;
        }
        found.push((String::from(name), path));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

#[cfg(unix)]
fn compile_example_file(
    rel_name: &str,
    path: &Path,
    registry: &ContractRegistry,
    options: &CompileOptions,
) -> Result<CompiledStrategy, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    compile_example_text(rel_name, &text, registry, options)
}

#[cfg(unix)]
fn compile_example_text(
    rel_name: &str,
    text: &str,
    registry: &ContractRegistry,
    options: &CompileOptions,
) -> Result<CompiledStrategy, String> {
    if text.contains("TO-BE-PINNED") {
        return Err(format!(
            "`{rel_name}` contains forbidden `TO-BE-PINNED` placeholder"
        ));
    }
    let source = SourceFile::new(FileId(0), rel_name, text)
        .map_err(|err| format!("failed to construct SourceFile for `{rel_name}`: {err}"))?;
    let outcome = compile_any(&source, Some(registry), options);
    if !outcome.diagnostics.diagnostics.is_empty() {
        return Err(format!(
            "`{rel_name}` emitted unexpected diagnostics (expected ZERO errors and ZERO warnings): {:?}",
            outcome.diagnostics.diagnostics
        ));
    }
    match outcome.file {
        Some(CompiledFile::V2(strategy)) => Ok(*strategy),
        Some(CompiledFile::V1(_)) => Err(format!(
            "`{rel_name}` compiled as CompiledFile::V1 instead of CompiledFile::V2"
        )),
        None => Err(format!(
            "`{rel_name}` produced no compiled file despite zero diagnostics"
        )),
    }
}

#[cfg(unix)]
fn attr_name(raw: &str) -> Result<AttrName, String> {
    AttrName::new(raw).map_err(|err| format!("invalid AttrName `{raw}`: {err}"))
}

#[cfg(unix)]
fn res_addr(raw: &str) -> Result<ResourceAddress, String> {
    ResourceAddress::new(raw, None).map_err(|err| format!("invalid ResourceAddress `{raw}`: {err}"))
}

#[cfg(unix)]
fn bps(raw: u32) -> Result<Bps, String> {
    Bps::new(raw).map_err(|err| format!("invalid Bps({raw}): {err}"))
}

#[cfg(unix)]
fn quantity_attr(strategy: &CompiledStrategy, pos_name: &str, field: &str) -> Result<U256, String> {
    let key = attr_name(field)?;
    let Some(&AttrValue::Quantity(qty)) = strategy
        .desired
        .resources
        .get(&res_addr(pos_name)?)
        .and_then(|res| res.attrs.get(&key))
    else {
        return Err(format!("missing quantity `{field}` on `{pos_name}`"));
    };
    Ok(qty)
}

#[cfg(unix)]
#[test]
fn every_desired_state_v2_example_compiles_cleanly_with_verified_manifest_pins()
-> Result<(), String> {
    let registry = load_contract_registry()?;
    let verified = load_verified_protocol_modules()?;
    let options = v2_compile_options(verified.sources);

    let discovered = discover_desired_v2_examples()?;
    let discovered_names: Vec<&str> = discovered.iter().map(|(n, _)| n.as_str()).collect();
    if discovered_names != EXPECTED_EXAMPLES {
        return Err(format!(
            "discovered examples mismatch: expected {EXPECTED_EXAMPLES:?}, got {discovered_names:?}"
        ));
    }

    for (name, path) in &discovered {
        let rel = format!("examples/desired-state/{name}");
        let strategy = compile_example_file(&rel, path, registry, &options)?;
        verify_strategy_invariants(&rel, &strategy, &verified.hashes)?;

        let second = compile_example_file(&rel, path, registry, &options)?;
        if strategy.program_digest != second.program_digest {
            return Err(format!("`{rel}` program_digest is non-deterministic"));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn verify_strategy_invariants(
    rel: &str,
    strategy: &CompiledStrategy,
    manifest_hashes: &BTreeMap<String, B256>,
) -> Result<(), String> {
    let mandate = strategy
        .mandate()
        .map_err(|code| format!("`{rel}` missing single mandate: {code}"))?;
    if mandate.allow_metamorphic() {
        return Err(format!("`{rel}` must set allow_metamorphic = false"));
    }

    if strategy.desired.accounts.is_empty() {
        return Err(format!("`{rel}` declared no accounts"));
    }
    for (acc_name, acc_decl) in &strategy.desired.accounts {
        match acc_decl {
            AccountDecl::Eoa { address, .. } => {
                if *address != SYNTHETIC_EOA {
                    return Err(format!(
                        "`{rel}` account `{acc_name}` must use synthetic EOA {SYNTHETIC_EOA}, got {address}"
                    ));
                }
            }
            AccountDecl::Safe { .. } => {
                return Err(format!(
                    "`{rel}` account `{acc_name}` expected EOA, got Safe"
                ));
            }
        }
    }

    if strategy.desired.resources.is_empty() {
        return Err(format!("`{rel}` declared zero positions"));
    }
    for (addr, res) in &strategy.desired.resources {
        if strategy.providers.resource(&res.type_ref).is_none() {
            return Err(format!(
                "`{rel}` position `{addr}` type_ref `{}` missing from ProviderLibrary",
                res.type_ref.resource
            ));
        }
        let expected_sha = manifest_hashes
            .get(res.type_ref.module_source.as_str())
            .ok_or_else(|| {
                format!(
                    "`{rel}` position `{addr}` references unmanifested module `{}`",
                    res.type_ref.module_source
                )
            })?;
        if res.type_ref.module_sha256 != *expected_sha {
            return Err(format!(
                "`{rel}` position `{addr}` module SHA-256 mismatch: got {}, manifest={expected_sha}",
                res.type_ref.module_sha256
            ));
        }
    }

    let loaded_hashes = strategy.providers.module_hashes();
    if loaded_hashes.is_empty() {
        return Err(format!("`{rel}` loaded zero provider modules"));
    }
    for (src, sha) in loaded_hashes {
        let expected_sha = manifest_hashes
            .get(src.as_str())
            .ok_or_else(|| format!("`{rel}` loaded unmanifested provider `{src}`"))?;
        if sha != expected_sha {
            return Err(format!(
                "`{rel}` provider `{src}` digest mismatch: got {sha}, manifest={expected_sha}"
            ));
        }
    }

    let mut writer = CanonicalWriter::new("hpm.dev/v2/program");
    writer.write_b256(strategy.desired.digest());
    writer.write_b256(strategy.providers.digest());
    if strategy.program_digest != writer.finalize() {
        return Err(format!("`{rel}` program_digest mismatch"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn example_01_weth_wrap_v2_compiles_with_wrap_venue_and_weth_supply() -> Result<(), String> {
    let registry = load_filtered_contract_registry(&[
        "weth_base",
        "weth_eth",
        "aave_v3_pool_base",
        "aave_v3_pool_eth",
    ])?;
    let verified = load_verified_protocol_modules()?;
    let options = v2_compile_options(verified.sources);

    let path = repo_root().join("examples/desired-state/01-weth-wrap-v2.hcl");
    let strategy = compile_example_file(
        "examples/desired-state/01-weth-wrap-v2.hcl",
        &path,
        &registry,
        &options,
    )?;

    let weth_id = AssetId::erc20(Chain::Base, WETH_BASE);
    if strategy.desired.workspace != "weth_wrap_v2" || strategy.desired.base_currency != weth_id {
        return Err(format!(
            "unexpected workspace header: {} / {}",
            strategy.desired.workspace, strategy.desired.base_currency
        ));
    }

    let Some(AccountDecl::Eoa {
        address,
        chains,
        reserves,
        gas_reserve_wei,
    }) = strategy.desired.accounts.get("holder")
    else {
        return Err(String::from("expected EOA account `holder`"));
    };
    if *address != SYNTHETIC_EOA
        || *chains != BTreeSet::from([Chain::Base])
        || *gas_reserve_wei != Some(U256::from(10_000_000_000_000_000_u64))
        || *reserves
            != vec![Reserve {
                asset: weth_id,
                amount: U256::from(250_000_000_000_000_000_u64),
            }]
    {
        return Err(format!(
            "unexpected holder account: {:?}",
            strategy.desired.accounts
        ));
    }

    let venues: Vec<&str> = strategy
        .providers
        .venues(Chain::Base)
        .map(|v| v.name.as_str())
        .collect();
    if venues != ["wrap"] {
        return Err(format!("expected Base venue [\"wrap\"], got {venues:?}"));
    }

    let pos = strategy
        .desired
        .resources
        .get(&res_addr("weth_reserve_supply")?)
        .ok_or_else(|| String::from("missing position `weth_reserve_supply`"))?;
    let amount_key = attr_name("amount")?;
    if strategy.desired.resources.len() != 1
        || pos.type_ref.module_source != "protocols/aave_v3/provider.hcl"
        || pos.type_ref.resource != "supply"
        || pos.attrs.get(&attr_name("asset")?) != Some(&AttrValue::Asset(weth_id))
        || quantity_attr(&strategy, "weth_reserve_supply", "amount")?
            != U256::from(2_500_000_000_000_000_000_u64)
        || pos.quantity_decimals.get(&amount_key) != Some(&18)
    {
        return Err(format!("unexpected position attrs: {pos:?}"));
    }

    let mandate = strategy
        .mandate()
        .map_err(|code| format!("missing mandate: {code}"))?;
    if mandate.name() != "guard"
        || mandate.max_slippage_bps() != bps(10)?
        || mandate.max_drain_bps() != bps(25)?
        || mandate.allow_metamorphic()
    {
        return Err(format!("unexpected mandate: {mandate:?}"));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn example_02_aave_erc4626_treasury_v2_conserves_integer_usdc_across_two_providers()
-> Result<(), String> {
    let registry = load_filtered_contract_registry(&["aave_v3_pool_base", "aave_v3_pool_eth"])?;
    let verified = load_verified_protocol_modules()?;
    let options = v2_compile_options(verified.sources);

    let path = repo_root().join("examples/desired-state/02-aave-erc4626-treasury-v2.hcl");
    let strategy = compile_example_file(
        "examples/desired-state/02-aave-erc4626-treasury-v2.hcl",
        &path,
        &registry,
        &options,
    )?;

    let usdc_id = AssetId::erc20(Chain::Base, USDC_BASE);
    if strategy.desired.workspace != "aave_erc4626_treasury_v2"
        || strategy.desired.base_currency != usdc_id
    {
        return Err(format!(
            "unexpected workspace header: {}",
            strategy.desired.workspace
        ));
    }

    let Some(AccountDecl::Eoa { reserves, .. }) = strategy.desired.accounts.get("treasury") else {
        return Err(String::from("expected EOA account `treasury`"));
    };
    let expected_reserve = U256::from(5_000_000_000_u64);
    if *reserves
        != vec![Reserve {
            asset: usdc_id,
            amount: expected_reserve,
        }]
    {
        return Err(format!("unexpected treasury reserves: {reserves:?}"));
    }

    let vault_pos = strategy
        .desired
        .resources
        .get(&res_addr("morpho_usdc_vault")?)
        .ok_or_else(|| String::from("missing `morpho_usdc_vault`"))?;
    let aave_pos = strategy
        .desired
        .resources
        .get(&res_addr("aave_usdc_reserve")?)
        .ok_or_else(|| String::from("missing `aave_usdc_reserve`"))?;

    let vault_amt = quantity_attr(&strategy, "morpho_usdc_vault", "amount")?;
    let aave_amt = quantity_attr(&strategy, "aave_usdc_reserve", "amount")?;
    let asset_key = attr_name("asset")?;

    if strategy.desired.resources.len() != 2
        || vault_pos.type_ref.module_source != "protocols/archetypes/erc4626/provider.hcl"
        || vault_pos.type_ref.resource != "vault_position"
        || vault_pos.attrs.get(&attr_name("vault")?)
            != Some(&AttrValue::Address(MORPHO_USDC_VAULT_BASE))
        || vault_pos.attrs.get(&asset_key) != Some(&AttrValue::Asset(usdc_id))
        || vault_amt != U256::from(61_750_000_000_u64)
        || aave_pos.type_ref.module_source != "protocols/aave_v3/provider.hcl"
        || aave_pos.type_ref.resource != "supply"
        || aave_pos.attrs.get(&asset_key) != Some(&AttrValue::Asset(usdc_id))
        || aave_amt != U256::from(33_250_000_000_u64)
    {
        return Err(format!(
            "unexpected position amounts: vault={vault_pos:?}, aave={aave_pos:?}"
        ));
    }

    if vault_amt.saturating_add(aave_amt) != U256::from(95_000_000_000_u64)
        || vault_amt
            .saturating_add(aave_amt)
            .saturating_add(expected_reserve)
            != U256::from(100_000_000_000_u64)
    {
        return Err(String::from("treasury integer USDC conservation failed"));
    }

    let mandate = strategy
        .mandate()
        .map_err(|code| format!("missing mandate: {code}"))?;
    let expected_health = HealthBand::new(15_000, 500, 14_000, BorrowAuthority::Forbidden)
        .map_err(|err| err.to_string())?;
    if mandate.name() != "treasury_guard"
        || mandate.max_slippage_bps() != bps(25)?
        || mandate.max_drain_bps() != bps(30)?
        || mandate.max_price_deviation_bps() != bps(20)?
        || mandate.twap_window_secs() != 1800
        || mandate.health() != Some(&expected_health)
    {
        return Err(format!("unexpected treasury mandate: {mandate:?}"));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn example_02_odd_wei_budget_preserves_exact_dust_free_conservation() -> Result<(), String> {
    let registry = load_filtered_contract_registry(&["aave_v3_pool_base", "aave_v3_pool_eth"])?;
    let verified = load_verified_protocol_modules()?;
    let options = v2_compile_options(verified.sources);

    let path = repo_root().join("examples/desired-state/02-aave-erc4626-treasury-v2.hcl");
    let raw_text = std::fs::read_to_string(&path).map_err(|err| err.to_string())?;
    let odd_text = raw_text.replacen(
        r#"units("100000", asset.usdc)"#,
        r#"units("100000.000003", asset.usdc)"#,
        1,
    );
    let odd_strategy =
        compile_example_text("odd_wei_treasury.hcl", &odd_text, &registry, &options)?;
    let odd_vault = quantity_attr(&odd_strategy, "morpho_usdc_vault", "amount")?;
    let odd_aave = quantity_attr(&odd_strategy, "aave_usdc_reserve", "amount")?;

    if odd_vault != U256::from(61_750_000_001_u64)
        || odd_aave != U256::from(33_250_000_002_u64)
        || odd_vault.saturating_add(odd_aave) != U256::from(95_000_000_003_u64)
    {
        return Err(format!(
            "odd-wei dust-free conservation failed: vault={odd_vault}, aave={odd_aave}"
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn example_03_uniswap_v3_aave_weth_v2_loads_all_five_providers_and_four_positions()
-> Result<(), String> {
    let registry = load_contract_registry()?;
    let verified = load_verified_protocol_modules()?;
    let options = v2_compile_options(verified.sources);

    let path = repo_root().join("examples/desired-state/03-uniswap-v3-aave-weth-v2.hcl");
    let strategy = compile_example_file(
        "examples/desired-state/03-uniswap-v3-aave-weth-v2.hcl",
        &path,
        registry,
        &options,
    )?;

    let usdc_id = AssetId::erc20(Chain::Base, USDC_BASE);
    let weth_id = AssetId::erc20(Chain::Base, WETH_BASE);

    let loaded_sources: BTreeSet<&str> = strategy
        .providers
        .module_hashes()
        .iter()
        .map(|(src, _)| src.as_str())
        .collect();
    let expected_sources = BTreeSet::from([
        "protocols/aave_v3/provider.hcl",
        "protocols/aero/provider.hcl",
        "protocols/archetypes/erc4626/provider.hcl",
        "protocols/uniswap_v3/provider.hcl",
        "protocols/weth/provider.hcl",
    ]);
    let venue_names: BTreeSet<&str> = strategy
        .providers
        .venues(Chain::Base)
        .map(|v| v.name.as_str())
        .collect();
    let expected_venues = BTreeSet::from(["metarouter", "swap_router02", "wrap"]);

    if strategy.desired.workspace != "uniswap_v3_aave_weth_v2"
        || strategy.desired.base_currency != usdc_id
        || loaded_sources != expected_sources
        || venue_names != expected_venues
        || strategy.desired.resources.len() != 4
    {
        return Err(format!(
            "unexpected providers/venues/header: sources={loaded_sources:?}, venues={venue_names:?}"
        ));
    }

    let cl_pos = strategy
        .desired
        .resources
        .get(&res_addr("weth_usdc_cl")?)
        .ok_or_else(|| String::from("missing `weth_usdc_cl`"))?;
    let expected_initial = InitialFunding {
        asset: usdc_id,
        amount: U256::from(30_000_000_000_u64),
    };
    if cl_pos.attrs.get(&attr_name("pool")?)
        != Some(&AttrValue::PoolKey {
            token0: WETH_BASE,
            token1: USDC_BASE,
            tick_spacing: 100,
        })
        || cl_pos.attrs.get(&attr_name("range")?)
            != Some(&AttrValue::TickRange {
                lower: -200_000,
                upper: -190_000,
            })
        || cl_pos.attrs.get(&attr_name("staked")?) != Some(&AttrValue::Flag(true))
        || cl_pos.initial.as_ref() != Some(&expected_initial)
    {
        return Err(format!("unexpected Aero CL position: {cl_pos:?}"));
    }

    let weth_res = strategy
        .desired
        .resources
        .get(&res_addr("aave_weth_reserve")?)
        .ok_or_else(|| String::from("missing `aave_weth_reserve`"))?;
    let weth_amt = quantity_attr(&strategy, "aave_weth_reserve", "amount")?;
    let vault_usdc = quantity_attr(&strategy, "morpho_usdc_vault", "amount")?;
    let aave_usdc = quantity_attr(&strategy, "aave_usdc_reserve", "amount")?;

    if weth_res.attrs.get(&attr_name("asset")?) != Some(&AttrValue::Asset(weth_id))
        || weth_amt != U256::from(5_000_000_000_000_000_000_u64)
        || vault_usdc != U256::from(26_250_000_000_u64)
        || aave_usdc != U256::from(18_750_000_000_u64)
        || expected_initial
            .amount
            .saturating_add(vault_usdc)
            .saturating_add(aave_usdc)
            != U256::from(75_000_000_000_u64)
    {
        return Err(format!(
            "portfolio sleeve conservation mismatch: weth={weth_amt}, cl={}, vault={vault_usdc}, aave={aave_usdc}",
            expected_initial.amount
        ));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn v2_examples_var_bindings_input_refusal_and_compile_source_boundary() -> Result<(), String> {
    let registry = load_filtered_contract_registry(&["aave_v3_pool_base", "aave_v3_pool_eth"])?;
    let verified = load_verified_protocol_modules()?;
    let base_options = v2_compile_options(verified.sources);

    let path = repo_root().join("examples/desired-state/02-aave-erc4626-treasury-v2.hcl");
    let text = std::fs::read_to_string(&path).map_err(|err| err.to_string())?;
    let baseline = compile_example_text(
        "examples/desired-state/02-aave-erc4626-treasury-v2.hcl",
        &text,
        &registry,
        &base_options,
    )?;

    // Passing `--var` input bindings does not error or perturb the deterministic v2 digest
    // (schema 2.0.0 strategies are pure Stage-0 specifications with no `input` blocks).
    let mut var_options = base_options.clone();
    var_options
        .input_bindings
        .insert(String::from("unused_override"), String::from("12345"));
    let with_vars = compile_example_text(
        "examples/desired-state/02-aave-erc4626-treasury-v2.hcl",
        &text,
        &registry,
        &var_options,
    )?;
    if baseline.program_digest != with_vars.program_digest {
        return Err(String::from(
            "schema 2.0.0 digest changed when unused `--var` binding was passed",
        ));
    }

    // Schema 1.x `input` blocks are explicitly refused in schema 2.0.0 with `E1201` (DD-22).
    let with_input =
        format!("{text}\ninput \"override_amount\" {{\n  type = \"uint256\"\n  default = 1\n}}\n");
    let input_src =
        SourceFile::new(FileId(0), "with_input.hcl", &with_input).map_err(|err| err.to_string())?;
    let input_outcome = compile_any(&input_src, Some(&registry), &base_options);
    if !input_outcome
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E1201)
    {
        return Err(format!(
            "expected E1201 for `input` block in schema 2.0.0, got {:?}",
            input_outcome.diagnostics.diagnostics
        ));
    }

    // Schema 1.x `compile_source` entrypoint (used by `hpm check` today) fails closed with E1203.
    let src = SourceFile::new(
        FileId(0),
        "examples/desired-state/02-aave-erc4626-treasury-v2.hcl",
        &text,
    )
    .map_err(|err| err.to_string())?;
    let v1_outcome = compile_source(&src, Some(&registry), &base_options);
    if v1_outcome.program.is_some()
        || !v1_outcome
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E1203)
    {
        return Err(format!(
            "expected compile_source to refuse schema 2.0.0 with E1203, got {:?}",
            v1_outcome.diagnostics.diagnostics
        ));
    }

    Ok(())
}

#[test]
fn manifest_parser_handles_inline_comments_and_rejects_duplicate_paths() -> Result<(), String> {
    let digest_a = "1111111111111111111111111111111111111111111111111111111111111111";
    let digest_b = "2222222222222222222222222222222222222222222222222222222222222222";

    let with_comments = format!(
        r#"
schema_version = "1.0.0" # top-level comment

[[modules]] # inline comment on table header
id = "provider_weth"
path = "protocols/weth/provider.hcl" # inline comment with "quotes"
version = "2.0.0" # semver pin
sha256 = "{digest_a}" # verified digest

[[modules]]
id = "provider_aave_v3"
path = "protocols/aave_v3/provider.hcl"   # trailing comment
version = "2.0.0"
sha256 = "{digest_b}"   # trailing comment
"#
    );

    let pins = parse_manifest_module_pins(&with_comments)?;
    let expected = vec![
        ManifestModulePin {
            path: String::from("protocols/weth/provider.hcl"),
            version: String::from("2.0.0"),
            sha256: B256::repeat_byte(0x11),
        },
        ManifestModulePin {
            path: String::from("protocols/aave_v3/provider.hcl"),
            version: String::from("2.0.0"),
            sha256: B256::repeat_byte(0x22),
        },
    ];
    if pins != expected {
        return Err(format!(
            "inline-comment manifest parse mismatch: expected {expected:?}, got {pins:?}"
        ));
    }

    let duplicate_paths = format!(
        r#"
[[modules]]
path = "protocols/weth/provider.hcl"
version = "2.0.0"
sha256 = "{digest_a}"

[[modules]]
path = "protocols/weth/provider.hcl" # duplicate path must not silently overwrite
version = "2.0.0"
sha256 = "{digest_b}"
"#
    );
    match parse_manifest_module_pins(&duplicate_paths) {
        Err(err) if err.contains("duplicate") && err.contains("protocols/weth/provider.hcl") => {}
        other => {
            return Err(format!(
                "expected duplicate path rejection error, got {other:?}"
            ));
        }
    }

    for (label, invalid_toml) in [
        (
            "missing version",
            format!(
                "[[modules]]\npath = \"protocols/weth/provider.hcl\"\nsha256 = \"{digest_a}\"\n"
            ),
        ),
        (
            "empty path",
            format!("[[modules]]\npath = \"   \"\nversion = \"2.0.0\"\nsha256 = \"{digest_a}\"\n"),
        ),
        (
            "non-string version",
            format!(
                "[[modules]]\npath = \"protocols/weth/provider.hcl\"\nversion = 2\nsha256 = \"{digest_a}\"\n"
            ),
        ),
        (
            "short sha256",
            String::from(
                "[[modules]]\npath = \"protocols/weth/provider.hcl\"\nversion = \"2.0.0\"\nsha256 = \"abcd\"\n",
            ),
        ),
    ] {
        if let Ok(parsed) = parse_manifest_module_pins(&invalid_toml) {
            return Err(format!(
                "expected manifest validation error for `{label}`, got {parsed:?}"
            ));
        }
    }

    Ok(())
}

#[test]
fn manifest_parser_rejects_unconfined_and_non_canonical_module_paths() -> Result<(), String> {
    let valid_digest = "3333333333333333333333333333333333333333333333333333333333333333";

    for (label, bad_path) in [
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
        let encoded_path = toml::Value::String(String::from(bad_path));
        let manifest_raw = format!(
            "[[modules]]\npath = {encoded_path}\nversion = \"2.0.0\"\nsha256 = \"{valid_digest}\"\n"
        );
        if let Ok(parsed) = parse_manifest_module_pins(&manifest_raw) {
            return Err(format!(
                "expected parse_manifest_module_pins to reject `{label}` (`{bad_path:?}`), got {parsed:?}"
            ));
        }
        if validate_rel_module_path(bad_path).is_ok() {
            return Err(format!(
                "expected validate_rel_module_path to reject `{label}` (`{bad_path:?}`)"
            ));
        }
    }

    // `depends_on` paths must also obey canonical workspace confinement.
    let bad_dep_manifest = format!(
        r#"
[[modules]]
path = "protocols/weth/provider.hcl"
version = "2.0.0"
sha256 = "{valid_digest}"
depends_on = ["../Cargo.toml"]
"#
    );
    if let Ok(parsed) = parse_manifest_module_pins(&bad_dep_manifest) {
        return Err(format!(
            "expected parse_manifest_module_pins to reject unconfined depends_on traversal, got {parsed:?}"
        ));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn confined_loader_rejects_outside_workspace_paths_and_symlinks_with_valid_digest()
-> Result<(), String> {
    let temp = tempfile::tempdir().map_err(|err| format!("tempdir failed: {err}"))?;
    let base = temp
        .path()
        .canonicalize()
        .map_err(|err| format!("canonicalize tempdir failed: {err}"))?;

    let outside_body = "# outside workspace secret\n";
    let outside_path = base.join("outside.hcl");
    std::fs::write(&outside_path, outside_body)
        .map_err(|err| format!("write outside file failed: {err}"))?;
    let outside_sha = hex::encode(Sha256::digest(outside_body.as_bytes()));

    let workspace = base.join("workspace");
    let protocols_dir = workspace.join("protocols");
    let ok_dir = protocols_dir.join("ok");
    std::fs::create_dir_all(&ok_dir)
        .map_err(|err| format!("create temp workspace dirs failed: {err}"))?;

    let confined_body = "# confined provider module\n";
    std::fs::write(ok_dir.join("provider.hcl"), confined_body)
        .map_err(|err| format!("write confined module failed: {err}"))?;
    let confined_sha = hex::encode(Sha256::digest(confined_body.as_bytes()));

    let manifest_file = protocols_dir.join("manifest.toml");

    // 1. Parent traversal, nested parent traversal, and absolute paths with valid matching SHA-256
    //    must all fail closed before reading outside `workspace`.
    let outside_abs = outside_path.to_string_lossy().into_owned();
    for (label, escape_path) in [
        ("parent traversal with matching sha256", "../outside.hcl"),
        (
            "nested parent traversal with matching sha256",
            "protocols/../../outside.hcl",
        ),
        ("absolute path with matching sha256", outside_abs.as_str()),
    ] {
        let encoded_path = toml::Value::String(String::from(escape_path));
        let manifest_raw = format!(
            "[[modules]]\npath = {encoded_path}\nversion = \"2.0.0\"\nsha256 = \"{outside_sha}\"\n"
        );
        std::fs::write(&manifest_file, manifest_raw)
            .map_err(|err| format!("write manifest for `{label}` failed: {err}"))?;
        if load_verified_protocol_modules_from_root(&workspace).is_ok() {
            return Err(format!(
                "expected confined loader to reject `{label}` (`{escape_path}`)"
            ));
        }
    }

    // 2. A symlink inside `protocols/` pointing outside `workspace` with a matching SHA-256 must
    //    be rejected by `O_NOFOLLOW`.
    let link_path = protocols_dir.join("escape_link.hcl");
    std::os::unix::fs::symlink(&outside_path, &link_path)
        .map_err(|err| format!("create test symlink failed: {err}"))?;
    let manifest_raw = format!(
        "[[modules]]\npath = \"protocols/escape_link.hcl\"\nversion = \"2.0.0\"\nsha256 = \"{outside_sha}\"\n"
    );
    std::fs::write(&manifest_file, manifest_raw)
        .map_err(|err| format!("write symlink manifest failed: {err}"))?;
    if load_verified_protocol_modules_from_root(&workspace).is_ok() {
        return Err(String::from(
            "expected confined loader to reject symlink escape with matching sha256",
        ));
    }

    // 3. Control check: a legitimate canonical regular file inside `workspace` loads cleanly.
    let valid_manifest = format!(
        "[[modules]]\npath = \"protocols/ok/provider.hcl\"\nversion = \"2.0.0\"\nsha256 = \"{confined_sha}\"\n"
    );
    std::fs::write(&manifest_file, valid_manifest)
        .map_err(|err| format!("write valid manifest failed: {err}"))?;
    let loaded = load_verified_protocol_modules_from_root(&workspace)?;
    if loaded
        .sources
        .get("protocols/ok/provider.hcl")
        .map(String::as_str)
        != Some(confined_body)
    {
        return Err(format!(
            "expected confined regular module to load verbatim, got {:?}",
            loaded.sources
        ));
    }

    Ok(())
}

#[cfg(not(unix))]
#[test]
fn confined_reader_requires_unix_on_non_unix_targets() -> Result<(), String> {
    match read_confined_regular_file_utf8(Path::new("."), "protocols/manifest.toml") {
        Err(err) if err.contains("requires Unix") => Ok(()),
        other => Err(format!(
            "expected non-Unix confined reader to fail with `requires Unix`, got {other:?}"
        )),
    }
}

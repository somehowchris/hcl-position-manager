//! Compilation, manifest-pin, conservation, and boundary regression tests for all
//! schema 2.0.0 desired-state examples under `examples/desired-state/`
//! (excluding the target-grammar north star `04-saero-revenue-split.hcl`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use alloy_primitives::{Address, B256, U256, address};
use hpm_domain::{
    AssetId, BorrowAuthority, Bps, CanonicalWriter, Chain, DiagCode, FileId, HealthBand,
    ResourceAddress, SourceFile,
};
use hpm_execution_ir::model::{AccountDecl, AttrName, AttrValue, InitialFunding, Reserve};
use hpm_hcl::{
    CompileMode, CompileOptions, CompiledFile, CompiledStrategy, ModuleResolutionPolicy,
    compile_any, compile_source,
};
use hpm_registry::ContractRegistry;
use sha2::{Digest, Sha256};

const SYNTHETIC_EOA: Address = address!("0x1111111111111111111111111111111111111111");
const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const MORPHO_USDC_VAULT_BASE: Address = address!("0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca");

const EXCLUDED_NORTH_STAR: &str = "04-saero-revenue-split.hcl";
const EXPECTED_EXAMPLES: [&str; 3] = [
    "01-weth-wrap-v2.hcl",
    "02-aave-erc4626-treasury-v2.hcl",
    "03-uniswap-v3-aave-weth-v2.hcl",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_contract_registry() -> Result<ContractRegistry, String> {
    let contracts = repo_root().join("contracts");
    ContractRegistry::load_from_dir(&contracts)
        .map_err(|err| format!("failed to load canonical contracts registry: {err}"))
}

#[derive(Debug)]
struct ManifestModulePin {
    path: String,
    sha256: B256,
}

#[derive(Debug)]
struct VerifiedProtocolModules {
    sources: BTreeMap<String, String>,
    hashes: BTreeMap<String, B256>,
}

/// Parses `[[modules]]` entries from `protocols/manifest.toml` and verifies every pinned module
/// file on disk matches its declared SHA-256 digest verbatim (mirroring `ProtocolModuleRegistry`
/// without introducing a workspace crate cycle).
fn load_verified_protocol_modules() -> Result<VerifiedProtocolModules, String> {
    let root = repo_root();
    let manifest_path = root.join("protocols/manifest.toml");
    let manifest_raw = std::fs::read_to_string(&manifest_path)
        .map_err(|err| format!("failed to read {}: {err}", manifest_path.display()))?;

    let mut pins: Vec<ManifestModulePin> = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_sha: Option<String> = None;

    let flush = |pins: &mut Vec<ManifestModulePin>,
                 path_slot: &mut Option<String>,
                 sha_slot: &mut Option<String>|
     -> Result<(), String> {
        if let (Some(path), Some(sha_hex)) = (path_slot.take(), sha_slot.take()) {
            let decoded = hex::decode(&sha_hex)
                .map_err(|err| format!("invalid sha256 hex for `{path}`: {err}"))?;
            let bytes: [u8; 32] = decoded
                .try_into()
                .map_err(|_| format!("sha256 digest for `{path}` is not 32 bytes"))?;
            pins.push(ManifestModulePin {
                path,
                sha256: B256::from(bytes),
            });
        }
        Ok(())
    };

    for raw_line in manifest_raw.lines() {
        let line = raw_line.trim();
        if line == "[[modules]]" {
            flush(&mut pins, &mut cur_path, &mut cur_sha)?;
        } else if let Some(val) = parse_toml_string_field(line, "path") {
            cur_path = Some(val);
        } else if let Some(val) = parse_toml_string_field(line, "sha256") {
            cur_sha = Some(val);
        }
    }
    flush(&mut pins, &mut cur_path, &mut cur_sha)?;

    if pins.is_empty() {
        return Err(String::from(
            "no [[modules]] entries found in protocols/manifest.toml",
        ));
    }

    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut hashes: BTreeMap<String, B256> = BTreeMap::new();

    for pin in pins {
        let disk_path = root.join(&pin.path);
        let text = std::fs::read_to_string(&disk_path)
            .map_err(|err| format!("failed to read module {}: {err}", disk_path.display()))?;
        let computed = B256::from(<[u8; 32]>::from(Sha256::digest(text.as_bytes())));
        if computed != pin.sha256 {
            return Err(format!(
                "protocols/manifest.toml SHA-256 mismatch for `{}`: manifest={}, disk={computed}",
                pin.path, pin.sha256
            ));
        }
        hashes.insert(String::from(pin.path.as_str()), pin.sha256);
        sources.insert(pin.path, text);
    }

    Ok(VerifiedProtocolModules { sources, hashes })
}

fn parse_toml_string_field(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
    Some(String::from(inner))
}

fn v2_compile_options(modules: BTreeMap<String, String>) -> CompileOptions {
    CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        contracts_dir: Some(repo_root().join("contracts")),
        modules,
        ..CompileOptions::default()
    }
}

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

fn attr_name(raw: &str) -> Result<AttrName, String> {
    AttrName::new(raw).map_err(|err| format!("invalid AttrName `{raw}`: {err}"))
}

fn res_addr(raw: &str) -> Result<ResourceAddress, String> {
    ResourceAddress::new(raw, None).map_err(|err| format!("invalid ResourceAddress `{raw}`: {err}"))
}

fn bps(raw: u32) -> Result<Bps, String> {
    Bps::new(raw).map_err(|err| format!("invalid Bps({raw}): {err}"))
}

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
        let strategy = compile_example_file(&rel, path, &registry, &options)?;
        verify_strategy_invariants(&rel, &strategy, &verified.hashes)?;

        let second = compile_example_file(&rel, path, &registry, &options)?;
        if strategy.program_digest != second.program_digest {
            return Err(format!("`{rel}` program_digest is non-deterministic"));
        }
    }

    Ok(())
}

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

#[test]
fn example_01_weth_wrap_v2_compiles_with_wrap_venue_and_weth_supply() -> Result<(), String> {
    let registry = load_contract_registry()?;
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

#[test]
fn example_02_aave_erc4626_treasury_v2_conserves_integer_usdc_across_two_providers()
-> Result<(), String> {
    let registry = load_contract_registry()?;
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

#[test]
fn example_02_odd_wei_budget_preserves_exact_dust_free_conservation() -> Result<(), String> {
    let registry = load_contract_registry()?;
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
        &registry,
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

#[test]
fn v2_examples_var_bindings_input_refusal_and_compile_source_boundary() -> Result<(), String> {
    let registry = load_contract_registry()?;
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

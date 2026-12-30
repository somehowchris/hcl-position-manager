//! Schema 2.0.0 strategy compiler tests: workspace, account, mandate, positions, and diagnostics
//! (design §3.2, §3.6, §5.1; tasks 17.1 & 17.2).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, Bps, CanonicalWriter, Chain, DiagCode, FileId, ResourceAddress, SourceFile,
};
use hpm_execution_ir::model::{AccountDecl, AttrName, AttrValue, DesiredState, Reserve};
use hpm_hcl::{
    CompileMode, CompileOptions, CompiledFile, CompiledStrategy, ModuleResolutionPolicy,
    compile_any,
};
use hpm_registry::{ContractRegistry, ManifestFile};
use sha2::{Digest, Sha256};

const SYNTHETIC_PROVIDER_PATH: &str = "protocols/synthetic/provider.hcl";
const SYNTHETIC_PROVIDER_TEXT: &str = include_str!("fixtures/providers/synthetic_erc4626.hcl");

#[expect(
    clippy::expect_used,
    reason = "test fixture loads canonical repository contracts once"
)]
fn registry() -> &'static ContractRegistry {
    static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let raw = std::fs::read_to_string(contracts.join("manifest.toml"))
            .expect("read contracts/manifest.toml");
        let mut manifest = ManifestFile::from_toml_str(&raw).expect("parse manifest.toml");
        // All tests in this binary compile `synthetic_erc4626.hcl`, which references only
        // `standards/ERC20` and `standards/ERC4626`.
        manifest.contracts.clear();
        ContractRegistry::from_manifest(&contracts, &manifest)
            .expect("standards-only contract registry")
    })
}

fn sha256_pin(text: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(text.as_bytes())))
}

fn options_with_provider(source: &str, text: &str) -> CompileOptions {
    let mut modules = BTreeMap::new();
    modules.insert(String::from(source), String::from(text));
    CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        modules,
        ..CompileOptions::default()
    }
}

#[expect(
    clippy::expect_used,
    reason = "test fixture source fits within the source table"
)]
fn compile_v2_with_provider(text: &str, provider_text: &str) -> hpm_hcl::CompileOutcomeAny {
    let file = SourceFile::new(FileId(0), "strategy.hcl", text).expect("valid source");
    let opts = options_with_provider(SYNTHETIC_PROVIDER_PATH, provider_text);
    compile_any(&file, Some(registry()), &opts)
}

fn valid_base_strategy(
    extra_workspace: &str,
    extra_account: &str,
    extra_mandate: &str,
    positions: &str,
) -> String {
    let pin = sha256_pin(SYNTHETIC_PROVIDER_TEXT);
    format!(
        r#"
workspace "vault_strategy" {{
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
  {extra_workspace}
}}

account "holder" {{
  kind        = "eoa"
  address     = "0x1111111111111111111111111111111111111111"
  gas_reserve = "0.005"
  reserves    = [{{ asset = asset.usdc, amount = "100" }}]
  {extra_account}
}}

module "sv" {{
  source  = "{SYNTHETIC_PROVIDER_PATH}"
  version = "2.0.0"
  sha256  = "{pin}"
}}

asset "usdc" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}}

risk_mandate "guard" {{
  chains           = ["base"]
  protocols        = ["synthetic_vault"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
  {extra_mandate}
}}

{positions}
"#
    )
}

const DEFAULT_POSITION: &str = r#"
position "vault_usdc" {
  type   = sv.vault_position
  chain  = "base"
  vault  = "0x2222222222222222222222222222222222222222"
  asset  = asset.usdc
  amount = units("25000", asset.usdc)
}
"#;

#[test]
fn nested_position_lookups_match_inline_values_across_source_edits() -> Result<(), String> {
    let digest = |body: &str| -> Result<B256, String> {
        let text = valid_base_strategy("", "", "", body);
        let outcome = compile_v2_with_provider(&text, SYNTHETIC_PROVIDER_TEXT);
        let Some(CompiledFile::V2(strategy)) = outcome.file else {
            return Err(format!("unexpected diagnostics: {:?}", outcome.diagnostics));
        };
        Ok(strategy.program_digest)
    };
    let mapped = r#"
locals {
  targets = {
    a=1, b=2, c=3, d=4, e=5, f=6, g=7, h=8, i=9, j=10, k=11, l=12, m=13, n=14, o=15
    selected = { vault = "0x2222222222222222222222222222222222222222", asset = asset.usdc, amount = "25000" }
  }
  target_asset = local.targets.selected.asset
}
position "vault_usdc" {
  type   = sv.vault_position
  chain  = "base"
  vault  = local.targets.selected.vault
  asset  = local.target_asset
  amount = local.targets["selected"].amount
}
"#;
    for (key, amount) in [
        ("selected", "25000"),
        ("replaced", "12500"),
        ("selected", "25000"),
    ] {
        let inline = digest(&DEFAULT_POSITION.replace("25000", amount))?;
        let indexed = digest(&mapped.replace("selected", key).replace("25000", amount))?;
        if indexed != inline {
            return Err(format!("digest for {key} was {indexed}, expected {inline}"));
        }
    }
    Ok(())
}

#[test]
fn valid_v2_strategy_compiles_with_mandate_defaults_reserves_and_program_digest()
-> Result<(), String> {
    let text = valid_base_strategy("", "", "", DEFAULT_POSITION);
    let outcome = compile_v2_with_provider(&text, SYNTHETIC_PROVIDER_TEXT);
    if outcome.diagnostics.has_errors() {
        return Err(format!(
            "unexpected errors: {:?}",
            outcome.diagnostics.diagnostics
        ));
    }
    let Some(CompiledFile::V2(strategy)) = outcome.file else {
        return Err(String::from("expected CompiledFile::V2"));
    };

    let mandate = strategy
        .mandate()
        .map_err(|code| format!("expected single mandate, got {code}"))?;
    if mandate.name() != "guard"
        || mandate.max_slippage_bps() != Bps::new(50).map_err(|e| e.to_string())?
        || mandate.max_price_deviation_bps() != mandate.max_slippage_bps()
        || mandate.twap_window_secs() != 1800
    {
        return Err(format!("unexpected mandate fields: {mandate:?}"));
    }

    let Some(AccountDecl::Eoa {
        address,
        chains,
        reserves,
        gas_reserve_wei,
    }) = strategy.desired.accounts.get("holder")
    else {
        return Err(String::from("expected EOA holder"));
    };
    let expected_addr: Address = "0x1111111111111111111111111111111111111111"
        .parse()
        .map_err(|e: alloy_primitives::hex::FromHexError| e.to_string())?;
    if *address != expected_addr
        || !chains.contains(&Chain::Base)
        || *gas_reserve_wei != Some(U256::from(5_000_000_000_000_000_u64))
        || *reserves
            != vec![Reserve {
                asset: strategy.desired.base_currency,
                amount: U256::from(100_000_000_u64),
            }]
    {
        return Err(format!(
            "unexpected account: {:?}",
            strategy.desired.accounts
        ));
    }

    let pos_addr = ResourceAddress::new("vault_usdc", None).map_err(|e| e.to_string())?;
    let pos = strategy
        .desired
        .resources
        .get(&pos_addr)
        .ok_or_else(|| String::from("missing position"))?;
    let amt_attr = AttrName::new("amount").map_err(|e| e.to_string())?;
    if pos.attrs.get(&amt_attr) != Some(&AttrValue::Quantity(U256::from(25_000_000_000_u64)))
        || pos.quantity_decimals.get(&amt_attr) != Some(&6)
    {
        return Err(format!("unexpected position attrs: {pos:?}"));
    }

    let mut w = CanonicalWriter::new("hpm.dev/v2/program");
    w.write_b256(strategy.desired.digest());
    w.write_b256(strategy.providers.digest());
    if strategy.program_digest != w.finalize() {
        return Err(String::from("program_digest mismatch"));
    }
    Ok(())
}

#[test]
fn account_kind_and_single_holder_rules_emit_e1208() {
    for kind in ["safe", "makina"] {
        let text = valid_base_strategy("", "", "", DEFAULT_POSITION)
            .replace(r#"kind        = "eoa""#, &format!(r#"kind = "{kind}""#));
        let outcome = compile_v2_with_provider(&text, SYNTHETIC_PROVIDER_TEXT);
        assert!(
            outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E1208),
            "kind={kind} should emit E1208: {:?}",
            outcome.diagnostics.diagnostics
        );
    }

    // Two positions on two distinct holder accounts -> E1208 (DD-41).
    let two_holders = format!(
        r#"
account "second_holder" {{
  kind    = "eoa"
  address = "0x3333333333333333333333333333333333333333"
}}
{DEFAULT_POSITION}
position "vault_second" {{
  type    = sv.vault_position
  chain   = "base"
  account = account.second_holder
  vault   = "0x2222222222222222222222222222222222222222"
  asset   = asset.usdc
  amount  = units("1000", asset.usdc)
}}
"#
    );
    let text = valid_base_strategy("", "", "", &two_holders);
    let outcome = compile_v2_with_provider(&text, SYNTHETIC_PROVIDER_TEXT);
    assert!(
        outcome
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E1208),
        "two holders should emit E1208: {:?}",
        outcome.diagnostics.diagnostics
    );
}

#[test]
fn removed_v1_attributes_emit_e1202_and_reserved_mandate_fields_emit_e1212() {
    for (label, extra_ws, extra_mandate, expected) in [
        (
            "workspace.owner -> E1202",
            r#"owner = "0x1111111111111111111111111111111111111111""#,
            "",
            DiagCode::E1202,
        ),
        (
            "workspace.default_backend -> E1202",
            r#"default_backend = "weiroll""#,
            "",
            DiagCode::E1202,
        ),
        (
            "workspace.async_strategy -> E1202",
            r#"async_strategy = "sequential""#,
            "",
            DiagCode::E1202,
        ),
        (
            "risk_mandate.allow_raw_calldata -> E1202",
            "",
            "allow_raw_calldata = false",
            DiagCode::E1202,
        ),
        (
            "risk_mandate.recipients -> E1212",
            "",
            "recipients = []",
            DiagCode::E1212,
        ),
        (
            "risk_mandate.outflow_cap -> E1212",
            "",
            "outflow_cap {\n    period_secs = 3600\n  }",
            DiagCode::E1212,
        ),
    ] {
        let text = valid_base_strategy(extra_ws, "", extra_mandate, DEFAULT_POSITION);
        let outcome = compile_v2_with_provider(&text, SYNTHETIC_PROVIDER_TEXT);
        assert!(
            outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == expected),
            "{label}: got {:?}",
            outcome.diagnostics.diagnostics
        );
    }
}

#[test]
fn missing_or_duplicate_risk_mandate_emits_e5050_and_strategy_mandate_method_fails_closed() {
    // 0 mandates -> E5050.
    let no_mandate = r#"
workspace "w" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}
account "holder" {
  kind    = "eoa"
  address = "0x1111111111111111111111111111111111111111"
}
asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
"#;
    let out0 = compile_v2_with_provider(no_mandate, SYNTHETIC_PROVIDER_TEXT);
    assert!(
        out0.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E5050)
    );

    // 2 mandates -> E5050 with labels on both blocks.
    let extra_mandate_block = r#"
risk_mandate "second_guard" {
  chains           = ["base"]
  protocols        = ["synthetic_vault"]
  max_slippage_bps = bps(25)
  max_drain_bps    = bps(25)
}
"#;
    let two_mandates = format!(
        "{}\n{extra_mandate_block}",
        valid_base_strategy("", "", "", DEFAULT_POSITION)
    );
    let out2 = compile_v2_with_provider(&two_mandates, SYNTHETIC_PROVIDER_TEXT);
    let e5050 = out2
        .diagnostics
        .diagnostics
        .iter()
        .find(|d| d.code == DiagCode::E5050);
    assert!(
        e5050.is_some_and(|d| d.labels.len() == 2),
        "expected E5050 with 2 related labels, got {:?}",
        out2.diagnostics.diagnostics
    );

    // Hand-built CompiledStrategy with 0 mandates fails closed without panic.
    let empty = CompiledStrategy {
        desired: DesiredState {
            workspace: String::from("empty"),
            base_currency: AssetId::native(Chain::Base),
            accounts: BTreeMap::new(),
            resources: BTreeMap::new(),
            policies: BTreeMap::new(),
            mandates: BTreeMap::new(),
        },
        providers: hpm_hcl::provider::ProviderLibrary::empty(),
        program_digest: B256::ZERO,
    };
    assert_eq!(empty.mandate().err(), Some(DiagCode::E5050));
}

#[test]
fn position_schema_and_module_version_diagnostics() {
    // Module version mismatch -> E2106.
    let bad_ver = valid_base_strategy("", "", "", DEFAULT_POSITION)
        .replace("  version = \"2.0.0\"", "  version = \"9.9.9\"");
    assert!(
        compile_v2_with_provider(&bad_ver, SYNTHETIC_PROVIDER_TEXT)
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2106)
    );

    // Unknown attr (E1205), missing required attr (E1206), refused initial (E1207),
    // unsupported resource chain (E2107), account chain mismatch (E2109), for_each (E1212),
    // policy-owned attr written literally (E1204).
    for (label, extra_acc, pos, expected) in [
        (
            "unknown attr -> E1205",
            "",
            r#"position "p" {
              type = sv.vault_position
              chain = "base"
              vault = "0x2222222222222222222222222222222222222222"
              asset = asset.usdc
              amount = units("100", asset.usdc)
              bogus = 1
            }"#,
            DiagCode::E1205,
        ),
        (
            "missing required attr -> E1206",
            "",
            r#"position "p" {
              type = sv.vault_position
              chain = "base"
              vault = "0x2222222222222222222222222222222222222222"
              asset = asset.usdc
            }"#,
            DiagCode::E1206,
        ),
        (
            "refused initial -> E1207",
            "",
            r#"position "p" {
              type = sv.vault_position
              chain = "base"
              vault = "0x2222222222222222222222222222222222222222"
              asset = asset.usdc
              amount = units("100", asset.usdc)
              initial = { asset = asset.usdc, amount = "10" }
            }"#,
            DiagCode::E1207,
        ),
        (
            "chain not in resource chains -> E2107",
            "",
            r#"position "p" {
              type = sv.vault_position
              chain = "mainnet"
              vault = "0x2222222222222222222222222222222222222222"
              asset = asset.usdc
              amount = units("100", asset.usdc)
            }"#,
            DiagCode::E2107,
        ),
        (
            "chain not in account chains -> E2109",
            r#"chains = ["mainnet"]"#,
            DEFAULT_POSITION,
            DiagCode::E2109,
        ),
        (
            "for_each reserved -> E1212",
            "",
            r#"position "p" {
              type = sv.vault_position
              chain = "base"
              for_each = ["a"]
            }"#,
            DiagCode::E1212,
        ),
    ] {
        let text = valid_base_strategy("", extra_acc, "", pos);
        let outcome = compile_v2_with_provider(&text, SYNTHETIC_PROVIDER_TEXT);
        assert!(
            outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == expected),
            "{label}: got {:?}",
            outcome.diagnostics.diagnostics
        );
    }
}

#[test]
fn policy_owned_attribute_written_literally_emits_e1204() {
    let provider_with_policy_attr = SYNTHETIC_PROVIDER_TEXT.replacen(
        "vault  = { type = \"address\", role = \"identity\" }",
        "vault  = { type = \"address\", role = \"identity\" }\n    auto_mode = { type = \"flag\", role = \"policy\", required = false }",
        1,
    );
    let pin = sha256_pin(&provider_with_policy_attr);
    let text = valid_base_strategy(
        "",
        "",
        "",
        r#"position "p" {
          type = sv.vault_position
          chain = "base"
          vault = "0x2222222222222222222222222222222222222222"
          asset = asset.usdc
          amount = units("100", asset.usdc)
          auto_mode = true
        }"#,
    )
    .replace(&sha256_pin(SYNTHETIC_PROVIDER_TEXT), &pin);
    let outcome = compile_v2_with_provider(&text, &provider_with_policy_attr);
    assert!(
        outcome
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E1204),
        "policy-owned attr should emit E1204: {:?}",
        outcome.diagnostics.diagnostics
    );
}

#[test]
fn lowercase_account_address_accepted_and_wrong_mixed_case_emits_e3013() {
    // Lowercase is valid in v2.
    let lower = valid_base_strategy("", "", "", DEFAULT_POSITION).replace(
        "0x1111111111111111111111111111111111111111",
        "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    );
    assert!(
        !compile_v2_with_provider(&lower, SYNTHETIC_PROVIDER_TEXT)
            .diagnostics
            .has_errors()
    );

    // Wrong mixed-case EIP-55 checksum -> E3013 with fix-it!
    let bad_mixed = valid_base_strategy("", "", "", DEFAULT_POSITION).replace(
        "0x1111111111111111111111111111111111111111",
        "0x833589fcd6edb6e08f4c7c32d4f71b54bdA02913",
    );
    let outcome = compile_v2_with_provider(&bad_mixed, SYNTHETIC_PROVIDER_TEXT);
    assert!(
        outcome
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3013 && !d.remediations.is_empty()),
        "expected E3013 with remediation: {:?}",
        outcome.diagnostics.diagnostics
    );
}

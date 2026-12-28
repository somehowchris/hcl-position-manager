//! Provider declaration and ABI authority tests through the schema-v2 compiler seam.

use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_dyn_abi::DynSolValue;
use alloy_primitives::{Address, B256, Bytes, I256, U256, keccak256};
use hpm_domain::{
    BlockRef, Bps, Chain, ContractId, DiagCode, FileId, SourceFile, SourceSpan, UnavailableReason,
};
use hpm_execution_ir::model::{
    Accrual, AttrKind, AttrName, FundingMode, Fungibility, InitialPolicy, Observed, PoolKindSlug,
    ReadKind, ReadOutcome, ReadResult, VenueKind,
};
use hpm_hcl::ast::{AstArena, BlockKind, BlockNode};
use hpm_hcl::parse_source;
use hpm_hcl::provider::{
    BoundBySpec, CallNamespace, CompiledAbsorbs, FundingRecipe, ProviderCall, ProviderLibrary,
    ProviderPin, ProviderReadKind, QuantityUnit, SchemaField, YieldAssetForm, compile_provider,
    compile_provider_declarations, compile_provider_namespaces,
};
use hpm_hcl::recipe::{Node, Provenance, RecipeType, Site};
use hpm_registry::{
    ContractRegistry, EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT, IMPLEMENTATION_SELECTOR,
    ManifestFile,
};
use sha2::{Digest, Sha256};

#[expect(
    clippy::expect_used,
    reason = "a fixture requires the canonical contract registry"
)]
fn registry() -> &'static ContractRegistry {
    static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        const USED_IDS: &[&str] = &[
            "weth_base",
            "weth_eth",
            "aero_cl_nfpm_base",
            "aero_token_base",
            "aero_cl_factory_base",
            "aero_cl_pool_impl_base",
            "aero_metarouter_base",
            "aero_cl_dynamic_swap_fee_hook_base",
            "uniswap_v3_swap_router02_base",
            "uniswap_v3_factory_base",
            // Registers `abis/uniswap/UniswapV3Pool.json` for `interface "uni_pool"`.
            "uniswap_v3_pool_sample_eth",
        ];
        let contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        let raw = std::fs::read_to_string(contracts.join("manifest.toml"))
            .expect("read contracts/manifest.toml");
        let mut manifest = ManifestFile::from_toml_str(&raw).expect("parse manifest.toml");
        manifest
            .contracts
            .retain(|c| USED_IDS.contains(&c.id.as_str()));
        ContractRegistry::from_manifest(&contracts, &manifest)
            .expect("filtered canonical contract registry")
    })
}

#[expect(
    clippy::expect_used,
    reason = "fixture source fits in the source table"
)]
fn source(text: impl Into<String>) -> SourceFile {
    SourceFile::new(FileId(0), "protocols/provider-fixture/provider.hcl", text)
        .expect("valid source")
}

#[expect(
    clippy::expect_used,
    reason = "fixtures use known manifest contract IDs"
)]
fn pinned_contract(id: &str, alias: &str, chain: Chain) -> String {
    let contract = registry()
        .get_by_id(&ContractId::new(id).expect("valid id"))
        .expect("pinned contract");
    format!(
        r#"contract "{alias}" {{
            chain = "{}"
            address = "{}"
            registry_ref = "{id}"
            verified_hash = "{}"
        }}"#,
        chain.slug(),
        contract.address.to_checksum(None),
        contract.codehash,
    )
}

fn test_resource(attributes: &str) -> String {
    format!(
        r#"
        resource "vault" {{
            identity = "derived"
            fungible = true
            chains = ["base"]
            schema {{
                token = {{ type = "asset", role = "identity" }}
                mode = {{ type = "enum", role = "target", values = ["hold", "redeem"] }}
                owner = {{ type = "address", role = "identity" }}
                enabled = {{ type = "flag", role = "target" }}
                initial = {{ type = "initial", role = "target", required = false }}
                {attributes}
            }}
            observe {{
                present = true
                state {{
                    amount = 0
                    mode = "hold"
                    enabled = true
                }}
            }}
        }}"#,
    )
}

#[test]
fn declarations_bind_resources_to_file_and_asset_units() {
    let text = test_resource(
        r#"amount = {
            type = "quantity", role = "target", of = "token", unit = "asset"
            accrual = "up", tolerance_bps = 10, min_change = "2"
        }"#,
    );
    let parsed = compile_provider_declarations(&source(text), registry()).expect("valid provider");
    let vault = parsed.resources.get("vault").expect("vault");
    assert_eq!(vault.spec.type_ref.module_sha256, parsed.sha256);
    assert_eq!(vault.spec.fungibility, Fungibility::Fungible);
    assert_eq!(vault.spec.funding, FundingMode::Single);
    assert_eq!(vault.spec.initial, InitialPolicy::Accepted);
    let amount = AttrName::new("amount").expect("valid name");
    assert_eq!(
        vault.spec.attrs.get(&amount).expect("amount").kind,
        AttrKind::Quantity {
            tolerance_bps: Bps::new(10).expect("valid basis points"),
            min_change: hpm_execution_ir::model::MinChange::Decimal {
                mantissa: U256::from(2),
                scale: 0,
            },
            accrual: Accrual::Up,
        },
    );
    assert_eq!(
        vault.fields.get("amount"),
        Some(&SchemaField::Quantity {
            asset: Some(AttrName::new("token").expect("valid name")),
            unit: QuantityUnit::Asset,
        }),
    );
}

#[test]
fn schema_rejects_invalid_units_roles_and_duplicate_fields() {
    for (attributes, expected) in [
        (
            r#"amount = { type = "quantity", role = "target", of = "mode" }"#,
            DiagCode::E3101,
        ),
        (
            r#"amount = { type = "quantity", role = "target", unit = "shares", min_change = "1.01" }"#,
            DiagCode::E3101,
        ),
        (
            r#"amount = { type = "quantity", role = "target", of = "token", min_change = "10." }"#,
            DiagCode::E3101,
        ),
        (
            r#"amount = { type = "quantity", role = "target", of = "token", tolerance_bps = 10001 }"#,
            DiagCode::E3101,
        ),
        (
            r#"amount = { type = "quantity", role = "collateral", of = "token" }"#,
            DiagCode::E3101,
        ),
        (
            r#"token = { type = "flag", role = "identity" }"#,
            DiagCode::E0001,
        ),
        (
            r#"amount = { type = "weights", role = "target" }"#,
            DiagCode::E1212,
        ),
    ] {
        let diagnostics =
            compile_provider_declarations(&source(test_resource(attributes)), registry())
                .expect_err(attributes);
        assert!(
            diagnostics
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == expected),
            "{diagnostics:?}"
        );
    }
}

#[test]
fn namespaces_are_unique_and_deployments_are_chain_correct() {
    let base = pinned_contract("weth_base", "wrapped_base", Chain::Base);
    let ethereum = pinned_contract("weth_eth", "wrapped_eth", Chain::EthereumMainnet);
    let text = format!(
        r#"
        deployment "wrapped" {{
            mainnet = contract.wrapped_eth
            base = contract.wrapped_base
        }}
        {base}
        {ethereum}
        interface "token" {{ abi = "standards/ERC20" }}"#,
    );
    let source = source(text);
    let span = SourceSpan::new(source.id(), 0, 0);
    let names = compile_provider_namespaces(&source, registry()).expect("valid namespaces");
    for chain in [Chain::Base, Chain::EthereumMainnet] {
        let resolved = names
            .resolve("wrapped", chain, span)
            .expect("pinned target");
        assert!(matches!(resolved, CallNamespace::Contract(contract) if contract.chain == chain));
    }
    assert_eq!(
        names
            .resolve("wrapped", Chain::Optimism, span)
            .expect_err("no deployment")
            .code,
        DiagCode::E2108
    );
    assert_eq!(
        names
            .resolve("wrapped_base", Chain::EthereumMainnet, span)
            .expect_err("wrong chain")
            .code,
        DiagCode::E2108
    );
}

#[test]
fn invalid_namespace_declarations_fail_closed() {
    let base = pinned_contract("weth_base", "wrapped", Chain::Base);
    for (text, expected) in [
        (
            format!("{base}\ninterface \"wrapped\" {{ abi = \"standards/ERC20\" }}"),
            DiagCode::E2105,
        ),
        (
            format!("{base}\ndeployment \"pool\" {{ mainnet = contract.wrapped }}"),
            DiagCode::E2108,
        ),
        (
            String::from(r#"interface "token" { abi = "../../unknown" }"#),
            DiagCode::E3106,
        ),
        (
            format!(
                "interface \"token\" {{\n abi = \"standards/ERC20\"\n abi_sha256 = \"{}\"\n }}",
                "00".repeat(32)
            ),
            DiagCode::E3106,
        ),
    ] {
        let diagnostics =
            compile_provider_namespaces(&source(text), registry()).expect_err("invalid provider");
        assert!(
            diagnostics
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == expected),
            "{diagnostics:?}"
        );
    }
}

fn read_block(arena: &AstArena, block: &BlockNode) -> Option<BlockNode> {
    if block.kind == BlockKind::ReadV2 {
        return Some(*block);
    }
    arena
        .child_blocks(block.blocks)
        .iter()
        .filter_map(|&id| arena.get_block(id))
        .find_map(|child| read_block(arena, child))
}

fn compile_read(chain: Chain, call: &str) -> Result<ProviderCall, DiagCode> {
    let base = pinned_contract("weth_base", "wrapped", Chain::Base);
    let text = source(format!(
        r#"
        {base}
        interface "token" {{ abi = "standards/ERC20" }}
        resource "synthetic" {{
            observe {{
                read "balance" {{
                    {call}
                }}
            }}
        }}"#,
    ));
    let names = compile_provider_namespaces(&text, registry()).map_err(|envelope| {
        envelope
            .diagnostics
            .first()
            .map_or(DiagCode::E0001, |diag| diag.code)
    })?;
    let ast = parse_source(&text).arena;
    let read = ast
        .top_blocks
        .iter()
        .filter_map(|&id| ast.get_block(id))
        .find_map(|block| read_block(&ast, block))
        .ok_or(DiagCode::E0001)?;
    let mut env = names.recipe_env(chain, Site::Observe);
    env.attrs.insert(
        String::from("token"),
        RecipeType::Address(Provenance::Declared),
    );
    for name in ["a", "b"] {
        env.reads.insert(
            String::from(name),
            RecipeType::Address(Provenance::PinnedRead),
        );
    }
    names
        .compile_call(&ast, &read, chain, &env)
        .map_err(|diag| diag.code)
}

#[test]
fn reads_preserve_pin_kind_and_the_manifest_abi() {
    let call = "call = token::balanceOf(self.account)";
    for (pin, matches_kind) in [
        ("observed()", 0),
        ("manifest(contract.wrapped)", 1),
        ("clone_of(contract.wrapped)", 2),
        ("precompile(\"b20\")", 3),
    ] {
        let read = compile_read(
            Chain::Base,
            &format!("{call}\ntarget = self.token\npin = {pin}"),
        )
        .expect("typed interface call");
        assert!(
            matches!(&read.call.node, Node::Call { function, .. } if function.name == "balanceOf")
        );
        assert_eq!(
            matches_kind,
            match read.pin {
                ProviderPin::Observed => 0,
                ProviderPin::Manifest(_) | ProviderPin::ManifestExpr(_) => 1,
                ProviderPin::CloneOf(_) | ProviderPin::CloneOfExpr(_) => 2,
                ProviderPin::B20 => 3,
                ProviderPin::AttestedBy(_) => 4,
            }
        );
        assert!(read.target.is_some());
    }
    let attested = compile_read(
        Chain::Base,
        &format!("{call}\ntarget = read.a\npin = attested_by(read.a)"),
    )
    .expect("valid witness");
    assert!(matches!(attested.pin, ProviderPin::AttestedBy(_)));
    let static_call = compile_read(Chain::Base, "call = wrapped::balanceOf(self.account)")
        .expect("static target");
    assert!(matches!(static_call.pin, ProviderPin::Manifest(_)));
    assert!(static_call.target.is_none());
}

#[test]
fn provider_reads_reject_unbound_and_unsupported_calls() {
    let call = "call = token::balanceOf(self.account)";
    for (chain, recipe, code) in [
        (Chain::Base, String::from(call), DiagCode::E3102),
        (
            Chain::Base,
            format!("{call}\ntarget = read.a\npin = attested_by(read.b)"),
            DiagCode::E3102,
        ),
        (
            Chain::EthereumMainnet,
            format!("{call}\ntarget = self.token\npin = precompile(\"b20\")"),
            DiagCode::E3102,
        ),
        (
            Chain::EthereumMainnet,
            String::from("call = wrapped::balanceOf(self.account)"),
            DiagCode::E2108,
        ),
        (
            Chain::Base,
            String::from(
                "call = token::transfer(self.account, 1)\ntarget = self.token\npin = observed()",
            ),
            DiagCode::E3104,
        ),
        (
            Chain::Base,
            String::from("call = wrapped::balanceOf(1)"),
            DiagCode::E3101,
        ),
    ] {
        assert_eq!(compile_read(chain, &recipe).expect_err(&recipe), code);
    }
    let static_read = "call = token::transfer(self.account, 1)\ntarget = self.token\npin = observed()\nstatic = true";
    assert!(compile_read(Chain::Base, static_read).is_ok());
}

fn observed_vault_with_manifest_pin() -> String {
    let base = pinned_contract("weth_base", "wrapped", Chain::Base);
    format!(
        r#"
{base}
interface "vault" {{ abi = "standards/ERC4626" }}
interface "token" {{ abi = "standards/ERC20" }}

resource "vault" {{
  identity = "derived"
  fungible = true
  chains = ["base"]
  schema {{
    vault = {{ type = "address", role = "identity" }}
    denom = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "denom" }}
  }}
  observe {{
    read "balance" {{
      call = token::balanceOf(self.account)
      target = read.asset
      pin = attested_by(read.asset)
      optional = true
    }}
    read "asset" {{
      call = vault::asset()
      target = self.vault
      pin = manifest(contract.wrapped)
    }}
    present = read.balance > 0
    state {{ amount = read.balance }}
  }}
}}
"#
    )
}

#[test]
fn observation_reads_are_typed_and_ordered_before_state_evaluation() {
    let file = source(observed_vault_with_manifest_pin());
    let provider = compile_provider_declarations(&file, registry()).expect("valid observation");
    let vault = provider.resources.get("vault").expect("vault");
    let observation = vault
        .observations
        .get(&Chain::Base)
        .expect("Base observation");
    let order: Vec<_> = observation
        .reads
        .iter()
        .map(|read| read.name.as_str())
        .collect();
    assert_eq!(order, ["asset", "balance"]);
    let balance = observation.reads.last().expect("balance");
    assert_eq!(
        balance.requirement,
        hpm_hcl::provider::ReadRequirement::Optional
    );
    assert!(matches!(
        balance.call().map(|call| &call.pin),
        Some(ProviderPin::AttestedBy(_))
    ));
    assert_eq!(observation.present.ty, RecipeType::Bool);
    assert!(matches!(
        &observation.state.get("amount").expect("amount").node,
        Node::Slot(hpm_hcl::recipe::Slot::Read(name)) if name == "balance"
    ));
}

#[test]
fn observation_refuses_cycles_unknown_reads_missing_target_and_unpinned_attested_by() {
    let base_text = observed_vault_with_manifest_pin();
    for (text, expected) in [
        (
            base_text.replace("target = self.vault", "target = read.balance"),
            DiagCode::E4103,
        ),
        (
            base_text.replace("read.asset", "read.missing"),
            DiagCode::E2110,
        ),
        (
            base_text.replace("state { amount = read.balance }", "state {}"),
            DiagCode::E2110,
        ),
        (
            base_text.replace("present = read.balance > 0", "present = read.balance"),
            DiagCode::E3101,
        ),
        // Provenance lattice security check: attested_by() MUST NOT launder an observed() read!
        (
            base_text.replace("pin = manifest(contract.wrapped)", "pin = observed()"),
            DiagCode::E3102,
        ),
        // Unit safety check: snapshot.timestamp cannot satisfy a quantity state attribute!
        (
            base_text.replace(
                "state { amount = read.balance }",
                "state { amount = snapshot.timestamp }",
            ),
            DiagCode::E3101,
        ),
    ] {
        let errors = compile_provider_declarations(&source(text), registry())
            .expect_err("invalid observation");
        assert!(
            errors
                .diagnostics
                .iter()
                .any(|error| error.code == expected),
            "expected {expected}, got {errors:?}"
        );
    }
}

#[test]
fn full_provider_compilation_and_library_digest_invariance() {
    let fixture = include_str!("fixtures/providers/synthetic_erc4626.hcl");
    let src_a = SourceFile::new(FileId(0), "protocols/synthetic/vault_a.hcl", fixture)
        .expect("valid source a");
    let src_b = SourceFile::new(
        FileId(1),
        "protocols/synthetic/vault_b.hcl",
        fixture.replace("synthetic_vault", "synthetic_vault_b"),
    )
    .expect("valid source b");

    let prov_a = compile_provider(&src_a, registry()).expect("synthetic_erc4626 compiles");
    let prov_b = compile_provider(&src_b, registry()).expect("synthetic_erc4626 b compiles");

    assert_eq!(
        prov_a.protocol.as_ref().map(|p| p.version.as_str()),
        Some("2.0.0")
    );
    let vault = prov_a.resources.get("vault_position").expect("resource");
    assert_eq!(vault.actions.len(), 4);
    let create = vault
        .action(Chain::Base, &hpm_execution_ir::model::TransitionKey::Create)
        .expect("create action");
    assert_eq!(create.quotes.len(), 2);
    assert_eq!(create.vars.len(), 1);
    assert_eq!(create.calls.len(), 1);
    assert!(matches!(
        create
            .calls
            .first()
            .and_then(|c| c.bounds.first())
            .map(|b| &b.by),
        Some(BoundBySpec::Allowance)
    ));
    assert!(
        vault
            .imports
            .get(&Chain::Base)
            .is_some_and(|i| i.refuses.len() == 1)
    );
    assert!(
        vault
            .valuations
            .get(&Chain::Base)
            .is_some_and(|v| v.holdings.len() == 1)
    );

    let type_ref_a = vault.spec().type_ref.clone();

    let lib_ab = ProviderLibrary::from_modules(vec![
        (String::from("a"), prov_a.clone()),
        (String::from("b"), prov_b.clone()),
    ]);
    let lib_ba = ProviderLibrary::from_modules(vec![
        (String::from("b"), prov_b),
        (String::from("a"), prov_a),
    ]);
    assert_eq!(lib_ab.digest(), lib_ba.digest());
    assert_eq!(lib_ab.module_hashes(), lib_ba.module_hashes());
    assert_eq!(lib_ab.specs().len(), 2);
    assert!(lib_ab.resource(&type_ref_a).is_some());
    assert!(lib_ab.resource_by_alias("a", "vault_position").is_some());
    assert_eq!(lib_ab.venues(Chain::Base).count(), 0);
}

#[test]
fn provider_action_bounds_provenance_and_reversibility_checks() {
    let fixture = include_str!("fixtures/providers/synthetic_erc4626.hcl");
    for (label, text, expected) in [
        (
            "missing reversibility -> E1213",
            fixture.replacen("reversibility = reversible()", "", 1),
            DiagCode::E1213,
        ),
        (
            "unknown bound arg -> E3105",
            fixture.replacen(r#"by     = arg("shares")"#, r#"by = arg("no_such_param")"#, 1),
            DiagCode::E3105,
        ),
        (
            "wrong bound arg type (address for min_received) -> E3105",
            fixture.replacen(r#"by     = arg("shares")"#, r#"by = arg("receiver")"#, 1),
            DiagCode::E3105,
        ),
        (
            "allowance() without approve -> E3105",
            fixture.replacen(
                "approve       = [{ asset = self.asset, spender = self.vault, amount = vars.capped_cost }]",
                "",
                1,
            ),
            DiagCode::E3105,
        ),
        (
            "tx_value() without value -> E3105",
            fixture.replacen("by     = allowance()", "by = tx_value()", 1),
            DiagCode::E3105,
        ),
        (
            "unproven declared address passed to non-recipient call arg -> E3108",
            fixture.replacen(
                "call   = vault::withdraw(plan.amount, self.account, self.account)",
                "call   = vault::withdraw(plan.amount, self.account, self.vault)",
                1,
            ),
            DiagCode::E3108,
        ),
    ] {
        let err = compile_provider(&source(text), registry()).expect_err(label);
        assert!(
            err.diagnostics.iter().any(|d| d.code == expected),
            "{label}: expected {expected}, got {err:?}"
        );
    }
}

#[test]
fn provider_reserved_blocks_discovery_and_absorbs_checks() {
    let fixture = include_str!("fixtures/providers/synthetic_erc4626.hcl");
    let base = pinned_contract("weth_base", "wrapped", Chain::Base);
    for (label, text, expected) in [
        (
            "bound resource with create missing observe.discover -> E2111",
            String::from(
                r#"
                interface "erc20" { abi = "standards/ERC20" }
                resource "nft_pos" {
                  identity = "bound"
                  id_type  = "uint256"
                  chains   = ["base"]
                  schema {
                    token = { type = "asset", role = "identity" }
                    amount = { type = "quantity", role = "target", of = "token" }
                  }
                  observe {
                    present = true
                    state { amount = 0 }
                  }
                  action "create" {
                    reversibility = reversible()
                  }
                }
                "#,
            ),
            DiagCode::E2111,
        ),
        (
            "unmanage_ends_at reserved -> E1212",
            fixture.replacen(
                "fungible = true",
                "fungible = true\n  unmanage_ends_at = \"block\"",
                1,
            ),
            DiagCode::E1212,
        ),
        (
            "action gate block reserved -> E1212",
            fixture.replacen(
                "action \"create\" {",
                "action \"create\" {\n    gate {\n      open = true\n    }",
                1,
            ),
            DiagCode::E1212,
        ),
        (
            "disallowed strategy block in provider -> E1211",
            format!("{fixture}\nmodule \"x\" {{\n  source = \"a.hcl\"\n}}"),
            DiagCode::E1211,
        ),
        (
            "bad absorbs type -> E3101",
            format!(
                r#"
                {base}
                resource "bad_absorbs" {{
                  identity = "derived"
                  chains   = ["base"]
                  absorbs  = 42
                  schema {{
                    token = {{ type = "asset", role = "identity" }}
                    amount = {{ type = "quantity", role = "target", of = "token" }}
                  }}
                  observe {{
                    present = true
                    state {{ amount = 0 }}
                  }}
                }}
                "#
            ),
            DiagCode::E3101,
        ),
    ] {
        let err = compile_provider(&source(text), registry()).expect_err(label);
        assert!(
            err.diagnostics.iter().any(|d| d.code == expected),
            "{label}: expected {expected}, got {err:?}"
        );
    }
}

#[test]
fn target_accepts_asset_and_manifest_accepts_expression() {
    let base = pinned_contract("weth_base", "wrapped", Chain::Base);
    let text = format!(
        r#"
        {base}
        deployment "wrapped_dep" {{
          base = contract.wrapped
        }}
        interface "erc20" {{ abi = "standards/ERC20" }}
        resource "token_bal" {{
          identity = "derived"
          fungible = true
          chains   = ["base"]
          absorbs  = self.token
          schema {{
            token  = {{ type = "asset", role = "identity" }}
            amount = {{ type = "quantity", role = "target", of = "token" }}
          }}
          observe {{
            read "bal" {{
              target = self.token
              pin    = manifest(deployment.wrapped_dep)
              call   = erc20::balanceOf(self.account)
            }}
            present = read.bal > 0
            state {{ amount = read.bal }}
          }}
        }}
        "#
    );
    let compiled = compile_provider(&source(text), registry())
        .expect("target=self.token and manifest(expr) and absorbs=self.token compile");
    let res = compiled.resources.get("token_bal").expect("resource");
    assert!(res.absorbs.contains_key(&Chain::Base));
    let obs = res.observation(Chain::Base).expect("obs");
    assert!(matches!(
        obs.reads.first().and_then(|r| r.call()).map(|c| &c.pin),
        Some(ProviderPin::ManifestExpr(_))
    ));
}

fn minimal_clone_bytecode(implementation: Address) -> Bytes {
    let mut code = Vec::with_capacity(45);
    code.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
    code.extend_from_slice(implementation.as_slice());
    code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    Bytes::from(code)
}

fn pr37_cl_provider_fixture() -> String {
    let nfpm = pinned_contract("aero_cl_nfpm_base", "nfpm", Chain::Base);
    let token = pinned_contract("aero_token_base", "token", Chain::Base);
    let cl_factory = pinned_contract("aero_cl_factory_base", "cl_factory", Chain::Base);
    let cl_pool_impl = pinned_contract("aero_cl_pool_impl_base", "cl_pool_impl", Chain::Base);
    format!(
        r#"
        {nfpm}
        {token}
        {cl_factory}
        {cl_pool_impl}
        interface "erc20" {{ abi = "standards/ERC20" }}
        interface "cl_pool" {{ abi = "aero-cl/ICLPool" }}
        resource "nft_cl" {{
          identity = "bound"
          id_type  = "uint256"
          chains   = ["base"]
          absorbs  = [self.pool.token0, self.pool.token1]
          funding  = {{
            kind       = "clmm_pair"
            sqrt_price = read.slot0.sqrtPriceX96
            tick_lower = self.range.lower
            tick_upper = self.range.upper
          }}
          schema {{
            pool      = {{ type = "pool_key", role = "identity" }}
            range     = {{ type = "tick_range", role = "identity" }}
            liquidity = {{ type = "quantity", role = "target", unit = "liquidity" }}
          }}
          observe {{
            read "pool_addr" {{
              call = cl_factory::getPool(self.pool.token0, self.pool.token1, self.pool.tick_spacing)
            }}
            read "slot0" {{
              target = read.pool_addr
              pin    = clone_of(contract.cl_pool_impl)
              call   = cl_pool::slot0()
            }}
            read "wallet_ids" {{
              owned_ids = contract.nfpm
            }}
            read "cand_pos" {{
              for_each = read.wallet_ids
              call     = nfpm::positions(each.value)
            }}
            read "pos" {{
              optional = true
              call     = nfpm::positions(self.id)
            }}
            discover {{
              ids = [
                for k, p in read.cand_pos : uint(k)
                if p.token0 == self.pool.token0 && p.token1 == self.pool.token1 && p.tickLower == self.range.lower && p.tickUpper == self.range.upper
              ]
            }}
            present = read.pos.liquidity > 0
            state {{
              range     = {{ lower = read.pos.tickLower, upper = read.pos.tickUpper }}
              liquidity = read.pos.liquidity
            }}
          }}
          action "create" {{
            reversibility = reversible()
            consumes = [
              {{ asset = self.pool.token0, amount = plan.amount0 }},
              {{ asset = self.pool.token1, amount = plan.amount1 }}
            ]
            binds {{
              id = erc721_minted(contract.nfpm)
            }}
            yields_discovered "emissions" {{
              event    = "erc20::Transfer"
              emitters = {{ (contract.token) = read.pool_addr }}
              filter   = {{ to = self.account }}
              asset    = log.emitter
              amount   = log.value
            }}
          }}
        }}
        "#
    )
}

#[test]
fn pr37_1_binds_yields_discovered_discover_and_refusals() {
    let base_text = pr37_cl_provider_fixture();

    let compiled =
        compile_provider(&source(base_text.as_str()), registry()).expect("PR-37.1/37.3 compiles");
    let res = compiled.resources.get("nft_cl").expect("nft_cl");
    assert!(matches!(
        res.absorbs.get(&Chain::Base),
        Some(CompiledAbsorbs::Pair(_, _))
    ));
    assert!(matches!(
        res.funding.get(&Chain::Base),
        Some(FundingRecipe::ClmmPair(_))
    ));
    let obs = res.observation(Chain::Base).expect("obs");
    assert!(obs.discover.is_some());
    assert!(
        obs.reads
            .iter()
            .any(|r| matches!(r.kind, ProviderReadKind::OwnedIds { .. }))
    );
    assert!(
        obs.reads
            .iter()
            .any(|r| r.name == "cand_pos" && r.for_each.is_some())
    );
    let create = res
        .actions
        .get(&(Chain::Base, hpm_execution_ir::model::TransitionKey::Create))
        .expect("create");
    assert!(create.binds.is_some());
    assert_eq!(create.yields_discovered.len(), 1);
    assert_eq!(
        create.yields_discovered.first().map(|y| &y.asset_form),
        Some(&YieldAssetForm::LogEmitter)
    );

    for (label, text, expected) in [
        (
            "erc721_minted in state -> E4102",
            base_text.replacen(
                "liquidity = read.pos.liquidity",
                "liquidity = erc721_minted(contract.nfpm)",
                1,
            ),
            DiagCode::E4102,
        ),
        (
            "unknown event in yields_discovered -> E3103",
            base_text.replacen(r#"event    = "erc20::Transfer""#, r#"event = "erc20::NoSuch""#, 1),
            DiagCode::E3103,
        ),
        (
            "unknown log field in yields_discovered -> E3103",
            base_text.replacen("amount   = log.value", "amount = log.bogus", 1),
            DiagCode::E3103,
        ),
        (
            "log.* in observe.state -> E4102",
            base_text.replacen(
                "liquidity = read.pos.liquidity",
                "liquidity = log.value",
                1,
            ),
            DiagCode::E4102,
        ),
        (
            "invalid 5th yields_discovered.asset form -> E3107",
            base_text.replacen("asset    = log.emitter", "asset = self.pool.token0", 1),
            DiagCode::E3107,
        ),
        (
            "self.id inside observe.discover -> E2110",
            base_text.replacen(
                "for k, p in read.cand_pos : uint(k)\n                if p.token0 == self.pool.token0 && p.token1 == self.pool.token1 && p.tickLower == self.range.lower && p.tickUpper == self.range.upper",
                "for k, p in read.cand_pos : self.id",
                1,
            ),
            DiagCode::E2110,
        ),
        (
            "self.id-dependent read inside observe.discover -> E2110",
            base_text.replacen(
                "for k, p in read.cand_pos : uint(k)\n                if p.token0 == self.pool.token0 && p.token1 == self.pool.token1 && p.tickLower == self.range.lower && p.tickUpper == self.range.upper",
                "for k, p in read.cand_pos : read.pos.liquidity",
                1,
            ),
            DiagCode::E2110,
        ),
    ] {
        let err = compile_provider(&source(text), registry()).expect_err(label);
        assert!(
            err.diagnostics.iter().any(|d| d.code == expected),
            "{label}: expected {expected}, got {err:?}"
        );
    }
}

fn pr37_venues_fixture() -> String {
    let metarouter = pinned_contract("aero_metarouter_base", "metarouter", Chain::Base);
    let cl_factory = pinned_contract("aero_cl_factory_base", "cl_factory", Chain::Base);
    let cl_pool_impl = pinned_contract("aero_cl_pool_impl_base", "cl_pool_impl", Chain::Base);
    let fee_hook = pinned_contract(
        "aero_cl_dynamic_swap_fee_hook_base",
        "dynamic_fee_hook",
        Chain::Base,
    );
    let router02 = pinned_contract(
        "uniswap_v3_swap_router02_base",
        "swap_router02",
        Chain::Base,
    );
    let uni_factory = pinned_contract("uniswap_v3_factory_base", "uni_factory", Chain::Base);
    let weth = pinned_contract("weth_base", "weth", Chain::Base);

    format!(
        r#"
        {metarouter}
        {cl_factory}
        {cl_pool_impl}
        {fee_hook}
        {router02}
        {uni_factory}
        {weth}
        interface "cl_pool" {{ abi = "aero-cl/ICLPool" }}
        interface "uni_pool" {{ abi = "uniswap/UniswapV3Pool" }}

        venue "metarouter" {{
          chains     = ["base"]
          pool_kinds = ["aero_cl"]
          eligibility {{
            pool_registered = cl_factory::isPool(pool.address)
          }}
          twap {{
            call = cl_pool::observe([window, 0])
            pin  = clone_of(contract.cl_pool_impl)
          }}
          fee_cap_ppm = dynamic_fee_hook::dynamicFeeConfig(pool.address)
          batch {{
            target          = contract.metarouter
            selector        = "execute(bytes,bytes[],uint256)"
            forbidden_flags = 128
            payer           = "user"
            command "aero_cl_in" {{
              id        = 0
              role      = "exact_in"
              pool_kind = "aero_cl"
              input     = "(address[],address,uint256,bool)"
              fields    = ["pools", "token_in", "amount_spend", "payer_is_user"]
            }}
            command "balance_check" {{
              id     = 14
              role   = "balance_check"
              input  = "(address,address,uint256)"
              fields = ["asset", "owner", "min_balance"]
            }}
          }}
        }}

        venue "swap_router02" {{
          chains     = ["base"]
          pool_kinds = ["uni_v3"]
          eligibility {{
            pool_registered = uni_pool::factory() == contract.uni_factory
          }}
          twap {{
            call = uni_pool::observe([window, 0])
            pin  = observed()
          }}
          fee_cap_ppm = uni_pool::fee()
          per_leg {{
            target = contract.swap_router02
            call   = swap_router02::exactInput({{
              path             = packed_path(uni_pool::token0(), uni_pool::token1(), uni_pool::fee())
              recipient        = zero_address()
              amountIn         = 0
              amountOutMinimum = 0
            }})
            bound "min_received" {{ by = arg("params.amountOutMinimum") }}
            bound "deadline"     {{ by = arg("deadline") }}
          }}
        }}

        venue "wrap" {{
          chains     = ["base"]
          pool_kinds = []
          per_leg {{
            target = contract.weth
            call   = weth::deposit()
          }}
        }}
        "#
    )
}

#[expect(clippy::expect_used, reason = "i64 always fits in I256")]
fn encode_twap_return(c0: i64, c1: i64) -> Bytes {
    Bytes::from(
        DynSolValue::Tuple(vec![
            DynSolValue::Array(vec![
                DynSolValue::Int(I256::try_from(c0).expect("i56"), 56),
                DynSolValue::Int(I256::try_from(c1).expect("i56"), 56),
            ]),
            DynSolValue::Array(vec![
                DynSolValue::Uint(U256::ZERO, 160),
                DynSolValue::Uint(U256::ZERO, 160),
            ]),
        ])
        .abi_encode_params(),
    )
}

#[expect(clippy::expect_used, reason = "keccak256 is always 32 bytes")]
fn selector_of(sig: &str) -> [u8; 4] {
    let hash = keccak256(sig.as_bytes());
    let mut out = [0_u8; 4];
    out.copy_from_slice(hash.as_slice().get(..4).expect("4-byte selector"));
    out
}

#[test]
fn pr37_2_venue_compilation_and_clone_pin_reads() {
    let text = pr37_venues_fixture();
    let compiled = compile_provider(&source(text.as_str()), registry()).expect("venues compile");
    let lib = ProviderLibrary::from_modules(vec![(String::from("dex"), compiled)]);
    assert_eq!(lib.venues(Chain::Base).count(), 3);

    let uni_spec = lib
        .venues(Chain::Base)
        .find(|v| v.name == "swap_router02")
        .expect("swap_router02");
    assert!(matches!(
        &uni_spec.kind,
        VenueKind::PerLeg(per_leg) if per_leg.deadline_wrapper.is_some()
    ));

    let bad_flags = text.replacen("forbidden_flags = 128", "forbidden_flags = 0", 1);
    let err = compile_provider(&source(bad_flags), registry()).expect_err("must forbid 0x80");
    assert!(err.diagnostics.iter().any(|d| d.code == DiagCode::E3107));

    let bad_cmd = text.replacen("id        = 0", "id = 128", 1);
    let err = compile_provider(&source(bad_cmd), registry()).expect_err("must reject 0x80 cmd");
    assert!(err.diagnostics.iter().any(|d| d.code == DiagCode::E3107));

    // Omitting `packed_path(...)` on a `bytes` `path` parameter must fail closed with E3107.
    let missing_packed = text.replacen(
        "packed_path(uni_pool::token0(), uni_pool::token1(), uni_pool::fee())",
        "bytes(\"\")",
        1,
    );
    let err = compile_provider(&source(missing_packed), registry())
        .expect_err("bytes path without packed_path(...) must be rejected");
    assert!(err.diagnostics.iter().any(|d| d.code == DiagCode::E3107));

    let pool_addr = Address::repeat_byte(0xAA);
    let slug = PoolKindSlug::new("aero_cl").expect("slug");
    let block = BlockRef {
        chain: Chain::Base,
        number: 100,
        hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 1_700_000_000,
    };
    let batch = lib.venue_reads(block, &[(pool_addr, slug.clone())], 300);

    let cl_pool_impl_contract = registry()
        .get_by_id(&ContractId::new("aero_cl_pool_impl_base").expect("id"))
        .expect("pool impl");
    let cl_factory_contract = registry()
        .get_by_id(&ContractId::new("aero_cl_factory_base").expect("id"))
        .expect("factory");
    let fee_hook_contract = registry()
        .get_by_id(&ContractId::new("aero_cl_dynamic_swap_fee_hook_base").expect("id"))
        .expect("hook");

    let code_targets: Vec<Address> = batch
        .calls
        .iter()
        .filter_map(|c| match c.kind {
            ReadKind::Code { address } => Some(address),
            _ => None,
        })
        .collect();
    assert!(
        code_targets.contains(&pool_addr) && code_targets.contains(&cl_pool_impl_contract.address),
        "clone_of must read both pool and impl code at same block: {code_targets:?}"
    );

    let bad_results: Vec<ReadResult> = batch
        .calls
        .iter()
        .map(|call| ReadResult {
            id: call.id,
            outcome: match &call.kind {
                ReadKind::Code { address } if address == &pool_addr => {
                    ReadOutcome::Returned(minimal_clone_bytecode(cl_pool_impl_contract.address))
                }
                ReadKind::Code { .. } => ReadOutcome::Returned(Bytes::from_static(&[0x60, 0x00])),
                ReadKind::EthCall { target, .. } if target == &cl_factory_contract.address => {
                    ReadOutcome::Returned(Bytes::from(DynSolValue::Bool(true).abi_encode()))
                }
                ReadKind::EthCall { target, .. } if target == &fee_hook_contract.address => {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Tuple(vec![
                            DynSolValue::Uint(U256::from(100_u32), 24),
                            DynSolValue::Uint(U256::from(3000_u32), 24),
                            DynSolValue::Uint(U256::ZERO, 64),
                            DynSolValue::Bool(false),
                            DynSolValue::Uint(U256::ZERO, 24),
                        ])
                        .abi_encode_params(),
                    ))
                }
                ReadKind::EthCall { .. } => ReadOutcome::Returned(encode_twap_return(-1000, -1001)),
                _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
            },
        })
        .collect();
    let bad_facts = lib.decode_venue_reads(Chain::Base, &[(pool_addr, slug)], 300, &bad_results);
    assert_eq!(
        bad_facts.mean_tick.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
    );
    assert_eq!(
        bad_facts.eligible.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
    );
}

#[test]
fn pr37_2_venue_decode_twap_floor_fee_cap_and_reverts() {
    let text = pr37_venues_fixture();
    let compiled = compile_provider(&source(text.as_str()), registry()).expect("venues compile");
    let lib = ProviderLibrary::from_modules(vec![(String::from("dex"), compiled)]);

    let uni_slug = PoolKindSlug::new("uni_v3").expect("uni_v3");
    let uni_pool_addr = Address::repeat_byte(0xBB);
    let uni_factory_contract = registry()
        .get_by_id(&ContractId::new("uniswap_v3_factory_base").expect("id"))
        .expect("uni factory");
    let block = BlockRef {
        chain: Chain::Base,
        number: 100,
        hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 1_700_000_000,
    };
    let uni_batch = lib.venue_reads(block, &[(uni_pool_addr, uni_slug.clone())], 300);
    let observe_sel = selector_of("observe(uint32[])");
    let fee_sel = selector_of("fee()");
    let factory_sel = selector_of("factory()");

    let uni_results: Vec<ReadResult> = uni_batch
        .calls
        .iter()
        .map(|call| ReadResult {
            id: call.id,
            outcome: match &call.kind {
                ReadKind::Code { .. } => ReadOutcome::Returned(Bytes::from_static(&[0x60, 0x01])),
                ReadKind::EthCall { calldata, .. } if calldata.starts_with(&observe_sel) => {
                    ReadOutcome::Returned(encode_twap_return(-1000, -1001))
                }
                ReadKind::EthCall { calldata, .. } if calldata.starts_with(&fee_sel) => {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Uint(U256::from(500_u32), 24).abi_encode(),
                    ))
                }
                ReadKind::EthCall { calldata, .. } if calldata.starts_with(&factory_sel) => {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Address(uni_factory_contract.address).abi_encode(),
                    ))
                }
                _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
            },
        })
        .collect();
    let uni_facts = lib.decode_venue_reads(
        Chain::Base,
        &[(uni_pool_addr, uni_slug.clone())],
        300,
        &uni_results,
    );
    assert_eq!(
        uni_facts.eligible.get(&uni_pool_addr),
        Some(&Observed::Known(true))
    );
    assert_eq!(
        uni_facts.mean_tick.get(&uni_pool_addr),
        Some(&Observed::Known(-1))
    );
    assert_eq!(
        uni_facts.fee_cap_ppm.get(&uni_pool_addr),
        Some(&Observed::Known(500))
    );

    let revert_results: Vec<ReadResult> = uni_batch
        .calls
        .iter()
        .map(|call| ReadResult {
            id: call.id,
            outcome: match &call.kind {
                ReadKind::Code { .. } => ReadOutcome::Returned(Bytes::from_static(&[0x60, 0x01])),
                ReadKind::EthCall { calldata, .. } if calldata.starts_with(&factory_sel) => {
                    ReadOutcome::Returned(Bytes::from(
                        DynSolValue::Address(Address::repeat_byte(0x01)).abi_encode(),
                    ))
                }
                _ => ReadOutcome::Reverted(Bytes::new()),
            },
        })
        .collect();
    let rev_facts = lib.decode_venue_reads(
        Chain::Base,
        &[(uni_pool_addr, uni_slug)],
        300,
        &revert_results,
    );
    assert_eq!(
        rev_facts.eligible.get(&uni_pool_addr),
        Some(&Observed::Known(false))
    );
    assert_eq!(
        rev_facts.fee_cap_ppm.get(&uni_pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::ViewCallReverted))
    );
    assert_eq!(
        rev_facts.mean_tick.get(&uni_pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::ViewCallReverted))
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "Wave-7 regression proof for manifest proxy and beacon verification on venue reads"
)]
#[test]
fn w7_venue_reads_enforce_manifest_proxy_beacon_and_followup_pins() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tmp = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("contracts/abis"), tmp.path().join("abis"))
        .expect("symlink abis");

    let abi_meta = |rel: &str| -> (String, usize) {
        let raw = std::fs::read_to_string(root.join("contracts/abis").join(rel)).expect("read abi");
        let sha = hex::encode(Sha256::digest(raw.as_bytes()));
        let count = serde_json::from_str::<serde_json::Value>(&raw)
            .expect("json abi")
            .as_array()
            .map_or(0, Vec::len);
        (sha, count)
    };
    let (factory_sha, factory_n) = abi_meta("aero-cl/ICLFactory.json");
    let (hook_sha, hook_n) = abi_meta("aero-cl/IDynamicSwapFeeHook.json");
    let (pool_sha, pool_n) = abi_meta("aero-cl/ICLPool.json");
    let (router_sha, router_n) = abi_meta("aero/IMetarouter.json");

    let eip1967_proxy_addr = Address::repeat_byte(0x11);
    let eip1967_impl_addr = Address::repeat_byte(0x12);
    let attacker_impl_addr = Address::repeat_byte(0x19);
    let beacon_proxy_addr = Address::repeat_byte(0x21);
    let beacon_addr = Address::repeat_byte(0x22);
    let beacon_impl_addr = Address::repeat_byte(0x23);
    let router_addr = Address::repeat_byte(0x31);
    let pool_addr = Address::repeat_byte(0x41);

    let proxy_shell: &[u8] = &[0x60, 0x01, 0x60, 0x00, 0xf3];
    let honest_impl_code: &[u8] = &[0x60, 0x02, 0x60, 0x00, 0xf3];
    let mutated_impl_code: &[u8] = &[0x60, 0xee, 0x60, 0x00, 0xf3];
    let honest_beacon_code: &[u8] = &[0x60, 0x03, 0x60, 0x00, 0xf3];
    let mutated_beacon_code: &[u8] = &[0x60, 0xdd, 0x60, 0x00, 0xf3];
    let router_code: &[u8] = &[0x60, 0x04, 0x60, 0x00, 0xf3];

    let proxy_hash = format!("{:#x}", keccak256(proxy_shell));
    let impl_hash = format!("{:#x}", keccak256(honest_impl_code));
    let beacon_hash = format!("{:#x}", keccak256(honest_beacon_code));
    let router_hash = format!("{:#x}", keccak256(router_code));

    let manifest = format!(
        r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"

standards = []

[verified_blocks]
"8453" = 100

[[contracts]]
id = "proxy_factory_base"
protocol = "dex"
version = "1"
tier = 1
archetype = "ClmmSolidly"
chain_id = 8453
chain_name = "base"
address = "{proxy_factory}"
abi_path = "abis/aero-cl/ICLFactory.json"
abi_sha256 = "{factory_sha}"
abi_entries = {factory_n}
abi_source = "test"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967"
implementation = "{eip1967_impl}"
implementation_codehash = "{impl_hash}"
verified_at_block = 100
verified_rpc = "https://rpc.example"
source_repo = "test/test"

[[contracts]]
id = "beacon_hook_base"
protocol = "dex"
version = "1"
tier = 1
archetype = "ClmmSolidly"
chain_id = 8453
chain_name = "base"
address = "{beacon_hook}"
abi_path = "abis/aero-cl/IDynamicSwapFeeHook.json"
abi_sha256 = "{hook_sha}"
abi_entries = {hook_n}
abi_source = "test"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967Beacon"
beacon_address = "{beacon}"
beacon_codehash = "{beacon_hash}"
implementation = "{beacon_impl}"
implementation_codehash = "{impl_hash}"
verified_at_block = 100
verified_rpc = "https://rpc.example"
source_repo = "test/test"

[[contracts]]
id = "proxy_twap_base"
protocol = "dex"
version = "1"
tier = 1
archetype = "ClmmSolidlyPool"
chain_id = 8453
chain_name = "base"
address = "{proxy_twap}"
abi_path = "abis/aero-cl/ICLPool.json"
abi_sha256 = "{pool_sha}"
abi_entries = {pool_n}
abi_source = "test"
codehash = "{proxy_hash}"
proxy_kind = "Eip1967"
implementation = "{eip1967_impl}"
implementation_codehash = "{impl_hash}"
verified_at_block = 100
verified_rpc = "https://rpc.example"
source_repo = "test/test"

[[contracts]]
id = "router_base"
protocol = "dex"
version = "1"
tier = 1
archetype = "CommandRouter"
chain_id = 8453
chain_name = "base"
address = "{router}"
abi_path = "abis/aero/IMetarouter.json"
abi_sha256 = "{router_sha}"
abi_entries = {router_n}
abi_source = "test"
codehash = "{router_hash}"
proxy_kind = "None"
verified_at_block = 100
verified_rpc = "https://rpc.example"
source_repo = "test/test"
"#,
        proxy_factory = eip1967_proxy_addr.to_checksum(None),
        eip1967_impl = eip1967_impl_addr.to_checksum(None),
        beacon_hook = beacon_proxy_addr.to_checksum(None),
        beacon = beacon_addr.to_checksum(None),
        beacon_impl = beacon_impl_addr.to_checksum(None),
        proxy_twap = pool_addr.to_checksum(None),
        router = router_addr.to_checksum(None),
    );
    std::fs::write(tmp.path().join("manifest.toml"), manifest).expect("write manifest");
    let reg = ContractRegistry::load_from_dir(tmp.path()).expect("load proxy registry");

    let provider_src = format!(
        r#"
contract "proxy_factory" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "proxy_factory_base"
  verified_hash = "{proxy_hash}"
}}
contract "beacon_hook" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "beacon_hook_base"
  verified_hash = "{proxy_hash}"
}}
contract "proxy_twap" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "proxy_twap_base"
  verified_hash = "{proxy_hash}"
}}
contract "router" {{
  chain         = "base"
  address       = "{}"
  registry_ref  = "router_base"
  verified_hash = "{router_hash}"
}}

venue "proxied" {{
  chains     = ["base"]
  pool_kinds = ["aero_cl"]
  eligibility {{
    pool_registered = proxy_factory::isPool(pool.address)
  }}
  twap {{
    call = proxy_twap::observe([window, 0])
    pin  = manifest(contract.proxy_twap)
  }}
  fee_cap_ppm = beacon_hook::dynamicFeeConfig(pool.address)
  batch {{
    target          = contract.router
    selector        = "execute(bytes,bytes[],uint256)"
    forbidden_flags = 128
    payer           = "user"
    command "cl" {{
      id        = 0
      role      = "exact_in"
      pool_kind = "aero_cl"
      input     = "(address[],address,uint256,bool)"
      fields    = ["pools", "token_in", "amount_spend", "payer_is_user"]
    }}
    command "bc" {{
      id     = 14
      role   = "balance_check"
      input  = "(address,address,uint256)"
      fields = ["asset", "owner", "min_balance"]
    }}
  }}
}}
"#,
        eip1967_proxy_addr.to_checksum(None),
        beacon_proxy_addr.to_checksum(None),
        pool_addr.to_checksum(None),
        router_addr.to_checksum(None),
    );

    let compiled = compile_provider(&source(provider_src), &reg).expect("proxied venue compiles");
    let lib = ProviderLibrary::from_modules(vec![(String::from("dex"), compiled)]);

    let slug = PoolKindSlug::new("aero_cl").expect("aero_cl");
    let block = BlockRef {
        chain: Chain::Base,
        number: 200,
        hash: B256::ZERO,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 1_750_000_000,
    };
    let batch = lib.venue_reads(block, &[(pool_addr, slug.clone())], 300);

    // Must request BOTH outer shell Code AND EIP-1967/beacon storage + beacon/impl Code reads!
    assert!(batch.calls.iter().any(|c| matches!(
        c.kind,
        ReadKind::Storage { address, slot }
            if address == eip1967_proxy_addr && slot == EIP1967_IMPLEMENTATION_SLOT
    )));
    assert!(batch.calls.iter().any(|c| matches!(
        c.kind,
        ReadKind::Storage { address, slot }
            if address == beacon_proxy_addr && slot == EIP1967_BEACON_SLOT
    )));
    assert!(batch.calls.iter().any(|c| matches!(
        c.kind,
        ReadKind::Code { address } if address == eip1967_impl_addr
    )));
    assert!(batch.calls.iter().any(|c| matches!(
        c.kind,
        ReadKind::Code { address } if address == beacon_addr
    )));
    assert!(batch.calls.iter().any(|c| matches!(
        c.kind,
        ReadKind::Code { address } if address == beacon_impl_addr
    )));

    let answer = |slot_impl: Address,
                  impl_code: &'static [u8],
                  beacon_code: &'static [u8],
                  beacon_live_impl: Address|
     -> Vec<ReadResult> {
        let is_pool_sel = selector_of("isPool(address)");
        let fee_cfg_sel = selector_of("dynamicFeeConfig(address)");
        let observe_sel = selector_of("observe(uint32[])");
        batch
            .calls
            .iter()
            .map(|c| ReadResult {
                id: c.id,
                outcome: match &c.kind {
                    ReadKind::Code { address }
                        if *address == eip1967_proxy_addr
                            || *address == beacon_proxy_addr
                            || *address == pool_addr =>
                    {
                        ReadOutcome::Returned(Bytes::from_static(proxy_shell))
                    }
                    ReadKind::Code { address }
                        if *address == eip1967_impl_addr || *address == beacon_impl_addr =>
                    {
                        ReadOutcome::Returned(Bytes::from_static(impl_code))
                    }
                    ReadKind::Code { address } if *address == beacon_addr => {
                        ReadOutcome::Returned(Bytes::from_static(beacon_code))
                    }
                    ReadKind::Storage { address, slot }
                        if (*address == eip1967_proxy_addr || *address == pool_addr)
                            && *slot == EIP1967_IMPLEMENTATION_SLOT =>
                    {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(slot_impl).abi_encode(),
                        ))
                    }
                    ReadKind::Storage { address, slot }
                        if *address == beacon_proxy_addr && *slot == EIP1967_BEACON_SLOT =>
                    {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(beacon_addr).abi_encode(),
                        ))
                    }
                    ReadKind::EthCall { target, calldata }
                        if *target == beacon_addr
                            && calldata.as_ref() == IMPLEMENTATION_SELECTOR =>
                    {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Address(beacon_live_impl).abi_encode(),
                        ))
                    }
                    ReadKind::EthCall { calldata, .. } if calldata.starts_with(&is_pool_sel) => {
                        ReadOutcome::Returned(Bytes::from(DynSolValue::Bool(true).abi_encode()))
                    }
                    ReadKind::EthCall { calldata, .. } if calldata.starts_with(&fee_cfg_sel) => {
                        ReadOutcome::Returned(Bytes::from(
                            DynSolValue::Tuple(vec![
                                DynSolValue::Uint(U256::from(100_u32), 24),
                                DynSolValue::Uint(U256::from(3_000_u32), 24),
                                DynSolValue::Uint(U256::from(10_u64), 64),
                                DynSolValue::Bool(false),
                                DynSolValue::Uint(U256::ZERO, 24),
                            ])
                            .abi_encode_params(),
                        ))
                    }
                    ReadKind::EthCall { calldata, .. } if calldata.starts_with(&observe_sel) => {
                        ReadOutcome::Returned(encode_twap_return(0, -1_000 * 300))
                    }
                    _ => ReadOutcome::Unavailable(UnavailableReason::MissingWitness),
                },
            })
            .collect()
    };

    // 1. Honest proxy shell + honest beacon + honest implementation -> ALL PASS!
    let honest = answer(
        eip1967_impl_addr,
        honest_impl_code,
        honest_beacon_code,
        beacon_impl_addr,
    );
    assert!(
        lib.venue_reads_followup(block, &[(pool_addr, slug.clone())], 300, &honest)
            .is_none(),
        "pinned proxies need no extra follow-up round"
    );
    let ok = lib.decode_venue_reads(Chain::Base, &[(pool_addr, slug.clone())], 300, &honest);
    assert_eq!(ok.eligible.get(&pool_addr), Some(&Observed::Known(true)));
    assert_eq!(
        ok.fee_cap_ppm.get(&pool_addr),
        Some(&Observed::Known(3_000))
    );
    assert_eq!(ok.mean_tick.get(&pool_addr), Some(&Observed::Known(-1_000)));

    // 2. Attack: outer proxy shell matches, BUT implementation bytecode mutated -> CodePin!
    let mutated_impl = answer(
        eip1967_impl_addr,
        mutated_impl_code,
        honest_beacon_code,
        beacon_impl_addr,
    );
    let bad_impl = lib.decode_venue_reads(
        Chain::Base,
        &[(pool_addr, slug.clone())],
        300,
        &mutated_impl,
    );
    assert_eq!(
        bad_impl.eligible.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
        "mutated EIP-1967 impl behind unchanged proxy shell MUST fail eligibility with CodePin"
    );
    assert_eq!(
        bad_impl.mean_tick.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
        "mutated EIP-1967 impl behind unchanged proxy shell MUST fail twap with CodePin"
    );
    assert_eq!(
        bad_impl.fee_cap_ppm.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
        "mutated beacon impl behind unchanged proxy shell MUST fail fee_cap_ppm with CodePin"
    );

    // 3. Attack: outer proxy shell matches, BUT live EIP-1967 slot / beacon upgraded to attacker!
    let upgraded_impl = answer(
        attacker_impl_addr,
        honest_impl_code,
        honest_beacon_code,
        attacker_impl_addr,
    );
    let bad_upgrade = lib.decode_venue_reads(
        Chain::Base,
        &[(pool_addr, slug.clone())],
        300,
        &upgraded_impl,
    );
    assert_eq!(
        bad_upgrade.eligible.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
    );
    assert_eq!(
        bad_upgrade.mean_tick.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
    );
    assert_eq!(
        bad_upgrade.fee_cap_ppm.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
    );

    // 4. Attack: beacon runtime bytecode mutated behind unchanged proxy shell -> fee_cap_ppm CodePin!
    let bad_beacon_res = answer(
        eip1967_impl_addr,
        honest_impl_code,
        mutated_beacon_code,
        beacon_impl_addr,
    );
    let bad_beacon =
        lib.decode_venue_reads(Chain::Base, &[(pool_addr, slug)], 300, &bad_beacon_res);
    assert_eq!(
        bad_beacon.fee_cap_ppm.get(&pool_addr),
        Some(&Observed::Unavailable(UnavailableReason::CodePin)),
        "mutated beacon bytecode MUST fail fee_cap_ppm with CodePin"
    );
}

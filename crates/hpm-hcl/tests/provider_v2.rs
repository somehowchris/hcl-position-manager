//! Provider declaration and ABI authority tests through the schema-v2 compiler seam.

use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_primitives::U256;
use hpm_domain::{Bps, Chain, ContractId, DiagCode, FileId, SourceFile, SourceSpan};
use hpm_execution_ir::model::{
    Accrual, AttrKind, AttrName, FundingMode, Fungibility, InitialPolicy,
};
use hpm_hcl::ast::{AstArena, BlockKind, BlockNode};
use hpm_hcl::parse_source;
use hpm_hcl::provider::{
    BoundBySpec, CallNamespace, ProviderCall, ProviderLibrary, ProviderPin, QuantityUnit,
    SchemaField, compile_provider, compile_provider_declarations, compile_provider_namespaces,
};
use hpm_hcl::recipe::{Node, Provenance, RecipeType, Site};
use hpm_registry::ContractRegistry;

#[expect(
    clippy::expect_used,
    reason = "a fixture requires the canonical contract registry"
)]
fn registry() -> &'static ContractRegistry {
    static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
        ContractRegistry::load_from_dir(&contracts).expect("canonical repository contracts")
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
    assert!(matches!(balance.call.pin, ProviderPin::AttestedBy(_)));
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
            "clmm_pair funding object -> E1212",
            fixture.replacen(
                "fungible = true",
                "fungible = true\n  funding = { kind = \"clmm_pair\" }",
                1,
            ),
            DiagCode::E1212,
        ),
        (
            "top-level venue reserved -> E1212",
            format!("{fixture}\nvenue \"dex\" {{\n  chains = [\"base\"]\n}}"),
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
        obs.reads.first().map(|r| &r.call.pin),
        Some(ProviderPin::ManifestExpr(_))
    ));
}

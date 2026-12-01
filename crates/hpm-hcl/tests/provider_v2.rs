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
    CallNamespace, ProviderCall, ProviderPin, QuantityUnit, SchemaField,
    compile_provider_declarations, compile_provider_namespaces,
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
                ProviderPin::Manifest(_) => 1,
                ProviderPin::CloneOf(_) => 2,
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

const OBSERVED_VAULT: &str = r#"
interface "vault" { abi = "standards/ERC4626" }
interface "token" { abi = "standards/ERC20" }

resource "vault" {
  identity = "derived"
  fungible = true
  chains = ["base"]
  schema {
    vault = { type = "address", role = "identity" }
    denom = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "denom" }
  }
  observe {
    read "balance" {
      call = token::balanceOf(self.account)
      target = read.asset
      pin = attested_by(read.asset)
      optional = true
    }
    read "asset" {
      call = vault::asset()
      target = self.vault
      pin = observed()
    }
    present = read.balance > 0
    state { amount = read.balance }
  }
}
"#;

#[test]
fn observation_reads_are_typed_and_ordered_before_state_evaluation() {
    let file = source(OBSERVED_VAULT);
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
fn observation_refuses_cycles_unknown_reads_and_missing_target_state() {
    for (text, expected) in [
        (
            OBSERVED_VAULT.replace("target = self.vault", "target = read.balance"),
            DiagCode::E4103,
        ),
        (
            OBSERVED_VAULT.replace("read.asset", "read.missing"),
            DiagCode::E2110,
        ),
        (
            OBSERVED_VAULT.replace("state { amount = read.balance }", "state {}"),
            DiagCode::E2110,
        ),
        (
            OBSERVED_VAULT.replace("present = read.balance > 0", "present = read.balance"),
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
            "{errors:?}"
        );
    }
}

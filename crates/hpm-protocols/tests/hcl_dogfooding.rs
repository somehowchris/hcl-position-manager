//! End-to-end HCL protocol-module dogfooding tests (`SPEC-05` + `ADR-013`):
//! - Verifies all 35 Terraform-style `.hcl` protocol & archetype modules under `protocols/`
//! - 4-layer nested composition (`ETH -> WETH -> Beefy CLM ERC-20 -> Pendle v4 PT`) via `module`/`use`
//! - Negative `FC-04` (`E3023`): raw `Aerodrome Slipstream` ERC-721 NFT -> `Pendle v4` rejected
//! - Zero-Rust custom protocol (`acme_delta_vault`) defined 100% in `.hcl` depending on
//!   `protocols/archetypes/erc4626_vault.hcl`, emitting verified ERC-4626 `deposit` (`0x6e553f65`)
//!   SSA `IrOp::ContractCall` AND automatically enforcing `E3023` on ERC-721 parents!
//! - Diamond-dependency order independence, module cycle detection (`E2003`), SHA-256 tamper
//!   rejection (`E2011`), and Tier-1 module template compilation parity.

use std::path::PathBuf;

use alloy_primitives::{Address, U256};
use hpm_domain::{Chain, DiagCode, ProtocolId, ReceiptStandard};
use hpm_execution_ir::IrOp;
use hpm_hcl::{
    CompileMode, CompileOptions, CompiledCallArgValue, CompiledPosition, CompiledProgram,
    ModuleResolutionPolicy, compile_str,
};
use hpm_protocols::{
    ProtocolError, ProtocolModuleRegistry, derive_discovery_factories_from_compiled,
};
use hpm_registry::ContractRegistry;

#[expect(
    clippy::unwrap_used,
    reason = "integration test helper looking up compiled position by ID"
)]
fn pos_by_id<'a>(program: &'a CompiledProgram, id: &str) -> &'a CompiledPosition {
    program
        .positions
        .iter()
        .find(|p| p.id.as_str() == id)
        .unwrap()
}

#[expect(
    clippy::unwrap_used,
    reason = "integration test workspace path fixture"
)]
fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[expect(
    clippy::unwrap_used,
    reason = "integration test registry fixture loader"
)]
fn load_fixtures() -> (PathBuf, ContractRegistry, ProtocolModuleRegistry) {
    let root = workspace_root();
    let contracts = ContractRegistry::load_from_dir(&root.join("contracts")).unwrap();
    let protocols = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
    (root, contracts, protocols)
}

#[expect(
    clippy::unwrap_used,
    reason = "integration test helper looking up known pinned module sha256"
)]
fn sha_pin(reg: &ProtocolModuleRegistry, path: &str) -> String {
    let hex = reg.module_sha256(path).unwrap();
    format!("sha256:{hex}")
}

#[test]
fn all_workspace_protocol_hcl_modules_verify_and_compile_cleanly() {
    let (_root, contracts, protocols) = load_fixtures();
    assert!(
        protocols.len() >= 37,
        "expected >= 37 protocol/provider modules, got {}",
        protocols.len()
    );

    let summary = protocols.verify_all_modules(&contracts).unwrap();
    assert_eq!(summary.modules_verified, protocols.len());
    assert_eq!(summary.archetypes_verified, 13);
    assert_eq!(summary.protocol_modules_verified, 21);
    assert_eq!(summary.catalog_modules_verified, 1);
    assert!(
        summary.providers_verified >= 2,
        "expected >= 2 v2 providers, got {}",
        summary.providers_verified
    );
    assert!(summary.provider_resources_verified >= 2);
    assert!(
        summary.protocols_declared.len() >= 58,
        "expected >= 58 declared protocols, got {}",
        summary.protocols_declared.len()
    );
    assert!(summary.contracts_verified >= 100);

    // Confirm declarative `protocol "<slug>" { discovery { factories = [...] } }` compiles and
    // resolves directly against verified `ContractRegistry` addresses!
    let pendle_compiled = protocols
        .compile_module("protocols/pendle_v4/protocol.hcl", &contracts)
        .unwrap();
    let pendle_base_factories =
        derive_discovery_factories_from_compiled(&pendle_compiled, &contracts, Chain::Base);
    assert!(
        pendle_base_factories
            .iter()
            .any(|b| b.protocol_slug == "pendle_v4"
                && b.registry_ref == "pendle_market_factory_v6_base"),
        "expected compiled pendle_v4 discovery to bind verified Base market factory v6"
    );
    let aero_base_factories =
        derive_discovery_factories_from_compiled(&pendle_compiled, &contracts, Chain::Base);
    assert!(
        aero_base_factories
            .iter()
            .any(|b| b.protocol_slug == "aerodrome_slipstream"
                && b.registry_ref == "aerodrome_cl_nfpm_base"),
        "expected transitive aerodrome_slipstream discovery factory via pendle_v4 -> beefy_clm -> aerodrome_cl DAG"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 4-layer nested composition HCL strategy dogfooding test"
)]
fn four_layer_nested_strategy_composes_weth_aerodrome_cl_beefy_clm_pendle_v4() {
    let (_root, contracts, protocols) = load_fixtures();

    let weth_sha = sha_pin(&protocols, "protocols/weth/protocol.hcl");
    let aero_sha = sha_pin(&protocols, "protocols/aerodrome_cl/protocol.hcl");
    let clm_sha = sha_pin(&protocols, "protocols/beefy_clm/protocol.hcl");
    let pendle_sha = sha_pin(&protocols, "protocols/pendle_v4/protocol.hcl");

    let strategy_hcl = format!(
        r#"
workspace "base_4layer_dogfood" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "{weth_sha}"
}}

module "aero_cl" {{
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "{aero_sha}"
}}

module "beefy_clm" {{
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "1.0.0"
  sha256  = "{clm_sha}"
}}

module "pendle" {{
  source  = "protocols/pendle_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "{pendle_sha}"
}}

asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "moo_aero_weth_usdc" {{
  chain            = "base"
  address          = "0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41"
  decimals         = 18
  receipt_standard = "erc20"
}}

asset "pt_moo_aero_base" {{
  chain            = "base"
  address          = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  decimals         = 18
  receipt_standard = "erc20"
}}

# Layer 0: native ETH funding root
position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}

# Layer 1: WETH wrapper position via `protocols/weth/protocol.hcl`
use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}

# Real verified payable WETH9.deposit() call emitted directly from the HCL module!
use "wrap_eth" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}

# Layer 2: Beefy CLM ERC-20 wrapper bridging Aerodrome Slipstream -> fungible shares
use "clm_pos" {{
  template = "beefy_clm.position"
  params = {{
    parent          = position.weth_pos.inner.wrapped
    clm_share_asset = asset.moo_aero_weth_usdc
    base_currency   = asset.usdc_base
  }}
}}

use "clm_enter" {{
  template = "beefy_clm.deposit"
  params = {{
    position      = position.clm_pos.wrap.clm
    deposit_asset = asset.weth_base
    amount        = raw(1000000000000000000, asset.weth_base)
  }}
}}

# Layer 3: Pendle v4 PT position accepting Beefy CLM fungible ERC-20 shares!
use "pt_pos" {{
  template = "pendle.position"
  params = {{
    parent        = position.clm_pos.wrap.clm
    chain         = "base"
    pt_asset      = asset.pt_moo_aero_base
    base_currency = asset.usdc_base
  }}
}}

use "pt_enter" {{
  template = "pendle.enter_pt"
  params = {{
    position         = position.pt_pos.pt.pt
    chain            = "base"
    sy_or_underlying = asset.moo_aero_weth_usdc
    amount           = raw(1000000000000000000, asset.moo_aero_weth_usdc)
  }}
}}
"#
    );

    let outcome = protocols.compile_strategy_hcl(
        "strategies/base_4layer_dogfood.hcl",
        &strategy_hcl,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !outcome.diagnostics.has_errors(),
        "4-layer strategy failed to compile: {:#?}",
        outcome.diagnostics.diagnostics
    );

    let program = outcome.program.unwrap();
    // All 4 protocols declared via module DAG (with zero diamond-duplicate collisions!)
    assert!(program.protocols.contains_key("weth"));
    assert!(program.protocols.contains_key("aerodrome_slipstream"));
    assert!(program.protocols.contains_key("beefy_clm"));
    assert!(program.protocols.contains_key("pendle_v4"));

    // All 4 nested composition layers (depths 0, 1, 2, 3) exist in the position forest!
    assert_eq!(program.positions.len(), 4);
    assert_eq!(pos_by_id(&program, "eth_root").layer_depth, 0);
    assert_eq!(pos_by_id(&program, "weth_pos_inner_wrapped").layer_depth, 1);
    assert_eq!(pos_by_id(&program, "clm_pos_wrap_clm").layer_depth, 2);
    assert_eq!(pos_by_id(&program, "pt_pos_pt_pt").layer_depth, 3);
    assert_eq!(
        pos_by_id(&program, "pt_pos_pt_pt").protocol,
        Some(ProtocolId::PendleV4)
    );

    // SSA IR AND `CompiledProgram::contract_calls` carry verified payable WETH9.deposit()
    // (`0xd0e30db0`, value = 1 ETH) + CLM deposit + Pendle PT deposit!
    let weth_call = program
        .contract_calls
        .iter()
        .find(|c| c.selector == Some([0xd0, 0xe3, 0x0d, 0xb0]))
        .expect("expected WETH9.deposit() call in CompiledProgram::contract_calls");
    assert_eq!(weth_call.chain, Chain::Base);
    assert_eq!(
        weth_call.target,
        "0x4200000000000000000000000000000000000006"
            .parse::<Address>()
            .unwrap()
    );
    assert_eq!(
        weth_call.native_value,
        U256::from(1_000_000_000_000_000_000u128)
    );
    assert_eq!(
        weth_call.encoded_calldata.as_deref(),
        Some(&[0xd0u8, 0xe3, 0x0d, 0xb0][..])
    );
    let deposit_op_count = program
        .ir
        .graph
        .nodes()
        .iter()
        .filter(|node| matches!(&node.op, IrOp::Deposit { .. }))
        .count();
    assert_eq!(deposit_op_count, 2);
}

#[test]
fn raw_aerodrome_slipstream_erc721_into_pendle_v4_fails_e3023_via_hcl_protocol_module() {
    let (_root, contracts, protocols) = load_fixtures();

    let aero_sha = sha_pin(&protocols, "protocols/aerodrome_cl/protocol.hcl");
    let pendle_sha = sha_pin(&protocols, "protocols/pendle_v4/protocol.hcl");

    let invalid_strategy = format!(
        r#"
workspace "invalid_nft_to_pendle" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "aero_cl" {{
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "{aero_sha}"
}}

module "pendle" {{
  source  = "protocols/pendle_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "{pendle_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "aero_nfpm_nft" {{
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  receipt_standard = "erc721"
}}

asset "pt_asset" {{
  chain            = "base"
  address          = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

use "aero_lp" {{
  template = "aero_cl.position"
  params = {{
    parent        = position.usdc_root
    nft_asset     = asset.aero_nfpm_nft
    base_currency = asset.usdc_base
  }}
}}

# ILLEGAL: feeding non-fungible ERC-721 Slipstream NFT directly into Pendle v4!
use "bad_pendle" {{
  template = "pendle.position"
  params = {{
    parent        = position.aero_lp.nft.clmm
    chain         = "base"
    pt_asset      = asset.pt_asset
    base_currency = asset.usdc_base
  }}
}}
"#
    );

    let outcome = protocols.compile_strategy_hcl(
        "strategies/invalid_nft_to_pendle.hcl",
        &invalid_strategy,
        &contracts,
        CompileMode::Plan,
    );
    assert!(outcome.diagnostics.has_errors());
    assert!(
        outcome
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3023),
        "expected E3023 incompatible receipt standard error, got: {:#?}",
        outcome.diagnostics.diagnostics
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end zero-Rust custom protocol extensibility test (positive SSA IR + negative E3023)"
)]
fn zero_rust_custom_protocol_acme_delta_vault_compiles_to_ssa_ir_and_enforces_e3023() {
    let (_root, contracts, mut protocols) = load_fixtures();

    let erc4626_sha = sha_pin(&protocols, "protocols/archetypes/erc4626_vault.hcl");
    let aero_sha = sha_pin(&protocols, "protocols/aerodrome_cl/protocol.hcl");

    // Brand-new custom protocol `acme_delta_vault` defined 100% in `.hcl`!
    // ZERO Rust `ProtocolId` enum variant, ZERO Rust `ProtocolAdapter`, ZERO Rust encoder!
    let acme_protocol_hcl = format!(
        r#"
module "erc4626" {{
  source  = "protocols/archetypes/erc4626_vault.hcl"
  version = "1.0.0"
  sha256  = "{erc4626_sha}"
}}

protocol "acme_delta_vault" {{
  display_name            = "Acme Delta-Neutral ERC-4626 Vault"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "protocol_fees_paid"]
  depends_on              = []
  requires_fungible_input = true

  discovery {{
    factories     = ["weth_base"]
    events        = ["Deposit", "Withdraw"]
    probe_kind    = "erc4626_valuation"
    registry_refs = ["weth_base"]
  }}
}}

template "enter_vault" {{
  use "vault_op" {{
    template = "erc4626.deposit_erc4626"
    params = {{
      parent        = param.parent
      chain         = "base"
      protocol      = "acme_delta_vault"
      vault_address = "0x3333333333333333333333333333333333333333"
      share_asset   = param.share_asset
      base_currency = param.base_currency
      assets        = param.assets
      receiver      = param.receiver
    }}
  }}
}}
"#
    );

    let acme_sha = protocols
        .register_custom_module("protocols/custom/acme_delta_vault.hcl", &acme_protocol_hcl)
        .unwrap();

    // 1. Positive user strategy importing `acme_delta_vault` and compiling to SSA `ProgramIr`!
    let strategy_ok = format!(
        r#"
workspace "acme_custom_protocol_strategy" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "acme" {{
  source  = "protocols/custom/acme_delta_vault.hcl"
  version = "1.0.0"
  sha256  = "{acme_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "acme_share" {{
  chain            = "base"
  address          = "0x3333333333333333333333333333333333333333"
  decimals         = 18
  receipt_standard = "erc4626"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

use "acme_deposit" {{
  template = "acme.enter_vault"
  params = {{
    parent        = position.usdc_root
    share_asset   = asset.acme_share
    base_currency = asset.usdc_base
    assets        = 5000000000
    receiver      = address("0x1111111111111111111111111111111111111111")
  }}
}}
"#
    );

    let ok_outcome = protocols.compile_strategy_hcl(
        "strategies/acme_custom_ok.hcl",
        &strategy_ok,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !ok_outcome.diagnostics.has_errors(),
        "zero-Rust custom protocol strategy failed: {:#?}",
        ok_outcome.diagnostics.diagnostics
    );

    let compiled = ok_outcome.program.unwrap();
    assert!(compiled.protocols.contains_key("acme_delta_vault"));
    let acme_pos = pos_by_id(&compiled, "acme_deposit_vault_op_vault");
    assert_eq!(acme_pos.protocol, None);
    assert_eq!(acme_pos.protocol_slug.as_deref(), Some("acme_delta_vault"));
    assert_eq!(acme_pos.receipt_standard, ReceiptStandard::Erc4626Share);

    // Lowered SSA ProgramIr MUST contain ERC-4626 `deposit(uint256,address)` selector `0x6e553f65`!
    let has_erc4626_deposit_selector = compiled.ir.graph.nodes().iter().any(|node| {
        matches!(
            &node.op,
            IrOp::ContractCall {
                selector: Some([0x6e, 0x55, 0x3f, 0x65]),
                ..
            }
        )
    });
    assert!(
        has_erc4626_deposit_selector,
        "expected lowered SSA ProgramIr to contain ERC4626.deposit(uint256,address) selector 0x6e553f65"
    );

    // 2. Negative test: feeding a raw ERC-721 NFT into the ZERO-RUST custom protocol MUST fail
    //    with `DiagCode::E3023` purely from `acme_delta_vault`'s declarative `requires_fungible_input = true`!
    let strategy_bad_nft = format!(
        r#"
workspace "acme_rejects_erc721" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "aero_cl" {{
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "{aero_sha}"
}}

module "acme" {{
  source  = "protocols/custom/acme_delta_vault.hcl"
  version = "1.0.0"
  sha256  = "{acme_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "aero_nfpm_nft" {{
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  receipt_standard = "erc721"
}}

asset "acme_share" {{
  chain            = "base"
  address          = "0x3333333333333333333333333333333333333333"
  decimals         = 18
  receipt_standard = "erc4626"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

use "aero_lp" {{
  template = "aero_cl.position"
  params = {{
    parent        = position.usdc_root
    nft_asset     = asset.aero_nfpm_nft
    base_currency = asset.usdc_base
  }}
}}

use "bad_acme" {{
  template = "acme.enter_vault"
  params = {{
    parent        = position.aero_lp.nft.clmm
    share_asset   = asset.acme_share
    base_currency = asset.usdc_base
    assets        = 5000000000
    receiver      = address("0x1111111111111111111111111111111111111111")
  }}
}}
"#
    );

    let bad_outcome = protocols.compile_strategy_hcl(
        "strategies/acme_rejects_erc721.hcl",
        &strategy_bad_nft,
        &contracts,
        CompileMode::Plan,
    );
    assert!(bad_outcome.diagnostics.has_errors());
    assert!(
        bad_outcome
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3023),
        "expected E3023 on custom zero-Rust protocol receiving ERC-721 NFT, got: {:#?}",
        bad_outcome.diagnostics.diagnostics
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end diamond import order, SHA-256 tamper, and cycle rejection test"
)]
fn diamond_dependency_import_order_independence_and_tamper_or_cycle_rejection() {
    let (_root, contracts, mut protocols) = load_fixtures();

    let weth_sha = sha_pin(&protocols, "protocols/weth/protocol.hcl");
    let pendle_sha = sha_pin(&protocols, "protocols/pendle_v4/protocol.hcl");

    // Order A: `pendle` first (transitively loads `weth` deep under `pendle -> beefy_clm -> aero_cl -> weth`),
    // then direct `weth` second!
    let strat_pendle_then_weth = format!(
        r#"
workspace "diamond_order_invariant" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "pendle" {{
  source = "protocols/pendle_v4/protocol.hcl"
  sha256 = "{pendle_sha}"
}}

module "weth" {{
  source = "protocols/weth/protocol.hcl"
  sha256 = "{weth_sha}"
}}

use "wrap" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}

use "exp" {{
  template = "pendle.read_market_expiry"
}}
"#
    );

    // Order B: `weth` first UNDER A DIFFERENT LOCAL ALIAS (`wrapped_eth`), then `pendle` second!
    let strat_weth_then_pendle = format!(
        r#"
workspace "diamond_order_invariant" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "wrapped_eth" {{
  source = "protocols/weth/protocol.hcl"
  sha256 = "{weth_sha}"
}}

module "pendle" {{
  source = "protocols/pendle_v4/protocol.hcl"
  sha256 = "{pendle_sha}"
}}

use "wrap" {{
  template = "wrapped_eth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}

use "exp" {{
  template = "pendle.read_market_expiry"
}}
"#
    );

    let out_a = protocols.compile_strategy_hcl(
        "diamond_a.hcl",
        &strat_pendle_then_weth,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !out_a.diagnostics.has_errors(),
        "diamond order A failed: {:#?}",
        out_a.diagnostics.diagnostics
    );

    let out_b = protocols.compile_strategy_hcl(
        "diamond_b.hcl",
        &strat_weth_then_pendle,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !out_b.diagnostics.has_errors(),
        "diamond order B failed: {:#?}",
        out_b.diagnostics.diagnostics
    );

    // `R2-M8`: Both import orders AND different local aliases MUST compile to the EXACT same
    // `program_id`, identical `contract_calls` (targets, selectors, native values, calldata),
    // and identical `template_digests` keyed by canonical module source paths!
    let prog_a = out_a.program.unwrap();
    let prog_b = out_b.program.unwrap();
    assert_eq!(prog_a.ir.graph.nodes().len(), prog_b.ir.graph.nodes().len());
    assert_eq!(prog_a.protocols.len(), prog_b.protocols.len());
    assert_eq!(
        prog_a.contract_calls, prog_b.contract_calls,
        "diamond import order & local alias must produce identical CompiledContractCall list"
    );
    assert_eq!(
        prog_a.ir.template_digests, prog_b.ir.template_digests,
        "template_digests must be identical and keyed by canonical module source path"
    );
    assert!(
        prog_a
            .ir
            .template_digests
            .contains_key("protocols/weth/protocol.hcl"),
        "expected canonical source key in template_digests"
    );
    assert!(
        !prog_a.ir.template_digests.contains_key("weth")
            && !prog_b.ir.template_digests.contains_key("wrapped_eth"),
        "unqualified local module aliases must NOT appear as keys in template_digests"
    );
    assert_eq!(
        prog_a.program_id, prog_b.program_id,
        "diamond import order & local alias MUST yield identical ProgramId"
    );

    // Conflicting parameter bindings on diamond re-import MUST emit `DiagCode::E2011`!
    let leaf_param_src = r#"
protocol "leaf_param_proto" {
  display_name            = "Leaf Param Proto"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["principal"]
  depends_on              = []
  requires_fungible_input = false
}
"#;
    let leaf_param_sha = protocols
        .register_custom_module("protocols/custom/leaf_param.hcl", leaf_param_src)
        .unwrap();
    let conflicting_params_strat = format!(
        r#"
workspace "diamond_conflicting_params" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "leaf_one" {{
  source = "protocols/custom/leaf_param.hcl"
  sha256 = "{leaf_param_sha}"
  fee_bps = 10
}}

module "leaf_two" {{
  source = "protocols/custom/leaf_param.hcl"
  sha256 = "{leaf_param_sha}"
  fee_bps = 25
}}
"#
    );
    let conflict_out = protocols.compile_strategy_hcl(
        "conflicting_diamond_params.hcl",
        &conflicting_params_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        conflict_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2011),
        "expected E2011 on conflicting diamond module parameter bindings, got: {:#?}",
        conflict_out.diagnostics.diagnostics
    );

    // Cached deep subtree exceeding `MAX_TEMPLATE_DEPTH = 16` on a cache hit MUST STILL emit `E2012`!
    // Build a 14-hop chain `d13 -> d12 -> ... -> d0` (subtree depth = 13), then import `d13`
    // once at root (depth 1 + 13 = 14 <= 16, caches `d13`), and ALSO via a 4-hop wrapper
    // `w3 -> w2 -> w1 -> w0 -> d13` (depth 5 + 13 = 18 > 16 on cache hit!).
    let mut prev_path = String::from("protocols/custom/depth_0.hcl");
    let mut prev_sha = protocols
        .register_custom_module(&prev_path, "# leaf depth 0\n")
        .unwrap();
    for level in 1usize..=13 {
        let next_path = format!("protocols/custom/depth_{level}.hcl");
        let src = format!(
            "module \"child\" {{\n  source = \"{prev_path}\"\n  sha256 = \"{prev_sha}\"\n}}\n"
        );
        prev_sha = protocols.register_custom_module(&next_path, &src).unwrap();
        prev_path = next_path;
    }
    let deep_root_path = prev_path;
    let deep_root_sha = prev_sha;
    let mut wrap_path = deep_root_path.clone();
    let mut wrap_sha = deep_root_sha.clone();
    for w in 0usize..4 {
        let next_w = format!("protocols/custom/depth_wrap_{w}.hcl");
        let src = format!(
            "module \"inner\" {{\n  source = \"{wrap_path}\"\n  sha256 = \"{wrap_sha}\"\n}}\n"
        );
        wrap_sha = protocols.register_custom_module(&next_w, &src).unwrap();
        wrap_path = next_w;
    }
    let cached_depth_strat = format!(
        r#"
workspace "cached_depth_guard" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "cached_shallow" {{
  source = "{deep_root_path}"
  sha256 = "{deep_root_sha}"
}}

module "deep_cache_hit" {{
  source = "{wrap_path}"
  sha256 = "{wrap_sha}"
}}
"#
    );
    let cached_depth_out = protocols.compile_strategy_hcl(
        "cached_depth_guard.hcl",
        &cached_depth_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        cached_depth_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2012),
        "expected E2012 when cached diamond module subtree exceeds MAX_TEMPLATE_DEPTH, got: {:#?}",
        cached_depth_out.diagnostics.diagnostics
    );

    // Resolved-identity template cycle check (`R2-M8`):
    // (a) Two distinct modules both defining `template "step"` MUST NOT false-positive as a cycle!
    let mod_leaf_step_src = r#"
template "step" {
  asset "leaf_tok" {
    chain    = "base"
    address  = "0x4200000000000000000000000000000000000006"
    decimals = 18
  }
}
"#;
    let mod_leaf_step_sha = protocols
        .register_custom_module("protocols/custom/step_leaf.hcl", mod_leaf_step_src)
        .unwrap();
    let mod_outer_step_src = format!(
        r#"
module "inner" {{
  source = "protocols/custom/step_leaf.hcl"
  sha256 = "{mod_leaf_step_sha}"
}}

template "step" {{
  use "call_inner" {{
    template = "inner.step"
  }}
}}
"#
    );
    let mod_outer_step_sha = protocols
        .register_custom_module("protocols/custom/step_outer.hcl", &mod_outer_step_src)
        .unwrap();
    let same_name_ok_strat = format!(
        r#"
workspace "distinct_same_name_templates" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "outer" {{
  source = "protocols/custom/step_outer.hcl"
  sha256 = "{mod_outer_step_sha}"
}}

use "run" {{
  template = "outer.step"
}}
"#
    );
    let same_name_ok = protocols.compile_strategy_hcl(
        "distinct_same_name.hcl",
        &same_name_ok_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !same_name_ok.diagnostics.has_errors(),
        "distinct modules with same template name `step` must NOT trigger false E2003: {:#?}",
        same_name_ok.diagnostics.diagnostics
    );

    // (b) True template cycle reached through two DIFFERENT local aliases (`alias_a.ping` ->
    // `alias_b.ping` resolving to the exact same `(arena_idx, block_id)`) MUST emit `E2003`!
    let alias_cycle_mod_src = r#"
template "ping" {
  use "again" {
    template = "alias_b.ping"
  }
}
"#;
    let alias_cycle_sha = protocols
        .register_custom_module("protocols/custom/alias_ping.hcl", alias_cycle_mod_src)
        .unwrap();
    let alias_cycle_strat = format!(
        r#"
workspace "alias_template_cycle" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "alias_a" {{
  source = "protocols/custom/alias_ping.hcl"
  sha256 = "{alias_cycle_sha}"
}}

module "alias_b" {{
  source = "protocols/custom/alias_ping.hcl"
  sha256 = "{alias_cycle_sha}"
}}

use "start" {{
  template = "alias_a.ping"
}}
"#
    );
    let alias_cycle_out = protocols.compile_strategy_hcl(
        "alias_template_cycle.hcl",
        &alias_cycle_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        alias_cycle_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2003),
        "expected E2003 on aliased template cycle resolving to same (arena_idx, block_id), got: {:#?}",
        alias_cycle_out.diagnostics.diagnostics
    );

    // Tampered SHA-256 on a diamond re-import MUST STILL emit `DiagCode::E2011`!
    let tampered_diamond = format!(
        r#"
workspace "tampered_diamond" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "pendle" {{
  source = "protocols/pendle_v4/protocol.hcl"
  sha256 = "{pendle_sha}"
}}

module "weth" {{
  source = "protocols/weth/protocol.hcl"
  sha256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
}}
"#
    );
    let tamper_out = protocols.compile_strategy_hcl(
        "tampered_diamond.hcl",
        &tampered_diamond,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        tamper_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2011),
        "expected E2011 on tampered diamond SHA-256 pin, got: {:#?}",
        tamper_out.diagnostics.diagnostics
    );

    // Cyclic module dependency (`self_cycle.hcl` -> `self_cycle.hcl`) MUST emit `DiagCode::E2003`!
    let self_cycle_src = r#"
module "loop_back" {
  source = "protocols/custom/self_cycle.hcl"
  sha256 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
}
"#;
    let cycle_sha = protocols
        .register_custom_module("protocols/custom/self_cycle.hcl", self_cycle_src)
        .unwrap();
    let cycle_strat = format!(
        r#"
module "entry" {{
  source = "protocols/custom/self_cycle.hcl"
  sha256 = "{cycle_sha}"
}}
"#
    );
    let cycle_out = protocols.compile_strategy_hcl(
        "cycle_entry.hcl",
        &cycle_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        cycle_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2003),
        "expected E2003 on cyclic module dependency, got: {:#?}",
        cycle_out.diagnostics.diagnostics
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "multi-protocol Tier-1 HCL module expansion dogfooding test"
)]
fn additional_tier1_protocol_modules_expand_and_compile_to_ssa_ir() {
    let (_root, contracts, protocols) = load_fixtures();

    let aave_sha = sha_pin(&protocols, "protocols/aave_v3/protocol.hcl");
    let moonwell_sha = sha_pin(&protocols, "protocols/moonwell/protocol.hcl");
    let makina_sha = sha_pin(&protocols, "protocols/makina/protocol.hcl");
    let lido_sha = sha_pin(&protocols, "protocols/lido/protocol.hcl");
    let uni3_sha = sha_pin(&protocols, "protocols/uniswap_v3/protocol.hcl");

    let multi_protocol_hcl = format!(
        r#"
workspace "tier1_multi_protocol_dogfood" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_eth
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "aave" {{
  source = "protocols/aave_v3/protocol.hcl"
  sha256 = "{aave_sha}"
}}

module "moonwell" {{
  source = "protocols/moonwell/protocol.hcl"
  sha256 = "{moonwell_sha}"
}}

module "makina" {{
  source = "protocols/makina/protocol.hcl"
  sha256 = "{makina_sha}"
}}

module "lido" {{
  source = "protocols/lido/protocol.hcl"
  sha256 = "{lido_sha}"
}}

module "uni3" {{
  source = "protocols/uniswap_v3/protocol.hcl"
  sha256 = "{uni3_sha}"
}}

asset "usdc_eth" {{
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
}}

asset "weth_eth" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
}}

asset "aweth_eth" {{
  chain            = "mainnet"
  address          = "0x4d5F47FA6A74757f35C14fD3a6Ef8E3C9BC514E8"
  decimals         = 18
  receipt_standard = "rebasing"
}}

asset "deth_share" {{
  chain            = "mainnet"
  address          = "0x0447D0aD7FD6a3409B48Ecbb9DDB075C1e11D735"
  decimals         = 18
  receipt_standard = "erc4626"
}}

position "weth_root" {{
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_eth
  base_currency    = asset.usdc_eth
}}

use "aave_pos" {{
  template = "aave.position"
  params = {{
    parent        = position.weth_root
    chain         = "mainnet"
    atoken_asset  = asset.aweth_eth
    base_currency = asset.usdc_eth
  }}
}}

use "aave_supply" {{
  template = "aave.supply"
  params = {{
    position = position.aave_pos.pos.collateral
    chain    = "mainnet"
    asset    = asset.weth_eth
    amount   = raw(1000000000000000000, asset.weth_eth)
  }}
}}

use "makina_pos" {{
  template = "makina.position"
  params = {{
    parent        = position.weth_root
    share_asset   = asset.deth_share
    base_currency = asset.usdc_eth
  }}
}}

use "makina_nav" {{
  template = "makina.read_convert_to_assets"
  params = {{
    shares = 1000000000000000000
  }}
}}

use "lido_rate" {{
  template = "lido.read_exchange_rate"
}}
"#
    );

    let outcome = protocols.compile_strategy_hcl(
        "strategies/tier1_multi_protocol.hcl",
        &multi_protocol_hcl,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !outcome.diagnostics.has_errors(),
        "multi-protocol Tier-1 dogfood strategy failed: {:#?}",
        outcome.diagnostics.diagnostics
    );

    let program = outcome.program.unwrap();
    assert!(program.protocols.contains_key("aave_v3"));
    assert!(program.protocols.contains_key("moonwell_core"));
    assert!(program.protocols.contains_key("makina"));
    assert!(program.protocols.contains_key("lido"));
    assert!(program.protocols.contains_key("uniswap_v3"));
    assert!(
        program
            .ir
            .graph
            .nodes()
            .iter()
            .any(|node| matches!(&node.op, IrOp::OffchainRead { .. })),
        "expected OffchainRead calls from makina.read_convert_to_assets and lido.read_exchange_rate"
    );
}

#[test]
fn protocol_module_registry_rejects_traversal_and_missing_modules() {
    let (_root, contracts, mut protocols) = load_fixtures();

    assert!(matches!(
        protocols.register_custom_module("../escape.hcl", ""),
        Err(ProtocolError::ProtocolModuleIo { .. })
    ));
    assert!(matches!(
        protocols.register_custom_module("/etc/passwd", ""),
        Err(ProtocolError::ProtocolModuleIo { .. })
    ));
    assert!(matches!(
        protocols.compile_module("protocols/nonexistent/protocol.hcl", &contracts),
        Err(ProtocolError::ProtocolModuleNotFound { .. })
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end R2-M8 manifest tamper, AST edge mismatch, cycle, and parent-dir symlink confinement test"
)]
fn manifest_loader_rejects_sha256_tampering_and_dependency_cycles() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("hpm_proto_test_{nonce}"));
    let proto_dir = base.join("protocols");
    fs::create_dir_all(&proto_dir).unwrap();

    // 1. Tampered SHA-256 on disk MUST fail with `ProtocolModuleHashMismatch` on first access,
    // eager verified load, AND be omitted fail-closed from `build_compile_options`.
    fs::write(proto_dir.join("a.hcl"), "# a\n").unwrap();
    fs::write(
        proto_dir.join("manifest.toml"),
        r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "archetype"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
depends_on = []
protocols = []
"#,
    )
    .unwrap();
    let lazy_tampered = ProtocolModuleRegistry::load_from_workspace(&base).unwrap();
    assert!(matches!(
        lazy_tampered.try_module_source("protocols/a.hcl"),
        Err(ProtocolError::ProtocolModuleHashMismatch { .. })
    ));
    assert!(lazy_tampered.module_source("protocols/a.hcl").is_none());
    assert!(
        !lazy_tampered
            .build_compile_options(CompileMode::Check)
            .shared_virtual_modules
            .unwrap()
            .contains_key("protocols/a.hcl"),
        "tampered module must be omitted fail-closed from shared_virtual_modules"
    );
    assert!(matches!(
        ProtocolModuleRegistry::load_from_workspace_verified(&base),
        Err(ProtocolError::ProtocolModuleHashMismatch { .. })
    ));

    // 2. AST `module { source = "..." }` import edge mismatch vs `manifest.toml` `depends_on`
    // MUST fail closed with `ProtocolManifestParse` (`R2-M8`) on first access, compile options,
    // and eager verified load.
    let mut temp_reg = ProtocolModuleRegistry::load_from_workspace(&workspace_root()).unwrap();
    let sha_empty_first = temp_reg
        .register_custom_module("tmp/empty_a.hcl", "# a\n")
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let sha_empty_second = temp_reg
        .register_custom_module("tmp/empty_b.hcl", "# b\n")
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    fs::write(proto_dir.join("a.hcl"), "# a\n").unwrap();
    fs::write(proto_dir.join("b.hcl"), "# b\n").unwrap();
    fs::write(
        proto_dir.join("manifest.toml"),
        format!(
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "archetype"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "{sha_empty_first}"
depends_on = ["protocols/b.hcl"]
protocols = []

[[modules]]
id = "mod_b"
kind = "archetype"
path = "protocols/b.hcl"
version = "1.0.0"
sha256 = "{sha_empty_second}"
depends_on = []
protocols = []
"#
        ),
    )
    .unwrap();
    let lazy_edge_mismatch = ProtocolModuleRegistry::load_from_workspace(&base).unwrap();
    assert!(matches!(
        lazy_edge_mismatch.try_module_source("protocols/a.hcl"),
        Err(ProtocolError::ProtocolManifestParse { .. })
    ));
    assert!(
        !lazy_edge_mismatch
            .build_compile_options(CompileMode::Check)
            .shared_virtual_modules
            .unwrap()
            .contains_key("protocols/a.hcl"),
        "import-edge mismatched module must be omitted fail-closed from shared_virtual_modules"
    );
    assert!(matches!(
        ProtocolModuleRegistry::load_from_workspace_verified(&base),
        Err(ProtocolError::ProtocolManifestParse { .. })
    ));

    // 3. Valid SHA-256s AND matching AST import edges forming a 2-node dependency cycle (a <-> b)
    // MUST fail eagerly with `ProtocolModuleCycle`.
    let a_cycle_src = r#"
module "b" {
  source = "protocols/b.hcl"
  sha256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
}
"#;
    let b_cycle_src = r#"
module "a" {
  source = "protocols/a.hcl"
  sha256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
}
"#;
    fs::write(proto_dir.join("a.hcl"), a_cycle_src).unwrap();
    fs::write(proto_dir.join("b.hcl"), b_cycle_src).unwrap();
    let sha_a = temp_reg
        .register_custom_module("tmp/cycle_a.hcl", a_cycle_src)
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let sha_b = temp_reg
        .register_custom_module("tmp/cycle_b.hcl", b_cycle_src)
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    fs::write(
        proto_dir.join("manifest.toml"),
        format!(
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_a"
kind = "archetype"
path = "protocols/a.hcl"
version = "1.0.0"
sha256 = "{sha_a}"
depends_on = ["protocols/b.hcl"]
protocols = []

[[modules]]
id = "mod_b"
kind = "archetype"
path = "protocols/b.hcl"
version = "1.0.0"
sha256 = "{sha_b}"
depends_on = ["protocols/a.hcl"]
protocols = []
"#
        ),
    )
    .unwrap();
    assert!(matches!(
        ProtocolModuleRegistry::load_from_workspace(&base),
        Err(ProtocolError::ProtocolModuleCycle { .. })
    ));

    // 4. Component-by-component parent-directory symlink confinement (`R2-M8`):
    // a symlinked intermediate directory `protocols/linked_dir -> outside_dir` MUST be rejected
    // by BOTH `ProtocolModuleRegistry` (on first access & verified load) AND `hpm_hcl::compile_str`
    // (for both `module.source` and `contract.abi_file`), even when the leaf file itself is a regular file!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_dir = std::env::temp_dir().join(format!("hpm_proto_outside_{nonce}"));
        fs::create_dir_all(&outside_dir).unwrap();
        let evil_hcl = "# outside regular file\n";
        let evil_abi = r#"[{"type":"function","name":"deposit","inputs":[],"outputs":[],"stateMutability":"payable"}]"#;
        fs::write(outside_dir.join("evil.hcl"), evil_hcl).unwrap();
        fs::write(outside_dir.join("evil_abi.json"), evil_abi).unwrap();
        symlink(&outside_dir, proto_dir.join("linked_dir")).unwrap();

        let evil_sha = temp_reg
            .register_custom_module("tmp/evil_outside.hcl", evil_hcl)
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap()
            .to_owned();
        fs::write(
            proto_dir.join("manifest.toml"),
            format!(
                r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_evil"
kind = "archetype"
path = "protocols/linked_dir/evil.hcl"
version = "1.0.0"
sha256 = "{evil_sha}"
depends_on = []
protocols = []
"#
            ),
        )
        .unwrap();
        let lazy_symlink = ProtocolModuleRegistry::load_from_workspace(&base).unwrap();
        assert!(matches!(
            lazy_symlink.try_module_source("protocols/linked_dir/evil.hcl"),
            Err(ProtocolError::ProtocolModuleIo { .. })
        ));
        assert!(
            !lazy_symlink
                .build_compile_options(CompileMode::Check)
                .shared_virtual_modules
                .unwrap()
                .contains_key("protocols/linked_dir/evil.hcl"),
            "symlink-escaped module must be omitted fail-closed from shared_virtual_modules"
        );
        assert!(matches!(
            ProtocolModuleRegistry::load_from_workspace_verified(&base),
            Err(ProtocolError::ProtocolModuleIo { .. })
        ));

        // Direct `hpm_hcl::compile_str` MUST also reject symlinked parent directories for
        // `module.source` AND `contract.abi_file` with `DiagCode::E8001`.
        let symlink_mod_strat = format!(
            r#"
module "escaped" {{
  source = "protocols/linked_dir/evil.hcl"
  sha256 = "sha256:{evil_sha}"
}}
"#
        );
        let mod_escape_out = compile_str(
            "symlink_mod.hcl",
            &symlink_mod_strat,
            None,
            &CompileOptions {
                mode: CompileMode::Plan,
                contracts_dir: Some(base.clone()),
                module_resolution: ModuleResolutionPolicy::AllowFilesystemFallback,
                ..CompileOptions::default()
            },
        );
        assert!(
            mod_escape_out
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E8001),
            "expected E8001 on symlinked parent dir in module.source, got: {:#?}",
            mod_escape_out.diagnostics.diagnostics
        );

        let symlink_abi_strat = r#"
contract "escaped_abi" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  abi_file = "protocols/linked_dir/evil_abi.json"
}
"#;
        let abi_escape_out = compile_str(
            "symlink_abi.hcl",
            symlink_abi_strat,
            None,
            &CompileOptions {
                mode: CompileMode::Plan,
                contracts_dir: Some(base.clone()),
                ..CompileOptions::default()
            },
        );
        assert!(
            abi_escape_out
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E8001),
            "expected E8001 on symlinked parent dir in contract.abi_file, got: {:#?}",
            abi_escape_out.diagnostics.diagnostics
        );

        let _ = fs::remove_dir_all(&outside_dir);
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn registry_only_blocks_filesystem_fallback_for_unregistered_modules() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let (_root, contracts, protocols) = load_fixtures();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("hpm_reg_only_{nonce}"));
    fs::create_dir_all(&tmp).unwrap();
    let stray_src = "# unregistered file on disk\n";
    fs::write(tmp.join("unregistered.hcl"), stray_src).unwrap();

    // Compute exact sha256 of the stray file so hash validation alone wouldn't reject it!
    let mut hasher_reg = ProtocolModuleRegistry::load_from_workspace(&workspace_root()).unwrap();
    let stray_sha = hasher_reg
        .register_custom_module("tmp/unregistered_hash.hcl", stray_src)
        .unwrap();

    // Even with a valid SHA-256 AND even if a file existed under contracts/workspace on disk,
    // `ProtocolModuleRegistry::compile_strategy_hcl` uses `ModuleResolutionPolicy::RegistryOnly`
    // and MUST reject any module not explicitly registered in the manifest/registry (`E8001`).
    let strategy = format!(
        r#"
workspace "registry_only_check" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "stray" {{
  source = "protocols/manifest.toml"
  sha256 = "{stray_sha}"
}}
"#
    );
    let outcome = protocols.compile_strategy_hcl(
        "strategies/registry_only_check.hcl",
        &strategy,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        outcome
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E8001),
        "expected E8001 blocking filesystem fallback under RegistryOnly, got: {:#?}",
        outcome.diagnostics.diagnostics
    );

    // Also prove direct `compile_str` with `ModuleResolutionPolicy::RegistryOnly` refuses to read
    // an actual on-disk `.hcl` file under `contracts_dir`!
    let direct_strat = format!(
        r#"
module "stray" {{
  source = "unregistered.hcl"
  sha256 = "{stray_sha}"
}}
"#
    );
    let direct_out = compile_str(
        "direct_reg_only.hcl",
        &direct_strat,
        None,
        &CompileOptions {
            mode: CompileMode::Plan,
            contracts_dir: Some(tmp.clone()),
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            ..CompileOptions::default()
        },
    );
    assert!(
        direct_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E8001),
        "expected direct RegistryOnly compile to reject on-disk unregistered module with E8001, got: {:#?}",
        direct_out.diagnostics.diagnostics
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end R2-M9 declarative custom protocol policy and payable WETH contract_calls parity test"
)]
fn declarative_custom_protocol_policy_and_payable_weth_contract_calls() {
    let (_root, contracts, mut protocols) = load_fixtures();

    let weth_sha = sha_pin(&protocols, "protocols/weth/protocol.hcl");
    let custom_proto_hcl = r#"
protocol "acme_delta_vault" {
  display_name            = "Acme Delta Vault"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = true
}
"#;
    let acme_sha = protocols
        .register_custom_module("protocols/custom/acme_policy.hcl", custom_proto_hcl)
        .unwrap();

    // 1. `R2-M9`: Custom protocol targeting `deposit` under a risk_mandate that allows ONLY
    // `["weth"]` MUST fail with `E5002` — NEVER silently defaulting to `ProtocolId::Weth`!
    let disallowed_custom_strat = format!(
        r#"
workspace "custom_mandate_deny" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "acme" {{
  source = "protocols/custom/acme_policy.hcl"
  sha256 = "{acme_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "acme_share" {{
  chain            = "base"
  address          = "0x3333333333333333333333333333333333333333"
  decimals         = 18
  receipt_standard = "erc4626"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

position "acme_pos" {{
  parent           = position.usdc_root
  chain            = "base"
  protocol         = "acme_delta_vault"
  receipt_standard = "erc4626"
  receipt_asset    = asset.acme_share
  base_currency    = asset.usdc_base
}}

risk_mandate "strict_weth_only" {{
  chains    = ["base"]
  protocols = ["weth"]
}}

deposit "sneaky_custom" {{
  position = position.acme_pos
  protocol = "acme_delta_vault"
  chain    = "base"
  asset    = asset.usdc_base
  amount   = raw(1000000, asset.usdc_base)
}}
"#
    );
    let deny_out = protocols.compile_strategy_hcl(
        "strategies/custom_mandate_deny.hcl",
        &disallowed_custom_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        deny_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E5002),
        "custom protocol NOT in mandate allowlist must fail with E5002 (never default to Weth), got: {:#?}",
        deny_out.diagnostics.diagnostics
    );

    // 2. When `acme_delta_vault` IS allowlisted in `risk_mandate`, declarative `requires_fungible_input`
    // rejects ERC-721 deposits with `E3023`, AND high-level `deposit` on custom protocols without
    // a built-in Rust `ProtocolId` fails closed with `E3004` (guiding authors to typed ABI `call`).
    let custom_nft_deposit = format!(
        r#"
workspace "custom_nft_deny" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "acme" {{
  source = "protocols/custom/acme_policy.hcl"
  sha256 = "{acme_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "nft_receipt" {{
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  receipt_standard = "erc721"
}}

asset "acme_share" {{
  chain            = "base"
  address          = "0x3333333333333333333333333333333333333333"
  decimals         = 18
  receipt_standard = "erc4626"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

position "acme_pos" {{
  parent           = position.usdc_root
  chain            = "base"
  protocol         = "acme_delta_vault"
  receipt_standard = "erc4626"
  receipt_asset    = asset.acme_share
  base_currency    = asset.usdc_base
}}

risk_mandate "allow_acme" {{
  chains    = ["base"]
  protocols = ["acme_delta_vault"]
}}

deposit "bad_nft" {{
  position = position.acme_pos
  protocol = "acme_delta_vault"
  chain    = "base"
  asset    = asset.nft_receipt
  amount   = raw(1, asset.nft_receipt)
}}
"#
    );
    let nft_out = protocols.compile_strategy_hcl(
        "strategies/custom_nft_deny.hcl",
        &custom_nft_deposit,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        nft_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3023),
        "custom protocol with requires_fungible_input=true must reject ERC-721 deposit with E3023, got: {:#?}",
        nft_out.diagnostics.diagnostics
    );

    // 2b. Even with a fungible ERC-20 asset and allowlisted custom protocol, high-level `deposit`
    // MUST fail closed with `E3004` rather than silently falling back to `ProtocolId::Weth`!
    let custom_high_level_deposit = format!(
        r#"
workspace "custom_no_weth_fallback" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "acme" {{
  source = "protocols/custom/acme_policy.hcl"
  sha256 = "{acme_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "acme_share" {{
  chain            = "base"
  address          = "0x3333333333333333333333333333333333333333"
  decimals         = 18
  receipt_standard = "erc4626"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

position "acme_pos" {{
  parent           = position.usdc_root
  chain            = "base"
  protocol         = "acme_delta_vault"
  receipt_standard = "erc4626"
  receipt_asset    = asset.acme_share
  base_currency    = asset.usdc_base
}}

risk_mandate "allow_acme" {{
  chains    = ["base"]
  protocols = ["acme_delta_vault"]
}}

deposit "unsupported_high_level" {{
  position = position.acme_pos
  protocol = "acme_delta_vault"
  chain    = "base"
  asset    = asset.usdc_base
  amount   = raw(1000000, asset.usdc_base)
}}
"#
    );
    let no_fallback_out = protocols.compile_strategy_hcl(
        "strategies/custom_no_weth_fallback.hcl",
        &custom_high_level_deposit,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        no_fallback_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3004),
        "custom protocol high-level deposit must fail closed with E3004 instead of defaulting to Weth, got: {:#?}",
        no_fallback_out.diagnostics.diagnostics
    );

    // 3. `R2-M9`: Real payable `weth.wrap_and_transfer_at` emits BOTH payable `deposit()` AND
    // `transfer(recipient, amount)` with full target, selector, native_value, args, and encoded
    // ABI calldata preserved in `CompiledProgram::contract_calls` AND committed in `ProgramId`!
    let recipient: Address = "0x2222222222222222222222222222222222222222"
        .parse()
        .unwrap();
    let weth_target: Address = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
        .parse()
        .unwrap();
    let recipient_str = recipient.to_checksum(None);
    let weth_target_str = weth_target.to_checksum(None);
    let build_weth_strat = |amount_wei: u128| -> String {
        format!(
            r#"
workspace "weth_wrap_transfer_e2e" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "weth" {{
  source = "protocols/weth/protocol.hcl"
  sha256 = "{weth_sha}"
}}

use "wrap_and_send" {{
  template = "weth.wrap_and_transfer_at"
  params = {{
    chain        = "mainnet"
    weth_address = "{weth_target_str}"
    amount       = {amount_wei}
    recipient    = address("{recipient_str}")
  }}
}}
"#
        )
    };
    let one_eth: u128 = 1_000_000_000_000_000_000;
    let two_eth: u128 = 2_000_000_000_000_000_000;
    let out_one = protocols.compile_strategy_hcl(
        "strategies/weth_1eth.hcl",
        &build_weth_strat(one_eth),
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !out_one.diagnostics.has_errors(),
        "weth.wrap_and_transfer_at (1 ETH) failed: {:#?}",
        out_one.diagnostics.diagnostics
    );
    let prog_one = out_one.program.unwrap();
    assert_eq!(prog_one.contract_calls.len(), 2);

    let dep_call = prog_one.contract_calls.first().unwrap();
    assert_eq!(dep_call.chain, Chain::EthereumMainnet);
    assert_eq!(dep_call.target, weth_target);
    assert_eq!(dep_call.selector, Some([0xd0, 0xe3, 0x0d, 0xb0]));
    assert_eq!(dep_call.native_value, U256::from(one_eth));
    assert_eq!(dep_call.args.len(), 0);
    assert_eq!(
        dep_call.encoded_calldata.as_deref(),
        Some(&[0xd0u8, 0xe3, 0x0d, 0xb0][..])
    );

    let xfer_call = prog_one.contract_calls.get(1).unwrap();
    assert_eq!(xfer_call.chain, Chain::EthereumMainnet);
    assert_eq!(xfer_call.target, weth_target);
    assert_eq!(xfer_call.selector, Some([0xa9, 0x05, 0x9c, 0xbb]));
    assert_eq!(xfer_call.native_value, U256::ZERO);
    assert_eq!(xfer_call.args.len(), 2);
    assert_eq!(
        xfer_call.args.first().unwrap().value,
        CompiledCallArgValue::Address(recipient)
    );
    assert_eq!(
        xfer_call.args.get(1).unwrap().value,
        CompiledCallArgValue::Uint256(U256::from(one_eth))
    );
    let xfer_data = xfer_call.encoded_calldata.as_ref().unwrap();
    assert_eq!(xfer_data.len(), 68);
    assert_eq!(xfer_data.get(0..4), Some(&[0xa9u8, 0x05, 0x9c, 0xbb][..]));
    assert_eq!(xfer_data.get(16..36), Some(recipient.as_slice()));
    assert_eq!(
        xfer_data.get(36..68),
        Some(U256::from(one_eth).to_be_bytes::<32>().as_slice())
    );
    assert_eq!(
        prog_one.total_contract_call_native_value(),
        Some(U256::from(one_eth))
    );
    assert_eq!(
        prog_one.contract_call_for_node(dep_call.node_id),
        Some(dep_call)
    );

    // Changing payable `amount` MUST change `ProgramId` (native value committed in IR)!
    let out_two = protocols.compile_strategy_hcl(
        "strategies/weth_2eth.hcl",
        &build_weth_strat(two_eth),
        &contracts,
        CompileMode::Plan,
    );
    let prog_two = out_two.program.unwrap();
    assert_ne!(
        prog_one.program_id, prog_two.program_id,
        "payable call native_value MUST be committed in ProgramId"
    );

    // 4. Attaching non-zero `value` to a NON-PAYABLE ABI function (`WETH9.transfer`) MUST fail
    // closed with `DiagCode::E3004`!
    let bad_payable_strat = format!(
        r#"
workspace "non_payable_value_reject" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "weth" {{
  source = "protocols/weth/protocol.hcl"
  sha256 = "{weth_sha}"
}}

contract "weth_local" {{
  chain        = "mainnet"
  address      = "{weth_target_str}"
  registry_ref = "weth_eth"
}}

call "illegal_eth_transfer" {{
  chain = "mainnet"
  call  = weth_local::transfer(address("{recipient_str}"), 1000)
  value = 1000
}}
"#
    );
    let bad_payable_out = protocols.compile_strategy_hcl(
        "strategies/bad_payable.hcl",
        &bad_payable_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        bad_payable_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3004),
        "expected E3004 when attaching non-zero native value to non-payable ABI function, got: {:#?}",
        bad_payable_out.diagnostics.diagnostics
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end R3-M8 canonical path enforcement and TOCTOU-free openat O_NOFOLLOW regression test"
)]
fn r3_m8_non_canonical_module_and_abi_paths_and_openat_confinement() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("hpm_r3m8_test_{nonce}"));
    let sub_dir = base.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();

    let leaf_src = r#"
protocol "leaf_canon_proto" {
  display_name            = "Leaf Canon Proto"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["principal"]
  depends_on              = []
  requires_fungible_input = false
}
"#;
    let abi_src = r#"[{"type":"function","name":"deposit","inputs":[],"outputs":[],"stateMutability":"payable"}]"#;
    fs::write(sub_dir.join("leaf.hcl"), leaf_src).unwrap();
    fs::write(sub_dir.join("abi.json"), abi_src).unwrap();

    let mut reg = ProtocolModuleRegistry::load_from_workspace(&workspace_root()).unwrap();
    let leaf_sha = reg
        .register_custom_module("tmp/r3m8_leaf.hcl", leaf_src)
        .unwrap();

    // 1. Canonical path compiles cleanly under AllowFilesystemFallback.
    let canonical_strat = format!(
        r#"
module "leaf" {{
  source = "sub/leaf.hcl"
  sha256 = "{leaf_sha}"
}}

contract "ok_abi" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  abi_file = "sub/abi.json"
}}
"#
    );
    let ok_out = compile_str(
        "canon_ok.hcl",
        &canonical_strat,
        None,
        &CompileOptions {
            mode: CompileMode::Plan,
            contracts_dir: Some(base.clone()),
            module_resolution: ModuleResolutionPolicy::AllowFilesystemFallback,
            ..CompileOptions::default()
        },
    );
    assert!(
        !ok_out.diagnostics.has_errors(),
        "canonical relative module + ABI paths should compile cleanly: {:#?}",
        ok_out.diagnostics.diagnostics
    );

    // 2. Every non-canonical spelling of `sub/leaf.hcl` MUST be rejected BEFORE module caching
    // and digest keying (`E8001`), preventing cache/digest aliasing or diamond bypass.
    for bad_rel in [
        "./sub/leaf.hcl",
        "sub/./leaf.hcl",
        "sub//leaf.hcl",
        "sub/leaf.hcl/",
        "sub\\leaf.hcl",
        "sub/../sub/leaf.hcl",
    ] {
        let escaped = bad_rel.replace('\\', "\\\\");
        let alias_bypass_strat = format!(
            r#"
module "canon" {{
  source  = "sub/leaf.hcl"
  sha256  = "{leaf_sha}"
  fee_bps = 10
}}

module "non_canon" {{
  source  = "{escaped}"
  sha256  = "{leaf_sha}"
  fee_bps = 99
}}
"#
        );
        let out = compile_str(
            "non_canon_mod.hcl",
            &alias_bypass_strat,
            None,
            &CompileOptions {
                mode: CompileMode::Plan,
                contracts_dir: Some(base.clone()),
                module_resolution: ModuleResolutionPolicy::AllowFilesystemFallback,
                ..CompileOptions::default()
            },
        );
        assert!(
            out.diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E8001),
            "non-canonical module path `{bad_rel}` must fail with E8001, got: {:#?}",
            out.diagnostics.diagnostics
        );
        assert!(
            out.program.is_none(),
            "non-canonical module path `{bad_rel}` must never produce a CompiledProgram"
        );
    }

    // 3. Non-canonical `contract.abi_file` paths MUST also fail closed with `E8001`.
    for bad_abi in ["./sub/abi.json", "sub//abi.json", "sub/./abi.json", "sub"] {
        let abi_strat = format!(
            r#"
contract "bad_abi" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  abi_file = "{bad_abi}"
}}
"#
        );
        let out = compile_str(
            "non_canon_abi.hcl",
            &abi_strat,
            None,
            &CompileOptions {
                mode: CompileMode::Plan,
                contracts_dir: Some(base.clone()),
                ..CompileOptions::default()
            },
        );
        assert!(
            out.diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E8001),
            "non-canonical or non-regular abi_file `{bad_abi}` must fail with E8001, got: {:#?}",
            out.diagnostics.diagnostics
        );
    }

    // 4. `ProtocolModuleRegistry::register_custom_module` MUST also reject every non-canonical path.
    for bad_reg_path in [
        "./protocols/a.hcl",
        "protocols/./a.hcl",
        "protocols//a.hcl",
        "protocols/a.hcl/",
        "protocols\\a.hcl",
    ] {
        assert!(
            matches!(
                reg.register_custom_module(bad_reg_path, "# x\n"),
                Err(ProtocolError::ProtocolModuleIo { .. })
            ),
            "expected ProtocolModuleIo for non-canonical path `{bad_reg_path}`"
        );
    }

    // 5. Unix TOCTOU-free `openat` + `O_NOFOLLOW` confinement rejects symlinked root dir,
    // symlinked intermediate dir, and symlinked leaf file for BOTH module & ABI reads!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = std::env::temp_dir().join(format!("hpm_r3m8_outside_{nonce}"));
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.hcl"), leaf_src).unwrap();
        fs::write(outside.join("secret.json"), abi_src).unwrap();

        let linked_root = std::env::temp_dir().join(format!("hpm_r3m8_linked_root_{nonce}"));
        symlink(&base, &linked_root).unwrap();
        symlink(&outside, sub_dir.join("linked_dir")).unwrap();
        symlink(outside.join("secret.hcl"), sub_dir.join("linked_leaf.hcl")).unwrap();
        symlink(outside.join("secret.json"), sub_dir.join("linked_abi.json")).unwrap();

        // Symlinked root dir rejected by `openat(CWD, root, O_NOFOLLOW)`.
        let root_link_out = compile_str(
            "symlink_root.hcl",
            &canonical_strat,
            None,
            &CompileOptions {
                mode: CompileMode::Plan,
                contracts_dir: Some(linked_root.clone()),
                module_resolution: ModuleResolutionPolicy::AllowFilesystemFallback,
                ..CompileOptions::default()
            },
        );
        assert!(
            root_link_out
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E8001),
            "symlinked base directory must be rejected with E8001, got: {:#?}",
            root_link_out.diagnostics.diagnostics
        );
        assert!(matches!(
            ProtocolModuleRegistry::load_from_workspace(&linked_root),
            Err(ProtocolError::ProtocolModuleIo { .. })
        ));

        // Symlinked intermediate dir AND symlinked leaf rejected by `openat(&dir_fd, seg, O_NOFOLLOW)`.
        for evil_mod in ["sub/linked_dir/secret.hcl", "sub/linked_leaf.hcl", "sub"] {
            let strat = format!(
                r#"
module "evil" {{
  source = "{evil_mod}"
  sha256 = "{leaf_sha}"
}}
"#
            );
            let out = compile_str(
                "evil_openat.hcl",
                &strat,
                None,
                &CompileOptions {
                    mode: CompileMode::Plan,
                    contracts_dir: Some(base.clone()),
                    module_resolution: ModuleResolutionPolicy::AllowFilesystemFallback,
                    ..CompileOptions::default()
                },
            );
            assert!(
                out.diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagCode::E8001),
                "confined openat must reject `{evil_mod}` with E8001, got: {:#?}",
                out.diagnostics.diagnostics
            );
        }

        for evil_abi in ["sub/linked_dir/secret.json", "sub/linked_abi.json"] {
            let strat = format!(
                r#"
contract "evil_abi" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  abi_file = "{evil_abi}"
}}
"#
            );
            let out = compile_str(
                "evil_openat_abi.hcl",
                &strat,
                None,
                &CompileOptions {
                    mode: CompileMode::Plan,
                    contracts_dir: Some(base.clone()),
                    ..CompileOptions::default()
                },
            );
            assert!(
                out.diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagCode::E8001),
                "confined openat must reject ABI `{evil_abi}` with E8001, got: {:#?}",
                out.diagnostics.diagnostics
            );
        }

        let _ = fs::remove_file(&linked_root);
        let _ = fs::remove_dir_all(&outside);
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end R3-M9 explicit action protocol conflict rejection across deposit, update, withdraw, and claim"
)]
fn r3_m9_explicit_action_protocol_conflict_rejected_before_mandate() {
    let (_root, contracts, mut protocols) = load_fixtures();
    let pendle_sha = sha_pin(&protocols, "protocols/pendle_v4/protocol.hcl");
    let custom_proto_hcl = r#"
protocol "acme_delta_vault" {
  display_name            = "Acme Delta Vault"
  version                 = "1.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield"]
  depends_on              = []
  requires_fungible_input = true
}
"#;
    let acme_sha = protocols
        .register_custom_module("protocols/custom/acme_r3m9.hcl", custom_proto_hcl)
        .unwrap();

    let header = format!(
        r#"
workspace "r3m9_conflict_check" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "acme" {{
  source = "protocols/custom/acme_r3m9.hcl"
  sha256 = "{acme_sha}"
}}

module "pendle" {{
  source = "protocols/pendle_v4/protocol.hcl"
  sha256 = "{pendle_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "acme_share" {{
  chain            = "base"
  address          = "0x3333333333333333333333333333333333333333"
  decimals         = 18
  receipt_standard = "erc4626"
}}

asset "pt_asset" {{
  chain            = "base"
  address          = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

position "acme_pos" {{
  parent           = position.usdc_root
  chain            = "base"
  protocol         = "acme_delta_vault"
  receipt_standard = "erc4626"
  receipt_asset    = asset.acme_share
  base_currency    = asset.usdc_base
}}

position "pendle_pos" {{
  parent           = position.usdc_root
  chain            = "base"
  protocol         = "pendle_v4"
  receipt_standard = "erc20"
  receipt_asset    = asset.pt_asset
  base_currency    = asset.usdc_base
}}

risk_mandate "strict_weth_only" {{
  chains    = ["base"]
  protocols = ["weth"]
}}
"#
    );

    // 1. ALL FOUR action verbs (`deposit`, `update`, `withdraw`, `claim`) MUST reject an explicit
    // `protocol = "weth"` that conflicts with `position.acme_pos` (`acme_delta_vault`) or
    // `position.pendle_pos` (`pendle_v4`) BEFORE mandate checks or target lowering (`E3004`)!
    let conflicting_actions = [
        (
            "deposit_acme_spoof_weth",
            r#"
deposit "spoof_weth" {
  position = position.acme_pos
  protocol = "weth"
  chain    = "base"
  asset    = asset.usdc_base
  amount   = raw(1000000, asset.usdc_base)
}
"#,
        ),
        (
            "update_acme_spoof_weth",
            r#"
update "spoof_weth" {
  position = position.acme_pos
  protocol = "weth"
}
"#,
        ),
        (
            "withdraw_acme_spoof_weth",
            r#"
withdraw "spoof_weth" {
  position = position.acme_pos
  protocol = "weth"
  shares   = raw(1000000, asset.acme_share)
}
"#,
        ),
        (
            "claim_acme_spoof_weth",
            r#"
claim "spoof_weth" {
  position     = position.acme_pos
  protocol     = "weth"
  reward_asset = asset.usdc_base
}
"#,
        ),
        (
            "deposit_pendle_spoof_weth",
            r#"
deposit "spoof_pendle_as_weth" {
  position = position.pendle_pos
  protocol = "weth"
  chain    = "base"
  asset    = asset.usdc_base
  amount   = raw(1000000, asset.usdc_base)
}
"#,
        ),
        (
            "deposit_chain_conflict",
            r#"
deposit "wrong_chain_override" {
  position = position.pendle_pos
  protocol = "pendle_v4"
  chain    = "mainnet"
  asset    = asset.usdc_base
  amount   = raw(1000000, asset.usdc_base)
}
"#,
        ),
    ];

    for (label, body) in conflicting_actions {
        let strat = format!("{header}\n{body}");
        let outcome = protocols.compile_strategy_hcl(
            &format!("strategies/{label}.hcl"),
            &strat,
            &contracts,
            CompileMode::Plan,
        );
        assert!(
            outcome.program.is_none(),
            "conflicting action `{label}` MUST fail closed and never emit a CompiledProgram"
        );
        assert!(
            outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E3004),
            "conflicting action `{label}` must emit E3004 before mandate/lowering, got: {:#?}",
            outcome.diagnostics.diagnostics
        );
    }

    // 2. Positive control: matching `protocol = "pendle_v4"` + matching `chain = "base"` compiles
    // cleanly when `pendle_v4` is allowlisted in `risk_mandate`.
    let matching_strat = format!(
        r#"
workspace "r3m9_matching_ok" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}}

module "pendle" {{
  source = "protocols/pendle_v4/protocol.hcl"
  sha256 = "{pendle_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "pt_asset" {{
  chain            = "base"
  address          = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "usdc_root" {{
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
}}

position "pendle_pos" {{
  parent           = position.usdc_root
  chain            = "base"
  protocol         = "pendle_v4"
  receipt_standard = "erc20"
  receipt_asset    = asset.pt_asset
  base_currency    = asset.usdc_base
}}

risk_mandate "allow_pendle" {{
  chains    = ["base"]
  protocols = ["pendle_v4"]
}}

deposit "enter_ok" {{
  position = position.pendle_pos
  protocol = "pendle_v4"
  chain    = "base"
  asset    = asset.usdc_base
  amount   = raw(1000000, asset.usdc_base)
}}
"#
    );
    let ok_out = protocols.compile_strategy_hcl(
        "strategies/r3m9_matching_ok.hcl",
        &matching_strat,
        &contracts,
        CompileMode::Plan,
    );
    assert!(
        !ok_out.diagnostics.has_errors(),
        "matching explicit action protocol + chain must compile cleanly: {:#?}",
        ok_out.diagnostics.diagnostics
    );
}

fn setup_lazy_tamper_workspace() -> Result<(PathBuf, String, String), std::io::Error> {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let root = workspace_root();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = std::env::temp_dir().join(format!("hpm_lazy_tamper_e2e_{nonce}"));

    let tmp_contracts = tmp.join("contracts");
    let src_contracts = root.join("contracts");
    fs::create_dir_all(tmp_contracts.join("abis/standards"))?;
    fs::create_dir_all(tmp_contracts.join("abis/weth"))?;
    fs::copy(
        src_contracts.join("manifest.json"),
        tmp_contracts.join("manifest.json"),
    )?;
    let erc20_raw = fs::read_to_string(src_contracts.join("abis/standards/ERC20.json"))?;
    // Tamper 1 byte inside ERC20.json (valid JSON whitespace still breaks SHA-256 pin).
    fs::write(
        tmp_contracts.join("abis/standards/ERC20.json"),
        format!("{erc20_raw} "),
    )?;
    fs::copy(
        src_contracts.join("abis/weth/WETH9.json"),
        tmp_contracts.join("abis/weth/WETH9.json"),
    )?;

    fs::create_dir_all(tmp.join("protocols"))?;
    let ok_mod_src = "# intact module\n";
    let ok_sha = hpm_protocols::hcl_modules::sha256_hex(ok_mod_src.as_bytes());
    let tampered_orig_src = "# tampered module\n";
    let tampered_sha = hpm_protocols::hcl_modules::sha256_hex(tampered_orig_src.as_bytes());
    fs::write(tmp.join("protocols/ok.hcl"), ok_mod_src)?;
    fs::write(
        tmp.join("protocols/tampered.hcl"),
        "# attacker modified bytes\n",
    )?;
    fs::write(
        tmp.join("protocols/manifest.toml"),
        format!(
            r#"schema_version = "1.0.0"
hash_algorithm = "sha256"

[[modules]]
id = "mod_ok"
kind = "protocol"
path = "protocols/ok.hcl"
version = "1.0.0"
sha256 = "{ok_sha}"
depends_on = []
protocols = []

[[modules]]
id = "mod_tampered"
kind = "protocol"
path = "protocols/tampered.hcl"
version = "1.0.0"
sha256 = "{tampered_sha}"
depends_on = []
protocols = []
"#
        ),
    )?;

    Ok((tmp, ok_sha, tampered_sha))
}

#[test]
fn lazy_boot_hard_fails_before_execution_on_tampered_referenced_abi_or_module() {
    let (tmp, ok_sha, tampered_sha) = setup_lazy_tamper_workspace().unwrap();
    let lazy_contracts = ContractRegistry::load_from_dir(&tmp.join("contracts")).unwrap();
    let lazy_protocols = ProtocolModuleRegistry::load_from_workspace(&tmp).unwrap();

    // A. Tampered referenced ABI (`abis/standards/ERC20.json`) hard-fails with E3001.
    let erc20_contract = lazy_contracts
        .iter_contracts()
        .find(|c| c.abi_path == "abis/standards/ERC20.json")
        .expect("manifest must contain a contract using abis/standards/ERC20.json");
    let erc20_chain = Chain::from_chain_id(erc20_contract.chain_id.0).unwrap();
    let strat_ref_tampered_abi = format!(
        "workspace \"tampered_abi_ref\" {{\n  schema_version = \"1.0.0\"\n  default_backend = \"weiroll\"\n}}\ncontract \"erc20_target\" {{\n  chain = \"{}\"\n  address = \"{}\"\n  registry_ref = \"{}\"\n}}\n",
        erc20_chain.slug(),
        erc20_contract.address.to_checksum(None),
        erc20_contract.id.as_str(),
    );
    let abi_outcome = lazy_protocols.compile_strategy_hcl(
        "strategies/tampered_abi_ref.hcl",
        &strat_ref_tampered_abi,
        &lazy_contracts,
        CompileMode::Plan,
    );
    assert!(
        abi_outcome.diagnostics.has_errors()
            && abi_outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E3001),
        "tampered referenced ABI must hard-fail compilation with E3001: {:#?}",
        abi_outcome.diagnostics.diagnostics
    );

    // B. Tampered referenced HCL module hard-fails compilation with E8001.
    let strat_ref_tampered_mod = format!(
        "workspace \"tampered_mod_ref\" {{\n  schema_version = \"1.0.0\"\n  default_backend = \"weiroll\"\n}}\nmodule \"evil\" {{\n  source = \"protocols/tampered.hcl\"\n  sha256 = \"sha256:{tampered_sha}\"\n}}\n"
    );
    let mod_outcome = lazy_protocols.compile_strategy_hcl(
        "strategies/tampered_mod_ref.hcl",
        &strat_ref_tampered_mod,
        &lazy_contracts,
        CompileMode::Plan,
    );
    assert!(
        mod_outcome.diagnostics.has_errors()
            && mod_outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E8001),
        "tampered referenced HCL module must hard-fail compilation with E8001: {:#?}",
        mod_outcome.diagnostics.diagnostics
    );
    assert!(matches!(
        lazy_protocols.try_module_source("protocols/tampered.hcl"),
        Err(ProtocolError::ProtocolModuleHashMismatch { .. })
    ));

    // C. Strategy referencing only intact ABI & module compiles cleanly while eager gates fail.
    let strat_clean_only = format!(
        "workspace \"clean_only\" {{\n  schema_version = \"1.0.0\"\n  default_backend = \"weiroll\"\n}}\nmodule \"ok\" {{\n  source = \"protocols/ok.hcl\"\n  sha256 = \"sha256:{ok_sha}\"\n}}\ncontract \"weth\" {{\n  chain = \"base\"\n  address = \"0x4200000000000000000000000000000000000006\"\n  registry_ref = \"weth_base\"\n}}\n"
    );
    let clean_outcome = lazy_protocols.compile_strategy_hcl(
        "strategies/clean_only.hcl",
        &strat_clean_only,
        &lazy_contracts,
        CompileMode::Check,
    );
    assert!(
        !clean_outcome.diagnostics.has_errors(),
        "intact strategy should compile cleanly: {:#?}",
        clean_outcome.diagnostics.diagnostics
    );
    assert!(lazy_contracts.verify_all().is_err());
    assert!(ProtocolModuleRegistry::load_from_workspace_verified(&tmp).is_err());
    assert!(lazy_protocols.verify_all_modules(&lazy_contracts).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

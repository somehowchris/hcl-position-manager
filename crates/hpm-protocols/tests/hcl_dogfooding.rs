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

use hpm_domain::{Chain, DiagCode, ProtocolId, ReceiptStandard};
use hpm_execution_ir::IrOp;
use hpm_hcl::{CompileMode, CompiledPosition, CompiledProgram};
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
    assert_eq!(protocols.len(), 35);

    let summary = protocols.verify_all_modules(&contracts).unwrap();
    assert_eq!(summary.modules_verified, 35);
    assert_eq!(summary.archetypes_verified, 13);
    assert_eq!(summary.protocol_modules_verified, 21);
    assert_eq!(summary.catalog_modules_verified, 1);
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

# Real verified WETH9.deposit() call emitted directly from the HCL module!
use "wrap_eth" {{
  template = "weth.wrap_base"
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

    // SSA IR contains verified WETH9.deposit() call (0xd0e30db0) + CLM deposit + Pendle PT deposit!
    let has_weth_deposit_selector = program.ir.graph.nodes().iter().any(|node| {
        matches!(
            &node.op,
            IrOp::ContractCall {
                selector: Some([0xd0, 0xe3, 0x0d, 0xb0]),
                ..
            }
        )
    });
    assert!(
        has_weth_deposit_selector,
        "expected lowered SSA ProgramIr to contain WETH9.deposit() selector 0xd0e30db0"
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
workspace "diamond_order_a" {{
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
}}

use "exp" {{
  template = "pendle.read_market_expiry"
}}
"#
    );

    // Order B: `weth` first, then `pendle` second!
    let strat_weth_then_pendle = format!(
        r#"
workspace "diamond_order_b" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

module "weth" {{
  source = "protocols/weth/protocol.hcl"
  sha256 = "{weth_sha}"
}}

module "pendle" {{
  source = "protocols/pendle_v4/protocol.hcl"
  sha256 = "{pendle_sha}"
}}

use "wrap" {{
  template = "weth.wrap_base"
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

    // Both orders produce the exact same verified contract calls (`WETH9.deposit` + `expiry()`)!
    let prog_a = out_a.program.unwrap();
    let prog_b = out_b.program.unwrap();
    assert_eq!(prog_a.ir.graph.nodes().len(), prog_b.ir.graph.nodes().len());
    assert_eq!(prog_a.protocols.len(), prog_b.protocols.len());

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

    // 1. Tampered SHA-256 on disk MUST fail with `ProtocolModuleHashMismatch`.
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
    assert!(matches!(
        ProtocolModuleRegistry::load_from_workspace(&base),
        Err(ProtocolError::ProtocolModuleHashMismatch { .. })
    ));

    // 2. Valid SHA-256s with a 2-node dependency cycle (a <-> b) MUST fail with `ProtocolModuleCycle`.
    let a_bytes = b"# a\n";
    let b_bytes = b"# b\n";
    fs::write(proto_dir.join("a.hcl"), a_bytes).unwrap();
    fs::write(proto_dir.join("b.hcl"), b_bytes).unwrap();
    // Compute exact sha256 digests directly via the manifest loader helper check:
    // sha256("# a\n") and sha256("# b\n"):
    let mut temp_reg = ProtocolModuleRegistry::load_from_workspace(&workspace_root()).unwrap();
    let sha_a = temp_reg
        .register_custom_module("tmp/a.hcl", "# a\n")
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let sha_b = temp_reg
        .register_custom_module("tmp/b.hcl", "# b\n")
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

    let _ = fs::remove_dir_all(&base);
}

//! Comprehensive integration & qualification tests for `hpm-hcl`:
//! - Multi-block CST error recovery (`HCL-001`, >=2 independent errors in one pass)
//! - Pure Stage-0 evaluator & exact decimal `U256` scaling (`hpm-kernel`, zero `rhai`, zero floats)
//! - Parameterized `template` / SHA-256 `module` expansion, cycles, and depth bounds
//! - 3-mode contract resolution (`JsonAbi`, `RawBytecode`, `VerifiedHash` against `contracts/manifest.toml`)
//! - Static ABI selector/overload resolution & 6-kind `ProxyVerificationMode`
//! - `FC-04` economic units (`E3020`) & receipt standards (`E3023` ERC-721 vs ERC-20 wrapper)
//! - Closed availability lattice (`Const`, `Snapshot`, `InTx`, `AfterReceipt` -> `E4002`/`E4003`/`E4005`/`E4007`)
//! - End-to-end 4-layer nested position SSA lowering & deterministic BLAKE3 `ProgramId`
//! - Zero-`dyn` `miette` rendering & UTF-8 fuzz resilience (`proptest`)

use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use alloy_primitives::U256;
use hpm_domain::{
    BoundaryId, ContractId, DependencyKind, DiagCode, ExecutionTarget, FileId, ReceiptStandard,
    Severity, SourceFile,
};
use hpm_execution_ir::{DebtDirection, EntitlementEffect, IrOp, IrType};
use hpm_hcl::{
    CompileMode, CompileOptions, ContractSource, DecimalParseError, ExternalQuotePolicy,
    RenderTheme, compile_bytes, compile_source, compile_str, parse_decimal_to_u256, parse_raw_u256,
    parse_source, render_envelope,
};
use hpm_registry::{ContractRegistry, ManifestFile, ProxyVerificationMode};
use proptest::prelude::{ProptestConfig, TestCaseError, proptest};
use sha2::{Digest, Sha256};

const WETH_MAINNET: &str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
const WSTETH_MAINNET: &str = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0";
const WETH_BASE: &str = "0x4200000000000000000000000000000000000006";
const WSTETH_BASE: &str = "0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452";
const USDC_MAINNET: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const OWNER_EOA: &str = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const BEEFY_CLM_TOKEN: &str = "0x2222222222222222222222222222222222222222";
const PENDLE_LP_TOKEN: &str = "0x1111111111111111111111111111111111111111";
const AERO_NFPM: &str = "0x827922686190790b37229fd06084350E74485b72";

type TestResult = Result<(), String>;

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(format!($($arg)+));
        }
    };
}

macro_rules! ensure_eq {
    ($left:expr, $right:expr, $($arg:tt)+) => {
        if $left != $right {
            return Err(format!("{} (left={:?}, right={:?})", format!($($arg)+), $left, $right));
        }
    };
}

macro_rules! ensure_ne {
    ($left:expr, $right:expr, $($arg:tt)+) => {
        if $left == $right {
            return Err(format!("{} (both={:?})", format!($($arg)+), $left));
        }
    };
}

fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts")
}

fn load_real_registry() -> Result<&'static ContractRegistry, String> {
    const SUITE_CONTRACT_IDS: [&str; 2] = ["weth_eth", "aerodrome_v2_pool_impl_base"];
    static REGISTRY: OnceLock<Result<ContractRegistry, String>> = OnceLock::new();
    REGISTRY
        .get_or_init(|| {
            let dir = contracts_dir();
            let raw = std::fs::read_to_string(dir.join("manifest.toml"))
                .map_err(|e| format!("failed to read contracts/manifest.toml: {e}"))?;
            let mut manifest = ManifestFile::from_toml_str(&raw)
                .map_err(|e| format!("failed to parse contracts/manifest.toml: {e}"))?;
            manifest
                .contracts
                .retain(|entry| SUITE_CONTRACT_IDS.contains(&entry.id.as_str()));
            ContractRegistry::from_manifest(&dir, &manifest)
                .map_err(|e| format!("failed to load filtered contracts/manifest.toml: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn make_source(name: &str, text: String) -> Result<SourceFile, String> {
    SourceFile::new(FileId(0), name, text).map_err(|e| format!("SourceFile::new failed: {e}"))
}

// ============================================================================
// 1. Multi-Block Parser Error Recovery & miette Diagnostics (`HCL-001`)
// ============================================================================

#[test]
fn multi_block_recovery_reports_e1002_and_e0102_in_one_pass() -> TestResult {
    let hcl = format!(
        r#"
asset "usdc" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}

contract "vault" {{
  chain   = "mainnet"
  address = "{WETH_MAINNET}"
  abi_url = "https://example.invalid/abi.json"
  abi_json = "[]"
}}

deposit "d1" {{
  chain  = "mainnet"
  asset  = asset.usdc
  amount = 1000000000000000000000
}}
"#
    );

    let source = make_source("strategy.hcl", hcl)?;
    let outcome = compile_source(&source, None, &CompileOptions::default());
    ensure!(
        outcome.program.is_none(),
        "malformed HCL must fail compilation"
    );

    let codes: Vec<DiagCode> = outcome
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    ensure!(
        codes.contains(&DiagCode::E1002),
        "expected E1002 unknown attribute on contract, got {codes:?}"
    );
    ensure!(
        codes.contains(&DiagCode::E0102),
        "expected E0102 oversized integer on deposit, got {codes:?}"
    );
    ensure!(
        outcome.diagnostics.diagnostics.len() >= 2,
        "must report >=2 independent errors in one pass"
    );

    // Verify canonical sorting by (file_id, start, end, code).
    let spans: Vec<u32> = outcome
        .diagnostics
        .diagnostics
        .iter()
        .filter_map(|d| d.primary_span.map(|s| s.start))
        .collect();
    let mut sorted_spans = spans.clone();
    sorted_spans.sort_unstable();
    ensure_eq!(
        spans,
        sorted_spans,
        "diagnostics must be sorted canonically by source span"
    );

    // Verify rich miette rendering contains BOTH error codes and source snippets.
    let rendered = render_envelope(&outcome.diagnostics, &source, RenderTheme::UnicodeNoColor);
    ensure!(
        rendered.contains("E1002"),
        "miette output must render E1002:\n{rendered}"
    );
    ensure!(
        rendered.contains("E0102"),
        "miette output must render E0102:\n{rendered}"
    );
    ensure!(
        rendered.contains("abi_url"),
        "miette output must show contract snippet:\n{rendered}"
    );
    ensure!(
        rendered.contains("1000000000000000000000"),
        "miette output must show oversized literal snippet:\n{rendered}"
    );
    Ok(())
}

#[test]
fn parser_recovers_across_multiple_syntax_errors_and_multibyte_utf8() -> TestResult {
    let hcl = format!(
        r#"
# Comment with multibyte UTF-8: café 🚀 ΞETH
asset "broken_one" {{
  chain =
}}

asset "valid_weth" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}

deposit "broken_two" {{
  = 123
}}
"#
    );

    let source = make_source("unicode_recovery.hcl", hcl)?;
    let parsed = parse_source(&source);
    let syntax_errs: Vec<_> = parsed
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagCode::E0001)
        .collect();
    ensure!(
        syntax_errs.len() >= 2,
        "expected >=2 independent E0001 syntax errors recovered in one pass, got {syntax_errs:?}"
    );
    ensure_eq!(
        parsed.arena.top_blocks.len(),
        1,
        "valid middle block must still be preserved in AstArena"
    );

    // Rendering multibyte UTF-8 spans with miette must NEVER panic.
    let rendered = render_envelope(&parsed.diagnostics, &source, RenderTheme::AsciiNoColor);
    ensure!(
        rendered.contains("E0001"),
        "expected rendered E0001:\n{rendered}"
    );
    Ok(())
}

#[test]
fn invalid_utf8_bytes_emit_e8003() {
    let invalid_utf8 = &[0xff, 0xfe, 0x00, 0x80];
    let out = compile_bytes("bad.hcl", invalid_utf8, None, &CompileOptions::default());
    assert!(out.program.is_none());
    assert_eq!(
        out.diagnostics.diagnostics.first().map(|d| d.code),
        Some(DiagCode::E8003)
    );
}

// ============================================================================
// 2. Pure Stage-0 Evaluator, Exact Decimal U256 Scaling & Templating
// ============================================================================

#[test]
fn exact_decimal_and_raw_u256_scaling_without_floats() {
    assert_eq!(
        parse_decimal_to_u256("1.5", 18),
        Ok(U256::from(1_500_000_000_000_000_000u128))
    );
    assert_eq!(parse_decimal_to_u256("0.000001", 6), Ok(U256::from(1u64)));
    assert_eq!(
        parse_decimal_to_u256("1000", 6),
        Ok(U256::from(1_000_000_000u64))
    );
    assert!(matches!(
        parse_decimal_to_u256("1.1234567", 6),
        Err(DecimalParseError::ExcessPrecision {
            actual_places: 7,
            max_decimals: 6,
            ..
        })
    ));
    assert!(matches!(
        parse_decimal_to_u256("-1.0", 18),
        Err(DecimalParseError::Negative(_))
    ));
    assert_eq!(
        parse_raw_u256("1000000000000000000000"),
        Ok(U256::from(1_000_000_000_000_000_000_000u128))
    );
    assert_eq!(
        parse_raw_u256("0x14d1120d7b160000"),
        Ok(U256::from(1_500_000_000_000_000_000u128))
    );
}

#[test]
fn pure_evaluator_rejects_floats_and_computes_hpm_kernel_math() {
    let float_hcl = format!(
        r#"
asset "weth" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
locals {{
  bad = 1.5
}}
"#
    );
    let out = compile_str("float.hcl", float_hcl, None, &CompileOptions::default());
    assert!(
        out.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E0104),
        "floating-point literal must trigger E0104"
    );

    let good_hcl = format!(
        r#"
portfolio "pure_math_demo" {{
  default_backend = "weiroll"
  base_currency   = asset.weth_mainnet
  owner           = "{OWNER_EOA}"
}}
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}

var "deploy_amt" {{
  type    = "quantity<asset.weth_mainnet>"
  default = units("10.0001", asset.weth_mainnet)
}}
var "split_enabled" {{
  type    = "bool"
  default = true
}}

locals {{
  down_slice = mul_div_down(var.deploy_amt, 1, 3)
  up_slice   = mul_div_up(var.deploy_amt, 1, 3)
  fee_cut    = apply_bps_down(local.down_slice, bps(50))
  chosen     = var.split_enabled ? sub(local.up_slice, local.fee_cut) : var.deploy_amt
  scaled_ids = [for x in [1, 2, 3, 4] : x * 10 if x > 1]
}}

swap "s1" {{
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = local.chosen
  max_slippage_bps = bps(25)
}}
"#
    );

    let ok_out = compile_str("good_math.hcl", good_hcl, None, &CompileOptions::default());
    assert!(
        ok_out.program.is_some(),
        "expected pure math HCL to compile cleanly, got {:?}",
        ok_out.diagnostics.diagnostics
    );
}

#[test]
fn unbound_input_emits_w2005_in_check_and_e2006_in_plan() {
    let hcl = format!(
        r#"
asset "weth" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
input "owner_eoa" {{
  type = "address"
}}
"#
    );

    let check_out = compile_str(
        "unbound.hcl",
        &hcl,
        None,
        &CompileOptions {
            mode: CompileMode::Check,
            ..CompileOptions::default()
        },
    );
    assert!(
        check_out.program.is_some(),
        "Check mode should allow W2005 warnings"
    );
    assert!(
        check_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::W2005 && d.severity == Severity::Warning),
        "expected W2005 warning in Check mode"
    );

    let plan_out = compile_str(
        "unbound.hcl",
        &hcl,
        None,
        &CompileOptions {
            mode: CompileMode::Plan,
            ..CompileOptions::default()
        },
    );
    assert!(
        plan_out.program.is_none(),
        "Plan mode must reject unbound inputs"
    );
    assert!(
        plan_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2006),
        "expected E2006 error in Plan mode"
    );
}

#[test]
fn template_expansion_and_cycle_detection() -> TestResult {
    let tpl_hcl = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
template "stake_pair" {{
  swap "buy_wsteth" {{
    chain     = "mainnet"
    asset_in  = asset.weth_mainnet
    asset_out = asset.wsteth_mainnet
    amount_in = param.amt
  }}
}}
use "tranche_a" {{
  template = "stake_pair"
  amt      = units("2.5", asset.weth_mainnet)
}}
use "tranche_b" {{
  template = "stake_pair"
  amt      = units("3.5", asset.weth_mainnet)
}}
"#
    );
    let tpl_out = compile_str("tpl.hcl", tpl_hcl, None, &CompileOptions::default());
    let prog = tpl_out
        .program
        .ok_or_else(|| format!("template compile failed: {:?}", tpl_out.diagnostics))?;
    let swap_count = prog
        .ir
        .graph
        .nodes()
        .iter()
        .filter(|n| matches!(n.op, IrOp::Swap { .. }))
        .count();
    ensure_eq!(swap_count, 2, "expected 2 expanded swap nodes");

    let cyc_hcl = r#"
template "a" {
  use "b_inst" {
    template = "b"
  }
}
template "b" {
  use "a_inst" {
    template = "a"
  }
}
use "root" {
  template = "a"
}
"#;
    let cyc_out = compile_str("cycle.hcl", cyc_hcl, None, &CompileOptions::default());
    ensure!(cyc_out.program.is_none(), "cyclic template must fail");
    ensure!(
        cyc_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2003),
        "expected E2003 on cyclic templates, got {:?}",
        cyc_out.diagnostics.diagnostics
    );
    Ok(())
}

#[test]
fn module_sha256_pinning_verifies_and_rejects_tampering() {
    let mod_src = format!(
        r#"
asset "usdc_mod" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}
"#
    );
    let digest_hex = format!("0x{}", hex::encode(Sha256::digest(mod_src.as_bytes())));
    let mut modules = BTreeMap::new();
    modules.insert("mods/usdc.hcl".to_owned(), mod_src);

    let ok_mod_hcl = format!(
        r#"
module "usdc_pkg" {{
  source  = "mods/usdc.hcl"
  version = "1.0.0"
  sha256  = "{digest_hex}"
}}
"#
    );
    let ok_mod = compile_str(
        "mod_ok.hcl",
        ok_mod_hcl,
        None,
        &CompileOptions {
            modules: modules.clone(),
            ..CompileOptions::default()
        },
    );
    assert!(
        ok_mod.program.is_some(),
        "matching module sha256 must compile"
    );

    let bad_mod_hcl = r#"
module "usdc_pkg" {
  source  = "mods/usdc.hcl"
  version = "1.0.0"
  sha256  = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
"#;
    let bad_mod = compile_str(
        "mod_bad.hcl",
        bad_mod_hcl,
        None,
        &CompileOptions {
            modules,
            ..CompileOptions::default()
        },
    );
    assert!(bad_mod.program.is_none());
    assert!(
        bad_mod
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2011),
        "mismatched module sha256 must emit E2011"
    );
}

// ============================================================================
// 3. Contract Definitions (Modes A, B, C), ABI Resolution & Proxy Modes
// ============================================================================

fn build_three_mode_contracts_hcl(
    weth_codehash: &str,
    aero_addr: &str,
    aero_codehash: &str,
) -> String {
    format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}

contract "usdc_diamond_demo" {{
  chain      = "mainnet"
  address    = "{USDC_MAINNET}"
  abi_file   = "contracts/abis/standards/ERC20.json"
  abi_sha256 = "0xfe2b039dbbc74093efa0b46b7d1d9826e4db2ba0a3c9f1645b63db218ae16d4a"
  proxy_mode = "eip2535_diamond"
  facet {{
    selector = "0x70a08231"
    address  = "{WETH_MAINNET}"
    codehash = "{weth_codehash}"
  }}
}}

contract "custom_helper" {{
  chain            = "base"
  address          = "{BEEFY_CLM_TOKEN}"
  runtime_bytecode = "0x608060405200"
  signatures = [
    "sweep(address token, address to, uint256 minOut) returns (uint256)",
    "sweep(address token, uint256 minOut) returns (uint256)",
  ]
}}

contract "weth9_mainnet" {{
  chain         = "mainnet"
  address       = "{WETH_MAINNET}"
  verified_hash = "keccak256:{weth_codehash}"
  registry_ref  = "weth_eth"
}}

contract "aero_pool_clone" {{
  chain         = "base"
  address       = "{aero_addr}"
  verified_hash = "keccak256:{aero_codehash}"
  registry_ref  = "aerodrome_v2_pool_impl_base"
}}

read "weth_bal" {{
  chain = "mainnet"
  call  = weth9_mainnet::balanceOf(address("{OWNER_EOA}"))
}}

call "invoke_overload_3" {{
  call = custom_helper::sweep(address("{WETH_BASE}"), address("{OWNER_EOA}"), units("1.0", asset.weth_mainnet))
}}
"#
    )
}

#[test]
fn all_three_contract_modes_abi_overload_and_proxy_verification() -> TestResult {
    let registry = load_real_registry()?;
    let weth_id = ContractId::new("weth_eth").map_err(|e| e.to_string())?;
    let weth_entry = registry
        .get_by_id(&weth_id)
        .ok_or_else(|| "weth_eth missing from manifest".to_owned())?;
    let aero_id = ContractId::new("aerodrome_v2_pool_impl_base").map_err(|e| e.to_string())?;
    let aero_clone = registry
        .get_by_id(&aero_id)
        .ok_or_else(|| "aerodrome_v2_pool_impl_base missing from manifest".to_owned())?;

    let hcl = build_three_mode_contracts_hcl(
        &weth_entry.codehash.to_string(),
        &aero_clone.address.to_checksum(None),
        &aero_clone.codehash.to_string(),
    );

    let opts = CompileOptions {
        contracts_dir: Some(contracts_dir()),
        ..CompileOptions::default()
    };
    let out = compile_str("contracts_all_modes.hcl", hcl, Some(registry), &opts);
    let prog = out
        .program
        .ok_or_else(|| format!("all 3 contract modes failed: {:?}", out.diagnostics))?;

    ensure!(
        matches!(
            prog.contracts.get("usdc_diamond_demo").map(|c| &c.proxy_mode),
            Some(ProxyVerificationMode::Eip2535Diamond { selector_facets }) if selector_facets.len() == 1
        ),
        "expected Eip2535Diamond proxy mode with 1 facet"
    );
    ensure!(
        matches!(
            prog.contracts.get("custom_helper").map(|c| &c.source),
            Some(ContractSource::RawBytecode { .. })
        ),
        "expected RawBytecode contract source"
    );
    ensure!(
        matches!(
            prog.contracts.get("weth9_mainnet").map(|c| &c.source),
            Some(ContractSource::VerifiedHash { .. })
        ),
        "expected VerifiedHash contract source"
    );
    ensure!(
        matches!(
            prog.contracts.get("aero_pool_clone").map(|c| &c.proxy_mode),
            Some(ProxyVerificationMode::Eip1167Clone { .. })
        ),
        "expected Eip1167Clone proxy mode"
    );

    let read_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| matches!(n.op, IrOp::OffchainRead { .. }))
        .ok_or_else(|| "OffchainRead node not emitted".to_owned())?;
    ensure!(
        matches!(
            read_node.op,
            IrOp::OffchainRead {
                selector: [0x70, 0xa0, 0x82, 0x31],
                ..
            }
        ),
        "expected balanceOf selector 0x70a08231, got {:?}",
        read_node.op
    );
    Ok(())
}

#[test]
fn contract_security_guards_reject_selfdestruct_non_view_read_bad_eip55_and_string_call() {
    let sd_hcl = format!(
        r#"
contract "metamorphic_trap" {{
  chain            = "base"
  address          = "{BEEFY_CLM_TOKEN}"
  runtime_bytecode = "0x6000ff"
}}
"#
    );
    let sd_out = compile_str("sd.hcl", sd_hcl, None, &CompileOptions::default());
    assert!(
        sd_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3033),
        "SELFDESTRUCT bytecode must emit E3033"
    );

    let bad_calls_hcl = format!(
        r#"
asset "bad_checksum" {{
  chain    = "mainnet"
  address  = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
  decimals = 18
}}

contract "erc20_inline" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  abi_json = "[{{\"type\":\"function\",\"name\":\"transfer\",\"inputs\":[{{\"name\":\"to\",\"type\":\"address\"}},{{\"name\":\"amount\",\"type\":\"uint256\"}}],\"outputs\":[{{\"name\":\"\",\"type\":\"bool\"}}],\"stateMutability\":\"nonpayable\"}}]"
}}

read "illegal_write_in_read" {{
  chain = "mainnet"
  call  = erc20_inline::transfer(address("{OWNER_EOA}"), 100)
}}

call "legacy_string_call" {{
  call = "erc20_inline.transfer"
}}
"#
    );
    let out = compile_str(
        "guards.hcl",
        bad_calls_hcl,
        None,
        &CompileOptions::default(),
    );
    let codes: Vec<DiagCode> = out.diagnostics.diagnostics.iter().map(|d| d.code).collect();
    assert!(
        codes.contains(&DiagCode::E3013),
        "bad EIP-55 casing must emit E3013: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E3006),
        "non-view in read must emit E3006: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E1104),
        "string call must emit E1104: {codes:?}"
    );
}

// ============================================================================
// 4. FC-04 Economic Units (E3020) & Receipt Standard Boundary (E3023)
// ============================================================================

#[test]
fn fc04_rejects_base_weth_in_mainnet_weth_slot_with_e3020() {
    let hcl = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}

swap "wrong_chain_asset" {{
  chain     = "mainnet"
  asset_in  = asset.weth_mainnet
  asset_out = asset.wsteth_mainnet
  amount_in = units("1.0", asset.weth_base)
}}
"#
    );

    let out = compile_str(
        "fc04_chain_mismatch.hcl",
        hcl,
        None,
        &CompileOptions::default(),
    );
    assert!(out.program.is_none());
    assert!(
        out.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3020),
        "passing Base WETH into Mainnet WETH slot MUST fail with E3020, got {:?}",
        out.diagnostics.diagnostics
    );
}

#[test]
fn fc04_rejects_raw_aerodrome_erc721_into_pendle_sy_with_e3023() {
    let bad_hcl = format!(
        r#"
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
asset "aero_nft_asset" {{
  chain            = "base"
  address          = "{AERO_NFPM}"
  decimals         = 0
  receipt_standard = "erc721"
}}
asset "pendle_lp_base" {{
  chain    = "base"
  address  = "{PENDLE_LP_TOKEN}"
  decimals = 18
}}

position "aero_nft" {{
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "aerodrome_slipstream"
  base_currency    = asset.weth_base
  layer_kind       = "clmm_nft"
  receipt_standard = "erc721"
  receipt_asset    = asset.aero_nft_asset
}}

position "pendle_bad" {{
  parent           = position.aero_nft
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "pendle_v2"
  base_currency    = asset.weth_base
  layer_kind       = "yield_tokenization"
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_lp_base
}}

deposit "mint_aero" {{
  position = position.aero_nft
  assets   = {{ (asset.weth_base) = units("1.0", asset.weth_base) }}
}}

deposit "enter_pendle_bad" {{
  position = position.pendle_bad
  assets   = {{ (position.aero_nft.receipt) = deposit.mint_aero.outputs.position_token_id }}
}}
"#
    );

    let bad_out = compile_str(
        "fc04_erc721_pendle.hcl",
        bad_hcl,
        None,
        &CompileOptions::default(),
    );
    assert!(bad_out.program.is_none());
    let e3023_count = bad_out
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagCode::E3023)
        .count();
    assert!(
        e3023_count >= 2,
        "expected E3023 on BOTH position.parent and deposit.assets ERC-721 -> Pendle SY, got {:?}",
        bad_out.diagnostics.diagnostics
    );
}

#[test]
fn fc04_accepts_beefy_clm_erc20_wrapper_into_pendle_sy() {
    let good_hcl = format!(
        r#"
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
asset "beefy_clm_share" {{
  chain    = "base"
  address  = "{BEEFY_CLM_TOKEN}"
  decimals = 18
}}
asset "pendle_lp_base" {{
  chain    = "base"
  address  = "{PENDLE_LP_TOKEN}"
  decimals = 18
}}

position "beefy_wrapper" {{
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "beefy_clm"
  underlying_proto = "aerodrome_slipstream"
  base_currency    = asset.weth_base
  layer_kind       = "clmm_vault_wrapper"
  receipt_standard = "erc20"
  receipt_asset    = asset.beefy_clm_share
}}

position "pendle_ok" {{
  parent           = position.beefy_wrapper
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "pendle_v2"
  base_currency    = asset.weth_base
  layer_kind       = "yield_tokenization"
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_lp_base
}}

deposit "mint_beefy" {{
  position = position.beefy_wrapper
  assets   = {{ (asset.weth_base) = units("1.0", asset.weth_base) }}
}}

deposit "enter_pendle_ok" {{
  position = position.pendle_ok
  assets   = {{ (position.beefy_wrapper.receipt) = deposit.mint_beefy.outputs.receipt_shares }}
}}
"#
    );

    let good_out = compile_str(
        "fc04_beefy_ok.hcl",
        good_hcl,
        None,
        &CompileOptions::default(),
    );
    assert!(
        good_out.program.is_some(),
        "Beefy CLM ERC-20 wrapper -> Pendle SY must succeed, got {:?}",
        good_out.diagnostics.diagnostics
    );
}

// ============================================================================
// 5. Closed Availability Lattice & Risk Mandate Enforcement
// ============================================================================

#[test]
fn availability_lattice_rejects_after_receipt_in_tx_e4007() {
    let hcl = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}

swap "s1" {{
  chain        = "mainnet"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.wsteth_mainnet
  amount_in    = units("1.0", asset.weth_mainnet)
  atomic_batch = "b0"
}}

swap "s2_illegal_log_consume" {{
  chain        = "mainnet"
  asset_in     = asset.wsteth_mainnet
  asset_out    = asset.weth_mainnet
  amount_in    = swap.s1.outputs.event_amount_out
  atomic_batch = "b0"
}}
"#
    );
    let out = compile_str("after_receipt.hcl", hcl, None, &CompileOptions::default());
    assert!(out.program.is_none());
    assert!(
        out.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E4007),
        "in-tx consumption of AfterReceipt value MUST emit E4007, got {:?}",
        out.diagnostics.diagnostics
    );
}

#[test]
fn availability_lattice_rejects_read_on_tx_e4003() {
    let hcl = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
contract "helper" {{
  chain            = "mainnet"
  address          = "{WSTETH_MAINNET}"
  runtime_bytecode = "0x6000"
  signatures       = ["preview(uint256 amt) view returns (uint256)"]
}}
swap "s1" {{
  chain     = "mainnet"
  asset_in  = asset.weth_mainnet
  asset_out = asset.wsteth_mainnet
  amount_in = units("1.0", asset.weth_mainnet)
}}
read "r_illegal" {{
  chain = "mainnet"
  call  = helper::preview(swap.s1.outputs.amount_out)
}}
"#
    );
    let out = compile_str("read_on_tx.hcl", hcl, None, &CompileOptions::default());
    assert!(out.program.is_none());
    assert!(
        out.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E4003),
        "Snapshot read consuming Transaction value MUST emit E4003, got {:?}",
        out.diagnostics.diagnostics
    );
}

#[test]
fn availability_lattice_rejects_multicall3_wiring_e4005_and_host_math_e4002() {
    let hcl = format!(
        r#"
workspace "mc3_test" {{ default_backend = "multicall3" }}
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}

swap "s1" {{
  chain     = "mainnet"
  asset_in  = asset.weth_mainnet
  asset_out = asset.wsteth_mainnet
  amount_in = units("1.0", asset.weth_mainnet)
}}
swap "s2" {{
  chain     = "mainnet"
  asset_in  = asset.wsteth_mainnet
  asset_out = asset.weth_mainnet
  amount_in = swap.s1.outputs.amount_out
}}
output "bad_host_math" {{
  value = mul_div_down(swap.s1.outputs.amount_out, 1, 2)
}}
"#
    );
    let out = compile_str("mc3_wiring.hcl", hcl, None, &CompileOptions::default());
    let codes: Vec<DiagCode> = out.diagnostics.diagnostics.iter().map(|d| d.code).collect();
    assert!(
        codes.contains(&DiagCode::E4005),
        "Multicall3 InTx wiring must emit E4005: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E4002),
        "Host math on Tx must emit E4002: {codes:?}"
    );
}

#[test]
fn risk_mandate_forbids_borrow_e5002() {
    let hcl = format!(
        r#"
asset "usdc" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}
risk_mandate "conservative" {{
  chains           = ["mainnet"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(50)
  health {{
    target_bps             = 15000
    tolerance_bps          = 1000
    intermediate_floor_bps = 12500
    borrow                 = "forbidden"
  }}
  mode = "passive"
}}
borrow "draw_usdc" {{
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("100.0", asset.usdc)
  mandate  = "conservative"
}}
"#
    );
    let out = compile_str(
        "borrow_forbidden.hcl",
        hcl,
        None,
        &CompileOptions::default(),
    );
    assert!(
        out.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E5002),
        "borrow under forbidden mandate MUST emit E5002"
    );
}

#[test]
fn risk_mandate_permits_borrow_and_gates_external_quote_e4021() -> TestResult {
    let hcl = format!(
        r#"
asset "usdc" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}
asset "weth" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
risk_mandate "active" {{
  chains           = ["mainnet"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(50)
  health {{
    target_bps             = 15000
    tolerance_bps          = 1000
    intermediate_floor_bps = 12500
    borrow                 = "permitted"
  }}
}}
borrow "draw_usdc" {{
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("100.0", asset.usdc)
  mandate  = "active"
}}
swap "ext_swap" {{
  chain     = "mainnet"
  asset_in  = asset.usdc
  asset_out = asset.weth
  amount_in = borrow.draw_usdc.outputs.borrowed
  router    = "one_inch_v6"
}}
"#
    );
    let disallowed_ext = compile_str("ext_no.hcl", &hcl, None, &CompileOptions::default());
    ensure!(
        disallowed_ext
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E4021),
        "one_inch_v6 without opt-in must emit E4021"
    );

    let allowed_ext = compile_str(
        "ext_ok.hcl",
        &hcl,
        None,
        &CompileOptions {
            external_quotes: ExternalQuotePolicy::Allowed,
            ..CompileOptions::default()
        },
    );
    let prog = allowed_ext.program.ok_or_else(|| {
        format!(
            "permitted borrow + opt-in 1inch failed: {:?}",
            allowed_ext.diagnostics
        )
    })?;
    let has_debt_inc = prog.ir.graph.nodes().iter().any(|n| {
        n.entitlements.iter().any(|e| {
            matches!(
                e,
                EntitlementEffect::DebtDelta {
                    direction: DebtDirection::Increase,
                    ..
                }
            )
        })
    });
    ensure!(
        has_debt_inc,
        "borrow node must emit EntitlementEffect::DebtDelta(Increase)"
    );
    Ok(())
}

// ============================================================================
// 6. Full Nested Position SSA Lowering & Canonical ProgramId Determinism
// ============================================================================

fn build_4_layer_header(weth_codehash: &str, extra_comments: &str) -> String {
    format!(
        r#"
{extra_comments}
workspace "eth_yield_stack_base" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.weth_base
  owner           = "{OWNER_EOA}"
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
asset "wsteth_base" {{
  chain    = "base"
  address  = "{WSTETH_BASE}"
  decimals = 18
}}
asset "beefy_clm_share" {{
  chain    = "base"
  address  = "{BEEFY_CLM_TOKEN}"
  decimals = 18
}}
asset "pendle_lp_base" {{
  chain    = "base"
  address  = "{PENDLE_LP_TOKEN}"
  decimals = 18
}}

contract "weth9_mainnet" {{
  chain         = "mainnet"
  address       = "{WETH_MAINNET}"
  verified_hash = "keccak256:{weth_codehash}"
  registry_ref  = "weth_eth"
}}

risk_mandate "eth_treasury" {{
  chains           = ["mainnet", "base"]
  protocols        = ["weth", "lido_wsteth", "aerodrome_slipstream", "beefy_clm", "pendle_v2", "across_v3"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(75)
  health {{
    target_bps             = 15000
    tolerance_bps          = 1000
    intermediate_floor_bps = 12500
    borrow                 = "forbidden"
  }}
  mode = "passive"
}}

input "deploy_weth_amount" {{
  type    = "quantity<asset.weth_mainnet>"
  default = units("10.0", asset.weth_mainnet)
}}

read "owner_weth_balance" {{
  chain                = "mainnet"
  call                 = weth9_mainnet::balanceOf(address("{OWNER_EOA}"))
  max_staleness_blocks = 2
}}

locals {{
  half_weth = mul_div_down(input.deploy_weth_amount, 1, 2)
}}
"#
    )
}

fn build_4_layer_positions() -> String {
    format!(
        r#"
position "layer0_weth" {{
  chain         = "mainnet"
  owner         = "{OWNER_EOA}"
  base_currency = asset.weth_mainnet
  layer_kind    = "base_asset"
  receipt_asset = asset.weth_mainnet
}}

position "layer1_wsteth" {{
  parent        = position.layer0_weth
  chain         = "mainnet"
  owner         = "{OWNER_EOA}"
  protocol      = "lido_wsteth"
  base_currency = asset.weth_mainnet
  layer_kind    = "lst_lrt"
  receipt_asset = asset.wsteth_mainnet
}}

position "layer2_aero_clm" {{
  parent           = position.layer1_wsteth
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "beefy_clm"
  underlying_proto = "aerodrome_slipstream"
  base_currency    = asset.weth_base
  layer_kind       = "clmm_vault_wrapper"
  receipt_standard = "erc20"
  receipt_asset    = asset.beefy_clm_share
}}

position "layer3_pendle_lp" {{
  parent           = position.layer2_aero_clm
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "pendle_v2"
  base_currency    = asset.weth_base
  layer_kind       = "yield_tokenization"
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_lp_base
}}
"#
    )
}

fn build_4_layer_nested_hcl(weth_codehash: &str, extra_comments: &str, slippage: u32) -> String {
    let mut hcl = build_4_layer_header(weth_codehash, extra_comments);
    hcl.push_str(&build_4_layer_positions());
    let _ = write!(
        hcl,
        r#"
swap "acquire_wsteth" {{
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = local.half_weth
  router           = "convex"
  max_slippage_bps = bps({slippage})
}}

bridge "bridge_wsteth_to_base" {{
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.wsteth_mainnet
  asset_out      = asset.wsteth_base
  amount         = swap.acquire_wsteth.outputs.amount_out
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
}}

bridge "bridge_weth_to_base" {{
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.weth_mainnet
  asset_out      = asset.weth_base
  amount         = local.half_weth
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
}}

deposit "mint_aero_clm" {{
  position = position.layer2_aero_clm
  mode     = "create"
  assets = {{
    (asset.wsteth_base) = bridge.bridge_wsteth_to_base.outputs.dest_amount
    (asset.weth_base)   = bridge.bridge_weth_to_base.outputs.dest_amount
  }}
  slippage_bps = bps(25)
}}

deposit "enter_pendle_market" {{
  position     = position.layer3_pendle_lp
  mode         = "create"
  assets       = {{ (position.layer2_aero_clm.receipt) = deposit.mint_aero_clm.outputs.receipt_shares }}
  slippage_bps = bps(30)
}}
"#
    );
    hcl
}

#[test]
fn full_4_layer_nested_position_pipeline_and_canonical_program_id() -> TestResult {
    let registry = load_real_registry()?;
    let weth_id = ContractId::new("weth_eth").map_err(|e| e.to_string())?;
    let weth_entry = registry
        .get_by_id(&weth_id)
        .ok_or_else(|| "weth_eth missing".to_owned())?;
    let codehash = weth_entry.codehash.to_string();

    let opts = CompileOptions {
        contracts_dir: Some(contracts_dir()),
        ..CompileOptions::default()
    };

    let out_a = compile_str(
        "nested_a.hcl",
        build_4_layer_nested_hcl(&codehash, "# header A", 15),
        Some(registry),
        &opts,
    );
    let prog_a = out_a
        .program
        .ok_or_else(|| format!("4-layer nested compile failed: {:?}", out_a.diagnostics))?;
    ensure_eq!(prog_a.positions.len(), 4, "expected 4 nested positions");
    let depths: Vec<u8> = prog_a.positions.iter().map(|p| p.layer_depth).collect();
    ensure_eq!(depths, vec![0, 1, 2, 3], "expected depths [0,1,2,3]");
    ensure_eq!(
        prog_a.positions.get(2).map(|p| p.receipt_standard),
        Some(ReceiptStandard::Erc20Fungible),
        "layer2 beefy wrapper must be Erc20Fungible"
    );
    ensure!(
        prog_a.ir.graph.topo_order().is_ok(),
        "IR graph must be acyclic"
    );

    let out_b = compile_str(
        "nested_b.hcl",
        build_4_layer_nested_hcl(&codehash, "# totally different comment\n\n", 15),
        Some(registry),
        &opts,
    );
    let prog_b = out_b
        .program
        .ok_or_else(|| format!("cosmetic variant failed: {:?}", out_b.diagnostics))?;
    ensure_eq!(
        prog_a.program_id,
        prog_b.program_id,
        "ProgramId must be invariant to cosmetic comments and spans"
    );

    let out_c = compile_str(
        "nested_c.hcl",
        build_4_layer_nested_hcl(&codehash, "# header A", 20),
        Some(registry),
        &opts,
    );
    let prog_c = out_c
        .program
        .ok_or_else(|| format!("semantic variant failed: {:?}", out_c.diagnostics))?;
    ensure_ne!(
        prog_a.program_id,
        prog_c.program_id,
        "ProgramId must change on any semantic mutation"
    );
    Ok(())
}

#[test]
fn deposit_single_amount_enforces_fc04_chain_and_erc721_checks() {
    let hcl = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
asset "aero_nft_asset" {{
  chain            = "base"
  address          = "{AERO_NFPM}"
  decimals         = 0
  receipt_standard = "erc721"
}}
asset "pendle_lp_base" {{
  chain    = "base"
  address  = "{PENDLE_LP_TOKEN}"
  decimals = 18
}}
position "aero_nft" {{
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "aerodrome_slipstream"
  base_currency    = asset.weth_base
  receipt_standard = "erc721"
  receipt_asset    = asset.aero_nft_asset
}}
position "pendle_pos" {{
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "pendle_v2"
  base_currency    = asset.weth_base
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_lp_base
}}
deposit "wrong_chain_single" {{
  chain  = "base"
  asset  = asset.weth_mainnet
  amount = units("1.0", asset.weth_mainnet)
}}
deposit "mint_aero" {{
  position = position.aero_nft
  asset    = asset.weth_base
  amount   = units("1.0", asset.weth_base)
}}
deposit "nft_single_into_pendle" {{
  position = position.pendle_pos
  asset    = asset.aero_nft_asset
  amount   = deposit.mint_aero.outputs.position_token_id
}}
"#
    );
    let out = compile_str("single_amt_fc04.hcl", hcl, None, &CompileOptions::default());
    assert!(out.program.is_none());
    let codes: Vec<DiagCode> = out.diagnostics.diagnostics.iter().map(|d| d.code).collect();
    assert!(
        codes.contains(&DiagCode::E3020),
        "single-amount wrong-chain deposit must emit E3020: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E3023),
        "single-amount ERC-721 into Pendle must emit E3023: {codes:?}"
    );
}

#[test]
fn availability_lattice_separates_cross_batch_intx_e4007_from_post_receipt_wave() {
    let cross_batch_intx = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
swap "s1" {{
  chain        = "mainnet"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.wsteth_mainnet
  amount_in    = units("1.0", asset.weth_mainnet)
  atomic_batch = "wave_1"
}}
swap "s2_bad_cross_batch" {{
  chain        = "mainnet"
  asset_in     = asset.wsteth_mainnet
  asset_out    = asset.weth_mainnet
  amount_in    = swap.s1.outputs.amount_out
  atomic_batch = "wave_2"
}}
"#
    );
    let bad = compile_str(
        "cross_batch_intx.hcl",
        cross_batch_intx,
        None,
        &CompileOptions::default(),
    );
    assert!(bad.program.is_none());
    assert!(
        bad.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E4007),
        "cross-batch InTx consumption must emit E4007"
    );

    let post_receipt_ok = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
swap "s1" {{
  chain        = "mainnet"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.wsteth_mainnet
  amount_in    = units("1.0", asset.weth_mainnet)
  atomic_batch = "wave_1"
}}
swap "s2_post_receipt" {{
  chain        = "mainnet"
  asset_in     = asset.wsteth_mainnet
  asset_out    = asset.weth_mainnet
  amount_in    = swap.s1.outputs.event_amount_out
  atomic_batch = "wave_2"
}}
"#
    );
    let ok = compile_str(
        "post_receipt_wave.hcl",
        post_receipt_ok,
        None,
        &CompileOptions::default(),
    );
    assert!(
        ok.program.is_some(),
        "distinct post-receipt batch consuming AfterReceipt must compile cleanly, got {:?}",
        ok.diagnostics.diagnostics
    );
}

// ============================================================================
// 7. Verifier Audit Regressions (#88): CheckedMath SSA, Exact-Out Swap, CLI
//    Units, Mandate Gates, abi_sha256 Fail-Closed, Template Assets, & Minors
// ============================================================================

fn build_symbolic_math_hcl() -> String {
    format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
contract "erc20_weth" {{
  chain            = "mainnet"
  address          = "{WETH_MAINNET}"
  runtime_bytecode = "0x608060405200"
  signatures = [
    "balanceOf(address account) view returns (uint256)",
    "sweep(uint256 amount) returns (uint256)",
  ]
}}
read "weth_bal" {{
  chain = "mainnet"
  call  = erc20_weth::balanceOf(address("{OWNER_EOA}"))
}}
read "other_bal" {{
  chain = "mainnet"
  call  = erc20_weth::balanceOf(address("{WETH_MAINNET}"))
}}
locals {{
  half_bal   = apply_bps_down(read.weth_bal.value, bps(5000))
  same_bals  = read.weth_bal.value == read.other_bal.value
  pick_amt   = local.same_bals ? local.half_bal : read.other_bal.value
}}
call "do_sweep" {{
  call = erc20_weth::sweep(local.pick_amt)
}}
"#
    )
}

#[test]
fn symbolic_math_emits_checked_math_ssa_and_never_folds_symbolic_equality() -> TestResult {
    let out = compile_str(
        "sym_math.hcl",
        build_symbolic_math_hcl(),
        None,
        &CompileOptions::default(),
    );
    let prog = out
        .program
        .ok_or_else(|| format!("symbolic math HCL failed: {:?}", out.diagnostics))?;

    let read_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "read.weth_bal")
        .ok_or_else(|| "missing read.weth_bal node".to_owned())?;
    let read_vid = *read_node
        .outputs
        .first()
        .ok_or_else(|| "read.weth_bal has no output ValueId".to_owned())?;

    let bps_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| matches!(&n.op, IrOp::CheckedMath { builtin } if builtin == "apply_bps_down"))
        .ok_or_else(|| "expected IrOp::CheckedMath(apply_bps_down) node".to_owned())?;
    ensure!(
        bps_node.inputs.contains(&read_vid),
        "CheckedMath(apply_bps_down) must consume read.weth_bal ValueId"
    );
    let bps_vid = *bps_node
        .outputs
        .first()
        .ok_or_else(|| "CheckedMath(apply_bps_down) missing output ValueId".to_owned())?;
    ensure_ne!(
        bps_vid,
        read_vid,
        "CheckedMath must emit a fresh ValueId rather than erasing math"
    );

    let has_snap_edge = prog.ir.graph.edges().iter().any(|e| {
        e.from == read_node.id && e.to == bps_node.id && e.kind == DependencyKind::SnapshotGuard
    });
    ensure!(
        has_snap_edge,
        "expected SnapshotGuard edge from read.weth_bal -> CheckedMath(apply_bps_down)"
    );

    let has_eq_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .any(|n| matches!(&n.op, IrOp::CheckedMath { builtin } if builtin == "eq"));
    ensure!(
        has_eq_node,
        "symbolic `read.a == read.b` must emit IrOp::CheckedMath(eq), never fold None == None"
    );

    let select_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| matches!(&n.op, IrOp::CheckedMath { builtin } if builtin == "select"))
        .ok_or_else(|| "symbolic ternary must emit IrOp::CheckedMath(select)".to_owned())?;
    let select_vid = *select_node
        .outputs
        .first()
        .ok_or_else(|| "select node missing output ValueId".to_owned())?;

    let call_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| matches!(n.op, IrOp::ContractCall { .. }))
        .ok_or_else(|| "missing call node".to_owned())?;
    ensure!(
        call_node.inputs.contains(&select_vid) && !call_node.inputs.contains(&read_vid),
        "call must consume fresh select ValueId, not raw read ValueId"
    );
    Ok(())
}

#[test]
fn exact_output_swap_checks_asset_out_and_rejects_dual_amounts() {
    let ok_exact_out = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
swap "exact_out_ok" {{
  chain      = "mainnet"
  asset_in   = asset.weth_mainnet
  asset_out  = asset.wsteth_mainnet
  amount_out = units("1.0", asset.wsteth_mainnet)
}}
"#
    );
    let ok = compile_str(
        "exact_out.hcl",
        ok_exact_out,
        None,
        &CompileOptions::default(),
    );
    assert!(
        ok.program.is_some(),
        "exact-output swap with amount_out in asset_out must compile, got {:?}",
        ok.diagnostics.diagnostics
    );

    let bad_exact_out = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
swap "wrong_out_unit" {{
  chain      = "mainnet"
  asset_in   = asset.weth_mainnet
  asset_out  = asset.wsteth_mainnet
  amount_out = units("1.0", asset.weth_mainnet)
}}
swap "both_amounts" {{
  chain      = "mainnet"
  asset_in   = asset.weth_mainnet
  asset_out  = asset.wsteth_mainnet
  amount_in  = units("1.0", asset.weth_mainnet)
  amount_out = units("1.0", asset.wsteth_mainnet)
}}
"#
    );
    let bad = compile_str(
        "bad_swap_amounts.hcl",
        bad_exact_out,
        None,
        &CompileOptions::default(),
    );
    assert!(bad.program.is_none());
    let codes: Vec<DiagCode> = bad.diagnostics.diagnostics.iter().map(|d| d.code).collect();
    assert!(
        codes.contains(&DiagCode::E3020),
        "amount_out with asset_in must emit E3020: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E1004),
        "swap with both amount_in and amount_out must emit E1004: {codes:?}"
    );
}

#[test]
fn cli_var_quantity_scales_decimals_consistently_with_explicit_raw_prefix() -> TestResult {
    let hcl = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
input "amt" {{
  type = "quantity<asset.weth_mainnet>"
}}
swap "s1" {{
  chain     = "mainnet"
  asset_in  = asset.weth_mainnet
  asset_out = asset.wsteth_mainnet
  amount_in = input.amt
}}
"#
    );

    let compile_with_binding = |raw_binding: &str| -> Result<hpm_domain::ProgramId, String> {
        let mut bindings = BTreeMap::new();
        bindings.insert("amt".to_owned(), raw_binding.to_owned());
        let opts = CompileOptions {
            mode: CompileMode::Plan,
            input_bindings: bindings,
            ..CompileOptions::default()
        };
        let out = compile_str("var_scale.hcl", &hcl, None, &opts);
        out.program
            .map(|p| p.program_id)
            .ok_or_else(|| format!("binding `{raw_binding}` failed: {:?}", out.diagnostics))
    };

    let pid_whole = compile_with_binding("10")?;
    let pid_decimal = compile_with_binding("10.0")?;
    let pid_raw = compile_with_binding("raw:10000000000000000000")?;
    let pid_raw_10_wei = compile_with_binding("raw:10")?;

    ensure_eq!(
        pid_whole,
        pid_decimal,
        "`--var amt=10` and `--var amt=10.0` must produce identical 10^18 scaled Quantity"
    );
    ensure_eq!(
        pid_whole,
        pid_raw,
        "`--var amt=10` must equal explicit `raw:10000000000000000000`"
    );
    ensure_ne!(
        pid_whole,
        pid_raw_10_wei,
        "`--var amt=10` must NOT silently parse as 10 wei"
    );
    Ok(())
}

fn build_mandate_guards_hcl() -> String {
    format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
risk_mandate "strict" {{
  chains             = ["mainnet"]
  protocols          = ["lido_wsteth"]
  max_slippage_bps   = bps(20)
  max_drain_bps      = bps(50)
  allow_raw_calldata = true
}}
position "bad_placeholder" {{
  chain         = "mainnet"
  owner         = "{OWNER_EOA}"
  base_currency = asset.weth_mainnet
  receipt_asset = asset.weth_mainnet
  pool_address  = "0x..."
}}
contract "raw_target" {{
  chain              = "mainnet"
  address            = "{WETH_MAINNET}"
  runtime_bytecode   = "0x608060405200"
  allow_raw_calldata = true
  signatures         = ["ping()", "encode() returns (bytes)"]
}}
call "producer_bytes" {{
  call         = raw_target::encode()
  atomic_batch = "b1"
}}
swap "exceeds_slippage" {{
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = units("1.0", asset.weth_mainnet)
  max_slippage_bps = bps(50)
}}
deposit "wrong_chain_and_proto" {{
  chain    = "base"
  protocol = "pendle_v2"
  asset    = asset.weth_base
  amount   = units("1.0", asset.weth_base)
}}
swap "missing_mandate" {{
  chain     = "mainnet"
  asset_in  = asset.weth_mainnet
  asset_out = asset.wsteth_mainnet
  amount_in = units("1.0", asset.weth_mainnet)
  mandate   = "nonexistent"
}}
call "dual_call_and_raw" {{
  contract = "raw_target"
  call     = raw_target::ping()
  raw_data = bytes("0x12345678")
}}
call "bad_raw_type" {{
  contract = "raw_target"
  raw_data = 12345
}}
call "raw_with_intx_cross_batch" {{
  contract     = "raw_target"
  raw_data     = call.producer_bytes.outputs.0
  atomic_batch = "b2"
}}
"#
    )
}

#[test]
fn mandate_enforces_chains_protocols_slippage_unknown_mandate_0x_and_raw_data() {
    let out = compile_str(
        "mandate_guards.hcl",
        build_mandate_guards_hcl(),
        None,
        &CompileOptions::default(),
    );
    assert!(out.program.is_none());
    let codes: Vec<DiagCode> = out.diagnostics.diagnostics.iter().map(|d| d.code).collect();
    assert!(
        codes.contains(&DiagCode::E3013),
        "0x... placeholder must emit E3013: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E5001),
        "slippage exceeding mandate must emit E5001: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E5002),
        "disallowed chain/protocol must emit E5002: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E2002),
        "unknown explicit mandate must emit E2002: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E1004),
        "call with both call and raw_data must emit E1004: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E3004),
        "non-Bytes raw_data must emit E3004: {codes:?}"
    );
    assert!(
        codes.contains(&DiagCode::E4007),
        "cross-batch InTx raw_data must emit E4007: {codes:?}"
    );
}

#[test]
fn abi_sha256_fails_closed_and_template_assets_expand() -> TestResult {
    let bad_sha = format!(
        r#"
contract "c_bad_hex" {{
  chain      = "mainnet"
  address    = "{WETH_MAINNET}"
  abi_json   = "[]"
  abi_sha256 = "not-valid-hex"
}}
contract "c_non_str" {{
  chain      = "mainnet"
  address    = "{USDC_MAINNET}"
  abi_json   = "[]"
  abi_sha256 = 999
}}
"#
    );
    let sha_out = compile_str("bad_sha.hcl", bad_sha, None, &CompileOptions::default());
    ensure!(
        sha_out.program.is_none(),
        "malformed/non-string abi_sha256 must fail closed"
    );
    let sha_codes: Vec<DiagCode> = sha_out
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    ensure!(
        sha_codes.contains(&DiagCode::E3004) && sha_codes.contains(&DiagCode::E3001),
        "expected E3004 and E3001 on bad abi_sha256, got {sha_codes:?}"
    );

    let tpl_asset = format!(
        r#"
template "token_bundle" {{
  asset "tok" {{
    chain    = "mainnet"
    address  = "{WETH_MAINNET}"
    decimals = 18
  }}
}}
use "desk" {{
  template = "token_bundle"
}}
"#
    );
    let tpl_out = compile_str("tpl_asset.hcl", tpl_asset, None, &CompileOptions::default());
    let tpl_prog = tpl_out
        .program
        .ok_or_else(|| format!("template asset failed: {:?}", tpl_out.diagnostics))?;
    ensure!(
        tpl_prog.assets.contains_key("desk_tok"),
        "expected template-expanded asset `desk_tok`, got {:?}",
        tpl_prog.assets.keys().collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn minor_diagnostics_workspace_base_currency_object_symbolic_and_bad_utf8_bytecode() -> TestResult {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let bad_bin = tmp.path().join("bad_code.hex");
    std::fs::write(&bad_bin, [0xffu8, 0xfe, 0x00]).map_err(|e| e.to_string())?;

    let minors_hcl = format!(
        r#"
workspace "minors" {{
  base_currency = "NOT_AN_ASSET"
}}
input "sym_u" {{
  type = "uint256"
}}
locals {{
  bad_obj = {{ k = input.sym_u }}
}}
contract "bad_utf8_bc" {{
  chain                 = "mainnet"
  address               = "{WETH_MAINNET}"
  runtime_bytecode_file = "bad_code.hex"
}}
"#
    );
    let minor_out = compile_str(
        "minors.hcl",
        minors_hcl,
        None,
        &CompileOptions {
            contracts_dir: Some(tmp.path().to_path_buf()),
            ..CompileOptions::default()
        },
    );
    ensure!(minor_out.program.is_none(), "minors HCL must fail");
    let m_codes: Vec<DiagCode> = minor_out
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    ensure!(
        m_codes.contains(&DiagCode::E3004),
        "bad workspace.base_currency must emit E3004: {m_codes:?}"
    );
    ensure!(
        m_codes.contains(&DiagCode::E4002),
        "symbolic object literal value must emit E4002: {m_codes:?}"
    );
    ensure!(
        m_codes.contains(&DiagCode::E8003),
        "non-UTF-8 runtime_bytecode_file must emit E8003: {m_codes:?}"
    );
    Ok(())
}

// ============================================================================
// 8. GPT-6.2-sol Red-Team Remediation Regressions (Part A + Part B)
// ============================================================================

#[test]
fn mode_c_verified_hash_rejects_proxy_downgrade_and_conflicts() -> TestResult {
    let registry = load_real_registry()?;
    let aero_id = ContractId::new("aerodrome_v2_pool_impl_base").map_err(|e| e.to_string())?;
    let aero = registry
        .get_by_id(&aero_id)
        .ok_or_else(|| "aerodrome_v2_pool_impl_base missing".to_owned())?;
    let expected_impl = aero
        .implementation_codehash
        .ok_or_else(|| "manifest aero clone missing implementation_codehash".to_owned())?;
    let addr = aero.address.to_checksum(None);
    let ch = aero.codehash.to_string();

    let bad_hcl = format!(
        r#"
contract "aero_bad_none" {{
  chain         = "base"
  address       = "{addr}"
  verified_hash = "keccak256:{ch}"
  registry_ref  = "aerodrome_v2_pool_impl_base"
  proxy_mode    = "none"
}}
contract "aero_wrong_kind" {{
  chain                  = "base"
  address                = "{addr}"
  verified_hash          = "keccak256:{ch}"
  registry_ref           = "aerodrome_v2_pool_impl_base"
  proxy_mode             = "eip1967"
  expected_impl_codehash = "{expected_impl}"
}}
contract "aero_wrong_hash" {{
  chain                  = "base"
  address                = "{addr}"
  verified_hash          = "keccak256:{ch}"
  registry_ref           = "aerodrome_v2_pool_impl_base"
  proxy_mode             = "eip1167_clone"
  expected_impl_codehash = "0x1111111111111111111111111111111111111111111111111111111111111111"
}}
contract "aero_zero_hash" {{
  chain                  = "base"
  address                = "{addr}"
  verified_hash          = "keccak256:{ch}"
  registry_ref           = "aerodrome_v2_pool_impl_base"
  proxy_mode             = "eip1167_clone"
  expected_impl_codehash = "0x0000000000000000000000000000000000000000000000000000000000000000"
}}
contract "mode_a_empty_codehash" {{
  chain                  = "base"
  address                = "{WETH_BASE}"
  abi_json               = "[]"
  proxy_mode             = "eip1967"
  expected_impl_codehash = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
}}
contract "mode_a_missing_hash" {{
  chain      = "base"
  address    = "{WETH_BASE}"
  abi_json   = "[]"
  proxy_mode = "eip1967"
}}
"#
    );
    let out = compile_str(
        "proxy_conflicts.hcl",
        bad_hcl,
        Some(registry),
        &CompileOptions::default(),
    );
    ensure!(out.program.is_none(), "proxy conflicts must fail closed");
    let e3031_count = out
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagCode::E3031)
        .count();
    ensure!(
        e3031_count >= 5,
        "expected >=5 E3031 diagnostics (none/wrong kind/wrong hash/zero/empty hash), got {:?}",
        out.diagnostics.diagnostics
    );
    ensure!(
        out.diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E1003),
        "Mode A proxy without expected_impl_codehash must emit E1003"
    );
    Ok(())
}

#[test]
fn mode_c_verified_hash_inherits_manifest_impl_codehash() -> TestResult {
    let registry = load_real_registry()?;
    let aero_id = ContractId::new("aerodrome_v2_pool_impl_base").map_err(|e| e.to_string())?;
    let aero = registry
        .get_by_id(&aero_id)
        .ok_or_else(|| "aerodrome_v2_pool_impl_base missing".to_owned())?;
    let expected_impl = aero
        .implementation_codehash
        .ok_or_else(|| "manifest aero clone missing implementation_codehash".to_owned())?;
    let hcl = format!(
        r#"
contract "aero_inherit" {{
  chain         = "base"
  address       = "{}"
  verified_hash = "keccak256:{}"
  registry_ref  = "aerodrome_v2_pool_impl_base"
  proxy_mode    = "eip1167_clone"
}}
"#,
        aero.address.to_checksum(None),
        aero.codehash
    );
    let out = compile_str(
        "proxy_inherit.hcl",
        hcl,
        Some(registry),
        &CompileOptions::default(),
    );
    let prog = out
        .program
        .ok_or_else(|| format!("inherit proxy failed: {:?}", out.diagnostics))?;
    ensure_eq!(
        prog.contracts.get("aero_inherit").map(|c| &c.proxy_mode),
        Some(&ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: expected_impl,
        }),
        "omitting expected_impl_codehash on Mode C must inherit manifest implementation_codehash"
    );
    Ok(())
}

fn typed_abi_contract_decl() -> String {
    format!(
        r#"
contract "typed_abi" {{
  chain            = "mainnet"
  address          = "{WETH_MAINNET}"
  runtime_bytecode = "0x608060405200"
  signatures = [
    "setByte(uint8 x)",
    "setSigned(int8 x)",
    "setTag(bytes4 tag)",
    "setPair(uint256[2] xs)",
    "setTuple((address,uint8) t)",
    "setRaw(bytes data)",
    "setText(string text)",
  ]
}}
"#
    )
}

#[test]
fn abi_resolution_accepts_exact_widths_fixed_bytes_and_structured_shapes() -> TestResult {
    let decl = typed_abi_contract_decl();
    let valid_hcl = format!(
        r#"
{decl}
call "ok_u8" {{
  call = typed_abi::setByte(255)
}}
call "ok_i8_pos" {{
  call = typed_abi::setSigned(127)
}}
call "ok_i8_neg" {{
  call = typed_abi::setSigned(-128)
}}
call "ok_b4" {{
  call = typed_abi::setTag(bytes("0x12345678"))
}}
call "ok_pair" {{
  call = typed_abi::setPair([1, 2])
}}
call "ok_tuple" {{
  call = typed_abi::setTuple([address("{OWNER_EOA}"), 255])
}}
call "ok_raw" {{
  call = typed_abi::setRaw(bytes("0xabcd"))
}}
call "ok_text" {{
  call = typed_abi::setText("hello")
}}
"#
    );
    let ok_out = compile_str("abi_valid.hcl", valid_hcl, None, &CompileOptions::default());
    ensure!(
        ok_out.program.is_some(),
        "valid typed ABI calls must compile, got {:?}",
        ok_out.diagnostics.diagnostics
    );
    Ok(())
}

#[test]
fn abi_resolution_rejects_width_overflows_and_opaque_bytes_for_aggregates() -> TestResult {
    let decl = typed_abi_contract_decl();
    let tuple_overflow = format!("typed_abi::setTuple([address(\"{OWNER_EOA}\"), 256])");
    let invalid_cases = [
        ("u8_overflow", "typed_abi::setByte(256)"),
        ("u8_symbolic", "typed_abi::setByte(input.dyn_u)"),
        ("i8_pos_overflow", "typed_abi::setSigned(128)"),
        ("i8_neg_overflow", "typed_abi::setSigned(-129)"),
        ("bytes4_short", "typed_abi::setTag(bytes(\"0x1234\"))"),
        ("pair_opaque_bytes", "typed_abi::setPair(bytes(\"0x1234\"))"),
        ("pair_wrong_len", "typed_abi::setPair([1, 2, 3])"),
        (
            "tuple_opaque_bytes",
            "typed_abi::setTuple(bytes(\"0x1234\"))",
        ),
        ("tuple_elem_overflow", tuple_overflow.as_str()),
        ("bytes_got_string", "typed_abi::setRaw(\"not_bytes\")"),
        ("string_got_bytes", "typed_abi::setText(bytes(\"0x1234\"))"),
    ];

    for (case_name, call_expr) in invalid_cases {
        let hcl = format!(
            r#"
{decl}
input "dyn_u" {{
  type = "uint256"
}}
call "bad_{case_name}" {{
  call = {call_expr}
}}
"#
        );
        let out = compile_str(
            format!("abi_bad_{case_name}.hcl"),
            hcl,
            None,
            &CompileOptions::default(),
        );
        ensure!(
            out.program.is_none()
                && out
                    .diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagCode::E3004),
            "ABI case `{case_name}` must fail with E3004, got {:?}",
            out.diagnostics.diagnostics
        );
    }
    Ok(())
}

#[test]
fn multi_return_abi_call_allocates_one_ssa_value_per_output_slot() -> TestResult {
    let hcl = format!(
        r#"
contract "pair" {{
  chain            = "mainnet"
  address          = "{WETH_MAINNET}"
  runtime_bytecode = "0x608060405200"
  signatures = [
    "getReserves() returns (uint256 x, uint256 y)",
    "consume(uint256 a, uint256 b)",
  ]
}}
call "res" {{
  call = pair::getReserves()
}}
call "by_index" {{
  call = pair::consume(call.res.outputs.0, call.res.outputs.1)
}}
call "by_name" {{
  call = pair::consume(call.res.outputs.x, call.res.outputs.y)
}}
"#
    );
    let out = compile_str("multi_ret.hcl", hcl, None, &CompileOptions::default());
    let prog = out
        .program
        .ok_or_else(|| format!("multi-return compile failed: {:?}", out.diagnostics))?;

    let res_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "call.res")
        .ok_or_else(|| "missing call.res node".to_owned())?;
    ensure_eq!(
        res_node.outputs.len(),
        2,
        "returns (uint256 x, uint256 y) must allocate EXACTLY 2 SSA ValueIds"
    );
    let out0 = prog
        .ir
        .graph
        .get_value(*res_node.outputs.first().ok_or("missing output 0")?)
        .ok_or("missing IrValue 0")?;
    let out1 = prog
        .ir
        .graph
        .get_value(*res_node.outputs.get(1).ok_or("missing output 1")?)
        .ok_or("missing IrValue 1")?;
    ensure_eq!(
        out0.output_index,
        0,
        "first return must have output_index 0"
    );
    ensure_eq!(
        out1.output_index,
        1,
        "second return must have output_index 1"
    );

    let by_index = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "call.by_index")
        .ok_or_else(|| "missing call.by_index".to_owned())?;
    let by_name = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "call.by_name")
        .ok_or_else(|| "missing call.by_name".to_owned())?;
    ensure_eq!(
        by_index.inputs,
        by_name.inputs,
        "indexed (0, 1) and named (x, y) aliases must resolve to the exact same ValueIds"
    );
    ensure_eq!(
        prog.ir.graph.resolve_output_alias(res_node.id, "0"),
        prog.ir.graph.resolve_output_alias(res_node.id, "x"),
        "ActionGraph::output_aliases must bind `0` and `x` to the same ValueId"
    );
    ensure_eq!(
        prog.ir.graph.resolve_output_alias(res_node.id, "1"),
        prog.ir.graph.resolve_output_alias(res_node.id, "y"),
        "ActionGraph::output_aliases must bind `1` and `y` to the same ValueId"
    );
    Ok(())
}

fn claim_test_base_decls() -> String {
    const AERO_BASE: &str = "0x940181a94A35A4569E4529A3CDfB74e38FD98631";
    format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
asset "aero_base" {{
  chain    = "base"
  address  = "{AERO_BASE}"
  decimals = 18
}}
asset "beefy_clm_share" {{
  chain    = "base"
  address  = "{BEEFY_CLM_TOKEN}"
  decimals = 18
}}
position "lp_base" {{
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "aerodrome_v2"
  base_currency    = asset.weth_base
  receipt_standard = "erc20"
  receipt_asset    = asset.beefy_clm_share
}}
"#
    )
}

#[test]
fn claim_output_never_fabricates_base_currency() -> TestResult {
    let base_decls = claim_test_base_decls();
    let untyped_out = compile_str(
        "claim_untyped.hcl",
        format!(
            r#"
{base_decls}
claim "harvest_unknown" {{
  position = position.lp_base
}}
swap "bad_assume_weth" {{
  chain     = "base"
  asset_in  = asset.weth_base
  asset_out = asset.aero_base
  amount_in = claim.harvest_unknown.outputs.claimed_amount
}}
"#
        ),
        None,
        &CompileOptions::default(),
    );
    ensure!(
        untyped_out.program.is_none()
            && untyped_out
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E3004),
        "unspecified claim.claimed_amount must be Uint256 and fail WETH Quantity slot with E3004"
    );

    let bad_chain_out = compile_str(
        "claim_wrong_chain.hcl",
        format!(
            r#"
{base_decls}
claim "harvest_wrong_chain" {{
  position     = position.lp_base
  reward_asset = asset.weth_mainnet
}}
"#
        ),
        None,
        &CompileOptions::default(),
    );
    ensure!(
        bad_chain_out.program.is_none()
            && bad_chain_out
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E3020),
        "cross-chain reward_asset on claim must emit E3020"
    );
    Ok(())
}

#[test]
fn claim_output_honors_explicit_reward_asset_and_defaults_to_uint256() -> TestResult {
    let base_decls = claim_test_base_decls();
    let typed_out = compile_str(
        "claim_typed.hcl",
        format!(
            r#"
{base_decls}
claim "harvest_aero" {{
  position     = position.lp_base
  reward_asset = asset.aero_base
}}
claim "harvest_list" {{
  position      = position.lp_base
  reward_assets = [asset.aero_base]
}}
claim "harvest_raw" {{
  position = position.lp_base
}}
swap "sell_aero_1" {{
  chain     = "base"
  asset_in  = asset.aero_base
  asset_out = asset.weth_base
  amount_in = claim.harvest_aero.outputs.claimed_amount
}}
swap "sell_aero_2" {{
  chain     = "base"
  asset_in  = asset.aero_base
  asset_out = asset.weth_base
  amount_in = claim.harvest_list.outputs.claimed_amount
}}
"#
        ),
        None,
        &CompileOptions::default(),
    );
    let prog = typed_out
        .program
        .ok_or_else(|| format!("typed claim compile failed: {:?}", typed_out.diagnostics))?;
    let raw_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "claim.harvest_raw")
        .ok_or("missing claim.harvest_raw")?;
    let raw_val = prog
        .ir
        .graph
        .get_value(*raw_node.outputs.first().ok_or("missing claim output")?)
        .ok_or("missing claim IrValue")?;
    ensure_eq!(
        raw_val.ty,
        IrType::Uint256,
        "unspecified claim output must be IrType::Uint256"
    );
    Ok(())
}

fn borrow_cap_mandate_header() -> String {
    format!(
        r#"
asset "usdc" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}
asset "weth" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
risk_mandate "capped" {{
  chains           = ["mainnet"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(50)
  health {{
    target_bps             = 15000
    tolerance_bps          = 1000
    intermediate_floor_bps = 12500
    borrow                 = "permitted"
    borrow_cap             = units("100.0", asset.usdc)
  }}
}}
"#
    )
}

#[test]
fn borrow_cap_enforces_single_cumulative_and_asset_match() -> TestResult {
    let header = borrow_cap_mandate_header();
    let over_cases = [
        (
            "over_single",
            r#"
borrow "b1" {
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("101.0", asset.usdc)
}
"#,
        ),
        (
            "over_cum",
            r#"
borrow "b1" {
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("60.0", asset.usdc)
}
borrow "b2" {
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("60.0", asset.usdc)
}
"#,
        ),
        (
            "wrong_asset",
            r#"
borrow "b_weth" {
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.weth
  amount   = units("1.0", asset.weth)
}
"#,
        ),
    ];

    for (name, body) in over_cases {
        let out = compile_str(
            format!("borrow_{name}.hcl"),
            format!("{header}{body}"),
            None,
            &CompileOptions::default(),
        );
        ensure!(
            out.program.is_none()
                && out
                    .diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagCode::E5002),
            "borrow cap case `{name}` must emit E5002, got {:?}",
            out.diagnostics.diagnostics
        );
    }

    let ok_cum = compile_str(
        "borrow_ok_cum.hcl",
        format!(
            r#"{header}
borrow "b1" {{
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("60.0", asset.usdc)
}}
borrow "b2" {{
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("40.0", asset.usdc)
}}
"#
        ),
        None,
        &CompileOptions::default(),
    );
    ensure!(
        ok_cum.program.is_some(),
        "cumulative borrows within cap must compile, got {:?}",
        ok_cum.diagnostics.diagnostics
    );
    Ok(())
}

#[test]
fn borrow_cap_emits_executable_ssa_assertion_for_symbolic_amounts() -> TestResult {
    let header = borrow_cap_mandate_header();
    let sym_borrow = compile_str(
        "borrow_sym_cap.hcl",
        format!(
            r#"{header}
input "dyn_usdc" {{
  type = "quantity<asset.usdc>"
}}
borrow "b_const" {{
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = units("40.0", asset.usdc)
}}
borrow "b_sym" {{
  protocol = "aave_v3"
  chain    = "mainnet"
  asset    = asset.usdc
  amount   = input.dyn_usdc
}}
"#
        ),
        None,
        &CompileOptions::default(),
    );
    let sym_prog = sym_borrow.program.ok_or_else(|| {
        format!(
            "symbolic capped borrow failed: {:?}",
            sym_borrow.diagnostics
        )
    })?;
    let assert_node = sym_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| matches!(&n.op, IrOp::CheckedMath { builtin } if builtin == "assert_borrow_cap"))
        .ok_or("expected CheckedMath(assert_borrow_cap) node for symbolic borrow")?;
    let assert_vid = *assert_node
        .outputs
        .first()
        .ok_or("assert_borrow_cap missing output ValueId")?;
    let borrow_node = sym_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "borrow.b_sym")
        .ok_or("missing borrow.b_sym node")?;
    ensure!(
        borrow_node.inputs.contains(&assert_vid),
        "Borrow node must consume assert_borrow_cap guard ValueId"
    );
    Ok(())
}

#[test]
fn invalid_borrow_cap_syntax_and_ambiguous_mandates_fail_closed() -> TestResult {
    let bad_cap_syntax = compile_str(
        "bad_cap_syntax.hcl",
        format!(
            r#"
asset "usdc" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}
risk_mandate "bad_unit" {{
  chains           = ["mainnet"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(50)
  health {{
    borrow     = "permitted"
    borrow_cap = 100
  }}
}}
risk_mandate "cap_on_forbidden" {{
  chains           = ["mainnet"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(50)
  health {{
    borrow     = "forbidden"
    borrow_cap = units("100.0", asset.usdc)
  }}
}}
"#
        ),
        None,
        &CompileOptions::default(),
    );
    let cap_codes: Vec<DiagCode> = bad_cap_syntax
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    ensure!(
        bad_cap_syntax.program.is_none()
            && cap_codes.contains(&DiagCode::E3004)
            && cap_codes.contains(&DiagCode::E1004),
        "invalid borrow_cap must emit E3004 and forbidden+cap must emit E1004, got {cap_codes:?}"
    );

    let ambig_out = compile_str(
        "ambig_mandate.hcl",
        format!(
            r#"
asset "weth" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "usdc" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}
risk_mandate "m1" {{
  chains           = ["mainnet"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(50)
}}
risk_mandate "m2" {{
  chains           = ["mainnet"]
  max_slippage_bps = bps(10)
  max_drain_bps    = bps(25)
}}
swap "ambiguous_swap" {{
  chain     = "mainnet"
  asset_in  = asset.weth
  asset_out = asset.usdc
  amount_in = units("1.0", asset.weth)
}}
"#
        ),
        None,
        &CompileOptions::default(),
    );
    ensure!(
        ambig_out.program.is_none()
            && ambig_out
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E5002),
        "omitting mandate when multiple risk_mandates exist must emit E5002"
    );
    Ok(())
}

#[test]
fn parser_retains_full_body_syntax_error_for_same_line_blocks() -> TestResult {
    let same_line = r#"workspace "p" {} locals {}"#;
    let out = compile_str("same_line.hcl", same_line, None, &CompileOptions::default());
    ensure!(
        out.program.is_none()
            && out
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E0001),
        "two blocks on same line must fail with E0001, got {:?}",
        out.diagnostics.diagnostics
    );

    let combined = "workspace \"p\" {} locals {}\nasset \"bad\" {\n  chain =\n}\n";
    let src = make_source("same_line_plus_bad.hcl", combined.to_owned())?;
    let parsed = parse_source(&src);
    let e0001_count = parsed
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagCode::E0001)
        .count();
    ensure!(
        e0001_count >= 2,
        "must retain full-body E0001 AND recover subsequent block E0001, got {:?}",
        parsed.diagnostics.diagnostics
    );
    Ok(())
}

fn backend_batch_hcl(backend: &str, second_batch: &str) -> String {
    format!(
        r#"
asset "weth" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "usdc" {{
  chain    = "mainnet"
  address  = "{USDC_MAINNET}"
  decimals = 6
}}
swap "s1" {{
  chain        = "mainnet"
  asset_in     = asset.weth
  asset_out    = asset.usdc
  amount_in    = units("1.0", asset.weth)
  backend      = "{backend}"
  atomic_batch = "wave_a"
}}
swap "s2" {{
  chain        = "mainnet"
  asset_in     = asset.weth
  asset_out    = asset.usdc
  amount_in    = units("2.0", asset.weth)
  backend      = "{backend}"
  atomic_batch = "{second_batch}"
}}
"#
    )
}

#[test]
fn per_action_backend_and_explicit_batch_id_commit_into_ir_and_program_id() -> TestResult {
    let weiroll_prog = compile_str(
        "backend_weiroll.hcl",
        backend_batch_hcl("weiroll", "wave_b"),
        None,
        &CompileOptions::default(),
    )
    .program
    .ok_or("weiroll backend compile failed")?;
    let mc3_prog = compile_str(
        "backend_mc3.hcl",
        backend_batch_hcl("multicall3", "wave_b"),
        None,
        &CompileOptions::default(),
    )
    .program
    .ok_or("multicall3 backend compile failed")?;
    let same_batch_prog = compile_str(
        "backend_same_batch.hcl",
        backend_batch_hcl("weiroll", "wave_a"),
        None,
        &CompileOptions::default(),
    )
    .program
    .ok_or("same-batch compile failed")?;

    ensure_ne!(
        weiroll_prog.program_id,
        mc3_prog.program_id,
        "changing per-action backend weiroll -> multicall3 MUST change ProgramId"
    );
    ensure_ne!(
        weiroll_prog.program_id,
        same_batch_prog.program_id,
        "changing explicit atomic_batch MUST change ProgramId"
    );

    let s1_w = weiroll_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "swap.s1")
        .ok_or("missing swap.s1")?;
    let s2_w = weiroll_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "swap.s2")
        .ok_or("missing swap.s2")?;
    let s1_m = mc3_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "swap.s1")
        .ok_or("missing mc3 swap.s1")?;

    ensure_eq!(
        s1_w.execution_target,
        Some(ExecutionTarget::Weiroll),
        "IrNode must retain Weiroll execution_target"
    );
    ensure_eq!(
        s1_m.execution_target,
        Some(ExecutionTarget::Multicall3),
        "IrNode must retain Multicall3 execution_target"
    );
    ensure!(
        s1_w.batch_id.is_some() && s2_w.batch_id.is_some() && s1_w.batch_id != s2_w.batch_id,
        "distinct explicit atomic_batch labels must produce distinct non-None IrNode.batch_id"
    );
    Ok(())
}

#[test]
fn snapshot_provenance_union_is_order_independent() -> TestResult {
    let build_snapshot_hcl = |expr: &str| {
        format!(
            r#"
contract "erc20" {{
  chain            = "mainnet"
  address          = "{WETH_MAINNET}"
  runtime_bytecode = "0x608060405200"
  signatures = [
    "balanceOf(address owner) view returns (uint256)",
    "consume(uint256 total)",
  ]
}}
read "r_a" {{
  chain = "mainnet"
  call  = erc20::balanceOf(address("{OWNER_EOA}"))
}}
read "r_b" {{
  chain = "mainnet"
  call  = erc20::balanceOf(address("{WETH_MAINNET}"))
}}
locals {{
  combined = {expr}
}}
call "use_sum" {{
  call = erc20::consume(local.combined)
}}
"#
        )
    };

    let snap_ab = compile_str(
        "snap_ab.hcl",
        build_snapshot_hcl("add(read.r_a.value, read.r_b.value)"),
        None,
        &CompileOptions::default(),
    )
    .program
    .ok_or("snap_ab failed")?;
    let snap_ba = compile_str(
        "snap_ba.hcl",
        build_snapshot_hcl("add(read.r_b.value, read.r_a.value)"),
        None,
        &CompileOptions::default(),
    )
    .program
    .ok_or("snap_ba failed")?;

    let add_ab = snap_ab
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| matches!(&n.op, IrOp::CheckedMath { builtin } if builtin == "add"))
        .ok_or("missing add_ab")?;
    let add_ba = snap_ba
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| matches!(&n.op, IrOp::CheckedMath { builtin } if builtin == "add"))
        .ok_or("missing add_ba")?;
    ensure_eq!(
        add_ab.provenance.snapshot_ids.len(),
        2,
        "combining two snapshots must preserve BOTH SnapshotIds"
    );
    ensure_eq!(
        add_ab.provenance,
        add_ba.provenance,
        "snapshot provenance join must be strictly order-independent (A+B == B+A)"
    );
    ensure_eq!(
        add_ab.availability,
        add_ba.availability,
        "primary availability projection must be order-independent"
    );
    Ok(())
}

#[test]
fn receipt_boundary_provenance_union_is_order_independent() -> TestResult {
    let build_boundary_hcl = |args_expr: &str| {
        format!(
            r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
asset "wsteth_base" {{
  chain    = "base"
  address  = "{WSTETH_BASE}"
  decimals = 18
}}
contract "router_base" {{
  chain            = "base"
  address          = "{BEEFY_CLM_TOKEN}"
  runtime_bytecode = "0x608060405200"
  signatures       = ["join(uint256 a, uint256 b)"]
}}
bridge "b1" {{
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.weth_base
  amount       = units("1.0", asset.weth_mainnet)
}}
bridge "b2" {{
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.wsteth_mainnet
  asset_out    = asset.wsteth_base
  amount       = units("1.0", asset.wsteth_mainnet)
}}
call "join_bridges" {{
  call = router_base::join({args_expr})
}}
"#
        )
    };

    let b_ab = compile_str(
        "boundary_ab.hcl",
        build_boundary_hcl("bridge.b1.outputs.dest_amount, bridge.b2.outputs.dest_amount"),
        None,
        &CompileOptions::default(),
    )
    .program
    .ok_or("boundary_ab failed")?;
    let b_ba = compile_str(
        "boundary_ba.hcl",
        build_boundary_hcl("bridge.b2.outputs.dest_amount, bridge.b1.outputs.dest_amount"),
        None,
        &CompileOptions::default(),
    )
    .program
    .ok_or("boundary_ba failed")?;

    let call_ab = b_ab
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "call.join_bridges")
        .ok_or("missing call_ab")?;
    let call_ba = b_ba
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "call.join_bridges")
        .ok_or("missing call_ba")?;
    ensure_eq!(
        call_ab.provenance.boundary_ids.len(),
        2,
        "consuming two AfterReceipt bridges must preserve BOTH BoundaryIds"
    );
    ensure_eq!(
        call_ab.provenance,
        call_ba.provenance,
        "boundary provenance union must be strictly order-independent regardless of operand order"
    );
    Ok(())
}

fn find_node<'a>(
    prog: &'a hpm_hcl::CompiledProgram,
    label: &str,
) -> Result<&'a hpm_execution_ir::IrNode, String> {
    prog.ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == label)
        .ok_or_else(|| format!("missing node {label}"))
}

#[test]
fn bridge_produced_boundary_matches_consumer_and_ignores_swaps() -> TestResult {
    let hcl = format!(
        r#"
asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "{WETH_MAINNET}"
  decimals = 18
}}
asset "wsteth_mainnet" {{
  chain    = "mainnet"
  address  = "{WSTETH_MAINNET}"
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "{WETH_BASE}"
  decimals = 18
}}
asset "wsteth_base" {{
  chain    = "base"
  address  = "{WSTETH_BASE}"
  decimals = 18
}}
contract "router_base" {{
  chain            = "base"
  address          = "{BEEFY_CLM_TOKEN}"
  runtime_bytecode = "0x608060405200"
  signatures       = ["join(uint256 a, uint256 b)"]
}}
swap "s1" {{
  chain     = "mainnet"
  asset_in  = asset.weth_mainnet
  asset_out = asset.wsteth_mainnet
  amount_in = units("1.0", asset.weth_mainnet)
}}
bridge "b1" {{
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.wsteth_mainnet
  asset_out    = asset.wsteth_base
  amount       = swap.s1.outputs.amount_out
}}
bridge "b2" {{
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.weth_base
  amount       = units("2.0", asset.weth_mainnet)
}}
call "join_bridges" {{
  call = router_base::join(bridge.b1.outputs.dest_amount, bridge.b2.outputs.dest_amount)
}}
"#
    );
    let out = compile_str("bridge_parity.hcl", hcl, None, &CompileOptions::default());
    let prog = out
        .program
        .ok_or_else(|| format!("bridge parity compile failed: {:?}", out.diagnostics))?;

    ensure!(
        find_node(&prog, "swap.s1")?.produced_boundary.is_none(),
        "same-tx swap must not set produced_boundary"
    );
    ensure_eq!(
        find_node(&prog, "bridge.b1")?.produced_boundary,
        Some(BoundaryId(1)),
        "first bridge must receive BoundaryId(1) without swap shifting"
    );
    ensure_eq!(
        find_node(&prog, "bridge.b2")?.produced_boundary,
        Some(BoundaryId(2)),
        "second bridge must receive BoundaryId(2)"
    );
    ensure_eq!(
        find_node(&prog, "call.join_bridges")?
            .provenance
            .boundary_ids,
        vec![BoundaryId(1), BoundaryId(2)],
        "consumer required boundary_ids must match bridge produced_boundary 1:1"
    );
    Ok(())
}

fn symbolic_abi_contract_decl() -> String {
    format!(
        r#"
contract "abi_wire" {{
  chain            = "mainnet"
  address          = "{WETH_MAINNET}"
  runtime_bytecode = "0x608060405200"
  signatures = [
    "getByte() view returns (uint8)",
    "getU16() returns (uint16)",
    "getPair() returns (uint256[2])",
    "getTuple() returns ((address,uint8))",
    "getWideTuple() returns ((address,uint256))",
    "getTag() returns (bytes4)",
    "getShortTag() returns (bytes2)",
    "getRaw() returns (bytes)",
    "getText() returns (string)",
    "setByte(uint8 x)",
    "setU16(uint16 x)",
    "setPair(uint256[2] xs)",
    "setTriple(uint256[3] xs)",
    "setTuple((address,uint8) t)",
    "setTag(bytes4 tag)",
    "setRaw(bytes b)",
  ]
}}
"#
    )
}

#[test]
fn symbolic_abi_wiring_preserves_exact_width_and_aggregate_shape() -> TestResult {
    let decl = symbolic_abi_contract_decl();
    let hcl = format!(
        r#"
{decl}
read "r_u8" {{
  chain = "mainnet"
  call  = abi_wire::getByte()
}}
call "c_pair" {{
  call = abi_wire::getPair()
}}
call "c_tuple" {{
  call = abi_wire::getTuple()
}}
call "c_tag" {{
  call = abi_wire::getTag()
}}
call "use_u8_exact" {{
  call = abi_wire::setByte(read.r_u8.value)
}}
call "use_u8_widen" {{
  call = abi_wire::setU16(read.r_u8.value)
}}
call "use_pair" {{
  call = abi_wire::setPair(call.c_pair.outputs.0)
}}
call "use_tuple" {{
  call = abi_wire::setTuple(call.c_tuple.outputs.0)
}}
call "use_tag" {{
  call = abi_wire::setTag(call.c_tag.outputs.0)
}}
"#
    );
    let out = compile_str("abi_sym_ok.hcl", hcl, None, &CompileOptions::default());
    let prog = out
        .program
        .ok_or_else(|| format!("valid symbolic ABI wiring failed: {:?}", out.diagnostics))?;

    for (label, expected_sig) in [
        ("read.r_u8", "uint8"),
        ("call.c_pair", "uint256[2]"),
        ("call.c_tuple", "(address,uint8)"),
        ("call.c_tag", "bytes4"),
    ] {
        let node = prog
            .ir
            .graph
            .nodes()
            .iter()
            .find(|n| n.label == label)
            .ok_or_else(|| format!("missing node {label}"))?;
        let vid = *node
            .outputs
            .first()
            .ok_or_else(|| format!("missing output on {label}"))?;
        let val = prog
            .ir
            .graph
            .get_value(vid)
            .ok_or_else(|| format!("missing IrValue for {label}"))?;
        ensure_eq!(
            val.abi_type.as_deref(),
            Some(expected_sig),
            "IrValue.abi_type on {label} must preserve exact Solidity signature"
        );
    }
    Ok(())
}

#[test]
fn symbolic_abi_wiring_rejects_narrowing_and_shape_mismatches() -> TestResult {
    let decl = symbolic_abi_contract_decl();
    let bad_cases = [
        (
            "narrow_u16_to_u8",
            "getU16()",
            "setByte(call.prod.outputs.0)",
        ),
        (
            "pair_to_triple",
            "getPair()",
            "setTriple(call.prod.outputs.0)",
        ),
        (
            "wide_tuple_to_u8_tuple",
            "getWideTuple()",
            "setTuple(call.prod.outputs.0)",
        ),
        (
            "raw_bytes_to_pair",
            "getRaw()",
            "setPair(call.prod.outputs.0)",
        ),
        (
            "bytes2_to_bytes4",
            "getShortTag()",
            "setTag(call.prod.outputs.0)",
        ),
        (
            "string_to_bytes",
            "getText()",
            "setRaw(call.prod.outputs.0)",
        ),
    ];
    for (case_name, prod_call, cons_call) in bad_cases {
        let hcl = format!(
            r#"
{decl}
call "prod" {{
  call = abi_wire::{prod_call}
}}
call "cons" {{
  call = abi_wire::{cons_call}
}}
"#
        );
        let out = compile_str(
            format!("abi_sym_bad_{case_name}.hcl"),
            hcl,
            None,
            &CompileOptions::default(),
        );
        ensure!(
            out.program.is_none()
                && out
                    .diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == DiagCode::E3004),
            "symbolic ABI mismatch `{case_name}` must fail with E3004, got {:?}",
            out.diagnostics.diagnostics
        );
    }
    Ok(())
}

#[test]
fn eval_env_supports_public_struct_literal_construction_and_abi_ref() -> TestResult {
    // Regression proof that `EvalEnv` exposes only its 7 documented public fields (no `pub(crate)`
    // fields breaking external struct literals) while `CompiledContract::abi_ref()` borrows `&JsonAbi`.
    let env = hpm_hcl::EvalEnv {
        assets: BTreeMap::new(),
        inputs: BTreeMap::new(),
        locals: BTreeMap::new(),
        positions: BTreeMap::new(),
        reads: BTreeMap::new(),
        action_outputs: BTreeMap::new(),
        bindings: BTreeMap::new(),
    };
    ensure!(
        env.assets.is_empty() && env.action_outputs.is_empty(),
        "empty EvalEnv literal must have empty maps"
    );

    let hcl = symbolic_abi_contract_decl();
    let out = compile_str("abi_ref_check.hcl", hcl, None, &CompileOptions::default());
    let prog = out
        .program
        .ok_or_else(|| format!("expected valid contract compile: {:?}", out.diagnostics))?;
    let contract = prog
        .contracts
        .get("abi_wire")
        .ok_or("expected compiled contract `abi_wire`")?;
    ensure!(
        contract.abi_ref().function("getByte").is_some(),
        "CompiledContract::abi_ref() must borrow parsed JsonAbi without cloning"
    );
    Ok(())
}

fn borrowed_eval_parity_hcl() -> String {
    let mut big_map_entries = String::new();
    for i in 0..24usize {
        let _ = core::fmt::Write::write_fmt(
            &mut big_map_entries,
            format_args!(
                "    k{i} = {{ inner = [{}, {}], val = {i} }}\n",
                i * 10,
                i * 10 + 1
            ),
        );
    }

    let mut dup_keys = String::new();
    for i in 0..20usize {
        if i > 0 {
            dup_keys.push_str(", ");
        }
        let _ = core::fmt::Write::write_fmt(&mut dup_keys, format_args!("\"k{i}\""));
    }
    // Append duplicate "k0" at index 20: first occurrence (index 0) MUST win!
    dup_keys.push_str(", \"k0\"");

    let mut var_map_entries = String::new();
    for i in 0..20usize {
        let _ = core::fmt::Write::write_fmt(
            &mut var_map_entries,
            format_args!("    k{i} = {}\n", 1_000 + i),
        );
    }

    format!(
        r#"
workspace "borrowed_eval_parity" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
}}

var "m" {{
  type    = "bytes"
  default = {{
{var_map_entries}  }}
}}

locals {{
  m = {{
{big_map_entries}  }}
  dup_map = {{ for idx, k in [{dup_keys}] : k => idx }}
  small = {{ a = [10, 20], b = [30, 40] }}
  keys = ["k0", "k15", "k16", "k23"]
  rows = [
    {{ k0 = 701, k1 = 702, k2 = 703, k3 = 704, k4 = 705, k5 = 706, k6 = 707, k7 = 708, k8 = 709, k9 = 710, k10 = 711, k11 = 712, k12 = 713, k13 = 714, k14 = 715, k15 = 716, k16 = 717 }},
    {{ k0 = 801, k1 = 802, k2 = 803, k3 = 804, k4 = 805, k5 = 806, k6 = 807, k7 = 808, k8 = 809, k9 = 810, k10 = 811, k11 = 812, k12 = 813, k13 = 814, k14 = 815, k15 = 816, k16 = 817 }}
  ]

  nested_borrowed = [for k in local.keys : local.m[k]["inner"][1]]
  nested_computed = [for k in ["k0", "k15", "k16", "k23"] : local.m[k].inner[1]]
  dup_first_wins = [local.dup_map["k0"], local.dup_map["k19"]]
  small_val = local.small["b"][0]
  shadow_check = [for m in local.rows : [m["k0"], var.m["k16"], local.m["k0"]["val"]]]
  var_after_loop = var.m["k19"]
  ephemeral_loop = [for i in [10, 20, 30] : [for e in [{{ k0 = i, k1 = 1, k2 = 2, k3 = 3, k4 = 4, k5 = 5, k6 = 6, k7 = 7, k8 = 8, k9 = 9, k10 = 10, k11 = 11, k12 = 12, k13 = 13, k14 = 14, k15 = 15, k16 = 16 }}] : e["k0"]][0]]
  obj_from_for = {{ for idx, k in local.keys : k => local.m[k]["val"] if idx != 1 }}
}}

output "nested_borrowed" {{ value = local.nested_borrowed }}
output "nested_computed" {{ value = local.nested_computed }}
output "dup_first_wins"  {{ value = local.dup_first_wins }}
output "small_val"       {{ value = local.small_val }}
output "shadow_check"    {{ value = local.shadow_check }}
output "var_after_loop"  {{ value = local.var_after_loop }}
output "ephemeral_loop"  {{ value = local.ephemeral_loop }}
output "obj_from_for"    {{ value = local.obj_from_for }}
"#
    )
}

#[test]
fn borrowed_traversal_indexed_maps_loop_shadowing_and_for_comprehensions_preserve_exact_semantics()
-> TestResult {
    use hpm_hcl::{ConstMapKey, ConstValue};

    let hcl = borrowed_eval_parity_hcl();
    let out = compile_str(
        "borrowed_eval_parity.hcl",
        hcl,
        None,
        &CompileOptions::default(),
    );
    let prog = out.program.ok_or_else(|| {
        format!(
            "expected valid compile, got {:?}",
            out.diagnostics.diagnostics
        )
    })?;

    let u = |v: u64| ConstValue::Uint256(U256::from(v));
    let expected_nested = ConstValue::List(vec![u(1), u(151), u(161), u(231)]);
    ensure!(
        prog.outputs
            .get("nested_borrowed")
            .and_then(|o| o.const_value.as_ref())
            == Some(&expected_nested),
        "borrowed `for` + nested map/list lookup mismatch"
    );
    ensure!(
        prog.outputs
            .get("nested_computed")
            .and_then(|o| o.const_value.as_ref())
            == Some(&expected_nested),
        "computed `for` + nested map/list lookup mismatch"
    );
    ensure!(
        prog.outputs
            .get("dup_first_wins")
            .and_then(|o| o.const_value.as_ref())
            == Some(&ConstValue::List(vec![u(0), u(19)])),
        "duplicate key in indexed map must preserve first-occurrence-wins"
    );
    ensure!(
        prog.outputs
            .get("small_val")
            .and_then(|o| o.const_value.as_ref())
            == Some(&u(30)),
        "small map nested lookup mismatch"
    );
    ensure!(
        prog.outputs
            .get("shadow_check")
            .and_then(|o| o.const_value.as_ref())
            == Some(&ConstValue::List(vec![
                ConstValue::List(vec![u(701), u(717), u(0)]),
                ConstValue::List(vec![u(801), u(817), u(0)]),
            ])),
        "loop shadowing of `m`/`var.m` vs `local.m` mismatch: {:?}",
        prog.outputs.get("shadow_check")
    );
    ensure!(
        prog.outputs
            .get("var_after_loop")
            .and_then(|o| o.const_value.as_ref())
            == Some(&u(1_019)),
        "`var.m` after loop mismatch"
    );
    ensure!(
        prog.outputs
            .get("ephemeral_loop")
            .and_then(|o| o.const_value.as_ref())
            == Some(&ConstValue::List(vec![u(10), u(20), u(30)])),
        "ephemeral nested loop map indexing must never suffer stale cache reuse"
    );
    ensure!(
        prog.outputs
            .get("obj_from_for")
            .and_then(|o| o.const_value.as_ref())
            == Some(&ConstValue::Map(vec![
                (ConstMapKey::String(String::from("k0")), u(0)),
                (ConstMapKey::String(String::from("k16")), u(16)),
                (ConstMapKey::String(String::from("k23")), u(23)),
            ])),
        "object `for` comprehension order / filtering mismatch"
    );
    Ok(())
}

#[test]
fn borrowed_traversal_and_for_error_diagnostics_preserve_exact_codes_and_messages() -> TestResult {
    let mut big_map = String::new();
    for i in 0..20usize {
        let _ = core::fmt::Write::write_fmt(&mut big_map, format_args!("    k{i} = {i}\n"));
    }
    let cases = [
        (
            "missing_indexed_map_key",
            format!("locals {{\n  m = {{\n{big_map}  }}\n  x = local.m[\"nope\"]\n}}"),
            DiagCode::E2002,
            "unresolved key `nope`",
        ),
        (
            "missing_indexed_map_field",
            format!("locals {{\n  m = {{\n{big_map}  }}\n  x = local.m.nope\n}}"),
            DiagCode::E2002,
            "unresolved field `nope`",
        ),
        (
            "map_indexed_by_int",
            format!("locals {{\n  m = {{\n{big_map}  }}\n  x = local.m[0]\n}}"),
            DiagCode::E3004,
            "an object is indexed by a string key",
        ),
        (
            "list_out_of_bounds",
            String::from("locals {\n  xs = [1, 2, 3]\n  x = local.xs[9]\n}"),
            DiagCode::E3004,
            "index 9 is out of range for a list of 3 elements",
        ),
        (
            "list_negative_index",
            String::from("locals {\n  xs = [1, 2, 3]\n  x = local.xs[-1]\n}"),
            DiagCode::E3004,
            "index -1 is negative; a list position is 0 or more",
        ),
        (
            "list_indexed_by_string",
            String::from("locals {\n  xs = [1, 2, 3]\n  x = local.xs[\"a\"]\n}"),
            DiagCode::E3004,
            "a list is indexed by an integer position",
        ),
        (
            "for_over_map_rejected",
            format!("locals {{\n  m = {{\n{big_map}  }}\n  x = [for v in local.m : v]\n}}"),
            DiagCode::E3004,
            "`for` comprehension collection must evaluate to a compile-time list",
        ),
        (
            "index_non_const_param_hole",
            String::from("input \"p\" {\n  type = \"uint256\"\n}\nlocals {\n  x = var.p[0]\n}"),
            DiagCode::E3004,
            "cannot index a value that is not a compile-time constant",
        ),
        (
            "project_field_on_non_const_param_hole",
            String::from("input \"p\" {\n  type = \"uint256\"\n}\nlocals {\n  x = var.p.foo\n}"),
            DiagCode::E3004,
            "cannot project field `.foo` on non-constant expression",
        ),
        (
            "non_const_index_expr",
            format!(
                "input \"k\" {{\n  type = \"string\"\n}}\nlocals {{\n  m = {{\n{big_map}  }}\n  x = local.m[var.k]\n}}"
            ),
            DiagCode::E3004,
            "an index must be a compile-time constant string or integer",
        ),
    ];

    for (name, body, expected_code, expected_msg) in cases {
        let hcl = format!(
            "workspace \"err_parity\" {{\n  schema_version = \"1.0.0\"\n  default_backend = \"weiroll\"\n}}\n{body}\n"
        );
        let out = compile_str(
            format!("err_parity_{name}.hcl"),
            hcl,
            None,
            &CompileOptions::default(),
        );
        ensure!(
            out.diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == expected_code && d.message.contains(expected_msg)),
            "case `{name}` expected {expected_code:?} containing `{expected_msg}`, got {:?}",
            out.diagnostics.diagnostics
        );
    }
    Ok(())
}

// ============================================================================
// 9. Total Panic-Free Parsing & Rendering Fuzz Proof (`proptest`)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_compiler_and_miette_never_panic_on_arbitrary_utf8(input in ".*") {
        let Ok(source) = SourceFile::new(FileId(0), "fuzz.hcl", input) else {
            return Err(TestCaseError::fail("UTF-8 string failed SourceFile::new"));
        };
        let out = compile_source(&source, None, &CompileOptions::default());
        let _rendered = render_envelope(&out.diagnostics, &source, RenderTheme::AsciiNoColor);
    }
}

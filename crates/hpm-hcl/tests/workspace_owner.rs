//! Focused Stage-0 compiler tests for `workspace.owner` resolution and 1-arg `raw(Quantity)` extraction.

use std::fs;
use std::path::PathBuf;

use alloy_primitives::{Address, U256};
use hpm_domain::{DiagCode, FileId, ProtocolId, SourceFile};
use hpm_execution_ir::{IrOp, IrType};
use hpm_hcl::{CompileOptions, ConstValue, compile_source};
use hpm_registry::{ContractRegistry, ManifestFile};

type TestResult = Result<(), String>;

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(format!($($arg)+));
        }
    };
}

fn compile_str(
    name: &str,
    text: &str,
    opts: &CompileOptions,
) -> Result<hpm_hcl::CompileOutcome, String> {
    let sf = SourceFile::new(FileId(1), name, text).map_err(|e| format!("source file: {e}"))?;
    Ok(compile_source(&sf, None, opts))
}

#[test]
fn workspace_owner_resolves_in_inputs_locals_and_outputs() -> TestResult {
    let hcl = r#"
workspace "owner_ref_ok" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.eth_base
  owner           = "0x2222222222222222222222222222222222222222"
}

asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

input "recipient" {
  type    = "address"
  default = workspace.owner
}

locals {
  matches_owner = input.recipient == workspace.owner
}

output "resolved_owner" {
  value = workspace.owner
}

output "recipient" {
  value = input.recipient
}

output "matches_owner" {
  value = local.matches_owner
}
"#;

    let expected_owner: Address = "0x2222222222222222222222222222222222222222"
        .parse()
        .map_err(|e| format!("parse addr: {e}"))?;

    // 1. Default (no --var): input.recipient inherits workspace.owner and matches_owner == true.
    let out = compile_str("owner_default.hcl", hcl, &CompileOptions::default())?;
    let prog = out
        .program
        .ok_or_else(|| format!("expected clean compile: {:?}", out.diagnostics))?;
    let owner_out = prog
        .outputs
        .get("resolved_owner")
        .ok_or("missing resolved_owner output")?;
    ensure!(
        owner_out.ty == IrType::Address,
        "resolved_owner must have IrType::Address, got {:?}",
        owner_out.ty
    );
    ensure!(
        owner_out.const_value == Some(ConstValue::Address(expected_owner)),
        "resolved_owner mismatch: {:?}",
        owner_out.const_value
    );
    let recip_out = prog
        .outputs
        .get("recipient")
        .ok_or("missing recipient output")?;
    ensure!(
        recip_out.const_value == Some(ConstValue::Address(expected_owner)),
        "recipient default must equal workspace.owner, got {:?}",
        recip_out.const_value
    );
    let match_out = prog
        .outputs
        .get("matches_owner")
        .ok_or("missing matches_owner output")?;
    ensure!(
        match_out.const_value == Some(ConstValue::Bool(true)),
        "matches_owner must be true, got {:?}",
        match_out.const_value
    );

    // 2. Explicit --var recipient != workspace.owner -> matches_owner == false.
    let mut opts = CompileOptions::default();
    opts.input_bindings.insert(
        "recipient".to_owned(),
        "0x1111111111111111111111111111111111111111".to_owned(),
    );
    let out_mismatch = compile_str("owner_override.hcl", hcl, &opts)?;
    let prog_mismatch = out_mismatch.program.ok_or_else(|| {
        format!(
            "expected clean override compile: {:?}",
            out_mismatch.diagnostics
        )
    })?;
    let mismatch_flag = prog_mismatch
        .outputs
        .get("matches_owner")
        .ok_or("missing matches_owner output")?;
    ensure!(
        mismatch_flag.const_value == Some(ConstValue::Bool(false)),
        "matches_owner must be false on mismatch, got {:?}",
        mismatch_flag.const_value
    );

    Ok(())
}

#[test]
fn workspace_owner_emits_e2002_when_unset() -> TestResult {
    let hcl = r#"
workspace "owner_unset" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.eth_base
}

asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

output "resolved_owner" {
  value = workspace.owner
}
"#;

    let out = compile_str("owner_unset.hcl", hcl, &CompileOptions::default())?;
    ensure!(
        out.program.is_none(),
        "unset workspace.owner must fail compilation"
    );
    let has_e2002 = out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E2002);
    ensure!(
        has_e2002,
        "unset workspace.owner must emit E2002, got {:?}",
        out.diagnostics.diagnostics
    );
    Ok(())
}

#[test]
fn raw_one_arg_extracts_quantity_units() -> TestResult {
    let ok_hcl = r#"
workspace "raw_extract_ok" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.eth_mainnet
}

asset "eth_mainnet" {
  chain    = "mainnet"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

asset "wsteth_mainnet" {
  chain    = "mainnet"
  address  = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"
  decimals = 18
  symbol   = "wstETH"
}

locals {
  eth_amt    = units("10", asset.eth_mainnet)
  eth_wei    = raw(local.eth_amt)
  shares_raw = mul_div_down(local.eth_wei, 8, 10)
  shares_qty = raw(local.shares_raw, asset.wsteth_mainnet)
}

output "eth_wei" {
  value = local.eth_wei
}

output "shares_qty" {
  value = local.shares_qty
}
"#;

    let out = compile_str("raw_extract_ok.hcl", ok_hcl, &CompileOptions::default())?;
    let prog = out
        .program
        .ok_or_else(|| format!("expected clean raw(qty) compile: {:?}", out.diagnostics))?;
    let eth_wei = prog.outputs.get("eth_wei").ok_or("missing eth_wei")?;
    ensure!(
        eth_wei.ty == IrType::Uint256,
        "raw(qty) must return Uint256, got {:?}",
        eth_wei.ty
    );
    ensure!(
        eth_wei.const_value
            == Some(ConstValue::Uint256(U256::from(
                10_000_000_000_000_000_000_u128
            ))),
        "unexpected eth_wei: {:?}",
        eth_wei.const_value
    );
    let shares_qty = prog.outputs.get("shares_qty").ok_or("missing shares_qty")?;
    let wsteth_asset = prog
        .assets
        .get("wsteth_mainnet")
        .ok_or("missing wsteth_mainnet")?
        .asset_id;
    ensure!(
        shares_qty.ty
            == IrType::Quantity {
                asset: wsteth_asset
            },
        "shares_qty must be tagged with wsteth_mainnet, got {:?}",
        shares_qty.ty
    );
    match &shares_qty.const_value {
        Some(ConstValue::Quantity(q)) => {
            ensure!(q.asset() == wsteth_asset, "wrong asset tag");
            ensure!(
                q.raw() == U256::from(8_000_000_000_000_000_000_u128),
                "unexpected share amount: {}",
                q.raw()
            );
        }
        other => return Err(format!("expected Quantity, got {other:?}")),
    }
    Ok(())
}

#[test]
fn raw_two_arg_rejects_direct_quantity_retag() -> TestResult {
    // Direct 2-arg `raw(Quantity, other_asset)` must remain rejected to preserve unit safety.
    let bad_hcl = r#"
workspace "raw_retag_rejected" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.eth_mainnet
}

asset "eth_mainnet" {
  chain    = "mainnet"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

asset "wsteth_mainnet" {
  chain    = "mainnet"
  address  = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"
  decimals = 18
  symbol   = "wstETH"
}

output "bad" {
  value = raw(units("1", asset.eth_mainnet), asset.wsteth_mainnet)
}
"#;
    let bad_out = compile_str(
        "raw_retag_rejected.hcl",
        bad_hcl,
        &CompileOptions::default(),
    )?;
    ensure!(
        bad_out.program.is_none(),
        "2-arg raw(Quantity, AssetRef) must fail compilation"
    );
    let has_e0103 = bad_out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E0103);
    ensure!(
        has_e0103,
        "2-arg raw(Quantity, AssetRef) must emit E0103, got {:?}",
        bad_out.diagnostics.diagnostics
    );
    Ok(())
}

#[test]
fn example_07_binds_explicit_nonzero_gauge_in_ir_claim_and_gates_staking_on_liveness() -> TestResult
{
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("could not resolve workspace root")?;
    let contracts_dir = root.join("contracts");
    let raw_manifest = fs::read_to_string(contracts_dir.join("manifest.toml"))
        .map_err(|e| format!("read manifest.toml: {e}"))?;
    let mut manifest =
        ManifestFile::from_toml_str(&raw_manifest).map_err(|e| format!("parse manifest: {e}"))?;
    // `examples/07-optimism-velodrome-v2-lp.hcl` references only Velodrome v2 OP contracts + `erc20`.
    let ex7_ids = [
        "velodrome_v2_pool_factory_op",
        "velodrome_v2_router_op",
        "velodrome_voter_op",
    ];
    manifest
        .contracts
        .retain(|c| ex7_ids.contains(&c.id.as_str()));
    let contracts = ContractRegistry::from_manifest(&contracts_dir, &manifest)
        .map_err(|e| format!("load contract registry: {e}"))?;
    let ex7_path = root.join("examples/07-optimism-velodrome-v2-lp.hcl");
    let ex7_src = fs::read_to_string(&ex7_path).map_err(|e| format!("read ex7: {e}"))?;
    let sf = SourceFile::new(FileId(1), "07-optimism-velodrome-v2-lp.hcl", ex7_src)
        .map_err(|e| format!("source file: {e}"))?;

    let expected_gauge: Address = "0x853CAcEc83e4183eF78d6b64ccca3de365861CaF"
        .parse()
        .map_err(|e| format!("parse gauge: {e}"))?;

    // 1. Default (`gauge_is_alive = false`): no reverting gauge deposit, explicit non-zero IrOp::Claim.gauge.
    let mut opts = CompileOptions {
        contracts_dir: Some(root.to_path_buf()),
        ..CompileOptions::default()
    };
    let out = compile_source(&sf, Some(&contracts), &opts);
    let prog = out
        .program
        .ok_or_else(|| format!("ex7 default compile failed: {:?}", out.diagnostics))?;
    let has_stake_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .any(|n| n.label == "deposit.stake_lp_in_gauge");
    ensure!(
        !has_stake_node,
        "default gauge_is_alive=false must prune deposit.stake_lp_in_gauge"
    );
    let claim_node = prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "claim.claim_velo_emissions")
        .ok_or("missing claim.claim_velo_emissions IR node")?;
    ensure!(
        claim_node.op
            == IrOp::Claim {
                protocol: ProtocolId::VelodromeV2,
                gauge: expected_gauge,
            },
        "IrOp::Claim must bind explicit non-zero gauge {expected_gauge}, got {:?}",
        claim_node.op
    );

    // 2. `--var gauge_is_alive=true`: activates deposit.stake_lp_in_gauge while preserving Claim.gauge.
    opts.input_bindings
        .insert("gauge_is_alive".to_owned(), "true".to_owned());
    let out_alive = compile_source(&sf, Some(&contracts), &opts);
    let prog_alive = out_alive
        .program
        .ok_or_else(|| format!("ex7 alive compile failed: {:?}", out_alive.diagnostics))?;
    ensure!(
        prog_alive
            .ir
            .graph
            .nodes()
            .iter()
            .any(|n| n.label == "deposit.stake_lp_in_gauge"),
        "gauge_is_alive=true must emit deposit.stake_lp_in_gauge"
    );
    Ok(())
}

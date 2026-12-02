//! Unit tests for Uniswap v4 `position.pool_id` threading (`IrOp::Deposit` & `IrOp::Update`)
//! and `swap.min_amount_out` absolute output floors (`IrOp::Swap` + canonical `ProgramId`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use alloy_primitives::{Address, B256, U256, address, b256};
use hpm_domain::{Chain, DiagCode, ProtocolId};
use hpm_execution_ir::IrOp;
use hpm_hcl::{CompileMode, CompileOptions, compile_str};
use hpm_registry::ContractRegistry;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_contract_registry() -> Result<ContractRegistry, String> {
    let contracts = repo_root().join("contracts");
    ContractRegistry::load_from_dir(&contracts)
        .map_err(|err| format!("failed to load canonical contracts registry: {err}"))
}

const POOL_ID_LIVE: &str = "0x599326d9cd5e1ea0893305c87d5ec3199e7f05e94d72159f35dea381479a615e";
const POOL_ID_ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

fn v4_position_strategy(pool_id_expr: &str) -> String {
    format!(
        r#"
workspace "v4_pool_id_test" {{
  schema_version = "1.0.0"
  base_currency  = asset.eth_mainnet
  owner          = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
  mandate        = risk_mandate.default
}}

risk_mandate "default" {{
  chains           = ["mainnet"]
  protocols        = ["uniswap_v4"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

asset "eth_mainnet" {{
  chain    = "mainnet"
  native   = true
  decimals = 18
  symbol   = "ETH"
}}

asset "wbtc_mainnet" {{
  chain    = "mainnet"
  address  = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
  decimals = 8
  symbol   = "WBTC"
}}

asset "univ4_posm_mainnet" {{
  chain            = "mainnet"
  address          = "0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"
  decimals         = 0
  symbol           = "UNI-V4-POSM"
  receipt_standard = "erc721"
}}

position "v4_lp" {{
  chain            = "mainnet"
  protocol         = "uniswap_v4"
  receipt_standard = "erc721"
  receipt_asset    = asset.univ4_posm_mainnet
  pool_address     = "0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"
  pool_id          = {pool_id_expr}
  base_currency    = asset.eth_mainnet
  layer_kind       = "clmm_lp_nft"
}}

deposit "open_v4_lp" {{
  position = position.v4_lp
  chain    = "mainnet"
  protocol = "uniswap_v4"
  assets = {{
    (asset.eth_mainnet)  = units("1", asset.eth_mainnet)
    (asset.wbtc_mainnet) = units("0.05", asset.wbtc_mainnet)
  }}
}}

update "set_v4_ticks" {{
  position         = position.v4_lp
  chain            = "mainnet"
  tick_lower       = tick(-267600)
  tick_upper       = tick(-264600)
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = false
}}
"#
    )
}

fn swap_min_out_strategy(min_out_line: &str) -> String {
    format!(
        r#"
workspace "swap_min_out_test" {{
  schema_version = "1.0.0"
  base_currency  = asset.weth_mainnet
  owner          = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
  mandate        = risk_mandate.default
}}

risk_mandate "default" {{
  chains           = ["mainnet"]
  protocols        = ["weth"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}}

asset "wbtc_mainnet" {{
  chain    = "mainnet"
  address  = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
  decimals = 8
  symbol   = "WBTC"
}}

asset "usdc_mainnet" {{
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
  symbol   = "USDC"
}}

swap "emergency_wbtc_to_weth" {{
  chain            = "mainnet"
  asset_in         = asset.wbtc_mainnet
  asset_out        = asset.weth_mainnet
  amount_in        = units("0.15", asset.wbtc_mainnet)
  {min_out_line}
  max_slippage_bps = bps(30)
}}
"#
    )
}

#[test]
fn position_pool_id_threads_into_deposit_and_update_and_mutates_program_id() -> Result<(), String> {
    let opts = CompileOptions {
        mode: CompileMode::Plan,
        ..CompileOptions::default()
    };

    let live_src = v4_position_strategy(&format!(r#"bytes32("{POOL_ID_LIVE}")"#));
    let live_out = compile_str("v4_live.hcl", &live_src, None, &opts);
    if live_out.diagnostics.has_errors() {
        return Err(format!(
            "live v4 strategy failed to compile: {:?}",
            live_out.diagnostics.diagnostics
        ));
    }
    let live_prog = live_out
        .program
        .ok_or_else(|| String::from("expected compiled program for live v4 strategy"))?;

    let expected_live = b256!("599326d9cd5e1ea0893305c87d5ec3199e7f05e94d72159f35dea381479a615e");
    let pos = live_prog
        .positions
        .iter()
        .find(|p| p.id.as_str() == "v4_lp")
        .ok_or_else(|| String::from("missing compiled position v4_lp"))?;
    if pos.pool_id != Some(expected_live) {
        return Err(format!(
            "expected CompiledPosition.pool_id = Some({expected_live:#x}), got {:?}",
            pos.pool_id
        ));
    }

    let deposit_pool_id = live_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find_map(|n| match &n.op {
            IrOp::Deposit { pool_id, .. } => Some(*pool_id),
            _ => None,
        })
        .ok_or_else(|| String::from("missing IrOp::Deposit node"))?;
    if deposit_pool_id != Some(expected_live) {
        return Err(format!(
            "expected IrOp::Deposit.pool_id = Some({expected_live:#x}), got {deposit_pool_id:?}"
        ));
    }

    let update_pool_id = live_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find_map(|n| match &n.op {
            IrOp::Update { pool_id, .. } => Some(*pool_id),
            _ => None,
        })
        .ok_or_else(|| String::from("missing IrOp::Update node"))?;
    if update_pool_id != Some(expected_live) {
        return Err(format!(
            "expected IrOp::Update.pool_id = Some({expected_live:#x}), got {update_pool_id:?}"
        ));
    }

    // Mutating pool_id to 64 zeroes MUST change IrOp::Deposit/Update.pool_id AND program_id.
    let zero_src = v4_position_strategy(&format!(r#"bytes32("{POOL_ID_ZERO}")"#));
    let zero_out = compile_str("v4_zero.hcl", &zero_src, None, &opts);
    if zero_out.diagnostics.has_errors() {
        return Err(format!(
            "zero-pool-id v4 strategy failed to compile: {:?}",
            zero_out.diagnostics.diagnostics
        ));
    }
    let zero_prog = zero_out
        .program
        .ok_or_else(|| String::from("expected compiled program for zero-pool-id v4 strategy"))?;

    let zero_dep_pid = zero_prog.ir.graph.nodes().iter().find_map(|n| match &n.op {
        IrOp::Deposit { pool_id, .. } => Some(*pool_id),
        _ => None,
    });
    let zero_upd_pid = zero_prog.ir.graph.nodes().iter().find_map(|n| match &n.op {
        IrOp::Update { pool_id, .. } => Some(*pool_id),
        _ => None,
    });
    if zero_dep_pid != Some(Some(B256::ZERO)) || zero_upd_pid != Some(Some(B256::ZERO)) {
        return Err(format!(
            "expected zero pool_id on Deposit & Update, got deposit={zero_dep_pid:?}, update={zero_upd_pid:?}"
        ));
    }
    if live_prog.program_id == zero_prog.program_id {
        return Err(String::from(
            "mutating position.pool_id to 0x00..00 MUST change program_id",
        ));
    }

    // Wrong type on position.pool_id (plain string instead of bytes32) MUST emit E3004.
    let bad_src = v4_position_strategy(r#""not-a-bytes32""#);
    let bad_out = compile_str("v4_bad_pool_id.hcl", &bad_src, None, &opts);
    if !bad_out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E3004)
    {
        return Err(format!(
            "expected DiagCode::E3004 for non-bytes32 position.pool_id, got {:?}",
            bad_out.diagnostics.diagnostics
        ));
    }

    Ok(())
}

#[test]
fn swap_min_amount_out_threads_into_ir_mutates_program_id_and_enforces_types() -> Result<(), String>
{
    let opts = CompileOptions {
        mode: CompileMode::Plan,
        ..CompileOptions::default()
    };

    let five_src = swap_min_out_strategy(r#"min_amount_out = units("5", asset.weth_mainnet)"#);
    let five_out = compile_str("swap_5.hcl", &five_src, None, &opts);
    if five_out.diagnostics.has_errors() {
        return Err(format!(
            "swap with valid min_amount_out failed to compile: {:?}",
            five_out.diagnostics.diagnostics
        ));
    }
    let five_prog = five_out
        .program
        .ok_or_else(|| String::from("expected compiled program for swap_5"))?;

    let expected_5 = U256::from(5_000_000_000_000_000_000u128);
    let swap_5_min = five_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find_map(|n| match &n.op {
            IrOp::Swap { min_amount_out, .. } => Some(*min_amount_out),
            _ => None,
        })
        .ok_or_else(|| String::from("missing IrOp::Swap node"))?;
    if swap_5_min != Some(expected_5) {
        return Err(format!(
            "expected IrOp::Swap.min_amount_out = Some({expected_5}), got {swap_5_min:?}"
        ));
    }

    // Mutating min_amount_out MUST change program_id.
    let six_src = swap_min_out_strategy(r#"min_amount_out = units("6", asset.weth_mainnet)"#);
    let six_out = compile_str("swap_6.hcl", &six_src, None, &opts);
    if six_out.diagnostics.has_errors() {
        return Err(format!(
            "swap_6 failed to compile: {:?}",
            six_out.diagnostics.diagnostics
        ));
    }
    let six_prog = six_out
        .program
        .ok_or_else(|| String::from("expected compiled program for swap_6"))?;
    if five_prog.program_id == six_prog.program_id {
        return Err(String::from(
            "mutating swap.min_amount_out MUST change program_id",
        ));
    }

    // Omitting min_amount_out MUST also produce a distinct program_id from setting it.
    let none_src = swap_min_out_strategy("");
    let none_out = compile_str("swap_none.hcl", &none_src, None, &opts);
    if none_out.diagnostics.has_errors() {
        return Err(format!(
            "swap without min_amount_out failed to compile: {:?}",
            none_out.diagnostics.diagnostics
        ));
    }
    let none_prog = none_out
        .program
        .ok_or_else(|| String::from("expected compiled program for swap_none"))?;
    if five_prog.program_id == none_prog.program_id {
        return Err(String::from(
            "setting swap.min_amount_out MUST change program_id relative to omitted min_amount_out",
        ));
    }

    Ok(())
}

#[test]
fn swap_min_amount_out_rejects_wrong_asset_non_quantity_and_non_const() -> Result<(), String> {
    let opts = CompileOptions {
        mode: CompileMode::Plan,
        ..CompileOptions::default()
    };

    // Wrong-asset min_amount_out MUST fail with canonical E3020 (asset mismatch).
    let wrong_asset_src =
        swap_min_out_strategy(r#"min_amount_out = units("5", asset.usdc_mainnet)"#);
    let wrong_asset_out = compile_str("swap_wrong_asset.hcl", &wrong_asset_src, None, &opts);
    if !wrong_asset_out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E3020)
    {
        return Err(format!(
            "expected DiagCode::E3020 for wrong-asset swap.min_amount_out, got {:?}",
            wrong_asset_out.diagnostics.diagnostics
        ));
    }

    // Non-quantity min_amount_out (untyped uint) MUST fail with E3004.
    let non_qty_src = swap_min_out_strategy(r#"min_amount_out = raw("5000000000000000000")"#);
    let non_qty_out = compile_str("swap_non_qty.hcl", &non_qty_src, None, &opts);
    if !non_qty_out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E3004)
    {
        return Err(format!(
            "expected DiagCode::E3004 for untyped uint swap.min_amount_out, got {:?}",
            non_qty_out.diagnostics.diagnostics
        ));
    }

    // Non-const (Stage-3 transaction output) min_amount_out MUST fail with E4002.
    let dynamic_src = r#"
workspace "swap_dyn_min_out" {
  schema_version = "1.0.0"
  base_currency  = asset.weth_mainnet
  owner          = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
  mandate        = risk_mandate.default
}

risk_mandate "default" {
  chains           = ["mainnet"]
  protocols        = ["weth"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}

asset "weth_mainnet" {
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}

asset "wbtc_mainnet" {
  chain    = "mainnet"
  address  = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
  decimals = 8
  symbol   = "WBTC"
}

swap "first_swap" {
  chain            = "mainnet"
  asset_in         = asset.wbtc_mainnet
  asset_out        = asset.weth_mainnet
  amount_in        = units("0.1", asset.wbtc_mainnet)
  max_slippage_bps = bps(30)
}

swap "second_swap" {
  chain            = "mainnet"
  asset_in         = asset.wbtc_mainnet
  asset_out        = asset.weth_mainnet
  amount_in        = units("0.1", asset.wbtc_mainnet)
  min_amount_out   = swap.first_swap.outputs.amount_out
  max_slippage_bps = bps(30)
}
"#;
    let dyn_out = compile_str("swap_dyn.hcl", dynamic_src, None, &opts);
    if !dyn_out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E4002)
    {
        return Err(format!(
            "expected DiagCode::E4002 for non-const swap.min_amount_out, got {:?}",
            dyn_out.diagnostics.diagnostics
        ));
    }

    Ok(())
}

fn compile_real_example(
    rel_path: &str,
    src: &str,
    registry: &ContractRegistry,
    input_bindings: BTreeMap<String, String>,
) -> Result<hpm_hcl::CompiledProgram, String> {
    let opts = CompileOptions {
        mode: CompileMode::Plan,
        contracts_dir: Some(repo_root()),
        input_bindings,
        ..CompileOptions::default()
    };
    let out = compile_str(rel_path, src, Some(registry), &opts);
    if out.diagnostics.has_errors() {
        return Err(format!(
            "{rel_path} failed to compile: {:?}",
            out.diagnostics.diagnostics
        ));
    }
    out.program
        .ok_or_else(|| format!("expected compiled program for {rel_path}"))
}

fn assert_v4_nodes_pool_id(
    prog: &hpm_hcl::CompiledProgram,
    chain: Chain,
    expected_posm: Address,
    expected_pool_id: B256,
    label: &str,
) -> Result<(), String> {
    let mut deposits = 0usize;
    let mut updates = 0usize;
    for node in prog.ir.graph.nodes() {
        match &node.op {
            IrOp::Deposit {
                protocol: ProtocolId::UniswapV4,
                target,
                pool_id,
            } if node.chain == chain => {
                deposits += 1;
                if *pool_id != Some(expected_pool_id) || *target != expected_posm {
                    return Err(format!(
                        "{label} v4 Deposit `{}` had target={target:#x}, pool_id={pool_id:?}",
                        node.label
                    ));
                }
            }
            IrOp::Update {
                protocol: ProtocolId::UniswapV4,
                target,
                pool_id,
            } if node.chain == chain => {
                updates += 1;
                if *pool_id != Some(expected_pool_id) || *target != expected_posm {
                    return Err(format!(
                        "{label} v4 Update `{}` had target={target:#x}, pool_id={pool_id:?}",
                        node.label
                    ));
                }
            }
            _ => {}
        }
    }
    if deposits == 0 || updates == 0 {
        return Err(format!(
            "expected >=1 v4 Deposit & Update in {label}, got deposits={deposits}, updates={updates}"
        ));
    }
    Ok(())
}

fn assert_example_v4_pool_id_binding(
    rel_path: &str,
    pos_name: &str,
    chain: Chain,
    expected_posm: Address,
    live_hex: &str,
    expected_pool_id: B256,
) -> Result<(), String> {
    let registry = load_contract_registry()?;
    let full_path = repo_root().join(rel_path);
    let live_src = std::fs::read_to_string(&full_path)
        .map_err(|err| format!("failed to read {}: {err}", full_path.display()))?;

    let live_prog = compile_real_example(rel_path, &live_src, &registry, BTreeMap::new())?;
    let pos = live_prog
        .positions
        .iter()
        .find(|p| p.id.as_str() == pos_name)
        .ok_or_else(|| format!("missing compiled position `{pos_name}` in {rel_path}"))?;
    if pos.pool_id != Some(expected_pool_id) || pos.pool_address != Some(expected_posm) {
        return Err(format!(
            "unexpected `{pos_name}` binding: pool_id={:?}, pool_address={:?}",
            pos.pool_id, pos.pool_address
        ));
    }
    assert_v4_nodes_pool_id(&live_prog, chain, expected_posm, expected_pool_id, rel_path)?;

    // Replacing the v4 pool ID hex with 64 zeroes MUST mutate IrOp.pool_id and program_id.
    let zero_src = live_src.replace(live_hex, POOL_ID_ZERO);
    if zero_src == live_src {
        return Err(format!(
            "failed to substitute v4 pool_id hex {live_hex} in {rel_path}"
        ));
    }
    let zero_prog = compile_real_example(rel_path, &zero_src, &registry, BTreeMap::new())?;
    assert_v4_nodes_pool_id(&zero_prog, chain, expected_posm, B256::ZERO, rel_path)?;
    if live_prog.program_id == zero_prog.program_id {
        return Err(format!(
            "replacing {rel_path} v4 pool_id with 64 zeroes MUST change program_id"
        ));
    }
    Ok(())
}

#[test]
fn example_13_binds_base_univ4_pool_id_into_ir_and_mutates_program_id() -> Result<(), String> {
    assert_example_v4_pool_id_binding(
        "examples/13-multichain-4chain-institutional-treasury.hcl",
        "univ4_base_pos",
        Chain::Base,
        address!("0x7C5f5A4bBd8fD63184577525326123B519429bDc"),
        "0xf2ea2ff082a026f1a939674d78057b52f6d7d5927dea069ae3093dfc7b15c30b",
        b256!("f2ea2ff082a026f1a939674d78057b52f6d7d5927dea069ae3093dfc7b15c30b"),
    )
}

#[test]
fn example_14_binds_mainnet_univ4_pool_id_into_ir_and_mutates_program_id() -> Result<(), String> {
    assert_example_v4_pool_id_binding(
        "examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl",
        "univ4_eth_wbtc_lp_pos",
        Chain::EthereumMainnet,
        address!("0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"),
        POOL_ID_LIVE,
        b256!("599326d9cd5e1ea0893305c87d5ec3199e7f05e94d72159f35dea381479a615e"),
    )
}

#[test]
fn example_14_binds_emergency_swap_min_amount_out_into_ir_and_program_id() -> Result<(), String> {
    let rel_path = "examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl";
    let registry = load_contract_registry()?;
    let full_path = repo_root().join(rel_path);
    let src = std::fs::read_to_string(&full_path)
        .map_err(|err| format!("failed to read {}: {err}", full_path.display()))?;

    let mut emerg_bindings = BTreeMap::new();
    emerg_bindings.insert(String::from("observed_health_bps"), String::from("15000"));
    let emerg_prog = compile_real_example(rel_path, &src, &registry, emerg_bindings)?;

    let expected_min_out = U256::from(5_000_000_203_156_720_707u128);
    let five_weth = U256::from(5_000_000_000_000_000_000u128);
    let emerg_min_out = emerg_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find_map(|n| match &n.op {
            IrOp::Swap { min_amount_out, .. } if n.label == "swap.emergency_swap_wbtc_to_weth" => {
                Some(*min_amount_out)
            }
            _ => None,
        })
        .ok_or_else(|| {
            String::from("missing IrOp::Swap `swap.emergency_swap_wbtc_to_weth` in Example 14")
        })?;
    if emerg_min_out != Some(expected_min_out) || expected_min_out < five_weth {
        return Err(format!(
            "expected swap.emergency_swap_wbtc_to_weth min_amount_out == Some({expected_min_out}), got {emerg_min_out:?}"
        ));
    }

    // Mutating `emergency_swap_fee_and_impact_bps` inside the pinned 13,965,668-sat envelope
    // MUST mutate `min_amount_out` AND `program_id`.
    let mut alt_bindings = BTreeMap::new();
    alt_bindings.insert(String::from("observed_health_bps"), String::from("15000"));
    alt_bindings.insert(
        String::from("emergency_swap_fee_and_impact_bps"),
        String::from("15"),
    );
    let alt_prog = compile_real_example(rel_path, &src, &registry, alt_bindings)?;
    let alt_min_out = alt_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find_map(|n| match &n.op {
            IrOp::Swap { min_amount_out, .. } if n.label == "swap.emergency_swap_wbtc_to_weth" => {
                Some(*min_amount_out)
            }
            _ => None,
        })
        .ok_or_else(|| {
            String::from("missing IrOp::Swap `swap.emergency_swap_wbtc_to_weth` in alt-fee plan")
        })?;
    if alt_min_out == emerg_min_out {
        return Err(format!(
            "changing emergency_swap_fee_and_impact_bps MUST mutate min_amount_out (both were {alt_min_out:?})"
        ));
    }
    if alt_prog.program_id == emerg_prog.program_id {
        return Err(String::from(
            "changing emergency_swap_fee_and_impact_bps MUST mutate program_id",
        ));
    }

    Ok(())
}

#[test]
fn swap_exact_out_rejects_min_amount_out_exceeding_amount_out() -> Result<(), String> {
    let exact_out_strategy = |amount_out_expr: &str, min_out_expr: &str| {
        format!(
            r#"
workspace "swap_exact_out_test" {{
  schema_version = "1.0.0"
  base_currency  = asset.weth_mainnet
  owner          = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
  mandate        = risk_mandate.default
}}

risk_mandate "default" {{
  chains           = ["mainnet"]
  protocols        = ["weth"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}}

asset "wbtc_mainnet" {{
  chain    = "mainnet"
  address  = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
  decimals = 8
  symbol   = "WBTC"
}}

swap "exact_out_swap" {{
  chain            = "mainnet"
  asset_in         = asset.wbtc_mainnet
  asset_out        = asset.weth_mainnet
  amount_out       = {amount_out_expr}
  min_amount_out   = {min_out_expr}
  max_slippage_bps = bps(30)
}}
"#
        )
    };

    for mode in [CompileMode::Check, CompileMode::Plan] {
        let opts = CompileOptions {
            mode,
            ..CompileOptions::default()
        };

        // Impossible: min_amount_out (2 WETH) > exact amount_out (1 WETH) -> MUST emit E3004!
        let bad_src = exact_out_strategy(
            r#"units("1", asset.weth_mainnet)"#,
            r#"units("2", asset.weth_mainnet)"#,
        );
        let bad_out = compile_str("exact_out_impossible.hcl", &bad_src, None, &opts);
        if !bad_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3004)
        {
            return Err(format!(
                "expected E3004 for min_amount_out > amount_out in {mode:?}, got {:?}",
                bad_out.diagnostics.diagnostics
            ));
        }

        // Exact equality (1 WETH == 1 WETH) and strict lower bound (0.9 WETH < 1 WETH) -> MUST compile cleanly!
        for ok_min in [
            r#"units("1", asset.weth_mainnet)"#,
            r#"units("0.9", asset.weth_mainnet)"#,
        ] {
            let ok_src = exact_out_strategy(r#"units("1", asset.weth_mainnet)"#, ok_min);
            let ok_out = compile_str("exact_out_valid.hcl", &ok_src, None, &opts);
            if ok_out.diagnostics.has_errors() {
                return Err(format!(
                    "expected feasible exact-out swap with min_amount_out={ok_min} to compile in {mode:?}, got {:?}",
                    ok_out.diagnostics.diagnostics
                ));
            }
        }
    }

    Ok(())
}

fn swap_param_floor_strategy(floor_type: &str) -> String {
    format!(
        r#"
workspace "swap_param_floor" {{
  schema_version = "1.0.0"
  base_currency  = asset.weth_mainnet
  owner          = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
  mandate        = risk_mandate.default
}}

risk_mandate "default" {{
  chains           = ["mainnet"]
  protocols        = ["weth", "aave_v3"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}}

asset "wbtc_mainnet" {{
  chain    = "mainnet"
  address  = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
  decimals = 8
  symbol   = "WBTC"
}}

input "floor" {{
  type = "{floor_type}"
}}

swap "guarded_swap" {{
  chain            = "mainnet"
  asset_in         = asset.wbtc_mainnet
  asset_out        = asset.weth_mainnet
  amount_in        = units("0.15", asset.wbtc_mainnet)
  min_amount_out   = input.floor
  max_slippage_bps = bps(30)
}}

repay "repay_from_swap" {{
  protocol = "aave_v3"
  market   = address("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")
  chain    = "mainnet"
  asset    = asset.weth_mainnet
  amount   = swap.guarded_swap.outputs.amount_out
}}
"#
    )
}

#[test]
fn swap_min_amount_out_accepts_stage0_param_hole_in_check_mode_and_requires_concrete_in_plan_mode()
-> Result<(), String> {
    let swap_param_src = swap_param_floor_strategy("quantity<asset.weth_mainnet>");
    let check_opts = CompileOptions {
        mode: CompileMode::Check,
        ..CompileOptions::default()
    };

    // 1. Check mode with unbound Stage-0 input: ONLY W2005 (0 errors — NO E4002, NO E2002!).
    let check_out = compile_str("swap_param_check.hcl", &swap_param_src, None, &check_opts);
    let check_codes: Vec<DiagCode> = check_out
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    if check_out.diagnostics.has_errors() || check_codes != vec![DiagCode::W2005] {
        return Err(format!(
            "expected ONLY [W2005] in Check mode with unbound min_amount_out input, got {check_codes:?}: {:?}",
            check_out.diagnostics.diagnostics
        ));
    }

    // 2. Check mode with bound `--var floor=5`: 0 warnings, 0 errors!
    let mut bound_opts = check_opts.clone();
    bound_opts
        .input_bindings
        .insert(String::from("floor"), String::from("5"));
    let bound_out = compile_str("swap_param_bound.hcl", &swap_param_src, None, &bound_opts);
    if !bound_out.diagnostics.diagnostics.is_empty() {
        return Err(format!(
            "expected 0 diagnostics when floor=5 is bound, got {:?}",
            bound_out.diagnostics.diagnostics
        ));
    }

    // 3. Plan mode with unbound Stage-0 input: fails closed with E2006 (no ready plan!).
    let plan_opts = CompileOptions {
        mode: CompileMode::Plan,
        ..CompileOptions::default()
    };
    let plan_out = compile_str("swap_param_plan.hcl", &swap_param_src, None, &plan_opts);
    if !plan_out.diagnostics.has_errors()
        || !plan_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2006)
    {
        return Err(format!(
            "expected Plan mode with unbound min_amount_out input to fail closed with E2006, got {:?}",
            plan_out.diagnostics.diagnostics
        ));
    }

    // 4. Unbound Stage-0 input with WRONG asset still emits E3020 in Check mode!
    let wrong_asset_param = swap_param_floor_strategy("quantity<asset.wbtc_mainnet>");
    let wrong_out = compile_str(
        "swap_param_wrong_asset.hcl",
        &wrong_asset_param,
        None,
        &check_opts,
    );
    if !wrong_out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E3020)
    {
        return Err(format!(
            "expected E3020 for wrong-asset unbound ParamHole on min_amount_out, got {:?}",
            wrong_out.diagnostics.diagnostics
        ));
    }

    Ok(())
}

#[test]
fn swap_min_amount_out_check_mode_rejects_dynamic_stage_and_position_pool_id_accepts_param_hole()
-> Result<(), String> {
    let check_opts = CompileOptions {
        mode: CompileMode::Check,
        ..CompileOptions::default()
    };
    let plan_opts = CompileOptions {
        mode: CompileMode::Plan,
        ..CompileOptions::default()
    };

    // 1. Stage-3 dynamic value STILL emits E4002 in Check mode!
    let dynamic_check_src = r#"
workspace "swap_dyn_check" {
  schema_version = "1.0.0"
  base_currency  = asset.weth_mainnet
  owner          = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
  mandate        = risk_mandate.default
}

risk_mandate "default" {
  chains           = ["mainnet"]
  protocols        = ["weth"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}

asset "weth_mainnet" {
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}

asset "wbtc_mainnet" {
  chain    = "mainnet"
  address  = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
  decimals = 8
  symbol   = "WBTC"
}

swap "s1" {
  chain            = "mainnet"
  asset_in         = asset.wbtc_mainnet
  asset_out        = asset.weth_mainnet
  amount_in        = units("0.1", asset.wbtc_mainnet)
  max_slippage_bps = bps(30)
}

swap "s2" {
  chain            = "mainnet"
  asset_in         = asset.wbtc_mainnet
  asset_out        = asset.weth_mainnet
  amount_in        = units("0.1", asset.wbtc_mainnet)
  min_amount_out   = swap.s1.outputs.amount_out
  max_slippage_bps = bps(30)
}
"#;
    let dyn_check = compile_str("swap_dyn_check.hcl", dynamic_check_src, None, &check_opts);
    if !dyn_check
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E4002)
    {
        return Err(format!(
            "expected E4002 for Stage-3 swap output on min_amount_out in Check mode, got {:?}",
            dyn_check.diagnostics.diagnostics
        ));
    }

    // 2. Position `pool_id` with unbound `bytes32` input: ONLY W2005 in Check mode, E2006+E4002 in Plan mode!
    let pool_id_param_src = format!(
        "input \"pid\" {{\n  type = \"bytes32\"\n}}\n{}",
        v4_position_strategy("input.pid")
    );
    let pid_check = compile_str("pid_param_check.hcl", &pool_id_param_src, None, &check_opts);
    let pid_codes: Vec<DiagCode> = pid_check
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| d.code)
        .collect();
    if pid_check.diagnostics.has_errors() || pid_codes != vec![DiagCode::W2005] {
        return Err(format!(
            "expected ONLY [W2005] in Check mode with unbound bytes32 position.pool_id, got {pid_codes:?}"
        ));
    }
    let pid_plan = compile_str("pid_param_plan.hcl", &pool_id_param_src, None, &plan_opts);
    if !pid_plan.diagnostics.has_errors()
        || !pid_plan
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E2006)
        || !pid_plan
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E4002)
    {
        return Err(format!(
            "expected E2006 + E4002 in Plan mode with unbound bytes32 position.pool_id, got {:?}",
            pid_plan.diagnostics.diagnostics
        ));
    }

    Ok(())
}

#[test]
fn example_14_scopes_pinned_quoter_envelope_and_gates_oversized_deleverage() -> Result<(), String> {
    let rel_path = "examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl";
    let registry = load_contract_registry()?;
    let full_path = repo_root().join(rel_path);
    let src = std::fs::read_to_string(&full_path)
        .map_err(|err| format!("failed to read {}: {err}", full_path.display()))?;

    let has_emergency_swap = |prog: &hpm_hcl::CompiledProgram| {
        prog.ir
            .graph
            .nodes()
            .iter()
            .any(|n| n.label == "swap.emergency_swap_wbtc_to_weth")
    };

    // 1. Default breach (13,965,668 sats <= pinned envelope) emits 3-hop emergency DAG.
    let mut small_bindings = BTreeMap::new();
    small_bindings.insert(String::from("observed_health_bps"), String::from("15000"));
    let small_prog = compile_real_example(rel_path, &src, &registry, small_bindings)?;
    if !has_emergency_swap(&small_prog) {
        return Err(String::from(
            "expected default breach inside 13,965,668-sat envelope to emit emergency swap",
        ));
    }

    // 2. Oversized breach (1,117,253,395 sats > 13,965,668) WITHOUT live quote MUST emit 0 emergency swap actions!
    let mut large_bindings = BTreeMap::new();
    large_bindings.insert(String::from("observed_health_bps"), String::from("15000"));
    large_bindings.insert(String::from("active_debt_weth"), String::from("1600"));
    large_bindings.insert(
        String::from("morpho_wbtc_deposited_sats"),
        String::from("1200000000"),
    );
    let large_no_quote = compile_real_example(rel_path, &src, &registry, large_bindings.clone())?;
    if has_emergency_swap(&large_no_quote) {
        return Err(String::from(
            "oversized breach without live size-specific quote MUST NOT emit emergency swap",
        ));
    }

    // 3. Oversized breach WITH live block-26539244 quote that fails to clear floor (399.51959... WETH gross)
    //    MUST STILL emit 0 emergency swap actions!
    let mut insufficient_quote = large_bindings.clone();
    insufficient_quote.insert(
        String::from("verified_swap_quote_wbtc_sats"),
        String::from("1117253395"),
    );
    insufficient_quote.insert(
        String::from("verified_swap_quote_weth"),
        String::from("399.519590237857559668"),
    );
    let large_insuff = compile_real_example(rel_path, &src, &registry, insufficient_quote)?;
    if has_emergency_swap(&large_insuff) {
        return Err(String::from(
            "oversized breach with insufficient live quote MUST NOT emit emergency swap",
        ));
    }

    // 4. Oversized breach WITH sufficient live quote clearing post-slippage floor MUST emit 3-hop DAG!
    let mut sufficient_quote = large_bindings;
    sufficient_quote.insert(
        String::from("emergency_swap_fee_and_impact_bps"),
        String::from("150"),
    );
    sufficient_quote.insert(
        String::from("verified_swap_quote_wbtc_sats"),
        String::from("1200000000"),
    );
    sufficient_quote.insert(
        String::from("verified_swap_quote_weth"),
        String::from("430"),
    );
    let large_ok = compile_real_example(rel_path, &src, &registry, sufficient_quote)?;
    if !has_emergency_swap(&large_ok) {
        return Err(String::from(
            "oversized breach with sufficient size-specific quote MUST emit emergency swap",
        ));
    }

    Ok(())
}

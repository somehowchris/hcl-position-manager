//! Unit tests for Uniswap v4 `position.pool_id` threading (`IrOp::Deposit` & `IrOp::Update`)
//! and `swap.min_amount_out` absolute output floors (`IrOp::Swap` + canonical `ProgramId`).

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{Address, B256, U256, address, b256};
use hpm_domain::{AssetId, Chain, DiagCode, ProtocolId};
use hpm_execution_ir::IrOp;
use hpm_hcl::{CompileMode, CompileOptions, compile_str};
use hpm_registry::{ContractRegistry, ManifestFile};

const EX13_REL_PATH: &str = "examples/13-multichain-4chain-institutional-treasury.hcl";
const EX14_REL_PATH: &str = "examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct SharedExampleFixture {
    registry: ContractRegistry,
    modules: Arc<BTreeMap<String, String>>,
    example_13_src: String,
    example_14_src: String,
}

fn collect_quoted_tokens(src: &str, out: &mut HashSet<String>) {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'#' || (b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/')) {
            while let Some(&c) = bytes.get(i) {
                i = i.saturating_add(1);
                if c == b'\n' {
                    break;
                }
            }
            continue;
        }
        if b == b'"' {
            let start = i.saturating_add(1);
            i = start;
            let mut has_escape = false;
            while let Some(&c) = bytes.get(i) {
                if c == b'\\' {
                    has_escape = true;
                    i = i.saturating_add(2);
                } else if c == b'\n' {
                    i = i.saturating_add(1);
                    break;
                } else if c == b'"' {
                    if !has_escape && let Some(tok) = src.get(start..i) {
                        out.insert(String::from(tok));
                    }
                    i = i.saturating_add(1);
                    break;
                } else {
                    i = i.saturating_add(1);
                }
            }
        } else {
            i = i.saturating_add(1);
        }
    }
}

fn is_protocol_hcl_path(tok: &str) -> bool {
    tok.starts_with("protocols/")
        && Path::new(tok)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("hcl"))
}

fn shared_example_fixture() -> Result<&'static SharedExampleFixture, String> {
    static FIXTURE: OnceLock<Result<SharedExampleFixture, String>> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let root = repo_root();
            let example_13_src = std::fs::read_to_string(root.join(EX13_REL_PATH))
                .map_err(|err| format!("failed to read {EX13_REL_PATH}: {err}"))?;
            let example_14_src = std::fs::read_to_string(root.join(EX14_REL_PATH))
                .map_err(|err| format!("failed to read {EX14_REL_PATH}: {err}"))?;

            let mut tokens = HashSet::new();
            collect_quoted_tokens(&example_13_src, &mut tokens);
            collect_quoted_tokens(&example_14_src, &mut tokens);

            let mut modules = BTreeMap::new();
            let mut pending: Vec<String> = tokens
                .iter()
                .filter(|t| is_protocol_hcl_path(t))
                .cloned()
                .collect();
            while let Some(rel) = pending.pop() {
                if modules.contains_key(&rel) {
                    continue;
                }
                let path = root.join(&rel);
                if !path.is_file() {
                    continue;
                }
                let text = std::fs::read_to_string(&path)
                    .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
                let mut mod_tokens = HashSet::new();
                collect_quoted_tokens(&text, &mut mod_tokens);
                for tok in mod_tokens {
                    if is_protocol_hcl_path(&tok) && !modules.contains_key(&tok) {
                        pending.push(tok.clone());
                    }
                    tokens.insert(tok);
                }
                modules.insert(rel, text);
            }

            let contracts_dir = root.join("contracts");
            let raw_toml = std::fs::read_to_string(contracts_dir.join("manifest.toml"))
                .map_err(|err| format!("failed to read canonical contracts manifest: {err}"))?;
            let mut manifest = ManifestFile::from_toml_str(&raw_toml)
                .map_err(|err| format!("failed to parse canonical contracts manifest: {err}"))?;
            manifest.contracts.retain(|entry| {
                tokens.contains(entry.id.as_str())
                    || entry
                        .abi_path
                        .strip_prefix("abis/")
                        .and_then(|rest| rest.strip_suffix(".json"))
                        .is_some_and(|stem| tokens.contains(stem))
            });
            let registry = ContractRegistry::from_manifest(&contracts_dir, &manifest)
                .map_err(|err| format!("failed to load canonical contracts registry: {err}"))?;

            Ok(SharedExampleFixture {
                registry,
                modules: Arc::new(modules),
                example_13_src,
                example_14_src,
            })
        })
        .as_ref()
        .map_err(Clone::clone)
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
    fixture: &SharedExampleFixture,
    input_bindings: BTreeMap<String, String>,
) -> Result<hpm_hcl::CompiledProgram, String> {
    let opts = CompileOptions {
        mode: CompileMode::Plan,
        contracts_dir: Some(repo_root()),
        shared_virtual_modules: Some(Arc::clone(&fixture.modules)),
        input_bindings,
        ..CompileOptions::default()
    };
    let out = compile_str(rel_path, src, Some(&fixture.registry), &opts);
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
    let fixture = shared_example_fixture()?;
    let live_src = match rel_path {
        EX13_REL_PATH => fixture.example_13_src.as_str(),
        EX14_REL_PATH => fixture.example_14_src.as_str(),
        other => return Err(format!("unexpected example path {other}")),
    };
    // Replacing the v4 pool ID hex with 64 zeroes MUST mutate IrOp.pool_id and program_id.
    let zero_src = live_src.replace(live_hex, POOL_ID_ZERO);
    if zero_src == live_src {
        return Err(format!(
            "failed to substitute v4 pool_id hex {live_hex} in {rel_path}"
        ));
    }
    let (live_prog, zero_prog) = std::thread::scope(|s| {
        let zero_handle =
            s.spawn(|| compile_real_example(rel_path, &zero_src, fixture, BTreeMap::new()));
        let live_res = compile_real_example(rel_path, live_src, fixture, BTreeMap::new());
        let zero_res = zero_handle
            .join()
            .map_err(|_| String::from("zero-pool-id compile thread panicked"))?;
        Ok::<_, String>((live_res?, zero_res?))
    })?;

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
        EX13_REL_PATH,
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
        EX14_REL_PATH,
        "univ4_eth_wbtc_lp_pos",
        Chain::EthereumMainnet,
        address!("0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"),
        POOL_ID_LIVE,
        b256!("599326d9cd5e1ea0893305c87d5ec3199e7f05e94d72159f35dea381479a615e"),
    )
}

const EX14_EMERGENCY_LABELS: [&str; 4] = [
    "withdraw.emergency_withdraw_morpho_wbtc",
    "swap.emergency_swap_wbtc_to_eth",
    "deposit.emergency_wrap_eth_to_weth",
    "repay.emergency_repay_aave_weth",
];

fn assert_example_14_4hop_chain(prog: &hpm_hcl::CompiledProgram) -> Result<(), String> {
    let mut node_ids = BTreeMap::new();
    for node in prog.ir.graph.nodes() {
        if EX14_EMERGENCY_LABELS.contains(&node.label.as_str()) {
            node_ids.insert(node.label.as_str(), node.id);
        }
    }
    for label in EX14_EMERGENCY_LABELS {
        if !node_ids.contains_key(label) {
            return Err(format!(
                "missing 4-hop emergency deleverage node `{label}` in Example 14"
            ));
        }
    }
    let edges = [
        (
            "withdraw.emergency_withdraw_morpho_wbtc",
            "swap.emergency_swap_wbtc_to_eth",
        ),
        (
            "swap.emergency_swap_wbtc_to_eth",
            "deposit.emergency_wrap_eth_to_weth",
        ),
        (
            "deposit.emergency_wrap_eth_to_weth",
            "repay.emergency_repay_aave_weth",
        ),
    ];
    for (from_label, to_label) in edges {
        let from_id = node_ids
            .get(from_label)
            .copied()
            .ok_or_else(|| format!("missing node `{from_label}`"))?;
        let to_id = node_ids
            .get(to_label)
            .copied()
            .ok_or_else(|| format!("missing node `{to_label}`"))?;
        if !prog
            .ir
            .graph
            .edges()
            .iter()
            .any(|e| e.from == from_id && e.to == to_id)
        {
            return Err(format!(
                "missing explicit runtime-binding edge `{from_label}` -> `{to_label}` in Example 14"
            ));
        }
    }
    Ok(())
}

#[test]
fn example_14_binds_emergency_swap_min_amount_out_into_ir_and_program_id() -> Result<(), String> {
    let fixture = shared_example_fixture()?;
    let src = &fixture.example_14_src;

    let mut emerg_bindings = BTreeMap::new();
    emerg_bindings.insert(String::from("observed_health_bps"), String::from("15000"));

    // Mutating `emergency_swap_fee_and_impact_bps` from 20 -> 15 shrinks the withdrawal size from
    // 13,965,668 -> 13,958,654 sats: WITHOUT an exact-size operator quote it MUST fail closed!
    let mut alt_no_quote = BTreeMap::new();
    alt_no_quote.insert(String::from("observed_health_bps"), String::from("15000"));
    alt_no_quote.insert(
        String::from("emergency_swap_fee_and_impact_bps"),
        String::from("15"),
    );

    // Supplying an exact-size operator quote for 13,958,654 sats emits the 4-hop DAG with a
    // distinct `min_amount_out` AND distinct `program_id`.
    let mut alt_bindings = alt_no_quote.clone();
    alt_bindings.insert(
        String::from("verified_swap_quote_wbtc_sats"),
        String::from("13958654"),
    );
    alt_bindings.insert(
        String::from("verified_swap_quote_eth"),
        String::from("5.02"),
    );

    let (emerg_prog, alt_unverified, alt_prog) = std::thread::scope(|s| {
        let h_unverified =
            s.spawn(|| compile_real_example(EX14_REL_PATH, src, fixture, alt_no_quote));
        let h_alt = s.spawn(|| compile_real_example(EX14_REL_PATH, src, fixture, alt_bindings));
        let emerg_res = compile_real_example(EX14_REL_PATH, src, fixture, emerg_bindings);
        let unverified_res = h_unverified
            .join()
            .map_err(|_| String::from("alt_no_quote compile thread panicked"))?;
        let alt_res = h_alt
            .join()
            .map_err(|_| String::from("alt_bindings compile thread panicked"))?;
        Ok::<_, String>((emerg_res?, unverified_res?, alt_res?))
    })?;

    assert_example_14_4hop_chain(&emerg_prog)?;

    let expected_min_out = U256::from(5_000_000_203_156_720_707u128);
    let five_eth = U256::from(5_000_000_000_000_000_000u128);
    let (emerg_asset_out, emerg_min_out) = emerg_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find_map(|n| match &n.op {
            IrOp::Swap {
                asset_out,
                min_amount_out,
                ..
            } if n.label == "swap.emergency_swap_wbtc_to_eth" => {
                Some((*asset_out, *min_amount_out))
            }
            _ => None,
        })
        .ok_or_else(|| {
            String::from("missing IrOp::Swap `swap.emergency_swap_wbtc_to_eth` in Example 14")
        })?;
    if emerg_asset_out != AssetId::native(Chain::EthereumMainnet) {
        return Err(format!(
            "expected swap.emergency_swap_wbtc_to_eth asset_out == native ETH, got {emerg_asset_out}"
        ));
    }
    if emerg_min_out != Some(expected_min_out) || expected_min_out < five_eth {
        return Err(format!(
            "expected swap.emergency_swap_wbtc_to_eth min_amount_out == Some({expected_min_out}), got {emerg_min_out:?}"
        ));
    }

    if alt_unverified
        .ir
        .graph
        .nodes()
        .iter()
        .any(|n| n.label == "swap.emergency_swap_wbtc_to_eth")
    {
        return Err(String::from(
            "shrinking withdrawal below exact pinned 13,965,668 sats without exact-size quote MUST fail closed",
        ));
    }

    let alt_min_out = alt_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find_map(|n| match &n.op {
            IrOp::Swap { min_amount_out, .. } if n.label == "swap.emergency_swap_wbtc_to_eth" => {
                Some(*min_amount_out)
            }
            _ => None,
        })
        .ok_or_else(|| {
            String::from("missing IrOp::Swap `swap.emergency_swap_wbtc_to_eth` in alt-fee plan")
        })?;
    if alt_min_out == emerg_min_out || alt_prog.program_id == emerg_prog.program_id {
        return Err(format!(
            "changing emergency_swap_fee_and_impact_bps MUST mutate min_amount_out & program_id (alt={alt_min_out:?})"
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

fn build_repay_wrap_shares_src(repay_amount_expr: &str) -> String {
    format!(
        r#"
workspace "repay_wrap_shares_test" {{
  schema_version = "1.0.0"
  base_currency  = asset.weth_mainnet
  owner          = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
  mandate        = risk_mandate.default
}}

risk_mandate "default" {{
  chains           = ["mainnet"]
  protocols        = ["weth", "aave_v3", "uniswap_v4"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}}

asset "eth_mainnet" {{
  chain    = "mainnet"
  native   = true
  decimals = 18
  symbol   = "ETH"
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}}

asset "usdc_mainnet" {{
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
  symbol   = "USDC"
}}

asset "univ4_posm_mainnet" {{
  chain            = "mainnet"
  address          = "0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"
  decimals         = 0
  symbol           = "UNI-V4-POSM"
  receipt_standard = "erc721"
}}

position "weth_wrap" {{
  chain            = "mainnet"
  protocol         = "weth"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_mainnet
  pool_address     = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  base_currency    = asset.eth_mainnet
  layer_kind       = "wrapped_native"
}}

position "usdc_vault" {{
  chain            = "mainnet"
  protocol         = "weth"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_mainnet
  pool_address     = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  base_currency    = asset.usdc_mainnet
  layer_kind       = "wrapped_native"
}}

position "v4_nft" {{
  chain            = "mainnet"
  protocol         = "uniswap_v4"
  receipt_standard = "erc721"
  receipt_asset    = asset.univ4_posm_mainnet
  pool_address     = "0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"
  base_currency    = asset.eth_mainnet
  layer_kind       = "clmm_lp_nft"
}}

deposit "wrap_eth" {{
  position = position.weth_wrap
  chain    = "mainnet"
  protocol = "weth"
  asset    = asset.eth_mainnet
  amount   = units("1", asset.eth_mainnet)
}}

deposit "mint_wrong_share" {{
  position = position.usdc_vault
  chain    = "mainnet"
  protocol = "weth"
  asset    = asset.usdc_mainnet
  amount   = units("10", asset.usdc_mainnet)
}}

deposit "mint_nft" {{
  position = position.v4_nft
  chain    = "mainnet"
  protocol = "uniswap_v4"
  asset    = asset.eth_mainnet
  amount   = units("1", asset.eth_mainnet)
}}

repay "repay_weth" {{
  protocol = "aave_v3"
  market   = address("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")
  chain    = "mainnet"
  asset    = asset.weth_mainnet
  amount   = {repay_amount_expr}
}}
"#
    )
}

#[test]
fn repay_accepts_matching_erc20_wrap_shares_and_rejects_mismatched_shares_and_erc721_nft()
-> Result<(), String> {
    let opts = CompileOptions {
        mode: CompileMode::Plan,
        ..CompileOptions::default()
    };

    // 1. Matching fungible ERC-20 wrap shares (`Shares<asset.weth_mainnet>`) compile and wire edge!
    let ok_src = build_repay_wrap_shares_src("deposit.wrap_eth.outputs.receipt_shares");
    let ok_out = compile_str("repay_ok_wrap.hcl", &ok_src, None, &opts);
    if ok_out.diagnostics.has_errors() {
        return Err(format!(
            "repay with matching WETH9 wrap receipt_shares failed: {:?}",
            ok_out.diagnostics.diagnostics
        ));
    }
    let ok_prog = ok_out
        .program
        .ok_or_else(|| String::from("expected compiled program for matching WETH9 wrap repay"))?;
    let wrap_id = ok_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "deposit.wrap_eth")
        .map(|n| n.id)
        .ok_or_else(|| String::from("missing deposit.wrap_eth"))?;
    let repay_id = ok_prog
        .ir
        .graph
        .nodes()
        .iter()
        .find(|n| n.label == "repay.repay_weth")
        .map(|n| n.id)
        .ok_or_else(|| String::from("missing repay.repay_weth"))?;
    if !ok_prog
        .ir
        .graph
        .edges()
        .iter()
        .any(|e| e.from == wrap_id && e.to == repay_id)
    {
        return Err(String::from(
            "expected DataFlow edge from deposit.wrap_eth -> repay.repay_weth",
        ));
    }

    // 2. Wrong-asset `Shares` (`Shares<asset.usdc_mainnet>`) MUST fail with E3020!
    let wrong_src = build_repay_wrap_shares_src("deposit.mint_wrong_share.outputs.receipt_shares");
    let wrong_out = compile_str("repay_wrong_share.hcl", &wrong_src, None, &opts);
    if !wrong_out
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == DiagCode::E3020)
    {
        return Err(format!(
            "expected E3020 for wrong-asset Shares on repay.amount, got {:?}",
            wrong_out.diagnostics.diagnostics
        ));
    }

    // 3. ERC-721 `ReceiptNft` MUST still fail closed (E3004)!
    let nft_src = build_repay_wrap_shares_src("deposit.mint_nft.outputs.receipt_shares");
    let nft_out = compile_str("repay_nft.hcl", &nft_src, None, &opts);
    if !nft_out.diagnostics.has_errors()
        || !nft_out
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E3004)
    {
        return Err(format!(
            "expected E3004 error for ERC-721 ReceiptNft on repay.amount, got {:?}",
            nft_out.diagnostics.diagnostics
        ));
    }

    Ok(())
}

fn ex14_emergency_node_count(prog: &hpm_hcl::CompiledProgram) -> usize {
    prog.ir
        .graph
        .nodes()
        .iter()
        .filter(|n| EX14_EMERGENCY_LABELS.contains(&n.label.as_str()))
        .count()
}

fn bindings_from(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (String::from(*k), String::from(*v)))
        .collect()
}

struct Ex14QuoteCase<'a> {
    label: &'a str,
    vars: &'a [(&'a str, &'a str)],
    expected_nodes: usize,
}

const EX14_QUOTE_CASES: [Ex14QuoteCase<'static>; 8] = [
    Ex14QuoteCase {
        label: "default exact 13,965,668-sat breach",
        vars: &[("observed_health_bps", "15000")],
        expected_nodes: 4,
    },
    Ex14QuoteCase {
        label: "2-sat breach without quote (zero proportional scaling)",
        vars: &[
            ("observed_health_bps", "15000"),
            ("active_debt_weth", "0.000002"),
        ],
        expected_nodes: 0,
    },
    Ex14QuoteCase {
        label: "2-sat breach with insufficient live v4 quote",
        vars: &[
            ("observed_health_bps", "15000"),
            ("active_debt_weth", "0.000002"),
            ("verified_swap_quote_wbtc_sats", "2"),
            ("verified_swap_quote_eth", "0.000000359790780843"),
        ],
        expected_nodes: 0,
    },
    Ex14QuoteCase {
        label: "oversized breach without quote",
        vars: &[
            ("observed_health_bps", "15000"),
            ("active_debt_weth", "1600"),
            ("morpho_wbtc_deposited_sats", "1200000000"),
        ],
        expected_nodes: 0,
    },
    Ex14QuoteCase {
        label: "oversized breach with insufficient live quote (399.519 ETH)",
        vars: &[
            ("observed_health_bps", "15000"),
            ("active_debt_weth", "1600"),
            ("morpho_wbtc_deposited_sats", "1200000000"),
            ("verified_swap_quote_wbtc_sats", "1117253395"),
            ("verified_swap_quote_eth", "399.519590237857559668"),
        ],
        expected_nodes: 0,
    },
    Ex14QuoteCase {
        label: "oversized breach 1 wei below exact clearing quote",
        vars: &[
            ("observed_health_bps", "15000"),
            ("active_debt_weth", "1600"),
            ("morpho_wbtc_deposited_sats", "1200000000"),
            ("verified_swap_quote_wbtc_sats", "1117253395"),
            ("verified_swap_quote_eth", "401.203610974525135875"),
        ],
        expected_nodes: 0,
    },
    Ex14QuoteCase {
        label: "oversized breach with mismatched quote size (1117253396 != 1117253395)",
        vars: &[
            ("observed_health_bps", "15000"),
            ("active_debt_weth", "1600"),
            ("morpho_wbtc_deposited_sats", "1200000000"),
            ("verified_swap_quote_wbtc_sats", "1117253396"),
            ("verified_swap_quote_eth", "401.203610974525135876"),
        ],
        expected_nodes: 0,
    },
    Ex14QuoteCase {
        label: "oversized breach with exact-size clearing quote (1117253395 sats)",
        vars: &[
            ("observed_health_bps", "15000"),
            ("active_debt_weth", "1600"),
            ("morpho_wbtc_deposited_sats", "1200000000"),
            ("verified_swap_quote_wbtc_sats", "1117253395"),
            ("verified_swap_quote_eth", "401.203610974525135876"),
        ],
        expected_nodes: 4,
    },
];

#[test]
fn example_14_enforces_exact_size_quoter_matching_and_4hop_deleverage() -> Result<(), String> {
    let fixture = shared_example_fixture()?;
    let src = &fixture.example_14_src;

    std::thread::scope(|s| {
        let handles: Vec<_> = EX14_QUOTE_CASES
            .iter()
            .map(|case| {
                s.spawn(move || -> Result<(), String> {
                    let prog = compile_real_example(
                        EX14_REL_PATH,
                        src,
                        fixture,
                        bindings_from(case.vars),
                    )?;
                    let got = ex14_emergency_node_count(&prog);
                    if got != case.expected_nodes {
                        return Err(format!(
                            "case `{}`: expected {} emergency nodes, got {got}",
                            case.label, case.expected_nodes
                        ));
                    }
                    if case.expected_nodes == 4 {
                        assert_example_14_4hop_chain(&prog)?;
                    }
                    Ok(())
                })
            })
            .collect();
        for handle in handles {
            handle
                .join()
                .map_err(|_| String::from("example_14 quote case thread panicked"))??;
        }
        Ok(())
    })
}

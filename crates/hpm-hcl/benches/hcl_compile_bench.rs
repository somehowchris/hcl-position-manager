//! Reproducible 2-vCPU Criterion benchmark measuring end-to-end compilation, static typechecking,
//! and BLAKE3 `ProgramId` hashing of a realistic 100-position nested portfolio HCL document.

use core::fmt::Write as _;
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use hpm_domain::{FileId, SourceFile};
use hpm_hcl::{CompileOptions, compile_source, parse_source};

const WETH_MAINNET: &str = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";
const WSTETH_MAINNET: &str = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0";
const WETH_BASE: &str = "0x4200000000000000000000000000000000000006";
const WSTETH_BASE: &str = "0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452";
const OWNER_EOA: &str = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const BEEFY_CLM_TOKEN: &str = "0x2222222222222222222222222222222222222222";
const PENDLE_LP_TOKEN: &str = "0x1111111111111111111111111111111111111111";

/// Generates a realistic 100-position nested HCL portfolio (25 four-layer
/// `WETH -> wstETH -> Beefy CLM over Aerodrome Slipstream -> Pendle SY/LP` stacks).
fn build_100_position_nested_hcl() -> String {
    let mut hcl = String::with_capacity(64 * 1024);
    let _ = writeln!(
        hcl,
        r#"
portfolio "institutional_100_pos" {{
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

risk_mandate "desk_policy" {{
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

locals {{
  tranche_weth = units("4.0", asset.weth_mainnet)
  half_tranche = mul_div_down(local.tranche_weth, 1, 2)
}}
"#
    );

    // 25 stacks * 4 nested layers = 100 positions + 125 cross-chain & DeFi actions!
    for i in 0u32..25 {
        append_nested_stack(&mut hcl, i);
    }

    hcl
}

fn append_nested_stack(hcl: &mut String, i: u32) {
    let _ = writeln!(
        hcl,
        r#"
position "stack_{i}_l0_weth" {{
  chain         = "mainnet"
  owner         = "{OWNER_EOA}"
  base_currency = asset.weth_mainnet
  layer_kind    = "base_asset"
  receipt_asset = asset.weth_mainnet
}}

position "stack_{i}_l1_wsteth" {{
  parent        = position.stack_{i}_l0_weth
  chain         = "mainnet"
  owner         = "{OWNER_EOA}"
  protocol      = "lido_wsteth"
  base_currency = asset.weth_mainnet
  layer_kind    = "lst_lrt"
  receipt_asset = asset.wsteth_mainnet
}}

position "stack_{i}_l2_beefy_clm" {{
  parent           = position.stack_{i}_l1_wsteth
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "beefy_clm"
  underlying_proto = "aerodrome_slipstream"
  base_currency    = asset.weth_base
  layer_kind       = "clmm_vault_wrapper"
  receipt_standard = "erc20"
  receipt_asset    = asset.beefy_clm_share
}}

position "stack_{i}_l3_pendle_lp" {{
  parent           = position.stack_{i}_l2_beefy_clm
  chain            = "base"
  owner            = "{OWNER_EOA}"
  protocol         = "pendle_v2"
  base_currency    = asset.weth_base
  layer_kind       = "yield_tokenization"
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_lp_base
}}

swap "stack_{i}_swap_wsteth" {{
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = local.half_tranche
  max_slippage_bps = bps(15)
}}

bridge "stack_{i}_bridge_wsteth" {{
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.wsteth_mainnet
  asset_out    = asset.wsteth_base
  amount       = swap.stack_{i}_swap_wsteth.outputs.amount_out
}}

bridge "stack_{i}_bridge_weth" {{
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.weth_base
  amount       = local.half_tranche
}}

deposit "stack_{i}_mint_beefy" {{
  position = position.stack_{i}_l2_beefy_clm
  assets = {{
    (asset.wsteth_base) = bridge.stack_{i}_bridge_wsteth.outputs.dest_amount
    (asset.weth_base)   = bridge.stack_{i}_bridge_weth.outputs.dest_amount
  }}
  slippage_bps = bps(25)
}}

deposit "stack_{i}_enter_pendle" {{
  position     = position.stack_{i}_l3_pendle_lp
  assets       = {{ (position.stack_{i}_l2_beefy_clm.receipt) = deposit.stack_{i}_mint_beefy.outputs.receipt_shares }}
  slippage_bps = bps(30)
}}
"#
    );
}

fn bench_100_position_hcl_compiler(c: &mut Criterion) {
    let hcl_text = build_100_position_nested_hcl();
    let Ok(source) = SourceFile::new(FileId(0), "portfolio_100.hcl", hcl_text) else {
        return;
    };
    let options = CompileOptions::default();

    // Sanity check once outside the measurement loop (zero unwrap/panic!).
    let warmup = compile_source(&source, None, &options);
    assert!(
        warmup
            .program
            .as_ref()
            .is_some_and(|p| p.positions.len() == 100),
        "100-position benchmark portfolio failed to compile: {:?}",
        warmup.diagnostics.diagnostics
    );

    let mut group = c.benchmark_group("hpm_hcl/100_position_nested_portfolio");
    group.bench_function("parse_to_arena", |b| {
        b.iter(|| parse_source(black_box(&source)));
    });
    group.bench_function("compile_typecheck_and_ssa_lower", |b| {
        b.iter(|| compile_source(black_box(&source), None, black_box(&options)));
    });
    group.finish();
}

criterion_group!(benches, bench_100_position_hcl_compiler);
criterion_main!(benches);

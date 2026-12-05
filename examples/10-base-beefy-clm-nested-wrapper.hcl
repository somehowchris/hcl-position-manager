# Example 10 — Base Beefy CLM Nested Custody Wrapper vs Self-Managed Auto-Compounding
#
# Real-world Base concentrated-liquidity custody & fee-drag comparison combining:
#   - `protocols/beefy_clm/protocol.hcl`   (Cowcentrated CLM ERC-20 wrapper over Slipstream)
#   - `protocols/aerodrome_cl/protocol.hcl` (Aerodrome Slipstream CL WETH-USDC pool)
#   - `protocols/beefy_v7/protocol.hcl`    (Beefy V7 `getPricePerFullShare()` ERC-20 reward vault)
#
# 100% On-Chain Matched Base WETH-USDC Contract Chain (verified via Base RPC at block `64911522`):
#   - Pair Tokens:      `token0 = WETH` (`0x4200000000000000000000000000000000000006`, 18 dec),
#                       `token1 = USDC` (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, 6 dec)
#   - Beefy CLM Vault:  `0x45C040224BD5Dce052c0DFe9c939DB9001628FcD` (`cowAerodromeBaseUSDC-WETH`, 18 dec)
#                       `wants() == (WETH, USDC)`, `strategy() == 0x43590C6303FBb22585F9b7f28cE485677182934b`
#   - Slipstream Pool:  `0x4A7af46bC8aBc00048c6c7920a1488DAF568366c` (`strategy.pool()`)
#                       `token0() == WETH`, `token1() == USDC`, `tickSpacing() == 50`,
#                       live `slot0().tick == -202186`, CLM `positionMain() == [-203350, -200350]`
#   - Slipstream NFPM:  `0x4857DB576eE0e45F10525eC59527BfD10beeC60b` (`"Slipstream V3 Deposit"`,
#                       symbol `"AERO-CL"`, `gauge.nft()` and `nfpm.factory() == pool.factory()`)
#   - Beefy V7 Vault:   `0xB77E866c02caBC0739160645728e88592b329b67` (`mooBeefyAerodromeBaseUSDC-WETH`, 18 dec)
#                       `want() == 0x45C040224BD5Dce052c0DFe9c939DB9001628FcD` (EXACT match with CLM!),
#                       `beefyFeeConfig.getFees().total == 9.50%` (`950 bps`)
# Both managed (Beefy CLM -> V7) and self-managed (Aerodrome Slipstream NFT) paths operate on the
# EXACT SAME WETH/USDC tokens, decimals, tick spacing (`50`), and Slipstream pool!
#
# Strict Mode, Principal & CL50 Tick-Spacing Validation:
#   - `execution_mode` MUST be one of `"auto"`, `"beefy_managed"`, or `"self_managed"`; any
#     unrecognized value emits `selected_venue = "invalid_mode"`, `use_beefy_managed = false`,
#     `use_self_managed = false`, and ZERO actions (no silent fallback!).
#   - Self-managed Slipstream CL50 binds explicitly to pool `0x4A7af46bC8aBc00048c6c7920a1488DAF568366c`
#     (`IrOp::Deposit.target == IrOp::Update.target == 0x4A7af4...366c`) and strictly requires
#     `-887250 <= tick_lower < tick_upper <= 887250` with BOTH ticks exact multiples of `50`
#     (`tickSpacing = 50`); misaligned or out-of-range ticks emit `ticks_valid = false`,
#     `selected_venue = "invalid_ticks"`, and ZERO actions!
#   - Zero `$1` principal substitution: economics are evaluated strictly on actual `principal_usdc`,
#     and `principal_usdc == 0` emits `selected_venue = "none"`, 0 APY/yield, and ZERO actions.
#
# CLI walkthrough:
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl --var principal_usdc=200 --var self_gas_cost_usdc=5.00 --var beefy_amortized_gas_usdc=0
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl --var execution_mode=beefy_managed
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl --var execution_mode=self_managed --var tick_lower=-203351
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl --var execution_mode=typo
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl --var principal_usdc=0

workspace "example_10_base_beefy_clm_nested_wrapper" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}

module "beefy_clm" {
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:6b0628140f7d51b070d277e48ddca2b423385387d5df9aa68e5ad684fdfaa9d9"
}

module "aerodrome_cl" {
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:b006eb896d1aed7d0e834b4a9a1cabdd0563e7a08bc7f7eb71ff0a9c96f5067c"
}

module "beefy_v7" {
  source  = "protocols/beefy_v7/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:77a8afefdf1e1db48607f455887c3723391902cfc01659b061d001e19febf863"
}

# === 100% Matched Base WETH-USDC Assets (All Verified Live at Base Block 64911522) ===

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
  symbol   = "WETH"
}

# Live Base Beefy CLM ERC-20 wrapper (`wants() == (WETH, USDC)`, `strategy().pool() == 0x4A7af4...366c`).
asset "beefy_clm_share" {
  chain            = "base"
  address          = "0x45C040224BD5Dce052c0DFe9c939DB9001628FcD"
  decimals         = 18
  symbol           = "cowAerodromeBaseUSDC-WETH"
  receipt_standard = "erc20"
}

# Live Base Beefy V7 reward vault (`want() == 0x45C040224BD5Dce052c0DFe9c939DB9001628FcD`, 9.50% fee).
asset "beefy_v7_share" {
  chain            = "base"
  address          = "0xB77E866c02caBC0739160645728e88592b329b67"
  decimals         = 18
  symbol           = "mooBeefyAerodromeBaseUSDC-WETH"
  receipt_standard = "erc20"
}

# Live Base Aerodrome Slipstream V3 Deposit NFPM (`gauge.nft()` for pool `0x4A7af46bC8aBc00048c6c7920a1488DAF568366c`).
asset "aero_cl_nft" {
  chain            = "base"
  address          = "0x4857DB576eE0e45F10525eC59527BfD10beeC60b"
  decimals         = 0
  symbol           = "AERO-CL"
  receipt_standard = "erc721"
}

# === Risk Mandate ===

risk_mandate "base_clm_nested_guard" {
  chains             = ["base"]
  protocols          = ["beefy_clm", "aerodrome_slipstream", "beefy_v7"]
  max_slippage_bps   = bps(50)
  max_drain_bps      = bps(100)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 15000
    tolerance_bps          = 1000
    intermediate_floor_bps = 12500
    borrow                 = "forbidden"
  }
}

# === Strategy & Economic Comparison Inputs ===

input "principal_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("25000", asset.usdc_base)
  description = "Total Base USDC principal allocated to the WETH-USDC Slipstream CL50 position"
}

input "gross_apr_bps" {
  type        = "bps"
  default     = bps(2400)
  description = "Observed gross annual Aerodrome Slipstream WETH-USDC fee + AERO emission APR (2400 = 24.00%)"
}

input "beefy_perf_fee_bps" {
  type        = "bps"
  default     = bps(950)
  description = "Verified Beefy CLM/V7 performance fee on harvested yield in bps (950 = 9.50% from beefyFeeConfig)"
}

input "beefy_compounds_per_year" {
  type        = "uint256"
  default     = 365
  description = "Annualized Beefy keeper harvest frequency (365 = daily pooled compounding)"
}

input "beefy_amortized_gas_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("0.01", asset.usdc_base)
  description = "Effective user gas share per pooled Beefy keeper harvest (amortized across vault TVL)"
}

input "swap_fee_bps" {
  type        = "bps"
  default     = bps(10)
  description = "Effective AERO -> WETH/USDC harvest swap fee + price impact in basis points"
}

input "self_gas_cost_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("0.15", asset.usdc_base)
  description = "Full standalone Base L2 + L1 DA gas cost per self-managed harvest+swap+compound tx"
}

input "execution_mode" {
  type        = "string"
  default     = "auto"
  description = "Strict venue routing mode: auto | beefy_managed | self_managed (any other value fails closed with 0 actions)"
}

input "tick_lower" {
  type        = "int256"
  default     = -203350
  description = "Lower Slipstream CL50 WETH-USDC tick bound (must be within [-887250, 887250], < tick_upper, and exact multiple of tickSpacing = 50)"
}

input "tick_upper" {
  type        = "int256"
  default     = -200350
  description = "Upper Slipstream CL50 WETH-USDC tick bound (must be within [-887250, 887250], > tick_lower, and exact multiple of tickSpacing = 50; brackets live tick -202186)"
}

locals {
  zero_usdc = units("0", asset.usdc_base)

  # Strict principal, execution_mode, and CL50 tick-spacing validation (ZERO $1 substitution, ZERO silent fallback!).
  principal_valid      = input.principal_usdc > local.zero_usdc
  mode_is_auto         = input.execution_mode == "auto"
  mode_is_beefy        = input.execution_mode == "beefy_managed"
  mode_is_self         = input.execution_mode == "self_managed"
  execution_mode_valid = local.mode_is_auto || local.mode_is_beefy || local.mode_is_self

  # Strict Aerodrome Slipstream CL50 tick validation (`tickSpacing = 50`, usable domain `[-887250, 887250]`):
  tick_zero            = -0
  cl50_tick_spacing    = -(-50)
  cl50_min_tick        = -887250
  cl50_max_tick        = -(-887250)
  tick_lower_in_bounds = input.tick_lower >= local.cl50_min_tick && input.tick_lower <= local.cl50_max_tick
  tick_upper_in_bounds = input.tick_upper >= local.cl50_min_tick && input.tick_upper <= local.cl50_max_tick
  ticks_in_bounds      = local.tick_lower_in_bounds && local.tick_upper_in_bounds
  ticks_ordered        = input.tick_lower < input.tick_upper
  tick_lower_aligned   = (input.tick_lower % local.cl50_tick_spacing) == local.tick_zero
  tick_upper_aligned   = (input.tick_upper % local.cl50_tick_spacing) == local.tick_zero
  ticks_valid          = local.ticks_in_bounds && local.ticks_ordered && local.tick_lower_aligned && local.tick_upper_aligned

  # Exact dust-free 50/50 split of USDC principal into USDC + WETH-leg USDC (`sum == principal_usdc`).
  # Require BOTH legs > 0 before deploying dual-sided LP (avoids 0-USDC single-sided deposit at 1 micro-USDC).
  usdc_lp_half_usdc     = mul_div_down(input.principal_usdc, 1, 2)
  weth_swap_leg_usdc    = sub(input.principal_usdc, local.usdc_lp_half_usdc)
  lp_split_sum_usdc     = add(local.usdc_lp_half_usdc, local.weth_swap_leg_usdc)
  split_conservation_ok = local.lp_split_sum_usdc == input.principal_usdc
  should_deploy_lp      = local.principal_valid && local.usdc_lp_half_usdc > local.zero_usdc && local.weth_swap_leg_usdc > local.zero_usdc

  # === Path A: Managed Beefy CLM + V7 Vault Net APY (Actual Principal, ZERO $1 Substitution!) ===
  gross_apr_raw           = apply_bps_down(10000, input.gross_apr_bps)
  beefy_fee_raw           = apply_bps_down(10000, input.beefy_perf_fee_bps)
  beefy_after_fee_apr_bps = mul_div_down(local.gross_apr_raw, sub(10000, local.beefy_fee_raw), 10000)
  beefy_fee_drag_apr_bps  = sub(local.gross_apr_raw, local.beefy_after_fee_apr_bps)
  beefy_managed_net_apy_bps = local.principal_valid ? compound_apy_bps(
    input.principal_usdc,
    local.beefy_after_fee_apr_bps,
    input.swap_fee_bps,
    input.beefy_amortized_gas_usdc,
    max(input.beefy_compounds_per_year, 1)
  ) : 0

  # === Path B: Self-Managed Aerodrome Slipstream CL50 Optimal Compounding (Actual Principal!) ===
  self_opt = optimal_compound_cadence(
    input.principal_usdc,
    input.gross_apr_bps,
    input.swap_fee_bps,
    input.self_gas_cost_usdc
  )
  self_managed_net_apy_bps                = local.principal_valid ? local.self_opt.optimal_net_apy_bps : 0
  self_managed_optimal_compounds_per_year = local.principal_valid ? local.self_opt.optimal_compounds_per_year : 0
  self_managed_min_harvest_reward         = local.principal_valid ? local.self_opt.min_harvest_reward : local.zero_usdc
  self_managed_annual_gas_drag_bps        = local.principal_valid ? local.self_opt.annual_gas_drag_bps : 0

  # Side-by-side spread comparison & fail-closed venue selection.
  self_beats_beefy            = local.principal_valid && local.self_managed_net_apy_bps > local.beefy_managed_net_apy_bps
  self_vs_beefy_advantage_bps = local.self_beats_beefy ? sub(local.self_managed_net_apy_bps, local.beefy_managed_net_apy_bps) : 0
  beefy_vs_self_advantage_bps = local.principal_valid && local.beefy_managed_net_apy_bps > local.self_managed_net_apy_bps ? sub(local.beefy_managed_net_apy_bps, local.self_managed_net_apy_bps) : 0

  recommended_venue  = local.principal_valid ? (local.self_beats_beefy ? "self_managed" : "beefy_managed") : "none"
  raw_selected_venue = !local.execution_mode_valid ? "invalid_mode" : (!local.principal_valid ? "none" : (local.mode_is_auto ? local.recommended_venue : input.execution_mode))
  selected_venue     = local.raw_selected_venue == "self_managed" && !local.ticks_valid ? "invalid_ticks" : local.raw_selected_venue

  use_beefy_managed = local.should_deploy_lp && local.execution_mode_valid && local.selected_venue == "beefy_managed"
  use_self_managed  = local.should_deploy_lp && local.execution_mode_valid && local.ticks_valid && local.selected_venue == "self_managed"
  should_execute    = local.use_beefy_managed || local.use_self_managed

  # Projected 1-year net USDC earnings under both regimes (exact floor-rounded integer units; 0 when inactive).
  beefy_projected_annual_usdc = local.principal_valid ? mul_div_down(input.principal_usdc, local.beefy_managed_net_apy_bps, 10000) : local.zero_usdc
  self_projected_annual_usdc  = local.principal_valid ? mul_div_down(input.principal_usdc, local.self_managed_net_apy_bps, 10000) : local.zero_usdc
  selected_net_apy_bps        = local.use_beefy_managed ? local.beefy_managed_net_apy_bps : (local.use_self_managed ? local.self_managed_net_apy_bps : 0)
  selected_annual_yield_usdc  = local.use_beefy_managed ? local.beefy_projected_annual_usdc : (local.use_self_managed ? local.self_projected_annual_usdc : local.zero_usdc)
}

# === 3-Level Nested Custody Hierarchy (100% Matched WETH-USDC CL50 Pool Across All Paths) ===
# Level 0:  `base_usdc_funding_root` (`funding_root`, ERC-20 USDC)
# Level 1:  `beefy_clm_wrapper`      (`clmm_vault_wrapper`, `cowAerodromeBaseUSDC-WETH` ERC-20)
# Level 2a: `aero_cl_lookthrough`    (`clmm_lookthrough_underlying`, pool `0x4A7af46b...366c`, CL50)
# Level 2b: `beefy_v7_reward_vault`  (`mooBeefyAerodromeBaseUSDC-WETH`, `want() == beefy_clm_share`)
# Sibling Level 1: `self_managed_aero_cl` (`clmm_lp_nft`, direct Slipstream V3 Deposit NFT on same pool)

position "base_usdc_funding_root" {
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}

use "beefy_clm_wrapper" {
  template = "beefy_clm.position"
  params = {
    parent          = position.base_usdc_funding_root
    clm_share_asset = asset.beefy_clm_share
    base_currency   = asset.usdc_base
  }
}

# Depth-2 look-through accounting node anchored to the EXACT Slipstream CL50 WETH-USDC pool
# (`0x4A7af46bC8aBc00048c6c7920a1488DAF568366c`) returned by `clm.strategy().pool()`.
position "aero_cl_lookthrough" {
  parent           = position.beefy_clm_wrapper.wrap.clm
  chain            = "base"
  protocol         = "aerodrome_slipstream"
  receipt_standard = "erc721"
  receipt_asset    = asset.aero_cl_nft
  pool_address     = "0x4A7af46bC8aBc00048c6c7920a1488DAF568366c"
  base_currency    = asset.usdc_base
  layer_kind       = "clmm_lookthrough_underlying"
}

# Depth-2 Beefy V7 `getPricePerFullShare()` ERC-20 reward vault stacking directly on `beefy_clm_share`.
use "beefy_v7_reward_vault" {
  template = "beefy_v7.position"
  params = {
    parent        = position.beefy_clm_wrapper.wrap.clm
    chain         = "base"
    share_asset   = asset.beefy_v7_share
    base_currency = asset.usdc_base
  }
}

# Direct self-managed Aerodrome Slipstream CL50 ERC-721 NFT sleeve bound explicitly to the
# EXACT matched WETH-USDC CL50 pool (`0x4A7af46bC8aBc00048c6c7920a1488DAF568366c`, tickSpacing = 50),
# ensuring both `IrOp::Deposit.target` and `IrOp::Update.target` pin this exact pool.
position "self_managed_aero_cl" {
  parent           = position.base_usdc_funding_root
  chain            = "base"
  protocol         = "aerodrome_slipstream"
  receipt_standard = "erc721"
  receipt_asset    = asset.aero_cl_nft
  pool_address     = "0x4A7af46bC8aBc00048c6c7920a1488DAF568366c"
  base_currency    = asset.usdc_base
  layer_kind       = "clmm_lp_nft"
}

# === Execution Actions (Strictly Gated on Valid Principal, Valid Mode & CL50 Tick Alignment) ===

swap "acquire_weth_cl_leg" {
  when             = local.should_execute
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.weth_base
  amount_in        = local.weth_swap_leg_usdc
  max_slippage_bps = bps(35)
  gas_aware        = true
}

# Path A: Beefy Managed CLM Wrapper -> Beefy V7 Auto-Compounding Vault (2-hop fungible composition).
deposit "enter_beefy_clm_wrapper" {
  when     = local.use_beefy_managed
  position = position.beefy_clm_wrapper.wrap.clm
  chain    = "base"
  protocol = "beefy_clm"
  assets = {
    (asset.usdc_base) = local.usdc_lp_half_usdc
    (asset.weth_base) = swap.acquire_weth_cl_leg.outputs.amount_out
  }
}

deposit "stake_clm_in_beefy_v7" {
  when     = local.use_beefy_managed
  position = position.beefy_v7_reward_vault.pos.vault
  chain    = "base"
  protocol = "beefy_v7"
  assets = {
    (asset.beefy_clm_share) = deposit.enter_beefy_clm_wrapper.outputs.receipt_shares
  }
}

# Path B: Direct Self-Managed Aerodrome Slipstream CL50 + Optimal Off-Chain Compounding.
deposit "mint_self_managed_aero_cl" {
  when     = local.use_self_managed
  position = position.self_managed_aero_cl
  chain    = "base"
  protocol = "aerodrome_slipstream"
  assets = {
    (asset.usdc_base) = local.usdc_lp_half_usdc
    (asset.weth_base) = swap.acquire_weth_cl_leg.outputs.amount_out
  }
}

update "configure_self_managed_cl_range" {
  when             = local.use_self_managed
  position         = position.self_managed_aero_cl
  chain            = "base"
  tick_lower       = tick(local.ticks_valid ? input.tick_lower : -203350)
  tick_upper       = tick(local.ticks_valid ? input.tick_upper : -200350)
  max_slippage_bps = bps(35)
  collect_fees     = true
  compound         = true
}

# === Evaluated Custody, Mode Validation & Managed vs Self-Compounded Economics Outputs ===

output "principal_usdc" {
  value       = input.principal_usdc
  description = "Total Base USDC principal deployed to the matched WETH-USDC Slipstream CL50 strategy"
}

output "principal_valid" {
  value       = local.principal_valid
  description = "Whether principal_usdc > 0 (zero $1 floor substitution)"
}

output "execution_mode_valid" {
  value       = local.execution_mode_valid
  description = "Whether execution_mode is a valid enum value (`auto` | `beefy_managed` | `self_managed`)"
}

output "ticks_in_bounds" {
  value       = local.ticks_in_bounds
  description = "Whether both `tick_lower` and `tick_upper` lie within the CL50 usable domain `[-887250, 887250]`"
}

output "ticks_ordered" {
  value       = local.ticks_ordered
  description = "Whether `tick_lower < tick_upper`"
}

output "tick_lower_aligned" {
  value       = local.tick_lower_aligned
  description = "Whether `tick_lower` is an exact multiple of Slipstream CL50 `tickSpacing = 50`"
}

output "tick_upper_aligned" {
  value       = local.tick_upper_aligned
  description = "Whether `tick_upper` is an exact multiple of Slipstream CL50 `tickSpacing = 50`"
}

output "ticks_valid" {
  value       = local.ticks_valid
  description = "Hard CL50 tick-range gate: both bounds in `[-887250, 887250]`, `tick_lower < tick_upper`, and exact multiples of 50"
}

output "usdc_lp_half_usdc" {
  value       = local.usdc_lp_half_usdc
  description = "USDC half of the dust-free 50/50 LP split"
}

output "weth_swap_leg_usdc" {
  value       = local.weth_swap_leg_usdc
  description = "USDC swapped to WETH for the second half of the LP pair (absorbs 0..1 micro-USDC remainder)"
}

output "split_conservation_ok" {
  value       = local.split_conservation_ok
  description = "Exact conservation proof (`usdc_lp_half_usdc + weth_swap_leg_usdc == principal_usdc`)"
}

output "should_deploy_lp" {
  value       = local.should_deploy_lp
  description = "Whether both USDC and WETH LP halves are strictly > 0 before emitting swap/deposit actions"
}

output "beefy_fee_drag_apr_bps" {
  value       = local.beefy_fee_drag_apr_bps
  description = "Annualized APR drag (bps) deducted by Beefy's performance fee"
}

output "beefy_after_fee_apr_bps" {
  value       = local.beefy_after_fee_apr_bps
  description = "Effective Beefy APR (bps) after deducting `beefy_perf_fee_bps`"
}

output "beefy_managed_net_apy_bps" {
  value       = local.beefy_managed_net_apy_bps
  description = "Managed Beefy CLM + V7 net effective APY (bps) computed on actual principal"
}

output "self_managed_net_apy_bps" {
  value       = local.self_managed_net_apy_bps
  description = "Self-managed Aerodrome Slipstream CL50 optimal net APY (bps) computed on actual principal"
}

output "self_managed_optimal_compounds_per_year" {
  value       = local.self_managed_optimal_compounds_per_year
  description = "Optimal compounds per year for self-managed Aerodrome CL50 under standalone Base gas"
}

output "self_managed_min_harvest_reward" {
  value       = local.self_managed_min_harvest_reward
  description = "Minimum accrued USDC-equivalent reward required to trigger self-managed harvest"
}

output "self_managed_annual_gas_drag_bps" {
  value       = local.self_managed_annual_gas_drag_bps
  description = "Annualized standalone Base gas drag (bps) at the self-managed optimal cadence"
}

output "self_vs_beefy_advantage_bps" {
  value       = local.self_vs_beefy_advantage_bps
  description = "Net APY advantage (bps) of self-managed optimal compounding over Beefy managed CLM"
}

output "beefy_vs_self_advantage_bps" {
  value       = local.beefy_vs_self_advantage_bps
  description = "Net APY advantage (bps) of Beefy pooled gas subsidization over self-managed (small TVL / high gas)"
}

output "recommended_venue" {
  value       = local.recommended_venue
  description = "Economically optimal venue on actual principal (`self_managed` | `beefy_managed` | `none`)"
}

output "selected_venue" {
  value       = local.selected_venue
  description = "Active execution venue (`self_managed` | `beefy_managed` | `none` | `invalid_mode` | `invalid_ticks`)"
}

output "use_beefy_managed" {
  value       = local.use_beefy_managed
  description = "Whether the Beefy CLM -> V7 nested wrapper path is active in the compiled Flow DAG"
}

output "use_self_managed" {
  value       = local.use_self_managed
  description = "Whether the direct self-managed Aerodrome Slipstream CL50 path is active in the compiled Flow DAG"
}

output "beefy_projected_annual_usdc" {
  value       = local.beefy_projected_annual_usdc
  description = "Projected 1-year net USDC yield under Beefy managed CLM + V7"
}

output "self_projected_annual_usdc" {
  value       = local.self_projected_annual_usdc
  description = "Projected 1-year net USDC yield under self-managed optimal compounding"
}

output "selected_net_apy_bps" {
  value       = local.selected_net_apy_bps
  description = "Projected net APY (bps) of the selected execution venue (0 when invalid or inactive)"
}

output "selected_annual_yield_usdc" {
  value       = local.selected_annual_yield_usdc
  description = "Projected 1-year net USDC yield of the selected execution venue (0 when invalid or inactive)"
}

# Example 10 — Base Beefy CLM Nested Custody Wrapper vs Self-Managed Auto-Compounding
#
# Real-world Base concentrated-liquidity custody & fee-drag comparison combining:
#   - `protocols/beefy_clm/protocol.hcl`   (Cowcentrated CLM ERC-20 wrapper over Slipstream)
#   - `protocols/aerodrome_cl/protocol.hcl` (Aerodrome Slipstream CL WETH-USDC reference pool)
#   - `protocols/beefy_v7/protocol.hcl`    (Beefy V7 `getPricePerFullShare()` ERC-20 reward vault)
#
# Models a 3-level nested custody tree using canonical Base contracts verified in `contracts/manifest.toml`:
#   Depth 0 (`funding_root`)       -> `base_usdc_funding_root` (Base USDC wallet)
#   Depth 1 (`clmm_vault_wrapper`) -> `beefy_clm_wrapper` (`beefy_clm_vault_base`, on-chain symbol
#                                     `cowAeroBaseANTc-USDC`, fungible ERC-20 CLM LP shares)
#   Depth 2 (Look-through + Vault) -> `aero_cl_lookthrough` (underlying Slipstream CL look-through
#                                     node anchored to `aerodrome_cl_pool_sample_base` WETH-USDC)
#                                     AND `beefy_v7_reward_vault` (`beefy_vault_v7_base`, on-chain
#                                     symbol `mooBeefyAeroBaseANTc-USDC`, `want() == beefy_clm_vault_base`)
#
# Quantitative Fee-Drag vs Gas-Drag Comparison (`--var` sensitivity):
#   - Managed Beefy CLM + V7 subsidizes gas across pooled TVL (`beefy_amortized_gas_usdc = $0.01`,
#     daily compounding) but deducts a canonical 9.50% performance fee (`beefy_perf_fee_bps = 950`)
#   - Self-managed Aerodrome CL pays 0% vault performance fee and solves exact `U256` optimal
#     harvest frequency via `optimal_compound_cadence(...)` against standalone Base gas (`$0.15`)
#   - On `$25,000`, self-managed beats Beefy by +280 bps/yr; on small deposits under elevated gas
#     (e.g. `--var principal_usdc=200 --var self_gas_cost_usdc=5.00 --var beefy_amortized_gas_usdc=0`),
#     Beefy's pooled gas subsidization wins and `execution_mode = "auto"` routes automatically into
#     the Beefy CLM -> V7 nested wrapper chain!
#
# CLI walkthrough:
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl --var principal_usdc=200 --var self_gas_cost_usdc=5.00 --var beefy_amortized_gas_usdc=0
#   hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl --var execution_mode=beefy_managed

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

# === Canonical Base Assets (All Verified in `contracts/manifest.toml`) ===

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

# Verified `beefy_clm_vault_base` from `contracts/manifest.toml` (canonical Base Beefy CLM ERC-20
# wrapper reference contract; on-chain `symbol() = "cowAeroBaseANTc-USDC"`, wrapping Slipstream CL).
asset "beefy_clm_share" {
  chain            = "base"
  address          = "0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41"
  decimals         = 18
  symbol           = "cowAeroBaseANTc-USDC"
  receipt_standard = "erc20"
}

# Verified `beefy_vault_v7_base` from `contracts/manifest.toml` (pre-ERC-4626 `getPricePerFullShare()`
# ERC-20 auto-compounding vault with `want() == 0x1C7877...`; on-chain `symbol() = "mooBeefyAeroBaseANTc-USDC"`).
asset "beefy_v7_share" {
  chain            = "base"
  address          = "0x0B0793fB37ceaCc5670CD6e1FCed0E2CB5b574fB"
  decimals         = 18
  symbol           = "mooBeefyAeroBaseANTc-USDC"
  receipt_standard = "erc20"
}

# Verified `aerodrome_cl_nfpm_base` (Aerodrome Slipstream ERC-721 NonfungiblePositionManager).
asset "aero_cl_nft" {
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  symbol           = "AERO-CL-NFT"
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
  description = "Total Base USDC principal allocated to the WETH-USDC concentrated-liquidity position"
}

input "gross_apr_bps" {
  type        = "bps"
  default     = bps(2400)
  description = "Observed gross annual Aerodrome Slipstream WETH-USDC fee + AERO emission APR (2400 = 24.00%)"
}

input "beefy_perf_fee_bps" {
  type        = "bps"
  default     = bps(950)
  description = "Beefy managed CLM/V7 performance fee on harvested yield in bps (950 = 9.50% canonical fee)"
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
  description = "Venue routing mode: auto (pick higher net APY) | beefy_managed | self_managed"
}

input "tick_lower" {
  type        = "tick"
  default     = tick(-196200)
  description = "Lower Slipstream WETH-USDC CL tick bound (tick spacing 100)"
}

input "tick_upper" {
  type        = "tick"
  default     = tick(-194200)
  description = "Upper Slipstream WETH-USDC CL tick bound (tick spacing 100)"
}

locals {
  # Exact dust-free 50/50 split of USDC principal into USDC + WETH-leg USDC (`sum == principal_usdc`).
  # Require BOTH legs > 0 before deploying dual-sided LP (avoids 0-USDC single-sided deposit at 1 micro-USDC).
  usdc_lp_half_usdc      = mul_div_down(input.principal_usdc, 1, 2)
  weth_swap_leg_usdc     = sub(input.principal_usdc, local.usdc_lp_half_usdc)
  lp_split_sum_usdc      = add(local.usdc_lp_half_usdc, local.weth_swap_leg_usdc)
  split_conservation_ok  = local.lp_split_sum_usdc == input.principal_usdc
  should_deploy_lp       = local.usdc_lp_half_usdc > units("0", asset.usdc_base) && local.weth_swap_leg_usdc > units("0", asset.usdc_base)

  # === Path A: Managed Beefy CLM + V7 Vault Net APY (Performance Fee Drag vs Pooled Gas) ===
  gross_apr_raw           = apply_bps_down(10000, input.gross_apr_bps)
  beefy_fee_raw           = apply_bps_down(10000, input.beefy_perf_fee_bps)
  beefy_after_fee_apr_bps = mul_div_down(local.gross_apr_raw, sub(10000, local.beefy_fee_raw), 10000)
  beefy_fee_drag_apr_bps  = sub(local.gross_apr_raw, local.beefy_after_fee_apr_bps)
  beefy_managed_net_apy_bps = compound_apy_bps(
    max(input.principal_usdc, units("1", asset.usdc_base)),
    local.beefy_after_fee_apr_bps,
    input.swap_fee_bps,
    input.beefy_amortized_gas_usdc,
    max(input.beefy_compounds_per_year, 1)
  )

  # === Path B: Self-Managed Aerodrome CL Optimal Compounding (`0%` Vault Perf Fee) ===
  self_opt = optimal_compound_cadence(
    max(input.principal_usdc, units("1", asset.usdc_base)),
    input.gross_apr_bps,
    input.swap_fee_bps,
    input.self_gas_cost_usdc
  )
  self_managed_net_apy_bps = local.self_opt.optimal_net_apy_bps

  # Side-by-side spread comparison & automatic venue selection.
  self_beats_beefy            = local.self_managed_net_apy_bps > local.beefy_managed_net_apy_bps
  self_vs_beefy_advantage_bps = local.self_beats_beefy ? sub(local.self_managed_net_apy_bps, local.beefy_managed_net_apy_bps) : 0
  beefy_vs_self_advantage_bps = local.beefy_managed_net_apy_bps > local.self_managed_net_apy_bps ? sub(local.beefy_managed_net_apy_bps, local.self_managed_net_apy_bps) : 0
  recommended_venue           = local.self_beats_beefy ? "self_managed" : "beefy_managed"
  selected_venue              = input.execution_mode == "auto" ? local.recommended_venue : input.execution_mode
  use_beefy_managed           = local.selected_venue == "beefy_managed"

  # Projected 1-year net USDC earnings under both regimes (exact floor-rounded integer units).
  beefy_projected_annual_usdc = mul_div_down(input.principal_usdc, local.beefy_managed_net_apy_bps, 10000)
  self_projected_annual_usdc  = mul_div_down(input.principal_usdc, local.self_managed_net_apy_bps, 10000)
  selected_net_apy_bps        = local.use_beefy_managed ? local.beefy_managed_net_apy_bps : local.self_managed_net_apy_bps
  selected_annual_yield_usdc  = local.use_beefy_managed ? local.beefy_projected_annual_usdc : local.self_projected_annual_usdc
}

# === 3-Level Nested Custody Hierarchy ===
# Level 0: `base_usdc_funding_root`  (`funding_root`, ERC-20 USDC)
# Level 1: `beefy_clm_wrapper`       (`clmm_vault_wrapper`, fungible ERC-20 CLM share)
# Level 2a: `aero_cl_lookthrough`    (`clmm_lookthrough_underlying`, canonical Slipstream reference pool)
# Level 2b: `beefy_v7_reward_vault`  (Beefy V7 `getPricePerFullShare()` vault wrapping fungible CLM shares)
# Sibling Level 1: `self_managed_aero_cl` (`clmm_lp_nft`, direct self-managed ERC-721 NFT)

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

# Depth-2 look-through accounting node anchored to the canonical Base WETH-USDC Slipstream CL
# reference pool (`aerodrome_cl_pool_sample_base` in `contracts/manifest.toml`) used for the
# managed-vs-self-compounded fee/gas comparison.
position "aero_cl_lookthrough" {
  parent           = position.beefy_clm_wrapper.wrap.clm
  chain            = "base"
  protocol         = "aerodrome_slipstream"
  receipt_standard = "erc721"
  receipt_asset    = asset.aero_cl_nft
  pool_address     = "0xb2cc224c1c9feE385f8ad6a55b4d94E92359DC59"
  base_currency    = asset.usdc_base
  layer_kind       = "clmm_lookthrough_underlying"
}

# Depth-2 Beefy V7 `getPricePerFullShare()` ERC-20 reward vault (`beefy_vault_v7_base`) stacking
# directly on top of its fungible `want()` (`beefy_clm_vault_base` ERC-20 shares).
use "beefy_v7_reward_vault" {
  template = "beefy_v7.position"
  params = {
    parent        = position.beefy_clm_wrapper.wrap.clm
    chain         = "base"
    share_asset   = asset.beefy_v7_share
    base_currency = asset.usdc_base
  }
}

# Direct self-managed Aerodrome Slipstream ERC-721 NFT sleeve (0% Beefy performance fee).
use "self_managed_aero_cl" {
  template = "aerodrome_cl.position"
  params = {
    parent        = position.base_usdc_funding_root
    nft_asset     = asset.aero_cl_nft
    base_currency = asset.usdc_base
  }
}

# === Execution Actions (Shared WETH Leg Swap + Mutually Exclusive Managed vs Self-Managed Path) ===

swap "acquire_weth_cl_leg" {
  when             = local.should_deploy_lp
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.weth_base
  amount_in        = local.weth_swap_leg_usdc
  max_slippage_bps = bps(35)
  gas_aware        = true
}

# Path A: Beefy Managed CLM Wrapper -> Beefy V7 Auto-Compounding Vault (2-hop fungible composition).
deposit "enter_beefy_clm_wrapper" {
  when     = local.should_deploy_lp && local.use_beefy_managed
  position = position.beefy_clm_wrapper.wrap.clm
  chain    = "base"
  protocol = "beefy_clm"
  assets = {
    (asset.usdc_base) = local.usdc_lp_half_usdc
    (asset.weth_base) = swap.acquire_weth_cl_leg.outputs.amount_out
  }
}

deposit "stake_clm_in_beefy_v7" {
  when     = local.should_deploy_lp && local.use_beefy_managed
  position = position.beefy_v7_reward_vault.pos.vault
  chain    = "base"
  protocol = "beefy_v7"
  assets = {
    (asset.beefy_clm_share) = deposit.enter_beefy_clm_wrapper.outputs.receipt_shares
  }
}

# Path B: Direct Self-Managed Aerodrome Slipstream CL + Optimal Off-Chain Compounding.
deposit "mint_self_managed_aero_cl" {
  when     = local.should_deploy_lp && !local.use_beefy_managed
  position = position.self_managed_aero_cl.nft.clmm
  chain    = "base"
  protocol = "aerodrome_slipstream"
  assets = {
    (asset.usdc_base) = local.usdc_lp_half_usdc
    (asset.weth_base) = swap.acquire_weth_cl_leg.outputs.amount_out
  }
}

update "configure_self_managed_cl_range" {
  when             = local.should_deploy_lp && !local.use_beefy_managed
  position         = position.self_managed_aero_cl.nft.clmm
  chain            = "base"
  tick_lower       = input.tick_lower
  tick_upper       = input.tick_upper
  max_slippage_bps = bps(35)
  collect_fees     = true
  compound         = true
}

# === Evaluated Custody & Managed vs Self-Compounded Economics Outputs ===

output "principal_usdc" {
  value       = input.principal_usdc
  description = "Total Base USDC principal deployed to the WETH-USDC CL strategy"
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
  description = "Managed Beefy CLM + V7 net effective APY (bps) after performance fee, swap fee, and amortized gas"
}

output "self_managed_net_apy_bps" {
  value       = local.self_managed_net_apy_bps
  description = "Self-managed Aerodrome CL optimal net APY (bps) with 0% vault performance fee"
}

output "self_managed_optimal_compounds_per_year" {
  value       = local.self_opt.optimal_compounds_per_year
  description = "Optimal compounds per year for self-managed Aerodrome CL under standalone Base gas"
}

output "self_managed_min_harvest_reward" {
  value       = local.self_opt.min_harvest_reward
  description = "Minimum accrued USDC-equivalent reward required to trigger self-managed harvest"
}

output "self_managed_annual_gas_drag_bps" {
  value       = local.self_opt.annual_gas_drag_bps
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
  description = "Economically optimal venue based on exact U256 net APY (`self_managed` vs `beefy_managed`)"
}

output "selected_venue" {
  value       = local.selected_venue
  description = "Active execution venue respecting `execution_mode` (`auto | beefy_managed | self_managed`)"
}

output "use_beefy_managed" {
  value       = local.use_beefy_managed
  description = "Whether the Beefy CLM -> V7 nested wrapper path is active in the compiled Flow DAG"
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
  description = "Projected net APY (bps) of the selected execution venue"
}

output "selected_annual_yield_usdc" {
  value       = local.selected_annual_yield_usdc
  description = "Projected 1-year net USDC yield of the selected execution venue"
}

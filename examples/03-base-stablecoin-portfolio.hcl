# Example 03 — Base Multi-Protocol Stablecoin Portfolio + Generalized Auto-Compound Sweep
#
# Target Portfolio Allocation (exact dust-free U256 integer conservation: 10% + 50% + 20% + 20% = 100%):
#   - 10% Aerodrome Slipstream CL USDC-USDT on Base (active fee + AERO emission auto-compounding)
#   - 50% Morpho Blue / MetaMorpho USDC Vault on Base (Moonwell Flagship USDC Vault)
#   - 20% Moonwell Core Base USDC lending (mUSDC + WELL emissions)
#   - 20% Aave v3 Base USDC lending (rebasing aBasUSDC, absorbs 0..2 wei rounding remainder)
#
# Demonstrates:
#   - Pinning ALL FOUR ADR-025 protocol modules with exact SHA-256 digests
#   - Exact integer capital allocation preserving `sum(sleeves) == total_capital_usdc` for ANY input
#   - Dynamic optimal compounding cadence on the 10% Aerodrome CL tranche (`optimal_compound_cadence`)
#   - Weighted blended portfolio net APY across all 4 venues (zero floating point)
#   - Generalized off-chain cross-protocol harvest compounding via `plan_compound_sweep(...)`:
#       hpm check examples/03-base-stablecoin-portfolio.hcl \
#         --var compound_mode=underweight_rebalance \
#         --var reward_pool_usdc=180 \
#         --var marginal_deposit_gas_usdc=0.15 \
#         --var max_fee_drag_bps=25 \
#         --var max_compound_legs=2
#     Small harvests skip sub-dust legs (< ceil(gas / max_fee_drag)) and organically route into the
#     top 1-2 underweight vaults to reduce portfolio drift with ZERO forced sells.

workspace "example_03_base_stablecoin_portfolio" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
}

module "aerodrome_cl" {
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:b006eb896d1aed7d0e834b4a9a1cabdd0563e7a08bc7f7eb71ff0a9c96f5067c"
}

module "morpho_blue" {
  source  = "protocols/morpho_blue/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:72e75a6a188a4387e767a9341cdc261372336ca91650bae6f05f56ad74991666"
}

module "moonwell" {
  source  = "protocols/moonwell/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:9d3ad3b8c89d13107d8f19415e1c36304279cbefb735feb8909a2bb3bf92b67a"
}

module "aave_v3" {
  source  = "protocols/aave_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:55c839083f70354f35f9b9eaccbc2b40c23ff41a515f7403392e390d4d3d7032"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

asset "usdt_base" {
  chain    = "base"
  address  = "0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2"
  decimals = 6
  symbol   = "USDT"
}

asset "aero_base" {
  chain    = "base"
  address  = "0x940181a94A35A4569E4529A3CDfB74e38FD98631"
  decimals = 18
  symbol   = "AERO"
}

asset "well_base" {
  chain    = "base"
  address  = "0xA88594D404727625A9437C3f886C7643872296AE"
  decimals = 18
  symbol   = "WELL"
}

asset "aero_cl_nft" {
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  symbol           = "AERO-CL-NFT"
  receipt_standard = "erc721"
}

asset "morpho_usdc_vault" {
  chain            = "base"
  address          = "0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"
  decimals         = 18
  symbol           = "mwUSDC"
  receipt_standard = "erc20"
}

asset "moonwell_musdc" {
  chain            = "base"
  address          = "0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22"
  decimals         = 8
  symbol           = "mUSDC"
  receipt_standard = "erc20"
}

asset "abas_usdc" {
  chain            = "base"
  address          = "0x4e65fE4DbA92790696d040ac24Aa414708F5c0AB"
  decimals         = 6
  symbol           = "aBasUSDC"
  receipt_standard = "rebasing"
}

risk_mandate "base_stable_treasury" {
  chains             = ["base"]
  protocols          = ["aerodrome_slipstream", "morpho_blue", "moonwell_core", "aave_v3"]
  max_slippage_bps   = bps(35)
  max_drain_bps      = bps(75)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 14000
    borrow                 = "forbidden"
  }
}

# === Initial Capital Allocation Inputs ===

input "total_capital_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("100000", asset.usdc_base)
  description = "Total Base USDC capital deployed across the 10% / 50% / 20% / 20% stablecoin portfolio"
}

input "aero_gross_apr_bps" {
  type        = "bps"
  default     = bps(1850)
  description = "Gross annual AERO emissions + swap fee APR on the 10% Aerodrome CL USDC-USDT sleeve"
}

input "aero_swap_fee_bps" {
  type        = "bps"
  default     = bps(10)
  description = "Swap fee + price impact per AERO harvest on Base Slipstream (basis points)"
}

input "aero_gas_cost_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("0.15", asset.usdc_base)
  description = "Base L2 + L1 DA gas cost per Aerodrome CL auto-compound harvest"
}

input "morpho_net_apy_bps" {
  type        = "bps"
  default     = bps(720)
  description = "Net auto-accruing APY of the 50% Morpho USDC Vault sleeve (720 = 7.20%)"
}

input "moonwell_net_apy_bps" {
  type        = "bps"
  default     = bps(580)
  description = "Net APY of the 20% Moonwell Base USDC sleeve including WELL emissions (580 = 5.80%)"
}

input "aave_net_apy_bps" {
  type        = "bps"
  default     = bps(480)
  description = "Net APY of the 20% Aave v3 Base USDC sleeve (480 = 4.80%)"
}

# === Generalized Cross-Protocol Harvest Sweep Policy Inputs ===

input "compound_mode" {
  type        = "string"
  default     = "underweight_rebalance"
  description = "Cross-protocol harvest routing policy: underweight_rebalance | proportional | highest_apy | per_position"
}

input "reward_pool_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("180", asset.usdc_base)
  description = "Harvested cross-protocol rewards (AERO + WELL swapped to USDC) available to re-deploy"
}

input "marginal_deposit_gas_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("0.15", asset.usdc_base)
  description = "Marginal gas cost per recipient vault deposit leg during a compound sweep"
}

input "max_fee_drag_bps" {
  type        = "bps"
  default     = bps(25)
  description = "Maximum allowed marginal gas drag per leg (`0.15 USDC / 25 bps = 60 USDC` min leg)"
}

input "max_compound_legs" {
  type        = "uint256"
  default     = 2
  description = "Maximum number of recipient sleeves touched per harvest sweep to avoid dust fragmentation"
}

# Current drifted sleeve values (default: Aero & Moonwell drifted overweight; Morpho & Aave underweight).
input "aero_current_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("11800", asset.usdc_base)
  description = "Current live valuation of the Aerodrome CL sleeve (target 10%)"
}

input "morpho_current_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("48500", asset.usdc_base)
  description = "Current live valuation of the Morpho USDC Vault sleeve (target 50%)"
}

input "moonwell_current_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("20500", asset.usdc_base)
  description = "Current live valuation of the Moonwell USDC sleeve (target 20%)"
}

input "aave_current_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("19200", asset.usdc_base)
  description = "Current live valuation of the Aave v3 USDC sleeve (target 20%)"
}

locals {
  # Exact dust-free 10% / 50% / 20% / 20% integer allocation:
  # Floor-round the first 3 sleeves and absorb the 0..2 wei remainder into Aave v3 so
  # `aero + morpho + moonwell + aave == total_capital_usdc` holds identically for EVERY input.
  aero_cl_alloc_usdc  = apply_bps_down(input.total_capital_usdc, bps(1000))
  morpho_alloc_usdc   = apply_bps_down(input.total_capital_usdc, bps(5000))
  moonwell_alloc_usdc = apply_bps_down(input.total_capital_usdc, bps(2000))
  aave_alloc_usdc     = sub(input.total_capital_usdc, add(local.aero_cl_alloc_usdc, add(local.morpho_alloc_usdc, local.moonwell_alloc_usdc)))
  allocation_sum_usdc = add(local.aero_cl_alloc_usdc, add(local.morpho_alloc_usdc, add(local.moonwell_alloc_usdc, local.aave_alloc_usdc)))

  # 50/50 split of the 10% Aerodrome CL tranche into USDC + USDT (dust-free integer split).
  aero_cl_usdc_half   = mul_div_down(local.aero_cl_alloc_usdc, 1, 2)
  aero_cl_usdt_leg_in = sub(local.aero_cl_alloc_usdc, local.aero_cl_usdc_half)

  # Dynamic on-the-fly optimal compounding on the 10% Aerodrome CL tranche.
  aero_opt = optimal_compound_cadence(
    local.aero_cl_alloc_usdc,
    input.aero_gross_apr_bps,
    input.aero_swap_fee_bps,
    input.aero_gas_cost_usdc
  )
  aero_net_apy_bps = local.aero_opt.optimal_net_apy_bps

  # Weighted blended portfolio net APY (zero floating point, zero intermediate rounding loss):
  # (1000 * aero_net + 5000 * morpho_net + 2000 * moonwell_net + 2000 * aave_net) / 10000.
  aero_contrib_x10k             = local.aero_net_apy_bps * 1000
  morpho_contrib_x10k           = apply_bps_down(50000000, input.morpho_net_apy_bps)
  moonwell_contrib_x10k         = apply_bps_down(20000000, input.moonwell_net_apy_bps)
  aave_contrib_x10k             = apply_bps_down(20000000, input.aave_net_apy_bps)
  blended_portfolio_net_apy_bps = mul_div_down(local.aero_contrib_x10k + local.morpho_contrib_x10k + local.moonwell_contrib_x10k + local.aave_contrib_x10k, 1, 10000)

  # Generalized off-chain versioned auto-compound sweep planner across all 4 sleeves.
  sweep_plan = plan_compound_sweep(
    input.reward_pool_usdc,
    input.marginal_deposit_gas_usdc,
    input.max_fee_drag_bps,
    input.max_compound_legs,
    input.compound_mode,
    [
      {
        id                = "aerodrome_cl"
        current_value     = input.aero_current_usdc
        target_weight_bps = bps(1000)
        max_weight_bps    = bps(1500)
        net_apy_bps       = local.aero_net_apy_bps
      },
      {
        id                = "morpho_vault"
        current_value     = input.morpho_current_usdc
        target_weight_bps = bps(5000)
        max_weight_bps    = bps(6000)
        net_apy_bps       = input.morpho_net_apy_bps
      },
      {
        id                = "moonwell_usdc"
        current_value     = input.moonwell_current_usdc
        target_weight_bps = bps(2000)
        max_weight_bps    = bps(3000)
        net_apy_bps       = input.moonwell_net_apy_bps
      },
      {
        id                = "aave_v3_usdc"
        current_value     = input.aave_current_usdc
        target_weight_bps = bps(2000)
        max_weight_bps    = bps(3000)
        net_apy_bps       = input.aave_net_apy_bps
      },
    ]
  )
}

# === Hierarchical Custody Tree (Base Stablecoin Treasury) ===

position "usdc_treasury_root" {
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}

use "aero_cl_pos" {
  template = "aerodrome_cl.position"
  params = {
    parent        = position.usdc_treasury_root
    nft_asset     = asset.aero_cl_nft
    base_currency = asset.usdc_base
  }
}

use "morpho_usdc_pos" {
  template = "morpho_blue.position"
  params = {
    parent        = position.usdc_treasury_root
    chain         = "base"
    receipt_asset = asset.morpho_usdc_vault
    base_currency = asset.usdc_base
  }
}

use "moonwell_usdc_pos" {
  template = "moonwell.position"
  params = {
    parent        = position.usdc_treasury_root
    mtoken_asset  = asset.moonwell_musdc
    base_currency = asset.usdc_base
  }
}

use "aave_usdc_pos" {
  template = "aave_v3.position"
  params = {
    parent        = position.usdc_treasury_root
    chain         = "base"
    atoken_asset  = asset.abas_usdc
    base_currency = asset.usdc_base
  }
}

# === Initial 10% / 50% / 20% / 20% Capital Deployment Actions ===

swap "fund_aero_usdt_leg" {
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.usdt_base
  amount_in        = local.aero_cl_usdt_leg_in
  max_slippage_bps = bps(15)
  gas_aware        = true
}

deposit "deploy_aero_cl_10pct" {
  position = position.aero_cl_pos.nft.clmm
  chain    = "base"
  protocol = "aerodrome_slipstream"
  assets = {
    (asset.usdc_base) = local.aero_cl_usdc_half
    (asset.usdt_base) = swap.fund_aero_usdt_leg.outputs.amount_out
  }
}

deposit "deploy_morpho_vault_50pct" {
  position = position.morpho_usdc_pos.pos.collateral
  chain    = "base"
  protocol = "morpho_blue"
  asset    = asset.usdc_base
  amount   = local.morpho_alloc_usdc
}

deposit "deploy_moonwell_20pct" {
  position = position.moonwell_usdc_pos.pos.mtoken
  chain    = "base"
  protocol = "moonwell_core"
  asset    = asset.usdc_base
  amount   = local.moonwell_alloc_usdc
}

deposit "deploy_aave_v3_20pct" {
  position = position.aave_usdc_pos.pos.collateral
  chain    = "base"
  protocol = "aave_v3"
  asset    = asset.usdc_base
  amount   = local.aave_alloc_usdc
}

# === Cross-Protocol Reward Harvest & Conditional Auto-Compound Sweep Actions ===
# Each sweep deposit is gated by `when = ...` so overweight or sub-dust legs emit ZERO transactions!

claim "harvest_aero_rewards" {
  when         = local.sweep_plan.execute
  position     = position.aero_cl_pos.nft.clmm
  chain        = "base"
  protocol     = "aerodrome_slipstream"
  reward_asset = asset.aero_base
}

claim "harvest_well_rewards" {
  when         = local.sweep_plan.execute
  position     = position.moonwell_usdc_pos.pos.mtoken
  chain        = "base"
  protocol     = "moonwell_core"
  reward_asset = asset.well_base
}

deposit "sweep_into_morpho_vault" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.morpho_vault > units("0", asset.usdc_base)
  position = position.morpho_usdc_pos.pos.collateral
  chain    = "base"
  protocol = "morpho_blue"
  asset    = asset.usdc_base
  amount   = local.sweep_plan.allocations.morpho_vault
}

deposit "sweep_into_moonwell" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.moonwell_usdc > units("0", asset.usdc_base)
  position = position.moonwell_usdc_pos.pos.mtoken
  chain    = "base"
  protocol = "moonwell_core"
  asset    = asset.usdc_base
  amount   = local.sweep_plan.allocations.moonwell_usdc
}

deposit "sweep_into_aave_v3" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.aave_v3_usdc > units("0", asset.usdc_base)
  position = position.aave_usdc_pos.pos.collateral
  chain    = "base"
  protocol = "aave_v3"
  asset    = asset.usdc_base
  amount   = local.sweep_plan.allocations.aave_v3_usdc
}

update "compound_aero_cl_range" {
  when             = local.sweep_plan.execute && local.sweep_plan.allocations.aerodrome_cl > units("0", asset.usdc_base)
  position         = position.aero_cl_pos.nft.clmm
  chain            = "base"
  tick_lower       = tick(-10)
  tick_upper       = tick(10)
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = true
}

# === Evaluated Strategy & Auto-Compound Sweep Outputs ===

output "total_capital_usdc" {
  value       = input.total_capital_usdc
  description = "Total input portfolio capital in Base USDC"
}

output "aero_cl_alloc_usdc" {
  value       = local.aero_cl_alloc_usdc
  description = "10% sleeve allocated to Aerodrome Slipstream CL USDC-USDT"
}

output "morpho_alloc_usdc" {
  value       = local.morpho_alloc_usdc
  description = "50% sleeve allocated to Morpho USDC Vault on Base"
}

output "moonwell_alloc_usdc" {
  value       = local.moonwell_alloc_usdc
  description = "20% sleeve allocated to Moonwell Core Base USDC"
}

output "aave_alloc_usdc" {
  value       = local.aave_alloc_usdc
  description = "20% sleeve allocated to Aave v3 Base USDC (absorbs exact 0..2 wei rounding remainder)"
}

output "allocation_sum_usdc" {
  value       = local.allocation_sum_usdc
  description = "Verified integer sum of all 4 sleeves (strictly equal to `total_capital_usdc`)"
}

output "aero_optimal_compounds_per_year" {
  value       = local.aero_opt.optimal_compounds_per_year
  description = "Optimal compounds per year for the 10% Aerodrome CL sleeve"
}

output "aero_optimal_net_apy_bps" {
  value       = local.aero_net_apy_bps
  description = "Optimal net APY (bps) of the 10% Aerodrome CL sleeve after gas and swap fees"
}

output "blended_portfolio_net_apy_bps" {
  value       = local.blended_portfolio_net_apy_bps
  description = "Weighted blended net APY (bps) across 10% Aero CL + 50% Morpho + 20% Moonwell + 20% Aave v3"
}

output "compound_mode" {
  value       = input.compound_mode
  description = "Active generalized cross-protocol harvest sweep routing policy"
}

output "sweep_execute" {
  value       = local.sweep_plan.execute
  description = "Whether `reward_pool_usdc` clears `min_economic_leg` for profitable compounding"
}

output "sweep_min_economic_leg" {
  value       = local.sweep_plan.min_economic_leg
  description = "Minimum economic leg size `ceil(marginal_deposit_gas * 10_000 / max_fee_drag_bps)`"
}

output "sweep_selected_count" {
  value       = local.sweep_plan.selected_count
  description = "Number of recipient sleeves funded in this sweep (bounded by `max_compound_legs`)"
}

output "sweep_skipped_dust_count" {
  value       = local.sweep_plan.skipped_dust_count
  description = "Number of overweight or sub-dust sleeves skipped to eliminate gas waste"
}

output "sweep_total_allocated" {
  value       = local.sweep_plan.total_allocated
  description = "Total harvested rewards deployed across selected sleeves"
}

output "sweep_unallocated_dust" {
  value       = local.sweep_plan.unallocated_dust
  description = "Retained sub-dust rewards deferred to the next harvest window"
}

output "sweep_drift_before_bps" {
  value       = local.sweep_plan.max_drift_before_bps
  description = "Maximum absolute sleeve weight drift before applying the harvest sweep (bps)"
}

output "sweep_drift_after_bps" {
  value       = local.sweep_plan.max_drift_after_bps
  description = "Maximum absolute sleeve weight drift after applying the harvest sweep (bps)"
}

output "sweep_allocations" {
  value       = local.sweep_plan.allocations
  description = "Exact integer per-sleeve harvest routing map (`{ aerodrome_cl, morpho_vault, moonwell_usdc, aave_v3_usdc }`)"
}

output "sweep_plan" {
  value       = local.sweep_plan
  description = "Complete evaluated `plan_compound_sweep(...)` policy output"
}

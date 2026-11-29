# Example 02 — Aerodrome (aero.xyz) Slipstream CL USDC-USDT Auto-Compounding on Base
#
# Demonstrates:
#   - Content-addressed `module` import pinned to exact SHA-256 of `protocols/aerodrome_cl/protocol.hcl`
#   - On-the-fly zero-float `U256` optimal compounding cadence reassessment via
#     `optimal_compound_cadence(...)` and `compound_apy_bps(...)`
#   - Live CLI fee sensitivity overrides:
#       hpm check examples/02-aerodrome-cl-autocompound.hcl --var gas_cost_usdc=0.45 --var swap_fee_bps=25
#   - Trigger mode taxonomy (`manual | on_execution | threshold_optimal | scheduled_window`):
#       `on_execution` piggybacks harvest/compound onto an existing user transaction, charging only
#       `marginal_gas_usdc` instead of full standalone Base L2 + L1 DA `gas_cost_usdc`
#   - Chained atomic Weiroll Flow DAG:
#       claim AERO rewards -> swap AERO -> USDC -> split 50% USDC -> USDT -> compound CL NFT range

workspace "example_02_aerodrome_cl_autocompound" {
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

asset "aero_cl_nft" {
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  symbol           = "AERO-CL-NFT"
  receipt_standard = "erc721"
}

risk_mandate "aero_cl_autocompound_guard" {
  chains             = ["base"]
  protocols          = ["aerodrome_slipstream"]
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

input "principal_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("25000", asset.usdc_base)
  description = "Principal value deployed in the Base Aerodrome Slipstream USDC-USDT CL position"
}

input "gross_apr_bps" {
  type        = "bps"
  default     = bps(1850)
  description = "Observed gross annual AERO emissions + swap fee APR in basis points (1850 = 18.50%)"
}

input "swap_fee_bps" {
  type        = "bps"
  default     = bps(10)
  description = "Effective AERO -> USDC/USDT swap fee + price impact per harvest in basis points"
}

input "gas_cost_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("0.15", asset.usdc_base)
  description = "Full standalone Base L2 execution + L1 DA gas cost per harvest+swap+compound tx"
}

input "marginal_gas_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("0.04", asset.usdc_base)
  description = "Incremental marginal gas cost when piggybacking compound onto a user tx (`on_execution`)"
}

input "trigger_mode" {
  type        = "string"
  default     = "threshold_optimal"
  description = "Auto-compound trigger policy: manual | on_execution | threshold_optimal | scheduled_window"
}

input "scheduled_window_cadence" {
  type        = "uint256"
  default     = 52
  description = "Compounds per year used when `trigger_mode = \"scheduled_window\"` (52 = weekly)"
}

input "accrued_aero_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("120", asset.usdc_base)
  description = "Current pending claimable AERO reward value denominated in Base USDC"
}

input "tick_lower" {
  type        = "tick"
  default     = tick(-10)
  description = "Lower Slipstream CL tick bound for tight USDC-USDT stablecoin range"
}

input "tick_upper" {
  type        = "tick"
  default     = tick(10)
  description = "Upper Slipstream CL tick bound for tight USDC-USDT stablecoin range"
}

locals {
  # Piggybacking on an existing user execution (`on_execution`) amortizes the base tx + L1 DA
  # overhead, charging only `marginal_gas_usdc` and lowering the breakeven harvest threshold.
  effective_gas_usdc = input.trigger_mode == "on_execution" ? input.marginal_gas_usdc : input.gas_cost_usdc

  # Exact zero-float U256 optimal compounding cadence search under active trigger gas model.
  opt = optimal_compound_cadence(
    input.principal_usdc,
    input.gross_apr_bps,
    input.swap_fee_bps,
    local.effective_gas_usdc
  )

  # Side-by-side comparison: standalone keeper tx vs piggybacked `on_execution` marginal gas.
  opt_standalone = optimal_compound_cadence(
    input.principal_usdc,
    input.gross_apr_bps,
    input.swap_fee_bps,
    input.gas_cost_usdc
  )
  opt_piggyback = optimal_compound_cadence(
    input.principal_usdc,
    input.gross_apr_bps,
    input.swap_fee_bps,
    input.marginal_gas_usdc
  )

  # Explicit cadence benchmarks under the active gas + swap fee regime.
  # Signature: compound_apy_bps(principal, gross_apr_bps, swap_fee_bps, gas_cost, compounds_per_year)
  daily_net_apy_bps        = compound_apy_bps(input.principal_usdc, input.gross_apr_bps, input.swap_fee_bps, local.effective_gas_usdc, 365)
  weekly_net_apy_bps       = compound_apy_bps(input.principal_usdc, input.gross_apr_bps, input.swap_fee_bps, local.effective_gas_usdc, 52)
  uncompounded_net_apy_bps = compound_apy_bps(input.principal_usdc, input.gross_apr_bps, input.swap_fee_bps, local.effective_gas_usdc, 1)
  scheduled_net_apy_bps    = compound_apy_bps(input.principal_usdc, input.gross_apr_bps, input.swap_fee_bps, local.effective_gas_usdc, input.scheduled_window_cadence)

  harvest_interval_days       = mul_div_down(local.opt.optimal_interval_hours, 1, 24)
  selected_compounds_per_year = input.trigger_mode == "manual" ? 0 : (input.trigger_mode == "scheduled_window" ? input.scheduled_window_cadence : local.opt.optimal_compounds_per_year)
  selected_net_apy_bps        = input.trigger_mode == "manual" ? local.uncompounded_net_apy_bps : (input.trigger_mode == "scheduled_window" ? local.scheduled_net_apy_bps : local.opt.optimal_net_apy_bps)
  piggyback_apy_gain_bps      = local.opt_piggyback.optimal_net_apy_bps > local.opt_standalone.optimal_net_apy_bps ? local.opt_piggyback.optimal_net_apy_bps - local.opt_standalone.optimal_net_apy_bps : 0

  should_harvest_now = input.trigger_mode != "manual" && local.opt.should_compound && input.accrued_aero_usdc >= local.opt.min_harvest_reward
}

position "usdc_wallet" {
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}

use "aero_cl_position" {
  template = "aerodrome_cl.position"
  params = {
    parent        = position.usdc_wallet
    nft_asset     = asset.aero_cl_nft
    base_currency = asset.usdc_base
  }
}

claim "claim_aero_rewards" {
  when         = local.should_harvest_now
  position     = position.aero_cl_position.nft.clmm
  chain        = "base"
  protocol     = "aerodrome_slipstream"
  reward_asset = asset.aero_base
}

swap "swap_aero_to_usdc" {
  when             = local.should_harvest_now
  chain            = "base"
  asset_in         = asset.aero_base
  asset_out        = asset.usdc_base
  amount_in        = claim.claim_aero_rewards.outputs.claimed_amount
  max_slippage_bps = bps(40)
  gas_aware        = true
}

swap "split_usdc_to_usdt" {
  when             = local.should_harvest_now
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.usdt_base
  amount_in        = mul_div_down(input.accrued_aero_usdc, 1, 2)
  max_slippage_bps = bps(15)
  gas_aware        = true
}

update "compound_aero_cl_liquidity" {
  when             = local.should_harvest_now
  position         = position.aero_cl_position.nft.clmm
  chain            = "base"
  tick_lower       = input.tick_lower
  tick_upper       = input.tick_upper
  max_slippage_bps = bps(30)
  collect_fees     = true
  compound         = true
}

output "trigger_mode" {
  value       = input.trigger_mode
  description = "Active auto-compound trigger policy"
}

output "effective_gas_usdc" {
  value       = local.effective_gas_usdc
  description = "Effective gas cost per harvest used by optimizer (standalone vs on_execution marginal gas)"
}

output "optimal_compounds_per_year" {
  value       = local.opt.optimal_compounds_per_year
  description = "Optimal net-APY-maximizing compounds per year under current gas and swap fees"
}

output "optimal_interval_hours" {
  value       = local.opt.optimal_interval_hours
  description = "Target hours between auto-compound harvests at the optimal cadence"
}

output "harvest_interval_days" {
  value       = local.harvest_interval_days
  description = "Target whole days between auto-compound harvests at the optimal cadence"
}

output "min_harvest_reward" {
  value       = local.opt.min_harvest_reward
  description = "Minimum accrued USDC-equivalent reward threshold required before triggering a harvest"
}

output "optimal_net_apy_bps" {
  value       = local.opt.optimal_net_apy_bps
  description = "Optimal net APY (bps) after exact swap fee drag and Base gas/L1 DA costs"
}

output "compounding_uplift_bps" {
  value       = local.opt.compounding_uplift_bps
  description = "Net APY uplift (bps) over uncompounded yield at the optimal cadence"
}

output "annual_gas_drag_bps" {
  value       = local.opt.annual_gas_drag_bps
  description = "Annualized Base gas + L1 DA drag (bps) at the optimal cadence"
}

output "daily_net_apy_bps" {
  value       = local.daily_net_apy_bps
  description = "Benchmark net APY (bps) at fixed daily compounding (365/yr)"
}

output "weekly_net_apy_bps" {
  value       = local.weekly_net_apy_bps
  description = "Benchmark net APY (bps) at fixed weekly compounding (52/yr)"
}

output "uncompounded_net_apy_bps" {
  value       = local.uncompounded_net_apy_bps
  description = "Baseline net APY (bps) with single annual harvest (1/yr)"
}

output "selected_compounds_per_year" {
  value       = local.selected_compounds_per_year
  description = "Compounds per year selected by active `trigger_mode`"
}

output "selected_net_apy_bps" {
  value       = local.selected_net_apy_bps
  description = "Net APY (bps) achieved under active `trigger_mode`"
}

output "standalone_min_harvest_reward" {
  value       = local.opt_standalone.min_harvest_reward
  description = "Breakeven harvest threshold under standalone keeper gas (`gas_cost_usdc`)"
}

output "piggyback_min_harvest_reward" {
  value       = local.opt_piggyback.min_harvest_reward
  description = "Lowered breakeven harvest threshold when piggybacking on user tx (`marginal_gas_usdc`)"
}

output "piggyback_apy_gain_bps" {
  value       = local.piggyback_apy_gain_bps
  description = "Net APY gain (bps) from piggybacking on user execution vs standalone keeper tx"
}

output "should_harvest_now" {
  value       = local.should_harvest_now
  description = "Whether current `accrued_aero_usdc` clears the active breakeven threshold"
}

output "cadence_plan" {
  value       = local.opt
  description = "Full optimal compounding cadence object evaluated on the fly"
}

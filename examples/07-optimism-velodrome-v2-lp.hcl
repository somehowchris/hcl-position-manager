# Example 07 — Optimism Velodrome v2 Stablecoin LP (sAMMV2-USDC/USDT) + Gas-Gated VELO Claim
#
# Demonstrates:
#   - Pinning `protocols/velodrome_v2/protocol.hcl` to its exact ADR-025 SHA-256 digest
#   - Canonical Optimism Mainnet (chain_id = 10) token & Velodrome v2 `sAMMV2-USDC/USDT` LP addresses
#     (verified against `VelodromeV2 PoolFactory 0xF1046053aa5682b4F9a81b5481394DA16BE5FF5a`)
#   - Exact dust-free 50/50 stablecoin split (`usdc_leg + usdt_leg == total_capital_usdc` for ANY input)
#   - Conditional VELO gauge emission harvest gated by BOTH:
#       1) Operator minimum floor: `accrued_velo_usdc >= min_claim_usdc`
#       2) Optimism L2 + L1 DA gas drag check: `(op_l2_gas + op_l1_da_gas) <= accrued * max_gas_drag_bps`
#   - Chained conditional Flow DAG (`claim_velo_emissions` -> `swap_velo_to_usdc`) emitting ZERO
#     harvest transactions when rewards are sub-threshold or L1 DA gas spikes

workspace "example_07_optimism_velodrome_v2_lp" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_op
  owner           = "0x1111111111111111111111111111111111111111"
}

module "velodrome_v2" {
  source  = "protocols/velodrome_v2/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:9f7b1c56c106647b49b6f6c15d11e38f899d68a6e42e73650c42f356aa151249"
}

asset "usdc_op" {
  chain    = "optimism"
  address  = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"
  decimals = 6
  symbol   = "USDC"
}

asset "usdt_op" {
  chain    = "optimism"
  address  = "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58"
  decimals = 6
  symbol   = "USDT"
}

asset "velo_op" {
  chain    = "optimism"
  address  = "0x9560e827aF36c94D2Ac33a39bCE1Fe78631088Db"
  decimals = 18
  symbol   = "VELO"
}

asset "velo_samm_usdc_usdt_lp" {
  chain            = "optimism"
  address          = "0x1f80b1E3C538Aa5E83BBD60E04386d4e2B4Fa8FC"
  decimals         = 18
  symbol           = "sAMMV2-USDC/USDT"
  receipt_standard = "erc20"
}

risk_mandate "op_velodrome_stable_lp_guard" {
  chains             = ["optimism"]
  protocols          = ["velodrome_v2"]
  max_slippage_bps   = bps(50)
  max_drain_bps      = bps(75)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 15000
    borrow                 = "forbidden"
  }
}

input "total_capital_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("15000", asset.usdc_op)
  description = "Total Optimism native USDC deployed 50/50 into Velodrome v2 sAMMV2-USDC/USDT LP"
}

input "expected_velo_apr_bps" {
  type        = "bps"
  default     = bps(950)
  description = "Observed Velodrome v2 USDC/USDT gauge VELO emission APR (950 = 9.50%)"
}

input "accrued_velo_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("45", asset.usdc_op)
  description = "Current pending claimable VELO gauge rewards valued in Optimism USDC"
}

input "min_claim_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("25", asset.usdc_op)
  description = "Minimum accrued VELO reward value required before triggering a gauge claim"
}

input "op_l2_gas_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("0.04", asset.usdc_op)
  description = "Optimism L2 execution gas cost for gauge claim + VELO -> USDC swap"
}

input "op_l1_da_gas_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("0.11", asset.usdc_op)
  description = "Optimism L1 blob/calldata data-availability fee component per harvest transaction"
}

input "max_gas_drag_bps" {
  type        = "bps"
  default     = bps(100)
  description = "Maximum allowed L2 + L1 DA gas drag relative to claimed VELO value (100 = 1.00%)"
}

input "velo_swap_fee_bps" {
  type        = "bps"
  default     = bps(20)
  description = "Expected VELO -> USDC swap fee + price impact in basis points (20 = 0.20%)"
}

locals {
  # Dust-free 50/50 integer split: USDT swap leg absorbs the 0..1 micro-USDC remainder so
  # `usdc_leg_amount + usdt_swap_in_usdc == total_capital_usdc` identically for EVERY input.
  # Require BOTH legs > 0 so a 1-micro-USDC dust input never emits a single-sided 0-USDC LP deposit.
  usdc_leg_amount   = mul_div_down(input.total_capital_usdc, 1, 2)
  usdt_swap_in_usdc = sub(input.total_capital_usdc, local.usdc_leg_amount)
  split_sum_usdc    = add(local.usdc_leg_amount, local.usdt_swap_in_usdc)
  should_deploy_lp  = local.usdc_leg_amount > units("0", asset.usdc_op) && local.usdt_swap_in_usdc > units("0", asset.usdc_op)

  # Optimism L2 + L1 DA total gas cost and conservative ceiling swap friction.
  total_claim_gas_usdc      = add(input.op_l2_gas_usdc, input.op_l1_da_gas_usdc)
  max_allowed_gas_usdc      = apply_bps_down(input.accrued_velo_usdc, input.max_gas_drag_bps)
  velo_swap_fee_usdc        = apply_bps_up(input.accrued_velo_usdc, input.velo_swap_fee_bps)
  total_claim_friction_usdc = add(local.total_claim_gas_usdc, local.velo_swap_fee_usdc)
  net_claim_proceeds_usdc   = input.accrued_velo_usdc > local.total_claim_friction_usdc ? sub(input.accrued_velo_usdc, local.total_claim_friction_usdc) : units("0", asset.usdc_op)

  # Dual harvest gate: reward value clears `min_claim_usdc` AND OP L2+L1 DA gas stays within drag budget.
  min_claim_ok      = input.accrued_velo_usdc >= input.min_claim_usdc
  gas_threshold_ok  = local.total_claim_gas_usdc <= local.max_allowed_gas_usdc && local.net_claim_proceeds_usdc > units("0", asset.usdc_op)
  should_claim_velo = local.min_claim_ok && local.gas_threshold_ok

  # Projected annual & monthly VELO emission yield on LP principal (floor-rounded micro-USDC).
  projected_annual_velo_usdc  = apply_bps_down(input.total_capital_usdc, input.expected_velo_apr_bps)
  projected_monthly_velo_usdc = mul_div_down(local.projected_annual_velo_usdc, 1, 12)
}

# === Hierarchical Optimism Custody Tree ===

position "usdc_op_wallet" {
  chain            = "optimism"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_op
  base_currency    = asset.usdc_op
  layer_kind       = "funding_root"
}

use "velodrome_lp_pos" {
  template = "velodrome_v2.position"
  params = {
    parent        = position.usdc_op_wallet
    lp_asset      = asset.velo_samm_usdc_usdt_lp
    base_currency = asset.usdc_op
  }
}

# === Stablecoin 50/50 Deployment Actions ===

swap "swap_usdc_to_usdt" {
  when             = local.should_deploy_lp
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.usdt_op
  amount_in        = local.usdt_swap_in_usdc
  max_slippage_bps = bps(15)
  gas_aware        = true
}

deposit "add_velodrome_stable_lp" {
  when     = local.should_deploy_lp
  position = position.velodrome_lp_pos.lp.lp
  chain    = "optimism"
  protocol = "velodrome_v2"
  assets = {
    (asset.usdc_op) = local.usdc_leg_amount
    (asset.usdt_op) = swap.swap_usdc_to_usdt.outputs.amount_out
  }
}

# === Conditional VELO Gauge Claim & Liquidation ===

claim "claim_velo_emissions" {
  when         = local.should_claim_velo
  position     = position.velodrome_lp_pos.lp.lp
  chain        = "optimism"
  protocol     = "velodrome_v2"
  reward_asset = asset.velo_op
}

swap "swap_velo_to_usdc" {
  when             = local.should_claim_velo
  chain            = "optimism"
  asset_in         = asset.velo_op
  asset_out        = asset.usdc_op
  amount_in        = claim.claim_velo_emissions.outputs.claimed_amount
  max_slippage_bps = bps(40)
  gas_aware        = true
}

# === Evaluated Outputs ===

output "usdc_leg_amount" {
  value       = local.usdc_leg_amount
  description = "Exact floor-half Optimism USDC retained for the USDC side of sAMMV2-USDC/USDT"
}

output "usdt_swap_in_usdc" {
  value       = local.usdt_swap_in_usdc
  description = "Exact Optimism USDC swapped into USDT (absorbs 0..1 micro-USDC remainder)"
}

output "split_sum_usdc" {
  value       = local.split_sum_usdc
  description = "Verified dust-free integer sum `usdc_leg_amount + usdt_swap_in_usdc == total_capital_usdc`"
}

output "should_deploy_lp" {
  value       = local.should_deploy_lp
  description = "Whether both 50/50 stablecoin legs are non-zero (guards against single-sided 1-micro-USDC dust deposits)"
}

output "total_claim_gas_usdc" {
  value       = local.total_claim_gas_usdc
  description = "Combined Optimism L2 execution + L1 DA gas cost per VELO harvest"
}

output "max_allowed_gas_usdc" {
  value       = local.max_allowed_gas_usdc
  description = "Maximum permitted harvest gas under `max_gas_drag_bps` (`floor(accrued * drag_bps / 10000)`)"
}

output "velo_swap_fee_usdc" {
  value       = local.velo_swap_fee_usdc
  description = "Conservative ceiling-rounded VELO -> USDC swap fee drag"
}

output "net_claim_proceeds_usdc" {
  value       = local.net_claim_proceeds_usdc
  description = "Estimated net USDC proceeds after Optimism L2+L1 DA gas and VELO swap friction"
}

output "min_claim_ok" {
  value       = local.min_claim_ok
  description = "Whether `accrued_velo_usdc >= min_claim_usdc`"
}

output "gas_threshold_ok" {
  value       = local.gas_threshold_ok
  description = "Whether Optimism L2 + L1 DA gas stays within `max_gas_drag_bps` and yields positive net proceeds"
}

output "should_claim_velo" {
  value       = local.should_claim_velo
  description = "Final VELO harvest gate (`min_claim_ok && gas_threshold_ok`)"
}

output "projected_annual_velo_usdc" {
  value       = local.projected_annual_velo_usdc
  description = "Projected 1-year gross VELO emissions valued in Optimism USDC"
}

output "projected_monthly_velo_usdc" {
  value       = local.projected_monthly_velo_usdc
  description = "Projected average monthly gross VELO emissions valued in Optimism USDC"
}

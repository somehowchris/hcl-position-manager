# Example 01 — Aave v3 USDC Lending on Base (ADR-025 Content-Addressed Protocol Module)
#
# Demonstrates:
#   - Content-addressed `module` import pinned to exact SHA-256 of `protocols/aave_v3/protocol.hcl`
#   - Strict `risk_mandate` enforcing min health 1.50x (`15000 bps`), 50 bps max slippage/drain,
#     zero raw calldata, zero metamorphic contracts, and borrow forbidden for passive lending
#   - Typed `input` overrides (`--var supply_usdc=25000 --var expected_supply_apr_bps=520`)
#   - Zero-float `hpm-kernel` math (`apply_bps_down`, `mul_div_down`, `sub`) for dust-free reserves
#   - Explicit hierarchical custody tree (`position.usdc_wallet` -> `aave_v3.position`) and
#     typed `aave_v3.supply` deposit with evaluated `output` summary blocks

workspace "example_01_aave_v3_lending" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x1111111111111111111111111111111111111111"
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

asset "abas_usdc" {
  chain            = "base"
  address          = "0x4e65fE4DbA92790696d040ac24Aa414708F5c0AB"
  decimals         = 6
  symbol           = "aBasUSDC"
  receipt_standard = "rebasing"
}

risk_mandate "aave_conservative_lending" {
  chains              = ["base"]
  protocols           = ["aave_v3"]
  max_slippage_bps    = bps(50)
  max_drain_bps       = bps(50)
  allow_raw_calldata  = false
  allow_metamorphic   = false
  mode                = "passive"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 15000
    borrow                 = "forbidden"
  }
}

input "supply_usdc" {
  type        = "quantity<asset.usdc_base>"
  default     = units("10000", asset.usdc_base)
  description = "Total Base USDC capital available for Aave v3 lending"
}

input "reserve_buffer_bps" {
  type        = "bps"
  default     = bps(0)
  description = "Optional idle wallet liquidity reserve in basis points (0 = deploy 100%)"
}

input "expected_supply_apr_bps" {
  type        = "bps"
  default     = bps(480)
  description = "Observed Aave v3 Base USDC supply APR in basis points (480 = 4.80%)"
}

locals {
  reserve_buffer_usdc         = apply_bps_down(input.supply_usdc, input.reserve_buffer_bps)
  net_supply_usdc             = sub(input.supply_usdc, local.reserve_buffer_usdc)
  projected_annual_yield_usdc = apply_bps_down(local.net_supply_usdc, input.expected_supply_apr_bps)
  projected_monthly_yield_usdc = mul_div_down(local.projected_annual_yield_usdc, 1, 12)
}

position "usdc_wallet" {
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}

use "aave_usdc_position" {
  template = "aave_v3.position"
  params = {
    parent        = position.usdc_wallet
    chain         = "base"
    atoken_asset  = asset.abas_usdc
    base_currency = asset.usdc_base
  }
}

deposit "aave_usdc_supply" {
  position = position.aave_usdc_position.pos.collateral
  chain    = "base"
  protocol = "aave_v3"
  asset    = asset.usdc_base
  amount   = local.net_supply_usdc
}

output "net_supply_usdc" {
  value       = local.net_supply_usdc
  description = "Exact USDC supplied into Aave v3 Pool on Base"
}

output "reserve_buffer_usdc" {
  value       = local.reserve_buffer_usdc
  description = "Idle USDC liquidity reserve retained in wallet"
}

output "expected_supply_apr_bps" {
  value       = input.expected_supply_apr_bps
  description = "Assumed Aave v3 USDC supply APR (basis points)"
}

output "projected_annual_yield_usdc" {
  value       = local.projected_annual_yield_usdc
  description = "Projected 1-year USDC interest (Aave v3 rebasing aBasUSDC auto-accrues per block)"
}

output "projected_monthly_yield_usdc" {
  value       = local.projected_monthly_yield_usdc
  description = "Projected average monthly USDC interest (floor-rounded integer units)"
}

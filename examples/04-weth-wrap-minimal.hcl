# Example 04 — Minimal Native ETH -> WETH9 Wrap on Base
#
# Simplest real-world HPM starter strategy:
#   - Pins `protocols/weth/protocol.hcl` to its exact ADR-025 SHA-256 digest
#   - Reserves mandatory native ETH (`gas_reserve_eth`) so the wallet never strands itself without gas
#   - Uses zero-float `min`/`sub`/`add` math for exact dust-free wei conservation (`wrap + reserve == total`)
#   - Enforces a passive zero-borrow `risk_mandate` with zero slippage on deterministic 1:1 WETH9 wrapping

workspace "example_04_weth_wrap_minimal" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.eth_base
  owner           = "0x1111111111111111111111111111111111111111"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
  symbol   = "WETH"
}

risk_mandate "weth_wrap_guard" {
  chains             = ["base"]
  protocols          = ["weth"]
  max_slippage_bps   = bps(0)
  max_drain_bps      = bps(10)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "passive"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 15000
    borrow                 = "forbidden"
  }
}

input "total_eth" {
  type        = "quantity<asset.eth_base>"
  default     = units("1.5", asset.eth_base)
  description = "Total Base native ETH balance available before reserving gas"
}

input "gas_reserve_eth" {
  type        = "quantity<asset.eth_base>"
  default     = units("0.01", asset.eth_base)
  description = "Mandatory unwrapped native ETH kept in wallet for Base L2 + L1 DA gas"
}

locals {
  retained_gas_eth    = min(input.total_eth, input.gas_reserve_eth)
  wrap_eth            = sub(input.total_eth, local.retained_gas_eth)
  total_accounted_eth = add(local.wrap_eth, local.retained_gas_eth)
  should_wrap         = local.wrap_eth > units("0", asset.eth_base)
}

position "eth_wallet" {
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.eth_base
  layer_kind       = "funding_root"
}

use "weth_position" {
  template = "weth.position"
  params = {
    parent        = position.eth_wallet
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.eth_base
  }
}

deposit "wrap_eth_to_weth" {
  when     = local.should_wrap
  position = position.weth_position.inner.wrapped
  chain    = "base"
  protocol = "weth"
  asset    = asset.eth_base
  amount   = local.wrap_eth
}

output "wrap_eth" {
  value       = local.wrap_eth
  description = "Exact native ETH wrapped 1:1 into canonical Base WETH9"
}

output "retained_gas_eth" {
  value       = local.retained_gas_eth
  description = "Unwrapped native ETH reserved in wallet for Base gas"
}

output "total_accounted_eth" {
  value       = local.total_accounted_eth
  description = "Verified dust-free integer sum (strictly equal to `total_eth`)"
}

output "should_wrap" {
  value       = local.should_wrap
  description = "Whether `total_eth` exceeds `gas_reserve_eth` and emits a WETH9 wrap"
}

# Example 04 — Minimal Native ETH -> WETH9 Wrap on Base
#
# Simplest real-world HPM starter strategy:
#   - Pins `protocols/weth/protocol.hcl` to its exact ADR-025 SHA-256 digest
#   - Requires a strictly positive pre-fee native ETH gas reserve (`gas_reserve_eth > 0 ETH`)
#     retained in the wallet before Base L2 execution and L1 DA gas fees are deducted
#     (actual post-tx native ETH balance equals `retained_gas_eth - tx_fee`)
#   - Uses zero-float `sub`/`add` math for exact dust-free wei conservation (`wrap + retained == total`)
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
  description = "Strictly positive (> 0 ETH) pre-fee unwrapped native ETH budget retained in wallet before Base L2 + L1 DA gas fees are deducted"
}

locals {
  # Fail-closed reserve check: zero `gas_reserve_eth` disables wrapping so a misconfigured override
  # cannot plan a full-balance wrap that drains the wallet of gas.
  reserve_valid       = input.gas_reserve_eth > units("0", asset.eth_base)
  should_wrap         = local.reserve_valid && input.total_eth > input.gas_reserve_eth
  wrap_eth            = local.should_wrap ? sub(input.total_eth, input.gas_reserve_eth) : units("0", asset.eth_base)
  retained_gas_eth    = sub(input.total_eth, local.wrap_eth)
  total_accounted_eth = add(local.wrap_eth, local.retained_gas_eth)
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
  description = "Pre-fee unwrapped native ETH budget retained in wallet before Base L2 + L1 DA gas fees are deducted"
}

output "total_accounted_eth" {
  value       = local.total_accounted_eth
  description = "Verified dust-free integer sum (strictly equal to `total_eth`)"
}

output "reserve_valid" {
  value       = local.reserve_valid
  description = "Whether `gas_reserve_eth` is strictly positive (> 0 ETH); zero reserve fail-closes wrapping"
}

output "should_wrap" {
  value       = local.should_wrap
  description = "Whether `reserve_valid` holds and `total_eth > gas_reserve_eth`, emitting a WETH9 wrap"
}

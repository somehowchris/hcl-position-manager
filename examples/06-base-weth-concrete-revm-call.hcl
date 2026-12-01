# Example 06 — Turnkey Executable Base WETH9 Concrete ABI-Typed `call` Strategy (Local REVM 43)
#
# Demonstrates:
#   - Concrete ABI-typed `call` blocks bound directly to `contracts/manifest.toml` (`weth_base`)
#     with verified EIP-55 address, keccak256 runtime codehash, and 4-byte selectors (`0xd0e30db0`
#     `deposit()` and `0xa9059cbb` `transfer(address,uint256)`)
#   - Atomic two-step Multicall3 bundle safety: `WETH9.deposit{value: wrap_eth}()` mints WETH9 to
#     `Multicall3` and `WETH9.transfer(owner, wrap_eth)` immediately delivers 100% of the WETH9 to
#     `owner` in the SAME transaction — ZERO tokens left stranded in permissionless Multicall3!
#   - Passes the FULL CLI pipeline offline with zero RPC required:
#       hpm check --strict examples/06-base-weth-concrete-revm-call.hcl
#       hpm plan           examples/06-base-weth-concrete-revm-call.hcl
#       hpm simulate       examples/06-base-weth-concrete-revm-call.hcl

workspace "example_06_base_weth_concrete_revm_call" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.eth_base
  owner           = "0x1111111111111111111111111111111111111111"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

# Explicit contract pin resolved against `contracts/manifest.toml` (`id = "weth_base"`).
contract "weth_base" {
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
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

risk_mandate "base_weth_revm_guard" {
  chains             = ["base"]
  protocols          = ["weth"]
  max_slippage_bps   = bps(25)
  max_drain_bps      = bps(50)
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

input "total_eth" {
  type        = "quantity<asset.eth_base>"
  default     = units("0.5", asset.eth_base)
  description = "Total Base native ETH available before reserving gas"
}

input "gas_reserve_eth" {
  type        = "quantity<asset.eth_base>"
  default     = units("0.01", asset.eth_base)
  description = "Mandatory unwrapped Base ETH gas reserve retained in sender wallet"
}

input "recipient" {
  type        = "address"
  default     = address("0x1111111111111111111111111111111111111111")
  description = "Destination address receiving wrapped WETH9 atomically from Multicall3"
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

# Concrete ABI-typed payable call #1: wrap `wrap_eth` native ETH via `WETH9.deposit()`.
# Gated by `when = local.should_wrap` so `total_eth <= gas_reserve_eth` emits zero gas-burning tx.
call "weth_deposit" {
  when  = local.should_wrap
  chain = "base"
  call  = weth_base::deposit()
  value = local.wrap_eth
}

# Concrete ABI-typed call #2: sweep newly minted WETH9 atomically to `recipient` (`owner`).
call "weth_deliver_to_owner" {
  when  = local.should_wrap
  chain = "base"
  call  = weth_base::transfer(input.recipient, local.wrap_eth)
}

output "wrap_eth" {
  value       = local.wrap_eth
  description = "Exact native ETH attached to `WETH9.deposit()` and delivered as WETH9"
}

output "retained_gas_eth" {
  value       = local.retained_gas_eth
  description = "Unwrapped Base native ETH reserved for L2 execution + L1 DA gas"
}

output "total_accounted_eth" {
  value       = local.total_accounted_eth
  description = "Verified dust-free integer sum `wrap_eth + retained_gas_eth == total_eth`"
}

output "should_wrap" {
  value       = local.should_wrap
  description = "Whether `total_eth` exceeds `gas_reserve_eth` and emits the atomic WETH9 deposit + transfer calls"
}

output "recipient" {
  value       = input.recipient
  description = "Verified EIP-55 recipient address receiving WETH9 inside the atomic Multicall3 tx"
}

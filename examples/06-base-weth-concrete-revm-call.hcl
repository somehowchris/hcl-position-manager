# Example 06 — Turnkey Executable Base WETH9 Concrete ABI-Typed `call` Strategy (Local REVM 43)
#
# Demonstrates:
#   - Concrete ABI-typed `call` blocks bound directly to `contracts/manifest.toml` (`weth_base`)
#     with verified EIP-55 address, keccak256 runtime codehash, and 4-byte selectors (`0xd0e30db0`
#     `deposit()` and `0xa9059cbb` `transfer(address,uint256)`)
#   - Atomic two-step Multicall3 bundle safety: `WETH9.deposit{value: wrap_eth}()` mints WETH9 to
#     `Multicall3` and `WETH9.transfer(recipient, wrap_eth)` immediately delivers 100% of the WETH9
#     to the validated `workspace.owner` custody address in the SAME transaction — ZERO tokens left
#     stranded in permissionless Multicall3!
#   - Fail-closed Stage-0 guards:
#       1) `recipient` (`type = "address"`, strictly EIP-55 checked at parse time — rejecting
#          non-checksummed lowercase/uppercase inputs with E3013) MUST NOT be `address(0)`,
#          burn `0x0000...dEaD`, canonical Multicall3 (`0xcA11...CA11`), or WETH9 (`0x4200...0006`),
#          AND MUST match `workspace.owner` (`recipient_valid = false` disables BOTH calls!).
#       2) `gas_reserve_eth` MUST be strictly positive (`> 0 ETH`, pre-fee native ETH budget
#          retained in the sender wallet before Base L2 + L1 DA gas fees are deducted; actual
#          post-tx native ETH equals `retained_gas_eth - tx_fee`).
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
  description = "Strictly positive (> 0 ETH) pre-fee native ETH budget retained in sender wallet before Base L2 + L1 DA gas fees are deducted"
}

input "recipient" {
  type        = "address"
  default     = workspace.owner
  description = "EIP-55 destination address receiving wrapped WETH9 atomically from Multicall3 (defaults to workspace.owner; must match workspace.owner and never be zero/burn/Multicall3/WETH9)"
}

locals {
  # Canonical non-custody sink addresses that MUST NEVER receive swept WETH9.
  zero_address       = address("0x0000000000000000000000000000000000000000")
  dead_address       = address("0x000000000000000000000000000000000000dEaD")
  multicall3_address = address("0xcA11bde05977b3631167028862bE2a173976CA11")
  weth9_base_address = address("0x4200000000000000000000000000000000000006")

  # Fail-closed recipient validation: reject zero/burn/Multicall3/WETH9 and bind strictly to `workspace.owner`.
  # Non-EIP-55 lowercase/uppercase `--var recipient=...` inputs fail earlier at parse time (E3013).
  recipient_non_sink = input.recipient != local.zero_address && input.recipient != local.dead_address && input.recipient != local.multicall3_address && input.recipient != local.weth9_base_address
  recipient_valid    = local.recipient_non_sink && input.recipient == workspace.owner

  # Fail-closed gas reserve check: `gas_reserve_eth` is a strictly positive pre-fee native ETH budget.
  reserve_valid = input.gas_reserve_eth > units("0", asset.eth_base)
  should_wrap   = local.reserve_valid && local.recipient_valid && input.total_eth > input.gas_reserve_eth

  # Exact dust-free wei conservation (`wrap_eth + retained_gas_eth == total_eth` for ALL inputs).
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
  description = "Pre-fee unwrapped Base native ETH budget retained in sender wallet before L2 execution + L1 DA gas fees are deducted"
}

output "total_accounted_eth" {
  value       = local.total_accounted_eth
  description = "Verified dust-free integer sum `wrap_eth + retained_gas_eth == total_eth`"
}

output "reserve_valid" {
  value       = local.reserve_valid
  description = "Whether `gas_reserve_eth` is strictly positive (> 0 ETH); zero reserve fail-closes both calls"
}

output "recipient_non_sink" {
  value       = local.recipient_non_sink
  description = "Whether `recipient` is not a forbidden sink address (zero, burn 0x...dEaD, canonical Multicall3, or WETH9)"
}

output "recipient_valid" {
  value       = local.recipient_valid
  description = "Whether `recipient` is a validated non-sink `workspace.owner` address (rejects zero, dead, Multicall3, WETH9, and non-owner addresses)"
}

output "should_wrap" {
  value       = local.should_wrap
  description = "Whether `reserve_valid`, `recipient_valid`, and `total_eth > gas_reserve_eth` all hold, emitting both atomic WETH9 calls"
}

output "recipient" {
  value       = input.recipient
  description = "Verified EIP-55 recipient address receiving WETH9 inside the atomic Multicall3 tx"
}

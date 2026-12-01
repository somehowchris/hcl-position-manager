# Example 05 — Ethereum Mainnet Passive Lido ETH Liquid Staking (wstETH + Optional WETH Sleeve)
#
# Demonstrates:
#   - Pinning BOTH `protocols/weth/protocol.hcl` and `protocols/lido/protocol.hcl` by exact SHA-256
#   - Mandatory Ethereum Mainnet L1 `gas_buffer_eth` (default 0.05 ETH) + optional liquid `WETH9`
#     buffer (`weth_liquidity_bps`, default 0 bps = 100% staked into non-rebasing `wstETH`)
#   - Live read binding (`lido.read_exchange_rate` -> `wstETH.stEthPerToken()`) for rate provenance
#   - Exact zero-float 256-bit `wstETH` share conversion (`floor(net_stake_eth * 1e18 / stEthPerToken)`)
#     with explicit `0..ceil(rate/1e18)` wei integer division rounding-dust accounting (zero silent dust)
#   - Projected 1-year and average monthly ETH staking yield plus year-end `stEthPerToken` rate
#   - Passive zero-borrow Ethereum Mainnet `risk_mandate`

workspace "example_05_mainnet_lido_eth_staking" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.eth_mainnet
  owner           = "0x1111111111111111111111111111111111111111"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

module "lido" {
  source  = "protocols/lido/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:5d15329c8574137dfa2562ebeb664a3298b102ad42207d02bc5c13c0820c2e19"
}

asset "eth_mainnet" {
  chain    = "mainnet"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

asset "weth_mainnet" {
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}

asset "wsteth_mainnet" {
  chain            = "mainnet"
  address          = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"
  decimals         = 18
  symbol           = "wstETH"
  receipt_standard = "erc20"
}

risk_mandate "mainnet_lido_passive_staking" {
  chains             = ["mainnet"]
  protocols          = ["weth", "lido"]
  max_slippage_bps   = bps(25)
  max_drain_bps      = bps(35)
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
  type        = "quantity<asset.eth_mainnet>"
  default     = units("10", asset.eth_mainnet)
  description = "Total Ethereum Mainnet native ETH capital available for liquid staking"
}

input "gas_buffer_eth" {
  type        = "quantity<asset.eth_mainnet>"
  default     = units("0.05", asset.eth_mainnet)
  description = "Mandatory Mainnet L1 ETH kept unwrapped to cover stake, unwrap, and exit gas spikes"
}

input "weth_liquidity_bps" {
  type        = "bps"
  default     = bps(0)
  description = "Optional instant-liquidity WETH9 sleeve (bps of deployable ETH; 0 = stake 100% into wstETH)"
}

input "steth_per_wsteth_wad" {
  type        = "uint256"
  default     = 1250597899917282118
  description = "Current Lido wstETH.stEthPerToken() exchange rate scaled by 1e18 (1.250597899917282118 ETH/wstETH)"
}

input "expected_staking_apr_bps" {
  type        = "bps"
  default     = bps(290)
  description = "Observed net Lido ETH staking APR in basis points after Lido's 10% protocol fee (290 = 2.90%)"
}

locals {
  # Exact 3-way wei conservation: retained_gas_eth + weth_liquidity_eth + net_stake_eth == total_eth.
  retained_gas_eth    = min(input.total_eth, input.gas_buffer_eth)
  deployable_eth      = sub(input.total_eth, local.retained_gas_eth)
  weth_liquidity_eth  = apply_bps_down(local.deployable_eth, input.weth_liquidity_bps)
  net_stake_eth       = sub(local.deployable_eth, local.weth_liquidity_eth)
  total_accounted_eth = add(local.retained_gas_eth, add(local.weth_liquidity_eth, local.net_stake_eth))

  should_wrap_weth = local.weth_liquidity_eth > units("0", asset.eth_mainnet)
  should_stake     = local.net_stake_eth > units("0", asset.eth_mainnet)

  # Exact Lido WstETH.sol integer share conversion:
  #   wsteth_per_one_eth       = floor(1e18 * 1e18 / stEthPerToken) typed as wstETH
  #   expected_wsteth_shares   = floor(net_stake_eth * 1e18 / stEthPerToken)
  #                              (Stage-0 mul_div_down retains arg 0's 18-dec tag; raw U256 is exact wstETH wei)
  #   implied_steth_backing    = floor(expected_wsteth_shares * stEthPerToken / 1e18) <= net_stake_eth
  #   share_rounding_dust_eth  = net_stake_eth - implied_steth_backing (0..ceil(rate/1e18) wei; <= 2 wei at ~1.25)
  wsteth_per_one_eth       = mul_div_down(units("1", asset.wsteth_mainnet), 1000000000000000000, input.steth_per_wsteth_wad)
  expected_wsteth_shares   = mul_div_down(local.net_stake_eth, 1000000000000000000, input.steth_per_wsteth_wad)
  implied_steth_backing    = mul_div_down(local.expected_wsteth_shares, input.steth_per_wsteth_wad, 1000000000000000000)
  share_rounding_dust_eth  = sub(local.net_stake_eth, local.implied_steth_backing)

  # Projected passive ETH staking yield (non-rebasing wstETH accrues value via stEthPerToken growth).
  projected_annual_yield_eth  = apply_bps_down(local.net_stake_eth, input.expected_staking_apr_bps)
  projected_monthly_yield_eth = mul_div_down(local.projected_annual_yield_eth, 1, 12)
  projected_year_end_eth      = add(local.net_stake_eth, local.projected_annual_yield_eth)
  projected_year_end_rate_wad = add(input.steth_per_wsteth_wad, apply_bps_down(input.steth_per_wsteth_wad, input.expected_staking_apr_bps))
}

# === Hierarchical Mainnet ETH Custody Tree ===

position "eth_wallet" {
  chain            = "mainnet"
  receipt_standard = "native"
  receipt_asset    = asset.eth_mainnet
  base_currency    = asset.eth_mainnet
  layer_kind       = "funding_root"
}

use "weth_position" {
  template = "weth.position"
  params = {
    parent        = position.eth_wallet
    chain         = "mainnet"
    wrapped_asset = asset.weth_mainnet
    base_currency = asset.eth_mainnet
  }
}

use "lido_wsteth_position" {
  template = "lido.position"
  params = {
    parent        = position.eth_wallet
    chain         = "mainnet"
    lst_asset     = asset.wsteth_mainnet
    base_currency = asset.eth_mainnet
  }
}

# Pin on-chain Mainnet `wstETH.stEthPerToken()` read template from `protocols/lido/protocol.hcl`.
use "lido_exchange_rate" {
  template = "lido.read_exchange_rate"
}

# === Passive Deployment Actions ===

deposit "wrap_weth_liquidity_sleeve" {
  when     = local.should_wrap_weth
  position = position.weth_position.inner.wrapped
  chain    = "mainnet"
  protocol = "weth"
  asset    = asset.eth_mainnet
  amount   = local.weth_liquidity_eth
}

deposit "stake_eth_into_lido_wsteth" {
  when     = local.should_stake
  position = position.lido_wsteth_position.pos.lst
  chain    = "mainnet"
  protocol = "lido"
  asset    = asset.eth_mainnet
  amount   = local.net_stake_eth
}

# === Evaluated Outputs ===

output "retained_gas_eth" {
  value       = local.retained_gas_eth
  description = "Mainnet L1 native ETH reserved for gas (never staked)"
}

output "weth_liquidity_eth" {
  value       = local.weth_liquidity_eth
  description = "Optional instant-liquidity WETH9 sleeve (0 ETH under pure passive staking default)"
}

output "net_stake_eth" {
  value       = local.net_stake_eth
  description = "Exact Mainnet ETH staked into Lido wstETH"
}

output "total_accounted_eth" {
  value       = local.total_accounted_eth
  description = "Verified 3-way wei sum `retained_gas + weth_liquidity + net_stake == total_eth`"
}

output "wsteth_per_one_eth" {
  value       = local.wsteth_per_one_eth
  description = "Exact wstETH minted per 1.000 ETH staked at current `steth_per_wsteth_wad`"
}

output "expected_wsteth_shares" {
  value       = local.expected_wsteth_shares
  description = "Floor-rounded 18-decimal wstETH shares minted (floor(net_stake_eth * 1e18 / rate); raw U256 is exact wstETH wei)"
}

output "implied_steth_backing" {
  value       = local.implied_steth_backing
  description = "Conservative ETH/stETH value backed by `expected_wsteth_shares` (`floor(shares * rate / 1e18)`)"
}

output "share_rounding_dust_eth" {
  value       = local.share_rounding_dust_eth
  description = "Explicit integer division remainder (`net_stake_eth - implied_steth_backing`, <= ceil(rate/1e18) wei)"
}

output "expected_staking_apr_bps" {
  value       = input.expected_staking_apr_bps
  description = "Assumed net Lido ETH staking APR (basis points)"
}

output "projected_annual_yield_eth" {
  value       = local.projected_annual_yield_eth
  description = "Projected 1-year ETH staking yield accrued via wstETH exchange rate appreciation"
}

output "projected_monthly_yield_eth" {
  value       = local.projected_monthly_yield_eth
  description = "Projected average monthly ETH staking yield (floor-rounded wei)"
}

output "projected_year_end_eth" {
  value       = local.projected_year_end_eth
  description = "Projected staked position ETH value after 1 year at constant `expected_staking_apr_bps`"
}

output "projected_year_end_rate_wad" {
  value       = local.projected_year_end_rate_wad
  description = "Projected 1e18-scaled `wstETH.stEthPerToken()` exchange rate after 1 year"
}

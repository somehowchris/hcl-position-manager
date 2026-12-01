# Example 13 — 4-Chain, 6-Protocol Institutional Treasury & Liquidity Ladder
#
# Flagship multi-chain treasury across Ethereum Mainnet, Arbitrum One, Base, and Optimism
# combining 6 pinned ADR-025 protocol modules (`lido`, `aave_v3`, `morpho_blue`,
# `velodrome_cl`, `aerodrome_cl`, `uniswap_v4`) plus cross-chain `bridge` sagas (`cctp_v2`
# and `across_v3`) under `async_strategy = "parallel_pre_async"`.
#
# 3-Tier Liquidity Ladder (exact dust-free U256 integer conservation: 10% + 50% + 40% = 100%):
#   - Tier-0 (10% = 1000 bps) — Instant Cash Reserve:
#       10% Mainnet USDC liquidity buffer (absorbs 0..6 wei rounding remainder identically)
#   - Tier-1 (50% = 5000 bps) — Blue-Chip Core Lending (Mainnet & Arbitrum):
#       25% Ethereum Mainnet Morpho Blue / Steakhouse USDC Vault (`steakUSDC`)
#       25% Arbitrum One Aave v3 Native USDC (`aArbUSDCn`, funded via Circle CCTP v2)
#   - Tier-2 (40% = 4000 bps) — Active CLMM & LST Carry (Base & Optimism):
#       12% Base Aerodrome Slipstream CL USDC-USDT (dynamic `optimal_compound_cadence`)
#       10% Base Uniswap v4 Singleton PoolManager USDC-USDT (ERC-6909, dynamic cadence)
#       10% Optimism Velodrome Slipstream CL USDC-USDT (dynamic `optimal_compound_cadence`)
#        8% Optimism Lido `wstETH` liquid-staking carry sleeve (native ETH staking yield)
#
# Demonstrates:
#   - 4-chain `AsyncBoundary` Flow DAG: Mainnet Tier-1 deposit + 5 outbound bridge legs
#     launch in parallel pre-async before destination L2 deposits settle after attestation
#   - Independent `optimal_compound_cadence(...)` evaluation on all 3 active CLMM sleeves
#     under distinct Base and Optimism L2 + L1 DA gas schedules
#   - Portfolio-wide `plan_compound_sweep(..., "underweight_rebalance", ...)` across all 7
#     treasury buckets with drift-before/after outputs and sub-dust gas-drag gating
#   - Strict multi-chain zero-borrow `risk_mandate` covering all 4 chains & 8 protocols
#
# Try live CLI overrides:
#   hpm check --strict examples/13-multichain-4chain-institutional-treasury.hcl \
#     --var total_treasury_usdc=33333.33 --var reward_pool_usdc=450
#   hpm plan examples/13-multichain-4chain-institutional-treasury.hcl \
#     --var compound_mode=highest_apy --var reward_pool_usdc=25

workspace "example_13_multichain_4chain_institutional_treasury" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_eth
  owner           = "0x1111111111111111111111111111111111111111"
}

# === Pinned ADR-025 Protocol Modules (Exact SHA-256 Digests from protocols/manifest.toml) ===

module "lido" {
  source  = "protocols/lido/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:5d15329c8574137dfa2562ebeb664a3298b102ad42207d02bc5c13c0820c2e19"
}

module "aave_v3" {
  source  = "protocols/aave_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:55c839083f70354f35f9b9eaccbc2b40c23ff41a515f7403392e390d4d3d7032"
}

module "morpho_blue" {
  source  = "protocols/morpho_blue/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:72e75a6a188a4387e767a9341cdc261372336ca91650bae6f05f56ad74991666"
}

module "velodrome_cl" {
  source  = "protocols/velodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:49c0a55b07912b883d25c9d1f4eaef4608d5c204633a1107d6172fb50194358d"
}

module "aerodrome_cl" {
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:b006eb896d1aed7d0e834b4a9a1cabdd0563e7a08bc7f7eb71ff0a9c96f5067c"
}

module "uniswap_v4" {
  source  = "protocols/uniswap_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:574dd5d3a7d8c8b143172314bce86aff0046171cd1a5213c65ac6fb06fd36dbe"
}

# === Canonical Multi-Chain Assets (Ethereum Mainnet, Arbitrum One, Base, Optimism) ===

# --- Ethereum Mainnet ---
asset "usdc_eth" {
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
  symbol   = "USDC"
}

asset "steakhouse_usdc_eth" {
  chain            = "mainnet"
  address          = "0xBEEF01735c132Ada46AA9aA4c54623cAA92A64CB"
  decimals         = 18
  symbol           = "steakUSDC"
  receipt_standard = "erc20"
}

# --- Arbitrum One ---
asset "usdc_arb" {
  chain    = "arbitrum"
  address  = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
  decimals = 6
  symbol   = "USDC"
}

asset "aarb_usdc" {
  chain            = "arbitrum"
  address          = "0x724dc807b04555b71ed48a6896b6F41593b8C637"
  decimals         = 6
  symbol           = "aArbUSDCn"
  receipt_standard = "rebasing"
}

# --- Base ---
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

asset "aero_base" {
  chain    = "base"
  address  = "0x940181a94A35A4569E4529A3CDfB74e38FD98631"
  decimals = 18
  symbol   = "AERO"
}

asset "aero_cl_nft_base" {
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  symbol           = "AERO-CL-NFT"
  receipt_standard = "erc721"
}

asset "univ4_claims_base" {
  chain            = "base"
  address          = "0x498581fF718922c3f8e6A244956aF099B2652b2b"
  decimals         = 18
  symbol           = "UNI-V4-6909"
  receipt_standard = "erc6909"
}

# --- Optimism ---
asset "usdc_op" {
  chain    = "optimism"
  address  = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"
  decimals = 6
  symbol   = "USDC"
}

asset "velo_op" {
  chain    = "optimism"
  address  = "0x9560e827aF36c94D2Ac33a39bCE1Fe78631088Db"
  decimals = 18
  symbol   = "VELO"
}

asset "wsteth_op" {
  chain            = "optimism"
  address          = "0x1F32b1c2345538c0c6f582fCB022739c4A194Ebb"
  decimals         = 18
  symbol           = "wstETH"
  receipt_standard = "erc20"
}

asset "velo_cl_nft_op" {
  chain            = "optimism"
  address          = "0x416b433906b1B72FA758e166e239c43d68dC6F29"
  decimals         = 0
  symbol           = "VELO-CL-NFT"
  receipt_standard = "erc721"
}

# === Multi-Chain Institutional Risk Mandate (Zero Borrow, Fail-Closed Allowlist) ===

risk_mandate "institutional_4chain_treasury" {
  chains = ["mainnet", "arbitrum", "base", "optimism"]
  protocols = [
    "lido",
    "aave_v3",
    "morpho_blue",
    "velodrome_slipstream",
    "aerodrome_slipstream",
    "uniswap_v4",
    "cctp_v2",
    "across_v3",
  ]
  max_slippage_bps   = bps(40)
  max_drain_bps      = bps(50)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 20000
    tolerance_bps          = 1000
    intermediate_floor_bps = 15000
    borrow                 = "forbidden"
  }
}

# === Treasury Capital, Yield & Gas Schedule Inputs ===

input "total_treasury_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("1000000", asset.usdc_eth)
  description = "Total institutional treasury capital in Mainnet USDC across all 3 liquidity tiers"
}

# Tier-1 Blue-Chip Lending Net APYs
input "morpho_mainnet_net_apy_bps" {
  type        = "bps"
  default     = bps(640)
  description = "Expected net APY of Mainnet Morpho Blue Steakhouse USDC Vault (640 = 6.40%)"
}

input "aave_arb_net_apy_bps" {
  type        = "bps"
  default     = bps(510)
  description = "Expected net APY of Arbitrum Aave v3 Native USDC supply (510 = 5.10%)"
}

# Tier-2 CLMM Gross APRs, Swap Fees & Chain-Specific Gas Schedules
input "aero_base_gross_apr_bps" {
  type        = "bps"
  default     = bps(1750)
  description = "Gross swap fee + AERO emission APR on Base Aerodrome Slipstream CL USDC-USDT"
}

input "univ4_base_gross_apr_bps" {
  type        = "bps"
  default     = bps(1420)
  description = "Gross swap fee + dynamic hook APR on Base Uniswap v4 USDC-USDT"
}

input "velo_op_gross_apr_bps" {
  type        = "bps"
  default     = bps(1640)
  description = "Gross swap fee + VELO emission APR on Optimism Velodrome Slipstream CL USDC-USDT"
}

input "lido_op_net_apy_bps" {
  type        = "bps"
  default     = bps(325)
  description = "Expected net native staking carry of Lido wstETH held on Optimism (325 = 3.25%)"
}

input "clmm_swap_fee_bps" {
  type        = "bps"
  default     = bps(10)
  description = "Effective DEX harvest swap fee + price impact across L2 CLMM sleeves (bps)"
}

input "base_harvest_gas_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("0.15", asset.usdc_eth)
  description = "Base L2 execution + L1 DA gas cost per standalone CLMM harvest/compound (USDC equiv)"
}

input "optimism_harvest_gas_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("0.18", asset.usdc_eth)
  description = "Optimism L2 execution + L1 DA gas cost per standalone CLMM harvest/compound (USDC equiv)"
}

# === Portfolio-Wide Cross-Chain Auto-Compound Sweep Inputs ===

input "compound_mode" {
  type        = "string"
  default     = "underweight_rebalance"
  description = "Harvest routing policy: underweight_rebalance | proportional | highest_apy | per_position"
}

input "reward_pool_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("7200", asset.usdc_eth)
  description = "Consolidated monthly harvested rewards (AERO + VELO + CLMM fees, USDC equiv) ready to redeploy"
}

input "marginal_sweep_gas_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("3.50", asset.usdc_eth)
  description = "Marginal Mainnet settlement / cross-chain deposit gas cost per sweep recipient leg"
}

input "max_fee_drag_bps" {
  type        = "bps"
  default     = bps(25)
  description = "Max permitted marginal gas drag per leg (`3.50 / 25 bps = 1400 USDC` min economic leg)"
}

input "max_compound_legs" {
  type        = "uint256"
  default     = 3
  description = "Maximum recipient sleeves funded per sweep window to prevent cross-chain dust fragmentation"
}

# Current mark-to-market sleeve valuations (denominated in portfolio base currency `asset.usdc_eth`).
# Defaults model post-rally CLMM overweight on Base/Optimism and Tier-1 lending underweight on Mainnet/Arbitrum.
input "tier0_cash_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("100000", asset.usdc_eth)
  description = "Current live valuation of Tier-0 instant cash reserve (target 10%)"
}

input "morpho_mainnet_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("246000", asset.usdc_eth)
  description = "Current live valuation of Mainnet Morpho Blue USDC sleeve (target 25%)"
}

input "aave_arb_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("246500", asset.usdc_eth)
  description = "Current live valuation of Arbitrum Aave v3 USDC sleeve (target 25%)"
}

input "aero_base_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("125500", asset.usdc_eth)
  description = "Current live valuation of Base Aerodrome CL sleeve (target 12%)"
}

input "univ4_base_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("103000", asset.usdc_eth)
  description = "Current live valuation of Base Uniswap v4 sleeve (target 10%)"
}

input "velo_op_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("103000", asset.usdc_eth)
  description = "Current live valuation of Optimism Velodrome CL sleeve (target 10%)"
}

input "lido_op_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("76000", asset.usdc_eth)
  description = "Current live valuation of Optimism Lido wstETH carry sleeve (target 8%)"
}

locals {
  # === Exact Dust-Free 3-Tier Liquidity Ladder Allocation ===
  # Floor-round the 6 deployed yield sleeves and absorb the exact 0..6 wei rounding remainder
  # into Tier-0 Mainnet instant cash reserve so `sum(all 7 buckets) == total_treasury_usdc`
  # holds identically for ANY non-round input (e.g. `33333.33`).
  morpho_mainnet_alloc_usdc = apply_bps_down(input.total_treasury_usdc, bps(2500))
  aave_arb_alloc_usdc       = apply_bps_down(input.total_treasury_usdc, bps(2500))
  aero_base_alloc_usdc      = apply_bps_down(input.total_treasury_usdc, bps(1200))
  univ4_base_alloc_usdc     = apply_bps_down(input.total_treasury_usdc, bps(1000))
  velo_op_alloc_usdc        = apply_bps_down(input.total_treasury_usdc, bps(1000))
  lido_op_alloc_usdc        = apply_bps_down(input.total_treasury_usdc, bps(800))

  tier1_lending_total_usdc = add(local.morpho_mainnet_alloc_usdc, local.aave_arb_alloc_usdc)
  tier2_active_total_usdc  = add(
    add(local.aero_base_alloc_usdc, local.univ4_base_alloc_usdc),
    add(local.velo_op_alloc_usdc, local.lido_op_alloc_usdc)
  )
  deployed_total_usdc     = add(local.tier1_lending_total_usdc, local.tier2_active_total_usdc)
  tier0_cash_reserve_usdc = sub(input.total_treasury_usdc, local.deployed_total_usdc)
  allocation_sum_usdc     = add(local.tier0_cash_reserve_usdc, local.deployed_total_usdc)

  # Outbound cross-chain bridge totals per L2 destination.
  total_bridged_to_arbitrum_usdc = local.aave_arb_alloc_usdc
  total_bridged_to_base_usdc     = add(local.aero_base_alloc_usdc, local.univ4_base_alloc_usdc)
  total_bridged_to_optimism_usdc = add(local.velo_op_alloc_usdc, local.lido_op_alloc_usdc)
  total_crosschain_bridged_usdc  = add(
    local.total_bridged_to_arbitrum_usdc,
    add(local.total_bridged_to_base_usdc, local.total_bridged_to_optimism_usdc)
  )

  # === Dynamic Zero-Float Optimal Compounding Cadence on All 3 Active CLMM Sleeves ===
  aero_opt = optimal_compound_cadence(
    local.aero_base_alloc_usdc,
    input.aero_base_gross_apr_bps,
    input.clmm_swap_fee_bps,
    input.base_harvest_gas_usdc
  )
  univ4_opt = optimal_compound_cadence(
    local.univ4_base_alloc_usdc,
    input.univ4_base_gross_apr_bps,
    input.clmm_swap_fee_bps,
    input.base_harvest_gas_usdc
  )
  velo_opt = optimal_compound_cadence(
    local.velo_op_alloc_usdc,
    input.velo_op_gross_apr_bps,
    input.clmm_swap_fee_bps,
    input.optimism_harvest_gas_usdc
  )

  aero_net_apy_bps  = local.aero_opt.optimal_net_apy_bps
  univ4_net_apy_bps = local.univ4_opt.optimal_net_apy_bps
  velo_net_apy_bps  = local.velo_opt.optimal_net_apy_bps

  # === Exact Weighted Blended Treasury Net APY (Zero Floats, Zero Intermediate Rounding Loss) ===
  # Tier-0 instant cash contributes 0 bps; sum weighted contributions in bps * 10,000 then floor / 10,000.
  morpho_contrib_x10k = apply_bps_down(25000000, input.morpho_mainnet_net_apy_bps)
  aave_contrib_x10k   = apply_bps_down(25000000, input.aave_arb_net_apy_bps)
  aero_contrib_x10k   = local.aero_net_apy_bps * 1200
  univ4_contrib_x10k  = local.univ4_net_apy_bps * 1000
  velo_contrib_x10k   = local.velo_net_apy_bps * 1000
  lido_contrib_x10k   = apply_bps_down(8000000, input.lido_op_net_apy_bps)

  total_weighted_contrib_x10k = (
    local.morpho_contrib_x10k +
    local.aave_contrib_x10k +
    local.aero_contrib_x10k +
    local.univ4_contrib_x10k +
    local.velo_contrib_x10k +
    local.lido_contrib_x10k
  )
  blended_treasury_net_apy_bps = mul_div_down(local.total_weighted_contrib_x10k, 1, 10000)
  blended_deployed_net_apy_bps = mul_div_down(local.total_weighted_contrib_x10k, 1, 9000)
  projected_annual_yield_usdc  = mul_div_down(input.total_treasury_usdc, local.blended_treasury_net_apy_bps, 10000)

  # === Portfolio-Wide Generalized Auto-Compound Sweep (`underweight_rebalance`) ===
  # Routes harvested rewards organically into underweight sleeves without forced sells.
  sweep_plan = plan_compound_sweep(
    input.reward_pool_usdc,
    input.marginal_sweep_gas_usdc,
    input.max_fee_drag_bps,
    input.max_compound_legs,
    input.compound_mode,
    [
      {
        id                = "tier0_cash_reserve"
        current_value     = input.tier0_cash_current_usdc
        target_weight_bps = bps(1000)
        max_weight_bps    = bps(1200)
        net_apy_bps       = bps(0)
      },
      {
        id                = "morpho_mainnet"
        current_value     = input.morpho_mainnet_current_usdc
        target_weight_bps = bps(2500)
        max_weight_bps    = bps(3000)
        net_apy_bps       = input.morpho_mainnet_net_apy_bps
      },
      {
        id                = "aave_arbitrum"
        current_value     = input.aave_arb_current_usdc
        target_weight_bps = bps(2500)
        max_weight_bps    = bps(3000)
        net_apy_bps       = input.aave_arb_net_apy_bps
      },
      {
        id                = "aerodrome_base"
        current_value     = input.aero_base_current_usdc
        target_weight_bps = bps(1200)
        max_weight_bps    = bps(1600)
        net_apy_bps       = local.aero_net_apy_bps
      },
      {
        id                = "uniswap_v4_base"
        current_value     = input.univ4_base_current_usdc
        target_weight_bps = bps(1000)
        max_weight_bps    = bps(1400)
        net_apy_bps       = local.univ4_net_apy_bps
      },
      {
        id                = "velodrome_optimism"
        current_value     = input.velo_op_current_usdc
        target_weight_bps = bps(1000)
        max_weight_bps    = bps(1400)
        net_apy_bps       = local.velo_net_apy_bps
      },
      {
        id                = "lido_optimism"
        current_value     = input.lido_op_current_usdc
        target_weight_bps = bps(800)
        max_weight_bps    = bps(1200)
        net_apy_bps       = input.lido_op_net_apy_bps
      },
    ]
  )

  sweep_conservation_sum_usdc = add(local.sweep_plan.total_allocated, local.sweep_plan.unallocated_dust)
}

# === 4-Chain Hierarchical Custody Tree ===

position "mainnet_treasury_root" {
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_eth
  base_currency    = asset.usdc_eth
  layer_kind       = "funding_root"
}

position "arbitrum_treasury_root" {
  chain            = "arbitrum"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_arb
  base_currency    = asset.usdc_arb
  layer_kind       = "funding_root"
}

position "base_treasury_root" {
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}

position "optimism_treasury_root" {
  chain            = "optimism"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_op
  base_currency    = asset.usdc_op
  layer_kind       = "funding_root"
}

# Tier-1 Positions (Mainnet Morpho Blue + Arbitrum Aave v3)
use "morpho_mainnet_pos" {
  template = "morpho_blue.position"
  params = {
    parent        = position.mainnet_treasury_root
    chain         = "mainnet"
    receipt_asset = asset.steakhouse_usdc_eth
    base_currency = asset.usdc_eth
  }
}

use "aave_arb_pos" {
  template = "aave_v3.position"
  params = {
    parent        = position.arbitrum_treasury_root
    chain         = "arbitrum"
    atoken_asset  = asset.aarb_usdc
    base_currency = asset.usdc_arb
  }
}

# Tier-2 Positions (Base Aerodrome CL + Base Uniswap v4 + Optimism Velodrome CL + Optimism Lido wstETH)
use "aero_base_pos" {
  template = "aerodrome_cl.position"
  params = {
    parent        = position.base_treasury_root
    nft_asset     = asset.aero_cl_nft_base
    base_currency = asset.usdc_base
  }
}

use "univ4_base_pos" {
  template = "uniswap_v4.position"
  params = {
    parent        = position.base_treasury_root
    chain         = "base"
    receipt_asset = asset.univ4_claims_base
    base_currency = asset.usdc_base
  }
}

use "velo_op_pos" {
  template = "velodrome_cl.position"
  params = {
    parent        = position.optimism_treasury_root
    nft_asset     = asset.velo_cl_nft_op
    base_currency = asset.usdc_op
  }
}

use "lido_op_pos" {
  template = "lido.position"
  params = {
    parent        = position.optimism_treasury_root
    chain         = "optimism"
    lst_asset     = asset.wsteth_op
    base_currency = asset.usdc_op
  }
}

# === Stage 1 (Pre-Async Parallel on Mainnet): Tier-1 Morpho + Outbound Cross-Chain Bridges ===
# Under `async_strategy = "parallel_pre_async"`, Mainnet Tier-1 lending and all outbound bridge
# intents execute in parallel without blocking on destination attestations.

deposit "deploy_tier1_mainnet_morpho" {
  when     = local.morpho_mainnet_alloc_usdc > units("0", asset.usdc_eth)
  position = position.morpho_mainnet_pos.pos.collateral
  chain    = "mainnet"
  protocol = "morpho_blue"
  asset    = asset.usdc_eth
  amount   = local.morpho_mainnet_alloc_usdc
}

bridge "bridge_mainnet_to_arbitrum_aave" {
  when           = local.aave_arb_alloc_usdc > units("0", asset.usdc_eth)
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_arb
  amount         = local.aave_arb_alloc_usdc
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_base_aero" {
  when           = local.aero_base_alloc_usdc > units("0", asset.usdc_eth)
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.aero_base_alloc_usdc
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_base_univ4" {
  when           = local.univ4_base_alloc_usdc > units("0", asset.usdc_eth)
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.univ4_base_alloc_usdc
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(15)
  timeout_secs   = 900
}

bridge "bridge_mainnet_to_optimism_velo" {
  when           = local.velo_op_alloc_usdc > units("0", asset.usdc_eth)
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.velo_op_alloc_usdc
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_optimism_lido" {
  when           = local.lido_op_alloc_usdc > units("0", asset.usdc_eth)
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.lido_op_alloc_usdc
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(15)
  timeout_secs   = 900
}

# === Stage 2 (Post-Async Settlement on Arbitrum, Base, Optimism) ===

deposit "deploy_tier1_arbitrum_aave" {
  when     = local.aave_arb_alloc_usdc > units("0", asset.usdc_eth)
  position = position.aave_arb_pos.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = bridge.bridge_mainnet_to_arbitrum_aave.outputs.dest_amount
}

deposit "deploy_tier2_base_aerodrome_cl" {
  when     = local.aero_base_alloc_usdc > units("0", asset.usdc_eth)
  position = position.aero_base_pos.nft.clmm
  chain    = "base"
  protocol = "aerodrome_slipstream"
  asset    = asset.usdc_base
  amount   = bridge.bridge_mainnet_to_base_aero.outputs.dest_amount
}

deposit "deploy_tier2_base_uniswap_v4" {
  when     = local.univ4_base_alloc_usdc > units("0", asset.usdc_eth)
  position = position.univ4_base_pos.pos.v4
  chain    = "base"
  protocol = "uniswap_v4"
  asset    = asset.usdc_base
  amount   = bridge.bridge_mainnet_to_base_univ4.outputs.dest_amount
}

deposit "deploy_tier2_optimism_velodrome_cl" {
  when     = local.velo_op_alloc_usdc > units("0", asset.usdc_eth)
  position = position.velo_op_pos.nft.clmm
  chain    = "optimism"
  protocol = "velodrome_slipstream"
  asset    = asset.usdc_op
  amount   = bridge.bridge_mainnet_to_optimism_velo.outputs.dest_amount
}

swap "optimism_usdc_to_wsteth" {
  when             = local.lido_op_alloc_usdc > units("0", asset.usdc_eth)
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.wsteth_op
  amount_in        = bridge.bridge_mainnet_to_optimism_lido.outputs.dest_amount
  max_slippage_bps = bps(35)
  gas_aware        = true
}

deposit "deploy_tier2_optimism_lido_carry" {
  when     = local.lido_op_alloc_usdc > units("0", asset.usdc_eth)
  position = position.lido_op_pos.pos.lst
  chain    = "optimism"
  protocol = "lido"
  asset    = asset.wsteth_op
  amount   = swap.optimism_usdc_to_wsteth.outputs.amount_out
}

# === Stage 3 (Conditional Reward Harvest & Underweight-Rebalance Compound Sweep) ===
# Zero transactions are emitted for overweight sleeves or sub-dust reward pools.

claim "harvest_base_aero_emissions" {
  when         = local.sweep_plan.execute
  position     = position.aero_base_pos.nft.clmm
  chain        = "base"
  protocol     = "aerodrome_slipstream"
  reward_asset = asset.aero_base
}

claim "harvest_optimism_velo_emissions" {
  when         = local.sweep_plan.execute
  position     = position.velo_op_pos.nft.clmm
  chain        = "optimism"
  protocol     = "velodrome_slipstream"
  reward_asset = asset.velo_op
}

deposit "sweep_into_mainnet_morpho" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.morpho_mainnet > units("0", asset.usdc_eth)
  position = position.morpho_mainnet_pos.pos.collateral
  chain    = "mainnet"
  protocol = "morpho_blue"
  asset    = asset.usdc_eth
  amount   = local.sweep_plan.allocations.morpho_mainnet
}

bridge "sweep_bridge_to_arbitrum_aave" {
  when           = local.sweep_plan.execute && local.sweep_plan.allocations.aave_arbitrum > units("0", asset.usdc_eth)
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_arb
  amount         = local.sweep_plan.allocations.aave_arbitrum
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

deposit "sweep_into_arbitrum_aave" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.aave_arbitrum > units("0", asset.usdc_eth)
  position = position.aave_arb_pos.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = bridge.sweep_bridge_to_arbitrum_aave.outputs.dest_amount
}

update "compound_base_aerodrome_cl" {
  when             = local.sweep_plan.execute && local.sweep_plan.allocations.aerodrome_base > units("0", asset.usdc_eth)
  position         = position.aero_base_pos.nft.clmm
  chain            = "base"
  tick_lower       = tick(-10)
  tick_upper       = tick(10)
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = true
}

update "compound_base_uniswap_v4" {
  when             = local.sweep_plan.execute && local.sweep_plan.allocations.uniswap_v4_base > units("0", asset.usdc_eth)
  position         = position.univ4_base_pos.pos.v4
  chain            = "base"
  tick_lower       = tick(-10)
  tick_upper       = tick(10)
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = true
}

update "compound_optimism_velodrome_cl" {
  when             = local.sweep_plan.execute && local.sweep_plan.allocations.velodrome_optimism > units("0", asset.usdc_eth)
  position         = position.velo_op_pos.nft.clmm
  chain            = "optimism"
  tick_lower       = tick(-10)
  tick_upper       = tick(10)
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = true
}

bridge "sweep_bridge_to_optimism_lido" {
  when           = local.sweep_plan.execute && local.sweep_plan.allocations.lido_optimism > units("0", asset.usdc_eth)
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.sweep_plan.allocations.lido_optimism
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(15)
  timeout_secs   = 900
}

swap "sweep_optimism_usdc_to_wsteth" {
  when             = local.sweep_plan.execute && local.sweep_plan.allocations.lido_optimism > units("0", asset.usdc_eth)
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.wsteth_op
  amount_in        = bridge.sweep_bridge_to_optimism_lido.outputs.dest_amount
  max_slippage_bps = bps(35)
  gas_aware        = true
}

deposit "sweep_into_optimism_lido" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.lido_optimism > units("0", asset.usdc_eth)
  position = position.lido_op_pos.pos.lst
  chain    = "optimism"
  protocol = "lido"
  asset    = asset.wsteth_op
  amount   = swap.sweep_optimism_usdc_to_wsteth.outputs.amount_out
}

# === Evaluated Institutional Treasury & Multi-Chain Sweep Outputs ===

output "total_treasury_usdc" {
  value       = input.total_treasury_usdc
  description = "Total input institutional treasury capital in Mainnet USDC"
}

output "tier0_cash_reserve_usdc" {
  value       = local.tier0_cash_reserve_usdc
  description = "Tier-0 instant Mainnet USDC reserve (10% + exact 0..6 wei rounding remainder)"
}

output "tier1_lending_total_usdc" {
  value       = local.tier1_lending_total_usdc
  description = "Tier-1 blue-chip lending subtotal (25% Mainnet Morpho Blue + 25% Arbitrum Aave v3)"
}

output "tier2_active_total_usdc" {
  value       = local.tier2_active_total_usdc
  description = "Tier-2 active CLMM + LST carry subtotal across Base and Optimism (40%)"
}

output "morpho_mainnet_alloc_usdc" {
  value       = local.morpho_mainnet_alloc_usdc
  description = "25% Tier-1 sleeve allocated to Mainnet Morpho Blue Steakhouse USDC"
}

output "aave_arb_alloc_usdc" {
  value       = local.aave_arb_alloc_usdc
  description = "25% Tier-1 sleeve bridged via CCTP v2 to Arbitrum Aave v3 Native USDC"
}

output "aero_base_alloc_usdc" {
  value       = local.aero_base_alloc_usdc
  description = "12% Tier-2 sleeve bridged to Base Aerodrome Slipstream CL USDC-USDT"
}

output "univ4_base_alloc_usdc" {
  value       = local.univ4_base_alloc_usdc
  description = "10% Tier-2 sleeve bridged to Base Uniswap v4 Singleton PoolManager"
}

output "velo_op_alloc_usdc" {
  value       = local.velo_op_alloc_usdc
  description = "10% Tier-2 sleeve bridged to Optimism Velodrome Slipstream CL USDC-USDT"
}

output "lido_op_alloc_usdc" {
  value       = local.lido_op_alloc_usdc
  description = "8% Tier-2 sleeve bridged to Optimism Lido wstETH LST carry"
}

output "allocation_sum_usdc" {
  value       = local.allocation_sum_usdc
  description = "Exact U256 integer conservation sum across all 7 buckets (`== total_treasury_usdc`)"
}

output "total_crosschain_bridged_usdc" {
  value       = local.total_crosschain_bridged_usdc
  description = "Total capital bridged from Mainnet across Arbitrum, Base, and Optimism (65%)"
}

output "aero_base_optimal_cadence_per_year" {
  value       = local.aero_opt.optimal_compounds_per_year
  description = "Optimal annual harvest/compound cadence for Base Aerodrome Slipstream CL"
}

output "aero_base_net_apy_bps" {
  value       = local.aero_net_apy_bps
  description = "Optimal net APY (bps) of Base Aerodrome CL after swap fees and Base gas"
}

output "univ4_base_optimal_cadence_per_year" {
  value       = local.univ4_opt.optimal_compounds_per_year
  description = "Optimal annual harvest/compound cadence for Base Uniswap v4 CLMM"
}

output "univ4_base_net_apy_bps" {
  value       = local.univ4_net_apy_bps
  description = "Optimal net APY (bps) of Base Uniswap v4 after swap fees and Base gas"
}

output "velo_op_optimal_cadence_per_year" {
  value       = local.velo_opt.optimal_compounds_per_year
  description = "Optimal annual harvest/compound cadence for Optimism Velodrome Slipstream CL"
}

output "velo_op_net_apy_bps" {
  value       = local.velo_net_apy_bps
  description = "Optimal net APY (bps) of Optimism Velodrome CL after swap fees and Optimism gas"
}

output "blended_treasury_net_apy_bps" {
  value       = local.blended_treasury_net_apy_bps
  description = "Whole-treasury weighted net APY (bps) including 10% zero-yield Tier-0 cash reserve"
}

output "blended_deployed_net_apy_bps" {
  value       = local.blended_deployed_net_apy_bps
  description = "Deployed-capital weighted net APY (bps) across the 90% earning Tier-1 + Tier-2 sleeves"
}

output "projected_annual_yield_usdc" {
  value       = local.projected_annual_yield_usdc
  description = "Projected 1-year net treasury income in Mainnet USDC (floor-rounded integer units)"
}

output "sweep_execute" {
  value       = local.sweep_plan.execute
  description = "Whether consolidated rewards clear `min_economic_leg` for multi-chain sweep execution"
}

output "sweep_min_economic_leg" {
  value       = local.sweep_plan.min_economic_leg
  description = "Minimum economic leg size `ceil(marginal_sweep_gas * 10_000 / max_fee_drag_bps)`"
}

output "sweep_selected_count" {
  value       = local.sweep_plan.selected_count
  description = "Number of underweight sleeves funded in this sweep (bounded by `max_compound_legs`)"
}

output "sweep_skipped_dust_count" {
  value       = local.sweep_plan.skipped_dust_count
  description = "Number of overweight or sub-dust sleeves skipped to eliminate gas/bridge drag"
}

output "sweep_total_allocated" {
  value       = local.sweep_plan.total_allocated
  description = "Total harvested rewards deployed across selected underweight sleeves"
}

output "sweep_unallocated_dust" {
  value       = local.sweep_plan.unallocated_dust
  description = "Retained sub-dust rewards deferred to the next harvest window"
}

output "sweep_conservation_sum_usdc" {
  value       = local.sweep_conservation_sum_usdc
  description = "Verified integer sweep conservation (`total_allocated + unallocated_dust == reward_pool_usdc`)"
}

output "sweep_drift_before_bps" {
  value       = local.sweep_plan.max_drift_before_bps
  description = "Maximum absolute whole-portfolio weight drift before harvest sweep (bps)"
}

output "sweep_drift_after_bps" {
  value       = local.sweep_plan.max_drift_after_bps
  description = "Maximum absolute whole-portfolio weight drift after harvest sweep (bps)"
}

output "sweep_allocations" {
  value       = local.sweep_plan.allocations
  description = "Per-sleeve exact integer reward routing map across all 7 treasury buckets"
}

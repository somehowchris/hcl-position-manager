# Example 13 — 4-Chain, 6-Protocol Institutional Treasury & Liquidity Ladder
#
# Flagship multi-chain treasury across Ethereum Mainnet, Arbitrum One, Base, and Optimism
# combining 6 pinned ADR-025 protocol modules (`lido`, `aave_v3`, `morpho_blue`,
# `velodrome_cl`, `aerodrome_cl`, `uniswap_v4`) plus cross-chain `bridge` sagas (`cctp_v2`
# and `across_v3`) under `async_strategy = "parallel_pre_async"`.
#
# Live RPC-Verified Venues (Base block 64928563, ts 1796176088; Optimism block 160288657, ts 1796176091):
#   - Tier-0 (10% = 1000 bps) — Instant Cash Reserve (wallet-idle, excluded from yield sweep):
#       10% Mainnet USDC liquidity buffer (absorbs 0..6 wei rounding remainder + any pruned dust)
#   - Tier-1 (50% = 5000 bps) — Blue-Chip Core Lending (Mainnet & Arbitrum):
#       25% Ethereum Mainnet Morpho Blue / Steakhouse USDC ERC-4626 Vault (`steakUSDC`)
#       25% Arbitrum One Aave v3 Native USDC (`aArbUSDCn`, funded via Circle CCTP v2)
#   - Tier-2 (40% = 4000 bps) — Active Two-Sided CLMM & LST Carry (Base & Optimism):
#       12% Base Aerodrome Slipstream CL1 USDC/USDT pool `0xa41Bc0AFfbA7Fd420d186b84899d7ab2aC57fcD1`
#           (`tickSpacing = 1`, `slot0.tick = 22`, `liquidity = 40,205,744,811,024`), bound to
#           ticks `[12, 32]` with paired two-sided USDC+USDT funding via CCTP v2 + Base swap
#       10% Base Uniswap v4 PositionManager `0x7C5f5A4bBd8fD63184577525326123B519429bDc`
#           (`UNI-V4-POSM` ERC-721; USDC/USDT PoolKey `fee=500` [500 ppm = 5 bps / 0.05%],
#           `tick_spacing=10, hooks=0x0`, `pool_id=0xf2ea...c30b`, `slot0.tick = 21`,
#           `liquidity = 411,770,333,115`), bound to ticks `[10, 30]` with
#           paired two-sided USDC+USDT funding via Across v3 + Base swap
#       10% Optimism Velodrome Slipstream CL USDC/USDT pool `0x84Ce89B4f6F67E523A81A82f9f2F14D84B726F6B`
#           (`tickSpacing = 1`, `slot0.tick = 9`, `liquidity = 18,693,482,319,374`), bound to
#           ticks `[-1, 19]` with paired two-sided USDC+USDT funding via CCTP v2 + Optimism swap
#        8% Optimism Lido `wstETH` liquid-staking carry sleeve (native ETH staking yield)
#
# Demonstrates:
#   - 4-chain `AsyncBoundary` Flow DAG where ALL 3 CLMM sleeves bind real pool / PositionManager
#     addresses, emit validated `update` tick ranges aligned to live `slot0.tick` and `tickSpacing`,
#     and fund BOTH USDC and USDT legs via explicit bridge + destination swap -> paired `deposit`
#   - Strict post-ceiling-fee destination-funding gate on BOTH initial deployments AND sweeps:
#     any cross-chain leg whose ceiling-rounded bridge fee (and destination swap slippage) leaves
#     `0` minimum destination funding (e.g. `reward_pool_usdc=0.000001`, `marginal_sweep_gas_usdc=0`)
#     emits ZERO bridges and ZERO deposits and retains the dust explicitly in `retained_sweep_dust_usdc`
#   - Full-width unclipped `uint256` blended whole-treasury & deployed net APY computed strictly
#     from conservative post-bridge, post-swap funded deployed amounts
#   - Strict multi-chain zero-borrow `risk_mandate` covering all 4 chains & 8 protocols
#
# Try live CLI overrides:
#   hpm plan examples/13-multichain-4chain-institutional-treasury.hcl
#   hpm plan examples/13-multichain-4chain-institutional-treasury.hcl --var compound_mode=highest_apy
#   # Zero-destination-funding dust sweep check (0 sweep bridges, 0 sweep deposits):
#   hpm plan examples/13-multichain-4chain-institutional-treasury.hcl \
#     --var reward_pool_usdc=0.000001 --var marginal_sweep_gas_usdc=0 --var compound_mode=highest_apy
#   hpm plan examples/13-multichain-4chain-institutional-treasury.hcl \
#     --var reward_pool_usdc=0.000001 --var marginal_sweep_gas_usdc=0
#   hpm check --strict examples/13-multichain-4chain-institutional-treasury.hcl \
#     --var total_treasury_usdc=33333.33 --var reward_pool_usdc=450
#   hpm check --strict examples/13-multichain-4chain-institutional-treasury.hcl \
#     --var total_treasury_usdc=0 --var reward_pool_usdc=0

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

# === Canonical Multi-Chain Assets (Live-Verified across Mainnet, Arbitrum, Base, Optimism) ===

# --- Ethereum Mainnet ---
asset "usdc_eth" {
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
  symbol   = "USDC"
}

# Live-verified Steakhouse USDC MetaMorpho ERC-4626 Vault (`asset() = Mainnet USDC`, 18 dec).
asset "steakhouse_usdc_eth" {
  chain            = "mainnet"
  address          = "0xBEEF01735c132Ada46AA9aA4c54623cAA92A64CB"
  decimals         = 18
  symbol           = "steakUSDC"
  receipt_standard = "erc4626"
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

# --- Base (Verified at Base Block 64928563, ts 1796176088) ---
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

asset "aero_cl_nft_base" {
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  symbol           = "AERO-CL-POS"
  receipt_standard = "erc721"
}

# Canonical Base Uniswap v4 PositionManager ERC-721 LP receipt (`UNI-V4-POSM`,
# `poolManager() = 0x498581fF718922c3f8e6A244956aF099B2652b2b`).
asset "univ4_posm_base" {
  chain            = "base"
  address          = "0x7C5f5A4bBd8fD63184577525326123B519429bDc"
  decimals         = 0
  symbol           = "UNI-V4-POSM"
  receipt_standard = "erc721"
}

# --- Optimism (Verified at Optimism Block 160288657, ts 1796176091) ---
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
  symbol           = "VELO-CL-POS"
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

# === Treasury Capital, CLMM Tick Ranges, Yield & Gas Schedule Inputs ===

input "total_treasury_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("1000000", asset.usdc_eth)
  description = "Total institutional treasury capital in Mainnet USDC across all 3 liquidity tiers"
}

# Live-verified CLMM spot ticks & in-range bounds for all 3 two-sided USDC/USDT sleeves.
input "aero_base_spot_tick" {
  type        = "int256"
  default     = -(-22)
  description = "Observed live slot0.tick on Base Aerodrome Slipstream CL1 USDC/USDT pool `0xa41B...fcD1` (22 at Base block 64928563)"
}

input "aero_base_tick_lower" {
  type        = "int256"
  default     = -(-12)
  description = "Lower bound tick for Base Aerodrome Slipstream CL1 USDC/USDT LP (tickSpacing=1, must be < aero_base_spot_tick)"
}

input "aero_base_tick_upper" {
  type        = "int256"
  default     = -(-32)
  description = "Upper bound tick for Base Aerodrome Slipstream CL1 USDC/USDT LP (tickSpacing=1, must be > aero_base_spot_tick)"
}

input "univ4_base_spot_tick" {
  type        = "int256"
  default     = -(-21)
  description = "Observed live StateView slot0.tick on Base Uniswap v4 USDC/USDT pool `fee=500, ts=10` (21 at Base block 64928563)"
}

input "univ4_base_tick_lower" {
  type        = "int256"
  default     = -(-10)
  description = "Lower bound tick for Base Uniswap v4 USDC/USDT LP (strictly multiple of tickSpacing=10 and < univ4_base_spot_tick)"
}

input "univ4_base_tick_upper" {
  type        = "int256"
  default     = -(-30)
  description = "Upper bound tick for Base Uniswap v4 USDC/USDT LP (strictly multiple of tickSpacing=10 and > univ4_base_spot_tick)"
}

input "velo_op_spot_tick" {
  type        = "int256"
  default     = -(-9)
  description = "Observed live slot0.tick on Optimism Velodrome Slipstream CL USDC/USDT pool `0x84Ce...6F6B` (9 at OP block 160288657)"
}

input "velo_op_tick_lower" {
  type        = "int256"
  default     = -1
  description = "Lower bound tick for Optimism Velodrome Slipstream CL USDC/USDT LP (tickSpacing=1, must be < velo_op_spot_tick)"
}

input "velo_op_tick_upper" {
  type        = "int256"
  default     = -(-19)
  description = "Upper bound tick for Optimism Velodrome Slipstream CL USDC/USDT LP (tickSpacing=1, must be > velo_op_spot_tick)"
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

# Tier-2 CLMM Gross Swap Fee APRs, Swap Fees & Chain-Specific Gas Schedules
input "aero_base_gross_apr_bps" {
  type        = "bps"
  default     = bps(1750)
  description = "Gross swap fee APR on Base Aerodrome Slipstream CL1 USDC-USDT (`0xa41B...fcD1`, unstaked LP; legacy gauge emissions excluded)"
}

input "univ4_base_gross_apr_bps" {
  type        = "bps"
  default     = bps(1420)
  description = "Gross swap fee APR on Base Uniswap v4 USDC-USDT (fee=500, tick_spacing=10, hooks=0x0)"
}

input "velo_op_gross_apr_bps" {
  type        = "bps"
  default     = bps(1640)
  description = "Gross swap fee APR on Optimism Velodrome Slipstream CL USDC-USDT (`0x84Ce...6F6B`, unstaked LP; legacy gauge emissions excluded)"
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
  description = "Pre-settled Mainnet USDC reward pool ready to fund selected active yield sleeves"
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
input "tier0_cash_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("100000", asset.usdc_eth)
  description = "Current wallet-idle Tier-0 Mainnet USDC reserve (tracked for MTM only; excluded from sweep recipients)"
}

input "morpho_mainnet_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("247000", asset.usdc_eth)
  description = "Current live valuation of Mainnet Morpho Blue `steakUSDC` sleeve (27.78% of deployed)"
}

input "aave_arb_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("246500", asset.usdc_eth)
  description = "Current live valuation of Arbitrum Aave v3 `aArbUSDCn` sleeve (27.78% of deployed)"
}

input "aero_base_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("125500", asset.usdc_eth)
  description = "Current live valuation of Base Aerodrome CL sleeve (13.33% of deployed)"
}

input "univ4_base_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("103000", asset.usdc_eth)
  description = "Current live valuation of Base Uniswap v4 PositionManager sleeve (11.11% of deployed)"
}

input "velo_op_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("102000", asset.usdc_eth)
  description = "Current live valuation of Optimism Velodrome CL sleeve (11.11% of deployed)"
}

input "lido_op_current_usdc" {
  type        = "quantity<asset.usdc_eth>"
  default     = units("76000", asset.usdc_eth)
  description = "Current live valuation of Optimism Lido wstETH carry sleeve (8.89% of deployed)"
}

locals {
  # === Verified Live CLMM Venues (Base Block 64928563, Optimism Block 160288657) ===
  aero_base_pool_address      = address("0xa41Bc0AFfbA7Fd420d186b84899d7ab2aC57fcD1")
  aero_base_tick_spacing      = 1
  velo_op_pool_address        = address("0x84Ce89B4f6F67E523A81A82f9f2F14D84B726F6B")
  velo_op_tick_spacing        = 1
  univ4_base_pool_manager     = address("0x498581fF718922c3f8e6A244956aF099B2652b2b")
  univ4_base_position_manager = address("0x7C5f5A4bBd8fD63184577525326123B519429bDc")
  univ4_base_currency0        = address("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
  univ4_base_currency1        = address("0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2")
  univ4_base_pool_fee         = 500
  univ4_base_tick_spacing     = 10
  univ4_base_hooks            = address("0x0000000000000000000000000000000000000000")
  univ4_base_pool_id          = bytes32("0xf2ea2ff082a026f1a939674d78057b52f6d7d5927dea069ae3093dfc7b15c30b")

  # === Strict CLMM In-Range & TickSpacing Validation Across All 3 L2 CLMM Sleeves ===
  clmm_min_tick_i256 = -887272
  clmm_max_tick_i256 = -(-887272)
  ts10_i256          = -(-10)
  zero_i256          = -(-1) - (-(-1))

  aero_ticks_valid = (
    input.aero_base_spot_tick >= local.clmm_min_tick_i256
    && input.aero_base_spot_tick <= local.clmm_max_tick_i256
    && input.aero_base_tick_lower >= local.clmm_min_tick_i256
    && input.aero_base_tick_upper <= local.clmm_max_tick_i256
    && input.aero_base_tick_lower < input.aero_base_spot_tick
    && input.aero_base_spot_tick < input.aero_base_tick_upper
  )
  safe_aero_tick_lower = local.aero_ticks_valid ? input.aero_base_tick_lower : -(-12)
  safe_aero_tick_upper = local.aero_ticks_valid ? input.aero_base_tick_upper : -(-32)

  univ4_ticks_valid = (
    input.univ4_base_spot_tick >= local.clmm_min_tick_i256
    && input.univ4_base_spot_tick <= local.clmm_max_tick_i256
    && input.univ4_base_tick_lower >= local.clmm_min_tick_i256
    && input.univ4_base_tick_upper <= local.clmm_max_tick_i256
    && (input.univ4_base_tick_lower % local.ts10_i256) == local.zero_i256
    && (input.univ4_base_tick_upper % local.ts10_i256) == local.zero_i256
    && input.univ4_base_tick_lower < input.univ4_base_spot_tick
    && input.univ4_base_spot_tick < input.univ4_base_tick_upper
  )
  safe_univ4_tick_lower = local.univ4_ticks_valid ? input.univ4_base_tick_lower : -(-10)
  safe_univ4_tick_upper = local.univ4_ticks_valid ? input.univ4_base_tick_upper : -(-30)

  velo_ticks_valid = (
    input.velo_op_spot_tick >= local.clmm_min_tick_i256
    && input.velo_op_spot_tick <= local.clmm_max_tick_i256
    && input.velo_op_tick_lower >= local.clmm_min_tick_i256
    && input.velo_op_tick_upper <= local.clmm_max_tick_i256
    && input.velo_op_tick_lower < input.velo_op_spot_tick
    && input.velo_op_spot_tick < input.velo_op_tick_upper
  )
  safe_velo_tick_lower = local.velo_ticks_valid ? input.velo_op_tick_lower : -1
  safe_velo_tick_upper = local.velo_ticks_valid ? input.velo_op_tick_upper : -(-19)

  # === Exact Dust-Free 3-Tier Liquidity Ladder Target Allocation ===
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

  # === Two-Sided 50/50 Splits & Conservative Post-Bridge + Post-Swap Funded Bounds ===
  # Matches worst-case bridge `max_fee_bps` (`10 bps` CCTP v2, `15 bps` Across v3), stablecoin
  # pairing swap slippage (`10 bps`), and Optimism Lido swap slippage (`35 bps`).
  cctp_max_fee_bps           = bps(10)
  across_max_fee_bps         = bps(15)
  stable_swap_slippage_bps   = bps(10)
  lido_swap_max_slippage_bps = bps(35)

  # Split every CLMM sleeve into exact dust-free 50/50 USDC + USDT-source Mainnet halves BEFORE
  # bridging so BOTH destination token legs wire via explicit Stage-3 SSA outputs.
  aero_base_usdc_leg_in  = mul_div_down(local.aero_base_alloc_usdc, 1, 2)
  aero_base_usdt_leg_in  = sub(local.aero_base_alloc_usdc, local.aero_base_usdc_leg_in)
  univ4_base_usdc_leg_in = mul_div_down(local.univ4_base_alloc_usdc, 1, 2)
  univ4_base_usdt_leg_in = sub(local.univ4_base_alloc_usdc, local.univ4_base_usdc_leg_in)
  velo_op_usdc_leg_in    = mul_div_down(local.velo_op_alloc_usdc, 1, 2)
  velo_op_usdt_leg_in    = sub(local.velo_op_alloc_usdc, local.velo_op_usdc_leg_in)

  morpho_mainnet_funded_raw = local.morpho_mainnet_alloc_usdc
  aave_arb_funded_raw       = sub(local.aave_arb_alloc_usdc, apply_bps_up(local.aave_arb_alloc_usdc, local.cctp_max_fee_bps))

  aero_usdc_leg_funded   = sub(local.aero_base_usdc_leg_in, apply_bps_up(local.aero_base_usdc_leg_in, local.cctp_max_fee_bps))
  aero_usdt_post_bridge  = sub(local.aero_base_usdt_leg_in, apply_bps_up(local.aero_base_usdt_leg_in, local.cctp_max_fee_bps))
  aero_usdt_leg_funded   = sub(local.aero_usdt_post_bridge, apply_bps_up(local.aero_usdt_post_bridge, local.stable_swap_slippage_bps))
  aero_base_funded_raw   = add(local.aero_usdc_leg_funded, local.aero_usdt_leg_funded)

  univ4_usdc_leg_funded  = sub(local.univ4_base_usdc_leg_in, apply_bps_up(local.univ4_base_usdc_leg_in, local.across_max_fee_bps))
  univ4_usdt_post_bridge = sub(local.univ4_base_usdt_leg_in, apply_bps_up(local.univ4_base_usdt_leg_in, local.across_max_fee_bps))
  univ4_usdt_leg_funded  = sub(local.univ4_usdt_post_bridge, apply_bps_up(local.univ4_usdt_post_bridge, local.stable_swap_slippage_bps))
  univ4_base_funded_raw  = add(local.univ4_usdc_leg_funded, local.univ4_usdt_leg_funded)

  velo_usdc_leg_funded   = sub(local.velo_op_usdc_leg_in, apply_bps_up(local.velo_op_usdc_leg_in, local.cctp_max_fee_bps))
  velo_usdt_post_bridge  = sub(local.velo_op_usdt_leg_in, apply_bps_up(local.velo_op_usdt_leg_in, local.cctp_max_fee_bps))
  velo_usdt_leg_funded   = sub(local.velo_usdt_post_bridge, apply_bps_up(local.velo_usdt_post_bridge, local.stable_swap_slippage_bps))
  velo_op_funded_raw     = add(local.velo_usdc_leg_funded, local.velo_usdt_leg_funded)

  lido_op_post_bridge_usdc = sub(local.lido_op_alloc_usdc, apply_bps_up(local.lido_op_alloc_usdc, local.across_max_fee_bps))
  lido_op_funded_raw       = sub(local.lido_op_post_bridge_usdc, apply_bps_up(local.lido_op_post_bridge_usdc, local.lido_swap_max_slippage_bps))

  # Gate EVERY deployment leg on strictly positive post-fee/post-swap destination funding (BOTH
  # token legs > 0 + validated in-range ticks on all 3 CLMM sleeves).
  should_deploy_morpho = local.morpho_mainnet_funded_raw > units("0", asset.usdc_eth)
  should_deploy_aave   = local.aave_arb_funded_raw > units("0", asset.usdc_eth)
  should_deploy_aero   = local.aero_ticks_valid && local.aero_usdc_leg_funded > units("0", asset.usdc_eth) && local.aero_usdt_leg_funded > units("0", asset.usdc_eth)
  should_deploy_univ4  = local.univ4_ticks_valid && local.univ4_usdc_leg_funded > units("0", asset.usdc_eth) && local.univ4_usdt_leg_funded > units("0", asset.usdc_eth)
  should_deploy_velo   = local.velo_ticks_valid && local.velo_usdc_leg_funded > units("0", asset.usdc_eth) && local.velo_usdt_leg_funded > units("0", asset.usdc_eth)
  should_deploy_lido   = local.lido_op_funded_raw > units("0", asset.usdc_eth)

  morpho_mainnet_funded_usdc = local.should_deploy_morpho ? local.morpho_mainnet_funded_raw : units("0", asset.usdc_eth)
  aave_arb_funded_usdc       = local.should_deploy_aave ? local.aave_arb_funded_raw : units("0", asset.usdc_eth)
  aero_base_funded_usdc      = local.should_deploy_aero ? local.aero_base_funded_raw : units("0", asset.usdc_eth)
  univ4_base_funded_usdc     = local.should_deploy_univ4 ? local.univ4_base_funded_raw : units("0", asset.usdc_eth)
  velo_op_funded_usdc        = local.should_deploy_velo ? local.velo_op_funded_raw : units("0", asset.usdc_eth)
  lido_op_funded_usdc        = local.should_deploy_lido ? local.lido_op_funded_raw : units("0", asset.usdc_eth)

  funded_deployed_total_usdc = add(
    add(local.morpho_mainnet_funded_usdc, local.aave_arb_funded_usdc),
    add(
      add(local.aero_base_funded_usdc, local.univ4_base_funded_usdc),
      add(local.velo_op_funded_usdc, local.lido_op_funded_usdc)
    )
  )

  active_gross_deployed_total_usdc = add(
    add(
      local.should_deploy_morpho ? local.morpho_mainnet_alloc_usdc : units("0", asset.usdc_eth),
      local.should_deploy_aave ? local.aave_arb_alloc_usdc : units("0", asset.usdc_eth)
    ),
    add(
      add(
        local.should_deploy_aero ? local.aero_base_alloc_usdc : units("0", asset.usdc_eth),
        local.should_deploy_univ4 ? local.univ4_base_alloc_usdc : units("0", asset.usdc_eth)
      ),
      add(
        local.should_deploy_velo ? local.velo_op_alloc_usdc : units("0", asset.usdc_eth),
        local.should_deploy_lido ? local.lido_op_alloc_usdc : units("0", asset.usdc_eth)
      )
    )
  )
  pruned_initial_alloc_usdc        = sub(local.deployed_total_usdc, local.active_gross_deployed_total_usdc)
  effective_tier0_cash_reserve_usdc = add(local.tier0_cash_reserve_usdc, local.pruned_initial_alloc_usdc)

  # Outbound cross-chain bridge totals per L2 destination (only active legs).
  total_bridged_to_arbitrum_usdc = local.should_deploy_aave ? local.aave_arb_alloc_usdc : units("0", asset.usdc_eth)
  total_bridged_to_base_usdc     = add(
    local.should_deploy_aero ? local.aero_base_alloc_usdc : units("0", asset.usdc_eth),
    local.should_deploy_univ4 ? local.univ4_base_alloc_usdc : units("0", asset.usdc_eth)
  )
  total_bridged_to_optimism_usdc = add(
    local.should_deploy_velo ? local.velo_op_alloc_usdc : units("0", asset.usdc_eth),
    local.should_deploy_lido ? local.lido_op_alloc_usdc : units("0", asset.usdc_eth)
  )
  total_crosschain_bridged_usdc = add(
    local.total_bridged_to_arbitrum_usdc,
    add(local.total_bridged_to_base_usdc, local.total_bridged_to_optimism_usdc)
  )

  # === Dynamic Zero-Float Optimal Compounding Cadence on All 3 Active CLMM Sleeves ===
  aero_opt = optimal_compound_cadence(
    local.aero_base_funded_usdc,
    input.aero_base_gross_apr_bps,
    input.clmm_swap_fee_bps,
    input.base_harvest_gas_usdc
  )
  univ4_opt = optimal_compound_cadence(
    local.univ4_base_funded_usdc,
    input.univ4_base_gross_apr_bps,
    input.clmm_swap_fee_bps,
    input.base_harvest_gas_usdc
  )
  velo_opt = optimal_compound_cadence(
    local.velo_op_funded_usdc,
    input.velo_op_gross_apr_bps,
    input.clmm_swap_fee_bps,
    input.optimism_harvest_gas_usdc
  )

  aero_net_apy_bps  = local.should_deploy_aero ? local.aero_opt.optimal_net_apy_bps : 0
  univ4_net_apy_bps = local.should_deploy_univ4 ? local.univ4_opt.optimal_net_apy_bps : 0
  velo_net_apy_bps  = local.should_deploy_velo ? local.velo_opt.optimal_net_apy_bps : 0

  # === Full-Width Unclipped `uint256` Blended Treasury & Deployed Net APYs ===
  morpho_apy_u256 = apply_bps_down(10000, input.morpho_mainnet_net_apy_bps)
  aave_apy_u256   = apply_bps_down(10000, input.aave_arb_net_apy_bps)
  lido_apy_u256   = apply_bps_down(10000, input.lido_op_net_apy_bps)

  qty_raw_bias        = raw("1000000000000000000000000000000000000000000000000000000000000")
  total_treasury_raw  = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, input.total_treasury_usdc, 1))
  funded_deployed_raw = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, local.funded_deployed_total_usdc, 1))
  morpho_funded_raw   = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, local.morpho_mainnet_funded_usdc, 1))
  aave_funded_raw     = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, local.aave_arb_funded_usdc, 1))
  aero_funded_raw     = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, local.aero_base_funded_usdc, 1))
  univ4_funded_raw    = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, local.univ4_base_funded_usdc, 1))
  velo_funded_raw     = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, local.velo_op_funded_usdc, 1))
  lido_funded_raw     = sub(local.qty_raw_bias, compound_apy_bps(raw(10000, asset.usdc_eth), local.qty_raw_bias, 0, local.lido_op_funded_usdc, 1))

  weighted_funded_yield_x10k_raw = add(
    add(
      mul_div_down(local.morpho_funded_raw, local.morpho_apy_u256, 1),
      mul_div_down(local.aave_funded_raw, local.aave_apy_u256, 1)
    ),
    add(
      add(
        mul_div_down(local.aero_funded_raw, local.aero_net_apy_bps, 1),
        mul_div_down(local.univ4_funded_raw, local.univ4_net_apy_bps, 1)
      ),
      add(
        mul_div_down(local.velo_funded_raw, local.velo_net_apy_bps, 1),
        mul_div_down(local.lido_funded_raw, local.lido_apy_u256, 1)
      )
    )
  )

  has_treasury = local.total_treasury_raw > 0 && local.funded_deployed_raw > 0
  blended_treasury_net_apy_bps = (
    local.has_treasury
    ? mul_div_down(local.weighted_funded_yield_x10k_raw, 1, local.total_treasury_raw)
    : 0
  )
  blended_deployed_net_apy_bps = (
    local.has_treasury
    ? mul_div_down(local.weighted_funded_yield_x10k_raw, 1, local.funded_deployed_raw)
    : 0
  )
  projected_annual_yield_usdc = raw(mul_div_down(local.weighted_funded_yield_x10k_raw, 1, 10000), asset.usdc_eth)

  # Current whole-treasury mark-to-market summary (Tier-0 cash tracked strictly outside sweep).
  current_deployed_mtm_usdc = add(
    add(input.morpho_mainnet_current_usdc, input.aave_arb_current_usdc),
    add(
      add(input.aero_base_current_usdc, input.univ4_base_current_usdc),
      add(input.velo_op_current_usdc, input.lido_op_current_usdc)
    )
  )
  current_total_treasury_mtm_usdc = add(input.tier0_cash_current_usdc, local.current_deployed_mtm_usdc)

  # === Active-Sleeve Generalized Auto-Compound Sweep (6 Deployed Sleeves Only) ===
  sweep_aero_apy_u256  = local.should_deploy_aero ? local.aero_net_apy_bps : apply_bps_down(10000, input.aero_base_gross_apr_bps)
  sweep_univ4_apy_u256 = local.should_deploy_univ4 ? local.univ4_net_apy_bps : apply_bps_down(10000, input.univ4_base_gross_apr_bps)
  sweep_velo_apy_u256  = local.should_deploy_velo ? local.velo_net_apy_bps : apply_bps_down(10000, input.velo_op_gross_apr_bps)

  sweep_plan = plan_compound_sweep(
    input.reward_pool_usdc,
    input.marginal_sweep_gas_usdc,
    input.max_fee_drag_bps,
    input.max_compound_legs,
    input.compound_mode,
    [
      {
        id                = "morpho_mainnet"
        current_value     = input.morpho_mainnet_current_usdc
        target_weight_bps = bps(2778)
        max_weight_bps    = bps(3400)
        net_apy_bps       = input.morpho_mainnet_net_apy_bps
      },
      {
        id                = "aave_arbitrum"
        current_value     = input.aave_arb_current_usdc
        target_weight_bps = bps(2778)
        max_weight_bps    = bps(3400)
        net_apy_bps       = input.aave_arb_net_apy_bps
      },
      {
        id                = "aerodrome_base"
        current_value     = input.aero_base_current_usdc
        target_weight_bps = bps(1333)
        max_weight_bps    = local.aero_ticks_valid ? bps(1800) : bps(0)
        net_apy_bps       = local.sweep_aero_apy_u256
      },
      {
        id                = "uniswap_v4_base"
        current_value     = input.univ4_base_current_usdc
        target_weight_bps = bps(1111)
        max_weight_bps    = local.univ4_ticks_valid ? bps(1600) : bps(0)
        net_apy_bps       = local.sweep_univ4_apy_u256
      },
      {
        id                = "velodrome_optimism"
        current_value     = input.velo_op_current_usdc
        target_weight_bps = bps(1111)
        max_weight_bps    = local.velo_ticks_valid ? bps(1600) : bps(0)
        net_apy_bps       = local.sweep_velo_apy_u256
      },
      {
        id                = "lido_optimism"
        current_value     = input.lido_op_current_usdc
        target_weight_bps = bps(889)
        max_weight_bps    = bps(1300)
        net_apy_bps       = input.lido_op_net_apy_bps
      },
    ]
  )

  # === Strict Post-Ceiling-Fee Minimum Destination Funding Gate on EVERY Sweep Leg ===
  # Any cross-chain sweep leg whose ceiling-rounded bridge fee (and destination swap slippage)
  # leaves 0 minimum destination funding (e.g. `reward_pool_usdc=0.000001`, `marginal_sweep_gas_usdc=0`)
  # is PRUNED cleanly (0 sweep bridges, 0 sweep deposits) and retained in `retained_sweep_dust_usdc`.
  sweep_morpho_alloc_usdc = local.sweep_plan.execute ? local.sweep_plan.allocations.morpho_mainnet : units("0", asset.usdc_eth)
  sweep_aave_alloc_usdc   = local.sweep_plan.execute ? local.sweep_plan.allocations.aave_arbitrum : units("0", asset.usdc_eth)
  sweep_aero_alloc_usdc   = local.sweep_plan.execute ? local.sweep_plan.allocations.aerodrome_base : units("0", asset.usdc_eth)
  sweep_univ4_alloc_usdc  = local.sweep_plan.execute ? local.sweep_plan.allocations.uniswap_v4_base : units("0", asset.usdc_eth)
  sweep_velo_alloc_usdc   = local.sweep_plan.execute ? local.sweep_plan.allocations.velodrome_optimism : units("0", asset.usdc_eth)
  sweep_lido_alloc_usdc   = local.sweep_plan.execute ? local.sweep_plan.allocations.lido_optimism : units("0", asset.usdc_eth)

  sweep_aave_min_dest = sub(local.sweep_aave_alloc_usdc, apply_bps_up(local.sweep_aave_alloc_usdc, local.cctp_max_fee_bps))

  sweep_aero_usdc_leg_in        = mul_div_down(local.sweep_aero_alloc_usdc, 1, 2)
  sweep_aero_usdt_leg_in        = sub(local.sweep_aero_alloc_usdc, local.sweep_aero_usdc_leg_in)
  sweep_aero_usdc_min_dest      = sub(local.sweep_aero_usdc_leg_in, apply_bps_up(local.sweep_aero_usdc_leg_in, local.cctp_max_fee_bps))
  sweep_aero_usdt_post_bridge   = sub(local.sweep_aero_usdt_leg_in, apply_bps_up(local.sweep_aero_usdt_leg_in, local.cctp_max_fee_bps))
  sweep_aero_usdt_min_dest      = sub(local.sweep_aero_usdt_post_bridge, apply_bps_up(local.sweep_aero_usdt_post_bridge, local.stable_swap_slippage_bps))

  sweep_univ4_usdc_leg_in       = mul_div_down(local.sweep_univ4_alloc_usdc, 1, 2)
  sweep_univ4_usdt_leg_in       = sub(local.sweep_univ4_alloc_usdc, local.sweep_univ4_usdc_leg_in)
  sweep_univ4_usdc_min_dest     = sub(local.sweep_univ4_usdc_leg_in, apply_bps_up(local.sweep_univ4_usdc_leg_in, local.across_max_fee_bps))
  sweep_univ4_usdt_post_bridge  = sub(local.sweep_univ4_usdt_leg_in, apply_bps_up(local.sweep_univ4_usdt_leg_in, local.across_max_fee_bps))
  sweep_univ4_usdt_min_dest     = sub(local.sweep_univ4_usdt_post_bridge, apply_bps_up(local.sweep_univ4_usdt_post_bridge, local.stable_swap_slippage_bps))

  sweep_velo_usdc_leg_in        = mul_div_down(local.sweep_velo_alloc_usdc, 1, 2)
  sweep_velo_usdt_leg_in        = sub(local.sweep_velo_alloc_usdc, local.sweep_velo_usdc_leg_in)
  sweep_velo_usdc_min_dest      = sub(local.sweep_velo_usdc_leg_in, apply_bps_up(local.sweep_velo_usdc_leg_in, local.cctp_max_fee_bps))
  sweep_velo_usdt_post_bridge   = sub(local.sweep_velo_usdt_leg_in, apply_bps_up(local.sweep_velo_usdt_leg_in, local.cctp_max_fee_bps))
  sweep_velo_usdt_min_dest      = sub(local.sweep_velo_usdt_post_bridge, apply_bps_up(local.sweep_velo_usdt_post_bridge, local.stable_swap_slippage_bps))

  sweep_lido_post_bridge        = sub(local.sweep_lido_alloc_usdc, apply_bps_up(local.sweep_lido_alloc_usdc, local.across_max_fee_bps))
  sweep_lido_min_dest           = sub(local.sweep_lido_post_bridge, apply_bps_up(local.sweep_lido_post_bridge, local.lido_swap_max_slippage_bps))

  should_sweep_morpho = local.sweep_morpho_alloc_usdc > units("0", asset.usdc_eth)
  should_sweep_aave   = local.sweep_aave_min_dest > units("0", asset.usdc_eth)
  should_sweep_aero   = local.aero_ticks_valid && local.sweep_aero_usdc_min_dest > units("0", asset.usdc_eth) && local.sweep_aero_usdt_min_dest > units("0", asset.usdc_eth)
  should_sweep_univ4  = local.univ4_ticks_valid && local.sweep_univ4_usdc_min_dest > units("0", asset.usdc_eth) && local.sweep_univ4_usdt_min_dest > units("0", asset.usdc_eth)
  should_sweep_velo   = local.velo_ticks_valid && local.sweep_velo_usdc_min_dest > units("0", asset.usdc_eth) && local.sweep_velo_usdt_min_dest > units("0", asset.usdc_eth)
  should_sweep_lido   = local.sweep_lido_min_dest > units("0", asset.usdc_eth)

  sweep_morpho_usdc = local.should_sweep_morpho ? local.sweep_morpho_alloc_usdc : units("0", asset.usdc_eth)
  sweep_aave_usdc   = local.should_sweep_aave ? local.sweep_aave_alloc_usdc : units("0", asset.usdc_eth)
  sweep_aero_usdc   = local.should_sweep_aero ? local.sweep_aero_alloc_usdc : units("0", asset.usdc_eth)
  sweep_univ4_usdc  = local.should_sweep_univ4 ? local.sweep_univ4_alloc_usdc : units("0", asset.usdc_eth)
  sweep_velo_usdc   = local.should_sweep_velo ? local.sweep_velo_alloc_usdc : units("0", asset.usdc_eth)
  sweep_lido_usdc   = local.should_sweep_lido ? local.sweep_lido_alloc_usdc : units("0", asset.usdc_eth)

  sweep_funded_total_usdc = add(
    add(local.sweep_morpho_usdc, local.sweep_aave_usdc),
    add(
      add(local.sweep_aero_usdc, local.sweep_univ4_usdc),
      add(local.sweep_velo_usdc, local.sweep_lido_usdc)
    )
  )
  sweep_pruned_zero_dest_usdc = sub(local.sweep_plan.total_allocated, local.sweep_funded_total_usdc)
  retained_sweep_dust_usdc    = add(local.sweep_plan.unallocated_dust, local.sweep_pruned_zero_dest_usdc)
  sweep_conservation_sum_usdc = add(local.sweep_funded_total_usdc, local.retained_sweep_dust_usdc)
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

# Tier-1 Positions (Mainnet Morpho Blue Steakhouse ERC-4626 Vault + Arbitrum Aave v3)
position "morpho_mainnet_pos" {
  parent           = position.mainnet_treasury_root
  chain            = "mainnet"
  protocol         = "morpho_blue"
  receipt_standard = "erc4626"
  receipt_asset    = asset.steakhouse_usdc_eth
  pool_address     = address("0xBEEF01735c132Ada46AA9aA4c54623cAA92A64CB")
  base_currency    = asset.usdc_eth
  layer_kind       = "metamorpho_erc4626_vault"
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

# Tier-2 Positions — ALL 3 CLMM positions explicitly bind their live-verified pool / PositionManager!
# Base Aerodrome Slipstream CL1 USDC/USDT pool `0xa41Bc0AFfbA7Fd420d186b84899d7ab2aC57fcD1`
# (`tickSpacing = 1`, `slot0.tick = 22`, `liquidity = 40,205,744,811,024`).
position "aero_base_pos" {
  parent           = position.base_treasury_root
  chain            = "base"
  protocol         = "aerodrome_slipstream"
  receipt_standard = "erc721"
  receipt_asset    = asset.aero_cl_nft_base
  pool_address     = local.aero_base_pool_address
  base_currency    = asset.usdc_base
  layer_kind       = "clmm_lp_nft"
}

# Canonical Base Uniswap v4 PositionManager (`0x7C5f...9bDc`, ERC-721) targeting live-verified
# Base USDC/USDT PoolKey (`fee = 500` [500 ppm = 5 bps / 0.05%], `tick_spacing = 10`, `hooks = 0x0`,
# `slot0.tick = 21`, `poolId = 0xf2ea...c30b` bound directly via `pool_id`).
position "univ4_base_pos" {
  parent           = position.base_treasury_root
  chain            = "base"
  protocol         = "uniswap_v4"
  receipt_standard = "erc721"
  receipt_asset    = asset.univ4_posm_base
  pool_address     = local.univ4_base_position_manager
  pool_id          = local.univ4_base_pool_id
  base_currency    = asset.usdc_base
  layer_kind       = "clmm_lp_nft"
}

# Optimism Velodrome Slipstream CL USDC/USDT pool `0x84Ce89B4f6F67E523A81A82f9f2F14D84B726F6B`
# (`tickSpacing = 1`, `slot0.tick = 9`, `liquidity = 18,693,482,319,374`).
position "velo_op_pos" {
  parent           = position.optimism_treasury_root
  chain            = "optimism"
  protocol         = "velodrome_slipstream"
  receipt_standard = "erc721"
  receipt_asset    = asset.velo_cl_nft_op
  pool_address     = local.velo_op_pool_address
  base_currency    = asset.usdc_op
  layer_kind       = "clmm_lp_nft"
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
# All 3 CLMM sleeves bridge TWO exact dust-free halves so the destination chain funds BOTH USDC
# (directly from bridge 1) and USDT (via destination swap of bridge 2) into one paired deposit.

deposit "deploy_tier1_mainnet_morpho" {
  when     = local.should_deploy_morpho
  position = position.morpho_mainnet_pos
  chain    = "mainnet"
  protocol = "morpho_blue"
  asset    = asset.usdc_eth
  amount   = local.morpho_mainnet_alloc_usdc
}

bridge "bridge_mainnet_to_arbitrum_aave" {
  when           = local.should_deploy_aave
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_arb
  amount         = local.aave_arb_alloc_usdc
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_base_aero_usdc" {
  when           = local.should_deploy_aero
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.aero_base_usdc_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_base_aero_usdt_src" {
  when           = local.should_deploy_aero
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.aero_base_usdt_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_base_univ4_usdc" {
  when           = local.should_deploy_univ4
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.univ4_base_usdc_leg_in
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.across_max_fee_bps
  timeout_secs   = 900
}

bridge "bridge_mainnet_to_base_univ4_usdt_src" {
  when           = local.should_deploy_univ4
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.univ4_base_usdt_leg_in
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.across_max_fee_bps
  timeout_secs   = 900
}

bridge "bridge_mainnet_to_optimism_velo_usdc" {
  when           = local.should_deploy_velo
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.velo_op_usdc_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_optimism_velo_usdt_src" {
  when           = local.should_deploy_velo
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.velo_op_usdt_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

bridge "bridge_mainnet_to_optimism_lido" {
  when           = local.should_deploy_lido
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.lido_op_alloc_usdc
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.across_max_fee_bps
  timeout_secs   = 900
}

# === Stage 2 (Post-Async Settlement on Arbitrum, Base, Optimism: Paired Two-Sided CLMM + Bounds) ===

deposit "deploy_tier1_arbitrum_aave" {
  when     = local.should_deploy_aave
  position = position.aave_arb_pos.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = bridge.bridge_mainnet_to_arbitrum_aave.outputs.dest_amount
}

swap "base_aero_usdc_to_usdt" {
  when             = local.should_deploy_aero
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.usdt_base
  amount_in        = bridge.bridge_mainnet_to_base_aero_usdt_src.outputs.dest_amount
  max_slippage_bps = local.stable_swap_slippage_bps
  gas_aware        = true
}

deposit "deploy_tier2_base_aerodrome_cl" {
  when     = local.should_deploy_aero
  position = position.aero_base_pos
  chain    = "base"
  protocol = "aerodrome_slipstream"
  assets = {
    (asset.usdc_base) = bridge.bridge_mainnet_to_base_aero_usdc.outputs.dest_amount
    (asset.usdt_base) = swap.base_aero_usdc_to_usdt.outputs.amount_out
  }
}

update "set_base_aerodrome_cl_range" {
  when             = local.should_deploy_aero || local.should_sweep_aero
  position         = position.aero_base_pos
  chain            = "base"
  tick_lower       = tick(local.safe_aero_tick_lower)
  tick_upper       = tick(local.safe_aero_tick_upper)
  max_slippage_bps = bps(15)
  collect_fees     = true
  compound         = false
}

swap "base_univ4_usdc_to_usdt" {
  when             = local.should_deploy_univ4
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.usdt_base
  amount_in        = bridge.bridge_mainnet_to_base_univ4_usdt_src.outputs.dest_amount
  max_slippage_bps = local.stable_swap_slippage_bps
  gas_aware        = true
}

deposit "deploy_tier2_base_uniswap_v4" {
  when     = local.should_deploy_univ4
  position = position.univ4_base_pos
  chain    = "base"
  protocol = "uniswap_v4"
  assets = {
    (asset.usdc_base) = bridge.bridge_mainnet_to_base_univ4_usdc.outputs.dest_amount
    (asset.usdt_base) = swap.base_univ4_usdc_to_usdt.outputs.amount_out
  }
}

update "set_base_uniswap_v4_range" {
  when             = local.should_deploy_univ4 || local.should_sweep_univ4
  position         = position.univ4_base_pos
  chain            = "base"
  tick_lower       = tick(local.safe_univ4_tick_lower)
  tick_upper       = tick(local.safe_univ4_tick_upper)
  max_slippage_bps = bps(15)
  collect_fees     = true
  compound         = false
}

swap "optimism_velo_usdc_to_usdt" {
  when             = local.should_deploy_velo
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.usdt_op
  amount_in        = bridge.bridge_mainnet_to_optimism_velo_usdt_src.outputs.dest_amount
  max_slippage_bps = local.stable_swap_slippage_bps
  gas_aware        = true
}

deposit "deploy_tier2_optimism_velodrome_cl" {
  when     = local.should_deploy_velo
  position = position.velo_op_pos
  chain    = "optimism"
  protocol = "velodrome_slipstream"
  assets = {
    (asset.usdc_op) = bridge.bridge_mainnet_to_optimism_velo_usdc.outputs.dest_amount
    (asset.usdt_op) = swap.optimism_velo_usdc_to_usdt.outputs.amount_out
  }
}

update "set_optimism_velodrome_cl_range" {
  when             = local.should_deploy_velo || local.should_sweep_velo
  position         = position.velo_op_pos
  chain            = "optimism"
  tick_lower       = tick(local.safe_velo_tick_lower)
  tick_upper       = tick(local.safe_velo_tick_upper)
  max_slippage_bps = bps(15)
  collect_fees     = true
  compound         = false
}

swap "optimism_usdc_to_wsteth" {
  when             = local.should_deploy_lido
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.wsteth_op
  amount_in        = bridge.bridge_mainnet_to_optimism_lido.outputs.dest_amount
  max_slippage_bps = local.lido_swap_max_slippage_bps
  gas_aware        = true
}

deposit "deploy_tier2_optimism_lido_carry" {
  when     = local.should_deploy_lido
  position = position.lido_op_pos.pos.lst
  chain    = "optimism"
  protocol = "lido"
  asset    = asset.wsteth_op
  amount   = swap.optimism_usdc_to_wsteth.outputs.amount_out
}

# === Stage 3 (Pre-Settled USDC Auto-Compound Sweep — Strict Post-Fee Gate + Paired CLMM) ===

deposit "sweep_into_mainnet_morpho" {
  when     = local.should_sweep_morpho
  position = position.morpho_mainnet_pos
  chain    = "mainnet"
  protocol = "morpho_blue"
  asset    = asset.usdc_eth
  amount   = local.sweep_morpho_usdc
}

bridge "sweep_bridge_to_arbitrum_aave" {
  when           = local.should_sweep_aave
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_arb
  amount         = local.sweep_aave_usdc
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

deposit "sweep_into_arbitrum_aave" {
  when     = local.should_sweep_aave
  position = position.aave_arb_pos.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = bridge.sweep_bridge_to_arbitrum_aave.outputs.dest_amount
}

bridge "sweep_bridge_to_base_aero_usdc" {
  when           = local.should_sweep_aero
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.sweep_aero_usdc_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

bridge "sweep_bridge_to_base_aero_usdt_src" {
  when           = local.should_sweep_aero
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.sweep_aero_usdt_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

swap "sweep_base_aero_usdc_to_usdt" {
  when             = local.should_sweep_aero
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.usdt_base
  amount_in        = bridge.sweep_bridge_to_base_aero_usdt_src.outputs.dest_amount
  max_slippage_bps = local.stable_swap_slippage_bps
  gas_aware        = true
}

deposit "sweep_into_base_aerodrome_cl" {
  when     = local.should_sweep_aero
  position = position.aero_base_pos
  chain    = "base"
  protocol = "aerodrome_slipstream"
  assets = {
    (asset.usdc_base) = bridge.sweep_bridge_to_base_aero_usdc.outputs.dest_amount
    (asset.usdt_base) = swap.sweep_base_aero_usdc_to_usdt.outputs.amount_out
  }
}

bridge "sweep_bridge_to_base_univ4_usdc" {
  when           = local.should_sweep_univ4
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.sweep_univ4_usdc_leg_in
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.across_max_fee_bps
  timeout_secs   = 900
}

bridge "sweep_bridge_to_base_univ4_usdt_src" {
  when           = local.should_sweep_univ4
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_base
  amount         = local.sweep_univ4_usdt_leg_in
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.across_max_fee_bps
  timeout_secs   = 900
}

swap "sweep_base_univ4_usdc_to_usdt" {
  when             = local.should_sweep_univ4
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.usdt_base
  amount_in        = bridge.sweep_bridge_to_base_univ4_usdt_src.outputs.dest_amount
  max_slippage_bps = local.stable_swap_slippage_bps
  gas_aware        = true
}

deposit "sweep_into_base_uniswap_v4" {
  when     = local.should_sweep_univ4
  position = position.univ4_base_pos
  chain    = "base"
  protocol = "uniswap_v4"
  assets = {
    (asset.usdc_base) = bridge.sweep_bridge_to_base_univ4_usdc.outputs.dest_amount
    (asset.usdt_base) = swap.sweep_base_univ4_usdc_to_usdt.outputs.amount_out
  }
}

bridge "sweep_bridge_to_optimism_velo_usdc" {
  when           = local.should_sweep_velo
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.sweep_velo_usdc_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

bridge "sweep_bridge_to_optimism_velo_usdt_src" {
  when           = local.should_sweep_velo
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.sweep_velo_usdt_leg_in
  protocol       = "cctp_v2"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.cctp_max_fee_bps
  timeout_secs   = 1800
}

swap "sweep_optimism_velo_usdc_to_usdt" {
  when             = local.should_sweep_velo
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.usdt_op
  amount_in        = bridge.sweep_bridge_to_optimism_velo_usdt_src.outputs.dest_amount
  max_slippage_bps = local.stable_swap_slippage_bps
  gas_aware        = true
}

deposit "sweep_into_optimism_velodrome_cl" {
  when     = local.should_sweep_velo
  position = position.velo_op_pos
  chain    = "optimism"
  protocol = "velodrome_slipstream"
  assets = {
    (asset.usdc_op) = bridge.sweep_bridge_to_optimism_velo_usdc.outputs.dest_amount
    (asset.usdt_op) = swap.sweep_optimism_velo_usdc_to_usdt.outputs.amount_out
  }
}

bridge "sweep_bridge_to_optimism_lido" {
  when           = local.should_sweep_lido
  source_chain   = "mainnet"
  dest_chain     = "optimism"
  asset_in       = asset.usdc_eth
  asset_out      = asset.usdc_op
  amount         = local.sweep_lido_usdc
  protocol       = "across_v3"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = local.across_max_fee_bps
  timeout_secs   = 900
}

swap "sweep_optimism_usdc_to_wsteth" {
  when             = local.should_sweep_lido
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.wsteth_op
  amount_in        = bridge.sweep_bridge_to_optimism_lido.outputs.dest_amount
  max_slippage_bps = local.lido_swap_max_slippage_bps
  gas_aware        = true
}

deposit "sweep_into_optimism_lido" {
  when     = local.should_sweep_lido
  position = position.lido_op_pos.pos.lst
  chain    = "optimism"
  protocol = "lido"
  asset    = asset.wsteth_op
  amount   = swap.sweep_optimism_usdc_to_wsteth.outputs.amount_out
}

# === Evaluated Institutional Treasury, Verified CLMM Pools & Multi-Chain Sweep Outputs ===

output "verified_clmm_venues" {
  value = {
    aero_base_pool          = local.aero_base_pool_address
    aero_base_tick_spacing  = local.aero_base_tick_spacing
    velo_op_pool            = local.velo_op_pool_address
    velo_op_tick_spacing    = local.velo_op_tick_spacing
    univ4_base_pool_manager = local.univ4_base_pool_manager
    univ4_base_posm         = local.univ4_base_position_manager
    univ4_base_currency0    = local.univ4_base_currency0
    univ4_base_currency1    = local.univ4_base_currency1
    univ4_base_fee          = local.univ4_base_pool_fee
    univ4_base_tick_spacing = local.univ4_base_tick_spacing
    univ4_base_hooks        = local.univ4_base_hooks
    univ4_base_pool_id      = local.univ4_base_pool_id
  }
  description = "Live-verified Base Aerodrome CL1, Optimism Velodrome CL, and Base Uniswap v4 PositionManager + PoolKey venues (Base block 64928563, OP block 160288657)"
}

output "clmm_ranges_valid" {
  value = {
    aero_base  = local.aero_ticks_valid
    univ4_base = local.univ4_ticks_valid
    velo_op    = local.velo_ticks_valid
  }
  description = "In-range & tickSpacing validation status for all 3 two-sided L2 CLMM sleeves"
}

output "total_treasury_usdc" {
  value       = input.total_treasury_usdc
  description = "Total input institutional treasury capital in Mainnet USDC"
}

output "tier0_cash_reserve_usdc" {
  value       = local.effective_tier0_cash_reserve_usdc
  description = "Effective Tier-0 instant Mainnet USDC reserve (10% + 0..6 wei rounding remainder + any pruned invalid/dust sleeve allocations)"
}

output "pruned_initial_alloc_usdc" {
  value       = local.pruned_initial_alloc_usdc
  description = "Target initial sleeve allocations retained in Mainnet Tier-0 cash due to invalid ticks or 0 post-fee destination funding"
}

output "tier1_lending_total_usdc" {
  value       = local.tier1_lending_total_usdc
  description = "Tier-1 blue-chip lending subtotal (25% Mainnet Morpho Blue + 25% Arbitrum Aave v3)"
}

output "tier2_active_total_usdc" {
  value       = local.tier2_active_total_usdc
  description = "Tier-2 active two-sided CLMM + LST carry subtotal across Base and Optimism (40%)"
}

output "morpho_mainnet_alloc_usdc" {
  value       = local.morpho_mainnet_alloc_usdc
  description = "25% Tier-1 sleeve allocated to Mainnet Morpho Blue `steakUSDC` ERC-4626 Vault"
}

output "aave_arb_alloc_usdc" {
  value       = local.aave_arb_alloc_usdc
  description = "25% Tier-1 sleeve bridged via CCTP v2 to Arbitrum Aave v3 Native USDC"
}

output "aero_base_alloc_usdc" {
  value       = local.aero_base_alloc_usdc
  description = "12% Tier-2 sleeve bridged 50/50 via CCTP v2 to Base Aerodrome Slipstream CL1 USDC/USDT"
}

output "univ4_base_alloc_usdc" {
  value       = local.univ4_base_alloc_usdc
  description = "10% Tier-2 sleeve bridged 50/50 via Across v3 to Base Uniswap v4 PositionManager USDC/USDT"
}

output "velo_op_alloc_usdc" {
  value       = local.velo_op_alloc_usdc
  description = "10% Tier-2 sleeve bridged 50/50 via CCTP v2 to Optimism Velodrome Slipstream CL USDC/USDT"
}

output "lido_op_alloc_usdc" {
  value       = local.lido_op_alloc_usdc
  description = "8% Tier-2 sleeve bridged via Across v3 to Optimism Lido wstETH LST carry"
}

output "allocation_sum_usdc" {
  value       = local.allocation_sum_usdc
  description = "Exact U256 integer conservation sum across all 7 buckets (`== total_treasury_usdc`)"
}

output "funded_deployed_total_usdc" {
  value       = local.funded_deployed_total_usdc
  description = "Conservative post-bridge, post-swap funded deployed capital across active yield sleeves"
}

output "total_crosschain_bridged_usdc" {
  value       = local.total_crosschain_bridged_usdc
  description = "Total capital bridged from Mainnet across Arbitrum, Base, and Optimism"
}

output "current_total_treasury_mtm_usdc" {
  value       = local.current_total_treasury_mtm_usdc
  description = "Current total mark-to-market treasury value including wallet-idle Tier-0 cash (excluded from sweep)"
}

output "aero_base_optimal_cadence_per_year" {
  value       = local.should_deploy_aero ? local.aero_opt.optimal_compounds_per_year : 0
  description = "Optimal annual harvest/compound cadence for Base Aerodrome Slipstream CL1"
}

output "aero_base_net_apy_bps" {
  value       = local.aero_net_apy_bps
  description = "Optimal net APY (bps) of Base Aerodrome CL1 on post-bridge, post-swap funded capital"
}

output "univ4_base_optimal_cadence_per_year" {
  value       = local.should_deploy_univ4 ? local.univ4_opt.optimal_compounds_per_year : 0
  description = "Optimal annual harvest/compound cadence for Base Uniswap v4 CLMM"
}

output "univ4_base_net_apy_bps" {
  value       = local.univ4_net_apy_bps
  description = "Optimal net APY (bps) of Base Uniswap v4 on post-bridge, post-swap funded capital"
}

output "velo_op_optimal_cadence_per_year" {
  value       = local.should_deploy_velo ? local.velo_opt.optimal_compounds_per_year : 0
  description = "Optimal annual harvest/compound cadence for Optimism Velodrome Slipstream CL"
}

output "velo_op_net_apy_bps" {
  value       = local.velo_net_apy_bps
  description = "Optimal net APY (bps) of Optimism Velodrome CL on post-bridge, post-swap funded capital"
}

output "blended_treasury_net_apy_bps" {
  value       = local.blended_treasury_net_apy_bps
  description = "Full-width unclipped `uint256` whole-treasury weighted net APY (bps) from post-bridge, post-swap funded capital"
}

output "blended_deployed_net_apy_bps" {
  value       = local.blended_deployed_net_apy_bps
  description = "Full-width unclipped `uint256` deployed-capital weighted net APY (bps) across active funded yield sleeves"
}

output "projected_annual_yield_usdc" {
  value       = local.projected_annual_yield_usdc
  description = "Projected 1-year net treasury income in Mainnet USDC from post-bridge, post-swap funded capital"
}

output "sweep_execute" {
  value       = local.sweep_plan.execute
  description = "Whether pre-settled rewards clear `min_economic_leg` for multi-chain sweep evaluation"
}

output "sweep_min_economic_leg" {
  value       = local.sweep_plan.min_economic_leg
  description = "Minimum economic leg size `ceil(marginal_sweep_gas * 10_000 / max_fee_drag_bps)`"
}

output "sweep_selected_count" {
  value       = local.sweep_plan.selected_count
  description = "Number of active yield sleeves selected by `plan_compound_sweep` before zero-dest pruning"
}

output "sweep_skipped_dust_count" {
  value       = local.sweep_plan.skipped_dust_count
  description = "Number of overweight or sub-dust active sleeves skipped by `plan_compound_sweep`"
}

output "sweep_total_allocated" {
  value       = local.sweep_plan.total_allocated
  description = "Total pre-settled rewards allocated by `plan_compound_sweep` before zero-dest pruning"
}

output "sweep_funded_total_usdc" {
  value       = local.sweep_funded_total_usdc
  description = "Exact sum of concrete sweep deposit/bridge funding actions clearing strict post-ceiling-fee > 0 destination gate"
}

output "sweep_pruned_zero_dest_usdc" {
  value       = local.sweep_pruned_zero_dest_usdc
  description = "Cross-chain sweep allocations pruned because ceiling bridge fee / swap slippage left 0 usable destination funding"
}

output "sweep_unallocated_dust" {
  value       = local.sweep_plan.unallocated_dust
  description = "Sub-dust rewards left unallocated by `plan_compound_sweep`"
}

output "retained_sweep_dust_usdc" {
  value       = local.retained_sweep_dust_usdc
  description = "Total retained sweep dust (`sweep_unallocated_dust + sweep_pruned_zero_dest_usdc`; conserved 1:1 with `sweep_funded_total_usdc`)"
}

output "sweep_conservation_sum_usdc" {
  value       = local.sweep_conservation_sum_usdc
  description = "Verified integer sweep conservation (`sweep_funded_total_usdc + retained_sweep_dust_usdc == reward_pool_usdc`)"
}

output "sweep_drift_before_bps" {
  value       = local.sweep_plan.max_drift_before_bps
  description = "Maximum absolute active-sleeve weight drift before harvest sweep (bps)"
}

output "sweep_drift_after_bps" {
  value       = local.sweep_plan.max_drift_after_bps
  description = "Maximum absolute active-sleeve weight drift after harvest sweep (bps)"
}

output "sweep_allocations" {
  value       = local.sweep_plan.allocations
  description = "Per-sleeve exact integer reward routing map across all 6 active yield sleeves (Tier-0 cash excluded)"
}

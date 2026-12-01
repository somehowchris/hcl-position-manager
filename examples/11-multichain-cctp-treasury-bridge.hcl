# Example 11 — Multi-Chain DAO Treasury Routing via Circle CCTP v2 (`mainnet` -> `base` + `arbitrum`)
#
# Real-world 3-chain DAO stablecoin treasury allocation with explicit cross-chain AsyncBoundaries:
#   1. Starts from an Ethereum Mainnet USDC treasury root (`total_treasury_usdc`, default $250,000)
#   2. Retains Mainnet L1 operational gas buffer + idle governance liquidity reserve (default 10%)
#   3. Launches THREE Circle CCTP v2 burn-and-mint bridges in parallel (`async_strategy = "parallel_pre_async"`),
#      one per L2 yield sleeve so each post-async destination deposit binds 1:1 to its exact
#      `bridge.<leg>.outputs.dest_amount` receipt checkpoint:
#        - Mainnet -> Base (45% of bridgeable capital)     -> Base Morpho Blue / MetaMorpho USDC Vault
#        - Mainnet -> Arbitrum (33% of bridgeable capital) -> Arbitrum Aave v3 USDC (`aArbUSDCn`)
#        - Mainnet -> Arbitrum (22% of bridgeable capital) -> Arbitrum Uniswap v3 USDC-USDT 1bp CLMM
#                                                             (single-sided USDC range `[tick(1), tick(10)]`,
#                                                             entering with ZERO upfront swap slippage)
#   4. Accounts explicitly for per-chain gas reserves (Mainnet L1 + Base L2 + Arbitrum L2) and
#      conservative ceiling-rounded CCTP v2 protocol + relayer bridge fees on every active leg
#   5. Proves EXACT 3-chain integer conservation down to the last micro-USDC (1e-6) for EVERY input:
#        `mainnet_liquidity_reserve + total_gas_reserves + total_bridge_fees + total_l2_deployed == total_treasury_usdc`
#
# Demonstrates:
#   - Pinning `protocols/morpho_blue/protocol.hcl`, `protocols/aave_v3/protocol.hcl`,
#     `protocols/uniswap_v3/protocol.hcl`, and `protocols/catalog.hcl` (`cctp_v2`) by exact SHA-256
#   - Parallel `bridge` blocks with `async_strategy = "parallel_pre_async"` producing multi-wave
#     cross-chain `AsyncBoundary` Flow DAG checkpoints wired to destination-chain `dest_amount` outputs
#   - Live CLI treasury & bridge-fee sensitivity overrides:
#       hpm plan examples/11-multichain-cctp-treasury-bridge.hcl
#       hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var total_treasury_usdc=33333.33
#       hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var cctp_fee_bps=10 --var base_bridge_share_bps=6000

workspace "example_11_multichain_cctp_treasury_bridge" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_mainnet
  owner           = "0x1111111111111111111111111111111111111111"
}

module "morpho_blue" {
  source  = "protocols/morpho_blue/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:72e75a6a188a4387e767a9341cdc261372336ca91650bae6f05f56ad74991666"
}

module "aave_v3" {
  source  = "protocols/aave_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:55c839083f70354f35f9b9eaccbc2b40c23ff41a515f7403392e390d4d3d7032"
}

module "uniswap_v3" {
  source  = "protocols/uniswap_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:933e97a575a6bed59df77c1696d0a2c18f4941d20da4cc68fad096c0da8e778b"
}

module "catalog" {
  source  = "protocols/catalog.hcl"
  version = "1.0.0"
  sha256  = "sha256:5833311c9c54acd6e524566d31217e860e3e02842f891263c523a9539df41c2c"
}

# === Canonical 3-Chain Assets (Ethereum Mainnet, Base, Arbitrum One) ===

asset "usdc_mainnet" {
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
  symbol   = "USDC"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

# Verified `moonwell_metamorpho_usdc_base` (Moonwell Flagship USDC Vault on Morpho Blue / Base).
asset "morpho_usdc_vault_base" {
  chain            = "base"
  address          = "0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"
  decimals         = 18
  symbol           = "mwUSDC"
  receipt_standard = "erc20"
}

asset "usdc_arb" {
  chain    = "arbitrum"
  address  = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
  decimals = 6
  symbol   = "USDC"
}

# Canonical Aave v3 Arbitrum Native USDC aToken (`AaveV3Arbitrum.ASSETS.USDCn.A_TOKEN`).
asset "aarb_usdc" {
  chain            = "arbitrum"
  address          = "0x724dc807b04555b71ed48a6896b6F41593b8C637"
  decimals         = 6
  symbol           = "aArbUSDCn"
  receipt_standard = "rebasing"
}

# Canonical Uniswap v3 NonfungiblePositionManager on Arbitrum One (CREATE2 deterministic address).
asset "univ3_cl_nft_arb" {
  chain            = "arbitrum"
  address          = "0xC36442b4a4522E871399CD717aBDD847Ab11FE88"
  decimals         = 0
  symbol           = "UNI-V3-POS"
  receipt_standard = "erc721"
}

# === Multi-Chain Treasury Risk Mandate ===

risk_mandate "multichain_dao_treasury_guard" {
  chains             = ["mainnet", "base", "arbitrum"]
  protocols          = ["cctp_v2", "morpho_blue", "aave_v3", "uniswap_v3"]
  max_slippage_bps   = bps(30)
  max_drain_bps      = bps(75)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 14000
    borrow                 = "forbidden"
  }
}

# === Treasury Capital, Per-Chain Gas Reserves & CCTP v2 Fee Inputs ===

input "total_treasury_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("250000", asset.usdc_mainnet)
  description = "Total Ethereum Mainnet DAO treasury USDC routed across Mainnet, Base, and Arbitrum"
}

input "mainnet_reserve_bps" {
  type        = "bps"
  default     = bps(1000)
  description = "Idle Mainnet governance liquidity reserve share after L1 gas buffer (1000 = 10.00%)"
}

input "base_bridge_share_bps" {
  type        = "bps"
  default     = bps(4500)
  description = "Share of bridgeable treasury routed to Base Morpho Blue (remainder goes to Arbitrum)"
}

input "arb_aave_share_bps" {
  type        = "bps"
  default     = bps(6000)
  description = "Share of Arbitrum bridged USDC routed to Aave v3 (remainder goes to Uniswap v3 CL)"
}

input "mainnet_gas_reserve_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("45", asset.usdc_mainnet)
  description = "Mainnet L1 operational gas reserve (USDC-equivalent) for parallel CCTP burns"
}

input "base_gas_reserve_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("15", asset.usdc_mainnet)
  description = "Base L2 + L1 DA gas reserve (USDC-equivalent) retained alongside Morpho Blue deployment"
}

input "arbitrum_gas_reserve_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("25", asset.usdc_mainnet)
  description = "Arbitrum L2 execution gas reserve (USDC-equivalent) for Aave v3 + Uniswap v3 minting"
}

input "cctp_fee_bps" {
  type        = "bps"
  default     = bps(1)
  description = "Circle CCTP v2 Fast Transfer protocol fee in basis points (1 = 0.01%)"
}

input "cctp_relayer_fee_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("1.50", asset.usdc_mainnet)
  description = "Fixed per-transfer attestation/relayer fee per active CCTP v2 bridge leg"
}

input "base_morpho_apy_bps" {
  type        = "bps"
  default     = bps(720)
  description = "Expected Base Morpho Blue USDC vault net APY in basis points (720 = 7.20%)"
}

input "arb_aave_apy_bps" {
  type        = "bps"
  default     = bps(460)
  description = "Expected Arbitrum Aave v3 USDC net APY in basis points (460 = 4.60%)"
}

input "arb_univ3_apy_bps" {
  type        = "bps"
  default     = bps(1150)
  description = "Expected Arbitrum Uniswap v3 USDC-USDT 1bp CLMM fee APY in basis points (1150 = 11.50%)"
}

locals {
  zero_usdc = units("0", asset.usdc_mainnet)

  # === Stage 1: Exact 3-Chain Gross Split (Mainnet Retained + Base + Arbitrum Bridges) ===
  eff_mainnet_gas_usdc           = min(input.mainnet_gas_reserve_usdc, input.total_treasury_usdc)
  after_mainnet_gas_usdc         = sub(input.total_treasury_usdc, local.eff_mainnet_gas_usdc)
  mainnet_liquidity_reserve_usdc = apply_bps_down(local.after_mainnet_gas_usdc, input.mainnet_reserve_bps)
  mainnet_retained_total_usdc    = add(local.eff_mainnet_gas_usdc, local.mainnet_liquidity_reserve_usdc)
  total_bridgeable_usdc          = sub(input.total_treasury_usdc, local.mainnet_retained_total_usdc)

  # Exact dust-free split across Base and Arbitrum sleeves (Arbitrum Uni v3 absorbs 0..2 micro-USDC
  # rounding remainder).
  tentative_base_send_usdc       = apply_bps_down(local.total_bridgeable_usdc, input.base_bridge_share_bps)
  tentative_arb_total_send_usdc  = sub(local.total_bridgeable_usdc, local.tentative_base_send_usdc)
  tentative_arb_aave_send_usdc   = apply_bps_down(local.tentative_arb_total_send_usdc, input.arb_aave_share_bps)
  tentative_arb_univ3_send_usdc  = sub(local.tentative_arb_total_send_usdc, local.tentative_arb_aave_send_usdc)

  # === Stage 2: Tentative CCTP v2 Bridge Fee & Destination Gas Viability Check ===
  tentative_base_fee_usdc      = local.tentative_base_send_usdc > local.zero_usdc ? min(add(apply_bps_up(local.tentative_base_send_usdc, input.cctp_fee_bps), input.cctp_relayer_fee_usdc), local.tentative_base_send_usdc) : local.zero_usdc
  tentative_arb_aave_fee_usdc  = local.tentative_arb_aave_send_usdc > local.zero_usdc ? min(add(apply_bps_up(local.tentative_arb_aave_send_usdc, input.cctp_fee_bps), input.cctp_relayer_fee_usdc), local.tentative_arb_aave_send_usdc) : local.zero_usdc
  tentative_arb_univ3_fee_usdc = local.tentative_arb_univ3_send_usdc > local.zero_usdc ? min(add(apply_bps_up(local.tentative_arb_univ3_send_usdc, input.cctp_fee_bps), input.cctp_relayer_fee_usdc), local.tentative_arb_univ3_send_usdc) : local.zero_usdc

  tentative_base_arrival_usdc      = sub(local.tentative_base_send_usdc, local.tentative_base_fee_usdc)
  tentative_arb_aave_arrival_usdc  = sub(local.tentative_arb_aave_send_usdc, local.tentative_arb_aave_fee_usdc)
  tentative_arb_univ3_arrival_usdc = sub(local.tentative_arb_univ3_send_usdc, local.tentative_arb_univ3_fee_usdc)

  tentative_base_gas_usdc       = min(input.base_gas_reserve_usdc, local.tentative_base_arrival_usdc)
  tentative_base_deploy_usdc    = sub(local.tentative_base_arrival_usdc, local.tentative_base_gas_usdc)

  # Arbitrum gas reserve is funded first from the Aave arrival sleeve, overflowing cleanly to Uni v3
  # if Aave share is 0% (guarantees zero underflow on any `--var` combination).
  tentative_arb_gas_aave_usdc   = min(input.arbitrum_gas_reserve_usdc, local.tentative_arb_aave_arrival_usdc)
  tentative_arb_gas_rem_usdc    = sub(input.arbitrum_gas_reserve_usdc, local.tentative_arb_gas_aave_usdc)
  tentative_arb_gas_univ3_usdc  = min(local.tentative_arb_gas_rem_usdc, local.tentative_arb_univ3_arrival_usdc)
  tentative_arb_aave_deploy     = sub(local.tentative_arb_aave_arrival_usdc, local.tentative_arb_gas_aave_usdc)
  tentative_arb_univ3_deploy    = sub(local.tentative_arb_univ3_arrival_usdc, local.tentative_arb_gas_univ3_usdc)

  # Sub-dust bridge execution gates: only emit cross-chain CCTP legs (and charge bridge fees / L2
  # gas reserves) when net post-fee/post-gas deployable capital is strictly positive; sub-dust
  # slices stay retained on Mainnet with zero wasted bridge fees.
  execute_base_leg      = local.tentative_base_deploy_usdc > local.zero_usdc
  execute_arb_aave_leg  = local.tentative_arb_aave_deploy > local.zero_usdc
  execute_arb_univ3_leg = local.tentative_arb_univ3_deploy > local.zero_usdc

  # === Stage 3: Realized Per-Leg Bridge Sends, Fees, Destination Gas, Deployments & Sub-Dust ===
  base_bridge_send_usdc      = local.execute_base_leg ? local.tentative_base_send_usdc : local.zero_usdc
  arb_aave_bridge_send_usdc  = local.execute_arb_aave_leg ? local.tentative_arb_aave_send_usdc : local.zero_usdc
  arb_univ3_bridge_send_usdc = local.execute_arb_univ3_leg ? local.tentative_arb_univ3_send_usdc : local.zero_usdc

  base_bridge_fee_usdc      = local.execute_base_leg ? local.tentative_base_fee_usdc : local.zero_usdc
  arb_aave_bridge_fee_usdc  = local.execute_arb_aave_leg ? local.tentative_arb_aave_fee_usdc : local.zero_usdc
  arb_univ3_bridge_fee_usdc = local.execute_arb_univ3_leg ? local.tentative_arb_univ3_fee_usdc : local.zero_usdc
  total_bridge_fees_usdc    = add(local.base_bridge_fee_usdc, add(local.arb_aave_bridge_fee_usdc, local.arb_univ3_bridge_fee_usdc))

  eff_base_gas_usdc       = local.execute_base_leg ? local.tentative_base_gas_usdc : local.zero_usdc
  arb_gas_from_aave_usdc  = local.execute_arb_aave_leg ? local.tentative_arb_gas_aave_usdc : local.zero_usdc
  arb_gas_from_univ3_usdc = local.execute_arb_univ3_leg ? local.tentative_arb_gas_univ3_usdc : local.zero_usdc
  eff_arb_gas_usdc        = add(local.arb_gas_from_aave_usdc, local.arb_gas_from_univ3_usdc)

  base_morpho_deploy_usdc = local.execute_base_leg ? local.tentative_base_deploy_usdc : local.zero_usdc
  arb_aave_deploy_usdc    = local.execute_arb_aave_leg ? local.tentative_arb_aave_deploy : local.zero_usdc
  arb_univ3_deploy_usdc   = local.execute_arb_univ3_leg ? local.tentative_arb_univ3_deploy : local.zero_usdc

  base_subdust_usdc      = local.execute_base_leg ? local.zero_usdc : local.tentative_base_send_usdc
  arb_aave_subdust_usdc  = local.execute_arb_aave_leg ? local.zero_usdc : local.tentative_arb_aave_send_usdc
  arb_univ3_subdust_usdc = local.execute_arb_univ3_leg ? local.zero_usdc : local.tentative_arb_univ3_send_usdc
  unbridged_subdust_usdc = add(local.base_subdust_usdc, add(local.arb_aave_subdust_usdc, local.arb_univ3_subdust_usdc))

  # === Stage 4: Exact End-to-End 3-Chain Integer Conservation Proof ===
  three_chain_gross_sum_usdc = add(
    add(local.mainnet_retained_total_usdc, local.unbridged_subdust_usdc),
    add(local.base_bridge_send_usdc, add(local.arb_aave_bridge_send_usdc, local.arb_univ3_bridge_send_usdc))
  )
  gross_conservation_exact = local.three_chain_gross_sum_usdc == input.total_treasury_usdc

  total_gas_reserves_usdc  = add(local.eff_mainnet_gas_usdc, add(local.eff_base_gas_usdc, local.eff_arb_gas_usdc))
  total_l2_deployed_usdc   = add(local.base_morpho_deploy_usdc, add(local.arb_aave_deploy_usdc, local.arb_univ3_deploy_usdc))
  three_chain_net_sum_usdc = add(
    add(local.mainnet_liquidity_reserve_usdc, local.unbridged_subdust_usdc),
    add(local.total_gas_reserves_usdc, add(local.total_bridge_fees_usdc, local.total_l2_deployed_usdc))
  )
  net_conservation_exact   = local.three_chain_net_sum_usdc == input.total_treasury_usdc

  # Projected 1-year gross & net-of-bridge-fees yield across all 3 L2 venues (zero float).
  base_morpho_annual_yield_usdc     = apply_bps_down(local.base_morpho_deploy_usdc, input.base_morpho_apy_bps)
  arb_aave_annual_yield_usdc        = apply_bps_down(local.arb_aave_deploy_usdc, input.arb_aave_apy_bps)
  arb_univ3_annual_yield_usdc       = apply_bps_down(local.arb_univ3_deploy_usdc, input.arb_univ3_apy_bps)
  total_annual_yield_usdc           = add(local.base_morpho_annual_yield_usdc, add(local.arb_aave_annual_yield_usdc, local.arb_univ3_annual_yield_usdc))
  net_year1_yield_after_bridge_usdc = local.total_annual_yield_usdc >= local.total_bridge_fees_usdc ? sub(local.total_annual_yield_usdc, local.total_bridge_fees_usdc) : local.zero_usdc

  # Weighted blended treasury APY across active target weights (0 bps if treasury is sub-dust).
  mainnet_reserve_raw   = apply_bps_down(10000, input.mainnet_reserve_bps)
  bridgeable_weight_raw = sub(10000, local.mainnet_reserve_raw)
  base_share_raw        = apply_bps_down(10000, input.base_bridge_share_bps)
  arb_aave_share_raw    = apply_bps_down(10000, input.arb_aave_share_bps)

  base_weight_bps      = local.execute_base_leg ? mul_div_down(local.bridgeable_weight_raw, local.base_share_raw, 10000) : 0
  arb_weight_bps       = sub(local.bridgeable_weight_raw, mul_div_down(local.bridgeable_weight_raw, local.base_share_raw, 10000))
  arb_aave_weight_bps  = local.execute_arb_aave_leg ? mul_div_down(local.arb_weight_bps, local.arb_aave_share_raw, 10000) : 0
  arb_univ3_weight_bps = local.execute_arb_univ3_leg ? sub(local.arb_weight_bps, mul_div_down(local.arb_weight_bps, local.arb_aave_share_raw, 10000)) : 0

  morpho_apy_raw = apply_bps_down(10000, input.base_morpho_apy_bps)
  aave_apy_raw   = apply_bps_down(10000, input.arb_aave_apy_bps)
  univ3_apy_raw  = apply_bps_down(10000, input.arb_univ3_apy_bps)
  blended_treasury_apy_bps = local.total_l2_deployed_usdc > local.zero_usdc ? mul_div_down(
    add(
      local.base_weight_bps * local.morpho_apy_raw,
      add(
        local.arb_aave_weight_bps * local.aave_apy_raw,
        local.arb_univ3_weight_bps * local.univ3_apy_raw
      )
    ),
    1,
    10000
  ) : 0
}

# === 3-Chain Hierarchical Custody Tree ===

position "mainnet_treasury_root" {
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_mainnet
  base_currency    = asset.usdc_mainnet
  layer_kind       = "funding_root"
}

position "base_treasury_landing" {
  parent           = position.mainnet_treasury_root
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "bridge_destination_root"
}

use "base_morpho_vault" {
  template = "morpho_blue.position"
  params = {
    parent        = position.base_treasury_landing
    chain         = "base"
    receipt_asset = asset.morpho_usdc_vault_base
    base_currency = asset.usdc_base
  }
}

position "arb_treasury_landing" {
  parent           = position.mainnet_treasury_root
  chain            = "arbitrum"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_arb
  base_currency    = asset.usdc_arb
  layer_kind       = "bridge_destination_root"
}

use "arb_aave_usdc" {
  template = "aave_v3.position"
  params = {
    parent        = position.arb_treasury_landing
    chain         = "arbitrum"
    atoken_asset  = asset.aarb_usdc
    base_currency = asset.usdc_arb
  }
}

use "arb_univ3_usdc_usdt" {
  template = "uniswap_v3.position"
  params = {
    parent        = position.arb_treasury_landing
    chain         = "arbitrum"
    nft_asset     = asset.univ3_cl_nft_arb
    base_currency = asset.usdc_arb
  }
}

# === Wave 0 (Pre-Async Mainnet): 3 Parallel Circle CCTP v2 Bridges ===

bridge "cctp_mainnet_to_base_morpho" {
  when           = local.execute_base_leg
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_mainnet
  asset_out      = asset.usdc_base
  amount         = local.base_bridge_send_usdc
  protocol       = "cctp_v2"
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

bridge "cctp_mainnet_to_arb_aave" {
  when           = local.execute_arb_aave_leg
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_mainnet
  asset_out      = asset.usdc_arb
  amount         = local.arb_aave_bridge_send_usdc
  protocol       = "cctp_v2"
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

bridge "cctp_mainnet_to_arb_univ3" {
  when           = local.execute_arb_univ3_leg
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_mainnet
  asset_out      = asset.usdc_arb
  amount         = local.arb_univ3_bridge_send_usdc
  protocol       = "cctp_v2"
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

# === Wave 1 (Post-Async Base): Deploy Bridged USDC into Morpho Blue ===

deposit "deploy_base_morpho_usdc" {
  when     = local.execute_base_leg
  position = position.base_morpho_vault.pos.collateral
  chain    = "base"
  protocol = "morpho_blue"
  asset    = asset.usdc_base
  amount   = bridge.cctp_mainnet_to_base_morpho.outputs.dest_amount
}

# === Wave 1 (Post-Async Arbitrum): Deploy Bridged USDC into Aave v3 + Uniswap v3 CLMM ===

deposit "deploy_arb_aave_usdc" {
  when     = local.execute_arb_aave_leg
  position = position.arb_aave_usdc.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = bridge.cctp_mainnet_to_arb_aave.outputs.dest_amount
}

deposit "deploy_arb_univ3_cl" {
  when     = local.execute_arb_univ3_leg
  position = position.arb_univ3_usdc_usdt.nft.clmm
  chain    = "arbitrum"
  protocol = "uniswap_v3"
  asset    = asset.usdc_arb
  amount   = bridge.cctp_mainnet_to_arb_univ3.outputs.dest_amount
}

# Tight single-sided USDC range `[tick(1), tick(10)]` on Arbitrum USDC/USDT 1bp pool.
update "configure_arb_univ3_range" {
  when             = local.execute_arb_univ3_leg
  position         = position.arb_univ3_usdc_usdt.nft.clmm
  chain            = "arbitrum"
  tick_lower       = tick(1)
  tick_upper       = tick(10)
  max_slippage_bps = bps(15)
  collect_fees     = true
  compound         = true
}

# === Evaluated 3-Chain Treasury Routing, Bridge Fees & Exact Conservation Outputs ===

output "total_treasury_usdc" {
  value       = input.total_treasury_usdc
  description = "Total Ethereum Mainnet DAO treasury USDC input"
}

output "mainnet_liquidity_reserve_usdc" {
  value       = local.mainnet_liquidity_reserve_usdc
  description = "Idle Ethereum Mainnet governance liquidity reserve retained on L1"
}

output "unbridged_subdust_usdc" {
  value       = local.unbridged_subdust_usdc
  description = "Sub-dust bridge slices retained on Mainnet when post-fee/post-gas L2 deployment would be zero"
}

output "eff_mainnet_gas_usdc" {
  value       = local.eff_mainnet_gas_usdc
  description = "Mainnet L1 operational gas reserve budgeted for parallel CCTP burns"
}

output "eff_base_gas_usdc" {
  value       = local.eff_base_gas_usdc
  description = "Base L2 + L1 DA gas reserve retained alongside Morpho Blue deployment"
}

output "eff_arb_gas_usdc" {
  value       = local.eff_arb_gas_usdc
  description = "Arbitrum L2 execution gas reserve retained for Aave v3 + Uniswap v3"
}

output "total_gas_reserves_usdc" {
  value       = local.total_gas_reserves_usdc
  description = "Combined operational gas reserves across Mainnet + Base + Arbitrum"
}

output "base_bridge_send_usdc" {
  value       = local.base_bridge_send_usdc
  description = "Gross Mainnet USDC bridged via Circle CCTP v2 to Base Morpho Blue"
}

output "arb_aave_bridge_send_usdc" {
  value       = local.arb_aave_bridge_send_usdc
  description = "Gross Mainnet USDC bridged via Circle CCTP v2 to Arbitrum Aave v3"
}

output "arb_univ3_bridge_send_usdc" {
  value       = local.arb_univ3_bridge_send_usdc
  description = "Gross Mainnet USDC bridged via Circle CCTP v2 to Arbitrum Uniswap v3 CL (absorbs 0..2 wei remainder)"
}

output "base_bridge_fee_usdc" {
  value       = local.base_bridge_fee_usdc
  description = "Conservative ceiling-rounded CCTP v2 protocol + relayer fee for Base leg"
}

output "arb_aave_bridge_fee_usdc" {
  value       = local.arb_aave_bridge_fee_usdc
  description = "Conservative ceiling-rounded CCTP v2 protocol + relayer fee for Arbitrum Aave leg"
}

output "arb_univ3_bridge_fee_usdc" {
  value       = local.arb_univ3_bridge_fee_usdc
  description = "Conservative ceiling-rounded CCTP v2 protocol + relayer fee for Arbitrum Uniswap v3 leg"
}

output "total_bridge_fees_usdc" {
  value       = local.total_bridge_fees_usdc
  description = "Combined CCTP v2 bridge fees across all active cross-chain legs"
}

output "base_morpho_deploy_usdc" {
  value       = local.base_morpho_deploy_usdc
  description = "Expected net USDC deployed to Base Morpho Blue vault after bridge fee & Base gas reserve"
}

output "arb_aave_deploy_usdc" {
  value       = local.arb_aave_deploy_usdc
  description = "Expected net USDC deployed to Arbitrum Aave v3 lending reserve"
}

output "arb_univ3_deploy_usdc" {
  value       = local.arb_univ3_deploy_usdc
  description = "Expected net USDC deployed to Arbitrum Uniswap v3 USDC-USDT 1bp CLMM"
}

output "total_l2_deployed_usdc" {
  value       = local.total_l2_deployed_usdc
  description = "Total expected net USDC earning yield across Base Morpho + Arbitrum Aave + Uniswap v3"
}

output "three_chain_gross_sum_usdc" {
  value       = local.three_chain_gross_sum_usdc
  description = "Pre-bridge 3-chain sum (`mainnet_retained + base_send + arb_aave_send + arb_univ3_send == total_treasury_usdc`)"
}

output "gross_conservation_exact" {
  value       = local.gross_conservation_exact
  description = "Exact pre-bridge 3-chain conservation proof (`three_chain_gross_sum_usdc == total_treasury_usdc`)"
}

output "three_chain_net_sum_usdc" {
  value       = local.three_chain_net_sum_usdc
  description = "Post-bridge 3-chain sum (`mainnet_reserve + total_gas + total_bridge_fees + total_l2_deployed`)"
}

output "net_conservation_exact" {
  value       = local.net_conservation_exact
  description = "Exact end-to-end 3-chain conservation proof (`three_chain_net_sum_usdc == total_treasury_usdc`)"
}

output "total_annual_yield_usdc" {
  value       = local.total_annual_yield_usdc
  description = "Projected 1-year gross USDC yield across Base Morpho + Arbitrum Aave v3 + Arbitrum Uniswap v3"
}

output "net_year1_yield_after_bridge_usdc" {
  value       = local.net_year1_yield_after_bridge_usdc
  description = "Projected Year-1 net USDC yield after amortizing one-time CCTP v2 bridge fees"
}

output "blended_treasury_apy_bps" {
  value       = local.blended_treasury_apy_bps
  description = "Blended multi-chain portfolio APY (bps) across Mainnet reserve, Base Morpho, Arbitrum Aave & Uni v3"
}

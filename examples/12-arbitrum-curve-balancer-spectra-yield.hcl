# Example 12 — Arbitrum One Multi-DEX + Fixed-Rate Yield Portfolio
#
# Multi-protocol Arbitrum One stablecoin yield strategy combining 4 pinned ADR-025 modules:
#   - `protocols/curve_ng/protocol.hcl` (`curve_stableswap_ng`: Curve 2Pool USDC-USDT anchor)
#   - `protocols/catalog.hcl` (`balancer_v2`: Arbitrum Balancer v2 Singleton Vault LP)
#   - `protocols/spectra_v2/protocol.hcl` (`spectra_v2`: Fixed-rate Principal Token PT-USDC)
#   - `protocols/uniswap_v3/protocol.hcl` (`uniswap_v3`: Concentrated-liquidity USDC-USDT CLMM)
#
# Dynamic Regime Weight Profiles (`--var regime=conservative|balanced|yield_max`, sum == 10000 bps):
#   - `conservative`: 45% Curve NG | 15% Balancer v2 | 35% Spectra PT |  5% Uniswap v3 CLMM
#   - `balanced`*:    30% Curve NG | 20% Balancer v2 | 30% Spectra PT | 20% Uniswap v3 CLMM (*default)
#   - `yield_max`:    15% Curve NG | 25% Balancer v2 | 25% Spectra PT | 35% Uniswap v3 CLMM
#
# Demonstrates:
#   - Regime-driven weight switching preserving exact dust-free U256 integer conservation
#     (`curve + balancer + spectra + univ3 == total_capital_usdc` for EVERY input & regime)
#   - Spectra v2 PT maturity floor (`spectra_days_to_maturity >= spectra_min_maturity_days`):
#     computes exact zero-float annualized implied fixed APY from PT discount; when maturity
#     drops below floor, automatically defers Spectra PT entry (`when = false`) and re-routes
#     its target weight to the liquid Curve StableSwap-NG anchor with zero stranded capital
#   - Dynamic `optimal_compound_cadence(...)` on the Uniswap v3 Arbitrum CLMM sleeve
#   - Generalized `plan_compound_sweep(...)` across all 4 Arbitrum sleeves with gas-drag
#     gating (`min_economic_leg = ceil(gas * 10_000 / max_fee_drag_bps)`) and drift tracking
#
# Try live CLI overrides:
#   hpm check --strict examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var regime=conservative
#   hpm check --strict examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var regime=yield_max --var total_capital_usdc=33333.33
#   hpm plan examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var spectra_days_to_maturity=12
#   hpm check --strict examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var reward_pool_usdc=10

workspace "example_12_arbitrum_curve_balancer_spectra_yield" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_arb
  owner           = "0x1111111111111111111111111111111111111111"
}

# === Pinned ADR-025 Protocol Modules (Exact SHA-256 Digests from protocols/manifest.toml) ===

module "curve_ng" {
  source  = "protocols/curve_ng/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:651269b4c10ca5ddd2bdaa9d19fcb0f8b113a9d3e9cb17e0b663ed054c8288fc"
}

module "catalog" {
  source  = "protocols/catalog.hcl"
  version = "1.0.0"
  sha256  = "sha256:5833311c9c54acd6e524566d31217e860e3e02842f891263c523a9539df41c2c"
}

module "spectra_v2" {
  source  = "protocols/spectra_v2/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:81ceb6646a00642f3f5bc7c4aef68cec00c96c413a417ce6c5fc6cc5d3c54db6"
}

module "uniswap_v3" {
  source  = "protocols/uniswap_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:933e97a575a6bed59df77c1696d0a2c18f4941d20da4cc68fad096c0da8e778b"
}

# === Canonical Arbitrum One Assets ===

asset "usdc_arb" {
  chain    = "arbitrum"
  address  = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
  decimals = 6
  symbol   = "USDC"
}

asset "usdt_arb" {
  chain    = "arbitrum"
  address  = "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9"
  decimals = 6
  symbol   = "USDT"
}

asset "crv_arb" {
  chain    = "arbitrum"
  address  = "0x11cDb42B0EB46D95f990BeDD4695A6e3fA034978"
  decimals = 18
  symbol   = "CRV"
}

asset "bal_arb" {
  chain    = "arbitrum"
  address  = "0x040d1EdC9569d4Bab2D15287Dc5A4F10F56a56B8"
  decimals = 18
  symbol   = "BAL"
}

# Canonical Curve 2Pool (USDC/USDT) LP token on Arbitrum One.
asset "curve_2crv_arb" {
  chain            = "arbitrum"
  address          = "0x7f90122BF0700F9E7e1F688fe926940E8839F353"
  decimals         = 18
  symbol           = "2CRV"
  receipt_standard = "erc20"
}

# Canonical Balancer v2 Singleton Vault on Arbitrum One (manages all Balancer v2 BPT pools).
asset "balancer_v2_vault_arb" {
  chain            = "arbitrum"
  address          = "0xBA12222222228d8Ba445958a75a0704d566BF2C8"
  decimals         = 18
  symbol           = "BAL-V2-BPT"
  receipt_standard = "erc20"
}

# Canonical Spectra v2 Registry on Arbitrum One (CREATE2 deterministic across L2s; active PT series rotate by maturity).
asset "spectra_pt_usdc_arb" {
  chain            = "arbitrum"
  address          = "0x786Da12e9836a9ff9b7d92e8bac1C849e2ACe378"
  decimals         = 6
  symbol           = "PT-USDC"
  receipt_standard = "erc20"
}

# Canonical Uniswap v3 NonfungiblePositionManager on Arbitrum One.
asset "univ3_nfpm_arb" {
  chain            = "arbitrum"
  address          = "0xC36442b4a4522E871399CD717aBDD847Ab11FE88"
  decimals         = 0
  symbol           = "UNI-V3-NFT"
  receipt_standard = "erc721"
}

# === Arbitrum Multi-DEX Risk Mandate (Zero Borrow, Fail-Closed Allowlist) ===

risk_mandate "arbitrum_multidex_yield_mandate" {
  chains             = ["arbitrum"]
  protocols          = ["curve_stableswap_ng", "balancer_v2", "spectra_v2", "uniswap_v3"]
  max_slippage_bps   = bps(30)
  max_drain_bps      = bps(60)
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

# === Regime, Capital & Fixed-Rate Maturity Inputs ===

input "regime" {
  type        = "string"
  default     = "balanced"
  description = "Dynamic risk/yield allocation regime: conservative | balanced | yield_max"
}

input "total_capital_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("250000", asset.usdc_arb)
  description = "Total Arbitrum One native USDC capital deployed across all 4 sleeves"
}

# Spectra v2 Fixed-Rate Principal Token Maturity & Pricing Inputs
input "spectra_days_to_maturity" {
  type        = "uint256"
  default     = 90
  description = "Remaining days until Spectra v2 PT-USDC maturity; < `spectra_min_maturity_days` defers PT entry"
}

input "spectra_min_maturity_days" {
  type        = "uint256"
  default     = 30
  description = "Minimum remaining maturity floor (days) required to enter or compound Spectra PT-USDC"
}

input "spectra_pt_discount_bps" {
  type        = "bps"
  default     = bps(225)
  description = "PT discount below 1.00 USDC par at entry in bps (225 = buying PT at 0.9775 USDC)"
}

# Yield & Arbitrum Gas Inputs
input "curve_net_apy_bps" {
  type        = "bps"
  default     = bps(540)
  description = "Expected net APY of Arbitrum Curve StableSwap-NG 2Pool + CRV/ARB incentives (540 = 5.40%)"
}

input "balancer_net_apy_bps" {
  type        = "bps"
  default     = bps(710)
  description = "Expected net APY of Arbitrum Balancer v2 stable/weighted pool + BAL incentives (710 = 7.10%)"
}

input "univ3_gross_apr_bps" {
  type        = "bps"
  default     = bps(1380)
  description = "Gross swap fee APR of Arbitrum Uniswap v3 tight USDC-USDT CLMM range (1380 = 13.80%)"
}

input "univ3_swap_fee_bps" {
  type        = "bps"
  default     = bps(5)
  description = "Effective Uniswap v3 harvest rebalance fee + slippage on Arbitrum (bps)"
}

input "arb_gas_cost_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("0.08", asset.usdc_arb)
  description = "Arbitrum One L2 execution + L1 blob DA gas cost per CLMM harvest/compound tx"
}

# === Generalized 4-Sleeve Compound Sweep Policy Inputs ===

input "compound_mode" {
  type        = "string"
  default     = "underweight_rebalance"
  description = "Cross-protocol harvest routing mode: underweight_rebalance | proportional | highest_apy | per_position"
}

input "reward_pool_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("600", asset.usdc_arb)
  description = "Consolidated harvested rewards (CRV + BAL + Uniswap v3 fees, swapped to Arbitrum USDC)"
}

input "marginal_deposit_gas_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("0.10", asset.usdc_arb)
  description = "Marginal Arbitrum deposit gas cost per recipient sleeve during a compound sweep"
}

input "max_fee_drag_bps" {
  type        = "bps"
  default     = bps(25)
  description = "Maximum permitted marginal gas drag per leg (`0.10 USDC / 25 bps = 40 USDC` min economic leg)"
}

input "max_compound_legs" {
  type        = "uint256"
  default     = 2
  description = "Maximum recipient sleeves funded per sweep window to avoid dust fragmentation"
}

# Current mark-to-market Arbitrum sleeve balances (defaults reflect Curve/UniV3 overweight vs Balancer/Spectra underweight).
input "curve_current_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("75300", asset.usdc_arb)
  description = "Current live valuation of the Arbitrum Curve StableSwap-NG sleeve"
}

input "balancer_current_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("49700", asset.usdc_arb)
  description = "Current live valuation of the Arbitrum Balancer v2 sleeve"
}

input "spectra_current_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("74900", asset.usdc_arb)
  description = "Current live valuation of the Arbitrum Spectra v2 PT-USDC sleeve"
}

input "univ3_current_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("50100", asset.usdc_arb)
  description = "Current live valuation of the Arbitrum Uniswap v3 CLMM sleeve"
}

locals {
  # === Regime Validation & Dynamic Target Weights (Strict Sum == 10,000 bps) ===
  is_conservative   = input.regime == "conservative"
  is_yield_max      = input.regime == "yield_max"
  is_balanced       = input.regime == "balanced"
  regime_recognized = local.is_conservative || local.is_balanced || local.is_yield_max
  effective_regime  = local.is_conservative ? "conservative" : (local.is_yield_max ? "yield_max" : "balanced")

  base_curve_weight_bps    = local.is_conservative ? 4500 : (local.is_yield_max ? 1500 : 3000)
  base_balancer_weight_bps = local.is_conservative ? 1500 : (local.is_yield_max ? 2500 : 2000)
  base_spectra_weight_bps  = local.is_conservative ? 3500 : (local.is_yield_max ? 2500 : 3000)
  base_univ3_weight_bps    = local.is_conservative ? 500 : (local.is_yield_max ? 3500 : 2000)

  # === Spectra v2 PT Maturity Floor Guard & Implied Annualized Fixed APY ===
  spectra_maturity_ok = input.spectra_days_to_maturity >= input.spectra_min_maturity_days
  pt_discount_u256    = apply_bps_down(10000, input.spectra_pt_discount_bps)
  pt_price_bps        = local.pt_discount_u256 < 10000 ? sub(10000, local.pt_discount_u256) : 1
  # Exact annualized fixed yield: floor(discount / (1 - discount) * 365 / days_to_maturity) in bps.
  spectra_implied_fixed_apy_bps = (
    input.spectra_days_to_maturity > 0 && local.pt_discount_u256 < 10000
    ? mul_div_down(local.pt_discount_u256, 3650000, local.pt_price_bps * input.spectra_days_to_maturity)
    : 0
  )

  # When maturity drops below `spectra_min_maturity_days`, defer Spectra PT (`0 bps`) and redirect
  # its weight to the deep liquid Curve StableSwap-NG anchor so 100% of capital remains conserved.
  effective_spectra_weight_bps  = local.spectra_maturity_ok ? local.base_spectra_weight_bps : 0
  effective_curve_weight_bps    = local.spectra_maturity_ok ? local.base_curve_weight_bps : add(local.base_curve_weight_bps, local.base_spectra_weight_bps)
  effective_balancer_weight_bps = local.base_balancer_weight_bps
  effective_univ3_weight_bps    = local.base_univ3_weight_bps
  effective_weight_sum_bps      = add(
    add(local.effective_curve_weight_bps, local.effective_balancer_weight_bps),
    add(local.effective_spectra_weight_bps, local.effective_univ3_weight_bps)
  )

  # === Exact Dust-Free U256 Capital Allocation (`sum == total_capital_usdc` for EVERY Input) ===
  balancer_alloc_usdc = mul_div_down(input.total_capital_usdc, local.effective_balancer_weight_bps, 10000)
  spectra_alloc_usdc  = mul_div_down(input.total_capital_usdc, local.effective_spectra_weight_bps, 10000)
  univ3_alloc_usdc    = mul_div_down(input.total_capital_usdc, local.effective_univ3_weight_bps, 10000)
  non_curve_sum_usdc  = add(local.balancer_alloc_usdc, add(local.spectra_alloc_usdc, local.univ3_alloc_usdc))
  curve_alloc_usdc    = sub(input.total_capital_usdc, local.non_curve_sum_usdc)
  allocation_sum_usdc = add(local.curve_alloc_usdc, local.non_curve_sum_usdc)

  # Dust-free 50/50 integer USDC + USDT pair splits for Curve 2Pool and Uniswap v3 CLMM.
  curve_usdc_half     = mul_div_down(local.curve_alloc_usdc, 1, 2)
  curve_usdt_leg_in   = sub(local.curve_alloc_usdc, local.curve_usdc_half)
  univ3_usdc_half     = mul_div_down(local.univ3_alloc_usdc, 1, 2)
  univ3_usdt_leg_in   = sub(local.univ3_alloc_usdc, local.univ3_usdc_half)
  should_deploy_curve = local.curve_usdc_half > units("0", asset.usdc_arb) && local.curve_usdt_leg_in > units("0", asset.usdc_arb)
  should_deploy_univ3 = local.univ3_usdc_half > units("0", asset.usdc_arb) && local.univ3_usdt_leg_in > units("0", asset.usdc_arb)

  # === Dynamic Zero-Float Optimal Compounding Cadence on Arbitrum Uniswap v3 CLMM ===
  univ3_opt = optimal_compound_cadence(
    local.univ3_alloc_usdc,
    input.univ3_gross_apr_bps,
    input.univ3_swap_fee_bps,
    input.arb_gas_cost_usdc
  )
  univ3_net_apy_bps = local.univ3_opt.optimal_net_apy_bps

  # === Weighted Blended Portfolio Net APY (Zero Floats, Regime & Maturity Aware) ===
  curve_apy_u256    = apply_bps_down(10000, input.curve_net_apy_bps)
  balancer_apy_u256 = apply_bps_down(10000, input.balancer_net_apy_bps)
  spectra_apy_u256  = local.spectra_maturity_ok ? local.spectra_implied_fixed_apy_bps : 0

  blended_weighted_num = (
    local.curve_apy_u256 * local.effective_curve_weight_bps +
    local.balancer_apy_u256 * local.effective_balancer_weight_bps +
    local.spectra_apy_u256 * local.effective_spectra_weight_bps +
    local.univ3_net_apy_bps * local.effective_univ3_weight_bps
  )
  blended_portfolio_net_apy_bps = mul_div_down(local.blended_weighted_num, 1, 10000)
  projected_annual_yield_usdc   = mul_div_down(input.total_capital_usdc, local.blended_portfolio_net_apy_bps, 10000)

  # === Generalized 4-Sleeve Arbitrum Compound Sweep with Gas-Drag Gating ===
  # Caps track the active regime and zero out Spectra PT when maturity drops below floor.
  curve_cap_bps    = min(add(local.effective_curve_weight_bps, 1000), 10000)
  balancer_cap_bps = min(add(local.effective_balancer_weight_bps, 1000), 10000)
  spectra_cap_bps  = local.spectra_maturity_ok ? min(add(local.effective_spectra_weight_bps, 1000), 10000) : 0
  univ3_cap_bps    = min(add(local.effective_univ3_weight_bps, 1000), 10000)

  sweep_plan = plan_compound_sweep(
    input.reward_pool_usdc,
    input.marginal_deposit_gas_usdc,
    input.max_fee_drag_bps,
    input.max_compound_legs,
    input.compound_mode,
    [
      {
        id                = "curve_stableswap_ng"
        current_value     = input.curve_current_usdc
        target_weight_bps = local.effective_curve_weight_bps
        max_weight_bps    = local.curve_cap_bps
        net_apy_bps       = input.curve_net_apy_bps
      },
      {
        id                = "balancer_v2"
        current_value     = input.balancer_current_usdc
        target_weight_bps = local.effective_balancer_weight_bps
        max_weight_bps    = local.balancer_cap_bps
        net_apy_bps       = input.balancer_net_apy_bps
      },
      {
        id                = "spectra_v2_pt"
        current_value     = input.spectra_current_usdc
        target_weight_bps = local.effective_spectra_weight_bps
        max_weight_bps    = local.spectra_cap_bps
        net_apy_bps       = local.spectra_apy_u256
      },
      {
        id                = "uniswap_v3_clmm"
        current_value     = input.univ3_current_usdc
        target_weight_bps = local.effective_univ3_weight_bps
        max_weight_bps    = local.univ3_cap_bps
        net_apy_bps       = local.univ3_net_apy_bps
      },
    ]
  )

  sweep_conservation_sum_usdc = add(local.sweep_plan.total_allocated, local.sweep_plan.unallocated_dust)
}

# === Hierarchical Arbitrum One Custody Tree ===

position "arb_usdc_root" {
  chain            = "arbitrum"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_arb
  base_currency    = asset.usdc_arb
  layer_kind       = "funding_root"
}

use "curve_ng_pos" {
  template = "curve_ng.position"
  params = {
    parent        = position.arb_usdc_root
    chain         = "arbitrum"
    lp_asset      = asset.curve_2crv_arb
    base_currency = asset.usdc_arb
  }
}

position "balancer_v2_pos" {
  parent           = position.arb_usdc_root
  chain            = "arbitrum"
  protocol         = "balancer_v2"
  receipt_standard = "erc20"
  receipt_asset    = asset.balancer_v2_vault_arb
  base_currency    = asset.usdc_arb
  layer_kind       = "weighted_pool_lp"
}

use "spectra_pt_pos" {
  template = "spectra_v2.position"
  params = {
    parent        = position.arb_usdc_root
    chain         = "arbitrum"
    pt_asset      = asset.spectra_pt_usdc_arb
    base_currency = asset.usdc_arb
  }
}

use "univ3_clmm_pos" {
  template = "uniswap_v3.position"
  params = {
    parent        = position.arb_usdc_root
    chain         = "arbitrum"
    nft_asset     = asset.univ3_nfpm_arb
    base_currency = asset.usdc_arb
  }
}

# === Initial Regime-Weighted Arbitrum Deployment Actions ===

swap "fund_curve_usdt_leg" {
  when             = local.should_deploy_curve
  chain            = "arbitrum"
  asset_in         = asset.usdc_arb
  asset_out        = asset.usdt_arb
  amount_in        = local.curve_usdt_leg_in
  max_slippage_bps = bps(10)
  gas_aware        = true
}

deposit "deploy_curve_stableswap_ng" {
  when     = local.should_deploy_curve
  position = position.curve_ng_pos.lp.stableswap
  chain    = "arbitrum"
  protocol = "curve_stableswap_ng"
  assets = {
    (asset.usdc_arb) = local.curve_usdc_half
    (asset.usdt_arb) = swap.fund_curve_usdt_leg.outputs.amount_out
  }
}

deposit "deploy_balancer_v2" {
  when     = local.balancer_alloc_usdc > units("0", asset.usdc_arb)
  position = position.balancer_v2_pos
  chain    = "arbitrum"
  protocol = "balancer_v2"
  asset    = asset.usdc_arb
  amount   = local.balancer_alloc_usdc
}

# Spectra v2 fixed-rate PT entry is strictly gated by `spectra_days_to_maturity >= spectra_min_maturity_days`.
deposit "deploy_spectra_v2_pt" {
  when     = local.spectra_maturity_ok && local.spectra_alloc_usdc > units("0", asset.usdc_arb)
  position = position.spectra_pt_pos.pt.pt
  chain    = "arbitrum"
  protocol = "spectra_v2"
  asset    = asset.usdc_arb
  amount   = local.spectra_alloc_usdc
}

swap "fund_univ3_usdt_leg" {
  when             = local.should_deploy_univ3
  chain            = "arbitrum"
  asset_in         = asset.usdc_arb
  asset_out        = asset.usdt_arb
  amount_in        = local.univ3_usdt_leg_in
  max_slippage_bps = bps(10)
  gas_aware        = true
}

deposit "deploy_uniswap_v3_clmm" {
  when     = local.should_deploy_univ3
  position = position.univ3_clmm_pos.nft.clmm
  chain    = "arbitrum"
  protocol = "uniswap_v3"
  assets = {
    (asset.usdc_arb) = local.univ3_usdc_half
    (asset.usdt_arb) = swap.fund_univ3_usdt_leg.outputs.amount_out
  }
}

# === Cross-Protocol Arbitrum Harvest & Conditional Auto-Compound Sweep ===

claim "harvest_curve_crv_rewards" {
  when         = local.sweep_plan.execute
  position     = position.curve_ng_pos.lp.stableswap
  chain        = "arbitrum"
  protocol     = "curve_stableswap_ng"
  reward_asset = asset.crv_arb
}

claim "harvest_balancer_bal_rewards" {
  when         = local.sweep_plan.execute
  position     = position.balancer_v2_pos
  chain        = "arbitrum"
  protocol     = "balancer_v2"
  reward_asset = asset.bal_arb
}

deposit "sweep_into_curve_ng" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.curve_stableswap_ng > units("0", asset.usdc_arb)
  position = position.curve_ng_pos.lp.stableswap
  chain    = "arbitrum"
  protocol = "curve_stableswap_ng"
  asset    = asset.usdc_arb
  amount   = local.sweep_plan.allocations.curve_stableswap_ng
}

deposit "sweep_into_balancer_v2" {
  when     = local.sweep_plan.execute && local.sweep_plan.allocations.balancer_v2 > units("0", asset.usdc_arb)
  position = position.balancer_v2_pos
  chain    = "arbitrum"
  protocol = "balancer_v2"
  asset    = asset.usdc_arb
  amount   = local.sweep_plan.allocations.balancer_v2
}

deposit "sweep_into_spectra_v2_pt" {
  when     = local.spectra_maturity_ok && local.sweep_plan.execute && local.sweep_plan.allocations.spectra_v2_pt > units("0", asset.usdc_arb)
  position = position.spectra_pt_pos.pt.pt
  chain    = "arbitrum"
  protocol = "spectra_v2"
  asset    = asset.usdc_arb
  amount   = local.sweep_plan.allocations.spectra_v2_pt
}

update "compound_uniswap_v3_clmm" {
  when             = local.sweep_plan.execute && local.sweep_plan.allocations.uniswap_v3_clmm > units("0", asset.usdc_arb)
  position         = position.univ3_clmm_pos.nft.clmm
  chain            = "arbitrum"
  tick_lower       = tick(-10)
  tick_upper       = tick(10)
  max_slippage_bps = bps(15)
  collect_fees     = true
  compound         = true
}

# === Evaluated Arbitrum Regime, Maturity Floor & Compound Sweep Outputs ===

output "effective_regime" {
  value       = local.effective_regime
  description = "Active portfolio allocation regime (`conservative`, `balanced`, or `yield_max`)"
}

output "regime_recognized" {
  value       = local.regime_recognized
  description = "Whether `input.regime` matched a supported profile (unrecognized strings fall back to `balanced`)"
}

output "total_capital_usdc" {
  value       = input.total_capital_usdc
  description = "Total input Arbitrum native USDC capital"
}

output "effective_curve_weight_bps" {
  value       = local.effective_curve_weight_bps
  description = "Effective Curve StableSwap-NG weight (bps; absorbs Spectra weight if maturity < floor)"
}

output "effective_balancer_weight_bps" {
  value       = local.effective_balancer_weight_bps
  description = "Effective Arbitrum Balancer v2 weight (bps)"
}

output "effective_spectra_weight_bps" {
  value       = local.effective_spectra_weight_bps
  description = "Effective Spectra v2 PT-USDC weight (bps; 0 when maturity < `spectra_min_maturity_days`)"
}

output "effective_univ3_weight_bps" {
  value       = local.effective_univ3_weight_bps
  description = "Effective Arbitrum Uniswap v3 CLMM weight (bps)"
}

output "effective_weight_sum_bps" {
  value       = local.effective_weight_sum_bps
  description = "Verified sum of effective regime weights (strictly equal to `10000` bps)"
}

output "curve_alloc_usdc" {
  value       = local.curve_alloc_usdc
  description = "Exact USDC allocated to Arbitrum Curve StableSwap-NG (absorbs 0..3 wei rounding remainder)"
}

output "balancer_alloc_usdc" {
  value       = local.balancer_alloc_usdc
  description = "Exact USDC allocated to Arbitrum Balancer v2 Singleton Vault"
}

output "spectra_alloc_usdc" {
  value       = local.spectra_alloc_usdc
  description = "Exact USDC allocated to Arbitrum Spectra v2 fixed-rate PT-USDC (0 if deferred)"
}

output "univ3_alloc_usdc" {
  value       = local.univ3_alloc_usdc
  description = "Exact USDC allocated to Arbitrum Uniswap v3 CLMM USDC-USDT"
}

output "allocation_sum_usdc" {
  value       = local.allocation_sum_usdc
  description = "Verified dust-free integer sum across all 4 Arbitrum sleeves (`== total_capital_usdc`)"
}

output "spectra_maturity_ok" {
  value       = local.spectra_maturity_ok
  description = "Whether `spectra_days_to_maturity >= spectra_min_maturity_days` permits PT entry"
}

output "spectra_implied_fixed_apy_bps" {
  value       = local.spectra_implied_fixed_apy_bps
  description = "Annualized implied fixed APY (bps) of Spectra v2 PT-USDC from entry discount & maturity"
}

output "univ3_optimal_compounds_per_year" {
  value       = local.univ3_opt.optimal_compounds_per_year
  description = "Optimal annual harvest/compound cadence for the Arbitrum Uniswap v3 CLMM sleeve"
}

output "univ3_net_apy_bps" {
  value       = local.univ3_net_apy_bps
  description = "Optimal net APY (bps) of the Arbitrum Uniswap v3 CLMM sleeve after swap fee & gas"
}

output "blended_portfolio_net_apy_bps" {
  value       = local.blended_portfolio_net_apy_bps
  description = "Weighted blended net APY (bps) across all 4 active Arbitrum sleeves"
}

output "projected_annual_yield_usdc" {
  value       = local.projected_annual_yield_usdc
  description = "Projected 1-year net Arbitrum portfolio income in USDC (floor-rounded integer units)"
}

output "sweep_execute" {
  value       = local.sweep_plan.execute
  description = "Whether `reward_pool_usdc` clears `min_economic_leg` for profitable compounding"
}

output "sweep_min_economic_leg" {
  value       = local.sweep_plan.min_economic_leg
  description = "Minimum economic leg size `ceil(marginal_deposit_gas * 10_000 / max_fee_drag_bps)`"
}

output "sweep_selected_count" {
  value       = local.sweep_plan.selected_count
  description = "Number of recipient Arbitrum sleeves funded in this sweep (bounded by `max_compound_legs`)"
}

output "sweep_skipped_dust_count" {
  value       = local.sweep_plan.skipped_dust_count
  description = "Number of overweight, deferred, or sub-dust sleeves skipped to eliminate gas waste"
}

output "sweep_total_allocated" {
  value       = local.sweep_plan.total_allocated
  description = "Total harvested rewards deployed across selected Arbitrum sleeves"
}

output "sweep_unallocated_dust" {
  value       = local.sweep_plan.unallocated_dust
  description = "Retained sub-dust rewards deferred to the next Arbitrum harvest window"
}

output "sweep_conservation_sum_usdc" {
  value       = local.sweep_conservation_sum_usdc
  description = "Verified sweep conservation (`total_allocated + unallocated_dust == reward_pool_usdc`)"
}

output "sweep_drift_before_bps" {
  value       = local.sweep_plan.max_drift_before_bps
  description = "Maximum absolute sleeve weight drift before applying the harvest sweep (bps)"
}

output "sweep_drift_after_bps" {
  value       = local.sweep_plan.max_drift_after_bps
  description = "Maximum absolute sleeve weight drift after applying the harvest sweep (bps)"
}

output "sweep_allocations" {
  value       = local.sweep_plan.allocations
  description = "Per-sleeve exact integer reward routing map across all 4 Arbitrum sleeves"
}

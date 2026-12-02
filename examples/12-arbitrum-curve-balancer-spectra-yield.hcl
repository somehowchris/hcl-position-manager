# Example 12 — Arbitrum One Multi-DEX + Fixed-Rate Yield Portfolio
#
# Multi-protocol Arbitrum One stablecoin yield strategy combining 4 pinned ADR-025 modules
# with live RPC-verified Arbitrum One venues (verified via `cast` at Arbitrum block 529305194):
#   - `protocols/curve_ng/protocol.hcl` (`curve_stableswap_ng`): Curve StableSwap-NG native
#     USDC/USDT pool `0x49b720F1Aab26260BEAec93A7BeB5BF2925b2A8F` (`USDCUSDT0`, 18 dec,
#     `coins(0) = native USDC`, `coins(1) = USDT`, deployed by StableSwap-NG Factory
#     `0x9AF14D26075f142eb3F292D5065EB3faa646167b`)
#   - `protocols/catalog.hcl` (`balancer_v2`): Arbitrum Balancer v2 ComposableStablePool
#     `Balancer Stable 4pool` BPT `0x423A1323c871aBC9d89EB06855bF5347048Fc4A5` (`4POOL-BPT`,
#     18 dec, `poolId = 0x423a1323c871abc9d89eb06855bf5347048fc4a5000000000000000000000496`,
#     tokens via Vault `0xBA12222222228d8Ba445958a75a0704d566BF2C8`: `[4POOL-BPT, USDC, DAI, USDT, USDC.e]`)
#   - `protocols/spectra_v2/protocol.hcl` (`spectra_v2`): Arbitrum Spectra v2 Principal Token
#     `0xB6be93135B096823B08Dfc6bF158541067c0eFD4` (`PT-oLP(USDC)-2026/07/30`, 6 dec,
#     `underlying() = native USDC`, `maturity() = 1785369611`, registered as `PT[28]` on
#     canonical Spectra Registry `0x786Da12e9836a9ff9b7d92e8bac1C849e2ACe378`; defaults model
#     a 90-day pre-maturity snapshot; pass `--var spectra_days_to_maturity=0` after maturity
#     or rotate to a freshly deployed PT series)
#   - `protocols/uniswap_v3/protocol.hcl` (`uniswap_v3`): Arbitrum NonfungiblePositionManager
#     `0xC36442b4a4522E871399CD717aBDD847Ab11FE88` (`UNI-V3-POS`, ERC-721) targeting native
#     USDC/USDT 1-bp pool `0xbE3aD6a5669Dc0B8b12FeBC03608860C31E2eef6` (`slot0.tick = 8`)
#
# Dynamic Regime Weight Profiles (`--var regime=conservative|balanced|yield_max`, sum == 10000 bps):
#   - `conservative`: 45% Curve NG | 15% Balancer v2 | 35% Spectra PT |  5% Uniswap v3 CLMM
#   - `balanced`*:    30% Curve NG | 20% Balancer v2 | 30% Spectra PT | 20% Uniswap v3 CLMM (*default)
#   - `yield_max`:    15% Curve NG | 25% Balancer v2 | 25% Spectra PT | 35% Uniswap v3 CLMM
#
# Demonstrates:
#   - Regime-driven weight switching preserving exact dust-free U256 integer conservation
#     (`curve + balancer + spectra + univ3 == total_capital_usdc` for EVERY input & regime)
#   - Strict Spectra v2 maturity & quote gate (`spectra_days_to_maturity > 0`,
#     `spectra_days_to_maturity >= spectra_min_maturity_days`, and `0 < pt_discount_bps < 10000`):
#     computes exact zero-float linear simple annualized fixed APR (`spectra_implied_fixed_apr_bps`);
#     when maturity or discount quote fails validation, automatically defers BOTH Spectra PT
#     entry AND sweep allocation (`0 bps`) and re-routes target weight to Curve StableSwap-NG
#   - Dynamic `optimal_compound_cadence(...)` on the Uniswap v3 Arbitrum CLMM sleeve
#   - Generalized `plan_compound_sweep(...)` routing pre-settled `reward_pool_usdc` across all
#     4 Arbitrum sleeves with strict 1:1 funding actions (including funded 50/50 USDC+USDT
#     swap+deposit for Uniswap v3 CLMM) so `sweep_funded_total_usdc == sweep_total_allocated`
#
# Try live CLI overrides:
#   hpm check --strict examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var regime=conservative
#   hpm check --strict examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var regime=yield_max --var total_capital_usdc=33333.33
#   hpm plan examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var spectra_days_to_maturity=12
#   hpm plan examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var spectra_days_to_maturity=0 --var spectra_min_maturity_days=0
#   hpm check --strict examples/12-arbitrum-curve-balancer-spectra-yield.hcl --var spectra_pt_discount_bps=10000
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

# === Live RPC-Verified Arbitrum One Assets (Verified at Arbitrum Block 529305194) ===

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

# Verified Arbitrum Curve StableSwap-NG pool ("Strategic USD Reserves", `USDCUSDT0`, 18 dec).
# Deployed by Curve StableSwap-NG Factory `0x9AF14D26075f142eb3F292D5065EB3faa646167b`:
# `coins(0) = 0xaf88d065e77c8cC2239327C5EDb3A432268e5831` (native USDC),
# `coins(1) = 0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9` (USDT).
asset "curve_ng_usdc_usdt_lp_arb" {
  chain            = "arbitrum"
  address          = "0x49b720F1Aab26260BEAec93A7BeB5BF2925b2A8F"
  decimals         = 18
  symbol           = "USDCUSDT0"
  receipt_standard = "erc20"
}

# Verified Arbitrum Balancer v2 ComposableStablePool BPT ("Balancer Stable 4pool", `4POOL-BPT`, 18 dec).
# `getPoolId() = 0x423a1323c871abc9d89eb06855bf5347048fc4a5000000000000000000000496`.
# `Vault (0xBA12222222228d8Ba445958a75a0704d566BF2C8).getPoolTokens(poolId)` includes native USDC
# (`0xaf88...5831`), DAI, USDT, and USDC.e alongside the composable BPT token.
asset "balancer_4pool_bpt_arb" {
  chain            = "arbitrum"
  address          = "0x423A1323c871aBC9d89EB06855bF5347048Fc4A5"
  decimals         = 18
  symbol           = "4POOL-BPT"
  receipt_standard = "erc20"
}

# Verified Arbitrum Spectra v2 Principal Token (`PT-oLP(USDC)-2026/07/30`, 6 dec).
# Registered as `PT[28]` on Spectra Arbitrum Registry `0x786Da12e9836a9ff9b7d92e8bac1C849e2ACe378`
# with `underlying() = 0xaf88d065e77c8cC2239327C5EDb3A432268e5831` (native USDC) and `maturity() = 1785369611`.
asset "spectra_pt_usdc_arb" {
  chain            = "arbitrum"
  address          = "0xB6be93135B096823B08Dfc6bF158541067c0eFD4"
  decimals         = 6
  symbol           = "PT-oLP(USDC)-2026/07/30"
  receipt_standard = "erc20"
}

# Verified Arbitrum Uniswap v3 NonfungiblePositionManager (`UNI-V3-POS`, ERC-721).
# Targets native USDC/USDT 1-bp pool `0xbE3aD6a5669Dc0B8b12FeBC03608860C31E2eef6` (`slot0.tick = 8`).
asset "univ3_nfpm_arb" {
  chain            = "arbitrum"
  address          = "0xC36442b4a4522E871399CD717aBDD847Ab11FE88"
  decimals         = 0
  symbol           = "UNI-V3-POS"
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
  description = "Remaining days until Spectra v2 PT maturity (must be > 0 and >= `spectra_min_maturity_days`; default 90 models pre-maturity snapshot)"
}

input "spectra_min_maturity_days" {
  type        = "uint256"
  default     = 30
  description = "Minimum remaining maturity floor (days) required to enter or sweep into Spectra PT"
}

input "spectra_pt_discount_bps" {
  type        = "bps"
  default     = bps(225)
  description = "PT discount below 1.00 USDC par at entry in bps; strictly requires 0 < discount < 10000 (225 = buying PT at 0.9775 USDC)"
}

# Yield & Arbitrum Gas Inputs
input "curve_net_apy_bps" {
  type        = "bps"
  default     = bps(540)
  description = "Expected net APY of Arbitrum Curve StableSwap-NG `USDCUSDT0` pool (540 = 5.40%)"
}

input "balancer_net_apy_bps" {
  type        = "bps"
  default     = bps(710)
  description = "Expected net APY of Arbitrum Balancer v2 `4POOL-BPT` ComposableStablePool (710 = 7.10%)"
}

input "univ3_gross_apr_bps" {
  type        = "bps"
  default     = bps(1380)
  description = "Gross swap fee APR of Arbitrum Uniswap v3 tight native USDC-USDT CLMM range (1380 = 13.80%)"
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
# `reward_pool_usdc` represents already-harvested, pre-settled Arbitrum native USDC available
# in the funding wallet; every allocated dollar maps 1:1 to a concrete venue funding action.

input "compound_mode" {
  type        = "string"
  default     = "underweight_rebalance"
  description = "Cross-protocol sweep routing mode: underweight_rebalance | proportional | highest_apy | per_position"
}

input "reward_pool_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("600", asset.usdc_arb)
  description = "Pre-settled Arbitrum native USDC reward balance ready to fund selected recipient sleeves"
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
  description = "Current live valuation of the Arbitrum Curve StableSwap-NG `USDCUSDT0` sleeve"
}

input "balancer_current_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("49700", asset.usdc_arb)
  description = "Current live valuation of the Arbitrum Balancer v2 `4POOL-BPT` sleeve"
}

input "spectra_current_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("74900", asset.usdc_arb)
  description = "Current live valuation of the Arbitrum Spectra v2 PT sleeve"
}

input "univ3_current_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("50100", asset.usdc_arb)
  description = "Current live valuation of the Arbitrum Uniswap v3 CLMM sleeve"
}

locals {
  # === Verified Venue Identifiers ===
  curve_ng_pool_address   = address("0x49b720F1Aab26260BEAec93A7BeB5BF2925b2A8F")
  balancer_vault_address  = address("0xBA12222222228d8Ba445958a75a0704d566BF2C8")
  balancer_4pool_bpt_addr = address("0x423A1323c871aBC9d89EB06855bF5347048Fc4A5")
  balancer_4pool_id       = bytes32("0x423a1323c871abc9d89eb06855bf5347048fc4a5000000000000000000000496")
  spectra_pt_address      = address("0xB6be93135B096823B08Dfc6bF158541067c0eFD4")
  spectra_pt_maturity     = 1785369611
  univ3_usdc_usdt_pool    = address("0xbE3aD6a5669Dc0B8b12FeBC03608860C31E2eef6")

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

  # === Strict Spectra v2 PT Maturity & Quote Gate + Simple Annualized Fixed APR ===
  # Strictly requires `days_to_maturity > 0`, `days_to_maturity >= min_maturity_days`,
  # and a strictly valid discount quote `0 < pt_discount_bps < 10000` (rejects expired
  # series, zero-discount par, and 100%-discount degenerate quotes).
  spectra_maturity_ok = input.spectra_days_to_maturity > 0 && input.spectra_days_to_maturity >= input.spectra_min_maturity_days
  spectra_quote_ok    = input.spectra_pt_discount_bps > bps(0) && input.spectra_pt_discount_bps < bps(10000)
  spectra_eligible    = local.spectra_maturity_ok && local.spectra_quote_ok

  pt_discount_u256 = apply_bps_down(10000, input.spectra_pt_discount_bps)
  pt_price_bps     = local.pt_discount_u256 < 10000 ? sub(10000, local.pt_discount_u256) : 1
  # Exact linear simple annualized fixed APR (NOT compounded APY):
  #   APR_bps = floor(discount / (1 - discount) * 365 / days_to_maturity)
  spectra_implied_fixed_apr_bps = (
    local.spectra_eligible
    ? mul_div_down(local.pt_discount_u256, 3650000, local.pt_price_bps * input.spectra_days_to_maturity)
    : 0
  )

  # When maturity or discount quote fails validation, defer Spectra PT (`0 bps`) and redirect
  # its weight to the liquid Curve StableSwap-NG anchor so 100% of capital remains conserved.
  effective_spectra_weight_bps  = local.spectra_eligible ? local.base_spectra_weight_bps : 0
  effective_curve_weight_bps    = local.spectra_eligible ? local.base_curve_weight_bps : add(local.base_curve_weight_bps, local.base_spectra_weight_bps)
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

  # Dust-free 50/50 integer USDC + USDT pair splits for Curve StableSwap-NG and Uniswap v3 CLMM.
  curve_usdc_half     = mul_div_down(local.curve_alloc_usdc, 1, 2)
  curve_usdt_leg_in   = sub(local.curve_alloc_usdc, local.curve_usdc_half)
  univ3_usdc_half     = mul_div_down(local.univ3_alloc_usdc, 1, 2)
  univ3_usdt_leg_in   = sub(local.univ3_alloc_usdc, local.univ3_usdc_half)
  should_deploy_curve = local.curve_usdc_half > units("0", asset.usdc_arb) && local.curve_usdt_leg_in > units("0", asset.usdc_arb)
  should_deploy_bal   = local.balancer_alloc_usdc > units("0", asset.usdc_arb)
  should_deploy_spec  = local.spectra_eligible && local.spectra_alloc_usdc > units("0", asset.usdc_arb)
  should_deploy_univ3 = local.univ3_usdc_half > units("0", asset.usdc_arb) && local.univ3_usdt_leg_in > units("0", asset.usdc_arb)

  # Actual funded deployed amounts (excluding any sub-2-micro-USDC non-executable LP dust).
  funded_curve_usdc    = local.should_deploy_curve ? local.curve_alloc_usdc : units("0", asset.usdc_arb)
  funded_balancer_usdc = local.should_deploy_bal ? local.balancer_alloc_usdc : units("0", asset.usdc_arb)
  funded_spectra_usdc  = local.should_deploy_spec ? local.spectra_alloc_usdc : units("0", asset.usdc_arb)
  funded_univ3_usdc    = local.should_deploy_univ3 ? local.univ3_alloc_usdc : units("0", asset.usdc_arb)
  funded_total_usdc    = add(add(local.funded_curve_usdc, local.funded_balancer_usdc), add(local.funded_spectra_usdc, local.funded_univ3_usdc))

  # === Dynamic Zero-Float Optimal Compounding Cadence on Arbitrum Uniswap v3 CLMM ===
  univ3_opt = optimal_compound_cadence(
    local.funded_univ3_usdc,
    input.univ3_gross_apr_bps,
    input.univ3_swap_fee_bps,
    input.arb_gas_cost_usdc
  )
  univ3_net_apy_bps = local.should_deploy_univ3 ? local.univ3_opt.optimal_net_apy_bps : 0

  # === Weighted Blended Portfolio Rate from Actual Funded Capital (0 bps when 0 deployed) ===
  curve_apy_u256    = apply_bps_down(10000, input.curve_net_apy_bps)
  balancer_apy_u256 = apply_bps_down(10000, input.balancer_net_apy_bps)
  spectra_rate_u256 = local.spectra_eligible ? local.spectra_implied_fixed_apr_bps : 0

  # Exact zero-float numerator = sum(funded_sleeve_usdc * sleeve_rate_bps).
  weighted_rate_num_usdc = add(
    add(
      mul_div_down(local.funded_curve_usdc, local.curve_apy_u256, 1),
      mul_div_down(local.funded_balancer_usdc, local.balancer_apy_u256, 1)
    ),
    add(
      mul_div_down(local.funded_spectra_usdc, local.spectra_rate_u256, 1),
      mul_div_down(local.funded_univ3_usdc, local.univ3_net_apy_bps, 1)
    )
  )

  # Exact 16-bit integer floor division `floor(weighted_rate_num_usdc / total_capital_usdc)` (0..65535 bps).
  has_capital = input.total_capital_usdc > units("0", asset.usdc_arb)
  br_15       = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, 32768, 1) ? 32768 : 0
  br_14       = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_15 + 16384, 1) ? local.br_15 + 16384 : local.br_15
  br_13       = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_14 + 8192, 1) ? local.br_14 + 8192 : local.br_14
  br_12       = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_13 + 4096, 1) ? local.br_13 + 4096 : local.br_13
  br_11       = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_12 + 2048, 1) ? local.br_12 + 2048 : local.br_12
  br_10       = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_11 + 1024, 1) ? local.br_11 + 1024 : local.br_11
  br_9        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_10 + 512, 1) ? local.br_10 + 512 : local.br_10
  br_8        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_9 + 256, 1) ? local.br_9 + 256 : local.br_9
  br_7        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_8 + 128, 1) ? local.br_8 + 128 : local.br_8
  br_6        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_7 + 64, 1) ? local.br_7 + 64 : local.br_7
  br_5        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_6 + 32, 1) ? local.br_6 + 32 : local.br_6
  br_4        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_5 + 16, 1) ? local.br_5 + 16 : local.br_5
  br_3        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_4 + 8, 1) ? local.br_4 + 8 : local.br_4
  br_2        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_3 + 4, 1) ? local.br_3 + 4 : local.br_3
  br_1        = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_2 + 2, 1) ? local.br_2 + 2 : local.br_2
  blended_portfolio_net_apy_bps = local.has_capital && local.weighted_rate_num_usdc >= mul_div_down(input.total_capital_usdc, local.br_1 + 1, 1) ? local.br_1 + 1 : local.br_1
  projected_annual_yield_usdc   = mul_div_down(local.weighted_rate_num_usdc, 1, 10000)

  # === Generalized 4-Sleeve Arbitrum Compound Sweep with Gas-Drag Gating ===
  # Caps track the active regime and zero out Spectra PT whenever `spectra_eligible == false`
  # (maturity <= 0, maturity < floor, or invalid discount quote <= 0 / >= 10000 bps).
  curve_cap_bps    = min(add(local.effective_curve_weight_bps, 1000), 10000)
  balancer_cap_bps = min(add(local.effective_balancer_weight_bps, 1000), 10000)
  spectra_cap_bps  = local.spectra_eligible ? min(add(local.effective_spectra_weight_bps, 1000), 10000) : 0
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
        net_apy_bps       = local.spectra_rate_u256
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

  # Exact 1:1 sweep funding amounts per sleeve (every allocated dollar maps to a concrete deposit).
  sweep_curve_usdc    = local.sweep_plan.execute ? local.sweep_plan.allocations.curve_stableswap_ng : units("0", asset.usdc_arb)
  sweep_balancer_usdc = local.sweep_plan.execute ? local.sweep_plan.allocations.balancer_v2 : units("0", asset.usdc_arb)
  sweep_spectra_usdc  = local.spectra_eligible && local.sweep_plan.execute ? local.sweep_plan.allocations.spectra_v2_pt : units("0", asset.usdc_arb)
  sweep_univ3_usdc    = local.sweep_plan.execute ? local.sweep_plan.allocations.uniswap_v3_clmm : units("0", asset.usdc_arb)

  # Dust-free 50/50 integer USDC + USDT pair funding for Uniswap v3 CLMM sweep deposits.
  sweep_univ3_usdc_half    = mul_div_down(local.sweep_univ3_usdc, 1, 2)
  sweep_univ3_usdt_leg_in  = sub(local.sweep_univ3_usdc, local.sweep_univ3_usdc_half)
  should_sweep_univ3_pair  = local.sweep_univ3_usdc_half > units("0", asset.usdc_arb) && local.sweep_univ3_usdt_leg_in > units("0", asset.usdc_arb)
  should_sweep_univ3_1wei  = !local.should_sweep_univ3_pair && local.sweep_univ3_usdc > units("0", asset.usdc_arb)

  sweep_funded_total_usdc = add(
    add(local.sweep_curve_usdc, local.sweep_balancer_usdc),
    add(local.sweep_spectra_usdc, local.sweep_univ3_usdc)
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
    lp_asset      = asset.curve_ng_usdc_usdt_lp_arb
    base_currency = asset.usdc_arb
  }
}

position "balancer_v2_pos" {
  parent           = position.arb_usdc_root
  chain            = "arbitrum"
  protocol         = "balancer_v2"
  receipt_standard = "erc20"
  receipt_asset    = asset.balancer_4pool_bpt_arb
  pool_address     = local.balancer_4pool_bpt_addr
  base_currency    = asset.usdc_arb
  layer_kind       = "composable_stable_lp"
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
  when     = local.should_deploy_bal
  position = position.balancer_v2_pos
  chain    = "arbitrum"
  protocol = "balancer_v2"
  asset    = asset.usdc_arb
  amount   = local.balancer_alloc_usdc
}

# Spectra v2 fixed-rate PT entry is strictly gated by `spectra_eligible`
# (`days_to_maturity > 0 && days_to_maturity >= min_maturity_days && 0 < pt_discount_bps < 10000`).
deposit "deploy_spectra_v2_pt" {
  when     = local.should_deploy_spec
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

# === Pre-Settled USDC Auto-Compound Sweep (Strict 1:1 Funded Actions Across All 4 Sleeves) ===
# Every dollar in `sweep_plan.total_allocated` is wired directly into a concrete deposit/swap+deposit
# consuming the exact `sweep_plan.allocations.<id>` amount. Raw governance-token claims are
# intentionally excluded so no unwired reward tokens appear alongside pre-settled USDC deployment.

deposit "sweep_into_curve_ng" {
  when     = local.sweep_curve_usdc > units("0", asset.usdc_arb)
  position = position.curve_ng_pos.lp.stableswap
  chain    = "arbitrum"
  protocol = "curve_stableswap_ng"
  asset    = asset.usdc_arb
  amount   = local.sweep_curve_usdc
}

deposit "sweep_into_balancer_v2" {
  when     = local.sweep_balancer_usdc > units("0", asset.usdc_arb)
  position = position.balancer_v2_pos
  chain    = "arbitrum"
  protocol = "balancer_v2"
  asset    = asset.usdc_arb
  amount   = local.sweep_balancer_usdc
}

deposit "sweep_into_spectra_v2_pt" {
  when     = local.sweep_spectra_usdc > units("0", asset.usdc_arb)
  position = position.spectra_pt_pos.pt.pt
  chain    = "arbitrum"
  protocol = "spectra_v2"
  asset    = asset.usdc_arb
  amount   = local.sweep_spectra_usdc
}

swap "sweep_fund_univ3_usdt_leg" {
  when             = local.should_sweep_univ3_pair
  chain            = "arbitrum"
  asset_in         = asset.usdc_arb
  asset_out        = asset.usdt_arb
  amount_in        = local.sweep_univ3_usdt_leg_in
  max_slippage_bps = bps(10)
  gas_aware        = true
}

deposit "sweep_into_uniswap_v3_clmm" {
  when     = local.should_sweep_univ3_pair
  position = position.univ3_clmm_pos.nft.clmm
  chain    = "arbitrum"
  protocol = "uniswap_v3"
  assets = {
    (asset.usdc_arb) = local.sweep_univ3_usdc_half
    (asset.usdt_arb) = swap.sweep_fund_univ3_usdt_leg.outputs.amount_out
  }
}

deposit "sweep_into_uniswap_v3_clmm_single" {
  when     = local.should_sweep_univ3_1wei
  position = position.univ3_clmm_pos.nft.clmm
  chain    = "arbitrum"
  protocol = "uniswap_v3"
  asset    = asset.usdc_arb
  amount   = local.sweep_univ3_usdc
}

# === Evaluated Arbitrum Regime, Venue Registry, Maturity Floor & Compound Sweep Outputs ===

output "verified_arbitrum_venues" {
  value = {
    curve_ng_pool      = local.curve_ng_pool_address
    balancer_v2_vault  = local.balancer_vault_address
    balancer_4pool_bpt = local.balancer_4pool_bpt_addr
    balancer_4pool_id  = local.balancer_4pool_id
    spectra_pt_token   = local.spectra_pt_address
    spectra_maturity   = local.spectra_pt_maturity
    univ3_usdc_usdt    = local.univ3_usdc_usdt_pool
  }
  description = "Live RPC-verified Arbitrum One pool, BPT, and Principal Token addresses (Arbitrum block 529305194)"
}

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
  description = "Effective Curve StableSwap-NG weight (bps; absorbs Spectra weight when Spectra is ineligible)"
}

output "effective_balancer_weight_bps" {
  value       = local.effective_balancer_weight_bps
  description = "Effective Arbitrum Balancer v2 `4POOL-BPT` weight (bps)"
}

output "effective_spectra_weight_bps" {
  value       = local.effective_spectra_weight_bps
  description = "Effective Spectra v2 PT weight (bps; 0 when maturity or discount quote fails validation)"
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
  description = "Exact USDC allocated to Arbitrum Curve StableSwap-NG `USDCUSDT0` (absorbs 0..3 wei rounding remainder)"
}

output "balancer_alloc_usdc" {
  value       = local.balancer_alloc_usdc
  description = "Exact USDC allocated to Arbitrum Balancer v2 `4POOL-BPT`"
}

output "spectra_alloc_usdc" {
  value       = local.spectra_alloc_usdc
  description = "Exact USDC allocated to Arbitrum Spectra v2 PT (0 if maturity or quote ineligible)"
}

output "univ3_alloc_usdc" {
  value       = local.univ3_alloc_usdc
  description = "Exact USDC allocated to Arbitrum Uniswap v3 CLMM native USDC-USDT"
}

output "allocation_sum_usdc" {
  value       = local.allocation_sum_usdc
  description = "Verified dust-free integer sum across all 4 Arbitrum sleeves (`== total_capital_usdc`)"
}

output "funded_total_usdc" {
  value       = local.funded_total_usdc
  description = "Total initial USDC actually deployed into concrete venue actions"
}

output "spectra_maturity_ok" {
  value       = local.spectra_maturity_ok
  description = "Whether `spectra_days_to_maturity > 0 && spectra_days_to_maturity >= spectra_min_maturity_days`"
}

output "spectra_quote_ok" {
  value       = local.spectra_quote_ok
  description = "Whether `0 < spectra_pt_discount_bps < 10000` is a valid non-degenerate PT quote"
}

output "spectra_eligible" {
  value       = local.spectra_eligible
  description = "Combined Spectra v2 PT eligibility gate (`spectra_maturity_ok && spectra_quote_ok`) governing both entry and sweep"
}

output "spectra_implied_fixed_apr_bps" {
  value       = local.spectra_implied_fixed_apr_bps
  description = "Linear simple annualized implied fixed APR (bps, NOT compounded APY) of Spectra v2 PT from entry discount & maturity"
}

output "univ3_optimal_compounds_per_year" {
  value       = local.should_deploy_univ3 ? local.univ3_opt.optimal_compounds_per_year : 0
  description = "Optimal annual harvest/compound cadence for the Arbitrum Uniswap v3 CLMM sleeve"
}

output "univ3_net_apy_bps" {
  value       = local.univ3_net_apy_bps
  description = "Optimal net APY (bps) of the Arbitrum Uniswap v3 CLMM sleeve after swap fee & gas"
}

output "blended_portfolio_net_apy_bps" {
  value       = local.blended_portfolio_net_apy_bps
  description = "Funded-capital weighted blended net yield rate (bps) across active Arbitrum sleeves (0 when 0 deployed)"
}

output "projected_annual_yield_usdc" {
  value       = local.projected_annual_yield_usdc
  description = "Projected 1-year net Arbitrum portfolio income in USDC from funded capital (floor-rounded integer units)"
}

output "sweep_execute" {
  value       = local.sweep_plan.execute
  description = "Whether pre-settled `reward_pool_usdc` clears `min_economic_leg` for profitable compounding"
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
  description = "Number of overweight, ineligible, or sub-dust sleeves skipped to eliminate gas waste"
}

output "sweep_total_allocated" {
  value       = local.sweep_plan.total_allocated
  description = "Total pre-settled USDC rewards allocated across selected Arbitrum sleeves"
}

output "sweep_funded_total_usdc" {
  value       = local.sweep_funded_total_usdc
  description = "Exact sum of concrete sweep deposit/swap+deposit funding actions (`== sweep_total_allocated`)"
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

# Example 14 — Ethereum Mainnet BTC+ETH Delta-Hedged Uniswap v4 Institutional Desk
#
# Non-stablecoin BTC+ETH yield desk on Ethereum Mainnet combining 4 pinned ADR-025
# protocol modules (`uniswap_v4`, `aave_v3`, `lido`, `morpho_blue`):
#   - Stakes ETH collateral via Lido (`wstETH`) and supplies diversified `wstETH` + `WBTC`
#     collateral into Aave v3 (`aEthwstETH`, `aEthWBTC`) plus an isolated WBTC reserve on
#     Morpho Blue (`0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb`)
#   - Opens a strictly bounded WETH delta-hedge borrow on Aave v3 (`borrow = "permitted"`,
#     `borrow_cap = 40 WETH`, tight health corridor `target_bps = 20000` [2.00x],
#     `tolerance_bps = 1000`, `intermediate_floor_bps = 16500` [1.65x])
#   - Deploys `WBTC/WETH` concentrated liquidity on Uniswap v4 Singleton PoolManager
#     (ERC-6909 claims, canonical Mainnet tick band `262260..265260` around 28.5 ETH/WBTC)
#   - Computes exact zero-float `isqrt`-based full-range & concentrated IL sensitivity
#     buffers, carry spread (safe under borrow carry inversion), liquidation headroom,
#     and risk-adjusted net desk APY
#   - Conditional `when` deleverage/repay guard: when `observed_health_bps < 16500`, halts
#     new borrowing/LP expansion, unwinds Uniswap v4 liquidity, and repays the exact
#     `mul_div_up` WETH amount needed to restore health factor strictly `>= 2.00x`
#
# Try live CLI overrides:
#   # Normal healthy deployment:
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl
#   # Non-round capital conservation check:
#   hpm check --strict examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var weth_capital=33.333333 --var wbtc_capital_sats=123456789
#   # Borrow carry inversion stress test (WETH borrow rate spikes above wstETH + LP carry):
#   hpm check --strict examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var weth_borrow_apr_bps=900
#   # Emergency deleverage floor breach (`observed_health_bps = 15000 < 16500`):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var observed_health_bps=15000

workspace "example_14_mainnet_wbtc_eth_uniswap_v4_delta_hedged" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.weth_eth
  owner           = "0x1111111111111111111111111111111111111111"
}

# === Pinned ADR-025 Protocol Modules (Exact SHA-256 Digests from protocols/manifest.toml) ===

module "uniswap_v4" {
  source  = "protocols/uniswap_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:574dd5d3a7d8c8b143172314bce86aff0046171cd1a5213c65ac6fb06fd36dbe"
}

module "aave_v3" {
  source  = "protocols/aave_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:55c839083f70354f35f9b9eaccbc2b40c23ff41a515f7403392e390d4d3d7032"
}

module "lido" {
  source  = "protocols/lido/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:5d15329c8574137dfa2562ebeb664a3298b102ad42207d02bc5c13c0820c2e19"
}

module "morpho_blue" {
  source  = "protocols/morpho_blue/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:72e75a6a188a4387e767a9341cdc261372336ca91650bae6f05f56ad74991666"
}

# === Canonical Ethereum Mainnet Assets ===

asset "weth_eth" {
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}

asset "wsteth_eth" {
  chain            = "mainnet"
  address          = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"
  decimals         = 18
  symbol           = "wstETH"
  receipt_standard = "erc20"
}

asset "wbtc_eth" {
  chain    = "mainnet"
  address  = "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"
  decimals = 8
  symbol   = "WBTC"
}

asset "aeth_wsteth" {
  chain            = "mainnet"
  address          = "0x0B925eD163218f6662a35e0f0371Ac234f9E9371"
  decimals         = 18
  symbol           = "aEthwstETH"
  receipt_standard = "rebasing"
}

asset "aeth_wbtc" {
  chain            = "mainnet"
  address          = "0x5Ee5bf7ae06D1Be5997A1A72006FE6C607eC6DE8"
  decimals         = 8
  symbol           = "aEthWBTC"
  receipt_standard = "rebasing"
}

asset "morpho_blue_wbtc_pos" {
  chain            = "mainnet"
  address          = "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb"
  decimals         = 8
  symbol           = "mBlueWBTC"
  receipt_standard = "erc20"
}

asset "univ4_claims_eth" {
  chain            = "mainnet"
  address          = "0x000000000004444c5dc75cB358380D2e3dE08A90"
  decimals         = 18
  symbol           = "UNI-V4-6909"
  receipt_standard = "erc6909"
}

# === Tight Institutional Hedge Risk Mandate ===
# Explicitly permits bounded WETH borrowing (`borrow = "permitted"`, `borrow_cap = 40 WETH`)
# within a strict 2.00x ± 0.10x health corridor and hard 1.65x intermediate deleverage floor.

risk_mandate "btc_eth_delta_hedged_mandate" {
  chains             = ["mainnet"]
  protocols          = ["uniswap_v4", "aave_v3", "lido", "morpho_blue"]
  max_slippage_bps   = bps(30)
  max_drain_bps      = bps(75)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 20000
    tolerance_bps          = 1000
    intermediate_floor_bps = 16500
    borrow                 = "permitted"
    borrow_cap             = units("40", asset.weth_eth)
  }
}

# === Desk Capital, Oracle Ratio & Sleeve Split Inputs ===

input "weth_capital" {
  type        = "quantity<asset.weth_eth>"
  default     = units("60", asset.weth_eth)
  description = "Total WETH capital allocated to the Ethereum Mainnet BTC+ETH desk"
}

input "eth_gas_reserve_weth" {
  type        = "quantity<asset.weth_eth>"
  default     = units("0.5", asset.weth_eth)
  description = "Mandatory Mainnet ETH/WETH gas and rebalancing reserve retained in wallet"
}

input "wbtc_capital_sats" {
  type        = "uint256"
  default     = 150000000
  description = "Total WBTC capital in exact 8-decimal satoshis (150000000 = 1.50000000 WBTC)"
}

input "btc_eth_price_e4" {
  type        = "uint256"
  default     = 285000
  description = "Observed WBTC/WETH spot ratio scaled by 1e4 (285000 = 28.5000 ETH per WBTC)"
}

input "wsteth_collateral_share_bps" {
  type        = "bps"
  default     = bps(7000)
  description = "Share of deployable WETH staked to Lido wstETH and supplied as Aave v3 collateral"
}

input "aave_wbtc_share_bps" {
  type        = "bps"
  default     = bps(4000)
  description = "Share of WBTC supplied as diversified collateral into Aave v3 Ethereum"
}

input "morpho_wbtc_share_bps" {
  type        = "bps"
  default     = bps(3000)
  description = "Share of WBTC allocated to isolated Morpho Blue WBTC/WETH reserve"
}

# === Lending Risk Parameters & Live Health Monitor Inputs ===

input "wsteth_liq_threshold_bps" {
  type        = "bps"
  default     = bps(8100)
  description = "Aave v3 Ethereum Mainnet wstETH liquidation threshold (8100 = 81.0%)"
}

input "wbtc_liq_threshold_bps" {
  type        = "bps"
  default     = bps(7800)
  description = "Aave v3 Ethereum Mainnet WBTC liquidation threshold (7800 = 78.0%)"
}

input "target_health_bps" {
  type        = "uint256"
  default     = 20000
  description = "Target Aave v3 health factor in bps (20000 = 2.00x, matching risk_mandate)"
}

input "health_floor_bps" {
  type        = "uint256"
  default     = 16500
  description = "Emergency deleverage health floor in bps (16500 = 1.65x intermediate_floor_bps)"
}

input "observed_health_bps" {
  type        = "uint256"
  default     = 20500
  description = "Observed live Aave v3 account health factor in bps; < 16500 triggers deleverage repay"
}

input "active_debt_weth" {
  type        = "quantity<asset.weth_eth>"
  default     = units("20", asset.weth_eth)
  description = "Existing open Aave v3 WETH hedge debt monitored by the deleverage guard"
}

input "hedge_utilization_bps" {
  type        = "bps"
  default     = bps(8500)
  description = "Fraction of target-2.00x borrow capacity drawn for the delta-hedge leg (8500 = 85%)"
}

# === Uniswap v4 Tick Range & IL Sensitivity Inputs ===
# On Ethereum Mainnet, WBTC (0x2260..., 8 dec) < WETH (0xC02a..., 18 dec), so raw pool price
# at 28.5 ETH/WBTC is 2.85e11 -> tick ~= 263760. A ±15% range spans ticks 262260..265260 (spacing 60).

input "v4_tick_lower" {
  type        = "tick"
  default     = tick(262260)
  description = "Lower Uniswap v4 WBTC/WETH tick bound (~24.5 ETH/WBTC, multiple of 60 spacing)"
}

input "v4_tick_upper" {
  type        = "tick"
  default     = tick(265260)
  description = "Upper Uniswap v4 WBTC/WETH tick bound (~33.1 ETH/WBTC, multiple of 60 spacing)"
}

input "range_half_width_bps" {
  type        = "bps"
  default     = bps(1500)
  description = "Symmetric Uniswap v4 LP range half-width around spot in bps (1500 = ±15%)"
}

input "btc_eth_stress_move_bps" {
  type        = "bps"
  default     = bps(2000)
  description = "Stress relative WBTC/WETH price move in bps used for exact isqrt IL buffer (2000 = 20%)"
}

# === Yield & Funding Rate Inputs (Integer Basis Points) ===

input "lido_staking_apr_bps" {
  type        = "bps"
  default     = bps(320)
  description = "Lido wstETH native Ethereum staking yield APR (320 = 3.20%)"
}

input "aave_supply_apr_bps" {
  type        = "bps"
  default     = bps(25)
  description = "Aave v3 Ethereum Mainnet collateral supply APR on wstETH/WBTC (25 = 0.25%)"
}

input "morpho_wbtc_apr_bps" {
  type        = "bps"
  default     = bps(180)
  description = "Morpho Blue isolated WBTC reserve supply APR (180 = 1.80%)"
}

input "univ4_fee_apr_bps" {
  type        = "bps"
  default     = bps(1650)
  description = "Expected annualized Uniswap v4 WBTC/WETH concentrated swap fee APR (1650 = 16.50%)"
}

input "weth_borrow_apr_bps" {
  type        = "bps"
  default     = bps(245)
  description = "Observed Aave v3 Ethereum variable WETH borrow APR (245 = 2.45%)"
}

input "min_carry_spread_bps" {
  type        = "bps"
  default     = bps(25)
  description = "Minimum positive (wstETH staking + supply - WETH borrow) carry spread to open new hedge debt"
}

locals {
  # === Exact Dust-Free WETH Allocation (Zero Rounding Loss) ===
  effective_gas_reserve_weth = min(input.eth_gas_reserve_weth, input.weth_capital)
  deployable_weth            = sub(input.weth_capital, local.effective_gas_reserve_weth)
  wsteth_collateral_weth     = apply_bps_down(local.deployable_weth, input.wsteth_collateral_share_bps)
  univ4_weth_direct          = sub(local.deployable_weth, local.wsteth_collateral_weth)
  weth_allocation_sum        = add(local.effective_gas_reserve_weth, add(local.wsteth_collateral_weth, local.univ4_weth_direct))

  # === Exact Dust-Free WBTC Allocation (8-Decimal Satoshis -> Typed WBTC Quantities) ===
  wbtc_capital           = raw(input.wbtc_capital_sats, asset.wbtc_eth)
  aave_wbtc_sats         = apply_bps_down(input.wbtc_capital_sats, input.aave_wbtc_share_bps)
  morpho_wbtc_sats_raw   = apply_bps_down(input.wbtc_capital_sats, input.morpho_wbtc_share_bps)
  remaining_after_aave   = sub(input.wbtc_capital_sats, local.aave_wbtc_sats)
  morpho_wbtc_sats       = min(local.morpho_wbtc_sats_raw, local.remaining_after_aave)
  univ4_wbtc_sats        = sub(local.remaining_after_aave, local.morpho_wbtc_sats)

  aave_wbtc_collateral   = raw(local.aave_wbtc_sats, asset.wbtc_eth)
  morpho_wbtc_collateral = raw(local.morpho_wbtc_sats, asset.wbtc_eth)
  univ4_wbtc_direct      = raw(local.univ4_wbtc_sats, asset.wbtc_eth)
  wbtc_allocation_sum    = add(local.aave_wbtc_collateral, add(local.morpho_wbtc_collateral, local.univ4_wbtc_direct))

  # === Cross-Asset Integer Valuation (WBTC 8-dec -> WETH 18-dec wei via btc_eth_price_e4) ===
  # 1 satoshi * 1e10 = 1e-8 * 1e18 = 1e10 wei; multiply by btc_eth_price_e4 and floor-divide by 10,000.
  total_wbtc_eth_equiv_weth  = raw(mul_div_down(input.wbtc_capital_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  aave_wbtc_eth_equiv_weth   = raw(mul_div_down(local.aave_wbtc_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  morpho_wbtc_eth_equiv_weth = raw(mul_div_down(local.morpho_wbtc_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  univ4_wbtc_eth_equiv_weth  = raw(mul_div_down(local.univ4_wbtc_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)

  total_desk_nav_weth = add(input.weth_capital, local.total_wbtc_eth_equiv_weth)

  # === Aave v3 Collateral & Bounded Hedge Borrow Corridor ===
  aave_total_collateral_weth   = add(local.wsteth_collateral_weth, local.aave_wbtc_eth_equiv_weth)
  wsteth_liq_weighted_weth     = apply_bps_down(local.wsteth_collateral_weth, input.wsteth_liq_threshold_bps)
  wbtc_liq_weighted_weth       = apply_bps_down(local.aave_wbtc_eth_equiv_weth, input.wbtc_liq_threshold_bps)
  total_liq_weighted_coll_weth = add(local.wsteth_liq_weighted_weth, local.wbtc_liq_weighted_weth)

  # Max borrow preserving target_health_bps (2.00x = 20000 bps), bounded by risk_mandate borrow_cap (40 WETH).
  safe_target_health_bps    = max(input.target_health_bps, input.health_floor_bps)
  max_borrow_at_target_weth = mul_div_down(local.total_liq_weighted_coll_weth, 10000, local.safe_target_health_bps)
  desired_hedge_borrow_weth = apply_bps_down(local.max_borrow_at_target_weth, input.hedge_utilization_bps)
  mandate_borrow_cap_weth   = units("40", asset.weth_eth)
  planned_hedge_borrow_weth = min(local.desired_hedge_borrow_weth, local.mandate_borrow_cap_weth)
  borrow_cap_binding        = local.desired_hedge_borrow_weth > local.mandate_borrow_cap_weth

  # Projected post-borrow health factor floor & collateral drawdown buffer before 1.00x liquidation.
  hedge_util_u256 = apply_bps_down(10000, input.hedge_utilization_bps)
  projected_health_floor_bps = (
    local.allow_new_hedge_borrow && local.hedge_util_u256 > 0
    ? mul_div_down(local.safe_target_health_bps, 10000, local.hedge_util_u256)
    : input.observed_health_bps
  )
  liquidation_drop_buffer_bps = (
    local.projected_health_floor_bps > 10000
    ? mul_div_down(sub(local.projected_health_floor_bps, 10000), 10000, local.projected_health_floor_bps)
    : 0
  )

  # === Carry Spread & Underflow-Safe Borrow Carry Inversion Guard ===
  collateral_gross_carry_bps = add(
    apply_bps_down(10000, input.lido_staking_apr_bps),
    apply_bps_down(10000, input.aave_supply_apr_bps)
  )
  borrow_rate_bps_u256       = apply_bps_down(10000, input.weth_borrow_apr_bps)
  min_carry_spread_u256      = apply_bps_down(10000, input.min_carry_spread_bps)
  carry_positive             = local.collateral_gross_carry_bps >= local.borrow_rate_bps_u256
  net_lst_carry_spread_bps   = local.carry_positive ? sub(local.collateral_gross_carry_bps, local.borrow_rate_bps_u256) : 0
  borrow_carry_deficit_bps   = local.carry_positive ? 0 : sub(local.borrow_rate_bps_u256, local.collateral_gross_carry_bps)
  carry_clears_hurdle        = local.carry_positive && local.net_lst_carry_spread_bps >= local.min_carry_spread_u256

  # === Emergency Deleverage / Repay Guard (`when` Conditional Protection) ===
  is_health_breached    = input.observed_health_bps < input.health_floor_bps
  health_buffer_bps     = local.is_health_breached ? 0 : sub(input.observed_health_bps, input.health_floor_bps)
  health_shortfall_bps  = local.is_health_breached ? sub(local.safe_target_health_bps, input.observed_health_bps) : 0
  # Conservative ceiling repay restoring HF from `observed_health_bps` back to `target_health_bps`:
  # repay = ceil(active_debt * (HF_target - HF_obs) / HF_target).
  deleverage_repay_weth = local.is_health_breached ? mul_div_up(input.active_debt_weth, local.health_shortfall_bps, local.safe_target_health_bps) : units("0", asset.weth_eth)

  allow_new_lp_deploy        = !local.is_health_breached
  allow_new_hedge_borrow     = !local.is_health_breached && local.carry_clears_hurdle && local.planned_hedge_borrow_weth > units("0", asset.weth_eth)
  active_hedge_borrow_weth   = local.allow_new_hedge_borrow ? local.planned_hedge_borrow_weth : units("0", asset.weth_eth)
  should_supply_aave_wsteth  = local.allow_new_lp_deploy && local.wsteth_collateral_weth > units("0", asset.weth_eth)
  should_supply_aave_wbtc    = local.allow_new_lp_deploy && local.aave_wbtc_collateral > units("0", asset.wbtc_eth)
  should_supply_morpho_wbtc  = local.allow_new_lp_deploy && local.morpho_wbtc_collateral > units("0", asset.wbtc_eth)
  should_deploy_univ4_spot   = local.allow_new_lp_deploy && local.univ4_weth_direct > units("0", asset.weth_eth) && local.univ4_wbtc_direct > units("0", asset.wbtc_eth)
  should_update_univ4_ticks  = local.should_deploy_univ4_spot || local.allow_new_hedge_borrow
  should_deleverage          = local.is_health_breached && local.deleverage_repay_weth > units("0", asset.weth_eth)

  # Total Uniswap v4 WBTC/WETH LP capital (spot WBTC + spot WETH + hedged borrowed WETH).
  univ4_total_weth_leg     = add(local.univ4_weth_direct, local.active_hedge_borrow_weth)
  univ4_total_lp_nav_weth  = add(local.univ4_wbtc_eth_equiv_weth, local.univ4_total_weth_leg)

  # === Exact Zero-Float `isqrt` Impermanent Loss & Concentrated Range Buffer Math ===
  # Full-range constant-product IL for relative price shock `r = 1 + move_bps / 10000`:
  #   IL_full(r) = 1 - 2*sqrt(r) / (1 + r)
  stress_move_u256 = apply_bps_down(10000, input.btc_eth_stress_move_bps)
  shock_ratio_bps  = add(10000, local.stress_move_u256)
  sqrt_shock_bps   = isqrt(local.shock_ratio_bps * 10000)
  two_sqrt_shock   = local.sqrt_shock_bps * 2
  il_ratio_bps     = mul_div_down(local.two_sqrt_shock, 10000, add(10000, local.shock_ratio_bps))
  il_full_range_bps = local.il_ratio_bps <= 10000 ? sub(10000, local.il_ratio_bps) : 0

  # Concentrated-liquidity amplification factor for symmetric range [P_0/k, P_0*k]:
  #   amp = sqrt(k) / (sqrt(k) - 1)   (scaled by 100, guarded when half-width == 0)
  half_width_u256    = apply_bps_down(10000, input.range_half_width_bps)
  k_ratio_bps        = add(10000, local.half_width_u256)
  sqrt_k_bps         = isqrt(local.k_ratio_bps * 10000)
  sqrt_k_minus_1_bps = local.sqrt_k_bps > 10000 ? sub(local.sqrt_k_bps, 10000) : 1
  conc_amp_x100      = local.sqrt_k_bps > 10000 ? mul_div_up(local.sqrt_k_bps, 100, local.sqrt_k_minus_1_bps) : 10000

  # Bounded concentrated IL reserve (bps of LP capital, capped at 10000 bps = 100%).
  il_concentrated_bps = min(mul_div_up(local.il_full_range_bps, local.conc_amp_x100, 100), 10000)
  il_stress_buffer_weth = mul_div_up(local.univ4_total_lp_nav_weth, local.il_concentrated_bps, 10000)

  # === Comprehensive Annual Risk-Adjusted Yield Accounting (ETH-Denominated, Zero Floats) ===
  annual_lido_yield_weth   = apply_bps_down(local.wsteth_collateral_weth, input.lido_staking_apr_bps)
  annual_aave_yield_weth   = apply_bps_down(local.aave_total_collateral_weth, input.aave_supply_apr_bps)
  annual_morpho_yield_weth = apply_bps_down(local.morpho_wbtc_eth_equiv_weth, input.morpho_wbtc_apr_bps)
  annual_univ4_fees_weth   = apply_bps_down(local.univ4_total_lp_nav_weth, input.univ4_fee_apr_bps)

  gross_annual_income_weth = add(
    add(local.annual_lido_yield_weth, local.annual_aave_yield_weth),
    add(local.annual_morpho_yield_weth, local.annual_univ4_fees_weth)
  )
  annual_borrow_cost_weth  = apply_bps_up(local.active_hedge_borrow_weth, input.weth_borrow_apr_bps)
  net_pre_il_positive      = local.gross_annual_income_weth >= local.annual_borrow_cost_weth
  net_annual_pre_il_weth   = local.net_pre_il_positive ? sub(local.gross_annual_income_weth, local.annual_borrow_cost_weth) : units("0", asset.weth_eth)

  # Amortize 50% of one full stress-move IL buffer as an annual risk reserve against LP fees.
  annual_il_reserve_weth   = mul_div_up(local.il_stress_buffer_weth, 1, 2)
  net_risk_adj_positive    = local.net_annual_pre_il_weth >= local.annual_il_reserve_weth
  net_risk_adj_annual_weth = local.net_risk_adj_positive ? sub(local.net_annual_pre_il_weth, local.annual_il_reserve_weth) : units("0", asset.weth_eth)

  # Days of Uniswap v4 concentrated swap fees required to earn back one full stress-move IL shock.
  univ4_fee_apr_u256 = apply_bps_down(10000, input.univ4_fee_apr_bps)
  il_breakeven_days  = local.univ4_fee_apr_u256 > 0 ? mul_div_up(local.il_concentrated_bps, 365, local.univ4_fee_apr_u256) : 0
}

# === Hierarchical Ethereum Mainnet Custody Tree ===

position "mainnet_weth_root" {
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_eth
  base_currency    = asset.weth_eth
  layer_kind       = "funding_root"
}

position "mainnet_wbtc_root" {
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.wbtc_eth
  base_currency    = asset.weth_eth
  layer_kind       = "funding_root"
}

use "lido_wsteth_pos" {
  template = "lido.position"
  params = {
    parent        = position.mainnet_weth_root
    chain         = "mainnet"
    lst_asset     = asset.wsteth_eth
    base_currency = asset.weth_eth
  }
}

use "aave_wsteth_collateral_pos" {
  template = "aave_v3.position"
  params = {
    parent        = position.lido_wsteth_pos.pos.lst
    chain         = "mainnet"
    atoken_asset  = asset.aeth_wsteth
    base_currency = asset.weth_eth
  }
}

use "aave_wbtc_collateral_pos" {
  template = "aave_v3.position"
  params = {
    parent        = position.mainnet_wbtc_root
    chain         = "mainnet"
    atoken_asset  = asset.aeth_wbtc
    base_currency = asset.weth_eth
  }
}

use "morpho_wbtc_reserve_pos" {
  template = "morpho_blue.position"
  params = {
    parent        = position.mainnet_wbtc_root
    chain         = "mainnet"
    receipt_asset = asset.morpho_blue_wbtc_pos
    base_currency = asset.weth_eth
  }
}

use "univ4_wbtc_weth_lp_pos" {
  template = "uniswap_v4.position"
  params = {
    parent        = position.mainnet_weth_root
    chain         = "mainnet"
    receipt_asset = asset.univ4_claims_eth
    base_currency = asset.weth_eth
  }
}

# === Normal Regime: Collateral Supply + Bounded Hedge Borrow + Uniswap v4 Concentrated LP ===

swap "stake_weth_to_wsteth" {
  when             = local.should_supply_aave_wsteth
  chain            = "mainnet"
  asset_in         = asset.weth_eth
  asset_out        = asset.wsteth_eth
  amount_in        = local.wsteth_collateral_weth
  max_slippage_bps = bps(15)
  gas_aware        = true
}

deposit "supply_aave_wsteth_collateral" {
  when     = local.should_supply_aave_wsteth
  position = position.aave_wsteth_collateral_pos.pos.collateral
  chain    = "mainnet"
  protocol = "aave_v3"
  asset    = asset.wsteth_eth
  amount   = swap.stake_weth_to_wsteth.outputs.amount_out
}

deposit "supply_aave_wbtc_collateral" {
  when     = local.should_supply_aave_wbtc
  position = position.aave_wbtc_collateral_pos.pos.collateral
  chain    = "mainnet"
  protocol = "aave_v3"
  asset    = asset.wbtc_eth
  amount   = local.aave_wbtc_collateral
}

deposit "supply_morpho_wbtc_reserve" {
  when     = local.should_supply_morpho_wbtc
  position = position.morpho_wbtc_reserve_pos.pos.collateral
  chain    = "mainnet"
  protocol = "morpho_blue"
  asset    = asset.wbtc_eth
  amount   = local.morpho_wbtc_collateral
}

borrow "open_weth_hedge_borrow" {
  when               = local.allow_new_hedge_borrow
  protocol           = "aave_v3"
  market             = address("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")
  chain              = "mainnet"
  asset              = asset.weth_eth
  amount             = local.planned_hedge_borrow_weth
  interest_rate_mode = "variable"
}

deposit "deploy_univ4_spot_wbtc_weth_lp" {
  when     = local.should_deploy_univ4_spot
  position = position.univ4_wbtc_weth_lp_pos.pos.v4
  chain    = "mainnet"
  protocol = "uniswap_v4"
  assets = {
    (asset.wbtc_eth) = local.univ4_wbtc_direct
    (asset.weth_eth) = local.univ4_weth_direct
  }
}

deposit "deploy_univ4_hedged_weth_leg" {
  when     = local.allow_new_hedge_borrow
  position = position.univ4_wbtc_weth_lp_pos.pos.v4
  chain    = "mainnet"
  protocol = "uniswap_v4"
  asset    = asset.weth_eth
  amount   = borrow.open_weth_hedge_borrow.outputs.borrowed
}

update "set_univ4_wbtc_weth_tick_range" {
  when             = local.should_update_univ4_ticks
  position         = position.univ4_wbtc_weth_lp_pos.pos.v4
  chain            = "mainnet"
  tick_lower       = input.v4_tick_lower
  tick_upper       = input.v4_tick_upper
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = false
}

# === Emergency Deleverage Regime (`observed_health_bps < health_floor_bps` [16500]) ===
# Halts all borrowing/LP expansion, unwinds Uniswap v4 liquidity, and repays exact WETH debt
# required to restore Aave v3 health factor strictly back to `>= target_health_bps` (2.00x).

withdraw "deleverage_unwind_univ4_lp" {
  when     = local.should_deleverage
  position = position.univ4_wbtc_weth_lp_pos.pos.v4
  chain    = "mainnet"
  amount   = local.deleverage_repay_weth
}

repay "deleverage_repay_aave_weth" {
  when     = local.should_deleverage
  protocol = "aave_v3"
  market   = address("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")
  chain    = "mainnet"
  asset    = asset.weth_eth
  amount   = withdraw.deleverage_unwind_univ4_lp.outputs.received_amount
}

# === Comprehensive Desk Allocation, Health Corridor, IL & Risk-Adjusted Yield Outputs ===

output "weth_capital" {
  value       = input.weth_capital
  description = "Total input WETH desk capital"
}

output "effective_gas_reserve_weth" {
  value       = local.effective_gas_reserve_weth
  description = "Mandatory Mainnet ETH/WETH gas and rebalancing buffer"
}

output "wsteth_collateral_weth" {
  value       = local.wsteth_collateral_weth
  description = "WETH staked via Lido into wstETH and supplied as Aave v3 collateral"
}

output "univ4_weth_direct" {
  value       = local.univ4_weth_direct
  description = "Unlevered spot WETH leg deployed into Uniswap v4 WBTC/WETH"
}

output "weth_allocation_sum" {
  value       = local.weth_allocation_sum
  description = "Exact WETH integer conservation sum (`== weth_capital`)"
}

output "wbtc_capital" {
  value       = local.wbtc_capital
  description = "Total input WBTC desk capital (8 decimals)"
}

output "aave_wbtc_collateral" {
  value       = local.aave_wbtc_collateral
  description = "WBTC collateral supplied into Aave v3 Ethereum"
}

output "morpho_wbtc_collateral" {
  value       = local.morpho_wbtc_collateral
  description = "WBTC reserve supplied into Morpho Blue Ethereum"
}

output "univ4_wbtc_direct" {
  value       = local.univ4_wbtc_direct
  description = "Spot WBTC leg deployed into Uniswap v4 WBTC/WETH"
}

output "wbtc_allocation_sum" {
  value       = local.wbtc_allocation_sum
  description = "Exact WBTC integer conservation sum (`== wbtc_capital`)"
}

output "total_desk_nav_weth" {
  value       = local.total_desk_nav_weth
  description = "Combined BTC+ETH desk NAV valued in Mainnet WETH at `btc_eth_price_e4`"
}

output "aave_total_collateral_weth" {
  value       = local.aave_total_collateral_weth
  description = "Total Aave v3 collateral (wstETH + WBTC) valued in Mainnet WETH"
}

output "total_liq_weighted_coll_weth" {
  value       = local.total_liq_weighted_coll_weth
  description = "Liquidation-threshold-weighted Aave v3 collateral value in Mainnet WETH"
}

output "max_borrow_at_target_weth" {
  value       = local.max_borrow_at_target_weth
  description = "Maximum WETH debt maintaining target 2.00x (`target_health_bps`) health factor"
}

output "planned_hedge_borrow_weth" {
  value       = local.planned_hedge_borrow_weth
  description = "Planned WETH delta-hedge borrow bounded by `hedge_utilization_bps` and 40 WETH `borrow_cap`"
}

output "active_hedge_borrow_weth" {
  value       = local.active_hedge_borrow_weth
  description = "Active WETH hedge borrow (0 when health is breached or borrow carry inverts)"
}

output "borrow_cap_binding" {
  value       = local.borrow_cap_binding
  description = "Whether the 40 WETH `risk_mandate.health.borrow_cap` constrained the desired hedge borrow"
}

output "carry_positive" {
  value       = local.carry_positive
  description = "Whether collateral carry (Lido wstETH + Aave supply) exceeds WETH variable borrow APR"
}

output "net_lst_carry_spread_bps" {
  value       = local.net_lst_carry_spread_bps
  description = "Positive net LST-vs-WETH-borrow carry spread in bps (0 when inverted)"
}

output "borrow_carry_deficit_bps" {
  value       = local.borrow_carry_deficit_bps
  description = "Negative carry deficit in bps when WETH borrow APR exceeds collateral carry"
}

output "allow_new_hedge_borrow" {
  value       = local.allow_new_hedge_borrow
  description = "Whether both health corridor and positive carry hurdle permit opening the hedge borrow"
}

output "is_health_breached" {
  value       = local.is_health_breached
  description = "Whether `observed_health_bps < health_floor_bps` (16500), triggering emergency deleverage"
}

output "health_buffer_bps" {
  value       = local.health_buffer_bps
  description = "Headroom in bps between `observed_health_bps` and the 1.65x deleverage floor"
}

output "projected_health_floor_bps" {
  value       = local.projected_health_floor_bps
  description = "Projected lower bound on Aave v3 health factor (bps) at planned hedge utilization"
}

output "liquidation_drop_buffer_bps" {
  value       = local.liquidation_drop_buffer_bps
  description = "Collateral value drawdown (bps) tolerated before hitting 1.00x Aave v3 liquidation"
}

output "deleverage_repay_weth" {
  value       = local.deleverage_repay_weth
  description = "Exact ceiling-rounded WETH repay restoring HF strictly >= `target_health_bps` when breached"
}

output "univ4_total_lp_nav_weth" {
  value       = local.univ4_total_lp_nav_weth
  description = "Total Uniswap v4 WBTC/WETH LP capital (spot WBTC + spot WETH + active hedged WETH)"
}

output "il_full_range_bps" {
  value       = local.il_full_range_bps
  description = "Exact zero-float `isqrt` full-range IL (bps) under `btc_eth_stress_move_bps` price shock"
}

output "conc_amp_x100" {
  value       = local.conc_amp_x100
  description = "Concentrated liquidity IL amplification multiplier (scaled x100) for `range_half_width_bps`"
}

output "il_concentrated_bps" {
  value       = local.il_concentrated_bps
  description = "Concentrated Uniswap v4 range IL sensitivity (bps of LP capital) under stress move"
}

output "il_stress_buffer_weth" {
  value       = local.il_stress_buffer_weth
  description = "Estimated stress-move concentrated IL buffer in WETH (ceiling-rounded)"
}

output "il_breakeven_days" {
  value       = local.il_breakeven_days
  description = "Days of Uniswap v4 swap fees required to earn back one stress-move concentrated IL shock"
}

output "gross_annual_income_weth" {
  value       = local.gross_annual_income_weth
  description = "Projected gross annual desk income (Lido + Aave + Morpho + Uniswap v4 fees) in WETH"
}

output "annual_borrow_cost_weth" {
  value       = local.annual_borrow_cost_weth
  description = "Projected annual WETH hedge borrow interest cost (ceiling-rounded)"
}

output "net_annual_pre_il_weth" {
  value       = local.net_annual_pre_il_weth
  description = "Projected net annual desk yield in WETH after borrow interest (before IL reserve)"
}

output "annual_il_reserve_weth" {
  value       = local.annual_il_reserve_weth
  description = "Annualized IL risk reserve (50% of one stress-move concentrated IL buffer) in WETH"
}

output "net_risk_adj_annual_weth" {
  value       = local.net_risk_adj_annual_weth
  description = "Projected risk-adjusted net annual desk yield in WETH after borrow cost & IL reserve"
}

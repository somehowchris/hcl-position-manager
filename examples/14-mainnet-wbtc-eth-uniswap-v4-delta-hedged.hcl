# Example 14 — Ethereum Mainnet BTC+ETH Delta-Hedged Uniswap v4 Institutional Desk
#
# Non-stablecoin BTC+ETH yield desk on Ethereum Mainnet combining 4 pinned ADR-025
# protocol modules (`uniswap_v4`, `aave_v3`, `lido`, `morpho_blue`) with live RPC-verified
# Ethereum Mainnet contracts (verified via `cast` at Mainnet block 26538942):
#   - Stakes ETH collateral via Lido (`wstETH`) and supplies diversified `wstETH` + `WBTC`
#     collateral into Aave v3 (`aEthwstETH`, `aEthWBTC`) plus an ERC-4626 MetaMorpho WBTC
#     vault reserve (`gtWBTCc`, Gauntlet WBTC Core `0x443df5eEE3196e9b2Dd77CaBd3eA76C3dee8f9b2`,
#     `asset() = WBTC`, `decimals() = 18`, `MORPHO() = 0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb`)
#   - Opens a strictly bounded incremental WETH delta-hedge borrow on Aave v3 (`borrow = "permitted"`,
#     `borrow_cap = 40 WETH`, mandate-enforced health corridor `target_bps >= 20000` [2.00x] and
#     hard floor `intermediate_floor_bps >= 16500` [1.65x] that operator `--var` overrides CANNOT
#     weaken!), sized from TOTAL post-action collateral (`existing + new`) minus `active_debt_weth`
#     and gated on funded Uniswap v4 LP liquidity (`wbtc_capital_sats > 0 && lp_paired_weth > 0`)
#   - Deploys `WBTC/WETH` concentrated liquidity on Ethereum Mainnet Uniswap v4 via the canonical
#     **PositionManager** ERC-721 LP receipt (`UNI-V4-POSM`, `0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e`,
#     explicit PoolKey: `currency0 = WBTC`, `currency1 = WETH`, `fee = 3000`, `tick_spacing = 60`,
#     `hooks = 0x0`, ticks `262260..265260`), sizing LP WETH/WBTC funding from exact tick-derived
#     concentrated-liquidity token ratios (~`13.00 WETH` per `0.45 WBTC` at `28.5 ETH/WBTC`) so fees
#     are earned strictly on funded LP capital and NEVER on unallocated wallet buffers
#   - Computes exact zero-float `isqrt`-based upside (+20%) AND downside (-20%) concentrated IL
#     shocks including out-of-range cases (`upside_il_bps`, `downside_il_bps`, `worst_case_il_bps`)
#   - Conditional `when` emergency deleverage guard: when `observed_health_bps < effective_health_floor_bps`
#     (>= 16500), halts new borrowing/LP expansion, uses explicit withdrawable LP balances
#     (`lp_withdrawable_weth` first, converting any WBTC shortfall from `lp_withdrawable_wbtc_sats`
#     via a slippage-bounded `WBTC -> WETH` swap), and ONLY emits unwind/repay or claims restored
#     health when verified WETH liquidity (`lp_withdrawable_weth + swapped_weth_min_out`) covers
#     the full required repayment
#
# Try live CLI overrides:
#   # Normal healthy deployment:
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl
#   # Existing-debt cap check (`active_debt_weth = 25` -> total debt strictly <= 40 WETH):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl --var active_debt_weth=25
#   # Mandate immunity check (operator override CANNOT weaken 1.65x floor / 2.00x target):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var observed_health_bps=15000 --var health_floor_bps=10000 --var target_health_bps=10000
#   # Zero-WBTC LP gate check (halts LP deployment AND hedge borrow):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl --var wbtc_capital_sats=0
#   # Emergency deleverage at lower tick (0 WETH, 0.45 WBTC -> swap WBTC->WETH -> repay):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl --var observed_health_bps=15000
#   # Insufficient LP liquidity fail-closed check (0 actions emitted, health NOT falsely restored):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var observed_health_bps=15000 --var lp_withdrawable_weth=0 --var lp_withdrawable_wbtc_sats=0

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

# === Live RPC-Verified Ethereum Mainnet Assets (Verified at Mainnet Block 26538942) ===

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

# Live-verified Ethereum Mainnet ERC-4626 MetaMorpho WBTC Vault ("Gauntlet WBTC Core", `gtWBTCc`).
# Verified at Mainnet block 26538942: `symbol() = "gtWBTCc"`, `decimals() = 18`,
# `asset() = 0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599` (WBTC),
# `MORPHO() = 0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb`, `totalAssets() = 12.79611604 WBTC`.
asset "metamorpho_gtwbtcc_eth" {
  chain            = "mainnet"
  address          = "0x443df5eEE3196e9b2Dd77CaBd3eA76C3dee8f9b2"
  decimals         = 18
  symbol           = "gtWBTCc"
  receipt_standard = "erc4626"
}

# Canonical Ethereum Mainnet Uniswap v4 PositionManager ERC-721 LP receipt (`UNI-V4-POSM`).
# Verified at Mainnet block 26538942: `name() = "Uniswap v4 Positions NFT"`,
# `symbol() = "UNI-V4-POSM"`, `poolManager() = 0x000000000004444c5dc75cB358380D2e3dE08A90`.
asset "univ4_posm_eth" {
  chain            = "mainnet"
  address          = "0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"
  decimals         = 0
  symbol           = "UNI-V4-POSM"
  receipt_standard = "erc721"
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
  description = "Share of WBTC allocated to MetaMorpho `gtWBTCc` ERC-4626 vault reserve"
}

# === Lending Risk Parameters & Live Health Monitor Inputs ===
# Note: Live Mainnet Aave v3 LTs verified at block 26538942 are 8200 (wstETH) and 8500 (WBTC);
# defaults apply conservative buffers (8100 / 7800). Mandate floors (16500 / 20000) are hard-clamped.

input "wsteth_liq_threshold_bps" {
  type        = "bps"
  default     = bps(8100)
  description = "Conservative Aave v3 Ethereum wstETH liquidation threshold (live 8200, default 8100)"
}

input "wbtc_liq_threshold_bps" {
  type        = "bps"
  default     = bps(7800)
  description = "Conservative Aave v3 Ethereum WBTC liquidation threshold (live 8500, default 7800)"
}

input "target_health_bps" {
  type        = "uint256"
  default     = 20000
  description = "Desired Aave v3 target health factor in bps (hard-clamped >= mandate 20000 [2.00x])"
}

input "health_floor_bps" {
  type        = "uint256"
  default     = 16500
  description = "Desired emergency deleverage floor in bps (hard-clamped >= mandate 16500 [1.65x])"
}

input "observed_health_bps" {
  type        = "uint256"
  default     = 20500
  description = "Observed live Aave v3 account health factor in bps; < `effective_health_floor_bps` triggers deleverage"
}

input "active_debt_weth" {
  type        = "quantity<asset.weth_eth>"
  default     = units("20", asset.weth_eth)
  description = "Existing open Aave v3 WETH hedge debt included in total borrow-cap and post-borrow HF accounting"
}

input "hedge_utilization_bps" {
  type        = "bps"
  default     = bps(8500)
  description = "Fraction of target-2.00x total debt capacity permitted for the delta-hedge leg (8500 = 85%)"
}

# === Explicit Withdrawable LP Balances for Bound Emergency Deleverage ===
# At/below lower tick `262260` (`24.5040 ETH/WBTC`), a WBTC/WETH LP holds 100% WBTC and 0 WETH.
# Defaults model that exact lower-tick breach state (`0 WETH`, `0.45 WBTC`) so deleverage uses
# available WETH first, converts WBTC shortfalls via a slippage-bounded swap, and fails closed
# if total verified WETH liquidity cannot cover `deleverage_repay_weth`.

input "lp_withdrawable_weth" {
  type        = "quantity<asset.weth_eth>"
  default     = units("0", asset.weth_eth)
  description = "Verified withdrawable WETH currently inside the bound Uniswap v4 LP (0 at/below lower tick 262260)"
}

input "lp_withdrawable_wbtc_sats" {
  type        = "uint256"
  default     = 45000000
  description = "Verified withdrawable WBTC (satoshis) currently inside the bound Uniswap v4 LP (45000000 = 0.45 WBTC)"
}

input "deleverage_swap_slippage_bps" {
  type        = "bps"
  default     = bps(30)
  description = "Slippage cap (bps, bounded by mandate 30 bps) for emergency WBTC -> WETH deleverage conversion"
}

# === Uniswap v4 Tick Range, Exact Tick-Bound Prices & IL Sensitivity Inputs ===
# On Ethereum Mainnet, WBTC (0x2260..., 8 dec) < WETH (0xC02a..., 18 dec), so raw pool price
# at 28.5 ETH/WBTC is 2.85e11 -> spot tick ~= 263771. Ticks 262260..265260 (spacing 60) map
# to exact prices `1.0001^262260 / 1e10 = 24.5040` and `1.0001^265260 / 1e10 = 33.0765 ETH/WBTC`.

input "v4_tick_lower" {
  type        = "tick"
  default     = tick(262260)
  description = "Lower Uniswap v4 WBTC/WETH tick bound (`24.5040 ETH/WBTC`, multiple of 60 spacing)"
}

input "v4_tick_upper" {
  type        = "tick"
  default     = tick(265260)
  description = "Upper Uniswap v4 WBTC/WETH tick bound (`33.0765 ETH/WBTC`, multiple of 60 spacing)"
}

input "v4_lower_price_e4" {
  type        = "uint256"
  default     = 245040
  description = "Exact WBTC/WETH lower bound price scaled by 1e4 corresponding to `v4_tick_lower` (24.5040)"
}

input "v4_upper_price_e4" {
  type        = "uint256"
  default     = 330765
  description = "Exact WBTC/WETH upper bound price scaled by 1e4 corresponding to `v4_tick_upper` (33.0765)"
}

input "range_half_width_bps" {
  type        = "bps"
  default     = bps(1500)
  description = "Symmetric Uniswap v4 LP range half-width around spot in bps for IL stress testing (1500 = ±15%)"
}

input "btc_eth_stress_move_bps" {
  type        = "bps"
  default     = bps(2000)
  description = "Stress relative WBTC/WETH price move in bps evaluated in BOTH upside (+) and downside (-) directions (2000 = ±20%)"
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
  description = "MetaMorpho `gtWBTCc` ERC-4626 vault WBTC supply APR (180 = 1.80%)"
}

input "univ4_fee_apr_bps" {
  type        = "bps"
  default     = bps(1650)
  description = "Expected annualized Uniswap v4 WBTC/WETH concentrated swap fee APR on funded LP NAV (1650 = 16.50%)"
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
  # === Canonical Mainnet Uniswap v4 PoolKey & MetaMorpho Vault Identifiers ===
  # Note: Uniswap v4's deepest native ETH/WBTC pool uses `currency0 = 0x0`, `currency1 = WBTC`,
  # `fee = 500`, `tick_spacing = 10`; this desk explicitly binds the ERC-20 WBTC/WETH PoolKey
  # (`currency0 = WBTC` < `currency1 = WETH`, `fee = 3000`, `tick_spacing = 60`, `hooks = 0x0`).
  univ4_pool_manager     = address("0x000000000004444c5dc75cB358380D2e3dE08A90")
  univ4_position_manager = address("0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e")
  univ4_currency0        = address("0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599")
  univ4_currency1        = address("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")
  univ4_pool_fee         = 3000
  univ4_tick_spacing     = 60
  univ4_hooks            = address("0x0000000000000000000000000000000000000000")
  univ4_pool_id          = bytes32("0x0df29494f2ef2d3249f8b99e2a12d35970076a50d0c5b15a481d38fac1c3d940")
  metamorpho_gtwbtcc     = address("0x443df5eEE3196e9b2Dd77CaBd3eA76C3dee8f9b2")

  # === Mandate-Enforced Health Floors (Immune to Operator Override Weakening) ===
  mandate_health_floor_bps    = 16500
  mandate_target_health_bps   = 20000
  mandate_borrow_cap_weth     = units("40", asset.weth_eth)
  effective_health_floor_bps  = max(input.health_floor_bps, local.mandate_health_floor_bps)
  effective_target_health_bps = max(max(input.target_health_bps, local.mandate_target_health_bps), local.effective_health_floor_bps)
  is_health_breached          = input.observed_health_bps < local.effective_health_floor_bps
  health_buffer_bps           = local.is_health_breached ? 0 : sub(input.observed_health_bps, local.effective_health_floor_bps)
  allow_new_lp_deploy         = !local.is_health_breached

  # === Exact Dust-Free WETH & WBTC Source Budgets ===
  effective_gas_reserve_weth = min(input.eth_gas_reserve_weth, input.weth_capital)
  deployable_weth            = sub(input.weth_capital, local.effective_gas_reserve_weth)
  wsteth_collateral_weth     = apply_bps_down(local.deployable_weth, input.wsteth_collateral_share_bps)
  available_spot_weth_for_lp = sub(local.deployable_weth, local.wsteth_collateral_weth)

  wbtc_capital         = raw(input.wbtc_capital_sats, asset.wbtc_eth)
  aave_wbtc_sats       = apply_bps_down(input.wbtc_capital_sats, input.aave_wbtc_share_bps)
  morpho_wbtc_sats_raw = apply_bps_down(input.wbtc_capital_sats, input.morpho_wbtc_share_bps)
  remaining_after_aave = sub(input.wbtc_capital_sats, local.aave_wbtc_sats)
  morpho_wbtc_sats     = min(local.morpho_wbtc_sats_raw, local.remaining_after_aave)
  univ4_wbtc_budget_sats = sub(local.remaining_after_aave, local.morpho_wbtc_sats)

  aave_wbtc_collateral   = raw(local.aave_wbtc_sats, asset.wbtc_eth)
  morpho_wbtc_collateral = raw(local.morpho_wbtc_sats, asset.wbtc_eth)

  # Cross-asset integer valuation (WBTC 8-dec -> WETH 18-dec wei via btc_eth_price_e4).
  total_wbtc_eth_equiv_weth  = raw(mul_div_down(input.wbtc_capital_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  aave_wbtc_eth_equiv_weth   = raw(mul_div_down(local.aave_wbtc_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  morpho_wbtc_eth_equiv_weth = raw(mul_div_down(local.morpho_wbtc_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  total_desk_nav_weth        = add(input.weth_capital, local.total_wbtc_eth_equiv_weth)

  # === Tick-Derived Concentrated Liquidity WETH/WBTC Pairing Ratio (Zero Floats) ===
  # For price `P in (Pa, Pb)`, exact Uniswap v4 pairing ratio is:
  #   dWETH / dWBTC = sqrt(P) * sqrt(Pb) * (sqrt(P) - sqrt(Pa)) / (sqrt(Pb) - sqrt(P))
  # At default `P = 28.5`, `Pa = 24.5040` (tick 262260), `Pb = 33.0765` (tick 265260):
  #   0.45 WBTC pairs with `~13.003 WETH` (NEVER overstating 37.86 WETH!).
  lp_range_valid   = input.v4_lower_price_e4 > 0 && input.v4_upper_price_e4 > input.v4_lower_price_e4 && input.btc_eth_price_e4 > 0
  lp_spot_in_range = local.lp_range_valid && input.btc_eth_price_e4 > input.v4_lower_price_e4 && input.btc_eth_price_e4 < input.v4_upper_price_e4
  sp_e8            = isqrt(input.btc_eth_price_e4 * 1000000000000)
  sa_e8            = isqrt(input.v4_lower_price_e4 * 1000000000000)
  sb_e8            = isqrt(input.v4_upper_price_e4 * 1000000000000)
  lp_range_active  = local.lp_spot_in_range && local.sp_e8 > local.sa_e8 && local.sb_e8 > local.sp_e8

  weth_per_wbtc_e8 = (
    local.lp_range_active
    ? mul_div_down(mul_div_down(local.sp_e8, local.sb_e8, 100000000), sub(local.sp_e8, local.sa_e8), sub(local.sb_e8, local.sp_e8))
    : 0
  )
  lp_required_weth_for_wbtc = raw(mul_div_down(local.univ4_wbtc_budget_sats * 100, local.weth_per_wbtc_e8, 1), asset.weth_eth)

  # === Total Post-Action Aave v3 Collateral & Existing-Debt-Aware Incremental Borrow ===
  # Implied existing liquidation-weighted collateral is derived consistently from live state:
  #   existing_liq_weighted_coll = active_debt_weth * observed_health_bps / 10000.
  existing_liq_weighted_coll_weth = mul_div_down(input.active_debt_weth, input.observed_health_bps, 10000)

  # Conservative post-swap minimum wstETH collateral after 15 bps staking/swap slippage.
  wsteth_post_swap_min_weth    = sub(local.wsteth_collateral_weth, apply_bps_up(local.wsteth_collateral_weth, bps(15)))
  new_aave_total_coll_weth     = local.allow_new_lp_deploy ? add(local.wsteth_post_swap_min_weth, local.aave_wbtc_eth_equiv_weth) : units("0", asset.weth_eth)
  new_wsteth_liq_weighted_weth = local.allow_new_lp_deploy ? apply_bps_down(local.wsteth_post_swap_min_weth, input.wsteth_liq_threshold_bps) : units("0", asset.weth_eth)
  new_wbtc_liq_weighted_weth   = local.allow_new_lp_deploy ? apply_bps_down(local.aave_wbtc_eth_equiv_weth, input.wbtc_liq_threshold_bps) : units("0", asset.weth_eth)
  new_liq_weighted_coll_weth   = add(local.new_wsteth_liq_weighted_weth, local.new_wbtc_liq_weighted_weth)

  total_post_action_liq_weighted_coll_weth = add(local.existing_liq_weighted_coll_weth, local.new_liq_weighted_coll_weth)

  # Total permitted debt at `effective_target_health_bps` (>= 20000), clamped by 40 WETH `borrow_cap`,
  # with `input.active_debt_weth` strictly subtracted BEFORE sizing `incremental_borrow_weth`.
  max_total_debt_at_target_weth = mul_div_down(local.total_post_action_liq_weighted_coll_weth, 10000, local.effective_target_health_bps)
  desired_total_debt_weth       = apply_bps_down(local.max_total_debt_at_target_weth, input.hedge_utilization_bps)
  capped_total_debt_weth        = min(local.desired_total_debt_weth, local.mandate_borrow_cap_weth)
  borrow_cap_binding            = local.desired_total_debt_weth > local.mandate_borrow_cap_weth

  remaining_borrow_cap_weth = (
    input.active_debt_weth < local.mandate_borrow_cap_weth
    ? sub(local.mandate_borrow_cap_weth, input.active_debt_weth)
    : units("0", asset.weth_eth)
  )
  incremental_borrow_headroom_weth = (
    local.capped_total_debt_weth > input.active_debt_weth
    ? sub(local.capped_total_debt_weth, input.active_debt_weth)
    : units("0", asset.weth_eth)
  )
  # Incremental hedge borrow is bounded by (a) target-HF headroom above active debt,
  # (b) remaining 40 WETH mandate cap, AND (c) exact tick-derived LP WETH pairing need.
  planned_incremental_borrow_weth = min(
    min(local.incremental_borrow_headroom_weth, local.remaining_borrow_cap_weth),
    local.lp_required_weth_for_wbtc
  )
  candidate_total_debt_weth = add(input.active_debt_weth, local.planned_incremental_borrow_weth)

  # === Carry Spread & Underflow-Safe Borrow Carry Inversion Guard ===
  collateral_gross_carry_bps = add(
    apply_bps_down(10000, input.lido_staking_apr_bps),
    apply_bps_down(10000, input.aave_supply_apr_bps)
  )
  borrow_rate_bps_u256     = apply_bps_down(10000, input.weth_borrow_apr_bps)
  min_carry_spread_u256    = apply_bps_down(10000, input.min_carry_spread_bps)
  carry_positive           = local.collateral_gross_carry_bps >= local.borrow_rate_bps_u256
  net_lst_carry_spread_bps = local.carry_positive ? sub(local.collateral_gross_carry_bps, local.borrow_rate_bps_u256) : 0
  borrow_carry_deficit_bps = local.carry_positive ? 0 : sub(local.borrow_rate_bps_u256, local.collateral_gross_carry_bps)
  carry_clears_hurdle      = local.carry_positive && local.net_lst_carry_spread_bps >= local.min_carry_spread_u256

  # Gate new hedge borrowing on health corridor, carry hurdle, funded WBTC/WETH LP liquidity,
  # total debt <= 40 WETH borrow_cap, and post-borrow total-debt HF >= effective_target_health_bps.
  allow_new_hedge_borrow = (
    !local.is_health_breached
    && local.carry_clears_hurdle
    && local.lp_range_active
    && input.wbtc_capital_sats > 0
    && local.lp_required_weth_for_wbtc > units("0", asset.weth_eth)
    && local.planned_incremental_borrow_weth > units("0", asset.weth_eth)
    && local.candidate_total_debt_weth <= local.mandate_borrow_cap_weth
    && mul_div_down(local.total_post_action_liq_weighted_coll_weth, 10000, 1) >= mul_div_down(local.candidate_total_debt_weth, local.effective_target_health_bps, 1)
  )
  incremental_borrow_weth = local.allow_new_hedge_borrow ? local.planned_incremental_borrow_weth : units("0", asset.weth_eth)

  # === Tick-Matched Funded LP Capital (Strict Conservation, Zero Phantom Fees) ===
  # Delta-hedged borrowed WETH funds the LP first; any remaining LP WETH need draws from
  # `available_spot_weth_for_lp`. Excess spot WETH stays idle in wallet (0% LP fees).
  lp_weth_shortfall_after_borrow = (
    local.lp_required_weth_for_wbtc > local.incremental_borrow_weth
    ? sub(local.lp_required_weth_for_wbtc, local.incremental_borrow_weth)
    : units("0", asset.weth_eth)
  )
  univ4_weth_spot_used = (
    local.allow_new_lp_deploy && local.lp_range_active
    ? min(local.available_spot_weth_for_lp, local.lp_weth_shortfall_after_borrow)
    : units("0", asset.weth_eth)
  )
  lp_paired_weth = (
    local.allow_new_lp_deploy && local.lp_range_active
    ? add(local.incremental_borrow_weth, local.univ4_weth_spot_used)
    : units("0", asset.weth_eth)
  )
  unallocated_spot_weth_reserve = sub(local.available_spot_weth_for_lp, local.univ4_weth_spot_used)
  weth_allocation_sum = add(
    local.effective_gas_reserve_weth,
    add(local.wsteth_collateral_weth, add(local.univ4_weth_spot_used, local.unallocated_spot_weth_reserve))
  )

  # If available WETH is below `lp_required_weth_for_wbtc`, scale paired WBTC proportionally via
  # exact 14-bit floor ratio `floor(lp_paired_weth * 10000 / lp_required_weth_for_wbtc)`.
  lp_req_pos = local.lp_required_weth_for_wbtc > units("0", asset.weth_eth) && local.lp_paired_weth > units("0", asset.weth_eth)
  lp_num_10k = mul_div_down(local.lp_paired_weth, 10000, 1)
  lc_13      = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, 8192, 1) ? 8192 : 0
  lc_12      = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_13 + 4096, 1) ? local.lc_13 + 4096 : local.lc_13
  lc_11      = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_12 + 2048, 1) ? local.lc_12 + 2048 : local.lc_12
  lc_10      = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_11 + 1024, 1) ? local.lc_11 + 1024 : local.lc_11
  lc_9       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_10 + 512, 1) ? local.lc_10 + 512 : local.lc_10
  lc_8       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_9 + 256, 1) ? local.lc_9 + 256 : local.lc_9
  lc_7       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_8 + 128, 1) ? local.lc_8 + 128 : local.lc_8
  lc_6       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_7 + 64, 1) ? local.lc_7 + 64 : local.lc_7
  lc_5       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_6 + 32, 1) ? local.lc_6 + 32 : local.lc_6
  lc_4       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_5 + 16, 1) ? local.lc_5 + 16 : local.lc_5
  lc_3       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_4 + 8, 1) ? local.lc_4 + 8 : local.lc_4
  lc_2       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_3 + 4, 1) ? local.lc_3 + 4 : local.lc_3
  lc_1       = local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_2 + 2, 1) ? local.lc_2 + 2 : local.lc_2
  lp_weth_coverage_bps = min(
    local.lp_req_pos && local.lp_num_10k >= mul_div_down(local.lp_required_weth_for_wbtc, local.lc_1 + 1, 1) ? local.lc_1 + 1 : local.lc_1,
    10000
  )

  univ4_wbtc_funded_sats = (
    local.lp_req_pos
    ? (local.lp_paired_weth >= local.lp_required_weth_for_wbtc ? local.univ4_wbtc_budget_sats : mul_div_down(local.univ4_wbtc_budget_sats, local.lp_weth_coverage_bps, 10000))
    : 0
  )
  unallocated_wbtc_sats     = sub(local.univ4_wbtc_budget_sats, local.univ4_wbtc_funded_sats)
  univ4_wbtc_funded         = raw(local.univ4_wbtc_funded_sats, asset.wbtc_eth)
  unallocated_wbtc_reserve  = raw(local.unallocated_wbtc_sats, asset.wbtc_eth)
  wbtc_allocation_sum       = add(local.aave_wbtc_collateral, add(local.morpho_wbtc_collateral, add(local.univ4_wbtc_funded, local.unallocated_wbtc_reserve)))

  univ4_wbtc_funded_eth_equiv_weth = raw(mul_div_down(local.univ4_wbtc_funded_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  univ4_total_lp_nav_weth          = add(local.univ4_wbtc_funded_eth_equiv_weth, local.lp_paired_weth)

  should_supply_aave_wsteth = local.allow_new_lp_deploy && local.wsteth_collateral_weth > units("0", asset.weth_eth)
  should_supply_aave_wbtc   = local.allow_new_lp_deploy && local.aave_wbtc_collateral > units("0", asset.wbtc_eth)
  should_supply_morpho_wbtc = local.allow_new_lp_deploy && local.morpho_wbtc_collateral > units("0", asset.wbtc_eth)
  should_deploy_univ4_lp    = local.allow_new_lp_deploy && local.lp_range_active && local.univ4_wbtc_funded_sats > 0 && local.lp_paired_weth > units("0", asset.weth_eth)
  should_deploy_lp_hedged   = local.should_deploy_univ4_lp && local.allow_new_hedge_borrow
  should_deploy_lp_spot     = local.should_deploy_univ4_lp && !local.allow_new_hedge_borrow
  should_deploy_lp_topup    = local.should_deploy_lp_hedged && local.univ4_weth_spot_used > units("0", asset.weth_eth)

  # === Emergency Deleverage / Repay Guard (Explicit Withdrawable WETH + WBTC Swap Liquidity) ===
  health_shortfall_bps = (
    local.is_health_breached && local.effective_target_health_bps > input.observed_health_bps
    ? sub(local.effective_target_health_bps, input.observed_health_bps)
    : 0
  )
  # Exact ceiling WETH repay restoring HF from `observed_health_bps` back to `>= effective_target_health_bps`.
  deleverage_repay_weth = (
    local.is_health_breached
    ? mul_div_up(input.active_debt_weth, local.health_shortfall_bps, local.effective_target_health_bps)
    : units("0", asset.weth_eth)
  )

  # Use verified withdrawable WETH first; convert WBTC shortfall via slippage-bounded WBTC -> WETH swap.
  effective_deleverage_slippage_bps = input.deleverage_swap_slippage_bps <= bps(30) ? input.deleverage_swap_slippage_bps : bps(30)
  deleverage_direct_weth            = local.is_health_breached ? min(local.deleverage_repay_weth, input.lp_withdrawable_weth) : units("0", asset.weth_eth)
  deleverage_weth_shortfall         = sub(local.deleverage_repay_weth, local.deleverage_direct_weth)

  lp_withdrawable_wbtc_gross_weth = raw(mul_div_down(input.lp_withdrawable_wbtc_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  lp_withdrawable_wbtc_min_weth   = sub(local.lp_withdrawable_wbtc_gross_weth, apply_bps_up(local.lp_withdrawable_wbtc_gross_weth, local.effective_deleverage_slippage_bps))
  total_verified_deleverage_weth_liquidity = add(input.lp_withdrawable_weth, local.lp_withdrawable_wbtc_min_weth)

  deleverage_liquidity_sufficient = (
    local.is_health_breached
    && local.deleverage_repay_weth > units("0", asset.weth_eth)
    && local.total_verified_deleverage_weth_liquidity >= local.deleverage_repay_weth
  )

  # Exact 14-bit ceiling fraction `ceil(deleverage_weth_shortfall * 10000 / lp_withdrawable_wbtc_min_weth)`.
  need_wbtc_calc = local.deleverage_liquidity_sufficient && local.deleverage_weth_shortfall > units("0", asset.weth_eth) && local.lp_withdrawable_wbtc_min_weth > units("0", asset.weth_eth)
  dl_num_10k     = mul_div_down(local.deleverage_weth_shortfall, 10000, 1)
  dl_13          = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, 8192, 1) ? 8192 : 0
  dl_12          = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_13 + 4096, 1) ? local.dl_13 + 4096 : local.dl_13
  dl_11          = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_12 + 2048, 1) ? local.dl_12 + 2048 : local.dl_12
  dl_10          = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_11 + 1024, 1) ? local.dl_11 + 1024 : local.dl_11
  dl_9           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_10 + 512, 1) ? local.dl_10 + 512 : local.dl_10
  dl_8           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_9 + 256, 1) ? local.dl_9 + 256 : local.dl_9
  dl_7           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_8 + 128, 1) ? local.dl_8 + 128 : local.dl_8
  dl_6           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_7 + 64, 1) ? local.dl_7 + 64 : local.dl_7
  dl_5           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_6 + 32, 1) ? local.dl_6 + 32 : local.dl_6
  dl_4           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_5 + 16, 1) ? local.dl_5 + 16 : local.dl_5
  dl_3           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_4 + 8, 1) ? local.dl_4 + 8 : local.dl_4
  dl_2           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_3 + 4, 1) ? local.dl_3 + 4 : local.dl_3
  dl_1           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_2 + 2, 1) ? local.dl_2 + 2 : local.dl_2
  dl_0           = local.need_wbtc_calc && local.dl_num_10k > mul_div_down(local.lp_withdrawable_wbtc_min_weth, local.dl_1 + 1, 1) ? local.dl_1 + 1 : local.dl_1
  shortfall_of_wbtc_bps = local.need_wbtc_calc ? min(add(local.dl_0, 1), 10000) : 0

  deleverage_wbtc_swap_in_sats = (
    local.need_wbtc_calc
    ? min(input.lp_withdrawable_wbtc_sats, add(mul_div_up(input.lp_withdrawable_wbtc_sats, local.shortfall_of_wbtc_bps, 10000), 1))
    : 0
  )
  deleverage_wbtc_swap_in       = raw(local.deleverage_wbtc_swap_in_sats, asset.wbtc_eth)
  deleverage_swapped_weth_gross = raw(mul_div_down(local.deleverage_wbtc_swap_in_sats * 10000000000, input.btc_eth_price_e4, 10000), asset.weth_eth)
  swapped_weth_min_out          = sub(local.deleverage_swapped_weth_gross, apply_bps_up(local.deleverage_swapped_weth_gross, local.effective_deleverage_slippage_bps))

  # Only emit unwind/repay and claim restored health when verified WETH + swapped min-out >= repay.
  should_deleverage = (
    local.deleverage_liquidity_sufficient
    && add(local.deleverage_direct_weth, local.swapped_weth_min_out) >= local.deleverage_repay_weth
  )
  deleverage_wbtc_swap_needed    = local.should_deleverage && local.deleverage_wbtc_swap_in_sats > 0
  should_deleverage_direct_repay = local.should_deleverage && local.deleverage_direct_weth > units("0", asset.weth_eth)
  deleverage_unfunded_shortfall_weth = (
    local.is_health_breached && !local.should_deleverage && local.deleverage_repay_weth > local.total_verified_deleverage_weth_liquidity
    ? sub(local.deleverage_repay_weth, local.total_verified_deleverage_weth_liquidity)
    : units("0", asset.weth_eth)
  )

  # === Total Post-Action Debt & Exact Post-Borrow / Post-Deleverage Health Factor ===
  total_post_borrow_debt_weth = (
    local.should_deleverage
    ? sub(input.active_debt_weth, local.deleverage_repay_weth)
    : add(input.active_debt_weth, local.incremental_borrow_weth)
  )
  effective_post_action_coll_weth = (
    local.is_health_breached
    ? local.existing_liq_weighted_coll_weth
    : local.total_post_action_liq_weighted_coll_weth
  )

  # Exact 20-bit integer floor division `floor(effective_post_action_coll_weth * 10000 / total_post_borrow_debt_weth)` (0..104.85x).
  has_post_debt = local.total_post_borrow_debt_weth > units("0", asset.weth_eth)
  hf_num_10k    = mul_div_down(local.effective_post_action_coll_weth, 10000, 1)
  hf_19         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, 524288, 1) ? 524288 : 0
  hf_18         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_19 + 262144, 1) ? local.hf_19 + 262144 : local.hf_19
  hf_17         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_18 + 131072, 1) ? local.hf_18 + 131072 : local.hf_18
  hf_16         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_17 + 65536, 1) ? local.hf_17 + 65536 : local.hf_17
  hf_15         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_16 + 32768, 1) ? local.hf_16 + 32768 : local.hf_16
  hf_14         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_15 + 16384, 1) ? local.hf_15 + 16384 : local.hf_15
  hf_13         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_14 + 8192, 1) ? local.hf_14 + 8192 : local.hf_14
  hf_12         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_13 + 4096, 1) ? local.hf_13 + 4096 : local.hf_13
  hf_11         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_12 + 2048, 1) ? local.hf_12 + 2048 : local.hf_12
  hf_10         = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_11 + 1024, 1) ? local.hf_11 + 1024 : local.hf_11
  hf_9          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_10 + 512, 1) ? local.hf_10 + 512 : local.hf_10
  hf_8          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_9 + 256, 1) ? local.hf_9 + 256 : local.hf_9
  hf_7          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_8 + 128, 1) ? local.hf_8 + 128 : local.hf_8
  hf_6          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_7 + 64, 1) ? local.hf_7 + 64 : local.hf_7
  hf_5          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_6 + 32, 1) ? local.hf_6 + 32 : local.hf_6
  hf_4          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_5 + 16, 1) ? local.hf_5 + 16 : local.hf_5
  hf_3          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_4 + 8, 1) ? local.hf_4 + 8 : local.hf_4
  hf_2          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_3 + 4, 1) ? local.hf_3 + 4 : local.hf_3
  hf_1          = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_2 + 2, 1) ? local.hf_2 + 2 : local.hf_2
  computed_post_action_hf_bps = local.has_post_debt && local.hf_num_10k >= mul_div_down(local.total_post_borrow_debt_weth, local.hf_1 + 1, 1) ? local.hf_1 + 1 : local.hf_1

  projected_post_borrow_health_bps = (
    local.is_health_breached && !local.should_deleverage
    ? input.observed_health_bps
    : local.computed_post_action_hf_bps
  )
  deleverage_health_restored = (
    local.should_deleverage
    && (!local.has_post_debt || local.projected_post_borrow_health_bps >= local.effective_target_health_bps)
  )
  liquidation_drop_buffer_bps = (
    local.has_post_debt
    ? (local.projected_post_borrow_health_bps > 10000 ? mul_div_down(sub(local.projected_post_borrow_health_bps, 10000), 10000, local.projected_post_borrow_health_bps) : 0)
    : 10000
  )

  # === Exact Zero-Float `isqrt` Upside (+move) & Downside (-move) Concentrated IL Shocks ===
  # Evaluates exact Uniswap v3/v4 concentrated-liquidity value vs HODL across symmetric range
  # `[P_0 / k, P_0 * k]` (where `k = 1 + range_half_width_bps / 10000`), handling BOTH in-range
  # and out-of-range exits (e.g., at ±15% range and ±20% move: upside ~581 bps, downside ~790 bps).
  stress_move_u256 = apply_bps_down(10000, input.btc_eth_stress_move_bps)
  half_width_u256  = apply_bps_down(10000, input.range_half_width_bps)
  k_ratio_bps      = add(10000, local.half_width_u256)

  # Fixed-point scale S = 1e8 (P_0 = 1 -> s0 = 1e8, L = 1e12).
  il_scale_s = 100000000
  il_l_unit  = 1000000000000
  il_s0      = local.il_scale_s
  il_sb      = isqrt(local.k_ratio_bps * 1000000000000)
  il_sa      = isqrt(mul_div_down(10000000000000000, 10000, local.k_ratio_bps))
  il_band_ok = local.il_sb > local.il_s0 && local.il_s0 > local.il_sa

  # Initial LP holdings `(x0, y0)` at `P_0 = 1.0`.
  il_x0 = local.il_band_ok ? mul_div_down(local.il_l_unit * local.il_scale_s, sub(local.il_sb, local.il_s0), local.il_s0 * local.il_sb) : 0
  il_y0 = local.il_band_ok ? mul_div_down(local.il_l_unit, sub(local.il_s0, local.il_sa), local.il_scale_s) : 0

  # Upside shock: `P_up = P_0 * (1 + move_bps / 10000)` (in-range or 100% WETH out-of-range above `sb`).
  up_ratio_bps = add(10000, local.stress_move_u256)
  il_s_up      = isqrt(local.up_ratio_bps * 1000000000000)
  up_v_hodl    = add(mul_div_down(local.il_x0, local.up_ratio_bps, 10000), local.il_y0)
  up_v_lp = (
    !local.il_band_ok
    ? 0
    : (
      local.il_s_up >= local.il_sb
      ? mul_div_down(local.il_l_unit, sub(local.il_sb, local.il_sa), local.il_scale_s)
      : add(
        mul_div_down(mul_div_down(local.il_l_unit * local.il_scale_s, sub(local.il_sb, local.il_s_up), local.il_s_up * local.il_sb), local.up_ratio_bps, 10000),
        mul_div_down(local.il_l_unit, sub(local.il_s_up, local.il_sa), local.il_scale_s)
      )
    )
  )
  upside_il_bps = (
    local.il_band_ok && local.up_v_hodl > 0 && local.up_v_hodl > local.up_v_lp
    ? mul_div_up(sub(local.up_v_hodl, local.up_v_lp), 10000, local.up_v_hodl)
    : 0
  )

  # Downside shock: `P_dn = P_0 * max(0, 1 - move_bps / 10000)` (in-range or 100% WBTC out-of-range below `sa`).
  dn_ratio_bps = local.stress_move_u256 < 10000 ? sub(10000, local.stress_move_u256) : 0
  il_s_dn      = local.dn_ratio_bps > 0 ? isqrt(local.dn_ratio_bps * 1000000000000) : 0
  dn_v_hodl    = add(mul_div_down(local.il_x0, local.dn_ratio_bps, 10000), local.il_y0)
  dn_v_lp = (
    !local.il_band_ok || local.dn_ratio_bps == 0
    ? 0
    : (
      local.il_s_dn <= local.il_sa
      ? mul_div_down(mul_div_down(local.il_l_unit * local.il_scale_s, sub(local.il_sb, local.il_sa), local.il_sa * local.il_sb), local.dn_ratio_bps, 10000)
      : add(
        mul_div_down(mul_div_down(local.il_l_unit * local.il_scale_s, sub(local.il_sb, local.il_s_dn), local.il_s_dn * local.il_sb), local.dn_ratio_bps, 10000),
        mul_div_down(local.il_l_unit, sub(local.il_s_dn, local.il_sa), local.il_scale_s)
      )
    )
  )
  downside_il_bps = (
    local.il_band_ok && local.dn_v_hodl > 0 && local.dn_v_hodl > local.dn_v_lp
    ? mul_div_up(sub(local.dn_v_hodl, local.dn_v_lp), 10000, local.dn_v_hodl)
    : 0
  )

  worst_case_il_bps     = max(local.upside_il_bps, local.downside_il_bps)
  il_stress_buffer_weth = mul_div_up(local.univ4_total_lp_nav_weth, local.worst_case_il_bps, 10000)

  # === Comprehensive Annual Risk-Adjusted Yield Accounting (Funded Capital Only, Zero Floats) ===
  annual_lido_yield_weth   = local.should_supply_aave_wsteth ? apply_bps_down(local.wsteth_post_swap_min_weth, input.lido_staking_apr_bps) : units("0", asset.weth_eth)
  annual_aave_yield_weth   = apply_bps_down(local.new_aave_total_coll_weth, input.aave_supply_apr_bps)
  annual_morpho_yield_weth = local.should_supply_morpho_wbtc ? apply_bps_down(local.morpho_wbtc_eth_equiv_weth, input.morpho_wbtc_apr_bps) : units("0", asset.weth_eth)
  annual_univ4_fees_weth   = local.should_deploy_univ4_lp ? apply_bps_down(local.univ4_total_lp_nav_weth, input.univ4_fee_apr_bps) : units("0", asset.weth_eth)

  gross_annual_income_weth = add(
    add(local.annual_lido_yield_weth, local.annual_aave_yield_weth),
    add(local.annual_morpho_yield_weth, local.annual_univ4_fees_weth)
  )
  annual_borrow_cost_weth       = apply_bps_up(local.incremental_borrow_weth, input.weth_borrow_apr_bps)
  annual_total_debt_cost_weth   = apply_bps_up(local.total_post_borrow_debt_weth, input.weth_borrow_apr_bps)
  net_pre_il_positive           = local.gross_annual_income_weth >= local.annual_borrow_cost_weth
  net_annual_pre_il_weth        = local.net_pre_il_positive ? sub(local.gross_annual_income_weth, local.annual_borrow_cost_weth) : units("0", asset.weth_eth)

  # Amortize 50% of one worst-case stress-move IL buffer as an annual risk reserve against LP fees.
  annual_il_reserve_weth   = mul_div_up(local.il_stress_buffer_weth, 1, 2)
  net_risk_adj_positive    = local.net_annual_pre_il_weth >= local.annual_il_reserve_weth
  net_risk_adj_annual_weth = local.net_risk_adj_positive ? sub(local.net_annual_pre_il_weth, local.annual_il_reserve_weth) : units("0", asset.weth_eth)

  # Days of Uniswap v4 concentrated swap fees required to earn back one worst-case stress-move IL shock.
  univ4_fee_apr_u256 = apply_bps_down(10000, input.univ4_fee_apr_bps)
  il_breakeven_days  = local.should_deploy_univ4_lp && local.univ4_fee_apr_u256 > 0 ? mul_div_up(local.worst_case_il_bps, 365, local.univ4_fee_apr_u256) : 0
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

# Live-verified Ethereum Mainnet MetaMorpho ERC-4626 WBTC Vault (`gtWBTCc`, `0x443d...f9b2`).
position "morpho_wbtc_reserve_pos" {
  parent           = position.mainnet_wbtc_root
  chain            = "mainnet"
  protocol         = "morpho_blue"
  receipt_standard = "erc4626"
  receipt_asset    = asset.metamorpho_gtwbtcc_eth
  pool_address     = local.metamorpho_gtwbtcc
  base_currency    = asset.weth_eth
  layer_kind       = "metamorpho_erc4626_vault"
}

# Canonical Ethereum Mainnet Uniswap v4 PositionManager ERC-721 LP receipt (`UNI-V4-POSM`,
# `0xbD21...ee9e`) bound to PoolManager `0x0000...8A90` and explicit WBTC/WETH PoolKey.
position "univ4_wbtc_weth_lp_pos" {
  parent           = position.mainnet_weth_root
  chain            = "mainnet"
  protocol         = "uniswap_v4"
  receipt_standard = "erc721"
  receipt_asset    = asset.univ4_posm_eth
  pool_address     = local.univ4_pool_manager
  base_currency    = asset.weth_eth
  layer_kind       = "clmm_lp_nft"
}

# === Normal Regime: Collateral Supply + Bounded Incremental Hedge Borrow + Tick-Matched LP ===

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
  position = position.morpho_wbtc_reserve_pos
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
  amount             = local.incremental_borrow_weth
  interest_rate_mode = "variable"
}

deposit "deploy_univ4_hedged_wbtc_weth_lp" {
  when     = local.should_deploy_lp_hedged
  position = position.univ4_wbtc_weth_lp_pos
  chain    = "mainnet"
  protocol = "uniswap_v4"
  assets = {
    (asset.wbtc_eth) = local.univ4_wbtc_funded
    (asset.weth_eth) = borrow.open_weth_hedge_borrow.outputs.borrowed
  }
}

deposit "deploy_univ4_spot_weth_topup" {
  when     = local.should_deploy_lp_topup
  position = position.univ4_wbtc_weth_lp_pos
  chain    = "mainnet"
  protocol = "uniswap_v4"
  asset    = asset.weth_eth
  amount   = local.univ4_weth_spot_used
}

deposit "deploy_univ4_spot_wbtc_weth_lp" {
  when     = local.should_deploy_lp_spot
  position = position.univ4_wbtc_weth_lp_pos
  chain    = "mainnet"
  protocol = "uniswap_v4"
  assets = {
    (asset.wbtc_eth) = local.univ4_wbtc_funded
    (asset.weth_eth) = local.univ4_weth_spot_used
  }
}

update "set_univ4_wbtc_weth_tick_range" {
  when             = local.should_deploy_univ4_lp
  position         = position.univ4_wbtc_weth_lp_pos
  chain            = "mainnet"
  tick_lower       = input.v4_tick_lower
  tick_upper       = input.v4_tick_upper
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = false
}

# === Emergency Deleverage Regime (`observed_health_bps < effective_health_floor_bps` [>= 16500]) ===
# Uses verified withdrawable WETH first, swaps any WBTC shortfall via slippage-bounded WBTC -> WETH,
# and ONLY emits unwind/repay actions when verified WETH liquidity covers the full required repayment.

withdraw "deleverage_unwind_univ4_lp" {
  when     = local.should_deleverage
  position = position.univ4_wbtc_weth_lp_pos
  chain    = "mainnet"
  amount   = local.deleverage_repay_weth
}

repay "deleverage_repay_aave_weth_direct" {
  when     = local.should_deleverage_direct_repay
  protocol = "aave_v3"
  market   = address("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")
  chain    = "mainnet"
  asset    = asset.weth_eth
  amount   = local.deleverage_direct_weth
}

swap "deleverage_swap_wbtc_to_weth" {
  when             = local.deleverage_wbtc_swap_needed
  chain            = "mainnet"
  asset_in         = asset.wbtc_eth
  asset_out        = asset.weth_eth
  amount_in        = local.deleverage_wbtc_swap_in
  max_slippage_bps = local.effective_deleverage_slippage_bps
  gas_aware        = true
}

repay "deleverage_repay_aave_weth_from_swap" {
  when     = local.deleverage_wbtc_swap_needed
  protocol = "aave_v3"
  market   = address("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")
  chain    = "mainnet"
  asset    = asset.weth_eth
  amount   = swap.deleverage_swap_wbtc_to_weth.outputs.amount_out
}

# === Comprehensive Desk Custody, Allocation, Health Corridor, IL & Yield Outputs ===

output "univ4_pool_key" {
  value = {
    pool_manager       = local.univ4_pool_manager
    position_manager   = local.univ4_position_manager
    currency0          = local.univ4_currency0
    currency1          = local.univ4_currency1
    fee                = local.univ4_pool_fee
    tick_spacing       = local.univ4_tick_spacing
    hooks              = local.univ4_hooks
    pool_id            = local.univ4_pool_id
    metamorpho_gtwbtcc = local.metamorpho_gtwbtcc
  }
  description = "Live-verified Mainnet Uniswap v4 PositionManager (ERC-721), WBTC/WETH PoolKey, and MetaMorpho `gtWBTCc` ERC-4626 vault"
}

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

output "univ4_weth_spot_used" {
  value       = local.univ4_weth_spot_used
  description = "Spot WETH deployed into Uniswap v4 WBTC/WETH LP (beyond delta-hedged borrowed WETH)"
}

output "unallocated_spot_weth_reserve" {
  value       = local.unallocated_spot_weth_reserve
  description = "Unallocated spot WETH retained in wallet (excluded from LP NAV and earning 0% LP fees)"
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
  description = "WBTC reserve supplied into MetaMorpho `gtWBTCc` ERC-4626 vault"
}

output "univ4_wbtc_funded" {
  value       = local.univ4_wbtc_funded
  description = "Exact tick-matched WBTC leg funded into Uniswap v4 WBTC/WETH LP"
}

output "unallocated_wbtc_reserve" {
  value       = local.unallocated_wbtc_reserve
  description = "Unallocated WBTC retained in wallet when WETH-constrained or out-of-range"
}

output "wbtc_allocation_sum" {
  value       = local.wbtc_allocation_sum
  description = "Exact WBTC integer conservation sum (`== wbtc_capital`)"
}

output "total_desk_nav_weth" {
  value       = local.total_desk_nav_weth
  description = "Combined BTC+ETH desk NAV valued in Mainnet WETH at `btc_eth_price_e4`"
}

output "lp_required_weth_for_wbtc" {
  value       = local.lp_required_weth_for_wbtc
  description = "Tick-derived exact WETH pairing requirement for the LP WBTC budget at `btc_eth_price_e4` and `v4_tick_lower..v4_tick_upper`"
}

output "lp_paired_weth" {
  value       = local.lp_paired_weth
  description = "Actual funded WETH leg in Uniswap v4 LP (`incremental_borrow_weth + univ4_weth_spot_used`)"
}

output "univ4_total_lp_nav_weth" {
  value       = local.univ4_total_lp_nav_weth
  description = "Actual tick-matched funded Uniswap v4 WBTC/WETH LP NAV in WETH (never overstated)"
}

output "effective_health_floor_bps" {
  value       = local.effective_health_floor_bps
  description = "Mandate-clamped emergency deleverage floor in bps (`max(input.health_floor_bps, 16500)`)"
}

output "effective_target_health_bps" {
  value       = local.effective_target_health_bps
  description = "Mandate-clamped target health factor in bps (`max(input.target_health_bps, 20000)`)"
}

output "existing_liq_weighted_coll_weth" {
  value       = local.existing_liq_weighted_coll_weth
  description = "Implied existing Aave v3 liquidation-weighted collateral (`active_debt_weth * observed_health_bps / 10000`)"
}

output "new_liq_weighted_coll_weth" {
  value       = local.new_liq_weighted_coll_weth
  description = "Incremental post-slippage liquidation-weighted collateral added on Aave v3"
}

output "total_post_action_liq_weighted_coll_weth" {
  value       = local.total_post_action_liq_weighted_coll_weth
  description = "Total post-action liquidation-weighted collateral (`existing + new`) backing total debt"
}

output "max_total_debt_at_target_weth" {
  value       = local.max_total_debt_at_target_weth
  description = "Maximum total WETH debt maintaining `effective_target_health_bps` (>= 2.00x)"
}

output "incremental_borrow_weth" {
  value       = local.incremental_borrow_weth
  description = "Actual incremental WETH hedge borrow (bounded by cap - active_debt, target HF, carry, and LP pairing need)"
}

output "total_post_borrow_debt_weth" {
  value       = local.total_post_borrow_debt_weth
  description = "Total post-action Aave v3 WETH debt (`active_debt_weth + incremental_borrow_weth` or post-deleverage remaining debt)"
}

output "borrow_cap_binding" {
  value       = local.borrow_cap_binding
  description = "Whether the 40 WETH `risk_mandate.health.borrow_cap` constrained desired total debt"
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
  description = "Whether health corridor, positive carry, borrow cap, and funded LP liquidity permit incremental WETH borrow"
}

output "is_health_breached" {
  value       = local.is_health_breached
  description = "Whether `observed_health_bps < effective_health_floor_bps` (>= 16500), triggering emergency deleverage"
}

output "health_buffer_bps" {
  value       = local.health_buffer_bps
  description = "Headroom in bps between `observed_health_bps` and `effective_health_floor_bps`"
}

output "projected_post_borrow_health_bps" {
  value       = local.projected_post_borrow_health_bps
  description = "Exact integer post-action Aave v3 health factor (bps) computed over total post-action collateral and total post-borrow/post-deleverage debt"
}

output "liquidation_drop_buffer_bps" {
  value       = local.liquidation_drop_buffer_bps
  description = "Collateral value drawdown (bps) tolerated before hitting 1.00x Aave v3 liquidation"
}

output "deleverage_repay_weth" {
  value       = local.deleverage_repay_weth
  description = "Required ceiling-rounded WETH repay to restore HF strictly >= `effective_target_health_bps` when breached"
}

output "deleverage_direct_weth" {
  value       = local.deleverage_direct_weth
  description = "Direct WETH drawn from `lp_withdrawable_weth` before any WBTC -> WETH conversion"
}

output "deleverage_wbtc_swap_needed" {
  value       = local.deleverage_wbtc_swap_needed
  description = "Whether emergency deleverage executes a slippage-bounded WBTC -> WETH swap to cover WETH shortfall"
}

output "deleverage_wbtc_swap_in" {
  value       = local.deleverage_wbtc_swap_in
  description = "Exact WBTC amount converted via `deleverage_swap_wbtc_to_weth` to cover WETH repayment shortfall after slippage"
}

output "swapped_weth_min_out" {
  value       = local.swapped_weth_min_out
  description = "Minimum slippage-bounded WETH output from emergency WBTC -> WETH conversion"
}

output "total_verified_deleverage_weth_liquidity" {
  value       = local.total_verified_deleverage_weth_liquidity
  description = "Total verified WETH liquidity available from bound LP (`lp_withdrawable_weth + lp_withdrawable_wbtc_min_weth`)"
}

output "deleverage_liquidity_sufficient" {
  value       = local.deleverage_liquidity_sufficient
  description = "Whether verified LP WETH + post-slippage WBTC swap liquidity covers full `deleverage_repay_weth`"
}

output "deleverage_health_restored" {
  value       = local.deleverage_health_restored
  description = "True ONLY when verified deleverage executes and restores post-repay HF >= `effective_target_health_bps`"
}

output "deleverage_unfunded_shortfall_weth" {
  value       = local.deleverage_unfunded_shortfall_weth
  description = "Uncovered WETH repayment shortfall when breached LP liquidity is insufficient (0 when funded or healthy)"
}

output "upside_il_bps" {
  value       = local.upside_il_bps
  description = "Exact zero-float concentrated IL (bps) under upside `+btc_eth_stress_move_bps` shock (handles out-of-range)"
}

output "downside_il_bps" {
  value       = local.downside_il_bps
  description = "Exact zero-float concentrated IL (bps) under downside `-btc_eth_stress_move_bps` shock (handles out-of-range; ~790 bps at ±15% range / -20% move)"
}

output "worst_case_il_bps" {
  value       = local.worst_case_il_bps
  description = "Conservative worst-case concentrated IL shock `max(upside_il_bps, downside_il_bps)` (bps)"
}

output "il_stress_buffer_weth" {
  value       = local.il_stress_buffer_weth
  description = "Worst-case stress-move concentrated IL buffer in WETH on funded LP NAV (ceiling-rounded)"
}

output "il_breakeven_days" {
  value       = local.il_breakeven_days
  description = "Days of Uniswap v4 swap fees required to earn back one worst-case stress-move concentrated IL shock"
}

output "gross_annual_income_weth" {
  value       = local.gross_annual_income_weth
  description = "Projected gross annual desk income (Lido + Aave + MetaMorpho gtWBTCc + funded Uniswap v4 fees) in WETH"
}

output "annual_borrow_cost_weth" {
  value       = local.annual_borrow_cost_weth
  description = "Projected annual interest cost on incremental WETH hedge borrow (ceiling-rounded)"
}

output "annual_total_debt_cost_weth" {
  value       = local.annual_total_debt_cost_weth
  description = "Projected annual interest cost across total post-action WETH debt (`total_post_borrow_debt_weth`)"
}

output "net_annual_pre_il_weth" {
  value       = local.net_annual_pre_il_weth
  description = "Projected net annual desk yield in WETH after incremental borrow interest (before IL reserve)"
}

output "annual_il_reserve_weth" {
  value       = local.annual_il_reserve_weth
  description = "Annualized IL risk reserve (50% of one worst-case stress-move concentrated IL buffer) in WETH"
}

output "net_risk_adj_annual_weth" {
  value       = local.net_risk_adj_annual_weth
  description = "Projected risk-adjusted net annual desk yield in WETH after borrow cost & worst-case IL reserve"
}

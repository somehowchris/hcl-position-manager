# Example 14 — Ethereum Mainnet BTC+ETH Delta-Hedged Uniswap v4 Institutional Desk
#
# Non-stablecoin BTC+ETH yield desk on Ethereum Mainnet combining 5 pinned ADR-025
# protocol modules (`uniswap_v4`, `aave_v3`, `lido`, `morpho_blue`, `weth`) with live
# RPC-verified Ethereum Mainnet contracts (verified via `cast` at Mainnet block 26539244,
# timestamp 1796176079):
#   - Live Mainnet Aave v3 `ProtocolDataProvider` (`0x7B4EB56E7CD4b454BA8ff71E4518426369a138a3`):
#       `wstETH` (`0x7f39...2Ca0`) LT = `8200 bps` (LTV 7900);
#       `WBTC`   (`0x2260...C599`) LT = `8500 bps` (LTV 8100).
#     Operator LT inputs are HARD-CAPPED at these verified on-chain ceilings (`<= 8200` / `<= 8500`,
#     strictly `> 0`) so no `--var` override can inflate collateral capacity or push true HF below
#     the `16,500 bps` mandate floor.
#   - Live Mainnet Uniswap v4 `StateView` (`0x7fFE42C4a5DEeA5b0feC41C94C136Cf115597227`):
#       Deepest active Mainnet BTC/ETH pool uses native `ETH` (`currency0 = 0x0000...0000`, 18 dec)
#       and `WBTC` (`currency1 = 0x2260...C599`, 8 dec), `fee = 500` (500 ppm = 5 bps / 0.05%),
#       `tickSpacing = 10`, `hooks = 0x0000...0000`,
#       `poolId = 0x599326d9cd5e1ea0893305c87d5ec3199e7f05e94d72159f35dea381479a615e`,
#       `slot0.sqrtPriceX96 = 132085324740748457775392`, `slot0.tick = -266102` (~35.982 ETH/WBTC),
#       `liquidity = 117,441,761,987,843,678` (1.174e17 active liquidity!).
#       Bound directly to canonical PositionManager `0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e`
#       (`UNI-V4-POSM`, ERC-721), unwrapping borrowed/spot `WETH -> native ETH` via `WETH9` before
#       funding strictly matched two-sided `(ETH, WBTC)` LP deposits (ZERO WETH-only top-up!).
#   - Exact zero-float `TickMath.getSqrtPriceAtTick` in pure `U256` unifies `v4_tick_lower`,
#     `v4_spot_tick`, and `v4_tick_upper` across spot valuation, two-sided ETH/WBTC LP pairing,
#     and singularity-free WAD (`1e18`) upside/downside concentrated IL shocks (accurate all the way
#     to full-range `[-887270, 887270]` -> exact `42` / `62` bps at ±20%!). Out-of-range or
#     misaligned (non-multiple-of-10) ticks cleanly prune BOTH LP deposit & borrow.
#   - Strict anti-naked-borrow gate: computes exact tick-matched WBTC capacity BEFORE enabling
#     `borrow`, pruning BOTH `borrow` and `deposit` whenever paired WBTC rounds to 0 sats.
#   - Live MetaMorpho `gtWBTCc` ERC-4626 vault (`0x443df5eEE3196e9b2Dd77CaBd3eA76C3dee8f9b2`,
#     `asset() = WBTC`, `decimals() = 18`, `totalAssets() = 12.79611604 WBTC`) serves as the
#     unencumbered WBTC reserve backing a REAL 4-hop emergency deleverage DAG:
#       `withdraw (gtWBTCc -> WBTC) -> swap (WBTC -> native ETH, exact-size Quoter-verified fee/impact + slippage floor) -> deposit (WETH9 wrap ETH -> WETH) -> repay (Aave v3 WETH)`.
#     Verified live on Mainnet Uniswap v4 Quoter (`0x52F0E24D1c21C8A0cB1e5a5dD6198556BD9E1203`,
#     PoolKey `(address(0), WBTC, 500, 10, address(0))`) at block 26539244 (`slot0.tick = -266102`)
#     for the EXACT size `13,965,668` WBTC sats: withdrawing `13,965,668` sats (sized with `20 bps`
#     fee/impact + `30 bps` max slippage = `50 bps` total haircut) quotes `5,021,220,047,898,076,847`
#     wei native ETH (`gasEstimate = 41549`), whose `-30 bps` worst-case floor
#     (`5,006,156,387,754,382,616` wei native ETH) strictly clears both `swapped_eth_min_out`
#     (`5,000,000,203,156,720,707` wei native ETH) and (after 1:1 WETH9 wrap) `deleverage_repay_weth`
#     (`5.000 WETH`).
#     Because AMM/CLMM price impact grows with trade size AND Uniswap v4 integer ceiling fee rounding
#     disproportionately penalizes tiny trades (e.g., 1 sat fee on 2 sats), ZERO proportional scaling
#     is permitted on either path: the pinned quote is valid ONLY for exact `13,965,668` sats at
#     `v4_spot_tick == -266102`, and any other withdrawal size or overridden spot tick remains
#     estimate-only (`deleverage_quote_verified = false`, `deleverage_estimated_only = true`,
#     0 emitted emergency actions) until an EXACT-SIZE live quote
#     (`verified_swap_quote_wbtc_sats == emergency_withdraw_wbtc_sats` + `verified_swap_quote_eth`)
#     clearing `swapped_eth_min_out` after slippage is supplied!
#   - Full-width unclipped `uint256` `projected_post_borrow_health_bps` via exact `mul_div_down`
#     (zero 20-bit / `1048575` saturation even at 1 wei of debt!).
#
# Try live CLI overrides:
#   # Normal healthy deployment (live ETH/WBTC tick -266102, range [-267600, -264600]):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl
#   # P1-2 LT cap immunity check (wstETH LT=10000 clamped to verified 8200 -> true HF >= 20000):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var active_debt_weth=0 --var aave_wbtc_share_bps=0 --var wsteth_liq_threshold_bps=10000 \
#     --var hedge_utilization_bps=10000 --var weth_capital=10
#   # P1-6 anti-naked-borrow 1-sat probe (0 borrow, 0 LP deposit):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var weth_capital=0 --var wbtc_capital_sats=1 --var aave_wbtc_share_bps=0 \
#     --var morpho_wbtc_share_bps=0 --var active_debt_weth=0.000001 \
#     --var observed_health_bps=20001 --var hedge_utilization_bps=10000
#   # P1-6 cap-constrained split funding (two matched 2-sided deposits, ZERO WETH-only top-up):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var weth_capital=100 --var active_debt_weth=37
#   # P1-7 emergency deleverage real 4-hop DAG (withdraw gtWBTCc -> swap WBTC->ETH -> wrap ETH->WETH -> repay Aave):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl --var observed_health_bps=15000
#   # 2-sat dust breach (fails closed: exact-size quote required; live v4 ceiling fee delivers only 0.000000359790780843 ETH):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var observed_health_bps=15000 --var active_debt_weth=0.000002
#   # Oversized breach outside pinned exact 13,965,668-sat quote (fails closed until exact-size quote clears floor):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var observed_health_bps=15000 --var active_debt_weth=1600 --var morpho_wbtc_deposited_sats=1200000000
#   # P1-7 empty MetaMorpho reserve fail-closed check (0 emergency actions, health_restored=false):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var observed_health_bps=15000 --var morpho_wbtc_deposited_sats=0
#   # P2-11 out-of-range ticks check (prunes LP + borrow cleanly):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var v4_tick_lower=260040 --var v4_tick_upper=260100
#   # Full-range CLMM IL probe (exact 42 / 62 bps Uniswap v2 ceiling IL + non-zero IL reserve):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var v4_tick_lower=-887270 --var v4_tick_upper=887270
#   # P2-11 full-width exact health on 1 wei debt (no 1048575 clipping):
#   hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
#     --var active_debt_weth=0.000000000000000001 --var hedge_utilization_bps=0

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

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

# === Live RPC-Verified Ethereum Mainnet Assets (Verified at Mainnet Block 26539244) ===

asset "eth_mainnet" {
  chain    = "mainnet"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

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
# Verified at Mainnet block 26539244: `symbol() = "gtWBTCc"`, `decimals() = 18`,
# `asset() = 0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599` (WBTC), `totalAssets() = 12.79611604 WBTC`.
asset "metamorpho_gtwbtcc_eth" {
  chain            = "mainnet"
  address          = "0x443df5eEE3196e9b2Dd77CaBd3eA76C3dee8f9b2"
  decimals         = 18
  symbol           = "gtWBTCc"
  receipt_standard = "erc4626"
}

# Canonical Ethereum Mainnet Uniswap v4 PositionManager ERC-721 LP receipt (`UNI-V4-POSM`).
# Verified at Mainnet block 26539244: `poolManager() = 0x000000000004444c5dc75cB358380D2e3dE08A90`.
asset "univ4_posm_eth" {
  chain            = "mainnet"
  address          = "0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"
  decimals         = 0
  symbol           = "UNI-V4-POSM"
  receipt_standard = "erc721"
}

# === Tight Institutional Hedge Risk Mandate ===

risk_mandate "btc_eth_delta_hedged_mandate" {
  chains             = ["mainnet"]
  protocols          = ["uniswap_v4", "aave_v3", "lido", "morpho_blue", "weth"]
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

# === Desk Capital & Sleeve Split Inputs ===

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

# === Lending Risk Parameters (Hard-Capped at Live Mainnet Aave v3 Ceilings) ===
# Verified on Mainnet Aave v3 ProtocolDataProvider (`0x7B4E...38a3`) at block 26539244:
#   wstETH liquidationThreshold = 8200 bps (hard cap); WBTC liquidationThreshold = 8500 bps (hard cap).

input "wsteth_liq_threshold_bps" {
  type        = "bps"
  default     = bps(8100)
  description = "Aave v3 Ethereum wstETH liquidation threshold (hard-capped at live verified 8200 bps, must be > 0)"
}

input "wbtc_liq_threshold_bps" {
  type        = "bps"
  default     = bps(7800)
  description = "Aave v3 Ethereum WBTC liquidation threshold (hard-capped at live verified 8500 bps, must be > 0)"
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
  description = "Observed live Aave v3 account health factor in bps; < `effective_health_floor_bps` triggers emergency deleverage"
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

# === Unencumbered MetaMorpho `gtWBTCc` Reserve for Wired Emergency Deleverage ===

input "morpho_wbtc_deposited_sats" {
  type        = "uint256"
  default     = 45000000
  description = "Existing unencumbered WBTC balance (sats) held in MetaMorpho `gtWBTCc` available for `withdraw -> swap -> wrap -> repay` deleverage (45000000 = 0.45 WBTC; set 0 to test fail-closed empty reserve)"
}

input "emergency_swap_fee_and_impact_bps" {
  type        = "bps"
  default     = bps(20)
  description = "Conservative allowance (bps) for Uniswap v4 pool fee (5 bps) + swap price impact (~2.8 bps verified via Mainnet Quoter 0x52F0...1203 at block 26539244) + ~12 bps cushion applied alongside `emergency_swap_slippage_bps`"
}

input "emergency_swap_slippage_bps" {
  type        = "bps"
  default     = bps(30)
  description = "Slippage cap (bps, bounded by mandate 30 bps) enforced on `emergency_swap_wbtc_to_eth` (combined with `emergency_swap_fee_and_impact_bps` = 50 bps default total haircut)"
}

input "verified_swap_quote_wbtc_sats" {
  type        = "uint256"
  default     = 0
  description = "Optional exact-size live Uniswap v4 Quoter input in WBTC sats (must equal `emergency_withdraw_wbtc_sats` exactly; zero proportional scaling)"
}

input "verified_swap_quote_eth" {
  type        = "quantity<asset.eth_mainnet>"
  default     = units("0", asset.eth_mainnet)
  description = "Optional exact-size live Uniswap v4 Quoter gross native ETH output for `verified_swap_quote_wbtc_sats`; post-slippage output must clear `swapped_eth_min_out` before emitting ready deleverage actions"
}

# === Unified Live Mainnet Uniswap v4 Native ETH/WBTC Tick Inputs (`fee=500` [500 ppm = 5 bps / 0.05%], `tickSpacing=10`) ===
# Verified on Mainnet StateView (`0x7fFE...7227`) at block 26539244:
#   currency0 = native ETH (0x0, 18 dec), currency1 = WBTC (0x2260..., 8 dec),
#   slot0.tick = -266102 (~35.982 ETH/WBTC), liquidity = 117,441,761,987,843,678.
# Spot valuation, two-sided ETH/WBTC pairing, AND upside/downside concentrated IL are ALL derived
# directly from these 3 ticks via exact zero-float `TickMath.getSqrtPriceAtTick` (zero disconnected params!).

input "v4_spot_tick" {
  type        = "int256"
  default     = -266102
  description = "Live StateView slot0.tick on Mainnet Uniswap v4 ETH/WBTC 5-bps pool (fee = 500, i.e., 500 ppm / 0.05%; -266102 at block 26539244 = ~35.982 ETH/WBTC)"
}

input "v4_tick_lower" {
  type        = "int256"
  default     = -267600
  description = "Lower Uniswap v4 ETH/WBTC tick bound (exact multiple of tickSpacing=10, < v4_spot_tick; -267600 = ~41.796 ETH/WBTC)"
}

input "v4_tick_upper" {
  type        = "int256"
  default     = -264600
  description = "Upper Uniswap v4 ETH/WBTC tick bound (exact multiple of tickSpacing=10, > v4_spot_tick; -264600 = ~30.964 ETH/WBTC)"
}

input "btc_eth_stress_move_bps" {
  type        = "bps"
  default     = bps(2000)
  description = "Stress relative WBTC/ETH price move in bps evaluated in BOTH upside (+) and downside (-) directions against actual `[v4_tick_lower, v4_tick_upper]` (2000 = ±20%)"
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
  description = "Expected annualized Uniswap v4 ETH/WBTC concentrated swap fee APR on funded LP NAV (1650 = 16.50%)"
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
  # === Live-Verified Mainnet Uniswap v4 Native ETH/WBTC PoolKey & MetaMorpho Identifiers ===
  # Verified at Mainnet block 26539244 (ts 1796176079) via StateView `0x7fFE...7227`:
  #   slot0.sqrtPriceX96 = 132085324740748457775392, slot0.tick = -266102,
  #   liquidity = 117,441,761,987,843,678.
  univ4_pool_manager     = address("0x000000000004444c5dc75cB358380D2e3dE08A90")
  univ4_position_manager = address("0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e")
  univ4_state_view       = address("0x7fFE42C4a5DEeA5b0feC41C94C136Cf115597227")
  univ4_currency0        = address("0x0000000000000000000000000000000000000000")
  univ4_currency1        = address("0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599")
  univ4_pool_fee         = 500
  univ4_tick_spacing     = 10
  univ4_hooks            = address("0x0000000000000000000000000000000000000000")
  univ4_pool_id          = bytes32("0x599326d9cd5e1ea0893305c87d5ec3199e7f05e94d72159f35dea381479a615e")
  weth9_address          = address("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")
  metamorpho_gtwbtcc     = address("0x443df5eEE3196e9b2Dd77CaBd3eA76C3dee8f9b2")
  aave_v3_pool_mainnet   = address("0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2")

  # === Verified Live Aave v3 Liquidation Threshold Hard Ceilings (Mainnet Block 26539244) ===
  verified_wsteth_lt_cap_bps = bps(8200)
  verified_wbtc_lt_cap_bps   = bps(8500)
  effective_wsteth_lt_bps    = input.wsteth_liq_threshold_bps <= local.verified_wsteth_lt_cap_bps ? input.wsteth_liq_threshold_bps : local.verified_wsteth_lt_cap_bps
  effective_wbtc_lt_bps      = input.wbtc_liq_threshold_bps <= local.verified_wbtc_lt_cap_bps ? input.wbtc_liq_threshold_bps : local.verified_wbtc_lt_cap_bps
  lt_inputs_valid            = local.effective_wsteth_lt_bps > bps(0) && local.effective_wbtc_lt_bps > bps(0)

  # === Mandate-Enforced Health Floors (Immune to Operator Override Weakening) ===
  mandate_health_floor_bps    = 16500
  mandate_target_health_bps   = 20000
  mandate_borrow_cap_weth     = units("40", asset.weth_eth)
  effective_health_floor_bps  = max(input.health_floor_bps, local.mandate_health_floor_bps)
  effective_target_health_bps = max(max(input.target_health_bps, local.mandate_target_health_bps), local.effective_health_floor_bps)
  is_health_breached          = input.observed_health_bps < local.effective_health_floor_bps
  health_buffer_bps           = local.is_health_breached ? 0 : sub(input.observed_health_bps, local.effective_health_floor_bps)

  # === Strict Uniswap v4 Tick Bounds, Spacing (10), and In-Range Validation ===
  clmm_min_tick_i256 = -887272
  clmm_max_tick_i256 = -(-887272)
  zero_i256          = -(-1) - (-(-1))
  two_i256           = -(-2)
  ts10_i256          = -(-10)

  spot_tick_valid = input.v4_spot_tick >= local.clmm_min_tick_i256 && input.v4_spot_tick <= local.clmm_max_tick_i256
  range_ticks_valid = (
    input.v4_tick_lower >= local.clmm_min_tick_i256
    && input.v4_tick_lower <= local.clmm_max_tick_i256
    && input.v4_tick_upper >= local.clmm_min_tick_i256
    && input.v4_tick_upper <= local.clmm_max_tick_i256
    && (input.v4_tick_lower % local.ts10_i256) == local.zero_i256
    && (input.v4_tick_upper % local.ts10_i256) == local.zero_i256
  )
  ticks_in_range_valid = (
    local.spot_tick_valid
    && local.range_ticks_valid
    && input.v4_tick_lower < input.v4_spot_tick
    && input.v4_spot_tick < input.v4_tick_upper
  )
  safe_spot_tick  = local.spot_tick_valid ? input.v4_spot_tick : -266102
  safe_tick_lower = local.ticks_in_range_valid ? input.v4_tick_lower : -267600
  safe_tick_upper = local.ticks_in_range_valid ? input.v4_tick_upper : -264600

  # === Exact Zero-Float Uniswap v4 `TickMath.getSqrtPriceAtTick` for (lower, spot, upper) ===
  # Canonical Q128.128 -> Q96 bit-decomposition constants matching Solidity TickMath bit-for-bit
  # across [-887272, 887272]. Used identically for valuation, two-sided LP pairing, and IL!
  tm_q128    = raw("0x100000000000000000000000000000000")
  tm_q96     = raw("0x1000000000000000000000000")
  tm_u256max = raw("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
  tm_m0      = raw("0xfffcb933bd6fad37aa2d162d1a594001")
  tm_m1      = raw("0xfff97272373d413259a46990580e213a")
  tm_m2      = raw("0xfff2e50f5f656932ef12357cf3c7fdcc")
  tm_m3      = raw("0xffe5caca7e10e4e61c3624eaa0941cd0")
  tm_m4      = raw("0xffcb9843d60f6159c9db58835c926644")
  tm_m5      = raw("0xff973b41fa98c081472e6896dfb254c0")
  tm_m6      = raw("0xff2ea16466c96a3843ec78b326b52861")
  tm_m7      = raw("0xfe5dee046a99a2a811c461f1969c3053")
  tm_m8      = raw("0xfcbe86c7900a88aedcffc83b479aa3a4")
  tm_m9      = raw("0xf987a7253ac413176f2b074cf7815e54")
  tm_m10     = raw("0xf3392b0822b70005940c7a398e4b70f3")
  tm_m11     = raw("0xe7159475a2c29b7443b29c7fa6e889d9")
  tm_m12     = raw("0xd097f3bdfd2022b8845ad8f792aa5825")
  tm_m13     = raw("0xa9f746462d870fdf8a65dc1f90e061e5")
  tm_m14     = raw("0x70d869a156d2a1b890bb3df62baf32f7")
  tm_m15     = raw("0x31be135f97d08fd981231505542fcfa6")
  tm_m16     = raw("0x9aa508b5b7a84e1c677de54f3e99bc9")
  tm_m17     = raw("0x5d6af8dedb81196699c329225ee604")
  tm_m18     = raw("0x2216e584f5fa1ea926041bedfe98")
  tm_m19     = raw("0x48a170391f7dc42444e8fa2")

  p2_1  = -(-2)
  p2_2  = -(-4)
  p2_3  = -(-8)
  p2_4  = -(-16)
  p2_5  = -(-32)
  p2_6  = -(-64)
  p2_7  = -(-128)
  p2_8  = -(-256)
  p2_9  = -(-512)
  p2_10 = -(-1024)
  p2_11 = -(-2048)
  p2_12 = -(-4096)
  p2_13 = -(-8192)
  p2_14 = -(-16384)
  p2_15 = -(-32768)
  p2_16 = -(-65536)
  p2_17 = -(-131072)
  p2_18 = -(-262144)
  p2_19 = -(-524288)

  # --- sqrtPriceX96(safe_spot_tick) ---
  sp_abs = local.safe_spot_tick < local.zero_i256 ? (local.zero_i256 - local.safe_spot_tick) : local.safe_spot_tick
  sp_r0  = (local.sp_abs % local.two_i256) != local.zero_i256 ? local.tm_m0 : local.tm_q128
  sp_r1  = ((local.sp_abs / local.p2_1) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r0, local.tm_m1, local.tm_q128) : local.sp_r0
  sp_r2  = ((local.sp_abs / local.p2_2) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r1, local.tm_m2, local.tm_q128) : local.sp_r1
  sp_r3  = ((local.sp_abs / local.p2_3) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r2, local.tm_m3, local.tm_q128) : local.sp_r2
  sp_r4  = ((local.sp_abs / local.p2_4) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r3, local.tm_m4, local.tm_q128) : local.sp_r3
  sp_r5  = ((local.sp_abs / local.p2_5) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r4, local.tm_m5, local.tm_q128) : local.sp_r4
  sp_r6  = ((local.sp_abs / local.p2_6) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r5, local.tm_m6, local.tm_q128) : local.sp_r5
  sp_r7  = ((local.sp_abs / local.p2_7) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r6, local.tm_m7, local.tm_q128) : local.sp_r6
  sp_r8  = ((local.sp_abs / local.p2_8) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r7, local.tm_m8, local.tm_q128) : local.sp_r7
  sp_r9  = ((local.sp_abs / local.p2_9) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r8, local.tm_m9, local.tm_q128) : local.sp_r8
  sp_r10 = ((local.sp_abs / local.p2_10) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r9, local.tm_m10, local.tm_q128) : local.sp_r9
  sp_r11 = ((local.sp_abs / local.p2_11) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r10, local.tm_m11, local.tm_q128) : local.sp_r10
  sp_r12 = ((local.sp_abs / local.p2_12) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r11, local.tm_m12, local.tm_q128) : local.sp_r11
  sp_r13 = ((local.sp_abs / local.p2_13) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r12, local.tm_m13, local.tm_q128) : local.sp_r12
  sp_r14 = ((local.sp_abs / local.p2_14) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r13, local.tm_m14, local.tm_q128) : local.sp_r13
  sp_r15 = ((local.sp_abs / local.p2_15) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r14, local.tm_m15, local.tm_q128) : local.sp_r14
  sp_r16 = ((local.sp_abs / local.p2_16) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r15, local.tm_m16, local.tm_q128) : local.sp_r15
  sp_r17 = ((local.sp_abs / local.p2_17) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r16, local.tm_m17, local.tm_q128) : local.sp_r16
  sp_r18 = ((local.sp_abs / local.p2_18) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r17, local.tm_m18, local.tm_q128) : local.sp_r17
  sp_r19 = ((local.sp_abs / local.p2_19) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sp_r18, local.tm_m19, local.tm_q128) : local.sp_r18
  sp_q128 = local.safe_spot_tick > local.zero_i256 ? mul_div_down(local.tm_u256max, 1, local.sp_r19) : local.sp_r19
  sp_x96  = mul_div_up(local.sp_q128, 1, 4294967296)

  # --- sqrtPriceX96(safe_tick_lower) ---
  sa_abs = local.safe_tick_lower < local.zero_i256 ? (local.zero_i256 - local.safe_tick_lower) : local.safe_tick_lower
  sa_r0  = (local.sa_abs % local.two_i256) != local.zero_i256 ? local.tm_m0 : local.tm_q128
  sa_r1  = ((local.sa_abs / local.p2_1) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r0, local.tm_m1, local.tm_q128) : local.sa_r0
  sa_r2  = ((local.sa_abs / local.p2_2) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r1, local.tm_m2, local.tm_q128) : local.sa_r1
  sa_r3  = ((local.sa_abs / local.p2_3) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r2, local.tm_m3, local.tm_q128) : local.sa_r2
  sa_r4  = ((local.sa_abs / local.p2_4) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r3, local.tm_m4, local.tm_q128) : local.sa_r3
  sa_r5  = ((local.sa_abs / local.p2_5) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r4, local.tm_m5, local.tm_q128) : local.sa_r4
  sa_r6  = ((local.sa_abs / local.p2_6) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r5, local.tm_m6, local.tm_q128) : local.sa_r5
  sa_r7  = ((local.sa_abs / local.p2_7) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r6, local.tm_m7, local.tm_q128) : local.sa_r6
  sa_r8  = ((local.sa_abs / local.p2_8) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r7, local.tm_m8, local.tm_q128) : local.sa_r7
  sa_r9  = ((local.sa_abs / local.p2_9) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r8, local.tm_m9, local.tm_q128) : local.sa_r8
  sa_r10 = ((local.sa_abs / local.p2_10) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r9, local.tm_m10, local.tm_q128) : local.sa_r9
  sa_r11 = ((local.sa_abs / local.p2_11) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r10, local.tm_m11, local.tm_q128) : local.sa_r10
  sa_r12 = ((local.sa_abs / local.p2_12) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r11, local.tm_m12, local.tm_q128) : local.sa_r11
  sa_r13 = ((local.sa_abs / local.p2_13) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r12, local.tm_m13, local.tm_q128) : local.sa_r12
  sa_r14 = ((local.sa_abs / local.p2_14) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r13, local.tm_m14, local.tm_q128) : local.sa_r13
  sa_r15 = ((local.sa_abs / local.p2_15) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r14, local.tm_m15, local.tm_q128) : local.sa_r14
  sa_r16 = ((local.sa_abs / local.p2_16) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r15, local.tm_m16, local.tm_q128) : local.sa_r15
  sa_r17 = ((local.sa_abs / local.p2_17) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r16, local.tm_m17, local.tm_q128) : local.sa_r16
  sa_r18 = ((local.sa_abs / local.p2_18) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r17, local.tm_m18, local.tm_q128) : local.sa_r17
  sa_r19 = ((local.sa_abs / local.p2_19) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sa_r18, local.tm_m19, local.tm_q128) : local.sa_r18
  sa_q128 = local.safe_tick_lower > local.zero_i256 ? mul_div_down(local.tm_u256max, 1, local.sa_r19) : local.sa_r19
  sa_x96  = mul_div_up(local.sa_q128, 1, 4294967296)

  # --- sqrtPriceX96(safe_tick_upper) ---
  sb_abs = local.safe_tick_upper < local.zero_i256 ? (local.zero_i256 - local.safe_tick_upper) : local.safe_tick_upper
  sb_r0  = (local.sb_abs % local.two_i256) != local.zero_i256 ? local.tm_m0 : local.tm_q128
  sb_r1  = ((local.sb_abs / local.p2_1) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r0, local.tm_m1, local.tm_q128) : local.sb_r0
  sb_r2  = ((local.sb_abs / local.p2_2) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r1, local.tm_m2, local.tm_q128) : local.sb_r1
  sb_r3  = ((local.sb_abs / local.p2_3) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r2, local.tm_m3, local.tm_q128) : local.sb_r2
  sb_r4  = ((local.sb_abs / local.p2_4) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r3, local.tm_m4, local.tm_q128) : local.sb_r3
  sb_r5  = ((local.sb_abs / local.p2_5) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r4, local.tm_m5, local.tm_q128) : local.sb_r4
  sb_r6  = ((local.sb_abs / local.p2_6) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r5, local.tm_m6, local.tm_q128) : local.sb_r5
  sb_r7  = ((local.sb_abs / local.p2_7) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r6, local.tm_m7, local.tm_q128) : local.sb_r6
  sb_r8  = ((local.sb_abs / local.p2_8) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r7, local.tm_m8, local.tm_q128) : local.sb_r7
  sb_r9  = ((local.sb_abs / local.p2_9) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r8, local.tm_m9, local.tm_q128) : local.sb_r8
  sb_r10 = ((local.sb_abs / local.p2_10) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r9, local.tm_m10, local.tm_q128) : local.sb_r9
  sb_r11 = ((local.sb_abs / local.p2_11) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r10, local.tm_m11, local.tm_q128) : local.sb_r10
  sb_r12 = ((local.sb_abs / local.p2_12) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r11, local.tm_m12, local.tm_q128) : local.sb_r11
  sb_r13 = ((local.sb_abs / local.p2_13) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r12, local.tm_m13, local.tm_q128) : local.sb_r12
  sb_r14 = ((local.sb_abs / local.p2_14) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r13, local.tm_m14, local.tm_q128) : local.sb_r13
  sb_r15 = ((local.sb_abs / local.p2_15) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r14, local.tm_m15, local.tm_q128) : local.sb_r14
  sb_r16 = ((local.sb_abs / local.p2_16) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r15, local.tm_m16, local.tm_q128) : local.sb_r15
  sb_r17 = ((local.sb_abs / local.p2_17) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r16, local.tm_m17, local.tm_q128) : local.sb_r16
  sb_r18 = ((local.sb_abs / local.p2_18) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r17, local.tm_m18, local.tm_q128) : local.sb_r17
  sb_r19 = ((local.sb_abs / local.p2_19) % local.two_i256) != local.zero_i256 ? mul_div_down(local.sb_r18, local.tm_m19, local.tm_q128) : local.sb_r18
  sb_q128 = local.safe_tick_upper > local.zero_i256 ? mul_div_down(local.tm_u256max, 1, local.sb_r19) : local.sb_r19
  sb_x96  = mul_div_up(local.sb_q128, 1, 4294967296)

  lp_range_active = local.ticks_in_range_valid && local.sp_x96 > local.sa_x96 && local.sb_x96 > local.sp_x96

  # Tick-derived implied ETH per WBTC (scaled by 1e4 for readable display; exact valuation uses full Q96).
  # Note: currency0 = ETH (18 dec), currency1 = WBTC (8 dec), so `ETH_per_WBTC = (Q96 / sp)^2 / 1e10`.
  eth_per_wbtc_spot_e4  = local.spot_tick_valid ? mul_div_down(mul_div_down(1000000000000, local.tm_q96, local.sp_x96), local.tm_q96, local.sp_x96 * 1000000000000000000) : 0
  eth_per_wbtc_lower_e4 = local.ticks_in_range_valid ? mul_div_down(mul_div_down(1000000000000, local.tm_q96, local.sa_x96), local.tm_q96, local.sa_x96 * 1000000000000000000) : 0
  eth_per_wbtc_upper_e4 = local.ticks_in_range_valid ? mul_div_down(mul_div_down(1000000000000, local.tm_q96, local.sb_x96), local.tm_q96, local.sb_x96 * 1000000000000000000) : 0

  allow_new_lp_deploy = !local.is_health_breached && local.lt_inputs_valid && local.spot_tick_valid

  # === Exact Dust-Free WETH & WBTC Source Budgets ===
  effective_gas_reserve_weth = min(input.eth_gas_reserve_weth, input.weth_capital)
  deployable_weth            = sub(input.weth_capital, local.effective_gas_reserve_weth)
  wsteth_collateral_weth     = apply_bps_down(local.deployable_weth, input.wsteth_collateral_share_bps)
  available_spot_weth_for_lp = sub(local.deployable_weth, local.wsteth_collateral_weth)

  wbtc_capital           = raw(input.wbtc_capital_sats, asset.wbtc_eth)
  aave_wbtc_sats         = apply_bps_down(input.wbtc_capital_sats, input.aave_wbtc_share_bps)
  morpho_wbtc_sats_raw   = apply_bps_down(input.wbtc_capital_sats, input.morpho_wbtc_share_bps)
  remaining_after_aave   = sub(input.wbtc_capital_sats, local.aave_wbtc_sats)
  morpho_wbtc_sats       = min(local.morpho_wbtc_sats_raw, local.remaining_after_aave)
  univ4_wbtc_budget_sats = sub(local.remaining_after_aave, local.morpho_wbtc_sats)

  aave_wbtc_collateral   = raw(local.aave_wbtc_sats, asset.wbtc_eth)
  morpho_wbtc_collateral = raw(local.morpho_wbtc_sats, asset.wbtc_eth)

  # Full-precision Q96 WBTC (8 dec) -> ETH/WETH (18 dec wei) valuation directly from `sp_x96`:
  #   eth_wei = floor(wbtc_sats * Q96 / sp_x96) * Q96 / sp_x96 (overflow-free across all ticks!).
  total_wbtc_eth_equiv_weth  = raw(mul_div_down(mul_div_down(input.wbtc_capital_sats, local.tm_q96, local.sp_x96), local.tm_q96, local.sp_x96), asset.weth_eth)
  aave_wbtc_eth_equiv_weth   = raw(mul_div_down(mul_div_down(local.aave_wbtc_sats, local.tm_q96, local.sp_x96), local.tm_q96, local.sp_x96), asset.weth_eth)
  morpho_wbtc_eth_equiv_weth = raw(mul_div_down(mul_div_down(local.morpho_wbtc_sats, local.tm_q96, local.sp_x96), local.tm_q96, local.sp_x96), asset.weth_eth)
  total_desk_nav_weth        = add(input.weth_capital, local.total_wbtc_eth_equiv_weth)

  # === Tick-Derived Exact ETH Pairing Need for `univ4_wbtc_budget_sats` ===
  # In Uniswap v4 (`currency0 = ETH`, `currency1 = WBTC`, `sa < sp < sb`):
  #   L = amount1 * Q96 / (sp - sa);  amount0 = L * (sb - sp) * Q96 / (sp * sb)
  lp_delta_down_x96 = local.sp_x96 > local.sa_x96 ? sub(local.sp_x96, local.sa_x96) : 1
  lp_delta_up_x96   = local.sb_x96 > local.sp_x96 ? sub(local.sb_x96, local.sp_x96) : 1

  budget_l_from_wbtc = local.lp_range_active ? mul_div_down(local.univ4_wbtc_budget_sats, local.tm_q96, local.lp_delta_down_x96) : 0
  lp_required_weth_wei = (
    local.lp_range_active
    ? mul_div_down(mul_div_down(local.budget_l_from_wbtc, local.lp_delta_up_x96, local.sb_x96), local.tm_q96, local.sp_x96)
    : 0
  )
  lp_required_weth_for_wbtc = raw(local.lp_required_weth_wei, asset.weth_eth)

  # === Total Post-Action Aave v3 Collateral (Verified-LT-Capped) & Borrow Headroom ===
  existing_liq_weighted_coll_weth = mul_div_down(input.active_debt_weth, input.observed_health_bps, 10000)

  # Conservative post-swap minimum wstETH collateral after 15 bps staking/swap slippage.
  wsteth_post_swap_min_weth    = sub(local.wsteth_collateral_weth, apply_bps_up(local.wsteth_collateral_weth, bps(15)))
  new_aave_total_coll_weth     = local.allow_new_lp_deploy ? add(local.wsteth_post_swap_min_weth, local.aave_wbtc_eth_equiv_weth) : units("0", asset.weth_eth)
  new_wsteth_liq_weighted_weth = local.allow_new_lp_deploy ? apply_bps_down(local.wsteth_post_swap_min_weth, local.effective_wsteth_lt_bps) : units("0", asset.weth_eth)
  new_wbtc_liq_weighted_weth   = local.allow_new_lp_deploy ? apply_bps_down(local.aave_wbtc_eth_equiv_weth, local.effective_wbtc_lt_bps) : units("0", asset.weth_eth)
  new_liq_weighted_coll_weth   = add(local.new_wsteth_liq_weighted_weth, local.new_wbtc_liq_weighted_weth)

  total_post_action_liq_weighted_coll_weth = add(local.existing_liq_weighted_coll_weth, local.new_liq_weighted_coll_weth)

  # Total permitted debt at `effective_target_health_bps` (>= 20000), clamped by 40 WETH `borrow_cap`,
  # with `input.active_debt_weth` strictly subtracted BEFORE sizing incremental borrow.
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
  max_borrow_headroom_weth = min(local.incremental_borrow_headroom_weth, local.remaining_borrow_cap_weth)
  max_borrow_headroom_wei  = raw(local.max_borrow_headroom_weth)

  # === Anti-Naked-Borrow & Exact Two-Sided Matched LP Sizing (Zero WETH-Only Top-Up!) ===
  # Compute exact WBTC sats that `max_borrow_headroom_wei` can pair at `[v4_tick_lower, v4_tick_upper]`
  # BEFORE gating the borrow! If paired WBTC rounds to 0 sats (e.g., 1-sat tiny-headroom probe),
  # `candidate_hedged_wbtc_sats == 0` -> ZERO borrow and ZERO LP deposit!
  borrow_l_cap = (
    local.lp_range_active
    ? mul_div_down(mul_div_down(local.max_borrow_headroom_wei, local.sp_x96, local.tm_q96), local.sb_x96, local.lp_delta_up_x96)
    : 0
  )
  hedged_wbtc_cap_sats       = local.lp_range_active ? mul_div_down(local.borrow_l_cap, local.lp_delta_down_x96, local.tm_q96) : 0
  candidate_hedged_wbtc_sats = local.lp_range_active ? min(local.univ4_wbtc_budget_sats, local.hedged_wbtc_cap_sats) : 0
  candidate_hedged_l         = local.lp_range_active ? mul_div_down(local.candidate_hedged_wbtc_sats, local.tm_q96, local.lp_delta_down_x96) : 0
  candidate_hedged_weth_wei  = (
    local.lp_range_active && local.candidate_hedged_wbtc_sats > 0
    ? min(
        local.max_borrow_headroom_wei,
        mul_div_down(mul_div_down(local.candidate_hedged_l, local.lp_delta_up_x96, local.sb_x96), local.tm_q96, local.sp_x96)
      )
    : 0
  )
  planned_incremental_borrow_weth = raw(local.candidate_hedged_weth_wei, asset.weth_eth)
  candidate_total_debt_weth       = add(input.active_debt_weth, local.planned_incremental_borrow_weth)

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

  # Gate new hedge borrowing strictly on health corridor, verified LT validity, carry hurdle,
  # validated in-range ticks, strictly positive paired WBTC AND WETH (`candidate_hedged_wbtc_sats > 0`),
  # borrow cap <= 40 WETH, and verified post-borrow HF >= effective_target_health_bps.
  allow_new_hedge_borrow = (
    local.allow_new_lp_deploy
    && local.carry_clears_hurdle
    && local.lp_range_active
    && local.candidate_hedged_wbtc_sats > 0
    && local.planned_incremental_borrow_weth > units("0", asset.weth_eth)
    && local.candidate_total_debt_weth <= local.mandate_borrow_cap_weth
    && mul_div_down(local.total_post_action_liq_weighted_coll_weth, 10000, 1) >= mul_div_down(local.candidate_total_debt_weth, local.effective_target_health_bps, 1)
  )
  incremental_borrow_weth = local.allow_new_hedge_borrow ? local.planned_incremental_borrow_weth : units("0", asset.weth_eth)
  hedged_wbtc_funded_sats = local.allow_new_hedge_borrow ? local.candidate_hedged_wbtc_sats : 0
  hedged_wbtc_funded      = raw(local.hedged_wbtc_funded_sats, asset.wbtc_eth)

  # Any remaining WBTC LP budget beyond the hedged borrow leg is paired cleanly with spot WETH
  # into a SEPARATE matched two-sided `(ETH, WBTC)` deposit (NEVER a WETH-only single-sided top-up!).
  remaining_wbtc_for_spot_sats = sub(local.univ4_wbtc_budget_sats, local.hedged_wbtc_funded_sats)
  available_spot_weth_wei      = raw(local.available_spot_weth_for_lp)
  spot_l_cap = (
    local.allow_new_lp_deploy && local.lp_range_active
    ? mul_div_down(mul_div_down(local.available_spot_weth_wei, local.sp_x96, local.tm_q96), local.sb_x96, local.lp_delta_up_x96)
    : 0
  )
  spot_wbtc_cap_sats    = local.allow_new_lp_deploy && local.lp_range_active ? mul_div_down(local.spot_l_cap, local.lp_delta_down_x96, local.tm_q96) : 0
  spot_wbtc_funded_sats = local.allow_new_lp_deploy && local.lp_range_active ? min(local.remaining_wbtc_for_spot_sats, local.spot_wbtc_cap_sats) : 0
  spot_funded_l         = local.allow_new_lp_deploy && local.lp_range_active ? mul_div_down(local.spot_wbtc_funded_sats, local.tm_q96, local.lp_delta_down_x96) : 0
  spot_weth_used_wei = (
    local.allow_new_lp_deploy && local.lp_range_active && local.spot_wbtc_funded_sats > 0
    ? min(
        local.available_spot_weth_wei,
        mul_div_down(mul_div_down(local.spot_funded_l, local.lp_delta_up_x96, local.sb_x96), local.tm_q96, local.sp_x96)
      )
    : 0
  )
  univ4_weth_spot_used = local.spot_weth_used_wei > 0 ? raw(local.spot_weth_used_wei, asset.weth_eth) : units("0", asset.weth_eth)
  spot_wbtc_funded     = local.spot_weth_used_wei > 0 ? raw(local.spot_wbtc_funded_sats, asset.wbtc_eth) : units("0", asset.wbtc_eth)
  spot_wbtc_final_sats = local.spot_weth_used_wei > 0 ? local.spot_wbtc_funded_sats : 0

  lp_paired_weth        = add(local.incremental_borrow_weth, local.univ4_weth_spot_used)
  univ4_wbtc_funded_sats = add(local.hedged_wbtc_funded_sats, local.spot_wbtc_final_sats)
  univ4_wbtc_funded      = raw(local.univ4_wbtc_funded_sats, asset.wbtc_eth)

  unallocated_spot_weth_reserve = sub(local.available_spot_weth_for_lp, local.univ4_weth_spot_used)
  weth_allocation_sum = add(
    local.effective_gas_reserve_weth,
    add(local.wsteth_collateral_weth, add(local.univ4_weth_spot_used, local.unallocated_spot_weth_reserve))
  )
  unallocated_wbtc_sats    = sub(local.univ4_wbtc_budget_sats, local.univ4_wbtc_funded_sats)
  unallocated_wbtc_reserve = raw(local.unallocated_wbtc_sats, asset.wbtc_eth)
  wbtc_allocation_sum      = add(local.aave_wbtc_collateral, add(local.morpho_wbtc_collateral, add(local.univ4_wbtc_funded, local.unallocated_wbtc_reserve)))

  univ4_wbtc_funded_eth_equiv_weth = raw(mul_div_down(mul_div_down(local.univ4_wbtc_funded_sats, local.tm_q96, local.sp_x96), local.tm_q96, local.sp_x96), asset.weth_eth)
  univ4_total_lp_nav_weth          = add(local.univ4_wbtc_funded_eth_equiv_weth, local.lp_paired_weth)

  should_supply_aave_wsteth = local.allow_new_lp_deploy && local.wsteth_collateral_weth > units("0", asset.weth_eth)
  should_supply_aave_wbtc   = local.allow_new_lp_deploy && local.aave_wbtc_collateral > units("0", asset.wbtc_eth)
  should_supply_morpho_wbtc = local.allow_new_lp_deploy && local.morpho_wbtc_collateral > units("0", asset.wbtc_eth)
  should_deploy_lp_hedged   = local.allow_new_hedge_borrow && local.hedged_wbtc_funded_sats > 0 && local.incremental_borrow_weth > units("0", asset.weth_eth)
  should_deploy_lp_spot     = local.allow_new_lp_deploy && local.lp_range_active && local.spot_wbtc_final_sats > 0 && local.univ4_weth_spot_used > units("0", asset.weth_eth)
  should_deploy_univ4_lp    = local.should_deploy_lp_hedged || local.should_deploy_lp_spot

  # === Real 4-Hop Emergency Deleverage Guard (`withdraw gtWBTCc -> swap WBTC->ETH -> wrap ETH->WETH -> repay Aave`) ===
  # Because `gtWBTCc` is an UNENCUMBERED MetaMorpho ERC-4626 reserve (NOT Aave collateral),
  # withdrawing WBTC -> swapping WBTC->native ETH (sized with BOTH `emergency_swap_fee_and_impact_bps`
  # [20 bps] AND enforced `max_slippage_bps <= 30` = 50 bps combined haircut) -> wrapping native ETH
  # 1:1 into WETH via `WETH9` -> repaying Aave v3 WETH debt preserves existing Aave collateral intact
  # while deterministically clearing `deleverage_repay_weth`.
  # Live Mainnet Uniswap v4 Quoter (`0x52F0E24D1c21C8A0cB1e5a5dD6198556BD9E1203`, PoolKey
  # `(address(0), WBTC, 500, 10, address(0))`) at block 26539244 for EXACT `13,965,668` WBTC sats:
  #   quoter_out = 5,021,220,047,898,076,847 wei native ETH (gasEstimate = 41549),
  #   quoter_out * (10000 - 30) / 10000 = 5,006,156,387,754,382,616 >= swapped_eth_min_out
  #   (5,000,000,203,156,720,707 wei native ETH) -> 1:1 WETH9 wrap >= deleverage_repay_weth (5.000 WETH)!
  emergency_deleverage_needed = local.is_health_breached && input.active_debt_weth > units("0", asset.weth_eth) && local.spot_tick_valid
  health_shortfall_bps = (
    local.emergency_deleverage_needed && local.effective_target_health_bps > input.observed_health_bps
    ? sub(local.effective_target_health_bps, input.observed_health_bps)
    : 0
  )
  deleverage_repay_weth = (
    local.emergency_deleverage_needed
    ? mul_div_up(input.active_debt_weth, local.health_shortfall_bps, local.effective_target_health_bps)
    : units("0", asset.weth_eth)
  )
  deleverage_repay_weth_raw = raw(local.deleverage_repay_weth)

  effective_deleverage_slippage_bps = input.emergency_swap_slippage_bps <= bps(30) ? input.emergency_swap_slippage_bps : bps(30)
  deleverage_slippage_u256          = apply_bps_down(10000, local.effective_deleverage_slippage_bps)
  deleverage_fee_impact_u256        = apply_bps_down(10000, input.emergency_swap_fee_and_impact_bps)
  deleverage_total_haircut_u256     = min(add(local.deleverage_fee_impact_u256, local.deleverage_slippage_u256), 10000)
  deleverage_total_haircut_bps      = bps(local.deleverage_total_haircut_u256)
  deleverage_keep_bps               = sub(10000, local.deleverage_total_haircut_u256)

  # Size WBTC withdrawal via `mul_div_up` against BOTH fee/impact AND max slippage (`deleverage_keep_bps` = 9950
  # default = 50 bps total haircut) so `wrapped_weth_min_out >= deleverage_repay_weth` (capped at available
  # `input.morpho_wbtc_deposited_sats`; fails closed with 0 if total haircut reaches 10000 bps).
  deleverage_gross_weth_needed_raw = (
    local.emergency_deleverage_needed && local.deleverage_repay_weth_raw > 0 && local.deleverage_keep_bps > 0
    ? mul_div_up(local.deleverage_repay_weth_raw, 10000, local.deleverage_keep_bps)
    : 0
  )
  req_morpho_wbtc_sats_base = (
    local.deleverage_gross_weth_needed_raw > 0
    ? mul_div_up(mul_div_up(local.deleverage_gross_weth_needed_raw, local.sp_x96, local.tm_q96), local.sp_x96, local.tm_q96)
    : 0
  )
  # Check if `req_morpho_wbtc_sats_base` clears `deleverage_repay_weth` after floor valuation + ceiling total haircut; add +1 sat if needed.
  base_gross_check_weth = raw(mul_div_down(mul_div_down(local.req_morpho_wbtc_sats_base, local.tm_q96, local.sp_x96), local.tm_q96, local.sp_x96), asset.weth_eth)
  base_min_check_weth   = sub(local.base_gross_check_weth, apply_bps_up(local.base_gross_check_weth, local.deleverage_total_haircut_bps))
  req_morpho_wbtc_sats  = (
    local.req_morpho_wbtc_sats_base > 0 && local.base_min_check_weth < local.deleverage_repay_weth
    ? add(local.req_morpho_wbtc_sats_base, 1)
    : local.req_morpho_wbtc_sats_base
  )

  emergency_withdraw_wbtc_sats = local.emergency_deleverage_needed ? min(input.morpho_wbtc_deposited_sats, local.req_morpho_wbtc_sats) : 0
  emergency_withdraw_wbtc      = raw(local.emergency_withdraw_wbtc_sats, asset.wbtc_eth)

  emergency_swapped_eth_gross = raw(mul_div_down(mul_div_down(local.emergency_withdraw_wbtc_sats, local.tm_q96, local.sp_x96), local.tm_q96, local.sp_x96), asset.eth_mainnet)
  swapped_eth_min_out         = sub(local.emergency_swapped_eth_gross, apply_bps_up(local.emergency_swapped_eth_gross, local.deleverage_total_haircut_bps))
  wrapped_weth_min_out        = raw(raw(local.swapped_eth_min_out), asset.weth_eth)

  # === Exact-Size Live Mainnet Uniswap v4 Quoter Verification (Block 26539244, Quoter 0x52F0...1203) ===
  # Verified live at Mainnet block 26539244 (`v4_spot_tick == -266102`) for EXACT `13,965,668` WBTC sats:
  #   `quoter_out = 5,021,220,047,898,076,847` wei native ETH (`gasEstimate = 41549`).
  # ZERO proportional scaling is permitted: AMM/CLMM price impact grows with size AND Uniswap v4 integer
  # ceiling fee rounding can charge 1 sat on tiny 2-sat trades. Both pinned and operator paths require
  # EXACT size equality (`emergency_withdraw_wbtc_sats == 13965668` or `== verified_swap_quote_wbtc_sats`)
  # and compare the exact unscaled post-slippage ETH output directly against `swapped_eth_min_out`!
  pinned_quoter_spot_tick       = -266102
  pinned_quoter_exact_wbtc_sats = 13965668
  pinned_quoter_out_wei         = 5021220047898076847

  pinned_quote_exact_match = (
    input.v4_spot_tick == local.pinned_quoter_spot_tick
    && local.emergency_withdraw_wbtc_sats == local.pinned_quoter_exact_wbtc_sats
  )
  pinned_exact_quote_eth = (
    local.pinned_quote_exact_match
    ? raw(local.pinned_quoter_out_wei, asset.eth_mainnet)
    : units("0", asset.eth_mainnet)
  )
  pinned_quote_post_slippage_eth = sub(
    local.pinned_exact_quote_eth,
    apply_bps_up(local.pinned_exact_quote_eth, local.effective_deleverage_slippage_bps)
  )
  pinned_quote_clears_floor = (
    local.pinned_quote_exact_match
    && local.swapped_eth_min_out > units("0", asset.eth_mainnet)
    && local.pinned_quote_post_slippage_eth >= local.swapped_eth_min_out
  )

  operator_quote_exact_match = (
    local.emergency_withdraw_wbtc_sats > 0
    && input.verified_swap_quote_wbtc_sats == local.emergency_withdraw_wbtc_sats
  )
  operator_exact_quote_eth = (
    local.operator_quote_exact_match
    ? input.verified_swap_quote_eth
    : units("0", asset.eth_mainnet)
  )
  operator_quote_post_slippage_eth = sub(
    local.operator_exact_quote_eth,
    apply_bps_up(local.operator_exact_quote_eth, local.effective_deleverage_slippage_bps)
  )
  operator_quote_clears_floor = (
    local.operator_quote_exact_match
    && local.swapped_eth_min_out > units("0", asset.eth_mainnet)
    && local.operator_quote_post_slippage_eth >= local.swapped_eth_min_out
  )

  deleverage_quote_verified = local.pinned_quote_clears_floor || local.operator_quote_clears_floor
  morpho_wbtc_sufficient    = local.emergency_withdraw_wbtc_sats > 0 && local.swapped_eth_min_out > units("0", asset.eth_mainnet)
  deleverage_estimated_only = local.emergency_deleverage_needed && local.morpho_wbtc_sufficient && !local.deleverage_quote_verified

  # Available quote-verified MetaMorpho worst-case WETH liquidity (exact-size quote ONLY; ZERO scaling!).
  # Non-zero ONLY when `morpho_wbtc_deposited_sats` covers the EXACT quoted WBTC size (13,965,668 sats
  # for pinned block-26539244 quote, or `verified_swap_quote_wbtc_sats > 0` for operator quote), using
  # the exact unscaled post-slippage ETH output (1:1 WETH9 wrap) directly.
  pinned_reserve_gross_weth = (
    input.v4_spot_tick == local.pinned_quoter_spot_tick
    && input.morpho_wbtc_deposited_sats >= local.pinned_quoter_exact_wbtc_sats
    ? raw(local.pinned_quoter_out_wei, asset.weth_eth)
    : units("0", asset.weth_eth)
  )
  pinned_reserve_post_slippage_weth = sub(
    local.pinned_reserve_gross_weth,
    apply_bps_up(local.pinned_reserve_gross_weth, local.effective_deleverage_slippage_bps)
  )
  operator_reserve_gross_weth = (
    input.verified_swap_quote_wbtc_sats > 0
    && input.morpho_wbtc_deposited_sats >= input.verified_swap_quote_wbtc_sats
    ? raw(raw(input.verified_swap_quote_eth), asset.weth_eth)
    : units("0", asset.weth_eth)
  )
  operator_reserve_post_slippage_weth = sub(
    local.operator_reserve_gross_weth,
    apply_bps_up(local.operator_reserve_gross_weth, local.effective_deleverage_slippage_bps)
  )
  total_verified_deleverage_weth_liquidity = max(local.pinned_reserve_post_slippage_weth, local.operator_reserve_post_slippage_weth)

  deleverage_liquidity_sufficient = (
    local.emergency_deleverage_needed
    && local.deleverage_quote_verified
    && local.deleverage_repay_weth > units("0", asset.weth_eth)
    && local.wrapped_weth_min_out >= local.deleverage_repay_weth
  )

  # Execute the 4-hop `withdraw -> swap(WBTC->ETH) -> deposit(WETH9 wrap) -> repay(Aave v3 WETH)` chain
  # ONLY when breached, MetaMorpho reserve is non-empty, AND either the exact-size pinned 13,965,668-sat
  # block-26539244 quote or an exact-size live Quoter input verifies post-slippage ETH >= `swapped_eth_min_out`!
  emergency_deleverage_executable = (
    local.emergency_deleverage_needed
    && local.morpho_wbtc_sufficient
    && local.deleverage_quote_verified
  )
  deleverage_estimated_withdraw_wbtc = local.emergency_withdraw_wbtc
  executed_emergency_withdraw_wbtc   = local.emergency_deleverage_executable ? local.emergency_withdraw_wbtc : units("0", asset.wbtc_eth)
  worst_case_repay_applied_weth = (
    local.emergency_deleverage_executable
    ? min(input.active_debt_weth, local.wrapped_weth_min_out)
    : units("0", asset.weth_eth)
  )
  deleverage_unfunded_shortfall_weth = (
    local.emergency_deleverage_needed && local.deleverage_repay_weth > local.worst_case_repay_applied_weth
    ? sub(local.deleverage_repay_weth, local.worst_case_repay_applied_weth)
    : units("0", asset.weth_eth)
  )

  # === Total Post-Action Debt & Full-Width Exact `uint256` Health Factor (ZERO 1048575 Clipping!) ===
  total_post_borrow_debt_weth = (
    local.emergency_deleverage_executable
    ? sub(input.active_debt_weth, local.worst_case_repay_applied_weth)
    : add(input.active_debt_weth, local.incremental_borrow_weth)
  )
  effective_post_action_coll_weth = (
    local.is_health_breached
    ? local.existing_liq_weighted_coll_weth
    : local.total_post_action_liq_weighted_coll_weth
  )

  post_debt_raw = raw(local.total_post_borrow_debt_weth)
  post_coll_raw = raw(local.effective_post_action_coll_weth)
  has_post_debt = local.post_debt_raw > 0

  # Exact full-width U256 quotient `floor(post_coll_raw * 10000 / post_debt_raw)` — ZERO u16/20-bit clipping!
  computed_post_action_hf_bps = (
    local.has_post_debt
    ? mul_div_down(local.post_coll_raw, 10000, local.post_debt_raw)
    : 0
  )
  projected_post_borrow_health_bps = (
    local.is_health_breached && !local.emergency_deleverage_executable
    ? input.observed_health_bps
    : local.computed_post_action_hf_bps
  )
  # Derived strictly from `swapped_eth_min_out` (enforced as the swap's absolute native ETH output floor
  # after both `emergency_swap_fee_and_impact_bps` and `effective_deleverage_slippage_bps`, wrapped 1:1
  # via WETH9 into `wrapped_weth_min_out`) applied against `active_debt_weth` with unchanged verified Aave collateral.
  # `deleverage_health_restored` requires full restoration `>= effective_target_health_bps`;
  # `deleverage_floor_restored` reports clearance above the hard `effective_health_floor_bps` (>= 16500).
  deleverage_floor_restored = (
    local.emergency_deleverage_needed
    && local.emergency_deleverage_executable
    && (!local.has_post_debt || local.projected_post_borrow_health_bps >= local.effective_health_floor_bps)
  )
  deleverage_health_restored = (
    local.emergency_deleverage_needed
    && local.emergency_deleverage_executable
    && (!local.has_post_debt || local.projected_post_borrow_health_bps >= local.effective_target_health_bps)
  )
  liquidation_drop_buffer_bps = (
    local.has_post_debt
    ? (local.projected_post_borrow_health_bps > 10000 ? mul_div_down(sub(local.projected_post_borrow_health_bps, 10000), 10000, local.projected_post_borrow_health_bps) : 0)
    : 10000
  )

  # === Singularity-Free WAD (`1e18`) Tick-Unified Concentrated IL Shocks (Derived from `[sa_x96, sp_x96, sb_x96]`) ===
  # Normalized WAD ratios `a = floor(sa_x96 * 1e18 / sp_x96)` in `[0, WAD)` and `b = floor(sp_x96 * 1e18 / sb_x96)`
  # in `[0, WAD)` require ZERO `a > 0` / `b > 0` bailout guard: full-range `[-887270, 887270]` (even where `a` or
  # `b` rounds to `0` in WAD!) smoothly evaluates to exact full-range Uniswap v2 IL (`42` / `62` bps at ±20%).
  # Because `currency0 = ETH` and `currency1 = WBTC` (`P_pool = WBTC/ETH = 1 / (ETH/WBTC)`), valuing holdings in ETH:
  #   `x0 = 1 - b`, `y0 = 1 - a`, `V_hodl(k) = (1 - b) + (1 - a) * k^2`
  #   - Upside BTC/ETH (`+m`, `k_up = sqrt(1 + m)`):
  #       In range (`k_up * a < 1`):   `V_lp_up = 2*k_up - b - a * (1 + m)`
  #       Exits lower (`k_up * a >= 1`, guaranteeing `a > 0`): `V_lp_up = 1/a - b`
  #   - Downside BTC/ETH (`-m`, `k_dn = sqrt(1 - m)`):
  #       At `-100%` (`1 - m == 0`):   `V_lp_dn = 0`
  #       In range (`k_dn > b`):       `V_lp_dn = 2*k_dn - b - a * (1 - m)`
  #       Exits upper (`k_dn <= b`, guaranteeing `b >= k_dn > 0`): `V_lp_dn = (1/b - a) * (1 - m)`
  stress_move_u256 = apply_bps_down(10000, input.btc_eth_stress_move_bps)
  il_wad           = 1000000000000000000
  il_a             = local.lp_range_active ? mul_div_down(local.sa_x96, local.il_wad, local.sp_x96) : 0
  il_b             = local.lp_range_active ? mul_div_down(local.sp_x96, local.il_wad, local.sb_x96) : 0
  il_one_minus_a   = local.lp_range_active ? sub(local.il_wad, local.il_a) : 0
  il_one_minus_b   = local.lp_range_active ? sub(local.il_wad, local.il_b) : 0

  # Upside BTC/ETH shock (`ETH per WBTC` rises by `+m`, moving pool tick downward toward `v4_tick_lower`).
  il_k_up_sq      = add(10000, local.stress_move_u256) * 100000000000000
  il_k_up         = isqrt(local.il_k_up_sq * local.il_wad)
  up_v_hodl       = local.lp_range_active ? add(local.il_one_minus_b, mul_div_down(local.il_one_minus_a, local.il_k_up_sq, local.il_wad)) : 0
  up_exits_lower  = local.lp_range_active && mul_div_up(local.il_k_up, local.il_a, local.il_wad) >= local.il_wad
  up_in_range_sub = add(local.il_b, mul_div_down(local.il_a, local.il_k_up_sq, local.il_wad))
  up_v_lp = (
    !local.lp_range_active
    ? 0
    : (
      local.up_exits_lower
      ? sub(mul_div_down(local.il_wad, local.il_wad, local.il_a), local.il_b)
      : (2 * local.il_k_up > local.up_in_range_sub ? sub(2 * local.il_k_up, local.up_in_range_sub) : 0)
    )
  )
  upside_il_bps = (
    local.lp_range_active && local.up_v_hodl > 0 && local.up_v_hodl > local.up_v_lp
    ? mul_div_up(sub(local.up_v_hodl, local.up_v_lp), 10000, local.up_v_hodl)
    : 0
  )

  # Downside BTC/ETH shock (`ETH per WBTC` falls by `-m`, moving pool tick upward toward `v4_tick_upper`).
  btc_dn_factor_bps = local.stress_move_u256 < 10000 ? sub(10000, local.stress_move_u256) : 0
  il_k_dn_sq        = local.btc_dn_factor_bps * 100000000000000
  il_k_dn           = isqrt(local.il_k_dn_sq * local.il_wad)
  dn_v_hodl         = local.lp_range_active ? add(local.il_one_minus_b, mul_div_down(local.il_one_minus_a, local.il_k_dn_sq, local.il_wad)) : 0
  dn_exits_upper    = local.lp_range_active && local.il_k_dn_sq > 0 && local.il_k_dn <= local.il_b
  dn_in_range_sub   = add(local.il_b, mul_div_down(local.il_a, local.il_k_dn_sq, local.il_wad))
  dn_v_lp = (
    !local.lp_range_active || local.il_k_dn_sq == 0
    ? 0
    : (
      local.dn_exits_upper
      ? mul_div_down(sub(mul_div_down(local.il_wad, local.il_wad, local.il_b), local.il_a), local.il_k_dn_sq, local.il_wad)
      : (2 * local.il_k_dn > local.dn_in_range_sub ? sub(2 * local.il_k_dn, local.dn_in_range_sub) : 0)
    )
  )
  downside_il_bps = (
    local.lp_range_active && local.dn_v_hodl > 0 && local.dn_v_hodl > local.dn_v_lp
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
  annual_borrow_cost_weth     = apply_bps_up(local.incremental_borrow_weth, input.weth_borrow_apr_bps)
  annual_total_debt_cost_weth = apply_bps_up(local.total_post_borrow_debt_weth, input.weth_borrow_apr_bps)
  net_pre_il_positive         = local.gross_annual_income_weth >= local.annual_borrow_cost_weth
  net_annual_pre_il_weth      = local.net_pre_il_positive ? sub(local.gross_annual_income_weth, local.annual_borrow_cost_weth) : units("0", asset.weth_eth)

  annual_il_reserve_weth   = mul_div_up(local.il_stress_buffer_weth, 1, 2)
  net_risk_adj_positive    = local.net_annual_pre_il_weth >= local.annual_il_reserve_weth
  net_risk_adj_annual_weth = local.net_risk_adj_positive ? sub(local.net_annual_pre_il_weth, local.annual_il_reserve_weth) : units("0", asset.weth_eth)

  univ4_fee_apr_u256 = apply_bps_down(10000, input.univ4_fee_apr_bps)
  il_breakeven_days  = local.should_deploy_univ4_lp && local.univ4_fee_apr_u256 > 0 ? mul_div_up(local.worst_case_il_bps, 365, local.univ4_fee_apr_u256) : 0
}

# === Hierarchical Ethereum Mainnet Custody Tree ===

position "mainnet_eth_root" {
  chain            = "mainnet"
  receipt_standard = "native"
  receipt_asset    = asset.eth_mainnet
  base_currency    = asset.eth_mainnet
  layer_kind       = "funding_root"
}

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
  base_currency    = asset.wbtc_eth
  layer_kind       = "funding_root"
}

# Canonical Mainnet WETH9 unwrap wrapper (`WETH -> native ETH` for Uniswap v4 native ETH/WBTC LP).
position "weth_unwrap_pos" {
  parent           = position.mainnet_eth_root
  chain            = "mainnet"
  protocol         = "weth"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_eth
  pool_address     = local.weth9_address
  base_currency    = asset.eth_mainnet
  layer_kind       = "wrapped_native"
}

# Canonical Mainnet WETH9 wrap wrapper (`native ETH -> WETH` for Aave v3 WETH emergency repay).
position "weth_wrap_pos" {
  parent           = position.mainnet_eth_root
  chain            = "mainnet"
  protocol         = "weth"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_eth
  pool_address     = local.weth9_address
  base_currency    = asset.eth_mainnet
  layer_kind       = "wrapped_native"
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
    base_currency = asset.wbtc_eth
  }
}

# Live-verified Ethereum Mainnet MetaMorpho ERC-4626 WBTC Vault (`gtWBTCc`, `0x443d...f9b2`,
# `asset() = WBTC`, `base_currency = asset.wbtc_eth` so `withdraw.outputs.received_amount` is WBTC).
position "morpho_wbtc_reserve_pos" {
  parent           = position.mainnet_wbtc_root
  chain            = "mainnet"
  protocol         = "morpho_blue"
  receipt_standard = "erc4626"
  receipt_asset    = asset.metamorpho_gtwbtcc_eth
  pool_address     = local.metamorpho_gtwbtcc
  base_currency    = asset.wbtc_eth
  layer_kind       = "metamorpho_erc4626_vault"
}

# Canonical Ethereum Mainnet Uniswap v4 PositionManager ERC-721 LP receipt (`UNI-V4-POSM`,
# `0xbD21...ee9e`) targeting live-verified native ETH/WBTC 5-bps pool (`fee = 500`, i.e., 500 ppm / 0.05%;
# `poolId = 0x5993...615e` bound directly via `pool_id`).
position "univ4_eth_wbtc_lp_pos" {
  parent           = position.mainnet_eth_root
  chain            = "mainnet"
  protocol         = "uniswap_v4"
  receipt_standard = "erc721"
  receipt_asset    = asset.univ4_posm_eth
  pool_address     = local.univ4_position_manager
  pool_id          = local.univ4_pool_id
  base_currency    = asset.eth_mainnet
  layer_kind       = "clmm_lp_nft"
}

# === Normal Regime: Collateral Supply + Bounded Incremental Hedge Borrow + Matched 2-Sided LP ===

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
  when               = local.should_deploy_lp_hedged
  protocol           = "aave_v3"
  market             = local.aave_v3_pool_mainnet
  chain              = "mainnet"
  asset              = asset.weth_eth
  amount             = local.incremental_borrow_weth
  interest_rate_mode = "variable"
}

withdraw "unwrap_borrowed_weth_to_eth" {
  when     = local.should_deploy_lp_hedged
  position = position.weth_unwrap_pos
  chain    = "mainnet"
  amount   = borrow.open_weth_hedge_borrow.outputs.borrowed
}

deposit "deploy_univ4_hedged_eth_wbtc_lp" {
  when     = local.should_deploy_lp_hedged
  position = position.univ4_eth_wbtc_lp_pos
  chain    = "mainnet"
  protocol = "uniswap_v4"
  assets = {
    (asset.eth_mainnet) = withdraw.unwrap_borrowed_weth_to_eth.outputs.received_amount
    (asset.wbtc_eth)    = local.hedged_wbtc_funded
  }
}

withdraw "unwrap_spot_weth_to_eth" {
  when     = local.should_deploy_lp_spot
  position = position.weth_unwrap_pos
  chain    = "mainnet"
  amount   = local.univ4_weth_spot_used
}

deposit "deploy_univ4_spot_eth_wbtc_lp" {
  when     = local.should_deploy_lp_spot
  position = position.univ4_eth_wbtc_lp_pos
  chain    = "mainnet"
  protocol = "uniswap_v4"
  assets = {
    (asset.eth_mainnet) = withdraw.unwrap_spot_weth_to_eth.outputs.received_amount
    (asset.wbtc_eth)    = local.spot_wbtc_funded
  }
}

update "set_univ4_eth_wbtc_tick_range" {
  when             = local.should_deploy_univ4_lp
  position         = position.univ4_eth_wbtc_lp_pos
  chain            = "mainnet"
  tick_lower       = tick(local.safe_tick_lower)
  tick_upper       = tick(local.safe_tick_upper)
  max_slippage_bps = bps(25)
  collect_fees     = true
  compound         = false
}

# === Emergency Deleverage Regime (Real Wired 4-Hop DAG: `withdraw -> swap(WBTC->ETH) -> deposit(WETH9 wrap) -> repay`) ===
# Draws unencumbered WBTC from MetaMorpho `gtWBTCc` ERC-4626 vault (`position.morpho_wbtc_reserve_pos`),
# swaps WBTC -> native ETH on Uniswap v4 with enforced `min_amount_out = local.swapped_eth_min_out`
# and `max_slippage_bps <= 30`, wraps native ETH 1:1 into WETH via `WETH9` (`position.weth_wrap_pos`),
# and repays Aave v3 WETH debt directly. Zero actions emitted when `morpho_wbtc_deposited_sats == 0`
# or when no exact-size Quoter verification clears `swapped_eth_min_out` after slippage.

withdraw "emergency_withdraw_morpho_wbtc" {
  when     = local.emergency_deleverage_executable
  position = position.morpho_wbtc_reserve_pos
  chain    = "mainnet"
  amount   = local.emergency_withdraw_wbtc
}

swap "emergency_swap_wbtc_to_eth" {
  when             = local.emergency_deleverage_executable
  chain            = "mainnet"
  asset_in         = asset.wbtc_eth
  asset_out        = asset.eth_mainnet
  amount_in        = withdraw.emergency_withdraw_morpho_wbtc.outputs.received_amount
  min_amount_out   = local.swapped_eth_min_out
  max_slippage_bps = local.effective_deleverage_slippage_bps
  gas_aware        = true
}

deposit "emergency_wrap_eth_to_weth" {
  when     = local.emergency_deleverage_executable
  position = position.weth_wrap_pos
  chain    = "mainnet"
  protocol = "weth"
  asset    = asset.eth_mainnet
  amount   = swap.emergency_swap_wbtc_to_eth.outputs.amount_out
}

repay "emergency_repay_aave_weth" {
  when     = local.emergency_deleverage_executable
  protocol = "aave_v3"
  market   = local.aave_v3_pool_mainnet
  chain    = "mainnet"
  asset    = asset.weth_eth
  amount   = deposit.emergency_wrap_eth_to_weth.outputs.receipt_shares
}

# === Comprehensive Desk Custody, Verified PoolKey, LT Caps, Health, IL & Yield Outputs ===

output "univ4_pool_key" {
  value = {
    pool_manager       = local.univ4_pool_manager
    position_manager   = local.univ4_position_manager
    state_view         = local.univ4_state_view
    currency0          = local.univ4_currency0
    currency1          = local.univ4_currency1
    fee                = local.univ4_pool_fee
    tick_spacing       = local.univ4_tick_spacing
    hooks              = local.univ4_hooks
    pool_id            = local.univ4_pool_id
    metamorpho_gtwbtcc = local.metamorpho_gtwbtcc
  }
  description = "Live-verified Mainnet Uniswap v4 PositionManager, native ETH/WBTC 5-bps PoolKey (fee = 500, i.e., 500 ppm / 0.05%; liquidity=1.174e17, tick=-266102 at block 26539244), and MetaMorpho `gtWBTCc` vault"
}

output "tick_derived_prices_e4" {
  value = {
    spot_tick             = input.v4_spot_tick
    tick_lower            = input.v4_tick_lower
    tick_upper            = input.v4_tick_upper
    ticks_in_range_valid  = local.ticks_in_range_valid
    eth_per_wbtc_spot_e4  = local.eth_per_wbtc_spot_e4
    eth_per_wbtc_lower_e4 = local.eth_per_wbtc_lower_e4
    eth_per_wbtc_upper_e4 = local.eth_per_wbtc_upper_e4
  }
  description = "Unified TickMath-derived ETH/WBTC prices (1e4 scale) and in-range validation from `[v4_tick_lower, v4_spot_tick, v4_tick_upper]`"
}

output "effective_aave_lt_caps" {
  value = {
    effective_wsteth_lt_bps = local.effective_wsteth_lt_bps
    effective_wbtc_lt_bps   = local.effective_wbtc_lt_bps
    lt_inputs_valid         = local.lt_inputs_valid
  }
  description = "Verified Aave v3 LT ceilings applied to collateral valuation (wstETH <= 8200 bps, WBTC <= 8500 bps at block 26539244)"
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
  description = "Spot WETH unwrapped to native ETH and deployed into matched 2-sided Uniswap v4 ETH/WBTC LP"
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

output "hedged_wbtc_funded" {
  value       = local.hedged_wbtc_funded
  description = "Exact tick-matched WBTC leg paired with borrowed/unwrapped ETH in `deploy_univ4_hedged_eth_wbtc_lp`"
}

output "spot_wbtc_funded" {
  value       = local.spot_wbtc_funded
  description = "Exact tick-matched WBTC leg paired with spot/unwrapped ETH in `deploy_univ4_spot_eth_wbtc_lp`"
}

output "univ4_wbtc_funded" {
  value       = local.univ4_wbtc_funded
  description = "Total exact tick-matched WBTC funded into Uniswap v4 ETH/WBTC LP (`hedged + spot`)"
}

output "unallocated_wbtc_reserve" {
  value       = local.unallocated_wbtc_reserve
  description = "Unallocated WBTC retained in wallet when ETH-constrained or out-of-range"
}

output "wbtc_allocation_sum" {
  value       = local.wbtc_allocation_sum
  description = "Exact WBTC integer conservation sum (`== wbtc_capital`)"
}

output "total_desk_nav_weth" {
  value       = local.total_desk_nav_weth
  description = "Combined BTC+ETH desk NAV valued in Mainnet WETH at live `v4_spot_tick`"
}

output "lp_required_weth_for_wbtc" {
  value       = local.lp_required_weth_for_wbtc
  description = "TickMath-derived exact ETH pairing requirement for the full LP WBTC budget at `[v4_tick_lower, v4_spot_tick, v4_tick_upper]`"
}

output "lp_paired_weth" {
  value       = local.lp_paired_weth
  description = "Actual funded ETH/WETH leg in Uniswap v4 LP (`incremental_borrow_weth + univ4_weth_spot_used`)"
}

output "univ4_total_lp_nav_weth" {
  value       = local.univ4_total_lp_nav_weth
  description = "Actual tick-matched funded Uniswap v4 ETH/WBTC LP NAV in ETH (never overstated)"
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
  description = "Incremental post-slippage verified-LT-capped liquidation-weighted collateral added on Aave v3"
}

output "total_post_action_liq_weighted_coll_weth" {
  value       = local.total_post_action_liq_weighted_coll_weth
  description = "Total post-action liquidation-weighted collateral (`existing + new`) backing total debt"
}

output "max_total_debt_at_target_weth" {
  value       = local.max_total_debt_at_target_weth
  description = "Maximum total WETH debt maintaining `effective_target_health_bps` (>= 2.00x) under verified LT ceilings"
}

output "incremental_borrow_weth" {
  value       = local.incremental_borrow_weth
  description = "Actual incremental WETH hedge borrow (0 whenever paired WBTC rounds to 0 sats, ticks invalid, carry inverted, or breached)"
}

output "total_post_borrow_debt_weth" {
  value       = local.total_post_borrow_debt_weth
  description = "Total post-action Aave v3 WETH debt (`active_debt_weth + incremental_borrow_weth` or worst-case post-deleverage remaining debt)"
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
  description = "Whether health corridor, verified LTs, carry, borrow cap, valid ticks, and paired WBTC > 0 permit incremental WETH borrow"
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
  description = "Full-width unclipped `uint256` exact post-action Aave v3 health factor (bps; in emergency deleverage, derived conservatively from `swapped_eth_min_out` enforced as the swap's absolute native ETH output floor wrapped 1:1 into WETH)"
}

output "liquidation_drop_buffer_bps" {
  value       = local.liquidation_drop_buffer_bps
  description = "Collateral value drawdown (bps) tolerated before hitting 1.00x Aave v3 liquidation"
}

output "deleverage_repay_weth" {
  value       = local.deleverage_repay_weth
  description = "Required ceiling-rounded WETH repay to restore HF strictly >= `effective_target_health_bps` when breached"
}

output "emergency_withdraw_wbtc" {
  value       = local.executed_emergency_withdraw_wbtc
  description = "Exact quote-verified unencumbered WBTC scheduled for withdrawal from MetaMorpho `gtWBTCc` (`0` when healthy, reserve empty, or `deleverage_quote_verified == false`)"
}

output "deleverage_estimated_withdraw_wbtc" {
  value       = local.deleverage_estimated_withdraw_wbtc
  description = "Model-estimated WBTC withdrawal size from MetaMorpho `gtWBTCc` (exposed transparently even when `deleverage_estimated_only == true`)"
}

output "deleverage_quote_verified" {
  value       = local.deleverage_quote_verified
  description = "True ONLY when the EXACT withdrawal size clears `swapped_eth_min_out` after slippage under either the pinned exact 13,965,668-sat block-26539244 Quoter quote or an exact-size live `verified_swap_quote_wbtc_sats` / `verified_swap_quote_eth` input (zero proportional scaling)"
}

output "deleverage_estimated_only" {
  value       = local.deleverage_estimated_only
  description = "True when breached with non-empty MetaMorpho reserve, but `deleverage_quote_verified == false` (0 deleverage actions emitted until an exact-size live quote is supplied)"
}

output "swapped_eth_min_out" {
  value       = local.swapped_eth_min_out
  description = "Conservative absolute minimum native ETH floor for `emergency_swap_wbtc_to_eth` after combined `emergency_swap_fee_and_impact_bps` + `effective_deleverage_slippage_bps` (wrapped 1:1 into WETH via WETH9; enforced only when `deleverage_quote_verified == true`)"
}

output "total_verified_deleverage_weth_liquidity" {
  value       = local.total_verified_deleverage_weth_liquidity
  description = "Exact-size quote-verified post-slippage WETH repayment capacity of available unencumbered MetaMorpho `gtWBTCc` WBTC (zero proportional scaling; non-zero only when reserve covers the exact quoted WBTC size)"
}

output "emergency_deleverage_executable" {
  value       = local.emergency_deleverage_executable
  description = "Whether the 4-hop `withdraw -> swap(WBTC->ETH) -> deposit(WETH9 wrap) -> repay(Aave v3 WETH)` deleverage chain executes (`false` when reserve is empty or `deleverage_quote_verified == false`)"
}

output "deleverage_liquidity_sufficient" {
  value       = local.deleverage_liquidity_sufficient
  description = "Whether exact-size quote-verified `swapped_eth_min_out` (1:1 WETH9 wrap) >= `deleverage_repay_weth` covers full restoration to target HF"
}

output "deleverage_floor_restored" {
  value       = local.deleverage_floor_restored
  description = "True ONLY when worst-case post-repay HF (derived from `swapped_eth_min_out` as absolute output floor wrapped 1:1 into WETH) clears `effective_health_floor_bps` (>= 16500)"
}

output "deleverage_health_restored" {
  value       = local.deleverage_health_restored
  description = "True ONLY when `emergency_deleverage_executable` and worst-case post-repay HF (derived from `swapped_eth_min_out` as absolute output floor wrapped 1:1 into WETH) clears `effective_target_health_bps` (>= 20000)"
}

output "deleverage_unfunded_shortfall_weth" {
  value       = local.deleverage_unfunded_shortfall_weth
  description = "Uncovered WETH repayment shortfall when available MetaMorpho reserve is insufficient (0 when funded or healthy)"
}

output "upside_il_bps" {
  value       = local.upside_il_bps
  description = "Exact zero-float concentrated IL (bps) under upside `+btc_eth_stress_move_bps` BTC/ETH shock computed directly from `[v4_tick_lower, v4_spot_tick, v4_tick_upper]`"
}

output "downside_il_bps" {
  value       = local.downside_il_bps
  description = "Exact zero-float concentrated IL (bps) under downside `-btc_eth_stress_move_bps` BTC/ETH shock computed directly from `[v4_tick_lower, v4_spot_tick, v4_tick_upper]`"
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

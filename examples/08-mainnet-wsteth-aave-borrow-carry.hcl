# Example 08 — Ethereum Mainnet Lido wstETH Collateralized Aave v3 WETH Carry
#
# Real-world ETH LST collateralized carry loop on Ethereum Mainnet:
#   1. Converts initial WETH equity into Lido wstETH (wrapped staked ETH, non-rebasing ERC-20)
#   2. Supplies wstETH as collateral on Aave v3 Ethereum Mainnet (rebasing aEthwstETH receipt)
#   3. Evaluates exact LTV, liquidation threshold headroom, max wstETH/WETH drawdown tolerance,
#      health-floor buffer, and net carry spread (`wsteth_staking_apr_bps - weth_borrow_apr_bps`)
#   4. Conditionally borrows WETH (`when = local.net_carry_bps > bps(50)`) sized to target a
#      conservative 1.85x Health Factor (`18500 bps`, well above the 1.50x mandate floor) and
#      deploys borrowed WETH into an unencumbered Lido wstETH carry leg
#   5. Automatically shuts off borrowing when carry compresses below +50 bps or turns negative
#      (e.g. `--var weth_borrow_apr_bps=350`), degrading cleanly to unlevered wstETH staking
#
# Demonstrates:
#   - Pinning `protocols/lido/protocol.hcl` + `protocols/aave_v3/protocol.hcl` by exact SHA-256
#   - Explicit borrow-enabled `risk_mandate` (`borrow = "permitted"` with hard `borrow_cap` and
#     `health { target_bps = 18500, tolerance_bps = 1000, intermediate_floor_bps = 15000 }`)
#   - Zero-float `hpm-kernel` math with conservative rounding (`apply_bps_down` on yield,
#     `apply_bps_up` on borrow interest cost) and underflow-safe carry inversion handling
#   - Conditional Flow DAG gating via `when = local.net_carry_bps > bps(50)`:
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl --var weth_borrow_apr_bps=350
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl --var liquidation_threshold_bps=8100

workspace "example_08_mainnet_wsteth_aave_borrow_carry" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.weth_mainnet
  owner           = "0x1111111111111111111111111111111111111111"
}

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

# === Canonical Ethereum Mainnet Assets ===

asset "weth_mainnet" {
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
  symbol   = "WETH"
}

asset "wsteth_mainnet" {
  chain    = "mainnet"
  address  = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"
  decimals = 18
  symbol   = "wstETH"
}

# Canonical Aave v3 Ethereum Mainnet wstETH aToken (`AaveV3Ethereum.ASSETS.wstETH.A_TOKEN`).
asset "aeth_wsteth" {
  chain            = "mainnet"
  address          = "0x0B925eD163218f6662a35e0f0371Ac234f9E9371"
  decimals         = 18
  symbol           = "aEthwstETH"
  receipt_standard = "rebasing"
}

# === Borrow-Permitted Risk Mandate (Fail-Closed Health Band & Debt Cap) ===
# Note: HCL schema requires `borrow = "permitted"` (with optional hard `borrow_cap`) to authorize
# `borrow` verbs; any borrow violating the cap or protocol/chain allowlist fails closed (`E5002`).

risk_mandate "mainnet_wsteth_carry_guard" {
  chains             = ["mainnet"]
  protocols          = ["lido", "aave_v3"]
  max_slippage_bps   = bps(25)
  max_drain_bps      = bps(75)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 18500
    tolerance_bps          = 1000
    intermediate_floor_bps = 15000
    borrow                 = "permitted"
    borrow_cap             = units("100", asset.weth_mainnet)
  }
}

# === Strategy Inputs (Live CLI Overrides via `--var`) ===

input "principal_weth" {
  type        = "quantity<asset.weth_mainnet>"
  default     = units("25", asset.weth_mainnet)
  description = "Initial Ethereum Mainnet WETH equity staked into Lido wstETH collateral"
}

input "wsteth_staking_apr_bps" {
  type        = "bps"
  default     = bps(325)
  description = "Observed Lido wstETH net staking APR in basis points (325 = 3.25%)"
}

input "weth_borrow_apr_bps" {
  type        = "bps"
  default     = bps(210)
  description = "Observed Aave v3 Mainnet WETH variable borrow APR in basis points (210 = 2.10%)"
}

input "liquidation_threshold_bps" {
  type        = "bps"
  default     = bps(9500)
  description = "Aave v3 Mainnet wstETH liquidation threshold (9500 = 95% ETH-correlated E-Mode; 8100 = standard mode)"
}

input "target_health_bps" {
  type        = "uint256"
  default     = 18500
  description = "Target Aave v3 health factor in bps (18500 = 1.85x; clamped to >= intermediate_floor_bps)"
}

input "intermediate_floor_bps" {
  type        = "uint256"
  default     = 15000
  description = "Hard intermediate health-factor floor in bps (15000 = 1.50x)"
}

locals {
  # Convert typed `bps` inputs to exact integer U256 rates (0..=10000) for checked arithmetic.
  staking_apr_raw = apply_bps_down(10000, input.wsteth_staking_apr_bps)
  borrow_apr_raw  = apply_bps_down(10000, input.weth_borrow_apr_bps)
  lt_raw          = apply_bps_down(10000, input.liquidation_threshold_bps)

  # Staking yield vs WETH borrow APR carry spread (underflow-safe when borrow APR >= staking APR).
  carry_is_positive = local.staking_apr_raw > local.borrow_apr_raw
  net_carry_raw     = local.carry_is_positive ? sub(local.staking_apr_raw, local.borrow_apr_raw) : 0
  carry_deficit_bps = local.borrow_apr_raw > local.staking_apr_raw ? sub(local.borrow_apr_raw, local.staking_apr_raw) : 0
  net_carry_bps     = bps(min(local.net_carry_raw, 10000))

  # Conditional borrow gate: require > +50 bps positive carry spread AND non-zero borrow principal
  # to justify smart-contract debt, variable rate volatility, and peg-widening risk.
  has_collateral      = input.principal_weth > units("0", asset.weth_mainnet)

  # Clamp effective target health to at least the mandate intermediate floor (1.50x) and > 1.00x.
  effective_target_health_bps = max(max(input.target_health_bps, input.intermediate_floor_bps), 10001)

  # Exact target LTV sized from Aave v3 liquidation threshold and target health factor:
  #   target_ltv_bps = floor(LT_bps * 10_000 / effective_target_health_bps)
  # Example (E-Mode LT = 9500, target HF = 18500): floor(95_000_000 / 18_500) = 5135 bps (51.35%).
  target_ltv_raw      = mul_div_down(local.lt_raw, 10000, local.effective_target_health_bps)
  planned_borrow_weth = apply_bps_down(input.principal_weth, bps(min(local.target_ltv_raw, 10000)))
  borrow_carry_active = local.net_carry_bps > bps(50) && local.planned_borrow_weth > units("0", asset.weth_mainnet)
  effective_ltv_raw   = local.borrow_carry_active ? local.target_ltv_raw : 0
  effective_ltv_bps   = bps(min(local.effective_ltv_raw, 10000))

  # Active borrow principal sized conservatively (floor-rounded WETH) so realized HF >= target HF.
  effective_borrow_weth   = local.borrow_carry_active ? local.planned_borrow_weth : units("0", asset.weth_mainnet)
  total_eth_exposure_weth = add(input.principal_weth, local.effective_borrow_weth)

  # Realized health factor (bps, 0 indicates debt-free unlevered state with infinite HF).
  projected_health_factor_bps = local.borrow_carry_active && local.effective_ltv_raw > 0 ? mul_div_down(local.lt_raw, 10000, local.effective_ltv_raw) : 0

  # Three complementary liquidation safety metrics (all zero-float integer bps):
  #   1. `liquidation_buffer_bps`: LTV percentage-point headroom (`LT_bps - effective_ltv_bps`)
  #   2. `max_wsteth_drawdown_bps`: exact % wstETH/WETH drop before hitting HF = 1.00x
  #   3. `health_floor_buffer_bps`: HF margin above the 1.50x mandate intermediate floor
  liquidation_buffer_bps  = local.borrow_carry_active ? (local.lt_raw > local.effective_ltv_raw ? sub(local.lt_raw, local.effective_ltv_raw) : 0) : local.lt_raw
  max_wsteth_drawdown_bps = local.borrow_carry_active && local.projected_health_factor_bps > 10000 ? mul_div_down(sub(local.projected_health_factor_bps, 10000), 10000, local.projected_health_factor_bps) : 10000
  health_floor_buffer_bps = local.borrow_carry_active && local.projected_health_factor_bps > input.intermediate_floor_bps ? sub(local.projected_health_factor_bps, input.intermediate_floor_bps) : 0

  # Annualized ETH carry P&L (floor-rounded yield, ceiling-rounded borrow interest cost).
  unlevered_annual_yield_weth = apply_bps_down(input.principal_weth, input.wsteth_staking_apr_bps)
  gross_staking_yield_weth    = apply_bps_down(local.total_eth_exposure_weth, input.wsteth_staking_apr_bps)
  annual_borrow_interest_weth = apply_bps_up(local.effective_borrow_weth, input.weth_borrow_apr_bps)
  net_annual_yield_weth       = local.gross_staking_yield_weth >= local.annual_borrow_interest_weth ? sub(local.gross_staking_yield_weth, local.annual_borrow_interest_weth) : units("0", asset.weth_mainnet)

  # Levered net ROE on initial WETH equity: `staking_apr + LTV * (staking_apr - borrow_apr)`.
  levered_carry_uplift_bps = local.borrow_carry_active ? mul_div_down(local.effective_ltv_raw, local.net_carry_raw, 10000) : 0
  net_equity_roe_bps       = add(local.staking_apr_raw, local.levered_carry_uplift_bps)
}

# === Hierarchical Custody Tree (Mainnet WETH -> Lido wstETH -> Aave v3 Collateral + Carry Sleeve) ===

position "weth_mainnet_root" {
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_mainnet
  base_currency    = asset.weth_mainnet
  layer_kind       = "funding_root"
}

use "lido_collateral_lst" {
  template = "lido.position"
  params = {
    parent        = position.weth_mainnet_root
    chain         = "mainnet"
    lst_asset     = asset.wsteth_mainnet
    base_currency = asset.weth_mainnet
  }
}

use "aave_wsteth_collateral" {
  template = "aave_v3.position"
  params = {
    parent        = position.lido_collateral_lst.pos.lst
    chain         = "mainnet"
    atoken_asset  = asset.aeth_wsteth
    base_currency = asset.weth_mainnet
  }
}

# Unencumbered Lido wstETH carry sleeve holding re-staked borrowed WETH (keeps Aave LTV exact).
use "lido_carry_sleeve" {
  template = "lido.position"
  params = {
    parent        = position.weth_mainnet_root
    chain         = "mainnet"
    lst_asset     = asset.wsteth_mainnet
    base_currency = asset.weth_mainnet
  }
}

# === Execution Actions (Unconditional Collateral Base + Conditional Carry Borrow Leg) ===

swap "acquire_wsteth_collateral" {
  when             = local.has_collateral
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = input.principal_weth
  max_slippage_bps = bps(20)
  gas_aware        = true
}

deposit "supply_wsteth_to_aave_v3" {
  when     = local.has_collateral
  position = position.aave_wsteth_collateral.pos.collateral
  chain    = "mainnet"
  protocol = "aave_v3"
  asset    = asset.wsteth_mainnet
  amount   = swap.acquire_wsteth_collateral.outputs.amount_out
}

borrow "borrow_weth_carry" {
  when               = local.net_carry_bps > bps(50) && local.planned_borrow_weth > units("0", asset.weth_mainnet)
  protocol           = "aave_v3"
  market             = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
  chain              = "mainnet"
  asset              = asset.weth_mainnet
  amount             = local.planned_borrow_weth
  interest_rate_mode = "variable"
}

swap "restake_borrowed_weth_to_wsteth" {
  when             = local.net_carry_bps > bps(50) && local.planned_borrow_weth > units("0", asset.weth_mainnet)
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = borrow.borrow_weth_carry.outputs.borrowed
  max_slippage_bps = bps(20)
  gas_aware        = true
}

deposit "park_carry_wsteth_sleeve" {
  when     = local.net_carry_bps > bps(50) && local.planned_borrow_weth > units("0", asset.weth_mainnet)
  position = position.lido_carry_sleeve.pos.lst
  chain    = "mainnet"
  protocol = "lido"
  asset    = asset.wsteth_mainnet
  amount   = swap.restake_borrowed_weth_to_wsteth.outputs.amount_out
}

# === Evaluated Carry, LTV, Liquidation Safety & Yield Outputs ===

output "principal_weth" {
  value       = input.principal_weth
  description = "Initial Ethereum Mainnet WETH equity staked into wstETH collateral"
}

output "effective_borrow_weth" {
  value       = local.effective_borrow_weth
  description = "Active Aave v3 WETH borrow size (0 WETH when net carry <= 50 bps)"
}

output "total_eth_exposure_weth" {
  value       = local.total_eth_exposure_weth
  description = "Total wstETH ETH-equivalent exposure across collateral and carry sleeves"
}

output "borrow_carry_active" {
  value       = local.borrow_carry_active
  description = "Whether `net_carry_bps > bps(50)` cleared the conditional borrow gate"
}

output "carry_is_positive" {
  value       = local.carry_is_positive
  description = "Whether Lido wstETH staking APR strictly exceeds Aave v3 WETH borrow APR"
}

output "net_carry_bps" {
  value       = local.net_carry_bps
  description = "Positive carry spread `max(staking_apr - borrow_apr, 0)` in basis points"
}

output "carry_deficit_bps" {
  value       = local.carry_deficit_bps
  description = "Negative carry inversion magnitude `max(borrow_apr - staking_apr, 0)` in basis points"
}

output "effective_ltv_bps" {
  value       = local.effective_ltv_bps
  description = "Realized Aave v3 loan-to-value ratio in basis points (0 when borrow is gated off)"
}

output "projected_health_factor_bps" {
  value       = local.projected_health_factor_bps
  description = "Realized Aave v3 health factor in bps (18500 = 1.85x; 0 = debt-free / infinite HF)"
}

output "liquidation_buffer_bps" {
  value       = local.liquidation_buffer_bps
  description = "LTV headroom below Aave v3 liquidation threshold (`LT_bps - effective_ltv_bps`)"
}

output "max_wsteth_drawdown_bps" {
  value       = local.max_wsteth_drawdown_bps
  description = "Maximum wstETH/WETH price drawdown (bps) tolerated before Health Factor hits 1.00x"
}

output "health_floor_buffer_bps" {
  value       = local.health_floor_buffer_bps
  description = "Health factor buffer (bps) above the 1.50x mandate intermediate floor"
}

output "unlevered_annual_yield_weth" {
  value       = local.unlevered_annual_yield_weth
  description = "Baseline 1-year WETH-equivalent yield from unlevered wstETH staking"
}

output "gross_staking_yield_weth" {
  value       = local.gross_staking_yield_weth
  description = "Gross 1-year wstETH staking yield across total ETH exposure"
}

output "annual_borrow_interest_weth" {
  value       = local.annual_borrow_interest_weth
  description = "Conservative ceiling-rounded 1-year Aave v3 WETH borrow interest cost"
}

output "net_annual_yield_weth" {
  value       = local.net_annual_yield_weth
  description = "Net 1-year WETH-equivalent yield after deducting Aave v3 borrow interest"
}

output "levered_carry_uplift_bps" {
  value       = local.levered_carry_uplift_bps
  description = "Incremental ROE uplift (bps) generated by the conditional WETH borrow carry leg"
}

output "net_equity_roe_bps" {
  value       = local.net_equity_roe_bps
  description = "Total projected net annualized ROE on initial WETH equity (bps)"
}

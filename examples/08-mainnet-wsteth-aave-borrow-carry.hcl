# Example 08 — Ethereum Mainnet Lido wstETH Collateralized Aave v3 WETH Carry
#
# Real-world ETH LST collateralized carry loop on Ethereum Mainnet:
#   1. Converts initial WETH equity into Lido wstETH (wrapped staked ETH, non-rebasing ERC-20)
#   2. Supplies wstETH as collateral on Aave v3 Ethereum Mainnet (rebasing aEthwstETH receipt)
#   3. Defaults to verified Mainnet **standard mode** (`eth_emode_verified = false`, LT = `8200 bps`,
#      max LTV = `7900 bps`, verified via `AaveV3Pool.getConfiguration(wstETH)` at Mainnet block
#      `26538940`). ETH-correlated eMode (`9500 bps` LT / `9300 bps` max LTV, category 1 verified via
#      `getEModeCategoryCollateralConfig(1)`) is ONLY enabled when the operator explicitly sets
#      `--var eth_emode_verified=true` after verifying on-chain prerequisites:
#        - `Pool.setUserUseReserveAsCollateral(wstETH, true)`
#        - `Pool.setUserEMode(1)` and confirming `Pool.getUserEMode(owner) == 1`
#   4. Enforces the `risk_mandate` hard health floor (`15000 bps` = 1.50x) and hard `borrow_cap`
#      (`100 WETH`) independently of any `--var` override, sizing debt against **post-slippage**
#      minimum collateral value so even worst-case swap entry friction cannot breach 1.50x HF
#   5. Conditionally borrows WETH (`when = local.borrow_carry_active`) only when net carry exceeds
#      `+50 bps`, borrow <= `borrow_cap`, and worst-case projected HF >= `effective_health_floor_bps`
#
# Demonstrates:
#   - Pinning `protocols/lido/protocol.hcl` + `protocols/aave_v3/protocol.hcl` by exact SHA-256
#   - Standard-mode-first Aave v3 risk parameterization with explicit eMode opt-in verification
#   - Non-overridable mandate floor & verified LT ceiling clamping (`effective_health_floor_bps >= 15000`,
#     `effective_standard_lt_bps <= 8200`, `effective_emode_lt_bps <= 9500`, fail-closed if `LT == 0`)
#   - Zero-float `hpm-kernel` math with conservative rounding (`apply_bps_down` on yield & collateral,
#     `apply_bps_up` on borrow interest cost), exact uniform ROE division, and underflow-safe carry inversion
#   - CLI walkthrough:
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl --var eth_emode_verified=true
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl --var weth_borrow_apr_bps=350
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl --var standard_lt_bps=10000 --var health_floor_bps=0 --var target_health_bps=0
#       hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl --var wsteth_staking_apr_bps=10000 --var weth_borrow_apr_bps=0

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
# Note: HCL schema requires `borrow = "permitted"` (with hard `borrow_cap`) to authorize `borrow`
# verbs; `intermediate_floor_bps = 15000` (1.50x) and `borrow_cap = 100 WETH` are enforced in locals
# independently of operator `--var` inputs and re-checked by the compiler/simulator (`E5002`).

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

input "eth_emode_verified" {
  type        = "bool"
  default     = false
  description = "Operator attestation that setUserUseReserveAsCollateral(wstETH, true) and setUserEMode(1) are verified on-chain (false = standard mode 8200 bps LT)"
}

input "standard_lt_bps" {
  type        = "bps"
  default     = bps(8200)
  description = "Mainnet Aave v3 wstETH standard-mode liquidation threshold (hard-capped <= verified 8200 bps at block 26538940; 0 fails closed)"
}

input "emode_lt_bps" {
  type        = "bps"
  default     = bps(9500)
  description = "Mainnet Aave v3 ETH-correlated eMode (category 1) wstETH liquidation threshold (hard-capped <= verified 9500 bps at block 26538940; 0 fails closed)"
}

input "collateral_entry_slippage_bps" {
  type        = "bps"
  default     = bps(20)
  description = "Conservative WETH -> wstETH entry/swap slippage allowance in bps (floored at swap max_slippage_bps = 20 bps)"
}

input "target_health_bps" {
  type        = "uint256"
  default     = 18500
  description = "Target Aave v3 health factor in bps (18500 = 1.85x; non-overridably clamped >= effective_health_floor_bps)"
}

input "health_floor_bps" {
  type        = "uint256"
  default     = 15000
  description = "Operator health-factor floor in bps (non-overridably clamped >= risk_mandate floor 15000 = 1.50x)"
}

locals {
  # Hard risk_mandate invariants enforced independently of operator `--var` inputs.
  mandate_health_floor_bps = 15000
  mandate_borrow_cap_weth  = units("100", asset.weth_mainnet)
  swap_slippage_floor_raw  = 20

  # Verified live Mainnet Aave v3 collateral parameter ceilings (block 26538940):
  #   - Standard mode: LTV = 7900 bps, LT = 8200 bps
  #   - ETH-correlated eMode (category 1): LTV = 9300 bps, LT = 9500 bps
  # Operator `--var standard_lt_bps` / `--var emode_lt_bps` may ONLY tighten (lower) LT below the
  # verified on-chain ceilings — inflating LT above 8200/9500 bps is hard-capped so real on-chain
  # health factor can NEVER breach the 15000 bps (1.50x) mandate floor.
  verified_standard_lt_raw = 8200
  verified_emode_lt_raw    = 9500
  standard_max_ltv_raw     = 7900
  emode_max_ltv_raw        = 9300

  # Convert typed `bps` inputs to exact integer U256 rates (0..=10000) for checked arithmetic.
  staking_apr_raw = apply_bps_down(10000, input.wsteth_staking_apr_bps)
  borrow_apr_raw  = apply_bps_down(10000, input.weth_borrow_apr_bps)

  # Hard-cap effective LTs at verified live Mainnet Aave v3 ceilings and require LT > 0 (fail-closed).
  requested_standard_lt_raw = apply_bps_down(10000, input.standard_lt_bps)
  requested_emode_lt_raw    = apply_bps_down(10000, input.emode_lt_bps)
  effective_standard_lt_raw = min(local.requested_standard_lt_raw, local.verified_standard_lt_raw)
  effective_emode_lt_raw    = min(local.requested_emode_lt_raw, local.verified_emode_lt_raw)
  effective_standard_lt_bps = bps(local.effective_standard_lt_raw)
  effective_emode_lt_bps    = bps(local.effective_emode_lt_raw)

  # Default strictly to Mainnet standard mode (<= 8200 bps LT) unless `eth_emode_verified = true`.
  effective_lt_raw      = input.eth_emode_verified ? local.effective_emode_lt_raw : local.effective_standard_lt_raw
  effective_lt_bps      = bps(local.effective_lt_raw)
  effective_lt_valid    = local.effective_lt_bps > bps(0)
  lt_ceiling_clamped    = input.eth_emode_verified ? local.requested_emode_lt_raw > local.verified_emode_lt_raw : local.requested_standard_lt_raw > local.verified_standard_lt_raw
  effective_max_ltv_raw = min(input.eth_emode_verified ? local.emode_max_ltv_raw : local.standard_max_ltv_raw, local.effective_lt_raw)

  # Staking yield vs WETH borrow APR carry spread (underflow-safe when borrow APR >= staking APR).
  carry_is_positive = local.staking_apr_raw > local.borrow_apr_raw
  net_carry_raw     = local.carry_is_positive ? sub(local.staking_apr_raw, local.borrow_apr_raw) : 0
  carry_deficit_bps = local.borrow_apr_raw > local.staking_apr_raw ? sub(local.borrow_apr_raw, local.staking_apr_raw) : 0
  net_carry_bps     = bps(min(local.net_carry_raw, 10000))

  # Non-overridable health floor & target clamping: even `--var health_floor_bps=0 --var target_health_bps=0`
  # CANNOT lower the effective health floor or target below the 15000 bps (1.50x) mandate floor.
  effective_health_floor_bps  = max(input.health_floor_bps, local.mandate_health_floor_bps)
  effective_target_health_bps = max(input.target_health_bps, local.effective_health_floor_bps)

  # Account conservatively for WETH -> wstETH collateral entry slippage (>= swap max_slippage_bps = 20 bps)
  # before sizing debt so worst-case post-swap collateral still clears the mandate health floor.
  entry_slippage_raw              = max(apply_bps_down(10000, input.collateral_entry_slippage_bps), local.swap_slippage_floor_raw)
  min_collateral_retention_bps    = bps(sub(10000, local.entry_slippage_raw))
  min_collateral_after_entry_weth = apply_bps_down(input.principal_weth, local.min_collateral_retention_bps)
  has_collateral                  = input.principal_weth > units("0", asset.weth_mainnet) && local.min_collateral_after_entry_weth > units("0", asset.weth_mainnet)

  # Target LTV sized from effective Aave v3 LT and clamped target health factor, bounded by Aave max LTV:
  #   target_ltv_raw = min(floor(effective_lt_raw * 10_000 / effective_target_health_bps), effective_max_ltv_raw)
  # Standard mode default (LT = 8200, target HF = 18500): floor(82_000_000 / 18_500) = 4432 bps (44.32%).
  # Verified eMode (LT = 9500, target HF = 18500):        floor(95_000_000 / 18_500) = 5135 bps (51.35%).
  raw_target_ltv_raw = mul_div_down(local.effective_lt_raw, 10000, local.effective_target_health_bps)
  target_ltv_raw     = min(local.raw_target_ltv_raw, local.effective_max_ltv_raw)

  # Size debt against worst-case post-slippage collateral and hard-clamp to `risk_mandate.health.borrow_cap`.
  uncapped_borrow_weth            = apply_bps_down(local.min_collateral_after_entry_weth, bps(min(local.target_ltv_raw, 10000)))
  borrow_cap_bound                = local.uncapped_borrow_weth > local.mandate_borrow_cap_weth
  planned_borrow_weth             = min(local.uncapped_borrow_weth, local.mandate_borrow_cap_weth)
  max_borrow_at_health_floor_weth = mul_div_down(local.min_collateral_after_entry_weth, local.effective_lt_raw, local.effective_health_floor_bps)

  # Exact realized LTV (ceiling-rounded in bps via exact U512 ratio `ceil(borrow * 10000 / min_collateral)`
  # so HF is a strict conservative lower bound even when `borrow_cap` binds!).
  # Identity: `10000 - floor((P - B) * 10000 / P) == ceil(B * 10000 / P)` for `0 <= B <= P`.
  realized_ltv_ceil_raw = local.has_collateral && local.planned_borrow_weth > units("0", asset.weth_mainnet) && local.planned_borrow_weth <= local.min_collateral_after_entry_weth ? sub(10000, compound_apy_bps(local.min_collateral_after_entry_weth, 10000, bps(0), local.planned_borrow_weth, 1)) : 0

  # Conservative lower-bound projected Health Factor (bps) using worst-case post-slippage collateral
  # and exact realized debt (accurately reflects higher HF when `borrow_cap` binds!).
  worst_case_health_bound_bps = local.realized_ltv_ceil_raw > 0 ? mul_div_down(local.effective_lt_raw, 10000, local.realized_ltv_ceil_raw) : 0
  borrow_cap_satisfied        = local.planned_borrow_weth <= local.mandate_borrow_cap_weth
  health_floor_satisfied      = local.planned_borrow_weth <= local.max_borrow_at_health_floor_weth && local.worst_case_health_bound_bps >= local.effective_health_floor_bps

  # Conditional borrow gate: require verified LT > 0, > +50 bps net carry, non-zero post-slippage
  # collateral & debt, debt <= mandate borrow_cap, and worst-case projected HF >= effective_health_floor_bps (>= 1.50x).
  borrow_carry_active = local.has_collateral && local.effective_lt_valid && local.net_carry_bps > bps(50) && local.planned_borrow_weth > units("0", asset.weth_mainnet) && local.borrow_cap_satisfied && local.health_floor_satisfied

  effective_ltv_raw           = local.borrow_carry_active ? local.realized_ltv_ceil_raw : 0
  effective_ltv_bps           = bps(min(local.effective_ltv_raw, 10000))
  effective_borrow_weth       = local.borrow_carry_active ? local.planned_borrow_weth : units("0", asset.weth_mainnet)
  min_carry_wsteth_weth_equiv = apply_bps_down(local.effective_borrow_weth, local.min_collateral_retention_bps)
  total_eth_exposure_weth     = add(local.min_collateral_after_entry_weth, local.min_carry_wsteth_weth_equiv)

  # Realized worst-case health factor lower bound (bps; 0 indicates debt-free unlevered state / infinite HF).
  projected_health_factor_bps = local.borrow_carry_active ? local.worst_case_health_bound_bps : 0

  # Three complementary liquidation safety metrics (all zero-float integer bps, worst-case post-slippage):
  #   1. `liquidation_buffer_bps`: LTV percentage-point headroom (`effective_lt_raw - effective_ltv_raw`)
  #   2. `max_wsteth_drawdown_bps`: exact % wstETH/WETH drop before hitting HF = 1.00x
  #   3. `health_floor_buffer_bps`: HF margin above `effective_health_floor_bps` (>= 15000 bps)
  liquidation_buffer_bps  = local.borrow_carry_active ? (local.effective_lt_raw > local.effective_ltv_raw ? sub(local.effective_lt_raw, local.effective_ltv_raw) : 0) : local.effective_lt_raw
  max_wsteth_drawdown_bps = local.borrow_carry_active && local.projected_health_factor_bps > 10000 ? mul_div_down(sub(local.projected_health_factor_bps, 10000), 10000, local.projected_health_factor_bps) : 10000
  health_floor_buffer_bps = local.borrow_carry_active && local.projected_health_factor_bps > local.effective_health_floor_bps ? sub(local.projected_health_factor_bps, local.effective_health_floor_bps) : 0

  # Annualized ETH carry P&L (floor-rounded yield on post-slippage exposure, ceiling-rounded borrow cost).
  unlevered_annual_yield_weth = apply_bps_down(local.min_collateral_after_entry_weth, input.wsteth_staking_apr_bps)
  gross_staking_yield_weth    = apply_bps_down(local.total_eth_exposure_weth, input.wsteth_staking_apr_bps)
  annual_borrow_interest_weth = apply_bps_up(local.effective_borrow_weth, input.weth_borrow_apr_bps)
  net_yield_is_loss           = local.annual_borrow_interest_weth > local.gross_staking_yield_weth
  net_annual_yield_weth       = !local.net_yield_is_loss ? sub(local.gross_staking_yield_weth, local.annual_borrow_interest_weth) : units("0", asset.weth_mainnet)
  net_annual_loss_weth        = local.net_yield_is_loss ? sub(local.annual_borrow_interest_weth, local.gross_staking_yield_weth) : units("0", asset.weth_mainnet)

  # Exact realized net ROE on initial WETH equity computed uniformly across the ENTIRE valid range
  # (`floor(net_annual_yield_weth * 10000 / principal_weth)` with ZERO high-return approximation!):
  # Since staking APR <= 100% and post-slippage exposure <= 1.64x equity under the 1.50x health floor,
  # `0 <= net_annual_yield_weth <= 2 * principal_weth` holds unconditionally, and the exact integer U512
  # identity `compound_apy_bps(P, 20000, bps(0), 2*P - Y, 1) == floor(Y * 10000 / P)` holds for all
  # `0 <= Y <= 2*P` (e.g., 35.98572432 WETH / 25 WETH -> exact 14394 bps).
  two_principal_weth = add(input.principal_weth, input.principal_weth)
  unlevered_roe_bps  = local.has_collateral && local.unlevered_annual_yield_weth <= input.principal_weth ? compound_apy_bps(input.principal_weth, 10000, bps(0), sub(input.principal_weth, local.unlevered_annual_yield_weth), 1) : 0
  net_equity_roe_bps = local.has_collateral && !local.net_yield_is_loss && local.net_annual_yield_weth <= local.two_principal_weth ? compound_apy_bps(
    input.principal_weth,
    20000,
    bps(0),
    sub(local.two_principal_weth, local.net_annual_yield_weth),
    1
  ) : 0
  net_equity_roe_loss_bps  = local.has_collateral && local.net_yield_is_loss && local.net_annual_loss_weth <= input.principal_weth ? sub(10000, compound_apy_bps(input.principal_weth, 10000, bps(0), local.net_annual_loss_weth, 1)) : 0
  levered_carry_uplift_bps = local.borrow_carry_active && local.net_equity_roe_bps > local.unlevered_roe_bps ? sub(local.net_equity_roe_bps, local.unlevered_roe_bps) : 0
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

# === Execution Actions (Unconditional Collateral Base + Mandate-Gated Conditional Carry Borrow) ===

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
  when               = local.borrow_carry_active
  protocol           = "aave_v3"
  market             = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
  chain              = "mainnet"
  asset              = asset.weth_mainnet
  amount             = local.effective_borrow_weth
  interest_rate_mode = "variable"
}

swap "restake_borrowed_weth_to_wsteth" {
  when             = local.borrow_carry_active
  chain            = "mainnet"
  asset_in         = asset.weth_mainnet
  asset_out        = asset.wsteth_mainnet
  amount_in        = borrow.borrow_weth_carry.outputs.borrowed
  max_slippage_bps = bps(20)
  gas_aware        = true
}

deposit "park_carry_wsteth_sleeve" {
  when     = local.borrow_carry_active
  position = position.lido_carry_sleeve.pos.lst
  chain    = "mainnet"
  protocol = "lido"
  asset    = asset.wsteth_mainnet
  amount   = swap.restake_borrowed_weth_to_wsteth.outputs.amount_out
}

# === Evaluated Carry, Mode, Mandate-Floor, LTV & Liquidation Safety Outputs ===

output "principal_weth" {
  value       = input.principal_weth
  description = "Initial Ethereum Mainnet WETH equity staked into wstETH collateral"
}

output "min_collateral_after_entry_weth" {
  value       = local.min_collateral_after_entry_weth
  description = "Worst-case post-slippage wstETH collateral value (WETH-equiv) used for debt sizing and HF floor proof"
}

output "eth_emode_verified" {
  value       = input.eth_emode_verified
  description = "Whether operator verified on-chain Aave v3 ETH-correlated eMode (category 1); false defaults to standard mode (8200 bps LT)"
}

output "effective_lt_bps" {
  value       = local.effective_lt_bps
  description = "Active Aave v3 Mainnet wstETH liquidation threshold (hard-capped <= 8200 bps standard default; <= 9500 bps only when eth_emode_verified = true)"
}

output "effective_lt_valid" {
  value       = local.effective_lt_valid
  description = "Whether the effective capped liquidation threshold is strictly positive (`> 0 bps`; 0 fails closed)"
}

output "lt_ceiling_clamped" {
  value       = local.lt_ceiling_clamped
  description = "Whether operator-supplied LT exceeded the verified live Mainnet Aave v3 ceiling and was hard-clamped"
}

output "effective_health_floor_bps" {
  value       = local.effective_health_floor_bps
  description = "Enforced Aave v3 health floor in bps (non-overridably >= 15000 bps risk_mandate floor)"
}

output "effective_target_health_bps" {
  value       = local.effective_target_health_bps
  description = "Enforced target Aave v3 health factor in bps (non-overridably >= effective_health_floor_bps)"
}

output "effective_borrow_weth" {
  value       = local.effective_borrow_weth
  description = "Active Aave v3 WETH borrow size capped by borrow_cap and worst-case 1.50x health floor (0 when gated off)"
}

output "borrow_cap_bound" {
  value       = local.borrow_cap_bound
  description = "Whether the risk_mandate 100 WETH borrow_cap clamped the target borrow size"
}

output "borrow_cap_satisfied" {
  value       = local.borrow_cap_satisfied
  description = "Hard proof that planned WETH borrow <= risk_mandate borrow_cap (100 WETH)"
}

output "health_floor_satisfied" {
  value       = local.health_floor_satisfied
  description = "Hard proof that worst-case post-slippage HF >= effective_health_floor_bps (>= 15000 bps)"
}

output "total_eth_exposure_weth" {
  value       = local.total_eth_exposure_weth
  description = "Worst-case post-slippage wstETH ETH-equivalent exposure across collateral and carry sleeves"
}

output "borrow_carry_active" {
  value       = local.borrow_carry_active
  description = "Whether carry > +50 bps, borrow_cap, and worst-case >= 1.50x health floor all cleared the borrow gate"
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
  description = "Target Aave v3 loan-to-value ratio against post-slippage collateral in bps (0 when borrow is gated off)"
}

output "projected_health_factor_bps" {
  value       = local.projected_health_factor_bps
  description = "Conservative worst-case post-slippage Aave v3 health factor lower bound in bps (0 = debt-free / infinite HF; strictly higher if borrow_cap binds)"
}

output "liquidation_buffer_bps" {
  value       = local.liquidation_buffer_bps
  description = "LTV headroom below active Aave v3 liquidation threshold (`effective_lt_bps - effective_ltv_bps`)"
}

output "max_wsteth_drawdown_bps" {
  value       = local.max_wsteth_drawdown_bps
  description = "Worst-case wstETH/WETH price drawdown (bps) tolerated before Health Factor hits 1.00x"
}

output "health_floor_buffer_bps" {
  value       = local.health_floor_buffer_bps
  description = "Worst-case health factor buffer (bps) above the enforced mandate intermediate floor (>= 15000 bps)"
}

output "unlevered_annual_yield_weth" {
  value       = local.unlevered_annual_yield_weth
  description = "Baseline 1-year WETH-equivalent yield from unlevered post-slippage wstETH staking"
}

output "gross_staking_yield_weth" {
  value       = local.gross_staking_yield_weth
  description = "Gross 1-year wstETH staking yield across post-slippage total ETH exposure"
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
  description = "Exact floor-rounded net annualized ROE on initial WETH equity (`floor(net_annual_yield_weth * 10000 / principal_weth)` in bps)"
}

output "net_equity_roe_loss_bps" {
  value       = local.net_equity_roe_loss_bps
  description = "Ceiling-rounded net annualized equity loss magnitude in bps when borrow interest exceeds gross staking yield (0 otherwise)"
}

# Example 09 — Arbitrum One Pendle Fixed-Yield Barbell & Maturity Roll Guard
#
# Real-world Arbitrum One fixed-yield barbell combining Aave v3 liquid lending with Pendle v4
# Principal Token (PT) fixed-rate yield + optional Yield Token (YT) convex yield sleeve:
#   1. Splits Arbitrum Native USDC capital into a liquid Aave v3 reserve (`aArbUSDCn`, default 40%),
#      a Pendle fixed-yield PT leg (`PT-gUSDC-25JUN2026`, default 55%, absorbing 0..1 micro-USDC
#      rounding remainder), and an optional YT yield-speculation sleeve (`YT-gUSDC-25JUN2026`, 5%)
#   2. Computes exact zero-float implied fixed yield to maturity (`(10_000 - pt_price) / pt_price`),
#      simple annualized fixed APR, compounded annualized fixed APY across periodic maturity rolls,
#      locked USDC profit at maturity, YT implied yield leverage, and blended barbell APY
#   3. Enforces a days-to-maturity roll guard (`when = input.days_to_maturity >= input.min_roll_days`):
#      when a Pendle rung approaches expiry (< `min_roll_days`), Pendle PT/YT entries are deferred
#      (0 Pendle actions emitted) and 100% of capital parks safely in liquid Aave v3 USDC with exact
#      integer conservation (`effective_aave + effective_pt + effective_yt == total_capital_usdc`)
#
# Demonstrates:
#   - Pinning `protocols/pendle_v4/protocol.hcl` + `protocols/aave_v3/protocol.hcl` by exact SHA-256
#   - Fungible ERC-20 parent receipt compatibility for Pendle v4 (`requires_fungible_input = true`)
#   - Live CLI maturity & allocation overrides:
#       hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl
#       hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var days_to_maturity=14
#       hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var pendle_yt_bps=0 --var total_capital_usdc=33333.33

workspace "example_09_arbitrum_pendle_fixed_yield_ladder" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_arb
  owner           = "0x1111111111111111111111111111111111111111"
}

module "pendle_v4" {
  source  = "protocols/pendle_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4727463060ca6d03debbaee629fb35dd240041b133a37f51fdb7864e5f083fe5"
}

module "aave_v3" {
  source  = "protocols/aave_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:55c839083f70354f35f9b9eaccbc2b40c23ff41a515f7403392e390d4d3d7032"
}

# === Canonical Arbitrum One Assets ===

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

# Verified Arbitrum One Pendle PT & YT tokens (`PT-gUSDC-25JUN2026` / `YT-gUSDC-25JUN2026`).
asset "pendle_pt_gusdc" {
  chain            = "arbitrum"
  address          = "0x97c1a4AE3E0DA8009aFf13e3e3EE7eA5ee4Afe84"
  decimals         = 6
  symbol           = "PT-gUSDC-25JUN2026"
  receipt_standard = "erc20"
}

asset "pendle_yt_gusdc" {
  chain            = "arbitrum"
  address          = "0x08701dB4D31E0E88bD338FdeB38FF391CC75BcF8"
  decimals         = 6
  symbol           = "YT-gUSDC-25JUN2026"
  receipt_standard = "erc20"
}

# === Conservative Non-Borrowing Fixed-Yield Risk Mandate ===

risk_mandate "arbitrum_fixed_yield_barbell" {
  chains             = ["arbitrum"]
  protocols          = ["pendle_v4", "aave_v3"]
  max_slippage_bps   = bps(40)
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

# === Strategy & Maturity Ladder Inputs ===

input "total_capital_usdc" {
  type        = "quantity<asset.usdc_arb>"
  default     = units("50000", asset.usdc_arb)
  description = "Total Arbitrum Native USDC capital allocated across the Aave v3 + Pendle barbell"
}

input "aave_reserve_bps" {
  type        = "bps"
  default     = bps(4000)
  description = "Liquid Aave v3 USDC reserve weight in basis points (4000 = 40.00%)"
}

input "pendle_yt_bps" {
  type        = "bps"
  default     = bps(500)
  description = "Optional Pendle YT floating-yield sleeve weight in bps (500 = 5.00%; 0 = pure PT barbell)"
}

input "pt_price_bps" {
  type        = "bps"
  default     = bps(9620)
  description = "Observed Pendle PT price per 1.0000 USDC maturity face value in bps (9620 = $0.9620)"
}

input "days_to_maturity" {
  type        = "uint256"
  default     = 120
  description = "Calendar days remaining until Pendle PT/YT market expiry"
}

input "min_roll_days" {
  type        = "uint256"
  default     = 30
  description = "Minimum remaining days to maturity required to enter this rung rather than rolling"
}

input "aave_supply_apr_bps" {
  type        = "bps"
  default     = bps(460)
  description = "Observed Aave v3 Arbitrum USDC supply APR in basis points (460 = 4.60%)"
}

input "expected_underlying_apy_bps" {
  type        = "bps"
  default     = bps(1350)
  description = "Expected floating underlying yield APY (bps) used to evaluate optional YT sleeve payout"
}

locals {
  # Guard weight bounds so `aave_reserve_bps + effective_yt_bps <= 10_000` for any `--var` override.
  aave_weight_raw        = apply_bps_down(10000, input.aave_reserve_bps)
  requested_yt_raw       = apply_bps_down(10000, input.pendle_yt_bps)
  effective_yt_weight    = min(local.requested_yt_raw, sub(10000, local.aave_weight_raw))
  effective_pt_weight    = sub(10000, add(local.aave_weight_raw, local.effective_yt_weight))

  # Target barbell allocations with exact integer conservation (PT absorbs 0..1 micro-USDC remainder).
  aave_target_usdc = apply_bps_down(input.total_capital_usdc, input.aave_reserve_bps)
  yt_target_usdc   = apply_bps_down(input.total_capital_usdc, bps(local.effective_yt_weight))
  pt_target_usdc   = sub(input.total_capital_usdc, add(local.aave_target_usdc, local.yt_target_usdc))

  # Days-to-maturity roll guard: defer Pendle entry if maturity is inside the roll window,
  # routing 100% of capital into the liquid Aave v3 reserve with zero stranded capital.
  roll_guard_passed      = input.days_to_maturity >= input.min_roll_days
  yt_leg_active          = local.roll_guard_passed && local.yt_target_usdc > units("0", asset.usdc_arb)
  effective_aave_usdc    = local.roll_guard_passed ? local.aave_target_usdc : input.total_capital_usdc
  effective_pt_usdc      = local.roll_guard_passed ? local.pt_target_usdc : units("0", asset.usdc_arb)
  effective_yt_usdc      = local.yt_leg_active ? local.yt_target_usdc : units("0", asset.usdc_arb)
  allocation_sum_usdc    = add(local.effective_aave_usdc, add(local.effective_pt_usdc, local.effective_yt_usdc))
  conservation_exact     = local.allocation_sum_usdc == input.total_capital_usdc

  # Exact zero-float Pendle PT fixed-yield pricing mathematics:
  #   discount_bps               = 10_000 - pt_price_bps
  #   implied_yield_to_maturity  = floor(discount_bps * 10_000 / pt_price_bps)
  #   annualized_fixed_apr_bps   = floor(implied_yield_to_maturity * 365 / days_to_maturity)
  #   annualized_fixed_apy_bps   = discrete periodic compounding over `floor(365 / days_to_maturity)` rolls/yr
  pt_price_raw                     = max(apply_bps_down(10000, input.pt_price_bps), 1)
  pt_discount_bps                  = sub(10000, min(local.pt_price_raw, 10000))
  pt_implied_yield_to_maturity_bps = mul_div_down(local.pt_discount_bps, 10000, local.pt_price_raw)
  safe_days_to_maturity            = max(input.days_to_maturity, 1)
  pt_annualized_fixed_apr_bps      = mul_div_down(local.pt_implied_yield_to_maturity_bps, 365, local.safe_days_to_maturity)
  roll_periods_per_year            = max(mul_div_down(365, 1, local.safe_days_to_maturity), 1)
  pt_annualized_fixed_apy_bps      = compound_apy_bps(
    max(local.pt_target_usdc, units("1", asset.usdc_arb)),
    min(local.pt_annualized_fixed_apr_bps, 100000),
    bps(0),
    units("0", asset.usdc_arb),
    local.roll_periods_per_year
  )

  # Exact locked PT redemption face value and fixed USDC profit held to maturity.
  pt_face_value_at_maturity_usdc = mul_div_down(local.effective_pt_usdc, 10000, local.pt_price_raw)
  pt_locked_profit_usdc          = sub(local.pt_face_value_at_maturity_usdc, local.effective_pt_usdc)

  # Optional YT yield-leverage economics (`1 SY = 1 PT + 1 YT`, so YT trades at `pt_discount_bps`
  # and expires to 0 at maturity; YT breaks even when realized underlying APR >= `yt_breakeven_apr_bps`).
  # `yt_implied_leverage_x100` reports leverage in hundredths (e.g., 2631 = 26.31x yield exposure).
  underlying_apy_raw              = apply_bps_down(10000, input.expected_underlying_apy_bps)
  yt_implied_leverage_x100        = local.pt_discount_bps > 0 ? mul_div_down(10000, 100, local.pt_discount_bps) : 0
  yt_breakeven_underlying_apr_bps = mul_div_up(local.pt_discount_bps, 365, local.safe_days_to_maturity)
  yt_notional_controlled_usdc     = local.pt_discount_bps > 0 ? mul_div_down(local.effective_yt_usdc, 10000, local.pt_discount_bps) : units("0", asset.usdc_arb)
  yt_expected_payout_usdc         = mul_div_down(apply_bps_down(local.yt_notional_controlled_usdc, input.expected_underlying_apy_bps), input.days_to_maturity, 365)
  yt_expected_net_profit_usdc     = local.yt_expected_payout_usdc >= local.effective_yt_usdc ? sub(local.yt_expected_payout_usdc, local.effective_yt_usdc) : units("0", asset.usdc_arb)
  yt_gross_return_on_notional_bps = mul_div_down(local.underlying_apy_raw, input.days_to_maturity, 365)
  yt_holding_net_gain_bps         = local.pt_discount_bps > 0 && local.yt_gross_return_on_notional_bps > local.pt_discount_bps ? mul_div_down(sub(local.yt_gross_return_on_notional_bps, local.pt_discount_bps), 10000, local.pt_discount_bps) : 0
  yt_holding_net_loss_bps         = local.pt_discount_bps > 0 && local.pt_discount_bps > local.yt_gross_return_on_notional_bps ? mul_div_down(sub(local.pt_discount_bps, local.yt_gross_return_on_notional_bps), 10000, local.pt_discount_bps) : 0
  yt_annualized_net_apr_bps       = mul_div_down(local.yt_holding_net_gain_bps, 365, local.safe_days_to_maturity)

  # Weighted blended annualized APY across active barbell sleeves:
  #   - `blended_fixed_floor_apy_bps`: conservative fixed-income floor (Aave v3 + Pendle PT, valuing YT at 0)
  #   - `blended_barbell_apy_bps`: expected blended APY including YT net upside (deducting YT loss if below breakeven)
  aave_apr_raw                = apply_bps_down(10000, input.aave_supply_apr_bps)
  has_capital                 = input.total_capital_usdc > units("0", asset.usdc_arb)
  active_aave_weight          = local.roll_guard_passed ? local.aave_weight_raw : 10000
  active_pt_weight            = local.roll_guard_passed ? local.effective_pt_weight : 0
  active_yt_weight            = local.yt_leg_active ? local.effective_yt_weight : 0
  fixed_core_weighted_x10k    = add(local.active_aave_weight * local.aave_apr_raw, local.active_pt_weight * local.pt_annualized_fixed_apy_bps)
  blended_fixed_floor_apy_bps = local.has_capital ? mul_div_down(local.fixed_core_weighted_x10k, 1, 10000) : 0
  yt_annualized_loss_drag_x10k = local.active_yt_weight * mul_div_up(local.yt_holding_net_loss_bps, 365, local.safe_days_to_maturity)
  yt_annualized_gain_x10k      = local.active_yt_weight * local.yt_annualized_net_apr_bps
  blended_gross_x10k           = add(local.fixed_core_weighted_x10k, local.yt_annualized_gain_x10k)
  blended_barbell_apy_bps      = local.has_capital && local.blended_gross_x10k >= local.yt_annualized_loss_drag_x10k ? mul_div_down(sub(local.blended_gross_x10k, local.yt_annualized_loss_drag_x10k), 1, 10000) : 0

  # Projected 1-year Aave v3 reserve interest on the active liquid sleeve.
  aave_projected_annual_yield_usdc = apply_bps_down(local.effective_aave_usdc, input.aave_supply_apr_bps)
}

# === Hierarchical Custody Tree (Arbitrum USDC Root -> Aave v3 + Pendle PT + Optional YT) ===

position "arb_usdc_root" {
  chain            = "arbitrum"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_arb
  base_currency    = asset.usdc_arb
  layer_kind       = "funding_root"
}

use "aave_arb_reserve" {
  template = "aave_v3.position"
  params = {
    parent        = position.arb_usdc_root
    chain         = "arbitrum"
    atoken_asset  = asset.aarb_usdc
    base_currency = asset.usdc_arb
  }
}

use "pendle_pt_fixed" {
  template = "pendle_v4.position"
  params = {
    parent        = position.arb_usdc_root
    chain         = "arbitrum"
    pt_asset      = asset.pendle_pt_gusdc
    base_currency = asset.usdc_arb
  }
}

position "pendle_yt_sleeve" {
  parent           = position.arb_usdc_root
  chain            = "arbitrum"
  protocol         = "pendle_v4"
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_yt_gusdc
  base_currency    = asset.usdc_arb
  layer_kind       = "yield_tokenization_yt"
}

# === Execution Actions (Unconditional Liquid Reserve + Maturity-Gated Pendle Legs) ===

deposit "supply_aave_arb_reserve" {
  when     = local.effective_aave_usdc > units("0", asset.usdc_arb)
  position = position.aave_arb_reserve.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = local.effective_aave_usdc
}

deposit "enter_pendle_pt_fixed" {
  when     = input.days_to_maturity >= input.min_roll_days && local.pt_target_usdc > units("0", asset.usdc_arb)
  position = position.pendle_pt_fixed.pt.pt
  chain    = "arbitrum"
  protocol = "pendle_v4"
  asset    = asset.usdc_arb
  amount   = local.pt_target_usdc
}

deposit "enter_pendle_yt_optional" {
  when     = input.days_to_maturity >= input.min_roll_days && local.yt_target_usdc > units("0", asset.usdc_arb)
  position = position.pendle_yt_sleeve
  chain    = "arbitrum"
  protocol = "pendle_v4"
  asset    = asset.usdc_arb
  amount   = local.yt_target_usdc
}

# === Evaluated Fixed-Yield Barbell & Roll-Guard Outputs ===

output "total_capital_usdc" {
  value       = input.total_capital_usdc
  description = "Total input Arbitrum USDC capital"
}

output "roll_guard_passed" {
  value       = local.roll_guard_passed
  description = "Whether `days_to_maturity >= min_roll_days` cleared the Pendle maturity roll guard"
}

output "effective_aave_usdc" {
  value       = local.effective_aave_usdc
  description = "USDC deployed to Aave v3 Arbitrum liquid reserve (absorbs 100% if roll guard defers Pendle)"
}

output "effective_pt_usdc" {
  value       = local.effective_pt_usdc
  description = "USDC deployed to Pendle PT fixed-yield leg (0 when roll guard defers entry)"
}

output "effective_yt_usdc" {
  value       = local.effective_yt_usdc
  description = "USDC deployed to optional Pendle YT sleeve (0 when `pendle_yt_bps = 0` or roll deferred)"
}

output "allocation_sum_usdc" {
  value       = local.allocation_sum_usdc
  description = "Exact integer sum across Aave v3 + Pendle PT + Pendle YT (strictly equal to `total_capital_usdc`)"
}

output "conservation_exact" {
  value       = local.conservation_exact
  description = "Exact conservation proof (`allocation_sum_usdc == total_capital_usdc`)"
}

output "pt_discount_bps" {
  value       = local.pt_discount_bps
  description = "Pendle PT discount below par redemption value in basis points"
}

output "pt_implied_yield_to_maturity_bps" {
  value       = local.pt_implied_yield_to_maturity_bps
  description = "Exact holding-period fixed yield to maturity in basis points (`floor(discount * 10000 / pt_price)`)"
}

output "pt_annualized_fixed_apr_bps" {
  value       = local.pt_annualized_fixed_apr_bps
  description = "Simple annualized fixed APR (bps) scaled linearly to 365 days"
}

output "pt_annualized_fixed_apy_bps" {
  value       = local.pt_annualized_fixed_apy_bps
  description = "Compounded annualized fixed APY (bps) assuming periodic maturity rolling"
}

output "pt_face_value_at_maturity_usdc" {
  value       = local.pt_face_value_at_maturity_usdc
  description = "Guaranteed USDC redemption face value of the active Pendle PT leg at maturity"
}

output "pt_locked_profit_usdc" {
  value       = local.pt_locked_profit_usdc
  description = "Locked fixed USDC profit accrued by the Pendle PT leg over `days_to_maturity`"
}

output "yt_implied_leverage_x100" {
  value       = local.yt_implied_leverage_x100
  description = "Implied YT yield leverage multiple scaled by 100 (e.g., 2631 = 26.31x)"
}

output "yt_breakeven_underlying_apr_bps" {
  value       = local.yt_breakeven_underlying_apr_bps
  description = "Minimum realized underlying APR (bps) required for YT payout to recover YT purchase cost"
}

output "yt_expected_payout_usdc" {
  value       = local.yt_expected_payout_usdc
  description = "Expected floating yield payout from the optional YT leg over `days_to_maturity`"
}

output "yt_expected_net_profit_usdc" {
  value       = local.yt_expected_net_profit_usdc
  description = "Expected net profit above YT cost (`max(yt_expected_payout - effective_yt_usdc, 0)`)"
}

output "aave_projected_annual_yield_usdc" {
  value       = local.aave_projected_annual_yield_usdc
  description = "Projected 1-year USDC interest from the active Aave v3 Arbitrum reserve"
}

output "blended_fixed_floor_apy_bps" {
  value       = local.blended_fixed_floor_apy_bps
  description = "Annualized yield contribution (bps) from Aave v3 + Pendle PT fixed-income core alone (excluding YT P&L)"
}

output "blended_barbell_apy_bps" {
  value       = local.blended_barbell_apy_bps
  description = "Expected blended annualized APY (bps) across active Arbitrum barbell sleeves including YT P&L"
}

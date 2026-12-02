# Example 09 — Arbitrum One Pendle Fixed-Yield Barbell & Maturity Roll Guard
#
# Real-world Arbitrum One fixed-yield barbell combining Aave v3 liquid lending with a live,
# unexpired Pendle v4/v6 Principal Token (PT) fixed-rate leg + optional Yield Token (YT) sleeve:
#   1. Live Arbitrum Pendle market verified on-chain at block `529306097` (2026-12-02 00:52:05 UTC):
#        - Market: `0xf86119a39f8654f38aCBbD5488Bd83F3f51983c8` (`isExpired() == false`)
#        - SY:     `0x30Ccf4Bbee313fCD19F3e295b3ba2920A24e2f62` (`SY-sUSDai`, 18 decimals)
#        - PT:     `0xE9d07C2A3588b9a25Edd55664BE44eCfe5F92fce` (`PT-sUSDai-25FEB2027`, 18 decimals)
#        - YT:     `0x9Adc5Ff64705cCEDF6ba61cDaC124a720C0FF902` (`YT-sUSDai-25FEB2027`, 18 decimals)
#        - Expiry: `1803513600` (2027-02-25 00:00:00 UTC) -> `84` days remaining from `1796172725`
#        - Live Pendle PY Oracle (`0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2`) 900s TWAP:
#          `getPtToAssetRate = 0.978410` -> `pt_price_bps = bps(9784)` (`yt_price_bps = bps(216)`)
#      Note: Pendle Router V4 enters `SY-sUSDai` / `PT-sUSDai` / `YT-sUSDai` directly from Arbitrum
#      Native USDC via its built-in aggregator swap (`swapTokenToPt` / `swapTokenToYt`).
#   2. Splits Arbitrum Native USDC capital into Aave v3 liquid reserve (`aArbUSDCn`, default 40%),
#      Pendle fixed-yield PT (`PT-sUSDai-25FEB2027`, default 55%, absorbing 0..1 micro-USDC
#      remainder), and optional YT floating-yield sleeve (`YT-sUSDai-25FEB2027`, default 5%)
#   3. Derives remaining maturity directly from `series_expiry_unix - observed_unix_secs` (bounded by
#      any tighter `days_to_maturity` override), strictly requiring `effective_days_to_maturity > 0`,
#      `effective_days_to_maturity >= min_roll_days`, `pt_price_bps > 0 && pt_price_bps < 10000`,
#      and `yt_price_bps > 0` before emitting any Pendle leg (zero clamped-1bp fabrication, zero
#      0-price YT purchases, zero expired-series entries). When deferred, 100% parks in Aave v3.
#   4. Reports honest `fixed_implied_apr_bps` (linear `365/days`), discrete per-roll
#      `pt_compounded_roll_apy_bps` over `floor(365/days)` complete rolls, and separate
#      `blended_net_gain_bps` / `blended_net_loss_bps` / `blended_is_net_negative` weighted strictly
#      by **actual deployed amounts** (never silently clipping negative returns to 0).
#
# CLI walkthrough:
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var days_to_maturity=15 --var min_roll_days=30
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var days_to_maturity=0 --var min_roll_days=0
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var pt_price_bps=0
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var pt_price_bps=10000
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var expected_underlying_apy_bps=0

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

# Live, unexpired Arbitrum One Pendle PT & YT tokens verified on-chain at block 529306097:
#   Market: 0xf86119a39f8654f38aCBbD5488Bd83F3f51983c8 (isExpired() == false, expiry() == 1803513600)
#   SY:     0x30Ccf4Bbee313fCD19F3e295b3ba2920A24e2f62 (SY-sUSDai, 18 decimals)
asset "pendle_pt_susdai" {
  chain            = "arbitrum"
  address          = "0xE9d07C2A3588b9a25Edd55664BE44eCfe5F92fce"
  decimals         = 18
  symbol           = "PT-sUSDai-25FEB2027"
  receipt_standard = "erc20"
}

asset "pendle_yt_susdai" {
  chain            = "arbitrum"
  address          = "0x9Adc5Ff64705cCEDF6ba61cDaC124a720C0FF902"
  decimals         = 18
  symbol           = "YT-sUSDai-25FEB2027"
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

# === Strategy, Expiry & Quote Inputs ===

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
  default     = bps(9784)
  description = "Observed Pendle PT price per 1.0000 USD maturity face value in bps (live PY oracle 9784 = $0.9784; strictly requires 0 < pt_price_bps < 10000)"
}

input "series_expiry_unix" {
  type        = "uint256"
  default     = 1803513600
  description = "On-chain verified Pendle PT-sUSDai-25FEB2027 expiry() UNIX timestamp (2027-02-25 00:00:00 UTC)"
}

input "observed_unix_secs" {
  type        = "uint256"
  default     = 1796172725
  description = "Observation UNIX timestamp (Arbitrum block 529306097 = 2026-12-02 00:52:05 UTC)"
}

input "days_to_maturity" {
  type        = "uint256"
  default     = 84
  description = "Optional tighter days-to-maturity override (bounded above by floor((series_expiry_unix - observed_unix_secs) / 86400))"
}

input "min_roll_days" {
  type        = "uint256"
  default     = 30
  description = "Minimum remaining days to maturity required to enter this rung rather than rolling (effective days must also be > 0)"
}

input "aave_supply_apr_bps" {
  type        = "bps"
  default     = bps(460)
  description = "Observed Aave v3 Arbitrum USDC supply APR in basis points (460 = 4.60%)"
}

input "expected_underlying_apy_bps" {
  type        = "bps"
  default     = bps(1350)
  description = "Expected floating underlying sUSDai yield rate (bps) used to evaluate optional YT sleeve payout"
}

locals {
  zero_usdc = units("0", asset.usdc_arb)

  # Guard weight bounds so `aave_reserve_bps + effective_yt_bps <= 10_000` for any `--var` override.
  aave_weight_raw     = apply_bps_down(10000, input.aave_reserve_bps)
  requested_yt_raw    = apply_bps_down(10000, input.pendle_yt_bps)
  effective_yt_weight = min(local.requested_yt_raw, sub(10000, local.aave_weight_raw))
  effective_pt_weight = sub(10000, add(local.aave_weight_raw, local.effective_yt_weight))

  # Target barbell allocations with exact integer conservation (PT absorbs 0..1 micro-USDC remainder).
  aave_target_usdc = apply_bps_down(input.total_capital_usdc, input.aave_reserve_bps)
  yt_target_usdc   = apply_bps_down(input.total_capital_usdc, bps(local.effective_yt_weight))
  pt_target_usdc   = sub(input.total_capital_usdc, add(local.aave_target_usdc, local.yt_target_usdc))

  # === Strict Expiry & Maturity Derivation (NEVER enters expired series or 0-day maturity!) ===
  remaining_secs             = input.series_expiry_unix > input.observed_unix_secs ? sub(input.series_expiry_unix, input.observed_unix_secs) : 0
  derived_days_to_maturity   = mul_div_down(local.remaining_secs, 1, 86400)
  effective_days_to_maturity = min(input.days_to_maturity, local.derived_days_to_maturity)
  series_unexpired           = local.remaining_secs > 0 && local.derived_days_to_maturity > 0
  maturity_valid             = local.series_unexpired && local.effective_days_to_maturity > 0
  roll_guard_passed          = local.maturity_valid && local.effective_days_to_maturity >= input.min_roll_days

  # === Strict PT & YT Quote Validation (NEVER clamps pt_price_bps=0 to 1bp, NEVER buys YT at 0!) ===
  pt_price_raw    = apply_bps_down(10000, input.pt_price_bps)
  pt_quote_valid  = input.pt_price_bps > bps(0) && input.pt_price_bps < bps(10000)
  pt_discount_bps = local.pt_quote_valid ? sub(10000, local.pt_price_raw) : 0
  yt_price_bps    = bps(local.pt_discount_bps)
  yt_price_raw    = local.pt_discount_bps
  yt_quote_valid  = local.pt_quote_valid && local.yt_price_bps > bps(0)

  # Entry gates: Pendle legs ONLY execute when unexpired, inside roll window, AND quotes are valid.
  # Any failed guard parks 100% of capital safely in liquid Aave v3 with exact integer conservation.
  pendle_entry_allowed = local.roll_guard_passed && local.pt_quote_valid
  pt_leg_active        = local.pendle_entry_allowed && local.pt_target_usdc > local.zero_usdc
  yt_leg_active        = local.pendle_entry_allowed && local.yt_quote_valid && local.yt_target_usdc > local.zero_usdc

  effective_aave_usdc  = local.pendle_entry_allowed ? local.aave_target_usdc : input.total_capital_usdc
  effective_pt_usdc    = local.pt_leg_active ? local.pt_target_usdc : local.zero_usdc
  effective_yt_usdc    = local.yt_leg_active ? local.yt_target_usdc : local.zero_usdc
  total_deployed_usdc  = add(local.effective_aave_usdc, add(local.effective_pt_usdc, local.effective_yt_usdc))
  has_deployed_capital = local.total_deployed_usdc > local.zero_usdc
  conservation_exact   = local.total_deployed_usdc == input.total_capital_usdc

  # Guarded denominators used strictly inside `valid ? ... : 0` branches (never leaks clamped values!).
  safe_pt_price_den = local.pt_quote_valid ? local.pt_price_raw : 1
  safe_yt_price_den = local.yt_quote_valid ? local.yt_price_raw : 1
  safe_days_den     = local.maturity_valid ? local.effective_days_to_maturity : 1

  # === Exact Zero-Float Pendle PT Fixed-Yield Mathematics ===
  #   pt_implied_yield_to_maturity_bps = floor(pt_discount_bps * 10_000 / pt_price_bps)
  #   fixed_implied_apr_bps            = floor(pt_implied_yield_to_maturity_bps * 365 / effective_days) [linear APR]
  #   pt_compounded_roll_apy_bps       = discrete `(1 + ytm)^n - 1` over `n = floor(365 / effective_days)` full rolls
  pt_implied_yield_to_maturity_bps = local.pt_quote_valid ? mul_div_down(local.pt_discount_bps, 10000, local.safe_pt_price_den) : 0
  fixed_implied_apr_bps            = local.pt_quote_valid && local.maturity_valid ? mul_div_down(local.pt_implied_yield_to_maturity_bps, 365, local.safe_days_den) : 0
  roll_periods_per_year            = local.maturity_valid ? mul_div_down(365, 1, local.safe_days_den) : 0
  per_roll_nominal_apr_bps         = mul_div_down(local.pt_implied_yield_to_maturity_bps, local.roll_periods_per_year, 1)
  pt_compounded_roll_apy_bps       = local.pt_quote_valid && local.roll_periods_per_year > 0 ? compound_apy_bps(
    max(local.effective_pt_usdc, units("1", asset.usdc_arb)),
    min(local.per_roll_nominal_apr_bps, 100000),
    bps(0),
    local.zero_usdc,
    local.roll_periods_per_year
  ) : 0

  # Exact locked PT redemption face value and fixed USDC profit held to maturity (0 when PT inactive!).
  pt_face_value_at_maturity_usdc = local.pt_leg_active ? mul_div_down(local.effective_pt_usdc, 10000, local.safe_pt_price_den) : local.zero_usdc
  pt_locked_profit_usdc          = local.pt_leg_active && local.pt_face_value_at_maturity_usdc >= local.effective_pt_usdc ? sub(local.pt_face_value_at_maturity_usdc, local.effective_pt_usdc) : local.zero_usdc

  # === Optional YT Yield-Leverage Economics (Strictly Gated on `yt_quote_valid && yt_leg_active`) ===
  # `1 SY = 1 PT + 1 YT`, so YT trades at `yt_price_bps = 10000 - pt_price_bps` and expires to 0.
  underlying_rate_raw             = apply_bps_down(10000, input.expected_underlying_apy_bps)
  yt_implied_leverage_x100        = local.yt_quote_valid ? mul_div_down(10000, 100, local.safe_yt_price_den) : 0
  yt_breakeven_underlying_apr_bps = local.yt_quote_valid && local.maturity_valid ? mul_div_up(local.yt_price_raw, 365, local.safe_days_den) : 0
  yt_notional_controlled_usdc     = local.yt_leg_active ? mul_div_down(local.effective_yt_usdc, 10000, local.safe_yt_price_den) : local.zero_usdc
  yt_expected_payout_usdc         = local.yt_leg_active ? mul_div_down(apply_bps_down(local.yt_notional_controlled_usdc, input.expected_underlying_apy_bps), local.effective_days_to_maturity, 365) : local.zero_usdc
  yt_expected_net_profit_usdc     = local.yt_leg_active && local.yt_expected_payout_usdc > local.effective_yt_usdc ? sub(local.yt_expected_payout_usdc, local.effective_yt_usdc) : local.zero_usdc
  yt_expected_net_loss_usdc       = local.yt_leg_active && local.effective_yt_usdc > local.yt_expected_payout_usdc ? sub(local.effective_yt_usdc, local.yt_expected_payout_usdc) : local.zero_usdc

  yt_gross_return_on_notional_bps = local.yt_quote_valid && local.maturity_valid ? mul_div_down(local.underlying_rate_raw, local.effective_days_to_maturity, 365) : 0
  yt_holding_net_gain_bps         = local.yt_quote_valid && local.yt_gross_return_on_notional_bps > local.yt_price_raw ? mul_div_down(sub(local.yt_gross_return_on_notional_bps, local.yt_price_raw), 10000, local.safe_yt_price_den) : 0
  yt_holding_net_loss_bps         = local.yt_quote_valid && local.yt_price_raw > local.yt_gross_return_on_notional_bps ? mul_div_up(sub(local.yt_price_raw, local.yt_gross_return_on_notional_bps), 10000, local.safe_yt_price_den) : 0
  yt_annualized_net_gain_apr_bps  = local.yt_leg_active ? mul_div_down(local.yt_holding_net_gain_bps, 365, local.safe_days_den) : 0
  yt_annualized_net_loss_apr_bps  = local.yt_leg_active ? mul_div_up(local.yt_holding_net_loss_bps, 365, local.safe_days_den) : 0

  # === Actual-Deployed-Amount Weighted Blended Returns (NEVER Clips Negative Returns to 0!) ===
  # Exact U512 deployed sleeve shares (`floor(sleeve_usdc * 10000 / total_deployed_usdc)`):
  # guaranteed 0 when total_deployed_usdc == 0 or sleeve == 0.
  aave_deployed_weight_bps = local.has_deployed_capital ? compound_apy_bps(local.total_deployed_usdc, 10000, bps(0), sub(local.total_deployed_usdc, local.effective_aave_usdc), 1) : 0
  pt_deployed_weight_bps   = local.has_deployed_capital ? compound_apy_bps(local.total_deployed_usdc, 10000, bps(0), sub(local.total_deployed_usdc, local.effective_pt_usdc), 1) : 0
  yt_deployed_weight_bps   = local.has_deployed_capital ? compound_apy_bps(local.total_deployed_usdc, 10000, bps(0), sub(local.total_deployed_usdc, local.effective_yt_usdc), 1) : 0

  aave_apr_raw                = apply_bps_down(10000, input.aave_supply_apr_bps)
  fixed_core_weighted_x10k    = add(local.aave_deployed_weight_bps * local.aave_apr_raw, local.pt_deployed_weight_bps * local.fixed_implied_apr_bps)
  blended_fixed_floor_apr_bps = local.has_deployed_capital ? mul_div_down(local.fixed_core_weighted_x10k, 1, 10000) : 0

  blended_gross_gain_x10k = add(local.fixed_core_weighted_x10k, local.yt_deployed_weight_bps * local.yt_annualized_net_gain_apr_bps)
  blended_loss_drag_x10k  = local.yt_deployed_weight_bps * local.yt_annualized_net_loss_apr_bps

  blended_is_net_negative = local.has_deployed_capital && local.blended_loss_drag_x10k > local.blended_gross_gain_x10k
  blended_net_gain_bps    = local.has_deployed_capital && local.blended_gross_gain_x10k > local.blended_loss_drag_x10k ? mul_div_down(sub(local.blended_gross_gain_x10k, local.blended_loss_drag_x10k), 1, 10000) : 0
  blended_net_loss_bps    = local.blended_is_net_negative ? mul_div_up(sub(local.blended_loss_drag_x10k, local.blended_gross_gain_x10k), 1, 10000) : 0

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
    pt_asset      = asset.pendle_pt_susdai
    base_currency = asset.usdc_arb
  }
}

position "pendle_yt_sleeve" {
  parent           = position.arb_usdc_root
  chain            = "arbitrum"
  protocol         = "pendle_v4"
  receipt_standard = "erc20"
  receipt_asset    = asset.pendle_yt_susdai
  base_currency    = asset.usdc_arb
  layer_kind       = "yield_tokenization_yt"
}

# === Execution Actions (Unconditional Liquid Reserve + Expiry/Quote-Gated Pendle Legs) ===

deposit "supply_aave_arb_reserve" {
  when     = local.effective_aave_usdc > local.zero_usdc
  position = position.aave_arb_reserve.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = local.effective_aave_usdc
}

deposit "enter_pendle_pt_fixed" {
  when     = local.pt_leg_active
  position = position.pendle_pt_fixed.pt.pt
  chain    = "arbitrum"
  protocol = "pendle_v4"
  asset    = asset.usdc_arb
  amount   = local.effective_pt_usdc
}

deposit "enter_pendle_yt_optional" {
  when     = local.yt_leg_active
  position = position.pendle_yt_sleeve
  chain    = "arbitrum"
  protocol = "pendle_v4"
  asset    = asset.usdc_arb
  amount   = local.effective_yt_usdc
}

# === Evaluated Expiry, Quote Validation, Fixed APR/APY & Signed Blended Return Outputs ===

output "total_capital_usdc" {
  value       = input.total_capital_usdc
  description = "Total input Arbitrum USDC capital"
}

output "remaining_secs" {
  value       = local.remaining_secs
  description = "Seconds remaining until on-chain PT-sUSDai-25FEB2027 expiry (`max(series_expiry_unix - observed_unix_secs, 0)`)"
}

output "derived_days_to_maturity" {
  value       = local.derived_days_to_maturity
  description = "Whole calendar days remaining derived from `series_expiry_unix - observed_unix_secs`"
}

output "effective_days_to_maturity" {
  value       = local.effective_days_to_maturity
  description = "Effective remaining days (`min(days_to_maturity, derived_days_to_maturity)`)"
}

output "series_unexpired" {
  value       = local.series_unexpired
  description = "Whether the pinned Pendle series is strictly unexpired at `observed_unix_secs`"
}

output "pt_quote_valid" {
  value       = local.pt_quote_valid
  description = "Whether `pt_price_bps` satisfies strict discount quote bounds (`0 < pt_price_bps < 10000`)"
}

output "yt_quote_valid" {
  value       = local.yt_quote_valid
  description = "Whether `yt_price_bps = 10000 - pt_price_bps` is strictly positive (`yt_price_bps > 0`)"
}

output "roll_guard_passed" {
  value       = local.roll_guard_passed
  description = "Whether `effective_days_to_maturity > 0 && effective_days_to_maturity >= min_roll_days`"
}

output "pendle_entry_allowed" {
  value       = local.pendle_entry_allowed
  description = "Whether maturity, roll guard, and PT/YT quote validation all cleared Pendle entry"
}

output "effective_aave_usdc" {
  value       = local.effective_aave_usdc
  description = "USDC deployed to Aave v3 Arbitrum liquid reserve (absorbs 100% if Pendle entry is deferred)"
}

output "effective_pt_usdc" {
  value       = local.effective_pt_usdc
  description = "USDC deployed to Pendle PT-sUSDai-25FEB2027 fixed-yield leg (0 when deferred or quote invalid)"
}

output "effective_yt_usdc" {
  value       = local.effective_yt_usdc
  description = "USDC deployed to optional Pendle YT-sUSDai-25FEB2027 sleeve (0 when `pendle_yt_bps = 0`, deferred, or quote invalid)"
}

output "allocation_sum_usdc" {
  value       = local.total_deployed_usdc
  description = "Exact integer sum across Aave v3 + Pendle PT + Pendle YT (strictly equal to `total_capital_usdc`)"
}

output "conservation_exact" {
  value       = local.conservation_exact
  description = "Exact conservation proof (`allocation_sum_usdc == total_capital_usdc`)"
}

output "pt_discount_bps" {
  value       = local.pt_discount_bps
  description = "Pendle PT discount below par redemption value in basis points (0 when quote invalid)"
}

output "yt_price_bps" {
  value       = local.yt_price_bps
  description = "Implied YT price in basis points (`10000 - pt_price_bps`, 0 when PT quote invalid)"
}

output "pt_implied_yield_to_maturity_bps" {
  value       = local.pt_implied_yield_to_maturity_bps
  description = "Exact holding-period fixed yield to maturity in bps (`floor(discount * 10000 / pt_price)`, 0 when quote invalid)"
}

output "fixed_implied_apr_bps" {
  value       = local.fixed_implied_apr_bps
  description = "Linear simple annualized fixed APR (bps) scaled by `365 / effective_days_to_maturity` (honestly labeled APR, not APY)"
}

output "roll_periods_per_year" {
  value       = local.roll_periods_per_year
  description = "Complete maturity roll periods per 365-day year (`floor(365 / effective_days_to_maturity)`)"
}

output "pt_compounded_roll_apy_bps" {
  value       = local.pt_compounded_roll_apy_bps
  description = "Discrete per-roll compounded return `(1 + ytm)^roll_periods_per_year - 1` (bps) over complete rolls"
}

output "pt_face_value_at_maturity_usdc" {
  value       = local.pt_face_value_at_maturity_usdc
  description = "Guaranteed USD maturity face value of the active Pendle PT leg (0 when PT inactive or quote invalid)"
}

output "pt_locked_profit_usdc" {
  value       = local.pt_locked_profit_usdc
  description = "Locked fixed profit accrued by the active Pendle PT leg over `effective_days_to_maturity`"
}

output "yt_implied_leverage_x100" {
  value       = local.yt_implied_leverage_x100
  description = "Implied YT yield leverage multiple scaled by 100 (e.g., 4629 = 46.29x; 0 when quote invalid)"
}

output "yt_breakeven_underlying_apr_bps" {
  value       = local.yt_breakeven_underlying_apr_bps
  description = "Minimum realized underlying APR (bps) required for YT payout to recover YT purchase cost"
}

output "yt_expected_payout_usdc" {
  value       = local.yt_expected_payout_usdc
  description = "Expected floating yield payout from the active YT leg over `effective_days_to_maturity`"
}

output "yt_expected_net_profit_usdc" {
  value       = local.yt_expected_net_profit_usdc
  description = "Expected net profit above YT cost (`max(yt_expected_payout - effective_yt_usdc, 0)`)"
}

output "yt_expected_net_loss_usdc" {
  value       = local.yt_expected_net_loss_usdc
  description = "Expected net loss below YT cost (`max(effective_yt_usdc - yt_expected_payout, 0)`)"
}

output "aave_projected_annual_yield_usdc" {
  value       = local.aave_projected_annual_yield_usdc
  description = "Projected 1-year USDC interest from the active Aave v3 Arbitrum reserve"
}

output "blended_fixed_floor_apr_bps" {
  value       = local.blended_fixed_floor_apr_bps
  description = "Actual-deployed-weighted annualized APR contribution (bps) from Aave v3 + Pendle PT fixed core alone"
}

output "blended_is_net_negative" {
  value       = local.blended_is_net_negative
  description = "Whether annualized YT loss drag exceeds fixed-core + YT gains across actual deployed amounts"
}

output "blended_net_gain_bps" {
  value       = local.blended_net_gain_bps
  description = "Actual-deployed-weighted positive blended annualized return (bps; 0 when net negative or 0 deployed)"
}

output "blended_net_loss_bps" {
  value       = local.blended_net_loss_bps
  description = "Actual-deployed-weighted negative blended annualized return magnitude (bps; explicitly reported, never silently clipped)"
}

# Example 09 — Arbitrum One Pendle Fixed-Yield Barbell & Maturity Roll Guard
#
# Real-world Arbitrum One fixed-yield barbell combining Aave v3 liquid lending with a live,
# unexpired Pendle v4/v6 Principal Token (PT) fixed-rate leg + optional Yield Token (YT) sleeve:
#   1. Live Arbitrum Pendle market verified on-chain at blocks `529306097` & `529317166` (2026-12-02 UTC):
#        - Market: `0xf86119a39f8654f38aCBbD5488Bd83F3f51983c8` (`isExpired() == false`)
#        - SY:     `0x30Ccf4Bbee313fCD19F3e295b3ba2920A24e2f62` (`SY-sUSDai`, 18 dec,
#                  `yieldToken() == 0x0B2b2B2076d95dda7817e785989fE353fe955ef9` [`sUSDai`],
#                  `assetInfo() == (TOKEN, 0x0A1a1A107E45b7Ced86833863f482BC5f4ed82EF, 18)` [`USDai`])
#        - PT:     `0xE9d07C2A3588b9a25Edd55664BE44eCfe5F92fce` (`PT-sUSDai-25FEB2027`, 18 decimals)
#        - YT:     `0x9Adc5Ff64705cCEDF6ba61cDaC124a720C0FF902` (`YT-sUSDai-25FEB2027`, 18 decimals)
#        - Immutable Expiry: `1803513600` (2027-02-25 00:00:00 UTC) -> `84` full days remaining from
#          Arbitrum block `529306097` (`1796172725`, 2026-12-02 00:52:05 UTC)
#        - Live Pendle PY Oracle (`0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2`) 900s TWAP:
#          `getPtToAssetRate = 0.978410` -> `pt_price_bps = bps(9784)` (`yt_price_bps = bps(216)`)
#      Note: Pendle Router V4 enters `SY-sUSDai` / `PT-sUSDai` / `YT-sUSDai` directly from Arbitrum
#      Native USDC via its built-in aggregator swap (`swapTokenToPt` / `swapTokenToYt`). At maturity,
#      `PT-sUSDai-25FEB2027` redeems 1:1 into `SY`/`USDai` (`0x0A1a...82EF`), NOT directly into USDC;
#      USDC maturity value is projected explicitly via `input.usdai_to_usdc_bps`.
#   2. Splits Arbitrum Native USDC capital into Aave v3 liquid reserve (`aArbUSDCn`, default 40%),
#      Pendle fixed-yield PT (`PT-sUSDai-25FEB2027`, default 55%, absorbing 0..1 micro-USDC
#      remainder), and optional YT floating-yield sleeve (`YT-sUSDai-25FEB2027`, default 5%)
#   3. Pins on-chain `series_expiry_unix = 1803513600` as an IMMUTABLE local constant (no overridable
#      expiry or conflicting `days_to_maturity` input!) and derives `remaining_secs` / `remaining_days`
#      strictly from `series_expiry_unix - observed_unix_secs`, requiring `remaining_days > 0`,
#      `remaining_days >= min_roll_days`, `pt_price_bps > 0 && pt_price_bps < 10000`, and
#      `yt_price_bps > 0` before emitting any Pendle leg (zero clamped-1bp fabrication, zero
#      0-price YT purchases, zero expired-series entries). When deferred, 100% parks in Aave v3.
#   4. Reports full-precision `fixed_implied_apr_bps` (`floor(discount * 365 * 10000 / (pt_price * days))`
#      with zero premature integer rounding -> exact `959 bps` at default), uncapped exact discrete
#      `pt_compounded_roll_apy_bps` over `floor(365 / remaining_days)` complete rolls with explicit
#      `pt_roll_apy_overflow` / `pt_roll_apy_representable` flags (zero silent nominal cap!), and
#      honest simple-APR-basis `blended_portfolio_apr_bps` / `blended_portfolio_loss_apr_bps` weighted
#      strictly by **actual deployed amounts** (never mixing APR/APY or silently clipping losses).
#
# CLI walkthrough:
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var observed_unix_secs=1802217600 --var min_roll_days=30
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var observed_unix_secs=1803513600
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var pt_price_bps=5000 --var observed_unix_secs=1800921600
#   hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl --var usdai_to_usdc_bps=9900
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

# Live, unexpired Arbitrum One Pendle SY underlying (`SY.assetInfo()`) & PT/YT tokens verified on-chain:
#   Market: 0xf86119a39f8654f38aCBbD5488Bd83F3f51983c8 (isExpired() == false, expiry() == 1803513600)
#   SY:     0x30Ccf4Bbee313fCD19F3e295b3ba2920A24e2f62 (SY-sUSDai, 18 decimals)
#   SY.assetInfo(): (TOKEN, 0x0A1a1A107E45b7Ced86833863f482BC5f4ed82EF, 18) -> USDai (verified block 529317166)
asset "usdai_arb" {
  chain    = "arbitrum"
  address  = "0x0A1a1A107E45b7Ced86833863f482BC5f4ed82EF"
  decimals = 18
  symbol   = "USDai"
}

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
  description = "Observed Pendle PT price per 1.0000 USDai maturity face value in bps (live PY oracle 9784 = 0.9784 USDai; strictly requires 0 < pt_price_bps < 10000)"
}

input "usdai_to_usdc_bps" {
  type        = "bps"
  default     = bps(10000)
  description = "Explicit USDai-to-USDC redemption/peg conversion rate in bps at maturity (10000 = 1.0000 USDC per USDai; PT redeems 1:1 into SY/USDai, not directly into USDC)"
}

input "observed_unix_secs" {
  type        = "uint256"
  default     = 1796172725
  description = "Observation UNIX timestamp (Arbitrum block 529306097 = 2026-12-02 00:52:05 UTC -> 84 full days to pinned on-chain expiry 1803513600)"
}

input "min_roll_days" {
  type        = "uint256"
  default     = 30
  description = "Minimum remaining calendar days to maturity required to enter this rung rather than rolling (remaining days must also be > 0)"
}

input "aave_supply_apr_bps" {
  type        = "bps"
  default     = bps(460)
  description = "Observed Aave v3 Arbitrum USDC simple supply APR in basis points (460 = 4.60%)"
}

input "expected_underlying_apy_bps" {
  type        = "bps"
  default     = bps(1350)
  description = "Expected floating underlying sUSDai simple annualized yield rate (bps, evaluated linearly over remaining_days / 365) for optional YT sleeve payout"
}

locals {
  zero_usdc  = units("0", asset.usdc_arb)
  zero_usdai = units("0", asset.usdai_arb)

  # Immutable on-chain verified PT-sUSDai-25FEB2027 expiry() timestamp (2027-02-25 00:00:00 UTC).
  # Pinned in `locals` (NOT an overridable input!) so no operator `--var` can forge a future expiry
  # or desync quoted APR from the actual on-chain maturity timestamp.
  series_expiry_unix = 1803513600

  # Guard weight bounds so `aave_reserve_bps + effective_yt_bps <= 10_000` for any `--var` override.
  aave_weight_raw     = apply_bps_down(10000, input.aave_reserve_bps)
  requested_yt_raw    = apply_bps_down(10000, input.pendle_yt_bps)
  effective_yt_weight = min(local.requested_yt_raw, sub(10000, local.aave_weight_raw))
  effective_pt_weight = sub(10000, add(local.aave_weight_raw, local.effective_yt_weight))

  # Target barbell allocations with exact integer conservation (PT absorbs 0..1 micro-USDC remainder).
  aave_target_usdc = apply_bps_down(input.total_capital_usdc, input.aave_reserve_bps)
  yt_target_usdc   = apply_bps_down(input.total_capital_usdc, bps(local.effective_yt_weight))
  pt_target_usdc   = sub(input.total_capital_usdc, add(local.aave_target_usdc, local.yt_target_usdc))

  # === Strict Expiry & Maturity Derivation (Pinned On-Chain Expiry Only — Zero Override Drift!) ===
  remaining_secs    = local.series_expiry_unix > input.observed_unix_secs ? sub(local.series_expiry_unix, input.observed_unix_secs) : 0
  remaining_days    = mul_div_down(local.remaining_secs, 1, 86400)
  series_unexpired  = local.remaining_secs > 0 && local.remaining_days > 0
  maturity_valid    = local.series_unexpired
  roll_guard_passed = local.maturity_valid && local.remaining_days >= input.min_roll_days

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
  safe_days_den     = local.maturity_valid ? local.remaining_days : 1

  # === Exact Zero-Float Pendle PT Fixed-Yield Mathematics (Zero Premature Rounding, Zero Silent Cap!) ===
  #   pt_implied_yield_to_maturity_bps = floor(pt_discount_bps * 10_000 / pt_price_bps)
  #   fixed_implied_apr_bps            = floor(pt_discount_bps * 365 * 10_000 / (pt_price_bps * remaining_days))
  #   pt_compounded_roll_apy_bps       = exact WAD `(10_000 / pt_price_bps)^n - 1` over `n = floor(365 / remaining_days)`
  #                                      via overflow-checked 9-bit binary exponentiation (covers n <= 365).
  pt_implied_yield_to_maturity_bps = local.pt_quote_valid ? mul_div_down(local.pt_discount_bps, 10000, local.safe_pt_price_den) : 0
  fixed_implied_apr_bps            = local.pt_quote_valid && local.maturity_valid ? mul_div_down(local.pt_discount_bps * 365, 10000, local.safe_pt_price_den * local.safe_days_den) : 0
  roll_periods_per_year            = local.maturity_valid ? mul_div_down(365, 1, local.safe_days_den) : 0

  # Exact 9-bit binary WAD exponentiation (`WAD = 1e18`, `max_acc_wad = 1e76 < U256::MAX`) for
  # `(10000 / pt_price_bps)^roll_periods_per_year` with explicit `pt_roll_apy_overflow` detection
  # instead of any silent nominal cap (`pt_price_bps = 5000`, `30` days -> 12 rolls -> exact `40950000` bps).
  wad         = 1000000000000000000
  bps_to_wad  = 100000000000000
  max_acc_wad = raw("10000000000000000000000000000000000000000000000000000000000000000000000000000")
  roll_n      = local.pt_quote_valid && local.maturity_valid ? local.roll_periods_per_year : 0
  roll_active = local.roll_n > 0

  p0     = local.roll_active ? mul_div_down(10000, local.wad, local.safe_pt_price_den) : local.wad
  acc0   = local.wad
  ok0    = local.roll_active
  b0     = (local.roll_n % 2) == 1
  m0_ok  = local.ok0 && (!local.b0 || local.acc0 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p0, 1)))
  acc1   = local.m0_ok ? (local.b0 ? mul_div_down(local.acc0, local.p0, local.wad) : local.acc0) : local.wad
  need_1 = local.roll_n >= 2
  ok1    = local.m0_ok && (!local.need_1 || local.p0 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p0, 1)))
  p1     = local.ok1 && local.need_1 ? mul_div_down(local.p0, local.p0, local.wad) : local.wad

  b1     = ((local.roll_n / 2) % 2) == 1
  m1_ok  = local.ok1 && (!local.b1 || local.acc1 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p1, 1)))
  acc2   = local.m1_ok ? (local.b1 ? mul_div_down(local.acc1, local.p1, local.wad) : local.acc1) : local.wad
  need_2 = local.roll_n >= 4
  ok2    = local.m1_ok && (!local.need_2 || local.p1 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p1, 1)))
  p2     = local.ok2 && local.need_2 ? mul_div_down(local.p1, local.p1, local.wad) : local.wad

  b2     = ((local.roll_n / 4) % 2) == 1
  m2_ok  = local.ok2 && (!local.b2 || local.acc2 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p2, 1)))
  acc3   = local.m2_ok ? (local.b2 ? mul_div_down(local.acc2, local.p2, local.wad) : local.acc2) : local.wad
  need_3 = local.roll_n >= 8
  ok3    = local.m2_ok && (!local.need_3 || local.p2 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p2, 1)))
  p3     = local.ok3 && local.need_3 ? mul_div_down(local.p2, local.p2, local.wad) : local.wad

  b3     = ((local.roll_n / 8) % 2) == 1
  m3_ok  = local.ok3 && (!local.b3 || local.acc3 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p3, 1)))
  acc4   = local.m3_ok ? (local.b3 ? mul_div_down(local.acc3, local.p3, local.wad) : local.acc3) : local.wad
  need_4 = local.roll_n >= 16
  ok4    = local.m3_ok && (!local.need_4 || local.p3 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p3, 1)))
  p4     = local.ok4 && local.need_4 ? mul_div_down(local.p3, local.p3, local.wad) : local.wad

  b4     = ((local.roll_n / 16) % 2) == 1
  m4_ok  = local.ok4 && (!local.b4 || local.acc4 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p4, 1)))
  acc5   = local.m4_ok ? (local.b4 ? mul_div_down(local.acc4, local.p4, local.wad) : local.acc4) : local.wad
  need_5 = local.roll_n >= 32
  ok5    = local.m4_ok && (!local.need_5 || local.p4 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p4, 1)))
  p5     = local.ok5 && local.need_5 ? mul_div_down(local.p4, local.p4, local.wad) : local.wad

  b5     = ((local.roll_n / 32) % 2) == 1
  m5_ok  = local.ok5 && (!local.b5 || local.acc5 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p5, 1)))
  acc6   = local.m5_ok ? (local.b5 ? mul_div_down(local.acc5, local.p5, local.wad) : local.acc5) : local.wad
  need_6 = local.roll_n >= 64
  ok6    = local.m5_ok && (!local.need_6 || local.p5 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p5, 1)))
  p6     = local.ok6 && local.need_6 ? mul_div_down(local.p5, local.p5, local.wad) : local.wad

  b6     = ((local.roll_n / 64) % 2) == 1
  m6_ok  = local.ok6 && (!local.b6 || local.acc6 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p6, 1)))
  acc7   = local.m6_ok ? (local.b6 ? mul_div_down(local.acc6, local.p6, local.wad) : local.acc6) : local.wad
  need_7 = local.roll_n >= 128
  ok7    = local.m6_ok && (!local.need_7 || local.p6 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p6, 1)))
  p7     = local.ok7 && local.need_7 ? mul_div_down(local.p6, local.p6, local.wad) : local.wad

  b7     = ((local.roll_n / 128) % 2) == 1
  m7_ok  = local.ok7 && (!local.b7 || local.acc7 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p7, 1)))
  acc8   = local.m7_ok ? (local.b7 ? mul_div_down(local.acc7, local.p7, local.wad) : local.acc7) : local.wad
  need_8 = local.roll_n >= 256
  ok8    = local.m7_ok && (!local.need_8 || local.p7 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p7, 1)))
  p8     = local.ok8 && local.need_8 ? mul_div_down(local.p7, local.p7, local.wad) : local.wad

  b8     = ((local.roll_n / 256) % 2) == 1
  m8_ok  = local.ok8 && (!local.b8 || local.acc8 <= mul_div_down(local.max_acc_wad, local.wad, max(local.p8, 1)))
  acc9   = local.m8_ok ? (local.b8 ? mul_div_down(local.acc8, local.p8, local.wad) : local.acc8) : local.wad

  pt_roll_apy_overflow       = local.roll_active && !local.m8_ok
  pt_roll_apy_representable  = local.roll_active && local.m8_ok
  pt_compounded_roll_apy_bps = local.pt_roll_apy_representable && local.acc9 >= local.wad ? mul_div_down(sub(local.acc9, local.wad), 1, local.bps_to_wad) : 0

  # === Exact PT Maturity Redemption in SY.assetInfo() (`USDai`) + Explicit `usdai_to_usdc_bps` Valuation ===
  # Verified live on Arbitrum: `SY-sUSDai.assetInfo()` resolves to `USDai` (`0x0A1a...82EF`, 18 dec),
  # NOT `USDC`. PT redeems 1:1 into `SY`/`USDai` face value; USDC proceeds depend on `usdai_to_usdc_bps`.
  usdc_raw_pivot                   = raw("1000000000000000000000000000000")
  max_extract_usdc                 = units("1000000000000000000000000", asset.usdc_arb)
  effective_pt_usdc_raw            = local.pt_leg_active && local.effective_pt_usdc <= local.max_extract_usdc ? sub(local.usdc_raw_pivot, compound_apy_bps(raw(10000, asset.usdc_arb), local.usdc_raw_pivot, bps(0), local.effective_pt_usdc, 1)) : 0
  pt_maturity_face_value_usdai_raw = local.pt_leg_active ? mul_div_down(local.effective_pt_usdc_raw, 10000000000000000, local.safe_pt_price_den) : 0
  pt_maturity_face_value_usdai     = local.pt_leg_active ? raw(local.pt_maturity_face_value_usdai_raw, asset.usdai_arb) : local.zero_usdai
  pt_maturity_face_par_usdc        = local.pt_leg_active ? mul_div_down(local.effective_pt_usdc, 10000, local.safe_pt_price_den) : local.zero_usdc
  pt_maturity_projected_usdc       = local.pt_leg_active ? apply_bps_down(local.pt_maturity_face_par_usdc, input.usdai_to_usdc_bps) : local.zero_usdc
  pt_projected_profit_usdc         = local.pt_leg_active && local.pt_maturity_projected_usdc > local.effective_pt_usdc ? sub(local.pt_maturity_projected_usdc, local.effective_pt_usdc) : local.zero_usdc
  pt_projected_peg_loss_usdc       = local.pt_leg_active && local.effective_pt_usdc > local.pt_maturity_projected_usdc ? sub(local.effective_pt_usdc, local.pt_maturity_projected_usdc) : local.zero_usdc

  # === Optional YT Yield-Leverage Economics (Strictly Gated on `yt_quote_valid && yt_leg_active`) ===
  # `1 SY = 1 PT + 1 YT`, so YT trades at `yt_price_bps = 10000 - pt_price_bps` and expires to 0.
  underlying_rate_raw             = apply_bps_down(10000, input.expected_underlying_apy_bps)
  yt_implied_leverage_x100        = local.yt_quote_valid ? mul_div_down(10000, 100, local.safe_yt_price_den) : 0
  yt_breakeven_underlying_apr_bps = local.yt_quote_valid && local.maturity_valid ? mul_div_up(local.yt_price_raw, 365, local.safe_days_den) : 0
  yt_notional_controlled_usdc     = local.yt_leg_active ? mul_div_down(local.effective_yt_usdc, 10000, local.safe_yt_price_den) : local.zero_usdc
  yt_expected_payout_usdc         = local.yt_leg_active ? mul_div_down(apply_bps_down(local.yt_notional_controlled_usdc, input.expected_underlying_apy_bps), local.remaining_days, 365) : local.zero_usdc
  yt_expected_net_profit_usdc     = local.yt_leg_active && local.yt_expected_payout_usdc > local.effective_yt_usdc ? sub(local.yt_expected_payout_usdc, local.effective_yt_usdc) : local.zero_usdc
  yt_expected_net_loss_usdc       = local.yt_leg_active && local.effective_yt_usdc > local.yt_expected_payout_usdc ? sub(local.effective_yt_usdc, local.yt_expected_payout_usdc) : local.zero_usdc

  yt_gross_return_on_notional_bps = local.yt_quote_valid && local.maturity_valid ? mul_div_down(local.underlying_rate_raw, local.remaining_days, 365) : 0
  yt_holding_net_gain_bps         = local.yt_quote_valid && local.yt_gross_return_on_notional_bps > local.yt_price_raw ? mul_div_down(sub(local.yt_gross_return_on_notional_bps, local.yt_price_raw), 10000, local.safe_yt_price_den) : 0
  yt_holding_net_loss_bps         = local.yt_quote_valid && local.yt_price_raw > local.yt_gross_return_on_notional_bps ? mul_div_up(sub(local.yt_price_raw, local.yt_gross_return_on_notional_bps), 10000, local.safe_yt_price_den) : 0
  yt_annualized_net_gain_apr_bps  = local.yt_leg_active && local.yt_gross_return_on_notional_bps > local.yt_price_raw ? mul_div_down(sub(local.yt_gross_return_on_notional_bps, local.yt_price_raw) * 365, 10000, local.safe_yt_price_den * local.safe_days_den) : 0
  yt_annualized_net_loss_apr_bps  = local.yt_leg_active && local.yt_price_raw > local.yt_gross_return_on_notional_bps ? mul_div_up(sub(local.yt_price_raw, local.yt_gross_return_on_notional_bps) * 365, 10000, local.safe_yt_price_den * local.safe_days_den) : 0

  # === Actual-Deployed-Amount Weighted Blended Simple APR (Same Simple-APR Basis Across All Sleeves!) ===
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

  blended_is_net_negative        = local.has_deployed_capital && local.blended_loss_drag_x10k > local.blended_gross_gain_x10k
  blended_portfolio_apr_bps      = local.has_deployed_capital && local.blended_gross_gain_x10k > local.blended_loss_drag_x10k ? mul_div_down(sub(local.blended_gross_gain_x10k, local.blended_loss_drag_x10k), 1, 10000) : 0
  blended_portfolio_loss_apr_bps = local.blended_is_net_negative ? mul_div_up(sub(local.blended_loss_drag_x10k, local.blended_gross_gain_x10k), 1, 10000) : 0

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

output "series_expiry_unix" {
  value       = local.series_expiry_unix
  description = "Immutable on-chain verified PT-sUSDai-25FEB2027 expiry() UNIX timestamp (1803513600 = 2027-02-25 00:00:00 UTC)"
}

output "remaining_secs" {
  value       = local.remaining_secs
  description = "Seconds remaining until pinned on-chain PT-sUSDai-25FEB2027 expiry (`max(1803513600 - observed_unix_secs, 0)`)"
}

output "remaining_days" {
  value       = local.remaining_days
  description = "Whole calendar days remaining derived strictly from `floor((1803513600 - observed_unix_secs) / 86400)`"
}

output "series_unexpired" {
  value       = local.series_unexpired
  description = "Whether the pinned Pendle series is strictly unexpired with >= 1 full day remaining at `observed_unix_secs`"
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
  description = "Whether `remaining_days > 0 && remaining_days >= min_roll_days`"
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
  description = "Pendle PT discount below par USDai redemption value in basis points (0 when quote invalid)"
}

output "yt_price_bps" {
  value       = local.yt_price_bps
  description = "Implied YT price in basis points (`10000 - pt_price_bps`, 0 when PT quote invalid)"
}

output "pt_implied_yield_to_maturity_bps" {
  value       = local.pt_implied_yield_to_maturity_bps
  description = "Holding-period fixed yield to maturity in bps (`floor(discount * 10000 / pt_price)`, 0 when quote invalid)"
}

output "fixed_implied_apr_bps" {
  value       = local.fixed_implied_apr_bps
  description = "Full-precision linear simple annualized PT fixed APR in USDai par terms (`floor(discount * 365 * 10000 / (pt_price * remaining_days))` in bps; see `usdai_to_usdc_bps` for USDC peg conversion)"
}

output "roll_periods_per_year" {
  value       = local.roll_periods_per_year
  description = "Complete maturity roll periods per 365-day year (`floor(365 / remaining_days)`)"
}

output "pt_roll_apy_representable" {
  value       = local.pt_roll_apy_representable
  description = "Whether exact discrete roll APY `(10000 / pt_price_bps)^roll_periods_per_year - 1` computed cleanly within U256 WAD bounds"
}

output "pt_roll_apy_overflow" {
  value       = local.pt_roll_apy_overflow
  description = "Whether exact discrete roll APY overflowed U256 WAD representability (explicit flag instead of silent nominal cap)"
}

output "pt_compounded_roll_apy_bps" {
  value       = local.pt_compounded_roll_apy_bps
  description = "Uncapped exact discrete compounded APY `(10000 / pt_price_bps)^roll_periods_per_year - 1` in USDai par terms (bps; 0 if inactive or overflow; reported separately from simple APR)"
}

output "pt_maturity_face_value_usdai" {
  value       = local.pt_maturity_face_value_usdai
  description = "Exact USDai maturity face value redeemed 1:1 via SY-sUSDai (`SY.assetInfo() = USDai`, 0x0A1a...82EF, 18 dec; NOT USDC)"
}

output "pt_maturity_projected_usdc" {
  value       = local.pt_maturity_projected_usdc
  description = "Projected USDC value at maturity after converting redeemed SY/USDai via explicit `usdai_to_usdc_bps` peg/redemption rate"
}

output "pt_projected_profit_usdc" {
  value       = local.pt_projected_profit_usdc
  description = "Projected USDC profit above `effective_pt_usdc` at maturity under `usdai_to_usdc_bps` (0 if inactive or USDai depegs below entry)"
}

output "pt_projected_peg_loss_usdc" {
  value       = local.pt_projected_peg_loss_usdc
  description = "Projected USDC shortfall below `effective_pt_usdc` if `usdai_to_usdc_bps` depegs beyond the PT discount"
}

output "yt_implied_leverage_x100" {
  value       = local.yt_implied_leverage_x100
  description = "Implied YT yield leverage multiple scaled by 100 (e.g., 4629 = 46.29x; 0 when quote invalid)"
}

output "yt_breakeven_underlying_apr_bps" {
  value       = local.yt_breakeven_underlying_apr_bps
  description = "Minimum realized underlying simple APR (bps) required for YT payout to recover YT purchase cost"
}

output "yt_expected_payout_usdc" {
  value       = local.yt_expected_payout_usdc
  description = "Expected floating yield payout from the active YT leg over `remaining_days`"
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
  description = "Actual-deployed-weighted simple annualized APR contribution (bps) from Aave v3 + Pendle PT fixed core alone (at USDai/USDC par; see `usdai_to_usdc_bps` for peg sensitivity)"
}

output "blended_is_net_negative" {
  value       = local.blended_is_net_negative
  description = "Whether annualized YT loss drag exceeds fixed-core + YT gains across actual deployed amounts"
}

output "blended_portfolio_apr_bps" {
  value       = local.blended_portfolio_apr_bps
  description = "Actual-deployed-weighted positive blended simple annualized portfolio APR (bps; uniform simple-APR basis across Aave + PT + YT at USDai/USDC par; 0 when net negative)"
}

output "blended_portfolio_loss_apr_bps" {
  value       = local.blended_portfolio_loss_apr_bps
  description = "Actual-deployed-weighted negative blended simple annualized portfolio APR magnitude (bps; explicitly reported, never silently clipped)"
}

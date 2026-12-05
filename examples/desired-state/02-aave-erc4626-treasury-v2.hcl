# Example 02 (Desired-State Schema 2.0.0) — Base Multi-Provider Stablecoin Treasury (Aave v3 + ERC-4626)
#
# Intermediate declarative desired-state strategy on Base (`schema_version = "2.0.0"`):
#   - Combines two pinned v2 providers verbatim from `protocols/manifest.toml`:
#       1. `protocols/archetypes/erc4626/provider.hcl` — Moonwell Flagship USDC MetaMorpho Vault
#          (`0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca`, verified in `contracts/manifest.toml`).
#       2. `protocols/aave_v3/provider.hcl` — Aave v3 Base USDC lending reserve.
#   - Schema 2.0.0 intentionally removes v1 `input`/`var`/`output` blocks (DD-22) so every compiled
#     strategy has a pure, deterministic Stage-0 `program_digest`. Tuning parameters live in
#     `locals` and compute an exact, dust-free U256 integer conservation split:
#       - 100,000 USDC total treasury - 5,000 USDC liquid wallet reserve = 95,000 USDC deployable
#       - 65% (61,750 USDC) -> ERC-4626 vault (`apply_bps_down`)
#       - 35% (33,250 USDC) -> Aave v3 supply (`sub` absorbs any 0..1 wei rounding remainder)
#   - Enforces a strict `risk_mandate` with tight slippage/drain/TWAP caps and a no-borrow health band.

workspace "aave_erc4626_treasury_v2" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.treasury
}

account "treasury" {
  kind        = "eoa"
  address     = "0x1111111111111111111111111111111111111111"
  chains      = ["base"]
  gas_reserve = "0.01"
  reserves    = [{ asset = asset.usdc, amount = local.operating_buffer_usdc }]
}

module "aave_v3" {
  source  = "protocols/aave_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:4b89f1c52d966bbc309c54272a103c72f66bc143804acebbe3de44c786d5002d"
}

module "erc4626" {
  source  = "protocols/archetypes/erc4626/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:af9e2ec5e5f6e3c18d652272210d575990fa7d3a221c58790222f7488e22fe74"
}

asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

# Pure Stage-0 capital sizing & dust-free integer conservation (zero floating point).
locals {
  total_treasury_usdc   = units("100000", asset.usdc)
  operating_buffer_usdc = units("5000", asset.usdc)
  deployable_usdc       = sub(local.total_treasury_usdc, local.operating_buffer_usdc)

  # 65% ERC-4626 vault sleeve (floor-rounded) + 35% Aave v3 sleeve (exact remainder).
  # Invariant: `vault_target_usdc + aave_target_usdc == deployable_usdc` for EVERY budget.
  vault_weight_bps  = bps(6500)
  vault_target_usdc = apply_bps_down(local.deployable_usdc, local.vault_weight_bps)
  aave_target_usdc  = sub(local.deployable_usdc, local.vault_target_usdc)

  # Canonical Moonwell Flagship USDC MetaMorpho ERC-4626 vault on Base (`contracts/manifest.toml`).
  morpho_usdc_vault_address = "0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"
}

risk_mandate "treasury_guard" {
  chains                  = ["base"]
  protocols               = ["aave_v3", "erc4626"]
  max_slippage_bps        = bps(25)
  max_drain_bps           = bps(30)
  max_price_deviation_bps = bps(20)
  twap_window_secs        = 1800
  allow_metamorphic       = false
  mode                    = "live"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 14000
    borrow                 = false
  }
}

# Sleeve 1 (65%): ERC-4626 MetaMorpho USDC Vault (allowance-bounded `mint` on create/increase).
position "morpho_usdc_vault" {
  type   = erc4626.vault_position
  chain  = "base"
  vault  = local.morpho_usdc_vault_address
  asset  = asset.usdc
  amount = local.vault_target_usdc
}

# Sleeve 2 (35%): Aave v3 Base USDC Supply (absorbs any 0..1 wei rounding remainder).
position "aave_usdc_reserve" {
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.usdc
  amount = local.aave_target_usdc
}

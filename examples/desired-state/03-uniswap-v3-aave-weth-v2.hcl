# Example 03 (Desired-State Schema 2.0.0) — Multi-Provider Base Portfolio (WETH + Uniswap v3 + Aave v3 + ERC-4626 + Aero CL)
#
# Advanced declarative desired-state strategy on Base (`schema_version = "2.0.0"`):
#   - Pins ALL FIVE verified v2 provider modules verbatim from `protocols/manifest.toml`:
#       - Venues (3 on Base):
#           1. `protocols/weth/provider.hcl`       — `weth.wrap` (ETH -> WETH wrapping)
#           2. `protocols/uniswap_v3/provider.hcl` — `uniswap_v3.swap_router02` (`uni_v3` swaps + TWAP)
#           3. `protocols/aero/provider.hcl`       — `aero.metarouter` (`aero_cl` / `aero_v2` batched swaps)
#       - Position Resources (3 distinct archetypes across 4 portfolio sleeves):
#           1. `aero.cl_position`       — Staked WETH/USDC concentrated liquidity NFT with canonical
#                                         `pool_key`, int24 `tick_range`, and initial USDC funding
#           2. `aave_v3.supply`         — Dual lending reserves (WETH + USDC) on Aave v3 Base
#           3. `erc4626.vault_position` — Moonwell Flagship USDC MetaMorpho ERC-4626 vault
#   - Uses Stage-0 `locals` for dust-free integer USDC conservation across all 3 USDC sleeves
#     (`40% CL + 35% ERC-4626 + 25% Aave v3 == 75,000 USDC` + `5,000 USDC` wallet reserve = `80,000 USDC`).
#   - Note: `position.for_each` is currently reserved (`E1212`) in schema 2.0.0, so each sleeve is
#     declared as an explicit typed `position` block with its own stable resource address.

workspace "uniswap_v3_aave_weth_v2" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}

account "holder" {
  kind        = "eoa"
  address     = "0x1111111111111111111111111111111111111111"
  chains      = ["base"]
  gas_reserve = "0.02"
  reserves = [
    { asset = asset.usdc, amount = local.usdc_wallet_reserve },
    { asset = asset.weth, amount = local.weth_wallet_reserve },
  ]
}

module "weth" {
  source  = "protocols/weth/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:b6824a84fe4462c9317cc8c78d349a835b40a6318191c39cb08abf5bd633e50a"
}

module "uniswap_v3" {
  source  = "protocols/uniswap_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:e1564106db771243fe34f031b0da549f160de9ac728d2e487f17305fb964a638"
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

module "aero" {
  source  = "protocols/aero/provider.hcl"
  version = "1.0.0"
  sha256  = "sha256:a9b9bddb9e1136568e90f044cb7c535964c021f855292a4db840842487463500"
}

asset "weth" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
  symbol   = "WETH"
}

asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

locals {
  # USDC portfolio budget: 80,000 USDC total (5,000 wallet reserve + 75,000 deployed across 3 sleeves).
  total_usdc_budget   = units("80000", asset.usdc)
  usdc_wallet_reserve = units("5000", asset.usdc)
  deployable_usdc     = sub(local.total_usdc_budget, local.usdc_wallet_reserve)

  # Exact dust-free 40% / 35% / 25% USDC sleeve split; Aave v3 absorbs any 0..2 wei remainder.
  cl_initial_usdc   = apply_bps_down(local.deployable_usdc, bps(4000))
  vault_usdc_target = apply_bps_down(local.deployable_usdc, bps(3500))
  aave_usdc_target  = sub(local.deployable_usdc, add(local.cl_initial_usdc, local.vault_usdc_target))

  # WETH reserve budget: 0.5 WETH liquid wallet buffer + 5.0 WETH supplied on Aave v3 Base.
  weth_wallet_reserve = units("0.5", asset.weth)
  aave_weth_target    = units("5", asset.weth)

  # Concentrated liquidity tick geometry (aligned to tick_spacing = 100 on WETH/USDC pool:
  # token0 = WETH [18 dec], token1 = USDC [6 dec], so [-200000, -190000] spans ~$2,063–$5,608/ETH).
  cl_tick_spacing = 100
  cl_tick_lower   = -200000
  cl_tick_upper   = -190000

  # Canonical Moonwell Flagship USDC MetaMorpho ERC-4626 vault on Base (`contracts/manifest.toml`).
  morpho_usdc_vault_address = "0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"
}

risk_mandate "portfolio_guard" {
  chains                  = ["base"]
  protocols               = ["weth", "uniswap_v3", "aave_v3", "erc4626", "aero"]
  max_slippage_bps        = bps(35)
  max_drain_bps           = bps(75)
  max_price_deviation_bps = bps(30)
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

# Sleeve 1: Staked WETH/USDC concentrated liquidity NFT position on Aero Base (`token0 < token1`).
position "weth_usdc_cl" {
  type   = aero.cl_position
  chain  = "base"
  pool   = { token0 = asset.weth, token1 = asset.usdc, tick_spacing = local.cl_tick_spacing }
  range  = { lower = local.cl_tick_lower, upper = local.cl_tick_upper }
  staked = true
  initial = {
    asset  = asset.usdc
    amount = local.cl_initial_usdc
  }
}

# Sleeve 2: WETH lending reserve on Aave v3 Base (funded via `weth.wrap` from native ETH as needed).
position "aave_weth_reserve" {
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.weth
  amount = local.aave_weth_target
}

# Sleeve 3: USDC ERC-4626 yield vault on Base (Moonwell Flagship MetaMorpho USDC Vault).
position "morpho_usdc_vault" {
  type   = erc4626.vault_position
  chain  = "base"
  vault  = local.morpho_usdc_vault_address
  asset  = asset.usdc
  amount = local.vault_usdc_target
}

# Sleeve 4: USDC lending reserve on Aave v3 Base (absorbs exact integer split remainder).
position "aave_usdc_reserve" {
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.usdc
  amount = local.aave_usdc_target
}

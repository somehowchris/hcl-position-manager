# Example 01 (Desired-State Schema 2.0.0) — Minimal Base WETH Wrap + Aave v3 WETH Supply
#
# Beginner declarative desired-state strategy on Base (`schema_version = "2.0.0"`):
#   - Declares WHAT end state the EOA holder wants (`2.5 WETH` supplied on Aave v3 Base) plus
#     native ETH gas buffer (`0.01 ETH`) and liquid WETH wallet buffer (`0.25 WETH`).
#   - Declares ZERO imperative `wrap`, `approve`, or `deposit` steps: the engine reads live
#     onchain state at a pinned block, diffs it against this target, uses the pinned
#     `protocols/weth/provider.hcl` `wrap` venue (`weth::deposit()`) to wrap excess native ETH
#     above `gas_reserve` into WETH, approves exact deltas, and converges the Aave v3 supply.
#   - Uses synthetic EOA `0x1111111111111111111111111111111111111111` (ADR-010: zero held-out
#     addresses) and content-addressed SHA-256 provider pins verbatim from `protocols/manifest.toml`.

workspace "weth_wrap_v2" {
  schema_version = "2.0.0"
  base_currency  = asset.weth
  account        = account.holder
}

account "holder" {
  kind        = "eoa"
  address     = "0x1111111111111111111111111111111111111111"
  chains      = ["base"]
  gas_reserve = "0.01"
  reserves    = [{ asset = asset.weth, amount = "0.25" }]
}

# Pinned WETH9 provider: exposes the Base `wrap` venue (`weth::deposit()`) so the desired-state
# planner can fund WETH positions directly from native ETH while preserving `gas_reserve`.
module "weth" {
  source  = "protocols/weth/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:b6824a84fe4462c9317cc8c78d349a835b40a6318191c39cb08abf5bd633e50a"
}

# Pinned Aave v3 provider: exposes the typed `supply` resource on Base (`0xA238...d1c5`).
module "aave_v3" {
  source  = "protocols/aave_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:4b89f1c52d966bbc309c54272a103c72f66bc143804acebbe3de44c786d5002d"
}

asset "weth" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
  symbol   = "WETH"
}

# Single mandatory strategy risk mandate bounding all derived wrap, approval, and supply actions.
# Note: schema 2.0.0 has no `allow_raw_calldata` attribute — raw calldata is impossible by grammar
# because every onchain call is compiled from a verified provider ABI recipe.
risk_mandate "guard" {
  chains            = ["base"]
  protocols         = ["weth", "aave_v3"]
  max_slippage_bps  = bps(10)
  max_drain_bps     = bps(25)
  allow_metamorphic = false
  mode              = "live"
}

# Single desired WETH supply position on Base; the engine derives create/increase/decrease/destroy.
position "weth_reserve_supply" {
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.weth
  amount = units("2.5", asset.weth)
}

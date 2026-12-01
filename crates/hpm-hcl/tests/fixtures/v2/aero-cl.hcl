workspace "aero_cl_example" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}

account "holder" {
  kind    = "eoa"
  address = "0x1111111111111111111111111111111111111111"
}

module "aero" {
  source  = "protocols/aero/provider.hcl"
  version = "1.0.0"
  sha256  = "sha256:a9b9bddb9e1136568e90f044cb7c535964c021f855292a4db840842487463500"
}

module "uniswap_v3" {
  source  = "protocols/uniswap_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:e1564106db771243fe34f031b0da549f160de9ac728d2e487f17305fb964a638"
}

module "weth" {
  source  = "protocols/weth/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:b6824a84fe4462c9317cc8c78d349a835b40a6318191c39cb08abf5bd633e50a"
}

asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

asset "weth" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
  symbol   = "WETH"
}

risk_mandate "guard" {
  chains           = ["base"]
  protocols        = ["aero", "uniswap_v3", "weth"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(100)
}

position "weth_usdc_cl" {
  type   = aero.cl_position
  chain  = "base"
  pool   = { token0 = asset.weth, token1 = asset.usdc, tick_spacing = 100 }
  range  = { lower = -200000, upper = -190000 }
  staked = true
  initial = {
    asset  = asset.usdc
    amount = units("1000", asset.usdc)
  }
}

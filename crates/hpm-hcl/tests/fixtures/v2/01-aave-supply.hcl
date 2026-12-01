workspace "aave_usdc_supply" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}

account "holder" {
  kind    = "eoa"
  address = "0x1111111111111111111111111111111111111111"
}

module "aave_v3" {
  source  = "protocols/aave_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:4b89f1c52d966bbc309c54272a103c72f66bc143804acebbe3de44c786d5002d"
}

asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

risk_mandate "guard" {
  chains           = ["base"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}

position "usdc_supply" {
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.usdc
  amount = units("25000", asset.usdc)
}

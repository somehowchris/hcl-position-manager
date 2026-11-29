# Uniswap v2 Constant-Product AMM Protocol Module.
module "dex" {
  source  = "protocols/archetypes/solidly_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:83fd75c348a259a3eea4015601fd511cd9ef7cbac29764bda1bf0f80d94013d1"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

protocol "uniswap_v2" {
  display_name            = "Uniswap v2"
  version                 = "2.0.0"
  archetype               = "constant_product_amm"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "price_move_and_il"]
  depends_on              = ["weth"]
  requires_fungible_input = false

  discovery {
    factories     = ["uniswap_v2_factory_eth", "uniswap_v2_factory_base"]
    events        = ["PairCreated", "Sync", "Swap"]
    probe_kind    = "erc20_balance"
    registry_refs = ["uniswap_v2_factory_eth", "uniswap_v2_router02_eth", "uniswap_v2_router02_base"]
  }
}

contract "factory_eth" {
  chain         = "mainnet"
  address       = "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f"
  registry_ref  = "uniswap_v2_factory_eth"
  verified_hash = "0xbab145d02e7005f0d84c6c1639d39b799b0ea16df99ebbdaf5a14d9da820b4e0"
}

contract "pair_sample_eth" {
  chain         = "mainnet"
  address       = "0xB4e16d0168e52d35CaCD2c6185b44281Ec28C9Dc"
  registry_ref  = "uniswap_v2_pair_sample_eth"
  verified_hash = "0x5b83bdbcc56b2e630f2807bbadd2b0c21619108066b92a58de081261089e9ce5"
}

contract "router02_eth" {
  chain         = "mainnet"
  address       = "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D"
  registry_ref  = "uniswap_v2_router02_eth"
  verified_hash = "0xa324bc7db3d091b6f1a2d526e48a9c7039e03b3cc35f7d44b15ac7a1544c11d2"
}

contract "factory_base" {
  chain         = "base"
  address       = "0x8909Dc15e40173Ff4699343b6eB8132c65e18eC6"
  registry_ref  = "uniswap_v2_factory_base"
  verified_hash = "0xbab145d02e7005f0d84c6c1639d39b799b0ea16df99ebbdaf5a14d9da820b4e0"
}

contract "router02_base" {
  chain         = "base"
  address       = "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24"
  registry_ref  = "uniswap_v2_router02_base"
  verified_hash = "0xec2a9bc649a4a1f23eee18c570628b28c03c665cdd7ebbdb3c46a6c4007959c1"
}

template "position" {
  use "lp" {
    template = "dex.lp_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "uniswap_v2"
      lp_asset      = param.lp_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "dex.swap_exact_in"
    params = {
      chain            = param.chain
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

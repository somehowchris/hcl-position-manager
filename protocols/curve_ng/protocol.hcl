# Curve StableSwap-NG Protocol Module.
module "stableswap" {
  source  = "protocols/archetypes/stableswap_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:872a2ddd0ae375a229cafb682f2d42e5b322d6ba66370a44421e55f3ae6d610a"
}

protocol "curve_stableswap_ng" {
  display_name            = "Curve StableSwap-NG"
  version                 = "2.0.0"
  archetype               = "stableswap_ng"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false

  discovery {
    factories     = ["curve_stableswap_ng_factory_eth", "curve_stableswap_ng_factory_base"]
    events        = ["PlainPoolDeployed", "TokenExchange"]
    probe_kind    = "erc20_balance"
    registry_refs = ["curve_stableswap_ng_factory_eth", "curve_stableswap_ng_pool_sample_eth", "curve_stableswap_ng_factory_base"]
  }
}

contract "factory_eth" {
  chain         = "mainnet"
  address       = "0x6A8cbed756804B16E05E741eDaBd5cB544AE21bf"
  registry_ref  = "curve_stableswap_ng_factory_eth"
  verified_hash = "0xb78c1b32cd364260f3fa497ccc7e98c73cdc26bdae2d3635e763ee8b59a1d6fd"
}

contract "pool_sample_eth" {
  chain         = "mainnet"
  address       = "0x36DfE783603522566C046Ba1Fa403C8c6F569220"
  registry_ref  = "curve_stableswap_ng_pool_sample_eth"
  verified_hash = "0xdf74032aca21d70abab978066baad61c9c923a092e6b0b9dcadb0df9cf502cc0"
}

contract "factory_base" {
  chain         = "base"
  address       = "0xd2002373543Ce3527023C75e7518C274A51ce712"
  registry_ref  = "curve_stableswap_ng_factory_base"
  verified_hash = "0xa2360ff48b83e8eeb4a633f8f4c268a62c4f23c0d2da5b673423a2b58e7a78d2"
}

template "position" {
  use "lp" {
    template = "stableswap.stableswap_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "curve_stableswap_ng"
      lp_asset      = param.lp_asset
      base_currency = param.base_currency
    }
  }
}

template "exchange" {
  use "exec" {
    template = "stableswap.exchange"
    params = {
      chain            = param.chain
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

# Lido Liquid Staking (stETH / wstETH) Protocol Module.
module "lst" {
  source  = "protocols/archetypes/liquid_staking.hcl"
  version = "1.0.0"
  sha256  = "sha256:849a4e7b0dbe124d7c2a7c26ce4868722742dafd9f7ee1998caa1d89368142d3"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:bb7c22e7a4cc8ce432dd2c05b2f8da4d1e482da4477c5d309dd7ef43a57cc3a9"
}

protocol "lido" {
  display_name            = "Lido wstETH"
  version                 = "2.0.0"
  archetype               = "liquid_staking"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield"]
  depends_on              = ["weth"]
  requires_fungible_input = false

  discovery {
    factories     = ["lido_wsteth_eth", "lido_wsteth_base"]
    events        = ["Transfer"]
    probe_kind    = "erc20_balance"
    registry_refs = ["lido_wsteth_eth", "lido_wsteth_base"]
  }
}

contract "wsteth_eth" {
  chain         = "mainnet"
  address       = "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"
  registry_ref  = "lido_wsteth_eth"
  verified_hash = "0x630181884786c962140041cffa3acffbf39d8c93bde1a62b7b55046e57400557"
}

contract "wsteth_base" {
  chain         = "base"
  address       = "0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452"
  registry_ref  = "lido_wsteth_base"
  verified_hash = "0x93d3f113d81097295a93cbfd054d390c99a34e1525054645567aa9c8c675812e"
}

template "position" {
  use "pos" {
    template = "lst.lst_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "lido"
      lst_asset     = param.lst_asset
      base_currency = param.base_currency
    }
  }
}

template "read_exchange_rate" {
  read "steth_per_token" {
    chain = "mainnet"
    call  = wsteth_eth::stEthPerToken()
  }
}

# Pendle v4 Yield Tokenization (SY / PT / YT / Logit AMM Market) Protocol Module.
# Strictly requires fungible ERC-20 / ERC-4626 parent receipts (`requires_fungible_input = true`,
# rejecting raw ERC-721 NFTs with `E3023` while accepting `beefy_clm` ERC-20 wrapper shares).
module "yield_pt_yt" {
  source  = "protocols/archetypes/yield_pt_yt.hcl"
  version = "1.0.0"
  sha256  = "sha256:cccff22a675ea175f282de035366179cccaa28f7ec074a42a3214e87dbc23160"
}

module "beefy_clm" {
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:6b0628140f7d51b070d277e48ddca2b423385387d5df9aa68e5ad684fdfaa9d9"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

protocol "pendle_v4" {
  display_name            = "Pendle v4"
  version                 = "4.0.0"
  archetype               = "yield_tokenization_router"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "swap_fees", "incentive_emissions"]
  depends_on              = ["beefy_clm", "weth"]
  requires_fungible_input = true

  discovery {
    factories     = ["pendle_market_factory_v3_eth", "pendle_market_factory_v6_eth", "pendle_market_factory_v6_base"]
    events        = ["CreateNewMarket", "Swap", "Mint", "Burn", "RedeemRewards"]
    probe_kind    = "erc20_balance"
    registry_refs = ["pendle_market_factory_v3_eth", "pendle_market_factory_v6_base", "pendle_py_lp_oracle_eth"]
  }
}

contract "factory_v3_eth" {
  chain         = "mainnet"
  address       = "0x1A6fCc85557BC4fB7B534ed835a03EF056552D52"
  registry_ref  = "pendle_market_factory_v3_eth"
  verified_hash = "0x13c3828732271d077d043b985e3052e3793a44e5457dfe218033d3c725c6eee6"
}

contract "factory_v6_eth" {
  chain         = "mainnet"
  address       = "0x6d247b1c044fA1E22e6B04fA9F71Baf99EB29A9f"
  registry_ref  = "pendle_market_factory_v6_eth"
  verified_hash = "0x0518f4d207737618618ea11a9b67f6da3cd41df7efe9434ab260bc1955651267"
}

contract "factory_v6_base" {
  chain         = "base"
  address       = "0x81E80A50E56d10C501fF17B5Fe2F662bd9EA4590"
  registry_ref  = "pendle_market_factory_v6_base"
  verified_hash = "0x0518f4d207737618618ea11a9b67f6da3cd41df7efe9434ab260bc1955651267"
}

contract "market_sample_eth" {
  chain         = "mainnet"
  address       = "0xcDd26Eb5EB2Ce0f203a84553853667aE69Ca29Ce"
  registry_ref  = "pendle_market_v3_sample_eth"
  verified_hash = "0x5f5f0729e0969a05ef31dc990e9fd2d46faae2acec232baa89683484dbffef7f"
}

contract "sy_sample_eth" {
  chain         = "mainnet"
  address       = "0x3Ee118EFC826d30A29645eAf3b2EaaC9E8320185"
  registry_ref  = "pendle_sy_sample_eth"
  verified_hash = "0x0ab853865d8db1a46bca8e949e8d49bab5db46d8f5c2e348c0dbdfab80eb614e"
}

contract "pt_sample_eth" {
  chain         = "mainnet"
  address       = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  registry_ref  = "pendle_pt_sample_eth"
  verified_hash = "0x735dc15e16d37304d9d142d79f3bedae42186da768b677f710f2e1d7449d0f03"
}

contract "yt_sample_eth" {
  chain         = "mainnet"
  address       = "0x96512230bF0Fa4E20Cf02C3e8A7d983132cd2b9F"
  registry_ref  = "pendle_yt_sample_eth"
  verified_hash = "0x0f8e8a57a474c144882e560eb566029875fb9a044650bcd8bf2f228c89221433"
}

contract "oracle_eth" {
  chain         = "mainnet"
  address       = "0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2"
  registry_ref  = "pendle_py_lp_oracle_eth"
  verified_hash = "0x0518f4d207737618618ea11a9b67f6da3cd41df7efe9434ab260bc1955651267"
}

contract "oracle_base" {
  chain         = "base"
  address       = "0x5542be50420E88dd7D5B4a3D488FA6ED82F6DAc2"
  registry_ref  = "pendle_py_lp_oracle_base"
  verified_hash = "0x0518f4d207737618618ea11a9b67f6da3cd41df7efe9434ab260bc1955651267"
}

template "position" {
  use "pt" {
    template = "yield_pt_yt.sy_pt_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "pendle_v4"
      pt_asset      = param.pt_asset
      base_currency = param.base_currency
    }
  }
}

template "enter_pt" {
  use "enter" {
    template = "yield_pt_yt.enter_pt"
    params = {
      position         = param.position
      chain            = param.chain
      protocol         = "pendle_v4"
      sy_or_underlying = param.sy_or_underlying
      amount           = param.amount
    }
  }
}

template "exit_pt" {
  use "exit" {
    template = "yield_pt_yt.exit_pt"
    params = {
      position = param.position
      chain    = param.chain
      amount   = param.amount
    }
  }
}

template "read_market_expiry" {
  read "expiry" {
    chain = "mainnet"
    call  = market_sample_eth::expiry()
  }
}

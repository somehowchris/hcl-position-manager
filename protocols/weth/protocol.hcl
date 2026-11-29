# WETH9 / OP Stack Wrapped Ether Protocol Module.
module "erc20_wrap" {
  source  = "protocols/archetypes/erc20_wrap.hcl"
  version = "1.0.0"
  sha256  = "sha256:e76f6aedea9012d93f7e16a9150c9673581692025b1e4f3635c5b2cd953cd340"
}

protocol "weth" {
  display_name            = "WETH9"
  version                 = "9.0.0"
  archetype               = "wrapped_native"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["principal"]
  depends_on              = []
  requires_fungible_input = false

  discovery {
    factories     = ["weth_eth", "weth_base"]
    events        = ["Deposit", "Withdrawal", "Transfer"]
    probe_kind    = "erc20_balance"
    registry_refs = ["weth_eth", "weth_base"]
  }
}

contract "weth_eth" {
  chain         = "mainnet"
  address       = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  registry_ref  = "weth_eth"
  verified_hash = "0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23"
}

contract "weth_base" {
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
}

template "position" {
  use "inner" {
    template = "erc20_wrap.wrap_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "weth"
      wrapped_asset = param.wrapped_asset
      base_currency = param.base_currency
    }
  }
}

template "wrap_mainnet" {
  call "deposit_weth" {
    chain = "mainnet"
    call  = weth_eth::deposit()
  }
}

template "unwrap_mainnet" {
  call "withdraw_weth" {
    chain = "mainnet"
    call  = weth_eth::withdraw(param.amount)
  }
}

template "wrap_base" {
  call "deposit_weth" {
    chain = "base"
    call  = weth_base::deposit()
  }
}

template "unwrap_base" {
  call "withdraw_weth" {
    chain = "base"
    call  = weth_base::withdraw(param.amount)
  }
}

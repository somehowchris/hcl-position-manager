# WETH9 / OP Stack Wrapped Ether Schema 2.0.0 Provider Module (design §9.7; DD-33).
# Contracts are Mode-C verified against contracts/manifest.toml; imports nothing.

protocol "weth" {
  display_name            = "WETH9"
  version                 = "2.0.0"
  archetype               = "wrapped_native"
  chains                  = ["base", "mainnet"]
  yield_kinds             = ["principal"]
  requires_fungible_input = false
}

contract "weth_base" {
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
}

contract "weth_eth" {
  chain         = "mainnet"
  address       = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  registry_ref  = "weth_eth"
  verified_hash = "0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23"
}

deployment "weth" {
  base    = contract.weth_base
  mainnet = contract.weth_eth
}

venue "wrap" {
  chains     = ["base", "mainnet"]
  pool_kinds = []
  per_leg {
    target = deployment.weth
    call   = weth::deposit()
  }
}

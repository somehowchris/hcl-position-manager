# Uniswap v3 SwapRouter02 Schema 2.0.0 Provider Module (design §9.7; DD-33).
# Contracts are Mode-C verified against contracts/manifest.toml; imports nothing.

protocol "uniswap_v3" {
  display_name            = "Uniswap v3"
  version                 = "2.0.0"
  archetype               = "clmm_v3"
  chains                  = ["base", "mainnet"]
  yield_kinds             = ["swap_fees"]
  requires_fungible_input = false
}

contract "factory_base" {
  chain         = "base"
  address       = "0x33128a8fC17869897dcE68Ed026d694621f6FDfD"
  registry_ref  = "uniswap_v3_factory_base"
  verified_hash = "0x95707a4ac71f20181a63ef7d180e3c625be5d20fc8f6f980befa966bad568132"
}

contract "factory_eth" {
  chain         = "mainnet"
  address       = "0x1F98431c8aD98523631AE4a59f267346ea31F984"
  registry_ref  = "uniswap_v3_factory_eth"
  verified_hash = "0x4d7b8525cd5d14343fa67a732fba5b24cddba11620ca88392f4ec6c52f91fd69"
}

contract "swap_router02_base" {
  chain         = "base"
  address       = "0x2626664c2603336E57B271c5C0b26F421741e481"
  registry_ref  = "uniswap_v3_swap_router02_base"
  verified_hash = "0x38bd640f47df62b2fd5a6755a63f4976ad847dc9b946ae0d145d21d16bb124e4"
}

contract "swap_router02_eth" {
  chain         = "mainnet"
  address       = "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"
  registry_ref  = "uniswap_v3_swap_router02_eth"
  verified_hash = "0x6ec798e80f3a19de650826338677604e54d6664f44a33b53a20b22b1939f402e"
}

deployment "factory" {
  base    = contract.factory_base
  mainnet = contract.factory_eth
}

deployment "swap_router02" {
  base    = contract.swap_router02_base
  mainnet = contract.swap_router02_eth
}

interface "pool" {
  abi = "uniswap/UniswapV3Pool"
}

venue "swap_router02" {
  chains     = ["base", "mainnet"]
  pool_kinds = ["uni_v3"]

  eligibility {
    pool_registered = pool::factory() == deployment.factory
  }

  twap {
    call = pool::observe([window, 0])
    pin  = observed()
  }

  fee_cap_ppm = pool::fee()

  per_leg {
    target = deployment.swap_router02
    call = swap_router02::exactInput({
      path             = packed_path(pool::token0(), pool::token1(), pool::fee())
      recipient        = zero_address()
      amountIn         = 0
      amountOutMinimum = 0
    })
    bound "min_received" {
      by = arg("params.amountOutMinimum")
    }
    bound "deadline" {
      by = arg("deadline")
    }
  }
}

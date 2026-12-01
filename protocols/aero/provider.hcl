# Aero Post-Merger Schema 2.0.0 Provider Module (design §9.3, §9.5; DD-26, DD-33, DD-40).
# Contracts are Mode-C verified against contracts/manifest.toml; imports nothing.

protocol "aero" {
  display_name            = "Aero (aero.xyz)"
  version                 = "1.0.0"
  archetype               = "ve_dex"
  chains                  = ["base"]
  yield_kinds             = ["swap_fees", "token_emissions"]
  requires_fungible_input = false
}

contract "token" {
  chain         = "base"
  address       = "0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee"
  registry_ref  = "aero_token_base"
  verified_hash = "0x4a7a844a493b672816a8adadf8500083dd100dd25976803f3964c079a819d0b9"
}

contract "escrow" {
  chain         = "base"
  address       = "0xBF7977E1521e9a3032bf7243Ee4712f311f13915"
  registry_ref  = "aero_staking_escrow_base"
  verified_hash = "0x1474067e90b379bf030a4b67292648a6873bb2c5ce0ae1eb64b4e3b21b5be87e"
}

contract "voter" {
  chain         = "base"
  address       = "0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6"
  registry_ref  = "aero_voter_base"
  verified_hash = "0x8a5513b4047058fcc5d8b6ae28f46a1ba03d95e31855ab202fa5e4a9f2e01b1b"
}

contract "leaf_voter" {
  chain         = "base"
  address       = "0x382409fad8503FbCdbB27A4211551fa03e884078"
  registry_ref  = "aero_leaf_voter_base"
  verified_hash = "0x363145d181429cc6f7b7c55a7b332fedb5a06b44da5371acee8a94d34d140f35"
}

contract "factory_registry" {
  chain         = "base"
  address       = "0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E"
  registry_ref  = "aero_factory_registry_base"
  verified_hash = "0xcd0b88f96b36edf4d58c6b41119653e25d12bf52d1ea1cd7f636eab29cdb0bd1"
}

contract "metarouter" {
  chain         = "base"
  address       = "0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98"
  registry_ref  = "aero_metarouter_base"
  verified_hash = "0x73b6a400a151c2609fdfdb73dc282e8273c84943feb37662176e2b7ade2a70d9"
}

# Pinned in the manifest for reference; intentionally unreferenced by venues or resources
# because expected swap outputs come from local simulation (§9.3).
contract "metaquoter" {
  chain         = "base"
  address       = "0x1dDfeC5058180C207F55BB77D95AcDd0d8227868"
  registry_ref  = "aero_metaquoter_base"
  verified_hash = "0x8f9a9051a4509af163d400db3221d612d37656bb07753d71dfe78bf2016259b0"
}

contract "cl_factory" {
  chain         = "base"
  address       = "0x9CB220581b91b0C83223012FE69688b92aD07a76"
  registry_ref  = "aero_cl_factory_base"
  verified_hash = "0x6c09090837ace0aefe6bfa24a3bc772d13a9775b7e3109c9fece534a0ce053a6"
}

contract "nfpm" {
  chain         = "base"
  address       = "0x4857DB576eE0e45F10525eC59527BfD10beeC60b"
  registry_ref  = "aero_cl_nfpm_base"
  verified_hash = "0xb2d0d8278354542651e2db288b71292635d9fd7bd28784f736373da801974599"
}

contract "cl_pool_impl" {
  chain         = "base"
  address       = "0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8"
  registry_ref  = "aero_cl_pool_impl_base"
  verified_hash = "0x041172c7cbffc45627f9dd52727a0124cd6eeb2b5830ab392df54f71a6948693"
}

contract "cl_gauge_impl" {
  chain         = "base"
  address       = "0x89E91A960154b1ed6c093039a8F0725ab67D14E0"
  registry_ref  = "aero_cl_gauge_impl_base"
  verified_hash = "0xfdb516e0cf5b1c3f42789c4d7607a16e16b0ae5e73894e21e52a29c93b1ecee3"
}

contract "dynamic_fee_hook" {
  chain         = "base"
  address       = "0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434"
  registry_ref  = "aero_cl_dynamic_swap_fee_hook_base"
  verified_hash = "0x198b45ce022f423a9852526890d236531333e97861078501357e1c72f0eeecbd"
}

interface "erc20" {
  abi = "standards/ERC20"
}

interface "cl_pool" {
  abi = "aero-cl/ICLPool"
}

interface "cl_gauge" {
  abi = "aero-cl/ICLGauge"
}

venue "metarouter" {
  chains     = ["base"]
  pool_kinds = ["aero_cl", "aero_v2"]

  eligibility {
    pool_registered = factory_registry::targetToFactory(pool.address) != zero_address()
  }

  twap {
    call = cl_pool::observe([window, 0])
    pin  = clone_of(contract.cl_pool_impl)
  }

  # Post-merger dynamic swap-fee hook returns (_baseFee, _feeCap, _scalingFactor, _initialFeeEnabled, _initialFee).
  fee_cap_ppm = dynamic_fee_hook::dynamicFeeConfig(pool.address)

  batch {
    target          = contract.metarouter
    selector        = "execute(bytes,bytes[],uint256)"
    forbidden_flags = 128
    payer           = "user"

    command "cl_exact_in" {
      id        = 0
      role      = "exact_in"
      pool_kind = "aero_cl"
      input     = "(address[],address,(uint8,uint256),bool,uint256,address)"
      fields    = ["pools", "token_in", "amount_spend", "payer_is_user", "min_out", "recipient"]
    }

    # V2_SWAP_EXACT_IN (0x08); command layout proven by PR-10 on Base post-merger fork.
    command "v2_exact_in" {
      id        = 8
      role      = "exact_in"
      pool_kind = "aero_v2"
      input     = "(address[],address,(uint8,uint256),bool,uint256,address)"
      fields    = ["pools", "token_in", "amount_spend", "payer_is_user", "min_out", "recipient"]
    }

    command "balance_check" {
      id     = 14
      role   = "balance_check"
      input  = "(address,address,uint256)"
      fields = ["asset", "owner", "min_balance"]
    }
  }
}

resource "cl_position" {
  identity = "bound"
  id_type  = "uint256"
  chains   = ["base"]
  absorbs  = [self.pool.token0, self.pool.token1]
  funding = {
    kind       = "clmm_pair"
    sqrt_price = read.slot0.sqrtPriceX96
    tick_lower = self.range.lower
    tick_upper = self.range.upper
  }

  schema {
    pool    = { type = "pool_key", role = "identity" }
    range   = { type = "tick_range", role = "identity" }
    staked  = { type = "flag", role = "target" }
    initial = { type = "initial", role = "target", required = false }
  }

  observe {
    read "pool_addr" {
      call = cl_factory::getPool(self.pool.token0, self.pool.token1, self.pool.tick_spacing)
    }
    read "slot0" {
      target = read.pool_addr
      pin    = clone_of(contract.cl_pool_impl)
      call   = cl_pool::slot0()
    }
    read "gauge" {
      call = factory_registry::targetToGauge(read.pool_addr)
    }
    read "owner" {
      optional = true
      call     = nfpm::ownerOf(self.id)
    }
    read "staked" {
      optional = true
      target   = read.gauge
      pin      = clone_of(contract.cl_gauge_impl)
      call     = cl_gauge::stakedContains(self.account, self.id)
    }
    read "position" {
      optional = true
      call     = nfpm::positions(self.id)
    }
    read "earned" {
      optional = true
      target   = read.gauge
      pin      = clone_of(contract.cl_gauge_impl)
      call     = cl_gauge::earned(self.account)
    }

    # Discovery (DD-40): inspect wallet-owned and gauge-staked NFTs matching pool key and range.
    read "owned" {
      owned_ids = contract.nfpm
    }
    read "staked_ids" {
      optional = true
      target   = read.gauge
      pin      = clone_of(contract.cl_gauge_impl)
      call     = cl_gauge::stakedValues(self.account)
    }
    vars {
      candidate_ids = concat(read.owned, read.staked_ids)
    }
    read "cand_pos" {
      for_each = vars.candidate_ids
      call     = nfpm::positions(each.value)
    }
    discover {
      ids = [
        for k, p in read.cand_pos : uint(k)
        if (
          p.liquidity > 0 &&
          p.token0 == self.pool.token0 &&
          p.token1 == self.pool.token1 &&
          p.tickSpacing == self.pool.tick_spacing &&
          p.tickLower == self.range.lower &&
          p.tickUpper == self.range.upper
        )
      ]
    }

    present = read.owner == self.account || read.staked
    state {
      range  = { lower = read.position.tickLower, upper = read.position.tickUpper }
      staked = read.staked
    }
  }

  import {
    owned = read.owner == self.account || read.staked
    refuse "empty" {
      when   = read.position.liquidity == 0
      reason = "the CL position has zero liquidity"
    }
  }

  action "create" {
    consumes = [
      { asset = self.pool.token0, amount = plan.amount0 },
      { asset = self.pool.token1, amount = plan.amount1 },
    ]
    approve = [
      { asset = self.pool.token0, spender = contract.nfpm, amount = plan.amount0 },
      { asset = self.pool.token1, spender = contract.nfpm, amount = plan.amount1 },
    ]
    reversibility = reversible()
    gas_hint      = 550000
    precondition "pool_exists" {
      holds  = read.pool_addr != zero_address()
      reason = "the declared CL pool does not exist in Aero CLFactory"
    }
    call "mint" {
      call = nfpm::mint({
        token0         = self.pool.token0
        token1         = self.pool.token1
        tickSpacing    = self.pool.tick_spacing
        tickLower      = self.range.lower
        tickUpper      = self.range.upper
        amount0Desired = plan.amount0
        amount1Desired = plan.amount1
        amount0Min     = min_out(plan.amount0)
        amount1Min     = min_out(plan.amount1)
        recipient      = self.account
        deadline       = plan.deadline
        sqrtPriceX96   = 0
      })
      bound "max_spent" {
        asset  = self.pool.token0
        amount = plan.amount0
        by     = arg("params.amount0Desired")
      }
      bound "max_spent" {
        asset  = self.pool.token1
        amount = plan.amount1
        by     = arg("params.amount1Desired")
      }
      bound "recipient" {
        address = self.account
        by      = arg("params.recipient")
      }
      bound "deadline" {
        at = plan.deadline
        by = arg("params.deadline")
      }
    }
    binds {
      id = erc721_minted(contract.nfpm)
    }
  }

  action "update" "staked" {
    approve = [
      { asset = contract.nfpm, spender = read.gauge, amount = self.id, standard = "erc721" },
    ]
    reversibility = reversible()
    gas_hint      = 350000
    precondition "gauge_exists" {
      holds  = read.gauge != zero_address()
      reason = "the CL pool has no active gauge on Base"
    }
    precondition "target_staked" {
      holds  = self.staked
      reason = "staking update requires target staked = true"
    }
    call "deposit" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::deposit(self.id)
    }
    verify "staked" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::stakedContains(self.account, self.id)
      equals = true
      reason = "the CL position NFT was not recorded as staked in the gauge"
    }
  }

  # Staked increase: unstake -> increaseLiquidity -> restake (DD-26); gauge.withdraw pays accrued emissions.
  action "increase" {
    consumes = [
      { asset = self.pool.token0, amount = plan.amount0 },
      { asset = self.pool.token1, amount = plan.amount1 },
    ]
    approve = [
      { asset = self.pool.token0, spender = contract.nfpm, amount = plan.amount0 },
      { asset = self.pool.token1, spender = contract.nfpm, amount = plan.amount1 },
      { asset = contract.nfpm, spender = read.gauge, amount = self.id, standard = "erc721" },
    ]
    reversibility = reversible()
    gas_hint      = 750000
    precondition "gauge_exists" {
      holds  = read.gauge != zero_address()
      reason = "the CL pool has no active gauge on Base"
    }
    call "withdraw" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::withdraw(self.id)
    }
    call "increase_liquidity" {
      call = nfpm::increaseLiquidity({
        tokenId        = self.id
        amount0Desired = plan.amount0
        amount1Desired = plan.amount1
        amount0Min     = min_out(plan.amount0)
        amount1Min     = min_out(plan.amount1)
        deadline       = plan.deadline
      })
      bound "max_spent" {
        asset  = self.pool.token0
        amount = plan.amount0
        by     = arg("params.amount0Desired")
      }
      bound "max_spent" {
        asset  = self.pool.token1
        amount = plan.amount1
        by     = arg("params.amount1Desired")
      }
      bound "deadline" {
        at = plan.deadline
        by = arg("params.deadline")
      }
    }
    call "deposit" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::deposit(self.id)
    }
    yields_discovered "emissions" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge, to = self.account }
      asset    = log.emitter
      amount   = log.value
    }
  }

  # Staked decrease: unstake -> decreaseLiquidity -> collect -> restake (DD-26); gauge.withdraw pays emissions.
  action "decrease" {
    approve = [
      { asset = contract.nfpm, spender = read.gauge, amount = self.id, standard = "erc721" },
    ]
    reversibility = reversible()
    gas_hint      = 800000
    precondition "gauge_exists" {
      holds  = read.gauge != zero_address()
      reason = "the CL pool has no active gauge on Base"
    }
    call "withdraw" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::withdraw(self.id)
    }
    call "decrease_liquidity" {
      call = nfpm::decreaseLiquidity({
        tokenId    = self.id
        liquidity  = plan.amount
        amount0Min = 0
        amount1Min = 0
        deadline   = plan.deadline
      })
      bound "deadline" {
        at = plan.deadline
        by = arg("params.deadline")
      }
    }
    call "collect" {
      call = nfpm::collect({
        tokenId    = self.id
        recipient  = self.account
        amount0Max = uint("340282366920938463463374607431768211455")
        amount1Max = uint("340282366920938463463374607431768211455")
      })
      bound "recipient" {
        address = self.account
        by      = arg("params.recipient")
      }
    }
    call "deposit" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::deposit(self.id)
    }
    yields_discovered "emissions" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge, to = self.account }
      asset    = log.emitter
      amount   = log.value
    }
  }

  action "harvest" {
    reversibility = reversible()
    gas_hint      = 250000
    precondition "staked" {
      holds  = read.staked
      reason = "only staked CL positions accrue gauge emissions"
    }
    call "claim" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::claimEmissions(self.account, self.account)
      bound "recipient" {
        address = self.account
        by      = arg("_recipient")
      }
    }
    yields_discovered "emissions" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge, to = self.account }
      asset    = log.emitter
      amount   = log.value
    }
  }

  # Destroy: unstake -> decreaseLiquidity(all) -> collect -> burn; gauge.withdraw pays accrued emissions.
  action "destroy" {
    reversibility = reversible()
    gas_hint      = 850000
    call "withdraw" {
      target = read.gauge
      pin    = clone_of(contract.cl_gauge_impl)
      call   = cl_gauge::withdraw(self.id)
    }
    call "decrease_liquidity" {
      call = nfpm::decreaseLiquidity({
        tokenId    = self.id
        liquidity  = read.position.liquidity
        amount0Min = 0
        amount1Min = 0
        deadline   = plan.deadline
      })
      bound "deadline" {
        at = plan.deadline
        by = arg("params.deadline")
      }
    }
    call "collect" {
      call = nfpm::collect({
        tokenId    = self.id
        recipient  = self.account
        amount0Max = uint("340282366920938463463374607431768211455")
        amount1Max = uint("340282366920938463463374607431768211455")
      })
      bound "recipient" {
        address = self.account
        by      = arg("params.recipient")
      }
    }
    call "burn" {
      call = nfpm::burn(self.id)
    }
    yields_discovered "emissions" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge, to = self.account }
      asset    = log.emitter
      amount   = log.value
    }
  }
}

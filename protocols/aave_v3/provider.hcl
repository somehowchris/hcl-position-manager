# Aave v3 Lending Pool Schema 2.0.0 Provider Module (design §9.1; DD-33).
# Contracts are Mode-C verified against contracts/manifest.toml; imports nothing.

protocol "aave_v3" {
  display_name            = "Aave v3"
  version                 = "2.0.0"
  archetype               = "lending_pool"
  chains                  = ["base", "mainnet"]
  yield_kinds             = ["native_yield"]
  requires_fungible_input = true
}

contract "pool_eth" {
  chain         = "mainnet"
  address       = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
  registry_ref  = "aave_v3_pool_eth"
  verified_hash = "0x96107dc4006b4c7fecd1827cfb275ffeef31e6194cd50466f85f8eb24ccf2679"
}

contract "pool_base" {
  chain         = "base"
  address       = "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5"
  registry_ref  = "aave_v3_pool_base"
  verified_hash = "0xffcb26fbebbe09d9b0d8baef76a1fa218989be6c279b7acf9865d8fb6e0718ce"
}

interface "erc20" {
  abi = "standards/ERC20"
}

deployment "pool" {
  base    = contract.pool_base
  mainnet = contract.pool_eth
}

resource "supply" {
  identity = "derived"
  chains   = ["base", "mainnet"]
  fungible = true

  schema {
    asset  = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }
  }

  observe {
    read "reserve" {
      call = pool::getReserveData(self.asset)
    }
    read "a_balance" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = erc20::balanceOf(self.account)
    }
    read "account" {
      call = pool::getUserAccountData(self.account)
    }
    present = read.a_balance > 0
    state {
      amount = read.a_balance
    }
  }

  import {
    owned = read.a_balance > 0
  }

  action "create" {
    consumes = [{ asset = self.asset, amount = plan.amount }]
    approve  = [{ asset = self.asset, spender = deployment.pool, amount = plan.amount }]
    # aToken mints 1:1 with up to 2 wei ray rounding (fact: Aave v3 Pool, manifest-pinned).
    yields        = [{ asset = read.reserve.aTokenAddress, amount = plan.amount > 2 ? plan.amount - 2 : 0, class = "protocol_rate", enforced = "min_out", rate = "fixed" }]
    reversibility = reversible()
    gas_hint      = 250000
    call "supply" {
      call = pool::supply(self.asset, plan.amount, self.account, 0)
      bound "max_spent" {
        asset  = self.asset
        amount = plan.amount
        by     = arg("amount")
      }
      bound "recipient" {
        address = self.account
        by      = arg("onBehalfOf")
      }
    }
  }

  action "increase" {
    consumes = [{ asset = self.asset, amount = plan.amount }]
    approve  = [{ asset = self.asset, spender = deployment.pool, amount = plan.amount }]
    # aToken mints 1:1 with up to 2 wei ray rounding (fact: Aave v3 Pool, manifest-pinned).
    yields        = [{ asset = read.reserve.aTokenAddress, amount = plan.amount > 2 ? plan.amount - 2 : 0, class = "protocol_rate", enforced = "min_out", rate = "fixed" }]
    reversibility = reversible()
    gas_hint      = 250000
    call "supply" {
      call = pool::supply(self.asset, plan.amount, self.account, 0)
      bound "max_spent" {
        asset  = self.asset
        amount = plan.amount
        by     = arg("amount")
      }
      bound "recipient" {
        address = self.account
        by      = arg("onBehalfOf")
      }
    }
  }

  action "decrease" {
    yields        = [{ asset = self.asset, amount = plan.amount, class = "protocol_rate", enforced = "exact_out", rate = "fixed" }]
    reversibility = reversible()
    gas_hint      = 250000
    precondition "no_debt" {
      holds  = read.account.totalDebtBase == 0
      reason = "withdrawing collateral while the account has debt is not supported yet"
    }
    call "withdraw" {
      call = pool::withdraw(self.asset, plan.amount, self.account)
      bound "recipient" {
        address = self.account
        by      = arg("to")
      }
    }
  }

  action "destroy" {
    yields        = [{ asset = self.asset, amount = plan.observed, class = "protocol_rate", enforced = "min_out", rate = "fixed" }]
    reversibility = reversible()
    gas_hint      = 250000
    precondition "no_debt" {
      holds  = read.account.totalDebtBase == 0
      reason = "withdrawing collateral while the account has debt is not supported yet"
    }
    call "withdraw_all" {
      call = pool::withdraw(self.asset, max_uint256(), self.account)
      bound "recipient" {
        address = self.account
        by      = arg("to")
      }
    }
  }

  valuation {
    holdings = [{ asset = self.asset, amount = read.a_balance }]
  }
}

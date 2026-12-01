protocol "synthetic_vault" {
  display_name = "Synthetic Vault Fixture"
  version      = "2.0.0"
  archetype    = "erc4626_vault"
  chains       = ["base"]
  yield_kinds  = ["native_yield"]
}

interface "vault" {
  abi = "standards/ERC4626"
}

interface "erc20" {
  abi = "standards/ERC20"
}

resource "vault_position" {
  identity = "derived"
  chains   = ["base"]
  fungible = true

  schema {
    vault  = { type = "address", role = "identity" }
    asset  = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }
  }

  observe {
    read "shares" {
      target = self.vault
      pin    = observed()
      call   = vault::balanceOf(self.account)
    }
    read "assets" {
      target = self.vault
      pin    = observed()
      call   = vault::convertToAssets(read.shares)
    }
    vars {
      has_position = read.shares > 0
    }
    present = vars.has_position
    state {
      amount = read.assets
    }
  }

  import {
    owned = read.shares > 0
    refuse "dust_only" {
      when   = read.shares > 0 && read.assets == 0
      reason = "vault shares resolve to zero underlying assets"
    }
  }

  valuation {
    holdings = [{ asset = self.asset, amount = read.assets }]
  }

  action "create" {
    quote "shares" {
      target = self.vault
      pin    = observed()
      call   = vault::previewDeposit(plan.amount)
    }
    quote "cost" {
      target = self.vault
      pin    = observed()
      call   = vault::previewMint(quote.shares)
    }
    vars {
      capped_cost = max_in(quote.cost)
    }
    consumes      = [{ asset = self.asset, amount = vars.capped_cost }]
    approve       = [{ asset = self.asset, spender = self.vault, amount = vars.capped_cost }]
    yields        = [{ asset = self.vault, amount = quote.shares, class = "protocol_rate", enforced = "exact_out", rate = "variable" }]
    reversibility = reversible()
    gas_hint      = 220000
    call "mint" {
      target = self.vault
      pin    = observed()
      call   = vault::mint(quote.shares, self.account)
      bound "max_spent" {
        asset  = self.asset
        amount = vars.capped_cost
        by     = allowance()
      }
      bound "min_received" {
        asset  = self.vault
        amount = quote.shares
        by     = arg("shares")
      }
      bound "recipient" {
        address = self.account
        by      = arg("receiver")
      }
    }
  }

  action "increase" {
    quote "shares" {
      target = self.vault
      pin    = observed()
      call   = vault::previewDeposit(plan.amount)
    }
    quote "cost" {
      target = self.vault
      pin    = observed()
      call   = vault::previewMint(quote.shares)
    }
    consumes      = [{ asset = self.asset, amount = max_in(quote.cost) }]
    approve       = [{ asset = self.asset, spender = self.vault, amount = max_in(quote.cost) }]
    yields        = [{ asset = self.vault, amount = quote.shares, class = "protocol_rate", enforced = "exact_out", rate = "variable" }]
    reversibility = reversible()
    gas_hint      = 220000
    call "mint" {
      target = self.vault
      pin    = observed()
      call   = vault::mint(quote.shares, self.account)
      bound "max_spent" {
        asset  = self.asset
        amount = max_in(quote.cost)
        by     = allowance()
      }
      bound "min_received" {
        asset  = self.vault
        amount = quote.shares
        by     = arg("shares")
      }
      bound "recipient" {
        address = self.account
        by      = arg("receiver")
      }
    }
  }

  action "decrease" {
    yields        = [{ asset = self.asset, amount = plan.amount, class = "protocol_rate", enforced = "exact_out", rate = "variable" }]
    reversibility = reversible()
    gas_hint      = 200000
    call "withdraw" {
      target = self.vault
      pin    = observed()
      call   = vault::withdraw(plan.amount, self.account, self.account)
      bound "recipient" {
        address = self.account
        by      = arg("receiver")
      }
    }
  }

  action "destroy" {
    yields        = [{ asset = self.asset, amount = plan.observed, class = "protocol_rate", enforced = "none", rate = "variable" }]
    reversibility = reversible()
    gas_hint      = 200000
    call "redeem" {
      target = self.vault
      pin    = observed()
      call   = vault::redeem(read.shares, self.account, self.account)
      bound "recipient" {
        address = self.account
        by      = arg("receiver")
      }
    }
  }
}

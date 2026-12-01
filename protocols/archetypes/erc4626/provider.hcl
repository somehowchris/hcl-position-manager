# ERC-4626 Tokenized Vault Schema 2.0.0 Archetype Provider Module (design §9.2; DD-33, DD-42).
# Uses mint() capped by allowance() on create/increase so share-price manipulation reverts on
# either holder; imports nothing.

protocol "erc4626" {
  display_name            = "ERC-4626 Tokenized Vault"
  version                 = "2.0.0"
  archetype               = "erc4626_vault"
  chains                  = ["base", "mainnet", "optimism", "arbitrum"]
  yield_kinds             = ["native_yield"]
  requires_fungible_input = true
}

interface "vault" {
  abi = "standards/ERC4626"
}

resource "vault_position" {
  identity = "derived"
  chains   = ["base", "mainnet", "optimism", "arbitrum"]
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
    present = read.shares > 0
    state {
      amount = read.assets
    }
  }

  import {
    owned = read.shares > 0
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

  valuation {
    holdings = [{ asset = self.asset, amount = read.assets }]
  }
}

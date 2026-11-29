# Aave v2 Lending Pool (Ethereum Mainnet) Protocol Module.
module "lending" {
  source  = "protocols/archetypes/lending_aave.hcl"
  version = "1.0.0"
  sha256  = "sha256:6152c6763f21ed6d2824a4914e4017e649563850d22f066e4e89798e8ea32999"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

protocol "aave_v2" {
  display_name            = "Aave v2"
  version                 = "2.0.0"
  archetype               = "lending_pool"
  chains                  = ["mainnet"]
  receipt_standard        = "rebasing"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = ["weth"]
  requires_fungible_input = true

  discovery {
    factories     = ["aave_v2_lending_pool_eth"]
    events        = ["Deposit", "Withdraw", "Borrow", "Repay"]
    probe_kind    = "aave_account_data"
    registry_refs = ["aave_v2_lending_pool_eth"]
  }
}

contract "lending_pool" {
  chain         = "mainnet"
  address       = "0x7d2768dE32b0b80b7a3454c06BdAc94A69DDc7A9"
  registry_ref  = "aave_v2_lending_pool_eth"
  verified_hash = "0x2df7c688c9f692d5f5a7c7625a5b81f5ef11e395f4bd7dad9478910cb7677f6f"
}

template "position" {
  use "pos" {
    template = "lending.collateral_position"
    params = {
      parent           = param.parent
      chain            = "mainnet"
      protocol         = "aave_v2"
      receipt_standard = "rebasing"
      receipt_asset    = param.atoken_asset
      base_currency    = param.base_currency
    }
  }
}

template "supply" {
  use "op" {
    template = "lending.supply"
    params = {
      position = param.position
      chain    = "mainnet"
      protocol = "aave_v2"
      asset    = param.asset
      amount   = param.amount
    }
  }
}

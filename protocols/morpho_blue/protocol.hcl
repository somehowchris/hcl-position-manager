# Morpho Blue Isolated Singleton Lending Protocol Module.
module "lending" {
  source  = "protocols/archetypes/lending_aave.hcl"
  version = "1.0.0"
  sha256  = "sha256:6152c6763f21ed6d2824a4914e4017e649563850d22f066e4e89798e8ea32999"
}

module "erc4626" {
  source  = "protocols/archetypes/erc4626_vault.hcl"
  version = "1.0.0"
  sha256  = "sha256:e2371f4ef49281582b33ed7f479b7b697077b72d05882061a7c694813289155d"
}

protocol "morpho_blue" {
  display_name            = "Morpho Blue"
  version                 = "1.0.0"
  archetype               = "singleton_lending"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "borrow_interest_paid", "incentive_emissions"]
  depends_on              = []
  requires_fungible_input = true

  discovery {
    factories     = ["morpho_blue_eth", "morpho_blue_base"]
    events        = ["CreateMarket", "Supply", "Withdraw", "Borrow", "Repay"]
    probe_kind    = "morpho_position"
    registry_refs = ["morpho_blue_eth", "morpho_blue_base"]
  }
}

contract "morpho_eth" {
  chain         = "mainnet"
  address       = "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb"
  registry_ref  = "morpho_blue_eth"
  verified_hash = "0xfa259fa317198f88f5fa3c119f06c066295dbcd47d715e0a30e1bcf94c02ef8c"
}

contract "morpho_base" {
  chain         = "base"
  address       = "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb"
  registry_ref  = "morpho_blue_base"
  verified_hash = "0xaa76348c0b91e5dfcece228ef6847b0c5081656d2def05c5617bcab659f0b819"
}

template "position" {
  use "pos" {
    template = "lending.collateral_position"
    params = {
      parent           = param.parent
      chain            = param.chain
      protocol         = "morpho_blue"
      receipt_standard = "erc20"
      receipt_asset    = param.receipt_asset
      base_currency    = param.base_currency
    }
  }
}

template "supply" {
  use "op" {
    template = "lending.supply"
    params = {
      position = param.position
      chain    = param.chain
      protocol = "morpho_blue"
      asset    = param.asset
      amount   = param.amount
    }
  }
}

# Moonwell Core (Base Compound v2 Unitroller + mTokens + MetaMorpho Vaults) Protocol Module.
module "compound" {
  source  = "protocols/archetypes/lending_compound.hcl"
  version = "1.0.0"
  sha256  = "sha256:fdf9f18d2fe5cb3d5e929d90e0bdd1236386bec40233e294bb026e5ce10c9987"
}

module "erc4626" {
  source  = "protocols/archetypes/erc4626_vault.hcl"
  version = "1.0.0"
  sha256  = "sha256:e2371f4ef49281582b33ed7f479b7b697077b72d05882061a7c694813289155d"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:bb7c22e7a4cc8ce432dd2c05b2f8da4d1e482da4477c5d309dd7ef43a57cc3a9"
}

protocol "moonwell_core" {
  display_name            = "Moonwell Core"
  version                 = "2.0.0"
  archetype               = "compound_v2_lending"
  chains                  = ["base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "incentive_emissions", "borrow_interest_paid"]
  depends_on              = ["weth"]
  requires_fungible_input = true

  discovery {
    factories     = ["moonwell_comptroller_base", "moonwell_mweth_base", "moonwell_musdc_base"]
    events        = ["Mint", "Redeem", "Borrow", "RepayBorrow"]
    probe_kind    = "moonwell_account_liquidity"
    registry_refs = ["moonwell_comptroller_base", "moonwell_reward_distributor_base"]
  }
}

contract "comptroller" {
  chain         = "base"
  address       = "0xfBb21d0380beE3312B33c4353c8936a0F13EF26C"
  registry_ref  = "moonwell_comptroller_base"
  verified_hash = "0x86a2f6bebe3e171b8d4231544a9925e94e586139762d0164d37c34831a3d0240"
}

contract "mweth" {
  chain         = "base"
  address       = "0x628ff693426583D9a7FB391E54366292F509D457"
  registry_ref  = "moonwell_mweth_base"
  verified_hash = "0x041dbd5067f87816c0c8d6af9992f04e71aa99c87d1a8e9fb1d27e3e7ed99985"
}

contract "musdc" {
  chain         = "base"
  address       = "0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22"
  registry_ref  = "moonwell_musdc_base"
  verified_hash = "0xcd7e22e6eef009b831781d4de03f20777094f437a9719c597c45cf9725a7dca9"
}

contract "reward_distributor" {
  chain         = "base"
  address       = "0xe9005b078701e2A0948D2EaC43010D35870Ad9d2"
  registry_ref  = "moonwell_reward_distributor_base"
  verified_hash = "0x3d7c98d9a35f95ca127f7a7c977a6ba1d3efaf2bcc6870a00d2fe774ec26b397"
}

contract "metamorpho_eth" {
  chain         = "base"
  address       = "0xa0E430870c4604CcfC7B38Ca7845B1FF653D0ff1"
  registry_ref  = "moonwell_metamorpho_eth_base"
  verified_hash = "0x07e97040484bcc9c5134e6291e9009845725d7d329c6a5bd682f1fa9fb02fdf8"
}

contract "metamorpho_usdc" {
  chain         = "base"
  address       = "0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"
  registry_ref  = "moonwell_metamorpho_usdc_base"
  verified_hash = "0xca56bf34ea3b781d633c62274f5ad1bb2e987d82eb0c6fc038febde1f0e7cfb1"
}

template "position" {
  use "pos" {
    template = "compound.supply_position"
    params = {
      parent        = param.parent
      chain         = "base"
      protocol      = "moonwell_core"
      mtoken_asset  = param.mtoken_asset
      base_currency = param.base_currency
    }
  }
}

template "mint" {
  use "op" {
    template = "compound.mint"
    params = {
      position         = param.position
      chain            = "base"
      protocol         = "moonwell_core"
      underlying_asset = param.underlying_asset
      amount           = param.amount
    }
  }
}

template "claim_well" {
  use "claim" {
    template = "compound.claim_rewards"
    params = {
      position     = param.position
      chain        = "base"
      protocol     = "moonwell_core"
      reward_asset = param.reward_asset
    }
  }
}

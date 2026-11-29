# Aave v4 Unified Liquidity Hub + Spoke Protocol Module.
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

protocol "aave_v4" {
  display_name            = "Aave v4"
  version                 = "4.0.0"
  archetype               = "lending_liquidity_hub"
  chains                  = ["mainnet"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "borrow_interest_paid"]
  depends_on              = ["weth"]
  requires_fungible_input = true

  discovery {
    factories     = ["aave_v4_core_hub_eth", "aave_v4_bluechip_spoke_eth", "aave_v4_ethena_spoke_eth"]
    events        = ["Supply", "Withdraw", "Borrow", "Repay"]
    probe_kind    = "aave_v4_spoke_account"
    registry_refs = ["aave_v4_core_hub_eth", "aave_v4_bluechip_spoke_eth"]
  }
}

contract "core_hub" {
  chain         = "mainnet"
  address       = "0xCca852Bc40e560adC3b1Cc58CA5b55638ce826c9"
  registry_ref  = "aave_v4_core_hub_eth"
  verified_hash = "0x6fe3bd0c490eec4935b35b737f57bd344dfcaf04cc8fe2a1685339cd595d1d63"
}

contract "plus_hub" {
  chain         = "mainnet"
  address       = "0x06002e9c4412CB7814a791eA3666D905871E536A"
  registry_ref  = "aave_v4_plus_hub_eth"
  verified_hash = "0x6271f46b01ba54fc127f3d2d2653ab8c319532ab717105bd33f343e994f35adf"
}

contract "prime_hub" {
  chain         = "mainnet"
  address       = "0x943827DCA022D0F354a8a8c332dA1e5Eb9f9F931"
  registry_ref  = "aave_v4_prime_hub_eth"
  verified_hash = "0xeb3eadb4956e4fd465eb746b3f91cc853a894a2590ea85acac3655cc13e8232b"
}

contract "bluechip_spoke" {
  chain         = "mainnet"
  address       = "0x973a023A77420ba610f06b3858aD991Df6d85A08"
  registry_ref  = "aave_v4_bluechip_spoke_eth"
  verified_hash = "0x7ec944d28e7b1386e87b9f9928e2cb861edc9c6a86f3b2aea6f01ecb94b21969"
}

contract "ethena_spoke" {
  chain         = "mainnet"
  address       = "0x58131E79531caB1d52301228d1f7b842F26B9649"
  registry_ref  = "aave_v4_ethena_spoke_eth"
  verified_hash = "0xe6e3d1158c4c66d325979b885f82792ac8f8cc9869c4d47785443ebcb71c77a9"
}

template "position" {
  use "pos" {
    template = "lending.collateral_position"
    params = {
      parent           = param.parent
      chain            = "mainnet"
      protocol         = "aave_v4"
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
      chain    = "mainnet"
      protocol = "aave_v4"
      asset    = param.asset
      amount   = param.amount
    }
  }
}

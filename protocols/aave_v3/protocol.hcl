# Aave v3 Lending Pool (Mainnet & Base) Protocol Module.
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

protocol "aave_v3" {
  display_name            = "Aave v3"
  version                 = "3.2.0"
  archetype               = "lending_pool"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "rebasing"
  yield_kinds             = ["native_yield", "borrow_interest_paid", "incentive_emissions"]
  depends_on              = ["weth"]
  requires_fungible_input = true

  discovery {
    factories     = ["aave_v3_pool_eth", "aave_v3_pool_base", "aave_v3_data_provider_eth", "aave_v3_data_provider_base"]
    events        = ["Supply", "Withdraw", "Borrow", "Repay"]
    probe_kind    = "aave_account_data"
    registry_refs = ["aave_v3_pool_eth", "aave_v3_pool_base"]
  }
}

contract "pool_eth" {
  chain         = "mainnet"
  address       = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
  registry_ref  = "aave_v3_pool_eth"
  verified_hash = "0x96107dc4006b4c7fecd1827cfb275ffeef31e6194cd50466f85f8eb24ccf2679"
}

contract "provider_eth" {
  chain         = "mainnet"
  address       = "0x2f39d218133AFaB8F2B819B1066c7E434Ad94E9e"
  registry_ref  = "aave_v3_provider_eth"
  verified_hash = "0x0f8c7f9c735ac0f3f35b1e78882a617380549def43faeca0d959d5aadd81dee4"
}

contract "data_provider_eth" {
  chain         = "mainnet"
  address       = "0x0a16f2FCC0D44FaE41cc54e079281D84A363bECD"
  registry_ref  = "aave_v3_data_provider_eth"
  verified_hash = "0xe65b74645046b594fcbbb53fab0f54b10de85fe2361ec02d4737d7dc6530dc88"
}

contract "oracle_eth" {
  chain         = "mainnet"
  address       = "0x54586bE62E3c3580375aE3723C145253060Ca0C2"
  registry_ref  = "aave_v3_oracle_eth"
  verified_hash = "0x45cd52c8cff7bafe9b7003f246cc7df89dfc668d8e95d0414178ef6f9f4a3701"
}

contract "pool_base" {
  chain         = "base"
  address       = "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5"
  registry_ref  = "aave_v3_pool_base"
  verified_hash = "0xffcb26fbebbe09d9b0d8baef76a1fa218989be6c279b7acf9865d8fb6e0718ce"
}

contract "provider_base" {
  chain         = "base"
  address       = "0xe20fCBdBfFC4Dd138cE8b2E6FBb6CB49777ad64D"
  registry_ref  = "aave_v3_provider_base"
  verified_hash = "0xefb34c67e8737046b820be55b2ee18d57d78eca48058175a3dde822d69b4fa69"
}

contract "data_provider_base" {
  chain         = "base"
  address       = "0x0F43731EB8d45A581f4a36DD74F5f358bc90C73A"
  registry_ref  = "aave_v3_data_provider_base"
  verified_hash = "0x7527531ca5dbfd9cbcedaad0f21686b45aefab17b6a1fa2f2198948b716bb631"
}

contract "oracle_base" {
  chain         = "base"
  address       = "0x2Cc0Fc26eD4563A5ce5e8bdcfe1A2878676Ae156"
  registry_ref  = "aave_v3_oracle_base"
  verified_hash = "0xabc7de2bbd6b21a5eead4ca887393fa1b311a46e89ed48d0ed4e3f12246b622b"
}

template "position" {
  use "pos" {
    template = "lending.collateral_position"
    params = {
      parent           = param.parent
      chain            = param.chain
      protocol         = "aave_v3"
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
      chain    = param.chain
      protocol = "aave_v3"
      asset    = param.asset
      amount   = param.amount
    }
  }
}

template "borrow" {
  use "op" {
    template = "lending.borrow"
    params = {
      chain    = param.chain
      protocol = "aave_v3"
      asset    = param.asset
      amount   = param.amount
    }
  }
}

template "repay" {
  use "op" {
    template = "lending.repay"
    params = {
      chain    = param.chain
      protocol = "aave_v3"
      asset    = param.asset
      amount   = param.amount
    }
  }
}

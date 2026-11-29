# Makina (MediciV1 / MakinaCoreV2 / MakinaX Machine, Caliber, SecurityModule) Protocol Module.
module "makina_arch" {
  source  = "protocols/archetypes/makina_machine.hcl"
  version = "1.0.0"
  sha256  = "sha256:4a2fc29129caa26953902fa7211762cb4a4c272da2d5eb30c5d74258a009a29b"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:bb7c22e7a4cc8ce432dd2c05b2f8da4d1e482da4477c5d309dd7ef43a57cc3a9"
}

protocol "makina" {
  display_name            = "Makina"
  version                 = "2.0.0"
  archetype               = "makina_machine_vault"
  chains                  = ["mainnet"]
  receipt_standard        = "erc4626"
  yield_kinds             = ["native_yield", "protocol_fees_paid"]
  depends_on              = ["weth"]
  requires_fungible_input = true

  discovery {
    factories     = ["makina_hub_periphery_registry_eth", "makina_deth_machine_eth"]
    events        = ["Deposit", "Withdraw", "RedeemRequested"]
    probe_kind    = "erc4626_valuation"
    registry_refs = ["makina_deth_machine_eth", "makina_deth_caliber_eth", "makina_deth_security_module_eth"]
  }
}

contract "deth_machine" {
  chain         = "mainnet"
  address       = "0x0447D0aD7FD6a3409B48Ecbb9DDB075C1e11D735"
  registry_ref  = "makina_deth_machine_eth"
  verified_hash = "0x123a2411d4805616ee3b457122dc94a6767f66a73f1a89deb07d0704b9352314"
}

contract "deth_caliber" {
  chain         = "mainnet"
  address       = "0xD1A2d9DF5db842DA2Ee81075Fa441602B2352915"
  registry_ref  = "makina_deth_caliber_eth"
  verified_hash = "0x0e18ffdea29418526b8ad45a99696dbe67f417d7e7deff8112b9b0f894779943"
}

contract "deth_depositor" {
  chain         = "mainnet"
  address       = "0x9662d85fdBc68F2218974aabdcdE5e61B59132B0"
  registry_ref  = "makina_deth_depositor_eth"
  verified_hash = "0xa66c98fe2c5e8536d89a545813079a97ecc42e8c54ad113cbc8e08d4d5a835c2"
}

contract "deth_redeemer" {
  chain         = "mainnet"
  address       = "0xE44b62dD3F6379D6d14c38081fe1499D1a56250F"
  registry_ref  = "makina_deth_redeemer_eth"
  verified_hash = "0xa61ea0d4e632444c676bd8c107f13006409780fa5dd54d9cc2bc1a3a5c5589af"
}

contract "deth_security_module" {
  chain         = "mainnet"
  address       = "0x3147675eF8cCA992184CaF2D6c6ecFBd81c39347"
  registry_ref  = "makina_deth_security_module_eth"
  verified_hash = "0x41a7174cacde1ec1cd1b867051097da1832640c2d9fbf1d9878b7e21da45253a"
}

contract "hub_periphery_registry" {
  chain         = "mainnet"
  address       = "0xc0109106a2E119087a5739c9532ec7e1B039EE05"
  registry_ref  = "makina_hub_periphery_registry_eth"
  verified_hash = "0xebdaf067a3ef4e588e61973721d0823171b3fca9deb6a63400946745aebe7c46"
}

template "position" {
  use "pos" {
    template = "makina_arch.machine_position"
    params = {
      parent        = param.parent
      chain         = "mainnet"
      protocol      = "makina"
      share_asset   = param.share_asset
      base_currency = param.base_currency
    }
  }
}

template "deposit" {
  use "dep" {
    template = "makina_arch.deposit_machine"
    params = {
      position         = param.position
      chain            = "mainnet"
      protocol         = "makina"
      accounting_asset = param.accounting_asset
      amount           = param.amount
    }
  }
}

template "read_convert_to_assets" {
  read "nav" {
    chain = "mainnet"
    call  = deth_machine::convertToAssets(param.shares)
  }
}

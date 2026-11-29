# Beefy V7 Auto-Compounding Vault Protocol Module.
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

protocol "beefy_v7" {
  display_name            = "Beefy Vault V7"
  version                 = "7.0.0"
  archetype               = "auto_compounder_vault"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "protocol_fees_paid"]
  depends_on              = ["weth"]
  requires_fungible_input = true

  discovery {
    factories     = ["beefy_vault_v7_base"]
    events        = ["Transfer"]
    probe_kind    = "erc20_balance"
    registry_refs = ["beefy_vault_v7_base"]
  }
}

contract "vault_v7_sample" {
  chain         = "base"
  address       = "0x0B0793fB37ceaCc5670CD6e1FCed0E2CB5b574fB"
  registry_ref  = "beefy_vault_v7_base"
  verified_hash = "0x93313a46817426185350b6adad18bac374c6939e9a8254f6bfaf801d6ea37193"
}

template "position" {
  use "pos" {
    template = "erc4626.vault_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "beefy_v7"
      share_asset   = param.share_asset
      base_currency = param.base_currency
    }
  }
}

template "read_pps" {
  read "pps" {
    chain = "base"
    call  = vault_v7_sample::getPricePerFullShare()
  }
}

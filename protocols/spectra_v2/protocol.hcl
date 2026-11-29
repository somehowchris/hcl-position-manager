# Spectra v2 Yield Tokenization (ERC-4626 IBT -> PT / YT + Curve Pool) Protocol Module.
module "yield_pt_yt" {
  source  = "protocols/archetypes/yield_pt_yt.hcl"
  version = "1.0.0"
  sha256  = "sha256:cccff22a675ea175f282de035366179cccaa28f7ec074a42a3214e87dbc23160"
}

module "erc4626" {
  source  = "protocols/archetypes/erc4626_vault.hcl"
  version = "1.0.0"
  sha256  = "sha256:e2371f4ef49281582b33ed7f479b7b697077b72d05882061a7c694813289155d"
}

protocol "spectra_v2" {
  display_name            = "Spectra v2"
  version                 = "2.0.0"
  archetype               = "yield_tokenization_router"
  chains                  = ["mainnet", "base", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["native_yield", "swap_fees"]
  depends_on              = []
  requires_fungible_input = true

  discovery {
    factories     = ["spectra_registry_eth", "spectra_registry_base"]
    events        = ["PTDeployed", "Mint", "Redeem"]
    probe_kind    = "erc4626_valuation"
    registry_refs = ["spectra_registry_eth", "spectra_registry_base", "spectra_pt_sample_eth"]
  }
}

contract "registry_eth" {
  chain         = "mainnet"
  address       = "0x4973b53b300d64ab72147EFF8C9d962f6b1dA02e"
  registry_ref  = "spectra_registry_eth"
  verified_hash = "0x42f0e9eebbcff8aed6ffdb532874fd8bb75a8c071599a020a1294bc401a26877"
}

contract "pt_sample_eth" {
  chain         = "mainnet"
  address       = "0x0F7454c4537AFe1243df65842C7919b5d6d6198C"
  registry_ref  = "spectra_pt_sample_eth"
  verified_hash = "0x23a9373dc6f971c62cc0016d12a05d315fd21a0d6ed68eab61586d856909ac0c"
}

contract "pt_impl_base" {
  chain         = "base"
  address       = "0xcBE00E807E49df75aA4d4557eBA083a34cC149DE"
  registry_ref  = "spectra_pt_impl_base"
  verified_hash = "0x31f412f8e402f672845f0e30b7d2f9093219fb8782ac066e849cd116f76ee798"
}

contract "registry_base" {
  chain         = "base"
  address       = "0x786Da12e9836a9ff9b7d92e8bac1C849e2ACe378"
  registry_ref  = "spectra_registry_base"
  verified_hash = "0xd6b92efbd77eeea0c03fdcd1ff00555973677344adf65946ed48676e7ace1aea"
}

template "position" {
  use "pt" {
    template = "yield_pt_yt.sy_pt_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "spectra_v2"
      pt_asset      = param.pt_asset
      base_currency = param.base_currency
    }
  }
}

template "enter_pt" {
  use "enter" {
    template = "yield_pt_yt.enter_pt"
    params = {
      position         = param.position
      chain            = param.chain
      protocol         = "spectra_v2"
      sy_or_underlying = param.sy_or_underlying
      amount           = param.amount
    }
  }
}

# Beefy Cowcentrated Liquidity Manager (CLM) ERC-20 Wrapper Protocol Module.
# Bridges non-fungible Aerodrome Slipstream ERC-721 positions into composable ERC-20 shares
# suitable for Pendle SY / Spectra / ERC-4626 composition.
module "clm_wrapper" {
  source  = "protocols/archetypes/clm_wrapper.hcl"
  version = "1.0.0"
  sha256  = "sha256:7b8330c52981421828cacb51aa07a1cf59f4ff202b28ce6652e1530969b538d0"
}

module "aerodrome_cl" {
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:dbe9552713f9ea8fe199aaff702721e4df04cfe61b04ffaed79fcf34b0ef72a1"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:bb7c22e7a4cc8ce432dd2c05b2f8da4d1e482da4477c5d309dd7ef43a57cc3a9"
}

protocol "beefy_clm" {
  display_name            = "Beefy CLM ERC-20 Wrapper"
  version                 = "1.0.0"
  archetype               = "cowcentrated_clm_vault"
  chains                  = ["base", "optimism", "arbitrum"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "native_yield", "price_move_and_il", "protocol_fees_paid"]
  depends_on              = ["aerodrome_slipstream", "weth"]
  requires_fungible_input = false

  discovery {
    factories     = ["beefy_clm_vault_base", "beefy_clm_strategy_base"]
    events        = ["Deposit", "Withdraw", "Transfer"]
    probe_kind    = "erc20_balance"
    registry_refs = ["beefy_clm_vault_base", "beefy_clm_strategy_base"]
  }
}

contract "clm_vault" {
  chain         = "base"
  address       = "0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41"
  registry_ref  = "beefy_clm_vault_base"
  verified_hash = "0x00ef744102b81b7211640dcab76ea841a9af6122fe902eebd7fd55181d8bafac"
}

contract "clm_strategy" {
  chain         = "base"
  address       = "0xd7774c84f7Fe742A5eF2BC771b823ec579d1e500"
  registry_ref  = "beefy_clm_strategy_base"
  verified_hash = "0x9a97531408ab2869db1d1ff72ccf0c19e0744f02879112b98b23b93d07d2c771"
}

template "position" {
  use "wrap" {
    template = "clm_wrapper.clm_position"
    params = {
      parent           = param.parent
      chain            = "base"
      protocol         = "beefy_clm"
      underlying_proto = "aerodrome_slipstream"
      clm_share_asset  = param.clm_share_asset
      base_currency    = param.base_currency
    }
  }
}

template "deposit" {
  use "enter" {
    template = "clm_wrapper.deposit_clm"
    params = {
      position      = param.position
      chain         = "base"
      protocol      = "beefy_clm"
      deposit_asset = param.deposit_asset
      amount        = param.amount
    }
  }
}

template "withdraw" {
  use "exit" {
    template = "clm_wrapper.withdraw_clm"
    params = {
      position = param.position
      chain    = "base"
      shares   = param.shares
    }
  }
}

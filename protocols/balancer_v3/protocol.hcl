# Balancer v3 Singleton Vault Protocol Module.
module "weighted" {
  source  = "protocols/archetypes/weighted_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:44b5fff9c352f0d00ccb532a5471c4d7191f6fbae7a1715242cc02a53b85ad71"
}

protocol "balancer_v3" {
  display_name            = "Balancer v3"
  version                 = "3.0.0"
  archetype               = "singleton_vault_amm"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false

  discovery {
    factories     = ["balancer_v3_vault_eth", "balancer_v3_vault_base"]
    events        = ["PoolRegistered", "Swap"]
    probe_kind    = "erc20_balance"
    registry_refs = ["balancer_v3_vault_eth", "balancer_v3_vault_base"]
  }
}

contract "vault_eth" {
  chain         = "mainnet"
  address       = "0xbA1333333333a1BA1108E8412f11850A5C319bA9"
  registry_ref  = "balancer_v3_vault_eth"
  verified_hash = "0x4e7ec59a8b52b6afc9969c95d7f28c541aa3f643b5f4fe3577a1559e1c3beb4b"
}

contract "vault_base" {
  chain         = "base"
  address       = "0xbA1333333333a1BA1108E8412f11850A5C319bA9"
  registry_ref  = "balancer_v3_vault_base"
  verified_hash = "0xa22aabb6c9c4041e26b068f7e5d149342594847e6685cca505d119af7a2a0c1e"
}

template "position" {
  use "lp" {
    template = "weighted.weighted_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "balancer_v3"
      bpt_asset     = param.bpt_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "weighted.swap_exact_in"
    params = {
      chain            = param.chain
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

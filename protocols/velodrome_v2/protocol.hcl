# Velodrome v2 (Optimism Solidly Volatile/Stable AMM + Gauges) Protocol Module.
module "solidly" {
  source  = "protocols/archetypes/solidly_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:83fd75c348a259a3eea4015601fd511cd9ef7cbac29764bda1bf0f80d94013d1"
}

protocol "velodrome_v2" {
  display_name            = "Velodrome v2"
  version                 = "2.0.0"
  archetype               = "solidly_amm"
  chains                  = ["optimism"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false

  discovery {
    factories     = ["velodrome_v2_pool_factory_op", "velodrome_voter_op"]
    events        = ["PoolCreated", "Sync", "GaugeCreated"]
    probe_kind    = "gauge_earned"
    registry_refs = ["velodrome_v2_router_op", "velodrome_v2_pool_factory_op", "velodrome_voter_op"]
  }
}

contract "pool_factory" {
  chain         = "optimism"
  address       = "0xF1046053aa5682b4F9a81b5481394DA16BE5FF5a"
  registry_ref  = "velodrome_v2_pool_factory_op"
  verified_hash = "0x550399c9f73f73cc4bd8294c72155db44f7832fbc84fa190f38168869f90a8d4"
}

contract "router" {
  chain         = "optimism"
  address       = "0xa062aE8A9c5e11aaA026fc2670B0D65cCc8B2858"
  registry_ref  = "velodrome_v2_router_op"
  verified_hash = "0x37d1691e73896487a22fe93f2987752f4dfc173fb9c1f4e771f6fcd09d71e4f6"
}

contract "voter" {
  chain         = "optimism"
  address       = "0x41C914ee0c7E1A5edCD0295623e6dC557B5aBf3C"
  registry_ref  = "velodrome_voter_op"
  verified_hash = "0x6b54418007a7361638cff3c94032cb17f2728a6cda864d4ac65753c5445f1062"
}

template "position" {
  use "lp" {
    template = "solidly.lp_position"
    params = {
      parent        = param.parent
      chain         = "optimism"
      protocol      = "velodrome_v2"
      lp_asset      = param.lp_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "solidly.swap_exact_in"
    params = {
      chain            = "optimism"
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

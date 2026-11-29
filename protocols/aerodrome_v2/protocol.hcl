# Aerodrome v2 (Base Solidly Volatile/Stable AMM + Gauges) Protocol Module.
module "solidly" {
  source  = "protocols/archetypes/solidly_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:83fd75c348a259a3eea4015601fd511cd9ef7cbac29764bda1bf0f80d94013d1"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:bb7c22e7a4cc8ce432dd2c05b2f8da4d1e482da4477c5d309dd7ef43a57cc3a9"
}

protocol "aerodrome_v2" {
  display_name            = "Aerodrome v2"
  version                 = "2.0.0"
  archetype               = "solidly_amm"
  chains                  = ["base"]
  receipt_standard        = "erc20"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = ["weth"]
  requires_fungible_input = false

  discovery {
    factories     = ["aerodrome_v2_pool_factory_base", "aerodrome_factory_registry_base", "aerodrome_voter_base"]
    events        = ["PoolCreated", "Sync", "GaugeCreated", "Deposit", "Withdraw"]
    probe_kind    = "gauge_earned"
    registry_refs = ["aerodrome_v2_router_base", "aerodrome_v2_pool_factory_base", "aerodrome_voter_base"]
  }
}

contract "factory_registry" {
  chain         = "base"
  address       = "0x5C3F18F06CC09CA1910767A34a20F771039E37C0"
  registry_ref  = "aerodrome_factory_registry_base"
  verified_hash = "0xd4a9f98ebd41e4c4e7ae646f1a1f8eaa1205100906f34299a3cd7e4ed567c929"
}

contract "pool_factory" {
  chain         = "base"
  address       = "0x420DD381b31aEf6683db6B902084cB0FFECe40Da"
  registry_ref  = "aerodrome_v2_pool_factory_base"
  verified_hash = "0xe2a176e5d2bcfb214b784ec6d6733708a6376a464f203cc265c284c9f349fea3"
}

contract "router" {
  chain         = "base"
  address       = "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43"
  registry_ref  = "aerodrome_v2_router_base"
  verified_hash = "0x8efb4345abb93beb898eb5674f03118003594d744fcb9eb0f261cf942b609146"
}

contract "voter" {
  chain         = "base"
  address       = "0x16613524e02ad97eDfeF371bC883F2F5d6C480A5"
  registry_ref  = "aerodrome_voter_base"
  verified_hash = "0x465dc52dbb30fca5cca06c57fb266ec0e36c10530cdc6738dc4f035c81a0ae96"
}

contract "gauge_sample" {
  chain         = "base"
  address       = "0x519BBD1Dd8C6A94C46080E24f316c14Ee758C025"
  registry_ref  = "aerodrome_v2_gauge_sample_base"
  verified_hash = "0x20d8f0df027dcc18cf1577779a68880fca20c00af1670ab435a0039685301c76"
}

template "position" {
  use "lp" {
    template = "solidly.lp_position"
    params = {
      parent        = param.parent
      chain         = "base"
      protocol      = "aerodrome_v2"
      lp_asset      = param.lp_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "solidly.swap_exact_in"
    params = {
      chain            = "base"
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

template "claim_aero" {
  use "claim" {
    template = "solidly.claim_gauge"
    params = {
      position     = param.position
      chain        = "base"
      protocol     = "aerodrome_v2"
      reward_asset = param.reward_asset
    }
  }
}

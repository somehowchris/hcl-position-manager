# Velodrome Slipstream Concentrated-Liquidity (Optimism ERC-721 NFT) Protocol Module.
module "clmm" {
  source  = "protocols/archetypes/clmm_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:e5f0a85c77be43f9f0f4f18481e4a22eeba9e8d1282d044958a6762bd0ed5822"
}

protocol "velodrome_slipstream" {
  display_name            = "Velodrome Slipstream CL"
  version                 = "2.0.0"
  archetype               = "clmm_solidly"
  chains                  = ["optimism"]
  receipt_standard        = "erc721"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = []
  requires_fungible_input = false

  discovery {
    factories     = ["velodrome_cl_factory_op", "velodrome_cl_nfpm_op"]
    events        = ["PoolCreated", "Mint", "Burn", "Swap"]
    probe_kind    = "clmm_position"
    registry_refs = ["velodrome_cl_factory_op", "velodrome_cl_nfpm_op", "velodrome_universal_router_op"]
  }
}

contract "cl_factory" {
  chain         = "optimism"
  address       = "0xCc0bDDB707055e04e497aB22a59c2aF4391cd12F"
  registry_ref  = "velodrome_cl_factory_op"
  verified_hash = "0x54e70bfdb89910349654db2f06c4a5cdbb9f4c74c781fe59276c1fa7b3f7f95e"
}

contract "nfpm" {
  chain         = "optimism"
  address       = "0x416b433906b1B72FA758e166e239c43d68dC6F29"
  registry_ref  = "velodrome_cl_nfpm_op"
  verified_hash = "0xe46c8b86983505f15a6598c270339e696f5465478a32f17f1026d76e36fd69de"
}

contract "universal_router" {
  chain         = "optimism"
  address       = "0x01D40099fCD87C018969B0e8D4aB1633Fb34763C"
  registry_ref  = "velodrome_universal_router_op"
  verified_hash = "0x3335289778f308359770cf4d5c30c2a3045f783bb414c952fe59cfbcef4dc170"
}

template "position" {
  use "nft" {
    template = "clmm.clmm_position"
    params = {
      parent        = param.parent
      chain         = "optimism"
      protocol      = "velodrome_slipstream"
      nft_asset     = param.nft_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "clmm.swap_exact_in"
    params = {
      chain            = "optimism"
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

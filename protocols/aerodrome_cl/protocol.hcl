# Aerodrome Slipstream Concentrated-Liquidity (Base ERC-721 NFT) Protocol Module.
module "clmm" {
  source  = "protocols/archetypes/clmm_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:e5f0a85c77be43f9f0f4f18481e4a22eeba9e8d1282d044958a6762bd0ed5822"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

protocol "aerodrome_slipstream" {
  display_name            = "Aerodrome Slipstream CL"
  version                 = "2.0.0"
  archetype               = "clmm_solidly"
  chains                  = ["base"]
  receipt_standard        = "erc721"
  yield_kinds             = ["swap_fees", "incentive_emissions", "price_move_and_il"]
  depends_on              = ["weth"]
  requires_fungible_input = false

  discovery {
    factories     = ["aerodrome_cl_factory_base", "aerodrome_cl2_factory_base", "aerodrome_cl_nfpm_base"]
    events        = ["PoolCreated", "Mint", "Burn", "Swap", "IncreaseLiquidity", "DecreaseLiquidity"]
    probe_kind    = "clmm_position"
    registry_refs = ["aerodrome_cl_factory_base", "aerodrome_cl_nfpm_base", "aerodrome_cl_swap_router_base"]
  }
}

contract "cl_factory" {
  chain         = "base"
  address       = "0x5e7BB104d84c7CB9B682AaC2F3d509f5F406809A"
  registry_ref  = "aerodrome_cl_factory_base"
  verified_hash = "0x7340cf80843bd721bcaefbfc050e38304cb4174c239e6e914e3056f27f39b11c"
}

contract "cl2_factory" {
  chain         = "base"
  address       = "0xf8f2eB4940CFE7d13603DDDD87f123820Fc061Ef"
  registry_ref  = "aerodrome_cl2_factory_base"
  verified_hash = "0x4961963494e47f363617ab9a0f3999a28b33c519e51392952db06350cce700bd"
}

contract "nfpm" {
  chain         = "base"
  address       = "0x827922686190790b37229fd06084350E74485b72"
  registry_ref  = "aerodrome_cl_nfpm_base"
  verified_hash = "0xd9696fb7ca259953e10485c76b37757b55457d9e3261a83c9b28977f4ea9db9f"
}

contract "cl_swap_router" {
  chain         = "base"
  address       = "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5"
  registry_ref  = "aerodrome_cl_swap_router_base"
  verified_hash = "0x8ca2876cc2c509da1648ef2ad21a8849c261cf7316b675119b98ba298c8657e7"
}

template "position" {
  use "nft" {
    template = "clmm.clmm_position"
    params = {
      parent        = param.parent
      chain         = "base"
      protocol      = "aerodrome_slipstream"
      nft_asset     = param.nft_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "clmm.swap_exact_in"
    params = {
      chain            = "base"
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

template "rebalance" {
  use "rebal" {
    template = "clmm.rebalance_ticks"
    params = {
      position         = param.position
      chain            = "base"
      tick_lower       = param.tick_lower
      tick_upper       = param.tick_upper
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

# Uniswap v4 Singleton PoolManager + Hooks + StateView (ERC-6909) Protocol Module.
module "v4_arch" {
  source  = "protocols/archetypes/uniswap_v4.hcl"
  version = "1.0.0"
  sha256  = "sha256:0c6d7ce75e95e760ad392353079085a4f6a0fd5dab4d9e215546848ade45b77f"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:4adc8b1dc866bd3ba27a47cfdecf69bae7124b86e2f578a0c90949c2a5c5e12b"
}

protocol "uniswap_v4" {
  display_name            = "Uniswap v4"
  version                 = "4.0.0"
  archetype               = "singleton_hook_amm"
  chains                  = ["mainnet", "base"]
  receipt_standard        = "erc6909"
  yield_kinds             = ["swap_fees", "price_move_and_il"]
  depends_on              = ["weth"]
  requires_fungible_input = false

  discovery {
    factories     = ["uniswap_v4_pool_manager_eth", "uniswap_v4_pool_manager_base", "uniswap_v4_state_view_eth", "uniswap_v4_state_view_base"]
    events        = ["Initialize", "ModifyLiquidity", "Swap"]
    probe_kind    = "univ4_pool_state"
    registry_refs = ["uniswap_v4_pool_manager_eth", "uniswap_v4_state_view_eth", "uniswap_v4_pool_manager_base"]
  }
}

contract "pool_manager_eth" {
  chain         = "mainnet"
  address       = "0x000000000004444c5dc75cB358380D2e3dE08A90"
  registry_ref  = "uniswap_v4_pool_manager_eth"
  verified_hash = "0x785f1014552b7ce7d5fb7d0c970ca60edee94fd00425d7ca21609acac7ce1293"
}

contract "position_manager_eth" {
  chain         = "mainnet"
  address       = "0xbD216513d74C8cf14cf4747E6AaA6420FF64ee9e"
  registry_ref  = "uniswap_v4_position_manager_eth"
  verified_hash = "0x77e36c08b19959a30dde46dec9abe6208e371ff2f56884a56fe1e1a53615528b"
}

contract "state_view_eth" {
  chain         = "mainnet"
  address       = "0x7fFE42C4a5DEeA5b0feC41C94C136Cf115597227"
  registry_ref  = "uniswap_v4_state_view_eth"
  verified_hash = "0xd7947778589cf4aac9a092a4451292a2056380941635ab7006d3c691d8dfd878"
}

contract "quoter_eth" {
  chain         = "mainnet"
  address       = "0x52F0E24D1c21C8A0cB1e5a5dD6198556BD9E1203"
  registry_ref  = "uniswap_v4_quoter_eth"
  verified_hash = "0x06de58fa119c5deaa7a667fb92d3894e25d9160e62fb82c8d86d43b47eefe441"
}

contract "universal_router_eth" {
  chain         = "mainnet"
  address       = "0x66a9893cC07D91D95644AEDD05D03f95e1dBA8Af"
  registry_ref  = "uniswap_universal_router_eth"
  verified_hash = "0x6a5f46971b50c6e1b7eef97902311444e479d734e4f80ad88367783cf373fe7f"
}

contract "pool_manager_base" {
  chain         = "base"
  address       = "0x498581fF718922c3f8e6A244956aF099B2652b2b"
  registry_ref  = "uniswap_v4_pool_manager_base"
  verified_hash = "0x83b2af6e9f3158defc2811cbcb0db71ecf8b2ba2abea39c39e370ac5c6f43eb6"
}

contract "position_manager_base" {
  chain         = "base"
  address       = "0x7C5f5A4bBd8fD63184577525326123B519429bDc"
  registry_ref  = "uniswap_v4_position_manager_base"
  verified_hash = "0x243f9e091ddf11c7c04e28059fdbbf1bab82b72d414fafb8e096c097aaeb622a"
}

contract "state_view_base" {
  chain         = "base"
  address       = "0xA3c0c9b65baD0b08107Aa264b0f3dB444b867A71"
  registry_ref  = "uniswap_v4_state_view_base"
  verified_hash = "0xbbd5859677ef5491143133e8ed2b8faa0272f6fc2cbae94c53e79cc8c0538545"
}

contract "quoter_base" {
  chain         = "base"
  address       = "0x0d5e0F971ED27FBfF6c2837bf31316121532048D"
  registry_ref  = "uniswap_v4_quoter_base"
  verified_hash = "0x9a5c0cdd56325bef0e48cdab071a4b6a7f877e1271c2e08510998d724a038bb3"
}

contract "universal_router_base" {
  chain         = "base"
  address       = "0x6fF5693b99212Da76ad316178A184AB56D299b43"
  registry_ref  = "uniswap_universal_router_base"
  verified_hash = "0x27713951fb0660a1422b710122022d90723d883dc7b72949be79cb2957d234e0"
}

template "position" {
  use "pos" {
    template = "v4_arch.v4_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "uniswap_v4"
      receipt_asset = param.receipt_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "v4_arch.swap_exact_in"
    params = {
      chain            = param.chain
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

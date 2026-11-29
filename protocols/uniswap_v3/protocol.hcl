# Uniswap v3 Concentrated-Liquidity AMM (ERC-721 NFPM) Protocol Module.
module "clmm" {
  source  = "protocols/archetypes/clmm_dex.hcl"
  version = "1.0.0"
  sha256  = "sha256:e5f0a85c77be43f9f0f4f18481e4a22eeba9e8d1282d044958a6762bd0ed5822"
}

module "weth" {
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:bb7c22e7a4cc8ce432dd2c05b2f8da4d1e482da4477c5d309dd7ef43a57cc3a9"
}

protocol "uniswap_v3" {
  display_name            = "Uniswap v3"
  version                 = "3.0.0"
  archetype               = "clmm_v3"
  chains                  = ["mainnet", "base", "optimism", "arbitrum"]
  receipt_standard        = "erc721"
  yield_kinds             = ["swap_fees", "price_move_and_il"]
  depends_on              = ["weth"]
  requires_fungible_input = false

  discovery {
    factories     = ["uniswap_v3_factory_eth", "uniswap_v3_factory_base", "uniswap_v3_nfpm_eth", "uniswap_v3_nfpm_base"]
    events        = ["PoolCreated", "Mint", "Burn", "Swap", "IncreaseLiquidity", "DecreaseLiquidity"]
    probe_kind    = "clmm_position"
    registry_refs = ["uniswap_v3_factory_eth", "uniswap_v3_nfpm_eth", "uniswap_v3_swap_router02_eth"]
  }
}

contract "factory_eth" {
  chain         = "mainnet"
  address       = "0x1F98431c8aD98523631AE4a59f267346ea31F984"
  registry_ref  = "uniswap_v3_factory_eth"
  verified_hash = "0x4d7b8525cd5d14343fa67a732fba5b24cddba11620ca88392f4ec6c52f91fd69"
}

contract "pool_sample_eth" {
  chain         = "mainnet"
  address       = "0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640"
  registry_ref  = "uniswap_v3_pool_sample_eth"
  verified_hash = "0xa981b66c747a3d9fa29d7e200d5faaa2826960523d0e5a0df8148e8868c480b4"
}

contract "router02_eth" {
  chain         = "mainnet"
  address       = "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"
  registry_ref  = "uniswap_v3_swap_router02_eth"
  verified_hash = "0x6ec798e80f3a19de650826338677604e54d6664f44a33b53a20b22b1939f402e"
}

contract "nfpm_eth" {
  chain         = "mainnet"
  address       = "0xC36442b4a4522E871399CD717aBDD847Ab11FE88"
  registry_ref  = "uniswap_v3_nfpm_eth"
  verified_hash = "0x692e658b31cbe3407682854806658d315d61a58c7e4933a2f91d383dc00736c6"
}

contract "quoter_v2_eth" {
  chain         = "mainnet"
  address       = "0x61fFE014bA17989E743c5F6cB21bF9697530B21e"
  registry_ref  = "uniswap_v3_quoter_v2_eth"
  verified_hash = "0x06148f47d0f41a68d3bc970030a7150e5d608cfbc28d372440a2e41ce543d92b"
}

contract "factory_base" {
  chain         = "base"
  address       = "0x33128a8fC17869897dcE68Ed026d694621f6FDfD"
  registry_ref  = "uniswap_v3_factory_base"
  verified_hash = "0x95707a4ac71f20181a63ef7d180e3c625be5d20fc8f6f980befa966bad568132"
}

contract "router02_base" {
  chain         = "base"
  address       = "0x2626664c2603336E57B271c5C0b26F421741e481"
  registry_ref  = "uniswap_v3_swap_router02_base"
  verified_hash = "0x38bd640f47df62b2fd5a6755a63f4976ad847dc9b946ae0d145d21d16bb124e4"
}

contract "nfpm_base" {
  chain         = "base"
  address       = "0x03a520b32C04BF3bEEf7BEb72E919cf822Ed34f1"
  registry_ref  = "uniswap_v3_nfpm_base"
  verified_hash = "0x9177a11768996e8f951e0f0013d7165134178b15b21fb9916108f995e6c564bf"
}

contract "quoter_v2_base" {
  chain         = "base"
  address       = "0x3d4e44Eb1374240CE5F1B871ab261CD16335B76a"
  registry_ref  = "uniswap_v3_quoter_v2_base"
  verified_hash = "0xceb5b8bc35e09fc64b1c48c6b920e0d2e37d5710e4f3ef214e1a81f75acee51e"
}

template "position" {
  use "nft" {
    template = "clmm.clmm_position"
    params = {
      parent        = param.parent
      chain         = param.chain
      protocol      = "uniswap_v3"
      nft_asset     = param.nft_asset
      base_currency = param.base_currency
    }
  }
}

template "swap" {
  use "exec" {
    template = "clmm.swap_exact_in"
    params = {
      chain            = param.chain
      asset_in         = param.asset_in
      asset_out        = param.asset_out
      amount_in        = param.amount_in
      max_slippage_bps = param.max_slippage_bps
    }
  }
}

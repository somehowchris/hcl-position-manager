# Reusable Concentrated-Liquidity AMM (Uniswap v3 / Slipstream ERC-721 NFT) Archetype Module.

template "clmm_position" {
  position "clmm" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc721"
    receipt_asset    = param.nft_asset
    base_currency    = param.base_currency
    layer_kind       = "clmm_lp_nft"
  }
}

template "swap_exact_in" {
  swap "swap" {
    chain            = param.chain
    asset_in         = param.asset_in
    asset_out        = param.asset_out
    amount_in        = param.amount_in
    max_slippage_bps = param.max_slippage_bps
    gas_aware        = true
  }
}

template "rebalance_ticks" {
  update "rebalance" {
    position         = param.position
    chain            = param.chain
    tick_lower       = param.tick_lower
    tick_upper       = param.tick_upper
    max_slippage_bps = param.max_slippage_bps
    collect_fees     = true
  }
}

template "nft_balance_read" {
  contract "nfpm" {
    chain      = param.chain
    address    = param.nfpm_address
    abi_file   = "abis/standards/ERC721.json"
    abi_sha256 = "sha256:6a77233deba9fa9134344df7c8bb66f4ceb62d3630c15c2c54d95ce205e24531"
  }

  read "nft_count" {
    chain = param.chain
    call  = nfpm::balanceOf(param.owner)
  }
}

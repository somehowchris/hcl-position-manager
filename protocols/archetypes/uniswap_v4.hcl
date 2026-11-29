# Reusable Uniswap v4 Singleton PoolManager + ERC-6909 Hooks Archetype Module.

template "v4_position" {
  position "v4" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc6909"
    receipt_asset    = param.receipt_asset
    base_currency    = param.base_currency
    layer_kind       = "singleton_hook_amm"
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

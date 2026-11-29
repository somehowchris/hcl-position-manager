# Reusable Balancer v2/v3 Singleton Vault Weighted/Stable Archetype Module.

template "weighted_position" {
  position "weighted" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc20"
    receipt_asset    = param.bpt_asset
    base_currency    = param.base_currency
    layer_kind       = "weighted_pool_lp"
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

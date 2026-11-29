# Reusable Curve StableSwap-NG / CryptoSwap Archetype Module.

template "stableswap_position" {
  position "stableswap" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc20"
    receipt_asset    = param.lp_asset
    base_currency    = param.base_currency
    layer_kind       = "stableswap_lp"
  }
}

template "exchange" {
  swap "exchange" {
    chain            = param.chain
    asset_in         = param.asset_in
    asset_out        = param.asset_out
    amount_in        = param.amount_in
    max_slippage_bps = param.max_slippage_bps
    gas_aware        = true
  }
}

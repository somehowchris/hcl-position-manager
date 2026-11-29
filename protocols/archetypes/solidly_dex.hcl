# Reusable Solidly v2 (Volatile x*y=k & Stable x^3*y+y^3*x=k) + Gauge Archetype Module.

template "lp_position" {
  position "lp" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc20"
    receipt_asset    = param.lp_asset
    base_currency    = param.base_currency
    layer_kind       = "solidly_amm_lp"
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

template "claim_gauge" {
  claim "claim" {
    position     = param.position
    chain        = param.chain
    protocol     = param.protocol
    reward_asset = param.reward_asset
  }
}

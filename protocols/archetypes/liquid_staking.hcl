# Reusable Liquid Staking / Restaking Token (LST/LRT) Archetype Module.

template "lst_position" {
  position "lst" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc20"
    receipt_asset    = param.lst_asset
    base_currency    = param.base_currency
    layer_kind       = "lst_lrt"
  }
}

template "stake" {
  deposit "stake" {
    position = param.position
    chain    = param.chain
    protocol = param.protocol
    asset    = param.underlying_asset
    amount   = param.amount
  }
}

template "unstake" {
  withdraw "unstake" {
    position = param.position
    chain    = param.chain
    amount   = param.amount
  }
}

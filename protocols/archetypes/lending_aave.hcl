# Reusable Aave-Family & Isolated Pool Lending Archetype Module.

template "collateral_position" {
  position "collateral" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = param.receipt_standard
    receipt_asset    = param.receipt_asset
    base_currency    = param.base_currency
    layer_kind       = "lending_collateral"
  }
}

template "supply" {
  deposit "supply" {
    position = param.position
    chain    = param.chain
    protocol = param.protocol
    asset    = param.asset
    amount   = param.amount
  }
}

template "withdraw" {
  withdraw "withdraw" {
    position = param.position
    chain    = param.chain
    amount   = param.amount
  }
}

template "borrow" {
  borrow "borrow" {
    chain    = param.chain
    protocol = param.protocol
    asset    = param.asset
    amount   = param.amount
  }
}

template "repay" {
  repay "repay" {
    chain    = param.chain
    protocol = param.protocol
    asset    = param.asset
    amount   = param.amount
  }
}

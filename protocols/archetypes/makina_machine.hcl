# Reusable Makina Machine / Caliber / SecurityModule Archetype Module.

template "machine_position" {
  position "machine" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc4626"
    receipt_asset    = param.share_asset
    base_currency    = param.base_currency
    layer_kind       = "makina_machine"
  }
}

template "deposit_machine" {
  deposit "deposit" {
    position = param.position
    chain    = param.chain
    protocol = param.protocol
    asset    = param.accounting_asset
    amount   = param.amount
    backend  = "makina"
  }
}

template "redeem_machine" {
  withdraw "redeem" {
    position = param.position
    chain    = param.chain
    shares   = param.shares
    backend  = "makina"
  }
}

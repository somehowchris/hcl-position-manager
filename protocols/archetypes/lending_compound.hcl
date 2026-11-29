# Reusable Compound v2 / Moonwell Unitroller + mToken Lending Archetype Module.

template "supply_position" {
  position "mtoken" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc20"
    receipt_asset    = param.mtoken_asset
    base_currency    = param.base_currency
    layer_kind       = "compound_v2_supply"
  }
}

template "mint" {
  deposit "mint" {
    position = param.position
    chain    = param.chain
    protocol = param.protocol
    asset    = param.underlying_asset
    amount   = param.amount
  }
}

template "redeem" {
  withdraw "redeem" {
    position = param.position
    chain    = param.chain
    shares   = param.mtoken_amount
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

template "claim_rewards" {
  claim "claim" {
    position     = param.position
    chain        = param.chain
    protocol     = param.protocol
    reward_asset = param.reward_asset
  }
}

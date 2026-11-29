# Reusable Yield Tokenization (SY / PT / YT) Archetype Module (Pendle v4 & Spectra v2).
# Enforces fungible ERC-20 / ERC-4626 parent receipt input (`FC-04` / `E3023`).

template "sy_pt_position" {
  position "pt" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc20"
    receipt_asset    = param.pt_asset
    base_currency    = param.base_currency
    layer_kind       = "yield_tokenization_pt"
  }
}

template "enter_pt" {
  deposit "enter_pt" {
    position = param.position
    chain    = param.chain
    protocol = param.protocol
    asset    = param.sy_or_underlying
    amount   = param.amount
  }
}

template "exit_pt" {
  withdraw "exit_pt" {
    position = param.position
    chain    = param.chain
    amount   = param.amount
  }
}

template "claim_yield" {
  claim "claim_yield" {
    position     = param.position
    chain        = param.chain
    protocol     = param.protocol
    reward_asset = param.reward_asset
  }
}

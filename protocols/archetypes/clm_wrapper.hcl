# Reusable Fungible ERC-20 CLM Wrapper Archetype Module (bridges non-fungible ERC-721 CLMM LP
# into fungible ERC-20 shares composable with Pendle SY / Spectra / ERC-4626 vaults).

template "clm_position" {
  position "clm" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    underlying_proto = param.underlying_proto
    receipt_standard = "erc20"
    receipt_asset    = param.clm_share_asset
    base_currency    = param.base_currency
    layer_kind       = "clmm_vault_wrapper"
  }
}

template "deposit_clm" {
  deposit "enter_clm" {
    position = param.position
    chain    = param.chain
    protocol = param.protocol
    asset    = param.deposit_asset
    amount   = param.amount
  }
}

template "withdraw_clm" {
  withdraw "exit_clm" {
    position = param.position
    chain    = param.chain
    shares   = param.shares
  }
}

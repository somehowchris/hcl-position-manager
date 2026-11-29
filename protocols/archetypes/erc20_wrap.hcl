# Reusable Wrapped-Native (WETH9 / OP Stack) Archetype Module.
# Parameterized purely via `template` blocks — zero hardcoded protocol addresses.

template "wrap_position" {
  position "wrapped" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc20"
    receipt_asset    = param.wrapped_asset
    base_currency    = param.base_currency
    layer_kind       = "wrapped_native"
  }
}

template "wrap_native" {
  deposit "wrap" {
    position = param.position
    chain    = param.chain
    protocol = param.protocol
    asset    = param.native_asset
    amount   = param.amount
  }
}

template "unwrap_native" {
  withdraw "unwrap" {
    position = param.position
    chain    = param.chain
    amount   = param.amount
  }
}

template "erc20_balance_read" {
  contract "token" {
    chain      = param.chain
    address    = param.token_address
    abi_file   = "abis/standards/ERC20.json"
    abi_sha256 = "sha256:fe2b039dbbc74093efa0b46b7d1d9826e4db2ba0a3c9f1645b63db218ae16d4a"
  }

  read "balance" {
    chain = param.chain
    call  = token::balanceOf(param.owner)
  }
}

template "wrap_and_transfer" {
  contract "weth_token" {
    chain      = param.chain
    address    = param.weth_address
    abi_file   = "abis/weth/WETH9.json"
    abi_sha256 = "sha256:7c17b8776f3fdc968f1033e0a3c6996c767f44c1abae4f67530287b88c08ceb4"
  }

  call "deposit_weth" {
    chain = param.chain
    call  = weth_token::deposit()
    value = param.amount
  }

  call "transfer_weth" {
    chain = param.chain
    call  = weth_token::transfer(param.recipient, param.amount)
  }
}

# Reusable ERC-4626 Tokenized Vault Archetype Module.
# Any built-in OR brand-new custom `.hcl` vault protocol can import and compose these templates
# with ZERO Rust adapter code or enum variants required!

template "vault_position" {
  position "vault" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc4626"
    receipt_asset    = param.share_asset
    base_currency    = param.base_currency
    layer_kind       = "erc4626_vault"
  }
}

template "deposit_erc4626" {
  contract "vault_contract" {
    chain      = param.chain
    address    = param.vault_address
    abi_file   = "abis/standards/ERC4626.json"
    abi_sha256 = "sha256:605868a3b9fe800021f71f4e7dcba30e07314ae5d6630d77f6624a4d76a0dade"
  }

  position "vault" {
    parent           = param.parent
    chain            = param.chain
    protocol         = param.protocol
    receipt_standard = "erc4626"
    receipt_asset    = param.share_asset
    base_currency    = param.base_currency
    layer_kind       = "erc4626_vault"
  }

  call "deposit" {
    chain = param.chain
    call  = vault_contract::deposit(param.assets, param.receiver)
  }
}

template "redeem_erc4626" {
  contract "vault_contract" {
    chain      = param.chain
    address    = param.vault_address
    abi_file   = "abis/standards/ERC4626.json"
    abi_sha256 = "sha256:605868a3b9fe800021f71f4e7dcba30e07314ae5d6630d77f6624a4d76a0dade"
  }

  call "redeem" {
    chain = param.chain
    call  = vault_contract::redeem(param.shares, param.receiver, param.owner)
  }
}

template "preview_redeem" {
  contract "vault_contract" {
    chain      = param.chain
    address    = param.vault_address
    abi_file   = "abis/standards/ERC4626.json"
    abi_sha256 = "sha256:605868a3b9fe800021f71f4e7dcba30e07314ae5d6630d77f6624a4d76a0dade"
  }

  read "preview" {
    chain = param.chain
    call  = vault_contract::previewRedeem(param.shares)
  }
}

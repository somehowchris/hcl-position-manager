# The same semantics and bounds are replayed on Ethereum and Base.
strategy "one_venue" {
  accounting_asset = asset.weth
  equity           = units("1", asset.weth)
  atomic           = true

  liquidity {
    provider = lender.aave_simple
    max_fee  = units("0.001", asset.weth)
  }

  position "aave" {
    collateral = units("1.5", asset.weth)
    collateral_floor = units("1.499999999999999", asset.weth)
    borrow     = settle_flash(units("0", asset.weth))
    debt_cap   = units("0.51", asset.weth)
    min_health = "2"
  }

  unwind {
    flash_cap      = units("0.515", asset.weth)
    weth_repay_cap = units("0.51", asset.weth)
    usdc_repay_cap = units("0", asset.usdc)
    min_equity_out = units("0.99", asset.weth)
  }
}

strategy "two_venues" {
  accounting_asset = asset.weth
  equity           = units("1.005", asset.weth)
  atomic           = true

  liquidity {
    provider = lender.morpho_blue
    max_fee  = units("0", asset.usdc)
  }

  position "aave" {
    collateral = units("0.4", asset.weth)
    collateral_floor = units("0.399999999999999", asset.weth)
    borrow     = units("0.2", asset.weth)
    debt_cap   = units("0.201", asset.weth)
    min_health = "1.5"
  }

  yield_sleeve {
    supply = units("500", asset.usdc)
    floor  = units("499.999999", asset.usdc)
  }

  cash_reserve {
    input = units("0.005", asset.weth)
    min_output = units("5", asset.usdc)
  }

  position "morpho" {
    collateral = units("0.8", asset.weth)
    collateral_floor = units("0.8", asset.weth)
    borrow     = settle_flash(units("0", asset.usdc))
    debt_cap   = units("502", asset.usdc)
    min_health = "1.5"
  }

  unwind {
    flash_cap      = units("502", asset.usdc)
    weth_repay_cap = units("0.201", asset.weth)
    usdc_repay_cap = units("502", asset.usdc)
    min_equity_out = units("0.99", asset.weth)
  }
}

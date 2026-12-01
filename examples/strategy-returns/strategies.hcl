# Fixture aliases and precisions. Bind to protocol instances and chain addresses in HPM.
asset "nvdac" {
  chain_id = 8453
  decimals = 6
}
asset "usdc" {
  chain_id = 8453
  decimals = 6
}
asset "weth" {
  chain_id = 8453
  decimals = 18
}
asset "wsteth" {
  chain_id = 8453
  decimals = 18
}
asset "reward" {
  chain_id = 8453
  decimals = 18
}

strategy "grow_backing" {
  denomination    = asset.nvdac
  horizon_seconds = 2592000
  cooldown_seconds = 14400
  min_advantage   = units("0.005", asset.nvdac)
  max_cost        = units("0.04", asset.nvdac)

  trigger = all(
    proceeds_at_least(units("0.50", asset.nvdac)),
    any(elapsed_since_settlement(604800), piggyback()),
  )

  leg "backing" {
    role  = "collateral"
    asset = asset.nvdac
  }
  leg "credit" {
    role  = "debt"
    asset = asset.usdc
  }
  leg "carry" {
    role      = "yield"
    asset     = asset.usdc
    funded_by = leg.credit
  }

  allocate "carry_to_backing" {
    from       = leg.carry
    to         = leg.backing
    weight_bps = 10000
  }

  finance "deploy_added_capacity" {
    collateral     = leg.backing
    debt           = leg.credit
    deploy         = leg.carry
    target_ltv_bps = 4500
    min_health_bps = 14000
    max_borrow     = units("80", asset.usdc)
    min_advantage  = units("0.001", asset.nvdac)
  }
}

strategy "split_layer_returns" {
  denomination    = asset.weth
  horizon_seconds = 2592000
  cooldown_seconds = 3600
  min_advantage   = units("0.001", asset.weth)
  max_cost        = units("0.02", asset.weth)
  trigger         = any(proceeds_at_least(units("0.2", asset.weth)), piggyback())

  leg "lp" {
    role  = "yield"
    asset = asset.weth
  }
  leg "tranche" {
    role  = "yield"
    asset = asset.weth
  }
  leg "staking" {
    role  = "yield"
    asset = asset.wsteth
  }
  leg "reserve" {
    role  = "reserve"
    asset = asset.wsteth
  }

  allocate "lp_to_staking" {
    from       = leg.lp
    to         = leg.staking
    weight_bps = 7500
  }
  allocate "lp_to_reserve" {
    from       = leg.lp
    to         = leg.reserve
    weight_bps = 2500
  }
  allocate "tranche_to_staking" {
    from       = leg.tranche
    to         = leg.staking
    weight_bps = 10000
  }
}

strategy "repay_from_rewards" {
  denomination    = asset.usdc
  horizon_seconds = 2592000
  cooldown_seconds = 3600
  min_advantage   = units("0.50", asset.usdc)
  max_cost        = units("2", asset.usdc)
  trigger         = elapsed_since_settlement(86400)

  leg "borrow" {
    role  = "debt"
    asset = asset.usdc
  }

  allocate "incentives_to_debt" {
    from       = leg.borrow
    to         = leg.borrow
    weight_bps = 10000
  }
}

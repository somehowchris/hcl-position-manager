# Example 04 — Staked AERO (sAERO) on aero.xyz with an 80 / 20 revenue split into Makina's "Mag 7" vaults
#
# TARGET GRAMMAR, schema 2.0.0. This file does NOT compile with today's `hpm`.
# It is the second north star of openspec/changes/declarative-desired-state/IMPLEMENTATION_PLAN.md (§11)
# and sits in a subfolder so the CI check over `examples/*.hcl` does not pick it up.
#
# Declared here: three sAERO stakes, how each spreads its allocation power across pools, seven Makina
# vault positions, and one rule for what happens to revenue.
# Not declared: claims, swaps, deposits, re-allocation, term extension, cooldown timing, eligibility
# checks. The engine derives those; see "What the engine derives" at the end.
#
# The holder and the allocation mirror a real account as read on Base on 2026-11-30. That account is
# held-out benchmark HO-02. The owner approved using it here to test this path (plan decision D6); it
# must still not appear in `crates/`, `bins/` or the public docs (ADR-010).
#
# Bind the existing stakes before the first plan:
#   hpm import position.stake_nvda   10056
#   hpm import position.stake_stocks 10079
#   hpm import position.stake_majors 15362
#
# Protocol facts in the comments can change. The engine re-reads them for every plan. They were
# checked on a fork by scripts/base-anvil/aero_stake_spike.sh.

workspace "saero_revenue_split" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}

account "holder" {
  kind    = "eoa"
  address = "0xa7c03283e48e1bcd70f7c648ea8781fe0f343ae4"
}

# aero.xyz: the post-merger Aero contracts (AERO, sAERO, Voter). The `aerodrome_*` modules pin the
# pre-merger contracts, whose gauges stopped paying when Aero launched on 2026-10-21.
module "aero" {
  source  = "protocols/aero/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:TO-BE-PINNED"
}

# Makina Machines on Base, including the seven Dialectic tokenized-stock vaults.
module "makina" {
  source  = "protocols/makina/protocol.hcl"
  version = "3.0.0"
  sha256  = "sha256:TO-BE-PINNED"
}

asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

risk_mandate "guard" {
  chains           = ["base"]
  protocols        = ["aero", "makina"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
  recipients       = []                 # no funds may leave to an external address
}

# --- The stakes ------------------------------------------------------------------------------
#
# `term = "max"` keeps each stake at the four-year maximum: a fixed stake loses allocation power as
# it runs down, so the engine extends it, at most once a week. `term = "permanent"` is the other
# choice: no decay and no extensions, but harder to leave. The engine never switches between them.
# `allocation` is the share of allocation power per pool and must sum to 100 %. Aero stores absolute
# AERO per gauge, so every change to the staked amount makes it drift.
#
# A stake cannot be reduced or withdrawn before it ends. Removing a block below stops managing that
# stake; it does not unwind it.

position "stake_nvda" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = "0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC", share = bps(10000) }, # USDC / NVDAc
  ]
}

position "stake_stocks" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = "0x880dB7Dda4407D99508574E680d067D1164B3cFE", share = bps(2084) }, # USDC / SPCXc
    { pool = "0xd072410fa13D242e1d53721Bcf7AF02e3455DC96", share = bps(2084) }, # USDC / METAc
    { pool = "0x16c70F04C3080a127486Cdf5a4C33c066bBF47C3", share = bps(2084) }, # USDC / GOOGLc
    { pool = "0x2836e062a3fe75943a7F4A552E2365b98E414E75", share = bps(2083) }, # USDC / SNDKc
    { pool = "0x599C4225FE90214795a0be228D20d7680f8CED15", share = bps(1665) }, # USDC / ANTc
  ]
}

position "stake_majors" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = "0xD448990883e3Bf9cDD8ebCA368A3ECF9D629aAf7", share = bps(2000) }, # USDC / USDT
    { pool = "0x422dF9aa896e883c9CDcBad309C0785b7364A1cF", share = bps(2000) }, # AERO / USDC
    { pool = "0xe6A7317DF4A9a7540663B99A07d1e019CAa8Afa4", share = bps(2000) }, # AERO / cbBTC
    { pool = "0x41e21950362B1014bC629252ecFFF8fcA5F1646C", share = bps(2000) }, # USDC / MUc
    { pool = "0x5e3C5083F27654FaC92126CB3fBD8773306cD90D", share = bps(2000) }, # cbETH / cbBTC
  ]
}

# --- The seven vaults ------------------------------------------------------------------------

locals {
  mag7 = {
    aapl  = makina.machine.yaaplc
    amzn  = makina.machine.yamznc
    googl = makina.machine.ygooglc
    meta  = makina.machine.ymetac
    msft  = makina.machine.ymsftc
    nvda  = makina.machine.ynvdac
    tsla  = makina.machine.ytslac
  }
}

# No size is declared: each vault position is managed as it stands and grows through the rule below.
position "mag7" {
  for_each = local.mag7
  type     = makina.machine_position
  chain    = "base"
  machine  = each.value
}

# --- What happens to revenue -----------------------------------------------------------------

policy "compound" "revenue" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard

  scope {
    positions = [position.stake_nvda, position.stake_stocks, position.stake_majors]
  }

  trigger {
    mode = "threshold_optimal"          # act only when the revenue outweighs gas and swap costs
  }

  # 80 %: buy AERO, add it to the stake that earned it, re-apply that stake's allocation.
  distribute {
    share = bps(8000)
    to    = "source"
  }

  # 20 %: to the vaults, by where the revenue came from. Revenue from the USDC / NVDAc pool goes to
  # the NVDAc vault, and so on. Revenue from a pool with no matching vault is spread over the vaults
  # in the same proportions as the matched revenue.
  distribute {
    share     = bps(2000)
    to        = position.mag7
    weights   = "by_origin"
    unmatched = "pro_rata"              # or "source" to compound it instead
  }
}

# --- What the engine derives -----------------------------------------------------------------
#
#  1. Observe   Stake amount, term and power; booked versus unbooked power; per-gauge amounts; cooldown
#               left; claimable fees and incentive programs per gauge; vault gates; pool depth.
#  2. Claim     One revenue claim per stake, listing every gauge's reward manager and paying the
#               holder. Revenue arrives as each pool's two tokens (for example USDC and NVDAc) plus
#               any incentive tokens.
#  3. Split     The claim's receipt lists the exact amount per pool and token. Each amount is split
#               80 / 20 in integer units and keeps the pool it came from.
#  4. Compound  Swap the 80 % into AERO, increase the stake, then re-allocate in one call: the new
#               power is idle until it is assigned, and gauge amounts must again sum exactly to the
#               stake.
#  5. Cooldown  An allocation change is allowed once per 47 hours per stake, and a call inside that
#               window reverts. Compounding waits for it, so new power never sits idle, and a
#               re-weighting rides on the same change.
#  6. Deposit   For each vault, use revenue already in its stock token first, swap the rest from USDC
#               through the USDC pool, then deposit with a minimum-shares bound.
#  7. Gates     Refuse the deposit, with the reason, if the vault's whitelist is on and the holder is
#               not listed, if the sanctions check fails, or if the share cap has no room.
#  8. Extend    Extend the term when it has decayed by a week or more. The longer term reaches the
#               pools with the next allocation change, so the two go together.
#  9. Dust      A bucket too small to be worth a transaction carries over to the next round.
# 10. Rounds    On an EOA this takes two approvals: the claim, then everything else, where all swaps
#               are one router transaction that ends in balance checks. On a Safe it is one guarded
#               batch.
# 11. Check     After an allocation the engine reads the amount per pool back. Aero parks an
#               allocation it cannot route (an inactive pool) without failing, so success alone
#               proves nothing.
#
# With this allocation only three vaults are fed (NVDAc, GOOGLc, METAc), because the stakes direct no
# power to pools of the other four stocks.
#
# Not checked by `hpm`: legal eligibility for the vaults. They are offered only to verified users in
# eligible jurisdictions outside the United States. That is the holder's responsibility.
#
# The stock tokens are Base-native precompile tokens (B20). Stock Foundry cannot execute them; fork
# proofs must use the pinned build in scripts/base-anvil. The in-process simulator cannot execute
# them yet, so steps 2, 4 and 6 cannot be certified by `hpm` until it can.

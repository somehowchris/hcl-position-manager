# Example 04 — Staked AERO (sAERO) on aero.xyz with an 80 / 20 revenue split into Makina's "Mag 7" vaults
#
# TARGET GRAMMAR, schema 2.0.0. This file does NOT compile with today's `hpm`.
# It is the second north star of openspec/changes/declarative-desired-state/IMPLEMENTATION_PLAN.md (§11)
# and sits in a subfolder so the CI check over `examples/*.hcl` does not pick it up.
#
# Declared here: three sAERO stakes, how each spreads its allocation power across pools, seven Makina
# vault positions, and one policy for what happens to revenue, which the three stakes share.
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
# pre-merger contracts, whose gauges stopped paying when Aero launched on 2026-10-21. The module also
# names the pools a stake can allocate to (`aero.pool.<name>`) and pins each one's address and code.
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

# The strategy's one risk mandate: the policy below names it, and every plan, swap and approval
# gate is bounded by it.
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
# Pools are named by the aero module, which pins each one's address and code, so a typo cannot send
# power to a lookalike. If a named pool's code stops matching its pin, the engine leaves that stake
# alone until it matches again: no claim, re-allocation, increase or extension, and no new stake is
# created on it. The pin is checked again just before a create, allocation, increase or extension is
# signed. A pool the module does not name can be given by address instead, for example
# `{ pool = "0x…", share = bps(500) }`; it has no code pin and, like every pool, is accepted only while
# Aero's registry shows a live gauge for it. While a gauge is not live, the stake is neither
# re-allocated nor increased nor extended.
#
# `compound { policy = policy.revenue }` hands the stake's revenue to the shared policy at the end of this
# file; the stake is that policy's "source". Removing the line stops compounding the stake: its unspent
# revenue stops being earmarked and becomes free balance in the holder's wallet. Moving the policy's body
# into the stake as an inline `compound` block does the same once, because the policy's name changes.
#
# A stake cannot be reduced or withdrawn before it ends. Removing a block below stops managing that
# stake; it does not unwind it.

position "stake_nvda" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = aero.pool.usdc_nvdac, share = bps(10000) },
  ]

  compound { policy = policy.revenue }
}

position "stake_stocks" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = aero.pool.usdc_spcxc,  share = bps(2084) },
    { pool = aero.pool.usdc_metac,  share = bps(2084) },
    { pool = aero.pool.usdc_googlc, share = bps(2084) },
    { pool = aero.pool.usdc_sndkc,  share = bps(2083) },
    { pool = aero.pool.usdc_antc,   share = bps(1665) },
  ]

  compound { policy = policy.revenue }
}

position "stake_majors" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = aero.pool.usdc_usdt,   share = bps(2000) },
    { pool = aero.pool.aero_usdc,   share = bps(2000) },
    { pool = aero.pool.aero_cbbtc,  share = bps(2000) },
    { pool = aero.pool.usdc_muc,    share = bps(2000) },
    { pool = aero.pool.cbeth_cbbtc, share = bps(2000) },
  ]

  compound { policy = policy.revenue }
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

# No size is declared: each vault position is managed as it stands and grows through the policy below.
# The vaults earn no claimable revenue, so they attach no policy of their own.
position "mag7" {
  for_each = local.mag7
  type     = makina.machine_position
  chain    = "base"
  machine  = each.value
}

# --- What happens to revenue -----------------------------------------------------------------
#
# One policy for the three stakes. It lists no sources: each stake attaches it with its `compound` line
# above. Each stake is claimed only when its own revenue outweighs its own costs, and the stakes that are
# due are claimed together. Their revenue is pooled per leg: stake_majors' pools match no vault, so its
# 20 % is spread by the value the stock stakes' revenue matched in the same round, and carries over if
# nothing matched.

policy "compound" "revenue" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard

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
#               left; claimable fees and incentive programs per gauge; vault gates; pool depth; the
#               code of every named pool, and of the implementation it clones, against their pins.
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

# Example 07 — Optimism Velodrome v2 Stablecoin LP (sAMMV2-USDC/DOLA) + Liveness-Gated Gauge Stake & Residual VELO Claim
#
# Demonstrates:
#   - Pinning `protocols/velodrome_v2/protocol.hcl` to its exact ADR-025 SHA-256 digest
#   - Live-verified Optimism Mainnet (chain_id = 10) token, `sAMMV2-USDC/DOLA` LP, and Gauge addresses
#     (verified via `cast` at Optimism block `160288786`):
#       * LP pool: `0xA56a25Dee5B3199A9198Bbd48715EE3D0ed98378` (`PoolFactory 0xF104...FF5a -> getPool(USDC, DOLA, true)`,
#         `stable() == true`, `decimals() == 18`, `PoolFactory.isPaused() == false`, balanced live reserves
#         `10,544.27 USDC` / `14,777.69 DOLA`, `getAmountOut(1000 USDC) = 1001.56 DOLA`)
#       * Gauge:   `0x853CAcEc83e4183eF78d6b64ccca3de365861CaF` (`Voter 0x41C9...Bf3C -> gauges(pool)`,
#         `stakingToken() == pool`, `rewardToken() == VELO`, `Voter.isAlive(gauge) == false` — all 846/846 legacy
#         Velodrome v2 gauges were sunset during the Oct 21-22, 2026 Velodrome/Aerodrome->Aero migration with
#         final `periodFinish = 1792627200` and `gauge.left() == 0`; `deposit()` reverts `NotAlive` while
#         `getReward(owner)` remains non-reverting for harvesting residual accrued VELO)
#   - Explicit liveness gate (`input "gauge_is_alive"`, default `false` matching live `Voter.isAlive(gauge)`):
#       * Under live default (`gauge_is_alive = false`), `gauge_stake_eligible = false` prunes `stake_lp_in_gauge`
#         (zero reverting `NotAlive` deposits!) and zeroes prospective emissions APR (`effective_velo_apr_bps = 0 bps`),
#         while AMM LP minting (`swap` + `add_velodrome_stable_lp`) and residual `claim_velo_emissions` remain operational.
#       * Passing `--var gauge_is_alive=true` enables gauge staking and prospective VELO APR for an alive gauge or
#         pre-migration historical fork replay.
#   - Exact dust-free 50/50 stablecoin split with an executable per-leg minimum (`min_leg_usdc`, default 1 USDC)
#     so micro-dust inputs (e.g. `--var total_capital_usdc=0.000002`) cleanly gate `should_deploy_lp = false` with
#     0 LP deployment actions (add `--var existing_staked_lp_usdc=0` to also disable residual reward harvesting for 0 total actions)
#   - Honest 3-level custody tree (`usdc_op_wallet` -> `velodrome_lp_pos` -> `velodrome_gauge_stake`) without a fake
#     ERC-20 gauge token: Velodrome v2 `Gauge` contracts are NOT ERC-20 tokens (`symbol()`/`decimals()` revert) and
#     account for staked LP via an internal `balanceOf(address)` mapping over `asset.velo_samm_usdc_dola_lp`
#   - Conditional VELO gauge emission harvest explicitly binding `gauge = address("0x853CAcEc83e4183eF78d6b64ccca3de365861CaF")`
#     (non-zero `IrOp::Claim.gauge`) and gated by ALL THREE checks:
#       1) Existing staked gauge principal: `existing_staked_lp_usdc > 0` (`has_staked_gauge_position`)
#       2) Operator minimum floor: `accrued_velo_usdc >= min_claim_usdc`
#       3) Optimism L2 + L1 DA gas drag check: `(op_l2_gas + op_l1_da_gas) <= accrued * max_gas_drag_bps`

workspace "example_07_optimism_velodrome_v2_lp" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_op
  owner           = "0x1111111111111111111111111111111111111111"
}

module "velodrome_v2" {
  source  = "protocols/velodrome_v2/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:9f7b1c56c106647b49b6f6c15d11e38f899d68a6e42e73650c42f356aa151249"
}

asset "usdc_op" {
  chain    = "optimism"
  address  = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"
  decimals = 6
  symbol   = "USDC"
}

asset "dola_op" {
  chain    = "optimism"
  address  = "0x8aE125E8653821E851F12A49F7765db9a9ce7384"
  decimals = 18
  symbol   = "DOLA"
}

asset "velo_op" {
  chain    = "optimism"
  address  = "0x9560e827aF36c94D2Ac33a39bCE1Fe78631088Db"
  decimals = 18
  symbol   = "VELO"
}

asset "velo_samm_usdc_dola_lp" {
  chain            = "optimism"
  address          = "0xA56a25Dee5B3199A9198Bbd48715EE3D0ed98378"
  decimals         = 18
  symbol           = "sAMMV2-USDC/DOLA"
  receipt_standard = "erc20"
}

risk_mandate "op_velodrome_stable_lp_guard" {
  chains             = ["optimism"]
  protocols          = ["velodrome_v2"]
  max_slippage_bps   = bps(50)
  max_drain_bps      = bps(75)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 15000
    borrow                 = "forbidden"
  }
}

input "total_capital_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("1000", asset.usdc_op)
  description = "Total Optimism native USDC deployed 50/50 into Velodrome v2 sAMMV2-USDC/DOLA LP (~4% of ~$25.3k live pool TVL at OP block 160288786)"
}

input "min_leg_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("1", asset.usdc_op)
  description = "Minimum executable USDC-equivalent size required on BOTH 50/50 LP legs (guards against uneconomic micro-dust deposits)"
}

input "gauge_is_alive" {
  type        = "bool"
  default     = false
  description = "Live `Voter.isAlive(gauge)` liveness flag (verified `false` at OP block 160288786 after the Oct 21-22, 2026 Velodrome/Aerodrome->Aero migration ended emissions at `periodFinish = 1792627200` with `gauge.left() = 0`; set `true` only for an alive gauge or pre-migration fork)"
}

input "existing_staked_lp_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("1000", asset.usdc_op)
  description = "Existing sAMMV2-USDC/DOLA LP principal already staked in gauge 0x853C...1CaF with residual claimable VELO rewards (must be > 0 to claim; `getReward(owner)` remains non-reverting post-sunset)"
}

input "velo_emissions_apr_bps" {
  type        = "bps"
  default     = bps(950)
  description = "Reference VELO emission APR when `gauge_is_alive = true` (950 = 9.50%; automatically zeroed to `0 bps` when `gauge_is_alive = false`)"
}

input "accrued_velo_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("45", asset.usdc_op)
  description = "Current pending claimable residual VELO gauge rewards valued in Optimism USDC"
}

input "min_claim_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("25", asset.usdc_op)
  description = "Minimum accrued VELO reward value required before triggering a gauge claim"
}

input "op_l2_gas_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("0.04", asset.usdc_op)
  description = "Optimism L2 execution gas cost for gauge claim + VELO -> USDC swap"
}

input "op_l1_da_gas_usdc" {
  type        = "quantity<asset.usdc_op>"
  default     = units("0.11", asset.usdc_op)
  description = "Optimism L1 blob/calldata data-availability fee component per harvest transaction"
}

input "max_gas_drag_bps" {
  type        = "bps"
  default     = bps(100)
  description = "Maximum allowed L2 + L1 DA gas drag relative to claimed VELO value (100 = 1.00%)"
}

input "velo_swap_fee_bps" {
  type        = "bps"
  default     = bps(20)
  description = "Expected VELO -> USDC swap fee + price impact in basis points (20 = 0.20%)"
}

locals {
  # Dust-free 50/50 integer split with executable per-leg minimum (`min_leg_usdc > 0` and BOTH legs >= min_leg_usdc):
  # prevents micro-dust capital (e.g. `0.000002 USDC`) from emitting LP deployment actions.
  min_leg_valid         = input.min_leg_usdc > units("0", asset.usdc_op)
  usdc_leg_raw          = mul_div_down(input.total_capital_usdc, 1, 2)
  dola_swap_in_raw      = sub(input.total_capital_usdc, local.usdc_leg_raw)
  should_deploy_lp      = local.min_leg_valid && local.usdc_leg_raw >= input.min_leg_usdc && local.dola_swap_in_raw >= input.min_leg_usdc
  gauge_stake_eligible  = local.should_deploy_lp && input.gauge_is_alive
  usdc_leg_amount       = local.should_deploy_lp ? local.usdc_leg_raw : units("0", asset.usdc_op)
  dola_swap_in_usdc     = local.should_deploy_lp ? local.dola_swap_in_raw : units("0", asset.usdc_op)
  deployed_capital_usdc = add(local.usdc_leg_amount, local.dola_swap_in_usdc)
  unallocated_usdc      = sub(input.total_capital_usdc, local.deployed_capital_usdc)
  split_sum_usdc        = add(local.deployed_capital_usdc, local.unallocated_usdc)

  # Optimism L2 + L1 DA total gas cost and conservative ceiling swap friction.
  total_claim_gas_usdc      = add(input.op_l2_gas_usdc, input.op_l1_da_gas_usdc)
  max_allowed_gas_usdc      = apply_bps_down(input.accrued_velo_usdc, input.max_gas_drag_bps)
  velo_swap_fee_usdc        = apply_bps_up(input.accrued_velo_usdc, input.velo_swap_fee_bps)
  total_claim_friction_usdc = add(local.total_claim_gas_usdc, local.velo_swap_fee_usdc)
  net_claim_proceeds_usdc   = input.accrued_velo_usdc > local.total_claim_friction_usdc ? sub(input.accrued_velo_usdc, local.total_claim_friction_usdc) : units("0", asset.usdc_op)

  # Triple residual harvest gate:
  #   1) An existing staked gauge position (`existing_staked_lp_usdc > 0`) holds accrued VELO rewards
  #   2) Accrued reward value clears `min_claim_usdc`
  #   3) Optimism L2 + L1 DA gas stays within `max_gas_drag_bps` and leaves strictly positive net proceeds
  has_staked_gauge_position = input.existing_staked_lp_usdc > units("0", asset.usdc_op)
  min_claim_ok              = input.accrued_velo_usdc >= input.min_claim_usdc
  gas_threshold_ok          = local.total_claim_gas_usdc <= local.max_allowed_gas_usdc && local.net_claim_proceeds_usdc > units("0", asset.usdc_op)
  should_claim_velo         = local.has_staked_gauge_position && local.min_claim_ok && local.gas_threshold_ok

  # Prospective VELO emission yield strictly gated on `gauge_is_alive` (0 bps / 0 USDC on sunset gauges!).
  effective_velo_apr_bps      = input.gauge_is_alive ? input.velo_emissions_apr_bps : bps(0)
  projected_annual_velo_usdc  = apply_bps_down(local.deployed_capital_usdc, local.effective_velo_apr_bps)
  projected_monthly_velo_usdc = mul_div_down(local.projected_annual_velo_usdc, 1, 12)
}

# === Hierarchical Optimism Custody Tree (Wallet -> Unstaked LP -> Gauge Accounting Position) ===

position "usdc_op_wallet" {
  chain            = "optimism"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_op
  base_currency    = asset.usdc_op
  layer_kind       = "funding_root"
}

use "velodrome_lp_pos" {
  template = "velodrome_v2.position"
  params = {
    parent        = position.usdc_op_wallet
    lp_asset      = asset.velo_samm_usdc_dola_lp
    base_currency = asset.usdc_op
  }
}

# Velodrome v2 gauge accounting position (`Voter.gauges(pool) = 0x853CAcEc83e4183eF78d6b64ccca3de365861CaF`).
# Velodrome v2 `Gauge` contracts are NOT ERC-20 tokens (`symbol()`/`decimals()` revert); they track
# staked `sAMMV2-USDC/DOLA` LP principal via an internal `balanceOf(address)` mapping while custoding
# the real ERC-20 LP receipt token (`asset.velo_samm_usdc_dola_lp`).
position "velodrome_gauge_stake" {
  parent           = position.velodrome_lp_pos.lp.lp
  chain            = "optimism"
  protocol         = "velodrome_v2"
  receipt_standard = "erc20"
  receipt_asset    = asset.velo_samm_usdc_dola_lp
  pool_address     = "0x853CAcEc83e4183eF78d6b64ccca3de365861CaF"
  base_currency    = asset.usdc_op
  layer_kind       = "solidly_gauge_stake"
}

# === Stablecoin 50/50 Deployment & Liveness-Gated Gauge Staking Actions ===

swap "swap_usdc_to_dola" {
  when             = local.should_deploy_lp
  chain            = "optimism"
  asset_in         = asset.usdc_op
  asset_out        = asset.dola_op
  amount_in        = local.dola_swap_in_usdc
  max_slippage_bps = bps(15)
  gas_aware        = true
}

deposit "add_velodrome_stable_lp" {
  when     = local.should_deploy_lp
  position = position.velodrome_lp_pos.lp.lp
  chain    = "optimism"
  protocol = "velodrome_v2"
  assets = {
    (asset.usdc_op) = local.usdc_leg_amount
    (asset.dola_op) = swap.swap_usdc_to_dola.outputs.amount_out
  }
}

# Stake newly minted `sAMMV2-USDC/DOLA` LP shares into the Velodrome v2 gauge ONLY when
# `gauge_is_alive == true` (fail-closed by default because `Voter.isAlive(0x853C...1CaF) == false`
# at OP block 160288786 and `deposit()` reverts `NotAlive`).
deposit "stake_lp_in_gauge" {
  when     = local.gauge_stake_eligible
  position = position.velodrome_gauge_stake
  chain    = "optimism"
  protocol = "velodrome_v2"
  assets = {
    (asset.velo_samm_usdc_dola_lp) = deposit.add_velodrome_stable_lp.outputs.receipt_shares
  }
}

# === Conditional Residual VELO Gauge Claim & Liquidation (Explicit Non-Zero Gauge Address) ===

claim "claim_velo_emissions" {
  when         = local.should_claim_velo
  position     = position.velodrome_gauge_stake
  chain        = "optimism"
  protocol     = "velodrome_v2"
  gauge        = address("0x853CAcEc83e4183eF78d6b64ccca3de365861CaF")
  reward_asset = asset.velo_op
}

swap "swap_velo_to_usdc" {
  when             = local.should_claim_velo
  chain            = "optimism"
  asset_in         = asset.velo_op
  asset_out        = asset.usdc_op
  amount_in        = claim.claim_velo_emissions.outputs.claimed_amount
  max_slippage_bps = bps(40)
  gas_aware        = true
}

# === Evaluated Outputs ===

output "usdc_leg_amount" {
  value       = local.usdc_leg_amount
  description = "Exact floor-half Optimism USDC retained for the USDC side of sAMMV2-USDC/DOLA"
}

output "dola_swap_in_usdc" {
  value       = local.dola_swap_in_usdc
  description = "Exact Optimism USDC swapped into DOLA (absorbs 0..1 micro-USDC remainder)"
}

output "unallocated_usdc" {
  value       = local.unallocated_usdc
  description = "Retained Optimism USDC when `should_deploy_lp` is false (both legs must clear `min_leg_usdc`)"
}

output "split_sum_usdc" {
  value       = local.split_sum_usdc
  description = "Verified dust-free integer sum `usdc_leg_amount + dola_swap_in_usdc + unallocated_usdc == total_capital_usdc`"
}

output "should_deploy_lp" {
  value       = local.should_deploy_lp
  description = "Whether `min_leg_usdc > 0` and BOTH 50/50 stablecoin legs clear `min_leg_usdc`, authorizing swap + LP mint"
}

output "gauge_is_alive" {
  value       = input.gauge_is_alive
  description = "Verified `Voter.isAlive(0x853C...1CaF)` flag (`false` at OP block 160288786 post-Aero migration; `true` enables staking)"
}

output "gauge_stake_eligible" {
  value       = local.gauge_stake_eligible
  description = "Whether BOTH `should_deploy_lp` and `gauge_is_alive` hold, authorizing `stake_lp_in_gauge` without `NotAlive` revert"
}

output "total_claim_gas_usdc" {
  value       = local.total_claim_gas_usdc
  description = "Combined Optimism L2 execution + L1 DA gas cost per VELO harvest"
}

output "max_allowed_gas_usdc" {
  value       = local.max_allowed_gas_usdc
  description = "Maximum permitted harvest gas under `max_gas_drag_bps` (`floor(accrued * drag_bps / 10000)`)"
}

output "velo_swap_fee_usdc" {
  value       = local.velo_swap_fee_usdc
  description = "Conservative ceiling-rounded VELO -> USDC swap fee drag"
}

output "net_claim_proceeds_usdc" {
  value       = local.net_claim_proceeds_usdc
  description = "Estimated net USDC proceeds after Optimism L2+L1 DA gas and VELO swap friction"
}

output "has_staked_gauge_position" {
  value       = local.has_staked_gauge_position
  description = "Whether `existing_staked_lp_usdc > 0` (residual claim requires previously staked LP in gauge 0x853C...1CaF)"
}

output "min_claim_ok" {
  value       = local.min_claim_ok
  description = "Whether `accrued_velo_usdc >= min_claim_usdc`"
}

output "gas_threshold_ok" {
  value       = local.gas_threshold_ok
  description = "Whether Optimism L2 + L1 DA gas stays within `max_gas_drag_bps` and yields positive net proceeds"
}

output "should_claim_velo" {
  value       = local.should_claim_velo
  description = "Final residual VELO gauge harvest gate (`has_staked_gauge_position && min_claim_ok && gas_threshold_ok`)"
}

output "effective_velo_apr_bps" {
  value       = local.effective_velo_apr_bps
  description = "Effective prospective VELO emission APR (`0 bps` when `gauge_is_alive = false`; `velo_emissions_apr_bps` when alive)"
}

output "projected_annual_velo_usdc" {
  value       = local.projected_annual_velo_usdc
  description = "Projected 1-year gross VELO emissions valued in Optimism USDC (`0` on sunset gauges where `gauge_is_alive = false`)"
}

output "projected_monthly_velo_usdc" {
  value       = local.projected_monthly_velo_usdc
  description = "Projected average monthly gross VELO emissions valued in Optimism USDC (`0` on sunset gauges)"
}

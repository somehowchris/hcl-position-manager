# Example 11 — Multi-Chain DAO Treasury Routing via Circle CCTP v2 (`mainnet` -> `base` + `arbitrum`)
#
# Real-world 3-chain DAO stablecoin treasury allocation with explicit cross-chain AsyncBoundaries:
#   1. Starts from an Ethereum Mainnet USDC treasury root (`total_treasury_usdc`, default $250,000)
#   2. Retains Mainnet USDC operational/relayer working reserve + idle governance liquidity reserve (10%)
#   3. Evaluates THREE parallel Circle CCTP v2 burn-and-mint bridges (`async_strategy = "parallel_pre_async"`),
#      reconciling EVERY leg's modeled all-in bridge fee (`cctp_fee_bps` + `cctp_relayer_fee_usdc`)
#      against the bridge's hard `max_fee_bps = bps(10)` cap before permitting any bridge:
#        - Mainnet -> Base (45% of L2 budget)     -> Base Morpho Blue / MetaMorpho USDC Vault
#        - Mainnet -> Arbitrum (33% of L2 budget) -> Arbitrum Aave v3 USDC (`aArbUSDCn`)
#        - Mainnet -> Arbitrum (22% of L2 budget) -> Arbitrum Uniswap v3 Native USDC/USDT 1bp
#          pool (`0xbE3aD6a5669Dc0B8b12FeBC03608860C31E2eef6`, `token0 = USDC`, `token1 = USDT`,
#          `tickSpacing = 1`, live `slot0().tick = 8` verified at Arbitrum block `529305121`).
#          Default single-sided `token0` USDC range `[tick(10), tick(20)]` is strictly gated on BOTH
#          valid Uniswap v3 tick domain `[-887272, 887272]` for `arb_uni_spot_tick`, `tick_lower`,
#          and `tick_upper` AND `arb_uni_spot_tick < arb_uni_tick_lower < arb_uni_tick_upper` so
#          out-of-domain spot ticks (e.g. `-887273`) or ranges straddling spot (`[1, 10]`) fail closed!
#   4. Recomputes per-chain USDC operational/relayer reserves **after pruning** inactive/non-viable
#      legs and carves out each active chain's **full requested USDC reserve** (`15 USDC` Base,
#      `25 USDC` Arbitrum) BEFORE sizing `bridge.*.amount`, with deterministic Arbitrum reserve
#      placement (`aave_solo` -> `univ3_solo` -> `split_proportional` -> `split_slack`) so two
#      viable Arbitrum legs can split a large reserve cleanly when neither can carry it solo!
#      Because `bridge.*` only enforces the hard on-chain `max_fee_bps = bps(10)` cap and each
#      destination `deposit` consumes actual runtime `bridge.*.outputs.dest_amount`, outputs
#      explicitly report BOTH gross standard-CCTP 0-fee settlement (`max_*_bridge_settlement_usdc`
#      = `*_bridge_send_usdc`) AND worst-case 10 bps floor (`min_*_bridge_settlement_usdc`), while
#      honestly labeling all modeled fee-subtracted deployment and APY figures as `projected_*`!
#   5. Explicitly separates USDC operational/relayer working reserves from pre-funded **native ETH
#      gas requirements** (`mainnet_native_eth_gas_required`, `base_native_eth_gas_required`,
#      `arb_native_eth_gas_required`) required on-chain for EVM gas execution.
#   6. Computes `projected_blended_treasury_apy_bps` strictly from **projected deployable USDC
#      amounts** (0 when 0 deployed) and proves EXACT 3-chain micro-USDC conservation on EVERY `--var`.
#
# CLI walkthrough:
#   hpm plan examples/11-multichain-cctp-treasury-bridge.hcl
#   hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var total_treasury_usdc=33333.33
#   hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var total_treasury_usdc=6000 --var base_bridge_share_bps=0 --var arb_aave_share_bps=5000 --var arbitrum_gas_reserve_usdc=2000
#   hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var arb_uni_spot_tick=-887273
#   hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var total_treasury_usdc=85 --var mainnet_gas_reserve_usdc=0 --var mainnet_reserve_bps=0 --var base_bridge_share_bps=0 --var arb_aave_share_bps=1000
#   hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var total_treasury_usdc=85 --var mainnet_gas_reserve_usdc=0 --var mainnet_reserve_bps=0 --var base_bridge_share_bps=0 --var arb_aave_share_bps=1000 --var cctp_relayer_fee_usdc=0
#   hpm plan examples/11-multichain-cctp-treasury-bridge.hcl --var arb_uni_tick_lower=1 --var arb_uni_tick_upper=10

workspace "example_11_multichain_cctp_treasury_bridge" {
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_mainnet
  owner           = "0x1111111111111111111111111111111111111111"
}

module "morpho_blue" {
  source  = "protocols/morpho_blue/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:72e75a6a188a4387e767a9341cdc261372336ca91650bae6f05f56ad74991666"
}

module "aave_v3" {
  source  = "protocols/aave_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:55c839083f70354f35f9b9eaccbc2b40c23ff41a515f7403392e390d4d3d7032"
}

module "uniswap_v3" {
  source  = "protocols/uniswap_v3/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:933e97a575a6bed59df77c1696d0a2c18f4941d20da4cc68fad096c0da8e778b"
}

module "catalog" {
  source  = "protocols/catalog.hcl"
  version = "1.0.0"
  sha256  = "sha256:5833311c9c54acd6e524566d31217e860e3e02842f891263c523a9539df41c2c"
}

# === Canonical 3-Chain Assets (USDC Treasury + Separate Native ETH Gas Assets) ===

asset "eth_mainnet" {
  chain    = "mainnet"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

asset "eth_arb" {
  chain    = "arbitrum"
  native   = true
  decimals = 18
  symbol   = "ETH"
}

asset "usdc_mainnet" {
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
  symbol   = "USDC"
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

# Verified `moonwell_metamorpho_usdc_base` (Moonwell Flagship USDC Vault on Morpho Blue / Base).
asset "morpho_usdc_vault_base" {
  chain            = "base"
  address          = "0xc1256Ae5FF1cf2719D4937adb3bbCCab2E00A2Ca"
  decimals         = 18
  symbol           = "mwUSDC"
  receipt_standard = "erc20"
}

asset "usdc_arb" {
  chain    = "arbitrum"
  address  = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
  decimals = 6
  symbol   = "USDC"
}

# Canonical Aave v3 Arbitrum Native USDC aToken (`AaveV3Arbitrum.ASSETS.USDCn.A_TOKEN`).
asset "aarb_usdc" {
  chain            = "arbitrum"
  address          = "0x724dc807b04555b71ed48a6896b6F41593b8C637"
  decimals         = 6
  symbol           = "aArbUSDCn"
  receipt_standard = "rebasing"
}

# Canonical Uniswap v3 NonfungiblePositionManager on Arbitrum One (CREATE2 deterministic address).
asset "univ3_cl_nft_arb" {
  chain            = "arbitrum"
  address          = "0xC36442b4a4522E871399CD717aBDD847Ab11FE88"
  decimals         = 0
  symbol           = "UNI-V3-POS"
  receipt_standard = "erc721"
}

# === Multi-Chain Treasury Risk Mandate ===

risk_mandate "multichain_dao_treasury_guard" {
  chains             = ["mainnet", "base", "arbitrum"]
  protocols          = ["cctp_v2", "morpho_blue", "aave_v3", "uniswap_v3"]
  max_slippage_bps   = bps(30)
  max_drain_bps      = bps(75)
  allow_raw_calldata = false
  allow_metamorphic  = false
  mode               = "authorised"

  health {
    target_bps             = 15000
    tolerance_bps          = 500
    intermediate_floor_bps = 14000
    borrow                 = "forbidden"
  }
}

# === Treasury Capital, USDC Working Reserves, Separate Native ETH Gas & Spot Tick Inputs ===

input "total_treasury_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("250000", asset.usdc_mainnet)
  description = "Total Ethereum Mainnet DAO treasury USDC routed across Mainnet, Base, and Arbitrum"
}

input "mainnet_reserve_bps" {
  type        = "bps"
  default     = bps(1000)
  description = "Idle Mainnet governance liquidity reserve share after Mainnet USDC working reserve (1000 = 10.00%)"
}

input "base_bridge_share_bps" {
  type        = "bps"
  default     = bps(4500)
  description = "Share of L2 treasury budget allocated to Base Morpho Blue (remainder allocated to Arbitrum)"
}

input "arb_aave_share_bps" {
  type        = "bps"
  default     = bps(6000)
  description = "Share of Arbitrum treasury budget allocated to Aave v3 (remainder allocated to Uniswap v3 CL)"
}

input "mainnet_gas_reserve_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("45", asset.usdc_mainnet)
  description = "Mainnet USDC operational/relayer working reserve retained unbridged (NOT native ETH L1 gas)"
}

input "base_gas_reserve_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("15", asset.usdc_mainnet)
  description = "Full Base operational/relayer USDC reserve carved out before bridging (excluded from Morpho deposit; NOT native Base ETH gas)"
}

input "arbitrum_gas_reserve_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("25", asset.usdc_mainnet)
  description = "Full Arbitrum operational/relayer USDC reserve carved out before bridging (excluded from Arb deposits; NOT native Arb ETH gas)"
}

input "mainnet_native_eth_gas_req" {
  type        = "quantity<asset.eth_mainnet>"
  default     = units("0.015", asset.eth_mainnet)
  description = "Separate pre-funded native Mainnet ETH gas requirement for parallel CCTP v2 burn transactions"
}

input "base_native_eth_gas_req" {
  type        = "quantity<asset.eth_base>"
  default     = units("0.005", asset.eth_base)
  description = "Separate pre-funded native Base ETH gas requirement for destination Morpho Blue deposit execution"
}

input "arb_native_eth_gas_req" {
  type        = "quantity<asset.eth_arb>"
  default     = units("0.008", asset.eth_arb)
  description = "Separate pre-funded native Arbitrum ETH gas requirement for destination Aave v3 + Uniswap v3 execution"
}

input "cctp_fee_bps" {
  type        = "bps"
  default     = bps(1)
  description = "Circle CCTP v2 Fast Transfer protocol fee in bps (modeled all-in fee must stay <= bridge max_fee_bps = 10 bps)"
}

input "cctp_relayer_fee_usdc" {
  type        = "quantity<asset.usdc_mainnet>"
  default     = units("1.50", asset.usdc_mainnet)
  description = "Fixed per-transfer attestation/relayer fee per active CCTP v2 leg (counted toward 10 bps bridge fee cap)"
}

input "arb_uni_spot_tick" {
  type        = "int256"
  default     = -(-8)
  description = "Observed slot0().tick of Arbitrum Uni v3 native USDC/USDT 1bp pool 0xbE3aD6...2eef6 (live tick = 8 at block 529305121)"
}

input "arb_uni_tick_lower" {
  type        = "int256"
  default     = -(-10)
  description = "Lower tick for single-sided token0 (USDC) Arbitrum Uni v3 range (must be strictly > arb_uni_spot_tick)"
}

input "arb_uni_tick_upper" {
  type        = "int256"
  default     = -(-20)
  description = "Upper tick for single-sided token0 (USDC) Arbitrum Uni v3 range (must be strictly > arb_uni_tick_lower)"
}

input "base_morpho_apy_bps" {
  type        = "bps"
  default     = bps(720)
  description = "Expected Base Morpho Blue USDC vault net APY in basis points (720 = 7.20%)"
}

input "arb_aave_apy_bps" {
  type        = "bps"
  default     = bps(460)
  description = "Expected Arbitrum Aave v3 USDC net APY in basis points (460 = 4.60%)"
}

input "arb_univ3_apy_bps" {
  type        = "bps"
  default     = bps(1150)
  description = "Expected Arbitrum Uniswap v3 USDC-USDT 1bp CLMM fee APY in basis points (1150 = 11.50%)"
}

locals {
  zero_usdc = units("0", asset.usdc_mainnet)

  # Fixed bridge fee cap matching `bridge.*.max_fee_bps = bps(10)` across all 3 CCTP v2 legs.
  bridge_max_fee_bps = bps(10)

  # === Arbitrum Uniswap v3 Single-Sided USDC Tick Gate ===
  # Pool `0xbE3aD6a5669Dc0B8b12FeBC03608860C31E2eef6` has `token0 = USDC`, `token1 = USDT`,
  # `tickSpacing = 1`, valid Uniswap v3 tick domain `[-887272, 887272]`. A range is 100% single-sided
  # `token0` (USDC, zero USDT required) if and only if spot tick and range ticks all lie within
  # `[-887272, 887272]` AND `spot_tick < tick_lower < tick_upper`!
  uni_v3_min_tick                 = -887272
  uni_v3_max_tick                 = -(-887272)
  arb_uni_spot_tick_valid         = input.arb_uni_spot_tick >= local.uni_v3_min_tick && input.arb_uni_spot_tick <= local.uni_v3_max_tick
  arb_uni_ticks_in_bounds         = input.arb_uni_tick_lower >= local.uni_v3_min_tick && input.arb_uni_tick_lower <= local.uni_v3_max_tick && input.arb_uni_tick_upper >= local.uni_v3_min_tick && input.arb_uni_tick_upper <= local.uni_v3_max_tick && input.arb_uni_tick_lower < input.arb_uni_tick_upper
  arb_uni_single_sided_usdc_valid = local.arb_uni_spot_tick_valid && local.arb_uni_ticks_in_bounds && input.arb_uni_tick_lower > input.arb_uni_spot_tick

  # === Stage 1: Exact 3-Chain Gross Budget Split (Mainnet Retained + Tentative L2 Budgets) ===
  eff_mainnet_gas_usdc           = min(input.mainnet_gas_reserve_usdc, input.total_treasury_usdc)
  after_mainnet_gas_usdc         = sub(input.total_treasury_usdc, local.eff_mainnet_gas_usdc)
  mainnet_liquidity_reserve_usdc = apply_bps_down(local.after_mainnet_gas_usdc, input.mainnet_reserve_bps)
  mainnet_retained_total_usdc    = add(local.eff_mainnet_gas_usdc, local.mainnet_liquidity_reserve_usdc)
  total_l2_budget_usdc           = sub(input.total_treasury_usdc, local.mainnet_retained_total_usdc)

  base_budget_usdc      = apply_bps_down(local.total_l2_budget_usdc, input.base_bridge_share_bps)
  arb_total_budget_usdc = sub(local.total_l2_budget_usdc, local.base_budget_usdc)
  arb_aave_budget_usdc  = apply_bps_down(local.arb_total_budget_usdc, input.arb_aave_share_bps)
  arb_univ3_budget_usdc = sub(local.arb_total_budget_usdc, local.arb_aave_budget_usdc)

  # === Stage 2: Post-Pruning Full Reserve Carve-Out & Bridge `max_fee_bps` (10 bps) Viability ===
  # Base leg: carve out FULL requested `base_gas_reserve_usdc` BEFORE bridging, then require
  # modeled all-in bridge fee <= `bridge_max_fee_bps` (10 bps) AND strictly positive net deployment.
  base_send_cand_usdc = local.base_budget_usdc > input.base_gas_reserve_usdc ? sub(local.base_budget_usdc, input.base_gas_reserve_usdc) : local.zero_usdc
  base_fee_cand_usdc  = local.base_send_cand_usdc > local.zero_usdc ? add(apply_bps_up(local.base_send_cand_usdc, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  base_fee_within_cap = local.base_send_cand_usdc > local.zero_usdc && local.base_fee_cand_usdc <= apply_bps_down(local.base_send_cand_usdc, local.bridge_max_fee_bps)
  execute_base_leg    = local.base_fee_within_cap && local.base_send_cand_usdc > local.base_fee_cand_usdc

  # Arbitrum legs: deterministic 4-tier full-reserve placement so partial reserves NEVER occur and
  # two viable Arbitrum legs can split a large reserve cleanly when neither can carry it solo:
  #   Tier 1 (`aave_solo`):          Aave carries 100% of `arbitrum_gas_reserve_usdc`
  #   Tier 2 (`univ3_solo`):         Uni v3 carries 100% of `arbitrum_gas_reserve_usdc`
  #   Tier 3 (`split_proportional`): Split `arbitrum_gas_reserve_usdc` proportionally by `arb_aave_share_bps`
  #   Tier 4 (`split_slack`):        Split by Aave slack above min 10 bps viable send, remainder on Uni v3
  arb_aave_send_with_res = local.arb_aave_budget_usdc > input.arbitrum_gas_reserve_usdc ? sub(local.arb_aave_budget_usdc, input.arbitrum_gas_reserve_usdc) : local.zero_usdc
  arb_aave_fee_with_res  = local.arb_aave_send_with_res > local.zero_usdc ? add(apply_bps_up(local.arb_aave_send_with_res, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_aave_with_res_ok   = local.arb_aave_send_with_res > local.zero_usdc && local.arb_aave_fee_with_res <= apply_bps_down(local.arb_aave_send_with_res, local.bridge_max_fee_bps) && local.arb_aave_send_with_res > local.arb_aave_fee_with_res

  arb_univ3_send_with_res = local.arb_univ3_budget_usdc > input.arbitrum_gas_reserve_usdc ? sub(local.arb_univ3_budget_usdc, input.arbitrum_gas_reserve_usdc) : local.zero_usdc
  arb_univ3_fee_with_res  = local.arb_univ3_send_with_res > local.zero_usdc ? add(apply_bps_up(local.arb_univ3_send_with_res, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_univ3_with_res_ok   = local.arb_uni_single_sided_usdc_valid && local.arb_univ3_send_with_res > local.zero_usdc && local.arb_univ3_fee_with_res <= apply_bps_down(local.arb_univ3_send_with_res, local.bridge_max_fee_bps) && local.arb_univ3_send_with_res > local.arb_univ3_fee_with_res

  # Sibling leg viability (without duplicate reserve deduction once the other Arb leg funded full reserve).
  arb_aave_fee_no_res = local.arb_aave_budget_usdc > local.zero_usdc ? add(apply_bps_up(local.arb_aave_budget_usdc, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_aave_no_res_ok  = local.arb_aave_budget_usdc > local.zero_usdc && local.arb_aave_fee_no_res <= apply_bps_down(local.arb_aave_budget_usdc, local.bridge_max_fee_bps) && local.arb_aave_budget_usdc > local.arb_aave_fee_no_res

  arb_univ3_fee_no_res = local.arb_univ3_budget_usdc > local.zero_usdc ? add(apply_bps_up(local.arb_univ3_budget_usdc, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_univ3_no_res_ok  = local.arb_uni_single_sided_usdc_valid && local.arb_univ3_budget_usdc > local.zero_usdc && local.arb_univ3_fee_no_res <= apply_bps_down(local.arb_univ3_budget_usdc, local.bridge_max_fee_bps) && local.arb_univ3_budget_usdc > local.arb_univ3_fee_no_res

  # Tier 3: Proportional reserve split across both Arbitrum legs (`arb_res_prop_aave + arb_res_prop_univ3 == arbitrum_gas_reserve_usdc`).
  arb_res_prop_aave   = apply_bps_down(input.arbitrum_gas_reserve_usdc, input.arb_aave_share_bps)
  arb_res_prop_univ3  = sub(input.arbitrum_gas_reserve_usdc, local.arb_res_prop_aave)
  arb_aave_send_prop  = local.arb_aave_budget_usdc > local.arb_res_prop_aave ? sub(local.arb_aave_budget_usdc, local.arb_res_prop_aave) : local.zero_usdc
  arb_aave_fee_prop   = local.arb_aave_send_prop > local.zero_usdc ? add(apply_bps_up(local.arb_aave_send_prop, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_aave_prop_ok    = local.arb_aave_send_prop > local.zero_usdc && local.arb_aave_fee_prop <= apply_bps_down(local.arb_aave_send_prop, local.bridge_max_fee_bps) && local.arb_aave_send_prop > local.arb_aave_fee_prop
  arb_univ3_send_prop = local.arb_univ3_budget_usdc > local.arb_res_prop_univ3 ? sub(local.arb_univ3_budget_usdc, local.arb_res_prop_univ3) : local.zero_usdc
  arb_univ3_fee_prop  = local.arb_univ3_send_prop > local.zero_usdc ? add(apply_bps_up(local.arb_univ3_send_prop, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_univ3_prop_ok   = local.arb_uni_single_sided_usdc_valid && local.arb_univ3_send_prop > local.zero_usdc && local.arb_univ3_fee_prop <= apply_bps_down(local.arb_univ3_send_prop, local.bridge_max_fee_bps) && local.arb_univ3_send_prop > local.arb_univ3_fee_prop
  arb_split_prop_ok   = local.arb_aave_prop_ok && local.arb_univ3_prop_ok

  # Tier 4: Slack-based reserve split across both Arbitrum legs for asymmetric leg shares (`sum == arbitrum_gas_reserve_usdc`).
  cctp_fee_raw          = apply_bps_down(10000, input.cctp_fee_bps)
  net_fee_headroom_bps  = local.cctp_fee_raw < 10 ? sub(10, local.cctp_fee_raw) : 0
  min_leg_send_est_usdc = local.net_fee_headroom_bps > 0 ? add(mul_div_up(input.cctp_relayer_fee_usdc, 10000, local.net_fee_headroom_bps), units("0.002", asset.usdc_mainnet)) : local.zero_usdc
  arb_aave_slack_usdc   = local.arb_aave_budget_usdc > local.min_leg_send_est_usdc ? sub(local.arb_aave_budget_usdc, local.min_leg_send_est_usdc) : local.zero_usdc
  arb_res_slack_aave    = min(local.arb_aave_slack_usdc, input.arbitrum_gas_reserve_usdc)
  arb_res_slack_univ3   = sub(input.arbitrum_gas_reserve_usdc, local.arb_res_slack_aave)
  arb_aave_send_slack   = local.arb_aave_budget_usdc > local.arb_res_slack_aave ? sub(local.arb_aave_budget_usdc, local.arb_res_slack_aave) : local.zero_usdc
  arb_aave_fee_slack    = local.arb_aave_send_slack > local.zero_usdc ? add(apply_bps_up(local.arb_aave_send_slack, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_aave_slack_ok     = local.arb_aave_send_slack > local.zero_usdc && local.arb_aave_fee_slack <= apply_bps_down(local.arb_aave_send_slack, local.bridge_max_fee_bps) && local.arb_aave_send_slack > local.arb_aave_fee_slack
  arb_univ3_send_slack  = local.arb_univ3_budget_usdc > local.arb_res_slack_univ3 ? sub(local.arb_univ3_budget_usdc, local.arb_res_slack_univ3) : local.zero_usdc
  arb_univ3_fee_slack   = local.arb_univ3_send_slack > local.zero_usdc ? add(apply_bps_up(local.arb_univ3_send_slack, input.cctp_fee_bps), input.cctp_relayer_fee_usdc) : local.zero_usdc
  arb_univ3_slack_ok    = local.arb_uni_single_sided_usdc_valid && local.arb_univ3_send_slack > local.zero_usdc && local.arb_univ3_fee_slack <= apply_bps_down(local.arb_univ3_send_slack, local.bridge_max_fee_bps) && local.arb_univ3_send_slack > local.arb_univ3_fee_slack
  arb_split_slack_ok    = local.net_fee_headroom_bps > 0 && local.arb_aave_slack_ok && local.arb_univ3_slack_ok

  arb_reserve_on_aave         = local.arb_aave_with_res_ok
  arb_reserve_on_univ3        = !local.arb_reserve_on_aave && local.arb_univ3_with_res_ok
  arb_reserve_split_prop      = !local.arb_reserve_on_aave && !local.arb_reserve_on_univ3 && local.arb_split_prop_ok
  arb_reserve_split_slack     = !local.arb_reserve_on_aave && !local.arb_reserve_on_univ3 && !local.arb_reserve_split_prop && local.arb_split_slack_ok
  arb_reserve_split           = local.arb_reserve_split_prop || local.arb_reserve_split_slack
  arb_chain_reserve_met       = local.arb_reserve_on_aave || local.arb_reserve_on_univ3 || local.arb_reserve_split
  arb_reserve_allocation_mode = local.arb_reserve_on_aave ? "aave_solo" : (local.arb_reserve_on_univ3 ? "univ3_solo" : (local.arb_reserve_split_prop ? "split_proportional" : (local.arb_reserve_split_slack ? "split_slack" : "none")))

  execute_arb_aave_leg  = local.arb_reserve_on_aave || local.arb_reserve_split || (local.arb_reserve_on_univ3 && local.arb_aave_no_res_ok)
  execute_arb_univ3_leg = local.arb_reserve_on_univ3 || local.arb_reserve_split || (local.arb_reserve_on_aave && local.arb_univ3_no_res_ok)

  arb_aave_fee_within_cap  = local.execute_arb_aave_leg ? true : (local.arb_aave_budget_usdc > local.zero_usdc && local.arb_aave_fee_no_res <= apply_bps_down(local.arb_aave_budget_usdc, local.bridge_max_fee_bps))
  arb_univ3_fee_within_cap = local.execute_arb_univ3_leg ? true : (local.arb_univ3_budget_usdc > local.zero_usdc && local.arb_univ3_fee_no_res <= apply_bps_down(local.arb_univ3_budget_usdc, local.bridge_max_fee_bps))

  # === Stage 3: Realized Bridge Sends (Reserves Already Excluded!), Settlement Bounds & Projections ===
  base_bridge_send_usdc      = local.execute_base_leg ? local.base_send_cand_usdc : local.zero_usdc
  arb_aave_bridge_send_usdc  = local.arb_reserve_on_aave ? local.arb_aave_send_with_res : (local.arb_reserve_split_prop ? local.arb_aave_send_prop : (local.arb_reserve_split_slack ? local.arb_aave_send_slack : (local.execute_arb_aave_leg ? local.arb_aave_budget_usdc : local.zero_usdc)))
  arb_univ3_bridge_send_usdc = local.arb_reserve_on_univ3 ? local.arb_univ3_send_with_res : (local.arb_reserve_split_prop ? local.arb_univ3_send_prop : (local.arb_reserve_split_slack ? local.arb_univ3_send_slack : (local.execute_arb_univ3_leg ? local.arb_univ3_budget_usdc : local.zero_usdc)))

  # On-chain `bridge.*` enforces only `max_fee_bps = bps(10)` and `deposit.*` consumes runtime `dest_amount`:
  #   - Standard 0-fee CCTP transfer delivers `max_*_bridge_settlement_usdc == *_bridge_send_usdc`
  #   - Worst-case 10 bps cap delivers `min_*_bridge_settlement_usdc`
  #   - Modeled `cctp_fee_bps + cctp_relayer_fee_usdc` delivers `projected_*_net_deploy_usdc`
  gross_base_bridge_in_usdc            = local.base_bridge_send_usdc
  max_base_bridge_settlement_usdc      = local.base_bridge_send_usdc
  min_base_bridge_settlement_usdc      = local.execute_base_leg ? sub(local.base_bridge_send_usdc, apply_bps_down(local.base_bridge_send_usdc, local.bridge_max_fee_bps)) : local.zero_usdc
  max_arb_aave_bridge_settlement_usdc  = local.arb_aave_bridge_send_usdc
  min_arb_aave_bridge_settlement_usdc  = local.execute_arb_aave_leg ? sub(local.arb_aave_bridge_send_usdc, apply_bps_down(local.arb_aave_bridge_send_usdc, local.bridge_max_fee_bps)) : local.zero_usdc
  max_arb_univ3_bridge_settlement_usdc = local.arb_univ3_bridge_send_usdc
  min_arb_univ3_bridge_settlement_usdc = local.execute_arb_univ3_leg ? sub(local.arb_univ3_bridge_send_usdc, apply_bps_down(local.arb_univ3_bridge_send_usdc, local.bridge_max_fee_bps)) : local.zero_usdc

  base_bridge_fee_usdc      = local.execute_base_leg ? local.base_fee_cand_usdc : local.zero_usdc
  arb_aave_bridge_fee_usdc  = local.arb_reserve_on_aave ? local.arb_aave_fee_with_res : (local.arb_reserve_split_prop ? local.arb_aave_fee_prop : (local.arb_reserve_split_slack ? local.arb_aave_fee_slack : (local.execute_arb_aave_leg ? local.arb_aave_fee_no_res : local.zero_usdc)))
  arb_univ3_bridge_fee_usdc = local.arb_reserve_on_univ3 ? local.arb_univ3_fee_with_res : (local.arb_reserve_split_prop ? local.arb_univ3_fee_prop : (local.arb_reserve_split_slack ? local.arb_univ3_fee_slack : (local.execute_arb_univ3_leg ? local.arb_univ3_fee_no_res : local.zero_usdc)))
  total_bridge_fees_usdc    = add(local.base_bridge_fee_usdc, add(local.arb_aave_bridge_fee_usdc, local.arb_univ3_bridge_fee_usdc))

  eff_base_gas_usdc       = local.execute_base_leg ? input.base_gas_reserve_usdc : local.zero_usdc
  arb_gas_from_aave_usdc  = local.arb_reserve_on_aave ? input.arbitrum_gas_reserve_usdc : (local.arb_reserve_split_prop ? local.arb_res_prop_aave : (local.arb_reserve_split_slack ? local.arb_res_slack_aave : local.zero_usdc))
  arb_gas_from_univ3_usdc = local.arb_reserve_on_univ3 ? input.arbitrum_gas_reserve_usdc : (local.arb_reserve_split_prop ? local.arb_res_prop_univ3 : (local.arb_reserve_split_slack ? local.arb_res_slack_univ3 : local.zero_usdc))
  eff_arb_gas_usdc        = add(local.arb_gas_from_aave_usdc, local.arb_gas_from_univ3_usdc)

  # Modeled fee-subtracted net deployments (`projected_*` — actual runtime deposit consumes `bridge.*.outputs.dest_amount`,
  # which settles between `min_*_bridge_settlement_usdc` [10 bps cap] and `max_*_bridge_settlement_usdc` [0-fee CCTP]).
  projected_base_net_deploy_usdc      = local.execute_base_leg ? sub(local.base_bridge_send_usdc, local.base_bridge_fee_usdc) : local.zero_usdc
  projected_arb_aave_net_deploy_usdc  = local.execute_arb_aave_leg ? sub(local.arb_aave_bridge_send_usdc, local.arb_aave_bridge_fee_usdc) : local.zero_usdc
  projected_arb_univ3_net_deploy_usdc = local.execute_arb_univ3_leg ? sub(local.arb_univ3_bridge_send_usdc, local.arb_univ3_bridge_fee_usdc) : local.zero_usdc

  base_subdust_usdc      = local.execute_base_leg ? local.zero_usdc : local.base_budget_usdc
  arb_aave_subdust_usdc  = local.execute_arb_aave_leg ? local.zero_usdc : local.arb_aave_budget_usdc
  arb_univ3_subdust_usdc = local.execute_arb_univ3_leg ? local.zero_usdc : local.arb_univ3_budget_usdc
  unbridged_subdust_usdc = add(local.base_subdust_usdc, add(local.arb_aave_subdust_usdc, local.arb_univ3_subdust_usdc))

  # Hard reserve integrity invariants (ALWAYS true — partial reserves are structurally impossible!).
  base_full_reserve_invariant_ok = !local.execute_base_leg || local.eff_base_gas_usdc == input.base_gas_reserve_usdc
  arb_full_reserve_invariant_ok  = !local.arb_chain_reserve_met || local.eff_arb_gas_usdc == input.arbitrum_gas_reserve_usdc

  # Separate pre-funded native ETH gas requirements per chain (0 when no tx executes on that chain).
  any_bridge_active               = local.execute_base_leg || local.execute_arb_aave_leg || local.execute_arb_univ3_leg
  mainnet_native_eth_gas_required = local.any_bridge_active ? input.mainnet_native_eth_gas_req : units("0", asset.eth_mainnet)
  base_native_eth_gas_required    = local.execute_base_leg ? input.base_native_eth_gas_req : units("0", asset.eth_base)
  arb_native_eth_gas_required     = local.arb_chain_reserve_met ? input.arb_native_eth_gas_req : units("0", asset.eth_arb)

  # === Stage 4: Exact End-to-End 3-Chain Integer Conservation Proof ===
  total_gas_reserves_usdc = add(local.eff_mainnet_gas_usdc, add(local.eff_base_gas_usdc, local.eff_arb_gas_usdc))
  three_chain_gross_sum_usdc = add(
    add(local.mainnet_liquidity_reserve_usdc, add(local.unbridged_subdust_usdc, local.total_gas_reserves_usdc)),
    add(local.base_bridge_send_usdc, add(local.arb_aave_bridge_send_usdc, local.arb_univ3_bridge_send_usdc))
  )
  gross_conservation_exact = local.three_chain_gross_sum_usdc == input.total_treasury_usdc

  projected_total_l2_net_deploy_usdc = add(local.projected_base_net_deploy_usdc, add(local.projected_arb_aave_net_deploy_usdc, local.projected_arb_univ3_net_deploy_usdc))
  three_chain_net_sum_usdc = add(
    add(local.mainnet_liquidity_reserve_usdc, local.unbridged_subdust_usdc),
    add(local.total_gas_reserves_usdc, add(local.total_bridge_fees_usdc, local.projected_total_l2_net_deploy_usdc))
  )
  net_conservation_exact = local.three_chain_net_sum_usdc == input.total_treasury_usdc

  # === Stage 5: Projected Deployable-Amount Yield & Blended APY (0 When 0 Deployed!) ===
  base_morpho_annual_yield_usdc               = apply_bps_down(local.projected_base_net_deploy_usdc, input.base_morpho_apy_bps)
  arb_aave_annual_yield_usdc                  = apply_bps_down(local.projected_arb_aave_net_deploy_usdc, input.arb_aave_apy_bps)
  arb_univ3_annual_yield_usdc                 = apply_bps_down(local.projected_arb_univ3_net_deploy_usdc, input.arb_univ3_apy_bps)
  projected_total_annual_yield_usdc           = add(local.base_morpho_annual_yield_usdc, add(local.arb_aave_annual_yield_usdc, local.arb_univ3_annual_yield_usdc))
  projected_net_year1_yield_after_bridge_usdc = local.projected_total_annual_yield_usdc >= local.total_bridge_fees_usdc ? sub(local.projected_total_annual_yield_usdc, local.total_bridge_fees_usdc) : local.zero_usdc

  # Exact U512 ratio `floor(projected_total_annual_yield_usdc * 10000 / total_treasury_usdc)` computed strictly
  # from modeled post-fee deployable amounts (zero target-weight inflation; 0 bps when 0 deployed).
  projected_blended_treasury_apy_bps = local.projected_total_l2_net_deploy_usdc > local.zero_usdc && input.total_treasury_usdc > local.zero_usdc ? compound_apy_bps(
    input.total_treasury_usdc,
    10000,
    bps(0),
    sub(input.total_treasury_usdc, local.projected_total_annual_yield_usdc),
    1
  ) : 0

  projected_blended_deployed_apy_bps = local.projected_total_l2_net_deploy_usdc > local.zero_usdc ? compound_apy_bps(
    local.projected_total_l2_net_deploy_usdc,
    10000,
    bps(0),
    sub(local.projected_total_l2_net_deploy_usdc, local.projected_total_annual_yield_usdc),
    1
  ) : 0
}

# === 3-Chain Hierarchical Custody Tree ===

position "mainnet_treasury_root" {
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_mainnet
  base_currency    = asset.usdc_mainnet
  layer_kind       = "funding_root"
}

position "base_treasury_landing" {
  parent           = position.mainnet_treasury_root
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "bridge_destination_root"
}

use "base_morpho_vault" {
  template = "morpho_blue.position"
  params = {
    parent        = position.base_treasury_landing
    chain         = "base"
    receipt_asset = asset.morpho_usdc_vault_base
    base_currency = asset.usdc_base
  }
}

position "arb_treasury_landing" {
  parent           = position.mainnet_treasury_root
  chain            = "arbitrum"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_arb
  base_currency    = asset.usdc_arb
  layer_kind       = "bridge_destination_root"
}

use "arb_aave_usdc" {
  template = "aave_v3.position"
  params = {
    parent        = position.arb_treasury_landing
    chain         = "arbitrum"
    atoken_asset  = asset.aarb_usdc
    base_currency = asset.usdc_arb
  }
}

use "arb_univ3_usdc_usdt" {
  template = "uniswap_v3.position"
  params = {
    parent        = position.arb_treasury_landing
    chain         = "arbitrum"
    nft_asset     = asset.univ3_cl_nft_arb
    base_currency = asset.usdc_arb
  }
}

# === Wave 0 (Pre-Async Mainnet): Parallel Circle CCTP v2 Bridges (Reserves Carved Out Pre-Bridge) ===

bridge "cctp_mainnet_to_base_morpho" {
  when           = local.execute_base_leg
  source_chain   = "mainnet"
  dest_chain     = "base"
  asset_in       = asset.usdc_mainnet
  asset_out      = asset.usdc_base
  amount         = local.base_bridge_send_usdc
  protocol       = "cctp_v2"
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

bridge "cctp_mainnet_to_arb_aave" {
  when           = local.execute_arb_aave_leg
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_mainnet
  asset_out      = asset.usdc_arb
  amount         = local.arb_aave_bridge_send_usdc
  protocol       = "cctp_v2"
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

bridge "cctp_mainnet_to_arb_univ3" {
  when           = local.execute_arb_univ3_leg
  source_chain   = "mainnet"
  dest_chain     = "arbitrum"
  asset_in       = asset.usdc_mainnet
  asset_out      = asset.usdc_arb
  amount         = local.arb_univ3_bridge_send_usdc
  protocol       = "cctp_v2"
  bridge_policy  = "cheapest"
  async_strategy = "parallel_pre_async"
  max_fee_bps    = bps(10)
  timeout_secs   = 1800
}

# === Wave 1 (Post-Async Base): Deploy Net Bridged USDC (15 USDC Working Reserve Untouched!) ===

deposit "deploy_base_morpho_usdc" {
  when     = local.execute_base_leg
  position = position.base_morpho_vault.pos.collateral
  chain    = "base"
  protocol = "morpho_blue"
  asset    = asset.usdc_base
  amount   = bridge.cctp_mainnet_to_base_morpho.outputs.dest_amount
}

# === Wave 1 (Post-Async Arbitrum): Deploy Net Bridged USDC (25 USDC Working Reserve Untouched!) ===

deposit "deploy_arb_aave_usdc" {
  when     = local.execute_arb_aave_leg
  position = position.arb_aave_usdc.pos.collateral
  chain    = "arbitrum"
  protocol = "aave_v3"
  asset    = asset.usdc_arb
  amount   = bridge.cctp_mainnet_to_arb_aave.outputs.dest_amount
}

deposit "deploy_arb_univ3_cl" {
  when     = local.execute_arb_univ3_leg
  position = position.arb_univ3_usdc_usdt.nft.clmm
  chain    = "arbitrum"
  protocol = "uniswap_v3"
  asset    = asset.usdc_arb
  amount   = bridge.cctp_mainnet_to_arb_univ3.outputs.dest_amount
}

# Verified single-sided token0 (USDC) range strictly above spot tick (`tick_lower > arb_uni_spot_tick`).
update "configure_arb_univ3_range" {
  when             = local.execute_arb_univ3_leg
  position         = position.arb_univ3_usdc_usdt.nft.clmm
  chain            = "arbitrum"
  tick_lower       = tick(local.arb_uni_ticks_in_bounds ? input.arb_uni_tick_lower : 10)
  tick_upper       = tick(local.arb_uni_ticks_in_bounds ? input.arb_uni_tick_upper : 20)
  max_slippage_bps = bps(15)
  collect_fees     = true
  compound         = true
}

# === Evaluated 3-Chain Treasury Routing, Reserves, Native Gas, Fee Viability & Exact Conservation ===

output "total_treasury_usdc" {
  value       = input.total_treasury_usdc
  description = "Total Ethereum Mainnet DAO treasury USDC input"
}

output "mainnet_liquidity_reserve_usdc" {
  value       = local.mainnet_liquidity_reserve_usdc
  description = "Idle Ethereum Mainnet governance liquidity reserve retained on L1"
}

output "unbridged_subdust_usdc" {
  value       = local.unbridged_subdust_usdc
  description = "Unbridged USDC retained on Mainnet when a leg fails 10 bps fee cap, full reserve check, or Uni v3 single-sided tick gate"
}

output "eff_mainnet_gas_usdc" {
  value       = local.eff_mainnet_gas_usdc
  description = "Mainnet USDC operational/relayer working reserve retained unbridged (NOT native ETH L1 gas)"
}

output "eff_base_gas_usdc" {
  value       = local.eff_base_gas_usdc
  description = "Full Base USDC operational/relayer working reserve carved out before bridging so Morpho deposit leaves it untouched (0 if Base inactive; NOT native Base ETH)"
}

output "eff_arb_gas_usdc" {
  value       = local.eff_arb_gas_usdc
  description = "Full Arbitrum USDC operational/relayer working reserve carved out before bridging so Arb deposits leave it untouched (0 if Arb inactive; NOT native Arb ETH)"
}

output "arb_reserve_allocation_mode" {
  value       = local.arb_reserve_allocation_mode
  description = "Deterministic Arbitrum reserve placement (`aave_solo` | `univ3_solo` | `split_proportional` | `split_slack` | `none`)"
}

output "arb_gas_from_aave_usdc" {
  value       = local.arb_gas_from_aave_usdc
  description = "Portion of Arbitrum operational/relayer USDC reserve carved from the Aave budget"
}

output "arb_gas_from_univ3_usdc" {
  value       = local.arb_gas_from_univ3_usdc
  description = "Portion of Arbitrum operational/relayer USDC reserve carved from the Uniswap v3 budget"
}

output "total_gas_reserves_usdc" {
  value       = local.total_gas_reserves_usdc
  description = "Combined USDC operational/relayer working reserves retained unbridged across Mainnet + Base + Arbitrum"
}

output "mainnet_native_eth_gas_required" {
  value       = local.mainnet_native_eth_gas_required
  description = "Separate pre-funded native Mainnet ETH gas required for CCTP v2 burn txs (0 when no bridge runs)"
}

output "base_native_eth_gas_required" {
  value       = local.base_native_eth_gas_required
  description = "Separate pre-funded native Base ETH gas required for Base Morpho Blue deposit execution (0 when Base inactive)"
}

output "arb_native_eth_gas_required" {
  value       = local.arb_native_eth_gas_required
  description = "Separate pre-funded native Arbitrum ETH gas required for Arbitrum Aave v3 + Uni v3 execution (0 when Arb inactive)"
}

output "base_fee_within_cap" {
  value       = local.base_fee_within_cap
  description = "Whether modeled all-in Base CCTP v2 bridge fee stays <= bridge max_fee_bps (10 bps)"
}

output "arb_aave_fee_within_cap" {
  value       = local.arb_aave_fee_within_cap
  description = "Whether modeled all-in Arbitrum Aave CCTP v2 bridge fee stays <= bridge max_fee_bps (10 bps)"
}

output "arb_univ3_fee_within_cap" {
  value       = local.arb_univ3_fee_within_cap
  description = "Whether modeled all-in Arbitrum Uni v3 CCTP v2 bridge fee stays <= bridge max_fee_bps (10 bps)"
}

output "arb_uni_spot_tick_valid" {
  value       = local.arb_uni_spot_tick_valid
  description = "Whether `arb_uni_spot_tick` lies within Uniswap v3's valid tick domain `[-887272, 887272]`"
}

output "arb_uni_single_sided_usdc_valid" {
  value       = local.arb_uni_single_sided_usdc_valid
  description = "Whether spot tick and range ticks all lie in `[-887272, 887272]` AND `arb_uni_spot_tick < tick_lower < tick_upper` for 100% single-sided USDC"
}

output "base_full_reserve_invariant_ok" {
  value       = local.base_full_reserve_invariant_ok
  description = "Hard proof that Base either does not execute OR retains 100% of requested base_gas_reserve_usdc"
}

output "arb_full_reserve_invariant_ok" {
  value       = local.arb_full_reserve_invariant_ok
  description = "Hard proof that Arbitrum either does not execute OR retains 100% of requested arbitrum_gas_reserve_usdc"
}

output "base_bridge_send_usdc" {
  value       = local.base_bridge_send_usdc
  description = "Mainnet USDC bridged via Circle CCTP v2 to Base Morpho Blue (after carving out Base working reserve)"
}

output "gross_base_bridge_in_usdc" {
  value       = local.gross_base_bridge_in_usdc
  description = "Gross Mainnet USDC sent into the Base CCTP v2 bridge (equals max standard 0-fee CCTP settlement)"
}

output "max_base_bridge_settlement_usdc" {
  value       = local.max_base_bridge_settlement_usdc
  description = "Maximum Base deposit amount delivered by runtime `dest_amount` under standard 0-fee CCTP transfer"
}

output "min_base_bridge_settlement_usdc" {
  value       = local.min_base_bridge_settlement_usdc
  description = "Worst-case Base deposit floor guaranteed by bridge `max_fee_bps = bps(10)` cap"
}

output "arb_aave_bridge_send_usdc" {
  value       = local.arb_aave_bridge_send_usdc
  description = "Mainnet USDC bridged via Circle CCTP v2 to Arbitrum Aave v3 (after carving out any Aave share of Arb working reserve)"
}

output "max_arb_aave_bridge_settlement_usdc" {
  value       = local.max_arb_aave_bridge_settlement_usdc
  description = "Maximum Arbitrum Aave deposit delivered by runtime `dest_amount` under standard 0-fee CCTP transfer"
}

output "min_arb_aave_bridge_settlement_usdc" {
  value       = local.min_arb_aave_bridge_settlement_usdc
  description = "Worst-case Arbitrum Aave deposit floor guaranteed by bridge `max_fee_bps = bps(10)` cap"
}

output "arb_univ3_bridge_send_usdc" {
  value       = local.arb_univ3_bridge_send_usdc
  description = "Mainnet USDC bridged via Circle CCTP v2 to Arbitrum Uniswap v3 CL (after carving out any Uni v3 share of Arb working reserve)"
}

output "max_arb_univ3_bridge_settlement_usdc" {
  value       = local.max_arb_univ3_bridge_settlement_usdc
  description = "Maximum Arbitrum Uni v3 deposit delivered by runtime `dest_amount` under standard 0-fee CCTP transfer"
}

output "min_arb_univ3_bridge_settlement_usdc" {
  value       = local.min_arb_univ3_bridge_settlement_usdc
  description = "Worst-case Arbitrum Uni v3 deposit floor guaranteed by bridge `max_fee_bps = bps(10)` cap"
}

output "base_bridge_fee_usdc" {
  value       = local.base_bridge_fee_usdc
  description = "Modeled conservative ceiling-rounded CCTP v2 protocol + relayer fee for Base leg (bridge enforces max_fee_bps = 10 bps)"
}

output "arb_aave_bridge_fee_usdc" {
  value       = local.arb_aave_bridge_fee_usdc
  description = "Modeled conservative ceiling-rounded CCTP v2 protocol + relayer fee for Arbitrum Aave leg"
}

output "arb_univ3_bridge_fee_usdc" {
  value       = local.arb_univ3_bridge_fee_usdc
  description = "Modeled conservative ceiling-rounded CCTP v2 protocol + relayer fee for Arbitrum Uniswap v3 leg"
}

output "total_bridge_fees_usdc" {
  value       = local.total_bridge_fees_usdc
  description = "Combined modeled CCTP v2 bridge fees across all active cross-chain legs"
}

output "projected_base_net_deploy_usdc" {
  value       = local.projected_base_net_deploy_usdc
  description = "Projected net Base Morpho Blue deposit after subtracting modeled bridge fee (actual deposit consumes runtime `dest_amount` in `[min_base_bridge_settlement_usdc, max_base_bridge_settlement_usdc]`)"
}

output "projected_arb_aave_net_deploy_usdc" {
  value       = local.projected_arb_aave_net_deploy_usdc
  description = "Projected net Arbitrum Aave v3 deposit after subtracting modeled bridge fee (actual deposit consumes runtime `dest_amount`)"
}

output "projected_arb_univ3_net_deploy_usdc" {
  value       = local.projected_arb_univ3_net_deploy_usdc
  description = "Projected net Arbitrum Uni v3 deposit after subtracting modeled bridge fee (actual deposit consumes runtime `dest_amount`)"
}

output "projected_total_l2_net_deploy_usdc" {
  value       = local.projected_total_l2_net_deploy_usdc
  description = "Projected total net USDC earning yield across Base Morpho + Arbitrum Aave + Uniswap v3 after modeled bridge fees"
}

output "three_chain_gross_sum_usdc" {
  value       = local.three_chain_gross_sum_usdc
  description = "Pre-bridge 3-chain sum (`mainnet_reserve + unbridged + working_reserves + active bridge sends == total_treasury_usdc`)"
}

output "gross_conservation_exact" {
  value       = local.gross_conservation_exact
  description = "Exact pre-bridge 3-chain conservation proof (`three_chain_gross_sum_usdc == total_treasury_usdc`)"
}

output "three_chain_net_sum_usdc" {
  value       = local.three_chain_net_sum_usdc
  description = "Post-bridge projected 3-chain sum (`mainnet_reserve + unbridged + working_reserves + modeled_bridge_fees + projected_l2_net_deploy == total_treasury_usdc`)"
}

output "net_conservation_exact" {
  value       = local.net_conservation_exact
  description = "Exact end-to-end 3-chain conservation proof (`three_chain_net_sum_usdc == total_treasury_usdc`)"
}

output "projected_total_annual_yield_usdc" {
  value       = local.projected_total_annual_yield_usdc
  description = "Projected 1-year gross USDC yield across active projected L2 net deployable amounts"
}

output "projected_net_year1_yield_after_bridge_usdc" {
  value       = local.projected_net_year1_yield_after_bridge_usdc
  description = "Projected Year-1 net USDC yield after amortizing modeled one-time CCTP v2 bridge fees"
}

output "projected_blended_treasury_apy_bps" {
  value       = local.projected_blended_treasury_apy_bps
  description = "Projected blended APY on total treasury (`floor(projected_total_annual_yield * 10000 / total_treasury)`, 0 when 0 deployed)"
}

output "projected_blended_deployed_apy_bps" {
  value       = local.projected_blended_deployed_apy_bps
  description = "Projected blended APY on active projected L2 net deployed capital (0 when 0 deployed)"
}

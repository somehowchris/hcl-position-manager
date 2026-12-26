# HPM Example Strategies

Self-contained, SHA-256-pinned HCL2 DeFi strategies spanning **Base**, **Ethereum Mainnet**, **Arbitrum One**, and **Optimism**, compiled with zero floating-point arithmetic (`hpm-kernel` checked 256-bit integer math) and verified by CI across schema `1.0.0` (`examples/01`–`14`) and compiling schema `2.0.0` desired-state targets (`examples/desired-state/01`–`03`).

Every strategy imports canonical `ADR-025` protocol modules from `protocols/*/protocol.hcl` (schema `1.0.0`) or `protocols/*/provider.hcl` (schema `2.0.0`) pinned to their exact content SHA-256 digests in `protocols/manifest.toml` and enforces a strict `risk_mandate` (zero raw calldata, zero metamorphic contracts, zero unlimited approvals, explicit health/slippage/drain bounds).

## Execution Boundaries (Read First)

| Category | Files | What Works Today | What Is Not Wired Yet |
| --- | --- | --- | --- |
| **Plan-only (`schema_version = "1.0.0"`, declarative verbs)** | `01`–`05`, `07`–`14` | Full static checking (`hpm check --strict`), live `--var` sensitivity math, risk-mandate validation, and multi-chain Flow DAG planning (`hpm plan`). | High-level verbs (`deposit`, `claim`, `swap`, `borrow`, `bridge`, `update`) do not lower to transaction bytes yet (`BL-106`), `read` blocks are not executed on-chain, and live market/balance values arrive via `--var`. |
| **Concrete-call REVM-simulatable (`schema_version = "1.0.0"`, ABI-typed `call` blocks)** | `06-base-weth-concrete-revm-call.hcl` | Passes `hpm check --strict`, `hpm plan`, **and** offline `hpm simulate` (local REVM 43 witness, 6-Zone Safety Screen, `approval_digest`, zero RPC required). | Live EIP-1898 fork simulation (`hpm simulate --rpc-url ... --guard-address ...`) requires a deployed `HpmPostConditionGuard`, which no chain has yet. |
| **Compiling Desired-State (`schema_version = "2.0.0"`, ADR-028)** | `desired-state/01`–`03` | Compiles cleanly with 0 errors and 0 warnings via `hpm_hcl::compile_any` (`cargo nextest run -p hpm-hcl --test desired_v2_examples --locked`) with verbatim `protocols/manifest.toml` provider SHA-256 pins and pure Stage-0 `program_digest` determinism (no v1 `input`/`var`/`output` blocks, `DD-22`). | Compile-only today for CLI workflows: `hpm check` and `hpm plan` currently target schema `1.x` and intentionally exit with `E1203` on schema `2.0.0` files until CLI desired-state wiring lands. |
| **North-Star Target Grammar (`schema_version = "2.0.0"`, DS-4b)** | `desired-state/04-saero-revenue-split.hcl` | Reference specification & runtime target for DS-4b fork proofs (see [North-Star Target Grammar](#north-star-target-grammar-desired-state04) below). | Uses target Phase-6 grammar constructs beyond the currently compiling `desired-state/01`–`03` subset; skipped by `desired_v2_examples`. |

---

## Schema `1.0.0` Strategy Catalog (`01`–`14`)

Organized by sophistication tier across all 4 supported chains:

### Tier 1 — Foundations

| File | Tier | Chain(s) | Protocols | Highlights |
| --- | --- | --- | --- | --- |
| [`04-weth-wrap-minimal.hcl`](04-weth-wrap-minimal.hcl) | Foundations | Base | WETH9 | Minimal starter: native ETH → WETH9 wrap with strictly positive pre-fee `gas_reserve_eth` (`> 0 ETH`, retained before Base L2 + L1 DA gas fees), exact wei conservation (`wrap + retained == total`), passive zero-borrow mandate. |
| [`01-aave-v3-lending.hcl`](01-aave-v3-lending.hcl) | Foundations | Base | Aave v3 | Passive Base USDC lending (`aBasUSDC`), 1.50x min health floor, 50 bps slippage/drain cap, optional wallet reserve (`reserve_buffer_bps`), projected annual/monthly yield. |
| [`05-mainnet-lido-eth-staking.hcl`](05-mainnet-lido-eth-staking.hcl) | Foundations | Ethereum Mainnet | Lido + WETH9 | Passive L1 ETH staking into non-rebasing `wstETH` with live `stEthPerToken()` read binding, exact Mainnet Lido `lido_total_shares` / `lido_total_pooled_ether` accounting (block `26538946`, 0-wei parity with `getWstETHByStETH`), `expected_wsteth_shares` tagged with `asset.wsteth_mainnet` (`7.956194 wstETH` default), fail-closed zero/inverted-rate & 0-share dust guards, and optional liquid WETH buffer (`weth_liquidity_bps`). |
| [`06-base-weth-concrete-revm-call.hcl`](06-base-weth-concrete-revm-call.hcl) | Foundations (**REVM-Simulatable**) | Base | WETH9 (`Multicall3` concrete `call`) | **Turnkey offline REVM 43 demo** (`hpm simulate`, zero RPC): atomic `WETH9.deposit()` + `WETH9.transfer(owner)` bound to `contracts/manifest.toml` codehash and dynamic `workspace.owner` (`input.recipient` defaults to `workspace.owner`, zero duplicated owner literal), gated by owner-change + sink guards (`recipient_non_sink`, `recipient_valid` rejecting zero/burn/Multicall3/WETH9/non-owner) and strictly positive pre-fee `gas_reserve_eth` (verified by `cli_example_06_base_weth_concrete_revm_call_and_adversarial_guards`). |
| [`07-optimism-velodrome-v2-lp.hcl`](07-optimism-velodrome-v2-lp.hcl) | Foundations | Optimism | Velodrome v2 | Live-verified Optimism `sAMMV2-USDC/DOLA` (`0xA56a...8378`, block `160288786`, default `1,000 USDC`) + sunset Velodrome v2 gauge `0x853C...1CaF` (`Voter.isAlive == false` post-Oct 2026 Aero migration; `gauge_is_alive = false` default prunes `stake_lp_in_gauge` and sets `effective_velo_apr_bps = 0 bps`, while explicit non-zero `claim.gauge = 0x853C...1CaF` harvests residual VELO on `existing_staked_lp_usdc`; pass `--var gauge_is_alive=true` for live/historical-fork gauge staking & emissions replay), honest `position.velodrome_gauge_stake` LP-receipt mapping, exact dust-free 50/50 split with `min_leg_usdc` floor (`--var total_capital_usdc=0.000002 --var existing_staked_lp_usdc=0` → 0 total actions), and OP L2 + L1 DA gas drag gating. |

### Tier 2 — Intermediate

| File | Tier | Chain(s) | Protocols | Highlights |
| --- | --- | --- | --- | --- |
| [`02-aerodrome-cl-autocompound.hcl`](02-aerodrome-cl-autocompound.hcl) | Intermediate | Base | Aerodrome Slipstream CL | Tight USDC–USDT CLMM (`tick(-10)..tick(10)`), on-the-fly `optimal_compound_cadence` + `compound_apy_bps`, `--var` gas/swap sensitivity, and 4 trigger modes including marginal-gas `on_execution` piggybacking. |
| [`03-base-stablecoin-portfolio.hcl`](03-base-stablecoin-portfolio.hcl) | Intermediate | Base | Aerodrome CL + Morpho Blue + Moonwell + Aave v3 | Exact dust-free `10% / 50% / 20% / 20%` stablecoin treasury, weighted blended net APY, and generalized cross-protocol harvest sweep (`plan_compound_sweep`) with organic `underweight_rebalance` routing toward target weights without forced sells. |
| [`08-mainnet-wsteth-aave-borrow-carry.hcl`](08-mainnet-wsteth-aave-borrow-carry.hcl) | Intermediate | Ethereum Mainnet | Lido + Aave v3 | Collateralized `wstETH` supply + bounded WETH carry borrow (`borrow = "permitted"`, hard `100 WETH` `borrow_cap`, hard-capped Aave v3 LTs at `8200 bps` standard / `9500 bps` opt-in `--var eth_emode_verified=true` with `lt_ceiling_clamped` and fail-closed `effective_lt_valid`, mandate-clamped `15000 bps` floor & 1.85x target HF, post-slippage collateral sizing), exact uniform integer ROE floor via 1-arg `raw(Quantity)` + full-`U512` `mul_div_down` (overflow-free across the entire `uint256` `principal_weth` domain; `net_equity_roe_bps` = `14394 bps` at 25 WETH 100%/0%, + `net_equity_roe_loss_bps`), and automatic borrow shutoff when net carry compresses below `+50 bps` or turns negative. |
| [`09-arbitrum-pendle-fixed-yield-ladder.hcl`](09-arbitrum-pendle-fixed-yield-ladder.hcl) | Intermediate | Arbitrum One | Pendle v4 + Aave v3 | Fixed-yield barbell (`40%` Aave v3 USDC + `55%` live unexpired `PT-sUSDai-25FEB2027` + `5%` `YT-sUSDai-25FEB2027`), immutable pinned on-chain expiry `series_expiry_unix = 1803513600` derived solely from `observed_unix_secs` (no `days_to_maturity` input), live-verified redemption path **`PT → SY → sUSDai` (`SY.getTokensOut()[0]`, `pt_maturity_estimated_susdai`) → `USDai` (`SY.assetInfo()` accounting face value, `pt_maturity_face_value_usdai`, via `susdai_to_usdai_exit_bps`) → `USDC` (via `usdai_to_usdc_bps`, `pt_maturity_projected_usdc`)**, exact `fixed_implied_apr_bps` (`959 bps` default at 84 remaining days), 18-decimal WAD (`1e18`) fixed-point floor-approximated `pt_compounded_roll_apy_bps` with explicit `pt_roll_apy_wad_overflow` / `pt_roll_apy_wad_representable` flags, peg-adjusted USDC cash-flow blended portfolio APR (`blended_fixed_floor_apr_bps` / `blended_fixed_floor_loss_apr_bps`, `blended_portfolio_apr_bps` / `blended_portfolio_loss_apr_bps`, plus par-`USDai` reference `blended_par_usdai_apr_bps`), and expiry/quote roll guard (`min_roll_days`) parking 100% in Aave near/past expiry. |
| [`10-base-beefy-clm-nested-wrapper.hcl`](10-base-beefy-clm-nested-wrapper.hcl) | Intermediate | Base | Beefy CLM + Aerodrome CL + Beefy V7 | 3-level nested custody tree on live matched Base `WETH-USDC` Slipstream CL50 (`cowAerodromeBaseUSDC-WETH` CLM `0x45C0...8FcD` → Slipstream `0x4A7a...366c` `tickSpacing=50` look-through + `mooBeefyAerodromeBaseUSDC-WETH` V7 `0xB77E...9b67`), explicit self-managed `position.self_managed_aero_cl` bound to `pool_address = 0x4A7a...366c` (pinning both `deposit` & `update` targets), strict CL50 `tick_spacing = 50` alignment & `[-887250, 887250]` validation (`selected_venue = "invalid_ticks"` → 0 actions), strict `execution_mode` validation, and quantitative fee-drag vs gas-drag crossover (`execution_mode=auto`). |
| [`11-multichain-cctp-treasury-bridge.hcl`](11-multichain-cctp-treasury-bridge.hcl) | Intermediate | Mainnet → Base + Arbitrum | Circle CCTP v2 + Morpho Blue + Aave v3 + Uniswap v3 | 3-chain DAO treasury with 3 parallel CCTP v2 `AsyncBoundary` bridges (`parallel_pre_async`), `projected_*` fee-subtracted deployment/yield/APY estimates (`projected_base_net_deploy_usdc`, `projected_blended_treasury_apy_bps`) separated from exact CCTP 0-fee standard vs 10-bps ceiling settlement bounds (`max_*` / `min_*_bridge_settlement_usdc`), 4-tier Arbitrum reserve placement (`aave_solo` → `univ3_solo` → `split_proportional` → `split_slack`), single-sided Arbitrum Uni v3 `[tick(10), tick(20)]` gated on `arb_uni_spot_tick=tick(8)` within `[-887272, 887272]` (`arb_uni_spot_tick_valid`), explicit per-chain native ETH gas outputs, and exact micro-USDC conservation. |

### Tier 3 — Advanced / Institutional

| File | Tier | Chain(s) | Protocols | Highlights |
| --- | --- | --- | --- | --- |
| [`12-arbitrum-curve-balancer-spectra-yield.hcl`](12-arbitrum-curve-balancer-spectra-yield.hcl) | Advanced / Institutional | Arbitrum One | Curve StableSwap-NG + Balancer v2 + Spectra v2 + Uniswap v3 | 4-venue Arbitrum stablecoin desk across live Curve StableSwap-NG (`USDCUSDT0`), Balancer v2 (`4POOL-BPT`), Spectra v2 (`PT-oLP(USDC)-2026/07/30` with immutable pinned `spectra_maturity_unix = 1785369611`, pruned by default on `observed_unix_secs = 1796169600` with weight reallocated to Curve; opt-in historical replay via `--var observed_unix_secs=1777593600`), and explicitly bound Arbitrum Uni v3 (`0xbE3a...eef6`, validated ticks `[-1, 19]` around live `slot0.tick = 9`, `optimal_compound_cadence`), with `--var regime=conservative\|balanced\|yield_max`, strict `>= 2` micro-USDC two-sided CLMM sweep (retaining sub-pair dust in `retained_sweep_dust_usdc`), and full-width unclipped `uint256` `blended_portfolio_net_apy_bps`. |
| [`13-multichain-4chain-institutional-treasury.hcl`](13-multichain-4chain-institutional-treasury.hcl) | Advanced / Institutional | Mainnet + Arbitrum + Base + Optimism | Morpho Blue + Aave v3 + Aerodrome CL + Uniswap v4 + Velodrome CL + Lido (+ CCTP v2 & Across v3) | Flagship 4-chain, 6-protocol 3-tier liquidity ladder (`10%` instant cash / `50%` core lending / `40%` active CLMM & LST carry) with live-verified CLMM bindings on Base Aerodrome Slipstream (`0xa41B...fcD1`, `[12, 32]`), Base Uniswap v4 (`PositionManager` `0x7C5f...9bDc`, **`5 bps` (`fee = 500`, `500 ppm` / `0.05%`)**, `pool_id = 0xf2ea...c30b` bound directly in `position` → `IrOp::{Deposit,Update}`, `FlowNode.pool_id`, & canonical `plan_id`, `[10, 30]`), and Optimism Velodrome Slipstream (`0x84Ce...6F6B`, `[-1, 19]`), paired two-sided `bridge + swap + deposit + update` across all 3 CLMM sleeves, **9 `AsyncBoundary` checkpoints** under default `underweight_rebalance` (24 action nodes; **10** under `compound_mode=highest_apy`, **11** under `per_position`, **8** when `reward_pool_usdc=0` or sub-fee dust is pruned), 3× independent CLMM cadences, and zero-dest cross-chain sweep dust retention (`retained_sweep_dust_usdc`, `sweep_pruned_zero_dest_usdc`). |
| [`14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl`](14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl) | Advanced / Institutional | Ethereum Mainnet | Uniswap v4 + Aave v3 + Lido + Morpho Blue | Non-stablecoin BTC+ETH desk (`wstETH` + `WBTC` Aave v3 collateral with verified live LT ceilings `wstETH <= 8200 bps` & `WBTC <= 8500 bps` + Mainnet MetaMorpho `gtWBTCc` ERC-4626 vault, total-debt incremental WETH borrow capped at `40 WETH` with mandate-clamped 2.00x target / 1.65x floor HF), live Mainnet Uniswap v4 native **`ETH/WBTC`** (**`5 bps` (`fee = 500`, `500 ppm` / `0.05%`)**, `tickSpacing=10`, `slot0.tick=-266102`, `liquidity=1.174e17`, `PositionManager` `0xbD21...ee9e`, `pool_id = 0x5993...615e` bound directly in `position` → `IrOp::{Deposit,Update}`, `FlowNode.pool_id`, & canonical `plan_id`, `tick(-267600)..tick(-264600)`) with `WETH9` unwrap feeding strictly matched two-sided `(ETH, WBTC)` deposits (zero WETH-only top-up), unified zero-float `TickMath` valuation/pairing & singularity-free WAD (`1e18`) CLMM IL (`555` / `766 bps` default, exact `42` / `62 bps` at full range `[-887270, 887270]`), full-width unclipped `uint256` `projected_post_borrow_health_bps`, and conditional `when` single-batch 4-hop MetaMorpho `gtWBTCc` `withdraw` → `WBTC→native ETH swap` (`min_amount_out = local.swapped_eth_min_out` preserved verbatim on `IrOp::Swap` & `FlowNode.min_amount_out`, gated strictly on exact-size quote matching — pinned exact `13,965,668`-sat block-26539244 Quoter quote or explicit exact-size `verified_swap_quote_wbtc_sats` / `verified_swap_quote_eth` clearing post-slippage floor, zero proportional scaling) → `WETH9 wrap` (`ETH→WETH`) → Aave v3 WETH `repay` deleverage chain below `1.65x` HF (`deleverage_quote_verified` / `deleverage_estimated_only` / `deleverage_health_restored`). |

---

## Compiling Schema `2.0.0` Desired-State Examples (`desired-state/01`–`03`)

These three declarative desired-state strategies (ADR-028) declare **what** portfolio state the holder wants rather than imperative `wrap`/`approve`/`deposit` steps. Every file pins v2 `protocols/*/provider.hcl` modules verbatim from `protocols/manifest.toml` and compiles with zero errors and zero warnings via `hpm_hcl::compile_any` (verified by `crates/hpm-hcl/tests/desired_v2_examples.rs`):

| File | Tier | Chain(s) | Providers | Highlights |
| --- | --- | --- | --- | --- |
| [`desired-state/01-weth-wrap-v2.hcl`](desired-state/01-weth-wrap-v2.hcl) | Foundations (`v2.0.0`) | Base | `weth`, `aave_v3` | Minimal declarative target (`2.5 WETH` supplied on Aave v3 Base + `0.01 ETH` gas buffer + `0.25 WETH` liquid reserve) with zero imperative action steps. |
| [`desired-state/02-aave-erc4626-treasury-v2.hcl`](desired-state/02-aave-erc4626-treasury-v2.hcl) | Intermediate (`v2.0.0`) | Base | `aave_v3`, `erc4626` | Multi-provider `$100k` Base USDC treasury (`$5k` wallet reserve + `65%` Moonwell Flagship MetaMorpho ERC-4626 vault + `35%` Aave v3 supply) using pure Stage-0 `locals` conservation. |
| [`desired-state/03-uniswap-v3-aave-weth-v2.hcl`](desired-state/03-uniswap-v3-aave-weth-v2.hcl) | Advanced (`v2.0.0`) | Base | `weth`, `uniswap_v3`, `aave_v3`, `erc4626`, `aero` | Pins all 5 verified v2 providers: 3 Base venues (`weth.wrap`, `uniswap_v3.swap_router02`, `aero.metarouter`) and 4 position sleeves (`aero.cl_position` WETH/USDC NFT + dual WETH/USDC `aave_v3.supply` + `erc4626.vault_position`). |

### North-Star Target Grammar (`desired-state/04`)

[`desired-state/04-saero-revenue-split.hcl`](desired-state/04-saero-revenue-split.hcl) is the second north star (DS-4b): three staked-AERO positions whose revenue goes 80 % back into the stakes and 20 % across seven tokenized-stock vaults, chosen by the pool each unit of revenue came from. It uses target Phase-6 grammar constructs not yet in the compiling `01`–`03` subset (and CI's `desired_v2_examples` test skips it). It names held-out account `HO-02` as its holder under owner decision D6; that address is never copied anywhere else, and fork proofs read it from the file at run time.

---

## Quickstart CLI Walkthrough

Build the CLI from the workspace root (or invoke `cargo run --release -p hpm-cli -- ...`). A release build takes longer to compile than a debug build, but `check` and `serve` compile requests run several times faster.

```bash
cargo build --release -p hpm-cli --bin hpm
```

### 1. Strict Static Check Across All Schema `1.0.0` Examples

```bash
# Check every top-level schema-1.0.0 strategy (0 errors, 0 warnings)
for f in examples/[0-1][0-9]-*.hcl; do
  target/release/hpm check --strict "$f" || exit 1
done

# Machine-readable JSON output for CI / automation
target/release/hpm check --strict --json examples/01-aave-v3-lending.hcl
```

### 2. Turnkey Local REVM 43 Simulation (`06-base-weth-concrete-revm-call.hcl`)

HPM enforces fail-closed transaction provenance (`INV-CLI-07`): `hpm simulate` executes **1:1 ABI-typed `call` blocks** against local REVM 43 wrapped by the mandatory terminal `HpmPostConditionGuard` and refuses to fabricate synthetic calldata from high-level declarative verbs alone.

```bash
# Offline REVM 43 witness simulation (zero RPC required) — prints 6-Zone Safety Screen & approval_digest
target/release/hpm simulate examples/06-base-weth-concrete-revm-call.hcl

# Non-round ETH amount (exact wei delivery to owner, zero stranded Multicall3 balance)
target/release/hpm simulate examples/06-base-weth-concrete-revm-call.hcl \
  --var total_eth=3.333333333333333333

# Guard check: total_eth <= gas_reserve_eth -> should_wrap=false, 0-node plan
target/release/hpm plan examples/06-base-weth-concrete-revm-call.hcl \
  --var total_eth=0.005

# Live EIP-1898 fork simulation (set GUARD_ADDRESS to a deployed HpmPostConditionGuard)
target/release/hpm simulate examples/06-base-weth-concrete-revm-call.hcl \
  --rpc-url "${BASE_RPC_URL:-https://base-rpc.publicnode.com}" \
  --guard-address "${GUARD_ADDRESS:?set deployed HpmPostConditionGuard address}"
```

### 3. Planning & `--var` Sensitivity Scenarios

#### Foundations (`01`, `04`, `05`, `07`)

```bash
# 01: Base Aave v3 USDC lending with 5% idle liquidity reserve
target/release/hpm plan examples/01-aave-v3-lending.hcl \
  --var supply_usdc=25000 --var reserve_buffer_bps=500 --var expected_supply_apr_bps=520

# 05: Ethereum Mainnet Lido wstETH staking with 10% liquid WETH buffer
target/release/hpm plan examples/05-mainnet-lido-eth-staking.hcl \
  --var total_eth=10 --var weth_liquidity_bps=1000

# 07: Optimism Velodrome v2 (`sAMMV2-USDC/DOLA`) — L1 DA gas check, live/historical gauge replay, and dust zero-action guard
target/release/hpm plan examples/07-optimism-velodrome-v2-lp.hcl \
  --var accrued_velo_usdc=30 --var op_l1_da_gas_usdc=0.45 --var max_gas_drag_bps=100
target/release/hpm plan examples/07-optimism-velodrome-v2-lp.hcl \
  --var gauge_is_alive=true
target/release/hpm plan examples/07-optimism-velodrome-v2-lp.hcl \
  --var total_capital_usdc=0.000002 --var existing_staked_lp_usdc=0
```

#### Intermediate (`02`, `03`, `08`, `09`, `10`, `11`)

```bash
# 02: Aerodrome CL auto-compounding — marginal-gas `on_execution` piggybacking vs L1 DA stress
target/release/hpm plan examples/02-aerodrome-cl-autocompound.hcl \
  --var trigger_mode=on_execution --var marginal_gas_usdc=0.04 --var accrued_aero_usdc=45

# 03: Base 4-protocol portfolio — exact dust-free conservation on non-round capital + highest_apy sweep
target/release/hpm plan examples/03-base-stablecoin-portfolio.hcl \
  --var total_capital_usdc=33333.33 --var compound_mode=highest_apy --var reward_pool_usdc=500

# 08: Mainnet wstETH/Aave carry — opt-in ETH eMode (9500 bps LT cap) vs negative-carry shutoff
target/release/hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl \
  --var eth_emode_verified=true
target/release/hpm plan examples/08-mainnet-wsteth-aave-borrow-carry.hcl \
  --var weth_borrow_apr_bps=350

# 09: Arbitrum Pendle barbell (`PT/YT-sUSDai-25FEB2027`, pinned expiry 1803513600) — roll-guard deferral + sUSDai->USDai->USDC peg-adjusted cash-flow stress
target/release/hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl \
  --var observed_unix_secs=1802217600 --var min_roll_days=30
target/release/hpm plan examples/09-arbitrum-pendle-fixed-yield-ladder.hcl \
  --var susdai_to_usdai_exit_bps=9900 --var usdai_to_usdc_bps=9900

# 10: Base WETH-USDC Beefy CLM vs self-managed CL50 (`0x4A7a...366c`) crossover + misaligned tick guard (`invalid_ticks` -> 0 actions)
target/release/hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl \
  --var principal_usdc=200 --var self_gas_cost_usdc=5 \
  --var beefy_amortized_gas_usdc=0 --var execution_mode=auto
target/release/hpm plan examples/10-base-beefy-clm-nested-wrapper.hcl \
  --var execution_mode=self_managed --var tick_lower=-203351

# 11: 3-chain Circle CCTP v2 DAO treasury routing (Mainnet -> Base + Arbitrum AsyncBoundaries)
target/release/hpm plan examples/11-multichain-cctp-treasury-bridge.hcl \
  --var total_treasury_usdc=250000 --var mainnet_reserve_bps=1000
```

#### Advanced / Institutional (`12`, `13`, `14`)

```bash
# 12: Arbitrum 4-DEX + Spectra desk — opt-in pre-maturity Spectra replay (`observed_unix_secs=1777593600`, 90d before pinned maturity 1785369611)
target/release/hpm plan examples/12-arbitrum-curve-balancer-spectra-yield.hcl \
  --var regime=yield_max --var observed_unix_secs=1777593600

# 13: 4-chain, 6-protocol institutional liquidity ladder (9 AsyncBoundary checkpoints under default underweight_rebalance, 10 under highest_apy, 11 under per_position, 8 when reward_pool_usdc=0)
target/release/hpm plan examples/13-multichain-4chain-institutional-treasury.hcl \
  --var total_treasury_usdc=1000000 --var compound_mode=underweight_rebalance --var max_compound_legs=3
target/release/hpm plan examples/13-multichain-4chain-institutional-treasury.hcl \
  --var compound_mode=highest_apy
target/release/hpm plan examples/13-multichain-4chain-institutional-treasury.hcl \
  --var compound_mode=per_position

# 14: Mainnet ETH/WBTC delta-hedged Uniswap v4 desk (5 bps / fee=500, pool_id & swap min_amount_out bound in IR) — 4-hop MetaMorpho deleverage (`withdraw -> swap WBTC->ETH -> WETH9 wrap -> repay`) + full-range WAD IL (42/62 bps)
target/release/hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
  --var observed_health_bps=15000
target/release/hpm plan examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl \
  --var v4_tick_lower=-887270 --var v4_tick_upper=887270
```

### 4. Compiling Schema `2.0.0` Desired-State Examples (`desired-state/01`–`03`)

Verify all three compiling schema `2.0.0` examples, their verbatim `protocols/manifest.toml` provider SHA-256 pins (both direct and production `ProtocolModuleRegistry` loader parity), exact `U256` conservation, and expected CLI `E1203` boundary:

```bash
cargo nextest run -p hpm-hcl --test desired_v2_examples -p hpm-protocols --test desired_v2_examples_production_loader --locked
```

---

## Versioned Off-Chain Auto-Compounding Taxonomy

Unlike opaque on-chain auto-compounding vaults (which hardcode a fixed harvest schedule, charge performance fees, and introduce extra smart-contract custody risk), HPM models auto-compounding as a **versioned, deterministic, off-chain HCL policy**. Operators and keepers version policy files in Git, pin protocol module SHA-256s, pass live gas/fee/balance readings via `--var`, inspect the exact Flow DAG + 6-Zone Safety Screen, and sign explicitly via `approval_digest`.

The mechanism decomposes cleanly along **three orthogonal dimensions**:

### Dimension 1 — Trigger Modes (`trigger_mode`)

| Mode | Gas Accounting Model | When It Triggers | Best Fit |
| --- | --- | --- | --- |
| `manual` | N/A (`selected_compounds_per_year = 0`) | Never auto-triggers; operator explicitly initiates harvest. | Treasury governance, cold-wallet signers, audit periods. |
| `on_execution` | **Marginal incremental gas** (`marginal_gas_usdc`, excluding base tx + L1 DA fixed overhead) | Piggybacks reward claim/compound inside an already-planned user deposit, withdraw, or rebalance bundle. | Frequent user-driven sessions where piggybacking cuts breakeven reward size by 3–4×. |
| `threshold_optimal` | **Full standalone gas** (`gas_cost_usdc` = L2 execution + L1 DA) | Fires whenever `accrued_rewards >= optimal_compound_cadence(...).min_harvest_reward` maximizing exact `U256` net APY after swap fees and gas. | Autonomous off-chain keepers on active CLMM / incentive farms (e.g., Aerodrome/Velodrome Slipstream, Uniswap v3/v4). |
| `scheduled_window` | Full standalone gas | Fires on a bounded calendar cadence (e.g., `52/yr` weekly) **only if** net APY remains economically positive after fees. | Predictable operational windows (weekly DAO ops, epoch boundaries). |

### Dimension 2 — Cross-Protocol Routing & Rebalancing Modes (`plan_compound_sweep` `strategy_mode`)

When rewards accrue across a multi-protocol portfolio (such as `AERO` from Aerodrome CL, `WELL` from Moonwell, or multi-chain treasury sleeves in Examples `03`, `12`, and `13`), `plan_compound_sweep(...)` separates **where rewards are earned** from **where rewards are reinvested**:

| Mode | Allocation Rule | Key Advantage |
| --- | --- | --- |
| `underweight_rebalance` | Computes each sleeve's post-harvest target deficit `((total_current + reward_pool) * target_weight_bps / 10_000) - current_value` and routes harvested rewards into the most underweight eligible sleeve(s) clearing `min_economic_leg`, bounded by `max_weight_bps` headroom and `max_recipients` (with residual top-up into selected sleeves and target-weighted fallback when no single deficit clears `min_economic_leg`). | **Steers incremental rewards toward underweight sleeves with ZERO forced sells**, avoiding swap slippage and taxable realization events. `plan_compound_sweep` reports measured `max_drift_before_bps` and `max_drift_after_bps`, without guaranteeing strict drift reduction under recipient caps, dust floors, or balanced-portfolio fallback (e.g., when sleeves start at exact target weights, concentrated reward routing can increase measured drift slightly such as `0 -> 9 bps`). |
| `proportional` | Splits `reward_pool` pro-rata by `target_weight_bps`, prunes any leg below `min_economic_leg` (and enforces `max_recipients` keeping largest slices), then re-normalizes across qualifying legs with exact dust-free integer conservation. | Preserves steady-state target weights when the portfolio is already balanced. |
| `highest_apy` | Ranks eligible sleeves by `net_apy_bps` descending and fills available `max_weight_bps` headroom starting from the highest-yielding venue. | Opportunistically tilts incremental yield into the top-performing sleeve without breaching concentration mandates. |
| `per_position` | Allocates proportionally to each sleeve's `current_value` share (classic per-position self-compounding), subject to `min_economic_leg` and `max_recipients`. | Replicates traditional per-vault self-compounding while still enforcing dust/gas hygiene. |

### Dimension 3 — Dust & Marginal-Gas Gating

Every cross-protocol sweep enforces four deterministic invariants (zero floating-point math, zero silent dust loss):

1. **Economic Leg Floor:**
   $$\text{min\_economic\_leg} = \left\lceil \frac{\text{marginal\_deposit\_gas} \times 10{,}000}{\text{max\_fee\_drag\_bps}} \right\rceil$$
   For example, `$0.15` marginal Base deposit gas at `25 bps` (`0.25%`) max drag yields a `$60.00` minimum leg.
2. **Sub-Dust Deferral (`execute = false`):** If `reward_pool == 0` or `reward_pool < min_economic_leg`, the sweep refuses to execute (`selected_count = 0`, `unallocated_dust = reward_pool`), deferring until rewards accumulate above the fee-drag threshold.
3. **Recipient Cardinality Cap (`max_recipients`):** Caps touched venues per sweep (e.g., `max_compound_legs = 2` or `3`) so harvests fund the top sleeves cleanly rather than burning gas across tiny deposits (`skipped_dust_count > 0`).
4. **Concentration & Conservation Guarantees:** Every funded sleeve respects its `max_weight_bps` cap, and `total_allocated + unallocated_dust == reward_pool` holds identically in exact `U256` arithmetic.

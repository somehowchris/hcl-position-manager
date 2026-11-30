# HPM Example Strategies

Self-contained, SHA-256-pinned HCL2 DeFi strategies targeting **Base**, compiled with zero floating-point arithmetic (`hpm-kernel` checked 256-bit math) and verified by CI via `hpm check --strict` and `hpm plan`.

> **Plan-only today.** These three strategies compile and plan, but they are not executable end to end: their action verbs (`deposit`, `claim`, `swap`, `update`) do not lower to transaction bytes, `read` blocks are not executed, and live values arrive through `--var` (backlog `BL-106`, reopened). The declarative desired-state engine of Phase 6 ([ADR-028](../docs/adr/028-declarative-desired-state-model.md)) replaces them: example 01 is rewritten in schema `2.0.0` and executed on a Base fork in DS-1, example 02 in DS-4, and example 03 stays schema `1.x` until DS-6. The live `hpm simulate --guard-address` walkthrough in §4 below needs a deployed `HpmPostConditionGuard`, which no chain has yet.

Every strategy imports canonical `ADR-025` protocol modules from `protocols/*/protocol.hcl` pinned to their exact content SHA-256 digests and enforces a strict `risk_mandate` (zero raw calldata, zero metamorphic contracts, zero unlimited approvals, explicit health/slippage bounds).

---

## Strategy Catalog

| Strategy | Protocols | Highlights |
| --- | --- | --- |
| [`01-aave-v3-lending.hcl`](01-aave-v3-lending.hcl) | Aave v3 (`base`) | Passive Base USDC lending (`aBasUSDC`), 1.50x min health floor, 50 bps slippage/drain cap, optional wallet liquidity reserve (`--var reserve_buffer_bps=500`), projected annual/monthly yield outputs. |
| [`02-aerodrome-cl-autocompound.hcl`](02-aerodrome-cl-autocompound.hcl) | Aerodrome Slipstream CL (`base`) | Tight USDC–USDT CLMM position (`tick(-10)..tick(10)`) with on-the-fly optimal compounding reassessment (`optimal_compound_cadence` + `compound_apy_bps`), live swap/gas fee sensitivity via `--var`, and 4 trigger modes including marginal-gas `on_execution` piggybacking. |
| [`03-base-stablecoin-portfolio.hcl`](03-base-stablecoin-portfolio.hcl) | Aerodrome CL + Morpho Blue + Moonwell + Aave v3 (`base`) | Exact dust-free `10% / 50% / 20% / 20%` stablecoin treasury (`sum == total_capital_usdc` for any input), weighted blended net APY, and generalized cross-protocol harvest sweep via `plan_compound_sweep(...)` with organic `underweight_rebalance` drift reduction and sub-dust gas gating. |

---

## Desired-State Targets (`desired-state/`)

[`desired-state/`](desired-state/) holds strategies written in schema `2.0.0`, which compile only once the Phase 6 phase that implements them lands; CI's examples suite skips that directory until then. Example 04 there is the second north star (DS-4b): three staked-AERO positions whose revenue goes 80 % back into the stakes and 20 % across seven tokenized-stock vaults, chosen by the pool each unit of revenue came from. It names held-out account `HO-02` as its holder under owner decision D6; that address is never copied anywhere else, and fork proofs read it from the file at run time.

---

## Quickstart CLI Walkthrough

Build the CLI from the workspace root (or invoke `cargo run -p hpm-cli -- ...`):

```bash
cargo build -p hpm-cli --bin hpm
```

### 1. Aave v3 USDC Lending (`01-aave-v3-lending.hcl`)

Static verification, evaluated outputs, and Flow DAG planning:

```bash
# Strict static check (0 errors, 0 warnings) + evaluated outputs
target/debug/hpm check --strict examples/01-aave-v3-lending.hcl

# Override supply capital & keep a 5% (500 bps) idle liquidity buffer
target/debug/hpm plan examples/01-aave-v3-lending.hcl \
  --var supply_usdc=25000 \
  --var reserve_buffer_bps=500 \
  --var expected_supply_apr_bps=520

# Machine-readable JSON output for automation / CI
target/debug/hpm check --strict --json examples/01-aave-v3-lending.hcl
```

### 2. Aerodrome Slipstream CL Auto-Compounding (`02-aerodrome-cl-autocompound.hcl`)

Reassess optimal compounding frequency, harvest interval, minimum reward threshold, and net APY **on the fly** whenever Base L2/L1 DA gas or AERO swap fees change:

```bash
# Default Base gas ($0.15) & Slipstream swap fee (10 bps)
target/debug/hpm check --strict examples/02-aerodrome-cl-autocompound.hcl

# Stress-test higher L1 DA gas ($0.45) and elevated swap impact (25 bps)
target/debug/hpm check --strict examples/02-aerodrome-cl-autocompound.hcl \
  --var gas_cost_usdc=0.45 \
  --var swap_fee_bps=25

# Compare standalone keeper tx vs piggybacking on user execution (`on_execution`)
# Piggybacking charges only `marginal_gas_usdc` ($0.04) instead of full base+L1 DA gas ($0.15),
# lowering `min_harvest_reward` ($79.66 -> $40.88) and lifting `optimal_net_apy_bps`.
target/debug/hpm plan examples/02-aerodrome-cl-autocompound.hcl \
  --var trigger_mode=on_execution \
  --var marginal_gas_usdc=0.04 \
  --var accrued_aero_usdc=45

# JSON output comparing optimal vs daily (365/yr) vs weekly (52/yr) vs uncompounded (1/yr)
target/debug/hpm plan --json examples/02-aerodrome-cl-autocompound.hcl \
  --var principal_usdc=10000 \
  --var gas_cost_usdc=0.45 \
  --var swap_fee_bps=25
```

### 3. Base Multi-Protocol Stablecoin Portfolio (`03-base-stablecoin-portfolio.hcl`)

Verify exact `10% Aero CL / 50% Morpho Vault / 20% Moonwell / 20% Aave v3` conservation and test generalized cross-protocol harvest sweeps:

```bash
# Default $100,000 portfolio + $180 harvest routed into top 2 underweight sleeves (Morpho + Aave)
target/debug/hpm check --strict examples/03-base-stablecoin-portfolio.hcl

# Exact integer conservation on non-round capital (zero dust lost!)
target/debug/hpm check --strict --json examples/03-base-stablecoin-portfolio.hcl \
  --var total_capital_usdc=33333.33

# Sub-dust harvest deferral: $25 reward pool < $60 min economic leg ($0.15 / 25 bps) -> execute=false
target/debug/hpm check --strict examples/03-base-stablecoin-portfolio.hcl \
  --var reward_pool_usdc=25 \
  --var marginal_deposit_gas_usdc=0.15 \
  --var max_fee_drag_bps=25

# Switch routing policy on the fly: proportional vs highest_apy vs per_position
target/debug/hpm plan examples/03-base-stablecoin-portfolio.hcl \
  --var compound_mode=highest_apy \
  --var reward_pool_usdc=500 \
  --var max_compound_legs=2
```

### 4. Local REVM 42 Simulation (`hpm simulate`)

HPM enforces fail-closed transaction provenance (`INV-CLI-07`): `hpm simulate` executes **1:1 ABI-typed `call` blocks** against local REVM 42 wrapped by the mandatory terminal `HpmPostConditionGuard` and refuses to fabricate synthetic calldata from high-level declarative verbs alone.

- **Offline REVM 42 witness demo (zero RPC required):** scaffold a concrete WETH9 strategy with `hpm init` and simulate it directly:
  ```bash
  target/debug/hpm init /tmp/hpm-demo --chain base
  target/debug/hpm simulate /tmp/hpm-demo/strategies/main.hcl
  ```
- **Live Base EIP-1898 fork simulation:** add verified `call` blocks bound to pinned `contracts/manifest.json` ABIs and simulate against a live Base RPC + deployed `HpmPostConditionGuard`:
  ```bash
  target/debug/hpm simulate strategies/my_concrete_calls.hcl \
    --rpc-url https://base-rpc.publicnode.com \
    --guard-address <DEPLOYED_HPM_POST_CONDITION_GUARD>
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
| `threshold_optimal` | **Full standalone gas** (`gas_cost_usdc` = Base L2 execution + L1 DA) | Fires whenever `accrued_rewards >= optimal_compound_cadence(...).min_harvest_reward` maximizing exact `U256` net APY after swap fees and gas. | Autonomous off-chain keepers on active CLMM / incentive farms (e.g., Aerodrome Slipstream). |
| `scheduled_window` | Full standalone gas | Fires on a bounded calendar cadence (e.g., `52/yr` weekly) **only if** net APY remains economically positive after fees. | Predictable operational windows (weekly DAO ops, epoch boundaries). |

### Dimension 2 — Cross-Protocol Routing & Rebalancing Modes (`plan_compound_sweep` `strategy_mode`)

When rewards accrue across a multi-protocol portfolio (such as `AERO` from Aerodrome CL and `WELL` from Moonwell), `plan_compound_sweep(...)` separates **where rewards are earned** from **where rewards are reinvested**:

| Mode | Allocation Rule | Key Advantage |
| --- | --- | --- |
| `underweight_rebalance` | Computes each sleeve's post-harvest target deficit `((total_current + reward_pool) * target_weight_bps / 10_000) - current_value` and routes harvested rewards strictly into the most underweight sleeve(s), bounded by `max_weight_bps` and `max_recipients`. | **Organically reduces portfolio drift (`max_drift_after_bps < max_drift_before_bps`) with ZERO forced sells**, avoiding swap slippage and taxable realization events. |
| `proportional` | Splits `reward_pool` pro-rata by `target_weight_bps`, prunes any leg below `min_economic_leg` (and enforces `max_recipients` keeping largest slices), then re-normalizes across qualifying legs with exact dust-free integer conservation. | Preserves steady-state target weights when the portfolio is already balanced. |
| `highest_apy` | Ranks eligible sleeves by `net_apy_bps` descending and fills available `max_weight_bps` headroom starting from the highest-yielding venue. | Opportunistically tilts incremental yield into the top-performing sleeve without breaching concentration mandates. |
| `per_position` | Allocates proportionally to each sleeve's `current_value` share (classic per-position self-compounding), subject to `min_economic_leg` and `max_recipients`. | Replicates traditional per-vault self-compounding while still enforcing dust/gas hygiene. |

### Dimension 3 — Dust & Marginal-Gas Gating

Every cross-protocol sweep enforces four deterministic invariants (zero floating-point math, zero silent dust loss):

1. **Economic Leg Floor:**
   $$\text{min\_economic\_leg} = \left\lceil \frac{\text{marginal\_deposit\_gas} \times 10{,}000}{\text{max\_fee\_drag\_bps}} \right\rceil$$
   For example, `$0.15` marginal Base deposit gas at `25 bps` (`0.25%`) max drag yields a `$60.00` minimum leg.
2. **Sub-Dust Deferral (`execute = false`):** If `reward_pool == 0` or `reward_pool < min_economic_leg`, the sweep refuses to execute (`selected_count = 0`, `unallocated_dust = reward_pool`), deferring until rewards accumulate above the fee-drag threshold.
3. **Recipient Cardinality Cap (`max_recipients`):** Caps touched venues per sweep (e.g., `max_compound_legs = 2`) so a `$180` harvest funds the top 1–2 sleeves cleanly rather than burning gas across 4 tiny deposits (`skipped_dust_count > 0`).
4. **Concentration & Conservation Guarantees:** Every funded sleeve respects its `max_weight_bps` cap, and `total_allocated + unallocated_dust == reward_pool` holds identically in exact `U256` arithmetic.

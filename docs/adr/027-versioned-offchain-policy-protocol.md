# ADR-027: Off-Chain Versioned Adaptation, Auto-Compounding & Yield-Directed Rebalancing Policy Protocol

- **Status:** Proposed (Architecture & Implementation Plan Approved; Stage-0 HCL Builtins & Examples Shipping in Phase 4, Full `policy` Block Milestones `P-A`..`P-D` Scheduled Post-`v1.0.0` / Phase 5+)
- **Date:** 2026-11-29
- **Deciders:** HPM Architecture & Quantitative Strategy Team
- **Related:** [ADR-001](../../STATE.md#4-recent-decisions-log-adrs), [ADR-016](../../STATE.md#4-recent-decisions-log-adrs), [ADR-025](../../STATE.md#4-recent-decisions-log-adrs), [ADR-026](026-firn-and-ice-brand-identity.md), [SPEC-12](../specs/12-versioned-policy-and-autocompounding.md), [SOTA Research](../research/sota-defi-autocompounding-and-rebalancing.md)

---

## Context

Institutional and power-user DeFi portfolios combine heterogeneous yield sources — concentrated-liquidity gauges (Aerodrome Slipstream CL earning `AERO`), isolated lending vaults (Morpho Blue / MetaMorpho earning native interest + `MORPHO`/Merkl), and money markets (Moonwell, Aave v3 earning native interest + `WELL`). Existing approaches suffer from structural flaws:
1. **Pooled on-chain auto-compounders (Beefy, Gamma, Yearn vaults)** hardcode single-venue swap paths, charge `2%–10%` performance fees, introduce wrapper custody risk, and self-compound overweight positions instead of rebalancing portfolios.
2. **Opaque off-chain keeper bots** run unversioned floating-point scripts with hot private keys, rely on centralized aggregator APIs, cannot replay decisions deterministically, and burn gas/tax compounding sub-dust legs or stranding `13%–33%` CLMM ratio-mismatch residuals.

## Decision

Extend `ADR-025`'s SHA-256 content-addressed `.hcl` module architecture into a **generalizable, off-chain, versioned DeFi policy protocol** with four decoupled layers:
1. **Versioned Declarative Policies (`policies/manifest.toml` + `hpm.lock.toml` + first-class `policy` HCL blocks):** Separate trigger cadence (`manual`, `on_execution` piggyback, `threshold_optimal`, `epoch_window` with randomized jitter, `drift_triggered`, `health_factor_triggered`) from routing scope (`per_position`, `protocol_pooled`, `portfolio_proportional`, **`underweight_rebalance` zero-sell default**, `marginal_apy_waterfill`, `treasury_reserve_sink`) and strict economic/safety guards.
2. **Exact Zero-Float `U256` Kernel Optimization (`hpm-kernel::policy_math`):** Implement deterministic integer optimal compounding (accounting for fixed L2 + Fjord/Jovian L1 DA gas, swap fees, quadratic AMM impact, and hyper-APR concavity above `392.15%`), Lambert $W_0$ opportunistic piggybacking, zero-sell $\ell_1$/$\ell_2$ water-filling, IRM kink-aware marginal-rate equalization, and submodular top-$k$ dust-pruning recipient selection.
3. **Pass 0.5 Piggyback Admission + Counterfactual REVM Verification + `HpmPostConditionGuard` v2:** Merge positive-EV harvests atomically into active Wave-0 `Weiroll`/`Multicall3` bundles, verify positive incremental REVM net delta (auto-evicting toxic/dusty reward legs without blocking the operator's core transaction), and enforce inclusion-time `ClmmTwapCheck`, `ClmmLiquidityFloorCheck`, `MorphoHealthCheck`, and `Erc4626ShareRateCheck`.
4. **Zero-Custody Default (`INV-CLI-06`) with Optional Least-Privilege Delegation:** Default execution emits certified unsigned EIP-1559 payloads (`hpm watch --dry-run`, `hpm daemon --unsigned-webhook`, CoW/Milkman `priceChecker` swaps). Unattended execution never holds full wallet keys; operators opt in via deterministic `hpm export-policy --target zodiac-roles-v2 | erc7579-session` policy compilation or Makina Caliber Merkle leaves.

## Consequences

- **Positive:** Bit-for-bit deterministic historical replayability (`PolicyId` → `PolicyEvalId` → `ExecutionId`), `10×–25×` faster zero-sell drift contraction, `24–77 bps/yr` after-tax alpha on appreciated portfolios, `0%` CLMM ratio residuals when sweeping into lending vaults, zero third-party performance-fee drag, and formal Creusot + TLA+ safety proofs.
- **Trade-offs:** Adds static Stage-1 policy diagnostics (`E5020`–`W5027`), requires tracking `cumulative_ordinary_income_base` in `LotLedger::verify_pnl_conservation()`, and requires an optional v2 deployment of immutable `HpmPostConditionGuard.sol` for CLMM TWAP/liquidity and Morpho/ERC-4626 checks.
- **Stage-0 Bridge (Phase 4):** Pure zero-float `U256` builtins (`isqrt`, `compound_apy_bps`, `optimal_compound_cadence`, `plan_compound_sweep`) and compiling examples (`examples/01..03-*.hcl`) ship immediately in PR #5 while full `policy` blocks (`P-A`..`P-D`) follow cleanly without disrupting `protocols/manifest.toml` (`35/35`).

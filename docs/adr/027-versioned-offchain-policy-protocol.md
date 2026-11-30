# ADR-027: Off-Chain Versioned Adaptation, Auto-Compounding & Yield-Directed Rebalancing Policy Protocol

- **Status:** Amended by ADR-028 (2026-11-30). Stage-0 builtins are removed in DS-4; the first policy kind (compound, threshold_optimal, distribution legs) ships in DS-4 and DS-4b; Layer 3 piggyback, guard v2 checks and Tier 2 delegation are deferred (see Amendment 1). *(Originally: Proposed; architecture and implementation plan approved; Stage-0 HCL builtins and examples shipped in Phase 4.)*
- **Date:** 2026-11-29
- **Deciders:** HPM Architecture & Quantitative Strategy Team
- **Related:** [ADR-001](../../STATE.md#4-recent-decisions-log-adrs), [ADR-016](../../STATE.md#4-recent-decisions-log-adrs), [ADR-025](../../STATE.md#4-recent-decisions-log-adrs), [ADR-026](026-firn-and-ice-brand-identity.md), [SPEC-12](../specs/12-versioned-policy-and-autocompounding.md), [SOTA Research](../research/sota-defi-autocompounding-and-rebalancing.md), [ADR-028](028-declarative-desired-state-model.md), [ADR-029](029-accounts-enforcement-approval-and-state.md)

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
- **Stage-0 Bridge (Phase 4):** Pure zero-float `U256` builtins (`isqrt`, `compound_apy_bps`, `optimal_compound_cadence`, `plan_compound_sweep`) and compiling examples (`examples/01..03-*.hcl`) ship immediately in PR #5 while full `policy` blocks (`P-A`..`P-D`) follow cleanly without disrupting `protocols/manifest.toml` (`35/35`). Superseded in DS-4 by ADR-028: the three compound builtins are deleted (`isqrt` stays) and examples 02 (rewritten) and 03 (locals removed) stop using them.

## Amendment 1 (2026-11-30, ADR-028)

1. **Inputs are observed, never passed.** Accrued rewards come from provider `estimate` reads, principal from provider `valuation`, gas from the plan block, prices from the reference-price module (TWAP reads that provider venues declare; else unavailable and the policy waits). Policy inputs fed through `--var` are removed.
2. **Threshold rule.** `threshold_optimal` harvests iff `accrued² ≥ cost · (2 · principal + cost)`, subject to `max_fee_drag_bps` and `min_interval_secs`. It needs no APR. It replaces the discrete APR optimiser, the hyper-APR inflection and the Lambert W₀ piggyback threshold. *(Confirmed by the owner on 2026-11-30: design DD-08.)*
3. **Routing scope becomes distribution legs.** `distribute` legs whose shares sum to 10 000 bps send proceeds to `"source"`, a position, a set (`equal`, explicit or `by_origin` weights with `unmatched`), a mandate-listed `recipient`, or `"hold"`. `reinvest_target` is the one-leg case. Proceeds are split at the receipt in integer units, remainder to the last leg.
4. **Layer 3 piggyback is superseded.** Standalone Weiroll and Multicall3 are no longer execution targets (ADR-029). Compounding is one guarded batch on a Safe and two rounds on an EOA. Pass 0.5 admission and 500-position chunking are not scheduled.
5. **Layer 4 custody tiers.** Tier 0 stays: `hpm apply --unsigned-out` exports the next envelope with its gate certificate. Tier 1 (Makina leaves) moves to ADR-029 (DS-2b). Tier 2 (`hpm export-policy`, `hpm watch`, `hpm daemon`) is deferred.
6. **Guard v2 checks** are added only where ADR-029's enforcement table needs them; none is needed through DS-4b. Each addition is a new CREATE2 deployment and codehash pin.
7. **Identities.** `policies/manifest.toml`, `hpm.lock.toml` and `PolicyEvalId` are deferred. `PolicyId = H("hpm.dev/v2/policy", name, version, legs)` enters the intent id, and the plan artefact's pinned blocks make an evaluation replayable.
8. **Diagnostics.** Of `E5020`–`W5027` only `E5023` is implemented; the rest stay reserved. New policy and distribution codes are `E5030`–`W5048`.

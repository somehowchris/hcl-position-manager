# 12 — Versioned Off-Chain Policy, Auto-Compounding & Yield-Directed Rebalancing Protocol

> **Status:** Normative Architecture & Phased Implementation Specification (`ADR-027`)
>
> **Research Foundation:** [SOTA DeFi Auto-Compounding & Rebalancing Research](../research/sota-defi-autocompounding-and-rebalancing.md)
>
> **Upstream Contracts:** [SPEC-01](01-hcl-language.md) · [SPEC-02](02-flow-graph-and-execution.md) · [SPEC-03](03-revm-and-fork-verification.md) · [SPEC-04](04-position-accounting.md) · [SPEC-05](05-protocols-and-contracts.md) · [SPEC-06](06-convex-routing-and-indexing.md) · [SPEC-09](09-cli-and-api.md) · [ADR-025](../../STATE.md#4-recent-decisions-log-adrs) · [ADR-026](../adr/026-firn-and-ice-brand-identity.md) · [ADR-027](../adr/027-versioned-offchain-policy-protocol.md)

All components specified herein strictly uphold `hpm`'s engineering invariants: **zero first-party `dyn`**, **zero `unsafe`**, **zero panics/unwraps/unchecked indexing**, **zero floating-point (`f32`/`f64`) arithmetic in financial or policy math**, **zero `rhai`**, **100% RPC-only runtime data (`ADR-001`)**, **lower-before-REVM `ExecutionId` byte-identity (`ADR-016`/`FC-01`)**, and **strictly zero-custody default (`INV-CLI-06`)**.

---

## 1. Off-Chain Versioned Protocol Model (`ADR-027`)

`ADR-027` generalizes `ADR-025` (`protocols/manifest.toml`) so **strategies, auto-compounding policies, rebalancing rules, and protocol adapters form one SemVer + SHA-256 content-addressed DAG** auditable via `git diff` + `hpm diff` and deterministically replayable at any historical block.

### 1.1 Content-Addressed Closure & Replay Identity Chain

```text
workspace/
├── contracts/manifest.toml        # Verified contracts (abi_sha256, codehash, 6 proxy kinds)
├── protocols/manifest.toml        # ADR-025: 35+ SHA-256 .hcl protocol & archetype modules
├── policies/
│   ├── manifest.toml              # ADR-027: SHA-256 pinned policy archetypes & presets
│   └── archetypes/
│       ├── ev_compound.hcl        # Positive-EV compounding + Lambert W0 piggyback
│       ├── inflow_waterfill.hcl   # Zero-sell yield-directed drift-reducing waterfill
│       ├── threshold_rebalance.hcl# Banded hysteresis + CoW-netted swap rebalance
│       ├── yield_waterfill.hcl    # IRM kink-aware marginal-APY waterfill
│       └── clmm_range_adapt.hcl   # Dual-position no-swap & tick-buffer CLMM adaptation
└── hpm.lock.toml                  # Workspace lockfile pinning full 4-tuple replay closure
```

**Domain-Separated BLAKE3 Commitment Chain:**
1. **`PolicyId`** (`"hpm.dev/v1/compiled-policy"`): commits `(policy_kind, name, semver, canonical_policy_ast, risk_mandate.canonical_hash(), transitive_module_sha256s)`. Hashed into `ProgramId`.
2. **`PolicyEvalId`** (`"hpm.dev/v1/policy-evaluation"`): commits `(policy_id, program_id, pinned_block_refs, pool_snapshot_hash, portfolio_snapshot_hash, gas_oracle_snapshot_hash, evaluator_semver)`.
3. **`ExecutionId`** (`"hpm.dev/v1/lowered-bundle"`): extended to commit `policy_eval_ids: Vec<PolicyEvalId>`, cryptographically binding every lowered `Weiroll`/`Multicall3`/`Makina` byte payload to the exact policy evaluation that produced it.

### 1.2 Clean 4-Layer Architecture

1. **Layer 1 — Versioned Declarative Policy (`.hcl` + `hpm.lock.toml`, `Stage::Const`):** Pure typed `hpm-hcl` compiler; validates weight sums, mandate subsumption, zero-sell compatibility, and SHA-256 pins statically.
2. **Layer 2 — Deterministic Onchain Snapshot + Live Gas/IRM Feed (`Stage::Snapshot`):** Strictly RPC-only via `erpc` (EIP-1898 `block_hash` pin); batched `Multicall3` probes for `PortfolioSnapshot`, claimable rewards (`CLGauge`, `MultiRewardDistributor`, Merkl), lending IRM utilization & caps, and Base Fjord/Jovian gas scalars. Missing/stale reads propagate fail-closed as `Known::Unavailable` / `Known::Stale`.
3. **Layer 3 — Pure Zero-Float Policy Evaluator & Waterfill Optimizer (`hpm-kernel::policy_math` + `hpm-routing` + `hpm-flow`):** Exact `U256` integer kernels solving optimal compounding frequency (including hyper-APR inflection & Lambert $W_0$ piggyback thresholds), zero-sell drift water-filling, IRM kink marginal-rate equalization, and Pass 0.5 Wave-0 piggyback admission.
4. **Layer 4 — Certified Lowering, Post-Condition Guard & Custody Tiers (`hpm-lowering` + `hpm-sim` + `hpm-exec`):**
   - **Tier 0 (Default, Zero-Custody `INV-CLI-06`):** `hpm watch --dry-run` and `hpm daemon --unsigned-webhook` emit certified unsigned EIP-1559 payloads + `approval_digest` (and optional CoW/Milkman `priceChecker` swap orders for delayed multisig signing).
   - **Tier 1 (Opt-In Makina Caliber):** Pre-approved double-hashed Merkle leaves pinning targets, selectors, recipient, and `HpmPostConditionGuard`.
   - **Tier 2 (Opt-In Scoped Delegation Compiler):** `hpm export-policy --target zodiac-roles-v2 | erc7579-session` compiles least-privilege `(target, selector, c.avatar, allowance_cap, mandatory HpmPostConditionGuard)` rules directly from SHA-256-pinned HCL so keepers execute only verified harvests without holding custody.

---

## 2. First-Class HCL Policy Language Grammar (`hpm-hcl`)

Extends `SPEC-01 §2.1` using `hcl-edit`'s native two-label syntax (`policy "<kind>" "<name>"`):

```ebnf
PolicyBlock   ::= "policy" ("compound" | "rebalance" | "clmm_range" | "health_guard") StringLit "{"
                    { PolicyAttr | TriggerBlock | ScopeBlock | EconomicsBlock | RoutingBlock | GuardsBlock | FallbackBlock }
                  "}" ;
```

### 2.1 Reference Composition (`10%` Aero CL / `50%` Morpho / `40%` Moonwell + Aave)

```hcl
policy "compound" "base_stable_autocompound" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.base_treasury

  trigger {
    mode                = "hybrid"              # "manual" | "on_execution" | "threshold_optimal" | "epoch_window" | "hybrid"
    piggyback_waves     = [0]                   # strictly Wave-0 pre-async atomic bundles
    epoch_jitter_secs   = [900, 14400]          # +15m..+4h randomized jitter after Thu 00:00 UTC Aero flip
    max_interval_secs   = 604800                # 7d liveness heartbeat if EV > 0
  }

  scope {
    positions            = [position.aero_cl_usdc_usdt, position.morpho_usdc, position.moonwell_usdc, position.aave_usdc]
    reward_assets        = [asset.aero_base, asset.well_base, asset.morpho_base]
    reinvest_target      = "waterfill_policy"   # "per_position" | "protocol_pooled" | "portfolio_proportional" | "waterfill_policy" | "treasury_sink"
    rebalance_policy_ref = policy.rebalance.base_zero_sell_waterfill
  }

  economics {
    base_currency           = asset.usdc_base
    min_net_ev              = units("1.00", asset.usdc_base)
    piggyback_marginal_ev   = units("0.10", asset.usdc_base)
    dust_threshold          = units("0.80", asset.usdc_base)
    max_fee_drag_bps        = bps(50)           # (L2 + Fjord L1 DA + Jovian op) <= 0.50% of gross reward
    max_recipients          = 2                 # top-k underweight consolidation (eliminates dust & extra deposit gas)
    compounding_horizon_secs = 7776000          # 90d payback horizon
  }

  routing {
    router                  = "convex"          # local Angeris CFMM; opt-in "cow_milkman" for delayed multisig
    max_slippage_bps        = bps(30)
    max_price_impact_bps    = bps(75)
    allow_cow_netting       = true
    clmm_residual_policy    = "sweep_to_sink"   # "sweep_to_sink" | "carry_over"
  }

  guards {
    require_post_condition_guard    = true      # mandatory HpmPostConditionGuard STATICCALL
    require_zero_residual_allowance = true
    twap_window_secs                = 1800
    max_twap_deviation_bps          = bps(50)
    min_health_factor_bps           = 15000
    cooldown_secs                   = 14400
    forbid_principal_sell           = true
    max_weiroll_slots_budget        = 28
  }

  fallback {
    on_dust               = "carry_over_virtual_ledger"
    on_negative_ev        = "defer"
    on_out_of_range_clmm  = "divert_to_lending"
    on_dead_gauge_epoch   = "alert_and_skip"
    on_stale_observation  = "block_fail_closed"
    on_revm_ev_regression = "drop_offending_leg_and_resim"
  }
}
```

### 2.2 Stage-1 Static Diagnostics (`E5020`–`W5027`)

| Code | Condition Enforced at Stage 1 (`hpm check`) |
|---|---|
| **`E5020`** | `sum(target_weights) != bps(10000)` |
| **`E5021`** | `policy.routing.max_slippage_bps > risk_mandate.max_slippage_bps` |
| **`E5022`** | `policy.guards.min_health_factor_bps < risk_mandate.health.intermediate_floor_bps()` |
| **`E5023`** | Scoped position's chain or protocol is outside `risk_mandate.{chains,protocols}` |
| **`E5024`** | `forbid_principal_sell = true` combined with sell-requiring `threshold_swap` mode |
| **`E5025`** | Any `target_weights[p] > max_concentration_bps[p]` or `sum(max_concentration_bps) < bps(10000)` |
| **`E5026`** | `policies/manifest.toml` or `hpm.lock.toml` SHA-256 mismatch |
| **`W5027`** | Non-blocking warning when Weiroll slot cap or REVM counterfactual check cleanly evicts a piggyback leg |

*(Note: Phase 4 already lands immediate pure zero-float `U256` HCL builtins `isqrt`, `compound_apy_bps`, `optimal_compound_cadence`, and `plan_compound_sweep` in `crates/hpm-hcl/src/eval.rs` alongside compiling strategies in `examples/{01,02,03}-*.hcl` as the Stage-0 bridge to full `policy` blocks.)*

---

## 3. Pass 0.5 Piggyback Admission & 500-Position Chunking (`hpm-flow` + `hpm-sim`)

1. **Wave-0 Piggyback Admission (Pass 0.5, before Passes 1–5):**
   - Evaluates eligible pending claims against the post-base-trade `PoolStateOverlay` via `ConvexRouter::estimate_marginal_route_cost` (eliminating shared-pool double-quoting `FC-05`) and Lambert $W_0$ piggyback threshold $R^*_{\text{piggyback}}$.
   - Respects backend capabilities: `Weiroll` supports full `claim -> swap -> deposit` `InTx` return wiring; `Multicall3` permits only `claim`-only or fixed-observed-amount swaps gated by `BalanceDeltaCheck` (never faking `E4005`); `Makina` approved leaves remain strictly immutable.
   - Greedily admits legs by descending marginal EV while respecting `weiroll_slots <= min(127 - GUARD_SLOTS, max_weiroll_slots_budget)` (`E4008`) and EIP-7825 `16,777,216` gas cap.
   - Feeds admitted `NodeOrigin::PolicyPiggyback` nodes into Passes 1–3 for approval coalescing, Pass 2 CoW netting (0-bps opposing-flow cancellation with `FC-06` `RewriteWitness`), and unified swap consolidation.
2. **Counterfactual Warm-`CacheDB` REVM Check (`hpm-sim`):**
   - Simulates $B_0 \cup H$ alongside fast warm-`CacheDB` baseline $B_0$ (`< 15 ms`), asserting REVM-observed `net_base_delta(B_0 ∪ H) - net_base_delta(B_0) >= piggyback_marginal_ev`. Toxic/fee-on-transfer reward legs that regress EV are evicted (`W5027`) and re-lowered automatically so the operator's core tx is never blocked.
3. **500-Position Institutional Fleet Chunking:** Partitions large harvests into Stage A ($M$ claim-collection batches of `~25–35` positions, skipping sub-dust gauges) $\to$ Stage B (`1` unified convex swap + top-$k$ underweight deposits, $k \le 4$ + `HpmPostConditionGuard`).

---

## 4. On-Chain `HpmPostConditionGuard` v2 Extensions (`contracts/src/HpmPostConditionGuard.sol`)

Preserve stateless zero-storage `STATICCALL` architecture while adding four targeted checks to `PostConditionBundle`:
1. **`ClmmTwapCheck { address pool; uint32 twapWindowSecs; int24 maxTickDeviation; }`**: Verifies `|spotTick - twapTick| <= maxTickDeviation` via `slot0()` + `observe([twapWindowSecs, 0])` on Uniswap v3 & Aerodrome Slipstream.
2. **`ClmmLiquidityFloorCheck { address nfpm; uint256 tokenId; uint128 minPostLiquidity; }`**: Verifies ERC-721 LP NFT `positions(tokenId).liquidity >= minPostLiquidity` after `increaseLiquidity`.
3. **`MorphoHealthCheck { address morpho; bytes32 marketId; address account; uint256 maxBorrowShares; uint256 minCollateral; }`**: Enforces Morpho Blue isolated market solvency alongside existing Aave & Compound/Moonwell checks.
4. **`Erc4626ShareRateCheck { address vault; uint256 minAssetsPerShareWad; uint256 maxAssetsPerShareWad; }`**: Bounds `vault.convertToAssets(1e18)` at inclusion time against ERC-4626 donation/inflation attacks.

---

## 5. Accounting, CLI, API & Glacier Ledger UI Integration

### 5.1 `hpm-accounting` Reconciliation Upgrade
- Add `cumulative_ordinary_income_base: U256` to `LotLedger` (`crates/hpm-accounting/src/ledger.rs`), fixing `verify_pnl_conservation()` for `CashFlowKind::YieldOrIncentiveClaim`:
  $$\text{NAV}_M - \text{NAV}_0 - \text{CF}_{\text{ext}} = \text{OrdinaryIncome}_{\text{claimed}} + \text{RealizedCapPnL} + \text{UnrealizedCapPnL}$$
- Add wallet-scoped `(Chain, OwnerAddress, AssetId)` lot containers (`IRS Rev. Proc. 2024-28`), contemporaneous pre-broadcast `SpecificId` relief records, and `CashFlowKind::FeeOrGasPayment` native-ETH gas disposals.

### 5.2 CLI & HTTP API Surfaces
- **CLI (`bins/hpm-cli`):** `hpm policy {list, verify, evaluate <FILE> [--at-block N]}`, `hpm plan --piggyback-compound`, `hpm diff --with-compounds [--with-rebalance]`, `hpm watch --dry-run`, `hpm daemon --unsigned-webhook <HTTPS_URL>` (strictly rejecting private keys per `INV-CLI-06`), and `hpm export-policy --target zodiac-roles-v2 | erc7579-session`.
- **HTTP API (`crates/hpm-api`):** `GET /v1/policies`, `POST /v1/policies/evaluate`, piggyback flags on `POST /v1/plan` & `POST /v1/diff`, session-scoped SSE events `PolicyProposalReady` & `PolicyLegSkipped`.

### 5.3 Glacier Ledger / Firn & Ice UI (`apps/web`, `ADR-026`)
- **Review Desk (`/`):** Hairline editorial **"Policy Optimization & Harvest Summary"** (Gross Accrued vs. Marginal Gas/Slippage vs. Net Harvest NPV, Drift Contraction `<DimensionLine>` Firn Before vs. Ice After, and collapsible Skipped Dust/Deferred table — strictly preserving the One Card Rule).
- **Rail Map (`/rails`):** Dashed-Firn `piggyback` pills inside host Wave-0 atomic brackets, Inspector breakdown (Standalone vs. Piggyback EV, Gas Saved, Weiroll slots `k / 127`, Counterfactual REVM Delta), and quiet `"Skipped legs (N)"` toggle.
- **Score Editor (`/score`):** `"Policy"` catalog tab serving `GET /v1/policies` SHA-256 module imports + inline `E5020`–`E5026` diagnostics.

---

## 6. Formal Verification Invariants & Phased Implementation Plan

### 6.1 Formal Proofs (`hpm-kernel` Creusot + TLA+/TLC + Real-EOA Fork Proofs)
- **Creusot (`crates/hpm-kernel/src/policy_math.rs`):**
  - `INV-POL-01` (Exact cross-multiplied EV & fee-drag gate — zero integer-division bypass).
  - `INV-POL-02` (Exact reward conservation: `claimed == swapped_in + native_reinvested + retained_dust + protocol_fee`).
  - `INV-POL-03` (Waterfill cap preservation: no leg exceeds `max_concentration_bps`, overweight legs receive `delta == 0`).
  - `INV-POL-04` (Monotonic zero-sell drift contraction: `L1_post_num * V_pre <= L1_pre_num * V_post`).
  - `INV-POL-05` (Piggyback admission bounds: `slots <= 127 - guard_slots`, `gas <= gas_cap`, `makina_locked == false`).
- **TLA+ (`verification/tla/PolicyHarvestLifecycle.tla`):** Exhaustive TLC safety & liveness across crashes, reorgs, and concurrent standalone/piggyback workers (`ZeroDoubleClaimAcrossCrashRetry`, `PolicyEvalMatchesSealedBroadcast`, `PiggybackEvictionReSealsCleanly`, `ZeroCustodyDaemonInvariant`).
- **Real-EOA Base Fork Proof (`crates/hpm-fork-proofs`):** Zero `vm.prank`; atomic `Weiroll` operator swap + piggybacked Aerodrome gauge claim + `ConvexRouter` swap + reinvest + `HpmPostConditionGuard` with `0-wei` REVM parity and slippage-manipulation revert test.

### 6.2 Phased Implementation Milestones (`P-A` → `P-D`)

| Milestone | Core Deliverables | Exit & Verification Gates |
|---|---|---|
| **P-A: Policy Language, Kernel Math & Accounting Foundation** | `hpm-kernel::policy_math` (exact `U256` hyper-APR compounding, Lambert $W_0$ piggyback, waterfill, IRM kink solver), `hpm-domain` policy DTOs & `E5020`–`W5027`, `hpm-hcl` `policy` AST/compiler, `policies/manifest.toml` + 5 archetypes + `xtask verify-policies`, `LotLedger` `cumulative_ordinary_income_base` fix | `proptest` 100k + Creusot SMT proofs green; `miette` diagnostics tests `E5020`–`E5026`; `LotLedger` conservation tests green; `xtask no-dyn`, `verify-policies`, `alloc-budget` pass |
| **P-B: Pure Evaluator, Piggyback DAG & Guard v2** | `hpm-protocols` reward & IRM `Multicall3` probes; `hpm-routing::estimate_marginal_route_cost`; `hpm-flow` Pass 0.5 piggyback + 500-pos 2-stage chunking; `hpm-sim` warm-`CacheDB` counterfactual check; `HpmPostConditionGuard.sol` v2 (`ClmmTwapCheck`, `ClmmLiquidityFloorCheck`, `MorphoHealthCheck`, `Erc4626ShareRateCheck`); CLI `policy evaluate`, `plan --piggyback-compound`, `diff --with-compounds` | Deterministic replay (`PolicyEvalId`/`ExecutionId` identical at pinned historical block); Forge guard v2 tests 100%; 500-pos Criterion bench `< 50 ms` on 2 vCPUs |
| **P-C: Durable Claim Ledger, TLA+ Proof, Zero-Custody Daemon & Scoped Delegation** | `PolicyHarvestLifecycle.tla` (Safety + Liveness); `hpm-runtime` `redb` `PolicyClaimLedger`; `hpm-exec` `PolicyBroadcastGuard`; CLI `watch --dry-run`, `daemon --unsigned-webhook`, `export-policy --target zodiac-roles-v2\|erc7579-session`; CoW/Milkman swap lowering; real-EOA Base fork proof | Exhaustive TLC `0` violations; `xtask check-signer-isolation` clean; real-EOA Base fork `0-wei` REVM parity + revert proof green |
| **P-D: OpenAPI 3.1 API & Glacier Ledger UI Integration** | `hpm-api` `/v1/policies`, `/v1/policies/evaluate`, piggyback plan/diff flags, session-scoped SSE; `apps/web` Review Desk Harvest NPV & Drift `<DimensionLine>`, Rail Map piggyback pills & skipped-leg toggle, Score `Policy` tab | OpenAPI 3.1 + `api_integration.rs` green; `SPEC-11` 5 gates (`tsc`, `oxlint`, `verify-palette.sh` 66/66, `axe-core` `0`, `CLS = 0`, Playwright) + Opus 5.5 visual sign-off |

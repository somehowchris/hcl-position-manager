# 12 — Versioned Off-Chain Policy, Auto-Compounding & Yield-Directed Rebalancing Protocol

> **Status:** Normative Architecture & Phased Implementation Specification (`ADR-027`, amended by `ADR-028` on 2026-11-30). §2 (compound grammar; since design revision 5 a position attaches its policy with a `compound` block), §2.3 (distribution legs) and §2.4 (threshold trigger) are normative for DS-4 and DS-4b; sections marked **Deferred** or **Superseded** are not scheduled.
>
> **Research Foundation:** [SOTA DeFi Auto-Compounding & Rebalancing Research](../research/sota-defi-autocompounding-and-rebalancing.md)
>
> **Upstream Contracts:** [SPEC-01](01-hcl-language.md) · [SPEC-02](02-flow-graph-and-execution.md) · [SPEC-03](03-revm-and-fork-verification.md) · [SPEC-04](04-position-accounting.md) · [SPEC-05](05-protocols-and-contracts.md) · [SPEC-06](06-convex-routing-and-indexing.md) · [SPEC-09](09-cli-and-api.md) · [ADR-025](../../STATE.md#4-recent-decisions-log-adrs) · [ADR-026](../adr/026-firn-and-ice-brand-identity.md) · [ADR-027](../adr/027-versioned-offchain-policy-protocol.md) · [ADR-028](../adr/028-declarative-desired-state-model.md) · [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md)

All components specified herein strictly uphold `hpm`'s engineering invariants: **zero first-party `dyn`**, **zero `unsafe`**, **zero panics/unwraps/unchecked indexing**, **zero floating-point (`f32`/`f64`) arithmetic in financial or policy math**, **zero `rhai`**, **100% RPC-only runtime data (`ADR-001`)**, **lower-before-REVM `ExecutionId` byte-identity (`ADR-016`/`FC-01`); on the schema-2.0.0 path sealed executables and a fresh-simulation gate before every signature (`ADR-029`)**, and **strictly zero-custody default (`INV-CLI-06`)**.

---

## 1. Off-Chain Versioned Protocol Model (`ADR-027`)

`ADR-027` generalizes `ADR-025` (`protocols/manifest.toml`) so **strategies, auto-compounding policies, rebalancing rules, and protocol adapters form one SemVer + SHA-256 content-addressed DAG** auditable via `git diff` + `hpm plan` and deterministically replayable at any historical block. Every policy input is observed at the plan's pinned block; nothing is passed with `--var` (`ADR-028`).

### 1.1 Content-Addressed Closure & Replay Identity Chain

> **Deferred:** `policies/`, `hpm.lock.toml`, `PolicyEvalId` and `ExecutionId.policy_eval_ids`. In schema 2.0.0, `PolicyId = H("hpm.dev/v2/policy", name, version, legs canonical)` is committed through the intent id (`ADR-029` §6), and the plan artefact's pinned blocks make an evaluation replayable.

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

> **Amended by ADR-028 (schema 2.0.0).** **Layer 2:** provider `estimate` (accrued rewards) and `valuation` (principal) reads at one pinned block; reference prices from the CL TWAP reads that provider venues declare over `twap_window_secs`, else unavailable (`E6107`, the decision waits); the lending-oracle path stays schema-1.x only. **Layer 3:** `hpm-kernel::policy_math` Kernel D (threshold, fee drag, exact splits, conservation, time gates); no APR, no Lambert $W_0$, no waterfill in this change. **Layer 4:** Tier 0 = `hpm apply --unsigned-out` (one envelope with its gate certificate); Tier 1 Makina leaves = `ADR-029` DS-2b; Tier 2 delegation compilers, `hpm watch` and `hpm daemon` **Deferred**. The text below describes the original `ADR-027` layers.

1. **Layer 1 — Versioned Declarative Policy (`.hcl` + `hpm.lock.toml`, `Stage::Const`):** Pure typed `hpm-hcl` compiler; validates weight sums, mandate subsumption, zero-sell compatibility, and SHA-256 pins statically.
2. **Layer 2 — Deterministic Onchain Snapshot + Live Gas/IRM Feed (`Stage::Snapshot`):** Strictly RPC-only via `erpc` (EIP-1898 `block_hash` pin); batched `Multicall3` probes for `PortfolioSnapshot`, claimable rewards (`CLGauge`, `MultiRewardDistributor`, Merkl), lending IRM utilization & caps, and Base Fjord/Jovian gas scalars. Missing/stale reads propagate fail-closed as `Known::Unavailable` / `Known::Stale`.
3. **Layer 3 — Pure Zero-Float Policy Evaluator & Waterfill Optimizer (`hpm-kernel::policy_math` + `hpm-routing` + `hpm-flow`):** Exact `U256` integer kernels solving optimal compounding frequency (including hyper-APR inflection & Lambert $W_0$ piggyback thresholds), zero-sell drift water-filling, IRM kink marginal-rate equalization, and Pass 0.5 Wave-0 piggyback admission.
4. **Layer 4 — Certified Lowering, Post-Condition Guard & Custody Tiers (`hpm-lowering` + `hpm-sim` + `hpm-exec`):**
   - **Tier 0 (Default, Zero-Custody `INV-CLI-06`):** `hpm watch --dry-run` and `hpm daemon --unsigned-webhook` emit certified unsigned EIP-1559 payloads + `approval_digest` (and optional CoW/Milkman `priceChecker` swap orders for delayed multisig signing).
   - **Tier 1 (Opt-In Makina Caliber):** Pre-approved double-hashed Merkle leaves pinning targets, selectors, recipient, and `HpmPostConditionGuard`.
   - **Tier 2 (Opt-In Scoped Delegation Compiler):** `hpm export-policy --target zodiac-roles-v2 | erc7579-session` compiles least-privilege `(target, selector, c.avatar, allowance_cap, mandatory HpmPostConditionGuard)` rules directly from SHA-256-pinned HCL so keepers execute only verified harvests without holding custody.

---

## 2. First-Class HCL Policy Language Grammar (`hpm-hcl`)

Extends `SPEC-01 §2.1a` using `hcl-edit`'s native two-label syntax (`policy "<kind>" "<name>"`). **Schema 2.0.0 grammar (ADR-028, normative for DS-4 and DS-4b):**

```ebnf
Position     ::= "position" Label "{" … [ Compound ] "}"             (* SPEC-01 §2.1a; at most one compound block, E5038 *)
Compound     ::= "compound" "{"
                   ( "policy" "=" PolicyRef                         (* reference form: a policy shared by any number of positions *)
                   | [ "version" "=" SemVerString ] PolicyBody )    (* inline form: this block's own policy; version default "1.0.0" *)
                 "}"                                                (* reference form iff "policy" is set; both or neither is E5038 *)
Policy       ::= "policy" "\"compound\"" Label "{"                 (* Label is an identifier, E2002; unique across policy kinds, E2001 *)
                   "version" "=" SemVerString
                   PolicyBody                                       (* lists no sources: positions attach it *)
                 "}"
PolicyBody   ::= "risk_mandate" "=" MandateRef  Trigger  { Distribute }
PolicyRef    ::= "policy" "." Ident                                 (* policy.revenue *)
Trigger      ::= "trigger" "{" "mode" "=" "\"threshold_optimal\""
                               [ "max_fee_drag_bps"  "=" BpsExpr ]     (* default bps(500) *)
                               [ "min_interval_secs" "=" Int ]         (* default 0 *)
                             "}"
Distribute   ::= "distribute" "{"
                   "share" "=" BpsExpr
                   "to"    "=" ( "\"source\"" | "\"hold\"" | PositionRef | PositionSetRef | RecipientRef )
                   [ "as"        "=" AssetRef ]
                   [ "weights"   "=" ( "\"equal\"" | "\"by_origin\"" | "{" { "(" PositionRef ")" "=" BpsExpr } "}" ) ]   (* keys in parentheses *)
                   [ "unmatched" "=" ( "\"pro_rata\"" | "\"source\"" | "\"hold\"" ) ]   (* only with by_origin; default pro_rata *)
                   [ "basis"     "=" "\"realised\"" ]                                  (* "accrued" is E1212 *)
                   [ "min"       "=" QuantityExpr ]
                 "}"
```

Only `policy "compound"` with `trigger { mode = "threshold_optimal" }` is accepted; other kinds and modes, and `basis = "accrued"`, are reserved (`E1212`). A policy lists no sources: a position attaches one with a nested `compound` block (design revision 5, DD-48), either by reference, `compound { policy = policy.<label> }`, so one policy serves any number of positions and `for_each` instances, or inline, `compound { risk_mandate = …, trigger { … }, distribute { … } }`, for a one-off position. That position is the policy's **source**; an inline policy is named `position.<name>.compound`. A position has at most one `compound` block, and a block is in the reference form exactly when it sets `policy` (`policy` beside a body part, or an empty block, is `E5038`). A policy no position attaches compiles with the warning `W5048`. A strategy declares exactly one `risk_mandate`, which every policy names (`E5050`, design revision 5.1, DD-50), so one plan has one mandate. The full strategy grammar and its semantics are [SPEC-01](01-hcl-language.md) §2.1a.

**Original `ADR-027` grammar (Deferred beyond the compound kind):**

```ebnf
PolicyBlock   ::= "policy" ("compound" | "rebalance" | "clmm_range" | "health_guard") StringLit "{"
                    { PolicyAttr | TriggerBlock | ScopeBlock | EconomicsBlock | RoutingBlock | GuardsBlock | FallbackBlock }
                  "}" ;
```

### 2.1 Reference Composition (staked AERO, 80 / 20 by origin)

The policy block of the desired-state example 04 (`examples/desired-state/04-saero-revenue-split.hcl`): three staked-AERO positions whose revenue goes 80 % back into the stake that earned it and 20 % across a set of seven tokenized-stock vault positions, chosen by the pool each unit of revenue came from. Each stake attaches the policy with `compound { policy = policy.revenue }`, so the three stakes are its sources.

```hcl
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

position "stake_nvda" {
  type       = aero.stake
  chain      = "base"
  term       = "max"
  allocation = [{ pool = aero.pool.usdc_nvdac, share = bps(10000) }]

  compound { policy = policy.revenue }  # stake_stocks and stake_majors attach it the same way
}
```

### 2.2 Stage-1 Static Diagnostics (`E5020`–`W5027`)

> Only `E5023` is implemented by `ADR-028`; `E5020`–`E5022`, `E5024`–`E5026` and `W5027` stay reserved. Desired-state policy codes `E5030`–`E5050` are listed in [SPEC-01](01-hcl-language.md) §8.3.1.

| Code | Condition Enforced at Stage 1 (`hpm check`) |
|---|---|
| **`E5020`** | `sum(target_weights) != bps(10000)` |
| **`E5021`** | `policy.routing.max_slippage_bps > risk_mandate.max_slippage_bps` |
| **`E5022`** | `policy.guards.min_health_factor_bps < risk_mandate.health.intermediate_floor_bps()` |
| **`E5023`** | A policy source's chain or protocol is outside `risk_mandate.{chains,protocols}` |
| **`E5024`** | `forbid_principal_sell = true` combined with sell-requiring `threshold_swap` mode |
| **`E5025`** | Any `target_weights[p] > max_concentration_bps[p]` or `sum(max_concentration_bps) < bps(10000)` |
| **`E5026`** | `policies/manifest.toml` or `hpm.lock.toml` SHA-256 mismatch |
| **`W5027`** | Non-blocking warning when Weiroll slot cap or REVM counterfactual check cleanly evicts a piggyback leg |

*(The Stage-0 builtins `compound_apy_bps`, `optimal_compound_cadence` and `plan_compound_sweep` are deleted in DS-4; `isqrt` stays. Examples 02 (rewritten) and 03 (compound locals removed, golden plan regenerated) stop using them.)*

### 2.3 Distribution Legs

Legs' shares are positive and sum to 10 000 (`E5030`); destinations are distinct (`E5037`). Destinations: `"source"` (the source that earned the proceed; every source must declare `increase` and `absorbs`, `E5033`, as for `unmatched = "source"`), a position, a position set (weights `"equal"`, explicit (sum 10 000, `E5040`; members only, `E5044`) or `"by_origin"` (`E5034`; every member absorbs one asset, so a pair-absorbing member is refused)), a `recipient` (listed in the mandate, `E5031`, through a leg whose `as`, required, `E5036`, is an ERC-20 asset the mandate caps for it, `E5035`), or `"hold"` with `as` (`E5036`). No `distribute` block means one leg `{ share = bps(10000), to = "source" }` (the old `reinvest_target` is the one-leg case). Every destination other than `"source"`, and `as`, must lie on each source's chain (`E5033`, `E5036`, at that source's `compound` block), so a policy with such a leg is shared only by sources on one chain. Sharing a policy shares its legs, mandate and trigger; the harvest decision, the last-harvest time and the `"source"` buckets are per source, while the other leg buckets and the by-origin `pro_rata` weights pool the earmarks of every source in the round.

- **By origin.** A proceed with origin pool `o` is split equally over the destinations whose absorbed asset is one of `o`'s tokens. Unmatched revenue follows `unmatched`: `"pro_rata"` (default) spreads it by the base-currency value, at the pinned block, of the matched revenue each fed destination receives in the round, and carries it if a needed price is unavailable or every weight is zero (*owner-confirmed 2026-11-30*: design DD-09, the D3 assumption); `"source"` returns it to the source that earned it (a per-source bucket even without a `"source"` leg); `"hold"` releases it to free inventory. In a shared policy the matched revenue of every source counts, so a source whose pools match no destination is spread by the other sources' matched value.
- **Split point.** At settlement each proceed is split across legs by `split_exact_u128` in declaration order, remainder to the last leg; per leg, buckets follow the canonical order of design §5.4.2 (DD-10). The split needs no price, so it is exact and replayable. For a Safe, debit each executed projected spend from its own leg’s actual shares in log order. A leg with no executed debit keeps its share as `Harvest`. A spent leg’s excess becomes `Residual`.
- **Dust.** A bucket below `min` or below the economic minimum carries (`W6111`).
- **Recipients.** Addresses are EIP-55 checksummed; caps are per (recipient, asset) in native units over a rolling period (DD-27): at most one per recipient and asset (`E2001`), a period of at least one second (`E5049`), one recipient name per (chain, address) (`E2001`), ERC-20 assets only (a native cap or a native `as` on a recipient leg is `E1212`, reserved). Every recipient leg declares `as`, so every recipient bucket is one capped ERC-20 asset and native proceeds are converted first. The check runs after routing, at each payout's exact amount (its inputs already in `as` plus its conversion swaps' enforced minimums; a rejected payout carries its whole bucket, and its conversion is dropped), and counts the token's `Transfer(holder → recipient)` logs in the window `(t − period_secs, t]` plus every payout to the same (chain, recipient, asset) that the plan already admitted from any policy, against the plan mandate's cap; the gate checks it again before each transfer is signed, so the cap bounds `hpm`'s own payouts against the transfers observed up to the gate block (one another process makes after it is counted by the next plan); a bucket without a readable total carries; a leg moves only earmarked proceeds; the plan prints the full address; the first transfer to an address needs explicit acceptance; changing it changes the intent id. Admission produces the final transfer used for binding and hashing, including a payout entirely funded by conversion. The sealed ERC-20 transfer calldata fixes the amount. The Safe guard separately bounds the per-asset net balance decrease of the batch.
- **Rounds.** A policy round opens per (policy, chain), only on a due harvest or Spendable harvest earmarks on that chain; residual earmarks (swap surplus, the excess on a Safe leg with executed projected spend) ride only in an opened round on their chain. A carried Harvest share can open a later round once it reaches Spendable. Subsequent Safe policy passes use only sources that finished the first pinned preview, including after gas repricing. Swap surplus is measured per receipt and output token (one router call can serve several buckets), booked only when every step of the receipt's executable that can deliver the token is a bucket's swap or a harvest (whose yield rules book its own transfers), and split over the buckets by their enforced minimums, then over each bucket's inputs (by the swaps' minimums across input assets, then by input amount across sources), so each residual earmark has one source.
- **Policy edits.** Changed legs re-split unspent earmarks; a removed policy, or a source that is removed or no longer attaches the policy, releases them (`W6114`; a detached source releases only its own, and a release wins over a re-split). Moving a source between the inline and the reference form changes its policy's name, so its unspent earmarks are released too; compounding resumes at the next harvest.
- **Basis.** `"realised"` only; `"accrued"` is reserved (`E1212`).

#### Requirement: `POL-001` Exact Receipt Split Across Legs
Each realised proceed SHALL be split across the policy's legs at settlement in integer units by `split_exact_u128` in declaration order, with the remainder to the last leg, and every unit SHALL stay in the policy's earmarks until spent or released.

##### Scenario: 80 / 20 split of seven units
- **GIVEN** a harvest receipt paying 7 base units of USDC to a policy with legs `bps(8000)` and `bps(2000)`
- **WHEN** the receipt settles
- **THEN** the first leg's earmark receives 5 units and the second leg's earmark receives 2 units, and each records the origin pool.

### 2.4 Threshold Trigger

Per source: `accrued` = Σ value of the provider's harvest estimates, `principal` = Σ value of its valuation holdings, `cost` = gas price × (harvest gas + gas of the source leg's actions + `⌈swap batch gas / n_due⌉`) + L1 fee on the source's chain, counting both rounds on an EOA. Harvest is due iff `accrued > 0` **and** `accrued² ≥ cost · (2 · principal + cost)` **and** `cost · 10⁴ ≤ accrued · max_fee_drag_bps` **and** `now − last_harvest ≥ min_interval_secs`, where `now` is the pinned block's timestamp and `last_harvest` is the source's newest harvest earmark of any policy. Unpriced estimate tokens count as zero. Gas comes from provider `gas_hint`s, then from simulation, at most two passes (DD-28). The rule is the optimum $\sqrt{2GP + G^2}$ of the fixed-cost compounding problem and needs no APR; it replaces the discrete APR optimiser (*owner-confirmed 2026-11-30*: design DD-08). The sources of a shared policy are decided one by one. `n_due` is computed per chain from the candidates (sources of every policy whose harvest can run in this plan, that is, whose position the diff blocks for nothing but `E6103`, with `accrued > 0` and the interval passed; a harvest a later stage removes, the Safe preview included, re-runs the decision without it, and only a source due in that decision spends its preview's projected proceeds): every candidate is tested at `n_due` = the number of candidates, failing ones are dropped, and the test repeats until none fails, so every due source pays for its share of the batch. The due harvests of every source of every policy on a chain are planned in the same rounds.

#### Requirement: `POL-002` Threshold Harvest Rule
A `threshold_optimal` compound policy SHALL mark a source's harvest due only when `accrued > 0`, `accrued² ≥ cost · (2 · principal + cost)`, the fee drag is within `max_fee_drag_bps` and `min_interval_secs` has passed, all evaluated on values observed at the pinned block.

##### Scenario: Below the threshold
- **GIVEN** a staked position whose accrued rewards are worth 3 USDC, principal 10 000 USDC and harvest cost 0.10 USDC
- **WHEN** `hpm plan` evaluates the policy
- **THEN** no harvest is due, because 3² = 9 < 0.10 · (20 000 + 0.10), and the plan shows no change for the policy.

---

## 3. Pass 0.5 Piggyback Admission & 500-Position Chunking (`hpm-flow` + `hpm-sim`)

> **Superseded by ADR-028 and ADR-029.** Standalone Weiroll and Multicall3 are no longer execution targets. Compounding is one guarded batch on a Safe (claim proceeds simulated once at the pinned block, less a slippage haircut, are spent as `GuardBatch` credits, and the receipt's excess is earmarked at settlement) and two rounds on an EOA (claim, then swap and add from earmarks). Pass 0.5 admission and fleet chunking are not scheduled.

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

> **Deferred.** A check is added only when `ADR-029`'s enforcement table needs it; none is needed through DS-4b. Each addition is a new reproducible build, CREATE2 deployment and codehash pin. (The guard's transient balance snapshot of design DD-19 is a mechanism for existing checks, not one of these.)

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
- **Amended by ADR-028:** the conservation fix above lands in DS-0 (it is a DS-1 prerequisite). Add `CashFlowKind::Distribution` for transfers to mandate recipients, internal transfers between managed positions that move basis without realising PnL, earmark-backed inflows recorded as claims with lot id `txhash:logIndex` (idempotent), and vault and stake legs that move earmark basis into the destination lot (design §5.7 A2–A4; [SPEC-04](04-position-accounting.md) §4.3a).
- Add wallet-scoped `(Chain, OwnerAddress, AssetId)` lot containers (`IRS Rev. Proc. 2024-28`), contemporaneous pre-broadcast `SpecificId` relief records, and `CashFlowKind::FeeOrGasPayment` native-ETH gas disposals.

### 5.2 CLI & HTTP API Surfaces

> **Amended by ADR-028.** **CLI:** `hpm plan` shows harvest decisions with accrued, principal and cost, legs with buckets, `next`, `defer` and carried dust; `hpm apply` executes rounds; `hpm state earmarks` lists proceeds. `hpm policy`, `hpm watch`, `hpm daemon`, `hpm export-policy`, `plan --piggyback-compound` and `diff --with-compounds` are **Deferred** (`hpm diff` is removed). **API:** policy surfaces are deferred to DS-6; `POST /v1/diff` is removed in DS-1. The bullets below are the original `ADR-027` surfaces.
- **CLI (`bins/hpm-cli`):** `hpm policy {list, verify, evaluate <FILE> [--at-block N]}`, `hpm plan --piggyback-compound`, `hpm diff --with-compounds [--with-rebalance]`, `hpm watch --dry-run`, `hpm daemon --unsigned-webhook <HTTPS_URL>` (strictly rejecting private keys per `INV-CLI-06`), and `hpm export-policy --target zodiac-roles-v2 | erc7579-session`.
- **HTTP API (`crates/hpm-api`):** `GET /v1/policies`, `POST /v1/policies/evaluate`, piggyback flags on `POST /v1/plan` & `POST /v1/diff`, session-scoped SSE events `PolicyProposalReady` & `PolicyLegSkipped`.

### 5.3 Glacier Ledger / Firn & Ice UI (`apps/web`, `ADR-026`)

> **Deferred** to DS-6 (review desk for schema-2.0.0 plans).
- **Review Desk (`/`):** Hairline editorial **"Policy Optimization & Harvest Summary"** (Gross Accrued vs. Marginal Gas/Slippage vs. Net Harvest NPV, Drift Contraction `<DimensionLine>` Firn Before vs. Ice After, and collapsible Skipped Dust/Deferred table — strictly preserving the One Card Rule).
- **Rail Map (`/rails`):** Dashed-Firn `piggyback` pills inside host Wave-0 atomic brackets, Inspector breakdown (Standalone vs. Piggyback EV, Gas Saved, Weiroll slots `k / 127`, Counterfactual REVM Delta), and quiet `"Skipped legs (N)"` toggle.
- **Score Editor (`/score`):** `"Policy"` catalog tab serving `GET /v1/policies` SHA-256 module imports + inline `E5020`–`E5026` diagnostics.

---

## 6. Formal Verification Invariants & Phased Implementation Plan

### 6.1 Formal Proofs (`hpm-kernel` Creusot + TLA+/TLC + Real-EOA Fork Proofs)

> **Amended by ADR-028.** **Creusot:** Kernel D functions and contracts (`deviation_exceeds`, `share_within_tolerance`, `split_exact_u128`, `check_exact_allocation`, `verify_round_conservation`, `fee_drag_within_bps`, `min_economic_amount`, `compound_threshold_met`, `evaluate_time_gate`) with a Creusot mirror, `check-kernel-sync.py` parity and hand-written Z3 VCs (about nine positive plus negatives); `cargo creusot prove` is not a CI gate (*owner-confirmed 2026-11-30*: design DD-17). `INV-POL-01` and `INV-POL-02` are kept as the fee-drag and conservation contracts; `INV-POL-03`–`05` are deferred with the waterfill and the piggyback. **TLA+** `PolicyHarvestLifecycle.tla`: deferred; crash and reorg convergence is proven by runtime tests and fork proofs (`ADR-029` §7). **Fork proofs:** the Weiroll piggyback proof is replaced by `fork_ds4_compound` (below threshold "no changes"; one clock advance with policy-threshold evidence, because staked-CL emissions accrue per second (`ADR-003` C5); EOA two rounds with a kill between rounds; Safe one guarded batch; 10 % recipient leg; final re-plan empty) and the `fork_ds4b_example04*` proofs (stake revenue from real trader swaps). The bullets below are the original `ADR-027` plan.
- **Creusot (`crates/hpm-kernel/src/policy_math.rs`):**
  - `INV-POL-01` (Exact cross-multiplied EV & fee-drag gate — zero integer-division bypass).
  - `INV-POL-02` (Exact reward conservation: `claimed == swapped_in + native_reinvested + retained_dust + protocol_fee`).
  - `INV-POL-03` (Waterfill cap preservation: no leg exceeds `max_concentration_bps`, overweight legs receive `delta == 0`).
  - `INV-POL-04` (Monotonic zero-sell drift contraction: `L1_post_num * V_pre <= L1_pre_num * V_post`).
  - `INV-POL-05` (Piggyback admission bounds: `slots <= 127 - guard_slots`, `gas <= gas_cap`, `makina_locked == false`).
- **TLA+ (`verification/tla/PolicyHarvestLifecycle.tla`):** Exhaustive TLC safety & liveness across crashes, reorgs, and concurrent standalone/piggyback workers (`ZeroDoubleClaimAcrossCrashRetry`, `PolicyEvalMatchesSealedBroadcast`, `PiggybackEvictionReSealsCleanly`, `ZeroCustodyDaemonInvariant`).
- **Real-EOA Base Fork Proof (`crates/hpm-fork-proofs`):** Zero `vm.prank`; atomic `Weiroll` operator swap + piggybacked Aerodrome gauge claim + `ConvexRouter` swap + reinvest + `HpmPostConditionGuard` with `0-wei` REVM parity and slippage-manipulation revert test.

### 6.2 Phased Implementation Milestones (`P-A` → `P-D`)

> **Re-mapped by ADR-028:** P-A → DS-0 (accounting fix) and DS-4 (Kernel D, `policy "compound"`, earmarks); P-B → superseded (piggyback) and deferred (guard v2); P-C → the `earmarks` table and apply recovery (`ADR-029`), daemon and delegation deferred; P-D → DS-6. The table below is the original plan.

| Milestone | Core Deliverables | Exit & Verification Gates |
|---|---|---|
| **P-A: Policy Language, Kernel Math & Accounting Foundation** | `hpm-kernel::policy_math` (exact `U256` hyper-APR compounding, Lambert $W_0$ piggyback, waterfill, IRM kink solver), `hpm-domain` policy DTOs & `E5020`–`W5027`, `hpm-hcl` `policy` AST/compiler, `policies/manifest.toml` + 5 archetypes + `xtask verify-policies`, `LotLedger` `cumulative_ordinary_income_base` fix | `proptest` 100k + Creusot SMT proofs green; `miette` diagnostics tests `E5020`–`E5026`; `LotLedger` conservation tests green; `xtask no-dyn`, `verify-policies`, `alloc-budget` pass |
| **P-B: Pure Evaluator, Piggyback DAG & Guard v2** | `hpm-protocols` reward & IRM `Multicall3` probes; `hpm-routing::estimate_marginal_route_cost`; `hpm-flow` Pass 0.5 piggyback + 500-pos 2-stage chunking; `hpm-sim` warm-`CacheDB` counterfactual check; `HpmPostConditionGuard.sol` v2 (`ClmmTwapCheck`, `ClmmLiquidityFloorCheck`, `MorphoHealthCheck`, `Erc4626ShareRateCheck`); CLI `policy evaluate`, `plan --piggyback-compound`, `diff --with-compounds` | Deterministic replay (`PolicyEvalId`/`ExecutionId` identical at pinned historical block); Forge guard v2 tests 100%; 500-pos Criterion bench `< 50 ms` on 2 vCPUs |
| **P-C: Durable Claim Ledger, TLA+ Proof, Zero-Custody Daemon & Scoped Delegation** | `PolicyHarvestLifecycle.tla` (Safety + Liveness); `hpm-runtime` `redb` `PolicyClaimLedger`; `hpm-exec` `PolicyBroadcastGuard`; CLI `watch --dry-run`, `daemon --unsigned-webhook`, `export-policy --target zodiac-roles-v2\|erc7579-session`; CoW/Milkman swap lowering; real-EOA Base fork proof | Exhaustive TLC `0` violations; `xtask check-signer-isolation` clean; real-EOA Base fork `0-wei` REVM parity + revert proof green |
| **P-D: OpenAPI 3.1 API & Glacier Ledger UI Integration** | `hpm-api` `/v1/policies`, `/v1/policies/evaluate`, piggyback plan/diff flags, session-scoped SSE; `apps/web` Review Desk Harvest NPV & Drift `<DimensionLine>`, Rail Map piggyback pills & skipped-leg toggle, Score `Policy` tab | OpenAPI 3.1 + `api_integration.rs` green; `SPEC-11` 5 gates (`tsc`, `oxlint`, `verify-palette.sh` 66/66, `axe-core` `0`, `CLS = 0`, Playwright) + Opus 5.5 visual sign-off |

---

## Appendix A. Original Reference Composition (Deferred to DS-6, allocation policy)

The `ADR-027` composition below (`10%` Aero CL / `50%` Morpho / `40%` Moonwell + Aave, hybrid trigger, waterfill reinvestment) is kept for reference. Its trigger modes, `scope`, `economics`, `routing`, `guards` and `fallback` blocks are not part of the schema-2.0.0 grammar and arrive, if at all, with the allocation policy in DS-6.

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

# ADR-028: Declarative Desired-State Model — Strategies Declare End State, Providers Declare Resources, Core Observes, Diffs and Plans

- **Status:** Accepted (2026-11-30). Implementation scheduled in phases DS-1 to DS-6 of the `declarative-desired-state` change. Rows once marked *owner-confirmed 2026-11-30* were confirmed by the owner on 2026-11-30 (owner action O1); none is provisional.
- **Date:** 2026-11-30
- **Deciders:** HPM owner (decisions D1 to D7) and HPM Architecture
- **Amends:** `ADR-025` (protocol modules gain executable resource recipes; action templates and `use` leave strategies), `ADR-027` (policy evaluated on observed state; compound builtins and the APR optimiser removed). The amendment texts are applied in DS-0.
- **Related:** [ADR-001](../../STATE.md#4-recent-decisions-log-adrs), [ADR-003](003-real-eoa-ephemeral-fork-proofs.md), [ADR-010](../../STATE.md#4-recent-decisions-log-adrs), [ADR-016](../../STATE.md#4-recent-decisions-log-adrs), [ADR-017](../../STATE.md#4-recent-decisions-log-adrs), [ADR-025](../../STATE.md#4-recent-decisions-log-adrs), [ADR-027](027-versioned-offchain-policy-protocol.md), [ADR-029](029-accounts-enforcement-approval-and-state.md), [SPEC-01](../specs/01-hcl-language.md), [SPEC-02](../specs/02-flow-graph-and-execution.md), [SPEC-05](../specs/05-protocols-and-contracts.md), [SPEC-09](../specs/09-cli-and-api.md), [SPEC-12](../specs/12-versioned-policy-and-autocompounding.md), [Implementation plan](../../openspec/changes/declarative-desired-state/IMPLEMENTATION_PLAN.md), [Design](../../openspec/changes/declarative-desired-state/design.md)

---

## Context

`hpm` calls itself Terraform-like, but its strategies are imperative scripts. The DS-0 review of the code found seven reasons:

1. **`position` cannot state an end state.** It carries identity and metadata only: no size, range, staking or reward handling.
2. **Providers are names without recipes.** 31 of 34 protocol modules contain no `call`; their templates wrap abstract verbs one to one.
3. **Verbs never become transactions.** Only `call` lowers to bytes, so none of the shipped examples can execute; they are plan-only.
4. **Observation exists only as wallet discovery.** `read` blocks are never executed, live values arrive through `--var`, and both diff paths (CLI and API) invent their own targets and assume near-unlimited balances.
5. **Policy math sits in the language and is fed by inputs.** The compound builtins of `ADR-027` Stage 0 need an APR that cannot be observed; `policy` blocks are unimplemented.
6. **The router is disconnected.** The CLI drives it from `--swap-*` flags, the API passes nothing, and no route leg turns into calldata.
7. **Execution depends on parts that are not deployed.** `HpmPostConditionGuard` is mandatory but pinned on no chain, and the examples default to a Weiroll backend with no VM pinned.

So users write `claim`, `swap` and `update` by hand because nothing below the strategy can derive them.

## Decision

### 1. Three layers with one job each

| Layer | Written in | Says | Never says |
|---|---|---|---|
| **Strategy** | HCL, schema `2.0.0` | which resources should exist, their target attributes, which policy owns which attribute, and which account holds them | actions, calls, routes, live readings |
| **Provider** | HCL provider module (`protocols/**/provider.hcl`, or a local provider module) | what a protocol's resources look like, how to read them at a pinned block, how each typed transition is encoded, what it consumes and yields, and how each bound is enforced | anything about a particular user's strategy |
| **Core** | Rust (`crates/*`, `bins/*`) | observe, diff, evaluate policy, generate intents, net, route, optimise, bind, lower, simulate, propose, execute, record | any protocol name or protocol-specific selector |

"Core" means every first-party Rust crate and binary. Protocol names may appear only in `protocols/**/*.hcl`, `contracts/manifest.{toml,json}`, ABI files and tests. Protocol-named Rust that exists today (`ProtocolAdapter` variants, Aave selectors in `hpm-lowering`, `ProtocolHealthProbe`, the lending-oracle pricing in `hpm-indexer`, the protocol-named `PoolKindTag` variants) is frozen: it must not be extended and is removed by DS-6. New code treats pool kinds as opaque slugs; price sources (TWAP reads), fee caps and pool kinds are declared by provider venues and handled as data. Rust per archetype is pure math only (`hpm-protocols::math`, `hpm-kernel::archetype`), exposed to recipes as builtins. The check is a substring scan (not word-bounded), so identifiers such as `AeroCl` are caught.

**Standards are not protocols.** Core code may name and encode chain-wide standards that many contracts implement: ERC-20, ERC-721, ERC-4626, EIP-1167, EIP-1967, EIP-7702, Multicall3, Safe v1.4.1 (the `AccountStack::Safe` variant, its storage slots and `SafeTx`) and Base's B20 precompile class.

### 2. Strategy grammar (schema `2.0.0`)

- `workspace.schema_version = "2.0.0"` selects the new compiler; any `1.x` file keeps compiling through the old one until the DS-6 cut-over. Mixing constructs of both is `E1203`. There is no backwards compatibility inside `2.0.0`.
- A `2.0.0` strategy accepts only `workspace`, `account`, `module`, `asset`, `risk_mandate`, `recipient`, `locals`, `position` and `policy`. Action verbs, `call`, `use` and `template` are `E1200`; the blocks `input`, `var`, `read`, `contract`, `discovery`, `portfolio`, `protocol` and `output` are `E1201`; the attributes `workspace.owner`, `workspace.default_backend`, `async_strategy` and `allow_raw_calldata` are `E1202`.
- `position` names a provider resource type (`type = <module>.<resource>`), a chain, the attributes of that resource's schema, an optional `initial` (funds creation only), an optional `for_each` that expands it into keyed instances, and an optional nested `compound` block that says how its proceeds are handled (§6).
- **No escape hatch.** A user who needs something the providers do not offer writes a local provider module, never a raw call in the strategy.

### 3. What desired state means for a resource

| Attribute role | Drift when | Transition proposed |
|---|---|---|
| `identity` (type, chain, pool, fixed tick range) | any difference | replace |
| `target` (amount, `staked`, term, allocation weights) | outside its declared tolerance and minimum change | `increase`, `decrease` or `update "<attr>"` |
| `policy` (owned by a `policy` block) | the policy finds an action due on observed state | `harvest` and its distribution legs |

- **One owner per attribute.** A literal in the file or a policy, never both (`E1204`).
- **Native units first.** Quantities are in underlying amount, shares or liquidity, with explicit rounding, a tolerance in basis points and a minimum change. Yield, price movement and rounding dust never trigger a trade. A quantity that grows by itself (`accrual = "up"`, e.g. an aToken) keeps a principal basis, so interest never triggers a withdrawal.
- **A fungible resource is the whole balance.** Creating one where a balance already exists is an error (`E6104`) until the user runs `hpm import`; after that, targets and destroy apply to all of it.
- **Identity is derived or bound.** A derived resource is keyed by account and contract (an Aave supply). A bound resource is an on-chain id kept in state (an NFT position, an AERO stake), taken from the create receipt.
- **Removal destroys only what state records as managed.** A resource that cannot be exited early (a locked stake) declares `destroy = "unmanage"`: removing the block stops managing it and the plan says so with the end date.
- **Replace is decrease to inventory, then create.** If the create fails, the funds rest in inventory and the next plan retries.

### 4. Provider contract

A provider is a `provider.hcl` file next to the protocol's schema-1.x `protocol.hcl`, which stays byte-identical until DS-6 so no v1 pin changes; it imports no other module. It declares `resource` blocks. Each has:

- `identity` (`derived` or `bound`), `chains`, `fungible`, optional `absorbs` (the asset a distribution leg converts into) and a `schema` of typed attributes with roles;
- `observe`: reads executed together at one pinned block per chain, the `present` test, the observed `state` of every target attribute and custom `drift` rules;
- optional `import` with `owned` and `refuse` rules;
- for a bound resource that can be created, `observe.discover`: the ids the holder already owns or has staked that match its identity, so a lost state store can never lead to a second create;
- actions from a **closed set**: `create`, `increase`, `decrease`, `update "<attr>"`, `harvest`, `destroy`; swaps come from `venue` blocks, which also declare their pool kinds, TWAP reads and fee caps. Each action declares what it consumes and yields, each yield's class (`market`, `protocol_rate`, discovered), whether a protocol rate is fixed by code, and its on-chain enforcement (`min_out`, `exact_out`, `none`), preconditions with the reason shown when they block, time gates with their earliest time, completion (`immediate` or `deferred`), a mandatory reversibility expression (`reversible()`, `locked_until(t)`, `permanent()`, `queued_exit(secs)`) that the intent id commits, receipt rules (`binds`, `yields_discovered`) and `verify` read-backs after apply. Every address argument of a call must come from the holder, a pinned contract, a pinned read or a declared recipient.

Besides resources, a provider declares `object` blocks: named, pinned values that strategies reference as `<module>.<kind>.<name>`, such as a Makina vault's contracts or an Aero pool (`aero.pool.usdc_nvdac`, a reviewed, manifest-pinned pool address whose code is checked at every plan to still be a clone of the pinned pool implementation; design revision 5). A weights key may name such an object, or give a raw address for a pool the provider does not publish, which is then accepted only on the evidence of the protocol registry's pinned reads.

Calls use `<namespace>::<function>(…)`, where the namespace is a module `contract`, `deployment` or `interface`. A call to a dynamic target needs `target =` and a mandatory `pin`: `manifest(…)`, `clone_of(…)`, `attested_by(…)`, `precompile("b20")` or `observed()`. `self.vault::f()` is not supported because the HCL parser cannot represent it.

Provider bodies compile to a typed recipe IR with a pure evaluator in `hpm-hcl`. `hpm-hcl` runs provider recipes as three step-by-step sessions (observe, resolve, bind) that request reads and accept results; it performs no I/O itself.

### 5. Core pipeline and ownership

compile → load state → pin one block per chain → observe → inventory → diff → policy → resolve transitions → generate intents → net → route → optimise → bind → lower → simulate → propose → apply → record.

- `hpm-runtime` is the only orchestrator and the only crate that performs I/O for this pipeline.
- `hpm-flow` (diff, policy, intents, passes) is pure and never depends on `hpm-hcl`, `hpm-routing` or `hpm-runtime`.
- Shared data-only model types live in `hpm-execution-ir::model`; identifiers and account layers live in `hpm-domain`.
- Netting happens once, in the flow pass. Residual deficits go to `ConvexRouter` on a pool snapshot taken at the observation block, and come back as swap intents lowered through provider venues.
- **Funding comes from inventory, not raw idle balance.** Inventory is keyed by chain, account and asset: observed balance minus declared reserves (gas, user buffer), minus amounts held by outstanding plans and in-flight transactions, minus earmarked proceeds.
- **One holder and one risk mandate per strategy** in this change (a Safe holder on one chain; exactly one `risk_mandate` block, which every policy names, design revision 5.1); plans keyed by chain and account arrive in DS-6.
- **Rounds.** A plan holds one round of executables. A transition whose input depends on a receipt (a bound id created in this plan, or a yield that is not enforced on-chain for this holder) belongs to the next round and is shown as `next`, not approved. A Safe can spend harvest proceeds in the same batch. Every final due source has a successful pinned preview, and the projected bucket inputs are limited by both a slippage haircut and inclusion-enforced coverage of each leg. Uncovered proceeds wait for settlement. Settlement splits actual proceeds by leg before recording executed projected debits (`ADR-029`).
- **Reference prices** in the base currency at the pinned block come from TWAP reads that provider venues declare (CL pools, `twap_window_secs`, at most two hops), else they are unavailable and anything that needs them waits (`E6107`). Spot prices are never used; the protocol-specific lending-oracle path stays schema-1.x only.

### 6. Policies and distribution

- One policy kind ships first, `policy "compound" "<name>"`, with `trigger { mode = "threshold_optimal" }`. Other trigger modes and `basis = "accrued"` are reserved (`E1212`).
- **A position attaches its policy** (*owner decision 2026-11-30, design revision 5*). A policy lists no sources. A position declares a nested `compound` block, either `compound { policy = policy.<label> }`, so one policy serves any number of positions and `for_each` instances, or an inline policy body for a one-off position. That position is the policy's *source*: harvest, mandate and chain checks, the threshold and the `"source"` leg apply per source, the other legs pool every source's proceeds, and the due harvests of every source on a chain share the same rounds.
- **Threshold** (*owner-confirmed 2026-11-30; changes `ADR-027` and `SPEC-12`*): harvest is due iff `accrued > 0` and `accrued² ≥ cost · (2 · principal + cost)`, the optimum `√(2·G·P + G²)` of the fixed-cost compounding problem, plus a fee-drag cap and an optional minimum interval. It needs no APR. It replaces the APR optimiser behind `optimal_compound_cadence`.
- **Distribution legs.** A policy ends in `distribute` legs whose shares sum to 10 000 bps. Destinations: `"source"`, a position, a set of positions, a declared `recipient`, or `"hold"` in a named asset. Weights across a set: `"equal"`, explicit, or `"by_origin"`.
- **By origin (D3).** Revenue from a pool goes to the destination whose deposit asset is one of that pool's tokens; every destination of a by-origin set deposits one asset, so a pair-absorbing position cannot be one. Revenue with no matching destination follows `unmatched`, by default `"pro_rata"`: spread by the base-currency value, at the pinned block, of the matched revenue each destination receives (*D3 assumption, owner-confirmed 2026-11-30*). If a needed price is unavailable, the unmatched revenue carries to a later round.
- **Split at the receipt.** Each realised proceed is split across legs in integer units at settlement, remainder to the last leg, so splits need no price and are replayable. Buckets below their economic minimum carry over (dust).
- **Policy rounds and earmark lifecycle.** A policy round opens per policy and chain, only on a due harvest or Spendable harvest earmarks on that chain; residual earmarks (swap surplus, a Safe’s excess on a spent leg) and dust ride only in an opened round. A carried harvest share can open a later round when it reaches Spendable. Earmarks belong to a policy by name: changed legs re-split them, a removed policy or source releases them to free inventory, each as a state-only change committed in the intent id.
- **External recipients** must be listed in the mandate and capped once per recipient and ERC-20 asset over a rolling period, counted from on-chain transfer logs when a payout is admitted after routing, at its exact amount, and again at the gate, so the cap bounds `hpm`'s own payouts against the transfers observed up to the gate block; every recipient leg converts to a capped `as`, and native payouts are reserved until a pinned native-transfer history exists. A leg moves only earmarked proceeds, never principal; changing a recipient address changes the intent and needs a fresh approval.

### 7. Invariants

| Id | Statement |
|---|---|
| `INV-DS-01` | A strategy contains no action verb and no `call`. |
| `INV-DS-02` | Every amount in a plan derives from a declared attribute or a pinned-block read. |
| `INV-DS-03` | Observations and the pool snapshot for one chain share a block hash, and the approval commits to it. |
| `INV-DS-04` | Plan after apply is empty for converged changes within the declared tolerances. A due harvest or a remaining Spendable harvest share can open a policy round. |
| `INV-DS-05` | A step spends only reserved inventory and on-chain-enforced credits. |
| `INV-DS-06` | Every mandatory bound has a recorded inclusion-time enforcement mode, or the step is refused. Every atomic batch ends with the guard. |
| `INV-DS-07` | A non-atomic sequence satisfies the mandate at every prefix of `hpm`'s own steps, against the history observed at each gate, and advances one receipt at a time. |
| `INV-DS-08` | Destroy touches only managed resources; a fungible resource is managed as a whole balance. |
| `INV-DS-09` | No create is broadcast before its pending record is durable. |
| `INV-DS-10` | Diff is pure: equal plan inputs (desired, provider and mandate digests, observed state, pool snapshot, records, cost model, projected proceeds, and the pinned block's timestamp as the only clock) give an equal intent id. |
| `INV-DS-11` | A change to approved bytes or intent requires a fresh approval. |

`INV-DS-05`, `-06`, `-07`, `-09` and `-11` are specified in detail by `ADR-029`.

## Consequences

- **Positive:**
  - A strategy shrinks to its end state (example 02 goes from 326 lines with four hand-written actions to about 35 with none), and `hpm plan` after `hpm apply` reports no changes.
  - Adding a protocol means writing a provider module, never Rust, and every recipe is type-checked against its ABI at compile time.
  - Every planned amount traces to a declared attribute or a pinned read, so a plan is replayable at its block.
  - Policies run on observed rewards, prices and gas instead of user-supplied inputs.
- **Trade-offs:**
  - Real evaluator work in `hpm-hcl` (resource scopes, full ABI output decoding with projections, dynamic pinned targets, snapshot-stage reads, receipt bindings).
  - Two-round compounding on a plain EOA, because unenforced proceeds cannot be spent in the round that produces them.
  - 31 modules need recipes before every protocol is executable; DS-6 ports them by archetype and `xtask verify-protocols` gains an `executable` column so status stays honest.
  - Until DS-6 a protocol can have two files, the v1 `protocol.hcl` and the v2 `provider.hcl`, which repeat the same manifest pins.
  - A holder that owns an NFT position matching a desired bound resource must import it before `hpm` creates another.
- **Removed** (each in the phase the design names): strategy-level `deposit`, `update`, `withdraw`, `swap`, `claim`, `borrow`, `repay`, `bridge`, `call` and `use` of action templates; `workspace.default_backend` and `workspace.owner`; inputs that carry live state; `reconcile_positions` and the fabricated diff targets; `hpm diff` and `POST /v1/diff` (DS-1); `hpm execute` (it serves schema-1.x files only until the DS-6 cut-over removes it with the v1 path); `--swap-in`, `--swap-out`, `--swap-amount`; the HCL builtins `compound_apy_bps`, `optimal_compound_cadence` and `plan_compound_sweep`; the pre-merger `aerodrome_*` and `velodrome_*` modules as position targets (D5: aero.xyz replaces them; their pools stay swap venues while liquidity remains, for the schema-1.x path only).
- **Documents amended in DS-0:** `ADR-025` (row) and `ADR-027` (row and file, Amendment 1), `SPEC-01` (grammar v2, provider grammar, diagnostics), `SPEC-02` (pipeline and account layers), `SPEC-04` §4.1 (the D6 exception for example 04), `SPEC-05` §3 (provider contract), `SPEC-06` (flow-only netting, routing at the observation block), `SPEC-09` (`plan`, `apply`, `import`, `state`), `SPEC-12` (re-based on observed state, distribution legs), and the new `SPEC-13` (desired-state engine: enforcement table, approval protocol, state lifecycle).

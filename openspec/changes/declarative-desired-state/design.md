# Design: declarative desired-state engine (DS-1, DS-2a, DS-3, DS-4, DS-4b)

> **Change:** `declarative-desired-state` · **Schema:** `2.0.0` · **Status:** normative design for implementation · **Date:** 2026-11-30
> **Program source:** [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md). **Targets:** `examples/01-aave-v3-lending.hcl` (rewritten), example 02 (rewritten in DS-4), [examples/desired-state/04-saero-revenue-split.hcl](../../../examples/desired-state/04-saero-revenue-split.hcl).
> **Evidence:** the DS-0 subsystem maps and de-risk reports (not checked in) and `scripts/base-anvil/` (`aero_stake_spike.sh`, 26 checks; `verify.sh`).
> **Precedence:** where this document and the plan disagree, this document wins; every deviation is listed in §1.3. Proposal, tasks and spec deltas are separate files of this change.

This document is written so that independent agents can build the crates in parallel. Every seam between crates is a named type or function in §4 and §5, every grammar construct is in §3, every on-chain bound has a row in §6, and every deletion has a phase in §12. An implementer who needs a decision that is not here should treat that as a defect of this document, not as licence to decide.

Held-out account HO-02 is referred to by id only. Example 04 is the only file this change adds it to (D6). Thirteen governance and policy files on `main` already carry it (the opengrep rules, `PLAN.md`, `STATE.md`, `openspec/config.yaml`, `plan/MILESTONES.md`, SPEC-04, -09 and -11, two reviews and two research notes); `xtask check-heldout` allowlists exactly those paths (tasks.md 2.1), per account: example 04 may name `HO-02` only. It matches addresses (one digest per account, any case, with or without `0x`, also inside longer hex runs); HO-02's stake ids are checked by review, because a scan of every five-digit number would fail on unrelated numbers.

**Revision 2 (2026-11-30).** Five adversarial reviews of revision 1 were verified against the source. The accepted fixes are folded in place and recorded as DD-32 to DD-47 (§1.2) and in §1.3; PROGRAM §8's planning refinements are folded in too. Rejected points are listed, with reasons, at the end of this document.

**Revision 3 (2026-11-30, PR-01 review).** The spec, Rust and adversarial reviews of PR-01 were verified against the source and the accepted points are folded in place: `Allowance` is an `EnforcementMode` variant (§4.2, §6.1); the model obeys the workspace lints (§4 "Lint-shaped types", "Checked arithmetic", "Derives and keys", "Validated types"); `AbiShape` is a model type (§4.2) and `YieldRule.event` brings `alloy-json-abi` into `hpm-execution-ir` with task 13.1; the apply seam takes `ExecutionSigner` (§5.3.8); inventory is computed per key and never fails as a whole (§5.3.3); venues declare eligibility reads (§4.2, §5.5); observations use the two-variant `Observed<T>` (§4.2); the lifecycle table is an ordered, disjoint match (§5.4.1); the EIP-55 code is the existing `E3013`; the recipe bound and a missing `reversibility` get their own codes (`E2112`, `E1213`); D5 names `provider.hcl`.

**Revision 4 (2026-11-30, Wave 0 errata and owner decisions).** The defects, deviations and review resolutions of PR-01, PR-02, PR-03, PR-05, PR-08, PR-09, PR-12 and PR-35 were checked against this document and the code on their branches. Accepted errata are folded in place and listed in §1.4 with the PR that found each; tasks.md gains the matching ownership, Done, Verify and dependency changes. The owner confirmed every **Owner** row of §1.2, D3's `pro_rata` rule and ADR-003 C5 (action O1), and declined the CI fork secret (O2): live fork proofs run on agents' machines only, and the CI fork job skips with a notice (§11.9).

**Routing revision 5 (2026-11-30, PR-35 GPT review).** The GPT-6.2-sol review of PR #14 and its Codex threads found that the exact-output search could overpay on share plateaus, lose the feasible range below a capped ceiling, discard viable paths and splits, and rank candidates by the wrong measure. The corrected search, its candidate set and the request-level gas check are folded into §5.5; the matching SPEC-06 and routing-delta text and task 35.4 are amended and marked *(rev 5)*.

**Routing revision 6 (2026-11-30, PR-35 second review round).** A differential campaign against brute force and a Rust review of the revision-5 search found that capacity weights cut to 64 bits lost covers that need a dust leg, that splits were searched only when no single path covered (so a floor-passing split behind a covering pool was lost), that an uncapped path weighted by the ceiling starved the capped legs, and that two pool kinds' non-monotone regimes were misdescribed. The fill splits, 128-bit weights, canonical shapes, the second scale round, `InvariantViolated` and the corrected list of exceptions are folded into §5.5; SPEC-06, the routing delta and task 35.4 are amended and marked *(rev 6)*.

**Policy revision 5 (2026-11-30, owner decisions on policy attachment and named pools).** A position now declares how its proceeds are handled, with a nested `compound` block that references a shared `policy "compound"` or declares one inline; the policy's `scope` block is gone (DD-48). Allocation pools are named, pinned provider objects `aero.pool.<name>`, with a raw address kept for unlisted pools (DD-49). Every other policy semantic is unchanged. §1.5 lists the changes, the review that followed and the errata that PRs already in flight (PR-10, PR-12, PR-13, PR-14) take.

| Change | Folded into |
|---|---|
| `compound { policy = policy.<label> }` or `compound { risk_mandate = …, trigger { … }, distribute { … } }` on a position; `policy "compound"` has no `scope`; "source" is the position that attaches the policy | DD-48; §3.1, §3.2, §3.6, §4.2, §5.1, §5.4.2, §10.1; SPEC-01, SPEC-12, ADR-028; hcl-language and flow deltas |
| `E5038` reused for compound attachment; `E5023`, `E5032` reworded per source; `E3107` and `W6114` reworded; one warning added (`W5048`, a policy no position attaches); no code removed or renumbered | §3.6, §3.7 |
| Weights keys may name a provider object; `aero.pool.<name>` objects pinned as EIP-1167 clones; raw addresses checked through the registry | DD-49; §3.2, §3.3, §5.1, §9.3, §9.4, Appendix A.7; protocols-contracts delta |
| Example 04: named pools, one shared `policy "compound" "revenue"` referenced by the three stakes | example 04, §10.1; IMPLEMENTATION_PLAN §3.1, §11.1 |
| Ownership: PR-44 policy grammar and both forms, PR-50/51 weights keys and objects, PR-52 pool objects and pins, PR-53 example 04, PR-54 by origin over shared policies | tasks.md |
| Review of revision 5 (semantics, implementability, ergonomics): per-source earmark release, destinations on each source's chain, `n_due`, outflow caps across policies, the schema-1.x refusal of `compound`, the carrier of a named pool's failed pin, a checkable pool naming rule, PR-10's pool list; rejected points listed with reasons | §1.5 R5-07 to R5-20 and its rejected rows; tasks.md |

**Policy revision 5.1 (2026-11-30, review of PR #17 and Wave 0 drift).** The GPT-6.2-sol review of revision 5 at `2165049` (findings P1-1 to P1-4 and P2-1 to P2-4; no P0) and the Wave 0 code under review on PR-09 and PR-12 were checked against this document. Every finding is resolved with a fail-closed rule and every as-built difference is folded in place; §1.5 lists them as R5.1-01 to R5.1-13, followed by the points not taken. In short: a strategy has exactly one risk mandate (DD-50, `E5050`); a failed pool pin blocks every action that would re-apply the allocation; caps are one per recipient and ERC-20 asset, and native payouts are reserved (`E1212`); pooled swap surplus is split by input; blocked harvests leave `n_due`; clone pins read the implementation too; rounds open per chain; `by_origin` refuses pair targets (`E5034`). One diagnostic is added (`E5050`), the summaries of `E5034` and `E5036` widen, and PR-12's `E5049` is registered; no code is removed or renumbered. Two reviews of the amendment (semantics, implementability; rows R5.1-14 to R5.1-24) then tightened it: surplus is measured per receipt and output token; a blocked `followed_by` update blocks its action for a failed precondition too, and a failed pin blocks a create; a harvest runs only when the diff blocks its source for nothing but `E6103` (PR-21's rule), passed to the policy step as `blocked_harvests`; lot naming matches PR-09; every recipient leg declares a capped `as`; the gate re-checks the outflow cap; and PR-21 gets an erratum.

**Policy revision 5.2 (2026-11-30, delta review of `2165049..a7554dd`).** The GPT-6.2-sol delta review of revision 5.1 (P1-1 to P1-4, P2-1 to P2-5) is resolved in place and fail-closed, with no new diagnostic and no model type changed (the new planner pieces are `FlowPlannerConfig.payout_caps` with `PayoutCap`, R5.2-02, and `window_start`, R5.2-05); §1.5 lists the rows R5.2-01 to R5.2-09. In short: a receipt books surplus of a bucket's output token only when every step that can deliver that token is a bucket's swap or a harvest, so a funding swap beside a bucket swap books none; a payout is admitted against its cap after routing, at its exact amount, and a rejected payout's conversion is dropped; the cap's guarantee is scoped to `hpm`'s own payouts against the history observed at the gate, and so is INV-DS-07; a create and a standalone allocation re-check their pool pins at the gate; the cap window is found by a bracketed search that holds when several blocks share a second; a harvest the Safe preview blocks leaves `n_due`; a round opens only on Spendable harvest earmarks; PR-10 clone-checks each named pool against its own implementation; and lot lineage states the queue order as PR-09 documents it. A review of the amendment then aligned SPEC-12 and the flow delta with the harvest exception, limited projected proceeds to the sources due in a pass, made a payout without a cap entry `E6001` at admission, and corrected DD-39; it tightened rows R5.2-01, -02, -06 and -07 in place.

**Policy revision 5.3.** The follow-up review is addressed in DD-27, DD-32 and §§5.3.5, 5.3.7 and 5.4.5. Safe settlement now allocates actual proceeds to legs before matching executed debits. The v2 planner returns the same finalized intents to binding and hashing. Safe repricing is restricted to sources that finished the pinned preview. Transfer calldata fixes payout amounts for both holders.

**Policy revision 5.4.** Same-batch harvest credits require an inclusion-time lower bound for the same source, origin, asset and leg that settlement debits. Harvests without coverage still run and produce receipt-backed inputs for a later approved round. Draft payout queries use a bucket key until admission assigns an intent index.

**Policy revision 5.5.** The v2 planner carries coverage evidence into binding, resolves packed debits down to the command, and commits the final producer, enforcement and debit slots in the Safe executable ID. The batch uses a prefix assertion only where the pinned guard and producer can prove attributed delivery from the opening snapshot.

---

## 0. Context, goals and non-goals

### 0.1 Outcome per phase

| Phase | Exit, in one line |
|---|---|
| DS-1 | Aave v3 USDC supply on a Base fork from a fresh EOA: create, increase, out-of-band repair, import-required error, crash-converge, destroy; re-plan empty. |
| DS-2a | The DS-1 scenario under a fresh 2-of-3 Safe; guard closes every batch; inclusion-time failure, expired deadline and nonce-burn rejection proven. |
| DS-3 | Aero CL position created from USDC alone, staked NFT imported, range change gives replace, crash between mint and binding recovers; re-plan empty. |
| DS-4 | Example 02 (Aero CL autocompound, rewritten) under EOA (two rounds) and Safe (one batch after proving coverage for the pinned gauge); threshold respected; recipients and distribute legs work. |
| DS-4b | Example 04: read-only plan on the real account; executed claim, 80/20 split, compounding, by-origin vault deposits, recipient leg, cooldown deferral on a fresh key and a Safe. |

### 0.2 Non-goals of this change

- DS-2b (Makina Caliber as holder). `AccountStack` has no Caliber variant yet; `kind = "makina"` in an `account` block is rejected with `E1208`.
- DS-5 (debt and nesting). The provider grammar has no debt or parent/child ordering declarations yet; an Aave withdrawal while the holder has debt is refused by a precondition.
- DS-6 (cut-over). The v1 pipeline (schema `1.x`) keeps compiling and planning; API v2 surfaces, web, `hpm init` templates and the remaining providers are out of scope.
- `basis = "accrued"`, trigger modes other than `threshold_optimal`, sAERO allocations on chains other than Base, EIP-5792 wallet batches, Metarouter multi-family paths, Makina redemption proofs on a fork.

---

## 1. Decisions

### 1.1 Owner decisions in force

| Id | Decision | Consequence in this design |
|---|---|---|
| D1 | Guard only, no glue contracts. | `HpmPostConditionGuard` is the only first-party contract. No new guard checks are needed in DS-1 to DS-4b (§6.1); the guard is redeployed once, reproducibly, by CREATE2 (§11.5). |
| D2 | CLI `plan`, `apply`, `import`, `state`; `diff` and `execute` removed. | §5.12. `simulate` stays for v1 files only; `status` stays separate from `state` (DD-16). |
| D3 | Distribution by origin; unmatched revenue spread pro rata (the `pro_rata` rule was an assumption until the owner confirmed it on 2026-11-30, O1). | §5.4.2 and DD-09 fix the pro-rata unit. |
| D4 | No RPC-side certification; `hpm-sim` adopts Base's precompiles on revm 43. | **Premise corrected:** `hpm-sim` already links `base-common-precompiles` through `base-common-evm` 1.4.2 and executes B20 calls. The defect is that rev `5034ef8` has no Denim schedule, so every Base block since 2026-11-05 is simulated under Cobalt rules with B20 asset V2. The bump to revm `43.0.3` and base `990694f` (the commit `base-anvil v1.5.1` is built from) fixes this; Denim is whitelisted. B20 steps are certified in-process. A step is refused only when the block's Base upgrade is above the supported ceiling or the approval window crosses a scheduled upgrade (§5.9). |
| D5 | aero.xyz (post-merger). | New `protocols/aero/provider.hcl` (DD-33); pre-merger `aerodrome_*` and `velodrome_*` modules declare no resources, so they are never v2 position targets; their pools stay swap venues for the v1 path only. |
| D6 | HO-02 in example 04 only. | Fork proofs read the holder from the example file at run time (§11.8). |
| D7 | Fork proofs may advance the local clock with `evm_increaseTime` then `evm_mine`. | §11.4. Impersonation and balance, storage, code and nonce cheats stay forbidden. `evm_setNextBlockTimestamp` is not used. Every advance crosses a named gate: a protocol time gate, an approval deadline, or a policy threshold for emissions that accrue per second (ADR-003 C5, revision 2). |

### 1.2 Design decisions taken here

Rows marked **Owner** change a spec, an ADR or a plan statement. The owner confirmed all of them on 2026-11-30 (action O1), together with DD-09 (D3 `pro_rata`) and ADR-003 C5; they are decided, not provisional.

| Id | Decision | Rejected alternative and why |
|---|---|---|
| DD-01 | Data-only model types live in `hpm-execution-ir::model` (desired, observed, reads, transitions, intents, inventory, records, enforcement, executables, approval, receipt rules). Identifiers and account layers live in `hpm-domain`. Recipes, the recipe evaluator, the observation planner and transition resolution live in `hpm-hcl` and do no I/O. `hpm-runtime` is the only orchestrator and the only I/O owner. | Types in `hpm-domain` (too low: `hpm-flow` and `hpm-sim` need IR metadata next to them) or in `hpm-runtime` (cycle: `hpm-flow` cannot depend on it). |
| DD-02 | Calls in provider HCL use `ns::fn(args)` where `ns` is a `contract`, `deployment` or `interface` alias, plus `target = <expr>` for an interface. `self.vault::f()` is unparseable by hcl-edit and is not supported. A call with more than one namespace segment is `E1210`. | A multi-segment `self::vault::f` form: still not a traversal, needs a parser fork. |
| DD-03 | Provider bodies are compiled to a separate typed recipe IR with a pure evaluator (`hpm-hcl/src/recipe/`). The stage-0 strategy evaluator is unchanged and shares the numeric builtin core. | Stretching the SSA evaluator, which forbids non-constant lists and objects. |
| DD-04 | Weight-map attributes are written as a list of objects, `[{ <key> = …, share = bps(n) }]`, with the key field named by the provider schema (example 04's form). No map form. | Two literal forms double the checks. |
| DD-05 | **Owner.** `ExecutableId` commits exact bytes, nonce, plan block and enforcement modes, but **not** fees or gas limit. The approval commits per-chain fee ceilings and a per-executable gas ceiling. A stuck transaction can be re-priced within the ceilings without a fresh approval. | Fees in the id: every receipt between EOA steps would force a fresh approval. |
| DD-06 | The intent id commits exact amounts. `apply` never re-plans: it executes the approved artefact and gates each executable by simulating the same bytes; a failed gate aborts the run and the user re-plans. | Quantised amounts in the id: weaker approval for no gain, because apply does not re-plan. |
| DD-07 | **Rounds.** A plan contains one round of executables. An intent whose inputs depend on a receipt (a bound id from a create in this plan, or a yield that is unenforced on this holder) belongs to the next round and is shown as `next round`, not approved. This applies to a Safe too: MultiSend cannot chain return values. | Predicting NFT ids: fragile, and a wrong guess only fails late. |
| DD-08 | **Owner (SPEC-12, ADR-027).** `threshold_optimal` harvests iff `accrued² ≥ cost·(2·principal + cost)`, the optimal threshold `√(2GP+G²)`. It needs no APR. It replaces the discrete APR optimiser behind `optimal_compound_cadence`. | Keeping the APR optimiser: needs an APR input, which is not observable, and WAD exponentiation cannot be mirrored for Creusot. |
| DD-09 | **Owner (D3 assumption).** The `pro_rata` weight of a destination is the base-currency value, at the pinned block, of the matched revenue it receives in the round. Prices come from the reference-price module (DD-20). If any needed price is unavailable, the unmatched revenue of that round is carried, not spread. | Per-token weights: undefined for tokens that arrive only from unmatched pools (AERO, cbBTC, cbETH, USDT in example 04). |
| DD-10 | Canonical rounding order for splits is fixed in §5.4.2. It feeds the intent id (§5.4.4). | Leaving it to implementations breaks INV-DS-10. |
| DD-11 | Gauge lists are ordered by construction (`BTreeMap<Address, _>`, whose order equals Solidity `uint160` order) in the binder, with a post-encode strict-ascending assertion. No kernel proof. | A Creusot proof of lexicographic address order: proof work with no extra safety. |
| DD-12 | Settlement: a receipt lets the next executable proceed after `proceed_confirmations` (default 2) and is recorded (bindings created, earmarks spendable) after `settle_confirmations` (Base 10, Ethereum 3; `{1, 1}` in local-fork mode, DD-35). Records younger than the chain's `safe` head are re-verified as canonical at every plan. Spending an earmark is additionally guarded by the inventory check, which fails closed if the tokens are not in the observed balance. | Waiting for the `safe` tag before every next step: minutes per EOA step. |
| DD-13 | **Owner (plan §3.6 names three tables).** `state.redb` has five tables: `meta`, `bindings`, `pending`, `earmarks`, `runs`. `runs` holds the approved artefact and progress so `hpm apply` resumes after a crash. | Deriving runs from the journal: the journal has no rows for executables not yet started. |
| DD-14 | **Owner (plan DS-2a "replace").** DS-2a introduces `AccountStack` as the only dispatch of the schema-2.0.0 path. `ExecutionTarget` survives only behind the v1 path (lowering `legacy` module, v1 CLI, API DTOs, UI fixtures) and is deleted with it in DS-6. Flow vertices carry `VertexExecution::{Legacy(ExecutionTarget), Holder(HolderRef)}`. | Ripping it out in DS-2a pulls API, web and fixture work of DS-6 forward. |
| DD-15 | **Owner (INV-CLI-05).** `--compare-1inch`, `--one-inch-url` and `--one-inch-api-key-file` are removed together with `--swap-*` in DS-3. `benches/router_vs_1inch.rs` and `hpm-sim/src/external_quote.rs` stay. | Rebinding the comparison to engine legs: an HTTP vendor call inside `hpm plan` for an optional comparison. |
| DD-16 | `hpm simulate` stays for v1 files only; for v2, every plan step carries its simulation. `hpm status` (journal and sagas) stays separate from `hpm state` (bindings, pending, earmarks, runs). | — |
| DD-17 | **Owner.** Kernel D ships as Kernels A to C do: production code, Creusot mirror with Pearlite contracts, `check-kernel-sync.py` parity and hand-written Z3 VCs. `cargo creusot prove` is not required in CI for the DS-4 exit. | Adding a Creusot prover job to CI: nightly toolchain and Why3 provers on runners, not done anywhere today. |
| DD-18 | Bounds are classified by yield class (`market`, `protocol_rate`, `discovered`) with a fixed mandatory-bound matrix per holder (§6.1). Code identity on an EOA is `SimulationGateOnly` (plan §8, risk row 1). | Making code identity mandatory on an EOA refuses every EOA step. |
| DD-19 | **Owner.** The guard gains exactly one mechanism in this change and no new check kind: a transient-storage balance snapshot (`snapshotBalances`, EIP-1153 `tstore`, keyed by caller, account and token) that the Safe lowering calls first in every batch, plus snapshot-relative variants of the existing balance-delta and max-spend checks. Balance bounds of a Safe batch are then exact relative to the batch's own start instead of the plan block. The guard is rebuilt reproducibly (solc pinned, CBOR metadata off) in the same change, so its codehash changes once; it is deployed by CREATE2 with a fixed salt (§11.5). It keeps no persistent storage, constructor or immutables. | Calldata `preBalance` from the plan block: an inflow during a Safe's 24-hour signing window (aToken accrual, airdrops) loosens every balance bound by exactly that inflow. |
| DD-20 | Reference prices in base currency at the pinned block come from `hpm-runtime/src/pricing.rs`: the base currency is 1/1; any other asset is priced by a TWAP read that a provider `venue` declares (`twap` block, §3.3), over `mandate.twap_window_secs`, from the deepest declared pool that pairs it with the base currency or an already priced asset (at most two hops), converted with `hpm-protocols` tick math; else unavailable. The selector and pool kind live in provider HCL, so the Rust is protocol-free. The lending-oracle path (`hpm-indexer/src/history.rs:527-548`) is Aave-specific and stays v1-only. Prices set swap floors, threshold values, dust minimums and the D3 weights. | Spot prices: manipulable within the observation block. A lending-oracle tier in v2: protocol-named Rust (ADR-025). |
| DD-21 | Archetype math needed by recipe builtins (week arithmetic, ve term extension) lives in `hpm-kernel::archetype` (not Creusot-mirrored, proptested), because `hpm-protocols` depends on `hpm-hcl` and is unreachable from builtins. CLMM pair splits are computed by the runtime with `hpm-protocols` math after the policy step and before resolution (`PairSplit`, §5.3.7) and reach recipes as `plan.amount0`/`plan.amount1` through `RequestQuantity::Pair`. | Duplicating CLMM math in the kernel. |
| DD-22 | A schema-2.0.0 strategy accepts only `workspace`, `account`, `module`, `asset`, `risk_mandate`, `recipient`, `locals`, `position` and `policy`. `input`, `var`, `output`, `contract`, `read`, `discovery`, `portfolio`, `protocol`, `template`, `use`, `call` and verbs are errors. | Keeping `input`: the plan removes inputs that carry live state, and nothing can tell them apart. |
| DD-23 | **Owner.** Base fork proofs run `base-anvil` as `anvil --base denim --optimism`. Parity is checked by **re-execution**: after a signed transaction is mined, `hpm-sim` re-executes the same signed bytes on the parent block's state with the mined block's header environment (number, timestamp, base fee, coinbase, prevrandao) and must match the receipt's status, `gasUsed` and token deltas exactly. The pre-signing prediction is checked only against its `StepBound`s, because anvil stamps blocks with wall-clock time and gauge, reward and fee paths read the timestamp. The L1 fee is checked exactly against `GasPriceOracle.getL1Fee(unsigned RLP)` read by `eth_call` at the same block (the base-anvil receipt carries no `l1Fee` field); the node's own charge (about 0.7 % above `hpm-sim`'s model, root cause not isolated) is reported for information. If `hpm-sim` and `GasPriceOracle` disagree after a one-day investigation, a 1 % tolerance is used and recorded as an open deviation. The stock-anvil 0-wei parity proofs stay as they are, on stock anvil. | Exact parity of a pre-signing prediction: not deterministic on a fork (two spike runs at one block gave 350,883 and 226,787 gas). |
| DD-24 | Example 03 stays v1 until DS-6. DS-4 removes its compound-builtin locals and regenerates the golden `plan-03-dag.txt`. | Rewriting example 03 needs Morpho and Moonwell providers (DS-6). |
| DD-25 | `basis = "accrued"` and trigger modes other than `threshold_optimal` are reserved: `E1212`. | — |
| DD-26 | Changing the liquidity of a staked Aero CL position is unstake, modify, restake. The post-merger CL gauge has no staked-liquidity functions. | — |
| DD-27 | Outflow caps are per (recipient, asset) in native units per rolling period. *(Revision 5.1, as PR-12 built `MandateV2::new`.)* A mandate caps a recipient at most once per asset, whatever the period (`E2001`), over a period of at least one second (`E5049`), and names one (chain, address) under at most one recipient name (`E2001`), so one observed total per (recipient address, asset) over that cap's period answers every cap (§4.2 `outflows`, §5.3.1). Caps cover ERC-20 assets only: an `outflow_cap` on a native asset and a recipient leg whose `as` is native are `E1212` until a pinned native-transfer history is specified, because no ERC-20 `Transfer` log records a native payment. Every recipient leg declares `as`, an ERC-20 asset the mandate caps for that recipient (`E5036` without `as`, `E5035` for an uncapped asset), so every recipient bucket is in one capped asset and a native proceed is wrapped and converted before it is paid (revision 5.1 review). The cap is checked when a payout is admitted after routing, at its exact amount (§5.4.2 step 4, §5.4.5; revision 5.2), and again at the gate of each transfer (§7.3 step 4), so a transfer made after the plan by any process counts once it has landed by the gate block. *(Revision 5.2, P1-3.)* The cap bounds `hpm`’s own payouts against the history observed at the gate block. The sealed ERC-20 transfer calldata fixes each payout amount on both holders. A Safe also applies a batch-wide net-spend bound per asset. The next plan counts transfers another process makes after the gate block. | Caps in base currency: unpriced tokens would block every leg. Several windows per (recipient, asset): one observed sum per window and a rule for which window binds, which no example needs. Native caps read from traces or balance history: no pinned, RPC-only source for them is specified (ADR-001). |
| DD-28 | Gas: an executable's gas limit is the smallest non-failing limit found by simulation times 1.2, rounded up, capped at the block gas limit. Fee ceilings default to `max_fee = 3·base_fee + priority`, `priority = eth_maxPriorityFeePerGas` at the plan block, both overridable. The policy's cost model uses provider `gas_hint`s first and simulated gas second, at most two passes. | Node `eth_estimateGas`: too low for Metarouter swaps (spike and verify.sh). |
| DD-29 | `term = "max"` extends iff the end reachable with the largest week count valid for every inclusion time up to the deadline is at least one week later than the current end. MAXTIME is a provider constant pinned by the escrow codehash (§9.4). | Probing with `eth_call` from the holder: a state-changing probe in observation. |
| DD-30 | Quantity targets declare `accrual` (`"up"` or `"none"`). For `up` (aTokens), surplus from yield never triggers a decrease: the binding keeps a principal `basis`; increase iff `observed + tol < target`, decrease iff `target + tol < basis`, and `basis := min(basis, observed)` at every plan (out-of-band withdrawals lower it). | A symmetric diff: interest would trigger withdrawals, contradicting plan §3.2. |
| DD-31 | Observation pins `latest − 2` on Base and `latest − 1` on Ethereum by default (`ObservationTip::LaggedBy`), because eRPC's 2-of-3 consensus rejects hash-pinned reads while an upstream lags at the head. Local-fork mode (DD-35) pins `latest`. | — |
| DD-32 | **Safe one-batch compounding.** On an atomic holder a due harvest is bound and simulated first as a preview at the pinned block (loop (c), at most once, §5.3.7). Its projected proceeds become `BucketInput::Projected` inputs, used only while its source is due in that pass (§5.3.7; revision 5.2 review), spendable up to `⌊sim · (10⁴ − h) / 10⁴⌋` with haircut `h = mandate.max_slippage_bps`, split across legs with `split_exact_u128` at planning. Cap each projected leg by its inclusion-enforced coverage (§5.4.2). Uncovered proceeds are spent in a later round after settlement. Settlement splits each actual proceed across the declared legs before matching executed projected spends to those leg shares (§5.3.5). A leg with no executed projected debit retains its full share as `Harvest`. Any unused share on a leg with an executed debit becomes `Residual`. The gate checks per-leg coverage before signing (`E8102` on shortfall). The on-chain guard enforces the batch’s balance floors and net-spend bounds. Settlement checks the included receipt independently and refuses unreconciled debits (`E7105`), retaining a durable hold (§8.5). | Two rounds on a Safe too: contradicts plan §3.5 rule 2 and the DS-4 exit. |
| DD-33 | **Provider files are new files.** Schema-2.0.0 providers live in `protocols/<p>/provider.hcl` (and `protocols/archetypes/erc4626/provider.hcl`) with their own `protocols/manifest.toml` entries (`kind = "provider"`). The v1 `protocol.hcl` modules stay byte-identical until DS-6, so no v1 SHA pin (examples 01 to 03, `guides/protocols.mdx`, `fixtures/ui/07-*`) changes, and no v1 `template` name collides with a v2 `resource`. Provider files import no other module. | Rewriting v1 modules: re-hashes every importer (`E2011`) across examples, docs and UI fixtures. |
| DD-34 | **Owner.** **`hpm execute` stays for schema-1.x files until DS-6**, like `hpm simulate` (DD-16); it refuses a schema-2.0.0 file with a usage error pointing to `hpm apply`. `hpm apply` is schema-2.0.0 only. `hpm diff` is removed in DS-1. D2's removal of `execute` lands with the v1 path in DS-6. | A dual-mode `apply` carrying execute's v1 flags: larger PR-29/30, and execute's security tests would have to be ported twice. |
| DD-35 | **Local-fork mode is explicit.** `--config` key `[runtime] mode = "local-fork"` selects `ObservationTip::Latest`, `SettlementPolicy { 1, 1 }` and `ClockSource::ChainHead`. It is accepted only when every RPC URL is loopback, `web3_clientVersion` starts with `anvil/` and the chain id matches; anything else is a configuration error. Mode is never inferred from a URL (the production eRPC default `http://127.0.0.1:4000` is loopback too). | Inferring fork mode from a loopback URL: gives production zero confirmations. |
| DD-36 | **Owner.** **Approval binds artefact, file and digest.** `PlanArtifact` carries the canonical `IntentSet`, so `apply` recomputes the intent id, every executable id and the approval digest itself. `hpm apply <FILE>` requires the strategy file, refuses `E8100` when `compile(FILE).desired_digest` or the provider digest differs from the artefact's, and gates with the file's mandate. Non-interactive `--approve` takes the full 32-byte digest; interactive confirmation types the first six hex characters of the digest `apply` recomputed. | A six-hex `--approve` against artefact-supplied ids: 24 bits, grindable through `expires_at` by anyone who can write the artefact. |
| DD-37 | **Owner.** **EIP-7702 delegated accounts are refused** as holder, submitter or Safe owner (`E7107`) unless the delegate's codehash is pinned in the manifest (archetype `Eip7702Delegate`; none is pinned in this change). The account code is committed in the intent id and re-observed at every gate. | Treating a delegated account as an EOA: its delegate code can move funds or bump the nonce outside the approval. |
| DD-38 | **Runs are keyed by the approval digest** (`RunId`). `runs`, earmark reservations and `ActiveRun` holds use it; the intent id ignores blocks and bytes, so two plans of the same intent would collide. | Keying by intent id. |
| DD-39 | **Earmark lifecycle.** Earmarks belong to a policy by **name**, carry the `PolicyId` that split them and are of kind `Harvest` (split from a harvest receipt) or `Residual` (swap surplus, and on an atomic holder the excess of DD-32). When a policy's legs change, its unspent earmarks are re-split by the new legs (state-only op `ResplitEarmarks`); when the policy or the earmark's source position is removed, or the source no longer attaches that policy (DD-48), they are released to free inventory (`ReleaseEarmarks`, `W6114`): one op per removed policy, and one per (policy, source) for a source removed or detached, which releases only that source's earmarks. Spendable Harvest earmarks form buckets in every plan; Residual earmarks are spent only in a policy round that a due harvest or a Spendable Harvest earmark opens on their chain (§5.4.2), so a residual alone opens no further round (INV-DS-04). Swap surplus is measured per receipt and output token, split over the buckets that swapped into that token and then over the sources of the inputs their swaps consumed (revision 5.1, §5.3.5), so every Residual earmark has one source and a detached source releases only its share. | Keying by `PolicyId`: an edit strands the earmarks and locks the tokens out of free inventory. |
| DD-40 | **Owner.** **Bound resources are discovered before they are created.** A bound resource with a `create` action declares `observe.discover`, the ids the holder already owns that match the resource's identity (`E2111` if missing). A desired bound resource without a binding is `Blocked(E6104)` while any discovered id is not bound in this store; only an empty discovery allows `Create`. Bindings are keyed by chain, holder and resource address, not by workspace name. | Treating an unbound bound resource as absent: a lost or renamed `state.redb` mints a second funded position. |
| DD-41 | **One holder per strategy** in this change: all positions resolve to one account (`E1208`), and a Safe holder's positions sit on one chain (`E2109`). A Safe's `submitter` is a second account that holds nothing. DS-6 keys plans by (chain, account). One plan also has one risk mandate (DD-50). | Many `AccountStack`s per plan: `PlanArtifact`, `build_intents`, `IntentIdContext` and `RoundLoweringRequest` each carry one. |
| DD-42 | **Owner.** **Enforcement on an EOA follows plan rule 1 strictly.** `SimulationGateOnly(ProtocolRateOnEoa)` is allowed only for a yield declared `rate = "fixed"` on a manifest-pinned target (Aave's aToken, 1:1 up to rounding); any other protocol-rate yield on an EOA needs a native argument or an allowance cap, else `E7100`. `erc4626.vault_position` therefore increases with `mint(shares, holder)` under an exact allowance cap and is refused on an EOA for `decrease` and `destroy` (the guard covers them on a Safe). Non-market steps without a deadline argument use `SimulationGateOnly(NoDeadlineArg)`; at `expires_at` a still-pending EOA transaction is cancelled by a 0-value self-send at the same nonce under the approval's cancel fee ceiling. | Revision 1's `ProtocolRateOnEoa` for any protocol-rate yield: an EOA ERC-4626 deposit is exactly the donation attack DS-2a proves. |
| DD-43 | **Approvals are exact.** Per round and (token, spender), whenever the observed allowance differs from the round's need it is set to the need before the first consumer (zero first for zero-reset tokens), including when the allowance is larger. | Approving only when `allowance < need`: a prior unlimited allowance stays live during the step. |
| DD-44 | **Value may leave the holder only to declared parties.** `hpm-sim` builds an outflow allowlist from each step's trace: every ERC-20 `Transfer` or `Approval`, ERC-721 transfer or approval, and native value leaving the holder must go to that step's pinned call target or approved spender, or to a mandate recipient (`E7105`). Every address-typed call argument must be the holder, a pinned contract, a value read from a pinned contract, or the address of a `bound "recipient"` (compile-time provenance check, `E3108`). Recipient addresses must be EIP-55 checksummed (`E3013`, the existing checksum code). Outflow caps are counted from on-chain `Transfer(holder → recipient)` logs over the period, not from local records. A transfer to a recipient never paid before needs interactive confirmation or `--accept-recipient <ADDR>` (`E8108`). | Trusting provider declarations and local records: a local provider module, a new `--data-dir` or `forget` would bypass them. |
| DD-45 | **NFT custody is checked by the engine.** For every bound resource the observation records `getApproved(id)` and the holder's approved operators on the collection, found by an incremental `ApprovalForAll(holder, *)` log scan from the collection's first block (manifest `first_block`), cached in the binding and re-checked with `isApprovedForAll` at every plan. Any approved address or operator blocks the resource's harvest and value-moving actions (`E6113`). This is ERC-721 standard behaviour, so it lives in core. | A provider precondition on `getApproved` only: `VotingEscrow.isAuthorized` also accepts `isApprovedForAll` operators, who can claim to any recipient. |
| DD-46 | **Reversibility is committed and expression-valued.** Every provider action declares `reversibility` with one of `reversible()`, `locked_until(<unix>)`, `permanent()`, `queued_exit(<secs>)`; the value enters the intent id. A run containing a non-reversible executable needs interactive confirmation or `--accept-irreversible` (`E8109`). | A literal with a `reversible` default: `update "term"` would render as reversible although it extends a lock by up to four years. |
| DD-47 | **Allocation budget per crate.** `xtask alloc-budget` reads committed per-crate ceilings from `xtask/alloc-budget.toml`; a PR that raises a ceiling states the delta and the reason in its description. The single workspace cap of 350 (304 used) is retired in PR-02. | One workspace cap: 46 clones for the whole program, and parallel PRs that pass alone fail together on `main`. |
| DD-48 | **Owner (revision 5).** **A position attaches its compound policy.** A `position` carries at most one nested `compound` block, either a reference (`compound { policy = policy.<label> }`) or an inline policy body (`compound { risk_mandate = …, trigger { … }, distribute { … } }`); `policy "compound"` declares no positions. The position is the policy's *source*; an inline policy is named `position.<name>.compound`. One policy may be referenced by any number of positions and `for_each` instances. Per-source checks (`E5023`, `E5032`, `E5033` for `"source"` and for a destination on another chain, `E5036`), the DD-08 threshold, the last-harvest time, the `"source"` buckets and the release of DD-39 earmarks are per source; the other leg buckets and the by-origin `pro_rata` weights pool every source's earmarks; due harvests of every source and policy on a chain share the same rounds. | A `scope` list on the policy (revision 4): a position's proceed handling lives away from the position, and "at most one policy per position" needs its own check (`E5038`). |
| DD-49 | **Owner (revision 5).** **Allocation pools are named provider objects.** A weights key whose schema declares `object_kind` may name an object of that kind exported by the resource's module (`aero.pool.<name>`), which stands for the object's `address`, a reviewed, manifest-pinned contract (an EIP-1167 clone of the pool implementation it was deployed from: `cl_pool_impl` for every pool Appendix A.7 publishes by name, unless the A.7 fallback pins another implementation) whose code the observation checks at every plan; a raw address stays allowed for pools the provider does not publish and is accepted only on the registry evidence of the stake's own reads (§9.4 "Pool keys"). The `WeightMap` keeps addresses, so the model does not change. | Raw addresses only: no reviewed, pinned address and nothing readable in the file. Objects only: every new pool would wait for a provider release. |
| DD-50 | **One risk mandate per strategy** (revision 5.1, P1-2). A schema-2.0.0 strategy declares exactly one `risk_mandate` block, the *plan mandate*: every policy, named or inline, names it, and the per-source checks (`E5023`), the routing floors (§5.5), lowering (`RoundLoweringRequest.mandate_hash`), simulation (`SequenceRequest.mandate`), recipient admission, the outflow-cap check (§5.4.2) and every gate take it, as `PlanArtifact.mandate_hash` already commits one. A second `risk_mandate` block, or none, is `E5050`. | A mandate per policy carried through routing, lowering and simulation: every seam that takes one `MandateV2` would take a map, and a merged trade of two buckets could fall under two price limits; no example needs it. Requiring only that the policies agree: a declared mandate no policy names would still have to be chosen for routing and the gates, by a rule the file does not show. |

### 1.3 Deviations from the plan text

| Plan statement | This design |
|---|---|
| §3.6 "three redb tables" | Five (DD-13). |
| §4 DS-2a "layers replace `ExecutionTarget`" | Replaced on the v2 path; deleted in DS-6 (DD-14). |
| §4 DS-0 "`hpm-sim` runs revm 42 with no such precompile" | Incorrect; see D4 row. Example 04's last paragraph and `scripts/base-anvil/README.md` (Limits) are corrected in DS-4b and DS-1 respectively. |
| §3.3 "Rust per archetype is math only (`crates/hpm-protocols/src/math/`)" | Math used by recipe builtins lives in `hpm-kernel::archetype` (DD-21). |
| §3.3 call form `self.vault::balanceOf(...)` | `erc20::balanceOf(...)` with `target =` (DD-02). |
| §4 DS-3 "(the engine swaps part into USDT, mints and stakes)" | Mint in one round, stake in the next (DD-07). |
| §4 DS-4 "Creusot contracts" | Mirror plus Z3 plus parity (DD-17). |
| §4 DS-0 "Safe spike" and the Velodrome confirmation | The Safe facts are proven by `safe_sim_parity` (PR-33) and the DS-2a exit instead of a DS-0 spike; the sAERO facts under a Safe get their own proof (task 34.6). The Velodrome confirmation is dropped: D5 retires the pre-merger modules as targets. |
| §9 D2 "`execute` removed" | `diff` is removed in DS-1; `execute` keeps serving schema-1.x files until DS-6 and refuses schema 2.0.0 (DD-34). |
| §3.5 rule 1 / FLOW-006 vs revision 1's EOA matrix | Plan rule 1 holds strictly on an EOA (DD-42): simulation-only enforcement of a protocol-rate yield is limited to fixed-rate, manifest-pinned targets. |
| §4 DS-4 "a time-warp needs an explicit ADR-003 ruling" | Ruled: emissions that accrue per second may cross a policy threshold by one forward advance tied to plan evidence (ADR-003 C5, revision 2); fee accrual still comes from real swaps (C7). |
| §3.5 "the guard closes every batch" with calldata pre-balances | The guard measures balance bounds from a transient snapshot taken at the batch's start (DD-19). |

### 1.4 Revision 4 errata (Wave 0)

Each row names the PR whose defect, deviation or review notes found the point; the fix is folded where the last column says. A deviation that matched this document after revision 3 is not repeated here.

| # | Found by | Erratum | Folded into |
|---|---|---|---|
| R4-01 | PR-02, 03, 05, 08, 09, 12, 35 | `G-RUST`'s rustdoc step did not match `ci.yml` and failed on `xtask/src/docs/crates.rs:776` | tasks.md gate sets (the `ci.yml` command); PR-02 quotes the tag |
| R4-02 | PR-12 | `G-WEB` had no install step | tasks.md `G-WEB` |
| R4-03 | PR-02, 03, 05, 08, 12, 35 | PROGRAM §5 and §6 disagreed on who ticks tasks.md | tasks.md rules: a PR ticks only its own group's boxes, in its last commit |
| R4-04 | PR-05, 09 | Harness and accounting errors have no `DiagCode` range | §3.7 "Error codes", tasks.md rules |
| R4-05 | PR-12 | `E5023` missing from §3.7; new codes are appended after `E8020`, state their schema and sort by number | §3.7 |
| R4-06 | PR-12 | Revision 3's `(name, key)` order of `ResourceAddress` differed from the text every store and intent-id sort uses | §4.1 (order of the display text), task 12.1 |
| R4-07 | PR-12 | An instance key may not be empty; `IdError` had no variants or codes | §3.2, §4.1 |
| R4-08 | PR-12 | A Safe owner's EIP-7702 code could not be committed (DD-37); owners and modules were lists | §4.1 `SafePin`, §5.4.4, task 12.2 |
| R4-09 | PR-12 | `EarmarkKey` orders chains by number; mandate caps hash sorted; one `u32` count writer; strict mandate deserialisation | §4, §4.1, task 13.1 |
| R4-10 | PR-12 | `RawCalldata` carries both holder bits; batch executors carry neither `tx.origin` | §4.1 |
| R4-11 | PR-12 | §13.2 rule 1 named `ids.rs`; 12.4's generator file does not exist | §13.2, task 12.4 |
| R4-12 | PR-08 | Kernel D errors and edges, a total `min_economic_amount`, a two-sided gate-freshness bound | §5.6, §7.3, SPEC-04 §5.2, SPEC-13 |
| R4-13 | PR-08 | `weights_to_amounts` must check the last entry's own floor share | §3.4 |
| R4-14 | PR-08 | Weights drift never converges when the tolerance is narrower than the split's rounding | §5.4.1, SPEC-02, flow delta |
| R4-15 | PR-08 | The due rule held at zero cost with nothing accrued | §5.4.2 (`accrued > 0`), SPEC-12, flow delta |
| R4-16 | PR-08 | VC-D11 and the negative VC live in the Kernel D SMT file; counts are stale in four other files; 8.3's filter misses gate freshness | §5.6, tasks 8.3, 8.5, 10.5 |
| R4-17 | PR-09 | Archetype signatures: `week_floor` is an infallible `const fn`, `WEEK_SECS` exported | §5.6 |
| R4-18 | PR-09 | Typed journal, per-slice transfer lots, earmark relief by lot id, an asset-changing A4 transfer, and a fresh ledger's PnL check cannot catch a wrong mark | §5.7, tasks 46.4, 49.1, 55.1, 57.2 |
| R4-19 | PR-09 | "Distributions are not losses" cannot hold literally when value differs from basis | §5.7, position-accounting delta, SPEC-04 §4.3a |
| R4-20 | PR-09 | Kernel docs say every function is mirrored | task 9.1 |
| R4-21 | PR-35 | `route_v2` shape and rules (enum path families, boxed `Routed`, closed clock, `FlowOnly` and `Iterations` only, per-trade allocation and floors, typed trade-local errors, per-kind enumeration, bisection bracket, merged trades, absent tokens) | §5.5, tasks 35.x, 41.2 |
| R4-22 | PR-35 | The routing delta attributed `E6100` to the router | §5.5, convex-routing-indexing delta, SPEC-06 |
| R4-23 | PR-35 | No owner for `hpm-routing` `lib.rs` and benches; `35.1 ∥ 35.2` impossible | tasks 35.x |
| R4-24 | PR-03 | 3.1 is not green without the Denim allowlist; 3.3's Makina balance is zero; 3.4's ownership wording | tasks 3.1 to 3.4 |
| R4-25 | PR-03 | Above-ceiling upgrades report `E7001`, the delta requires `E7103` | task 26.2 |
| R4-26 | PR-03 | SIM-01's activation-admin premise was false: Base's node wires a static admin | §5.9, task 25.1 |
| R4-27 | PR-03 | `resolve_base_spec`, no `MIN_BASE_TIMESTAMP`, `check-base-rev` scope, the watch's provenance step | §5.9 |
| R4-28 | PR-03 | "REVM 42" and "lacks Denim" text remains in about 55 files | tasks 3.4, 10.1, 10.5, 25.1, 27.1, 30.1, 30.2 |
| R4-29 | PR-05 | `--cache-path` is anvil's states directory; Foundry's RPC cache is the warm cache | §11.1, §11.2, §11.9, tasks 5.1, 5.4 |
| R4-30 | PR-05 | `ForkSource::Unpinned`, `Remote.cache_dir`, typed refusals, base-aware nodes on pinned Base forks only | §11.1 |
| R4-31 | PR-05 | `advance` takes a probe; `PlanExpectation`; the C5 (c) bound per fixture; `mine` returns the head | §11.4, tasks 10.4, 49.1 |
| R4-32 | PR-05 | 5.3's `[runtime] mode` clause cannot be met before 19.2 | tasks 5.3, 19.2, 31.1 |
| R4-33 | PR-05 | A late-binding fork on the reserved port accepts another node's head | §11.1, task 10.1 |
| R4-34 | PR-05 | Every party needs `admit_account`; `accounts.rs` has no owner; legacy proofs default to publicnode | §11.3, tasks 10.1, 31.1 |
| R4-35 | PR-02 | C8 misses `tenderly_*` and `eth_sendUnsignedTransaction`; §11.4 misses `anvil_setTime` | §11.4, ADR-003, SPEC-03, revm-fork-verification delta |
| R4-36 | PR-01, PR-02 | `check-heldout` keeps one digest per account and a per-account allowlist; stake ids are review-only; the example-04 path is banned under `apps/docs/**` only | header, tasks 2.1, 2.2 |
| R4-37 | PR-02 | `G-SPEC` in CI is its own job running `validate --all`; opengrep's local Verify skips `tests/` | §11.9, tasks 2.3, 2.5 |
| R4-38 | PR-02 | `protocols pin` parses with hpm-hcl and duplicates the manifest model | tasks 14.2, 17.3 |
| R4-39 | PR-01, PR-02 | gitleaks flags commit `e8e0c1c` (a public vault address, `generic-api-key`) | `.gitleaksignore` (one commit-scoped fingerprint) |
| R4-40 | PR-01, PR-03, PR-08 | Stale spec text: SPEC-09's schema-1.x flags and safety screen, SPEC-03 "until the bump", SPEC-04 §5.2 | SPEC-04 and SPEC-09 here; tasks 10.5, 31.4 |

### 1.5 Revision 5 (owner decisions): policy attachment and named pools

The owner reversed the direction in which a policy is attached and named the allocation pools (DD-48, DD-49). Every other policy semantic stays as revision 4 states it: the `harvest`, `increase` and `absorbs` requirements, the mandate's chain and protocol checks (now per source), `by_origin`, `unmatched`, `min`, `as`, recipients, the DD-08 threshold per position, and the batching of every due position on a chain into the same rounds.

| # | Change | Folded into |
|---|---|---|
| R5-01 | `position` gains an optional nested `compound` block, in the reference or the inline form (exactly one form; at most one block per position); `policy "compound"` loses `scope`; the *source* of a policy is a position that attaches it; an inline policy is named `position.<name>.compound`, and a policy label must be an identifier, unique across policy kinds | §3.1, §3.2, §4.2 (`CompiledPolicy.sources`), §5.1 |
| R5-02 | Per-source checks run at each source's `compound` block, for both forms: `E5032`, `E5023`, `E5033` for a `"source"` leg, for `unmatched = "source"` and for a destination on another chain, `E5036` for `as` | §3.2, §3.6 |
| R5-03 | Codes: `E5038` now means an invalid policy version or compound attachment (two `compound` blocks on one position, which replaces "position in two policies"; neither or both forms in one block; a `policy` value that is not a `policy.<label>` reference); `E5023` and `E5032` are reworded per source; an unknown `policy.<label>`, a label that is not an identifier and `each` inside a `compound` block are the existing `E2002`; a label used twice is the existing `E2001`; a missing body part is the existing `E1003`; a weights key that names an object of another kind or module is `E3107`, reworded to cover attribute values; `W6114` is reworded to cover a detached source; a policy no position attaches is the new warning `W5048`. No code is removed or renumbered. | §3.6, §3.7 |
| R5-04 | A source that stops attaching a policy (its block or its `compound` block deleted, or the block attaching another policy, including a switch between the inline and the reference form, which changes the policy's name) releases that source's unspent earmarks of the old policy (`W6114`): `SourceRemoved { source }` while the old policy still exists, `PolicyRemoved` when it is gone (an inline policy whose block was deleted or turned into a reference) | DD-39, §5.4.2 |
| R5-05 | Weights keys may name an object of the schema's `object_kind`; the `aero` provider publishes `aero.pool.<name>` objects over manifest-pinned pools; the observation checks a named pool's code at every plan (`E6101`); a raw address is accepted on the stake's registry reads | DD-49, §3.2, §3.3, §5.1, §9.3, §9.4, Appendix A.7 |
| R5-06 | Example 04 and the plan's snippets use the new forms | example 04, §3.2, §10.1, IMPLEMENTATION_PLAN §3.1 and §11.1 |
| R5-07 | Review B1: `ReleaseReason::SourceRemoved { source }` names the source; one `ReleaseEarmarks` per removed policy and one per (policy, source), ordered by (policy, source); release runs before re-split and wins over it; the intent id commits the source | DD-39, §4.2, §5.4.2, §5.4.4, §8.4; PR-13 erratum; tasks 45.3, 45.4 |
| R5-08 | Review M1: every destination other than `"source"` (the position, each set member, the recipient's `chain`) lies on each source's chain (`E5033` at that source's block), so every bucket is on one chain and a policy with such a leg is shared only by sources on one chain | §3.2, §3.6, §5.4.2, §10.1; hcl-language delta |
| R5-09 | Review M2: `n_due` is defined per chain as a fixed point over the candidate sources of every policy, inside the pure policy step; the batch share is `⌈swap_batch_gas[c] / n_due⌉`; `CostModel.swap_batch_gas` is per chain | §5.4.2; SPEC-12 §2.4; flow delta; tasks 45.1, 46.2 |
| R5-10 | Review M3: sharing a policy pools its leg buckets and by-origin `pro_rata` weights across sources; only the decision, the last-harvest time and the `"source"` buckets are per source, so an inline copy is equivalent only for a single source | DD-48, §3.2, §5.4.2; SPEC-01, SPEC-12, example 04; task 54.1 |
| R5-11 | Review M4: the outflow-cap check counts the logs plus every transfer already admitted in this plan to the same (chain, recipient, asset), from any policy, in canonical order, against the bucket's own mandate cap | §5.4.2; SPEC-12 §2.3; flow delta; task 45.2 |
| R5-12 | Review m4: a `compound` block is in the reference form exactly when it sets `policy`; `policy` beside any body part, or no part at all, is `E5038`; a missing `risk_mandate`, `trigger` or (named) `version` is `E1003`; each `E5038` case has its own message | §3.2, §3.6; hcl-language delta; task 44.1 |
| R5-13 | Review m6 to m9: `last_harvest` spans policies and released earmarks; a destination may also be a source; `unmatched = "source"` needs `E5033` on every source and forms a per-source bucket without a `"source"` leg; every per-source check names its location | §3.2, §3.6, §5.4.2, §8.4; hcl-language delta |
| R5-14 | Review (implementability B2 and minors, semantics m3): a `compound` block in a schema-1.x `position` is `E1203`; PR-14 adds no `E1212`, and task 17.2 reserves `policy` and `compound` blocks; PR-14's schema-table edits are listed | §1.5 errata, §3.1, §13.3; tasks 14.1, 14.3, 17.2 |
| R5-15 | Review (implementability M3): a failed code pin is `UnavailableReason::CodePin`, which the diff maps to `E6101` (lifecycle row and per-attribute rule) and the observed digest writes with its own tag, so INV-DS-10 holds; `ProviderLibrary` maps each named key's address to its manifest contract | §4.2, §5.1 step 3, §5.4.1; tasks 18.1, 21.1, 21.2, 51.3 |
| R5-16 | Review (ergonomics 2, semantics m10, implementability minors): a pool name is the lowercased token symbols in either order, with a tick-spacing suffix on every pool of a pair that has more than one, checked by task 52.1; identity is the reviewed pinned address, and the code read proves it is still a clone; `cl_position` keeps `pool_key`; A.7 has a fallback; PR-10 reads the eleven pools from A.7 | §1.5 errata, §9.3, §9.4, §9.5, Appendix A.7; tasks 10.3, 52.1, 56.1 |
| R5-17 | Review (semantics m1, m2; ergonomics 3, 5, 6): summaries of `E3107` and `W6114`; the warning `W5048` for a policy with no sources; `each` inside `compound` is `E2002`; policy labels are unique across kinds (`E2001`); `E5023` gets a related span at the mandate; help text for a revision-4 `scope` block | §3.2, §3.6, §3.7; PR-12 erratum; SPEC-01 §8.3.1 |
| R5-18 | Review (ergonomics 7): an inline policy is named `position.<name>.compound`, so plan rows do not show a policy and its source with the same text | §3.2, §4.2; SPEC-01, hcl-language delta; tasks 44.1, 51.2 |
| R5-19 | Review (implementability minors): the object-key `E1212` is emitted where objects resolve (task 51.1), so 51.1 and 51.2 share no file; PR-52's header names its fork proof; PR-53 requires PR-54 | tasks 50.1, 51.1, 52, 53 |
| R5-20 | Review wording (semantics m5; ergonomics 4, 10, 11): "lists no sources" for the policy, the `WeightsLit` comment, §10.1's `E5023`, example 04's comments | §3.2, §10.1; SPEC-01, SPEC-12, ADR-028, IMPLEMENTATION_PLAN, example 04 |
| R5-R1 | **Rejected:** re-keying earmarks instead of releasing them when a source moves between the inline and the reference form with equal legs and mandate (ergonomics 8, preferred fix) | Rejected: it needs `ResplitEarmarks` to carry two policy names, a model change to PR-13 in flight, for a refactor that moves nothing on chain (released earmarks stay in the wallet as free inventory, and compounding resumes at the next harvest). The consequence is stated instead (§3.2, SPEC-12 §2.3, example 04). |
| R5-R2 | **Rejected:** an optional `trigger` (default `threshold_optimal`) and the same `version` rule in both forms (ergonomics 9) | Rejected as an owner call: the owner's inline form lists `trigger`; relaxing a required block later is backward compatible, while tightening it is not. A named policy is shared and shows its version in plans; the inline form is a one-position shorthand, so its version defaults. |
| R5-R3 | **Rejected:** `policy.compound.<label>` references (ergonomics 5, owner option) | Rejected: the owner's sketch writes `policy.<label>`; labels unique across policy kinds (`E2001`) keep it unambiguous when other kinds arrive. |
| R5-R4 | **Rejected:** `token0`, `token1` and `tick_spacing` fields on `object "pool"` and a per-plan `cl_factory::getPool` identity check (ergonomics 2, implementability minor) | Rejected: nothing has read these values yet, and the stake never calls a pool. Task 52.1 checks each name against the pool's reads once, at the pin block; identity is the reviewed, pinned address; the plan shows name and address. |
| R5-R5 | **Rejected in part:** 52.1 owning an `observe` read of all eleven pools (implementability minor) | Moved to task 10.3, which already runs `observe([1800, 0])` on every example-04 pool; 52.1 keeps the code pins through `manifest_live_pins`. |
| R5-R6 | **Rejected in part:** a related span at the mandate for `E5032` (ergonomics 3f) | `E5032` is about the source's own resource, not the mandate; only `E5023` gets the span. |
| R5-R7 | **Not changed:** checking destination and venue protocols and chains against the mandate (semantics m5, note for the owner) | Out of scope: revision 4 checks only sources against the mandate, and the owner kept every other policy semantic. R5-08 adds only the chain rule that a shared policy needs to stay well defined. |

**Revision 5.1.** The GPT-6.2-sol review of PR #17 at `2165049` (finding ids as the review gives them) and the Wave 0 drift of PR-09 and PR-12. The owner's default applies throughout: a compile-time refusal over a run-time ambiguity, and the simplest rule that is fail-closed. Rows R5.1-14 to R5.1-24 fold the semantics and implementability reviews of this amendment at `b545e59`, checked against the in-flight branches (PR-09, PR-10, PR-12, PR-13, PR-21); R5.1-R5 to R5.1-R8 are the points of those reviews not taken.

| # | Change | Folded into |
|---|---|---|
| R5.1-01 | **P1-1.** A named pool's code pin is a dependency of every allocation request: the attribute diff's `update "allocation"`, and the one an `increase` or `update "term"` appends through `followed_by`. An action whose `followed_by` names an attribute observed `Unavailable` is blocked with that attribute's code (`E6101` for a failed pin), so a coupled increase or term extension never runs while its allocation is unavailable; the bucket that would fund the increase carries with the same code; the gate of any executable of a `followed_by` group re-observes the group's attributes, pins included. The dependency runs one way: a blocked increase does not block a plain re-weight. | §3.3 (`followed_by`), §5.1 step 3, §5.4.1, §5.4.2 step 4, §5.4.3, §6.2, §7.3 step 4, §9.4 "Pool keys", §10.3; flow and protocols-contracts deltas; SPEC-01, SPEC-02, SPEC-13; tasks 21.2, 51.3, 54.2, 55.1 |
| R5.1-02 | **P1-2.** One risk mandate per strategy (DD-50): exactly one `risk_mandate` block, which every policy names and routing, lowering, simulation, recipient admission, the cap check and the gates take; none or a second block is the new `E5050`. | DD-41, DD-50, §2.1, §3.2, §3.4, §3.6, §3.7, §5.4.2, §5.5, §5.8, §5.9, §10.1; hcl-language and flow deltas; SPEC-01, SPEC-12, ADR-028, proposal; tasks 12.4, 17.2 |
| R5.1-03 | **P1-3** (with the DD-27 drift of PR-12). One cap per (recipient, asset), one recipient name per (chain, address), so one observed total per (recipient address, asset) over that cap's period; the cap check reads the token's `Transfer(holder, recipient)` logs from the first block of the window `(t − period_secs, t]` to the pinned block; a missing total carries the bucket (`E6001`); one mandate, so one cap constrains the whole plan. Native caps and a native `as` on a recipient leg are `E1212` until a pinned native-transfer history is specified; *(review)* every recipient leg declares an `as` the mandate caps (R5.1-22), so no recipient bucket is uncapped. | DD-27, §3.2, §3.6, §4.2 (`outflows`), §5.2, §5.3.1, §5.4.2 step 4, §6.2; hcl-language, flow and erpc deltas; SPEC-01, SPEC-05, SPEC-12, SPEC-13, ADR-028; tasks 44.1, 44.2, 45.2, 46.2, 47.1 |
| R5.1-04 | **P1-4.** Surplus of a swap that consumed several sources' earmarks is split at settlement over the inputs it consumed (*(review)* measured per receipt and output token and first split over the buckets, R5.1-14): across the bucket's input assets by the swaps' enforced minimums (native inputs counted as the wrapped token the `wrap` leg makes of them), then across sources by input amount (ascending `ResourceAddress`, remainder to the last source); each part is one `Residual` earmark of its source, locked to the bucket's destination; a detached source then releases only its share. A pure function of the approved `IntentSet` and the earmark records, so no model field is added. | DD-39, §4.2 (`OutputRule`), §5.3.5, §5.4.2, §8.4; flow delta; SPEC-12, SPEC-13; tasks 46.1, 46.5 |
| R5.1-05 | **P2-1.** The `n_due` candidates are the sources whose harvest can run: *(review)* no diff entry blocks them except `E6103`, passed to the policy step as `blocked_harvests` (R5.1-17); a harvest that resolution, binding or simulation later removes re-runs steps 7 to 15 without it (loop (d), at most once per due harvest). | §5.3.7, §5.4.2; flow delta; SPEC-12; tasks 45.1, 46.3, 46.5 |
| R5.1-06 | **P2-2.** A `clone_of(c)` pin, a named pool's manifest clone entry and a venue `twap` template read the clone's and the implementation's code at the same pinned block, because `verify_live_contract`'s EIP-1167 path needs both runtime bytecodes; a matching clone whose implementation fails its pin is `Unavailable(CodePin)`. | §3.3 pin table, §5.1 step 3, §9.4, §10.2; protocols-contracts delta; SPEC-01, SPEC-05; tasks 18.1, 37.2, 51.3, 52.2 |
| R5.1-07 | **P2-3.** A policy round opens per (policy, chain), so a Base harvest never opens an Ethereum round for residuals; `by_origin` over a set with a member that absorbs a pair (`funding = clmm_pair`) is `E5034`, whose summary widens to "each absorb one asset". | §3.2, §3.6, §3.7, §5.4.2; hcl-language and flow deltas; SPEC-01, SPEC-12, ADR-028; tasks 45.2, 54.1 |
| R5.1-08 | **P2-4.** The in-flight errata are completed: PR-12's adds `category()` arms, the `E5050` variant and the `E5034` summary, orders `W5048` before PR-12's `E5049`, and updates the two registry tests that hard-code revision 4 text; Appendix A.7 keeps every pool example 04 allocates to (the fallback marks a row instead of removing it), so task 10.3's TWAP list does not depend on which pools are published by name. | errata below, Appendix A.7; tasks 6.4, 10.3, 12.4, 52.1, 53.2 |
| R5.1-09 | **Drift, PR-12 (§4.1).** `EoaAccount { address, code: EoaCode }`, `EoaCode::{Empty, Delegated7702}`, `AccountError` and `EoaAccount::observed` (contract code refused, `E1208`); `SafeAccount` with private fields built only by `SafeAccount::new` (`E1208` for a submitter that is the proxy or singleton, or an owner pinned with other code), getters and `into_parts`; `MandateV2` built only by `MandateV2::new(MandateV2Parts)` with `MandateError`; caps keep input order and the hash sorts them. | §4.1; tasks 12.2, 12.3 |
| R5.1-10 | **Drift, PR-12 (§3.7).** `E5049` "An outflow cap's period must be at least one second." (schema 2.0.0, PR-12 as built at `72e6876`), so both branches' §3.7 tables agree. | §3.7; SPEC-01 §8.3.1 |
| R5.1-11 | **Drift, PR-12 (DD-27).** At most one cap per (recipient, asset); recipient names unique per (chain, address). Settles P1-3's window question (R5.1-03). | DD-27 |
| R5.1-12 | **Drift, PR-09 (§5.7 A2, A3).** Lot lineage as built: a ledger-assigned `AcquisitionSeq`, lots and slices keep sequence, acquisition time and original quantity, relief by (time, sequence) (*(rev 5.2)* the queue order of every method, which only `Fifo` and `WeightedAverage` take from the front; corrected by R5.2-09), a slice rejoins the destination's open lot of its acquisition if there is one and otherwise opens `<transfer_id>/<source lot id>` (`open_lot_of` finds either; *(review)* corrected by R5.1-16), weighted average over real lots. A4's asset-changing transfer opens a new acquisition (decided here, not left to task 55.1). | §5.7; position-accounting delta; tasks 9.3, 46.4, 55.1 |
| R5.1-13 | **Drift, tasks.** Task 6.4's count (146 as built, 148 with the errata), the as-built notes of 9.3, 12.2 and 12.3. | tasks.md |
| R5.1-14 | **Review of 5.1 (semantics 1, implementability P3-L).** Buckets that share an output token in one executable (example 04's per-stake AERO buckets in one Metarouter `execute`), and a Safe claim's transfers in the same receipt, left each bucket's `v` undefined and the residual keys colliding. Surplus is now measured per (receipt, output token) from the `Transfer` logs to the holder whose `from` is a swap sender (the venue's call target or a leg's pool, derived from the approved artefact) and that no `YieldRule` books; `decode_logs` yields `SwapSurplus { token, amount, log_index }`, and settlement splits it over the buckets by `enforced_min` (ascending `BucketId`), then over input assets and sources as R5.1-04; `part` numbers the whole (receipt, token) split; a weight or amount above `u128` is `E6112`. When a non-swap, non-harvest intent of the same Safe batch yields the token, no surplus of it is booked (fail-closed: an earmark never exceeds what the receipt proves; *(rev 5.2)* widened to a funding swap and any other step that is neither a bucket's swap nor a harvest, on either holder, by R5.2-01). | §4.2, §5.3.5, §8.4, DD-39; flow delta; SPEC-12, SPEC-13; tasks 40.2, 46.1, 46.5 |
| R5.1-15 | **Review of 5.1 (semantics 2; the open decision of R5.1-01).** The `followed_by` dependency covers every way the appended update can be blocked by its own inputs: an unavailable attribute (`E6101`, `E6001`) and a failed precondition (`E6103`, a raw or named pool whose gauge is not live; at binding, loop (a) removes both). A `Create` whose desired attribute is observed `Unavailable(CodePin)` is `E6101`, so a stake is never created while its allocation cannot be written. The gate re-checks the group's preconditions as well as its attributes. "A raw pool … blocks only the allocation" is gone; R5.1-R4 (no reverse dependency) stands. | §3.3, §3.6, §5.1 "Binding", §5.3.7, §5.4.1, §5.4.2 step 4, §5.4.3, §6.2, §7.3 step 4, §9.4, §10.3; flow and protocols-contracts deltas; SPEC-01, SPEC-02, SPEC-05, SPEC-13; example 04; tasks 18.1, 52.2, 54.2, 55.1 |
| R5.1-16 | **Review of 5.1 (semantics 3, implementability P1-A, P2-H).** R5.1-12 misstated PR-09: a slice rejoins the destination's open lot of its acquisition if there is one and otherwise opens `<transfer_id>/<source lot id>`, on a first arrival as well as on a return (PR-09 `stage_arrival`, and its test that moves 2 of 5 units). A round trip keeps every later relief only through positions that held no other slice of those acquisitions (PR-09 `a720f22`). | §5.7 A2, A3; position-accounting delta; tasks 9.3, 46.4 |
| R5.1-17 | **Review of 5.1 (semantics 4, implementability P1-B, P1-C).** The policy step could not call PR-21's private lifecycle code, and PR-21 documents a different harvest rule. One rule now: a source's harvest runs only when the diff has no blocked entry for it other than `E6103` (PR-21's `DiffSet` rule, stricter than 5.1's); `plan_desired` passes those sources, and each due harvest that loop (d) removes, to `evaluate_policies` as `blocked_harvests: &BTreeMap<ResourceAddress, DiagCode>`. Loop (d) takes precedence over (a) in a pass that blocks a due harvest; (b) runs at most once per plan. Consequence: a named pool's failed pin also stops that stake's harvest, so its revenue stays unclaimed rather than earmarked. | §5.3.7, §5.4.1 "Harvests", §5.4.2, §9.4; flow and protocols-contracts deltas; SPEC-12; example 04; tasks 45.1, 45.3, 46.3, 46.5 |
| R5.1-18 | **Review of 5.1 (implementability P1-D).** PR-21 started from revision 4 and had no erratum for revision 5 (R5-15) or 5.1 (R5.1-01). Its erratum covers the `followed_by` dependency of an unavailable attribute (`E6001`); the three `CodePin` arms need the variant task 18.1 adds, so 18.1 writes them and requires PR-21. | errata below; tasks 18.1, 21.1, 21.2; tasks header |
| R5.1-19 | **Review of 5.1 (implementability P1-E).** `CompiledStrategy::mandate()` returns `Result<&MandateV2, DiagCode>` (`E5050` unless `desired.mandates` holds exactly one entry), because PR-13 built the mandates as a public map and the accessor could not be written without a panic; `observe`, `plan_desired` and `apply_run` fail closed. | §5.1; task 17.2 |
| R5.1-20 | **Review of 5.1 (semantics 5 to 8, implementability P2-I).** The by-origin requirement of the hcl-language delta moves after the `hold` scenario it had captured; DD-49, §5.1, §9.3, the PR-10 erratum and task 10.3 say `cl_pool_impl` for the pools A.7 publishes by name, and 10.3 clone-checks only those rows (TWAP-checking every row; *(rev 5.2)* each against its own implementation, R5.2-08); the `n_due` scenario fixes the principal at 0, so it is due at `n_due = 2` and not at 1; the protocols-contracts scenario states what happens to the harvest. | DD-49, §5.1, §9.3, A.7, errata; hcl-language, flow and protocols-contracts deltas; tasks 10.3, 45.1 |
| R5.1-21 | **Review of 5.1 (implementability P2-F, P2-G; nits).** Task 46.2 owns the `observe/mod.rs` call that fills `outflows`; the PR-12 follow-up lands after PR #17 merges (its registry tests read this §3.7 from its own tree), names `diag_schema_v2_codes_are_appended_once` and updates the variant doc comments; PR-12 is cited at `72e6876`; example 04's long comment line is rewrapped. | errata below; tasks 6.4, 12.4, 46.2; example 04 |
| R5.1-22 | **Review of 5.1 (semantics 9, implementability P3-J).** Owner stance: every recipient leg declares `as` (`E5036`, whose summary widens), an ERC-20 asset the mandate caps for that recipient (`E5035`), so no recipient bucket is uncapped and native proceeds are converted before they are paid; `observe` writes no `outflows` entry for a native cap, which only a hand-built `MandateV2` can hold, so its bucket carries with `E6001`. | DD-27, §3.2, §3.6, §3.7, §5.3.1, §5.4.2; hcl-language and flow deltas; SPEC-01, SPEC-12, IMPLEMENTATION_PLAN §11.1; tasks 12.4, 44.1, 44.2, 45.2 |
| R5.1-23 | **Review of 5.1 (semantics 10).** The outflow cap was checked only at plan time, safe only through fixed EOA nonces and the Safe lease, while §5.3.1 counts transfers by any process. The gate of a `Transfer` executable re-reads the window at its block, and the logs plus the executable's transfers must stay within the cap (`E8102`). *(Rev 5.2.)* The guarantee is scoped by R5.2-03. | DD-27, §5.4.2 step 4, §6.2, §7.3 step 4; flow delta; SPEC-13; task 46.2 |
| R5.1-24 | **Review of 5.1 (implementability P3-K).** The window start saturates (`t ⊖ period_secs`), `BlockNotFound` at a low bound of 0 starts the window at block 0 (*(rev 5.2)* replaced by the bracketed search of R5.2-05), and the log topics are written as `[Option<B256>; 4]`. | §5.2, §5.3.1; task 46.2 |
| R5.1-R1 | **Not taken:** carrying a mandate per policy through routing, lowering and simulation (P1-2, the review's alternative) | DD-50 gives the reasons: every one-mandate seam would take a map, and merged trades could fall under two price limits. |
| R5.1-R2 | **Not taken:** matching a pair `absorbs` against an origin's tokens (P2-3, the review's alternative) | Which of the two tokens decides, and how a pair member shares the matched value, would be new semantics no example uses; `E5034` refuses it and can be relaxed later without breaking a file. |
| R5.1-R3 | **Not taken:** native payouts counted from traces or balance history (P1-3) | Neither is a pinned, RPC-only history today (ADR-001); `E1212` reserves the grammar until one is specified. |
| R5.1-R4 | **Not taken:** blocking a plain re-weight when a coupled increase is blocked (P1-1, the reverse dependency) | An increase blocked for inventory or custody changes nothing the allocation writes; only the allocation's own inputs gate the actions that re-apply it. |
| R5.1-R5 | **Not taken:** keeping 5.1's lifecycle-row harvest rule through a `pub(crate)` helper in PR-21 (implementability P1-C, the alternative) | It needs a PR-21 API change and a correction of its `DiffSet` doc, and it lets a source keep harvesting while an attribute is unavailable or a pool pin fails; PR-21's rule is stricter, built and documented. |
| R5.1-R6 | **Not taken:** surplus from the holder's balance delta (semantics 1, the alternative) | A receipt carries no balances, and a balance read at the receipt's block also counts the other transactions of that block. |
| R5.1-R7 | **Not taken:** stating the nonce and lease dependency instead of a gate check of the cap (semantics 10, the alternative) | The cap counts transfers by any process (§5.3.1), which neither the nonces nor the lease cover; the gate re-read costs one log read per transfer. *(Rev 5.2.)* It sees what landed up to the gate block, no later (R5.2-03). |
| R5.1-R8 | **Not taken:** private `CompiledStrategy` fields and a checked constructor (implementability P1-E, the alternative) | PR-13 built `DesiredState` with public fields; a `Result` accessor fails closed without a model change. |

**Revision 5.2.** The GPT-6.2-sol delta review of `2165049..a7554dd` (finding ids as the review gives them). Each resolution is the owner's: the smallest fail-closed rule, with no new diagnostic and no model type changed; the new planner pieces are `FlowPlannerConfig.payout_caps` with `PayoutCap` (R5.2-02) and `window_start` (R5.2-05). Sentences marked *(Review.)* fold the review of this amendment.

| # | Change | Folded into |
|---|---|---|
| R5.2-01 | **P1-1.** Settlement could earmark ordinary funding as surplus: the decoder counts the output of every swap sender but subtracts minimums only for bucket swaps, so a bucket swap delivering its 100-unit minimum beside a funding swap delivering 50 of the same token booked 50 of false surplus. A receipt now books surplus of a token only when every intent of its executable that can deliver that token to the holder is a bucket's `Swap` (an `OutputRule` subtracts its minimum) or a harvest (its `YieldRule`s book its transfers). A `Swap` with `bucket: None` (the funding swap of a create's `initial` or of a deficit) or any other non-harvest intent yielding the token makes settlement discard that token's `SwapSurplus`: the excess stays free inventory, as R5.1-14 already left it for a `decrease` or `destroy`. An EOA router call can carry a funding swap beside bucket swaps, so the rule holds on both holders. Settlement reads the executable's intents from the approved artefact, as it does for the swap senders. *(Review.)* SPEC-12 and the flow delta now state the harvest exception as here: a step that is neither a bucket's swap nor a harvest stops the booking, a harvest's transfers do not. | §5.3.5; flow delta; SPEC-12; task 46.1 |
| R5.2-02 | **P1-2.** The policy step admitted a fixed `TransferIntent` against the cap before routing, but a bucket converted into its `as` knows its payout (the inputs already in `as` plus its swaps' enforced minimums) only after routing. A recipient bucket is routed before admission. Revision 5.3 gives it a typed draft candidate; `route_fill` computes every bucket's exact amount (the `RoundPlan.bucket_amounts` formula) from the answers, admits the payouts in canonical order against `FlowPlannerConfig.payout_caps`, sets each admitted `Transfer` to its exact amount, and only then attaches swaps and approvals. A rejected payout is `Blocked(E6103)`, its bucket carries with `E6103`, none of its `Swap` intents is attached (`route_fill` gives every bucket its own) and its inputs stay Spendable earmarks. The carries that need no amount (`E6001`) stay in the policy step. No payout is partial and none is re-routed, so one pass in canonical order decides every payout, and each loop of §5.3.7 that re-runs routing re-runs it. *(Review.)* Admission fails closed on its own input: a recipient payout with no `payout_caps` entry is `Blocked(E6001)`, its bucket carries with `E6001` without its conversion swaps, and it counts toward no cap. | §2.1, §4.2 (`TransferIntent`), §5.4.2 step 4, §5.4.5; flow delta; SPEC-12, ADR-028; tasks 45.2, 46.3, 46.5 |
| R5.2-03 | **P1-3.** A transfer by another process can land between the gate block and inclusion. The cap bounds `hpm`’s own payouts against the transfers observed up to the gate block. The sealed transfer calldata fixes the amount for either holder (revision 5.3). The next plan counts transfers after the gate block. INV-DS-07 reads "at every prefix of `hpm`'s own steps, against the history observed at each gate". | DD-27, §5.4.2 step 4, §6.2, §7.3 step 4; flow delta; SPEC-02 `FLOW-007`, SPEC-05, SPEC-12, SPEC-13, ADR-028, ADR-029 §5, proposal, IMPLEMENTATION_PLAN §7 |
| R5.2-04 | **P1-4.** A pool pin that fails after planning could still pass the gate of a create or a standalone `update "allocation"`, because only a `followed_by` group re-read its pins. The gate of an executable that creates a resource or writes an attribute, as well as of every executable of a `followed_by` group, now re-reads at `G` the code pins those attributes depend on (a named pool's and its implementation's, at the same block); a mismatch fails the gate (`E8102`). | §7.3 step 4, §9.4 "Pool keys"; flow delta; SPEC-05, SPEC-13; example 04; task 55.1 |
| R5.2-05 | **P2-1.** The window search assumed at most one block per second, and `resolve_block_by_timestamp` returns its low bound when that block's timestamp equals the target, which is not the latest such block when several blocks share a second (Arbitrum). The window start now has its own search: widen a low bound from `n − min(n, period_secs)` toward block 0 until its timestamp is at or before the cutoff `t ⊖ period_secs`, then binary-search the first block strictly after the cutoff; the window starts at block 0 when block 0 is already after it; a failed header read leaves the total absent (`E6001`); the gate uses the same search. Erratum for task 19.1 (PR-19 has not started): the helper keeps searching past an equal low bound, so it returns the latest block at or before the target, as its documentation states. | §5.2; erpc delta; tasks 19.1, 46.2 |
| R5.2-06 | **P2-2.** A harvest the Safe preview blocks (loop (c): a binding or simulation failure, or `E6112`) still counted toward `n_due`. Preview removals now enter `blocked_harvests` with their codes, as loop (d)'s do; their projected proceeds are discarded, and step 7 re-tests the remaining candidates at the smaller `n_due`. *(Review.)* A survivor the re-test drops kept its projection, and loop (d) reused the remaining harvests' projections, so a bucket could spend the proceeds of a claim the batch does not make, funded from other balance. `evaluate_policies` now uses a projected `Proceed` only for a source whose harvest is due in that call and discards every other projection. | §5.3.7, §5.4.2 "Due set" and `projected`, DD-32; flow delta; SPEC-12 §2.4; tasks 45.3, 46.3, 46.5 |
| R5.2-07 | **P2-3.** §5.4.2 opens a round on a Spendable `Harvest` earmark, while the flow delta, SPEC-12 and ADR-028 said "unspent", which an `Unsettled` earmark also is. All now say Spendable: a harvest earmark whose receipt is not yet `settle_confirmations` deep opens no round. *(Review.)* DD-39 now says Spendable Harvest earmarks form buckets in every plan. | DD-39, §4.2 (`RoundOpener`); flow delta; SPEC-12, ADR-028; task 45.2 |
| R5.2-08 | **P2-4.** The PR-10 erratum clone-checked every named row against `cl_pool_impl`, but the A.7 fallback may publish a row with a pin for another implementation. Task 10.3 checks each row published by name as a clone of the implementation A.7 gives for that row (`cl_pool_impl` unless the row names another) and TWAP-checks every row. | errata (PR-10), §9.4 "Pool keys", Appendix A.7; SPEC-05; task 10.3 |
| R5.2-09 | **P2-5.** Lot lineage overstated chronological relief. As PR-09 documents it at `7d458aa`: (acquisition time, sequence) is a position's queue order under every cost-basis method; `Fifo` and `WeightedAverage` take units from its front, `SpecificId` relieves the lot the caller names wherever it sits, and every method keeps the acquisition metadata. | §5.7 A2; position-accounting delta; task 9.3 |
| R5.2-R1 | **Not taken:** re-routing the plan without a rejected payout (P1-2) | Re-routing changes the floors of merged trades and so the amounts of payouts already admitted, which needs a fixed point; dropping only the rejected bucket's own `Swap` intents leaves every other answer as routed, and simulation (step 15) checks every remaining floor. |
| R5.2-R2 | **Not taken:** closing the gap between the gate block and inclusion (P1-3) | The guard would need a new check that reads the window on chain (a new deployment, DD-19), and an EOA transfer has no such check at all; the review's resolution scopes the guarantee instead. |

**Errata for PRs in flight.** Wave 1 started from revision 4. Each PR below takes its erratum in one follow-up commit before it merges (the revision 4 rule); a PR that has not started reads this revision.

| PR | Erratum |
|---|---|
| PR-12 (task 12.4) | The `DiagCode` summaries of `E3107`, `E5023`, `E5032`, `E5038` and `W6114`, and *(rev 5.1)* `E5034` and `E5036`, read as §3.7, and so do the variant doc comments that repeat the old text (*(rev 5.1)*; `diag.rs` at `72e6876`: `E3107`, `E5023`, `E5032`, `E5034`, `E5036`, `E5038`, `W6114`), and two variants are added, both `since_schema` V2, in number order in `DiagCode` and `DiagCode::ALL`: `W5048` ("Compound policy has no sources; it harvests nothing.", a warning) between `E5047` and PR-12's `E5049`, and *(rev 5.1)* `E5050` ("A desired-state strategy must declare exactly one risk mandate.", an error) after `E5049`. Each gets its arm in the code-string, summary, `category()` ("Risk Mandate & Policy"; the match is exhaustive, so a missing arm does not compile) and `since_schema` matches, and `W5048` its arm in the warning-severity match. The registry tests that hard-code revision 4 text change with them: `diag_spec12_reserved_codes_keep_their_meaning` asserts the revision 5 `E5023` summary, `diag_warnings_of_schema_v2` lists `["W5048", "W6109", "W6110", "W6111", "W6114"]`, and `diag_schema_v2_codes_are_appended_once` (the schema 2.0.0 codes in §3.7's table order) and `diag_design_codes_deserialise_with_their_summaries` pass against this §3.7. *(Rev 5.1.)* Those two tests read §3.7 from the `design.md` in PR-12's own tree, which is revision 4 plus `E5049`, so this follow-up commit lands after PR #17 merges, with PR-12 rebased onto it. No other variant is added, removed or reordered; `diagnostics.json` and the generated diagnostics page are regenerated. §4.1 describes PR-12's account and mandate types as built (R5.1-09), so tasks 12.2 and 12.3 take no erratum. |
| PR-13 (tasks 13.1, 13.3) | `CompiledPolicy.sources` replaces `scope`: same type (`Vec<ResourceAddress>`, instances expanded, ascending) and same place in `write_canonical`, so the `DesiredState::digest` golden does not change; `Destination::Source` documents "the source that earned the proceed". `ReleaseReason` names the source it releases: `enum ReleaseReason { PolicyRemoved, SourceRemoved { source: ResourceAddress } }`, no longer `Copy`; `StateOp::ReleaseEarmarks { policy, reason }` keeps its fields. `PolicyRemoved` releases every unspent earmark of the policy; `SourceRemoved { source }` releases exactly the unspent earmarks of that policy whose `EarmarkRecord.source` is `source` (the source removed, or no longer attaching the policy). The serde round-trip tests cover both arms; no golden changes, because no PR-13 digest covers a `StateOp`. |
| PR-14 (tasks 14.1, 14.3) | `BlockKind::Compound` replaces `BlockKind::Scope`: zero labels (`E1209`), resolved only under `position`; `trigger` and `distribute` resolve under both `policy` and `compound`. In a schema-2.0.0 file a `compound` block anywhere else (at the top level, inside `policy` or inside any other block) is `E1001`. In a schema-1.x file the v1 compiler refuses a `compound` block nested in any `position`, at any depth and in template bodies too, with `E1203`; it never ignores it, as it ignores other unknown blocks nested in a v1 `position` today. PR-14 adds no `E1212`: the skeleton's single `E1212` already refuses every schema-2.0.0 strategy, and task 17.2 reserves `policy` and `compound` blocks one by one until PR-44 (§13.3 rule 2). Schema tables: `COMPOUND_ATTRS = ["policy", "version", "risk_mandate"]` replaces `SCOPE_ATTRS`; the `scope` row of `BLOCK_SCHEMAS` becomes `compound` ("Nested in a schema 2.0.0 `position`: attaches a compound policy by reference or declares one inline."); the `policy` summary drops "harvests scoped positions" ("…: a compound policy that positions attach with a `compound` block."); the `trigger` and `distribute` summaries say "of a `policy` or `compound` block"; the label table holds `(Compound, Zero)`; `hcl.schema.json` and the generated HCL reference are regenerated (`G-DOCS`). |
| PR-10 (task 10.3) | Example 04 names its pools, so the TWAP check stops parsing its `{ pool = "0x…"` lines (it would now find none): it runs `observe([1800, 0])` on every pool of Appendix A.7, held as `src/pins.rs` rows, plus the fixture pools. *(Rev 5.2, P2-4.)* Each row A.7 publishes by name is also checked live as an EIP-1167 clone of the implementation A.7 gives for that row (`cl_pool_impl`, A.2, unless the row names another under the fallback); a row marked *raw address* is TWAP-checked only. *(Rev 5.1.)* A.7 lists every pool example 04 allocates to, published by name or not: the fallback marks a row instead of removing it, so the TWAP list does not shrink when a pool loses its name. A pool that is not a CL clone is recorded in §14 and handled by the A.7 fallback. |
| PR-21 (tasks 21.1, 21.2) | *(Rev 5.1 review; PR-21 started from revision 4, and R5-15 and R5.1-01 both land on it.)* `diff/attr.rs`: an attribute observed `Unavailable` blocks, besides its own transitions, every action of the resource whose `followed_by` (`ResourceSpec.followed_by`) names it, with the same code, `E6001`; the resource's other attributes are diffed as before. Tests: a term drift beside an unavailable allocation is `Blocked(E6001)`, and so is a quantity increase whose `followed_by` names an unavailable attribute. The three `CodePin` arms (`present` `Unavailable(CodePin)` → `E6101` in the lifecycle table, an attribute's `CodePin` → `E6101` for its update and its `followed_by` actions, a `Create` with a desired attribute `Unavailable(CodePin)` → `E6101`) need `UnavailableReason::CodePin`, which task 18.1 adds, so 18.1 writes them; until then a failed pin is `E6001`, which blocks the same actions. The harvest rule PR-21 documents on `DiffSet` (every blocked entry of a position except `E6103` blocks its harvest) is the design's (§5.4.1 "Harvests"), so the doc stays. |
| PR-05 | None. Its mask step still masks example 04's holder and stake ids (its address grep now finds only the holder and USDC, and it tolerates no match); the pool addresses are public in Appendix A.7 and, from PR-52, in the contracts manifest, so they need no mask. Under O2 the CI fork job skips anyway. |
| PR-07, PR-11 | None. The pool pins land with the `aero.stake` provider in PR-52, which owns the contracts manifest in DS-4b. |
| PR-02, PR-03, PR-04, PR-06, PR-08, PR-09, PR-35, PR-36; *(rev 5.1)* PR-15, PR-20, PR-23, PR-24 | None. PR-13 and PR-14 take only their rows above: revision 5.1 changes no type or table they built (the surplus split, `blocked_harvests` and the `mandate()` result live in crates no Wave 1 PR has started). PR-24's gate (`hpm-exec`) is unchanged; the cap re-read at the gate is `hpm-runtime`'s (task 46.2). *(Rev 5.2.)* Revision 5.2 adds no erratum to any PR in flight except PR-10's row above: it changes no type PR-13 built (`TransferIntent` keeps its fields; `route_fill` sets the amount), the pin re-check at the gate is `hpm-runtime`'s (task 55.1), the window search is `hpm-runtime`'s (task 46.2), the `resolve_block_by_timestamp` erratum goes to task 19.1, whose PR has not started, and PR-09's `7d458aa` already states the queue rule R5.2-09 folds in. |

---

## 2. Architecture

### 2.1 Pipeline and ownership

| # | Step | Crate | Entry point (§5) | Output |
|---|---|---|---|---|
| 1 | Compile | `hpm-hcl` | `compile_any` → `CompiledFile::V2(CompiledStrategy)` | `DesiredState`, `ProviderLibrary`, the plan mandate (DD-50) |
| 2 | Load records | `hpm-runtime::state` | `StateStore::snapshot` | `StateSnapshot` |
| 3 | Pin headers | `hpm-runtime::observe` | `pin_headers` | `BTreeMap<Chain, BlockRef>` |
| 4 | Observe | `hpm-hcl::observe` (plan) + `hpm-runtime::observe` (I/O) | `HpmRuntime::observe` drives `ObservationSession` | `ObservedState` |
| 5 | Inventory | `hpm-runtime::inventory` | `compute_inventory` | `Inventory` |
| 6 | Diff | `hpm-flow::diff` | `diff` | `DiffSet` (transition requests, blocked, state-only ops) |
| 7 | Policy | `hpm-flow::policy` + `hpm-kernel::policy_math` | `evaluate_policies` | due `TransitionRequest`s, `Bucket`s |
| 7a | Preview (atomic holder, loop (c)) | `hpm-hcl::bind` + `hpm-sim` | due harvests bound and simulated at the pinned block, then step 7 once more with the frozen preview eligibility and results | `Proceed`s as `BucketInput::Projected` (DD-32) |
| 7b | Pair splits | `hpm-runtime::plan_v2` + `hpm-protocols` math | `pair_splits` | `PairSplit` per pair request (DD-21) |
| 8 | Resolve | `hpm-hcl::resolve` | `TransitionResolver` (sans-IO quotes) | `ResolvedTransition`s |
| 9 | Generate | `hpm-flow::intent` | `build_intents`, `IntentSet::to_arena` | `RoundDraft`, `FlowDagArena` |
| 10 | Net | `hpm-flow` | `FlowPlanner::prepare_v2` (passes 1, 2, residual) | `PreparedRound`, `RouteQuery`s |
| 11 | Route | `hpm-runtime::route_bridge` + `hpm-routing` | `build_route_request` → `ConvexRouter::route_v2` → `to_route_answers`, on `snapshot_at(header)` | `RouteAnswers` |
| 12 | Optimise | `hpm-flow` | `FlowPlanner::finish_v2` (`route_fill`, which admits recipient payouts at their exact amounts, then runs passes 3 to 5) | `FinishedRound` with a finalized `IntentSet` and its `RoundPlan` |
| 13 | Bind | `hpm-hcl::bind` | `CallBinder` (sans-IO quotes, using both outputs of step 12) | `BoundRound`: calls, swap batches and bound leg evidence |
| 14 | Lower | `hpm-lowering::v2` | `lower_round` | `LoweredRound` (EOA executables or one Safe executable) |
| 15 | Simulate | `hpm-sim` | `simulate_sequence` / `simulate_safe_batch` | per-step outcomes, certificates, gas, proceeds |
| 16 | Propose | `hpm-runtime::plan_v2`, CLI | `plan_desired` → `PlanArtifact` | artefact, rendered plan |
| 17 | Apply | `hpm-runtime::apply` + `hpm-exec` | `apply_run` | receipts, records |
| 18 | Record | `hpm-runtime::state`, `receipts` | `StateStore::settle` | bindings, earmarks |

### 2.2 Dependency rules (unchanged graph, new edges only where listed)

- `hpm-kernel` ← `hpm-domain` ← {`hpm-registry`, `hpm-execution-ir`, `hpm-rpc`, `hpm-pool-state`}.
- `hpm-hcl` → `hpm-domain`, `hpm-execution-ir`, `hpm-kernel`, `hpm-registry`. **No I/O, no `tokio`.**
- `hpm-flow` → `hpm-domain`, `hpm-execution-ir`, `hpm-kernel`. **Never `hpm-hcl`, `hpm-routing` or `hpm-runtime`.**
- `hpm-lowering` → `hpm-domain`, `hpm-execution-ir`, `hpm-registry`. **Never `hpm-hcl`.** It consumes `BoundCall` and `SwapBatchSpec` data.
- `hpm-sim` and `hpm-exec` consume `model` types from `hpm-execution-ir`. `hpm-sim` never depends on `hpm-runtime` (the reverse edge exists, `crates/hpm-runtime/Cargo.toml:26`); logic both need sits below them in `hpm-execution-ir` (the receipt log decoder, §5.3.5, and the guard ABI and bytecode, §5.8, §11.5).
- `hpm-execution-ir` gains `alloy-json-abi` (task 13.1, for `YieldRule.event`), `alloy-dyn-abi` (task 40.2, for `model::receipt_decode`) and `serde_json` (dev). `hpm-runtime` gains `redb`, `serde`, `serde_json`, `alloy-dyn-abi`, `alloy-json-abi`, `alloy-rpc-types-eth`, and `hpm-protocols` (for CLMM and TWAP math). No other edge is added.
- Protocol names appear only in `protocols/**/*.hcl`, `contracts/manifest.{toml,json}`, ABIs and tests. New Rust code must not match on protocol names or protocol-specific selectors (ADR-025). The pre-existing protocol-named code (`ProtocolId`, Aave selectors in `hpm-lowering/src/lib.rs:435-526`, `ProtocolHealthProbe`, `canonical_risk_market`, the lending-oracle pricing in `hpm-indexer/src/history.rs:527-548`, the protocol-named `PoolKindTag` variants in `hpm-pool-state/src/ids.rs:294`) is left for DS-5/DS-6 and must not be extended.
- **Standards are not protocols** (ADR-028 carve-out): core code may name and encode ERC-20, ERC-721, ERC-4626, EIP-1167, EIP-1967, EIP-7702, Multicall3, Safe v1.4.1 (`AccountStack::Safe`, its storage slots and `SafeTx`) and Base's B20 precompile class, because each is a chain-wide standard with many implementers.
- **Pool kinds are opaque to new code.** A swap leg carries the pool's `PoolKindSlug` (the text form of `PoolKindTag`, converted only in `hpm-pool-state::ids`), and a venue's commands name the slugs they serve in HCL; lowering and the routing bridge compare slugs as data and never match on a variant.

### 2.3 Schema dispatch

`hpm-hcl::compile_any` reads `workspace.schema_version` first. `"2.0.0"` selects the v2 pass list (`hpm-hcl/src/v2/mod.rs`); any `1.x` selects today's compiler unchanged. A v2 block (`account`, `recipient`, `policy`, `position` with `type`) in a v1 file, or a v1-only construct in a v2 file, is `E1203`. The CLI and API dispatch on `CompiledFile`.

---
## 3. HCL grammar v2

Notation: `"x"` is a keyword or literal, `Label` is a quoted string label, `[ ]` optional, `{ }` zero or more, `|` alternative. `Expr` is an HCL expression evaluated by the stage-0 evaluator (strategies) or the recipe evaluator (providers). Every block validates its nested blocks: an unknown nested block is `E1001` (today it is silently ignored inside `position` and `read`).

### 3.1 Parser and AST changes (`hpm-hcl/src/{ast,parser,schema}.rs`)

- New `BlockKind`s: `Account`, `Recipient`, `Policy`, `Compound`, `Trigger`, `Distribute`, `OutflowCap`, `Resource`, `Schema`, `Observe`, `ReadV2` (provider read), `State`, `Drift`, `Import`, `Refuse`, `Transition` (provider `action`), `Call` (provider call, distinct from `Action(Call)`), `Bound`, `Precondition`, `Gate`, `Vars`, `Quote`, `YieldsDiscovered`, `Binds`, `Verify`, `Settle`, `Interface`, `Deployment`, `Object`, `Venue`, `Command`, `Valuation`, `Estimate`. Block kinds are resolved by context (file kind and parent), not by name alone: `call` inside a provider `action` is `BlockKind::Call`; at the top of a v1 strategy it stays `Action(Call)`. `compound` exists only inside a schema-2.0.0 `position` (revision 5; it replaces revision 4's `Scope`; elsewhere in a schema-2.0.0 file it is `E1001`, and the schema-1.x compiler refuses it inside any `position` with `E1203` instead of ignoring it), and `trigger` and `distribute` resolve under both `policy` and `compound`. There are three file kinds: a strategy, a v1 module (`protocol.hcl`, unchanged until DS-6) and a provider file (`provider.hcl`, manifest `kind = "provider"`, DD-33). A provider file holds only `protocol`, `contract`, `interface`, `deployment`, `object`, `resource` and `venue` blocks; `template`, `use` and `module` in a provider file are `E1211`.
- Two-label blocks are accepted for `policy "<kind>" "<name>"`, `action "update" "<attr>"` and `object "<kind>" "<name>"`; `compound` takes no label; the label count per block kind is a table in `schema.rs` (`E1209` on mismatch).
- `Index` traversal (`x["k"]`, `x[0]`) is evaluated (lifts `E3004` at `eval.rs:1085` for both evaluators). Splat stays unsupported (`E3004`).
- `parser.rs:889`: a function call with more than one namespace segment is `E1210` instead of being truncated.
- `DiagCode` gains the codes of §3.7; `BLOCK_SCHEMAS` gains the v2 blocks (feeds `xtask docs`).

### 3.2 Strategy grammar (schema 2.0.0)

```ebnf
StrategyV2   ::= { Workspace | Account | Module | Asset | RiskMandate | Recipient | Locals | Position | Policy }

Workspace    ::= "workspace" Label "{"
                   "schema_version" "=" "\"2.0.0\""
                   "base_currency"  "=" AssetRef
                   "account"        "=" AccountRef
                 "}"

Account      ::= "account" Label "{"
                   "kind"    "=" ( "\"eoa\"" | "\"safe\"" )
                   "address" "=" AddressLit
                   [ "submitter"   "=" AccountRef ]          (* required iff kind = "safe"; must name a kind = "eoa" account *)
                   [ "chains"      "=" "[" ChainSlug { "," ChainSlug } "]" ]
                   [ "gas_reserve" "=" DecimalString ]       (* native units, e.g. "0.005"; default per chain, §5.3.3 *)
                   [ "reserves"    "=" "[" ReserveObj { "," ReserveObj } "]" ]
                 "}"
ReserveObj   ::= "{" "asset" "=" AssetRef "," "amount" "=" DecimalString "}"

Recipient    ::= "recipient" Label "{" "chain" "=" ChainSlug  "address" "=" AddressLit "}"

Module       ::= (* unchanged: source, version, sha256; version is now compared with the manifest, E2106 *)
Asset        ::= (* unchanged *)
Locals       ::= (* unchanged; constants, for-comprehensions, module object references *)

RiskMandate  ::= "risk_mandate" Label "{"
                   (* unchanged attributes: chains, protocols, max_slippage_bps, max_drain_bps, mode, borrow,
                      allow_metamorphic, health { … } *)
                   [ "recipients"              "=" "[" [ RecipientRef { "," RecipientRef } ] "]" ]   (* default [] *)
                   [ "max_price_deviation_bps" "=" BpsExpr ]       (* default = max_slippage_bps *)
                   [ "twap_window_secs"        "=" Int ]           (* default 1800 *)
                   { OutflowCap }
                 "}"                                                (* allow_raw_calldata is E1202 in v2; exactly one per strategy, E5050 *)
OutflowCap   ::= "outflow_cap" "{" "recipient" "=" RecipientRef  "asset" "=" AssetRef
                                   "amount" "=" QuantityExpr  "period_secs" "=" Int "}"
                                                                    (* an ERC-20 asset (native: E1212); one per (recipient, asset),
                                                                       E2001; period_secs >= 1, E5049 *)

Position     ::= "position" Label "{"
                   "type"  "=" ResourceTypeRef                     (* <module alias>.<resource> *)
                   "chain" "=" ChainSlug
                   [ "account"  "=" AccountRef ]                    (* default: workspace.account *)
                   [ "for_each" "=" Expr ]                          (* object (map) or list of strings *)
                   [ "initial"  "=" "{" "asset" "=" AssetRef "," "amount" "=" DecimalString "}" ]
                   { AttrName "=" Expr }                            (* attributes of the resource schema *)
                   [ Compound ]                                     (* how the position's proceeds are handled; at most one, E5038 *)
                 "}"
Compound     ::= "compound" "{"
                   ( "policy" "=" PolicyRef                         (* reference form: a policy shared by any number of positions *)
                   | [ "version" "=" SemVerString ] PolicyBody )    (* inline form: this block's own policy; version default "1.0.0" *)
                 "}"                                                (* reference form iff "policy" is set; both or neither is E5038 *)

Policy       ::= "policy" "\"compound\"" Label "{"                 (* Label is an identifier, [A-Za-z_][A-Za-z0-9_]*, E2002; unique across policy kinds, E2001 *)
                   "version" "=" SemVerString
                   PolicyBody                                       (* lists no sources: positions attach it *)
                 "}"
PolicyBody   ::= "risk_mandate" "=" MandateRef  Trigger  { Distribute }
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

ResourceTypeRef ::= Ident "." Ident                       (* aero.stake *)
ObjectRef       ::= Ident "." Ident "." Ident             (* makina.machine.ynvdac, aero.pool.usdc_nvdac *)
PositionRef     ::= "position" "." Ident [ "[" StringLit "]" ]
PositionSetRef  ::= "position" "." Ident                  (* a position with for_each, as a value *)
PolicyRef       ::= "policy" "." Ident                    (* policy.revenue *)
WeightsLit      ::= "[" WeightEntry { "," WeightEntry } "]"
WeightEntry     ::= "{" Ident "=" ( ObjectRef | AddressLit ) "," "share" "=" BpsExpr "}"
                                                          (* the key field is the schema's key; ObjectRef only if the schema
                                                             declares object_kind (DD-04, DD-49). WeightsLit is the shape of the
                                                             evaluated value: a local, each.value or for expression that
                                                             evaluates to it is accepted, object references included *)
```

**Semantics.**

- `workspace.account` is the default holder of every position. `owner`, `default_backend` and `async_strategy` are `E1202`.
- `account`: `kind = "eoa"` is a holder that is also operator and submitter. `kind = "safe"` is a Safe holder whose owners operate it and whose transactions `submitter` sends; owners, threshold, guard, modules, singleton and nonce are observed at the pinned block and committed in the approval, never declared. `chains` restricts the account (default: every chain a position names). `reserves` and `gas_reserve` feed the inventory (§5.3.3). `address` is accepted lowercase (new in schema 2.0.0; schema 1.x rejects it) or EIP-55; a wrong mixed-case checksum is `E3013` with the existing machine-applicable fix-it. An account whose observed code is an EIP-7702 delegation to an unpinned delegate is refused at plan time (`E7107`, DD-37).
- **One holder per strategy** (DD-41): every position resolves to the same account (`E1208` otherwise); a Safe holder's positions all sit on one chain (`E2109`). A Safe's `submitter` account holds no position.
- **One risk mandate per strategy** (DD-50): a strategy declares exactly one `risk_mandate` block (`E5050` for none or a second, with a related span at each block), the *plan mandate*. Every policy, named or inline, names it (any other label is `E2002`), and routing, lowering, simulation, recipient admission, the outflow-cap check and every gate take it.
- `recipient` names an external address. It is only usable as a `distribute` destination, only if listed in the policy's mandate `recipients` (`E5031`), and only through a leg whose `as` asset the mandate caps for it (`E5035`, below). Its `address` must be EIP-55 checksummed; a lowercase or wrong-case address is `E3013` (DD-44).
- `outflow_cap` (DD-27, as `MandateV2::new` checks it): at most one cap per recipient and asset, whatever the period (`E2001`); `period_secs` at least 1 (`E5049`); the asset on the recipient's chain (`E3020`); two recipient names for one (chain, address) in a mandate are `E2001`, because outflows are counted per address. A cap on a native asset is `E1212`: no ERC-20 `Transfer` log records a native payment, and no pinned native-transfer history is specified, so native payouts are reserved.
- `position`:
  - `type` resolves through the module alias map to a provider `resource` (`E2100`). `chain` must be in the resource's `chains` (`E2107`) and in the account's `chains` (`E2109`).
  - The allowed attributes are exactly the resource schema's (`E1205` unknown, `E1206` missing required). Each value is type-checked against its `AttrSpec` and stored as an `AttrValue`.
  - `initial` funds creation only; it is accepted only if the resource's schema declares `initial` (`E1207`). Its asset must be on the position's chain.
  - `for_each` expands the block into instances `position.<name>["<key>"]`. A map's keys are the instance keys and its values are `each.value`; a list of strings gives `each.key = each.value = <string>`. Keys must be unique, 1 to 64 characters of `[A-Za-z0-9_-]` (an empty key names nothing), and at most 256 instances (`E2103`). `position.<name>` without an index is a set reference, usable in `distribute.to`. `each` is in scope in every attribute except inside `compound`.
  - A `weights` value is a list of `{ <key> = …, share = bps(n) }` objects whose key field the schema names (DD-04). If the schema declares `object_kind`, a key may be an object of that kind exported by the resource's own module (`aero.pool.usdc_nvdac`; `E2101` if there is none, whose message names the published pool of the reversed pair if there is one; `E3107` for an object of another kind or module, as for an `object` attribute given one), which stands for the object's `address` (DD-49); any key may be an address literal instead (lowercase or EIP-55; a wrong mixed-case checksum is `E3013`). Keys compare as addresses, so a named pool and the same pool by address are one key (`E5042`).
  - `compound` (DD-48) attaches a compound policy to the position, which becomes a **source** of that policy: a position whose proceeds the policy handles. A block is in the reference form exactly when it sets `policy`, and in the inline form otherwise. The reference form `compound { policy = policy.<label> }` names a `policy` block (`E2002` if none; `E5038` if it names a policy of another kind); any number of positions and `for_each` instances may reference one policy. The inline form holds the policy body itself (`risk_mandate` and `trigger`, `E1003` if either is missing; `distribute`; and `version`, default `"1.0.0"`) and compiles to a policy named `position.<name>.compound` (the block's address without an instance key) whose sources are this block's positions; policy labels are identifiers (`E2002`), so an inline name never collides with a label. A block that sets `policy` and any of `version`, `risk_mandate`, `trigger` or `distribute` (both forms), a block that sets none of them (neither), a `policy` value that is not a `policy.<label>` reference, and a second `compound` block in one position are `E5038`. Scope resolution runs first: `each` inside a `compound` block is `E2002` (not in scope there, because one block gives one policy for all instances), checked before the form. On a `for_each` block, `compound` attaches every instance, and the inline form gives one policy for all of them. Moving a source between the inline and the reference form changes its policy's name, so its earmarks still unspent at that plan are released to free inventory (`W6114`, §5.4.2).
- `policy "compound"`:
  - It lists no sources (its legs may still name positions as destinations). Its sources are the positions whose `compound` block references it, instances expanded; a policy that no position references compiles with the warning `W5048` and does nothing (its leftover earmarks are released, §5.4.2). Policy labels are unique across policy kinds (`E2001`), so `policy.<label>` names one policy of any kind.
  - Checked per source, at that source's `compound` block, for both forms: the resource declares a `harvest` action (`E5032`); the position's chain and its module's protocol lie inside the policy mandate's chains and protocols (`E5023`, with a related span at the policy's `risk_mandate`); the `"source"` capabilities below (`E5033`); every destination other than `"source"` lies on the source's chain (`E5033`); and `as` is an asset on the source's chain (`E5036`). A policy with a leg to a position, a set, a recipient or with `as` can therefore be shared only by sources on one chain.
  - No `distribute` block means one leg `{ share = bps(10000), to = "source" }`.
  - Leg shares are `> 0` and sum to exactly `10000` (`E5030`). Destinations are distinct across legs (`E5037`).
  - `to = "source"`, or `unmatched = "source"` on a by-origin leg: each proceed goes back to the source that earned it; every source must declare `increase` and `absorbs` (`E5033`). Unmatched revenue returned this way forms a per-source bucket even when no leg is `"source"` (§5.4.2).
  - `to = position.x` or a set: each destination must declare `increase` and `absorbs` and lie on every source's chain (`E5033`). For a set, `weights` defaults to `"equal"`. `"by_origin"` requires a set whose members each absorb one asset (`E5034`): a member whose resource absorbs a pair (`funding = clmm_pair`, such as `aero.cl_position`) is refused, because by-origin matching compares one absorbed asset with an origin's tokens (revision 5.1). Explicit weights must name members of the set (`E5044`) and sum to `10000` (`E5040`).
  - `to = recipient.r`: an exact transfer of the leg's bucket after converting it to `as`; the recipient's `chain` must be every source's chain (`E5033`). The leg must declare `as` (`E5036`), an ERC-20 asset for which the plan mandate has an `outflow_cap` of that recipient (`E5035`; a native `as` is `E1212`, as a native cap, DD-27). Every recipient bucket is therefore one capped asset, and a proceed in another asset, the native one included (WETH fees arrive as ETH, §9.4), is wrapped and converted before it is paid (revision 5.1 review: without this, a leg without `as` compiled and its uncapped buckets carried every round, so those earmarks never left).
  - `to = "hold"`: requires `as` (`E5036`); the bucket is converted to `as` and released from the earmark into free inventory.
  - `as` must be on the chain of every source (`E5036`).
  - `min` is the minimum bucket value (in its asset or in base currency if a `units()` of the base currency) below which the bucket carries over; default is the economic minimum from the fee-drag rule (§5.6).
  - `version` is a SemVer string (`E5038`); a `policy` block without `version`, `risk_mandate` or `trigger` is `E1003`.
  - A destination may also be a source, of this policy or another: `E5037` compares destinations as written, so `"source"` and `position.stake_nvda` are distinct even when `stake_nvda` is a source; increases of one resource in one round add up into `coupled_increase`; and proceeds a destination's own action pays out (the emissions a staked `cl_position` increase withdraws, §6.2) become earmarks of the policy that destination attaches, with it as their source, or free inventory if it attaches none.
  - Sharing a policy shares its legs, mandate and trigger. The harvest decision, the last-harvest time and the `"source"` buckets are per source (§5.4.2); the other leg buckets (position, set, recipient, `hold`) and the by-origin `pro_rata` weights pool the earmarks of every source in the opened round, so a source whose revenue matches no set member is spread by the other sources' matched value, where an inline copy of the same body would carry it (`W6111`). The due harvests of every source of every policy on one chain are planned in the same rounds.

**Example 01, rewritten (DS-1 target).**

```hcl
workspace "aave_usdc_supply" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.holder
}

account "holder" {
  kind    = "eoa"
  address = "0x1111111111111111111111111111111111111111"
}

module "aave_v3" {
  source  = "protocols/aave_v3/provider.hcl"
  version = "2.0.0"
  sha256  = "sha256:…"
}

asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
  symbol   = "USDC"
}

risk_mandate "guard" {
  chains           = ["base"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(50)
  max_drain_bps    = bps(50)
}

position "usdc_supply" {
  type   = aave_v3.supply
  chain  = "base"
  asset  = asset.usdc
  amount = units("25000", asset.usdc)
}
```

Example 01 attaches no policy: an Aave supply has no `harvest`, so a `compound` block on it would be `E5032`.

**Example 02, rewritten (DS-4 target): the inline form.** A one-off position carries its own policy.

```hcl
position "usdc_usdt_cl" {
  type  = aero.cl_position
  chain = "base"
  # pool, range, staked and initial as in IMPLEMENTATION_PLAN §3.1

  compound {                             # inline: compiles to the policy "position.usdc_usdt_cl.compound"
    risk_mandate = risk_mandate.guard
    trigger { mode = "threshold_optimal" }
  }                                      # no distribute block: every proceed compounds into this position
}
```

Moving this body into a named `policy` later changes the policy's name, so the earmarks still unspent at that plan are released to free inventory (`W6114`); compounding resumes from the next harvest.

**Example 04 (DS-4b target): the reference form and named pools.** Three stakes share one policy; each is a source of it.

```hcl
policy "compound" "revenue" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard
  trigger { mode = "threshold_optimal" }

  distribute {
    share = bps(8000)
    to    = "source"                     # the stake that earned the proceed
  }
  distribute {
    share     = bps(2000)
    to        = position.mag7
    weights   = "by_origin"
    unmatched = "pro_rata"
  }
}

position "stake_stocks" {
  type  = aero.stake
  chain = "base"
  term  = "max"

  allocation = [
    { pool = aero.pool.usdc_spcxc, share = bps(2084) },
    # … four more named pools, as in example 04
  ]

  compound { policy = policy.revenue }   # stake_nvda and stake_majors reference it too
}
```

### 3.3 Provider module grammar

A provider module is a `protocols/**/provider.hcl` file (DD-33), next to the v1 `protocol.hcl` it leaves untouched. It contains `protocol` and `contract` blocks (the same manifest pins as the v1 module) and the new blocks below; it imports no other module. Strategy files containing any of these new blocks get `E1211`.

```ebnf
ProviderItem ::= Interface | Deployment | Object | Resource | Venue

Interface    ::= "interface" Label "{" "abi" "=" AbiPath [ "abi_sha256" "=" HexString ] "}"
                 (* AbiPath is relative to contracts/abis without ".json", e.g. "standards/ERC20";
                    it must be an ABI file listed in contracts/manifest.toml (E3106) *)
Deployment   ::= "deployment" Label "{" { ChainSlug "=" "contract" "." Ident } "}"
Object       ::= "object" Label(kind) Label(name) "{" { Ident "=" Expr } "}"
                 (* exported as <module alias>.<kind>.<name>; values are constants or contract refs; an object a
                    weights key may name (object_kind) has an "address" field that is a contract ref (DD-49) *)

Resource     ::= "resource" Label "{"
                   "identity" "=" ( "\"derived\"" | "\"bound\"" )
                   [ "id_type" "=" "\"uint256\"" ]                       (* required iff bound *)
                   "chains"   "=" "[" ChainSlug { "," ChainSlug } "]"
                   [ "fungible" "=" Bool ]                               (* default false; true => whole-balance rules *)
                   [ "absorbs"  "=" Expr ]                               (* asset, or list of two assets with funding = clmm_pair, a distribute leg converts into;
                                                                            evaluated per instance in the observe session (ResourceObservation.absorbs) *)
                   [ "destroy"  "=" ( "\"action\"" | "\"unmanage\"" ) ] (* default "action" if an action "destroy" exists *)
                   [ "unmanage_ends_at" "=" Expr ]                       (* end timestamp shown when the block is removed; 0 = none *)
                   [ "funding" "=" FundingSplit ]                        (* how `initial` is split; default single *)
                   Schema  Observe  [ Import ]  { Action }  [ Valuation ]
                 "}"
FundingSplit ::= "\"single\"" | "{" "kind" "=" "\"clmm_pair\"" "," "sqrt_price" "=" Expr ","
                                    "tick_lower" "=" Expr "," "tick_upper" "=" Expr "}"

Schema       ::= "schema" "{" { AttrName "=" AttrSpecObj } "}"
AttrSpecObj  ::= "{" "type" "=" AttrType "," "role" "=" ( "\"identity\"" | "\"target\"" | "\"policy\"" )
                     [ "," "required" "=" Bool ]          (* default true *)
                     [ "," "of" "=" "\"" AttrName "\"" ]  (* quantity: the asset attribute it is denominated in *)
                     [ "," "unit" "=" ( "\"asset\"" | "\"shares\"" | "\"liquidity\"" ) ]
                     [ "," "accrual" "=" ( "\"up\"" | "\"none\"" ) ]      (* quantity; default none *)
                     [ "," "tolerance_bps" "=" Int ]      (* quantity and weights *)
                     [ "," "min_change" "=" DecimalString ]
                     [ "," "key" "=" "\"" Ident "\"" "," "key_type" "=" "\"address\"" ]   (* weights *)
                     [ "," "max_items" "=" Int ]          (* weights *)
                     [ "," "values" "=" "[" StringLit { "," StringLit } "]" ]   (* enum and term *)
                     [ "," "object_kind" "=" "\"" Ident "\"" ]                  (* object; weights: keys may name such objects *)
                 "}"
AttrType     ::= "\"asset\"" | "\"address\"" | "\"quantity\"" | "\"weights\"" | "\"flag\""
               | "\"enum\"" | "\"term\"" | "\"object\"" | "\"tick_range\"" | "\"pool_key\"" | "\"initial\""

Observe      ::= "observe" "{" { Read | Vars } [ Discover ] "present" "=" Expr  State  { Drift } "}"
                 (* observe-level vars may use reads and earlier vars only; actions see them as vars.<name> *)
Discover     ::= "discover" "{" "ids" "=" Expr "}"
                 (* list<uint>: ids the holder owns or has staked that match this resource's identity attributes;
                    must not use self.id; required iff identity = "bound" and an action "create" exists (E2111, DD-40) *)
Read         ::= "read" Label "{"
                   ( "call" "=" NsCall | "owned_ids" "=" ContractRef )
                   (* owned_ids: engine ERC-721 read: a Transfer(*, self.account, id) log scan of the collection from its manifest
                      first_block, then ownerOf(id) == self.account per id; the value is list<uint>; used by `discover` *)
                   [ "target"   "=" Expr ]          (* required iff the namespace is an interface *)
                   [ "pin"      "=" PinExpr ]       (* required iff target is given (E3102) *)
                   [ "for_each" "=" Expr ]          (* map or list; result is a map keyed like the input *)
                   [ "optional" "=" Bool ]          (* a revert gives Unavailable instead of failing the resource *)
                   [ "static"   "=" Bool ]          (* allow a non-view function as eth_call (E3104) *)
                 "}"
State        ::= "state" "{" { AttrName "=" Expr } "}"        (* observed value of every target attribute *)
Drift        ::= "drift" Label(attr) "{" "due" "=" Expr [ "blocked" "=" Expr "reason" "=" Expr ] "}"
                 (* required for attributes of type term; optional override for enum *)

Import       ::= "import" "{" "owned" "=" Expr { Refuse } "}"
Refuse       ::= "refuse" Label "{" "when" "=" Expr "reason" "=" Expr "}"

Action       ::= "action" Label(kind) [ Label(attr) ] "{"
                   [ "consumes" "=" "[" FlowObj { "," FlowObj } "]" ]
                   [ "yields"   "=" "[" YieldObj { "," YieldObj } "]" ]
                   [ "approve"  "=" "[" ApproveObj { "," ApproveObj } "]" ]
                   [ "followed_by"   "=" "[" StringLit { "," StringLit } "]" ]   (* attr names of update actions *)
                   [ "completion"    "=" ( "\"immediate\"" | "\"deferred\"" ) ]
                   "reversibility" "=" ReversibilityExpr                    (* mandatory on every action; committed in the intent id (DD-46) *)
                   [ "gas_hint" "=" Int ]
                   { Vars | Quote | Call | Precondition | Gate | YieldsDiscovered | Binds | Verify | Settle | Estimate }
                 "}"
ActionKind   ::= "create" | "increase" | "decrease" | "update" | "harvest" | "destroy"
ReversibilityExpr ::= "reversible()" | "permanent()" | "locked_until(" Expr ")" | "queued_exit(" Expr ")"
                 (* Expr: a unix timestamp for locked_until, seconds for queued_exit; may branch with cond ? a : b *)
FlowObj      ::= "{" "asset" "=" Expr "," "amount" "=" Expr "}"
YieldObj     ::= "{" "asset" "=" Expr "," "amount" "=" Expr "," "class" "=" ( "\"market\"" | "\"protocol_rate\"" )
                     "," "enforced" "=" ( "\"min_out\"" | "\"exact_out\"" | "\"none\"" )
                     [ "," "rate" "=" ( "\"fixed\"" | "\"variable\"" ) ] "}"   (* default variable; fixed only for a code-fixed conversion such as aToken 1:1 (DD-42) *)
ApproveObj   ::= "{" "asset" "=" Expr "," "spender" "=" Expr "," "amount" "=" Expr
                     [ "," "standard" "=" ( "\"erc20\"" | "\"erc721\"" ) ] "}"     (* erc721: amount is the token id *)

Vars         ::= "vars"  "{" { Ident "=" Expr } "}"
Quote        ::= "quote" Label "{" "call" "=" NsCall [ "target" "=" Expr "pin" "=" PinExpr ] [ "static" "=" Bool ] "}"
Call         ::= "call" Label "{" "call" "=" NsCall [ "target" "=" Expr "pin" "=" PinExpr ] [ "value" "=" Expr ] { Bound } "}"
Bound        ::= "bound" BoundKind "{" BoundFields "by" "=" BoundBy "}"
BoundKind    ::= "\"max_spent\"" | "\"min_received\"" | "\"deadline\"" | "\"recipient\""
BoundFields  ::= "asset" "=" Expr "amount" "=" Expr       (* max_spent, min_received *)
               | "at" "=" Expr                             (* deadline *)
               | "address" "=" Expr                        (* recipient *)
BoundBy      ::= "arg(\"" ArgPath "\")" | "tx_value()" | "allowance()"
                 (* ArgPath: param name, or tuple path "params[0].recipient"; allowance(): max_spent capped by this action's exact approval *)
Precondition ::= "precondition" Label "{" [ "for_each" "=" Expr ] "holds" "=" Expr "reason" "=" Expr "}"
Gate         ::= "gate" Label "{" "not_before" "=" Expr "reason" "=" Expr "}"
YieldsDiscovered ::= "yields_discovered" Label "{"
                   "event" "=" NsEvent                          (* ns::EventName from the namespace's ABI *)
                   "emitters" "=" Expr                          (* map: emitter address -> origin key *)
                   "filter"   "=" "{" { EventField "=" Expr } "}"
                   "asset"    "=" Expr  "amount" "=" Expr       (* over log.<field>, log.emitter, log.origin *)
                   [ "origin_assets" "=" Expr ]                 (* map: origin -> list of assets; the by_origin match set; uses reads only,
                                                                   evaluated in the observe session (ResourceObservation.origin_assets) *)
                 "}"
Binds        ::= "binds" "{" "id" "=" ReceiptExpr "}"           (* ReceiptExpr: erc721_minted(<contract or deployment>) *)
Verify       ::= "verify" Label "{" [ "for_each" "=" Expr ] "call" "=" NsCall [ "target" "=" Expr "pin" "=" PinExpr ]
                                    [ "field" "=" StringLit ] ( "equals" | "at_least" ) "=" Expr "reason" "=" Expr "}"
                 (* read back after apply at a block at or after the receipt; mismatch is E7104 *)
Settle       ::= "settle" Label "{" Gate Call "}"               (* second step of a deferred action *)
Estimate     ::= "estimate" "{" "yields" "=" "[" FlowObj { "," FlowObj } "]" "}"   (* harvest only *)
Valuation    ::= "valuation" "{" "holdings" "=" "[" FlowObj { "," FlowObj } "]" "}" (* mark value inputs *)

Venue        ::= "venue" Label "{"
                   "chains"     "=" "[" ChainSlug { "," ChainSlug } "]"
                   "pool_kinds" "=" "[" PoolKindLit { "," PoolKindLit } "]"   (* PoolKindTag slugs of hpm-pool-state, e.g. "aero_cl";
                                                                                 checked by the runtime, opaque to new Rust code *)
                   "eligibility" "{" "pool_registered" "=" NsCallTemplate "}"   (* bool view over pool.<addr> *)
                   [ "twap" "{" "call" "=" NsCallTemplate "pin" "=" PinExpr "}" ]  (* tick-cumulative read over pool.address and window
                                                                                  (e.g. cl_pool::observe([window, 0])); a revert is Unavailable *)
                   [ "fee_cap_ppm" "=" NsCallTemplate ]                       (* uint over pool.address: the highest fee the pool can charge *)
                   ( BatchVenue | PerLegVenue )
                 "}"
BatchVenue   ::= "batch" "{" "target" "=" ContractOrDeploymentRef
                             "selector" "=" "\"" FnSignature "\""            (* "execute(bytes,bytes[],uint256)" *)
                             "forbidden_flags" "=" Int                       (* command byte mask, 0x80 for allow-revert *)
                             "payer" "=" "\"user\""                          (* user pays by transferFrom: exact approvals *)
                             { Command }
                           "}"
Command      ::= "command" Label "{" "id" "=" Int  "role" "=" CommandRole  [ "pool_kind" "=" PoolKindLit ]
                                     "input" "=" "\"" AbiTupleType "\"" "fields" "=" "[" FieldLit { "," FieldLit } "]" "}"
CommandRole  ::= "\"exact_in\"" | "\"balance_check\"" | "\"wrap_native\""
PerLegVenue  ::= "per_leg" "{" "target" "=" ContractOrDeploymentRef  "call" "=" NsCallTemplate
                               "bound" "min_received" "{" "by" "=" BoundBy "}"  "bound" "deadline" "{" "by" "=" BoundBy "}" "}"

NsCall       ::= Ident "::" Ident "(" [ Expr { "," Expr } ] ")"
PinExpr      ::= "clone_of(" ContractRef ")" | "attested_by(" ReadRef ")" | "precompile(\"b20\")"
               | "manifest(" ContractRef ")" | "observed()"
```

**Namespaces.** A module's `contract`, `deployment` and `interface` labels share one namespace (`E2105` on a clash). `contract::fn()` calls the pinned contract (its chain must equal the position's chain, `E2108`). `deployment::fn()` selects the contract for `self.chain` (`E2108` if missing). `interface::fn()` requires `target` and `pin` (`E3102`). Static contracts are pinned by the manifest (`manifest()` is implied). Overload resolution and the view check reuse `resolve_abi_call` (`E3006` / `E3104`).

**Pins** (checked at the pinned block by the observation executor and again in simulation):

| Pin | Rule |
|---|---|
| `manifest(c)` | address and codehash equal the manifest entry, including proxy rules (`verify_live_contract`). |
| `clone_of(c)` | the target's code is the 45-byte EIP-1167 clone of `c`'s address, and `c` passes its manifest pin; both codes are read at the same pinned block (§5.1 step 3). |
| `attested_by(read.x[k])` | the target equals the address returned by that read of a manifest-pinned contract at the same block, has non-empty code, no EIP-7702 delegation and no metamorphic pattern (E3033/E3034 scanners). Used for per-gauge reward managers, whose codehashes differ per instance. |
| `precompile("b20")` | code is exactly `0xef` and the address has the B20 prefix (`0xb2…`); the approval commits the Base upgrade active at the block. |
| `observed()` | the codehash observed at the pinned block is recorded and committed in the executable; on a Safe it becomes a guard `CodehashCheck`. Used for strategy-declared tokens. |

**Action kinds and plan variables.** Actions are a closed set. The engine supplies `plan.*` variables; using one an action kind does not get is `E4101`.

| Action | When generated | `plan.*` available |
|---|---|---|
| `create` | lifecycle Create | `amount` (from `initial`, or the target quantity), `amount0`/`amount1` (with `funding = clmm_pair`), `deadline` |
| `increase` | quantity drift up, or a policy leg into this resource | `amount` (the drift delta, or the bucket amount for a policy leg), `amount0`/`amount1` (with `funding = clmm_pair`), `deadline` |
| `decrease` | quantity drift down | `amount` (the drift delta), `deadline` |
| `update "<attr>"` | attribute drift, or `followed_by` | `coupled_increase` (sum of same-round `increase` amounts on this resource), `deadline` |
| `harvest` | compound policy due | `deadline` |
| `destroy` | block removed, provider has `destroy` | `observed` (whole balance), `deadline` |

`plan.deadline` is the plan block timestamp plus the approval validity (§7.2). `followed_by` names `update` actions the engine always appends after this action in the same round; duplicates for one resource merge into one, and a time gate on any member defers the whole group. The appended update is a dependency of the action (revision 5.1): when the update is blocked by its own inputs, an attribute it names observed `Unavailable` (a named pool's failed pin, `E6101`; else `E6001`) or one of its preconditions failing (`E6103`, such as a gauge that is not live, named pool or raw), the action itself is blocked with that code (§5.4.3), so a stake is never increased or extended while the allocation that would re-apply it cannot be written. The dependency runs one way: a blocked action does not block the update (R5.1-R4).

### 3.4 Recipe expression language

Roots (`E2110` for an unknown root or field):

| Root | Meaning | Available in |
|---|---|---|
| `self.<attr>` | desired attribute values; plus `self.account` (holder address), `self.chain`, `self.id` (bound id), `self.initial` | everywhere |
| `read.<name>` | decoded output of an observe read; tuples by component name or index, maps by `[key]` | observe (after its read), actions |
| `snapshot.timestamp`, `snapshot.number` | the pinned block | everywhere |
| `contract.<c>`, `deployment.<d>` | address of a pinned contract | everywhere |
| `each.key`, `each.value` | current element of a `for_each` | inside that block |
| `quote.<name>`, `plan.<v>` | plan-stage values | actions only (`E4100` in observe) |
| `vars.<name>` | observe-level vars (reads only) and action-level vars (may use `quote`, `plan`) | where declared; action vars are evaluated in declaration order and may use earlier vars |
| `pending.id`, `pending.included_at` | the bound id and block timestamp of the first step of a deferred action | `settle` only |
| `log.<field>`, `log.emitter`, `log.origin` | the matched event | `yields_discovered` only (`E4102`) |
| `pool.address`, `pool.family` | the candidate pool | venue `eligibility` only |

**Venue command fields** (`fields` lists them in tuple order; the lowering encoder fills them, §5.8 "Swap batches"): `pools` (`address[]` of one forward path), `token_in`, `amount_spend` (tuple `(uint8 mode, uint256 value)` with mode 0 = exact amount), `payer_is_user` (always `true`), `min_out`, `recipient` (always the holder), `asset`, `owner` (always the holder), `min_balance`, `amount`.

**Types:** `bool`, `uint` (U256), `int` (I256), `address`, `bytes`, `bytes32`, `string`, `asset`, `quantity`, `bps`, `list<T>`, `map<K,T>`, `tuple{…}` (named fields). Integers are U256 with checked arithmetic (`+ - * /`, `/` floors); a negative intermediate is a typed error, never a wrap. No floats anywhere (`E0104`).

**Coercions** (the only implicit ones): an `asset` where an `address` is expected gives its token address (a native asset is `E3101`); an `address` where an `asset` is expected means the ERC-20 at that address on `self.chain`; a `contract` or `deployment` reference gives its address on `self.chain`; a decimal string gives a `uint`; an `address` used as a map key is its checksummed text.

**Yield asset forms.** `yields_discovered.asset` must be one of four forms, which the compiler turns into receipt-rule data (anything else is `E3107`): `log.<field>`; `log.emitter` (the emitting token contract is the asset, for ERC-20 `Transfer`-based yields); `native_if(log.<field> == <map read>[log.origin], log.<field>)` (wrapped-native token booked as the native asset); `<map read>[join_key(log.origin, log.<field>)].<field>` (a token looked up from an observed table, e.g. incentive programs).

**Yields that depend on bind-stage values.** A `yields` amount that uses `quote` or `vars` is unknown before binding; it is known after binding and cannot be consumed in the same round.

**Operators:** `+ - * /`, comparisons, `&&`, `||`, `!`, `cond ? a : b`, list and map `for` comprehensions (at most 256 elements, `E2112`), index, projection.

**Builtins** (recipe; the stage-0 strategy builtins are unchanged except the three compound builtins deleted in DS-4):

| Builtin | Signature | Notes |
|---|---|---|
| `min`, `max` | `(uint, uint) -> uint` | |
| `mul_div`, `mul_div_up` | `(uint, uint, uint) -> uint` | kernel `checked_mul_div_u256` |
| `apply_bps` | `(uint, bps) -> uint` | floor |
| `sum`, `len` | `(list<uint>) -> uint`, `(list or map) -> uint` | |
| `keys`, `values`, `contains` | maps and lists | deterministic order: ascending key |
| `range` | `(uint) -> list<uint>` | at most 256 |
| `zero_address`, `bytes32_zero`, `max_uint256` | `() -> …` | |
| `bytes` | `(string hex) -> bytes` | `bytes("")` is empty |
| `merge`, `flatten`, `concat` | `(list<map>) -> map`, `(list<list>) -> list`, `(list, list) -> list` | `merge` rejects duplicate keys |
| `get` | `(map, key, default) -> value` | the default when the key is absent |
| `join_key` | `(any, any) -> string` | canonical text of both parts joined by `/` (address checksummed, uint decimal); builds fan-out keys |
| `term_weeks` | `(term, uint max_weeks) -> uint` | `max` → `max_weeks`; a number of weeks → `min(n, max_weeks)`; `permanent` → 0 |
| `sort_by` | `(list<tuple>, string field) -> list` | ascending by the field (address or uint); stable |
| `same_set` | `(list<address>, list<address>) -> bool` | equal as sets |
| `uint` | `(string) -> uint` | parses the canonical decimal text of a `for_each` key; anything else is a typed error |
| `weights_to_amounts` | `(uint total, list<tuple{key, share}>, uint max_items) -> map<address, uint>` | `split_exact_u128` + `check_exact_allocation`; a share whose floor `⌊total · wᵢ / W⌋` is zero is an error (`E5047`), checked for every entry including the last, because `split_exact_u128` gives the last entry the remainder and could lift a zero floor (`split(2, [9999, 1]) = [1, 1]`) |
| `weights_observed` | `(map<address,uint> entries, uint total, uint unassigned, map<address,uint> foreign) -> weights_state` | constructor for a `weights` attribute's observed value |
| `week_floor` | `(uint t) -> uint` | `hpm_kernel::archetype::week_floor`, week = 604800 |
| `ve_extension_weeks` | `(uint now, uint deadline, uint max_term_secs) -> uint` | largest week count valid for every inclusion time in `[now, deadline]` (DD-29) |
| `ve_end_for_weeks` | `(uint t, uint weeks) -> uint` | `week_floor(t + weeks·604800)` |
| `min_out` | `(uint) -> uint` | floor of `x·(10000 − max_slippage_bps)/10000` with the plan mandate (DD-50) |
| `max_in` | `(uint) -> uint` | ceiling of `x·(10000 + max_slippage_bps)/10000` with the plan mandate (allowance caps, DD-42) |
| `native_if` | `(bool, address) -> asset` | the chain's native asset when true, else the ERC-20 |
| `erc721_minted` | `(contract or deployment) -> uint` | `binds` only: the id of `Transfer(0, self.account, id)` from that emitter; exactly one such log or the receipt is rejected |

### 3.5 Stages and static checking

- The recipe IR is typed at compile time against the ABIs (`AbiShape` keeps component names; §5.1 "ABI shapes"). Unknown projection `E3100`, argument mismatch `E3101`, unknown event or field `E3103`, unknown `arg()` path `E3105`, generic type error `E3107`.
- Stage order inside a resource: observe reads form a DAG (`E4103` on a cycle); `present`, `state`, `drift`, `import` and `valuation` see only reads. `pin` and `target` of a read see only earlier reads. Actions see reads, then `quote`s (executed at the same pinned block after the diff), then `vars`, then calls.
- Every `for_each` over a schema attribute is bounded by its `max_items`; over a read result it is bounded at 256 at run time (`E2112`).
- **Address provenance** (DD-44): the type checker tags every `address` value with where it came from: `self.account`, a `contract`/`deployment` reference, a read of a pinned contract (including an `attested_by` target), `zero_address()`, or a literal. Every address-typed argument of a `call` must be the holder, a pinned contract, a pinned read, `zero_address()`, or the `address` of a `bound "recipient"` on that call; anything else, including a literal, is `E3108`.
- `for_each` keys are strings: a map keeps its keys; a list of scalars is keyed by each element's canonical text (checksummed address, decimal uint); a `weights` attribute is keyed by its schema `key` field; a list of other values is `E2103`. Duplicate keys are `E2103`. The result of a `for_each` read is a map with the same keys.

### 3.6 Compile-time checks

| Check | Code |
|---|---|
| Action verb, `call`, `use` or `template` in a schema-2.0.0 strategy (INV-DS-01) | `E1200` |
| Block not allowed in a schema-2.0.0 strategy (DD-22) | `E1201` |
| Removed attribute (`owner`, `default_backend`, `async_strategy`, `allow_raw_calldata`) | `E1202` |
| Schema version and constructs disagree | `E1203` |
| Attribute owned by a literal and a policy (a `role = "policy"` attribute written in the file) | `E1204` |
| Unknown or missing resource attribute; bad `initial` | `E1205`, `E1206`, `E1207` |
| Unsupported account kind, Safe without an EOA submitter, positions on more than one holder (DD-41) | `E1208` |
| A Safe holder's positions on more than one chain | `E2109` |
| Recipient address not EIP-55 checksummed | `E3013` (existing code) |
| Bound resource with a `create` action and no `observe.discover` | `E2111` |
| Call argument address of unproven provenance | `E3108` |
| Provider action without `reversibility` | `E1213` |
| Distribute shares do not sum to 10000, or a zero share | `E5030` |
| Recipient not listed in the mandate | `E5031` |
| Recipient leg without `as`; `hold` without `as`; `as` not on a source's chain | `E5036` |
| Recipient leg whose `as` asset has no `outflow_cap` of that recipient in the plan mandate | `E5035` |
| No `risk_mandate` block, or more than one, in a strategy (DD-50) | `E5050` |
| Two outflow caps for one recipient and asset; two recipient names for one (chain, address) in a mandate (DD-27) | `E2001` (existing code) |
| Outflow cap with a zero period | `E5049` |
| Outflow cap asset off the recipient's chain | `E3020` (existing code) |
| Outflow cap on a native asset; a recipient leg whose `as` is native (DD-27) | `E1212` (existing code) |
| `by_origin` on a single position, or over a set with a member that absorbs no asset or a pair (`funding = clmm_pair`) | `E5034` |
| Weights do not sum to 10000 | `E5040` |
| More weight entries than the schema's `max_items` (20 for `aero.stake`) | `E5041` |
| Duplicate weight key (the same pool twice) | `E5042` |
| Zero share in a weight map | `E5043` |
| Resource not available on the position's chain (an `aero.stake` outside Base) | `E2107` |
| Policy source outside the policy mandate's chains or protocols, at the source's `compound` block (related span: the policy's `risk_mandate`) | `E5023` |
| Policy source whose resource has no `harvest` action | `E5032` |
| Policy destination other than `"source"` (position, set member, recipient) not on a source's chain; a source without `increase` or `absorbs` under a `"source"` leg or `unmatched = "source"`; each at the source's `compound` block | `E5033` |
| Second `compound` block in a position; a `compound` block with neither or both forms (`policy` beside any of `version`, `risk_mandate`, `trigger`, `distribute`); a `policy` value that is not a `policy.<label>` reference or names a policy of another kind; a policy `version` that is not SemVer | `E5038` |
| Policy block without `version`, `risk_mandate` or `trigger`; inline `compound` body without `risk_mandate` or `trigger` | `E1003` (existing code) |
| Unknown `policy.<label>`; a policy label that is not an identifier; `each` inside a `compound` block | `E2002` (existing code) |
| Two policies with one label, of any kinds | `E2001` (existing code) |
| Weights key, or `object` attribute, naming an object of another kind or module | `E3107` |
| Policy that no position attaches | `W5048` (warning) |
| Module version differs from the manifest | `E2106` |

**Messages** (revision 5). `E5038` names its case: `policy = "revenue"` gets a machine-applicable fix-it to `policy.revenue`; both forms: "a `compound` block takes `policy = policy.<label>` or a policy body, not both"; neither: "a `compound` block needs `policy = policy.<label>` or a policy body"; a second block: a related span at the first; a bad version: "`version` must be SemVer". A policy label that is not an identifier: "policy label must match `[A-Za-z_][A-Za-z0-9_]*` so `policy.<label>` can name it". `each` inside `compound`: "`each` is not in scope inside `compound`: one block gives one policy for all instances". A revision-4 `scope` block (`E1001`) has the help "a policy lists no sources; add `compound { policy = policy.<label> }` to each position". A wrong-kind key (`E3107`) names the expected kind: "`allocation` key must be an `aero.pool` object or an address; `makina.machine.ynvdac` is a `machine`". *(Revision 5.1.)* `E5050` says "a strategy declares exactly one `risk_mandate`; every policy names it", with a related span at every block it found, or "no `risk_mandate` declared"; `E1212` on a cap or `as` says "native payouts are reserved: no pinned native-transfer history"; `E5034` on a pair member names it: "`by_origin` member `position.lp` absorbs a pair; by-origin matching needs one asset per member".

**Not compile-time:** "the pool has no gauge" needs a pinned read (`targetToGauge(pool) == 0`), so it is a plan-time precondition failure (`E6103`, reason names the pool) that blocks that position's allocation and every action whose `followed_by` would re-apply it (§3.3); `hpm check` does no I/O. A share that rounds to zero amount is also plan-time (`E5047`).

### 3.7 Diagnostics added (append-only in `crates/hpm-domain/src/diag.rs`)

| Code | Summary |
|---|---|
| `E1200` | Action verb, `call`, `use` or `template` in a desired-state strategy. |
| `E1201` | Block not allowed in a desired-state strategy. |
| `E1202` | Attribute removed in schema 2.0.0. |
| `E1203` | Schema version does not match the constructs used. |
| `E1204` | Attribute is owned by both a literal and a policy. |
| `E1205` | Unknown attribute for this resource type. |
| `E1206` | Missing required resource attribute. |
| `E1207` | `initial` is not accepted by this resource or is invalid. |
| `E1208` | Unsupported account kind or invalid account layering. |
| `E1209` | Wrong number of block labels. |
| `E1210` | Call with more than one namespace segment. |
| `E1211` | Provider block outside a protocol module. |
| `E1212` | Reserved feature not supported in this release. |
| `E1213` | Provider action does not declare `reversibility`. |
| `E2100` | Unknown resource type. |
| `E2101` | Unknown module export. |
| `E2102` | Unresolved account or recipient reference. |
| `E2103` | Invalid `for_each`. |
| `E2104` | Unknown instance key. |
| `E2105` | Duplicate namespace in a module. |
| `E2106` | Module version differs from the manifest. |
| `E2107` | Resource type not available on this chain. |
| `E2108` | No pinned contract for this chain. |
| `E2109` | Account does not operate on this chain. |
| `E2110` | Unknown recipe root or field. |
| `E2111` | Bound resource can be created but declares no `discover` expression. |
| `E2112` | Recipe collection exceeds 256 elements (comprehension, or `for_each` over a read result). |
| `E3100` | Unknown projection field. |
| `E3101` | Recipe call argument type mismatch. |
| `E3102` | Dynamic call target without a pin. |
| `E3103` | Unknown event or event field. |
| `E3104` | Non-view function used as a read without `static = true`. |
| `E3105` | Bound refers to an unknown argument. |
| `E3106` | Interface ABI not listed in the contracts manifest. |
| `E3107` | Type error in a recipe expression or attribute value. |
| `E3108` | Address argument whose origin is not the holder, a pinned contract, a pinned read or a declared recipient. |
| `E4100` | Observe expression uses a plan-stage value. |
| `E4101` | Plan variable not available for this action kind. |
| `E4102` | `log` or receipt expression outside its block. |
| `E4103` | Read dependency cycle. |
| `E5023` | Policy source's chain or protocol is outside the policy mandate's chains or protocols (SPEC-12's reserved meaning). |
| `E5030` | Distribute shares must be positive and sum to 10000. |
| `E5031` | Recipient is not listed in the risk mandate. |
| `E5032` | Policy source cannot be harvested. |
| `E5033` | Destination cannot absorb proceeds. |
| `E5034` | `by_origin` needs a position set whose resources each absorb one asset. |
| `E5035` | Recipient has no outflow cap. |
| `E5036` | Invalid `as` asset, or a `hold` or recipient leg without `as`. |
| `E5037` | Duplicate distribute destination. |
| `E5038` | Invalid policy version or compound attachment. |
| `E5040` | Weights must sum to 10000. |
| `E5041` | Too many weight entries. |
| `E5042` | Duplicate weight key. |
| `E5043` | Zero share in weights. |
| `E5044` | Explicit weight names a position outside the set. |
| `E5047` | A share rounds to a zero amount. |
| `W5048` | Compound policy has no sources; it harvests nothing. |
| `E5049` | An outflow cap's period must be at least one second. |
| `E5050` | A desired-state strategy must declare exactly one risk mandate. |
| `E6100` | Observation is not consistent with the pinned block (INV-DS-03). |
| `E6101` | Code pin failed for a dynamic target. |
| `E6102` | Bound resource is absent or no longer owned. |
| `E6103` | Precondition failed (reason given). |
| `E6104` | Pre-existing position must be imported first. |
| `E6105` | Inventory is overcommitted. |
| `E6106` | Outstanding transaction blocks planning. |
| `E6107` | Reference price unavailable. |
| `E6108` | Import refused (reason given). |
| `W6109` | Step deferred by a time gate (earliest time given). |
| `W6110` | Destination receives no revenue this round. |
| `W6111` | Bucket below its economic minimum carries over. |
| `E6112` | Amount exceeds the 128-bit planning range. |
| `E6113` | An approved address or operator can move or claim this NFT. |
| `W6114` | Earmarks released to free inventory (policy removed, or a source removed or detached). |
| `E7100` | Mandatory bound has no inclusion-time enforcement; step refused. |
| `E7101` | Unenforced credit spent in the same round. |
| `E7102` | Mandate broken at a prefix of a non-atomic sequence. |
| `E7103` | Chain rules unsupported or approval window crosses a scheduled upgrade. |
| `E7104` | Read-back after apply does not match the intent. |
| `E7105` | Proceeds do not reconcile or pay someone other than the holder. |
| `E7106` | Safe configuration changed since the plan. |
| `E7107` | Account is EIP-7702-delegated to a delegate that is not pinned. |
| `E8100` | Approval does not match the plan. |
| `E8101` | Approval expired. |
| `E8102` | Gate failed for an executable. |
| `E8103` | Executable out of order or predecessor not confirmed. |
| `E8104` | Fee or gas above the approved ceiling. |
| `E8105` | State store version mismatch. |
| `E8106` | Safe signatures insufficient or invalid. |
| `E8107` | Outstanding Safe transaction at this nonce. |
| `E8108` | Transfer to a recipient never paid before was not accepted. |
| `E8109` | Irreversible effect was not accepted. |

SPEC-12's reserved `E5020` to `E5026` and `W5027` keep their meaning; only `E5023` is implemented in this change (row above). Revision 5 changed the summaries of `E3107`, `E5023`, `E5032`, `E5038` and `W6114` and added the warning `W5048` (§1.5): a policy *source* is a position whose `compound` block attaches the policy, `E5038`'s "position in two policies" became "a second `compound` block in one position", `E3107` also covers an attribute value such as a weights key that names an object of another kind, and `W6114` also covers a detached source; no code was removed or renumbered. Revision 5.1 registers PR-12's `E5049` (a zero-length cap period, as built), adds `E5050` (one risk mandate per strategy, DD-50), widens `E5034`'s summary to pair targets and `E5036`'s to a recipient leg without `as`; again no code was removed or renumbered.

The new variants are appended after `E8020` in `DiagCode` and in `DiagCode::ALL` (the registry stays append-only, so the derived `Ord` of a `DiagCode` is registry order). `DiagnosticEnvelope::sort_canonical` compares code numbers, so same-span diagnostics still sort `E1201` before `E2002`. `DiagCode::since_schema() -> DiagSchema` (`DiagSchema::{V1, V2}`, an exhaustive match with no wildcard) says which schema introduced a code; the docs generator (`xtask/src/docs/hcl.rs`) puts the schema-2.0.0 codes under the rolling-out banner and `diagnostics.json` carries a `since_schema` key per entry.

**Error codes.** Every new error type carries a `diag_code()`, with three stated exceptions: `xtask` (a developer tool with no code namespace), `hpm-fork-proofs` (test infrastructure; its `ForkProofError` and refusal types never reach a user) and `hpm-accounting` (its errors are mapped to codes by its callers, `hpm-runtime` and the CLI, which today report them as warnings).

---
## 4. Shared model types

These types are the contract between crates. They are data only: no I/O, no `dyn`, no panics, `#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]` unless stated, `BTreeMap`/`Vec` for deterministic order, and a `write_canonical(&self, &mut CanonicalWriter)` where they enter a digest. Enums are closed (`#[expect(clippy::exhaustive_enums, reason = …)]`, as the kernel does). They land first, in one task, before the crates that use them (§13.2).

**Derives and keys.** Id and key types (`IntentId`, `ExecutableId`, `RunId`, `PolicyId`, `BucketId`, `ReadCallId`, `IntentIndex`, `RouteQueryId`, `EarmarkKey`, `InventoryKey`) additionally derive `Copy`, `PartialOrd`, `Ord` and `Hash`. `ResourceTypeRef`, `ResourceAddress`, `AttrName` and `TransitionKey` additionally derive `PartialOrd`, `Ord` and `Hash`. Every other type used as a `BTreeMap` or `BTreeSet` key derives `PartialOrd` and `Ord` (serde's `Deserialize` for `BTreeMap<K, V>` needs `K: Ord`). Two orders are written by hand, because a derived one would be wrong: `ResourceAddress` orders by the bytes of its display text (§4.1), and `EarmarkKey` orders by numeric chain id, then `tx_hash`, `log_index`, `leg` and `part` (a derived `Ord` over `Chain` follows declaration order, not chain id). Digests that contain chains always write them by numeric id.

**Validated types.** A type with private fields deserialises only through its validating constructor, never through a derived `Deserialize`: `ResourceAddress`, `AttrName`, `ArgPath` and `PoolKindSlug` use `#[serde(try_from = "String", into = "String")]` over their `FromStr`/`TryFrom<String>`; `WeightMap` uses `#[serde(try_from = "Vec<(Address, Bps)>")]`; `Inventory` and `InventoryEntry` derive `Serialize` only. `apply` reads `PlanArtifact.intent_set` from an untrusted file (§7.1), so crafted JSON that breaks an invariant (for example `ResourceAddress { name: "x[\"k\"]", key: None }`, which renders like `x` keyed `k`) must fail to deserialise.

**Lint-shaped types.** The workspace denies more than two `bool` fields in a struct, any `bool` parameter and more than seven parameters (`clippy.toml`), and the PR gate's `-D warnings` turns `large_enum_variant` (threshold 128 bytes) into an error. So a yes/no field or parameter is a two-variant enum, a function with more inputs takes a query struct, and an enum whose largest variant exceeds the next by more than 128 bytes stores that variant in a `Box` (`AccountStack::Safe`, `IntentKind::Transition`, `Envelope::Safe`, `LoweredRound::Safe`, `ApplyInput::NewRun`).

**Checked arithmetic.** `ruint`'s `U256` operators wrap in every build profile, and `hpm-execution-ir`, `hpm-flow`, `hpm-hcl`, `hpm-lowering` and `hpm-sim` do not deny `clippy::arithmetic_side_effects` crate-wide. Every new module file of this change in those crates therefore starts with `#![deny(clippy::arithmetic_side_effects)]` (a module-level inner attribute, inherited by its child modules; no `lib.rs` edit): at least `hpm-execution-ir/src/model/mod.rs`, `hpm-flow/src/{diff,policy,intent}/mod.rs`, `src/route_fill.rs` and `src/passes/residual.rs`, `hpm-hcl/src/{v2,recipe,provider}/mod.rs`, `src/{abi_shape,observe,resolve,bind,import}.rs`, `hpm-lowering/src/{v2,enforcement,eoa,safe,swap_batch}.rs` and `hpm-sim/src/{sequence,gas,enforcement,signed,assertions,safe,proceeds}.rs`. Under it, arithmetic uses `checked_*` with a typed error carrying `diag_code()`. `hpm-domain`, `hpm-kernel`, `hpm-runtime`, `hpm-exec`, `hpm-accounting` and `hpm-routing` already deny the lint crate-wide.

**JSON-safe maps.** serde_json accepts only string map keys. Every map in this section keyed by a non-string type (a tuple, a struct, an address, a `U256`) is serialised as a sorted list of pairs through one helper, `hpm_execution_ir::model::serde_pairs` (`#[serde(with = "serde_pairs")]`), and every model type has a serde_json round-trip test. `ResourceAddress` and `AttrName` serialise as their display text.

**Integer widths.** Model amounts are `U256`. Kernel D and the flow arena work in `u128`. Narrowing happens at exactly four points, each a checked conversion that fails with `E6112` for the intent or proceed concerned: `IntentSet::to_arena`, the base-currency value math of `evaluate_policies`, the haircut and split of projected proceeds into `BucketInput::Projected` amounts in loop (c) of `plan_desired` (DD-32, §5.3.7), and the settlement split of a `Proceed` into earmarks.

### 4.1 `hpm-domain`

```rust
// crates/hpm-domain/src/desired_ids.rs (new file, re-exported from lib.rs; ids.rs keeps ProtocolArchetype and v1 ids)
pub struct IntentId(pub B256);
pub struct ExecutableId(pub B256);
pub struct RunId(pub B256);                          // = the plan approval digest; keys runs, reservations and holds (DD-38)
pub struct PolicyId(pub B256);                       // H("hpm.dev/v2/policy", name, version, legs)
pub struct ResourceTypeRef { pub module_source: String, pub module_sha256: B256, pub resource: String }
pub struct ResourceAddress { name: String, key: Option<String> }
impl ResourceAddress {
    pub fn new(name: &str, key: Option<&str>) -> Result<Self, IdError>;   // name: [A-Za-z_][A-Za-z0-9_]*, key: §3.2
    pub fn name(&self) -> &str;
    pub fn key(&self) -> Option<&str>;
}
impl core::str::FromStr for ResourceAddress { … }   // "position.<name>" | "position.<name>[\"<key>\"]"
impl core::fmt::Display for ResourceAddress { … }   // the same text; used by the CLI, state keys and the intent id
pub struct EarmarkKey { pub chain: Chain, pub tx_hash: B256, pub log_index: u32, pub leg: u16, pub part: u16 }
```

`Ord for ResourceAddress` is the byte order of its display text, written by hand without allocating (revision 4; revision 3's `(name, key)` order is withdrawn): `position.a` < `position.a0` < `position.a["k"]` < `position.a_`, and `position.pool2` < `position.pool["x"]`. Every sort, split order (`split_exact_u128` gives the remainder to the last member), canonical writer, `serde_pairs` map, the intent-id sort (§5.4.4, which writes the address as text) and the `bindings` table keyed by the UTF-8 text (§5.3.4) therefore agree; a proptest holds `cmp` equal to the text comparison and `==` equal to text equality.

`IdError` has three variants: `InvalidName` (`E2002`), `InvalidKey` (`E2103`, the `for_each` key rule of §3.2: 1 to 64 characters of `[A-Za-z0-9_-]`) and `MalformedAddress` (`E2002`). `FromStr` takes the key up to the first `"` after `["` and requires exactly `]` after it, so text after a valid index (`position.a["b"]["c"]`) is `MalformedAddress`. Names have no length limit.

```rust
// crates/hpm-domain/src/account.rs (new)
pub enum AccountCode { Empty, Delegated7702(Address), Contract(B256) }   // observed at the pinned block and at every gate
pub enum EoaCode { Empty, Delegated7702(Address) }   // an EOA layer's code: no contract variant; serde through AccountCode (same JSON, same bytes)
impl From<EoaCode> for AccountCode { … }
impl TryFrom<AccountCode> for EoaCode { type Error = AccountError; … }   // Contract(_) → AccountError::ContractCode (E1208)
pub struct EoaAccount { pub address: Address, pub code: EoaCode }   // Delegated7702 only with a manifest-pinned delegate (DD-37)
impl EoaAccount { pub fn observed(address: Address, code: AccountCode) -> Result<Self, AccountError>; }   // refuses contract code (E1208)
pub enum AccountError {                              // #[non_exhaustive]; diag_code() is E1208 for every variant
    ContractCode { code_hash: B256 },                 // contract code where an EOA is required (an EOA holder or a Safe's submitter)
    SubmitterIsSafeContract { submitter: Address },   // the submitter is the Safe proxy or its singleton
    SubmitterCodeMismatch { address: Address, owner_code: AccountCode, submitter_code: EoaCode },   // the submitter is an owner pinned with other code
}
pub enum SafeVersion { V1_4_1 }
pub struct SafePin {                                  // observed at the pinned block, committed in the approval
    pub address: Address,
    pub version: SafeVersion,
    pub singleton: Address,                           // must be the manifest SafeL2 (Base) or Safe (Ethereum)
    pub singleton_codehash: B256,
    pub proxy_codehash: B256,
    pub owners: BTreeMap<Address, AccountCode>,       // ascending and unique by construction; each owner's code (DD-37)
    pub threshold: u16,
    pub tx_guard: Address,                            // must be zero in this change
    pub modules: BTreeSet<Address>,                   // must be empty in this change; a set, so == and the digest agree
    pub fallback_handler: Address,
    pub nonce: U256,                                  // the only copy of the Safe nonce in the model
}
pub enum AccountStack {
    Eoa(EoaAccount),                                  // holder = operator = submitter
    Safe(Box<SafeAccount>),                           // owners operate, submitter pays gas (boxed: large variant)
}
pub struct SafeAccount { safe: SafePin, submitter: EoaAccount }   // private: built only by SafeAccount::new, deserialisation included
impl SafeAccount {
    pub fn new(safe: SafePin, submitter: EoaAccount) -> Result<Self, AccountError>;   // E1208: the submitter is the proxy or singleton, or an owner pinned with other code
    pub const fn safe(&self) -> &SafePin;
    pub const fn submitter(&self) -> &EoaAccount;
    pub fn into_parts(self) -> (SafePin, EoaAccount);
}
pub enum EnvelopeKind { SingleCall, SafeMultiSend }
pub enum Atomicity { Sequential, AtomicBatch }
impl AccountStack {
    pub fn holder(&self) -> Address;
    pub fn submitter(&self) -> Address;
    pub fn envelope_kind(&self) -> EnvelopeKind;
    pub fn atomicity(&self) -> Atomicity;
    pub fn write_canonical(&self, w: &mut CanonicalWriter);
}
```

A Safe with enabled modules or a transaction guard is refused at plan time (`E7106`): either could move funds or block execution outside the approval. Its owners and its submitter are checked for EIP-7702 delegation like any EOA (`E7107`). *(As built, PR-12; revision 5.1.)* An EOA layer (the holder of an EOA stack, a Safe's submitter) holds an `EoaCode`, which has no contract variant, so observed contract code at such an address is refused when the layer is built or deserialised (`EoaAccount::observed`, `E1208`) and never gets an EOA's caller capabilities; Safe owners keep the full `AccountCode`. `EoaCode` writes the same tag and payload as the matching `AccountCode`, so no canonical byte changes. A `SafeAccount` exists only through `SafeAccount::new`, which deserialisation also goes through (the JSON of its two fields, unknown fields refused): it refuses a submitter at the Safe proxy or its singleton, and a submitter that is also an owner whose pinned code differs from the submitter's, both `E1208`; readers use `safe()`, `submitter()` and `into_parts()`. `write_canonical` includes every `AccountCode`: the EOA's, the submitter's and each owner's (`SafePin.owners` maps an owner to the code observed at the pinned block, so DD-37's "committed in the intent id" holds for owners too; the gate re-observes them, §7.3 step 4). The Caliber variant is added in DS-2b.

`write_canonical` field order (counts are `u32`, as every count in §5.4.4 and the v1 mandate hash; one writer, `CanonicalWriter::write_len`, task 13.1): EOA: tag, address, code. Safe: tag, address, version, singleton, singleton codehash, proxy codehash, owners ascending (address, code), threshold, tx guard, modules ascending, fallback handler, nonce, then the submitter (address, code). `EoaAccount`, `SafePin` and `AccountStack` (serde `tag = "kind"`, `"eoa"` or `"safe"`) deny unknown fields; duplicate owners or modules fail to deserialise. Revision 3's `AccountStack::Safe(Box<SafeAccount>)` stands (§4 "Lint-shaped types"); PR-12, written before revision 3, used an unboxed struct variant with `#[expect(clippy::large_enum_variant)]` and conforms on its rebase (task 12.2).

```rust
// crates/hpm-domain/src/policy.rs (additions; v1 RiskMandate unchanged)
pub struct MandateV2 { parts: MandateV2Parts }        // private: built only by MandateV2::new, deserialisation included (serde try_from/into MandateV2Parts)
pub struct MandateV2Parts {                           // the fields before MandateV2::new checks them, and the JSON form (deny_unknown_fields)
    pub name: String,
    pub chains: BTreeSet<Chain>,
    pub protocols: BTreeSet<String>,                  // protocol slugs, hashed in full (fixes the custom-slug hole for v2)
    pub max_slippage_bps: Bps,
    pub max_drain_bps: Bps,
    pub max_price_deviation_bps: Bps,
    pub twap_window_secs: u32,
    pub allow_metamorphic: bool,
    pub health: Option<HealthBand>,
    pub recipients: BTreeMap<String, RecipientDecl>,
    pub outflow_caps: Vec<OutflowCap>,                // input order; at most one per (recipient, asset) (DD-27)
}
impl MandateV2 {
    pub fn new(parts: MandateV2Parts) -> Result<Self, MandateError>;
    pub fn into_parts(self) -> MandateV2Parts;
    pub fn name(&self) -> &str;                       // … one getter per field …
    pub fn outflow_caps(&self) -> &[OutflowCap];      // input order
    pub fn canonical_hash(&self) -> B256;             // CanonicalWriter("hpm.dev/v2/mandate")
}
pub enum MandateError {                              // #[non_exhaustive]; diag_code() per variant
    BlankName, EmptyProtocolSlug,                     // E2002
    AliasedRecipient { first: String, second: String, chain: Chain, address: Address },   // two names for one (chain, address): E2001
    UnlistedRecipient { recipient: String },          // a cap names a recipient the mandate does not list: E5031
    CapOffRecipientChain { recipient: String, asset: AssetId, chain: Chain },   // E3020
    ZeroPeriod { recipient: String, asset: AssetId }, // E5049
    DuplicateCap { recipient: String, asset: AssetId },   // a second cap for one recipient and asset, any period: E2001 (DD-27)
}
pub struct RecipientDecl { pub chain: Chain, pub address: Address }
pub struct OutflowCap { pub recipient: String, pub asset: AssetId, pub amount: U256, pub period_secs: u64 }
```

*(As built, PR-12; revision 5.1.)* A `MandateV2` exists only through `MandateV2::new`, which deserialisation also goes through. Deserialising the parts refuses, as v1 does, unknown fields and a duplicate chain, protocol or recipient name; `new` refuses a blank name and an empty protocol slug (`E2002`), two recipient names for one chain and address (`E2001`; outflows are counted per address, §4.2), and a cap that names an unlisted recipient (`E5031`), caps an asset off the recipient's chain (`E3020`), has a zero-length period (`E5049`) or repeats a recipient and asset (`E2001`, DD-27). It keeps the caps in input order, so JSON round-trips unchanged. `canonical_hash` writes chains by numeric id, protocols and recipients in name order, and `outflow_caps` sorted by `(recipient, chain id, token or native, amount, period)`, so the `Vec`'s order does not change the hash; two mandates whose caps differ only in order are `!=` but hash equal, and the mandate is identified by its hash.

`hpm-execution-ir/src/capabilities.rs` gains `holder_capabilities(&AccountStack) -> BackendCapFlags` and splits `PRESERVES_ORIGIN_MSG_SENDER` into `HOLDER_IS_MSG_SENDER` (bit 4, EOA and Safe) and `HOLDER_IS_TX_ORIGIN` (bit 6, EOA). `CallerContextRequirement::RequiresOriginMsgSender` becomes `RequiresHolderMsgSender` plus `RequiresTxOrigin` (refused on a Safe). In the schema-1.x matrix the signing EOA owns the positions, so `RawCalldata` carries both bits (its serialised flags go from `0x14` to `0x54`; nothing persists them); Weiroll, Makina and Multicall3 keep their bits and never carry `HOLDER_IS_TX_ORIGIN`, so `RequiresTxOrigin` through them is `E4005` (fail closed). One crate-private check builds the `E4005` error, and its detail names the missing capability.

### 4.2 `hpm-execution-ir::model` (new module tree `src/model/`)

**Desired state** (`desired.rs`), produced by `hpm-hcl`:

```rust
pub struct AttrName(String);
pub struct DesiredState {
    pub workspace: String,
    pub base_currency: AssetId,
    pub accounts: BTreeMap<String, AccountDecl>,
    pub resources: BTreeMap<ResourceAddress, DesiredResource>,
    pub policies: BTreeMap<String, CompiledPolicy>,
    pub mandates: BTreeMap<String, MandateV2>,
}
impl DesiredState { pub fn digest(&self) -> B256; }   // CanonicalWriter("hpm.dev/v2/desired")
pub enum AccountDecl {
    Eoa  { address: Address, chains: BTreeSet<Chain>, reserves: Vec<Reserve>, gas_reserve_wei: Option<U256> },
    Safe { address: Address, submitter: String, chains: BTreeSet<Chain>, reserves: Vec<Reserve>, gas_reserve_wei: Option<U256> },
}
pub struct Reserve { pub asset: AssetId, pub amount: U256 }
pub struct DesiredResource {
    pub address: ResourceAddress,
    pub type_ref: ResourceTypeRef,
    pub chain: Chain,
    pub account: String,
    pub attrs: BTreeMap<AttrName, AttrValue>,
    pub initial: Option<InitialFunding>,
}
pub struct InitialFunding { pub asset: AssetId, pub amount: U256 }
pub enum AttrValue {
    Asset(AssetId), Address(Address), Quantity(U256), Flag(bool), Enum(String), Term(TermSpec),
    Weights(WeightMap), Object(ObjectValue),
    TickRange { lower: i32, upper: i32 },
    PoolKey { token0: Address, token1: Address, tick_spacing: i32 },
}
pub enum TermSpec { Max, Permanent, Weeks(u16) }
pub struct WeightMap { entries: Vec<(Address, Bps)> }  // private: constructor checks ascending, unique, non-zero, sum 10000, len <= max
pub struct ObjectValue { pub kind: String, pub name: String, pub fields: BTreeMap<String, ObjectField> }
pub enum ObjectField { Address(Address), Asset(AssetId), Uint(U256), Text(String) }
pub struct CompiledPolicy {                            // a `policy "compound"` block, or an inline `compound` named "position.<name>.compound" (DD-48)
    pub id: PolicyId, pub name: String, pub version: String, pub mandate: String,
    pub sources: Vec<ResourceAddress>,                 // positions whose `compound` block attaches it, instances expanded, ascending; may be empty (W5048)
    pub trigger: Trigger, pub legs: Vec<DistributionLeg>,
}
pub enum Trigger { ThresholdOptimal { max_fee_drag_bps: Bps, min_interval_secs: u64 } }
pub struct DistributionLeg {
    pub index: u16, pub share: Bps, pub to: Destination, pub as_asset: Option<AssetId>,
    pub weights: LegWeights, pub unmatched: Unmatched, pub min: Option<MinBucket>,
}
pub enum Destination { Source, Hold, Position(ResourceAddress), PositionSet(Vec<ResourceAddress>), Recipient(String) }   // Source: the source that earned the proceed
pub enum LegWeights { Equal, ByOrigin, Explicit(BTreeMap<ResourceAddress, Bps>) }
pub enum Unmatched { ProRata, Source, Hold }
pub enum MinBucket { Asset { asset: AssetId, amount: U256 }, Base(U256) }
```

**Resource specs** (`resource.rs`), the data part of a provider resource that `hpm-flow` needs:

```rust
pub type ResourceSpecs = BTreeMap<ResourceTypeRef, ResourceSpec>;
pub struct ResourceSpec {
    pub type_ref: ResourceTypeRef,
    pub identity: IdentityKind,
    pub fungibility: Fungibility,
    pub chains: BTreeSet<Chain>,
    pub attrs: BTreeMap<AttrName, AttrSpec>,
    pub transitions: BTreeSet<TransitionKey>,
    pub followed_by: BTreeMap<TransitionKey, Vec<AttrName>>,
    pub destroy: DestroyMode,
    pub absorbs: AbsorbsDecl,                         // Declared: the value itself is per instance (ResourceObservation.absorbs)
    pub discovery: Discovery,                         // Declared: observe.discover exists (required for bound + create, DD-40)
    pub initial: InitialPolicy,                       // Accepted: the schema declares `initial`
    pub funding: FundingMode,                         // ClmmPair: funding = clmm_pair
}
pub enum Fungibility { Fungible, NonFungible }
pub enum AbsorbsDecl { Declared, Undeclared }
pub enum Discovery { Declared, Absent }
pub enum InitialPolicy { Accepted, Refused }
pub enum FundingMode { Single, ClmmPair }
pub enum IdentityKind { Derived, Bound }
pub struct AttrSpec { pub role: AttrRole, pub kind: AttrKind, pub required: bool }
pub enum AttrRole { Identity, Target, Policy }
pub enum AttrKind {
    Quantity { tolerance_bps: Bps, min_change: U256, accrual: Accrual },
    Weights { tolerance_bps: Bps, max_items: u16 },
    Exact,                                            // asset, address, flag, enum, object, tick_range, pool_key
    Term,                                             // drift computed by the provider's `drift` block
}
pub enum Accrual { Up, None }
pub enum DestroyMode { Action, Unmanage }
pub enum TransitionKey { Create, Increase, Decrease, Update(AttrName), Harvest, Destroy }
```

**Observation** (`observed.rs`, `read.rs`):

```rust
pub enum Observed<T> { Known(T), Unavailable(UnavailableReason) }        // the only two states a v2 observation can hold
impl<T> From<Observed<T>> for Known<T> { … }                            // for v1 consumers; hpm-domain's Known<T> has five variants
pub struct ObservedState { pub chains: BTreeMap<Chain, ChainObservation> }
pub struct ChainObservation {
    pub block: BlockRef,
    pub base_fee_per_gas: u128,
    pub priority_fee_per_gas: u128,
    pub accounts: BTreeMap<Address, AccountObservation>,
    pub balances: BTreeMap<(Address, AssetId), Observed<U256>>,              // (holder, asset), native included
    pub allowances: BTreeMap<(Address, Address, Address), Observed<U256>>,   // (owner, token, spender)
    pub nft_approvals: BTreeMap<(Address, U256), Observed<Address>>,        // (collection, id) -> approved
    pub resources: BTreeMap<ResourceAddress, ResourceObservation>,
    pub prices: BTreeMap<AssetId, Observed<ReferencePrice>>,
    pub code: BTreeMap<Address, CodeIdentity>,
    pub nft_custody: BTreeMap<(Address, U256), NftCustody>,                  // (collection, id) of every bound resource (DD-45)
    pub outflows: BTreeMap<(Address, AssetId), U256>,                        // (recipient address, ERC-20 asset) -> Σ Transfer(holder → recipient) over that cap's period, from logs (DD-27, DD-44); absent if the read failed, and for a native cap (§5.3.1)
    pub chain_rules: ChainRulesProbe,                                        // upgrade, predeploy codehashes, canary (§5.9)
}
pub struct AccountObservation { pub nonce: u64, pub native: U256, pub code: AccountCode, pub safe: Option<SafePin> }   // AccountCode: hpm-domain
pub struct NftCustody { pub approved: Observed<Address>, pub operators: Observed<Vec<Address>>, pub scanned_to_block: u64 }
pub struct ResourceObservation {
    pub present: Observed<bool>,
    pub attrs: BTreeMap<AttrName, Observed<ObservedAttr>>,
    pub absorbs: Option<Observed<AbsorbTarget>>,          // the declared `absorbs`, evaluated for this instance
    pub origin_assets: BTreeMap<Address, Vec<AssetId>>,// origin -> assets, from the harvest's yields_discovered.origin_assets
    pub discovered: Option<Observed<Vec<U256>>>,          // observe.discover of a bound resource (DD-40)
    pub valuation: Vec<Holding>,                       // mark value inputs (asset, amount)
    pub estimates: Vec<Holding>,                       // harvest estimate (asset, amount), from `estimate`
    pub reads: ReadValues,                             // decoded reads; opaque outside hpm-hcl
}
pub enum AbsorbTarget { Single(AssetId), Pair { token0: AssetId, token1: AssetId } }
pub struct Holding { pub asset: AssetId, pub amount: U256 }
pub enum ObservedAttr { Quantity(U256), Weights(ObservedWeights), Exact(AttrValue), Custom(CustomDrift) }
pub struct ObservedWeights {
    pub total: U256,                                   // the amount the weights apply to (e.g. booked + idle stake)
    pub entries: BTreeMap<Address, U256>,              // key -> amount, for keys the strategy declares
    pub unassigned: U256,                              // idle amount (e.g. on the holding ledger)
    pub foreign: BTreeMap<Address, U256>,              // amounts on keys the strategy does not declare
}
pub struct CustomDrift { pub due: bool, pub blocked: Option<String>, pub display: String }
pub struct ReferencePrice { pub num: U256, pub den: U256, pub source: PriceSource }   // base-currency units per asset unit
pub enum PriceSource { VenueTwap { venue: String, pool: Address, window_secs: u32, hops: u8 }, BaseCurrency }   // DD-20
pub enum CodeIdentity {
    Manifest { id: String, codehash: B256 },
    Clone { implementation: Address },
    Attested { by: ReadCallId },
    NativePrecompile { class: PrecompileClass, upgrade: String },
    Observed(B256),
}
pub enum PrecompileClass { B20 }
pub struct ReadValues(BTreeMap<String, ReadEntry>);    // read name -> single value or keyed map of values
pub enum ReadEntry { Single(Observed<AbiValue>), Keyed(BTreeMap<String, Observed<AbiValue>>) }
impl ObservedState { pub fn digest(&self) -> B256; pub fn block(&self, chain: Chain) -> Option<&BlockRef>; }

pub struct ReadBatch { pub chain: Chain, pub block: BlockRef, pub calls: Vec<ReadCall> }
pub struct ReadCall { pub id: ReadCallId, pub kind: ReadKind }
pub struct ReadCallId(pub B256);                       // H(chain, kind, target, calldata or slot); dedups across resources
pub enum ReadKind {
    EthCall { target: Address, calldata: Bytes },
    Code { address: Address },
    NativeBalance { address: Address },
    Nonce { address: Address },
    Storage { address: Address, slot: B256 },
    Logs { address: Address, topics: [Option<B256>; 4], from_block: u64 },   // eth_getLogs from_block..=pinned block, range-checked canonical
}
pub struct ReadResult { pub id: ReadCallId, pub outcome: ReadOutcome }
pub enum ReadOutcome { Returned(Bytes), Reverted(Bytes), Unavailable(UnavailableReason) }
pub enum AbiValue {
    Bool(bool), Uint(U256, u16), Int(I256, u16), Address(Address), FixedBytes(B256, u8),
    Bytes(Bytes), Text(String), Array(Vec<AbiValue>), Tuple(Vec<(Option<String>, AbiValue)>),
}
```

A read failure is `Observed::Unavailable`, never zero. Anything downstream that needs an unavailable value fails closed with `E6001` (the existing zero-fallback rule of `hpm-flow/src/dag.rs:163-180`). Every observed value of the v2 path is an `Observed<T>`, whose only variants are `Known(v)` and `Unavailable(reason)`; `hpm-domain`'s five-variant `Known<T>` (`Stale`, `Unknown` and `Unsupported` too, `stage.rs:585-603`) cannot be stored in an `ObservedState`, so no `UnixMs` can reach a digest by type, and the diff has one non-`Known` case (§5.4.1), whose code depends only on whether the reason is a failed pin. `UnavailableReason` is `hpm-domain`'s `#[non_exhaustive]` enum; revision 5 appends `CodePin` (R5-15): a code pin failed, so the value fails closed with `E6101` instead of `E6001`. Only the observation session produces it (§5.1 step 3). Because the blocked code enters the intent id (§5.4.4), `Observed::write_canonical` writes `Unavailable(CodePin)` with its own tag (`2`; every other reason keeps tag `1`), so equal `ObservedState` digests still give equal intent ids (INV-DS-10). No existing golden holds a `CodePin`, so none moves.

**Transitions** (`transition.rs`), requested by `hpm-flow`, resolved by `hpm-hcl`:

```rust
pub struct TransitionRequest { pub resource: ResourceAddress, pub transition: TransitionKey, pub reason: ChangeReason, pub quantity: RequestQuantity }
pub enum ChangeReason {
    Create, Drift { attr: AttrName }, Replace { attr: AttrName }, Destroy,
    FollowUp { of: TransitionKey }, Policy { policy: PolicyId, leg: Option<u16> },
}
pub enum RequestQuantity {
    None, Delta(U256), Bucket(BucketId), Whole(U256), Initial(U256),
    Pair { amount0: U256, amount1: U256 },                       // clmm_pair create/increase from `initial` or a drift (DD-21)
    PairBucket { bucket: BucketId, amount0: U256, amount1: U256 },// clmm_pair increase funded by a policy bucket
}
pub struct PairSplit { pub amount0: U256, pub amount1: U256 }   // runtime: hpm-protocols CLMM math at the pinned sqrt price and reference prices
pub struct ResolvedTransition {
    pub request: TransitionRequest,
    pub chain: Chain,
    pub holder: Address,
    pub consumes: Vec<FlowSpec>,
    pub yields: Vec<YieldSpec>,
    pub approvals: Vec<ApprovalSpec>,
    pub preconditions: Vec<PreconditionOutcome>,
    pub gate: GateOutcome,
    pub followed_by: Vec<AttrName>,
    pub completion: Completion,
    pub reversibility: Reversibility,
    pub receipt_rules: ReceiptRules,
    pub gas_hint: u64,
    pub recipe: RecipeHandle,                          // where hpm-hcl finds the action to bind later
}
pub struct FlowSpec { pub asset: AssetId, pub amount: FlowAmount, pub source: AmountSource }
pub enum FlowAmount { Exact(U256), Bucket(BucketId) }
pub enum AmountSource {                                   // INV-DS-02 provenance; checked by a structural proptest, not in the intent id
    Attribute { attr: AttrName }, Initial, Read { id: ReadCallId }, Quote { name: String },
    Simulated { step: u16 }, Earmark, Projected, Derived,  // Derived: a recipe expression over the sources above
}
pub struct YieldSpec { pub asset: YieldAsset, pub class: YieldClass, pub enforced: Enforced, pub rate: RateKind }
pub enum RateKind { Fixed, Variable }                     // Fixed: a code-fixed conversion on a manifest-pinned target (DD-42)
pub enum YieldAsset { Known(AssetId), Discovered { rule: u16 } }
pub enum YieldClass { Market, ProtocolRate, Discovered }
pub enum Enforced { MinOut(U256), ExactOut(U256), None }
pub struct ApprovalSpec { pub token: Address, pub spender: Address, pub standard: TokenStandard, pub amount: U256 }  // erc721: amount = token id
pub enum TokenStandard { Erc20, Erc721 }
pub struct PreconditionOutcome { pub name: String, pub key: Option<String>, pub holds: Observed<bool>, pub reason: String }
pub enum GateOutcome { Open, Deferred { earliest_unix: u64, reason: String } }
pub enum Completion { Immediate, Deferred }
pub enum Reversibility { Reversible, LockedUntil(u64), Permanent, QueuedExit { delay_secs: u64 } }   // committed in the intent id (DD-46)
pub struct RecipeHandle { pub resource: ResourceTypeRef, pub action: TransitionKey }
```

**Enforcement** (`enforcement.rs`), declared by providers, assigned by `hpm-lowering`, checked by `hpm-sim`:

```rust
pub struct DeclaredBound { pub call: u16, pub kind: BoundKind, pub by: BoundSource }
pub enum BoundKind {
    MaxSpent { asset: AssetId, amount: U256 },
    MinReceived { asset: AssetId, amount: U256, class: YieldClass },
    Deadline { unix: u64 },
    Recipient { address: Address },
    CodeIdentity { address: Address, pin: CodeIdentity },
}
pub enum BoundSource { Arg { path: ArgPath }, TxValue, Allowance { approval_call: u16 }, None }
pub struct ArgPath(String);                            // "amount", "params.amount0Min", "params[0].recipient"
pub enum EnforcementMode {
    BatchGuard { guard_call: u16, check: GuardCheckRef },
    NativeArg { call: u16, path: ArgPath },
    NativeCheck { call: u16, command: u16 },
    Allowance { approval_call: u16 },                 // max spent only: the step's own exact approval caps what the consumer can pull (ERC-4626 mint)
    SimulationGateOnly(SimOnlyReason),
}
pub enum SimOnlyReason {
    CodeIdentityOnEoa, ProxyImplementationSlot, NativePrecompile, NonTokenReceipt,
    ProtocolRateOnEoa,                                    // only for RateKind::Fixed on a manifest-pinned target (DD-42)
    NoDeadlineArg,                                        // non-market EOA step without a deadline argument; cancelled at expiry (DD-42)
}
pub struct GuardCheckRef { pub section: GuardSection, pub index: u16 }
pub enum GuardSection {
    Deadline, Codehash, Beacon, BalanceFloor, ZeroAllowance,
    MaxSpend, BalanceDelta,                               // calldata pre-balance; schema-1.x bundles only
    SnapshotMaxSpend, SnapshotBalanceDelta,               // relative to snapshotBalances at the batch start; schema 2.0.0 (DD-19)
}
pub struct StepBound { pub bound: BoundKind, pub mode: EnforcementMode }
```

**Intents** (`intent.rs`), built by `hpm-flow`:

```rust
pub struct IntentIndex(pub u32);
pub struct BucketId(pub B256);                         // H(policy name, leg, destination, sorted input keys)
pub struct Intent { pub index: IntentIndex, pub kind: IntentKind, pub status: IntentStatus, pub inputs: Vec<BucketInput> }
pub enum BucketInput {                                 // DD-32
    Earmark { key: EarmarkKey, asset: AssetId, amount: u128 },
    Projected { key: ProjectedKey, asset: AssetId, amount: u128 },   // atomic holder only; amount already net of the haircut
}
pub struct ProjectedKey { pub source: ResourceAddress, pub origin: Address, pub leg: u16 }
pub enum IntentKind {
    Transition(Box<ResolvedTransition>),               // boxed: large variant (§4 "Lint-shaped types")
    Approve(ApprovalSpec),
    Revoke(ApprovalSpec),                              // leftover allowance (drift) set to zero
    Swap(SwapIntent),
    Transfer(TransferIntent),                          // distribute leg to a recipient
    StateOnly(StateOp),
}
pub struct SwapIntent { pub venue: String, pub leg: SwapLegSpec, pub bucket: Option<BucketId> }
pub struct TransferIntent { pub recipient: String, pub to: Address, pub asset: AssetId, pub amount: U256 }   // amount: the exact payout route_fill admits after routing (§5.4.5)
pub enum StateOp {
    Unmanage { resource: ResourceAddress, ends_at: Option<u64> }, Forget { resource: ResourceAddress },
    ResplitEarmarks { policy: String, from: PolicyId, to: PolicyId },  // legs changed (DD-39)
    ReleaseEarmarks { policy: String, reason: ReleaseReason },        // W6114; one op per removed policy, one per (policy, source) detached
}
pub enum ReleaseReason {                               // not Copy
    PolicyRemoved,                                     // every unspent earmark of the policy
    SourceRemoved { source: ResourceAddress },         // only that source's: removed, or no longer attaching the policy (DD-48)
}
pub enum IntentStatus {
    Executable,
    Deferred { earliest_unix: u64, reason: String },
    Blocked { code: DiagCode, reason: String },
    NextRound { reason: NextRoundReason },
}
pub enum NextRoundReason { AwaitsBoundId, AwaitsUnenforcedProceeds, AwaitsSettlement }
pub struct Bucket {
    pub id: BucketId, pub policy: String, pub policy_id: PolicyId, pub leg: u16, pub destination: BucketDestination,
    pub inputs: Vec<BucketInput>, pub target: BucketTarget, pub opened_by: RoundOpener,
}
pub enum RoundOpener { DueHarvest, HarvestEarmarks }  // HarvestEarmarks: Spendable ones only; Residual inputs ride only in an opened round (DD-39)
pub enum BucketTarget { Single(AssetId), Pair { token0: AssetId, token1: AssetId } }   // Pair: split by the clmm_pair funding rule
pub enum BucketDestination { Position(ResourceAddress), Recipient(String), Hold }
pub struct IntentSet { pub intents: Vec<Intent>, pub buckets: Vec<Bucket>, pub spend_ceilings: BTreeMap<(Chain, AssetId), U256> }   // serde_pairs
pub struct PayoutCandidate { pub bucket: BucketId, pub recipient: String, pub to: Address }
pub type ProvenLegs = BTreeMap<(ProjectedKey, AssetId), ProvenLegMinimum>; // serde_pairs
pub struct ProvenLegMinimum { pub minimum: u128, pub proof: B256, pub check: CoverageCheck }
pub enum CoverageCheck { ProducerBound { bound: u16 }, GuardPrefix { min_delivery: u128 } }
pub struct RoundDraft { pub intents: IntentSet, pub payouts: Vec<PayoutCandidate>, pub proven_legs: ProvenLegs }
pub struct FinishedRound { pub intents: IntentSet, pub round: RoundPlan }
pub struct LegCoverage {
    pub asset: AssetId, pub key: ProjectedKey, pub evidence: ProvenLegMinimum,
    pub producer: IntentIndex, pub debits: Vec<ProjectedDebit>,
}
pub struct ProjectedDebit { pub consumer: IntentIndex, pub amount: u128 }
pub struct BoundLegCoverage {
    pub asset: AssetId, pub key: ProjectedKey, pub evidence: ProvenLegMinimum,
    pub producer_call: u16,
    pub debits: Vec<BoundProjectedDebit>,
}
pub struct BoundProjectedDebit { pub consumer: IntentIndex, pub site: BoundDebitSite, pub amount: u128 }
pub enum BoundDebitSite { Call(u16), SwapLeg { batch: u16, leg: u16 } }
pub enum BoundUnit { Call(u16), SwapBatch(u16) }       // in execution order before inserting prefix and final guard calls
pub struct RoundPlan {                                 // produced by FlowPlanner::finish_v2, consumed by the binder
    pub order: Vec<IntentIndex>,                       // executable intents in execution order
    pub bucket_amounts: BTreeMap<BucketId, U256>,      // earmarked inputs already in the target asset + Σ enforced swap minimums
    pub coupled_increase: BTreeMap<ResourceAddress, U256>,
    pub coverage: Vec<LegCoverage>,                   // one tuple per admitted projected key and asset
    pub swap_groups: Vec<SwapGroup>,                   // one per (venue, round)
}                                                      // pair splits enter earlier, through RequestQuantity::Pair (DD-21)
pub struct SwapGroup { pub venue: String, pub legs: Vec<IntentIndex>, pub checks: Vec<BalanceCheckSpec> }
```

**Inventory** (`inventory.rs`), computed by `hpm-runtime`, consumed by `hpm-flow`:

```rust
pub struct InventoryKey { pub chain: Chain, pub account: Address, pub asset: AssetId }
pub struct InventoryEntry { observed: Observed<U256>, reserved: U256, held: U256, earmarked: U256, free: Free }   // private; Serialize only
impl InventoryEntry {
    pub fn new(observed: Observed<U256>, reserved: U256, held: U256, earmarked: U256) -> Self;   // computes `free` with checked math
    pub fn observed(&self) -> &Observed<U256>; pub fn reserved(&self) -> U256; pub fn held(&self) -> U256;
    pub fn earmarked(&self) -> U256; pub fn free(&self) -> &Free;
}
pub enum Free {
    Available(U256),                                   // observed − reserved − held − earmarked
    Overcommitted { deficit: U256 },                   // the claims exceed the balance (an overflowing sum saturates the deficit at U256::MAX)
    Unavailable,                                       // the balance read is Observed::Unavailable
}
pub struct Inventory { entries: BTreeMap<InventoryKey, InventoryEntry> }   // private; built only by compute_inventory; Serialize only
impl Inventory { pub fn get(&self, key: &InventoryKey) -> Option<&InventoryEntry>; pub fn iter(&self) -> impl Iterator<Item = (&InventoryKey, &InventoryEntry)>; }
pub enum InventoryHold {
    InFlight { executable: ExecutableId, key: InventoryKey, amount: U256, broadcast_block: u64 },
    ActiveRun { run: RunId, key: InventoryKey, amount: U256 },
    OutstandingSafeTx { safe_tx_hash: B256, key: InventoryKey, amount: U256 },
}
pub struct ReservePolicy { pub reserves: BTreeMap<InventoryKey, U256> }   // gas reserve and account reserves (serde_pairs)
```

**Records** (`state.rs`), stored by `hpm-runtime::state` (§8 gives keys and transitions):

```rust
pub struct BindingRecord {
    pub schema_version: u16, pub workspace: String, pub address: ResourceAddress, pub type_ref: ResourceTypeRef,
    pub chain: Chain, pub holder: Address, pub identity: BindingIdentity, pub management: Management,
    pub origin: BindingOrigin, pub basis: Option<U256>, pub last_intent: Option<IntentId>,
    pub finality: Finality, pub updated_at_block: u64,
    pub operators: Option<OperatorScan>,               // bound resources only (DD-45)
}
pub enum Management { Managed, Unmanaged }
pub struct OperatorScan { pub collection: Address, pub approved: Vec<Address>, pub scanned_to_block: u64 }
pub enum BindingIdentity { Derived { key_digest: B256 }, Bound { id: U256 } }
pub enum BindingOrigin { Imported { block: u64 }, Created { tx_hash: B256 } }
pub enum Finality { Settled { block: u64, block_hash: B256 }, Final }
pub struct PendingRecord {
    pub schema_version: u16, pub executable: ExecutableId, pub run: RunId, pub intent: IntentId, pub step: u16, pub chain: Chain,
    pub holder: Address, pub kind: PendingKind, pub rules: ReceiptRules, pub spends: Vec<(AssetId, U256)>,
    pub state: PendingState,
}
pub enum PendingKind {
    Create { resource: ResourceAddress }, Update { resource: ResourceAddress }, Destroy { resource: ResourceAddress },
    Harvest { resources: Vec<ResourceAddress> }, Swap { buckets: Vec<BucketId> }, Approval, Revoke,
    Transfer { recipient: String }, DeferredRequest { resource: ResourceAddress },
    SafeBatch { safe: Address, safe_nonce: U256 }, ApproveHash { safe: Address, safe_tx_hash: B256 },
}
pub enum PendingState {
    Written { signed_tx_hash: Option<B256> },          // None for a Safe batch before its signatures are complete
    Exported { nonce: ExportNonce, exported_at_block: u64 },   // --unsigned-out, or a signed SafeTx handed out; recovered by nonce or ExecutionSuccess logs
    Broadcast { tx_hash: B256, nonce: u64 },
    Included { tx_hash: B256, block: u64, block_hash: B256, success: bool },
    Settled { block: u64 },
    ReconciliationRequired { tx_hash: B256, block: u64, block_hash: B256, code: DiagCode },
    Reverted { tx_hash: B256, block: u64 },
    Dropped { reason: DropReason },
    Abandoned,
}
pub enum ExportNonce { Eoa(u64), Safe(U256) }                       // account nonce of an EOA envelope, Safe nonce of a SafeTx
pub enum DropReason { NonceConsumedByOther, ReorgedOut, Expired }   // Expired: the cancel self-send at the same nonce landed (DD-42)
pub struct EarmarkRecord {
    pub schema_version: u16, pub key: EarmarkKey, pub policy: String, pub policy_id: PolicyId, pub source: ResourceAddress,
    pub origin: Address, pub origin_assets: Vec<AssetId>, pub asset: AssetId, pub received: u128, pub leg: u16,
    pub kind: EarmarkKind,
    pub locked_to: Option<BucketDestination>,          // set for swap-surplus Residual earmarks (already destined)
    pub reserved: Option<(RunId, u128)>, pub spent: Vec<EarmarkSpend>,
    pub state: EarmarkState, pub block: u64, pub block_hash: B256, pub timestamp: u64,
}
pub enum EarmarkKind { Harvest, Residual }              // DD-39
pub enum EarmarkState { Unsettled, Spendable, Exhausted }
pub struct EarmarkSpend { pub run: RunId, pub executable: ExecutableId, pub amount: u128, pub tx_hash: B256, pub timestamp: u64, pub destination: SpendDestination }
pub enum SpendDestination { Bucket(BucketDestination), Resplit { to: PolicyId }, Released }
pub struct ApplyRun { pub schema_version: u16, pub run: RunId, pub intent: IntentId, pub artifact: PlanArtifact, pub next_step: u16, pub state: RunState, pub started_at_unix: u64 }
pub enum RunState { Active, AwaitingSignatures, Finished, Aborted { code: DiagCode, reason: String } }
pub struct StateSnapshot {
    pub bindings: BTreeMap<ResourceAddress, BindingRecord>,
    pub pending: Vec<PendingRecord>, pub earmarks: Vec<EarmarkRecord>, pub runs: Vec<ApplyRun>,
}
```

Earmark invariant (checked on every write with `hpm_kernel::verify_round_conservation`): `received = remaining + reserved + Σ spent`, `remaining ≥ 0`. A re-split or release records a spend (`SpendDestination::Resplit` or `Released`), so the invariant also covers policy edits.

**Receipt rules** (`receipt.rs`), compiled by `hpm-hcl`, persisted in `PendingRecord.rules`, decoded by the pure `model::receipt_decode::decode_logs` (PR-40) that both `hpm-runtime::receipts` and `hpm-sim::proceeds` call (`hpm-sim` cannot depend on `hpm-runtime`):

```rust
pub struct ReceiptRules { pub binds: Option<IdBindingRule>, pub yields: Vec<YieldRule>, pub outputs: Vec<OutputRule> }
pub struct IdBindingRule { pub emitter: Address, pub to: Address }              // ERC-721 Transfer(0, to, id): exactly one
pub struct YieldRule {
    pub source: ResourceAddress, pub policy: Option<PolicyId>,
    pub event: alloy_json_abi::Event,                                            // from a manifest ABI
    pub emitters: BTreeMap<Address, Address>,                                    // emitter -> origin (e.g. reward manager -> pool)
    pub filter: Vec<(String, AbiValue)>,                                         // e.g. tokenId = id, recipient = holder
    pub asset_field: Option<String>, pub amount_field: String,
    pub native_alias: Option<Address>,                                           // token value booked as native ETH
    pub program_assets: BTreeMap<(Address, U256), AssetId>,                      // (emitter, programId) -> token
}
pub struct OutputRule { pub token: AssetId, pub to: Address, pub bucket: BucketId, pub enforced_min: U256 }  // one per (executable, bucket) whose swaps there output `token`, enforced_min = Σ their min_out; surplus is measured per (receipt, token) and split at settlement (§5.3.5)
pub struct Proceed { pub source: ResourceAddress, pub origin: Address, pub asset: AssetId, pub amount: U256, pub log_index: u32 }
```

**Executables and approval** (`executable.rs`, `approval.rs`):

```rust
pub struct BoundCall {
    pub index: u16, pub chain: Chain, pub intent: IntentIndex,
    pub target: Address, pub value: U256, pub calldata: Bytes,
    pub bounds: Vec<DeclaredBound>, pub pins: Vec<(Address, CodeIdentity)>,
    pub approval: Option<ApprovalSpec>,                // Some iff this call is an approve (standard known)
    pub verify: Vec<ReadBackSpec>,
}
pub struct ReadBackSpec { pub name: String, pub target: Address, pub calldata: Bytes, pub expect: AbiValue, pub reason: String }
pub struct PoolKindSlug(String);                      // text form of hpm-pool-state's PoolKindTag; compared as data, never matched (§2.2)
pub enum LegKind { Pool { pool_kind: PoolKindSlug, pools: Vec<Address> }, WrapNative }   // WrapNative: the weth venue's 1:1 deposit()
pub struct SwapLegSpec { pub kind: LegKind, pub token_in: AssetId, pub token_out: AssetId, pub amount_in: U256, pub min_out: U256 }
pub struct BalanceCheckSpec { pub asset: AssetId, pub owner: Address, pub min_balance: U256 }
pub struct SwapBatchLeg { pub intent: IntentIndex, pub spec: SwapLegSpec }
pub struct SwapBatchSpec {
    pub venue: VenueSpec, pub holder: Address, pub legs: Vec<SwapBatchLeg>, // ascending finalized IntentIndex
    pub checks: Vec<BalanceCheckSpec>, pub deadline: u64,
}
pub struct VenueSpec {
    pub name: String, pub chain: Chain, pub pool_kinds: Vec<PoolKindSlug>, pub kind: VenueKind,
    pub eligibility: Option<EligibilityTemplate>,      // None only for a venue without pools (LegKind::WrapNative)
    pub twap: Option<ReadTemplate>, pub fee_cap: Option<ReadTemplate>,
}
pub struct EligibilityTemplate { pub read: ReadTemplate, pub accept: EligibilityPredicate }   // venue `eligibility { pool_registered = … }` (§3.3)
pub enum EligibilityPredicate { NonZeroAddress, True }                 // the read returns an address that must be non-zero, or a bool that must be true
pub struct ReadTemplate { pub selector: [u8; 4], pub input: String, pub output: AbiShape, pub pin: CodeIdentity }   // instantiated per pool by hpm-hcl
pub enum AbiShape {                                   // model/abi.rs: data only; hpm-hcl builds it from ABI params and converts it to DynSolType
    Scalar(AbiScalar), Tuple(Vec<(Option<String>, AbiShape)>), Array(Box<AbiShape>), FixedArray(Box<AbiShape>, u16),
}
pub enum AbiScalar { Bool, Uint(u16), Int(u16), Address, FixedBytes(u8), Bytes, String }
pub enum VenueKind { CommandBatch(CommandBatchSpec), PerLeg(PerLegSpec) }
pub struct CommandBatchSpec {
    pub target: Address, pub selector: [u8; 4], pub forbidden_flags: u8,
    pub exact_in: BTreeMap<PoolKindSlug, CommandLayout>, pub balance_check: CommandLayout, pub wrap_native: Option<CommandLayout>,
}
pub struct CommandLayout { pub id: u8, pub input: String, pub fields: Vec<CommandField> }   // input: a DynSolType tuple string
pub enum CommandField { Pools, TokenIn, AmountSpend, PayerIsUser, MinOut, Recipient, Asset, Owner, MinBalance, Amount }
pub struct PerLegSpec { pub target: Address, pub selector: [u8; 4], pub input: String, pub fields: Vec<CommandField>, pub deadline_wrapper: Option<[u8; 4]> }

pub struct SealedExecutable {
    pub id: ExecutableId, pub step: u16, pub chain: Chain, pub envelope: Envelope,
    pub bounds: Vec<StepBound>, pub code_pins: Vec<SealedCodePin>, pub gas_ceiling: u64,
    pub deadline: u64, pub verify: Vec<ReadBackSpec>, pub intents: Vec<IntentIndex>,
    pub coverage: Vec<SealedLegCoverage>,             // empty on an EOA and for batches without projected debits
}
pub struct SealedLegCoverage {
    pub key: ProjectedKey, pub asset: AssetId, pub evidence: ProvenLegMinimum,
    pub producer: IntentIndex, pub producer_inner: u16, pub enforcing_inner: u16,
    pub debits: Vec<SealedProjectedDebit>,
}
pub struct SealedProjectedDebit { pub consumer: IntentIndex, pub inner: u16, pub command: Option<u16>, pub amount: u128 }
pub enum Envelope { Eoa(EoaTx), Safe(Box<SafeExecutable>) }           // boxed: large variant
pub struct EoaTx { pub from: Address, pub nonce: u64, pub to: Address, pub value: U256, pub data: Bytes }
pub struct SafeExecutable { pub safe: SafePin, pub submitter: Address, pub tx: SafeTx, pub safe_tx_hash: B256, pub inner: Vec<MultiSendCall> }
pub enum SafeTx {                                               // safeTxGas = baseGas = gasPrice = 0 and gasToken = refundReceiver = 0
    Batch { multisend: Address, data: Bytes },                  // value 0, DELEGATECALL to the pinned MultiSendCallOnly
    Rejection,                                                  // value 0, CALL to the Safe itself, empty data (nonce burn)
}                                                               // no other shape is representable; the nonce is SafeExecutable.safe.nonce
pub struct MultiSendCall { pub to: Address, pub value: U256, pub data: Bytes }   // operation CALL only

pub struct PlanArtifact {
    pub schema: String,                                // "hpm.plan/2"
    pub intent_id: IntentId, pub workspace: String, pub desired_digest: B256, pub mandate_hash: B256,
    pub providers: Vec<(String, B256)>, pub account: AccountStack, pub blocks: BTreeMap<Chain, BlockRef>,
    pub intent_set: IntentSet,                         // canonical: apply recomputes the intent id from it (DD-36)
    pub intents: Vec<IntentView>, pub next_round: Vec<IntentView>,
    pub executables: Vec<SealedExecutable>, pub simulation: Vec<StepSimulation>,
    pub approval: PlanApproval,
}
pub struct PlanApproval {
    pub intent_id: IntentId, pub executables: Vec<ApprovedExecutable>,   // in execution order
    pub fee_ceilings: BTreeMap<Chain, FeeCeiling>,
    pub cancel_fee_ceilings: BTreeMap<Chain, FeeCeiling>,  // for the 0-value self-send that cancels an expired EOA transaction (DD-42)
    pub expires_at_unix: u64, pub digest: RunId,       // the approval digest is the run id (DD-38)
}
pub struct ApprovedExecutable { pub id: ExecutableId, pub gas_ceiling: u64 }
pub struct FeeCeiling { pub max_fee_per_gas: u128, pub max_priority_fee_per_gas: u128 }
pub struct GateCertificate {
    pub executable: ExecutableId, pub intent: IntentId, pub plan_block: BlockRef, pub gate_block: BlockRef,
    pub signed_tx_hash: Option<B256>, pub gas_used: u64, pub outcome_digest: B256,
}
```

`IntentView` and `StepSimulation` are render-oriented copies (resource address, transition, amounts, status, enforcement modes, reversibility label, gas, predicted deltas and proceeds) for the CLI and the artefact; they carry no information the intent id depends on that is not also in `IntentSet`. `apply` never trusts `PlanArtifact.intent_id`, the executable ids or `approval.digest`: it recomputes all three from `intent_set`, the executables and the ceilings, and compares.

**Planning seam types** (`plan.rs`; used by flow, runtime and routing; previously named but undefined):

```rust
pub struct HolderRef { pub chain: Chain, pub holder: Address }
pub enum Credit { Reserved, EnforcedByBound, GuardBatch, Unenforced }            // TokenObligation.credit (§5.4.5)
pub struct RouteQueryId(pub u32);
pub struct RouteQuery { pub id: RouteQueryId, pub holder: HolderRef, pub kind: RouteQueryKind, pub demand: RouteDemand }
pub enum RouteDemand { Intent(IntentIndex), Payout(BucketId) }
pub enum RouteQueryKind {
    SpendBucket { bucket: BucketId, asset_in: AssetId, amount_in: U256, asset_out: AssetId },
    CoverDeficit { asset_in: AssetId, asset_out: AssetId, amount_out: U256 },
}
pub struct RouteAnswers { pub answers: BTreeMap<RouteQueryId, RouteAnswer> }    // keyed by RouteQuery.id
pub enum RouteAnswer { Routed { venue: String, legs: Vec<SwapLegSpec>, amount_in: U256, min_out: U256 }, Unroutable { reason: String } }
pub struct VenueSeeds { pub pools: BTreeMap<String, Vec<Address>> }             // venue -> candidate pools for the snapshot
pub struct YieldClassMap { pub by_call: BTreeMap<(u16, AssetId), (YieldClass, RateKind)> }   // lowering input (§5.8), serde_pairs
pub struct PlanInputs {                                                          // INV-DS-10 is stated over its digest
    pub desired_digest: B256, pub providers_digest: B256, pub mandate_hash: B256, pub observed_digest: B256,
    pub snapshot_hash: Option<B256>, pub records_digest: B256, pub cost_model_digest: B256,
    pub harvest_inputs_digest: Option<B256>, pub now_unix: u64,                       // commits preview eligibility, projections, leg coverage and blocked harvests. now = the pinned block's timestamp
}
```

`Prepared` is `hpm-flow`'s typestate between `FlowPlanner::prepare` and `finish` (private fields; exposes `route_queries() -> &[RouteQuery]`). `PreparedRound` privately owns the v2 draft alongside that prepared graph and exposes the same query slice.

---
## 5. Crate designs

Each subsection lists the new files (the owning work package edits only these, plus the named existing lines), the public seam, the behaviour that is not obvious from the types, and the tests that must exist. All new code obeys AGENTS.md §1: no `dyn`, no `unsafe`, no `unwrap`/`expect`/`panic!`/`as` outside tests, checked integer math (`#![deny(clippy::arithmetic_side_effects)]` crate-wide where the crate already has it, else at the top of every new module file, §4 "Checked arithmetic"), typed errors with a `diag_code()`.

### 5.1 `hpm-hcl`

**Files.** `src/v2/{mod,account,mandate,desired,policy,recipient}.rs`, `src/provider/{mod,schema,namespaces,venue,receipt,discover,estimate,drift,object,settle}.rs` (one file per feature, so parallel PRs never share one), `src/abi_shape.rs`, `src/recipe/{mod,eval,builtins}.rs`, `src/observe.rs`, `src/resolve.rs`, `src/bind.rs`, `src/import.rs`. `compiler.rs` changes only by one hook that calls `v2::compile_v2` when `schema_version = "2.0.0"`; the v2 pass list in `v2/mod.rs` has a single owner at a time (§13.2). `v2/policy.rs` compiles every `policy` block and every position's `compound` block (both forms, DD-48) into `CompiledPolicy`s with their `sources`; `v2/desired.rs` hands each `compound` block to it. `contracts.rs` gains `output_params` and named-tuple encoding; `template.rs` exports the module alias map.

**Seam.**

```rust
pub enum CompiledFile { V1(CompiledProgram), V2(CompiledStrategy) }
pub fn compile_any(source: &str, opts: &CompileOptions) -> CompileOutcomeAny;   // diagnostics + Option<CompiledFile>
pub struct CompiledStrategy { pub desired: DesiredState, pub providers: ProviderLibrary, pub program_digest: B256 }
impl CompiledStrategy { pub fn mandate(&self) -> Result<&MandateV2, DiagCode>; }   // the plan mandate: the only entry of desired.mandates, else E5050 (DD-50)
impl ProviderLibrary {
    pub fn specs(&self) -> &ResourceSpecs;
    pub fn module_hashes(&self) -> &[(String, B256)];               // sorted by source
    pub fn venues(&self, chain: Chain) -> impl Iterator<Item = &VenueSpec>;
    pub fn venue_seeds(&self, chain: Chain, desired: &DesiredState) -> VenueSeeds;   // pools for the router snapshot
    pub fn venue_reads(&self, chain: Chain, pools: &[(Address, PoolKindSlug)], window_secs: u32) -> ReadBatch;   // twap, fee caps and eligibility
    pub fn decode_venue_reads(&self, chain: Chain, results: &[ReadResult]) -> VenueFacts;  // ticks, fee caps, eligibility; Unavailable on revert
    pub fn digest(&self) -> B256;
}
pub struct VenueFacts {
    pub mean_tick: BTreeMap<Address, Observed<i32>>, pub fee_cap_ppm: BTreeMap<Address, Observed<u32>>,
    pub eligible: BTreeMap<Address, Observed<bool>>,   // EligibilityPredicate applied to the read; the only source of allowed_pools (§5.5)
}

// Sans-IO sessions; the runtime executes every ReadBatch at the session's pinned block.
pub struct ObservationSession<'a> { /* private */ }
impl<'a> ObservationSession<'a> {
    pub fn new(s: &'a CompiledStrategy, records: &'a StateSnapshot, blocks: &BTreeMap<Chain, BlockRef>) -> Result<Self, ObserveError>;
    pub fn next_batch(&mut self) -> Option<ReadBatch>;
    pub fn ingest(&mut self, results: Vec<ReadResult>) -> Result<(), ObserveError>;
    pub fn finish(self) -> Result<ObservationParts, ObserveError>;
}
pub struct ObservationParts {
    pub resources: BTreeMap<ResourceAddress, ResourceObservation>,
    pub balances: BTreeMap<(Chain, Address, AssetId), Observed<U256>>,
    pub allowances: BTreeMap<(Chain, Address, Address, Address), Observed<U256>>,
    pub nft_approvals: BTreeMap<(Chain, Address, U256), Observed<Address>>,
    pub code: BTreeMap<(Chain, Address), CodeIdentity>,
}
pub struct TransitionResolver<'a> { /* private */ }                // pre-route: consumes, yields, approvals, preconditions, gates
impl<'a> TransitionResolver<'a> {
    pub fn new(s: &'a CompiledStrategy, obs: &'a ObservedState, reqs: Vec<TransitionRequest>, deadline: u64) -> Self;   // moves the requests in
    pub fn next_batch(&mut self) -> Option<ReadBatch>;              // quotes that need no plan amount
    pub fn ingest(&mut self, results: Vec<ReadResult>) -> Result<(), ResolveError>;
    pub fn finish(self) -> Vec<Result<ResolvedTransition, ResolveError>>;
}
pub struct CallBinder<'a> { /* private */ }                         // post-route: quotes with final amounts, vars, calldata
impl<'a> CallBinder<'a> {
    pub fn new(s: &'a CompiledStrategy, obs: &'a ObservedState, set: &'a IntentSet, round: &'a RoundPlan, deadline: u64) -> Self;
    pub fn next_batch(&mut self) -> Option<ReadBatch>;
    pub fn ingest(&mut self, results: Vec<ReadResult>) -> Result<(), BindError>;
    pub fn finish(self) -> Result<BoundRound, BindError>;
}
pub struct BoundRound {
    pub calls: Vec<BoundCall>, pub swap_batches: Vec<SwapBatchSpec>, pub order: Vec<BoundUnit>,
    pub coverage: Vec<BoundLegCoverage>, pub blocked: Vec<(IntentIndex, DiagCode, String)>,
}
pub fn evaluate_import(s: &CompiledStrategy, addr: &ResourceAddress, obs: &ResourceObservation) -> ImportVerdict;  // Owned | NotOwned | Refused { name, reason }
```

`CompiledStrategy`'s fields are public and `DesiredState.mandates` is a map (PR-13 as built), so a strategy built by hand or deserialised can hold no mandate or two, although the compiler never emits one (`E5050`): `mandate()` then returns `E5050` instead of panicking, and `observe`, `plan_desired` and `apply_run`, which take the mandate, fail closed with it before any read (revision 5.1 review).

**ABI shapes** (`abi_shape.rs`). `ResolvedAbiCall` keeps `output_params: Vec<alloy_json_abi::Param>`. The data type `AbiShape` (a closed tree of `AbiScalar` leaves, `Tuple(Vec<(Option<String>, AbiShape)>)`, `Array` and `FixedArray`) lives in `hpm_execution_ir::model` (§4.2), because `ReadTemplate.output` uses it and `hpm-hcl` depends on `hpm-execution-ir`, not the reverse. `abi_shape.rs` builds it from params with component names, converts it with `to_dyn_sol_type(&AbiShape) -> DynSolType`, and `decode_outputs(&[u8], &AbiShape) -> Result<AbiValue, AbiShapeError>` uses `DynSolType::abi_decode_sequence`; projections (`.field`, `[i]`, `.0`) are typed at compile time. Encoding accepts a recipe tuple value whose fields are matched by component name (missing or extra field is `E3101`), replacing positional-only `const_value_to_dyn_sol_value` for recipes.

**Recipe IR** (`recipe/`). `RecipeExpr` is a closed enum (literal, root reference, field, index, unary, binary, conditional, list and map comprehension, builtin call, ABI call site). `typecheck(&RecipeExpr, &Env) -> Result<TypedExpr, Diagnostic>` runs at compile time; `eval(&TypedExpr, &Scope) -> Result<RecipeValue, RecipeError>` is pure and allocation-bounded (comprehensions capped at 256, `E2112`). Builtins dispatch through a `match` on `BuiltinId`. Numeric builtins call `hpm-kernel`.

**Observation session** (`observe.rs`).
1. Instances: every desired resource on every pinned chain. A bound resource without a binding observes only reads that do not use `self.id`, plus its `discover` expression; its `present` is `Known(false)` and the diff decides from `discovered` (DD-40).
2. Reads form a DAG per instance; a layer is every read whose inputs are available. `for_each` reads expand when their input is known. Identical reads across instances deduplicate by `ReadCallId`.
3. Every read with a `target` adds a `ReadKind::Code` for that target in the same layer; the pin is checked on ingest (§3.3 pin table). A `clone_of(c)` pin also adds a `ReadKind::Code` of `c`, the implementation, to the same layer, so both runtime bytecodes come from the pinned block, as `hpm_registry::verify_live_contract`'s EIP-1167 path needs them: the target's code must be the 45-byte clone of `c`, and `c`'s own code must pass its manifest pin, so a matching clone whose implementation fails its pin fails the pin (revision 5.1, P2-2). `ProviderLibrary::venue_reads` follows the same rule for a venue `twap` template pinned `clone_of(c)`. A failed pin makes every dependent value `Unavailable(CodePin)` (§4.2), which the diff turns into `E6101` (§5.4.1). Every weights key equal to the `address` of an object of the attribute's `object_kind` (a named pool, DD-49) adds a `ReadKind::Code` of that address, and one of the implementation its manifest entry clones (`cl_pool_impl` for every pool Appendix A.7 publishes by name, unless the A.7 fallback pins another implementation), to the first layer. `ProviderLibrary` (private to hpm-hcl) keeps, per resource type and weights attribute with `object_kind`, a map from each published object's address to the `contract` its `address` field names, so the read is checked against that contract's manifest pin (`CodeIdentity::Manifest { id, codehash }`, the `manifest()` rule with its EIP-1167 implementation; the model's `ObjectField::Address` keeps only the address). A mismatch makes `attrs[<attr>]` `Unavailable(CodePin)`, which blocks every request that writes the attribute (`E6101`; revision 5.1, P1-1): its own `update`, and every action whose `followed_by` names it (§5.4.3), so an `aero.stake` `increase` or `update "term"` is blocked with its allocation; the blocked entry also stops the stake's harvest (§5.4.1 "Harvests"). These code reads use no id, so an instance without a binding, such as a stake the plan would create from `initial`, makes them too, and a mismatch blocks its create (§5.4.1). Any other key carries no pin of its own (§9.4 "Pool keys").
4. When reads are done: evaluate `present`, `state`, `drift`, `valuation`, harvest `estimate`s, `absorbs`, the harvest's `origin_assets` and `discover` for this instance (DD-40, architecture fix B2).
5. **NFT custody** (DD-45, ERC-721 standard, engine-level): for every bound resource with an id, read `getApproved(id)`, a `ReadKind::Logs` scan of `ApprovalForAll(holder, *, *)` on the collection from the binding's `operators.scanned_to_block + 1` (or the manifest entry's `first_block` at import), and `isApprovedForAll(holder, op)` for every operator ever approved.
6. A final layer reads balances (ERC-20 `balanceOf`; native through `ReadKind::NativeBalance`) for every asset that appears in a desired attribute, `initial`, a leg `as`, an outflow cap, a consumes/approve list or an estimate, plus the base currency; and allowances (`allowance(owner, spender)`, `getApproved(id)` for ERC-721) for every approve entry that evaluates from reads.

**Resolution** (`resolve.rs`) evaluates, per request: `consumes`, `yields`, `approve`, `preconditions` (those that do not use `quote`/`vars`), `gate`, `followed_by`, `completion`, `reversibility` (an expression, DD-46), `receipt_rules`, `gas_hint`. Amounts that come from a bucket stay `FlowAmount::Bucket`. For `funding = clmm_pair`, `plan.amount0`/`plan.amount1` come from `RequestQuantity::Pair` or `PairBucket`, which the runtime computed before this step (DD-21). Every `FlowSpec` records its `AmountSource`.

**Binding** (`bind.rs`) runs after routing with `RoundPlan` amounts: executes `quote`s at the same pinned block, evaluates `vars`, evaluates the remaining preconditions (a failure returns the intent in `blocked`, with every action whose `followed_by` update it is, §5.4.3; the runtime removes them and re-runs steps 9 to 13, loop (a), or steps 7 to 15 when a due harvest is among them, loop (d), §5.3.7), encodes each `call` into a `BoundCall` with its `bounds`, `pins` and `verify` specs, and turns each `SwapGroup` into a `SwapBatchSpec` (batch venue) or per-leg `BoundCall`s (per-leg venue). Gauge-style lists produced by `sort_by` are asserted strictly ascending after encoding (DD-11).

**Binding projected debits.** Use the finalized executable intents to bind each ordinary debit to the call that moves value and each packed swap debit to its exact `SwapBatchLeg`. An allowance call is not a debit. The binder returns `BoundRound.order` over calls and packed batches, preserving dependencies for every leg. Packing that would put a leg before its producer is refused. After routing, sum each consumer’s projected inputs by key and asset with checked arithmetic. Each sum must match exactly one debit entry. The binder rejects duplicate, missing or extraneous entries, a producer with a mismatched pin or receipt rule, and a leg that maps to a different asset, consumer or amount.

**Hashes.** `ProviderLibrary::digest = H("hpm.dev/v2/providers", sorted (source, sha256))`. `program_digest = H("hpm.dev/v2/program", desired digest, provider digest)`. `PolicyId = H("hpm.dev/v2/policy", name, version, legs canonical)`.

**DS-4 deletion.** `compound_apy_bps`, `optimal_compound_cadence`, `plan_compound_sweep`, their helpers (`eval.rs` ≈ :2715 to :4481 except `u256_isqrt`), `BUILTIN_SPECS` entries, `lib.rs:41-46` re-exports and `tests/compound_builtins.rs` (its conservation properties move to kernel proptests), together with every user: the compiled fence in `apps/docs/docs/pages/guides/hcl.mdx:30-51`, the builtin list in `guides/protocols.mdx:54-56`, the example-02 assertions in `bins/hpm-cli/tests/cli_integration.rs:1704`, and the `--var` uses of example 02 in `examples/README.md:14`, `README.md:98` and `guides/cli.mdx:180`.

**xtask.** New `xtask protocols pin [--check]` (`xtask/src/pin_protocols.rs`): re-hashes modules in topological order and rewrites `sha256 = "sha256:…"` in importing modules and `protocols/manifest.toml`; CI runs `--check`. It locates manifest pins through `toml::Spanned` and import pins through hpm-hcl's own parser (`parse_source`, top-level module blocks, the literal's span), so a commented-out or decoy pin is never rewritten; a pin that is not a plain double-quoted literal, a module that does not parse, a provider that imports anything and a `depends_on` that differs from the real imports fail closed, and pins are lowercase hex. Provider files must therefore stay parseable by hpm-hcl's parser, and a string literal's span keeps covering its quotes (task 14.2). PR-02's copy of the manifest model in `pin_protocols.rs` is replaced by `hpm_protocols` types when task 17.3 adds `ProtocolModuleKind::Provider`. Because provider files are new files that import nothing (DD-33), no v1 importer, example, docs fence or UI fixture changes in this change. `verify-protocols` reports v1 modules and providers separately, a resource count and an `executable` column, and compiles every provider in check mode (recipe typing against ABIs). `MIN_PROTOCOL_MODULES` stays 21 and counts v1 modules; providers have their own floor. `xtask docs check` compiles fenced HCL with `compile_any`, so public docs can show schema-2.0.0 HCL once DS-1 lands.

**Tests.** One integration binary per feature (`tests/desired_v2_{core,account,policy,foreach,weights,aero_cl,example04,by_origin}.rs`, `tests/sessions_v2_{core,swap,weights,stake,machine}.rs`) so parallel PRs never edit the same test file. Together they cover every row of §3.6 and §3.7 E1/E2/E3/E4/E5 codes positive and negative; example 01 v2 compiles; example 04 compiles from disk (read the file, never embed its addresses); provider recipes typecheck; observation sessions driven by canned `ReadResult`s produce the expected `ObservationParts` (proptest: batch order and duplicate reads do not change the result).

### 5.2 `hpm-rpc`

**Files.** `src/{client,multicall,types,lib}.rs`, `tests/rpc_client_tests.rs`.

```rust
impl ErpcClient {
    pub async fn multicall3_pinned_checked(&self, header: &SnapshotHeader, calls: &[MulticallRequest]) -> Result<Vec<MulticallResult>, RpcError>;
    pub async fn get_receipt_canonical(&self, chain: Chain, tx_hash: B256) -> Result<Option<CanonicalReceipt>, RpcError>;
    pub async fn get_logs_range_checked(&self, header: &SnapshotHeader, filter: alloy_rpc_types_eth::Filter, from_block: u64) -> Result<Vec<Log>, RpcError>;
    pub async fn find_tx_by_nonce(&self, chain: Chain, from: Address, nonce: u64, blocks: RangeInclusive<u64>) -> Result<Option<B256>, RpcError>;
}
pub struct CanonicalReceipt { pub receipt: alloy_rpc_types_eth::TransactionReceipt, pub header: SnapshotHeader }
impl RpcError { pub fn unavailable_reason(&self) -> Option<UnavailableReason>; pub fn is_payload_limit(&self) -> bool; }
```

- `multicall3_pinned_checked` appends `getBlockNumber()`, `getCurrentBlockTimestamp()` and `getLastBlockHash()` to every batch (added to the `sol!` block in `multicall.rs`, with `getEthBalance(address)` for native balances) and fails with `RpcError::BlockContextMismatch` unless they equal the header's number, timestamp and parent hash (`E6100`).
- `execute_multicall_slice` splits a batch only when `is_payload_limit()`; `ReorgDetected`, block-not-found and non-canonical errors return at once. Hash-pinned reads retry up to three times with 250 ms × attempt backoff on "unknown block" or "header not found" (eRPC consensus lag, DD-31).
- `get_receipt_canonical` moves the logic of `hpm-bridge/src/verifier.rs:2371-2433` onto the shared client pool, fetches the header of `receipt.block_hash` and checks it is canonical. The broadcaster and the bridge share the resulting client method. The bridge requires successful execution and the broadcaster records canonical reverts as reverted receipts.
- `classify_rpc_unavailable` (`hpm-indexer/src/discovery.rs:964`) becomes `RpcError::unavailable_reason`.
- `get_logs_range_checked` pages `eth_getLogs` in 10,000-block windows up to the pinned header and fails with `ReorgDetected` unless the header is still canonical afterwards; it serves `ReadKind::Logs` (operator scans, outflow-cap windows, Safe `ExecutionSuccess` recovery). `find_tx_by_nonce` scans full blocks in a bounded range for recovery of exported envelopes (§8.5). *(Revision 5.1; the search is revision 5.2's, P2-1.)* An outflow-cap window is `(c, t]` with cutoff `c = t ⊖ period_secs`, `n` and `t` the pinned header's number and timestamp and `⊖` subtraction saturating at 0 (`E5049` bounds the period only from below, so `period_secs > t` is possible). It starts at `w`, the first block whose timestamp is after `c`. Block timestamps never decrease, but a chain may produce several blocks per second and several blocks may share a timestamp (Arbitrum), so `w` has its own search, `hpm-runtime`'s `window_start` over the client's `fetch_snapshot_header` (task 46.2): (1) *bracket*: `d = min(n, period_secs)` and `lo = n − d`; while `timestamp(lo) > c` and `lo > 0`, double `d` (at most `n`) and set `lo = n − d`, which ends within 64 doublings; if `lo = 0` and `timestamp(0) > c` (a chain younger than the period), `w = 0`; (2) *search*: otherwise `timestamp(lo) ≤ c < t = timestamp(n)`, and a binary search over `(lo, n]` that keeps `timestamp(lo) ≤ c < timestamp(hi)` returns `w = hi`, the first block strictly after the cutoff, also when blocks before it share the cutoff's timestamp. A failed header read leaves the total absent (`E6001`, §5.4.2). The gate re-reads the window at its own block with the same search (§7.3 step 4). The client's `resolve_block_by_timestamp` is not used: it returns its low bound when that block's timestamp equals the target, which is not the latest block at that time when several share it, contrary to its documentation; task 19.1 corrects it (revision 5.2 erratum).

### 5.3 `hpm-runtime`

**Files.** `src/observe/{mod,executor,account,pin}.rs`, `src/pricing.rs`, `src/inventory.rs`, `src/state/{mod,store,tables,codec,recover}.rs`, `src/receipts.rs`, `src/pool_view.rs`, `src/route_bridge.rs`, `src/plan_v2.rs`, `src/apply.rs`, `src/import.rs`, `src/events.rs`. `runtime.rs` gains builder methods and thin delegating methods only. `config.rs` gains `RuntimeMode { Production, LocalFork }` read from `[runtime] mode` (DD-35), and derives `SettlementPolicy`, `ObservationTip` and `ClockSource { Wall, ChainHead }` from it; none of the three is independently configurable, so `ChainHead` can exist only on a verified local fork (§11.4).

#### 5.3.1 Observation executor

```rust
pub enum ObservationTip { Latest, LaggedBy(u64), Number(u64) }
pub async fn pin_headers(erpc: &ErpcClient, chains: &BTreeSet<Chain>, tip: ObservationTip) -> Result<BTreeMap<Chain, SnapshotHeader>, RuntimeError>;
pub async fn execute_batch(erpc: &ErpcClient, header: &SnapshotHeader, batch: &ReadBatch) -> Result<Vec<ReadResult>, RuntimeError>;
impl HpmRuntime {
    pub async fn observe(&self, s: &CompiledStrategy, records: &StateSnapshot, tip: ObservationTip) -> Result<ObservedState, RuntimeError>;
}
```

`execute_batch` maps `EthCall` and `NativeBalance` into `multicall3_pinned_checked` (`AllowIndividualFailure`), `Code` into `get_code_pinned`, `Nonce` into `get_transaction_count_pinned`, `Storage` into `get_storage_at_pinned`, `Logs` into `get_logs_range_checked`. `pin_headers` in `LocalFork` mode first checks `web3_clientVersion` and the chain id (DD-35). Account probes refuse an EIP-7702 delegation to an unpinned delegate for the holder, the submitter and every Safe owner (`E7107`). On Base the probe also records the active upgrade, the codehashes of the pinned predeploys (`L1Block`, `GasPriceOracle`, the B20 factory, the activation and policy registries) and a canary: one version-sensitive B20 read (`eth_call`) that `hpm-sim` must reproduce at the same block (§5.9). Manifest pins go through `hpm_registry::verify_live_contract`. `observe` drives the session, adds account probes (nonce, code kind, native balance; for Safe accounts `getOwners`, `getThreshold`, `nonce`, `getModulesPaginated(0x1, 16)`, singleton at slot 0, guard slot `0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8`, fallback slot `0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5`), then re-verifies every pinned header is still canonical. Reference prices are filled in afterwards by `plan_desired`, once the pool snapshot exists (§5.3.2, §5.3.6). If one is not, it re-pins and observes once more; a second failure is `E6100`.

**Outflow totals** (revision 5.1, P1-3; DD-27, DD-44). For every outflow cap of the plan mandate (DD-50) whose recipient is on an observed chain, `observe` reads that cap's window at the pinned header: `ReadKind::Logs { address: <token>, topics: [Some(Transfer), Some(pad(holder)), Some(pad(recipient address)), None], from_block: w }` (`pad` left-pads an address to 32 bytes), with `w` the window's first block (§5.2), and writes the checked sum of the logs' `value` to `outflows[(recipient address, asset)]`. A mandate caps a recipient and asset once and names an address once (DD-27), so one total per key answers its cap. The sum counts every transfer from the holder to that address in the window, whoever made it, so a fresh `--data-dir` or `forget` cannot reset a cap. A failed read or an overflowing sum leaves the entry absent, and a recipient bucket whose total is absent carries (`E6001`, §5.4.2). Caps are ERC-20 only (a native cap is `E1212`), so every total is a sum of `Transfer` logs. `MandateV2::new` accepts a native cap, which a compiled strategy never holds; `observe` writes no entry for one, so a bucket under it carries with `E6001` (fail-closed). The gate re-reads the same window at its own block before a transfer is signed (§7.3 step 4).

#### 5.3.2 Reference prices (DD-20)

```rust
pub struct PriceQuery<'a> { pub chain: Chain, pub assets: &'a BTreeSet<AssetId>, pub base: AssetId, pub snapshot: &'a PoolSnapshot, pub header: &'a SnapshotHeader, pub mandate: &'a MandateV2 }
impl HpmRuntime { pub async fn reference_prices(&self, s: &CompiledStrategy, q: &PriceQuery<'_>) -> BTreeMap<AssetId, Observed<ReferencePrice>>; }
```

Order (DD-20): the base currency is `1/1`; else the TWAP that a provider venue declares (`ProviderLibrary::venue_reads`, executed at the pinned header) over `mandate.twap_window_secs` from the deepest snapshot pool of a declared pool kind that pairs the asset with the base or with an asset already priced (at most two hops), ties broken by pool address; the mean tick converts to a price with `hpm-protocols` tick math. A TWAP read that reverts (not enough observations for the window) is `Unavailable`. Otherwise `Unavailable` (`E6107` wherever the price is needed). No Rust names a pool kind or a selector here.

#### 5.3.3 Inventory

```rust
pub fn derive_holds(records: &StateSnapshot, observed: &ObservedState) -> Vec<InventoryHold>;
pub fn compute_inventory(observed: &ObservedState, reserves: &ReservePolicy, holds: &[InventoryHold], earmarks: &[EarmarkRecord]) -> Inventory;   // infallible, per key
```

`free = observed − reserved − held − earmarked`, computed per key by `InventoryEntry::new` with checked math: a negative remainder is `Free::Overcommitted { deficit }` and an unavailable balance is `Free::Unavailable`, so one bad key never fails the whole inventory. An `InFlight` hold counts only while its transaction is not included at or below the observed block on its chain; once included, the balance already reflects it. `ActiveRun` holds, keyed by `RunId`, are the spend ceilings of a run's executables that have no pending record yet. `earmarked` is the remaining amount of `Unsettled` and `Spendable` earmarks. `hpm-flow` maps `Free::Overcommitted` to `E6105` and `Free::Unavailable` to `E6001`, only for the intents that touch that `InventoryKey`. Default gas reserves when an account declares none: Base `0.002` ETH, Ethereum `0.02` ETH.

#### 5.3.4 State store (`state.redb`)

```rust
pub struct StateStore { /* redb::Database */ }
impl StateStore {
    pub fn open(path: &Path) -> Result<Self, StateError>;                       // <data-dir>/state.redb; meta.schema_version must be 1 (E8105)
    pub fn snapshot(&self, chain: Chain, holder: Address) -> Result<StateSnapshot, StateError>;
    pub fn begin_run(&self, run: &ApplyRun) -> Result<(), StateError>;             // refuses a second Active run for the same holder
    pub fn advance_run(&self, run: RunId, next_step: u16, state: RunState) -> Result<(), StateError>;
    pub fn write_pending(&self, rec: &PendingRecord) -> Result<(), StateError>;  // INV-DS-09: durable before the journal reservation
    pub fn mark_pending(&self, exec: ExecutableId, state: PendingState) -> Result<(), StateError>;
    pub fn settle(&self, exec: ExecutableId, outcome: &SettleOutcome) -> Result<(), StateError>;   // one write transaction
    pub fn import_binding(&self, rec: &BindingRecord) -> Result<(), StateError>;
    pub fn set_managed(&self, chain: Chain, holder: Address, addr: &ResourceAddress, management: Management) -> Result<(), StateError>;
    pub fn forget(&self, chain: Chain, holder: Address, addr: &ResourceAddress) -> Result<(), StateError>;
    pub fn reserve_earmarks(&self, run: RunId, take: &[(EarmarkKey, u128)]) -> Result<(), StateError>;
    pub fn release_reservations(&self, run: RunId) -> Result<(), StateError>;
    pub fn apply_state_ops(&self, run: RunId, ops: &[StateOp]) -> Result<(), StateError>;   // unmanage, forget, re-split, release (DD-39)
    pub fn unsettled_sources(&self) -> Result<Vec<(Chain, B256, u64)>, StateError>;      // (chain, block hash, number) to re-verify
    pub fn drop_reorged(&self, chain: Chain, block_hash: B256) -> Result<(), StateError>;
    pub fn verify_invariants(&self) -> Result<(), StateError>;
}
pub struct SettleOutcome {
    pub block: u64, pub block_hash: B256, pub timestamp: u64,
    pub binding: Option<BindingRecord>, pub basis: Option<(ResourceAddress, U256)>,
    pub earmarks: Vec<EarmarkRecord>, pub spends: Vec<(EarmarkKey, EarmarkSpend)>,
}
```

Keys and values (serde_json with `schema_version`, `Durability::Immediate`, the saga store's mutate-in-one-transaction helper pattern from `hpm-bridge/src/saga.rs:2880-2935`):

| Table | Key | Value |
|---|---|---|
| `meta` | `&str` (`"schema_version"`, `"workspace:<name>"`) | JSON |
| `bindings` | `chain_id u64 BE ‖ holder[20] ‖ address utf-8` (DD-40: renaming the workspace keeps the bindings; a binding whose `type_ref` differs from the desired resource is `Blocked(E6104)`) | `BindingRecord` |
| `pending` | `executable_id[32]` | `PendingRecord` |
| `earmarks` | `chain_id u64 BE ‖ tx_hash[32] ‖ log_index u32 BE ‖ leg u16 BE ‖ part u16 BE` | `EarmarkRecord` |
| `runs` | `run_id[32]` (the approval digest, DD-38) | `ApplyRun` |

One `hpm` process holds the file at a time (redb's lock); a second process gets `StateError::Locked`.

#### 5.3.5 Receipts

```rust
pub fn decode_receipt(rules: &ReceiptRules, r: &CanonicalReceipt, expect: &ReceiptExpectation) -> Result<DecodedReceipt, ReceiptError>;
pub struct ReceiptExpectation { pub tx_hash: B256, pub from: Address, pub holder: Address, pub swap_senders: BTreeSet<Address> }   // swap senders: below
pub struct DecodedReceipt { pub success: bool, pub bound_id: Option<U256>, pub proceeds: Vec<Proceed>, pub surplus: Vec<SwapSurplus> }
pub struct SwapSurplus { pub token: AssetId, pub amount: U256, pub log_index: u32 }   // one per output token of the receipt
```

`decode_receipt` checks the receipt envelope and delegates the logs to `hpm_execution_ir::model::receipt_decode::decode_logs(rules, logs, holder, swap_senders) -> Result<DecodedLogs, DecodeError>` (pure; PR-40), which `hpm-sim` also calls on simulated logs. Rules: reject `removed` logs and a receipt whose hash or `from` differs; ignore logs from emitters outside a rule's allowlist; `binds` needs exactly one matching ERC-721 mint; a `yields` log whose filter fields differ (another token id, a recipient that is not the holder) is `E7105`; `native_alias` books a `ClaimFees` token equal to the wrapped-native address as the native asset; `ClaimIncentives` maps `(emitter, programId)` to its token through `program_assets`; `OutputRule`s yield swap surplus, below. The same decoder runs in `hpm-sim` on simulated logs (§5.9), with the swap senders of the simulated plan.

**Swap surplus** (revision 5.1, P1-4 and its review). One swap executable can carry several buckets (`PendingKind::Swap { buckets }`; example 04's per-stake AERO buckets share one Metarouter `execute`), and on a Safe the same receipt holds the claims' transfers to the holder, so surplus is measured per receipt and output token, never per bucket. `decode_logs` counts, for each `token` of the receipt's `OutputRule`s, the ERC-20 `Transfer(from, holder, value)` logs of that token whose `from` is a *swap sender* and that no `YieldRule` books as a proceed. The swap senders (`ReceiptExpectation.swap_senders`) are the venue call target of each `Swap` intent the executable runs (`CommandBatchSpec.target`, or the per-leg call's target) and every pool of their `LegKind::Pool` paths; the caller derives them from the run's approved artefact and the strategy's venues, so settlement after a crash recomputes them and `OutputRule` gains no field. It yields `SwapSurplus { token, amount, log_index }` with `amount = Σ value − Σ enforced_min` over the receipt's `OutputRule`s of that token, when positive, and `log_index` the lowest counted log. A receipt books surplus of a token only when every intent of its executable that can deliver that token to the holder is a bucket's `Swap` (`SwapIntent.bucket` is `Some`, so an `OutputRule` subtracts its minimum) or a harvest (its `YieldRule`s book its transfers) (revision 5.2, P1-1). Any other such intent, a `Swap` with `bucket: None` (the funding swap of a create's `initial` or of a deficit) or a `decrease` or `destroy` paid by a pool the swap also routes through, delivers transfers that cannot be told apart from bucket output and that no `OutputRule` subtracts, so settlement discards the receipt's `SwapSurplus` of that token: the excess stays free inventory, so an earmark never exceeds what the receipt proves. A funding swap can share a router call with bucket swaps on either holder; a `decrease` or `destroy` beside a swap needs a Safe batch, because an EOA swap executable runs only swaps. Settlement finds these intents in the run's approved artefact, as it finds the swap senders. The holder's balance delta is not used: a receipt carries no balances.

Settlement (task 46.1) splits each `SwapSurplus` with `split_exact_u128`, remainder always to the last entry; every weight below is positive (a routed swap has a positive floor, an input a positive amount), and a weight, a weight sum or the amount above `u128` fails settlement with `E6112`:
1. over the buckets of the receipt's `OutputRule`s with that token, weighted by their `enforced_min`, in ascending `BucketId`. A receipt's rules are its executable's: one per bucket that the executable's own `Swap` intents swap into the token, with `enforced_min` the sum of those intents' `min_out`, so a bucket whose swaps span several receipts (a per-leg venue on an EOA, one executable per call) is measured in each receipt for the swaps it holds, and no minimum is subtracted twice;
2. inside a bucket, over the input assets that the executable's `Swap` intents of that bucket convert into the token, weighted by the sum of those intents' `min_out`, in ascending `AssetId`. `route_fill` gives every bucket its own `Swap` intents, a merged trade being allocated back per bucket by `to_route_answers` (§5.5), so each intent's `min_out` is in its bucket's target asset. An input in the native asset counts under the chain's wrapped native token, which the `wrap` leg (`LegKind::WrapNative`, 1:1) turns it into before routing, so a `WrapNative` intent carries no weight of its own and native and wrapped inputs share one part;
3. inside an asset, over the sources of the bucket's inputs in that asset, weighted by each source's input amount (an `Earmark` input's source from its record, a `Projected` input's from its key), in ascending `ResourceAddress`.

Each non-zero part is one `Residual` earmark of its source, with its bucket's policy, `PolicyId` and leg, `locked_to` that bucket's destination, `origin` the zero address and no `origin_assets` (a locked residual is never matched by origin), keyed `(chain, tx, log_index, leg, part)` with the `SwapSurplus`'s `log_index` and `part` numbering the non-zero parts of the whole (receipt, token) split from 0 in the order above (a checked `u16`: more than 65 536 parts in one receipt fails settlement with `E6112`), so two buckets of one leg never share a key; a counted log is never a proceed log, so no `Harvest` key collides with it. A bucket fed by one source gets one earmark, as before. The split is a pure function of the receipt, the run's approved `IntentSet`, which `apply` re-verifies (DD-36), and the earmark records; a source detached later releases exactly its parts (`SourceRemoved`, DD-39).

A proceed whose amount exceeds `u128` fails settlement with `E6112`. After splitting each proceed by the declaration-order rule in §5.4.2 step 1, group the resulting shares by (source, origin, asset, leg). In an atomic batch, collect the `BucketInput::Projected` debits of the executed consumers that charge the original projected inputs from the approved intent set and executable. A transfer of converted output does not charge a projected input already consumed by its swap. Preserve the debits’ destination and executable attribution. Match each debit inside its own group, consuming positive shares in ascending log index and processing consumers in executable order. A debit without sufficient matching shares fails reconciliation with `E7105`. Overflow is `E6112`. Reconciliation and writes are atomic.

For a group with no executed debit, record each positive share as a `Harvest` earmark (`part = 0`). For a group with an executed debit, record each consumed portion as `Harvest` with `received` equal to the total consumed from that share, matching `EarmarkSpend` entries and state `Exhausted`. Record each positive remainder as `Residual` (`part = 1`), with the original policy, source, origin and leg and no destination lock. This includes later logs in that group after its debits are covered. The residual uses the usual settlement depth and round rules. The sum of both parts is the actual leg share for that log.

For example, a Safe harvest of 100 split equally between the source and a recipient gives each leg 50. When the source spends its projected 50 and the recipient payout fails its cap, settlement records 50 spent on the source and 50 unspent `Harvest` for the recipient.

#### 5.3.6 Pool view and routing bridge (DS-3)

```rust
impl HpmRuntime { pub async fn snapshot_at(&self, header: &SnapshotHeader, seeds: &VenueSeeds) -> Result<Arc<PoolSnapshot>, RuntimeError>; }
pub fn build_route_request(queries: &[RouteQuery], obs: &ChainObservation, mandate: &MandateV2, venues: &[VenueSpec], snapshot: &PoolSnapshot) -> RouteRequest;
pub fn to_route_answers(queries: &[RouteQuery], result: &RoutingResultV2) -> RouteAnswers;
```

`snapshot_at` hydrates with `hydrate_pool_snapshot(…, HydrationStrictness::FailClosed, TickHydrationMode::HydrateActiveWindow)` for the provider venue seeds plus pools named by the strategy, or advances a stored snapshot with `sync_to_block(header.number)`, then asserts `snapshot.header.block_hash == header.block_hash` (`E6100`, INV-DS-03). Fee caps come from the venues' `fee_cap_ppm` reads (`ProviderLibrary::venue_reads`, executed at the same header) and are passed to hydration as data, so `hpm-indexer` gains no protocol-specific read. It runs right after observation, because prices use it.

#### 5.3.7 Plan orchestration (`plan_v2.rs`)

```rust
impl HpmRuntime { pub async fn plan_desired(&self, s: &CompiledStrategy, opts: &PlanOptions) -> Result<DesiredPlan, RuntimeError>; }
pub struct PlanOptions { pub tip: ObservationTip, pub validity_secs: u64, pub fee_overrides: Option<FeeCeiling>, pub workspace: String }
pub struct DesiredPlan { pub artifact: PlanArtifact, pub diagnostics: Vec<Diagnostic> }
```

Steps 2 to 16 of §2.1, with four loops, (a) to (c) each bounded to one extra pass per plan and (d) to one pass per due harvest: (a) if binding blocks intents none of which is a due harvest, remove them, each with every action whose `followed_by` update it is (§5.4.3), and re-run steps 9 to 13 once; (b) if simulated gas changes a policy decision, re-run steps 7 to 15 once with simulated gas (DD-28); (c) on an atomic holder, bind and simulate the first policy pass’s due harvests once at the pinned block. Record the sources whose preview succeeded, including successful zero-proceed previews, as `Some(previewed)`, including `Some(empty)` if none succeeded or none was due. Haircut and narrow the projections with checked math (DD-32). Add each failed preview and its code to `blocked_harvests`. Run step 7 again with this frozen eligibility set and the projections. Every later policy pass in this plan, including loops (b) and (d), uses that same set before computing `n_due`. A source that would become due after repricing and has no successful preview stays unclaimed for a fresh plan. Use each projection only while its source is due in that pass. (d) when resolution (step 8), binding (step 13) or simulation (step 15) blocks or defers due harvests, add each such source, with that stage's code, to the `blocked_harvests` input of `evaluate_policies` (§5.4.2) and re-run steps 7 to 15 (revision 5.1, P2-1), so no remaining harvest is charged a share of the swap batch that a removed one was to pay. All harvests a stage blocks in one pass are added together, and each pass adds at least one, so (d) runs at most once per due harvest; (d) takes precedence over (a): a pass in which a stage blocks a due harvest re-runs from step 7, and (a) applies only to a binding pass whose blocked intents include no due harvest; (b) still runs at most once per plan, whatever (d) re-runs; on an atomic holder the remaining harvests' preview proceeds are reused, under the same rule: only a source due in that pass spends its projection. Before the first pass, `plan_desired` fills `blocked_harvests` from the diff: every source with a blocked entry other than `E6103`, mapped to the code of its first such entry in `DiffSet` order (§5.4.1 "Harvests"). Each removed harvest is reported once, by the entry that blocked it. On an EOA, harvests end the round. Step 7b then computes a `PairSplit` for every pair request (`initial` of a pair create, a pair drift, a pair bucket) from the pinned `sqrt_price`, the tick range and reference prices. `now` is the pinned block's timestamp throughout; the artefact records the `PlanInputs` digest, over which INV-DS-10 is stated (§5.4.4).

#### 5.3.8 Apply loop (`apply.rs`)

```rust
impl HpmRuntime {
    pub async fn apply_run(&self, s: &CompiledStrategy, input: ApplyInput, signer: ApplySigner<'_>, events: &mut EventSink) -> Result<ApplyOutcome, RuntimeError>;
    pub async fn recover(&self, events: &mut EventSink) -> Result<RecoveryReport, RuntimeError>;
}
pub enum ApplyInput { NewRun(Box<NewRun>), Resume { run: RunId } }   // boxed: large variant
pub struct NewRun { pub artifact: PlanArtifact, pub approval: ApprovalEvidence, pub accepts: Acceptances }
pub enum ApprovalEvidence { FullDigest(B256), InteractivePrefix(String) }   // the prefix is checked against the digest apply recomputed (DD-36)
pub struct Acceptances { pub irreversible: bool, pub recipients: BTreeSet<Address> }   // --accept-irreversible, --accept-recipient (E8109, E8108)
pub enum ApplySigner<'a> { Signer(&'a ExecutionSigner), ExportUnsigned(&'a Path), SubmitSigned(&'a [u8]), Safe(SafeSigning<'a>) }   // ExecutionSigner: hpm-exec, as ExecutionSigningInput today
pub struct SafeSigning<'a> { pub owner_signers: &'a [ExecutionSigner], pub imported_signatures: &'a [OwnerSignature], pub submitter: Option<&'a ExecutionSigner> }
pub enum ApplyOutcome { Finished, Paused { next_step: u16, reason: PauseReason }, Aborted { code: DiagCode, reason: String } }
pub enum EventSink { Null, Ndjson(std::io::BufWriter<std::fs::File>), Stdout }
```

Before the first executable: compile check (`s.desired.digest()` and the provider digest equal the artefact's, else `E8100`), recompute the intent id from `artifact.intent_set`, every executable id and the approval digest, compare with the evidence (`E8100`), check acceptances (`E8108`, `E8109`), and use `s`'s mandate for every gate. For each executable `k` (§7.3 gives the gate in full): recover pending records; wait for executable `k−1` to be canonical with `proceed_confirmations`; re-pin and re-observe the resources, balances and account code `k` touches; re-check its preconditions and gate; simulate the suffix from `k` (gate); sign; run `simulate_signed`; `write_pending` (`Written { signed_tx_hash }`); `submit_executable` (journal row with the raw signed bytes, then send); poll `reconcile_journal_entry` with backoff until included; mark included; advance the run. One order holds everywhere (§7.3, §8.1): gate, sign, `simulate_signed`, pending, journal, send. An EOA executable still `Broadcast` when the chain passes `expires_at` is cancelled by a 0-value self-send at the same nonce under `approval.cancel_fee_ceilings`; the pending record becomes `Dropped(Expired)` if the cancel lands and `Included` if the original wins. `--unsigned-out` writes the pending record as `Exported` before the file is written. After the last executable, wait for `settle_confirmations` on every receipt, decode receipts, `settle`, then run every `verify` read-back at a block at or after the last receipt (`E7104` on a mismatch, reported as drift). `apply_run` returns only after settlement unless `--no-wait` (then `Paused { reason: AwaitingSettlement }`).

`SettlementPolicy { proceed_confirmations: u32, settle_confirmations: u32 }`: Base `{2, 10}`, Ethereum `{2, 3}`; local-fork mode `{1, 1}` (DD-35), so `apply` always blocks for one block after each receipt: the event `apply.awaiting_depth` tells a fork-proof driver to mine it, and gives crash proofs a deterministic point at which the process is waiting.

#### 5.3.9 Import

`impl HpmRuntime { pub async fn import(&self, s: &CompiledStrategy, addr: &ResourceAddress, id: Option<U256>, tip: ObservationTip) -> Result<ImportOutcome, RuntimeError>; }` runs the resource's observation at a pinned block with `self.id = id`, evaluates `import.owned` and every `refuse`, runs the NFT custody scan from the collection's `first_block` (an approved address or operator refuses the import, `E6113`), and writes a `BindingRecord { management: Managed, origin: Imported { block }, finality: Settled { … }, basis: observed quantity for accrual-up attributes, operators: Some(scan) }`. A bound resource needs an id; a derived one needs `present = true`. Empty stakes and relay-held stakes are refused by the provider (§9.4). Candidate discovery (`--discover`) uses `discover_wallet_positions` unchanged and only lists candidates.

### 5.4 `hpm-flow`

**Files.** `src/diff/{mod,attr,lifecycle}.rs`, `src/policy/{mod,threshold,distribute}.rs`, `src/intent/{mod,arena,id,rounds}.rs`, `src/passes/residual.rs`, `src/route_fill.rs`; existing `src/dag.rs` (payload, credit, vertex execution), `src/passes/{mod,netting,pooling,serialization,cross_chain}.rs`, `src/planner.rs`.

#### 5.4.1 Diff

```rust
pub fn diff(desired: &DesiredState, observed: &ObservedState, records: &StateSnapshot, specs: &ResourceSpecs) -> DiffSet;
pub struct DiffSet {
    pub requests: Vec<TransitionRequest>, pub blocked: Vec<(ResourceAddress, DiagCode, String)>,
    pub state_ops: Vec<StateOp>, pub unchanged: Vec<ResourceAddress>, pub basis: Vec<(ResourceAddress, U256)>,
}
```

Lifecycle table (exhaustive `match` over `(desired, binding, present, pending, custody)` with the arms in row order, first match wins: pending first, then a `present` that is not `Known`, then the rest. "Pending" means a non-terminal pending record or an active run touching the resource. `custody` (`enum Custody { Clean, Exposed }`, private to `hpm-flow`'s `diff/lifecycle.rs`) is `Exposed` when a bound resource's NFT has an approved address or operator (`ObservedState.nft_custody`, DD-45), else `Clean`; it is `Clean` for derived resources):

| Desired | Binding | Observed present | Pending | Custody | Result |
|---|---|---|---|---|---|
| any | any | any | yes | any | `Blocked(E6106)` |
| any | any | `Unavailable(CodePin)` | no | any | `Blocked(E6101)` |
| any | any | `Unavailable` | no | any | `Blocked(E6001)` |
| yes | none | no | no | any | derived: `Create` if the resource accepts it (`initial` or a target quantity), else `unchanged` (created by a policy leg). Bound (DD-40): `discovered` holds an id that no binding in this store claims → `Blocked(E6104)` import required (naming the ids); `discovered` empty and `initial` declared → `Create`; `discovered` empty, no `initial` → `Blocked(E6104)` ("nothing to manage: declare `initial` or import"); `discovered` not `Known` → `Blocked(E6001)` |
| yes | none | yes | no | any | `Blocked(E6104)` import required |
| yes | managed | yes | no | `Clean` | per-attribute diff (below) |
| yes | managed | yes | no | `Exposed` | per-attribute diff; its harvest and value-moving actions are `Blocked(E6113)` (DD-45) |
| yes | managed | no | no | any | derived fungible: `Create` (balance gone out of band); bound: `Blocked(E6102)` |
| yes | unmanaged | any | no | any | `Blocked(E6104)` |
| no | managed | yes | no | `Clean` | `Destroy` if `DestroyMode::Action`, else `StateOnly(Unmanage { ends_at })` |
| no | managed | yes | no | `Exposed` | `Blocked(E6113)` if `DestroyMode::Action`, else `StateOnly(Unmanage { ends_at })` |
| no | managed | no | no | any | `StateOnly(Forget)` |
| no | none or unmanaged | any | no | any | nothing |

*(Revision 5.1 review.)* A `Create` whose desired attribute is observed `Unavailable(CodePin)` (a named pool's failed pin, which needs no id to read) is `Blocked(E6101)` instead, so a stake is never created, and its AERO locked, while its allocation cannot be written. No other reason blocks a create this way: before a resource exists its attributes are absent or not yet meaningful (a bound resource's reads need its id), and a failed read of its presence is already `E6001` (rows above). Task 18.1 adds this arm with the `CodePin` variant.

Per-attribute rules (`attr.rs`, pure; tolerance math in `hpm_kernel::policy_math`):
- Identity mismatch → `Replace` (destroy, then create, in one round when the destroy's yields are enforced credits, else across rounds).
- Quantity, `accrual = none`: `deviation_exceeds(observed, target, tolerance_bps, min_change)` → `Increase(target − observed)` or `Decrease(observed − target)`.
- Quantity, `accrual = up` (DD-30): `basis' = min(basis, observed)`; increase iff `observed + tol < target` (delta `target − observed`); decrease iff `target + tol < basis'` (delta `basis' − target`); `basis'` is written back at settlement.
- Weights: drift iff a declared key is missing, `unassigned > 0`, `foreign` is non-empty, or a declared key's amount is neither its exact split amount nor inside its band → `Update(attr)`. The exact split is `split_exact_u128(total, shares in ascending key order)`, the amounts the engine itself writes; the band is `share_within_tolerance(amount, total, share_bps, tolerance_bps)`. The exact-split arm makes the rule converge: the split deviates from `total · share / 10⁴` by up to `n − 1` base units on the last key, which the band alone admits only when `total · tolerance_bps ≥ (n − 1) · 10⁴` (Kernel D lemma, PR-08), so at `tolerance_bps = 0`, or 1 bp on a small total, the re-plan after a successful write would otherwise never be empty (INV-DS-04).
- Exact: inequality → `Update(attr)`.
- Term: `CustomDrift.blocked` → `Blocked(E6103, reason)`; `due` → `Update(attr)`.
- `role = policy` attributes are skipped; the policy owns them.
- An attribute observed `Unavailable` blocks its own transitions, `Blocked(E6101)` for `CodePin` (a named pool whose code differs from its pin, §5.1 step 3), else `Blocked(E6001)`, and every action whose `followed_by` names it, such as an `aero.stake` `update "term"` (§5.4.3; revision 5.1); the resource's other attributes are diffed as usual.

**Harvests** (revision 5.1 review, as PR-21 documents its `DiffSet`). A source's harvest can run in this plan only when the diff has no blocked entry for that source other than `E6103`, which blocks one attribute update and nothing else: a pending record (`E6106`), custody (`E6113`, or `E6001` while it is unknown), an unavailable attribute (`E6101`, `E6001`), a missing or unmanaged binding (`E6102`, `E6104`) each stop the harvest. So a named pool's failed pin stops the stake's harvest with its allocation, increase and term extension, and its revenue stays unclaimed until the pin matches again. `plan_desired` hands these sources to the policy step as `blocked_harvests` (§5.4.2, §5.3.7), so the policy needs no access to the diff's private lifecycle code.

#### 5.4.2 Policy

```rust
pub fn evaluate_policies(d: &DesiredState, o: &ObservedState, r: &StateSnapshot, inv: &Inventory, specs: &ResourceSpecs, costs: &CostModel, harvests: &PolicyHarvestInputs<'_>) -> PolicyOutcome;
pub struct PolicyHarvestInputs<'a> {
    pub projected: &'a [Proceed],
    pub covered_legs: &'a ProvenLegs,                     // proven inclusion-time minimum per leg
    pub blocked_harvests: &'a BTreeMap<ResourceAddress, DiagCode>,
    pub previewed: Option<&'a BTreeSet<ResourceAddress>>,   // None on the EOA path and for initial discovery
}
// Projections are keyed by Proceed.source and empty on the EOA path and during initial discovery.
// blocked_harvests: each source whose harvest cannot run in this plan -> the code that stops it (§5.4.1 "Harvests", loop (d))
pub struct CostModel { pub gas_price: BTreeMap<Chain, u128>, pub l1_fee: BTreeMap<Chain, U256>, pub gas_hint: BTreeMap<(ResourceTypeRef, TransitionKey), u64>, pub simulated_gas: BTreeMap<(ResourceAddress, TransitionKey), u64>, pub swap_batch_gas: BTreeMap<Chain, u64>, pub rounds: u8 }
pub struct PolicyOutcome {
    pub harvests: Vec<TransitionRequest>, pub buckets: Vec<Bucket>, pub leg_requests: Vec<TransitionRequest>,
    pub payouts: Vec<PayoutCandidate>, pub carried: Vec<(BucketId, DiagCode)>, pub unfed: Vec<ResourceAddress>,   // payouts: one per recipient bucket, admitted after routing (step 4)
    pub state_ops: Vec<StateOp>,                                            // ResplitEarmarks, ReleaseEarmarks (DD-39)
    pub proven_legs: ProvenLegs,                                          // evidence for projected inputs surviving this policy pass
}
```

**Threshold** per source `p` (a position whose `compound` block attaches the policy, DD-48) on chain `c`: `accrued = Σ value(estimates_p)`, `principal = Σ value(valuation_p)`, `cost = gas_price[c] · (gas(harvest_p) + gas(source-leg actions of p) + ⌈swap_batch_gas[c] / n_due(c)⌉) + l1_fee[c]`, counting both rounds on an EOA (`rounds = 2`). Harvest is due iff `accrued > 0`, `compound_threshold_met(accrued, cost, principal)`, `fee_drag_within_bps(accrued, cost, max_fee_drag_bps)` and `now − last_harvest(p) ≥ min_interval_secs` (the kernel functions are the exact inequalities, so both hold at `accrued = cost = 0`; without `accrued > 0` a zero-cost model, such as a local node at gas price 0, would put a no-op harvest in every plan) (`last_harvest(p)` = the newest block timestamp of a `Harvest` earmark record with source `p`, of any policy and in any state, so a switch of policy does not reset it; `now` = the pinned block's timestamp, the only clock of the plan). Unpriced estimate tokens contribute zero value. Values use `ReferencePrice` floor arithmetic in base-currency units (U256, then narrowed to u128 with a typed error).

**Due set** per chain `c` (R5-09), computed inside this pure step, so it adds no observation or simulation pass: the *candidates* are the sources of every policy on `c` that are not keys of `blocked_harvests`, with `accrued > 0` and `now − last_harvest ≥ min_interval_secs`. When `previewed` is present, intersect with it before computing `n_due`. `blocked_harvests` holds every source the diff blocks for anything but `E6103` (§5.4.1 "Harvests") and every due harvest a later stage removed (loop (d), §5.3.7), the Safe preview included (loop (c); revision 5.2, P2-2); such a source gets no harvest request and is no candidate (revision 5.1, P2-1: a source blocked with `E6113` or `E6106` would otherwise count toward `n_due` and lower every other candidate's cost). With `n_due(c)` = the number of candidates (at least 1 whenever a source is tested), each candidate is tested on its own by the threshold and fee-drag inequalities; the candidates that fail are dropped and the test repeats with the smaller `n_due(c)` until none is dropped. A smaller `n_due` only raises every cost, so this ends after at most one pass per candidate and yields the largest set in which every member pays for its share of the swap batch. That set is due: its harvests go into the same round on `c`, and an opened round forms the buckets of every opened policy together.

**Policy rounds** (DD-39). A policy round is *opened* per (policy, chain): by a due harvest of a source on that chain or by a Spendable `Harvest` earmark of the policy on that chain (the second round of EOA compounding). Buckets are formed only in an opened round, from earmarks on its chain, so a harvest on Base never opens an Ethereum round for the policy's residuals there (revision 5.1, P2-3; a policy whose only leg is `"source"` may have sources on several chains). `Residual` earmarks (swap surplus, the atomic excess of DD-32) join the buckets of an opened round and otherwise carry without an executable; dust carries the same way. After a successful apply and settlement, a carried Harvest share can open a round when it reaches Spendable. If no due harvest or spendable Harvest share opens a round, its residuals wait (INV-DS-04). Before forming buckets, the policy step emits, in this order (R5-07): `ReleaseEarmarks { policy, reason: PolicyRemoved }` (`W6114`) for every policy name that unspent earmarks carry and `DesiredState.policies` no longer holds, including an inline policy whose `compound` block was deleted or turned into a reference; `ReleaseEarmarks { policy, reason: SourceRemoved { source } }` (`W6114`) for every (policy, source) whose unspent earmarks name a source the policy's `sources` no longer hold (the position removed, its `compound` block deleted, or the block attaching another policy), one op per pair, ordered by (policy, source); then `ResplitEarmarks` for the remaining unspent earmarks whose `policy_id` differs from the policy's current id (same name, new legs). An earmark that would be both released and re-split is only released. A source that moves between the inline and the reference form therefore releases its unspent earmarks, because the policy's name changes.

**Distribution** (the canonical order, DD-10):
1. **At receipt** (runtime, `settle`): each proceed `(source, origin, asset, x)` is split by `split_exact_u128(x, [leg shares in declaration order])`, remainder to the last leg; one `Harvest` earmark per leg (`part = 0`) that records the source's `origin_assets[origin]`. On an atomic holder with projected inputs, §5.3.5 applies executed debits to these same shares.
2. **Per leg** at planning, over its Spendable earmarks in key order. The earmarks of every source of the policy in the opened round form these buckets together; only the `source` buckets are per source. Every bucket lies on one chain, because every destination other than `source` is on each source's chain (§3.2, `E5033`):
   - `source`: one bucket per source, target asset = its observed `absorbs` (`ResourceObservation.absorbs`, per instance).
   - `position.x`: one bucket, target = the observed `absorbs` of `x`; a `Pair` target makes a pair bucket (`RequestQuantity::PairBucket`).
   - `recipient.r`: one bucket with target `as` (every recipient leg declares an `as` the mandate caps, §3.2).
   - `hold`: one bucket with target `as`; released to free inventory on execution.
   - set, `equal`: each earmark split with equal weights over members in ascending `ResourceAddress` order.
   - set, explicit weights: split by the weights in ascending member order.
   - set, `by_origin`: for an earmark with origin `o`, `M(o) = { d : absorbs(d) ∈ origin_assets }`, with `absorbs(d)` from the member's observation, one asset per member (a pair member is `E5034` at compile time), and `origin_assets` from the earmark record (copied at settlement from the source's observation). If `M(o)` is not empty, split equally over `M(o)` in ascending order (matched). Else add `x` to the unmatched total `U[asset]`.
   - unmatched `pro_rata`: weight of a fed destination = Σ value of its matched amounts in this round, from the earmarks of every source of the policy (so in a shared policy a source whose revenue matches no member is spread by the other sources' matched value); if any needed price is unavailable or every weight is zero, all of `U` carries (`E6107`/`W6111`); else each `U[asset]` is split by those weights in ascending order. Unmatched `source`: moved to the bucket of the earmark's source, the `source` leg's bucket if the policy has one, else a per-source bucket of this leg with destination `Source` (every source then declares `increase` and `absorbs`, `E5033`). Unmatched `hold`: released to free inventory as is.
   - Members that receive nothing are `unfed` (`W6110`).
3. **Dust:** a bucket whose value is below `leg.min`, or below `min_economic_amount(cost of its destination actions, max_fee_drag_bps)`, carries (`W6111`); its earmarks stay Spendable.
4. **Requests:** a position bucket gives `Increase` with `RequestQuantity::Bucket(id)` (or `PairBucket`); when that increase is blocked because its appended update is (an attribute observed unavailable, such as a named pool's failed pin, `E6101`, or a failed precondition, such as a gauge that is not live, `E6103`), the bucket carries with the same code (§5.4.3). A recipient bucket gives a `PayoutCandidate` whose payout is admitted against the outflow cap only after routing (DD-27, DD-44, R5-11; revision 5.1; revision 5.2, P1-2), because a bucket converted into its `as` knows its exact payout, its inputs already in `as` plus the enforced minimums of its routed swaps, only then. At this step a bucket whose total is absent (a failed log read, or a cap `observe` does not total, such as a native cap in a hand-built `MandateV2`) carries with `E6001`, and so does one whose (recipient, asset) the plan mandate does not cap, which a compiled strategy never produces (§3.2). Every other recipient bucket goes to routing as a candidate with a typed link to its bucket. The residual pass reads the bucket inputs for conversion queries, including when no input is already in `as`. `route_fill` admits the payouts (§5.4.5): the plan mandate (DD-50) caps the recipient's address and the bucket's asset at most once, and the observed total `outflows[(recipient address, asset)]` over that cap's period (§5.3.1), plus every payout this plan already admitted to the same (chain, recipient address, asset) from any policy, in the canonical order (policy name, leg index, `BucketId`), plus this payout at its exact amount, must not exceed the cap's `amount`; else the `Transfer` is `Blocked(E6103)` and the bucket carries with `E6103` (the reason names the cap) without its conversion swaps, so its inputs stay Spendable earmarks. The gate checks the cap again before each transfer is signed (§7.3 step 4), against the transfers landed by the gate block. The cap bounds `hpm`’s own payouts against the history observed at the gate block. The sealed ERC-20 transfer calldata fixes each payout amount on both holders. A Safe also applies a batch-wide net-spend bound per asset. The next plan counts transfers another process makes after the gate block.

**Coverage of projected credits.** The planner can use a Safe harvest projection only up to a lower bound on the corresponding (source, origin, asset, leg) share at inclusion. A bound requires a producer whose pinned call enforces a minimum that entails the receipt share under the policy split for every allowed receipt shape, or a checked batch prefix with the same property. A prefix bound requires attributed delivery before any dependent debit. A plain batch-final balance bound, cap or successful preview supplies no per-leg coverage. A proof based on a total must cover all permitted log partitions and the last leg’s rounding. In particular, a total of two units alone cannot cover a first-leg debit of one unit in an equal split when the producer can emit two one-unit logs.

A reviewed provider proof must establish the enforced group total `m` and an upper bound `k ≥ 1` on the number of positive matching logs for that amount. The guarantee requires the producer code and any attribution assumptions to hold at inclusion. With `B = 10_000` and leg weight `w`, a sufficient lower bound for a non-last leg is `max(0, floor(m · w / B) − (k − 1))`. For the last leg it is `floor(m · w / B)`, since each log gives it the remainder. Use checked integer arithmetic. An earlier prefix guard may witness the group total only if the pinned producer and receipt rules prove that the checked credited balance belongs to that group. An asset delta shared by several origins does not provide this proof. A producer-specific exact proof may establish a stronger leg bound. Commit the reviewed evidence as `H("hpm.dev/v2/leg-proof", chain, holder, key, asset, policy_id, producer pin and call constraints, receipt matcher, proof parameters, check, minimum)` using the canonical field encoding of §5.4.4. The proof parameters identify the enforced group total and maximum log count or the exact provider rule establishing a stronger bound. The runtime derives this commitment from reviewed provider evidence and the pinned recipe. An unrecognized rule or a pin that cannot be enforced at inclusion supplies zero credit.

For each key, use the lesser of the preview’s haircut leg amount and its enforceable lower bound. The sum of all same-batch debits on that key stays within this credit. A key without coverage supplies zero projected credit. Plan the due harvest and keep its uncredited output for settlement and a fresh round, reported as `NextRound(AwaitsUnenforcedProceeds)` where a consumer waits. Existing Spendable inputs are still eligible. Policy evaluation copies the evidence for its surviving projected inputs to `PolicyOutcome.proven_legs`. `build_intents` copies the corresponding proofs into `RoundDraft.proven_legs`, and `PreparedRound` retains them with the draft. Each rerun builds this map afresh from the surviving due harvests and immutable pinned preview evidence.

Every split uses `hpm_kernel::split_exact_u128`; every bucket round is checked with `verify_round_conservation(received, moved, carried)`. Swap surplus is measured per receipt and output token and attributed at settlement to the buckets, then to the sources of the inputs their swaps consumed (§5.3.5), so a bucket that pools several sources leaves `Residual` earmarks per source (one per source and input asset), and a source detached later releases only its own share.

#### 5.4.3 Intents and arena

```rust
pub fn build_intents(diff: &DiffSet, policy: &PolicyOutcome, resolved: Vec<ResolvedTransition>, account: &AccountStack, observed: &ObservedState, inv: &Inventory) -> Result<RoundDraft, IntentError>;
impl RoundDraft {
    pub fn to_arena(&self, account: &AccountStack) -> Result<FlowDagArena, IntentError>;
}
impl IntentSet {
    pub fn intent_id(&self, ctx: &IntentIdContext<'_>, bounds: &BTreeMap<IntentIndex, Vec<StepBound>>) -> IntentId;   // computed after lowering
}
pub struct IntentIdContext<'a> { pub desired_digest: B256, pub providers: &'a [(String, B256)], pub account: &'a AccountStack, pub chains: &'a BTreeSet<Chain> }
```

- **Status.** A failed precondition → `Blocked(E6103, reason)`; an unknown one → `Blocked(E6001)`. A deferred gate → `Deferred`; all members of a `followed_by` group, and the bucket that feeds a deferred increase, defer together. An action is `Blocked` with the code of its appended update whenever that update is blocked by its own inputs: an attribute it names observed `Unavailable` (`E6101` for `CodePin`, else `E6001`) or one of its preconditions failing at resolution (`E6103`; one failing at binding removes both, loop (a), §5.3.7); the bucket that feeds a blocked increase carries with the same code (revision 5.1, P1-1 and its review). The dependency runs one way: a blocked increase leaves the resource's own allocation drift to be planned (R5.1-R4). `NextRound` (DD-07): depends on a bound id created in this plan; consumes a bucket with `Unsettled` inputs; on a sequential holder, consumes a `Discovered` yield of a harvest in this plan.
- **Approvals** (from observed allowances, DD-43): per round and `(token, spender)`, `need = Σ` consumer amounts (or the allowance cap a provider declares, e.g. `max_in` for an ERC-4626 `mint`); if `allowance ≠ need` → `Approve(need)` before the first consumer, also when the allowance is larger (a token in `LoweringPolicy.zero_reset_tokens` with a non-zero allowance gets `Revoke` first); on an EOA a residue after the round is revoked by the next plan, on a Safe by `approve(spender, 0)` in the batch. An allowance with no consumer in the round is drift → `Revoke`. ERC-721 approvals are by id (`TokenStandard::Erc721`) and never treated as amounts.
- **Arena.** One `FlowNodePayload::Intent { index, kind_tag }` vertex per intent; one `TokenObligation` demand per consumed flow and supply per yield, with `credit: Credit::{Reserved, EnforcedByBound, GuardBatch, Unenforced}` (discovered yields: `GuardBatch` on an atomic holder, `Unenforced` on an EOA; market or protocol-rate yields with an enforcement point: `EnforcedByBound`); approval vertices; edges approve → consumer, destroy → create (replace), action → `followed_by` updates, and per-resource sequence. Resources: `WalletBalance` (W) for each touched asset, `Allowance` (W), `NonceDomain` (W), `BoundToken { collection, id }` (W, generalising `ClmmTokenId`). `custody = CustodyDomain { chain, owner: holder, scope_tag }`. Vertices carry `VertexExecution::Holder(HolderRef { chain, holder })` (DD-14). A draft payout has a bucket-linked demand vertex with no executable intent index. Passes 1 and 2 treat its demands as earmarked consumption, with the same credit and custody rules as other bucket demands. The residual pass routes its conversion inputs even when it has zero balance in the target asset. Admission replaces the demand vertex with a concrete transfer or removes the vertex before executable passes run. Link projected supply by stable source, origin and asset, and make the final dependent intent follow its source’s due harvest. Reruns resolve dependencies from current vertices. Preview and settlement keys carry no provisional indices.

#### 5.4.4 Intent id (INV-DS-10)

```
IntentId = blake3 of CanonicalWriter("hpm.dev/v2/intent"):
  str  "2.0.0"
  b256 desired_digest
  u32  n; for (source, sha256) in providers (sorted by source): str source, b256 sha256
  account.write_canonical()                       (EOA: tag, address, account code; Safe: tag, address, version, singleton,
                                                   singleton codehash, proxy codehash, owners ascending with their codes,
                                                   threshold, tx_guard, modules, fallback, nonce, submitter address and code;
                                                   §4.1)
  u32  n; for chain in chains (ascending id): u64 chain_id          (block hashes are NOT included)
  u32  n; for intent in intents sorted by (resource address, transition tag, attr, leg, bucket id, index):
       u8 kind tag; str resource address or ""; u8 transition tag; str attr or ""
       u8 status tag; u64 earliest (deferred) | u16 diag code (blocked) | u8 reason (next round)
       u32 n; per flow in (consumes then yields): u8 direction, u64 chain_id, u8 asset kind, address,
              u8 amount tag, u256 amount | b256 bucket id
       u32 n; per step bound of the intent (from lowering, sorted by kind then fields): u8 kind tag,
              fields (asset, amount, unix, address), u8 mode tag (guard, native arg, native check,
              allowance, simulation-only + reason); call and argument indices are not included, and a deadline
              bound contributes its kind and mode only (its timestamp is in the executable id)
       u8 reversibility tag; u64 until (LockedUntil) | u64 delay (QueuedExit)      (DD-46)
       address recipient for Transfer intents (full 20 bytes)
       u32 n; per bucket input: u8 tag; Earmark: chain_id, tx_hash, log_index, leg, part, u128 amount
                                      | Projected: source, origin, leg, asset, u128 amount (DD-32)
  u32  n; per state op (unmanage, forget, re-split, release): u8 tag, fields (release: str policy, u8 reason tag, str source or "")
  u32  n; for ((chain, asset), ceiling) in spend_ceilings (sorted): u64, u8, address, u256
```

Excluded: graph indices, display labels, spans, block hash and number, gas, fees, route splits and calldata (those are in `ExecutableId`).

**INV-DS-10, stated precisely.** The intent id is a pure function of `PlanInputs` (§4.2): the desired, provider and mandate digests, the observed state, the pool snapshot hash, the records, the cost model (gas and fee inputs, including simulated gas of loop (b)), the harvest inputs (preview eligibility, projections, leg coverage and blocked sources), and `now`, which is the pinned block's timestamp and the plan's only clock. Equal `PlanInputs` give an equal intent id; the plan never reads the wall clock. Proptests: equal inputs give equal ids; permuting desired or observed entries does not change the id; changing a recipient address, an enforcement mode, a reversibility, the account stack, the account code or an amount changes it; two observations that differ only in block hash give equal ids when nothing else in `PlanInputs` differs.

#### 5.4.5 Passes and planner

- `TokenObligation` gains `credit`. Pass 2's `try_net_pair` skips `Unenforced` suppliers; `GuardBatch` nets only when the holder is atomic and pins both vertices to one `batch_id`. `RewriteWitness::compute_digest` commits the credit.
- `FlowPlannerConfig.observed_balances` is renamed `spendable_inventory` and filled from `Inventory` (`free`, plus the earmarked amounts of buckets in this plan, plus `GuardBatch` projected credits on an atomic holder). The rename owns every use (`hpm-api` strategy handler, fork-proof and runtime tests, `benches/flow_plan_bench.rs`). The API stops writing `u128::MAX/4` for v2 (v2 is refused there anyway). `IntentSet::to_arena` narrows amounts to `u128` with `E6112`.
- `PlannedBundle.atomicity: Atomicity`; a sequential bundle is one executable per call.
- Claim pooling key (`passes/pooling.rs:327`) gains `ClaimScope::{Account, Token(U256)}` so claims for distinct token ids through one contract are never merged.
- `passes/residual.rs`: after Pass 2, each uncovered demand becomes a `RouteQuery` (§4.2) with `kind = SpendBucket { bucket, asset_in, amount_in, asset_out }` (bucket inputs not in a single target asset) or `CoverDeficit { asset_in: funding asset, asset_out, amount_out }`. The funding asset is `initial.asset` for a create, the bucket's own assets for policy legs, and none for a drift increase (a shortfall blocks with `E6105`). A pair target (`Pair`, `PairBucket`) gives one `CoverDeficit` per side whose amount is not already held, sized exactly by the `PairSplit` amounts. Inputs equal to the target asset and buckets below the dust minimum never become queries. A draft payout query uses `RouteDemand::Payout(bucket)` and its `SpendBucket` kind names the same bucket. Other queries use `RouteDemand::Intent(index)`. Runtime routing preserves query IDs in the answer map.
- `FlowPlanner::prepare(arena, cfg) -> Result<Prepared, FlowError>` runs passes 1, 2 and residual and exposes `route_queries()`; `FlowPlanner::finish(prepared, answers) -> Result<FlowPlanOutput, FlowError>` attaches legs (`route_fill.rs`) and runs passes 3 to 5. `plan()` stays `finish(prepare(..), RouteAnswers::none())` for v1.
- The v2 seam is `FlowPlanner::prepare_v2(draft: RoundDraft, account: &AccountStack, cfg: FlowPlannerConfig) -> Result<PreparedRound, FlowError>` and `FlowPlanner::finish_v2(prepared: PreparedRound, answers: RouteAnswers) -> Result<FinishedRound, FlowError>`. Preparation checks that each candidate refers to a distinct recipient bucket with a single target asset and the matching recipient label. Every eligible recipient bucket has exactly one candidate. It builds the arena from that same draft and retains both in `PreparedRound`. A missing or inconsistent link is a planner error. `finish_v2` runs admission before attaching executable legs, then finishes the passes with the finalized intent set. Step 13 and the identity and approval calculations all use the returned set and its round. A draft candidate never enters the artefact or its hash. After payout admission, routing allocation and the executable passes, `finish_v2` builds `RoundPlan.coverage` from the prepared draft’s proofs and the final intents’ projected inputs. Resolve the producer by the stable source and the uniquely surviving harvest intent. Attach each consumer’s final index and the exact input it spends. Inputs converted by a swap debit that swap, while the transfer spends the swap’s enforced output. Check conservation over the final allocations. Reject an executable projected input with no surviving producer or proof, and omit evidence for unspent inputs, including those on a rejected payout.
- `route_fill.rs`: each routed leg becomes a `Swap` intent (venue, pools, min out) with exact-sum `Approve`s to the venue spender; all swaps of one venue in a round form one `SwapGroup`. Balance-check floors per output asset: `observed(holder, a) − Σ spends of a by earlier steps of the round + Σ min_out(a)` (checked math; a negative intermediate is an error). Covered demands are rewritten to their residual with a witness checked by `verify_flow_rewrite`. The router already aggregates same-pair trades and allocates proceeds back to demands (`hpm-routing/src/cow.rs:381, :433`), so on the v2 path Pass 3 is the identity (`SwapMergePolicy::None`): there is exactly one aggregation point. v1 keeps today's Pass 3.
- **Payout admission** (`route_fill.rs`; revision 5.2, P1-2). Before it attaches any leg, `route_fill` computes every bucket's amount from the answers, as `RoundPlan.bucket_amounts` records it (inputs already in the target asset plus the `min_out` of the bucket's routed answers), and admits the recipient payouts in canonical order (policy name, leg index, `BucketId`) by the rule of §5.4.2 step 4, against `FlowPlannerConfig.payout_caps: BTreeMap<(Chain, Address, AssetId), PayoutCap>` with `PayoutCap { cap: U256, observed: U256 }` (the plan mandate's cap and the window total, filled by `plan_desired` for every cap whose total is known). For each admitted candidate, append a `Transfer` intent with the bucket’s inputs and exact amount, assign its `IntentIndex`, and replace that bucket’s draft demand vertex with the transfer. Remap its incoming dependencies and routed allocations by bucket and query ID before executable passes run. A rejected draft drops its own dependencies and allocations. A payout above its cap is `Blocked(E6103)` and its bucket carries with the same code. A rejected bucket contributes no `Swap` intent, approval amount or balance-check floor. Its existing Spendable earmarks remain unspent and any projected inputs stay with their leg at settlement. Every bucket has its own `Swap` intents (a merged router trade is allocated back per bucket, §5.5), so dropping a rejected bucket's leaves every other bucket's legs and floors as routed, and simulation (step 15) checks every remaining floor. A recipient bucket that carries for routing (`E6010`) counts toward no cap. A recipient payout whose (chain, recipient address, asset) has no `payout_caps` entry is `Blocked(E6001)`: its bucket carries with `E6001`, none of its `Swap` intents, approval amounts or balance-check floors is attached, and it counts toward no cap (revision 5.2 review; fail-closed, because admission does not rely on the policy step's `E6001` carries and `plan_desired`'s fill agreeing). Admission neither splits a payout nor re-routes, so one pass decides every payout; each loop of §5.3.7 that re-runs routing re-runs admission with it. A rejected candidate is recorded as a blocked transfer with its final code and no executable vertex or spend obligation. Its amount is the evaluated payout if known, otherwise zero for the blocked record. A fully converted bucket can produce a positive transfer even when its target-asset input was zero.

### 5.5 `hpm-routing`, `hpm-indexer`, `hpm-pool-state`

```rust
pub struct RouteRequest { /* existing fields */ pub netting: NettingMode, pub budget: SolveBudget, pub allowed_pools: Option<RoaringBitmap>, pub path_families: PathFamilies }
pub enum NettingMode { FlowOnly, RouterCow }
pub enum PathFamilies { Mixed, Single }                           // a yes/no field is an enum (§4 "Lint-shaped types")
pub enum SolveBudget { Iterations { conic: u32, dual: u32, active_sets: u32 }, WallClock { ms: u64 } }   // SolveBudget::DETERMINISTIC = Iterations { 120, 48, 256 }
pub enum SolveClock { Monotonic(MonotonicClock), Stepped(SteppedClock) }   // closed clock seam (tests step it); ConvexRouter::with_clock
pub enum SwapDemandKind { SpendBucket, CoverDeficit { amount_out: U256 } }   // new field on TokenDemand
pub enum TradeOutcome { Routed(Box<RoutedTrade>), Unroutable { contributors: SmallVec<[u16; 4]>, reason: RoutingError } }
impl ConvexRouter { pub fn route_v2(&mut self, snapshot: &PoolSnapshot, req: &RouteRequest) -> Result<RoutingResultV2, RoutingError>; }
pub struct RoutingResultV2 { pub trades: Vec<TradeOutcome>, pub snapshot_block_hash: B256 }
```

- Desired-state requests use `FlowOnly` (Stage-0 opposite-pair netting skipped, residual aggregation kept) and `Iterations` (deterministic; wall clock only in telemetry). `route_v2` refuses `RouterCow` and `WallClock` with `InvalidRequest` (`E3020`), because `RoutingResultV2` has no field for CoW records; schema-1.x `route()` keeps its defaults (`RouterCow`, `WallClock { ms: 150 }`, `Mixed`) and refuses `CoverDeficit` demands. `route_v2` allocates proceeds per trade with `allocate_trade_proceeds` (an exact-output trade spends only part of its demand's `amount_in`, which `allocate_proceeds_to_demands` asserts it spends in full); v1 keeps `allocate_proceeds_to_demands`, and both share one pro-rata rounding (`pro_rata_shares`).
- **Errors.** `route_v2` returns `Err` only for request faults (`InvalidRequest`, `InvalidSnapshot`, `CommitDiverged { pool_id }`; a merged-bucket overflow is `InvalidRequest`). Trade-local faults become `Unroutable { reason }` and the rest still routes: `PriceDeviation { demand_index, enforceable_out, reference_floor }`, `CoverUnreachable { amount_out, max_out }`, `TokenAbsent { demand_index }`, `GasUnpriced { token_id }` (gas valued into an output token with no price hint and no active native pool; a missing native hint stays `InvalidSnapshot`, an unpriced base currency is `InvalidRequest`). *(rev 5)* `route_v2` validates gas pricing of the base currency once, before any trade (`InvalidRequest`; `InvalidSnapshot` for an unpriced native token), even when no trade remains to route; `GasUnpriced` is raised only for an output token, after that check. A candidate path or split whose replay fails with an error that is not trade-local, such as a malformed pool, is dropped from the candidates as Stage 3 drops it, instead of failing the request; `InvalidSnapshot` still fails the request when it comes from a request-level check. *(rev 6)* A probe and the replay of its shape that disagree, or a split allocation that leaves input unseated, is `InvariantViolated` (a router fault, not trade-local), which fails the request. All are `E6010`; `RoutingError::is_trade_local` is an exhaustive match. Demands whose token the snapshot lacks come last, in demand order, so `to_route_answers` maps outcomes back to `RouteQuery` ids through `contributors` and allocations, never by position.
- **Snapshot pin.** A `route_v2` request whose pinned block hash differs from the snapshot's is `InvalidRequest` (`E3020`); the `E6100` check that a snapshot matches the observation block belongs to `HpmRuntime::snapshot_at` (§5.3.6), which advances the snapshot first and raises `E6100` if the hashes still differ.
- `allowed_pools` is intersected in `filter_eligible_pools`; `build_route_request` derives it only from `VenueFacts.eligible`, the venue `eligibility` reads executed at the pinned block (`ProviderLibrary::venue_reads`; Metarouter: `FactoryRegistry.targetToFactory(pool) != 0`, declared in HCL, so no Rust names it). A pool whose eligibility is not `Known(true)` is excluded.
- `PathFamilies::Single` for command-batch venues: a path never mixes two pool kinds (mixed chaining is unproven). Paths are enumerated once per pool kind, restricting Stage 1's eligibility to that kind's bitmap, because Stage-1 pruning keeps one best pool per hop token and filtering mixed paths afterwards would lose admissible ones; kinds come from `PoolKindTag::ALL` and are compared as tags, never matched by name.
- *(rev 5, rev 6)* `CoverDeficit` is solved by `solve_exact_in_for_out` (`src/exact_out.rs`) over `1..=min(ceiling, u128::MAX)`, the planning range (`E6112`). Each probe is short (an output below the target, zero included), covering, or rejected (a trade-local error: more than the route absorbs). One search closes on the least covering input in at most 128 steps after the first probe; its surplus is below the output one more input unit buys, so it is within 1 bp whenever that step is. The answer is exact when rejections are upward-closed and the output never falls as the input grows: one path through monotone pools (property-tested per pool kind), or a split over pool-disjoint paths, whose highest-averages allocation never shrinks a leg and where a leg that delivers nothing makes the probe short. Three regimes are known exceptions, each pinned by a counterexample test: a Curve NG pool once an input several times its input balance drains it to within about 0.01 % of its output balance; Pendle SY → PT near the market's proportion bound, where more SY first buys no more PT and then less (by up to about 2 %); and an Aerodrome stable pool with reserves below one 18-decimal token. Otherwise the search returns a verified covering input, never a wrong one. The candidate set: (1) every candidate path alone, each search starting at the least cover found so far; (2) whether or not a path covers alone, the *fill splits* over the *capped* paths (those that cannot cover alone and absorb less than the ceiling), each leg weighted by its exact capacity so that allocating the summed weights fills every leg: the cheapest capped legs (by output per unit of input) until they buy the target, the largest capped legs when the cheapest run out of legs first, and the cheapest legs that fall short joined by the pool-disjoint path that buys the rest alone for least (built again without the capped legs that buy less per unit than that remainder leg); an uncapped path only ever joins as the remainder; (3) only when nothing covers yet, every Stage-3 split shape at the ceiling; (4) Stage 2/3 at the least covering input, its new shapes searched from that input, and once more at the new least cover when that round lowered it by more than 1 bp. Split weights are `u128`, summed in 256 bits. Shapes are compared in canonical form (weights divided by their GCD, legs without weight or without input at the Stage-3 size dropped), so no allocation is searched twice. Each covering shape is evaluated once at its solved input and must replay what its probe saw (`InvariantViolated` otherwise). Candidates that clear the floor are ranked by input plus gas (gas converted at the rate of the admissible candidate that spends least), then by enforceable floor. With `max_splits = 1`, gross cover is exact over paths satisfying the replay assumptions. Exact-output telemetry sums every Stage-2/3 search and each full candidate evaluation. Fill splits report `ConvexBackendUsed::CapacitySplit`.

- **Exact-output floor and split search (PR-35 review).** If the least gross cover misses the scaled reference floor, the same shape may still cover at a larger input. The router checks the next input and may skip inputs below a fixed output threshold equal to the required floor at the start of that interval. For monotone output and upward-closed rejections, an input skipped by this test cannot pass the floor. The router never bisects the rounded, input-dependent floor predicate. The follow-up has a separate limit of 128 probes per covering shape. A full replay checks both bounds at the selected input. The surplus bound of the least gross cover does not extend to a later input taken to clear a floor.
- The fill-plus-remainder search retries shorter capped prefixes. A bounded grid also searches partial fills of pool-disjoint legs when a small capped trade can improve or the proportional search finds no admissible cover. The grid can quote every input up to 300 units per path, or sample at most 16 input levels per path at larger sizes, and tests at most 65,536 allocations. It proposes the lowest-input cover it found and replays it before ranking. If no admissible candidate survives, `CoverSearchIncomplete` identifies an incomplete floor or split search. After a completed search, an observed gross cover that fails its reference floor produces `PriceDeviation` with the observed floor values. `CoverUnreachable` is the completed-search result when no gross cover was found. An optional candidate's trade-local replay failure leaves other verified candidates available. Both use `E6010`. Neither carries a guarantee over paths excluded by Stage 1.
- A trade with no path is `Unroutable`; the bucket carries with its reason instead of failing the request.
- Floors: `min_out = floor(replay_out_at_fee_cap · (10000 − max_slippage_bps) / 10000)` (PR-35 replays at the snapshot fee; the fee-cap replay arrives with PR-36), and each contributor's floor share must be at least its reference floor, else the next candidate is tried and finally `Unroutable(PriceDeviation)`. The bridge sets `TokenDemand::min_amount_out = floor(reference_value(amount_in) · (10000 − max_price_deviation_bps) / 10000)` for both demand kinds (for `CoverDeficit`, `amount_in` is the spend ceiling), and `allocate_trade_proceeds` scales it to the input each contributor spent, `floor(min_amount_out · spent_in / amount_in)`. A merged trade carries over as a whole when one contributor misses its floor; that is exact because one plan has one mandate (DD-50), so the contributors of a pair share one reference price and one `max_price_deviation_bps`. A mandate's `max_price_deviation_bps` must exceed `max_slippage_bps` plus the pools' fees and price impact, or every trade carries over; the carried trade's `PriceDeviation` reason shows both numbers, so the cause is visible in the plan. The expected output shown to the user is the simulated output of the exact swap bytes at the pinned block (`hpm-sim`); no protocol quoter is called from Rust.
- `hpm-indexer/src/hydration.rs`: `HydrationStrictness::{FailClosed, SeedFallback}`; desired-state uses `FailClosed` (no seed fallbacks for fee, curve kind or tick spacing). A pool's fee cap is an input (`fee_caps: &BTreeMap<Address, u32>`), read by the runtime through the venue's `fee_cap_ppm` template (§3.3) and stored in a new `fee_cap_ppm` column (`hpm-pool-state` archive format bump); a pool without a known cap is not hydrated under `FailClosed`.
- `hpm-pool-state::ids` gains `PoolKindTag::{slug, from_slug}`, the only place that maps pool kinds to text; it adds no variant.
- `hpm index` stops seeding the single pre-merger pool (`build_default_chain_seeds`); seeds come from `ProviderLibrary::venue_seeds`.

### 5.6 `hpm-kernel`

**Kernel D** (`src/policy_math.rs`, re-exported in `lib.rs`; mirror `verification/creusot/src/kernel_d_policy_math.rs`; VCs `verification/smt/kernel_d_policy_math.smt2`; `check-kernel-sync.py` dictionaries and `--self-test` mutations extended; `verify-z3.sh` counts bumped). All u128 or u64, free functions, canonical loop shapes only.

```rust
pub enum ExactAllocationCheck { Exact, Empty, TooManyEntries, ZeroEntry, SumMismatch, Overflow }
pub enum TimeGate { Open, Deferred { earliest_secs: u64 } }

pub fn deviation_exceeds(observed: u128, target: u128, tolerance_bps: u32, min_change: u128) -> Result<bool, KernelMathError>;
    // |o − t|·10⁴ > t·tol  &&  |o − t| ≥ min_change
pub fn share_within_tolerance(amount: u128, total: u128, share_bps: u32, tolerance_bps: u32) -> Result<bool, KernelMathError>;
    // |amount·10⁴ − total·share| ≤ total·tol   (256-bit cross products)
pub fn split_exact_u128(total: u128, weights: &[u128], out: &mut [u128]) -> Result<(), KernelMathError>;
    // weights > 0; out[i] = ⌊total·wᵢ/W⌋ for i < n−1; out[n−1] gets the remainder; Σ out = total
pub fn check_exact_allocation(total: u128, amounts: &[u128], max_entries: usize) -> ExactAllocationCheck;
pub fn verify_round_conservation(received: u128, moved: &[u128], carried: u128) -> Result<(), KernelMathError>;
pub fn fee_drag_within_bps(value_base: u128, cost_base: u128, max_bps: u32) -> Result<bool, KernelMathError>;   // cost·10⁴ ≤ value·max
pub fn min_economic_amount(cost_base: u128, max_bps: u32) -> Result<u128, KernelMathError>;                      // ⌈cost·10⁴/max⌉
pub fn compound_threshold_met(accrued_base: u128, cost_base: u128, principal_base: u128) -> bool;
    // accrued² ≥ cost·(2·principal + cost), evaluated without division over U256 limb pairs. The right side needs up
    // to 258 bits; when it overflows 256 bits the result is false, which is exact because accrued² < 2²⁵⁶. Tested at u128::MAX.
pub fn evaluate_time_gate(now_secs: u64, last_secs: u64, cooldown_secs: u64) -> Result<TimeGate, KernelMathError>;
    // Open iff now ≥ last + cooldown (aero: allowed when now >= lastAllocated + cooldown)
```

Creusot contracts: `split_exact_u128` — Σ out = total, floor bound per entry, remainder < n; `check_exact_allocation` — `Exact` iff 0 < len ≤ max ∧ ∀ a > 0 ∧ Σ = total; `verify_round_conservation` — Ok iff received = Σ moved + carried; `compound_threshold_met` — equivalence with the real inequality; `evaluate_time_gate` — `Deferred{e}` implies e = last + cooldown > now; `deviation_exceeds` and `share_within_tolerance` — equivalence with the rational inequalities; `fee_drag_within_bps` (`INV-POL-01`) and `verify_round_conservation` (`INV-POL-02`) carry the SPEC-12 invariant ids. At least one Z3 VC per function plus one negative VC: PR-08 shipped 11 positive VCs (`VC-D01` to `VC-D11`, `VC-D11` being Kernel C's gate freshness, kept in `kernel_d_policy_math.smt2` because task 8.5 owns that file) and the in-file negative `NEG-D01`; `verify-z3.sh` binds every verdict to the label echoed before it (`VC-*` must be `unsat`, `NEG-*` `sat`; an unlabelled or unanswered check fails), for 38 positive and 2 negative VCs in all. `check-kernel-sync.py --self-test` runs 35 mutations over 20 functions.

**Errors and edges (normative).** Basis-point arguments above `10_000` return `InvalidBps` (`deviation_exceeds`, `share_within_tolerance`, `fee_drag_within_bps`, `min_economic_amount`). `deviation_exceeds` with `target = 0` treats every non-zero `observed` as a deviation (subject to `min_change`). `split_exact_u128` returns `InvalidInput` for empty weights, a zero weight or `out.len() ≠ weights.len()`, and `Overflow` when `Σ weights > u128::MAX`; only entries `0..n−1` can show a zero floor share (the remainder can lift the last, so callers check the last entry's floor themselves, §3.4 `weights_to_amounts`), and every entry satisfies `share_within_tolerance(out[i], total, wᵢ, tol)` for bps shares summing to 10⁴ whenever `total · tol ≥ (n − 1) · 10⁴`. `check_exact_allocation` reports the first failure in the order `Empty → TooManyEntries → ZeroEntry → Overflow / SumMismatch`. `verify_round_conservation` returns `Overflow` (Σ moved > `u128::MAX`), `Underflow` (Σ moved > received) or `InvalidInput` (received − Σ moved ≠ carried). `evaluate_time_gate` returns `Overflow` when `last + cooldown > u64::MAX`. `min_economic_amount` returns `Ok(0)` at zero cost for every valid cap and `Overflow` when no `u128` value is economic (the ceiling exceeds `u128::MAX`, or `max_bps = 0` with a positive cost); it never divides by zero and is the exact dual of `fee_drag_within_bps` for every valid cap (`VC-D09`). `compound_threshold_met` is exactly the inequality, so it is `true` at zero cost for every reward; §5.4.2 adds `accrued > 0` to the due rule.

**Kernel C** gains `evaluate_gate_freshness(plan_block: u64, gate_block: u64, gate_ts: u64, now_secs: u64, max_gate_age_secs: u64) -> GateFreshness` with `GateFreshness::{Fresh, BeforePlanBlock, Stale}`: `BeforePlanBlock` iff `gate_block < plan_block` (checked first; `gate_block == plan_block` is allowed); otherwise `Stale` iff `|now_secs − gate_ts| > max_gate_age_secs`, so a gate block more than the bound ahead of the local clock (a lagging clock or a misreporting node) fails closed like an old one; otherwise `Fresh`. In local-fork mode `now` is the chain head's time (DD-35), so a `ChainClock` advance does not trip it. Mirrored and synced (`VC-D11`); `evaluate_approval_gate` is unchanged (v1).

**Archetype math** (`src/archetype.rs`, not mirrored, proptested; DD-21; `lib.rs` gains `pub mod archetype;` and one export line): `pub const WEEK_SECS: u64 = 604_800`; `const fn week_floor(t: u64) -> u64` (infallible); `ve_end_for_weeks(t, weeks) -> Result<u64, KernelMathError>` = `week_floor(t) + weeks·W`, `Overflow` only when that end does not fit a `u64`; `const fn ve_extension_weeks(now, deadline, max_term_secs) -> Result<u64, KernelMathError>` returning the largest `w` with `week_floor(t + w·W) ≤ t + max_term` for every `t ∈ [now, deadline]` (if the interval crosses a week boundary this is `⌊max_term / W⌋`, else the value at `now`), `InvalidInput` when `deadline < now`, `Overflow` when `deadline + max_term_secs > u64::MAX`; a result of `0` is returned as is and the caller (DD-29) decides whether an extension is due. The maximum term is always a parameter. The kernel's README and crate doc state that `archetype` is the one module that is not Creusot-mirrored.

### 5.7 `hpm-accounting`

- DS-0 (A1, PR-09): `LotLedger` gains `cumulative_ordinary_income_base`, incremented on `YieldOrIncentiveClaim`; `verify_pnl_conservation` includes it (fixes the SPEC-12 §5.1 break).
- DS-0 (A2, PR-09; it depends on nothing): `CashFlowKind::Distribution` (external), `record_distribution(DistributionRequest)`, `record_internal_transfer(TransferRequest)` (moves basis without realising PnL), typed `counterparty: Option<Address>` on `CashFlowEvent`; `analyze.rs` stops parsing memo prefixes. As built (revision 4): `CashFlowEvent` carries `operation: LedgerOperation` (`Acquisition`, `Disposal`, `Distribution`, `TransferOut`, `TransferIn`), which `analyze.rs` counts, and `entry_id: Option<String>` (the lot id of an acquisition, the distribution id, the transfer id on both legs; `None` for a disposal). `DistributionRequest { distribution_id, position_id, asset, timestamp_unix_secs, quantity, value_base, recipient, specific_lot_id }` and `TransferRequest { transfer_id, from_position_id, to_position_id, asset, timestamp_unix_secs, quantity, specific_lot_id }`, taken by value; distribution and transfer ids share one booked-once set (`DuplicateEntryId`). A transfer writes `TransferOut` and `TransferIn` entries (`CashFlowKind::InternalRebalance`, zero cash flow) and moves each relieved slice into the destination with the basis it was relieved at. *(As built, revision 5.1.)* Every acquisition gets a ledger-assigned `AcquisitionSeq`; every lot, and every slice a transfer moves out of it, keeps that sequence, the acquisition time and the acquisition's original quantity (`TaxLot.{acquisition_seq, acquired_unix_secs, original_quantity}`). A position queues its lots in (acquisition time, sequence) order under every cost-basis method, and every method keeps the acquisition metadata; `Fifo` and `WeightedAverage` take units from the front of that queue, and `SpecificId` relieves the lot the caller names, wherever it sits (revision 5.2, P2-5, as PR-09 documents it at `7d458aa`). A position holds at most one lot per acquisition: a slice rejoins the destination's open lot of the same acquisition if there is one, and otherwise opens a lot named `<transfer_id>/<source lot id>` in its place in the relief order, on its first arrival in a position (an earmark lot moved into a vault, say) or on a return to a position its lot left entirely. `LotLedger::open_lot_of(position, asset, acquisition_seq)` finds the lot a slice is in either way, so FIFO order, holding periods and specific identification survive a transfer. Under `Fifo` and `SpecificId` a round trip that brings back every slice it moved changes no later relief only when the positions it passes through held no other slice of those acquisitions: a slice that joins another slice of its acquisition on the way leaves at the joined lot's basis pro rata, rounded down, so integer rounding can shift basis between positions while the total is conserved, and under `SpecificId` a lot that comes back under a derived name is found with `open_lot_of`, not by its old id (PR-09 `a720f22`). `WeightedAverage` relieves `⌊pool basis · quantity / pool quantity⌋` and spreads the relieved and the remaining basis over the real lots by quantity (no synthetic pool lot), so a slice that passes through a position holding other lots comes back at that position's average. New errors: `DuplicateEntryId`, `DuplicateLotId`, `SelfTransfer`, `UnsupportedCashFlowKind` (`Distribution` is refused outside `record_distribution`).
- **Distribution booking.** A distribution books the payout as an external outflow at the value paid, so total PnL is unchanged by it, and realises the price change of the relieved lots since they were acquired (`value_base − relieved basis`), which is zero for proceeds held in the base currency. Booking it at the relieved basis instead would make the external cash flow differ from what left the portfolio, so MWR and TWR would use a wrong amount (position-accounting delta and SPEC-04 §4.3a, revision 4).
- DS-4 (A3, PR-46): `hpm-runtime` ledger population takes classification from state: earmark-backed inflows are claims (lot id `txhash:logIndex`, idempotent), transfers to mandate recipients are distributions, transfers between managed positions are internal. The ledger knows no earmarks, so which lots a distribution or transfer relieves depends on its `CostBasisMethod`: A3 passes the earmark's lot id as `specific_lot_id` on a `SpecificId` ledger (FIFO would take the oldest lots, which need not be the earmarked claim). After a transfer the earmark's lot is found in the destination by `LotLedger::open_lot_of(destination, asset, acquisition_seq)`, with the sequence from the transfer's `ConsumedLot`: the slice rejoins the destination's open lot of the same acquisition if there is one, and otherwise arrives as `<transfer_id>/<txhash:logIndex>`, on its first arrival in the destination or on a return to a position its lot left entirely (revision 5.1).
- DS-4b (A4, PR-55): vault-leg deposits move earmark basis into a share lot; stake increases move reward basis into the stake position. A vault deposit changes asset and quantity (reward tokens in, machine shares out), which `TransferRequest` cannot express: task 55.1 adds a destination leg `{ to_asset, to_quantity }` to the transfer (or an equivalent convert-basis operation) in `ledger.rs`. *Lineage across an asset change (decided in revision 5.1):* the conversion is a new acquisition of the destination asset. It opens one lot with a fresh `AcquisitionSeq`, the transfer's timestamp as acquisition time, `to_quantity` as original and remaining quantity and the relieved basis, named `<transfer_id>`; the source slices' lineage ends there, and the journal's `TransferOut` and `TransferIn` entries keep both sides under the one transfer id. Rejoining never applies across assets, and the conversion realises no PnL.
- `verify_pnl_conservation` on a fresh ledger (`start_nav = 0`) does not depend on the end NAV: it checks the ledger's own consistency but cannot catch a wrong mark. The DS-4 and DS-4b exit proofs (tasks 49.1, 57.2) check the end NAV against an independent valuation at the same block.
- `hpm-accounting` errors carry no `DiagCode`; callers map them (§3.7 "Error codes").

### 5.8 `hpm-lowering`

**Files.** `src/v2.rs` (dispatch), `src/enforcement.rs`, `src/eoa.rs`, `src/safe.rs`, `src/swap_batch.rs`, `src/legacy/` (today's `ExecutionTarget` path moved unchanged; deleted in DS-6). `src/guard.rs` unchanged except a builder from `StepBound`s.

```rust
pub struct RoundLoweringRequest<'a> {
    pub stack: &'a AccountStack, pub chain: Chain, pub plan_block: &'a BlockRef,
    pub intents: &'a IntentSet, pub calls: &'a [BoundCall], pub swap_batches: &'a [SwapBatchSpec], pub order: &'a [BoundUnit],
    pub guard: Option<&'a GuardDeployment>, pub deadline: u64,
    pub first_nonce: u64,                               // EOA account nonce at the plan block
    pub mandate_hash: B256, pub policy: &'a LoweringPolicy,   // the plan mandate's hash (DD-50)
    pub classes: &'a YieldClassMap,                     // yield class and rate per (call, asset), from the resolved transitions
    pub coverage: &'a [BoundLegCoverage],               // attributed native and ERC-20 credits enforced before use (DD-32)
}
pub enum LoweredRound { Eoa(Vec<SealedExecutable>), Safe(Box<SealedExecutable>) }   // boxed: large variant
pub fn lower_round(req: &RoundLoweringRequest<'_>) -> Result<LoweredRound, LoweringError>;
pub fn assign_enforcement(stack: &AccountStack, call: &BoundCall, class_of: &YieldClassMap, guard: Option<&DecodedGuardDetails>) -> Result<Vec<StepBound>, LoweringError>;
pub struct EncodedSwapBatch {
    pub call: MultiSendCall, pub bounds: Vec<DeclaredBound>, pub pins: Vec<(Address, CodeIdentity)>,
    pub commands: BTreeMap<IntentIndex, u16>,          // exact-in or wrap command ordinals, never the trailing checks
}
pub fn encode_swap_batch(spec: &SwapBatchSpec) -> Result<EncodedSwapBatch, LoweringError>;
pub fn compute_safe_tx_hash(chain_id: u64, safe: &SafePin, tx: &SafeTx) -> B256;     // nonce from the pin
pub fn encode_exec_transaction(safe: &SafePin, tx: &SafeTx, signatures: &Bytes) -> Bytes;
pub fn build_rejection() -> SafeTx;                                             // nonce burn: to = safe, empty data, CALL
pub fn build_cancel(holder: Address, nonce: u64) -> EoaTx;                      // 0-value self-send at an expired step's nonce (DD-42)
pub fn compute_executable_id(e: &SealedExecutable, plan_block: &BlockRef) -> ExecutableId;
```

- **Enforcement assignment** follows §6.1 exactly and returns `LoweringError::UnenforceableBound { call, bound }` (`E7100`) when a mandatory bound has no point. `NativeArg` is accepted only if the argument is `Pinned` in the encoded calldata and non-vacuous (a min-out of 0, a deadline of `u256::MAX`, a recipient other than the declared one are vacuous). `SimulationGateOnly(ProtocolRateOnEoa)` is assigned only when `classes` marks the yield `RateKind::Fixed` and the call target's pin is `CodeIdentity::Manifest` (DD-42). A max-spent bound declared `by = allowance(...)` (`BoundSource::Allowance { approval_call }`) gets mode `EnforcementMode::Allowance { approval_call }` when the step's own exact approval caps what the consumer can pull (ERC-4626 `mint`).
- **EOA.** One `SealedExecutable` per `BoundCall` (and one per swap batch), nonces `first_nonce + step`, `EoaTx { from: holder }`. A call that spends an `Unenforced` credit produced earlier in the round is `E7101`. The `RawCalldata` blanket refusal and `PostConditionGuardPolicy::AllowUnguardedSequential` do not exist on this path.
- **Safe.** All calls of the round become `MultiSendCall`s (operation CALL only; a `DelegateCall` is refused) packed as `0x00 ‖ to ‖ value ‖ len ‖ data` into `multiSend(bytes)`. The first inner call is `guard.snapshotBalances(safe, tokens)` over every token any snapshot check names (DD-19); approvals whose consumer may use less than approved are followed by `approve(spender, 0)`; the guard call `assertSnapshotPostConditions(bundle)` is the last inner call, built from the batch-final `BatchGuard` bounds (deadline, codehash and beacon checks, balance floors, snapshot max spends, snapshot balance deltas, zero allowances). `SafeTx::Batch { multisend: MultiSendCallOnly, data }` with the nonce taken from `SafePin.nonce` (all gas fields zero by construction); `safe_tx_hash` is the EIP-712 hash with domain `{ chainId, verifyingContract: safe }` and the v1.3+ `SafeTx` typehash. Inner values are paid from the Safe's balance: Σ inner values ≤ free native inventory plus native `GuardBatch` credits whose bound coverage names the earlier producer and the call that consumes them. The wrapped native amount is limited to the reserved inventory and the coverage attached to that wrap call. A batch with state changes and no non-deadline guard check is refused.
- **Safe prefix coverage.** For `ProducerBound`, the producer is also the enforcement site. Verify the declared bound as a non-vacuous `NativeArg` or `NativeCheck` against the pinned producer’s exact calldata. For `GuardPrefix`, derive a snapshot minimum-received check for the Safe and the covered asset. Insert a contiguous block of `assertSnapshotBalanceDeltas` calls for that producer in canonical coverage key order, immediately after the producer and before any dependent debit, including every command in a packed consumer call. Use only a pinned guard whose assertion reads the opening snapshot without consuming or rewriting it. Include all prefix assets in the opening snapshot. Prove that every earlier call leaves that covered balance unchanged and that the producer’s credited delta is entirely attributable to the specified source, origin and receipt matcher. Reject a prefix claim based on an asset balance shared with another producer or origin. Reuse one identical assertion for legs of the same proved receipt group, and keep the final guard as the last call.
- **Final placement.** Lowering treats the final executable intents and their projected inputs as the complete debit set. Resolve each bound producer and consumer to the emitted inner call and, for a packed debit, its command ordinal. Check exact coverage of the debit set, checked sums per key and all asset, amount and attribution matches. A producer bound must satisfy `producer = enforcing < debit`; a prefix check must satisfy `producer < enforcing < debit`. Fail with `E7100` on missing, ambiguous, repeated, overspent or out-of-order evidence. Seal the resulting references only after all guard and approval calls are inserted.
- **Swap batches** (`swap_batch.rs`): command bytes from `CommandBatchSpec` (`exact_in` per family, `balance_check`, optional `wrap_native`); each command byte `& forbidden_flags` must be zero (the allow-revert flag is unrepresentable); `recipient` and `owner` fields are always the holder; `payer_is_user = true`, `AmountSpend` mode 0 with the exact amount; balance checks come last. Encoding uses `DynSolType::parse(layout.input)` and `abi_encode_params`. Record the actual emitted command ordinal for every input leg’s intent and validate its decoded asset and spend. Encode spend commands in ascending finalized `IntentIndex` within a batch. Refuse a group if that command order violates a dependency. Packing may share an inner call but must preserve a distinct command for each leg. Per-leg venues bind directly to the debit call.
- **Approve standard.** `derive_call_economic_target` (`lib.rs:480`) reads `BoundCall.approval.standard`; an ERC-721 approve is never read as an amount.
- **Executable id** (DD-05): EOA `H("hpm.dev/v2/executable/eoa", chain_id, from, nonce, to, value, data, plan block number and hash, deadline, step bounds with modes, sealed code pins)`; Safe `H("hpm.dev/v2/executable/safe", chain_id, SafePin, safe_tx fields, safe_tx_hash, step bounds, code pins, guard commitment, sealed leg coverage, plan block)`. Canonical coverage is ordered by `(ProjectedKey, AssetId)`, with debits ordered by `(inner, command, consumer)`. The hash commits the full proof digest, bound and check variant, producer intent and inner slot, enforcement slot, and each consumer’s intent, inner slot, optional command and amount. Reject unsorted or duplicate keys and duplicate debit sites for a key. Fees and gas limit are excluded.
- **Gas ceiling** per executable comes from simulation (DD-28) and is set by the runtime after `hpm-sim` returns.

### 5.9 `hpm-sim`

**SIM-01 (first, alone; it owns the root `Cargo.toml`).**

```toml
revm = { version = "=43.0.3", default-features = false, features = ["std", "c-kzg", "blst", "portable", "memory_limit"] }
revm-inspectors = { version = "=0.43.0", default-features = false, features = ["std"] }
alloy-evm = { version = "=0.39.0", default-features = false, features = ["std"] }
base-common-evm = { git = "https://github.com/base/base", rev = "990694fce8f1358b71cf0854e871f74e2a3e2cb9", default-features = false }
base-common-chains = { git = "https://github.com/base/base", rev = "990694fce8f1358b71cf0854e871f74e2a3e2cb9", default-features = false }
```

`revm-inspectors =0.43.0` keeps access-list output byte-identical. No source edit is needed to compile (verified on a workspace copy: clippy clean, `hpm-sim` and `hpm-routing` tests pass). Before PR-03 merges, the full PR gate runs on the bumped graph, including the `hpm-fork-proofs` tests, `cargo deny check` and `check-signer-isolation` (the de-risk run covered only `hpm-sim` and `hpm-routing`, and its scratch workspace used `revm-inspectors` 0.44.3; `ambassador` is in the build tree, contrary to the report). Required edits: `chain_rules.rs:303-320` becomes `const fn is_supported_base_upgrade(u: BaseUpgrade) -> bool` over a closed list ending at `Denim` (Everest, Zenith rejected), applied to any schedule by `resolve_base_spec(upgrades: impl Upgrades, timestamp) -> Result<BaseSpecId, SimError>` (so tests can schedule Everest and Zenith); the allowlist is the only floor (a pre-Fjord header fails closed through it; no separate minimum timestamp); `BASE_DENIM_TIMESTAMP = 1_793_901_600`; these and `base_evm_factory` are re-exported at the crate root; version text in the crate doc block of `lib.rs`, `README.md`, `deny.toml:11`, `.cargo/audit.toml:10`. The Denim allowlist lands in the same commit as the bump, because every Base block after 2026-11-05 resolves to Denim and the old allowlist would fail every wall-clock simulation.

**Activation admin (revision 4).** Revision 3 said no admin is wired because the static lookup returns `None` for Denim. That premise is false at `990694f`: Base's node and its proof client wire `cfg.beryl_activation_admin_address()` for every upgrade (`crates/execution/chainspec/src/spec.rs:582`, `crates/execution/evm/src/config.rs:117-123`, `crates/proof/proof/src/boot.rs:300`), and `ActivationRegistryStorage::admin` falls back to that static address when the admin slot is zero, as it is on mainnet. PR-03 shipped `hpm_sim::base_evm_factory()` as `BaseEvmFactory::new(None)` with the corrected rationale (no `hpm` step acts as the activation admin, so nothing simulates differently today). For parity with the node, task 25.1 makes `base_evm_factory()` wire the chain config's Beryl activation admin, exactly as the node does, and routes the pipeline's two `BaseEvmFactory::default()` call sites through it, so the decision lives in one function; its unit test asserts the wired admin equals the pinned chain config's.

**`check-base-rev`** (xtask, PR-03) asserts the base rev equals `BASE_NODE_COMMIT` in `scripts/base-anvil/install.sh`, read with the upgrade watch's grammar (an unquoted 40-hex value at column 0). It checks every `base/base` git dependency of the root manifest and of every `[workspace] members` manifest (a full commit; a branch, tag or abbreviated rev is drift; repository URLs are normalised across `https`, `ssh`, scp, `git` and `www.` spellings), refuses a `[patch]` for `base/base` in `Cargo.toml` or `.cargo/config{,.toml}`, and requires every such dependency to have a `Cargo.lock` entry resolved from `base/base` at that commit. It refuses a tree with no `base/base` dependency and a glob member, so it cannot pass vacuously. Tests: Denim resolves at a post-Denim timestamp and certifies; an unscheduled upgrade fails closed; B20 create, transfer and balance read in-process on a synthetic database whose activation flags are seeded as base-anvil seeds them. Fallback if revm 43 shows a defect: base `a9f6cc9d1c9aaec5079a6451d06f67e9c0590b15` (v1.5.6, revm 42) with the same Denim whitelist.

**Upgrades the pin does not know.** `BaseSpecId::from_timestamp` cannot return an upgrade whose timestamp the pinned commit leaves `None` (Everest at `990694f`, `config.rs:478`), which is how Denim went unnoticed at `5034ef8`. Three defences replace a time-to-live: (1) a scheduled CI job (`base-upgrade-watch`, daily and on dispatch; owner decision O5) compares the `*_timestamp` and `*_block` fields of `const MAINNET` in `base/base`'s `crates/common/chains/src/config.rs` at `BASE_NODE_COMMIT` with the latest release and opens one issue per (release, pinned commit) on drift; a failed fetch fails the run instead of reading as a missing schedule; a third step fetches base-anvil's `Cargo.lock` at its `SOURCE_COMMIT` and requires every `base/base` package in it to resolve to `BASE_NODE_COMMIT` (the install attestation covers `SOURCE_COMMIT`, not the base commit). The watch reads releases only, not Base's L1 upgrade signal (`getSchedule()`), which nodes in some modes apply before a release edits `MAINNET`; reading it needs an Ethereum RPC in CI (an owner decision, not taken in this change). Issues must be enabled for the job to open one. (2) at every Base observation and gate, the codehashes of the pinned predeploys must equal the manifest (`E7103` otherwise); (3) a canary: one version-sensitive B20 read executed by `eth_call` and by `hpm-sim` at the same block must agree (`E7103` otherwise). A step is never certified by the RPC; the canary only detects divergence. *(O5, decided by the owner 2026-11-30)* The fail-closed rule for activations the pin does not schedule (`certify_base_window`: certify only while the step's window ends before the horizon derived from L1 `ProtocolVersions` evidence) ships in PR-03 unenforced; task 26.2 enforces it for v2 with a live L1 read through `hpm-rpc`, and the schema 1.x path stays unenforced until DS-6 removes it. A block whose upgrade is above the ceiling (Everest, Zenith, or one the pin does not schedule) is refused with `E7103` as well; PR-03 maps `SimError::UnsupportedFork` to `E7001` because `E7103` arrives with PR-12, and task 26.2 remaps it.

**Seam (new entry points; `simulate_bundle` stays for v1).**

```rust
pub struct SequenceRequest<'a> { pub chain: Chain, pub block: &'a BlockRef, pub stack: &'a AccountStack, pub steps: &'a [SealedExecutable], pub mandate: &'a MandateV2 /* the plan mandate, DD-50 */, pub tracked: &'a TrackedSets, pub purpose: SimulationPurpose }
pub enum SimulationPurpose { Certify, Preview { at_timestamp: u64 } }
pub struct StepOutcome { pub step: u16, pub status: StepStatus, pub gas_used: u64, pub gas_limit_min: u64, pub deltas: Vec<BalanceDelta>, pub bounds: Vec<(StepBound, BoundCheck)>, pub trace: TxTrace, pub proceeds: Vec<Proceed>, pub alerts: Vec<GuardAlert> }
pub enum BoundCheck { Held, Violated }
pub struct SequenceOutcome { pub steps: Vec<StepOutcome>, pub first_blocking: Option<u16>, pub digest: B256 }
pub struct SignedSimulation { pub certificate: GateCertificate, pub trace: TxTrace }
impl Simulator {
    pub fn simulate_sequence(&self, req: &SequenceRequest<'_>) -> Result<SequenceOutcome, SimError>;
    pub fn simulate_suffix(&self, req: &SequenceRequest<'_>, from_step: u16) -> Result<SequenceOutcome, SimError>;
    pub fn simulate_signed(&self, raw_2718: &[u8], expected: &SealedExecutable, gate_block: &BlockRef) -> Result<SignedSimulation, SimError>;
    pub fn simulate_safe_batch(&self, req: &SequenceRequest<'_>, signatures: Option<&Bytes>) -> Result<SequenceOutcome, SimError>;
    pub fn reexecute_mined(&self, raw_2718: &[u8], parent: &BlockRef, mined: &MinedHeaderEnv) -> Result<StepOutcome, SimError>;   // parity (DD-23)
    pub fn canary(&self, block: &BlockRef, probe: &CanaryProbe) -> Result<Bytes, SimError>;                                        // §5.9 upgrades
}
pub struct MinedHeaderEnv { pub number: u64, pub timestamp: u64, pub base_fee: u128, pub coinbase: Address, pub prevrandao: B256, pub gas_limit: u64 }
pub fn project_proceeds(trace: &TxTrace, rules: &ReceiptRules, holder: Address) -> Result<Vec<Proceed>, SimError>;
```

- `pipeline.rs` is split without behaviour change into `pipeline/{mod,request,fc10_guard,prestate,observe,execute,report,certificate}.rs` before any other sim work (SIM-02).
- `ExecutionTrace`: `HpmInspector::log` records the emitting frame (`active_stack.last()`); each `TxTrace { index, logs: Vec<(u32 frame, Log)>, gas_used, status }` is on the output.
- Sequence: after each committed step, observe tracked and discovered balances and allowances, check each `StepBound` against the **measured** step delta (no caller-supplied `actual_output`), run the guard subset against the sequence pre-state (drain with `PositionValuation` from provider `valuation`, recipients, approvals, codehashes, health), and stop at the first blocking prefix (`E7102`, INV-DS-07). One certificate per executable; a sequence digest over them.
- **Outflow allowlist** (DD-44): from each step's trace, every ERC-20 `Transfer` and `Approval`, ERC-721 `Transfer`, `Approval` and `ApprovalForAll`, and native value leaving the holder must go to that step's pinned call targets or approved spenders, or to a mandate-listed recipient; anything else blocks the step with `E7105`, whatever the provider declared.
- Gas: `gas_limit_min` by binary search between `gas_used` and `min(tx gas cap, block gas limit)` (catches 63/64 effects).
- `simulate_signed`: decode EIP-2718 and accept only type 2 (EIP-1559) without an authorization list and with an access list that is empty or equal to the one `hpm` derived; recover the signer with k256, require it equals the submitter, require the decoded call equals the approved executable, execute with the tx's own nonce, gas and fees, and compute the Base L1 fee from the exact bytes. Return that execution’s trace with the certificate. The runtime decodes attributed proceeds from the trace’s logs with the same decoder and re-derived rules used for settlement.
- Safe: payload parity (`execTransaction` calldata equals the built one), FC-10 MultiSend arm (last inner call is a CALL to the guard; nothing state-changing after it), `safeTxGas = gasPrice = 0` decoded and enforced, `ExecutionSuccess`/`ExecutionFailure` detected, frame-based ERC-20 bool-return check, holder/operator/submitter accounting (submitter gas is not holder drain), Safe pin re-checked by `ViewAssertion`s. A `simulateAndRevert` preview through `SimulateTxAccessor` may be shown before signatures exist and never certifies.
- `ViewAssertion { target, calldata, decode, expect: Eq|Ge|Le, stage: Pre|AfterStep(k)|Final }` replaces new uses of `ProtocolHealthProbe`.
- Code identity: `ProxyVerificationMode::NativePrecompile { class }` checks code `== [0xef]` and the B20 address prefix; the Base precompile addresses (`0x…0100`, `0x8453…01`, `0x8453…02`, `0xB20F…`) are classified so a B20 call is not `E3031`. A certificate whose window `[plan block timestamp, approval expiry]` crosses the next scheduled Base upgrade is refused (`E7103`).
- Proceeds: `project_proceeds` runs `hpm_execution_ir::model::receipt_decode::decode_logs` over simulated logs (the same decoder as settlement; never `hpm-runtime`), adds native value received by the holder from rule emitters, and reconciles Σ per asset with the holder's measured delta (plus gas for native); a mismatch or a non-holder recipient blocks (`E7105`). Predicted proceeds are committed in the report digest as informational fields.
- `resolve_trusted_guard_codehash` matches manifest entries by `ProtocolArchetype::PostConditionGuard`, not by id substring; the guard ABI and decoder move into `hpm-execution-ir/src/guard_abi.rs`, shared with `hpm-lowering`.

### 5.10 `hpm-exec`

```rust
impl Broadcaster {
    pub async fn submit_executable(&self, auth: &ExecutableAuthorization, signed: SignedEnvelope) -> Result<SubmitOutcome, ExecError>;
}
pub struct ExecutableAuthorization { /* private: approval, executable, gate certificate; built only by verify_executable_gate */ }
pub fn verify_executable_gate(approval: &PlanApproval, exe: &SealedExecutable, cert: &GateCertificate, journal: &ExecutionJournal, now_secs: u64, fees: &TxFees) -> Result<ExecutableAuthorization, ExecError>;
pub fn sign_eoa_executable(signer: &ExecutionSigner, exe: &SealedExecutable, fees: &TxFees, gas_limit: u64) -> Result<SignedEnvelope, ExecError>;
pub enum OwnerSignature { Eip712 { owner: Address, sig: [u8; 65] }, EthSign { owner: Address, sig: [u8; 65] }, ApprovedHash { owner: Address }, SubmitterIsOwner { owner: Address } }
pub struct SafeSignatureSet { /* private: sorted ascending by owner, deduplicated, threshold-checked, recovered */ }
impl SafeSignatureSet {
    pub fn assemble(pin: &SafePin, safe_tx_hash: B256, sigs: Vec<OwnerSignature>, submitter: Address, approved_on_chain: &BTreeSet<Address>) -> Result<Self, ExecError>;
    pub fn encode(&self) -> Bytes;
}
pub fn sign_safe_tx_hash(signer: &ExecutionSigner, pin: &SafePin, safe_tx_hash: B256) -> Result<OwnerSignature, ExecError>;
pub fn write_encrypted_keystore(path: &Path, passphrase: &SecretPassphrase) -> Result<Address, ExecError>;   // fresh key for fork proofs and owners; never a CLI key flag
```

- `verify_executable_gate` checks approval digest membership and order, that every earlier executable of the run is `Confirmed` and canonical, gate block ≥ plan block and fresh (`evaluate_gate_freshness`), fees within `FeeCeiling`, gas limit within the executable's ceiling, and that the certificate's `signed_tx_hash` equals the envelope's (`E8100` to `E8104`).
- `submit_executable` reserves one nonce lease and one journal row (`execution_journal` key `executable_id ‖ 0`), sends, and returns; it never waits for a receipt (the runtime polls). Journal schema v3 adds `intent_id`, `step` and receipt logs on `Confirmed` (`ReconciliationOutcome::Confirmed` carries the logs). A stuck transaction is replaced with the same bytes and a higher fee within the ceiling (`min_replacement_fee_bump`), without a fresh approval.
- Safe: `safe_tx_leases` table, key `chain ‖ safe ‖ safe_nonce` → `{ safe_tx_hash, executable_id, deadline, state: AwaitingSignatures|Signed|Exported|Submitted|Executed|Rejected|Expired }`. Planning over a non-terminal lease is `E8107`; a lease whose guard deadline has passed on chain time becomes `Expired`, which no longer blocks planning (the batch can only revert). `hpm apply --reject-safe-nonce` builds `build_rejection` and runs the same signing flow; when a gate aborts a batch that already holds a full signature set, `apply` records the abort and prints the `--reject-safe-nonce` command for that nonce. `approveHash(bytes32)` from an owner EOA is an EOA executable under the same approval; its receipt is required before the Safe step.
- **Bearer risk of a signed SafeTx.** When the declared submitter is an owner, its part of the signature set is `SubmitterIsOwner` (v = 1, r = owner), so the set is valid only in a transaction that owner sends; `hpm` prefers this layout. When the submitter is not an owner, a complete signature set is a bearer instrument until its deadline: the plan says so, the artefact is written with mode 0600, and the lease records `Exported` before any signature file leaves `hpm`.
- **EOA cancel.** `build_cancel` (a 0-value self-send at the same nonce) is signed under `approval.cancel_fee_ceilings` only after `expires_at` has passed on chain time and only for a nonce whose pending record is `Broadcast` or `Exported`; it needs no fresh approval because it moves nothing (DD-42).
- The payload matches in `gate.rs:614-629` and `:640-657` become exhaustive (no `_ =>`).
- `ExternalWalletMode::SafeProposal` exports a `SafeSigningRequest` (EIP-712 typed data, `safe_tx_hash`, owners, threshold, nonce) and imports `owner:0x…<65-byte hex>` lines. No Safe Transaction Service (ADR-001).

### 5.11 `hpm-registry`, contracts manifest, xtask

- `ProtocolArchetype` gains `VoteEscrowStake`, `SmartAccount`, `SmartAccountFactory`, `MultiSendCallOnly`, `DeterministicDeployer`, `PostConditionGuard`, `CommandRouter`.
- `ProxyKind` gains `SafeProxy` (singleton at slot 0) and `NativePrecompile` (code `0xef`). Tokens are not added to the manifest (they are pinned by `observed()` or `precompile("b20")`). `ProtocolArchetype` also gains `Eip7702Delegate` (no entry in this change, DD-37) and `BasePredeploy` (the predeploy pins of §5.9).
- `ContractEntry` gains optional `first_block` for ERC-721 collections that hold bound resources (sAERO escrow, CL position manager): the start of the operator scan (DD-45).
- `ContractEntry` gains optional `deployment = { kind = "create2", factory, salt, initcode_keccak }` and `status = "deployed" | "predicted"`; a predicted entry must be verified live before use and fails closed without code.
- `xtask verify-contracts` replaces the exact counts 118/3/80 by computed counts plus floors, and checks offline: `keccak(fixture runtime) == CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH == manifest codehash` and `CREATE2(factory, salt, keccak(initcode)) == manifest address`.
- New ABIs (interfaces only, ADR-017): `contracts/abis/aero/{IToken,IVotingEscrow,IVoter,ILeafVoter,IFactoryRegistry,IMetarouter,IVotingRewardsManager,IGauge}.json` built from `dromos-labs/metadex-public@2ce1816b20948c26a2eec52419c9eccac3857136` `V3/src/interfaces` (MIT); `contracts/abis/aero-cl/{ICLFactory,ICLPool,INonfungiblePositionManager,ICLGauge,ICLGaugeFactory}.json` from `dromos-labs/metadex-slipstream-public@f99f2095918cab69eafeffa2c3d0a8762de737b7`; `contracts/abis/safe/{SafeL2,SafeProxyFactory,MultiSendCallOnly,CompatibilityFallbackHandler,SimulateTxAccessor}.json` from `safe-global/safe-deployments@7dcfd957ff44e627d7355b398ecde82b73b10a3f` v1.4.1 (LGPL-3.0: ABI only); `contracts/abis/hpm/HpmPostConditionGuard.json` (first party); `contracts/abis/makina/SanctionsList.json` (one function, `isSanctioned(address) view returns (bool)`, hand-written from the selector confirmed in the oracle's bytecode). Each is `jq -S .abi` output; `abi_sha256` is recomputed on the committed bytes. Existing Makina ABIs are valid for Base (selector check 87/87, 12/12, 36/36, 52/52).
- Pins (Appendix A) are taken at Base block 64,184,800 and cross-checked on a second endpoint; the manifest's `verified_blocks."8453"` moves to that block.

### 5.12 CLI and API

**Commands** (`bins/hpm-cli/src/commands/`; `plan.rs` becomes `plan/{mod,v1,v2}.rs`; new `apply.rs`, `import.rs`, `state.rs`; `diff.rs` deleted in DS-1; `execute.rs` stays for schema-1.x files until DS-6, DD-34):

```
hpm plan    <FILE> [--rpc-url URL] [--out PLAN.json] [--json] [--detailed-exitcode] [--validity SECS]
                   [--max-fee-gwei N] [--events PATH|-]
hpm apply   <FILE> [--plan PLAN.json] [--approve 0x<64-hex>] [--accept-irreversible] [--accept-recipient ADDR]...
                   [--keystore PATH --passphrase-file PATH]
                   [--unsigned-out PATH] [--submit-signed PATH] [--safe-signatures PATH] [--sign-safe-as PATH]...
                   [--reject-safe-nonce N] [--no-wait] [--rpc-url URL] [--json] [--events PATH|-]
hpm import  <FILE> <ADDRESS> [<ID>] [--discover] [--rpc-url URL] [--json]
hpm state   list | show <ADDRESS> | pending | earmarks | runs | forget <ADDRESS>   [--json]
hpm execute (schema-1.x files only until DS-6)    hpm simulate (schema-1.x files only)
hpm status (unchanged)    hpm check, init, index, protocols, serve, analyze (unchanged)
```

`--config` gains `[runtime] mode = "production" | "local-fork"` (default production; DD-35); fork proofs write it into their workspace config.

- `plan` dispatches on `CompiledFile`; v1 keeps today's body (`plan/v1.rs`). v2 calls `plan_desired`, renders with `render_desired_plan` (new `render_plan.rs`, pure), and writes the artefact with `--out`. Row markers (ASCII): `+` create, `~` update, `-` destroy, `-/+` replace, `=` unchanged, `defer` (earliest time), `blocked` (code and reason), `next` (next round), `refused` (`E7100`/`E7103`), `state` (state-only change). Every step shows its enforcement modes, gas, and labels: "irreversible until <date>", "permanent", "exit is queued (<n> days)", full recipient addresses, unfed destinations.
- `apply` always takes the strategy `FILE` and refuses an artefact whose desired or provider digest differs from the file's (`E8100`); the gates use the file's mandate (DD-36). Without `--plan` it plans, prints the plan and asks the user to type the first six hex characters of the approval digest it computed itself. Non-interactive mode requires `--plan` and `--approve` with the full `0x`-prefixed 32-byte digest, as v1 does today (`bins/hpm-cli/src/tty.rs:172`); a run with an irreversible effect also needs `--accept-irreversible` (`E8109`), and a transfer to a recipient never paid before needs `--accept-recipient <ADDR>` (`E8108`). A schema-1.x file is refused with a usage error pointing to `hpm execute`. With an active run in `state.redb`, `hpm apply` resumes it. `--unsigned-out` writes the pending record as `Exported` and then exports only the next envelope with its gate certificate (later bytes depend on receipts); `--submit-signed` submits it after `simulate_signed`. Keystores only (INV-CLI-06).
- `execute` keeps today's v1 behaviour and flags and refuses a schema-2.0.0 file with a usage error pointing to `hpm apply` (DD-34). Its INV-CLI-06 and INV-CLI-07 tests (`cli_integration.rs:338-474`) stay; `apply` gets the same tests (`--mnemonic` and `--passphrase` are unknown flags; non-interactive without `--approve` exits 7).
- `import` parses `ADDRESS` with `ResourceAddress::from_str` (`position.mag7["nvda"]` is quoted by the shell). It refuses an approved address or operator on the NFT (`E6113`).
- `state forget` stops managing and never sends a transaction.
- Exit codes: unchanged table; new `8 EXIT_PLAN_HAS_CHANGES` only with `--detailed-exitcode`; exit 6 reads "apply paused; resume with `hpm apply`". `From<RuntimeError>` maps the new variants (no catch-all to usage).
- NDJSON events (`--events`) have stable names used by fork proofs: `plan.observed`, `plan.written`, `apply.run_started`, `apply.gate_passed`, `apply.signed`, `apply.exported`, `apply.broadcast`, `apply.included`, `apply.awaiting_depth`, `apply.settled`, `apply.verified`, `apply.cancelled`, `apply.paused`, `apply.aborted`, `apply.run_finished`; each carries `run_id`, `intent_id`, `step`, `executable_id` and, where relevant, `tx_hash`, `block` and (for `apply.awaiting_depth`) the block number it waits for.
- `--swap-in/out/amount`, `--compare-1inch`, `--one-inch-url`, `--one-inch-api-key-file` are removed in DS-3 (DD-15).

**API** (`crates/hpm-api`): DS-1 deletes `POST /v1/diff` with `post_diff`, its DTOs, OpenAPI entries, `protected_paths` entry and the `"diff"` route keyword; `/v1/compile`, `/v1/plan` and `/v1/simulate` return `422` with problem type `schema_v2_unsupported` for schema-2.0.0 sources (plan and simulate fabricate balances for v1 until DS-6). The Minikube smoke (`infra/helm/hpm-stack/templates/anvil-smoke.yaml:133-157`) asserts `module_count >= 35` instead of `== 35` and gains a v2 `422` probe. Nothing else changes before DS-6.

**Docs** (per PR, in this order): `xtask emit-ui-fixtures` when the OpenAPI changes, `xtask docs generate`, `git rm` pages of removed commands (`reference/cli/diff.mdx`; `execute.mdx` stays, marked schema 1.x), update `COMMAND_DOCS`, `ARG_DOCS` (keys extended to `"state list"`-style paths for nested subcommands) and `EXIT_CODE_DOCS`, compute the `assemble.rs` literals ("11 subcommands", "35 modules", "118/80", `:409-437`) instead of hard-coding them, update the help text at `bins/hpm-cli/src/lib.rs:150` and the `E4021` text (it names `--compare-1inch`), rewrite `guides/cli.mdx` and `getting-started.mdx` where they name `diff`, the v2 use of `execute` or `--swap-*`, add a stale-page check to `xtask docs check`. Generated diagnostics docs show the schema-2.0.0 code ranges under a banner "schema 2.0.0, rolling out in DS-1 to DS-4b" until DS-6. Golden `plan-desired.txt` is rendered from a synthetic `PlanArtifact` with synthetic addresses.

---
## 6. Enforcement table

### 6.1 Mandatory-bound matrix (INV-DS-06, DD-18)

A step's bounds come from its provider declaration (`bound` blocks, yields with `enforced`, approvals) plus the engine's own (deadline, code identity of every call target). `hpm_lowering::assign_enforcement` gives each bound exactly one mode by this matrix; "refuse" means `E7100` and the step is not offered.

| Bound | Yield class | EOA (sequential) | Safe (atomic batch, guard last) |
|---|---|---|---|
| Max spent (each consumed asset) | any | `NativeArg` on the exact amount argument **and** an exact approval (allowance = amount, DD-43), or `Allowance` alone when the step's exact approval caps what the consumer can pull (ERC-4626 `mint`); native value: `TxValue`. Refuse if none exists. | `NativeArg` where it exists, plus `BatchGuard` `SnapshotMaxSpend` per asset |
| Min received | `market` | `NativeArg` (min-out argument) or `NativeCheck` (router balance check); else refuse | `NativeArg` where it exists, plus `BatchGuard` `SnapshotBalanceDelta` / `BalanceFloorCheck` |
| Min received | `protocol_rate`, ERC-20 receipt | `NativeArg` if the call has one (Makina `minShares`, ERC-4626 `mint` shares); else `SimulationGateOnly(ProtocolRateOnEoa)` only for `rate = "fixed"` on a manifest-pinned target (Aave aToken); else refuse (DD-42) | `BatchGuard` `SnapshotBalanceDelta` |
| Min received | `protocol_rate`, non-token receipt (stake amount, NFT liquidity) | `SimulationGateOnly(NonTokenReceipt)` plus a post-receipt `verify` | same |
| Min received | `discovered` | none; never spent in the same round (`E7101`) | same-batch spend up to the haircut preview share and the attributed per-leg inclusion bound. Uncovered proceeds settle into earmarks for a later round |
| Deadline | `market` steps | `NativeArg` (deadline argument); else refuse | `BatchGuard` deadline (every batch) |
| Deadline | other steps | `NativeArg` when the call has a deadline argument; else `SimulationGateOnly(NoDeadlineArg)`: signing happens right after the gate, and a transaction still pending at `expires_at` is cancelled by a 0-value self-send at its nonce (DD-42) | `BatchGuard` deadline (every batch) |
| Recipient of value (claim, swap, withdraw, transfer) | any | `NativeArg` (the address is in the bytes); must equal the holder or a mandate-listed recipient; every address argument passes the provenance check (`E3108`) and the simulated trace passes the outflow allowlist (`E7105`, DD-44) | same, plus `BatchGuard` `SnapshotMaxSpend` on outflows |
| Code identity of each call target | any | `SimulationGateOnly(CodeIdentityOnEoa)`; the holder's own code is re-observed at every gate (an EIP-7702 delegation to an unpinned delegate is `E7107`) | `BatchGuard` `CodehashCheck` (non-proxy, clones) / `BeaconCodehashCheck` (beacon proxies); EIP-1967 implementation slots `SimulationGateOnly(ProxyImplementationSlot)`; B20 `SimulationGateOnly(NativePrecompile)` plus the upgrade-window rule |
| Allowance residue | any | exact approvals; a residual allowance after the round is drift and is revoked by the next plan (shown in the plan) | `approve(spender, 0)` after a consumer that may use less, plus `BatchGuard` `ZeroAllowanceCheck` for every approval in the batch |
| Health | — | out of scope (no debt in DS-1 to DS-4b); a withdrawal while the holder has debt is refused by a precondition | same |

No row needs a new check kind (DD-19). On a Safe the balance bounds are measured from the guard's transient snapshot taken by the batch's first inner call, so an inflow between plan and inclusion (accrual, an airdrop, a donation) neither loosens nor tightens them: `SnapshotBalanceDelta` checks `post − snapshot ≥ min`, `SnapshotMaxSpend` checks `snapshot − post ≤ max`. The latter measures the net decrease over the batch. An inflow within the batch can offset an outflow. Each payout’s exact amount comes from its sealed ERC-20 transfer calldata. The calldata pre-balance sections (`BalanceDelta`, `MaxSpend`) stay for schema-1.x bundles only. `BalanceFloorCheck` is an absolute floor and needs no snapshot.

### 6.2 Per provider action

Calls are listed in execution order; on an EOA each call is its own executable, on a Safe all calls of the round form one batch opened by `guard.snapshotBalances` and closed by the guard. "Arg" means `NativeArg`. "EOA sim-gate" means `SimulationGateOnly`: in the Deadline column with reason `NoDeadlineArg` (cancel at expiry), in the Min received column only for a `rate = "fixed"` yield (`ProtocolRateOnEoa`) or a non-token receipt (`NonTokenReceipt` plus `verify`). Every row's harvest and value-moving actions on a bound resource are additionally blocked while an approved address or operator exists (`E6113`, DD-45).

| Provider · action | Calls | Max spent | Min received (class) | Deadline | Recipient | Notes |
|---|---|---|---|---|---|---|
| `aave_v3.supply` · create / increase | `asset.approve(pool, d)`; `pool.supply(asset, d, holder, 0)` | Arg `amount` + exact approval | aToken `d − 2` (protocol_rate, `rate = "fixed"`): EOA sim-gate; Safe guard delta | EOA sim-gate; Safe guard | Arg `onBehalfOf` | `d` = delta or create amount; `reversible()` |
| `aave_v3.supply` · decrease | `pool.withdraw(asset, d, holder)` | aToken `d + 2` (protocol_rate, fixed): EOA sim-gate; Safe guard max-spend | asset `d` (exact by code, fixed): EOA sim-gate; Safe guard delta | as above | Arg `to` | precondition: holder has no debt |
| `aave_v3.supply` · destroy | `pool.withdraw(asset, 2²⁵⁶−1, holder)` | whole aToken balance | asset ≥ observed balance (protocol_rate) | as above | Arg `to` | binding forgotten at settlement |
| `erc4626.vault_position` · increase | `asset.approve(vault, max_in(previewMint(s)))`; `vault.mint(s, holder)` with `s = previewDeposit(d)` | `Allowance` (the exact approval caps what `mint` can pull) | shares `s` exact: Arg `shares` on both holders (+ Safe guard delta) | as above | Arg `receiver` | DD-42; a donation that raises the share price beyond `max_in` makes `mint` revert; residual allowance revoked (EOA next plan, Safe in batch); used by the offline proofs (fixture vault with `mint`, task 6.5) |
| `erc4626.vault_position` · decrease / destroy | `vault.withdraw(d, holder, holder)` / `vault.redeem(all, holder, holder)` | shares (protocol_rate, variable): **EOA refused (`E7100`)**; Safe guard max-spend | assets: Safe guard delta | Safe guard | Arg `receiver` | ERC-4626 offers no native share cap on exit; use a Safe |
| `aero.cl_position` · create | `t0.approve(nfpm, a0)`; `t1.approve(nfpm, a1)`; `nfpm.mint({…, a0, a1, min0, min1, holder, deadline, 0})` | Arg `amount0Desired`/`amount1Desired` + exact approvals | liquidity (market): Arg `amount0Min`/`amount1Min` | Arg `deadline` | Arg `recipient` | id from `Transfer(0, holder, id)`; residual allowance: EOA revoked next plan, Safe `approve(·,0)` + guard zero-allowance; stake is the next round |
| `aero.cl_position` · update `staked` | `nfpm.approve(gauge, id)` (ERC-721); `gauge.deposit(id)` | — | — | EOA sim-gate; Safe guard | — | verify `gauge.stakedContains(holder, id)` |
| `aero.cl_position` · increase (staked) | `gauge.withdraw(id)`; approvals; `nfpm.increaseLiquidity({id, a0, a1, min0, min1, deadline})`; `nfpm.approve(gauge, id)`; `gauge.deposit(id)` | Arg desired + exact approvals | Arg mins (market); emissions paid by `gauge.withdraw` (discovered, same rule as harvest) | Arg `deadline` | — | DD-26; mandate checked after each EOA step; the emissions become the policy's earmarks when the position attaches a compound policy, else free inventory (PR-10 confirms the payout) |
| `aero.cl_position` · decrease (staked) | `gauge.withdraw(id)`; `nfpm.decreaseLiquidity({id, L, min0, min1, deadline})`; `nfpm.collect({id, holder, max, max})`; `nfpm.approve(gauge, id)`; `gauge.deposit(id)` | liquidity `L` (Arg) | Arg mins (market); emissions from `gauge.withdraw` (discovered) | Arg `deadline` | Arg `collect.recipient` | |
| `aero.cl_position` · harvest | `gauge.claimEmissions(holder, holder)` | — | AERO (discovered) | EOA sim-gate; Safe guard | Arg `recipient` | origin = the gauge's pool |
| `aero.cl_position` · destroy | `gauge.withdraw(id)`; `decreaseLiquidity(all)`; `collect`; `nfpm.burn(id)` | as decrease | as decrease | Arg | Arg | |
| `aero.stake` · create | `aero.approve(escrow, v)`; `escrow.createStake(v, w, permanent)` | Arg `value` + exact approval | stake amount `v` (protocol_rate, non-token): sim-gate + verify `staked(id).amount == v` | EOA sim-gate; Safe guard | — | id from `Transfer(0, holder, id)`; allocation is the next round; `permanent()` or `locked_until(ve_end_for_weeks(t, w))` |
| `aero.stake` · increase | `aero.approve(escrow, v)`; `escrow.increaseStakeAmount(id, v)` | Arg `value` + exact approval | stake amount (non-token): sim-gate + verify | as above | — | always `followed_by` allocation; deferred with it, and blocked with it when the allocation update is blocked (a named pool's failed pin, `E6101`, or a failed gauge check, `E6103`; its bucket carries) |
| `aero.stake` · update `term` | `escrow.increaseStakingPeriod(id, w)` | — | — | as above | — | precondition: not permanent; `locked_until(ve_end_for_weeks(t, w))`; verify `staked(id).end == ve_end_for_weeks(t, w)` at the receipt block's timestamp; `followed_by` allocation, so blocked with it when the allocation update is blocked (`E6101`, `E6103`) |
| `aero.stake` · update `allocation` | `voter.allocate(id, chainDispatches, gaugeDispatches, holder)` | — (value 0) | — | as above | Arg `refundRecipient` | gate: cooldown; preconditions: chain active, gauges exist, activated, non-zero emission cap, ≤ `maxGauges`, no allocation on other chains; verify every `allocations(id, gauge)` exactly (E7104) |
| `aero.stake` · harvest | `voter.claimRewards(id, [{8453, 0, 0, holder, fees, incentives}], holder)` | — | each pool's tokens (discovered) | as above | Arg `params[0].recipient` | sim blocks a non-holder recipient (E7105); engine custody check: no approved address and no approved operator (`E6113`, DD-45), because `VotingEscrow.isAuthorized` accepts both |
| `aero.metarouter` · swap round | `t.approve(metarouter, Σ in_t)` per input token; `metarouter.execute(commands, inputs, deadline)` | Arg `AmountSpend` + exact approval; native `TxValue` for `wrap_native` | Arg `minAmountOut` per command (market) **and** `NativeCheck` balance check per output asset | Arg `deadline` | Arg `recipient` = holder (encoder enforced) | allow-revert flag unrepresentable; one family per path |
| `uniswap_v3.swap_router02` · swap leg | `t.approve(router, in)`; `router.multicall(deadline, [exactInput({path, holder, in, minOut})])` | Arg + exact approval | Arg `amountOutMinimum` (market) | Arg `deadline` (multicall) | Arg `recipient` | DS-3 venue; not batchable with aero |
| `makina.machine_position` · increase | `token.approve(depositor, a)`; `depositor.deposit(a, holder, minShares, 0)` | Arg `assets` + exact approval | shares (protocol_rate): Arg `minShares` on both holders (+ Safe guard delta) | EOA sim-gate; Safe guard | Arg `receiver` | preconditions: whitelist, sanctions, recovery mode, share cap; B20 token: native-precompile pin; `queued_exit(read.finalization)` |
| `makina.machine_position` · decrease (deferred) | `redeemer.requestRedeem(shares, holder, minAssets)`; settle: `redeemer.claimAssets(requestId)` after `finalizationDelay` | Arg `shares` | Arg `minAssets` | EOA sim-gate; Safe guard | Arg `receiver` | request id from the receipt; declared and unit-tested, not part of any exit proof |
| distribute · transfer to recipient | `token.transfer(recipient, a)` (ERC-20 only, in the leg's `as`; native payouts are `E1212`, DD-27) | Arg `amount` | — | EOA sim-gate; Safe guard | Arg `to` (mandate-listed, full address in the plan) | outflow cap checked when the payout is admitted after routing, at its exact amount, and again at the gate against the logs of the cap's window (§5.3.1, §5.4.5, §7.3 step 4); it bounds `hpm`'s own payouts against the history observed at the gate (revision 5.2) |
| Safe · batch start | `guard.snapshotBalances(safe, tokens)` (first inner call) | — | — | — | — | transient storage only; makes the batch's balance bounds exact (DD-19) |
| Safe · approveHash | owner EOA `safe.approveHash(h)` | — | — | — | — | its receipt is required before the Safe step |
| Safe · reject (nonce burn) | SafeTx `{to: safe, data: 0x, CALL, nonce}` | — | — | guard not needed | — | burns an outstanding nonce |

---

## 7. Approval protocol

### 7.1 Artefacts

- **Intent id** (§5.4.4): what the plan does, independent of bytes, fees and block.
- **Executable** (`SealedExecutable`): one transaction (EOA) or one SafeTx (Safe), exact bytes at the plan block; **executable id** (§5.8) excludes fees and gas limit (DD-05).
- **Plan approval** (`PlanApproval`): `digest = H("hpm.dev/v2/approval", intent_id, executable ids in order, fee ceilings per chain, gas ceilings in order, cancel fee ceilings per chain, expires_at_unix)`. The digest is also the run's `RunId`. Interactively, `apply` shows the plan and the user types the first 6 hex characters of the digest that `apply` computed itself; that is an attention check, not an authenticator. Non-interactively, `--approve` must carry the full 32-byte digest (DD-36).
- **Plan artefact** (`PlanArtifact`, JSON, `schema = "hpm.plan/2"`): everything above plus the canonical `IntentSet`, the rendered views and simulation results. `apply <FILE>` compiles the file, requires its desired and provider digests to equal the artefact's, recomputes the intent id from `intent_set`, every executable id and the approval digest, and refuses any mismatch (`E8100`); it gates with the file's mandate. For covered Safe batches, apply decodes the final packed inner calls and the referenced commands, re-derives the complete coverage relation from the approved intent set and compiled strategy, and checks every entry against those bytes and the pinned proof. For a packed venue, pair its decoded spend commands with the approved swap intents for that venue in canonical leg order, checking the count and decoded inputs before accepting their coverage references. An added, missing, moved or altered coverage entry is `E8100` even when the raw calldata is unchanged. Nothing the artefact claims about ids is trusted.
- **Gate certificate** (`GateCertificate`): the result of simulating one executable's exact bytes at a gate block after the plan block.

### 7.2 Validity

`--validity` sets `expires_at = plan block timestamp + validity`: default 1 800 s for an EOA holder, 86 400 s for a Safe (signature collection). Every deadline argument in the bytes and the guard deadline equal `expires_at`. The approval is expired when the gate block's timestamp or the local clock passes `expires_at` (`E8101`). An EOA transaction without a deadline argument that is still pending after `expires_at` is cancelled (DD-42); a Safe batch expires on chain through the guard's deadline.

### 7.3 Gate before each signature (INV-DS-11)

For executable `k` of an approved run:
1. The artefact matches the strategy file and its ids and approval digest recompute (DD-36); `k` is the run's `next_step`.
2. Executables `0..k` are confirmed in the journal, canonical, and at least `proceed_confirmations` deep (`E8103`).
3. Pin a fresh gate block `G` (`ObservationTip` default) with `G.number ≥` the plan block and the last receipt block; `evaluate_gate_freshness(plan_block, G, G.timestamp, now, max_gate_age = 120 s)` must be `Fresh` (the bound is two-sided: `G.timestamp` more than 120 s before or after `now` is `Stale`, §5.6).
4. Re-observe the resources, balances, allowances, NFT custody and account code (holder, submitter, Safe owners) that `k` touches at `G`; re-evaluate its preconditions and gate. An executable that creates a resource or writes an attribute re-reads at `G` the code pins of every desired attribute of the resource it creates and of every attribute it writes, a named pool's code and its implementation's at the same block (§5.1 step 3), so a pin that fails between plan and gate stops a stake `create` or a standalone `update "allocation"` before it is signed (revision 5.2, P1-4). An executable of a `followed_by` group is gated on the whole group: the attributes the group's updates write must still be observed `Known` at `G`, a named pool's code pin and its implementation's included, and the preconditions of the group's updates must still hold at `G` (revision 5.1, P1-1 and its review), so on an EOA a pin or a gauge check that fails between plan and gate stops the `increase` before it is signed, not only the `allocate` after it. A `Transfer` executable re-reads its cap's window at `G` (§5.2, §5.3.1): the window's logs plus this executable's transfers to the same recipient address and asset (on a Safe, every such transfer of the batch) must not exceed the cap. Earlier executables of the run are confirmed in the logs by then, so a transfer that landed after the plan and by `G`, from this run or any other process, counts (revision 5.1 review). The cap bounds `hpm`’s own payouts against the history observed at the gate block. The sealed ERC-20 transfer calldata fixes each payout amount on both holders. A Safe also applies a batch-wide net-spend bound per asset. The next plan counts transfers another process makes after the gate block. A failure aborts the run with the reason (`E8102`, or `E7107` for a new delegation); the user re-plans.
5. `simulate_suffix(from_step = k)` at `G` with the exact unsigned bytes: every `StepBound` holds against measured deltas, the mandate holds at this prefix (INV-DS-07), gas used ≤ the approved gas ceiling. For an atomic batch spending projected proceeds, reconcile its simulated proceeds against executed debits by source, origin, asset and leg (§5.3.5). Per-leg undercoverage aborts before signing with `E8102`. Plan simulation performs the same reconciliation at step 15.
6. Sign (EOA keystore, or import external signature / Safe signatures); `simulate_signed` on the exact signed bytes from the real submitter returns the certificate and trace of that exact simulation. Decode its proceeds with the rules re-derived from the approved plan and compiled strategy. Fees and gas limit must be within ceilings (`E8104`). Signed simulation repeats the same coverage check using those proceeds before broadcast.
7. `verify_executable_gate` builds the sealed `ExecutableAuthorization`; only then `write_pending` (`Written { signed_tx_hash }`), then `submit_executable` (journal row with the raw bytes, then send). This order is the only one (§5.3.8, §8.1).

A change to the bytes or the intent always needs a fresh plan and approval. A stuck transaction may be re-priced (same bytes and nonce, fee within the ceiling) without one.

### 7.4 Holder specifics

- **EOA.** One executable at a time; the next one is gated only after the previous receipt (INV-DS-07). `--unsigned-out` writes the pending record as `Exported { nonce }`, then exports the next envelope and its gate certificate; `--submit-signed` re-runs step 6 on the returned bytes. If the external wallet broadcast the transaction itself, recovery finds it by nonce (§8.5).
- **Safe.** One executable (the batch). `hpm apply` writes a `SafeSigningRequest` and collects `OwnerSignature`s from `--sign-safe-as <keystore>` (repeatable) and `--safe-signatures <file>`; `approveHash` is an alternative per owner. When the submitter is an owner its signature is `SubmitterIsOwner`, so the set is valid only in a transaction it sends. When the threshold is met, the submitter's `execTransaction` is gated (step 5 and 6 from the submitter) and broadcast. `safeTxGas = gasPrice = 0`, so an inner failure reverts the whole transaction and consumes no nonce. A signed SafeTx is tracked as an outstanding lease until executed, rejected or expired by its guard deadline; a new plan over a live lease is refused (`E8107`). A complete signature set handed out of `hpm` is recorded as `Exported` first and recovered from the Safe's `ExecutionSuccess`/`ExecutionFailure` logs for its `safeTxHash` (§8.5).

---

## 8. State lifecycle

### 8.1 Write order across files (no cross-file transaction exists)

```
runs: Written ─► gate ─► sign ─► simulate_signed ─► pending: Written{signed_tx_hash}
   ─► journal: reserve nonce + row with the raw signed bytes ─► send ─► journal: Broadcasted
   ─► pending: Broadcast ─► journal: Confirmed (receipt canonical) ─► pending: Included
   ─► (settle_confirmations) ─► state.redb single txn: pending Settled + binding + earmarks + spends + basis
   ─► runs: next_step / Finished
external signing:  runs ─► gate ─► pending: Exported{nonce} ─► envelope file ─► (signed bytes back) ─► simulate_signed ─► journal ─► send
```

Every arrow is durable before the next starts (`Durability::Immediate`). Recovery is idempotent: pending is keyed by executable id, runs by `RunId`, earmarks by `(chain, tx_hash, log_index, leg, part)`, bindings by `(chain, holder, resource address)`.

### 8.2 Pending state machine

| From | Event | To |
|---|---|---|
| — | executable gated and signed | `Written { signed_tx_hash }` |
| — | envelope or signed SafeTx handed out of `hpm` | `Exported { nonce, exported_at_block }` |
| `Written` | journal row reserved and tx sent | `Broadcast { tx_hash, nonce }` |
| `Written` | recovery finds no journal row | `Abandoned` (the run resumes at this step with a fresh gate) |
| `Exported` | signed bytes returned and sent | `Broadcast` |
| `Exported` | recovery: the account nonce (EOA) or Safe nonce passed `nonce` | the transaction is found by nonce (`find_tx_by_nonce`, bounded to the approval window) or by the Safe's `ExecutionSuccess`/`ExecutionFailure` log for `safeTxHash`: same bytes → `Included`, other bytes → `Dropped(NonceConsumedByOther)` |
| `Exported` | expiry passed, nonce unused | EOA: cancel at the nonce; Safe: lease `Expired` |
| `Broadcast` | receipt canonical, status 1 | `Included { success: true }` |
| `Broadcast` | receipt canonical, status 0 | `Reverted` → run `Aborted(E8102)`; nonce consumed |
| `Broadcast` | nonce used by a different tx | `Dropped(NonceConsumedByOther)` → run `Aborted` |
| `Broadcast` | expiry passed and no receipt (EOA) | a 0-value self-send at the same nonce under the cancel fee ceiling; `Dropped(Expired)` when it lands, `Included` if the original wins (DD-42) |
| `Broadcast` | expiry passed and no receipt (Safe) | stays until the nonce resolves; the guard deadline makes the batch revert if it lands |
| `Included` | block no longer canonical | back to `Broadcast` (the same tx may be re-included) |
| `Included` | depth ≥ `settle_confirmations` | `Settled` (with the single settle transaction) |
| `Settled` | source block reorged before `safe` | `drop_reorged` removes bindings and unspent earmarks it created; pending back to `Broadcast` |

### 8.3 Bindings

Created at settlement of a create (derived: key digest; bound: id from `binds`), or by `hpm import`. Keyed by chain, holder and resource address (DD-40). `basis` is updated at settlement of quantity transitions (+delta, −delta) and lowered to `min(basis, observed)` by the diff. `management = Unmanaged` after an `Unmanage` state op (applied by `apply` with no transaction) and after `hpm state forget`. `Finality::Settled` becomes `Final` once its block is at or below the chain's `safe` head; until then every plan re-verifies the block hash (`unsettled_sources`).

### 8.4 Earmarks

Created at settlement of a harvest receipt (one `Harvest` earmark per proceed and leg, §5.4.2 step 1), of a swap receipt with surplus (`Residual`, measured per receipt and output token and split over the buckets, then over the sources of their swapped inputs, each `locked_to` its bucket's destination, §5.3.5), and of an atomic batch that spent projected proceeds (DD-32: each executed debit is recorded against its own leg; an unspent leg share remains `Harvest` and a spent leg’s remainder becomes `Residual`). `Unsettled` until the receipt block is `settle_confirmations` deep, then `Spendable`. A run reserves the exact amounts it consumes when it starts (`reserve_earmarks(run_id, …)`); settlement of the spending transaction records `EarmarkSpend`s and marks a fully used earmark `Exhausted`; an aborted run releases only its own reservations. A policy edit re-splits unspent earmarks, and a removed policy, or a source that is removed or detached, releases them (DD-39; a detached source releases only its own), each recorded as a spend so the conservation invariant still holds. A released or exhausted earmark keeps its record, so `last_harvest` (§5.4.2) still sees it. The inventory check (`earmarked ≤ observed`) fails closed if tokens are missing, which also protects a provisional earmark whose source was reorged out.

### 8.5 Crash points and recovery

| Crash after | Durable state | On restart (`hpm apply`, which runs `recover` first) |
|---|---|---|
| plan, before apply | artefact file only | nothing to do; `apply --plan` starts the run |
| run written | `runs` | resume at step 0 with a fresh gate |
| pending written, before journal | `pending Written` | `Abandoned`; resume the step with a fresh gate |
| journal reserved, before send | journal `ReservedPendingBroadcast` | `resume_pending_broadcast` re-sends the journaled signed bytes, or the nonce resolves |
| sent, before receipt | journal `Broadcasted` | `reconcile_journal_entry` until confirmed, reverted or dropped |
| receipt, before settle | pending `Included` | wait for depth, decode, settle (idempotent) |
| approve confirmed, before supply (DS-1 exit) | run at step 1 | resume: gate step 1 (allowance observed) and supply; if the approval expired, the next plan sees allowance ≥ need, emits no approve, and supplies, so no allowance is left |
| withdraw confirmed, before settle (DS-1 exit) | pending `Included` | settle; binding forgotten (destroy) or basis lowered; re-plan empty |
| mint confirmed, before binding (DS-3 exit) | pending `Included` with `binds` rule | settle decodes the id and writes the binding; the next plan stakes |
| between EOA rounds (DS-4 exit) | earmarks `Unsettled`/`Spendable` | next plan builds buckets from them; nothing is lost |
| envelope exported (`--unsigned-out`), before signed bytes return | pending `Exported` | nonce unused: wait or re-export; nonce used: find the transaction by nonce and settle it, or `Dropped(NonceConsumedByOther)` and abort |
| Safe signatures complete, before submit | lease `Signed`, pending `Written` | re-gate and submit; if the gate fails, abort and print `--reject-safe-nonce <n>` |
| signed SafeTx exported, before execution | lease `Exported`, pending `Exported` | watch `ExecutionSuccess`/`ExecutionFailure` for `safeTxHash` from `exported_at_block`; executed → `Included`; guard deadline passed → lease `Expired` |
| Safe batch submitted, before receipt | journal `Broadcasted` | as for an EOA transaction; a revert at inclusion (guard or inner call) leaves the Safe nonce unchanged and aborts the run |
| Safe batch receipt, before settle (DS-4b) | pending `Included` | settle: projected spends matched to the receipt’s per-leg shares (DD-32) |
| Included canonical receipt fails coverage reconciliation | pending `ReconciliationRequired` | pause for reconciliation. Preserve the receipt coordinates and the run’s reservations and holds. Refuse further writes for that holder on that chain. |

Record the reconciliation-required state and its error atomically upon failure, with no earmark mutations. Recovery rechecks canonicality. Canonical mismatches remain paused and cannot trigger a retry of the submission, a fresh run on that holder and chain, or the release of its disputed inventory. The operator can retry settlement explicitly after correcting the decoder or authenticated receipt rules with reviewed evidence matching the included executable and receipt. A real credit shortfall requires a separately approved repair. Ordinary recovery never writes a fictional share or debits another leg. If a reorg removes the receipt, apply §8.6 and reconcile the journal and nonce before unfreezing anything.

Every row is covered deterministically by a named failpoint (`hpm-runtime` feature `failpoints`, compiled only for tests: `hpm-cli`'s dev-dependency enables it, so the `hpm` binary built for `cargo test` honours `HPM_FAILPOINT=<name>`; release builds do not contain it). Fork proofs kill the process only where it is blocked: on `apply.awaiting_depth` in local-fork mode, or after `--no-wait` returns.

### 8.6 Reorgs and retries

- The observation executor verifies every pinned header is canonical at the end of observation; the router asserts its snapshot hash equals the observation's.
- A reorg that removes an included transaction returns its pending record to `Broadcast`; the journal's existing `Reorged`/`Replaced` handling decides whether it lands again.
- A reverted transaction aborts the run; the next plan re-derives everything from chain state.
- Records younger than the `safe` head are re-verified by block hash at every plan and dropped if reorged out.

---
## 9. Providers

Conventions for every provider module: contracts are pinned through `registry_ref` and `verified_hash` against `contracts/manifest.toml` (Mode C, unchanged); ABIs are interface ABIs only (ADR-017); reasons are plain sentences (the engine appends the `for_each` key); every constant that is a protocol fact carries a comment naming the fact and the source it was read from. Every provider is a new `provider.hcl` file next to the untouched v1 `protocol.hcl` (DD-33): `protocols/aave_v3/provider.hcl` 2.0.0, `protocols/archetypes/erc4626/provider.hcl` 2.0.0, `protocols/aero/provider.hcl` 1.0.0 (new protocol; no v1 module), `protocols/makina/provider.hcl` 3.0.0, `protocols/uniswap_v3/provider.hcl` 2.0.0, `protocols/weth/provider.hcl` 2.0.0, each with its own `protocols/manifest.toml` entry (`kind = "provider"`), pinned with `xtask protocols pin`. Every action declares `reversibility` (DD-46).

### 9.1 `aave_v3.supply` (DS-1)

```hcl
interface "erc20" { abi = "standards/ERC20" }

deployment "pool" {
  base    = contract.pool_base
  mainnet = contract.pool_eth
}

resource "supply" {
  identity = "derived"                       # one per (holder, chain, asset)
  chains   = ["base", "mainnet"]
  fungible = true

  schema {
    asset  = { type = "asset", role = "identity" }
    amount = { type = "quantity", role = "target", of = "asset", unit = "asset", accrual = "up", tolerance_bps = 10, min_change = "1" }
  }

  observe {
    read "reserve"   { call = pool::getReserveData(self.asset) }
    read "a_balance" {
      target = read.reserve.aTokenAddress
      pin    = attested_by(read.reserve)
      call   = erc20::balanceOf(self.account)
    }
    read "account" { call = pool::getUserAccountData(self.account) }
    present = read.a_balance > 0
    state { amount = read.a_balance }
  }

  import { owned = read.a_balance > 0 }

  action "create" {
    consumes = [{ asset = self.asset, amount = plan.amount }]
    approve  = [{ asset = self.asset, spender = deployment.pool, amount = plan.amount }]
    yields   = [{ asset = read.reserve.aTokenAddress, amount = plan.amount > 2 ? plan.amount - 2 : 0, class = "protocol_rate", enforced = "min_out", rate = "fixed" }]   # aToken mints 1:1 (fact: Aave v3 Pool, manifest-pinned)
    reversibility = reversible()
    gas_hint = 250000
    call "supply" {
      call = pool::supply(self.asset, plan.amount, self.account, 0)
      bound "max_spent" {
        asset = self.asset
        amount = plan.amount
        by = arg("amount")
      }
      bound "recipient" {
        address = self.account
        by = arg("onBehalfOf")
      }
    }
  }

  action "increase" { /* identical to create */ }

  action "decrease" {
    yields   = [{ asset = self.asset, amount = plan.amount, class = "protocol_rate", enforced = "exact_out", rate = "fixed" }]
    reversibility = reversible()
    gas_hint = 250000
    precondition "no_debt" {
      holds  = read.account.totalDebtBase == 0
      reason = "withdrawing collateral while the account has debt is not supported yet"
    }
    call "withdraw" {
      call = pool::withdraw(self.asset, plan.amount, self.account)
      bound "recipient" {
        address = self.account
        by = arg("to")
      }
    }
  }

  action "destroy" {
    yields   = [{ asset = self.asset, amount = plan.observed, class = "protocol_rate", enforced = "min_out", rate = "fixed" }]
    reversibility = reversible()
    gas_hint = 250000
    precondition "no_debt" {
      holds = read.account.totalDebtBase == 0
      reason = "withdrawing collateral while the account has debt is not supported yet"
    }
    call "withdraw_all" {
      call = pool::withdraw(self.asset, max_uint256(), self.account)
      bound "recipient" {
        address = self.account
        by = arg("to")
      }
    }
  }

  valuation { holdings = [{ asset = self.asset, amount = read.a_balance }] }
}
```

### 9.2 `erc4626.vault_position` (DS-1, archetype)

Same shape as 9.1 with `interface "vault" { abi = "standards/ERC4626" }`, a `vault` schema attribute (`type = "address"`, `role = "identity"`, pin `observed()`), `read "shares" { target = self.vault … balanceOf(self.account) }`, `read "assets" { … convertToAssets(read.shares) }`, `state { amount = read.assets }`, `accrual = "up"`. `increase` (DD-42): `quote "shares" = previewDeposit(plan.amount)`, `quote "cost" = previewMint(quote.shares)`, approve `max_in(quote.cost)` to the vault, then `mint(quote.shares, self.account)`; the yield is `quote.shares` with `enforced = "exact_out"` by `arg("shares")`, and the max-spent bound is `by = allowance()`: a donation that raises the share price beyond the slippage cap makes `mint` revert on either holder. `decrease`: `withdraw(plan.amount, self.account, self.account)`; `destroy`: `redeem(read.shares, self.account, self.account)`; both spend shares at a variable rate with no native cap, so they are `E7100` on an EOA and guard-checked on a Safe. Every action is `reversible()`. It exists so the DS-1 machinery has an offline proof target (the fixture vault on local anvil, rebuilt with `mint` and `withdraw` in task 6.5, §11.7).

### 9.3 `aero` module: contracts, interfaces, venue (DS-3, DS-4b)

```hcl
# protocols/aero/provider.hcl
protocol "aero" {                              # slug used by risk_mandate.protocols
  display_name = "Aero (aero.xyz)"
  version      = "1.0.0"
  archetype    = "ve_dex"
  chains       = ["base"]
}

# aero.xyz on Base; addresses from dromos-labs/metadex-public@2ce1816 and metadex-slipstream-public@f99f209,
# codehashes read at Base block 64184800 (Appendix A). None is a proxy; pools and gauges are EIP-1167 clones.
contract "token" {
  chain = "base"
  address = "0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee"
  registry_ref = "aero_token_base"
  verified_hash = "0x4a7a844a…"
}
contract "escrow" {
  chain = "base"
  address = "0xBF7977E1521e9a3032bf7243Ee4712f311f13915"
  registry_ref = "aero_staking_escrow_base"
  verified_hash = "0x1474067e…"
}
contract "voter" {
  chain = "base"
  address = "0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6"
  registry_ref = "aero_voter_base"
  verified_hash = "0x8a5513b4…"
}
contract "leaf_voter" {
  chain = "base"
  address = "0x382409fad8503FbCdbB27A4211551fa03e884078"
  registry_ref = "aero_leaf_voter_base"
  verified_hash = "0x363145d1…"
}
contract "factory_registry" {
  chain = "base"
  address = "0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E"
  registry_ref = "aero_factory_registry_base"
  verified_hash = "0xcd0b88f9…"
}
contract "metarouter" {
  chain = "base"
  address = "0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98"
  registry_ref = "aero_metarouter_base"
  verified_hash = "0x73b6a400…"
}
contract "metaquoter" {
  chain = "base"
  address = "0x1dDfeC5058180C207F55BB77D95AcDd0d8227868"
  registry_ref = "aero_metaquoter_base"
  verified_hash = "0x8f9a9051…"
}
contract "cl_factory" {
  chain = "base"
  address = "0x9CB220581b91b0C83223012FE69688b92aD07a76"
  registry_ref = "aero_cl_factory_base"
  verified_hash = "0x6c090908…"
}
contract "nfpm" {
  chain = "base"
  address = "0x4857DB576eE0e45F10525eC59527BfD10beeC60b"
  registry_ref = "aero_cl_nfpm_base"
  verified_hash = "0xb2d0d827…"
}
contract "cl_pool_impl" {
  chain = "base"
  address = "0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8"
  registry_ref = "aero_cl_pool_impl_base"
  verified_hash = "0x041172c7…"
}
contract "cl_gauge_impl" {
  chain = "base"
  address = "0x89E91A960154b1ed6c093039a8F0725ab67D14E0"
  registry_ref = "aero_cl_gauge_impl_base"
  verified_hash = "0xfdb516e0…"
}
# (full 32-byte hashes in Appendix A; the module file carries them in full)

# Named pools (DD-49): one contract pin and one object per pool the provider publishes. The manifest entry
# is an EIP-1167 clone of cl_pool_impl (Appendix A.7), so strategies can write aero.pool.usdc_nvdac instead of the address.
contract "pool_usdc_nvdac" {
  chain = "base"
  address = "0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC"
  registry_ref = "aero_pool_usdc_nvdac_base"
  verified_hash = "0x55e3735a…"                 # the CL clone codehash (Appendix A.2)
}
object "pool" "usdc_nvdac" {
  chain   = "base"
  address = contract.pool_usdc_nvdac
}
# … the other ten pools of Appendix A.7 identically

interface "erc20"           { abi = "standards/ERC20" }
interface "rewards_manager" { abi = "aero/IVotingRewardsManager" }   # one per gauge, attested by factory_registry.gaugeToRewards
interface "cl_gauge"        { abi = "aero-cl/ICLGauge" }             # clones of cl_gauge_impl
interface "cl_pool"         { abi = "aero-cl/ICLPool" }              # clones of cl_pool_impl

venue "metarouter" {
  chains     = ["base"]
  pool_kinds = ["aero_cl", "aero_v2"]          # PoolKindTag slugs (hpm-pool-state); data to the Rust
  eligibility { pool_registered = factory_registry::targetToFactory(pool.address) != zero_address() }
  twap {                                       # reference prices (DD-20); a revert (too few observations) is Unavailable
    call = cl_pool::observe([window, 0])
    pin  = clone_of(contract.cl_pool_impl)
  }
  fee_cap_ppm = cl_pool::feeCap()              # post-merger dynamic-fee ceiling; selector confirmed by PR-36 hydration_live
  batch {
    target          = contract.metarouter
    selector        = "execute(bytes,bytes[],uint256)"
    forbidden_flags = 128                      # 0x80 FLAG_ALLOW_REVERT: a swallowed failure would void every bound
    payer           = "user"                   # payerIsUser: plain transferFrom, so exact approvals to the router
    command "cl_exact_in" {
      id        = 0                                      # CL_SWAP_EXACT_IN 0x00 (spike step 9)
      role      = "exact_in"
      pool_kind = "aero_cl"
      input  = "(address[],address,(uint8,uint256),bool,uint256,address)"
      fields = ["pools", "token_in", "amount_spend", "payer_is_user", "min_out", "recipient"]
    }
    command "v2_exact_in" {
      id        = 8                                      # V2_SWAP_EXACT_IN 0x08 (not yet executed; proven in PR-10)
      role      = "exact_in"
      pool_kind = "aero_v2"
      input  = "(address[],address,(uint8,uint256),bool,uint256,address)"
      fields = ["pools", "token_in", "amount_spend", "payer_is_user", "min_out", "recipient"]
    }
    command "balance_check" {
      id     = 14                                        # BALANCE_CHECK 0x0e, absolute floor, asset 0 = native
      role   = "balance_check"
      input  = "(address,address,uint256)"
      fields = ["asset", "owner", "min_balance"]
    }
  }
}
```

Native-ETH proceeds are wrapped through the `weth` provider's per-leg venue `wrap` (`WETH9.deposit()` with value, 1:1, `LegKind::WrapNative`) before routing; the Metarouter `WRAP_ETH` command is not used because its input layout was never executed. The Metaquoter stays pinned in the manifest but is not called: the expected output of a swap round is its simulated output (§5.5). The `fee_cap_ppm` template above is a placeholder until PR-36 confirms the post-merger pool's fee-cap read on a fork; a V2 pool's cap (fee module maximum plus MEV tax) is declared the same way.

**Named pools** (DD-49). An `object "pool"` has two fields: `chain` and `address`, a `contract` of the module pinned in `contracts/manifest.toml` with `proxy_kind = "Eip1167Clone"`, the implementation it clones (`cl_pool_impl` for every pool Appendix A.7 publishes by name, unless the A.7 fallback pins another implementation) and both codehashes. A name is checkable from chain data: the lowercased `symbol()` of the pool's `token0()` and `token1()`, in either order, joined by `_` (`aero_usdc` names the pool whose `token0()` is USDC). A bare name is published only for a pair with exactly one published pool; when a second pool of a pair is published, every pool of that pair is renamed `<a>_<b>_<tickSpacing()>` in a major provider version, so an old bare name fails closed with `E2101` instead of moving to another pool. Task 52.1 checks every name against those reads at the pin block. An unknown `aero.pool.<name>` is `E2101`, and its message names the published pool of the reversed pair if there is one; the plan shows a named key as its name and its address. The provider publishes the pools of Appendix A.7 except a row the fallback marks *raw address*; a pool it does not publish is written by address (§9.4 "Pool keys"). Adding a named pool is a provider release: a manifest entry, a `contract` and an `object`, re-pinned by `xtask protocols pin`.

### 9.4 `aero.stake` (DS-4b)

```hcl
resource "stake" {
  identity         = "bound"                   # sAERO is an ERC-721; the id is kept in state
  id_type          = "uint256"
  chains           = ["base"]                  # gauges on Aero's other chains are reached by paid, expiring messages
  absorbs          = contract.token            # compounding converts proceeds into AERO
  destroy          = "unmanage"                # no exit before the end: removing the block stops managing
  unmanage_ends_at = read.staked.isPermanent ? 0 : read.staked.end

  schema {
    term       = { type = "term", role = "target", values = ["max", "permanent"] }   # or a number of weeks
    allocation = { type = "weights", role = "target", key = "pool", key_type = "address", object_kind = "pool", max_items = 20, tolerance_bps = 1 }
    initial    = { type = "initial", role = "target", required = false }
  }

  observe {
    read "owner"        { call = escrow::ownerOf(self.id) }
    read "staked"       { call = escrow::staked(self.id) }                     # (amount, end, isPermanent)
    read "approved"     { call = escrow::getApproved(self.id) }
    read "chain_ids"    { call = voter::allocationChainIds(self.id) }
    read "chain_amount" {
      for_each = read.chain_ids
      call = voter::allocationChainAmounts(self.id, each.value)
    }
    read "idle"         { call = voter::allocationChainAmounts(self.id, 0) }   # CHAIN0: the holding ledger
    read "booked"       { call = voter::allocationChainAmounts(self.id, 8453) }
    read "token_state"  { call = leaf_voter::tokenStates(self.id) }            # (operator, lastAllocated, canVoteForZeroCapGauges, chainAllocation)
    read "cooldown"     { call = leaf_voter::allocationCooldown() }            # 169200 s at block 64184800
    read "max_gauges"   { call = leaf_voter::maxGauges() }                     # 20 at block 64184800
    read "chain_status" { call = leaf_voter::chainStatus() }                   # 1 = Active
    read "current"      { call = leaf_voter::allocatedGauges(self.id) }
    read "current_amt" {
      for_each = read.current
      call = leaf_voter::allocations(self.id, each.value)
    }
    read "gauge" {
      for_each = self.allocation
      call = factory_registry::targetToGauge(each.value.pool)
    }
    vars {
      live_gauges = { for k, g in read.gauge : k => g if g != zero_address() }   # pools with a gauge
    }
    read "active" {
      for_each = vars.live_gauges
      call = leaf_voter::isActivated(each.value)
    }
    read "cap" {
      for_each = vars.live_gauges
      call = factory_registry::emissionCap(each.value)
    }
    read "manager" {
      for_each = vars.live_gauges
      call = factory_registry::gaugeToRewards(each.value)
    }
    read "allocated" {
      for_each = vars.live_gauges
      call = leaf_voter::allocations(self.id, each.value)
    }
    read "token0" {
      for_each = read.manager
      target = each.value
      pin = attested_by(read.manager[each.key])
      call = rewards_manager::token0()
    }
    read "token1" {
      for_each = read.manager
      target = each.value
      pin = attested_by(read.manager[each.key])
      call = rewards_manager::token1()
    }
    read "wrapped" {
      for_each = read.manager
      target = each.value
      pin = attested_by(read.manager[each.key])
      call = rewards_manager::wrappedNative()
    }
    read "fees" {
      for_each = read.manager
      target = each.value
      pin = attested_by(read.manager[each.key])
      call = rewards_manager::earnedFees(self.id, 50)
    }
    read "n_programs" {
      for_each = read.manager
      target = each.value
      pin = attested_by(read.manager[each.key])
      call = rewards_manager::incentiveCount()
    }
    vars {
      programs = merge([for k, m in read.manager : { for i in range(read.n_programs[k]) : join_key(k, i) => { manager = m, mkey = k, program = i } }])
    }
    read "program" {
      for_each = vars.programs
      target = each.value.manager
      pin = attested_by(read.manager[each.value.mkey])
      call = rewards_manager::incentive(each.value.program)
    }
    read "earned_inc" {
      for_each = vars.programs
      target = each.value.manager
      pin = attested_by(read.manager[each.value.mkey])
      call = rewards_manager::earnedIncentives(self.id, each.value.program, 50)
    }

    # Discovery (DD-40): stakes the holder already owns that this position could be. No self.id here.
    read "owned"        { owned_ids = contract.escrow }      # engine ERC-721 read: Transfer(*, holder, id) scan from the manifest's first_block, then ownerOf
    read "owned_staked" {
      for_each = read.owned
      call = escrow::staked(each.value)
    }
    read "owned_gauges" {
      for_each = read.owned
      call = leaf_voter::allocatedGauges(each.value)
    }
    discover {                                   # non-empty stakes that are unallocated or allocated to exactly the declared gauges
      ids = [for k, s in read.owned_staked : uint(k) if s.amount > 0 && (len(read.owned_gauges[k]) == 0 || same_set(read.owned_gauges[k], values(vars.live_gauges)))]
    }

    present = read.owner == self.account && read.staked.amount > 0
    state {
      allocation = weights_observed(
        { for k, g in read.gauge : k => get(read.allocated, k, 0) },
        read.booked + read.idle,
        read.idle,
        { for k, g in read.current : g => read.current_amt[k] if !contains(values(read.gauge), g) })
    }
    drift "term" {
      blocked = (self.term == "permanent") != read.staked.isPermanent
      reason  = "the stake's mode differs from the declared term; hpm never switches between a fixed and a permanent stake"
      due     = !read.staked.isPermanent && self.term != "permanent" && ve_end_for_weeks(snapshot.timestamp, term_weeks(self.term, ve_extension_weeks(snapshot.timestamp, snapshot.timestamp, 126144000))) >= read.staked.end + 604800
    }
  }

  import {
    owned = read.owner == self.account          # a stake held by a relay is owned by the relay, so it is refused here
    refuse "empty" {
      when = read.staked.amount == 0
      reason = "the stake is empty (merged or split away)"
    }
    refuse "other_chains" {
      when   = len([for k, a in read.chain_amount : a if k != "0" && k != "8453" && a > 0]) > 0
      reason = "the stake has allocation on another chain; hpm manages Base allocations only"
    }
  }

  action "create" {
    consumes      = [{ asset = contract.token, amount = plan.amount }]
    approve       = [{ asset = contract.token, spender = contract.escrow, amount = plan.amount }]
    reversibility = self.term == "permanent" ? permanent() : locked_until(ve_end_for_weeks(snapshot.timestamp, vars.weeks))
    gas_hint      = 450000
    precondition "from_aero" {
      holds = self.initial.asset == contract.token
      reason = "a stake is created from AERO"
    }
    vars { weeks = self.term == "permanent" ? 0 : term_weeks(self.term, ve_extension_weeks(snapshot.timestamp, plan.deadline, 126144000)) }
    call "create_stake" {
      call = escrow::createStake(plan.amount, vars.weeks, self.term == "permanent")
      bound "max_spent" {
        asset = contract.token
        amount = plan.amount
        by = arg("value")
      }
    }
    binds { id = erc721_minted(contract.escrow) }
    verify "amount" {
      call = escrow::staked(self.id)
      field = "amount"
      equals = plan.amount
      reason = "the stake does not hold the amount sent"
    }
  }

  action "increase" {
    consumes      = [{ asset = contract.token, amount = plan.amount }]
    approve       = [{ asset = contract.token, spender = contract.escrow, amount = plan.amount }]
    followed_by   = ["allocation"]             # new stake earns nothing until it is allocated
    reversibility = read.staked.isPermanent ? permanent() : locked_until(read.staked.end)
    gas_hint      = 250000
    call "increase_amount" {
      call = escrow::increaseStakeAmount(self.id, plan.amount)
      bound "max_spent" {
        asset = contract.token
        amount = plan.amount
        by = arg("value")
      }
    }
    verify "amount" {
      call = escrow::staked(self.id)
      field = "amount"
      at_least = read.staked.amount + plan.amount
      reason = "the stake did not grow by the amount sent"
    }
  }

  action "update" "term" {
    followed_by   = ["allocation"]             # a longer end reaches the gauges only with the next allocation
    reversibility = locked_until(ve_end_for_weeks(snapshot.timestamp, vars.weeks))   # extends the lock by up to four years (DD-46)
    gas_hint      = 150000
    precondition "fixed_term" {
      holds = !read.staked.isPermanent
      reason = "a permanent stake has no term to extend"
    }
    vars { weeks = term_weeks(self.term, ve_extension_weeks(snapshot.timestamp, plan.deadline, 126144000)) }
    call "extend" { call = escrow::increaseStakingPeriod(self.id, vars.weeks) }
    verify "end" {
      call = escrow::staked(self.id)
      field = "end"
      at_least = ve_end_for_weeks(snapshot.timestamp, vars.weeks)
      reason = "the term did not extend"
    }
  }

  action "update" "allocation" {
    reversibility = reversible()
    gas_hint      = 600000
    gate "cooldown" {
      not_before = read.token_state.lastAllocated + read.cooldown
      reason     = "aero allows one allocation change per stake per allocationCooldown"
    }
    precondition "chain_active" {
      holds = read.chain_status == 1
      reason = "the Base leaf voter is not active"
    }
    precondition "gauge_exists" {
      for_each = read.gauge
      holds = each.value != zero_address()
      reason = "the pool has no gauge on Base"
    }
    precondition "gauge_live" {
      for_each = vars.live_gauges
      holds = read.active[each.key] && read.cap[each.key] > 0
      reason = "the gauge is not activated or its emission cap is zero; aero would park the allocation idle"
    }
    precondition "max_gauges" {
      holds = len(self.allocation) <= read.max_gauges
      reason = "more pools than the voter allows"
    }
    precondition "base_only" {
      holds = len([for k, a in read.chain_amount : a if k != "0" && k != "8453" && a > 0]) == 0
      reason = "the stake has allocation on another chain; hpm manages Base allocations only"
    }
    vars {
      delta   = read.idle + plan.coupled_increase
      total   = read.booked + vars.delta
      amounts = weights_to_amounts(vars.total, self.allocation, read.max_gauges)
      gauges  = sort_by([for k, a in vars.amounts : { gauge = read.gauge[k], allocated = a, data = bytes("") }], "gauge")
    }
    call "allocate" {
      call = voter::allocate(
        self.id,
        vars.delta > 0 ? [{ chainId = 8453, delta = vars.delta, gasLimit = 0, value = 0 }] : [],
        [{ chainId = 8453, gasLimit = 0, value = 0, gauges = vars.gauges }],
        self.account)
      bound "recipient" {
        address = self.account
        by = arg("refundRecipient")
      }
    }
    verify "gauge_amount" {
      for_each = vars.amounts
      call     = leaf_voter::allocations(self.id, read.gauge[each.key])
      equals   = each.value
      reason   = "aero parked part of the allocation instead of routing it"
    }
  }

  action "harvest" {
    reversibility = reversible()
    gas_hint      = 900000
    # No provider precondition for approvals: the engine's ERC-721 custody check (DD-45) blocks the harvest while
    # getApproved(id) is set or any ApprovalForAll operator of the holder is approved, because isAuthorized accepts both.
    call "claim" {
      call = voter::claimRewards(self.id, [{
        chainId         = 8453
        gasLimit        = 0
        value           = 0
        recipient       = self.account
        feeClaims       = [for k, m in read.manager : { votingRewardsManager = m, maxCheckpoints = 50 }]
        incentiveClaims = [for k, p in vars.programs : { votingRewardsManager = p.manager, programId = p.program, maxCheckpoints = 50 } if read.earned_inc[k] > 0]
      }], self.account)
      bound "recipient" {
        address = self.account
        by = arg("params[0].recipient")
      }
    }
    yields_discovered "fees" {
      event         = rewards_manager::ClaimFees            # (uint256 indexed tokenId, address indexed recipient, address indexed token, uint256 amount)
      emitters      = { for k, m in read.manager : m => k } # manager -> pool: every proceed keeps its origin pool
      filter        = { tokenId = self.id, recipient = self.account }
      asset         = native_if(log.token == read.wrapped[log.origin], log.token)   # WETH fees arrive as native ETH (read; PR-10 task 10.3 verifies)
      amount        = log.amount
      origin_assets = { for k, m in read.manager : k => [read.token0[k], read.token1[k]] }
    }
    yields_discovered "incentives" {
      event         = rewards_manager::ClaimIncentives      # no token in the event
      emitters      = { for k, m in read.manager : m => k }
      filter        = { tokenId = self.id, recipient = self.account }
      asset         = read.program[join_key(log.origin, log.programId)].token
      amount        = log.amount
      origin_assets = { for k, m in read.manager : k => [read.token0[k], read.token1[k]] }
    }
    estimate {
      yields = concat(
        flatten([for k, f in read.fees : [{ asset = read.token0[k], amount = f.0 }, { asset = read.token1[k], amount = f.1 }]]),
        [for k, p in vars.programs : { asset = read.program[k].token, amount = read.earned_inc[k] }])
    }
  }

  valuation { holdings = [{ asset = contract.token, amount = read.staked.amount }] }
}
```

(`concat(list, list)` is the list builtin alongside `flatten`.)

**Pool keys** (DD-49). An allocation key is a named pool (`aero.pool.<name>`, §9.3) or a raw address. Both compile to the pool's address, so the reads, preconditions, calldata and read-backs above are the same for both; they differ only in what is checked about the pool itself.
- **Named pool.** Its address and code are pinned in the contracts manifest (an EIP-1167 clone of `cl_pool_impl`, unless the A.7 fallback pins another implementation), checked offline by `xtask verify-contracts`, on a fork by the data-driven `manifest_live_pins` proof, and at every plan by the observation session's code reads of every named key and of the implementation it clones, at the same block (§5.1 step 3), and again at the gate of every executable that creates the stake, writes its allocation or re-applies it (`E8102`, §7.3 step 4; revision 5.2): a mismatch at the plan is `E6101` and blocks every allocation request, `update "allocation"` and the `increase` and `update "term"` whose `followed_by` would re-apply it, and with them the stake's harvest (§5.4.1 "Harvests"); the bucket that would fund the increase carries (§5.4.2, revision 5.1). The pool's identity is the reviewed address in the manifest; the code read proves that the contract there is still a clone of the pinned implementation (every clone of one implementation has the same code, so the read cannot tell two pools apart). Like a raw key, a named key is allocated to only while the gauge checks below pass, and a failed gauge check blocks the coupled increase and term extension with the allocation (`E6103`, §3.3).
- **Raw address** (a pool the provider does not publish). `hpm check` accepts any address literal (lowercase or EIP-55; a wrong mixed-case checksum is `E3013`); the same pool named twice, in either form, is `E5042`. At plan time it has no code pin; it is accepted only on the evidence of pinned contracts that the stake reads for every key: `factory_registry::targetToGauge(pool)` returns a gauge (`gauge_exists`, else `E6103` "the pool has no gauge on Base"), that gauge is activated with a non-zero emission cap (`gauge_live`, else `E6103`), and its rewards manager is read from the registry and pinned `attested_by` it (`E6101` on a failed pin) before any fee or incentive read. The stake never calls a pool, so the registry is what decides which pools can receive allocation; a name adds a reviewed, pinned address and a readable file.

**Facts from plan §11.2 and where they live.**

| Fact | Provider element |
|---|---|
| sAERO is an ERC-721; fixed stakes end on a week boundary, at most about four years out, decaying | `identity = "bound"`, `binds = erc721_minted(escrow)`, `discover` (DD-40); `ve_*` builtins with MAXTIME 126 144 000 s (constant pinned by the escrow codehash; PR-10 measures the largest accepted week count `W*` at the proof's time (the spike accepted 209), asserts `ve_extension_weeks` returns `W*` and that `W* + 1` reverts) |
| Extending inside the same week reverts | `drift "term".due` needs the new end ≥ current end + 1 week |
| Permanent stakes exist; leaving the mode needs de-allocation | `term = "permanent"`; `drift "term".blocked` when modes differ; never switched |
| Two ledgers: chain amount (chain 0 = holding) and per-gauge amounts; new stake lands idle | `idle`/`booked` reads; `weights_observed(unassigned = idle)`; `increase.followed_by = ["allocation"]`; allocation books `idle + coupled_increase` |
| Gauge list is a full overwrite: exact sum, ascending, ≤ 20, no zero entry | `weights_to_amounts` (exact split, zero share is `E5047`), `sort_by(…, "gauge")` + strict-ascending assertion (DD-11), `max_items = 20` (`E5041`) plus `max_gauges` precondition |
| One gauge change per 47 h per stake; adding stake and extending are not gated | `gate "cooldown"` on `update "allocation"` only; `followed_by` defers coupled increase and term together, and a failed pool pin or gauge check blocks them together (`E6101`, `E6103`) |
| Larger amount or longer term reach gauges only with the next allocation | `followed_by = ["allocation"]` on `increase` and `update "term"` |
| An allocation to an inactive or zero-cap gauge is parked without revert | `gauge_live` precondition and `verify "gauge_amount"` (`E7104`) |
| One claim covers every reward manager; any recipient accepted; only owner, approved address or approved operator can claim (`VotingEscrow.isAuthorized`) | one `claim` call; `bound "recipient"` (Arg) + sim recipient check and outflow allowlist (`E7105`); engine ERC-721 custody check (`E6113`, DD-45) |
| Claim returns nothing; each manager emits `ClaimFees` per token with the exact amount; the estimate was slightly high | `yields_discovered` (receipt is authoritative), `estimate` only feeds the threshold |
| WETH fees arrive as native ETH (read) | `native_if(…)` form; PR-10 (task 10.3) confirms the event's token value and the native delta |
| Base voter called directly, no fee; other chains need paid messages | `chains = ["base"]`, chain id 8453 hard-coded in the recipe, `base_only` precondition and import refusal |
| Merges and splits go through a restricted payments module; emptied stakes stay owned | `present` requires amount > 0; `refuse "empty"`; a vanished or emptied bound stake is `E6102` |
| The router batches swaps with min outputs and balance checks; no command to claim voter revenue or add to a stake | `venue "metarouter"` for swaps only; claim, increase and allocate are separate calls |
| Node gas estimates are too low for router swaps | gas from simulation × 1.2 (DD-28) |
| Relays compound a deposited stake (read) | a relay-held stake is not `owned`; import refused |

### 9.5 `aero.cl_position` (DS-3, used by example 02 in DS-4)

Schema: `pool = { type = "pool_key", role = "identity" }` (token0, token1, tick_spacing), `range = { type = "tick_range", role = "identity" }`, `staked = { type = "flag", role = "target" }`, `initial` accepted, `funding = { kind = "clmm_pair", sqrt_price = read.slot0.sqrtPriceX96, tick_lower = self.range.lower, tick_upper = self.range.upper }`, `absorbs = [self.pool.token0, self.pool.token1]` (a pair bucket: the runtime splits the bucket's value between the two tokens at the pool price with `hpm-protocols` CLMM math, the residual pass routes each side, and `increase` receives `plan.amount0`/`plan.amount1`). Observe: `pool = cl_factory::getPool(t0, t1, ts)`, `slot0` (pin `clone_of(contract.cl_pool_impl)`), `gauge = factory_registry::targetToGauge(read.pool)`, `owner = nfpm::ownerOf(self.id)`, `staked = cl_gauge::stakedContains(self.account, self.id)` (pin `clone_of(contract.cl_gauge_impl)`), `position = nfpm::positions(self.id)`, `earned = cl_gauge::earned(self.account)`. `present = read.owner == self.account || read.staked`. Identity state: the observed ticks; a different range is `Replace`. Actions exactly as §6.2: `create` (mint, `binds = erc721_minted(contract.nfpm)`), `update "staked"`, `increase`/`decrease` (unstake, modify, restake; DD-26), `harvest` (`claimEmissions(self.account, self.account)`; `yields_discovered` with `event = erc20::Transfer`, `emitters = { (contract.token) = <pool key> }`, `filter = { from = read.gauge, to = self.account }`, `asset = log.emitter`, origin = pool), `destroy`. `import.owned = read.owner == self.account || read.staked` (gauge membership check for a staked NFT). Discovery (DD-40): `read "owned" { owned_ids = contract.nfpm }` plus `cl_gauge::stakedValues(self.account)` on the pool's gauge, filtered by `nfpm::positions(id)` to the declared pool key and tick range; any unbound match blocks a create with `E6104`. The staked `increase`, `decrease` and `destroy` start with `gauge.withdraw(id)`, which pays accrued emissions, so they declare the same `yields_discovered "emissions"` rule as `harvest` (architecture review m8; PR-10 task 10.4 confirms the payout). Reversibility: every action `reversible()`. `pool` stays a `pool_key` identity attribute in this change, not a named pool (DD-49 names weights keys only): a CL position is identified by its pool key, resolved through `cl_factory::getPool`, which also proves the pool belongs to the factory, so `pool = aero.pool.usdc_usdt` is `E3107` here; naming a CL position's pool is a later provider addition. PR-10 (task 10.4) confirms the post-merger gauge's unstake/restake path, `claimEmissions` semantics and that staked positions earn per-second emissions while trading fees go to voters, before example 02 depends on them.

### 9.6 `makina.machine_position` (DS-4b)

```hcl
interface "machine"   { abi = "makina/Machine" }
interface "depositor" { abi = "makina/Depositor" }
interface "redeemer"  { abi = "makina/Redeemer" }
interface "erc20"     { abi = "standards/ERC20" }
interface "sanctions" { abi = "makina/SanctionsList" }   # new one-function ABI: isSanctioned(address) view, selector confirmed in bytecode

# Seven objects, one per vault; every field except accounting_token is a manifest-pinned contract (Appendix A).
object "machine" "ynvdac" {
  chain            = "base"
  machine          = contract.ynvdac_machine            # Eip1967Beacon
  depositor        = contract.ynvdac_depositor          # Eip1967Beacon
  redeemer         = contract.ynvdac_redeemer           # Eip1967Beacon
  share_token      = contract.ynvdac_share              # None
  accounting_token = "0xb20000000000000000000078ee7ce2fE4908108C"   # NVDAc, B20 precompile token
}
# … yaaplc, yamznc, ygooglc, ymetac, ymsftc, ytslac identically (addresses in Appendix A)

resource "machine_position" {
  identity = "derived"                     # (holder, machine)
  chains   = ["base"]
  fungible = true
  absorbs  = self.machine.accounting_token
  destroy  = "unmanage"                    # removing the block leaves the shares in the vault; exits are queued

  schema {
    machine = { type = "object", role = "identity", object_kind = "machine" }
    amount  = { type = "quantity", role = "target", unit = "shares", required = false, tolerance_bps = 10 }
  }

  observe {
    read "shares" {
      target = self.machine.share_token
      pin = manifest(self.machine.share_token)
      call = erc20::balanceOf(self.account)
    }
    read "assets" {
      target = self.machine.machine
      pin = manifest(self.machine.machine)
      call = machine::convertToAssets(read.shares)
    }
    read "max_mint" {
      target = self.machine.machine
      pin = manifest(self.machine.machine)
      call = machine::maxMint()
    }
    read "recovery" {
      target = self.machine.machine
      pin = manifest(self.machine.machine)
      call = machine::recoveryMode()
    }
    read "whitelist_on" {
      target = self.machine.depositor
      pin = manifest(self.machine.depositor)
      call = depositor::isWhitelistEnabled()
    }
    read "whitelisted" {
      target = self.machine.depositor
      pin = manifest(self.machine.depositor)
      call = depositor::isWhitelistedUser(self.account)
    }
    read "sanctions_on" {
      target = self.machine.depositor
      pin = manifest(self.machine.depositor)
      call = depositor::isSanctionsCheckEnabled()
    }
    read "oracle" {
      target = self.machine.depositor
      pin = manifest(self.machine.depositor)
      call = depositor::sanctionsOracle()
    }
    read "sanctioned" {
      target = read.oracle
      pin = attested_by(read.oracle)
      call = sanctions::isSanctioned(self.account)
    }
    read "finalization" {
      target = self.machine.redeemer
      pin = manifest(self.machine.redeemer)
      call = redeemer::finalizationDelay()
    }
    read "min_redeem" {
      target = self.machine.redeemer
      pin = manifest(self.machine.redeemer)
      call = redeemer::minRedeemAmount()
    }
    present = read.shares > 0
    state { amount = read.shares }
  }

  import { owned = read.shares > 0 }

  action "increase" {
    consumes      = [{ asset = self.machine.accounting_token, amount = plan.amount }]
    approve       = [{ asset = self.machine.accounting_token, spender = self.machine.depositor, amount = plan.amount }]
    yields        = [{ asset = self.machine.share_token, amount = vars.min_shares, class = "protocol_rate", enforced = "min_out" }]
    reversibility = queued_exit(read.finalization)
    gas_hint      = 400000
    precondition "whitelist" {
      holds = !read.whitelist_on || read.whitelisted
      reason = "the vault's depositor whitelist is on and the holder is not listed"
    }
    precondition "sanctions" {
      holds = !read.sanctions_on || !read.sanctioned
      reason = "the vault's sanctions check rejects the holder"
    }
    precondition "recovery" {
      holds = !read.recovery
      reason = "the vault is in recovery mode"
    }
    quote "shares" {
      target = self.machine.machine
      pin = manifest(self.machine.machine)
      call = machine::convertToShares(plan.amount)
    }
    vars { min_shares = min_out(quote.shares) }
    precondition "cap" {
      holds = vars.min_shares <= read.max_mint
      reason = "the vault's share cap has no room"
    }
    call "deposit" {
      target = self.machine.depositor
      pin    = manifest(self.machine.depositor)
      call   = depositor::deposit(plan.amount, self.account, vars.min_shares, bytes32_zero())
      bound "max_spent" {
        asset = self.machine.accounting_token
        amount = plan.amount
        by = arg("assets")
      }
      bound "min_received" {
        asset = self.machine.share_token
        amount = vars.min_shares
        by = arg("minShares")
      }
      bound "recipient" {
        address = self.account
        by = arg("receiver")
      }
    }
  }

  action "decrease" {                       # deferred; declared and unit-tested, not exercised by any exit
    completion    = "deferred"
    reversibility = reversible()
    approve    = [{ asset = self.machine.share_token, spender = self.machine.redeemer, amount = plan.amount }]
    gas_hint   = 300000
    precondition "min_redeem" {
      holds = plan.amount >= read.min_redeem
      reason = "below the vault's minimum redemption"
    }
    quote "assets" {
      target = self.machine.machine
      pin = manifest(self.machine.machine)
      call = machine::convertToAssets(plan.amount)
    }
    vars { min_assets = min_out(quote.assets) }
    call "request" {
      target = self.machine.redeemer
      pin    = manifest(self.machine.redeemer)
      call   = redeemer::requestRedeem(plan.amount, self.account, vars.min_assets)
      bound "max_spent" {
        asset = self.machine.share_token
        amount = plan.amount
        by = arg("shares")
      }
      bound "recipient" {
        address = self.account
        by = arg("receiver")
      }
    }
    binds { id = erc721_minted(self.machine.redeemer) }
    settle "claim" {
      gate "finalized" {
        not_before = pending.included_at + read.finalization
        reason = "redemption is final after the vault's finalization delay"
      }
      call "claim" {
        target = self.machine.redeemer
        pin = manifest(self.machine.redeemer)
        call = redeemer::claimAssets(pending.id)
      }
    }
  }

  valuation { holdings = [{ asset = self.machine.accounting_token, amount = read.assets }] }
}
```

**Facts from plan §11.3 and where they live.** Seven Machines, one per stock, each fed through its Depositor with a minimum-shares bound → seven `object "machine"`, `deposit(…, minShares, 0)` with `bound "min_received" by arg("minShares")`. Whitelist, sanctions and share cap are read for every plan → `whitelist`, `sanctions`, `cap` preconditions (plus `recovery`, which `Machine.deposit` enforces). Revenue already in the stock token is used first; the rest is swapped from USDC → the bucket's inputs in the target asset need no swap; other inputs route through the venue with reference-price floors. Legal eligibility is not checked → the plan prints the note from the module's `protocol` block. Redemption is queued → `completion = "deferred"`, `reversibility = "queued_exit"`.

### 9.7 Other venues

- `uniswap_v3` provider 2.0.0 (`protocols/uniswap_v3/provider.hcl`): `venue "swap_router02"` (`pool_kinds = ["uni_v3"]`, `twap { call = pool::observe([window, 0]) }`, `per_leg { target = contract.uniswap_v3_swap_router02_base, … exactInput((bytes,address,uint256,uint256)) wrapped in multicall(uint256,bytes[]) }`), eligibility `factory::getPool` agreement. Used in DS-3 and by fork-proof funding.
- `weth` provider 2.0.0 (`protocols/weth/provider.hcl`): `venue "wrap"` (`LegKind::WrapNative`, per leg, `deposit()` with value), see §9.3.

---

## 10. Example 04: compile and plan

### 10.1 Compile

1. Header: `schema_version = "2.0.0"` selects v2. Providers `aero` 1.0.0 (`protocols/aero/provider.hcl`) and `makina` 3.0.0 (`protocols/makina/provider.hcl`) resolve through the registry; their `sha256` must be the pinned values (the example's `TO-BE-PINNED` and its module `source` paths are updated in DS-4b by task 53.2), versions equal the manifest (`E2106`).
2. `account "holder"`: EOA. `asset "usdc"`: Base USDC. Mandate `guard`, the strategy's only `risk_mandate` (DD-50, `E5050`): chains `[base]`, protocols `["aero", "makina"]` (slugs of the modules' `protocol` blocks; `E5023` requires `aero`, the protocol of every source, while `makina` is listed for the vault legs, whose destinations `E5023` does not check), slippage and drain 50 bps, `recipients = []`.
3. Stakes: `type = aero.stake`, chain Base (in the resource's chains, `E2107`), `term = "max"` (`TermSpec::Max`). Every allocation key is a named pool (`aero.pool.*`, `E2101` if one is missing), compiled to its address (DD-49). Allocations type-check as weights: `stake_nvda` 10000; `stake_stocks` 2084 + 2084 + 2084 + 2083 + 1665 = 10000; `stake_majors` 5 × 2000 = 10000 (`E5040`); 1, 5 and 5 entries ≤ 20 (`E5041`); no duplicate pool (`E5042`); no zero share (`E5043`). No `initial`, so each stake must be imported before the first plan.
4. `locals.mag7` is a map of seven `makina.machine.*` object references (`E2101` if one is missing). `position "mag7"` expands into `position.mag7["aapl"]` … `position.mag7["tsla"]` (`E2103` checks keys), each `type = makina.machine_position`, `machine = each.value`, no `amount` (allowed: `required = false`).
5. Policy `compound "revenue"`: version 1.0.0, mandate `guard`; its sources are the three stakes, each attaching it with `compound { policy = policy.revenue }` (`E2002` if the label were wrong), and each checked at its `compound` block (`harvest`, `E5032`; Base and `aero` inside the mandate, `E5023`; every `position.mag7` member on Base, the stakes' chain, `E5033`); trigger `threshold_optimal`; legs `{8000, "source"}` and `{2000, position.mag7, by_origin, pro_rata}`: shares sum to 10000 (`E5030`), `source` targets absorb AERO, the set's members absorb their accounting token (`E5033`, `E5034`), destinations distinct (`E5037`); no recipient leg, so `E5031`/`E5035` do not apply.
6. Output: `DesiredState` with 10 resources and one policy with three sources, `ProviderLibrary` with `aero.stake`, `makina.machine_position` and venue `aero.metarouter`, and `program_digest`.

### 10.2 Read-only plan on the real account (DS-4b exit, part 1)

- Before import, `hpm plan` shows each stake as `blocked E6104` (import required): the holder owns matching stakes (discovery, DD-40) and no binding exists. `hpm import examples/desired-state/04-saero-revenue-split.hcl 'position.stake_nvda' <id>` (and the other two; ids from the example's `# hpm:import` marker lines) runs each stake's observation, checks `owned`, refuses empty or multi-chain stakes and stakes with an approved address or operator (`E6113`), and writes three bindings.
- `hpm plan` pins Base at `latest − 2`; observes each stake (≈ 25 reads plus fan-out per gauge and incentive program, and the code of each named pool and of `cl_pool_impl` against their manifest pins), each vault (11 reads), balances, allowances and NFT custody of the holder, and reference prices through the venues' TWAP reads (USDC base; AERO via the AERO/USDC CL pool; stock tokens via their USDC CL pools; cbBTC, cbETH, USDT via their pools; observation cardinality covers a 1,800 s window on all 11 example-04 pools at the pin block, re-proven in PR-10).
- Diff per stake: `allocation` is unchanged when every declared pool is within 1 bp of its share, `idle = 0` and no foreign gauge holds stake; `term` is due when a one-week extension is reachable. A due term couples with an allocation update; inside the cooldown both are `defer` with the earliest time `lastAllocated + cooldown`. Vault positions without a target and without a binding are unchanged (created by the policy), or `blocked E6104` if the holder already holds shares of that vault.
- Policy: per stake, accrued (fee and incentive estimates valued at reference prices), principal (staked AERO × AERO price) and cost (claim + compounding gas, two rounds on an EOA) give the threshold decision. Due stakes get a `harvest`.
- Result: the first plan holds only what is due: a term extension riding on an allocation refresh (or deferred), and claims only above the threshold. Unfed vaults are listed (W6110): with this allocation only NVDAc, GOOGLc and METAc vaults are fed.

### 10.3 Executed (fresh key and Safe, DS-4b exit, part 2)

Fixture strategies of the same shape (§11.8) use a fresh holder whose stakes are created by the engine from `initial`.

**EOA.**
- Round 1 (plan A): `claimRewards` per due stake (3 executables). Harvest yields are discovered and unenforced, so everything after is `next`.
- Settlement: each receipt's `ClaimFees`/`ClaimIncentives` logs become proceeds `(stake, pool, token, amount)`, split 80/20 into two earmarks each (remainder to the 20 % leg, the last one).
- Round 2 (plan B): leg 1 builds one bucket per stake (target AERO): AERO earmarks are used as is; every other token is a `SpendBucket` swap to AERO. Leg 2 matches each earmark's origin pool tokens with vault accounting tokens: USDC/NVDAc pool revenue feeds `mag7["nvda"]`, USDC/GOOGLc feeds `["googl"]`, USDC/METAc feeds `["meta"]`; every other pool's revenue is unmatched and is spread over the three fed vaults by the base-currency value of their matched revenue. Each vault bucket uses revenue already in its stock token first and swaps the rest. All swaps of the round are one Metarouter `execute` with per-command minimums and one balance check per output asset. Executables in order: exact `approve`s to the Metarouter, the router call, `approve` AERO to the escrow and `increaseStakeAmount` per stake, `allocate` per stake (`delta = idle + increase`, exact gauge amounts, ascending), `approve` + `deposit` per fed vault (min shares). If a stake's cooldown is closed, its increase, allocation and the AERO swaps for its bucket are `defer` together; its earmarks wait. If one of its named pools fails its code pin, its allocation, increase and term extension are `blocked E6101` together and its bucket carries (and at a round-1 plan its harvest is blocked too, §5.4.1); a gauge that stops being live blocks the same group with `E6103`; the other stakes proceed.
- A closed vault gate (whitelist, sanctions, cap, recovery) blocks only that vault's deposit with the reason; its bucket carries.
- After apply: every `verify` read-back passes (allocations exact, stake grew), surplus swap output above the minimums is earmarked for the same destination, and the next plan is empty until the cooldown or the threshold allows more.

**Safe.** One plan, one batch when every projected debit is covered at inclusion (DD-32): claims are bound and simulated as a preview at the pinned block (loop (c)); the simulated proceeds per origin, less the haircut, become `BucketInput::Projected` inputs (`GuardBatch` credits), split 80/20 by `split_exact_u128`; buckets, swaps, increases, allocations and deposits follow in the same `multiSend`, which opens with `guard.snapshotBalances` and closes with the guard's balance floors (no principal spent), snapshot max spends, zero allowances, codehashes and the deadline. A proof of coverage for these pinned producers is a requirement of the one-batch exit. Uncovered proceeds require the receipt-backed follow-on round. Settlement first splits each actual proceed by leg. Each fully admitted leg records its executed debit and keeps the remainder as a `Residual` earmark for its next opened round. A carried leg retains its share as `Harvest`. The allocation cooldown from the stakes' creation must have passed (`ChainClock::advance` with gate evidence in the proof) or the stake legs defer.

**Recipient leg** (separate fixture strategy, DS-4b exit): a third leg `{ share = bps(1000), to = recipient.savings, as = asset.usdc }` with the mandate listing `recipient.savings` and an `outflow_cap`; the plan prints the full address; the executable is an exact `transfer`; removing the recipient from the mandate is `E5031` at compile time.

**Cooldown** (DS-4b exit): a plan made inside the cooldown shows the allocation `defer` with `lastAllocated + cooldown` and contains no executable that would revert; the proof advances the clock across the boundary (D7) and the next plan executes it. Makina accounting may go stale after a clock advance on a fork (`caliberStaleThreshold` is 48 h at the pin block; no keeper runs on a fork); PR-10 proves whether a deposit still succeeds after `advance(47 h)` and `advance(1 week)`, and if it does not, the executed proofs run the vault legs before any advance and ADR-003 lists the limit.

---
## 11. Fork-proof strategy

The harness library and the fact proofs (which drive contracts directly) live in `crates/hpm-fork-proofs`, one test file per scenario family; nothing is added to the 2 673-line `tests/fork_proofs.rs`. Scenario proofs that run the real `hpm` binary live in `bins/hpm-cli/tests/fork_*.rs` with `hpm-fork-proofs` as a dev-dependency, because `CARGO_BIN_EXE_hpm` exists only in `hpm-cli`'s own tests and that dev-dependency is also what enables the `failpoints` feature (§8.5). They use real signed transactions from fresh keys only: no impersonation, no balance, storage, code or nonce cheats (ADR-003 as amended by D7).

### 11.1 Node launch

```rust
pub enum AnvilNode { Stock { bin: PathBuf }, BaseAware { bin_dir: PathBuf, upgrade: BaseUpgradeName } }
pub enum BaseUpgradeName { Denim }
pub enum ForkSource {
    Local { number: u64, timestamp: u64, base_fee_wei: u128 },
    Remote { url: String, block: PinnedForkBlock, cache_dir: PathBuf },   // launch_args is pure, so the --cache-path dir lives here
    Unpinned { url: String },                                            // legacy live_fork() proofs only, stock node only
}
pub struct PinnedForkBlock { pub number: u64, pub hash: B256 }
#[non_exhaustive] pub struct AnvilLaunchConfig { pub chain: Chain, pub node: AnvilNode, pub source: ForkSource, pub startup_timeout: Duration }   // node.rs; new, base_denim_fork, validate
pub fn launch_args(cfg: &AnvilLaunchConfig, port: u16) -> Vec<OsString>;   // pure; exhaustively unit-tested
```

- Desired-state Base proofs opt into `BaseAware`: `anvil --host 127.0.0.1 --port <p> --chain-id 8453 --base denim --optimism --fork-url <url> --fork-block-number <n> --cache-path <dir> --retries 10 --fork-retry-backoff 1000 --compute-units-per-second 300` (DD-23). A base-aware node runs only a pinned (`Remote`) Base fork; anything else is `LaunchConfig { reason: LaunchRefusal::{BaseAwareOffBase, BaseAwareUnpinned, …} }`. `live_fork()` and the legacy live Base proofs stay on `AnvilNode::Stock` with `ForkSource::Unpinned` (the legacy 0-wei parity proof fails on base-anvil). Stock anvil also stays for Ethereum forks and local-mode proofs. A unit test asserts every flag `launch_args` emits is in an allowed set (a positive allowlist, so the test names no banned method, ADR-003 C8).
- **Caches.** `--cache-path` is anvil's persisted-states directory, not the RPC cache: anvil does not even create it. The warm cache is Foundry's RPC cache, `~/.foundry/cache/rpc/<chain>/<block>/storage.json`, written only on a clean exit. The harness may keep passing `--cache-path` (it warms nothing); fork-proof runs and any CI cache keep `~/.foundry/cache/rpc` keyed by the pin.
- Shutdown sends SIGTERM (`Command::new("kill").arg("-TERM")`, no `unsafe`), waits up to 5 s, then SIGKILL: only a clean exit writes Foundry's RPC cache (`harness.rs:234` killed with SIGKILL before PR-05, which left none).
- `bin_dir` resolves from `BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/v1.5.1`. The harness stages a read-only copy of `anvil` in a private run directory. It hashes the open file in process against a platform digest derived from the pinned archive, then verifies the reported version and commit. Linux executes the checked file through its open descriptor. Other platforms recheck its identity and digest immediately before execution. Qualification failures return `ForkProofError::NodeBinary`. Tests bind the harness pins to `install.sh`.
- The child must report `Listening on 127.0.0.1:<port>` before any RPC. Startup retries a lost bind race and allows 60 s for base-anvil. Each connection checks child liveness and, on Linux, listener ownership before sending. The first header must match the pinned block hash (`ForkProofError::ForkPin`). The B20 proof and harness smoke test both end with `finish`.
- Errors beyond the design's first list: `LaunchConfig { reason }`, `AccountRefused`, `Clock(ClockRefusal)` and `NodeRpc { method, detail }`. They carry no `DiagCode` (§3.7 "Error codes").

### 11.2 Pinned blocks and RPC

- Default Base pin: block **64 184 800**, hash `0xfbf9b043a790852a2e559b541280efb730538798737d7f8956bd0faa17675d0e` (every pin of Appendix A was read there; post-Denim). Pins live in one table, `crates/hpm-fork-proofs/src/pins.rs`, one row per scenario.
- RPC: `HPM_BASE_FORK_URL`, default `https://mainnet.base.org` — the only public endpoint that ran the whole spike. publicnode answers anvil's forwarded receipt polls with HTTP 403 and must not be the default, including in the legacy live proofs (`tests/fork_proofs.rs`, task 10.1); dRPC and Nodies rate-limit to failure. The owner declined a CI secret (O2, 2026-11-30), so live fork proofs run on agents' machines with `HPM_BASE_FORK_URL=https://mainnet.base.org`; the mainnet legacy proof needs `HPM_MAINNET_FORK_URL` and is skipped without it.
- Foundry's RPC cache (`~/.foundry/cache/rpc/base/<block>`) is kept warm between runs, keyed by the pin; a warm run of the stake spike takes 5 s instead of 65 s.

### 11.3 Funding fresh keys without cheats

`src/funding.rs`:

```rust
pub enum FundingLeg {
    Native { wei: U256 },                                               // signed transfer from genesis account #0
    UniswapV3ExactIn { router: ContractId, token_in: AssetId, token_out: AssetId, fee: u32, amount: U256 },
    MetarouterExactIn { pool: Address, token_in: AssetId, amount: U256 },   // AERO and B20 stock tokens (base-anvil)
}
pub async fn fund(h: &EphemeralAnvilHarness, holder: &FreshKey, legs: &[FundingLeg]) -> Result<FundedAccount, ForkProofError>;
```

- Fresh keys come from `hpm_exec::write_encrypted_keystore`; the CLI uses them through `--keystore` (INV-CLI-06).
- ETH: a signed transfer from genesis account #0, the one permitted funding source (ADR-003). USDC: `SwapRouter02.exactInputSingle` WETH→USDC (fee 500) with value. AERO and stock tokens: a Metarouter `CL_SWAP_EXACT_IN` from USDC. Token addresses come from the strategy's `asset` blocks. Every funding transaction sets `gas_limit = 5_000_000` (node estimates were too low).
- Anvil dev accounts carry EIP-7702 delegations on Base mainnet (dev #0 has code `0xef0100…`), and base-anvil's default activation admin is dev #5. Dev #0 only ever funds; every other dev account is refused in every role, and the harness refuses any dev account as holder, owner, submitter, trader or recipient. The policy is `admit_account(address, ProofRole)` (`ProofRole::{Funder, Submitter, Recipient, Deployer, …}`, `AccountRefusal`); the harness admits the signer of every transaction it sends, the callee of every call and every deployer, and only `create_funded_eoa` signs as dev #0 after `connect` admitted it as `Funder`. Runtime broadcasts signed through `hpm-exec` do not pass through the harness, so `funding.rs` (task 10.1) and the scenario driver (task 31.1) call `admit_account` for every holder, owner, submitter, trader and recipient they create. The policy moves from `node.rs` to its own `src/accounts.rs` in task 10.1. The spike's checks (26 in the first run, 27 since PR-02's C5 logging) ran from delegated accounts, so PR-10 re-proves them from fresh keys (both spike scripts are ported).
- Trading fees accrue through real swaps by a second fresh "trader" key (`src/accrual.rs`), as in spike step 7. Emissions that accrue per second (a staked CL position's `claimEmissions`) cross a policy threshold by one clock advance under ADR-003 C5 (policy-threshold gate, §11.4).
- Funding asserts that the received amount is at least the leg's minimum output; parity of an executed step is checked by re-execution (DD-23), not against a pre-signing quote.
- Until PR-31, the fact proofs (PR-10) take router, token and Makina addresses from `src/pins.rs` rows, each row checked live against its codehash, so they need no manifest PR; PR-31 switches the funding legs to registry ids.

### 11.4 Clock control (D7)

`src/clock.rs` is the only place that may issue clock RPCs:

```rust
#[derive(Clone, Copy, Debug)] pub struct ChainClock<'a> { /* &EphemeralAnvilHarness; loopback raw RPC only, never eRPC (which rejects evm_*) */ }
impl ChainClock<'_> {
    pub async fn advance<P: GateProbe + Sync>(&self, secs: u64, gate: GateEvidence, probe: &P) -> Result<ClockAdvance, ForkProofError>;   // evm_increaseTime then evm_mine
    pub async fn mine(&self, blocks: u64) -> Result<BlockStamp, ForkProofError>;                                                          // evm_mine; 1..=MAX_MINED_BLOCKS (64)
}
pub struct GateEvidence { pub name: &'static str, pub direction: GateDirection }
pub enum GateDirection {
    OpensAfter(RevertExpectation),        // fails before, succeeds after (CooldownActive 0xaa9a98df, term extension)
    ClosesAfter(RevertExpectation),       // succeeds before, fails after (guard DeadlineExpired)
    ThresholdCrossed { plan_before: PlanExpectation, plan_after: PlanExpectation, max_secs: u64 },   // policy threshold; max_secs from the PR-10 measurement (C5 (c))
}
pub enum PlanExpectation { NothingDue, Due }
```

- **The probe observes the gate.** The clock cannot run `hpm plan`, so `advance` takes a `GateProbe` (`CallProbe`, an `eth_call` of the gated call, serves `OpensAfter` and `ClosesAfter`; the scenario driver supplies one that runs `hpm plan` for `ThresholdCrossed`). `advance` reads the head, runs the probe, re-reads the head (a probe that moved it is `ClockRefusal::ProbeMovedHead` and the clock does not move), refuses unless the "before" side shows (`GateNotShown(Box<GateMismatch>)` with the typed `GateExpectation`), advances, logs the move (gate, kind, seconds, block and timestamp before and after) before any further check, and checks the "after" side. It refuses 0 s, more than `MAX_ADVANCE_SECS` (366 days, `TooLong`), a timestamp overflow (`Overflow`) and, for `ThresholdCrossed`, more than `max_secs` (ADR-003 C5 (c): no longer than the fact proofs measured for the fixture, task 10.4; PR-05 shipped the 366-day cap, and the per-gate bound lands with its first user, PR-10 or PR-49).
- Forward only; `evm_setNextBlockTimestamp`, `evm_setTime`, `anvil_setTime` and `anvil_mine` with a timestamp are not used. The method list is closed (ADR-003 C8): every other `anvil_*`, `hardhat_*`, `tenderly_*` and `evm_*` method and every `vm.*` cheatcode is forbidden in fork-proof code and scripts, including the aliases the pinned base-anvil accepts (`hardhat_setBalance`, `tenderly_setBalance`, `anvil_addBalance` and its `hardhat_`/`tenderly_` forms, `hardhat_setStorageAt`, `hardhat_setCode`, `hardhat_setNonce`, `evm_setAccountNonce`, `hardhat_dealERC20`, `anvil_setERC20Balance`, `hardhat_autoImpersonateAccount`, `anvil_impersonateSignature`, `hardhat_mine`, `evm_mine_detailed`, `anvil_increaseTime`, `anvil_setNextBlockTimestamp`, `evm_snapshot`/`evm_revert`, `anvil_snapshot`/`anvil_revert`, `anvil_reset`, `anvil_loadState`/`hardhat_loadState`, `anvil_setBlockTimestampInterval`, `anvil_removeBlockTimestampInterval`). `eth_sendUnsignedTransaction` sends a transaction from any account without a signature, which is impersonation under an `eth_` name, and is banned everywhere. Because the ban is by prefix, a fork-proof string that merely starts with one of the prefixes (a JSON key such as `"evm_gas_used"` in an evidence report) is refused too; such keys take other names.
- **Scope.** Outside fork-proof code and `scripts/`, `crates/**`, `bins/**` and `tests/e2e/**` ban the named cheats, their aliases and every clock method (a prefix ban is impossible there: metric names such as `"evm_sim_requests_total"` are legitimate). No code outside fork-proof code talks to a local dev node; code that does belongs in `crates/hpm-fork-proofs` or `bins/**/tests/fork_*`, where C8 applies in full.
- Every advance is tied to a named gate and shows it from both sides: `OpensAfter` asserts the gated executable fails with the expected error at the current head, advances, and the proof then shows it succeeds; `ClosesAfter` the reverse; `ThresholdCrossed` asserts `hpm plan` shows no harvest due before the advance and a due harvest after it. The proof log records seconds advanced and the block before and after.
- `mine(n)` serves local-fork settlement: the scenario driver mines one block on each `apply.awaiting_depth` event. It returns the new head's `BlockStamp`; stock anvil stamps each block from its own clock (at least +1 s), base-anvil v1.5.1 keeps the head's timestamp, and every call is logged.
- The runtime uses `ClockSource::ChainHead` only in local-fork mode (`[runtime] mode = "local-fork"`, DD-35), so approval expiry, gate freshness and leases follow chain time after an advance; production keeps `ClockSource::Wall` combined with the gate block timestamp (§7.3). Until `RuntimeMode` exists (task 19.2), the harness's `build_runtime` gives every broadcaster the node's `ChainTime` (seeded at spawn, following every head the harness reads, moved forward only by mined blocks and `ChainClock`); task 31.1 switches it to the mode key. Legacy unpinned live forks therefore read chain time, not the wall clock, from PR-05 on.
- Uses in this change: DS-2a deadline expiry (`ClosesAfter`), DS-4b allocation cooldown (47 h) and term extension (one week) (`OpensAfter`), DS-4 emissions crossing the compounding threshold (`ThresholdCrossed`; PR-10 task 10.4 measures the advance needed for the fixture size). Fee accrual (DS-4b stake revenue) comes from real swaps only (ADR-003 C7).
- Policy scanners (`.opengrep/rules/hpm-rust-security.yaml` and `hpm-scripts-security.yaml`, task 2.3): the impersonation rule becomes prefix-based: in fork-proof code every string literal starting with `anvil_`, `hardhat_`, `tenderly_` or `evm_` is forbidden except exactly `"evm_increaseTime"` and `"evm_mine"`, and so is every `vm\.[A-Za-z]+` cheatcode (Rust identifiers such as `anvil_post` do not match); a named-cheat rule over `crates/**`, `bins/**` and `tests/e2e/**` bans every alias and `eth_sendUnsignedTransaction`; a clock rule forbids `evm_increaseTime`, `evm_mine` and every clock alias (`anvil_setTime` included) in `crates/**` and `bins/**` except `crates/hpm-fork-proofs/src/clock.rs`; `generic` rules apply the same allowlist to `scripts/**/*.sh` and `scripts/**/*.py`, where only the clock pair stays allowed under ADR-003 C1 to C3 and C5. The Rust rules' comment filter skips `//`, ` * ` continuation lines and comment-only `/* */` lines, never a code line. Opengrep runs with an empty `--semgrepignore-filename`, as `evm-security.yml` does, because its default ignore list skips `tests/`, where scenario proofs live.

### 11.5 Guard deployment (DD-19)

- `contracts/foundry.toml`: `solc_version = "0.8.39"`, `auto_detect_solc = false`, `bytecode_hash = "none"`, `cbor_metadata = false` (EVM `cancun`, optimizer 200, `via_ir = false` unchanged), so the bytecode no longer depends on the machine or on comments.
- `HpmPostConditionGuard.sol` gains `snapshotBalances(address account, address[] tokens)` (EIP-1153 `tstore` under `keccak256(msg.sender, account, token)`; native balance for token 0) and the sections `SnapshotMaxSpend` and `SnapshotBalanceDelta`, which read the snapshot instead of a calldata `preBalance`; reading a missing snapshot reverts. Keying by `msg.sender` means a protocol called inside the batch cannot overwrite the Safe's snapshot. Foundry tests cover an inflow between snapshot and assertion, a re-entrant overwrite attempt and a missing snapshot. Everything else in the guard is unchanged (DD-19).
- CREATE2 through the deterministic deployment proxy `0x4e59b44847b379578588920cA78FbF26c0B4956C` (same code on Base, Ethereum and in anvil's genesis) with salt `keccak256("hpm.HpmPostConditionGuard.v1")`. The guard has no constructor, storage or immutables, so the address is the same everywhere and anyone can deploy it; `hpm` never holds a deploy key (INV-CLI-06). The owner deploys on Base and Ethereum mainnet by sending `salt ‖ initcode` to the proxy from any wallet; until then the manifest entries are `status = "predicted"` and a Safe plan fails closed (`E6101`, "guard not deployed").
- **One copy of the guard bytecode.** Today seven files embed it: production code in `crates/hpm-api/src/handlers/strategy.rs:2648` and `bins/hpm-cli/src/lowering_bridge.rs:65` (checked against the codehash at `:238`, served by a mock-fork test at `:983`), tests in `hpm-sim/tests/common/mod.rs`, `hpm-flow/tests/common/mod.rs`, `hpm-runtime/tests/runtime_lifecycle.rs` and `hpm-api/tests/api_integration.rs`, and `hpm-fork-proofs/src/fixtures.rs`. Task 6.1 moves the creation and runtime hex into one data-only module, `hpm-execution-ir/src/guard_artifact.rs`, and every user imports it; a test asserts `contracts/out` equals it when present. `CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH` (moved next to it from `hpm-sim/src/pipeline.rs:269`) and the manifest change once to the new runtime codehash.
- `ensure_guard(h, chain)` predicts the address, sends the CREATE2 transaction from a fresh funded key if no code is there, and checks codehash = fixture = manifest. `deploy_proof_suite` and `run_live_rpc_fork_proof` switch to it.

### 11.6 Scenario driver

`src/scenario.rs` and `src/cli_process.rs` (library code in `hpm-fork-proofs`; the tests that use them live in `bins/hpm-cli/tests`): a `ProofWorkspace` holds a temp directory with the strategy, a config with `[runtime] mode = "local-fork"`, `--data-dir`, keystores and the plan artefact; it runs the real `hpm` binary (`CARGO_BIN_EXE_hpm`) as a subprocess against the loopback RPC with `--events -`, mines one block on each `apply.awaiting_depth`, and can `SIGKILL` it at a blocking event only (`KillAt { event: BlockingEvent, step: u16 }`, where `BlockingEvent` is `AwaitingDepth` or a process that has returned under `--no-wait`); crash points that are not blocking use failpoints (§8.5). **Between gate and inclusion** (DS-2a donation, the DS-4b failing balance check): the driver runs `hpm apply --unsigned-out` (EOA) or collects the signatures with `--sign-safe-as` and exports the signed SafeTx, lands the competing transaction from the trader key, then broadcasts the exported bytes itself through `hpm-exec` signing with the submitter's keystore. Assertions: `assert_plan_empty`, `assert_zero_allowances(holder, spenders)`, `assert_balance_eq`, `assert_binding`, `assert_earmarks`, `assert_deferred(resource, earliest)`, `assert_refused(code)`, `assert_token_conservation(holder, receipts)` (per token: Σ claimed = router inputs + increases + deposits + transfers + carried earmarks + Δ free balance; native measured with `debug_traceTransaction` call traces on the local node). The mandate comes from the strategy's `risk_mandate`, not from `build_authorised_proof_mandate`.

### 11.7 Offline proofs (every PR, no secrets)

On stock local anvil with embedded fixtures (MIT): the ERC-4626 fixture vault (rebuilt with `mint` and `withdraw`, task 6.5) through `erc4626.vault_position` exercises plan, apply (create and increase by `mint`), import, state, forget, the EOA refusal of `decrease` and `destroy` (`E7100`), every crash point of §8.5 through failpoints, leftover-allowance revocation (the `mint` cap leaves a residue by construction) and the EOA one-at-a-time loop; a fixture provider with a variable-rate `deposit` is refused on an EOA (`E7100`); the CREATE2 guard with its snapshot; the Multicall3 block-context probe; `ChainClock` gate evidence; `launch_args` and pin tests. These keep the DS-1 machinery covered in `rust-nextest` without RPC access.

### 11.8 Proofs per phase (live forks, `#[ignore]`d, run by the fork workflow)

Fact proofs (contracts driven directly) live in `crates/hpm-fork-proofs/tests`; scenario proofs (the `hpm` binary) in `bins/hpm-cli/tests` (§11). Every executed step is checked for parity by re-execution (DD-23).

| Phase (PR) | File | Scenarios |
|---|---|---|
| DS-0 (PR-03) | `hpm-fork-proofs/tests/b20_read_parity.rs` | `hpm-sim`'s fork database returns the same reads of a Makina machine's B20 accounting token as `eth_call` at the pin: `balanceOf` of the machine (zero at the pin; funds sit in calibers and redeemers) and of its redeemer (non-zero), `totalSupply` and `decimals`, with non-trivial values asserted |
| DS-0 (PR-07) | `hpm-fork-proofs/tests/manifest_live_pins.rs` | every manifest entry for Base verified live at the pin (`verify_live_contract`); predicted entries pass only without code or with the pinned code |
| DS-0 exit (PR-10) | `hpm-fork-proofs/tests/ds4b_aero_stake_facts.rs` | the stake spike's checks (26 in its first run, 27 since PR-02 checks the term gate at the head) from fresh keys (create, allocate, cooldown revert, idle increase, re-weight after `advance(cooldown)`, fee accrual by trader, claim events = balance change, router batch with balance checks, term extension after `advance(1 week)`); V2 command `0x08`; WETH fees as native ETH (`ClaimFees` token value, and the holder's native delta from call traces); MAXTIME (`W*` accepted, `W* + 1` reverts); a TWAP `observe([1800, 0])` on every fixture and example-04 pool; fee yield per unit of volume on low-vote stock-pool gauges (sizes the PR-57 fixtures); a Makina deposit after `advance(47 h)` and after `advance(1 week)` |
| DS-0 exit (PR-10) | `hpm-fork-proofs/tests/ds3_aero_cl_facts.rs` | an active, in-range CL gauge with funded emissions; mint, stake, `claimEmissions(holder, holder)` pays AERO by `Transfer` from the gauge; staked emissions accrue per second while trading fees go to voters; `gauge.withdraw` pays emissions; unstake → `increaseLiquidity` → restake; `CL_SWAP_EXACT_IN` multi-hop; the emission rate share and the advance needed to cross the DS-4 threshold for the fixture size |
| DS-1 exit (PR-31) | `hpm-cli/tests/fork_ds1_aave_supply.rs` | (1) create: aToken balance = target, re-plan empty; (2) raised target → increase; (3) an out-of-band `withdraw` signed by the holder's own key outside `hpm` → detected and repaired; (4) a supply made before the first plan → `E6104` until `hpm import`, then empty; (5) kill while blocked on `apply.awaiting_depth` after the approve receipt and, separately, after the withdraw receipt → restart converges, zero allowance; (6) block removed → whole balance withdrawn, binding forgotten |
| DS-2a (PR-33) | `hpm-fork-proofs/tests/safe_sim_parity.rs` | a canonical Safe on base-anvil; `ExecutionSuccess` and `ExecutionFailure` detected; `simulateAndRevert` preview never certifies |
| DS-2a exit (PR-34) | `hpm-cli/tests/fork_ds2a_safe_supply.rs` | fresh 2-of-3 Safe (`createProxyWithNonce`, SafeL2, fallback handler, three fresh owners) running DS-1 scenarios 1, 2 and 6 with the snapshot opening and the guard closing every batch; inclusion-time failure through the between-gate-and-inclusion seam (§11.6): a fixture vault provider with a variable-rate `deposit`, a trader donation lands before the exported batch, the guard's `SnapshotBalanceDelta` reverts the whole `execTransaction` and the Safe nonce is unchanged (the same provider is `E7100` on an EOA); deadline: `ChainClock::advance` past the deadline (`ClosesAfter(DeadlineExpired)`); nonce burn: the outstanding SafeTx is rejected with `--reject-safe-nonce` and its lease is `Rejected` |
| DS-2a (PR-34) | `hpm-fork-proofs/tests/ds4b_aero_stake_facts_safe.rs` | the sAERO facts under a fresh 2-of-3 Safe: `createStake` to the Safe (ERC-721 received through the fallback handler); allocate, claim, increase and extend through `execTransaction`; a cooldown revert inside a batch reverts the whole batch with the nonce unchanged |
| DS-3 exit (PR-43) | `hpm-cli/tests/fork_ds3_aero_cl.rs` | CL position from USDC alone (pair split, Metarouter swap of part into USDT, mint; stake in the next plan); a position minted and staked out of band by the holder's own key is imported with its gauge-membership check; after `state.redb` is deleted, a create of the same position is `E6104` (discovery); re-plan empty; range change → replace; kill between mint receipt and settlement → binding written on restart; unstake/modify/restake path |
| DS-3 (PR-40) | `hpm-fork-proofs/tests/b20_sim_parity.rs` | a B20 transfer, approve and Metarouter USDC → stock swap simulated with `simulate_sequence` and mined: parity by re-execution; `hpm-sim`'s L1 fee equals `GasPriceOracle.getL1Fee` at the block; the canary read agrees; the base rev equals base-anvil's `990694f` |
| DS-4 exit (PR-49) | `hpm-cli/tests/fork_ds4_compound.rs` | example 02 (v2) under EOA and Safe: below the threshold "no changes"; one `ChainClock::advance` with `ThresholdCrossed` evidence (emissions accrue per second); EOA: harvest round, then swap-and-add round, kill between rounds (blocked state) loses nothing; Safe: one guarded batch spending projected emissions after proving the pinned gauge’s enforceable lower bound, receipt attribution and check; final re-plan empty on both; a 10 % recipient leg sends exactly its share |
| DS-4b (PR-56) | `hpm-fork-proofs/tests/b20_sim_parity.rs` (Makina row) | a Makina deposit with a minimum-shares bound: parity by re-execution and projected proceeds |
| DS-4b (PR-56) | `hpm-cli/tests/fork_ds4b_example04_readonly.rs` | read-only: HO-02's holder and the three stake ids are parsed from the `# hpm:import` marker lines of `examples/desired-state/04-saero-revenue-split.hcl` at run time (never a literal in `crates/` or `bins/`) and masked in CI logs (`::add-mask::`); before import the stakes are `E6104`; the three stakes import; for each stake the expected rows are computed from independent `eth_call`s (`staked`, `tokenStates`, `allocationCooldown`, `allocations`, `earnedFees`) and the plan's rows are asserted by position name: allocation `=`/`~`/`defer` with its earliest time, term `~` or `defer`, a claim exactly when the threshold computed from the same reads and prices says so, and the unfed vaults |
| DS-4b exit (PR-57) | `hpm-cli/tests/fork_ds4b_example04.rs` | executed on a fresh key and on a Safe with three engine-created stakes of the shape of example 04 (sized and placed on low-vote gauges from the PR-10 measurements): claim, 80/20 split from receipts, stake growth with exact allocation read-back, by-origin vault deposits (NVDAc, GOOGLc, METAc fed; unmatched spread by value), a plan inside the cooldown shows `defer` and contains no reverting executable, `advance(cooldown)` then the allocation executes; EOA: a kill between the claim and the spend rounds keeps every earmark `(stake, pool, token, leg)`; a failing balance check (trader moves a stock pool between gate and inclusion) reverts the round with `Aborted(E8102)`, nothing later is sent, the next plan revokes the exact approvals left behind and the reservations are released; per-token conservation on both holders; Safe: one batch after `advance(cooldown)` from the stakes' creation, with coverage proved for the pinned claim producers; final re-plan empty on both |

**Closed vault gate.** A Makina gate cannot be closed on a fork without the vault operator's key, and impersonation is forbidden, so "a closed gate blocks only that vault and states the reason" is proven by an `hpm-runtime` integration test with canned reads (whitelist on and holder not listed; sanctioned; cap full; recovery mode) on the full plan pipeline, while the fork proof covers the open-gate path.

### 11.9 CI

New `.github/workflows/fork-proofs.yml`: triggers push to `main`, nightly, `workflow_dispatch` and the PR label `fork-proofs` (only pull-request runs cancel in progress; a label other than `fork-proofs` skips at the gate); installs base-anvil with `scripts/base-anvil/install.sh` (attestation verified with `GH_TOKEN`); caches the binary and Foundry's RPC cache `~/.foundry/cache/rpc` keyed by the pin (filled because the harness shuts nodes down with SIGTERM; the `--cache-path` states directory stays empty, §11.1); runs `cargo nextest run -p hpm-fork-proofs -p hpm-cli --locked --run-ignored only --profile fork`, filtering out `live_mainnet_` proofs without `HPM_MAINNET_FORK_URL`. Before the tests it emits `::add-mask::` for example 04's `# hpm:import` values and, until task 53.2 adds strict markers, for today's hint ids and every address literal in the file, each in original, lowercase, bare-hex and EIP-55 (`cast to-check-sum-address`) form, so nextest's captured output cannot print them; no step uploads test output, because masks apply only to logs. Without `HPM_BASE_FORK_URL` the job skips with a notice. `.config/nextest.toml` profile `fork`: 2 test threads, `fail-fast = false`, one test per scenario (an authoring convention), `slow-timeout = { period = "300s", terminate-after = 3 }`, no retries.

**No CI fork secret (O2 declined, 2026-11-30).** The repository has no `HPM_BASE_FORK_URL` secret, so `fork-proofs.yml` always takes the skip-with-notice path; it stays in place for a later secret. Every `G-FORK` gate, including the phase-exit proofs that must pass twice in a row, runs on an agent's machine with `HPM_BASE_FORK_URL=https://mainnet.base.org` and a warm Foundry cache, and the PR description carries the run logs (commands, pins, pass counts). Because CI never forks, its Actions cache holds no fork state. If a secret is added later, the workflow must not save the RPC cache of the read-only example 04 pin (PR-56), which would hold HO-02's state.

Also new: `base-upgrade-watch` (daily, §5.9) and the `G-SPEC` CI job `openspec-validate` (its own job, because `@fission-ai/openspec` 2.2.0 needs Node ≥ 22.20.0 and the xtask job has none), which runs `npx --yes @fission-ai/openspec@2.2.0 validate --all --strict --no-interactive` with `OPENSPEC_TELEMETRY=0`: `--all` checks a superset of the named change and keeps working after the change is archived in DS-6. Only the top-level package is pinned; the npm tree under it is not locked until a task owns a committed `package.json` and lockfile for the job. No CI job runs `actionlint`; agents run `rhysd/actionlint:1.7.7` through Docker on every workflow they touch.

---

## 12. Deletions and their timing

| Item | Location | Phase | Precondition |
|---|---|---|---|
| `hpm diff` | `bins/hpm-cli/src/commands/diff.rs`, `lib.rs:31,159,258`, `COMMAND_DOCS`/`ARG_DOCS`, `reference/cli/diff.mdx` | DS-1 | v2 `plan` lands |
| `POST /v1/diff` | `crates/hpm-api/src/handlers/strategy.rs:1179-1431`, DTOs `dto.rs:1931-2013`, `openapi.rs` paths/schemas/`protected_paths`, `lib.rs:91`, `error.rs:1024`, `fixtures/ui/openapi.json` | DS-1 | — |
| `reconcile_positions`, `DesiredPositionSpec`, `ObservedPositionState`, `PositionChangeKind`, `PositionDiff`, `ReconciliationReport` | `crates/hpm-flow/src/dag.rs:41-245`, `lib.rs:30-36`, reconcile tests | DS-1 | the two rows above |
| `hpm execute` | `bins/hpm-cli/src/commands/execute.rs`, `reference/cli/execute.mdx` | DS-1: refuses schema 2.0.0; deleted with the v1 path in DS-6 (DD-34) | — |
| Six embedded copies of the guard bytecode | `hpm-api/src/handlers/strategy.rs:2648`, `bins/hpm-cli/src/lowering_bridge.rs:65`, four test helpers | DS-0 (PR-06): replaced by imports of `hpm-execution-ir::guard_artifact` | — |
| `alloc-budget`'s single workspace clone cap | `xtask/src/alloc_budget.rs:28` | DS-0 (PR-02): replaced by per-crate ceilings (DD-47) | — |
| Fabricated `u128::MAX/4` balances for v2 | `strategy.rs:296-312`, `:621-632` | DS-1 (fenced: v2 → 422) | — ; deleted with v1 in DS-6 |
| RawCalldata blanket refusal and `PostConditionGuardPolicy::AllowUnguardedSequential` | `crates/hpm-lowering/src/lib.rs:298-382`, `spec.rs:390-398` | DS-1 on the v2 path (never used there); deleted with `legacy/` in DS-6 | — |
| hpm-sim guard id-substring match | `crates/hpm-sim/src/pipeline.rs:2097-2117` | DS-1 | guard manifest entries with archetype |
| Stale statements about `hpm-sim` lacking B20 precompiles | `scripts/base-anvil/README.md` (Limits), example 04's last paragraph, plan §4/§8 | DS-1 (README, plan) / DS-4b (example) | — |
| `ExecutionTarget` on the v2 path; standalone Weiroll and Multicall3 as targets | v2 lowering, flow vertices (`VertexExecution`), runtime config | DS-2a | `AccountStack` |
| `ExecutionTarget` everywhere, `lower_weiroll_target`, `lower_multicall3`, `OFFLINE_GUARD_ADDRESS`, `DEFAULT_PREVIEW_SENDER`, fixed 500k gas, `--backend`, `--guard-address`, `--sender` | `hpm-lowering/src/legacy`, CLI, API DTOs, UI fixtures, web adapters | DS-6 | v1 removal |
| `--swap-in`, `--swap-out`, `--swap-amount`, `build_optional_route_request`, `--compare-1inch`, `--one-inch-url`, `--one-inch-api-key-file` | `bins/hpm-cli/src/commands/plan.rs:76-91, 355-741`, docs | DS-3 | routing bridge lands |
| Router Stage-0 CoW for desired-state requests | `NettingMode::FlowOnly` | DS-3 (disabled); code kept for v1 until DS-6 | — |
| `build_default_chain_seeds` (one pre-merger pool) | `bins/hpm-cli/src/commands/index.rs:199` | DS-3 | venue seeds from providers |
| Hydration seed fallbacks for desired-state | `hpm-indexer/src/hydration.rs:1196,1220,1249,1256,1300,1307` | DS-3 (`FailClosed`) | — |
| v1 protocol modules as provider sources | `protocols/*/protocol.hcl` stay byte-identical; providers are new `provider.hcl` files (DD-33) | removed in DS-6 | v1 path removed |
| `compound_apy_bps`, `optimal_compound_cadence`, `plan_compound_sweep`, helpers, re-exports, `tests/compound_builtins.rs`, docs entries | `crates/hpm-hcl/src/eval.rs`, `lib.rs:41-46`, `xtask/src/docs/hcl.rs:380-386,448-460` | DS-4 | `policy "compound"` and Kernel D land; examples 02 (rewritten) and 03 (DD-24) stop using them |
| Pre-merger `aerodrome_*`, `velodrome_*` as position targets | — (they declare no `resource`, so v2 never targets them) | DS-3 (by construction); files removed in DS-6 | — |
| Verb lifting (`from_program_ir`, `from_action_graph`) and abstract `IrOp` verbs | `crates/hpm-flow/src/dag.rs:911-975,1582-1629,1876-2099`, `hpm-execution-ir/src/ir.rs:259-323` | DS-6 (out of scope) | tests ported to intents; a DS-5 producer of `BorrowCapAssertion` |
| `workspace.default_backend`, `owner`, live-state `input`s | v1 compiler | rejected in v2 from DS-1; deleted DS-6 | — |

---

## 13. Seams and parallel work

### 13.1 Seam summary

| Producer → consumer | Type or function |
|---|---|
| `hpm-hcl` → runtime, flow | `CompiledFile`, `CompiledStrategy { desired, providers }`, `ResourceSpecs`, `VenueSpec` |
| `hpm-hcl` ⇄ runtime (sans-IO) | `ObservationSession`, `TransitionResolver`, `CallBinder` with `ReadBatch`/`ReadResult` |
| runtime → flow | `ObservedState`, `StateSnapshot`, `Inventory`, `CostModel`, `PolicyHarvestInputs`, `RouteAnswers` |
| flow → runtime → hcl | `DiffSet`, `PolicyOutcome`, `TransitionRequest` (with `RequestQuantity::Pair`), `IntentSet`, `RoundPlan`, `Prepared::route_queries` → `RouteQuery` |
| hcl → runtime (venues) | `VenueSpec`, `VenueSeeds`, `ProviderLibrary::venue_reads` → `VenueFacts` (TWAP ticks, fee caps) |
| hcl → lowering | `BoundRound`, `BoundLegCoverage`, `SwapBatchSpec` |
| lowering → sim, exec | `SealedExecutable`, `StepBound`, `ExecutableId` |
| sim → runtime, exec | `SequenceOutcome`, `SignedSimulation`, `Proceed` |
| exec → runtime | `SubmitOutcome`, `ReconciliationOutcome::Confirmed { logs }`, `SafeSignatureSet` |
| runtime → state | `PendingRecord`, `SettleOutcome`, `ApplyRun` |
| kernel → flow, hcl, runtime, sim | Kernel D functions, `evaluate_gate_freshness`, `archetype::*` |
| rpc → runtime | `multicall3_pinned_checked`, `get_receipt_canonical` |

### 13.2 Ownership rules for parallel implementation

1. **Model first.** One package lands §4 (hpm-domain `account.rs`, `desired_ids.rs` and `policy.rs` additions, `hpm-execution-ir/src/model/*`, the `DiagCode`s of §3.7) with serde and canonical-write tests before any consumer. Later changes to these types go through that package's owner.
2. **Stack bump alone.** SIM-01 is the only change to the root `Cargo.toml` and `Cargo.lock` in its window (the duplicate-EVM-crate gate forces an atomic bump).
3. **Single owners for hot files.** One owner at a time for: `hpm-hcl/src/compiler.rs` (the v2 hook) and `src/v2/mod.rs` (pass list); `hpm-flow/src/planner.rs` and `src/dag.rs`; `hpm-runtime/src/runtime.rs`; `hpm-sim/src/pipeline/mod.rs` after the split; `bins/hpm-cli/src/lib.rs` (clap tree); `contracts/manifest.{toml,json}` and `protocols/manifest.toml` (pins serialized per phase, via `xtask protocols pin`).
4. **Generated files are regenerated, never merged by hand:** `apps/docs/docs/public/data/crates-index.json`, `commands.json`, schemas, OpenAPI copies, golden snippets. Rebase, then run the §5.12 docs sequence.
5. **Phase order:** DS-1 (model, rpc, hcl provider core, runtime observe/state/inventory/apply, flow diff/intents, lowering EOA, sim sequence, exec submit, CLI, Aave and ERC-4626 providers, guard CREATE2, harness node/funding/clock/driver) → DS-2a and DS-3 in parallel → DS-4 → DS-4b. Within a phase, packages that share no owned file run in parallel.
6. **Renames own their users.** A task that renames or removes a public item owns every `rg` hit of it in the workspace (for example `PRESERVES_ORIGIN_MSG_SENDER`, `observed_balances`), and every task's verification includes `cargo check --workspace --all-targets --locked`.
7. **No shared test files.** Each feature has its own integration-test binary (§5.1 "Tests"); `pub mod`, `mod` and `pub use` lines in a `lib.rs` or `mod.rs` are append-only, and a task that adds a module owns exactly one appended line in its parent.
8. **Allocation budget** (DD-47): per-crate ceilings in `xtask/alloc-budget.toml`; a PR raising one states the delta and why in its description; the reviewer approves the raise with the PR.

### 13.3 Planning refinements (folded from the delivery program)

1. **Fact proofs land in DS-0 (PR-10):** the stake spike's checks (27 since PR-02), MAXTIME, WETH fees as native ETH, Metarouter `0x08`, the post-merger CL gauge path, TWAP availability, fee yield per volume, Makina deposits after an advance and the emission rate are proven before any engine PR relies on them (§11.8).
2. **Staged gating fails closed.** Grammar a later PR implements is `E1212` until that PR lands: `policy` blocks and a position's `compound` block (until PR-44; reserved block by block by PR-17's pass list, while PR-14's skeleton refuses every schema-2.0.0 strategy with one `E1212`), weights, term, objects (including a weights key that names one), `for_each`, `gate`, `drift`, `binds`, `discover`, `yields_discovered`, `settle`, `estimate`, recipients and `by_origin`; `kind = "safe"` is `E1208` until PR-32. From PR-27 the runtime also refuses strategies whose desired state holds a policy, from a `policy` block or an inline `compound` block (until PR-46), and creates or imports of bound resources (until PR-42), so no intermediate `main` can mint an NFT without its binding and discovery rules or silently ignore a policy.
3. **The ERC-721 approve standard and the `NativeCheck` mode land in DS-1 lowering (PR-23),** so DS-2a and DS-3 do not edit the same lowering files in parallel.
4. **Kernel C's `evaluate_gate_freshness` lands with Kernel D (PR-08),** because both edit `check-kernel-sync.py` and `verify-z3.sh`.
5. **Makina's Base pins and `ProxyKind::NativePrecompile` land in DS-0 (PR-11).**
6. **D4 is proven at foundation time:** `b20_read_parity` in PR-03; transfer, approve and swap parity in PR-40; the Makina row in PR-56.
7. **`check-base-rev` is its own xtask subcommand (PR-03)** and reads `BASE_NODE_COMMIT`.
8. **The Makina queued exit (deferred completion) gets runtime support with unit tests (task 55.5).**
9. **Example 01 is rewritten in PR-29,** because the CLI examples suite runs `plan` on every `examples/*.hcl`; PR-17 uses a fixture copy until then.
10. **Porting the v1 proofs off Multicall3 stays in DS-6** (DD-14 keeps the v1 path).
11. **Policy attachment and named pools (revision 5, DD-48, DD-49).** PR-14 knows the `compound` block kind and refuses it in schema-1.x files (`E1203`); PR-17 reserves `policy` and `compound` blocks (`E1212`); PR-10 reads the eleven pools of Appendix A.7 at the pin; PR-44 compiles both `compound` forms and the per-source checks; PR-50 accepts `object_kind` on a weights spec and PR-51 resolves object keys, `compound` on `for_each` blocks and the named-key code read; PR-52 publishes and pins the named pools and owns the contracts manifest in DS-4b; PR-53 promotes example 04 in the new form; PR-54 runs the by-origin split over shared policies.

---

## 14. Risks and open items (deferrable within this design)

| Risk | Mitigation in this design | Owner of the follow-up |
|---|---|---|
| base-anvil `--optimism` L1 fee is 0.7 % above `hpm-sim`'s model; `--base` alone charges none | DD-23: `hpm-sim` is compared exactly with `GasPriceOracle.getL1Fee`; the node's charge is informational; a one-day investigation before any tolerance | sim (diff `build_evm_env` and the L1 fee path against base `990694f`) |
| eRPC 2-of-3 consensus rejects reads pinned at a fresh head | `latest − 2` tip and bounded retries (DD-31) | rpc |
| Post-merger dynamic fees (hook, MEV tax, first-swap fee, caller discounts) | floors from capped-fee replay (caps from venue reads), expected output and final word from simulation | routing |
| No on-chain reference price for AERO and stock tokens | venue-declared CL TWAP over `twap_window_secs` (cardinality ≥ 900 on all 11 example-04 pools at the pin), refuse when unavailable (DD-20); re-proven per pool in PR-10 | runtime pricing |
| WETH fees arriving as native ETH, `ClaimFees` token value | `native_if` form; PR-10 proves it at the DS-0 exit | proofs |
| Staked CL modify path, `claimEmissions` and the emissions paid by `gauge.withdraw` on the post-merger gauge | unstake/modify/restake (DD-26) with discovered emission yields; PR-10 proves it before example 02 depends on it | proofs |
| Metarouter V2 command (0x08) never executed; mixed-family paths unproven | single-pool-kind paths; PR-10 exercises 0x08 | routing, proofs |
| Safe behaviour on a Base fork | `safe_sim_parity` (PR-33), the DS-2a exit and the sAERO Safe facts (task 34.6) | proofs |
| Opposing buckets (USDC→NVDAc for a vault while NVDAc→AERO for a stake) cannot net without a price | accepted for DS-4b; plan output shows both legs; measured in the example 04 proof | flow (DS-6 option: priced pair netting with a kernel witness) |
| Base upgrade the pinned commit does not schedule (as Denim was at `5034ef8`) | daily `base-upgrade-watch` job; predeploy codehash pins and a B20 canary read at every observation and gate (`E7103`); re-pin base and base-anvil together (`check-base-rev`) | sim |
| Creusot contracts are not machine-proved anywhere | DD-17 (Z3 + parity as today) | kernel |
| OpenSpec baselines do not exist | the deltas are mostly ADDED; the MODIFIED and REMOVED blocks (`HCL-002`, `SIM-002`, `INV-CLI-05` to `INV-CLI-08`, `hpm execute`, `hpm diff`) quote the Phase 1 headings verbatim; `openspec validate --strict` passes, `openspec archive` will refuse them until the baselines are seeded from `docs/specs/` as of `6002a32`, the pre-change Phase 1 text (DS-0 amends `docs/specs/` itself), keeping those headings (owner action O4, before DS-6) | governance |
| Makina accounting goes stale after a fork clock advance (`caliberStaleThreshold` 48 h) | PR-10 proves deposits after `advance(47 h)` and `advance(1 week)`; otherwise vault legs run before any advance and ADR-003 lists the limit | proofs |
| Per-second emissions in DS-4 cross the threshold only with time | ADR-003 C5 policy-threshold gate (`ThresholdCrossed`); PR-10 measures the advance for the fixture size | proofs |
| sAERO fee revenue for a fresh stake is tiny (≈ 0.0002 USDC for ≈ $28k of volume in the spike) | PR-10 measures fee yield per unit of volume on low-vote stock-pool gauges; PR-57 sizes its stakes and gauges so a bounded number of swaps crosses the threshold | proofs |
| A holder that owns stakes or CL NFTs `hpm` should not manage cannot let `hpm` create a matching one (DD-40) | discovery matches on identity (pool key and range; for stakes, the declared gauge set or no allocation); the plan names the ids; import or use another account | flow |
| ERC-4626 exits are refused on an EOA (DD-42) | the plan says to use a Safe; Aave and Makina, which carry native or fixed-rate bounds, are unaffected | providers |
| The guard's transient snapshot is new Solidity (DD-19) | Foundry tests (inflow, re-entrant overwrite, missing snapshot), Slither and opengrep in `G-EVM`, the DS-2a donation proof | contracts |
| Operator scans over a collection's history at import | incremental, cached in the binding (`scanned_to_block`); paged `eth_getLogs` in 10,000-block windows | runtime |
| The holder can move HO-02's stakes, changing the read-only proof | proof pinned to block 64 184 800; executed proofs use fresh keys | proofs |
| Live fork proofs never run in CI (owner declined the secret, O2) | every `G-FORK` runs on an agent's machine against `mainnet.base.org` with a warm Foundry cache; phase-exit proofs pass twice in a row and their logs go in the PR description; the offline proofs (§11.7) run in CI on every PR; `fork-proofs.yml` skips with a notice and stays ready for a later secret | proofs |

---

## Appendix A. Pins taken at Base block 64 184 800

Read on `https://mainnet.base.org` and re-read on a second endpoint at the same block: 203 address/codehash pairs, 0 mismatches. Codehash is `keccak256(eth_getCode(address, block))`. ABIs were checked by finding every function selector as a `PUSH4` in the deployed (or implementation) code.

### A.1 aero.xyz on Base

Sources: `dromos-labs/metadex-public@2ce1816b20948c26a2eec52419c9eccac3857136` (`deployment-addresses/{root,leaf,metarouter,pools}-base.json`) and `dromos-labs/metadex-slipstream-public@f99f2095918cab69eafeffa2c3d0a8762de737b7` (`cl-base.json`). The Metarouter's libraries run by DELEGATECALL and are part of a swap round's code identity.

| Manifest role | Address | Runtime codehash | Proxy kind |
|---|---|---|---|
| AERO token | `0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee` | `0x4a7a844a493b672816a8adadf8500083dd100dd25976803f3964c079a819d0b9` | None |
| sAERO escrow (`escrow`) | `0xBF7977E1521e9a3032bf7243Ee4712f311f13915` | `0x1474067e90b379bf030a4b67292648a6873bb2c5ce0ae1eb64b4e3b21b5be87e` | None |
| root Voter (`voter`) | `0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6` | `0x8a5513b4047058fcc5d8b6ae28f46a1ba03d95e31855ab202fa5e4a9f2e01b1b` | None |
| LeafVoter (`leaf_voter`) | `0x382409fad8503FbCdbB27A4211551fa03e884078` | `0x363145d181429cc6f7b7c55a7b332fedb5a06b44da5371acee8a94d34d140f35` | None |
| FactoryRegistry (`factory_registry`) | `0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E` | `0xcd0b88f96b36edf4d58c6b41119653e25d12bf52d1ea1cd7f636eab29cdb0bd1` | None |
| Metarouter (`metarouter`) | `0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98` | `0x73b6a400a151c2609fdfdb73dc282e8273c84943feb37662176e2b7ade2a70d9` | None |
| Metarouter library clPositionLib | `0x96FA373A6D7930D67AccF441529CCF3477405493` | `0xe2c604acd05ebcced323f47325f6dacdd35b27613bf49f70c98ed89e72fe34a5` | None |
| Metarouter library claimsLib | `0x8EdA4655Fd8E6bB3afF3D3f36610B1efeC24aa22` | `0xb118d0762776884b5511f6a1aac1876702bc19f2ff4bc707944fb274cf66369d` | None |
| Metarouter library crosschainLib | `0x47A3b182d028d503a6e6CD2BD1b4c11960D12113` | `0xb7bf13b3509612e23e859a0eca68cad31a269c3f7d8e9c9cdc2110ea7927f679` | None |
| Metarouter library liquidityLib | `0x0028A78d20d2D5D230cc4B2A23b90793a95CB691` | `0x90b0ac5fb7f8319be2a2c22fd68ce76a763f55d50b0afccedbd655c15079d641` | None |
| Metarouter library paymentsLib | `0xa37042E33c31E41b74Bf18F0c1B27000f10e9e13` | `0x23e0d44098d912335e4f4d2c2c257cd9133f0b544e5ce2e0023461bb18b1f046` | None |
| Metarouter library stakeRelayLib | `0xFF89B14b2f26F2afB27FA65c9Ff97F6CBBeDdA6E` | `0x09eff8e6a6d904f1ea49c69611a55db9fd48294a45ae7b7b115228566d1086c4` | None |
| Metarouter library stakingLib | `0xe463e88DF582C0B7a6d530f85C2c6954Fb4F3C00` | `0xc36865cf57ece1586edeeff2d36982fe9ed2a913effc7665369def1bf52ccd8e` | None |
| Metaquoter (`metaquoter`) | `0x1dDfeC5058180C207F55BB77D95AcDd0d8227868` | `0x8f9a9051a4509af163d400db3221d612d37656bb07753d71dfe78bf2016259b0` | None |
| CL factory (`cl_factory`) | `0x9CB220581b91b0C83223012FE69688b92aD07a76` | `0x6c09090837ace0aefe6bfa24a3bc772d13a9775b7e3109c9fece534a0ce053a6` | None |
| CL position manager (`nfpm`) | `0x4857DB576eE0e45F10525eC59527BfD10beeC60b` | `0xb2d0d8278354542651e2db288b71292635d9fd7bd28784f736373da801974599` | None |
| CL pool implementation (`cl_pool_impl`) | `0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8` | `0x041172c7cbffc45627f9dd52727a0124cd6eeb2b5830ab392df54f71a6948693` | None |
| CL gauge factory | `0xf437f62053ACB121665b8fDBfeA8F214FB8E589d` | `0x321cba18f09e874bd9558a2d7fccf8ae041bdb48dd152f200abe0e71a781fe07` | None |
| CL gauge implementation (`cl_gauge_impl`) | `0x89E91A960154b1ed6c093039a8F0725ab67D14E0` | `0xfdb516e0cf5b1c3f42789c4d7607a16e16b0ae5e73894e21e52a29c93b1ecee3` | None |
| CL dynamic swap fee hook | `0xC0ed888AfE87ed1AcF01D9f19bB850159e3ce434` | `0x198b45ce022f423a9852526890d236531333e97861078501357e1c72f0eeecbd` | None |
| V2 volatile pool factory | `0x8E6a9FCd1d638CC760Ffba397605Fe3355dE76D2` | `0x975417bdbc8e5df051479a271f5a03582df5f09f179771c68e2708dddeb56ef0` | None |
| V2 stable pool factory | `0x78589E876edcEbdce72ee3436ab3c9AD3a7cEF2D` | `0x3b34cd7ed303be01986b097c49f1a29d211783ef63f5e920db0ffb9291396cc2` | None |
| V2 volatile pool implementation | `0x0526cF035C1156b5C598b0d3c2445e38af2e8bDE` | `0x15269fbb3aca4305485be2669a8394ec6a14c75181e1eb4c2d46c5b1ee2a7782` | None |
| V2 stable pool implementation | `0xf525988f88B7D8b64631D86070FEC5BFDc50C174` | `0x9d1476a920eac769acf23251d79fd656f5566538080c06fc05573e5946b64a91` | None |

### A.2 Clone and per-instance code

- Every CL pool is an EIP-1167 clone of the CL pool implementation; clone runtime codehash `0x55e3735acd886d76160bfd959db31dd476e73e46e8a0d70ac36e4c53ef5a2a45` (45 bytes). Every CL gauge is a clone of the CL gauge implementation; clone runtime codehash `0xb03fb822ffeb7154c5d94f0206d76b417f4f97b2b0a744e07e289cfb5fd0c639`. Pin with `clone_of(…)`.
- Voting-rewards managers (one per gauge) are full contracts with per-instance immutables, so their codehashes differ; pin with `attested_by(factory_registry.gaugeToRewards(gauge))`, which equals `gauge.votingRewardsManager()` for all 11 gauges sampled.
- Every B20 token's code is the single byte `0xef` (codehash `0x309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3`); pin with `precompile("b20")`.
- Live parameters at the pin block: `allocationCooldown() = 169200` (47 h), `maxGauges() = 20`, `chainStatus() = 1` (Active), sAERO `VERSION() = 3.0.0`, Voter `CHAIN0() = 0`.

### A.3 Safe v1.4.1 on Base

Source: `safe-global/safe-deployments@7dcfd957ff44e627d7355b398ecde82b73b10a3f`, canonical deployment; all codehashes equal the recorded `codeHash`.

| Manifest role | Address | Runtime codehash | Proxy kind |
|---|---|---|---|
| SafeL2 singleton (Base) | `0x29fcB43b46531BcA003ddC8FCB67FFE91900C762` | `0xb1f926978a0f44a2c0ec8fe822418ae969bd8c3f18d61e5103100339894f81ff` | None |
| SafeProxyFactory | `0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67` | `0x50c3cdc4074750a7a974204a716c999edd37482f907608d960b2b025ee0b3317` | None |
| MultiSendCallOnly | `0x9641d764fc13c8B624c04430C7356C1C7C8102e2` | `0xecd5bd14a08c5d2122379900b2f272bdf107a7e92423c10dd5fe3254386c9939` | None |
| CompatibilityFallbackHandler | `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99` | `0x7c6007a5d711cea8dfd5d91f5940ec29c7f200fe511eb1fc1397b367af3c42f9` | None |
| SimulateTxAccessor | `0x3d4BA2E0884aa488718476ca2FB8Efc291A46199` | `0x91f82615581fc73b190b83d72e883608b25e392f72322035df1b13d51766cf8d` | None |

### A.4 Deterministic deployer

Same address and codehash on Ethereum (read at Ethereum block 26526922) and present in anvil's default genesis.

| Manifest role | Address | Runtime codehash | Proxy kind |
|---|---|---|---|
| Deterministic deployment proxy (guard CREATE2 factory) | `0x4e59b44847b379578588920cA78FbF26c0B4956C` | `0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989` | None |

### A.5 Makina on Base

Source: `MakinaHQ/docs@7f4e7a4cf343afe671773684e623e8d8e1bec910` (`src/pages/strategies/deployments.mdx`, Base hub), wiring cross-checked on-chain (`machine.depositor()`, `shareToken()`, `accountingToken()`, `depositor.machine()`: 7/7 each). Per role, all seven instances share one proxy codehash:

| Role | Proxy kind | Proxy codehash | Beacon | Implementation (codehash) |
|---|---|---|---|---|
| machine | Eip1967Beacon | `0x688d084a1103f15f79a9890d794b0a89d61129d748d4b521a08dca89c5eea64e` | `0x27637175E624938ADbA174c1d88F10B880938382` (`0x0a4e17063d34c795845c8c225c925456f9d860dee9bdaba87ab93d3f358dbd79`) | `0x9117Aaf6759d5bc160553c9887E826Bd8fc5dEAe` (`0x0ac31728b02f7991c3483a04fe0f9a7741385c35fa120ff4455568f20de409f5`) |
| depositor | Eip1967Beacon | `0xd3df712f74f7fee1d33e2164f8583a4aa63cef464fe36f85914b1cf9eb614f98` | `0x8843B9eA936744Bc4c7A22636897e07CFFF1e722` (`0x8805016280895ab34b71affd9e47a447e21fec2f0d956eb81bc07bc42531e581`) | `0x5e993bA959086259747b63421cDC9fc04f9Faa3e` (`0x2aea25de1a71ba302b5d1e8e5af11da55f3e717c91415ecc93c37b7fa0c298c8`) |
| redeemer | Eip1967Beacon | `0x868e3b92571002be2020dc8dcfcb28e4d349a9d8d8d3ccf394eb41b933012017` | `0xAeEC616DEBF8Dc09F00238BE00dD6e8788Aa450E` (`0x8805016280895ab34b71affd9e47a447e21fec2f0d956eb81bc07bc42531e581`) | `0xfEB4E0d8c0cB2366f09A52E89376d1B18aB6CB26` (`0xd1d772c62d228d4c7b1dd960f65a1d676f9a74d867944b04bee166df5f0e8e35`) |
| share token | None | `0x51dd6eef9060913ff6fa9987cdab7bdf1c2ffb4ffd0b1262524bc0bec8905c86` | - | - |

| Vault (object name) | Machine | Depositor | Redeemer | Share token | Accounting token (B20) |
|---|---|---|---|---|---|
| `yaaplc` | `0x2ad7de46614FefEE6702b626dACa480538132510` | `0x26Bdb065602dA3525B3a98B2c598650b97C8AB60` | `0x2A996c09fc5cd48e0688a234F41177875e0b6C51` | `0x91Faa9a75aED4CcF3e96f84C50BB9C2A5f3E6d1d` | `0xb200000000000000000000C2e324d24d7eEcd1fb` |
| `yamznc` | `0x55f1B3CB53d2bfbC67F7cb01D3D84d240Af7c2c4` | `0xD91E7e63DCA7899c72646a6d0FB145C167cdd18B` | `0x21d6569a214646c3267d089D806d570f2168Eb50` | `0x2864E4da1e818aAE5982C2D9B7634e459c4e2E86` | `0xb200000000000000000000d9192b6B456483C2E8` |
| `ygooglc` | `0x82FC5772a6fd76D308444963359c796954Ff3651` | `0x26B50023Bd7e3618020a18bC7F9C6d2A777418AD` | `0x2c42830Da2eF0c240CE599381d5D5483aE1327A6` | `0x4fAce8A423fc7C99E10c0dfe92fBd9633aA863fD` | `0xb2000000000000000000002D0BA3164cc74f58B7` |
| `ymetac` | `0xc4aD7A9146bFEC1E0ce71345199172CA8824A220` | `0x06cC7569b7708D3557B9af9A5E752Decb1AE7bf0` | `0xac2c363D5bbD9B3C00a3aF013Db89aa1C8322F8C` | `0x34Ee32b53E8F167240a16b771B54F4D96d454ACD` | `0xb2000000000000000000008bC8786B856E61707C` |
| `ymsftc` | `0x073d562A17815e0266be74CAF15FbBD9D0f9B9a1` | `0xD72DB733a9D4b90Cf71060a45C2b87aB61400B04` | `0xe547f9F14af41f25C2Cb705404ADCE1a8061f3Ba` | `0xAA27E79974EFa53276A866697FFF626f1cd0C7B4` | `0xB200000000000000000000Ab99cFa739E253872B` |
| `ynvdac` | `0x473aD980F67487C03A8cf2A50C2a501C488bF9a3` | `0xC35dc5e4a2BeF3295E8C7d7b62Be12306000a3f8` | `0x4026E6fBaB698F338046ef86007aE5936aDDa1a7` | `0xB862067aa005bE1530cB0CEDFdF33658f9Bb1E01` | `0xb20000000000000000000078ee7ce2fE4908108C` |
| `ytslac` | `0x584BEC800e3C0AE5B12FC329C9bCb30fD424f758` | `0x5611666e40798cf7046Adf01D7A60F89299Aaf57` | `0x3F5666d4d73A4d300bf85aA52c51Aa2243511E0B` | `0x0dE17a4Ec93e389A501925139E5FeEF30BE3d368` | `0xb2000000000000000000001e800a7f5189430cD0` |

Sanctions oracle (read from every depositor): `0x3A91A31cB3dC49b4db9Ce721F50a9D076c8D739B`, non-proxy, codehash `0x7f071e09da8c4dd74a602df8a02b94c1f79b4e8a16c23b87d64326dcde3aa79a`; only `isSanctioned(address)` is used. Deposit gates at the pin block: whitelist off, sanctions check on, share cap unlimited, recovery mode off; redeemer `finalizationDelay() = 259200`, `minRedeemAmount() = 10^16`.

### A.6 Guard

Computed by the guard task (§11.5) after pinning solc: init-code keccak, CREATE2 address through `0x4e59b44847b379578588920cA78FbF26c0B4956C` with salt `keccak256("hpm.HpmPostConditionGuard.v1")`, runtime codehash. Manifest entries `hpm_post_condition_guard_v1_base` and `hpm_post_condition_guard_v1_eth`, `status = "predicted"` until deployed.

### A.7 Named Aero pools (revision 5, DD-49)

The pools example 04 allocates to, published by the `aero` provider as `object "pool"` (§9.3) unless the fallback below applies to a row. All eleven answered `observe` in the DS-0 TWAP reads (§14), so each is expected to be a CL pool carrying the CL clone codehash of A.2 with `cl_pool_impl` as its implementation. Task 10.3 checks that live at the pin for every row published by name, against the row's own implementation (`cl_pool_impl` unless the row names another under the fallback; revision 5.2, P2-4), and only TWAP-checks a row marked *raw address* (revision 5.1 review); task 52.1 checks each name against the pool's reads (§9.3) and pins each row at block 64 184 800 as `aero_pool_<name>_base` (`proxy_kind = "Eip1167Clone"`). **Fallback:** PR-52 publishes a row that is not a CL clone only with a pin for the implementation it actually clones (that implementation's own manifest entry added, and the row naming it after its object); otherwise PR-53 gives that pool by raw address in example 04, and the row stays in this table with its object name replaced by *raw address*. *(Revision 5.1, P2-4.)* The table is therefore always the full list of pools example 04 allocates to, which task 10.3 TWAP-checks whether or not a pool is published by name.

| Object | Pair | Address |
|---|---|---|
| `aero.pool.usdc_nvdac` | USDC / NVDAc | `0xF668e21993f0ACd7ab00BB1cFbAeD0df28A3C8EC` |
| `aero.pool.usdc_spcxc` | USDC / SPCXc | `0x880dB7Dda4407D99508574E680d067D1164B3cFE` |
| `aero.pool.usdc_metac` | USDC / METAc | `0xd072410fa13D242e1d53721Bcf7AF02e3455DC96` |
| `aero.pool.usdc_googlc` | USDC / GOOGLc | `0x16c70F04C3080a127486Cdf5a4C33c066bBF47C3` |
| `aero.pool.usdc_sndkc` | USDC / SNDKc | `0x2836e062a3fe75943a7F4A552E2365b98E414E75` |
| `aero.pool.usdc_antc` | USDC / ANTc | `0x599C4225FE90214795a0be228D20d7680f8CED15` |
| `aero.pool.usdc_usdt` | USDC / USDT | `0xD448990883e3Bf9cDD8ebCA368A3ECF9D629aAf7` |
| `aero.pool.aero_usdc` | AERO / USDC | `0x422dF9aa896e883c9CDcBad309C0785b7364A1cF` |
| `aero.pool.aero_cbbtc` | AERO / cbBTC | `0xe6A7317DF4A9a7540663B99A07d1e019CAa8Afa4` |
| `aero.pool.usdc_muc` | USDC / MUc | `0x41e21950362B1014bC629252ecFFF8fcA5F1646C` |
| `aero.pool.cbeth_cbbtc` | cbETH / cbBTC | `0x5e3C5083F27654FaC92126CB3fBD8773306cD90D` |

---

## Rejected critiques

Revision 2 verified every point of the five DS-0 reviews (architecture, security, feasibility, testability, delivery) against the source; every point not listed here was accepted and is folded into this document, tasks.md, the specs and the ADRs. Each line names the review, the point and the reason it was rejected or replaced by a different fix.

- **Architecture B1, simpler alternative (two rounds on a Safe too):** rejected; plan §3.5 rule 2 and the DS-4 and DS-4b exits require one guarded batch on a Safe, so DD-32 supplies the missing data model instead.
- **Architecture M3, "make the quote a provider recipe read":** replaced by a simpler fix; the expected output of a swap round is its simulated output (§5.5), so no quoter is called at all.
- **Architecture M6, "fork mode only from a test-only builder flag, never from config":** rejected in form; scenario proofs run the real `hpm` binary, which a builder flag cannot reach, so DD-35 uses a config key that is accepted only after checking loopback, `web3_clientVersion` and the chain id.
- **Architecture M7, alternative "declare calldata exactness as the Safe's spend bound":** rejected in favour of the transient snapshot (DD-19), because the guard is rebuilt and redeployed in this change anyway.
- **Architecture m5, ".openspec.yaml is missing":** no change to these files; task 1.3 already owns creating it as part of the scaffold.
- **Security M4, "propose a nonce burn automatically":** narrowed; `hpm` records the abort and prints the `--reject-safe-nonce` command, because a rejection needs owner signatures and must not be sent unasked.
- **Security m2, "a chain-rules time-to-live":** rejected; a wall-clock limit refuses working setups at an arbitrary date, while the daily upgrade watch, the predeploy codehash pins and the B20 canary detect the real failure at the block where it happens (§5.9).
- **Feasibility 2 and delivery B1, alternative "extend `protocols pin` to examples, docs and fixtures":** rejected in favour of new provider files (DD-33), which change no v1 pin at all.
- **Feasibility 3, alternative "pin solc but keep CBOR metadata so the codehash stays":** rejected; DD-19 changes the guard's code anyway, so the six copies are merged into one constant instead.
- **Testability m7, "a `Derived<U256>` provenance wrapper on every amount":** rejected in form; a wrapper type would spread through every arithmetic site, so `FlowSpec.source: AmountSource` plus a structural proptest checks INV-DS-02 at the intent boundary.
- **Delivery M2, "split PR-10 into 10a and 10b and move 26.4 into its own PR":** replaced by an equivalent change without renumbering; PR-10 now requires only PR-05 (addresses from `pins.rs` rows) and task 26.4 moves to PR-40 as task 40.5, so neither PR-26 nor PR-31 waits on revm 43, the guard or the manifest chain.
- **Delivery M3, "add an errata task 1.8 to PR-01":** superseded; the PROGRAM §8 refinements are folded into this revision, and task 1.8 records that as done.
- **Delivery minor 9, "split PR-01 (about 6,500 lines)":** rejected; the change folder, ADRs and spec amendments are one document set reviewed together, and the 3,000-line budget is a code budget, so PR-01 is marked budget-exempt instead.

**Revision 4 (Wave 0 notes): points not folded.** Each was checked against the code; the reason follows.

- **PR-05 D19, "pin the per-platform `anvil` digest instead of trusting `SHA256SUMS`":** rejected for this change; identity is established at install time (pinned archive SHA-256 and build attestation), `SHA256SUMS` then guards consistency, and per-platform digests need binaries for platforms no lane runs.
- **PR-05 M3, PR-12 and PR-35 size overruns (about 4.6k, 3.4k and 4.1k changed lines):** accepted by the orchestrator; each PR states the overrun in its description instead of splitting.
- **PR-02 S5, "scan every five-digit number for HO-02's stake ids":** rejected; 126 tracked files hold 622 distinct five-digit numbers, and the only fix for a coincidental hit would be to change an unrelated number. Stake ids stay review-only.
- **PR-03 #10, "drive the in-process B20 test through `simulate_bundle`":** rejected; the pipeline reports gas per bundle only, and the test pins per-step gas (`createB20` 252,941, `transfer` 54,758) from the de-risk probe. `b20_read_parity` covers the bundle path.
- **PR-03 D15, "compare Base's L1 upgrade signal in the watch":** not taken; it needs an Ethereum RPC in CI, an owner decision (§5.9).
- **PR-08 #14 and PR-35 D15/D16 (one 256-bit comparator family, a `budget.rs` module, index-based Stage-3 shapes):** deferred cleanups of v1 code with no owning task in this change; behaviour is correct as built.
- **PR-12, "make `MandateV2.outflow_caps` a set":** rejected; hashing the caps sorted meets the requirement, and a set needs an `Ord` that differs from the hash order.
- **PR-09 R3, "move the ledger enums out of `error.rs`":** rejected; a module cycle inside one crate is harmless, and the move would churn files PR-46 and PR-55 edit.

**Revision 5 (review of the amendment): points not folded.** Listed with their reasons as rows R5-R1 to R5-R7 at the end of the §1.5 table: re-keying earmarks on a switch of form, an optional `trigger`, `policy.compound.<label>` references, token fields on pool objects and a per-plan factory check, 52.1 reading every pool (moved to task 10.3), a mandate span on `E5032`, and checking destination protocols against the mandate.

**Revision 5.1 (review of PR #17): points not taken.** Listed with their reasons as rows R5.1-R1 to R5.1-R4 of §1.5: a mandate per policy, pair matching for `by_origin`, native caps from traces or balance history, and the reverse pin dependency. From the reviews of the amendment, rows R5.1-R5 to R5.1-R8: the lifecycle-row harvest rule, surplus from a balance delta, a stated nonce dependency instead of the gate's cap check, and private `CompiledStrategy` fields.

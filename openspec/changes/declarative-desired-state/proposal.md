# Proposal: declarative desired-state engine (schema 2.0.0)

> **Change:** `declarative-desired-state` · **Date:** 2026-11-30 · **Phases in scope:** DS-0, DS-1, DS-2a, DS-3, DS-4, DS-4b
> **Program source:** [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) · **Design:** [design.md](design.md) (normative; it wins where it and the plan disagree) · **Capabilities:** [openspec/specs/INDEX.md](../../specs/INDEX.md)
> **Targets:** `examples/01-aave-v3-lending.hcl` (rewritten in DS-1), `examples/02-aerodrome-cl-autocompound.hcl` (rewritten in DS-4), `examples/desired-state/04-saero-revenue-split.hcl` (second north star, DS-4b).

## Why

Strategies in `hpm` are imperative. A `position` block cannot state an end state, 31 of 34 provider modules contain no `call`, `read` blocks never run, live values arrive through `--var`, and only `call` lowers to bytes, so none of the shipped examples can execute (plan §2 lists the seven findings with file and line evidence). The user ends up writing `claim`, `swap` and `update` by hand because nothing below the strategy can derive them.

Three things make the change due now:

- Aerodrome merged into aero.xyz on 2026-10-21. The pre-merger gauge behind example 02 no longer pays, and the repo pins only pre-merger contracts.
- Base activated its Denim upgrade on 2026-11-05. `hpm-sim` does not know it, so every Base block since then is simulated under older rules without any error.
- The owner asked for a second north star: three staked-AERO (sAERO) positions whose revenue goes 80 % back into the stake and 20 % across seven Makina tokenized-stock vaults, chosen by where the revenue came from.

The outcome: a strategy states only what should exist. `hpm plan` observes the chain, diffs it against the file and proposes concrete, simulated transactions. `hpm apply` executes them, and a second `hpm plan` reports no changes.

## What Changes

**Language and providers**
- **BREAKING** A schema `2.0.0` strategy declares end state only. Action verbs, `call`, `use`, `template`, `input`, `var`, `output`, `contract`, `read`, `discovery`, `portfolio` and `protocol` blocks are compile errors; so are `workspace.owner`, `workspace.default_backend`, `async_strategy` and `allow_raw_calldata`. Schema `1.x` files keep compiling and planning on the old path until DS-6.
- New strategy blocks: `account` (EOA or Safe), `recipient`, `policy "compound"` with `trigger` and `distribute` legs; `position` gains `type`, resource attributes, `initial`, `for_each` and a nested `compound` block that attaches a shared policy by reference or declares one inline (design revision 5); `risk_mandate` (exactly one per strategy, design revision 5.1) gains `recipients`, `outflow_cap` (one per recipient and ERC-20 asset; native payouts reserved), `max_price_deviation_bps` and `twap_window_secs`.
- Providers are new `provider.hcl` files next to the v1 `protocol.hcl` modules, which stay byte-identical so no schema 1.x pin changes. They hold `interface`, `deployment`, `object`, `resource` and `venue` blocks. A resource declares its schema, how to observe it at one pinned block, how to discover and import existing instances, and a closed set of typed transitions (`create`, `increase`, `decrease`, `update "<attr>"`, `harvest`, `destroy`) with flows, bounds, preconditions, time gates, a committed reversibility, receipt rules and read-backs. Venues declare their pool kinds, TWAP reads and fee caps, so core Rust names no protocol.
- **BREAKING** (DS-4) The HCL builtins `compound_apy_bps`, `optimal_compound_cadence` and `plan_compound_sweep` are deleted; example 03 stops using them and stays on schema `1.x` until DS-6.

**Engine**
- A new plan pipeline: pin one block per chain, observe, compute inventory, diff, evaluate policies, resolve transitions, generate intents, net, route, optimise, bind, lower, simulate, propose; then apply one executable at a time and record the outcome.
- Accounts are modelled as holder, operator and submitter layers (EOA and Safe in this change). On the schema `2.0.0` path they replace `ExecutionTarget`; standalone Weiroll and Multicall3 stop being execution targets there.
- Every mandatory bound of every step gets a recorded inclusion-time enforcement mode, or the step is refused. `HpmPostConditionGuard` opens every atomic batch with a transient balance snapshot and closes it with its checks; a plain EOA relies on native arguments and checks, and simulation-only enforcement on an EOA is limited to fixed-rate yields, non-token receipts checked by a `verify` read-back, code identity and deadline-less steps that are cancelled at expiry. EIP-7702-delegated accounts are refused unless the delegate is pinned.
- Approval commits an intent id and one executable id per transaction; `apply` recomputes both from the artefact and the strategy file, a script must pass the full approval digest, and each executable passes a fresh simulation of the same bytes before it is signed.
- A durable `state.redb` (bindings, pending records, earmarked proceeds, apply runs) lets `apply` resume after a crash and converge across reorgs; bound positions are discovered on chain before any create, so a lost store cannot mint a second position.
- Compounding becomes a policy on observed state with a threshold rule, and its proceeds are split by `distribute` legs: back to the source, to positions or position sets (equal, explicit or by origin), to a mandate-listed recipient, or held.
- `hpm-sim` moves to revm `43.0.3` with Base commit `990694f` and simulates Denim-era blocks, including B20 precompile tokens, in-process.

**Providers, contracts and pins**
- New `protocols/aero/provider.hcl` (aero.xyz, post-merger) with the `cl_position` and `stake` resources, the `metarouter` venue and named pool objects (`aero.pool.<name>`) for stake allocations; a pool it does not publish can still be given by address. New provider files for `aave_v3` (`supply`), `erc4626` (`vault_position`), `makina` (`machine_position` over seven Base Machines), `uniswap_v3` and `weth` venues; the v1 modules of the same protocols are unchanged.
- `contracts/manifest.toml` gains the aero.xyz contracts, Safe v1.4.1 and the deterministic deployment proxy, all read at Base block 64,184,800, the named Aero pools as EIP-1167 clones of the CL pool implementation (DS-4b), plus a predicted CREATE2 entry for the guard on Base and Ethereum. New ABIs are interface ABIs only.
- The guard is rebuilt reproducibly (solc 0.8.39, no metadata) with one addition, a transient-storage balance snapshot that makes a Safe batch's balance bounds relative to its own start; its codehash changes once and the workspace keeps one copy of its bytecode. No new check kind and no other contract is added (D1).

**Surfaces**
- **BREAKING** (DS-1) `hpm diff` is removed; `hpm apply`, `hpm import` and `hpm state` are added. `hpm execute` and `hpm simulate` keep serving schema `1.x` files only and refuse schema `2.0.0`; `execute` is removed with the schema `1.x` path in DS-6. `hpm status` stays.
- **BREAKING** (DS-3) `--swap-in`, `--swap-out`, `--swap-amount`, `--compare-1inch`, `--one-inch-url` and `--one-inch-api-key-file` are removed.
- **BREAKING** (DS-1) `POST /v1/diff` is removed. `/v1/compile`, `/v1/plan` and `/v1/simulate` answer `422 schema_v2_unsupported` for schema `2.0.0` sources until DS-6.
- Fork proofs run Base forks on the pinned `base-anvil` v1.5.1, fund fresh keys with signed transactions only, check parity by re-executing each mined transaction, and may advance the local clock under the D7 rule (protocol time gates, approval deadlines, and policy thresholds for per-second emissions).

## Capabilities

### New Capabilities

None. Every requirement lands in a domain already listed in [openspec/specs/INDEX.md](../../specs/INDEX.md).

### Modified Capabilities

| Capability (INDEX) | Phase 1 spec amended in DS-0 | What this change specifies | Delta |
|---|---|---|---|
| `hcl-language` | SPEC-01 (§2, §6, §8.3); SPEC-12 §2 grammar | Schema dispatch, the end-state strategy grammar (INV-DS-01), accounts, recipients, `position` v2 with `for_each` and weight maps, the compound policy and `distribute` grammar, provider modules and recipe typing, new diagnostics. MODIFIED `HCL-002`. | [specs/hcl-language/spec.md](specs/hcl-language/spec.md) |
| `flow-graph-execution` | SPEC-02 (§1.1, §3, FC-10 scope); SPEC-12 §1, §3 | Pinned observation, inventory, typed diff and lifecycle, rounds, intents and netting, account layers, the enforcement matrix, EOA and Safe execution, approval and gates, the state lifecycle, policy evaluation and revenue distribution. INV-DS-02 to INV-DS-11. | [specs/flow-graph-execution/spec.md](specs/flow-graph-execution/spec.md) |
| `revm-fork-verification` | SPEC-03 (§1, §4, §5) | revm 43 with Base Denim (D4 superseded), sequence, signed-bytes and Safe-batch simulation, proceeds projection, `base-anvil` fork proofs, clock control (D7), the state-cheat ban, phase-exit proofs. MODIFIED `SIM-002`. | [specs/revm-fork-verification/spec.md](specs/revm-fork-verification/spec.md) |
| `position-accounting` | SPEC-04; SPEC-12 §5.1 | Claimed income in PnL conservation, distributions versus internal transfers, classification from state records, basis carried into reinvested positions. | [specs/position-accounting/spec.md](specs/position-accounting/spec.md) |
| `protocols-contracts` | SPEC-05 (§1, §3, §4.2, §4.9) | The provider resource contract, code pins, ADR-025 and ADR-017 boundaries, aero.xyz and Safe pins, the deterministic guard deployment, and the `aave_v3.supply`, `erc4626.vault_position`, `aero.cl_position`, `aero.stake` and `makina.machine_position` resources with their venues. | [specs/protocols-contracts/spec.md](specs/protocols-contracts/spec.md) |
| `convex-routing-indexing` | SPEC-06 (§5.1, §5.5, §4) | Flow-only netting, snapshots at the observation block, venue eligibility, single-family paths, exact-out deficits, unroutable carry-over, price floors, fail-closed hydration, provider venue seeds, import candidate discovery. | [specs/convex-routing-indexing/spec.md](specs/convex-routing-indexing/spec.md) |
| `erpc-data-layer` | SPEC-08 (§3) | Block-context-checked pinned batches, lagged observation tip and retries, canonical receipts, no Safe Transaction Service, no clock or cheat RPC through eRPC. | [specs/erpc-data-layer/spec.md](specs/erpc-data-layer/spec.md) |
| `cli-api` | SPEC-09 (§1.1, §3, §4.3) | `plan`, `apply`, `import`, `state`; plan rendering and exit codes; signing and Safe flows; acceptance of irreversible effects and new recipients; local-fork mode; NDJSON events; removed flags; API refusal of schema `2.0.0`. MODIFIED `INV-CLI-07` and `hpm execute` (schema 1.x only), REMOVED `hpm diff`. | [specs/cli-api/spec.md](specs/cli-api/spec.md) |

Not touched: `cross-chain-bridging` (SPEC-07; bridge recipes are DS-6), `ui-ux-design-system` (SPEC-10; the web review desk is DS-6) and `ux-validation-framework` (SPEC-11).

**Baselines.** `openspec/specs/` holds only `INDEX.md`; no capability has a seeded `spec.md`. Each delta therefore opens with `## Purpose` and carries new behaviour as ADDED requirements. Where this change alters or retires a Phase 1 requirement, the delta adds a MODIFIED or REMOVED block titled with the Phase 1 heading verbatim (`HCL-002 …`, `SIM-002 …`, `INV-CLI-05 …` to `INV-CLI-08 …`, and the two SPEC-09 command headings: `hpm execute` MODIFIED, `hpm diff` REMOVED). `openspec validate --strict` accepts them, but `openspec archive` refuses MODIFIED and REMOVED against a missing baseline. Before this change is archived (planned at DS-6), the affected baselines must be seeded from `docs/specs/` as of `6002a32`, the pre-change Phase 1 text (DS-0 amends `docs/specs/` itself, so the amended files already contain this change), keeping those headings.

**SPEC-12 (`versioned-policy`) gets no delta of its own.** DS-0 adds its missing INDEX row; its grammar lands in `hcl-language`, its evaluation and distribution in `flow-graph-execution`, and its ledger fix in `position-accounting`. The new SPEC-13 (enforcement table, approval protocol, state lifecycle) is likewise carried by the `flow-graph-execution` and `cli-api` deltas. The parts of SPEC-12 outside this change (the Pass 0.5 piggyback, Weiroll and Multicall3 Wave-0 lowering, guard v2 checks, `watch`, `daemon`, `export-policy`, the `rebalance`, `clmm_range` and `health_guard` policy kinds, trigger modes other than `threshold_optimal`) are neither specified nor removed here; the DS-0 amendment of SPEC-12 marks them deferred.

**Invariants added** (plan §7):

| Id | Statement | Specified in |
|---|---|---|
| INV-DS-01 | A strategy contains no action verb and no `call`. | `hcl-language` |
| INV-DS-02 | Every amount in a plan derives from a declared attribute or a pinned-block read. | `flow-graph-execution` |
| INV-DS-03 | Observations and the pool snapshot for one chain share a block hash, and the approval commits to it. | `flow-graph-execution`, `convex-routing-indexing`, `erpc-data-layer` |
| INV-DS-04 | Plan after apply is empty within the declared tolerances. | `flow-graph-execution` |
| INV-DS-05 | A step spends only reserved inventory and on-chain-enforced credits. | `flow-graph-execution` |
| INV-DS-06 | Every mandatory bound has a recorded inclusion-time enforcement mode, or the step is refused. Every atomic batch ends with the guard. | `flow-graph-execution` |
| INV-DS-07 | A non-atomic sequence satisfies the mandate at every prefix of `hpm`'s own steps, against the history observed at each gate, and advances one receipt at a time. | `flow-graph-execution`, `revm-fork-verification` |
| INV-DS-08 | Destroy touches only managed resources; a fungible resource is managed as a whole balance. | `flow-graph-execution` |
| INV-DS-09 | No create is broadcast before its pending record is durable. | `flow-graph-execution` |
| INV-DS-10 | Diff is pure: equal plan inputs (desired, provider and mandate digests, observed state, pool snapshot, records, cost model, projected proceeds, and the pinned block's timestamp as the only clock) give an equal intent id. | `flow-graph-execution` |
| INV-DS-11 | A change to approved bytes or intent requires a fresh approval. | `flow-graph-execution`, `cli-api` |

## Impact

**Crates.**
- `hpm-domain`: account layers, resource addresses, intent, executable and policy ids, `MandateV2`, the new diagnostic codes (append-only).
- `hpm-execution-ir`: the new `model` module (desired, observed, transitions, enforcement, intents, inventory, records, receipt rules, executables, approval); holder capabilities; the shared guard ABI.
- `hpm-hcl`: the v2 compiler, provider modules, ABI shapes, the recipe IR and evaluator, sans-IO observation, resolution and binding sessions; DS-4 deletes the three compound builtins.
- `hpm-kernel`: Kernel D policy math, `evaluate_gate_freshness` in Kernel C, archetype week math.
- `hpm-runtime`: observation executor, reference prices, inventory, `state.redb`, receipts, pool view and routing bridge, plan and apply orchestration, import.
- `hpm-flow`: typed diff, policy evaluation and distribution, intents and arena, credit-aware netting, the residual pass, round plans.
- `hpm-routing`, `hpm-indexer`, `hpm-pool-state`: `route_v2`, flow-only netting, exact-out solving, fail-closed hydration, fee caps (archive format bump).
- `hpm-lowering`: enforcement assignment, EOA and Safe lowering, swap batches, executable ids; today's path moves to `legacy/`.
- `hpm-sim`: the revm 43 stack bump, sequence, signed and Safe-batch simulation, proceeds projection, native-precompile code identity.
- `hpm-exec`: per-executable gates and submission, Safe signature sets and leases, encrypted keystores for fresh keys.
- `hpm-rpc`: block-context-checked multicalls and canonical receipts.
- `hpm-accounting`: claimed income, distributions and internal transfers.
- `hpm-registry`: new archetypes and proxy kinds, deployment metadata, predicted entries.
- `hpm-fork-proofs`: node selection, pins, funding, the clock module, the scenario driver and per-phase proofs.
- `hpm-api`: the diff endpoint is deleted and schema `2.0.0` sources are refused.
- `bins/hpm-cli`: `plan` v2, `apply`, `import`, `state`; `diff` deleted (DS-1); `execute` and `simulate` refuse schema 2.0.0 and serve schema 1.x until DS-6 (DD-34).
- `xtask`: `protocols pin`, extended `verify-contracts` and `verify-protocols`, a check that the Base rev matches `base-anvil`, docs generation.

**Manifests, modules and ABIs.** `contracts/manifest.{toml,json}`, `protocols/manifest.toml` (new `kind = "provider"` entries), `contracts/abis/{aero,aero-cl,safe,hpm,makina}/`, `contracts/foundry.toml`, and new provider files `protocols/{aero,aave_v3,makina,uniswap_v3,weth}/provider.hcl` and `protocols/archetypes/erc4626/provider.hcl`. The schema `1.x` `protocol.hcl` modules stay byte-identical until DS-6 (DD-33), so no v1 pin changes.

**Dependencies.** `revm =43.0.3`, `revm-inspectors =0.43.0`, `alloy-evm =0.39.0`, `base-common-evm` and `base-common-chains` at `990694f` (MIT); `redb`, `serde_json` and alloy ABI crates in `hpm-runtime`. External tool: `base-anvil` v1.5.1 (Apache-2.0), installed by `scripts/base-anvil/install.sh`, never vendored.

**CI and policy tooling.** A new fork-proof workflow; opengrep rules extended to state cheats, clock RPCs and `scripts/**`; the duplicate-EVM-crate gate forces the stack bump to land atomically.

**UI views.** None in this change. `apps/web` keeps reading schema `1.0.0` DTOs and fixtures until DS-6; generated CLI docs and the OpenAPI copy are regenerated when commands and the diff endpoint go away.

**On-chain.** The owner deploys the guard on Base and Ethereum from any wallet by sending the CREATE2 payload to the deterministic deployment proxy; `hpm` holds no deploy key. Until then, Safe plans fail closed.

### Guards that apply

| Guard (`openspec/config.yaml`, `AGENTS.md` §1) | How this change honours it |
|---|---|
| Zero first-party `dyn` and `unsafe`; no `unwrap`, `expect`, `panic!` or `as` outside tests; no floats in money math | Closed enums for every model type, account layer, enforcement mode and recipe node; typed errors with diagnostic codes; checked `U256` arithmetic in recipes and the kernel; no float anywhere (`E0104`). |
| Signer custody (`INV-CLI-06`) | Signing stays in `hpm-exec`; the CLI accepts keystores and exported signatures only, never key flags; fork-proof keys come from encrypted keystores; the guard is deployed by the owner, not by `hpm`. |
| RPC-only data plane (`ADR-001`, `INV-CLI-04`) | All reads go through `hpm-rpc` and eRPC; Safe state and signatures never come from the Safe Transaction Service; reference prices come only from TWAP reads that provider venues declare (DD-20), and the lending-oracle path stays schema-1.x only; the 1inch comparison leaves `hpm plan`. |
| No impersonation (`ADR-003`, amended by D7) | Fresh keys funded by signed transactions; the clock advances only by `evm_increaseTime` then `evm_mine`, tied to a named gate (protocol time gate, approval deadline, or policy threshold for per-second emissions) with before-and-after evidence; genesis account #0 is the only funding source; balance, storage, code and nonce cheats stay forbidden and the scanners are extended. |
| General analytics, no held-out addresses (`ADR-010`, D6) | HO-02 is added only to example 04 (13 governance files on `main` already name it and are allowlisted); fork proofs read its holder and stake ids from that file's markers at run time and CI masks them; nothing in `crates/`, `bins/` or the public docs names it. |
| Public docs isolation | This change folder and example 04 stay out of `apps/docs/`. |
| Core without protocol names (`ADR-025`) | Protocol facts live in provider modules, the manifest and ABIs; price sources, fee caps and pool kinds are declared by provider venues and handled as data; new core code never matches on protocol names or selectors, checked by a substring scan (not word-bounded); standards (ERC-20/721/4626, EIP-1167/1967/7702, Multicall3, Safe, B20) are not protocols; existing protocol-named code is not extended. |
| Licence firewall (`ADR-017`) | Interface ABIs only for aero.xyz (GPL-3 parts, restricted-use router: ABI and command ids only), Safe (LGPL-3.0) and Makina (BUSL-1.1); `base-anvil` stays an external pinned binary. |
| Execution contract invariant | Bytes are lowered before simulation and approval; `apply` recomputes every id from the artefact and the strategy file; `hpm-exec` signs only behind an authorisation built from the approved executable id and a gate certificate for the same bytes. |
| No backwards-compatibility shims | Schema `2.0.0` has no compatibility mode. The schema `1.x` path is the existing code, kept unchanged until the DS-6 cut-over removes it. |
| Formal verification | Kernel D ships as Kernels A to C do: production code, Creusot mirror with Pearlite contracts, the parity check and Z3 verification conditions. |

### Decisions

- **In force:** D1 (guard only, no glue contracts), D2 (CLI `plan`, `apply`, `import`, `state`; `diff` is removed in DS-1, and `execute` keeps serving schema `1.x` files until the DS-6 cut-over removes it, DD-34), D3 (distribution by origin), D4 (decided, premise corrected: `hpm-sim` already links Base's precompiles and executes B20 calls, but its pinned Base commit lacks the Denim schedule; the bump to revm `43.0.3` and Base `990694f` fixes that, B20 steps are certified in-process, and no step is certified by RPC-side simulation), D5 (aero.xyz), D6 (HO-02 in example 04 only), D7 (fork proofs may advance the local clock, forward only and tied to a named gate; ADR-003 Amendment 1).
- **Confirmed by the owner on 2026-11-30** (owner action O1; design §1.2; the specs are written with them): the D3 rule, first an assumption, that unmatched revenue is spread `pro_rata`, weighted by the base-currency value of the matched revenue each destination receives, and carried when a price is missing (DD-09); the executable id excludes fees and gas, with ceilings in the approval (DD-05); the threshold rule `accrued² ≥ cost·(2·principal + cost)` replaces the APR optimiser, changing SPEC-12 and ADR-027 (DD-08); five `state.redb` tables (DD-13); `ExecutionTarget` survives behind the schema `1.x` path until DS-6 (DD-14); `--compare-1inch` leaves with `--swap-*` in DS-3 (DD-15); DS-4 exits on Z3 proofs plus the Creusot parity check, without `cargo creusot prove` (DD-17); Base fork proofs run `anvil --base denim --optimism`, check parity by re-execution and the L1 fee exactly against `GasPriceOracle` (DD-23); a staked CL position is minted in one plan and staked in the next (DD-07). From revision 2: the guard gains a transient balance snapshot (DD-19); `hpm execute` serves schema `1.x` until DS-6 instead of being removed in DS-1 (DD-34); a script must pass the full approval digest and `apply` requires the strategy file (DD-36); EIP-7702-delegated accounts are refused (DD-37); a holder that owns a matching unbound NFT must import it before `hpm` creates one (DD-40); ERC-4626 exits are refused on an EOA and simulation-only enforcement there is narrowed (DD-42); a DS-4 proof may advance the clock across a policy threshold for per-second emissions (ADR-003 C5).
- **Declined by the owner on 2026-11-30:** a CI secret for live fork proofs (owner action O2). Live fork proofs run on agents' machines against `https://mainnet.base.org`; the CI fork job stays and skips with a notice, and the offline proofs run on every pull request (design §11.9).
- **Merge policy (owner, 2026-11-30):** the orchestrator merges each pull request in program order once CI is green and its review is clean.

## Non-goals

- **DS-2b, Makina Caliber as holder.** `kind = "makina"` in an `account` block is rejected (`E1208`). Makina appears here only as a provider the account deposits into.
- **DS-5, debt and nesting.** No borrow, repay or parent and child ordering; an Aave withdrawal while the holder has debt is refused by a precondition.
- **DS-6, cut-over and breadth.** Removing the schema `1.x` path and `ExecutionTarget`, API v2 DTOs, the web review desk, `hpm init` templates, the remaining 31 providers, cross-chain bridge recipes, Morpho and Moonwell, and the example 03 rewrite.
- **Reserved features** (`E1212`): `basis = "accrued"`, trigger modes other than `threshold_optimal`, and policy kinds other than `compound`.
- sAERO allocations on chains other than Base, EIP-5792 wallet batches, Metarouter paths that mix pool families, Makina redemption on a fork, and priced netting of opposing buckets.
- RPC-side or vendor simulation of any step.
- New guard check kinds or any other first-party contract (the guard's balance snapshot is the one addition, DD-19).
- Checking legal eligibility for the Makina vaults; the plan prints the provider's note instead.
- Seeding OpenSpec baselines from `docs/specs/`; that is a governance task before archive.

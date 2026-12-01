# Declarative desired-state positions — implementation plan

> **Change id:** `declarative-desired-state` · **Status:** source appendix (DS-0 split done 2026-11-30; D1 to D7 decided, owner actions O1 confirmed and O2 declined, §9) · **Date:** 2026-11-29, status updated 2026-11-30 · **Target:** schema `2.0.0` / `v2.0.0`, no backwards compatibility
> **Review:** GPT-6.2-sol xhigh read this against the code and raised 19 findings; all are folded in. The staked-AERO and B20 spikes are answered (§4 DS-0); the Aero CL gauge facts are proven by the DS-0 exit proofs (tasks.md PR-10), the Safe facts by `safe_sim_parity` and the DS-2a exit, and the Caliber spike moves to DS-2b.
> **Decided (owner, 2026-11-29):** an execution-time check on-chain is acceptable, a glue contract is not. `HpmPostConditionGuard` stays; there is no executor or router contract.
> This file seeded the OpenSpec change and is kept as its source appendix. DS-0 split it into [proposal.md](proposal.md), [design.md](design.md), [tasks.md](tasks.md) and the spec deltas under `specs/`, as [../README.md](../README.md) requires. **design.md is normative:** where it and this plan disagree, design.md wins, and design §1.3 lists every deviation.

## 1. Outcome

A strategy file states only what should exist. `hpm plan` observes the chain, diffs it against the file and proposes concrete, simulated transactions. `hpm apply` executes them, and a second `hpm plan` reports no changes.

- **Strategy (HCL):** end state only. No actions, no live readings passed in by hand.
- **Provider (HCL module):** what a protocol's resources look like, how to read them and how to change them.
- **Core (Rust):** observe, diff, generate, route, optimise, simulate, propose, execute, record. It contains no protocol names (`ADR-025`).

Positions may be held by an EOA, a Safe or a Makina Caliber. The only first-party on-chain part is the existing `HpmPostConditionGuard`, an execution-time check deployed once per chain. There is no executor, router or other glue contract.

**North star:** `examples/02-aerodrome-cl-autocompound.hcl` shrinks from 326 lines with four hand-written actions to about 35 lines with none, and runs end to end on a Base fork under an EOA and a Safe. Makina as a holder is proven separately, on whichever fork the DS-0 spike yields a Caliber fixture.

**Second north star:** `examples/desired-state/04-saero-revenue-split.hcl`, a staked-AERO position whose revenue goes 80 % back into the stake and 20 % across seven Makina vaults (§11).

## 2. Why strategies are imperative today

| # | Finding | Evidence |
|---|---|---|
| 1 | `position` cannot express an end state. It carries identity and metadata only: no size, range, staking or reward handling. | `POSITION_ATTRS`, `crates/hpm-hcl/src/schema.rs:154` |
| 2 | Providers are names without recipes. 31 of 34 modules contain no `call`; their templates wrap abstract verbs one to one. | `protocols/archetypes/clmm_dex.hcl`, `protocols/aerodrome_cl/protocol.hcl` |
| 3 | Verbs never become transactions. Only `call` lowers to bytes, so none of the three examples can execute. | `INV-CLI-07`, `bins/hpm-cli/src/lowering_bridge.rs:679` |
| 4 | Observation exists only as wallet discovery. `read` blocks are never executed, live values arrive through `--var`, both diff paths invent their targets, and the API plan path assumes near-unlimited balances. | `bins/hpm-cli/src/commands/diff.rs:122`, `crates/hpm-api/src/handlers/strategy.rs:300` and `:1315`, `crates/hpm-flow/src/dag.rs:130` |
| 5 | Policy math sits in the language, fed by inputs. `policy` blocks (`SPEC-12`) are unimplemented. | `optimal_compound_cadence`, `plan_compound_sweep`, `compound_apy_bps` in `crates/hpm-hcl/src/eval.rs` |
| 6 | The router is disconnected. The CLI drives it from `--swap-*` flags, the API passes none, and nothing turns a route leg into calldata. | `bins/hpm-cli/src/commands/plan.rs:355`, `crates/hpm-routing/src/types.rs:221` |
| 7 | Live execution depends on things that are not deployed. `HpmPostConditionGuard` is mandatory yet pinned on no chain, and the examples default to a `weiroll` backend with no VM pinned. | `bins/hpm-cli/src/commands/execute.rs:339`, `contracts/manifest.toml` |

So the user writes `claim`, `swap` and `update` because nothing below the strategy can derive them.

## 3. Target design

### 3.1 Strategy: example 02 after the change

```hcl
workspace "aero_cl_autocompound" {
  schema_version = "2.0.0"
  base_currency  = asset.usdc
  account        = account.treasury
}

account "treasury" {
  kind    = "safe"                    # eoa | safe | makina
  address = "0x…"
}

module "aerodrome_cl" {
  source  = "protocols/aerodrome_cl/protocol.hcl"
  version = "3.0.0"
  sha256  = "sha256:…"
}

position "usdc_usdt_cl" {
  type    = aerodrome_cl.cl_position
  chain   = "base"
  pool    = { token0 = asset.usdc, token1 = asset.usdt, tick_spacing = 1 }
  range   = { lower = tick(-10), upper = tick(10) }
  staked  = true
  initial = { asset = asset.usdc, amount = "250000" }   # funds creation only

  compound {                          # SPEC-12 §2 grammar; inline, for this position only
    risk_mandate = risk_mandate.guard
    trigger { mode = "threshold_optimal" }
  }
}
```

`asset` and `risk_mandate` blocks stay as they are. Receipt assets such as the position NFT come from the provider. Gas price, claimable rewards and APR are observed, never passed with `--var`.

### 3.2 What desired state means for a position

| Attribute kind | Examples | Counts as drift when | Change proposed |
|---|---|---|---|
| Identity | resource type, chain, pool, fixed tick range | any difference | replace |
| Target | amount, `staked`, collateral flag | outside its tolerance | increase, decrease or update |
| Policy (`SPEC-12` `policy`) | compound rewards, re-centre range, health band, allocation weights | the policy says an action is due on observed state | harvest or rebalance |

- **An attribute has one owner:** a literal in the file or a policy, never both. A range policy on a literal range is a compile error.
- **Quantities are native units first:** underlying amount, shares or liquidity, with explicit rounding, a tolerance and a minimum change size. Yield, price movement and rounding dust never trigger a trade. `initial` funds creation only. Value-denominated targets are opt-in, arrive with the allocation policy, and must define mark versus realisable value.
- **A fungible position is the whole balance.** An Aave supply cannot be split into "mine" and "not mine". Creating one where a balance already exists is an error until the user imports it; after that, targets and destroy apply to all of it.
- **Funding comes from inventory, not raw idle balance.** Inventory is keyed by chain, account and asset: observed balance, minus declared reserves (gas, user buffer), minus amounts held by outstanding plans and in-flight bridges. Credit in transit counts only once verified.
- **Removal destroys only what state records as managed.**
- **Replace is decrease to inventory, then create.** If the create fails, funds rest in inventory and the next plan retries.
- **No escape hatch in strategies.** A user who needs something unsupported writes a local provider module.

### 3.3 Provider contract

A provider declares resource types. Shape, not final grammar:

```hcl
resource "vault_position" {            # ERC-4626
  identity = "derived"                 # derived: account + contract | bound: id kept in state

  schema {
    vault  = { type = "contract", identity = true }
    amount = { type = "quantity", unit = "assets" }
  }

  observe {                            # executed together at one pinned block
    read "shares" { call = self.vault::balanceOf(self.account) }
    read "assets" { call = self.vault::convertToAssets(read.shares) }
  }

  action "increase" {
    consumes = { (self.vault.asset) = plan.delta }
    call "approve" { call = self.vault.asset::approve(self.vault, plan.delta) }
    call "deposit" { call = self.vault::deposit(plan.delta, self.account) }
  }

  action "decrease" {
    yields = { (self.vault.asset) = { amount = plan.delta, enforced = "exact_out" } }
    call "withdraw" { call = self.vault::withdraw(plan.delta, self.account, self.account) }
  }
}
```

- **Actions are typed transitions with a closed set of names:** `create`, `increase`, `decrease`, `update "<attr>"`, `harvest`, `destroy`, plus `swap` for DEX providers. Each declares:
  - what it consumes and yields, and how each yield is enforced on-chain (`min_out`, `exact_out` or `none`);
  - debt direction and ordering constraints (repay before a collateral decrease, child before parent on unwind);
  - whether completion is immediate or deferred (withdrawal queues, bridges);
  - preconditions that must hold at the pinned block, each with the reason shown when it blocks (a whitelist, a sanctions check, a share cap);
  - a time gate where the protocol has a cooldown, so the plan shows the step as deferred with its earliest time.

  The custody, debt and entitlement metadata the IR already carries (`crates/hpm-execution-ir/src/ir.rs`) is kept and filled from these declarations.
- **This is compiler and runtime work, not template expansion.** `hpm-hcl` must gain:
  - resource scopes (`self`, `plan`);
  - full ABI output decoding with projections — reads keep only the first output today (`crates/hpm-hcl/src/compiler.rs:2118`);
  - call targets resolved and code-pinned at the snapshot, such as a pool or gauge address;
  - snapshot-stage evaluation of reads;
  - receipt bindings for ids.

  Alloy's codecs cover the ABI shapes.
- **Attributes can be weight maps.** An allocation across pools is declared in percent. The provider converts it to the protocol's encoding, such as absolute amounts that sum exactly, sorted and capped in count.
- **Yields can be discovered.** A harvest may return tokens known only at observation, such as each pool's fee tokens and active incentive programs. A payable call takes its value from a quote read.
- **Rust per archetype is math only** (`crates/hpm-protocols/src/math/`), exposed as builtins.
- **Existing blocks are reused:** `contract`, `call`, `read`, `template`, content-addressed `module`.
- **Observation and discovery are separate jobs.** Provider `read`s observe a known resource. The indexer keeps finding candidates for `hpm import`; a staked NFT also needs a pinned gauge-membership check, because discovery treats a transferred-out NFT as closed today.

### 3.4 Core pipeline

| # | Step | Crate | Today | After |
|---|---|---|---|---|
| 1 | Compile | `hpm-hcl` | verbs to an op graph | strategy to `DesiredState`; providers to `ProviderLibrary` |
| 2 | Observe | `hpm-runtime`, `hpm-rpc` | discovery only | provider reads, balances and allowances at one pinned block per chain (`multicall3_pinned`) |
| 3 | Diff | `hpm-flow` | scalar, fabricated targets | pure, typed, per attribute |
| 4 | Policy | `hpm-kernel` | builtins in `eval.rs` | `SPEC-12` math on observed state yields due actions |
| 5 | Generate | `hpm-flow` | one-to-one lift of user verbs | diff and due actions to typed intents in a `FlowDagArena` (`PlanInput::Arena` exists) |
| 6 | Route | `hpm-routing` | request passed by hand | netting happens once, in the flow pass; residual deficits go to `ConvexRouter` on a pool snapshot at the observation block; legs return as swap intents carrying custody and approval metadata |
| 7 | Optimise | `hpm-flow` | five passes | unchanged, rewrite proofs preserved |
| 8 | Bind | `hpm-lowering` | `ExecutionTarget` backends | expand recipes to calls, wrap them for the account (§3.5) |
| 9 | Simulate | `hpm-sim` | every state change needs the guard, which is deployed nowhere | exact envelopes; guard in atomic batches, native bounds on an EOA; mandate checked after every step |
| 10 | Propose | CLI, API | exists | plan artefact and approval as in §3.6 |
| 11 | Execute | `hpm-exec` | signs the whole bundle up front | per-envelope signing behind receipts (§3.5) |
| 12 | Record | `hpm-runtime` | none | state as in §3.6; re-observation must match |

### 3.5 Accounts and execution

Three roles are modelled explicitly, each with capabilities (`BackendCapFlags` and `CallerContextRequirement` stay): the **holder** that protocols see as owner, the **operator** allowed to instruct it, and the **submitter** that pays gas. Layers nest: a Caliber operated by a Safe whose transaction an EOA submits is three layers of one closed enum.

| Holder | Envelope | Atomic | Exact output chaining | On-chain parts used |
|---|---|---|---|---|
| EOA | one transaction per call | no | no | none |
| Safe | `execTransaction` that delegate-calls the pinned `MultiSendCallOnly` | yes | no | canonical Safe contracts, the guard |
| Makina Caliber | `managePosition` and `harvest` instructions with Merkle proofs | yes | yes, in its Weiroll VM | the Caliber, and the guard where a leaf allows it |

Standalone Weiroll and Multicall3 stop being execution targets, because under both the protocol sees the executor as the caller. Multicall3 stays for batched reads. EIP-5792 wallet batches are deferred.

1. **Bounds are enforced at inclusion, or the step is refused.** Every mandatory bound of a step (minimum received, maximum spent, deadline, health, code identity) needs an on-chain enforcement point. The plan records the mode for every step and the approval commits to it.
   - **Atomic batches end with the guard,** exactly as `FC-10` requires today. This covers a Safe, and a Caliber whose leaf set includes the guard call.
   - **A plain EOA cannot batch,** so the guard cannot protect it. Its steps need a protocol-native argument or check, and a step without one is refused.
   - **A Caliber without a guard leaf** relies on its own accounting checks.
2. **Only enforced credits are spendable.** Within one approved plan a step may spend inventory reserved at the pinned block plus credits enforced on-chain: by an earlier producer's own bound, an attributed guard assertion between a producer and its dependent debits, or the applicable batch-final checks for ordinary reserved inventory. A projected harvest debit needs an inclusion-time bound matching the source, origin, asset and leg. An unenforced yield, such as a reward claim on an EOA, is recorded from its receipt as proceeds earmarked for its position, and the next plan spends it. Fee-on-transfer and rebasing assets are never chained.
   - On a Safe, compounding is one guarded batch when the pinned producer proves inclusion coverage for every projected debit. Uncovered proceeds settle for a later approved round.
   - On Makina it is one instruction set, through `harvest` with swap orders.
   - On a plain EOA it is two rounds: harvest, then swap and add.
3. **EOA: one transaction at a time.** The raw encoder is reused (`crates/hpm-lowering/src/raw.rs`), but each transaction is submitted alone and the next one waits for a canonical receipt, a re-observation and a fresh simulation. Today the broadcaster signs and submits the whole bundle up front (`crates/hpm-exec/src/broadcaster.rs:325`). A sequence that breaks the mandate at any prefix, such as a leveraged loop, is refused for non-atomic holders. Allowances are observed state, so a leftover one is drift and is revoked.
4. **Safe.**
   - `safeTxGas` and `gasPrice` are zero, so an inner failure reverts the transaction and consumes no nonce.
   - The plan pins the Safe's singleton, owners, threshold, guard, modules and nonce.
   - Owners sign offline in ascending order or call `approveHash`. Signature handling lives in `hpm-exec` (`INV-CLI-06`); the Safe Transaction Service is excluded by `ADR-001`.
   - `simulateAndRevert` is a preview only. The exact signed `execTransaction` is simulated from the real submitter before broadcast.
   - Success is checked at Safe level and on the post-state, since MultiSend ignores ERC-20 return values.
   - The guard's deadline check makes a signed Safe transaction expire on-chain. `hpm` still tracks outstanding ones, refuses to plan over them and offers a nonce-burning rejection.
5. **Makina.**
   - A Caliber runs only instructions its risk manager approved. The `account` block names a hash-pinned leaf and proof artefact supplied by governance. `hpm` verifies it against the active root at the pinned block and lowers actions to those leaves. A missing leaf is a plan-time error that names it.
   - Every management instruction needs its paired accounting instruction; the encoder must reject a missing one instead of emitting an empty tuple (`crates/hpm-lowering/src/makina.rs:922`).
   - Runtime wiring stays within the slots a leaf leaves unpinned.
   - `hpm` can export the leaf set for a strategy's recipes so a new Caliber's governance can adopt it.

### 3.6 Approval and state

**Approval.** A plan has a stable intent id (desired state, provider hashes, account layers, enforcement modes, per-asset spend ceilings) and one executable per transaction (exact bytes at a pinned block, today's `ExecutionId`). One approval covers the executables the plan lists. Before each signature the same bytes pass a fresh simulation as a gate. If the bytes or the intent change, a fresh approval is required. DS-0 specifies how a certificate bound to one block expresses a gate at a later one.

**State.** Three `redb` tables in `hpm-runtime`. The chain stays the source of truth.

| Table | Holds | Why |
|---|---|---|
| Bindings | resource to account, chain, type, on-chain id, managed flag, last-applied intent | "which instance is mine" |
| Pending | a record written before any create or replace is broadcast, resolved from the canonical receipt after finality | no orphaned NFT after a crash or reorg |
| Earmarks | receipt-backed proceeds awaiting reinvestment (`SPEC-12` claim ledger) | harvested rewards survive between rounds |

## 4. Phases

DS-2 and DS-3 start after DS-1 and run in parallel. Sizes are relative.

### DS-0 — Specify and de-risk (M, no product code)
- Split this file into the OpenSpec artefacts. Write `ADR-028` (desired-state model) and `ADR-029` (accounts, enforcement, approval).
- Amend what they contradict: `ADR-025`, `ADR-027`, `SPEC-01` (grammar v2), `SPEC-02` (backends; `FC-10` scoped to atomic batches), `SPEC-05 §3`, `SPEC-09` (CLI and API), `SPEC-12` (re-base on observed state).
- Guard deployment: choose a deterministic address, pin it for Base and Ethereum in `contracts/manifest.toml` with the canonical codehash, and record who deploys. `hpm` never holds a deploy key (`INV-CLI-06`).
- Specify the three protocols the review found undefined:
  - an enforcement table per action for Aave v3, ERC-4626, Slipstream and DEX swaps;
  - the approval protocol;
  - the state lifecycle across receipts, retries and reorgs.
- Correct the record: `PLAN.md`, `STATE.md` and `examples/README.md` state that today's examples are plan-only; `BL-106` reopens as "recipes missing".
- Spikes on forks with test keys:
  - **Aero (aero.xyz):** the supported target (D5). Aerodrome became Aero on 2026-10-21, and the pre-merger gauge behind example 02 is no longer alive. Pin the new token, staking, voter, factory, position manager and gauge contracts from Aero's published list and verify them on-chain. Prove the increase path for a staked CL position, and find an active in-range gauge with funded emissions. Confirm the same for Velodrome's chains.
    - *Staked AERO: answered.* `scripts/base-anvil/aero_stake_spike.sh` runs the whole stake life cycle on a fork with two test keys (26 checks pass); §11.2 lists what it established. It advances the local clock, which D7 now permits (ADR-003 Amendment 1: forward only, tied to a named gate); the DS-0 exit proofs re-prove its checks from fresh keys.
  - **B20 tokens:** Coinbase's tokenized stocks on Base are native precompile tokens, and stock anvil fails on them with `OpcodeNotFound`.
    - *Local fork: solved.* `scripts/base-anvil/` installs Base's official `base-anvil` v1.5.1, pinned by checksum and build provenance, and verifies it (conformance suite, read parity, end-to-end deposit, mainnet replay). The fork-proof harness launches `anvil` by name (`crates/hpm-fork-proofs/src/harness.rs:273`); it needs a binary override and `--base` for Base forks that touch these tokens.
    - *In-process simulator: answered (D4, premise corrected).* `hpm-sim` already links `base-common-precompiles` (MIT) through `base-common-evm` and executes B20 calls; what it lacks is the Denim schedule, because its pinned Base commit `5034ef8` predates the upgrade, so every Base block since 2026-11-05 is simulated under Cobalt rules. The bump to revm `43.0.3` and Base commit `990694f` (the commit `base-anvil` v1.5.1 is built from) fixes this, and B20 steps are certified in-process (design.md D4 row and §5.9).
  - **Caliber:** a fixture on an Ethereum or Base fork from the deployed beacons, with both instruction types and a Safe as operator.
  - **Safe:** a 2-of-3 Safe from the canonical factory through the exact-bytes path.
- **Exit:** D2 closed, guard address pinned, specs merged, spikes answered. A failed Caliber spike moves Makina off the critical path; it does not stop the plan.

### DS-1 — Walking skeleton (L to XL): Aave v3 USDC supply, EOA, Base fork
- `hpm-hcl`: the provider blocks and the evaluator work listed in §3.3; `position` v2; `DesiredState` and `ProviderLibrary`.
- `hpm-runtime`: read executor, `ObservedState`, inventory, bindings and pending tables.
- `hpm-flow`: typed diff and intent generation.
- `hpm-lowering`, `hpm-exec`: enforcement modes; one-at-a-time execution behind receipts; the approval protocol.
- CLI: `hpm plan`, `hpm apply`, `hpm import`.
- **Exit (fork proof, fresh account funded by signed transactions):**
  - create leaves the aToken balance equal to the target, and re-plan is empty;
  - a raised target yields an increase;
  - an out-of-band withdrawal is detected and repaired;
  - a pre-existing balance is an error until imported;
  - killing the process after the approval and again after a withdrawal converges on restart with no leftover allowance;
  - removing the block destroys the whole balance.

  Example 01 is rewritten here.

### DS-2 — Accounts
- **2a Safe (M):** `account` block; holder, operator and submitter layers replace `ExecutionTarget`; canonical Safe pins in `contracts/manifest.toml`; everything in §3.5 rule 4.
  **Exit:** the DS-1 scenario under a fresh 2-of-3 Safe with the guard closing every batch. A batch whose post-condition fails at inclusion reverts, a signed transaction past its deadline reverts, and an outstanding one is rejected by nonce burn.
- **2b Makina (M, gated by the spike):** leaf artefact verification, leaf matching, accounting pairing and `harvest` dispatch on top of `crates/hpm-lowering/src/makina.rs`.
  **Exit:** an equivalent supply scenario through a test Caliber operated by a Safe on the fork the spike selected, without impersonation (`ADR-003`) and without vendored BUSL source (`ADR-017`).

### DS-3 — Composition, routing, concentrated liquidity (L)
- Multi-resource plans on the inventory model; single netting point; router legs lowered through DEX `swap` recipes (Aero v2 and CL, Uniswap v3 first). Delete the `--swap-*` flags.
- Aero CL provider on the post-merger contracts, using the calls proven in the spike, with the gauge resolved through pinned contracts and code-pinned.
- Bound identity: token id from the mint receipt through the pending table; `hpm import` with the gauge-membership check.
- **Exit:**
  - a CL position is created from USDC alone (the engine swaps part into USDT, mints and stakes);
  - a staked NFT is imported;
  - re-plan is empty;
  - a range change yields a replace;
  - a crash between mint and binding recovers.

### DS-4 — Threshold compounding (M to L)
- One policy kind end to end, cutting across `SPEC-12` P-A to P-C: the `policy "compound"` block, `hpm-kernel::policy_math` with Creusot contracts, live reward observation, and the earmark ledger.
- Delete the three compound builtins from `eval.rs`.
- `distribute` legs on realised proceeds, `recipient` blocks and the mandate's recipient list (§11.1).
- Guard checks from `SPEC-12 §4` are added only where the enforcement table needs them. Each change is a new guard deployment and codehash.
- **Exit (north star):** example 02 on a Base fork under an EOA and a Safe. Rewards below the threshold give "no changes". Above it the engine generates harvest, swap and add liquidity: one guarded batch on the Safe after PR-49 proves the pinned CL gauge’s inclusion-time lower bound, receipt attribution and enforcing check, and two rounds on the EOA. A crash between the EOA's rounds loses nothing, and the final re-plan is empty.
- **Accrual without cheating:** trading fees reach the threshold through mined blocks and real swaps from a second funded key. Staked-CL gauge emissions accrue per second, so a proof may cross the policy threshold with one forward clock advance tied to plan evidence (no harvest due before, a due harvest after), as `ADR-003` Amendment 1 (C5, C7) rules.

### DS-4b — Staked AERO and Makina vaults (M to L, gated by the B20 spike)
- **Pins:** the aero.xyz contracts on Base (AERO, sAERO, voter, leaf voter, router, factory registry) in `contracts/manifest.toml` with code hashes, taken from Aero's published address files. ABIs only (`ADR-017`).
- **`aero` provider, `stake` resource** (facts in §11.2):
  - *Attributes:* `term` (a number of weeks, `"max"` or `"permanent"`), `allocation` (shares per pool, summing to 100 %), and `initial` for creation. There is no amount target: a stake is managed as it stands and grows through the policy.
  - *Observe:* amount, end and mode; the voter's holding, chain and per-gauge amounts; the last allocation time and the cooldown; per gauge its registration, activation and reward manager; fee estimates and active incentive programs; the chain status.
  - *Transitions:* `create`, `increase`, `update "term"`, `update "allocation"` and `harvest`. An allocation update is one `allocate` call that books any idle amount and overwrites the gauge list. A harvest is one claim per stake with the recipient pinned to the holder.
  - *No exit before the end:* a stake cannot be reduced or withdrawn until it ends. Removing the block stops managing it, and the plan says so with the end date.
  - *Gates:* the cooldown is a time gate; gauge and chain status are preconditions; only gauges on Base are accepted.
  - *After apply:* the per-gauge amounts are read back and must equal the intent, because the voter parks an allocation it cannot route without reverting.
- **Math in `hpm-kernel`** (integers, Creusot contracts): shares to exact gauge amounts (sum preserved, sorted, at most 20); the split of receipt amounts across legs; by-origin weights with the `unmatched` rule.
- **Swaps:** an Aero `swap` recipe that lowers all swaps of a round to one router call ending in balance checks.
- **`makina` provider on Base:** a `machine_position` with the deposit gates as preconditions and redemption as a deferred transition; pins for the seven Machines and Depositors.
- **`for_each` on `position`.**
- **Fork-proof harness:** a binary override and `--base`, so proofs run on the pinned `base-anvil`.
- **Exit (second north star):** example 04 on a Base fork.
  - *Read-only, on the real account:* the three stakes import, the observed allocation matches the declared shares within the tolerance, and the first plan holds only what is due (a term extension riding on an allocation refresh; a claim only above the threshold).
  - *Executed, on a fresh test key and on a Safe, with stakes of the same shape:*
    - Revenue is claimed and split 80 / 20 from the receipt, each amount keeping the pool it came from.
    - Each stake grows and its allocation again matches the declared shares exactly.
    - Each vault receives the share of the pools that match its stock, plus its part of the unmatched revenue; a closed gate blocks only that vault and states the reason.
    - A 10 % leg to a declared recipient sends exactly that share, and an unlisted recipient is a compile error.
    - A plan inside the cooldown shows the allocation as deferred with its earliest time and sends nothing that would revert.
    - The final re-plan is empty until the cooldown or the threshold allows more.

### DS-5 — Debt and nesting (M)
- Borrow and repay with health ordering; sequences that need atomicity run only on atomic holders.
- Parent and child positions (WETH to wstETH to LP): build parent first, unwind child first.
- **Exit:** a collateralised borrow is opened, resized and closed on a Safe; the same plan is refused on an EOA with a message that names the unsafe prefix.

### DS-6 — Cut-over and breadth (L)
- Remove everything in §5; schema `2.0.0` only.
- Port the remaining providers by archetype, each behind one shared conformance proof. `xtask verify-protocols` gains an `executable` column.
- Allocation policy, Morpho and Moonwell providers, then example 03.
- Cross-chain: bridge providers get recipes and reuse the sagas with their receipt reservations.
- Surfaces: API DTOs and `fixtures/ui/openapi.json`, the `apps/web` review desk, `hpm init` templates, `examples/rust`, `xtask docs generate`.
- **Exit:** every gate in `AGENTS.md §3` is green, fork proofs for all examples run in CI, `xtask docs check` shows zero drift.

## 5. Removed

- Strategy-level `deposit`, `update`, `withdraw`, `swap`, `claim`, `borrow`, `repay`, `bridge`, `call`, and `use` of action templates (compile errors).
- `workspace.default_backend` and `workspace.owner`; `input`s that carry live state.
- `ExecutionTarget`, with standalone Weiroll and Multicall3 as execution targets. The raw, Weiroll and Makina encoders stay.
- `reconcile_positions`, the fabricated targets in `diff.rs` and `strategy.rs`, `from_program_ir` verb lifting and the abstract `IrOp` variants. Flow payloads and IR metadata stay.
- `--swap-in`, `--swap-out`, `--swap-amount`.
- `optimal_compound_cadence`, `plan_compound_sweep`, `compound_apy_bps` as HCL builtins.
- The pre-merger `aerodrome_*` and `velodrome_*` modules as position targets, replaced by one `aero` provider. Their pools stay as swap venues while liquidity remains.

## 6. Reused, not rebuilt

`HpmPostConditionGuard` with its lowering and simulation checks (`crates/hpm-lowering/src/guard.rs`) · `FlowDagArena` and its five passes with their rewrite proofs · `ConvexRouter` · the raw, Weiroll and Makina encoders, including Makina's `managePosition` and `harvest` dispatch · the `hpm-sim` pipeline (code pins, tracked balances and allowances, health probes) · the `hpm-exec` journal, nonce leases and external signing · saga re-simulation and re-approval · `multicall3_pinned` and `eth_call_pinned` · wallet discovery · canonical pinned-block pricing (`crates/hpm-indexer/src/history.rs:539`).

## 7. Invariants to add

| Id | Statement |
|---|---|
| `INV-DS-01` | A strategy contains no action verb and no `call`. |
| `INV-DS-02` | Every amount in a plan derives from a declared attribute or a pinned-block read. |
| `INV-DS-03` | Observations and the pool snapshot for one chain share a block hash, and the approval commits to it. |
| `INV-DS-04` | Plan after apply is empty within the declared tolerances. |
| `INV-DS-05` | A step spends only reserved inventory and on-chain-enforced credits. |
| `INV-DS-06` | Every mandatory bound has a recorded inclusion-time enforcement mode, or the step is refused. Every atomic batch ends with the guard. |
| `INV-DS-07` | A non-atomic sequence satisfies the mandate at every prefix of `hpm`'s own steps, against the history observed at each gate, and advances one receipt at a time. |
| `INV-DS-08` | Destroy touches only managed resources; a fungible resource is managed as a whole balance. |
| `INV-DS-09` | No create is broadcast before its pending record is durable. |
| `INV-DS-10` | Diff is pure: equal desired, observed and state give an equal intent id. |
| `INV-DS-11` | A change to approved bytes or intent requires a fresh approval. |

## 8. Risks

| Risk | Mitigation |
|---|---|
| A plain EOA cannot use the guard, so a proxy upgrade or adverse move between simulation and inclusion is caught only where a native bound exists. | Rule 1 of §3.5 refuses unbounded steps; short validity; simulation immediately before signing; a Safe is the recommended holder beyond simple positions. |
| The guard must exist on a chain before a Safe can execute there, and any new check means a new deployment. | Deterministic address pinned in the manifest; the existing `evm-security` gates; guard changes batched per release. |
| Provider HCL needs real evaluator work (tuples, dynamic targets, snapshot evaluation). | Scoped into DS-1 and sized accordingly; gaps become archetype math builtins, never protocol code in Rust. |
| Makina: no Base fixture is verified, leaves must come from governance, and the source is BUSL-1.1 (`ADR-017`). | The Caliber spike moves to DS-2b, on an Ethereum or Base fork using deployed bytecode and pinned ABIs only; Makina as a holder is off the critical path of both north stars (Makina vaults as a provider, DS-4b, need no Caliber). |
| The staked Aero CL increase path and a funded reward window are unproven. | The DS-0 exit fact proofs (tasks.md PR-10, `ds3_aero_cl_facts`) pin an active, in-range gauge with funded emissions and prove unstake, increase and restake before DS-3 and DS-4 commit to them. |
| A signed Safe transaction is valid until its deadline or nonce passes. | Guard deadline in every batch; outstanding transactions tracked in state; nonce-burn rejection. |
| Two-round compounding costs an extra approval on a plain EOA. | Accepted for soundness. A Safe completes in one batch when every projected debit has inclusion coverage. Makina uses one instruction set. |
| Breadth: 31 modules need recipes. | DS-6 orders them by archetype; the `executable` column keeps status honest. |
| Tokenized stocks are precompile tokens, and `hpm-sim`'s pinned Base commit predates the Denim schedule. Fork proofs run them on the pinned `base-anvil` build. | D4 (decided): bump `hpm-sim` to revm `43.0.3` and Base commit `990694f`, the commit `base-anvil` v1.5.1 is built from, so B20 steps are certified in-process under Denim rules. A step is refused (`E7103`) only when the block's Base upgrade is above the supported ceiling or the approval window crosses a scheduled upgrade. A weekly job watches upstream; re-pin `base-anvil` and the Base commit together whenever Base schedules a new upgrade. |
| The repo pins pre-merger Aerodrome contracts. | Re-pin to aero.xyz in DS-0 (D5); example 02 moves to a post-merger pool and gauge. Aero's sources are partly GPL-3, so only ABIs are used, never vendored code (`ADR-017`). |
| Revenue on a small stake is worth less than the transactions that move it. | Threshold trigger, dust carry-over, and one allocation change per cooldown. |
| A transfer to an external recipient is the easiest way to lose funds. | Recipients are declared, mandate-listed and capped; only earmarked proceeds can move; an address change needs a fresh approval. |
| A Makina vault deposit may be hard to exit: redemption is queued and the operator's terms reserve discretion. | The plan labels the deposit as hard to reverse; `decrease` is a deferred transition. |
| Example 04 names held-out benchmark account `HO-02` (`ADR-010`). | Owner exception D6, limited to that example file. The opengrep rule forbids the address in `crates/` and `bins/`; `xtask check-heldout` (tasks.md 2.1) scans every tracked text file against an allowlist of that example plus the governance files that already carry it; the docs hygiene check forbids it in public docs once tasks.md 2.2 extends it (until then it checks only internal tokens, not addresses). Fork proofs read the holder from the example at run time, and the example stays out of the docs site. |
| Splitting by origin feeds only vaults whose stock has a pool the stake allocates to. | The plan output lists unfed vaults; the `unmatched` rule decides where revenue from other pools goes. |
| The Aero voter accepts calls that do nothing useful: an allocation to a gauge it cannot route is parked idle, and a claim pays whatever recipient it is given. | Gauge status is a precondition, the amounts are read back after apply, and the claim recipient is pinned to the holder and checked in simulation. |
| A staked amount is locked until the stake ends, up to four years. | The plan labels every stake increase as irreversible until the end date. Removing a stake block never tries to unwind it. |
| Proving the cooldown and the term extension needs the fork clock to move by days. | Decision D7, recorded as `ADR-003` Amendment 1: forward-only `evm_increaseTime` then `evm_mine`, issued only by the fork-proof clock module and tied to a named gate with evidence that it holds before and opens after the advance. |

## 9. Decisions

| Id | Decision | Status |
|---|---|---|
| D1 | Which on-chain parts are allowed? | **Decided 2026-11-29.** An execution-time check is acceptable, a glue contract is not. `HpmPostConditionGuard` stays and is deployed once per chain. No executor, router or batching contract is added. |
| D2 | CLI names: `plan`, `apply`, `import`, `state`, with `diff` and `execute` removed? | **Decided 2026-11-30: default names** (owner asked to proceed on the plan default). `plan`, `apply`, `import` and `state`, matching the Terraform model. `diff` is removed in DS-1; `execute`, like `simulate`, keeps serving schema `1.x` files only until the DS-6 cut-over removes it with the v1 path (design DD-34). The CLI reference is regenerated. |
| D3 | What does "proportionally" mean when a share is split across several positions? | **Decided 2026-11-30.** By origin: revenue from a pool goes to the destination whose deposit asset is one of that pool's tokens. If 3 of 8 USDC come from the USDC / NVDAc pool, 0.6 goes to the NVDAc vault. Revenue from pools with no matching destination is spread in the same proportions as the matched revenue (`unmatched = "pro_rata"`): an assumption at first, **confirmed by the owner on 2026-11-30** with the rest of the design decisions (owner action O1, design §1.2). |
| D4 | May a plan be certified by RPC-side simulation when the in-process simulator cannot execute a token? | **Decided 2026-11-30: in-process precompiles on revm 43, no RPC-side certification (premise corrected).** The question assumed `hpm-sim` could not execute B20 tokens; it already links `base-common-precompiles` and executes them, but its pinned Base commit lacks the Denim schedule. `hpm-sim` moves to revm `43.0.3` with Base's `base-common-*` crates at `990694f`, the commit `base-anvil` v1.5.1 is built from, so B20 steps are certified in-process under Denim rules (design.md D4 row and §5.9). |
| D5 | Which Aerodrome is supported? | **Decided 2026-11-30.** aero.xyz, the post-merger system. The pre-merger modules are replaced, not kept alongside. |
| D6 | May example 04 name held-out account `HO-02`? | **Decided 2026-11-30.** Yes, to test this path. The exception covers that one example file only. |
| D7 | May a fork proof advance the local clock (`evm_increaseTime`)? | **Decided 2026-11-30 (owner): yes.** Only forward, with `evm_increaseTime` then `evm_mine`, issued only by the fork-proof clock module, and tied to a named gate (a protocol time gate, an approval deadline, or a policy threshold for rewards that accrue per second) with evidence that it holds before and opens after the advance. Impersonation and balance, storage, code and nonce cheats stay forbidden. Recorded in [ADR-003](../../../docs/adr/003-real-eoa-ephemeral-fork-proofs.md) (Amendment 1). |
| O1 | Confirm the design decisions the proposal listed as awaiting confirmation (DD-05, DD-07, DD-08, DD-13, DD-14, DD-15, DD-17, DD-19, DD-23, DD-34, DD-36, DD-37, DD-40, DD-42, D3 `pro_rata`, ADR-003 C5)? | **Confirmed 2026-11-30 (owner):** all of them, as design.md states them. |
| O2 | Add an archive-capable `HPM_BASE_FORK_URL` secret so CI runs the live fork proofs? | **Declined 2026-11-30 (owner).** Live fork proofs run on agents' machines with `HPM_BASE_FORK_URL=https://mainnet.base.org`; the CI fork job skips with a notice; offline proofs run on every pull request. Merge policy: the orchestrator merges each pull request in program order once CI is green and its review is clean. |

## 10. Verification

The standard gates in `AGENTS.md §3`, plus per phase the fork proofs named in the exit lines above, run with Foundry against Base and Ethereum forks using funded local keys only.

## 11. Revenue distribution and the staked-AERO example

### 11.1 Distribution legs

A compound policy ends in one or more `distribute` legs whose shares sum to 100 %. The single destination in `SPEC-12` (`reinvest_target`) becomes the one-leg case.

```hcl
recipient "savings" {
  chain   = "base"
  address = "0x…"
}

risk_mandate "guard" {
  recipients = [recipient.savings]     # the only external addresses funds may ever reach
}

policy "compound" "rewards" {
  version      = "1.0.0"
  risk_mandate = risk_mandate.guard
  trigger { mode = "threshold_optimal" }

  distribute {
    share = bps(1000)                   # 10 % to savings
    to    = recipient.savings
    as    = asset.usdc                  # required: proceeds are converted to a capped asset first
  }
  distribute {
    share = bps(9000)                   # the rest compounds
    to    = "source"
  }
}

position "usdc_usdt_cl" {
  # … as in §3.1, with this reference in place of the inline block
  compound { policy = policy.rewards }  # this position is the policy's source; others may reference it too
}
```

- **Attachment:** a policy lists no sources. A position attaches one with a nested `compound` block, by reference (`compound { policy = policy.<label> }`, shared by any number of positions) or inline (§3.1); design revision 5.
- **Destinations:** `"source"` (the position that earned it), another position or a set of positions, a declared `recipient`, or `"hold"` in a named asset.
- **Weights across a set** are written in the file, `"equal"`, or `"by_origin"`. By origin, revenue from a pool goes to the destination whose deposit asset is one of that pool's tokens: if 3 of 8 USDC come from the USDC / NVDAc pool, 20 % of those 3 goes to the NVDAc vault. This is exact because revenue is claimed per pool, so every earmarked amount keeps its origin. `unmatched` says where revenue from other pools goes: spread in the same proportions (the default), back to the source, or held.
- **Basis.** "What we earn" means realised proceeds by default: tokens that arrive from a harvest, measured from the receipt. Yield that accrues inside a position (lending interest, vault share price) is opt-in with `basis = "accrued"`: the engine keeps a high-water mark per position in native units and realises only the outgoing share. Price movement is never earnings.
- **Split point.** Each received token is split at the receipt, in integer units, with the remainder going to the last leg. The split needs no price, so it is exact and replayable. Each leg then routes its own bucket, and the netting pass merges identical swaps and attributes their output pro rata.
- **Dust.** A bucket below its leg's minimum carries over in the earmark table until it is worth moving.
- **External recipients are the riskiest primitive.**
  - A `recipient` is a named block. It must be listed in the mandate, which also caps the outflow per period, and every leg to it names `as`, an ERC-20 asset that cap covers (design §3.2, revision 5.1).
  - A leg moves only earmarked proceeds. The sealed ERC-20 transfer calldata fixes its amount for either holder. The Safe guard also checks the per-asset batch net decrease.
  - Changing a recipient address changes the intent, so it needs a fresh approval, and the plan prints the address in full.
  - A Caliber can pay an external recipient only if its leaf set contains that transfer.
- **Accounting** records the outflow as a distribution, not a loss.

### 11.2 Staked AERO: what was verified

Three sources, all on 2026-11-30: reads on Base around block 64.17 M; the public interfaces in `dromos-labs/metadex-public` at commit `2ce1816`; and execution on a fork by `scripts/base-anvil/aero_stake_spike.sh` (26 checks pass). Rows marked *read* were not executed.

| Fact | Consequence for the provider |
|---|---|
| sAERO is an ERC-721 stake created from AERO. A fixed stake ends on a week boundary at most about four years out and loses allocation power as it runs down. Extending inside the same week reverts. | `stake` is a bound-identity resource. `term = "max"` extends at most once a week. |
| A stake can also be permanent, with no decay. Leaving that mode needs everything de-allocated first *(read)*. | `term = "permanent"` is its own value. The engine never switches mode on its own. |
| The voter keeps two ledgers: an amount per chain, and within a chain an amount per gauge. New or added stake lands on a holding ledger and earns nothing. | Compounding is an increase plus one `allocate` call that books the addition on Base and overwrites the gauge list. |
| The gauge list is a full overwrite: absolute AERO, summing exactly to the chain amount, ascending by gauge address, at most 20. One unit short reverts, and so does a zero entry *(read)*. | The provider turns declared shares into exact amounts; a share that rounds to zero is a plan error. The gauge count is checked at compile time. A share tolerance keeps an imported allocation within one basis point from counting as drift. |
| A gauge change is allowed once per 47 hours per stake, and a call inside that window reverts. Adding stake and extending the term are not gated. | The cooldown is a time gate at plan time and bounds how often a stake compounds. |
| A longer term or a larger amount reaches the gauges only with the next allocation. | Extension and compounding ride on the same allocation change. |
| An allocation to a gauge that is not activated, or whose emission cap is zero, is parked idle without a revert *(read)*. | Gauge status is a precondition, and the per-gauge amounts are read back after apply. |
| One claim covers every reward manager of a stake and names its recipient; any address is accepted. Only the owner or an approved address can claim. | The recipient is pinned to the holder and checked in simulation. |
| The claim returns nothing, but each reward manager emits one event per token with the exact amount. The estimate read beforehand was slightly higher than what arrived. | Yields are discovered and unenforced. Proceeds and their origin pool come from the receipt events. |
| Fees in WETH arrive as native ETH *(read)*. | The inventory accepts native ETH as a proceed. |
| On Base the voter is called directly, with no fee. Gauges on Aero's seven other chains are reached by messages that carry a fee and expire after an hour *(read)*. | Gauges on Base only; another chain is a compile error. |
| Stakes are merged and split through a payments module that is restricted to registered callers *(read)*. An emptied stake stays owned; this account holds four. | The policy works per stake. Import and discovery skip empty stakes. |
| aero.xyz's router runs a list of commands in one transaction: swaps with a minimum output, and a balance check on any address. It has no command to claim voter revenue or to add to a stake. | All swaps of a round lower to one router call that ends in balance checks, which gives a plain EOA an atomic, bounded swap round. Claim, increase and allocate stay separate calls. The router's source is under a restricted-use licence, so only its ABI and command ids are used. |
| The node's gas estimate for a router swap was too low, and the first attempt ran out of gas. | Gas comes from the simulation, with a margin. |
| Aero also runs relays that compound a deposited stake by themselves *(read)*. | A stake deposited in a relay is refused at import. |

### 11.3 Makina vaults as a customer

Here Makina is a provider: the account deposits into its vaults. That is separate from Makina as a holder (§3.5).

- **Vaults:** seven Machines on Base, one per tokenized stock. Each takes its stock token through a Depositor, with a minimum-shares bound.
- **Gates, read on-chain for every plan:** the depositor whitelist (off today), the sanctions check (on today), and the share cap (unlimited today). Each is a precondition, because the vault's risk manager can change it.
- **Liquidity:** each stock token has a USDC pool on Aero. Revenue already held in a vault's stock token is used first; the rest is swapped from USDC under the mandate's price-deviation check, since equity markets close while these pools keep trading.
- **Not checked by `hpm`:** legal eligibility. The vaults are offered only to verified users in eligible jurisdictions outside the United States.

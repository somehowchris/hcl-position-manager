# ADR-029: Account Layers, Inclusion-Time Enforcement Modes, Per-Executable Approval Gates & Durable Resource State

- **Status:** Accepted (2026-11-30). Implementation in DS-1 (EOA, approval, state), DS-2a (Safe) and DS-2b (Makina Caliber, gated by its spike). Rows once marked *owner-confirmed 2026-11-30* were confirmed by the owner on 2026-11-30 (owner action O1); none is provisional.
- **Date:** 2026-11-30
- **Deciders:** HPM owner (decisions D1, D2, D4) and HPM Architecture
- **Refines:** `ADR-016` (lowering still precedes simulation and approval; approval now covers a sequence of executables, each gated again before its signature). **Supersedes on the schema-2.0.0 path:** the `ExecutionTarget` backend model of `SPEC-02` §3 and the unconditional guard rule `FC-10` as worded in `PLAN.md` §10.
- **Related:** [ADR-001](../../STATE.md#4-recent-decisions-log-adrs), [ADR-003](003-real-eoa-ephemeral-fork-proofs.md), [ADR-009](../../STATE.md#4-recent-decisions-log-adrs), [ADR-016](../../STATE.md#4-recent-decisions-log-adrs), [ADR-017](../../STATE.md#4-recent-decisions-log-adrs), [ADR-028](028-declarative-desired-state-model.md), [SPEC-02](../specs/02-flow-graph-and-execution.md), [SPEC-03](../specs/03-revm-and-fork-verification.md), [SPEC-09](../specs/09-cli-and-api.md), [Implementation plan §3.5–3.6](../../openspec/changes/declarative-desired-state/IMPLEMENTATION_PLAN.md), [Design §6–§8](../../openspec/changes/declarative-desired-state/design.md)

---

## Context

`ADR-028` makes the engine derive transactions from desired state. Executing them safely needs four answers the current code does not give:

1. **Who owns the position.** Execution is modelled as `ExecutionTarget { Weiroll, Makina, Multicall3, RawCalldata }`. Under standalone Weiroll and Multicall3 the protocol sees the executor contract as `msg.sender`, so positions and approvals would belong to the executor, not to the user.
2. **What protects a step between simulation and inclusion.** `HpmPostConditionGuard` is mandatory for every state change, but it is deployed on no chain, and a plain EOA cannot batch a guard call after its own transactions anyway.
3. **What an approval covers.** One digest covers one bundle signed up front. A sequential EOA plan needs a receipt, a re-observation and a fresh simulation between transactions, and an approval made at block B must still mean something when the next transaction is checked at a later block.
4. **What survives a crash.** Nothing records which on-chain instance a strategy manages, so a crash between a mint and its record orphans the NFT, and harvested proceeds are forgotten between rounds.

Owner decision **D1** bounds the answer: an execution-time check on-chain is acceptable, a glue contract is not. `HpmPostConditionGuard` stays; there is no executor, router or batching contract.

## Decision

### 1. Accounts are layers: holder, operator, submitter

- The **holder** is what protocols see as owner (`msg.sender` of the protocol call). The **operator** is allowed to instruct the holder. The **submitter** signs the outer transaction and pays gas.
- `hpm-domain::AccountStack` is a closed enum and the only execution dispatch of the schema-2.0.0 path:

| Variant | Holder | Operator | Submitter | Envelope | Atomic |
|---|---|---|---|---|---|
| `Eoa` | the EOA | the EOA | the EOA | one transaction per call | no |
| `Safe` (boxed `SafeAccount { safe, submitter }`) | the Safe | its owners (threshold) | a declared EOA account | `execTransaction` delegate-calling the pinned `MultiSendCallOnly` | yes |
| Makina Caliber (DS-2b, not yet a variant) | the Caliber | its operator (e.g. a Safe) | the operator's submitter | `managePosition` / `harvest` instructions with Merkle proofs | yes |

- A strategy declares `account "<name>" { kind = "eoa" | "safe", address, submitter (Safe only), chains, reserves, gas_reserve }`. `kind = "makina"` is `E1208` until DS-2b. All positions of one strategy share one holder (`E1208`), and a Safe holder's positions sit on one chain (`E2109`), until DS-6 keys plans by chain and account.
- **EIP-7702 delegations are refused.** A holder, submitter or Safe owner whose code is a 7702 delegation to a delegate the manifest does not pin is refused at plan time and at every gate (`E7107`): delegate code can move funds or bump the nonce outside the approval, the same risk for which Safe modules are refused. The account code is committed in the intent id.
- **A Safe is pinned, not declared.** Singleton (the manifest's Safe v1.4.1: `SafeL2` on Base, `Safe` on Ethereum), proxy and singleton codehashes, owners with each owner's account code, threshold, fallback handler and nonce are observed at the plan block and committed in the approval (an owner's code is committed like the holder's and the submitter's, design §4.1). A Safe with an enabled module or a transaction guard is refused (`E7106`): either could move funds or block execution outside the approval.
- Capability flags split `PRESERVES_ORIGIN_MSG_SENDER` into `HOLDER_IS_MSG_SENDER` (EOA, Safe) and `HOLDER_IS_TX_ORIGIN` (EOA only); a call that needs `tx.origin` is refused on a Safe.
- **Standalone Weiroll and Multicall3 stop being execution targets.** Multicall3 stays for pinned batched reads; the Weiroll and Makina encoders stay for Makina. `ExecutionTarget` survives only behind the schema-1.x path and is deleted with it in DS-6 (*owner-confirmed 2026-11-30*). EIP-5792 wallet batches are deferred.
- **Makina Caliber (DS-2b).** A Caliber runs only instructions its risk manager approved. The `account` block names a hash-pinned leaf and proof artefact supplied by governance; `hpm` verifies it against the active root at the pinned block and lowers actions only to those leaves (a missing leaf is a plan-time error naming it). Every management instruction carries its paired accounting instruction; the encoder rejects a missing one. Makina source stays out of the repository (`ADR-017`).

### 2. On-chain parts: the guard only (D1)

- `HpmPostConditionGuard` is the only first-party contract. It gains exactly one mechanism in this change and no new check kind: a balance snapshot in transient storage (EIP-1153, keyed by caller, account and token) that the Safe lowering calls first in every batch, with snapshot-relative max-spend and balance-delta checks. A Safe batch's balance bounds are then exact relative to the batch's own start; with calldata pre-balances from the plan block, any inflow during the 24-hour signing window (accrual, an airdrop) would loosen every bound by exactly that inflow. Checks from `SPEC-12` §4 are added only where the enforcement table needs them, batched per release, each change a new deployment and codehash pin.
- **Reproducible build:** solc `0.8.39` pinned, no auto-detect, no CBOR metadata, `bytecode_hash = "none"`. One data-only module holds the only copy of the creation and runtime bytecode; the six other embedded copies are removed. This changes the guard's codehash once.
- **Deterministic address:** CREATE2 through the deterministic deployment proxy `0x4e59b44847b379578588920cA78FbF26c0B4956C` with salt `keccak256("hpm.HpmPostConditionGuard.v1")`. The guard has no constructor, storage or immutables, so its address is the same on every chain and anyone can deploy it.
- **Who deploys:** the owner, on Base and on Ethereum mainnet, by sending `salt ‖ initcode` to the proxy from any wallet. `hpm` never holds a deploy key (`INV-CLI-06`). Until a chain's deployment is verified, its manifest entry is `status = "predicted"` and every Safe plan there fails closed (`E6101`, "guard not deployed"). Fork proofs deploy it on the fork from a fresh funded key.

### 3. Every mandatory bound has one inclusion-time enforcement mode (`INV-DS-06`)

A step's bounds come from its provider declaration (bounds, yields with `enforced`, approvals) plus the engine's own (deadline, code identity of each call target). Lowering assigns each bound exactly one mode:

| Mode | Meaning |
|---|---|
| `BatchGuard { check }` | the guard call that closes the atomic batch checks it (deadline, codehash, beacon codehash, balance floor, max spend, balance delta, zero allowance) |
| `NativeArg { call, arg }` | an argument in the exact calldata enforces it (min-out, exact amount, deadline, recipient); accepted only when pinned and non-vacuous (a min-out of 0, an unlimited deadline or a foreign recipient are vacuous) |
| `NativeCheck { call, command }` | a protocol-native check inside the same transaction, such as a router's balance-check command |
| `Allowance { approval_call }` | max spent only: the step's own exact approval caps what the consumer can pull (ERC-4626 `mint`) |
| `SimulationGateOnly(reason)` | no on-chain point exists; allowed only for `CodeIdentityOnEoa`, `ProxyImplementationSlot`, `NativePrecompile`, `NonTokenReceipt`, `ProtocolRateOnEoa` (only for a yield the provider declares fixed-rate on a manifest-pinned target, such as Aave's 1:1 aToken) and `NoDeadlineArg` (a non-market EOA step without a deadline argument, cancelled at expiry), each backed by the fresh simulation immediately before signing |

A mandatory bound with no permitted mode refuses the step (`E7100`); the plan records the mode of every bound and the intent id commits to it.

| Bound | EOA (sequential) | Safe (atomic batch, guard last) |
|---|---|---|
| Max spent, each consumed asset | `NativeArg` on the exact amount plus an exact approval, or the exact approval alone when it caps what the consumer can pull (ERC-4626 `mint`); native value by `tx.value`; else refuse | `NativeArg` where present, plus guard snapshot max-spend |
| Min received, market yield | `NativeArg` (min-out) or `NativeCheck` (balance check); else refuse | as EOA, plus guard snapshot balance delta or floor |
| Min received, protocol-rate token | `NativeArg` if the call has one; else `SimulationGateOnly(ProtocolRateOnEoa)` for a fixed-rate yield on a manifest-pinned target; else refuse (so an ERC-4626 exit, `decrease` or `destroy`, is refused on an EOA, matching plan rule 1, while `increase` uses `mint(shares)` with `NativeArg` shares plus `Allowance`, design DD-42) | guard snapshot balance delta |
| Min received, non-token receipt (stake amount, NFT liquidity) | `SimulationGateOnly(NonTokenReceipt)` plus a `verify` read-back after the receipt | same |
| Min received, discovered yield (reward claims) | none; never spent in the same round (`E7101`) | same-batch spend up to the haircut preview share and the attributed per-leg inclusion bound. Uncovered proceeds settle into earmarks |
| Deadline | market steps: `NativeArg`, else refuse; other steps: `NativeArg` where the call has one, else `SimulationGateOnly(NoDeadlineArg)`; a transaction still pending at expiry is replaced by a 0-value self-send at its nonce under the approval's cancel fee ceiling | guard deadline in every batch |
| Recipient of value | `NativeArg`; must be the holder or a mandate-listed recipient; every address argument must come from the holder, a pinned contract, a pinned read or a declared recipient; the simulated trace may send value only to the step's call targets, approved spenders or mandate recipients | same, plus guard max-spend on outflows |
| Code identity of each target | `SimulationGateOnly(CodeIdentityOnEoa)`; the holder's own code is re-observed at every gate | guard codehash or beacon-codehash check; EIP-1967 implementation slots and B20 precompiles simulation-gated |
| Allowance residue | exact approvals: whenever the observed allowance differs from the need (larger or smaller) it is set to the need before the consumer; a residue is drift, revoked by the next plan | `approve(spender, 0)` after a consumer that may use less, plus guard zero-allowance |

**`FC-10` is scoped to atomic batches.** Every atomic batch that changes state opens with the guard's balance snapshot and ends with a guard call carrying at least one non-deadline check, or it is refused. A plain EOA cannot batch, so the guard is not used there: each EOA step needs its native argument or check, and a step without one is refused. The residual EOA risk (a proxy upgrade or adverse move between the last simulation and inclusion) is accepted only where a native bound exists, mitigated by signing immediately after a fresh simulation and by a short approval validity. A Safe is the recommended holder beyond simple positions.

### 4. Only enforced credits are spendable (`INV-DS-05`)

- A plan can spend `Reserved` inventory and on-chain-enforced `EnforcedByBound` and `GuardBatch` credits. A projected harvest leg in a Safe uses at most its haircut preview share and its enforced lower bound for that source, origin, asset and leg. A Safe binds the producer, enforcing check and exact debit call or router command to the executable ID. A prefix assertion runs after its producer and before the covered debits, with the final guard still last. Uncovered proceeds wait for a settled receipt. Settlement splits the actual proceeds before subtracting executed debits from each leg. Unspent legs keep `Harvest` earmarks and the excess on spent legs becomes `Residual`.
- An `Unenforced` yield (a reward claim on an EOA) is recorded from its receipt as earmarked proceeds for its position; the next plan spends it. Spending it in the same round is `E7101`.
- Fee-on-transfer and rebasing assets are never chained. Allowances are observed state: a leftover allowance is drift and is revoked.

### 5. Execution per holder

- **EOA, one transaction at a time (`INV-DS-07`).** Each executable is submitted alone. The next waits for a canonical receipt at the proceed depth, a re-observation of what it touches and a fresh simulation. The mandate is checked after every prefix of `hpm`'s own steps, against the history observed at each gate; a sequence that breaks it at any prefix (for example a leveraged loop) is refused on a non-atomic holder (`E7102`).
- **Safe, one batch.**
  - Inner operations are `CALL` only; `safeTxGas`, `baseGas` and `gasPrice` are zero and `gasToken` and `refundReceiver` are the zero address, so an inner failure reverts the whole transaction and consumes no Safe nonce. No other SafeTx shape is representable.
  - Owners sign the EIP-712 `safeTxHash` offline (signatures sorted ascending by owner) or call `approveHash`, which is an EOA executable under the same approval whose receipt precedes the Safe step. When the submitter is an owner, its part of the set is the submitter-is-owner form, so a leaked set cannot be submitted by anyone else; otherwise a complete set is a bearer instrument until its deadline, which the plan states. Signature handling lives in `hpm-exec` (`INV-CLI-06`). The Safe Transaction Service is not used (`ADR-001`).
  - `simulateAndRevert` is a preview only. The exact signed `execTransaction` is simulated from the real submitter before broadcast. Success is checked at Safe level (`ExecutionSuccess` / `ExecutionFailure`) and on the post-state, since MultiSend ignores ERC-20 return values.
  - A signed SafeTx stays valid until its deadline or nonce passes. The guard's deadline makes it expire on-chain; `hpm` also tracks it as an outstanding lease (recorded as exported before a signature set leaves `hpm`, recovered from the Safe's execution logs), refuses to plan over a live lease (`E8107`), treats a lease past its deadline as expired, and offers a nonce-burning rejection (`hpm apply --reject-safe-nonce`), which it prints when a gate aborts a fully signed batch.
- **Custody is unchanged.** Only `crates/hpm-exec` holds signer code; signing uses encrypted keystores or externally signed bytes, never a private-key flag.

### 6. Approval protocol (`INV-DS-11`)

| Artefact | Commits to | Excludes |
|---|---|---|
| **Intent id** | what the plan does: desired-state digest, provider module hashes, account stack (with the Safe pin and every account's code), chains, every intent with its amounts, status, flows, step bounds and their modes, reversibility, full recipient addresses, bucket inputs (earmarks or projected proceeds), state-only operations, per-asset spend ceilings | block hash and number, gas, fees, calldata, route splits |
| **Executable id** (one per EOA transaction or SafeTx) | exact bytes, sender and nonce (or SafeTx fields and `safeTxHash`), plan block number and hash, deadline, step bounds with modes, sealed code pins, guard commitment | fee fields and gas limit (*owner-confirmed 2026-11-30*) |
| **Plan approval** | `H("hpm.dev/v2/approval", intent id, executable ids in order, fee ceilings per chain, gas ceilings in order, cancel fee ceilings per chain, expires_at)`; the digest is also the run's id | — |

- `hpm apply <FILE>` requires the strategy file: it refuses an artefact whose desired-state or provider digest differs from the file's, recomputes the intent id from the artefact's canonical intent set and every executable id and the approval digest itself, refuses any mismatch (`E8100`) and gates with the file's mandate; it never trusts ids the artefact claims.
- Interactively the user types the first six hex characters of the digest `apply` computed (an attention check, not an authenticator). Non-interactively `--approve` must carry the full 32-byte digest, as schema 1.x already requires: six characters are 24 bits, which anyone able to write the artefact could grind. A run with an irreversible effect also needs `--accept-irreversible`, and a first transfer to a recipient `--accept-recipient`.
- **Validity.** `expires_at` = plan block timestamp + validity (default 1 800 s for an EOA, 86 400 s for a Safe to collect signatures). Every deadline argument and the guard deadline equal `expires_at`; past it the approval is expired (`E8101`).
- **Gate before each signature.** For executable *k*, approved against plan block *B*:
  1. the artefact and approval digests verify and *k* is the run's next step;
  2. executables before *k* are confirmed, canonical and at least the proceed depth deep (`E8103`);
  3. a fresh gate block *G* is pinned with *G* ≥ *B* and ≥ the last receipt's block, and *G* must be fresh (its timestamp within 120 s of the current time on either side; a gate timestamp from the future fails closed like an old one);
  4. the resources, balances and allowances *k* touches are re-observed at *G* and its preconditions and time gate re-evaluated (`E8102` aborts the run);
  5. the exact unsigned bytes from *k* to the end are simulated at *G*: every bound holds against measured deltas, the mandate holds at this prefix, gas stays within the approved ceiling;
  6. the bytes are signed and the exact signed envelope is simulated from the real submitter, giving a gate certificate; fees and gas limit must be within the ceilings (`E8104`);
  7. only then is the pending record written and the transaction submitted.
- `hpm apply` never re-plans: a failed gate aborts the run and the user plans again. Any change to the bytes or the intent needs a fresh plan and approval. A stuck transaction may be re-priced with the same bytes and nonce, within the fee ceiling, without a fresh approval.
- **Gas and fees.** The gas limit is the smallest non-failing limit found by simulation times 1.2, capped at the block gas limit (node estimates were too low for router swaps). Fee ceilings default to `max_fee = 3 · base_fee + priority`, overridable.
- **Chain rules.** Base steps are simulated in-process under the Base upgrade active at the gate block; B20 precompile tokens execute in `hpm-sim` (D4). A step is refused (`E7103`) when the block's upgrade is above the supported ceiling or the approval window crosses a scheduled upgrade.

### 7. Durable resource state in `state.redb` (`INV-DS-09`)

The chain stays the source of truth. `hpm-runtime` keeps only what the chain cannot tell: which instance is managed, what is in flight, and which proceeds are earmarked. One `redb` file, `Durability::Immediate`, one process at a time:

| Table | Key | Holds | Why |
|---|---|---|---|
| `meta` | name | store schema version (`E8105` on mismatch), workspace registrations | safe upgrades |
| `bindings` | chain ‖ holder ‖ resource address | resource → account, chain, type, on-chain id or derived key, `managed` flag, origin (imported or created), principal basis, last intent, finality, approved-operator scan | "which instance is mine"; a renamed workspace keeps its bindings, and a lost store is caught by on-chain discovery before any create |
| `pending` | executable id | a record written before any state-changing broadcast or export, with its receipt rules and spends, resolved from the canonical receipt | no orphaned NFT after a crash or reorg |
| `earmarks` | chain ‖ tx hash ‖ log index ‖ leg ‖ part | receipt-backed proceeds per origin and distribution leg, owned by a policy name, reservations (by run id) and spends | harvested rewards survive between rounds and policy edits |
| `runs` | approval digest (run id) | the approved artefact and the next step | `hpm apply` resumes after a crash; two plans of one intent never share a run |

The plan text named three tables; `meta` and `runs` are added (*owner-confirmed 2026-11-30*).

- **Write order** across files (there is no cross-file transaction): run written → gate → sign → signed-bytes simulation → pending `Written` → journal row with the raw signed bytes → send → journal and pending `Broadcast` → journal `Confirmed` → pending `Included` → after the settle depth, one transaction writes pending `Settled`, bindings, earmarks, spends and basis → run advances. An envelope or signature set handed out of `hpm` is recorded as `Exported` first and recovered by the holder's nonce or the Safe's execution logs. Every step is durable before the next starts, and recovery is idempotent because every key is content-derived.
- **Settlement.** The next executable may proceed after 2 confirmations; records are written after the settle depth (Base 10, Ethereum 3; 1 and 1 in the explicit local-fork mode of `ADR-003` C6). Records younger than the chain's `safe` head are re-verified by block hash at every plan; a reorged-out source drops the bindings and unspent earmarks it created and returns its pending record to `Broadcast`.
- **Earmarks** obey `received = remaining + reserved + Σ spent` on every write (kernel-checked). Spending one also requires the tokens in the observed balance, so the inventory check fails closed if they are missing.
- **Recovery.** `hpm apply` runs recovery first: an unsent pending record is abandoned and its step re-gated; a journaled but unsent transaction is re-sent or resolved by nonce; an included one is settled. A crash between rounds loses nothing because earmarks persist.

### 8. Command surface (D2)

`hpm plan`, `hpm apply`, `hpm import` and `hpm state` carry the schema-2.0.0 path. `hpm diff` is removed in DS-1. `hpm execute`, like `hpm simulate`, keeps serving schema-1.x files only and refuses schema 2.0.0; D2's removal of `execute` lands with the schema-1.x path in DS-6, so `apply` never needs a schema-1.x mode. `hpm status` (journal and sagas) stays separate from `hpm state` (bindings, pending, earmarks, runs).

## Consequences

- **Positive:**
  - Positions belong to the user's account on every holder; no executor ever holds funds or approvals.
  - Every bound of every step has a named, recorded enforcement point or the step is not offered.
  - An approval stays meaningful across receipts: the bytes are fixed and each signature is gated by a fresh simulation at a later block.
  - A crash at any point converges on restart without orphaned NFTs, lost proceeds or leftover allowances.
- **Trade-offs:**
  - A plain EOA is protected only where protocols offer native bounds, and compounding on an EOA takes two rounds and two approvals.
  - Safe plans need signature collection and a guard deployed by the owner on each chain; until then they fail closed.
  - A second durable store (`state.redb`) sits beside the execution journal, linked only by write order.
- **Follow-ups:** DS-2b adds the Caliber variant (leaf artefact verification, accounting pairing, `harvest` dispatch). DS-5 adds debt ordering and health bounds.
- **Documents amended in DS-0:** `SPEC-02` §1.1 and §3 (account layers and enforcement modes replace backends on the v2 path; `FC-10` scoped to atomic batches), `PLAN.md` §10 (`FC-10` row), `SPEC-09` (`INV-CLI-07`, commands, approval prefix), `SPEC-03` §1 item 3 (the simulated artefact is the sealed executable), `SPEC-08` (pinned batches, canonical receipts, no Safe Transaction Service), and the new `SPEC-13` (the per-action enforcement table, the approval protocol and the state lifecycle of §3 to §7 in normative spec form). The manifest pins (guard, Safe v1.4.1, `MultiSendCallOnly` and the deterministic deployer) land with the DS-0 pin work in `contracts/manifest.toml`.

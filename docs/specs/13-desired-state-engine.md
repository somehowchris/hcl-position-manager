# SPEC-13: Desired-State Engine — Enforcement, Approval & State Lifecycle

- **Spec ID**: `SPEC-13`
- **Status**: `DRAFT (DS-0, 2026-11-30)` — normative for the schema-2.0.0 path from DS-1; implementation phases DS-1 (EOA, approval, state), DS-2a (Safe), DS-3 to DS-4b (routing, policies, staked AERO)
- **Established by**: [ADR-028](../adr/028-declarative-desired-state-model.md) (desired-state model) and [ADR-029](../adr/029-accounts-enforcement-approval-and-state.md) (account layers, enforcement modes, approval gates, durable state); clock control in fork proofs by [ADR-003](../adr/003-real-eoa-ephemeral-fork-proofs.md) Amendment 1
- **Primary Crate(s)**: `crates/hpm-lowering` (enforcement assignment), `crates/hpm-runtime` (plan and apply orchestration, `state.redb`, receipts, recovery), `crates/hpm-exec` (gated signing and submission), `crates/hpm-sim` (sequence, signed-bytes and Safe-batch simulation), `crates/hpm-execution-ir` (`model` types), `crates/hpm-kernel` (gate freshness, policy math)
- **Related Specifications**:
  - [01-hcl-language.md](./01-hcl-language.md) §2.1a–§2.1c (strategy and provider grammar) and §8.3.1 (diagnostic codes)
  - [02-flow-graph-and-execution.md](./02-flow-graph-and-execution.md) §1.1, §1.3 (pipeline, diff, inventory, rounds) and §3.4 (`FC-10` scope)
  - [03-revm-and-fork-verification.md](./03-revm-and-fork-verification.md) (simulation of sealed executables, fork-proof clock control)
  - [05-protocols-and-contracts.md](./05-protocols-and-contracts.md) §3.4–§3.5 (provider contract)
  - [08-erpc-and-data-layer.md](./08-erpc-and-data-layer.md) §3.2 (pinned reads, canonical receipts)
  - [09-cli-and-api.md](./09-cli-and-api.md) (`hpm plan`, `hpm apply`, `hpm import`, `hpm state`)
  - [12-versioned-policy-and-autocompounding.md](./12-versioned-policy-and-autocompounding.md) §2.3–§2.4 (distribution legs, threshold)
- **Source**: the change [design](../../openspec/changes/declarative-desired-state/design.md) §6 (enforcement table), §7 (approval protocol) and §8 (state lifecycle); text marked *verbatim* is copied from it, and its `§` and `DD-nn` references point to that design.

---

## 1. Purpose, Scope & Invariants

The DS-0 review found three protocols of the desired-state engine undefined: how each bound of each step is enforced between simulation and inclusion, what an approval covers when a plan is a sequence of transactions checked at later blocks, and how durable state evolves across receipts, retries, crashes and reorgs. This specification defines all three for the schema-2.0.0 path. Schema-1.x plans keep `ExecutionTarget`, `ExecutionId` and `hpm execute` until DS-6.

| Id | Statement | Where it is specified |
|---|---|---|
| `INV-DS-01` | A strategy contains no action verb and no `call`. | SPEC-01 `HCL-007` |
| `INV-DS-02` | Every amount in a plan derives from a declared attribute or a pinned-block read. | SPEC-02 §1.3 |
| `INV-DS-03` | Observations and the pool snapshot for one chain share a block hash, and the approval commits to it. | SPEC-02 §1.3, SPEC-06 `ROUTE-001`, SPEC-08 `RPC-001` |
| `INV-DS-04` | Plan after apply is empty for converged changes within the declared tolerances. A due harvest or a remaining Spendable harvest share can open a policy round. | SPEC-02 §1.3, §4.7 here |
| `INV-DS-05` | A step spends only reserved inventory and on-chain-enforced credits. | SPEC-02 `FLOW-007`, §2 here |
| `INV-DS-06` | Every mandatory bound has a recorded inclusion-time enforcement mode, or the step is refused. Every atomic batch ends with the guard. | SPEC-02 `FLOW-005`, `FLOW-006`, §2 here |
| `INV-DS-07` | A non-atomic sequence satisfies the mandate at every prefix of `hpm`'s own steps, against the history observed at each gate, and advances one receipt at a time. | SPEC-02 `FLOW-007`, §3.3 here |
| `INV-DS-08` | Destroy touches only managed resources; a fungible resource is managed as a whole balance. | SPEC-02 §1.3 |
| `INV-DS-09` | No create is broadcast before its pending record is durable. | `DSE-006` |
| `INV-DS-10` | Diff is pure: equal plan inputs give an equal intent id. | SPEC-02 `FLOW-004` |
| `INV-DS-11` | A change to approved bytes or intent requires a fresh approval. | `DSE-002`, `DSE-003` |

---

## 2. Enforcement Table (`INV-DS-06`)

This section is canonical; [SPEC-02](./02-flow-graph-and-execution.md) §3.4 reproduces the modes and the matrix, and [SPEC-05](./05-protocols-and-contracts.md) §3.5 the per-action table.

### 2.1 Enforcement Modes

A step's bounds come from its provider declaration (`bound` blocks, yields with `enforced`, approvals) plus the engine's own (deadline, code identity of each call target). Lowering assigns each bound exactly one mode; the plan records it and the intent id commits to it.

| Mode | Meaning |
|---|---|
| `BatchGuard { check }` | the guard call that closes the atomic batch checks it (deadline, codehash, beacon codehash, balance floor, snapshot max spend, snapshot balance delta, zero allowance) |
| `NativeArg { call, arg }` | an argument in the exact calldata enforces it (min-out, exact amount, deadline, recipient); accepted only when pinned and non-vacuous (a min-out of 0, an unlimited deadline or a foreign recipient are vacuous) |
| `NativeCheck { call, command }` | a protocol-native check inside the same transaction, such as a router's balance-check command |
| `Allowance { approval_call }` | max spent only: the step's own exact approval caps what the consumer can pull (ERC-4626 `mint`) |
| `SimulationGateOnly(reason)` | no on-chain point exists; allowed only for `CodeIdentityOnEoa`, `ProxyImplementationSlot`, `NativePrecompile`, `NonTokenReceipt`, `ProtocolRateOnEoa` (a yield declared `rate = "fixed"` on a manifest-pinned target only) and `NoDeadlineArg` (a non-market EOA step without a deadline argument, cancelled at expiry), each backed by a fresh simulation immediately before signing |

### 2.2 Mandatory-Bound Matrix (*verbatim*, design §6.1)

A step's bounds come from its provider declaration (`bound` blocks, yields with `enforced`, approvals) plus the engine's own (deadline, code identity of every call target). `hpm_lowering::assign_enforcement` gives each bound exactly one mode by this matrix; "refuse" means `E7100` and the step is not offered.

| Bound | Yield class | EOA (sequential) | Safe (atomic batch, guard last) |
|---|---|---|---|
| Max spent (each consumed asset) | any | `NativeArg` on the exact amount argument **and** an exact approval (allowance = amount, DD-43), or `Allowance` alone when the step's exact approval caps what the consumer can pull (ERC-4626 `mint`); native value: `TxValue`. Refuse if none exists. | `NativeArg` where it exists, plus `BatchGuard` `SnapshotMaxSpend` per asset |
| Min received | `market` | `NativeArg` (min-out argument) or `NativeCheck` (router balance check); else refuse | `NativeArg` where it exists, plus `BatchGuard` `SnapshotBalanceDelta` / `BalanceFloorCheck` |
| Min received | `protocol_rate`, ERC-20 receipt | `NativeArg` if the call has one (Makina `minShares`, ERC-4626 `mint` shares); else `SimulationGateOnly(ProtocolRateOnEoa)` only for `rate = "fixed"` on a manifest-pinned target (Aave aToken); else refuse (DD-42) | `BatchGuard` `SnapshotBalanceDelta` |
| Min received | `protocol_rate`, non-token receipt (stake amount, NFT liquidity) | `SimulationGateOnly(NonTokenReceipt)` plus a post-receipt `verify` | same |
| Min received | `discovered` | none; never spent in the same round (`E7101`) | none; spending in the batch uses the simulated amount at the pinned block (`GuardBatch` credit), protected by revert on insufficient balance and the guard floors |
| Deadline | `market` steps | `NativeArg` (deadline argument); else refuse | `BatchGuard` deadline (every batch) |
| Deadline | other steps | `NativeArg` when the call has a deadline argument; else `SimulationGateOnly(NoDeadlineArg)`: signing happens right after the gate, and a transaction still pending at `expires_at` is cancelled by a 0-value self-send at its nonce (DD-42) | `BatchGuard` deadline (every batch) |
| Recipient of value (claim, swap, withdraw, transfer) | any | `NativeArg` (the address is in the bytes); must equal the holder or a mandate-listed recipient; every address argument passes the provenance check (`E3108`) and the simulated trace passes the outflow allowlist (`E7105`, DD-44) | same, plus `BatchGuard` `SnapshotMaxSpend` on outflows |
| Code identity of each call target | any | `SimulationGateOnly(CodeIdentityOnEoa)`; the holder's own code is re-observed at every gate (an EIP-7702 delegation to an unpinned delegate is `E7107`) | `BatchGuard` `CodehashCheck` (non-proxy, clones) / `BeaconCodehashCheck` (beacon proxies); EIP-1967 implementation slots `SimulationGateOnly(ProxyImplementationSlot)`; B20 `SimulationGateOnly(NativePrecompile)` plus the upgrade-window rule |
| Allowance residue | any | exact approvals; a residual allowance after the round is drift and is revoked by the next plan (shown in the plan) | `approve(spender, 0)` after a consumer that may use less, plus `BatchGuard` `ZeroAllowanceCheck` for every approval in the batch |
| Health | — | out of scope (no debt in DS-1 to DS-4b); a withdrawal while the holder has debt is refused by a precondition | same |

No row needs a new check kind (DD-19). On a Safe the balance bounds are measured from the guard's transient snapshot taken by the batch's first inner call, so an inflow between plan and inclusion (accrual, an airdrop, a donation) neither loosens nor tightens them: `SnapshotBalanceDelta` checks `post − snapshot ≥ min`, `SnapshotMaxSpend` checks `snapshot − post ≤ max`. The latter measures the net decrease over the batch. An inflow within the batch can offset an outflow. Each payout’s exact amount comes from its sealed ERC-20 transfer calldata. The calldata pre-balance sections (`BalanceDelta`, `MaxSpend`) stay for schema-1.x bundles only. `BalanceFloorCheck` is an absolute floor and needs no snapshot.

### 2.3 Per Provider Action (*verbatim*, design §6.2)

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

#### Requirement: `DSE-001` Refuse What Cannot Be Enforced
Lowering SHALL assign every mandatory bound of a step exactly one permitted mode from §2.1 by the matrix of §2.2, SHALL record it in the plan and in the intent id, and SHALL refuse a step with any mandatory bound that has no permitted mode (`E7100`).

##### Scenario: ERC-4626 exit on an EOA
- **GIVEN** an EOA holder whose desired `erc4626.vault_position` amount is lowered
- **WHEN** `hpm plan` assigns enforcement modes
- **THEN** the `decrease` is `refused E7100`, because ERC-4626 has no native share cap on exit and the yield is variable-rate, and no executable is emitted for it.

##### Scenario: Aave supply on an EOA
- **GIVEN** an EOA holder supplying USDC to Aave v3
- **WHEN** `hpm plan` assigns enforcement modes
- **THEN** max spent is `NativeArg` on `amount` plus an exact approval, the aToken receipt is `SimulationGateOnly(ProtocolRateOnEoa)` because the yield is declared fixed-rate on a manifest-pinned target, and the deadline is `SimulationGateOnly(NoDeadlineArg)` with cancel-at-expiry.

---

## 3. Approval Protocol (`INV-DS-11`)

### 3.1 Artefacts (*verbatim*, design §7.1)

- **Intent id** (§5.4.4): what the plan does, independent of bytes, fees and block.
- **Executable** (`SealedExecutable`): one transaction (EOA) or one SafeTx (Safe), exact bytes at the plan block; **executable id** (§5.8) excludes fees and gas limit (DD-05).
- **Plan approval** (`PlanApproval`): `digest = H("hpm.dev/v2/approval", intent_id, executable ids in order, fee ceilings per chain, gas ceilings in order, cancel fee ceilings per chain, expires_at_unix)`. The digest is also the run's `RunId`. Interactively, `apply` shows the plan and the user types the first 6 hex characters of the digest that `apply` computed itself; that is an attention check, not an authenticator. Non-interactively, `--approve` must carry the full 32-byte digest (DD-36).
- **Plan artefact** (`PlanArtifact`, JSON, `schema = "hpm.plan/2"`): everything above plus the canonical `IntentSet`, the rendered views and simulation results. `apply <FILE>` compiles the file, requires its desired and provider digests to equal the artefact's, recomputes the intent id from `intent_set`, every executable id and the approval digest, and refuses any mismatch (`E8100`); it gates with the file's mandate. Nothing the artefact claims about ids is trusted.
- **Gate certificate** (`GateCertificate`): the result of simulating one executable's exact bytes at a gate block after the plan block.

*Summary table (from ADR-029 §6; not part of the verbatim design text):*

| Artefact | Commits to | Excludes |
|---|---|---|
| **Intent id** | what the plan does: desired-state digest, provider module hashes, account stack (with the Safe pin and every account's code), chains, every intent with its amounts, status, flows, step bounds and their modes, reversibility, full recipient addresses, bucket inputs (earmarks or projected proceeds), state-only operations, per-asset spend ceilings | block hash and number, gas, fees, calldata, route splits |
| **Executable id** (one per EOA transaction or SafeTx) | exact bytes, sender and nonce (or SafeTx fields and `safeTxHash`), plan block number and hash, deadline, step bounds with modes, sealed code pins, guard commitment | fee fields and gas limit (*owner-confirmed 2026-11-30*, design DD-05) |
| **Plan approval** | `H("hpm.dev/v2/approval", intent id, executable ids in order, fee ceilings per chain, gas ceilings in order, cancel fee ceilings per chain, expires_at)`; the digest is also the run's id | — |

### 3.2 Validity (*verbatim*, design §7.2)

`--validity` sets `expires_at = plan block timestamp + validity`: default 1 800 s for an EOA holder, 86 400 s for a Safe (signature collection). Every deadline argument in the bytes and the guard deadline equal `expires_at`. The approval is expired when the gate block's timestamp or the local clock passes `expires_at` (`E8101`). An EOA transaction without a deadline argument that is still pending after `expires_at` is cancelled (DD-42); a Safe batch expires on chain through the guard's deadline.

### 3.3 Gate Before Each Signature (*verbatim*, design §7.3)

For executable `k` of an approved run:
1. The artefact matches the strategy file and its ids and approval digest recompute (DD-36); `k` is the run's `next_step`.
2. Executables `0..k` are confirmed in the journal, canonical, and at least `proceed_confirmations` deep (`E8103`).
3. Pin a fresh gate block `G` (`ObservationTip` default) with `G.number ≥` the plan block and the last receipt block; `evaluate_gate_freshness(plan_block, G, G.timestamp, now, max_gate_age = 120 s)` must be `Fresh` (the bound is two-sided: `G.timestamp` more than 120 s before or after `now` is `Stale`, §5.6).
4. Re-observe the resources, balances, allowances, NFT custody and account code (holder, submitter, Safe owners) that `k` touches at `G`; re-evaluate its preconditions and gate. An executable that creates a resource or writes an attribute re-reads at `G` the code pins of every desired attribute of the resource it creates and of every attribute it writes, a named pool's code and its implementation's at the same block (§5.1 step 3), so a pin that fails between plan and gate stops a stake `create` or a standalone `update "allocation"` before it is signed (revision 5.2, P1-4). An executable of a `followed_by` group is gated on the whole group: the attributes the group's updates write must still be observed `Known` at `G`, a named pool's code pin and its implementation's included, and the preconditions of the group's updates must still hold at `G` (revision 5.1, P1-1 and its review), so on an EOA a pin or a gauge check that fails between plan and gate stops the `increase` before it is signed, not only the `allocate` after it. A `Transfer` executable re-reads its cap's window at `G` (§5.2, §5.3.1): the window's logs plus this executable's transfers to the same recipient address and asset (on a Safe, every such transfer of the batch) must not exceed the cap. Earlier executables of the run are confirmed in the logs by then, so a transfer that landed after the plan and by `G`, from this run or any other process, counts (revision 5.1 review). The cap bounds `hpm`’s own payouts against the history observed at the gate block. The sealed ERC-20 transfer calldata fixes each payout amount on both holders. A Safe also applies a batch-wide net-spend bound per asset. The next plan counts transfers another process makes after the gate block. A failure aborts the run with the reason (`E8102`, or `E7107` for a new delegation); the user re-plans.
5. `simulate_suffix(from_step = k)` at `G` with the exact unsigned bytes: every `StepBound` holds against measured deltas, the mandate holds at this prefix (INV-DS-07), gas used ≤ the approved gas ceiling. For an atomic batch spending projected proceeds, reconcile its simulated proceeds against executed debits by source, origin, asset and leg (§5.3.5). Per-leg undercoverage aborts before signing with `E8102`. Plan simulation performs the same reconciliation at step 15.
6. Sign (EOA keystore, or import external signature / Safe signatures); `simulate_signed` on the exact signed bytes from the real submitter returns the certificate and trace of that exact simulation. Decode its proceeds with the rules re-derived from the approved plan and compiled strategy. Fees and gas limit must be within ceilings (`E8104`). Signed simulation repeats the same coverage check using those proceeds before broadcast.
7. `verify_executable_gate` builds the sealed `ExecutableAuthorization`; only then `write_pending` (`Written { signed_tx_hash }`), then `submit_executable` (journal row with the raw bytes, then send). This order is the only one (§5.3.8, §8.1).

A change to the bytes or the intent always needs a fresh plan and approval. A stuck transaction may be re-priced (same bytes and nonce, fee within the ceiling) without one.

*Clarification (not part of the verbatim design text; it follows from steps 3 to 6 above and Kernel C's `evaluate_gate_freshness`):* **How a certificate bound to block B gates at block G.** The approval commits the executable's exact bytes and the plan block `B`; it never commits a later block. A gate certificate is a separate artefact made at a fresh gate block `G` with `G ≥ B` and `G ≥` the previous receipt's block. It is valid evidence for signing executable `k` only if (a) it simulates exactly the approved bytes (unsigned at step 5, then the signed envelope from the real submitter at step 6), (b) every `StepBound` approved for `k` holds against the deltas measured at `G`, (c) the mandate holds at the prefix ending in `k`, (d) `G` is fresh (its timestamp within 120 s of `now` on either side, by `evaluate_gate_freshness`; a gate block from the future fails closed like an old one), and (e) the approval has not expired at `G`. A gate never widens what was approved: a bound that would only hold with different bytes or a different intent fails the gate, and the user must plan and approve again.

### 3.4 Holder Specifics (*verbatim*, design §7.4)

- **EOA.** One executable at a time; the next one is gated only after the previous receipt (INV-DS-07). `--unsigned-out` writes the pending record as `Exported { nonce }`, then exports the next envelope and its gate certificate; `--submit-signed` re-runs step 6 on the returned bytes. If the external wallet broadcast the transaction itself, recovery finds it by nonce (§8.5).
- **Safe.** One executable (the batch). `hpm apply` writes a `SafeSigningRequest` and collects `OwnerSignature`s from `--sign-safe-as <keystore>` (repeatable) and `--safe-signatures <file>`; `approveHash` is an alternative per owner. When the submitter is an owner its signature is `SubmitterIsOwner`, so the set is valid only in a transaction it sends. When the threshold is met, the submitter's `execTransaction` is gated (step 5 and 6 from the submitter) and broadcast. `safeTxGas = gasPrice = 0`, so an inner failure reverts the whole transaction and consumes no nonce. A signed SafeTx is tracked as an outstanding lease until executed, rejected or expired by its guard deadline; a new plan over a live lease is refused (`E8107`). A complete signature set handed out of `hpm` is recorded as `Exported` first and recovered from the Safe's `ExecutionSuccess`/`ExecutionFailure` logs for its `safeTxHash` (§8.5).

#### Requirement: `DSE-002` Fresh Gate Before Every Signature
Before signing executable `k` of an approved run, `hpm apply` SHALL pin a fresh gate block at or after the plan block and the last receipt, re-observe what `k` touches, re-evaluate its preconditions and time gate, simulate the exact approved bytes from `k` to the end, sign, and simulate the exact signed envelope from the real submitter; any failure SHALL abort the run without signing or broadcasting (`E8102`, `E8104`, `E7107`).

##### Scenario: Balance spent elsewhere
- **GIVEN** an approved EOA run whose second executable supplies 25 000 USDC, and the holder sends part of that USDC elsewhere after the first receipt
- **WHEN** `hpm apply` gates the second executable
- **THEN** the gate simulation fails, the run aborts with `E8102`, nothing is signed, and the user is told to plan again.

##### Scenario: Previous step not yet deep enough
- **GIVEN** an approved EOA run whose first receipt has one confirmation and a proceed depth of two
- **WHEN** `hpm apply` reaches the second executable
- **THEN** it waits (`apply.awaiting_depth`) and gates only after the second confirmation; gating early is `E8103`.

#### Requirement: `DSE-003` Apply Recomputes the Approval
`hpm apply <FILE>` SHALL compile the strategy file, refuse an artefact whose desired or provider digest differs (`E8100`), recompute the intent id, every executable id and the approval digest from the artefact's canonical intent set and executables, compare them with the approval evidence (the full digest non-interactively, the first six hex characters interactively), and use the file's mandate for every gate; it SHALL trust no id the artefact claims.

##### Scenario: Edited artefact
- **GIVEN** a plan artefact whose recipient address was edited by hand after `hpm plan`
- **WHEN** `hpm apply --non-interactive strategy.hcl --plan plan.json --approve 0x<digest printed by plan>` runs
- **THEN** the recomputed digest differs, `apply` refuses with `E8100`, and nothing is signed.

#### Requirement: `DSE-004` Approval Validity Window
Every deadline argument and the guard deadline SHALL equal the approval's `expires_at` (the plan block timestamp plus the validity: default 1 800 s for an EOA, 86 400 s for a Safe); after it, no executable of the run SHALL be gated or signed (`E8101`), a still-pending EOA transaction without a deadline argument SHALL be cancelled by a 0-value self-send at its nonce under the approval's cancel fee ceiling, and a signed Safe batch SHALL revert on chain through the guard's deadline.

##### Scenario: Expired approval
- **GIVEN** an approved EOA run whose `expires_at` has passed before its second executable is gated
- **WHEN** `hpm apply` resumes the run
- **THEN** it refuses with `E8101` and the user plans again.

#### Requirement: `DSE-005` Outstanding Safe Transactions
A signed SafeTx SHALL be tracked as an outstanding lease from the moment its signature set exists or leaves `hpm` until it is executed, rejected or expired by its guard deadline; a new plan over a live lease SHALL be refused (`E8107`), and when a gate aborts a fully signed batch `hpm apply` SHALL print the nonce-burning rejection (`hpm apply --reject-safe-nonce <n>`).

##### Scenario: Gate fails after signing
- **GIVEN** a 2-of-3 Safe batch with both signatures collected and a gate that fails before submission
- **WHEN** `hpm apply` aborts the run
- **THEN** it prints `--reject-safe-nonce <n>`, the lease stays outstanding, and `hpm plan` refuses to plan over it with `E8107` until the rejection lands or the guard deadline passes.

---

## 4. State Lifecycle (`INV-DS-09`)

The chain stays the source of truth. `hpm-runtime` keeps only what the chain cannot tell: which instance is managed, what is in flight, and which proceeds are earmarked. One `redb` file (`<data-dir>/state.redb`), `Durability::Immediate`, one process at a time (a second process gets `StateError::Locked`).

### 4.1 Tables

| Table | Key | Holds | Why |
|---|---|---|---|
| `meta` | name (`"schema_version"`, `"workspace:<name>"`) | store schema version (`E8105` on mismatch), workspace registrations | safe upgrades |
| `bindings` | `chain_id ‖ holder ‖ resource address` | resource → account, chain, type, on-chain id or derived key, `managed` flag, origin (imported or created), principal basis, last intent, finality, approved-operator scan | "which instance is mine"; a renamed workspace keeps its bindings, and a lost store is caught by on-chain discovery before any create |
| `pending` | executable id | a record written before any state-changing broadcast or export, with its receipt rules and spends, resolved from the canonical receipt | no orphaned NFT after a crash or reorg |
| `earmarks` | `chain_id ‖ tx_hash ‖ log_index ‖ leg ‖ part` | receipt-backed proceeds per origin and distribution leg, owned by a policy name, with reservations (by run id) and spends | harvested rewards survive between rounds and policy edits |
| `runs` | approval digest (`RunId`) | the approved artefact and the next step | `hpm apply` resumes after a crash; two plans of one intent never share a run |

The plan text named three tables; `meta` and `runs` are added (*owner-confirmed 2026-11-30*, design DD-13). Earmarks obey `received = remaining + reserved + Σ spent` on every write (kernel-checked).

### 4.2 Write Order Across Files (*verbatim*, design §8.1)

```
runs: Written ─► gate ─► sign ─► simulate_signed ─► pending: Written{signed_tx_hash}
   ─► journal: reserve nonce + row with the raw signed bytes ─► send ─► journal: Broadcasted
   ─► pending: Broadcast ─► journal: Confirmed (receipt canonical) ─► pending: Included
   ─► (settle_confirmations) ─► state.redb single txn: pending Settled + binding + earmarks + spends + basis
   ─► runs: next_step / Finished
external signing:  runs ─► gate ─► pending: Exported{nonce} ─► envelope file ─► (signed bytes back) ─► simulate_signed ─► journal ─► send
```

Every arrow is durable before the next starts (`Durability::Immediate`). Recovery is idempotent: pending is keyed by executable id, runs by `RunId`, earmarks by `(chain, tx_hash, log_index, leg, part)`, bindings by `(chain, holder, resource address)`.

*Summary (not part of the verbatim design text; design DD-12 and DD-35):* **Settlement.** The next executable may proceed after `proceed_confirmations` (default 2); records are written after `settle_confirmations` (Base 10, Ethereum 3; `{1, 1}` in the explicit local-fork mode of ADR-003 C6). Records younger than the chain's `safe` head are re-verified by block hash at every plan.

### 4.3 Pending State Machine (*verbatim*, design §8.2)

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

### 4.4 Bindings (*verbatim*, design §8.3)

Created at settlement of a create (derived: key digest; bound: id from `binds`), or by `hpm import`. Keyed by chain, holder and resource address (DD-40). `basis` is updated at settlement of quantity transitions (+delta, −delta) and lowered to `min(basis, observed)` by the diff. `management = Unmanaged` after an `Unmanage` state op (applied by `apply` with no transaction) and after `hpm state forget`. `Finality::Settled` becomes `Final` once its block is at or below the chain's `safe` head; until then every plan re-verifies the block hash (`unsettled_sources`).

### 4.5 Earmarks (*verbatim*, design §8.4)

Created at settlement of a harvest receipt (one `Harvest` earmark per proceed and leg, §5.4.2 step 1), of a swap receipt with surplus (`Residual`, measured per receipt and output token and split over the buckets, then over the sources of their swapped inputs, each `locked_to` its bucket's destination, §5.3.5), and of an atomic batch that spent projected proceeds (DD-32: each executed debit is recorded against its own leg; an unspent leg share remains `Harvest` and a spent leg’s remainder becomes `Residual`). `Unsettled` until the receipt block is `settle_confirmations` deep, then `Spendable`. A run reserves the exact amounts it consumes when it starts (`reserve_earmarks(run_id, …)`); settlement of the spending transaction records `EarmarkSpend`s and marks a fully used earmark `Exhausted`; an aborted run releases only its own reservations. A policy edit re-splits unspent earmarks, and a removed policy, or a source that is removed or detached, releases them (DD-39; a detached source releases only its own), each recorded as a spend so the conservation invariant still holds. A released or exhausted earmark keeps its record, so `last_harvest` (§5.4.2) still sees it. The inventory check (`earmarked ≤ observed`) fails closed if tokens are missing, which also protects a provisional earmark whose source was reorged out.

### 4.6 Crash Points and Recovery (*verbatim*, design §8.5)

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

Every row is covered deterministically by a named failpoint (`hpm-runtime` feature `failpoints`, compiled only for tests: `hpm-cli`'s dev-dependency enables it, so the `hpm` binary built for `cargo test` honours `HPM_FAILPOINT=<name>`; release builds do not contain it). Fork proofs kill the process only where it is blocked: on `apply.awaiting_depth` in local-fork mode, or after `--no-wait` returns.

### 4.7 Reorgs and Retries (*verbatim*, design §8.6)

- The observation executor verifies every pinned header is canonical at the end of observation; the router asserts its snapshot hash equals the observation's.
- A reorg that removes an included transaction returns its pending record to `Broadcast`; the journal's existing `Reorged`/`Replaced` handling decides whether it lands again.
- A reverted transaction aborts the run; the next plan re-derives everything from chain state.
- Records younger than the `safe` head are re-verified by block hash at every plan and dropped if reorged out.

#### Requirement: `DSE-006` Pending Record Before Broadcast (`INV-DS-09`)
No state-changing executable SHALL be broadcast, and no envelope or signature set SHALL leave `hpm`, before its pending record (`Written` or `Exported`) is durable in `state.redb`; the journal row with the raw signed bytes SHALL be durable before the send.

##### Scenario: Crash after the pending write
- **GIVEN** a run killed by the failpoint between the pending write and the journal reservation of a mint
- **WHEN** `hpm apply` restarts
- **THEN** recovery marks the pending record `Abandoned`, resumes the step with a fresh gate, and at most one mint is ever broadcast.

##### Scenario: Wallet broadcasts an exported envelope itself
- **GIVEN** an envelope exported with `--unsigned-out` (pending `Exported`) that the user's wallet signed and broadcast directly
- **WHEN** `hpm apply` runs recovery
- **THEN** it finds the transaction by the holder's nonce, marks it `Included` if the bytes match (else `Dropped(NonceConsumedByOther)` and the run aborts), and settles it.

#### Requirement: `DSE-007` Crash Recovery Converges
`hpm apply` SHALL run recovery before any new work, and every crash point of §4.6 SHALL converge on restart without an orphaned NFT, a lost proceed or a leftover allowance; every key SHALL be content-derived so recovery is idempotent, and each crash point SHALL be reachable deterministically by a named failpoint compiled only into test builds.

##### Scenario: Killed between mint and binding
- **GIVEN** a CL mint whose receipt is canonical and a process killed before settlement
- **WHEN** `hpm apply` restarts
- **THEN** settlement decodes the token id from the receipt's ERC-721 mint, writes the binding, and the next plan stakes the position.

##### Scenario: Killed between EOA compounding rounds
- **GIVEN** a settled claim whose proceeds are earmarked and a process killed before the spending round
- **WHEN** `hpm plan` runs again
- **THEN** it builds buckets from the earmarks and nothing is lost.

#### Requirement: `DSE-008` Reorgs Return Records to In-Flight
A reorg that removes an included or settled-but-not-final transaction SHALL return its pending record to `Broadcast` and SHALL drop the bindings and unspent earmarks it created; spending an earmark SHALL additionally require its tokens in the observed balance, so a provisional earmark whose source was reorged out fails closed.

##### Scenario: Harvest receipt reorged out
- **GIVEN** a harvest whose receipt settled but whose block is younger than the `safe` head and is then reorged out
- **WHEN** `hpm plan` re-verifies unsettled sources
- **THEN** the harvest's unspent earmarks are dropped, its pending record returns to `Broadcast`, and no bucket spends them.

#### Requirement: `DSE-009` Earmark Conservation
Every earmark write SHALL keep `received = remaining + reserved + Σ spent`; a run SHALL reserve the exact amounts it consumes when it starts, an aborted run SHALL release only its own reservations, and a policy edit or removal SHALL re-split or release unspent earmarks as recorded spends (`W6114`).

##### Scenario: Attempted over-spend of an earmark
- **GIVEN** an earmark of 100 units with 60 reserved by an active run
- **WHEN** a second plan tries to spend 50 units from it
- **THEN** only 40 units are spendable, and the inventory check blocks the rest with `E6105`.

---

## 5. Failure Modes

| Failure | Detection | Response |
|---|---|---|
| Mandatory bound without an enforcement point | lowering (§2) | `E7100`; step refused, no executable |
| Unenforced credit spent in its round | flow arena credit classes | `E7101`; consumer moves to the next round |
| Mandate broken at a prefix of an EOA sequence | sequence simulation | `E7102`; sequence refused |
| Artefact or digest mismatch | `apply` recomputation (§3) | `E8100`; nothing signed |
| Approval expired | gate (§3.2) | `E8101`; re-plan |
| Gate fails (state moved, precondition, simulation) | gate (§3.3) | `E8102`; run aborted, re-plan |
| Executable out of order or predecessor not deep enough | gate (§3.3) | `E8103`; wait or abort |
| Fee or gas above the approved ceiling | signed-envelope simulation | `E8104`; not broadcast |
| Store version mismatch | `StateStore::open` | `E8105`; refuse to run |
| Safe signatures insufficient or invalid | Safe signing (§3.4) | `E8106`; not submitted |
| Live outstanding Safe transaction | plan and gate | `E8107`; offer `--reject-safe-nonce` |
| New recipient or irreversible effect not accepted | `apply` acceptances | `E8108`, `E8109`; nothing signed |
| Crash at any point | recovery (§4.6) | converge; no double create (`INV-DS-09`) |
| Reorg of an unsettled source | plan re-verification (§4.7) | records returned to `Broadcast`, earmarks dropped |

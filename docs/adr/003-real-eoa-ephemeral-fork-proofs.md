# ADR-003: Local REVM Simulation & Real-EOA Ephemeral Fork Proofs (No Impersonation)

- **Status:** Accepted (2026-11-28); **Amended 2026-11-30** (Amendment 1, owner decision D7: local clock control; revised the same day after the DS-0 reviews: policy-threshold gates, explicit local-fork mode, parity by re-execution, the single funding source)
- **Date:** 2026-11-28 (original row in `STATE.md` §4); amendment 2026-11-30
- **Deciders:** HPM owner (D7) and HPM Architecture
- **Related:** [STATE.md §4](../../STATE.md#4-recent-decisions-log-adrs) (original row), [SPEC-03 §1 and §4](../specs/03-revm-and-fork-verification.md), [ADR-028](028-declarative-desired-state-model.md), [ADR-029](029-accounts-enforcement-approval-and-state.md), [Desired-state plan §9 (D7)](../../openspec/changes/declarative-desired-state/IMPLEMENTATION_PLAN.md), [Desired-state design §11.4](../../openspec/changes/declarative-desired-state/design.md)

> ADR-001 to ADR-025 are recorded as rows in `STATE.md` §4. This ADR was promoted to a file on 2026-11-30 because the D7 amendment carries conditions that a table row cannot hold. The row stays and links here; this file is canonical from that date.

---

## Context

`hpm` proves what it will sign in two independent ways. The in-process simulator (`hpm-sim`, REVM) predicts the outcome of the exact lowered bytes. Ephemeral Foundry fork proofs (`crates/hpm-fork-proofs`) then execute the same bytes as real signed transactions on a local fork of Ethereum or Base and compare the mined result with the prediction.

A fork proof is worthless if it reaches a state the real account could never reach. Impersonation (`vm.prank`, `anvil_impersonateAccount`) skips the signature check, so a proof can pass for an account whose key never signed anything. Balance and storage cheats (`anvil_setBalance`, `anvil_setStorageAt`, `vm.deal`, `vm.store`) skip token accounting, so a proof can pass on balances no transfer ever produced and mask share-price or proxy invariants.

The declarative desired-state work (`ADR-028`, `ADR-029`) adds behaviour that depends on time:

- the aero.xyz voter allows one allocation change per stake every 47 hours, and a call inside that window reverts;
- a fixed AERO stake can be extended at most once per week;
- every approved plan carries a deadline, and a Safe batch must revert on-chain once that deadline has passed.

On a fork these gates can only be crossed by waiting in real time (days) or by advancing the fork's clock. The DS-0 staking spike (`scripts/base-anvil/aero_stake_spike.sh`, 26 checks in its first run; 27 once it also showed the term gate closed at the head) needed `evm_increaseTime` for both aero gates and flagged that the original ADR was silent on it.

## Decision

### 1. Original decision (2026-11-28, unchanged)

1. Every transaction is simulated **locally in-process** (REVM) before approval. External simulation APIs are forbidden (`ADR-001`, `SPEC-03` §1).
2. End-to-end proofs run on **ephemeral local forks** with **real ECDSA-signed transactions** from funded local keys, through the exact compiled calldata the product would sign. The node's genesis account #0 is the **single permitted funding source**: it only ever sends signed transfers and swaps to fresh keys. Every other genesis account is unused, and no genesis account may be a holder, owner, submitter, trader or recipient: on a Base mainnet fork they carry EIP-7702 delegations, and `base-anvil`'s activation admin defaults to account #5.
3. **Zero impersonation.** Never `vm.prank`, `vm.startPrank`, `anvil_impersonateAccount`, `anvil_autoImpersonateAccount`, `hardhat_impersonateAccount` or `--auto-impersonate`.
4. **Zero state cheats** in execution proofs. Never `anvil_setBalance`, `anvil_setStorageAt`, `anvil_setCode`, `anvil_setNonce`, `anvil_dealERC20`, `anvil_setERC20Allowance`, `vm.deal`, `vm.store` or `vm.etch`. Assets are acquired by signed transfers and swaps on the fork. Storage mutation is allowed only in explicitly labelled synthetic unit fixtures, never in a fork proof.

### 2. Amendment 1 (2026-11-30, D7): local clock control

Fork proofs **may advance the clock of a local fork node**, under all of these conditions:

| # | Condition |
|---|---|
| C1 | **Methods.** Only `evm_increaseTime(seconds)` immediately followed by `evm_mine`, and `evm_mine` alone to produce empty blocks (for example to reach a confirmation depth). |
| C2 | **Forward only.** `seconds > 0`. `evm_setNextBlockTimestamp`, `evm_setTime`, `anvil_setTime`, `anvil_mine` with a timestamp interval, and any backwards move stay forbidden, as do `anvil_setBlockTimestampInterval` (it jumps the clock on a plain `evm_mine`), `hardhat_mine` with an interval, and `evm_snapshot`/`evm_revert`, `anvil_snapshot`/`anvil_revert`, `anvil_reset` and `anvil_loadState` (each can move the clock and the state backwards). A fixed start time needs a further amendment. |
| C3 | **Local forks only.** The call goes to the loopback RPC of a node the harness spawned (stock `anvil` or the pinned `base-anvil`). It never goes through eRPC, whose method allowlist rejects `evm_*` and `anvil_*` (`infra/erpc/erpc.yaml`), and never to a shared or remote endpoint. |
| C4 | **One call site.** In Rust, only `crates/hpm-fork-proofs/src/clock.rs` (`ChainClock`) may issue clock RPCs. Production crates (`crates/**` and `bins/**` outside that file) never do. Spike and evidence scripts under `scripts/` follow C1 to C3 and C5. |
| C5 | **Tied to a named gate, with evidence from both sides.** Every advance crosses one of three gate kinds. (a) A protocol time gate (aero allocation cooldown, aero term-extension week): the step fails with the expected error before the advance and succeeds after it. (b) An approval deadline: the step is valid before the advance and reverts with the expected error (for example the guard's `DeadlineExpired`) after it. (c) A policy threshold for rewards that accrue per second (gauge emissions of a staked CL position): `hpm plan` shows no harvest due before the advance and a due harvest after it, and the advance is no longer than the duration the fact proofs measured for the fixture. The proof log records the gate kind, the seconds advanced and the block number and timestamp before and after. |
| C6 | **No warped certificates; fork mode is explicit.** A simulation certificate or approval made on a warped fork is evidence for that fork only. Only an explicit local-fork configuration (`[runtime] mode = "local-fork"`), accepted when every RPC URL is loopback, the node reports `web3_clientVersion` `anvil/…` and the chain id matches, makes the runtime read time from the chain head (`ClockSource::ChainHead`), pin `latest` and settle after one confirmation; it is never inferred from a URL, because the production eRPC gateway is loopback too. Production keeps wall-clock time combined with the gate block's timestamp. |
| C7 | **Fee accrual is earned, not warped.** Trading-fee accrual in a proof (sAERO voting revenue, pool fees) comes from real swaps signed by a second funded key and from mined blocks, never from a clock jump. Only rewards that the protocol pays per second of elapsed time may cross a threshold by an advance, under C5 (c). |
| C8 | **Closed allowlist.** In fork-proof code (`crates/hpm-fork-proofs/**`, `bins/**/tests/fork_*`) and `scripts/**/*.sh` and `scripts/**/*.py`, every `anvil_*`, `hardhat_*`, `tenderly_*` and `evm_*` RPC method and every Forge `vm.*` cheatcode is forbidden except `evm_increaseTime` and `evm_mine` under C1 to C5. The names in §1 and C2 are examples, not the rule: the pinned `base-anvil` (v1.5.1) also accepts the `hardhat_*` and `tenderly_*` aliases of the state cheats (`hardhat_setBalance`, `tenderly_setBalance`, `anvil_addBalance` and its aliases, `hardhat_setStorageAt`, `hardhat_setCode`, `hardhat_setNonce`, `evm_setAccountNonce`, `hardhat_dealERC20`, `anvil_setERC20Balance`, `hardhat_autoImpersonateAccount`, `anvil_impersonateSignature`), `hardhat_mine`, `evm_mine_detailed`, `anvil_increaseTime`, `anvil_setNextBlockTimestamp`, `evm_snapshot`/`evm_revert`, `anvil_snapshot`/`anvil_revert`, `anvil_reset`, `anvil_loadState`/`hardhat_loadState` and `anvil_setBlockTimestampInterval`/`anvil_removeBlockTimestampInterval`, which reach the same states as the listed cheats or rewind the clock. `eth_sendUnsignedTransaction`, which sends a transaction from any account without a signature, is impersonation under an `eth_` name and is forbidden everywhere. Code that talks to a local dev node lives in fork-proof code, where this allowlist applies in full; elsewhere in `crates/**`, `bins/**` and `tests/e2e/**` the named cheats, their aliases and every clock method are banned by name. Allowing another method needs a further amendment. |

Everything in §1 stays forbidden without exception, and C8 closes the list: a method that is not named anywhere is forbidden too. In particular the amendment does not permit impersonation, balance, storage, code or nonce cheats, `--auto-impersonate`, or funding through anything other than signed transactions.

### 3. Why clock control is safe

1. **It cannot forge authority or assets.** `evm_increaseTime` changes only the timestamp of the next mined block. It changes no balance, allowance, code, storage slot, nonce or sender. Every state change in the proof still comes from a real signed transaction executed by the contracts' own code.
2. **It only shortens a wait.** Forward-only time on a fork is the same state a patient user reaches on the real chain by waiting, with no other transactions in between. Impersonation and balance cheats reach states the account can never reach; a clock advance reaches one it reaches by waiting.
3. **Timestamps stay monotone.** Forbidding backwards moves and absolute timestamps keeps block timestamps non-decreasing, so a proof cannot replay a passed deadline or reopen a closed window.
4. **Each advance is checked from both sides.** Condition C5 makes the proof show the gate holding before the advance and opening after it, so a mis-sized advance or a wrong gate fails the proof instead of passing silently.
5. **It cannot leak into production.** The eRPC gateway rejects the methods (C3), only one harness module may call them (C4), and the policy scanners enforce both (Consequences).

**Known limits.** A clock jump without trades leaves time-weighted state frozen: TWAP observations do not move and oracle feeds may become stale. Proofs must not assert TWAP-derived prices or oracle freshness across an advance. Where the plan needs a reference price after an advance, it re-observes and fails closed if the price is unavailable (`E6107`). Protocol accounting that a keeper refreshes may also go stale: Makina's `caliberStaleThreshold` is 48 hours at the pin block and no keeper runs on a fork. The DS-0 fact proofs establish whether a vault deposit still succeeds after a 47-hour and a one-week advance; if it does not, the executed proofs run vault legs before any advance.

## Consequences

- **Positive:**
  - The 47-hour allocation cooldown (DS-4b), the weekly term extension (DS-4b) and the on-chain deadline of a signed Safe batch (DS-2a) are proven by execution, not only by simulation.
  - The rule is narrower than "cheats are allowed in tests": one method pair, forward only, one call site, with before-and-after evidence.
- **Trade-offs:** Exact `gasUsed` values vary between runs (two spike runs at one block gave 350,883 and 226,787 gas for the same call), because anvil stamps local blocks with fork time plus elapsed wall-clock seconds and gauge, reward and oracle paths read the timestamp. Parity is therefore checked by **re-execution**: `hpm-sim` re-executes each mined transaction's signed bytes on the parent state with the mined block's header environment and must match status, `gasUsed` and token deltas exactly; the pre-signing prediction is checked against its step bounds only. The L1 fee is compared exactly with `GasPriceOracle.getL1Fee` at the same block, because `base-anvil` receipts carry no `l1Fee` field.
- **Deterministic crash proofs:** a proof never races a kill against a running process. Crash points are reached by named failpoints compiled only into test builds, or by killing a process blocked on a confirmation in local-fork mode, where the driver mines the next block with `evm_mine` (C1).
- **Enforcement to add (DS-0 tooling):**
  - Opengrep `hpm-rust-no-vm-prank-or-impersonate` (`.opengrep/rules/hpm-rust-security.yaml`) becomes prefix-based (C8): in fork-proof code it forbids every string literal starting with `anvil_`, `hardhat_`, `tenderly_` or `evm_`, except exactly `"evm_increaseTime"` and `"evm_mine"`, and every `vm\.[A-Za-z]+` cheatcode; its message names the known aliases. Rust identifiers such as `anvil_post` are not method strings and do not match. A named-cheat rule bans every alias and `eth_sendUnsignedTransaction` across `crates/**`, `bins/**` and `tests/e2e/**`.
  - A new rule forbids `evm_increaseTime` and `evm_mine` (every other clock method is already forbidden by C8) in `crates/**` and `bins/**` except `crates/hpm-fork-proofs/src/clock.rs`.
  - A `generic` rule applies the C8 allowlist to `scripts/**/*.sh` and `scripts/**/*.py` (`cast rpc <method>` arguments, JSON-RPC `"method"` strings and quoted method names); `evm_increaseTime` and `evm_mine` stay allowed there under C1 to C3 and C5.
  - A unit test asserts the harness's anvil argument builder never emits an impersonation or cheat flag, and that the harness refuses every genesis account other than #0, and #0 in every role but funder.
- **Documents to bring in line:** `SPEC-03` §1 item 5 and §4.1 (add the permitted clock-control paragraph; the prohibition is enforced by opengrep, not by an `xtask` source scan as §4.1 states today), `AGENTS.md` §1 item 4, `openspec/config.yaml` constraint 5, `openspec/project.md` rule 4, the PR template's guard line, the `crates/hpm-fork-proofs` doc comments ("cheatcodes" becomes "impersonation or state cheats"), and the notes in `scripts/base-anvil/README.md` and `aero_stake_spike.sh` that ask for this ruling.

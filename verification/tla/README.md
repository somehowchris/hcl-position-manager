# TLA+ Formal Verification — Durable Cross-Chain Settlement Saga (`FC-07`)

This directory contains the formal TLA+ specification and TLC model-checking configuration for HCL Position Manager's durable cross-chain settlement saga (`crates/hpm-bridge` + `crates/hpm-exec` + `crates/hpm-runtime`), grounded in [`SPEC-07 §5`](../../docs/specs/07-cross-chain-bridging.md), [`SPEC-02 §4`](../../docs/specs/02-flow-graph-and-execution.md), and [`GPT-6.2-sol FC-07`](../../docs/reviews/gpt62-technical-advisory.md).

## Files

- [`CrossChainSaga.tla`](./CrossChainSaga.tla) — Complete state-machine & adversarial environment model covering:
  - Durable `redb` write-ahead journaling and nonce leasing **before** source broadcast (`JournalBeforeBroadcast`)
  - Ambiguous RPC timeouts & nonce/receipt reconciliation (`NeedsReconciliation`)
  - Competing workers (`Workers = {"w1", "w2"}`) with arbitrary crash/restart wiping volatile state while preserving durable `redb` state
  - Duplicate and out-of-order bridge fill event delivery (`NetworkDuplicateFillEvent`, `WorkerPollFillEvent`, `IgnoreDuplicateFillEvent`)
  - Unfinalized destination chain reorgs rolling back `DestObservedUnfinalized -> SourceConfirmed` (`DestChainReorg`, `DetectDestReorg`)
  - Fill-deadline timeouts and canonical source-chain refunds (`EnterTimeoutReconcile`, `ChainEmitSourceRefund`, `ObserveSourceRefund`)
  - Both execution strategies: `ParallelPreAsync` (guarded by all 5 `SPEC-02 §4.2` preconditions) and `SequentialSourceFirst` (holding all destination bundles behind `AsyncBoundary`)
  - Fresh post-arrival re-simulation, per-`ExecutionId` live approval checks, expiry to `RecoverableCustodyHold`, and fresh re-approval versions.
- [`CrossChainSaga.cfg`](./CrossChainSaga.cfg) — TLC model configuration exhaustively verifying all 8 safety invariants across both strategies simultaneously.

## Safety Invariants Checked

| Invariant | Spec / Failure Case | Guarantee |
| :--- | :--- | :--- |
| `TypeOK` | Model soundness | Every variable remains in its typed domain across all reachable states. |
| `AtMostOnceReservation` | **`FC-07` / `SPEC-07 §5.1`** | Every settled destination credit is reserved at most once (`Cardinality(reservations[s]) <= 1` and monotonic commit counter `reserveCount[s] <= 1`). |
| `NoUnreservedSpend` | **`FC-07` / `SPEC-07 §5.1`** | No post-async bundle can spend unreserved, unfinalized, refunded, or over-allocated inventory (`postAsyncSpent[s] <= verifiedDelivered[s] <= chainDstDelivered[s]`). |
| `AuthorizedBroadcastOnly` | **`FC-01` / `FC-07` / `SPEC-07 §5.1`** | Every broadcast across `src`, `pre_dst`, and `post_dst` legs matches a previously granted human approval for its exact `(saga, leg, ver)` `ExecutionId` with `broadcastTime <= expiresAt`. |
| `JournalBeforeBroadcast` | `SPEC-02 §4.3` | Every source broadcast has a persisted `redb` nonce lease (`nonceLeased[s] = TRUE`). |
| `RefundAndReservationExclusive` | `SPEC-07 §5` | A refunded saga can never simultaneously hold a destination credit reservation or post-async spend. |
| `SequentialModeIsolation` | `SPEC-02 §4.2` | Under `SequentialSourceFirst`, zero pre-async destination bundles execute before settlement. |
| `ParallelPreAsyncPreconditions` | `SPEC-02 §4.2` / `SPEC-07 §6.2` | A pre-async destination bundle executes only under `ParallelPreAsync` when all 5 safety preconditions hold (`preAsyncEligible[s] = TRUE`). |

*(Conditional liveness `EventualSafeOutcome` under explicit fairness assumptions `LiveSpec` is separated from safety per Lamport's discipline and `SPEC-07 §5.1`.)*

## Running TLC Locally

```bash
# Download SHA-256 verified immutable tla2tools.jar (v1.7.4) into /tmp
TLA_JAR="/tmp/tla2tools.jar"
curl -fsSL "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar" -o "${TLA_JAR}"
echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  ${TLA_JAR}" | sha256sum --check --strict

# Exhaustively model-check all 8 safety invariants
java -XX:+UseParallelGC -cp "${TLA_JAR}" tlc2.TLC \
  -workers auto \
  -deadlock \
  -config verification/tla/CrossChainSaga.cfg \
  verification/tla/CrossChainSaga.tla
```

Verified baseline (`TLC2 Version 2.19`, `CrossChainSaga.cfg` with `MaxTime = 2`, `FillDeadline = 1`, `MaxDelivered = 2`, 2 competing workers, post-observation source/destination reorgs, both `ParallelPreAsync` and `SequentialSourceFirst`): **4,617,777 states generated, 726,388 distinct states explored, depth 24, 0 errors** in ~3s.

*(Note: `-deadlock` disables deadlock reporting because intentional terminal states such as `Completed`, `Refunded`, and `SourceFailed` have no further outgoing transitions once the logical clock reaches `MaxTime`.)*

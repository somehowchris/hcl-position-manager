# TLA+ Formal Verification — Durable Cross-Chain Settlement Saga (`FC-01` & `FC-07`)

This directory contains the formal TLA+ specification and TLC model-checking configurations for HCL Position Manager's durable cross-chain settlement saga (`crates/hpm-bridge` + `crates/hpm-exec` + `crates/hpm-runtime`), grounded in [`SPEC-07 §5`](../../docs/specs/07-cross-chain-bridging.md), [`SPEC-02 §4`](../../docs/specs/02-flow-graph-and-execution.md), and [`GPT-6.2-sol FC-01 / FC-07`](../../docs/reviews/gpt62-phase2-redteam.md).

## Files

- [`CrossChainSaga.tla`](./CrossChainSaga.tla) — Complete multi-saga state-machine and adversarial environment model covering:
  - **Cross-saga global receipt deduplication (`FC-07`)**: Multiple concurrent sagas (`Sagas = {s1, s2}`) competing over a global destination receipt ledger (`receiptOwner[r]`, `receiptClaimCount[r]`, `sagaReceipt[s]`) with atomic `redb` CAS reservation and clean `DuplicateSuperseded` exit for losing sagas
  - **Exact `(execId, spendAmt)` approval and broadcast binding (`FC-01` & `FC-07`)**: Canonical `MakeExecId(s, leg, ver, spendAmt)` sealing the exact saga, leg, approval version, and post-async spend amount; post-async broadcast must match BOTH the approved `execId` and exact approved `spendAmt` while unexpired (`now <= expiresAt`)
  - **Durable `redb` write-ahead journaling and nonce leasing** before source broadcast (`JournalBeforeBroadcast`) and ambiguous RPC timeout reconciliation (`NeedsReconciliation`)
  - **Competing workers (`Workers = {w1, w2}`)** with crash/restart wiping volatile `workerSawFill` while preserving durable `redb` state (`receiptOwner`, `sagaReceipt`, `nonceLeased`)
  - **Duplicate and out-of-order fill event delivery** (`NetworkDuplicateFillEvent`, `WorkerPollFillEvent`, `IgnoreDuplicateFillEvent`)
  - **Independent source-chain and destination-chain reorgs** up to their modeled finality thresholds (`SourceChainReorg`, `ChainRevertSource`, `DetectSourceReorg`, `DestChainReorg`, `DetectDestReorg` — completely decoupled so unfinalized source reorgs/reverts can occur regardless of destination fill state and unfinalized destination reorgs can occur regardless of source finality)
  - **Fill-deadline timeouts and canonical source-chain refunds** (`EnterTimeoutReconcile`, `ChainEmitSourceRefund`, `ObserveSourceRefund`)
  - **Both execution strategies**: `ParallelPreAsync` (guarded by all 5 `SPEC-02 §4.2` preconditions) and `SequentialSourceFirst` (holding all destination bundles behind `AsyncBoundary`)
  - **Conditional liveness (`LiveSpec`)** with explicit broadcast-or-hold progress (`SagaProgressAction`), eliminating `MaxTime` stuttering for live post-async approvals
- [`CrossChainSaga.cfg`](./CrossChainSaga.cfg) — Exhaustive safety configuration (`Spec`) verifying all 8 safety invariants across `Sagas = {s1, s2}`, `Receipts = {r1}`, `Workers = {w1, w2}`, both strategies, and independent source/destination reorgs.
- [`CrossChainSagaLiveness.cfg`](./CrossChainSagaLiveness.cfg) — Exhaustive liveness and action-safety configuration (`LiveSpec`) verifying `BroadcastMatchesLiveApproval`, `EventualSafeOutcome`, and `PostAsyncApprovalProgress` alongside all 8 safety invariants across `Sagas = {s1, s2}`, `Receipts = {r1}`, crash/restart, and independent source/destination reorgs.

## Safety Invariants Checked (`CrossChainSaga.cfg` & `CrossChainSagaLiveness.cfg`)

| Invariant | Spec / Failure Case | Guarantee |
| :--- | :--- | :--- |
| `TypeOK` | Model soundness | Every variable remains in its typed domain across all reachable states. |
| `AtMostOnceReservation` | **`FC-07` / `SPEC-07 §5.1`** | Both per-saga and **cross-saga global receipt** reservation are strictly at-most-once (`receiptClaimCount[r] <= 1`, `Cardinality({s \in Sagas : sagaReceipt[s] = r}) <= 1`, bijective `receiptOwner[r] <-> sagaReceipt[s]`, `reserveCount[s] <= 1`). Two sagas/workers can never both claim the same destination delivery. |
| `NoUnreservedSpend` | **`FC-07` / `SPEC-07 §5.1`** | No post-async bundle spends unreserved, unfinalized, refunded, or over-allocated inventory, and `postAsyncSpent[s]` equals `approvedExec[s]["post_dst"].spendAmt <= verifiedDelivered[s] <= chainReceiptDeliv[r]`. |
| `AuthorizedBroadcastOnly` | **`FC-01` / `FC-07` / `SPEC-07 §5.1`** | Every broadcast across `src`, `pre_dst`, and `post_dst` matches an active human approval on exact `(execId, spendAmt)` within expiry (`withinExpiry = TRUE`), and `post_dst` broadcast spend matches `postAsyncSpent[s]`. |
| `JournalBeforeBroadcast` | `SPEC-02 §4.3` | Every source broadcast has a persisted `redb` nonce lease (`nonceLeased[s] = TRUE`). |
| `RefundAndReservationExclusive` | `SPEC-07 §5` | A refunded saga never holds a receipt reservation or records a post-async spend. |
| `SequentialModeIsolation` | `SPEC-02 §4.2` | Under `SequentialSourceFirst`, zero pre-async destination bundles execute even when all sagas are eligible. |
| `ParallelPreAsyncPreconditions` | `SPEC-02 §4.2` / `SPEC-07 §6.2` | A pre-async destination bundle executes only under `ParallelPreAsync` when all 5 safety preconditions hold (`preAsyncEligible[s] = TRUE`). |

## Temporal Properties Checked (`CrossChainSagaLiveness.cfg`)

| Property | Spec / Failure Case | Guarantee |
| :--- | :--- | :--- |
| `BroadcastMatchesLiveApproval` | **`FC-01` / `FC-07`** | Action property asserting at the exact transition step of every broadcast that an approval exists, `now <= expiresAt`, and both `execId` and `spendAmt` match identically. |
| `EventualSafeOutcome` | `SPEC-07 §5.1` | Every broadcast saga eventually reaches a safe terminal/custody outcome (`Completed`, `RecoverableCustodyHold`, `Refunded`, `SourceFailed`, or `DuplicateSuperseded`). |
| `PostAsyncApprovalProgress` | `SPEC-07 §5.1` | Every saga entering `PostAsyncApproved` — including live approvals granted at `now = MaxTime` — eventually reaches `Completed` (exact broadcast) or `RecoverableCustodyHold` (never stutters indefinitely). |

## Running TLC Locally

```bash
# Download SHA-256 verified immutable tla2tools.jar (v1.7.4) into /tmp
TLA_JAR="/tmp/tla2tools.jar"
curl -fsSL "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar" -o "${TLA_JAR}"
echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  ${TLA_JAR}" | sha256sum --check --strict

# 1. Exhaustively model-check all 8 safety invariants (2 concurrent sagas, 2 workers, both strategies)
java -XX:+UseParallelGC -cp "${TLA_JAR}" tlc2.TLC \
  -workers auto \
  -deadlock \
  -config verification/tla/CrossChainSaga.cfg \
  verification/tla/CrossChainSaga.tla

# 2. Exhaustively model-check LiveSpec temporal properties + all 8 safety invariants
java -XX:+UseParallelGC -cp "${TLA_JAR}" tlc2.TLC \
  -workers auto \
  -deadlock \
  -config verification/tla/CrossChainSagaLiveness.cfg \
  verification/tla/CrossChainSaga.tla
```

## Verified Baselines (`tlc2.TLC` / `tla2tools.jar v1.7.4` / `TLC2 Version 2.19`)

| Config | Spec | Model Parameters | States Generated | Distinct States | Depth | Result |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| [`CrossChainSaga.cfg`](./CrossChainSaga.cfg) | `Spec` (Safety) | `Sagas={s1,s2}`, `Receipts={r1}`, `Workers={w1,w2}`, both strategies, `MaxTime=2`, `FillDeadline=1`, `MaxDelivered=2`, `MaxSrcReorgs=1`, `MaxDstReorgs=1`, `MaxCrashes=1` (`SYMMETRY ModelSymmetry`) | **26,839,159** | **2,878,081** | **33** | **0 errors** (~19s) |
| [`CrossChainSagaLiveness.cfg`](./CrossChainSagaLiveness.cfg) | `LiveSpec` (Liveness + Safety) | `Sagas={s1,s2}`, `Receipts={r1}`, `Workers={w1}`, `MaxTime=2`, `FillDeadline=1`, `MaxDelivered=2`, `MaxSrcReorgs=1`, `MaxDstReorgs=1`, `MaxCrashes=1` (4 temporal tableau branches / `2,031,548` branch states) | **3,360,323** | **507,887** | **30** | **0 errors** (~56s) |

*(Note: `-deadlock` disables deadlock reporting because intentional terminal states such as `Completed`, `Refunded`, `SourceFailed`, and `DuplicateSuperseded` have no further outgoing transitions once the logical clock reaches `MaxTime` and bounded faults are exhausted.)*

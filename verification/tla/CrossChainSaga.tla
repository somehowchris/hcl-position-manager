--------------------------- MODULE CrossChainSaga ---------------------------
(*
 * Formal TLA+ Specification of HCL Position Manager's Durable Cross-Chain
 * Settlement Saga (SPEC-07 §5, SPEC-02 §4, GPT-6.2-sol Failure Case FC-07).
 *
 * Models:
 *   - Write-ahead durable `redb` journaling & nonce leasing BEFORE broadcast
 *   - Ambiguous RPC timeouts & nonce/receipt reconciliation
 *   - Competing workers & process crash/restart (volatile state wiped, redb kept)
 *   - Duplicate & out-of-order bridge fill log deliveries
 *   - Unfinalized destination chain reorgs rolling back premature observations
 *   - Fill-deadline timeout reconciliation & canonical source-chain refunds
 *   - Both AsyncExecutionStrategy modes:
 *       * ParallelPreAsync (default; guarded by all 5 SPEC-02 §4.2 preconditions)
 *       * SequentialSourceFirst (all destination bundles held behind AsyncBoundary)
 *   - Fresh post-arrival re-simulation & per-ExecutionId live approval gating,
 *     including expiry, RecoverableCustodyHold, and fresh re-approval versions.
 *
 * Safety Invariants Verified by TLC:
 *   1. TypeOK
 *   2. AtMostOnceReservation         (FC-07: settled destination credit reserved <= 1x)
 *   3. NoUnreservedSpend             (post-async spend requires finalized reservation <= delivered)
 *   4. AuthorizedBroadcastOnly       (every broadcast matches a live non-expired ExecutionId)
 *   5. JournalBeforeBroadcast        (every source broadcast has durable nonce lease)
 *   6. RefundAndReservationExclusive (refunded saga never reserves or spends destination credit)
 *   7. SequentialModeIsolation       (SequentialSourceFirst never runs pre-async dest bundles)
 *   8. ParallelPreAsyncPreconditions (pre-async dest bundle runs only when all 5 checks hold)
 *)

EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    Sagas,          \* Finite set of cross-chain transfer sagas (e.g., {"s1"})
    Workers,        \* Finite set of concurrent worker processes (e.g., {"w1", "w2"})
    MaxTime,        \* Logical clock horizon (e.g., 3)
    FillDeadline,   \* Bridge fill deadline tick (e.g., 2)
    MaxDelivered    \* Upper bound on integer delivered units (e.g., 2)

ASSUME
    /\ IsFiniteSet(Sagas) /\ Sagas /= {}
    /\ IsFiniteSet(Workers) /\ Workers /= {}
    /\ MaxTime \in Nat /\ MaxTime >= 2
    /\ FillDeadline \in 1..MaxTime
    /\ MaxDelivered \in Nat /\ MaxDelivered >= 1

Strategies == {"ParallelPreAsync", "SequentialSourceFirst"}
Legs == {"src", "pre_dst", "post_dst"}
Versions == {1, 2}

SagaStates == {
    "Planned",
    "IntentJournaled",
    "SourceBroadcast",
    "NeedsReconciliation",
    "SourceConfirmed",
    "SourceFailed",
    "DestObservedUnfinalized",
    "TimeoutReconcile",
    "SettledReserved",
    "Refunded",
    "PostAsyncApproved",
    "RecoverableCustodyHold",
    "Completed"
}

SrcChainStates == {"None", "Included", "Finalized", "Reverted"}
DstFillStates == {"None", "Unfinalized", "Finalized"}
WorkerStatuses == {"Running", "Crashed"}

VARIABLES
    \* Strategy & precondition configuration (constant along each behavior)
    strategy,           \* \in Strategies
    preAsyncEligible,   \* [Sagas -> BOOLEAN]: all 5 SPEC-02 §4.2 preconditions satisfied

    \* Logical clock
    now,                \* \in 0..MaxTime

    \* Human approvals & immutable authorization/broadcast audit logs
    approvalVer,        \* [Sagas -> [Legs -> 0..2]]
    approvalExpiry,     \* [Sagas -> [Legs -> (-1)..MaxTime]] (-1 = none)
    approvedHistory,    \* SUBSET [saga: Sagas, leg: Legs, ver: Versions, expiresAt: 0..MaxTime]
    broadcasts,         \* SUBSET [saga: Sagas, leg: Legs, ver: Versions, broadcastTime: 0..MaxTime]

    \* Durable redb saga store (survives WorkerCrash!)
    sagaState,          \* [Sagas -> SagaStates]
    nonceLeased,        \* [Sagas -> BOOLEAN]
    obsFillBlock,       \* [Sagas -> 0..2] (0=none, 1=unfinalized, 2=finalized)
    reservations,       \* [Sagas -> SUBSET {1}] (committed atomic credit token)
    reserveCount,       \* [Sagas -> 0..3] (monotonic counter catching duplicate commits!)
    verifiedDelivered,  \* [Sagas -> 0..MaxDelivered]
    postAsyncSpent,     \* [Sagas -> 0..MaxDelivered]
    preAsyncExecuted,   \* [Sagas -> BOOLEAN]

    \* Volatile worker state (wiped on WorkerCrash!)
    workerStatus,       \* [Workers -> WorkerStatuses]
    workerSawFill,      \* [Workers -> [Sagas -> BOOLEAN]]

    \* On-chain & adversarial RPC/network state
    chainSrcStatus,     \* [Sagas -> SrcChainStates]
    chainDstFill,       \* [Sagas -> DstFillStates]
    chainDstDelivered,  \* [Sagas -> 0..MaxDelivered]
    chainSrcRefunded,   \* [Sagas -> BOOLEAN]
    pendingFillEvents   \* [Sagas -> 0..2] (duplicates / out-of-order fill logs)

vars == <<
    strategy, preAsyncEligible, now,
    approvalVer, approvalExpiry, approvedHistory, broadcasts,
    sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
    verifiedDelivered, postAsyncSpent, preAsyncExecuted,
    workerStatus, workerSawFill,
    chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
>>

\* ---------------------------------------------------------------------------
\* Helper Predicates
\* ---------------------------------------------------------------------------

HasLiveApproval(s, leg) ==
    /\ approvalVer[s][leg] > 0
    /\ now <= approvalExpiry[s][leg]

IsRunning(w) ==
    workerStatus[w] = "Running"

\* ---------------------------------------------------------------------------
\* Initial State
\* ---------------------------------------------------------------------------

Init ==
    /\ strategy \in Strategies
    /\ preAsyncEligible \in [Sagas -> BOOLEAN]
    /\ now = 0
    /\ approvalVer = [s \in Sagas |-> [l \in Legs |-> 0]]
    /\ approvalExpiry = [s \in Sagas |-> [l \in Legs |-> -1]]
    /\ approvedHistory = {}
    /\ broadcasts = {}
    /\ sagaState = [s \in Sagas |-> "Planned"]
    /\ nonceLeased = [s \in Sagas |-> FALSE]
    /\ obsFillBlock = [s \in Sagas |-> 0]
    /\ reservations = [s \in Sagas |-> {}]
    /\ reserveCount = [s \in Sagas |-> 0]
    /\ verifiedDelivered = [s \in Sagas |-> 0]
    /\ postAsyncSpent = [s \in Sagas |-> 0]
    /\ preAsyncExecuted = [s \in Sagas |-> FALSE]
    /\ workerStatus = [w \in Workers |-> "Running"]
    /\ workerSawFill = [w \in Workers |-> [s \in Sagas |-> FALSE]]
    /\ chainSrcStatus = [s \in Sagas |-> "None"]
    /\ chainDstFill = [s \in Sagas |-> "None"]
    /\ chainDstDelivered = [s \in Sagas |-> 0]
    /\ chainSrcRefunded = [s \in Sagas |-> FALSE]
    /\ pendingFillEvents = [s \in Sagas |-> 0]

\* ---------------------------------------------------------------------------
\* 1. Clock & Approval Actions (Wave 0 Source & Pre-Async)
\* ---------------------------------------------------------------------------

AdvanceClock ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<
        strategy, preAsyncEligible,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ApproveSource(s, exp) ==
    /\ sagaState[s] \in {"Planned", "IntentJournaled"}
    /\ ~HasLiveApproval(s, "src")
    /\ approvalVer[s]["src"] < 2
    /\ exp \in now..MaxTime
    /\ LET nextVer == approvalVer[s]["src"] + 1 IN
       /\ approvalVer' = [approvalVer EXCEPT ![s]["src"] = nextVer]
       /\ approvalExpiry' = [approvalExpiry EXCEPT ![s]["src"] = exp]
       /\ approvedHistory' = approvedHistory \cup
            {[saga |-> s, leg |-> "src", ver |-> nextVer, expiresAt |-> exp]}
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ApprovePreAsync(s, exp) ==
    /\ strategy = "ParallelPreAsync"
    /\ preAsyncEligible[s] = TRUE
    /\ ~preAsyncExecuted[s]
    /\ approvalVer[s]["pre_dst"] = 0
    /\ exp \in now..MaxTime
    /\ approvalVer' = [approvalVer EXCEPT ![s]["pre_dst"] = 1]
    /\ approvalExpiry' = [approvalExpiry EXCEPT ![s]["pre_dst"] = exp]
    /\ approvedHistory' = approvedHistory \cup
         {[saga |-> s, leg |-> "pre_dst", ver |-> 1, expiresAt |-> exp]}
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ExecutePreAsyncBundle(w, s) ==
    /\ IsRunning(w)
    /\ strategy = "ParallelPreAsync"
    /\ preAsyncEligible[s] = TRUE
    /\ ~preAsyncExecuted[s]
    /\ HasLiveApproval(s, "pre_dst")
    /\ preAsyncExecuted' = [preAsyncExecuted EXCEPT ![s] = TRUE]
    /\ broadcasts' = broadcasts \cup
         {[saga |-> s, leg |-> "pre_dst", ver |-> approvalVer[s]["pre_dst"], broadcastTime |-> now]}
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 2. Durable Journal-Before-Broadcast & Source Reconciliation
\* ---------------------------------------------------------------------------

JournalSourceIntent(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "Planned"
    /\ HasLiveApproval(s, "src")
    /\ sagaState' = [sagaState EXCEPT ![s] = "IntentJournaled"]
    /\ nonceLeased' = [nonceLeased EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

BroadcastSource(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "IntentJournaled"
    /\ nonceLeased[s] = TRUE
    /\ HasLiveApproval(s, "src")
    /\ sagaState' = [sagaState EXCEPT ![s] = "SourceBroadcast"]
    /\ broadcasts' = broadcasts \cup
         {[saga |-> s, leg |-> "src", ver |-> approvalVer[s]["src"], broadcastTime |-> now]}
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* Ambiguous RPC timeout right after sending: enters NeedsReconciliation without re-leasing a new nonce.
SourceBroadcastAmbiguousTimeout(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "SourceBroadcast"
    /\ sagaState' = [sagaState EXCEPT ![s] = "NeedsReconciliation"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ChainIncludeSource(s) ==
    /\ sagaState[s] \in {"SourceBroadcast", "NeedsReconciliation"}
    /\ chainSrcStatus[s] = "None"
    /\ chainSrcStatus' = [chainSrcStatus EXCEPT ![s] = "Included"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ChainFinalizeSource(s) ==
    /\ chainSrcStatus[s] = "Included"
    /\ chainSrcStatus' = [chainSrcStatus EXCEPT ![s] = "Finalized"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* Source chain reorg / revert before finality (including post-observation reorg from SourceConfirmed/TimeoutReconcile when Included & unfilled, per SPEC-02 §4.4)
ChainRevertSource(s) ==
    /\ sagaState[s] \in {"SourceBroadcast", "NeedsReconciliation", "SourceConfirmed", "TimeoutReconcile"}
    /\ chainSrcStatus[s] \in {"None", "Included"}
    /\ chainDstFill[s] = "None"
    /\ chainSrcStatus' = [chainSrcStatus EXCEPT ![s] = "Reverted"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ObserveSourceConfirmed(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] \in {"SourceBroadcast", "NeedsReconciliation"}
    /\ chainSrcStatus[s] \in {"Included", "Finalized"}
    /\ sagaState' = [sagaState EXCEPT ![s] = "SourceConfirmed"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ObserveSourceFailed(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] \in {"SourceBroadcast", "NeedsReconciliation", "SourceConfirmed", "TimeoutReconcile"}
    /\ chainSrcStatus[s] = "Reverted"
    /\ sagaState' = [sagaState EXCEPT ![s] = "SourceFailed"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 3. Destination Fill, Duplicate/Out-of-Order Logs, Reorgs & Atomic Reservation
\* ---------------------------------------------------------------------------

\* Relayer can fill destination once source tx is included (even before our worker observes SourceConfirmed: out-of-order!)
ChainEmitDstFillUnfinalized(s, amt) ==
    /\ chainSrcStatus[s] \in {"Included", "Finalized"}
    /\ chainDstFill[s] = "None"
    /\ ~chainSrcRefunded[s]
    /\ amt \in 1..MaxDelivered
    /\ chainDstFill' = [chainDstFill EXCEPT ![s] = "Unfinalized"]
    /\ chainDstDelivered' = [chainDstDelivered EXCEPT ![s] = amt]
    /\ pendingFillEvents' = [pendingFillEvents EXCEPT ![s] = IF @ < 2 THEN @ + 1 ELSE @]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainSrcRefunded
       >>

\* Adversarial duplicate fill log emission across RPC failover / re-indexing
NetworkDuplicateFillEvent(s) ==
    /\ chainDstFill[s] \in {"Unfinalized", "Finalized"}
    /\ pendingFillEvents[s] < 2
    /\ pendingFillEvents' = [pendingFillEvents EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded
       >>

\* Unfinalized destination block reorgs away!
DestChainReorg(s) ==
    /\ chainDstFill[s] = "Unfinalized"
    /\ chainDstFill' = [chainDstFill EXCEPT ![s] = "None"]
    /\ chainDstDelivered' = [chainDstDelivered EXCEPT ![s] = 0]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainSrcRefunded, pendingFillEvents
       >>

\* Destination block reaches canonical finality (immutable; cannot reorg after this point)
ChainFinalizeDstFill(s) ==
    /\ chainDstFill[s] = "Unfinalized"
    /\ ~chainSrcRefunded[s]
    /\ chainDstFill' = [chainDstFill EXCEPT ![s] = "Finalized"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* Worker polls an unfinalized or out-of-order fill log into volatile memory
WorkerPollFillEvent(w, s) ==
    /\ IsRunning(w)
    /\ pendingFillEvents[s] > 0
    /\ ~workerSawFill[w][s]
    /\ workerSawFill' = [workerSawFill EXCEPT ![w][s] = TRUE]
    /\ pendingFillEvents' = [pendingFillEvents EXCEPT ![s] = @ - 1]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded
       >>

ObserveDestFillUnfinalized(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] \in {"SourceConfirmed", "TimeoutReconcile"}
    /\ workerSawFill[w][s] = TRUE
    /\ chainDstFill[s] \in {"Unfinalized", "Finalized"}
    /\ sagaState' = [sagaState EXCEPT ![s] = "DestObservedUnfinalized"]
    /\ obsFillBlock' = [obsFillBlock EXCEPT ![s] = 1]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* ArrivalVerifier detects recorded destination block hash was evicted by reorg!
DetectDestReorg(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "DestObservedUnfinalized"
    /\ chainDstFill[s] = "None"
    /\ sagaState' = [sagaState EXCEPT ![s] = "SourceConfirmed"]
    /\ obsFillBlock' = [obsFillBlock EXCEPT ![s] = 0]
    /\ workerSawFill' = [workerSawFill EXCEPT ![w][s] = FALSE]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* Atomic redb CAS: commits finalized arrival + reserves exact verifiedDelivered AT MOST ONCE!
FinalizeAndReserveCredit(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] \in {"SourceConfirmed", "DestObservedUnfinalized", "TimeoutReconcile"}
    /\ chainDstFill[s] = "Finalized"
    /\ chainDstDelivered[s] > 0
    /\ reservations[s] = {}
    /\ sagaState' = [sagaState EXCEPT ![s] = "SettledReserved"]
    /\ obsFillBlock' = [obsFillBlock EXCEPT ![s] = 2]
    /\ reservations' = [reservations EXCEPT ![s] = {1}]
    /\ reserveCount' = [reserveCount EXCEPT ![s] = @ + 1]
    /\ verifiedDelivered' = [verifiedDelivered EXCEPT ![s] = chainDstDelivered[s]]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* Idempotent absorption of duplicate fill observations after credit is already reserved/completed
IgnoreDuplicateFillEvent(w, s) ==
    /\ IsRunning(w)
    /\ workerSawFill[w][s] = TRUE
    /\ sagaState[s] \in {"SettledReserved", "PostAsyncApproved", "RecoverableCustodyHold", "Completed"}
    /\ workerSawFill' = [workerSawFill EXCEPT ![w][s] = FALSE]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 4. Fill-Deadline Timeout & Canonical Source-Chain Refund
\* ---------------------------------------------------------------------------

EnterTimeoutReconcile(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "SourceConfirmed"
    /\ now >= FillDeadline
    /\ sagaState' = [sagaState EXCEPT ![s] = "TimeoutReconcile"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

ChainEmitSourceRefund(s) ==
    /\ now >= FillDeadline
    /\ chainSrcStatus[s] = "Finalized"
    /\ chainDstFill[s] = "None"
    /\ ~chainSrcRefunded[s]
    /\ chainSrcRefunded' = [chainSrcRefunded EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, pendingFillEvents
       >>

ObserveSourceRefund(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "TimeoutReconcile"
    /\ chainSrcRefunded[s] = TRUE
    /\ reservations[s] = {}
    /\ sagaState' = [sagaState EXCEPT ![s] = "Refunded"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 5. Post-Async Fresh Re-Sim, Per-ExecutionId Approval, Hold & Completion
\* ---------------------------------------------------------------------------

ApprovePostAsync(s, exp) ==
    /\ sagaState[s] \in {"SettledReserved", "RecoverableCustodyHold"}
    /\ reservations[s] /= {}
    /\ approvalVer[s]["post_dst"] < 2
    /\ exp \in now..MaxTime
    /\ LET nextVer == approvalVer[s]["post_dst"] + 1 IN
       /\ approvalVer' = [approvalVer EXCEPT ![s]["post_dst"] = nextVer]
       /\ approvalExpiry' = [approvalExpiry EXCEPT ![s]["post_dst"] = exp]
       /\ approvedHistory' = approvedHistory \cup
            {[saga |-> s, leg |-> "post_dst", ver |-> nextVer, expiresAt |-> exp]}
       /\ sagaState' = [sagaState EXCEPT ![s] = "PostAsyncApproved"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now, broadcasts,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* Approval withheld or expired -> safe RecoverableCustodyHold (funds remain intact on dst)
EnterRecoverableCustodyHold(w, s) ==
    /\ IsRunning(w)
    /\ \/ sagaState[s] = "SettledReserved"
       \/ (sagaState[s] = "PostAsyncApproved" /\ ~HasLiveApproval(s, "post_dst"))
    /\ sagaState' = [sagaState EXCEPT ![s] = "RecoverableCustodyHold"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

BroadcastPostAsyncBundle(w, s, spendAmt) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "PostAsyncApproved"
    /\ reservations[s] /= {}
    /\ HasLiveApproval(s, "post_dst")
    /\ spendAmt \in 1..verifiedDelivered[s]
    /\ postAsyncSpent[s] = 0
    /\ postAsyncSpent' = [postAsyncSpent EXCEPT ![s] = spendAmt]
    /\ sagaState' = [sagaState EXCEPT ![s] = "Completed"]
    /\ broadcasts' = broadcasts \cup
         {[saga |-> s, leg |-> "post_dst", ver |-> approvalVer[s]["post_dst"], broadcastTime |-> now]}
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory,
        nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, preAsyncExecuted,
        workerStatus, workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 6. Worker Crash & Recovery (Volatile State Wiped, Durable redb Preserved)
\* ---------------------------------------------------------------------------

WorkerCrash(w) ==
    /\ workerStatus[w] = "Running"
    /\ workerStatus' = [workerStatus EXCEPT ![w] = "Crashed"]
    /\ workerSawFill' = [workerSawFill EXCEPT ![w] = [s \in Sagas |-> FALSE]]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

WorkerRestart(w) ==
    /\ workerStatus[w] = "Crashed"
    /\ workerStatus' = [workerStatus EXCEPT ![w] = "Running"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, now,
        approvalVer, approvalExpiry, approvedHistory, broadcasts,
        sagaState, nonceLeased, obsFillBlock, reservations, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerSawFill,
        chainSrcStatus, chainDstFill, chainDstDelivered, chainSrcRefunded, pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* Next-State Relation & Specification
\* ---------------------------------------------------------------------------

Next ==
    \/ AdvanceClock
    \/ \E w \in Workers :
        \/ WorkerCrash(w)
        \/ WorkerRestart(w)
    \/ \E s \in Sagas :
        \/ \E exp \in now..MaxTime :
            \/ ApproveSource(s, exp)
            \/ ApprovePreAsync(s, exp)
            \/ ApprovePostAsync(s, exp)
        \/ ChainIncludeSource(s)
        \/ ChainFinalizeSource(s)
        \/ ChainRevertSource(s)
        \/ \E amt \in 1..MaxDelivered : ChainEmitDstFillUnfinalized(s, amt)
        \/ NetworkDuplicateFillEvent(s)
        \/ DestChainReorg(s)
        \/ ChainFinalizeDstFill(s)
        \/ ChainEmitSourceRefund(s)
        \/ \E w \in Workers :
            \/ ExecutePreAsyncBundle(w, s)
            \/ JournalSourceIntent(w, s)
            \/ BroadcastSource(w, s)
            \/ SourceBroadcastAmbiguousTimeout(w, s)
            \/ ObserveSourceConfirmed(w, s)
            \/ ObserveSourceFailed(w, s)
            \/ WorkerPollFillEvent(w, s)
            \/ ObserveDestFillUnfinalized(w, s)
            \/ DetectDestReorg(w, s)
            \/ FinalizeAndReserveCredit(w, s)
            \/ IgnoreDuplicateFillEvent(w, s)
            \/ EnterTimeoutReconcile(w, s)
            \/ ObserveSourceRefund(w, s)
            \/ EnterRecoverableCustodyHold(w, s)
            \/ \E spendAmt \in 1..MaxDelivered : BroadcastPostAsyncBundle(w, s, spendAmt)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants (Checked Exhaustively by TLC)
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ strategy \in Strategies
    /\ preAsyncEligible \in [Sagas -> BOOLEAN]
    /\ now \in 0..MaxTime
    /\ approvalVer \in [Sagas -> [Legs -> 0..2]]
    /\ approvalExpiry \in [Sagas -> [Legs -> (-1)..MaxTime]]
    /\ sagaState \in [Sagas -> SagaStates]
    /\ nonceLeased \in [Sagas -> BOOLEAN]
    /\ obsFillBlock \in [Sagas -> 0..2]
    /\ reservations \in [Sagas -> SUBSET {1}]
    /\ reserveCount \in [Sagas -> 0..3]
    /\ verifiedDelivered \in [Sagas -> 0..MaxDelivered]
    /\ postAsyncSpent \in [Sagas -> 0..MaxDelivered]
    /\ preAsyncExecuted \in [Sagas -> BOOLEAN]
    /\ workerStatus \in [Workers -> WorkerStatuses]
    /\ workerSawFill \in [Workers -> [Sagas -> BOOLEAN]]
    /\ chainSrcStatus \in [Sagas -> SrcChainStates]
    /\ chainDstFill \in [Sagas -> DstFillStates]
    /\ chainDstDelivered \in [Sagas -> 0..MaxDelivered]
    /\ chainSrcRefunded \in [Sagas -> BOOLEAN]
    /\ pendingFillEvents \in [Sagas -> 0..2]

\* FC-07 Safety Invariant 1: Settled destination credit is reserved at most once.
AtMostOnceReservation ==
    \A s \in Sagas :
        /\ Cardinality(reservations[s]) <= 1
        /\ reserveCount[s] <= 1

\* FC-07 Safety Invariant 2: No post-async bundle spends unreserved, unfinalized,
\* refunded, or over-allocated inventory.
NoUnreservedSpend ==
    \A s \in Sagas :
        postAsyncSpent[s] > 0 =>
            /\ reservations[s] /= {}
            /\ reserveCount[s] = 1
            /\ chainDstFill[s] = "Finalized"
            /\ ~chainSrcRefunded[s]
            /\ postAsyncSpent[s] <= verifiedDelivered[s]
            /\ verifiedDelivered[s] <= chainDstDelivered[s]

\* FC-07 Safety Invariant 3: Every broadcast matches a live non-expired ExecutionId approval.
AuthorizedBroadcastOnly ==
    \A b \in broadcasts :
        \E a \in approvedHistory :
            /\ a.saga = b.saga
            /\ a.leg = b.leg
            /\ a.ver = b.ver
            /\ b.broadcastTime <= a.expiresAt

\* Auxiliary Safety Invariants reinforcing SPEC-02 §4 & SPEC-07 §5
JournalBeforeBroadcast ==
    \A b \in broadcasts :
        b.leg = "src" => nonceLeased[b.saga] = TRUE

RefundAndReservationExclusive ==
    \A s \in Sagas :
        ~(sagaState[s] = "Refunded" /\ (reservations[s] /= {} \/ postAsyncSpent[s] > 0))

SequentialModeIsolation ==
    strategy = "SequentialSourceFirst" =>
        \A s \in Sagas : ~preAsyncExecuted[s]

ParallelPreAsyncPreconditions ==
    \A s \in Sagas :
        preAsyncExecuted[s] => (strategy = "ParallelPreAsync" /\ preAsyncEligible[s])

\* ---------------------------------------------------------------------------
\* Conditional Liveness (Stated Separately per Lamport / SPEC-07 §5.1)
\* ---------------------------------------------------------------------------

TerminalOrCustodySafe(s) ==
    sagaState[s] \in {"Completed", "RecoverableCustodyHold", "Refunded", "SourceFailed"}

\* Under fairness of worker recovery, RPC observation, chain finality, and
\* relayer fill-or-refund, every broadcast saga reaches a safe terminal/custody state.
Fairness ==
    /\ \A w \in Workers : WF_vars(WorkerRestart(w))
    /\ \A s \in Sagas :
        /\ WF_vars(ChainIncludeSource(s))
        /\ WF_vars(ChainFinalizeSource(s))
        /\ WF_vars(ChainFinalizeDstFill(s))
        /\ WF_vars(ChainEmitSourceRefund(s))
        /\ \A w \in Workers :
            /\ WF_vars(ObserveSourceConfirmed(w, s))
            /\ WF_vars(ObserveSourceFailed(w, s))
            /\ WF_vars(DetectDestReorg(w, s))
            /\ WF_vars(FinalizeAndReserveCredit(w, s))
            /\ WF_vars(EnterTimeoutReconcile(w, s))
            /\ WF_vars(ObserveSourceRefund(w, s))
            /\ WF_vars(EnterRecoverableCustodyHold(w, s))

LiveSpec == Spec /\ Fairness

EventualSafeOutcome ==
    \A s \in Sagas :
        (sagaState[s] = "SourceBroadcast") ~> TerminalOrCustodySafe(s)

=============================================================================

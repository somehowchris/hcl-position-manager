--------------------------- MODULE CrossChainSaga ---------------------------
(*
 * Formal TLA+ Specification of HCL Position Manager's Durable Cross-Chain
 * Settlement Saga (SPEC-07 §5, SPEC-02 §4, GPT-6.2-sol Failure Cases FC-01 & FC-07).
 *
 * Models:
 *   - Multiple concurrent sagas (`Sagas = {s1, s2}`) competing over global
 *     destination receipt keys (`Receipts`), proving cross-saga at-most-once
 *     reservation (`receiptOwner[r]` / `receiptClaimCount[r]`).
 *   - Write-ahead durable `redb` journaling & nonce leasing BEFORE broadcast
 *     (`JournalBeforeBroadcast`).
 *   - Ambiguous RPC timeouts & nonce/receipt reconciliation (`NeedsReconciliation`).
 *   - Competing workers (`Workers = {w1, w2}`) & process crash/restart
 *     (volatile state wiped, durable `redb` preserved).
 *   - Duplicate & out-of-order bridge fill log deliveries.
 *   - Independent source-chain and destination-chain reorgs up to their modeled
 *     finality thresholds (source can reorg/revert regardless of destination fill
 *     status; unfinalized destination fill can reorg regardless of source status).
 *   - Fill-deadline timeout reconciliation & canonical source-chain refunds.
 *   - Both AsyncExecutionStrategy modes:
 *       * ParallelPreAsync (default; guarded by all 5 SPEC-02 §4.2 preconditions)
 *       * SequentialSourceFirst (all destination bundles held behind AsyncBoundary)
 *   - Fresh post-arrival re-simulation & per-ExecutionId approval binding BOTH
 *     exact `execId` AND exact `spendAmt`, including expiry, RecoverableCustodyHold,
 *     and fresh re-approval versions.
 *   - Conditional liveness (`LiveSpec`) with explicit broadcast or hold progress
 *     (no stuttering at `MaxTime` for live post-async approvals).
 *
 * Safety Invariants Verified Exhaustively by TLC (`CrossChainSaga.cfg`):
 *   1. TypeOK
 *   2. AtMostOnceReservation         (FC-07: per-saga & cross-saga global receipt <= 1x)
 *   3. NoUnreservedSpend             (post-async spend requires finalized receipt <= delivered)
 *   4. AuthorizedBroadcastOnly       (every broadcast matches exact live (execId, spendAmt))
 *   5. JournalBeforeBroadcast        (every source broadcast has durable nonce lease)
 *   6. RefundAndReservationExclusive (refunded saga never reserves or spends destination credit)
 *   7. SequentialModeIsolation       (SequentialSourceFirst never runs pre-async dest bundles)
 *   8. ParallelPreAsyncPreconditions (pre-async dest bundle runs only when all 5 checks hold)
 *
 * Temporal Liveness & Action Properties Verified by TLC (`CrossChainSagaLiveness.cfg`):
 *   1. BroadcastMatchesLiveApproval  (action property: every broadcast step is live & exact)
 *   2. EventualSafeOutcome           (every broadcast saga reaches a safe terminal/custody state)
 *   3. PostAsyncApprovalProgress     (every live/expired post-async approval broadcasts or holds)
 *)

EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Sagas,              \* Finite set of concurrent sagas (e.g., {s1, s2})
    Receipts,           \* Finite set of global destination receipt keys (e.g., {r1})
    Workers,            \* Finite set of concurrent worker processes (e.g., {w1, w2})
    None,               \* Model-value sentinel for unowned receipt / unreserved saga
    AllowedStrategies,  \* Subset of Strategies explored by the TLC config
    MaxTime,            \* Logical clock horizon (e.g., 2)
    FillDeadline,       \* Bridge fill deadline tick (e.g., 1)
    MaxDelivered,       \* Upper bound on integer delivered units (e.g., 2)
    MaxSrcReorgs,       \* Unfinalized source-chain reorg bound (e.g., 1)
    MaxDstReorgs,       \* Per-receipt unfinalized destination-chain reorg bound (e.g., 1)
    MaxCrashes          \* Total worker crash/restart budget along a behavior (e.g., 1)

ASSUME
    /\ IsFiniteSet(Sagas) /\ Sagas /= {}
    /\ IsFiniteSet(Receipts) /\ Receipts /= {}
    /\ IsFiniteSet(Workers) /\ Workers /= {}
    /\ None \notin Sagas
    /\ None \notin Receipts
    /\ AllowedStrategies /= {}
    /\ AllowedStrategies \subseteq {"ParallelPreAsync", "SequentialSourceFirst"}
    /\ MaxTime \in Nat /\ MaxTime >= 2
    /\ FillDeadline \in 1..MaxTime
    /\ MaxDelivered \in Nat /\ MaxDelivered >= 1
    /\ MaxSrcReorgs \in Nat
    /\ MaxDstReorgs \in Nat
    /\ MaxCrashes \in Nat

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
    "DuplicateSuperseded",
    "Refunded",
    "PostAsyncApproved",
    "RecoverableCustodyHold",
    "Completed"
}

SrcChainStates == {"None", "Unfinalized", "Finalized", "Reverted"}
DstFillStates == {"None", "Unfinalized", "Finalized"}
WorkerStatuses == {"Running", "Crashed"}

\* Canonical ExecutionId binding exact (saga, leg, approval version, spend amount).
MakeExecId(s, leg, ver, spendAmt) ==
    [saga |-> s, leg |-> leg, ver |-> ver, spendAmt |-> spendAmt]

ExecIdDomain ==
    [saga : Sagas, leg : Legs, ver : 0..2, spendAmt : 0..MaxDelivered]

ApprovalRecordDomain ==
    [present : BOOLEAN, execId : ExecIdDomain, ver : 0..2,
     spendAmt : 0..MaxDelivered, expiresAt : (-1)..MaxTime]

BroadcastRecordDomain ==
    [present : BOOLEAN, execId : ExecIdDomain, spendAmt : 0..MaxDelivered, withinExpiry : BOOLEAN]

NoApproval(s, leg) ==
    [present |-> FALSE, execId |-> MakeExecId(s, leg, 0, 0),
     ver |-> 0, spendAmt |-> 0, expiresAt |-> -1]

NoBroadcast(s, leg) ==
    [present |-> FALSE, execId |-> MakeExecId(s, leg, 0, 0),
     spendAmt |-> 0, withinExpiry |-> FALSE]

VARIABLES
    \* Strategy, precondition & target-receipt configuration (constant along each behavior)
    strategy,           \* \in Strategies
    preAsyncEligible,   \* [Sagas -> BOOLEAN]: all 5 SPEC-02 §4.2 preconditions satisfied
    sagaTargetReceipt,  \* [Sagas -> Receipts]: destination receipt key tracked by each saga

    \* Logical clock
    now,                \* \in 0..MaxTime

    \* Human approvals & broadcast audit records keyed per (saga, leg).
    \* Each (saga, leg) is broadcast at most once and never re-approved post-broadcast,
    \* so active approval & broadcast records bind exact (execId, spendAmt, expiry).
    approvedExec,       \* [Sagas -> [Legs -> ApprovalRecordDomain]]
    broadcastExec,      \* [Sagas -> [Legs -> BroadcastRecordDomain]]

    \* Durable redb saga store & GLOBAL cross-saga receipt ledger (survives WorkerCrash!)
    sagaState,          \* [Sagas -> SagaStates]
    nonceLeased,        \* [Sagas -> BOOLEAN]
    receiptOwner,       \* [Receipts -> Sagas \cup {None}]: global cross-saga reservation table
    receiptClaimCount,  \* [Receipts -> 0..3]: monotonic counter catching cross-saga double-claims!
    sagaReceipt,        \* [Sagas -> Receipts \cup {None}]: receipt reserved by saga s
    reserveCount,       \* [Sagas -> 0..3]: monotonic per-saga commit counter
    verifiedDelivered,  \* [Sagas -> 0..MaxDelivered]
    postAsyncSpent,     \* [Sagas -> 0..MaxDelivered]
    preAsyncExecuted,   \* [Sagas -> BOOLEAN]

    \* Volatile worker state (wiped on WorkerCrash!)
    workerStatus,       \* [Workers -> WorkerStatuses]
    workerSawFill,      \* [Workers -> [Receipts -> BOOLEAN]]
    crashesUsed,        \* \in 0..MaxCrashes

    \* On-chain & adversarial RPC/network state (source and destination finality independent!)
    chainSrcStatus,     \* [Sagas -> SrcChainStates]
    srcReorgsUsed,      \* [Sagas -> 0..MaxSrcReorgs] (independent per-saga source reorg budget)
    chainReceiptFill,   \* [Receipts -> DstFillStates]
    chainReceiptDeliv,  \* [Receipts -> 0..MaxDelivered]
    chainReceiptRefund, \* [Receipts -> BOOLEAN]
    dstReorgsUsed,      \* [Receipts -> 0..MaxDstReorgs]
    pendingFillEvents   \* [Receipts -> 0..1] (pending unpolled fill log on RPC queue)

vars == <<
    strategy, preAsyncEligible, sagaTargetReceipt, now,
    approvedExec, broadcastExec,
    sagaState, nonceLeased,
    receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
    verifiedDelivered, postAsyncSpent, preAsyncExecuted,
    workerStatus, workerSawFill, crashesUsed,
    chainSrcStatus, srcReorgsUsed,
    chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
    pendingFillEvents
>>

\* Lossless direct-product symmetry group for safety model checking (CrossChainSaga.cfg only;
\* unused in liveness): explicitly closes Sym(Sagas) x Sym(Workers).
ModelSymmetry == {ps @@ pw : ps \in Permutations(Sagas), pw \in Permutations(Workers)}

\* ---------------------------------------------------------------------------
\* Helper Predicates
\* ---------------------------------------------------------------------------

HasApproval(s, leg) ==
    approvedExec[s][leg].present

HasLiveApproval(s, leg) ==
    /\ HasApproval(s, leg)
    /\ now <= approvedExec[s][leg].expiresAt

CurrentVer(s, leg) ==
    approvedExec[s][leg].ver

IsRunning(w) ==
    workerStatus[w] = "Running"

\* Boundary-defining expiry choices from current tick: immediate expiry (now)
\* or full-horizon liveness (MaxTime). Covers expiry on next tick AND live at MaxTime.
ExpiryChoices == {now, MaxTime}

\* ---------------------------------------------------------------------------
\* Initial State
\* ---------------------------------------------------------------------------

Init ==
    /\ strategy \in AllowedStrategies
    /\ preAsyncEligible \in [Sagas -> BOOLEAN]
    /\ IF strategy = "SequentialSourceFirst"
       THEN preAsyncEligible = [s \in Sagas |-> TRUE]
       ELSE IF Cardinality(Sagas) >= 2
            THEN Cardinality({s \in Sagas : preAsyncEligible[s]}) = 1
            ELSE TRUE
    /\ sagaTargetReceipt \in [Sagas -> Receipts]
    /\ now = 0
    /\ approvedExec = [s \in Sagas |-> [l \in Legs |-> NoApproval(s, l)]]
    /\ broadcastExec = [s \in Sagas |-> [l \in Legs |-> NoBroadcast(s, l)]]
    /\ sagaState = [s \in Sagas |-> "Planned"]
    /\ nonceLeased = [s \in Sagas |-> FALSE]
    /\ receiptOwner = [r \in Receipts |-> None]
    /\ receiptClaimCount = [r \in Receipts |-> 0]
    /\ sagaReceipt = [s \in Sagas |-> None]
    /\ reserveCount = [s \in Sagas |-> 0]
    /\ verifiedDelivered = [s \in Sagas |-> 0]
    /\ postAsyncSpent = [s \in Sagas |-> 0]
    /\ preAsyncExecuted = [s \in Sagas |-> FALSE]
    /\ workerStatus = [w \in Workers |-> "Running"]
    /\ workerSawFill = [w \in Workers |-> [r \in Receipts |-> FALSE]]
    /\ crashesUsed = 0
    /\ chainSrcStatus = [s \in Sagas |-> "None"]
    /\ srcReorgsUsed = [s \in Sagas |-> 0]
    /\ chainReceiptFill = [r \in Receipts |-> "None"]
    /\ chainReceiptDeliv = [r \in Receipts |-> 0]
    /\ chainReceiptRefund = [r \in Receipts |-> FALSE]
    /\ dstReorgsUsed = [r \in Receipts |-> 0]
    /\ pendingFillEvents = [r \in Receipts |-> 0]

\* ---------------------------------------------------------------------------
\* 1. Clock & Approval Actions (Wave 0 Source & Pre-Async)
\* ---------------------------------------------------------------------------

AdvanceClock ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

ApproveSource(s) ==
    /\ sagaState[s] = "Planned"
    /\ ~HasApproval(s, "src")
    /\ LET eid == MakeExecId(s, "src", 1, 0) IN
       approvedExec' = [approvedExec EXCEPT ![s]["src"] =
            [present |-> TRUE, execId |-> eid, ver |-> 1, spendAmt |-> 0, expiresAt |-> MaxTime]]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

ApprovePreAsync(s) ==
    /\ strategy = "ParallelPreAsync"
    /\ preAsyncEligible[s] = TRUE
    /\ sagaState[s] = "Planned"
    /\ sagaReceipt[s] = None
    /\ ~preAsyncExecuted[s]
    /\ ~HasApproval(s, "pre_dst")
    /\ LET eid == MakeExecId(s, "pre_dst", 1, 0) IN
       approvedExec' = [approvedExec EXCEPT ![s]["pre_dst"] =
            [present |-> TRUE, execId |-> eid, ver |-> 1, spendAmt |-> 0, expiresAt |-> MaxTime]]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

ExecutePreAsyncBundle(w, s) ==
    /\ IsRunning(w)
    /\ strategy = "ParallelPreAsync"
    /\ preAsyncEligible[s] = TRUE
    /\ sagaState[s] = "Planned"
    /\ sagaReceipt[s] = None
    /\ ~preAsyncExecuted[s]
    /\ HasLiveApproval(s, "pre_dst")
    /\ LET appr == approvedExec[s]["pre_dst"] IN
       /\ preAsyncExecuted' = [preAsyncExecuted EXCEPT ![s] = TRUE]
       /\ broadcastExec' = [broadcastExec EXCEPT ![s]["pre_dst"] =
            [present |-> TRUE, execId |-> appr.execId, spendAmt |-> 0,
             withinExpiry |-> (now <= appr.expiresAt)]]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 2. Durable Journal-Before-Broadcast & Independent Source Finality / Reorgs
\* ---------------------------------------------------------------------------

JournalSourceIntent(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "Planned"
    /\ HasLiveApproval(s, "src")
    /\ sagaState' = [sagaState EXCEPT ![s] = "IntentJournaled"]
    /\ nonceLeased' = [nonceLeased EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

BroadcastSource(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "IntentJournaled"
    /\ nonceLeased[s] = TRUE
    /\ HasLiveApproval(s, "src")
    /\ LET appr == approvedExec[s]["src"] IN
       /\ sagaState' = [sagaState EXCEPT ![s] = "SourceBroadcast"]
       /\ broadcastExec' = [broadcastExec EXCEPT ![s]["src"] =
            [present |-> TRUE, execId |-> appr.execId, spendAmt |-> 0,
             withinExpiry |-> (now <= appr.expiresAt)]]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Ambiguous RPC timeout right after sending: enters NeedsReconciliation without re-leasing nonce.
SourceBroadcastAmbiguousTimeout(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "SourceBroadcast"
    /\ sagaState' = [sagaState EXCEPT ![s] = "NeedsReconciliation"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

ChainIncludeSource(s) ==
    /\ sagaState[s] \in {"SourceBroadcast", "NeedsReconciliation"}
    /\ chainSrcStatus[s] = "None"
    /\ chainSrcStatus' = [chainSrcStatus EXCEPT ![s] = "Unfinalized"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

ChainFinalizeSource(s) ==
    /\ chainSrcStatus[s] = "Unfinalized"
    /\ chainSrcStatus' = [chainSrcStatus EXCEPT ![s] = "Finalized"]
    /\ srcReorgsUsed' = [srcReorgsUsed EXCEPT ![s] = MaxSrcReorgs]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Independent source-chain reorg evicting an unfinalized source tx back to canonical "None"
\* up to MaxSrcReorgs (completely decoupled from destination fill state!).
SourceChainReorg(s) ==
    /\ chainSrcStatus[s] = "Unfinalized"
    /\ srcReorgsUsed[s] < MaxSrcReorgs
    /\ chainSrcStatus' = [chainSrcStatus EXCEPT ![s] = "None"]
    /\ srcReorgsUsed' = [srcReorgsUsed EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Independent source-chain revert/drop before source finality (decoupled from destination fill!).
ChainRevertSource(s) ==
    /\ sagaState[s] \notin {"Planned", "IntentJournaled"}
    /\ chainSrcStatus[s] \in {"None", "Unfinalized"}
    /\ chainSrcStatus' = [chainSrcStatus EXCEPT ![s] = "Reverted"]
    /\ srcReorgsUsed' = [srcReorgsUsed EXCEPT ![s] = MaxSrcReorgs]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

ObserveSourceConfirmed(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] \in {"SourceBroadcast", "NeedsReconciliation"}
    /\ chainSrcStatus[s] \in {"Unfinalized", "Finalized"}
    /\ sagaState' = [sagaState EXCEPT ![s] = "SourceConfirmed"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Worker detects an unfinalized source inclusion was evicted by a source-chain reorg;
\* reconciles strictly under the existing durable nonce lease without re-broadcasting blindly.
DetectSourceReorg(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] \in {"SourceConfirmed", "TimeoutReconcile"}
    /\ chainSrcStatus[s] = "None"
    /\ sagaState' = [sagaState EXCEPT ![s] = "NeedsReconciliation"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

ObserveSourceFailed(w, s) ==
    /\ IsRunning(w)
    /\ sagaState[s] \in {"SourceBroadcast", "NeedsReconciliation", "SourceConfirmed", "TimeoutReconcile"}
    /\ chainSrcStatus[s] = "Reverted"
    /\ sagaReceipt[s] = None
    /\ sagaState' = [sagaState EXCEPT ![s] = "SourceFailed"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 3. Global Receipt Fill, Duplicate Logs, Independent Dest Reorgs & Cross-Saga CAS
\* ---------------------------------------------------------------------------

\* Relayer optimistically fills destination receipt r once any targeting source tx is included.
ChainEmitDstFillUnfinalized(r, amt) ==
    /\ \E s \in Sagas :
        /\ sagaTargetReceipt[s] = r
        /\ chainSrcStatus[s] \in {"Unfinalized", "Finalized"}
    /\ chainReceiptFill[r] = "None"
    /\ ~chainReceiptRefund[r]
    /\ amt \in 1..MaxDelivered
    /\ chainReceiptFill' = [chainReceiptFill EXCEPT ![r] = "Unfinalized"]
    /\ chainReceiptDeliv' = [chainReceiptDeliv EXCEPT ![r] = amt]
    /\ pendingFillEvents' = [pendingFillEvents EXCEPT ![r] = 1]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptRefund, dstReorgsUsed
       >>

\* Adversarial duplicate fill log emission across RPC failover / re-indexing.
NetworkDuplicateFillEvent(r) ==
    /\ chainReceiptFill[r] \in {"Unfinalized", "Finalized"}
    /\ pendingFillEvents[r] = 0
    /\ pendingFillEvents' = [pendingFillEvents EXCEPT ![r] = 1]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed
       >>

\* Independent destination-chain reorg evicting an unfinalized fill up to MaxDstReorgs
\* (completely decoupled from source chain status!).
DestChainReorg(r) ==
    /\ chainReceiptFill[r] = "Unfinalized"
    /\ dstReorgsUsed[r] < MaxDstReorgs
    /\ chainReceiptFill' = [chainReceiptFill EXCEPT ![r] = "None"]
    /\ chainReceiptDeliv' = [chainReceiptDeliv EXCEPT ![r] = 0]
    /\ dstReorgsUsed' = [dstReorgsUsed EXCEPT ![r] = @ + 1]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptRefund, pendingFillEvents
       >>

\* Destination block reaches canonical finality (immutable; cannot reorg after this point).
ChainFinalizeDstFill(r) ==
    /\ chainReceiptFill[r] = "Unfinalized"
    /\ ~chainReceiptRefund[r]
    /\ chainReceiptFill' = [chainReceiptFill EXCEPT ![r] = "Finalized"]
    /\ dstReorgsUsed' = [dstReorgsUsed EXCEPT ![r] = MaxDstReorgs]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptDeliv, chainReceiptRefund, pendingFillEvents
       >>

\* Worker polls an unfinalized or out-of-order fill log for receipt r into volatile memory.
WorkerPollFillEvent(w, r) ==
    /\ IsRunning(w)
    /\ pendingFillEvents[r] > 0
    /\ ~workerSawFill[w][r]
    /\ workerSawFill' = [workerSawFill EXCEPT ![w][r] = TRUE]
    /\ pendingFillEvents' = [pendingFillEvents EXCEPT ![r] = 0]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed
       >>

ObserveDestFillUnfinalized(w, s) ==
    /\ LET r == sagaTargetReceipt[s] IN
       /\ IsRunning(w)
       /\ sagaState[s] \in {"SourceConfirmed", "TimeoutReconcile"}
       /\ workerSawFill[w][r] = TRUE
       /\ chainReceiptFill[r] \in {"Unfinalized", "Finalized"}
       /\ sagaState' = [sagaState EXCEPT ![s] = "DestObservedUnfinalized"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* ArrivalVerifier detects recorded destination block hash was evicted by destination reorg.
DetectDestReorg(w, s) ==
    /\ LET r == sagaTargetReceipt[s] IN
       /\ IsRunning(w)
       /\ sagaState[s] = "DestObservedUnfinalized"
       /\ chainReceiptFill[r] = "None"
       /\ sagaState' = [sagaState EXCEPT ![s] = "SourceConfirmed"]
       /\ workerSawFill' = [workerSawFill EXCEPT ![w][r] = FALSE]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Atomic redb CAS over GLOBAL receipt key `r`:
\* Commits finalized arrival + reserves exact verifiedDelivered AT MOST ONCE across ALL sagas!
FinalizeAndReserveCredit(w, s) ==
    /\ LET r == sagaTargetReceipt[s] IN
       /\ IsRunning(w)
       /\ sagaState[s] \in {"SourceConfirmed", "DestObservedUnfinalized", "TimeoutReconcile"}
       /\ chainReceiptFill[r] = "Finalized"
       /\ chainReceiptDeliv[r] > 0
       /\ receiptOwner[r] = None
       /\ sagaReceipt[s] = None
       /\ receiptOwner' = [receiptOwner EXCEPT ![r] = s]
       /\ receiptClaimCount' = [receiptClaimCount EXCEPT ![r] = @ + 1]
       /\ sagaReceipt' = [sagaReceipt EXCEPT ![s] = r]
       /\ reserveCount' = [reserveCount EXCEPT ![s] = @ + 1]
       /\ verifiedDelivered' = [verifiedDelivered EXCEPT ![s] = chainReceiptDeliv[r]]
       /\ sagaState' = [sagaState EXCEPT ![s] = "SettledReserved"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Cross-saga deduplication: if a competing saga already atomically reserved global receipt r,
\* this saga observes the durable owner and exits cleanly without reserving or spending.
ObserveReceiptClaimedByOtherSaga(w, s) ==
    /\ LET r == sagaTargetReceipt[s] IN
       /\ IsRunning(w)
       /\ sagaState[s] \in {"SourceConfirmed", "DestObservedUnfinalized", "TimeoutReconcile"}
       /\ receiptOwner[r] \notin {None, s}
       /\ sagaReceipt[s] = None
       /\ sagaState' = [sagaState EXCEPT ![s] = "DuplicateSuperseded"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Idempotent absorption of duplicate fill logs after receipt r is already globally reserved.
IgnoreDuplicateFillEvent(w, r) ==
    /\ IsRunning(w)
    /\ workerSawFill[w][r] = TRUE
    /\ receiptOwner[r] /= None
    /\ workerSawFill' = [workerSawFill EXCEPT ![w][r] = FALSE]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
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
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Pure on-chain refund emission: requires FillDeadline, finalized source deposit, and no dest fill.
ChainEmitSourceRefund(r) ==
    /\ now >= FillDeadline
    /\ \E s \in Sagas : sagaTargetReceipt[s] = r /\ chainSrcStatus[s] = "Finalized"
    /\ chainReceiptFill[r] = "None"
    /\ ~chainReceiptRefund[r]
    /\ chainReceiptRefund' = [chainReceiptRefund EXCEPT ![r] = TRUE]
    /\ dstReorgsUsed' = [dstReorgsUsed EXCEPT ![r] = MaxDstReorgs]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, pendingFillEvents
       >>

ObserveSourceRefund(w, s) ==
    /\ LET r == sagaTargetReceipt[s] IN
       /\ IsRunning(w)
       /\ sagaState[s] = "TimeoutReconcile"
       /\ chainReceiptRefund[r] = TRUE
       /\ sagaReceipt[s] = None
       /\ sagaState' = [sagaState EXCEPT ![s] = "Refunded"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 5. Post-Async Fresh Re-Sim, Exact (execId, spendAmt) Approval, Hold & Completion
\* ---------------------------------------------------------------------------

\* Human approves a specific re-simulated (execId, spendAmt) <= verifiedDelivered[s].
ApprovePostAsync(s, spendAmt, exp) ==
    /\ sagaState[s] \in {"SettledReserved", "RecoverableCustodyHold"}
    /\ sagaReceipt[s] /= None
    /\ verifiedDelivered[s] > 0
    /\ spendAmt \in 1..verifiedDelivered[s]
    /\ CurrentVer(s, "post_dst") < 2
    /\ exp \in ExpiryChoices
    /\ LET nextVer == CurrentVer(s, "post_dst") + 1
           eid == MakeExecId(s, "post_dst", nextVer, spendAmt) IN
       /\ approvedExec' = [approvedExec EXCEPT ![s]["post_dst"] =
            [present |-> TRUE, execId |-> eid, ver |-> nextVer,
             spendAmt |-> spendAmt, expiresAt |-> exp]]
       /\ sagaState' = [sagaState EXCEPT ![s] = "PostAsyncApproved"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Approval withheld or expired -> safe RecoverableCustodyHold (funds intact on dst).
EnterRecoverableCustodyHold(w, s) ==
    /\ IsRunning(w)
    /\ \/ sagaState[s] = "SettledReserved"
       \/ (sagaState[s] = "PostAsyncApproved" /\ ~HasLiveApproval(s, "post_dst"))
    /\ sagaState' = [sagaState EXCEPT ![s] = "RecoverableCustodyHold"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* Post-async broadcast MUST match BOTH the exact approved execId AND exact approved spendAmt!
BroadcastPostAsyncBundle(w, s, spendAmt) ==
    /\ IsRunning(w)
    /\ sagaState[s] = "PostAsyncApproved"
    /\ sagaReceipt[s] /= None
    /\ HasLiveApproval(s, "post_dst")
    /\ LET appr == approvedExec[s]["post_dst"] IN
       /\ spendAmt = appr.spendAmt
       /\ spendAmt \in 1..verifiedDelivered[s]
       /\ postAsyncSpent[s] = 0
       /\ postAsyncSpent' = [postAsyncSpent EXCEPT ![s] = spendAmt]
       /\ sagaState' = [sagaState EXCEPT ![s] = "Completed"]
       /\ broadcastExec' = [broadcastExec EXCEPT ![s]["post_dst"] =
            [present |-> TRUE, execId |-> appr.execId, spendAmt |-> spendAmt,
             withinExpiry |-> (now <= appr.expiresAt)]]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec,
        nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, preAsyncExecuted,
        workerStatus, workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* 6. Worker Crash & Recovery (Volatile State Wiped, Durable redb Preserved)
\* ---------------------------------------------------------------------------

WorkerCrash(w) ==
    /\ workerStatus[w] = "Running"
    /\ crashesUsed < MaxCrashes
    /\ workerStatus' = [workerStatus EXCEPT ![w] = "Crashed"]
    /\ workerSawFill' = [workerSawFill EXCEPT ![w] = [r \in Receipts |-> FALSE]]
    /\ crashesUsed' = crashesUsed + 1
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

WorkerRestart(w) ==
    /\ workerStatus[w] = "Crashed"
    /\ workerStatus' = [workerStatus EXCEPT ![w] = "Running"]
    /\ UNCHANGED <<
        strategy, preAsyncEligible, sagaTargetReceipt, now,
        approvedExec, broadcastExec,
        sagaState, nonceLeased,
        receiptOwner, receiptClaimCount, sagaReceipt, reserveCount,
        verifiedDelivered, postAsyncSpent, preAsyncExecuted,
        workerSawFill, crashesUsed,
        chainSrcStatus, srcReorgsUsed,
        chainReceiptFill, chainReceiptDeliv, chainReceiptRefund, dstReorgsUsed,
        pendingFillEvents
       >>

\* ---------------------------------------------------------------------------
\* Next-State Relation & Specification
\* ---------------------------------------------------------------------------

Next ==
    \/ AdvanceClock
    \/ \E w \in Workers :
        IF IsRunning(w)
        THEN \/ (crashesUsed < MaxCrashes /\ WorkerCrash(w))
             \/ \E r \in Receipts :
                 IF workerSawFill[w][r]
                 THEN IgnoreDuplicateFillEvent(w, r)
                 ELSE WorkerPollFillEvent(w, r)
        ELSE WorkerRestart(w)
    \/ \E r \in Receipts :
        LET fill == chainReceiptFill[r] IN
        IF fill = "None"
        THEN IF chainReceiptRefund[r]
             THEN FALSE
             ELSE \/ (IF \E s \in Sagas :
                             sagaTargetReceipt[s] = r
                             /\ (chainSrcStatus[s] = "Unfinalized" \/ chainSrcStatus[s] = "Finalized")
                      THEN \E amt \in 1..MaxDelivered : ChainEmitDstFillUnfinalized(r, amt)
                      ELSE FALSE)
                  \/ (now >= FillDeadline /\ ChainEmitSourceRefund(r))
        ELSE IF fill = "Unfinalized"
        THEN \/ NetworkDuplicateFillEvent(r)
             \/ DestChainReorg(r)
             \/ ChainFinalizeDstFill(r)
        ELSE NetworkDuplicateFillEvent(r)
    \/ \E s \in Sagas :
        LET st == sagaState[s]
            src == chainSrcStatus[s] IN
        \/ (IF src = "Unfinalized"
            THEN \/ ChainFinalizeSource(s)
                 \/ SourceChainReorg(s)
                 \/ (st /= "Planned" /\ st /= "IntentJournaled" /\ ChainRevertSource(s))
            ELSE IF src = "None"
            THEN \/ ((st = "SourceBroadcast" \/ st = "NeedsReconciliation") /\ ChainIncludeSource(s))
                 \/ (st /= "Planned" /\ st /= "IntentJournaled" /\ ChainRevertSource(s))
            ELSE FALSE)
        \/ (IF st = "Completed" \/ st = "Refunded" \/ st = "SourceFailed" \/ st = "DuplicateSuperseded"
            THEN FALSE
            ELSE IF st = "SourceConfirmed"
            THEN LET r == sagaTargetReceipt[s]
                     fill == chainReceiptFill[r]
                     owner == receiptOwner[r] IN
                 \E w \in Workers :
                     IsRunning(w) /\
                     ( \/ (IF src = "None" THEN DetectSourceReorg(w, s)
                           ELSE IF src = "Reverted" THEN ObserveSourceFailed(w, s)
                           ELSE FALSE)
                       \/ (IF now >= FillDeadline THEN EnterTimeoutReconcile(w, s) ELSE FALSE)
                       \/ (IF fill /= "None" THEN ObserveDestFillUnfinalized(w, s) ELSE FALSE)
                       \/ (IF owner = None
                           THEN IF fill = "Finalized" THEN FinalizeAndReserveCredit(w, s) ELSE FALSE
                           ELSE IF owner /= s THEN ObserveReceiptClaimedByOtherSaga(w, s) ELSE FALSE) )
            ELSE IF st = "SettledReserved"
            THEN \/ (IF CurrentVer(s, "post_dst") < 2 /\ verifiedDelivered[s] > 0
                     THEN \E exp \in ExpiryChoices, amt \in 1..verifiedDelivered[s] :
                              ApprovePostAsync(s, amt, exp)
                     ELSE FALSE)
                 \/ \E w \in Workers : IsRunning(w) /\ EnterRecoverableCustodyHold(w, s)
            ELSE IF st = "PostAsyncApproved"
            THEN IF HasLiveApproval(s, "post_dst")
                 THEN \E w \in Workers :
                          IsRunning(w)
                          /\ BroadcastPostAsyncBundle(w, s, approvedExec[s]["post_dst"].spendAmt)
                 ELSE \E w \in Workers :
                          IsRunning(w) /\ EnterRecoverableCustodyHold(w, s)
            ELSE IF st = "DestObservedUnfinalized"
            THEN LET r == sagaTargetReceipt[s]
                     fill == chainReceiptFill[r]
                     owner == receiptOwner[r] IN
                 IF fill = "Unfinalized" /\ (owner = None \/ owner = s)
                 THEN FALSE
                 ELSE \E w \in Workers :
                          IsRunning(w) /\
                          ( \/ (IF fill = "None" THEN DetectDestReorg(w, s) ELSE FALSE)
                            \/ (IF owner = None
                                THEN IF fill = "Finalized" THEN FinalizeAndReserveCredit(w, s) ELSE FALSE
                                ELSE IF owner /= s THEN ObserveReceiptClaimedByOtherSaga(w, s) ELSE FALSE) )
            ELSE IF st = "TimeoutReconcile"
            THEN LET r == sagaTargetReceipt[s]
                     fill == chainReceiptFill[r]
                     owner == receiptOwner[r] IN
                 \E w \in Workers :
                     IsRunning(w) /\
                     ( \/ (IF src = "None" THEN DetectSourceReorg(w, s)
                           ELSE IF src = "Reverted" THEN ObserveSourceFailed(w, s)
                           ELSE FALSE)
                       \/ (IF fill /= "None" THEN ObserveDestFillUnfinalized(w, s) ELSE FALSE)
                       \/ (IF owner = None
                           THEN IF fill = "Finalized" THEN FinalizeAndReserveCredit(w, s) ELSE FALSE
                           ELSE IF owner /= s THEN ObserveReceiptClaimedByOtherSaga(w, s) ELSE FALSE)
                       \/ (IF chainReceiptRefund[r] THEN ObserveSourceRefund(w, s) ELSE FALSE) )
            ELSE IF st = "RecoverableCustodyHold"
            THEN IF CurrentVer(s, "post_dst") < 2 /\ verifiedDelivered[s] > 0
                 THEN \E exp \in ExpiryChoices, amt \in 1..verifiedDelivered[s] :
                          ApprovePostAsync(s, amt, exp)
                 ELSE FALSE
            ELSE IF st = "SourceBroadcast"
            THEN \E w \in Workers :
                     IsRunning(w) /\
                     ( \/ SourceBroadcastAmbiguousTimeout(w, s)
                       \/ IF src = "Reverted" THEN ObserveSourceFailed(w, s)
                          ELSE IF src /= "None" THEN ObserveSourceConfirmed(w, s)
                          ELSE FALSE )
            ELSE IF st = "NeedsReconciliation"
            THEN IF src = "None"
                 THEN FALSE
                 ELSE IF src = "Reverted"
                 THEN \E w \in Workers : IsRunning(w) /\ ObserveSourceFailed(w, s)
                 ELSE \E w \in Workers : IsRunning(w) /\ ObserveSourceConfirmed(w, s)
            ELSE IF st = "IntentJournaled"
            THEN \E w \in Workers : IsRunning(w) /\ BroadcastSource(w, s)
            ELSE IF st = "Planned"
            THEN \/ ApproveSource(s)
                 \/ (strategy = "ParallelPreAsync" /\ ApprovePreAsync(s))
                 \/ \E w \in Workers :
                        IsRunning(w) /\
                        ( \/ (strategy = "ParallelPreAsync" /\ ExecutePreAsyncBundle(w, s))
                          \/ JournalSourceIntent(w, s) )
            ELSE FALSE)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Safety Invariants (Checked Exhaustively by TLC)
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ strategy \in Strategies
    /\ now \in Nat /\ now <= MaxTime
    /\ crashesUsed \in Nat /\ crashesUsed <= MaxCrashes
    /\ \A s \in Sagas :
        /\ preAsyncEligible[s] \in BOOLEAN
        /\ sagaTargetReceipt[s] \in Receipts
        /\ sagaState[s] \in SagaStates
        /\ nonceLeased[s] \in BOOLEAN
        /\ (sagaReceipt[s] = None \/ sagaReceipt[s] \in Receipts)
        /\ reserveCount[s] \in Nat /\ reserveCount[s] <= 3
        /\ verifiedDelivered[s] \in Nat /\ verifiedDelivered[s] <= MaxDelivered
        /\ postAsyncSpent[s] \in Nat /\ postAsyncSpent[s] <= MaxDelivered
        /\ preAsyncExecuted[s] \in BOOLEAN
        /\ chainSrcStatus[s] \in SrcChainStates
        /\ srcReorgsUsed[s] \in Nat /\ srcReorgsUsed[s] <= MaxSrcReorgs
        /\ LET as == approvedExec[s]
               bs == broadcastExec[s] IN
           \A l \in Legs :
               LET a == as[l]
                   b == bs[l]
                   ae == a.execId
                   be == b.execId IN
               /\ a.present \in BOOLEAN
               /\ ae.saga \in Sagas
               /\ ae.leg \in Legs
               /\ ae.ver \in Nat /\ ae.ver <= 2
               /\ ae.spendAmt \in Nat /\ ae.spendAmt <= MaxDelivered
               /\ a.ver \in Nat /\ a.ver <= 2
               /\ a.spendAmt \in Nat /\ a.spendAmt <= MaxDelivered
               /\ a.expiresAt \in Int /\ a.expiresAt >= -1 /\ a.expiresAt <= MaxTime
               /\ b.present \in BOOLEAN
               /\ be.saga \in Sagas
               /\ be.leg \in Legs
               /\ be.ver \in Nat /\ be.ver <= 2
               /\ be.spendAmt \in Nat /\ be.spendAmt <= MaxDelivered
               /\ b.spendAmt \in Nat /\ b.spendAmt <= MaxDelivered
               /\ b.withinExpiry \in BOOLEAN
    /\ \A r \in Receipts :
        /\ (receiptOwner[r] = None \/ receiptOwner[r] \in Sagas)
        /\ receiptClaimCount[r] \in Nat /\ receiptClaimCount[r] <= 3
        /\ chainReceiptFill[r] \in DstFillStates
        /\ chainReceiptDeliv[r] \in Nat /\ chainReceiptDeliv[r] <= MaxDelivered
        /\ chainReceiptRefund[r] \in BOOLEAN
        /\ dstReorgsUsed[r] \in Nat /\ dstReorgsUsed[r] <= MaxDstReorgs
        /\ (pendingFillEvents[r] = 0 \/ pendingFillEvents[r] = 1)
    /\ \A w \in Workers :
        /\ workerStatus[w] \in WorkerStatuses
        /\ LET wf == workerSawFill[w] IN
           \A r \in Receipts : wf[r] \in BOOLEAN

\* FC-07 Safety Invariant 1: Per-saga AND cross-saga global receipt at-most-once reservation.
AtMostOnceReservation ==
    /\ \A r \in Receipts :
        /\ receiptClaimCount[r] <= 1
        /\ Cardinality({s \in Sagas : sagaReceipt[s] = r}) <= 1
        /\ receiptOwner[r] /= None =>
            /\ sagaReceipt[receiptOwner[r]] = r
            /\ receiptClaimCount[r] = 1
    /\ \A s \in Sagas :
        /\ reserveCount[s] <= 1
        /\ sagaReceipt[s] /= None =>
            /\ receiptOwner[sagaReceipt[s]] = s
            /\ reserveCount[s] = 1
    /\ \A s1, s2 \in Sagas :
        (s1 /= s2 /\ sagaReceipt[s1] /= None) => sagaReceipt[s1] /= sagaReceipt[s2]

\* FC-07 Safety Invariant 2: No post-async bundle spends unreserved, unfinalized,
\* refunded, or over-allocated inventory, and exact spend matches approved spend.
NoUnreservedSpend ==
    \A s \in Sagas :
        postAsyncSpent[s] > 0 =>
            /\ sagaReceipt[s] \in Receipts
            /\ HasApproval(s, "post_dst")
            /\ LET r == sagaReceipt[s] IN
               /\ receiptOwner[r] = s
               /\ receiptClaimCount[r] = 1
               /\ reserveCount[s] = 1
               /\ chainReceiptFill[r] = "Finalized"
               /\ ~chainReceiptRefund[r]
               /\ postAsyncSpent[s] = approvedExec[s]["post_dst"].spendAmt
               /\ postAsyncSpent[s] <= verifiedDelivered[s]
               /\ verifiedDelivered[s] <= chainReceiptDeliv[r]

\* FC-01 + FC-07 Safety Invariant 3: Every broadcast matches an exact live (execId, spendAmt)
\* human approval (checked both as state invariant and transition-level temporal property).
AuthorizedBroadcastOnly ==
    \A s \in Sagas, l \in Legs :
        broadcastExec[s][l].present =>
            /\ approvedExec[s][l].present
            /\ LET b == broadcastExec[s][l]
                   a == approvedExec[s][l] IN
               /\ b.execId = a.execId
               /\ b.spendAmt = a.spendAmt
               /\ b.withinExpiry = TRUE
               /\ (l = "post_dst" => b.spendAmt = postAsyncSpent[s] /\ b.spendAmt > 0)

\* Action-level safety property verifying at the exact broadcast step that now <= expiresAt
\* and both execId and spendAmt match the active human approval.
BroadcastMatchesLiveApproval ==
    [][broadcastExec' /= broadcastExec =>
        \A s \in Sagas, l \in Legs :
            (~broadcastExec[s][l].present /\ broadcastExec'[s][l].present) =>
                /\ approvedExec[s][l].present
                /\ now <= approvedExec[s][l].expiresAt
                /\ broadcastExec'[s][l].execId = approvedExec[s][l].execId
                /\ broadcastExec'[s][l].spendAmt = approvedExec[s][l].spendAmt]_vars

\* Auxiliary Safety Invariants reinforcing SPEC-02 §4 & SPEC-07 §5
JournalBeforeBroadcast ==
    \A s \in Sagas :
        broadcastExec[s]["src"].present => nonceLeased[s] = TRUE

RefundAndReservationExclusive ==
    \A s \in Sagas :
        ~(sagaState[s] = "Refunded" /\ (sagaReceipt[s] /= None \/ postAsyncSpent[s] > 0))

SequentialModeIsolation ==
    strategy = "SequentialSourceFirst" =>
        \A s \in Sagas : ~preAsyncExecuted[s]

ParallelPreAsyncPreconditions ==
    \A s \in Sagas :
        preAsyncExecuted[s] => (strategy = "ParallelPreAsync" /\ preAsyncEligible[s])

\* ---------------------------------------------------------------------------
\* Conditional Liveness (Verified Directly via CrossChainSagaLiveness.cfg)
\* ---------------------------------------------------------------------------

TerminalOrCustodySafe(s) ==
    sagaState[s] \in {
        "Completed",
        "RecoverableCustodyHold",
        "Refunded",
        "SourceFailed",
        "DuplicateSuperseded"
    }

\* Unified progress step per saga: reconciliation, finality observation, reservation,
\* cross-saga deduplication, refund observation, or explicit post-async broadcast/hold.
SagaProgressAction(s) ==
    LET st == sagaState[s]
        src == chainSrcStatus[s] IN
    \/ (src = "Unfinalized" /\ ChainFinalizeSource(s))
    \/ (src = "None" /\ (st = "SourceBroadcast" \/ st = "NeedsReconciliation") /\ ChainIncludeSource(s))
    \/ (IF st = "Completed" \/ st = "Refunded" \/ st = "SourceFailed"
           \/ st = "DuplicateSuperseded" \/ st = "RecoverableCustodyHold"
           \/ st = "Planned" \/ st = "IntentJournaled"
        THEN FALSE
        ELSE IF st = "SourceConfirmed"
        THEN LET r == sagaTargetReceipt[s]
                 fill == chainReceiptFill[r]
                 owner == receiptOwner[r] IN
             \E w \in Workers :
                 IsRunning(w) /\
                 ( \/ (IF src = "None" THEN DetectSourceReorg(w, s)
                       ELSE IF src = "Reverted" THEN ObserveSourceFailed(w, s)
                       ELSE FALSE)
                   \/ (IF owner = None
                       THEN IF fill = "Finalized" THEN FinalizeAndReserveCredit(w, s) ELSE FALSE
                       ELSE IF owner /= s THEN ObserveReceiptClaimedByOtherSaga(w, s) ELSE FALSE)
                   \/ (IF now >= FillDeadline THEN EnterTimeoutReconcile(w, s) ELSE FALSE) )
        ELSE IF st = "PostAsyncApproved"
        THEN IF HasLiveApproval(s, "post_dst")
             THEN \E w \in Workers :
                      IsRunning(w)
                      /\ BroadcastPostAsyncBundle(w, s, approvedExec[s]["post_dst"].spendAmt)
             ELSE \E w \in Workers :
                      IsRunning(w) /\ EnterRecoverableCustodyHold(w, s)
        ELSE IF st = "SettledReserved"
        THEN \E w \in Workers : IsRunning(w) /\ EnterRecoverableCustodyHold(w, s)
        ELSE IF st = "DestObservedUnfinalized"
        THEN LET r == sagaTargetReceipt[s]
                 fill == chainReceiptFill[r]
                 owner == receiptOwner[r] IN
             \E w \in Workers :
                 IsRunning(w) /\
                 ( \/ (IF fill = "None" THEN DetectDestReorg(w, s) ELSE FALSE)
                   \/ (IF owner = None
                       THEN IF fill = "Finalized" THEN FinalizeAndReserveCredit(w, s) ELSE FALSE
                       ELSE IF owner /= s THEN ObserveReceiptClaimedByOtherSaga(w, s) ELSE FALSE) )
        ELSE IF st = "TimeoutReconcile"
        THEN LET r == sagaTargetReceipt[s]
                 fill == chainReceiptFill[r]
                 owner == receiptOwner[r] IN
             \E w \in Workers :
                 IsRunning(w) /\
                 ( \/ (IF src = "None" THEN DetectSourceReorg(w, s)
                       ELSE IF src = "Reverted" THEN ObserveSourceFailed(w, s)
                       ELSE FALSE)
                   \/ (IF owner = None
                       THEN IF fill = "Finalized" THEN FinalizeAndReserveCredit(w, s) ELSE FALSE
                       ELSE IF owner /= s THEN ObserveReceiptClaimedByOtherSaga(w, s) ELSE FALSE)
                   \/ (IF chainReceiptRefund[r] THEN ObserveSourceRefund(w, s) ELSE FALSE) )
        ELSE IF src = "Reverted"
        THEN \E w \in Workers : IsRunning(w) /\ ObserveSourceFailed(w, s)
        ELSE IF src /= "None"
        THEN \E w \in Workers : IsRunning(w) /\ ObserveSourceConfirmed(w, s)
        ELSE FALSE)

\* Under weak fairness of clock progression, worker recovery, chain finality/refund,
\* and saga reconciliation/broadcast-or-hold progress, every broadcast saga reaches a
\* safe terminal/custody state and no live post-async approval stutters at MaxTime.
Fairness ==
    /\ WF_vars(AdvanceClock)
    /\ \A w \in Workers : WF_vars(WorkerRestart(w))
    /\ \A r \in Receipts :
        /\ WF_vars(ChainFinalizeDstFill(r))
        /\ WF_vars(ChainEmitSourceRefund(r))
    /\ \A s \in Sagas : WF_vars(SagaProgressAction(s))

LiveSpec == Spec /\ Fairness

EventualSafeOutcome ==
    \A s \in Sagas :
        (sagaState[s] = "SourceBroadcast") ~> TerminalOrCustodySafe(s)

PostAsyncApprovalProgress ==
    \A s \in Sagas :
        (sagaState[s] = "PostAsyncApproved") ~>
            (sagaState[s] \in {"Completed", "RecoverableCustodyHold"})

=============================================================================

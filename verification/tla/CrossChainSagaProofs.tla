------------------------ MODULE CrossChainSagaProofs ------------------------
(*
 * Unbounded Inductive Safety Proof Module (TLAPS / `tlapm`) for
 * `CrossChainSaga.tla` (SPEC-07 §5, SPEC-02 §4, FC-01, FC-07, BL-301b).
 *
 * Extends bounded TLC model checking (`CrossChainSaga.cfg`: 26.8M states for
 * |Sagas|=2, |Receipts|=1, |Workers|=2, MaxTime=2) to ARBITRARY finite sets
 * `Sagas`, `Receipts`, `Workers` and ARBITRARY natural horizons `MaxTime`,
 * `FillDeadline`, `MaxDelivered`, `MaxSrcReorgs`, `MaxDstReorgs`, `MaxCrashes`.
 *
 * Proof Architecture:
 *   1. `SafetyInvariants` — Conjunction of all 8 safety invariants from
 *      `CrossChainSaga.tla`.
 *   2. `IndInv` — Inductive strengthening adding 5 exact structural coupling
 *      invariants required so `IndInv /\ [Next]_vars => IndInv'` closes without
 *      appealing to execution history:
 *        - `ReceiptCountCoupling`      (exact 0/1 bijection with receiptOwner/sagaReceipt)
 *        - `ChainFillRefundExclusivity` (canonical mutual exclusion of fill vs refund)
 *        - `ReservationChainCoupling`  (every reserved receipt is finalized, unrefunded, exact amt)
 *        - `StateLifecycleCoupling`    (exact state <-> nonce/broadcast/receipt/spend coupling)
 *        - `ApprovalSpendCoupling`     (src & pre_dst approvals carry zero post-async spendAmt)
 *   3. Theorem Hierarchy:
 *        - `LEMMA InitImpliesIndInv`       : Init => IndInv
 *        - `LEMMA StutterPreservesIndInv`  : IndInv /\ UNCHANGED vars => IndInv'
 *        - `LEMMA NextPreservesIndInv`     : IndInv /\ [Next]_vars => IndInv'
 *        - `LEMMA IndInvImpliesSafety`     : IndInv => SafetyInvariants
 *        - `THEOREM UnboundedSafety`       : Spec => []SafetyInvariants
 *        - `THEOREM UnboundedBroadcastAuth`: Spec => BroadcastMatchesLiveApproval
 *
 * Verification Status (see `verification/tla/README.md` & formal-proofs-report.md):
 *   - Syntax, level checking & operator resolution checked LIVE by `tla2sany.SANY`.
 *   - `IndInv` exhaustively model-checked LIVE by `tlc2.TLC` across all 26,839,159 states
 *     (2,878,081 distinct states, depth 33, 0 errors) of `CrossChainSaga.cfg`.
 *   - Deductive proof discharge (`tlapm` with Zenon / SMT / PTL backends) has NOT been
 *     executed on this host because `tlapm` is not installed locally.
 *)

EXTENDS CrossChainSaga, TLAPS

\* Named restatement of `CrossChainSaga`'s domain assumptions so TLAPS proof steps
\* can cite them explicitly.
ASSUME UnboundedDomainAssumptions ==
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

\* ---------------------------------------------------------------------------
\* Safety Invariant Bundle & Inductive Strengthening (`IndInv`)
\* ---------------------------------------------------------------------------

SafetyInvariants ==
    /\ TypeOK
    /\ AtMostOnceReservation
    /\ NoUnreservedSpend
    /\ AuthorizedBroadcastOnly
    /\ JournalBeforeBroadcast
    /\ RefundAndReservationExclusive
    /\ SequentialModeIsolation
    /\ ParallelPreAsyncPreconditions

\* Exact set of saga states reachable only after atomic destination receipt reservation.
PostReservationStates ==
    {"SettledReserved", "PostAsyncApproved", "RecoverableCustodyHold", "Completed"}

\* Coupling 1: Exact 0/1 bijection between reservation ownership and monotonic counters.
\* Needed by `FinalizeAndReserveCredit` to preserve `receiptClaimCount[r] <= 1`,
\* `reserveCount[s] <= 1`, and `TypeOK` range `0..3`.
ReceiptCountCoupling ==
    /\ \A r \in Receipts :
        /\ (receiptOwner[r] = None <=> receiptClaimCount[r] = 0)
        /\ (receiptOwner[r] /= None <=> receiptClaimCount[r] = 1)
    /\ \A s \in Sagas :
        /\ (sagaReceipt[s] = None <=> reserveCount[s] = 0)
        /\ (sagaReceipt[s] /= None <=> reserveCount[s] = 1)

\* Coupling 2: Canonical mutual exclusion between on-chain destination fill and source refund,
\* plus exact positivity of `chainReceiptDeliv[r]` whenever a fill exists.
ChainFillRefundExclusivity ==
    \A r \in Receipts :
        /\ (chainReceiptFill[r] /= "None" => ~chainReceiptRefund[r])
        /\ (chainReceiptFill[r] = "None" => chainReceiptDeliv[r] = 0)
        /\ (chainReceiptFill[r] /= "None" => chainReceiptDeliv[r] > 0)

\* Coupling 3: Every reserved saga receipt binds to its target receipt, which is canonically
\* finalized, unrefunded, and matches `verifiedDelivered[s] > 0` identically.
ReservationChainCoupling ==
    \A s \in Sagas :
        sagaReceipt[s] /= None =>
            LET r == sagaReceipt[s] IN
            /\ r = sagaTargetReceipt[s]
            /\ chainReceiptFill[r] = "Finalized"
            /\ ~chainReceiptRefund[r]
            /\ verifiedDelivered[s] > 0
            /\ verifiedDelivered[s] = chainReceiptDeliv[r]

\* Coupling 4: Exact lifecycle coupling between `sagaState[s]` and durable/broadcast flags.
\* Prevents post-broadcast re-approval overwrites and closes `RefundAndReservationExclusive`.
StateLifecycleCoupling ==
    \A s \in Sagas :
        /\ (sagaState[s] /= "Planned" <=> nonceLeased[s] = TRUE)
        /\ (sagaState[s] \notin {"Planned", "IntentJournaled"} <=> broadcastExec[s]["src"].present)
        /\ (broadcastExec[s]["pre_dst"].present <=> preAsyncExecuted[s])
        /\ (sagaReceipt[s] /= None <=> sagaState[s] \in PostReservationStates)
        /\ (postAsyncSpent[s] > 0 <=> sagaState[s] = "Completed")
        /\ (broadcastExec[s]["post_dst"].present <=> sagaState[s] = "Completed")

\* Coupling 5: Source and pre-async approvals carry zero post-async spendAmt, matching
\* the `spendAmt |-> 0` audit fields emitted by `BroadcastSource` & `ExecutePreAsyncBundle`.
ApprovalSpendCoupling ==
    \A s \in Sagas :
        /\ approvedExec[s]["src"].spendAmt = 0
        /\ approvedExec[s]["pre_dst"].spendAmt = 0

\* Complete Inductive Invariant
IndInv ==
    /\ SafetyInvariants
    /\ ReceiptCountCoupling
    /\ ChainFillRefundExclusivity
    /\ ReservationChainCoupling
    /\ StateLifecycleCoupling
    /\ ApprovalSpendCoupling

\* ---------------------------------------------------------------------------
\* Auxiliary Finite-Set Lemma for Cross-Saga Singleton Cardinality
\* ---------------------------------------------------------------------------

LEMMA SingletonCardinality ==
    ASSUME NEW S, NEW x \in S
    PROVE Cardinality({y \in S : y = x}) = 1
PROOF
    <1>1. {y \in S : y = x} = {x}
        BY Zenon
    <1>2. QED
        BY <1>1, SMT

\* ---------------------------------------------------------------------------
\* Base Case: Init => IndInv
\* ---------------------------------------------------------------------------

LEMMA InitImpliesIndInv == Init => IndInv
PROOF
    <1> SUFFICES ASSUME Init PROVE IndInv
        OBVIOUS
    <1>1. TypeOK
        BY UnboundedDomainAssumptions, SMT
           DEF Init, TypeOK, Strategies, Legs, SagaStates, SrcChainStates,
               DstFillStates, WorkerStatuses, ExecIdDomain, ApprovalRecordDomain,
               BroadcastRecordDomain, NoApproval, NoBroadcast, MakeExecId
    <1>2. AtMostOnceReservation
        <2>1. \A r \in Receipts : {s \in Sagas : sagaReceipt[s] = r} = {}
            BY UnboundedDomainAssumptions, Zenon DEF Init
        <2>2. QED
            BY <2>1, UnboundedDomainAssumptions, SMT DEF Init, AtMostOnceReservation
    <1>3. NoUnreservedSpend /\ AuthorizedBroadcastOnly /\ JournalBeforeBroadcast
          /\ RefundAndReservationExclusive /\ SequentialModeIsolation
          /\ ParallelPreAsyncPreconditions
        BY UnboundedDomainAssumptions, SMT
           DEF Init, NoUnreservedSpend, AuthorizedBroadcastOnly, JournalBeforeBroadcast,
               RefundAndReservationExclusive, SequentialModeIsolation,
               ParallelPreAsyncPreconditions, NoBroadcast, NoApproval, MakeExecId
    <1>4. ReceiptCountCoupling /\ ChainFillRefundExclusivity /\ ReservationChainCoupling
          /\ StateLifecycleCoupling /\ ApprovalSpendCoupling
        BY UnboundedDomainAssumptions, SMT
           DEF Init, ReceiptCountCoupling, ChainFillRefundExclusivity,
               ReservationChainCoupling, StateLifecycleCoupling, ApprovalSpendCoupling,
               PostReservationStates, NoApproval, NoBroadcast, MakeExecId
    <1>5. QED
        BY <1>1, <1>2, <1>3, <1>4 DEF IndInv, SafetyInvariants

\* ---------------------------------------------------------------------------
\* Stuttering Step: IndInv /\ UNCHANGED vars => IndInv'
\* ---------------------------------------------------------------------------

LEMMA StutterPreservesIndInv == IndInv /\ UNCHANGED vars => IndInv'
PROOF
    BY Zenon
       DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
           AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
           SequentialModeIsolation, ParallelPreAsyncPreconditions,
           ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
           StateLifecycleCoupling, ApprovalSpendCoupling, PostReservationStates,
           HasApproval, vars

\* ---------------------------------------------------------------------------
\* Inductive Step: IndInv /\ [Next]_vars => IndInv'
\* Covers all 32 concrete actions in `CrossChainSaga!Next`.
\* ---------------------------------------------------------------------------

LEMMA NextPreservesIndInv == IndInv /\ [Next]_vars => IndInv'
PROOF
    <1> SUFFICES ASSUME IndInv, [Next]_vars PROVE IndInv'
        OBVIOUS
    <1>1. CASE UNCHANGED vars
        BY <1>1, StutterPreservesIndInv
    <1>2. CASE AdvanceClock
        BY <1>2, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, HasApproval, AdvanceClock
    <1>3. CASE \E w \in Workers : WorkerCrash(w) \/ WorkerRestart(w)
        BY <1>3, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, HasApproval,
               WorkerStatuses, WorkerCrash, WorkerRestart
    <1>4. CASE \E w \in Workers, r \in Receipts :
               WorkerPollFillEvent(w, r) \/ IgnoreDuplicateFillEvent(w, r)
        BY <1>4, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, HasApproval,
               WorkerPollFillEvent, IgnoreDuplicateFillEvent
    <1>5. CASE \E r \in Receipts :
               \/ (\E amt \in 1..MaxDelivered : ChainEmitDstFillUnfinalized(r, amt))
               \/ NetworkDuplicateFillEvent(r)
               \/ DestChainReorg(r)
               \/ ChainFinalizeDstFill(r)
               \/ ChainEmitSourceRefund(r)
        \* Key insight: every reserved receipt already satisfies `chainReceiptFill[r] = "Finalized"`
        \* (by `ReservationChainCoupling`), so none of these 5 chain actions can modify a
        \* finalized receipt's fill status, delivered amount, or refund flag.
        BY <1>5, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, HasApproval,
               DstFillStates, ChainEmitDstFillUnfinalized, NetworkDuplicateFillEvent,
               DestChainReorg, ChainFinalizeDstFill, ChainEmitSourceRefund
    <1>6. CASE \E s \in Sagas : ApproveSource(s) \/ ApprovePreAsync(s)
        \* By `StateLifecycleCoupling`, `sagaState[s] = "Planned"` implies `~broadcastExec[s]["src"].present`
        \* and `~preAsyncExecuted[s]` implies `~broadcastExec[s]["pre_dst"].present`, so no already-broadcast
        \* leg approval is ever overwritten, and `spendAmt |-> 0` preserves `ApprovalSpendCoupling`.
        BY <1>6, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, HasApproval,
               ExecIdDomain, ApprovalRecordDomain, MakeExecId, Legs,
               ApproveSource, ApprovePreAsync
    <1>7. CASE \E s \in Sagas, exp \in ExpiryChoices, amt \in 1..MaxDelivered :
               ApprovePostAsync(s, amt, exp)
        \* Guard requires `sagaState[s] \in {"SettledReserved", "RecoverableCustodyHold"}`, which
        \* stays inside `PostReservationStates` and excludes `"Completed"`. By `StateLifecycleCoupling`,
        \* `postAsyncSpent[s] = 0` and `~broadcastExec[s]["post_dst"].present`, preserving both
        \* `NoUnreservedSpend` and `AuthorizedBroadcastOnly`.
        BY <1>7, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, PostReservationStates,
               HasApproval, CurrentVer, ExpiryChoices, ExecIdDomain, ApprovalRecordDomain,
               MakeExecId, SagaStates, Legs, ApprovePostAsync
    <1>8. CASE \E s \in Sagas :
               \/ ChainIncludeSource(s)
               \/ ChainFinalizeSource(s)
               \/ SourceChainReorg(s)
               \/ ChainRevertSource(s)
        BY <1>8, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, HasApproval,
               SrcChainStates, ChainIncludeSource, ChainFinalizeSource,
               SourceChainReorg, ChainRevertSource
    <1>9. CASE \E s \in Sagas, w \in Workers : ExecutePreAsyncBundle(w, s)
        \* Guard enforces `strategy = "ParallelPreAsync"`, `preAsyncEligible[s] = TRUE`, and
        \* `HasLiveApproval(s, "pre_dst")`. `ApprovalSpendCoupling` provides `appr.spendAmt = 0`.
        BY <1>9, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling,
               HasApproval, HasLiveApproval, BroadcastRecordDomain, Legs,
               ExecutePreAsyncBundle
    <1>10. CASE \E s \in Sagas, w \in Workers :
                JournalSourceIntent(w, s) \/ BroadcastSource(w, s)
        \* `JournalSourceIntent` pairs `sagaState'[s] = "IntentJournaled"` with `nonceLeased'[s] = TRUE`.
        \* `BroadcastSource` requires `nonceLeased[s] = TRUE`, `HasLiveApproval(s, "src")`, and uses
        \* `ApprovalSpendCoupling` (`appr.spendAmt = 0`) to preserve `AuthorizedBroadcastOnly`.
        BY <1>10, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, PostReservationStates,
               HasApproval, HasLiveApproval, BroadcastRecordDomain, SagaStates, Legs,
               JournalSourceIntent, BroadcastSource
    <1>11. CASE \E s \in Sagas, w \in Workers :
                \/ SourceBroadcastAmbiguousTimeout(w, s)
                \/ ObserveSourceConfirmed(w, s)
                \/ DetectSourceReorg(w, s)
                \/ ObserveSourceFailed(w, s)
                \/ ObserveDestFillUnfinalized(w, s)
                \/ DetectDestReorg(w, s)
                \/ ObserveReceiptClaimedByOtherSaga(w, s)
                \/ EnterTimeoutReconcile(w, s)
                \/ ObserveSourceRefund(w, s)
        \* All 9 transitions keep `sagaState[s]` outside `{"Planned", "IntentJournaled"}` AND
        \* outside `PostReservationStates`, leaving `sagaReceipt[s] = None` and `postAsyncSpent[s] = 0`.
        BY <1>11, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, PostReservationStates,
               HasApproval, SagaStates,
               SourceBroadcastAmbiguousTimeout, ObserveSourceConfirmed, DetectSourceReorg,
               ObserveSourceFailed, ObserveDestFillUnfinalized, DetectDestReorg,
               ObserveReceiptClaimedByOtherSaga, EnterTimeoutReconcile, ObserveSourceRefund
    <1>12. CASE \E s \in Sagas, w \in Workers : FinalizeAndReserveCredit(w, s)
        \* Critical FC-07 atomic CAS step: `receiptOwner[r] = None` & `sagaReceipt[s] = None`
        \* imply `receiptClaimCount[r] = 0`, `reserveCount[s] = 0` (`ReceiptCountCoupling`),
        \* and no other saga holds `r` (`AtMostOnceReservation`), yielding singleton cardinality 1.
        <2> PICK s \in Sagas, w \in Workers : FinalizeAndReserveCredit(w, s)
            BY <1>12
        <2> DEFINE r == sagaTargetReceipt[s]
        <2>1. {s0 \in Sagas : sagaReceipt'[s0] = r} = {s}
            BY UnboundedDomainAssumptions, Zenon
               DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation,
                   FinalizeAndReserveCredit
        <2>2. Cardinality({s0 \in Sagas : sagaReceipt'[s0] = r}) = 1
            BY <2>1, SingletonCardinality, UnboundedDomainAssumptions, Zenon
        <2>3. \A r2 \in Receipts : r2 /= r =>
              {s0 \in Sagas : sagaReceipt'[s0] = r2} = {s0 \in Sagas : sagaReceipt[s0] = r2}
            BY UnboundedDomainAssumptions, Zenon
               DEF IndInv, SafetyInvariants, TypeOK, FinalizeAndReserveCredit
        <2>4. AtMostOnceReservation'
            BY <2>2, <2>3, UnboundedDomainAssumptions, SMT
               DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation,
                   ReceiptCountCoupling, FinalizeAndReserveCredit
        <2>5. TypeOK' /\ NoUnreservedSpend' /\ AuthorizedBroadcastOnly'
              /\ JournalBeforeBroadcast' /\ RefundAndReservationExclusive'
              /\ SequentialModeIsolation' /\ ParallelPreAsyncPreconditions'
              /\ ReceiptCountCoupling' /\ ChainFillRefundExclusivity'
              /\ ReservationChainCoupling' /\ StateLifecycleCoupling'
              /\ ApprovalSpendCoupling'
            BY UnboundedDomainAssumptions, SMT
               DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
                   AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
                   SequentialModeIsolation, ParallelPreAsyncPreconditions,
                   ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
                   StateLifecycleCoupling, ApprovalSpendCoupling, PostReservationStates,
                   HasApproval, SagaStates, FinalizeAndReserveCredit
        <2>6. QED
            BY <2>4, <2>5 DEF IndInv, SafetyInvariants
    <1>13. CASE \E s \in Sagas, w \in Workers : EnterRecoverableCustodyHold(w, s)
        \* Stays inside `PostReservationStates \ {"Completed"}`.
        BY <1>13, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, PostReservationStates,
               HasApproval, SagaStates, EnterRecoverableCustodyHold
    <1>14. CASE \E s \in Sagas, w \in Workers, spendAmt \in 1..MaxDelivered :
                BroadcastPostAsyncBundle(w, s, spendAmt)
        \* Critical FC-01 + FC-07 broadcast step: `ReservationChainCoupling` & `AtMostOnceReservation`
        \* prove the reserved receipt `r` is owned exclusively by `s`, canonically finalized,
        \* unrefunded, and `spendAmt <= verifiedDelivered[s] = chainReceiptDeliv[r]`;
        \* `HasLiveApproval` & `spendAmt = appr.spendAmt` prove `AuthorizedBroadcastOnly'`.
        BY <1>14, UnboundedDomainAssumptions, SMT
           DEF IndInv, SafetyInvariants, TypeOK, AtMostOnceReservation, NoUnreservedSpend,
               AuthorizedBroadcastOnly, JournalBeforeBroadcast, RefundAndReservationExclusive,
               SequentialModeIsolation, ParallelPreAsyncPreconditions,
               ReceiptCountCoupling, ChainFillRefundExclusivity, ReservationChainCoupling,
               StateLifecycleCoupling, ApprovalSpendCoupling, PostReservationStates,
               HasApproval, HasLiveApproval, BroadcastRecordDomain, SagaStates, Legs,
               BroadcastPostAsyncBundle
    <1>15. QED
        BY <1>1, <1>2, <1>3, <1>4, <1>5, <1>6, <1>7, <1>8, <1>9, <1>10,
           <1>11, <1>12, <1>13, <1>14 DEF Next

\* ---------------------------------------------------------------------------
\* Projection & Main Unbounded Safety Theorems
\* ---------------------------------------------------------------------------

LEMMA IndInvImpliesSafety == IndInv => SafetyInvariants
PROOF
    BY DEF IndInv

THEOREM UnboundedSafety == Spec => []SafetyInvariants
PROOF
    <1>1. Spec => []IndInv
        BY InitImpliesIndInv, NextPreservesIndInv, PTL DEF Spec
    <1>2. QED
        BY <1>1, IndInvImpliesSafety, PTL

\* Action-level FC-01 + FC-07 theorem: at the exact step any (saga, leg) transitions to
\* broadcast, a live unexpired human approval exists matching both `execId` and `spendAmt`.
THEOREM UnboundedBroadcastAuth == Spec => BroadcastMatchesLiveApproval
PROOF
    <1>1. Spec => []IndInv
        BY InitImpliesIndInv, NextPreservesIndInv, PTL DEF Spec
    <1>2. [Next]_vars /\ IndInv =>
          [\A s \in Sagas, l \in Legs :
              (~broadcastExec[s][l].present /\ broadcastExec'[s][l].present) =>
                  /\ approvedExec[s][l].present
                  /\ now <= approvedExec[s][l].expiresAt
                  /\ broadcastExec'[s][l].execId = approvedExec[s][l].execId
                  /\ broadcastExec'[s][l].spendAmt = approvedExec[s][l].spendAmt]_vars
        <2> SUFFICES ASSUME [Next]_vars, IndInv
            PROVE [\A s \in Sagas, l \in Legs :
                      (~broadcastExec[s][l].present /\ broadcastExec'[s][l].present) =>
                          /\ approvedExec[s][l].present
                          /\ now <= approvedExec[s][l].expiresAt
                          /\ broadcastExec'[s][l].execId = approvedExec[s][l].execId
                          /\ broadcastExec'[s][l].spendAmt = approvedExec[s][l].spendAmt]_vars
            OBVIOUS
        <2>1. CASE \E s \in Sagas, w \in Workers : ExecutePreAsyncBundle(w, s)
            BY <2>1, UnboundedDomainAssumptions, SMT
               DEF IndInv, SafetyInvariants, TypeOK, ApprovalSpendCoupling,
                   HasApproval, HasLiveApproval, Legs, ExecutePreAsyncBundle
        <2>2. CASE \E s \in Sagas, w \in Workers : BroadcastSource(w, s)
            BY <2>2, UnboundedDomainAssumptions, SMT
               DEF IndInv, SafetyInvariants, TypeOK, ApprovalSpendCoupling,
                   HasApproval, HasLiveApproval, Legs, BroadcastSource
        <2>3. CASE \E s \in Sagas, w \in Workers, spendAmt \in 1..MaxDelivered :
                   BroadcastPostAsyncBundle(w, s, spendAmt)
            BY <2>3, UnboundedDomainAssumptions, SMT
               DEF IndInv, SafetyInvariants, TypeOK,
                   HasApproval, HasLiveApproval, Legs, BroadcastPostAsyncBundle
        <2>4. CASE broadcastExec' = broadcastExec
            BY <2>4
        <2>5. QED
            BY <2>1, <2>2, <2>3, <2>4
               DEF Next, vars, AdvanceClock, WorkerCrash, WorkerRestart,
                   WorkerPollFillEvent, IgnoreDuplicateFillEvent,
                   ChainEmitDstFillUnfinalized, NetworkDuplicateFillEvent,
                   DestChainReorg, ChainFinalizeDstFill, ChainEmitSourceRefund,
                   ApproveSource, ApprovePreAsync, ApprovePostAsync,
                   ChainIncludeSource, ChainFinalizeSource, SourceChainReorg,
                   ChainRevertSource, JournalSourceIntent,
                   SourceBroadcastAmbiguousTimeout, ObserveSourceConfirmed,
                   DetectSourceReorg, ObserveSourceFailed, ObserveDestFillUnfinalized,
                   DetectDestReorg, FinalizeAndReserveCredit,
                   ObserveReceiptClaimedByOtherSaga, EnterTimeoutReconcile,
                   ObserveSourceRefund, EnterRecoverableCustodyHold
    <1>3. QED
        BY <1>1, <1>2, PTL DEF Spec, BroadcastMatchesLiveApproval

=============================================================================

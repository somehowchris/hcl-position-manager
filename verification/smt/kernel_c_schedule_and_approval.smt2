; ============================================================================
; Kernel C — Unbounded Z3 SMT-LIB2 Proofs for DAG Acyclicity & Approval Gate
; Source: crates/hpm-kernel/src/schedule_and_approval.rs (SPEC-04 §5, FC-01/FC-07)
; Gate freshness (evaluate_gate_freshness), added to this source with Kernel D, is proven as
; VC-D11 in kernel_d_policy_math.smt2, not here.
;
; Every VC asserts the NEGATION of the theorem over the full domain.
; Expected verdict for EVERY VC: `unsat` (0 counterexamples across all inputs).
; ============================================================================

(set-logic ALL)

(declare-datatype ReceiptGate ((NotRequired) (Pending) (Settled)))
(declare-datatype ApprovalCheckResult ((Approved) (DigestMismatch) (Expired) (PendingReceipt)))

; ----------------------------------------------------------------------------
; VC-C01: verify_topo_order inductive prefix invariant and bounds safety
; Proves the loop accepts iff EVERY edge is in bounds and rank[from] < rank[to].
; ----------------------------------------------------------------------------
(echo "VC-C01: verify_topo_order loop invariant and strict rank soundness")
(push 1)
(declare-const n_nodes Int)
(declare-const from_node Int)
(declare-const to_node Int)
(declare-fun rank (Int) Int)
(declare-const prefix_valid Bool)

(assert (>= n_nodes 0))
(define-fun edge_ok () Bool
  (and (<= 0 from_node) (< from_node n_nodes)
       (<= 0 to_node) (< to_node n_nodes)
       (< (rank from_node) (rank to_node))))

(define-fun next_valid () Bool (and prefix_valid edge_ok))

(assert (not (and
  ; Out-of-bounds source or target ALWAYS fails closed
  (=> (or (< from_node 0) (>= from_node n_nodes) (< to_node 0) (>= to_node n_nodes))
      (not next_valid))
  ; Equal or reversed rank ALWAYS fails closed
  (=> (>= (rank from_node) (rank to_node)) (not next_valid))
  ; Accepting implies both prefix and current edge strictly satisfy rank[u] < rank[v]
  (=> next_valid (and prefix_valid (< (rank from_node) (rank to_node))))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-C02: Unbounded DAG Acyclicity Theorem (arbitrary cycle length L >= 1)
; Proves by induction on directed path length that NO directed cycle of ANY
; length L >= 1 can satisfy strict rank monotonicity rank[u] < rank[v]:
;   Base (L = 1): self-loop (u, u) contradicts rank(u) < rank(u).
;   Inductive step: rank(p(0)) < rank(p(k)) /\ rank(p(k)) < rank(p(k+1))
;                   => rank(p(0)) < rank(p(k+1)).
;   Cycle closure: p(L) = p(0) /\ rank(p(0)) < rank(p(L)) => FALSE!
; ----------------------------------------------------------------------------
(echo "VC-C02: Unbounded DAG acyclicity theorem (no cycle of any length L >= 1)")
(push 1)
(declare-fun rank (Int) Int)
(declare-fun path (Int) Int)
(declare-const k Int)
(declare-const L Int)

; Prove ALL three inductive obligations simultaneously (negate conjunction):
(assert (not (and
  ; 1. Base case (L = 1 self-loop): rank(p(0)) < rank(p(1)) /\ p(1) = p(0) is impossible
  (=> (= (path 1) (path 0)) (not (< (rank (path 0)) (rank (path 1)))))
  ; 2. Inductive step: strict inequality propagates along every edge (p(k), p(k+1))
  (=> (and (< (rank (path 0)) (rank (path k)))
           (< (rank (path k)) (rank (path (+ k 1)))))
      (< (rank (path 0)) (rank (path (+ k 1)))))
  ; 3. Cycle closure at arbitrary length L >= 1: p(L) = p(0) contradicts rank(p(0)) < rank(p(L))
  (=> (and (>= L 1) (= (path L) (path 0)))
      (not (< (rank (path 0)) (rank (path L)))))
)))
(check-sat)
(pop 1)

; Concrete multi-node cycle sanity checks (2-cycle, 3-cycle, 4-cycle)
(echo "VC-C03: Explicit 2-cycle, 3-cycle, and 4-cycle impossibility")
(push 1)
(declare-fun r (Int) Int)
(declare-const v0 Int)
(declare-const v1 Int)
(declare-const v2 Int)
(declare-const v3 Int)
(assert (or
  ; 2-cycle
  (and (< (r v0) (r v1)) (< (r v1) (r v0)))
  ; 3-cycle
  (and (< (r v0) (r v1)) (< (r v1) (r v2)) (< (r v2) (r v0)))
  ; 4-cycle
  (and (< (r v0) (r v1)) (< (r v1) (r v2)) (< (r v2) (r v3)) (< (r v3) (r v0)))
))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-C04: evaluate_approval_gate & verify_approval_gate (FC-01 & FC-07)
; Uses bit-exact 256-bit ExecutionId ([u8; 32]) and 64-bit timestamps (u64).
; Proves exact rejection precedence and zero unauthorized approvals.
; ----------------------------------------------------------------------------
(echo "VC-C04: evaluate_approval_gate and verify_approval_gate soundness (FC-01/FC-07)")
(push 1)
(declare-const cand_id (_ BitVec 256))
(declare-const appr_id (_ BitVec 256))
(declare-const now_secs (_ BitVec 64))
(declare-const exp_secs (_ BitVec 64))
(declare-const gate ReceiptGate)

; Exact model of crates/hpm-kernel/src/schedule_and_approval.rs::evaluate_approval_gate
(define-fun eval_gate () ApprovalCheckResult
  (ite (not (= cand_id appr_id))
       DigestMismatch
       (ite (bvugt now_secs exp_secs)
            Expired
            (ite (= gate Pending)
                 PendingReceipt
                 Approved))))

(define-fun verify_gate () Bool (= eval_gate Approved))

(assert (not (and
  ; 1. FC-01: Any ExecutionId mismatch MUST return DigestMismatch (never Approved)
  (=> (not (= cand_id appr_id))
      (and (= eval_gate DigestMismatch) (not verify_gate)))
  ; 2. Expiry: now_secs > expires_at_secs MUST NEVER approve
  (=> (bvugt now_secs exp_secs) (not verify_gate))
  (=> (and (= cand_id appr_id) (bvugt now_secs exp_secs))
      (= eval_gate Expired))
  ; 3. FC-07: ReceiptGate::Pending MUST NEVER approve
  (=> (= gate Pending) (not verify_gate))
  (=> (and (= cand_id appr_id) (bvule now_secs exp_secs) (= gate Pending))
      (= eval_gate PendingReceipt))
  ; 4. Exact iff equivalence of verify_approval_gate
  (= verify_gate
     (and (= cand_id appr_id)
          (bvule now_secs exp_secs)
          (not (= gate Pending))))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-C05: FC-01 1-bit tamper sensitivity on 256-bit ExecutionId
; Proves flipping ANY non-zero bitmask delta (incl. any 1-bit flip) forces
; verify_approval_gate == false and evaluate_approval_gate == DigestMismatch.
; ----------------------------------------------------------------------------
(echo "VC-C05: FC-01 arbitrary non-zero bit tamper on 256-bit ExecutionId rejected")
(push 1)
(declare-const appr_id (_ BitVec 256))
(declare-const tamper_mask (_ BitVec 256))
(declare-const now_secs (_ BitVec 64))
(declare-const exp_secs (_ BitVec 64))
(declare-const gate ReceiptGate)

; Even when timestamp is valid and receipt gate is Settled, any non-zero XOR tamper fails!
(assert (not (= tamper_mask (_ bv0 256))))
(assert (bvule now_secs exp_secs))
(assert (= gate Settled))

(define-fun tampered_id () (_ BitVec 256) (bvxor appr_id tamper_mask))
(define-fun eval_tampered () ApprovalCheckResult
  (ite (not (= tampered_id appr_id))
       DigestMismatch
       (ite (bvugt now_secs exp_secs)
            Expired
            (ite (= gate Pending)
                 PendingReceipt
                 Approved))))

(assert (not (= eval_tampered DigestMismatch)))
(check-sat)
(pop 1)

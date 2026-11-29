; ============================================================================
; Negative Mutation Proof — SPEC-04 §5 Requirement `ACCT-004` Scenario
;
; Scenario: A regression replaces exact cross-multiplication `lhs > rhs` in
; `exceeds_drain_guard` with truncated integer division:
;     `(loss * 10_000) / pre_base > max_drain_bps`
;
; Expected verdict: `sat` — Z3 MUST refute equivalence and emit a concrete
; counterexample where fractional basis points strictly exceed `max_drain_bps`
; while truncated integer division rounds down and misses the breach!
; ============================================================================

(set-logic QF_NIA)
(set-option :produce-models true)

(define-fun U64_MAX () Int 18446744073709551615)
(define-fun BPS_DENOM () Int 10000)

(declare-const pre_base Int)
(declare-const post_base Int)
(declare-const max_drain_bps Int)

; Valid domain for exceeds_drain_guard(u64, u64, u32) — completely unconstrained!
(assert (and (< 0 pre_base) (<= pre_base U64_MAX)))
(assert (and (<= 0 post_base) (< post_base pre_base)))
(assert (and (<= 0 max_drain_bps) (<= max_drain_bps BPS_DENOM)))

(define-fun loss () Int (- pre_base post_base))
(define-fun exact_lhs () Int (* loss BPS_DENOM))
(define-fun exact_rhs () Int (* pre_base max_drain_bps))
(define-fun truncated_bps () Int (div exact_lhs pre_base))

; Exact cross-multiplied guard detects a breach (TRUE)
(define-fun exact_breach () Bool (> exact_lhs exact_rhs))
; Buggy truncated-division guard MISSES the breach (FALSE)
(define-fun mutated_breach () Bool (> truncated_bps max_drain_bps))

; Search for a concrete bypass counterexample:
(assert exact_breach)
(assert (not mutated_breach))

(echo "NEG-MUT-01: Searching for ACCT-004 truncated-division bypass counterexample")
(check-sat)
(get-value (pre_base post_base max_drain_bps loss exact_lhs exact_rhs truncated_bps exact_breach mutated_breach))

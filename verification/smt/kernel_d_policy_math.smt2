; ============================================================================
; Kernel D — Unbounded Z3 SMT-LIB2 Proofs for Desired-State Policy Math
; Source: crates/hpm-kernel/src/policy_math.rs
;         (openspec/changes/declarative-desired-state/design.md §5.6), plus the Kernel C
;         gate-freshness addition in crates/hpm-kernel/src/schedule_and_approval.rs (VC-D11).
;
; Every `VC-` check asserts the NEGATION of the theorem over the full machine domain
; and must return `unsat` (11/11). The `NEG-` check models a regression and must
; return `sat` with a concrete counterexample (1/1). verify-z3.sh binds each verdict
; to the label echoed before it.
;
; 256-bit `(hi, lo)` pairs are modelled by their value hi·2^128 + lo; exactness of
; `mul_u128_wide` is VC-A of Kernel A, so a pair comparison is exact whenever both
; compared values are below 2^256 (each VC states that bound).
; ============================================================================

(set-logic ALL)

(define-fun U32_MAX () Int 4294967295)
(define-fun U64_MAX () Int 18446744073709551615)
(define-fun POW2_64 () Int 18446744073709551616)
(define-fun POW2_128 () Int (* POW2_64 POW2_64))
(define-fun U128_MAX () Int (- POW2_128 1))
(define-fun POW2_256 () Int (* POW2_128 POW2_128))
(define-fun BPS_DENOM () Int 10000)

(define-fun in_u64 ((x Int)) Bool (and (<= 0 x) (<= x U64_MAX)))
(define-fun in_u128 ((x Int)) Bool (and (<= 0 x) (<= x U128_MAX)))
(define-fun in_bps ((x Int)) Bool (and (<= 0 x) (<= x BPS_DENOM)))
(define-fun abs_diff ((a Int) (b Int)) Int (ite (>= a b) (- a b) (- b a)))

(declare-datatype ExactAllocationCheck
  ((Exact) (Empty) (TooManyEntries) (ZeroEntry) (SumMismatch) (AllocOverflow)))
(declare-datatype AttributionResult ((AttrOk (residual Int)) (AttrOverflow) (AttrUnderflow)))
(declare-datatype RoundResult ((RoundOk) (RoundOverflow) (RoundUnderflow) (RoundInvalidInput)))
(declare-datatype TimeGate ((Open) (Deferred (earliest Int)) (GateOverflow)))
(declare-datatype GateFreshness ((Fresh) (BeforePlanBlock) (Stale)))

; verify_claim_attribution (Kernel B, VC-B04): residual = observed − Σ, Overflow iff Σ > u128::MAX,
; Underflow iff Σ > observed.
(define-fun claim_attribution ((observed Int) (sum Int)) AttributionResult
  (ite (> sum U128_MAX) AttrOverflow (ite (> sum observed) AttrUnderflow (AttrOk (- observed sum)))))

; ----------------------------------------------------------------------------
; VC-D01: le_u256_pair and add_u128_wide are exact on their 256-bit values
; ----------------------------------------------------------------------------
(echo "VC-D01: le_u256_pair order and add_u128_wide carry exactness")
(push 1)
(declare-const ah Int)
(declare-const al Int)
(declare-const bh Int)
(declare-const bl Int)
(declare-const x Int)
(declare-const y Int)
(assert (and (in_u128 ah) (in_u128 al) (in_u128 bh) (in_u128 bl) (in_u128 x) (in_u128 y)))

(define-fun le_pair () Bool (or (< ah bh) (and (= ah bh) (<= al bl))))
; overflowing_add: lo = (x + y) mod 2^128, carried iff x + y > u128::MAX
(define-fun carried () Bool (> (+ x y) U128_MAX))
(define-fun sum_hi () Int (ite carried 1 0))
(define-fun sum_lo () Int (ite carried (- (+ x y) POW2_128) (+ x y)))

(assert (not (and
  (= le_pair (<= (+ (* ah POW2_128) al) (+ (* bh POW2_128) bl)))
  (in_u128 sum_lo)
  (<= sum_hi 1)
  (= (+ (* sum_hi POW2_128) sum_lo) (+ x y))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D02: split_exact_u128 completion: remainder to the last entry conserves the
; total, cannot overflow, and keeps the last entry within n of its floor share.
; Hypotheses are pro_rata_allocate_u128's proven postconditions (VC-B02/VC-B03).
; ----------------------------------------------------------------------------
(echo "VC-D02: split_exact_u128 remainder-to-last conservation and bounds")
(push 1)
(declare-const total Int)
(declare-const W Int)
(declare-const n Int)
(declare-const alloc Int)
(declare-const w_last Int)
(declare-const f_last Int)
(assert (in_u128 total))
(assert (>= n 1))
; Every one of the n weights is >= 1 (the zero-weight guard passed) and Σ fits u128.
(assert (and (>= W n) (<= W U128_MAX)))
(assert (and (>= w_last 1) (<= w_last W)))
; Floor share of the last entry.
(assert (and (<= 0 f_last)
             (<= (* f_last W) (* total w_last))
             (< (* total w_last) (* (+ f_last 1) W))))
; alloc = Σ floors (contains f_last), residual = total − alloc in [0, n).
(assert (and (<= f_last alloc) (<= alloc total)))
(define-fun residual () Int (- total alloc))
(assert (< residual n))

(define-fun last_out () Int (+ f_last residual))
(define-fun sum_out () Int (+ (- alloc f_last) last_out))

(assert (not (and
  (> W 0)
  (<= 0 residual)
  (in_u128 last_out)
  (= sum_out total)
  (<= (* (- last_out residual) W) (* total w_last))
  (< (* total w_last) (* (+ (- last_out residual) 1) W))
  (< (- last_out f_last) n)
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D03: check_exact_allocation is Exact iff 0 < len <= max, no zero entry and
; Σ == total, and each failure names its cause: SumMismatch only for a sum that fits
; u128, and Overflow whenever the earlier checks pass and Σ > u128::MAX.
; ----------------------------------------------------------------------------
(echo "VC-D03: check_exact_allocation exactness iff and failure classification")
(push 1)
(declare-const total Int)
(declare-const len Int)
(declare-const max_entries Int)
(declare-const has_zero Bool)
(declare-const sum Int)
(assert (in_u128 total))
(assert (and (>= len 0) (>= max_entries 0) (>= sum 0)))
(assert (=> (= len 0) (and (= sum 0) (not has_zero))))

(define-fun attribution () AttributionResult (claim_attribution total sum))
(define-fun result () ExactAllocationCheck
  (ite (= len 0) Empty
  (ite (> len max_entries) TooManyEntries
  (ite has_zero ZeroEntry
  (ite (is-AttrOk attribution)
       (ite (= (residual attribution) 0) Exact SumMismatch)
       (ite (= attribution AttrOverflow) AllocOverflow SumMismatch))))))

(assert (not (and
  (= (= result Exact)
     (and (> len 0) (<= len max_entries) (not has_zero) (= sum total)))
  (=> (= result Empty) (= len 0))
  (=> (= result TooManyEntries) (> len max_entries))
  (=> (= result ZeroEntry) (and (> len 0) (<= len max_entries) has_zero))
  (=> (= result SumMismatch)
      (and (> len 0) (<= len max_entries) (not has_zero) (<= sum U128_MAX) (not (= sum total))))
  (=> (= result AllocOverflow)
      (and (> len 0) (<= len max_entries) (not has_zero) (> sum U128_MAX)))
  (=> (and (> len 0) (<= len max_entries) (not has_zero) (> sum U128_MAX))
      (= result AllocOverflow))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D04: share_within_tolerance's closed band equals the rational inequality
; |amount·10^4 − total·share| <= total·tol, every operand fits 256 bits.
; ----------------------------------------------------------------------------
(echo "VC-D04: share_within_tolerance band equivalence and 256-bit exactness")
(push 1)
(declare-const amount Int)
(declare-const total Int)
(declare-const share Int)
(declare-const tol Int)
(assert (and (in_u128 amount) (in_u128 total) (in_bps share) (in_bps tol)))

(define-fun scaled_amount () Int (* amount BPS_DENOM))
(define-fun low_bps () Int (ite (>= share tol) (- share tol) 0))
(define-fun high_bps () Int (+ share tol))
(define-fun lower () Int (* total low_bps))
(define-fun upper () Int (* total high_bps))
(define-fun band () Bool (and (<= lower scaled_amount) (<= scaled_amount upper)))
(define-fun spec () Bool (<= (abs_diff scaled_amount (* total share)) (* total tol)))

(assert (not (and
  (<= high_bps U32_MAX)
  (< scaled_amount POW2_256)
  (< upper POW2_256)
  (<= 0 lower)
  (= band spec)
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D05: deviation_exceeds equals |o − t|·10^4 > t·tol && |o − t| >= min_change
; ----------------------------------------------------------------------------
(echo "VC-D05: deviation_exceeds equivalence with the rational inequality")
(push 1)
(declare-const observed Int)
(declare-const target Int)
(declare-const tol Int)
(declare-const min_change Int)
(assert (and (in_u128 observed) (in_u128 target) (in_bps tol) (in_u128 min_change)))

(define-fun change () Int (abs_diff observed target))
(define-fun scaled_change () Int (* change BPS_DENOM))
(define-fun allowed () Int (* target tol))
(define-fun impl () Bool (ite (< change min_change) false (not (<= scaled_change allowed))))
(define-fun spec () Bool
  (and (> (* (abs (- observed target)) BPS_DENOM) (* target tol))
       (>= (abs (- observed target)) min_change)))

(assert (not (and
  (in_u128 change)
  (< scaled_change POW2_256)
  (< allowed POW2_256)
  (= impl spec)
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D06 (INV-POL-02): verify_round_conservation is Ok iff received == Σ moved + carried
; ----------------------------------------------------------------------------
(echo "VC-D06: verify_round_conservation exact conservation iff")
(push 1)
(declare-const received Int)
(declare-const carried Int)
(declare-const moved_sum Int)
(assert (and (in_u128 received) (in_u128 carried) (>= moved_sum 0)))

(define-fun attribution () AttributionResult (claim_attribution received moved_sum))
(define-fun result () RoundResult
  (ite (= attribution AttrOverflow) RoundOverflow
  (ite (= attribution AttrUnderflow) RoundUnderflow
  (ite (= (residual attribution) carried) RoundOk RoundInvalidInput))))

(assert (not (and
  (= (= result RoundOk) (= (+ moved_sum carried) received))
  (=> (= result RoundOverflow) (> moved_sum U128_MAX))
  (=> (= result RoundUnderflow) (and (<= moved_sum U128_MAX) (> moved_sum received)))
  (=> (= result RoundInvalidInput)
      (and (<= moved_sum received) (not (= (+ moved_sum carried) received))))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D07: evaluate_time_gate opens iff now >= last + cooldown, defers to exactly
; last + cooldown > now, and is monotone in now.
; ----------------------------------------------------------------------------
(echo "VC-D07: evaluate_time_gate opening iff, deferral time and monotonicity")
(push 1)
(declare-const now Int)
(declare-const later Int)
(declare-const last Int)
(declare-const cooldown Int)
(assert (and (in_u64 now) (in_u64 later) (in_u64 last) (in_u64 cooldown) (>= later now)))

(define-fun gate ((t Int)) TimeGate
  (ite (> (+ last cooldown) U64_MAX) GateOverflow
  (ite (>= t (+ last cooldown)) Open (Deferred (+ last cooldown)))))

(assert (not (and
  (= (= (gate now) Open) (and (<= (+ last cooldown) U64_MAX) (>= now (+ last cooldown))))
  (=> (is-Deferred (gate now))
      (and (= (earliest (gate now)) (+ last cooldown))
           (> (earliest (gate now)) now)
           (in_u64 (earliest (gate now)))))
  (= (= (gate now) GateOverflow) (> (+ last cooldown) U64_MAX))
  (=> (= (gate now) Open) (= (gate later) Open))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D08 (INV-POL-01): fee_drag_within_bps compares cost·10^4 <= value·max exactly (< 2^256)
; ----------------------------------------------------------------------------
(echo "VC-D08: fee_drag_within_bps 256-bit exactness")
(push 1)
(declare-const value Int)
(declare-const cost Int)
(declare-const max_bps Int)
(assert (and (in_u128 value) (in_u128 cost) (in_bps max_bps)))

(define-fun scaled_cost () Int (* cost BPS_DENOM))
(define-fun allowed () Int (* value max_bps))

(assert (not (and
  (<= 0 scaled_cost) (< scaled_cost POW2_256)
  (<= 0 allowed) (< allowed POW2_256)
  (=> (= max_bps 0) (= (<= scaled_cost allowed) (= cost 0)))
  (=> (= max_bps BPS_DENOM) (= (<= scaled_cost allowed) (<= cost value)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D09: min_economic_amount is the exact dual of the fee-drag check for every
; valid max_bps, 0 included: Ok(minimum) gives value >= minimum iff
; fee_drag_within_bps(value, cost, max), and Overflow holds iff no u128 value is
; economic. Body: cost == 0 → Ok(0); max == 0 → Overflow; else ⌈cost·10^4 / max⌉
; (Overflow above u128::MAX).
; ----------------------------------------------------------------------------
(echo "VC-D09: min_economic_amount is the exact fee-drag threshold, zero cap included")
(push 1)
(declare-const value Int)
(declare-const cost Int)
(declare-const max_bps Int)
(declare-const ceiling Int)
(assert (and (in_u128 value) (in_u128 cost) (in_bps max_bps)))

(define-fun scaled_cost () Int (* cost BPS_DENOM))
(define-fun within () Bool (<= scaled_cost (* value max_bps)))
; Rounding::Up bounds of checked_mul_div_u128 (VC-A, DEF-LS-01), reached only when
; cost > 0 and max > 0.
(assert (=> (and (> cost 0) (> max_bps 0))
            (and (>= ceiling 0)
                 (<= scaled_cost (* ceiling max_bps))
                 (< (* (- ceiling 1) max_bps) scaled_cost))))

(define-fun is_ok () Bool (or (= cost 0) (and (> max_bps 0) (<= ceiling U128_MAX))))
(define-fun minimum () Int (ite (= cost 0) 0 ceiling))

(assert (not (and
  (=> is_ok (and (in_u128 minimum) (= within (>= value minimum))))
  (=> (not is_ok) (not within))
  (= (not is_ok) (> scaled_cost (* U128_MAX max_bps)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D10: compound_threshold_met's limb evaluation equals
; accrued^2 >= cost·(2·principal + cost) for all u128 inputs, including the
; 258-bit right sides that the implementation reports as `false`.
; ----------------------------------------------------------------------------
(echo "VC-D10: compound_threshold_met limb evaluation equals the real inequality")
(push 1)
(declare-const accrued Int)
(declare-const cost Int)
(declare-const principal Int)
(assert (and (in_u128 accrued) (in_u128 cost) (in_u128 principal)))

; (doubled_hi, doubled_lo) = add_u128_wide(principal, principal)
(define-fun doubled_carry () Bool (> (+ principal principal) U128_MAX))
(define-fun doubled_hi () Int (ite doubled_carry 1 0))
(define-fun doubled_lo () Int (- (+ principal principal) (* doubled_hi POW2_128)))
; (carry_hi, factor_lo) = add_u128_wide(doubled_lo, cost)
(define-fun factor_carry () Bool (> (+ doubled_lo cost) U128_MAX))
(define-fun carry_hi () Int (ite factor_carry 1 0))
(define-fun factor_lo () Int (- (+ doubled_lo cost) (* carry_hi POW2_128)))
(define-fun factor_hi () Int (+ doubled_hi carry_hi))
; (product_hi, product_lo) = mul_u128_wide(cost, factor_lo)
(declare-const product_hi Int)
(declare-const product_lo Int)
(assert (and (in_u128 product_hi) (in_u128 product_lo)
             (= (+ (* product_hi POW2_128) product_lo) (* cost factor_lo))))
; mul_u128_wide(accrued, accrued)
(declare-const square_hi Int)
(declare-const square_lo Int)
(assert (and (in_u128 square_hi) (in_u128 square_lo)
             (= (+ (* square_hi POW2_128) square_lo) (* accrued accrued))))

(define-fun spill () Int (* cost factor_hi))
(define-fun threshold_hi () Int (+ product_hi spill))
(define-fun impl () Bool
  (ite (> spill U128_MAX) false
  (ite (> threshold_hi U128_MAX) false
       (or (< threshold_hi square_hi)
           (and (= threshold_hi square_hi) (<= product_lo square_lo))))))
(define-fun spec () Bool (>= (* accrued accrued) (* cost (+ (* 2 principal) cost))))

(assert (not (and
  (<= 0 factor_hi) (<= factor_hi 2)
  (in_u128 doubled_lo) (in_u128 factor_lo)
  (= (+ (* factor_hi POW2_128) factor_lo) (+ (* 2 principal) cost))
  (= impl spec)
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-D11 (Kernel C): evaluate_gate_freshness classifies by plan block first, then
; by the symmetric skew |now − gate_ts| against max_gate_age: a gate timestamp
; too far behind or too far ahead of the local clock is Stale (u64 abs_diff is exact).
; ----------------------------------------------------------------------------
(echo "VC-D11: evaluate_gate_freshness classification against the two-sided clock skew")
(push 1)
(declare-const plan_block Int)
(declare-const gate_block Int)
(declare-const gate_ts Int)
(declare-const now Int)
(declare-const max_age Int)
(assert (and (in_u64 plan_block) (in_u64 gate_block) (in_u64 gate_ts) (in_u64 now) (in_u64 max_age)))

; u64::abs_diff(now, gate_ts)
(define-fun skew () Int (ite (>= now gate_ts) (- now gate_ts) (- gate_ts now)))
(define-fun result () GateFreshness
  (ite (< gate_block plan_block) BeforePlanBlock
  (ite (> skew max_age) Stale Fresh)))
(define-fun within_skew () Bool
  (and (<= (- now gate_ts) max_age) (<= (- gate_ts now) max_age)))

(assert (not (and
  (in_u64 skew)
  (= (= result Fresh) (and (>= gate_block plan_block) within_skew))
  (= (= result BeforePlanBlock) (< gate_block plan_block))
  (= (= result Stale) (and (>= gate_block plan_block) (not within_skew)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; NEG-D01: regression that drops the carry of 2·principal (factor_hi = carry_hi
; only). Z3 MUST find a principal >= 2^127 where the mutated limb evaluation
; reports a harvest as due although accrued^2 < cost·(2·principal + cost).
; ----------------------------------------------------------------------------
(echo "NEG-D01: compound_threshold_met without the doubled-principal carry admits a sub-threshold harvest")
(push 1)
(set-option :produce-models true)
(declare-const accrued Int)
(declare-const cost Int)
(declare-const principal Int)
(assert (and (in_u128 accrued) (in_u128 cost) (in_u128 principal)))

(define-fun doubled_carry () Bool (> (+ principal principal) U128_MAX))
(define-fun doubled_lo () Int (ite doubled_carry (- (+ principal principal) POW2_128) (+ principal principal)))
(define-fun factor_carry () Bool (> (+ doubled_lo cost) U128_MAX))
(define-fun carry_hi () Int (ite factor_carry 1 0))
(define-fun factor_lo () Int (- (+ doubled_lo cost) (* carry_hi POW2_128)))
(define-fun mutated_threshold () Int (* cost (+ (* carry_hi POW2_128) factor_lo)))

(define-fun mutated_met () Bool (>= (* accrued accrued) mutated_threshold))
(define-fun exact_met () Bool (>= (* accrued accrued) (* cost (+ (* 2 principal) cost))))

(assert mutated_met)
(assert (not exact_met))
(check-sat)
(get-value (accrued cost principal))
(pop 1)

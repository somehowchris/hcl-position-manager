; ============================================================================
; Kernel E — Unbounded Z3 SMT-LIB2 Proofs for Live Protection Economics Math
; Source: crates/hpm-kernel/src/protection_math.rs
;         (docs/specs/14-reth-exex-live-protection-and-onnx.md §3.3, §5.3)
;
; Every `VC-` check asserts the NEGATION of the theorem over the full machine domain
; and must return `unsat` (9/9). The `NEG-` check models a regression and must
; return `sat` with a concrete counterexample (1/1). verify-z3.sh binds each verdict
; to the label echoed before it.
;
; 256-bit `(hi, lo)` pairs are modelled by their value hi·2^128 + lo; exactness of
; `mul_u128_wide` is proved in Kernel A, so a pair comparison is exact whenever both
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
(define-fun BPS_SQ_DENOM () Int 100000000)

(define-fun in_u32 ((x Int)) Bool (and (<= 0 x) (<= x U32_MAX)))
(define-fun in_u128 ((x Int)) Bool (and (<= 0 x) (<= x U128_MAX)))
(define-fun in_bps ((x Int)) Bool (and (<= 0 x) (<= x BPS_DENOM)))
(define-fun in_safety_mult ((m Int)) Bool (and (<= BPS_DENOM m) (<= m U32_MAX)))

(define-fun sat_sub ((a Int) (b Int)) Int (ite (>= a b) (- a b) 0))
(define-fun min2 ((a Int) (b Int)) Int (ite (<= a b) a b))

; Exact (I1): delta_loss * (p_mat * p_incl) > c_total * (m_tier * 10_000)
(define-fun i1_holds ((delta_loss Int) (c_total Int) (p_prod Int) (m_scaled Int)) Bool
  (> (* delta_loss p_prod) (* c_total m_scaled)))

; Exact (I2): hard cost ceiling + optional bounded catastrophic override
(define-fun i2_hard_holds ((v_pre Int) (c_total Int) (max_exit_cost_bps Int)) Bool
  (<= (* c_total BPS_DENOM) (* v_pre max_exit_cost_bps)))

(define-fun i2_cat_active ((delta_loss Int) (v_pre Int) (ov_enabled Bool) (ov_min_bps Int)) Bool
  (and ov_enabled (>= (* delta_loss BPS_DENOM) (* v_pre ov_min_bps))))

(define-fun i2_holds ((delta_loss Int) (v_pre Int) (c_total Int) (max_exit_cost_bps Int) (ov_enabled Bool) (ov_min_bps Int)) Bool
  (or (i2_hard_holds v_pre c_total max_exit_cost_bps)
      (and (i2_cat_active delta_loss v_pre ov_enabled ov_min_bps)
           (< c_total delta_loss))))

(declare-datatype TriggerOutcome
  ((Fire (fire_cat_override Bool))
   (SuppressZeroLoss)
   (SuppressMargin)
   (SuppressHardCeiling)
   (SuppressBribeCeiling)))

; ----------------------------------------------------------------------------
; VC-E01: u256_pair_gt, u256_pair_le, and add_u128_wide are exact on full u128
; ----------------------------------------------------------------------------
(echo "VC-E01: u256_pair_gt, u256_pair_le and add_u128_wide exactness")
(push 1)
(declare-const ah Int)
(declare-const al Int)
(declare-const bh Int)
(declare-const bl Int)
(declare-const x Int)
(declare-const y Int)
(assert (and (in_u128 ah) (in_u128 al) (in_u128 bh) (in_u128 bl) (in_u128 x) (in_u128 y)))

(define-fun a_val () Int (+ (* ah POW2_128) al))
(define-fun b_val () Int (+ (* bh POW2_128) bl))
(define-fun gt_pair () Bool (or (> ah bh) (and (= ah bh) (> al bl))))
(define-fun le_pair () Bool (or (< ah bh) (and (= ah bh) (<= al bl))))

(define-fun carried () Bool (> (+ x y) U128_MAX))
(define-fun sum_hi () Int (ite carried 1 0))
(define-fun sum_lo () Int (ite carried (- (+ x y) POW2_128) (+ x y)))

(assert (not (and
  (= gt_pair (> a_val b_val))
  (= le_pair (<= a_val b_val))
  (= gt_pair (not le_pair))
  (in_u128 sum_lo)
  (<= sum_hi 1)
  (= (+ (* sum_hi POW2_128) sum_lo) (+ x y))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E02: (I1) exactness, BPS_DENOM cancellation, 256-bit no-overflow, and
; strict sub-loss implication (c_total < delta_loss and delta_loss > 0).
; ----------------------------------------------------------------------------
(echo "VC-E02: (I1) cancellation exactness, 256-bit bounds and sub-loss implication")
(push 1)
(declare-const delta_loss Int)
(declare-const c_total Int)
(declare-const p_mat Int)
(declare-const p_incl Int)
(declare-const m_tier Int)
(assert (and (in_u128 delta_loss) (in_u128 c_total) (in_bps p_mat) (in_bps p_incl) (in_safety_mult m_tier)))

(define-fun p_prod () Int (* p_mat p_incl))
(define-fun m_scaled () Int (* m_tier BPS_DENOM))
(define-fun lhs_256 () Int (* delta_loss p_prod))
(define-fun rhs_256 () Int (* c_total m_scaled))
(define-fun lhs_spec () Int (* (* (* delta_loss p_mat) p_incl) BPS_DENOM))
(define-fun rhs_spec () Int (* (* c_total m_tier) BPS_SQ_DENOM))

(assert (not (and
  (<= 0 p_prod) (<= p_prod BPS_SQ_DENOM) (<= p_prod m_scaled)
  (<= BPS_SQ_DENOM m_scaled) (<= m_scaled (* U32_MAX BPS_DENOM))
  (< lhs_256 POW2_256)
  (< rhs_256 POW2_256)
  (= (> lhs_256 rhs_256) (> lhs_spec rhs_spec))
  (=> (> lhs_256 rhs_256)
      (and (> delta_loss 0) (> p_mat 0) (> p_incl 0) (< c_total delta_loss)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E03: (I2) hard cost ceiling and bounded catastrophic override 256-bit
; no-overflow, boundary cases (0 bps / 10_000 bps), and strict override bound.
; ----------------------------------------------------------------------------
(echo "VC-E03: (I2) hard cost ceiling and catastrophic override bounds")
(push 1)
(declare-const v_pre Int)
(declare-const delta_loss Int)
(declare-const c_total Int)
(declare-const max_exit_cost_bps Int)
(declare-const ov_enabled Bool)
(declare-const ov_min_bps Int)
(assert (and (in_u128 v_pre) (in_u128 delta_loss) (in_u128 c_total)
             (in_bps max_exit_cost_bps) (in_bps ov_min_bps)))

(define-fun scaled_cost () Int (* c_total BPS_DENOM))
(define-fun allowed_cost () Int (* v_pre max_exit_cost_bps))
(define-fun scaled_loss () Int (* delta_loss BPS_DENOM))
(define-fun cat_floor () Int (* v_pre ov_min_bps))
(define-fun hard_ok () Bool (i2_hard_holds v_pre c_total max_exit_cost_bps))
(define-fun i2_ok () Bool (i2_holds delta_loss v_pre c_total max_exit_cost_bps ov_enabled ov_min_bps))

(assert (not (and
  (< scaled_cost POW2_256)
  (< allowed_cost POW2_256)
  (< scaled_loss POW2_256)
  (< cat_floor POW2_256)
  (=> (= max_exit_cost_bps 0) (= hard_ok (= c_total 0)))
  (=> (= max_exit_cost_bps BPS_DENOM) (= hard_ok (<= c_total v_pre)))
  (=> (not ov_enabled) (= i2_ok hard_ok))
  (=> (and i2_ok (not hard_ok))
      (and ov_enabled (>= scaled_loss cat_floor) (< c_total delta_loss)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E04: (I3) C_max_I1 = sat_sub(ceil(P / D), 1) == floor((P - 1) / D) for P > 0,
; never overflows u128, and is exact iff for strict (I1) whenever P > 0.
; ----------------------------------------------------------------------------
(echo "VC-E04: (I3) C_max_I1 ceiling-minus-one identity, no-overflow and strict (I1) iff")
(push 1)
(declare-const delta_loss Int)
(declare-const p_prod Int)
(declare-const m_scaled Int)
(declare-const q_ceil Int)
(declare-const c_total Int)
(assert (and (in_u128 delta_loss) (in_u128 c_total)
             (<= 0 p_prod) (<= p_prod BPS_SQ_DENOM)
             (<= BPS_SQ_DENOM m_scaled) (<= m_scaled (* U32_MAX BPS_DENOM))))

(define-fun P () Int (* delta_loss p_prod))
; Rounding::Up postcondition of checked_mul_div_u128(delta_loss, p_prod, m_scaled, Up).
(assert (ite (= P 0)
             (= q_ceil 0)
             (and (> q_ceil 0)
                  (< (* (- q_ceil 1) m_scaled) P)
                  (<= P (* q_ceil m_scaled)))))

(define-fun c_max_i1 () Int (sat_sub q_ceil 1))

(assert (not (and
  (in_u128 q_ceil)
  (<= q_ceil delta_loss)
  (in_u128 c_max_i1)
  (<= c_max_i1 (sat_sub delta_loss 1))
  (=> (> P 0)
      (and (< (* c_max_i1 m_scaled) P)
           (<= P (* (+ c_max_i1 1) m_scaled))
           (= (<= c_total c_max_i1) (i1_holds delta_loss c_total p_prod m_scaled))))
  (=> (= P 0)
      (and (= c_max_i1 0) (not (i1_holds delta_loss c_total p_prod m_scaled))))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E05: (I3) joint C_bribe_max soundness AND tightness across both standard
; (I2) and catastrophic override regimes (including overflow of c_fixed + bribe).
; ----------------------------------------------------------------------------
(echo "VC-E05: (I3) joint C_bribe_max soundness and tightness")
(push 1)
(declare-const v_pre Int)
(declare-const delta_loss Int)
(declare-const c_fixed Int)
(declare-const policy_cap Int)
(declare-const bribe Int)
(declare-const p_prod Int)
(declare-const m_scaled Int)
(declare-const max_exit_cost_bps Int)
(declare-const ov_enabled Bool)
(declare-const ov_min_bps Int)
(declare-const q_ceil Int)
(declare-const c_max_i2_hard Int)

(assert (and (in_u128 v_pre) (in_u128 delta_loss) (in_u128 c_fixed)
             (in_u128 policy_cap) (in_u128 bribe)
             (<= 0 p_prod) (<= p_prod BPS_SQ_DENOM)
             (<= BPS_SQ_DENOM m_scaled) (<= m_scaled (* U32_MAX BPS_DENOM))
             (in_bps max_exit_cost_bps) (in_bps ov_min_bps)))

(define-fun P () Int (* delta_loss p_prod))
; Exact Rounding::Up quotient for C_max_I1.
(assert (ite (= P 0)
             (= q_ceil 0)
             (and (> q_ceil 0)
                  (< (* (- q_ceil 1) m_scaled) P)
                  (<= P (* q_ceil m_scaled)))))
; Exact Rounding::Down quotient for standard (I2): floor(v_pre * max_exit_cost_bps / 10_000).
(assert (and (<= 0 c_max_i2_hard)
             (<= (* c_max_i2_hard BPS_DENOM) (* v_pre max_exit_cost_bps))
             (< (* v_pre max_exit_cost_bps) (* (+ c_max_i2_hard 1) BPS_DENOM))))

(define-fun c_max_i1 () Int (sat_sub q_ceil 1))
(define-fun cat_active () Bool (i2_cat_active delta_loss v_pre ov_enabled ov_min_bps))
(define-fun c_max_i2 () Int (ite cat_active (sat_sub delta_loss 1) c_max_i2_hard))
(define-fun c_max_joint () Int (min2 c_max_i1 c_max_i2))
(define-fun c_bribe_max () Int (min2 (sat_sub c_max_joint c_fixed) policy_cap))
(define-fun total () Int (+ c_fixed bribe))

(define-fun bribe_feasible () Bool
  (and (<= total U128_MAX)
       (<= bribe policy_cap)
       (i1_holds delta_loss total p_prod m_scaled)
       (i2_holds delta_loss v_pre total max_exit_cost_bps ov_enabled ov_min_bps)))

(assert (not (and
  (in_u128 c_max_i2_hard)
  (in_u128 c_bribe_max)
  ; Soundness: any bribe <= c_bribe_max with P > 0 and c_fixed <= c_max_joint is feasible.
  (=> (and (> P 0) (<= c_fixed c_max_joint) (<= bribe c_bribe_max))
      bribe_feasible)
  ; Tightness: every feasible bribe satisfies bribe <= c_bribe_max.
  (=> bribe_feasible
      (and (> P 0) (<= c_fixed c_max_joint) (<= bribe c_bribe_max)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E06: Monotonicity of (I1), C_max_I1, and C_bribe_max with respect to
; higher loss, higher probability product, lower safety multiplier, lower
; fixed cost, and higher policy fee ceiling.
; ----------------------------------------------------------------------------
(echo "VC-E06: monotonicity of (I1), C_max_I1 and C_bribe_max")
(push 1)
(declare-const v_pre Int)
(declare-const max_exit_cost_bps Int)
(declare-const ov_enabled Bool)
(declare-const ov_min_bps Int)
(declare-const c_max_i2_hard Int)

(declare-const d1 Int)
(declare-const d2 Int)
(declare-const p1 Int)
(declare-const p2 Int)
(declare-const m1 Int)
(declare-const m2 Int)
(declare-const cf1 Int)
(declare-const cf2 Int)
(declare-const cap1 Int)
(declare-const cap2 Int)
(declare-const c_tot Int)
(declare-const q1 Int)
(declare-const q2 Int)

(assert (and (in_u128 v_pre) (in_bps max_exit_cost_bps) (in_bps ov_min_bps)
             (in_u128 d1) (in_u128 d2) (<= d1 d2)
             (<= 0 p1) (<= p1 p2) (<= p2 BPS_SQ_DENOM)
             (<= BPS_SQ_DENOM m2) (<= m2 m1) (<= m1 (* U32_MAX BPS_DENOM))
             (in_u128 cf2) (in_u128 cf1) (<= cf2 cf1)
             (in_u128 cap1) (in_u128 cap2) (<= cap1 cap2)
             (in_u128 c_tot)))

(define-fun P1 () Int (* d1 p1))
(define-fun P2 () Int (* d2 p2))
(assert (ite (= P1 0) (= q1 0) (and (> q1 0) (< (* (- q1 1) m1) P1) (<= P1 (* q1 m1)))))
(assert (ite (= P2 0) (= q2 0) (and (> q2 0) (< (* (- q2 1) m2) P2) (<= P2 (* q2 m2)))))
(assert (and (<= 0 c_max_i2_hard)
             (<= (* c_max_i2_hard BPS_DENOM) (* v_pre max_exit_cost_bps))
             (< (* v_pre max_exit_cost_bps) (* (+ c_max_i2_hard 1) BPS_DENOM))))

(define-fun c1_i1 () Int (sat_sub q1 1))
(define-fun c2_i1 () Int (sat_sub q2 1))
(define-fun cat1 () Bool (i2_cat_active d1 v_pre ov_enabled ov_min_bps))
(define-fun cat2 () Bool (i2_cat_active d2 v_pre ov_enabled ov_min_bps))
(define-fun c1_i2 () Int (ite cat1 (sat_sub d1 1) c_max_i2_hard))
(define-fun c2_i2 () Int (ite cat2 (sat_sub d2 1) c_max_i2_hard))
(define-fun bm1 () Int (min2 (sat_sub (min2 c1_i1 c1_i2) cf1) cap1))
(define-fun bm2 () Int (min2 (sat_sub (min2 c2_i1 c2_i2) cf2) cap2))

(assert (not (and
  (=> (i1_holds d1 c_tot p1 m1) (i1_holds d2 c_tot p2 m2))
  (<= c1_i1 c2_i1)
  (=> cat1 cat2)
  (<= (min2 c1_i1 c1_i2) (min2 c2_i1 c2_i2))
  (<= bm1 bm2)
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E07: Conservative rounding duality for wei<->base conversions and
; expected_loss_saved_floor.
; ----------------------------------------------------------------------------
(echo "VC-E07: wei<->base conservative rounding duality and expected_loss_saved_floor bounds")
(push 1)
(declare-const budget Int)
(declare-const price Int)
(declare-const scale Int)
(declare-const wei_floor Int)
(declare-const base_back Int)
(declare-const delta_loss Int)
(declare-const p_mat Int)
(declare-const p_incl Int)
(declare-const saved Int)

(assert (and (in_u128 budget) (in_u128 price) (in_u128 scale) (> price 0) (> scale 0)
             (in_u128 delta_loss) (in_bps p_mat) (in_bps p_incl)))

; wei_floor = floor(budget * scale / price)
(assert (and (<= 0 wei_floor)
             (<= (* wei_floor price) (* budget scale))
             (< (* budget scale) (* (+ wei_floor 1) price))))
; base_back = ceil(wei_floor * price / scale)
(assert (ite (= (* wei_floor price) 0)
             (= base_back 0)
             (and (> base_back 0)
                  (< (* (- base_back 1) scale) (* wei_floor price))
                  (<= (* wei_floor price) (* base_back scale)))))
; saved = floor(delta_loss * (p_mat * p_incl) / 10^8)
(assert (and (<= 0 saved)
             (<= (* saved BPS_SQ_DENOM) (* delta_loss (* p_mat p_incl)))
             (< (* delta_loss (* p_mat p_incl)) (* (+ saved 1) BPS_SQ_DENOM))))

(assert (not (and
  ; Converting base budget down to wei, then pricing that wei cost back up to base,
  ; never exceeds the original base budget.
  (<= base_back budget)
  (<= (* wei_floor price) (* base_back scale))
  ; Expected loss saved never overflows u128 and never exceeds delta_loss.
  (in_u128 saved)
  (<= saved delta_loss)
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E08: Layer-4 griefing_budget_exceeded_u128 is exact across the full u128
; domain, including carry when spent + next >= 2^128.
; ----------------------------------------------------------------------------
(echo "VC-E08: griefing_budget_exceeded_u128 full-domain exactness including carry")
(push 1)
(declare-const spent Int)
(declare-const next_cost Int)
(declare-const v_pre Int)
(declare-const max_bps Int)
(assert (and (in_u128 spent) (in_u128 next_cost) (in_u128 v_pre) (in_bps max_bps)))

(define-fun carried () Bool (> (+ spent next_cost) U128_MAX))
(define-fun sum_hi () Int (ite carried 1 0))
(define-fun sum_lo () Int (ite carried (- (+ spent next_cost) POW2_128) (+ spent next_cost)))

(define-fun impl () Bool
  (ite (> sum_hi 0)
       true
       (> (* sum_lo BPS_DENOM) (* v_pre max_bps))))
(define-fun spec () Bool
  (> (* (+ spent next_cost) BPS_DENOM) (* v_pre max_bps)))

(assert (not (and
  (< (* sum_lo BPS_DENOM) POW2_256)
  (< (* v_pre max_bps) POW2_256)
  (= impl spec)
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-E09: evaluate_protection_trigger_u128 Fire/Suppress soundness iff and
; used_catastrophic_override exactness.
; ----------------------------------------------------------------------------
(echo "VC-E09: evaluate_protection_trigger_u128 Fire iff and override flag exactness")
(push 1)
(declare-const v_pre Int)
(declare-const v_post Int)
(declare-const c_fixed Int)
(declare-const c_bribe Int)
(declare-const policy_cap Int)
(declare-const p_prod Int)
(declare-const m_scaled Int)
(declare-const max_exit_cost_bps Int)
(declare-const ov_enabled Bool)
(declare-const ov_min_bps Int)
(declare-const q_ceil Int)
(declare-const c_max_i2_hard Int)

(assert (and (in_u128 v_pre) (in_u128 v_post) (in_u128 c_fixed) (in_u128 c_bribe)
             (in_u128 policy_cap)
             (<= (+ c_fixed c_bribe) U128_MAX)
             (<= 0 p_prod) (<= p_prod BPS_SQ_DENOM)
             (<= BPS_SQ_DENOM m_scaled) (<= m_scaled (* U32_MAX BPS_DENOM))
             (in_bps max_exit_cost_bps) (in_bps ov_min_bps)))

(define-fun delta_loss () Int (sat_sub v_pre v_post))
(define-fun c_total () Int (+ c_fixed c_bribe))
(define-fun P () Int (* delta_loss p_prod))
(assert (ite (= P 0)
             (= q_ceil 0)
             (and (> q_ceil 0)
                  (< (* (- q_ceil 1) m_scaled) P)
                  (<= P (* q_ceil m_scaled)))))
(assert (and (<= 0 c_max_i2_hard)
             (<= (* c_max_i2_hard BPS_DENOM) (* v_pre max_exit_cost_bps))
             (< (* v_pre max_exit_cost_bps) (* (+ c_max_i2_hard 1) BPS_DENOM))))

(define-fun c_max_i1 () Int (sat_sub q_ceil 1))
(define-fun cat_active () Bool (i2_cat_active delta_loss v_pre ov_enabled ov_min_bps))
(define-fun c_max_i2 () Int (ite cat_active (sat_sub delta_loss 1) c_max_i2_hard))
(define-fun c_bribe_max () Int (min2 (sat_sub (min2 c_max_i1 c_max_i2) c_fixed) policy_cap))

(define-fun i1_ok () Bool (i1_holds delta_loss c_total p_prod m_scaled))
(define-fun std_ok () Bool (i2_hard_holds v_pre c_total max_exit_cost_bps))
(define-fun i2_ok () Bool (i2_holds delta_loss v_pre c_total max_exit_cost_bps ov_enabled ov_min_bps))

(define-fun outcome () TriggerOutcome
  (ite (= delta_loss 0) SuppressZeroLoss
  (ite (not i1_ok) SuppressMargin
  (ite (not i2_ok) SuppressHardCeiling
  (ite (> c_bribe c_bribe_max) SuppressBribeCeiling
       (Fire (not std_ok)))))))

(assert (not (and
  (= (is-Fire outcome)
     (and (> delta_loss 0) i1_ok i2_ok (<= c_bribe policy_cap)))
  (=> (is-Fire outcome)
      (and (<= c_bribe c_bribe_max)
           (= (fire_cat_override outcome) (not std_ok))
           (=> (fire_cat_override outcome) (and cat_active (< c_total delta_loss)))))
  (=> (= outcome SuppressZeroLoss) (= delta_loss 0))
  (=> (= outcome SuppressMargin) (and (> delta_loss 0) (not i1_ok)))
  (=> (= outcome SuppressHardCeiling) (and (> delta_loss 0) i1_ok (not i2_ok)))
  (=> (= outcome SuppressBribeCeiling) (and (> delta_loss 0) i1_ok i2_ok (> c_bribe policy_cap)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; NEG-E01: regression that drops the `- 1` from C_max_I1 (using floor(P / D)
; instead of floor((P - 1) / D) == ceil(P / D) - 1). Z3 MUST find a concrete
; zero-remainder boundary witness where c_total == c_max_mutated ties LHS == RHS
; and therefore VIOLATES strict (I1).
; ----------------------------------------------------------------------------
(echo "NEG-E01: C_max_I1 omitting strict minus-one admits a zero-remainder tie violating (I1)")
(push 1)
(set-option :produce-models true)
(declare-const delta_loss Int)
(declare-const p_mat Int)
(declare-const p_incl Int)
(declare-const m_tier Int)
(declare-const c_max_mutated Int)

(assert (and (in_u128 delta_loss) (> delta_loss 0)
             (in_bps p_mat) (> p_mat 0)
             (in_bps p_incl) (> p_incl 0)
             (in_safety_mult m_tier)))

(define-fun p_prod () Int (* p_mat p_incl))
(define-fun m_scaled () Int (* m_tier BPS_DENOM))
(define-fun P () Int (* delta_loss p_prod))

; Mutated C_max_I1 = floor(P / D) (drops the strict `- 1`).
(assert (and (<= 0 c_max_mutated)
             (<= (* c_max_mutated m_scaled) P)
             (< P (* (+ c_max_mutated 1) m_scaled))))

; Require mutated ceiling to be positive AND violate strict (I1) when c_total == c_max_mutated.
(assert (> c_max_mutated 0))
(assert (not (i1_holds delta_loss c_max_mutated p_prod m_scaled)))
(check-sat)
(get-value (delta_loss p_mat p_incl m_tier c_max_mutated))
(pop 1)

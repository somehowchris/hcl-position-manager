; ============================================================================
; Kernel A — Unbounded Z3 SMT-LIB2 Proofs for Fixed-Point Math & Risk Guards
; Source: crates/hpm-kernel/src/{fixed_point.rs, risk_guards.rs} (SPEC-04 §5)
;
; Every VC asserts the NEGATION of the theorem over the full domain.
; Expected verdict for EVERY VC (15/15): `unsat` (0 counterexamples).
; ============================================================================

(set-logic ALL)

; Exact machine-width constants
(define-fun U32_MAX () Int 4294967295)
(define-fun U64_MAX () Int 18446744073709551615)
(define-fun HALF_BASE () Int 9223372036854775808) ; 2^63
(define-fun POW2_64 () Int 18446744073709551616)  ; 2^64
(define-fun POW2_128 () Int (* POW2_64 POW2_64))
(define-fun U128_MAX () Int (- POW2_128 1))
(define-fun BPS_DENOM () Int 10000)

; ----------------------------------------------------------------------------
; VC-A01: checked_mul_div_u64 (Rounding::Down / mul_div_floor_u64)
; Proves exact floor inequalities q*d <= a*b < (q+1)*d, no u128 intermediate
; overflow, and exact overflow boundary (a*b >= (U64_MAX + 1) * d).
; ----------------------------------------------------------------------------
(echo "VC-A01: checked_mul_div_u64 floor soundness and overflow iff")
(push 1)
(declare-const a Int)
(declare-const b Int)
(declare-const d Int)
(assert (and (<= 0 a) (<= a U64_MAX)))
(assert (and (<= 0 b) (<= b U64_MAX)))
(assert (and (< 0 d) (<= d U64_MAX)))

(define-fun prod () Int (* a b))
(define-fun q () Int (div prod d))
(define-fun rem () Int (mod prod d))
(define-fun fits () Bool (<= q U64_MAX))

(assert (not (and
  (<= 0 prod) (<= prod U128_MAX)
  (= (+ (* q d) rem) prod)
  (<= 0 rem) (< rem d)
  (<= (* q d) prod) (< prod (* (+ q 1) d))
  (= fits (< prod (* (+ U64_MAX 1) d)))
  (= (not fits) (>= prod (* (+ U64_MAX 1) d)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A02: checked_mul_div_u64 (Rounding::Up / mul_div_ceil_u64, DEF-LS-01)
; Proves exact ceiling inequalities (q==0 && a*b==0) || ((q-1)*d < a*b <= q*d),
; u128 q+1 never overflows, and exact DEF-LS-01 overflow iff (a*b > U64_MAX*d).
; ----------------------------------------------------------------------------
(echo "VC-A02: checked_mul_div_u64 ceil soundness and DEF-LS-01 overflow iff")
(push 1)
(declare-const a Int)
(declare-const b Int)
(declare-const d Int)
(assert (and (<= 0 a) (<= a U64_MAX)))
(assert (and (<= 0 b) (<= b U64_MAX)))
(assert (and (< 0 d) (<= d U64_MAX)))

(define-fun prod () Int (* a b))
(define-fun q () Int (div prod d))
(define-fun rem () Int (mod prod d))
(define-fun rounded () Int (ite (= rem 0) q (+ q 1)))
(define-fun fits () Bool (<= rounded U64_MAX))

(assert (not (and
  (=> (not (= rem 0)) (<= (+ q 1) U128_MAX))
  (or (and (= rounded 0) (= prod 0))
      (and (< (* (- rounded 1) d) prod) (<= prod (* rounded d))))
  (= fits (<= prod (* U64_MAX d)))
  (= (not fits) (> prod (* U64_MAX d)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A03: mul_div_floor_u64 vs mul_div_ceil_u64 gap and monotonicity
; ----------------------------------------------------------------------------
(echo "VC-A03: mul_div_floor_u64 <= mul_div_ceil_u64 gap theorem")
(push 1)
(declare-const a Int)
(declare-const b Int)
(declare-const d Int)
(assert (and (<= 0 a) (<= a U64_MAX)))
(assert (and (<= 0 b) (<= b U64_MAX)))
(assert (and (< 0 d) (<= d U64_MAX)))

(define-fun prod () Int (* a b))
(define-fun fl () Int (div prod d))
(define-fun rem () Int (mod prod d))
(define-fun cl () Int (ite (= rem 0) fl (+ fl 1)))

(assert (not (and
  (<= fl cl)
  (<= (- cl fl) 1)
  (= (= fl cl) (= rem 0))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A04: mul_u128_wide exact 4-limb schoolbook reconstruction (zero wrap!)
; Mirrors crates/hpm-kernel/src/fixed_point.rs:122-142 over ALL u128.
; ----------------------------------------------------------------------------
(echo "VC-A04: mul_u128_wide exact 256-bit reconstruction and no wrapping overflow")
(push 1)
(declare-const a_lo Int)
(declare-const a_hi Int)
(declare-const b_lo Int)
(declare-const b_hi Int)
(assert (and (<= 0 a_lo) (< a_lo POW2_64)))
(assert (and (<= 0 a_hi) (< a_hi POW2_64)))
(assert (and (<= 0 b_lo) (< b_lo POW2_64)))
(assert (and (<= 0 b_hi) (< b_hi POW2_64)))

(define-fun a () Int (+ (* a_hi POW2_64) a_lo))
(define-fun b () Int (+ (* b_hi POW2_64) b_lo))

(define-fun ll () Int (* a_lo b_lo))
(define-fun lh () Int (* a_lo b_hi))
(define-fun hl () Int (* a_hi b_lo))
(define-fun hh () Int (* a_hi b_hi))

(declare-const ll_lo Int)
(declare-const ll_hi Int)
(assert (and (<= 0 ll_lo) (< ll_lo POW2_64)))
(assert (and (<= 0 ll_hi) (< ll_hi POW2_64)))
(assert (= ll (+ (* ll_hi POW2_64) ll_lo)))

(define-fun mid1_raw () Int (+ lh ll_hi))
(define-fun c1 () Bool (>= mid1_raw POW2_128))
(define-fun mid1 () Int (ite c1 (- mid1_raw POW2_128) mid1_raw))

(define-fun mid_raw () Int (+ mid1 hl))
(define-fun c2 () Bool (>= mid_raw POW2_128))
(define-fun mid () Int (ite c2 (- mid_raw POW2_128) mid_raw))

(declare-const mid_lo Int)
(declare-const mid_hi Int)
(assert (and (<= 0 mid_lo) (< mid_lo POW2_64)))
(assert (and (<= 0 mid_hi) (< mid_hi POW2_64)))
(assert (= mid (+ (* mid_hi POW2_64) mid_lo)))

(define-fun lo () Int (+ (* mid_lo POW2_64) ll_lo))
(define-fun carry_hi () Int (+ (ite c1 POW2_64 0) (ite c2 POW2_64 0)))
(define-fun hi () Int (+ hh mid_hi carry_hi))

(assert (not (and
  (<= ll U128_MAX) (<= lh U128_MAX) (<= hl U128_MAX) (<= hh U128_MAX)
  (<= 0 lo) (< lo POW2_128)
  (<= 0 hi) (< hi POW2_128)
  (= (+ (* hi POW2_128) lo) (* a b))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A05: checked_mul_div_u128 overflow gate equivalence (hi >= d <=> a*b >= 2^128*d)
; ----------------------------------------------------------------------------
(echo "VC-A05: checked_mul_div_u128 overflow gate hi >= d equivalence")
(push 1)
(declare-const a Int)
(declare-const b Int)
(declare-const d Int)
(declare-const hi Int)
(declare-const lo Int)

(assert (and (<= 0 a) (<= a U128_MAX)))
(assert (and (<= 0 b) (<= b U128_MAX)))
(assert (and (< 0 d) (<= d U128_MAX)))
(assert (and (<= 0 hi) (< hi POW2_128)))
(assert (and (<= 0 lo) (< lo POW2_128)))
(assert (= (+ (* hi POW2_128) lo) (* a b)))

(assert (not (= (>= hi d) (>= (* a b) (* POW2_128 d)))))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A06a: Production Knuth Algorithm D — Full 128-bit QF_BV Normalization &
; Un-normalization (crates/hpm-kernel/src/fixed_point.rs:159-174, 188-190).
; Bit-for-bit proves clz shift normalization, top_word/low_word 256-bit shift
; with zero top-bit loss, top_word < norm_div, div_hi >= 2^63, exact 64-bit
; limb splits, quotient recombination, and un-normalized remainder < d.
; ----------------------------------------------------------------------------
(echo "VC-A06a: Knuth Algorithm D 128-bit bit-vector normalization and limb splits")
(push 1)
(declare-const bv_hi (_ BitVec 128))
(declare-const bv_lo (_ BitVec 128))
(declare-const bv_d (_ BitVec 128))
(declare-const bv_shift (_ BitVec 128))
(declare-const bv_rem_norm (_ BitVec 128))

(assert (bvugt bv_d (_ bv0 128)))
(assert (bvult bv_hi bv_d))
(assert (bvult bv_shift (_ bv128 128)))

; Exact d.leading_zeros() semantics: MSB of (d << shift) is 1 and no 1-bits lost
(define-fun bv_norm_div () (_ BitVec 128) (bvshl bv_d bv_shift))
(assert (= ((_ extract 127 127) bv_norm_div) #b1))
(assert (= (bvlshr bv_norm_div bv_shift) bv_d))

; Exact Rust fixed_point.rs:161-174
(define-fun bv_inv_shift () (_ BitVec 128) (bvsub (_ bv128 128) bv_shift))
(define-fun bv_top_word () (_ BitVec 128)
  (ite (= bv_shift (_ bv0 128))
       bv_hi
       (bvor (bvshl bv_hi bv_shift) (bvlshr bv_lo bv_inv_shift))))
(define-fun bv_low_word () (_ BitVec 128)
  (ite (= bv_shift (_ bv0 128))
       bv_lo
       (bvshl bv_lo bv_shift)))

(define-fun bv_mask64 () (_ BitVec 128) #x0000000000000000ffffffffffffffff)
(define-fun bv_div_hi () (_ BitVec 128) (bvlshr bv_norm_div (_ bv64 128)))
(define-fun bv_div_lo () (_ BitVec 128) (bvand bv_norm_div bv_mask64))
(define-fun bv_mid_half () (_ BitVec 128) (bvlshr bv_low_word (_ bv64 128)))
(define-fun bv_low_half () (_ BitVec 128) (bvand bv_low_word bv_mask64))

(define-fun bv_shift256 () (_ BitVec 256) ((_ zero_extend 128) bv_shift))
(define-fun bv_orig256 () (_ BitVec 256) (concat bv_hi bv_lo))
(define-fun bv_norm256 () (_ BitVec 256) (concat bv_top_word bv_low_word))
(define-fun bv_rem_unnorm () (_ BitVec 128) (bvlshr bv_rem_norm bv_shift))

(assert (not (and
  ; 1. Exact 256-bit left shift without top-bit overflow
  (= bv_norm256 (bvshl bv_orig256 bv_shift256))
  (= (bvlshr bv_norm256 bv_shift256) bv_orig256)
  ; 2. Normalized top_word < norm_div (precondition for Step 1)
  (bvult bv_top_word bv_norm_div)
  ; 3. div_hi in [2^63, 2^64), div_lo in [0, 2^64)
  (bvuge bv_div_hi #x00000000000000008000000000000000)
  (bvult bv_div_hi #x00000000000000010000000000000000)
  (bvult bv_div_lo #x00000000000000010000000000000000)
  ; 4. Exact 64-bit limb decompositions
  (= bv_norm_div (bvor (bvshl bv_div_hi (_ bv64 128)) bv_div_lo))
  (= bv_low_word (bvor (bvshl bv_mid_half (_ bv64 128)) bv_low_half))
  ; 5. Un-normalization preserves < d
  (=> (bvult bv_rem_norm bv_norm_div) (bvult bv_rem_unnorm bv_d))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A06a2: Production Knuth Algorithm D — 128-bit Quotient Bit-OR Recombination
; Proves (quot_hi << 64) | quot_lo == quot_hi * 2^64 + quot_lo for 64-bit digits.
; ----------------------------------------------------------------------------
(echo "VC-A06a2: Knuth Algorithm D 128-bit quotient bit-OR recombination")
(push 1)
(declare-const bv_qhi (_ BitVec 128))
(declare-const bv_qlo (_ BitVec 128))
(assert (bvult bv_qhi #x00000000000000010000000000000000))
(assert (bvult bv_qlo #x00000000000000010000000000000000))
(assert (not (= (bvor (bvshl bv_qhi (_ bv64 128)) bv_qlo)
                (bvadd (bvshl bv_qhi (_ bv64 128)) bv_qlo))))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A06b: Production Knuth Algorithm D — Full 128-bit `div_step_knuth`
; (crates/hpm-kernel/src/fixed_point.rs:195-209).
; Proves zero u128 overflow in q*d0 & rhat+d1, Knuth TAOCP Vol. 2 Theorem B
; (terminates in <= 2 loop iterations!), and exact 64-bit quotient digit
; q * norm_div <= u_hi * 2^64 + u_lo < (q + 1) * norm_div.
; ----------------------------------------------------------------------------
(echo "VC-A06b: Knuth Algorithm D div_step_knuth soundness and <= 2 iterations")
(push 1)
(declare-const u_hi Int)
(declare-const u_lo Int)
(declare-const d1 Int)
(declare-const d0 Int)

(assert (and (<= HALF_BASE d1) (< d1 POW2_64)))
(assert (and (<= 0 d0) (< d0 POW2_64)))
(define-fun norm_div () Int (+ (* d1 POW2_64) d0))
(assert (and (<= 0 u_hi) (< u_hi norm_div)))
(assert (and (<= 0 u_lo) (< u_lo POW2_64)))

(define-fun u_full () Int (+ (* u_hi POW2_64) u_lo))

; Trial quotient and remainder: q = u_hi / d1, rhat = u_hi % d1
(define-fun q0 () Int (div u_hi d1))
(define-fun r0 () Int (mod u_hi d1))

; Loop iteration 1
(define-fun cond0 () Bool (or (>= q0 POW2_64) (> (* q0 d0) (+ (* r0 POW2_64) u_lo))))
(define-fun q1 () Int (ite cond0 (- q0 1) q0))
(define-fun r1 () Int (ite cond0 (+ r0 d1) r0))
(define-fun brk1 () Bool (and cond0 (>= r1 POW2_64)))

; Loop iteration 2
(define-fun cond1 () Bool
  (and cond0 (not brk1) (or (>= q1 POW2_64) (> (* q1 d0) (+ (* r1 POW2_64) u_lo)))))
(define-fun q2 () Int (ite cond1 (- q1 1) q1))
(define-fun r2 () Int (ite cond1 (+ r1 d1) r1))
(define-fun brk2 () Bool (and cond1 (>= r2 POW2_64)))

; Check whether a 3rd iteration can ever trigger (Knuth Theorem B says NEVER!)
(define-fun cond2 () Bool
  (and cond1 (not brk2) (or (>= q2 POW2_64) (> (* q2 d0) (+ (* r2 POW2_64) u_lo)))))

(assert (not (and
  ; 1. Zero wrapping_mul / wrapping_add / shift overflow inside loop guard & body
  (<= (* q0 d0) U128_MAX)
  (=> cond0 (<= (* q1 d0) U128_MAX))
  (=> cond0 (< (+ r0 d1) POW2_128))
  (=> cond1 (< (+ r1 d1) POW2_128))
  ; 2. Knuth Theorem B: loop ALWAYS terminates in <= 2 iterations
  (not cond2)
  ; 3. Exact 64-bit Euclidean quotient digit
  (<= 0 q2) (< q2 POW2_64)
  (<= (* q2 norm_div) u_full)
  (< u_full (* (+ q2 1) norm_div))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A06c: Production Knuth Algorithm D — Two-Digit Recombination, Exact u128
; Wrapping Subtraction, and Exact 2^shift Remainder Divisibility
; (crates/hpm-kernel/src/fixed_point.rs:176-190).
; Chains VC-A06a + VC-A06b WITHOUT assuming the quotient/remainder postcondition
; of div_u256_by_u128_unchecked_bounds — PROVES quot * d + rem == hi*2^128 + lo!
; ----------------------------------------------------------------------------
(echo "VC-A06c: Knuth Algorithm D 2-digit recombination, wrapping_sub, and exact Euclidean identity")
(push 1)
(declare-const hi Int)
(declare-const lo Int)
(declare-const d Int)
(declare-const pow2_s Int)
(declare-const top_word Int)
(declare-const low_word Int)
(declare-const quot_hi Int)
(declare-const quot_lo Int)

(assert (and (< 0 d) (<= d U128_MAX)))
(assert (and (<= 0 hi) (< hi d)))
(assert (and (<= 0 lo) (<= lo U128_MAX)))
(assert (and (<= 1 pow2_s) (< pow2_s POW2_128)))
(define-fun norm_div () Int (* d pow2_s))
(assert (< norm_div POW2_128))

; Established by VC-A06a (128-bit QF_BV normalization)
(assert (and (<= 0 top_word) (< top_word norm_div)))
(assert (and (<= 0 low_word) (< low_word POW2_128)))
(assert (= (+ (* top_word POW2_128) low_word) (* (+ (* hi POW2_128) lo) pow2_s)))

(define-fun mid_half () Int (div low_word POW2_64))
(define-fun low_half () Int (mod low_word POW2_64))

; Step 1 output established by VC-A06b (div_step_knuth)
(assert (and (<= 0 quot_hi) (< quot_hi POW2_64)))
(assert (<= (* quot_hi norm_div) (+ (* top_word POW2_64) mid_half)))
(assert (< (+ (* top_word POW2_64) mid_half) (* (+ quot_hi 1) norm_div)))

(define-fun rem_after_hi_exact () Int (- (+ (* top_word POW2_64) mid_half) (* quot_hi norm_div)))
; Exact Rust modular u128 subtraction (fixed_point.rs:178-180)
(define-fun rem_after_hi_mod () Int
  (mod (- (mod (+ (* (mod top_word POW2_64) POW2_64) mid_half) POW2_128)
          (mod (* quot_hi norm_div) POW2_128))
       POW2_128))

; Step 2 output established by VC-A06b (div_step_knuth)
(assert (and (<= 0 quot_lo) (< quot_lo POW2_64)))
(assert (<= (* quot_lo norm_div) (+ (* rem_after_hi_exact POW2_64) low_half)))
(assert (< (+ (* rem_after_hi_exact POW2_64) low_half) (* (+ quot_lo 1) norm_div)))

(define-fun rem_norm_exact () Int (- (+ (* rem_after_hi_exact POW2_64) low_half) (* quot_lo norm_div)))
; Exact Rust modular u128 subtraction (fixed_point.rs:184-186)
(define-fun rem_norm_mod () Int
  (mod (- (mod (+ (* (mod rem_after_hi_exact POW2_64) POW2_64) low_half) POW2_128)
          (mod (* quot_lo norm_div) POW2_128))
       POW2_128))

(define-fun quot () Int (+ (* quot_hi POW2_64) quot_lo))
(define-fun rem_true () Int (- (+ (* hi POW2_128) lo) (* quot d)))

(assert (not (and
  ; 1. Modular u128 wrapping formulas in Step 1 & Step 2 equal exact remainders < norm_div
  (<= 0 rem_after_hi_exact) (< rem_after_hi_exact norm_div)
  (= rem_after_hi_mod rem_after_hi_exact)
  (<= 0 rem_norm_exact) (< rem_norm_exact norm_div)
  (= rem_norm_mod rem_norm_exact)
  ; 2. Normalized Euclidean identity holds identically
  (= (+ (* quot norm_div) rem_norm_exact) (+ (* top_word POW2_128) low_word))
  ; 3. rem_norm_exact == rem_true * pow2_s (zero bit loss on rem_norm >> shift!)
  (= rem_norm_exact (* rem_true pow2_s))
  ; 4. Final exact Euclidean division identity over full u128!
  (<= 0 quot) (<= quot U128_MAX)
  (<= 0 rem_true) (< rem_true d)
  (= (+ (* quot d) rem_true) (+ (* hi POW2_128) lo))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A06d: checked_mul_div_u128 fast-path + floor/ceil & DEF-LS-01 overflow iff
; Chains directly from VC-A04 (mul_u128_wide) + VC-A06a..c (Knuth div) + hi==0
; fast path to prove exact checked_mul_div_u128 postconditions across all u128.
; ----------------------------------------------------------------------------
(echo "VC-A06d: checked_mul_div_u128 floor and ceil rounding soundness (DEF-LS-01)")
(push 1)
(declare-const a Int)
(declare-const b Int)
(declare-const d Int)
(declare-const hi Int)
(declare-const lo Int)
(declare-const q Int)
(declare-const rem Int)

(assert (and (<= 0 a) (<= a U128_MAX)))
(assert (and (<= 0 b) (<= b U128_MAX)))
(assert (and (< 0 d) (<= d U128_MAX)))
(assert (and (<= 0 hi) (< hi d)))
(assert (and (<= 0 lo) (< lo POW2_128)))
(assert (= (+ (* hi POW2_128) lo) (* a b)))
; Proved by VC-A06a..c (general path hi > 0) and trivial Euclidean div (fast path hi == 0)
(assert (and (<= 0 rem) (< rem d)))
(assert (= (+ (* q d) rem) (+ (* hi POW2_128) lo)))

(define-fun prod () Int (* a b))
(define-fun ceil_val () Int (ite (= rem 0) q (+ q 1)))
(define-fun ceil_fits () Bool (<= ceil_val U128_MAX))

(assert (not (and
  ; Fast path hi == 0 agrees with exact lo / d, lo % d
  (=> (= hi 0) (and (= q (div lo d)) (= rem (mod lo d))))
  ; Floor fits in u128 and satisfies exact floor bounds
  (<= 0 q) (<= q U128_MAX)
  (<= (* q d) prod) (< prod (* (+ q 1) d))
  ; Ceiling satisfies exact ceiling bounds
  (or (and (= ceil_val 0) (= prod 0))
      (and (< (* (- ceil_val 1) d) prod) (<= prod (* ceil_val d))))
  ; Exact DEF-LS-01 u128 ceiling overflow iff
  (= ceil_fits (<= prod (* U128_MAX d)))
  (= (not ceil_fits) (> prod (* U128_MAX d)))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A07: exceeds_drain_guard (u64) zero-truncation, zero-overflow, monotonicity
; ----------------------------------------------------------------------------
(echo "VC-A07: exceeds_drain_guard (u64) exactness, no overflow, monotonicity")
(push 1)
(declare-const pre Int)
(declare-const post Int)
(declare-const post2 Int)
(declare-const max_bps Int)
(declare-const max_bps2 Int)

(assert (and (<= 0 pre) (<= pre U64_MAX)))
(assert (and (<= 0 post) (<= post U64_MAX)))
(assert (and (<= 0 post2) (<= post2 U64_MAX)))
(assert (and (<= 0 max_bps) (<= max_bps BPS_DENOM)))
(assert (and (<= 0 max_bps2) (<= max_bps2 BPS_DENOM)))

(define-fun drain_guard ((p Int) (q Int) (m Int)) Bool
  (ite (>= q p)
       false
       (> (* (- p q) BPS_DENOM) (* p m))))

(assert (not (and
  (=> (< post pre) (<= (* (- pre post) BPS_DENOM) U128_MAX))
  (<= (* pre max_bps) U128_MAX)
  (= (drain_guard pre post max_bps)
     (and (< post pre) (> (* (- pre post) BPS_DENOM) (* pre max_bps))))
  (=> (>= post pre) (not (drain_guard pre post max_bps)))
  (not (drain_guard pre post BPS_DENOM))
  (=> (and (<= post2 post) (drain_guard pre post max_bps))
      (drain_guard pre post2 max_bps))
  (=> (and (<= max_bps2 max_bps) (drain_guard pre post max_bps))
      (drain_guard pre post max_bps2))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A08: gt_u256_pair & ge_u256_pair exact 256-bit order equivalence
; ----------------------------------------------------------------------------
(echo "VC-A08: gt_u256_pair and ge_u256_pair exact 256-bit ordering equivalence")
(push 1)
(declare-const a_hi Int)
(declare-const a_lo Int)
(declare-const b_hi Int)
(declare-const b_lo Int)
(assert (and (<= 0 a_hi) (< a_hi POW2_128)))
(assert (and (<= 0 a_lo) (< a_lo POW2_128)))
(assert (and (<= 0 b_hi) (< b_hi POW2_128)))
(assert (and (<= 0 b_lo) (< b_lo POW2_128)))

(define-fun val_a () Int (+ (* a_hi POW2_128) a_lo))
(define-fun val_b () Int (+ (* b_hi POW2_128) b_lo))
(define-fun gt_pair () Bool (or (> a_hi b_hi) (and (= a_hi b_hi) (> a_lo b_lo))))
(define-fun ge_pair () Bool (or (> a_hi b_hi) (and (= a_hi b_hi) (>= a_lo b_lo))))

(assert (not (and
  (= gt_pair (> val_a val_b))
  (= ge_pair (>= val_a val_b))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A09: exceeds_drain_guard_u128 & exceeds_slippage_guard_u128 exactness
; ----------------------------------------------------------------------------
(echo "VC-A09: exceeds_drain_guard_u128 and exceeds_slippage_guard_u128 soundness")
(push 1)
(declare-const pre Int)
(declare-const post Int)
(declare-const post2 Int)
(declare-const max_bps Int)
(declare-const lhs_hi Int)
(declare-const lhs_lo Int)
(declare-const rhs_hi Int)
(declare-const rhs_lo Int)

(assert (and (<= 0 pre) (<= pre U128_MAX)))
(assert (and (<= 0 post) (<= post U128_MAX)))
(assert (and (<= 0 post2) (<= post2 U128_MAX)))
(assert (and (<= 0 max_bps) (<= max_bps BPS_DENOM)))

(assert (and (<= 0 lhs_hi) (< lhs_hi POW2_128) (<= 0 lhs_lo) (< lhs_lo POW2_128)))
(assert (and (<= 0 rhs_hi) (< rhs_hi POW2_128) (<= 0 rhs_lo) (< rhs_lo POW2_128)))
(assert (=> (< post pre) (= (+ (* lhs_hi POW2_128) lhs_lo) (* (- pre post) BPS_DENOM))))
(assert (= (+ (* rhs_hi POW2_128) rhs_lo) (* pre max_bps)))

(define-fun impl_breach () Bool
  (ite (>= post pre)
       false
       (or (> lhs_hi rhs_hi) (and (= lhs_hi rhs_hi) (> lhs_lo rhs_lo)))))

(define-fun spec_breach ((p Int) (q Int) (m Int)) Bool
  (and (< q p) (> (* (- p q) BPS_DENOM) (* p m))))

(assert (not (and
  (= impl_breach (spec_breach pre post max_bps))
  (=> (and (<= post2 post) (spec_breach pre post max_bps))
      (spec_breach pre post2 max_bps))
  (not (spec_breach pre post BPS_DENOM))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A10: health_ratio_ge_bps exact 256-bit soundness, zero-debt safety & monotonicity
; ----------------------------------------------------------------------------
(echo "VC-A10: health_ratio_ge_bps soundness, zero-debt safety, monotonicity")
(push 1)
(declare-const coll Int)
(declare-const coll2 Int)
(declare-const debt Int)
(declare-const debt2 Int)
(declare-const min_bps Int)
(declare-const lhs_hi Int)
(declare-const lhs_lo Int)
(declare-const rhs_hi Int)
(declare-const rhs_lo Int)

(assert (and (<= 0 coll) (<= coll U128_MAX)))
(assert (and (<= 0 coll2) (<= coll2 U128_MAX)))
(assert (and (<= 0 debt) (<= debt U128_MAX)))
(assert (and (<= 0 debt2) (<= debt2 U128_MAX)))
(assert (and (<= 0 min_bps) (<= min_bps U32_MAX)))

(assert (and (<= 0 lhs_hi) (< lhs_hi POW2_128) (<= 0 lhs_lo) (< lhs_lo POW2_128)))
(assert (and (<= 0 rhs_hi) (< rhs_hi POW2_128) (<= 0 rhs_lo) (< rhs_lo POW2_128)))
(assert (= (+ (* lhs_hi POW2_128) lhs_lo) (* coll BPS_DENOM)))
(assert (= (+ (* rhs_hi POW2_128) rhs_lo) (* debt min_bps)))

(define-fun impl_ok () Bool
  (ite (= debt 0)
       true
       (or (> lhs_hi rhs_hi) (and (= lhs_hi rhs_hi) (>= lhs_lo rhs_lo)))))

(define-fun spec_ok ((c Int) (db Int) (m Int)) Bool
  (or (= db 0) (>= (* c BPS_DENOM) (* db m))))

(assert (not (and
  (= impl_ok (spec_ok coll debt min_bps))
  (=> (and (>= coll2 coll) (spec_ok coll debt min_bps))
      (spec_ok coll2 debt min_bps))
  (=> (and (<= debt2 debt) (spec_ok coll debt min_bps))
      (spec_ok coll debt2 min_bps))
)))
(check-sat)
(pop 1)

; ----------------------------------------------------------------------------
; VC-A11: inefficiency_gap_bps_u128 ceiling conservation and u32 non-overflow
; ----------------------------------------------------------------------------
(echo "VC-A11: inefficiency_gap_bps_u128 ceiling conservation and u32 non-overflow")
(push 1)
(declare-const mark Int)
(declare-const real Int)
(assert (and (<= 0 mark) (<= mark U128_MAX)))
(assert (and (<= 0 real) (<= real U128_MAX)))

(define-fun gap () Int (ite (or (= mark 0) (>= real mark)) 0 (- mark real)))
(define-fun num () Int (* gap BPS_DENOM))
(define-fun q_fl () Int (ite (= mark 0) 0 (div num mark)))
(define-fun rem () Int (ite (= mark 0) 0 (mod num mark)))
(define-fun gap_bps () Int
  (ite (or (= mark 0) (>= real mark))
       0
       (ite (= rem 0) q_fl (+ q_fl 1))))

(assert (not (and
  (<= 0 gap_bps) (<= gap_bps BPS_DENOM) (<= gap_bps U32_MAX)
  (= (= gap_bps 0) (or (= mark 0) (>= real mark)))
  (>= (* gap_bps mark) (* gap BPS_DENOM))
  (=> (and (> mark 0) (< real mark))
      (and (>= gap_bps 1)
           (< (* (- gap_bps 1) mark) (* (- mark real) BPS_DENOM))))
)))
(check-sat)
(pop 1)

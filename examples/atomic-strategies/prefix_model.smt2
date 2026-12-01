; Integer units in one asset/account. Independent scopes use separate balances.
(set-logic QF_LIA)
(declare-const equity Int)
(declare-const advance Int)
(declare-const premium Int)
(declare-const proceeds Int)
(declare-const cost Int)
(assert (>= equity 0))
(assert (> advance 0))
(assert (>= premium 0))
(assert (>= proceeds 0))
(assert (>= cost 0))
(define-fun terminal () Int (- (+ equity advance proceeds) cost (+ advance premium)))

; A nonnegative terminal balance alone does not prove a valid earlier debit.
(push)
(assert (>= terminal 0))
(assert (> cost (+ equity advance)))
(check-sat)
(pop)

; In addition to the running funding bound, the callback must cover the flash obligation.
(push)
(assert (<= cost (+ equity advance)))
(assert (>= (- (+ equity advance proceeds) cost) (+ advance premium)))
(assert (< terminal 0))
(check-sat)
(pop)

; Increasing a debt-funded reserve by r increases cash and owed principal equally.
(declare-const r Int)
(assert (>= r 0))
(push)
(assert (< terminal 0))
(assert (>= (- (+ equity advance proceeds r) cost (+ advance premium r)) 0))
(check-sat)
(pop)

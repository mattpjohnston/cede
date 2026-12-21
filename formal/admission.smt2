; Compare the arithmetic model with the capacity contract for nonnegative
; integer byte counts and positive requests. This does not verify the Rust binary.
(set-logic QF_LIA)
(declare-const available Int)
(declare-const reserve Int)
(declare-const group_free Int)
(declare-const request Int)
(declare-const slot_free Bool)
(assert (and (>= available 0) (>= reserve 0) (>= group_free 0) (> request 0)))
(define-fun spare () Int (ite (> available reserve) (- available reserve) 0))
(define-fun headroom () Int (ite (< spare group_free) spare group_free))
(define-fun admit () Bool (and slot_free (<= request headroom)))
(define-fun allowed () Bool
  (and slot_free (<= (+ request reserve) available) (<= request group_free)))
(assert (distinct admit allowed))
(check-sat)

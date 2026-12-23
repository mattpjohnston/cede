; Compare the arithmetic model with the capacity contract for nonnegative
; integer byte counts and positive requests, including memory.max and
; memory.high on both parent and leaf cgroups, active reservations, private
; scope limits and nested work accounting. This does not verify the Rust binary.
(set-logic QF_LIA)
(declare-const available Int)
(declare-const reserve Int)
(declare-const parent_has_max Bool)
(declare-const parent_max Int)
(declare-const parent_has_high Bool)
(declare-const parent_high Int)
(declare-const parent_used Int)
(declare-const leaf_has_max Bool)
(declare-const leaf_max Int)
(declare-const leaf_has_high Bool)
(declare-const leaf_high Int)
(declare-const leaf_used Int)
(declare-const other_reserved Int)
(declare-const parent_reserved Int)
(declare-const nested_sum Int)
(declare-const request Int)
(declare-const slot_free Bool)
(declare-const private_leaf Bool)
(assert (and (>= available 0) (>= reserve 0)
             (>= parent_max 0) (>= parent_high 0) (>= parent_used 0)
             (>= leaf_max 0) (>= leaf_high 0) (>= leaf_used 0)
             (>= other_reserved 0) (>= parent_reserved 0) (>= nested_sum 0)
             (> request 0)
             (or parent_has_max leaf_has_max)
             (=> private_leaf leaf_has_max)))
(define-fun sat-sub ((a Int) (b Int)) Int (ite (> a b) (- a b) 0))
(define-fun min2 ((a Int) (b Int)) Int (ite (< a b) a b))
(define-fun max2 ((a Int) (b Int)) Int (ite (> a b) a b))
(define-fun total_reserved () Int (+ other_reserved (max2 parent_reserved nested_sum)))
(define-fun delta () Int (- (max2 parent_reserved (+ nested_sum request))
                            (max2 parent_reserved nested_sum)))
(define-fun competing_reserved () Int (sat-sub total_reserved (sat-sub request delta)))
(define-fun spare () Int (sat-sub available reserve))
(define-fun parent_limited () Bool (or parent_has_max parent_has_high))
(define-fun leaf_limited () Bool (or leaf_has_max leaf_has_high))
(define-fun parent_free () Int
  (ite (and parent_has_max parent_has_high)
       (min2 (sat-sub parent_max parent_used) (sat-sub parent_high parent_used))
       (ite parent_has_max
            (sat-sub parent_max parent_used)
            (sat-sub parent_high parent_used))))
(define-fun leaf_free () Int
  (ite (and leaf_has_max leaf_has_high)
       (min2 (sat-sub leaf_max leaf_used) (sat-sub leaf_high leaf_used))
       (ite leaf_has_max
            (sat-sub leaf_max leaf_used)
            (sat-sub leaf_high leaf_used))))
(define-fun group_free () Int
  (ite (and parent_limited leaf_limited)
       (min2 parent_free leaf_free)
       (ite parent_limited parent_free leaf_free)))
(define-fun shared_budget () Int
  (ite parent_limited (min2 parent_free spare) spare))
(define-fun headroom () Int
  (ite private_leaf
       (min2 group_free (sat-sub shared_budget competing_reserved))
       (sat-sub (min2 group_free spare) competing_reserved)))
(define-fun admit () Bool (and slot_free (<= request headroom)))
(define-fun allowed () Bool
  (and slot_free
       (<= (+ total_reserved delta reserve) available)
       (=> parent_has_max (<= (+ total_reserved delta parent_used) parent_max))
       (=> parent_has_high (<= (+ total_reserved delta parent_used) parent_high))
       (=> leaf_has_max
           (ite private_leaf
                (<= (+ request leaf_used) leaf_max)
                (<= (+ total_reserved delta leaf_used) leaf_max)))
       (=> leaf_has_high
           (ite private_leaf
                (<= (+ request leaf_used) leaf_high)
                (<= (+ total_reserved delta leaf_used) leaf_high)))))
(assert (distinct admit allowed))
(check-sat)

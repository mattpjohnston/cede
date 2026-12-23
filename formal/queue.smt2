; Compare the bounded-wait and fair queue policy with its invariants for all
; nonnegative byte counts, positive requests and bypass counters. This verifies
; the arithmetic and fairness model, not the Rust binary.
(set-logic QF_LIA)

(declare-const mem_total Int)
(declare-const available Int)
(declare-const reserve Int)
(declare-const parent_max Int)
(declare-const parent_used Int)
(declare-const leaf_max Int)
(declare-const leaf_used Int)
(declare-const reserved Int)
(declare-const request Int)
(declare-const slot_free Bool)
(declare-const can_wait Bool)
(declare-const queue_allows_now Bool)
(declare-const private_leaf Bool)

; 3-entry queue state for bounded-bypass fairness checks.
(declare-const max_bypasses Int)
(declare-const w0_fits Bool)
(declare-const w0_bypasses Int)
(declare-const w0_zero_delta Bool)
(declare-const w1_fits Bool)
(declare-const w1_bypasses Int)
(declare-const w1_zero_delta Bool)
(declare-const w2_fits Bool)
(declare-const w2_bypasses Int)
(declare-const w2_zero_delta Bool)

(assert (and (>= mem_total available) (>= available 0) (>= reserve 0)
             (>= parent_max 0) (>= parent_used 0)
             (>= leaf_max 0) (>= leaf_used 0)
             (>= reserved 0) (> request 0)
             (>= max_bypasses 0)
             (>= w0_bypasses 0) (>= w1_bypasses 0) (>= w2_bypasses 0)))

(define-fun sat-sub ((a Int) (b Int)) Int (ite (> a b) (- a b) 0))
(define-fun min2 ((a Int) (b Int)) Int (ite (< a b) a b))

(define-fun spare () Int (sat-sub available reserve))
(define-fun parent_free () Int (sat-sub parent_max parent_used))
(define-fun leaf_free () Int (sat-sub leaf_max leaf_used))
(define-fun group_free () Int (min2 parent_free leaf_free))
(define-fun ceiling () Int (min2 parent_max leaf_max))
(define-fun max_admissible () Int (min2 (sat-sub mem_total reserve) ceiling))
(define-fun can_ever_fit () Bool (<= request max_admissible))

(define-fun headroom () Int
  (ite private_leaf
       (min2 group_free (sat-sub (min2 parent_free spare) reserved))
       (sat-sub (min2 group_free spare) reserved)))

(define-fun base_admit () Bool (and slot_free (<= request headroom)))

; Action encoding: 0 = Admit, 1 = Queue, 2 = DeferBusy, 3 = DeferMemory, 4 = DeferQueue
(define-fun action () Int
  (ite (and (not can_wait) (not slot_free))
       2
       (ite (not can_ever_fit)
            3
            (ite (not slot_free)
                 (ite can_wait 1 2)
                 (ite (> request headroom)
                      (ite can_wait 1 3)
                      (ite queue_allows_now
                           0
                           (ite can_wait 1 4)))))))

; Queue selection encoding: -1 = Wait, 0 = w0, 1 = w1, 2 = w2
(define-fun w0_blocks () Bool (>= w0_bypasses max_bypasses))
(define-fun w1_blocks () Bool (or w0_blocks (>= w1_bypasses max_bypasses)))
(define-fun selected () Int
  (ite (not slot_free)
       (- 1)
       (ite w0_fits
            0
            (ite (and w1_fits (or (not w0_blocks) w1_zero_delta))
                 1
                 (ite (and w2_fits (or (not w1_blocks) w2_zero_delta))
                      2
                      (- 1))))))

; Arrival bypass check against the 3-entry queue.
(define-fun arrival_allowed ((zero_delta Bool)) Bool
  (or zero_delta
      (and (< w0_bypasses max_bypasses)
           (< w1_bypasses max_bypasses)
           (< w2_bypasses max_bypasses))))

; Assert the negation of ALL invariants. UNSAT proves every invariant holds.
(assert (or
  ; 1. Upfront impossibility soundness: if !can_ever_fit, base_admit is impossible.
  (and (not can_ever_fit) base_admit)
  ; 2. Never queue a request that can never fit when idle.
  (and (= action 1) (not can_ever_fit))
  ; 3. Immediate decision equivalence when queue allows immediate admission.
  (and (not can_wait) queue_allows_now
       (distinct (= action 0) base_admit))
  ; 3b. Immediate request blocked only by queue fairness records DeferQueue (4), never DeferBusy (2).
  (and (not can_wait) can_ever_fit base_admit (not queue_allows_now)
       (distinct action 4))
  ; 4. Queue selection never admits when slot is busy.
  (and (not slot_free) (distinct selected (- 1)))
  ; 5. Head of queue always wins when slot is free and head fits.
  (and slot_free w0_fits (distinct selected 0))
  ; 6. Starvation barrier: once head reaches max_bypasses, no non-nested waiter bypasses it.
  (and w0_blocks (not w1_zero_delta) (= selected 1))
  (and w0_blocks (not w2_zero_delta) (= selected 2))
  ; 7. Bounded backfilling: before max_bypasses, a fitting w1 is not blocked by an unfit w0.
  (and slot_free (not w0_fits) (< w0_bypasses max_bypasses) w1_fits (distinct selected 1))
  ; 8. Zero-delta nested child is never deadlocked behind a capped head.
  (and slot_free (not w0_fits) w0_blocks w1_fits w1_zero_delta (distinct selected 1))
  ; 9. Non-nested arrival cannot bypass once any queued waiter hits max_bypasses.
  (and (or (>= w0_bypasses max_bypasses)
           (>= w1_bypasses max_bypasses)
           (>= w2_bypasses max_bypasses))
       (arrival_allowed false))
))
(check-sat)

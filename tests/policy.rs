use cede::{
    AdmissionAction, Budget, Decision, MAX_QUEUE_BYPASSES, MAX_WAIT_MS, QueueAction,
    QueueCandidate, StaticLimits, WaitBlockReason, arrival_can_bypass_queue,
    competing_reserved_bytes, constant_time_eq, decide_with_wait, is_deadline_reached,
    is_same_or_descendant, is_valid_cgroup_path, parse_duration_ms, preserves_all_limits,
    select_queued_to_admit, subtree_reserved_bytes, target_identity_matches,
};
use std::num::NonZeroU64;

#[test]
fn admission_matches_the_capacity_contract() {
    // Exhaust small states and integer edges. The reference adds in u128
    // instead of subtracting in u64 so it cannot share an underflow bug.
    let values = (0..=8).chain([u64::MAX - 1, u64::MAX]);
    for available in values.clone() {
        for reserve in values.clone() {
            for free in values.clone() {
                for reserved in [0, 1, 4, 8, u64::MAX] {
                    let budget = Budget {
                        available_bytes: available,
                        reserve_bytes: reserve,
                        cgroup_free_bytes: free,
                        shared_free_bytes: None,
                        reserved_bytes: reserved,
                    };
                    for request in values.clone().filter_map(NonZeroU64::new) {
                        for slot_free in [false, true] {
                            let fits = u128::from(request.get())
                                + u128::from(reserved)
                                + u128::from(reserve)
                                <= u128::from(available)
                                && u128::from(request.get()) + u128::from(reserved)
                                    <= u128::from(free);
                            let expected = match (slot_free, fits) {
                                (false, _) => Decision::Busy,
                                (true, false) => Decision::InsufficientMemory,
                                (true, true) => Decision::Admit,
                            };
                            assert_eq!(
                                budget.decide(request, slot_free),
                                expected,
                                "{budget:?}, request={request}, slot_free={slot_free}"
                            );
                        }
                    }
                }
            }
        }
    }

    // Scoped budget: competing reservations subtract from shared limits only,
    // never from the newly created scope's private limit.
    let scoped = Budget {
        available_bytes: 500,
        reserve_bytes: 50,
        cgroup_free_bytes: 47,
        shared_free_bytes: Some(100),
        reserved_bytes: 40,
    };
    assert_eq!(scoped.headroom(), 47);
    assert_eq!(
        scoped.decide(NonZeroU64::new(40).unwrap(), true),
        Decision::Admit
    );
    let tight_shared = Budget {
        shared_free_bytes: Some(70),
        ..scoped
    };
    assert_eq!(tight_shared.headroom(), 30);
    assert_eq!(
        tight_shared.decide(NonZeroU64::new(40).unwrap(), true),
        Decision::InsufficientMemory
    );
}

#[test]
fn nested_reservation_counts_parent_capacity_once() {
    // Nested request within parent's reservation adds zero delta.
    let before = subtree_reserved_bytes(40, 0);
    let after = subtree_reserved_bytes(40, 20);
    assert_eq!(after - before, 0);
    assert_eq!(competing_reserved_bytes(before, 20, after - before), 20);
    // Second concurrent nested request that pushes past parent adds only the excess.
    let mid = subtree_reserved_bytes(40, 25);
    let after2 = subtree_reserved_bytes(40, 50);
    assert_eq!(after2 - mid, 10);
    assert_eq!(competing_reserved_bytes(mid, 25, after2 - mid), 25);
    // Multi-level tree: 40 MiB root -> 30 MiB child -> 20 MiB grandchild stays 40 MiB.
    let child_eff = subtree_reserved_bytes(30, 20);
    assert_eq!(subtree_reserved_bytes(40, child_eff), 40);

    // Exhaustive identity: competing + request == total + delta for valid nested states.
    for parent in [10u64, 40] {
        for other in [0u128, 15] {
            for nested in [0u128, 10, 25, 50] {
                let total = subtree_reserved_bytes(parent, nested) + other;
                for req in [1u64, 10, 25, 60] {
                    let after_req = subtree_reserved_bytes(parent, nested + u128::from(req));
                    let delta = (after_req + other) - total;
                    let competing = competing_reserved_bytes(total, req, delta);
                    assert_eq!(u128::from(competing) + u128::from(req), total + delta);
                }
            }
        }
    }
}

#[test]
fn boundary_preservation_matches_ancestor_contract() {
    assert!(!is_valid_cgroup_path(""));
    assert!(!is_valid_cgroup_path("/"));
    assert!(!is_valid_cgroup_path("relative/path"));
    assert!(!is_valid_cgroup_path("/a//b"));
    assert!(!is_valid_cgroup_path("/a/../b"));
    assert!(!is_valid_cgroup_path("/a/./b"));
    assert!(!is_valid_cgroup_path("/a/job\0.scope"));
    assert!(is_valid_cgroup_path("/user.slice/compute.slice/job.scope"));

    assert!(is_same_or_descendant("/pool/job", "/pool"));
    assert!(is_same_or_descendant("/pool", "/pool"));
    assert!(!is_same_or_descendant("/pool2/job", "/pool"));
    assert!(!is_same_or_descendant("/pool", "/pool/job"));
    assert!(!is_same_or_descendant("/pool/sibling", "/pool/caller"));

    assert!(preserves_all_limits("/pool/job.scope", &[]));
    assert!(preserves_all_limits(
        "/user.slice/compute.slice/job.scope",
        &["/user.slice/compute.slice", "/user.slice"],
    ));
    // A sibling scope preserves the parent slice but loses a bounded caller scope.
    assert!(!preserves_all_limits(
        "/user.slice/compute.slice/job.scope",
        &[
            "/user.slice/compute.slice/caller.scope",
            "/user.slice/compute.slice",
        ],
    ));
    // Similar path prefixes must not count as an ancestor match.
    assert!(!preserves_all_limits(
        "/user.slice/compute.slice-extra/job.scope",
        &["/user.slice/compute.slice"],
    ));
    assert!(!preserves_all_limits("/", &[]));
}

#[test]
fn authorization_and_target_identity_checks_reject_mismatches() {
    assert!(constant_time_eq(b"secret-token", b"secret-token"));
    assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
    assert!(!constant_time_eq(b"secret-token", b"secret"));
    assert!(!constant_time_eq(b"", b"a"));

    assert!(target_identity_matches(1234, 5678, None, None));
    assert!(target_identity_matches(1234, 5678, Some(1234), None));
    assert!(target_identity_matches(1234, 5678, Some(1234), Some(5678)));
    assert!(!target_identity_matches(1234, 5678, Some(9999), None));
    // Reused PID with a different start time must be rejected.
    assert!(!target_identity_matches(1234, 5678, Some(1234), Some(5679)));
}

fn check_wait_policy_state(
    limits: StaticLimits,
    budget: Budget,
    req: NonZeroU64,
    slot_free: bool,
    queue_ok: bool,
    can_wait: bool,
) {
    let action = decide_with_wait(budget, limits, req, slot_free, queue_ok, can_wait);
    let can_ever = u128::from(req.get()) + u128::from(limits.reserve_bytes)
        <= u128::from(limits.total_memory_bytes)
        && req.get() <= limits.ceiling_bytes;
    let base = budget.decide(req, slot_free);
    if !can_ever {
        assert!(
            !matches!(action, AdmissionAction::Queue(_)),
            "queued impossible request: {limits:?} {budget:?} req={req}"
        );
        if can_wait {
            assert_eq!(action, AdmissionAction::Defer(WaitBlockReason::Memory));
        }
    }
    if !can_wait && queue_ok {
        let expected = match base {
            Decision::Admit => AdmissionAction::Admit,
            Decision::Busy => AdmissionAction::Defer(WaitBlockReason::Busy),
            Decision::InsufficientMemory => AdmissionAction::Defer(WaitBlockReason::Memory),
        };
        assert_eq!(action, expected);
    }
    if !can_wait && can_ever && base == Decision::Admit && !queue_ok {
        assert_eq!(action, AdmissionAction::Defer(WaitBlockReason::Queue));
    }
    if can_wait && can_ever {
        match (slot_free, base, queue_ok) {
            (false, _, _) => assert_eq!(action, AdmissionAction::Queue(WaitBlockReason::Busy)),
            (true, Decision::InsufficientMemory, _) => {
                assert_eq!(action, AdmissionAction::Queue(WaitBlockReason::Memory));
            }
            (true, Decision::Admit, false) => {
                assert_eq!(action, AdmissionAction::Queue(WaitBlockReason::Queue));
            }
            (true, Decision::Admit, true) => assert_eq!(action, AdmissionAction::Admit),
            (true, Decision::Busy, _) => unreachable!(),
        }
    }
}

#[test]
fn wait_policy_refuses_impossible_requests_and_matches_immediate() {
    let static_limits = StaticLimits {
        total_memory_bytes: 100,
        reserve_bytes: 15,
        ceiling_bytes: 64,
    };
    assert_eq!(static_limits.max_admissible_bytes(), 64);
    assert!(static_limits.can_ever_fit(NonZeroU64::new(64).unwrap()));
    assert!(!static_limits.can_ever_fit(NonZeroU64::new(65).unwrap()));

    // Host total minus reserve tighter than cgroup ceiling.
    let host_tight = StaticLimits {
        total_memory_bytes: 60,
        reserve_bytes: 10,
        ceiling_bytes: 128,
    };
    assert_eq!(host_tight.max_admissible_bytes(), 50);
    assert!(host_tight.can_ever_fit(NonZeroU64::new(50).unwrap()));
    assert!(!host_tight.can_ever_fit(NonZeroU64::new(51).unwrap()));

    for total in [0u64, 4, 8] {
        for reserve in [0u64, 2, 5] {
            for ceiling in [0u64, 3, 6] {
                let limits = StaticLimits {
                    total_memory_bytes: total,
                    reserve_bytes: reserve,
                    ceiling_bytes: ceiling,
                };
                for avail in [0u64, total.min(4), total] {
                    for free in [0u64, ceiling.min(3), ceiling] {
                        for reserved in [0u64, 2] {
                            let budget = Budget {
                                available_bytes: avail,
                                reserve_bytes: reserve,
                                cgroup_free_bytes: free,
                                shared_free_bytes: None,
                                reserved_bytes: reserved,
                            };
                            for req in (1..=8u64).filter_map(NonZeroU64::new) {
                                for slot_free in [false, true] {
                                    for queue_ok in [false, true] {
                                        for can_wait in [false, true] {
                                            check_wait_policy_state(
                                                limits, budget, req, slot_free, queue_ok, can_wait,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn queue_selection_prevents_starvation_and_deadlock() {
    let cap = MAX_QUEUE_BYPASSES;
    assert_eq!(cap, 1);

    // Busy slot admits nobody.
    let single_fit = [QueueCandidate {
        fits: true,
        bypasses: 0,
        is_zero_delta_nested: false,
    }];
    assert_eq!(
        select_queued_to_admit(&single_fit, false, cap),
        QueueAction::Wait
    );
    assert_eq!(
        select_queued_to_admit(&single_fit, true, cap),
        QueueAction::AdmitIndex(0)
    );

    // Before bypass cap: smaller second waiter can backfill past unfit head.
    let backfill = [
        QueueCandidate {
            fits: false,
            bypasses: 0,
            is_zero_delta_nested: false,
        },
        QueueCandidate {
            fits: true,
            bypasses: 0,
            is_zero_delta_nested: false,
        },
    ];
    assert_eq!(
        select_queued_to_admit(&backfill, true, cap),
        QueueAction::AdmitIndex(1)
    );
    assert!(arrival_can_bypass_queue(&[0, 0], false, cap));

    // At bypass cap: fairness barrier stops further bypassing so head cannot starve.
    let capped = [
        QueueCandidate {
            fits: false,
            bypasses: cap,
            is_zero_delta_nested: false,
        },
        QueueCandidate {
            fits: true,
            bypasses: 0,
            is_zero_delta_nested: false,
        },
    ];
    assert_eq!(
        select_queued_to_admit(&capped, true, cap),
        QueueAction::Wait
    );
    assert!(!arrival_can_bypass_queue(&[cap, 0], false, cap));
    assert!(!arrival_can_bypass_queue(&[0, cap], false, cap));

    // Zero-delta nested child of an active parent is allowed through to avoid deadlock.
    let nested = [
        QueueCandidate {
            fits: false,
            bypasses: cap,
            is_zero_delta_nested: false,
        },
        QueueCandidate {
            fits: true,
            bypasses: 0,
            is_zero_delta_nested: true,
        },
    ];
    assert_eq!(
        select_queued_to_admit(&nested, true, cap),
        QueueAction::AdmitIndex(1)
    );
    assert!(arrival_can_bypass_queue(&[cap, 0], true, cap));

    // Once the capped head fits, head goes first.
    let head_ready = [
        QueueCandidate {
            fits: true,
            bypasses: cap,
            is_zero_delta_nested: false,
        },
        QueueCandidate {
            fits: true,
            bypasses: 0,
            is_zero_delta_nested: false,
        },
    ];
    assert_eq!(
        select_queued_to_admit(&head_ready, true, cap),
        QueueAction::AdmitIndex(0)
    );

    // Strict FIFO when max_bypasses == 0.
    assert_eq!(
        select_queued_to_admit(&backfill, true, 0),
        QueueAction::Wait
    );
    assert!(!arrival_can_bypass_queue(&[0], false, 0));
}

#[test]
fn wait_duration_parser_checks_units_and_bounds() {
    assert_eq!(parse_duration_ms("0"), Ok(0));
    assert_eq!(parse_duration_ms("0s"), Ok(0));
    assert_eq!(parse_duration_ms("0ms"), Ok(0));
    assert_eq!(parse_duration_ms("500ms"), Ok(500));
    assert_eq!(parse_duration_ms("5s"), Ok(5_000));
    assert_eq!(parse_duration_ms("2m"), Ok(120_000));
    assert_eq!(parse_duration_ms("1m30s"), Ok(90_000));
    assert_eq!(parse_duration_ms("2s250ms"), Ok(2_250));
    assert_eq!(parse_duration_ms("24h"), Ok(MAX_WAIT_MS));

    for bad in [
        "",
        "5",
        "-5s",
        "5d",
        "5us",
        "s",
        "5s ",
        " 5s",
        "1m30",
        "24h1ms",
        "25h",
        "999999999999999999999s",
    ] {
        assert!(
            parse_duration_ms(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn wait_expiry_uses_boottime_deadline() {
    assert!(!is_deadline_reached(999, 1_000));
    assert!(is_deadline_reached(1_000, 1_000));
    assert!(is_deadline_reached(1_001, 1_000));
    // After an 8-hour suspend on a 5-minute wait, boottime exceeds the deadline immediately.
    let start_ns: u128 = 10_000_000_000;
    let deadline_ns = start_ns + 300_000_000_000;
    let after_suspend_ns = start_ns + 28_800_000_000_000;
    assert!(is_deadline_reached(after_suspend_ns, deadline_ns));
}

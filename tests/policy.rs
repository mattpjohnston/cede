use cede::{
    ActiveHold, AdmissionAction, Budget, DISK_FLOOR_BYTES, Decision, DiskSpace, DiskTarget,
    GroupMemory, HeadroomBound, HoldState, HostReadings, IO_HOLD_BPS, IO_RESUME_BPS, MAX_WAIT_MS,
    MEM_HOLD_BPS, MEM_RESUME_BPS, MemoryLimitKind, PauseReading, StaticBound, StaticLimits,
    WaitBlockReason, admission_reserve_bytes, competing_reserved_bytes, constant_time_eq,
    decide_with_hold, decide_with_wait, effective_cgroup_limits, host_reserve_bytes,
    is_deadline_reached, is_same_or_descendant, is_same_or_descendant_limit, is_valid_cgroup_path,
    is_valid_limit_path, next_pressure_hold, parse_duration_ms, preserves_all_limits,
    subtree_reserved_bytes, subtree_used_bytes, target_identity_matches,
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
                for (reserved, used) in [
                    (0, 0),
                    (1, 0),
                    (4, 0),
                    (4, 3),
                    (4, 4),
                    (4, 6),
                    (8, 0),
                    (u64::MAX, 0),
                    (u64::MAX, u64::MAX - 2),
                ] {
                    // What running jobs reserved and have not used yet. Use
                    // above the reservation must not create free memory.
                    let held = u128::from(reserved).saturating_sub(u128::from(used));
                    let budget = Budget {
                        available_bytes: available,
                        reserve_bytes: reserve,
                        vm_held_bytes: 0,
                        cgroup_free_bytes: free,
                        shared_free_bytes: None,
                        reserved_bytes: reserved,
                        reserved_used_bytes: used,
                    };
                    for request in values.clone().filter_map(NonZeroU64::new) {
                        for slot_free in [false, true] {
                            let fits = u128::from(request.get()) + held + u128::from(reserve)
                                <= u128::from(available)
                                && u128::from(request.get()) + held <= u128::from(free);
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
    for (avail, res, vm, req, want) in [
        (100, 15, 0, 85, Decision::Admit),
        (100, 15, 50, 35, Decision::Admit),
        (100, 15, 50, 36, Decision::InsufficientMemory),
        (100, 15, u64::MAX, 1, Decision::InsufficientMemory),
    ] {
        let b = Budget {
            available_bytes: avail,
            reserve_bytes: res,
            vm_held_bytes: vm,
            cgroup_free_bytes: 100,
            shared_free_bytes: None,
            reserved_bytes: 0,
            reserved_used_bytes: 0,
        };
        assert_eq!(b.decide(NonZeroU64::new(req).unwrap(), true), want);
    }

    // Scoped budget: competing reservations subtract from shared limits only,
    // never from the newly created scope's private limit.
    let scoped = Budget {
        available_bytes: 500,
        reserve_bytes: 50,
        vm_held_bytes: 0,
        cgroup_free_bytes: 47,
        shared_free_bytes: Some(100),
        reserved_bytes: 40,
        reserved_used_bytes: 0,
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
    let partly_used = Budget {
        reserved_used_bytes: 15,
        ..tight_shared
    };
    assert_eq!(partly_used.headroom(), 45);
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
    assert!(is_valid_limit_path("/"));
    assert!(is_same_or_descendant_limit("/pool/job.scope", "/"));
    assert!(!is_same_or_descendant_limit("/", "/"));
    assert!(preserves_all_limits("/pool/job.scope", &["/pool", "/"]));
    assert!(!preserves_all_limits(
        "/pool/job.scope",
        &["/pool/caller", "/"],
    ));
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
fn only_the_first_job_may_use_part_of_the_host_reserve() {
    let gib = 1024u64 * 1024 * 1024;
    for total in [0, 99, 16 * gib, 33_554_432_001, u64::MAX] {
        let full = host_reserve_bytes(total);
        assert_eq!(full, total / 100 * 15);
        assert_eq!(admission_reserve_bytes(full, 0), total / 100 * 5);
        for running in [1, 2, usize::MAX] {
            assert_eq!(admission_reserve_bytes(full, running), full);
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
    assert_eq!(static_limits.bound(), StaticBound::Cgroup);
    assert!(static_limits.can_ever_fit(NonZeroU64::new(64).unwrap()));
    assert!(!static_limits.can_ever_fit(NonZeroU64::new(65).unwrap()));

    // Host total minus reserve tighter than cgroup ceiling.
    let host_tight = StaticLimits {
        total_memory_bytes: 60,
        reserve_bytes: 10,
        ceiling_bytes: 128,
    };
    assert_eq!(host_tight.max_admissible_bytes(), 50);
    assert_eq!(host_tight.bound(), StaticBound::HostMemory);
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
                                vm_held_bytes: 0,
                                cgroup_free_bytes: free,
                                shared_free_bytes: None,
                                reserved_bytes: reserved,
                                reserved_used_bytes: 0,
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

fn reference_effective(
    groups: &[GroupMemory],
) -> Option<(
    u64,
    MemoryLimitKind,
    usize,
    u64,
    MemoryLimitKind,
    usize,
    u64,
)> {
    let mut ceiling: Option<(u64, u8, usize, MemoryLimitKind)> = None;
    let mut free: Option<(u64, u8, usize, MemoryLimitKind, u64)> = None;
    for (idx, g) in groups.iter().enumerate() {
        for (kind, rank, val) in [
            (MemoryLimitKind::MemoryMax, 0u8, g.max_bytes),
            (MemoryLimitKind::MemoryHigh, 1u8, g.high_bytes),
        ] {
            let Some(limit) = val else { continue };
            let c_key = (limit, rank, idx);
            if ceiling.is_none_or(|b| c_key < (b.0, b.1, b.2)) {
                ceiling = Some((limit, rank, idx, kind));
            }
            let used = g.current_bytes - g.reclaimable_bytes.min(g.current_bytes);
            let rem = u128::from(limit).saturating_sub(u128::from(used));
            let rem_u64 = u64::try_from(rem).unwrap();
            let f_key = (rem_u64, rank, idx);
            if free.is_none_or(|b| f_key < (b.0, b.1, b.2)) {
                free = Some((rem_u64, rank, idx, kind, limit));
            }
        }
    }
    let c = ceiling?;
    let f = free?;
    Some((c.0, c.3, c.2, f.0, f.3, f.2, f.4))
}

fn assert_exhaustive_two_level_cgroup_limits() {
    let opt_vals = [None, Some(0), Some(4), Some(8), Some(u64::MAX)];
    let currents = [
        (0, 0),
        (3, 0),
        (3, 2),
        (8, 0),
        (8, 5),
        (8, 8),
        (u64::MAX, 0),
    ];
    for l_max in opt_vals {
        for l_high in opt_vals {
            for (l_cur, l_cache) in currents {
                let leaf = GroupMemory {
                    max_bytes: l_max,
                    high_bytes: l_high,
                    current_bytes: l_cur,
                    reclaimable_bytes: l_cache,
                };
                for p_max in [None, Some(4), Some(8)] {
                    for p_high in [None, Some(3), Some(8)] {
                        for (p_cur, p_cache) in [(0, 0), (2, 0), (6, 0), (6, 4)] {
                            let parent = GroupMemory {
                                max_bytes: p_max,
                                high_bytes: p_high,
                                current_bytes: p_cur,
                                reclaimable_bytes: p_cache,
                            };
                            let groups = [leaf, parent];
                            let got = effective_cgroup_limits(&groups);
                            let expected = reference_effective(&groups);
                            assert_eq!(
                                got.map(|e| (
                                    e.ceiling_bytes,
                                    e.ceiling_kind,
                                    e.ceiling_index,
                                    e.free_bytes,
                                    e.free_kind,
                                    e.free_index,
                                    e.free_limit_bytes,
                                )),
                                expected,
                                "groups={groups:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn job_use_never_frees_memory_another_job_still_needs() {
    // A parent that reserved 50 and uses 45 has a child that reserved 20 and
    // uses nothing yet. The child's 20 must stay held back.
    assert_eq!(subtree_used_bytes(50, 20, 45, 0), 30);
    // Use above the reservation adds nothing.
    assert_eq!(subtree_used_bytes(50, 0, 80, 0), 50);
    // Children that reserved more than their parent leave it no share.
    assert_eq!(subtree_used_bytes(40, 50, 40, 5), 5);

    for node in 0..=6u64 {
        for child in 0..=6u64 {
            for own_used in 0..=8u64 {
                for child_used in 0..=8u64 {
                    let child_credit = subtree_used_bytes(child, 0, child_used, 0);
                    let reserved = subtree_reserved_bytes(node, u128::from(child));
                    let credit =
                        subtree_used_bytes(node, u128::from(child), own_used, child_credit);
                    let child_unused = u128::from(child.saturating_sub(child_used));
                    assert!(credit <= reserved);
                    assert!(
                        reserved - credit >= child_unused,
                        "node={node}, child={child}, own_used={own_used}, child_used={child_used}"
                    );
                    // Memory in use counts once when each job stays inside its share.
                    if own_used + child <= node && child_used <= child {
                        assert_eq!(credit, u128::from(own_used + child_used));
                    }
                }
            }
        }
    }
}

#[test]
fn cgroup_limits_count_memory_high_throttle_and_ancestors() {
    assert_eq!(effective_cgroup_limits(&[]), None);
    assert_eq!(
        effective_cgroup_limits(&[GroupMemory {
            max_bytes: None,
            high_bytes: None,
            current_bytes: 10,
            reclaimable_bytes: 0,
        }]),
        None
    );

    // Issue #23 incident: 5,412 MiB used, 8,192 MiB memory.high, 18,432 MiB memory.max.
    // A 4,096 MiB request fits below memory.max (13,020 MiB left) but not below
    // memory.high (2,780 MiB left).
    let mib = 1024u64 * 1024;
    let incident = effective_cgroup_limits(&[GroupMemory {
        max_bytes: Some(18_432 * mib),
        high_bytes: Some(8_192 * mib),
        current_bytes: 5_412 * mib,
        reclaimable_bytes: 0,
    }])
    .unwrap();
    assert_eq!(incident.ceiling_bytes, 8_192 * mib);
    assert_eq!(incident.ceiling_kind, MemoryLimitKind::MemoryHigh);
    assert_eq!(incident.free_bytes, 2_780 * mib);
    assert_eq!(incident.free_kind, MemoryLimitKind::MemoryHigh);
    assert_eq!(incident.free_limit_bytes, 8_192 * mib);
    let incident_budget = Budget {
        available_bytes: 32_768 * mib,
        reserve_bytes: 4_096 * mib,
        vm_held_bytes: 0,
        cgroup_free_bytes: incident.free_bytes,
        shared_free_bytes: None,
        reserved_bytes: 0,
        reserved_used_bytes: 0,
    };
    let req_4gib = NonZeroU64::new(4_096 * mib).unwrap();
    assert_eq!(
        incident_budget.decide(req_4gib, true),
        Decision::InsufficientMemory
    );
    assert_eq!(incident_budget.headroom_bound(), HeadroomBound::Cgroup);
    // Still feasible when idle (4,096 <= 8,192), so --wait queues instead of refusing upfront.
    let incident_static = StaticLimits {
        total_memory_bytes: 32_768 * mib,
        reserve_bytes: 4_096 * mib,
        ceiling_bytes: incident.ceiling_bytes,
    };
    assert_eq!(
        decide_with_wait(incident_budget, incident_static, req_4gib, true, true, true),
        AdmissionAction::Queue(WaitBlockReason::Memory)
    );
    // Request exceeding memory.high (9,000 > 8,192) refuses upfront even with --wait.
    let req_9gib = NonZeroU64::new(9_000 * mib).unwrap();
    assert_eq!(
        decide_with_wait(incident_budget, incident_static, req_9gib, true, true, true),
        AdmissionAction::Defer(WaitBlockReason::Memory)
    );

    // Tie-break: memory.max wins over memory.high at the same byte count even
    // when memory.high is on an inner group and memory.max is on a parent.
    let tie = effective_cgroup_limits(&[
        GroupMemory {
            max_bytes: None,
            high_bytes: Some(80),
            current_bytes: 10,
            reclaimable_bytes: 0,
        },
        GroupMemory {
            max_bytes: Some(80),
            high_bytes: None,
            current_bytes: 10,
            reclaimable_bytes: 0,
        },
    ])
    .unwrap();
    assert_eq!(tie.ceiling_bytes, 80);
    assert_eq!(tie.ceiling_kind, MemoryLimitKind::MemoryMax);
    assert_eq!(tie.ceiling_index, 1);
    assert_eq!(tie.free_bytes, 70);
    assert_eq!(tie.free_kind, MemoryLimitKind::MemoryMax);
    assert_eq!(tie.free_index, 1);

    // Scoped budget: competing reservations pull parent memory.high below leaf memory.max.
    let scoped = Budget {
        available_bytes: 500,
        reserve_bytes: 50,
        vm_held_bytes: 0,
        cgroup_free_bytes: 63,
        shared_free_bytes: Some(70),
        reserved_bytes: 20,
        reserved_used_bytes: 0,
    };
    assert_eq!(scoped.headroom(), 50);
    assert_eq!(scoped.headroom_bound(), HeadroomBound::SharedCgroup);
    let scoped_leaf = Budget {
        reserved_bytes: 0,
        ..scoped
    };
    assert_eq!(scoped_leaf.headroom(), 63);
    assert_eq!(scoped_leaf.headroom_bound(), HeadroomBound::Cgroup);
    let scoped_host = Budget {
        available_bytes: 100,
        reserve_bytes: 40,
        ..scoped
    };
    assert_eq!(scoped_host.headroom(), 40);
    assert_eq!(scoped_host.headroom_bound(), HeadroomBound::HostMemory);

    assert_exhaustive_two_level_cgroup_limits();
}

#[test]
fn hold_hysteresis_and_disk_floor_rules() {
    assert_eq!((MEM_HOLD_BPS, MEM_RESUME_BPS), (2_000, 1_000));
    assert_eq!((IO_HOLD_BPS, IO_RESUME_BPS), (6_000, 3_000));
    let mh = |w, v| next_pressure_hold(w, v, MEM_HOLD_BPS, MEM_RESUME_BPS);
    let ih = |w, v| next_pressure_hold(w, v, IO_HOLD_BPS, IO_RESUME_BPS);
    assert!(!mh(false, Some(2_000)) && mh(false, Some(2_001)));
    assert!(mh(true, Some(1_000)) && !mh(true, Some(999)));
    assert!(!mh(true, None));
    assert!(!ih(false, Some(4_500)) && !ih(false, Some(6_000)) && ih(false, Some(6_001)));
    assert!(ih(true, Some(3_000)) && !ih(true, Some(2_999)));

    let gib = 1024 * 1024 * 1024;
    let ds = |a, t| DiskSpace {
        available_bytes: a,
        total_bytes: t,
    };
    assert_eq!(
        ds(DISK_FLOOR_BYTES, 200 * gib).floor_bytes(),
        DISK_FLOOR_BYTES
    );
    assert!(!ds(DISK_FLOOR_BYTES, 200 * gib).below_floor());
    assert!(ds(DISK_FLOOR_BYTES - 1, 200 * gib).below_floor());
    assert_eq!(ds(2 * gib, 40 * gib).floor_bytes(), 2 * gib);
    assert!(!ds(2 * gib, 40 * gib).below_floor());
    assert!(ds(2 * gib - 1, 40 * gib).below_floor());
    assert!(!ds(0, 0).below_floor());

    let mut hs = HoldState::default();
    let ok = Some(ds(50 * gib, 100 * gib));
    let rd = |m| HostReadings {
        paused: PauseReading::NotPaused,
        mem_pressure_bps: m,
        io_pressure_bps: Some(0),
        state_disk: ok,
    };
    hs.update(rd(Some(2_500)));
    assert_eq!(hs.job_hold(None), Some(ActiveHold::MemoryPressure(2_500)));
    hs.update(rd(Some(1_500)));
    assert_eq!(hs.job_hold(None), Some(ActiveHold::MemoryPressure(1_500)));
    hs.update(rd(None));
    assert_eq!(hs.job_hold(None), None);
    let low_work = ds(gib, 100 * gib);
    assert_eq!(
        hs.job_hold(Some(low_work)),
        Some(ActiveHold::DiskSpace {
            target: DiskTarget::WorkingDir,
            disk: low_work,
        })
    );

    let bdg = Budget {
        available_bytes: 100,
        reserve_bytes: 0,
        vm_held_bytes: 0,
        cgroup_free_bytes: 100,
        shared_free_bytes: None,
        reserved_bytes: 0,
        reserved_used_bytes: 0,
    };
    let lim = StaticLimits {
        total_memory_bytes: 100,
        reserve_bytes: 0,
        ceiling_bytes: 100,
    };
    let h = ActiveHold::MemoryPressure(2_500);
    let dec = |r, slot, wait| {
        decide_with_hold(
            bdg,
            lim,
            NonZeroU64::new(r).unwrap(),
            slot,
            Some(h),
            true,
            wait,
        )
    };
    assert_eq!(
        dec(101, true, true),
        AdmissionAction::Defer(WaitBlockReason::Memory)
    );
    assert_eq!(
        dec(10, false, false),
        AdmissionAction::Defer(WaitBlockReason::Busy)
    );
    assert_eq!(
        dec(10, true, false),
        AdmissionAction::Defer(WaitBlockReason::Hold(h))
    );
    assert_eq!(
        dec(10, true, true),
        AdmissionAction::Queue(WaitBlockReason::Hold(h))
    );
}

#[test]
fn pause_hold_priority_and_unreadable() {
    let p = |ts| Some(ActiveHold::Paused { since_unix_ms: ts });
    let mut hs = HoldState::default();
    let mut r = HostReadings {
        paused: PauseReading::Paused(Some(42)),
        mem_pressure_bps: Some(2_500),
        ..HostReadings::default()
    };
    hs.update(r);
    assert_eq!(hs.job_hold(None), p(Some(42)));
    assert_eq!(hs.host_holds().into_iter().flatten().count(), 2);
    (r.paused, r.mem_pressure_bps) = (PauseReading::Paused(None), None);
    hs.update(r);
    assert_eq!(hs.job_hold(None), p(None));
    r.paused = PauseReading::NotPaused;
    hs.update(r);
    assert_eq!(hs.job_hold(None), None);
}

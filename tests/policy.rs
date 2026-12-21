use cede::{
    Budget, Decision, competing_reserved_bytes, constant_time_eq, is_same_or_descendant,
    is_valid_cgroup_path, preserves_all_limits, subtree_reserved_bytes, target_identity_matches,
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

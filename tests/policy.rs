use cede::{Budget, Decision, is_same_or_descendant, is_valid_cgroup_path, preserves_all_limits};
use std::num::NonZeroU64;

#[test]
fn admission_matches_the_capacity_contract() {
    // Exhaust small states and integer edges. The reference adds in u128
    // instead of subtracting in u64 so it cannot share an underflow bug.
    let values = (0..=12).chain([u64::MAX - 1, u64::MAX]);
    for available in values.clone() {
        for reserve in values.clone() {
            for free in values.clone() {
                let budget = Budget {
                    available_bytes: available,
                    reserve_bytes: reserve,
                    cgroup_free_bytes: free,
                };
                for request in values.clone().filter_map(NonZeroU64::new) {
                    for slot_free in [false, true] {
                        let fits = u128::from(request.get()) + u128::from(reserve)
                            <= u128::from(available)
                            && request.get() <= free;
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

use cede::{Budget, Decision};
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

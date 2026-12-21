//! Memory policy shared by the launcher and receipt reader. No host I/O.
#![no_std]

use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit,
    Busy,
    InsufficientMemory,
}

#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub cgroup_free_bytes: u64,
    pub shared_free_bytes: Option<u64>,
    pub reserved_bytes: u64,
}

impl Budget {
    #[must_use]
    pub fn headroom(self) -> u64 {
        let spare = self.available_bytes.saturating_sub(self.reserve_bytes);
        if let Some(shared_free) = self.shared_free_bytes {
            let shared_headroom = shared_free.min(spare).saturating_sub(self.reserved_bytes);
            self.cgroup_free_bytes.min(shared_headroom)
        } else {
            self.cgroup_free_bytes
                .min(spare)
                .saturating_sub(self.reserved_bytes)
        }
    }

    #[must_use]
    pub fn decide(self, request: NonZeroU64, slot_free: bool) -> Decision {
        if !slot_free {
            Decision::Busy
        } else if request.get() > self.headroom() {
            Decision::InsufficientMemory
        } else {
            Decision::Admit
        }
    }
}

#[must_use]
pub fn subtree_reserved_bytes(node_bytes: u64, children_sum: u128) -> u128 {
    u128::from(node_bytes).max(children_sum)
}

#[must_use]
pub fn competing_reserved_bytes(total_before: u128, request_bytes: u64, delta_bytes: u128) -> u64 {
    let covered = u128::from(request_bytes).saturating_sub(delta_bytes);
    let competing = total_before.saturating_sub(covered);
    u64::try_from(competing).unwrap_or(u64::MAX)
}

#[must_use]
pub fn is_valid_cgroup_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    !rest.is_empty()
        && !rest.as_bytes().contains(&0)
        && rest.split('/').all(|s| !matches!(s, "" | "." | ".."))
}

#[must_use]
pub fn is_same_or_descendant(child: &str, ancestor: &str) -> bool {
    if !is_valid_cgroup_path(child) || !is_valid_cgroup_path(ancestor) {
        return false;
    }
    child == ancestor
        || child
            .strip_prefix(ancestor)
            .is_some_and(|tail| tail.starts_with('/'))
}

#[must_use]
pub fn preserves_all_limits(target_cgroup: &str, caller_limits: &[&str]) -> bool {
    is_valid_cgroup_path(target_cgroup)
        && caller_limits
            .iter()
            .all(|limit| is_same_or_descendant(target_cgroup, limit))
}

#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[must_use]
pub fn target_identity_matches(
    live_pid: u32,
    live_start_ticks: u64,
    expected_pid: Option<u32>,
    expected_start_ticks: Option<u64>,
) -> bool {
    expected_pid.is_none_or(|pid| pid == live_pid)
        && expected_start_ticks.is_none_or(|ticks| ticks == live_start_ticks)
}

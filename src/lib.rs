//! Memory policy shared by the launcher and receipt reader. No host I/O.
#![no_std]

extern crate alloc;

pub mod scheduler;

use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit,
    Busy,
    InsufficientMemory,
}

/// Which limit constrained a memory ceiling or headroom calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryLimitKind {
    MemoryMax,
    MemoryHigh,
    HostMemory,
}

impl MemoryLimitKind {
    const fn tie_rank(self) -> u8 {
        match self {
            Self::MemoryMax => 0,
            Self::MemoryHigh => 1,
            Self::HostMemory => 2,
        }
    }
}

/// Numeric memory limits and current usage for one visible cgroup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupMemory {
    pub max_bytes: Option<u64>,
    pub high_bytes: Option<u64>,
    pub current_bytes: u64,
    /// Part of `current_bytes` that Linux can drop without losing data.
    pub reclaimable_bytes: u64,
}

impl GroupMemory {
    #[must_use]
    pub const fn used_bytes(self) -> u64 {
        self.current_bytes.saturating_sub(self.reclaimable_bytes)
    }
}

/// Tightest ceiling and remaining allowance across visible cgroups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveLimits {
    pub ceiling_bytes: u64,
    pub ceiling_kind: MemoryLimitKind,
    pub ceiling_index: usize,
    pub free_bytes: u64,
    pub free_kind: MemoryLimitKind,
    pub free_index: usize,
    pub free_limit_bytes: u64,
}

/// Which source constrained `Budget::headroom()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadroomBound {
    Cgroup,
    SharedCgroup,
    HostMemory,
}

fn is_tighter_limit(
    cand_bytes: u64,
    cand_kind: MemoryLimitKind,
    cand_index: usize,
    best_bytes: u64,
    best_kind: MemoryLimitKind,
    best_index: usize,
) -> bool {
    (cand_bytes, cand_kind.tie_rank(), cand_index) < (best_bytes, best_kind.tie_rank(), best_index)
}

#[must_use]
pub fn effective_cgroup_limits(groups: &[GroupMemory]) -> Option<EffectiveLimits> {
    let mut best: Option<EffectiveLimits> = None;
    for (idx, group) in groups.iter().enumerate() {
        let mut consider = |kind: MemoryLimitKind, limit: u64| {
            let free = limit.saturating_sub(group.used_bytes());
            match &mut best {
                None => {
                    best = Some(EffectiveLimits {
                        ceiling_bytes: limit,
                        ceiling_kind: kind,
                        ceiling_index: idx,
                        free_bytes: free,
                        free_kind: kind,
                        free_index: idx,
                        free_limit_bytes: limit,
                    });
                }
                Some(current) => {
                    if is_tighter_limit(
                        limit,
                        kind,
                        idx,
                        current.ceiling_bytes,
                        current.ceiling_kind,
                        current.ceiling_index,
                    ) {
                        current.ceiling_bytes = limit;
                        current.ceiling_kind = kind;
                        current.ceiling_index = idx;
                    }
                    if is_tighter_limit(
                        free,
                        kind,
                        idx,
                        current.free_bytes,
                        current.free_kind,
                        current.free_index,
                    ) {
                        current.free_bytes = free;
                        current.free_kind = kind;
                        current.free_index = idx;
                        current.free_limit_bytes = limit;
                    }
                }
            }
        };
        if let Some(max) = group.max_bytes {
            consider(MemoryLimitKind::MemoryMax, max);
        }
        if let Some(high) = group.high_bytes {
            consider(MemoryLimitKind::MemoryHigh, high);
        }
    }
    best
}

#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub cgroup_free_bytes: u64,
    pub shared_free_bytes: Option<u64>,
    pub reserved_bytes: u64,
    /// Part of `reserved_bytes` that running jobs already use. The free
    /// readings are lower by this amount, so it must not count again.
    pub reserved_used_bytes: u64,
}

impl Budget {
    /// Memory that running jobs reserved and may still ask for.
    #[must_use]
    pub const fn held_back(self) -> u64 {
        self.reserved_bytes.saturating_sub(self.reserved_used_bytes)
    }

    #[must_use]
    pub fn headroom(self) -> u64 {
        let spare = self.available_bytes.saturating_sub(self.reserve_bytes);
        if let Some(shared_free) = self.shared_free_bytes {
            let shared_headroom = shared_free.min(spare).saturating_sub(self.held_back());
            self.cgroup_free_bytes.min(shared_headroom)
        } else {
            self.cgroup_free_bytes
                .min(spare)
                .saturating_sub(self.held_back())
        }
    }

    #[must_use]
    pub fn headroom_bound(self) -> HeadroomBound {
        let spare = self.available_bytes.saturating_sub(self.reserve_bytes);
        if let Some(shared_free) = self.shared_free_bytes {
            let shared_budget = shared_free.min(spare).saturating_sub(self.held_back());
            if self.cgroup_free_bytes <= shared_budget {
                HeadroomBound::Cgroup
            } else if shared_free <= spare {
                HeadroomBound::SharedCgroup
            } else {
                HeadroomBound::HostMemory
            }
        } else if self.cgroup_free_bytes <= spare {
            HeadroomBound::Cgroup
        } else {
            HeadroomBound::HostMemory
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

/// Part of a subtree's reservation that its processes already use.
///
/// A job's own use counts only against the part its children did not reserve,
/// so a busy parent cannot free memory that a child still needs. Use above the
/// reservation adds nothing.
#[must_use]
pub fn subtree_used_bytes(
    node_bytes: u64,
    children_reserved: u128,
    own_used_bytes: u64,
    children_used: u128,
) -> u128 {
    u128::from(own_used_bytes)
        .min(u128::from(node_bytes).saturating_sub(children_reserved))
        .saturating_add(children_used)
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
pub fn is_valid_limit_path(path: &str) -> bool {
    path == "/" || is_valid_cgroup_path(path)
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
pub fn is_same_or_descendant_limit(child: &str, ancestor: &str) -> bool {
    if !is_valid_cgroup_path(child) {
        return false;
    }
    ancestor == "/" || is_same_or_descendant(child, ancestor)
}

#[must_use]
pub fn preserves_all_limits(target_cgroup: &str, caller_limits: &[&str]) -> bool {
    is_valid_cgroup_path(target_cgroup)
        && caller_limits
            .iter()
            .all(|limit| is_same_or_descendant_limit(target_cgroup, limit))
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

/// Maximum bounded wait duration accepted by the CLI and service (24 hours).
pub const MAX_WAIT_MS: u64 = 24 * 60 * 60 * 1_000;

/// Maximum number of later requests allowed to bypass an earlier waiting
/// request before a fairness barrier stops further bypassing.
pub const MAX_QUEUE_BYPASSES: u32 = 1;

/// Which source constrained `StaticLimits::max_admissible_bytes()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticBound {
    Cgroup,
    HostMemory,
}

/// Static idle capacity limits that cannot grow by waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticLimits {
    pub total_memory_bytes: u64,
    pub reserve_bytes: u64,
    pub ceiling_bytes: u64,
}

impl StaticLimits {
    #[must_use]
    pub fn max_admissible_bytes(self) -> u64 {
        self.total_memory_bytes
            .saturating_sub(self.reserve_bytes)
            .min(self.ceiling_bytes)
    }

    #[must_use]
    pub fn bound(self) -> StaticBound {
        let usable = self.total_memory_bytes.saturating_sub(self.reserve_bytes);
        if self.ceiling_bytes <= usable {
            StaticBound::Cgroup
        } else {
            StaticBound::HostMemory
        }
    }

    #[must_use]
    pub fn can_ever_fit(self, request: NonZeroU64) -> bool {
        request.get() <= self.max_admissible_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitBlockReason {
    Memory,
    Busy,
    Queue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionAction {
    Admit,
    Queue(WaitBlockReason),
    Defer(WaitBlockReason),
}

#[must_use]
pub fn decide_with_wait(
    budget: Budget,
    static_limits: StaticLimits,
    request: NonZeroU64,
    slot_free: bool,
    queue_allows_now: bool,
    can_wait: bool,
) -> AdmissionAction {
    if !can_wait && !slot_free {
        return AdmissionAction::Defer(WaitBlockReason::Busy);
    }
    if !static_limits.can_ever_fit(request) {
        return AdmissionAction::Defer(WaitBlockReason::Memory);
    }
    let base = budget.decide(request, slot_free);
    match (base, queue_allows_now) {
        (Decision::Admit, true) => AdmissionAction::Admit,
        (Decision::Admit, false) => {
            if can_wait {
                AdmissionAction::Queue(WaitBlockReason::Queue)
            } else {
                AdmissionAction::Defer(WaitBlockReason::Queue)
            }
        }
        (Decision::Busy, _) => {
            if can_wait {
                AdmissionAction::Queue(WaitBlockReason::Busy)
            } else {
                AdmissionAction::Defer(WaitBlockReason::Busy)
            }
        }
        (Decision::InsufficientMemory, _) => {
            if can_wait {
                AdmissionAction::Queue(WaitBlockReason::Memory)
            } else {
                AdmissionAction::Defer(WaitBlockReason::Memory)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueCandidate {
    pub fits: bool,
    pub bypasses: u32,
    pub is_zero_delta_nested: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueAction {
    AdmitIndex(usize),
    Wait,
}

/// Pick the next queued request in arrival order with bounded backfilling.
///
/// An entry at index `idx` can start only if the slot is free, the entry fits
/// current headroom, and either it is a zero-delta nested child of an active
/// workload or every earlier waiting entry has fewer than `max_bypasses`
/// bypasses.
#[must_use]
pub fn select_queued_to_admit(
    candidates: &[QueueCandidate],
    slot_free: bool,
    max_bypasses: u32,
) -> QueueAction {
    if slot_free {
        let mut bypass_blocked = false;
        for (idx, candidate) in candidates.iter().enumerate() {
            if candidate.fits && (!bypass_blocked || candidate.is_zero_delta_nested) {
                return QueueAction::AdmitIndex(idx);
            }
            if candidate.bypasses >= max_bypasses {
                bypass_blocked = true;
            }
        }
    }
    QueueAction::Wait
}

/// Decide whether a newly arriving request may bypass currently queued waiters.
#[must_use]
pub fn arrival_can_bypass_queue(
    queued_bypasses: &[u32],
    is_zero_delta_nested: bool,
    max_bypasses: u32,
) -> bool {
    is_zero_delta_nested
        || queued_bypasses
            .iter()
            .all(|&bypasses| bypasses < max_bypasses)
}

/// Parse a bounded wait duration into milliseconds.
///
/// Accepts `0` or one or more `<digits><unit>` segments using `ms`, `s`, `m`
/// or `h` (for example `500ms`, `5s`, `1m30s`, `2h`), up to 24 hours.
///
/// # Errors
///
/// Returns a static error string when the input is empty, lacks a valid unit,
/// contains invalid characters, overflows, or exceeds 24 hours.
pub fn parse_duration_ms(input: &str) -> Result<u64, &'static str> {
    if input.is_empty() {
        return Err("Wait duration cannot be empty.");
    }
    if input == "0" {
        return Ok(0);
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut total_ms = 0u64;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err("Wait duration must use digits followed by ms, s, m or h, or 0.");
        }
        let Ok(value) = input[num_start..i].parse::<u64>() else {
            return Err("Wait duration exceeds the supported range.");
        };
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == unit_start {
            return Err("Include a unit such as ms, s, m or h, or use 0 for no wait.");
        }
        let mult: u64 = match &input[unit_start..i] {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60 * 1_000,
            "h" => 60 * 60 * 1_000,
            _ => return Err("Cede does not recognise this wait unit. Use ms, s, m or h."),
        };
        let segment = value
            .checked_mul(mult)
            .ok_or("Wait duration exceeds the supported range.")?;
        total_ms = total_ms
            .checked_add(segment)
            .ok_or("Wait duration exceeds the supported range.")?;
    }
    if total_ms > MAX_WAIT_MS {
        return Err("Wait duration cannot exceed 24h.");
    }
    Ok(total_ms)
}

/// Decide whether a suspend-aware boottime deadline has been reached.
#[must_use]
pub fn is_deadline_reached(now_boottime_ns: u128, deadline_boottime_ns: u128) -> bool {
    now_boottime_ns >= deadline_boottime_ns
}

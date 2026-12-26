//! Atomic in-service memory reservations, bounded wait queue with fair
//! admission, arbitrary-depth nested accounting and pidfd-backed cancellation.
use super::{
    MemorySample,
    caller::Caller,
    cgroup::{JobCgroup, TEARDOWN_GRACE},
    hostname, read_cgroup_limits, read_limits_for_cgroup_path, save_with_on_persisted,
    try_acquire_shared_slot,
    usage::job_bytes,
};
use crate::{
    receipt::{
        BindingLimit, Boundary, GroupLimit, Memory, Outcome, Reason, Receipt, Reserved, WaitReason,
        WaitRecord, WaitResolution, now_unix_ms,
    },
    view::{ActionPermission, CancelReport, QueueWaitView, WorkloadState, WorkloadView},
};
use anyhow::{Context, Result, ensure};
use cede::{
    AdmissionAction, Decision, MAX_QUEUE_BYPASSES, QueueAction, QueueCandidate, WaitBlockReason,
    arrival_can_bypass_queue, competing_reserved_bytes, decide_with_wait, is_deadline_reached,
    is_same_or_descendant, select_queued_to_admit, subtree_reserved_bytes, subtree_used_bytes,
    target_identity_matches,
};
use rustix::{
    event::{EventfdFlags, eventfd},
    process::{Pid, PidfdFlags, Signal, getuid, pidfd_open, pidfd_send_signal},
    time::{ClockId, clock_gettime},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    num::NonZeroU64,
    os::fd::OwnedFd,
    path::Path,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

const QUEUE_POLL_INTERVAL: Duration = Duration::from_millis(50);
// Measuring what running jobs use can take tens of milliseconds, so waiting
// requests share one measurement for this long.
const USAGE_INTERVAL: Duration = Duration::from_millis(500);

/// Bytes each running job uses, by reservation ID. A missing job is unknown and
/// counts as using nothing, which holds back its full reservation.
type JobUsage = HashMap<Uuid, u64>;

fn boottime_now() -> Duration {
    let ts = clock_gettime(ClockId::Boottime);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct InspectReply {
    pub view: WorkloadView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Receipt>,
}

pub struct QueueAnnouncement {
    pub id: Uuid,
    pub reason: WaitReason,
    pub deadline_unix_ms: u64,
    pub binding_limit: Option<BindingLimit>,
}

impl QueueAnnouncement {
    pub fn format_queued_line(&self) -> String {
        if self.reason == WaitReason::Memory
            && let Some(binding) = &self.binding_limit
        {
            format!(
                "cede: queued until Unix time {} ms waiting for {}. The binding limit is {}.",
                self.deadline_unix_ms,
                self.reason.phrase(),
                binding.phrase()
            )
        } else {
            format!(
                "cede: queued until Unix time {} ms waiting for {}.",
                self.deadline_unix_ms,
                self.reason.phrase()
            )
        }
    }
}

pub struct FinalizingGuard<'a> {
    table: &'a Reservations,
    id: Uuid,
}

impl Drop for FinalizingGuard<'_> {
    fn drop(&mut self) {
        self.table.finish_finalizing_queued(self.id);
    }
}

pub enum AdmitOutcome<'a> {
    Admitted {
        memory: Memory,
        cgroup: String,
        sampled_at_unix_ms: u64,
        slot_file: File,
        guard: ReservationGuard<'a>,
        wait: Option<WaitRecord>,
    },
    DeferredImmediate {
        memory: Memory,
        cgroup: String,
        reason: WaitBlockReason,
    },
    /// Scoped request exceeded its own `--limit-mib` while parent had room:
    /// verify and abort the scope without encoding command arguments or
    /// reserving capacity so a consistent `created_scope` refusal is saved.
    RefusedScopedExceedsLimit,
    WaitExpired {
        receipt: Receipt,
        finalizing: FinalizingGuard<'a>,
    },
    WaitDeferred {
        receipt: Receipt,
        finalizing: FinalizingGuard<'a>,
    },
    WaitCancelled {
        receipt: Receipt,
        save_error: Option<String>,
    },
}

pub struct Reservations {
    inner: Mutex<ReservationState>,
    changed: Condvar,
}

#[derive(Default)]
struct ReservationState {
    nodes: Vec<ReservationNode>,
    // When a waiting request last measured running jobs and checked the queue.
    // Cleared when a job or a waiting request leaves so the next check does not
    // wait.
    queue_checked_at: Option<Duration>,
    // The latest measurement. Refresh it before using it.
    usage: JobUsage,
    queue: Vec<QueuedEntry>,
    queue_results: HashMap<Uuid, QueueResolution>,
    // Terminal receipts for removed queued entries kept visible until durable
    // save completes so status, inspect and explain never lose an announced ID.
    finalizing_queued: HashMap<Uuid, Receipt>,
    // Shared foreground.lock handles retained for workloads whose exit status
    // could not be confirmed so direct launches cannot bypass them.
    kept_locks: Vec<File>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeLifecycle {
    Starting,
    Running,
    Finalizing,
    Uncollected,
}

struct ReservationNode {
    id: Uuid,
    parent_id: Option<Uuid>,
    bytes: NonZeroU64,
    // (pid, starttime ticks from /proc/<pid>/stat field 22) prevents PID reuse
    // from granting an unrelated process credit or misdirecting cancellation.
    child: Option<(u32, u64)>,
    pidfd: Option<Arc<OwnedFd>>,
    cgroup: Option<Arc<JobCgroup>>,
    stop_fd: Option<Arc<OwnedFd>>,
    boundary: Option<Boundary>,
    enforced_limits: Vec<GroupLimit>,
    sampled_at_unix_ms: u64,
    memory: Option<Memory>,
    wait: Option<WaitRecord>,
    lifecycle: NodeLifecycle,
    // Set when cancellation or post-exit teardown begins; derives cancel_pending.
    grace_deadline: Option<Instant>,
}

struct QueuedEntry {
    id: Uuid,
    parent_id: Option<Uuid>,
    bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    queued_at_unix_ms: u64,
    deadline_unix_ms: u64,
    wait_ms: u64,
    deadline_boot: Duration,
    bypasses: u32,
    reason: WaitReason,
    last_sampled_at_unix_ms: u64,
    last_memory: Memory,
    last_boundary: Boundary,
}

enum QueueResolution {
    Admitted {
        memory: Memory,
        cgroup: String,
        sampled_at_unix_ms: u64,
        slot_file: File,
        wait: WaitRecord,
    },
    Cancelling,
    Cancelled {
        receipt: Receipt,
        save_error: Option<String>,
    },
    Expired(Receipt),
    Deferred(Receipt),
    Aborted {
        receipt: Receipt,
        message: String,
    },
}

pub struct ReservationGuard<'a> {
    table: &'a Reservations,
    id: Uuid,
    armed: bool,
}

impl ReservationGuard<'_> {
    pub fn mark_exited(&self) {
        self.table.mark_exited(self.id);
    }

    pub fn release(mut self) {
        if self.armed {
            self.armed = false;
            self.table.release(self.id);
        }
    }

    pub fn keep_reserved(mut self, slot: File) {
        if self.armed {
            self.armed = false;
            self.table.keep_reserved(self.id, slot);
        }
    }
}

impl Drop for ReservationGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.table.release(self.id);
        }
    }
}

struct QueueCleanupGuard<'a> {
    table: &'a Reservations,
    id: Uuid,
    armed: bool,
}

impl QueueCleanupGuard<'_> {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for QueueCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.table.cleanup_queued(self.id);
        }
    }
}

struct CancelSaveGuard<'a> {
    table: &'a Reservations,
    id: Uuid,
    fallback: Option<Receipt>,
}

impl CancelSaveGuard<'_> {
    fn complete(mut self, receipt: Receipt, save_error: Option<String>) {
        self.fallback = None;
        if let Ok(mut state) = self.table.inner.lock() {
            state.queue_results.insert(
                self.id,
                QueueResolution::Cancelled {
                    receipt,
                    save_error,
                },
            );
            self.table.changed.notify_all();
        }
    }
}

impl Drop for CancelSaveGuard<'_> {
    fn drop(&mut self) {
        if let Some(receipt) = self.fallback.take()
            && let Ok(mut state) = self.table.inner.lock()
        {
            state.queue_results.insert(
                self.id,
                QueueResolution::Cancelled {
                    receipt,
                    save_error: Some(
                        "Cede did not finish saving the cancellation receipt.".to_owned(),
                    ),
                },
            );
            self.table.changed.notify_all();
        }
    }
}

impl ReservationState {
    fn subtree_bytes(&self, node_id: Uuid) -> Result<u128> {
        let node = self
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .context("Missing reservation node.")?;
        let mut children_sum = 0u128;
        for child in self.nodes.iter().filter(|n| n.parent_id == Some(node_id)) {
            let child_eff = self.subtree_bytes(child.id)?;
            children_sum = children_sum.saturating_add(child_eff);
        }
        Ok(subtree_reserved_bytes(node.bytes.get(), children_sum))
    }

    fn total_reserved(&self) -> Result<u128> {
        let mut total = 0u128;
        for root in self.nodes.iter().filter(|n| n.parent_id.is_none()) {
            let eff = self.subtree_bytes(root.id)?;
            total = total.saturating_add(eff);
        }
        Ok(total)
    }

    /// Measure running jobs. Call this before reading free memory, so that
    /// memory a job takes in between is held back rather than counted as used.
    fn refresh_usage(&mut self) {
        self.usage = self.measure_usage();
    }

    fn measure_usage(&self) -> JobUsage {
        let running: Vec<(Uuid, (u32, u64))> = self
            .nodes
            .iter()
            .filter_map(|n| n.child.map(|child| (n.id, child)))
            .collect();
        if running.is_empty() {
            return JobUsage::new();
        }
        // Memory inside the service's innermost limit also counts against every
        // limit above it. Memory elsewhere may not, so it earns no credit.
        let Some(limit) = read_cgroup_limits()
            .ok()
            .and_then(|(_, limits)| limits.into_iter().next())
        else {
            return JobUsage::new();
        };
        let mut seen = HashSet::new();
        running
            .into_iter()
            .filter(|&(_, child)| process_identity(child.0) == Some(child))
            .map(|(id, (pid, _))| (id, job_bytes(pid, &limit.path, &mut seen)))
            .collect()
    }

    fn subtree_used(&self, node_id: Uuid) -> Result<u128> {
        let node = self
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .context("Missing reservation node.")?;
        let mut children_reserved = 0u128;
        let mut children_used = 0u128;
        for child in self.nodes.iter().filter(|n| n.parent_id == Some(node_id)) {
            children_reserved = children_reserved.saturating_add(self.subtree_bytes(child.id)?);
            children_used = children_used.saturating_add(self.subtree_used(child.id)?);
        }
        Ok(subtree_used_bytes(
            node.bytes.get(),
            children_reserved,
            self.usage.get(&node_id).copied().unwrap_or(0),
            children_used,
        ))
    }

    fn total_used(&self) -> Result<u64> {
        let mut total = 0u128;
        for root in self.nodes.iter().filter(|n| n.parent_id.is_none()) {
            total = total.saturating_add(self.subtree_used(root.id)?);
        }
        Ok(u64::try_from(total).unwrap_or(u64::MAX))
    }

    fn compute_competing(
        &mut self,
        id: Uuid,
        parent_id: Option<Uuid>,
        requested_bytes: NonZeroU64,
    ) -> Result<(Reserved, u128)> {
        let total_before = self.total_reserved()?;
        self.nodes.push(ReservationNode {
            id,
            parent_id,
            bytes: requested_bytes,
            child: None,
            pidfd: None,
            cgroup: None,
            stop_fd: None,
            boundary: None,
            enforced_limits: Vec::new(),
            sampled_at_unix_ms: 0,
            memory: None,
            wait: None,
            lifecycle: NodeLifecycle::Starting,
            grace_deadline: None,
        });
        let total_after = self.total_reserved();
        // The new request is in the tree, so what a parent uses never counts
        // against the share this request needs.
        let used = self.total_used();
        self.nodes.pop();
        let total_after = total_after?;
        let delta = total_after.saturating_sub(total_before);
        let competing = competing_reserved_bytes(total_before, requested_bytes.get(), delta);
        let reserved = Reserved {
            bytes: competing,
            used_bytes: used?.min(competing),
        };
        Ok((reserved, delta))
    }

    fn find_immediate_parent(
        &self,
        caller_cgroup: Option<&str>,
        ancestors: &[(u32, u64)],
    ) -> Option<Uuid> {
        // Match by job cgroup first so setsid or double-forked processes inside
        // a job still attach to that job.
        if let Some(cg) = caller_cgroup
            && let Some(node) = self.nodes.iter().find(|n| {
                n.cgroup
                    .as_ref()
                    .is_some_and(|job_cg| is_same_or_descendant(cg, job_cg.path()))
            })
        {
            return Some(node.id);
        }
        // Walk from the peer outward so multi-level nesting attaches to the
        // closest active ancestor rather than flattening to the root.
        for &(pid, starttime) in ancestors {
            if let Some(node) = self
                .nodes
                .iter()
                .find(|n| n.child == Some((pid, starttime)))
            {
                return Some(node.id);
            }
        }
        None
    }

    fn ensure_parent_active(&self, mut parent_id: Option<Uuid>) -> Result<()> {
        let mut hops = 0usize;
        while let Some(id) = parent_id {
            ensure!(
                hops <= self.nodes.len(),
                "The parent workload is stopping. Nothing started."
            );
            hops += 1;
            let Some(node) = self.nodes.iter().find(|n| n.id == id) else {
                anyhow::bail!("The parent workload is no longer active. Nothing started.");
            };
            ensure!(
                node.grace_deadline.is_none()
                    && matches!(
                        node.lifecycle,
                        NodeLifecycle::Starting | NodeLifecycle::Running
                    ),
                "The parent workload is stopping. Nothing started."
            );
            parent_id = node.parent_id;
        }
        Ok(())
    }

    fn collect_subtree_node_ids(&self, root_id: Uuid) -> HashSet<Uuid> {
        let mut ids = HashSet::new();
        ids.insert(root_id);
        loop {
            let before = ids.len();
            for node in &self.nodes {
                if node.parent_id.is_some_and(|p| ids.contains(&p)) {
                    ids.insert(node.id);
                }
            }
            if ids.len() == before {
                break;
            }
        }
        ids
    }

    fn set_boundary(
        &mut self,
        id: Uuid,
        boundary: Boundary,
        memory: Memory,
        sampled_at_unix_ms: u64,
    ) {
        if let Some(node) = self.nodes.iter_mut().find(|n| n.id == id) {
            node.enforced_limits.clone_from(&memory.limits);
            node.memory = Some(memory);
            node.sampled_at_unix_ms = sampled_at_unix_ms;
            node.boundary = Some(boundary);
        }
    }

    fn mark_uncollected(&mut self, id: Uuid) {
        if let Some(node) = self.nodes.iter_mut().find(|n| n.id == id) {
            node.child = None;
            node.pidfd = None;
            node.grace_deadline = None;
            node.lifecycle = NodeLifecycle::Uncollected;
        }
    }

    fn mark_exited(&mut self, id: Uuid) {
        if let Some(node) = self.nodes.iter_mut().find(|n| n.id == id) {
            node.child = None;
            node.pidfd = None;
            node.grace_deadline = None;
            node.lifecycle = NodeLifecycle::Finalizing;
        }
    }

    fn release(&mut self, id: Uuid) {
        let Some(pos) = self.nodes.iter().position(|n| n.id == id) else {
            return;
        };
        let removed = self.nodes.remove(pos);
        self.queue_checked_at = None;
        // Reparent any still-active or queued descendants to the removed node's
        // parent so their parent-child hierarchy stays intact.
        for node in &mut self.nodes {
            if node.parent_id == Some(removed.id) {
                node.parent_id = removed.parent_id;
            }
        }
        for entry in &mut self.queue {
            if entry.parent_id == Some(removed.id) {
                entry.parent_id = removed.parent_id;
            }
        }
    }

    fn live_limits(
        boundary: Option<&Boundary>,
        fallback: &[GroupLimit],
    ) -> (Vec<GroupLimit>, bool) {
        if let Some(limits) = boundary.and_then(|b| read_limits_for_cgroup_path(&b.cgroup).ok()) {
            (limits, true)
        } else {
            (fallback.to_vec(), false)
        }
    }

    fn node_view(node: &ReservationNode, host: &str, actor: u32, now_ms: u64) -> WorkloadView {
        if matches!(
            node.lifecycle,
            NodeLifecycle::Finalizing | NodeLifecycle::Uncollected
        ) {
            return WorkloadView {
                id: node.id,
                host: host.to_owned(),
                actor,
                observed_at_unix_ms: now_ms,
                stale: true,
                state: WorkloadState::Unknown,
                permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
                requested_bytes: node.bytes,
                enforced_limits: node.enforced_limits.clone(),
                binding_limit: node.memory.as_ref().and_then(|m| m.binding_limit.clone()),
                static_limit: node.memory.as_ref().and_then(|m| m.static_limit.clone()),
                boundary: node.boundary.clone(),
                pid: None,
                start_time_ticks: None,
                queue: None,
                wait: node.wait.clone(),
                outcome: None,
            };
        }
        let state = if node.grace_deadline.is_some() {
            WorkloadState::CancelPending
        } else if node.lifecycle == NodeLifecycle::Running {
            WorkloadState::Running
        } else {
            WorkloadState::Starting
        };
        let mut permissions = vec![ActionPermission::Inspect, ActionPermission::Explain];
        if node.child.is_some() && node.pidfd.is_some() {
            permissions.push(ActionPermission::Cancel);
        }
        let (enforced_limits, limits_live) =
            Self::live_limits(node.boundary.as_ref(), &node.enforced_limits);
        WorkloadView {
            id: node.id,
            host: host.to_owned(),
            actor,
            observed_at_unix_ms: now_ms,
            stale: !limits_live,
            state,
            permissions,
            requested_bytes: node.bytes,
            enforced_limits,
            binding_limit: node.memory.as_ref().and_then(|m| m.binding_limit.clone()),
            static_limit: node.memory.as_ref().and_then(|m| m.static_limit.clone()),
            boundary: node.boundary.clone(),
            pid: node.child.map(|(p, _)| p),
            start_time_ticks: node.child.map(|(_, s)| s),
            queue: None,
            wait: node.wait.clone(),
            outcome: None,
        }
    }

    fn node_snapshot(node: &ReservationNode, host: &str, actor: u32) -> Option<Receipt> {
        let memory = node.memory.clone()?;
        let boundary = node.boundary.clone()?;
        Some(Receipt {
            schema: 3,
            id: node.id,
            host: host.to_owned(),
            uid: actor,
            sampled_at_unix_ms: node.sampled_at_unix_ms,
            recorded_at_unix_ms: node.sampled_at_unix_ms,
            requested_bytes: node.bytes,
            memory,
            recheck_memory: None,
            boundary: Some(boundary),
            wait: node.wait.clone(),
            outcome: Outcome::Uncollected,
        })
    }

    fn queued_view(
        entry: &QueuedEntry,
        queue_position: usize,
        host: &str,
        actor: u32,
        now_ms: u64,
    ) -> WorkloadView {
        let (enforced_limits, limits_live) =
            Self::live_limits(Some(&entry.last_boundary), &entry.last_memory.limits);
        WorkloadView {
            id: entry.id,
            host: host.to_owned(),
            actor,
            observed_at_unix_ms: now_ms,
            stale: !limits_live,
            state: WorkloadState::Queued,
            permissions: vec![
                ActionPermission::Inspect,
                ActionPermission::Explain,
                ActionPermission::Cancel,
            ],
            requested_bytes: entry.bytes,
            enforced_limits,
            binding_limit: entry.last_memory.binding_limit.clone(),
            static_limit: entry.last_memory.static_limit.clone(),
            boundary: Some(entry.last_boundary.clone()),
            pid: None,
            start_time_ticks: None,
            queue: Some(QueueWaitView {
                reason: entry.reason,
                queued_at_unix_ms: entry.queued_at_unix_ms,
                deadline_unix_ms: entry.deadline_unix_ms,
                wait_ms: entry.wait_ms,
                queue_position,
                sampled_at_unix_ms: entry.last_sampled_at_unix_ms,
                headroom_bytes: entry.last_memory.headroom_bytes,
                reserved_bytes: entry.last_memory.reserved_bytes,
                reserved_used_bytes: entry.last_memory.reserved_used_bytes,
                binding_limit: entry.last_memory.binding_limit.clone(),
            }),
            wait: None,
            outcome: Some(Outcome::Queued {
                reason: entry.reason,
            }),
        }
    }

    fn queued_snapshot(entry: &QueuedEntry, host: &str, actor: u32) -> Receipt {
        Receipt {
            schema: 3,
            id: entry.id,
            host: host.to_owned(),
            uid: actor,
            sampled_at_unix_ms: entry.last_sampled_at_unix_ms,
            recorded_at_unix_ms: entry.queued_at_unix_ms,
            requested_bytes: entry.bytes,
            memory: entry.last_memory.clone(),
            recheck_memory: None,
            boundary: Some(entry.last_boundary.clone()),
            wait: None,
            outcome: Outcome::Queued {
                reason: entry.reason,
            },
        }
    }

    fn finalizing_view(receipt: &Receipt, host: &str, actor: u32, now_ms: u64) -> WorkloadView {
        WorkloadView {
            id: receipt.id,
            host: host.to_owned(),
            actor,
            observed_at_unix_ms: now_ms,
            stale: true,
            state: WorkloadState::from_outcome(&receipt.outcome),
            permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
            requested_bytes: receipt.requested_bytes,
            enforced_limits: receipt.memory.limits.clone(),
            binding_limit: receipt.memory.binding_limit.clone(),
            static_limit: receipt.memory.static_limit.clone(),
            boundary: receipt.boundary.clone(),
            pid: None,
            start_time_ticks: None,
            queue: None,
            wait: receipt.wait.clone(),
            outcome: Some(receipt.outcome.clone()),
        }
    }

    fn expire_entry_at(
        &mut self,
        idx: usize,
        sampled: &MemorySample,
        leaf_limited: bool,
        slot_free: bool,
        bypass_blocked: bool,
        now_ms: u64,
    ) -> Result<()> {
        let (entry_id, parent_id, entry_bytes, entry_limit) = {
            let entry = &self.queue[idx];
            (entry.id, entry.parent_id, entry.bytes, entry.limit_bytes)
        };
        // Complete all fallible checks before removing the entry so an error
        // while another handler checks the queue can never orphan a waiter.
        let (competing, delta) = self.compute_competing(entry_id, parent_id, entry_bytes)?;
        let host = hostname()?;
        let entry_boundary = Boundary::inherited_with_requested_limit(
            sampled.cgroup.clone(),
            leaf_limited,
            entry_limit,
        );
        let mut mem = sampled.memory.clone();
        mem.apply_reservation(competing, Some(&entry_boundary));
        let fits = mem.budget(None).decide(entry_bytes, true) == Decision::Admit;
        let is_zero_delta_nested = parent_id.is_some() && delta == 0;
        let blocked_by_queue = bypass_blocked && !is_zero_delta_nested;
        let entry = self.queue.remove(idx);
        let final_reason = if !slot_free {
            WaitReason::Busy
        } else if !fits {
            WaitReason::Memory
        } else if blocked_by_queue {
            WaitReason::Queue
        } else {
            entry.reason
        };
        let outcome_reason = if !slot_free {
            Reason::Busy
        } else if !fits {
            Reason::Memory
        } else if blocked_by_queue {
            Reason::Queue
        } else {
            Reason::Timeout
        };
        let wait = WaitRecord {
            queued_at_unix_ms: entry.queued_at_unix_ms,
            deadline_unix_ms: entry.deadline_unix_ms,
            wait_ms: entry.wait_ms,
            ended_at_unix_ms: now_ms.max(entry.deadline_unix_ms),
            reason: final_reason,
            resolution: WaitResolution::Expired,
        };
        let receipt = Receipt {
            schema: 3,
            id: entry.id,
            uid: getuid().as_raw(),
            host,
            sampled_at_unix_ms: now_ms,
            recorded_at_unix_ms: now_ms,
            requested_bytes: entry.bytes,
            memory: mem,
            recheck_memory: None,
            boundary: Some(entry_boundary),
            wait: Some(wait),
            outcome: Outcome::Deferred {
                reason: outcome_reason,
            },
        };
        self.finalizing_queued.insert(entry.id, receipt.clone());
        self.queue_results
            .insert(entry.id, QueueResolution::Expired(receipt));
        Ok(())
    }

    fn expire_deadlines(
        &mut self,
        sampled: &MemorySample,
        leaf_limited: bool,
        slot_free: bool,
        now_boot: Duration,
        now_ms: u64,
    ) -> Result<bool> {
        let expired_indices: Vec<usize> = self
            .queue
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                is_deadline_reached(now_boot.as_nanos(), entry.deadline_boot.as_nanos())
                    .then_some(idx)
            })
            .collect();
        if expired_indices.is_empty() {
            return Ok(false);
        }
        let blocked_flags: Vec<bool> = self
            .queue
            .iter()
            .enumerate()
            .map(|(idx, entry)| {
                self.queue[..idx].iter().any(|prev| {
                    prev.bypasses >= MAX_QUEUE_BYPASSES
                        && (!is_deadline_reached(
                            now_boot.as_nanos(),
                            prev.deadline_boot.as_nanos(),
                        ) || prev.deadline_boot > entry.deadline_boot)
                })
            })
            .collect();
        for &idx in expired_indices.iter().rev() {
            self.expire_entry_at(
                idx,
                sampled,
                leaf_limited,
                slot_free,
                blocked_flags[idx],
                now_ms,
            )?;
        }
        Ok(true)
    }

    fn update_wait_reasons(&mut self, slot_free: bool, computed: &[(Memory, bool, bool)]) {
        let mut bypass_blocked = false;
        for (entry, (_, fits, is_zero_delta_nested)) in self.queue.iter_mut().zip(computed.iter()) {
            entry.reason = if !slot_free {
                WaitReason::Busy
            } else if !*fits {
                WaitReason::Memory
            } else if bypass_blocked && !*is_zero_delta_nested {
                WaitReason::Queue
            } else {
                WaitReason::Memory
            };
            if entry.bypasses >= MAX_QUEUE_BYPASSES {
                bypass_blocked = true;
            }
        }
    }

    fn admit_entry_at(
        &mut self,
        idx: usize,
        mem: Memory,
        cgroup: String,
        leaf_limited: bool,
        slot_file: File,
        now_ms: u64,
    ) {
        let entry = self.queue.remove(idx);
        let boundary = Boundary::inherited_with_requested_limit(
            cgroup.clone(),
            leaf_limited,
            entry.limit_bytes,
        );
        let wait = WaitRecord {
            queued_at_unix_ms: entry.queued_at_unix_ms,
            deadline_unix_ms: entry.deadline_unix_ms,
            wait_ms: entry.wait_ms,
            ended_at_unix_ms: now_ms.max(entry.queued_at_unix_ms),
            reason: entry.reason,
            resolution: WaitResolution::Admitted,
        };
        self.nodes.push(ReservationNode {
            id: entry.id,
            parent_id: entry.parent_id,
            bytes: entry.bytes,
            child: None,
            pidfd: None,
            cgroup: None,
            stop_fd: None,
            boundary: Some(boundary),
            enforced_limits: mem.limits.clone(),
            sampled_at_unix_ms: now_ms,
            memory: Some(mem.clone()),
            wait: Some(wait.clone()),
            lifecycle: NodeLifecycle::Starting,
            grace_deadline: None,
        });
        self.queue_results.insert(
            entry.id,
            QueueResolution::Admitted {
                memory: mem,
                cgroup,
                sampled_at_unix_ms: now_ms,
                slot_file,
                wait,
            },
        );
    }

    fn promote_eligible(
        &mut self,
        acquire_slot: &impl Fn() -> Result<Option<File>>,
        sampled: &MemorySample,
        leaf_limited: bool,
        mut slot_probe: Option<File>,
        now_ms: u64,
    ) -> Result<bool> {
        let mut slot_free = slot_probe.is_some();
        let mut changed = false;
        loop {
            if self.queue.is_empty() {
                break;
            }
            let len = self.queue.len();
            let mut candidates = Vec::with_capacity(len);
            let mut computed = Vec::with_capacity(len);
            for i in 0..len {
                let (entry_id, parent_id, entry_bytes, entry_limit, bypasses) = {
                    let e = &self.queue[i];
                    (e.id, e.parent_id, e.bytes, e.limit_bytes, e.bypasses)
                };
                let (competing, delta) =
                    self.compute_competing(entry_id, parent_id, entry_bytes)?;
                let entry_boundary = Boundary::inherited_with_requested_limit(
                    sampled.cgroup.clone(),
                    leaf_limited,
                    entry_limit,
                );
                let mut mem = sampled.memory.clone();
                mem.apply_reservation(competing, Some(&entry_boundary));
                let fits = mem.budget(None).decide(entry_bytes, true) == Decision::Admit;
                let is_zero_delta_nested = parent_id.is_some() && delta == 0;
                self.queue[i].last_sampled_at_unix_ms = now_ms;
                self.queue[i].last_memory = mem.clone();
                self.queue[i].last_boundary = entry_boundary;
                candidates.push(QueueCandidate {
                    fits,
                    bypasses,
                    is_zero_delta_nested,
                });
                computed.push((mem, fits, is_zero_delta_nested));
            }
            match select_queued_to_admit(&candidates, slot_free, MAX_QUEUE_BYPASSES) {
                QueueAction::Wait => {
                    self.update_wait_reasons(slot_free, &computed);
                    break;
                }
                QueueAction::AdmitIndex(idx) => {
                    let slot_file = if let Some(file) = slot_probe.take() {
                        file
                    } else if let Some(file) = acquire_slot()? {
                        file
                    } else {
                        slot_free = false;
                        continue;
                    };
                    // Re-check the suspend-aware boottime deadline right before
                    // promotion so a scheduling delay or suspend cannot start an
                    // expired request.
                    let promote_boot = boottime_now();
                    if is_deadline_reached(
                        promote_boot.as_nanos(),
                        self.queue[idx].deadline_boot.as_nanos(),
                    ) {
                        let bypass_blocked = self.queue[..idx]
                            .iter()
                            .any(|e| e.bypasses >= MAX_QUEUE_BYPASSES);
                        let expire_ms = now_unix_ms()?;
                        self.expire_entry_at(
                            idx,
                            sampled,
                            leaf_limited,
                            true,
                            bypass_blocked,
                            expire_ms,
                        )?;
                        slot_probe = Some(slot_file);
                        changed = true;
                        continue;
                    }
                    let (mem, _, is_zero_delta_nested) = computed.swap_remove(idx);
                    if !is_zero_delta_nested {
                        for skipped in &mut self.queue[..idx] {
                            skipped.bypasses = skipped.bypasses.saturating_add(1);
                        }
                    }
                    self.admit_entry_at(
                        idx,
                        mem,
                        sampled.cgroup.clone(),
                        leaf_limited,
                        slot_file,
                        now_ms,
                    );
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    fn abort_migrated_entries(&mut self, current_cgroup: &str, now_ms: u64) -> Result<bool> {
        let migrated_indices: Vec<usize> = self
            .queue
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                (entry.last_boundary.cgroup != current_cgroup).then_some(idx)
            })
            .collect();
        if migrated_indices.is_empty() {
            return Ok(false);
        }
        // Read hostname before removing entries so a descriptor error cannot
        // orphan a waiter.
        let host = hostname()?;
        for &idx in migrated_indices.iter().rev() {
            let entry = self.queue.remove(idx);
            let submitted = entry.last_boundary.cgroup.clone();
            let receipt =
                Reservations::build_aborted_wait_receipt_with_host(&entry, host.clone(), now_ms);
            self.finalizing_queued.insert(entry.id, receipt.clone());
            self.queue_results.insert(
                entry.id,
                QueueResolution::Aborted {
                    receipt,
                    message: format!(
                        "The service left cgroup {submitted} while the request was waiting. Nothing started."
                    ),
                },
            );
        }
        Ok(true)
    }

    fn defer_impossible_entries(
        &mut self,
        sampled: &MemorySample,
        leaf_limited: bool,
        now_ms: u64,
    ) -> Result<bool> {
        let impossible_indices: Vec<usize> = self
            .queue
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                (!sampled
                    .static_limits(entry.limit_bytes)
                    .can_ever_fit(entry.bytes))
                .then_some(idx)
            })
            .collect();
        if impossible_indices.is_empty() {
            return Ok(false);
        }
        // Complete all fallible lookups before removing queued entries so a
        // descriptor error cannot orphan a waiter.
        let host = hostname()?;
        let mut planned = Vec::with_capacity(impossible_indices.len());
        for &idx in &impossible_indices {
            let entry = &self.queue[idx];
            let (competing, _) = self.compute_competing(entry.id, entry.parent_id, entry.bytes)?;
            planned.push((idx, competing));
        }
        for (idx, competing) in planned.into_iter().rev() {
            let entry = self.queue.remove(idx);
            let entry_boundary = Boundary::inherited_with_requested_limit(
                sampled.cgroup.clone(),
                leaf_limited,
                entry.limit_bytes,
            );
            let mut mem = sampled.memory.clone();
            mem.apply_reservation(competing, Some(&entry_boundary));
            let wait = WaitRecord {
                queued_at_unix_ms: entry.queued_at_unix_ms,
                deadline_unix_ms: entry.deadline_unix_ms,
                wait_ms: entry.wait_ms,
                ended_at_unix_ms: now_ms.max(entry.queued_at_unix_ms),
                reason: entry.reason,
                resolution: WaitResolution::Deferred,
            };
            let receipt = Receipt {
                schema: 3,
                id: entry.id,
                uid: getuid().as_raw(),
                host: host.clone(),
                sampled_at_unix_ms: now_ms,
                recorded_at_unix_ms: now_ms,
                requested_bytes: entry.bytes,
                memory: mem,
                recheck_memory: None,
                boundary: Some(entry_boundary),
                wait: Some(wait),
                outcome: Outcome::Deferred {
                    reason: Reason::Memory,
                },
            };
            self.finalizing_queued.insert(entry.id, receipt.clone());
            self.queue_results
                .insert(entry.id, QueueResolution::Deferred(receipt));
        }
        Ok(true)
    }

    fn evaluate_queue_with_sample(
        &mut self,
        sampled: &MemorySample,
        acquire_slot: &impl Fn() -> Result<Option<File>>,
    ) -> Result<bool> {
        if self.queue.is_empty() {
            return Ok(false);
        }
        let now_ms = now_unix_ms()?;
        // Abort any waiter whose submission cgroup no longer matches the
        // service cgroup before checking expiry or promotion so a queued
        // workload can never escape its original boundary.
        let migrated = self.abort_migrated_entries(&sampled.cgroup, now_ms)?;
        if self.queue.is_empty() {
            return Ok(migrated);
        }
        let slot_probe = acquire_slot()?;
        let now_boot = boottime_now();
        let leaf_limited = sampled
            .memory
            .limits
            .first()
            .is_some_and(|g| g.path == sampled.cgroup);

        // Expire past-deadline entries first so an expired entry can never be
        // admitted even if capacity frees at the same instant.
        let expired = self.expire_deadlines(
            sampled,
            leaf_limited,
            slot_probe.is_some(),
            now_boot,
            now_ms,
        )?;
        // Defer entries whose request now exceeds the idle static limit (for
        // example after memory.high or memory.max was lowered) so an
        // impossible waiter cannot block smaller requests until its deadline.
        let deferred = self.defer_impossible_entries(sampled, leaf_limited, now_ms)?;
        let promoted =
            self.promote_eligible(acquire_slot, sampled, leaf_limited, slot_probe, now_ms)?;
        Ok(migrated || expired || deferred || promoted)
    }

    fn evaluate_queue(
        &mut self,
        sample: &impl Fn() -> Result<MemorySample>,
        acquire_slot: &impl Fn() -> Result<Option<File>>,
    ) -> Result<bool> {
        if self.queue.is_empty() {
            return Ok(false);
        }
        let now = boottime_now();
        // Check once more just before a deadline, so a request that fits by
        // then starts instead of expiring.
        let soon = now.saturating_add(QUEUE_POLL_INTERVAL);
        let running = self.nodes.iter().any(|n| n.child.is_some());
        if running
            && self
                .queue_checked_at
                .is_some_and(|at| now.saturating_sub(at) < USAGE_INTERVAL)
            && !self
                .queue
                .iter()
                .any(|q| is_deadline_reached(soon.as_nanos(), q.deadline_boot.as_nanos()))
        {
            return Ok(false);
        }
        self.refresh_usage();
        self.queue_checked_at = Some(boottime_now());
        let sampled = sample()?;
        self.evaluate_queue_with_sample(&sampled, acquire_slot)
    }
}

fn proc_stat_fields(pid: u32) -> Option<(u32, u64)> {
    // Read raw bytes because Linux process names in /proc/<pid>/stat may
    // contain non-UTF-8 bytes or closing parentheses.
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.iter().rposition(|&b| b == b')')?;
    let after = std::str::from_utf8(raw.get(rparen + 1..)?).ok()?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    let parent = fields.next()?.parse::<u32>().ok()?;
    // Field 22 (starttime) is index 19 after the state field (index 0).
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((parent, starttime))
}

fn process_identity(pid: u32) -> Option<(u32, u64)> {
    let (_, starttime) = proc_stat_fields(pid)?;
    Some((pid, starttime))
}

pub fn process_identity_for_raw_pid(pid: i32) -> Option<(u32, u64)> {
    let pid = u32::try_from(pid).ok()?;
    process_identity(pid)
}

fn ancestor_identities(peer: Option<(u32, u64)>) -> Vec<(u32, u64)> {
    let Some((start_pid, expected_start)) = peer else {
        return Vec::new();
    };
    let Some((first_ppid, actual_start)) = proc_stat_fields(start_pid) else {
        return Vec::new();
    };
    if actual_start != expected_start {
        return Vec::new();
    }
    let mut chain = vec![(start_pid, actual_start)];
    let mut current = first_ppid;
    loop {
        if current <= 1 || chain.iter().any(|&(p, _)| p == current) {
            break;
        }
        let Some((parent, starttime)) = proc_stat_fields(current) else {
            break;
        };
        chain.push((current, starttime));
        current = parent;
    }
    chain
}

struct RunningCancelPlan {
    report: CancelReport,
    /// Listed before the first signal, so it holds nothing a shutdown handler
    /// started.
    others: Vec<u32>,
    target_cgroup: Arc<JobCgroup>,
    descendant_cgroups: Vec<Arc<JobCgroup>>,
    fds_to_wake: Vec<Arc<OwnedFd>>,
    queued_descendants: Vec<(QueuedEntry, Receipt)>,
}

impl Reservations {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ReservationState::default()),
            changed: Condvar::new(),
        }
    }

    fn finish_resolution(
        &self,
        state_dir: &Path,
        id: Uuid,
        resolution: QueueResolution,
    ) -> Result<AdmitOutcome<'_>> {
        match resolution {
            QueueResolution::Admitted {
                memory,
                cgroup,
                sampled_at_unix_ms,
                slot_file,
                wait,
            } => Ok(AdmitOutcome::Admitted {
                memory,
                cgroup,
                sampled_at_unix_ms,
                slot_file,
                guard: ReservationGuard {
                    table: self,
                    id,
                    armed: true,
                },
                wait: Some(wait),
            }),
            QueueResolution::Cancelled {
                receipt,
                save_error,
            } => Ok(AdmitOutcome::WaitCancelled {
                receipt,
                save_error,
            }),
            QueueResolution::Expired(receipt) => Ok(AdmitOutcome::WaitExpired {
                receipt,
                finalizing: FinalizingGuard { table: self, id },
            }),
            QueueResolution::Deferred(receipt) => Ok(AdmitOutcome::WaitDeferred {
                receipt,
                finalizing: FinalizingGuard { table: self, id },
            }),
            QueueResolution::Aborted { receipt, message } => {
                let finalizing = FinalizingGuard { table: self, id };
                if let Err(save_err) =
                    save_with_on_persisted(state_dir, &receipt, move || drop(finalizing))
                {
                    anyhow::bail!(
                        "{message} Cede also could not save the aborted wait receipt for {id}: {save_err:#}"
                    );
                }
                anyhow::bail!("{message}");
            }
            QueueResolution::Cancelling => {
                unreachable!("Cancelling resolution must not be consumed directly")
            }
        }
    }

    /// Resolve the immediate active parent workload once when a request is verified.
    pub fn resolve_parent(&self, peer_pid: i32, caller: &Caller) -> Result<Option<Uuid>> {
        let state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        let ancestors = ancestor_identities(Some(caller.identity));
        let parent_id = state.find_immediate_parent(Some(&caller.cgroup), &ancestors);
        if parent_id.is_none() {
            // Confirm the caller did not exit and release its parent before we locked.
            Caller::verify(peer_pid, &caller.cgroup, caller.identity.1)?;
        }
        state.ensure_parent_active(parent_id)?;
        Ok(parent_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn admit_or_wait(
        &self,
        state_dir: &Path,
        id: Uuid,
        parent_id: Option<Uuid>,
        requested_bytes: NonZeroU64,
        limit_bytes: Option<NonZeroU64>,
        initial_slot: Option<File>,
        wait_ms: u64,
        sample: impl Fn() -> Result<MemorySample>,
        on_queued: impl FnOnce(&QueueAnnouncement),
    ) -> Result<AdmitOutcome<'_>> {
        self.admit_or_wait_with_slot(
            state_dir,
            id,
            parent_id,
            requested_bytes,
            limit_bytes,
            initial_slot,
            wait_ms,
            sample,
            || try_acquire_shared_slot(state_dir),
            on_queued,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn admit_or_wait_with_slot(
        &self,
        state_dir: &Path,
        id: Uuid,
        parent_id: Option<Uuid>,
        requested_bytes: NonZeroU64,
        limit_bytes: Option<NonZeroU64>,
        initial_slot: Option<File>,
        wait_ms: u64,
        sample: impl Fn() -> Result<MemorySample>,
        acquire_slot: impl Fn() -> Result<Option<File>>,
        on_queued: impl FnOnce(&QueueAnnouncement),
    ) -> Result<AdmitOutcome<'_>> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;

        state.refresh_usage();
        let sampled = sample()?;
        let sampled_at_unix_ms = now_unix_ms()?;
        // Drain any already-eligible queued entries using the same memory
        // sample so a newly arriving request cannot overtake a waiter that fits
        // the current reading.
        if !state.queue.is_empty() {
            match state.evaluate_queue_with_sample(&sampled, &acquire_slot) {
                Ok(true) => self.changed.notify_all(),
                Ok(false) => {}
                Err(error) => {
                    // Wake any waiter already resolved before the error occurred.
                    self.changed.notify_all();
                    return Err(error);
                }
            }
        }

        state.ensure_parent_active(parent_id)?;
        let (competing_reserved, delta) =
            state.compute_competing(id, parent_id, requested_bytes)?;
        let leaf_limited = sampled
            .memory
            .limits
            .first()
            .is_some_and(|g| g.path == sampled.cgroup);
        let entry_boundary = Boundary::inherited_with_requested_limit(
            sampled.cgroup.clone(),
            leaf_limited,
            limit_bytes,
        );
        let mut memory = sampled.memory.clone();
        memory.apply_reservation(competing_reserved, Some(&entry_boundary));

        let slot_free = initial_slot.is_some();
        let is_zero_delta_nested = parent_id.is_some() && delta == 0;
        let queued_bypasses: Vec<u32> = state.queue.iter().map(|q| q.bypasses).collect();
        let queue_allows_now =
            arrival_can_bypass_queue(&queued_bypasses, is_zero_delta_nested, MAX_QUEUE_BYPASSES);

        let static_limits = sampled.static_limits(limit_bytes);
        let exceeds_requested_limit = limit_bytes.is_some_and(|l| requested_bytes > l);

        let action = decide_with_wait(
            memory.budget(None),
            static_limits,
            requested_bytes,
            slot_free,
            queue_allows_now,
            wait_ms > 0,
        );
        match action {
            AdmissionAction::Admit => {
                let Some(slot_file) = initial_slot else {
                    unreachable!("AdmissionAction::Admit requires slot_free");
                };
                if !state.queue.is_empty() && !is_zero_delta_nested {
                    for entry in &mut state.queue {
                        entry.bypasses = entry.bypasses.saturating_add(1);
                    }
                }
                state.nodes.push(ReservationNode {
                    id,
                    parent_id,
                    bytes: requested_bytes,
                    child: None,
                    pidfd: None,
                    cgroup: None,
                    stop_fd: None,
                    boundary: Some(entry_boundary),
                    enforced_limits: memory.limits.clone(),
                    sampled_at_unix_ms,
                    memory: Some(memory.clone()),
                    wait: None,
                    lifecycle: NodeLifecycle::Starting,
                    grace_deadline: None,
                });
                Ok(AdmitOutcome::Admitted {
                    memory,
                    cgroup: sampled.cgroup,
                    sampled_at_unix_ms,
                    slot_file,
                    guard: ReservationGuard {
                        table: self,
                        id,
                        armed: true,
                    },
                    wait: None,
                })
            }
            AdmissionAction::Defer(WaitBlockReason::Memory) if exceeds_requested_limit => {
                Ok(AdmitOutcome::RefusedScopedExceedsLimit)
            }
            AdmissionAction::Defer(reason) => Ok(AdmitOutcome::DeferredImmediate {
                memory,
                cgroup: sampled.cgroup,
                reason,
            }),
            AdmissionAction::Queue(block_reason) => {
                // Release any shared foreground.lock while waiting so a queued
                // request does not hold locks before admission.
                drop(initial_slot);
                let reason = WaitReason::from(block_reason);
                // Sample wall and boottime clocks together at queue insertion
                // so the advertised and enforced deadlines start together.
                let queued_boot = boottime_now();
                let queued_at_unix_ms = now_unix_ms()?;
                let deadline_unix_ms = queued_at_unix_ms
                    .checked_add(wait_ms)
                    .context("Wait deadline exceeds the supported clock range.")?;
                let deadline_boot = queued_boot
                    .checked_add(Duration::from_millis(wait_ms))
                    .context("Wait deadline exceeds the supported clock range.")?;
                let announcement_binding = if reason == WaitReason::Memory {
                    memory.binding_limit.clone()
                } else {
                    None
                };
                state.queue.push(QueuedEntry {
                    id,
                    parent_id,
                    bytes: requested_bytes,
                    limit_bytes,
                    queued_at_unix_ms,
                    deadline_unix_ms,
                    wait_ms,
                    deadline_boot,
                    bypasses: 0,
                    reason,
                    last_sampled_at_unix_ms: sampled_at_unix_ms,
                    last_memory: memory,
                    last_boundary: entry_boundary,
                });
                let announcement = QueueAnnouncement {
                    id,
                    reason,
                    deadline_unix_ms,
                    binding_limit: announcement_binding,
                };
                let cleanup = QueueCleanupGuard {
                    table: self,
                    id,
                    armed: true,
                };
                // Drop mutex before sending the queued notice over the socket.
                drop(state);
                on_queued(&announcement);

                let mut state = self
                    .inner
                    .lock()
                    .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
                loop {
                    if let Some(QueueResolution::Cancelling) = state.queue_results.get(&id) {
                        let (next_state, _) = self
                            .changed
                            .wait_timeout(state, QUEUE_POLL_INTERVAL)
                            .map_err(|_| {
                                anyhow::anyhow!("The service reservation lock was poisoned.")
                            })?;
                        state = next_state;
                        continue;
                    }
                    if let Some(resolution) = state.queue_results.remove(&id) {
                        cleanup.disarm();
                        drop(state);
                        return self.finish_resolution(state_dir, id, resolution);
                    }
                    match state.evaluate_queue(&sample, &acquire_slot) {
                        Ok(true) => {
                            self.changed.notify_all();
                            continue;
                        }
                        Ok(false) => {}
                        Err(eval_err) => {
                            // Always wake other waiters in case earlier iterations
                            // promoted or expired them before the error occurred.
                            self.changed.notify_all();
                            if let Some(QueueResolution::Cancelling) = state.queue_results.get(&id)
                            {
                                continue;
                            }
                            if let Some(resolution) = state.queue_results.remove(&id) {
                                cleanup.disarm();
                                drop(state);
                                return self.finish_resolution(state_dir, id, resolution);
                            }
                            let aborted = state
                                .queue
                                .iter()
                                .position(|e| e.id == id)
                                .map(|pos| state.queue.remove(pos));
                            let aborted_receipt = aborted
                                .as_ref()
                                .map(Self::build_aborted_wait_receipt)
                                .transpose();
                            let finalizing_guard = if let Ok(Some(ref receipt)) = aborted_receipt {
                                state.finalizing_queued.insert(id, receipt.clone());
                                Some(FinalizingGuard { table: self, id })
                            } else {
                                None
                            };
                            cleanup.disarm();
                            drop(state);
                            match aborted_receipt {
                                Ok(Some(receipt)) => {
                                    let save_res =
                                        save_with_on_persisted(state_dir, &receipt, move || {
                                            drop(finalizing_guard);
                                        });
                                    if let Err(save_err) = save_res {
                                        anyhow::bail!(
                                            "{eval_err:#} Cede also could not save the aborted wait receipt for {id}: {save_err:#}"
                                        );
                                    }
                                }
                                Ok(None) => {}
                                Err(build_err) => {
                                    anyhow::bail!(
                                        "{eval_err:#} Cede also could not build the aborted wait receipt for {id}: {build_err:#}"
                                    );
                                }
                            }
                            return Err(eval_err);
                        }
                    }
                    let now_boot = boottime_now();
                    let wait_for = state
                        .queue
                        .iter()
                        .map(|q| q.deadline_boot.saturating_sub(now_boot))
                        .min()
                        .map_or(QUEUE_POLL_INTERVAL, |earliest| {
                            earliest.min(QUEUE_POLL_INTERVAL)
                        });
                    let (next_state, _) =
                        self.changed.wait_timeout(state, wait_for).map_err(|_| {
                            anyhow::anyhow!("The service reservation lock was poisoned.")
                        })?;
                    state = next_state;
                }
            }
        }
    }

    pub fn refresh_scoped_unreserved(
        &self,
        parent_id: Option<Uuid>,
        requested_bytes: NonZeroU64,
        memory: &mut Memory,
        boundary: &Boundary,
    ) -> Result<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        let active_parent = parent_id.filter(|p| state.nodes.iter().any(|n| n.id == *p));
        state.refresh_usage();
        let (competing_reserved, _) =
            state.compute_competing(Uuid::nil(), active_parent, requested_bytes)?;
        memory.apply_reservation(competing_reserved, Some(boundary));
        Ok(())
    }

    pub fn competing_reserved(&self, id: Uuid, requested_bytes: NonZeroU64) -> Result<Reserved> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        state.refresh_usage();
        // This request has not started, so its launcher is not part of its use.
        state.usage.remove(&id);
        let used = state.total_used()?;
        let total_with_self = state.total_reserved()?;
        let Some(pos) = state.nodes.iter().position(|n| n.id == id) else {
            anyhow::bail!("The active memory reservation is missing.");
        };
        let node = state.nodes.remove(pos);
        let total_without_self = state.total_reserved();
        state.nodes.insert(pos, node);
        let total_without_self = total_without_self?;
        let delta = total_with_self.saturating_sub(total_without_self);
        let bytes = competing_reserved_bytes(total_without_self, requested_bytes.get(), delta);
        Ok(Reserved {
            bytes,
            used_bytes: used.min(bytes),
        })
    }

    pub fn set_boundary(
        &self,
        id: Uuid,
        boundary: Boundary,
        memory: Memory,
        sampled_at_unix_ms: u64,
    ) -> Result<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        state.set_boundary(id, boundary, memory, sampled_at_unix_ms);
        Ok(())
    }

    pub fn register_running(
        &self,
        id: Uuid,
        pid: u32,
        cgroup: Arc<JobCgroup>,
    ) -> Result<Option<(Arc<OwnedFd>, Arc<OwnedFd>)>> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        let Some(idx) = state.nodes.iter().position(|n| n.id == id) else {
            anyhow::bail!("The active memory reservation is missing.");
        };
        let parent_id = state.nodes[idx].parent_id;
        if state.nodes[idx].grace_deadline.is_some()
            || state.ensure_parent_active(parent_id).is_err()
        {
            return Ok(None);
        }
        let pidfd = Arc::new(
            i32::try_from(pid)
                .ok()
                .and_then(Pid::from_raw)
                .and_then(|p| pidfd_open(p, PidfdFlags::empty()).ok())
                .context("Cede could not open a process handle for the job. Nothing started.")?,
        );
        let stop_fd = Arc::new(
            eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
                .context("Cede could not create a cancellation notifier.")?,
        );
        let node = &mut state.nodes[idx];
        node.lifecycle = NodeLifecycle::Running;
        node.child = process_identity(pid);
        node.pidfd = Some(Arc::clone(&pidfd));
        node.stop_fd = Some(Arc::clone(&stop_fd));
        node.cgroup = Some(cgroup);
        Ok(Some((pidfd, stop_fd)))
    }

    pub fn cancel_deadline(&self, id: Uuid) -> Option<Instant> {
        self.inner
            .lock()
            .ok()?
            .nodes
            .iter()
            .find(|n| n.id == id)
            .and_then(|n| n.grace_deadline)
    }

    pub fn begin_teardown_on_exit(&self, id: Uuid) -> Instant {
        let (deadline, cgroup) = {
            let Ok(mut state) = self.inner.lock() else {
                return Instant::now() + TEARDOWN_GRACE;
            };
            let Some(node) = state.nodes.iter_mut().find(|n| n.id == id) else {
                return Instant::now() + TEARDOWN_GRACE;
            };
            if let Some(existing) = node.grace_deadline {
                return existing;
            }
            let deadline = Instant::now() + TEARDOWN_GRACE;
            node.grace_deadline = Some(deadline);
            (deadline, node.cgroup.clone())
        };
        if let Some(cg) = cgroup {
            cg.send_sigterm(&cg.processes().unwrap_or_default());
        }
        deadline
    }

    pub fn snapshot(
        &self,
        host: &str,
        actor: u32,
        now_ms: u64,
        include_queued: bool,
    ) -> Result<(Reserved, Vec<WorkloadView>)> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        state.refresh_usage();
        let bytes = u64::try_from(state.total_reserved()?).unwrap_or(u64::MAX);
        let used_bytes = state.total_used()?.min(bytes);
        let total = Reserved { bytes, used_bytes };
        let mut views: Vec<WorkloadView> = state
            .nodes
            .iter()
            .map(|n| ReservationState::node_view(n, host, actor, now_ms))
            .collect();
        if include_queued {
            for (idx, entry) in state.queue.iter().enumerate() {
                views.push(ReservationState::queued_view(
                    entry,
                    idx + 1,
                    host,
                    actor,
                    now_ms,
                ));
            }
            for receipt in state.finalizing_queued.values() {
                views.push(ReservationState::finalizing_view(
                    receipt, host, actor, now_ms,
                ));
            }
        }
        Ok((total, views))
    }

    pub fn find_active(
        &self,
        id: Uuid,
        host: &str,
        actor: u32,
        now_ms: u64,
    ) -> Result<Option<InspectReply>> {
        let state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        if let Some(node) = state.nodes.iter().find(|n| n.id == id) {
            let view = ReservationState::node_view(node, host, actor, now_ms);
            let snapshot = if node.lifecycle == NodeLifecycle::Starting {
                ReservationState::node_snapshot(node, host, actor)
            } else {
                None
            };
            return Ok(Some(InspectReply { view, snapshot }));
        }
        if let Some((idx, entry)) = state.queue.iter().enumerate().find(|(_, e)| e.id == id) {
            let view = ReservationState::queued_view(entry, idx + 1, host, actor, now_ms);
            let snapshot = Some(ReservationState::queued_snapshot(entry, host, actor));
            return Ok(Some(InspectReply { view, snapshot }));
        }
        if let Some(receipt) = state.finalizing_queued.get(&id) {
            let view = ReservationState::finalizing_view(receipt, host, actor, now_ms);
            return Ok(Some(InspectReply {
                view,
                snapshot: Some(receipt.clone()),
            }));
        }
        if let Some(QueueResolution::Cancelled {
            receipt,
            save_error: None,
        }) = state.queue_results.get(&id)
        {
            let view = WorkloadView::from_receipt(receipt.clone());
            return Ok(Some(InspectReply {
                view,
                snapshot: Some(receipt.clone()),
            }));
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn cancel_running_node(
        state: &mut ReservationState,
        id: Uuid,
        expected_pid: Option<u32>,
        expected_start_ticks: Option<u64>,
        host: &str,
        actor: u32,
        now_ms: u64,
    ) -> Result<RunningCancelPlan> {
        let Some(node) = state.nodes.iter().find(|n| n.id == id) else {
            anyhow::bail!("Workload {id} is not active in this service. Nothing cancelled.");
        };
        match node.lifecycle {
            NodeLifecycle::Finalizing => {
                anyhow::bail!("Workload {id} already finished. Nothing cancelled.");
            }
            NodeLifecycle::Starting => {
                anyhow::bail!(
                    "Workload {id} is starting and cannot be cancelled yet. Nothing cancelled."
                );
            }
            NodeLifecycle::Uncollected => {
                anyhow::bail!(
                    "Cede does not hold a live process handle for workload {id}. Nothing cancelled."
                );
            }
            NodeLifecycle::Running => {}
        }
        let (Some((pid, start_ticks)), Some(pidfd), Some(target_cgroup)) =
            (node.child, node.pidfd.as_deref(), node.cgroup.clone())
        else {
            anyhow::bail!(
                "Cede does not hold a live process handle for workload {id}. Nothing cancelled."
            );
        };
        ensure!(
            target_identity_matches(pid, start_ticks, expected_pid, expected_start_ticks),
            "The target process identity does not match workload {id}. Nothing cancelled."
        );
        let no_filter = expected_pid.is_none() && expected_start_ticks.is_none();
        let has_remaining = || no_filter && !target_cgroup.is_empty().unwrap_or(true);
        let others = target_cgroup
            .processes()
            .context("Cede could not list the workload's processes. Nothing cancelled.")?
            .into_iter()
            .filter(|&other| other != pid)
            .collect();
        if process_identity(pid) == Some((pid, start_ticks)) {
            match pidfd_send_signal(pidfd, Signal::TERM) {
                Ok(()) => {}
                Err(rustix::io::Errno::SRCH) if has_remaining() => {}
                Err(rustix::io::Errno::SRCH) => {
                    anyhow::bail!("Workload {id} already exited. Nothing cancelled.");
                }
                Err(error) => return Err(error).context("Cede could not signal the workload."),
            }
        } else if has_remaining() {
        } else if no_filter && node.grace_deadline.is_some() {
            anyhow::bail!("Workload {id} already exited. Nothing cancelled.");
        } else {
            anyhow::bail!(
                "The target process for workload {id} is no longer running. Nothing cancelled."
            );
        }

        let (enforced_limits, limits_live) =
            ReservationState::live_limits(node.boundary.as_ref(), &node.enforced_limits);
        let report = CancelReport {
            id,
            host: host.to_owned(),
            actor,
            observed_at_unix_ms: now_ms,
            stale: !limits_live,
            state: WorkloadState::CancelPending,
            permissions: vec![
                ActionPermission::Inspect,
                ActionPermission::Explain,
                ActionPermission::Cancel,
            ],
            enforced_limits,
            pid: Some(pid),
            start_time_ticks: Some(start_ticks),
        };
        let subtree_ids = state.collect_subtree_node_ids(id);
        let deadline = Instant::now() + TEARDOWN_GRACE;
        let mut descendant_cgroups = Vec::new();
        let mut fds_to_wake = Vec::new();
        for n in &mut state.nodes {
            if !subtree_ids.contains(&n.id) {
                continue;
            }
            n.grace_deadline.get_or_insert(deadline);
            if n.id != id
                && let Some(cg) = &n.cgroup
            {
                descendant_cgroups.push(Arc::clone(cg));
            }
            if let Some(fd) = &n.stop_fd {
                fds_to_wake.push(Arc::clone(fd));
            }
        }
        let mut queued_descendants = Vec::new();
        for idx in (0..state.queue.len()).rev() {
            if state.queue[idx]
                .parent_id
                .is_some_and(|p| subtree_ids.contains(&p))
            {
                let entry = state.queue.remove(idx);
                state.queue_checked_at = None;
                let receipt = Self::build_cancelled_wait_receipt(&entry, host, now_ms);
                state.finalizing_queued.insert(entry.id, receipt.clone());
                state
                    .queue_results
                    .insert(entry.id, QueueResolution::Cancelling);
                queued_descendants.push((entry, receipt));
            }
        }
        Ok(RunningCancelPlan {
            report,
            others,
            target_cgroup,
            descendant_cgroups,
            fds_to_wake,
            queued_descendants,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn cancel(
        &self,
        state_dir: &Path,
        id: Uuid,
        expected_pid: Option<u32>,
        expected_start_ticks: Option<u64>,
        host: &str,
        actor: u32,
        now_ms: u64,
        allow_queued: bool,
    ) -> Result<Option<CancelReport>> {
        let mut running_plan = None;
        let queued_cancel = {
            let mut state = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
            if state.nodes.iter().any(|n| n.id == id) {
                let plan = Self::cancel_running_node(
                    &mut state,
                    id,
                    expected_pid,
                    expected_start_ticks,
                    host,
                    actor,
                    now_ms,
                )?;
                if !plan.queued_descendants.is_empty() {
                    self.changed.notify_all();
                }
                running_plan = Some(plan);
                None
            } else if let Some(pos) = state.queue.iter().position(|e| e.id == id) {
                if is_deadline_reached(
                    boottime_now().as_nanos(),
                    state.queue[pos].deadline_boot.as_nanos(),
                ) {
                    self.changed.notify_all();
                    anyhow::bail!(
                        "Workload {id} already expired. Cede did not cancel the request."
                    );
                }
                ensure!(
                    allow_queued,
                    "Workload {id} is queued and requires a newer cede client to cancel. Cede did not cancel the request."
                );
                ensure!(
                    expected_pid.is_none() && expected_start_ticks.is_none(),
                    "Workload {id} is waiting in the queue and has no process ID yet. Cede did not cancel the request."
                );
                let entry = state.queue.remove(pos);
                state.queue_checked_at = None;
                let receipt = Self::build_cancelled_wait_receipt(&entry, host, now_ms);
                state.finalizing_queued.insert(id, receipt.clone());
                state.queue_results.insert(id, QueueResolution::Cancelling);
                self.changed.notify_all();
                Some((entry, receipt))
            } else if let Some(res) = state.queue_results.get(&id) {
                match res {
                    QueueResolution::Cancelling | QueueResolution::Cancelled { .. } => {
                        anyhow::bail!(
                            "Workload {id} was already cancelled. Cede did not cancel the request."
                        );
                    }
                    QueueResolution::Expired(_) => {
                        anyhow::bail!(
                            "Workload {id} already expired. Cede did not cancel the request."
                        );
                    }
                    QueueResolution::Deferred(_) | QueueResolution::Aborted { .. } => {
                        anyhow::bail!(
                            "Workload {id} already stopped waiting. Cede did not cancel the request."
                        );
                    }
                    QueueResolution::Admitted { .. } => {
                        anyhow::bail!(
                            "Workload {id} is starting and cannot be cancelled yet. Cede did not cancel the request."
                        );
                    }
                }
            } else if let Some(receipt) = state.finalizing_queued.get(&id) {
                if matches!(receipt.outcome, Outcome::Cancelled) {
                    anyhow::bail!(
                        "Workload {id} was already cancelled. Cede did not cancel the request."
                    );
                }
                if receipt
                    .wait
                    .as_ref()
                    .is_some_and(|w| w.resolution == WaitResolution::Expired)
                {
                    anyhow::bail!(
                        "Workload {id} already expired. Cede did not cancel the request."
                    );
                }
                anyhow::bail!(
                    "Workload {id} already stopped waiting. Cede did not cancel the request."
                );
            } else {
                None
            }
        };

        if let Some(plan) = running_plan {
            plan.target_cgroup.send_sigterm(&plan.others);
            for cg in &plan.descendant_cgroups {
                cg.send_sigterm(&cg.processes().unwrap_or_default());
            }
            for fd in &plan.fds_to_wake {
                let _ = rustix::io::write(fd, &1u64.to_ne_bytes());
            }
            for (entry, receipt) in plan.queued_descendants {
                let finalizing = FinalizingGuard {
                    table: self,
                    id: entry.id,
                };
                let _ = self.finish_queued_cancel(
                    state_dir, &entry, receipt, finalizing, host, actor, now_ms,
                );
            }
            return Ok(Some(plan.report));
        }

        let Some((entry, receipt)) = queued_cancel else {
            return Ok(None);
        };
        let finalizing = FinalizingGuard { table: self, id };
        self.finish_queued_cancel(state_dir, &entry, receipt, finalizing, host, actor, now_ms)
            .map(Some)
    }

    fn build_cancelled_wait_receipt(entry: &QueuedEntry, host: &str, now_ms: u64) -> Receipt {
        let wait = WaitRecord {
            queued_at_unix_ms: entry.queued_at_unix_ms,
            deadline_unix_ms: entry.deadline_unix_ms,
            wait_ms: entry.wait_ms,
            ended_at_unix_ms: now_ms.max(entry.queued_at_unix_ms),
            reason: entry.reason,
            resolution: WaitResolution::Cancelled,
        };
        Receipt {
            schema: 3,
            id: entry.id,
            host: hostname().unwrap_or_else(|_| host.to_owned()),
            uid: getuid().as_raw(),
            sampled_at_unix_ms: entry.last_sampled_at_unix_ms,
            recorded_at_unix_ms: now_ms,
            requested_bytes: entry.bytes,
            memory: entry.last_memory.clone(),
            recheck_memory: None,
            boundary: Some(entry.last_boundary.clone()),
            wait: Some(wait),
            outcome: Outcome::Cancelled,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_queued_cancel(
        &self,
        state_dir: &Path,
        entry: &QueuedEntry,
        receipt: Receipt,
        finalizing: FinalizingGuard<'_>,
        host: &str,
        actor: u32,
        now_ms: u64,
    ) -> Result<CancelReport> {
        let id = entry.id;
        let save_guard = CancelSaveGuard {
            table: self,
            id,
            fallback: Some(receipt.clone()),
        };
        let save_result = save_with_on_persisted(state_dir, &receipt, move || drop(finalizing));
        let save_error = save_result.as_ref().err().map(|err| format!("{err:#}"));
        save_guard.complete(receipt, save_error);
        save_result.context("Cede cancelled the queued request but could not save its receipt.")?;
        let (enforced_limits, limits_live) =
            ReservationState::live_limits(Some(&entry.last_boundary), &entry.last_memory.limits);
        Ok(CancelReport {
            id,
            host: host.to_owned(),
            actor,
            observed_at_unix_ms: now_ms,
            stale: !limits_live,
            state: WorkloadState::Cancelled,
            permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
            enforced_limits,
            pid: None,
            start_time_ticks: None,
        })
    }

    fn mark_exited(&self, id: Uuid) {
        if let Ok(mut state) = self.inner.lock() {
            state.mark_exited(id);
        }
    }

    fn keep_reserved(&self, id: Uuid, slot: File) {
        if let Ok(mut state) = self.inner.lock() {
            state.mark_uncollected(id);
            state.kept_locks.push(slot);
        }
    }

    fn release(&self, id: Uuid) {
        if let Ok(mut state) = self.inner.lock() {
            state.release(id);
            self.changed.notify_all();
        }
    }

    pub fn release_to_finalizing(
        &self,
        mut guard: ReservationGuard<'_>,
        receipt: Receipt,
    ) -> FinalizingGuard<'_> {
        let id = guard.id;
        guard.armed = false;
        if let Ok(mut state) = self.inner.lock() {
            state.finalizing_queued.insert(id, receipt);
            state.release(id);
            self.changed.notify_all();
        }
        FinalizingGuard { table: self, id }
    }

    fn finish_finalizing_queued(&self, id: Uuid) {
        if let Ok(mut state) = self.inner.lock() {
            state.finalizing_queued.remove(&id);
        }
    }

    fn build_aborted_wait_receipt_with_host(
        entry: &QueuedEntry,
        host: String,
        now_ms: u64,
    ) -> Receipt {
        let wait = WaitRecord {
            queued_at_unix_ms: entry.queued_at_unix_ms,
            deadline_unix_ms: entry.deadline_unix_ms,
            wait_ms: entry.wait_ms,
            ended_at_unix_ms: now_ms.max(entry.queued_at_unix_ms),
            reason: entry.reason,
            resolution: WaitResolution::Aborted,
        };
        Receipt {
            schema: 3,
            id: entry.id,
            host,
            uid: getuid().as_raw(),
            sampled_at_unix_ms: entry.last_sampled_at_unix_ms,
            recorded_at_unix_ms: now_ms,
            requested_bytes: entry.bytes,
            memory: entry.last_memory.clone(),
            recheck_memory: None,
            boundary: Some(entry.last_boundary.clone()),
            wait: Some(wait),
            outcome: Outcome::Deferred {
                reason: Reason::Aborted,
            },
        }
    }

    fn build_aborted_wait_receipt(entry: &QueuedEntry) -> Result<Receipt> {
        let now_ms = now_unix_ms()?;
        let host = hostname()?;
        Ok(Self::build_aborted_wait_receipt_with_host(
            entry, host, now_ms,
        ))
    }

    fn cleanup_queued(&self, id: Uuid) {
        if let Ok(mut state) = self.inner.lock() {
            state.queue.retain(|e| e.id != id);
            state.queue_checked_at = None;
            state.finalizing_queued.remove(&id);
            if let Some(QueueResolution::Admitted { .. }) = state.queue_results.remove(&id) {
                state.release(id);
            }
            self.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::thread;

    const MIB: u64 = 1024 * 1024;

    fn sample_for_cgroup(path: &str, limit_mib: u64, free_mib: u64) -> MemorySample {
        let limit = limit_mib * MIB;
        let free = free_mib * MIB;
        let mut mem = Memory {
            total_memory_bytes: Some(4 * 1024 * MIB),
            available_bytes: 2 * 1024 * MIB,
            reserve_bytes: 256 * MIB,
            inherited_limit: limit,
            cgroup_free_bytes: free,
            reserved_bytes: 0,
            reserved_used_bytes: 0,
            headroom_bytes: 0,
            binding_limit: None,
            static_limit: None,
            limits: vec![GroupLimit {
                path: path.to_owned(),
                max_bytes: Some(limit),
                high_bytes: None,
                current_bytes: limit.saturating_sub(free),
                reclaimable_bytes: None,
            }],
        };
        mem.apply_reservation(Reserved::default(), None);
        MemorySample {
            memory: mem,
            cgroup: path.to_owned(),
            total_memory_bytes: 4 * 1024 * MIB,
        }
    }

    fn sample_with_free(free_mib: u64) -> MemorySample {
        sample_for_cgroup("/test.scope", 256, free_mib)
    }

    fn spawn_waiter(
        reservations: &Arc<Reservations>,
        state_dir: &Path,
        id: Uuid,
        capacity_open: &Arc<AtomicBool>,
        promote_phase: &Arc<AtomicBool>,
        slot_calls: &Arc<AtomicUsize>,
        unblock_after_queue: Option<std::sync::mpsc::Receiver<()>>,
    ) -> (
        thread::JoinHandle<Result<&'static str>>,
        std::sync::mpsc::Receiver<()>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let reservations = Arc::clone(reservations);
        let state_dir = state_dir.to_path_buf();
        let capacity_open = Arc::clone(capacity_open);
        let promote_phase = Arc::clone(promote_phase);
        let slot_calls = Arc::clone(slot_calls);
        let handle = thread::spawn(move || {
            reservations
                .admit_or_wait_with_slot(
                    &state_dir,
                    id,
                    None,
                    NonZeroU64::new(60 * MIB).expect("nonzero"),
                    None,
                    try_acquire_shared_slot(&state_dir).expect("slot"),
                    5_000,
                    || {
                        let free = if capacity_open.load(Ordering::SeqCst) {
                            promote_phase.store(true, Ordering::SeqCst);
                            200
                        } else {
                            40
                        };
                        Ok(sample_with_free(free))
                    },
                    || {
                        if promote_phase.load(Ordering::SeqCst)
                            && slot_calls.fetch_add(1, Ordering::SeqCst) >= 1
                        {
                            anyhow::bail!("simulated slot lock failure on second promotion");
                        }
                        try_acquire_shared_slot(&state_dir)
                    },
                    |_| {
                        let _ = tx.send(());
                        if let Some(gate) = unblock_after_queue {
                            let _ = gate.recv_timeout(Duration::from_secs(5));
                        }
                    },
                )
                .map(|outcome| match outcome {
                    AdmitOutcome::Admitted { guard, wait, .. } => {
                        assert_eq!(wait.expect("wait").resolution, WaitResolution::Admitted);
                        guard.release();
                        "admitted"
                    }
                    _ => "other",
                })
        });
        (handle, rx)
    }

    fn assert_aborted_cleanly(reservations: &Reservations, state_dir: &Path, aborted_id: Uuid) {
        let (total_reserved, active) = reservations
            .snapshot("test-host", 1000, now_unix_ms().expect("now"), true)
            .expect("snapshot");
        assert_eq!(total_reserved.bytes, 0, "no reservation should leak");
        assert!(
            active.is_empty(),
            "no active or queued workloads should remain"
        );
        let raw = fs::read(state_dir.join(format!("{aborted_id}.json"))).expect("aborted receipt");
        let receipt: Receipt = serde_json::from_slice(&raw).expect("parse receipt");
        receipt.validate(aborted_id).expect("valid aborted receipt");
        assert_eq!(
            receipt.outcome,
            Outcome::Deferred {
                reason: Reason::Aborted
            }
        );
        assert_eq!(
            receipt.wait.expect("wait record").resolution,
            WaitResolution::Aborted
        );
    }

    #[test]
    fn running_jobs_hold_back_only_what_they_have_not_used() {
        let mut state = ReservationState::default();
        let mut add = |parent_id, mib: u64| {
            let id = Uuid::new_v4();
            state.nodes.push(ReservationNode {
                id,
                parent_id,
                bytes: NonZeroU64::new(mib * MIB).unwrap(),
                child: None,
                pidfd: None,
                cgroup: None,
                stop_fd: None,
                boundary: None,
                enforced_limits: Vec::new(),
                sampled_at_unix_ms: 0,
                memory: None,
                wait: None,
                lifecycle: NodeLifecycle::Running,
                grace_deadline: None,
            });
            id
        };
        let first = add(None, 50);
        let second = add(None, 20);
        let request = NonZeroU64::new(20 * MIB).unwrap();
        let mut competing = |parent, usage: JobUsage| {
            state.usage = usage;
            let (reserved, _) = state
                .compute_competing(Uuid::new_v4(), parent, request)
                .unwrap();
            (reserved.bytes / MIB, reserved.used_bytes / MIB)
        };
        // Unknown use holds back the full reservation.
        assert_eq!(competing(None, JobUsage::new()), (70, 0));
        // The second job uses more than it reserved. The excess adds nothing.
        let usage = JobUsage::from([(first, 45 * MIB), (second, 60 * MIB)]);
        assert_eq!(competing(None, usage.clone()), (70, 65));
        // A child request takes its share from the parent's reservation. What
        // the parent uses counts only against the other 30 MiB.
        assert_eq!(competing(Some(first), usage), (50, 50));
    }

    #[test]
    fn waiting_requests_share_a_check_but_get_one_before_their_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let own_pid = std::process::id();
        let sample = || Ok(sample_with_free(200));
        let slot = || Ok(Some(File::create(dir.path().join("slot"))?));
        let state_with_wait = |left: Duration| {
            let sampled = sample_with_free(200);
            let mut state = ReservationState::default();
            let id = Uuid::new_v4();
            state.nodes.push(ReservationNode {
                id,
                parent_id: None,
                bytes: NonZeroU64::new(MIB).unwrap(),
                child: process_identity(own_pid),
                pidfd: None,
                cgroup: None,
                stop_fd: None,
                boundary: None,
                enforced_limits: Vec::new(),
                sampled_at_unix_ms: 0,
                memory: None,
                wait: None,
                lifecycle: NodeLifecycle::Running,
                grace_deadline: None,
            });
            state.queue.push(QueuedEntry {
                id: Uuid::new_v4(),
                parent_id: None,
                bytes: NonZeroU64::new(MIB).unwrap(),
                limit_bytes: None,
                queued_at_unix_ms: 1,
                deadline_unix_ms: 1_001,
                wait_ms: 1_000,
                deadline_boot: boottime_now() + left,
                bypasses: 0,
                reason: WaitReason::Memory,
                last_sampled_at_unix_ms: 1,
                last_boundary: Boundary::inherited_with_requested_limit(
                    sampled.cgroup.clone(),
                    true,
                    None,
                ),
                last_memory: sampled.memory,
            });
            state.queue_checked_at = Some(boottime_now());
            state
        };

        let mut distant = state_with_wait(Duration::from_mins(1));
        assert!(!distant.evaluate_queue(&sample, &slot).unwrap());
        assert_eq!(distant.queue.len(), 1);
        distant.queue_checked_at = None;
        assert!(distant.evaluate_queue(&sample, &slot).unwrap());
        assert!(distant.queue.is_empty());

        let mut near = state_with_wait(Duration::from_millis(45));
        assert!(near.evaluate_queue(&sample, &slot).unwrap());
        assert!(matches!(
            near.queue_results.values().next(),
            Some(QueueResolution::Admitted { .. })
        ));
    }

    #[test]
    fn self_promotion_before_second_slot_error_does_not_leak_reservation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().to_path_buf();
        let reservations = Arc::new(Reservations::new());
        let capacity_open = Arc::new(AtomicBool::new(false));
        let promote_phase = Arc::new(AtomicBool::new(false));
        let slot_calls = Arc::new(AtomicUsize::new(0));

        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        let (t1, rx1) = spawn_waiter(
            &reservations,
            &state_dir,
            id1,
            &capacity_open,
            &promote_phase,
            &slot_calls,
            None,
        );
        rx1.recv_timeout(Duration::from_secs(2))
            .expect("waiter 1 queued");

        // Block waiter 2 inside on_queued so waiter 2 is in the queue at index
        // 1 while only waiter 1 can evaluate the queue when capacity returns.
        let (unblock_w2_tx, unblock_w2_rx) = std::sync::mpsc::channel();
        let (t2, rx2) = spawn_waiter(
            &reservations,
            &state_dir,
            id2,
            &capacity_open,
            &promote_phase,
            &slot_calls,
            Some(unblock_w2_rx),
        );
        rx2.recv_timeout(Duration::from_secs(2))
            .expect("waiter 2 queued");

        capacity_open.store(true, Ordering::SeqCst);
        reservations.changed.notify_all();

        let r1 = t1.join().expect("t1 join");
        assert_eq!(r1.expect("waiter 1 must receive its admission"), "admitted");

        unblock_w2_tx.send(()).expect("unblock waiter 2");
        let r2 = t2.join().expect("t2 join");
        assert!(
            r2.is_err(),
            "waiter 2 should fail with simulated slot error"
        );
        assert_aborted_cleanly(&reservations, &state_dir, id2);
    }

    #[test]
    fn peer_promotion_before_second_slot_error_wakes_promoted_waiter() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().to_path_buf();
        let reservations = Arc::new(Reservations::new());
        let capacity_open = Arc::new(AtomicBool::new(false));
        let promote_phase = Arc::new(AtomicBool::new(false));
        let slot_calls = Arc::new(AtomicUsize::new(0));

        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        // Block waiter 1 inside on_queued so waiter 2 runs evaluate_queue,
        // promotes waiter 1, and fails on its own slot acquisition.
        let (unblock_w1_tx, unblock_w1_rx) = std::sync::mpsc::channel();
        let (t1, rx1) = spawn_waiter(
            &reservations,
            &state_dir,
            id1,
            &capacity_open,
            &promote_phase,
            &slot_calls,
            Some(unblock_w1_rx),
        );
        rx1.recv_timeout(Duration::from_secs(2))
            .expect("waiter 1 queued");

        let (t2, rx2) = spawn_waiter(
            &reservations,
            &state_dir,
            id2,
            &capacity_open,
            &promote_phase,
            &slot_calls,
            None,
        );
        rx2.recv_timeout(Duration::from_secs(2))
            .expect("waiter 2 queued");

        capacity_open.store(true, Ordering::SeqCst);
        reservations.changed.notify_all();

        let r2 = t2.join().expect("t2 join");
        assert!(
            r2.is_err(),
            "waiter 2 should fail with simulated slot error"
        );

        unblock_w1_tx.send(()).expect("unblock waiter 1");
        let r1 = t1.join().expect("t1 join");
        assert_eq!(r1.expect("waiter 1 must receive its admission"), "admitted");
        assert_aborted_cleanly(&reservations, &state_dir, id2);
    }

    #[test]
    fn migrated_service_cgroup_aborts_queued_wait_instead_of_promoting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().to_path_buf();
        let reservations = Arc::new(Reservations::new());
        let migrated = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let id = Uuid::new_v4();

        let handle = {
            let reservations = Arc::clone(&reservations);
            let state_dir = state_dir.clone();
            let migrated = Arc::clone(&migrated);
            thread::spawn(move || {
                reservations
                    .admit_or_wait(
                        &state_dir,
                        id,
                        None,
                        NonZeroU64::new(80 * MIB).expect("nonzero"),
                        None,
                        try_acquire_shared_slot(&state_dir).expect("slot"),
                        5_000,
                        || {
                            if migrated.load(Ordering::SeqCst) {
                                // Service migrated to a wider sibling scope.
                                Ok(sample_for_cgroup("/slice/wider.scope", 512, 480))
                            } else {
                                Ok(sample_for_cgroup("/slice/tight.scope", 128, 40))
                            }
                        },
                        |_| {
                            let _ = tx.send(());
                        },
                    )
                    .map(|_| "unexpected_outcome")
            })
        };

        rx.recv_timeout(Duration::from_secs(2))
            .expect("waiter queued");
        migrated.store(true, Ordering::SeqCst);
        reservations.changed.notify_all();

        let err = handle
            .join()
            .expect("thread join")
            .expect_err("migrated cgroup must abort queued wait");
        assert!(
            format!("{err:#}").contains("/slice/tight.scope"),
            "error should name the original cgroup: {err:#}"
        );
        assert_aborted_cleanly(&reservations, &state_dir, id);
        let raw = fs::read(state_dir.join(format!("{id}.json"))).expect("saved receipt");
        let receipt: Receipt = serde_json::from_slice(&raw).expect("parse receipt");
        assert_eq!(
            receipt.boundary.expect("boundary").cgroup,
            "/slice/tight.scope"
        );
    }

    fn sample_with_high_mib(high_mib: u64) -> MemorySample {
        let high = high_mib * MIB;
        let max = 256 * MIB;
        let used = 16 * MIB;
        let mut mem = Memory {
            total_memory_bytes: Some(4 * 1024 * MIB),
            available_bytes: 2 * 1024 * MIB,
            reserve_bytes: 256 * MIB,
            inherited_limit: high.min(max),
            cgroup_free_bytes: high.min(max).saturating_sub(used),
            reserved_bytes: 0,
            reserved_used_bytes: 0,
            headroom_bytes: 0,
            binding_limit: None,
            static_limit: None,
            limits: vec![GroupLimit {
                path: "/pool/job.scope".to_owned(),
                max_bytes: Some(max),
                high_bytes: Some(high),
                current_bytes: used,
                reclaimable_bytes: None,
            }],
        };
        mem.apply_reservation(Reserved::default(), None);
        MemorySample {
            memory: mem,
            cgroup: "/pool/job.scope".to_owned(),
            total_memory_bytes: 4 * 1024 * MIB,
        }
    }

    fn admit_now<'a>(
        reservations: &'a Reservations,
        state_dir: &Path,
        need_mib: u64,
        sample: impl Fn() -> Result<MemorySample>,
    ) -> ReservationGuard<'a> {
        match reservations
            .admit_or_wait(
                state_dir,
                Uuid::new_v4(),
                None,
                NonZeroU64::new(need_mib * MIB).expect("nonzero"),
                None,
                try_acquire_shared_slot(state_dir).expect("slot"),
                0,
                sample,
                |_| {},
            )
            .expect("admit")
        {
            AdmitOutcome::Admitted { guard, .. } => guard,
            _ => panic!("expected immediate admission"),
        }
    }

    fn spawn_high_waiter<T: Send + 'static>(
        reservations: &Arc<Reservations>,
        state_dir: &Path,
        id: Uuid,
        need_mib: u64,
        high_mib: &Arc<std::sync::atomic::AtomicU64>,
        expected_reason: WaitReason,
        map_outcome: impl FnOnce(AdmitOutcome<'_>) -> T + Send + 'static,
    ) -> (thread::JoinHandle<Result<T>>, std::sync::mpsc::Receiver<()>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let reservations = Arc::clone(reservations);
        let state_dir = state_dir.to_path_buf();
        let high_mib = Arc::clone(high_mib);
        let handle = thread::spawn(move || {
            reservations
                .admit_or_wait(
                    &state_dir,
                    id,
                    None,
                    NonZeroU64::new(need_mib * MIB).expect("nonzero"),
                    None,
                    try_acquire_shared_slot(&state_dir).expect("slot"),
                    60_000,
                    move || Ok(sample_with_high_mib(high_mib.load(Ordering::SeqCst))),
                    |info| {
                        assert_eq!(info.reason, expected_reason);
                        let _ = tx.send(());
                    },
                )
                .map(map_outcome)
        });
        (handle, rx)
    }

    #[test]
    fn tightened_memory_high_defers_impossible_waiter_and_unblocks_smaller_waiter() {
        use std::sync::atomic::AtomicU64;

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().to_path_buf();
        let reservations = Arc::new(Reservations::new());
        let high_mib = Arc::new(AtomicU64::new(128));
        let make_sample = || Ok(sample_with_high_mib(high_mib.load(Ordering::SeqCst)));

        let r1_guard = admit_now(&reservations, &state_dir, 50, make_sample);

        let l1_id = Uuid::new_v4();
        let (l1_handle, l1_q_rx) = spawn_high_waiter(
            &reservations,
            &state_dir,
            l1_id,
            80,
            &high_mib,
            WaitReason::Memory,
            |outcome| match outcome {
                AdmitOutcome::WaitDeferred {
                    receipt,
                    finalizing,
                } => {
                    drop(finalizing);
                    receipt
                }
                _ => panic!("expected L1 deferred when memory.high tightened"),
            },
        );
        l1_q_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("L1 queued");

        admit_now(&reservations, &state_dir, 20, make_sample).release();

        let (s2_handle, s2_q_rx) = spawn_high_waiter(
            &reservations,
            &state_dir,
            Uuid::new_v4(),
            40,
            &high_mib,
            WaitReason::Queue,
            |outcome| match outcome {
                AdmitOutcome::Admitted { guard, wait, .. } => {
                    assert_eq!(wait.expect("wait").resolution, WaitResolution::Admitted);
                    guard.release();
                    "admitted"
                }
                _ => panic!("expected S2 admitted once impossible L1 is deferred"),
            },
        );
        s2_q_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("S2 queued behind L1");

        high_mib.store(64, Ordering::SeqCst);
        r1_guard.release();

        let l1_receipt = l1_handle.join().expect("L1 join").expect("L1 deferred");
        l1_receipt.validate(l1_id).expect("valid L1 receipt");
        assert_eq!(
            l1_receipt.outcome,
            Outcome::Deferred {
                reason: Reason::Memory
            }
        );
        assert_eq!(
            l1_receipt.wait.as_ref().expect("wait").resolution,
            WaitResolution::Deferred
        );
        assert_eq!(
            l1_receipt
                .memory
                .static_limit
                .as_ref()
                .map(|l| (l.kind, l.limit_bytes)),
            Some((crate::receipt::LimitKind::MemoryHigh, 64 * MIB))
        );
        assert!(l1_receipt.to_string().contains(
            "The cgroup memory.high throttle became smaller than the request while it waited."
        ));
        let explain = crate::view::ExplainReport::from_inspect(
            &crate::view::InspectOutput::from_receipt(l1_receipt, None),
        );
        assert!(
            explain
                .next_step
                .contains("Lower --need-mib or raise memory.high")
        );
        assert!(
            !explain
                .next_step
                .contains("Wait for memory or reservations")
        );
        assert_eq!(
            s2_handle.join().expect("S2 join").expect("S2 admitted"),
            "admitted"
        );
    }

    #[test]
    fn tightened_memory_high_preserves_busy_wait_reason_on_early_deferral() {
        use std::sync::atomic::AtomicU64;

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().to_path_buf();
        let reservations = Arc::new(Reservations::new());
        let high_mib = Arc::new(AtomicU64::new(128));
        let id = Uuid::new_v4();
        let (q_tx, q_rx) = std::sync::mpsc::channel();

        let handle = {
            let reservations = Arc::clone(&reservations);
            let state_dir = state_dir.clone();
            let high_mib = Arc::clone(&high_mib);
            thread::spawn(move || {
                reservations
                    .admit_or_wait_with_slot(
                        &state_dir,
                        id,
                        None,
                        NonZeroU64::new(80 * MIB).expect("nonzero"),
                        None,
                        None,
                        60_000,
                        move || Ok(sample_with_high_mib(high_mib.load(Ordering::SeqCst))),
                        || Ok(None),
                        |info| {
                            assert_eq!(info.reason, WaitReason::Busy);
                            let _ = q_tx.send(());
                        },
                    )
                    .map(|outcome| match outcome {
                        AdmitOutcome::WaitDeferred {
                            receipt,
                            finalizing,
                        } => {
                            drop(finalizing);
                            receipt
                        }
                        _ => panic!("expected early deferral when memory.high tightened"),
                    })
            })
        };
        q_rx.recv_timeout(Duration::from_secs(2))
            .expect("busy waiter queued");

        high_mib.store(64, Ordering::SeqCst);
        reservations.changed.notify_all();

        let receipt = handle.join().expect("join").expect("deferred receipt");
        receipt.validate(id).expect("valid deferred receipt");
        assert_eq!(
            receipt.outcome,
            Outcome::Deferred {
                reason: Reason::Memory
            }
        );
        let wait = receipt.wait.expect("wait record");
        assert_eq!(wait.resolution, WaitResolution::Deferred);
        assert_eq!(wait.reason, WaitReason::Busy);
    }

    #[test]
    fn cancel_subtree_finds_nested_descendants_and_blocks_new_children() {
        let mut state = ReservationState::default();
        let mut push_node = |parent_id, stopping: bool| {
            let id = Uuid::new_v4();
            state.nodes.push(ReservationNode {
                id,
                parent_id,
                bytes: NonZeroU64::new(MIB).unwrap(),
                child: None,
                pidfd: None,
                cgroup: None,
                stop_fd: None,
                boundary: None,
                enforced_limits: Vec::new(),
                sampled_at_unix_ms: 0,
                memory: None,
                wait: None,
                lifecycle: NodeLifecycle::Running,
                grace_deadline: stopping.then(Instant::now),
            });
            id
        };
        let root = push_node(None, true);
        let child = push_node(Some(root), false);
        let grandchild = push_node(Some(child), false);
        let unrelated = push_node(None, false);

        let subtree = state.collect_subtree_node_ids(root);
        assert!(
            subtree.contains(&root) && subtree.contains(&child) && subtree.contains(&grandchild)
        );
        assert!(!subtree.contains(&unrelated));
        assert!(state.ensure_parent_active(Some(grandchild)).is_err());
        assert!(state.ensure_parent_active(Some(unrelated)).is_ok());

        // A resolved parent that later becomes finalizing or exits must still be refused.
        state.mark_exited(unrelated);
        assert!(state.ensure_parent_active(Some(unrelated)).is_err());
        state.release(unrelated);
        assert!(state.ensure_parent_active(Some(unrelated)).is_err());
    }

    #[test]
    fn nested_admission_refuses_when_resolved_parent_stops_or_exits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reservations = Reservations::new();
        let parent_id = Uuid::new_v4();
        {
            let mut state = reservations.inner.lock().expect("lock");
            state.nodes.push(ReservationNode {
                id: parent_id,
                parent_id: None,
                bytes: NonZeroU64::new(40 * MIB).unwrap(),
                child: None,
                pidfd: None,
                cgroup: None,
                stop_fd: None,
                boundary: None,
                enforced_limits: Vec::new(),
                sampled_at_unix_ms: 0,
                memory: None,
                wait: None,
                lifecycle: NodeLifecycle::Running,
                grace_deadline: Some(Instant::now()),
            });
        }
        let sample = || Ok(sample_with_free(200));
        let slot = || File::create(dir.path().join("slot")).expect("slot");

        // Parent is being cancelled: refuse nested admission.
        let err = reservations
            .admit_or_wait(
                dir.path(),
                Uuid::new_v4(),
                Some(parent_id),
                NonZeroU64::new(10 * MIB).unwrap(),
                None,
                Some(slot()),
                0,
                sample,
                |_| {},
            )
            .err()
            .expect("stopping parent must refuse");
        assert!(err.to_string().contains("stopping"));

        // Parent transitioned to finalizing (grace_deadline cleared) then released: still refuse.
        reservations.mark_exited(parent_id);
        assert!(
            reservations
                .admit_or_wait(
                    dir.path(),
                    Uuid::new_v4(),
                    Some(parent_id),
                    NonZeroU64::new(10 * MIB).unwrap(),
                    None,
                    Some(slot()),
                    0,
                    sample,
                    |_| {},
                )
                .is_err()
        );
        reservations.release(parent_id);
        assert!(
            reservations
                .admit_or_wait(
                    dir.path(),
                    Uuid::new_v4(),
                    Some(parent_id),
                    NonZeroU64::new(10 * MIB).unwrap(),
                    None,
                    Some(slot()),
                    0,
                    sample,
                    |_| {},
                )
                .is_err()
        );
    }
}

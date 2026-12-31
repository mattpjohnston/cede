//! Live Linux workload views, announcements and queued wait receipts.
use super::read_limits_for_cgroup_path;
use crate::{
    receipt::{
        BindingLimit, Boundary, CURRENT_SCHEMA, GroupLimit, GuardRecord, HoldRecord, LimitKind,
        Memory, Outcome, Reason, Receipt, VmMemory, WaitReason, WaitRecord, WaitResolution,
    },
    view::{ActionPermission, QueueWaitView, WorkloadState, WorkloadView},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, num::NonZeroU64};
use uuid::Uuid;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct InspectReply {
    pub view: WorkloadView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Receipt>,
}

pub struct QueueAnnouncement {
    pub id: Uuid,
    pub reason: WaitReason,
    pub hold: Option<HoldRecord>,
    pub deadline_unix_ms: u64,
    pub binding_limit: Option<BindingLimit>,
    pub vms: Option<Box<VmMemory>>,
}

impl QueueAnnouncement {
    pub fn waits_for_host_memory(&self) -> bool {
        self.hold.is_none()
            && self.reason == WaitReason::Memory
            && self
                .binding_limit
                .as_ref()
                .is_some_and(|b| b.kind == LimitKind::HostMemory)
    }

    pub fn format_queued_line(&self) -> String {
        let mut line = if let Some(hold) = &self.hold {
            format!(
                "cede: queued until Unix time {} ms {}",
                self.deadline_unix_ms,
                hold.queued_detail()
            )
        } else if self.reason == WaitReason::Memory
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
        };
        if let Some(vm) = self.vms.as_deref() {
            let show_held = self.waits_for_host_memory();
            for msg in [
                show_held.then(|| vm.held_sentence()).flatten(),
                vm.uncounted_sentence(),
            ]
            .into_iter()
            .flatten()
            {
                line.push(' ');
                line.push_str(&msg);
            }
        }
        line
    }
}

pub(super) struct ActiveWorkload<'a> {
    pub id: Uuid,
    pub state: WorkloadState,
    pub facts: crate::view::WorkloadFacts,
    pub paused: bool,
    pub guard: Option<GuardRecord>,
    pub requested_bytes: NonZeroU64,
    pub memory: Option<&'a Memory>,
    pub boundary: Option<&'a Boundary>,
    pub wait: Option<&'a WaitRecord>,
    pub hold: Option<&'a HoldRecord>,
    pub child: Option<(u32, u64)>,
    pub can_cancel: bool,
}

pub(super) struct QueuedWorkload<'a> {
    pub id: Uuid,
    pub requested_bytes: NonZeroU64,
    pub queued_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    pub wait_ms: u64,
    pub reason: WaitReason,
    pub hold: Option<&'a HoldRecord>,
    pub sampled_at_unix_ms: u64,
    pub memory: &'a Memory,
    pub boundary: &'a Boundary,
}

#[derive(Clone, Copy)]
pub(super) enum WaitOutcome {
    Cancelled,
    Aborted,
    Deferred,
    Expired(Reason),
}

pub(super) fn live_limits(
    boundary: Option<&Boundary>,
    fallback: &[GroupLimit],
) -> (Vec<GroupLimit>, bool) {
    boundary
        .and_then(|b| read_limits_for_cgroup_path(&b.cgroup).ok())
        .map_or_else(|| (fallback.to_vec(), false), |limits| (limits, true))
}

pub(super) fn refresh_view_limits(
    view: &mut WorkloadView,
    cache: &mut BTreeMap<String, Option<Vec<GroupLimit>>>,
) {
    let cached = view.boundary.as_ref().and_then(|b| {
        cache
            .entry(b.cgroup.clone())
            .or_insert_with(|| read_limits_for_cgroup_path(&b.cgroup).ok())
            .as_ref()
    });
    if let Some(limits) = cached {
        view.enforced_limits.clone_from(limits);
    }
    view.stale = cached.is_none();
}

pub(super) fn active_view(
    workload: &ActiveWorkload<'_>,
    host: &str,
    actor: u32,
    now_ms: u64,
) -> WorkloadView {
    let mut permissions = vec![ActionPermission::Inspect, ActionPermission::Explain];
    if workload.can_cancel {
        permissions.push(ActionPermission::Cancel);
    }
    WorkloadView {
        id: workload.id,
        host: host.to_owned(),
        actor,
        observed_at_unix_ms: now_ms,
        stale: true,
        state: workload.state,
        facts: workload.facts.clone(),
        paused: workload.paused.then_some(true),
        permissions,
        requested_bytes: workload.requested_bytes,
        enforced_limits: workload.memory.map_or_else(Vec::new, |m| m.limits.clone()),
        binding_limit: workload.memory.and_then(|m| m.binding_limit.clone()),
        static_limit: workload.memory.and_then(|m| m.static_limit.clone()),
        boundary: workload.boundary.cloned(),
        pid: workload.child.map(|(p, _)| p),
        start_time_ticks: workload.child.map(|(_, s)| s),
        queue: None,
        wait: workload.wait.cloned(),
        outcome: None,
        hold: workload.hold.cloned(),
        termination: None,
        guard: workload.guard,
        stopped_on_disconnect: false,
    }
}

pub(super) fn starting_snapshot(
    workload: &ActiveWorkload<'_>,
    host: &str,
    actor: u32,
    sampled_at_unix_ms: u64,
) -> Option<Receipt> {
    Some(Receipt {
        schema: CURRENT_SCHEMA,
        id: workload.id,
        host: host.to_owned(),
        uid: actor,
        sampled_at_unix_ms,
        recorded_at_unix_ms: sampled_at_unix_ms,
        requested_bytes: workload.requested_bytes,
        memory: workload.memory?.clone(),
        recheck_memory: None,
        boundary: Some(workload.boundary?.clone()),
        wait: workload.wait.cloned(),
        outcome: Outcome::Uncollected,
        hold: workload.hold.cloned(),
        termination: None,
        guard: None,
        stopped_on_disconnect: false,
        service: true,
        key: None,
        label: None,
        vm: false,
        process: None,
        peak: None,
    })
}

pub(super) fn queued_view(
    queued: &QueuedWorkload<'_>,
    queue_position: usize,
    host: &str,
    actor: u32,
    now_ms: u64,
) -> WorkloadView {
    let mut view = WorkloadView::from_receipt(queued_snapshot(queued, host, actor));
    view.observed_at_unix_ms = now_ms;
    view.stale = true;
    view.permissions.push(ActionPermission::Cancel);
    view.queue = Some(QueueWaitView {
        reason: queued.reason,
        hold: queued.hold.cloned(),
        queued_at_unix_ms: queued.queued_at_unix_ms,
        deadline_unix_ms: queued.deadline_unix_ms,
        wait_ms: queued.wait_ms,
        queue_position,
        sampled_at_unix_ms: queued.sampled_at_unix_ms,
        headroom_bytes: queued.memory.headroom_bytes,
        reserved_bytes: queued.memory.reserved_bytes,
        reserved_used_bytes: queued.memory.reserved_used_bytes,
        binding_limit: queued.memory.binding_limit.clone(),
    });
    view
}

pub(super) fn queued_snapshot(queued: &QueuedWorkload<'_>, host: &str, actor: u32) -> Receipt {
    Receipt {
        schema: CURRENT_SCHEMA,
        id: queued.id,
        host: host.to_owned(),
        uid: actor,
        sampled_at_unix_ms: queued.sampled_at_unix_ms,
        recorded_at_unix_ms: queued.queued_at_unix_ms,
        requested_bytes: queued.requested_bytes,
        memory: queued.memory.clone(),
        recheck_memory: None,
        boundary: Some(queued.boundary.clone()),
        wait: None,
        outcome: Outcome::Queued {
            reason: queued.reason,
        },
        hold: queued.hold.cloned(),
        termination: None,
        guard: None,
        stopped_on_disconnect: false,
        service: true,
        key: None,
        label: None,
        vm: false,
        process: None,
        peak: None,
    }
}

pub(super) fn finalizing_view(
    receipt: &Receipt,
    host: &str,
    actor: u32,
    now_ms: u64,
) -> WorkloadView {
    let mut view = WorkloadView::from_receipt(receipt.clone());
    host.clone_into(&mut view.host);
    view.actor = actor;
    view.observed_at_unix_ms = now_ms;
    view.stale = true;
    view
}

pub(super) fn wait_receipt(
    queued: &QueuedWorkload<'_>,
    host: String,
    uid: u32,
    now_ms: u64,
    end: WaitOutcome,
) -> Receipt {
    let (resolution, outcome) = match end {
        WaitOutcome::Cancelled => (WaitResolution::Cancelled, Outcome::Cancelled),
        WaitOutcome::Aborted => (
            WaitResolution::Aborted,
            Outcome::Deferred {
                reason: Reason::Aborted,
            },
        ),
        WaitOutcome::Deferred => (
            WaitResolution::Deferred,
            Outcome::Deferred {
                reason: Reason::Memory,
            },
        ),
        WaitOutcome::Expired(reason) => (WaitResolution::Expired, Outcome::Deferred { reason }),
    };
    let min_end = if resolution == WaitResolution::Expired {
        queued.deadline_unix_ms
    } else {
        queued.queued_at_unix_ms
    };
    let wait = WaitRecord {
        queued_at_unix_ms: queued.queued_at_unix_ms,
        deadline_unix_ms: queued.deadline_unix_ms,
        wait_ms: queued.wait_ms,
        ended_at_unix_ms: now_ms.max(min_end),
        reason: queued.reason,
        resolution,
    };
    let hold = match end {
        WaitOutcome::Expired(Reason::Busy)
        | WaitOutcome::Cancelled
        | WaitOutcome::Aborted
        | WaitOutcome::Deferred => queued.hold.cloned(),
        WaitOutcome::Expired(_) => None,
    };
    Receipt {
        schema: CURRENT_SCHEMA,
        id: queued.id,
        uid,
        host,
        sampled_at_unix_ms: queued.sampled_at_unix_ms,
        recorded_at_unix_ms: now_ms,
        requested_bytes: queued.requested_bytes,
        memory: queued.memory.clone(),
        recheck_memory: None,
        boundary: Some(queued.boundary.clone()),
        wait: Some(wait),
        outcome,
        hold,
        termination: None,
        guard: None,
        stopped_on_disconnect: false,
        service: true,
        key: None,
        label: None,
        vm: false,
        process: None,
        peak: None,
    }
}

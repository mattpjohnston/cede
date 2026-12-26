//! Pure translation from scheduler state to receipts, workload views, and control replies.
use super::{
    ControlAction,
    owner::{ControlWaiter, OwnerJob, PendingControl, SampleSnapshot},
};
use crate::{
    linux::workload::{
        ActiveWorkload, InspectReply, QueuedWorkload, WaitOutcome, active_view, finalizing_view,
        queued_snapshot, queued_view, starting_snapshot, wait_receipt,
    },
    receipt::{
        Boundary, CURRENT_SCHEMA, Memory, Outcome as ReceiptOutcome, Reason, Receipt,
        Reserved as ReceiptReserved, WaitReason, WaitResolution, now_unix_ms,
    },
    view::{ActionPermission, CancelReport, WorkloadState, WorkloadView},
};
use cede::scheduler::{
    ControlSnapshot, JobId, JobPhase, JobView, Outcome as SchedOutcome, PoolId,
    Reserved as SchedReserved, SavePhase, SchedulerState,
};
use std::{collections::BTreeMap, num::NonZeroU64};
use uuid::Uuid;

pub(super) fn to_receipt_reserved(reserved: SchedReserved) -> ReceiptReserved {
    ReceiptReserved {
        bytes: reserved.bytes,
        used_bytes: reserved.used_bytes,
    }
}

fn receipt_outcome_from_scheduler(outcome: SchedOutcome) -> ReceiptOutcome {
    match outcome {
        SchedOutcome::Exited(code) => ReceiptOutcome::Exited { code },
        SchedOutcome::Signaled(signal) => ReceiptOutcome::Signaled { signal },
        SchedOutcome::LaunchFailed => ReceiptOutcome::LaunchFailed,
        SchedOutcome::Cancelled => ReceiptOutcome::Cancelled,
        SchedOutcome::Aborted => ReceiptOutcome::Deferred {
            reason: Reason::Aborted,
        },
        SchedOutcome::Deferred(reason) | SchedOutcome::Expired(reason) => {
            ReceiptOutcome::Deferred {
                reason: Reason::from(reason),
            }
        }
        SchedOutcome::Uncollected => ReceiptOutcome::Uncollected,
    }
}

pub(super) fn build_memory_and_boundary(
    latest_sample: Option<&SampleSnapshot>,
    meta: &OwnerJob,
    reserved: SchedReserved,
) -> (Memory, Boundary, u64) {
    if let Some(snapshot) = latest_sample {
        let sample = &snapshot.memory_sample;
        let leaf_limited = sample
            .memory
            .limits
            .first()
            .is_some_and(|group| group.path == sample.cgroup);
        let boundary = Boundary::inherited_with_requested_limit(
            sample.cgroup.clone(),
            leaf_limited,
            meta.limit_bytes,
        );
        let mut memory = sample.memory.clone();
        memory.apply_reservation(to_receipt_reserved(reserved), Some(&boundary));
        (memory, boundary, snapshot.sampled_at_unix_ms)
    } else {
        let memory = meta
            .last_memory
            .clone()
            .expect("job must have prior memory sample");
        let boundary = meta
            .last_boundary
            .clone()
            .expect("job must have prior boundary");
        (memory, boundary, meta.last_sampled_at_unix_ms)
    }
}

pub(super) fn update_queued_snapshots(
    state: &SchedulerState,
    latest_sample: Option<&SampleSnapshot>,
    jobs: &mut BTreeMap<JobId, OwnerJob>,
) {
    let Some(snapshot) = latest_sample else {
        return;
    };
    let sample = &snapshot.memory_sample;
    let leaf_limited = sample
        .memory
        .limits
        .first()
        .is_some_and(|group| group.path == sample.cgroup);
    for (&id, job) in state.jobs() {
        if let JobPhase::Queued(queued) = &job.phase
            && let Some(meta) = jobs.get_mut(&id)
        {
            let boundary = Boundary::inherited_with_requested_limit(
                sample.cgroup.clone(),
                leaf_limited,
                meta.limit_bytes,
            );
            let mut memory = sample.memory.clone();
            memory.apply_reservation(to_receipt_reserved(job.reserved), Some(&boundary));
            meta.last_memory = Some(memory);
            meta.last_boundary = Some(boundary);
            meta.last_sampled_at_unix_ms = snapshot.sampled_at_unix_ms;
            meta.last_wait_reason = Some(WaitReason::from(queued.reason));
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn build_receipt(
    state: &SchedulerState,
    latest_sample: Option<&SampleSnapshot>,
    host: &str,
    uid: u32,
    jobs: &mut BTreeMap<JobId, OwnerJob>,
    id: JobId,
    phase: SavePhase,
    outcome: SchedOutcome,
    reserved: SchedReserved,
) -> Option<(Receipt, Option<NonZeroU64>, bool)> {
    let now_ms = now_unix_ms().unwrap_or(0);
    let latest_cgroup = latest_sample.map(|snapshot| snapshot.memory_sample.cgroup.clone());
    let (memory_fallback, boundary_fallback, sampled_fallback) = {
        let meta = jobs.get(&id)?;
        let use_cached = phase == SavePhase::Uncollected
            || meta.live.is_some()
            || matches!(
                outcome,
                SchedOutcome::Cancelled | SchedOutcome::Aborted | SchedOutcome::Expired(_)
            )
            || meta.uncollected_receipt.is_some();
        if use_cached
            && let (Some(memory), Some(boundary)) = (&meta.last_memory, &meta.last_boundary)
        {
            (
                memory.clone(),
                boundary.clone(),
                meta.last_sampled_at_unix_ms,
            )
        } else {
            build_memory_and_boundary(latest_sample, meta, reserved)
        }
    };
    let sched_wait_reason = state
        .jobs()
        .get(&id)
        .and_then(|job| job.wait_reason)
        .map(WaitReason::from);
    let meta = jobs.get_mut(&id)?;
    let mut refused_scoped_limit = None;
    let started_job = meta.uncollected_receipt.is_some();
    let receipt = match phase {
        SavePhase::Uncollected => {
            let mut memory = memory_fallback;
            let boundary = boundary_fallback;
            memory.apply_reservation(to_receipt_reserved(reserved), Some(&boundary));
            let receipt = Receipt {
                schema: CURRENT_SCHEMA,
                id: meta.uuid,
                uid,
                host: host.to_owned(),
                sampled_at_unix_ms: sampled_fallback,
                recorded_at_unix_ms: now_ms.max(sampled_fallback),
                requested_bytes: meta.requested_bytes,
                memory: memory.clone(),
                recheck_memory: None,
                boundary: Some(boundary.clone()),
                wait: meta.wait_record.clone(),
                outcome: ReceiptOutcome::Uncollected,
            };
            meta.last_memory = Some(memory);
            meta.last_boundary = Some(boundary);
            meta.uncollected_receipt = Some(receipt.clone());
            receipt
        }
        SavePhase::Final => {
            if let Some(mut base) = meta.uncollected_receipt.clone() {
                base.recorded_at_unix_ms = now_ms.max(base.sampled_at_unix_ms);
                base.recheck_memory.clone_from(&meta.recheck_memory);
                base.outcome = receipt_outcome_from_scheduler(outcome);
                meta.finalizing_receipt = Some(base.clone());
                base
            } else {
                let mut memory = memory_fallback;
                let boundary = boundary_fallback;
                memory.apply_reservation(to_receipt_reserved(reserved), Some(&boundary));
                if outcome == SchedOutcome::Aborted
                    && meta.launch_error.is_none()
                    && latest_cgroup
                        .as_deref()
                        .is_some_and(|current| current != boundary.cgroup)
                {
                    meta.launch_error = Some(format!(
                        "The service left cgroup {} while the request was waiting. Nothing started.",
                        boundary.cgroup
                    ));
                }
                if let Some(queued_at) = meta.queued_at_unix_ms
                    && meta.wait_record.is_none()
                    && let Some(wait_outcome) = match outcome {
                        SchedOutcome::Cancelled => Some(WaitOutcome::Cancelled),
                        SchedOutcome::Aborted => Some(WaitOutcome::Aborted),
                        SchedOutcome::Deferred(_) => Some(WaitOutcome::Deferred),
                        SchedOutcome::Expired(reason) => {
                            Some(WaitOutcome::Expired(Reason::from(reason)))
                        }
                        _ => None,
                    }
                {
                    let queued = QueuedWorkload {
                        id: meta.uuid,
                        requested_bytes: meta.requested_bytes,
                        queued_at_unix_ms: queued_at,
                        deadline_unix_ms: meta.deadline_unix_ms.unwrap_or(queued_at),
                        wait_ms: meta.wait_ms,
                        reason: sched_wait_reason
                            .or(meta.last_wait_reason)
                            .unwrap_or(WaitReason::Memory),
                        sampled_at_unix_ms: sampled_fallback,
                        memory: &memory,
                        boundary: &boundary,
                    };
                    let receipt = wait_receipt(&queued, host.to_owned(), uid, now_ms, wait_outcome);
                    meta.finalizing_receipt = Some(receipt.clone());
                    return Some((receipt, None, false));
                }
                if matches!(
                    outcome,
                    SchedOutcome::Deferred(cede::WaitBlockReason::Memory)
                ) && meta.queued_at_unix_ms.is_none()
                    && meta
                        .limit_bytes
                        .is_some_and(|limit| meta.requested_bytes > limit)
                {
                    refused_scoped_limit = meta.limit_bytes;
                }
                let wait = meta.wait_record.clone().map(|mut existing| {
                    if matches!(outcome, SchedOutcome::Deferred(_)) {
                        existing.resolution = WaitResolution::Deferred;
                    }
                    existing
                });
                let recheck_memory = meta.recheck_memory.clone().map(|mut recheck| {
                    let recheck_reserved = recheck.reserved();
                    recheck.apply_reservation(recheck_reserved, Some(&boundary));
                    recheck
                });
                let receipt = Receipt {
                    schema: CURRENT_SCHEMA,
                    id: meta.uuid,
                    uid,
                    host: host.to_owned(),
                    sampled_at_unix_ms: sampled_fallback,
                    recorded_at_unix_ms: now_ms.max(sampled_fallback),
                    requested_bytes: meta.requested_bytes,
                    memory,
                    recheck_memory,
                    boundary: Some(boundary),
                    wait,
                    outcome: receipt_outcome_from_scheduler(outcome),
                };
                meta.finalizing_receipt = Some(receipt.clone());
                receipt
            }
        }
    };
    Some((receipt, refused_scoped_limit, started_job))
}

pub(super) fn build_job_view(
    state: &SchedulerState,
    jobs: &BTreeMap<JobId, OwnerJob>,
    id: JobId,
    host: &str,
    actor: u32,
    now_ms: u64,
) -> Option<(WorkloadView, Option<Receipt>, bool)> {
    let job = state.jobs().get(&id)?;
    let meta = jobs.get(&id)?;
    match &job.phase {
        JobPhase::Pending(_) => None,
        JobPhase::Queued(queued_info) => {
            let queue_position = state
                .queue(PoolId::DEFAULT)?
                .iter()
                .position(|&queued_id| queued_id == id)
                .map_or(1, |idx| idx + 1);
            let memory = meta.last_memory.as_ref()?;
            let boundary = meta.last_boundary.as_ref()?;
            let queued_at_unix_ms = meta.queued_at_unix_ms.unwrap_or(now_ms);
            let queued = QueuedWorkload {
                id: meta.uuid,
                requested_bytes: meta.requested_bytes,
                queued_at_unix_ms,
                deadline_unix_ms: meta.deadline_unix_ms.unwrap_or(queued_at_unix_ms),
                wait_ms: meta.wait_ms,
                reason: WaitReason::from(queued_info.reason),
                sampled_at_unix_ms: meta.last_sampled_at_unix_ms,
                memory,
                boundary,
            };
            let view = queued_view(&queued, queue_position, host, actor, now_ms);
            let snapshot = queued_snapshot(&queued, host, actor);
            Some((view, Some(snapshot), true))
        }
        JobPhase::Finalizing(.., false) => {
            let receipt = meta.finalizing_receipt.as_ref()?;
            let view = finalizing_view(receipt, host, actor, now_ms);
            Some((view, Some(receipt.clone()), false))
        }
        phase => {
            let view_kind = phase.view();
            let state = match view_kind {
                JobView::Running => WorkloadState::Running,
                JobView::CancelPending => WorkloadState::CancelPending,
                JobView::Unknown => WorkloadState::Unknown,
                _ => WorkloadState::Starting,
            };
            let can_cancel = view_kind.can_cancel() && meta.pidfd.is_some();
            let child = view_kind
                .can_cancel()
                .then(|| meta.live.as_ref().map(|live| (live.pid, live.start_ticks)))
                .flatten();
            let active = ActiveWorkload {
                id: meta.uuid,
                state,
                requested_bytes: meta.requested_bytes,
                memory: meta.last_memory.as_ref(),
                boundary: meta.last_boundary.as_ref(),
                wait: meta.wait_record.as_ref(),
                child,
                can_cancel,
            };
            let view = active_view(&active, host, actor, now_ms);
            let snapshot = (state == WorkloadState::Starting)
                .then(|| starting_snapshot(&active, host, actor, meta.last_sampled_at_unix_ms))
                .flatten();
            let needs_refresh = view_kind != JobView::Unknown;
            Some((view, snapshot, needs_refresh))
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn send_control_reply(
    state: &SchedulerState,
    jobs: &BTreeMap<JobId, OwnerJob>,
    waiter: ControlWaiter,
    snapshot: ControlSnapshot,
) {
    match (waiter.kind, snapshot) {
        (
            PendingControl::Status {
                host,
                actor,
                now_ms,
            },
            ControlSnapshot::Status {
                total_reserved,
                total_used,
                jobs: listed_jobs,
                ..
            },
        ) => {
            let mut workloads = Vec::with_capacity(listed_jobs.len());
            for (id, _) in listed_jobs {
                if let Some((view, _, needs_refresh)) =
                    build_job_view(state, jobs, id, &host, actor, now_ms)
                {
                    workloads.push((view, needs_refresh));
                }
            }
            let _ = waiter.control_tx.send(ControlAction::Status {
                total_reserved: ReceiptReserved {
                    bytes: total_reserved,
                    used_bytes: total_used,
                },
                workloads,
            });
        }
        (
            PendingControl::Inspect {
                id,
                host,
                actor,
                now_ms,
            },
            ControlSnapshot::Inspect(found),
        ) => {
            let reply = found.and_then(|_| {
                build_job_view(state, jobs, id, &host, actor, now_ms).map(
                    |(view, snapshot, needs_refresh)| {
                        (Box::new(InspectReply { view, snapshot }), needs_refresh)
                    },
                )
            });
            let _ = waiter.control_tx.send(ControlAction::Inspect(reply));
        }
        (
            PendingControl::Cancel {
                id,
                host,
                actor,
                now_ms,
                last_boundary,
                enforced_limits,
                live,
            },
            ControlSnapshot::CancelAccepted(_, view),
        ) => {
            let uuid = Uuid::from_u128(id.0);
            let (state, permissions, pid, start_time_ticks) = match view {
                JobView::CancelPending => (
                    WorkloadState::CancelPending,
                    vec![
                        ActionPermission::Inspect,
                        ActionPermission::Explain,
                        ActionPermission::Cancel,
                    ],
                    live.as_ref().map(|info| info.pid),
                    live.as_ref().map(|info| info.start_ticks),
                ),
                _ => (
                    WorkloadState::Cancelled,
                    vec![ActionPermission::Inspect, ActionPermission::Explain],
                    None,
                    None,
                ),
            };
            let report = CancelReport {
                id: uuid,
                host,
                actor,
                observed_at_unix_ms: now_ms,
                stale: true,
                state,
                permissions,
                enforced_limits,
                pid,
                start_time_ticks,
            };
            let _ = waiter
                .control_tx
                .send(ControlAction::CancelDone(Ok(Some((report, last_boundary)))));
        }
        (PendingControl::Cancel { id, .. }, ControlSnapshot::CancelRejected(_, reason)) => {
            let uuid = Uuid::from_u128(id.0);
            let reply = match reason.as_str() {
                "not found" => Ok(None),
                "already finished" => Err(anyhow::anyhow!(
                    "Workload {uuid} already finished. Nothing cancelled."
                )),
                "starting" => Err(anyhow::anyhow!(
                    "Workload {uuid} is starting and cannot be cancelled yet. Nothing cancelled."
                )),
                "no pid yet" => Err(anyhow::anyhow!(
                    "Workload {uuid} is waiting in the queue and has no process ID yet. Cede did not cancel the request."
                )),
                "expired" | "already expired" => Err(anyhow::anyhow!(
                    "Workload {uuid} already expired. Cede did not cancel the request."
                )),
                "already cancelled" => Err(anyhow::anyhow!(
                    "Workload {uuid} was already cancelled. Cede did not cancel the request."
                )),
                "already stopped waiting" => Err(anyhow::anyhow!(
                    "Workload {uuid} already stopped waiting. Cede did not cancel the request."
                )),
                "identity mismatch" => Err(anyhow::anyhow!(
                    "The target process identity does not match workload {uuid}. Nothing cancelled."
                )),
                "target process exited" => Err(anyhow::anyhow!(
                    "The target process for workload {uuid} is no longer running. Nothing cancelled."
                )),
                "no live process handle" => Err(anyhow::anyhow!(
                    "Cede does not hold a live process handle for workload {uuid}. Nothing cancelled."
                )),
                "worker died" => Err(anyhow::anyhow!(
                    "The request handler for workload {uuid} exited before finishing cancellation."
                )),
                other => Err(anyhow::anyhow!("{other}")),
            };
            let _ = waiter.control_tx.send(ControlAction::CancelDone(reply));
        }
        _ => {}
    }
}

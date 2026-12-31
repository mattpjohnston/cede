//! Pure translation from scheduler state to receipts, workload views, and control replies.
use super::{
    ControlAction, boottime_nanos,
    owner::{ControlWaiter, OwnerJob, PendingControl, SampleSnapshot},
};
use crate::{
    linux::{
        host::HostObservation,
        workload::{
            ActiveWorkload, InspectReply, QueuedWorkload, WaitOutcome, active_view,
            finalizing_view, queued_snapshot, queued_view, starting_snapshot, wait_receipt,
        },
    },
    receipt::{
        Boundary, BoundaryKind, CURRENT_SCHEMA, HoldRecord, Memory, Outcome as ReceiptOutcome,
        ProcessIdentity, Reason, Receipt, Reserved as ReceiptReserved, WaitReason, WaitResolution,
        now_unix_ms,
    },
    view::{
        ActionPermission, CancelReport, GuardHealth, HostChecks, WorkloadFacts, WorkloadState,
        WorkloadView,
    },
};
use cede::scheduler::{
    CancelSource, ControlSnapshot, JobId, JobPhase, JobView, Outcome as SchedOutcome, PoolId,
    Reserved as SchedReserved, SavePhase, SchedulerState,
};
use std::{collections::BTreeMap, num::NonZeroU64};
use uuid::Uuid;

#[derive(Clone)]
pub(super) struct JobReading {
    pub memory: Memory,
    pub boundary: Boundary,
    pub sampled_at_unix_ms: u64,
}

pub(super) fn to_receipt_reserved(reserved: SchedReserved) -> ReceiptReserved {
    ReceiptReserved {
        bytes: reserved.bytes,
        used_bytes: reserved.used_bytes,
    }
}

pub(super) fn receipt_outcome_from_scheduler(outcome: SchedOutcome) -> ReceiptOutcome {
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

pub(super) fn admitted_scope_reading(
    admission: &JobReading,
    scope_boundary: &Boundary,
) -> JobReading {
    let mut memory = admission.memory.clone();
    let boundary = match scope_boundary.kind {
        BoundaryKind::CreatedScope => scope_boundary.clone(),
        BoundaryKind::InheritedCgroup => {
            let leaf_limited = memory
                .limits
                .first()
                .is_some_and(|g| g.path == scope_boundary.cgroup);
            Boundary::inherited(scope_boundary.cgroup.clone(), leaf_limited)
        }
    };
    memory.apply_reservation(admission.memory.reserved(), Some(&boundary));
    JobReading {
        memory,
        boundary,
        sampled_at_unix_ms: admission.sampled_at_unix_ms,
    }
}

pub(super) fn sample_reading(
    snapshot: &SampleSnapshot,
    limit_bytes: Option<NonZeroU64>,
    reserved: SchedReserved,
) -> JobReading {
    let sample = &snapshot.memory_sample;
    let leaf_limited = sample
        .memory
        .limits
        .first()
        .is_some_and(|group| group.path == sample.cgroup);
    let boundary =
        Boundary::inherited_with_requested_limit(sample.cgroup.clone(), leaf_limited, limit_bytes);
    let mut memory = sample.memory.clone();
    // Record the reserve that this decision used, not the one from the sample.
    memory.reserve_bytes = reserved.host_reserve_bytes;
    memory.apply_reservation(to_receipt_reserved(reserved), Some(&boundary));
    JobReading {
        memory,
        boundary,
        sampled_at_unix_ms: snapshot.sampled_at_unix_ms,
    }
}

fn pause_error_for<'a>(
    obs: Option<&'a HostObservation>,
    last: Option<&'a HoldRecord>,
) -> Option<&'a str> {
    obs.and_then(|o| o.pause.as_ref().err().map(String::as_str))
        .or(match last {
            Some(HoldRecord::Paused { error, .. }) => error.as_deref(),
            _ => None,
        })
}

pub(super) fn update_queued_snapshots(
    state: &SchedulerState,
    latest_sample: Option<&SampleSnapshot>,
    latest_host_obs: Option<&HostObservation>,
    jobs: &mut BTreeMap<JobId, OwnerJob>,
) {
    let Some(snapshot) = latest_sample else {
        return;
    };
    for (&id, job) in state.jobs() {
        if let JobPhase::Queued(queued) = &job.phase
            && let Some(meta) = jobs.get_mut(&id)
        {
            meta.reading = Some(sample_reading(snapshot, meta.limit_bytes, job.reserved));
            meta.last_wait_reason = Some(WaitReason::from(queued.reason));
            let pause_error = pause_error_for(latest_host_obs, meta.last_hold.as_ref());
            let new_hold = HoldRecord::from_wait_block(queued.reason, pause_error);
            if !matches!(new_hold, Some(HoldRecord::Pacing)) || meta.last_hold.is_none() {
                meta.last_hold = new_hold;
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn build_receipt(
    state: &SchedulerState,
    latest_sample: Option<&SampleSnapshot>,
    latest_host_obs: Option<&HostObservation>,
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
    let sched_wait_reason = state.jobs().get(&id).and_then(|job| job.wait_reason);
    let stopped_before_launch = state
        .jobs()
        .get(&id)
        .is_some_and(|job| job.cancel_source() == Some(CancelSource::ClientDisconnect));
    let meta = jobs.get_mut(&id)?;
    let pause_error = pause_error_for(latest_host_obs, meta.last_hold.as_ref()).map(str::to_owned);
    let sched_hold =
        sched_wait_reason.and_then(|r| HoldRecord::from_wait_block(r, pause_error.as_deref()));
    let sched_wait_reason = sched_wait_reason.map(WaitReason::from);
    let mut refused_scoped_limit = None;
    let started_job = meta.uncollected_receipt.is_some();
    let receipt = match phase {
        SavePhase::Uncollected => {
            let mut reading = meta.reading.clone()?;
            reading
                .memory
                .apply_reservation(to_receipt_reserved(reserved), Some(&reading.boundary));
            let hold = meta
                .wait_record
                .as_ref()
                .filter(|w| w.reason == WaitReason::Busy)
                .and_then(|_| meta.last_hold.clone());
            let receipt = Receipt {
                schema: CURRENT_SCHEMA,
                id: meta.uuid,
                uid,
                host: host.to_owned(),
                sampled_at_unix_ms: reading.sampled_at_unix_ms,
                recorded_at_unix_ms: now_ms.max(reading.sampled_at_unix_ms),
                requested_bytes: meta.requested_bytes,
                memory: reading.memory.clone(),
                recheck_memory: None,
                boundary: Some(reading.boundary.clone()),
                wait: meta.wait_record.clone(),
                outcome: ReceiptOutcome::Uncollected,
                hold,
                termination: None,
                guard: None,
                stopped_on_disconnect: false,
                service: true,
                key: None,
                label: None,
                vm: false,
                process: meta.live.as_ref().map(|live| ProcessIdentity {
                    pid: live.pid,
                    start_time_ticks: live.start_ticks,
                }),
                peak: None,
            };
            meta.reading = Some(reading);
            meta.uncollected_receipt = Some(receipt.clone());
            receipt
        }
        SavePhase::Final => {
            if let Some(mut base) = meta.uncollected_receipt.clone() {
                base.recorded_at_unix_ms = now_ms.max(base.sampled_at_unix_ms);
                base.outcome = receipt_outcome_from_scheduler(outcome);
                base.process = None;
                base.termination.clone_from(&meta.termination);
                if matches!(
                    base.outcome,
                    ReceiptOutcome::Exited { .. } | ReceiptOutcome::Signaled { .. }
                ) {
                    base.peak = meta.peak;
                    base.guard = meta.guard_record(boottime_nanos() / 1_000_000);
                    if base.guard.is_some_and(|g| g.stopped) {
                        base.termination = None;
                    }
                    base.stopped_on_disconnect = meta.stopped_on_disconnect
                        && base.termination.is_none()
                        && !base.guard.is_some_and(|g| g.stopped);
                } else if matches!(base.outcome, ReceiptOutcome::LaunchFailed) {
                    base.stopped_on_disconnect = stopped_before_launch;
                }
                meta.finalizing_receipt = Some(base.clone());
                base
            } else {
                // Immediate deferrals and early queued deferrals are decided by
                // the current sample in this dispatch batch; every other receipt
                // uses the reading saved with the job when it was admitted or queued.
                let reading = if matches!(outcome, SchedOutcome::Deferred(_))
                    && meta.live.is_none()
                    && meta.wait_record.is_none()
                {
                    let fresh = sample_reading(latest_sample?, meta.limit_bytes, reserved);
                    meta.reading = Some(fresh.clone());
                    fresh
                } else {
                    let mut saved = meta.reading.clone()?;
                    saved
                        .memory
                        .apply_reservation(to_receipt_reserved(reserved), Some(&saved.boundary));
                    saved
                };
                let JobReading {
                    memory,
                    boundary,
                    sampled_at_unix_ms,
                } = reading;
                if outcome == SchedOutcome::Aborted && meta.launch_error.is_none() {
                    if state.is_stopping() {
                        meta.launch_error =
                            Some("The service is stopping. Nothing started.".to_owned());
                    } else if latest_cgroup
                        .as_deref()
                        .is_some_and(|current| current != boundary.cgroup)
                    {
                        meta.launch_error = Some(format!(
                            "The service left cgroup {} while the request was waiting. Nothing started.",
                            boundary.cgroup
                        ));
                    }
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
                    let wait_hold = match outcome {
                        SchedOutcome::Expired(reason) => {
                            HoldRecord::from_wait_block(reason, pause_error.as_deref())
                        }
                        SchedOutcome::Cancelled | SchedOutcome::Aborted => {
                            sched_hold.or_else(|| meta.last_hold.clone())
                        }
                        SchedOutcome::Deferred(_) => sched_hold,
                        _ => None,
                    };
                    let queued = QueuedWorkload {
                        id: meta.uuid,
                        requested_bytes: meta.requested_bytes,
                        queued_at_unix_ms: queued_at,
                        deadline_unix_ms: meta.deadline_unix_ms.unwrap_or(queued_at),
                        wait_ms: meta.wait_ms,
                        reason: sched_wait_reason
                            .or(meta.last_wait_reason)
                            .unwrap_or(WaitReason::Memory),
                        hold: wait_hold.as_ref(),
                        sampled_at_unix_ms,
                        memory: &memory,
                        boundary: &boundary,
                    };
                    let mut receipt =
                        wait_receipt(&queued, host.to_owned(), uid, now_ms, wait_outcome);
                    if matches!(wait_outcome, WaitOutcome::Cancelled) {
                        receipt.stopped_on_disconnect = stopped_before_launch;
                    }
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
                let hold = match outcome {
                    SchedOutcome::Deferred(reason) | SchedOutcome::Expired(reason) => {
                        HoldRecord::from_wait_block(reason, pause_error.as_deref())
                    }
                    _ => None,
                }
                .or_else(|| {
                    wait.as_ref()
                        .filter(|w| w.reason == WaitReason::Busy)
                        .and_then(|_| meta.last_hold.clone())
                });
                let receipt_outcome = receipt_outcome_from_scheduler(outcome);
                let stopped_on_disconnect = matches!(receipt_outcome, ReceiptOutcome::LaunchFailed)
                    && stopped_before_launch;
                let receipt = Receipt {
                    schema: CURRENT_SCHEMA,
                    id: meta.uuid,
                    uid,
                    host: host.to_owned(),
                    sampled_at_unix_ms,
                    recorded_at_unix_ms: now_ms.max(sampled_at_unix_ms),
                    requested_bytes: meta.requested_bytes,
                    memory,
                    recheck_memory: None,
                    boundary: Some(boundary),
                    wait,
                    outcome: receipt_outcome,
                    hold,
                    termination: None,
                    guard: None,
                    stopped_on_disconnect,
                    service: true,
                    key: None,
                    label: None,
                    vm: false,
                    process: None,
                    peak: None,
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
    latest_host_obs: Option<&HostObservation>,
    id: JobId,
    host: &str,
    actor: u32,
    now_ms: u64,
) -> Option<(WorkloadView, Option<Receipt>, bool)> {
    let job = state.jobs().get(&id)?;
    let meta = jobs.get(&id)?;
    let (mut view, mut snapshot, needs_refresh) = match &job.phase {
        JobPhase::Pending(_) => return None,
        JobPhase::Queued(queued_info) => {
            let queue_position = state
                .queue(PoolId::DEFAULT)?
                .iter()
                .position(|&queued_id| queued_id == id)
                .map_or(1, |idx| idx + 1);
            let reading = meta.reading.as_ref()?;
            let queued_at_unix_ms = meta.queued_at_unix_ms.unwrap_or(now_ms);
            let pause_error = pause_error_for(latest_host_obs, meta.last_hold.as_ref());
            let hold = HoldRecord::from_wait_block(queued_info.reason, pause_error);
            let queued = QueuedWorkload {
                id: meta.uuid,
                requested_bytes: meta.requested_bytes,
                queued_at_unix_ms,
                deadline_unix_ms: meta.deadline_unix_ms.unwrap_or(queued_at_unix_ms),
                wait_ms: meta.wait_ms,
                reason: WaitReason::from(queued_info.reason),
                hold: hold.as_ref(),
                sampled_at_unix_ms: reading.sampled_at_unix_ms,
                memory: &reading.memory,
                boundary: &reading.boundary,
            };
            let view = queued_view(&queued, queue_position, host, actor, now_ms);
            let snapshot = queued_snapshot(&queued, host, actor);
            (view, Some(snapshot), true)
        }
        JobPhase::Finalizing(.., false) => {
            let receipt = meta.finalizing_receipt.as_ref()?;
            let view = finalizing_view(receipt, host, actor, now_ms);
            (view, Some(receipt.clone()), false)
        }
        phase => {
            let view_kind = phase.view();
            let state = match view_kind {
                JobView::Running => WorkloadState::Running,
                JobView::CancelPending => WorkloadState::CancelPending,
                JobView::Unknown => WorkloadState::Unknown,
                _ => WorkloadState::Starting,
            };
            let adopted = matches!(phase, JobPhase::Adopted { .. });
            let can_cancel = (view_kind.can_cancel() || matches!(phase, JobPhase::Starting { .. }))
                && (meta.pidfd.is_some() || (adopted && meta.cgroup.is_some()));
            let child = view_kind
                .can_cancel()
                .then(|| meta.live.as_ref().map(|live| (live.pid, live.start_ticks)))
                .flatten();
            let wait_hold = meta
                .wait_record
                .as_ref()
                .filter(|w| w.reason == WaitReason::Busy)
                .and(meta.last_hold.as_ref());
            let active = ActiveWorkload {
                id: meta.uuid,
                state,
                facts: WorkloadFacts {
                    adopted,
                    ..WorkloadFacts::default()
                },
                paused: meta.guard_paused_since_ms.is_some(),
                guard: meta.guard_record(boottime_nanos() / 1_000_000),
                requested_bytes: meta.requested_bytes,
                memory: meta.reading.as_ref().map(|reading| &reading.memory),
                boundary: meta.reading.as_ref().map(|reading| &reading.boundary),
                wait: meta.wait_record.as_ref(),
                hold: wait_hold,
                child,
                can_cancel,
            };
            let view = active_view(&active, host, actor, now_ms);
            let sampled_at = meta
                .reading
                .as_ref()
                .map_or(0, |reading| reading.sampled_at_unix_ms);
            let snapshot = (state == WorkloadState::Starting)
                .then(|| starting_snapshot(&active, host, actor, sampled_at))
                .flatten();
            let needs_refresh = view_kind != JobView::Unknown;
            (view, snapshot, needs_refresh)
        }
    };
    view.facts.vm = meta.vm;
    view.facts.label.clone_from(&meta.label);
    if let Some(receipt) = &mut snapshot {
        meta.describe(receipt);
    }
    Some((view, snapshot, needs_refresh))
}

#[allow(clippy::too_many_lines)]
pub(super) fn send_control_reply(
    state: &SchedulerState,
    jobs: &BTreeMap<JobId, OwnerJob>,
    latest_host_obs: Option<&HostObservation>,
    guard: Option<GuardHealth>,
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
                running_jobs,
                max_running,
                jobs: listed_jobs,
                holds,
                ..
            },
        ) => {
            let mut workloads = Vec::with_capacity(listed_jobs.len());
            for (id, _) in listed_jobs {
                if let Some((view, _, needs_refresh)) =
                    build_job_view(state, jobs, latest_host_obs, id, &host, actor, now_ms)
                {
                    workloads.push((view, needs_refresh));
                }
            }
            let pause_error =
                latest_host_obs.and_then(|o| o.pause.as_ref().err().map(String::as_str));
            let holds: Vec<HoldRecord> = holds
                .into_iter()
                .map(|h| HoldRecord::from_active(h, pause_error))
                .collect();
            let host_checks = latest_host_obs.map(HostChecks::from_observation);
            let _ = waiter.control_tx.send(ControlAction::Status {
                total_reserved: ReceiptReserved {
                    bytes: total_reserved,
                    used_bytes: total_used,
                },
                running_jobs,
                max_running,
                workloads,
                holds,
                host_checks,
                guard,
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
                build_job_view(state, jobs, latest_host_obs, id, &host, actor, now_ms).map(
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
            ControlSnapshot::CancelAccepted(_, view, already_pending),
        ) => {
            let uuid = Uuid::from_u128(id.0);
            let adopted = state
                .jobs()
                .get(&id)
                .is_some_and(|j| matches!(j.phase, JobPhase::Adopted { .. }));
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
                adopted,
                already_pending: already_pending.then_some(true),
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
                    "Job {uuid} already finished. Nothing cancelled."
                )),
                "starting" => Err(anyhow::anyhow!(
                    "Job {uuid} is starting and cannot be cancelled yet. Nothing cancelled."
                )),
                "no pid yet" => Err(anyhow::anyhow!(
                    "Job {uuid} is waiting in the queue and has no process ID yet. Cede did not cancel the request."
                )),
                "no verified pid" => Err(anyhow::anyhow!(
                    "Job {uuid} was adopted after a service restart, so Cede cannot verify its process ID or start time. Retry without --expect-pid or --expect-start-ticks. Nothing cancelled."
                )),
                "expired" | "already expired" => Err(anyhow::anyhow!(
                    "Job {uuid} already expired. Cede did not cancel the request."
                )),
                "already cancelled" => Err(anyhow::anyhow!(
                    "Job {uuid} was already cancelled. Cede did not cancel the request."
                )),
                "already stopped waiting" => Err(anyhow::anyhow!(
                    "Job {uuid} already stopped waiting. Cede did not cancel the request."
                )),
                "identity mismatch" => Err(anyhow::anyhow!(
                    "The target process identity does not match job {uuid}. Nothing cancelled."
                )),
                "target process exited" => Err(anyhow::anyhow!(
                    "The target process for job {uuid} is no longer running. Nothing cancelled."
                )),
                "no live process handle" => Err(anyhow::anyhow!(
                    "Cede does not hold a live process handle for job {uuid}. Nothing cancelled."
                )),
                "worker died" => Err(anyhow::anyhow!(
                    "The request handler for job {uuid} exited before finishing cancellation."
                )),
                other => Err(anyhow::anyhow!("{other}")),
            };
            let _ = waiter.control_tx.send(ControlAction::CancelDone(reply));
        }
        _ => {}
    }
}

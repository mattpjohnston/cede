//! Single-owner scheduler thread: owns `SchedulerState` and dispatches effects without I/O.
#[cfg(test)]
use super::cleanup::CleanupTestConfig;
use super::{
    ActiveKey, AdoptedJob, CancelExitLifecycle, CancelIf, ControlAction, DiskTarget, JobCommand,
    OwnerMessage, RuntimeHealth, SamplerMessage, ScopeTarget, StartupAdoption, boottime_nanos,
    cleanup::{AdoptedSaver, spawn_detached_cleanup},
    guard::{GuardCommand, GuardHandle},
    present::{
        JobReading, admitted_scope_reading, build_receipt, sample_reading, send_control_reply,
        update_queued_snapshots,
    },
};
use crate::{
    job_key::JobKey,
    linux::{
        MemorySample, PinnedDir, cgroup::JobCgroup, host::HostObservation,
        workload::QueueAnnouncement,
    },
    receipt::{
        Boundary, GroupLimit, GuardRecord, HoldRecord, PeakUsage, Receipt, Termination,
        TerminationCause, WaitReason, WaitRecord, WaitResolution, now_unix_ms,
    },
    view::GuardHealth,
};
use cede::{
    guard::JobKind,
    is_same_or_descendant,
    scheduler::{
        CancelSource, ClientNotice, ConnId, Effect, Event, ExitOutcome, JobId, JobPhase, PoolId,
        QueryKind, ReplyId, RunRequest, SchedulerConfig, SchedulerState, ScopeInfo, TeardownRunner,
    },
};
use std::{
    collections::BTreeMap,
    num::NonZeroU64,
    os::fd::OwnedFd,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;

/// How long a stopping service waits for jobs that are being stopped. That is
/// the 2 second grace time, and room to kill what is left and save receipts.
const STOP_WAIT: Duration = Duration::from_secs(10);
const GUARD_PAUSED_LINE: &str =
    "cede: Paused this job because the PC is short of memory. It will carry on by itself.";
const GUARD_RESUMED_LINE: &str = "cede: Resumed.";

pub(super) struct SampleSnapshot {
    pub memory_sample: MemorySample,
    pub sampled_at_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GuardOutcome {
    Known,
    DiedWhilePaused,
    Unknown,
    Stopped,
}

pub(super) struct OwnerJob {
    pub uuid: Uuid,
    pub job_tx: mpsc::Sender<JobCommand>,
    pub requested_bytes: NonZeroU64,
    pub limit_bytes: Option<NonZeroU64>,
    pub wait_ms: u64,
    pub queued_at_unix_ms: Option<u64>,
    pub deadline_unix_ms: Option<u64>,
    pub last_wait_reason: Option<WaitReason>,
    pub last_hold: Option<HoldRecord>,
    pub work_dir: Option<(Arc<PinnedDir>, PathBuf)>,
    pub reading: Option<JobReading>,
    pub wait_record: Option<WaitRecord>,
    pub live: Option<ScopeInfo>,
    pub cgroup: Option<Arc<JobCgroup>>,
    pub pidfd: Option<Arc<OwnedFd>>,
    pub stop_fd: Option<Arc<OwnedFd>>,
    pub uncollected_receipt: Option<Receipt>,
    pub finalizing_receipt: Option<Receipt>,
    pub launch_error: Option<String>,
    pub termination: Option<Termination>,
    pub stopped_on_disconnect: bool,
    pub lifecycle: Arc<CancelExitLifecycle>,
    pub guard_added: bool,
    pub guard_paused_since_ms: Option<u64>,
    pub guard_pause_count: u32,
    pub guard_pause_total_ms: u64,
    pub guard_outcome: GuardOutcome,
    pub peak: Option<PeakUsage>,
    pub key: Option<JobKey>,
    pub label: Option<String>,
    pub vm: bool,
    pub adopted_saver: Option<Arc<AdoptedSaver>>,
}

impl OwnerJob {
    /// Write down what the caller said about this job.
    pub fn describe(&self, receipt: &mut Receipt) {
        receipt.key.clone_from(&self.key);
        receipt.label.clone_from(&self.label);
        receipt.vm = self.vm;
    }

    const fn kind(&self) -> JobKind {
        if self.vm {
            JobKind::Vm
        } else if self.adopted_saver.is_some() {
            JobKind::Adopted
        } else {
            JobKind::Ordinary
        }
    }

    pub fn guard_record(&self, now_ms: u64) -> Option<GuardRecord> {
        let stopped = match self.guard_outcome {
            GuardOutcome::Unknown => return None,
            GuardOutcome::Known | GuardOutcome::DiedWhilePaused if self.guard_pause_count == 0 => {
                return None;
            }
            GuardOutcome::Known | GuardOutcome::DiedWhilePaused => false,
            GuardOutcome::Stopped => true,
        };
        let extra = self
            .guard_paused_since_ms
            .map_or(0, |since| now_ms.saturating_sub(since));
        let pause_total_ms = if self.guard_pause_count == 0 {
            0
        } else {
            self.guard_pause_total_ms.saturating_add(extra)
        };
        Some(GuardRecord {
            stopped,
            pause_count: self.guard_pause_count,
            pause_total_ms,
        })
    }

    fn clear_guard_tracking_at(&mut self, now_ms: u64) {
        self.guard_added = false;
        if let Some(since) = self.guard_paused_since_ms.take() {
            self.guard_pause_total_ms = self
                .guard_pause_total_ms
                .saturating_add(now_ms.saturating_sub(since));
        }
    }

    fn clear_guard_tracking(&mut self) {
        self.clear_guard_tracking_at(boottime_nanos() / 1_000_000);
    }
}

pub(super) struct ControlWaiter {
    pub control_tx: mpsc::Sender<ControlAction>,
    pub kind: PendingControl,
}

pub(super) enum PendingControl {
    Status {
        host: String,
        actor: u32,
        now_ms: u64,
    },
    Inspect {
        id: JobId,
        host: String,
        actor: u32,
        now_ms: u64,
    },
    Cancel {
        id: JobId,
        host: String,
        actor: u32,
        now_ms: u64,
        last_boundary: Option<Boundary>,
        enforced_limits: Vec<GroupLimit>,
        live: Option<ScopeInfo>,
    },
}

struct Owner {
    state: SchedulerState,
    host: String,
    uid: u32,
    armed_timer: Option<u64>,
    self_tx: mpsc::Sender<OwnerMessage>,
    sampler_tx: mpsc::Sender<SamplerMessage>,
    health: Arc<RuntimeHealth>,
    jobs: BTreeMap<JobId, OwnerJob>,
    connection_to_job: BTreeMap<ConnId, JobId>,
    controls: BTreeMap<ReplyId, ControlWaiter>,
    latest_sample: Option<SampleSnapshot>,
    latest_host_obs: Option<HostObservation>,
    guard: Option<GuardHandle>,
    guard_health: Option<GuardHealth>,
    shared_guard_health: Option<Arc<Mutex<Option<GuardHealth>>>>,
    guard_hold_active: bool,
    active_slot_hold: Option<u64>,
    released_slot_hold: u64,
    fatal_stop: bool,
    clean_exit: bool,
    stop_deadline: Option<Instant>,
    #[cfg(test)]
    cleanup_test: CleanupTestConfig,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.stop_guard();
        // Record health before waking stop_fds or dropping job channels so
        // woken connection threads always see the final state immediately.
        if self.clean_exit {
            self.health.record_stopped();
        } else {
            self.health.record_fatal(
                "The service scheduler thread died. Stopping the service.".to_owned(),
            );
        }
        for job in self.jobs.values() {
            if let Some(fd) = &job.stop_fd {
                let _ = rustix::io::write(fd, &1u64.to_ne_bytes());
            }
        }
        self.jobs.clear();
        self.controls.clear();
    }
}

impl Owner {
    fn adopt_jobs(&mut self, adopted: Vec<(AdoptedJob, Arc<AdoptedSaver>)>) {
        self.active_slot_hold = (!adopted.is_empty()).then_some(1);
        for (AdoptedJob { receipt, cgroup }, saver) in adopted {
            let Some(boundary) = receipt.boundary else {
                continue;
            };
            let started_by_service = receipt.service;
            let id = JobId(receipt.id.as_u128());
            let requested_bytes = receipt.requested_bytes;
            let _ = self.state.step(Event::JobAdopted {
                id,
                requested_bytes,
                scope: boundary.cgroup.clone(),
            });
            let reading = Some(JobReading {
                memory: receipt.memory,
                boundary,
                sampled_at_unix_ms: receipt.sampled_at_unix_ms,
            });
            self.jobs.insert(
                id,
                OwnerJob {
                    uuid: receipt.id,
                    job_tx: mpsc::channel().0,
                    requested_bytes,
                    limit_bytes: None,
                    wait_ms: 0,
                    queued_at_unix_ms: None,
                    deadline_unix_ms: None,
                    last_wait_reason: None,
                    last_hold: None,
                    work_dir: None,
                    reading,
                    wait_record: receipt.wait,
                    live: None,
                    cgroup: Some(cgroup),
                    pidfd: None,
                    stop_fd: None,
                    uncollected_receipt: None,
                    finalizing_receipt: None,
                    launch_error: None,
                    termination: None,
                    stopped_on_disconnect: false,
                    lifecycle: Arc::clone(&saver.lifecycle),
                    guard_added: false,
                    guard_paused_since_ms: None,
                    guard_pause_count: 0,
                    guard_pause_total_ms: 0,
                    guard_outcome: GuardOutcome::Known,
                    peak: None,
                    key: receipt.key,
                    label: receipt.label,
                    vm: receipt.vm,
                    adopted_saver: Some(saver),
                },
            );
            // Only guard adopted jobs whose receipt shows cede serve started them.
            if started_by_service {
                self.add_to_guard(id);
            }
        }
    }

    fn add_to_guard(&mut self, id: JobId) {
        let Some(ref guard) = self.guard else {
            return;
        };
        let parent = self
            .state
            .jobs()
            .get(&id)
            .and_then(|j| j.req.parent)
            .and_then(|pid| self.jobs.get(&pid))
            .map(|pm| pm.uuid);
        let Some(meta) = self.jobs.get_mut(&id) else {
            return;
        };
        if meta.guard_added {
            return;
        }
        let scope = meta
            .live
            .as_ref()
            .map(|live| live.scope.clone())
            .or_else(|| meta.reading.as_ref().map(|r| r.boundary.cgroup.clone()));
        let (Some(scope), Some(cgroup)) = (scope, meta.cgroup.clone()) else {
            return;
        };
        meta.guard_added = true;
        guard.send(GuardCommand::Add {
            id,
            uuid: meta.uuid,
            scope,
            parent,
            kind: meta.kind(),
            cgroup,
        });
    }

    fn request_guard_remove(&mut self, id: JobId) {
        let Some(meta) = self.jobs.get_mut(&id) else {
            return;
        };
        let was_added = meta.guard_added;
        let uuid = meta.uuid;
        meta.guard_added = false;
        if was_added && let Some(ref guard) = self.guard {
            guard.send(GuardCommand::Remove {
                id,
                uuid,
                ack: None,
            });
        }
    }

    fn remove_from_guard(&mut self, id: JobId) {
        let Some(meta) = self.jobs.get_mut(&id) else {
            return;
        };
        let was_added = meta.guard_added;
        let uuid = meta.uuid;
        meta.clear_guard_tracking();
        if was_added && let Some(ref guard) = self.guard {
            guard.send(GuardCommand::Remove {
                id,
                uuid,
                ack: None,
            });
        }
    }

    fn sync_guard_hold(&mut self) {
        let any_paused = self
            .jobs
            .values()
            .any(|meta| meta.guard_paused_since_ms.is_some());
        if any_paused != self.guard_hold_active {
            self.guard_hold_active = any_paused;
            let effects = self.state.step(Event::GuardPauseChanged(any_paused));
            self.dispatch(effects, false);
        }
    }

    fn stop_guard(&mut self) {
        if let Some(guard) = self.guard.take() {
            guard.send(GuardCommand::Stop);
        }
    }

    fn find_key(
        &self,
        name: &str,
        caller_cgroup: &str,
        ancestors: &[(u32, u64)],
    ) -> Option<ActiveKey> {
        let (&job, uuid, key) = self.jobs.iter().find_map(|(job, meta)| {
            let key = meta.key.as_ref().filter(|key| key.name == name)?;
            Some((job, meta.uuid, key.clone()))
        })?;
        if matches!(self.state.jobs().get(&job)?.phase, JobPhase::Pending(_)) {
            return Some(ActiveKey::Undecided);
        }
        let mut outer = self.resolve_parent(caller_cgroup, ancestors);
        while outer.is_some_and(|id| id != job) {
            outer = outer
                .and_then(|id| self.state.jobs().get(&id))
                .and_then(|job| job.req.parent);
        }
        Some(ActiveKey::Job {
            id: uuid,
            key,
            caller_inside: outer.is_some(),
        })
    }

    fn resolve_parent(&self, caller_cgroup: &str, ancestors: &[(u32, u64)]) -> Option<JobId> {
        for (&id, meta) in &self.jobs {
            // Use the recorded path: detached cleanup takes the cgroup handle, but
            // a survivor in that scope is still this job's child.
            if meta
                .live
                .as_ref()
                .is_some_and(|live| is_same_or_descendant(caller_cgroup, &live.scope))
            {
                return Some(id);
            }
            if let Some(JobPhase::Adopted { scope, .. }) =
                self.state.jobs().get(&id).map(|j| &j.phase)
                && is_same_or_descendant(caller_cgroup, scope)
            {
                return Some(id);
            }
        }
        for &(pid, ticks) in ancestors {
            for (&id, meta) in &self.jobs {
                if meta
                    .live
                    .as_ref()
                    .is_some_and(|live| live.pid == pid && live.start_ticks == ticks)
                {
                    return Some(id);
                }
            }
        }
        None
    }

    fn running_targets(&self) -> Vec<ScopeTarget> {
        self.state
            .jobs()
            .iter()
            .filter_map(|(&id, job)| {
                let live = match &job.phase {
                    JobPhase::Running { live, .. } => Some(live),
                    JobPhase::Draining(draining) => draining.live.as_ref(),
                    _ => None,
                }?;
                Some(ScopeTarget {
                    id,
                    pid: live.pid,
                    start_ticks: live.start_ticks,
                })
            })
            .collect()
    }

    fn disk_targets(&self) -> Vec<DiskTarget> {
        self.state
            .jobs()
            .iter()
            .filter(|(_, job)| matches!(job.phase, JobPhase::Pending(_) | JobPhase::Queued(_)))
            .filter_map(|(&id, _)| {
                let (pin, dir) = self.jobs.get(&id)?.work_dir.as_ref()?;
                Some((id, Arc::clone(pin), dir.clone()))
            })
            .collect()
    }

    fn wake_job(meta: &OwnerJob, command: JobCommand) {
        let _ = meta.job_tx.send(command);
        if let Some(fd) = &meta.stop_fd {
            let _ = rustix::io::write(fd, &1u64.to_ne_bytes());
        }
    }

    fn send_sampler(&mut self, message: SamplerMessage) {
        if self.sampler_tx.send(message).is_err() {
            self.health
                .record_fatal("The service sampler thread died. Stopping the service.".to_owned());
            self.fatal_stop = true;
        }
    }

    fn step_timer_if_due(&mut self, target_ns: u64) -> Option<Duration> {
        let now_ns = boottime_nanos();
        if now_ns >= target_ns {
            self.armed_timer = None;
            let effects = self.state.step(Event::TimerFired(now_ns));
            self.dispatch(effects, false);
            None
        } else {
            Some(Duration::from_nanos(target_ns - now_ns).min(Duration::from_secs(1)))
        }
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch(&mut self, effects: Vec<Effect>, refresh_queued: bool) {
        if refresh_queued {
            update_queued_snapshots(
                &self.state,
                self.latest_sample.as_ref(),
                self.latest_host_obs.as_ref(),
                &mut self.jobs,
            );
        }
        // Publish owner-cancel state before dispatching SignalScope or TeardownScope
        // so watch_running_job, Runtime::cancel, and AdoptedSaver serialize cancel
        // acceptance against exit collection through one shared lifecycle state.
        for (&id, job) in self.state.jobs() {
            if job.cancel_source() == Some(CancelSource::Owner)
                && matches!(
                    job.phase,
                    JobPhase::Starting { cancel: true, .. }
                        | JobPhase::Running { cancel: true, .. }
                        | JobPhase::AwaitingExit
                        | JobPhase::Adopted { cancel: true, .. }
                )
                && let Some(meta) = self.jobs.get(&id)
            {
                let _ = meta.lifecycle.claim_owner_cancel();
            }
        }
        let mut pending_sample: Option<u64> = None;
        for effect in effects {
            match effect {
                Effect::RequestSample { sample_gen, .. } => {
                    pending_sample = Some(sample_gen);
                }
                Effect::ArmTimer(deadline) => {
                    self.armed_timer = deadline;
                }
                Effect::PrepareScope(id, _, _, reserved) => {
                    let parent_sample = self.latest_sample.as_ref().map(|snapshot| {
                        let limit = self.jobs.get(&id).and_then(|meta| meta.limit_bytes);
                        let reading = sample_reading(snapshot, limit, reserved);
                        (reading, snapshot.memory_sample.cgroup.clone())
                    });
                    if let Some(meta) = self.jobs.get_mut(&id) {
                        // Once admitted, the job leaves the queue and no longer needs a
                        // pinned working directory FD for disk-space polling.
                        meta.work_dir = None;
                        if let Some(queued_at) = meta.queued_at_unix_ms {
                            let now_ms = now_unix_ms().unwrap_or(queued_at);
                            meta.wait_record = Some(WaitRecord {
                                queued_at_unix_ms: queued_at,
                                deadline_unix_ms: meta.deadline_unix_ms.unwrap_or(queued_at),
                                wait_ms: meta.wait_ms,
                                ended_at_unix_ms: now_ms.max(queued_at),
                                reason: meta.last_wait_reason.unwrap_or(WaitReason::Memory),
                                resolution: WaitResolution::Admitted,
                            });
                        }
                        let (parent_limits, parent_cgroup) =
                            if let Some((reading, cgroup)) = parent_sample {
                                let limits = reading.memory.limits.clone();
                                meta.reading = Some(reading);
                                (limits, Some(cgroup))
                            } else {
                                (Vec::new(), None)
                            };
                        Self::wake_job(
                            meta,
                            JobCommand::PrepareScope {
                                parent_limits,
                                parent_cgroup,
                            },
                        );
                    }
                }
                Effect::ReleaseGo(id) => {
                    if let Some(meta) = self.jobs.get(&id) {
                        Self::wake_job(meta, JobCommand::ReleaseGo);
                    }
                }
                Effect::AbortScope(id) => {
                    self.remove_from_guard(id);
                    if let Some(meta) = self.jobs.get(&id) {
                        Self::wake_job(meta, JobCommand::AbortScope);
                    }
                }
                Effect::InterruptLaunch(id) => {
                    if let Some(meta) = self.jobs.get(&id) {
                        Self::wake_job(meta, JobCommand::InterruptLaunch);
                    }
                }
                Effect::SaveReceipt(id, phase, outcome, reserved) => {
                    if let Some((mut receipt, refused_scoped_limit, started_job)) = build_receipt(
                        &self.state,
                        self.latest_sample.as_ref(),
                        self.latest_host_obs.as_ref(),
                        &self.host,
                        self.uid,
                        &mut self.jobs,
                        id,
                        phase,
                        outcome,
                        reserved,
                    ) && let Some(meta) = self.jobs.get(&id)
                    {
                        meta.describe(&mut receipt);
                        Self::wake_job(
                            meta,
                            JobCommand::SaveReceipt {
                                phase,
                                receipt: Box::new(receipt),
                                refused_scoped_limit,
                                started_job,
                            },
                        );
                    }
                }
                Effect::SignalScope(reply_id, id, live) => {
                    self.request_guard_remove(id);
                    let mut no_handle = false;
                    if let Some(waiter) = self.controls.get_mut(&reply_id)
                        && let Some(meta) = self.jobs.get(&id)
                    {
                        if let PendingControl::Cancel {
                            last_boundary,
                            enforced_limits,
                            live: saved_live,
                            ..
                        } = &mut waiter.kind
                        {
                            *last_boundary = meta.reading.as_ref().map(|r| r.boundary.clone());
                            *enforced_limits = meta
                                .reading
                                .as_ref()
                                .map_or_else(Vec::new, |r| r.memory.limits.clone());
                            saved_live.clone_from(&live);
                        }
                        if let Some(cgroup) = &meta.cgroup
                            && (live.is_none() || meta.pidfd.is_some())
                        {
                            let _ = waiter.control_tx.send(ControlAction::SignalScope {
                                job_id: id,
                                uuid: meta.uuid,
                                live,
                                cgroup: Arc::clone(cgroup),
                                pidfd: meta.pidfd.clone(),
                                lifecycle: Arc::clone(&meta.lifecycle),
                            });
                        } else {
                            no_handle = true;
                            let _ = waiter.control_tx.send(ControlAction::CancelDone(Err(
                                anyhow::anyhow!(
                                    "Cede does not hold a live process handle for workload {}. Nothing cancelled.",
                                    meta.uuid
                                ),
                            )));
                            self.controls.remove(&reply_id);
                        }
                    }
                    if no_handle && let Some(meta) = self.jobs.get_mut(&id) {
                        meta.clear_guard_tracking();
                    }
                }
                Effect::TeardownScope {
                    id,
                    scope,
                    sigterm,
                    runner,
                } => {
                    let disconnect = self.state.jobs().get(&id).is_some_and(|job| {
                        job.cancel_source() == Some(CancelSource::ClientDisconnect)
                    });
                    self.request_guard_remove(id);
                    match runner {
                        TeardownRunner::JobThread => {
                            if let Some(meta) = self.jobs.get(&id) {
                                Self::wake_job(
                                    meta,
                                    JobCommand::Teardown {
                                        sigterm,
                                        disconnect,
                                    },
                                );
                            }
                        }
                        TeardownRunner::DetachedCleanup => {
                            let (uuid, cgroup, pidfd, stop_fd, saver) = self
                                .jobs
                                .get_mut(&id)
                                .map_or((Uuid::from_u128(id.0), None, None, None, None), |meta| {
                                    (
                                        meta.uuid,
                                        meta.cgroup.clone(),
                                        meta.pidfd.take(),
                                        meta.stop_fd.take(),
                                        meta.adopted_saver.clone(),
                                    )
                                });
                            if let Err(message) = spawn_detached_cleanup(
                                self.self_tx.clone(),
                                id,
                                uuid,
                                &scope,
                                cgroup,
                                pidfd,
                                stop_fd,
                                self.guard.clone(),
                                sigterm,
                                saver,
                                #[cfg(test)]
                                &self.cleanup_test,
                            ) {
                                self.health.record_fatal(message);
                                self.fatal_stop = true;
                                return;
                            }
                        }
                    }
                }
                Effect::WatchPidfd(id) => {
                    if let Some(meta) = self.jobs.get(&id) {
                        Self::wake_job(
                            meta,
                            JobCommand::WatchPidfd {
                                lifecycle: Arc::clone(&meta.lifecycle),
                            },
                        );
                    }
                }
                Effect::NotifyClient(connection_id, notice) => {
                    if let Some(&id) = self.connection_to_job.get(&connection_id)
                        && let Some(meta) = self.jobs.get_mut(&id)
                    {
                        match notice {
                            ClientNotice::Queued {
                                reason, wait_ms, ..
                            } => {
                                let now_ms = now_unix_ms().unwrap_or(0);
                                let deadline_unix_ms = now_ms.saturating_add(wait_ms);
                                let wait_reason = WaitReason::from(reason);
                                let pause_error = self
                                    .latest_host_obs
                                    .as_ref()
                                    .and_then(|o| o.pause.as_ref().err().map(String::as_str));
                                let hold = HoldRecord::from_wait_block(reason, pause_error);
                                meta.queued_at_unix_ms = Some(now_ms);
                                meta.deadline_unix_ms = Some(deadline_unix_ms);
                                meta.last_wait_reason = Some(wait_reason);
                                meta.last_hold.clone_from(&hold);
                                let binding_limit = if wait_reason == WaitReason::Memory {
                                    meta.reading
                                        .as_ref()
                                        .and_then(|reading| reading.memory.binding_limit.clone())
                                } else {
                                    None
                                };
                                let vms = meta
                                    .reading
                                    .as_ref()
                                    .and_then(|reading| reading.memory.vms.clone());
                                Self::wake_job(
                                    meta,
                                    JobCommand::Queued(QueueAnnouncement {
                                        id: meta.uuid,
                                        reason: wait_reason,
                                        hold,
                                        deadline_unix_ms,
                                        binding_limit,
                                        vms,
                                    }),
                                );
                            }
                            other => {
                                Self::wake_job(meta, JobCommand::Notify(other));
                            }
                        }
                    }
                }
                Effect::ReplyControl(reply_id, snapshot) => {
                    if let Some(waiter) = self.controls.remove(&reply_id) {
                        send_control_reply(
                            &self.state,
                            &self.jobs,
                            self.latest_host_obs.as_ref(),
                            self.guard_health.clone(),
                            waiter,
                            snapshot,
                        );
                    }
                }
                Effect::ExitService => {
                    self.clean_exit = true;
                }
            }
        }
        // Tell finished connection threads their job is done only after
        // SchedulerState has removed the job. Drop owner-held handles before
        // sending JobDone so final closes stay off the owner thread.
        let removed: Vec<JobId> = self
            .jobs
            .keys()
            .copied()
            .filter(|id| !self.state.jobs().contains_key(id))
            .collect();
        for id in removed {
            self.remove_from_guard(id);
            if let Some(meta) = self.jobs.remove(&id) {
                let (job_tx, stop_fd, error_detail, adopted_saver) = {
                    let OwnerJob {
                        job_tx,
                        stop_fd,
                        launch_error,
                        adopted_saver,
                        ..
                    } = meta;
                    (job_tx, stop_fd, launch_error, adopted_saver)
                };
                // Save adopted job receipts from the owner removal point so
                // CancelRequested and ScopeTornDown are serialized on this thread.
                if let Some(saver) = adopted_saver {
                    saver.save_in_background();
                }
                let _ = job_tx.send(JobCommand::JobDone { error_detail });
                if let Some(fd) = stop_fd {
                    let _ = rustix::io::write(&fd, &1u64.to_ne_bytes());
                }
            }
        }
        self.connection_to_job
            .retain(|_, id| self.state.jobs().contains_key(id));
        // Release foreground.lock on the sampler thread whenever no job holds a
        // reservation, naming the exact hold ID before requesting a fresh sample.
        let any_reserving = self
            .state
            .jobs()
            .values()
            .any(|job| job.phase.holds_reservation());
        if !any_reserving && let Some(hold_id) = self.active_slot_hold.take() {
            self.released_slot_hold = self.released_slot_hold.max(hold_id);
            self.send_sampler(SamplerMessage::ReleaseSlot { hold_id });
        }
        if let Some(sample_gen) = pending_sample {
            let targets = self.running_targets();
            let disk_targets = self.disk_targets();
            self.send_sampler(SamplerMessage::Read {
                sample_gen,
                targets,
                disk_targets,
            });
        }
        self.sync_guard_hold();
    }

    #[allow(clippy::too_many_lines)]
    fn handle_message(&mut self, message: OwnerMessage) {
        let refresh_queued = matches!(message, OwnerMessage::SampleReady { .. });
        let effects = match message {
            OwnerMessage::Submit {
                connection_id,
                id,
                uuid,
                requested_bytes,
                limit_bytes,
                wait_ms,
                stop_on_disconnect,
                caller_cgroup,
                ancestors,
                work_dir,
                stop_fd,
                key,
                label,
                vm,
                job_tx,
            } => {
                let parent = self.resolve_parent(&caller_cgroup, &ancestors);
                self.connection_to_job.insert(connection_id, id);
                self.jobs.insert(
                    id,
                    OwnerJob {
                        uuid,
                        job_tx,
                        requested_bytes,
                        limit_bytes,
                        wait_ms,
                        queued_at_unix_ms: None,
                        deadline_unix_ms: None,
                        last_wait_reason: None,
                        last_hold: None,
                        work_dir,
                        reading: None,
                        wait_record: None,
                        live: None,
                        cgroup: None,
                        pidfd: None,
                        stop_fd,
                        uncollected_receipt: None,
                        finalizing_receipt: None,
                        launch_error: None,
                        termination: None,
                        stopped_on_disconnect: false,
                        lifecycle: Arc::new(CancelExitLifecycle::new()),
                        guard_added: false,
                        guard_paused_since_ms: None,
                        guard_pause_count: 0,
                        guard_pause_total_ms: 0,
                        guard_outcome: GuardOutcome::Known,
                        peak: None,
                        key,
                        label,
                        vm,
                        adopted_saver: None,
                    },
                );
                self.state.step(Event::RunSubmitted(
                    connection_id,
                    RunRequest {
                        id,
                        pool: PoolId::DEFAULT,
                        parent,
                        requested_bytes,
                        limit_bytes,
                        wait_ms,
                        stop_on_disconnect,
                    },
                ))
            }
            OwnerMessage::FindKey {
                name,
                caller_cgroup,
                ancestors,
                found_tx,
            } => {
                let _ = found_tx.send(self.find_key(&name, &caller_cgroup, &ancestors));
                return;
            }
            OwnerMessage::ClientDisconnected(connection_id) => {
                self.state.step(Event::ClientDisconnected(connection_id))
            }
            OwnerMessage::SampleReady {
                sample_gen,
                mut sample,
                slot_hold,
                memory_sample,
                host_obs,
                sampled_at_unix_ms,
                boot_ns,
            } => {
                if let Some(obs) = host_obs
                    && self
                        .latest_host_obs
                        .as_ref()
                        .is_none_or(|cur| obs.observed_ns >= cur.observed_ns)
                {
                    self.latest_host_obs = Some(*obs);
                }
                // Mock runtime tests omit `work_dir`; real requests always pin one.
                for (&id, meta) in &self.jobs {
                    if meta.work_dir.is_none()
                        && matches!(
                            self.state.jobs().get(&id).map(|job| &job.phase),
                            Some(JobPhase::Pending(_) | JobPhase::Queued(_))
                        )
                    {
                        sample
                            .job_disks
                            .entry(id)
                            .or_insert(cede::DiskReading::Unreadable);
                    }
                }
                if let Some(hold_id) = slot_hold {
                    if hold_id > self.released_slot_hold {
                        self.active_slot_hold = Some(
                            self.active_slot_hold
                                .map_or(hold_id, |cur| cur.max(hold_id)),
                        );
                    } else {
                        sample.slot_free = false;
                    }
                }
                self.latest_sample = Some(SampleSnapshot {
                    memory_sample: *memory_sample,
                    sampled_at_unix_ms,
                });
                self.state.step(Event::SampleReady {
                    sample_gen,
                    sample,
                    boot_ns,
                })
            }
            OwnerMessage::SampleFailed { sample_gen, error } => {
                self.state.step(Event::SampleFailed { sample_gen, error })
            }
            OwnerMessage::ScopePrepared(payload) => {
                let super::PreparedScopePayload {
                    id,
                    live,
                    boundary,
                    cgroup,
                    pidfd,
                    stop_fd,
                } = *payload;
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.live = Some(live.clone());
                    meta.cgroup = Some(cgroup);
                    meta.pidfd = Some(pidfd);
                    if let Some(stop_fd) = stop_fd {
                        meta.stop_fd = Some(stop_fd);
                    }
                }
                let effects = self.state.step(Event::ScopePrepared { id, live });
                if matches!(
                    self.state.jobs().get(&id).map(|job| &job.phase),
                    Some(JobPhase::Persisting(..))
                ) && let Some(meta) = self.jobs.get_mut(&id)
                    && let Some(admission) = meta.reading.as_ref()
                {
                    meta.reading = Some(admitted_scope_reading(admission, &boundary));
                }
                effects
            }
            OwnerMessage::LaunchStarted(id) => {
                let effects = self.state.step(Event::LaunchStarted(id));
                if matches!(
                    self.state.jobs().get(&id).map(|j| &j.phase),
                    Some(JobPhase::Running { cancel: false, .. })
                ) {
                    self.add_to_guard(id);
                }
                effects
            }
            OwnerMessage::LaunchFailed { id, scope, message } => {
                self.remove_from_guard(id);
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.launch_error = Some(message);
                }
                self.state.step(Event::LaunchFailed { id, scope })
            }
            OwnerMessage::ReceiptSaved { id, phase, result } => {
                self.state.step(Event::ReceiptSaved(id, phase, result))
            }
            OwnerMessage::JobExited {
                id,
                outcome,
                termination,
                owner_cancelled_at_reap,
                disconnect_stopped_at_reap,
                guard_unknown,
            } => {
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.clear_guard_tracking();
                    if meta.guard_outcome != GuardOutcome::Stopped
                        && (guard_unknown
                            || (meta.guard_outcome == GuardOutcome::DiedWhilePaused
                                && outcome == ExitOutcome::Signaled(9)))
                    {
                        meta.guard_outcome = GuardOutcome::Unknown;
                    }
                    let finished =
                        matches!(outcome, ExitOutcome::Exited(_) | ExitOutcome::Signaled(_));
                    if meta.guard_outcome == GuardOutcome::Stopped {
                        meta.termination = None;
                        meta.stopped_on_disconnect = false;
                    } else if let Some(mem_termination) = termination {
                        meta.termination = Some(mem_termination);
                        meta.stopped_on_disconnect = false;
                    } else if owner_cancelled_at_reap && finished {
                        meta.termination = Some(Termination::new(TerminationCause::OwnerCancel));
                        meta.stopped_on_disconnect = false;
                    } else if disconnect_stopped_at_reap && finished {
                        meta.termination = None;
                        meta.stopped_on_disconnect = true;
                    } else {
                        meta.termination = None;
                        meta.stopped_on_disconnect = false;
                    }
                }
                self.state.step(Event::JobExited(id, outcome))
            }
            OwnerMessage::AdoptedMainExited(id) => self.state.step(Event::AdoptedMainExited(id)),
            OwnerMessage::PeakRecorded(id, peak) => {
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.peak = PeakUsage::merge(meta.peak, Some(peak));
                }
                return;
            }
            OwnerMessage::ScopeTornDown(id) => {
                self.remove_from_guard(id);
                self.state.step(Event::ScopeTornDown(id))
            }
            OwnerMessage::CancelRequested {
                reply,
                id,
                when,
                boot_ns,
                host,
                actor,
                now_ms,
                control_tx,
            } => {
                let phase = self.state.jobs().get(&id).map(|job| &job.phase);
                let (pid, start_ticks) = match when {
                    CancelIf::Identity { pid, start_ticks } => (pid, start_ticks),
                    CancelIf::Waiting if matches!(phase, Some(JobPhase::Queued(_))) => (None, None),
                    // This thread also starts jobs, so none can start in between.
                    CancelIf::Waiting => {
                        let _ = control_tx.send(ControlAction::CancelDone(Ok(None)));
                        return;
                    }
                };
                let (last_boundary, enforced_limits, live) =
                    self.jobs.get(&id).map_or_default(|meta| {
                        (
                            meta.reading.as_ref().map(|r| r.boundary.clone()),
                            meta.reading
                                .as_ref()
                                .map_or_else(Vec::new, |r| r.memory.limits.clone()),
                            meta.live.clone(),
                        )
                    });
                self.controls.insert(
                    reply,
                    ControlWaiter {
                        control_tx,
                        kind: PendingControl::Cancel {
                            id,
                            host,
                            actor,
                            now_ms,
                            last_boundary,
                            enforced_limits,
                            live,
                        },
                    },
                );
                self.state.step(Event::CancelRequested {
                    reply,
                    id,
                    pid,
                    start_ticks,
                    boot_ns,
                })
            }
            OwnerMessage::CancelSignaled { reply, id } => {
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.clear_guard_tracking();
                }
                reply.map_or_else(Vec::new, |reply| {
                    self.state.step(Event::CancelSignaled(reply, id))
                })
            }
            OwnerMessage::HostObserved(obs) => {
                let (readings, observed_ns) = (obs.readings(), obs.observed_ns);
                if self
                    .latest_host_obs
                    .as_ref()
                    .is_none_or(|cur| observed_ns >= cur.observed_ns)
                {
                    self.latest_host_obs = Some(*obs);
                }
                self.state.step(Event::HostReadingsUpdated {
                    readings,
                    observed_ns,
                })
            }
            OwnerMessage::ControlQuery {
                reply,
                query,
                host,
                actor,
                now_ms,
                control_tx,
            } => {
                let kind = match query {
                    QueryKind::Status { .. } => PendingControl::Status {
                        host,
                        actor,
                        now_ms,
                    },
                    QueryKind::Inspect(id) => PendingControl::Inspect {
                        id,
                        host,
                        actor,
                        now_ms,
                    },
                };
                self.controls
                    .insert(reply, ControlWaiter { control_tx, kind });
                self.state.step(Event::ControlQuery(reply, query))
            }
            OwnerMessage::WorkerDied(id) => {
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.clear_guard_tracking();
                }
                self.state.step(Event::WorkerDied(id))
            }
            OwnerMessage::SamplerDied(reason) => {
                self.health.record_fatal(reason);
                self.fatal_stop = true;
                return;
            }
            OwnerMessage::GuardHealth(guard_health) => {
                if let Some(ref shared) = self.shared_guard_health {
                    *shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(guard_health.clone());
                }
                self.guard_health = Some(guard_health);
                return;
            }
            OwnerMessage::GuardPaused { id, at_ms } => {
                let live_unpaused = matches!(
                    self.state.jobs().get(&id).map(|j| &j.phase),
                    Some(
                        JobPhase::Running { cancel: false, .. }
                            | JobPhase::Adopted { cancel: false, .. }
                    )
                );
                if live_unpaused
                    && let Some(meta) = self.jobs.get_mut(&id)
                    && meta.guard_added
                    && meta.guard_outcome != GuardOutcome::Stopped
                    && meta.guard_paused_since_ms.is_none()
                {
                    meta.guard_paused_since_ms = Some(at_ms);
                    meta.guard_pause_count = meta.guard_pause_count.saturating_add(1);
                    Self::wake_job(meta, JobCommand::Diagnostic(GUARD_PAUSED_LINE.to_owned()));
                    self.sync_guard_hold();
                }
                return;
            }
            OwnerMessage::GuardResumed { id, at_ms } => {
                if let Some(meta) = self.jobs.get_mut(&id)
                    && let Some(since) = meta.guard_paused_since_ms.take()
                {
                    meta.guard_pause_total_ms = meta
                        .guard_pause_total_ms
                        .saturating_add(at_ms.saturating_sub(since));
                    if meta.guard_outcome != GuardOutcome::Stopped {
                        Self::wake_job(meta, JobCommand::Diagnostic(GUARD_RESUMED_LINE.to_owned()));
                    }
                    self.sync_guard_hold();
                }
                return;
            }
            OwnerMessage::GuardStopped { id, at_ms } => {
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.guard_outcome = GuardOutcome::Stopped;
                    meta.guard_added = false;
                    if let Some(since) = meta.guard_paused_since_ms.take() {
                        meta.guard_pause_total_ms = meta
                            .guard_pause_total_ms
                            .saturating_add(at_ms.saturating_sub(since));
                    }
                    meta.termination = None;
                    meta.stopped_on_disconnect = false;
                    self.sync_guard_hold();
                }
                return;
            }
            OwnerMessage::GuardRemoved { id, at_ms } => {
                if let Some(meta) = self.jobs.get_mut(&id) {
                    meta.clear_guard_tracking_at(at_ms);
                    self.sync_guard_hold();
                }
                return;
            }
            OwnerMessage::GuardDied { at_ms } => {
                for meta in self.jobs.values_mut() {
                    if let Some(since) = meta.guard_paused_since_ms.take() {
                        if meta.guard_outcome == GuardOutcome::Known {
                            meta.guard_outcome = GuardOutcome::DiedWhilePaused;
                        }
                        meta.guard_pause_total_ms = meta
                            .guard_pause_total_ms
                            .saturating_add(at_ms.saturating_sub(since));
                        if meta.guard_outcome != GuardOutcome::Stopped {
                            Self::wake_job(
                                meta,
                                JobCommand::Diagnostic(GUARD_RESUMED_LINE.to_owned()),
                            );
                        }
                    }
                }
                self.sync_guard_hold();
                return;
            }
            OwnerMessage::ServiceStop => {
                self.stop_guard();
                self.stop_deadline = Some(Instant::now() + STOP_WAIT);
                self.state.step(Event::ServiceStopRequested)
            }
            #[cfg(test)]
            OwnerMessage::PanicForTest => {
                panic!("simulated scheduler owner thread failure");
            }
        };
        self.dispatch(effects, refresh_queued);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn owner_loop(
    host: String,
    uid: u32,
    owner_rx: &mpsc::Receiver<OwnerMessage>,
    self_tx: mpsc::Sender<OwnerMessage>,
    sampler_tx: mpsc::Sender<SamplerMessage>,
    health: Arc<RuntimeHealth>,
    config: SchedulerConfig,
    startup: Option<StartupAdoption>,
    #[cfg(test)] cleanup_test: CleanupTestConfig,
) {
    let mut owner = Owner {
        state: SchedulerState::new(config),
        host,
        uid,
        armed_timer: None,
        self_tx,
        sampler_tx,
        health,
        jobs: BTreeMap::new(),
        connection_to_job: BTreeMap::new(),
        controls: BTreeMap::new(),
        latest_sample: None,
        latest_host_obs: None,
        guard: None,
        guard_health: None,
        shared_guard_health: None,
        guard_hold_active: false,
        active_slot_hold: None,
        released_slot_hold: 0,
        fatal_stop: false,
        clean_exit: false,
        stop_deadline: None,
        #[cfg(test)]
        cleanup_test,
    };
    if let Some(StartupAdoption {
        jobs,
        guard,
        initial_guard_health,
        shared_guard_health,
        ready_tx,
    }) = startup
    {
        owner.guard = guard;
        owner.guard_health = initial_guard_health;
        owner.shared_guard_health = Some(shared_guard_health);
        owner.adopt_jobs(jobs);
        drop(ready_tx);
    }
    loop {
        if owner.fatal_stop || owner.clean_exit {
            return;
        }
        let next = match owner.armed_timer {
            // Nothing sets a timer once the service is stopping.
            None if let Some(deadline) = owner.stop_deadline => {
                match owner_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(message) => Some(message),
                    Err(RecvTimeoutError::Timeout) if !owner.state.can_leave_jobs() => {
                        owner_rx.recv().ok()
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        // On its own thread, so a full stderr pipe cannot hold up the stop.
                        let _ = std::thread::Builder::new().spawn(|| {
                            crate::stderr::write_line(format_args!(
                                "cede: A job did not stop in time. The service is stopping without it. The next service keeps track of it."
                            ));
                        });
                        None
                    }
                    Err(RecvTimeoutError::Disconnected) => None,
                }
            }
            None => owner_rx.recv().ok(),
            Some(target_ns) => {
                let Some(wait) = owner.step_timer_if_due(target_ns) else {
                    continue;
                };
                match owner_rx.recv_timeout(wait) {
                    Ok(message) => Some(message),
                    Err(RecvTimeoutError::Timeout) => {
                        let _ = owner.step_timer_if_due(target_ns);
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => None,
                }
            }
        };
        let Some(message) = next else {
            owner.clean_exit = true;
            break;
        };
        owner.handle_message(message);
    }
}

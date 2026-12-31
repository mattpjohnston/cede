//! Pure OS-independent scheduler core for the Cede service.
//!
//! All transitions run through [`SchedulerState::step`] with no OS calls,
//! clock reads, threads, or I/O.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::{string::String, vec, vec::Vec};
use core::num::NonZeroU64;

use crate::{
    ActiveHold, AdmissionAction, Budget, Decision, DiskReading, DiskTarget, EffectiveLimits,
    GroupMemory, HoldState, HostReadings, MAX_QUEUE_BYPASSES, MAX_WAIT_MS, StaticLimits,
    WaitBlockReason, admission_reserve_bytes, competing_reserved_bytes,
    cpu_room::{CPU_ROOM_JOBS, CpuRoom, CpuTimes},
    decide_with_hold, effective_cgroup_limits, is_deadline_reached, subtree_reserved_bytes,
    subtree_used_bytes, target_identity_matches,
};

const NS_PER_MS: u128 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId(pub u128);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplyId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolId(pub u32);
impl PoolId {
    pub const DEFAULT: Self = Self(0);
}

pub const DEFAULT_MAX_RUNNING: usize = 16;
pub const MAX_NESTED_EXTRA: usize = 32;
pub const MAX_WAITING: usize = 64;

pub const DEFAULT_PACE_INTERVAL_NS: u64 = 2_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulerConfig {
    pub max_running: usize,
    pub max_nested_extra: usize,
    pub max_waiting: usize,
    pub max_bypasses: u32,
    pub recheck_interval_ns: u64,
    pub poll_interval_ns: u64,
    pub pace_interval_ns: u64,
}
impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_running: DEFAULT_MAX_RUNNING,
            max_nested_extra: MAX_NESTED_EXTRA,
            max_waiting: MAX_WAITING,
            max_bypasses: MAX_QUEUE_BYPASSES,
            recheck_interval_ns: 500_000_000,
            poll_interval_ns: 50_000_000,
            pace_interval_ns: DEFAULT_PACE_INTERVAL_NS,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitFit {
    Ready,
    Memory,
    Slot,
    Processors,
    Hold(ActiveHold),
    PendingDisk,
}
#[derive(Clone, Copy)]
struct QueuedEval {
    comp: Reserved,
    fit: WaitFit,
    zd: bool,
    nested: bool,
    blocks_nested: bool,
    bypasses: u32,
}
impl QueuedEval {
    const fn bypass_exempt(self) -> bool {
        matches!(
            self.fit,
            WaitFit::PendingDisk
                // Every job that can wait is held by the same rule, so nobody jumps ahead.
                | WaitFit::Processors
                | WaitFit::Hold(ActiveHold::DiskSpace {
                    target: DiskTarget::WorkingDir,
                    ..
                })
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reserved {
    pub bytes: u64,
    pub used_bytes: u64,
    /// Host memory that the decision kept free, for the receipt.
    pub host_reserve_bytes: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunRequest {
    pub id: JobId,
    pub pool: PoolId,
    pub parent: Option<JobId>,
    pub requested_bytes: NonZeroU64,
    pub limit_bytes: Option<NonZeroU64>,
    pub wait_ms: u64,
    pub stop_on_disconnect: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelSource {
    Owner,
    ClientDisconnect,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub cgroup: String,
    pub total_memory_bytes: u64,
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub vm_held_bytes: u64,
    pub groups: Vec<GroupMemory>,
    pub slot_free: bool,
    pub scope_usage: BTreeMap<JobId, u64>,
    pub host: HostReadings,
    pub host_observed_ns: u64,
    pub job_disks: BTreeMap<JobId, DiskReading>,
    pub cpu: Option<CpuTimes>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeInfo {
    pub scope: String,
    pub pid: u32,
    pub start_ticks: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedInfo {
    pub deadline_ns: u128,
    pub bypasses: u32,
    pub reason: WaitBlockReason,
    pub cgroup: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainingInfo {
    pub scope: String,
    pub next: Option<Outcome>,
    pub live: Option<ScopeInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopePlan {
    Inherited,
    CreatedScope(NonZeroU64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavePhase {
    Uncollected,
    Final,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitOutcome {
    Exited(u8),
    Signaled(i32),
    Lost,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryKind {
    Status { include_queued: bool },
    Inspect(JobId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Uncollected,
    Deferred(WaitBlockReason),
    Expired(WaitBlockReason),
    Aborted,
    Cancelled,
    LaunchFailed,
    Exited(u8),
    Signaled(i32),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobView {
    Queued,
    Starting,
    Running,
    CancelPending,
    Final(Outcome),
    Unknown,
}
impl JobView {
    #[must_use]
    pub const fn can_cancel(self) -> bool {
        matches!(self, Self::Queued | Self::Running | Self::CancelPending)
    }
    #[must_use]
    pub const fn is_stale(self) -> bool {
        matches!(self, Self::Unknown | Self::Final(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientNotice {
    Queued {
        id: JobId,
        reason: WaitBlockReason,
        wait_ms: u64,
    },
    Admitted(JobId),
    Finished(JobId, Outcome),
    Rejected(JobId, &'static str),
    Error(JobId, String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlSnapshot {
    Status {
        stopping: bool,
        total_reserved: u64,
        total_used: u64,
        running_jobs: usize,
        max_running: usize,
        jobs: Vec<(JobId, JobView)>,
        holds: Vec<ActiveHold>,
    },
    Inspect(Option<JobView>),
    CancelAccepted(JobId, JobView, bool),
    CancelRejected(JobId, String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    JobAdopted {
        id: JobId,
        requested_bytes: NonZeroU64,
        scope: String,
    },
    RunSubmitted(ConnId, RunRequest),
    ClientDisconnected(ConnId),
    HostReadingsUpdated {
        readings: HostReadings,
        observed_ns: u64,
    },
    GuardPauseChanged(bool),
    SampleReady {
        sample_gen: u64,
        sample: Sample,
        boot_ns: u64,
    },
    SampleFailed {
        sample_gen: u64,
        error: String,
    },
    ScopePrepared {
        id: JobId,
        live: ScopeInfo,
    },
    LaunchStarted(JobId),
    LaunchFailed {
        id: JobId,
        scope: Option<String>,
    },
    ReceiptSaved(JobId, SavePhase, Result<(), String>),
    JobExited(JobId, ExitOutcome),
    AdoptedMainExited(JobId),
    ScopeTornDown(JobId),
    CancelRequested {
        reply: ReplyId,
        id: JobId,
        pid: Option<u32>,
        start_ticks: Option<u64>,
        boot_ns: u64,
    },
    CancelSignaled(ReplyId, JobId),
    ControlQuery(ReplyId, QueryKind),
    TimerFired(u64),
    WorkerDied(JobId),
    ServiceStopRequested,
}
/// Worker that runs a scope teardown (`JobThread` or `DetachedCleanup` after worker death).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeardownRunner {
    JobThread,
    DetachedCleanup,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    RequestSample {
        sample_gen: u64,
        scopes: Vec<(JobId, String)>,
    },
    ArmTimer(Option<u64>),
    PrepareScope(JobId, PoolId, ScopePlan, Reserved),
    ReleaseGo(JobId),
    AbortScope(JobId),
    /// Stop waiting for a job's helper to start its command, which can hang on a
    /// dead network mount. `LaunchStarted` follows, so the job can be stopped.
    InterruptLaunch(JobId),
    SaveReceipt(JobId, SavePhase, Outcome, Reserved),
    /// Send the one SIGTERM round for an explicit cancel, then report the result.
    SignalScope(ReplyId, JobId, Option<ScopeInfo>),
    /// Wait out the grace period, kill what is left and report `ScopeTornDown`.
    /// `sigterm` is false when `SignalScope` already sent the signal: a second
    /// round would kill the job's own cleanup commands.
    TeardownScope {
        id: JobId,
        scope: String,
        sigterm: bool,
        runner: TeardownRunner,
    },
    WatchPidfd(JobId),
    NotifyClient(ConnId, ClientNotice),
    ReplyControl(ReplyId, ControlSnapshot),
    ExitService,
}

/// Exclusive lifecycle phase for a job inside [`SchedulerState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobPhase {
    Pending(u64),
    Queued(QueuedInfo),
    Preparing(Option<Outcome>),
    Persisting(ScopeInfo, Option<Outcome>),
    Starting { live: ScopeInfo, cancel: bool },
    Running { live: ScopeInfo, cancel: bool },
    Adopted { scope: String, cancel: bool },
    Draining(DrainingInfo),
    AwaitingExit,
    Finalizing(Outcome, Option<ReplyId>, bool),
    Uncollected(Option<String>),
}
impl JobPhase {
    #[must_use]
    pub const fn holds_reservation(&self) -> bool {
        !matches!(
            self,
            Self::Pending(_) | Self::Queued(_) | Self::Finalizing(.., false)
        )
    }
    const fn is_active_parent(&self) -> bool {
        matches!(
            self,
            Self::Preparing(None)
                | Self::Persisting(_, None)
                | Self::Starting { cancel: false, .. }
                | Self::Running { cancel: false, .. }
                | Self::Adopted { cancel: false, .. }
        )
    }
    fn live_scope(&self) -> Option<&str> {
        match self {
            Self::Running { live, .. } => Some(&live.scope),
            Self::Draining(d) => Some(&d.scope),
            _ => None,
        }
    }
    #[must_use]
    pub const fn view(&self) -> JobView {
        match self {
            Self::Queued(_) => JobView::Queued,
            Self::Running { cancel: false, .. } | Self::Adopted { cancel: false, .. } => {
                JobView::Running
            }
            Self::Starting { cancel: true, .. }
            | Self::Running { cancel: true, .. }
            | Self::Adopted { cancel: true, .. } => JobView::CancelPending,
            Self::Draining(d) if d.live.is_some() => JobView::CancelPending,
            Self::Draining(_)
            | Self::AwaitingExit
            | Self::Uncollected(_)
            | Self::Finalizing(.., true) => JobView::Unknown,
            Self::Finalizing(out, ..) => JobView::Final(*out),
            _ => JobView::Starting,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub req: RunRequest,
    pub conn: Option<ConnId>,
    pub announced: bool,
    pub uncollected_saved: bool,
    pub wait_reason: Option<WaitBlockReason>,
    pub reserved: Reserved,
    pub phase: JobPhase,
    signaled: bool,
    cancel_source: Option<CancelSource>,
}
impl Job {
    #[must_use]
    pub const fn cancel_source(&self) -> Option<CancelSource> {
        self.cancel_source
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchedulerState {
    config: SchedulerConfig,
    jobs: BTreeMap<JobId, Job>,
    queue: VecDeque<JobId>,
    next_seq: u64,
    sample_gen: u64,
    sample_in_flight: Option<u64>,
    last_sample_ns: Option<u64>,
    last_usage: BTreeMap<JobId, u64>,
    holds: HoldState,
    last_host_ns: Option<u64>,
    pace_next_ns: Option<u64>,
    cpu_room: CpuRoom,
    armed_timer: Option<u64>,
    stopping: bool,
    exited: bool,
}

impl SchedulerState {
    #[must_use]
    pub fn new(config: SchedulerConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }
    #[must_use]
    pub const fn jobs(&self) -> &BTreeMap<JobId, Job> {
        &self.jobs
    }
    #[must_use]
    pub fn queue(&self, pool: PoolId) -> Option<&VecDeque<JobId>> {
        (pool == PoolId::DEFAULT).then_some(&self.queue)
    }
    #[must_use]
    pub const fn sample_gen(&self) -> u64 {
        self.sample_gen
    }
    #[must_use]
    pub const fn is_stopping(&self) -> bool {
        self.stopping
    }
    /// True when every job left may still have a live process. A service that waited
    /// long enough can leave those to the next one. A receipt that is being saved
    /// must not be left, because its result would be lost.
    #[must_use]
    pub fn can_leave_jobs(&self) -> bool {
        self.jobs.values().all(|j| {
            matches!(
                j.phase,
                JobPhase::Starting { .. }
                    | JobPhase::Running { .. }
                    | JobPhase::Adopted { .. }
                    | JobPhase::Draining(_)
                    | JobPhase::Uncollected(_)
            )
        })
    }
    #[must_use]
    pub fn running_count(&self) -> usize {
        self.jobs
            .values()
            .filter(|j| j.phase.holds_reservation())
            .count()
    }
    #[must_use]
    pub fn total_reserved_bytes(&self) -> u128 {
        self.subtree(None, (None, 0), None, None).0
    }
    #[must_use]
    pub fn total_used_bytes(&self) -> u128 {
        let u = Some(&self.last_usage);
        self.subtree(None, (None, 0), None, u).1
    }

    pub fn step(&mut self, event: Event) -> Vec<Effect> {
        let mut fx = Vec::new();
        match event {
            Event::JobAdopted {
                id,
                requested_bytes,
                scope,
            } => self.on_adopted(id, requested_bytes, scope, &mut fx),
            Event::RunSubmitted(c, r) => self.on_submit(c, r, &mut fx),
            Event::ClientDisconnected(c) => self.on_client_disconnected(c, &mut fx),
            Event::HostReadingsUpdated {
                readings,
                observed_ns,
            } => self.on_host_readings(readings, observed_ns, &mut fx),
            Event::GuardPauseChanged(paused) => self.on_guard_pause_changed(paused, &mut fx),
            Event::SampleReady {
                sample_gen: g,
                sample,
                boot_ns,
            } => self.on_sample(g, &sample, boot_ns, &mut fx),
            Event::SampleFailed {
                sample_gen: g,
                error,
            } => {
                if self.sample_in_flight == Some(g) {
                    self.sample_in_flight = None;
                }
                if !self.stopping && g == self.sample_gen {
                    self.fail_waiting(&error, &mut fx);
                } else if !self.stopping {
                    self.request_sample(&mut fx);
                }
            }
            Event::ScopePrepared { id, live } => self.on_prepared(id, live, &mut fx),
            Event::LaunchStarted(id) => {
                if let Some(JobPhase::Starting { live, cancel }) = self.phase_of(id) {
                    let scope = live.scope.clone();
                    self.set_phase(id, JobPhase::Running { live, cancel });
                    fx.push(Effect::WatchPidfd(id));
                    if cancel {
                        let sigterm = !self.jobs[&id].signaled;
                        self.mark_signaled(id);
                        fx.push(teardown(id, &scope, sigterm));
                    }
                }
            }
            Event::LaunchFailed { id, scope } => self.on_failed(id, scope, &mut fx),
            Event::ReceiptSaved(id, ph, r) => self.on_saved(id, ph, r, &mut fx),
            Event::JobExited(id, o) => self.on_exited(id, o, &mut fx),
            Event::AdoptedMainExited(id) => self.on_adopted_main_exited(id, &mut fx),
            Event::ScopeTornDown(id) => self.on_torn_down(id, &mut fx),
            Event::CancelRequested {
                reply,
                id,
                pid,
                start_ticks,
                boot_ns,
            } => self.on_cancel(reply, id, (pid, start_ticks), boot_ns, &mut fx),
            Event::CancelSignaled(r, id) => accept_pending(r, id, false, &mut fx),
            Event::ControlQuery(r, q) => self.on_query(r, q, &mut fx),
            Event::TimerFired(b) => {
                self.armed_timer = None;
                if !self.stopping {
                    self.expire_all(b, &mut fx);
                    self.request_sample(&mut fx);
                }
            }
            Event::WorkerDied(id) => self.on_worker_died(id, &mut fx),
            Event::ServiceStopRequested => {
                self.stopping = true;
                for id in self.jobs.keys().copied().collect::<Vec<_>>() {
                    let _ = self.abort_job(id, Outcome::Aborted, false, None, &mut fx);
                    if matches!(self.jobs.get(&id), Some(j) if matches!(j.phase, JobPhase::Starting { .. }))
                    {
                        fx.push(Effect::InterruptLaunch(id));
                    }
                }
            }
        }
        self.sync_timer(&mut fx);
        // A job that is being stopped keeps the service alive until it is gone.
        // Otherwise a command that ignores SIGTERM would outlive its cancel.
        let live = |j: &Job| {
            matches!(
                j.phase,
                JobPhase::Running { cancel: false, .. }
                    | JobPhase::Adopted { cancel: false, .. }
                    | JobPhase::Uncollected(_)
            )
        };
        if self.stopping && !self.exited && self.jobs.values().all(live) {
            self.exited = true;
            fx.push(Effect::ExitService);
        }
        fx
    }

    fn phase_of(&self, id: JobId) -> Option<JobPhase> {
        self.jobs.get(&id).map(|j| j.phase.clone())
    }
    fn set_phase(&mut self, id: JobId, phase: JobPhase) {
        if let Some(j) = self.jobs.get_mut(&id) {
            j.phase = phase;
        }
    }
    fn mark_signaled(&mut self, id: JobId) {
        if let Some(j) = self.jobs.get_mut(&id) {
            j.signaled = true;
        }
    }
    fn set_cancel_source(&mut self, id: JobId, source: CancelSource) {
        if let Some(j) = self.jobs.get_mut(&id)
            && j.cancel_source.is_none()
        {
            j.cancel_source = Some(source);
        }
    }
    fn reject_pending(&mut self, id: JobId, msg: &'static str, fx: &mut Vec<Effect>) {
        let conn = self.jobs.remove(&id).and_then(|j| j.conn);
        notify(conn, ClientNotice::Rejected(id, msg), fx);
    }
    fn ensure_parent_active(&self, mut parent: Option<JobId>) -> Option<&'static str> {
        for _ in 0..=self.jobs.len() {
            let id = parent?;
            let Some(job) = self.jobs.get(&id) else {
                return Some("parent exited");
            };
            if !job.phase.is_active_parent() {
                return Some("parent stopping");
            }
            parent = job.req.parent;
        }
        Some("parent stopping")
    }
    fn on_adopted(
        &mut self,
        id: JobId,
        requested_bytes: NonZeroU64,
        scope: String,
        fx: &mut Vec<Effect>,
    ) {
        if self.stopping || self.jobs.contains_key(&id) {
            return;
        }
        let req = RunRequest {
            id,
            pool: PoolId::DEFAULT,
            parent: None,
            requested_bytes,
            limit_bytes: None,
            wait_ms: 0,
            stop_on_disconnect: false,
        };
        let phase = JobPhase::Adopted {
            scope,
            cancel: false,
        };
        let job = Job {
            req,
            conn: None,
            announced: true,
            uncollected_saved: true,
            wait_reason: None,
            reserved: Reserved::default(),
            phase,
            signaled: false,
            cancel_source: None,
        };
        self.jobs.insert(id, job);
        self.sample_gen = self.sample_gen.saturating_add(1);
        self.request_sample(fx);
    }
    fn on_submit(&mut self, conn: ConnId, req: RunRequest, fx: &mut Vec<Effect>) {
        let checks = [
            (self.stopping, "stopping"),
            (req.pool != PoolId::DEFAULT, "unknown pool"),
            (self.jobs.contains_key(&req.id), "duplicate id"),
            (req.wait_ms > MAX_WAIT_MS, "invalid wait"),
        ];
        let msg = checks.into_iter().find_map(|(b, m)| b.then_some(m));
        if let Some(msg) = msg.or_else(|| self.ensure_parent_active(req.parent)) {
            return notify(Some(conn), ClientNotice::Rejected(req.id, msg), fx);
        }
        let phase = JobPhase::Pending(self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        let job = Job {
            req,
            conn: Some(conn),
            announced: false,
            uncollected_saved: false,
            wait_reason: None,
            reserved: Reserved::default(),
            phase,
            signaled: false,
            cancel_source: None,
        };
        self.jobs.insert(req.id, job);
        self.request_sample(fx);
    }
    fn on_client_disconnected(&mut self, conn: ConnId, fx: &mut Vec<Effect>) {
        if self.stopping {
            return;
        }
        // These jobs keep their client. It may only have been told to stop, and then it
        // still wants the answer.
        let jobs = self.jobs.values();
        let to_stop: Vec<_> = jobs
            .filter(|j| j.conn == Some(conn) && j.req.stop_on_disconnect)
            .map(|j| j.req.id)
            .collect();
        for id in to_stop {
            self.stop_on_disconnect_job(id, fx);
        }
    }
    fn stop_on_disconnect_job(&mut self, id: JobId, fx: &mut Vec<Effect>) {
        let Some(phase) = self.phase_of(id) else {
            return;
        };
        let source = CancelSource::ClientDisconnect;
        let mut stop_descendants = false;
        let mut resample = false;
        match phase {
            JobPhase::Pending(_) => {
                self.reject_pending(id, "client disconnected", fx);
            }
            JobPhase::Queued(_) => {
                self.set_cancel_source(id, source);
                self.end_queued(id, Outcome::Cancelled, None, fx);
                stop_descendants = true;
                resample = true;
            }
            JobPhase::Preparing(None)
            | JobPhase::Persisting(_, None)
            | JobPhase::Starting { cancel: false, .. }
            | JobPhase::Running { cancel: false, .. } => {
                let _ = self.abort_job(id, Outcome::Cancelled, true, Some(source), fx);
                stop_descendants = true;
            }
            // The command ended by itself, but its client went away before Cede
            // could tell it so. The jobs it started have lost that client too.
            JobPhase::Draining(DrainingInfo { live: Some(_), .. })
            | JobPhase::Finalizing(Outcome::Exited(_) | Outcome::Signaled(_), ..) => {
                stop_descendants = true;
            }
            _ => {}
        }
        if stop_descendants {
            resample |= self.abort_descendants(id, false, Some(source), fx);
        }
        if resample {
            self.request_sample(fx);
        }
    }
    // A waiter held only by its own folder's disk can wait for hours. It must not
    // keep spacing out other starts after the host has recovered.
    fn has_paced_waiter(&self) -> bool {
        self.queue.iter().any(|id| {
            !matches!(&self.jobs[id].phase, JobPhase::Queued(q) if q.reason.is_work_dir_hold())
        })
    }
    fn apply_host_readings(&mut self, readings: HostReadings, observed_ns: u64) -> bool {
        if self.last_host_ns.is_some_and(|last| observed_ns < last) {
            return false;
        }
        self.last_host_ns = Some(observed_ns);
        self.holds.update(readings);
        if self.holds.any_host_hold() && !self.queue.is_empty() {
            self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
        }
        true
    }
    fn on_host_readings(&mut self, readings: HostReadings, observed_ns: u64, fx: &mut Vec<Effect>) {
        if self.stopping {
            return;
        }
        let was_held = self.holds.any_host_hold();
        if self.apply_host_readings(readings, observed_ns)
            && was_held
            && !self.holds.any_host_hold()
            && !self.queue.is_empty()
        {
            self.request_sample(fx);
        }
    }
    fn on_guard_pause_changed(&mut self, paused: bool, fx: &mut Vec<Effect>) {
        if self.stopping {
            return;
        }
        let was_held = self.holds.any_host_hold();
        self.holds.set_guard_paused(paused);
        if self.holds.any_host_hold() && !self.queue.is_empty() {
            self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
        }
        if was_held && !self.holds.any_host_hold() && !self.queue.is_empty() {
            self.request_sample(fx);
        }
    }
    fn on_sample(&mut self, gen_id: u64, s: &Sample, boot: u64, fx: &mut Vec<Effect>) {
        if self.sample_in_flight == Some(gen_id) {
            self.sample_in_flight = None;
        }
        if self.stopping {
            return;
        }
        self.expire_all(boot, fx);
        // Host pressure does not depend on which jobs run, so keep it from a sample
        // that is out of date for admission. Dropping it could miss a peak.
        self.apply_host_readings(s.host, s.host_observed_ns);
        if gen_id != self.sample_gen {
            return self.request_sample(fx);
        }
        self.last_sample_ns = Some(boot);
        self.cpu_room.note(boot, s.cpu);
        self.last_usage.clear();
        for (&id, &b) in &s.scope_usage {
            if let Some(j) = self.jobs.get(&id)
                && j.phase.live_scope().is_some()
            {
                self.last_usage.insert(id, b);
            }
        }
        let Some(eff) = valid_limits(&s.groups) else {
            return self.fail_waiting("No finite memory.max limit in sample.", fx);
        };
        for id in self.queue.clone() {
            let r = self.jobs[&id].req;
            if matches!(&self.jobs[&id].phase, JobPhase::Queued(q) if q.cgroup != s.cgroup) {
                self.end_queued(id, Outcome::Aborted, None, fx);
            } else if !static_limits(s, eff, r.limit_bytes).can_ever_fit(r.requested_bytes) {
                self.jobs.get_mut(&id).expect("q").reserved = self.cand_info(r, s).0;
                self.end_queued(id, Outcome::Deferred(WaitBlockReason::Memory), None, fx);
            }
        }
        let (p_adm, p_res) = self.promote_queue(s, eff, boot, fx);
        let (n_adm, n_res) = self.admit_new(s, eff, boot, fx);
        if p_adm || n_adm {
            self.sample_gen = self.sample_gen.saturating_add(1);
        }
        if p_res || n_res {
            self.request_sample(fx);
        }
    }
    fn on_prepared(&mut self, id: JobId, l: ScopeInfo, fx: &mut Vec<Effect>) {
        let Some(JobPhase::Preparing(abort)) = self.phase_of(id) else {
            return;
        };
        if let Some(out) = abort {
            return self.drain(id, l.scope, Some(out), true, fx);
        }
        let comp = self.jobs[&id].reserved;
        self.set_phase(id, JobPhase::Persisting(l, None));
        let u = Outcome::Uncollected;
        fx.push(Effect::SaveReceipt(id, SavePhase::Uncollected, u, comp));
    }
    fn on_failed(&mut self, id: JobId, scope: Option<String>, fx: &mut Vec<Effect>) {
        match self.phase_of(id) {
            Some(JobPhase::Preparing(abort)) => {
                let out = abort.unwrap_or(Outcome::LaunchFailed);
                if let Some(sc) = scope {
                    self.drain(id, sc, Some(out), false, fx);
                } else {
                    let _ = self.abort_descendants(id, true, None, fx);
                    self.release_res(id, false, fx);
                    self.finalize(id, out, None, fx);
                }
            }
            Some(JobPhase::Starting { live, .. }) => {
                self.drain(id, live.scope, Some(Outcome::LaunchFailed), false, fx);
            }
            _ => {}
        }
    }
    fn on_saved(&mut self, id: JobId, ph: SavePhase, r: Result<(), String>, fx: &mut Vec<Effect>) {
        match (ph, self.phase_of(id)) {
            (SavePhase::Uncollected, Some(JobPhase::Persisting(live, abort))) => match (r, abort) {
                (Ok(()), Some(out)) => {
                    let j = self.jobs.get_mut(&id).expect("pers");
                    (j.announced, j.uncollected_saved) = (true, true);
                    self.drain(id, live.scope, Some(out), true, fx);
                }
                (Ok(()), None) => {
                    let j = self.jobs.get_mut(&id).expect("pers");
                    if !j.announced {
                        notify(j.conn, ClientNotice::Admitted(id), fx);
                    }
                    j.announced = true;
                    j.uncollected_saved = true;
                    j.phase = JobPhase::Starting {
                        live,
                        cancel: false,
                    };
                    fx.push(Effect::ReleaseGo(id));
                }
                (Err(e), _) => {
                    notify(self.jobs[&id].conn, ClientNotice::Error(id, e), fx);
                    self.drain(id, live.scope, None, true, fx);
                }
            },
            (SavePhase::Final, Some(JobPhase::Finalizing(out, reply, holds_res))) => {
                let conn = self.jobs.get(&id).and_then(|j| j.conn);
                if holds_res {
                    self.release_res(id, true, fx);
                } else {
                    self.jobs.remove(&id);
                }
                let (snap, note) = match r {
                    Ok(()) => (
                        ControlSnapshot::CancelAccepted(id, JobView::Final(out), false),
                        ClientNotice::Finished(id, out),
                    ),
                    Err(e) => (
                        ControlSnapshot::CancelRejected(id, e.clone()),
                        ClientNotice::Error(id, e),
                    ),
                };
                if let Some(rep) = reply {
                    fx.push(Effect::ReplyControl(rep, snap));
                }
                notify(conn, note, fx);
            }
            _ => {}
        }
    }
    fn on_exited(&mut self, id: JobId, outcome: ExitOutcome, fx: &mut Vec<Effect>) {
        let out = match outcome {
            ExitOutcome::Exited(c) => Some(Outcome::Exited(c)),
            ExitOutcome::Signaled(s) => Some(Outcome::Signaled(s)),
            ExitOutcome::Lost => None,
        };
        let lost = || ClientNotice::Error(id, String::from("Exit status lost."));
        match self.phase_of(id) {
            Some(JobPhase::Running { live, cancel }) => {
                let _ = self.abort_descendants(id, true, None, fx);
                let Some(o) = out else {
                    notify(self.jobs[&id].conn, lost(), fx);
                    self.last_usage.remove(&id);
                    return self.set_phase(id, JobPhase::Uncollected(Some(live.scope)));
                };
                let scope = live.scope.clone();
                if !cancel {
                    self.mark_signaled(id);
                    fx.push(teardown(id, &scope, true));
                }
                let (next, live) = (Some(o), Some(live));
                self.set_phase(id, JobPhase::Draining(DrainingInfo { scope, next, live }));
            }
            Some(JobPhase::AwaitingExit) => {
                let _ = self.abort_descendants(id, true, None, fx);
                if let Some(o) = out {
                    self.finalize(id, o, None, fx);
                } else {
                    notify(self.jobs[&id].conn, lost(), fx);
                    self.last_usage.remove(&id);
                    self.set_phase(id, JobPhase::Uncollected(None));
                }
            }
            _ => {}
        }
    }
    fn on_adopted_main_exited(&mut self, id: JobId, fx: &mut Vec<Effect>) {
        let Some(JobPhase::Adopted {
            scope,
            cancel: false,
        }) = self.phase_of(id)
        else {
            return;
        };
        let _ = self.abort_descendants(id, true, None, fx);
        let sigterm = !self.jobs[&id].signaled;
        self.mark_signaled(id);
        self.set_phase(
            id,
            JobPhase::Adopted {
                scope: scope.clone(),
                cancel: true,
            },
        );
        fx.push(teardown_by(
            id,
            &scope,
            sigterm,
            TeardownRunner::DetachedCleanup,
        ));
    }
    fn on_torn_down(&mut self, id: JobId, fx: &mut Vec<Effect>) {
        match self.phase_of(id) {
            Some(JobPhase::Draining(d)) => {
                if let Some(out) = d.next {
                    self.finalize(id, out, None, fx);
                    if self.jobs.get(&id).is_some_and(|j| j.uncollected_saved) {
                        self.last_usage.remove(&id);
                    } else {
                        self.release_res(id, false, fx);
                    }
                } else {
                    self.release_res(id, true, fx);
                }
            }
            Some(JobPhase::Running { cancel: true, .. }) => {
                self.last_usage.remove(&id);
                self.set_phase(id, JobPhase::AwaitingExit);
            }
            Some(JobPhase::Adopted { .. }) => {
                let _ = self.abort_descendants(id, true, None, fx);
                self.release_res(id, true, fx);
            }
            Some(JobPhase::Uncollected(Some(_))) => self.set_phase(id, JobPhase::Uncollected(None)),
            _ => {}
        }
    }
    // WorkerDied(id): Pending/Queued drop (Queued resamples); Preparing,
    // AwaitingExit and Uncollected(None) release and drop; Finalizing rejects
    // any cancel reply, releases if held and drops; live-scope phases hold
    // reservations until ScopeTornDown via DetachedCleanup with no outcome.
    fn on_worker_died(&mut self, id: JobId, fx: &mut Vec<Effect>) {
        let (scope, sigterm) = match self.phase_of(id) {
            None | Some(JobPhase::Adopted { .. }) => return,
            Some(JobPhase::Pending(_)) => return drop(self.jobs.remove(&id)),
            Some(JobPhase::Queued(_)) => {
                self.queue.retain(|&x| x != id);
                self.jobs.remove(&id);
                self.sample_gen = self.sample_gen.saturating_add(1);
                return self.request_sample(fx);
            }
            Some(JobPhase::Preparing(_) | JobPhase::AwaitingExit | JobPhase::Uncollected(None)) => {
                let _ = self.abort_descendants(id, true, None, fx);
                return self.release_res(id, true, fx);
            }
            Some(JobPhase::Finalizing(_, rep, holds)) => {
                let _ = rep.map(|r| rej(r, id, "worker died", fx));
                if holds {
                    return self.release_res(id, true, fx);
                }
                return drop(self.jobs.remove(&id));
            }
            Some(JobPhase::Persisting(l, _) | JobPhase::Starting { live: l, .. }) => {
                (l.scope, !self.jobs[&id].signaled)
            }
            Some(JobPhase::Running { live, cancel }) => (live.scope, !cancel),
            // Teardown was already asked for, and a second round would kill the
            // job's own cleanup commands. The kill after the grace period still runs.
            Some(JobPhase::Draining(d)) => (d.scope, false),
            Some(JobPhase::Uncollected(Some(s))) => (s, !self.jobs[&id].signaled),
        };
        let _ = self.abort_descendants(id, true, None, fx);
        if let Some(j) = self.jobs.get_mut(&id) {
            j.conn = None;
            j.signaled |= sigterm;
        }
        let run = TeardownRunner::DetachedCleanup;
        fx.push(teardown_by(id, &scope, sigterm, run));
        let (next, live) = (None, None);
        self.set_phase(id, JobPhase::Draining(DrainingInfo { scope, next, live }));
    }
    fn cancel_live(&mut self, r: ReplyId, id: JobId, live: ScopeInfo, fx: &mut Vec<Effect>) {
        self.set_cancel_source(id, CancelSource::Owner);
        self.mark_signaled(id);
        let scope = live.scope.clone();
        fx.push(Effect::SignalScope(r, id, Some(live)));
        match self.jobs.get_mut(&id).map(|j| &mut j.phase) {
            // It is torn down once the wait for its launch ends.
            Some(JobPhase::Starting { cancel, .. }) => {
                *cancel = true;
                fx.push(Effect::InterruptLaunch(id));
            }
            Some(JobPhase::Running { cancel, .. }) => {
                *cancel = true;
                fx.push(teardown(id, &scope, false));
            }
            _ => {}
        }
    }
    fn on_cancel(
        &mut self,
        r: ReplyId,
        id: JobId,
        f: (Option<u32>, Option<u64>),
        t: u64,
        fx: &mut Vec<Effect>,
    ) {
        let Some(phase) = self.phase_of(id) else {
            return rej(r, id, "not found", fx);
        };
        let (pid, ticks) = f;
        let flt = pid.is_some() || ticks.is_some();
        let (live, td) = match phase {
            JobPhase::Pending(_) => return rej(r, id, "not found", fx),
            JobPhase::Queued(q) if is_deadline_reached(u128::from(t), q.deadline_ns) => {
                self.end_queued(id, Outcome::Expired(q.reason), None, fx);
                self.request_sample(fx);
                return rej(r, id, "expired", fx);
            }
            JobPhase::Queued(_) if flt => return rej(r, id, "no pid yet", fx),
            JobPhase::Queued(_) => {
                self.set_cancel_source(id, CancelSource::Owner);
                self.end_queued(id, Outcome::Cancelled, Some(r), fx);
                let _ = self.abort_descendants(id, false, Some(CancelSource::Owner), fx);
                return self.request_sample(fx);
            }
            JobPhase::Running { live, cancel } | JobPhase::Starting { live, cancel } => {
                (live, !cancel)
            }
            JobPhase::Adopted { .. } if flt => return rej(r, id, "no verified pid", fx),
            JobPhase::Adopted { scope, cancel } => {
                if !cancel && !self.jobs[&id].signaled {
                    let teardown_effect =
                        teardown_by(id, &scope, false, TeardownRunner::DetachedCleanup);
                    self.mark_signaled(id);
                    self.set_cancel_source(id, CancelSource::Owner);
                    self.set_phase(
                        id,
                        JobPhase::Adopted {
                            scope,
                            cancel: true,
                        },
                    );
                    fx.push(Effect::SignalScope(r, id, None));
                    fx.push(teardown_effect);
                } else {
                    accept_pending(r, id, true, fx);
                }
                if self.abort_descendants(id, false, Some(CancelSource::Owner), fx) {
                    self.request_sample(fx);
                }
                return;
            }
            JobPhase::Draining(d) if d.live.is_some() => {
                let live = d.live.expect("live");
                if flt {
                    let ok = target_identity_matches(live.pid, live.start_ticks, pid, ticks);
                    let msg = ["identity mismatch", "target process exited"][usize::from(ok)];
                    return rej(r, id, msg, fx);
                }
                (live, false)
            }
            p if p.view() == JobView::Starting => return rej(r, id, "starting", fx),
            JobPhase::Finalizing(out, _, false) => {
                let wait = self.jobs[&id].wait_reason.is_some();
                let msg = match out {
                    Outcome::Cancelled => "already cancelled",
                    Outcome::Expired(_) => "already expired",
                    Outcome::Deferred(_) | Outcome::Aborted if wait => "already stopped waiting",
                    _ => "already finished",
                };
                return rej(r, id, msg, fx);
            }
            JobPhase::Uncollected(_) => return rej(r, id, "no live process handle", fx),
            _ => return rej(r, id, "already finished", fx),
        };
        if !target_identity_matches(live.pid, live.start_ticks, pid, ticks) {
            return rej(r, id, "identity mismatch", fx);
        }
        if td && !self.jobs[&id].signaled {
            self.cancel_live(r, id, live, fx);
        } else {
            accept_pending(r, id, true, fx);
        }
        let desc_source = self
            .jobs
            .get(&id)
            .and_then(|j| j.cancel_source)
            .unwrap_or(CancelSource::Owner);
        if self.abort_descendants(id, false, Some(desc_source), fx) {
            self.request_sample(fx);
        }
    }
    fn on_query(&self, r: ReplyId, query: QueryKind, fx: &mut Vec<Effect>) {
        let vis = |j: &&Job| !matches!(j.phase, JobPhase::Pending(_));
        let snap = match query {
            QueryKind::Inspect(id) => {
                ControlSnapshot::Inspect(self.jobs.get(&id).filter(vis).map(|j| j.phase.view()))
            }
            QueryKind::Status { include_queued } => {
                let total_reserved = u64::try_from(self.total_reserved_bytes()).unwrap_or(u64::MAX);
                let used = u64::try_from(self.total_used_bytes()).unwrap_or(u64::MAX);
                let total_used = used.min(total_reserved);
                let mut jobs = Vec::new();
                for j in self.jobs.values() {
                    if vis(&j) && (include_queued || !matches!(j.phase, JobPhase::Queued(_))) {
                        jobs.push((j.req.id, j.phase.view()));
                    }
                }
                ControlSnapshot::Status {
                    stopping: self.stopping,
                    total_reserved,
                    total_used,
                    running_jobs: self.running_count(),
                    max_running: self.config.max_running,
                    jobs,
                    holds: self.holds.host_holds().into_iter().flatten().collect(),
                }
            }
        };
        fx.push(Effect::ReplyControl(r, snap));
    }
    fn abort_descendants(
        &mut self,
        root: JobId,
        pending_only: bool,
        source: Option<CancelSource>,
        fx: &mut Vec<Effect>,
    ) -> bool {
        let (mut stack, mut seen) = (vec![root], Vec::new());
        while let Some(cur) = stack.pop() {
            for j in self.jobs.values() {
                if j.req.parent == Some(cur) && !seen.contains(&j.req.id) {
                    seen.push(j.req.id);
                    stack.push(j.req.id);
                }
            }
        }
        let mut removed_queued = false;
        for id in seen {
            if !pending_only {
                removed_queued |= self.abort_job(id, Outcome::Cancelled, true, source, fx);
            } else if let Some(j) = self.jobs.get(&id)
                && matches!(j.phase, JobPhase::Pending(_))
            {
                self.reject_pending(id, "parent exited", fx);
            }
        }
        removed_queued
    }
    fn abort_job(
        &mut self,
        id: JobId,
        out: Outcome,
        live_ok: bool,
        source: Option<CancelSource>,
        fx: &mut Vec<Effect>,
    ) -> bool {
        let Some(job) = self.jobs.get_mut(&id) else {
            return false;
        };
        let set_src = |slot: &mut Option<CancelSource>| {
            if let Some(s) = source
                && slot.is_none()
            {
                *slot = Some(s);
            }
        };
        match &mut job.phase {
            JobPhase::Pending(_) => {
                let msg = if out == Outcome::Cancelled {
                    "parent cancelling"
                } else {
                    "stopping"
                };
                self.reject_pending(id, msg, fx);
                false
            }
            JobPhase::Queued(_) => {
                set_src(&mut job.cancel_source);
                self.end_queued(id, out, None, fx);
                true
            }
            JobPhase::Preparing(a @ None) => {
                set_src(&mut job.cancel_source);
                *a = Some(Outcome::LaunchFailed);
                fx.push(Effect::AbortScope(id));
                false
            }
            JobPhase::Persisting(_, a @ None) => {
                set_src(&mut job.cancel_source);
                *a = Some(Outcome::LaunchFailed);
                false
            }
            JobPhase::Starting { cancel, .. } if live_ok && !*cancel => {
                set_src(&mut job.cancel_source);
                *cancel = true;
                fx.push(Effect::InterruptLaunch(id));
                false
            }
            JobPhase::Running { live, cancel } if live_ok && !*cancel => {
                set_src(&mut job.cancel_source);
                *cancel = true;
                let sigterm = !job.signaled;
                job.signaled = true;
                fx.push(teardown(id, &live.scope, sigterm));
                false
            }
            _ => false,
        }
    }
    fn fail_waiting(&mut self, err: &str, fx: &mut Vec<Effect>) {
        for id in self.jobs.keys().copied().collect::<Vec<_>>() {
            let note = ClientNotice::Error(id, String::from(err));
            match self.phase_of(id) {
                Some(JobPhase::Pending(_)) => {
                    notify(self.jobs.remove(&id).and_then(|j| j.conn), note, fx);
                }
                Some(JobPhase::Queued(_)) => self.end_queued(id, Outcome::Aborted, None, fx),
                _ => {}
            }
        }
    }
    fn expire_all(&mut self, boot: u64, fx: &mut Vec<Effect>) {
        for id in self.queue.clone() {
            if let JobPhase::Queued(q) = &self.jobs[&id].phase
                && is_deadline_reached(u128::from(boot), q.deadline_ns)
            {
                let reason = q.reason;
                self.end_queued(id, Outcome::Expired(reason), None, fx);
            }
        }
    }
    fn has_reserving_ancestor(&self, req: RunRequest) -> bool {
        let mut cur = req.parent;
        for _ in 0..=self.jobs.len() {
            let Some(p) = cur else {
                return false;
            };
            let Some(job) = self.jobs.get(&p) else {
                return false;
            };
            if job.phase.holds_reservation() {
                return true;
            }
            cur = job.req.parent;
        }
        false
    }
    fn slot_free_for(&self, running: usize, nested: bool) -> bool {
        let limit = if nested {
            self.config
                .max_running
                .saturating_add(self.config.max_nested_extra)
        } else {
            self.config.max_running
        };
        running < limit
    }
    /// A child is never held, because its parent may be waiting for it.
    fn held_for_processors(
        &self,
        req: RunRequest,
        running: usize,
        nested: bool,
        boot: u64,
    ) -> bool {
        req.wait_ms > 0 && !nested && running >= CPU_ROOM_JOBS && !self.cpu_room.has_room(boot)
    }
    fn job_hold_for(&self, disk: DiskReading, boot: u64) -> Option<ActiveHold> {
        let work_disk = match disk {
            DiskReading::Available(d) => Some(d),
            DiskReading::Unreadable => None,
        };
        self.holds.job_hold(work_disk).or_else(|| {
            self.pace_next_ns
                .filter(|&next| boot < next)
                .map(|_| ActiveHold::Pacing)
        })
    }
    fn ancestor_budget(
        &self,
        s: &Sample,
        eff: EffectiveLimits,
        cand: Option<JobId>,
    ) -> (BTreeSet<JobId>, (u128, u128), u64, u64) {
        let eligible = |r: RunRequest| {
            self.ensure_parent_active(r.parent).is_none()
                && static_limits(s, eff, r.limit_bytes).can_ever_fit(r.requested_bytes)
        };
        // Give open queue places to feasible waiters in submission order.
        // The current candidate can also start without a queue place.
        let places = self.config.max_waiting.saturating_sub(self.queue.len());
        let waiting = self
            .pending_in_arrival_order()
            .into_iter()
            .filter_map(|(_, id)| {
                let r = self.jobs[&id].req;
                (r.wait_ms > 0 && eligible(r)).then_some(id)
            });
        let candidate = cand.filter(|id| eligible(self.jobs[id].req));
        let mut ids = BTreeSet::new();
        for id in self
            .queue
            .iter()
            .copied()
            .chain(waiting.take(places))
            .chain(candidate)
        {
            let mut cur = self.jobs[&id].req.parent;
            for _ in 0..=self.jobs.len() {
                let Some(p) = cur.and_then(|id| self.jobs.get(&id)) else {
                    break;
                };
                if p.phase.holds_reservation() && !ids.insert(p.req.id) {
                    break;
                }
                cur = p.req.parent;
            }
        }
        let mut other = 0u64;
        for j in self.jobs.values() {
            if j.phase.holds_reservation()
                && !ids.contains(&j.req.id)
                && j.phase.live_scope().is_some()
            {
                other = other.saturating_add(s.scope_usage.get(&j.req.id).copied().unwrap_or(0));
            }
        }
        let mut free = u64::MAX;
        for g in &s.groups {
            let used = g.used_bytes().saturating_sub(other);
            for lim in [g.max_bytes, g.high_bytes].into_iter().flatten() {
                free = free.min(lim.saturating_sub(used));
            }
        }
        let avail = s
            .available_bytes
            .saturating_add(other)
            .min(s.total_memory_bytes.max(s.available_bytes));
        let base = self.subtree_in(None, (None, 0), None, Some(&s.scope_usage), Some(&ids));
        (ids, base, free, avail)
    }
    fn eval_queue(
        &self,
        s: &Sample,
        eff: EffectiveLimits,
        base: (u128, u128),
        running: usize,
        boot: u64,
        cand: Option<JobId>,
    ) -> Vec<QueuedEval> {
        if self.queue.is_empty() {
            return Vec::new();
        }
        let (a_ids, a_base, a_free, a_avail) = self.ancestor_budget(s, eff, cand);
        let reserve = admission_reserve_bytes(s.reserve_bytes, running);
        let a_reserve = admission_reserve_bytes(s.reserve_bytes, a_ids.len());
        let mut out = Vec::with_capacity(self.queue.len());
        let mut any_blk = false;
        for &id in &self.queue {
            let job = &self.jobs[&id];
            let JobPhase::Queued(qi) = &job.phase else {
                continue;
            };
            let (comp, zd) = self.cand_info_at(job.req, &s.scope_usage, reserve, base, None);
            let mem = budget_for(s, eff, comp, None).decide(job.req.requested_bytes, true)
                == Decision::Admit;
            let nested = self.has_reserving_ancestor(job.req);
            let slot = self.slot_free_for(running, nested);
            let fit = if let Some(&disk) = s.job_disks.get(&id) {
                if let Some(hold) = self.job_hold_for(disk, boot) {
                    WaitFit::Hold(hold)
                } else if !mem {
                    WaitFit::Memory
                } else if s.slot_free && !slot {
                    WaitFit::Slot
                } else if self.held_for_processors(job.req, running, nested, boot) {
                    WaitFit::Processors
                } else {
                    WaitFit::Ready
                }
            } else {
                WaitFit::PendingDisk
            };
            let mut ev = QueuedEval {
                comp,
                fit,
                zd,
                nested,
                blocks_nested: false,
                bypasses: qi.bypasses,
            };
            if !ev.bypass_exempt() {
                let (ac, _) =
                    self.cand_info_at(job.req, &s.scope_usage, a_reserve, a_base, Some(&a_ids));
                let ab = Budget {
                    available_bytes: a_avail,
                    reserve_bytes: ac.host_reserve_bytes,
                    vm_held_bytes: s.vm_held_bytes,
                    cgroup_free_bytes: a_free,
                    shared_free_bytes: None,
                    reserved_bytes: ac.bytes,
                    reserved_used_bytes: ac.used_bytes,
                };
                // A running place frees when any job ends, which can take hours, so
                // a waiter that lacks only a place never holds back a child.
                ev.blocks_nested = !matches!(fit, WaitFit::Slot)
                    && (nested || !any_blk)
                    && self.slot_free_for(a_ids.len(), nested)
                    && ab.decide(job.req.requested_bytes, true) == Decision::Admit;
                any_blk |= qi.bypasses >= self.config.max_bypasses;
            }
            out.push(ev);
        }
        out
    }
    fn promote_queue(
        &mut self,
        s: &Sample,
        eff: EffectiveLimits,
        boot: u64,
        fx: &mut Vec<Effect>,
    ) -> (bool, bool) {
        let (mut promoted, mut resample) = (false, false);
        while !self.queue.is_empty() {
            let base = self.subtree(None, (None, 0), None, Some(&s.scope_usage));
            let running = self.running_count();
            let evals = self.eval_queue(s, eff, base, running, boot, None);
            resample |= evals.iter().any(|q| q.fit == WaitFit::PendingDisk);
            let mut chosen = None;
            if s.slot_free {
                let (mut any_blk, mut mem_blk) = (false, false);
                for (idx, q) in evals.iter().enumerate() {
                    if q.bypass_exempt() {
                        continue;
                    }
                    let blk = !q.zd && if q.nested { mem_blk } else { any_blk };
                    if q.fit == WaitFit::Ready && !blk {
                        chosen = Some(idx);
                        break;
                    }
                    let capped = q.bypasses >= self.config.max_bypasses;
                    any_blk |= capped;
                    mem_blk |= q.blocks_nested && capped;
                }
            }
            if let Some(idx) = chosen {
                let q = evals[idx];
                if !q.zd {
                    self.inc_bypasses(idx, &evals, q.nested);
                }
                let id = self.queue.remove(idx).expect("idx");
                self.start_preparing(id, q.comp, fx);
                promoted = true;
                if self.pace_next_ns.is_some() {
                    self.pace_next_ns = (!self.queue.is_empty())
                        .then(|| boot.saturating_add(self.config.pace_interval_ns));
                }
            } else {
                let (mut any_blk, mut mem_blk) = (false, false);
                for (&id, q) in self.queue.iter().zip(&evals) {
                    let job = self.jobs.get_mut(&id).expect("q");
                    job.reserved = q.comp;
                    if let JobPhase::Queued(qi) = &mut job.phase {
                        if q.fit == WaitFit::PendingDisk {
                            continue;
                        }
                        let blk = !q.zd && if q.nested { mem_blk } else { any_blk };
                        qi.reason = if s.slot_free {
                            match q.fit {
                                WaitFit::Hold(hold) => WaitBlockReason::Hold(hold),
                                WaitFit::Slot => WaitBlockReason::Busy,
                                WaitFit::Processors => {
                                    WaitBlockReason::Hold(ActiveHold::Processors)
                                }
                                WaitFit::Ready if blk => WaitBlockReason::Queue,
                                WaitFit::Memory | WaitFit::Ready | WaitFit::PendingDisk => {
                                    WaitBlockReason::Memory
                                }
                            }
                        } else {
                            WaitBlockReason::Busy
                        };
                        job.wait_reason = Some(qi.reason);
                        if !q.bypass_exempt() {
                            let capped = qi.bypasses >= self.config.max_bypasses;
                            any_blk |= capped;
                            mem_blk |= q.blocks_nested && capped;
                        }
                    }
                }
                break;
            }
        }
        if !self.has_paced_waiter() {
            self.pace_next_ns = None;
        }
        (promoted, resample)
    }
    fn enqueue_job(
        &mut self,
        id: JobId,
        reason: WaitBlockReason,
        comp: Reserved,
        t: u64,
        cgroup: &str,
        fx: &mut Vec<Effect>,
    ) {
        let wait_ms = self.jobs[&id].req.wait_ms;
        let dl = u128::from(t).saturating_add(u128::from(wait_ms) * NS_PER_MS);
        let job = self.jobs.get_mut(&id).expect("pending");
        job.announced = true;
        job.wait_reason = Some(reason);
        job.reserved = comp;
        notify(
            job.conn,
            ClientNotice::Queued {
                id,
                reason,
                wait_ms,
            },
            fx,
        );
        job.phase = JobPhase::Queued(QueuedInfo {
            deadline_ns: dl,
            bypasses: 0,
            reason,
            cgroup: String::from(cgroup),
        });
        self.queue.push_back(id);
    }
    fn pending_in_arrival_order(&self) -> Vec<(u64, JobId)> {
        let mut pending: Vec<_> = self
            .jobs
            .values()
            .filter_map(|j| match j.phase {
                JobPhase::Pending(seq) => Some((seq, j.req.id)),
                _ => None,
            })
            .collect();
        pending.sort_unstable();
        pending
    }
    fn admit_new(
        &mut self,
        s: &Sample,
        ef: EffectiveLimits,
        t: u64,
        fx: &mut Vec<Effect>,
    ) -> (bool, bool) {
        let (mut admitted, mut resample) = (false, false);
        for (_, id) in self.pending_in_arrival_order() {
            let req = self.jobs[&id].req;
            if let Some(msg) = self.ensure_parent_active(req.parent) {
                self.reject_pending(id, msg, fx);
                continue;
            }
            let Some(&disk) = s.job_disks.get(&id) else {
                resample = true;
                continue;
            };
            let base = self.subtree(None, (None, 0), None, Some(&s.scope_usage));
            let running = self.running_count();
            let evals = self.eval_queue(s, ef, base, running, t, Some(id));
            let limits = static_limits(s, ef, req.limit_bytes);
            // A request that can never fit is refused against the full reserve.
            let reserve = if limits.can_ever_fit(req.requested_bytes) {
                admission_reserve_bytes(s.reserve_bytes, running)
            } else {
                s.reserve_bytes
            };
            let (comp, zd) = self.cand_info_at(req, &s.scope_usage, reserve, base, None);
            let nested = self.has_reserving_ancestor(req);
            let q_ok = zd
                || evals.iter().all(|q| {
                    q.bypass_exempt()
                        || (nested && !q.blocks_nested)
                        || q.bypasses < self.config.max_bypasses
                });
            let wait = req.wait_ms > 0;
            let action = apply_slot_cap(
                decide_with_hold(
                    budget_for(s, ef, comp, None),
                    limits,
                    req.requested_bytes,
                    s.slot_free,
                    self.job_hold_for(disk, t),
                    q_ok,
                    wait,
                ),
                self.slot_free_for(running, nested),
                wait,
            );
            let action = if action == AdmissionAction::Admit
                && self.held_for_processors(req, running, nested, t)
            {
                AdmissionAction::Queue(WaitBlockReason::Hold(ActiveHold::Processors))
            } else {
                action
            };
            match action {
                AdmissionAction::Admit => {
                    if !zd {
                        self.inc_bypasses(self.queue.len(), &evals, nested);
                    }
                    self.start_preparing(id, comp, fx);
                    admitted = true;
                }
                AdmissionAction::Queue(reason) => {
                    if self.queue.len() >= self.config.max_waiting {
                        self.reject_pending(id, "queue full", fx);
                        continue;
                    }
                    if self.holds.any_host_hold() {
                        self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
                    }
                    self.enqueue_job(id, reason, comp, t, &s.cgroup, fx);
                }
                AdmissionAction::Defer(reason) => {
                    self.jobs.get_mut(&id).expect("pending").reserved = comp;
                    self.finalize(id, Outcome::Deferred(reason), None, fx);
                }
            }
        }
        (admitted, resample)
    }
    fn inc_bypasses(&mut self, count: usize, evals: &[QueuedEval], nested: bool) {
        for (&id, q) in self.queue.iter().zip(evals).take(count) {
            if q.bypass_exempt() || (nested && !q.blocks_nested) {
                continue;
            }
            if let Some(JobPhase::Queued(qi)) = self.jobs.get_mut(&id).map(|j| &mut j.phase) {
                qi.bypasses = qi.bypasses.saturating_add(1);
            }
        }
    }
    fn start_preparing(&mut self, id: JobId, comp: Reserved, fx: &mut Vec<Effect>) {
        let j = self.jobs.get_mut(&id).expect("job");
        j.reserved = comp;
        j.phase = JobPhase::Preparing(None);
        self.cpu_room.job_started(self.last_sample_ns.unwrap_or(0));
        let lb = j.req.limit_bytes;
        let plan = lb.map_or(ScopePlan::Inherited, ScopePlan::CreatedScope);
        fx.push(Effect::PrepareScope(id, j.req.pool, plan, comp));
    }
    fn end_queued(&mut self, id: JobId, out: Outcome, r: Option<ReplyId>, fx: &mut Vec<Effect>) {
        self.queue.retain(|&x| x != id);
        if let Some(j) = self.jobs.get(&id)
            && matches!(j.phase, JobPhase::Queued(_))
        {
            self.finalize(id, out, r, fx);
        }
    }
    fn drain(&mut self, id: JobId, s: String, o: Option<Outcome>, ab: bool, fx: &mut Vec<Effect>) {
        if ab {
            fx.push(Effect::AbortScope(id));
        }
        let _ = self.abort_descendants(id, true, None, fx);
        let sigterm = !self.jobs[&id].signaled;
        self.mark_signaled(id);
        fx.push(teardown(id, &s, sigterm));
        let (scope, next, live) = (s, o, None);
        self.set_phase(id, JobPhase::Draining(DrainingInfo { scope, next, live }));
    }
    fn finalize(&mut self, id: JobId, out: Outcome, r: Option<ReplyId>, fx: &mut Vec<Effect>) {
        if let Some(j) = self.jobs.get_mut(&id) {
            j.phase = JobPhase::Finalizing(out, r, j.uncollected_saved);
            fx.push(Effect::SaveReceipt(id, SavePhase::Final, out, j.reserved));
        }
    }
    fn release_res(&mut self, id: JobId, remove: bool, fx: &mut Vec<Effect>) {
        let parent = self.jobs.get(&id).and_then(|j| j.req.parent);
        if remove {
            self.jobs.remove(&id);
        }
        self.last_usage.remove(&id);
        for j in self.jobs.values_mut() {
            if j.req.parent == Some(id) && !matches!(j.phase, JobPhase::Pending(_)) {
                j.req.parent = parent;
            }
        }
        self.sample_gen = self.sample_gen.saturating_add(1);
        self.request_sample(fx);
    }
    fn request_sample(&mut self, fx: &mut Vec<Effect>) {
        let wait = self
            .jobs
            .values()
            .any(|j| matches!(j.phase, JobPhase::Pending(_) | JobPhase::Queued(_)));
        if self.stopping || self.sample_in_flight == Some(self.sample_gen) || !wait {
            return;
        }
        let mut scopes = Vec::new();
        for j in self.jobs.values() {
            if let Some(sc) = j.phase.live_scope() {
                scopes.push((j.req.id, String::from(sc)));
            }
        }
        let sample_gen = self.sample_gen;
        self.sample_in_flight = Some(sample_gen);
        fx.push(Effect::RequestSample { sample_gen, scopes });
    }
    fn sync_timer(&mut self, fx: &mut Vec<Effect>) {
        if !self.has_paced_waiter() {
            self.pace_next_ns = None;
        }
        let mut min_dl = None::<u128>;
        for id in &self.queue {
            if let JobPhase::Queued(q) = &self.jobs[id].phase {
                min_dl = Some(min_dl.map_or(q.deadline_ns, |m| m.min(q.deadline_ns)));
            }
        }
        let next_pace = self.pace_next_ns.filter(|&p| p > 0);
        let desired = (!self.stopping).then_some(min_dl).flatten().map(|ns| {
            let dl = u64::try_from(ns).unwrap_or(u64::MAX);
            let pre = dl.saturating_sub(self.config.poll_interval_ns);
            let rec = self.config.recheck_interval_ns;
            match (self.sample_in_flight, self.last_sample_ns) {
                (Some(_), _) => dl,
                (None, None) => pre,
                (None, Some(last)) => {
                    let mut next = (rec > 0)
                        .then(|| last.saturating_add(rec))
                        .map_or(dl, |t| dl.min(t));
                    if let Some(p) = next_pace
                        && last < p
                    {
                        next = next.min(p);
                    }
                    if last < pre { next.min(pre) } else { next }
                }
            }
        });
        if desired != self.armed_timer {
            self.armed_timer = desired;
            fx.push(Effect::ArmTimer(desired));
        }
    }
    fn cand_info(&self, r: RunRequest, s: &Sample) -> (Reserved, bool) {
        let base = self.subtree(None, (None, 0), None, Some(&s.scope_usage));
        self.cand_info_at(r, &s.scope_usage, s.reserve_bytes, base, None)
    }
    fn cand_info_at(
        &self,
        r: RunRequest,
        usage: &BTreeMap<JobId, u64>,
        host_reserve_bytes: u64,
        base: (u128, u128),
        only: Option<&BTreeSet<JobId>>,
    ) -> (Reserved, bool) {
        let req = r.requested_bytes.get();
        let parent = r.parent.filter(|p| only.is_none_or(|set| set.contains(p)));
        if parent.is_none() {
            let after = base.0.saturating_add(u128::from(req));
            return (
                reserved_for(base.0, after, req, base.1, host_reserve_bytes),
                false,
            );
        }
        // Include the candidate so a parent's own use never credits its share.
        let (after, used) = self.subtree_in(None, (parent, req), None, Some(usage), only);
        (
            reserved_for(base.0, after, req, used, host_reserve_bytes),
            after == base.0,
        )
    }
    fn subtree(
        &self,
        root: Option<JobId>,
        add: (Option<JobId>, u64),
        skip: Option<JobId>,
        usage: Option<&BTreeMap<JobId, u64>>,
    ) -> (u128, u128) {
        self.subtree_in(root, add, skip, usage, None)
    }
    fn subtree_in(
        &self,
        root: Option<JobId>,
        add: (Option<JobId>, u64),
        skip: Option<JobId>,
        usage: Option<&BTreeMap<JobId, u64>>,
        only: Option<&BTreeSet<JobId>>,
    ) -> (u128, u128) {
        let skip_p = skip.and_then(|s| self.jobs.get(&s).and_then(|j| j.req.parent));
        let (mut c_res, mut c_used) = (0u128, 0u128);
        for ch in self.jobs.values() {
            let mut p = ch.req.parent;
            if p == skip {
                p = skip_p;
            }
            if Some(ch.req.id) != skip
                && ch.phase.holds_reservation()
                && only.is_none_or(|set| set.contains(&ch.req.id))
                && p == root
            {
                let (cr, cu) = self.subtree_in(Some(ch.req.id), add, skip, usage, only);
                c_res = c_res.saturating_add(cr);
                c_used = c_used.saturating_add(cu);
            }
        }
        if add.0 == root {
            c_res = c_res.saturating_add(u128::from(add.1));
        }
        let Some(id) = root else {
            return (c_res, c_used);
        };
        let node = &self.jobs[&id];
        let res = subtree_reserved_bytes(node.req.requested_bytes.get(), c_res);
        let used = usage.map_or(0, |map| {
            let own = node
                .phase
                .live_scope()
                .map_or(0, |_| map.get(&id).copied().unwrap_or(0));
            subtree_used_bytes(node.req.requested_bytes.get(), c_res, own, c_used)
        });
        (res, used)
    }
}

fn apply_slot_cap(action: AdmissionAction, slot_free: bool, wait: bool) -> AdmissionAction {
    if !slot_free
        && matches!(
            action,
            AdmissionAction::Admit
                | AdmissionAction::Queue(WaitBlockReason::Queue)
                | AdmissionAction::Defer(WaitBlockReason::Queue)
        )
    {
        return if wait {
            AdmissionAction::Queue(WaitBlockReason::Busy)
        } else {
            AdmissionAction::Defer(WaitBlockReason::Busy)
        };
    }
    action
}

fn reserved_for(
    before: u128,
    after: u128,
    req: u64,
    used: u128,
    host_reserve_bytes: u64,
) -> Reserved {
    let bytes = competing_reserved_bytes(before, req, after.saturating_sub(before));
    let rem = after.saturating_sub(u128::from(req)).saturating_sub(used);
    let used_bytes = bytes.saturating_sub(u64::try_from(rem).unwrap_or(u64::MAX));
    Reserved {
        bytes,
        used_bytes,
        host_reserve_bytes,
    }
}
fn valid_limits(groups: &[GroupMemory]) -> Option<EffectiveLimits> {
    if groups.iter().any(|g| g.max_bytes.is_some()) {
        effective_cgroup_limits(groups)
    } else {
        None
    }
}
fn static_limits(s: &Sample, eff: EffectiveLimits, limit: Option<NonZeroU64>) -> StaticLimits {
    let ceiling_bytes = limit.map_or(eff.ceiling_bytes, |l| eff.ceiling_bytes.min(l.get()));
    StaticLimits {
        total_memory_bytes: s.total_memory_bytes,
        reserve_bytes: s.reserve_bytes,
        ceiling_bytes,
    }
}
fn budget_for(s: &Sample, eff: EffectiveLimits, comp: Reserved, shared: Option<u64>) -> Budget {
    Budget {
        available_bytes: s.available_bytes,
        reserve_bytes: comp.host_reserve_bytes,
        vm_held_bytes: s.vm_held_bytes,
        cgroup_free_bytes: eff.free_bytes,
        shared_free_bytes: shared,
        reserved_bytes: comp.bytes,
        reserved_used_bytes: comp.used_bytes,
    }
}
fn notify(conn: Option<ConnId>, notice: ClientNotice, fx: &mut Vec<Effect>) {
    if let Some(c) = conn {
        fx.push(Effect::NotifyClient(c, notice));
    }
}
fn teardown(id: JobId, scope: &str, sigterm: bool) -> Effect {
    teardown_by(id, scope, sigterm, TeardownRunner::JobThread)
}
fn teardown_by(id: JobId, scope: &str, sigterm: bool, runner: TeardownRunner) -> Effect {
    let scope = String::from(scope);
    Effect::TeardownScope {
        id,
        scope,
        sigterm,
        runner,
    }
}
fn accept_pending(r: ReplyId, id: JobId, already_pending: bool, fx: &mut Vec<Effect>) {
    let snap = ControlSnapshot::CancelAccepted(id, JobView::CancelPending, already_pending);
    fx.push(Effect::ReplyControl(r, snap));
}
fn rej(r: ReplyId, id: JobId, msg: &str, fx: &mut Vec<Effect>) {
    let snap = ControlSnapshot::CancelRejected(id, String::from(msg));
    fx.push(Effect::ReplyControl(r, snap));
}

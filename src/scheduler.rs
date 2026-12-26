//! Pure OS-independent scheduler core for the Cede service.
//!
//! All transitions run through [`SchedulerState::step`] with no OS calls,
//! clock reads, threads, or I/O.

use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
    vec,
    vec::Vec,
};
use core::num::NonZeroU64;

use crate::{
    AdmissionAction, Budget, Decision, EffectiveLimits, GroupMemory, MAX_QUEUE_BYPASSES,
    MAX_WAIT_MS, QueueAction, QueueCandidate, StaticLimits, WaitBlockReason,
    arrival_can_bypass_queue, competing_reserved_bytes, decide_with_wait, effective_cgroup_limits,
    is_deadline_reached, select_queued_to_admit, subtree_reserved_bytes, subtree_used_bytes,
    target_identity_matches,
};

use ClientNotice as Notice;
use ControlSnapshot as Snap;
use Effect as Fx;
use JobPhase as Phase;
use Outcome as Out;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulerConfig {
    pub max_runs: usize,
    pub max_bypasses: u32,
    pub recheck_interval_ns: u64,
}
impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_runs: 4,
            max_bypasses: MAX_QUEUE_BYPASSES,
            recheck_interval_ns: 500_000_000,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reserved {
    pub bytes: u64,
    pub used_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunRequest {
    pub id: JobId,
    pub pool: PoolId,
    pub parent: Option<JobId>,
    pub requested_bytes: NonZeroU64,
    pub limit_bytes: Option<NonZeroU64>,
    pub wait_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub cgroup: String,
    pub total_memory_bytes: u64,
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub groups: Vec<GroupMemory>,
    pub slot_free: bool,
    pub scope_usage: BTreeMap<JobId, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeInfo {
    pub scope: String,
    pub pid: u32,
    pub start_ticks: u64,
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
    Queued(JobId, WaitBlockReason, u64),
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
        jobs: Vec<(JobId, JobView)>,
    },
    Inspect(Option<JobView>),
    CancelAccepted(JobId, JobView),
    CancelRejected(JobId, String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    RunSubmitted(ConnId, RunRequest),
    ClientDisconnected(ConnId),
    SampleReady(u64, Sample, u64),
    SampleFailed(u64, String),
    ScopePrepared(JobId, ScopeInfo, Sample, bool),
    LaunchStarted(JobId),
    LaunchFailed(JobId, Option<String>),
    ReceiptSaved(JobId, SavePhase, Result<(), String>),
    JobExited(JobId, ExitOutcome),
    ScopeTornDown(JobId),
    CancelRequested(ReplyId, JobId, Option<u32>, Option<u64>, u64),
    CancelSignaled(ReplyId, JobId, Result<(), String>),
    ControlQuery(ReplyId, QueryKind),
    TimerFired(u64),
    ServiceStopRequested,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    RequestSample(u64, Vec<(JobId, String)>),
    ArmTimer(Option<u64>),
    PrepareScope(JobId, PoolId, ScopePlan, Reserved),
    ReleaseGo(JobId, Reserved),
    AbortScope(JobId),
    SaveReceipt(JobId, SavePhase, Outcome, Reserved),
    SignalScope(ReplyId, JobId, ScopeInfo),
    TeardownScope(JobId, String),
    WatchPidfd(JobId),
    NotifyClient(ConnId, ClientNotice),
    ReplyControl(ReplyId, ControlSnapshot),
    ExitService,
}

/// Exclusive lifecycle phase for a job inside [`SchedulerState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobPhase {
    Pending(u64),
    Queued(u128, u32, WaitBlockReason, String),
    Preparing(Option<Outcome>),
    Persisting(ScopeInfo, Option<Outcome>),
    Starting(ScopeInfo, bool),
    Running(ScopeInfo, bool),
    Draining(String, Option<Outcome>, bool),
    AwaitingExit,
    Finalizing(Outcome, Option<ReplyId>),
    Uncollected,
}

impl JobPhase {
    #[must_use]
    pub const fn holds_reservation(&self) -> bool {
        matches!(
            self,
            Self::Preparing(_)
                | Self::Persisting(..)
                | Self::Starting(..)
                | Self::Running(..)
                | Self::Draining(..)
                | Self::Uncollected
        )
    }
    const fn is_cancelling(&self) -> bool {
        matches!(
            self,
            Self::Preparing(Some(Out::Cancelled))
                | Self::Persisting(_, Some(Out::Cancelled))
                | Self::Starting(_, true)
                | Self::Running(_, true)
                | Self::Draining(_, _, true)
        )
    }
    #[must_use]
    pub const fn view(&self) -> JobView {
        match self {
            Self::Pending(_) | Self::Preparing(_) | Self::Persisting(..) | Self::Starting(..) => {
                JobView::Starting
            }
            Self::Queued(..) => JobView::Queued,
            Self::Running(_, true) => JobView::CancelPending,
            Self::Running(_, false) => JobView::Running,
            Self::Draining(..) | Self::AwaitingExit | Self::Uncollected => JobView::Unknown,
            Self::Finalizing(out, _) => JobView::Final(*out),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub req: RunRequest,
    pub conn: Option<ConnId>,
    pub announced: bool,
    pub reserved: Reserved,
    pub phase: JobPhase,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchedulerState {
    config: SchedulerConfig,
    jobs: BTreeMap<JobId, Job>,
    queue: VecDeque<JobId>,
    next_seq: u64,
    sample_gen: u64,
    sample_in_flight: Option<u64>,
    last_sample_boot_ns: Option<u64>,
    last_usage: BTreeMap<JobId, u64>,
    armed_timer: Option<u64>,
    stopping: bool,
    exited: bool,
}

#[must_use]
pub fn step(state: &mut SchedulerState, event: Event) -> Vec<Effect> {
    state.step(event)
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
    #[must_use]
    pub fn total_reserved_bytes(&self) -> u128 {
        self.subtree(None, None, None, None).0
    }
    #[must_use]
    pub fn total_used_bytes(&self) -> u128 {
        self.subtree(None, None, None, Some(&self.last_usage)).1
    }

    pub fn step(&mut self, event: Event) -> Vec<Effect> {
        let mut fx = Vec::new();
        match event {
            Event::RunSubmitted(c, r) => self.on_submit(c, r, &mut fx),
            Event::ClientDisconnected(c) => {
                for j in self.jobs.values_mut().filter(|j| j.conn == Some(c)) {
                    j.conn = None;
                }
            }
            Event::SampleReady(g, s, b) => self.on_sample(g, &s, b, &mut fx),
            Event::SampleFailed(g, e) => {
                if self.sample_in_flight == Some(g) {
                    self.sample_in_flight = None;
                }
                if !self.stopping && g == self.sample_gen {
                    self.fail_waiting(&e, &mut fx);
                } else if !self.stopping {
                    self.request_sample(&mut fx);
                }
            }
            Event::ScopePrepared(id, l, s, cr) => self.on_prepared(id, l, &s, cr, &mut fx),
            Event::LaunchStarted(id) => {
                if let Some(Phase::Starting(l, cancel)) = self.phase_of(id) {
                    let sc = l.scope.clone();
                    self.set_phase(id, Phase::Running(l, cancel));
                    fx.push(Fx::WatchPidfd(id));
                    if cancel {
                        fx.push(Fx::TeardownScope(id, sc));
                    }
                }
            }
            Event::LaunchFailed(id, sc) => match self.phase_of(id) {
                Some(Phase::Preparing(abort)) => {
                    let out = abort.unwrap_or(Out::LaunchFailed);
                    if let Some(scope) = sc {
                        self.drain(id, scope, Some(out), out == Out::Cancelled, &mut fx);
                    } else {
                        self.release_res(id, &mut fx);
                        self.finalize(id, out, None, &mut fx);
                    }
                }
                Some(Phase::Starting(l, cancel)) => {
                    self.drain(id, l.scope, Some(Out::LaunchFailed), cancel, &mut fx);
                }
                _ => {}
            },
            Event::ReceiptSaved(id, ph, r) => self.on_saved(id, ph, r, &mut fx),
            Event::JobExited(id, o) => self.on_exited(id, o, &mut fx),
            Event::ScopeTornDown(id) => match self.phase_of(id) {
                Some(Phase::Draining(_, next, _)) => {
                    self.release_res(id, &mut fx);
                    if let Some(out) = next {
                        self.finalize(id, out, None, &mut fx);
                    } else {
                        self.jobs.remove(&id);
                    }
                }
                Some(Phase::Running(_, true)) => {
                    self.release_res(id, &mut fx);
                    self.set_phase(id, Phase::AwaitingExit);
                }
                _ => {}
            },
            Event::CancelRequested(r, id, p, t, b) => self.on_cancel(r, id, (p, t), b, &mut fx),
            Event::CancelSignaled(r, id, res) => self.on_signaled(r, id, res, &mut fx),
            Event::ControlQuery(r, q) => self.on_query(r, q, &mut fx),
            Event::TimerFired(b) => {
                self.armed_timer = None;
                if !self.stopping {
                    self.expire_all(b, &mut fx);
                    self.request_sample(&mut fx);
                }
            }
            Event::ServiceStopRequested => {
                self.stopping = true;
                for id in self.jobs.keys().copied().collect::<Vec<_>>() {
                    self.abort_job(id, Out::Aborted, false, &mut fx);
                }
            }
        }
        self.sync_timer(&mut fx);
        let live = |j: &Job| matches!(j.phase, Phase::Running(..) | Phase::Uncollected);
        if self.stopping && !self.exited && self.jobs.values().all(live) {
            self.exited = true;
            fx.push(Fx::ExitService);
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

    fn on_submit(&mut self, conn: ConnId, mut req: RunRequest, fx: &mut Vec<Fx>) {
        let pj = req.parent.and_then(|p| self.jobs.get(&p));
        let checks = [
            (self.stopping, "stopping"),
            (req.pool != PoolId::DEFAULT, "unknown pool"),
            (self.jobs.contains_key(&req.id), "duplicate id"),
            (req.wait_ms > MAX_WAIT_MS, "invalid wait"),
            (self.jobs.len() >= self.config.max_runs, "max runs"),
            (
                pj.is_some_and(|j| j.phase.is_cancelling()),
                "parent cancelling",
            ),
        ];
        if let Some((_, msg)) = checks.into_iter().find(|(bad, _)| *bad) {
            return fx.push(Fx::NotifyClient(conn, Notice::Rejected(req.id, msg)));
        }
        if !pj.is_some_and(|j| j.phase.holds_reservation()) {
            req.parent = None;
        }
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        let job = Job {
            req,
            conn: Some(conn),
            announced: false,
            reserved: Reserved::default(),
            phase: Phase::Pending(seq),
        };
        self.jobs.insert(req.id, job);
        self.request_sample(fx);
    }

    fn on_sample(&mut self, gen_id: u64, s: &Sample, boot: u64, fx: &mut Vec<Fx>) {
        if self.sample_in_flight == Some(gen_id) {
            self.sample_in_flight = None;
        }
        if self.stopping {
            return;
        }
        self.expire_all(boot, fx);
        if gen_id != self.sample_gen {
            return self.request_sample(fx);
        }
        self.last_sample_boot_ns = Some(boot);
        self.last_usage.clear();
        for (&id, &b) in &s.scope_usage {
            let live = self
                .jobs
                .get(&id)
                .is_some_and(|j| matches!(j.phase, Phase::Running(..) | Phase::Draining(..)));
            if live {
                self.last_usage.insert(id, b);
            }
        }
        let Some(eff) = valid_limits(&s.groups) else {
            return self.fail_waiting("No finite memory.max limit in sample.", fx);
        };
        for id in self.queue.clone() {
            let Some(j) = self.jobs.get(&id) else {
                continue;
            };
            let r = j.req;
            if matches!(&j.phase, Phase::Queued(.., cg) if cg != &s.cgroup) {
                self.end_queued(id, Out::Aborted, None, fx);
            } else if !static_limits(s, eff, r.limit_bytes).can_ever_fit(r.requested_bytes) {
                let (comp, _) = self.cand_info(r, &s.scope_usage);
                if let Some(jm) = self.jobs.get_mut(&id) {
                    jm.reserved = comp;
                }
                self.end_queued(id, Out::Deferred(WaitBlockReason::Memory), None, fx);
            }
        }
        if self.promote_queue(s, eff, fx) | self.eval_pending(s, eff, boot, fx) {
            self.sample_gen = self.sample_gen.saturating_add(1);
        }
    }

    fn on_prepared(&mut self, id: JobId, live: ScopeInfo, s: &Sample, cr: bool, fx: &mut Vec<Fx>) {
        let Some(j) = self.jobs.get(&id) else { return };
        let Phase::Preparing(abort) = j.phase else {
            return;
        };
        let req = j.req.requested_bytes;
        if let Some(out) = abort {
            fx.push(Fx::AbortScope(id));
            return self.drain(id, live.scope, Some(out), out == Out::Cancelled, fx);
        }
        let comp = self.competing_self(id, &s.scope_usage);
        if let Some(jm) = self.jobs.get_mut(&id) {
            jm.reserved = comp;
        }
        let dec = decide_prepared(s, cr, comp, req);
        if dec != Decision::Admit {
            let r = if dec == Decision::Busy {
                WaitBlockReason::Busy
            } else {
                WaitBlockReason::Memory
            };
            fx.push(Fx::AbortScope(id));
            return self.drain(id, live.scope, Some(Out::Deferred(r)), false, fx);
        }
        self.set_phase(id, Phase::Persisting(live, None));
        fx.push(Fx::SaveReceipt(
            id,
            SavePhase::Uncollected,
            Out::Uncollected,
            comp,
        ));
    }

    fn on_saved(&mut self, id: JobId, ph: SavePhase, res: Result<(), String>, fx: &mut Vec<Fx>) {
        match (ph, self.phase_of(id)) {
            (SavePhase::Uncollected, Some(Phase::Persisting(live, abort))) => match (res, abort) {
                (Ok(()), Some(out)) => {
                    if let Some(j) = self.jobs.get_mut(&id) {
                        j.announced = true;
                    }
                    fx.push(Fx::AbortScope(id));
                    self.drain(id, live.scope, Some(out), out == Out::Cancelled, fx);
                }
                (Ok(()), None) => {
                    let comp = self.competing_self(id, &self.last_usage);
                    if let Some(j) = self.jobs.get_mut(&id) {
                        if !j.announced {
                            notify(j.conn, Notice::Admitted(id), fx);
                        }
                        j.announced = true;
                        j.reserved = comp;
                        j.phase = Phase::Starting(live, false);
                    }
                    fx.push(Fx::ReleaseGo(id, comp));
                }
                (Err(e), ab) => {
                    fx.push(Fx::AbortScope(id));
                    notify(self.jobs[&id].conn, Notice::Error(id, e), fx);
                    self.drain(id, live.scope, None, ab == Some(Out::Cancelled), fx);
                }
            },
            (SavePhase::Final, Some(Phase::Finalizing(out, reply))) => {
                let conn = self.jobs.remove(&id).and_then(|j| j.conn);
                let (snap, note) = match res {
                    Ok(()) => (
                        Snap::CancelAccepted(id, JobView::Final(Out::Cancelled)),
                        Notice::Finished(id, out),
                    ),
                    Err(e) => (Snap::CancelRejected(id, e.clone()), Notice::Error(id, e)),
                };
                if let Some(r) = reply {
                    fx.push(Fx::ReplyControl(r, snap));
                }
                notify(conn, note, fx);
            }
            _ => {}
        }
    }

    fn on_exited(&mut self, id: JobId, outcome: ExitOutcome, fx: &mut Vec<Fx>) {
        let out = match outcome {
            ExitOutcome::Exited(c) => Some(Out::Exited(c)),
            ExitOutcome::Signaled(s) => Some(Out::Signaled(s)),
            ExitOutcome::Lost => None,
        };
        let lost = || Notice::Error(id, String::from("Exit status lost."));
        match (self.phase_of(id), out) {
            (Some(Phase::Running(..)), None) => {
                notify(self.jobs[&id].conn, lost(), fx);
                self.set_phase(id, Phase::Uncollected);
                self.last_usage.remove(&id);
            }
            (Some(Phase::Running(live, cancel)), Some(o)) => {
                if !cancel {
                    fx.push(Fx::TeardownScope(id, live.scope.clone()));
                }
                self.set_phase(id, Phase::Draining(live.scope, Some(o), cancel));
            }
            (Some(Phase::AwaitingExit), None) => {
                notify(self.jobs.remove(&id).and_then(|j| j.conn), lost(), fx);
            }
            (Some(Phase::AwaitingExit), Some(o)) => self.finalize(id, o, None, fx),
            _ => {}
        }
    }

    fn on_cancel(
        &mut self,
        r: ReplyId,
        id: JobId,
        (pid, ticks): (Option<u32>, Option<u64>),
        boot: u64,
        fx: &mut Vec<Fx>,
    ) {
        let Some(phase) = self.phase_of(id) else {
            return rej(r, id, "not found", fx);
        };
        let flt = pid.is_some() || ticks.is_some();
        match phase {
            Phase::Queued(dl, _, reason, _) if is_deadline_reached(u128::from(boot), dl) => {
                self.end_queued(id, Out::Expired(reason), None, fx);
                self.request_sample(fx);
                rej(r, id, "expired", fx);
            }
            Phase::Queued(..) if flt => rej(r, id, "no pid yet", fx),
            Phase::Queued(..) => {
                self.end_queued(id, Out::Cancelled, Some(r), fx);
                self.cascade_cancel(id, fx);
                self.request_sample(fx);
            }
            Phase::Pending(_)
            | Phase::Preparing(_)
            | Phase::Persisting(..)
            | Phase::Starting(..) => {
                rej(r, id, if flt { "no pid yet" } else { "starting" }, fx);
            }
            Phase::Running(live, _)
                if target_identity_matches(live.pid, live.start_ticks, pid, ticks) =>
            {
                fx.push(Fx::SignalScope(r, id, live));
            }
            Phase::Running(..) => rej(r, id, "identity mismatch", fx),
            _ => rej(r, id, "already finished", fx),
        }
    }

    fn on_signaled(&mut self, r: ReplyId, id: JobId, res: Result<(), String>, fx: &mut Vec<Fx>) {
        if let Err(m) = res {
            return fx.push(Fx::ReplyControl(r, Snap::CancelRejected(id, m)));
        }
        let Some(Phase::Running(live, cancel)) = self.jobs.get_mut(&id).map(|j| &mut j.phase)
        else {
            return rej(r, id, "already finished", fx);
        };
        if !*cancel {
            *cancel = true;
            fx.push(Fx::TeardownScope(id, live.scope.clone()));
        }
        fx.push(Fx::ReplyControl(
            r,
            Snap::CancelAccepted(id, JobView::CancelPending),
        ));
        self.cascade_cancel(id, fx);
    }

    fn on_query(&self, r: ReplyId, query: QueryKind, fx: &mut Vec<Fx>) {
        let vis = |j: &&Job| !matches!(j.phase, Phase::Pending(_));
        let snap = match query {
            QueryKind::Status { include_queued } => {
                let total_reserved = u64::try_from(self.total_reserved_bytes()).unwrap_or(u64::MAX);
                let total_used = u64::try_from(self.total_used_bytes())
                    .unwrap_or(u64::MAX)
                    .min(total_reserved);
                let jobs = self
                    .jobs
                    .values()
                    .filter(|j| vis(j) && (include_queued || !matches!(j.phase, Phase::Queued(..))))
                    .map(|j| (j.req.id, j.phase.view()))
                    .collect();
                Snap::Status {
                    stopping: self.stopping,
                    total_reserved,
                    total_used,
                    jobs,
                }
            }
            QueryKind::Inspect(id) => {
                Snap::Inspect(self.jobs.get(&id).filter(vis).map(|j| j.phase.view()))
            }
        };
        fx.push(Fx::ReplyControl(r, snap));
    }

    fn cascade_cancel(&mut self, root: JobId, fx: &mut Vec<Fx>) {
        let (mut stack, mut seen) = (vec![root], Vec::new());
        while let Some(cur) = stack.pop() {
            for j in self.jobs.values() {
                if j.req.parent == Some(cur) && !seen.contains(&j.req.id) {
                    seen.push(j.req.id);
                    stack.push(j.req.id);
                }
            }
        }
        for id in seen {
            self.abort_job(id, Out::Cancelled, true, fx);
        }
    }

    fn abort_job(&mut self, id: JobId, out: Outcome, live_ok: bool, fx: &mut Vec<Fx>) {
        match self.jobs.get(&id).map(|j| &j.phase) {
            Some(Phase::Pending(_)) => {
                let note = if out == Out::Cancelled {
                    Notice::Finished(id, out)
                } else {
                    Notice::Rejected(id, "stopping")
                };
                return notify(self.jobs.remove(&id).and_then(|j| j.conn), note, fx);
            }
            Some(Phase::Queued(..)) => return self.end_queued(id, out, None, fx),
            _ => {}
        }
        if let Some(j) = self.jobs.get_mut(&id) {
            match &mut j.phase {
                Phase::Preparing(a @ None) => {
                    *a = Some(out);
                    fx.push(Fx::AbortScope(id));
                }
                Phase::Persisting(_, a @ None) => *a = Some(out),
                Phase::Starting(_, cs) if live_ok => *cs = true,
                Phase::Running(live, cancel) if live_ok && !*cancel => {
                    *cancel = true;
                    fx.push(Fx::TeardownScope(id, live.scope.clone()));
                }
                _ => {}
            }
        }
    }

    fn fail_waiting(&mut self, err: &str, fx: &mut Vec<Fx>) {
        let pending: Vec<_> = self
            .jobs
            .values()
            .filter(|j| matches!(j.phase, Phase::Pending(_)))
            .map(|j| j.req.id)
            .collect();
        for id in pending {
            let conn = self.jobs.remove(&id).and_then(|j| j.conn);
            notify(conn, Notice::Error(id, String::from(err)), fx);
        }
        for id in self.queue.clone() {
            self.end_queued(id, Out::Aborted, None, fx);
        }
    }

    fn expire_all(&mut self, boot: u64, fx: &mut Vec<Fx>) {
        for id in self.queue.clone() {
            if let Some(Phase::Queued(dl, _, r, _)) = self.jobs.get(&id).map(|j| &j.phase)
                && is_deadline_reached(u128::from(boot), *dl)
            {
                let reason = *r;
                self.end_queued(id, Out::Expired(reason), None, fx);
            }
        }
    }

    fn promote_queue(&mut self, s: &Sample, eff: EffectiveLimits, fx: &mut Vec<Fx>) -> bool {
        let mut promoted = false;
        while !self.queue.is_empty() {
            let q: Vec<JobId> = self.queue.iter().copied().collect();
            let (mut cands, mut info) = (Vec::with_capacity(q.len()), Vec::with_capacity(q.len()));
            for &id in &q {
                let j = &self.jobs[&id];
                let Phase::Queued(_, byp, ..) = j.phase else {
                    continue;
                };
                let (comp, zd) = self.cand_info(j.req, &s.scope_usage);
                let fits = budget_for(s, eff, comp, None).decide(j.req.requested_bytes, true)
                    == Decision::Admit;
                cands.push(QueueCandidate {
                    fits,
                    bypasses: byp,
                    is_zero_delta_nested: zd,
                });
                info.push((comp, fits, zd));
            }
            match select_queued_to_admit(&cands, s.slot_free, self.config.max_bypasses) {
                QueueAction::Wait => {
                    let mut blk = false;
                    for (&id, &(comp, fits, zd)) in q.iter().zip(&info) {
                        if let Some(j) = self.jobs.get_mut(&id) {
                            j.reserved = comp;
                            if let Phase::Queued(_, byp, reason, _) = &mut j.phase {
                                *reason = if !s.slot_free {
                                    WaitBlockReason::Busy
                                } else if fits && blk && !zd {
                                    WaitBlockReason::Queue
                                } else {
                                    WaitBlockReason::Memory
                                };
                                blk |= *byp >= self.config.max_bypasses;
                            }
                        }
                    }
                    break;
                }
                QueueAction::AdmitIndex(idx) => {
                    let (id, (comp, _, zd)) = (q[idx], info[idx]);
                    if !zd {
                        self.inc_bypasses(idx);
                    }
                    self.queue.retain(|&x| x != id);
                    self.start_preparing(id, comp, fx);
                    promoted = true;
                }
            }
        }
        promoted
    }

    fn eval_pending(
        &mut self,
        s: &Sample,
        eff: EffectiveLimits,
        boot: u64,
        fx: &mut Vec<Fx>,
    ) -> bool {
        let mut pending: Vec<_> = self
            .jobs
            .values()
            .filter_map(|j| match j.phase {
                Phase::Pending(seq) => Some((seq, j.req.id)),
                _ => None,
            })
            .collect();
        pending.sort_unstable();
        let mut admitted = false;
        for (_, id) in pending {
            let r = self.jobs[&id].req;
            let (comp, zd) = self.cand_info(r, &s.scope_usage);
            let byp: Vec<u32> = self
                .queue
                .iter()
                .filter_map(|qid| match self.jobs[qid].phase {
                    Phase::Queued(_, b, ..) => Some(b),
                    _ => None,
                })
                .collect();
            let q_ok = arrival_can_bypass_queue(&byp, zd, self.config.max_bypasses);
            let b = budget_for(s, eff, comp, None);
            let lim = static_limits(s, eff, r.limit_bytes);
            match decide_with_wait(b, lim, r.requested_bytes, s.slot_free, q_ok, r.wait_ms > 0) {
                AdmissionAction::Admit => {
                    if !zd {
                        self.inc_bypasses(self.queue.len());
                    }
                    self.start_preparing(id, comp, fx);
                    admitted = true;
                }
                AdmissionAction::Queue(reason) => {
                    let dl = u128::from(boot).saturating_add(u128::from(r.wait_ms) * NS_PER_MS);
                    if let Some(j) = self.jobs.get_mut(&id) {
                        j.announced = true;
                        j.reserved = comp;
                        notify(j.conn, Notice::Queued(id, reason, r.wait_ms), fx);
                        j.phase = Phase::Queued(dl, 0, reason, s.cgroup.clone());
                    }
                    self.queue.push_back(id);
                }
                AdmissionAction::Defer(reason) => {
                    if let Some(j) = self.jobs.get_mut(&id) {
                        j.reserved = comp;
                    }
                    self.finalize(id, Out::Deferred(reason), None, fx);
                }
            }
        }
        admitted
    }

    fn inc_bypasses(&mut self, count: usize) {
        let ids: Vec<JobId> = self.queue.iter().take(count).copied().collect();
        for id in ids {
            if let Some(Phase::Queued(_, byp, ..)) = self.jobs.get_mut(&id).map(|j| &mut j.phase) {
                *byp = byp.saturating_add(1);
            }
        }
    }

    fn start_preparing(&mut self, id: JobId, comp: Reserved, fx: &mut Vec<Fx>) {
        if let Some(j) = self.jobs.get_mut(&id) {
            j.reserved = comp;
            j.phase = Phase::Preparing(None);
            let plan = j
                .req
                .limit_bytes
                .map_or(ScopePlan::Inherited, ScopePlan::CreatedScope);
            fx.push(Fx::PrepareScope(id, j.req.pool, plan, comp));
        }
    }

    fn end_queued(&mut self, id: JobId, out: Outcome, r: Option<ReplyId>, fx: &mut Vec<Fx>) {
        self.queue.retain(|&x| x != id);
        if matches!(
            self.jobs.get(&id).map(|j| &j.phase),
            Some(Phase::Queued(..))
        ) {
            self.finalize(id, out, r, fx);
        }
    }

    fn drain(
        &mut self,
        id: JobId,
        sc: String,
        next: Option<Outcome>,
        cancel: bool,
        fx: &mut Vec<Fx>,
    ) {
        fx.push(Fx::TeardownScope(id, sc.clone()));
        self.set_phase(id, Phase::Draining(sc, next, cancel));
    }

    fn finalize(&mut self, id: JobId, out: Outcome, r: Option<ReplyId>, fx: &mut Vec<Fx>) {
        if let Some(j) = self.jobs.get_mut(&id) {
            j.phase = Phase::Finalizing(out, r);
            fx.push(Fx::SaveReceipt(id, SavePhase::Final, out, j.reserved));
        }
    }

    fn release_res(&mut self, id: JobId, fx: &mut Vec<Fx>) {
        let parent = self.jobs.get(&id).and_then(|j| j.req.parent);
        self.last_usage.remove(&id);
        for j in self.jobs.values_mut().filter(|j| j.req.parent == Some(id)) {
            j.req.parent = parent;
        }
        self.sample_gen = self.sample_gen.saturating_add(1);
        self.request_sample(fx);
    }

    fn request_sample(&mut self, fx: &mut Vec<Fx>) {
        let waiting = !self.stopping
            && self
                .jobs
                .values()
                .any(|j| matches!(j.phase, Phase::Pending(_) | Phase::Queued(..)));
        if !waiting || self.sample_in_flight == Some(self.sample_gen) {
            return;
        }
        let scopes = self
            .jobs
            .values()
            .filter_map(|j| match &j.phase {
                Phase::Running(l, _) => Some((j.req.id, l.scope.clone())),
                Phase::Draining(sc, ..) => Some((j.req.id, sc.clone())),
                _ => None,
            })
            .collect();
        self.sample_in_flight = Some(self.sample_gen);
        fx.push(Fx::RequestSample(self.sample_gen, scopes));
    }

    fn sync_timer(&mut self, fx: &mut Vec<Fx>) {
        let min_dl = self
            .jobs
            .values()
            .filter_map(|j| match j.phase {
                Phase::Queued(dl, ..) => Some(dl),
                _ => None,
            })
            .min();
        let desired = if self.stopping {
            None
        } else {
            min_dl.map(|ns| {
                let dl = u64::try_from(ns).unwrap_or(u64::MAX);
                match (self.sample_in_flight, self.last_sample_boot_ns) {
                    (None, Some(last)) if self.config.recheck_interval_ns > 0 => {
                        dl.min(last.saturating_add(self.config.recheck_interval_ns))
                    }
                    _ => dl,
                }
            })
        };
        if desired != self.armed_timer {
            self.armed_timer = desired;
            fx.push(Fx::ArmTimer(desired));
        }
    }

    fn cand_info(&self, r: RunRequest, usage: &BTreeMap<JobId, u64>) -> (Reserved, bool) {
        let (before, _) = self.subtree(None, None, None, None);
        // Include the candidate so a parent's own use never credits its share.
        let (after, used) = self.subtree(
            None,
            Some((r.parent, r.requested_bytes.get())),
            None,
            Some(usage),
        );
        let delta = after.saturating_sub(before);
        let res = reserved_for(before, after, r.requested_bytes.get(), used);
        (res, r.parent.is_some() && delta == 0)
    }

    fn competing_self(&self, id: JobId, usage: &BTreeMap<JobId, u64>) -> Reserved {
        let Some(j) = self.jobs.get(&id) else {
            return Reserved::default();
        };
        let (with_s, used) = self.subtree(None, None, None, Some(usage));
        let (without_s, _) = self.subtree(None, None, Some(id), None);
        reserved_for(without_s, with_s, j.req.requested_bytes.get(), used)
    }

    fn subtree(
        &self,
        root: Option<JobId>,
        extra: Option<(Option<JobId>, u64)>,
        skip: Option<JobId>,
        usage: Option<&BTreeMap<JobId, u64>>,
    ) -> (u128, u128) {
        let skip_p = skip.and_then(|s| self.jobs.get(&s).and_then(|j| j.req.parent));
        let (mut c_res, mut c_used) = (0u128, 0u128);
        for ch in self.jobs.values() {
            let p = if skip.is_some() && ch.req.parent == skip {
                skip_p
            } else {
                ch.req.parent
            };
            if Some(ch.req.id) != skip && ch.phase.holds_reservation() && p == root {
                let (cr, cu) = self.subtree(Some(ch.req.id), extra, skip, usage);
                c_res = c_res.saturating_add(cr);
                c_used = c_used.saturating_add(cu);
            }
        }
        if let Some((ep, bytes)) = extra
            && ep == root
        {
            c_res = c_res.saturating_add(u128::from(bytes));
        }
        let Some(id) = root else {
            return (c_res, c_used);
        };
        let node = &self.jobs[&id];
        let res = subtree_reserved_bytes(node.req.requested_bytes.get(), c_res);
        let used = usage.map_or(0, |map| {
            let own = if matches!(node.phase, Phase::Running(..) | Phase::Draining(..)) {
                map.get(&id).copied().unwrap_or(0)
            } else {
                0
            };
            subtree_used_bytes(node.req.requested_bytes.get(), c_res, own, c_used)
        });
        (res, used)
    }
}

fn decide_prepared(s: &Sample, cr: bool, comp: Reserved, req: NonZeroU64) -> Decision {
    let Some(eff) = valid_limits(&s.groups) else {
        return Decision::InsufficientMemory;
    };
    let shared = cr.then(|| {
        s.groups
            .get(1..)
            .and_then(effective_cgroup_limits)
            .map_or(u64::MAX, |e| e.free_bytes)
    });
    budget_for(s, eff, comp, shared).decide(req, s.slot_free)
}

fn reserved_for(before: u128, after: u128, req: u64, used: u128) -> Reserved {
    let bytes = competing_reserved_bytes(before, req, after.saturating_sub(before));
    let rem = after.saturating_sub(u128::from(req)).saturating_sub(used);
    let held = u64::try_from(rem).unwrap_or(u64::MAX);
    Reserved {
        bytes,
        used_bytes: bytes.saturating_sub(held),
    }
}

fn valid_limits(groups: &[GroupMemory]) -> Option<EffectiveLimits> {
    groups
        .iter()
        .any(|g| g.max_bytes.is_some())
        .then(|| effective_cgroup_limits(groups))
        .flatten()
}

fn static_limits(s: &Sample, eff: EffectiveLimits, limit: Option<NonZeroU64>) -> StaticLimits {
    StaticLimits {
        total_memory_bytes: s.total_memory_bytes,
        reserve_bytes: s.reserve_bytes,
        ceiling_bytes: limit.map_or(eff.ceiling_bytes, |l| eff.ceiling_bytes.min(l.get())),
    }
}

fn budget_for(s: &Sample, eff: EffectiveLimits, comp: Reserved, shared: Option<u64>) -> Budget {
    Budget {
        available_bytes: s.available_bytes,
        reserve_bytes: s.reserve_bytes,
        cgroup_free_bytes: eff.free_bytes,
        shared_free_bytes: shared,
        reserved_bytes: comp.bytes,
        reserved_used_bytes: comp.used_bytes,
    }
}

fn notify(conn: Option<ConnId>, notice: ClientNotice, fx: &mut Vec<Fx>) {
    if let Some(c) = conn {
        fx.push(Fx::NotifyClient(c, notice));
    }
}

fn rej(r: ReplyId, id: JobId, msg: &str, fx: &mut Vec<Fx>) {
    fx.push(Fx::ReplyControl(
        r,
        Snap::CancelRejected(id, String::from(msg)),
    ));
}

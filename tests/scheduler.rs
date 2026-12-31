use cede::scheduler::{
    CancelSource, ClientNotice, ConnId, ControlSnapshot, DEFAULT_MAX_RUNNING,
    DEFAULT_PACE_INTERVAL_NS, Effect, Event, ExitOutcome, Job, JobId, JobPhase, JobView,
    MAX_NESTED_EXTRA, MAX_WAITING, Outcome, PoolId, QueryKind, ReplyId, Reserved, RunRequest,
    Sample, SavePhase, SchedulerConfig, SchedulerState, ScopeInfo, TeardownRunner,
};
use cede::{
    ActiveHold, DISK_FLOOR_BYTES, DISK_FLOOR_PCT, DiskReading, DiskSpace, DiskTarget, GroupMemory,
    HostReadings, IO_HOLD_BPS, IO_RESUME_BPS, MAX_QUEUE_BYPASSES, MEM_HOLD_BPS, MEM_RESUME_BPS,
    PauseReading, WaitBlockReason, cpu_room::CpuTimes,
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const NS_PER_MS: u128 = 1_000_000;

fn pool(max: u64, cur: u64) -> Sample {
    let g = GroupMemory {
        max_bytes: Some(max),
        high_bytes: None,
        current_bytes: cur,
        reclaimable_bytes: 0,
    };
    Sample {
        cgroup: String::from("/pool"),
        total_memory_bytes: 200 * MIB,
        available_bytes: 200 * MIB,
        reserve_bytes: 0,
        vm_held_bytes: 0,
        groups: vec![g],
        slot_free: true,
        scope_usage: BTreeMap::new(),
        host: HostReadings {
            paused: PauseReading::NotPaused,
            mem_pressure_bps: Some(0),
            io_pressure_bps: Some(0),
            state_disk: Some(DiskSpace {
                available_bytes: 50 * GIB,
                total_bytes: 100 * GIB,
            }),
        },
        host_observed_ns: 0,
        job_disks: BTreeMap::new(),
        cpu: None,
    }
}
fn ok_disk() -> DiskReading {
    DiskReading::Available(DiskSpace {
        available_bytes: 50 * GIB,
        total_bytes: 100 * GIB,
    })
}
fn low_disk() -> DiskReading {
    DiskReading::Available(DiskSpace {
        available_bytes: 100 * MIB,
        total_bytes: 10 * GIB,
    })
}
fn req(id: u128, parent: Option<u128>, bytes: u64, wait_ms: u64) -> RunRequest {
    RunRequest {
        id: JobId(id),
        pool: PoolId::DEFAULT,
        parent: parent.map(JobId),
        requested_bytes: NonZeroU64::new(bytes).expect("nonzero"),
        limit_bytes: None,
        wait_ms,
        stop_on_disconnect: false,
    }
}
fn req_stop(id: u128, parent: Option<u128>, bytes: u64, wait_ms: u64) -> RunRequest {
    RunRequest {
        stop_on_disconnect: true,
        ..req(id, parent, bytes, wait_ms)
    }
}
fn ev_sample(sample_gen: u64, sample: Sample, boot_ns: u64) -> Event {
    Event::SampleReady {
        sample_gen,
        sample,
        boot_ns,
    }
}
fn ev_prep(id: JobId, pid: u32) -> Event {
    let (scope, start_ticks) = (format!("/pool/j-{}.scope", id.0), u64::from(pid) * 10);
    let live = ScopeInfo {
        scope,
        pid,
        start_ticks,
    };
    Event::ScopePrepared { id, live }
}
fn ev_cancel(r: u64, id: JobId, pid: Option<u32>, start_ticks: Option<u64>, boot_ns: u64) -> Event {
    Event::CancelRequested {
        reply: ReplyId(r),
        id,
        pid,
        start_ticks,
        boot_ns,
    }
}
fn prepared(fx: &[Effect], id: u128) -> bool {
    fx.iter()
        .any(|e| matches!(e, Effect::PrepareScope(j, ..) if j.0 == id))
}
fn saved(fx: &[Effect], id: u128, out: Outcome) -> bool {
    let f = |e: &Effect| matches!(e, Effect::SaveReceipt(j, SavePhase::Final, o, _) if j.0 == id && *o == out);
    fx.iter().any(f)
}
fn rejected(fx: &[Effect], conn: u64, id: u128) -> bool {
    let f = |e: &Effect| matches!(e, Effect::NotifyClient(c, ClientNotice::Rejected(j, _)) if c.0 == conn && j.0 == id);
    fx.iter().any(f)
}
fn teardown(fx: &[Effect], id: u128) -> bool {
    let r = TeardownRunner::JobThread;
    fx.iter().any(
        |e| matches!(e, Effect::TeardownScope { id: j, runner, .. } if j.0 == id && *runner == r),
    )
}
fn no_teardown(fx: &[Effect], id: u128) -> bool {
    !fx.iter()
        .any(|e| matches!(e, Effect::TeardownScope { id: j, .. } if j.0 == id))
}
fn detached(fx: &[Effect], id: u128, sig: bool) -> bool {
    let r = TeardownRunner::DetachedCleanup;
    fx.iter().any(|e| matches!(e, Effect::TeardownScope { id: j, sigterm, runner, .. } if j.0 == id && *sigterm == sig && *runner == r))
}
fn no_out(fx: &[Effect], id: u128) -> bool {
    !fx.iter().any(|e| matches!(e, Effect::SaveReceipt(j, ..) | Effect::NotifyClient(_, ClientNotice::Finished(j, _)) if j.0 == id))
}
fn rej_msg(fx: &[Effect], r: u64) -> Option<&str> {
    fx.iter().find_map(|e| match e {
        Effect::ReplyControl(p, ControlSnapshot::CancelRejected(_, m)) if p.0 == r => Some(&**m),
        _ => None,
    })
}
fn queued_as(fx: &[Effect], id: u128, r: WaitBlockReason) -> bool {
    fx.iter().any(|e| matches!(e, Effect::NotifyClient(_, ClientNotice::Queued { id: j, reason, .. }) if j.0 == id && *reason == r))
}
fn high_sample(high_mib: u64, slot_free: bool) -> Sample {
    let mut s = pool(256 * MIB, 16 * MIB);
    (s.groups[0].high_bytes, s.slot_free) = (Some(high_mib * MIB), slot_free);
    s
}
fn has_sig(fx: &[Effect], id: JobId) -> bool {
    fx.iter()
        .any(|e| matches!(e, Effect::SignalScope(_, j, _) if *j == id))
}
fn sig_n(fx: &[Effect], id: u128) -> usize {
    let f = |e: &&Effect| {
        matches!(e, Effect::SignalScope(_, j, _) if j.0 == id)
            || matches!(e, Effect::TeardownScope { id: j, sigterm: true, .. } if j.0 == id)
    };
    fx.iter().filter(f).count()
}
fn repeat_ok(fx: &[Effect], r: u64, id: u128) -> bool {
    let rep = Effect::ReplyControl(
        ReplyId(r),
        ControlSnapshot::CancelAccepted(JobId(id), JobView::CancelPending, true),
    );
    sig_n(fx, id) == 0 && no_teardown(fx, id) && fx.contains(&rep)
}
fn rej_ok(fx: &[Effect], r: u64, id: u128, msg: &str) -> bool {
    sig_n(fx, id) == 0 && no_teardown(fx, id) && rej_msg(fx, r) == Some(msg)
}
fn cancel_accepted(fx: &[Effect], id: JobId) -> bool {
    fx.iter().any(|e| {
        matches!(
            e,
            Effect::ReplyControl(_, ControlSnapshot::CancelAccepted(j, _, _)) if *j == id
        )
    })
}
fn sampled(fx: &[Effect]) -> bool {
    fx.iter().any(|e| matches!(e, Effect::RequestSample { .. }))
}

#[derive(Default)]
struct Driver {
    st: SchedulerState,
    samples: Vec<u64>,
    timer: Option<u64>,
    sigs: Vec<(ReplyId, JobId)>,
}
impl Driver {
    fn phase(&self, id: u128) -> &JobPhase {
        &self.st.jobs()[&JobId(id)].phase
    }
    fn step(&mut self, ev: Event) -> Vec<Effect> {
        let fx = self.st.step(ev);
        for e in &fx {
            match e {
                Effect::RequestSample { sample_gen, .. } if !self.samples.contains(sample_gen) => {
                    self.samples.push(*sample_gen);
                }
                Effect::ArmTimer(at) => self.timer = *at,
                Effect::SignalScope(r, id, _) => self.sigs.push((*r, *id)),
                _ => {}
            }
        }
        fx
    }
    fn submit(&mut self, c: u64, r: RunRequest) -> Vec<Effect> {
        self.step(Event::RunSubmitted(ConnId(c), r))
    }
    fn q(&mut self, id: u128, b: u64, w: u64, s: Sample, t: u64) -> Vec<Effect> {
        self.submit(u64::try_from(id).expect("c"), req(id, None, b, w));
        self.reply(s, t)
    }
    fn reply(&mut self, mut s: Sample, boot: u64) -> Vec<Effect> {
        for (&id, j) in self.st.jobs() {
            if matches!(j.phase, JobPhase::Pending(_) | JobPhase::Queued(_)) {
                s.job_disks.entry(id).or_insert_with(ok_disk);
            }
        }
        self.reply_raw(s, boot)
    }
    fn reply_raw(&mut self, s: Sample, boot: u64) -> Vec<Effect> {
        let g = self.samples.pop().expect("no RequestSample in flight");
        self.step(ev_sample(g, s, boot))
    }
    fn cancel(&mut self, r: u64, id: u128, boot: u64) -> Vec<Effect> {
        self.step(ev_cancel(r, JobId(id), None, None, boot))
    }
    fn cf(&mut self, r: u64, id: u128, p: Option<u32>, k: Option<u64>) -> Vec<Effect> {
        self.step(ev_cancel(r, JobId(id), p, k, 2_000))
    }
    fn sig_ok(&mut self, r: u64, id: u128) -> bool {
        let fx = self.step(Event::CancelSignaled(ReplyId(r), JobId(id)));
        let snap = ControlSnapshot::CancelAccepted(JobId(id), JobView::CancelPending, false);
        fx.contains(&Effect::ReplyControl(ReplyId(r), snap))
    }
    fn exited(&mut self, id: u128) -> Vec<Effect> {
        self.step(Event::JobExited(JobId(id), ExitOutcome::Exited(0)))
    }
    fn torn_down(&mut self, id: u128) -> Vec<Effect> {
        self.step(Event::ScopeTornDown(JobId(id)))
    }
    fn save_ok(&mut self, id: u128, phase: SavePhase) -> Vec<Effect> {
        self.step(Event::ReceiptSaved(JobId(id), phase, Ok(())))
    }
    fn finish(&mut self, id: u128) {
        self.exited(id);
        self.torn_down(id);
        self.save_ok(id, SavePhase::Final);
    }
    fn def(&mut self, id: u128, mib: u64, w: u64, s: &Sample, t: u64, r: WaitBlockReason) {
        assert!(saved(
            &self.q(id, mib * MIB, w, s.clone(), t),
            id,
            Outcome::Deferred(r)
        ));
        self.save_ok(id, SavePhase::Final);
    }
    fn wait_as(&mut self, id: u128, mib: u64, w: u64, s: &Sample, t: u64, r: WaitBlockReason) {
        assert!(queued_as(&self.q(id, mib * MIB, w, s.clone(), t), id, r));
    }
    fn run_prepared(&mut self, id: u128, pid: u32, _s: &Sample, _boot: u64) {
        let j = JobId(id);
        self.step(ev_prep(j, pid));
        self.save_ok(id, SavePhase::Uncollected);
        self.step(Event::LaunchStarted(j));
        assert!(matches!(self.phase(id), JobPhase::Running { .. }));
    }
    fn sub(&mut self, id: u128, p: u128, mib: u64, s: &Sample, t: u64) -> Vec<Effect> {
        self.submit(
            u64::try_from(id).expect("c"),
            req(id, Some(p), mib * MIB, 60_000),
        );
        self.reply(s.clone(), t)
    }
    fn start(&mut self, id: u128, p: Option<u128>, bytes: u64, pid: u32, s: &Sample, boot: u64) {
        self.submit(u64::try_from(id).expect("c"), req(id, p, bytes, 0));
        assert!(prepared(&self.reply(s.clone(), boot), id));
        self.run_prepared(id, pid, s, boot);
    }
}

struct TraceGen(u64, u128, u64, u64, bool);
impl TraceGen {
    fn range(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[usize::try_from(self.range(items.len() as u64)).expect("idx")]
    }
    fn sample(&mut self, st: &SchedulerState, tight: bool) -> Sample {
        let mut max = if self.4 { 256 * MIB } else { 128 * MIB };
        if tight && self.range(8) == 0 {
            max = (self.range(4) + 1) * 16 * MIB;
        }
        let cur = self.range(4) * 8 * MIB;
        let mut s = pool(max, cur);
        let host = if self.4 { 512 * MIB } else { 256 * MIB };
        (s.total_memory_bytes, s.available_bytes, s.reserve_bytes) = (host, host, 32 * MIB);
        if self.range(4) == 0 {
            s.available_bytes = (self.range(4) + 4) * 16 * MIB;
        }
        s.groups[0].high_bytes =
            (self.range(3) == 0).then(|| max.saturating_sub(self.range(3) * 16 * MIB));
        s.groups[0].reclaimable_bytes = (self.range(2) * 4 * MIB).min(cur);
        s.cgroup = String::from(if self.range(40) == 0 {
            "/other"
        } else {
            "/pool"
        });
        s.slot_free = self.range(5) != 0;
        let mem_vals = [
            None,
            Some(0),
            Some(1_000),
            Some(1_500),
            Some(2_000),
            Some(2_500),
        ];
        let io_vals = [
            None,
            Some(0),
            Some(3_000),
            Some(4_500),
            Some(6_000),
            Some(6_500),
        ];
        let disk_vals = [
            None,
            Some(DiskSpace {
                available_bytes: 2 * GIB,
                total_bytes: 100 * GIB,
            }),
            Some(DiskSpace {
                available_bytes: 50 * GIB,
                total_bytes: 100 * GIB,
            }),
        ];
        let pause_vals = [
            PauseReading::NotPaused,
            PauseReading::NotPaused,
            PauseReading::NotPaused,
            PauseReading::Paused(Some(1_700_000_000_000)),
            PauseReading::Paused(None),
        ];
        s.host_observed_ns = if tight && self.range(6) == 0 {
            self.2.saturating_sub(1_000_000_000)
        } else {
            self.2
        };
        if tight {
            s.host = HostReadings {
                paused: self.pick(&pause_vals),
                mem_pressure_bps: self.pick(&mem_vals),
                io_pressure_bps: self.pick(&io_vals),
                state_disk: self.pick(&disk_vals),
            };
        }
        for (&id, j) in st.jobs() {
            if matches!(j.phase, JobPhase::Running { .. } | JobPhase::Draining(_))
                || is_adopted(&j.phase)
            {
                s.scope_usage.insert(id, self.range(5) * 12 * MIB);
            }
            if matches!(j.phase, JobPhase::Pending(_) | JobPhase::Queued(_)) {
                match if tight { self.range(6) } else { 5 } {
                    0 => {}
                    1 => {
                        s.job_disks.insert(id, DiskReading::Unreadable);
                    }
                    2 => {
                        s.job_disks.insert(id, low_disk());
                    }
                    _ => {
                        s.job_disks.insert(id, ok_disk());
                    }
                }
            }
        }
        s
    }
    fn effect_ev(&mut self, d: &mut Driver, tight: bool) -> Event {
        if !d.samples.is_empty() {
            let idx = usize::try_from(self.range(d.samples.len() as u64)).expect("idx");
            let sample_gen = d.samples.remove(idx);
            self.2 = self.2.saturating_add(self.range(4) * 1_000_000_000);
            if tight && self.range(10) == 0 {
                let error = String::from("proc error");
                Event::SampleFailed { sample_gen, error }
            } else {
                ev_sample(sample_gen, self.sample(&d.st, tight), self.2)
            }
        } else if let Some(at) = d.timer {
            self.2 = self.2.max(at);
            Event::TimerFired(self.2)
        } else {
            Event::ClientDisconnected(ConnId(self.range(8) + 1))
        }
    }
    fn progress(st: &SchedulerState, id: JobId, g: Option<&mut Self>) -> Option<Event> {
        let mut g = g;
        let mut hit = |n: u64| g.as_deref_mut().is_some_and(|x| x.range(n) == 0);
        let pid = u32::try_from(id.0 + 100).expect("pid");
        let io = |h: bool| if h { Err(String::from("io")) } else { Ok(()) };
        Some(match &st.jobs()[&id].phase {
            JobPhase::Preparing(_) if hit(6) => {
                let scope = hit(2).then(|| format!("/j-{}", id.0));
                Event::LaunchFailed { id, scope }
            }
            JobPhase::Preparing(_) => ev_prep(id, pid),
            JobPhase::Persisting(..) => Event::ReceiptSaved(id, SavePhase::Uncollected, io(hit(8))),
            JobPhase::Starting { .. } if hit(6) => Event::LaunchFailed { id, scope: None },
            JobPhase::Starting { .. } => Event::LaunchStarted(id),
            JobPhase::Running { cancel: true, .. } if hit(3) => Event::ScopeTornDown(id),
            JobPhase::Running { .. } | JobPhase::AwaitingExit => {
                let ex = [ExitOutcome::Exited(0), ExitOutcome::Lost][usize::from(hit(16))];
                Event::JobExited(id, ex)
            }
            JobPhase::Adopted { cancel: false, .. } if hit(2) => Event::AdoptedMainExited(id),
            JobPhase::Draining(_) | JobPhase::Adopted { .. } => Event::ScopeTornDown(id),
            JobPhase::Finalizing(..) => Event::ReceiptSaved(id, SavePhase::Final, io(hit(10))),
            JobPhase::Uncollected(_) if g.is_none() => Event::WorkerDied(id),
            _ => return None,
        })
    }
    fn next_event(&mut self, d: &mut Driver) -> Event {
        self.2 = self.2.saturating_add(self.range(300) * 1_000_000);
        if !d.sigs.is_empty() && self.range(3) == 0 {
            let (r, id) = d.sigs.remove(0);
            return Event::CancelSignaled(r, id);
        }
        let ids: Vec<JobId> = d.st.jobs().keys().copied().collect();
        match self.range(14) {
            0..=2 => {
                self.1 += 1;
                let parents: Vec<JobId> = ids
                    .iter()
                    .copied()
                    .filter(|c| {
                        matches!(d.st.jobs()[c].phase, JobPhase::Running { .. })
                            || is_adopted(&d.st.jobs()[c].phase)
                    })
                    .collect();
                let p = (!parents.is_empty() && self.range(2) == 0).then(|| self.pick(&parents).0);
                let scale = if self.range(2) == 0 { 5_000 } else { 200 };
                let wait = u64::from(self.range(3) != 0) * (self.range(5) + 1) * scale;
                let unit = if self.4 { 8 * MIB } else { 16 * MIB };
                let mut r = req(self.1, p, (self.range(6) + 1) * unit, wait);
                if self.range(4) == 0 {
                    r.limit_bytes = NonZeroU64::new((self.range(6) + 2) * unit);
                }
                if self.range(3) == 0 {
                    r.stop_on_disconnect = true;
                }
                Event::RunSubmitted(ConnId(self.range(8) + 1), r)
            }
            3..=5 => self.effect_ev(d, true),
            6 => Event::ClientDisconnected(ConnId(self.range(8) + 1)),
            7 if !ids.is_empty() => {
                self.3 += 1;
                let id = self.pick(&ids);
                let (pid, ticks) = match &d.st.jobs()[&id].phase {
                    JobPhase::Running { live, .. } if self.range(2) == 0 => {
                        let wrong = u32::from(self.range(3) == 0);
                        (Some(live.pid + wrong), Some(live.start_ticks))
                    }
                    JobPhase::Draining(dr) if self.range(3) == 0 => {
                        (dr.live.as_ref().map(|l| l.pid), None)
                    }
                    JobPhase::Adopted { .. } if self.range(3) == 0 => (Some(77), None),
                    JobPhase::Adopted { .. } if self.range(3) == 0 => (None, Some(88)),
                    _ => (None, None),
                };
                ev_cancel(self.3, id, pid, ticks, self.2)
            }
            8..=9 if !ids.is_empty() => {
                let id = self.pick(&ids);
                Self::progress(&d.st, id, Some(self)).unwrap_or_else(|| self.effect_ev(d, false))
            }
            10 if d.timer.is_some() => {
                let jump = self.range(2) * 10_000_000_000;
                self.2 = self.2.max(d.timer.expect("t")).saturating_add(jump);
                Event::TimerFired(self.2)
            }
            11 if !ids.is_empty() => Event::WorkerDied(self.pick(&ids)),
            12 => {
                let s = self.sample(&d.st, true);
                Event::HostReadingsUpdated {
                    readings: s.host,
                    observed_ns: s.host_observed_ns,
                }
            }
            _ => self.effect_ev(d, false),
        }
    }
}

fn static_ok(sm: &Sample, r: RunRequest) -> bool {
    let b = r.requested_bytes.get();
    let host = u128::from(b) + u128::from(sm.reserve_bytes) <= u128::from(sm.total_memory_bytes);
    let ok_g =
        |g: &GroupMemory| g.max_bytes.is_none_or(|m| b <= m) && g.high_bytes.is_none_or(|h| b <= h);
    let has_max = sm.groups.iter().any(|g| g.max_bytes.is_some());
    has_max && host && r.limit_bytes.is_none_or(|l| b <= l.get()) && sm.groups.iter().all(ok_g)
}
fn sample_usage(sm: &Sample, jobs: &BTreeMap<JobId, Job>) -> BTreeMap<JobId, u64> {
    let mut out = BTreeMap::new();
    for (&k, &v) in &sm.scope_usage {
        if let Some(j) = jobs.get(&k)
            && matches!(j.phase, JobPhase::Running { .. } | JobPhase::Draining(_))
        {
            out.insert(k, v);
        }
    }
    out
}
fn is_desc(jobs: &BTreeMap<JobId, Job>, id: JobId, anc: JobId) -> bool {
    let mut cur = jobs.get(&id).and_then(|j| j.req.parent);
    for _ in 0..=jobs.len() {
        let Some(p) = cur else { return false };
        if p == anc {
            return true;
        }
        cur = jobs.get(&p).and_then(|j| j.req.parent);
    }
    false
}

type Nodes = BTreeMap<JobId, (Option<JobId>, u64)>;

fn ref_tree(nodes: &Nodes, root: Option<JobId>, usage: &BTreeMap<JobId, u64>) -> (u128, u128) {
    let (mut cr, mut cu) = (0u128, 0u128);
    for (&id, &(p, _)) in nodes {
        if p == root {
            let (r, u) = ref_tree(nodes, Some(id), usage);
            (cr, cu) = (cr + r, cu + u);
        }
    }
    let Some(id) = root else { return (cr, cu) };
    let bytes = u128::from(nodes[&id].1);
    let res_b = bytes.max(cr);
    let own = u128::from(usage.get(&id).copied().unwrap_or(0));
    let used = own.min(bytes.saturating_sub(cr)) + cu;
    assert!(used <= res_b && res_b - used >= cr - cu, "ref tree");
    (res_b, used)
}

struct StepCtx<'a> {
    pre: &'a SchedulerState,
    fresh: Option<(&'a Sample, u64)>,
    fx: &'a [Effect],
    seed: u64,
    trace: &'a [Event],
}
impl StepCtx<'_> {
    fn ok(&self, cond: bool, msg: &str) {
        let (s, t, f) = (self.seed, self.trace, self.fx);
        assert!(cond, "{msg}\nseed={s} trace={t:#?}\nfx={f:#?}");
    }
}

#[derive(Default)]
struct RefModel {
    max_running: usize,
    max_nested_extra: usize,
    max_waiting: usize,
    reserving: Nodes,
    adopted: BTreeSet<JobId>,
    uncollected: BTreeSet<JobId>,
    started: BTreeSet<JobId>,
    never_start: BTreeSet<JobId>,
    announced: BTreeSet<JobId>,
    done: BTreeSet<JobId>,
    accepted_cancels: BTreeMap<ReplyId, JobId>,
    sigterm_sent: BTreeSet<JobId>,
    // [paused, mem_held, io_held, state_disk_held]
    holds: [bool; 4],
    last_host_ns: Option<u64>,
    pace_next_ns: Option<u64>,
    stopped: bool,
    exited: bool,
}
fn ref_disk_below_floor(d: DiskSpace) -> bool {
    let pct = u128::from(d.total_bytes) * u128::from(DISK_FLOOR_PCT) / 100;
    d.total_bytes > 0 && u128::from(d.available_bytes) < u128::from(DISK_FLOOR_BYTES).min(pct)
}
impl RefModel {
    fn update_holds(&mut self, h: HostReadings, observed_ns: u64) {
        if self.last_host_ns.is_some_and(|last| observed_ns < last) {
            return;
        }
        self.last_host_ns = Some(observed_ns);
        self.holds[0] = matches!(h.paused, PauseReading::Paused(_));
        self.holds[1] = match h.mem_pressure_bps {
            None => false,
            Some(v) if self.holds[1] => v >= MEM_RESUME_BPS,
            Some(v) => v > MEM_HOLD_BPS,
        };
        self.holds[2] = match h.io_pressure_bps {
            None => false,
            Some(v) if self.holds[2] => v >= IO_RESUME_BPS,
            Some(v) => v > IO_HOLD_BPS,
        };
        self.holds[3] = h.state_disk.is_some_and(ref_disk_below_floor);
    }
    fn any_host_hold(&self) -> bool {
        self.holds.iter().any(|&b| b)
    }
    fn pacing_active(&self, boot_ns: u64) -> bool {
        self.pace_next_ns.is_some_and(|t| boot_ns < t)
    }
    fn work_disk_held(sm: &Sample, id: JobId) -> bool {
        matches!(sm.job_disks.get(&id), Some(DiskReading::Available(d)) if ref_disk_below_floor(*d))
    }
    fn bypass_exempt(&self, sm: &Sample, id: JobId) -> bool {
        !sm.job_disks.contains_key(&id) || (!self.any_host_hold() && Self::work_disk_held(sm, id))
    }
    fn job_held(&self, sm: &Sample, id: JobId, boot_ns: u64) -> bool {
        self.any_host_hold() || Self::work_disk_held(sm, id) || self.pacing_active(boot_ns)
    }
    fn without(&self, skip: JobId) -> Nodes {
        let mut copy = self.reserving.clone();
        if let Some((parent, _)) = copy.remove(&skip) {
            for (p, _) in copy.values_mut().filter(|(p, _)| *p == Some(skip)) {
                *p = parent;
            }
        }
        copy
    }
    fn fits_in(
        sm: &Sample,
        u: &BTreeMap<JobId, u64>,
        ns: &Nodes,
        freed: u128,
        r: RunRequest,
    ) -> (bool, bool) {
        let before = ref_tree(ns, None, &BTreeMap::new()).0;
        let mut copy = ns.clone();
        let p = r.parent.filter(|k| copy.contains_key(k));
        copy.insert(JobId(u128::MAX), (p, r.requested_bytes.get()));
        let (tot_r, tot_u) = ref_tree(&copy, None, u);
        let unused = tot_r - tot_u;
        let cap = u128::from(sm.total_memory_bytes).max(u128::from(sm.available_bytes));
        let avail = (u128::from(sm.available_bytes) + freed).min(cap);
        // Waiting frees nothing when no job runs, so a third of the reserve is enough.
        let reserve = u128::from(sm.reserve_bytes) / if ns.is_empty() { 3 } else { 1 };
        let mut ok = static_ok(sm, r) && unused + reserve <= avail;
        for g in &sm.groups {
            let gu = u128::from(g.current_bytes)
                .saturating_sub(u128::from(g.reclaimable_bytes))
                .saturating_sub(freed);
            ok &= g.max_bytes.is_none_or(|m| unused + gu <= u128::from(m))
                && g.high_bytes.is_none_or(|h| unused + gu <= u128::from(h));
        }
        (ok, p.is_some() && tot_r == before)
    }
    fn fits_with(&self, sm: &Sample, usage: &BTreeMap<JobId, u64>, r: RunRequest) -> (bool, bool) {
        Self::fits_in(sm, usage, &self.reserving, 0, r)
    }
    fn check_desc(&mut self, st: &SchedulerState, ctx: &StepCtx<'_>, root: JobId, cancel: bool) {
        let pre = ctx.pre.jobs();
        for (&cid, cj) in pre {
            if !is_desc(pre, cid, root) {
                continue;
            }
            let cur = st.jobs().get(&cid).map(|j| &j.phase);
            let fin = saved(ctx.fx, cid.0, Outcome::Cancelled);
            let ok = match cj.phase {
                JobPhase::Pending(_) => {
                    self.never_start.insert(cid);
                    cur.is_none()
                }
                JobPhase::Queued(_) if cancel => fin,
                JobPhase::Queued(_) => !fin && matches!(cur, Some(JobPhase::Queued(_))),
                JobPhase::Starting { .. } if cancel => {
                    matches!(cur, Some(JobPhase::Starting { cancel: true, .. }))
                }
                JobPhase::Running { .. } if cancel => {
                    matches!(cur, Some(JobPhase::Running { cancel: true, .. }))
                }
                _ => true,
            };
            ctx.ok(ok, "descendant phase mismatch");
        }
    }
    fn on_adopted_ev(&mut self, st: &SchedulerState, ctx: &StepCtx<'_>) -> bool {
        let pre = ctx.pre.jobs();
        let ph = |id| pre.get(id).map(|j| &j.phase);
        match ctx.trace.last().expect("ev") {
            Event::JobAdopted {
                id,
                requested_bytes,
                ..
            } => {
                ctx.ok(no_out(ctx.fx, id.0) && !prepared(ctx.fx, id.0), "adopted");
                if !ctx.pre.is_stopping() && !pre.contains_key(id) {
                    self.adopted.insert(*id);
                    self.reserving.insert(*id, (None, requested_bytes.get()));
                    self.announced.insert(*id);
                    self.uncollected.insert(*id);
                }
            }
            Event::AdoptedMainExited(id) if ph(id).is_some_and(is_adopted) => {
                let Some(JobPhase::Adopted { cancel, .. }) = ph(id) else {
                    return false;
                };
                if *cancel {
                    ctx.ok(ctx.fx.is_empty(), "adopted main exited already stopping");
                } else {
                    ctx.ok(
                        detached(ctx.fx, id.0, true) && no_out(ctx.fx, id.0),
                        "adopted main exited teardown",
                    );
                    self.check_desc(st, ctx, *id, false);
                }
            }
            Event::ScopeTornDown(id) if ph(id).is_some_and(is_adopted) => {
                ctx.ok(no_out(ctx.fx, id.0), "adopted outcome");
                self.check_desc(st, ctx, *id, false);
                self.reserving = self.without(*id);
                self.done.insert(*id);
            }
            Event::WorkerDied(id) if ph(id).is_some_and(is_adopted) => {
                ctx.ok(ctx.fx.is_empty(), "worker died touched adopted");
            }
            Event::CancelRequested {
                reply,
                id,
                pid,
                start_ticks,
                ..
            } => {
                let Some(JobPhase::Adopted { cancel, .. }) = ph(id) else {
                    return false;
                };
                let has_filter = pid.is_some() || start_ticks.is_some();
                let signaled = has_sig(ctx.fx, *id);
                let ok = if has_filter {
                    rej_ok(ctx.fx, reply.0, id.0, "no verified pid")
                } else if *cancel {
                    repeat_ok(ctx.fx, reply.0, id.0)
                } else {
                    signaled && detached(ctx.fx, id.0, false)
                };
                ctx.ok(ok, "adopted cancel");
                if !has_filter {
                    if !*cancel {
                        self.accepted_cancels.insert(*reply, *id);
                    }
                    self.check_desc(st, ctx, *id, true);
                }
            }
            _ => return false,
        }
        true
    }
    fn check_cancel(&mut self, st: &SchedulerState, ctx: &StepCtx<'_>, r: ReplyId, id: JobId) {
        let &Event::CancelRequested {
            pid, start_ticks, ..
        } = ctx.trace.last().expect("ev")
        else {
            return;
        };
        let hit = |live: &ScopeInfo| {
            pid.is_none_or(|p| p == live.pid) && start_ticks.is_none_or(|t| t == live.start_ticks)
        };
        let (fx, rid, jid) = (ctx.fx, r.0, id.0);
        match ctx.pre.jobs().get(&id).map(|job| &job.phase) {
            Some(JobPhase::Running { live, .. } | JobPhase::Starting { live, .. })
                if !hit(live) =>
            {
                ctx.ok(rej_ok(fx, rid, jid, "identity mismatch"), "mismatch");
            }
            Some(JobPhase::Running { cancel: false, .. }) => {
                ctx.ok(has_sig(fx, id) && teardown(fx, jid), "first cancel");
                self.accepted_cancels.insert(r, id);
                self.check_desc(st, ctx, id, true);
            }
            Some(JobPhase::Starting { cancel: false, .. }) => {
                let interrupted = fx.contains(&Effect::InterruptLaunch(id));
                ctx.ok(has_sig(fx, id) && interrupted, "cancel while starting");
                self.accepted_cancels.insert(r, id);
                self.check_desc(st, ctx, id, true);
            }
            Some(JobPhase::Draining(dr))
                if dr.live.is_some() && (pid.is_some() || start_ticks.is_some()) =>
            {
                let want = ["identity mismatch", "target process exited"]
                    [usize::from(hit(dr.live.as_ref().expect("l")))];
                ctx.ok(rej_ok(fx, rid, jid, want), "draining filter");
            }
            Some(phase) if phase.view() == JobView::CancelPending => {
                ctx.ok(repeat_ok(fx, rid, jid), "repeat cancel");
                self.check_desc(st, ctx, id, true);
            }
            _ => {}
        }
    }
    fn on_hold_event(&mut self, ctx: &StepCtx<'_>) -> bool {
        let pre = ctx.pre.jobs();
        match ctx.trace.last().expect("ev") {
            Event::SampleReady { sample, .. } if !ctx.pre.is_stopping() => {
                self.update_holds(sample.host, sample.host_observed_ns);
                if self.any_host_hold() && !ctx.pre.queue(PoolId::DEFAULT).expect("q").is_empty() {
                    self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
                }
                false
            }
            Event::HostReadingsUpdated {
                readings,
                observed_ns,
            } if !ctx.pre.is_stopping() => {
                self.update_holds(*readings, *observed_ns);
                if self.any_host_hold() && !ctx.pre.queue(PoolId::DEFAULT).expect("q").is_empty() {
                    self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
                }
                let ok = pre.iter().all(|(id, j)| {
                    !matches!(j.phase, JobPhase::Running { .. } | JobPhase::Adopted { .. })
                        || (no_teardown(ctx.fx, id.0) && !has_sig(ctx.fx, *id))
                });
                ctx.ok(ok, "host reading touched running jobs");
                true
            }
            Event::HostReadingsUpdated { .. } => true,
            _ => false,
        }
    }
    fn check_disconnect(&mut self, st: &SchedulerState, ctx: &StepCtx<'_>, conn: ConnId) {
        let pre = ctx.pre.jobs();
        let roots: Vec<JobId> = pre
            .iter()
            .filter(|(_, pj)| {
                pj.conn == Some(conn) && pj.req.stop_on_disconnect && !ctx.pre.is_stopping()
            })
            .map(|(&id, _)| id)
            .collect();
        if roots.is_empty() {
            let same = ctx.fx.is_empty()
                && st.sample_gen() == ctx.pre.sample_gen()
                && st.queue(PoolId::DEFAULT) == ctx.pre.queue(PoolId::DEFAULT)
                && pre.iter().all(|(id, pj)| st.jobs()[id].phase == pj.phase);
            ctx.ok(same, "disconnect changed state");
            return;
        }
        for id in roots {
            let cur = st.jobs().get(&id).map(|j| &j.phase);
            match &pre[&id].phase {
                JobPhase::Pending(_) => {
                    ctx.ok(cur.is_none(), "pending stop_on_disconnect stayed");
                    self.never_start.insert(id);
                    self.done.insert(id);
                }
                JobPhase::Queued(_) => {
                    ctx.ok(
                        saved(ctx.fx, id.0, Outcome::Cancelled),
                        "queued stop_on_disconnect not cancelled",
                    );
                    self.check_desc(st, ctx, id, true);
                }
                JobPhase::Preparing(None) => {
                    ctx.ok(
                        matches!(cur, Some(JobPhase::Preparing(Some(Outcome::LaunchFailed))))
                            && ctx.fx.contains(&Effect::AbortScope(id)),
                        "preparing stop_on_disconnect not aborted",
                    );
                    self.check_desc(st, ctx, id, true);
                }
                JobPhase::Persisting(_, None) => {
                    ctx.ok(
                        matches!(
                            cur,
                            Some(JobPhase::Persisting(_, Some(Outcome::LaunchFailed)))
                        ),
                        "persisting stop_on_disconnect not marked abort",
                    );
                    self.check_desc(st, ctx, id, true);
                }
                JobPhase::Starting { cancel: false, .. } => {
                    ctx.ok(
                        matches!(cur, Some(JobPhase::Starting { cancel: true, .. })),
                        "starting stop_on_disconnect not cancelled",
                    );
                    self.check_desc(st, ctx, id, true);
                }
                JobPhase::Running { cancel: false, .. } => {
                    ctx.ok(
                        matches!(cur, Some(JobPhase::Running { cancel: true, .. }))
                            && teardown(ctx.fx, id.0),
                        "running stop_on_disconnect not torn down",
                    );
                    self.check_desc(st, ctx, id, true);
                }
                JobPhase::Draining(d) if d.live.is_none() => {}
                JobPhase::Draining(_)
                | JobPhase::Finalizing(Outcome::Exited(_) | Outcome::Signaled(_), ..) => {
                    ctx.ok(no_teardown(ctx.fx, id.0), "ended job torn down again");
                    self.check_desc(st, ctx, id, true);
                }
                _ => {}
            }
        }
    }
    fn on_event(&mut self, st: &SchedulerState, ctx: &StepCtx<'_>) {
        if self.on_hold_event(ctx) {
            return;
        }
        let pre = ctx.pre.jobs();
        let ph = |id| pre.get(id).map(|j| &j.phase);
        match ctx.trace.last().expect("ev") {
            Event::ClientDisconnected(conn) => self.check_disconnect(st, ctx, *conn),
            Event::ScopeTornDown(id) => {
                if let Some(JobPhase::Draining(d)) = ph(id) {
                    if !(d.next.is_some() && self.uncollected.contains(id)) {
                        self.reserving = self.without(*id);
                    }
                    if d.next.is_none() {
                        self.done.insert(*id);
                    }
                }
            }
            Event::LaunchFailed { id, .. } => {
                if matches!(
                    ctx.trace.last(),
                    Some(Event::LaunchFailed { scope: None, .. })
                ) && matches!(ph(id), Some(JobPhase::Preparing(_)))
                {
                    self.reserving = self.without(*id);
                }
            }
            Event::ReceiptSaved(id, sp, res) => match (sp, ph(id), res) {
                (SavePhase::Uncollected, Some(JobPhase::Persisting(..)), Ok(())) => {
                    self.uncollected.insert(*id);
                    self.announced.insert(*id);
                }
                (SavePhase::Final, Some(JobPhase::Finalizing(.., holds_res)), _) => {
                    if *holds_res {
                        self.reserving = self.without(*id);
                    }
                    self.done.insert(*id);
                }
                _ => {}
            },
            Event::CancelRequested { reply, id, .. } => self.check_cancel(st, ctx, *reply, *id),
            Event::CancelSignaled(reply, id) => {
                let matched = self.accepted_cancels.remove(reply) == Some(*id);
                ctx.ok(
                    matched && cancel_accepted(ctx.fx, *id),
                    "accepted cancel turned into refusal",
                );
            }
            Event::JobExited(id, _) => {
                if matches!(ph(id), Some(JobPhase::Running { cancel: false, .. })) {
                    self.check_desc(st, ctx, *id, false);
                }
            }
            Event::WorkerDied(id) => {
                ctx.ok(no_out(ctx.fx, id.0), "worker died claimed outcome");
                let Some(p) = ph(id) else { return };
                match p {
                    JobPhase::Pending(_) | JobPhase::Queued(_) => {
                        self.never_start.insert(*id);
                    }
                    JobPhase::Preparing(_)
                    | JobPhase::AwaitingExit
                    | JobPhase::Uncollected(None) => {
                        self.check_desc(st, ctx, *id, false);
                        self.reserving = self.without(*id);
                    }
                    JobPhase::Finalizing(_, rep, holds_res) => {
                        let ok = rep.is_none_or(|r| rej_msg(ctx.fx, r.0) == Some("worker died"));
                        ctx.ok(ok, "reply");
                        let _ = holds_res.then(|| self.reserving = self.without(*id));
                    }
                    _ => {
                        self.check_desc(st, ctx, *id, false);
                        let sig = !self.sigterm_sent.contains(id);
                        ctx.ok(detached(ctx.fx, id.0, sig), "missing detached teardown");
                        let pre = matches!(p, JobPhase::Persisting(..));
                        let _ = pre.then(|| self.never_start.insert(*id));
                        return;
                    }
                }
                self.done.insert(*id);
            }
            Event::ServiceStopRequested => {
                self.stopped = true;
                let ok = pre.iter().all(|(id, j)| {
                    !matches!(j.phase, JobPhase::Running { .. } | JobPhase::Adopted { .. })
                        || (no_teardown(ctx.fx, id.0) && !has_sig(ctx.fx, *id))
                });
                let empty = st.queue(PoolId::DEFAULT).expect("q").is_empty();
                ctx.ok(ok && empty, "stop touched running or left queued");
            }
            _ => {}
        }
    }
    fn has_reserving_ancestor(&self, jobs: &BTreeMap<JobId, Job>, r: RunRequest) -> bool {
        let mut cur = r.parent;
        for _ in 0..=jobs.len() {
            let Some(p) = cur else { return false };
            if self.reserving.contains_key(&p) {
                return true;
            }
            cur = jobs.get(&p).and_then(|j| j.req.parent);
        }
        false
    }
    fn slot_ok(&self, jobs: &BTreeMap<JobId, Job>, r: RunRequest) -> bool {
        let nested = self.has_reserving_ancestor(jobs, r);
        let cap = if nested {
            self.max_running.saturating_add(self.max_nested_extra)
        } else {
            self.max_running
        };
        self.reserving.len() < cap
    }
    fn anc_of(&self, jobs: &BTreeMap<JobId, Job>, w: &[JobId]) -> Nodes {
        self.reserving
            .iter()
            .filter(|&(&id, _)| w.iter().any(|&x| is_desc(jobs, x, id)))
            .map(|(&id, &v)| (id, v))
            .collect()
    }
    fn fits_a(
        &self,
        sm: &Sample,
        u: &BTreeMap<JobId, u64>,
        anc: &Nodes,
        r: RunRequest,
        n: bool,
    ) -> bool {
        let cap = self.max_running + usize::from(n) * self.max_nested_extra;
        let freed: u128 = self
            .reserving
            .keys()
            .filter(|id| !anc.contains_key(id))
            .map(|id| u128::from(u.get(id).copied().unwrap_or(0)))
            .sum();
        anc.len() < cap && Self::fits_in(sm, u, anc, freed, r).0
    }
    fn check_admit(
        &mut self,
        st: &SchedulerState,
        ctx: &StepCtx<'_>,
        id: JobId,
        p: PoolId,
        q: &mut Vec<(JobId, u32)>,
    ) {
        let fresh_id = self.started.insert(id) && !self.never_start.contains(&id);
        let ok = p == PoolId::DEFAULT && !ctx.pre.is_stopping() && fresh_id;
        ctx.ok(ok, "admit precondition");
        let Some((sm, boot_ns)) = ctx.fresh else {
            return ctx.ok(false, "stale admit");
        };
        ctx.ok(sm.slot_free, "busy slot");
        ctx.ok(
            sm.job_disks.contains_key(&id),
            "admitted without disk reading",
        );
        ctx.ok(!self.job_held(sm, id, boot_ns), "admitted while held");
        let (pre, pj) = (ctx.pre.jobs(), &ctx.pre.jobs()[&id]);
        let usage = sample_usage(sm, pre);
        let (fits, zd) = self.fits_with(sm, &usage, pj.req);
        let nested = self.has_reserving_ancestor(pre, pj.req);
        ctx.ok(fits, "over capacity");
        ctx.ok(self.slot_ok(pre, pj.req), "over max_running");
        let q_pos = if let JobPhase::Queued(qi) = &pj.phase {
            ctx.ok(u128::from(boot_ns) < qi.deadline_ns, "expired waiter");
            Some(q.iter().position(|(x, _)| *x == id).expect("in live_q"))
        } else {
            None
        };
        let end = q_pos.unwrap_or(q.len());
        let st_q = st.queue(PoolId::DEFAULT).expect("q");
        let cur = match pj.phase {
            JobPhase::Pending(s) => Some(s),
            _ => None,
        };
        let mut w: Vec<JobId> = q.iter().map(|&(qid, _)| qid).collect();
        let mut pending: Vec<_> = pre
            .iter()
            .filter_map(|(&pid, j)| match j.phase {
                JobPhase::Pending(seq)
                    if j.req.wait_ms > 0
                        && static_ok(sm, j.req)
                        && (cur.is_none_or(|c| seq >= c) || st_q.contains(&pid)) =>
                {
                    Some((seq, pid))
                }
                _ => None,
            })
            .collect();
        pending.sort_unstable();
        let places = self.max_waiting.saturating_sub(q.len());
        w.extend(pending.into_iter().take(places).map(|(_, pid)| pid));
        if cur.is_some() && static_ok(sm, pj.req) {
            w.push(id);
        }
        let anc = self.anc_of(pre, &w);
        let (mut any_capped, mut mem_capped, mut blks) = (false, false, Vec::with_capacity(end));
        for &(eid, ebyp) in &q[..end] {
            if self.bypass_exempt(sm, eid) {
                blks.push(false);
                continue;
            }
            let e_req = pre[&eid].req;
            let e_nested = self.has_reserving_ancestor(pre, e_req);
            let e_held = self.job_held(sm, eid, boot_ns);
            let (e_mem, e_zd) = self.fits_with(sm, &usage, e_req);
            let e_slot = self.slot_ok(pre, e_req);
            let e_slot_only = !e_held && e_mem && !e_slot;
            let e_blk = !e_slot_only
                && (e_nested || !any_capped)
                && self.fits_a(sm, &usage, &anc, e_req, e_nested);
            blks.push(e_blk);
            let exempt = zd || (nested && !e_blk);
            ctx.ok(exempt || ebyp < MAX_QUEUE_BYPASSES, "bypassed capped");
            let e_blocked = !e_zd && if e_nested { mem_capped } else { any_capped };
            ctx.ok(e_held || !e_mem || !e_slot || e_blocked, "overtook fitting");
            any_capped |= ebyp >= MAX_QUEUE_BYPASSES;
            mem_capped |= e_blk && ebyp >= MAX_QUEUE_BYPASSES;
        }
        if !zd {
            for ((eid, b), &e_blk) in q[..end].iter_mut().zip(&blks) {
                if (e_blk || !nested) && !self.bypass_exempt(sm, *eid) {
                    *b += 1;
                }
            }
        }
        if let Some(pos) = q_pos {
            q.remove(pos);
            if self.pace_next_ns.is_some() {
                let has_paced = q
                    .iter()
                    .any(|&(qid, _)| !Self::is_work_dir_only(pre, sm, qid));
                self.pace_next_ns =
                    has_paced.then(|| boot_ns.saturating_add(DEFAULT_PACE_INTERVAL_NS));
            }
        }
        let parent = pj.req.parent.filter(|k| self.reserving.contains_key(k));
        let bytes = pj.req.requested_bytes.get();
        self.reserving.insert(id, (parent, bytes));
    }
    fn is_work_dir_only(pre: &BTreeMap<JobId, Job>, sm: &Sample, id: JobId) -> bool {
        Self::work_disk_held(sm, id)
            || (!sm.job_disks.contains_key(&id)
                && matches!(&pre[&id].phase, JobPhase::Queued(q) if q.reason.is_work_dir_hold()))
    }
    fn prepare_live_q(&mut self, ctx: &StepCtx<'_>) -> Vec<(JobId, u32)> {
        let pre = ctx.pre.jobs();
        let mut live_q = Vec::new();
        let Some((sm, boot_ns)) = ctx.fresh else {
            return live_q;
        };
        self.update_holds(sm.host, sm.host_observed_ns);
        if self.any_host_hold() && !ctx.pre.queue(PoolId::DEFAULT).expect("pool").is_empty() {
            self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
        }
        for &id in ctx.pre.queue(PoolId::DEFAULT).expect("pool") {
            if let JobPhase::Queued(q) = &pre[&id].phase
                && u128::from(boot_ns) < q.deadline_ns
                && q.cgroup == sm.cgroup
                && static_ok(sm, pre[&id].req)
            {
                live_q.push((id, q.bypasses));
            }
        }
        if !self.any_host_hold()
            && live_q
                .iter()
                .all(|&(id, _)| Self::is_work_dir_only(pre, sm, id))
        {
            self.pace_next_ns = None;
        }
        live_q
    }
    fn check_fx(&mut self, st: &SchedulerState, ctx: &StepCtx<'_>) {
        let pre = ctx.pre.jobs();
        let mut live_q = self.prepare_live_q(ctx);
        let mut promoted_q = 0usize;
        let pace_before = self.pace_next_ns.is_some();
        for e in ctx.fx {
            match e {
                Effect::PrepareScope(id, p, ..) => {
                    ctx.ok(!self.adopted.contains(id), "adopted re-prepared");
                    if matches!(pre.get(id).map(|j| &j.phase), Some(JobPhase::Queued(_))) {
                        promoted_q += 1;
                    }
                    self.check_admit(st, ctx, *id, *p, &mut live_q);
                }
                Effect::ReleaseGo(id) => {
                    let ok = !ctx.pre.is_stopping()
                        && self.uncollected.contains(id)
                        && !self.adopted.contains(id)
                        && !self.never_start.contains(id);
                    ctx.ok(ok, "invalid ReleaseGo state");
                }
                Effect::SaveReceipt(id, ..) if self.adopted.contains(id) => {
                    ctx.ok(false, "adopted job saved receipt");
                }
                Effect::SaveReceipt(id, SavePhase::Final, o, _) => {
                    let run_end = matches!(
                        o,
                        Outcome::LaunchFailed | Outcome::Exited(_) | Outcome::Signaled(_)
                    );
                    if !run_end {
                        self.never_start.insert(*id);
                    }
                }
                Effect::NotifyClient(_, ClientNotice::Queued { id, .. }) => {
                    self.announced.insert(*id);
                    if self.any_host_hold() {
                        self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
                    }
                    live_q.push((*id, 0));
                }
                Effect::NotifyClient(_, ClientNotice::Rejected(id, "queue full")) => {
                    let qlen = st.queue(PoolId::DEFAULT).expect("pool").len();
                    ctx.ok(qlen == self.max_waiting, "premature queue full");
                    self.never_start.insert(*id);
                    self.done.insert(*id);
                }
                Effect::SignalScope(_, id, _) => {
                    ctx.ok(self.sigterm_sent.insert(*id), "duplicate SIGTERM round");
                }
                Effect::TeardownScope { id, sigterm, .. } if *sigterm => {
                    ctx.ok(self.sigterm_sent.insert(*id), "duplicate SIGTERM round");
                }
                Effect::ExitService => {
                    ctx.ok(self.stopped && !self.exited, "invalid ExitService");
                    self.exited = true;
                }
                _ => {}
            }
        }
        if let Some((sm, _)) = ctx.fresh {
            if pace_before {
                ctx.ok(
                    promoted_q <= 1,
                    "promoted more than one waiter while pacing",
                );
            }
            if self.any_host_hold() && !st.queue(PoolId::DEFAULT).expect("pool").is_empty() {
                self.pace_next_ns = Some(self.pace_next_ns.unwrap_or(0));
            }
            for (&id, pj) in pre {
                if matches!(pj.phase, JobPhase::Pending(_))
                    && !sm.job_disks.contains_key(&id)
                    && let Some(cur) = st.jobs().get(&id)
                {
                    ctx.ok(
                        matches!(cur.phase, JobPhase::Pending(_)),
                        "pending without disk reading left pending",
                    );
                }
            }
            for &(qid, want_byp) in &live_q {
                if let Some(JobPhase::Queued(q)) = st.jobs().get(&qid).map(|j| &j.phase) {
                    ctx.ok(q.bypasses == want_byp, "bypasses mismatch");
                }
            }
        }
        let work_dir_only = |id: &JobId| matches!(&st.jobs()[id].phase, JobPhase::Queued(q) if q.reason.is_work_dir_hold());
        if st
            .queue(PoolId::DEFAULT)
            .expect("pool")
            .iter()
            .all(work_dir_only)
        {
            self.pace_next_ns = None;
        }
    }
    fn check_no_runnable_waiter(
        &self,
        st: &SchedulerState,
        ctx: &StepCtx<'_>,
        sm: &Sample,
        boot_ns: u64,
    ) {
        if !sm.slot_free || !sm.groups.iter().any(|g| g.max_bytes.is_some()) {
            return;
        }
        let usage = sample_usage(sm, st.jobs());
        let q_ids: Vec<_> = st
            .queue(PoolId::DEFAULT)
            .expect("q")
            .iter()
            .copied()
            .collect();
        let anc = self.anc_of(st.jobs(), &q_ids);
        let (mut any_capped, mut mem_capped) = (false, false);
        for &qid in &q_ids {
            let job = &st.jobs()[&qid];
            let JobPhase::Queued(q) = &job.phase else {
                continue;
            };
            if self.bypass_exempt(sm, qid) {
                continue;
            }
            let held = self.job_held(sm, qid, boot_ns);
            let nested = self.has_reserving_ancestor(st.jobs(), job.req);
            let (mem, zd) = self.fits_with(sm, &usage, job.req);
            let slot = self.slot_ok(st.jobs(), job.req);
            let blocked = !zd && if nested { mem_capped } else { any_capped };
            ctx.ok(
                held || !mem || !slot || blocked,
                "runnable waiter left queued",
            );
            let slot_only = !held && mem && !slot;
            let blocks = !slot_only
                && (nested || !any_capped)
                && self.fits_a(sm, &usage, &anc, job.req, nested);
            any_capped |= q.bypasses >= MAX_QUEUE_BYPASSES;
            mem_capped |= blocks && q.bypasses >= MAX_QUEUE_BYPASSES;
        }
        let stuck = !self.reserving.is_empty()
            && !self.any_host_hold()
            && !self.pacing_active(boot_ns)
            && anc.len() == self.reserving.len()
            && q_ids.iter().any(|&qid| {
                let r = st.jobs()[&qid].req;
                self.has_reserving_ancestor(st.jobs(), r)
                    && !self.bypass_exempt(sm, qid)
                    && self.fits_with(sm, &usage, r).0
                    && self.slot_ok(st.jobs(), r)
            });
        ctx.ok(!stuck, "deadlocked waiting children");
    }
    fn check_step(&mut self, d: &mut Driver, seed: u64, trace: &[Event]) {
        let (pre, ev) = (d.st.clone(), trace.last().expect("ev"));
        let fresh = match ev {
            Event::SampleReady {
                sample_gen: g,
                sample,
                boot_ns,
            } if *g == pre.sample_gen() && !pre.is_stopping() => Some((sample, *boot_ns)),
            _ => None,
        };
        let fx = d.step(ev.clone());
        let ctx = StepCtx {
            pre: &pre,
            fresh,
            fx: &fx,
            seed,
            trace,
        };
        if !self.on_adopted_ev(&d.st, &ctx) {
            self.on_event(&d.st, &ctx);
        }
        self.check_fx(&d.st, &ctx);
        let want_res = ref_tree(&self.reserving, None, &BTreeMap::new()).0;
        let acct = d.st.total_reserved_bytes() == want_res
            && d.st.total_used_bytes() <= want_res
            && d.st.running_count() == self.reserving.len();
        ctx.ok(acct, "accounting");
        let cur_q = d.st.queue(PoolId::DEFAULT).expect("pool");
        ctx.ok(cur_q.len() <= self.max_waiting, "over max_waiting");
        let mut min_dl = None::<u128>;
        for &qid in cur_q {
            ctx.ok(!self.reserving.contains_key(&qid), "queued reserved");
            let JobPhase::Queued(q) = &d.st.jobs()[&qid].phase else {
                return ctx.ok(false, "non-queued");
            };
            min_dl = Some(min_dl.map_or(q.deadline_ns, |m| m.min(q.deadline_ns)));
            ctx.ok(q.bypasses <= MAX_QUEUE_BYPASSES, "bypasses cap");
            if let Some((sm, boot_ns)) = fresh {
                let ok = u128::from(boot_ns) < q.deadline_ns && q.cgroup == sm.cgroup;
                ctx.ok(ok, "stale waiter");
            }
        }
        if let Some((sm, boot_ns)) = fresh {
            self.check_no_runnable_waiter(&d.st, &ctx, sm, boot_ns);
        }
        if let (Some((_, boot_ns)), Some(dl_ns)) = (fresh, min_dl) {
            let poll = SchedulerConfig::default().poll_interval_ns;
            let dl = u64::try_from(dl_ns).unwrap_or(u64::MAX);
            let wake = if sampled(&fx) {
                dl
            } else {
                dl.saturating_sub(poll)
            };
            let ok = boot_ns >= wake || d.timer.is_some_and(|at| at <= wake);
            ctx.ok(ok, "timer wake");
        }
        let q = QueryKind::Status {
            include_queued: true,
        };
        let reply = d.st.step(Event::ControlQuery(ReplyId(u64::MAX), q)).pop();
        let Some(Effect::ReplyControl(
            _,
            ControlSnapshot::Status {
                total_reserved: rb,
                total_used: ub,
                jobs,
                holds,
                ..
            },
        )) = reply
        else {
            return ctx.ok(false, "missing status");
        };
        let want_holds = self.holds.iter().filter(|&&b| b).count();
        let st_ok = rb == u64::try_from(want_res).unwrap_or(u64::MAX)
            && ub <= rb
            && holds.len() == want_holds;
        ctx.ok(st_ok, "status");
        for id in self.announced.difference(&self.done) {
            ctx.ok(jobs.iter().any(|(jid, _)| jid == id), "announced missing");
        }
        for (jid, view) in jobs {
            let ok = match &d.st.jobs()[&jid].phase {
                JobPhase::Draining(dr) if dr.live.is_some() => view == JobView::CancelPending,
                JobPhase::Finalizing(.., true) => view == JobView::Unknown,
                JobPhase::Finalizing(..) | JobPhase::Draining(_) | JobPhase::AwaitingExit => {
                    !view.can_cancel() && view.is_stale()
                }
                _ => true,
            };
            ctx.ok(ok, "job view mismatch");
        }
    }
}

#[test]
fn random_traces_match_reference_model() {
    let mut roomy = pool(256 * MIB, 0);
    (roomy.total_memory_bytes, roomy.reserve_bytes) = (216 * MIB, 16 * MIB);
    for seed in 1..=150u64 {
        let max_running = usize::try_from(1 + (seed % 4)).expect("cap");
        let max_nested_extra = usize::try_from(1 + (seed % 3)).expect("ncap");
        let max_waiting = usize::try_from(2 + (seed % 5)).expect("qcap");
        let rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
        let (mut tg, mut drv) = (
            TraceGen(rng, 0, 1_000_000, 1, seed % 2 == 0),
            driver_with_nested(max_running, max_nested_extra, max_waiting),
        );
        let mut model = RefModel {
            max_running,
            max_nested_extra,
            max_waiting,
            ..RefModel::default()
        };
        let (mut trace, stop_seed) = (Vec::new(), seed % 10 == 0);
        if seed % 3 == 0 {
            for _ in 0..=tg.range(6) {
                tg.1 += 1;
                let requested_bytes = NonZeroU64::new((tg.range(4) + 1) * 16 * MIB).expect("nz");
                let scope = format!("/pool/cede-{}.scope", tg.1);
                trace.push(Event::JobAdopted {
                    id: JobId(tg.1),
                    requested_bytes,
                    scope,
                });
                model.check_step(&mut drv, seed, &trace);
            }
        }
        for step_idx in 0..300 {
            let ev = if stop_seed && step_idx == 70 {
                Event::ServiceStopRequested
            } else if step_idx < 100 {
                tg.next_event(&mut drv)
            } else {
                // A stopping service still waits for jobs that are being stopped.
                let live = |j: &Job| {
                    matches!(
                        j.phase,
                        JobPhase::Running { cancel: false, .. }
                            | JobPhase::Adopted { cancel: false, .. }
                            | JobPhase::Uncollected(_)
                    )
                };
                let Some((&id, _)) = drv.st.jobs().iter().find(|(_, j)| !stop_seed || !live(j))
                else {
                    break;
                };
                if let Some(ev) = TraceGen::progress(&drv.st, id, None) {
                    ev
                } else if let Some((r, jid)) = drv.sigs.pop() {
                    Event::CancelSignaled(r, jid)
                } else if let Some(g) = drv.samples.pop() {
                    tg.2 = tg.2.saturating_add(1_000_000);
                    let mut s = roomy.clone();
                    s.host_observed_ns = tg.2;
                    for (&jid, job) in drv.st.jobs() {
                        if matches!(job.phase, JobPhase::Pending(_) | JobPhase::Queued(_)) {
                            s.job_disks.insert(jid, ok_disk());
                        }
                    }
                    ev_sample(g, s, tg.2)
                } else if let Some(at) = drv.timer {
                    tg.2 = tg.2.max(at);
                    Event::TimerFired(tg.2)
                } else {
                    panic!("seed={seed} stuck: {:?}", drv.st.jobs());
                }
            };
            trace.push(ev);
            model.check_step(&mut drv, seed, &trace);
        }
        if stop_seed {
            assert!(model.exited, "seed={seed} missing ExitService");
        } else {
            let zero = drv.st.total_reserved_bytes() + drv.st.total_used_bytes() == 0;
            assert!(drv.st.jobs().is_empty() && zero);
        }
    }
}

#[test]
fn stale_sample_admits_nothing() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 80 * MIB, 10, &s, 1_000);
    d.exited(1);
    d.submit(2, req(2, None, 60 * MIB, 5_000));
    let stale_gen = d.samples.remove(0);
    d.torn_down(1);
    d.save_ok(1, SavePhase::Final);
    assert_eq!(d.st.sample_gen(), stale_gen + 1);
    let fx = d.step(ev_sample(stale_gen, s.clone(), 2_000));
    assert!(!prepared(&fx, 2) && prepared(&d.reply(s, 3_000), 2));
}

#[test]
fn reservation_held_until_final_receipt_saved_for_started_job() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 80 * MIB, 100, &s, 1_000);
    assert!(teardown(&d.exited(1), 1) && d.st.total_reserved_bytes() == u128::from(80 * MIB));
    d.submit(2, req(2, None, 60 * MIB, 5_000));
    assert!(!prepared(&d.reply(s.clone(), 2_000), 2));
    assert!(saved(&d.torn_down(1), 1, Outcome::Exited(0)));
    assert_eq!(d.st.total_reserved_bytes(), u128::from(80 * MIB));
    assert_eq!(d.phase(1).view(), JobView::Unknown);
    assert!(sampled(&d.save_ok(1, SavePhase::Final)) && d.st.total_reserved_bytes() == 0);
    assert!(prepared(&d.reply(s, 3_000), 2));
}

#[test]
fn bypass_limit_stops_at_exact_cap_and_allows_nested_child() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 50 * MIB, 10, &s, 1_000);
    d.submit(2, req(2, None, 80 * MIB, 10_000));
    d.reply(s.clone(), 2_000);
    d.submit(3, req(3, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 3_000), 3));
    d.submit(4, req(4, None, 10 * MIB, 0));
    let fx = d.reply(s.clone(), 4_000);
    assert!(!prepared(&fx, 4) && saved(&fx, 4, Outcome::Deferred(WaitBlockReason::Queue)));
    d.save_ok(4, SavePhase::Final);
    d.submit(5, req(5, Some(1), 20 * MIB, 0));
    assert!(prepared(&d.reply(s, 5_000), 5));
}

#[test]
fn freed_memory_goes_to_the_bypassed_waiter_before_later_waiters() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 30 * MIB, 10, &s, 1_000);
    d.start(7, None, 30 * MIB, 17, &s, 1_500);
    d.wait_as(2, 60, 60_000, &s, 2_000, WaitBlockReason::Memory);
    // Job 3 uses up the one bypass that waiter 2 allows.
    d.start(3, None, 10 * MIB, 11, &s, 3_000);
    d.wait_as(4, 10, 60_000, &s, 4_000, WaitBlockReason::Queue);
    d.start(5, Some(1), 30 * MIB, 12, &s, 5_000);
    d.submit(6, req(6, Some(1), 30 * MIB, 60_000));
    assert!(queued_as(
        &d.reply(s.clone(), 6_000),
        6,
        WaitBlockReason::Queue
    ));

    // Child 6 now fits inside its parent's reservation, so it can start.
    // Waiter 4 also fits, but must stay behind waiter 2.
    d.finish(5);
    let fx = d.reply(s.clone(), 7_000);
    assert!(prepared(&fx, 6) && !prepared(&fx, 4));
    assert!(matches!(d.phase(4), JobPhase::Queued(_)));

    d.step(ev_prep(JobId(6), 13));
    d.save_ok(6, SavePhase::Uncollected);
    d.step(Event::LaunchStarted(JobId(6)));
    for id in [6, 3] {
        d.finish(id);
        let fx = d.reply(s.clone(), 8_000);
        assert!(!prepared(&fx, 2) && !prepared(&fx, 4));
    }
    d.finish(7);
    let fx = d.reply(s, 9_000);
    assert!(prepared(&fx, 2) && prepared(&fx, 4));
}

#[test]
fn expired_job_never_admitted_even_at_exact_deadline() {
    let mut d = Driver::default();
    d.submit(1, req(1, None, 50 * MIB, 500));
    d.reply(pool(100 * MIB, 80 * MIB), 1_000_000);
    let dl = 1_000_000u64 + u64::try_from(500 * NS_PER_MS).expect("ns");
    d.step(Event::TimerFired(d.timer.expect("timer")));
    let fx = d.reply(pool(100 * MIB, 0), dl);
    assert!(!prepared(&fx, 1) && saved(&fx, 1, Outcome::Expired(WaitBlockReason::Memory)));
}

#[test]
fn parent_own_use_never_credits_child_share() {
    let (mut d, base) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 50 * MIB, 10, &base, 1_000);
    d.start(2, Some(1), 20 * MIB, 11, &base, 2_000);
    let mut used = pool(100 * MIB, 75 * MIB);
    used.scope_usage.insert(JobId(1), 45 * MIB);
    used.scope_usage.insert(JobId(2), 0);
    d.submit(3, req(3, None, 10 * MIB, 0));
    let fx = d.reply(used, 3_000);
    let (bytes, used_bytes) = (50 * MIB, 30 * MIB);
    let (out, res) = (
        Outcome::Deferred(WaitBlockReason::Memory),
        Reserved {
            bytes,
            used_bytes,
            host_reserve_bytes: 0,
        },
    );
    let want = Effect::SaveReceipt(JobId(3), SavePhase::Final, out, res);
    assert!(!prepared(&fx, 3) && fx.contains(&want));
}

#[test]
fn cancelled_job_after_first_exit_stays_cancel_pending_until_empty() {
    let mut d = Driver::default();
    d.start(1, None, 50 * MIB, 10, &pool(100 * MIB, 0), 1_000);
    d.cancel(1, 1, 2_000);
    assert!(d.sig_ok(1, 1));
    d.exited(1);
    let q = Event::ControlQuery(ReplyId(2), QueryKind::Inspect(JobId(1)));
    let want = ControlSnapshot::Inspect(Some(JobView::CancelPending));
    assert!(JobView::CancelPending.can_cancel() && !JobView::CancelPending.is_stale());
    assert!(d.step(q).contains(&Effect::ReplyControl(ReplyId(2), want)));
    assert!(repeat_ok(&d.cancel(3, 1, 3_000), 3, 1));
}

#[test]
fn cancel_requested_marks_descendants_before_signal_result() {
    let (mut d, s) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 40 * MIB, 11, &s, 2_000);
    d.start(3, Some(2), 40 * MIB, 12, &s, 3_000);
    d.submit(4, req(4, Some(1), 150 * MIB, 5_000));
    d.reply(pool(200 * MIB, 120 * MIB), 4_000);
    let f1 = d.step(ev_cancel(1, JobId(1), Some(999), None, 5_000));
    let rej = |e: &Effect| {
        matches!(
            e,
            Effect::ReplyControl(ReplyId(1), ControlSnapshot::CancelRejected(..))
        )
    };
    assert!(f1.iter().any(rej));
    let fx = d.step(ev_cancel(2, JobId(1), Some(10), Some(100), 5_000));
    assert!(has_sig(&fx, JobId(1)) && teardown(&fx, 1) && teardown(&fx, 2) && teardown(&fx, 3));
    assert!(saved(&fx, 4, Outcome::Cancelled));
    d.exited(1);
    assert!(d.sig_ok(2, 1));
}

#[test]
fn explicit_cancel_sends_each_scope_one_sigterm_round() {
    let (mut d, s) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 40 * MIB, 11, &s, 2_000);
    let rounds = |fx: &[Effect], id: u128| {
        let hit = |e: &&Effect| match e {
            Effect::SignalScope(_, j, _) => j.0 == id,
            Effect::TeardownScope { id: j, sigterm, .. } => j.0 == id && *sigterm,
            _ => false,
        };
        fx.iter().filter(hit).count()
    };
    let fx = d.cancel(1, 1, 3_000);
    assert_eq!((rounds(&fx, 1), rounds(&fx, 2)), (1, 1));
    let at = |f: fn(&Effect) -> bool| fx.iter().position(f).expect("effect");
    let sig = at(|e| matches!(e, Effect::SignalScope(..)));
    let down = at(|e| matches!(e, Effect::TeardownScope { id: JobId(1), .. }));
    assert!(sig < down);
    assert_eq!(rounds(&d.exited(1), 1), 0);
    assert!(repeat_ok(&d.cancel(2, 1, 4_000), 2, 1));
}

#[test]
fn pending_child_refused_when_parent_exits_or_cancels() {
    let (mut d, s) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.submit(2, req(2, Some(1), 20 * MIB, 5_000));
    assert!(rejected(&d.exited(1), 2, 2) && !d.st.jobs().contains_key(&JobId(2)));
    d.torn_down(1);
    d.save_ok(1, SavePhase::Final);
    assert!(rejected(&d.submit(3, req(3, Some(1), 20 * MIB, 0)), 3, 3));
    d.start(4, None, 40 * MIB, 14, &s, 2_000);
    d.submit(5, req(5, Some(4), 20 * MIB, 5_000));
    assert!(rejected(&d.cancel(1, 4, 3_000), 5, 5) && !d.st.jobs().contains_key(&JobId(5)));
}

#[test]
fn queued_child_survives_normal_parent_exit_and_starts() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 80 * MIB, 10, &s, 1_000);
    d.submit(2, req(2, Some(1), 90 * MIB, 5_000));
    d.reply(pool(100 * MIB, 20 * MIB), 2_000);
    assert!(matches!(d.phase(2), JobPhase::Queued(_)));
    let fx = d.exited(1);
    assert!(!saved(&fx, 2, Outcome::Cancelled) && matches!(d.phase(2), JobPhase::Queued(_)));
    d.torn_down(1);
    d.save_ok(1, SavePhase::Final);
    assert!(prepared(&d.reply(s, 3_000), 2));
}

#[test]
fn timer_wakes_one_poll_interval_before_deadline_for_fresh_sample() {
    let mut d = Driver::default();
    d.submit(1, req(1, None, 50 * MIB, 200));
    let fx = d.reply(pool(100 * MIB, 80 * MIB), 1_000_000);
    assert!(fx.contains(&Effect::ArmTimer(Some(151_000_000))));
    assert!(sampled(&d.step(Event::TimerFired(151_000_000))));
    assert!(prepared(&d.reply(pool(100 * MIB, 0), 151_000_000), 1));
}

#[test]
fn disconnect_stop_and_boundaries() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    let mut bad = req(99, None, 10 * MIB, 0);
    bad.pool = PoolId(7);
    assert!(rejected(&d.submit(1, bad), 1, 99));
    let mut no_max = pool(100 * MIB, 0);
    (no_max.groups[0].max_bytes, no_max.groups[0].high_bytes) = (None, Some(80 * MIB));
    d.submit(1, req(98, None, 1, 0));
    let is_err = |e: &Effect| {
        matches!(
            e,
            Effect::NotifyClient(ConnId(1), ClientNotice::Error(JobId(98), _))
        )
    };
    assert!(d.reply(no_max, 0).iter().any(is_err));
    d.submit(1, req(97, None, u64::MAX, 5_000));
    let def_m = Outcome::Deferred(WaitBlockReason::Memory);
    let f_big = d.reply(s.clone(), 0);
    assert!(saved(&f_big, 97, def_m) && d.st.queue(PoolId::DEFAULT).expect("q").is_empty());
    d.save_ok(97, SavePhase::Final);
    d.start(1, None, 60 * MIB, 10, &s, u64::MAX - 10);
    d.submit(2, req(2, None, 50 * MIB, 5_000));
    d.reply(s.clone(), u64::MAX);
    d.step(Event::TimerFired(d.timer.expect("timer")));
    let mut low = pool(100 * MIB, 0);
    low.groups[0].high_bytes = Some(40 * MIB);
    assert!(saved(&d.reply(low, u64::MAX), 2, def_m));
    d.save_ok(2, SavePhase::Final);
    d.submit(3, req(3, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), u64::MAX), 3));
    let f_ab = d.step(Event::LaunchFailed {
        id: JobId(3),
        scope: Some(String::from("/pool/j-3.scope")),
    });
    assert!(teardown(&f_ab, 3));
    assert!(saved(&d.torn_down(3), 3, Outcome::LaunchFailed));
    d.save_ok(3, SavePhase::Final);
    d.submit(4, req(4, None, 60 * MIB, 5_000));
    d.reply(s, u64::MAX);
    assert_eq!(d.step(Event::ClientDisconnected(ConnId(1))), vec![]);
    assert_eq!(d.step(Event::ClientDisconnected(ConnId(4))), vec![]);
    let fx = d.step(Event::ServiceStopRequested);
    assert!(no_teardown(&fx, 1) && !has_sig(&fx, JobId(1)));
    assert!(saved(&fx, 4, Outcome::Aborted) && !fx.contains(&Effect::ExitService));
    assert!(
        d.save_ok(4, SavePhase::Final)
            .contains(&Effect::ExitService)
    );
    assert!(matches!(d.phase(1), JobPhase::Running { .. }));
    assert!(rejected(&d.submit(5, req(5, None, 1, 0)), 5, 5));
    d.step(Event::JobExited(JobId(1), ExitOutcome::Lost));
    assert!(matches!(d.phase(1), JobPhase::Uncollected(Some(_))));
    assert_eq!(d.st.total_reserved_bytes(), u128::from(60 * MIB));
}

#[test]
fn pid_filtered_cancel_during_draining_and_exact_cancel_refusals() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    let chk = |d: &mut Driver, id, p, t, b, w| {
        let fx = d.step(ev_cancel(1, JobId(id), p, t, b));
        assert_eq!(rej_msg(&fx, 1), Some(w));
        fx
    };
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 20 * MIB, 11, &s, 2_000);
    d.exited(1);
    chk(&mut d, 1, Some(99), None, 3_000, "identity mismatch");
    let (p10, t10) = (Some(10), Some(100));
    let f2 = chk(&mut d, 1, p10, t10, 3_000, "target process exited");
    let r2 = matches!(d.phase(2), JobPhase::Running { cancel: false, .. });
    assert!(!has_sig(&f2, JobId(1)) && no_teardown(&f2, 2) && r2);
    d.torn_down(1);
    chk(&mut d, 1, None, None, 3_000, "already finished");
    d.save_ok(1, SavePhase::Final);
    d.step(Event::JobExited(JobId(2), ExitOutcome::Lost));
    chk(&mut d, 2, None, None, 3_000, "no live process handle");
    d.submit(3, req(3, None, 20 * MIB, 0));
    chk(&mut d, 3, None, None, 3_000, "not found");
    d.reply(s, 4_000);
    chk(&mut d, 3, Some(1), None, 4_000, "starting");
    let (id, scope) = (JobId(3), None);
    d.step(Event::LaunchFailed { id, scope });
    chk(&mut d, 3, None, None, 4_000, "already finished");
    d.save_ok(3, SavePhase::Final);
    let dl = 5_000 + u64::try_from(100 * NS_PER_MS).expect("ns");
    let sw = "already stopped waiting";
    for (id, want) in [(4, "already cancelled"), (5, "already expired"), (6, sw)] {
        d.q(id, 50 * MIB, 100, pool(100 * MIB, 80 * MIB), 5_000);
        if id == 4 {
            chk(&mut d, id, Some(1), None, 5_000, "no pid yet");
            d.cancel(11, id, 5_000);
        } else if id == 5 {
            chk(&mut d, id, None, None, dl, "expired");
        } else {
            d.step(Event::ServiceStopRequested);
        }
        chk(&mut d, id, None, None, 6_000, want);
        d.save_ok(id, SavePhase::Final);
    }
}

#[derive(Clone, Copy)]
enum WorkerDeathPhase {
    Pending,
    Preparing,
    Persisting,
    Starting,
    Running,
    RunningCancelPending,
    DrainingAfterExit,
    AwaitingExitAfterCancelTeardown,
    UncollectedWithScope,
    UncollectedWithoutScope,
    FinalizingAfterExit,
    FinalizingQueuedCancel,
}

impl WorkerDeathPhase {
    const ALL: [Self; 12] = [
        Self::Pending,
        Self::Preparing,
        Self::Persisting,
        Self::Starting,
        Self::Running,
        Self::RunningCancelPending,
        Self::DrainingAfterExit,
        Self::AwaitingExitAfterCancelTeardown,
        Self::UncollectedWithScope,
        Self::UncollectedWithoutScope,
        Self::FinalizingAfterExit,
        Self::FinalizingQueuedCancel,
    ];
}

#[test]
fn worker_died_ends_every_phase_without_leaks_or_false_outcomes() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    let die = |d: &mut Driver, id| d.step(Event::WorkerDied(JobId(id)));
    d.start(2, None, 50 * MIB, 10, &s, 1_000);
    d.q(3, 80 * MIB, 5_000, s.clone(), 2_000);
    d.q(4, 20 * MIB, 0, s.clone(), 3_000);
    d.q(5, 20 * MIB, 5_000, s.clone(), 4_000);
    let fq = die(&mut d, 3);
    assert!(no_out(&fq, 3) && sampled(&fq) && prepared(&d.reply(s.clone(), 5_000), 5));
    let mut d = Driver::default();
    for (index, phase_case) in WorkerDeathPhase::ALL.into_iter().enumerate() {
        let id = u128::try_from(index + 10).expect("id");
        let (job_id, conn_id) = (JobId(id), u64::try_from(id).expect("conn"));
        let expected_detached_sigterm = match phase_case {
            WorkerDeathPhase::Pending => {
                d.submit(conn_id, req(id, None, 40 * MIB, 0));
                None
            }
            WorkerDeathPhase::Preparing => {
                d.submit(conn_id, req(id, None, 40 * MIB, 0));
                d.reply(s.clone(), 1_000);
                None
            }
            WorkerDeathPhase::Persisting => {
                d.submit(conn_id, req(id, None, 40 * MIB, 0));
                d.reply(s.clone(), 1_000);
                d.step(ev_prep(job_id, 20));
                Some(true)
            }
            WorkerDeathPhase::Starting => {
                d.submit(conn_id, req(id, None, 40 * MIB, 0));
                d.reply(s.clone(), 1_000);
                d.step(ev_prep(job_id, 20));
                d.save_ok(id, SavePhase::Uncollected);
                Some(true)
            }
            WorkerDeathPhase::Running => {
                d.start(id, None, 40 * MIB, 20, &s, 1_000);
                Some(true)
            }
            WorkerDeathPhase::RunningCancelPending => {
                d.start(id, None, 40 * MIB, 20, &s, 1_000);
                d.cancel(1, id, 2_000);
                Some(false)
            }
            WorkerDeathPhase::DrainingAfterExit => {
                d.start(id, None, 40 * MIB, 20, &s, 1_000);
                d.exited(id);
                Some(false)
            }
            WorkerDeathPhase::AwaitingExitAfterCancelTeardown => {
                d.start(id, None, 40 * MIB, 20, &s, 1_000);
                d.cancel(1, id, 2_000);
                d.torn_down(id);
                None
            }
            WorkerDeathPhase::UncollectedWithScope => {
                d.start(id, None, 40 * MIB, 20, &s, 1_000);
                d.step(Event::JobExited(job_id, ExitOutcome::Lost));
                Some(true)
            }
            WorkerDeathPhase::UncollectedWithoutScope => {
                d.start(id, None, 40 * MIB, 20, &s, 1_000);
                d.cancel(1, id, 2_000);
                d.torn_down(id);
                d.step(Event::JobExited(job_id, ExitOutcome::Lost));
                None
            }
            WorkerDeathPhase::FinalizingAfterExit => {
                d.start(id, None, 40 * MIB, 20, &s, 1_000);
                d.exited(id);
                d.torn_down(id);
                None
            }
            WorkerDeathPhase::FinalizingQueuedCancel => {
                d.q(id, 50 * MIB, 5_000, pool(100 * MIB, 80 * MIB), 1_000);
                d.cancel(77, id, 2_000);
                None
            }
        };
        let fx = die(&mut d, id);
        let cancel_rejected_ok = !matches!(phase_case, WorkerDeathPhase::FinalizingQueuedCancel)
            || rej_msg(&fx, 77) == Some("worker died");
        assert!(no_out(&fx, id) && cancel_rejected_ok);
        if let Some(sigterm) = expected_detached_sigterm {
            let held = d.st.total_reserved_bytes() == u128::from(40 * MIB);
            assert!(detached(&fx, id, sigterm) && held && no_out(&d.torn_down(id), id));
        }
        assert!(d.st.jobs().is_empty() && d.st.total_reserved_bytes() == 0);
    }
}

#[test]
fn migrated_service_cgroup_aborts_queued_wait_instead_of_promoting() {
    let mut d = Driver::default();
    let (mut tight, mut wider) = (pool(128 * MIB, 88 * MIB), pool(512 * MIB, 32 * MIB));
    (tight.cgroup, wider.cgroup) = (String::from("/slice/tight"), String::from("/slice/wider"));
    d.q(1, 80 * MIB, 5_000, tight, 1_000);
    assert!(matches!(d.phase(1), JobPhase::Queued(q) if q.cgroup == "/slice/tight"));
    d.step(Event::TimerFired(d.timer.expect("timer")));
    let fx = d.reply(wider, 2_000);
    let q0 = d.st.queue(PoolId::DEFAULT).expect("q").is_empty();
    assert!(!prepared(&fx, 1) && saved(&fx, 1, Outcome::Aborted) && q0);
    let n = ClientNotice::Finished(JobId(1), Outcome::Aborted);
    let fx2 = d.save_ok(1, SavePhase::Final);
    assert!(fx2.contains(&Effect::NotifyClient(ConnId(1), n)));
    assert!(d.st.jobs().is_empty() && d.st.total_reserved_bytes() == 0);
}

#[test]
fn tightened_memory_high_defers_impossible_waiter_and_unblocks_smaller_waiter() {
    let mut d = Driver::default();
    let (s128, s64) = (high_sample(128, true), high_sample(64, true));
    let (mem, que) = (WaitBlockReason::Memory, WaitBlockReason::Queue);
    d.start(1, None, 50 * MIB, 10, &s128, 1_000);
    let q2 = d.q(2, 80 * MIB, 60_000, s128.clone(), 2_000);
    assert!(queued_as(&q2, 2, mem));
    d.start(3, None, 20 * MIB, 11, &s128, 3_000);
    d.exited(3);
    d.torn_down(3);
    d.save_ok(3, SavePhase::Final);
    assert!(queued_as(&d.q(4, 40 * MIB, 60_000, s128, 4_000), 4, que));
    d.exited(1);
    d.torn_down(1);
    d.save_ok(1, SavePhase::Final);
    let fx = d.reply(s64, 5_000);
    let q0 = d.st.queue(PoolId::DEFAULT).expect("q").is_empty();
    assert!(!prepared(&fx, 2) && saved(&fx, 2, Outcome::Deferred(mem)) && prepared(&fx, 4));
    assert!(d.st.jobs()[&JobId(2)].wait_reason == Some(mem) && q0);
}

#[test]
fn tightened_memory_high_preserves_busy_wait_reason_on_early_deferral() {
    let mut d = Driver::default();
    let (busy, mem) = (WaitBlockReason::Busy, WaitBlockReason::Memory);
    let q1 = d.q(1, 80 * MIB, 60_000, high_sample(128, false), 1_000);
    assert!(queued_as(&q1, 1, busy));
    d.step(Event::TimerFired(d.timer.expect("timer")));
    let fx = d.reply(high_sample(64, false), 2_000);
    let wr = d.st.jobs()[&JobId(1)].wait_reason;
    assert!(!prepared(&fx, 1) && saved(&fx, 1, Outcome::Deferred(mem)) && wr == Some(busy));
    assert!(d.st.queue(PoolId::DEFAULT).expect("q").is_empty());
}

#[test]
fn parent_cancel_of_starting_child_emits_watch_pidfd_before_teardown() {
    let (mut d, s) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.submit(2, req(2, Some(1), 40 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 2_000), 2));
    d.step(ev_prep(JobId(2), 11));
    assert!(
        d.save_ok(2, SavePhase::Uncollected)
            .contains(&Effect::ReleaseGo(JobId(2)))
    );
    assert!(matches!(
        d.phase(2),
        JobPhase::Starting { cancel: false, .. }
    ));
    d.cancel(1, 1, 4_000);
    assert!(matches!(
        d.phase(2),
        JobPhase::Starting { cancel: true, .. }
    ));
    let fx = d.step(Event::LaunchStarted(JobId(2)));
    let watch_pos = fx
        .iter()
        .position(|e| matches!(e, Effect::WatchPidfd(JobId(2))))
        .expect("WatchPidfd");
    let teardown_pos = fx
        .iter()
        .position(|e| matches!(e, Effect::TeardownScope { id: JobId(2), .. }))
        .expect("TeardownScope");
    assert!(
        watch_pos < teardown_pos,
        "WatchPidfd must precede TeardownScope: {fx:#?}"
    );
}

#[derive(Clone, Copy)]
enum ParentRaceBeforeSignalReply {
    Exits,
    FinishesTeardown,
    WorkerDies,
}

#[test]
fn accepted_cancel_stays_accepted_and_stops_children_if_parent_ends_before_signal_reply() {
    let sigterm_rounds = |fx: &[Effect], id: u128| {
        fx.iter()
            .filter(|e| match e {
                Effect::SignalScope(_, j, _) => j.0 == id,
                Effect::TeardownScope { id: j, sigterm, .. } => j.0 == id && *sigterm,
                _ => false,
            })
            .count()
    };

    for filtered in [false, true] {
        for race in [
            ParentRaceBeforeSignalReply::Exits,
            ParentRaceBeforeSignalReply::FinishesTeardown,
            ParentRaceBeforeSignalReply::WorkerDies,
        ] {
            let (mut d, s) = (Driver::default(), pool(200 * MIB, 0));
            d.start(1, None, 40 * MIB, 10, &s, 1_000);
            d.start(2, Some(1), 40 * MIB, 11, &s, 2_000);
            d.submit(3, req(3, Some(1), 150 * MIB, 5_000));
            d.reply(pool(200 * MIB, 120 * MIB), 3_000);
            assert!(matches!(d.phase(3), JobPhase::Queued(_)));

            // A refused filtered cancel changes nothing: no mark, signal, or teardown.
            let bad = d.step(ev_cancel(99, JobId(1), Some(999), Some(100), 3_500));
            assert_eq!(rej_msg(&bad, 99), Some("identity mismatch"));
            assert!(!has_sig(&bad, JobId(1)) && no_teardown(&bad, 1) && no_teardown(&bad, 2));
            assert!(!saved(&bad, 3, Outcome::Cancelled));
            assert!(matches!(
                d.phase(1),
                JobPhase::Running { cancel: false, .. }
            ));

            let (pid, ticks) = if filtered {
                (Some(10), Some(100))
            } else {
                (None, None)
            };
            let mut parent_sigterms = 0usize;
            let mut child_sigterms = 0usize;

            let cfx = d.step(ev_cancel(1, JobId(1), pid, ticks, 4_000));
            parent_sigterms += sigterm_rounds(&cfx, 1);
            child_sigterms += sigterm_rounds(&cfx, 2);
            assert!(has_sig(&cfx, JobId(1)) && teardown(&cfx, 1) && teardown(&cfx, 2));
            assert!(saved(&cfx, 3, Outcome::Cancelled));

            // A newly submitted child right after the accepted cancel is refused.
            let sub4 = d.submit(4, req(4, Some(1), 20 * MIB, 0));
            assert!(rejected(&sub4, 4, 4) && !d.st.jobs().contains_key(&JobId(4)));

            // Parent ends before CancelSignaled arrives.
            match race {
                ParentRaceBeforeSignalReply::Exits => {
                    let fx = d.exited(1);
                    parent_sigterms += sigterm_rounds(&fx, 1);
                }
                ParentRaceBeforeSignalReply::FinishesTeardown => {
                    let fx1 = d.exited(1);
                    let fx2 = d.torn_down(1);
                    let fx3 = d.save_ok(1, SavePhase::Final);
                    parent_sigterms +=
                        sigterm_rounds(&fx1, 1) + sigterm_rounds(&fx2, 1) + sigterm_rounds(&fx3, 1);
                    assert!(!d.st.jobs().contains_key(&JobId(1)));
                }
                ParentRaceBeforeSignalReply::WorkerDies => {
                    let fx = d.step(Event::WorkerDied(JobId(1)));
                    assert!(detached(&fx, 1, false));
                    parent_sigterms += sigterm_rounds(&fx, 1);
                }
            }

            // Another newly submitted child is still refused.
            let sub5 = d.submit(5, req(5, Some(1), 20 * MIB, 0));
            assert!(rejected(&sub5, 5, 5) && !d.st.jobs().contains_key(&JobId(5)));

            // Accepted cancel stays accepted even though the parent already ended.
            assert!(d.sig_ok(1, 1));

            // Finish draining remaining work and verify one SIGTERM round per scope.
            let fx_c2_exit = d.exited(2);
            child_sigterms += sigterm_rounds(&fx_c2_exit, 2);
            d.torn_down(2);
            d.save_ok(2, SavePhase::Final);
            d.save_ok(3, SavePhase::Final);
            match race {
                ParentRaceBeforeSignalReply::Exits => {
                    d.torn_down(1);
                    d.save_ok(1, SavePhase::Final);
                }
                ParentRaceBeforeSignalReply::FinishesTeardown => {}
                ParentRaceBeforeSignalReply::WorkerDies => {
                    d.torn_down(1);
                }
            }
            assert_eq!(
                parent_sigterms, 1,
                "parent scope must get one SIGTERM round"
            );
            assert_eq!(child_sigterms, 1, "child scope must get one SIGTERM round");
            assert!(d.st.jobs().is_empty() && d.st.total_reserved_bytes() == 0);
        }
    }
}

#[test]
fn parent_cancel_before_go_ends_child_as_launch_failed_not_cancelled() {
    let (mut d, s) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    // Child 2 is in Persisting with no wait record.
    d.submit(2, req(2, Some(1), 40 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 2_000), 2));
    d.step(ev_prep(JobId(2), 11));
    // Child 3 is Queued and must still end as Cancelled.
    d.submit(3, req(3, Some(1), 150 * MIB, 5_000));
    d.reply(pool(200 * MIB, 120 * MIB), 3_000);
    assert!(matches!(d.phase(3), JobPhase::Queued(_)));

    let cancel_fx = d.cancel(1, 1, 4_000);
    assert!(saved(&cancel_fx, 3, Outcome::Cancelled));
    d.save_ok(2, SavePhase::Uncollected);
    let final_fx = d.torn_down(2);
    assert!(saved(&final_fx, 2, Outcome::LaunchFailed));
    assert!(!saved(&final_fx, 2, Outcome::Cancelled));
}

fn is_adopted(phase: &JobPhase) -> bool {
    matches!(phase, JobPhase::Adopted { .. })
}

#[test]
fn adopted_jobs_rules() {
    let adopt = |driver: &mut Driver, id, mib| {
        let requested_bytes = NonZeroU64::new(mib * MIB).unwrap();
        driver.step(Event::JobAdopted {
            id: JobId(id),
            requested_bytes,
            scope: format!("/pool/cede-{id}.scope"),
        })
    };
    let mut driver = Driver::default();
    let base = pool(100 * MIB, 0);
    let adopted_fx = adopt(&mut driver, 1, 80);
    assert!(no_out(&adopted_fx, 1));
    assert_eq!(driver.st.total_reserved_bytes(), u128::from(80 * MIB));

    let mut used_sample = pool(100 * MIB, 20 * MIB);
    used_sample.scope_usage.insert(JobId(1), 60 * MIB);
    let defer_fx = driver.q(2, 20 * MIB, 0, used_sample, 1_000);
    assert_eq!(driver.st.total_used_bytes(), 0);
    assert!(!prepared(&defer_fx, 2));
    assert!(saved(
        &defer_fx,
        2,
        Outcome::Deferred(WaitBlockReason::Memory)
    ));

    driver.start(3, Some(1), 50 * MIB, 30, &base, 2_000);
    let pid_cancel = driver.step(ev_cancel(10, JobId(1), Some(30), None, 3_000));
    assert_eq!(rej_msg(&pid_cancel, 10), Some("no verified pid"));
    assert!(!has_sig(&pid_cancel, JobId(1)));
    let ticks_cancel = driver.step(ev_cancel(10, JobId(1), None, Some(300), 3_000));
    assert_eq!(rej_msg(&ticks_cancel, 10), Some("no verified pid"));
    assert!(no_teardown(&ticks_cancel, 1));

    let cancel_fx = driver.cancel(11, 1, 3_000);
    assert!(has_sig(&cancel_fx, JobId(1)));
    assert!(detached(&cancel_fx, 1, false));
    assert!(teardown(&cancel_fx, 3));
    let (bp, bt) = (
        driver.cf(13, 1, Some(30), None),
        driver.cf(14, 1, None, Some(300)),
    );
    assert!(rej_ok(&bp, 13, 1, "no verified pid") && rej_ok(&bt, 14, 1, "no verified pid"));
    let r15 = driver.cancel(15, 1, 3_200);
    assert!(repeat_ok(&r15, 15, 1) && sig_n(&r15, 3) == 0);
    assert!(driver.sig_ok(11, 1) && repeat_ok(&driver.cancel(12, 1, 3_500), 12, 1));
    assert!(repeat_ok(&driver.cancel(16, 3, 3_600), 16, 3));
    assert!(no_out(&driver.torn_down(1), 1));
    assert_eq!(driver.st.total_reserved_bytes(), u128::from(50 * MIB));

    let (mut driver, busy) = (driver_with(4, MAX_WAITING), WaitBlockReason::Busy);
    for id in 10..15 {
        adopt(&mut driver, id, 10);
    }
    assert_eq!(driver.st.running_count(), 5);
    driver.def(20, 10, 0, &base, 3_700, busy);
    driver.wait_as(21, 10, 5_000, &base, 3_800, busy);
    driver.start(22, Some(12), 10 * MIB, 22, &base, 3_850);
    driver.finish(22);
    driver.torn_down(10);
    assert!(!prepared(&driver.reply(base.clone(), 3_900), 21));
    driver.torn_down(11);
    assert!(prepared(&driver.reply(base.clone(), 4_000), 21));
    assert!(no_teardown(&driver.step(Event::ServiceStopRequested), 12));

    // Adopted main exit starts one detached SIGTERM teardown through the owner,
    // rejects new child work, prevents a second SIGTERM round on later cancel,
    // and is a no-op if the job was already cancelled.
    let mut d = Driver::default();
    adopt(&mut d, 100, 40);
    let main_exit_fx = d.step(Event::AdoptedMainExited(JobId(100)));
    assert!(detached(&main_exit_fx, 100, true));
    assert!(!has_sig(&main_exit_fx, JobId(100)));
    assert!(no_out(&main_exit_fx, 100));
    // Repeat AdoptedMainExited is a no-op.
    assert_eq!(d.step(Event::AdoptedMainExited(JobId(100))), Vec::new());
    // Explicit cancel during cleanup does not send a second SIGTERM round.
    let mid_cancel = d.cancel(50, 100, 5_000);
    assert!(repeat_ok(&mid_cancel, 50, 100));
    assert!(!has_sig(&mid_cancel, JobId(100)));
    assert!(no_teardown(&mid_cancel, 100));
    // New child work submitted from the stopping adopted scope is refused.
    let child_sub = d.step(Event::RunSubmitted(
        ConnId(101),
        req(101, Some(100), 8 * MIB, 0),
    ));
    assert!(child_sub.iter().any(|e| matches!(
        e,
        Effect::NotifyClient(ConnId(101), ClientNotice::Rejected(JobId(101), _))
    )));
    // Scope teardown releases reservation without writing a cancelled receipt.
    let td_fx = d.torn_down(100);
    assert!(no_out(&td_fx, 100));
    assert_eq!(d.st.total_reserved_bytes(), 0);

    // AdoptedMainExited after explicit cancel sends no extra teardown.
    adopt(&mut d, 200, 40);
    let c200 = d.cancel(60, 200, 6_000);
    assert!(has_sig(&c200, JobId(200)) && detached(&c200, 200, false));
    assert_eq!(d.step(Event::AdoptedMainExited(JobId(200))), Vec::new());
}

fn driver_with_nested(max_running: usize, max_nested_extra: usize, max_waiting: usize) -> Driver {
    let mut cfg = SchedulerConfig::default();
    (cfg.max_running, cfg.max_nested_extra, cfg.max_waiting) =
        (max_running, max_nested_extra, max_waiting);
    Driver {
        st: SchedulerState::new(cfg),
        ..Driver::default()
    }
}
fn driver_with(max_running: usize, max_waiting: usize) -> Driver {
    driver_with_nested(max_running, MAX_NESTED_EXTRA, max_waiting)
}
fn qlen(d: &Driver) -> usize {
    d.st.queue(PoolId::DEFAULT).expect("q").len()
}
fn queue_full(fx: &[Effect], id: u128) -> bool {
    let n = ClientNotice::Rejected(JobId(id), "queue full");
    fx.contains(&Effect::NotifyClient(
        ConnId(u64::try_from(id).expect("c")),
        n,
    ))
}

#[test]
fn running_and_waiting_bounds_are_separate_and_memory_decides_first() {
    let def = SchedulerConfig::default();
    assert_eq!(
        (
            def.max_running,
            def.max_waiting,
            DEFAULT_MAX_RUNNING,
            MAX_WAITING
        ),
        (16, 64, 16, 64)
    );
    let (mut d, s, mem, busy) = (
        driver_with(2, 3),
        pool(100 * MIB, 0),
        WaitBlockReason::Memory,
        WaitBlockReason::Busy,
    );
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 40 * MIB, 11, &s, 2_000);
    d.def(3, 50, 0, &s, 2_500, mem);
    d.def(4, 120, 5_000, &s, 2_600, mem);
    d.wait_as(5, 50, 5_000, &s, 2_700, mem);
    d.wait_as(6, 10, 5_000, &s, 2_800, busy);
    d.wait_as(7, 10, 5_000, &s, 2_900, busy);
    assert_eq!((d.st.running_count(), qlen(&d)), (2, 3));
    assert!(queue_full(&d.q(8, 10 * MIB, 5_000, s.clone(), 3_000), 8));
    d.def(9, 10, 0, &s, 3_100, busy);
    d.finish(1);
    assert!(prepared(&d.reply(s, 3_200), 5) && qlen(&d) == 2);
}

#[test]
fn nested_child_runs_when_running_and_waiting_are_full() {
    let (mut d, s, busy) = (driver_with(1, 2), pool(200 * MIB, 0), WaitBlockReason::Busy);
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.wait_as(2, 10, 5_000, &s, 2_000, busy);
    d.wait_as(3, 10, 5_000, &s, 2_100, busy);
    d.start(4, Some(1), 20 * MIB, 14, &s, 2_200);
    d.submit(5, req(5, Some(1), 60 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 2_400), 5) && d.st.running_count() == 3);
    d.def(6, 10, 0, &s, 2_500, busy);
    let (id, scope) = (JobId(5), None);
    d.step(Event::LaunchFailed { id, scope });
    d.save_ok(5, SavePhase::Final);
    d.finish(4);
    d.finish(1);
    assert!(prepared(&d.reply(s, 3_000), 2));
}

#[test]
fn nested_child_does_not_deadlock_behind_running_place_waiter() {
    let (mut d, s) = (driver_with(1, MAX_WAITING), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.wait_as(2, 10, 10_000, &s, 2_000, WaitBlockReason::Busy);

    // Two sequential excess-memory children (!zd) with --wait must both run
    // without consuming the running-place waiter's bypass allowance.
    for cid in [3u128, 4u128] {
        d.submit(
            u64::try_from(cid).expect("c"),
            req(cid, Some(1), 60 * MIB, 10_000),
        );
        assert!(prepared(
            &d.reply(s.clone(), 2_100 + u64::try_from(cid).expect("t")),
            cid
        ));
        d.step(ev_prep(JobId(cid), u32::try_from(cid + 10).expect("p")));
        d.save_ok(cid, SavePhase::Uncollected);
        d.step(Event::LaunchStarted(JobId(cid)));
        d.finish(cid);
        d.reply(s.clone(), 2_300 + u64::try_from(cid).expect("t"));
        assert!(matches!(d.phase(2), JobPhase::Queued(q) if q.bypasses == 0));
    }
    d.finish(1);
    assert!(prepared(&d.reply(s.clone(), 3_000), 2));

    // The same holds when an unrelated job has the other place. A waiter short
    // of memory holds the child back until all it lacks is a running place.
    let (mut d, tight) = (driver_with(2, MAX_WAITING), pool(130 * MIB, 0));
    d.start(10, None, 40 * MIB, 10, &tight, 1_000);
    d.start(11, None, 40 * MIB, 11, &tight, 1_100);
    d.wait_as(12, 60, 10_000, &tight, 2_000, WaitBlockReason::Memory);
    d.start(13, Some(10), 50 * MIB, 13, &tight, 2_100);
    assert!(matches!(d.phase(12), JobPhase::Queued(q) if q.bypasses == 1));
    d.finish(13);
    d.reply(tight.clone(), 2_200);
    assert!(queued_as(
        &d.sub(14, 10, 50, &tight, 2_300),
        14,
        WaitBlockReason::Queue
    ));
    d.step(Event::TimerFired(d.timer.expect("timer")));
    assert!(prepared(&d.reply(s.clone(), 2_400), 14));
    assert!(matches!(d.phase(12), JobPhase::Queued(q) if q.bypasses == 1));
    d.run_prepared(14, 14, &s, 2_450);
    for id in [14, 11] {
        d.finish(id);
    }
    assert!(prepared(&d.reply(s, 2_500), 12));
}

#[test]
fn nested_children_cap_at_32_past_max_running_with_64_waiting() {
    assert_eq!(
        (
            SchedulerConfig::default().max_nested_extra,
            MAX_NESTED_EXTRA
        ),
        (32, 32)
    );
    let (mut d, s, busy) = (
        driver_with(1, MAX_WAITING),
        pool(200 * MIB, 0),
        WaitBlockReason::Busy,
    );
    d.start(1, None, MIB, 10, &s, 1_000);
    for wid in 2..=65u128 {
        d.wait_as(
            wid,
            1,
            10_000,
            &s,
            2_000 + u64::try_from(wid).expect("t"),
            busy,
        );
    }
    for cid in 101..=132u128 {
        d.start(
            cid,
            Some(1),
            MIB,
            u32::try_from(cid).expect("p"),
            &s,
            3_000 + u64::try_from(cid).expect("t"),
        );
    }
    assert_eq!((d.st.running_count(), qlen(&d)), (33, MAX_WAITING));
    assert!(matches!(d.phase(2), JobPhase::Queued(q) if q.bypasses == 0));

    // Child 33 defers as busy without --wait, and refuses with queue full when 64 wait.
    d.submit(133, req(133, Some(1), MIB, 0));
    assert!(saved(
        &d.reply(s.clone(), 4_000),
        133,
        Outcome::Deferred(busy)
    ));
    d.save_ok(133, SavePhase::Final);
    d.submit(134, req(134, Some(1), MIB, 5_000));
    assert!(queue_full(&d.reply(s.clone(), 4_100), 134));

    // Free one waiting slot: child 35 queues as busy, then promotes once one nested child ends.
    d.cancel(1, 2, 4_200);
    d.save_ok(2, SavePhase::Final);
    d.submit(135, req(135, Some(1), MIB, 5_000));
    assert!(queued_as(&d.reply(s.clone(), 4_300), 135, busy));
    assert_eq!(qlen(&d), MAX_WAITING);
    d.finish(101);
    assert!(prepared(&d.reply(s, 4_400), 135));
    assert!(matches!(d.phase(3), JobPhase::Queued(q) if q.bypasses == 0));
}

#[test]
fn full_queue_fairness_with_64_waiting() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 50 * MIB, 10, &s, 1_000);
    for id in 2..=65u128 {
        d.wait_as(
            id,
            80,
            10_000,
            &s,
            2_000 + u64::try_from(id).expect("t"),
            WaitBlockReason::Memory,
        );
    }
    let fx66 = d.q(66, 80 * MIB, 10_000, s.clone(), 3_000);
    assert!(qlen(&d) == MAX_WAITING && queue_full(&fx66, 66));
    d.submit(67, req(67, None, 10 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 3_100), 67));
    d.def(68, 10, 0, &s, 3_200, WaitBlockReason::Queue);
    d.submit(69, req(69, Some(1), 20 * MIB, 0));
    assert!(prepared(&d.reply(s, 3_300), 69));
}

#[test]
fn repeat_cancel_running_reports_cancel_pending_without_second_signal() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    let f1 = d.cf(1, 1, Some(10), Some(100));
    assert!(sig_n(&f1, 1) == 1 && teardown(&f1, 1));
    let (f2, f3) = (d.cf(2, 1, Some(99), None), d.cf(3, 1, Some(10), Some(101)));
    assert!(rej_ok(&f2, 2, 1, "identity mismatch") && rej_ok(&f3, 3, 1, "identity mismatch"));
    assert!(repeat_ok(&d.cf(4, 1, Some(10), Some(100)), 4, 1));
    assert!(d.sig_ok(1, 1) && repeat_ok(&d.cancel(5, 1, 2_400), 5, 1));
}

#[test]
fn cancel_draining_job_never_adds_second_sigterm_round() {
    let (mut d, s) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 40 * MIB, 11, &s, 2_000);
    let ex = d.exited(1);
    assert_eq!((sig_n(&ex, 1), sig_n(&ex, 2)), (1, 0));
    let bad = d.cf(1, 1, Some(10), Some(100));
    assert!(rej_ok(&bad, 1, 1, "target process exited") && sig_n(&bad, 2) == 0);
    let (c1, c2) = (d.cancel(2, 1, 3_000), d.cancel(3, 1, 3_500));
    assert!(repeat_ok(&c1, 2, 1) && sig_n(&c1, 2) == 1 && teardown(&c1, 2));
    assert!(repeat_ok(&c2, 3, 1) && sig_n(&c2, 2) == 0 && no_teardown(&c2, 2));
    d.start(3, None, 40 * MIB, 12, &s, 4_000);
    assert!(sig_n(&d.cancel(4, 3, 4_500), 3) == 1 && d.sig_ok(4, 3));
    assert!(sig_n(&d.exited(3), 3) == 0 && repeat_ok(&d.cancel(5, 3, 5_000), 5, 3));
}

#[test]
fn nested_cancel_gives_each_job_at_most_one_sigterm_round() {
    let (mut d, s) = (Driver::default(), pool(300 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 40 * MIB, 11, &s, 2_000);
    d.start(3, Some(2), 40 * MIB, 12, &s, 3_000);
    let (c1, c2) = (d.cancel(1, 1, 4_000), d.cancel(2, 1, 4_100));
    assert_eq!((sig_n(&c1, 1), sig_n(&c1, 2), sig_n(&c1, 3)), (1, 1, 1));
    assert!(d.sig_ok(1, 1) && repeat_ok(&c2, 2, 1) && sig_n(&c2, 2) + sig_n(&c2, 3) == 0);
    let (bad, c3) = (d.cf(3, 2, Some(99), None), d.cf(4, 2, Some(11), Some(110)));
    assert!(rej_ok(&bad, 3, 2, "identity mismatch") && repeat_ok(&c3, 4, 2) && sig_n(&c3, 3) == 0);
    assert!(repeat_ok(&d.cancel(5, 3, 4_400), 5, 3));

    // Child cancelled first, then parent; Starting child marked before LaunchStarted.
    let (mut d, s) = (Driver::default(), pool(300 * MIB, 0));
    d.start(4, None, 40 * MIB, 14, &s, 1_000);
    d.start(5, Some(4), 40 * MIB, 15, &s, 2_000);
    d.submit(6, req(6, Some(4), 40 * MIB, 0));
    d.reply(s.clone(), 2_500);
    d.step(ev_prep(JobId(6), 16));
    d.save_ok(6, SavePhase::Uncollected);
    assert_eq!(sig_n(&d.cancel(6, 5, 3_100), 5), 1);
    let p_fx = d.cancel(7, 4, 3_200);
    assert!(
        sig_n(&p_fx, 4) == 1 && sig_n(&p_fx, 5) + sig_n(&p_fx, 6) == 0 && no_teardown(&p_fx, 5)
    );
    assert_eq!(sig_n(&d.step(Event::LaunchStarted(JobId(6))), 6), 1);
    assert!(repeat_ok(&d.cancel(8, 6, 3_300), 8, 6));
    d.step(Event::JobExited(JobId(6), ExitOutcome::Lost));
    assert!(detached(&d.step(Event::WorkerDied(JobId(6))), 6, false));
}

#[test]
fn holds_hysteresis_child_and_paced_release() {
    let sec = 1_000_000_000u64;
    let (mut d, ok) = (Driver::default(), pool(200 * MIB, 0));
    // Running parent carries on when a hold starts; its zero-delta child is held too.
    d.start(1, None, 40 * MIB, 10, &ok, sec);
    let mut mem_hi = ok.clone();
    mem_hi.host.mem_pressure_bps = Some(2_500);
    let fx = d.step(Event::HostReadingsUpdated {
        readings: mem_hi.host,
        observed_ns: 2 * sec,
    });
    assert!(no_teardown(&fx, 1) && !has_sig(&fx, JobId(1)));
    let st_fx = d.step(Event::ControlQuery(
        ReplyId(1),
        QueryKind::Status {
            include_queued: true,
        },
    ));
    assert!(st_fx.iter().any(|e| matches!(
        e,
        Effect::ReplyControl(ReplyId(1), ControlSnapshot::Status { holds, .. }) if holds.len() == 1
    )));

    mem_hi.host_observed_ns = 3 * sec;
    d.submit(2, req(2, Some(1), 20 * MIB, 0));
    let fx = d.reply(mem_hi.clone(), 3 * sec);
    assert!(saved(
        &fx,
        2,
        Outcome::Deferred(WaitBlockReason::Hold(ActiveHold::MemoryPressure(2_500)))
    ));
    d.save_ok(2, SavePhase::Final);

    // Waiting jobs queue under hold, stay queued inside hysteresis, then release 2s apart.
    d.submit(3, req(3, None, 20 * MIB, 60_000));
    d.submit(4, req(4, None, 20 * MIB, 60_000));
    let fx = d.reply(mem_hi, 4 * sec);
    assert!(!prepared(&fx, 3) && !prepared(&fx, 4));
    let mut mid = ok.clone();
    mid.host.mem_pressure_bps = Some(1_500);
    mid.host_observed_ns = 5 * sec;
    d.step(Event::TimerFired(5 * sec));
    let fx = d.reply(mid, 5 * sec);
    assert!(!prepared(&fx, 3) && !prepared(&fx, 4));

    // Hold clears at 10s: job 3 promotes; job 4 stays held for 2s even after LaunchStarted(3).
    let mut clear = ok.clone();
    clear.host_observed_ns = 10 * sec;
    d.step(Event::TimerFired(10 * sec));
    let fx = d.reply(clear.clone(), 10 * sec);
    assert!(prepared(&fx, 3) && !prepared(&fx, 4));
    assert!(d.timer.is_some_and(|at| at <= 12 * sec));
    d.step(ev_prep(JobId(3), 13));
    d.save_ok(3, SavePhase::Uncollected);
    d.step(Event::LaunchStarted(JobId(3)));

    // At 11s (< 12s): arrivals get Pacing (true reason), and job 4 still waits.
    clear.host_observed_ns = 11 * sec;
    d.submit(5, req(5, None, 20 * MIB, 0));
    let fx = d.reply(clear.clone(), 11 * sec);
    assert!(!prepared(&fx, 4));
    assert!(saved(
        &fx,
        5,
        Outcome::Deferred(WaitBlockReason::Hold(ActiveHold::Pacing))
    ));
    d.save_ok(5, SavePhase::Final);

    // At 12s: if disk pressure spikes above 60%, job 4 stays held and job 6 queues behind it.
    let mut io_hi = ok.clone();
    io_hi.host.io_pressure_bps = Some(6_500);
    io_hi.host_observed_ns = 12 * sec;
    d.submit(6, req(6, None, 20 * MIB, 60_000));
    d.step(Event::TimerFired(12 * sec));
    let fx = d.reply(io_hi, 12 * sec);
    assert!(!prepared(&fx, 4) && !prepared(&fx, 6));

    // Unreadable PSI clears the hold; job 4 promotes at 13s and job 6 at 15s even without LaunchStarted(4).
    let mut unread = ok.clone();
    unread.host.io_pressure_bps = None;
    unread.host_observed_ns = 13 * sec;
    d.step(Event::TimerFired(13 * sec));
    let fx = d.reply(unread.clone(), 13 * sec);
    assert!(prepared(&fx, 4) && !prepared(&fx, 6));
    unread.host_observed_ns = 15 * sec;
    d.step(Event::TimerFired(15 * sec));
    let fx = d.reply(unread, 15 * sec);
    assert!(prepared(&fx, 6));
}

#[test]
fn waiting_jobs_share_busy_processors_two_at_a_time() {
    let sec = 1_000_000_000u64;
    let held = WaitBlockReason::Hold(ActiveHold::Processors);
    // Ten processors. `idle` of them had nothing to do since the time before.
    let mut times = CpuTimes::default();
    let mut at = |d: &mut Driver, t: u64, idle: u64| {
        times.idle += idle;
        times.total += 10;
        let mut s = pool(200 * MIB, 0);
        s.cpu = Some(times);
        d.step(Event::TimerFired(t * sec));
        d.reply(s, t * sec)
    };
    let mut d = Driver::default();

    // Two jobs always start. The next ones wait, however little is known yet.
    for id in 1..=5 {
        d.submit(id, req(id.into(), None, 10 * MIB, 600_000));
    }
    let fx = at(&mut d, 1, 0);
    assert!(prepared(&fx, 1) && prepared(&fx, 2));
    assert!(queued_as(&fx, 3, held) && queued_as(&fx, 4, held));

    // A job that cannot wait is not refused, and neither is a child held.
    d.submit(6, req(6, None, 10 * MIB, 0));
    d.submit(7, req(7, Some(1), 10 * MIB, 600_000));
    let fx = at(&mut d, 2, 0);
    assert!(prepared(&fx, 6) && prepared(&fx, 7));

    // Busy processors hold the queue. Half idle for 3 s lets one more job start.
    for t in 3..=8 {
        let fx = at(&mut d, t, 4);
        assert!(!prepared(&fx, 3), "started at {t} s");
    }
    let started: Vec<u64> = (9..=16)
        .filter(|&t| {
            let fx = at(&mut d, t, 5);
            prepared(&fx, 3) || prepared(&fx, 4)
        })
        .collect();
    // Each start begins a new measurement: one reading later, then 3 s.
    assert_eq!(started, [11, 15]);

    // The last waiter starts two minutes after the last start, even so.
    let first = (17..200).find(|&t| prepared(&at(&mut d, t, 0), 5));
    assert_eq!(first, Some(135));
}

#[test]
fn jobs_from_before_a_restart_hold_a_waiting_job_for_two_minutes_at_most() {
    let sec = 1_000_000_000u64;
    let mut d = Driver::default();
    for id in [1, 2] {
        d.step(Event::JobAdopted {
            id: JobId(id),
            requested_bytes: NonZeroU64::new(10 * MIB).unwrap(),
            scope: format!("/pool/cede-{id}.scope"),
        });
    }
    d.submit(3, req(3, None, 10 * MIB, 600_000));
    let first = (1..200).find(|&t| {
        let mut s = pool(200 * MIB, 0);
        s.cpu = Some(CpuTimes {
            idle: 0,
            total: 10 * t,
        });
        d.step(Event::TimerFired(t * sec));
        prepared(&d.reply(s, t * sec), 3)
    });
    assert_eq!(first, Some(121));
}

#[test]
fn work_dir_disk_hold_does_not_block_other_jobs_or_pace() {
    let sec = 1_000_000_000u64;
    let (mut d, ok) = (Driver::default(), pool(300 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &ok, sec);

    // Job 2 queues on its own working-dir disk only.
    let mut low2 = ok.clone();
    low2.job_disks.insert(JobId(2), low_disk());
    d.submit(2, req(2, None, 20 * MIB, 60_000));
    let fx = d.reply(low2.clone(), 2 * sec);
    assert!(queued_as(
        &fx,
        2,
        WaitBlockReason::Hold(ActiveHold::DiskSpace {
            target: DiskTarget::WorkingDir,
            disk: DiskSpace {
                available_bytes: 100 * MIB,
                total_bytes: 10 * GIB,
            },
        })
    ));

    // Multiple healthy arrivals and a nested child pass job 2 without using or hitting a bypass cap.
    for (id, parent) in [(3, None), (4, None), (5, Some(1))] {
        d.submit(id, req(u128::from(id), parent, 20 * MIB, 0));
        let fx = d.reply(low2.clone(), (2 + id) * sec);
        assert!(
            prepared(&fx, u128::from(id)),
            "job {id} blocked behind work-dir waiter"
        );
    }
    assert!(matches!(d.phase(2), JobPhase::Queued(q) if q.bypasses == 0));

    // Two jobs queued behind job 2 promote together when memory frees (no pacing from work-dir hold).
    let mut tight = pool(100 * MIB, 0);
    tight.job_disks.insert(JobId(2), low_disk());
    d.submit(6, req(6, None, 30 * MIB, 60_000));
    d.submit(7, req(7, None, 30 * MIB, 60_000));
    let fx = d.reply(tight, 6 * sec);
    assert!(!prepared(&fx, 6) && !prepared(&fx, 7));
    d.step(Event::TimerFired(7 * sec));
    let fx = d.reply(low2, 7 * sec);
    assert!(prepared(&fx, 6) && prepared(&fx, 7));

    // Once job 2's working-dir disk recovers, job 2 keeps its place ahead of later waiters.
    let mut tight_all = pool(150 * MIB, 0);
    tight_all.job_disks.insert(JobId(2), low_disk());
    d.submit(8, req(8, None, 20 * MIB, 60_000));
    let fx = d.reply(tight_all, 8 * sec);
    assert!(!prepared(&fx, 8));
    d.step(Event::TimerFired(9 * sec));
    let fx = d.reply(pool(160 * MIB, 0), 9 * sec);
    assert!(prepared(&fx, 2) && !prepared(&fx, 8));

    // Even if a waiter already hit the bypass cap during a memory wait, a later working-dir
    // disk hold on it must not block queued waiters behind it.
    let (mut d2, ok2) = (Driver::default(), pool(100 * MIB, 0));
    d2.start(1, None, 60 * MIB, 10, &ok2, sec);
    d2.submit(2, req(2, None, 50 * MIB, 60_000));
    d2.reply(ok2.clone(), 2 * sec);
    d2.submit(3, req(3, None, 20 * MIB, 0));
    assert!(prepared(&d2.reply(ok2.clone(), 3 * sec), 3));
    assert!(matches!(d2.phase(2), JobPhase::Queued(q) if q.bypasses == 1));
    d2.submit(4, req(4, None, 30 * MIB, 60_000));
    d2.reply(ok2, 4 * sec);
    let mut low2_free = pool(200 * MIB, 0);
    low2_free.job_disks.insert(JobId(2), low_disk());
    d2.step(Event::TimerFired(5 * sec));
    let fx = d2.reply(low2_free, 5 * sec);
    assert!(!prepared(&fx, 2) && prepared(&fx, 4));
}

#[test]
fn pending_job_waits_for_its_own_disk_reading_while_unreadable_runs() {
    let sec = 1_000_000_000u64;
    let (mut d, ok) = (Driver::default(), pool(200 * MIB, 0));
    d.submit(1, req(1, None, 20 * MIB, 0));
    // Job 2 arrives while sample 1 is already in flight and has no entry in sample 1.
    d.submit(2, req(2, None, 20 * MIB, 0));
    let mut s1 = ok.clone();
    s1.job_disks.insert(JobId(1), ok_disk());
    let fx = d.reply_raw(s1, sec);
    assert!(prepared(&fx, 1) && !prepared(&fx, 2));
    assert!(matches!(d.phase(2), JobPhase::Pending(_)));
    assert!(sampled(&fx));

    // Sample 2 supplies job 2's low working-dir disk and defers it.
    let mut s2 = ok.clone();
    s2.job_disks.insert(JobId(2), low_disk());
    let fx = d.reply_raw(s2, 2 * sec);
    assert!(saved(
        &fx,
        2,
        Outcome::Deferred(WaitBlockReason::Hold(ActiveHold::DiskSpace {
            target: DiskTarget::WorkingDir,
            disk: DiskSpace {
                available_bytes: 100 * MIB,
                total_bytes: 10 * GIB,
            },
        }))
    ));
    d.save_ok(2, SavePhase::Final);

    // An explicit Unreadable reading carries on and admits job 3.
    d.submit(3, req(3, None, 20 * MIB, 0));
    let mut s3 = ok;
    s3.job_disks.insert(JobId(3), DiskReading::Unreadable);
    let fx = d.reply_raw(s3, 3 * sec);
    assert!(prepared(&fx, 3));
}

#[test]
fn out_of_date_sample_still_starts_a_hold() {
    let sec = 1_000_000_000u64;
    let (mut d, ok) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 20 * MIB, 10, &ok, sec);
    // Finishing job 1 makes the sample asked for by job 2 out of date.
    d.submit(2, req(2, None, 20 * MIB, 0));
    let old = d.samples.remove(0);
    d.finish(1);
    assert!(old < d.st.sample_gen());
    let mut peak = ok.clone();
    (peak.host.io_pressure_bps, peak.host_observed_ns) = (Some(6_500), 2 * sec);
    let fx = d.step(ev_sample(old, peak, 2 * sec));
    assert!(!prepared(&fx, 2) && no_out(&fx, 2));
    // 45% is below the level that starts a hold but above the level that ends one.
    let mut easing = ok;
    (easing.host.io_pressure_bps, easing.host_observed_ns) = (Some(4_500), 3 * sec);
    let fx = d.reply(easing, 3 * sec);
    let hold = WaitBlockReason::Hold(ActiveHold::DiskPressure(4_500));
    assert!(saved(&fx, 2, Outcome::Deferred(hold)));
}

#[test]
fn work_dir_waiter_does_not_keep_spacing_out_starts() {
    let sec = 1_000_000_000u64;
    let (mut d, mut low) = (Driver::default(), pool(300 * MIB, 0));
    low.job_disks.insert(JobId(1), low_disk());
    let mut held = low.clone();
    (held.host.mem_pressure_bps, held.host_observed_ns) = (Some(2_500), sec);
    d.submit(1, req(1, None, 20 * MIB, 600_000));
    d.reply(held.clone(), sec);
    d.submit(2, req(2, None, 20 * MIB, 600_000));
    d.reply(held, sec);
    // The host recovers. Job 2 starts and only job 1, on a full disk, still waits.
    low.host_observed_ns = 5 * sec;
    d.step(Event::TimerFired(5 * sec));
    assert!(prepared(&d.reply(low.clone(), 5 * sec), 2));
    d.submit(3, req(3, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(low, 5 * sec + 1_000), 3));
}

#[test]
fn older_host_reading_cannot_clear_newer_hold() {
    let sec = 1_000_000_000u64;
    let (mut d, ok) = (Driver::default(), pool(200 * MIB, 0));
    let mut hi = ok.host;
    hi.mem_pressure_bps = Some(2_500);
    d.step(Event::HostReadingsUpdated {
        readings: hi,
        observed_ns: 200,
    });
    // An older sample (observed_ns 100 < 200) with 0% pressure must not turn the hold off.
    d.submit(1, req(1, None, 20 * MIB, 0));
    let mut older = ok.clone();
    older.host_observed_ns = 100;
    let fx = d.reply(older, sec);
    assert!(saved(
        &fx,
        1,
        Outcome::Deferred(WaitBlockReason::Hold(ActiveHold::MemoryPressure(2_500)))
    ));
    d.save_ok(1, SavePhase::Final);

    // A newer sample (observed_ns 300 >= 200) with 0% pressure clears the hold and admits job 2.
    d.submit(2, req(2, None, 20 * MIB, 0));
    let mut newer = ok;
    newer.host_observed_ns = 300;
    let fx = d.reply(newer, 2 * sec);
    assert!(prepared(&fx, 2));
}

#[test]
fn pause_holds_new_work_and_children_paces_resume_and_lists_both_holds() {
    let sec = 1_000_000_000u64;
    let (mut d, ok) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &ok, sec);
    d.submit(2, req(2, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(ok.clone(), 2 * sec), 2));
    d.step(ev_prep(JobId(2), 12));
    let go_fx = d.save_ok(2, SavePhase::Uncollected);
    assert!(go_fx.contains(&Effect::ReleaseGo(JobId(2))));

    let mut paused = ok.clone();
    (
        paused.host.paused,
        paused.host.mem_pressure_bps,
        paused.host_observed_ns,
    ) = (PauseReading::Paused(Some(42)), Some(2_500), 3 * sec);
    let fx = d.step(Event::HostReadingsUpdated {
        readings: paused.host,
        observed_ns: 3 * sec,
    });
    assert!(no_teardown(&fx, 1) && no_teardown(&fx, 2));
    let q = QueryKind::Status {
        include_queued: true,
    };
    let want_p = ActiveHold::Paused {
        since_unix_ms: Some(42),
    };
    assert!(
        d.step(Event::ControlQuery(ReplyId(1), q))
            .iter()
            .any(|e| matches!(
                e,
                Effect::ReplyControl(ReplyId(1), ControlSnapshot::Status { holds, .. })
                    if holds == &[want_p, ActiveHold::MemoryPressure(2_500)]
            ))
    );
    paused.host_observed_ns = 4 * sec;
    d.submit(3, req(3, Some(1), 20 * MIB, 0));
    assert!(saved(
        &d.reply(paused, 4 * sec),
        3,
        Outcome::Deferred(WaitBlockReason::Hold(want_p))
    ));
    d.save_ok(3, SavePhase::Final);

    let mut unread = ok.clone();
    (unread.host.paused, unread.host_observed_ns) = (PauseReading::Paused(None), 5 * sec);
    d.submit(4, req(4, None, 20 * MIB, 60_000));
    d.submit(5, req(5, None, 20 * MIB, 60_000));
    let fx = d.reply(unread, 5 * sec);
    assert!(!prepared(&fx, 4) && !prepared(&fx, 5));
    let mut clear = ok;
    clear.host_observed_ns = 6 * sec;
    d.step(Event::TimerFired(6 * sec));
    assert!(prepared(&d.reply(clear.clone(), 6 * sec), 4));
    clear.host_observed_ns = 7 * sec;
    d.step(Event::TimerFired(7 * sec));
    assert!(!prepared(&d.reply(clear.clone(), 7 * sec), 5));
    clear.host_observed_ns = 8 * sec;
    d.step(Event::TimerFired(8 * sec));
    assert!(prepared(&d.reply(clear, 8 * sec), 5));
}

fn burn_bypass(d: &mut Driver, id: u128, s: &Sample, t: u64) {
    d.start(id, None, 10 * MIB, u32::try_from(id).expect("p") + 10, s, t);
    d.finish(id);
    d.reply(s.clone(), t + 100);
}

#[test]
fn nested_child_does_not_deadlock_behind_memory_waiter() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.wait_as(2, 80, 60_000, &s, 2_000, WaitBlockReason::Memory);
    d.start(3, Some(1), 50 * MIB, 13, &s, 3_000);
    assert!(matches!(d.phase(2), JobPhase::Queued(q) if q.bypasses == 0));
    d.finish(3);
    d.reply(s.clone(), 4_000);
    burn_bypass(&mut d, 5, &s, 4_200);
    d.def(6, 10, 0, &s, 4_400, WaitBlockReason::Queue);
    assert!(prepared(&d.sub(4, 1, 50, &s, 5_000), 4));
    assert!(matches!(d.phase(2), JobPhase::Queued(q) if q.bypasses == 1));
    d.run_prepared(4, 14, &s, 5_100);
    d.finish(4);
    assert!(!prepared(&d.reply(s.clone(), 6_000), 2));
    d.finish(1);
    assert!(prepared(&d.reply(s, 7_000), 2));
}

#[test]
fn ancestor_group_fairness_and_edge_cases() {
    let (s, mem, que) = (
        pool(100 * MIB, 0),
        WaitBlockReason::Memory,
        WaitBlockReason::Queue,
    );
    let mut d = Driver::default();
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 40 * MIB, 11, &s, 1_500);
    d.wait_as(3, 50, 60_000, &s, 2_000, mem);
    burn_bypass(&mut d, 4, &s, 2_500);
    assert!(queued_as(&d.sub(5, 1, 50, &s, 3_000), 5, que));
    let fx = d.sub(6, 2, 50, &s, 3_500);
    assert!(prepared(&fx, 5) && queued_as(&fx, 6, que));
    d.run_prepared(5, 15, &s, 3_600);
    d.finish(5);
    d.finish(1);
    let fx = d.reply(s.clone(), 4_000);
    assert!(prepared(&fx, 3) && prepared(&fx, 6));

    let mut d = Driver::default();
    d.start(1, None, 30 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 60 * MIB, 12, &s, 1_500);
    d.wait_as(3, 70, 60_000, &s, 2_000, mem);
    d.start(4, Some(1), 35 * MIB, 14, &s, 2_500);
    assert!(matches!(d.phase(3), JobPhase::Queued(q) if q.bypasses == 1));
    d.finish(4);
    d.reply(s.clone(), 2_600);
    assert!(queued_as(&d.sub(5, 1, 35, &s, 3_000), 5, que));
    d.finish(2);
    let fx = d.reply(s.clone(), 4_000);
    assert!(prepared(&fx, 3) && !prepared(&fx, 5));

    let mut d = Driver::default();
    d.start(1, None, 30 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 40 * MIB, 12, &s, 1_500);
    d.wait_as(3, 80, 60_000, &s, 2_000, mem);
    burn_bypass(&mut d, 4, &s, 2_200);
    d.start(5, Some(2), 50 * MIB, 15, &s, 2_500);
    d.finish(5);
    d.finish(2);
    d.finish(1);
    assert!(prepared(&d.reply(s.clone(), 3_000), 3));

    let mut d = Driver::default();
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, Some(1), 40 * MIB, 12, &s, 1_200);
    d.start(3, None, 30 * MIB, 13, &s, 1_400);
    d.wait_as(4, 50, 60_000, &s, 2_000, mem);
    burn_bypass(&mut d, 5, &s, 2_200);
    assert!(queued_as(&d.sub(6, 2, 50, &s, 2_500), 6, que));
    d.finish(3);
    assert!(prepared(&d.reply(s, 3_000), 4));
}

#[test]
fn parent_counts_while_its_arriving_child_has_no_disk_reading() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 40 * MIB, 11, &s, 1_500);
    d.wait_as(3, 50, 60_000, &s, 2_000, WaitBlockReason::Memory);
    d.submit(4, req(4, Some(1), 50 * MIB, 60_000));
    // Job 5 arrives while the sample for job 4 is already in flight.
    d.submit(5, req(5, Some(2), 50 * MIB, 60_000));
    let mut only4 = s;
    for id in [3, 4] {
        only4.job_disks.insert(JobId(id), ok_disk());
    }
    let fx = d.reply_raw(only4, 3_000);
    assert!(prepared(&fx, 4) && matches!(d.phase(5), JobPhase::Pending(_)));
    assert!(matches!(d.phase(3), JobPhase::Queued(q) if q.bypasses == 0));
}

#[test]
fn child_that_cannot_wait_does_not_let_another_child_pass() {
    let (mut d, s) = (Driver::default(), pool(100 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 20 * MIB, 11, &s, 1_500);
    d.wait_as(3, 50, 60_000, &s, 2_000, WaitBlockReason::Memory);
    burn_bypass(&mut d, 4, &s, 2_500);
    // Waiter 3 fits beside job 1 alone, and job 6 is refused at once.
    d.submit(5, req(5, Some(1), 60 * MIB, 0));
    d.submit(6, req(6, Some(2), 90 * MIB, 0));
    let fx = d.reply(s.clone(), 3_000);
    assert!(!prepared(&fx, 5) && !prepared(&fx, 6));
    for id in [5, 6] {
        d.save_ok(id, SavePhase::Final);
    }
    d.finish(2);
    assert!(prepared(&d.reply(s, 4_000), 3));
}

#[test]
fn child_refused_by_full_queue_does_not_let_another_child_pass() {
    let (mut d, s) = (driver_with(16, 1), pool(100 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 20 * MIB, 11, &s, 1_500);
    d.wait_as(3, 50, 60_000, &s, 2_000, WaitBlockReason::Memory);
    burn_bypass(&mut d, 4, &s, 2_500);
    d.submit(5, req(5, Some(1), 60 * MIB, 0));
    d.submit(6, req(6, Some(2), 50 * MIB, 60_000));
    let fx = d.reply(s, 3_000);
    assert!(saved(&fx, 5, Outcome::Deferred(WaitBlockReason::Queue)));
    assert!(fx.contains(&Effect::NotifyClient(
        ConnId(6),
        ClientNotice::Rejected(JobId(6), "queue full")
    )));
}

#[test]
fn pending_children_can_only_count_once_per_open_queue_place() {
    let (mut d, s) = (driver_with(16, 2), pool(100 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 20 * MIB, 11, &s, 1_500);
    d.wait_as(3, 50, 60_000, &s, 2_000, WaitBlockReason::Memory);
    burn_bypass(&mut d, 4, &s, 2_500);
    d.submit(5, req(5, Some(1), 60 * MIB, 0));
    d.submit(7, req(7, Some(1), 90 * MIB, 60_000));
    d.submit(6, req(6, Some(2), 90 * MIB, 60_000));
    let fx = d.reply(s, 3_000);
    assert!(saved(&fx, 5, Outcome::Deferred(WaitBlockReason::Queue)));
    assert!(matches!(d.phase(7), JobPhase::Queued(_)));
    assert!(rejected(&fx, 6, 6));
}

#[test]
fn ancestor_check_external_memory_overuse_chain_and_slots() {
    let (s, mem) = (pool(100 * MIB, 0), WaitBlockReason::Memory);
    let mut over = pool(100 * MIB, 60 * MIB);
    over.scope_usage.insert(JobId(1), 60 * MIB);
    for (p_mib, c_mib, sample) in [(40, 50, pool(100 * MIB, 30 * MIB)), (30, 35, over)] {
        let mut d = Driver::default();
        d.start(1, None, p_mib * MIB, 10, &s, 1_000);
        d.wait_as(2, 50, 60_000, &sample, 2_000, mem);
        burn_bypass(&mut d, 3, &sample, 2_200);
        assert!(prepared(&d.sub(4, 1, c_mib, &sample, 2_500), 4));
    }
    let mut d = Driver::default();
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 30 * MIB, 12, &s, 1_200);
    d.wait_as(3, 80, 60_000, &s, 2_000, mem);
    d.wait_as(4, 50, 60_000, &s, 2_100, mem);
    d.start(5, None, 10 * MIB, 15, &s, 2_200);
    d.finish(5);
    d.finish(2);
    d.reply(s.clone(), 2_500);
    assert!(prepared(&d.sub(6, 1, 50, &s, 3_000), 6));

    let (mut d, ext20) = (driver_with(2, MAX_WAITING), pool(100 * MIB, 20 * MIB));
    d.start(1, None, 35 * MIB, 10, &s, 1_000);
    d.wait_as(2, 50, 60_000, &ext20, 2_000, mem);
    burn_bypass(&mut d, 3, &ext20, 2_100);
    d.start(4, Some(1), 35 * MIB, 14, &ext20, 2_300);
    d.start(5, Some(1), 40 * MIB, 15, &ext20, 2_400);
    assert!(prepared(&d.sub(6, 4, 40, &s, 2_500), 6));
}

#[test]
fn guard_pause_holds_new_work_survives_host_updates_and_paces_resume() {
    let sec = 1_000_000_000u64;
    let (mut d, ok) = (Driver::default(), pool(200 * MIB, 0));
    d.start(1, None, 40 * MIB, 10, &ok, sec);

    assert_eq!(d.step(Event::GuardPauseChanged(true)), Vec::new());
    let q = QueryKind::Status {
        include_queued: true,
    };
    assert!(
        d.step(Event::ControlQuery(ReplyId(1), q))
            .iter()
            .any(|e| matches!(
                e,
                Effect::ReplyControl(ReplyId(1), ControlSnapshot::Status { holds, .. })
                    if holds == &[ActiveHold::MemoryGuard]
            ))
    );

    // Non-waiting job (and child job) are deferred while guard pause is active,
    // even after fresh quiet host readings arrive.
    let mut quiet = ok.clone();
    quiet.host_observed_ns = 2 * sec;
    d.submit(2, req(2, Some(1), 20 * MIB, 0));
    assert!(saved(
        &d.reply(quiet.clone(), 2 * sec),
        2,
        Outcome::Deferred(WaitBlockReason::Hold(ActiveHold::MemoryGuard))
    ));
    d.save_ok(2, SavePhase::Final);

    // Waiting jobs queue with MemoryGuard hold and resume paced 2 s apart once cleared.
    d.submit(3, req(3, None, 20 * MIB, 60_000));
    d.submit(4, req(4, None, 20 * MIB, 60_000));
    quiet.host_observed_ns = 3 * sec;
    let fx = d.reply(quiet.clone(), 3 * sec);
    assert!(
        queued_as(&fx, 3, WaitBlockReason::Hold(ActiveHold::MemoryGuard))
            && queued_as(&fx, 4, WaitBlockReason::Hold(ActiveHold::MemoryGuard))
    );

    let fx = d.step(Event::GuardPauseChanged(false));
    assert!(fx.iter().any(|e| matches!(e, Effect::RequestSample { .. })));
    quiet.host_observed_ns = 4 * sec;
    assert!(prepared(&d.reply(quiet.clone(), 4 * sec), 3));
    quiet.host_observed_ns = 5 * sec;
    d.step(Event::TimerFired(5 * sec));
    assert!(!prepared(&d.reply(quiet.clone(), 5 * sec), 4));
    quiet.host_observed_ns = 6 * sec;
    d.step(Event::TimerFired(6 * sec));
    assert!(prepared(&d.reply(quiet, 6 * sec), 4));
}

#[test]
fn stop_on_disconnect_covers_all_phases_and_leaves_default_alone() {
    let s = pool(200 * MIB, 0);

    // Pending: dropped immediately without starting.
    let mut d = Driver::default();
    d.submit(1, req_stop(1, None, 20 * MIB, 0));
    // The client may only have been told to stop, so it still gets an answer.
    let rejected = ClientNotice::Rejected(JobId(1), "client disconnected");
    assert_eq!(
        d.step(Event::ClientDisconnected(ConnId(1))),
        vec![Effect::NotifyClient(ConnId(1), rejected)]
    );
    assert!(!d.st.jobs().contains_key(&JobId(1)));

    // Queued: removed from queue, saved as Cancelled with ClientDisconnect source,
    // and resamples so a smaller waiter blocked behind its bypass barrier can run.
    let mut d = Driver::default();
    d.start(1, None, 150 * MIB, 10, &s, 1_000);
    d.submit(2, req_stop(2, None, 80 * MIB, 60_000));
    assert!(queued_as(
        &d.reply(s.clone(), 1_100),
        2,
        WaitBlockReason::Memory
    ));
    // Burn job 2's one bypass with job 3, then queue job 4 behind its barrier.
    d.start(3, None, 20 * MIB, 30, &s, 1_150);
    d.finish(3);
    d.reply(s.clone(), 1_200);
    d.submit(4, req(4, None, 20 * MIB, 60_000));
    assert!(queued_as(
        &d.reply(s.clone(), 1_250),
        4,
        WaitBlockReason::Queue
    ));
    let fx = d.step(Event::ClientDisconnected(ConnId(2)));
    assert!(saved(&fx, 2, Outcome::Cancelled) && sampled(&fx));
    assert_eq!(
        d.st.jobs()[&JobId(2)].cancel_source(),
        Some(CancelSource::ClientDisconnect)
    );
    d.save_ok(2, SavePhase::Final);
    assert!(!d.st.jobs().contains_key(&JobId(2)));
    assert!(prepared(&d.reply(s.clone(), 1_300), 4));

    // Preparing: aborts scope and finalizes as LaunchFailed with ClientDisconnect source.
    let mut d = Driver::default();
    d.submit(1, req_stop(1, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 1_000), 1));
    let fx = d.step(Event::ClientDisconnected(ConnId(1)));
    assert!(fx.contains(&Effect::AbortScope(JobId(1))));
    assert_eq!(
        d.st.jobs()[&JobId(1)].cancel_source(),
        Some(CancelSource::ClientDisconnect)
    );
    let fx = d.step(Event::LaunchFailed {
        id: JobId(1),
        scope: None,
    });
    assert!(saved(&fx, 1, Outcome::LaunchFailed));
    d.save_ok(1, SavePhase::Final);

    // Persisting: waits for uncollected save, then aborts and drains.
    let mut d = Driver::default();
    d.submit(1, req_stop(1, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 1_000), 1));
    d.step(ev_prep(JobId(1), 11));
    assert_eq!(d.step(Event::ClientDisconnected(ConnId(1))), Vec::new());
    let fx = d.save_ok(1, SavePhase::Uncollected);
    assert!(fx.contains(&Effect::AbortScope(JobId(1))) && teardown(&fx, 1));
    assert!(saved(&d.torn_down(1), 1, Outcome::LaunchFailed));
    d.save_ok(1, SavePhase::Final);

    // Starting: marks cancel; LaunchStarted immediately sends one SIGTERM teardown.
    let mut d = Driver::default();
    d.submit(1, req_stop(1, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 1_000), 1));
    d.step(ev_prep(JobId(1), 11));
    d.save_ok(1, SavePhase::Uncollected);
    assert_eq!(
        d.step(Event::ClientDisconnected(ConnId(1))),
        vec![Effect::InterruptLaunch(JobId(1))]
    );
    let fx = d.step(Event::LaunchStarted(JobId(1)));
    assert!(teardown(&fx, 1) && sig_n(&fx, 1) == 1);
    assert_eq!(
        d.st.jobs()[&JobId(1)].cancel_source(),
        Some(CancelSource::ClientDisconnect)
    );

    // Running: sends one SIGTERM teardown; default job without flag is untouched.
    let mut d = Driver::default();
    d.start(1, None, 20 * MIB, 10, &s, 1_000);
    d.submit(2, req_stop(2, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 1_100), 2));
    d.run_prepared(2, 20, &s, 1_200);
    assert_eq!(d.step(Event::ClientDisconnected(ConnId(1))), Vec::new());
    assert!(matches!(
        d.phase(1),
        JobPhase::Running { cancel: false, .. }
    ));
    let fx = d.step(Event::ClientDisconnected(ConnId(2)));
    assert!(teardown(&fx, 2) && sig_n(&fx, 2) == 1);
    assert!(matches!(d.phase(2), JobPhase::Running { cancel: true, .. }));
    assert_eq!(
        d.st.jobs()[&JobId(2)].cancel_source(),
        Some(CancelSource::ClientDisconnect)
    );
}

#[test]
fn a_client_that_was_told_to_stop_hears_how_its_job_ended() {
    let s = pool(200 * MIB, 0);
    // A stopping service still finishes a job that is ending.
    for service_stops in [false, true] {
        let mut d = Driver::default();
        d.submit(1, req_stop(1, None, 20 * MIB, 0));
        assert!(prepared(&d.reply(s.clone(), 1_000), 1));
        d.run_prepared(1, 10, &s, 1_100);
        if service_stops {
            d.exited(1);
            d.step(Event::ServiceStopRequested);
            d.step(Event::ClientDisconnected(ConnId(1)));
        } else {
            d.step(Event::ClientDisconnected(ConnId(1)));
            d.exited(1);
        }
        d.torn_down(1);
        let fx = d.save_ok(1, SavePhase::Final);
        let told = |e: &Effect| {
            let Effect::NotifyClient(ConnId(1), ClientNotice::Finished(id, _)) = e else {
                return false;
            };
            *id == JobId(1)
        };
        assert!(fx.iter().any(told), "service stops: {service_stops}");
    }
}

#[test]
fn lost_client_stops_children_even_if_the_parent_ended_first() {
    let s = pool(200 * MIB, 0);
    for final_save_started in [false, true] {
        for flag in [true, false] {
            let mut d = Driver::default();
            let parent = if flag { req_stop } else { req };
            d.submit(1, parent(1, None, 40 * MIB, 0));
            assert!(prepared(&d.reply(s.clone(), 1_000), 1));
            d.run_prepared(1, 10, &s, 1_100);
            d.start(2, Some(1), 40 * MIB, 20, &s, 1_200);
            d.exited(1);
            if final_save_started {
                d.torn_down(1);
            }
            let fx = d.step(Event::ClientDisconnected(ConnId(1)));
            assert!(no_teardown(&fx, 1));
            assert_eq!(teardown(&fx, 2), flag, "saving={final_save_started}");
        }
    }
}

#[test]
fn stopping_service_waits_for_a_job_that_is_being_stopped() {
    let s = pool(200 * MIB, 0);
    let mut d = Driver::default();
    d.start(1, None, 40 * MIB, 10, &s, 1_000);
    d.start(2, None, 40 * MIB, 20, &s, 1_100);
    d.cancel(1, 1, 1_200);
    let fx = d.step(Event::ServiceStopRequested);
    assert!(!fx.contains(&Effect::ExitService) && no_teardown(&fx, 2));
    // After a long wait, a live process may be left but never a result to save.
    assert!(d.st.can_leave_jobs());
    d.exited(1);
    assert!(d.st.can_leave_jobs(), "a child can hang in the kernel");
    d.torn_down(1);
    assert!(!d.st.can_leave_jobs());
    let fx = d.save_ok(1, SavePhase::Final);
    assert!(fx.contains(&Effect::ExitService));
}

#[test]
fn a_hung_launch_can_be_cancelled_or_left_behind_by_a_stopping_service() {
    let s = pool(200 * MIB, 0);
    let starting = || {
        let mut d = Driver::default();
        d.submit(1, req(1, None, 20 * MIB, 0));
        assert!(prepared(&d.reply(s.clone(), 1_000), 1));
        d.step(ev_prep(JobId(1), 11));
        d.save_ok(1, SavePhase::Uncollected);
        d
    };
    let mut d = starting();
    let fx = d.cancel(1, 1, 1_100);
    assert!(has_sig(&fx, JobId(1)) && fx.contains(&Effect::InterruptLaunch(JobId(1))));
    assert!(repeat_ok(&d.cancel(2, 1, 1_200), 2, 1));
    let fx = d.step(Event::LaunchStarted(JobId(1)));
    assert!(
        teardown(&fx, 1) && sig_n(&fx, 1) == 0,
        "second SIGTERM: {fx:?}"
    );

    // A cancel comes before the service stop, so the service waits for the job.
    let mut d = starting();
    d.cancel(1, 1, 1_100);
    let fx = d.step(Event::ServiceStopRequested);
    assert!(!fx.contains(&Effect::ExitService));
    let fx = d.step(Event::LaunchStarted(JobId(1)));
    assert!(teardown(&fx, 1) && !fx.contains(&Effect::ExitService));

    let mut d = starting();
    let fx = d.step(Event::ServiceStopRequested);
    assert_eq!(fx, vec![Effect::InterruptLaunch(JobId(1))]);
    let fx = d.step(Event::LaunchStarted(JobId(1)));
    assert!(no_teardown(&fx, 1) && fx.contains(&Effect::ExitService));
}

#[test]
fn stop_on_disconnect_descendants_and_cancel_source_precedence() {
    let s = pool(200 * MIB, 0);

    // Parent with stop_on_disconnect cancels its running and queued children on disconnect
    // with ClientDisconnect source (not Owner).
    let mut d = Driver::default();
    d.submit(1, req_stop(1, None, 80 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 1_000), 1));
    d.run_prepared(1, 10, &s, 1_100);
    d.start(2, Some(1), 40 * MIB, 20, &s, 1_200);
    d.start(3, None, 100 * MIB, 30, &s, 1_300);
    d.submit(4, req(4, Some(1), 100 * MIB, 60_000));
    assert!(queued_as(
        &d.reply(s.clone(), 1_400),
        4,
        WaitBlockReason::Memory
    ));

    let fx = d.step(Event::ClientDisconnected(ConnId(1)));
    assert!(teardown(&fx, 1) && teardown(&fx, 2) && saved(&fx, 4, Outcome::Cancelled));
    for id in [1, 2, 4] {
        assert_eq!(
            d.st.jobs()[&JobId(id)].cancel_source(),
            Some(CancelSource::ClientDisconnect)
        );
    }
    // Subsequent cede cancel during grace does not overwrite ClientDisconnect or re-signal.
    let fx = d.cancel(1, 1, 1_500);
    assert!(repeat_ok(&fx, 1, 1));
    assert_eq!(
        d.st.jobs()[&JobId(1)].cancel_source(),
        Some(CancelSource::ClientDisconnect)
    );

    // Conversely, cede cancel first sets Owner; later disconnect preserves Owner and does not re-signal.
    let mut d = Driver::default();
    d.submit(1, req_stop(1, None, 20 * MIB, 0));
    assert!(prepared(&d.reply(s.clone(), 1_000), 1));
    d.run_prepared(1, 10, &s, 1_100);
    let fx = d.cancel(1, 1, 1_200);
    assert!(has_sig(&fx, JobId(1)) && teardown(&fx, 1));
    assert_eq!(
        d.st.jobs()[&JobId(1)].cancel_source(),
        Some(CancelSource::Owner)
    );
    assert_eq!(d.step(Event::ClientDisconnected(ConnId(1))), Vec::new());
    assert_eq!(
        d.st.jobs()[&JobId(1)].cancel_source(),
        Some(CancelSource::Owner)
    );
}

#[test]
fn admitted_job_starts_when_late_reading_is_short_on_free_memory() {
    let roomy = pool(100 * MIB, 0);

    // Both waiting (--wait 1h) and non-waiting (--wait 0) service jobs still start once admitted.
    for wait_ms in [3_600_000, 0] {
        let mut d = Driver::default();
        d.submit(1, req(1, None, 80 * MIB, wait_ms));
        assert!(prepared(&d.reply(roomy.clone(), 1_000), 1));
        let prep_fx = d.step(ev_prep(JobId(1), 10));
        assert!(
            prep_fx.iter().any(|e| matches!(
                e,
                Effect::SaveReceipt(
                    JobId(1),
                    SavePhase::Uncollected,
                    Outcome::Uncollected,
                    Reserved {
                        bytes: 0,
                        used_bytes: 0,
                        ..
                    }
                )
            )),
            "wait_ms={wait_ms}: expected Uncollected receipt save instead of deferral, got {prep_fx:?}"
        );
        let saved_fx = d.save_ok(1, SavePhase::Uncollected);
        assert!(saved_fx.contains(&Effect::ReleaseGo(JobId(1))));
        d.step(Event::LaunchStarted(JobId(1)));
        assert!(matches!(d.phase(1), JobPhase::Running { .. }));
    }

    // A queued job whose fixed limit shrinks below its request still defers on the next sample
    // with the live reservations of that sample.
    let mut d = Driver::default();
    d.start(1, None, 40 * MIB, 10, &roomy, 1_000);
    d.submit(2, req(2, None, 80 * MIB, 3_600_000));
    assert!(queued_as(
        &d.reply(roomy, 2_000),
        2,
        WaitBlockReason::Memory
    ));
    d.finish(1);
    let shrunk = pool(60 * MIB, 0);
    let shrunk_fx = d.reply(shrunk, 3_000);
    assert!(shrunk_fx.iter().any(|e| matches!(
        e,
        Effect::SaveReceipt(
            JobId(2),
            SavePhase::Final,
            Outcome::Deferred(WaitBlockReason::Memory),
            Reserved {
                bytes: 0,
                used_bytes: 0,
                ..
            }
        )
    )));
}

#[test]
fn waiting_job_starts_in_the_reserve_only_while_nothing_runs() {
    // Like issue #117: 15% of RAM is 888 MiB, and the job is 15 MiB short of it.
    let big = 2_400;
    let mut s = pool(5_032 * MIB, 0);
    (s.total_memory_bytes, s.reserve_bytes) = (5_920 * MIB, 888 * MIB);
    let with_free = |mib: u64| Sample {
        available_bytes: mib * MIB,
        ..s.clone()
    };
    let short = with_free(888 + big - 15);

    // Less than a third of the reserve would stay free, so both jobs wait.
    let mut d = Driver::default();
    let tight = with_free(296 + big - 1);
    d.wait_as(1, big, 60_000, &tight, 1_000, WaitBlockReason::Memory);
    d.wait_as(2, big, 60_000, &tight, 2_000, WaitBlockReason::Memory);

    // There is room for both in the reserve, but only one may use it.
    let short_for_two = with_free(888 + 2 * big - 15);
    d.step(Event::TimerFired(3_000));
    let fx = d.reply(short_for_two.clone(), 3_000);
    assert!(prepared(&fx, 1) && !prepared(&fx, 2));
    d.step(Event::TimerFired(4_000));
    assert!(!prepared(&d.reply(short_for_two, 4_000), 2));
    d.run_prepared(1, 10, &s, 5_000);
    d.finish(1);
    assert!(prepared(&d.reply(short.clone(), 6_000), 2));

    // A request that can never fit is refused against the full reserve, and the
    // receipt says so.
    let fx = Driver::default().q(1, 5_100 * MIB, 60_000, s.clone(), 1_000);
    let refused = Outcome::Deferred(WaitBlockReason::Memory);
    let full = Reserved {
        host_reserve_bytes: 888 * MIB,
        ..Reserved::default()
    };
    assert!(fx.contains(&Effect::SaveReceipt(
        JobId(1),
        SavePhase::Final,
        refused,
        full
    )));

    // One small job, started or adopted, brings back the full reserve.
    for adopted in [false, true] {
        let mut d = Driver::default();
        if adopted {
            d.step(Event::JobAdopted {
                id: JobId(1),
                requested_bytes: NonZeroU64::new(MIB).expect("nz"),
                scope: String::from("/pool/j-1.scope"),
            });
        } else {
            d.start(1, None, MIB, 10, &short, 1_000);
        }
        // Room for the small job too, so only the reserve can stop the big one.
        let roomier = with_free(888 + big - 14);
        d.wait_as(2, big, 60_000, &roomier, 2_000, WaitBlockReason::Memory);
        if adopted {
            d.torn_down(1);
        } else {
            d.finish(1);
        }
        assert!(prepared(&d.reply(short.clone(), 3_000), 2));
    }
}

#[test]
fn vm_held_memory_queues_waiter_and_promotes_when_vm_stops() {
    let mut d = Driver::default();
    let mut s = pool(128 * MIB, 0);
    (s.available_bytes, s.vm_held_bytes) = (120 * MIB, 80 * MIB);
    d.submit(1, req(1, None, 60 * MIB, 5_000));
    assert!(queued_as(
        &d.reply(s.clone(), 1_000),
        1,
        WaitBlockReason::Memory
    ));
    let at = d.timer.expect("poll timer");
    d.step(Event::TimerFired(at));
    s.vm_held_bytes = 0;
    assert!(prepared(&d.reply(s, at), 1));
}

#[test]
fn cancelling_a_waiter_cannot_leak_capacity_or_revive_it_after_a_hold() {
    for guard in [false, true] {
        let mut d = Driver::default();
        let mut sample = pool(128 * MIB, 0);
        sample.available_bytes = 120 * MIB;
        if guard {
            d.step(Event::GuardPauseChanged(true));
        } else {
            sample.vm_held_bytes = 80 * MIB;
        }
        d.submit(1, req(1, None, 60 * MIB, 5_000));
        d.reply(sample.clone(), 1_000);
        assert!(matches!(d.phase(1), JobPhase::Queued(_)));
        assert!(saved(&d.cancel(1, 1, 1_100), 1, Outcome::Cancelled));
        d.save_ok(1, SavePhase::Final);

        if guard {
            d.step(Event::GuardPauseChanged(false));
        }
        sample.vm_held_bytes = 0;
        d.submit(2, req(2, None, 100 * MIB, 5_000));
        let fx = d.reply(sample, 2_000);
        assert!(!prepared(&fx, 1));
        assert!(prepared(&fx, 2));
    }
}

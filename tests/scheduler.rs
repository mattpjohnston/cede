use cede::scheduler::{
    ClientNotice as Notice, ConnId, ControlSnapshot as Snap, Effect as Fx, Event as Ev,
    ExitOutcome, Job, JobId, JobPhase as Phase, Outcome as Out, PoolId, QueryKind, ReplyId,
    Reserved, RunRequest, Sample, SavePhase, SchedulerConfig, SchedulerState, ScopeInfo, step,
};
use cede::{GroupMemory, MAX_QUEUE_BYPASSES, WaitBlockReason};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

const MIB: u64 = 1024 * 1024;
const NS_PER_MS: u128 = 1_000_000;

fn nz(v: u64) -> NonZeroU64 {
    NonZeroU64::new(v).expect("nonzero")
}

fn sample(avail: u64, reserve: u64, max: u64, high: Option<u64>, cur: u64) -> Sample {
    Sample {
        cgroup: String::from("/pool"),
        total_memory_bytes: avail.saturating_add(reserve),
        available_bytes: avail,
        reserve_bytes: reserve,
        groups: vec![GroupMemory {
            max_bytes: Some(max),
            high_bytes: high,
            current_bytes: cur,
            reclaimable_bytes: 0,
        }],
        slot_free: true,
        scope_usage: BTreeMap::new(),
    }
}

fn req(id: u128, parent: Option<u128>, bytes: u64, wait_ms: u64) -> RunRequest {
    RunRequest {
        id: JobId(id),
        pool: PoolId::DEFAULT,
        parent: parent.map(JobId),
        requested_bytes: nz(bytes),
        limit_bytes: None,
        wait_ms,
    }
}

fn scope(id: JobId, pid: u32) -> ScopeInfo {
    ScopeInfo {
        scope: format!("/pool/j-{}.scope", id.0),
        pid,
        start_ticks: u64::from(pid) * 10,
    }
}

fn submit(st: &mut SchedulerState, conn: u64, r: RunRequest) -> Vec<Fx> {
    step(st, Ev::RunSubmitted(ConnId(conn), r))
}

fn ready(st: &mut SchedulerState, s: Sample, boot: u64) -> Vec<Fx> {
    let g = st.sample_gen();
    step(st, Ev::SampleReady(g, s, boot))
}

fn has(fx: &[Fx], f: impl Fn(&Fx) -> bool) -> bool {
    fx.iter().any(f)
}

fn prepared(fx: &[Fx], id: u128) -> bool {
    has(
        fx,
        |e| matches!(e, Fx::PrepareScope(j, ..) if *j == JobId(id)),
    )
}

fn saved_final(fx: &[Fx], id: u128, out: Out) -> bool {
    let want = (JobId(id), out);
    has(
        fx,
        |e| matches!(e, Fx::SaveReceipt(j, SavePhase::Final, o, _) if (*j, *o) == want),
    )
}

fn save_ok(st: &mut SchedulerState, id: u128) -> Vec<Fx> {
    step(st, Ev::ReceiptSaved(JobId(id), SavePhase::Final, Ok(())))
}

fn start_job(
    st: &mut SchedulerState,
    id: u128,
    parent: Option<u128>,
    bytes: u64,
    pid: u32,
    s: &Sample,
    boot: u64,
) {
    let jid = JobId(id);
    let _ = submit(
        st,
        u64::try_from(id).expect("conn"),
        req(id, parent, bytes, 0),
    );
    assert!(prepared(&ready(st, s.clone(), boot), id));
    let fx = step(
        st,
        Ev::ScopePrepared(jid, scope(jid, pid), s.clone(), false),
    );
    assert!(has(
        &fx,
        |e| matches!(e, Fx::SaveReceipt(j, SavePhase::Uncollected, ..) if *j == jid)
    ));
    let fx = step(st, Ev::ReceiptSaved(jid, SavePhase::Uncollected, Ok(())));
    assert!(has(&fx, |e| matches!(e, Fx::ReleaseGo(j, _) if *j == jid)));
    let fx = step(st, Ev::LaunchStarted(jid));
    assert!(has(&fx, |e| matches!(e, Fx::WatchPidfd(j) if *j == jid)));
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[usize::try_from(self.range(items.len() as u64)).expect("idx")]
    }
    fn maybe_err(&mut self, n: u64, msg: &str) -> Result<(), String> {
        if self.range(n) == 0 {
            Err(String::from(msg))
        } else {
            Ok(())
        }
    }
}

fn static_ok(sm: &Sample, r: RunRequest) -> bool {
    let b = r.requested_bytes.get();
    let host_ok = u128::from(b) + u128::from(sm.reserve_bytes) <= u128::from(sm.total_memory_bytes);
    let grp_ok = sm
        .groups
        .iter()
        .all(|g| g.max_bytes.is_none_or(|m| b <= m) && g.high_bytes.is_none_or(|h| b <= h));
    sm.groups.iter().any(|g| g.max_bytes.is_some())
        && host_ok
        && r.limit_bytes.is_none_or(|l| b <= l.get())
        && grp_ok
}

fn sample_usage(sm: &Sample, jobs: &BTreeMap<JobId, Job>) -> BTreeMap<JobId, u64> {
    let live = |id: &JobId| {
        jobs.get(id)
            .is_some_and(|j| matches!(j.phase, Phase::Running(..) | Phase::Draining(..)))
    };
    sm.scope_usage
        .iter()
        .filter(|(k, _)| live(k))
        .map(|(&k, &v)| (k, v))
        .collect()
}

struct StepCtx<'a> {
    pre: BTreeMap<JobId, Job>,
    pre_gen: u64,
    pre_stop: bool,
    pre_q: Vec<JobId>,
    ev: &'a Ev,
    fx: &'a [Fx],
    seed: u64,
    trace: &'a [Ev],
}

impl StepCtx<'_> {
    fn ok(&self, cond: bool, msg: &str) {
        assert!(
            cond,
            "{msg}\nseed={}\ntrace={:#?}\nevent={:?}\neffects={:#?}",
            self.seed, self.trace, self.ev, self.fx
        );
    }
}

#[derive(Default)]
struct RefModel {
    reserving: BTreeMap<JobId, (Option<JobId>, u64)>,
    uncollected: BTreeSet<JobId>,
    started: BTreeSet<JobId>,
    never_start: BTreeSet<JobId>,
    announced: BTreeSet<JobId>,
    done: BTreeSet<JobId>,
    stopped: bool,
    exited: bool,
}

impl RefModel {
    fn tree(&self, root: Option<JobId>, usage: &BTreeMap<JobId, u64>) -> (u128, u128) {
        let (mut cr, mut cu) = (0u128, 0u128);
        for (&id, &(p, _)) in &self.reserving {
            if p == root {
                let (r, u) = self.tree(Some(id), usage);
                cr += r;
                cu += u;
            }
        }
        let Some(id) = root else { return (cr, cu) };
        let bytes = u128::from(self.reserving[&id].1);
        let res = bytes.max(cr);
        let own = u128::from(usage.get(&id).copied().unwrap_or(0));
        let used = own.min(bytes.saturating_sub(cr)) + cu;
        assert!(used <= res && res - used >= cr - cu, "ref tree invariant");
        (res, used)
    }

    fn reserved(&self) -> u128 {
        self.tree(None, &BTreeMap::new()).0
    }

    fn fits_with(&self, sm: &Sample, usage: &BTreeMap<JobId, u64>, r: RunRequest) -> (bool, bool) {
        let before = self.reserved();
        let mut copy = self.reserving.clone();
        let p = r.parent.filter(|k| copy.contains_key(k));
        copy.insert(JobId(u128::MAX), (p, r.requested_bytes.get()));
        let (tot_r, tot_u) = Self {
            reserving: copy,
            ..Self::default()
        }
        .tree(None, usage);
        let unused = tot_r - tot_u;
        let mut ok = static_ok(sm, r)
            && unused + u128::from(sm.reserve_bytes) <= u128::from(sm.available_bytes);
        for g in &sm.groups {
            let gu = u128::from(g.current_bytes).saturating_sub(u128::from(g.reclaimable_bytes));
            ok &= g.max_bytes.is_none_or(|m| unused + gu <= u128::from(m))
                && g.high_bytes.is_none_or(|h| unused + gu <= u128::from(h));
        }
        (ok, p.is_some() && tot_r == before)
    }

    fn release(&mut self, id: JobId) {
        if let Some((parent, _)) = self.reserving.remove(&id) {
            for (p, _) in self.reserving.values_mut() {
                if *p == Some(id) {
                    *p = parent;
                }
            }
        }
    }

    fn on_event(&mut self, st: &SchedulerState, ctx: &StepCtx<'_>) {
        let ph = |id| ctx.pre.get(id).map(|j| &j.phase);
        match ctx.ev {
            Ev::ClientDisconnected(_) => {
                ctx.ok(
                    ctx.fx.is_empty() && st.sample_gen() == ctx.pre_gen,
                    "disconnect side effect",
                );
                let q = st.queue(PoolId::DEFAULT).expect("pool");
                ctx.ok(
                    q.iter().copied().eq(ctx.pre_q.iter().copied()),
                    "disconnect queue",
                );
                for (id, pj) in &ctx.pre {
                    ctx.ok(st.jobs()[id].phase == pj.phase, "disconnect phase");
                }
            }
            Ev::ScopeTornDown(id) => match ph(id) {
                Some(Phase::Draining(_, next, _)) => {
                    self.release(*id);
                    if next.is_none() {
                        self.done.insert(*id);
                    }
                }
                Some(Phase::Running(_, true)) => self.release(*id),
                _ => {}
            },
            Ev::LaunchFailed(id, None) if matches!(ph(id), Some(Phase::Preparing(_))) => {
                self.release(*id);
            }
            Ev::ReceiptSaved(id, SavePhase::Uncollected, Ok(()))
                if matches!(ph(id), Some(Phase::Persisting(..))) =>
            {
                self.uncollected.insert(*id);
                self.announced.insert(*id);
            }
            Ev::ReceiptSaved(id, SavePhase::Final, _)
                if matches!(ph(id), Some(Phase::Finalizing(..))) =>
            {
                self.done.insert(*id);
            }
            Ev::JobExited(id, ExitOutcome::Lost) if matches!(ph(id), Some(Phase::AwaitingExit)) => {
                self.done.insert(*id);
            }
            Ev::ServiceStopRequested => {
                self.stopped = true;
                for (id, pj) in &ctx.pre {
                    if matches!(pj.phase, Phase::Running(..)) {
                        let hit = has(
                            ctx.fx,
                            |e| matches!(e, Fx::SignalScope(_, j, _) | Fx::TeardownScope(j, _) if j == id),
                        );
                        ctx.ok(!hit, "stop touched running");
                    }
                }
                ctx.ok(
                    st.queue(PoolId::DEFAULT).expect("pool").is_empty(),
                    "stop left queued",
                );
            }
            _ => {}
        }
    }

    fn check_admit(
        &mut self,
        ctx: &StepCtx<'_>,
        id: JobId,
        pool: PoolId,
        q: &mut Vec<(JobId, u32)>,
    ) {
        ctx.ok(
            pool == PoolId::DEFAULT && !ctx.pre_stop,
            "bad pool or stopping",
        );
        ctx.ok(
            self.started.insert(id) && !self.never_start.contains(&id),
            "re-admitted",
        );
        let Ev::SampleReady(g, sm, boot) = ctx.ev else {
            ctx.ok(false, "admitted outside SampleReady");
            unreachable!()
        };
        ctx.ok(
            *g == ctx.pre_gen && sm.slot_free,
            "stale sample or busy slot",
        );
        let pj = &ctx.pre[&id];
        let usage = sample_usage(sm, &ctx.pre);
        let (fits, zd) = self.fits_with(sm, &usage, pj.req);
        ctx.ok(fits, "admitted beyond capacity");
        let q_pos = if let Phase::Queued(dl, ..) = pj.phase {
            ctx.ok(u128::from(*boot) < dl, "expired waiter admitted");
            Some(q.iter().position(|(x, _)| *x == id).expect("in live_q"))
        } else {
            None
        };
        let end = q_pos.unwrap_or(q.len());
        let mut capped = false;
        for &(eid, ebyp) in &q[..end] {
            ctx.ok(zd || ebyp < MAX_QUEUE_BYPASSES, "bypassed capped waiter");
            if !capped {
                ctx.ok(
                    !self.fits_with(sm, &usage, ctx.pre[&eid].req).0,
                    "overtook fitting waiter",
                );
            }
            capped |= ebyp >= MAX_QUEUE_BYPASSES;
        }
        if !zd {
            for (_, b) in &mut q[..end] {
                *b += 1;
            }
        }
        if let Some(pos) = q_pos {
            q.remove(pos);
        }
        let parent = pj.req.parent.filter(|p| self.reserving.contains_key(p));
        self.reserving
            .insert(id, (parent, pj.req.requested_bytes.get()));
    }

    fn check_fx(&mut self, ctx: &StepCtx<'_>) {
        let mut live_q: Vec<(JobId, u32)> = match ctx.ev {
            Ev::SampleReady(g, sm, boot) if *g == ctx.pre_gen && !ctx.pre_stop => ctx
                .pre_q
                .iter()
                .filter_map(|&id| match &ctx.pre[&id].phase {
                    Phase::Queued(dl, byp, _, cg)
                        if u128::from(*boot) < *dl
                            && cg == &sm.cgroup
                            && static_ok(sm, ctx.pre[&id].req) =>
                    {
                        Some((id, *byp))
                    }
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        for e in ctx.fx {
            match e {
                Fx::PrepareScope(id, pool, _, _) => self.check_admit(ctx, *id, *pool, &mut live_q),
                Fx::ReleaseGo(id, _) => {
                    let ok = !ctx.pre_stop
                        && self.uncollected.contains(id)
                        && !self.never_start.contains(id);
                    ctx.ok(ok, "invalid ReleaseGo");
                }
                Fx::SaveReceipt(
                    id,
                    SavePhase::Final,
                    Out::Deferred(_) | Out::Expired(_) | Out::Aborted | Out::Cancelled,
                    _,
                ) => {
                    self.never_start.insert(*id);
                }
                Fx::NotifyClient(_, Notice::Queued(id, ..)) => {
                    self.announced.insert(*id);
                    live_q.push((*id, 0));
                }
                Fx::ExitService => {
                    ctx.ok(self.stopped && !self.exited, "invalid ExitService");
                    self.exited = true;
                }
                _ => {}
            }
        }
    }

    fn check_step(&mut self, st: &mut SchedulerState, ev: &Ev, seed: u64, trace: &[Ev]) -> Vec<Fx> {
        let (pre_gen, pre_stop) = (st.sample_gen(), st.is_stopping());
        let pre = st.jobs().clone();
        let pre_q: Vec<JobId> = st
            .queue(PoolId::DEFAULT)
            .expect("pool")
            .iter()
            .copied()
            .collect();
        let fx = step(st, ev.clone());
        let ctx = StepCtx {
            pre,
            pre_gen,
            pre_stop,
            pre_q,
            ev,
            fx: &fx,
            seed,
            trace,
        };
        self.on_event(st, &ctx);
        self.check_fx(&ctx);

        ctx.ok(
            st.total_reserved_bytes() == self.reserved(),
            "total_reserved mismatch",
        );
        ctx.ok(
            st.total_used_bytes() <= st.total_reserved_bytes(),
            "used > reserved",
        );
        for &qid in st.queue(PoolId::DEFAULT).expect("pool") {
            ctx.ok(!self.reserving.contains_key(&qid), "queued job reserved");
            let Phase::Queued(dl, byp, _, ref cg) = st.jobs()[&qid].phase else {
                ctx.ok(false, "non-queued in queue");
                unreachable!()
            };
            ctx.ok(byp <= MAX_QUEUE_BYPASSES, "bypasses exceeded cap");
            if let Ev::SampleReady(g, sm, boot) = ev
                && *g == pre_gen
                && !pre_stop
            {
                ctx.ok(
                    u128::from(*boot) < dl && cg == &sm.cgroup,
                    "expired/migrated waiter left",
                );
            }
        }
        let sfx = step(
            st,
            Ev::ControlQuery(
                ReplyId(u64::MAX),
                QueryKind::Status {
                    include_queued: true,
                },
            ),
        );
        let Some(Fx::ReplyControl(
            _,
            Snap::Status {
                total_reserved,
                total_used,
                jobs,
                ..
            },
        )) = sfx.first()
        else {
            ctx.ok(false, "missing status reply");
            unreachable!()
        };
        let want_res = u64::try_from(self.reserved()).unwrap_or(u64::MAX);
        ctx.ok(
            *total_reserved == want_res && *total_used <= *total_reserved,
            "status accounting",
        );
        for id in self.announced.difference(&self.done) {
            ctx.ok(
                jobs.iter().any(|(jid, _)| jid == id),
                "announced missing from status",
            );
        }
        for (jid, view) in jobs {
            let fin = matches!(
                st.jobs()[jid].phase,
                Phase::Finalizing(..) | Phase::Draining(..) | Phase::AwaitingExit
            );
            if fin {
                ctx.ok(
                    !view.can_cancel() && view.is_stale(),
                    "draining/final can_cancel",
                );
            }
        }
        fx
    }
}

fn gen_sample(rng: &mut Rng, st: &SchedulerState, tight: bool) -> Sample {
    let max = if tight && rng.range(8) == 0 {
        (rng.range(4) + 1) * 16 * MIB
    } else {
        128 * MIB
    };
    let cur = rng.range(4) * 8 * MIB;
    let scope_usage = st
        .jobs()
        .iter()
        .filter(|(_, j)| matches!(j.phase, Phase::Running(..) | Phase::Draining(..)))
        .map(|(&id, _)| (id, rng.range(5) * 12 * MIB))
        .collect();
    Sample {
        cgroup: String::from(if rng.range(40) == 0 {
            "/other"
        } else {
            "/pool"
        }),
        total_memory_bytes: 256 * MIB,
        available_bytes: 200 * MIB,
        reserve_bytes: 32 * MIB,
        groups: vec![GroupMemory {
            max_bytes: Some(max),
            high_bytes: (rng.range(3) == 0).then(|| max.saturating_sub(rng.range(3) * 16 * MIB)),
            current_bytes: cur,
            reclaimable_bytes: (rng.range(2) * 4 * MIB).min(cur),
        }],
        slot_free: rng.range(5) != 0,
        scope_usage,
    }
}

fn progress_ev(st: &SchedulerState, id: JobId, s: Sample, boot: u64, rng: Option<&mut Rng>) -> Ev {
    let pid = u32::try_from(id.0 + 100).expect("pid");
    match (&st.jobs()[&id].phase, rng) {
        (Phase::Preparing(_), Some(r)) => {
            if r.range(6) == 0 {
                Ev::LaunchFailed(id, (r.range(2) == 0).then(|| format!("/j-{}", id.0)))
            } else {
                Ev::ScopePrepared(id, scope(id, pid), s, false)
            }
        }
        (Phase::Preparing(_), None) => Ev::ScopePrepared(id, scope(id, pid), s, false),
        (Phase::Persisting(..), Some(r)) => {
            Ev::ReceiptSaved(id, SavePhase::Uncollected, r.maybe_err(8, "io"))
        }
        (Phase::Persisting(..), None) => Ev::ReceiptSaved(id, SavePhase::Uncollected, Ok(())),
        (Phase::Starting(..), Some(r)) => {
            if r.range(6) == 0 {
                Ev::LaunchFailed(id, None)
            } else {
                Ev::LaunchStarted(id)
            }
        }
        (Phase::Starting(..), None) => Ev::LaunchStarted(id),
        (Phase::Running(_, true), Some(r)) => {
            if r.range(3) == 0 {
                Ev::ScopeTornDown(id)
            } else {
                Ev::JobExited(id, ExitOutcome::Exited(0))
            }
        }
        (Phase::Running(..) | Phase::AwaitingExit, _) => Ev::JobExited(id, ExitOutcome::Exited(0)),
        (Phase::Draining(..), _) => Ev::ScopeTornDown(id),
        (Phase::Finalizing(..), Some(r)) => {
            Ev::ReceiptSaved(id, SavePhase::Final, r.maybe_err(10, "io"))
        }
        (Phase::Finalizing(..), None) => Ev::ReceiptSaved(id, SavePhase::Final, Ok(())),
        _ => Ev::SampleReady(st.sample_gen(), s, boot),
    }
}

fn next_event(
    rng: &mut Rng,
    st: &SchedulerState,
    next_id: &mut u128,
    boot: &mut u64,
    sigs: &mut Vec<(ReplyId, JobId)>,
    rseq: &mut u64,
) -> Ev {
    *boot = boot.saturating_add(rng.range(300) * 1_000_000);
    if !sigs.is_empty() && rng.range(2) == 0 {
        let (r, id) = sigs.remove(0);
        return Ev::CancelSignaled(r, id, rng.maybe_err(5, "exited"));
    }
    let ids: Vec<JobId> = st.jobs().keys().copied().collect();
    match rng.range(12) {
        0..=2 => {
            *next_id += 1;
            let parent = (!ids.is_empty() && rng.range(2) == 0)
                .then(|| rng.pick(&ids))
                .filter(|c| matches!(st.jobs()[c].phase, Phase::Running(..)));
            let wait = if rng.range(3) == 0 {
                0
            } else {
                (rng.range(5) + 1) * 200
            };
            let mut r = req(
                *next_id,
                parent.map(|p| p.0),
                (rng.range(6) + 1) * 16 * MIB,
                wait,
            );
            r.limit_bytes = (rng.range(4) == 0).then(|| nz((rng.range(6) + 2) * 16 * MIB));
            Ev::RunSubmitted(ConnId(rng.range(8) + 1), r)
        }
        3..=4 => {
            let g = st.sample_gen();
            let g = if g > 0 && rng.range(4) == 0 { g - 1 } else { g };
            Ev::SampleReady(g, gen_sample(rng, st, true), *boot)
        }
        5 => Ev::TimerFired(*boot),
        6 => Ev::ClientDisconnected(ConnId(rng.range(8) + 1)),
        7 if !ids.is_empty() => {
            *rseq += 1;
            Ev::CancelRequested(ReplyId(*rseq), rng.pick(&ids), None, None, *boot)
        }
        8 if !ids.is_empty() => {
            let id = rng.pick(&ids);
            let s = gen_sample(rng, st, false);
            progress_ev(st, id, s, *boot, Some(rng))
        }
        9 => Ev::SampleFailed(st.sample_gen(), String::from("proc error")),
        10 => {
            *boot = boot.saturating_add(10_000_000_000);
            Ev::TimerFired(*boot)
        }
        _ => Ev::SampleReady(st.sample_gen(), gen_sample(rng, st, false), *boot),
    }
}

#[test]
fn random_traces_match_reference_model() {
    let cfg = SchedulerConfig {
        max_runs: 12,
        ..SchedulerConfig::default()
    };
    let roomy = sample(200 * MIB, 16 * MIB, 256 * MIB, None, 0);
    for seed in 1..=150u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
        let mut st = SchedulerState::new(cfg);
        let mut model = RefModel::default();
        let (mut trace, mut sigs) = (Vec::new(), Vec::new());
        let (mut next_id, mut boot, mut rseq) = (0u128, 1_000_000u64, 1u64);
        let stop_seed = seed % 10 == 0;
        for step_idx in 0..100 {
            let ev = if stop_seed && step_idx == 70 {
                Ev::ServiceStopRequested
            } else {
                next_event(&mut rng, &st, &mut next_id, &mut boot, &mut sigs, &mut rseq)
            };
            trace.push(ev.clone());
            for e in model.check_step(&mut st, &ev, seed, &trace) {
                if let Fx::SignalScope(r, id, _) = e {
                    sigs.push((r, id));
                }
            }
        }
        for _ in 0..120 {
            let next = st.jobs().iter().find(|(_, j)| {
                !stop_seed || !matches!(j.phase, Phase::Running(..) | Phase::Uncollected)
            });
            let Some((&id, j)) = next else { break };
            if matches!(j.phase, Phase::Uncollected) {
                break;
            }
            boot = boot.saturating_add(1_000_000_000);
            let ev = progress_ev(&st, id, roomy.clone(), boot, None);
            trace.push(ev.clone());
            model.check_step(&mut st, &ev, seed, &trace);
        }
        if stop_seed {
            assert!(model.exited, "seed={seed} stop never emitted ExitService");
        } else {
            assert!(st.jobs().is_empty(), "seed={seed} leaked jobs");
            assert_eq!(
                (st.total_reserved_bytes(), st.total_used_bytes()),
                (0, 0),
                "seed={seed}"
            );
        }
    }
}

#[test]
fn stale_sample_admits_nothing() {
    let mut st = SchedulerState::default();
    let s = sample(200 * MIB, 16 * MIB, 128 * MIB, None, 0);
    let _ = submit(&mut st, 1, req(1, None, 64 * MIB, 0));
    let g0 = st.sample_gen();
    assert!(prepared(
        &step(&mut st, Ev::SampleReady(g0, s.clone(), 1_000)),
        1
    ));
    assert_eq!(st.sample_gen(), g0 + 1);
    let fx = submit(&mut st, 2, req(2, None, 32 * MIB, 5_000));
    assert!(has(
        &fx,
        |e| matches!(e, Fx::RequestSample(g, _) if *g == g0 + 1)
    ));
    assert!(!prepared(
        &step(&mut st, Ev::SampleReady(g0, s.clone(), 2_000)),
        2
    ));
    assert!(prepared(&ready(&mut st, s, 3_000), 2));
}

#[test]
fn reservation_held_until_scope_torn_down() {
    let mut st = SchedulerState::default();
    let s = sample(200 * MIB, 16 * MIB, 100 * MIB, None, 0);
    start_job(&mut st, 1, None, 80 * MIB, 100, &s, 1_000);
    let fx = step(&mut st, Ev::JobExited(JobId(1), ExitOutcome::Exited(0)));
    assert!(has(&fx, |e| matches!(e, Fx::TeardownScope(JobId(1), _))));
    assert_eq!(st.total_reserved_bytes(), u128::from(80 * MIB));
    let _ = submit(&mut st, 2, req(2, None, 60 * MIB, 5_000));
    assert!(!prepared(&ready(&mut st, s.clone(), 2_000), 2));
    let fx = step(&mut st, Ev::ScopeTornDown(JobId(1)));
    assert_eq!(st.total_reserved_bytes(), 0);
    assert!(has(&fx, |e| matches!(e, Fx::RequestSample(..))));
    assert!(prepared(&ready(&mut st, s, 3_000), 2));
}

#[test]
fn bypass_limit_stops_at_exact_cap_and_allows_nested_child() {
    let mut st = SchedulerState::default();
    let s = sample(200 * MIB, 16 * MIB, 100 * MIB, None, 0);
    start_job(&mut st, 1, None, 50 * MIB, 10, &s, 1_000);
    let _ = submit(&mut st, 2, req(2, None, 80 * MIB, 10_000));
    let _ = ready(&mut st, s.clone(), 2_000);
    let _ = submit(&mut st, 3, req(3, None, 20 * MIB, 0));
    assert!(prepared(&ready(&mut st, s.clone(), 3_000), 3));
    let _ = submit(&mut st, 4, req(4, None, 10 * MIB, 0));
    let fx = ready(&mut st, s.clone(), 4_000);
    assert!(!prepared(&fx, 4) && saved_final(&fx, 4, Out::Deferred(WaitBlockReason::Queue)));
    let _ = save_ok(&mut st, 4);
    let _ = submit(&mut st, 5, req(5, Some(1), 20 * MIB, 0));
    assert!(prepared(&ready(&mut st, s, 5_000), 5));
}

#[test]
fn expired_job_never_admitted_even_at_exact_deadline() {
    let mut st = SchedulerState::default();
    let _ = submit(&mut st, 1, req(1, None, 50 * MIB, 500));
    let _ = ready(
        &mut st,
        sample(200 * MIB, 16 * MIB, 100 * MIB, None, 80 * MIB),
        1_000_000,
    );
    let dl = 1_000_000u64 + u64::try_from(500 * NS_PER_MS).expect("ns");
    let fx = ready(&mut st, sample(200 * MIB, 16 * MIB, 100 * MIB, None, 0), dl);
    assert!(!prepared(&fx, 1) && saved_final(&fx, 1, Out::Expired(WaitBlockReason::Memory)));
}

#[test]
fn parent_own_use_never_credits_child_share() {
    let mut st = SchedulerState::default();
    let base = sample(200 * MIB, 0, 100 * MIB, None, 0);
    start_job(&mut st, 1, None, 50 * MIB, 10, &base, 1_000);
    start_job(&mut st, 2, Some(1), 20 * MIB, 11, &base, 2_000);
    let mut used = sample(200 * MIB, 0, 100 * MIB, None, 75 * MIB);
    used.scope_usage.insert(JobId(1), 45 * MIB);
    used.scope_usage.insert(JobId(2), 0);
    let _ = submit(&mut st, 3, req(3, None, 10 * MIB, 0));
    let fx = ready(&mut st, used, 3_000);
    let want = Reserved {
        bytes: 50 * MIB,
        used_bytes: 30 * MIB,
    };
    assert!(!prepared(&fx, 3));
    assert!(has(&fx, |e| matches!(
        e,
        Fx::SaveReceipt(JobId(3), SavePhase::Final, Out::Deferred(WaitBlockReason::Memory), r)
        if *r == want
    )));
}

#[test]
fn cancel_tears_down_scope_and_cascades_to_descendants() {
    let mut st = SchedulerState::default();
    let s = sample(200 * MIB, 0, 200 * MIB, None, 0);
    start_job(&mut st, 1, None, 40 * MIB, 10, &s, 1_000);
    start_job(&mut st, 2, Some(1), 40 * MIB, 11, &s, 2_000);
    start_job(&mut st, 3, Some(2), 40 * MIB, 12, &s, 3_000);
    let _ = submit(&mut st, 4, req(4, Some(1), 150 * MIB, 5_000));
    let _ = ready(
        &mut st,
        sample(200 * MIB, 0, 200 * MIB, None, 120 * MIB),
        4_000,
    );
    let fx = step(
        &mut st,
        Ev::CancelRequested(ReplyId(1), JobId(1), Some(999), None, 5_000),
    );
    assert!(has(&fx, |e| matches!(
        e,
        Fx::ReplyControl(ReplyId(1), Snap::CancelRejected(..))
    )));
    let fx = step(
        &mut st,
        Ev::CancelRequested(ReplyId(2), JobId(1), Some(10), Some(100), 5_000),
    );
    assert!(has(&fx, |e| matches!(
        e,
        Fx::SignalScope(ReplyId(2), JobId(1), _)
    )));
    let fx = step(&mut st, Ev::CancelSignaled(ReplyId(2), JobId(1), Ok(())));
    for id in [1, 2, 3] {
        assert!(has(
            &fx,
            |e| matches!(e, Fx::TeardownScope(j, _) if *j == JobId(id))
        ));
    }
    assert!(saved_final(&fx, 4, Out::Cancelled));
}

#[test]
fn disconnect_stop_and_boundaries() {
    let mut st = SchedulerState::default();
    let s = sample(200 * MIB, 0, 100 * MIB, None, 0);
    let mut bad = req(99, None, 10 * MIB, 0);
    bad.pool = PoolId(7);
    let fx = submit(&mut st, 1, bad);
    assert!(has(&fx, |e| matches!(
        e,
        Fx::NotifyClient(ConnId(1), Notice::Rejected(JobId(99), _))
    )));
    let mut no_max = sample(200 * MIB, 0, 100 * MIB, Some(80 * MIB), 0);
    no_max.groups[0].max_bytes = None;
    let _ = submit(&mut st, 1, req(98, None, 1, 0));
    let fx = ready(&mut st, no_max, 0);
    assert!(has(&fx, |e| matches!(
        e,
        Fx::NotifyClient(ConnId(1), Notice::Error(JobId(98), _))
    )));

    // Impossible u64::MAX request never queues even with wait_ms > 0.
    let _ = submit(&mut st, 1, req(97, None, u64::MAX, 5_000));
    let fx = ready(&mut st, s.clone(), 0);
    assert!(saved_final(&fx, 97, Out::Deferred(WaitBlockReason::Memory)));
    assert!(st.queue(PoolId::DEFAULT).expect("pool").is_empty());
    let _ = save_ok(&mut st, 97);

    // Reparented parent exit drains cleanly back to zero.
    start_job(&mut st, 90, None, 60 * MIB, 90, &s, 100);
    start_job(&mut st, 91, Some(90), 20 * MIB, 91, &s, 200);
    let _ = step(&mut st, Ev::JobExited(JobId(90), ExitOutcome::Exited(0)));
    let _ = step(&mut st, Ev::ScopeTornDown(JobId(90)));
    let _ = save_ok(&mut st, 90);
    assert_eq!(st.total_reserved_bytes(), u128::from(20 * MIB));
    let _ = step(&mut st, Ev::JobExited(JobId(91), ExitOutcome::Exited(0)));
    let _ = step(&mut st, Ev::ScopeTornDown(JobId(91)));
    let _ = save_ok(&mut st, 91);
    assert!(st.jobs().is_empty() && st.total_reserved_bytes() == 0);

    start_job(&mut st, 1, None, 60 * MIB, 10, &s, u64::MAX - 10);
    let _ = submit(&mut st, 2, req(2, None, 50 * MIB, 5_000));
    let _ = ready(&mut st, s.clone(), u64::MAX);
    let fx = ready(
        &mut st,
        sample(200 * MIB, 0, 100 * MIB, Some(40 * MIB), 0),
        u64::MAX,
    );
    assert!(saved_final(&fx, 2, Out::Deferred(WaitBlockReason::Memory)));
    let _ = save_ok(&mut st, 2);

    let _ = submit(&mut st, 3, req(3, None, 20 * MIB, 0));
    assert!(prepared(&ready(&mut st, s.clone(), u64::MAX), 3));
    let tight = sample(200 * MIB, 0, 100 * MIB, None, 95 * MIB);
    let fx = step(
        &mut st,
        Ev::ScopePrepared(JobId(3), scope(JobId(3), 13), tight, false),
    );
    assert!(has(&fx, |e| matches!(e, Fx::AbortScope(JobId(3)))));
    assert!(has(&fx, |e| matches!(e, Fx::TeardownScope(JobId(3), _))));
    let _ = step(&mut st, Ev::ScopeTornDown(JobId(3)));
    let _ = save_ok(&mut st, 3);

    let _ = submit(&mut st, 4, req(4, None, 60 * MIB, 5_000));
    let _ = ready(&mut st, s, u64::MAX);
    assert_eq!(step(&mut st, Ev::ClientDisconnected(ConnId(1))), vec![]);
    assert_eq!(step(&mut st, Ev::ClientDisconnected(ConnId(4))), vec![]);
    let fx = step(&mut st, Ev::ServiceStopRequested);
    assert!(!has(&fx, |e| matches!(
        e,
        Fx::TeardownScope(JobId(1), _) | Fx::SignalScope(_, JobId(1), _)
    )));
    assert!(saved_final(&fx, 4, Out::Aborted) && !has(&fx, |e| matches!(e, Fx::ExitService)));
    assert!(has(&save_ok(&mut st, 4), |e| matches!(e, Fx::ExitService)));
    assert!(matches!(st.jobs()[&JobId(1)].phase, Phase::Running(..)));
    let fx = submit(&mut st, 5, req(5, None, 1, 0));
    assert!(has(&fx, |e| matches!(
        e,
        Fx::NotifyClient(ConnId(5), Notice::Rejected(JobId(5), _))
    )));
    let _ = step(&mut st, Ev::JobExited(JobId(1), ExitOutcome::Lost));
    assert!(matches!(st.jobs()[&JobId(1)].phase, Phase::Uncollected));
    assert_eq!(st.total_reserved_bytes(), u128::from(60 * MIB));
}

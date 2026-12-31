//! Supervise the `cede __guard` child process off the owner thread.
use super::{OwnerMessage, boottime_nanos, parking};
use crate::{linux::cgroup::JobCgroup, view::GuardHealth};
use anyhow::{Context, Result};
use cede::{
    guard::{JobKind, RestartLimiter},
    scheduler::JobId,
};
use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, eventfd, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::{Errno, read, write},
    process::{Pid, Signal, kill_process, setpgid},
    time::Timespec,
};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{self, RecvTimeoutError, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const RESTART_BACKOFF: Duration = Duration::from_millis(100);
const READY_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(1);
const REMOVE_WAIT_TIMEOUT: Duration = Duration::from_secs(1);
const STDERR_QUEUE_CAP: usize = 32;

/// Bounded queue backed by one detached writer thread so the guard supervisor
/// and timeout handlers never write to stderr directly or alter fd 2 flags.
struct StderrQueue {
    tx: mpsc::SyncSender<String>,
}

impl StderrQueue {
    fn spawn(cap: usize, mut write_line: impl FnMut(String) + Send + 'static) -> Option<Self> {
        let (tx, rx) = mpsc::sync_channel::<String>(cap);
        thread::Builder::new()
            .name("cede-guard-err".to_owned())
            .spawn(move || {
                while let Ok(line) = rx.recv() {
                    write_line(line);
                }
            })
            .ok()?;
        Some(Self { tx })
    }

    fn push(&self, line: String) -> bool {
        self.tx.try_send(line).is_ok()
    }
}

fn push_stderr_slot(
    slot: &Mutex<Option<StderrQueue>>,
    line: String,
    spawn: impl FnOnce() -> Option<StderrQueue>,
) -> bool {
    let mut guard = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.is_none() {
        *guard = spawn();
    }
    guard.as_ref().is_some_and(|queue| queue.push(line))
}

fn write_stderr_nonblocking(args: fmt::Arguments<'_>) {
    static QUEUE: Mutex<Option<StderrQueue>> = Mutex::new(None);
    let _ = push_stderr_slot(&QUEUE, format!("{args}"), || {
        StderrQueue::spawn(STDERR_QUEUE_CAP, |line| {
            crate::stderr::write_line(format_args!("{line}"));
        })
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RemoveWait {
    Confirmed,
    GuardDead,
    TimedOut,
}

pub(super) enum GuardCommand {
    Add {
        id: JobId,
        uuid: Uuid,
        scope: String,
        parent: Option<Uuid>,
        kind: JobKind,
        cgroup: Arc<JobCgroup>,
    },
    Remove {
        id: JobId,
        uuid: Uuid,
        ack: Option<mpsc::SyncSender<RemoveWait>>,
    },
    Stop,
}

#[derive(Clone)]
pub(super) struct GuardHandle {
    tx: mpsc::Sender<GuardCommand>,
    wake_fd: Arc<OwnedFd>,
    timed_out_warned: Arc<Mutex<VecDeque<JobId>>>,
}

impl GuardHandle {
    pub(super) fn send(&self, cmd: GuardCommand) {
        let _ = self.tx.send(cmd);
        let _ = write(&*self.wake_fd, &1u64.to_ne_bytes());
    }

    fn warn_timeout_once(&self, id: JobId, uuid: Uuid) -> bool {
        let mut seen = self
            .timed_out_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.contains(&id) {
            return false;
        }
        if seen.len() >= 256 {
            let _ = seen.pop_front();
        }
        seen.push_back(id);
        drop(seen);
        write_stderr_nonblocking(format_args!(
            "cede: The memory guard did not confirm removing job {uuid} within 1 s."
        ));
        true
    }

    /// Ask the guard to thaw and forget this job, wait up to 1 s for `removed`
    /// (ending at once if the guard is dead), then thaw the scope from the service.
    /// Never call this on the owner thread.
    pub(super) fn remove_and_wait(&self, id: JobId, uuid: Uuid, cgroup: &JobCgroup) -> RemoveWait {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let result = if self
            .tx
            .send(GuardCommand::Remove {
                id,
                uuid,
                ack: Some(ack_tx),
            })
            .is_ok()
        {
            let _ = write(&*self.wake_fd, &1u64.to_ne_bytes());
            match ack_rx.recv_timeout(REMOVE_WAIT_TIMEOUT) {
                Ok(status) => status,
                Err(RecvTimeoutError::Timeout) => {
                    let _ = self.warn_timeout_once(id, uuid);
                    RemoveWait::TimedOut
                }
                Err(RecvTimeoutError::Disconnected) => RemoveWait::GuardDead,
            }
        } else {
            RemoveWait::GuardDead
        };
        cgroup.thaw();
        result
    }
}

pub(super) fn remove_and_wait_opt(
    guard: Option<&GuardHandle>,
    id: JobId,
    uuid: Uuid,
    cgroup: &JobCgroup,
) -> RemoveWait {
    if let Some(handle) = guard {
        handle.remove_and_wait(id, uuid, cgroup)
    } else {
        cgroup.thaw();
        RemoveWait::Confirmed
    }
}

struct TrackedJob {
    added_seq: u64,
    uuid: Uuid,
    scope: String,
    parent: Option<Uuid>,
    kind: JobKind,
    paused: bool,
    stopped: bool,
    cgroup: Arc<JobCgroup>,
}

struct PendingRemoval {
    cgroup: Option<Arc<JobCgroup>>,
    acks: Vec<mpsc::SyncSender<RemoveWait>>,
}

struct GuardChild {
    child: Child,
    stdin: Option<OwnedFd>,
    stdout: OwnedFd,
    write_buf: VecDeque<u8>,
    read_buf: Vec<u8>,
    ready: bool,
}

impl GuardChild {
    fn spawn(exe: &Path) -> Result<Self> {
        let mut child = Command::new(exe)
            .arg("__guard")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("Cannot start the memory guard process.")?;
        // Also called inside `cede __guard`; calling here narrows the startup window.
        if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
            let _ = setpgid(Some(pid), Some(pid));
        }
        let stdin: OwnedFd = child.stdin.take().context("Missing guard stdin")?.into();
        let stdout: OwnedFd = child.stdout.take().context("Missing guard stdout")?.into();
        for fd in [&stdin, &stdout] {
            fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
        }
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout,
            write_buf: VecDeque::new(),
            read_buf: Vec::new(),
            ready: false,
        })
    }

    fn queue_add(&mut self, job: &TrackedJob) {
        let kind = match job.kind {
            JobKind::Ordinary => "",
            JobKind::Adopted => " adopted",
            JobKind::Vm => " vm",
        };
        let parent = job.parent.map_or_else(String::new, |id| format!(" {id}"));
        let line = format!("add {} {}{kind}{parent}\n", job.uuid, job.scope);
        self.write_buf.extend(line.as_bytes());
    }

    fn queue_remove(&mut self, uuid: Uuid) {
        self.write_buf.extend(format!("remove {uuid}\n").as_bytes());
    }

    fn flush_stdin(&mut self) -> bool {
        let Some(ref fd) = self.stdin else {
            return false;
        };
        while !self.write_buf.is_empty() {
            let (front, _) = self.write_buf.as_slices();
            match write(fd, front) {
                Ok(0) => return false,
                Ok(n) => {
                    self.write_buf.drain(..n);
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return true,
                Err(_) => return false,
            }
        }
        true
    }

    fn stop_and_reap(mut self) {
        drop(self.stdin.take());
        if let Some(pid) = i32::try_from(self.child.id()).ok().and_then(Pid::from_raw) {
            let _ = kill_process(pid, Signal::TERM);
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
                Ok(None) => thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

fn now_boot_ms() -> u64 {
    boottime_nanos() / 1_000_000
}

fn thaw_all(tracked: &BTreeMap<JobId, TrackedJob>) {
    for job in tracked.values() {
        job.cgroup.thaw();
    }
}

fn drain_pending_removals(pending_removals: &mut BTreeMap<JobId, PendingRemoval>) {
    for (_, pending) in std::mem::take(pending_removals) {
        if let Some(cgroup) = pending.cgroup {
            cgroup.thaw();
        }
        for tx in pending.acks {
            let _ = tx.send(RemoveWait::GuardDead);
        }
    }
}

fn poll_ts(dur: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(dur.as_secs()).unwrap_or(1),
        tv_nsec: i64::from(dur.subsec_nanos()),
    }
}

fn handle_guard_line(
    line: &str,
    child: &mut GuardChild,
    health: &mut GuardHealth,
    tracked: &mut BTreeMap<JobId, TrackedJob>,
    pending_removals: &mut BTreeMap<JobId, PendingRemoval>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
) {
    let at_ms = now_boot_ms();
    if let Some(rest) = line.strip_prefix("ready ") {
        let (mut locked, mut psi_ok, mut lock_errno) = (None, true, None::<i32>);
        for tok in rest.split_whitespace() {
            if let Some(v) = tok.strip_prefix("locked=") {
                locked = matches!(v, "true" | "false").then_some(v == "true");
            } else if let Some(v) = tok.strip_prefix("psi=") {
                psi_ok = v == "ok";
            } else if let Some(v) = tok.strip_prefix("lock_errno=") {
                lock_errno = v.parse().ok();
            }
        }
        if let Some(locked) = locked {
            child.ready = true;
            let lock_detail = (!locked).then(|| {
                let risk = "Under heavy memory pressure the guard may stall on page faults. Raise LimitMEMLOCK in the service systemd unit.";
                lock_errno.map_or_else(
                    || risk.to_owned(),
                    |c| format!("Locking failed with {}. {risk}", std::io::Error::from_raw_os_error(c)),
                )
            });
            *health = GuardHealth {
                running: true,
                locked,
                detail: (!psi_ok).then(|| {
                    "The memory guard cannot read /proc/pressure/memory and cannot act.".to_owned()
                }),
                lock_detail,
            };
            let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
        }
    } else if let Some(msg) = line.strip_prefix("psi unavailable") {
        let msg = msg.trim();
        health.detail = Some(if msg.is_empty() {
            "The memory guard cannot read /proc/pressure/memory and cannot act.".to_owned()
        } else {
            format!("{msg} The memory guard cannot act.")
        });
        let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
    } else if line.trim() == "psi ok" {
        health.detail = None;
        let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
    } else if let Some(id) = line
        .strip_prefix("paused ")
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
    {
        let id = JobId(id.as_u128());
        if let Some(job) = tracked.get_mut(&id) {
            job.paused = true;
        }
        let _ = owner_tx.send(OwnerMessage::GuardPaused { id, at_ms });
    } else if let Some(id) = line
        .strip_prefix("resumed ")
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
    {
        let id = JobId(id.as_u128());
        if let Some(job) = tracked.get_mut(&id) {
            job.paused = false;
        }
        let _ = owner_tx.send(OwnerMessage::GuardResumed { id, at_ms });
    } else if let Some(id) = line
        .strip_prefix("stopped ")
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
    {
        let id = JobId(id.as_u128());
        // Keep tracking the scope until teardown removes it so a guard crash
        // before teardown still thaws the scope.
        if let Some(job) = tracked.get_mut(&id) {
            job.stopped = true;
            job.paused = false;
        }
        let _ = owner_tx.send(OwnerMessage::GuardStopped { id, at_ms });
    } else if let Some(id) = line
        .strip_prefix("removed ")
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
    {
        let id = JobId(id.as_u128());
        let _ = owner_tx.send(OwnerMessage::GuardRemoved { id, at_ms });
        if let Some(pending) = pending_removals.remove(&id) {
            for tx in pending.acks {
                let _ = tx.send(RemoveWait::Confirmed);
            }
        }
    } else if let Some(msg) = line.strip_prefix("error ") {
        write_stderr_nonblocking(format_args!("cede: guard: {}", msg.trim()));
    }
}

fn drain_child_stdout(
    c: &mut GuardChild,
    health: &mut GuardHealth,
    tracked: &mut BTreeMap<JobId, TrackedJob>,
    pending_removals: &mut BTreeMap<JobId, PendingRemoval>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    init_tx: &mut Option<mpsc::SyncSender<GuardHealth>>,
    ready_deadline: &mut Option<Instant>,
) -> bool {
    let mut tmp = [0u8; 1024];
    loop {
        match read(&c.stdout, &mut tmp) {
            Ok(0) => return true,
            Ok(n) => {
                c.read_buf.extend_from_slice(&tmp[..n]);
                while let Some(pos) = c.read_buf.iter().position(|&b| b == b'\n') {
                    let raw: Vec<u8> = c.read_buf.drain(..=pos).collect();
                    if let Ok(line) = std::str::from_utf8(&raw) {
                        handle_guard_line(
                            line.trim_end_matches(['\r', '\n']),
                            c,
                            health,
                            tracked,
                            pending_removals,
                            owner_tx,
                        );
                    }
                }
                if c.ready
                    && let Some(tx) = init_tx.take()
                {
                    *ready_deadline = None;
                    let _ = tx.send(health.clone());
                }
            }
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return false,
            Err(_) => return true,
        }
    }
}

pub(super) fn start_guard_supervisor(
    exe: PathBuf,
    owner_tx: mpsc::Sender<OwnerMessage>,
) -> Result<(GuardHandle, GuardHealth, mpsc::Receiver<()>)> {
    start_guard_supervisor_with_timeout(exe, owner_tx, READY_TIMEOUT)
}

fn start_guard_supervisor_with_timeout(
    exe: PathBuf,
    owner_tx: mpsc::Sender<OwnerMessage>,
    ready_timeout: Duration,
) -> Result<(GuardHandle, GuardHealth, mpsc::Receiver<()>)> {
    let wake_fd = Arc::new(
        eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .context("Cannot create the guard wakeup notifier.")?,
    );
    let worker_wake = Arc::clone(&wake_fd);
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (init_tx, init_rx) = mpsc::sync_channel::<GuardHealth>(1);
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(0);
    thread::Builder::new()
        .name("cede-guard".to_owned())
        .spawn(move || {
            supervisor_loop(
                &exe,
                &cmd_rx,
                &worker_wake,
                &owner_tx,
                init_tx,
                ready_timeout,
            );
            drop(done_tx);
        })
        .context("Cannot start the memory guard supervisor thread.")?;
    let initial = init_rx.recv().unwrap_or(GuardHealth {
        running: false,
        locked: false,
        detail: Some("The memory guard did not start.".to_owned()),
        lock_detail: None,
    });
    Ok((
        GuardHandle {
            tx: cmd_tx,
            wake_fd,
            timed_out_warned: Arc::new(Mutex::new(VecDeque::new())),
        },
        initial,
        done_rx,
    ))
}

#[allow(clippy::too_many_lines)]
fn supervisor_loop(
    exe: &Path,
    cmd_rx: &mpsc::Receiver<GuardCommand>,
    wake_fd: &OwnedFd,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    init_tx: mpsc::SyncSender<GuardHealth>,
    ready_timeout: Duration,
) {
    let (mut init_tx, mut tracked, mut pending_removals, mut limiter) = (
        Some(init_tx),
        BTreeMap::new(),
        BTreeMap::<JobId, PendingRemoval>::new(),
        RestartLimiter::new(),
    );
    let (mut disabled, mut restart_at, mut next_seq) = (false, None::<Instant>, 0u64);
    let parking_tx = parking::start(parking::memory_is_short);
    let mut parked = Vec::new();
    let mut health = GuardHealth {
        running: false,
        locked: false,
        detail: None,
        lock_detail: None,
    };
    let mut child = match GuardChild::spawn(exe) {
        Ok(c) => Some(c),
        Err(err) => {
            health.detail = Some(format!("{err:#}"));
            let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
            if let Some(tx) = init_tx.take() {
                let _ = tx.send(health.clone());
            }
            restart_at = Some(Instant::now() + RESTART_BACKOFF);
            None
        }
    };
    let mut ready_deadline = child.as_ref().map(|_| Instant::now() + ready_timeout);

    loop {
        // Drain the event counter BEFORE reading the command queue so a command
        // enqueued during draining leaves a fresh wakeup for the next poll.
        let _ = read(wake_fd, &mut [0u8; 8]);
        loop {
            match cmd_rx.try_recv() {
                Ok(GuardCommand::Add {
                    id,
                    uuid,
                    scope,
                    parent,
                    kind,
                    cgroup,
                }) => {
                    let added_seq = next_seq;
                    next_seq = next_seq.saturating_add(1);
                    let job = TrackedJob {
                        added_seq,
                        uuid,
                        scope,
                        parent,
                        kind,
                        paused: false,
                        stopped: false,
                        cgroup,
                    };
                    if let Some(ref mut c) = child {
                        c.queue_add(&job);
                    }
                    tracked.insert(id, job);
                }
                Ok(GuardCommand::Remove { id, uuid, ack }) => {
                    let removed = tracked.remove(&id);
                    if let Some(ref mut c) = child {
                        let entry = pending_removals.entry(id).or_insert_with(|| {
                            c.queue_remove(uuid);
                            PendingRemoval {
                                cgroup: None,
                                acks: Vec::new(),
                            }
                        });
                        if entry.cgroup.is_none() {
                            entry.cgroup = removed.map(|job| job.cgroup);
                        }
                        if let Some(tx) = ack {
                            entry.acks.push(tx);
                        }
                    } else {
                        if let Some(job) = removed {
                            job.cgroup.thaw();
                        }
                        if let Some(tx) = ack {
                            let _ = tx.send(RemoveWait::GuardDead);
                        }
                    }
                }
                Ok(GuardCommand::Stop) | Err(TryRecvError::Disconnected) => {
                    if let Some(c) = child.take() {
                        c.stop_and_reap();
                    }
                    thaw_all(&tracked);
                    drain_pending_removals(&mut pending_removals);
                    if let Some(tx) = init_tx.take() {
                        let _ = tx.send(health);
                    }
                    return;
                }
                Err(TryRecvError::Empty) => break,
            }
        }

        if child.is_none() && !disabled && restart_at.is_some_and(|at| Instant::now() >= at) {
            restart_at = None;
            if limiter.allow(now_boot_ms()) {
                match GuardChild::spawn(exe) {
                    Ok(mut fresh) => {
                        let mut active: Vec<&TrackedJob> =
                            tracked.values().filter(|job| !job.stopped).collect();
                        active.sort_by_key(|job| job.added_seq);
                        for job in active {
                            fresh.queue_add(job);
                        }
                        child = Some(fresh);
                    }
                    Err(err) => {
                        health = GuardHealth {
                            running: false,
                            locked: false,
                            detail: Some(format!("{err:#}")),
                            lock_detail: None,
                        };
                        let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
                        restart_at = Some(Instant::now() + RESTART_BACKOFF);
                    }
                }
            } else {
                disabled = true;
                let msg = "It stopped too many times, so the service is carrying on without it.";
                write_stderr_nonblocking(format_args!(
                    "cede: The memory guard is not running. {msg}"
                ));
                health = GuardHealth {
                    running: false,
                    locked: false,
                    detail: Some(msg.to_owned()),
                    lock_detail: None,
                };
                let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
            }
        }

        // The newest job mostly resumes last. A virtual machine resumes first and keeps its memory.
        let mut paused: Vec<&TrackedJob> = (tracked.values())
            .filter(|job| job.paused && job.kind != JobKind::Vm)
            .collect();
        paused.sort_by_key(|job| job.added_seq);
        let order: Vec<u64> = paused.iter().map(|job| job.added_seq).collect();
        if order != parked {
            let _ = parking_tx.send(paused.iter().map(|job| Arc::clone(&job.cgroup)).collect());
            parked = order;
        }

        let mut child_dead = child
            .as_mut()
            .is_some_and(|c| !c.write_buf.is_empty() && !c.flush_stdin());
        if !child_dead && init_tx.is_some() && ready_deadline.is_some_and(|dl| Instant::now() >= dl)
        {
            if let Some(ref mut c) = child {
                child_dead = drain_child_stdout(
                    c,
                    &mut health,
                    &mut tracked,
                    &mut pending_removals,
                    owner_tx,
                    &mut init_tx,
                    &mut ready_deadline,
                );
            }
            if !child_dead && let Some(tx) = init_tx.take() {
                ready_deadline = None;
                health.detail = Some("It is still starting.".to_owned());
                let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
                let _ = tx.send(health.clone());
            }
        }

        if !child_dead {
            let timeout = restart_at
                .or_else(|| init_tx.is_some().then_some(ready_deadline).flatten())
                .map(|t| poll_ts(t.saturating_duration_since(Instant::now())));
            let mut fds = Vec::with_capacity(3);
            fds.push(PollFd::new(wake_fd, PollFlags::IN));
            if let Some(ref c) = child {
                fds.push(PollFd::new(&c.stdout, PollFlags::IN));
                if !c.write_buf.is_empty()
                    && let Some(ref fd) = c.stdin
                {
                    fds.push(PollFd::new(fd, PollFlags::OUT));
                }
            }
            if let Err(err) = poll(&mut fds, timeout.as_ref())
                && err != Errno::INTR
            {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            let out_ready = fds.get(1).is_some_and(|p| {
                p.revents()
                    .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            });
            let in_ready = fds
                .get(2)
                .is_some_and(|p| p.revents().intersects(PollFlags::OUT | PollFlags::ERR));
            if in_ready && child.as_mut().is_some_and(|c| !c.flush_stdin()) {
                child_dead = true;
            }
            if out_ready && let Some(ref mut c) = child {
                child_dead = drain_child_stdout(
                    c,
                    &mut health,
                    &mut tracked,
                    &mut pending_removals,
                    owner_tx,
                    &mut init_tx,
                    &mut ready_deadline,
                );
            }
        }

        if child_dead {
            if let Some(c) = child.take() {
                c.stop_and_reap();
            }
            ready_deadline = None;
            for job in tracked.values_mut() {
                job.paused = false;
            }
            thaw_all(&tracked);
            drain_pending_removals(&mut pending_removals);
            let _ = owner_tx.send(OwnerMessage::GuardDied {
                at_ms: now_boot_ms(),
            });
            health = GuardHealth {
                running: false,
                locked: false,
                detail: Some("The memory guard stopped and is restarting.".to_owned()),
                lock_detail: None,
            };
            let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
            if let Some(tx) = init_tx.take() {
                let _ = tx.send(health.clone());
            }
            restart_at = Some(Instant::now() + RESTART_BACKOFF);
        }
    }
}

#[cfg(test)]
pub(super) fn fake_guard_script(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join(format!("fake-guard-{}.sh", Uuid::new_v4()));
    // Write and chmod the script in a short child process so the multithreaded
    // test process never holds an O_WRONLY descriptor that a sibling fork()
    // could inherit and turn into ETXTBSY when GuardChild::spawn execs it.
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '#!/bin/sh\\n%s\\n' \"$2\" >\"$1\" && chmod 700 \"$1\"",
            "_",
        ])
        .arg(&path)
        .arg(body)
        .status()
        .expect("create fake guard script");
    assert!(status.success(), "create fake guard script: {status}");
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fake_cgroup(root: &Path, name: &str) -> Arc<JobCgroup> {
        let rel = format!("/fake/{name}");
        let dir = root.join(rel.trim_start_matches('/'));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        fs::write(dir.join("cgroup.freeze"), "1").unwrap();
        fs::write(dir.join("cgroup.kill"), "").unwrap();
        fs::write(dir.join("cgroup.procs"), "").unwrap();
        Arc::new(JobCgroup::open_at(root, &rel).unwrap())
    }

    #[test]
    fn remove_and_wait_delivers_prior_stop_and_waits_for_removed() {
        let dir = tempfile::tempdir().unwrap();
        let uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001);
        let id = JobId(uuid.as_u128());
        let cgroup = fake_cgroup(dir.path(), "job1");
        let script = fake_guard_script(
            dir.path(),
            &format!(
                r#"printf 'ready locked=false psi=ok\n'
while IFS= read -r line; do
  case "$line" in
    remove\ *)
      sleep 0.15
      printf 'stopped {uuid}\n'
      printf 'removed {uuid}\n'
      ;;
  esac
done"#
            ),
        );
        let (owner_tx, owner_rx) = mpsc::channel();
        let (handle, health, done_rx) = start_guard_supervisor(script, owner_tx).unwrap();
        assert!(health.running, "guard health: {health:?}");
        handle.send(GuardCommand::Add {
            id,
            uuid,
            scope: "/fake/job1".to_owned(),
            parent: None,
            kind: JobKind::Ordinary,
            cgroup: Arc::clone(&cgroup),
        });
        let started = Instant::now();
        assert_eq!(
            handle.remove_and_wait(id, uuid, &cgroup),
            RemoveWait::Confirmed
        );
        // Must have waited for the delayed `removed` reply, not returned at once.
        assert!(started.elapsed() >= Duration::from_millis(120));
        // `stopped` arrived on owner_rx BEFORE remove_and_wait returned!
        let mut saw_stopped = false;
        while let Ok(msg) = owner_rx.try_recv() {
            if matches!(msg, OwnerMessage::GuardStopped { id: sid, .. } if sid == id) {
                saw_stopped = true;
            }
        }
        assert!(
            saw_stopped,
            "expected GuardStopped before remove_and_wait returned"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("fake/job1/cgroup.freeze")).unwrap(),
            "0"
        );
        handle.send(GuardCommand::Stop);
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn remove_and_wait_ends_at_once_when_guard_dies() {
        let dir = tempfile::tempdir().unwrap();
        let uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0009);
        let id = JobId(uuid.as_u128());
        let cgroup = fake_cgroup(dir.path(), "dead1");
        let script = fake_guard_script(
            dir.path(),
            r#"printf 'ready locked=false psi=ok\n'
while IFS= read -r line; do
  case "$line" in
    remove\ *) exit 1 ;;
  esac
done"#,
        );
        let (owner_tx, _owner_rx) = mpsc::channel();
        let (handle, health, done_rx) = start_guard_supervisor(script, owner_tx).unwrap();
        assert!(health.running, "guard health: {health:?}");
        handle.send(GuardCommand::Add {
            id,
            uuid,
            scope: "/fake/dead1".to_owned(),
            parent: None,
            kind: JobKind::Ordinary,
            cgroup: Arc::clone(&cgroup),
        });
        let started = Instant::now();
        assert_eq!(
            handle.remove_and_wait(id, uuid, &cgroup),
            RemoveWait::GuardDead
        );
        // Must end right away when guard dies, well before the 1 s bound.
        assert!(started.elapsed() < Duration::from_millis(500));
        let freeze_val = fs::read_to_string(dir.path().join("fake/dead1/cgroup.freeze")).unwrap();
        assert!(
            !freeze_val.is_empty() && freeze_val.bytes().all(|b| b == b'0'),
            "expected thawed cgroup.freeze, got {freeze_val:?}"
        );
        handle.send(GuardCommand::Stop);
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn restart_readds_in_original_add_order_and_skips_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("adds.log");
        let count = dir.path().join("runs");
        // Choose UUIDs whose numeric order is REVERSE of add order!
        let u_first = Uuid::from_u128(0xffff_ffff_ffff_4000_8000_0000_0000_0003);
        let u_stopped = Uuid::from_u128(0x8888_8888_8888_4000_8000_0000_0000_0002);
        let u_last = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001);
        let cg1 = fake_cgroup(dir.path(), "j1");
        let cg2 = fake_cgroup(dir.path(), "j2");
        let cg3 = fake_cgroup(dir.path(), "j3");
        let u_vm = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0000);
        let cg4 = fake_cgroup(dir.path(), "j4");
        let script = fake_guard_script(
            dir.path(),
            &format!(
                r#"printf 'ready locked=false psi=ok\n'
if [ ! -f '{count}' ]; then
  touch '{count}'
  seen=0
  while IFS= read -r line; do
    seen=$((seen + 1))
    if [ "$seen" -eq 4 ]; then
      printf 'stopped {u_stopped}\n'
      exit 1
    fi
  done
else
  while IFS= read -r line; do
    printf '%s\n' "$line" >>'{log}'
  done
fi"#,
                count = count.display(),
                log = log.display(),
            ),
        );
        let (owner_tx, _owner_rx) = mpsc::channel();
        let (handle, _, done_rx) = start_guard_supervisor(script, owner_tx).unwrap();
        for (u, scope, cg, kind, parent) in [
            (u_first, "/fake/j1", &cg1, JobKind::Ordinary, None),
            (u_stopped, "/fake/j2", &cg2, JobKind::Ordinary, None),
            (u_last, "/fake/j3", &cg3, JobKind::Adopted, None),
            (u_vm, "/fake/j4", &cg4, JobKind::Vm, Some(u_first)),
        ] {
            handle.send(GuardCommand::Add {
                id: JobId(u.as_u128()),
                uuid: u,
                scope: scope.to_owned(),
                parent,
                kind,
                cgroup: Arc::clone(cg),
            });
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let lines = loop {
            if let Ok(text) = fs::read_to_string(&log) {
                let got: Vec<String> = text.lines().map(str::to_owned).collect();
                if got.len() >= 3 {
                    break got;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for restart re-adds"
            );
            thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            lines,
            vec![
                format!("add {u_first} /fake/j1"),
                format!("add {u_last} /fake/j3 adopted"),
                format!("add {u_vm} /fake/j4 vm {u_first}"),
            ]
        );
        // Stopped job was also thawed when guard died!
        assert_eq!(
            fs::read_to_string(dir.path().join("fake/j2/cgroup.freeze")).unwrap(),
            "0"
        );
        handle.send(GuardCommand::Stop);
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn remove_and_wait_times_out_in_1s_and_warns_once() {
        let dir = tempfile::tempdir().unwrap();
        let uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_00aa);
        let id = JobId(uuid.as_u128());
        let cgroup = fake_cgroup(dir.path(), "hung1");
        let script = fake_guard_script(
            dir.path(),
            r#"printf 'ready locked=false psi=ok\n'
while IFS= read -r line; do
  case "$line" in
    remove\ *) sleep 5 ;;
  esac
done"#,
        );
        let (owner_tx, _owner_rx) = mpsc::channel();
        let (handle, health, done_rx) = start_guard_supervisor(script, owner_tx).unwrap();
        assert!(health.running, "guard health: {health:?}");
        handle.send(GuardCommand::Add {
            id,
            uuid,
            scope: "/fake/hung1".to_owned(),
            parent: None,
            kind: JobKind::Ordinary,
            cgroup: Arc::clone(&cgroup),
        });
        let started = Instant::now();
        assert_eq!(
            handle.remove_and_wait(id, uuid, &cgroup),
            RemoveWait::TimedOut
        );
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert_eq!(
            fs::read_to_string(dir.path().join("fake/hung1/cgroup.freeze")).unwrap(),
            "0"
        );
        // Second timeout for the same job ID must not print again.
        assert!(!handle.warn_timeout_once(id, uuid));
        handle.send(GuardCommand::Stop);
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn guard_stderr_queue_drops_overflow_while_writer_blocks_on_full_pipe() {
        let (rd, wr) = std::io::pipe().unwrap();
        let orig = fcntl_getfl(&wr).unwrap();
        assert!(!orig.contains(OFlags::NONBLOCK));
        fcntl_setfl(&wr, orig | OFlags::NONBLOCK).unwrap();
        let mut fill_bytes = 0usize;
        while let Ok(n) = write(&wr, &[b'x'; 4096]) {
            fill_bytes += n;
        }
        fcntl_setfl(&wr, orig).unwrap();
        assert!(!fcntl_getfl(&wr).unwrap().contains(OFlags::NONBLOCK));

        let wr_check = wr.try_clone().unwrap();
        let (blocking_tx, blocking_rx) = mpsc::sync_channel::<()>(1);
        let queue = StderrQueue::spawn(4, move |mut line| {
            line.push('\n');
            let _ = blocking_tx.try_send(());
            let _ = write(&wr, line.as_bytes());
        })
        .unwrap();

        assert!(queue.push("warn-0".to_owned()));
        assert!(blocking_rx.recv_timeout(Duration::from_secs(2)).is_ok());
        let mut accepted = 1usize;
        for i in 1..32 {
            if queue.push(format!("warn-{i}")) {
                accepted += 1;
            }
        }
        let mut pfd = [PollFd::new(&wr_check, PollFlags::OUT)];
        assert_eq!(poll(&mut pfd, Some(&Timespec::default())), Ok(0));
        assert!((4..=5).contains(&accepted), "accepted={accepted}");
        assert!(!fcntl_getfl(&wr_check).unwrap().contains(OFlags::NONBLOCK));
        drop(queue);
        drop(wr_check);

        // Drain the pre-filled bytes plus the accepted warnings within a deadline.
        fcntl_setfl(&rd, fcntl_getfl(&rd).unwrap() | OFlags::NONBLOCK).unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            match read(&rd, &mut buf) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(Errno::AGAIN | Errno::INTR) => thread::sleep(Duration::from_millis(5)),
                Err(err) => panic!("read pipe: {err}"),
            }
        }
        let tail = std::str::from_utf8(&received[fill_bytes..]).unwrap();
        let expected: Vec<String> = (0..accepted).map(|i| format!("warn-{i}")).collect();
        let got: Vec<String> = tail.lines().map(str::to_owned).collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn slow_starting_guard_reports_starting_detail_then_becomes_running() {
        let dir = tempfile::tempdir().unwrap();
        let allow = dir.path().join("allow");
        let script = fake_guard_script(
            dir.path(),
            &format!(
                "n=0\nwhile [ ! -f '{}' ] && [ $n -lt 500 ]; do sleep 0.01; n=$((n+1)); done\n\
                 printf 'ready locked=false psi=ok\\n'\nwhile IFS= read -r _; do :; done",
                allow.display()
            ),
        );
        let (owner_tx, owner_rx) = mpsc::channel();
        let (handle, health, done_rx) =
            start_guard_supervisor_with_timeout(script, owner_tx, Duration::from_millis(40))
                .unwrap();
        assert!(!health.running, "expected not ready yet: {health:?}");
        assert_eq!(health.detail.as_deref(), Some("It is still starting."));
        fs::write(&allow, "").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_running = false;
        while Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            match owner_rx.recv_timeout(left) {
                Ok(OwnerMessage::GuardHealth(h)) if h.running && h.detail.is_none() => {
                    saw_running = true;
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(saw_running, "slow guard never transitioned to running");
        handle.send(GuardCommand::Stop);
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn shared_pipe_writer_does_not_block_guard_warning() {
        let (rd, wr) = std::io::pipe().unwrap();
        let wr_fill = wr.try_clone().unwrap();
        let wr_check = wr.try_clone().unwrap();
        let orig = fcntl_getfl(&wr).unwrap();
        assert!(!orig.contains(OFlags::NONBLOCK));
        fcntl_setfl(&wr, orig | OFlags::NONBLOCK).unwrap();
        while write(&wr, &[b'x'; 4096]).is_ok() {}
        fcntl_setfl(&wr, orig).unwrap();

        let (writer_tx, writer_rx) = mpsc::sync_channel::<()>(1);
        let queue = StderrQueue::spawn(4, move |mut line| {
            line.push('\n');
            let _ = writer_tx.try_send(());
            let _ = write(&wr, line.as_bytes());
        })
        .unwrap();
        let (fill_tx, fill_rx) = mpsc::sync_channel::<()>(0);
        let filler = thread::spawn(move || {
            let _ = write(&wr_fill, &[b'f'; 4096]);
            drop(fill_tx);
        });
        assert!(queue.push("warn-0".to_owned()));
        assert!(writer_rx.recv_timeout(Duration::from_secs(2)).is_ok());
        assert!((1..32).any(|i| !queue.push(format!("warn-{i}"))));
        let mut pfd = [PollFd::new(&wr_check, PollFlags::OUT)];
        assert_eq!(poll(&mut pfd, Some(&Timespec::default())), Ok(0));
        assert!(!fcntl_getfl(&wr_check).unwrap().contains(OFlags::NONBLOCK));
        drop((rd, queue, wr_check));
        let disc = Err(mpsc::RecvTimeoutError::Disconnected);
        assert_eq!(fill_rx.recv_timeout(Duration::from_secs(2)), disc);
        filler.join().unwrap();
    }

    #[test]
    fn stderr_queue_retries_spawn_after_initial_failure() {
        let slot = Mutex::new(None);
        assert!(!push_stderr_slot(&slot, "first".to_owned(), || None));
        let (tx, rx) = mpsc::channel();
        let ok = push_stderr_slot(&slot, "second".to_owned(), move || {
            StderrQueue::spawn(4, move |l| {
                let _ = tx.send(l);
            })
        });
        assert!(ok);
        assert!(push_stderr_slot(&slot, "third".to_owned(), || panic!(
            "must reuse started writer"
        )));
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "second");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "third");
    }
}

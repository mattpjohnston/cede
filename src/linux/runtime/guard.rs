//! Supervise the `cede __guard` child process off the owner thread.
use super::{OwnerMessage, boottime_nanos};
use crate::{linux::cgroup::JobCgroup, view::GuardHealth};
use anyhow::{Context, Result};
use cede::{guard::RestartLimiter, scheduler::JobId};
use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, eventfd, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::{Errno, read, write},
    process::{Pid, Signal, kill_process},
    time::Timespec,
};
use std::{
    collections::{BTreeMap, VecDeque},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        mpsc::{self, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const RESTART_BACKOFF: Duration = Duration::from_millis(100);
const READY_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) enum GuardCommand {
    Add {
        id: JobId,
        uuid: Uuid,
        scope: String,
        parent: Option<Uuid>,
        cgroup: Arc<JobCgroup>,
    },
    Remove {
        id: JobId,
        uuid: Uuid,
    },
    Stop,
}

pub(super) struct GuardHandle {
    tx: mpsc::Sender<GuardCommand>,
    wake_fd: OwnedFd,
}

impl GuardHandle {
    pub(super) fn send(&self, cmd: GuardCommand) {
        let _ = self.tx.send(cmd);
        let _ = write(&self.wake_fd, &1u64.to_ne_bytes());
    }
}

struct TrackedJob {
    uuid: Uuid,
    scope: String,
    parent: Option<Uuid>,
    cgroup: Arc<JobCgroup>,
}

struct GuardChild {
    child: Child,
    stdin: Option<OwnedFd>,
    stdout: OwnedFd,
    write_buf: VecDeque<u8>,
    read_buf: Vec<u8>,
    ready: bool,
    psi_ok: bool,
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
            psi_ok: true,
        })
    }

    fn queue_add(&mut self, job: &TrackedJob) {
        let line = match job.parent {
            Some(p) => format!("add {} {} {p}\n", job.uuid, job.scope),
            None => format!("add {} {}\n", job.uuid, job.scope),
        };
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
    owner_tx: &mpsc::Sender<OwnerMessage>,
) {
    let at_ms = now_boot_ms();
    if let Some(rest) = line.strip_prefix("ready ") {
        let (mut locked, mut psi_ok) = (None, true);
        for tok in rest.split_whitespace() {
            if let Some(v) = tok.strip_prefix("locked=") {
                locked = matches!(v, "true" | "false").then_some(v == "true");
            } else if let Some(v) = tok.strip_prefix("psi=") {
                psi_ok = v == "ok";
            }
        }
        if let Some(locked) = locked {
            (child.ready, child.psi_ok) = (true, psi_ok);
            *health = GuardHealth {
                running: true,
                locked,
                detail: (!psi_ok).then(|| {
                    "The memory guard cannot read /proc/pressure/memory and does nothing."
                        .to_owned()
                }),
            };
            let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
        }
    } else if let Some(id) = line
        .strip_prefix("paused ")
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
    {
        let _ = owner_tx.send(OwnerMessage::GuardPaused {
            id: JobId(id.as_u128()),
            at_ms,
        });
    } else if let Some(id) = line
        .strip_prefix("resumed ")
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
    {
        let _ = owner_tx.send(OwnerMessage::GuardResumed {
            id: JobId(id.as_u128()),
            at_ms,
        });
    } else if let Some(id) = line
        .strip_prefix("stopped ")
        .and_then(|s| Uuid::parse_str(s.trim()).ok())
    {
        let id = JobId(id.as_u128());
        tracked.remove(&id);
        let _ = owner_tx.send(OwnerMessage::GuardStopped { id, at_ms });
    } else if let Some(msg) = line.strip_prefix("error ") {
        let msg = msg.trim();
        if child.psi_ok {
            eprintln!("cede: guard: {msg}");
        } else {
            health.detail = Some(format!("{msg} The memory guard does nothing."));
            let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
        }
    }
}

pub(super) fn start_guard_supervisor(
    exe: PathBuf,
    owner_tx: mpsc::Sender<OwnerMessage>,
) -> Result<(GuardHandle, GuardHealth, mpsc::Receiver<()>)> {
    let wake_fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
        .context("Cannot create the guard wakeup notifier.")?;
    let worker_wake = wake_fd
        .try_clone()
        .context("Cannot clone the guard wakeup notifier.")?;
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (init_tx, init_rx) = mpsc::sync_channel::<GuardHealth>(1);
    let (done_tx, done_rx) = mpsc::sync_channel::<()>(0);
    thread::Builder::new()
        .name("cede-guard".to_owned())
        .spawn(move || {
            supervisor_loop(&exe, &cmd_rx, &worker_wake, &owner_tx, init_tx);
            drop(done_tx);
        })
        .context("Cannot start the memory guard supervisor thread.")?;
    let initial = init_rx.recv().unwrap_or(GuardHealth {
        running: false,
        locked: false,
        detail: Some("The memory guard did not start.".to_owned()),
    });
    Ok((
        GuardHandle {
            tx: cmd_tx,
            wake_fd,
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
) {
    let (mut init_tx, mut tracked, mut limiter) =
        (Some(init_tx), BTreeMap::new(), RestartLimiter::new());
    let (mut disabled, mut restart_at) = (false, None::<Instant>);
    let mut health = GuardHealth {
        running: false,
        locked: false,
        detail: None,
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
    let mut ready_deadline = child.as_ref().map(|_| Instant::now() + READY_TIMEOUT);

    loop {
        loop {
            match cmd_rx.try_recv() {
                Ok(GuardCommand::Add {
                    id,
                    uuid,
                    scope,
                    parent,
                    cgroup,
                }) => {
                    let job = TrackedJob {
                        uuid,
                        scope,
                        parent,
                        cgroup,
                    };
                    if let Some(ref mut c) = child {
                        c.queue_add(&job);
                    }
                    tracked.insert(id, job);
                }
                Ok(GuardCommand::Remove { id, uuid }) => {
                    if let Some(removed) = tracked.remove(&id) {
                        removed.cgroup.thaw();
                    }
                    if let Some(ref mut c) = child {
                        c.queue_remove(uuid);
                    }
                }
                Ok(GuardCommand::Stop) | Err(TryRecvError::Disconnected) => {
                    if let Some(c) = child.take() {
                        c.stop_and_reap();
                    }
                    thaw_all(&tracked);
                    if let Some(tx) = init_tx.take() {
                        let _ = tx.send(health);
                    }
                    return;
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        let _ = read(wake_fd, &mut [0u8; 8]);

        if child.is_none() && !disabled && restart_at.is_some_and(|at| Instant::now() >= at) {
            restart_at = None;
            if limiter.allow(now_boot_ms()) {
                match GuardChild::spawn(exe) {
                    Ok(mut fresh) => {
                        for job in tracked.values() {
                            fresh.queue_add(job);
                        }
                        ready_deadline = Some(Instant::now() + READY_TIMEOUT);
                        child = Some(fresh);
                    }
                    Err(err) => {
                        health = GuardHealth {
                            running: false,
                            locked: false,
                            detail: Some(format!("{err:#}")),
                        };
                        let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
                        restart_at = Some(Instant::now() + RESTART_BACKOFF);
                    }
                }
            } else {
                disabled = true;
                let msg = "It stopped too many times, so the service is carrying on without it.";
                eprintln!("cede: The memory guard is not running. {msg}");
                health = GuardHealth {
                    running: false,
                    locked: false,
                    detail: Some(msg.to_owned()),
                };
                let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
            }
        }

        let mut child_dead = child
            .as_mut()
            .is_some_and(|c| !c.write_buf.is_empty() && !c.flush_stdin());
        if let Some(dl) = ready_deadline
            && Instant::now() >= dl
            && let Some(tx) = init_tx.take()
        {
            ready_deadline = None;
            let _ = tx.send(health.clone());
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
                let mut tmp = [0u8; 1024];
                loop {
                    match read(&c.stdout, &mut tmp) {
                        Ok(0) => {
                            child_dead = true;
                            break;
                        }
                        Ok(n) => {
                            c.read_buf.extend_from_slice(&tmp[..n]);
                            while let Some(pos) = c.read_buf.iter().position(|&b| b == b'\n') {
                                let raw: Vec<u8> = c.read_buf.drain(..=pos).collect();
                                if let Ok(line) = std::str::from_utf8(&raw) {
                                    handle_guard_line(
                                        line.trim_end_matches(['\r', '\n']),
                                        c,
                                        &mut health,
                                        &mut tracked,
                                        owner_tx,
                                    );
                                }
                            }
                            if c.ready
                                && let Some(tx) = init_tx.take()
                            {
                                ready_deadline = None;
                                let _ = tx.send(health.clone());
                            }
                        }
                        Err(Errno::INTR) => {}
                        Err(Errno::AGAIN) => break,
                        Err(_) => {
                            child_dead = true;
                            break;
                        }
                    }
                }
            }
        }

        if child_dead {
            if let Some(c) = child.take() {
                c.stop_and_reap();
            }
            ready_deadline = None;
            thaw_all(&tracked);
            let _ = owner_tx.send(OwnerMessage::GuardDied {
                at_ms: now_boot_ms(),
            });
            health = GuardHealth {
                running: false,
                locked: false,
                detail: Some("The memory guard stopped and is restarting.".to_owned()),
            };
            let _ = owner_tx.send(OwnerMessage::GuardHealth(health.clone()));
            if let Some(tx) = init_tx.take() {
                let _ = tx.send(health.clone());
            }
            restart_at = Some(Instant::now() + RESTART_BACKOFF);
        }
    }
}

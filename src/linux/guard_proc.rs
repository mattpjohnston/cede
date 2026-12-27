//! Hidden single-threaded `cede __guard` child process.
//! Locks memory before reporting ready, reads `/proc/pressure/memory` every
//! 100 ms, and controls only verified Cede job scopes.
use super::scope;
use anyhow::Result;
use cede::{
    guard::{GuardAction, GuardState, MIN_STOP_BYTES, PsiWindow, TICK_MS, parse_psi_full_total_us},
    scheduler::JobId,
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl, open, openat},
    io::{Errno, pread, read, write},
    mm::{MlockAllFlags, mlockall},
    net::{AddressFamily, SocketFlags, SocketType, socketpair},
    process::getuid,
    stdio::{stdin, stdout},
    time::{ClockId, Timespec, clock_gettime},
};
use std::{
    collections::VecDeque,
    fmt::Write as _,
    os::fd::{BorrowedFd, OwnedFd},
    path::Path,
};
use uuid::Uuid;

const MAX_GUARD_JOBS: usize = 128;
const MAX_LINE_BYTES: usize = 256;
const MAX_IN_LINE: usize = 512;
const IN_BUF_SIZE: usize = 4096;
const MAX_NORMAL_OUT: usize = 256;
const MAX_CRITICAL_OUT: usize = MAX_GUARD_JOBS + 4;

fn now_ms() -> u64 {
    let ts = clock_gettime(ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000).saturating_add(nanos / 1_000_000)
}

fn set_nonblock(fd: BorrowedFd<'_>) -> Result<()> {
    fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OutLine {
    buf: [u8; MAX_LINE_BYTES],
    len: usize,
}

impl OutLine {
    fn from_str(text: &str) -> Self {
        let mut buf = [0u8; MAX_LINE_BYTES];
        let mut len = 0;
        for &b in text.as_bytes() {
            if len + 1 >= MAX_LINE_BYTES {
                break;
            }
            buf[len] = if matches!(b, b'\n' | b'\r') { b' ' } else { b };
            len += 1;
        }
        buf[len] = b'\n';
        Self { buf, len: len + 1 }
    }
}

struct OutQueue {
    critical: VecDeque<OutLine>,
    normal: VecDeque<OutLine>,
    active: OutLine,
    pos: usize,
}

impl OutQueue {
    fn new() -> Self {
        Self {
            critical: VecDeque::with_capacity(MAX_CRITICAL_OUT),
            normal: VecDeque::with_capacity(MAX_NORMAL_OUT),
            active: OutLine {
                buf: [0; MAX_LINE_BYTES],
                len: 0,
            },
            pos: 0,
        }
    }
    fn has_pending(&self) -> bool {
        self.pos < self.active.len || !self.critical.is_empty() || !self.normal.is_empty()
    }
    fn push_critical(&mut self, text: &str) {
        if self.critical.len() < MAX_CRITICAL_OUT {
            self.critical.push_back(OutLine::from_str(text));
        }
    }
    fn push_normal(&mut self, text: &str) {
        let line = OutLine::from_str(text);
        if self.normal.contains(&line) {
            return;
        }
        if self.normal.len() == MAX_NORMAL_OUT {
            let _ = self.normal.pop_front();
        }
        self.normal.push_back(line);
    }
    fn flush(&mut self, out_fd: BorrowedFd<'_>) -> std::result::Result<(), ()> {
        loop {
            if self.pos >= self.active.len {
                let Some(next) = self
                    .critical
                    .pop_front()
                    .or_else(|| self.normal.pop_front())
                else {
                    return Ok(());
                };
                (self.active, self.pos) = (next, 0);
            }
            match write(out_fd, &self.active.buf[self.pos..self.active.len]) {
                Ok(0) => return Err(()),
                Ok(n) => self.pos += n,
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(_) => return Err(()),
            }
        }
    }
}

struct JobHandles {
    id: JobId,
    freeze: OwnedFd,
    kill: OwnedFd,
    mem_current: OwnedFd,
}

struct GuardHandles(Vec<JobHandles>);

impl GuardHandles {
    fn new() -> Self {
        Self(Vec::with_capacity(MAX_GUARD_JOBS))
    }
    fn find(&self, id: JobId) -> Option<&JobHandles> {
        self.0.iter().find(|j| j.id == id)
    }
    fn open_and_insert(
        &mut self,
        id: JobId,
        cgroup_path: &str,
    ) -> std::result::Result<(), &'static str> {
        if self.find(id).is_some() {
            return Ok(());
        }
        if self.0.len() >= MAX_GUARD_JOBS {
            return Err("Guard tracked job limit reached.");
        }
        let rel = cgroup_path
            .strip_prefix('/')
            .ok_or("Invalid cgroup path.")?;
        let dir = open(
            Path::new("/sys/fs/cgroup").join(rel),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "Cannot open job cgroup directory.")?;
        let ctl = |name, flags, err| {
            openat(&dir, name, flags | OFlags::CLOEXEC, Mode::empty()).map_err(|_| err)
        };
        let freeze = ctl(
            "cgroup.freeze",
            OFlags::WRONLY,
            "Cannot open cgroup.freeze.",
        )?;
        let kill = ctl("cgroup.kill", OFlags::WRONLY, "Cannot open cgroup.kill.")?;
        let mem_current = ctl(
            "memory.current",
            OFlags::RDONLY,
            "Cannot open memory.current.",
        )?;
        self.0.push(JobHandles {
            id,
            freeze,
            kill,
            mem_current,
        });
        Ok(())
    }
    fn freeze(&self, id: JobId) -> bool {
        self.find(id)
            .is_some_and(|j| write(&j.freeze, b"1").is_ok())
    }
    fn thaw(&self, id: JobId) {
        if let Some(j) = self.find(id) {
            let _ = write(&j.freeze, b"0");
        }
    }
    fn kill_and_remove(&mut self, id: JobId) {
        if let Some(pos) = self.0.iter().position(|j| j.id == id) {
            let job = self.0.remove(pos);
            let _ = write(&job.kill, b"1");
            let _ = write(&job.freeze, b"0");
        }
    }
    fn remove_and_thaw(&mut self, id: JobId, thaw_first: bool) {
        if let Some(pos) = self.0.iter().position(|j| j.id == id) {
            let job = self.0.remove(pos);
            if thaw_first {
                let _ = write(&job.freeze, b"0");
            }
        }
    }
    fn memory_current(&self, id: JobId) -> u64 {
        let Some(job) = self.find(id) else { return 0 };
        let mut buf = [0u8; 64];
        pread(&job.mem_current, &mut buf, 0)
            .ok()
            .and_then(|n| std::str::from_utf8(&buf[..n]).ok()?.trim().parse().ok())
            .unwrap_or(0)
    }
    fn thaw_all(&self) {
        for job in &self.0 {
            let _ = write(&job.freeze, b"0");
        }
    }
}

impl Drop for GuardHandles {
    fn drop(&mut self) {
        self.thaw_all();
    }
}

#[cfg(debug_assertions)]
mod test_override {
    use serde::Deserialize;
    use std::{env, fs, path::PathBuf};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Val<T> {
        Err { error: String },
        Ok(T),
    }
    #[derive(Deserialize, Default)]
    struct FileOverrides {
        guard_stall_pct: Option<Val<f64>>,
        guard_min_stop_bytes: Option<u64>,
    }
    pub enum StallOverride {
        None,
        Pct(u8),
        Unavailable(String),
    }
    pub struct OverrideState(Option<PathBuf>);
    impl OverrideState {
        pub fn from_env() -> Self {
            Self(env::var_os("CEDE_TEST_HOST_READINGS").map(PathBuf::from))
        }
        pub fn read(&self) -> (StallOverride, Option<u64>) {
            let Some(parsed) = self
                .0
                .as_ref()
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| serde_json::from_str::<FileOverrides>(&s).ok())
            else {
                return (StallOverride::None, None);
            };
            let stall = match parsed.guard_stall_pct {
                None => StallOverride::None,
                Some(Val::Err { error }) => StallOverride::Unavailable(error),
                Some(Val::Ok(v)) if v.is_finite() && (0.0..=100.0).contains(&v) =>
                {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    StallOverride::Pct(v.round() as u8)
                }
                Some(Val::Ok(_)) => {
                    StallOverride::Unavailable("Invalid test stall reading.".to_owned())
                }
            };
            (stall, parsed.guard_min_stop_bytes)
        }
    }
}

struct SigTermPipe {
    read_fd: OwnedFd,
    sig_id: signal_hook::SigId,
}
impl SigTermPipe {
    fn install() -> Result<Self> {
        let (read_fd, write_fd) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        let sig_id =
            signal_hook::low_level::pipe::register(signal_hook::consts::SIGTERM, write_fd)?;
        Ok(Self { read_fd, sig_id })
    }
}
impl Drop for SigTermPipe {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.sig_id);
    }
}

fn fmt_id(buf: &mut String, prefix: &str, id: JobId) {
    buf.clear();
    let _ = write!(buf, "{prefix} {}", Uuid::from_u128(id.0));
}

fn handle_cmd(
    line: &str,
    owner_uid: u32,
    state: &mut GuardState,
    handles: &mut GuardHandles,
    out: &mut OutQueue,
    buf: &mut String,
) {
    let mut parts = line.split_whitespace();
    match parts.next() {
        None => {}
        Some("add") => {
            let (Some(id_s), Some(path)) = (parts.next(), parts.next()) else {
                return out.push_normal("error Invalid add command.");
            };
            let parent_s = parts.next();
            if parts.next().is_some() {
                return out.push_normal("error Invalid add command.");
            }
            let Ok(uuid) = Uuid::parse_str(id_s) else {
                return out.push_normal("error Invalid job ID.");
            };
            let parent = match parent_s {
                None => None,
                Some(ps) => match Uuid::parse_str(ps) {
                    Ok(pu) => Some(JobId(pu.as_u128())),
                    Err(_) => return out.push_normal("error Invalid parent job ID."),
                },
            };
            if !scope::is_job_scope_cgroup(path, owner_uid, uuid) {
                return out.push_normal("error Rejected non-job cgroup path.");
            }
            let id = JobId(uuid.as_u128());
            if let Err(msg) = handles.open_and_insert(id, path) {
                buf.clear();
                let _ = write!(buf, "error {msg}");
                return out.push_normal(buf);
            }
            if let Some(GuardAction::Pause(pid)) = state.add_job(id, parent) {
                if handles.freeze(pid) {
                    fmt_id(buf, "paused", pid);
                    out.push_normal(buf);
                } else {
                    let _ = state.remove_job(pid);
                    handles.remove_and_thaw(pid, false);
                }
            }
        }
        Some("remove") => {
            let (Some(id_s), None) = (parts.next(), parts.next()) else {
                return out.push_normal("error Invalid remove command.");
            };
            let Ok(uuid) = Uuid::parse_str(id_s) else {
                return out.push_normal("error Invalid job ID.");
            };
            let id = JobId(uuid.as_u128());
            let was_paused = state.remove_job(id);
            handles.remove_and_thaw(id, was_paused);
        }
        Some(_) => out.push_normal("error Unknown guard command."),
    }
}

#[allow(clippy::too_many_lines)]
pub fn run() -> Result<u8> {
    let uid = getuid().as_raw();
    let (in_fd, out_fd) = (stdin(), stdout());
    set_nonblock(in_fd)?;
    set_nonblock(out_fd)?;
    let sigterm = SigTermPipe::install()?;

    let (mut psi_fd, mut psi_err) = match open(
        "/proc/pressure/memory",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => (Some(fd), None),
        Err(Errno::NOENT) => (
            None,
            Some("/proc/pressure/memory is not available on this kernel.".to_owned()),
        ),
        Err(err) => (
            None,
            Some(format!("Cannot read /proc/pressure/memory: {err}.")),
        ),
    };

    #[cfg(debug_assertions)]
    let overrides = test_override::OverrideState::from_env();
    #[cfg(debug_assertions)]
    match overrides.read().0 {
        test_override::StallOverride::None => {}
        test_override::StallOverride::Pct(_) => psi_err = None,
        test_override::StallOverride::Unavailable(msg) => {
            psi_fd = None;
            psi_err = Some(msg);
        }
    }

    // Pre-allocate all working buffers before locking memory.
    let mut state = GuardState::with_capacity(MAX_GUARD_JOBS, MIN_STOP_BYTES);
    let mut handles = GuardHandles::new();
    let mut psi_window = PsiWindow::new();
    let mut out = OutQueue::new();
    let mut actions = Vec::with_capacity(MAX_GUARD_JOBS);
    let (mut in_buf, mut in_len, mut discard) = ([0u8; IN_BUF_SIZE], 0usize, false);
    let mut psi_buf = [0u8; 512];
    let mut fmt_buf = String::with_capacity(MAX_LINE_BYTES);

    let locked =
        mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT).is_ok();
    let psi_tag = if psi_err.is_none() {
        "ok"
    } else {
        "unavailable"
    };
    let _ = write!(fmt_buf, "ready locked={locked} psi={psi_tag}");
    out.push_critical(&fmt_buf);
    if let Some(ref msg) = psi_err {
        fmt_buf.clear();
        let _ = write!(fmt_buf, "error {msg}");
        out.push_normal(&fmt_buf);
    }
    if out.flush(out_fd).is_err() {
        return Ok(0);
    }

    let (mut next_tick, mut psi_reported_err) = (now_ms(), psi_err.is_some());
    loop {
        let wait_ms = next_tick.saturating_sub(now_ms()).min(TICK_MS);
        let timeout = Timespec {
            tv_sec: i64::try_from(wait_ms / 1_000).unwrap_or(0),
            tv_nsec: i64::try_from((wait_ms % 1_000) * 1_000_000).unwrap_or(0),
        };
        let mut fds = [
            PollFd::new(&in_fd, PollFlags::IN),
            PollFd::new(&sigterm.read_fd, PollFlags::IN),
            PollFd::new(&out_fd, PollFlags::OUT),
        ];
        let nfds = if out.has_pending() { 3 } else { 2 };
        if let Err(err) = poll(&mut fds[..nfds], Some(&timeout))
            && err != Errno::INTR
        {
            break;
        }
        if fds[1].revents().intersects(PollFlags::IN) {
            break;
        }
        if nfds == 3
            && fds[2].revents().intersects(PollFlags::OUT | PollFlags::ERR)
            && out.flush(out_fd).is_err()
        {
            break;
        }
        if fds[0]
            .revents()
            .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
        {
            let mut eof = false;
            loop {
                if in_len == in_buf.len() {
                    (discard, in_len) = (true, 0);
                }
                match read(in_fd, &mut in_buf[in_len..]) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        in_len += n;
                        let mut start = 0;
                        while let Some(rel) = in_buf[start..in_len].iter().position(|&b| b == b'\n')
                        {
                            let end = start + rel;
                            if discard || rel > MAX_IN_LINE {
                                out.push_normal("error Guard command line too long.");
                                discard = false;
                            } else if let Ok(line) = std::str::from_utf8(&in_buf[start..end]) {
                                handle_cmd(
                                    line.trim_end_matches('\r'),
                                    uid,
                                    &mut state,
                                    &mut handles,
                                    &mut out,
                                    &mut fmt_buf,
                                );
                            } else {
                                out.push_normal("error Non-UTF-8 guard command.");
                            }
                            start = end + 1;
                        }
                        if start > 0 {
                            in_buf.copy_within(start..in_len, 0);
                            in_len -= start;
                        }
                    }
                    Err(Errno::INTR) => {}
                    Err(Errno::AGAIN) => break,
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }
            if out.flush(out_fd).is_err() || eof {
                break;
            }
        }

        let tick_now = now_ms();
        if tick_now < next_tick {
            continue;
        }
        next_tick = tick_now.saturating_add(TICK_MS);
        let (mut stall_pct, mut used_override) = (None, false);
        #[cfg(debug_assertions)]
        {
            let (ov_stall, ov_min) = overrides.read();
            state.set_min_stop_bytes(ov_min.unwrap_or(MIN_STOP_BYTES));
            match ov_stall {
                test_override::StallOverride::None => {}
                test_override::StallOverride::Pct(p) => {
                    (stall_pct, used_override) = (Some(p), true);
                }
                test_override::StallOverride::Unavailable(msg) => {
                    used_override = true;
                    if !psi_reported_err {
                        psi_reported_err = true;
                        fmt_buf.clear();
                        let _ = write!(fmt_buf, "error {msg}");
                        out.push_normal(&fmt_buf);
                    }
                }
            }
        }
        if !used_override && let Some(ref fd) = psi_fd {
            if let Some(total) = pread(fd, &mut psi_buf, 0)
                .ok()
                .and_then(|n| parse_psi_full_total_us(std::str::from_utf8(&psi_buf[..n]).ok()?))
            {
                stall_pct = psi_window.push(tick_now, total);
            } else if !psi_reported_err {
                psi_reported_err = true;
                out.push_normal("error Cannot read /proc/pressure/memory.");
            }
        }
        actions.clear();
        state.tick_into(
            tick_now,
            stall_pct,
            |id| handles.memory_current(id),
            &mut actions,
        );
        for action in actions.drain(..) {
            match action {
                GuardAction::Pause(id) if handles.freeze(id) => {
                    fmt_id(&mut fmt_buf, "paused", id);
                    out.push_normal(&fmt_buf);
                }
                GuardAction::Pause(_) => {}
                GuardAction::Resume(id) => {
                    handles.thaw(id);
                    fmt_id(&mut fmt_buf, "resumed", id);
                    out.push_normal(&fmt_buf);
                }
                GuardAction::Stop(id) => {
                    fmt_id(&mut fmt_buf, "stopped", id);
                    out.push_critical(&fmt_buf);
                    let _ = out.flush(out_fd);
                    handles.kill_and_remove(id);
                }
            }
        }
        if out.flush(out_fd).is_err() {
            break;
        }
    }

    handles.thaw_all();
    let _ = out.flush(out_fd);
    Ok(0)
}

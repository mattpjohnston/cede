//! Hidden single-threaded `cede __guard` child process.
//! Locks memory before reporting ready, reads `/proc/pressure/memory` every
//! 100 ms, and controls only verified Cede job scopes.
use super::{cgroup::parse_kv_u64, scope};
use anyhow::Result;
use cede::{
    guard::{
        GuardAction, GuardOps, GuardState, JobKind, MIN_STOP_BYTES, Meminfo, MemoryLevel,
        PsiWindow, StallReading, TICK_MS, parse_meminfo, parse_psi_full_total_us,
    },
    scheduler::JobId,
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl, fstat, open, openat},
    io::{Errno, pread, read, write},
    mm::{MlockAllFlags, mlockall},
    net::{AddressFamily, SocketFlags, SocketType, socketpair},
    process::{getuid, setpgid},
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
const MAX_OUT_QUEUE: usize = MAX_GUARD_JOBS * 3 + 16;

fn now_ms() -> u64 {
    let ts = clock_gettime(ClockId::Boottime);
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

#[derive(Clone, Copy)]
struct OutEntry {
    line: OutLine,
    critical: bool,
}

/// Single ordered FIFO output queue; drops oldest non-critical entry on overflow.
struct OutQueue {
    entries: VecDeque<OutEntry>,
    cap: usize,
    active: OutLine,
    pos: usize,
}

impl OutQueue {
    fn with_capacity(cap: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(cap),
            cap,
            active: OutLine {
                buf: [0; MAX_LINE_BYTES],
                len: 0,
            },
            pos: 0,
        }
    }
    fn has_pending(&self) -> bool {
        self.pos < self.active.len || !self.entries.is_empty()
    }
    fn evict_non_critical(&mut self) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| !e.critical) {
            let _ = self.entries.remove(pos);
            true
        } else {
            false
        }
    }
    fn push_critical(&mut self, text: &str) {
        if self.entries.len() == self.cap && !self.evict_non_critical() {
            return;
        }
        self.entries.push_back(OutEntry {
            line: OutLine::from_str(text),
            critical: true,
        });
    }
    fn push_normal(&mut self, text: &str) {
        let line = OutLine::from_str(text);
        if self
            .entries
            .back()
            .is_some_and(|e| !e.critical && e.line == line)
        {
            return;
        }
        if self.entries.len() == self.cap && !self.evict_non_critical() {
            return;
        }
        self.entries.push_back(OutEntry {
            line,
            critical: false,
        });
    }
    fn flush(&mut self, out_fd: BorrowedFd<'_>) -> std::result::Result<(), ()> {
        loop {
            if self.pos >= self.active.len {
                let Some(next) = self.entries.pop_front() else {
                    return Ok(());
                };
                (self.active, self.pos) = (next.line, 0);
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
    /// `None` on a kernel that does not count this.
    swap_current: Option<OwnedFd>,
    stat: Option<OwnedFd>,
    processor: Option<OwnedFd>,
    /// The group around the job. `None` if its stall cannot be read.
    group: Option<u64>,
}

/// A group with jobs in it. The number of its `memory.pressure` file is never used again,
/// also when the group stops and starts.
struct JobGroup {
    inode: u64,
    pressure: OwnedFd,
    window: PsiWindow,
}

struct GuardHandles {
    jobs: Vec<JobHandles>,
    room_bytes: u64,
    swap_at_floor: bool,
    /// It is here from the start, so that the guard needs no new memory during a stall.
    stat_buf: [u8; 4096],
    /// The group of the job that came last.
    group: Option<JobGroup>,
    #[cfg(debug_assertions)]
    jobs_stall: Option<StallReading>,
    #[cfg(debug_assertions)]
    stop_marker: Option<std::path::PathBuf>,
    #[cfg(debug_assertions)]
    kill_self_after_kill: bool,
}

impl GuardHandles {
    fn new() -> Self {
        Self {
            jobs: Vec::with_capacity(MAX_GUARD_JOBS),
            room_bytes: 0,
            swap_at_floor: false,
            stat_buf: [0u8; 4096],
            group: None,
            #[cfg(debug_assertions)]
            jobs_stall: None,
            #[cfg(debug_assertions)]
            stop_marker: None,
            #[cfg(debug_assertions)]
            kill_self_after_kill: false,
        }
    }
    fn find(&self, id: JobId) -> Option<&JobHandles> {
        self.jobs.iter().find(|j| j.id == id)
    }
    fn open_and_insert(
        &mut self,
        cgroup_root: &Path,
        id: JobId,
        cgroup_path: &str,
    ) -> std::result::Result<bool, &'static str> {
        if self.find(id).is_some() {
            return Ok(true);
        }
        if self.jobs.len() >= MAX_GUARD_JOBS {
            return Err("Guard tracked job limit reached.");
        }
        let rel = cgroup_path
            .strip_prefix('/')
            .ok_or("Invalid cgroup path.")?;
        let dir = match open(
            cgroup_root.join(rel),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NODEV) => return Ok(false),
            Err(_) => return Err("Cannot open job cgroup directory."),
        };
        let ctl =
            |name, flags, err| match openat(&dir, name, flags | OFlags::CLOEXEC, Mode::empty()) {
                Ok(fd) => Ok(Some(fd)),
                Err(Errno::NOENT | Errno::NODEV) => Ok(None),
                Err(_) => Err(err),
            };
        let Some(freeze) = ctl(
            "cgroup.freeze",
            OFlags::WRONLY,
            "Cannot open cgroup.freeze.",
        )?
        else {
            return Ok(false);
        };
        let Some(kill) = ctl("cgroup.kill", OFlags::WRONLY, "Cannot open cgroup.kill.")? else {
            return Ok(false);
        };
        let Some(mem_current) = ctl(
            "memory.current",
            OFlags::RDONLY,
            "Cannot open memory.current.",
        )?
        else {
            return Ok(false);
        };
        let swap_current = (ctl("memory.swap.current", OFlags::RDONLY, "").ok()).flatten();
        let stat = ctl("memory.stat", OFlags::RDONLY, "").ok().flatten();
        let processor = ctl("cpu.stat", OFlags::RDONLY, "").ok().flatten();
        let pressure = ctl("../memory.pressure", OFlags::RDONLY, "").ok().flatten();
        let pressure = pressure.and_then(|file| Some((fstat(&file).ok()?.st_ino, file)));
        let group = pressure.as_ref().map(|(inode, _)| *inode);
        if let Some((inode, pressure)) = pressure
            && self.group.as_ref().is_none_or(|group| group.inode != inode)
        {
            self.group = Some(JobGroup {
                inode,
                pressure,
                window: PsiWindow::new(),
            });
        }
        self.jobs.push(JobHandles {
            id,
            freeze,
            kill,
            mem_current,
            swap_current,
            stat,
            processor,
            group,
        });
        Ok(true)
    }
    /// Stall of all jobs together. Call it on every tick, also without jobs, so that the
    /// window is full when the next job starts.
    fn sample_jobs(&mut self, tick_now: u64) -> StallReading {
        #[cfg(debug_assertions)]
        if let Some(reading) = self.jobs_stall {
            return reading;
        }
        let Some(group) = &mut self.group else {
            return StallReading::Failed;
        };
        let Some(total) = read_stall_total_us(&group.pressure) else {
            group.window.reset();
            return StallReading::Failed;
        };
        let reading = group.window.push(tick_now, total);
        // Jobs from before a restart can be in another group. This one does not count them.
        if self.jobs.iter().all(|job| job.group == Some(group.inode)) {
            reading
        } else {
            StallReading::Failed
        }
    }
    fn remove_and_thaw(&mut self, id: JobId) {
        if let Some(pos) = self.jobs.iter().position(|j| j.id == id) {
            let job = self.jobs.remove(pos);
            let _ = write(&job.freeze, b"0");
        }
    }
    fn thaw_all(&self) {
        for job in &self.jobs {
            let _ = write(&job.freeze, b"0");
        }
    }
}

/// The number in a cgroup file, or 0 if it cannot be read.
fn read_bytes(file: Option<&OwnedFd>) -> u64 {
    let mut buf = [0u8; 64];
    file.and_then(|file| pread(file, &mut buf, 0).ok())
        .and_then(|n| std::str::from_utf8(&buf[..n]).ok()?.trim().parse().ok())
        .unwrap_or(0)
}

impl GuardOps for GuardHandles {
    fn memory_bytes(&mut self, id: JobId) -> u64 {
        read_bytes(self.find(id).map(|job| &job.mem_current))
    }
    fn swapped_bytes(&mut self, id: JobId) -> u64 {
        let Some(job) = self.jobs.iter().find(|job| job.id == id) else {
            return 0;
        };
        let swap = || read_bytes(job.swap_current.as_ref());
        let before = swap();
        if before == 0 {
            return 0;
        }
        // Linux keeps a copy in swap of much that a job has read back. Only the rest can
        // still come back to RAM.
        let in_both = (job.stat.as_ref())
            .and_then(|file| pread(file, &mut self.stat_buf, 0).ok())
            .and_then(|n| std::str::from_utf8(&self.stat_buf[..n]).ok())
            .and_then(|stat| parse_kv_u64(stat, "swapcached"));
        // More can go to swap between the reads. A figure that is too low would let a job
        // resume that does not fit.
        before.max(swap()).saturating_sub(in_both.unwrap_or(0))
    }
    fn room_bytes(&mut self) -> u64 {
        self.room_bytes
    }
    fn swap_at_floor(&mut self) -> bool {
        self.swap_at_floor
    }
    fn processor_us(&mut self, id: JobId) -> Option<u64> {
        let mut buf = [0u8; 64];
        let len = pread(self.find(id)?.processor.as_ref()?, &mut buf, 0).ok()?;
        let line = std::str::from_utf8(&buf[..len]).ok()?.lines().next()?;
        line.strip_prefix("usage_usec ")?.parse().ok()
    }
    fn freeze(&mut self, id: JobId) -> bool {
        self.find(id)
            .is_some_and(|j| write(&j.freeze, b"1").is_ok())
    }
    fn thaw(&mut self, id: JobId) -> bool {
        self.find(id)
            .is_some_and(|j| write(&j.freeze, b"0").is_ok())
    }
    fn kill(&mut self, id: JobId) -> bool {
        let Some(pos) = self.jobs.iter().position(|j| j.id == id) else {
            return false;
        };
        if write(&self.jobs[pos].kill, b"1").is_err() {
            return false;
        }
        #[cfg(debug_assertions)]
        if let Some(marker) = &self.stop_marker {
            // End the synthetic stall before the guard can die or sample again.
            let _ = std::fs::write(marker, Uuid::from_u128(id.0).to_string());
        }
        #[cfg(debug_assertions)]
        if self.kill_self_after_kill {
            let _ = rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::KILL,
            );
        }
        let job = self.jobs.remove(pos);
        let _ = write(&job.freeze, b"0");
        true
    }
    fn now_ms(&mut self, _fallback_ms: u64) -> u64 {
        now_ms()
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
        #[serde(rename = "guard_stall_pct")]
        stall_pct: Option<Val<f64>>,
        #[serde(rename = "guard_stall_5s_pct")]
        stall_5s_pct: Option<f64>,
        #[serde(rename = "guard_jobs_stall_pct")]
        jobs_stall_pct: Option<f64>,
        #[serde(rename = "guard_mem_low")]
        mem_low: Option<bool>,
        #[serde(rename = "guard_swap_full")]
        swap_full: Option<bool>,
        #[serde(rename = "guard_room_bytes")]
        room_bytes: Option<u64>,
        #[serde(rename = "guard_min_stop_bytes")]
        min_stop_bytes: Option<u64>,
        #[serde(rename = "guard_stop_marker")]
        stop_marker: Option<PathBuf>,
        #[serde(default, rename = "guard_kill_self_after_kill")]
        kill_self_after_kill: bool,
    }
    #[derive(Default)]
    pub enum StallOverride {
        #[default]
        None,
        Pct(u8),
        Unavailable(String),
    }
    #[derive(Default)]
    pub struct GuardOverride {
        pub stall: StallOverride,
        pub stall_5s_pct: Option<u8>,
        pub jobs_stall_pct: Option<u8>,
        pub mem_low: Option<bool>,
        pub swap_full: Option<bool>,
        pub room_bytes: Option<u64>,
        pub min_stop_bytes: Option<u64>,
        pub stop_marker: Option<PathBuf>,
        pub kill_self_after_kill: bool,
    }
    pub struct OverrideState(Option<PathBuf>);
    impl OverrideState {
        pub fn from_env() -> Self {
            Self(env::var_os("CEDE_TEST_HOST_READINGS").map(PathBuf::from))
        }
        pub fn read(&self) -> GuardOverride {
            let Some(parsed) = self
                .0
                .as_ref()
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|s| serde_json::from_str::<FileOverrides>(&s).ok())
            else {
                return GuardOverride::default();
            };
            if parsed.stop_marker.as_ref().is_some_and(|p| p.is_file()) {
                return GuardOverride {
                    stall: StallOverride::Pct(0),
                    mem_low: Some(false),
                    ..GuardOverride::default()
                };
            }
            let parse_pct = |v: f64| -> Option<u8> {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                (v.is_finite() && (0.0..=100.0).contains(&v)).then(|| v.round() as u8)
            };
            let stall = match parsed.stall_pct {
                None => StallOverride::None,
                Some(Val::Err { error }) => StallOverride::Unavailable(error),
                Some(Val::Ok(v)) => match parse_pct(v) {
                    Some(pct) => StallOverride::Pct(pct),
                    None => StallOverride::Unavailable("Invalid test stall reading.".to_owned()),
                },
            };
            GuardOverride {
                stall,
                stall_5s_pct: parsed.stall_5s_pct.and_then(parse_pct),
                jobs_stall_pct: parsed.jobs_stall_pct.and_then(parse_pct),
                mem_low: parsed.mem_low,
                swap_full: parsed.swap_full,
                room_bytes: parsed.room_bytes,
                min_stop_bytes: parsed.min_stop_bytes,
                stop_marker: parsed.stop_marker,
                kill_self_after_kill: parsed.kill_self_after_kill,
            }
        }
    }
}

fn read_stall_total_us(fd: &OwnedFd) -> Option<u64> {
    let mut buf = [0u8; 512];
    let len = pread(fd, &mut buf, 0).ok()?;
    parse_psi_full_total_us(std::str::from_utf8(&buf[..len]).ok()?)
}

struct PsiSource {
    fd: Option<OwnedFd>,
    meminfo_fd: Option<OwnedFd>,
    init_err: Option<String>,
    meminfo_buf: [u8; 4096],
    #[cfg(debug_assertions)]
    overrides: test_override::OverrideState,
}

impl PsiSource {
    fn open() -> (Self, Option<String>) {
        let (fd, init_err) = match open(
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
        let meminfo_fd = open(
            "/proc/meminfo",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok();
        #[cfg(debug_assertions)]
        let overrides = test_override::OverrideState::from_env();
        #[cfg(debug_assertions)]
        let startup_err = match overrides.read().stall {
            test_override::StallOverride::None => init_err.clone(),
            test_override::StallOverride::Pct(_) => None,
            test_override::StallOverride::Unavailable(msg) => Some(msg),
        };
        #[cfg(not(debug_assertions))]
        let startup_err = init_err.clone();
        (
            Self {
                fd,
                meminfo_fd,
                init_err,
                meminfo_buf: [0u8; 4096],
                #[cfg(debug_assertions)]
                overrides,
            },
            startup_err,
        )
    }

    /// Whether memory is short, how much paused jobs may take back from swap, and whether
    /// free swap is at or below the parking floor.
    fn sample_memory(&mut self) -> Meminfo {
        (self.meminfo_fd.as_ref())
            .and_then(|fd| pread(fd, &mut self.meminfo_buf, 0).ok())
            .and_then(|n| std::str::from_utf8(&self.meminfo_buf[..n]).ok())
            .map_or(
                Meminfo {
                    level: MemoryLevel::Low,
                    room_bytes: 0,
                    swap_at_floor: false,
                },
                parse_meminfo,
            )
    }

    fn sample(
        &mut self,
        tick_now: u64,
        window: &mut PsiWindow,
        state: &mut GuardState,
        handles: &mut GuardHandles,
    ) -> (StallReading, MemoryLevel, Option<String>) {
        #[cfg(debug_assertions)]
        let mem_override = {
            let ov = self.overrides.read();
            state.set_min_stop_bytes(ov.min_stop_bytes.unwrap_or(MIN_STOP_BYTES));
            handles.stop_marker = ov.stop_marker;
            handles.kill_self_after_kill = ov.kill_self_after_kill;
            handles.jobs_stall = ov.jobs_stall_pct.map(StallReading::steady);
            let mut info = ov.mem_low.map_or_else(
                || self.sample_memory(),
                |low| Meminfo {
                    level: if low {
                        MemoryLevel::Low
                    } else {
                        MemoryLevel::AboveReserve
                    },
                    room_bytes: u64::MAX,
                    swap_at_floor: false,
                },
            );
            if let Some(room) = ov.room_bytes {
                info.room_bytes = room;
            }
            if let Some(swap_full) = ov.swap_full {
                info.swap_at_floor = swap_full;
            }
            match ov.stall {
                test_override::StallOverride::None => Some(info),
                test_override::StallOverride::Pct(p) => {
                    handles.room_bytes = info.room_bytes;
                    handles.swap_at_floor = info.swap_at_floor;
                    let long = ov.stall_5s_pct.unwrap_or(p);
                    return (StallReading::Pct { short: p, long }, info.level, None);
                }
                test_override::StallOverride::Unavailable(msg) => {
                    window.reset();
                    return (
                        StallReading::Failed,
                        ov.mem_low.map_or(MemoryLevel::Low, |low| {
                            if low {
                                MemoryLevel::Low
                            } else {
                                MemoryLevel::AboveReserve
                            }
                        }),
                        Some(msg),
                    );
                }
            }
        };
        #[cfg(not(debug_assertions))]
        let mem_override: Option<Meminfo> = {
            let _ = state;
            None
        };
        let info = mem_override.unwrap_or_else(|| self.sample_memory());
        handles.room_bytes = info.room_bytes;
        handles.swap_at_floor = info.swap_at_floor;
        if let Some(ref fd) = self.fd {
            if let Some(total) = read_stall_total_us(fd) {
                (window.push(tick_now, total), info.level, None)
            } else {
                window.reset();
                (
                    StallReading::Failed,
                    info.level,
                    Some("Cannot read /proc/pressure/memory.".to_owned()),
                )
            }
        } else {
            (StallReading::Failed, info.level, self.init_err.clone())
        }
    }
}

struct SignalPipe {
    read_fd: OwnedFd,
    sig_ids: [signal_hook::SigId; 3],
}
impl SignalPipe {
    fn install() -> Result<Self> {
        let (read_fd, write_fd) = socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        let w_int = write_fd.try_clone()?;
        let w_hup = write_fd.try_clone()?;
        let int_id = signal_hook::low_level::pipe::register(signal_hook::consts::SIGINT, w_int)?;
        let hup_id = signal_hook::low_level::pipe::register(signal_hook::consts::SIGHUP, w_hup)
            .inspect_err(|_| {
                signal_hook::low_level::unregister(int_id);
            })?;
        let term_id =
            signal_hook::low_level::pipe::register(signal_hook::consts::SIGTERM, write_fd)
                .inspect_err(|_| {
                    signal_hook::low_level::unregister(hup_id);
                    signal_hook::low_level::unregister(int_id);
                })?;
        Ok(Self {
            read_fd,
            sig_ids: [int_id, hup_id, term_id],
        })
    }
}
impl Drop for SignalPipe {
    fn drop(&mut self) {
        for sig_id in self.sig_ids {
            signal_hook::low_level::unregister(sig_id);
        }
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
            let mut rest = parts.next();
            let kind = match rest {
                Some("vm") => JobKind::Vm,
                Some("adopted") => JobKind::Adopted,
                _ => JobKind::Ordinary,
            };
            if kind != JobKind::Ordinary {
                rest = parts.next();
            }
            if parts.next().is_some() {
                return out.push_normal("error Invalid add command.");
            }
            let Ok(uuid) = Uuid::parse_str(id_s) else {
                return out.push_normal("error Invalid job ID.");
            };
            let Ok(parent) = rest.map(Uuid::parse_str).transpose() else {
                return out.push_normal("error Invalid parent job ID.");
            };
            let parent = parent.map(|parent| JobId(parent.as_u128()));
            if !scope::is_job_scope_cgroup(path, owner_uid, uuid) {
                return out.push_normal("error Rejected non-job cgroup path.");
            }
            let id = JobId(uuid.as_u128());
            match handles.open_and_insert(Path::new("/sys/fs/cgroup"), id, path) {
                Ok(true) => {}
                Ok(false) => return,
                Err(msg) => {
                    buf.clear();
                    let _ = write!(buf, "error {msg}");
                    return out.push_normal(buf);
                }
            }
            if let Some(GuardAction::Pause(pid)) = state.add_job(id, parent, kind, handles) {
                fmt_id(buf, "paused", pid);
                out.push_normal(buf);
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
            let _ = state.remove_job(id, now_ms());
            handles.remove_and_thaw(id);
            fmt_id(buf, "removed", id);
            out.push_critical(buf);
        }
        Some(_) => out.push_normal("error Unknown guard command."),
    }
}

#[allow(clippy::too_many_lines)]
pub fn run() -> Result<u8> {
    // Isolate from the service's foreground process group so Ctrl-C does not
    // kill the guard before it thaws paused jobs.
    let _ = setpgid(None, None);
    let uid = getuid().as_raw();
    let (in_fd, out_fd) = (stdin(), stdout());
    set_nonblock(in_fd)?;
    set_nonblock(out_fd)?;
    let signals = SignalPipe::install()?;
    let (mut psi, startup_err) = PsiSource::open();

    // Pre-allocate all working buffers before locking memory.
    let mut state = GuardState::with_capacity(MAX_GUARD_JOBS, MIN_STOP_BYTES);
    let mut handles = GuardHandles::new();
    let mut psi_window = PsiWindow::new();
    let mut out = OutQueue::with_capacity(MAX_OUT_QUEUE);
    let mut actions = Vec::with_capacity(MAX_GUARD_JOBS);
    let (mut in_buf, mut in_len, mut discard) = ([0u8; IN_BUF_SIZE], 0usize, false);
    let mut fmt_buf = String::with_capacity(MAX_LINE_BYTES);

    let lock_err =
        mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT).err();
    let locked = lock_err.is_none();
    let psi_tag = if startup_err.is_none() {
        "ok"
    } else {
        "unavailable"
    };
    let _ = write!(fmt_buf, "ready locked={locked} psi={psi_tag}");
    if let Some(err) = lock_err {
        let _ = write!(fmt_buf, " lock_errno={}", err.raw_os_error());
    }
    out.push_critical(&fmt_buf);
    if let Some(ref msg) = startup_err {
        state.set_psi_unhealthy(true);
        fmt_buf.clear();
        let _ = write!(fmt_buf, "psi unavailable {msg}");
        out.push_normal(&fmt_buf);
    }
    if out.flush(out_fd).is_err() {
        return Ok(0);
    }

    let (mut next_tick, mut was_unhealthy) = (now_ms(), state.psi_unhealthy());
    loop {
        let wait_ms = next_tick.saturating_sub(now_ms()).min(TICK_MS);
        let timeout = Timespec {
            tv_sec: i64::try_from(wait_ms / 1_000).unwrap_or(0),
            tv_nsec: i64::try_from((wait_ms % 1_000) * 1_000_000).unwrap_or(0),
        };
        let mut fds = [
            PollFd::new(&in_fd, PollFlags::IN),
            PollFd::new(&signals.read_fd, PollFlags::IN),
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
            || now_ms() >= next_tick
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
        let (reading, mem_level, fail_msg) =
            psi.sample(tick_now, &mut psi_window, &mut state, &mut handles);
        actions.clear();
        let jobs = handles.sample_jobs(tick_now);
        state.tick_into(
            tick_now,
            reading,
            jobs,
            mem_level,
            &mut handles,
            &mut actions,
        );
        for action in actions.drain(..) {
            match action {
                GuardAction::Pause(id) => {
                    fmt_id(&mut fmt_buf, "paused", id);
                    out.push_normal(&fmt_buf);
                }
                GuardAction::Resume(id) => {
                    fmt_id(&mut fmt_buf, "resumed", id);
                    out.push_normal(&fmt_buf);
                }
                GuardAction::Stop(id) => {
                    fmt_id(&mut fmt_buf, "stopped", id);
                    out.push_critical(&fmt_buf);
                }
            }
        }
        let now_unhealthy = state.psi_unhealthy();
        if now_unhealthy && !was_unhealthy {
            was_unhealthy = true;
            fmt_buf.clear();
            let msg = fail_msg
                .as_deref()
                .unwrap_or("Cannot read /proc/pressure/memory.");
            let _ = write!(fmt_buf, "psi unavailable {msg}");
            out.push_normal(&fmt_buf);
        } else if !now_unhealthy && was_unhealthy {
            was_unhealthy = false;
            out.push_normal("psi ok");
        }
        if out.flush(out_fd).is_err() {
            break;
        }
    }

    handles.thaw_all();
    let _ = out.flush(out_fd);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain_lines(q: &mut OutQueue) -> Vec<String> {
        q.entries
            .drain(..)
            .map(|e| {
                std::str::from_utf8(&e.line.buf[..e.line.len])
                    .unwrap()
                    .trim_end_matches('\n')
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn out_queue_keeps_exact_fifo_order_and_preserves_critical_on_overflow() {
        let mut q = OutQueue::with_capacity(4);
        q.push_normal("paused a");
        q.push_critical("stopped a");
        q.push_normal("resumed b");
        q.push_critical("removed a");
        // Overflow evicts the oldest non-critical ("paused a") and keeps FIFO order.
        q.push_normal("paused b");
        assert_eq!(
            drain_lines(&mut q),
            vec!["stopped a", "resumed b", "removed a", "paused b"]
        );

        // Non-adjacent identical normal events are preserved so transitions stay ordered.
        let mut q2 = OutQueue::with_capacity(6);
        q2.push_normal("paused a");
        q2.push_normal("paused a"); // adjacent duplicate dropped
        q2.push_normal("resumed a");
        q2.push_normal("paused a");
        assert_eq!(
            drain_lines(&mut q2),
            vec!["paused a", "resumed a", "paused a"]
        );
    }

    #[test]
    fn stall_of_the_jobs_comes_from_the_group_around_them() {
        use std::fs;

        let root = tempfile::tempdir().unwrap();
        let mut h = GuardHandles::new();
        let add = |h: &mut GuardHandles, group: &str, id: u128| {
            let path = format!("{group}/{id}.scope");
            let job = root.path().join(&path);
            fs::create_dir_all(&job).unwrap();
            for name in ["cgroup.freeze", "cgroup.kill", "memory.current"] {
                fs::write(job.join(name), "0\n").unwrap();
            }
            let path = format!("/{path}");
            assert_eq!(h.open_and_insert(root.path(), JobId(id), &path), Ok(true));
        };
        let stalled = |group: &str, ms: u64| {
            let line = format!(
                "full avg10=0.00 avg60=0.00 avg300=0.00 total={}\n",
                ms * 1_000
            );
            let file = root.path().join(group).join("memory.pressure");
            fs::write(file, format!("some avg10=9.00 total=9\n{line}")).unwrap();
        };
        // No job yet, and then a kernel that does not measure groups.
        assert_eq!(h.sample_jobs(0), StallReading::Failed);
        add(&mut h, "one.slice", 1);
        assert_eq!(h.sample_jobs(100), StallReading::Failed);
        h.remove_and_thaw(JobId(1));

        stalled("one.slice", 5_000);
        add(&mut h, "one.slice", 2);
        assert_eq!(h.sample_jobs(200), StallReading::Filling);
        stalled("one.slice", 5_300);
        assert_eq!(
            h.sample_jobs(1_200),
            StallReading::Pct { short: 30, long: 6 }
        );
        add(&mut h, "one.slice", 3);
        assert_eq!(
            h.sample_jobs(1_300),
            StallReading::Pct { short: 27, long: 6 }
        );

        // Another group counts from the start again, and only once all jobs are in it.
        fs::create_dir(root.path().join("two.slice")).unwrap();
        stalled("two.slice", 0);
        add(&mut h, "two.slice", 4);
        h.remove_and_thaw(JobId(2));
        assert_eq!(h.sample_jobs(1_400), StallReading::Failed);
        h.remove_and_thaw(JobId(3));
        assert_eq!(h.sample_jobs(1_500), StallReading::Filling);
        stalled("two.slice", 800);
        assert_eq!(
            h.sample_jobs(2_400),
            StallReading::Pct {
                short: 80,
                long: 16
            }
        );
        // A group that stopped cannot be read any more.
        fs::write(root.path().join("two.slice/memory.pressure"), "").unwrap();
        assert_eq!(h.sample_jobs(2_500), StallReading::Failed);
        stalled("two.slice", 900);
        assert_eq!(h.sample_jobs(2_600), StallReading::Filling);
    }

    #[test]
    fn swap_and_processor_use_are_read_and_a_kernel_may_not_have_them() {
        use std::fs;

        let root = tempfile::tempdir().unwrap();
        let mut h = GuardHandles::new();
        for (id, has_both) in [(1, true), (2, false), (3, true)] {
            let job = root.path().join(format!("{id}.scope"));
            fs::create_dir(&job).unwrap();
            for name in ["cgroup.freeze", "cgroup.kill", "memory.current"] {
                fs::write(job.join(name), "4096\n").unwrap();
            }
            if has_both {
                fs::write(job.join("memory.swap.current"), "73400320\n").unwrap();
                fs::write(job.join("cpu.stat"), "usage_usec 81\nuser_usec 7\n").unwrap();
            }
            if id == 3 {
                fs::write(job.join("memory.stat"), "anon 9\nswapcached 73400000\n").unwrap();
            }
            let path = format!("/{id}.scope");
            let opened = h.open_and_insert(root.path(), JobId(id), &path);
            assert_eq!(opened, Ok(true));
        }
        assert_eq!(h.swapped_bytes(JobId(1)), 73_400_320);
        assert_eq!(h.memory_bytes(JobId(1)), 4_096);
        assert_eq!(h.processor_us(JobId(1)), Some(81));
        assert_eq!(h.swapped_bytes(JobId(2)), 0);
        assert_eq!(h.processor_us(JobId(2)), None);
        assert_eq!(h.swapped_bytes(JobId(3)), 320, "the rest is back in RAM");
    }

    #[test]
    fn vanished_scope_is_ignored_while_unreadable_control_reports_error() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let mut h = GuardHandles::new();
        let gone = h.open_and_insert(root.path(), JobId(1), "/gone.scope");
        assert_eq!(gone, Ok(false));
        let partial = root.path().join("partial.scope");
        fs::create_dir(&partial).unwrap();
        fs::write(partial.join("cgroup.freeze"), "0").unwrap();
        fs::write(partial.join("cgroup.kill"), "").unwrap();
        let missing = h.open_and_insert(root.path(), JobId(2), "/partial.scope");
        assert_eq!(missing, Ok(false));
        let mem = partial.join("memory.current");
        fs::write(&mem, "0\n").unwrap();
        fs::set_permissions(&mem, fs::Permissions::from_mode(0o000)).unwrap();
        let res = h.open_and_insert(root.path(), JobId(3), "/partial.scope");
        fs::set_permissions(&mem, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(res, Err("Cannot open memory.current."));
    }
}

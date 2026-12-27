//! Pin a job's cgroup v2 directory for teardown, empty checks, and termination evidence.
use super::{parse_cgroup_limit_file, process_cgroup_path};
use crate::receipt::{Outcome, Termination, TerminationCause, TerminationTarget};
use anyhow::{Context, Result, ensure};
use cede::{is_same_or_descendant, is_valid_cgroup_path};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{FileType, Mode, OFlags, RawDir, fgetxattr, open, openat},
    io::{Errno, pread, read, write},
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
    time::Timespec,
};
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::Read,
    mem::MaybeUninit,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Grace period between SIGTERM and cgroup.kill during teardown.
pub const TEARDOWN_GRACE: Duration = Duration::from_secs(2);
/// Delay after cgroup.kill before printing one diagnostic while continuing to wait.
pub const SLOW_KILL_NOTICE: Duration = Duration::from_secs(5);
const JOURNAL_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_JOURNAL_BYTES: usize = 64 * 1024;
const MSG_KERNEL_OOM: &str = "fe6faa94e7774663a0da52717891d8ef";
const MSG_OOMD_KILL: &str = "d989611b15e44c9dbf31e3c81256e4ed";

/// Tracks live `memory.events` and `memory.events.local` `(oom, oom_kill)` maxima.
pub struct MemoryWatch {
    alive: [bool; 2],
    max: [(u64, u64); 2],
}

impl MemoryWatch {
    pub fn new(cgroup: &JobCgroup) -> Self {
        Self {
            alive: cgroup.memory_events.each_ref().map(Option::is_some),
            max: cgroup.base_events,
        }
    }

    pub fn push_poll_fds<'a>(&self, cgroup: &'a JobCgroup, out: &mut Vec<PollFd<'a>>) {
        for (alive, fd) in self.alive.iter().zip(&cgroup.memory_events) {
            if *alive && let Some(fd) = fd {
                out.push(PollFd::new(fd, PollFlags::PRI | PollFlags::ERR));
            }
        }
    }

    pub fn sample(&mut self, cgroup: &JobCgroup) {
        for i in 0..2 {
            if self.alive[i]
                && let Some(fd) = &cgroup.memory_events[i]
            {
                match read_memory_events_fd(fd) {
                    Ok(Some((o, k))) => self.max[i] = (self.max[i].0.max(o), self.max[i].1.max(k)),
                    Err(Errno::NODEV) => self.alive[i] = false,
                    Ok(None) | Err(_) => {}
                }
            }
        }
    }
}

pub enum ScopeProbe {
    Populated(JobCgroup),
    EmptyOrGone,
}

pub fn probe_scope_in_root(cgroup_root: &Path, cgroup_path: &str) -> Result<ScopeProbe> {
    ensure!(
        is_valid_cgroup_path(cgroup_path),
        "invalid cgroup path {cgroup_path}"
    );
    ensure!(
        cgroup_root.join("cgroup.controllers").try_exists()?,
        "cgroup v2 not mounted"
    );
    let full_path = cgroup_root.join(cgroup_path.trim_start_matches('/'));
    if matches!(
        full_path.symlink_metadata(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(ScopeProbe::EmptyOrGone);
    }
    match JobCgroup::open_in_root(cgroup_root, cgroup_path) {
        Ok(cgroup) if cgroup.is_empty()? => Ok(ScopeProbe::EmptyOrGone),
        Ok(cgroup) => Ok(ScopeProbe::Populated(cgroup)),
        Err(_) if !full_path.try_exists().unwrap_or(true) => Ok(ScopeProbe::EmptyOrGone),
        Err(error) => Err(error),
    }
}

/// Open handles pinned to one job's cgroup v2 directory.
pub struct JobCgroup {
    path: String,
    dir: OwnedFd,
    events: OwnedFd,
    kill: OwnedFd,
    // [0] = memory.events, [1] = memory.events.local
    memory_events: [Option<OwnedFd>; 2],
    base_events: [(u64, u64); 2],
    base_oomd_kill: u64,
    leaf_max_bytes: Option<u64>,
    ancestors: Vec<(String, PathBuf, u64, Option<u64>)>,
}

impl JobCgroup {
    /// Open and verify a job's cgroup directory and control files before launch.
    pub fn open(cgroup_path: &str) -> Result<Self> {
        Self::open_in_root(Path::new("/sys/fs/cgroup"), cgroup_path)
    }

    #[cfg(test)]
    pub fn open_at(root: &Path, cgroup_path: &str) -> Result<Self> {
        Self::open_in_root(root, cgroup_path)
    }

    fn open_in_root(root: &Path, cgroup_path: &str) -> Result<Self> {
        ensure!(
            is_valid_cgroup_path(cgroup_path),
            "Cede received an invalid cgroup path {cgroup_path}. Nothing started."
        );
        let full = root.join(cgroup_path.trim_start_matches('/'));
        let dir = open(
            &full,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| {
            format!("Cede could not open cgroup directory {cgroup_path}. Nothing started.")
        })?;
        let open_ctl = |file: &str, flags: OFlags| {
            openat(&dir, file, flags | OFlags::CLOEXEC, Mode::empty()).with_context(|| {
                format!("Cede could not open {file} for {cgroup_path}. Nothing started.")
            })
        };
        let events = open_ctl("cgroup.events", OFlags::RDONLY)?;
        let kill = open_ctl("cgroup.kill", OFlags::WRONLY)?;
        let _procs = open_ctl("cgroup.procs", OFlags::RDONLY)?;
        let memory_events = [
            open_ctl("memory.events", OFlags::RDONLY).ok(),
            open_ctl("memory.events.local", OFlags::RDONLY).ok(),
        ];
        let base_events = memory_events.each_ref().map(|fd| {
            fd.as_ref()
                .and_then(|f| read_memory_events_fd(f).ok().flatten())
                .unwrap_or_default()
        });
        let cgroup = Self {
            path: cgroup_path.to_owned(),
            base_oomd_kill: read_oomd_kill(&dir),
            leaf_max_bytes: parse_cgroup_limit_file(&full.join("memory.max"))
                .ok()
                .flatten(),
            ancestors: snapshot_ancestors(root, &full),
            dir,
            events,
            kill,
            memory_events,
            base_events,
        };
        let _ = cgroup.is_empty().with_context(|| {
            format!("Cede could not read cgroup.events for {cgroup_path}. Nothing started.")
        })?;
        Ok(cgroup)
    }

    pub fn events_fd(&self) -> &OwnedFd {
        &self.events
    }

    /// Classify a host-proven memory kill for this job's scope. Must run off
    /// the scheduler owner thread because the `ENODEV` fallback calls `journalctl`.
    pub fn classify_memory_termination(
        &self,
        watch: &mut MemoryWatch,
        outcome: &Outcome,
    ) -> Option<Termination> {
        let target = match outcome {
            Outcome::Signaled { signal: 9 } => Some(TerminationTarget::Command),
            Outcome::Exited { .. } | Outcome::Signaled { .. } => {
                Some(TerminationTarget::Subprocess)
            }
            _ => return None,
        };
        let mk = |cause, limit_cgroup, limit_bytes| Termination {
            cause,
            target,
            limit_cgroup,
            limit_bytes,
        };
        watch.sample(self);
        if read_oomd_kill(&self.dir) > self.base_oomd_kill {
            return Some(mk(TerminationCause::SystemdOomd, None, None));
        }
        if watch.max[0].1 > self.base_events[0].1 || watch.max[1].1 > self.base_events[1].1 {
            let (ev_oom, loc_oom) = (
                watch.max[0].0 > self.base_events[0].0,
                watch.max[1].0 > self.base_events[1].0,
            );
            if loc_oom
                || (self.memory_events[1].is_none() && ev_oom && self.leaf_max_bytes.is_some())
            {
                return Some(mk(
                    TerminationCause::JobLimit,
                    Some(self.path.clone()),
                    self.leaf_max_bytes,
                ));
            }
            if ev_oom {
                return Some(mk(TerminationCause::JobLimit, None, None));
            }
            let hit: Vec<_> = self
                .ancestors
                .iter()
                .filter(|(_, d, base, _)| {
                    fs::read_to_string(d.join("memory.events.local"))
                        .ok()
                        .and_then(|t| parse_memory_events(&t))
                        .is_some_and(|(oom, _)| oom > *base)
                })
                .collect();
            return Some(match hit.as_slice() {
                [(p, d, _, max)] => mk(
                    TerminationCause::SharedLimit,
                    Some(p.clone()),
                    parse_cgroup_limit_file(&d.join("memory.max"))
                        .ok()
                        .flatten()
                        .or(*max),
                ),
                [] => mk(TerminationCause::Memory, None, None),
                _ => mk(TerminationCause::SharedLimit, None, None),
            });
        }
        if self.memory_events[0].is_none() || watch.alive[0] {
            return None;
        }
        let unit = self
            .path
            .rsplit('/')
            .next()
            .filter(|n| n.strip_suffix(".scope").is_some())?;
        Some(mk(
            query_user_journal_termination(
                unit,
                matches!(outcome, Outcome::Signaled { signal: 9 }),
            )?,
            None,
            None,
        ))
    }

    /// Return true only when cgroup.events confirms `populated 0` or the kernel
    /// already removed this cgroup after it became empty.
    pub fn is_empty(&self) -> Result<bool> {
        let mut buf = [0u8; 512];
        match pread(&self.events, &mut buf, 0) {
            Ok(count) => {
                let text = std::str::from_utf8(&buf[..count])
                    .context("cgroup.events contained non-UTF-8 data")?;
                let populated = parse_populated(text)
                    .context("cgroup.events did not contain a valid populated field")?;
                Ok(populated == 0)
            }
            Err(Errno::NODEV) => {
                // Linux refuses rmdir while any process or child cgroup remains.
                let mount_alive = Path::new("/sys/fs/cgroup/cgroup.controllers")
                    .try_exists()
                    .unwrap_or(false);
                let gone = matches!(
                    openat(
                        &self.dir,
                        "cgroup.events",
                        OFlags::RDONLY | OFlags::CLOEXEC,
                        Mode::empty()
                    ),
                    Err(Errno::NOENT | Errno::NODEV)
                );
                ensure!(mount_alive && gone, "cgroup.events could not be read");
                Ok(true)
            }
            Err(error) => Err(error).context("cgroup.events could not be read"),
        }
    }

    /// List every process now in this cgroup and its sub-cgroups.
    pub fn processes(&self) -> Result<Vec<u32>> {
        collect_tree_pids(&self.dir)
    }

    /// Send SIGTERM once to each listed process that is still in this cgroup. A
    /// second pass would hit the commands a job's own shutdown handler starts.
    /// The kill after the grace period stops anything this misses.
    pub fn send_sigterm(&self, pids: &[u32]) {
        let own_pid = std::process::id();
        for &pid in pids.iter().filter(|&&pid| pid != own_pid) {
            // One pidfd at a time, so a job with many processes cannot use up
            // the service's descriptors.
            let Some(pidfd) = i32::try_from(pid)
                .ok()
                .and_then(Pid::from_raw)
                .and_then(|p| pidfd_open(p, PidfdFlags::empty()).ok())
            else {
                continue;
            };
            // Verify membership after pidfd_open so a delivered signal can only
            // reach a process that was inside this cgroup.
            if process_cgroup_path(&pid.to_string())
                .is_ok_and(|cg| is_same_or_descendant(&cg, &self.path))
            {
                let _ = pidfd_send_signal(&pidfd, Signal::TERM);
            }
        }
    }

    /// Confirm emptiness or write cgroup.kill and wait on cgroup.events until
    /// `populated 0` with no deadline, invoking `on_slow` once after `SLOW_KILL_NOTICE`.
    pub fn kill_and_wait_empty(&self, mut on_slow: impl FnMut(&str)) -> Result<()> {
        if self.is_empty()? {
            return Ok(());
        }
        if let Err(err) = write(&self.kill, b"1")
            && !matches!(self.is_empty(), Ok(true))
        {
            return Err(err)
                .with_context(|| format!("Cede could not write cgroup.kill for {}.", self.path));
        }
        let notice = format!(
            "cede: Waiting for cgroup {} to become empty (populated 0) after cgroup.kill. Holding the memory reservation.",
            self.path
        );
        wait_until_empty(
            || self.is_empty(),
            || {
                let wait_for = poll_timeout(Duration::from_millis(50));
                let _ = poll(
                    &mut [PollFd::new(&self.events, PollFlags::PRI | PollFlags::ERR)],
                    Some(&wait_for),
                );
            },
            SLOW_KILL_NOTICE,
            || on_slow(&notice),
        )
    }
}

fn wait_until_empty(
    mut is_empty: impl FnMut() -> Result<bool>,
    mut wait_step: impl FnMut(),
    slow_after: Duration,
    mut on_slow: impl FnMut(),
) -> Result<()> {
    let warn_at = Instant::now() + slow_after;
    let mut warned = false;
    loop {
        if is_empty()? {
            return Ok(());
        }
        if !warned && Instant::now() >= warn_at {
            warned = true;
            on_slow();
        }
        wait_step();
    }
}

pub fn poll_timeout(remaining: Duration) -> Timespec {
    let capped = remaining.min(Duration::from_millis(50));
    Timespec {
        tv_sec: i64::try_from(capped.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(capped.subsec_nanos()),
    }
}

fn collect_tree_pids(root: &OwnedFd) -> Result<Vec<u32>> {
    let mut pids = Vec::new();
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let first = match openat(root, ".", dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NODEV) => return Ok(pids),
        Err(error) => return Err(error).context("cannot inspect cgroup directory"),
    };
    let mut dirs = vec![first];
    while let Some(dir) = dirs.pop() {
        if let Ok(fd) = openat(
            &dir,
            "cgroup.procs",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            let mut text = String::new();
            if File::from(fd).read_to_string(&mut text).is_ok() {
                pids.extend(text.lines().filter_map(|l| l.trim().parse::<u32>().ok()));
            }
        }
        let mut buf = [MaybeUninit::uninit(); 4096];
        let mut iter = RawDir::new(&dir, &mut buf);
        while let Some(Ok(entry)) = iter.next() {
            let name = entry.file_name();
            if name == c"."
                || name == c".."
                || !matches!(entry.file_type(), FileType::Directory | FileType::Unknown)
            {
                continue;
            }
            if let Ok(sub) = openat(&dir, name, dir_flags | OFlags::NOFOLLOW, Mode::empty()) {
                dirs.push(sub);
            }
        }
    }
    Ok(pids)
}

fn parse_kv_u64(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(' ')?;
        (key == name).then(|| value.trim().parse::<u64>().ok())?
    })
}

fn parse_populated(text: &str) -> Option<u64> {
    parse_kv_u64(text, "populated")
}

fn parse_memory_events(text: &str) -> Option<(u64, u64)> {
    Some((parse_kv_u64(text, "oom")?, parse_kv_u64(text, "oom_kill")?))
}

fn read_memory_events_fd(fd: &OwnedFd) -> rustix::io::Result<Option<(u64, u64)>> {
    let mut buf = [0u8; 512];
    let count = pread(fd, &mut buf, 0)?;
    Ok(std::str::from_utf8(&buf[..count])
        .ok()
        .and_then(parse_memory_events))
}

fn read_oomd_kill(dir: &OwnedFd) -> u64 {
    let mut buf = [0u8; 64];
    fgetxattr(dir, c"user.oomd_kill", &mut buf[..])
        .ok()
        .and_then(|n| std::str::from_utf8(&buf[..n]).ok())
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn snapshot_ancestors(root: &Path, leaf: &Path) -> Vec<(String, PathBuf, u64, Option<u64>)> {
    let mut out = Vec::new();
    for dir in leaf.ancestors().skip(1) {
        let path = if dir == root {
            "/".to_owned()
        } else if let Ok(rel) = dir.strip_prefix(root) {
            format!("/{}", rel.display())
        } else {
            break;
        };
        if let Ok(text) = fs::read_to_string(dir.join("memory.events.local"))
            && let Some((oom, _)) = parse_memory_events(&text)
        {
            let max = parse_cgroup_limit_file(&dir.join("memory.max"))
                .ok()
                .flatten();
            out.push((path, dir.to_path_buf(), oom, max));
        }
        if dir == root {
            break;
        }
    }
    out
}

#[derive(Deserialize)]
struct JournalEntry {
    #[serde(rename = "USER_UNIT")]
    user_unit: Option<String>,
    #[serde(rename = "MESSAGE_ID")]
    message_id: Option<String>,
    #[serde(rename = "UNIT_RESULT")]
    unit_result: Option<String>,
}

fn parse_journal_termination(bytes: &[u8], unit: &str) -> Option<TerminationCause> {
    let mut saw_memory = false;
    for entry in bytes
        .split(|&b| b == b'\n')
        .filter_map(|line| serde_json::from_slice::<JournalEntry>(line).ok())
        .filter(|e| e.user_unit.as_deref() == Some(unit))
    {
        if entry.message_id.as_deref() == Some(MSG_OOMD_KILL) {
            return Some(TerminationCause::SystemdOomd);
        }
        saw_memory |= entry.message_id.as_deref() == Some(MSG_KERNEL_OOM)
            || entry.unit_result.as_deref() == Some("oom-kill");
    }
    saw_memory.then_some(TerminationCause::Memory)
}

fn run_journalctl_once(unit: &str, deadline: Instant) -> Option<Vec<u8>> {
    let mut child = Command::new("journalctl")
        .args(["--user", "--no-pager", "-o", "json", "-n", "16"])
        .arg(format!("USER_UNIT={unit}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut eof = false;
    if let Some(stdout) = child.stdout.take() {
        while Instant::now() < deadline {
            let wait = poll_timeout(deadline.saturating_duration_since(Instant::now()));
            match poll(&mut [PollFd::new(&stdout, PollFlags::IN)], Some(&wait)) {
                Ok(0) | Err(Errno::INTR) => {}
                Ok(_) => match read(&stdout, &mut chunk[..]) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        let take = n.min(MAX_JOURNAL_BYTES.saturating_sub(output.len()));
                        output.extend_from_slice(&chunk[..take]);
                        if output.len() >= MAX_JOURNAL_BYTES {
                            eof = true;
                            break;
                        }
                    }
                    Err(Errno::INTR) => {}
                    Err(_) => break,
                },
                Err(_) => break,
            }
        }
    }
    while eof && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then_some(output),
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn query_user_journal_termination(unit: &str, retry_briefly: bool) -> Option<TerminationCause> {
    let deadline = Instant::now() + JOURNAL_TIMEOUT;
    let attempts = if retry_briefly { 3 } else { 1 };
    for attempt in 0..attempts {
        let output = run_journalctl_once(unit, deadline)?;
        if let Some(cause) = parse_journal_termination(&output, unit) {
            return Some(cause);
        }
        if attempt + 1 < attempts
            && deadline.saturating_duration_since(Instant::now()) > Duration::from_millis(40)
        {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_populated_field_and_rejects_invalid_paths() {
        assert_eq!(parse_populated("populated 0\nfrozen 0\n"), Some(0));
        assert_eq!(parse_populated("populated 1\nfrozen 0\n"), Some(1));
        assert_eq!(parse_populated("frozen 0\n"), None);
        assert_eq!(parse_populated("populated yes\n"), None);
        assert!(JobCgroup::open("relative/path").is_err());
        assert!(JobCgroup::open("/../escape").is_err());
        assert!(JobCgroup::open("/cede-nonexistent-test-cgroup.scope").is_err());
    }

    #[test]
    fn wait_until_empty_warns_once_and_waits_until_populated_zero() {
        let mut checks = 0u32;
        let mut notices = 0u32;
        wait_until_empty(
            || {
                checks += 1;
                Ok(checks >= 6)
            },
            || std::thread::sleep(Duration::from_millis(5)),
            Duration::from_millis(10),
            || notices += 1,
        )
        .expect("becomes empty");
        assert_eq!(notices, 1);
        assert!(checks >= 6);

        let err = wait_until_empty(
            || anyhow::bail!("events unreadable"),
            || {},
            Duration::from_millis(10),
            || notices += 1,
        );
        assert!(err.is_err());
        assert_eq!(notices, 1);
    }

    #[test]
    fn parses_journal_and_host_only_memory_kill() {
        let unit = "cede-11111111-1111-4111-8111-111111111111.scope";
        let oom = format!(
            "{{\"USER_UNIT\":\"other.scope\",\"MESSAGE_ID\":\"{MSG_KERNEL_OOM}\"}}\n\
             {{\"USER_UNIT\":\"{unit}\",\"MESSAGE_ID\":\"{MSG_KERNEL_OOM}\"}}\n"
        );
        let oomd = format!(
            "{{\"USER_UNIT\":\"{unit}\",\"UNIT_RESULT\":\"oom-kill\"}}\n\
             {{\"USER_UNIT\":\"{unit}\",\"MESSAGE_ID\":\"{MSG_OOMD_KILL}\"}}\n"
        );
        let other =
            format!("{{\"USER_UNIT\":\"other.scope\",\"MESSAGE_ID\":\"{MSG_KERNEL_OOM}\"}}\n");
        assert_eq!(
            parse_journal_termination(oom.as_bytes(), unit),
            Some(TerminationCause::Memory)
        );
        assert_eq!(
            parse_journal_termination(oomd.as_bytes(), unit),
            Some(TerminationCause::SystemdOomd)
        );
        assert_eq!(parse_journal_termination(other.as_bytes(), unit), None);

        // Host OOM (leaf oom_kill > 0 with leaf and ancestor oom == 0) labels as memory with no limit.
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("s.slice").join(unit);
        fs::create_dir_all(&leaf).unwrap();
        fs::write(
            root.path().join("s.slice/memory.events.local"),
            "oom 0\noom_kill 0\n",
        )
        .unwrap();
        for (n, v) in [
            ("cgroup.events", "populated 1\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", "oom 0\noom_kill 0\n"),
            ("memory.events.local", "oom 0\noom_kill 0\n"),
        ] {
            fs::write(leaf.join(n), v).unwrap();
        }
        let cg = JobCgroup::open_at(root.path(), &format!("/s.slice/{unit}")).unwrap();
        let mut watch = MemoryWatch::new(&cg);
        fs::write(leaf.join("memory.events"), "oom 0\noom_kill 1\n").unwrap();
        let term = cg
            .classify_memory_termination(&mut watch, &Outcome::Signaled { signal: 9 })
            .unwrap();
        assert_eq!(term.cause, TerminationCause::Memory);
        assert_eq!((term.limit_cgroup, term.limit_bytes), (None, None));
    }
}

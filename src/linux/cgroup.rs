//! Pin a service job's cgroup v2 directory for process teardown and empty checks.
use super::process_cgroup_path;
use anyhow::{Context, Result, ensure};
use cede::{is_same_or_descendant, is_valid_cgroup_path};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{FileType, Mode, OFlags, RawDir, open, openat},
    io::{Errno, pread, write},
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
    time::Timespec,
};
use std::{
    fs::File,
    io::Read,
    mem::MaybeUninit,
    os::fd::OwnedFd,
    path::Path,
    time::{Duration, Instant},
};

/// Grace period between SIGTERM and cgroup.kill during teardown.
pub const TEARDOWN_GRACE: Duration = Duration::from_secs(2);
/// Delay after cgroup.kill before printing one diagnostic while continuing to wait.
pub const SLOW_KILL_NOTICE: Duration = Duration::from_secs(5);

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
        let cgroup = Self {
            path: cgroup_path.to_owned(),
            dir,
            events,
            kill,
        };
        let _ = cgroup.is_empty().with_context(|| {
            format!("Cede could not read cgroup.events for {cgroup_path}. Nothing started.")
        })?;
        Ok(cgroup)
    }

    pub fn events_fd(&self) -> &OwnedFd {
        &self.events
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

fn parse_populated(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(' ')?;
        (key == "populated").then(|| value.trim().parse::<u64>().ok())?
    })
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
}

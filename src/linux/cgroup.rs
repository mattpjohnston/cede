//! Pin a job's cgroup v2 directory for teardown, empty checks, and termination evidence.
use super::{parse_cgroup_limit_file, process_cgroup_path};
use crate::receipt::{Outcome, PeakUsage, Termination, TerminationCause};
use anyhow::{Context, Result, ensure};
use cede::{is_same_or_descendant, is_valid_cgroup_path};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{FileType, Mode, OFlags, RawDir, fgetxattr, open, openat},
    io::{Errno, pread, read, write},
    process::{Pid, PidfdFlags, Signal, geteuid, pidfd_open, pidfd_send_signal},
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
/// journald can write a kill some time after the process ends. On a busy disk it
/// took 1.7 seconds. The job keeps its place meanwhile, so do not wait for long.
const JOURNAL_WAIT_KILLED: Duration = Duration::from_secs(5);
/// A stuck `journalctl` may use at least this long, even when the wait is shorter.
const JOURNAL_CALL_TIMEOUT: Duration = Duration::from_secs(2);
const JOURNAL_RETRY: Duration = Duration::from_millis(50);
/// A shorter wait when the main process was not killed. The kill may belong to
/// another job in the same slice, and this job should not end late because of it.
const JOURNAL_WAIT_OTHER_EXIT: Duration = Duration::from_millis(500);
/// Keep this much of the lookup deadline in reserve for one final
/// `journalctl --user` call when the active file has no match.
const JOURNAL_FALLBACK_RESERVE: Duration = Duration::from_millis(1_500);
const MAX_JOURNAL_BYTES: usize = 64 * 1024;
const MSG_KERNEL_OOM: &str = "fe6faa94e7774663a0da52717891d8ef";
const MSG_OOMD_KILL: &str = "d989611b15e44c9dbf31e3c81256e4ed";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct MemoryEventCounts {
    oom: u64,
    oom_kill: u64,
}

fn shared_limit(ancestor: &AncestorLimit) -> Termination {
    Termination::limit(
        TerminationCause::SharedLimit,
        Some(ancestor.path.clone()),
        parse_cgroup_limit_file(&ancestor.dir.join("memory.max"))
            .ok()
            .flatten(),
    )
}

struct AncestorLimit {
    path: String,
    dir: PathBuf,
    base_local_oom: Option<u64>,
}

/// Lightweight ancestor OOM baseline captured before launching a service job's
/// command, holding no open file descriptors.
pub struct ExitOomBaseline {
    root: PathBuf,
    path: String,
    leaf_max_bytes: Option<u64>,
    ancestors: Vec<AncestorLimit>,
}

impl ExitOomBaseline {
    /// Capture the current cgroup's memory limit and ancestor OOM baselines.
    pub fn capture() -> Option<Self> {
        let path = super::current_cgroup_path().ok()?;
        Self::capture_in_root(Path::new("/sys/fs/cgroup"), &path)
    }

    fn capture_in_root(root: &Path, cgroup_path: &str) -> Option<Self> {
        if !is_valid_cgroup_path(cgroup_path) {
            return None;
        }
        let full = root.join(cgroup_path.trim_start_matches('/'));
        let leaf_max_bytes = parse_cgroup_limit_file(&full.join("memory.max"))
            .ok()
            .flatten();
        Some(Self {
            root: root.to_path_buf(),
            path: cgroup_path.to_owned(),
            leaf_max_bytes,
            ancestors: snapshot_ancestors(root, &full),
        })
    }

    /// Inspect the job's cgroup immediately after the command exits while the
    /// parent process still keeps the scope alive.
    pub fn classify_after_exit(&self) -> Option<Termination> {
        let full = self.root.join(self.path.trim_start_matches('/'));
        if let Ok(dir) = open(
            &full,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) && read_oomd_kill(&dir) > 0
        {
            return Some(Termination::new(TerminationCause::SystemdOomd));
        }
        let events = fs::read_to_string(full.join("memory.events"))
            .ok()
            .and_then(|text| parse_memory_events(&text));
        let local = fs::read_to_string(full.join("memory.events.local"))
            .ok()
            .and_then(|text| parse_memory_events(&text));
        let saw_kill =
            events.is_some_and(|c| c.oom_kill > 0) || local.is_some_and(|c| c.oom_kill > 0);
        if !saw_kill {
            return None;
        }
        let shared_hits = ancestor_oom_hits(&self.ancestors);
        Some(classify_leaf_oom(
            &self.path,
            self.leaf_max_bytes,
            events.is_some_and(|c| c.oom > 0),
            local.is_some_and(|c| c.oom > 0),
            local.is_none(),
            shared_hits.as_deref(),
        ))
    }
}

fn ancestor_oom_hits(ancestors: &[AncestorLimit]) -> Option<Vec<&AncestorLimit>> {
    let mut hits = Vec::new();
    for ancestor in ancestors {
        let baseline = ancestor.base_local_oom?;
        let text = fs::read_to_string(ancestor.dir.join("memory.events.local")).ok()?;
        if parse_memory_events(&text)?.oom > baseline {
            hits.push(ancestor);
        }
    }
    Some(hits)
}

/// Whether every ancestor's `memory.events.local` is readable and still has
/// zero lifetime OOM events, proving no shared ancestor limit ever fired.
fn all_ancestors_zero_oom(ancestors: &[AncestorLimit]) -> bool {
    ancestors.iter().all(|ancestor| {
        ancestor.base_local_oom == Some(0)
            && fs::read_to_string(ancestor.dir.join("memory.events.local"))
                .ok()
                .and_then(|text| parse_memory_events(&text))
                .is_some_and(|counts| counts.oom == 0)
    })
}

fn classify_leaf_oom(
    path: &str,
    leaf_max_bytes: Option<u64>,
    events_oom_rose: bool,
    local_oom_rose: bool,
    local_unknown: bool,
    shared_hits: Option<&[&AncestorLimit]>,
) -> Termination {
    let Some(shared_hits) = shared_hits else {
        return Termination::new(TerminationCause::Memory);
    };
    // The kernel counts `oom` before it picks a victim, so a job can reach its
    // own limit, recover, and later be killed for a shared limit. Treat either
    // observed leaf OOM counter alongside shared ancestor activity as ambiguous.
    if (events_oom_rose || local_oom_rose) && !shared_hits.is_empty() {
        return Termination::new(TerminationCause::Memory);
    }
    // systemd can remove the scope after the first file is read and before the
    // second, so a missing local count proves nothing.
    if local_oom_rose || (local_unknown && events_oom_rose && leaf_max_bytes.is_some()) {
        return Termination::limit(
            TerminationCause::JobLimit,
            Some(path.to_owned()),
            leaf_max_bytes,
        );
    }
    if events_oom_rose {
        return Termination::new(TerminationCause::JobLimit);
    }
    match shared_hits {
        [ancestor] => shared_limit(ancestor),
        [] => Termination::new(TerminationCause::Memory),
        _ => Termination::new(TerminationCause::SharedLimit),
    }
}

/// Tracks live `memory.events` and `memory.events.local` peak counters.
#[derive(Clone)]
pub struct MemoryWatch {
    alive: [bool; 2],
    peak: [MemoryEventCounts; 2],
    emptied: bool,
    usage: Option<PeakUsage>,
    usage_every: Duration,
}

impl MemoryWatch {
    pub fn new(cgroup: &JobCgroup) -> Self {
        let peak = if cgroup.adopted {
            cgroup.adopted_leaf_events.map(Option::unwrap_or_default)
        } else {
            cgroup.base_events
        };
        Self {
            alive: cgroup.memory_events.each_ref().map(Option::is_some),
            peak,
            emptied: false,
            usage: None,
            usage_every: Duration::from_millis(25),
        }
    }

    /// Peak use so far. It is exact once Cede read it after the last process left.
    pub const fn usage(&self) -> Option<PeakUsage> {
        self.usage
    }

    /// How long to wait before the next sample. Short at first, so that a short
    /// job gets a useful reading too.
    pub fn next_sample_in(&self) -> Option<Duration> {
        (!self.emptied && self.usage.is_some()).then_some(self.usage_every)
    }

    pub fn push_memory_event_poll_fds<'a>(
        &self,
        cgroup: &'a JobCgroup,
        poll_fds: &mut Vec<PollFd<'a>>,
    ) {
        for (alive, fd) in self.alive.iter().zip(&cgroup.memory_events) {
            if *alive && let Some(fd) = fd {
                poll_fds.push(PollFd::new(fd, PollFlags::PRI | PollFlags::ERR));
            }
        }
    }

    pub fn push_poll_fds<'a>(&self, cgroup: &'a JobCgroup, poll_fds: &mut Vec<PollFd<'a>>) {
        if !self.emptied {
            poll_fds.push(PollFd::new(&cgroup.events, PollFlags::PRI | PollFlags::ERR));
        }
        self.push_memory_event_poll_fds(cgroup, poll_fds);
    }

    pub fn sample_events(&mut self, cgroup: &JobCgroup) {
        for index in 0..2 {
            if self.alive[index]
                && let Some(fd) = &cgroup.memory_events[index]
            {
                match read_memory_events_fd(fd) {
                    Ok(Some(counts)) => {
                        self.peak[index].oom = self.peak[index].oom.max(counts.oom);
                        self.peak[index].oom_kill = self.peak[index].oom_kill.max(counts.oom_kill);
                    }
                    Err(Errno::NODEV) => self.alive[index] = false,
                    Ok(None) | Err(_) => {}
                }
            }
        }
    }

    pub fn sample(&mut self, cgroup: &JobCgroup) {
        // systemd removes a group as soon as it is empty, often before Cede can read
        // it. The peak only ever rises, so an earlier reading is still a true minimum.
        if !self.emptied {
            // Check first: only a reading taken after the last process left is exact.
            self.emptied = matches!(cgroup.is_empty(), Ok(true));
            // An empty group holds nothing, so only a live one shows what the job needs.
            let own_bytes = (!self.emptied).then(|| cgroup.read_own_bytes()).flatten();
            let now = cgroup.read_peak().map(|usage| PeakUsage {
                at_least: !self.emptied,
                own_bytes,
                ..usage
            });
            self.usage = PeakUsage::merge(self.usage, now);
            self.usage_every = (self.usage_every * 2).min(Duration::from_secs(1));
        }
        self.sample_events(cgroup);
    }
}

pub enum ScopeProbe {
    Populated(Box<JobCgroup>),
    Empty(Option<Box<JobCgroup>>),
}

/// Check whether a scope cgroup is currently populated using a single temporary
/// descriptor so startup recovery can budget descriptors before opening every
/// surviving job's full cgroup handle set.
pub fn scope_populated_in_root(cgroup_root: &Path, cgroup_path: &str) -> Result<bool> {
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
        return Ok(false);
    }
    let events_path = full_path.join("cgroup.events");
    match fs::read_to_string(&events_path) {
        Ok(text) => {
            let populated = parse_populated(&text)
                .context("cgroup.events did not contain a valid populated field")?;
            Ok(populated != 0)
        }
        Err(_) if !full_path.try_exists().unwrap_or(true) => Ok(false),
        Err(error) => Err(error)
            .with_context(|| format!("Cede could not read cgroup.events for {cgroup_path}.")),
    }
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
        return Ok(ScopeProbe::Empty(None));
    }
    match JobCgroup::open_in_root(cgroup_root, cgroup_path, true) {
        Ok(cgroup) if cgroup.is_empty()? => Ok(ScopeProbe::Empty(Some(Box::new(cgroup)))),
        Ok(cgroup) => Ok(ScopeProbe::Populated(Box::new(cgroup))),
        Err(_) if !full_path.try_exists().unwrap_or(true) => Ok(ScopeProbe::Empty(None)),
        Err(error) => Err(error),
    }
}

/// Open handles pinned to one job's cgroup v2 directory.
pub struct JobCgroup {
    path: String,
    dir: OwnedFd,
    events: OwnedFd,
    kill: OwnedFd,
    freeze: Option<OwnedFd>,
    // [0] = memory.events, [1] = memory.events.local
    memory_events: [Option<OwnedFd>; 2],
    // [0] = memory.peak, [1] = memory.swap.peak
    peak_fds: [Option<OwnedFd>; 2],
    stat: Option<OwnedFd>,
    swap: Option<OwnedFd>,
    base_events: [MemoryEventCounts; 2],
    adopted: bool,
    adopted_leaf_events: [Option<MemoryEventCounts>; 2],
    parent_events: Option<OwnedFd>,
    base_parent_events: MemoryEventCounts,
    base_oomd_kill: u64,
    leaf_max_bytes: Option<u64>,
    // True only when Cede read `max`. A failed read proves nothing.
    leaf_unlimited: bool,
    ancestors: Vec<AncestorLimit>,
}

impl JobCgroup {
    /// Open and verify a job's cgroup directory and control files before launch.
    pub fn open(cgroup_path: &str) -> Result<Self> {
        Self::open_in_root(Path::new("/sys/fs/cgroup"), cgroup_path, false)
    }

    #[cfg(test)]
    pub fn open_at(root: &Path, cgroup_path: &str) -> Result<Self> {
        Self::open_in_root(root, cgroup_path, false)
    }

    #[cfg(test)]
    pub fn open_adopted_at(root: &Path, cgroup_path: &str) -> Result<Self> {
        Self::open_in_root(root, cgroup_path, true)
    }

    fn open_in_root(root: &Path, cgroup_path: &str, adopted: bool) -> Result<Self> {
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
        let freeze = open_ctl("cgroup.freeze", OFlags::WRONLY).ok();
        let _procs = open_ctl("cgroup.procs", OFlags::RDONLY)?;
        let memory_events = [
            open_ctl("memory.events", OFlags::RDONLY).ok(),
            open_ctl("memory.events.local", OFlags::RDONLY).ok(),
        ];
        let peak_fds = [
            open_ctl("memory.peak", OFlags::RDONLY).ok(),
            open_ctl("memory.swap.peak", OFlags::RDONLY).ok(),
        ];
        let stat = open_ctl("memory.stat", OFlags::RDONLY).ok();
        let swap = open_ctl("memory.swap.current", OFlags::RDONLY).ok();
        // Snapshot ancestors before reading leaf counters so any ancestor OOM
        // whose victim kill arrives after `adopted_leaf_events` is read as zero
        // is guaranteed to show a post-adoption ancestor delta.
        let ancestors = snapshot_ancestors(root, &full);
        let adopted_leaf_events = memory_events.each_ref().map(|file| {
            file.as_ref()
                .and_then(|fd| read_memory_events_fd(fd).ok().flatten())
        });
        // A transient cede-<id>.scope starts with zero leaf OOM counters when
        // created for this job. When adopting it after a service restart, keep
        // the leaf baseline at zero so an OOM kill that already happened before
        // adoption is still detected, while `adopted_leaf_events` records what
        // already existed at adoption so mismatched periods never misattribute.
        let base_events = if adopted {
            [MemoryEventCounts::default(); 2]
        } else {
            adopted_leaf_events.map(Option::unwrap_or_default)
        };
        let parent_events = full.parent().and_then(|parent_dir| {
            open(
                parent_dir.join("memory.events"),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()
        });
        let base_parent_events = read_memory_events_opt(parent_events.as_ref());
        let leaf_max = parse_cgroup_limit_file(&full.join("memory.max"));
        let base_oomd_kill = if adopted { 0 } else { read_oomd_kill(&dir) };
        let cgroup = Self {
            path: cgroup_path.to_owned(),
            base_oomd_kill,
            leaf_unlimited: matches!(leaf_max, Ok(None)),
            leaf_max_bytes: leaf_max.ok().flatten(),
            ancestors,
            dir,
            events,
            kill,
            freeze,
            memory_events,
            peak_fds,
            stat,
            swap,
            base_events,
            adopted,
            adopted_leaf_events,
            parent_events,
            base_parent_events,
        };
        let _ = cgroup.is_empty().with_context(|| {
            format!("Cede could not read cgroup.events for {cgroup_path}. Nothing started.")
        })?;
        Ok(cgroup)
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn events_fd(&self) -> &OwnedFd {
        &self.events
    }

    /// Read peak memory and optional swap from pinned cgroup files. Returns
    /// `None` if `memory.peak` is missing, unreadable, or the group is gone.
    pub fn read_peak(&self) -> Option<PeakUsage> {
        Some(PeakUsage {
            memory_bytes: read_u64_fd(self.peak_fds[0].as_ref()?)?,
            swap_bytes: self.peak_fds[1].as_ref().and_then(read_u64_fd),
            at_least: false,
            own_bytes: None,
        })
    }

    /// The memory that the job holds right now without file cache, in RAM and swap together.
    fn read_own_bytes(&self) -> Option<u64> {
        let swap = || self.swap.as_ref().and_then(read_u64_fd).unwrap_or(0);
        let before = swap();
        let mut buf = [0u8; 16 * 1024];
        let n = pread(self.stat.as_ref()?, &mut buf, 0).ok()?;
        // A page that comes back to RAM between the reads must not count twice.
        own_bytes(std::str::from_utf8(&buf[..n]).ok()?, before.min(swap()))
    }

    /// Whether Linux has stopped every process of the job.
    pub fn is_frozen(&self) -> bool {
        let mut buf = [0u8; 512];
        let text = pread(&self.events, &mut buf, 0).map(|n| std::str::from_utf8(&buf[..n]));
        matches!(text, Ok(Ok(text)) if parse_kv_u64(text, "frozen") == Some(1))
    }

    /// Ask Linux to move this much of the job's memory to swap. Returns false when less than
    /// that could be moved, for example because the job may not use swap.
    pub fn move_to_swap(&self, bytes: u64) -> bool {
        let open = |file: &str, flags: OFlags| {
            openat(&self.dir, file, flags | OFlags::CLOEXEC, Mode::empty()).ok()
        };
        let swap_max = open("memory.swap.max", OFlags::RDONLY);
        if swap_max.is_some_and(|max| read_u64_fd(&max) == Some(0)) {
            return false;
        }
        let Some(reclaim) = open("memory.reclaim", OFlags::WRONLY) else {
            return false;
        };
        // File cache counts as available memory, so it can stay. Older kernels do not know
        // "max", and take a little of the cache with 200. Still older ones refuse both.
        for swappiness in ["max", "200"] {
            let request = format!("{bytes} swappiness={swappiness}");
            match write(&reclaim, request.as_bytes()) {
                Err(Errno::INVAL) => {}
                result => return result.is_ok(),
            }
        }
        false
    }

    /// Best-effort thaw of this job's cgroup so SIGTERM or normal execution can proceed.
    pub fn thaw(&self) {
        if let Some(fd) = &self.freeze {
            let _ = write(fd, b"0");
        }
    }

    /// List the limits above this job that ran out since launch, or `None` when
    /// Cede cannot read one of them and so cannot rule it out.
    fn ancestor_oom_hits(&self) -> Option<Vec<&AncestorLimit>> {
        ancestor_oom_hits(&self.ancestors)
    }

    /// Whether leaf OOM counters already showed OOM or OOM-kill activity at
    /// adoption time (or could not be read), meaning the leaf counters cover a
    /// longer period than the ancestor baselines captured at restart.
    fn had_pre_adoption_leaf_activity(&self) -> bool {
        let events_clean =
            self.adopted_leaf_events[0].is_some_and(|c| c.oom == 0 && c.oom_kill == 0);
        let local_clean = self.memory_events[1].is_none()
            || self.adopted_leaf_events[1].is_some_and(|c| c.oom == 0 && c.oom_kill == 0);
        !(events_clean && local_clean)
    }

    fn refine_vanished_cause(
        &self,
        cause: TerminationCause,
        parent_delta: Option<MemoryEventCounts>,
        shared_hits: Option<&[&AncestorLimit]>,
    ) -> Termination {
        if self.adopted
            && self.had_pre_adoption_leaf_activity()
            && !all_ancestors_zero_oom(&self.ancestors)
        {
            return Termination::new(cause);
        }
        // One kill under the parent, plus this unit's journal entry, proves the kill
        // was here. `oom` can be higher: the kernel may count several for one kill.
        if cause == TerminationCause::Memory
            && self.leaf_max_bytes.is_some()
            && parent_delta.is_some_and(|delta| delta.oom >= 1 && delta.oom_kill == 1)
            && shared_hits.is_some_and(<[_]>::is_empty)
        {
            return Termination::limit(
                TerminationCause::JobLimit,
                Some(self.path.clone()),
                self.leaf_max_bytes,
            );
        }
        // Without a limit of its own, the job can only have hit one above it. If
        // exactly one of those ran out since launch, that is the one.
        if cause == TerminationCause::Memory
            && self.leaf_unlimited
            && let Some([ancestor]) = shared_hits
        {
            return shared_limit(ancestor);
        }
        Termination::new(cause)
    }

    fn classify_leaf_kill(&self, watch: &MemoryWatch) -> Termination {
        let events_oom_rose = watch.peak[0].oom > self.base_events[0].oom;
        let local_oom_rose = watch.peak[1].oom > self.base_events[1].oom;
        let local_unknown = self.memory_events[1].is_none() || !watch.alive[1];
        if self.adopted && self.had_pre_adoption_leaf_activity() {
            // Leaf counters include pre-adoption events while ancestor baselines
            // start at adoption. Only when every ancestor still has zero lifetime
            // OOM events can a job limit be proven without ambiguity.
            if !all_ancestors_zero_oom(&self.ancestors) {
                return Termination::new(TerminationCause::Memory);
            }
            return classify_leaf_oom(
                &self.path,
                self.leaf_max_bytes,
                events_oom_rose,
                local_oom_rose,
                local_unknown,
                Some(&[]),
            );
        }
        let shared_hits = self.ancestor_oom_hits();
        classify_leaf_oom(
            &self.path,
            self.leaf_max_bytes,
            events_oom_rose,
            local_oom_rose,
            local_unknown,
            shared_hits.as_deref(),
        )
    }

    /// Classify a host-proven memory kill for this job's scope. Must run off
    /// the scheduler owner thread because the `ENODEV` fallback calls `journalctl`.
    pub fn classify_memory_termination(
        &self,
        watch: &mut MemoryWatch,
        outcome: &Outcome,
    ) -> Option<Termination> {
        if !matches!(outcome, Outcome::Exited { .. } | Outcome::Signaled { .. }) {
            return None;
        }
        watch.sample(self);
        if read_oomd_kill(&self.dir) > self.base_oomd_kill {
            return Some(Termination::new(TerminationCause::SystemdOomd));
        }
        if watch.peak[0].oom_kill > self.base_events[0].oom_kill
            || watch.peak[1].oom_kill > self.base_events[1].oom_kill
        {
            return Some(self.classify_leaf_kill(watch));
        }
        if self.memory_events[0].is_none() || watch.alive[0] {
            return None;
        }
        let parent_delta = self
            .parent_events
            .as_ref()
            .and_then(|file| read_memory_events_fd(file).ok().flatten())
            .map(|counts| MemoryEventCounts {
                oom: counts.oom.saturating_sub(self.base_parent_events.oom),
                oom_kill: counts
                    .oom_kill
                    .saturating_sub(self.base_parent_events.oom_kill),
            });
        if parent_delta.is_none_or(|delta| delta.oom_kill == 0) {
            return None;
        }
        let unit = self
            .path
            .rsplit('/')
            .next()
            .filter(|name| name.strip_suffix(".scope").is_some())?;
        let wait = if matches!(outcome, Outcome::Signaled { signal: 9 }) {
            JOURNAL_WAIT_KILLED
        } else {
            JOURNAL_WAIT_OTHER_EXIT
        };
        // Read these before the wait, so a limit that another job hits while Cede
        // waits is not blamed for this one.
        let shared_hits = self.ancestor_oom_hits();
        let cause = query_user_journal_termination(unit, wait)?;
        Some(self.refine_vanished_cause(cause, parent_delta, shared_hits.as_deref()))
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

fn own_bytes(stat: &str, swap: u64) -> Option<u64> {
    let field = |name| parse_kv_u64(stat, name);
    // A page can be in RAM and in swap: Linux has just written it and not dropped it yet, or
    // the job has read it back. `anon` misses the first kind. The page lists have both kinds,
    // and shared memory too.
    let used = field("anon")?.saturating_add(field("shmem")?);
    let lists = ["active_anon", "inactive_anon"].map(|name| field(name).unwrap_or(0));
    let in_ram = used.max(lists[0].saturating_add(lists[1]));
    // An old kernel does not say how much is in both, so there the swap does not count.
    let only_in_swap = field("swapcached").map_or(0, |both| swap.saturating_sub(both));
    // Linux before 5.18 has no `kernel` line.
    let kernel = field("kernel")
        .unwrap_or(0)
        .saturating_sub(field("slab_reclaimable").unwrap_or(0));
    Some(
        in_ram
            .saturating_add(field("sock").unwrap_or(0))
            .saturating_add(kernel)
            .saturating_add(only_in_swap),
    )
}

fn read_u64_fd(fd: &OwnedFd) -> Option<u64> {
    let mut buf = [0u8; 64];
    let n = pread(fd, &mut buf, 0).ok()?;
    std::str::from_utf8(&buf[..n]).ok()?.trim().parse().ok()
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

pub(super) fn parse_kv_u64(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(' ')?;
        (key == name).then(|| value.trim().parse::<u64>().ok())?
    })
}

fn parse_populated(text: &str) -> Option<u64> {
    parse_kv_u64(text, "populated")
}

fn parse_memory_events(text: &str) -> Option<MemoryEventCounts> {
    Some(MemoryEventCounts {
        oom: parse_kv_u64(text, "oom")?,
        oom_kill: parse_kv_u64(text, "oom_kill")?,
    })
}

fn read_memory_events_fd(fd: &OwnedFd) -> rustix::io::Result<Option<MemoryEventCounts>> {
    let mut buf = [0u8; 512];
    let count = pread(fd, &mut buf, 0)?;
    Ok(std::str::from_utf8(&buf[..count])
        .ok()
        .and_then(parse_memory_events))
}

fn read_memory_events_opt(file: Option<&OwnedFd>) -> MemoryEventCounts {
    file.and_then(|fd| read_memory_events_fd(fd).ok().flatten())
        .unwrap_or_default()
}

fn read_oomd_kill(dir: &OwnedFd) -> u64 {
    let mut buf = [0u8; 64];
    fgetxattr(dir, c"user.oomd_kill", &mut buf[..])
        .ok()
        .and_then(|count| std::str::from_utf8(&buf[..count]).ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn snapshot_ancestors(root: &Path, leaf: &Path) -> Vec<AncestorLimit> {
    let mut ancestors = Vec::new();
    for dir in leaf.ancestors().skip(1) {
        let path = if dir == root {
            "/".to_owned()
        } else if let Ok(relative) = dir.strip_prefix(root) {
            format!("/{}", relative.display())
        } else {
            break;
        };
        let events = dir.join("memory.events.local");
        // The host root has no memory limit or local events. A delegated root can have both.
        if dir == root
            && matches!(events.try_exists(), Ok(false))
            && matches!(dir.join("memory.max").try_exists(), Ok(false))
        {
            break;
        }
        ancestors.push(AncestorLimit {
            path,
            dir: dir.to_path_buf(),
            base_local_oom: fs::read_to_string(events)
                .ok()
                .and_then(|text| parse_memory_events(&text).map(|counts| counts.oom)),
        });
        if dir == root {
            break;
        }
    }
    ancestors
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
        .split(|&byte| byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<JournalEntry>(line).ok())
        .filter(|entry| entry.user_unit.as_deref() == Some(unit))
    {
        if entry.message_id.as_deref() == Some(MSG_OOMD_KILL) {
            return Some(TerminationCause::SystemdOomd);
        }
        saw_memory |= entry.message_id.as_deref() == Some(MSG_KERNEL_OOM)
            || entry.unit_result.as_deref() == Some("oom-kill");
    }
    saw_memory.then_some(TerminationCause::Memory)
}

enum JournalCall {
    Ok(Vec<u8>),
    Failed,
    TimedOut,
}

fn active_journal_wait(wait: Duration) -> (Duration, Duration) {
    let total = wait.max(JOURNAL_CALL_TIMEOUT);
    let active_wait = wait.min(total.saturating_sub(JOURNAL_FALLBACK_RESERVE));
    (active_wait, total)
}

/// Return readable active `user-<uid>.journal` files under `/run/log/journal`
/// and `/var/log/journal` so polling avoids faulting older archived files.
fn active_user_journal_files_in(roots: &[&Path], machine_id: &str, uid: u32) -> Vec<PathBuf> {
    if machine_id.len() != 32 || !machine_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Vec::new();
    }
    let filename = format!("user-{uid}.journal");
    roots
        .iter()
        .map(|root| root.join(machine_id).join(&filename))
        .filter(|path| {
            fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
                && open(
                    path,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .is_ok()
        })
        .collect()
}

fn active_user_journal_files() -> Vec<PathBuf> {
    let Ok(raw) = fs::read_to_string("/etc/machine-id") else {
        return Vec::new();
    };
    active_user_journal_files_in(
        &[Path::new("/run/log/journal"), Path::new("/var/log/journal")],
        raw.trim(),
        geteuid().as_raw(),
    )
}

fn run_journalctl_once(files: &[PathBuf], unit: &str, deadline: Instant) -> JournalCall {
    let mut command = Command::new("journalctl");
    if files.is_empty() {
        command.arg("--user");
    } else {
        for file in files {
            command.arg("--file").arg(file);
        }
    }
    let Ok(mut child) = command
        .args([
            "--no-pager",
            "-o",
            "json",
            "--output-fields=USER_UNIT,MESSAGE_ID,UNIT_RESULT",
            "-r",
            "-n",
            "16",
        ])
        .arg(format!("USER_UNIT={unit}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return JournalCall::Failed;
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return JournalCall::Failed;
    };
    let (mut output, mut chunk, mut complete) = (Vec::new(), [0u8; 4096], false);
    while Instant::now() < deadline {
        let wait = poll_timeout(deadline.saturating_duration_since(Instant::now()));
        match poll(&mut [PollFd::new(&stdout, PollFlags::IN)], Some(&wait)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => match read(&stdout, &mut chunk[..]) {
                Ok(0) => complete = true,
                Ok(bytes) => {
                    output.extend_from_slice(&chunk[..bytes.min(MAX_JOURNAL_BYTES - output.len())]);
                    complete = output.len() >= MAX_JOURNAL_BYTES;
                }
                Err(Errno::INTR) => continue,
                Err(_) => break,
            },
            Err(_) => break,
        }
        if complete {
            break;
        }
    }
    drop(stdout);
    while complete && Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return if status.success() {
                JournalCall::Ok(output)
            } else {
                JournalCall::Failed
            };
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = child.kill();
    let _ = child.wait();
    if Instant::now() >= deadline {
        JournalCall::TimedOut
    } else {
        JournalCall::Failed
    }
}

fn poll_journalctl(
    files: &[PathBuf],
    unit: &str,
    started: Instant,
    wait: Duration,
    deadline: Instant,
) -> Option<TerminationCause> {
    loop {
        let JournalCall::Ok(output) = run_journalctl_once(files, unit, deadline) else {
            return None;
        };
        let cause = parse_journal_termination(&output, unit);
        if cause.is_some() || started.elapsed() + JOURNAL_RETRY >= wait {
            return cause;
        }
        std::thread::sleep(JOURNAL_RETRY);
    }
}

fn query_user_journal_termination(unit: &str, wait: Duration) -> Option<TerminationCause> {
    let started = Instant::now();
    let (active_wait, total) = active_journal_wait(wait);
    let deadline = started + total;
    let active = active_user_journal_files();
    if active.is_empty() {
        return poll_journalctl(&[], unit, started, wait, deadline);
    }
    loop {
        match run_journalctl_once(&active, unit, deadline) {
            JournalCall::Ok(output) => {
                if let Some(cause) = parse_journal_termination(&output, unit) {
                    return Some(cause);
                }
            }
            JournalCall::Failed => {
                return poll_journalctl(&[], unit, started, wait, deadline);
            }
            JournalCall::TimedOut => return None,
        }
        if started.elapsed() + JOURNAL_RETRY >= active_wait {
            break;
        }
        std::thread::sleep(JOURNAL_RETRY);
    }
    let JournalCall::Ok(output) = run_journalctl_once(&[], unit, deadline) else {
        return None;
    };
    // The record can still arrive in what is left of the wait.
    let cause = parse_journal_termination(&output, unit);
    if cause.is_some() || started.elapsed() + JOURNAL_RETRY >= wait {
        return cause;
    }
    poll_journalctl(&active, unit, started, wait, deadline)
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
            "{{\"USER_UNIT\":\"other.scope\",\"MESSAGE_ID\":\"{MSG_KERNEL_OOM}\"}}\n{{\"USER_UNIT\":\"{unit}\",\"MESSAGE_ID\":\"{MSG_KERNEL_OOM}\"}}\n"
        );
        let oomd = format!("{{\"USER_UNIT\":\"{unit}\",\"MESSAGE_ID\":\"{MSG_OOMD_KILL}\"}}\n");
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

        let root = tempfile::tempdir().unwrap();
        let path = format!("/s.slice/{unit}");
        let leaf = root.path().join("s.slice").join(unit);
        fs::create_dir_all(&leaf).unwrap();
        let zero = "oom 0\noom_kill 0\n";
        fs::write(root.path().join("s.slice/memory.events.local"), zero).unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 1\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", zero),
            ("memory.events.local", zero),
            ("memory.max", "16777216\n"),
        ] {
            fs::write(leaf.join(name), value).unwrap();
        }
        let mut cgroup = JobCgroup::open_at(root.path(), &path).unwrap();
        let mut watch = MemoryWatch::new(&cgroup);
        fs::write(leaf.join("memory.events"), "oom 0\noom_kill 1\n").unwrap();
        let sig9 = Outcome::Signaled { signal: 9 };
        let memory = Termination::new(TerminationCause::Memory);
        assert_eq!(
            cgroup.classify_memory_termination(&mut watch, &sig9),
            Some(memory.clone())
        );
        let delta = |oom, oom_kill| Some(MemoryEventCounts { oom, oom_kill });
        let refine = |cgroup: &JobCgroup, delta| {
            let hits = cgroup.ancestor_oom_hits();
            cgroup.refine_vanished_cause(TerminationCause::Memory, delta, hits.as_deref())
        };
        let (unique, sibling, counted_twice) = (delta(1, 1), delta(2, 2), delta(2, 1));
        let job_limit =
            Termination::limit(TerminationCause::JobLimit, Some(path), Some(16_777_216));
        assert_eq!(refine(&cgroup, unique), job_limit);
        assert_eq!(refine(&cgroup, counted_twice), job_limit);
        assert_eq!(refine(&cgroup, sibling), memory);
        fs::write(
            root.path().join("s.slice/memory.events.local"),
            "oom 1\noom_kill 1\n",
        )
        .unwrap();
        assert_eq!(refine(&cgroup, unique), memory);

        // The shared limit is named only for a job known to have none of its own.
        let known_limit = cgroup.leaf_max_bytes.take();
        assert_eq!(refine(&cgroup, unique), memory);
        cgroup.leaf_unlimited = true;
        assert_eq!(refine(&cgroup, unique).cause, TerminationCause::SharedLimit);
        (cgroup.leaf_max_bytes, cgroup.leaf_unlimited) = (known_limit, false);

        // The job reached its own limit and a shared limit also ran out.
        let own_limit = "oom 1\noom_kill 1\n";
        fs::write(leaf.join("memory.events"), own_limit).unwrap();
        fs::write(leaf.join("memory.events.local"), own_limit).unwrap();
        assert_eq!(
            cgroup.classify_memory_termination(&mut watch, &sig9),
            Some(memory.clone())
        );
        let shared_events = root.path().join("s.slice/memory.events.local");
        fs::write(&shared_events, zero).unwrap();
        // The scope vanished after memory.events was read, before the local file.
        let mut half_read = MemoryWatch::new(&cgroup);
        half_read.alive[1] = false;
        assert_eq!(
            cgroup.classify_memory_termination(&mut half_read, &sig9),
            Some(job_limit.clone())
        );
        assert_eq!(
            cgroup.classify_memory_termination(&mut watch, &sig9),
            Some(job_limit)
        );
        // An unreadable shared limit cannot be ruled out.
        fs::remove_file(&shared_events).unwrap();
        assert_eq!(
            cgroup.classify_memory_termination(&mut watch, &sig9),
            Some(memory.clone())
        );
        assert_eq!(refine(&cgroup, unique), memory);

        // The ancestor was unreadable when the scope was opened.
        fs::write(leaf.join("memory.events"), zero).unwrap();
        fs::write(leaf.join("memory.events.local"), zero).unwrap();
        let cgroup = JobCgroup::open_at(root.path(), &cgroup.path).unwrap();
        let mut watch = MemoryWatch::new(&cgroup);
        fs::write(leaf.join("memory.events.local"), own_limit).unwrap();
        assert_eq!(
            cgroup.classify_memory_termination(&mut watch, &sig9),
            Some(memory)
        );
    }

    #[test]
    fn selects_only_active_user_journal_files_and_reserves_fallback_time() {
        assert_eq!(
            active_journal_wait(JOURNAL_WAIT_KILLED),
            (Duration::from_millis(3_500), JOURNAL_WAIT_KILLED)
        );
        assert_eq!(
            active_journal_wait(JOURNAL_WAIT_OTHER_EXIT),
            (JOURNAL_WAIT_OTHER_EXIT, JOURNAL_CALL_TIMEOUT)
        );

        let mid = "0123456789abcdef0123456789abcdef";
        let root = tempfile::tempdir().unwrap();
        let run_root = root.path().join("run");
        let var_root = root.path().join("var");
        let run_mid = run_root.join(mid);
        let var_mid = var_root.join(mid);
        fs::create_dir_all(&run_mid).unwrap();
        fs::create_dir_all(&var_mid).unwrap();

        let active_run = run_mid.join("user-1000.journal");
        let active_var = var_mid.join("user-1000.journal");
        File::create(&active_run).unwrap();
        File::create(&active_var).unwrap();
        File::create(var_mid.join("user-1000@01-02-03.journal")).unwrap();
        File::create(var_mid.join("user-1000@01-02-04.journal~")).unwrap();
        File::create(var_mid.join("user-2000.journal")).unwrap();
        File::create(var_mid.join("system.journal")).unwrap();

        assert_eq!(
            active_user_journal_files_in(&[&run_root, &var_root], mid, 1000),
            vec![active_run.clone(), active_var.clone()]
        );
        assert_eq!(
            active_user_journal_files_in(&[&run_root, &var_root], "short", 1000),
            Vec::<PathBuf>::new()
        );

        fs::remove_file(&active_var).unwrap();
        std::os::unix::fs::symlink(&active_run, &active_var).unwrap();
        assert_eq!(
            active_user_journal_files_in(&[&run_root, &var_root], mid, 1000),
            vec![active_run]
        );
    }

    #[test]
    fn reads_peak_files_without_guessing_on_missing_or_active_cgroup() {
        let root = tempfile::tempdir().unwrap();
        let cg = root.path().join("job.scope");
        fs::create_dir(&cg).unwrap();
        let put = |f, v: &str| fs::write(cg.join(f), v).unwrap();
        put("cgroup.events", "populated 0\n");
        put("cgroup.kill", "");
        put("cgroup.procs", "");
        let open = || JobCgroup::open_at(root.path(), "/job.scope").unwrap();
        let pair = |p: Option<PeakUsage>| p.map(|x| (x.memory_bytes, x.swap_bytes));
        let known = |w: &MemoryWatch| w.usage().map(|x| (x.memory_bytes, x.at_least));
        assert_eq!(open().read_peak(), None);
        put("memory.peak", "41943040\n");
        assert_eq!(pair(open().read_peak()), Some((41_943_040, None)));
        put("memory.swap.peak", "0\n");
        put("cgroup.events", "populated 1\n");
        let live = open();
        let mut watch = MemoryWatch::new(&live);
        watch.sample(&live);
        assert_eq!(known(&watch), Some((41_943_040, true)));
        // systemd removed the group before the last reading.
        let mut missed = MemoryWatch::new(&live);
        missed.sample(&live);
        put("memory.peak", "");
        put("cgroup.events", "populated 0\n");
        missed.sample(&live);
        assert_eq!(known(&missed), Some((41_943_040, true)));
        put("memory.peak", "52428800\n");
        watch.sample(&live);
        assert_eq!(known(&watch), Some((52_428_800, false)));
        assert_eq!(pair(watch.usage()), Some((52_428_800, Some(0))));
        assert_eq!(watch.next_sample_in(), None);
        put("memory.peak", "bad\n");
        assert_eq!(live.read_peak(), None);
    }

    #[test]
    fn own_memory_leaves_out_file_cache_and_an_emptied_group() {
        let root = tempfile::tempdir().unwrap();
        let cg = root.path().join("job.scope");
        fs::create_dir(&cg).unwrap();
        let put = |f, v: &str| fs::write(cg.join(f), v).unwrap();
        put("cgroup.events", "populated 1\n");
        put("cgroup.kill", "");
        put("cgroup.procs", "");
        put("memory.peak", "9000\n");
        let stat = |anon: u64| {
            format!("anon {anon}\nfile 8000\nkernel 50\nsock 7\nshmem 200\nslab_reclaimable 30\n")
        };
        put("memory.stat", &stat(1000));
        let live = JobCgroup::open_at(root.path(), "/job.scope").unwrap();
        let mut watch = MemoryWatch::new(&live);
        let own = |w: &MemoryWatch| w.usage().unwrap().own_bytes;
        watch.sample(&live);
        assert_eq!(own(&watch), Some(1227));
        put("memory.stat", &stat(100));
        watch.sample(&live);
        assert_eq!(own(&watch), Some(1227), "the highest reading counts");
        put("cgroup.events", "populated 0\n");
        watch.sample(&live);
        assert_eq!(own(&watch), Some(1227));
        let mut late = MemoryWatch::new(&live);
        late.sample(&live);
        assert_eq!(own(&late), None, "too late to tell");
    }

    #[test]
    fn own_memory_counts_each_page_once_wherever_it_is() {
        // Read from a real job with 203 MiB, which took 60 MiB more while it was in swap.
        for (state, [anon, lists, both, swap], expected) in [
            ("in RAM", [203, 202, 0, 0], 203),
            ("moved to swap", [0, 116, 116, 203], 203),
            ("60 MiB more", [60, 176, 116, 203], 263),
            ("read back", [200, 200, 200, 203], 203),
        ] {
            let stat = format!(
                "anon {anon}\nshmem 0\nswapcached {both}\ninactive_anon {lists}\nactive_anon 0\n"
            );
            assert_eq!(own_bytes(&stat, swap), Some(expected), "{state}");
        }
        assert_eq!(own_bytes("anon 5\n", 9), None);
        // An old kernel does not say how much is in both.
        assert_eq!(own_bytes("anon 5\nshmem 1\n", 9), Some(6));
    }

    #[test]
    fn adopted_scope_and_exit_baseline_report_own_limit_oom() {
        let root = tempfile::tempdir().unwrap();
        let unit = "cede-22222222-2222-4222-8222-222222222222.scope";
        let path = format!("/s.slice/{unit}");
        let leaf = root.path().join("s.slice").join(unit);
        fs::create_dir_all(&leaf).unwrap();
        let zero = "oom 0\noom_kill 0\n";
        let hit = "oom 1\noom_kill 1\n";
        fs::write(root.path().join("s.slice/memory.events.local"), zero).unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 1\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", zero),
            ("memory.events.local", zero),
            ("memory.max", "33554432\n"),
        ] {
            fs::write(leaf.join(name), value).unwrap();
        }
        let baseline = ExitOomBaseline::capture_in_root(root.path(), &path).unwrap();
        assert_eq!(baseline.classify_after_exit(), None);

        // An OOM kill happens before adoption; open_adopted_at must keep zero leaf
        // baselines so classify_memory_termination still reports JobLimit.
        fs::write(leaf.join("memory.events"), hit).unwrap();
        fs::write(leaf.join("memory.events.local"), hit).unwrap();
        let want = Termination::limit(
            TerminationCause::JobLimit,
            Some(path.clone()),
            Some(33_554_432),
        );
        assert_eq!(baseline.classify_after_exit(), Some(want.clone()));

        let adopted = JobCgroup::open_adopted_at(root.path(), &path).unwrap();
        let mut watch = MemoryWatch::new(&adopted);
        let sig9 = Outcome::Signaled { signal: 9 };
        assert_eq!(
            adopted.classify_memory_termination(&mut watch, &sig9),
            Some(want)
        );
    }

    fn write_fake_leaf(leaf: &Path, events: &str, local: &str, max_bytes: &str) {
        fs::create_dir_all(leaf).unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 1\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", events),
            ("memory.events.local", local),
            ("memory.max", max_bytes),
        ] {
            fs::write(leaf.join(name), value).unwrap();
        }
    }

    #[test]
    fn adopted_scope_reports_ambiguity_for_pre_adoption_shared_and_mixed_counters() {
        let root = tempfile::tempdir().unwrap();
        let sig9 = Outcome::Signaled { signal: 9 };
        let memory = Termination::new(TerminationCause::Memory);
        let slice = root.path().join("s.slice");
        fs::create_dir_all(&slice).unwrap();
        fs::write(slice.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(slice.join("memory.max"), "67108864\n").unwrap();

        // 1. Pre-adoption shared-limit kill without parent `.exit` evidence -> ambiguous `memory`.
        let shared_unit = "cede-33333333-3333-4333-8333-333333333333.scope";
        write_fake_leaf(
            &slice.join(shared_unit),
            "oom 0\noom_kill 1\n",
            "oom 0\noom_kill 1\n",
            "33554432\n",
        );
        let shared_cg =
            JobCgroup::open_adopted_at(root.path(), &format!("/s.slice/{shared_unit}")).unwrap();
        assert_eq!(
            shared_cg.classify_memory_termination(&mut MemoryWatch::new(&shared_cg), &sig9),
            Some(memory.clone())
        );

        // 2. Mixed pre-adoption recoverable leaf OOM + pre-adoption shared-limit kill ->
        // ambiguous `memory`, never an unsupported `job_limit`.
        let mixed_unit = "cede-44444444-4444-4444-8444-444444444444.scope";
        write_fake_leaf(
            &slice.join(mixed_unit),
            "oom 1\noom_kill 1\n",
            "oom 1\noom_kill 1\n",
            "33554432\n",
        );
        let mixed_cg =
            JobCgroup::open_adopted_at(root.path(), &format!("/s.slice/{mixed_unit}")).unwrap();
        assert_eq!(
            mixed_cg.classify_memory_termination(&mut MemoryWatch::new(&mixed_cg), &sig9),
            Some(memory.clone())
        );

        // 3. Mixed counters spanning adoption: pre-adoption recoverable leaf OOM followed
        // by post-adoption shared-limit kill -> ambiguous `memory`, never `job_limit`.
        let span_slice = root.path().join("span.slice");
        let span_unit = "cede-55555555-5555-4555-8555-555555555555.scope";
        fs::create_dir_all(&span_slice).unwrap();
        fs::write(
            span_slice.join("memory.events.local"),
            "oom 0\noom_kill 0\n",
        )
        .unwrap();
        fs::write(span_slice.join("memory.max"), "67108864\n").unwrap();
        let span_leaf = span_slice.join(span_unit);
        write_fake_leaf(
            &span_leaf,
            "oom 1\noom_kill 0\n",
            "oom 1\noom_kill 0\n",
            "33554432\n",
        );
        let span_cg =
            JobCgroup::open_adopted_at(root.path(), &format!("/span.slice/{span_unit}")).unwrap();
        let mut span_watch = MemoryWatch::new(&span_cg);
        fs::write(
            span_slice.join("memory.events.local"),
            "oom 1\noom_kill 1\n",
        )
        .unwrap();
        fs::write(span_leaf.join("memory.events"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(span_leaf.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        assert_eq!(
            span_cg.classify_memory_termination(&mut span_watch, &sig9),
            Some(memory)
        );

        // 4. Clean post-adoption own-limit kill (zero leaf activity at adoption while
        // ancestor already had unrelated oom=2) still proves `job_limit`.
        let clean_unit = "cede-66666666-6666-4666-8666-666666666666.scope";
        let clean_path = format!("/s.slice/{clean_unit}");
        let clean_leaf = slice.join(clean_unit);
        fs::write(slice.join("memory.events.local"), "oom 2\noom_kill 2\n").unwrap();
        write_fake_leaf(
            &clean_leaf,
            "oom 0\noom_kill 0\n",
            "oom 0\noom_kill 0\n",
            "33554432\n",
        );
        let clean_cg = JobCgroup::open_adopted_at(root.path(), &clean_path).unwrap();
        let mut clean_watch = MemoryWatch::new(&clean_cg);
        fs::write(clean_leaf.join("memory.events"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(
            clean_leaf.join("memory.events.local"),
            "oom 1\noom_kill 1\n",
        )
        .unwrap();
        assert_eq!(
            clean_cg.classify_memory_termination(&mut clean_watch, &sig9),
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(clean_path),
                Some(33_554_432),
            ))
        );
    }

    #[test]
    fn adopted_watch_retains_captured_oom_counts_when_scope_vanishes_before_first_sample() {
        let root = tempfile::tempdir().unwrap();
        let sig9 = Outcome::Signaled { signal: 9 };
        let slice = root.path().join("vanish.slice");
        fs::create_dir_all(&slice).unwrap();
        fs::write(slice.join("memory.events.local"), "oom 0\noom_kill 0\n").unwrap();
        fs::write(slice.join("memory.max"), "67108864\n").unwrap();

        // 1. Pre-adoption own-limit kill captured in open_in_root, then scope vanishes
        // before MemoryWatch::new and before any watcher poll can read the fds again.
        let own_unit = "cede-77777777-7777-4777-8777-777777777777.scope";
        let own_path = format!("/vanish.slice/{own_unit}");
        let own_leaf = slice.join(own_unit);
        write_fake_leaf(
            &own_leaf,
            "oom 1\noom_kill 1\n",
            "oom 1\noom_kill 1\n",
            "33554432\n",
        );
        let own_cg = JobCgroup::open_adopted_at(root.path(), &own_path).unwrap();
        fs::write(own_leaf.join("memory.events"), "").unwrap();
        fs::write(own_leaf.join("memory.events.local"), "").unwrap();
        fs::remove_dir_all(&own_leaf).unwrap();
        let mut own_watch = MemoryWatch::new(&own_cg);
        own_watch.alive = [false, false];
        own_watch.sample_events(&own_cg);
        assert_eq!(
            own_cg.classify_memory_termination(&mut own_watch, &sig9),
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(own_path),
                Some(33_554_432),
            ))
        );

        // 2. Pre-adoption shared-limit kill captured in open_in_root, then scope vanishes
        // before the first watcher poll -> retains ambiguous `memory` instead of `None`.
        fs::write(slice.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        let shared_unit = "cede-88888888-8888-4888-8888-888888888888.scope";
        let shared_path = format!("/vanish.slice/{shared_unit}");
        let shared_leaf = slice.join(shared_unit);
        write_fake_leaf(
            &shared_leaf,
            "oom 0\noom_kill 1\n",
            "oom 0\noom_kill 1\n",
            "33554432\n",
        );
        let shared_cg = JobCgroup::open_adopted_at(root.path(), &shared_path).unwrap();
        fs::write(shared_leaf.join("memory.events"), "").unwrap();
        fs::write(shared_leaf.join("memory.events.local"), "").unwrap();
        fs::remove_dir_all(&shared_leaf).unwrap();
        let mut shared_watch = MemoryWatch::new(&shared_cg);
        shared_watch.alive = [false, false];
        shared_watch.sample_events(&shared_cg);
        assert_eq!(
            shared_cg.classify_memory_termination(&mut shared_watch, &sig9),
            Some(Termination::new(TerminationCause::Memory))
        );
    }

    #[test]
    fn unreadable_memory_events_with_local_oom_and_shared_delta_is_ambiguous() {
        let root = tempfile::tempdir().unwrap();
        let sig9 = Outcome::Signaled { signal: 9 };
        let memory = Termination::new(TerminationCause::Memory);
        let slice = root.path().join("partial.slice");
        fs::create_dir_all(&slice).unwrap();
        fs::write(slice.join("memory.events.local"), "oom 0\noom_kill 0\n").unwrap();
        fs::write(slice.join("memory.max"), "67108864\n").unwrap();

        let unit = "cede-99999999-9999-4999-8999-999999999999.scope";
        let path = format!("/partial.slice/{unit}");
        let leaf = slice.join(unit);
        write_fake_leaf(
            &leaf,
            "oom 0\noom_kill 0\n",
            "oom 0\noom_kill 0\n",
            "33554432\n",
        );

        // 1. Job-parent ExitOomBaseline path with unreadable memory.events,
        // positive memory.events.local, and a shared ancestor delta -> `memory`.
        let baseline = ExitOomBaseline::capture_in_root(root.path(), &path).unwrap();
        fs::remove_file(leaf.join("memory.events")).unwrap();
        fs::write(leaf.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(slice.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        assert_eq!(baseline.classify_after_exit(), Some(memory.clone()));

        // 2. Service-side JobCgroup watcher path with missing/unreadable memory.events,
        // positive memory.events.local, and a shared ancestor delta -> `memory`.
        fs::write(slice.join("memory.events.local"), "oom 0\noom_kill 0\n").unwrap();
        fs::write(leaf.join("memory.events.local"), "oom 0\noom_kill 0\n").unwrap();
        let cgroup = JobCgroup::open_at(root.path(), &path).unwrap();
        let mut watch = MemoryWatch::new(&cgroup);
        fs::write(leaf.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(slice.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        assert_eq!(
            cgroup.classify_memory_termination(&mut watch, &sig9),
            Some(memory)
        );
    }
}

//! Cgroup teardown, detached cleanup on worker death, and single-round cancel signaling.
use super::{
    AdoptedJob, CancelExitLifecycle, OwnerMessage, RuntimeHealth,
    guard::{GuardHandle, remove_and_wait_opt},
};
use crate::{
    linux::{
        cgroup::{JobCgroup, MemoryWatch, TEARDOWN_GRACE, poll_timeout},
        process::{ProcStatProbe, is_gone_io_error, probe_process_start_ticks, process_identity},
    },
    receipt::{PeakUsage, ProcessIdentity},
};
use anyhow::{Context, Result};
use cede::{
    is_same_or_descendant,
    scheduler::{JobId, ScopeInfo},
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
};
use std::{
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

struct AdoptedWatchState {
    memory_watch: MemoryWatch,
    empty_peak: Option<PeakUsage>,
}

/// Saves the exit, termination cause, and peak of an adopted job. Only call it
/// after reporting the empty scope, because a slow disk must not hold the job's
/// reservation.
pub(super) struct AdoptedSaver {
    state_dir: PathBuf,
    id: Uuid,
    cgroup: Arc<JobCgroup>,
    watch: Mutex<AdoptedWatchState>,
    pub(super) lifecycle: Arc<CancelExitLifecycle>,
    health: Arc<RuntimeHealth>,
    done: Mutex<bool>,
}

impl AdoptedSaver {
    pub(super) fn sample_events(&self) {
        let mut watch = self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        watch.memory_watch.sample_events(&self.cgroup);
    }

    /// Capture the final memory events and exact peak immediately after
    /// confirming the scope is empty, before systemd can remove the cgroup.
    pub(super) fn record_empty(&self) {
        let _ = self.lifecycle.claim_exit_collected();
        let mut watch = self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        watch.memory_watch.sample_events(&self.cgroup);
        if watch.empty_peak.is_none() {
            watch.empty_peak = self.cgroup.read_peak();
        }
    }

    pub(super) fn push_poll_fds<'a>(&self, cgroup: &'a JobCgroup, poll_fds: &mut Vec<PollFd<'a>>) {
        let watch = self
            .watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        watch
            .memory_watch
            .push_memory_event_poll_fds(cgroup, poll_fds);
    }

    pub(super) fn save_if_needed(&self) {
        let mut done = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *done {
            return;
        }
        // Snapshot watch state under the mutex and release it immediately so
        // classification, journal queries, and receipt I/O never stall the
        // shared adopted watcher thread for other adopted jobs.
        let (mut memory_watch, empty_peak) = {
            let watch = self
                .watch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (watch.memory_watch.clone(), watch.empty_peak)
        };
        memory_watch.sample_events(&self.cgroup);
        let peak = empty_peak.or_else(|| self.cgroup.read_peak());
        let owner_cancelled = self.lifecycle.is_owner_cancelled();
        match crate::linux::settle_adopted(
            &self.state_dir,
            self.id,
            Some((&self.cgroup, &mut memory_watch)),
            peak,
            owner_cancelled,
        ) {
            Ok(()) => *done = true,
            Err(err) => crate::stderr::write_line(format_args!(
                "cede: Could not save the result of adopted job {}: {err:#}",
                self.id
            )),
        }
    }

    /// Save on another thread, so the owner or watcher can go on to the other jobs.
    pub(super) fn save_in_background(self: &Arc<Self>) {
        let saver = Arc::clone(self);
        let guard = self.health.begin_settle();
        let spawned = thread::Builder::new()
            .name("cede-settle".to_owned())
            .spawn(move || {
                let _guard = guard;
                saver.save_if_needed();
            });
        if let Err(err) = spawned {
            crate::stderr::write_line(format_args!(
                "cede: Could not save the result of adopted job {}: {err}",
                self.id
            ));
        }
    }
}

pub(super) fn prepare_adopted(
    state_dir: &Path,
    health: &Arc<RuntimeHealth>,
    adopted: Vec<AdoptedJob>,
) -> (Vec<(AdoptedJob, Arc<AdoptedSaver>)>, Vec<AdoptedWatch>) {
    adopted
        .into_iter()
        .map(|job| {
            let id = JobId(job.receipt.id.as_u128());
            let (cg, proc) = (Arc::clone(&job.cgroup), job.receipt.process);
            let mut memory_watch = MemoryWatch::new(&cg);
            memory_watch.sample_events(&cg);
            let saver = Arc::new(AdoptedSaver {
                state_dir: state_dir.to_owned(),
                id: job.receipt.id,
                cgroup: Arc::clone(&cg),
                watch: Mutex::new(AdoptedWatchState {
                    memory_watch,
                    empty_peak: None,
                }),
                lifecycle: Arc::new(CancelExitLifecycle::new()),
                health: Arc::clone(health),
                done: Mutex::new(false),
            });
            let watch = AdoptedWatch {
                id,
                cgroup: cg,
                main_process: proc,
                saver: Arc::clone(&saver),
            };
            ((job, saver), watch)
        })
        .unzip()
}

#[cfg(test)]
pub(super) type CleanupHook =
    Arc<dyn Fn(JobId, &str, thread::ThreadId, Option<&str>) + Send + Sync>;

#[cfg(test)]
#[derive(Clone, Default)]
pub(super) struct CleanupTestConfig {
    pub(super) hook: Arc<std::sync::Mutex<Option<CleanupHook>>>,
    pub(super) fail_spawn: Arc<std::sync::atomic::AtomicBool>,
}

pub(super) fn teardown_cgroup(
    cgroup: &JobCgroup,
    sigterm: bool,
    wait_grace: bool,
    mut on_signaled: impl FnMut(),
    mut on_slow: impl FnMut(&str),
) -> Result<()> {
    if cgroup.is_empty()? {
        on_signaled();
        return Ok(());
    }
    cgroup.thaw();
    if sigterm {
        cgroup.send_sigterm(&cgroup.processes().unwrap_or_default());
    }
    on_signaled();
    if wait_grace {
        let deadline = Instant::now() + TEARDOWN_GRACE;
        while !cgroup.is_empty()? {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = poll_timeout(deadline.saturating_duration_since(now));
            let _ = poll(
                &mut [PollFd::new(
                    cgroup.events_fd(),
                    PollFlags::PRI | PollFlags::ERR,
                )],
                Some(&wait),
            );
        }
    }
    cgroup.kill_and_wait_empty(&mut on_slow)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_detached_cleanup(
    owner_tx: mpsc::Sender<OwnerMessage>,
    id: JobId,
    uuid: Uuid,
    scope_path: &str,
    cgroup: Option<Arc<JobCgroup>>,
    pidfd: Option<Arc<OwnedFd>>,
    stop_fd: Option<Arc<OwnedFd>>,
    guard: Option<GuardHandle>,
    sigterm: bool,
    saver: Option<Arc<AdoptedSaver>>,
    #[cfg(test)] test_config: &CleanupTestConfig,
) -> std::result::Result<(), String> {
    let cleanup_path = scope_path.to_owned();
    let spawn_result = {
        #[cfg(test)]
        let forced_error = test_config
            .fail_spawn
            .load(std::sync::atomic::Ordering::SeqCst)
            .then(|| std::io::Error::other("simulated thread limit"));
        #[cfg(not(test))]
        let forced_error: Option<std::io::Error> = None;
        #[cfg(test)]
        let hook = test_config
            .hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(error) = forced_error {
            Err(error)
        } else {
            thread::Builder::new()
                .name("cede-cleanup".to_owned())
                .spawn(move || {
                    #[cfg(test)]
                    if let Some(hook) = hook {
                        let current = thread::current();
                        hook(id, &cleanup_path, current.id(), current.name());
                    }
                    run_detached_cleanup(
                        &owner_tx,
                        id,
                        uuid,
                        &cleanup_path,
                        cgroup.as_deref(),
                        guard.as_ref(),
                        sigterm,
                        saver.as_deref(),
                    );
                    drop(pidfd);
                    drop(stop_fd);
                    drop(cgroup);
                })
        }
    };
    spawn_result.map(|_| ()).map_err(|error| {
        format!("Cannot start detached cleanup for {scope_path}: {error}. Stopping the service.")
    })
}

#[allow(clippy::too_many_arguments)]
fn run_detached_cleanup(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    id: JobId,
    uuid: Uuid,
    scope_path: &str,
    cgroup: Option<&JobCgroup>,
    guard: Option<&GuardHandle>,
    sigterm: bool,
    saver: Option<&AdoptedSaver>,
) {
    let opened;
    let target = if let Some(existing) = cgroup {
        existing
    } else {
        match JobCgroup::open(scope_path) {
            Ok(cg) => {
                opened = cg;
                &opened
            }
            Err(error) => {
                let mount_alive = Path::new("/sys/fs/cgroup/cgroup.controllers")
                    .try_exists()
                    .unwrap_or(false);
                let dir_exists = Path::new("/sys/fs/cgroup")
                    .join(scope_path.trim_start_matches('/'))
                    .try_exists()
                    .unwrap_or(true);
                if mount_alive && !dir_exists {
                    let _ = owner_tx.send(OwnerMessage::ScopeTornDown(id));
                    if let Some(saver) = saver {
                        saver.save_if_needed();
                    }
                } else {
                    crate::stderr::write_line(format_args!(
                        "cede: Detached cleanup could not open {scope_path}: {error:#}"
                    ));
                }
                return;
            }
        }
    };
    let _ = remove_and_wait_opt(guard, id, uuid, target);
    let on_signaled = || {
        // With an explicit cancel, another thread sends SIGTERM and confirms it.
        if sigterm && guard.is_some() {
            let _ = owner_tx.send(OwnerMessage::CancelSignaled { reply: None, id });
        }
    };
    let on_slow = |note: &str| {
        crate::stderr::write_line(format_args!("{note}"));
    };
    match teardown_cgroup(target, sigterm, true, on_signaled, on_slow) {
        Ok(()) => {
            if let Some(saver) = saver {
                saver.record_empty();
            }
            let _ = owner_tx.send(OwnerMessage::ScopeTornDown(id));
            if let Some(saver) = saver {
                saver.save_if_needed();
            }
        }
        Err(error) => {
            crate::stderr::write_line(format_args!(
                "cede: Detached cleanup could not confirm {scope_path} is empty: {error:#}"
            ));
        }
    }
}

/// Send the single SIGTERM round for an accepted cancel. If the main process
/// has already exited or processes cannot be listed, still signal whatever
/// remains; teardown finishes draining the cgroup either way.
pub(super) fn signal_scope_once(
    live: Option<&ScopeInfo>,
    cgroup: &JobCgroup,
    pidfd: Option<&OwnedFd>,
) {
    cgroup.thaw();
    let others: Vec<u32> = cgroup
        .processes()
        .unwrap_or_default()
        .into_iter()
        .filter(|&other| live.is_none_or(|info| other != info.pid))
        .collect();
    if let (Some(live), Some(pidfd)) = (live, pidfd)
        && process_identity(live.pid) == Some((live.pid, live.start_ticks))
    {
        let _ = pidfd_send_signal(pidfd, Signal::TERM);
    }
    cgroup.send_sigterm(&others);
}

pub(super) struct AdoptedWatch {
    pub id: JobId,
    pub cgroup: Arc<JobCgroup>,
    pub main_process: Option<ProcessIdentity>,
    pub saver: Arc<AdoptedSaver>,
}

enum AdoptedMainState {
    Watching(OwnedFd),
    ProvenGone,
    Unknown,
}

fn probe_adopted_main(proc: ProcessIdentity, cgroup: &JobCgroup) -> AdoptedMainState {
    let scope_path = cgroup.path();
    // /proc can hide a live process, for example with hidepid. The scope still
    // lists it, so a missing /proc entry is proof only when the scope agrees.
    let missing = || match cgroup.processes() {
        // An empty list means it could not be read, as this scope is not empty.
        Ok(pids) if !pids.is_empty() && !pids.contains(&proc.pid) => AdoptedMainState::ProvenGone,
        _ => AdoptedMainState::Unknown,
    };
    // Check /proc/<pid>/stat as raw bytes before opening a pidfd so a reused
    // PID (including a worker thread TID) is proven gone by start time alone.
    match probe_process_start_ticks(proc.pid) {
        ProcStatProbe::Running(ticks) if ticks == proc.start_time_ticks => {}
        ProcStatProbe::Running(_) => return AdoptedMainState::ProvenGone,
        ProcStatProbe::Gone => return missing(),
        ProcStatProbe::Unclear => return AdoptedMainState::Unknown,
    }
    let Some(pid) = i32::try_from(proc.pid).ok().and_then(Pid::from_raw) else {
        return AdoptedMainState::ProvenGone;
    };
    let pidfd = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        // ESRCH means the process vanished; ENOENT means the PID now belongs
        // to a non-leader thread of another process. Other errors are unclear.
        Err(rustix::io::Errno::SRCH | rustix::io::Errno::NOENT) => {
            return AdoptedMainState::ProvenGone;
        }
        Err(_) => return AdoptedMainState::Unknown,
    };
    // Re-verify start time and scope membership after pidfd_open to close the
    // TOCTOU window. Never treat /proc stat 'Z' as exit because a multithreaded
    // job whose main thread called pthread_exit keeps working until the pidfd
    // itself becomes readable.
    match probe_process_start_ticks(proc.pid) {
        ProcStatProbe::Running(ticks) if ticks == proc.start_time_ticks => {}
        ProcStatProbe::Running(_) => return AdoptedMainState::ProvenGone,
        ProcStatProbe::Gone => return missing(),
        ProcStatProbe::Unclear => return AdoptedMainState::Unknown,
    }
    match std::fs::read_to_string(format!("/proc/{}/cgroup", proc.pid)) {
        Ok(membership) => {
            let Some(relative) = membership.lines().find_map(|s| s.strip_prefix("0::/")) else {
                return AdoptedMainState::Unknown;
            };
            let cg = format!("/{relative}");
            if is_same_or_descendant(&cg, scope_path) {
                AdoptedMainState::Watching(pidfd)
            } else {
                AdoptedMainState::ProvenGone
            }
        }
        Err(err) if is_gone_io_error(&err) => missing(),
        Err(_) => AdoptedMainState::Unknown,
    }
}

struct AdoptedEntry {
    watch: AdoptedWatch,
    main_pidfd: Option<OwnedFd>,
    main_gone: bool,
    exit_reported: bool,
}

impl AdoptedEntry {
    fn new(watch: AdoptedWatch) -> Self {
        let (main_pidfd, main_gone) = match watch.main_process {
            Some(proc) => match probe_adopted_main(proc, &watch.cgroup) {
                AdoptedMainState::Watching(pidfd) => (Some(pidfd), false),
                AdoptedMainState::ProvenGone => (None, true),
                AdoptedMainState::Unknown => (None, false),
            },
            None => (None, false),
        };
        Self {
            watch,
            main_pidfd,
            main_gone,
            exit_reported: false,
        }
    }
}

/// Poll adopted job scopes off the owner thread until each confirms `populated 0`,
/// reporting `AdoptedMainExited` to the owner once the recorded first process is
/// confirmed gone, reporting `ScopeTornDown` when empty, and exiting once none remain.
pub(super) fn spawn_adopted_watcher(
    owner_tx: mpsc::Sender<OwnerMessage>,
    health: Arc<RuntimeHealth>,
    watched: Vec<AdoptedWatch>,
) -> Result<()> {
    let mut entries: Vec<AdoptedEntry> = watched.into_iter().map(AdoptedEntry::new).collect();
    thread::Builder::new()
        .name("cede-adopted".to_owned())
        .spawn(move || {
            let record_fatal = |message: String| {
                health.record_fatal(message.clone());
                let _ = owner_tx.send(OwnerMessage::SamplerDied(message));
            };
            while !entries.is_empty() && !health.is_exiting() {
                let mut remaining = Vec::with_capacity(entries.len());
                for mut entry in entries.drain(..) {
                    entry.watch.saver.sample_events();
                    match entry.watch.cgroup.is_empty() {
                        Ok(true) => {
                            entry.watch.saver.record_empty();
                            if owner_tx
                                .send(OwnerMessage::ScopeTornDown(entry.watch.id))
                                .is_err()
                            {
                                entry.watch.saver.save_in_background();
                                return;
                            }
                            continue;
                        }
                        Ok(false) => {}
                        Err(error) => {
                            record_fatal(format!("Adopted scope check failed. {error:#}"));
                            return;
                        }
                    }
                    if entry.main_gone && !entry.exit_reported {
                        entry.exit_reported = true;
                        if owner_tx
                            .send(OwnerMessage::AdoptedMainExited(entry.watch.id))
                            .is_err()
                        {
                            return;
                        }
                    }
                    remaining.push(entry);
                }
                entries = remaining;
                if entries.is_empty() {
                    break;
                }
                let pidfd_events: Vec<(usize, PollFlags)> = {
                    let mut poll_fds = Vec::with_capacity(entries.len() * 4 + 1);
                    poll_fds.push(PollFd::new(health.shutdown_fd(), PollFlags::IN));
                    let mut pidfd_slots: Vec<(usize, usize)> = Vec::new();
                    for (idx, entry) in entries.iter().enumerate() {
                        poll_fds.push(PollFd::new(
                            entry.watch.cgroup.events_fd(),
                            PollFlags::PRI | PollFlags::ERR,
                        ));
                        entry
                            .watch
                            .saver
                            .push_poll_fds(&entry.watch.cgroup, &mut poll_fds);
                        if let Some(pidfd) = &entry.main_pidfd {
                            pidfd_slots.push((idx, poll_fds.len()));
                            poll_fds.push(PollFd::new(pidfd, PollFlags::IN));
                        }
                    }
                    let timeout = poll_timeout(Duration::from_millis(50));
                    if let Err(error) = poll(&mut poll_fds, Some(&timeout))
                        && error != rustix::io::Errno::INTR
                    {
                        record_fatal(format!("Adopted scope poll failed. {error}."));
                        return;
                    }
                    pidfd_slots
                        .into_iter()
                        .filter_map(|(entry_idx, fd_idx)| {
                            let revents = poll_fds[fd_idx].revents();
                            (!revents.is_empty()).then_some((entry_idx, revents))
                        })
                        .collect()
                };
                for entry in &entries {
                    entry.watch.saver.sample_events();
                }
                for (entry_idx, revents) in pidfd_events {
                    if revents.contains(PollFlags::IN) {
                        entries[entry_idx].main_pidfd = None;
                        entries[entry_idx].main_gone = true;
                    } else if revents.intersects(PollFlags::ERR | PollFlags::NVAL) {
                        // Unclear poll error: stop polling this pidfd and leave the job alone.
                        entries[entry_idx].main_pidfd = None;
                    }
                }
            }
        })
        .context("Cannot start the adopted workload watcher thread.")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::guard::{GuardCommand, fake_guard_script, start_guard_supervisor};
    use super::*;
    use std::{fs, path::PathBuf};

    #[test]
    fn detached_cleanup_releases_guard_hold_only_when_it_sends_the_signal() {
        for sigterm in [true, false] {
            check_guard_hold_release(sigterm);
        }
    }

    fn check_guard_hold_release(sigterm: bool) {
        const T: Duration = Duration::from_secs(2);
        struct Unblock(PathBuf, GuardHandle, mpsc::Receiver<()>);
        impl Drop for Unblock {
            fn drop(&mut self) {
                let _ = fs::write(&self.0, "populated 0\nfrozen 0\n");
                self.1.send(GuardCommand::Stop);
                let _ = self.2.recv_timeout(T);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let cg = dir.path().join("fake/adopt");
        fs::create_dir_all(&cg).unwrap();
        let events = cg.join("cgroup.events");
        fs::write(&events, "populated 1\nfrozen 0\n").unwrap();
        fs::write(cg.join("cgroup.freeze"), "1").unwrap();
        fs::write(cg.join("cgroup.kill"), "").unwrap();
        fs::write(cg.join("cgroup.procs"), "").unwrap();
        let cgroup = JobCgroup::open_at(dir.path(), "/fake/adopt").unwrap();
        let body = "printf 'ready locked=false psi=ok\\n'\nwhile IFS= read -r l; do case \"$l\" in remove\\ *) sleep 5 ;; esac; done";
        let (tx, rx) = mpsc::channel();
        let script = fake_guard_script(dir.path(), body);
        let (guard, health, guard_done) = start_guard_supervisor(script, tx.clone()).unwrap();
        assert!(health.running, "guard health: {health:?}");
        let (uuid, (done_tx, done_rx)) = (Uuid::new_v4(), mpsc::sync_channel::<()>(0));
        let (id, wg) = (JobId(uuid.as_u128()), guard.clone());
        let worker = thread::spawn(move || {
            run_detached_cleanup(
                &tx,
                id,
                uuid,
                "/fake/adopt",
                Some(&cgroup),
                Some(&wg),
                sigterm,
                None,
            );
            drop(done_tx);
        });
        let unblock = Unblock(events, guard, done_rx);
        let dl = Instant::now() + T;
        let mut saw = false;
        while let Ok(m) = rx.recv_timeout(dl.saturating_duration_since(Instant::now())) {
            if matches!(m, OwnerMessage::CancelSignaled { reply: None, id: g } if g == id) {
                saw = true;
                break;
            }
        }
        // An explicit cancel signals from its own thread and confirms it there.
        assert_eq!(saw, sigterm, "sigterm={sigterm}");
        drop(unblock);
        worker.join().unwrap();
        let disc = Err(mpsc::RecvTimeoutError::Disconnected);
        assert_eq!(guard_done.recv_timeout(T), disc);
    }

    fn make_test_adopted_job(
        state_dir: &Path,
        cg_root: &Path,
        uuid: Uuid,
    ) -> (AdoptedJob, PathBuf) {
        use crate::linux::save;
        use crate::receipt::{Boundary, CURRENT_SCHEMA, GroupLimit, Memory, Outcome, Receipt};
        use std::num::NonZeroU64;

        let scope = format!("/s.slice/cede-{uuid}.scope");
        let leaf = cg_root.join("s.slice").join(format!("cede-{uuid}.scope"));
        fs::create_dir_all(&leaf).unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 1\nfrozen 0\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", "oom 0\noom_kill 0\n"),
            ("memory.events.local", "oom 0\noom_kill 0\n"),
            ("memory.max", "33554432\n"),
            ("memory.peak", "4194304\n"),
        ] {
            fs::write(leaf.join(name), value).unwrap();
        }
        let receipt = Receipt {
            schema: CURRENT_SCHEMA,
            id: uuid,
            host: "test-host".to_owned(),
            uid: 1000,
            sampled_at_unix_ms: 100,
            recorded_at_unix_ms: 100,
            requested_bytes: NonZeroU64::new(4 * 1024 * 1024).unwrap(),
            memory: Memory {
                total_memory_bytes: Some(1024 * 1024 * 1024),
                available_bytes: 512 * 1024 * 1024,
                reserve_bytes: 64 * 1024 * 1024,
                inherited_limit: 33_554_432,
                cgroup_free_bytes: 33_554_432,
                reserved_bytes: 0,
                reserved_used_bytes: 0,
                vms: None,
                headroom_bytes: 33_554_432,
                binding_limit: None,
                static_limit: None,
                limits: vec![GroupLimit {
                    path: scope.clone(),
                    max_bytes: Some(33_554_432),
                    high_bytes: None,
                    current_bytes: 0,
                    reclaimable_bytes: None,
                }],
            },
            boundary: Some(Boundary::created_scope(
                scope.clone(),
                NonZeroU64::new(33_554_432).unwrap(),
            )),
            wait: None,
            hold: None,
            recheck_memory: None,
            outcome: Outcome::Uncollected,
            process: None,
            termination: None,
            stopped_on_disconnect: false,
            guard: None,
            peak: None,
            key: None,
            label: None,
            vm: false,
            service: true,
        };
        save(state_dir, &receipt).unwrap();
        let cgroup = Arc::new(JobCgroup::open_adopted_at(cg_root, &scope).unwrap());
        (AdoptedJob { receipt, cgroup }, leaf)
    }

    #[test]
    fn blocked_adopted_receipt_save_does_not_stall_watcher_for_other_adopted_jobs() {
        use crate::linux::job_exit;
        use crate::receipt::{Outcome, Termination, TerminationCause};

        let state_dir = tempfile::tempdir().unwrap();
        let cg_root = tempfile::tempdir().unwrap();
        fs::write(cg_root.path().join("cgroup.controllers"), "memory\n").unwrap();
        let slice_dir = cg_root.path().join("s.slice");
        fs::create_dir_all(&slice_dir).unwrap();
        fs::write(slice_dir.join("memory.events.local"), "oom 0\noom_kill 0\n").unwrap();

        let (uuid1, uuid2) = (Uuid::new_v4(), Uuid::new_v4());
        let (job1, leaf1) = make_test_adopted_job(state_dir.path(), cg_root.path(), uuid1);
        let (job2, leaf2) = make_test_adopted_job(state_dir.path(), cg_root.path(), uuid2);
        fs::write(
            job_exit::exit_path(state_dir.path(), uuid1),
            serde_json::json!({"kind": "exited", "code": 0}).to_string(),
        )
        .unwrap();
        fs::write(
            job_exit::exit_path(state_dir.path(), uuid2),
            serde_json::json!({"kind": "signaled", "signal": 9}).to_string(),
        )
        .unwrap();

        let health = Arc::new(RuntimeHealth::new().unwrap());
        let (with_savers, watched) = prepare_adopted(state_dir.path(), &health, vec![job1, job2]);
        let (saver1, saver2) = (Arc::clone(&with_savers[0].1), Arc::clone(&with_savers[1].1));
        let (owner_tx, owner_rx) = mpsc::channel();
        spawn_adopted_watcher(owner_tx, Arc::clone(&health), watched).unwrap();

        // Hold the state directory lock so saver1.save_if_needed() blocks inside
        // settle_adopted while the shared watcher still holds job1 and job2.
        let dir_lock = fs::File::open(state_dir.path()).unwrap();
        dir_lock.lock().unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(1);
        let saver1_bg = Arc::clone(&saver1);
        let save1_thread = thread::spawn(move || {
            let _ = entered_tx.send(());
            saver1_bg.save_if_needed();
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let wait_dl = Instant::now() + Duration::from_secs(2);
        while saver1.done.try_lock().is_ok() {
            assert!(
                Instant::now() < wait_dl,
                "saver1 never entered save_if_needed"
            );
            thread::sleep(Duration::from_millis(5));
        }

        // While saver1 is blocked on disk I/O, job2 hits its own memory limit
        // and its scope empties. The watcher must still sample job2 and deliver
        // ScopeTornDown(job2) promptly without blocking on saver1.
        fs::write(leaf2.join("memory.events"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(leaf2.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(leaf2.join("memory.peak"), "33554432\n").unwrap();
        fs::write(leaf2.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();

        let msg = owner_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("watcher must not stall on job1's blocked save_if_needed");
        assert!(matches!(msg, OwnerMessage::ScopeTornDown(id) if id == JobId(uuid2.as_u128())));

        drop(dir_lock);
        save1_thread.join().unwrap();
        saver2.save_if_needed();
        saver2.save_if_needed();
        fs::write(leaf1.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        let msg1 = owner_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(msg1, OwnerMessage::ScopeTornDown(id) if id == JobId(uuid1.as_u128())));

        let r2 = crate::receipt::read_receipt_file_if_present(
            &crate::receipt::receipt_path(state_dir.path(), uuid2),
            uuid2,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r2.outcome, Outcome::Signaled { signal: 9 });
        assert_eq!(
            r2.termination,
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(format!("/s.slice/cede-{uuid2}.scope")),
                Some(33_554_432),
            ))
        );
        assert_eq!(r2.peak.map(|p| p.memory_bytes), Some(33_554_432));
        health.record_stopped();
    }
}

//! Cgroup teardown, detached cleanup on worker death, and single-round cancel signaling.
use super::OwnerMessage;
use crate::linux::{
    cgroup::{JobCgroup, TEARDOWN_GRACE, poll_timeout},
    process::process_identity,
};
use anyhow::{Context, Result};
use cede::scheduler::{JobId, ScopeInfo};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{Signal, pidfd_send_signal},
};
use std::{
    io::Write,
    os::fd::OwnedFd,
    path::Path,
    sync::{Arc, mpsc},
    thread,
    time::Instant,
};
use uuid::Uuid;

pub(super) fn teardown_cgroup(
    cgroup: &JobCgroup,
    sigterm: bool,
    wait_grace: bool,
    mut on_slow: impl FnMut(&str),
) -> Result<()> {
    if cgroup.is_empty()? {
        return Ok(());
    }
    if sigterm {
        cgroup.send_sigterm(&cgroup.processes().unwrap_or_default());
    }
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

#[cfg(test)]
type CleanupHook = Arc<dyn Fn(JobId, &str, thread::ThreadId, Option<&str>) + Send + Sync>;

#[cfg(test)]
static DETACHED_CLEANUP_HOOK: std::sync::Mutex<Option<CleanupHook>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(super) fn set_detached_cleanup_hook(hook: Option<CleanupHook>) {
    *DETACHED_CLEANUP_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
}

#[cfg(test)]
static FAIL_CLEANUP_SPAWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(super) fn set_fail_cleanup_spawn(fail: bool) {
    FAIL_CLEANUP_SPAWN.store(fail, std::sync::atomic::Ordering::SeqCst);
}

pub(super) fn spawn_detached_cleanup(
    owner_tx: mpsc::Sender<OwnerMessage>,
    id: JobId,
    scope_path: &str,
    cgroup: Option<Arc<JobCgroup>>,
    pidfd: Option<Arc<OwnedFd>>,
    stop_fd: Option<Arc<OwnedFd>>,
    sigterm: bool,
) -> std::result::Result<(), String> {
    let cleanup_path = scope_path.to_owned();
    let spawn_result = {
        #[cfg(test)]
        let forced_error = FAIL_CLEANUP_SPAWN
            .load(std::sync::atomic::Ordering::SeqCst)
            .then(|| std::io::Error::other("simulated thread limit"));
        #[cfg(not(test))]
        let forced_error: Option<std::io::Error> = None;
        if let Some(error) = forced_error {
            Err(error)
        } else {
            thread::Builder::new()
                .name("cede-cleanup".to_owned())
                .spawn(move || {
                    #[cfg(test)]
                    {
                        let hook = DETACHED_CLEANUP_HOOK
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if let Some(hook) = hook {
                            let current = thread::current();
                            hook(id, &cleanup_path, current.id(), current.name());
                        }
                    }
                    run_detached_cleanup(&owner_tx, id, &cleanup_path, cgroup.as_deref(), sigterm);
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

fn run_detached_cleanup(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    id: JobId,
    scope_path: &str,
    cgroup: Option<&JobCgroup>,
    sigterm: bool,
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
                } else {
                    let _ = writeln!(
                        std::io::stderr(),
                        "cede: Detached cleanup could not open {scope_path}: {error:#}"
                    );
                }
                return;
            }
        }
    };
    let on_slow = |note: &str| {
        let _ = writeln!(std::io::stderr(), "{note}");
    };
    match teardown_cgroup(target, sigterm, true, on_slow) {
        Ok(()) => {
            let _ = owner_tx.send(OwnerMessage::ScopeTornDown(id));
        }
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "cede: Detached cleanup could not confirm {scope_path} is empty: {error:#}"
            );
        }
    }
}

pub(super) fn signal_scope_once(
    uuid: Uuid,
    live: &ScopeInfo,
    cgroup: &JobCgroup,
    pidfd: &OwnedFd,
    no_filter: bool,
    already_draining: bool,
) -> Result<()> {
    let has_remaining = || no_filter && !cgroup.is_empty().unwrap_or(true);
    let others: Vec<u32> = cgroup
        .processes()
        .context("Cede could not list the workload's processes. Nothing cancelled.")?
        .into_iter()
        .filter(|&other| other != live.pid)
        .collect();
    if process_identity(live.pid) == Some((live.pid, live.start_ticks)) {
        match pidfd_send_signal(pidfd, Signal::TERM) {
            Ok(()) => {}
            Err(rustix::io::Errno::SRCH) if has_remaining() => {}
            Err(rustix::io::Errno::SRCH) => {
                anyhow::bail!("Workload {uuid} already exited. Nothing cancelled.");
            }
            Err(error) => return Err(error).context("Cede could not signal the workload."),
        }
    } else if has_remaining() {
    } else if no_filter && already_draining {
        anyhow::bail!("Workload {uuid} already exited. Nothing cancelled.");
    } else {
        anyhow::bail!(
            "The target process for workload {uuid} is no longer running. Nothing cancelled."
        );
    }
    cgroup.send_sigterm(&others);
    Ok(())
}

//! Cgroup teardown, detached cleanup on worker death, and single-round cancel signaling.
use super::{
    OwnerMessage, RuntimeHealth,
    guard::{GuardHandle, remove_and_wait_opt},
};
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
    os::fd::OwnedFd,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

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
    mut on_slow: impl FnMut(&str),
) -> Result<()> {
    if cgroup.is_empty()? {
        return Ok(());
    }
    cgroup.thaw();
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

fn run_detached_cleanup(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    id: JobId,
    uuid: Uuid,
    scope_path: &str,
    cgroup: Option<&JobCgroup>,
    guard: Option<&GuardHandle>,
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
                    crate::stderr::write_line(format_args!(
                        "cede: Detached cleanup could not open {scope_path}: {error:#}"
                    ));
                }
                return;
            }
        }
    };
    let _ = remove_and_wait_opt(guard, id, uuid, target);
    let on_slow = |note: &str| {
        crate::stderr::write_line(format_args!("{note}"));
    };
    match teardown_cgroup(target, sigterm, true, on_slow) {
        Ok(()) => {
            let _ = owner_tx.send(OwnerMessage::ScopeTornDown(id));
        }
        Err(error) => {
            crate::stderr::write_line(format_args!(
                "cede: Detached cleanup could not confirm {scope_path} is empty: {error:#}"
            ));
        }
    }
}

fn pidfd_exited(pidfd: &OwnedFd) -> bool {
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    let zero = poll_timeout(Duration::ZERO);
    matches!(poll(&mut fds, Some(&zero)), Ok(n) if n > 0 && fds[0].revents().intersects(PollFlags::IN))
}

/// Send the single SIGTERM round for an accepted cancel. If the main process
/// has already exited or processes cannot be listed, still signal whatever
/// remains; teardown finishes draining the cgroup either way.
pub(super) fn signal_scope_once(
    live: Option<&ScopeInfo>,
    cgroup: &JobCgroup,
    pidfd: Option<&OwnedFd>,
    cancel_signaled: Option<&AtomicBool>,
) {
    cgroup.thaw();
    let others: Vec<u32> = cgroup
        .processes()
        .unwrap_or_default()
        .into_iter()
        .filter(|&other| live.is_none_or(|info| other != info.pid))
        .collect();
    if let (Some(live), Some(pidfd)) = (live, pidfd)
        && !pidfd_exited(pidfd)
        && process_identity(live.pid) == Some((live.pid, live.start_ticks))
    {
        if let Some(flag) = cancel_signaled {
            flag.store(true, Ordering::Release);
        }
        let _ = pidfd_send_signal(pidfd, Signal::TERM);
    }
    cgroup.send_sigterm(&others);
}

/// Poll adopted job scopes off the owner thread until each confirms `populated 0`,
/// notifying the owner thread with `ScopeTornDown` and exiting once none remain.
pub(super) fn spawn_adopted_watcher(
    owner_tx: mpsc::Sender<OwnerMessage>,
    health: Arc<RuntimeHealth>,
    mut watched: Vec<(JobId, Arc<JobCgroup>)>,
) -> Result<()> {
    thread::Builder::new()
        .name("cede-adopted".to_owned())
        .spawn(move || {
            let record_fatal = |message: String| {
                health.record_fatal(message.clone());
                let _ = owner_tx.send(OwnerMessage::SamplerDied(message));
            };
            while !watched.is_empty() && !health.is_exiting() {
                let mut remaining = Vec::with_capacity(watched.len());
                for (id, cgroup) in watched.drain(..) {
                    match cgroup.is_empty() {
                        Ok(true) => {
                            if owner_tx.send(OwnerMessage::ScopeTornDown(id)).is_err() {
                                return;
                            }
                        }
                        Ok(false) => remaining.push((id, cgroup)),
                        Err(error) => {
                            record_fatal(format!("Adopted scope check failed. {error:#}"));
                            return;
                        }
                    }
                }
                watched = remaining;
                if watched.is_empty() {
                    break;
                }
                let mut poll_fds = Vec::with_capacity(watched.len() + 1);
                poll_fds.push(PollFd::new(health.shutdown_fd(), PollFlags::IN));
                for (_, cgroup) in &watched {
                    poll_fds.push(PollFd::new(
                        cgroup.events_fd(),
                        PollFlags::PRI | PollFlags::ERR,
                    ));
                }
                let timeout = poll_timeout(Duration::from_millis(50));
                if let Err(error) = poll(&mut poll_fds, Some(&timeout))
                    && error != rustix::io::Errno::INTR
                {
                    record_fatal(format!("Adopted scope poll failed. {error}."));
                    return;
                }
            }
        })
        .context("Cannot start the adopted workload watcher thread.")?;
    Ok(())
}

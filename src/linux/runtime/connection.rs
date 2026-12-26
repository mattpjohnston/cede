//! Connection-side job driver and scope preparation guards.
use super::{
    JobCommand, OwnerMessage, RuntimeHealth,
    cleanup::teardown_cgroup,
    sampler::{measure_targets, to_scheduler_sample},
};
use crate::{
    linux::{
        LaunchSpec, MemorySample, RecheckError, RunNotice,
        caller::Caller,
        cgroup::{JobCgroup, TEARDOWN_GRACE, poll_timeout},
        format_recheck_refusal,
        process::{ancestor_identities, process_identity},
        save, scope, verify_inherited_boundary,
    },
    receipt::{BoundaryKind, Receipt, now_unix_ms},
};
use anyhow::{Context, Result};
use cede::{
    Decision,
    scheduler::{
        ClientNotice, ConnId, ExitOutcome, JobId, Outcome as SchedOutcome, SavePhase, ScopeInfo,
    },
};
use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, eventfd, poll},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    collections::VecDeque,
    io::Write,
    num::NonZeroU64,
    os::{fd::OwnedFd, unix::process::ExitStatusExt},
    path::Path,
    process::{Child, ExitStatus},
    sync::{
        Arc,
        mpsc::{self, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(super) struct WorkerDropGuard<'a> {
    pub(super) owner_tx: &'a mpsc::Sender<OwnerMessage>,
    pub(super) id: JobId,
    pub(super) armed: bool,
}

impl Drop for WorkerDropGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.owner_tx.send(OwnerMessage::WorkerDied(self.id));
        }
    }
}

/// Ensures any scope created during `PrepareScope` is aborted and empty before
/// `WorkerDropGuard` notifies the owner of `WorkerDied`.
pub(super) struct PreparingScopeGuard {
    pub(super) expected_cgroup: String,
    pub(super) prepared: Option<scope::PreparedScope>,
    pub(super) cgroup: Option<Arc<JobCgroup>>,
    pub(super) disarmed: bool,
    #[cfg(test)]
    pub(super) on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl Drop for PreparingScopeGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Some(prepared) = self.prepared.take() {
            prepared.abort();
        }
        let cgroup = self
            .cgroup
            .take()
            .or_else(|| JobCgroup::open(&self.expected_cgroup).ok().map(Arc::new));
        if let Some(cgroup) = cgroup {
            let _ = cgroup.kill_and_wait_empty(|_| {});
        }
        #[cfg(test)]
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
    }
}

fn exit_outcome_from_status(status: ExitStatus) -> ExitOutcome {
    if let Some(code) = status.code().and_then(|code| u8::try_from(code).ok()) {
        ExitOutcome::Exited(code)
    } else if let Some(signal) = status.signal() {
        ExitOutcome::Signaled(signal)
    } else {
        ExitOutcome::Lost
    }
}

fn scheduler_stopped_error(health: &RuntimeHealth) -> anyhow::Error {
    health.fatal_error().map_or_else(
        || anyhow::anyhow!("The service scheduler stopped."),
        |message| anyhow::anyhow!("{message}"),
    )
}

fn send_launch_failed(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
    drop_guard: &mut WorkerDropGuard<'_>,
    id: JobId,
    scope: Option<String>,
    recheck_memory: Option<Box<crate::receipt::Memory>>,
    message: String,
) -> Result<()> {
    if owner_tx
        .send(OwnerMessage::LaunchFailed {
            id,
            scope,
            recheck_memory,
            message,
        })
        .is_err()
    {
        drop_guard.armed = false;
        return Err(scheduler_stopped_error(health));
    }
    Ok(())
}

struct PreparedJob {
    live: ScopeInfo,
    sample: cede::scheduler::Sample,
    created_scope: bool,
    memory: Box<crate::receipt::Memory>,
    boundary: crate::receipt::Boundary,
    sampled_at_unix_ms: u64,
    cgroup: Arc<JobCgroup>,
    pidfd: Arc<OwnedFd>,
    stop_fd: Arc<OwnedFd>,
}

enum PrepareFailure {
    Launch {
        message: String,
        recheck_memory: Option<Box<crate::receipt::Memory>>,
    },
    Fatal(anyhow::Error),
}

struct PreparedHandles {
    cgroup: Arc<JobCgroup>,
    start_ticks: u64,
    pidfd: Arc<OwnedFd>,
    stop_fd: Arc<OwnedFd>,
}

fn open_prepared_handles(
    scope_path: &str,
    child_pid: u32,
    prep_guard: &mut PreparingScopeGuard,
) -> std::result::Result<PreparedHandles, PrepareFailure> {
    let cgroup = Arc::new(
        JobCgroup::open(scope_path).map_err(|error| PrepareFailure::Launch {
            message: format!("{error:#}"),
            recheck_memory: None,
        })?,
    );
    prep_guard.cgroup = Some(Arc::clone(&cgroup));
    let Some((_, start_ticks)) = process_identity(child_pid) else {
        return Err(PrepareFailure::Launch {
            message: "Cede could not read the scope launcher process identity. Nothing started."
                .to_owned(),
            recheck_memory: None,
        });
    };
    let Some(pidfd) = i32::try_from(child_pid)
        .ok()
        .and_then(Pid::from_raw)
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok())
        .map(Arc::new)
    else {
        return Err(PrepareFailure::Launch {
            message: "Cede could not open a process handle for the job. Nothing started."
                .to_owned(),
            recheck_memory: None,
        });
    };
    let stop_fd = Arc::new(
        eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .context("Cede could not create a cancellation notifier.")
            .map_err(PrepareFailure::Fatal)?,
    );
    Ok(PreparedHandles {
        cgroup,
        start_ticks,
        pidfd,
        stop_fd,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_scope_for_job(
    state_dir: &Path,
    uuid: Uuid,
    requested_bytes: NonZeroU64,
    reserved: crate::receipt::Reserved,
    parent_memory: Option<&crate::receipt::Memory>,
    parent_cgroup: Option<&str>,
    running_targets: &[super::ScopeTarget],
    was_queued: bool,
    spec: Option<LaunchSpec>,
) -> std::result::Result<(PreparingScopeGuard, PreparedJob), PrepareFailure> {
    let expected_cgroup = scope::expected_scope_cgroup(uuid).map_err(PrepareFailure::Fatal)?;
    let mut prep_guard = PreparingScopeGuard {
        expected_cgroup,
        prepared: None,
        cgroup: None,
        disarmed: false,
        #[cfg(test)]
        on_drop: None,
    };
    let scope_usage = measure_targets(running_targets);
    let prep_result = parent_memory
        .zip(parent_cgroup)
        .map_or(Ok(()), |(pm, pcg)| {
            verify_inherited_boundary(pcg, &pm.limits, requested_bytes, reserved, true)
        })
        .and_then(|()| {
            let launch_spec =
                spec.ok_or_else(|| RecheckError::Other(anyhow::anyhow!("Missing launch spec.")))?;
            scope::prepare(
                state_dir,
                uuid,
                requested_bytes,
                launch_spec.limit_bytes,
                launch_spec,
            )
            .map_err(RecheckError::Other)
        });
    let mut prep = match prep_result {
        Ok(prep) => prep,
        Err(RecheckError::Capacity { message, memory }) => {
            return Err(PrepareFailure::Launch {
                message,
                recheck_memory: Some(memory),
            });
        }
        Err(RecheckError::Other(error)) => {
            return Err(PrepareFailure::Launch {
                message: format!("{error:#}"),
                recheck_memory: None,
            });
        }
    };
    prep.memory
        .apply_reservation(reserved, Some(&prep.boundary));
    let post_wait_recheck_failed = was_queued
        && prep.boundary.kind == BoundaryKind::InheritedCgroup
        && prep
            .memory
            .budget(Some(&prep.boundary))
            .decide(requested_bytes, true)
            != Decision::Admit
        && prep
            .memory
            .expected_static_limit(Some(&prep.boundary))
            .is_none_or(|limit| requested_bytes.get() <= limit.limit_bytes);
    if post_wait_recheck_failed {
        let message = format_recheck_refusal(&prep.memory);
        let memory = Box::new(prep.memory.clone());
        prep_guard.prepared = Some(prep);
        return Err(PrepareFailure::Launch {
            message,
            recheck_memory: Some(memory),
        });
    }
    let scope_path = prep.boundary.cgroup.clone();
    let child_pid = prep.child_pid();
    let created_scope = prep.boundary.kind == BoundaryKind::CreatedScope;
    let memory = Box::new(prep.memory.clone());
    let boundary = prep.boundary.clone();
    prep_guard.prepared = Some(prep);
    let handles = open_prepared_handles(&scope_path, child_pid, &mut prep_guard)?;
    let sampled_at_unix_ms = now_unix_ms().map_err(PrepareFailure::Fatal)?;
    let mem_sample = MemorySample {
        total_memory_bytes: memory.total_memory_bytes.unwrap_or(0),
        memory: (*memory).clone(),
        cgroup: scope_path.clone(),
    };
    let sample = to_scheduler_sample(&mem_sample, true, scope_usage);
    let live = ScopeInfo {
        scope: scope_path,
        pid: child_pid,
        start_ticks: handles.start_ticks,
    };
    Ok((
        prep_guard,
        PreparedJob {
            live,
            sample,
            created_scope,
            memory,
            boundary,
            sampled_at_unix_ms,
            cgroup: handles.cgroup,
            pidfd: handles.pidfd,
            stop_fd: handles.stop_fd,
        },
    ))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn run_job(
    state_dir: &Path,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
    connection_id: ConnId,
    requested_bytes: NonZeroU64,
    spec: LaunchSpec,
    caller: &Caller,
    mut announce: impl FnMut(RunNotice<'_>),
) -> Result<u8> {
    let target_cgroup = scope::check_can_create_scope(requested_bytes, spec.limit_bytes, &spec)?;
    caller.check_placement(&target_cgroup)?;
    let ancestors = ancestor_identities(caller.identity);
    let uuid = Uuid::new_v4();
    let job_id = JobId(uuid.as_u128());
    let (job_tx, job_rx) = mpsc::channel();

    // Declare drop_guard before any scope or child handle so local cleanup
    // always runs before the owner hears of WorkerDied.
    let mut drop_guard = WorkerDropGuard {
        owner_tx,
        id: job_id,
        armed: false,
    };
    owner_tx
        .send(OwnerMessage::Submit {
            connection_id,
            id: job_id,
            uuid,
            requested_bytes,
            limit_bytes: spec.limit_bytes,
            wait_ms: spec.wait_ms,
            caller_cgroup: caller.cgroup.clone(),
            ancestors,
            job_tx,
        })
        .map_err(|_| scheduler_stopped_error(health))?;
    drop_guard.armed = true;

    let mut spec = Some(spec);
    let mut prepared: Option<scope::PreparedScope> = None;
    let mut job_cgroup: Option<Arc<JobCgroup>> = None;
    let mut child_pidfd: Option<Arc<OwnedFd>> = None;
    let mut stop_fd: Option<Arc<OwnedFd>> = None;
    let mut running_child: Option<Child> = None;
    let mut announced_id = false;
    let mut last_saved_receipt: Option<Receipt> = None;
    let mut last_error: Option<String> = None;
    let mut finished_outcome: Option<SchedOutcome> = None;
    let mut rejected_reason: Option<&'static str> = None;
    let mut pending_commands: VecDeque<JobCommand> = VecDeque::new();

    loop {
        let command = if let Some(command) = pending_commands.pop_front() {
            command
        } else if let Ok(command) = job_rx.recv() {
            command
        } else {
            drop_guard.armed = false;
            if let Some(prep) = prepared.take() {
                prep.abort();
            }
            return Err(scheduler_stopped_error(health));
        };
        match command {
            JobCommand::Queued(info) => {
                announced_id = true;
                announce(RunNotice::Queued(&info));
            }
            JobCommand::PrepareScope {
                reserved,
                parent_memory,
                parent_cgroup,
                running_targets,
                was_queued,
            } => match prepare_scope_for_job(
                state_dir,
                uuid,
                requested_bytes,
                reserved,
                parent_memory.as_ref(),
                parent_cgroup.as_deref(),
                &running_targets,
                was_queued,
                spec.take(),
            ) {
                Ok((mut prep_guard, info)) => {
                    if owner_tx
                        .send(OwnerMessage::ScopePrepared {
                            id: job_id,
                            live: info.live,
                            sample: info.sample,
                            created_scope: info.created_scope,
                            memory: info.memory,
                            boundary: info.boundary,
                            sampled_at_unix_ms: info.sampled_at_unix_ms,
                            cgroup: Arc::clone(&info.cgroup),
                            pidfd: Arc::clone(&info.pidfd),
                            stop_fd: Arc::clone(&info.stop_fd),
                        })
                        .is_err()
                    {
                        drop_guard.armed = false;
                        return Err(scheduler_stopped_error(health));
                    }
                    prep_guard.disarmed = true;
                    prepared = prep_guard.prepared.take();
                    job_cgroup = Some(info.cgroup);
                    child_pidfd = Some(info.pidfd);
                    stop_fd = Some(info.stop_fd);
                }
                Err(PrepareFailure::Launch {
                    message,
                    recheck_memory,
                }) => {
                    last_error = Some(message.clone());
                    send_launch_failed(
                        owner_tx,
                        health,
                        &mut drop_guard,
                        job_id,
                        None,
                        recheck_memory,
                        message,
                    )?;
                }
                Err(PrepareFailure::Fatal(error)) => return Err(error),
            },
            JobCommand::AbortScope => {
                if let Some(prep) = prepared.take() {
                    prep.abort();
                }
            }
            JobCommand::SaveReceipt {
                phase,
                mut receipt,
                refused_scoped_limit,
                started_job,
            } => {
                let save_result = (|| -> Result<()> {
                    if let Some(limit) = refused_scoped_limit {
                        let (mut memory, boundary) =
                            scope::verify_refused_scope(state_dir, uuid, limit)?;
                        let reserved = receipt.memory.reserved();
                        memory.apply_reservation(reserved, Some(&boundary));
                        receipt.memory = memory;
                        receipt.boundary = Some(boundary);
                    }
                    let context = if phase == SavePhase::Final && started_job {
                        "The command ran. Cede could not save the result. Check before you retry."
                    } else {
                        "Cede could not save the receipt. The command did not start."
                    };
                    save(state_dir, &receipt).context(context)
                })();
                if save_result.is_ok() {
                    last_saved_receipt = Some(*receipt);
                }
                if owner_tx
                    .send(OwnerMessage::ReceiptSaved {
                        id: job_id,
                        phase,
                        result: save_result.map_err(|error| format!("{error:#}")),
                    })
                    .is_err()
                {
                    drop_guard.armed = false;
                    return Err(scheduler_stopped_error(health));
                }
            }
            JobCommand::ReleaseGo { reserved } => {
                let Some(prep) = prepared.take() else {
                    continue;
                };
                let scope_path = prep.boundary.cgroup.clone();
                if let Err(error) = caller.recheck_placement(&scope_path) {
                    prep.abort();
                    let message = format!("{error:#}");
                    last_error = Some(message.clone());
                    send_launch_failed(
                        owner_tx,
                        health,
                        &mut drop_guard,
                        job_id,
                        Some(scope_path),
                        None,
                        message,
                    )?;
                    continue;
                }
                match prep.launch(reserved) {
                    Ok(scope::ScopeOutcome::Running(child)) => {
                        running_child = Some(child);
                        if owner_tx.send(OwnerMessage::LaunchStarted(job_id)).is_err() {
                            drop_guard.armed = false;
                            return Err(scheduler_stopped_error(health));
                        }
                    }
                    Ok(scope::ScopeOutcome::LaunchFailed {
                        message,
                        recheck_memory,
                    }) => {
                        last_error = Some(format!(
                            "Cede could not launch the command.\n\nCaused by:\n    {message}"
                        ));
                        send_launch_failed(
                            owner_tx,
                            health,
                            &mut drop_guard,
                            job_id,
                            Some(scope_path),
                            recheck_memory,
                            message,
                        )?;
                    }
                    Err(error) => {
                        let message = format!("{error:#}");
                        last_error = Some(message.clone());
                        send_launch_failed(
                            owner_tx,
                            health,
                            &mut drop_guard,
                            job_id,
                            Some(scope_path),
                            None,
                            message,
                        )?;
                    }
                }
            }
            JobCommand::WatchPidfd => {
                let Some(child) = running_child.take() else {
                    continue;
                };
                let (Some(pidfd), Some(cgroup), Some(sfd)) = (&child_pidfd, &job_cgroup, &stop_fd)
                else {
                    continue;
                };
                match watch_running_job(
                    job_id,
                    child,
                    pidfd,
                    cgroup,
                    sfd,
                    &job_rx,
                    owner_tx,
                    health,
                    &mut pending_commands,
                    &mut announce,
                ) {
                    Ok(()) => {}
                    Err(WatchError::SchedulerStopped(error)) => {
                        drop_guard.armed = false;
                        return Err(error);
                    }
                    Err(WatchError::JobLost(error)) => {
                        return Err(error);
                    }
                }
            }
            JobCommand::Teardown { sigterm } => {
                if let Some(cgroup) = &job_cgroup {
                    let mut on_slow = |note: &str| {
                        let _ = writeln!(std::io::stderr(), "{note}");
                        announce(RunNotice::Diagnostic(note));
                    };
                    if teardown_cgroup(cgroup, sigterm, sigterm, &mut on_slow).is_err() {
                        anyhow::bail!(
                            "Cede could not confirm that the cgroup is empty. Keeping the memory reservation."
                        );
                    }
                }
                if owner_tx.send(OwnerMessage::ScopeTornDown(job_id)).is_err() {
                    drop_guard.armed = false;
                    return Err(scheduler_stopped_error(health));
                }
            }
            JobCommand::Notify(notice) => match notice {
                ClientNotice::Admitted(_) => {
                    if let Some(receipt) = &last_saved_receipt {
                        announce(RunNotice::Receipt {
                            receipt,
                            already_announced_id: announced_id,
                        });
                        announced_id = true;
                    }
                }
                ClientNotice::Finished(_, outcome) => {
                    finished_outcome = Some(outcome);
                }
                ClientNotice::Rejected(_, reason) => {
                    rejected_reason = Some(reason);
                }
                ClientNotice::Error(_, message) => {
                    // Stay alive and keep drop_guard armed until the owner
                    // finishes any AbortScope or Teardown and sends JobDone.
                    last_error = Some(message);
                }
                ClientNotice::Queued { .. } => {}
            },
            JobCommand::JobDone { error_detail } => {
                drop_guard.armed = false;
                if let Some(detail) = error_detail
                    && last_error.is_none()
                {
                    last_error = Some(detail);
                }
                return finish_job(
                    finished_outcome,
                    rejected_reason,
                    announced_id,
                    last_saved_receipt.as_ref(),
                    last_error.as_deref(),
                    &mut announce,
                );
            }
        }
    }
}

fn finish_job(
    finished_outcome: Option<SchedOutcome>,
    rejected_reason: Option<&'static str>,
    announced_id: bool,
    last_saved_receipt: Option<&Receipt>,
    last_error: Option<&str>,
    announce: &mut impl FnMut(RunNotice<'_>),
) -> Result<u8> {
    if let Some(reason) = rejected_reason {
        let message = match reason {
            "max runs" => "The service cannot accept another run request. Nothing started.",
            "parent stopping" => "The parent workload is stopping. Nothing started.",
            "parent exited" => "The parent workload is no longer active. Nothing started.",
            "stopping" => "The service is stopping. Nothing started.",
            other => other,
        };
        anyhow::bail!("{message}");
    }
    let Some(outcome) = finished_outcome else {
        let message = last_error.unwrap_or("The service request failed. Nothing started.");
        anyhow::bail!("{message}");
    };
    match outcome {
        SchedOutcome::Exited(code) => Ok(code),
        SchedOutcome::Signaled(signal) => Ok(u8::try_from(128 + signal)?),
        SchedOutcome::Deferred(_) | SchedOutcome::Expired(_) => {
            if let Some(receipt) = last_saved_receipt {
                announce(RunNotice::Receipt {
                    receipt,
                    already_announced_id: announced_id,
                });
            }
            Ok(75)
        }
        SchedOutcome::Cancelled => {
            if let Some(receipt) = last_saved_receipt {
                announce(RunNotice::Receipt {
                    receipt,
                    already_announced_id: announced_id,
                });
            }
            Ok(1)
        }
        SchedOutcome::LaunchFailed => {
            if let Some(receipt) = last_saved_receipt
                && (announced_id || receipt.recheck_memory.is_some())
            {
                announce(RunNotice::Receipt {
                    receipt,
                    already_announced_id: announced_id,
                });
            }
            let message = last_error.unwrap_or("Cede could not launch the command.");
            anyhow::bail!("{message}");
        }
        SchedOutcome::Aborted => {
            let message = last_error.unwrap_or("The queued request was aborted. Nothing started.");
            anyhow::bail!("{message}");
        }
        SchedOutcome::Uncollected => {
            anyhow::bail!("Cede lost the exit status. Check the command before you retry.");
        }
    }
}

pub(super) enum WatchError {
    SchedulerStopped(anyhow::Error),
    JobLost(anyhow::Error),
}

fn report_child_exit(
    job_id: JobId,
    status: Option<ExitStatus>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
) -> std::result::Result<(), WatchError> {
    if let Some(status) = status {
        owner_tx
            .send(OwnerMessage::JobExited {
                id: job_id,
                outcome: exit_outcome_from_status(status),
            })
            .map_err(|_| WatchError::SchedulerStopped(scheduler_stopped_error(health)))
    } else {
        let _ = owner_tx.send(OwnerMessage::JobExited {
            id: job_id,
            outcome: ExitOutcome::Lost,
        });
        Err(WatchError::JobLost(anyhow::anyhow!(
            "Cede lost the exit status. Check the command before you retry."
        )))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn watch_running_job(
    job_id: JobId,
    mut child: Child,
    child_pidfd: &OwnedFd,
    cgroup: &JobCgroup,
    stop_fd: &OwnedFd,
    job_rx: &mpsc::Receiver<JobCommand>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
    pending_commands: &mut VecDeque<JobCommand>,
    announce: &mut impl FnMut(RunNotice<'_>),
) -> std::result::Result<(), WatchError> {
    let mut exit_sent = false;
    let mut teardown_deadline: Option<Instant> = None;
    let mut torn_down_sent = false;
    let mut on_slow = |note: &str| {
        let _ = writeln!(std::io::stderr(), "{note}");
        announce(RunNotice::Diagnostic(note));
    };

    loop {
        loop {
            match job_rx.try_recv() {
                Ok(JobCommand::Teardown { sigterm }) => {
                    if teardown_deadline.is_none() {
                        if sigterm && !cgroup.is_empty().unwrap_or(false) {
                            cgroup.send_sigterm(&cgroup.processes().unwrap_or_default());
                        }
                        teardown_deadline = Some(Instant::now() + TEARDOWN_GRACE);
                    }
                }
                Ok(other) => pending_commands.push_back(other),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    return Err(WatchError::SchedulerStopped(scheduler_stopped_error(
                        health,
                    )));
                }
            }
        }
        if !exit_sent {
            match child.try_wait() {
                Ok(Some(status)) => {
                    report_child_exit(job_id, Some(status), owner_tx, health)?;
                    exit_sent = true;
                }
                Ok(None) => {}
                Err(_) => return report_child_exit(job_id, None, owner_tx, health),
            }
        }
        if !torn_down_sent && let Some(deadline) = teardown_deadline {
            let empty = if matches!(cgroup.is_empty(), Ok(true)) {
                true
            } else if Instant::now() >= deadline {
                if cgroup.kill_and_wait_empty(&mut on_slow).is_err() {
                    return Err(WatchError::JobLost(anyhow::anyhow!(
                        "Cede could not confirm that the cgroup is empty. Keeping the memory reservation."
                    )));
                }
                true
            } else {
                false
            };
            if empty {
                torn_down_sent = true;
                owner_tx
                    .send(OwnerMessage::ScopeTornDown(job_id))
                    .map_err(|_| WatchError::SchedulerStopped(scheduler_stopped_error(health)))?;
                if !exit_sent {
                    report_child_exit(job_id, child.wait().ok(), owner_tx, health)?;
                    exit_sent = true;
                }
            }
        }
        if exit_sent && torn_down_sent {
            return Ok(());
        }
        let timeout =
            teardown_deadline.map(|d| poll_timeout(d.saturating_duration_since(Instant::now())));
        let mut fds = Vec::with_capacity(3);
        if !exit_sent {
            fds.push(PollFd::new(child_pidfd, PollFlags::IN));
        }
        fds.push(PollFd::new(stop_fd, PollFlags::IN));
        if teardown_deadline.is_some() && !torn_down_sent {
            fds.push(PollFd::new(
                cgroup.events_fd(),
                PollFlags::PRI | PollFlags::ERR,
            ));
        }
        if matches!(poll(&mut fds, timeout.as_ref()), Err(e) if e != rustix::io::Errno::INTR) {
            thread::sleep(Duration::from_millis(10));
        }
        let _ = rustix::io::read(stop_fd, &mut [0u8; 8]);
    }
}

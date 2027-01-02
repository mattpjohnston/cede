//! Connection-side job driver and scope preparation guards.
use super::{
    CancelExitLifecycle, ClaimedKey, CollectOutcome, JobCommand, OwnerMessage,
    PreparedScopePayload, RuntimeHealth,
    cleanup::teardown_cgroup,
    guard::{GuardHandle, RemoveWait, remove_and_wait_opt},
    present::receipt_outcome_from_scheduler,
};
use crate::{
    linux::{
        CLIENT_LEFT, LaunchSpec, RunNotice,
        caller::Caller,
        cgroup::{JobCgroup, MemoryWatch, TEARDOWN_GRACE},
        disconnect_poll_fd, is_peer_disconnected, job_exit,
        process::{ancestor_identities, process_identity},
        save, scope,
        work_group::WorkGroup,
    },
    receipt::{GroupLimit, Outcome as ReceiptOutcome, Receipt},
};
use anyhow::{Context, Result};
use cede::scheduler::{
    ClientNotice, ConnId, ExitOutcome, JobId, Outcome as SchedOutcome, SavePhase, ScopeInfo,
};
use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    collections::VecDeque,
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

/// Collect the parent's exit if it has ended, serializing the nonblocking reap
/// and lifecycle transition against `claim_owner_cancel()`. Something can kill
/// the parent after it recorded how the command ended. It keeps its name until
/// this collects it.
fn collect(
    parent: &mut Child,
    pidfd: &OwnedFd,
    ended: &mut Option<ReceiptOutcome>,
    lifecycle: &CancelExitLifecycle,
) -> CollectOutcome<ExitStatus> {
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // It can also end just after this look. Then the next look collects it.
    if matches!(poll(&mut fds, Some(&now)), Ok(0)) {
        return CollectOutcome::Pending;
    }
    if ended.is_none() {
        *ended = job_exit::exit_from_name(parent.id());
    }
    lifecycle.collect_nonblocking(|| parent.try_wait())
}

/// Collect the parent's exit once the cgroup is already empty without holding
/// the lifecycle mutex across a blocking wait.
fn wait_and_collect_after_empty(
    parent: &mut Child,
    pidfd: &OwnedFd,
    ended: &mut Option<ReceiptOutcome>,
    lifecycle: &CancelExitLifecycle,
) -> (Option<ExitStatus>, bool) {
    if ended.is_none() {
        *ended = job_exit::exit_from_name(parent.id());
    }
    match lifecycle.collect_nonblocking(|| parent.try_wait()) {
        CollectOutcome::Collected {
            value,
            owner_cancelled,
        } => return (Some(value), owner_cancelled),
        CollectOutcome::Failed { owner_cancelled } => return (None, owner_cancelled),
        CollectOutcome::Pending => {}
    }
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    while matches!(poll(&mut fds, None), Err(rustix::io::Errno::INTR)) {}
    if ended.is_none() {
        *ended = job_exit::exit_from_name(parent.id());
    }
    match lifecycle.collect_nonblocking(|| parent.try_wait()) {
        CollectOutcome::Collected {
            value,
            owner_cancelled,
        } => (Some(value), owner_cancelled),
        CollectOutcome::Failed { owner_cancelled } => (None, owner_cancelled),
        CollectOutcome::Pending => {
            let status = parent.wait().ok();
            let owner_cancelled = lifecycle.claim_exit_collected();
            (status, owner_cancelled)
        }
    }
}

/// How the command ended, from the exit of its parent. A teardown can kill the
/// parent after the command ended by itself. Then `ended` is true instead.
fn command_outcome(status: ExitStatus, ended: Option<&ReceiptOutcome>) -> ExitOutcome {
    match ended {
        Some(ReceiptOutcome::Exited { code }) => ExitOutcome::Exited(*code),
        Some(ReceiptOutcome::Signaled { signal }) => ExitOutcome::Signaled(*signal),
        _ => exit_outcome_from_status(status),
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

fn send_launch_failed(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
    drop_guard: &mut WorkerDropGuard<'_>,
    id: JobId,
    scope: Option<String>,
    message: String,
) -> Result<()> {
    if owner_tx
        .send(OwnerMessage::LaunchFailed { id, scope, message })
        .is_err()
    {
        drop_guard.armed = false;
        return Err(health.stopped_error());
    }
    Ok(())
}

enum PrepareFailure {
    Launch(String),
    Fatal(anyhow::Error),
}

struct PreparedHandles {
    cgroup: Arc<JobCgroup>,
    start_ticks: u64,
    pidfd: Arc<OwnedFd>,
}

fn open_prepared_handles(
    scope_path: &str,
    child_pid: u32,
    prep_guard: &mut PreparingScopeGuard,
) -> std::result::Result<PreparedHandles, PrepareFailure> {
    let cgroup = Arc::new(
        JobCgroup::open(scope_path)
            .map_err(|error| PrepareFailure::Launch(format!("{error:#}")))?,
    );
    prep_guard.cgroup = Some(Arc::clone(&cgroup));
    let Some((_, start_ticks)) = process_identity(child_pid) else {
        return Err(PrepareFailure::Launch(
            "Cede could not read the scope launcher process identity. Nothing started.".to_owned(),
        ));
    };
    let Some(pidfd) = i32::try_from(child_pid)
        .ok()
        .and_then(Pid::from_raw)
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok())
        .map(Arc::new)
    else {
        return Err(PrepareFailure::Launch(
            "Cede could not open a process handle for the job. Nothing started.".to_owned(),
        ));
    };
    Ok(PreparedHandles {
        cgroup,
        start_ticks,
        pidfd,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_scope_for_job(
    state_dir: &Path,
    work_group: Option<&WorkGroup>,
    job_id: JobId,
    uuid: Uuid,
    requested_bytes: NonZeroU64,
    parent_limits: &[GroupLimit],
    parent_cgroup: Option<&str>,
    spec: Option<LaunchSpec>,
    client_conn: Option<&OwnedFd>,
) -> std::result::Result<(PreparingScopeGuard, PreparedScopePayload), PrepareFailure> {
    let expected_cgroup =
        scope::expected_scope_cgroup(uuid, work_group).map_err(PrepareFailure::Fatal)?;
    let mut prep_guard = PreparingScopeGuard {
        expected_cgroup,
        prepared: None,
        cgroup: None,
        disarmed: false,
        #[cfg(test)]
        on_drop: None,
    };
    let mut launch_spec =
        spec.ok_or_else(|| PrepareFailure::Launch("Missing launch spec.".to_owned()))?;
    let admitted_cgroup = parent_cgroup.ok_or_else(|| {
        PrepareFailure::Launch(
            "Cede is missing the admission cgroup limits. Nothing started.".to_owned(),
        )
    })?;
    let swap_max = work_group
        .map(WorkGroup::verified_limits)
        .transpose()
        .map_err(|error| PrepareFailure::Launch(format!("{error:#}")))?
        .map(|limits| limits.swap_max_bytes);
    launch_spec.exit_file = Some(job_exit::exit_path(
        &std::path::absolute(state_dir).map_err(|error| {
            PrepareFailure::Launch(format!("Cannot resolve the state directory. {error}"))
        })?,
        uuid,
    ));
    let prep = scope::prepare(
        state_dir,
        uuid,
        requested_bytes,
        launch_spec.limit_bytes,
        launch_spec,
        client_conn,
        Some((admitted_cgroup, parent_limits, swap_max)),
        false,
    )
    .map_err(|error| PrepareFailure::Launch(format!("{error:#}")))?;
    let scope_path = prep.boundary.cgroup.clone();
    let child_pid = prep.child_pid();
    let boundary = prep.boundary.clone();
    prep_guard.prepared = Some(prep);
    let handles = open_prepared_handles(&scope_path, child_pid, &mut prep_guard)?;
    let live = ScopeInfo {
        scope: scope_path,
        pid: child_pid,
        start_ticks: handles.start_ticks,
    };
    Ok((
        prep_guard,
        PreparedScopePayload {
            id: job_id,
            live,
            boundary,
            cgroup: handles.cgroup,
            pidfd: handles.pidfd,
            stop_fd: None,
        },
    ))
}

pub(super) struct JobDriverState {
    pub(super) spec: Option<LaunchSpec>,
    pub(super) prepared: Option<scope::PreparedScope>,
    pub(super) job_cgroup: Option<Arc<JobCgroup>>,
    pub(super) child_pidfd: Option<Arc<OwnedFd>>,
    pub(super) stop_fd: Option<Arc<OwnedFd>>,
    pub(super) running_child: Option<Child>,
}

fn send_client_disconnected(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
    drop_guard: &mut WorkerDropGuard<'_>,
    connection_id: ConnId,
    disconnect_sent: &mut bool,
) -> Result<()> {
    if !*disconnect_sent {
        *disconnect_sent = true;
        if owner_tx
            .send(OwnerMessage::ClientDisconnected(connection_id))
            .is_err()
        {
            drop_guard.armed = false;
            return Err(health.stopped_error());
        }
    }
    Ok(())
}

fn recv_job_command(
    job_rx: &mpsc::Receiver<JobCommand>,
    wake_fd: Option<&OwnedFd>,
    client_conn: Option<&OwnedFd>,
    disconnect_sent: &mut bool,
    connection_id: ConnId,
    owner_tx: &mpsc::Sender<OwnerMessage>,
) -> Option<JobCommand> {
    loop {
        if let Some(fd) = wake_fd {
            // Drain before checking job_rx so a send + wake after try_recv
            // leaves a fresh wakeup for poll.
            let _ = rustix::io::read(fd, &mut [0u8; 8]);
        }
        match job_rx.try_recv() {
            Ok(command) => return Some(command),
            Err(TryRecvError::Disconnected) => return None,
            Err(TryRecvError::Empty) => {}
        }
        if !*disconnect_sent && client_conn.is_some_and(is_peer_disconnected) {
            *disconnect_sent = true;
            if owner_tx
                .send(OwnerMessage::ClientDisconnected(connection_id))
                .is_err()
            {
                return None;
            }
            continue;
        }
        let Some(fd) = wake_fd else {
            return job_rx.recv().ok();
        };
        let mut poll_fds = Vec::with_capacity(2);
        poll_fds.push(PollFd::new(fd, PollFlags::IN));
        if !*disconnect_sent && let Some(conn) = client_conn {
            poll_fds.push(disconnect_poll_fd(conn));
        }
        if matches!(poll(&mut poll_fds, None), Err(error) if error != rustix::io::Errno::INTR) {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_job(
    state_dir: &Path,
    work_group: Option<&WorkGroup>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
    guard: Option<&GuardHandle>,
    connection_id: ConnId,
    requested_bytes: NonZeroU64,
    spec: LaunchSpec,
    key: Option<ClaimedKey<'_>>,
    caller: &Caller,
    client_conn: Option<&OwnedFd>,
    announce: impl FnMut(RunNotice<'_>),
) -> Result<Option<u8>> {
    let target_cgroup =
        scope::check_can_create_scope(requested_bytes, spec.limit_bytes, &spec, work_group)?;
    caller.check_placement(&target_cgroup)?;
    if client_conn.is_some_and(is_peer_disconnected) {
        anyhow::bail!("{CLIENT_LEFT}");
    }
    let ancestors = ancestor_identities(caller.identity);
    let uuid = Uuid::new_v4();
    let job_id = JobId(uuid.as_u128());
    let (job_tx, job_rx) = mpsc::channel();
    let wake_fd = Arc::new(
        eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .context("Cede could not create a job wakeup notifier.")?,
    );

    // Declare drop_guard before any scope or child handle so local cleanup
    // always runs before the owner hears of WorkerDied.
    let mut drop_guard = WorkerDropGuard {
        owner_tx,
        id: job_id,
        armed: false,
    };
    let work_dir = spec.dir_pin.clone().zip(spec.dir.clone());
    owner_tx
        .send(OwnerMessage::Submit {
            connection_id,
            id: job_id,
            uuid,
            requested_bytes,
            limit_bytes: spec.limit_bytes,
            wait_ms: spec.wait_ms,
            stop_on_disconnect: spec.stop_on_disconnect,
            caller_cgroup: caller.cgroup.clone(),
            ancestors,
            work_dir,
            stop_fd: Some(Arc::clone(&wake_fd)),
            key: key.as_ref().map(|claimed| claimed.key.clone()),
            label: spec.label.clone(),
            vm: spec.vm,
            job_tx,
        })
        .map_err(|_| health.stopped_error())?;
    drop_guard.armed = true;
    // The scheduler has the job, so the next request with this key will find it.
    drop(key);

    let driver = JobDriverState {
        spec: Some(spec),
        prepared: None,
        job_cgroup: None,
        child_pidfd: None,
        stop_fd: Some(wake_fd),
        running_child: None,
    };
    drive_job_commands(
        state_dir,
        work_group,
        owner_tx,
        health,
        guard,
        connection_id,
        job_id,
        uuid,
        requested_bytes,
        caller,
        client_conn,
        &job_rx,
        &mut drop_guard,
        driver,
        announce,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn drive_job_commands(
    state_dir: &Path,
    work_group: Option<&WorkGroup>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: &RuntimeHealth,
    guard: Option<&GuardHandle>,
    connection_id: ConnId,
    job_id: JobId,
    uuid: Uuid,
    requested_bytes: NonZeroU64,
    caller: &Caller,
    client_conn: Option<&OwnedFd>,
    job_rx: &mpsc::Receiver<JobCommand>,
    drop_guard: &mut WorkerDropGuard<'_>,
    mut driver: JobDriverState,
    mut announce: impl FnMut(RunNotice<'_>),
) -> Result<Option<u8>> {
    let mut announced_id = false;
    let mut last_saved_receipt: Option<Receipt> = None;
    let mut last_error: Option<String> = None;
    let mut finished_outcome: Option<SchedOutcome> = None;
    let mut rejected_reason: Option<&'static str> = None;
    let mut pending_teardown: Option<(bool, bool)> = None;
    let mut pending_commands: VecDeque<JobCommand> = VecDeque::new();
    let mut disconnect_sent = false;
    // Once the command may have started, a missing scheduler means that the result
    // is unknown, never that nothing started.
    let mut started = false;
    let scheduler_gone = |started: bool| {
        if started {
            Ok(None)
        } else {
            Err(health.stopped_error())
        }
    };

    loop {
        let command = if let Some(command) = pending_commands.pop_front() {
            command
        } else if let Some(command) = recv_job_command(
            job_rx,
            driver.stop_fd.as_deref(),
            client_conn,
            &mut disconnect_sent,
            connection_id,
            owner_tx,
        ) {
            command
        } else {
            drop_guard.armed = false;
            if let Some(prep) = driver.prepared.take() {
                prep.abort();
            }
            return scheduler_gone(started);
        };
        match command {
            JobCommand::Queued(info) => {
                announced_id = true;
                announce(RunNotice::Queued(&info));
            }
            JobCommand::PrepareScope {
                parent_limits,
                parent_cgroup,
            } => {
                if health.is_exiting() {
                    drop_guard.armed = false;
                    return Err(health.stopped_error());
                }
                if client_conn.is_some()
                    && (disconnect_sent || client_conn.is_some_and(is_peer_disconnected))
                {
                    send_client_disconnected(
                        owner_tx,
                        health,
                        drop_guard,
                        connection_id,
                        &mut disconnect_sent,
                    )?;
                    let message = CLIENT_LEFT.to_owned();
                    last_error = Some(message.clone());
                    send_launch_failed(owner_tx, health, drop_guard, job_id, None, message)?;
                    continue;
                }
                match prepare_scope_for_job(
                    state_dir,
                    work_group,
                    job_id,
                    uuid,
                    requested_bytes,
                    &parent_limits,
                    parent_cgroup.as_deref(),
                    driver.spec.take(),
                    client_conn,
                ) {
                    Ok((mut prep_guard, payload)) => {
                        if client_conn.is_some()
                            && (disconnect_sent || client_conn.is_some_and(is_peer_disconnected))
                        {
                            drop(prep_guard);
                            send_client_disconnected(
                                owner_tx,
                                health,
                                drop_guard,
                                connection_id,
                                &mut disconnect_sent,
                            )?;
                            let message = CLIENT_LEFT.to_owned();
                            last_error = Some(message.clone());
                            send_launch_failed(
                                owner_tx, health, drop_guard, job_id, None, message,
                            )?;
                            continue;
                        }
                        let cgroup = Arc::clone(&payload.cgroup);
                        let pidfd = Arc::clone(&payload.pidfd);
                        if owner_tx
                            .send(OwnerMessage::ScopePrepared(Box::new(payload)))
                            .is_err()
                        {
                            drop_guard.armed = false;
                            return Err(health.stopped_error());
                        }
                        prep_guard.disarmed = true;
                        driver.prepared = prep_guard.prepared.take();
                        driver.job_cgroup = Some(cgroup);
                        driver.child_pidfd = Some(pidfd);
                    }
                    Err(PrepareFailure::Launch(message)) => {
                        if client_conn.is_some()
                            && (disconnect_sent || client_conn.is_some_and(is_peer_disconnected))
                        {
                            send_client_disconnected(
                                owner_tx,
                                health,
                                drop_guard,
                                connection_id,
                                &mut disconnect_sent,
                            )?;
                        }
                        last_error = Some(message.clone());
                        send_launch_failed(owner_tx, health, drop_guard, job_id, None, message)?;
                    }
                    Err(PrepareFailure::Fatal(error)) => return Err(error),
                }
            }
            // Only the launch wait acts on it, and that wait is over.
            JobCommand::InterruptLaunch => {}
            JobCommand::AbortScope => {
                if let Some(prep) = driver.prepared.take() {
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
                // Look once more before the job closes. After that, nothing links
                // the jobs it started to this client.
                if phase == SavePhase::Final
                    && client_conn.is_some_and(is_peer_disconnected)
                    && send_client_disconnected(
                        owner_tx,
                        health,
                        drop_guard,
                        connection_id,
                        &mut disconnect_sent,
                    )
                    .is_err()
                {
                    return scheduler_gone(started);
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
                    return scheduler_gone(started);
                }
            }
            JobCommand::ReleaseGo => {
                let Some(prep) = driver.prepared.take() else {
                    continue;
                };
                if health.is_exiting() {
                    if let Some(cg) = &driver.job_cgroup {
                        cg.thaw();
                    }
                    prep.abort();
                    drop_guard.armed = false;
                    return Err(health.stopped_error());
                }
                let scope_path = prep.boundary.cgroup.clone();
                if let Err(error) = caller.recheck_placement(&scope_path) {
                    if let Some(cg) = &driver.job_cgroup {
                        cg.thaw();
                    }
                    prep.abort();
                    let message = format!("{error:#}");
                    last_error = Some(message.clone());
                    send_launch_failed(
                        owner_tx,
                        health,
                        drop_guard,
                        job_id,
                        Some(scope_path),
                        message,
                    )?;
                    continue;
                }
                // Check client disconnect and service health immediately before
                // releasing GO so a dead client or dead owner never starts a command.
                if client_conn.is_some()
                    && (disconnect_sent || client_conn.is_some_and(is_peer_disconnected))
                {
                    if let Some(cg) = &driver.job_cgroup {
                        cg.thaw();
                    }
                    prep.abort();
                    send_client_disconnected(
                        owner_tx,
                        health,
                        drop_guard,
                        connection_id,
                        &mut disconnect_sent,
                    )?;
                    let message = CLIENT_LEFT.to_owned();
                    last_error = Some(message.clone());
                    send_launch_failed(
                        owner_tx,
                        health,
                        drop_guard,
                        job_id,
                        Some(scope_path),
                        message,
                    )?;
                    continue;
                }
                if health.is_exiting() {
                    if let Some(cg) = &driver.job_cgroup {
                        cg.thaw();
                    }
                    prep.abort();
                    drop_guard.armed = false;
                    return Err(health.stopped_error());
                }
                let mut requested = || {
                    if let Some(fd) = &driver.stop_fd {
                        let _ = rustix::io::read(fd, &mut [0u8; 8]);
                    }
                    let mut stop = false;
                    loop {
                        match job_rx.try_recv() {
                            Ok(JobCommand::InterruptLaunch) => stop = true,
                            Ok(command) => pending_commands.push_back(command),
                            Err(TryRecvError::Empty) => return stop,
                            Err(TryRecvError::Disconnected) => return true,
                        }
                    }
                };
                // The scheduler answers a lost client with InterruptLaunch.
                let mut client_lost = || {
                    disconnect_sent = true;
                    let _ = owner_tx.send(OwnerMessage::ClientDisconnected(connection_id));
                };
                let mut stop = driver.stop_fd.as_deref().map(|wake| scope::LaunchStop {
                    wake,
                    client: client_conn,
                    client_lost: &mut client_lost,
                    requested: &mut requested,
                    give_up: None,
                });
                match prep.launch(stop.as_mut()) {
                    Ok(scope::ScopeOutcome::Running(child)) => {
                        started = true;
                        driver.running_child = Some(child);
                        if owner_tx.send(OwnerMessage::LaunchStarted(job_id)).is_err() {
                            drop_guard.armed = false;
                            return Ok(None);
                        }
                    }
                    Ok(scope::ScopeOutcome::LaunchFailed { message, .. }) => {
                        last_error = Some(format!("Cede could not launch the command. {message}"));
                        send_launch_failed(
                            owner_tx,
                            health,
                            drop_guard,
                            job_id,
                            Some(scope_path),
                            message,
                        )?;
                    }
                    // The command may have run, so this is a lost job. Its guard has the
                    // rest of it stopped, and the receipt stays without a result.
                    Err(error) => return Err(error),
                }
            }
            JobCommand::WatchPidfd { lifecycle } => {
                let Some(child) = driver.running_child.take() else {
                    continue;
                };
                let (Some(pidfd), Some(cgroup), Some(sfd)) =
                    (&driver.child_pidfd, &driver.job_cgroup, &driver.stop_fd)
                else {
                    continue;
                };
                match watch_running_job(
                    state_dir,
                    job_id,
                    uuid,
                    connection_id,
                    child,
                    pidfd,
                    cgroup,
                    sfd,
                    client_conn,
                    &mut disconnect_sent,
                    guard,
                    &lifecycle,
                    job_rx,
                    owner_tx,
                    pending_teardown.take(),
                    &mut pending_commands,
                    &mut announce,
                ) {
                    Ok(()) => {}
                    Err(WatchError::SchedulerStopped) => {
                        drop_guard.armed = false;
                        return Ok(None);
                    }
                    Err(WatchError::JobLost(error)) => {
                        return Err(error);
                    }
                }
            }
            JobCommand::Teardown {
                sigterm,
                disconnect,
            } => {
                // Once a child is running, only the watcher runs teardown so
                // Teardown and WatchPidfd can arrive in either order.
                if driver.running_child.is_some() {
                    let (prev_sig, prev_disc) = pending_teardown.unwrap_or((false, false));
                    pending_teardown = Some((prev_sig || sigterm, prev_disc || disconnect));
                    continue;
                }
                if let Some(cgroup) = &driver.job_cgroup {
                    let _ = remove_and_wait_opt(guard, job_id, uuid, cgroup);
                    let mut on_slow = |note: &str| {
                        crate::stderr::write_line(format_args!("{note}"));
                        announce(RunNotice::Diagnostic(note));
                    };
                    if teardown_cgroup(cgroup, sigterm, sigterm, || {}, &mut on_slow).is_err() {
                        anyhow::bail!(
                            "Cede could not confirm that the cgroup is empty. Keeping the memory reservation."
                        );
                    }
                }
                if owner_tx.send(OwnerMessage::ScopeTornDown(job_id)).is_err() {
                    drop_guard.armed = false;
                    return scheduler_gone(started);
                }
            }
            JobCommand::Diagnostic(message) => {
                announce(RunNotice::Diagnostic(&message));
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
                    health.max_waiting(),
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
    max_waiting: usize,
    announced_id: bool,
    last_saved_receipt: Option<&Receipt>,
    last_error: Option<&str>,
    announce: &mut impl FnMut(RunNotice<'_>),
) -> Result<Option<u8>> {
    if let Some(reason) = rejected_reason {
        if reason == "queue full" {
            if max_waiting == 0 {
                anyhow::bail!(
                    "The service cannot queue waiting requests under its open file descriptor limit. Nothing started."
                );
            }
            anyhow::bail!(
                "The service already has {max_waiting} requests waiting. Nothing started."
            );
        }
        let message = match reason {
            "parent stopping" | "parent cancelling" => {
                "The parent workload is stopping. Nothing started."
            }
            "parent exited" => "The parent workload is no longer active. Nothing started.",
            "stopping" => "The service is stopping. Nothing started.",
            "client disconnected" => CLIENT_LEFT,
            other => other,
        };
        anyhow::bail!("{message}");
    }
    let Some(outcome) = finished_outcome else {
        let message = last_error.unwrap_or("The service request failed. Nothing started.");
        anyhow::bail!("{message}");
    };
    if matches!(outcome, SchedOutcome::Exited(_) | SchedOutcome::Signaled(_))
        && let Some(notice) = last_saved_receipt.and_then(Receipt::format_end_notice)
    {
        announce(RunNotice::Diagnostic(&notice));
    }
    let code = receipt_outcome_from_scheduler(outcome).exit_code();
    match outcome {
        SchedOutcome::Exited(_) | SchedOutcome::Signaled(_) => Ok(Some(code)),
        SchedOutcome::Deferred(_) | SchedOutcome::Expired(_) | SchedOutcome::Cancelled => {
            if let Some(receipt) = last_saved_receipt {
                announce(RunNotice::Receipt {
                    receipt,
                    already_announced_id: announced_id,
                });
            }
            Ok(Some(code))
        }
        SchedOutcome::LaunchFailed => {
            if let Some(receipt) = last_saved_receipt
                && announced_id
            {
                announce(RunNotice::Receipt {
                    receipt,
                    already_announced_id: announced_id,
                });
            }
            let client_left = last_saved_receipt.is_some_and(|r| r.stopped_on_disconnect);
            let message = last_error.unwrap_or(if client_left {
                CLIENT_LEFT
            } else {
                "Cede could not launch the command."
            });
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
    SchedulerStopped,
    JobLost(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
fn report_child_exit(
    job_id: JobId,
    outcome: Option<ExitOutcome>,
    owner_cancelled_at_reap: bool,
    disconnect_stopped_at_reap: bool,
    guard_unknown: bool,
    cgroup: &JobCgroup,
    memory_watch: &mut MemoryWatch,
    owner_tx: &mpsc::Sender<OwnerMessage>,
) -> std::result::Result<(), WatchError> {
    if let Some(outcome) = outcome {
        let receipt_outcome = match outcome {
            ExitOutcome::Exited(code) => Some(ReceiptOutcome::Exited { code }),
            ExitOutcome::Signaled(signal) => Some(ReceiptOutcome::Signaled { signal }),
            ExitOutcome::Lost => None,
        };
        let termination = receipt_outcome
            .as_ref()
            .and_then(|outcome| cgroup.classify_memory_termination(memory_watch, outcome));
        owner_tx
            .send(OwnerMessage::JobExited {
                id: job_id,
                outcome,
                termination,
                owner_cancelled_at_reap,
                disconnect_stopped_at_reap,
                guard_unknown,
            })
            .map_err(|_| WatchError::SchedulerStopped)
    } else {
        let _ = owner_tx.send(OwnerMessage::JobExited {
            id: job_id,
            outcome: ExitOutcome::Lost,
            termination: None,
            owner_cancelled_at_reap,
            disconnect_stopped_at_reap,
            guard_unknown,
        });
        Err(WatchError::JobLost(anyhow::anyhow!(
            "Cede lost the exit status. Check the command before you retry."
        )))
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn watch_running_job(
    state_dir: &Path,
    job_id: JobId,
    uuid: Uuid,
    connection_id: ConnId,
    mut child: Child,
    child_pidfd: &OwnedFd,
    cgroup: &JobCgroup,
    stop_fd: &OwnedFd,
    client_conn: Option<&OwnedFd>,
    disconnect_sent: &mut bool,
    guard: Option<&GuardHandle>,
    lifecycle: &CancelExitLifecycle,
    job_rx: &mpsc::Receiver<JobCommand>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    initial_teardown: Option<(bool, bool)>,
    pending_commands: &mut VecDeque<JobCommand>,
    announce: &mut impl FnMut(RunNotice<'_>),
) -> std::result::Result<(), WatchError> {
    let mut memory_watch = MemoryWatch::new(cgroup);
    let mut exit_sent = false;
    let mut disconnect_signaled = false;
    let mut guard_remove_wait: Option<RemoveWait> = None;
    let mut pending_teardown: Option<(bool, bool)> = initial_teardown;
    let mut teardown_deadline: Option<Instant> = None;
    let mut torn_down_sent = false;

    let mut ended: Option<ReceiptOutcome> = None;

    let report = |status: Option<ExitStatus>,
                  ended: Option<&ReceiptOutcome>,
                  owner_cancelled: bool,
                  disconnect_stopped: bool,
                  watch: &mut MemoryWatch,
                  remove_wait: &mut Option<RemoveWait>| {
        watch.sample(cgroup);
        if status.is_some()
            && let Some(peak) = watch.usage()
        {
            let _ = owner_tx.send(OwnerMessage::PeakRecorded(job_id, peak));
        }
        let wait =
            *remove_wait.get_or_insert_with(|| remove_and_wait_opt(guard, job_id, uuid, cgroup));
        let guard_unknown = matches!(wait, RemoveWait::TimedOut | RemoveWait::GuardDead);
        report_child_exit(
            job_id,
            status.map(|status| command_outcome(status, ended)),
            owner_cancelled,
            disconnect_stopped,
            guard_unknown,
            cgroup,
            watch,
            owner_tx,
        )
    };

    loop {
        if !exit_sent {
            memory_watch.sample(cgroup);
        }
        loop {
            match job_rx.try_recv() {
                Ok(JobCommand::Diagnostic(message)) => announce(RunNotice::Diagnostic(&message)),
                Ok(JobCommand::Teardown {
                    sigterm,
                    disconnect,
                }) => {
                    if teardown_deadline.is_none() {
                        let (prev_sig, prev_disc) = pending_teardown.unwrap_or((false, false));
                        pending_teardown = Some((prev_sig || sigterm, prev_disc || disconnect));
                    }
                }
                Ok(other) => pending_commands.push_back(other),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Err(WatchError::SchedulerStopped),
            }
        }
        if !exit_sent {
            match collect(&mut child, child_pidfd, &mut ended, lifecycle) {
                CollectOutcome::Collected {
                    value: status,
                    owner_cancelled,
                } => {
                    report(
                        Some(status),
                        ended.as_ref(),
                        owner_cancelled,
                        disconnect_signaled,
                        &mut memory_watch,
                        &mut guard_remove_wait,
                    )?;
                    exit_sent = true;
                }
                CollectOutcome::Pending => {}
                CollectOutcome::Failed { owner_cancelled } => {
                    return report(
                        None,
                        ended.as_ref(),
                        owner_cancelled,
                        disconnect_signaled,
                        &mut memory_watch,
                        &mut guard_remove_wait,
                    );
                }
            }
        }
        if let Some((sigterm, disconnect)) = pending_teardown.take()
            && teardown_deadline.is_none()
        {
            if guard_remove_wait.is_some() {
                cgroup.thaw();
            } else {
                guard_remove_wait = Some(remove_and_wait_opt(guard, job_id, uuid, cgroup));
            }
            // Re-check child exit after waiting for guard removal and thaw so a
            // command that finished by itself before SIGTERM is never marked as
            // stopped on disconnect.
            if !exit_sent {
                match collect(&mut child, child_pidfd, &mut ended, lifecycle) {
                    CollectOutcome::Collected {
                        value: status,
                        owner_cancelled,
                    } => {
                        report(
                            Some(status),
                            ended.as_ref(),
                            owner_cancelled,
                            disconnect_signaled,
                            &mut memory_watch,
                            &mut guard_remove_wait,
                        )?;
                        exit_sent = true;
                    }
                    CollectOutcome::Pending => {}
                    CollectOutcome::Failed {
                        owner_cancelled, ..
                    } => {
                        return report(
                            None,
                            ended.as_ref(),
                            owner_cancelled,
                            disconnect_signaled,
                            &mut memory_watch,
                            &mut guard_remove_wait,
                        );
                    }
                }
            }
            if sigterm && !cgroup.is_empty().unwrap_or(false) {
                if !exit_sent {
                    ended = job_exit::exit_from_name(child.id());
                }
                if disconnect && !exit_sent && ended.is_none() {
                    disconnect_signaled = true;
                } else if !disconnect
                    && !exit_sent
                    && ended.is_none()
                    && lifecycle.is_owner_cancelled()
                {
                    crate::linux::record_owner_cancel(state_dir, uuid);
                }
                cgroup.send_sigterm(&cgroup.processes().unwrap_or_default());
                if guard.is_some() && !exit_sent {
                    owner_tx
                        .send(OwnerMessage::CancelSignaled {
                            reply: None,
                            id: job_id,
                        })
                        .map_err(|_| WatchError::SchedulerStopped)?;
                }
            }
            teardown_deadline = Some(Instant::now() + TEARDOWN_GRACE);
        }
        // Also after the command ended: the jobs it started have lost this client.
        if !*disconnect_sent && client_conn.is_some_and(is_peer_disconnected) {
            *disconnect_sent = true;
            owner_tx
                .send(OwnerMessage::ClientDisconnected(connection_id))
                .map_err(|_| WatchError::SchedulerStopped)?;
        }
        if !torn_down_sent && let Some(deadline) = teardown_deadline {
            let empty = if matches!(cgroup.is_empty(), Ok(true)) {
                true
            } else if Instant::now() >= deadline {
                if cgroup
                    .kill_and_wait_empty(|note: &str| {
                        crate::stderr::write_line(format_args!("{note}"));
                        announce(RunNotice::Diagnostic(note));
                    })
                    .is_err()
                {
                    return Err(WatchError::JobLost(anyhow::anyhow!(
                        "Cede could not confirm that the cgroup is empty. Keeping the memory reservation."
                    )));
                }
                true
            } else {
                false
            };
            if empty {
                memory_watch.sample(cgroup);
                if let Some(peak) = memory_watch.usage() {
                    let _ = owner_tx.send(OwnerMessage::PeakRecorded(job_id, peak));
                }
                torn_down_sent = true;
                owner_tx
                    .send(OwnerMessage::ScopeTornDown(job_id))
                    .map_err(|_| WatchError::SchedulerStopped)?;
                if !exit_sent {
                    // A killed parent keeps its name until this collects it.
                    let (status, owner_cancelled) = wait_and_collect_after_empty(
                        &mut child,
                        child_pidfd,
                        &mut ended,
                        lifecycle,
                    );
                    report(
                        status,
                        ended.as_ref(),
                        owner_cancelled,
                        disconnect_signaled,
                        &mut memory_watch,
                        &mut guard_remove_wait,
                    )?;
                    exit_sent = true;
                }
            }
        }
        if exit_sent && torn_down_sent {
            return Ok(());
        }
        let timeout = teardown_deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
            .map(|left| left.min(Duration::from_millis(50)))
            .into_iter()
            .chain(memory_watch.next_sample_in())
            .min()
            .and_then(|wait| rustix::time::Timespec::try_from(wait).ok());
        let mut poll_fds = Vec::with_capacity(6);
        if !exit_sent {
            poll_fds.push(PollFd::new(child_pidfd, PollFlags::IN));
        }
        memory_watch.push_poll_fds(cgroup, &mut poll_fds);
        poll_fds.push(PollFd::new(stop_fd, PollFlags::IN));
        if !*disconnect_sent && let Some(conn) = client_conn {
            poll_fds.push(disconnect_poll_fd(conn));
        }
        if teardown_deadline.is_some() && !torn_down_sent {
            poll_fds.push(PollFd::new(
                cgroup.events_fd(),
                PollFlags::PRI | PollFlags::ERR,
            ));
        }
        if matches!(poll(&mut poll_fds, timeout.as_ref()), Err(error) if error != rustix::io::Errno::INTR)
        {
            thread::sleep(Duration::from_millis(10));
        }
        memory_watch.sample(cgroup);
        let _ = rustix::io::read(stop_fd, &mut [0u8; 8]);
    }
}

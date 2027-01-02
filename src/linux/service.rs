//! Each local connection carries one request. A run packet holds the request,
//! all three streams and the caller's environment, so a partial request can
//! never start a command.
use super::{
    LaunchSpec, Outcome, PinnedDir, RunNotice,
    caller::{Caller, CallerEnv},
    cgroup::{ScopeProbe, probe_scope_in_root, scope_populated_in_root},
    current_cgroup_path, hostname, is_scope_empty_for, observe_live_service_binding, prepare,
    runtime::{AdoptedJob, CancelIf, KeyClaim, Runtime, RuntimeStatus},
    save_locked, scope, settle_from_recorded_exit, settle_if_ended,
    work_group::WorkGroup,
    workload::InspectReply,
};
use crate::{
    job_key::{self, JobKey},
    receipt::{
        BindingLimit, GroupLimit, MAX_RECEIPTS, MAX_STATUS_UNRESOLVED, NonRegularReceipt, Receipt,
        UnsupportedSchema, is_non_canonical_uuid_filename, now_unix_ms,
        read_receipt_file_if_present, receipt_files, receipt_path, scan_status_receipts,
        truncate_scan_error,
    },
    view::{
        ActionPermission, CancelReport, GuardHealth, ServiceHealth, StatusReport, WorkGroupReport,
        WorkloadView,
    },
};
use anyhow::{Context, Result, ensure};
use cede::{
    MAX_WAIT_MS, constant_time_eq, is_same_or_descendant,
    scheduler::{MAX_NESTED_EXTRA, MAX_WAITING, SchedulerConfig},
};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{FlockOperation, fcntl_lock},
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, Shutdown, SocketAddrUnix,
        SocketFlags, SocketType,
        sockopt::{Timeout, set_socket_timeout},
    },
    process::{Flock, FlockType, Resource, Rlimit, Uid, fcntl_getlk, getrlimit, getuid, setrlimit},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs::{self, File, TryLockError},
    io::{self, IoSlice, IoSliceMut, Write},
    mem::MaybeUninit,
    num::NonZeroU64,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

mod interrupt;

const SOCKET: &str = "owner.sock";
const TOKEN_FILE: &str = "owner.token";
const OWNER_LOCK: &str = "owner.lock";
const MAX_PACKET: usize = 64 * 1024;
const RUN_FDS: usize = 4;
const VERSION_CONTROL: u8 = 6;
const VERSION_RUN: u8 = 10;
const RUN_FLAG_STOP_ON_DISCONNECT: u8 = 1 << 0;
const RUN_FLAG_KEEP_OUTPUT: u8 = 1 << 1;
const RUN_FLAG_KEY: u8 = 1 << 2;
const RUN_FLAG_VM: u8 = 1 << 3;
const RUN_FLAG_LABEL: u8 = 1 << 4;
/// Starts the reply that names the job a key belongs to. No text starts with NUL.
const REPLY_HELD_BY: u8 = 0;
const UNSUPPORTED_VERSION_PREFIX: &str = "The service request version is unsupported.";
const CONTROL_SLOTS: usize = 8;
const EXTRA_RUN_HANDLERS: usize = 8;
const EXIT_CONFIG: u8 = 78;
/// Peak open file descriptors per active running job (connection, eventfd, pidfd,
/// pinned cgroup files, plus transient scope-setup descriptors).
const FDS_PER_RUNNING_JOB: usize = 24;
/// Peak open file descriptors per adopted surviving job (up to 11 pinned cgroup
/// files, 1 watcher pidfd, plus teardown and settlement headroom).
const FDS_PER_ADOPTED_JOB: usize = 16;
/// Descriptors kept free per adopted job at readiness for teardown and receipt
/// settlement.
const FDS_PER_ADOPTED_CLEANUP: usize = 4;
/// Peak open file descriptors per queued or in-flight run request (connection,
/// working directory pin, three stdio descriptors, environment memfd, eventfd).
const FDS_PER_WAITING_JOB: usize = 8;
const FDS_PER_CONTROL_HANDLER: usize = 4;
const BASE_SERVICE_FDS: usize = 128;
/// Descriptors kept free at readiness for transient runtime work (sampler,
/// parking, receipt saves, and cgroup traversal).
const RUNTIME_RESERVE_FDS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ServiceLimits {
    max_running: usize,
    max_nested_extra: usize,
    max_waiting: usize,
    extra_run_handlers: usize,
    capped_by_nofile: bool,
}

impl ServiceLimits {
    const fn full(max_running: usize) -> Self {
        Self {
            max_running,
            max_nested_extra: MAX_NESTED_EXTRA,
            max_waiting: MAX_WAITING,
            extra_run_handlers: EXTRA_RUN_HANDLERS,
            capped_by_nofile: false,
        }
    }

    const fn max_run_handlers(self) -> usize {
        self.max_running + self.max_nested_extra + self.max_waiting + self.extra_run_handlers
    }

    const fn max_handlers(self) -> usize {
        self.max_run_handlers() + CONTROL_SLOTS
    }

    const fn fd_budget_with(self, adopted_jobs: usize, extra_inherited_fds: usize) -> u64 {
        let running =
            ((self.max_running + self.max_nested_extra) as u64) * (FDS_PER_RUNNING_JOB as u64);
        let waiting =
            ((self.max_waiting + self.extra_run_handlers) as u64) * (FDS_PER_WAITING_JOB as u64);
        let control = (CONTROL_SLOTS * FDS_PER_CONTROL_HANDLER) as u64;
        let adopted = (adopted_jobs as u64).saturating_mul(FDS_PER_ADOPTED_JOB as u64);
        (BASE_SERVICE_FDS as u64)
            .saturating_add(extra_inherited_fds as u64)
            .saturating_add(adopted)
            .saturating_add(running)
            .saturating_add(waiting)
            .saturating_add(control)
    }

    #[cfg(test)]
    const fn fd_budget(self) -> u64 {
        self.fd_budget_with(0, 0)
    }

    fn scheduler_config(self) -> SchedulerConfig {
        SchedulerConfig {
            max_running: self.max_running,
            max_nested_extra: self.max_nested_extra,
            max_waiting: self.max_waiting,
            ..SchedulerConfig::default()
        }
    }
}

fn count_open_fds() -> io::Result<usize> {
    let entries = fs::read_dir("/proc/self/fd")?;
    Ok(entries.count().saturating_sub(1))
}

/// Fit concurrency bounds within the open file descriptor limit while reserving
/// descriptors for surviving adopted jobs, inherited descriptors, control
/// requests, and cleanup. Returns the minimum required descriptors when safe
/// startup cannot fit.
fn limits_for_nofile(
    requested_max_running: usize,
    nofile: Option<u64>,
    adopted_jobs: usize,
    extra_inherited_fds: usize,
) -> std::result::Result<ServiceLimits, u64> {
    let full = ServiceLimits::full(requested_max_running);
    let Some(limit) = nofile else {
        return Ok(full);
    };
    if limit >= full.fd_budget_with(adopted_jobs, extra_inherited_fds) {
        return Ok(full);
    }
    let fixed = (BASE_SERVICE_FDS as u64)
        .saturating_add(extra_inherited_fds as u64)
        .saturating_add((adopted_jobs as u64).saturating_mul(FDS_PER_ADOPTED_JOB as u64))
        .saturating_add((CONTROL_SLOTS * FDS_PER_CONTROL_HANDLER) as u64);
    let min_needed = fixed.saturating_add((FDS_PER_RUNNING_JOB + FDS_PER_WAITING_JOB) as u64);
    if limit < min_needed {
        return Err(min_needed);
    }
    let avail = usize::try_from(limit - fixed).unwrap_or(usize::MAX);
    let mut max_running = 1;
    let mut extra_run_handlers = 1;
    let mut max_waiting = 0;
    let mut max_nested_extra = 0;
    let mut rem = avail - FDS_PER_RUNNING_JOB - FDS_PER_WAITING_JOB;

    let add_run = (requested_max_running - max_running).min((rem / 2) / FDS_PER_RUNNING_JOB);
    max_running += add_run;
    rem -= add_run * FDS_PER_RUNNING_JOB;

    let add_wait = (MAX_WAITING - max_waiting).min(((rem * 2) / 3) / FDS_PER_WAITING_JOB);
    max_waiting += add_wait;
    rem -= add_wait * FDS_PER_WAITING_JOB;

    let add_nested = (MAX_NESTED_EXTRA - max_nested_extra).min(rem / FDS_PER_RUNNING_JOB);
    max_nested_extra += add_nested;
    rem -= add_nested * FDS_PER_RUNNING_JOB;

    let add_extra = (EXTRA_RUN_HANDLERS - extra_run_handlers).min(rem / FDS_PER_WAITING_JOB);
    extra_run_handlers += add_extra;
    rem -= add_extra * FDS_PER_WAITING_JOB;

    let more_run = (requested_max_running - max_running).min(rem / FDS_PER_RUNNING_JOB);
    max_running += more_run;
    rem -= more_run * FDS_PER_RUNNING_JOB;

    let more_wait = (MAX_WAITING - max_waiting).min(rem / FDS_PER_WAITING_JOB);
    max_waiting += more_wait;
    rem -= more_wait * FDS_PER_WAITING_JOB;

    let more_nested = (MAX_NESTED_EXTRA - max_nested_extra).min(rem / FDS_PER_RUNNING_JOB);
    max_nested_extra += more_nested;

    Ok(ServiceLimits {
        max_running,
        max_nested_extra,
        max_waiting,
        extra_run_handlers,
        capped_by_nofile: true,
    })
}

fn configure_nofile_limits(
    requested_max_running: usize,
    adopted_jobs: usize,
    extra_inherited_fds: usize,
    warn_if_capped: bool,
) -> std::result::Result<ServiceLimits, ServeError> {
    let needed = ServiceLimits::full(requested_max_running)
        .fd_budget_with(adopted_jobs, extra_inherited_fds);
    let mut rlimit = getrlimit(Resource::Nofile);
    if let Some(soft) = rlimit.current
        && soft < needed
    {
        let target = rlimit.maximum.map_or(needed, |hard| needed.min(hard));
        if target > soft
            && setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(target),
                    maximum: rlimit.maximum,
                },
            )
            .is_ok()
        {
            rlimit = getrlimit(Resource::Nofile);
        }
    }
    let limits = limits_for_nofile(
        requested_max_running,
        rlimit.current,
        adopted_jobs,
        extra_inherited_fds,
    )
    .map_err(|min| {
        let current = rlimit.current.unwrap_or(0);
        let msg = if adopted_jobs > 0 {
            let noun = if adopted_jobs == 1 { "job" } else { "jobs" };
            format!(
                "The open file descriptor limit ({current}) is too low to adopt {adopted_jobs} surviving {noun} and run the service. Raise LimitNOFILE or ulimit -n to at least {min}."
            )
        } else if extra_inherited_fds > 0 {
            format!(
                "The open file descriptor limit ({current}) is too low with {extra_inherited_fds} inherited open descriptors to run the service. Raise LimitNOFILE or ulimit -n to at least {min}."
            )
        } else {
            format!(
                "The open file descriptor limit ({current}) is too low to run the service. Raise LimitNOFILE or ulimit -n to at least {min}."
            )
        };
        ServeError::Permanent(anyhow::anyhow!(msg))
    })?;
    if warn_if_capped && limits.capped_by_nofile {
        let current = rlimit.current.unwrap_or(0);
        if adopted_jobs > 0 {
            let noun = if adopted_jobs == 1 { "job" } else { "jobs" };
            crate::stderr::write_line(format_args!(
                "cede: Open file descriptor limit ({current}) is below {needed} with {adopted_jobs} surviving {noun} to adopt, so concurrency is capped at {} running, {} nested, and {} waiting jobs. Raise LimitNOFILE or ulimit -n for full limits.",
                limits.max_running, limits.max_nested_extra, limits.max_waiting,
            ));
        } else {
            crate::stderr::write_line(format_args!(
                "cede: Open file descriptor limit ({current}) is below {needed}, so concurrency is capped at {} running, {} nested, and {} waiting jobs. Raise LimitNOFILE or ulimit -n for full limits.",
                limits.max_running, limits.max_nested_extra, limits.max_waiting,
            ));
        }
    }
    Ok(limits)
}

fn verify_ready_fd_headroom(
    limits: ServiceLimits,
    adopted_jobs: usize,
) -> std::result::Result<(), ServeError> {
    let Some(limit) = getrlimit(Resource::Nofile).current else {
        return Ok(());
    };
    let open_now = match count_open_fds() {
        Ok(n) => n as u64,
        Err(error) if error.raw_os_error() == Some(rustix::io::Errno::MFILE.raw_os_error()) => {
            return Err(ServeError::Permanent(anyhow::anyhow!(
                "The service exhausted its open file descriptor limit ({limit}) during startup before reserving control and cleanup capacity. Raise LimitNOFILE or ulimit -n."
            )));
        }
        Err(error) => return Err(ServeError::Transient(error.into())),
    };
    let reserved_free = ((CONTROL_SLOTS * FDS_PER_CONTROL_HANDLER) as u64)
        .saturating_add(RUNTIME_RESERVE_FDS as u64)
        .saturating_add((adopted_jobs as u64).saturating_mul(FDS_PER_ADOPTED_CLEANUP as u64))
        .saturating_add(
            ((limits.max_running + limits.max_nested_extra) as u64) * (FDS_PER_RUNNING_JOB as u64),
        )
        .saturating_add(
            ((limits.max_waiting + limits.extra_run_handlers) as u64)
                * (FDS_PER_WAITING_JOB as u64),
        );
    let required = open_now.saturating_add(reserved_free);
    if required > limit {
        return Err(ServeError::Permanent(anyhow::anyhow!(
            "The open file descriptor limit ({limit}) does not leave enough free descriptors for control requests and cleanup after startup ({open_now} open, {reserved_free} needed). Raise LimitNOFILE or ulimit -n to at least {required}."
        )));
    }
    Ok(())
}

fn open_idle_fd() -> Option<OwnedFd> {
    rustix::fs::open(
        "/dev/null",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()
}

#[derive(Debug)]
struct ProtocolVersionMismatch(String);

impl std::fmt::Display for ProtocolVersionMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProtocolVersionMismatch {}

/// The service gave no full answer in time. It may still hold the job.
#[derive(Debug)]
struct Unanswered(String);

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unanswered {}

pub fn is_protocol_version_mismatch(error: &anyhow::Error) -> bool {
    error.is::<ProtocolVersionMismatch>()
}

#[derive(Serialize, Deserialize)]
enum ControlRequest {
    Ping {
        #[serde(default)]
        token: Option<String>,
    },
    Status {
        #[serde(default)]
        token: Option<String>,
    },
    Inspect {
        id: Uuid,
        #[serde(default)]
        token: Option<String>,
    },
    InspectLive {
        id: Uuid,
        #[serde(default)]
        token: Option<String>,
    },
    Cancel {
        token: String,
        id: Uuid,
        expected_pid: Option<u32>,
        expected_start_ticks: Option<u64>,
    },
    /// Cancel a job only if it is still waiting. An older service refuses this
    /// request, where an extra field on `Cancel` would stop a running job.
    CancelWaiting { token: String, id: Uuid },
}

#[derive(Serialize, Deserialize)]
enum ControlReply {
    Pong {
        cancel_authorized: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guard: Option<GuardHealth>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        work_group: Option<WorkGroupReport>,
    },
    Status(Box<StatusReport>),
    Inspect(Option<Box<WorkloadView>>),
    InspectLive(Option<Box<InspectReply>>),
    Cancel(CancelReport),
    Error(String),
}

fn socket() -> Result<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

fn listener_socket() -> Result<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?)
}

/// The process ID of a peer that belongs to this user, or 0 if the peer is outside this
/// PID namespace. `rustix` cannot hold that 0.
fn peer_uid(connection: &OwnedFd) -> Result<i32> {
    let credentials = getsockopt(connection, PeerCredentials)?;
    ensure_same_user(Uid::from_raw(credentials.uid()))?;
    Ok(credentials.pid())
}

fn ensure_same_user(peer: Uid) -> Result<()> {
    ensure!(
        peer == getuid(),
        "The other endpoint belongs to a different user."
    );
    Ok(())
}

fn pre_delivery<T, E: Into<anyhow::Error>>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|error| {
        let error = error.into();
        let text = format!("{error:#}");
        if text.contains("Nothing started.") {
            anyhow::anyhow!("Cannot prepare the Cede service request. {text}")
        } else {
            error.context("Cannot prepare the Cede service request. Nothing started.")
        }
    })
}

fn parse_receipt_id(message: &str) -> Option<Uuid> {
    message.lines().find_map(|line| {
        line.strip_prefix("cede: receipt ")
            .and_then(|rest| Uuid::parse_str(rest).ok())
    })
}

/// What a caller can count on after it loses contact with the service.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterLoss {
    MayRun,
    ShouldStop,
    /// The request had a key.
    SafeToRepeat,
}

fn disconnect_message(pre_send: bool, receipt_id: Option<Uuid>, after: AfterLoss) -> String {
    if pre_send {
        "The Cede service closed the connection before receiving the request. Nothing started."
            .to_owned()
    } else if after == AfterLoss::SafeToRepeat {
        "Cede lost contact with the service after sending the request. The outcome is unknown. Run the same command with the same key again once the service is back. While Cede keeps the receipt of this job, it starts no second copy.".to_owned()
    } else if after == AfterLoss::ShouldStop {
        match receipt_id {
            Some(id) => format!(
                "Cede lost contact with the service after sending the request. Cede could not confirm that the job stopped on disconnect, and it may still be running. Run cede inspect {id} to check the receipt, or cede cancel {id} after the service restarts. Do not retry automatically."
            ),
            None => "Cede lost contact with the service after sending the request. No receipt ID arrived, and Cede could not confirm that the job stopped on disconnect. Check cede status first. Do not retry automatically.".to_owned(),
        }
    } else if let Some(id) = receipt_id {
        format!(
            "Cede lost contact with the service after sending the request. The outcome is unknown. Run cede inspect {id} to check the receipt. Do not retry automatically."
        )
    } else {
        "Cede lost contact with the service after sending the request. No receipt ID arrived, and the outcome is unknown. Check cede status first. Do not retry automatically."
            .to_owned()
    }
}

#[derive(Debug)]
pub enum Submitted {
    Ended(u8),
    /// The service said no before there was a job.
    Refused(u8),
    /// The key belongs to this job, which got the same request before.
    KeyHeldBy(Uuid),
}

fn read_replies(
    client: &OwnedFd,
    pre_send: bool,
    after: AfterLoss,
    print_id: PrintId,
    mut on_id: impl FnMut(Uuid),
    out: &mut impl Write,
) -> Result<Submitted> {
    let mut reply = vec![0; MAX_PACKET];
    let mut receipt_id = None;
    let mut unprinted_id = None;
    loop {
        let count = match rustix::io::read(client, &mut reply[..]) {
            Ok(count) => count,
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) if pre_send => anyhow::bail!("{}", disconnect_message(true, None, after)),
            Err(error) => return Err(error).context(disconnect_message(false, receipt_id, after)),
        };
        match &reply[..count] {
            [] => anyhow::bail!("{}", disconnect_message(pre_send, receipt_id, after)),
            [code] if receipt_id.is_none() => return Ok(Submitted::Refused(*code)),
            [code] => return Ok(Submitted::Ended(*code)),
            [REPLY_HELD_BY, id @ ..] if let Ok(id) = Uuid::from_slice(id) => {
                return Ok(Submitted::KeyHeldBy(id));
            }
            message => {
                let text = String::from_utf8_lossy(message);
                if !pre_send && receipt_id.is_none() {
                    receipt_id = parse_receipt_id(&text);
                    receipt_id.into_iter().for_each(&mut on_id);
                    let only_id = receipt_id.is_some() && text.lines().count() == 1;
                    if only_id && print_id == PrintId::WithNews {
                        unprinted_id = Some(text.into_owned());
                        continue;
                    }
                }
                if let Some(id) = unprinted_id.take() {
                    let _ = writeln!(out, "{id}");
                }
                let _ = writeln!(out, "{text}");
            }
        }
    }
}

const NOTHING_SENT: &str = "Stopped before sending the request. Nothing started.";

/// When the client prints the receipt ID of its job.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PrintId {
    AtStart,
    /// Only together with something else about the job.
    WithNews,
}

pub struct RunRequest<'a> {
    pub bytes: NonZeroU64,
    pub limit_bytes: Option<NonZeroU64>,
    pub wait_ms: u64,
    pub stop_on_disconnect: bool,
    pub keep_output: bool,
    pub key: Option<&'a str>,
    pub label: Option<&'a str>,
    pub vm: bool,
    pub print_id: PrintId,
    pub command: &'a [OsString],
}

impl RunRequest<'_> {
    fn after_loss(&self) -> AfterLoss {
        if self.key.is_some() {
            AfterLoss::SafeToRepeat
        } else if self.stop_on_disconnect {
            AfterLoss::ShouldStop
        } else {
            AfterLoss::MayRun
        }
    }
}

fn run_packet(
    request: &RunRequest<'_>,
    cwd: &Path,
    cgroup: &str,
    start_ticks: u64,
) -> Result<Vec<u8>> {
    let flags = (u8::from(request.stop_on_disconnect) * RUN_FLAG_STOP_ON_DISCONNECT)
        | (u8::from(request.keep_output) * RUN_FLAG_KEEP_OUTPUT)
        | (u8::from(request.key.is_some()) * RUN_FLAG_KEY)
        | (u8::from(request.vm) * RUN_FLAG_VM)
        | (u8::from(request.label.is_some()) * RUN_FLAG_LABEL);
    let limit = request.limit_bytes.map_or(0, NonZeroU64::get);
    let mut packet = vec![VERSION_RUN, flags];
    packet.extend_from_slice(&request.bytes.get().to_be_bytes());
    packet.extend_from_slice(&limit.to_be_bytes());
    packet.extend_from_slice(&request.wait_ms.to_be_bytes());
    packet.extend_from_slice(&start_ticks.to_be_bytes());
    // Unix paths and arguments can contain non-UTF-8 bytes, but never NUL.
    packet.extend_from_slice(cwd.as_os_str().as_bytes());
    packet.push(0);
    packet.extend_from_slice(cgroup.as_bytes());
    let command = request.command.iter().map(OsString::as_os_str);
    let names = [request.key, request.label].into_iter().flatten();
    for field in names.map(OsStr::new).chain(command) {
        packet.push(0);
        packet.extend_from_slice(field.as_bytes());
    }
    ensure!(
        packet.len() <= MAX_PACKET,
        "The service request exceeds 64 KiB. Nothing started."
    );
    Ok(packet)
}

pub fn submit(state: &Path, request: &RunRequest<'_>) -> Result<Submitted> {
    let client = Arc::new(pre_delivery(socket())?);
    let ctrl_c = interrupt::watch(state.to_owned(), client.clone(), request.stop_on_disconnect)
        .context("Cannot set up Ctrl-C handling. Nothing started.")?;
    let pressed = Arc::clone(&ctrl_c.pressed);
    let pressed = || pressed.load(Ordering::SeqCst);
    let addr = SocketAddrUnix::new(state.join(SOCKET))
        .context("Cannot reach the Cede service. Nothing started.")?;
    // Connect in short steps, because Ctrl-C does not end a connect that waits.
    let short = Some(Duration::from_millis(100));
    pre_delivery(set_socket_timeout(&client, Timeout::Send, short))?;
    while let Err(error) = net::connect(&client, &addr) {
        if !matches!(error, rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) {
            return Err(error).context("Cannot reach the Cede service. Nothing started.");
        }
        if pressed() {
            ctrl_c.leave(NOTHING_SENT);
        }
    }
    pre_delivery(peer_uid(&client))?;
    let (cgroup, start_ticks) = pre_delivery(Caller::current())?;
    let env = pre_delivery(CallerEnv::capture())?;
    let cwd = pre_delivery(std::env::current_dir())?;
    let packet = run_packet(request, &cwd, &cgroup, start_ticks)?;
    let null = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("Cannot open /dev/null for the Cede service. Nothing started.")?;
    let (input, output, error) = (io::stdin(), io::stdout(), io::stderr());
    // If the key belongs to another job, this client still has to print its output.
    let mut own_stdout = request
        .key
        .map(|_| output.as_fd().try_clone_to_owned())
        .transpose()
        .context("Cannot copy the stdout descriptor. Nothing started.")?;
    let fds = [input.as_fd(), output.as_fd(), error.as_fd(), env.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(RUN_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&fds)),
        "Cannot pass the command streams and environment to the Cede service. Nothing started."
    );
    // A signal after this check is no different from one just after the send.
    if pressed() {
        ctrl_c.leave(NOTHING_SENT);
    }
    let packet = [IoSlice::new(&packet)];
    let sent = rustix::io::retry_on_intr(|| {
        net::sendmsg(&client, &packet, &mut control, SendFlags::NOSIGNAL)
    });
    let _ = ctrl_c.events.send(interrupt::Event::SendEnded);
    let err = &mut io::stderr();
    let after = request.after_loss();
    if let Err(error) = sent {
        if matches!(
            error,
            rustix::io::Errno::PIPE | rustix::io::Errno::CONNRESET
        ) {
            // The service rejected or closed the socket before reading the request.
            let result = read_replies(&client, true, after, request.print_id, |_| {}, err);
            if result.is_err() && pressed() {
                ctrl_c.leave(NOTHING_SENT);
            }
            return result;
        }
        return Err(error).context("Cannot send the request to the Cede service. Nothing started.");
    }
    // Release the client's stdin and stdout descriptors once the service owns
    // them so closing child pipes delivers EOF before the client exits.
    if let Err(error) = rustix::stdio::dup2_stdin(&null) {
        crate::stderr::write_line(format_args!(
            "cede: Cannot redirect client stdin to /dev/null: {error}"
        ));
    }
    if let Err(error) = rustix::stdio::dup2_stdout(&null) {
        crate::stderr::write_line(format_args!(
            "cede: Cannot redirect client stdout to /dev/null: {error}"
        ));
    }
    drop(null);
    drop(env);
    // Diagnostics arrive before the one-byte exit status. Never resubmit if
    // the connection is lost after the request crossed the socket.
    let mut receipt_id = None;
    let on_id = |id| {
        own_stdout = None;
        receipt_id = Some(id);
        let _ = ctrl_c.events.send(interrupt::Event::Id(id));
    };
    let result = read_replies(&client, false, after, request.print_id, on_id, err);
    if let Ok(Submitted::KeyHeldBy(id)) = result {
        if ctrl_c.stop_handling() {
            ctrl_c.leave(&format!("Stopped. Cede left job {id} alone."));
        }
        if let Some(stdout) = own_stdout {
            rustix::stdio::dup2_stdout(&stdout).context("Cannot print to stdout again.")?;
        }
    }
    if pressed() {
        return ctrl_c.finish(state, receipt_id, result);
    }
    result
}

#[cfg(test)]
mod client_tests {
    use super::*;

    fn socketpair_reply(
        pre_send: bool,
        msgs: &[&[u8]],
        leave_unread: bool,
    ) -> (Result<Submitted>, String) {
        replies(pre_send, PrintId::AtStart, msgs, leave_unread)
    }

    fn replies(
        pre_send: bool,
        print_id: PrintId,
        msgs: &[&[u8]],
        leave_unread: bool,
    ) -> (Result<Submitted>, String) {
        let (client, server) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        for msg in msgs {
            net::send(&server, msg, SendFlags::NOSIGNAL).unwrap();
        }
        if leave_unread {
            net::send(&client, b"x", SendFlags::NOSIGNAL).unwrap();
        }
        drop(server);
        let mut out = Vec::new();
        let res = read_replies(
            &client,
            pre_send,
            AfterLoss::MayRun,
            print_id,
            |_| {},
            &mut out,
        );
        (res, String::from_utf8(out).unwrap())
    }

    #[test]
    fn socketpair_disconnects_and_pre_delivery_errors() {
        let id = "11111111-1111-4111-8111-111111111111";

        let (res, out) = socketpair_reply(true, &[b"cede: busy", &[1]], false);
        assert!(matches!(res, Ok(Submitted::Refused(1))));
        assert_eq!(out, "cede: busy\n");

        for unread in [false, true] {
            let msg = format!("{:#}", socketpair_reply(true, &[], unread).0.unwrap_err());
            assert!(msg.contains("Cede service") && msg.contains("Nothing started."));
        }

        for (msgs, unread) in [
            (&[][..], true),
            (&[b"cede: receipt not-a-uuid".as_slice()], false),
        ] {
            let err = socketpair_reply(false, msgs, unread).0.unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("unknown") && msg.contains("No receipt ID arrived"));
            assert!(msg.contains("Do not retry automatically"));
            assert!(!msg.to_lowercase().contains("nothing started"));
        }

        let line = format!("cede: receipt {id}");
        let err = socketpair_reply(false, &[line.as_bytes()], false)
            .0
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("unknown") && msg.contains(&format!("cede inspect {id}")));
        assert!(msg.contains("Do not retry automatically"));
        assert!(!msg.to_lowercase().contains("nothing started"));

        let uid_err = pre_delivery(ensure_same_user(Uid::from_raw(getuid().as_raw() ^ 1)));
        let msg = format!("{:#}", uid_err.unwrap_err());
        assert!(msg.contains("Cede service") && msg.contains("Nothing started."));

        let inner = Err(anyhow::anyhow!("Env exceeds 4 MiB. Nothing started."));
        let msg = format!("{:#}", pre_delivery::<(), _>(inner).unwrap_err());
        assert!(msg.contains("Cede service") && msg.matches("Nothing started.").count() == 1);
    }

    #[test]
    fn a_client_can_print_the_id_only_with_news() {
        let id = b"cede: receipt 11111111-1111-4111-8111-111111111111".as_slice();
        for (msgs, expected) in [
            (&[id, &[7]][..], ""),
            (
                &[id, b"cede: Paused.", b"cede: Resumed.", &[7]],
                "cede: receipt 11111111-1111-4111-8111-111111111111\ncede: Paused.\ncede: Resumed.\n",
            ),
        ] {
            let (res, out) = replies(false, PrintId::WithNews, msgs, false);
            assert!(matches!(res, Ok(Submitted::Ended(7))));
            assert_eq!(out, expected);
        }
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
// The service confirms the cancel of a waiting job only after it has saved the
// receipt, and a busy disk can take many seconds to do that.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(30);

/// Make a call on this socket before the deadline. A signal ends such a call early, even
/// if a handler takes it. Then try again with the time that is left.
fn call_before<T>(
    deadline: Instant,
    socket: &OwnedFd,
    direction: Timeout,
    mut call: impl FnMut() -> rustix::io::Result<T>,
) -> rustix::io::Result<T> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(rustix::io::Errno::AGAIN);
        }
        set_socket_timeout(socket, direction, Some(left))?;
        match call() {
            Err(rustix::io::Errno::INTR) => {}
            result => return result,
        }
    }
}

fn connect_control(state: &Path, limit: Duration) -> Result<Option<OwnedFd>> {
    let sock_path = state.join(SOCKET);
    let addr = match SocketAddrUnix::new(&sock_path) {
        Ok(addr) => addr,
        Err(error) => {
            let missing = |path: &Path| {
                matches!(
                    path.symlink_metadata(),
                    Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound
                )
            };
            if missing(state) || missing(&sock_path) {
                return Ok(None);
            }
            return Err(error).context("Cannot reach the Cede service.");
        }
    };
    let client = socket()?;
    // A service that does not answer can have a full queue of connections.
    let deadline = Instant::now() + CONNECT_TIMEOUT.min(limit);
    let connect = || net::connect(&client, &addr);
    match call_before(deadline, &client, Timeout::Send, connect) {
        Ok(()) => Ok(Some(client)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(error).context("Cannot reach the Cede service."),
    }
}

const MAX_CONTROL_REPLY: usize = 2 * 1024 * 1024;

fn send_control_optional(state: &Path, request: &ControlRequest) -> Result<Option<ControlReply>> {
    send_control_within(state, request, Duration::MAX)
}

/// The usual limit for this request applies too.
fn send_control_within(
    state: &Path,
    request: &ControlRequest,
    limit: Duration,
) -> Result<Option<ControlReply>> {
    let limit = limit.min(match request {
        ControlRequest::Cancel { .. } => CANCEL_TIMEOUT,
        ControlRequest::CancelWaiting { .. } => interrupt::ctrl_c_timeout(),
        _ => CONTROL_TIMEOUT,
    });
    let deadline = Instant::now() + limit;
    let Some(client) = connect_control(state, limit)? else {
        return Ok(None);
    };
    let no_answer = || match request {
        ControlRequest::Cancel { id, .. } => format!(
            "The service did not confirm the cancel within {} seconds. The job may still be cancelled. Run cede inspect {id} to check.",
            limit.as_secs()
        ),
        _ => format!(
            "The service did not answer within {} seconds. The PC may be too busy. Try again.",
            limit.as_secs()
        ),
    };
    let _ = peer_uid(&client)?;
    let mut packet = vec![VERSION_CONTROL];
    packet.extend_from_slice(&serde_json::to_vec(request)?);
    ensure!(
        packet.len() <= MAX_PACKET,
        "The control request exceeds 64 KiB."
    );
    let send = || net::send(&client, &packet, SendFlags::NOSIGNAL);
    call_before(deadline, &client, Timeout::Send, send)
        .context("Cannot send the control request to the Cede service.")?;
    let mut response = Vec::new();
    let mut chunk = vec![0u8; MAX_PACKET];
    loop {
        let read = || rustix::io::read(&client, &mut chunk[..]);
        let count = match call_before(deadline, &client, Timeout::Recv, read) {
            Ok(count) => count,
            Err(rustix::io::Errno::AGAIN) => anyhow::bail!(Unanswered(no_answer())),
            Err(error) => return Err(error).context("Cede lost contact with the service."),
        };
        if count == 0 {
            break;
        }
        ensure!(
            response.len().saturating_add(count) <= MAX_CONTROL_REPLY,
            "The service control reply exceeded 2 MiB."
        );
        response.extend_from_slice(&chunk[..count]);
    }
    ensure!(
        !response.is_empty(),
        Unanswered("The service disconnected before replying.".to_owned())
    );
    if response.starts_with(b"cede:") {
        let raw = response.strip_suffix(&[1]).unwrap_or(&response);
        let text = String::from_utf8_lossy(raw);
        let detail = text
            .trim()
            .strip_prefix("cede:")
            .unwrap_or(text.trim())
            .trim();
        if detail.starts_with(UNSUPPORTED_VERSION_PREFIX) {
            let message = if detail == UNSUPPORTED_VERSION_PREFIX {
                format!(
                    "{detail} This client uses control version {VERSION_CONTROL}, and the running service does not support it."
                )
            } else {
                detail.to_owned()
            };
            return Err(ProtocolVersionMismatch(message).into());
        }
        // The service refused the connection, so it never saw the request.
        anyhow::bail!("{detail}");
    }
    let reply: ControlReply = serde_json::from_slice(&response)?;
    if let ControlReply::Error(ref message) = reply
        && message.starts_with(UNSUPPORTED_VERSION_PREFIX)
    {
        return Err(ProtocolVersionMismatch(message.clone()).into());
    }
    Ok(Some(reply))
}

/// A crashed service leaves its socket file behind, and connecting is refused.
fn nobody_listens(error: &anyhow::Error) -> bool {
    error.root_cause().downcast_ref() == Some(&rustix::io::Errno::CONNREFUSED)
}

/// Whether a service accepts connections, without waiting for it to answer.
pub fn is_listening(state: &Path) -> bool {
    let (Ok(addr), Ok(probe)) = (SocketAddrUnix::new(state.join(SOCKET)), listener_socket()) else {
        return false;
    };
    let result = net::connect(&probe, &addr);
    matches!(result, Ok(()) | Err(rustix::io::Errno::AGAIN))
}

/// Every job the service holds, including waiting jobs that have no receipt yet.
pub fn live_ids(state: &Path, limit: Duration) -> Result<Vec<Uuid>> {
    match send_control_within(state, &ControlRequest::Status { token: None }, limit) {
        Ok(Some(ControlReply::Status(report))) => {
            Ok(report.workloads.iter().map(|job| job.id).collect())
        }
        Ok(None) => Ok(Vec::new()),
        Err(error) if nobody_listens(&error) => Ok(Vec::new()),
        _ => anyhow::bail!(
            "The Cede service did not list its jobs, so a short ID could name the wrong one. Use the full job ID."
        ),
    }
}

fn already_over(saved: &Receipt) -> Option<String> {
    let what = match saved.outcome {
        Outcome::Uncollected | Outcome::Queued { .. } => return None,
        Outcome::Deferred { .. } | Outcome::Cancelled | Outcome::LaunchFailed => "never started",
        Outcome::Exited { .. } | Outcome::Signaled { .. } => "already finished",
    };
    Some(format!("Job {} {what}. Nothing cancelled.", saved.id))
}

fn cancel_without_service(state: &Path, id: Uuid) -> anyhow::Error {
    let stopped = "The Cede service is not running. Nothing cancelled.";
    match read_receipt_file_if_present(&receipt_path(state, id), id) {
        Ok(Some(saved)) => anyhow::anyhow!(already_over(&saved).unwrap_or_else(|| {
            let next = if saved.service {
                format!("Start cede serve, then run cede cancel {id} again.")
            } else {
                "It was started without --service, so stop it where you started it.".to_owned()
            };
            format!("{stopped} Job {id} may still be running. {next}")
        })),
        Ok(None) => anyhow::anyhow!("{stopped} Cede has no saved receipt for job {id}."),
        Err(error) => anyhow::anyhow!("{stopped} {error:#}"),
    }
}

fn read_owner_token(state: &Path) -> Result<String> {
    let path = state.join(TOKEN_FILE);
    let uid = getuid().as_raw();
    let meta = path
        .symlink_metadata()
        .context("Cede cannot read the service authorization token.")?;
    ensure!(
        meta.is_file() && meta.uid() == uid && meta.mode() & 0o777 == 0o600,
        "The service authorization token must belong to you and have mode 0600."
    );
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

pub fn ping_service(
    state: &Path,
) -> Result<(
    ServiceHealth,
    bool,
    Option<GuardHealth>,
    Option<WorkGroupReport>,
)> {
    let token = read_owner_token(state).ok();
    match send_control_optional(state, &ControlRequest::Ping { token }) {
        Ok(Some(ControlReply::Pong {
            cancel_authorized,
            guard,
            work_group,
        })) => Ok((ServiceHealth::Running, cancel_authorized, guard, work_group)),
        Ok(None) => Ok((ServiceHealth::Stopped, false, None, None)),
        Err(error) if is_protocol_version_mismatch(&error) => Err(error),
        Ok(Some(_)) | Err(_) => Ok((ServiceHealth::Unreachable, false, None, None)),
    }
}

pub enum StatusQuery {
    Live(Box<StatusReport>),
    Stopped,
    Unreachable,
}

pub fn query_status(state: &Path) -> Result<StatusQuery> {
    let token = read_owner_token(state).ok();
    match send_control_optional(state, &ControlRequest::Status { token }) {
        Ok(Some(ControlReply::Status(report))) => Ok(StatusQuery::Live(report)),
        Ok(None) => Ok(StatusQuery::Stopped),
        Err(error) if is_protocol_version_mismatch(&error) => Err(error),
        Ok(Some(_)) | Err(_) => Ok(StatusQuery::Unreachable),
    }
}

pub fn query_inspect(state: &Path, id: Uuid) -> Result<Option<WorkloadView>> {
    let token = read_owner_token(state).ok();
    let Some(reply) = send_control_optional(state, &ControlRequest::Inspect { id, token })? else {
        return Ok(None);
    };
    match reply {
        ControlReply::Inspect(view) => Ok(view.map(|boxed| *boxed)),
        ControlReply::Error(message) => anyhow::bail!("{message}"),
        _ => anyhow::bail!("The service returned an unexpected inspect reply."),
    }
}

pub fn query_inspect_live(state: &Path, id: Uuid) -> Result<Option<InspectReply>> {
    let token = read_owner_token(state).ok();
    let Some(reply) = send_control_optional(state, &ControlRequest::InspectLive { id, token })?
    else {
        return Ok(None);
    };
    match reply {
        ControlReply::InspectLive(reply) => Ok(reply.map(|boxed| *boxed)),
        ControlReply::Error(message) => anyhow::bail!("{message}"),
        _ => anyhow::bail!("The service returned an unexpected inspect reply."),
    }
}

/// What a service says about one job.
pub enum JobAnswer {
    Holds,
    NotHeld,
    NoService,
    /// Too busy, stopping or just gone. It may still hold the job.
    Unclear,
}

/// Ask about a job, for no longer than `limit`, which must not be zero.
pub fn ask_about_job(state: &Path, id: Uuid, limit: Duration) -> Result<JobAnswer> {
    let token = read_owner_token(state).ok();
    match send_control_within(state, &ControlRequest::InspectLive { id, token }, limit) {
        Ok(None) => Ok(JobAnswer::NoService),
        Ok(Some(ControlReply::InspectLive(Some(_)))) => Ok(JobAnswer::Holds),
        Ok(Some(ControlReply::InspectLive(None))) => Ok(JobAnswer::NotHeld),
        Ok(Some(ControlReply::Error(message))) if is_busy_or_stopping(&message) => {
            Ok(JobAnswer::Unclear)
        }
        Ok(Some(ControlReply::Error(message))) => anyhow::bail!("{message}"),
        Ok(Some(_)) => anyhow::bail!("The service returned an unexpected inspect reply."),
        Err(error) if nobody_listens(&error) => Ok(JobAnswer::NoService),
        Err(error) if may_answer_later(&error) => Ok(JobAnswer::Unclear),
        Err(error) => Err(error),
    }
}

const CANNOT_ACCEPT: &str = "The service cannot accept another request.";
const CANNOT_HANDLE: &str = "The service cannot start a request handler.";

fn is_busy_or_stopping(message: &str) -> bool {
    [CANNOT_ACCEPT, CANNOT_HANDLE, super::runtime::STOPPING]
        .iter()
        .any(|start| message.starts_with(start))
}

/// Whether a busy or dying service explains this. Anything else, such as a refused
/// permission, would only repeat.
fn may_answer_later(error: &anyhow::Error) -> bool {
    use rustix::io::Errno;
    error.is::<Unanswered>()
        || matches!(
            error.root_cause().downcast_ref(),
            Some(&(Errno::AGAIN | Errno::CONNRESET | Errno::PIPE))
        )
        || is_busy_or_stopping(&error.to_string())
}

/// Whether a service process has this state directory, even one that is starting or
/// stopping. This only looks at its lock, so it cannot get in the way of a start.
pub fn is_running(state: &Path) -> Result<bool> {
    let file = match File::open(state.join(OWNER_LOCK)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("Cannot check for a running Cede service."),
    };
    let holder = fcntl_getlk(&file, &Flock::from(FlockType::WriteLock))
        .context("Cannot check for a running Cede service.")?;
    Ok(holder.is_some())
}

pub fn request_cancel(
    state: &Path,
    id: Uuid,
    expected_pid: Option<u32>,
    expected_start_ticks: Option<u64>,
) -> Result<CancelReport> {
    let token = match read_owner_token(state) {
        Ok(token) => token,
        Err(_) if !is_listening(state) => return Err(cancel_without_service(state, id)),
        Err(error) => return Err(error),
    };
    let request = ControlRequest::Cancel {
        token,
        id,
        expected_pid,
        expected_start_ticks,
    };
    let reply = match send_control_optional(state, &request) {
        Ok(Some(reply)) => reply,
        Err(error) if !nobody_listens(&error) => return Err(error),
        _ => return Err(cancel_without_service(state, id)),
    };
    match reply {
        ControlReply::Cancel(report) => Ok(report),
        ControlReply::Error(message) => anyhow::bail!("{message}"),
        _ => anyhow::bail!("The service returned an unexpected cancel reply."),
    }
}

struct ServiceState {
    dir: PathBuf,
    token: String,
    runtime: Runtime,
    active_runs: AtomicUsize,
    max_run_handlers: usize,
}

struct RunSlotGuard<'a>(&'a AtomicUsize);

impl<'a> RunSlotGuard<'a> {
    fn try_acquire(counter: &'a AtomicUsize, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(counter)),
                Err(next) => current = next,
            }
        }
    }
}

impl Drop for RunSlotGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn append_unresolved_within_budget(
    report: &mut StatusReport,
    unresolved: Vec<Receipt>,
    live_ids: &HashSet<Uuid>,
    max_unresolved: usize,
    reply_budget: usize,
    mut recheck: impl FnMut(&Receipt) -> (bool, Option<String>),
    mut scope_empty: impl FnMut(&Receipt) -> bool,
) {
    // Keep the serialized reply strictly below reply_budget so any number of
    // old unresolved receipts never makes a live service look unreachable.
    // Active service workloads already in report.workloads are always kept.
    let budget = reply_budget.saturating_sub(128);
    let mut used_bytes = serde_json::to_vec(&ControlReply::Status(Box::new(report.clone())))
        .map_or(budget, |encoded| encoded.len());
    let mut added_sizes: Vec<usize> = Vec::new();
    let mut omitted = 0usize;
    let mut full = used_bytes >= budget;
    for saved in unresolved {
        if live_ids.contains(&saved.id) {
            continue;
        }
        if added_sizes.len() >= max_unresolved || full {
            omitted += 1;
            continue;
        }
        let (still_unresolved, scan_err) = recheck(&saved);
        if let Some(message) = scan_err {
            report.receipt_scan_ok = false;
            if report.receipt_scan_error.is_none() {
                let err_len =
                    serde_json::to_vec(&message).map_or(message.len() + 2, |v| v.len()) + 24;
                used_bytes = used_bytes.saturating_add(err_len);
                report.receipt_scan_error = Some(message);
                while used_bytes > budget && !added_sizes.is_empty() {
                    if let Some(removed_len) = added_sizes.pop() {
                        used_bytes = used_bytes.saturating_sub(removed_len);
                        report.workloads.pop();
                        omitted += 1;
                    }
                }
                if used_bytes >= budget {
                    full = true;
                }
            }
        }
        if !still_unresolved {
            continue;
        }
        if full {
            omitted += 1;
            continue;
        }
        let confirmed_not_running = saved.service && scope_empty(&saved);
        let mut view = WorkloadView::from_receipt(saved);
        view.facts.confirmed_not_running = confirmed_not_running;
        let view_len = serde_json::to_vec(&view).map_or(budget, |encoded| encoded.len() + 1);
        if used_bytes.saturating_add(view_len) > budget {
            full = true;
            omitted += 1;
            continue;
        }
        used_bytes = used_bytes.saturating_add(view_len);
        added_sizes.push(view_len);
        report.workloads.push(view);
    }
    report.omitted_unresolved_receipts += omitted;
}

struct LiveStatus {
    snap: RuntimeStatus,
    cgroup: String,
    work_group: Option<WorkGroupReport>,
    enforced_limits: Vec<GroupLimit>,
    binding_limit: Option<BindingLimit>,
}

fn build_live_status(
    state: &Path,
    ctx: &ControlContext<'_>,
    cancel_authorized: bool,
    observe_live: impl FnOnce() -> Result<LiveStatus>,
) -> ControlReply {
    // Scan before taking the snapshot so a job that starts after it cannot look lost.
    // Retain room for live jobs, which can account for the whole regular receipt store.
    let scan = scan_status_receipts(state, MAX_STATUS_UNRESOLVED + MAX_RECEIPTS, 0, |_| false);
    let LiveStatus {
        snap,
        cgroup,
        work_group,
        enforced_limits,
        binding_limit,
    } = match observe_live() {
        Ok(v) => v,
        Err(error) => return ControlReply::Error(format!("{error:#}")),
    };
    let (total_reserved, mut workloads, holds, host_checks, guard) = (
        snap.total_reserved,
        snap.workloads,
        snap.holds,
        snap.host_checks,
        snap.guard,
    );
    let (running_jobs, max_running) = (snap.running_jobs, snap.max_running);
    if !cancel_authorized {
        for w in &mut workloads {
            w.permissions.retain(|p| *p != ActionPermission::Cancel);
        }
    }
    let live_ids: HashSet<Uuid> = workloads.iter().map(|w| w.id).collect();
    let mut permissions = vec![
        ActionPermission::Doctor,
        ActionPermission::Status,
        ActionPermission::Inspect,
        ActionPermission::Explain,
    ];
    if cancel_authorized {
        permissions.push(ActionPermission::Cancel);
    }
    let mut report = StatusReport {
        host: ctx.host.to_owned(),
        actor: Some(ctx.uid),
        observed_at_unix_ms: ctx.now_ms,
        stale: false,
        service_state: ServiceHealth::Running,
        service_cgroup: Some(cgroup),
        work_group,
        guard,
        enforced_limits,
        binding_limit,
        total_reserved_bytes: Some(total_reserved.bytes),
        running_jobs: Some(running_jobs),
        max_running: Some(max_running),
        holds,
        host_checks,
        receipt_scan_ok: scan.ok,
        receipt_scan_error: scan.error,
        permissions,
        workloads,
        omitted_unresolved_receipts: scan
            .omitted_unresolved
            .iter()
            .filter(|id| !live_ids.contains(id))
            .count(),
        host_memory: None,
        recent: None,
    };
    append_unresolved_within_budget(
        &mut report,
        scan.unresolved,
        &live_ids,
        MAX_STATUS_UNRESOLVED,
        MAX_CONTROL_REPLY,
        |saved| {
            // A saved workload can finish between the scan and the live snapshot.
            // Treat read or validation failures conservatively.
            match read_receipt_file_if_present(&receipt_path(state, saved.id), saved.id) {
                Ok(Some(mut receipt)) => {
                    settle_if_ended(state, &mut receipt);
                    (matches!(receipt.outcome, Outcome::Uncollected), None)
                }
                Ok(None) => (false, None),
                Err(error) => {
                    let detail =
                        if error.is::<UnsupportedSchema>() || error.is::<NonRegularReceipt>() {
                            format!("{error:#}")
                        } else {
                            format!("Receipt {} could not be validated. {error:#}", saved.id)
                        };
                    (true, Some(truncate_scan_error(&detail)))
                }
            }
        },
        |saved| is_scope_empty_for(saved.id, &saved.host, saved.uid, saved.boundary.as_ref()),
    );
    ControlReply::Status(Box::new(report))
}

struct ControlContext<'a> {
    host: &'a str,
    uid: u32,
    now_ms: u64,
}

fn handle_control_inspect(
    service: &ServiceState,
    ctx: &ControlContext<'_>,
    id: Uuid,
    cancel_authorized: bool,
    live_reply: bool,
) -> ControlReply {
    match service
        .runtime
        .find_active(id, ctx.host, ctx.uid, ctx.now_ms)
    {
        Ok(mut reply) => {
            if let Some(ref mut found) = reply
                && !cancel_authorized
            {
                found
                    .view
                    .permissions
                    .retain(|p| *p != ActionPermission::Cancel);
            }
            if live_reply {
                ControlReply::InspectLive(reply.map(Box::new))
            } else {
                ControlReply::Inspect(reply.map(|found| Box::new(found.view)))
            }
        }
        Err(error) => ControlReply::Error(format!("{error:#}")),
    }
}

fn observe_live_status(
    service: &ServiceState,
    host: &str,
    uid: u32,
    now_ms: u64,
) -> Result<LiveStatus> {
    let snap = service.runtime.snapshot(host, uid, now_ms)?;
    let cgroup = current_cgroup_path()?;
    let (work_group, enforced_limits) = service
        .runtime
        .work_group
        .as_ref()
        .context("The service has no work group.")?
        .report();
    let binding_limit = observe_live_service_binding(
        &enforced_limits,
        snap.total_reserved,
        snap.running_jobs,
        service.runtime.vm_cache(),
    );
    Ok(LiveStatus {
        snap,
        cgroup,
        work_group: Some(work_group),
        enforced_limits,
        binding_limit,
    })
}

fn handle_control(payload: &[u8], service: &ServiceState) -> ControlReply {
    let request: ControlRequest = match serde_json::from_slice(payload) {
        Ok(req) => req,
        Err(error) => return ControlReply::Error(format!("Invalid control request. {error}")),
    };
    let uid = getuid().as_raw();
    let host = match hostname() {
        Ok(host) => host,
        Err(error) => return ControlReply::Error(format!("Cannot read the host name. {error}")),
    };
    let now_ms = match now_unix_ms() {
        Ok(ms) => ms,
        Err(error) => return ControlReply::Error(format!("Cannot read the system clock. {error}")),
    };
    let ctx = ControlContext {
        host: &host,
        uid,
        now_ms,
    };
    let token_matches = |candidate: Option<&str>| {
        candidate.is_some_and(|t| constant_time_eq(t.as_bytes(), service.token.as_bytes()))
    };
    match request {
        ControlRequest::Ping { token } => ControlReply::Pong {
            cancel_authorized: token_matches(token.as_deref()),
            guard: service.runtime.guard_health(),
            work_group: service
                .runtime
                .work_group
                .as_ref()
                .map(|group| group.report().0),
        },
        ControlRequest::Status { token } => {
            build_live_status(&service.dir, &ctx, token_matches(token.as_deref()), || {
                observe_live_status(service, &host, uid, now_ms)
            })
        }
        ControlRequest::Inspect { id, token } => {
            handle_control_inspect(service, &ctx, id, token_matches(token.as_deref()), false)
        }
        ControlRequest::InspectLive { id, token } => {
            handle_control_inspect(service, &ctx, id, token_matches(token.as_deref()), true)
        }
        ControlRequest::Cancel {
            token,
            id,
            expected_pid,
            expected_start_ticks,
        } => {
            if !constant_time_eq(token.as_bytes(), service.token.as_bytes()) {
                return ControlReply::Error(
                    "The cancel request is not authorised. Nothing cancelled.".to_owned(),
                );
            }
            let when = CancelIf::Identity {
                pid: expected_pid,
                start_ticks: expected_start_ticks,
            };
            match service.runtime.cancel(id, when, &host, uid, now_ms) {
                Ok(Some(report)) => ControlReply::Cancel(report),
                Ok(None) => {
                    let path = receipt_path(&service.dir, id);
                    match read_receipt_file_if_present(&path, id) {
                        Ok(Some(saved)) if let Some(message) = already_over(&saved) => {
                            ControlReply::Error(message)
                        }
                        Err(error)
                            if error.is::<UnsupportedSchema>()
                                || error.is::<NonRegularReceipt>() =>
                        {
                            ControlReply::Error(format!("{error} Nothing cancelled."))
                        }
                        _ => ControlReply::Error(format!(
                            "Job {id} is not active in this service. Nothing cancelled."
                        )),
                    }
                }
                Err(error) => ControlReply::Error(format!("{error:#}")),
            }
        }
        ControlRequest::CancelWaiting { token, id } if token_matches(Some(&token)) => {
            let waiting = CancelIf::Waiting;
            match service.runtime.cancel(id, waiting, &host, uid, now_ms) {
                Ok(Some(report)) => ControlReply::Cancel(report),
                Ok(None) => handle_control_inspect(service, &ctx, id, true, false),
                Err(error) => ControlReply::Error(format!("{error:#}")),
            }
        }
        ControlRequest::CancelWaiting { .. } => {
            ControlReply::Error("The cancel request is not authorised.".to_owned())
        }
    }
}

#[allow(clippy::too_many_lines)]
fn handle_run(
    connection: &OwnedFd,
    service: &ServiceState,
    peer_pid: i32,
    packet: Vec<u8>,
    len: usize,
    control: &mut RecvAncillaryBuffer<'_>,
) -> Result<Option<u8>> {
    let _run_slot = RunSlotGuard::try_acquire(&service.active_runs, service.max_run_handlers)
        .context("The service cannot accept another run request. Nothing started.")?;
    let payload = &packet[1..len];
    let (&flags, rest) = payload
        .split_first()
        .context("The service request is missing run flags.")?;
    ensure!(
        flags
            & !(RUN_FLAG_STOP_ON_DISCONNECT
                | RUN_FLAG_KEEP_OUTPUT
                | RUN_FLAG_KEY
                | RUN_FLAG_VM
                | RUN_FLAG_LABEL)
            == 0,
        "The service request contains unsupported flags. Nothing started."
    );
    let stop_on_disconnect = flags & RUN_FLAG_STOP_ON_DISCONNECT != 0;
    let (size, rest) = rest
        .split_at_checked(8)
        .context("The service request is missing a memory estimate.")?;
    let bytes = NonZeroU64::new(u64::from_be_bytes(size.try_into()?))
        .context("The service request is missing a memory estimate.")?;
    let (limit, rest) = rest
        .split_at_checked(8)
        .context("The service request is missing a memory limit field.")?;
    let limit_bytes = NonZeroU64::new(u64::from_be_bytes(limit.try_into()?));
    let (wait, rest) = rest
        .split_at_checked(8)
        .context("The service request is missing a wait deadline field.")?;
    let wait_ms = u64::from_be_bytes(wait.try_into()?);
    ensure!(
        wait_ms <= MAX_WAIT_MS,
        "The service wait duration exceeds 24h. Nothing started."
    );
    let (start_ticks, fields) = rest
        .split_at_checked(8)
        .context("The service request is missing the caller start time.")?;
    let start_ticks = u64::from_be_bytes(start_ticks.try_into()?);
    let mut fields = fields.split(|&b| b == 0).map(OsStr::from_bytes);
    let dir = Path::new(
        fields
            .next()
            .context("The service request is missing a working directory.")?,
    );
    ensure!(dir.is_absolute(), "The working directory must be absolute.");
    let stated_cgroup = fields
        .next()
        .and_then(OsStr::to_str)
        .context("The service request is missing the caller cgroup.")?;
    let caller = Caller::verify(peer_pid, stated_cgroup, start_ticks)?;
    let dir_pin = Arc::new(PinnedDir::open(dir)?);
    let mut name = |flag, missing| {
        (flags & flag != 0)
            .then(|| fields.next().and_then(OsStr::to_str).context(missing))
            .transpose()
    };
    let key_name = name(RUN_FLAG_KEY, "The service request is missing a key.")?;
    let label = name(RUN_FLAG_LABEL, "The service request is missing a label.")?
        .map(job_key::parse_label)
        .transpose()?;
    let mut command: Vec<_> = fields.map(OsStr::to_os_string).collect();
    ensure!(
        !command.is_empty(),
        "The service request is missing a command."
    );
    let mut messages = control.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = messages.next() else {
        anyhow::bail!("The service request is missing command streams.");
    };
    let (Some(input), Some(output), Some(error), Some(env)) =
        (fds.next(), fds.next(), fds.next(), fds.next())
    else {
        anyhow::bail!(
            "The service request must include three command streams and the caller environment. Nothing started."
        );
    };
    let key = match key_name {
        None => None,
        Some(name) => {
            let key = JobKey::new(name, dir, &command)?;
            match service.runtime.claim_key(key, &caller)? {
                KeyClaim::Free(claimed) => Some(claimed),
                KeyClaim::HeldBy(id) => {
                    let mut message = vec![REPLY_HELD_BY];
                    message.extend_from_slice(id.as_bytes());
                    reply(connection, &message);
                    return Ok(None);
                }
            }
        }
    };
    let spec = LaunchSpec {
        dir: Some(dir.to_path_buf()),
        dir_pin: Some(dir_pin),
        program: command.remove(0),
        args: command,
        env: Some(CallerEnv::from_fd(env)?),
        exit_file: None,
        keep_output: (flags & RUN_FLAG_KEEP_OUTPUT != 0).then_some(caller.identity),
        stdio: Some((input, output, error)),
        limit_bytes,
        wait_ms,
        stop_on_disconnect,
        vm: flags & RUN_FLAG_VM != 0,
        label,
    };
    drop(packet);
    let client_conn = stop_on_disconnect.then_some(connection);
    service.runtime.run_job(
        bytes,
        spec,
        key,
        &caller,
        client_conn,
        |notice| match notice {
            RunNotice::Queued(info) => {
                let message = format!("cede: receipt {}\n{}", info.id, info.format_queued_line());
                reply(connection, message.as_bytes());
                if info.waits_for_host_memory()
                    && let Some(line) = super::host_memory::holders_line()
                {
                    reply(connection, format!("cede: {line}").as_bytes());
                }
            }
            RunNotice::Receipt {
                receipt,
                already_announced_id,
            } => {
                use std::fmt::Write;
                let mut message = String::new();
                if !already_announced_id {
                    let _ = write!(message, "cede: receipt {}", receipt.id);
                }
                if matches!(
                    receipt.outcome,
                    Outcome::Deferred { .. } | Outcome::Cancelled
                ) {
                    if !message.is_empty() {
                        message.push('\n');
                    }
                    let _ = write!(message, "{receipt}");
                    if receipt.lacked_host_memory()
                        && let Some(line) = super::host_memory::holders_line()
                    {
                        let _ = write!(message, "\ncede: {line}");
                    }
                } else if !already_announced_id
                    && let Some(msg) = receipt
                        .memory
                        .vms
                        .as_deref()
                        .and_then(crate::receipt::VmMemory::uncounted_sentence)
                {
                    if !message.is_empty() {
                        message.push('\n');
                    }
                    let _ = write!(message, "cede: {msg}");
                }
                if !message.is_empty() {
                    reply(connection, message.as_bytes());
                }
            }
            RunNotice::Diagnostic(message) => {
                reply(connection, message.as_bytes());
            }
        },
    )
}

fn handle(connection: &OwnedFd, service: &ServiceState) {
    let peer_pid = match peer_uid(connection) {
        Ok(pid) => pid,
        Err(error) => {
            reject(connection, format!("cede: {error:#}").as_bytes());
            return;
        }
    };
    if let Err(error) = set_socket_timeout(connection, Timeout::Recv, Some(Duration::from_secs(3)))
    {
        reject(connection, format!("cede: {error:#}").as_bytes());
        return;
    }
    let mut packet = vec![0; MAX_PACKET];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(RUN_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = match net::recvmsg(
        connection,
        &mut [IoSliceMut::new(&mut packet)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(msg) => msg,
        Err(error) => {
            reject(connection, format!("cede: {error:#}").as_bytes());
            return;
        }
    };
    if msg
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        reject(connection, b"cede: The service request was truncated.");
        return;
    }
    match &packet[..msg.bytes] {
        [VERSION_RUN, ..] => {
            match handle_run(
                connection,
                service,
                peer_pid,
                packet,
                msg.bytes,
                &mut control,
            ) {
                Ok(Some(code)) => reply(connection, &[code]),
                Ok(None) => {}
                Err(error) => {
                    let message =
                        crate::receipt::sanitize_terminal_text(&format!("cede: {error:#}"));
                    reject(connection, message.as_bytes());
                }
            }
        }
        [VERSION_CONTROL, payload @ ..] => {
            send_control_reply(connection, &mut control, payload, service);
        }
        [version, payload @ ..] => {
            let message = format!(
                "{UNSUPPORTED_VERSION_PREFIX} The client sent version {version}, and this service supports run version {VERSION_RUN} and control version {VERSION_CONTROL}."
            );
            if payload.first() == Some(&b'{') && control.drain().next().is_none() {
                write_control_reply(connection, &ControlReply::Error(message));
            } else {
                reject(connection, format!("cede: {message}").as_bytes());
            }
        }
        [] => reject(
            connection,
            b"cede: The service request is missing a protocol version.",
        ),
    }
}

fn write_control_reply(connection: &OwnedFd, response: &ControlReply) {
    if let Ok(encoded) = serde_json::to_vec(response) {
        let _ = set_socket_timeout(connection, Timeout::Send, Some(Duration::from_secs(5)));
        for chunk in encoded.chunks(MAX_PACKET) {
            if net::send(connection, chunk, SendFlags::NOSIGNAL).is_err() {
                break;
            }
        }
    }
}

fn send_control_reply(
    connection: &OwnedFd,
    control: &mut RecvAncillaryBuffer<'_>,
    payload: &[u8],
    service: &ServiceState,
) {
    let response = if control.drain().next().is_some() {
        ControlReply::Error("Control requests cannot include file descriptors.".to_owned())
    } else {
        handle_control(payload, service)
    };
    write_control_reply(connection, &response);
}

fn reply(connection: &OwnedFd, data: &[u8]) {
    // Sending notices never blocks exit collection or teardown if the client has gone.
    let _ = net::send(connection, data, SendFlags::NOSIGNAL | SendFlags::DONTWAIT);
}

fn reject(connection: &OwnedFd, message: &[u8]) {
    // Drain any unread request packets before closing so the kernel does not
    // signal ECONNRESET and hide the refusal message from the client.
    let _ = net::shutdown(connection, Shutdown::Read);
    let mut discard = [0u8; 1];
    while matches!(
        net::recv(
            connection,
            &mut discard,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC
        ),
        Ok((_, n)) if n > 0
    ) {}
    reply(connection, message);
    reply(connection, &[1]);
}

fn write_owner_token(state: &Path) -> Result<String> {
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut tmp = tempfile::NamedTempFile::new_in(state)?;
    tmp.write_all(token.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(state.join(TOKEN_FILE))?;
    Ok(token)
}

const RECOVERY_HINT: &str = "Check whether an earlier command is still running, then move this file out of the state directory before restarting the service.";

struct RecoveryPlan {
    directory: File,
    populated: Vec<(Receipt, PathBuf, String)>,
    settled: Vec<Receipt>,
    stale_cancels: Vec<Uuid>,
}

fn scan_recovery_in_root(
    state: &Path,
    cgroup_root: &Path,
    host: &str,
    uid: u32,
    service_cgroup: &str,
) -> Result<RecoveryPlan> {
    let directory = File::open(state)?;
    directory.lock()?;
    let mut non_canonical: Vec<PathBuf> = fs::read_dir(state)?
        .filter_map(|entry| match entry {
            Ok(entry) if is_non_canonical_uuid_filename(&entry.file_name()) => {
                Some(Ok(entry.path()))
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<io::Result<Vec<_>>>()?;
    non_canonical.sort_unstable();
    if let Some(path) = non_canonical.first() {
        anyhow::bail!(
            "Receipt file {} does not use a canonical lowercase hyphenated UUID filename. {RECOVERY_HINT}",
            path.display()
        );
    }
    let listing = receipt_files(state)?;
    if let Some(bad) = listing.errors.first() {
        if bad.error.is::<NonRegularReceipt>() {
            anyhow::bail!("{} {RECOVERY_HINT}", bad.error);
        }
        anyhow::bail!(
            "Receipt file {} could not be read. {:#} {RECOVERY_HINT}",
            bad.path.display(),
            bad.error
        );
    }
    let (mut populated, mut settled, mut stale_cancels) = (Vec::new(), Vec::new(), Vec::new());
    for (_, path, id) in listing.files {
        let refusal = |reason: &str| {
            anyhow::anyhow!("Receipt file {} {reason} {RECOVERY_HINT}", path.display())
        };
        let mut saved = match read_receipt_file_if_present(&path, id) {
            Ok(Some(saved)) => saved,
            Ok(None) => return Err(refusal("disappeared during recovery.")),
            Err(error) if error.is::<UnsupportedSchema>() || error.is::<NonRegularReceipt>() => {
                anyhow::bail!("{error} {RECOVERY_HINT}");
            }
            Err(error) => return Err(refusal(&format!("could not be read. {error:#}"))),
        };
        if !matches!(saved.outcome, Outcome::Uncollected) {
            stale_cancels.push(saved.id);
            continue;
        }
        let scope = saved
            .boundary
            .as_ref()
            .map_or("", |boundary| boundary.cgroup.as_str());
        if saved.host != host || saved.uid != uid {
            return Err(refusal("belongs to another host or user."));
        }
        if !scope::is_job_scope_cgroup(scope, uid, id) {
            return Err(refusal(
                "does not name its Cede job scope and may belong to a direct run.",
            ));
        }
        if is_same_or_descendant(service_cgroup, scope) {
            return Err(refusal("names a scope containing this service."));
        }
        match scope_populated_in_root(cgroup_root, scope) {
            Ok(true) => {
                let scope = scope.to_owned();
                populated.push((saved, path, scope));
            }
            Ok(false) => {
                // The job ended while no service was there to collect its exit.
                // Capture any surviving empty-scope OOM counters if the scope
                // directory still exists, and keep any `.cancel` marker if the
                // receipt stays uncollected.
                let empty_cgroup = match probe_scope_in_root(cgroup_root, scope) {
                    Ok(ScopeProbe::Empty(cgroup)) => cgroup,
                    Ok(ScopeProbe::Populated(_)) | Err(_) => None,
                };
                if settle_from_recorded_exit(state, &mut saved, empty_cgroup.as_deref()) {
                    settled.push(saved);
                }
            }
            Err(error) => {
                return Err(refusal(&format!(
                    "cannot be verified for {scope}. {error:#}"
                )));
            }
        }
    }
    Ok(RecoveryPlan {
        directory,
        populated,
        settled,
        stale_cancels,
    })
}

fn complete_recovery_in_root(
    state: &Path,
    cgroup_root: &Path,
    plan: RecoveryPlan,
) -> Result<Vec<AdoptedJob>> {
    let RecoveryPlan {
        directory,
        populated,
        mut settled,
        stale_cancels,
    } = plan;
    let mut adopted = Vec::with_capacity(populated.len());
    for (mut saved, path, scope) in populated {
        match probe_scope_in_root(cgroup_root, &scope) {
            Ok(ScopeProbe::Populated(cgroup)) => adopted.push(AdoptedJob {
                receipt: saved,
                cgroup: Arc::from(cgroup),
            }),
            Ok(ScopeProbe::Empty(cgroup)) => {
                if settle_from_recorded_exit(state, &mut saved, cgroup.as_deref()) {
                    settled.push(saved);
                }
            }
            Err(error) => {
                anyhow::bail!(
                    "Receipt file {} cannot be verified for {scope}. {error:#} {RECOVERY_HINT}",
                    path.display()
                );
            }
        }
    }
    // Only now, because a bad receipt or FD budget refusal must stop startup
    // before any file changes.
    for receipt in settled {
        if let Err(error) = save_locked(&directory, state, &receipt) {
            crate::stderr::write_line(format_args!(
                "cede: Could not save the result of job {}: {error:#}",
                receipt.id
            ));
        }
    }
    for id in stale_cancels {
        let _ = super::job_exit::remove_owner_cancel_if_regular(state, id);
    }
    Ok(adopted)
}

#[cfg(test)]
fn check_recovery_in_root(
    state: &Path,
    cgroup_root: &Path,
    host: &str,
    uid: u32,
    service_cgroup: &str,
) -> Result<Vec<AdoptedJob>> {
    let plan = scan_recovery_in_root(state, cgroup_root, host, uid, service_cgroup)?;
    complete_recovery_in_root(state, cgroup_root, plan)
}

enum ServeError {
    Permanent(anyhow::Error),
    Transient(anyhow::Error),
}

fn classify_io_error(error: anyhow::Error) -> ServeError {
    if let Some(io_err) = error.root_cause().downcast_ref::<io::Error>()
        && !matches!(
            io_err.kind(),
            io::ErrorKind::PermissionDenied
                | io::ErrorKind::AlreadyExists
                | io::ErrorKind::NotADirectory
                | io::ErrorKind::IsADirectory
                | io::ErrorKind::ReadOnlyFilesystem
                | io::ErrorKind::InvalidInput
        )
    {
        return ServeError::Transient(error);
    }
    ServeError::Permanent(error)
}

fn notify_socket_to(raw: &OsStr, state: &str) {
    let bytes = raw.as_bytes();
    let addr = match bytes.split_first() {
        Some((b'/', rest)) if !rest.is_empty() => SocketAddrUnix::new(bytes),
        Some((b'@', rest)) if !rest.is_empty() => SocketAddrUnix::new_abstract_name(rest),
        _ => return,
    };
    let (Ok(addr), Ok(sock)) = (
        addr,
        net::socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        ),
    ) else {
        return;
    };
    let _ = set_socket_timeout(&sock, Timeout::Send, Some(Duration::from_millis(500)));
    if let Err(error) = net::sendto(&sock, state.as_bytes(), SendFlags::NOSIGNAL, &addr) {
        crate::stderr::write_line(format_args!(
            "cede: Cannot notify systemd with {state}: {error}"
        ));
    }
}

fn notify_systemd(state: &str) {
    if let Some(raw) = std::env::var_os("NOTIFY_SOCKET") {
        notify_socket_to(&raw, state);
    }
}

struct SigTermGuard {
    flag: Arc<AtomicBool>,
    read_fd: OwnedFd,
    ids: [signal_hook::SigId; 2],
}

impl SigTermGuard {
    fn install() -> Result<Self> {
        let flag = Arc::new(AtomicBool::new(false));
        let (read_fd, write_fd) = net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        let flag_id = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&flag))?;
        let pipe_id =
            signal_hook::low_level::pipe::register(signal_hook::consts::SIGTERM, write_fd)
                .inspect_err(|_| {
                    signal_hook::low_level::unregister(flag_id);
                })?;
        Ok(Self {
            flag,
            read_fd,
            ids: [pipe_id, flag_id],
        })
    }

    fn triggered(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

impl Drop for SigTermGuard {
    fn drop(&mut self) {
        for id in self.ids {
            signal_hook::low_level::unregister(id);
        }
    }
}

/// Every failure here counts as brief, because a lack of memory or file handles
/// can look like a bad receipt. systemd limits how often it tries again.
fn scan_recovery(
    state: &Path,
    service_cgroup: &str,
) -> std::result::Result<RecoveryPlan, ServeError> {
    let host = hostname().map_err(ServeError::Transient)?;
    let uid = getuid().as_raw();
    scan_recovery_in_root(
        state,
        Path::new("/sys/fs/cgroup"),
        &host,
        uid,
        service_cgroup,
    )
    .map_err(ServeError::Transient)
}

fn complete_recovery(
    state: &Path,
    plan: RecoveryPlan,
    slot: File,
) -> std::result::Result<(Vec<AdoptedJob>, Option<File>), ServeError> {
    let adopted = complete_recovery_in_root(state, Path::new("/sys/fs/cgroup"), plan)
        .map_err(ServeError::Transient)?;
    if adopted.is_empty() {
        return Ok((adopted, None));
    }
    slot.try_lock_shared()
        .context("Cannot hold the shared slot lock for adopted workloads.")
        .map_err(ServeError::Transient)?;
    Ok((adopted, Some(slot)))
}

fn claim_locks(state: &Path) -> std::result::Result<(File, File), ServeError> {
    let owner = File::options()
        .create(true)
        .append(true)
        .open(state.join(OWNER_LOCK))
        .context("Cannot open lock file owner.lock in the state directory. Check its permissions and remove any non-file entry there.")
        .map_err(classify_io_error)?;
    match owner.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(ServeError::Permanent(anyhow::anyhow!(
                "Cannot claim this state directory. Check for another service."
            )));
        }
        Err(TryLockError::Error(error)) => {
            return Err(ServeError::Transient(anyhow::Error::from(error).context(
                "Cannot claim this state directory. Check for another service.",
            )));
        }
    }
    // Others can look for this second kind of lock without taking it. It lasts until
    // this process ends, or closes any handle of this file.
    fcntl_lock(&owner, FlockOperation::NonBlockingLockExclusive)
        .map_err(io::Error::from)
        .context("Cannot lock owner.lock in the state directory. Another process may hold it.")
        .map_err(classify_io_error)?;
    let slot = File::options()
        .create(true)
        .append(true)
        .open(state.join("foreground.lock"))
        .context("Cannot open lock file foreground.lock in the state directory. Check its permissions and remove any non-file entry there.")
        .map_err(classify_io_error)?;
    slot.try_lock()
        .context("Another Cede command is active in this state directory.")
        .map_err(ServeError::Transient)?;
    Ok((owner, slot))
}

fn bind_service_socket(
    path: &Path,
    max_handlers: usize,
) -> std::result::Result<OwnedFd, ServeError> {
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.file_type().is_socket() {
            return Err(ServeError::Permanent(anyhow::anyhow!(
                "The service path is not a socket."
            )));
        }
        fs::remove_file(path).map_err(|e| ServeError::Transient(e.into()))?;
    }
    let addr = SocketAddrUnix::new(path).map_err(|e| {
        ServeError::Permanent(
            anyhow::Error::from(e).context("The service socket path is not valid."),
        )
    })?;
    let listener = listener_socket().map_err(ServeError::Transient)?;
    net::bind(&listener, &addr).map_err(|e| ServeError::Transient(e.into()))?;
    let backlog = i32::try_from(max_handlers).map_err(|e| ServeError::Transient(e.into()))?;
    net::listen(&listener, backlog).map_err(|e| ServeError::Transient(e.into()))?;
    Ok(listener)
}

fn stop_service(
    listener: OwnedFd,
    sock_path: &Path,
    service: &Arc<ServiceState>,
) -> std::result::Result<u8, ServeError> {
    notify_systemd("STOPPING=1");
    let _ = fs::remove_file(sock_path);
    loop {
        match net::accept_with(&listener, SocketFlags::CLOEXEC) {
            Ok(conn) => reject(&conn, b"cede: The service is stopping and did not take this request, so it changed nothing."),
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => break,
        }
    }
    drop(listener);
    service.runtime.request_stop();
    while !service.runtime.is_exiting() {
        let mut fds = [PollFd::new(service.runtime.shutdown_fd(), PollFlags::IN)];
        if matches!(poll(&mut fds, None), Err(error) if error != rustix::io::Errno::INTR) {
            thread::sleep(Duration::from_millis(10));
        }
    }
    wait_for_handlers(service, Duration::from_secs(5));
    service.runtime.wait_guard_stopped(Duration::from_secs(2));
    if let Some(error) = service.runtime.fatal_error() {
        return Err(ServeError::Transient(anyhow::anyhow!("{error}")));
    }
    Ok(0)
}

pub fn serve(state: &Path, max_running: usize, max_memory: Option<NonZeroU64>) -> Result<u8> {
    match serve_inner(state, max_running, max_memory) {
        Ok(code) => Ok(code),
        Err(ServeError::Permanent(error)) => {
            crate::stderr::write_line(format_args!("cede: {error:#}"));
            Ok(EXIT_CONFIG)
        }
        Err(ServeError::Transient(error)) => Err(error),
    }
}

fn serve_inner(
    state: &Path,
    max_running: usize,
    max_memory: Option<NonZeroU64>,
) -> std::result::Result<u8, ServeError> {
    let extra_inherited_fds = count_open_fds().unwrap_or(3).saturating_sub(3);
    // Raise soft RLIMIT_NOFILE and reject impossible limits before touching state.
    let _ = configure_nofile_limits(max_running, 0, extra_inherited_fds, false)?;
    let term = SigTermGuard::install().map_err(ServeError::Transient)?;
    let state_dev = prepare(state).map_err(classify_io_error)?;
    let (_owner, slot) = claim_locks(state)?;
    let service_cgroup = current_cgroup_path().map_err(ServeError::Transient)?;
    let recovery_plan = scan_recovery(state, &service_cgroup)?;
    let limits = configure_nofile_limits(
        max_running,
        recovery_plan.populated.len(),
        extra_inherited_fds,
        true,
    )?;
    let (adopted, initial_slot) = complete_recovery(state, recovery_plan, slot)?;
    let adopted_count = adopted.len();
    if term.triggered() {
        notify_systemd("STOPPING=1");
        return Ok(0);
    }
    let work_group = WorkGroup::create(&service_cgroup, getuid().as_raw(), max_memory)
        .map_err(ServeError::Transient)?;
    let token = write_owner_token(state).map_err(ServeError::Transient)?;
    let sock_path = state.join(SOCKET);
    let listener = bind_service_socket(&sock_path, limits.max_handlers())?;
    let idle_fd = open_idle_fd();
    let runtime = Runtime::start(
        state,
        state_dev,
        Some(Arc::new(work_group)),
        adopted,
        initial_slot,
        limits.scheduler_config(),
    )
    .map_err(ServeError::Transient)?;
    let service = Arc::new(ServiceState {
        dir: state.to_owned(),
        token,
        runtime,
        active_runs: AtomicUsize::new(0),
        max_run_handlers: limits.max_run_handlers(),
    });
    if let Err(error) = verify_ready_fd_headroom(limits, adopted_count) {
        let _ = stop_service(listener, &sock_path, &service);
        return Err(error);
    }
    if term.triggered() {
        return stop_service(listener, &sock_path, &service);
    }
    notify_systemd("READY=1");
    crate::stderr::write_line(format_args!("cede: service ready"));
    accept_loop(
        listener,
        &sock_path,
        &term,
        &service,
        limits.max_handlers(),
        idle_fd,
    )
}

fn accept_loop(
    listener: OwnedFd,
    sock_path: &Path,
    term: &SigTermGuard,
    service: &Arc<ServiceState>,
    max_handlers: usize,
    mut idle_fd: Option<OwnedFd>,
) -> std::result::Result<u8, ServeError> {
    loop {
        if term.triggered() {
            return stop_service(listener, sock_path, service);
        }
        if let Some(error) = service.runtime.fatal_error() {
            notify_systemd("STOPPING=1");
            drop(listener);
            wait_for_handlers(service, Duration::from_secs(2));
            return Err(ServeError::Transient(anyhow::anyhow!("{error}")));
        }
        let mut poll_fds = [
            PollFd::new(&listener, PollFlags::IN),
            PollFd::new(service.runtime.shutdown_fd(), PollFlags::IN),
            PollFd::new(&term.read_fd, PollFlags::IN),
        ];
        match poll(&mut poll_fds, None) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => {
                crate::stderr::write_line(format_args!(
                    "cede: Cannot poll the service socket: {error}"
                ));
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        }
        if term.triggered() || service.runtime.fatal_error().is_some() {
            continue;
        }
        if !poll_fds[0].revents().intersects(PollFlags::IN) {
            continue;
        }
        let connection = match net::accept_with(&listener, SocketFlags::CLOEXEC) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
            Err(rustix::io::Errno::MFILE) => {
                // Free the reserved descriptor long enough to reject the queued
                // peer cleanly instead of spinning in EMFILE while it hangs.
                if let Some(spare) = idle_fd.take() {
                    drop(spare);
                    if let Ok(conn) = net::accept_with(&listener, SocketFlags::CLOEXEC) {
                        reject(
                            &conn,
                            format!("cede: {CANNOT_ACCEPT} Nothing started.").as_bytes(),
                        );
                    }
                    idle_fd = open_idle_fd();
                } else {
                    crate::stderr::write_line(format_args!(
                        "cede: Cannot accept a request: Too many open files"
                    ));
                    thread::sleep(Duration::from_secs(1));
                }
                continue;
            }
            Err(error) => {
                // Admission failures must not take down the exit collector.
                crate::stderr::write_line(format_args!("cede: Cannot accept a request: {error}"));
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        // Bound concurrent active commands, control requests and admission checks.
        if Arc::strong_count(service) > max_handlers {
            reject(
                &connection,
                format!("cede: {CANNOT_ACCEPT} Nothing started.").as_bytes(),
            );
            continue;
        }
        let connection = Arc::new(connection);
        let handler_connection = Arc::clone(&connection);
        let service = Arc::clone(service);
        if let Err(error) = thread::Builder::new().spawn(move || {
            handle(&handler_connection, &service);
            drop(service);
            drop(handler_connection);
        }) {
            crate::stderr::write_line(format_args!(
                "cede: Cannot start a request handler: {error}"
            ));
            reject(
                &connection,
                format!("cede: {CANNOT_HANDLE} Nothing started.").as_bytes(),
            );
        }
    }
}

fn wait_for_handlers(service: &Arc<ServiceState>, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while (Arc::strong_count(service) > 1 || service.runtime.active_settles() > 0)
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofile_budget_covers_advertised_limits_and_scales_cleanly_when_capped() {
        let default_needed = ServiceLimits::full(cede::scheduler::DEFAULT_MAX_RUNNING).fd_budget();
        assert!(
            default_needed > 1024,
            "default 16 running + 32 nested + 64 waiting exceeds Linux's 1024 soft limit: {default_needed}"
        );
        let max_needed = ServiceLimits::full(64).fd_budget();
        assert!(max_needed > default_needed);

        // Unlimited or sufficient nofile grants full requested limits without capping.
        assert_eq!(
            limits_for_nofile(16, None, 0, 0).unwrap(),
            ServiceLimits::full(16)
        );
        assert_eq!(
            limits_for_nofile(16, Some(default_needed), 0, 0).unwrap(),
            ServiceLimits::full(16)
        );
        assert_eq!(
            limits_for_nofile(64, Some(max_needed), 0, 0).unwrap(),
            ServiceLimits::full(64)
        );

        // Impossibly low limits are rejected with the minimum viable descriptor count.
        let min_err = limits_for_nofile(16, Some(64), 0, 0).unwrap_err();
        assert!(limits_for_nofile(16, Some(min_err - 1), 0, 0).is_err());
        let at_min = limits_for_nofile(16, Some(min_err), 0, 0).unwrap();
        assert_eq!(at_min.max_running, 1);
        assert_eq!(at_min.extra_run_handlers, 1);
        assert!(at_min.capped_by_nofile);
        assert!(at_min.fd_budget() <= min_err);

        // Surviving adopted jobs and extra inherited descriptors are budgeted
        // explicitly: 16 surviving jobs cannot fit in 192 descriptors.
        let adopt16_err = limits_for_nofile(16, Some(192), 16, 0).unwrap_err();
        assert_eq!(adopt16_err, min_err + (16 * FDS_PER_ADOPTED_JOB) as u64);
        assert!(limits_for_nofile(16, Some(adopt16_err - 1), 16, 0).is_err());
        let at_adopt16 = limits_for_nofile(16, Some(adopt16_err), 16, 0).unwrap();
        assert_eq!(at_adopt16.max_running, 1);
        assert!(at_adopt16.capped_by_nofile);
        assert!(at_adopt16.fd_budget_with(16, 0) <= adopt16_err);

        let inherited_err = limits_for_nofile(16, Some(220), 0, 50).unwrap_err();
        assert_eq!(inherited_err, min_err + 50);
        let at_inherited = limits_for_nofile(16, Some(inherited_err), 0, 50).unwrap();
        assert!(at_inherited.fd_budget_with(0, 50) <= inherited_err);

        // Every capped limit across all valid --max-running values and adoption
        // counts stays within nofile.
        for requested in [1, 4, 16, 32, 64] {
            for (adopted, inherited) in [(0, 0), (5, 0), (16, 12)] {
                let min_here =
                    limits_for_nofile(requested, Some(0), adopted, inherited).unwrap_err();
                let full_here = ServiceLimits::full(requested).fd_budget_with(adopted, inherited);
                for limit in (min_here..=full_here).step_by(53) {
                    let eff =
                        limits_for_nofile(requested, Some(limit), adopted, inherited).unwrap();
                    assert!(
                        eff.fd_budget_with(adopted, inherited) <= limit,
                        "requested={requested} adopted={adopted} inherited={inherited} limit={limit} budget={}",
                        eff.fd_budget_with(adopted, inherited)
                    );
                    assert!(eff.max_running >= 1 && eff.max_running <= requested);
                    assert!(eff.max_nested_extra <= MAX_NESTED_EXTRA);
                    assert!(eff.max_waiting <= MAX_WAITING);
                    assert!(
                        eff.extra_run_handlers >= 1 && eff.extra_run_handlers <= EXTRA_RUN_HANDLERS
                    );
                    assert_eq!(eff.capped_by_nofile, limit < full_here);
                }
            }
        }
    }

    #[test]
    fn notify_socket_sends_pathname_and_abstract_datagrams() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let abs = format!("cede-notify-unit-{}", Uuid::new_v4().simple());
        for (addr, target, payload) in [
            (
                SocketAddrUnix::new(&path).unwrap(),
                path.as_os_str().to_os_string(),
                "READY=1",
            ),
            (
                SocketAddrUnix::new_abstract_name(abs.as_bytes()).unwrap(),
                OsString::from(format!("@{abs}")),
                "STOPPING=1",
            ),
        ] {
            let sock = net::socket_with(
                AddressFamily::UNIX,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            net::bind(&sock, &addr).unwrap();
            set_socket_timeout(&sock, Timeout::Recv, Some(Duration::from_secs(1))).unwrap();
            notify_socket_to(&target, payload);
            let mut buf = [0u8; 32];
            let n = rustix::io::read(&sock, &mut buf).unwrap();
            assert_eq!(&buf[..n], payload.as_bytes());
        }
    }

    // A real second user needs privileges the test suite must not have.
    #[test]
    fn refuses_a_peer_from_another_user() {
        let own = getuid();
        assert!(ensure_same_user(own).is_ok());
        assert!(ensure_same_user(Uid::from_raw(own.as_raw() ^ 1)).is_err());
    }

    fn write_uncollected_receipt(
        state_dir: &Path,
        id: Uuid,
        host: &str,
        uid: u32,
        cgroup_path: &str,
    ) -> PathBuf {
        let file = state_dir.join(format!("{id}.json"));
        let receipt = serde_json::json!({
            "schema": 3,
            "id": id,
            "host": host,
            "uid": uid,
            "sampled_at_unix_ms": 1,
            "recorded_at_unix_ms": 2,
            "requested_bytes": 1,
            "memory": {
                "available_bytes": 10,
                "reserve_bytes": 1,
                "ceiling_bytes": 4,
                "cgroup_free_bytes": 3,
                "headroom_bytes": 3,
                "limits": [{"path": "/user.slice", "max_bytes": 4, "current_bytes": 1}]
            },
            "boundary": {
                "kind": "inherited_cgroup",
                "cgroup": cgroup_path,
                "covers": [
                    "command",
                    "ordinary_children",
                    "same_cgroup_processes",
                    "shared_ancestor_cgroups"
                ],
                "leaves_outside": ["other_cgroups"]
            },
            "outcome": {"kind": "uncollected"}
        });
        fs::write(&file, receipt.to_string()).unwrap();
        file
    }

    #[test]
    fn recovery_rules() {
        let state_dir = tempfile::tempdir().unwrap();
        let cgroup_root = tempfile::tempdir().unwrap();
        let slice_dir = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let service_cgroup = format!("{slice_dir}/svc.scope");
        let populated_id = Uuid::new_v4();
        let empty_id = Uuid::new_v4();
        let gone_id = Uuid::new_v4();
        let populated_scope = format!("{slice_dir}/cede-{populated_id}.scope");
        let empty_scope = format!("{slice_dir}/cede-{empty_id}.scope");
        let gone_scope = format!("{slice_dir}/cede-{gone_id}.scope");
        let run_check = |check_service_cgroup| {
            check_recovery_in_root(
                state_dir.path(),
                cgroup_root.path(),
                "test-host",
                1000,
                check_service_cgroup,
            )
        };

        let populated_file = write_uncollected_receipt(
            state_dir.path(),
            populated_id,
            "test-host",
            1000,
            &populated_scope,
        );
        // Refuse startup when cgroup v2 is not mounted.
        assert!(run_check(&service_cgroup).is_err());

        fs::write(cgroup_root.path().join("cgroup.controllers"), "memory\n").unwrap();
        let empty_file =
            write_uncollected_receipt(state_dir.path(), empty_id, "test-host", 1000, &empty_scope);
        let gone_file =
            write_uncollected_receipt(state_dir.path(), gone_id, "test-host", 1000, &gone_scope);
        for (scope, populated) in [(&populated_scope, "1"), (&empty_scope, "0")] {
            let dir = cgroup_root.path().join(scope.trim_start_matches('/'));
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("cgroup.events"),
                format!("populated {populated}\n"),
            )
            .unwrap();
            fs::write(dir.join("cgroup.kill"), "").unwrap();
            fs::write(dir.join("cgroup.procs"), "").unwrap();
        }
        let adopted = run_check(&service_cgroup).unwrap();
        assert_eq!(adopted.len(), 1);
        assert_eq!(adopted[0].receipt.id, populated_id);

        // Refuse startup when a scope directory exists but cgroup.events cannot be read.
        let populated_dir = cgroup_root
            .path()
            .join(populated_scope.trim_start_matches('/'));
        fs::remove_file(populated_dir.join("cgroup.events")).unwrap();
        assert!(run_check(&service_cgroup).is_err());

        for file in [populated_file, empty_file, gone_file] {
            fs::remove_file(file).unwrap();
        }

        let assert_refused = |id, host, uid, cgroup_path: &str, check_service_cgroup| {
            let file = write_uncollected_receipt(state_dir.path(), id, host, uid, cgroup_path);
            let error = run_check(check_service_cgroup).err().unwrap().to_string();
            assert!(error.contains(&file.display().to_string()), "{error}");
            fs::remove_file(file).unwrap();
        };
        assert_refused(empty_id, "other-host", 1000, &empty_scope, &service_cgroup);
        assert_refused(empty_id, "test-host", 1001, &empty_scope, &service_cgroup);
        assert_refused(
            empty_id,
            "test-host",
            1000,
            &format!("{slice_dir}/direct.scope"),
            &service_cgroup,
        );
        assert_refused(
            populated_id,
            "test-host",
            1000,
            &populated_scope,
            &populated_scope,
        );

        // Non-canonical UUID filenames and non-regular canonical <uuid>.json
        // entries both refuse startup recovery without opening or changing them.
        let upper_id = Uuid::new_v4();
        let upper_scope = format!("{slice_dir}/cede-{upper_id}.scope");
        let upper_file =
            write_uncollected_receipt(state_dir.path(), upper_id, "other-host", 1000, &upper_scope);
        let upper_renamed = state_dir.path().join(format!(
            "{}.json",
            upper_id.hyphenated().to_string().to_uppercase()
        ));
        fs::rename(&upper_file, &upper_renamed).unwrap();
        let upper_err = run_check(&service_cgroup).err().unwrap().to_string();
        assert!(
            upper_err.contains(&upper_renamed.display().to_string()),
            "{upper_err}"
        );
        fs::remove_file(&upper_renamed).unwrap();

        let dir_entry = state_dir.path().join(format!("{}.json", Uuid::new_v4()));
        fs::create_dir(&dir_entry).unwrap();
        let dir_err = run_check(&service_cgroup).err().unwrap().to_string();
        assert!(
            dir_err.contains("Expected a regular receipt file")
                && dir_err.contains(&dir_entry.display().to_string()),
            "{dir_err}"
        );
        fs::remove_dir(&dir_entry).unwrap();
    }

    #[test]
    fn recovery_sweeps_stale_cancel_markers_for_finalized_receipts() {
        let state_dir = tempfile::tempdir().unwrap();
        let cgroup_root = tempfile::tempdir().unwrap();
        fs::write(cgroup_root.path().join("cgroup.controllers"), "memory\n").unwrap();
        let slice_dir = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let service_cgroup = format!("{slice_dir}/svc.scope");

        let done_id = Uuid::new_v4();
        let done_scope = format!("{slice_dir}/cede-{done_id}.scope");
        let done_file =
            write_uncollected_receipt(state_dir.path(), done_id, "test-host", 1000, &done_scope);
        let mut done_receipt = read_receipt_file_if_present(&done_file, done_id)
            .unwrap()
            .unwrap();
        done_receipt.outcome = Outcome::Exited { code: 0 };
        fs::write(&done_file, serde_json::to_vec(&done_receipt).unwrap()).unwrap();
        super::super::job_exit::write_owner_cancel(state_dir.path(), done_id).unwrap();
        assert!(super::super::job_exit::has_owner_cancel(state_dir.path(), done_id).unwrap());

        let adopted = check_recovery_in_root(
            state_dir.path(),
            cgroup_root.path(),
            "test-host",
            1000,
            &service_cgroup,
        )
        .unwrap();
        assert!(adopted.is_empty());
        assert!(!super::super::job_exit::cancel_path(state_dir.path(), done_id).exists());
    }

    #[test]
    fn recovery_preserves_cancel_marker_across_transient_exit_read_failure() {
        use std::os::unix::fs::PermissionsExt;

        let state_dir = tempfile::tempdir().unwrap();
        let cgroup_root = tempfile::tempdir().unwrap();
        fs::write(cgroup_root.path().join("cgroup.controllers"), "memory\n").unwrap();
        let slice_dir = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let service_cgroup = format!("{slice_dir}/svc.scope");

        let id = Uuid::new_v4();
        let scope = format!("{slice_dir}/cede-{id}.scope");
        let file = write_uncollected_receipt(state_dir.path(), id, "test-host", 1000, &scope);
        let mut saved = read_receipt_file_if_present(&file, id).unwrap().unwrap();
        saved.service = true;
        fs::write(&file, serde_json::to_vec(&saved).unwrap()).unwrap();
        super::super::job_exit::write_owner_cancel(state_dir.path(), id).unwrap();

        // Missing `.exit` leaves receipt uncollected and keeps `.cancel`.
        assert!(
            check_recovery_in_root(
                state_dir.path(),
                cgroup_root.path(),
                "test-host",
                1000,
                &service_cgroup,
            )
            .unwrap()
            .is_empty()
        );
        assert!(super::super::job_exit::has_owner_cancel(state_dir.path(), id).unwrap());

        // Transient unreadable `.exit` leaves receipt uncollected and keeps `.cancel`.
        let exit_file = super::super::job_exit::exit_path(state_dir.path(), id);
        fs::write(&exit_file, r#"{"kind":"exited","code":0}"#).unwrap();
        if getuid().as_raw() != 0 {
            fs::set_permissions(&exit_file, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(
                check_recovery_in_root(
                    state_dir.path(),
                    cgroup_root.path(),
                    "test-host",
                    1000,
                    &service_cgroup,
                )
                .unwrap()
                .is_empty()
            );
            assert!(super::super::job_exit::has_owner_cancel(state_dir.path(), id).unwrap());
            fs::set_permissions(&exit_file, fs::Permissions::from_mode(0o600)).unwrap();
        } else {
            fs::write(&exit_file, "{partial").unwrap();
            assert!(
                check_recovery_in_root(
                    state_dir.path(),
                    cgroup_root.path(),
                    "test-host",
                    1000,
                    &service_cgroup,
                )
                .unwrap()
                .is_empty()
            );
            assert!(super::super::job_exit::has_owner_cancel(state_dir.path(), id).unwrap());
            fs::write(&exit_file, r#"{"kind":"exited","code":0}"#).unwrap();
        }

        // Next recovery reads `.exit`, recovers `owner_cancel`, and removes `.exit` + `.cancel`.
        assert!(
            check_recovery_in_root(
                state_dir.path(),
                cgroup_root.path(),
                "test-host",
                1000,
                &service_cgroup,
            )
            .unwrap()
            .is_empty()
        );
        let settled = read_receipt_file_if_present(&file, id).unwrap().unwrap();
        assert_eq!(settled.outcome, Outcome::Exited { code: 0 });
        assert_eq!(
            settled.termination,
            Some(crate::receipt::Termination::new(
                crate::receipt::TerminationCause::OwnerCancel
            ))
        );
        assert!(!super::super::job_exit::cancel_path(state_dir.path(), id).exists());
        assert!(!exit_file.exists());
    }

    fn seed_recovery_oom_job(
        state_dir: &Path,
        cgroup_root: &Path,
        slice_dir: &str,
        populated: &str,
        events: &str,
        max_val: &str,
        exit_json: &str,
    ) -> (Uuid, String, PathBuf, PathBuf, PathBuf) {
        let id = Uuid::new_v4();
        let scope = format!("{slice_dir}/cede-{id}.scope");
        let file = write_uncollected_receipt(state_dir, id, "test-host", 1000, &scope);
        let mut saved = read_receipt_file_if_present(&file, id).unwrap().unwrap();
        saved.service = true;
        fs::write(&file, serde_json::to_vec(&saved).unwrap()).unwrap();
        let exit_file = super::super::job_exit::exit_path(state_dir, id);
        fs::write(&exit_file, exit_json).unwrap();
        let leaf = cgroup_root.join(scope.trim_start_matches('/'));
        fs::create_dir_all(&leaf).unwrap();
        for (name, value) in [
            ("cgroup.events", format!("populated {populated}\n")),
            ("cgroup.kill", String::new()),
            ("cgroup.procs", String::new()),
            ("memory.events", events.to_owned()),
            ("memory.events.local", events.to_owned()),
            ("memory.max", max_val.to_owned()),
        ] {
            fs::write(leaf.join(name), value).unwrap();
        }
        (id, scope, file, exit_file, leaf)
    }

    fn init_recovery_cgroup_slice(cg_root: &Path, slice_dir: &str) -> PathBuf {
        fs::write(cg_root.join("cgroup.controllers"), "memory\n").unwrap();
        let slice_path = cg_root.join(slice_dir.trim_start_matches('/'));
        fs::create_dir_all(&slice_path).unwrap();
        for anc in [
            "user.slice",
            "user.slice/user-1000.slice",
            "user.slice/user-1000.slice/user@1000.service",
            "user.slice/user-1000.slice/user@1000.service/app.slice",
        ] {
            fs::write(
                cg_root.join(anc).join("memory.events.local"),
                "oom 0\noom_kill 0\n",
            )
            .unwrap();
        }
        fs::write(slice_path.join("memory.max"), "67108864\n").unwrap();
        slice_path
    }

    #[test]
    fn recovery_preserves_captured_oom_when_scope_empties_between_scan_and_completion() {
        use crate::receipt::{Termination, TerminationCause};

        let (state_dir, cgroup_root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (state, cg_root) = (state_dir.path(), cgroup_root.path());
        let slice_dir = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let service_cgroup = format!("{slice_dir}/svc.scope");
        let slice_path = init_recovery_cgroup_slice(cg_root, slice_dir);
        let scan_empty_complete = |leaf: &Path| {
            let plan =
                scan_recovery_in_root(state, cg_root, "test-host", 1000, &service_cgroup).unwrap();
            assert_eq!((plan.populated.len(), plan.settled.len()), (1, 0));
            fs::write(leaf.join("cgroup.events"), "populated 0\n").unwrap();
            assert!(
                complete_recovery_in_root(state, cg_root, plan)
                    .unwrap()
                    .is_empty()
            );
        };
        let load = |file: &Path, id| read_receipt_file_if_present(file, id).unwrap().unwrap();
        let sig9 = r#"{"kind":"signaled","signal":9}"#;

        // 1. Populated at scan, empties before completion with own-limit OOM.
        let (own_id, own_scope, own_file, own_exit, own_leaf) = seed_recovery_oom_job(
            state,
            cg_root,
            slice_dir,
            "1",
            "oom 1\noom_kill 1\n",
            "33554432\n",
            sig9,
        );
        scan_empty_complete(&own_leaf);
        let settled_own = load(&own_file, own_id);
        assert_eq!(settled_own.outcome, Outcome::Signaled { signal: 9 });
        assert_eq!(
            settled_own.termination,
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(own_scope),
                Some(33_554_432),
            ))
        );
        assert!(!own_exit.exists());

        // 2. Shared-ancestor OOM with outcome-only `.exit` retains ambiguous `memory`.
        fs::write(
            slice_path.join("memory.events.local"),
            "oom 1\noom_kill 1\n",
        )
        .unwrap();
        let (shared_id, _, shared_file, _, shared_leaf) = seed_recovery_oom_job(
            state,
            cg_root,
            slice_dir,
            "1",
            "oom 0\noom_kill 1\n",
            "33554432\n",
            sig9,
        );
        scan_empty_complete(&shared_leaf);
        assert_eq!(
            load(&shared_file, shared_id).termination,
            Some(Termination::new(TerminationCause::Memory))
        );

        // 3. Validated parent `.exit` `shared_limit` wins over weaker adoption observation.
        let parent_exit = serde_json::json!({
            "kind": "signaled",
            "signal": 9,
            "termination": {"cause": "shared_limit", "limit_cgroup": slice_dir, "limit_bytes": 67_108_864}
        })
        .to_string();
        let (parent_id, _, parent_file, _, parent_leaf) = seed_recovery_oom_job(
            state,
            cg_root,
            slice_dir,
            "1",
            "oom 0\noom_kill 1\n",
            "max\n",
            &parent_exit,
        );
        scan_empty_complete(&parent_leaf);
        assert_eq!(
            load(&parent_file, parent_id).termination,
            Some(Termination::limit(
                TerminationCause::SharedLimit,
                Some(slice_dir.to_owned()),
                Some(67_108_864),
            ))
        );
    }

    #[test]
    fn recovery_preserves_captured_oom_for_scope_already_empty_at_scan() {
        use crate::receipt::{Termination, TerminationCause};

        let (state_dir, cgroup_root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (state, cg_root) = (state_dir.path(), cgroup_root.path());
        let slice_dir = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let service_cgroup = format!("{slice_dir}/svc.scope");
        let _ = init_recovery_cgroup_slice(cg_root, slice_dir);
        let (pre_id, pre_scope, pre_file, _, _) = seed_recovery_oom_job(
            state,
            cg_root,
            slice_dir,
            "0",
            "oom 1\noom_kill 1\n",
            "33554432\n",
            r#"{"kind":"signaled","signal":9}"#,
        );
        assert!(
            check_recovery_in_root(state, cg_root, "test-host", 1000, &service_cgroup)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            read_receipt_file_if_present(&pre_file, pre_id)
                .unwrap()
                .unwrap()
                .termination,
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(pre_scope),
                Some(33_554_432),
            ))
        );
    }

    #[test]
    fn recovery_defers_settlement_across_transient_cancel_inspection_failure() {
        use std::os::unix::fs::PermissionsExt;

        let state_dir = tempfile::tempdir().unwrap();
        let cgroup_root = tempfile::tempdir().unwrap();
        fs::write(cgroup_root.path().join("cgroup.controllers"), "memory\n").unwrap();
        let slice_dir = "/user.slice/user-1000.slice/user@1000.service/app.slice";
        let service_cgroup = format!("{slice_dir}/svc.scope");

        let id = Uuid::new_v4();
        let scope = format!("{slice_dir}/cede-{id}.scope");
        let file = write_uncollected_receipt(state_dir.path(), id, "test-host", 1000, &scope);
        let mut saved = read_receipt_file_if_present(&file, id).unwrap().unwrap();
        saved.service = true;
        fs::write(&file, serde_json::to_vec(&saved).unwrap()).unwrap();
        let exit_file = super::super::job_exit::exit_path(state_dir.path(), id);
        fs::write(&exit_file, r#"{"kind":"signaled","signal":15}"#).unwrap();

        // A non-regular `.cancel` entry fails inspection and defers settlement
        // without removing `.exit` or `.cancel`.
        let target = state_dir.path().join("target.txt");
        fs::write(&target, "keep").unwrap();
        let cancel_file = super::super::job_exit::cancel_path(state_dir.path(), id);
        std::os::unix::fs::symlink(&target, &cancel_file).unwrap();
        assert!(
            check_recovery_in_root(
                state_dir.path(),
                cgroup_root.path(),
                "test-host",
                1000,
                &service_cgroup,
            )
            .unwrap()
            .is_empty()
        );
        let still_uncollected = read_receipt_file_if_present(&file, id).unwrap().unwrap();
        assert!(matches!(still_uncollected.outcome, Outcome::Uncollected));
        assert!(exit_file.exists());
        assert!(cancel_file.symlink_metadata().is_ok());

        // Once `.cancel` is a regular user-owned marker again, recovery settles
        // with `owner_cancel` and removes both `.exit` and `.cancel`.
        fs::remove_file(&cancel_file).unwrap();
        super::super::job_exit::write_owner_cancel(state_dir.path(), id).unwrap();
        if getuid().as_raw() != 0 {
            // Even with mode 000 on the regular marker, symlink_metadata recognizes
            // ownership and type so cancellation evidence is never lost.
            fs::set_permissions(&cancel_file, fs::Permissions::from_mode(0o000)).unwrap();
        }
        assert!(
            check_recovery_in_root(
                state_dir.path(),
                cgroup_root.path(),
                "test-host",
                1000,
                &service_cgroup,
            )
            .unwrap()
            .is_empty()
        );
        let settled = read_receipt_file_if_present(&file, id).unwrap().unwrap();
        assert_eq!(settled.outcome, Outcome::Signaled { signal: 15 });
        assert_eq!(
            settled.termination,
            Some(crate::receipt::Termination::new(
                crate::receipt::TerminationCause::OwnerCancel
            ))
        );
        assert!(!exit_file.exists());
        assert!(!cancel_file.exists());
    }

    #[test]
    fn live_status_reconciles_receipts_with_a_later_snapshot() {
        let state_dir = tempfile::tempdir().unwrap();
        let state = state_dir.path();
        let ctx = ControlContext {
            host: "test-host",
            uid: 1000,
            now_ms: 100,
        };
        let limit = MAX_STATUS_UNRESOLVED;
        let total = limit + MAX_RECEIPTS + 4;
        let (late_id, finished_id, live_id) =
            (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let oldest_live_id = Uuid::from_u128((total + 1) as u128);
        let write_receipt = |id| {
            write_uncollected_receipt(state, id, ctx.host, ctx.uid, "/user.slice/cede-job.scope")
        };
        for number in 2..=total + 1 {
            write_receipt(Uuid::from_u128(number as u128));
        }

        let ControlReply::Status(report) = build_live_status(state, &ctx, false, || {
            let workloads = [live_id, oldest_live_id]
                .into_iter()
                .map(|id| {
                    let saved = read_receipt_file_if_present(&receipt_path(state, id), id)
                        .unwrap()
                        .unwrap();
                    let mut view = WorkloadView::from_receipt(saved);
                    view.state = crate::view::WorkloadState::Running;
                    view
                })
                .collect();
            let snap = RuntimeStatus {
                total_reserved: crate::receipt::Reserved::default(),
                running_jobs: 2,
                max_running: 16,
                workloads,
                holds: Vec::new(),
                host_checks: None,
                guard: None,
            };
            // Change the store after taking the snapshot, before returning it to status.
            write_receipt(late_id);
            let path = receipt_path(state, finished_id);
            let mut saved = read_receipt_file_if_present(&path, finished_id)
                .unwrap()
                .unwrap();
            saved.outcome = Outcome::Exited { code: 0 };
            fs::write(path, serde_json::to_vec(&saved).unwrap()).unwrap();
            Ok(LiveStatus {
                snap,
                cgroup: "/user.slice".to_owned(),
                work_group: None,
                enforced_limits: Vec::new(),
                binding_limit: None,
            })
        }) else {
            panic!("expected a status reply");
        };

        assert!(
            report.workloads.iter().all(|w| w.id != late_id),
            "reported a job that started after the snapshot"
        );
        assert!(report.workloads.iter().all(|w| w.id != finished_id));
        assert_eq!(report.workloads.len(), limit + 2);
        assert_eq!(report.omitted_unresolved_receipts, total - 3 - limit);
    }

    #[test]
    fn live_status_shortens_unresolved_receipts_within_byte_budget() {
        let state_dir = tempfile::tempdir().unwrap();
        let live_id = Uuid::new_v4();
        let finished_id = Uuid::new_v4();
        let mut unresolved = Vec::new();
        for i in 0..25 {
            let id = if i == 0 {
                live_id
            } else if i == 1 {
                finished_id
            } else {
                Uuid::new_v4()
            };
            let path = write_uncollected_receipt(
                state_dir.path(),
                id,
                "test-host",
                1000,
                "/user.slice/cede-job.scope",
            );
            let mut receipt = read_receipt_file_if_present(&path, id).unwrap().unwrap();
            receipt.service = true;
            unresolved.push(receipt);
        }
        let live_view = WorkloadView::from_receipt(unresolved[0].clone());
        let mut report = StatusReport {
            host: "test-host".to_owned(),
            actor: Some(1000),
            observed_at_unix_ms: 100,
            stale: false,
            service_state: ServiceHealth::Running,
            service_cgroup: Some("/user.slice/svc.scope".to_owned()),
            work_group: None,
            guard: None,
            enforced_limits: Vec::new(),
            binding_limit: None,
            total_reserved_bytes: Some(4 * 1024 * 1024),
            running_jobs: Some(1),
            max_running: Some(16),
            holds: Vec::new(),
            host_checks: None,
            receipt_scan_ok: true,
            receipt_scan_error: None,
            permissions: vec![ActionPermission::Status],
            workloads: vec![live_view],
            omitted_unresolved_receipts: 0,
            host_memory: None,
            recent: None,
        };
        let live_ids = HashSet::from([live_id]);
        let tight_budget = 4096usize;
        let mut rechecked = 0usize;
        append_unresolved_within_budget(
            &mut report,
            unresolved,
            &live_ids,
            MAX_STATUS_UNRESOLVED,
            tight_budget,
            |saved| {
                rechecked += 1;
                if saved.id == finished_id {
                    (false, None)
                } else if rechecked == 3 {
                    (
                        true,
                        Some(format!("Receipt {} could not be validated. bad", saved.id)),
                    )
                } else {
                    (true, None)
                }
            },
            |_| true,
        );
        assert_eq!(report.workloads[0].id, live_id);
        assert!(report.workloads.iter().all(|w| w.id != finished_id));
        assert!(
            report.workloads[1..]
                .iter()
                .all(|w| w.facts.confirmed_not_running)
        );
        assert!(!report.receipt_scan_ok);
        assert!(report.receipt_scan_error.is_some());
        assert!(report.omitted_unresolved_receipts > 0);
        // 25 total minus 1 live minus 1 finished = 23 non-live unresolved receipts.
        assert_eq!(
            (report.workloads.len() - 1) + report.omitted_unresolved_receipts,
            23
        );
        let encoded = serde_json::to_vec(&ControlReply::Status(Box::new(report))).unwrap();
        assert!(
            encoded.len() <= tight_budget,
            "encoded {} > budget {tight_budget}",
            encoded.len()
        );
    }
}

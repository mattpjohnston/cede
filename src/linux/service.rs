//! Each local connection carries one request. A run packet holds the request
//! and all three streams together, so a partial request can never start a command.
use super::{
    LaunchSpec, Outcome, PinnedDir, Receipt, RunNotice, ServiceContext, hostname, memory,
    observe_live_service_binding, prepare, read_cgroup_limits,
    reservations::{InspectReply, Reservations, process_identity_for_raw_pid},
    supervise,
};
use crate::{
    receipt::{now_unix_ms, receipt_files, scan_receipts},
    view::{
        ActionPermission, CancelReport, ServiceHealth, StatusReport, WorkloadState, WorkloadView,
    },
};
use anyhow::{Context, Result, ensure};
use cede::{MAX_WAIT_MS, constant_time_eq};
use rustix::{
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, Shutdown, SocketAddrUnix,
        SocketFlags, SocketType,
        sockopt::{Timeout, set_socket_timeout, socket_peercred},
    },
    process::getuid,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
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
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const SOCKET: &str = "owner.sock";
const TOKEN_FILE: &str = "owner.token";
const MAX_PACKET: usize = 64 * 1024;
const STREAMS: usize = 3;
const VERSION_RUN: u8 = 2;
const VERSION_CONTROL: u8 = 3;
const VERSION_RUN_WAIT: u8 = 4;
const VERSION_CONTROL_WAIT: u8 = 5;
const VERSION_CONTROL_THROTTLE: u8 = 6;
const VERSION_RUN_THROTTLE: u8 = 7;
const UNSUPPORTED_VERSION_MSG: &[u8] = b"cede: The service request version is unsupported.";
const MAX_RUNS: usize = 4;
const MAX_HANDLERS: usize = 8;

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
}

#[derive(Serialize, Deserialize)]
enum ControlReply {
    Pong { cancel_authorized: bool },
    Status(StatusReport),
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

fn peer_uid(connection: &OwnedFd) -> Result<i32> {
    let credentials = socket_peercred(connection)?;
    ensure!(
        credentials.uid == getuid(),
        "The other endpoint belongs to a different user."
    );
    Ok(credentials.pid.as_raw_pid())
}

fn ensure_same_cgroup(pid: i32) -> Result<()> {
    // Do not move a launch request out of any caller boundary, including a
    // sibling scope with a stricter limit than the service's own scope.
    let peer_cgroup = fs::read(format!("/proc/{pid}/cgroup"))
        .context("Cannot verify the peer cgroup. Nothing started.")?;
    let self_cgroup = fs::read("/proc/self/cgroup")
        .context("Cannot verify the local cgroup. Nothing started.")?;
    ensure!(
        peer_cgroup == self_cgroup,
        "The client and service must share a cgroup. Nothing started."
    );
    Ok(())
}

fn read_replies(client: &OwnedFd, pre_send: bool) -> Result<u8> {
    let mut reply = vec![0; MAX_PACKET];
    loop {
        let count = match rustix::io::read(client, &mut reply[..]) {
            Ok(count) => count,
            Err(_) if pre_send => {
                anyhow::bail!(
                    "The service closed the connection before receiving the request. Nothing started."
                );
            }
            Err(error) => {
                return Err(error).context(
                    "Cede lost contact with the service. Check the receipt before retrying.",
                );
            }
        };
        match &reply[..count] {
            [] if pre_send => {
                anyhow::bail!(
                    "The service closed the connection before receiving the request. Nothing started."
                );
            }
            [] => anyhow::bail!("The service disconnected. Check the receipt before retrying."),
            [code] => return Ok(*code),
            message => eprintln!("{}", String::from_utf8_lossy(message)),
        }
    }
}

pub fn submit(
    state: &Path,
    bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    wait_ms: u64,
    args: &[OsString],
) -> Result<u8> {
    let client = socket()?;
    net::connect(&client, &SocketAddrUnix::new(state.join(SOCKET))?)
        .context("Cannot reach the Cede service. Nothing started.")?;
    let peer_pid = peer_uid(&client)?;
    ensure_same_cgroup(peer_pid)?;
    // Unix paths and arguments can contain non-UTF-8 bytes, but never NUL.
    // Always use wire version 7 so an older pre-throttle service refuses the
    // launch instead of admitting work above memory.high.
    let mut packet = vec![VERSION_RUN_THROTTLE];
    packet.extend_from_slice(&bytes.get().to_be_bytes());
    packet.extend_from_slice(&limit_bytes.map_or(0, NonZeroU64::get).to_be_bytes());
    packet.extend_from_slice(&wait_ms.to_be_bytes());
    packet.extend_from_slice(std::env::current_dir()?.as_os_str().as_bytes());
    for arg in args {
        packet.push(0);
        packet.extend_from_slice(arg.as_bytes());
    }
    ensure!(
        packet.len() <= MAX_PACKET,
        "The service request exceeds 64 KiB. Nothing started."
    );
    let null = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("Cannot open /dev/null. Nothing started.")?;
    let (input, output, error) = (io::stdin(), io::stdout(), io::stderr());
    let streams = [input.as_fd(), output.as_fd(), error.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(STREAMS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&streams)),
        "Cannot pass the command streams."
    );
    if let Err(error) = net::sendmsg(
        &client,
        &[IoSlice::new(&packet)],
        &mut control,
        SendFlags::NOSIGNAL,
    ) {
        if matches!(
            error,
            rustix::io::Errno::PIPE | rustix::io::Errno::CONNRESET
        ) {
            // The service rejected or closed the socket before reading the request.
            return read_replies(&client, true);
        }
        return Err(error).context("Cannot send the request to the Cede service. Nothing started.");
    }
    // Release the client's stdin and stdout descriptors once the service owns
    // them so closing child pipes delivers EOF before the client exits.
    if let Err(error) = rustix::stdio::dup2_stdin(&null) {
        eprintln!("cede: Cannot redirect client stdin to /dev/null: {error}");
    }
    if let Err(error) = rustix::stdio::dup2_stdout(&null) {
        eprintln!("cede: Cannot redirect client stdout to /dev/null: {error}");
    }
    drop(null);
    // Diagnostics arrive before the one-byte exit status. Never resubmit if
    // the connection is lost after the request crossed the socket.
    read_replies(&client, false)
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

fn connect_control(state: &Path) -> Result<Option<OwnedFd>> {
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
    // Bound both connect() on a full listener backlog (SO_SNDTIMEO) and
    // subsequent send/recv calls so an unresponsive service cannot hang status.
    set_socket_timeout(&client, Timeout::Send, Some(CONNECT_TIMEOUT))?;
    set_socket_timeout(&client, Timeout::Recv, Some(CONTROL_TIMEOUT))?;
    match net::connect(&client, &addr) {
        Ok(()) => Ok(Some(client)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(error).context("Cannot reach the Cede service."),
    }
}

const MAX_CONTROL_REPLY: usize = 2 * 1024 * 1024;

fn send_control_version(
    state: &Path,
    version: u8,
    request: &ControlRequest,
) -> Result<Option<ControlReply>> {
    let Some(client) = connect_control(state)? else {
        return Ok(None);
    };
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    let _ = peer_uid(&client)?;
    let mut packet = vec![version];
    packet.extend_from_slice(&serde_json::to_vec(request)?);
    ensure!(
        packet.len() <= MAX_PACKET,
        "The control request exceeds 64 KiB."
    );
    net::send(&client, &packet, SendFlags::NOSIGNAL)
        .context("Cannot send the control request to the Cede service.")?;
    let mut response = Vec::new();
    let mut chunk = vec![0u8; MAX_PACKET];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "Cede timed out waiting for the service."
        );
        set_socket_timeout(&client, Timeout::Recv, Some(remaining))?;
        let count = rustix::io::read(&client, &mut chunk[..])
            .context("Cede lost contact with the service.")?;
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
        "The service disconnected before replying."
    );
    if matches!(version, VERSION_CONTROL_WAIT | VERSION_CONTROL_THROTTLE)
        && response.starts_with(UNSUPPORTED_VERSION_MSG)
    {
        return Ok(Some(ControlReply::Error(
            "__unsupported_control_version__".to_owned(),
        )));
    }
    Ok(Some(serde_json::from_slice(&response)?))
}

fn send_control_optional(state: &Path, request: &ControlRequest) -> Result<Option<ControlReply>> {
    if matches!(request, ControlRequest::Ping { .. }) {
        return send_control_version(state, VERSION_CONTROL, request);
    }
    for version in [VERSION_CONTROL_THROTTLE, VERSION_CONTROL_WAIT] {
        match send_control_version(state, version, request)? {
            Some(ControlReply::Error(ref msg)) if msg == "__unsupported_control_version__" => {}
            other => return Ok(other),
        }
    }
    if matches!(request, ControlRequest::InspectLive { .. }) {
        return Ok(None);
    }
    send_control_version(state, VERSION_CONTROL, request)
}

fn send_control(state: &Path, request: &ControlRequest) -> Result<ControlReply> {
    send_control_optional(state, request)?.context("Cannot reach the Cede service.")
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

pub fn ping_service(state: &Path) -> (ServiceHealth, bool) {
    let token = read_owner_token(state).ok();
    match send_control_optional(state, &ControlRequest::Ping { token }) {
        Ok(Some(ControlReply::Pong { cancel_authorized })) => {
            (ServiceHealth::Running, cancel_authorized)
        }
        Ok(None) => (ServiceHealth::Stopped, false),
        Ok(Some(_)) | Err(_) => (ServiceHealth::Unreachable, false),
    }
}

pub enum StatusQuery {
    Live(Box<StatusReport>),
    Stopped,
    Unreachable,
}

pub fn query_status(state: &Path) -> StatusQuery {
    let token = read_owner_token(state).ok();
    match send_control_optional(state, &ControlRequest::Status { token }) {
        Ok(Some(ControlReply::Status(report))) => StatusQuery::Live(Box::new(report)),
        Ok(None) => StatusQuery::Stopped,
        Ok(Some(_)) | Err(_) => StatusQuery::Unreachable,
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

pub fn request_cancel(
    state: &Path,
    id: Uuid,
    expected_pid: Option<u32>,
    expected_start_ticks: Option<u64>,
) -> Result<CancelReport> {
    let token = read_owner_token(state)?;
    let reply = send_control(
        state,
        &ControlRequest::Cancel {
            token,
            id,
            expected_pid,
            expected_start_ticks,
        },
    )?;
    match reply {
        ControlReply::Cancel(report) => Ok(report),
        ControlReply::Error(message) => anyhow::bail!("{message}"),
        _ => anyhow::bail!("The service returned an unexpected cancel reply."),
    }
}

struct ServiceState {
    dir: PathBuf,
    token: String,
    reservations: Reservations,
    active_runs: AtomicUsize,
}

struct RunSlotGuard<'a>(&'a AtomicUsize);

impl<'a> RunSlotGuard<'a> {
    fn try_acquire(counter: &'a AtomicUsize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= MAX_RUNS {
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

fn build_live_status(
    service: &ServiceState,
    host: String,
    uid: u32,
    now_ms: u64,
    cancel_authorized: bool,
    include_queued: bool,
    supports_optional_max: bool,
) -> ControlReply {
    let (cgroup, mut enforced_limits) = match read_cgroup_limits() {
        Ok(v) => v,
        Err(error) => return ControlReply::Error(format!("{error:#}")),
    };
    let scan = scan_receipts(&service.dir);
    let (total_reserved_bytes, mut workloads) =
        match service
            .reservations
            .snapshot(&host, uid, now_ms, include_queued)
        {
            Ok(v) => v,
            Err(error) => return ControlReply::Error(format!("{error:#}")),
        };
    let binding_limit = observe_live_service_binding(&enforced_limits, total_reserved_bytes);
    if !cancel_authorized {
        for w in &mut workloads {
            w.permissions.retain(|p| *p != ActionPermission::Cancel);
        }
    }
    let mut receipt_scan_ok = scan.ok;
    let mut receipt_scan_error = scan.error;
    for saved in scan.unresolved {
        if workloads.iter().any(|w| w.id == saved.id) {
            continue;
        }
        // Re-read the receipt once so a workload that finished between
        // scanning receipts and snapshotting reservations is not reported as
        // unresolved. Treat read or validation failures conservatively.
        let latest = fs::read(service.dir.join(format!("{}.json", saved.id)))
            .map_err(anyhow::Error::from)
            .and_then(|bytes| Ok(serde_json::from_slice::<Receipt>(&bytes)?))
            .and_then(|receipt| {
                receipt.validate(saved.id)?;
                Ok(receipt)
            });
        let still_unresolved = match latest {
            Ok(receipt) => matches!(receipt.outcome, Outcome::Uncollected),
            Err(error) => {
                receipt_scan_ok = false;
                if receipt_scan_error.is_none() {
                    receipt_scan_error = Some(format!(
                        "Receipt {} could not be validated. {error:#}",
                        saved.id
                    ));
                }
                true
            }
        };
        if still_unresolved {
            workloads.push(WorkloadView::from_receipt(saved));
        }
    }
    if !supports_optional_max {
        // Pre-throttle v3 and v5 control clients require max_bytes on every GroupLimit.
        enforced_limits.retain(|g| g.max_bytes.is_some());
        for w in &mut workloads {
            w.enforced_limits.retain(|g| g.max_bytes.is_some());
        }
    }
    let mut permissions = vec![
        ActionPermission::Doctor,
        ActionPermission::Status,
        ActionPermission::Inspect,
        ActionPermission::Explain,
    ];
    if cancel_authorized {
        permissions.push(ActionPermission::Cancel);
    }
    ControlReply::Status(StatusReport {
        host,
        actor: Some(uid),
        observed_at_unix_ms: now_ms,
        stale: false,
        service_state: ServiceHealth::Running,
        service_cgroup: Some(cgroup),
        enforced_limits,
        binding_limit,
        total_reserved_bytes: Some(total_reserved_bytes),
        receipt_scan_ok,
        receipt_scan_error,
        permissions,
        workloads,
        recent: None,
    })
}

struct ControlContext<'a> {
    host: &'a str,
    uid: u32,
    now_ms: u64,
    supports_queue: bool,
    supports_optional_max: bool,
}

fn handle_control_inspect(
    service: &ServiceState,
    ctx: &ControlContext<'_>,
    id: Uuid,
    cancel_authorized: bool,
    live_reply: bool,
) -> ControlReply {
    if live_reply && !ctx.supports_queue {
        return ControlReply::Error(
            "Live queued inspection requires control protocol version 5 or newer.".to_owned(),
        );
    }
    match service
        .reservations
        .find_active(id, ctx.host, ctx.uid, ctx.now_ms)
    {
        Ok(mut reply) => {
            if let Some(ref mut found) = reply {
                if !ctx.supports_queue
                    && (found.view.state == WorkloadState::Queued
                        || (found.view.wait.is_some() && found.view.state.is_final()))
                {
                    return ControlReply::Error(format!(
                        "Workload {id} is queued and requires a newer cede client to inspect."
                    ));
                }
                if !ctx.supports_optional_max {
                    if live_reply
                        && found.snapshot.as_ref().is_some_and(|snap| {
                            snap.memory.limits.iter().any(|g| g.max_bytes.is_none())
                        })
                    {
                        return ControlReply::Error(format!(
                            "Workload {id} has a memory.high-only ancestor limit and requires a newer cede client to inspect."
                        ));
                    }
                    found.view.enforced_limits.retain(|g| g.max_bytes.is_some());
                }
                if !cancel_authorized {
                    found
                        .view
                        .permissions
                        .retain(|p| *p != ActionPermission::Cancel);
                }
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

fn handle_control(
    payload: &[u8],
    service: &ServiceState,
    supports_queue: bool,
    supports_optional_max: bool,
) -> ControlReply {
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
        supports_queue,
        supports_optional_max,
    };
    let token_matches = |candidate: Option<&str>| {
        candidate.is_some_and(|t| constant_time_eq(t.as_bytes(), service.token.as_bytes()))
    };
    match request {
        ControlRequest::Ping { token } => ControlReply::Pong {
            cancel_authorized: token_matches(token.as_deref()),
        },
        ControlRequest::Status { token } => build_live_status(
            service,
            host,
            uid,
            now_ms,
            token_matches(token.as_deref()),
            supports_queue,
            supports_optional_max,
        ),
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
            match service.reservations.cancel(
                &service.dir,
                id,
                expected_pid,
                expected_start_ticks,
                &host,
                uid,
                now_ms,
                supports_queue,
            ) {
                Ok(Some(mut report)) => {
                    if !supports_optional_max {
                        report.enforced_limits.retain(|g| g.max_bytes.is_some());
                    }
                    ControlReply::Cancel(report)
                }
                Ok(None) => {
                    let receipt_path = service.dir.join(format!("{id}.json"));
                    if let Ok(bytes) = fs::read(receipt_path)
                        && let Ok(saved) = serde_json::from_slice::<Receipt>(&bytes)
                        && saved.validate(id).is_ok()
                        && !matches!(saved.outcome, Outcome::Uncollected)
                    {
                        ControlReply::Error(format!(
                            "Workload {id} already finished. Nothing cancelled."
                        ))
                    } else {
                        ControlReply::Error(format!(
                            "Workload {id} is not active in this service. Nothing cancelled."
                        ))
                    }
                }
                Err(error) => ControlReply::Error(format!("{error:#}")),
            }
        }
    }
}

fn handle_run(
    connection: &OwnedFd,
    service: &ServiceState,
    peer_pid: i32,
    size: &[u8],
    has_wait: bool,
    control: &mut RecvAncillaryBuffer<'_>,
) -> Result<u8> {
    let _run_slot = RunSlotGuard::try_acquire(&service.active_runs)
        .context("The service cannot accept another run request. Nothing started.")?;
    let peer = process_identity_for_raw_pid(peer_pid);
    ensure_same_cgroup(peer_pid)?;
    let (size, rest) = size
        .split_at_checked(8)
        .context("The service request is missing a memory estimate.")?;
    let bytes = NonZeroU64::new(u64::from_be_bytes(size.try_into()?))
        .context("The service request is missing a memory estimate.")?;
    let (limit, rest) = rest
        .split_at_checked(8)
        .context("The service request is missing a memory limit field.")?;
    let limit_bytes = NonZeroU64::new(u64::from_be_bytes(limit.try_into()?));
    let (wait_ms, fields) = if has_wait {
        let (wait, fields) = rest
            .split_at_checked(8)
            .context("The service request is missing a wait deadline field.")?;
        let wait_ms = u64::from_be_bytes(wait.try_into()?);
        ensure!(
            wait_ms <= MAX_WAIT_MS,
            "The service wait duration exceeds 24h. Nothing started."
        );
        (wait_ms, fields)
    } else {
        (0, rest)
    };
    let mut fields = fields.split(|&b| b == 0).map(OsStr::from_bytes);
    let dir = Path::new(
        fields
            .next()
            .context("The service request is missing a working directory.")?,
    );
    ensure!(dir.is_absolute(), "The working directory must be absolute.");
    let dir_pin = PinnedDir::open(dir)?;
    let program = fields
        .next()
        .context("The service request is missing a command.")?;
    let mut messages = control.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = messages.next() else {
        anyhow::bail!("The service request is missing command streams.");
    };
    let (Some(input), Some(output), Some(error), None) =
        (fds.next(), fds.next(), fds.next(), fds.next())
    else {
        anyhow::bail!("The service request must include three command streams.");
    };
    let spec = LaunchSpec {
        dir: Some(dir.to_path_buf()),
        dir_pin: Some(dir_pin),
        program: program.to_os_string(),
        args: fields.map(OsStr::to_os_string).collect(),
        stdio: Some((input, output, error)),
        limit_bytes,
        wait_ms,
    };
    let ctx = ServiceContext {
        reservations: &service.reservations,
        peer,
    };
    supervise(
        &service.dir,
        bytes,
        spec,
        Some(&ctx),
        |notice| match notice {
            RunNotice::Queued(info) => {
                let message = format!("cede: receipt {}\n{}", info.id, info.format_queued_line());
                reply(connection, message.as_bytes());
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
                }
                if !message.is_empty() {
                    reply(connection, message.as_bytes());
                }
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
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(STREAMS))];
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
        [VERSION_RUN, payload @ ..] => {
            match handle_run(connection, service, peer_pid, payload, false, &mut control) {
                Ok(code) => reply(connection, &[code]),
                Err(error) => reject(connection, format!("cede: {error:#}").as_bytes()),
            }
        }
        [VERSION_RUN_WAIT | VERSION_RUN_THROTTLE, payload @ ..] => {
            match handle_run(connection, service, peer_pid, payload, true, &mut control) {
                Ok(code) => reply(connection, &[code]),
                Err(error) => reject(connection, format!("cede: {error:#}").as_bytes()),
            }
        }
        [VERSION_CONTROL, payload @ ..] => {
            send_control_reply(connection, &mut control, payload, service, false, false);
        }
        [VERSION_CONTROL_WAIT, payload @ ..] => {
            send_control_reply(connection, &mut control, payload, service, true, false);
        }
        [VERSION_CONTROL_THROTTLE, payload @ ..] => {
            send_control_reply(connection, &mut control, payload, service, true, true);
        }
        _ => reject(connection, UNSUPPORTED_VERSION_MSG),
    }
}

fn send_control_reply(
    connection: &OwnedFd,
    control: &mut RecvAncillaryBuffer<'_>,
    payload: &[u8],
    service: &ServiceState,
    supports_queue: bool,
    supports_optional_max: bool,
) {
    let response = if control.drain().next().is_some() {
        ControlReply::Error("Control requests cannot include file descriptors.".to_owned())
    } else {
        handle_control(payload, service, supports_queue, supports_optional_max)
    };
    if let Ok(encoded) = serde_json::to_vec(&response) {
        let _ = set_socket_timeout(connection, Timeout::Send, Some(Duration::from_secs(5)));
        for chunk in encoded.chunks(MAX_PACKET) {
            if net::send(connection, chunk, SendFlags::NOSIGNAL).is_err() {
                break;
            }
        }
    }
}

fn reply(connection: &OwnedFd, data: &[u8]) {
    // A disconnected client cannot cancel a command or prevent exit collection.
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

fn check_recovery(state: &Path) -> Result<()> {
    let directory = File::open(state)?;
    directory.lock()?;
    for (_, path, id) in receipt_files(state)? {
        let saved: Receipt = serde_json::from_slice(&fs::read(path)?)?;
        saved.validate(id)?;
        ensure!(
            !matches!(saved.outcome, Outcome::Uncollected),
            "Receipt {id} has no final result. Check the earlier command before restarting the service."
        );
    }
    Ok(())
}

pub fn serve(state: &Path) -> Result<u8> {
    prepare(state)?;
    let owner = File::options()
        .create(true)
        .append(true)
        .open(state.join("owner.lock"))?;
    owner
        .try_lock()
        .context("Cannot claim this state directory. Check for another service.")?;
    let slot = File::options()
        .create(true)
        .append(true)
        .open(state.join("foreground.lock"))?;
    slot.try_lock()
        .context("Another Cede command is active in this state directory.")?;
    memory()?;
    check_recovery(state)?;
    let token = write_owner_token(state)?;
    let path = state.join(SOCKET);
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(
            meta.file_type().is_socket(),
            "The service path is not a socket."
        );
        fs::remove_file(&path)?;
    }
    let listener = socket()?;
    net::bind(&listener, &SocketAddrUnix::new(path)?)?;
    net::listen(&listener, i32::try_from(MAX_HANDLERS)?)?;
    drop(slot);
    eprintln!("cede: service ready");
    let service = Arc::new(ServiceState {
        dir: state.to_owned(),
        token,
        reservations: Reservations::new(),
        active_runs: AtomicUsize::new(0),
    });
    loop {
        let connection = match net::accept_with(&listener, SocketFlags::CLOEXEC) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => {
                // Admission failures must not take down the exit collector.
                eprintln!("cede: Cannot accept a request: {error}");
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        // Bound concurrent active commands, control requests and admission checks.
        if Arc::strong_count(&service) > MAX_HANDLERS {
            reject(
                &connection,
                b"cede: The service cannot accept another request. Nothing started.",
            );
            continue;
        }
        let connection = Arc::new(connection);
        let handler_connection = Arc::clone(&connection);
        let service = Arc::clone(&service);
        if let Err(error) = thread::Builder::new().spawn(move || {
            handle(&handler_connection, &service);
            drop(service);
            drop(handler_connection);
        }) {
            eprintln!("cede: Cannot start a request handler: {error}");
            reject(
                &connection,
                b"cede: The service cannot start a request handler. Nothing started.",
            );
        }
    }
}

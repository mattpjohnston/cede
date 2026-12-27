//! Create and verify a transient Linux systemd scope before executing a command.
use super::{
    LaunchSpec, PinnedDir, caller::CallerEnv, ensure_limits_preserved, format_recheck_refusal,
    is_peer_disconnected, memory_with_cgroup, read_cgroup_limits,
};
use crate::receipt::{Boundary, Memory, Reserved};
use anyhow::{Context, Result, ensure};
use cede::{Decision, preserves_all_limits};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{Mode, OFlags, fstat, open},
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags,
        SocketType,
        sockopt::{Timeout, set_socket_timeout, socket_peercred},
    },
    process::{fchdir, getuid},
    time::Timespec,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    num::NonZeroU64,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};
use uuid::Uuid;

const MAX_SCOPE_PACKET: usize = 128 * 1024;
const GO: u8 = 1;
const GO_WITH_ENV: u8 = 2;
const ABORT: u8 = 0;
const SCOPE_SOCK_ENV: &str = "CEDE_SCOPE_SOCK";

#[derive(Serialize, Deserialize)]
struct CallerLimit {
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    high_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct ScopeRequest {
    expected_cgroup: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit_bytes: Option<NonZeroU64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requested_bytes: Option<NonZeroU64>,
    caller_limits: Vec<CallerLimit>,
    dir: Option<Vec<u8>>,
    dir_identity: Option<(u64, u64)>,
    program: Vec<u8>,
    args: Vec<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
enum ScopeReply {
    Verified { memory: Memory, cgroup: String },
    Refused(String),
}

pub struct PreparedScope {
    // Drop sock before child so a dropped PreparedScope closes the handshake
    // before ChildGuard reaps the helper process.
    sock: OwnedFd,
    child: ChildGuard,
    dir_pin: Option<std::sync::Arc<PinnedDir>>,
    env: Option<CallerEnv>,
    pub memory: Memory,
    pub boundary: Boundary,
}

#[derive(Serialize, Deserialize)]
enum ScopeLaunchError {
    MemoryRecheck {
        message: String,
        memory: Box<Memory>,
    },
    Other(String),
}

pub enum ScopeOutcome {
    Running(Child),
    LaunchFailed {
        message: String,
        recheck_memory: Option<Box<Memory>>,
    },
}

struct TempSocket(PathBuf);

impl Drop for TempSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child already taken").id()
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child already taken")
    }

    fn into_inner(mut self) -> Child {
        self.0.take().expect("child already taken")
    }

    fn finish_bounded(mut self, timeout: Duration) {
        if let Some(mut child) = self.0.take() {
            let deadline = Instant::now() + timeout;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => return,
                    Ok(None) if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn is_job_scope_cgroup(cgroup_path: &str, uid: u32, id: Uuid) -> bool {
    let prefix = format!("/user.slice/user-{uid}.slice/user@{uid}.service/");
    let Some((parent_slices, leaf_unit)) = cgroup_path
        .strip_prefix(&prefix)
        .and_then(|rest| rest.rsplit_once('/'))
    else {
        return false;
    };
    cede::is_valid_cgroup_path(cgroup_path)
        && leaf_unit == format!("cede-{id}.scope")
        && parent_slices.split('/').all(|segment| {
            segment
                .strip_suffix(".slice")
                .is_some_and(|name| !name.is_empty())
        })
}

fn target_slice_and_expected_cgroup(caller_cgroup: &str, uid: u32, unit: &str) -> (String, String) {
    let user_service = format!("/user.slice/user-{uid}.slice/user@{uid}.service");
    if let Some(rest) = caller_cgroup
        .strip_prefix(&user_service)
        .and_then(|s| s.strip_prefix('/'))
    {
        let segments: Vec<&str> = rest.split('/').collect();
        if let Some(idx) = segments
            .iter()
            .rposition(|seg| seg.strip_suffix(".slice").is_some())
        {
            let slice_name = segments[idx].to_owned();
            let slice_dir = format!("{user_service}/{}", segments[..=idx].join("/"));
            return (slice_name, format!("{slice_dir}/{unit}"));
        }
    }
    (
        "app.slice".to_owned(),
        format!("{user_service}/app.slice/{unit}"),
    )
}

fn handshake_socket_path(state: &Path, id: Uuid, uid: u32) -> PathBuf {
    let short = &id.simple().to_string()[..16];
    let name = format!("cede-s-{short}.sock");
    let candidate = state.join(&name);
    // Linux pathname Unix sockets allow at most 107 non-NUL bytes.
    if candidate.as_os_str().as_bytes().len() <= 100 {
        return candidate;
    }
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        && let Ok(meta) = runtime.symlink_metadata()
        && meta.is_dir()
        && meta.uid() == uid
        && meta.mode() & 0o777 == 0o700
    {
        return runtime.join(name);
    }
    candidate
}

fn poll_for_fd_or_disconnect(
    fd: &OwnedFd,
    cancel_conn: Option<&OwnedFd>,
    wait: Duration,
) -> Result<bool> {
    let ts = Timespec {
        tv_sec: i64::try_from(wait.as_secs()).unwrap_or(1),
        tv_nsec: i64::from(wait.subsec_nanos()),
    };
    let mut fds = Vec::with_capacity(2);
    fds.push(PollFd::new(fd, PollFlags::IN));
    if let Some(cancel) = cancel_conn {
        fds.push(PollFd::new(cancel, PollFlags::empty()));
    }
    match poll(&mut fds, Some(&ts)) {
        Ok(_) => {
            if fds.get(1).is_some_and(|p| {
                p.revents()
                    .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
            }) {
                anyhow::bail!("The client disconnected before launch. Nothing started.");
            }
            Ok(fds[0]
                .revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR))
        }
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn accept_helper(
    listener: &OwnedFd,
    child: &mut Child,
    encoded_request: &[u8],
    cancel_conn: Option<&OwnedFd>,
) -> Result<(OwnedFd, ScopeReply)> {
    set_socket_timeout(listener, Timeout::Recv, Some(Duration::from_millis(100)))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let child_pid = i32::try_from(child.id())?;
    let owner_uid = getuid();
    let conn = loop {
        if cancel_conn.is_some_and(is_peer_disconnected) {
            anyhow::bail!("The client disconnected before launch. Nothing started.");
        }
        if child.try_wait()?.is_some() {
            anyhow::bail!("Cede could not create a verified Linux memory scope. Nothing started.");
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            anyhow::bail!(
                "Cede could not create a verified Linux memory scope in time. Nothing started."
            );
        }
        if !poll_for_fd_or_disconnect(
            listener,
            cancel_conn,
            remaining.min(Duration::from_millis(100)),
        )? {
            continue;
        }
        match net::accept_with(listener, SocketFlags::CLOEXEC) {
            Ok(fd) => {
                let cred = socket_peercred(&fd)?;
                if cred.uid == owner_uid && cred.pid.as_raw_pid() == child_pid {
                    break fd;
                }
            }
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {}
            Err(error) => {
                return Err(error).context(
                    "Cede could not accept the scope verification connection. Nothing started.",
                );
            }
        }
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    set_socket_timeout(
        &conn,
        Timeout::Recv,
        Some(remaining.max(Duration::from_secs(1))),
    )?;
    net::send(&conn, encoded_request, SendFlags::NOSIGNAL)
        .context("Cede could not send the scope check request to the launcher. Nothing started.")?;
    let read_deadline = Instant::now() + remaining.max(Duration::from_secs(1));
    loop {
        if cancel_conn.is_some_and(is_peer_disconnected) {
            anyhow::bail!("The client disconnected before launch. Nothing started.");
        }
        let left = read_deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            anyhow::bail!(
                "Cede could not verify the new Linux memory scope in time. Nothing started."
            );
        }
        if poll_for_fd_or_disconnect(&conn, cancel_conn, left.min(Duration::from_millis(100)))? {
            break;
        }
    }
    let mut buf = vec![0u8; MAX_SCOPE_PACKET];
    let count = rustix::io::read(&conn, &mut buf[..])
        .context("Cede could not verify the new Linux memory scope in time. Nothing started.")?;
    ensure!(
        count > 0,
        "Cede could not create a verified Linux memory scope. Nothing started."
    );
    let reply = serde_json::from_slice(&buf[..count])
        .context("Cede received an invalid scope verification reply. Nothing started.")?;
    Ok((conn, reply))
}

fn verify_caller_limits(
    expected_cgroup: &str,
    caller_limits: Vec<crate::receipt::GroupLimit>,
) -> Result<Vec<CallerLimit>> {
    ensure_limits_preserved(expected_cgroup, &caller_limits)?;
    Ok(caller_limits
        .into_iter()
        .map(|g| CallerLimit {
            path: g.path,
            max_bytes: g.max_bytes,
            high_bytes: g.high_bytes,
        })
        .collect())
}

pub fn can_preserve_limits_for_new_scope(
    caller_cgroup: &str,
    caller_limits: &[crate::receipt::GroupLimit],
) -> bool {
    let uid = getuid().as_raw();
    let unit = format!("cede-{}.scope", Uuid::nil());
    let (_, expected_cgroup) = target_slice_and_expected_cgroup(caller_cgroup, uid, &unit);
    let limit_paths: Vec<&str> = caller_limits.iter().map(|g| g.path.as_str()).collect();
    preserves_all_limits(&expected_cgroup, &limit_paths)
}

pub fn expected_scope_cgroup(id: Uuid) -> Result<String> {
    let uid = getuid().as_raw();
    let (caller_cgroup, _) = read_cgroup_limits()?;
    let unit = format!("cede-{id}.scope");
    let (_, expected_cgroup) = target_slice_and_expected_cgroup(&caller_cgroup, uid, &unit);
    Ok(expected_cgroup)
}

pub fn check_can_create_scope(
    requested_bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    spec: &LaunchSpec,
) -> Result<String> {
    let uid = getuid().as_raw();
    let (caller_cgroup, caller_limits) = read_cgroup_limits()?;
    let unit = format!("cede-{}.scope", Uuid::nil());
    let (_, expected_cgroup) = target_slice_and_expected_cgroup(&caller_cgroup, uid, &unit);
    let caller_limit_entries = verify_caller_limits(&expected_cgroup, caller_limits)?;
    // Reject feasible scoped requests whose encoded handshake exceeds 128 KiB
    // upfront before queueing, while letting impossible requests (> limit_bytes)
    // proceed to verify_refused_scope without encoding user command arguments.
    if limit_bytes.is_none_or(|limit| requested_bytes <= limit) {
        let request = ScopeRequest {
            expected_cgroup: expected_cgroup.clone(),
            limit_bytes,
            requested_bytes: Some(requested_bytes),
            caller_limits: caller_limit_entries,
            dir: spec.dir.as_ref().map(|d| d.as_os_str().as_bytes().to_vec()),
            dir_identity: spec.dir_pin.as_ref().map(|p| (p.dev, p.ino)),
            program: spec.program.as_bytes().to_vec(),
            args: spec.args.iter().map(|a| a.as_bytes().to_vec()).collect(),
        };
        let encoded = serde_json::to_vec(&request)?;
        ensure!(
            encoded.len() <= MAX_SCOPE_PACKET,
            "The scoped launch request exceeds 128 KiB. Nothing started."
        );
    }
    Ok(expected_cgroup)
}

pub fn verify_refused_scope(
    state: &Path,
    id: Uuid,
    limit_bytes: NonZeroU64,
) -> Result<(Memory, Boundary)> {
    // Never encode user command arguments or pass stdio when verifying a scope
    // only to record an already-determined memory refusal.
    let dummy = LaunchSpec {
        dir: None,
        dir_pin: None,
        program: OsString::new(),
        args: Vec::new(),
        env: None,
        stdio: None,
        limit_bytes: Some(limit_bytes),
        wait_ms: 0,
        stop_on_disconnect: false,
    };
    let prepared = prepare_with_request(state, id, None, Some(limit_bytes), dummy, None)?;
    let memory = prepared.memory.clone();
    let boundary = prepared.boundary.clone();
    prepared.abort();
    Ok((memory, boundary))
}

pub fn prepare(
    state: &Path,
    id: Uuid,
    requested_bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    spec: LaunchSpec,
    cancel_conn: Option<&OwnedFd>,
) -> Result<PreparedScope> {
    prepare_with_request(
        state,
        id,
        Some(requested_bytes),
        limit_bytes,
        spec,
        cancel_conn,
    )
}

fn boundary_for_scope(
    cgroup: String,
    memory: &Memory,
    limit_bytes: Option<NonZeroU64>,
) -> Boundary {
    if let Some(limit) = limit_bytes {
        Boundary::created_scope(cgroup, limit)
    } else {
        let leaf_limited = memory.limits.first().is_some_and(|g| g.path == cgroup);
        Boundary::inherited(cgroup, leaf_limited)
    }
}

fn prepare_with_request(
    state: &Path,
    id: Uuid,
    requested_bytes: Option<NonZeroU64>,
    limit_bytes: Option<NonZeroU64>,
    spec: LaunchSpec,
    cancel_conn: Option<&OwnedFd>,
) -> Result<PreparedScope> {
    let uid = getuid().as_raw();
    let (caller_cgroup, caller_limits) = read_cgroup_limits()?;
    let unit = format!("cede-{id}.scope");
    let (slice_name, expected_cgroup) =
        target_slice_and_expected_cgroup(&caller_cgroup, uid, &unit);

    let caller_limit_entries = verify_caller_limits(&expected_cgroup, caller_limits)?;

    if let (Some(dir), Some(pin)) = (&spec.dir, &spec.dir_pin) {
        pin.verify_path(dir)?;
    }

    let request = ScopeRequest {
        expected_cgroup,
        limit_bytes,
        requested_bytes,
        caller_limits: caller_limit_entries,
        dir: spec.dir.as_ref().map(|d| d.as_os_str().as_bytes().to_vec()),
        dir_identity: spec.dir_pin.as_ref().map(|p| (p.dev, p.ino)),
        program: spec.program.as_bytes().to_vec(),
        args: spec.args.iter().map(|a| a.as_bytes().to_vec()).collect(),
    };
    let encoded = serde_json::to_vec(&request)?;
    ensure!(
        encoded.len() <= MAX_SCOPE_PACKET,
        "The scoped launch request exceeds 128 KiB. Nothing started."
    );

    let exe =
        std::env::current_exe().context("Cannot locate the Cede executable. Nothing started.")?;
    let sock_path = handshake_socket_path(state, id, uid);
    let listener = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    net::bind(&listener, &SocketAddrUnix::new(&sock_path)?)?;
    let _sock_guard = TempSocket(sock_path.clone());
    net::listen(&listener, 1)?;

    let mut launcher = Command::new("systemd-run");
    launcher.args([
        "--user",
        "--quiet",
        "--collect",
        "--scope",
        "--slice",
        &slice_name,
        "--unit",
        &unit,
    ]);
    if let Some(limit) = limit_bytes {
        launcher.args(["-p", &format!("MemoryMax={limit}"), "-p", "MemorySwapMax=0"]);
    }
    launcher
        .arg("--")
        .arg(exe)
        .arg("__enter-scope")
        .env(SCOPE_SOCK_ENV, &sock_path);
    if let Some((input, output, error)) = spec.stdio {
        launcher.stdin(input).stdout(output).stderr(error);
    }

    // Drop launcher right after spawn so the parent never holds child stream
    // descriptors open while waiting for the command.
    let spawned = launcher.spawn();
    drop(launcher);
    let mut child = ChildGuard::new(spawned.context(
        "Cede could not start systemd-run to create a Linux memory scope. Nothing started.",
    )?);

    let (conn, reply) = accept_helper(&listener, child.as_mut(), &encoded, cancel_conn)?;
    drop(listener);
    match reply {
        ScopeReply::Refused(reason) => {
            drop(conn);
            child.finish_bounded(Duration::from_millis(500));
            anyhow::bail!("{reason}");
        }
        ScopeReply::Verified { memory, cgroup } => Ok(PreparedScope {
            sock: conn,
            child,
            dir_pin: spec.dir_pin,
            env: spec.env,
            boundary: boundary_for_scope(cgroup, &memory, limit_bytes),
            memory,
        }),
    }
}

impl PreparedScope {
    #[cfg(test)]
    pub fn fake_for_test(sock: OwnedFd, child: Child, boundary: Boundary, memory: Memory) -> Self {
        Self {
            sock,
            child: ChildGuard::new(child),
            dir_pin: None,
            env: None,
            memory,
            boundary,
        }
    }

    pub fn child_pid(&self) -> u32 {
        self.child.id()
    }

    pub fn abort(self) {
        let _ = net::send(
            &self.sock,
            &[ABORT],
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        );
        drop(self.sock);
        drop(self.dir_pin);
        self.child.finish_bounded(Duration::from_millis(500));
    }

    pub fn launch(self, competing_reserved: Reserved) -> Result<ScopeOutcome> {
        let child = self.child;
        let sock = self.sock;
        let dir_pin = self.dir_pin;
        // Clear any handshake timeout before GO so a slow exec cannot release
        // the admission slot while the command is starting.
        set_socket_timeout(&sock, Timeout::Recv, None)?;
        let mut go_packet = [0u8; 17];
        go_packet[0] = GO;
        go_packet[1..9].copy_from_slice(&competing_reserved.bytes.to_be_bytes());
        go_packet[9..].copy_from_slice(&competing_reserved.used_bytes.to_be_bytes());
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        // Hand the environment to the helper rather than to systemd-run, which
        // needs the service's own to reach the user manager.
        let env = self.env;
        let env_fd = env.as_ref().map(|env| [env.as_fd()]);
        if let Some(fds) = &env_fd {
            go_packet[0] = GO_WITH_ENV;
            ensure!(
                control.push(SendAncillaryMessage::ScmRights(fds)),
                "Cannot pass the caller environment. Nothing started."
            );
        }
        net::sendmsg(
            &sock,
            &[IoSlice::new(&go_packet)],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .context("Cede lost contact with the scope launcher before starting the command.")?;
        drop(env);
        let mut buf = vec![0u8; MAX_SCOPE_PACKET];
        match rustix::io::read(&sock, &mut buf[..]) {
            Ok(0) => {
                // The CLOEXEC socket closed without an error packet: either exec
                // replaced the helper or an external signal ended it before exec.
                drop(sock);
                drop(dir_pin);
                Ok(ScopeOutcome::Running(child.into_inner()))
            }
            Ok(count) => {
                let (message, recheck_memory) =
                    match serde_json::from_slice::<ScopeLaunchError>(&buf[..count]) {
                        Ok(ScopeLaunchError::MemoryRecheck { message, memory }) => {
                            (message, Some(memory))
                        }
                        Ok(ScopeLaunchError::Other(message)) => (message, None),
                        Err(_) => (String::from_utf8_lossy(&buf[..count]).into_owned(), None),
                    };
                drop(sock);
                drop(dir_pin);
                let _ = child.into_inner().wait();
                Ok(ScopeOutcome::LaunchFailed {
                    message,
                    recheck_memory,
                })
            }
            Err(error) => {
                drop(sock);
                drop(dir_pin);
                let _ = child.into_inner().wait();
                Err(error).context(
                    "Cede lost contact with the scope launcher. Check the command before you retry.",
                )
            }
        }
    }
}

pub(super) fn host_has_swap() -> Result<bool> {
    let info = fs::read_to_string("/proc/meminfo")?;
    let Some(line) = info.lines().find_map(|s| s.strip_prefix("SwapTotal:")) else {
        return Ok(true);
    };
    let kib = line
        .trim()
        .strip_suffix(" kB")
        .context("unexpected swap memory unit")?
        .parse::<u64>()?;
    Ok(kib > 0)
}

fn verify_in_scope(req: &ScopeRequest) -> Result<(Memory, String)> {
    let sample = memory_with_cgroup()?;
    let (memory, leaf) = (sample.memory, sample.cgroup);
    ensure!(
        leaf == req.expected_cgroup,
        "Cede did not enter the requested scope {}. Nothing started.",
        req.expected_cgroup
    );
    if let Some(limit_bytes) = req.limit_bytes {
        let Some(innermost) = memory.limits.first() else {
            anyhow::bail!(
                "Cede could not verify a memory limit in the new scope. Nothing started."
            );
        };
        ensure!(
            innermost.path == leaf
                && innermost
                    .max_bytes
                    .is_some_and(|m| m > 0 && m <= limit_bytes.get()),
            "Cede could not verify the requested memory limit on {leaf}. Nothing started."
        );
        let swap_max = Path::new("/sys/fs/cgroup")
            .join(leaf.trim_start_matches('/'))
            .join("memory.swap.max");
        if swap_max.try_exists()? {
            let value = fs::read_to_string(&swap_max).context(
                "Cede could not verify the swap limit on the new scope. Nothing started.",
            )?;
            ensure!(
                value.trim() == "0",
                "Cede could not verify a zero swap limit on {leaf}. Nothing started."
            );
        } else if host_has_swap()? {
            anyhow::bail!(
                "Cede could not verify the swap limit on {leaf} while host swap is enabled. Nothing started."
            );
        }
    }
    let caller_refs: Vec<&str> = req
        .caller_limits
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    ensure!(
        preserves_all_limits(&leaf, &caller_refs),
        "The new scope {leaf} left a bounded ancestor cgroup. Nothing started."
    );
    for caller in &req.caller_limits {
        let preserved = memory.limits.iter().any(|g| {
            g.path == caller.path
                && caller
                    .max_bytes
                    .is_none_or(|m| g.max_bytes.is_some_and(|cur| cur <= m))
                && caller
                    .high_bytes
                    .is_none_or(|h| g.high_bytes.is_some_and(|cur| cur <= h))
        });
        ensure!(
            preserved,
            "The ancestor limit on {} loosened before launch. Nothing started.",
            caller.path
        );
    }
    Ok((memory, leaf))
}

fn enter_working_dir(dir: &Path, expected_identity: Option<(u64, u64)>) -> Result<()> {
    let dir_fd = open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = fstat(&dir_fd)?;
    if let Some((expected_dev, expected_ino)) = expected_identity {
        ensure!(
            stat.st_dev == expected_dev && stat.st_ino == expected_ino,
            "The working directory changed while waiting to start."
        );
    }
    fchdir(&dir_fd)?;
    Ok(())
}

/// Wait for permission to start. Returns nothing when the supervisor aborts.
fn receive_go(sock: &OwnedFd) -> Result<Option<(Reserved, Option<CallerEnv>)>> {
    let mut decision = [0u8; 17];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = net::recvmsg(
        sock,
        &mut [IoSliceMut::new(&mut decision)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    );
    if !received.is_ok_and(|msg| msg.bytes == decision.len()) {
        return Ok(None);
    }
    let kind = decision[0];
    let bytes_at = |at: usize| decision[at..at + 8].try_into().map(u64::from_be_bytes);
    let reserved = Reserved {
        bytes: bytes_at(1)?,
        used_bytes: bytes_at(9)?,
    };
    let env = match kind {
        GO => None,
        GO_WITH_ENV => {
            let fd = match control.drain().next() {
                Some(RecvAncillaryMessage::ScmRights(mut fds)) => fds.next(),
                _ => None,
            };
            let fd = fd.context("The scope launcher did not receive the caller environment.")?;
            Some(CallerEnv::from_fd(fd)?)
        }
        _ => return Ok(None),
    };
    Ok(Some((reserved, env)))
}

/// Replace this process with the command. Returns only if that fails.
fn exec_command(program: &OsStr, args: &[OsString], env: Option<&CallerEnv>) -> anyhow::Error {
    let mut command = Command::new(program);
    // Unpack the environment only now, so the copy does not count against the
    // memory check before it.
    match env.map(CallerEnv::vars).transpose() {
        Ok(Some(vars)) => {
            command.env_clear().envs(vars);
        }
        Ok(None) => {}
        Err(error) => return error,
    }
    command.env_remove(SCOPE_SOCK_ENV).args(args).exec().into()
}

pub fn enter_scope() -> Result<u8> {
    let sock_path = std::env::var_os(SCOPE_SOCK_ENV)
        .map(PathBuf::from)
        .context("Cede did not receive the scope handshake socket path.")?;
    let sock = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&sock, &SocketAddrUnix::new(&sock_path)?)
        .context("Cannot reach the Cede scope handshake socket.")?;
    let cred = socket_peercred(&sock)?;
    ensure!(
        cred.uid == getuid(),
        "The scope handshake peer belongs to a different user."
    );
    set_socket_timeout(&sock, Timeout::Recv, Some(Duration::from_secs(5)))?;

    let mut buf = vec![0u8; MAX_SCOPE_PACKET];
    let count = rustix::io::read(&sock, &mut buf[..])
        .context("Cede did not receive the scope verification request.")?;
    ensure!(
        count > 0,
        "Cede received an empty scope verification request."
    );
    let req: ScopeRequest = serde_json::from_slice(&buf[..count])?;

    let reply = match verify_in_scope(&req) {
        Ok((memory, cgroup)) => ScopeReply::Verified { memory, cgroup },
        Err(error) => {
            let msg = serde_json::to_vec(&ScopeReply::Refused(format!("{error:#}")))?;
            let _ = net::send(&sock, &msg, SendFlags::NOSIGNAL);
            return Ok(1);
        }
    };
    let encoded = serde_json::to_vec(&reply)?;
    net::send(&sock, &encoded, SendFlags::NOSIGNAL)?;
    // Wait without a timeout for GO or ABORT so a slow receipt sync cannot
    // make the helper exit early after the supervisor writes uncollected.
    set_socket_timeout(&sock, Timeout::Recv, None)?;

    let (competing_reserved, env) = match receive_go(&sock) {
        Ok(Some(go)) => go,
        Ok(None) => return Ok(0),
        Err(error) => {
            let _ = net::send(&sock, format!("{error:#}").as_bytes(), SendFlags::NOSIGNAL);
            return Ok(1);
        }
    };

    // Reverify the boundary and shared capacity with competing reservations
    // right before exec so a limit loosened or tightened while saving cannot
    // slip past enforcement or overcommit shared reservations.
    match verify_in_scope(&req) {
        Ok((mut verified_memory, leaf)) => {
            if let Some(requested) = req.requested_bytes {
                let boundary = boundary_for_scope(leaf, &verified_memory, req.limit_bytes);
                verified_memory.apply_reservation(competing_reserved, Some(&boundary));
                if verified_memory
                    .budget(Some(&boundary))
                    .decide(requested, true)
                    != Decision::Admit
                {
                    let message = format_recheck_refusal(&verified_memory);
                    let payload = serde_json::to_vec(&ScopeLaunchError::MemoryRecheck {
                        message: message.clone(),
                        memory: Box::new(verified_memory),
                    })
                    .unwrap_or_else(|_| message.into_bytes());
                    let _ = net::send(&sock, &payload, SendFlags::NOSIGNAL);
                    return Ok(1);
                }
            }
        }
        Err(error) => {
            let _ = net::send(&sock, format!("{error:#}").as_bytes(), SendFlags::NOSIGNAL);
            return Ok(1);
        }
    }

    if let Some(dir_bytes) = &req.dir {
        let dir = PathBuf::from(OsStr::from_bytes(dir_bytes));
        if let Err(error) = enter_working_dir(&dir, req.dir_identity) {
            let _ = net::send(
                &sock,
                format!("Cede could not enter the working directory. {error:#}").as_bytes(),
                SendFlags::NOSIGNAL,
            );
            return Ok(1);
        }
    }
    let program = OsString::from(OsStr::from_bytes(&req.program));
    let args: Vec<OsString> = req
        .args
        .iter()
        .map(|a| OsString::from(OsStr::from_bytes(a)))
        .collect();
    let error = exec_command(&program, &args, env.as_ref());
    let _ = net::send(&sock, format!("{error:#}").as_bytes(), SendFlags::NOSIGNAL);
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::GroupLimit;

    #[test]
    fn can_preserve_limits_detects_throttled_delegated_scope_ancestor() {
        let uid = getuid().as_raw();
        let slice_prefix = format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice");
        let delegated_scope = format!("{slice_prefix}/foo.scope");
        let child_cgroup = format!("{delegated_scope}/child");
        let scope_limit = vec![GroupLimit {
            path: delegated_scope,
            max_bytes: None,
            high_bytes: Some(64 * 1024 * 1024),
            current_bytes: 0,
            reclaimable_bytes: None,
        }];
        assert!(
            !can_preserve_limits_for_new_scope(&child_cgroup, &scope_limit),
            "a new sibling scope under app.slice would leave foo.scope behind"
        );

        let slice_limit = vec![GroupLimit {
            path: slice_prefix,
            max_bytes: None,
            high_bytes: Some(64 * 1024 * 1024),
            current_bytes: 0,
            reclaimable_bytes: None,
        }];
        assert!(
            can_preserve_limits_for_new_scope(&child_cgroup, &slice_limit),
            "a new scope under app.slice preserves the slice throttle"
        );
    }
}

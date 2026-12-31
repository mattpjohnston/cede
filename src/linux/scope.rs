//! Create and verify a transient Linux systemd scope before executing a command.
use super::{
    LaunchSpec, PinnedDir,
    caller::{CallerEnv, Settings, disk_temp_dir},
    current_cgroup_path, ensure_limits_preserved, format_recheck_refusal, is_peer_disconnected,
    job_exit, memory_with_cgroup, parse_cgroup_limit_file, read_cgroup_limits,
    read_limits_for_cgroup_path,
    work_group::WorkGroup,
};
use crate::receipt::{Boundary, GroupLimit, Memory, Reserved};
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
    io::{IoSlice, IoSliceMut, Write},
    mem::MaybeUninit,
    num::NonZeroU64,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use uuid::Uuid;

const MAX_SCOPE_PACKET: usize = 128 * 1024;
/// How long a helper has to finish starting a command after someone asked to stop
/// the job. A healthy one needs milliseconds, and its answer keeps the receipt exact.
const LAUNCH_STOP_GRACE: Duration = Duration::from_secs(1);
const GO: u8 = 1;
const GO_WITH_ENV: u8 = 2;
const ABORT: u8 = 0;
const SCOPE_SOCK_ENV: &str = "CEDE_SCOPE_SOCK";
const JOB_OOM_SCORE_ADJ: i32 = 1000;

#[derive(Clone, Serialize, Deserialize)]
struct CallerLimit {
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    high_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    swap_max_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct ScopeRequestHeader {
    expected_cgroup: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    limit_bytes: Option<NonZeroU64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requested_bytes: Option<NonZeroU64>,
    #[serde(default)]
    recheck_headroom: bool,
    caller_limits: Vec<CallerLimit>,
    #[serde(default)]
    has_dir: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dir_identity: Option<(u64, u64)>,
    /// Where to record how the command ended. The helper then stays as its parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_file: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keep_output: Option<(u32, u64)>,
}

struct ScopeRequest {
    expected_cgroup: String,
    limit_bytes: Option<NonZeroU64>,
    requested_bytes: Option<NonZeroU64>,
    recheck_headroom: bool,
    caller_limits: Vec<CallerLimit>,
    dir: Option<Vec<u8>>,
    dir_identity: Option<(u64, u64)>,
    exit_file: Option<Vec<u8>>,
    keep_output: Option<(u32, u64)>,
    program: Vec<u8>,
    args: Vec<Vec<u8>>,
}

fn encode_scope_request(
    expected_cgroup: &str,
    limit_bytes: Option<NonZeroU64>,
    requested_bytes: Option<NonZeroU64>,
    recheck_headroom: bool,
    caller_limits: &[CallerLimit],
    spec: &LaunchSpec,
) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct HeaderRef<'a> {
        expected_cgroup: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        limit_bytes: Option<NonZeroU64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        requested_bytes: Option<NonZeroU64>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        recheck_headroom: bool,
        caller_limits: &'a [CallerLimit],
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        has_dir: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        dir_identity: Option<(u64, u64)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_file: Option<&'a [u8]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        keep_output: Option<(u32, u64)>,
    }

    // Encode small metadata as JSON, then raw NUL-delimited Unix byte fields
    // (working directory when present, command, and arguments) so arbitrary
    // bytes stay 1:1 on the wire instead of expanding as JSON numbers.
    let header = HeaderRef {
        expected_cgroup,
        limit_bytes,
        requested_bytes,
        recheck_headroom,
        caller_limits,
        has_dir: spec.dir.is_some(),
        dir_identity: spec.dir_pin.as_ref().map(|p| (p.dev, p.ino)),
        exit_file: spec.exit_file.as_ref().map(|p| p.as_os_str().as_bytes()),
        keep_output: spec.keep_output,
    };
    let mut packet = serde_json::to_vec(&header)?;
    ensure!(
        !packet.contains(&0),
        "The scoped launch header contains a NUL byte. Nothing started."
    );
    let append_field = |packet: &mut Vec<u8>, bytes: &[u8], label: &str| -> Result<()> {
        ensure!(
            !bytes.contains(&0),
            "The {label} contains a NUL byte. Nothing started."
        );
        ensure!(
            packet.len().saturating_add(1).saturating_add(bytes.len()) <= MAX_SCOPE_PACKET,
            "The scoped launch request exceeds 128 KiB. Nothing started."
        );
        packet.push(0);
        packet.extend_from_slice(bytes);
        Ok(())
    };
    if let Some(dir) = &spec.dir {
        append_field(&mut packet, dir.as_os_str().as_bytes(), "working directory")?;
    }
    append_field(&mut packet, spec.program.as_bytes(), "command")?;
    for arg in &spec.args {
        append_field(&mut packet, arg.as_bytes(), "command argument")?;
    }
    ensure!(
        packet.len() <= MAX_SCOPE_PACKET,
        "The scoped launch request exceeds 128 KiB. Nothing started."
    );
    Ok(packet)
}

fn decode_scope_request(packet: &[u8]) -> Result<ScopeRequest> {
    ensure!(
        !packet.is_empty(),
        "Cede received an empty scope verification request."
    );
    ensure!(
        packet.len() <= MAX_SCOPE_PACKET,
        "The scoped launch request exceeds 128 KiB. Nothing started."
    );
    let mut fields = packet.split(|&b| b == 0);
    let header_bytes = fields
        .next()
        .context("Cede received an empty scope verification request.")?;
    let header: ScopeRequestHeader = serde_json::from_slice(header_bytes)?;
    let dir = if header.has_dir {
        Some(
            fields
                .next()
                .context("Cede received a scope request missing its working directory.")?
                .to_vec(),
        )
    } else {
        None
    };
    let program = fields
        .next()
        .context("Cede received a scope request missing its command.")?
        .to_vec();
    let args = fields.map(<[u8]>::to_vec).collect();
    Ok(ScopeRequest {
        expected_cgroup: header.expected_cgroup,
        limit_bytes: header.limit_bytes,
        requested_bytes: header.requested_bytes,
        recheck_headroom: header.recheck_headroom,
        caller_limits: header.caller_limits,
        dir,
        dir_identity: header.dir_identity,
        exit_file: header.exit_file,
        keep_output: header.keep_output,
        program,
        args,
    })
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
    admitted_boundary: Option<(String, Vec<CallerLimit>)>,
    pub memory: Memory,
    pub boundary: Boundary,
}

#[derive(Serialize, Deserialize)]
enum ScopeLaunchError {
    MemoryRecheck {
        message: String,
        memory: Box<Memory>,
    },
    OomScoreWarning(String),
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

    fn finish_bounded(mut self, timeout: Duration) -> bool {
        if let Some(mut child) = self.0.take() {
            let deadline = Instant::now() + timeout;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => return false,
                    Ok(None) if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return true;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        }
        false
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

fn is_cgroup_dir_empty(dir: &Path) -> bool {
    let Ok(events) = fs::read_to_string(dir.join("cgroup.events")) else {
        return false;
    };
    events.lines().any(|line| line.trim() == "populated 0")
}

/// Stop a transient scope if it lingers empty after its helper exits or had to
/// be killed during startup.
fn stop_stranded_scope(unit: &str, expected_cgroup: &str, child_killed: bool) {
    let dir = Path::new("/sys/fs/cgroup").join(expected_cgroup.trim_start_matches('/'));
    if !child_killed {
        let deadline = Instant::now() + Duration::from_millis(50);
        loop {
            if !dir.try_exists().unwrap_or(false) {
                return;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if !is_cgroup_dir_empty(&dir) {
            return;
        }
    } else if dir.try_exists().unwrap_or(false) && !is_cgroup_dir_empty(&dir) {
        return;
    }
    if let Ok(child) = Command::new("systemctl")
        .args(["--user", "--quiet", "stop", unit])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        let _ = ChildGuard::new(child).finish_bounded(Duration::from_secs(2));
    }
}

fn stop_stranded_scope_for_cgroup(cgroup: &str, child_killed: bool) {
    if let Some(unit) = cgroup.rsplit('/').next()
        && unit
            .strip_prefix("cede-")
            .and_then(|rest| rest.strip_suffix(".scope"))
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    {
        stop_stranded_scope(unit, cgroup, child_killed);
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
    let (count, full_len) = net::recv(&conn, &mut buf[..], RecvFlags::TRUNC)
        .context("Cede could not verify the new Linux memory scope in time. Nothing started.")?;
    ensure!(
        count > 0,
        "Cede could not create a verified Linux memory scope. Nothing started."
    );
    ensure!(
        full_len <= buf.len(),
        "Cede received an oversized scope verification reply. Nothing started."
    );
    let reply = serde_json::from_slice(&buf[..count])
        .context("Cede received an invalid scope verification reply. Nothing started.")?;
    Ok((conn, reply))
}

fn verify_caller_limits(
    expected_cgroup: &str,
    caller_limits: Vec<crate::receipt::GroupLimit>,
    work_group_swap: Option<u64>,
) -> Result<Vec<CallerLimit>> {
    ensure_limits_preserved(expected_cgroup, &caller_limits)?;
    Ok(caller_limits
        .into_iter()
        .enumerate()
        .map(|(index, g)| CallerLimit {
            path: g.path,
            max_bytes: g.max_bytes,
            high_bytes: g.high_bytes,
            swap_max_bytes: if index == 0 { work_group_swap } else { None },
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

pub(super) fn expected_scope_cgroup(id: Uuid, work_group: Option<&WorkGroup>) -> Result<String> {
    let uid = getuid().as_raw();
    let caller_cgroup =
        work_group.map_or_else(current_cgroup_path, |g| Ok(g.cgroup().to_owned()))?;
    let unit = format!("cede-{id}.scope");
    let (_, expected_cgroup) = target_slice_and_expected_cgroup(&caller_cgroup, uid, &unit);
    Ok(expected_cgroup)
}

pub(super) fn check_can_create_scope(
    requested_bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    spec: &LaunchSpec,
    work_group: Option<&WorkGroup>,
) -> Result<String> {
    let uid = getuid().as_raw();
    let (caller_cgroup, caller_limits, swap_max) = if let Some(group) = work_group {
        let limits = group.ensure_limits()?;
        (
            group.cgroup().to_owned(),
            limits.groups,
            Some(limits.swap_max_bytes),
        )
    } else {
        let (cgroup, limits) = read_cgroup_limits()?;
        (cgroup, limits, None)
    };
    let unit = format!("cede-{}.scope", Uuid::nil());
    let (_, expected_cgroup) = target_slice_and_expected_cgroup(&caller_cgroup, uid, &unit);
    let caller_limit_entries = verify_caller_limits(&expected_cgroup, caller_limits, swap_max)?;
    // Reject feasible scoped requests whose encoded handshake exceeds 128 KiB
    // upfront before queueing, while letting impossible requests (> limit_bytes)
    // proceed to verify_refused_scope without encoding user command arguments.
    if limit_bytes.is_none_or(|limit| requested_bytes <= limit) {
        let _ = encode_scope_request(
            &expected_cgroup,
            limit_bytes,
            Some(requested_bytes),
            false,
            &caller_limit_entries,
            spec,
        )?;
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
        exit_file: None,
        keep_output: None,
        stdio: None,
        limit_bytes: Some(limit_bytes),
        wait_ms: 0,
        stop_on_disconnect: false,
        label: None,
        vm: false,
    };
    let prepared =
        prepare_with_request(state, id, None, Some(limit_bytes), dummy, None, None, false)?;
    let memory = prepared.memory.clone();
    let boundary = prepared.boundary.clone();
    prepared.abort();
    Ok((memory, boundary))
}

#[allow(clippy::too_many_arguments)]
pub fn prepare(
    state: &Path,
    id: Uuid,
    requested_bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    spec: LaunchSpec,
    cancel_conn: Option<&OwnedFd>,
    admitted_boundary: Option<(&str, &[GroupLimit], Option<u64>)>,
    recheck_headroom: bool,
) -> Result<PreparedScope> {
    prepare_with_request(
        state,
        id,
        Some(requested_bytes),
        limit_bytes,
        spec,
        cancel_conn,
        admitted_boundary,
        recheck_headroom,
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

fn spawn_scope_launcher(
    exe: &Path,
    slice_name: &str,
    unit: &str,
    limit_bytes: Option<NonZeroU64>,
    sock_path: &Path,
    stdio: Option<(OwnedFd, OwnedFd, OwnedFd)>,
) -> Result<ChildGuard> {
    let mut launcher = Command::new("systemd-run");
    launcher.args([
        "--user",
        "--quiet",
        "--collect",
        "--scope",
        "--slice",
        slice_name,
        "--unit",
        unit,
    ]);
    if let Some(limit) = limit_bytes {
        launcher.args(["-p", &format!("MemoryMax={limit}"), "-p", "MemorySwapMax=0"]);
    }
    launcher
        .arg("--")
        .arg(exe)
        .arg("__enter-scope")
        .env(SCOPE_SOCK_ENV, sock_path);
    if let Some((input, output, error)) = stdio {
        launcher.stdin(input).stdout(output).stderr(error);
    }
    // Drop launcher right after spawn so the parent never holds child stream
    // descriptors open while waiting for the command.
    let spawned = launcher.spawn();
    drop(launcher);
    Ok(ChildGuard::new(spawned.context(
        "Cede could not start systemd-run to create a Linux memory scope. Nothing started.",
    )?))
}

#[allow(clippy::too_many_arguments)]
fn prepare_with_request(
    state: &Path,
    id: Uuid,
    requested_bytes: Option<NonZeroU64>,
    limit_bytes: Option<NonZeroU64>,
    spec: LaunchSpec,
    cancel_conn: Option<&OwnedFd>,
    admitted_boundary: Option<(&str, &[GroupLimit], Option<u64>)>,
    recheck_headroom: bool,
) -> Result<PreparedScope> {
    let uid = getuid().as_raw();
    let (caller_cgroup, caller_limits, swap_max, launch_boundary) =
        if let Some((expected_cgroup, limits, swap_max)) = admitted_boundary {
            let admitted: Vec<CallerLimit> = limits
                .iter()
                .map(|g| CallerLimit {
                    path: g.path.clone(),
                    max_bytes: g.max_bytes,
                    high_bytes: g.high_bytes,
                    swap_max_bytes: None,
                })
                .collect();
            verify_admitted_boundary(expected_cgroup, &admitted)?;
            (
                expected_cgroup.to_owned(),
                limits.to_vec(),
                swap_max,
                Some((expected_cgroup.to_owned(), admitted)),
            )
        } else {
            let (cgroup, limits) = read_cgroup_limits()?;
            (cgroup, limits, None, None)
        };
    let unit = format!("cede-{id}.scope");
    let (slice_name, expected_cgroup) =
        target_slice_and_expected_cgroup(&caller_cgroup, uid, &unit);

    let caller_limit_entries = verify_caller_limits(&expected_cgroup, caller_limits, swap_max)?;

    if let (Some(dir), Some(pin)) = (&spec.dir, &spec.dir_pin) {
        pin.verify_path(dir)?;
    }

    let encoded = encode_scope_request(
        &expected_cgroup,
        limit_bytes,
        requested_bytes,
        recheck_headroom,
        &caller_limit_entries,
        &spec,
    )?;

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
    let sock_guard = TempSocket(sock_path.clone());
    net::listen(&listener, 1)?;

    let mut child = spawn_scope_launcher(
        &exe,
        &slice_name,
        &unit,
        limit_bytes,
        &sock_path,
        spec.stdio,
    )?;

    let (conn, reply) = match accept_helper(&listener, child.as_mut(), &encoded, cancel_conn) {
        Ok(pair) => pair,
        Err(error) => {
            // Close and unlink the handshake socket before waiting for
            // systemd-run so StartTransientUnit can finish and the helper can
            // exit cleanly, avoiding a stranded empty active scope.
            drop(listener);
            drop(sock_guard);
            let killed = child.finish_bounded(Duration::from_secs(1));
            stop_stranded_scope(&unit, &expected_cgroup, killed);
            return Err(error);
        }
    };
    drop(listener);
    match reply {
        ScopeReply::Refused(reason) => {
            drop(conn);
            drop(sock_guard);
            let killed = child.finish_bounded(Duration::from_millis(500));
            stop_stranded_scope(&unit, &expected_cgroup, killed);
            anyhow::bail!("{reason}");
        }
        ScopeReply::Verified { memory, cgroup } => {
            drop(sock_guard);
            Ok(PreparedScope {
                sock: conn,
                child,
                dir_pin: spec.dir_pin,
                env: spec.env,
                admitted_boundary: launch_boundary,
                boundary: boundary_for_scope(cgroup, &memory, limit_bytes),
                memory,
            })
        }
    }
}

/// What can end the wait for a helper that hangs while it starts the command.
pub struct LaunchStop<'a> {
    pub wake: &'a OwnedFd,
    /// Watched until it is lost, which calls `client_lost` once.
    pub client: Option<&'a OwnedFd>,
    pub client_lost: &'a mut dyn FnMut(),
    pub requested: &'a mut dyn FnMut() -> bool,
    /// Set once by the first request and kept across helper messages.
    pub give_up: Option<Instant>,
}

/// If this fails, the command did not start.
fn send_go(sock: &OwnedFd, env: Option<&CallerEnv>) -> Result<()> {
    // Clear any handshake timeout before GO so a slow exec cannot release
    // the admission slot while the command is starting.
    set_socket_timeout(sock, Timeout::Recv, None)?;
    let mut go_packet = [GO];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    // Hand the environment to the helper rather than to systemd-run, which
    // needs the service's own to reach the user manager.
    let env_fd = env.map(|env| [env.as_fd()]);
    if let Some(fds) = &env_fd {
        go_packet[0] = GO_WITH_ENV;
        ensure!(
            control.push(SendAncillaryMessage::ScmRights(fds)),
            "Cannot pass the caller environment. Nothing started."
        );
    }
    net::sendmsg(
        sock,
        &[IoSlice::new(&go_packet)],
        &mut control,
        SendFlags::NOSIGNAL,
    )
    .context("Cede lost contact with the scope launcher before starting the command.")?;
    Ok(())
}

/// Wait until the helper answers. False means that someone asked to stop the job
/// and the helper still said nothing `LAUNCH_STOP_GRACE` later.
fn wait_for_launch(sock: &OwnedFd, stop: Option<&mut LaunchStop<'_>>) -> rustix::io::Result<bool> {
    let Some(stop) = stop else {
        return Ok(true);
    };
    loop {
        if stop.client.is_some_and(is_peer_disconnected) {
            stop.client = None;
            (stop.client_lost)();
        }
        if stop.give_up.is_none() && (stop.requested)() {
            stop.give_up = Some(Instant::now() + LAUNCH_STOP_GRACE);
        }
        let left = stop
            .give_up
            .map(|at| at.saturating_duration_since(Instant::now()));
        let timeout = left.map(|d| Timespec {
            tv_sec: i64::try_from(d.as_secs()).unwrap_or(1),
            tv_nsec: i64::from(d.subsec_nanos()),
        });
        let mut fds = Vec::with_capacity(3);
        fds.push(PollFd::new(sock, PollFlags::IN));
        if stop.give_up.is_none() {
            fds.push(PollFd::new(stop.wake, PollFlags::IN));
        }
        if let Some(client) = stop.client {
            fds.push(PollFd::new(client, PollFlags::empty()));
        }
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) if !fds[0].revents().is_empty() => return Ok(true),
            Ok(_) if left.is_some_and(|d| d.is_zero()) => return Ok(false),
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error),
        }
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
            admitted_boundary: None,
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
        let killed = self.child.finish_bounded(Duration::from_millis(500));
        stop_stranded_scope_for_cgroup(&self.boundary.cgroup, killed);
    }

    /// Start the command and wait until the helper has become it, or says why not.
    /// After an error, nobody knows whether the command ran.
    /// `stop` lets a service give up on a helper that hangs. The command may then
    /// still start, so the job counts as running and must be torn down.
    pub fn launch(self, mut stop: Option<&mut LaunchStop<'_>>) -> Result<ScopeOutcome> {
        if let Some((expected_cgroup, admitted)) = &self.admitted_boundary
            && let Err(error) = verify_admitted_boundary(expected_cgroup, admitted)
        {
            self.abort();
            return Ok(ScopeOutcome::LaunchFailed {
                message: format!("{error:#}"),
                recheck_memory: None,
            });
        }
        let child = self.child;
        let sock = self.sock;
        let dir_pin = self.dir_pin;
        let env = self.env;
        if let Err(error) = send_go(&sock, env.as_ref()) {
            return Ok(ScopeOutcome::LaunchFailed {
                message: format!("{error:#}"),
                recheck_memory: None,
            });
        }
        drop(env);
        let mut buf = vec![0u8; MAX_SCOPE_PACKET];
        let mut oom_warned = false;
        let read = loop {
            match wait_for_launch(&sock, stop.as_deref_mut()) {
                Ok(true) => {}
                Ok(false) => break Ok(0),
                Err(error) => break Err(error),
            }
            let read = rustix::io::read(&sock, &mut buf[..]);
            if let Ok(n) = read
                && n > 0
                && !oom_warned
                && let Ok(ScopeLaunchError::OomScoreWarning(detail)) =
                    serde_json::from_slice(&buf[..n])
            {
                oom_warned = true;
                warn_oom_score_adj_once(&detail);
                continue;
            }
            break read;
        };
        match read {
            Ok(0) => {
                // The CLOEXEC socket closed without an error packet: either exec
                // replaced the helper or an external signal ended it before exec.
                // Or the helper hangs and someone asked to stop the job.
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
                        Ok(ScopeLaunchError::OomScoreWarning(detail)) => (detail, None),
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
            // The launcher ended without reading GO, so it started nothing.
            Err(rustix::io::Errno::CONNRESET) => Ok(ScopeOutcome::LaunchFailed {
                message: "The scope launcher ended before it could start the command.".to_owned(),
                recheck_memory: None,
            }),
            Err(error) => {
                drop(sock);
                drop(dir_pin);
                // The service stops the whole job after this, so it must not wait for
                // the command to end by itself.
                if stop.is_none() {
                    let _ = child.into_inner().wait();
                }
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

/// Refuse if any fixed memory limit is new, tighter, loosened, or missing
/// compared with admission. Free memory is not part of this check.
fn check_fixed_limits_match(admitted: &[CallerLimit], current: &[GroupLimit]) -> Result<()> {
    for expected in admitted {
        let Some(live) = current.iter().find(|g| g.path == expected.path) else {
            anyhow::bail!(
                "The memory limit on {} changed before launch. Nothing started.",
                expected.path
            );
        };
        ensure!(
            live.max_bytes == expected.max_bytes && live.high_bytes == expected.high_bytes,
            "The memory limit on {} changed before launch. Nothing started.",
            expected.path
        );
    }
    for live in current {
        if !admitted.iter().any(|g| g.path == live.path) {
            anyhow::bail!(
                "The memory limit on {} changed before launch. Nothing started.",
                live.path
            );
        }
    }
    Ok(())
}

fn check_admitted_boundary(admitted: &[CallerLimit], current_limits: &[GroupLimit]) -> Result<()> {
    ensure!(
        admitted.iter().any(|g| g.max_bytes.is_some()),
        "Cede could not verify a finite memory limit before launch. Nothing started."
    );
    check_fixed_limits_match(admitted, current_limits)
}

fn verify_admitted_boundary(expected_cgroup: &str, admitted: &[CallerLimit]) -> Result<()> {
    let current_limits = read_limits_for_cgroup_path(expected_cgroup)?;
    check_admitted_boundary(admitted, &current_limits)
}

fn verify_scope_limits(req: &ScopeRequest, memory: &Memory, leaf: &str) -> Result<()> {
    ensure!(
        leaf == req.expected_cgroup,
        "Cede did not enter the requested scope {}. Nothing started.",
        req.expected_cgroup
    );
    let ancestors = if let Some(limit_bytes) = req.limit_bytes {
        let Some((innermost, rest)) = memory.limits.split_first() else {
            anyhow::bail!(
                "Cede could not verify a memory limit in the new scope. Nothing started."
            );
        };
        ensure!(
            innermost.path == leaf
                && innermost.high_bytes.is_none()
                && innermost.max_bytes.is_some_and(|m| {
                    m > 0
                        && m <= limit_bytes.get()
                        && (req.recheck_headroom
                            || req.requested_bytes.is_none_or(|r| m >= r.get()))
                }),
            "Cede could not verify the requested memory limit on {leaf}. Nothing started."
        );
        rest
    } else {
        &memory.limits[..]
    };
    let caller_refs: Vec<&str> = req
        .caller_limits
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    ensure!(
        preserves_all_limits(leaf, &caller_refs),
        "The new scope {leaf} left a bounded ancestor cgroup. Nothing started."
    );
    check_fixed_limits_match(&req.caller_limits, ancestors)?;
    for limit in &req.caller_limits {
        if let Some(max) = limit.swap_max_bytes {
            let path = Path::new("/sys/fs/cgroup").join(limit.path.trim_start_matches('/'));
            ensure!(
                parse_cgroup_limit_file(&path.join("memory.swap.max"))?
                    .is_some_and(|value| value <= max),
                "The work group swap limit changed on {}. Nothing started.",
                limit.path
            );
        }
    }
    Ok(())
}

fn verify_in_scope(req: &ScopeRequest) -> Result<(Memory, String)> {
    if let Some(limit_bytes) = req.limit_bytes {
        let leaf = current_cgroup_path()?;
        ensure!(
            leaf == req.expected_cgroup,
            "Cede did not enter the requested scope {}. Nothing started.",
            req.expected_cgroup
        );
        let max = Path::new("/sys/fs/cgroup")
            .join(leaf.trim_start_matches('/'))
            .join("memory.max");
        ensure!(
            parse_cgroup_limit_file(&max)?.is_some(),
            "systemd did not apply a finite memory limit for --limit-mib {} on {leaf}. Nothing started. Choose a smaller --limit-mib.",
            limit_bytes.get() / (1024 * 1024)
        );
    }
    let sample = memory_with_cgroup()?;
    let (memory, leaf) = (sample.memory, sample.cgroup);
    verify_scope_limits(req, &memory, &leaf)?;
    if req.limit_bytes.is_some() {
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

enum GoDecision {
    Abort,
    Go(Option<CallerEnv>),
}

/// Wait for permission to start. Returns `GoDecision::Abort` when the supervisor aborts.
fn receive_go(sock: &OwnedFd) -> Result<GoDecision> {
    let mut decision = [0u8; 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = net::recvmsg(
        sock,
        &mut [IoSliceMut::new(&mut decision)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    );
    if !received.is_ok_and(|msg| msg.bytes == decision.len()) {
        return Ok(GoDecision::Abort);
    }
    let env = match decision[0] {
        GO => None,
        GO_WITH_ENV => {
            let fd = match control.drain().next() {
                Some(RecvAncillaryMessage::ScmRights(mut fds)) => fds.next(),
                _ => None,
            };
            let fd = fd.context("The scope launcher did not receive the caller environment.")?;
            Some(CallerEnv::from_fd(fd)?)
        }
        _ => return Ok(GoDecision::Abort),
    };
    Ok(GoDecision::Go(env))
}

fn recheck_before_exec(req: &ScopeRequest) -> std::result::Result<(), Vec<u8>> {
    let (mut verified_memory, leaf) =
        verify_in_scope(req).map_err(|error| format!("{error:#}").into_bytes())?;
    let Some(requested) = req.requested_bytes else {
        return Ok(());
    };
    if req.recheck_headroom {
        let boundary = boundary_for_scope(leaf, &verified_memory, req.limit_bytes);
        verified_memory.apply_reservation(Reserved::default(), Some(&boundary));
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
            return Err(payload);
        }
    }
    Ok(())
}

fn build_command(
    program: &OsStr,
    args: &[OsString],
    env: Option<&CallerEnv>,
) -> Result<(Command, Option<Settings>)> {
    let mut command = Command::new(program);
    // Unpack the environment only now, so the copy does not count against the
    // memory check before it.
    let settings = if let Some((settings, vars)) = env.map(CallerEnv::unpack).transpose()? {
        command.env_clear().envs(vars);
        Some(settings)
    } else {
        command.envs(disk_temp_dir());
        None
    };
    command.env_remove(SCOPE_SOCK_ENV).args(args);
    Ok((command, settings))
}

/// Become the command, or stay as its parent if its exit must be recorded.
/// Dropping `sock` tells the service that the command has started.
fn run_command(
    (mut command, settings): (Command, Option<Settings>),
    sock: &mut Option<OwnedFd>,
    exit_file: Option<&[u8]>,
    keep_output: Option<(u32, u64)>,
    oom_score_before: Option<i32>,
) -> std::io::Result<u8> {
    match exit_file {
        Some(path) => job_exit::run_as_parent(
            command,
            settings.as_ref(),
            Path::new(OsStr::from_bytes(path)),
            keep_output,
            oom_score_before,
            || drop(sock.take()),
        ),
        None => Err(command.exec()),
    }
}

fn oom_score_adj_path() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("CEDE_TEST_OOM_SCORE_ADJ_PATH") {
        return PathBuf::from(path);
    }
    PathBuf::from("/proc/self/oom_score_adj")
}

fn write_oom_score_adj_at(path: &Path, value: i32) -> Result<()> {
    let mut file = fs::File::options().write(true).truncate(true).open(path)?;
    file.write_all(format!("{value}\n").as_bytes())?;
    Ok(())
}

pub(super) fn write_oom_score_adj(value: i32) -> Result<()> {
    write_oom_score_adj_at(&oom_score_adj_path(), value)
}

fn raise_oom_score_adj_at(path: &Path) -> Result<Option<i32>> {
    let current = fs::read_to_string(path)?.trim().parse::<i32>()?;
    if current >= JOB_OOM_SCORE_ADJ {
        return Ok(None);
    }
    write_oom_score_adj_at(path, JOB_OOM_SCORE_ADJ)?;
    Ok(Some(current))
}

fn warn_oom_score_adj_once(detail: &str) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        crate::stderr::write_line(format_args!(
            "cede: Could not raise oom_score_adj to {JOB_OOM_SCORE_ADJ}. Starting the command anyway. {detail}"
        ));
    }
}

pub(super) fn spawn_with_oom_score_adj(command: &mut Command) -> std::io::Result<Child> {
    let path = oom_score_adj_path();
    let prev = raise_oom_score_adj_at(&path)
        .inspect_err(|e| warn_oom_score_adj_once(&format!("{e:#}")))
        .ok()
        .flatten();
    let spawned = command.spawn();
    if let Some(prev) = prev
        && let Err(error) = write_oom_score_adj_at(&path, prev)
    {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            crate::stderr::write_line(format_args!(
                "cede: Could not restore oom_score_adj to {prev}. {error:#}"
            ));
        }
    }
    spawned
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
    let (count, full_len) = net::recv(&sock, &mut buf[..], RecvFlags::TRUNC)
        .context("Cede did not receive the scope verification request.")?;
    ensure!(
        count > 0,
        "Cede received an empty scope verification request."
    );
    ensure!(
        full_len <= buf.len(),
        "The scoped launch request exceeds 128 KiB. Nothing started."
    );
    let req = decode_scope_request(&buf[..count])?;

    let reply = match verify_in_scope(&req) {
        Ok((memory, cgroup)) => ScopeReply::Verified { memory, cgroup },
        Err(error) => {
            let msg = serde_json::to_vec(&ScopeReply::Refused(format!("{error:#}")))?;
            if msg.len() <= MAX_SCOPE_PACKET {
                let _ = net::send(&sock, &msg, SendFlags::NOSIGNAL);
            }
            return Ok(1);
        }
    };
    let encoded = serde_json::to_vec(&reply)?;
    ensure!(
        encoded.len() <= MAX_SCOPE_PACKET,
        "The scope verification reply exceeds 128 KiB. Nothing started."
    );
    net::send(&sock, &encoded, SendFlags::NOSIGNAL)?;
    // Wait without a timeout for GO or ABORT so a slow receipt sync cannot
    // make the helper exit early after the supervisor writes uncollected.
    set_socket_timeout(&sock, Timeout::Recv, None)?;

    let env = match receive_go(&sock) {
        Ok(GoDecision::Go(env)) => env,
        Ok(GoDecision::Abort) => return Ok(0),
        Err(error) => {
            let _ = net::send(&sock, format!("{error:#}").as_bytes(), SendFlags::NOSIGNAL);
            return Ok(1);
        }
    };

    start_command(sock, &req, env)
}

/// Check once more, then become the command or its parent.
fn start_command(sock: OwnedFd, req: &ScopeRequest, env: Option<CallerEnv>) -> Result<u8> {
    // Reverify the boundary right before exec so a moved cgroup or loosened
    // limit cannot slip past enforcement. Direct runs also recheck free memory;
    // service jobs already hold a scheduler reservation and check only fixed limits.
    if let Err(payload) = recheck_before_exec(req) {
        let _ = net::send(&sock, &payload, SendFlags::NOSIGNAL);
        return Ok(1);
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
    let raised = raise_oom_score_adj_at(&oom_score_adj_path());
    if let Err(error) = &raised
        && let Ok(payload) =
            serde_json::to_vec(&ScopeLaunchError::OomScoreWarning(format!("{error:#}")))
        && payload.len() <= MAX_SCOPE_PACKET
    {
        let _ = net::send(&sock, &payload, SendFlags::NOSIGNAL);
    }
    // Stand in for a helper that hangs on a dead network mount.
    #[cfg(debug_assertions)]
    if let Some(hold) = std::env::var_os("CEDE_TEST_LAUNCH_HOLD") {
        while Path::new(&hold).exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let mut sock = Some(sock);
    let run = build_command(&program, &args, env.as_ref()).and_then(|command| {
        drop(env);
        run_command(
            command,
            &mut sock,
            req.exit_file.as_deref(),
            req.keep_output,
            raised.ok().flatten(),
        )
        .map_err(Into::into)
    });
    run.or_else(|error| {
        // Without the socket the command has started, so this is no launch failure.
        let Some(sock) = sock else { return Err(error) };
        let _ = net::send(&sock, format!("{error:#}").as_bytes(), SendFlags::NOSIGNAL);
        Ok(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::GroupLimit;

    #[test]
    fn raise_and_restore_oom_score_adj_never_lowers_or_creates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oom_score_adj");
        fs::write(&path, "200\n").unwrap();
        assert_eq!(raise_oom_score_adj_at(&path).unwrap(), Some(200));
        assert_eq!(fs::read_to_string(&path).unwrap(), "1000\n");
        write_oom_score_adj_at(&path, 200).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "200\n");
        for val in ["1000\n", "1001\n"] {
            fs::write(&path, val).unwrap();
            assert_eq!(raise_oom_score_adj_at(&path).unwrap(), None);
            assert_eq!(fs::read_to_string(&path).unwrap(), val);
        }
        fs::write(&path, "bad\n").unwrap();
        assert!(raise_oom_score_adj_at(&path).is_err());
        let missing = dir.path().join("missing");
        assert!(raise_oom_score_adj_at(&missing).is_err());
        assert!(write_oom_score_adj_at(&missing, 200).is_err());
        assert!(!missing.exists());
    }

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

    fn test_spec(dir: Option<&[u8]>, program: &[u8], args: &[&[u8]]) -> LaunchSpec {
        LaunchSpec {
            dir: dir.map(|d| PathBuf::from(OsStr::from_bytes(d))),
            dir_pin: None,
            program: OsStr::from_bytes(program).to_os_string(),
            args: args
                .iter()
                .map(|a| OsStr::from_bytes(a).to_os_string())
                .collect(),
            env: None,
            exit_file: None,
            keep_output: None,
            stdio: None,
            limit_bytes: NonZeroU64::new(32 * 1024 * 1024),
            wait_ms: 0,
            stop_on_disconnect: false,
            label: None,
            vm: false,
        }
    }

    #[test]
    fn scope_request_roundtrips_compact_arbitrary_bytes_and_empty_args() {
        let cgroup = "/user.slice/user-1000.slice/user@1000.service/app.slice/cede-00000000-0000-0000-0000-000000000000.scope";
        let limits = vec![CallerLimit {
            path: "/user.slice/user-1000.slice/user@1000.service/app.slice".to_owned(),
            max_bytes: Some(128 * 1024 * 1024),
            high_bytes: Some(64 * 1024 * 1024),
            swap_max_bytes: None,
        }];

        // Dummy refusal request: no dir, empty program, no args.
        let dummy = test_spec(None, b"", &[]);
        let encoded_dummy =
            encode_scope_request(cgroup, dummy.limit_bytes, None, false, &limits, &dummy)
                .expect("encode dummy");
        let decoded_dummy = decode_scope_request(&encoded_dummy).expect("decode dummy");
        assert!(!decoded_dummy.recheck_headroom);
        assert!(decoded_dummy.dir.is_none());
        assert_eq!(decoded_dummy.program, b"");
        assert_eq!(decoded_dummy.args, Vec::<Vec<u8>>::new());

        // Non-UTF-8 bytes in dir, program, and args, including trailing empty arg.
        let raw_dir = b"/tmp/dir-\xff\xfe\x80";
        let raw_prog = b"/bin/cmd-\xfe\x01";
        let raw_arg = vec![0xffu8; 65_000];
        let spec = test_spec(Some(raw_dir), raw_prog, &[&raw_arg, b"", b"tail", b""]);
        let encoded = encode_scope_request(
            cgroup,
            spec.limit_bytes,
            NonZeroU64::new(1024 * 1024),
            true,
            &limits,
            &spec,
        )
        .expect("65 KiB non-UTF-8 payload must fit in 128 KiB scope packet");
        assert!(encoded.len() < 70 * 1024, "encoded len {}", encoded.len());
        let decoded = decode_scope_request(&encoded).expect("decode raw bytes");
        assert!(decoded.recheck_headroom);
        assert_eq!(decoded.expected_cgroup, cgroup);
        assert_eq!(decoded.dir.as_deref(), Some(raw_dir.as_slice()));
        assert_eq!(decoded.program, raw_prog);
        assert_eq!(decoded.args.len(), 4);
        assert_eq!(decoded.args[0], raw_arg);
        assert_eq!(decoded.args[1], b"");
        assert_eq!(decoded.args[2], b"tail");
        assert_eq!(decoded.args[3], b"");

        // 65,000 empty arguments fit in a 64 KiB service packet and must fit here too.
        let empty_args = vec![OsString::new(); 65_000];
        let many_empty = LaunchSpec {
            dir: Some(PathBuf::from("/")),
            dir_pin: None,
            program: OsString::from("true"),
            args: empty_args,
            env: None,
            exit_file: None,
            keep_output: None,
            stdio: None,
            limit_bytes: None,
            wait_ms: 0,
            stop_on_disconnect: false,
            label: None,
            vm: false,
        };
        let encoded_empty = encode_scope_request(
            cgroup,
            None,
            NonZeroU64::new(1024 * 1024),
            false,
            &limits,
            &many_empty,
        )
        .expect("65,000 empty args must fit");
        let decoded_empty = decode_scope_request(&encoded_empty).expect("decode empty args");
        assert_eq!(decoded_empty.args.len(), 65_000);
        assert!(decoded_empty.args.iter().all(Vec::is_empty));
    }

    #[test]
    fn scope_request_enforces_size_nul_and_truncation_bounds() {
        let cgroup = "/user.slice/user-1000.slice/user@1000.service/app.slice/cede-00000000-0000-0000-0000-000000000000.scope";
        let too_big = vec![b'x'; MAX_SCOPE_PACKET];
        let spec = test_spec(None, b"echo", &[&too_big]);
        let err = encode_scope_request(cgroup, None, None, false, &[], &spec).unwrap_err();
        assert!(err.to_string().contains("exceeds 128 KiB"), "{err}");

        for bad in [
            test_spec(Some(b"/bad\0dir"), b"echo", &[]),
            test_spec(None, b"bad\0cmd", &[]),
            test_spec(None, b"echo", &[b"bad\0arg"]),
        ] {
            let err = encode_scope_request(cgroup, None, None, false, &[], &bad).unwrap_err();
            assert!(err.to_string().contains("NUL byte"), "{err}");
        }

        assert!(decode_scope_request(b"").is_err());
        assert!(decode_scope_request(b"{}").is_err());
        let missing_cmd = serde_json::to_vec(&ScopeRequestHeader {
            expected_cgroup: cgroup.to_owned(),
            limit_bytes: None,
            requested_bytes: None,
            recheck_headroom: false,
            caller_limits: Vec::new(),
            has_dir: true,
            dir_identity: None,
            exit_file: None,
            keep_output: None,
        })
        .unwrap();
        let mut only_dir = missing_cmd;
        only_dir.push(0);
        only_dir.extend_from_slice(b"/tmp");
        assert!(decode_scope_request(&only_dir).is_err());
    }

    #[test]
    fn admitted_fixed_limits_refuse_new_tighter_missing_or_loosened_and_ignore_free_memory() {
        const MIB: u64 = 1024 * 1024;
        let slice = "/user.slice/app-test.slice";
        let svc_scope = "/user.slice/app-test.slice/cede-serve.scope";
        let leaf = "/user.slice/app-test.slice/cede-00000000-0000-0000-0000-000000000000.scope";
        let gl = |path: &str, max: Option<u64>, high: Option<u64>, cur: u64| GroupLimit {
            path: path.to_owned(),
            max_bytes: max,
            high_bytes: high,
            current_bytes: cur,
            reclaimable_bytes: Some(0),
        };
        let admitted_limits = vec![gl(slice, Some(128 * MIB), None, 8 * MIB)];
        let caller_entries = verify_caller_limits(leaf, admitted_limits, None).unwrap();
        let spec = test_spec(None, b"true", &[]);
        let encoded = encode_scope_request(
            leaf,
            NonZeroU64::new(256 * MIB),
            NonZeroU64::new(32 * MIB),
            false,
            &caller_entries,
            &spec,
        )
        .unwrap();
        let req = decode_scope_request(&encoded).unwrap();
        let scope_leaf = gl(leaf, Some(256 * MIB), None, 2 * MIB);
        let make_mem = |limits: Vec<GroupLimit>, ceiling: u64, free: u64| Memory {
            total_memory_bytes: Some(1024 * MIB),
            available_bytes: 512 * MIB,
            reserve_bytes: 64 * MIB,
            inherited_limit: ceiling,
            cgroup_free_bytes: free,
            reserved_bytes: 0,
            reserved_used_bytes: 0,
            vms: None,
            headroom_bytes: free,
            binding_limit: None,
            static_limit: None,
            limits,
        };

        // A limit that appears on the admission cgroup after admission must refuse launch.
        let own_scope_limit = vec![
            gl(svc_scope, Some(24 * MIB), None, 4 * MIB),
            gl(slice, Some(128 * MIB), None, 8 * MIB),
        ];
        let err = check_admitted_boundary(&caller_entries, &own_scope_limit).unwrap_err();
        assert!(err.to_string().contains(svc_scope), "{err}");

        // Missing, tighter, new-high, and loosened ancestor limits must all refuse.
        for bad in [
            vec![],
            vec![gl(slice, Some(64 * MIB), None, 8 * MIB)],
            vec![gl(slice, Some(128 * MIB), Some(64 * MIB), 8 * MIB)],
            vec![gl(slice, Some(256 * MIB), None, 8 * MIB)],
        ] {
            assert!(check_admitted_boundary(&caller_entries, &bad).is_err());
            let mut scope_limits = vec![scope_leaf.clone()];
            scope_limits.extend(bad);
            let mem = make_mem(scope_limits, 128 * MIB, 64 * MIB);
            assert!(verify_scope_limits(&req, &mem, leaf).is_err());
        }

        // Unchanged fixed limits pass even when free memory drops below the 32 MiB request.
        let short_slice = vec![gl(slice, Some(128 * MIB), None, 118 * MIB)];
        check_admitted_boundary(&caller_entries, &short_slice).unwrap();
        let short_mem = make_mem(
            vec![scope_leaf, short_slice[0].clone()],
            128 * MIB,
            10 * MIB,
        );
        verify_scope_limits(&req, &short_mem, leaf).unwrap();
    }
}

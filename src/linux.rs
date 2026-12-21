pub mod reservations;
pub mod scope;
pub mod service;

use crate::{
    receipt::{Boundary, GroupLimit, Memory, Outcome, Reason, Receipt, effective_limits},
    view::{
        ActionPermission, DoctorReport, ServiceHealth, StatusReport, WorkloadState, WorkloadView,
    },
};
use anyhow::{Context, Result, ensure};
use cede::{Budget, Decision};
use reservations::Reservations;
use rustix::process::getuid;
use std::{
    ffi::OsString,
    fs::{self, File, TryLockError},
    num::NonZeroU64,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt},
            process::ExitStatusExt,
        },
    },
    path::{Component, Path, PathBuf},
    process::{Command, ExitStatus},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

pub struct LaunchSpec {
    pub dir: Option<PathBuf>,
    pub program: OsString,
    pub args: Vec<OsString>,
    pub stdio: Option<(OwnedFd, OwnedFd, OwnedFd)>,
    pub limit_bytes: Option<NonZeroU64>,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn hostname() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned())
}

pub(super) fn read_limits_for_cgroup_path(cgroup_path: &str) -> Result<Vec<GroupLimit>> {
    let relative = cgroup_path
        .strip_prefix('/')
        .context("invalid cgroup path")?;
    ensure!(
        !relative.is_empty()
            && Path::new(relative)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "cgroup outside visible hierarchy"
    );
    let root = Path::new("/sys/fs/cgroup");
    let leaf = root.join(relative);
    let mut limits = Vec::new();
    // A parent may be tighter, or siblings may already be consuming its budget.
    for dir in leaf.ancestors().take_while(|p| *p != root) {
        let max = fs::read_to_string(dir.join("memory.max"))
            .context("cannot verify memory controller")?;
        if max.trim() == "max" {
            continue;
        }
        let limit = max.trim().parse::<u64>()?;
        let current = fs::read_to_string(dir.join("memory.current"))?
            .trim()
            .parse::<u64>()?;
        limits.push(GroupLimit {
            path: format!("/{}", dir.strip_prefix(root)?.display()),
            max_bytes: limit,
            current_bytes: current,
        });
    }
    Ok(limits)
}

fn read_cgroup_limits() -> Result<(String, Vec<GroupLimit>)> {
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|s| s.strip_prefix("0::/"))
        .context("no unified cgroup v2 membership")?;
    let cgroup_path = format!("/{relative}");
    let limits = read_limits_for_cgroup_path(&cgroup_path)?;
    Ok((cgroup_path, limits))
}

fn memory_with_cgroup() -> Result<(Memory, String)> {
    let info = fs::read_to_string("/proc/meminfo")?;
    let bytes = |key: &str| -> Result<u64> {
        let line = info
            .lines()
            .find_map(|s| s.strip_prefix(key))
            .context("missing memory reading")?;
        let kib = line
            .trim()
            .strip_suffix(" kB")
            .context("unexpected memory unit")?
            .parse::<u64>()?;
        kib.checked_mul(1024).context("memory reading overflow")
    };
    let available_bytes = bytes("MemAvailable:")?;
    let reserve_bytes = bytes("MemTotal:")? / 100 * 15;
    let (cgroup, limits) = read_cgroup_limits()?;
    let (ceiling_bytes, cgroup_free_bytes) = effective_limits(&limits).context(
        "Cede found no memory limit. Pass --limit-mib or run this command in a bounded cgroup v2 scope.",
    )?;
    let budget = Budget {
        available_bytes,
        reserve_bytes,
        cgroup_free_bytes,
        shared_free_bytes: None,
        reserved_bytes: 0,
    };
    Ok((
        Memory {
            available_bytes,
            reserve_bytes,
            inherited_limit: ceiling_bytes,
            limits,
            cgroup_free_bytes,
            reserved_bytes: 0,
            headroom_bytes: budget.headroom(),
        },
        cgroup,
    ))
}

fn memory() -> Result<Memory> {
    Ok(memory_with_cgroup()?.0)
}

const MAX_RECEIPTS: usize = 256;

fn receipt_files(state: &Path) -> Result<Vec<(SystemTime, PathBuf, Uuid)>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(state)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(id) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|name| Uuid::parse_str(name).ok())
        {
            ensure!(
                entry.file_type()?.is_file(),
                "Expected a regular receipt file."
            );
            entries.push((entry.metadata()?.modified()?, path, id));
        }
    }
    entries.sort_unstable();
    Ok(entries)
}

fn save(state: &Path, receipt: &Receipt) -> Result<()> {
    receipt.validate(receipt.id)?;
    let directory = File::open(state)?;
    directory.lock()?;
    let target = state.join(format!("{}.json", receipt.id));
    if !target.try_exists()? {
        let entries = receipt_files(state)?;
        let mut remaining = entries.len();
        for (_, path, id) in entries {
            if remaining < MAX_RECEIPTS {
                break;
            }
            let old: Receipt = serde_json::from_slice(&fs::read(&path)?)?;
            if old.validate(id).is_ok() && !matches!(old.outcome, Outcome::Uncollected) {
                fs::remove_file(path)?;
                remaining -= 1;
            }
        }
        ensure!(
            remaining < MAX_RECEIPTS,
            "Unresolved attempts fill the receipt store. Inspect them before you retry."
        );
    }
    let mut tmp = tempfile::NamedTempFile::new_in(state)?;
    serde_json::to_writer(&mut tmp, receipt)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target)?;
    directory.sync_all()?;
    Ok(())
}

fn prepare(state: &Path) -> Result<()> {
    let uid = getuid().as_raw();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state)?;
    let meta = state.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700,
        "The state directory must belong to you and have mode 0700."
    );
    Ok(())
}

pub fn run(
    state: &Path,
    requested_bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    args: &[OsString],
) -> Result<u8> {
    prepare(state)?;
    let (program, rest) = args.split_first().context("missing command")?;
    let spec = LaunchSpec {
        dir: None,
        program: program.clone(),
        args: rest.to_vec(),
        stdio: None,
        limit_bytes,
    };
    supervise(state, requested_bytes, spec, None, |receipt| {
        eprintln!("cede: receipt {}", receipt.id);
        if matches!(receipt.outcome, Outcome::Deferred { .. }) {
            eprintln!("{receipt}");
        }
    })
}

pub struct ServiceContext<'a> {
    pub reservations: &'a Reservations,
    pub peer: Option<(u32, u64)>,
}

fn outcome_from_status(status: ExitStatus) -> Result<(Outcome, u8)> {
    if let Some(code) = status.code() {
        let code = u8::try_from(code)?;
        Ok((Outcome::Exited { code }, code))
    } else {
        let signal = status.signal().context("missing signal")?;
        Ok((Outcome::Signaled { signal }, u8::try_from(128 + signal)?))
    }
}

fn decision_outcome(decision: Decision) -> Outcome {
    match decision {
        Decision::Busy => Outcome::Deferred {
            reason: Reason::Busy,
        },
        Decision::InsufficientMemory => Outcome::Deferred {
            reason: Reason::Memory,
        },
        Decision::Admit => Outcome::Uncollected,
    }
}

fn finish_receipt(state: &Path, receipt: &mut Receipt, status: ExitStatus) -> Result<u8> {
    let (outcome, exit) = outcome_from_status(status)?;
    receipt.outcome = outcome;
    receipt.recorded_at_unix_ms = now()?;
    save(state, receipt)
        .context("The command ran. Cede could not save the result. Check before you retry.")?;
    Ok(exit)
}

struct SlotLock {
    file: File,
    free: bool,
}

fn build_receipt(
    id: Uuid,
    requested_bytes: NonZeroU64,
    memory: Memory,
    boundary: Boundary,
    free: bool,
) -> Result<Receipt> {
    let sampled_at_unix_ms = now()?;
    let outcome = decision_outcome(memory.budget(Some(&boundary)).decide(requested_bytes, free));
    Ok(Receipt {
        schema: 3,
        id,
        uid: getuid().as_raw(),
        host: fs::read_to_string("/proc/sys/kernel/hostname")?
            .trim()
            .to_owned(),
        sampled_at_unix_ms,
        recorded_at_unix_ms: sampled_at_unix_ms,
        requested_bytes,
        memory,
        boundary: Some(boundary),
        outcome,
    })
}

fn supervise_scoped(
    state: &Path,
    requested_bytes: NonZeroU64,
    limit_bytes: NonZeroU64,
    slot: SlotLock,
    spec: LaunchSpec,
    service: Option<&ServiceContext<'_>>,
    announce: impl FnOnce(&Receipt),
) -> Result<u8> {
    let id = Uuid::new_v4();
    let guard = if let Some(ctx) = service {
        let (pre_memory, caller_cgroup, guard) = ctx.reservations.try_admit(
            id,
            ctx.peer,
            requested_bytes,
            slot.free,
            memory_with_cgroup,
            None,
        )?;
        if guard.is_none() {
            let leaf_limited = pre_memory
                .limits
                .first()
                .is_some_and(|g| g.path == caller_cgroup);
            let receipt = build_receipt(
                id,
                requested_bytes,
                pre_memory,
                Boundary::inherited(caller_cgroup, leaf_limited),
                slot.free,
            )?;
            save(state, &receipt)
                .context("Cede could not save the receipt. The command did not start.")?;
            announce(&receipt);
            return Ok(75);
        }
        guard
    } else {
        None
    };

    let mut prepared = scope::prepare(state, id, limit_bytes, spec)?;
    if let Some(ctx) = service {
        ctx.reservations.refresh_scoped(
            id,
            requested_bytes,
            &mut prepared.memory,
            &prepared.boundary,
        )?;
    }
    let mut receipt = build_receipt(
        id,
        requested_bytes,
        prepared.memory.clone(),
        prepared.boundary.clone(),
        slot.free,
    )?;
    if let Err(error) = save(state, &receipt) {
        prepared.abort();
        return Err(error).context("Cede could not save the receipt. The command did not start.");
    }
    announce(&receipt);
    if let Outcome::Deferred { .. } = receipt.outcome {
        prepared.abort();
        if let Some(g) = guard {
            g.release();
        }
        return Ok(75);
    }
    if let Some(ctx) = service {
        ctx.reservations.set_boundary(
            id,
            prepared.boundary.clone(),
            prepared.memory.limits.clone(),
        )?;
        ctx.reservations.register_pid(id, prepared.child_pid())?;
    }
    let status = match prepared.launch_and_wait() {
        Ok(scope::ScopeOutcome::Exited(status)) => status,
        Ok(scope::ScopeOutcome::LaunchFailed(message)) => {
            if let Some(ref g) = guard {
                g.clear_pid();
            }
            receipt.outcome = Outcome::LaunchFailed;
            receipt.recorded_at_unix_ms = now()?;
            save(state, &receipt)?;
            if let Some(g) = guard {
                g.release();
            }
            return Err(anyhow::anyhow!(message)).context("Cede could not launch the command.");
        }
        Err(error) => {
            if let Some(g) = guard {
                g.keep_reserved(slot.file);
            }
            return Err(error);
        }
    };
    if let Some(ref g) = guard {
        g.clear_pid();
    }
    let exit = finish_receipt(state, &mut receipt, status);
    if let Some(g) = guard {
        g.release();
    }
    exit
}

fn supervise(
    state: &Path,
    requested_bytes: NonZeroU64,
    spec: LaunchSpec,
    service: Option<&ServiceContext<'_>>,
    announce: impl FnOnce(&Receipt),
) -> Result<u8> {
    // Direct launches take an exclusive lock on foreground.lock. Service
    // launches take a shared lock and serialize capacity through Reservations.
    let file = File::options()
        .create(true)
        .append(true)
        .open(state.join("foreground.lock"))?;
    let lock_result = if service.is_some() {
        file.try_lock_shared()
    } else {
        file.try_lock()
    };
    let free = match lock_result {
        Ok(()) => true,
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(e)) => return Err(e.into()),
    };
    let slot = SlotLock { file, free };
    if let Some(limit_bytes) = spec.limit_bytes {
        return supervise_scoped(
            state,
            requested_bytes,
            limit_bytes,
            slot,
            spec,
            service,
            announce,
        );
    }

    let id = Uuid::new_v4();
    let (memory, cgroup, guard) = if let Some(ctx) = service {
        ctx.reservations.try_admit(
            id,
            ctx.peer,
            requested_bytes,
            slot.free,
            memory_with_cgroup,
            None,
        )?
    } else {
        let (memory, cgroup) = memory_with_cgroup()?;
        (memory, cgroup, None)
    };
    let leaf_limited = memory.limits.first().is_some_and(|g| g.path == cgroup);
    let boundary = Boundary::inherited(cgroup, leaf_limited);
    let limits_snapshot = memory.limits.clone();
    let mut receipt = build_receipt(id, requested_bytes, memory, boundary.clone(), slot.free)?;
    save(state, &receipt).context("Cede could not save the receipt. The command did not start.")?;
    announce(&receipt);
    if let Outcome::Deferred { .. } = receipt.outcome {
        return Ok(75);
    }
    if let Some(ctx) = service {
        ctx.reservations
            .set_boundary(id, boundary, limits_snapshot)?;
    }

    let mut command = Command::new(&spec.program);
    command.args(&spec.args);
    if let Some(dir) = &spec.dir {
        command.current_dir(dir);
    }
    if let Some((input, output, error)) = spec.stdio {
        command.stdin(input).stdout(output).stderr(error);
    }
    // Close any stream descriptors owned by Command right after spawn so the
    // service does not keep child pipes open while waiting for exit.
    let spawned = if let Some(ctx) = service {
        ctx.reservations.spawn_and_register(id, command)?
    } else {
        let res = command.spawn();
        drop(command);
        res
    };
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            receipt.outcome = Outcome::LaunchFailed;
            receipt.recorded_at_unix_ms = now()?;
            save(state, &receipt)?;
            if let Some(g) = guard {
                g.release();
            }
            return Err(error).context("Cede could not launch the command.");
        }
    };
    let status = match child.wait() {
        Ok(status) => status,
        Err(error) => {
            if let Some(g) = guard {
                g.keep_reserved(slot.file);
            }
            return Err(error)
                .context("Cede lost the exit status. Check the command before you retry.");
        }
    };
    if let Some(ref g) = guard {
        g.clear_pid();
    }
    let exit = finish_receipt(state, &mut receipt, status);
    if let Some(g) = guard {
        g.release();
    }
    exit
}

pub(super) struct ReceiptScan {
    pub(super) unresolved: Vec<Receipt>,
    pub(super) latest_ms: u64,
    pub(super) ok: bool,
    pub(super) error: Option<String>,
}

pub(super) fn scan_receipts(state: &Path) -> ReceiptScan {
    let entries = match receipt_files(state) {
        Ok(entries) => entries,
        Err(error) => {
            return ReceiptScan {
                unresolved: Vec::new(),
                latest_ms: 0,
                ok: false,
                error: Some(format!("{error:#}")),
            };
        }
    };
    let mut unresolved = Vec::new();
    let mut latest_ms = 0u64;
    let mut first_error = None;
    for (_, path, id) in entries {
        let parsed = fs::read(&path)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| Ok(serde_json::from_slice::<Receipt>(&bytes)?))
            .and_then(|saved| {
                saved.validate(id)?;
                Ok(saved)
            });
        match parsed {
            Ok(saved) => {
                latest_ms = latest_ms.max(saved.recorded_at_unix_ms);
                if matches!(saved.outcome, Outcome::Uncollected) {
                    unresolved.push(saved);
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(format!("Receipt {id} could not be validated. {error:#}"));
                }
            }
        }
    }
    ReceiptScan {
        unresolved,
        latest_ms,
        ok: first_error.is_none(),
        error: first_error,
    }
}

pub fn status(state: &Path) -> Result<StatusReport> {
    if let Some(report) = service::query_status(state)? {
        return Ok(report);
    }
    let uid = getuid().as_raw();
    let host = hostname()?;
    let scan = scan_receipts(state);
    let workloads = scan
        .unresolved
        .into_iter()
        .map(|saved| WorkloadView {
            id: saved.id,
            host: saved.host,
            actor: saved.uid,
            observed_at_unix_ms: saved.recorded_at_unix_ms,
            stale: true,
            state: WorkloadState::Unknown,
            permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
            requested_bytes: saved.requested_bytes,
            enforced_limits: saved.memory.limits,
            boundary: saved.boundary,
            pid: None,
            start_time_ticks: None,
            outcome: Some(saved.outcome),
        })
        .collect();
    Ok(StatusReport {
        host,
        actor: Some(uid),
        observed_at_unix_ms: scan.latest_ms,
        stale: true,
        service_state: ServiceHealth::Stopped,
        service_cgroup: None,
        enforced_limits: Vec::new(),
        total_reserved_bytes: 0,
        receipt_scan_ok: scan.ok,
        receipt_scan_error: scan.error,
        permissions: vec![
            ActionPermission::Doctor,
            ActionPermission::Status,
            ActionPermission::Inspect,
            ActionPermission::Explain,
        ],
        workloads,
    })
}

pub fn doctor(state: &Path) -> Result<DoctorReport> {
    let uid = getuid().as_raw();
    let host = hostname()?;
    let observed_at_unix_ms = now()?;
    let state_dir_ok = state
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700);
    let (cgroup, memory_controller_ok, swap_controller_ok, enforced_limits) =
        match read_cgroup_limits() {
            Ok((cg, limits)) => {
                let swap_path = Path::new("/sys/fs/cgroup")
                    .join(cg.trim_start_matches('/'))
                    .join("memory.swap.max");
                let swap_ok = swap_path.try_exists().unwrap_or(false)
                    || !scope::host_has_swap().unwrap_or(true);
                (Some(cg), true, swap_ok, limits)
            }
            Err(_) => (None, false, false, Vec::new()),
        };
    let systemd_user_ok = Command::new("systemd-run")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
        && Command::new("systemctl")
            .args(["--user", "show", "--property=Version"])
            .output()
            .is_ok_and(|out| out.status.success());
    let (service_state, cancel_authorized) = service::ping_service(state);
    let scan = scan_receipts(state);
    let mut permissions = vec![
        ActionPermission::Doctor,
        ActionPermission::Status,
        ActionPermission::Inspect,
        ActionPermission::Explain,
    ];
    if service_state == ServiceHealth::Running && cancel_authorized {
        permissions.push(ActionPermission::Cancel);
    }
    Ok(DoctorReport {
        host,
        actor: Some(uid),
        observed_at_unix_ms,
        stale: service_state == ServiceHealth::Unreachable,
        platform: "linux".to_owned(),
        state_dir: state.display().to_string(),
        state_dir_ok,
        cgroup,
        memory_controller_ok,
        swap_controller_ok,
        systemd_user_ok,
        service_state,
        enforced_limits,
        receipt_scan_ok: scan.ok,
        receipt_scan_error: scan.error,
        unresolved_receipts: scan.unresolved.into_iter().map(|r| r.id).collect(),
        permissions,
    })
}

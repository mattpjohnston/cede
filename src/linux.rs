pub mod caller;
pub mod cgroup;
pub mod reservations;
pub mod scope;
pub mod service;
mod usage;

use crate::{
    receipt::{
        BindingLimit, Boundary, BoundaryKind, CURRENT_SCHEMA, GroupLimit, MAX_RECEIPTS, Memory,
        Outcome, Reason, Receipt, Reserved, UnsupportedSchema, WaitRecord, WaitResolution,
        effective_limits, now_unix_ms, read_receipt_file, receipt_files, scan_receipts,
    },
    view::{ActionPermission, DoctorReport, ServiceHealth, StatusReport},
};
use anyhow::{Context, Result, ensure};
use caller::{Caller, CallerEnv};
use cede::{Decision, StaticLimits, is_same_or_descendant_limit, preserves_all_limits};
use cgroup::{JobCgroup, poll_timeout};
use reservations::{AdmitOutcome, QueueAnnouncement, Reservations};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fs::{Mode, OFlags, fstat, open},
    process::getuid,
};
use std::{
    ffi::OsString,
    fs::{self, File, TryLockError},
    num::NonZeroU64,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt},
            process::ExitStatusExt,
        },
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus},
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub struct PinnedDir {
    handle: OwnedFd,
    pub dev: u64,
    pub ino: u64,
}

impl PinnedDir {
    pub fn open(dir: &Path) -> Result<Self> {
        // O_PATH pins the directory inode without requiring read permission,
        // matching chdir(2) semantics on execute-only directories.
        let handle = open(
            dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("Cannot open the working directory. Nothing started.")?;
        let stat =
            fstat(&handle).context("Cannot inspect the working directory. Nothing started.")?;
        Ok(Self {
            handle,
            dev: stat.st_dev,
            ino: stat.st_ino,
        })
    }

    pub fn verify_path(&self, dir: &Path) -> Result<()> {
        let current = fs::metadata(dir)
            .context("The working directory is no longer available. Nothing started.")?;
        ensure!(
            current.is_dir() && current.dev() == self.dev && current.ino() == self.ino,
            "The working directory changed while waiting to start. Nothing started."
        );
        Ok(())
    }

    fn proc_fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }
}

pub struct LaunchSpec {
    pub dir: Option<PathBuf>,
    pub dir_pin: Option<PinnedDir>,
    pub program: OsString,
    pub args: Vec<OsString>,
    // Without a value the command inherits this process's environment.
    pub env: Option<CallerEnv>,
    pub stdio: Option<(OwnedFd, OwnedFd, OwnedFd)>,
    pub limit_bytes: Option<NonZeroU64>,
    pub wait_ms: u64,
}

pub enum RunNotice<'a> {
    Queued(&'a QueueAnnouncement),
    Receipt {
        receipt: &'a Receipt,
        already_announced_id: bool,
    },
    Diagnostic(&'a str),
}

pub(super) struct MemorySample {
    pub memory: Memory,
    pub cgroup: String,
    pub total_memory_bytes: u64,
}

impl MemorySample {
    pub(super) fn static_limits(&self, limit_bytes: Option<NonZeroU64>) -> StaticLimits {
        let ceiling_bytes = match limit_bytes {
            Some(limit) => self.memory.inherited_limit.min(limit.get()),
            None => self.memory.inherited_limit,
        };
        StaticLimits {
            total_memory_bytes: self.total_memory_bytes,
            reserve_bytes: self.memory.reserve_bytes,
            ceiling_bytes,
        }
    }
}

fn hostname() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned())
}

fn parse_cgroup_limit_file(path: &Path) -> Result<Option<u64>> {
    let raw = fs::read_to_string(path).context("cannot verify memory controller")?;
    let trimmed = raw.trim();
    if trimmed == "max" {
        return Ok(None);
    }
    Ok(Some(trimmed.parse::<u64>()?))
}

fn read_dir_limit(dir: &Path, path: String) -> Result<Option<GroupLimit>> {
    let max_bytes = parse_cgroup_limit_file(&dir.join("memory.max"))?;
    let high_bytes = parse_cgroup_limit_file(&dir.join("memory.high"))?;
    if max_bytes.is_none() && high_bytes.is_none() {
        return Ok(None);
    }
    // Read the breakdown on both sides of the total and keep the smaller one,
    // so cache that comes or goes in between never counts as free twice.
    let reclaimable = || reclaimable_file_bytes(&fs::read_to_string(dir.join("memory.stat")).ok()?);
    let before = reclaimable();
    let current_bytes = fs::read_to_string(dir.join("memory.current"))
        .context("cannot verify memory controller")?
        .trim()
        .parse::<u64>()?;
    Ok(Some(GroupLimit {
        path,
        max_bytes,
        high_bytes,
        current_bytes,
        reclaimable_bytes: before
            .zip(reclaimable())
            .map(|(before, after)| before.min(after).min(current_bytes)),
    }))
}

/// Find the file cache that Linux can drop at once without losing data.
///
/// Counts only pages on the inactive list. Mapped files, dirty pages and pages
/// being written count as used. Some of them may be on the active list, so this
/// can only make the result too small. Memory-backed files are never on the
/// file lists.
fn reclaimable_file_bytes(stat: &str) -> Option<u64> {
    let field = |name: &str| {
        stat.lines().find_map(|line| {
            let (key, value) = line.split_once(' ')?;
            (key == name).then(|| value.parse::<u64>().ok())?
        })
    };
    let busy = field("file_mapped")?
        .saturating_add(field("file_dirty")?)
        .saturating_add(field("file_writeback")?);
    Some(field("inactive_file")?.saturating_sub(busy))
}

fn read_limits_from_root(root: &Path, cgroup_path: &str) -> Result<Vec<GroupLimit>> {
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
    let leaf = root.join(relative);
    let mut limits = Vec::new();
    // A parent may be tighter, or siblings may already be consuming its budget.
    for dir in leaf.ancestors().take_while(|p| *p != root) {
        let path = format!("/{}", dir.strip_prefix(root)?.display());
        if let Some(group) = read_dir_limit(dir, path)? {
            limits.push(group);
        }
    }
    // In a delegated cgroup namespace, the mount root itself can expose
    // memory.max and memory.high for a bounded container ancestor.
    if (root.join("memory.max").try_exists()? || root.join("memory.high").try_exists()?)
        && let Some(group) = read_dir_limit(root, "/".to_owned())?
    {
        limits.push(group);
    }
    Ok(limits)
}

pub(super) fn read_limits_for_cgroup_path(cgroup_path: &str) -> Result<Vec<GroupLimit>> {
    read_limits_from_root(Path::new("/sys/fs/cgroup"), cgroup_path)
}

fn current_cgroup_path() -> Result<String> {
    process_cgroup_path("self")
}

fn process_cgroup_path(process: &str) -> Result<String> {
    let membership = fs::read_to_string(format!("/proc/{process}/cgroup"))?;
    let relative = membership
        .lines()
        .find_map(|s| s.strip_prefix("0::/"))
        .context("no unified cgroup v2 membership")?;
    Ok(format!("/{relative}"))
}

fn ensure_limits_preserved(target_cgroup: &str, limits: &[GroupLimit]) -> Result<()> {
    let paths: Vec<&str> = limits.iter().map(|g| g.path.as_str()).collect();
    if !preserves_all_limits(target_cgroup, &paths) {
        let lost = paths
            .into_iter()
            .find(|limit| !is_same_or_descendant_limit(target_cgroup, limit))
            .unwrap_or(target_cgroup);
        anyhow::bail!(
            "Cannot place the command without leaving the bounded cgroup {lost}. Nothing started."
        );
    }
    Ok(())
}

enum RecheckError {
    Capacity {
        message: String,
        memory: Box<Memory>,
    },
    Other(anyhow::Error),
}

impl From<anyhow::Error> for RecheckError {
    fn from(error: anyhow::Error) -> Self {
        Self::Other(error)
    }
}

pub(super) fn format_recheck_refusal(memory: &Memory) -> String {
    if let Some(binding) = &memory.binding_limit {
        format!(
            "The memory budget could no longer fit the request before launch. Headroom dropped to {} {}. Nothing started.",
            crate::receipt::format_bytes(memory.headroom_bytes),
            binding.headroom_clause()
        )
    } else {
        format!(
            "The memory budget could no longer fit the request before launch. Headroom dropped to {}. Nothing started.",
            crate::receipt::format_bytes(memory.headroom_bytes)
        )
    }
}

fn verify_inherited_boundary(
    expected_cgroup: &str,
    expected_limits: &[GroupLimit],
    requested_bytes: NonZeroU64,
    competing_reserved: Reserved,
    for_service: bool,
) -> std::result::Result<(), RecheckError> {
    let mut sampled = memory_with_cgroup_impl(!for_service)?;
    if sampled.cgroup != expected_cgroup {
        return Err(RecheckError::Other(anyhow::anyhow!(
            "Cede left cgroup {expected_cgroup} before launch. Nothing started."
        )));
    }
    for expected in expected_limits {
        let preserved = sampled.memory.limits.iter().any(|g| {
            g.path == expected.path
                && expected
                    .max_bytes
                    .is_none_or(|m| g.max_bytes.is_some_and(|cur| cur <= m))
                && expected
                    .high_bytes
                    .is_none_or(|h| g.high_bytes.is_some_and(|cur| cur <= h))
        });
        if !preserved {
            return Err(RecheckError::Other(anyhow::anyhow!(
                "The memory limit on {} loosened before launch. Nothing started.",
                expected.path
            )));
        }
    }
    sampled.memory.apply_reservation(competing_reserved, None);
    if sampled.memory.budget(None).decide(requested_bytes, true) != Decision::Admit {
        let message = format_recheck_refusal(&sampled.memory);
        return Err(RecheckError::Capacity {
            message,
            memory: Box::new(sampled.memory),
        });
    }
    Ok(())
}

pub(super) fn read_cgroup_limits() -> Result<(String, Vec<GroupLimit>)> {
    let cgroup_path = current_cgroup_path()?;
    let limits = read_limits_for_cgroup_path(&cgroup_path)?;
    Ok((cgroup_path, limits))
}

fn read_host_meminfo() -> Result<(u64, u64, u64)> {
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
    let total_memory_bytes = bytes("MemTotal:")?;
    let reserve_bytes = total_memory_bytes / 100 * 15;
    Ok((available_bytes, total_memory_bytes, reserve_bytes))
}

pub(super) fn observe_live_service_binding(
    limits: &[GroupLimit],
    active_reserved: Reserved,
) -> Option<BindingLimit> {
    let eff = effective_limits(limits)?;
    let (available_bytes, total_memory_bytes, reserve_bytes) = read_host_meminfo().ok()?;
    let mut mem = Memory {
        total_memory_bytes: Some(total_memory_bytes),
        available_bytes,
        reserve_bytes,
        inherited_limit: eff.ceiling_bytes,
        cgroup_free_bytes: eff.free_bytes,
        reserved_bytes: 0,
        reserved_used_bytes: 0,
        headroom_bytes: 0,
        binding_limit: None,
        static_limit: None,
        limits: limits.to_vec(),
    };
    mem.apply_reservation(active_reserved, None);
    mem.binding_limit
}

fn memory_with_cgroup_impl(allow_limit_mib: bool) -> Result<MemorySample> {
    let (available_bytes, total_memory_bytes, reserve_bytes) = read_host_meminfo()?;
    let (cgroup, limits) = read_cgroup_limits()?;
    let has_hard_limit = limits.iter().any(|g| g.max_bytes.is_some());
    if !has_hard_limit {
        let can_suggest_limit_mib =
            allow_limit_mib && scope::can_preserve_limits_for_new_scope(&cgroup, &limits);
        let message = if limits.is_empty() {
            if allow_limit_mib {
                "Cede found no memory limit. Pass --limit-mib or run this command in a bounded cgroup v2 scope."
            } else {
                "Cede found no memory limit. Run cede serve in a bounded cgroup v2 scope with a finite memory.max."
            }
        } else if can_suggest_limit_mib {
            "Cede found memory.high without a finite memory.max hard limit. Pass --limit-mib or run this command in a cgroup v2 scope with a finite memory.max."
        } else if allow_limit_mib {
            "Cede found memory.high without a finite memory.max hard limit. Run this command in a cgroup v2 scope with a finite memory.max."
        } else {
            "Cede found memory.high without a finite memory.max hard limit. Run cede serve in a cgroup v2 scope with a finite memory.max."
        };
        anyhow::bail!("{message}");
    }
    let eff = effective_limits(&limits)
        .context("Cede found no memory limit. Run this command in a bounded cgroup v2 scope.")?;
    let mut memory = Memory {
        total_memory_bytes: Some(total_memory_bytes),
        available_bytes,
        reserve_bytes,
        inherited_limit: eff.ceiling_bytes,
        cgroup_free_bytes: eff.free_bytes,
        reserved_bytes: 0,
        reserved_used_bytes: 0,
        headroom_bytes: 0,
        binding_limit: None,
        static_limit: None,
        limits,
    };
    memory.apply_reservation(Reserved::default(), None);
    Ok(MemorySample {
        memory,
        cgroup,
        total_memory_bytes,
    })
}

pub(super) fn memory_with_cgroup() -> Result<MemorySample> {
    memory_with_cgroup_impl(true)
}

fn memory_with_cgroup_for_service() -> Result<MemorySample> {
    memory_with_cgroup_impl(false)
}

fn memory() -> Result<Memory> {
    Ok(memory_with_cgroup_impl(false)?.memory)
}

pub(super) fn try_acquire_shared_slot(state: &Path) -> Result<Option<File>> {
    let file = File::options()
        .create(true)
        .append(true)
        .open(state.join("foreground.lock"))?;
    match file.try_lock_shared() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

pub(super) fn save_with_on_persisted(
    state: &Path,
    receipt: &Receipt,
    on_persisted: impl FnOnce(),
) -> Result<()> {
    receipt.validate(receipt.id)?;
    let directory = File::open(state)?;
    directory.lock()?;
    let target = state.join(format!("{}.json", receipt.id));
    if !target.try_exists()? {
        let entries = receipt_files(state)?;
        let mut remaining = entries.len();
        let mut unsupported_error: Option<anyhow::Error> = None;
        let mut unreadable_error: Option<String> = None;
        for (_, path, id) in entries {
            if remaining < MAX_RECEIPTS {
                break;
            }
            match read_receipt_file(&path, id) {
                Ok(old) if !matches!(old.outcome, Outcome::Uncollected) => {
                    fs::remove_file(path)?;
                    remaining -= 1;
                }
                Ok(_) => {}
                Err(error) if error.is::<UnsupportedSchema>() => {
                    if unsupported_error.is_none() {
                        unsupported_error = Some(error);
                    }
                }
                Err(error) => {
                    if unreadable_error.is_none() {
                        unreadable_error = Some(format!(
                            "Receipt file {} could not be validated. {error:#}",
                            path.display()
                        ));
                    }
                }
            }
        }
        if remaining >= MAX_RECEIPTS {
            if let Some(error) = unsupported_error {
                anyhow::bail!(
                    "The receipt store is full. {error} Move unsupported receipt files out of the state directory before you retry."
                );
            }
            if let Some(detail) = unreadable_error {
                anyhow::bail!("The receipt store is full. {detail}");
            }
            anyhow::bail!(
                "Unresolved attempts fill the receipt store. Inspect them before you retry."
            );
        }
    }
    let mut tmp = tempfile::NamedTempFile::new_in(state)?;
    serde_json::to_writer(&mut tmp, receipt)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target)?;
    // Clear live finalising snapshots as soon as the final receipt is visible
    // on disk so status, inspect and explain agree during directory sync.
    on_persisted();
    directory.sync_all()?;
    Ok(())
}

pub(super) fn save(state: &Path, receipt: &Receipt) -> Result<()> {
    save_with_on_persisted(state, receipt, || {})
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
        dir_pin: None,
        program: program.clone(),
        args: rest.to_vec(),
        env: None,
        stdio: None,
        limit_bytes,
        wait_ms: 0,
    };
    supervise(state, requested_bytes, spec, None, |notice| match notice {
        RunNotice::Queued(info) => {
            eprintln!("cede: receipt {}", info.id);
            eprintln!("{}", info.format_queued_line());
        }
        RunNotice::Receipt {
            receipt,
            already_announced_id,
        } => {
            if !already_announced_id {
                eprintln!("cede: receipt {}", receipt.id);
            }
            if matches!(
                receipt.outcome,
                Outcome::Deferred { .. } | Outcome::Cancelled
            ) {
                eprintln!("{receipt}");
            }
        }
        RunNotice::Diagnostic(message) => {
            eprintln!("{message}");
        }
    })
}

pub struct ServiceContext<'a> {
    pub reservations: &'a Reservations,
    pub caller: Caller,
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
    receipt.recorded_at_unix_ms = now_unix_ms()?;
    save(state, receipt)
        .context("The command ran. Cede could not save the result. Check before you retry.")?;
    Ok(exit)
}

fn finish_launch_failed(
    state: &Path,
    receipt: &mut Receipt,
    recheck_memory: Option<Box<Memory>>,
    guard: Option<reservations::ReservationGuard<'_>>,
) -> Result<()> {
    if let Some(ref g) = guard {
        g.mark_exited();
    }
    receipt.recheck_memory = recheck_memory.map(|m| *m);
    receipt.outcome = Outcome::LaunchFailed;
    receipt.recorded_at_unix_ms = now_unix_ms()?;
    save(state, receipt)?;
    if let Some(g) = guard {
        g.release();
    }
    Ok(())
}

struct SlotLock {
    file: File,
    free: bool,
}

fn build_receipt_at(
    id: Uuid,
    requested_bytes: NonZeroU64,
    memory: Memory,
    boundary: Boundary,
    outcome: Outcome,
    wait: Option<WaitRecord>,
    sampled_at_unix_ms: u64,
) -> Result<Receipt> {
    let recorded_at_unix_ms = now_unix_ms()?.max(sampled_at_unix_ms);
    Ok(Receipt {
        schema: CURRENT_SCHEMA,
        id,
        uid: getuid().as_raw(),
        host: hostname()?,
        sampled_at_unix_ms,
        recorded_at_unix_ms,
        requested_bytes,
        memory,
        recheck_memory: None,
        boundary: Some(boundary),
        wait,
        outcome,
    })
}

fn build_receipt_with_outcome(
    id: Uuid,
    requested_bytes: NonZeroU64,
    memory: Memory,
    boundary: Boundary,
    outcome: Outcome,
    wait: Option<WaitRecord>,
) -> Result<Receipt> {
    let sampled_at_unix_ms = now_unix_ms()?;
    build_receipt_at(
        id,
        requested_bytes,
        memory,
        boundary,
        outcome,
        wait,
        sampled_at_unix_ms,
    )
}

#[allow(clippy::too_many_arguments)]
fn persist_pre_scope_failure(
    state: &Path,
    id: Uuid,
    requested_bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    mut parent_memory: Memory,
    parent_cgroup: String,
    sampled_at: u64,
    recheck_memory: Option<Memory>,
    wait_record: Option<WaitRecord>,
    guard: Option<reservations::ReservationGuard<'_>>,
    service: Option<&ServiceContext<'_>>,
) -> Result<Receipt> {
    let leaf_limited = parent_memory
        .limits
        .first()
        .is_some_and(|g| g.path == parent_cgroup);
    let boundary =
        Boundary::inherited_with_requested_limit(parent_cgroup, leaf_limited, limit_bytes);
    let reserved = parent_memory.reserved();
    parent_memory.apply_reservation(reserved, Some(&boundary));
    let recheck_memory = recheck_memory.map(|mut m| {
        let r = m.reserved();
        m.apply_reservation(r, Some(&boundary));
        m
    });
    let recorded_at = now_unix_ms()?;
    let failed = Receipt {
        schema: CURRENT_SCHEMA,
        id,
        uid: getuid().as_raw(),
        host: hostname()?,
        sampled_at_unix_ms: sampled_at,
        recorded_at_unix_ms: recorded_at.max(sampled_at),
        requested_bytes,
        memory: parent_memory,
        recheck_memory,
        boundary: Some(boundary),
        wait: wait_record,
        outcome: Outcome::LaunchFailed,
    };
    let finalizing = guard
        .zip(service)
        .map(|(g, ctx)| ctx.reservations.release_to_finalizing(g, failed.clone()));
    save_with_on_persisted(state, &failed, move || drop(finalizing))?;
    Ok(failed)
}

fn keep_unconfirmed(
    cgroup: &JobCgroup,
    reason: &str,
    guard: Option<reservations::ReservationGuard<'_>>,
    slot: File,
    announce: &mut impl FnMut(RunNotice<'_>),
) {
    if let Some(g) = guard {
        g.keep_reserved(slot);
    }
    let note = format!(
        "cede: Could not confirm that cgroup {} is empty (populated 0). {reason} Keeping the memory reservation.",
        cgroup.path()
    );
    eprintln!("{note}");
    announce(RunNotice::Diagnostic(&note));
}

/// Wait for the first process to exit and tear down any leftover processes in
/// `cgroup`. Returns `(first_exit, None)` when `populated 0` is confirmed, or
/// `(first_exit, Some(reason))` if emptiness cannot be confirmed.
fn supervise_running_cgroup(
    mut child: Child,
    child_pidfd: &OwnedFd,
    cgroup: &JobCgroup,
    stop_fd: &OwnedFd,
    reservations: &Reservations,
    id: Uuid,
) -> (Option<ExitStatus>, Option<String>) {
    let mut first_exit = None;
    let mut teardown_deadline = None;
    loop {
        if first_exit.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    first_exit = Some(status);
                    if cgroup.is_empty().unwrap_or(false) {
                        return (Some(status), None);
                    }
                    teardown_deadline
                        .get_or_insert_with(|| reservations.begin_teardown_on_exit(id));
                }
                Ok(None) => {}
                Err(_) => return (None, cgroup.ensure_empty_or_kill()),
            }
        }
        if teardown_deadline.is_none()
            && let Some(deadline) = reservations.cancel_deadline(id)
        {
            let _ = rustix::io::read(stop_fd, &mut [0u8; 8]);
            teardown_deadline = Some(deadline);
        }
        if let Some(deadline) = teardown_deadline {
            let done = if matches!(cgroup.is_empty(), Ok(true)) {
                Some(None)
            } else if Instant::now() >= deadline {
                Some(cgroup.ensure_empty_or_kill())
            } else {
                None
            };
            if let Some(err) = done {
                if first_exit.is_none() {
                    first_exit = if err.is_none() {
                        child.wait().ok()
                    } else {
                        child.try_wait().ok().flatten()
                    };
                }
                return (first_exit, err);
            }
        }
        let timeout =
            teardown_deadline.map(|d| poll_timeout(d.saturating_duration_since(Instant::now())));
        let mut fds = Vec::with_capacity(2);
        if first_exit.is_none() {
            fds.push(PollFd::new(child_pidfd, PollFlags::IN));
        }
        if teardown_deadline.is_none() {
            fds.push(PollFd::new(stop_fd, PollFlags::IN));
        } else {
            fds.push(PollFd::new(
                cgroup.events_fd(),
                PollFlags::PRI | PollFlags::ERR,
            ));
        }
        if matches!(poll(&mut fds, timeout.as_ref()), Err(e) if e != rustix::io::Errno::INTR) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn supervise_scoped(
    state: &Path,
    requested_bytes: NonZeroU64,
    limit_bytes: Option<NonZeroU64>,
    slot: SlotLock,
    spec: LaunchSpec,
    service: Option<&ServiceContext<'_>>,
    mut announce: impl FnMut(RunNotice<'_>),
) -> Result<u8> {
    let target_cgroup = scope::check_can_create_scope(requested_bytes, limit_bytes, &spec)?;
    if let Some(ctx) = service {
        ctx.caller.check_placement(&target_cgroup)?;
    }
    let id = Uuid::new_v4();
    let mut announced_id = false;
    let (slot, guard, mut wait_record, admitted_parent) = if let Some(ctx) = service {
        let initial_slot = if slot.free { Some(slot.file) } else { None };
        match ctx.reservations.admit_or_wait(
            state,
            id,
            Some((ctx.caller.identity, &ctx.caller.cgroup)),
            requested_bytes,
            limit_bytes,
            initial_slot,
            spec.wait_ms,
            memory_with_cgroup_for_service,
            |info| {
                announced_id = true;
                announce(RunNotice::Queued(info));
            },
        )? {
            AdmitOutcome::Admitted {
                memory,
                cgroup,
                sampled_at_unix_ms,
                slot_file,
                guard,
                wait,
            } => (
                SlotLock {
                    file: slot_file,
                    free: true,
                },
                Some(guard),
                wait,
                Some((memory, cgroup, sampled_at_unix_ms)),
            ),
            AdmitOutcome::DeferredImmediate {
                memory: mut pre_memory,
                cgroup: caller_cgroup,
                reason,
            } => {
                let leaf_limited = pre_memory
                    .limits
                    .first()
                    .is_some_and(|g| g.path == caller_cgroup);
                let boundary = Boundary::inherited_with_requested_limit(
                    caller_cgroup,
                    leaf_limited,
                    limit_bytes,
                );
                let reserved = pre_memory.reserved();
                pre_memory.apply_reservation(reserved, Some(&boundary));
                let receipt = build_receipt_with_outcome(
                    id,
                    requested_bytes,
                    pre_memory,
                    boundary,
                    Outcome::Deferred {
                        reason: Reason::from(reason),
                    },
                    None,
                )?;
                save(state, &receipt)
                    .context("Cede could not save the receipt. The command did not start.")?;
                announce(RunNotice::Receipt {
                    receipt: &receipt,
                    already_announced_id: announced_id,
                });
                return Ok(75);
            }
            AdmitOutcome::RefusedScopedExceedsLimit => {
                let Some(limit_bytes) = limit_bytes else {
                    unreachable!("non-scoped requests have no requested scope limit");
                };
                let (mut memory, boundary) = scope::verify_refused_scope(state, id, limit_bytes)?;
                ctx.reservations.refresh_scoped_unreserved(
                    Some((ctx.caller.identity, &ctx.caller.cgroup)),
                    requested_bytes,
                    &mut memory,
                    &boundary,
                )?;
                let receipt = build_receipt_with_outcome(
                    id,
                    requested_bytes,
                    memory,
                    boundary,
                    Outcome::Deferred {
                        reason: Reason::Memory,
                    },
                    None,
                )?;
                save(state, &receipt)
                    .context("Cede could not save the receipt. The command did not start.")?;
                announce(RunNotice::Receipt {
                    receipt: &receipt,
                    already_announced_id: announced_id,
                });
                return Ok(75);
            }
            AdmitOutcome::WaitExpired {
                mut receipt,
                finalizing,
            }
            | AdmitOutcome::WaitDeferred {
                mut receipt,
                finalizing,
            } => {
                receipt.recorded_at_unix_ms = now_unix_ms()?.max(receipt.sampled_at_unix_ms);
                save_with_on_persisted(state, &receipt, move || drop(finalizing))
                    .context("Cede could not save the receipt. The command did not start.")?;
                announce(RunNotice::Receipt {
                    receipt: &receipt,
                    already_announced_id: announced_id,
                });
                return Ok(75);
            }
            AdmitOutcome::WaitCancelled {
                receipt,
                save_error,
            } => {
                if let Some(err) = save_error {
                    anyhow::bail!(
                        "Workload {id} was cancelled while waiting and did not start, but Cede could not save the receipt. {err}"
                    );
                }
                announce(RunNotice::Receipt {
                    receipt: &receipt,
                    already_announced_id: announced_id,
                });
                return Ok(1);
            }
        }
    } else {
        (slot, None, None, None)
    };

    // Measured before the scope reads free memory. See refresh_usage.
    let mut competing = Reserved::default();
    let (prepared, job_cgroup, final_decision) = match admitted_parent
        .as_ref()
        .zip(service)
        .map_or(Ok(()), |((parent_memory, parent_cgroup, _), ctx)| {
            competing = ctx
                .reservations
                .competing_reserved(id, requested_bytes)
                .map_err(RecheckError::Other)?;
            verify_inherited_boundary(
                parent_cgroup,
                &parent_memory.limits,
                requested_bytes,
                competing,
                true,
            )
        })
        .and_then(|()| {
            scope::prepare(state, id, requested_bytes, limit_bytes, spec)
                .map_err(RecheckError::Other)
        })
        .and_then(|mut prepared| {
            let cgroup = if service.is_some() {
                match JobCgroup::open(&prepared.boundary.cgroup) {
                    Ok(cg) => Some(Arc::new(cg)),
                    Err(err) => {
                        prepared.abort();
                        return Err(RecheckError::Other(err));
                    }
                }
            } else {
                None
            };
            prepared
                .memory
                .apply_reservation(competing, Some(&prepared.boundary));
            let final_decision = prepared
                .memory
                .budget(Some(&prepared.boundary))
                .decide(requested_bytes, slot.free);
            if final_decision != Decision::Admit
                && wait_record.is_some()
                && prepared.boundary.kind == BoundaryKind::InheritedCgroup
                && prepared
                    .memory
                    .expected_static_limit(Some(&prepared.boundary))
                    .is_none_or(|limit| requested_bytes.get() <= limit.limit_bytes)
            {
                let message = format_recheck_refusal(&prepared.memory);
                let memory = Box::new(prepared.memory.clone());
                prepared.abort();
                return Err(RecheckError::Capacity { message, memory });
            }
            Ok((prepared, cgroup, final_decision))
        }) {
        Ok(triple) => triple,
        Err(recheck_err) => {
            let (error, recheck_memory) = match recheck_err {
                RecheckError::Capacity { message, memory } => {
                    (anyhow::anyhow!(message), Some(*memory))
                }
                RecheckError::Other(err) => (err, None),
            };
            // Persist a launch_failed receipt whenever this request was already
            // announced while queued or failed a pre-scope capacity recheck so
            // the caller can inspect and explain why nothing started.
            if (announced_id || recheck_memory.is_some())
                && let Some((parent_memory, parent_cgroup, sampled_at)) = admitted_parent
            {
                match persist_pre_scope_failure(
                    state,
                    id,
                    requested_bytes,
                    limit_bytes,
                    parent_memory,
                    parent_cgroup,
                    sampled_at,
                    recheck_memory,
                    wait_record,
                    guard,
                    service,
                ) {
                    Ok(failed) => announce(RunNotice::Receipt {
                        receipt: &failed,
                        already_announced_id: announced_id,
                    }),
                    Err(save_err) => {
                        anyhow::bail!(
                            "{error:#} Cede also could not save the launch_failed receipt for {id}: {save_err:#}"
                        );
                    }
                }
            }
            return Err(error);
        }
    };
    if final_decision != Decision::Admit
        && let Some(ref mut wait) = wait_record
    {
        wait.resolution = WaitResolution::Deferred;
    }
    let mut receipt = build_receipt_with_outcome(
        id,
        requested_bytes,
        prepared.memory.clone(),
        prepared.boundary.clone(),
        decision_outcome(final_decision),
        wait_record,
    )?;
    if let Outcome::Deferred { .. } = receipt.outcome {
        prepared.abort();
        let finalizing = guard
            .zip(service)
            .map(|(g, ctx)| ctx.reservations.release_to_finalizing(g, receipt.clone()));
        save_with_on_persisted(state, &receipt, move || drop(finalizing))
            .context("Cede could not save the receipt. The command did not start.")?;
        announce(RunNotice::Receipt {
            receipt: &receipt,
            already_announced_id: announced_id,
        });
        return Ok(75);
    }
    if let Some(ctx) = service {
        ctx.reservations.set_boundary(
            id,
            prepared.boundary.clone(),
            prepared.memory.clone(),
            receipt.sampled_at_unix_ms,
        )?;
    }
    if let Err(error) = save(state, &receipt) {
        prepared.abort();
        return Err(error).context("Cede could not save the receipt. The command did not start.");
    }
    announce(RunNotice::Receipt {
        receipt: &receipt,
        already_announced_id: announced_id,
    });
    let service_run = if let (Some(ctx), Some(cgroup)) = (service, job_cgroup) {
        match ctx
            .caller
            .recheck_placement(&prepared.boundary.cgroup)
            .and_then(|()| {
                ctx.reservations
                    .register_running(id, prepared.child_pid(), Arc::clone(&cgroup))?
                    .context("The parent workload is stopping. Nothing started.")
            }) {
            Ok((child_pidfd, stop_fd)) => Some((ctx, cgroup, child_pidfd, stop_fd)),
            Err(error) => {
                prepared.abort();
                finish_launch_failed(state, &mut receipt, None, guard)?;
                return Err(error);
            }
        }
    } else {
        None
    };
    let launch_reserved = match service {
        Some(ctx) => ctx.reservations.competing_reserved(id, requested_bytes)?,
        None => Reserved::default(),
    };
    let mut child = match prepared.launch(launch_reserved) {
        Ok(scope::ScopeOutcome::Running(child)) => child,
        Ok(scope::ScopeOutcome::LaunchFailed {
            message,
            recheck_memory,
        }) => {
            if let Some((_, cgroup, _, _)) = service_run
                && let Some(reason) = cgroup.ensure_empty_or_kill()
            {
                let _ = finish_launch_failed(state, &mut receipt, recheck_memory, None);
                keep_unconfirmed(&cgroup, &reason, guard, slot.file, &mut announce);
            } else {
                finish_launch_failed(state, &mut receipt, recheck_memory, guard)?;
            }
            return Err(anyhow::anyhow!(message)).context("Cede could not launch the command.");
        }
        Err(error) => {
            if let Some((_, cgroup, _, _)) = service_run {
                let _ = cgroup.send_sigterm(None);
                let _ = cgroup.ensure_empty_or_kill();
            }
            if let Some(g) = guard {
                g.keep_reserved(slot.file);
            }
            return Err(error);
        }
    };
    let (status, unconfirmed) = if let Some((ctx, cgroup, child_pidfd, stop_fd)) = service_run {
        let (first_exit, empty_err) =
            supervise_running_cgroup(child, &child_pidfd, &cgroup, &stop_fd, ctx.reservations, id);
        let Some(status) = first_exit else {
            let reason = empty_err.as_deref().unwrap_or("Exit status was lost.");
            keep_unconfirmed(&cgroup, reason, guard, slot.file, &mut announce);
            anyhow::bail!(
                "Cede lost the exit status for cgroup {}. {reason} Keeping the memory reservation.",
                cgroup.path()
            );
        };
        (status, empty_err.map(|reason| (cgroup, reason)))
    } else {
        let status = child
            .wait()
            .context("Cede lost the exit status. Check the command before you retry.")?;
        (status, None)
    };
    if let Some((cgroup, reason)) = unconfirmed {
        let exit = finish_receipt(state, &mut receipt, status);
        keep_unconfirmed(&cgroup, &reason, guard, slot.file, &mut announce);
        return exit;
    }
    if let Some(ref g) = guard {
        g.mark_exited();
    }
    let exit = finish_receipt(state, &mut receipt, status);
    if let Some(g) = guard {
        g.release();
    }
    exit
}

#[allow(clippy::too_many_lines)]
fn supervise(
    state: &Path,
    requested_bytes: NonZeroU64,
    spec: LaunchSpec,
    service: Option<&ServiceContext<'_>>,
    mut announce: impl FnMut(RunNotice<'_>),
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
    if spec.limit_bytes.is_some() || service.is_some() {
        return supervise_scoped(
            state,
            requested_bytes,
            spec.limit_bytes,
            slot,
            spec,
            service,
            announce,
        );
    }

    let id = Uuid::new_v4();
    let sampled = memory_with_cgroup()?;
    let (memory, cgroup, sampled_at_unix_ms) = (sampled.memory, sampled.cgroup, now_unix_ms()?);
    let leaf_limited = memory.limits.first().is_some_and(|g| g.path == cgroup);
    let expected_cgroup = cgroup.clone();
    let boundary = Boundary::inherited(cgroup, leaf_limited);
    let decision = memory
        .budget(Some(&boundary))
        .decide(requested_bytes, slot.free);
    let mut receipt = build_receipt_at(
        id,
        requested_bytes,
        memory,
        boundary,
        decision_outcome(decision),
        None,
        sampled_at_unix_ms,
    )?;
    save(state, &receipt).context("Cede could not save the receipt. The command did not start.")?;
    announce(RunNotice::Receipt {
        receipt: &receipt,
        already_announced_id: false,
    });
    if let Outcome::Deferred { .. } = receipt.outcome {
        return Ok(75);
    }

    let recheck = verify_inherited_boundary(
        &expected_cgroup,
        &receipt.memory.limits,
        requested_bytes,
        Reserved::default(),
        false,
    );
    if let Err(recheck_err) = recheck {
        let (error, recheck_memory) = match recheck_err {
            RecheckError::Capacity { message, memory } => (anyhow::anyhow!(message), Some(memory)),
            RecheckError::Other(err) => (err, None),
        };
        finish_launch_failed(state, &mut receipt, recheck_memory, None)?;
        return Err(error);
    }
    if let (Some(dir), Some(pin)) = (&spec.dir, &spec.dir_pin)
        && let Err(error) = pin.verify_path(dir)
    {
        finish_launch_failed(state, &mut receipt, None, None)?;
        return Err(error);
    }
    let env = match spec.env.map(|env| env.vars()).transpose() {
        Ok(env) => env,
        Err(error) => {
            finish_launch_failed(state, &mut receipt, None, None)?;
            return Err(error);
        }
    };

    let mut command = Command::new(&spec.program);
    command.args(&spec.args);
    if let Some(env) = env {
        command.env_clear().envs(env);
    }
    if let Some(pin) = &spec.dir_pin {
        // Resolve the child working directory through the pinned O_PATH fd so
        // a concurrent directory swap after verify_path cannot redirect spawn.
        command.current_dir(pin.proc_fd_path());
    } else if let Some(dir) = &spec.dir {
        command.current_dir(dir);
    }
    if let Some((input, output, error)) = spec.stdio {
        command.stdin(input).stdout(output).stderr(error);
    }
    // Close any stream descriptors owned by Command right after spawn so we do
    // not keep child pipes open while waiting for exit.
    let spawned = command.spawn();
    drop(command);
    drop(spec.dir_pin);
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            finish_launch_failed(state, &mut receipt, None, None)?;
            return Err(error).context("Cede could not launch the command.");
        }
    };
    let status = child
        .wait()
        .context("Cede lost the exit status. Check the command before you retry.")?;
    finish_receipt(state, &mut receipt, status)
}

pub fn status(state: &Path, recent_limit: Option<usize>) -> Result<StatusReport> {
    let service_state = match service::query_status(state)? {
        service::StatusQuery::Live(mut report) => {
            if let Some(limit) = recent_limit {
                report.attach_recent(scan_receipts(state), limit);
            }
            return Ok(*report);
        }
        service::StatusQuery::Stopped => ServiceHealth::Stopped,
        service::StatusQuery::Unreachable => ServiceHealth::Unreachable,
    };
    let uid = getuid().as_raw();
    let host = hostname()?;
    let observed_at_unix_ms = now_unix_ms()?;
    let scan = scan_receipts(state);
    Ok(StatusReport::offline(
        host,
        Some(uid),
        observed_at_unix_ms,
        service_state,
        scan,
        recent_limit,
    ))
}

pub fn doctor(state: &Path) -> Result<DoctorReport> {
    let uid = getuid().as_raw();
    let host = hostname()?;
    let observed_at_unix_ms = now_unix_ms()?;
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
    let (service_state, cancel_authorized) = service::ping_service(state)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn pinned_dir_handles_search_only_and_avoids_post_verify_swap() {
        let root = tempfile::tempdir().expect("tempdir");
        let target = root.path().join("worktree");
        fs::create_dir(&target).expect("mkdir");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o111)).expect("chmod 0111");

        let pin = PinnedDir::open(&target).expect("open execute-only dir with O_PATH");
        pin.verify_path(&target).expect("verify unchanged dir");

        let out = Command::new("pwd")
            .current_dir(pin.proc_fd_path())
            .output()
            .expect("spawn pwd via pinned fd");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            target.to_string_lossy()
        );

        // Replace target at the same path after pinning: verify_path must fail,
        // and spawning through pin.proc_fd_path() must never enter the replacement.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        fs::remove_dir(&target).expect("rmdir original");
        fs::create_dir(&target).expect("mkdir replacement");
        assert!(pin.verify_path(&target).is_err());

        let swap_out = Command::new("sh")
            .args(["-c", "touch marker 2>/dev/null || true"])
            .current_dir(pin.proc_fd_path())
            .output()
            .expect("spawn in pinned fd");
        assert!(swap_out.status.success());
        assert!(
            !target.join("marker").exists(),
            "command must not run inside the replacement directory"
        );
    }

    #[test]
    fn read_limits_from_root_includes_delegated_mount_root_and_fails_closed() {
        let root = tempfile::tempdir().expect("tempdir");
        let child = root.path().join("child.scope");
        fs::create_dir(&child).expect("mkdir child");

        // Host-like root without memory.max/memory.high files: reads only child.
        fs::write(child.join("memory.max"), "134217728\n").unwrap();
        fs::write(child.join("memory.high"), "max\n").unwrap();
        fs::write(child.join("memory.current"), "1048576\n").unwrap();
        let host_limits = read_limits_from_root(root.path(), "/child.scope").expect("host limits");
        assert_eq!(host_limits.len(), 1);
        assert_eq!(host_limits[0].path, "/child.scope");
        assert_eq!(host_limits[0].max_bytes, Some(134_217_728));
        assert_eq!(host_limits[0].high_bytes, None);
        assert_eq!(host_limits[0].reclaimable_bytes, None);
        fs::write(
            child.join("memory.stat"),
            "file_mapped 0\nfile_dirty 0\nfile_writeback 0\ninactive_file 9999999\n",
        )
        .unwrap();
        let stat_limits = read_limits_from_root(root.path(), "/child.scope").expect("stat limits");
        assert_eq!(stat_limits[0].reclaimable_bytes, Some(1_048_576));
        assert_eq!(stat_limits[0].used_bytes(), 0);

        // Delegated cgroup namespace root exposing memory.high: must be included.
        fs::write(root.path().join("memory.max"), "max\n").unwrap();
        fs::write(root.path().join("memory.high"), "67108864\n").unwrap();
        fs::write(root.path().join("memory.current"), "2097152\n").unwrap();
        let ns_limits = read_limits_from_root(root.path(), "/child.scope").expect("ns limits");
        assert_eq!(ns_limits.len(), 2);
        assert_eq!(ns_limits[0].path, "/child.scope");
        assert_eq!(ns_limits[1].path, "/");
        assert_eq!(ns_limits[1].max_bytes, None);
        assert_eq!(ns_limits[1].high_bytes, Some(67_108_864));
        assert_eq!(ns_limits[1].current_bytes, 2_097_152);

        // Missing memory.high on a directory with memory.max must fail closed.
        fs::remove_file(root.path().join("memory.high")).unwrap();
        assert!(read_limits_from_root(root.path(), "/child.scope").is_err());
    }

    #[test]
    fn only_clean_unmapped_inactive_file_cache_is_reclaimable() {
        let stat = |inactive: u64, mapped: u64, dirty: u64, writeback: u64| {
            format!(
                "anon 500\nfile 900\nshmem 300\nfile_mapped {mapped}\nfile_dirty {dirty}\nfile_writeback {writeback}\ninactive_file {inactive}\nactive_file 400\n"
            )
        };
        // Active cache and memory-backed files stay counted as used.
        assert_eq!(reclaimable_file_bytes(&stat(100, 0, 0, 0)), Some(100));
        assert_eq!(reclaimable_file_bytes(&stat(100, 20, 0, 0)), Some(80));
        assert_eq!(reclaimable_file_bytes(&stat(100, 0, 30, 0)), Some(70));
        assert_eq!(reclaimable_file_bytes(&stat(100, 0, 0, 40)), Some(60));
        assert_eq!(reclaimable_file_bytes(&stat(100, 60, 30, 40)), Some(0));
        // A missing field means Cede does not know.
        for field in [
            "file_mapped",
            "file_dirty",
            "file_writeback",
            "inactive_file",
        ] {
            let partial = stat(100, 0, 0, 0).replace(&format!("\n{field} "), "\nother ");
            assert_eq!(reclaimable_file_bytes(&partial), None, "{field}");
        }
    }

    #[test]
    fn immediate_scoped_recheck_failure_persists_valid_launch_failed_receipt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = dir.path();
        let mib = 1024u64 * 1024;
        let id = Uuid::new_v4();
        let make_mem = |used_mib: u64| {
            let mut m = Memory {
                total_memory_bytes: Some(4 * 1024 * mib),
                available_bytes: 2 * 1024 * mib,
                reserve_bytes: 512 * mib,
                inherited_limit: 64 * mib,
                cgroup_free_bytes: (64 - used_mib) * mib,
                reserved_bytes: 0,
                reserved_used_bytes: 0,
                headroom_bytes: 0,
                binding_limit: None,
                static_limit: None,
                limits: vec![GroupLimit {
                    path: "/pool.slice".to_owned(),
                    max_bytes: Some(128 * mib),
                    high_bytes: Some(64 * mib),
                    current_bytes: used_mib * mib,
                    reclaimable_bytes: None,
                }],
            };
            m.apply_reservation(Reserved::default(), None);
            m
        };
        let failed = persist_pre_scope_failure(
            state,
            id,
            NonZeroU64::new(32 * mib).unwrap(),
            Some(NonZeroU64::new(48 * mib).unwrap()),
            make_mem(10),
            "/pool.slice/caller.scope".to_owned(),
            now_unix_ms().unwrap(),
            Some(make_mem(44)),
            None,
            None,
            None,
        )
        .expect("persist immediate recheck failure");
        let saved: Receipt =
            serde_json::from_slice(&fs::read(state.join(format!("{id}.json"))).unwrap()).unwrap();
        saved.validate(id).expect("valid saved receipt");
        assert_eq!(saved.outcome, Outcome::LaunchFailed);
        assert!(saved.wait.is_none());
        assert_eq!(
            saved.memory.static_limit.as_ref().map(|l| l.limit_bytes),
            Some(48 * mib)
        );
        let recheck = saved.recheck_memory.expect("recheck_memory");
        assert_eq!(recheck.headroom_bytes, 20 * mib);
        assert_eq!(
            recheck.binding_limit.as_ref().map(|b| b.kind),
            Some(crate::receipt::LimitKind::MemoryHigh)
        );
        assert_eq!(failed.id, id);
    }
}

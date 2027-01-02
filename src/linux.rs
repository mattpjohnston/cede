pub mod caller;
pub mod cgroup;
pub mod guard_proc;
pub mod host;
mod host_memory;
mod job_exit;
mod keep_output;
pub mod link;
mod process;
mod runtime;
pub mod scope;
pub mod service;
pub mod starter;
mod usage;
pub mod wait;
mod work_group;
pub mod workload;

use crate::{
    output::output_path,
    receipt::{
        BindingLimit, Boundary, CURRENT_SCHEMA, GroupLimit, HoldRecord, MAX_RECEIPT_BYTES,
        MAX_RECEIPTS, MAX_STATUS_UNRESOLVED, Memory, NonRegularReceipt, Outcome, PAUSE_FILE,
        PauseFile, PeakUsage, Reason, Receipt, Reserved, Termination, TerminationCause,
        UnsupportedSchema, effective_limits, now_unix_ms, pause_hold_record, read_pause_file,
        read_receipt_file_if_present, receipt_files, receipt_path, scan_status_receipts,
        scan_unresolved_ids,
    },
    view::{ActionPermission, DoctorReport, HostChecks, PauseReport, ServiceHealth, StatusReport},
};
use anyhow::{Context, Result, ensure};
use caller::CallerEnv;
use cede::{Decision, is_same_or_descendant_limit, preserves_all_limits};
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
    process::{Command, ExitStatus},
};
use uuid::Uuid;
use workload::QueueAnnouncement;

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

    pub fn proc_fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }
}

pub struct LaunchSpec {
    pub dir: Option<PathBuf>,
    pub dir_pin: Option<std::sync::Arc<PinnedDir>>,
    pub program: OsString,
    pub args: Vec<OsString>,
    // Without a value the command inherits this process's environment.
    pub env: Option<CallerEnv>,
    // Where a parent process records how the command ended.
    pub exit_file: Option<PathBuf>,
    // Save the output next to the exit file. Needs that parent process, and the
    // process ID and start time of the client.
    pub keep_output: Option<(u32, u64)>,
    pub stdio: Option<(OwnedFd, OwnedFd, OwnedFd)>,
    pub limit_bytes: Option<NonZeroU64>,
    pub wait_ms: u64,
    pub stop_on_disconnect: bool,
    // The command is a virtual machine, which the memory guard spares.
    pub vm: bool,
    // The kind of job, in the caller's words.
    pub label: Option<String>,
}

const CLIENT_LEFT: &str = "The client disconnected before launch. Nothing started.";

/// Wakes a poll when the peer closes the connection, or only its sending half. A client
/// that is told to stop does the latter, so that it still gets the final answer.
pub(super) fn disconnect_poll_fd(fd: &OwnedFd) -> PollFd<'_> {
    PollFd::new(fd, PollFlags::RDHUP)
}

/// Whether a poll with `disconnect_poll_fd` found that the peer has left.
pub(super) fn has_disconnected(polled: &PollFd<'_>) -> bool {
    let gone = PollFlags::RDHUP | PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL;
    polled.revents().intersects(gone)
}

pub(super) fn is_peer_disconnected(fd: &OwnedFd) -> bool {
    let zero = rustix::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        let mut fds = [disconnect_poll_fd(fd)];
        match poll(&mut fds, Some(&zero)) {
            Err(rustix::io::Errno::INTR) => {}
            Ok(_) => return has_disconnected(&fds[0]),
            Err(_) => return false,
        }
    }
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

fn hostname() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/hostname")?
        .trim()
        .to_owned())
}

pub(super) fn parse_cgroup_limit_file(path: &Path) -> Result<Option<u64>> {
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
) -> std::result::Result<(), RecheckError> {
    let mut sampled = memory_with_cgroup()?;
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
    sampled.memory.apply_reservation(Reserved::default(), None);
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

fn meminfo_bytes(info: &str, key: &str) -> Result<u64> {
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
}

fn read_host_meminfo() -> Result<(u64, u64, u64)> {
    let path = if let Some(r) = host_memory::test_root_path() {
        r.join("proc/meminfo")
    } else {
        if let Some((available_bytes, total_memory_bytes)) = host::test_host_memory() {
            let reserve_bytes = cede::host_reserve_bytes(total_memory_bytes);
            return Ok((available_bytes, total_memory_bytes, reserve_bytes));
        }
        PathBuf::from("/proc/meminfo")
    };
    let info = fs::read_to_string(path)?;
    let available_bytes = meminfo_bytes(&info, "MemAvailable:")?;
    let total_memory_bytes = meminfo_bytes(&info, "MemTotal:")?;
    let reserve_bytes = cede::host_reserve_bytes(total_memory_bytes);
    Ok((available_bytes, total_memory_bytes, reserve_bytes))
}

pub(super) fn observe_live_service_binding(
    limits: &[GroupLimit],
    active_reserved: Reserved,
    running_jobs: usize,
    vm_cache: &std::sync::Mutex<host_memory::VmSizeCache>,
) -> Option<BindingLimit> {
    let eff = effective_limits(limits)?;
    // Only the sampler saves sizes. Status may finish later with an older VM list.
    let mut vm_sizes = lock_vm_sizes(vm_cache).clone();
    let vms = host_memory::read_vm_memory(Some(&mut vm_sizes));
    let (available_bytes, total_memory_bytes, reserve_bytes) = read_host_meminfo().ok()?;
    let mut mem = Memory {
        total_memory_bytes: Some(total_memory_bytes),
        available_bytes,
        reserve_bytes: cede::admission_reserve_bytes(reserve_bytes, running_jobs),
        inherited_limit: eff.ceiling_bytes,
        cgroup_free_bytes: eff.free_bytes,
        reserved_bytes: 0,
        reserved_used_bytes: 0,
        vms,
        headroom_bytes: 0,
        binding_limit: None,
        static_limit: None,
        limits: limits.to_vec(),
    };
    mem.apply_reservation(active_reserved, None);
    mem.binding_limit
}

fn limited_current_cgroup() -> Result<(String, Vec<GroupLimit>)> {
    let (cgroup, limits) = read_cgroup_limits()?;
    if !limits.iter().any(|g| g.max_bytes.is_some()) {
        let message = if limits.is_empty() {
            "Cede found no memory limit. Pass --limit-mib or run this command in a bounded cgroup v2 scope."
        } else if scope::can_preserve_limits_for_new_scope(&cgroup, &limits) {
            "Cede found memory.high without a finite memory.max hard limit. Pass --limit-mib or run this command in a cgroup v2 scope with a finite memory.max."
        } else {
            "Cede found memory.high without a finite memory.max hard limit. Run this command in a cgroup v2 scope with a finite memory.max."
        };
        anyhow::bail!("{message}");
    }
    Ok((cgroup, limits))
}

pub(super) fn memory_with_cgroup() -> Result<MemorySample> {
    sample_memory(limited_current_cgroup, None)
}

fn sample_memory(
    read_limits: impl FnOnce() -> Result<(String, Vec<GroupLimit>)>,
    vm_cache: Option<&mut host_memory::VmSizeCache>,
) -> Result<MemorySample> {
    let vms = host_memory::read_vm_memory(vm_cache);
    let (available_bytes, total_memory_bytes, reserve_bytes) = read_host_meminfo()?;
    let (cgroup, limits) = read_limits()?;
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
        vms,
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

fn memory_with_cgroup_for_service(
    work_group: Option<&work_group::WorkGroup>,
    vm_cache: &std::sync::Mutex<host_memory::VmSizeCache>,
) -> Result<MemorySample> {
    let Some(work_group) = work_group else {
        return memory_with_cgroup();
    };
    let mut vm_sizes = lock_vm_sizes(vm_cache).clone();
    let sample = sample_memory(
        || {
            Ok((
                work_group.cgroup().to_owned(),
                work_group.ensure_limits()?.groups,
            ))
        },
        Some(&mut vm_sizes),
    );
    *lock_vm_sizes(vm_cache) = vm_sizes;
    sample
}

fn lock_vm_sizes(
    vm_cache: &std::sync::Mutex<host_memory::VmSizeCache>,
) -> std::sync::MutexGuard<'_, host_memory::VmSizeCache> {
    vm_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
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

/// Persist an owner-cancel marker without blocking on the receipt directory lock.
/// Creating the marker before checking whether the receipt is still uncollected
/// pairs with `save_locked` (which persists the final receipt before removing
/// the marker) so `cede cancel` never stalls on a slow disk and no stale marker
/// can outlive a finalized receipt. Persistence failures are queued on a bounded
/// nonblocking stderr writer so a full stderr pipe never delays SIGTERM, and the
/// marker is removed only after confirming a finalized or absent receipt (never
/// on a transient receipt read failure).
pub(super) fn record_owner_cancel(state: &Path, id: Uuid) {
    if let Err(error) = job_exit::write_owner_cancel(state, id) {
        crate::stderr::write_line_nonblocking(format_args!(
            "cede: Could not record the cancel marker for job {id}: {error:#} Continuing to stop the job."
        ));
        return;
    }
    let remove = match read_receipt_file_if_present(&receipt_path(state, id), id) {
        Ok(None) => true,
        Ok(Some(receipt)) => !receipt.service || !matches!(receipt.outcome, Outcome::Uncollected),
        Err(_) => false,
    };
    if remove {
        let _ = job_exit::remove_owner_cancel_if_regular(state, id);
    }
}

fn select_valid_termination(
    receipt: &Receipt,
    outcome: &Outcome,
    candidates: impl IntoIterator<Item = Option<Termination>>,
) -> Option<Termination> {
    let mut preview = receipt.clone();
    preview.outcome = outcome.clone();
    for term in candidates.into_iter().flatten() {
        preview.termination = Some(term.clone());
        if preview.validate_termination().is_ok() {
            return Some(term);
        }
    }
    None
}

enum SettledTermination {
    Settle(Option<Termination>),
    Defer,
}

/// Resolve the final termination cause for a settled exit. Returns `Defer` when
/// no stronger termination evidence exists and `.cancel` inspection fails, so
/// callers defer settlement and leave `.exit` and `.cancel` intact.
fn resolve_settled_termination(
    state: &Path,
    id: Uuid,
    stronger: Option<Termination>,
    known_owner_cancelled: bool,
) -> SettledTermination {
    if let Some(term) = stronger {
        return SettledTermination::Settle(Some(term));
    }
    if known_owner_cancelled {
        return SettledTermination::Settle(Some(Termination::new(TerminationCause::OwnerCancel)));
    }
    match job_exit::has_owner_cancel(state, id) {
        Ok(true) => {
            SettledTermination::Settle(Some(Termination::new(TerminationCause::OwnerCancel)))
        }
        Ok(false) => SettledTermination::Settle(None),
        Err(_) => SettledTermination::Defer,
    }
}

/// Finish the receipt of a job that outlived its service, once its scope is empty.
/// Everything else stays as the last writer left it. A receipt that is gone stays
/// gone.
fn settle_adopted(
    state: &Path,
    id: Uuid,
    cgroup_watch: Option<(&cgroup::JobCgroup, &mut cgroup::MemoryWatch)>,
    peak: Option<PeakUsage>,
    owner_cancelled: bool,
) -> Result<()> {
    // Read the exit file and compute any needed fallback OOM classification
    // before locking the state directory so a slow journal query never stalls
    // receipt saves. Preserve validated lifetime OOM evidence captured by the
    // job parent in `.exit`; consult adoption cgroup observations only when
    // parent evidence is absent or does not validate against the receipt.
    let recorded_exit = job_exit::read_exit(state, id);
    let recorded = recorded_exit.as_ref().ok().and_then(Option::as_ref);
    let need_live_fallback = recorded.is_some_and(|rec| {
        let Some(ref parent_term) = rec.termination else {
            return true;
        };
        match read_receipt_file_if_present(&receipt_path(state, id), id) {
            Ok(Some(mut preview)) => {
                preview.outcome = rec.outcome.clone();
                preview.termination = Some(parent_term.clone());
                preview.validate_termination().is_err()
            }
            _ => true,
        }
    });
    let live_termination = if need_live_fallback {
        recorded.and_then(|rec| {
            cgroup_watch.and_then(|(cg, watch)| cg.classify_memory_termination(watch, &rec.outcome))
        })
    } else {
        None
    };
    let pre_cancelled =
        owner_cancelled || matches!(job_exit::has_owner_cancel(state, id), Ok(true));

    let directory = File::open(state)?;
    directory.lock()?;
    let Some(mut receipt) = read_receipt_file_if_present(&receipt_path(state, id), id)? else {
        let _ = job_exit::remove_owner_cancel_if_regular(state, id);
        return Ok(());
    };
    if !receipt.service || !matches!(receipt.outcome, Outcome::Uncollected) {
        if peak.is_none() {
            let _ = job_exit::remove_owner_cancel_if_regular(state, id);
            return Ok(());
        }
        receipt.peak = peak.or(receipt.peak);
        save_locked(&directory, state, &receipt)?;
        if !receipt.service {
            let _ = job_exit::remove_owner_cancel_if_regular(state, id);
        }
        return Ok(());
    }
    let settled = if let Ok(Some(rec)) = recorded_exit {
        let stronger =
            select_valid_termination(&receipt, &rec.outcome, [rec.termination, live_termination]);
        match resolve_settled_termination(state, id, stronger, pre_cancelled) {
            SettledTermination::Settle(termination) => {
                receipt.outcome = rec.outcome;
                receipt.process = None;
                receipt.recorded_at_unix_ms = rec.ended_at_unix_ms.max(receipt.sampled_at_unix_ms);
                receipt.termination = termination;
                true
            }
            SettledTermination::Defer => false,
        }
    } else {
        false
    };
    if !settled && peak.is_none() {
        // The receipt remains uncollected because no recorded exit was read or
        // cancel status could not be verified; keep any `.exit` and `.cancel`
        // markers until a final receipt is persisted or absent.
        return Ok(());
    }
    receipt.peak = peak.or(receipt.peak);
    save_locked(&directory, state, &receipt)
}

/// Fill in the exit that the job's parent recorded. Only call this once the job's
/// scope is empty. When an empty scope could still be opened, consult its
/// captured cgroup observations as fallback OOM evidence if `.exit` has no valid
/// termination cause. Without a readable exit record or verifiable cancel
/// status, leave the receipt uncollected so markers stay intact.
fn settle_from_recorded_exit(
    state: &Path,
    receipt: &mut Receipt,
    empty_cgroup: Option<&cgroup::JobCgroup>,
) -> bool {
    if !receipt.service || !matches!(receipt.outcome, Outcome::Uncollected) {
        return false;
    }
    let Ok(Some(rec)) = job_exit::read_exit(state, receipt.id) else {
        return false;
    };
    let stronger =
        select_valid_termination(receipt, &rec.outcome, [rec.termination]).or_else(|| {
            let cgroup = empty_cgroup?;
            let mut watch = cgroup::MemoryWatch::new(cgroup);
            let live = cgroup.classify_memory_termination(&mut watch, &rec.outcome);
            select_valid_termination(receipt, &rec.outcome, [live])
        });
    let SettledTermination::Settle(termination) =
        resolve_settled_termination(state, receipt.id, stronger, false)
    else {
        return false;
    };
    receipt.outcome = rec.outcome;
    receipt.process = None;
    receipt.recorded_at_unix_ms = rec.ended_at_unix_ms.max(receipt.sampled_at_unix_ms);
    receipt.termination = termination;
    if receipt.peak.is_none() {
        receipt.peak = empty_cgroup.and_then(cgroup::JobCgroup::read_peak);
    }
    true
}

/// Bring an uncollected receipt up to date if its job has ended. Changes nothing on
/// disk. True means that the result is lost.
pub fn settle_if_ended(state: &Path, receipt: &mut Receipt) -> bool {
    if !receipt.service || !matches!(receipt.outcome, Outcome::Uncollected) {
        return false;
    }
    let Some(cgroup::ScopeProbe::Empty(empty_cgroup)) = probe_job_scope(
        receipt.id,
        &receipt.host,
        receipt.uid,
        receipt.boundary.as_ref(),
    ) else {
        return false;
    };
    if settle_from_recorded_exit(state, receipt, empty_cgroup.as_deref()) {
        return false;
    }
    // A service that saves the final receipt then removes the recorded exit.
    let path = receipt_path(state, receipt.id);
    if let Ok(Some(fresh)) = read_receipt_file_if_present(&path, receipt.id) {
        *receipt = fresh;
    }
    matches!(receipt.outcome, Outcome::Uncollected)
}

pub(super) fn save(state: &Path, receipt: &Receipt) -> Result<()> {
    let directory = File::open(state)?;
    directory.lock()?;
    save_locked(&directory, state, receipt)
}

fn save_locked(directory: &File, state: &Path, receipt: &Receipt) -> Result<()> {
    receipt.validate(receipt.id)?;
    let target = receipt_path(state, receipt.id);
    let target_exists = match target.symlink_metadata() {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(NonRegularReceipt { path: target }.into());
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let mut tmp = tempfile::NamedTempFile::new_in(state)?;
    serde_json::to_writer(&mut tmp, receipt)?;
    ensure!(
        tmp.as_file().metadata()?.len() <= MAX_RECEIPT_BYTES,
        "The receipt exceeds the 1 MiB size limit."
    );
    if !target_exists {
        let listing = receipt_files(state)?;
        let mut remaining = listing.files.len() + listing.errors.len();
        let mut unsupported_error: Option<anyhow::Error> = None;
        let mut unreadable_error: Option<String> = listing.errors.first().map(|bad| {
            if bad.error.is::<NonRegularReceipt>() {
                format!("{:#}", bad.error)
            } else {
                format!(
                    "Receipt file {} could not be validated. {:#}",
                    bad.path.display(),
                    bad.error
                )
            }
        });
        for (_, path, id) in listing.files {
            if remaining < MAX_RECEIPTS {
                break;
            }
            match read_receipt_file_if_present(&path, id) {
                Ok(Some(old)) if !matches!(old.outcome, Outcome::Uncollected) => {
                    fs::remove_file(path)?;
                    let _ = fs::remove_file(output_path(state, id));
                    let _ = job_exit::remove_owner_cancel_if_regular(state, id);
                    remaining -= 1;
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    remaining -= 1;
                }
                Err(error) if error.is::<UnsupportedSchema>() => {
                    if unsupported_error.is_none() {
                        unsupported_error = Some(error);
                    }
                }
                Err(error) => {
                    if unreadable_error.is_none() {
                        unreadable_error = Some(if error.is::<NonRegularReceipt>() {
                            format!("{error:#}")
                        } else {
                            format!(
                                "Receipt file {} could not be validated. {error:#}",
                                path.display()
                            )
                        });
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
                "Unresolved attempts fill the receipt store. Confirm that a workload has finished, then move its receipt file out of the state directory to make room."
            );
        }
    }
    tmp.as_file().sync_all()?;
    tmp.persist(&target)?;
    if let Err(error) = directory.sync_all() {
        // The caller gives up on this job, so its receipt must not keep a key.
        if !target_exists && let Err(left) = fs::remove_file(&target) {
            return Err(error)
                .context(format!("Cannot remove {} either. {left}", target.display()));
        }
        return Err(error.into());
    }
    if receipt.service && !matches!(receipt.outcome, Outcome::Uncollected) {
        // The receipt has the result now.
        let _ = fs::remove_file(job_exit::exit_path(state, receipt.id));
        let _ = job_exit::remove_owner_cancel_if_regular(state, receipt.id);
    }
    Ok(())
}

fn check_state_dir(meta: &fs::Metadata) -> Result<()> {
    let uid = getuid().as_raw();
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700,
        "The state directory must belong to you and have mode 0700."
    );
    Ok(())
}

fn prepare(state: &Path) -> Result<u64> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state)?;
    let meta = state.symlink_metadata()?;
    check_state_dir(&meta)?;
    Ok(meta.dev())
}

pub fn is_scope_empty_for(id: Uuid, host: &str, uid: u32, boundary: Option<&Boundary>) -> bool {
    job_scope_empty(id, host, uid, boundary) == Some(true)
}

fn probe_job_scope(
    id: Uuid,
    host: &str,
    uid: u32,
    boundary: Option<&Boundary>,
) -> Option<cgroup::ScopeProbe> {
    let scope = boundary?.cgroup.as_str();
    let cur_uid = getuid().as_raw();
    if host != hostname().ok()? || uid != cur_uid || !scope::is_job_scope_cgroup(scope, cur_uid, id)
    {
        return None;
    }
    cgroup::probe_scope_in_root(Path::new("/sys/fs/cgroup"), scope).ok()
}

/// Whether nothing of a job is left in its scope. `None` if Cede cannot tell.
fn job_scope_empty(id: Uuid, host: &str, uid: u32, boundary: Option<&Boundary>) -> Option<bool> {
    Some(matches!(
        probe_job_scope(id, host, uid, boundary)?,
        cgroup::ScopeProbe::Empty(_)
    ))
}

pub fn set_pause(state: &Path, pause: bool) -> Result<PauseReport> {
    let (host, actor, observed_at_unix_ms) = (hostname()?, getuid().as_raw(), now_unix_ms()?);
    let service_state =
        service::ping_service(state).map_or(ServiceHealth::Unreachable, |(s, _, _, _)| s);
    let mut report = PauseReport {
        host,
        actor,
        observed_at_unix_ms,
        paused: pause,
        changed: false,
        service_state,
        paused_at_unix_ms: None,
        error: None,
    };
    if pause {
        prepare(state)?;
        let dir = File::open(state)?;
        dir.lock()?;
        match read_pause_file(state) {
            Ok(Some(ts)) => report.paused_at_unix_ms = Some(ts),
            Err(e) => report.error = Some(e),
            Ok(None) => {
                let mut tmp = tempfile::NamedTempFile::new_in(state)?;
                serde_json::to_writer(
                    &mut tmp,
                    &PauseFile {
                        paused_at_unix_ms: observed_at_unix_ms,
                    },
                )?;
                tmp.as_file().sync_all()?;
                tmp.persist(state.join(PAUSE_FILE))?;
                dir.sync_all()?;
                (report.changed, report.paused_at_unix_ms) = (true, Some(observed_at_unix_ms));
            }
        }
        return Ok(report);
    }
    match state.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(e.into()),
        Ok(meta) => check_state_dir(&meta)?,
    }
    let dir = File::open(state)?;
    dir.lock()?;
    match fs::remove_file(state.join(PAUSE_FILE)) {
        Ok(()) => {
            dir.sync_all()?;
            report.changed = true;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "Cannot remove {}. New jobs remain paused.",
                    state.join(PAUSE_FILE).display()
                )
            });
        }
    }
    Ok(report)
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
        exit_file: None,
        keep_output: None,
        stdio: None,
        limit_bytes,
        wait_ms: 0,
        stop_on_disconnect: false,
        vm: false,
        label: None,
    };
    let lacked_memory = std::cell::Cell::new(false);
    let code = supervise_direct(state, requested_bytes, spec, |receipt| {
        crate::stderr::write_line(format_args!("cede: receipt {}", receipt.id));
        if matches!(
            receipt.outcome,
            Outcome::Deferred { .. } | Outcome::Cancelled
        ) {
            crate::stderr::write_line(format_args!("{receipt}"));
            lacked_memory.set(receipt.lacked_host_memory());
        } else if let Some(msg) = receipt
            .memory
            .vms
            .as_deref()
            .and_then(crate::receipt::VmMemory::uncounted_sentence)
        {
            crate::stderr::write_line(format_args!("cede: {msg}"));
        }
    })?;
    // Only now, because the run held the lock that other direct runs need.
    if lacked_memory.get()
        && let Some(line) = host_memory::holders_line()
    {
        crate::stderr::write_line(format_args!("cede: {line}"));
    }
    Ok(code)
}

fn outcome_from_status(status: ExitStatus) -> Result<Outcome> {
    Ok(if let Some(code) = status.code() {
        Outcome::Exited {
            code: u8::try_from(code)?,
        }
    } else {
        let signal = status.signal().context("missing signal")?;
        Outcome::Signaled { signal }
    })
}

fn finish_receipt(
    state: &Path,
    receipt: &mut Receipt,
    status: ExitStatus,
    termination: Option<crate::receipt::Termination>,
    peak: Option<crate::receipt::PeakUsage>,
) -> Result<u8> {
    receipt.outcome = outcome_from_status(status)?;
    receipt.termination = termination;
    receipt.peak = peak;
    receipt.recorded_at_unix_ms = now_unix_ms()?;
    save(state, receipt)
        .context("The command ran. Cede could not save the result. Check before you retry.")?;
    if let Some(notice) = receipt.format_end_notice() {
        crate::stderr::write_line(format_args!("{notice}"));
    }
    Ok(receipt.outcome.exit_code())
}

fn finish_launch_failed(
    state: &Path,
    receipt: &mut Receipt,
    recheck_memory: Option<Box<Memory>>,
) -> Result<()> {
    receipt.recheck_memory = recheck_memory.map(|m| *m);
    receipt.outcome = Outcome::LaunchFailed;
    receipt.recorded_at_unix_ms = now_unix_ms()?;
    save(state, receipt)?;
    Ok(())
}

struct SlotLock {
    _file: File,
    free: bool,
}

fn build_receipt_at(
    id: Uuid,
    requested_bytes: NonZeroU64,
    memory: Memory,
    boundary: Boundary,
    outcome: Outcome,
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
        wait: None,
        outcome,
        hold: None,
        termination: None,
        guard: None,
        stopped_on_disconnect: false,
        service: false,
        key: None,
        label: None,
        vm: false,
        process: None,
        peak: None,
    })
}

fn direct_outcome(
    state: &Path,
    work_dir: &Path,
    memory: &Memory,
    boundary: &Boundary,
    requested_bytes: NonZeroU64,
    slot_free: bool,
) -> (Outcome, Option<HoldRecord>) {
    let (hold, pause_error) = if slot_free {
        host::check_direct_hold(state, work_dir)
    } else {
        (None, None)
    };
    let max = memory
        .expected_static_limit(Some(boundary))
        .map_or(u64::MAX, |l| l.limit_bytes);
    let static_lim = cede::StaticLimits {
        total_memory_bytes: max,
        reserve_bytes: 0,
        ceiling_bytes: max,
    };
    match cede::decide_with_hold(
        memory.budget(Some(boundary)),
        static_lim,
        requested_bytes,
        slot_free,
        hold,
        true,
        false,
    ) {
        cede::AdmissionAction::Admit => (Outcome::Uncollected, None),
        cede::AdmissionAction::Defer(r) | cede::AdmissionAction::Queue(r) => (
            Outcome::Deferred {
                reason: Reason::from(r),
            },
            HoldRecord::from_wait_block(r, pause_error.as_deref()),
        ),
    }
}

fn watch_direct_scoped_child(
    mut child: std::process::Child,
    pidfd: Option<OwnedFd>,
    cgroup: &cgroup::JobCgroup,
) -> Result<(
    ExitStatus,
    cgroup::MemoryWatch,
    Option<crate::receipt::PeakUsage>,
)> {
    let mut memory_watch = cgroup::MemoryWatch::new(cgroup);
    let Some(pidfd) = pidfd else {
        let status = child.wait()?;
        memory_watch.sample(cgroup);
        let peak = memory_watch.usage();
        return Ok((status, memory_watch, peak));
    };
    loop {
        memory_watch.sample(cgroup);
        if let Some(status) = child.try_wait()? {
            memory_watch.sample(cgroup);
            let peak = memory_watch.usage();
            return Ok((status, memory_watch, peak));
        }
        let mut poll_fds = Vec::with_capacity(3);
        poll_fds.push(rustix::event::PollFd::new(
            &pidfd,
            rustix::event::PollFlags::IN,
        ));
        memory_watch.push_poll_fds(cgroup, &mut poll_fds);
        let wait = memory_watch
            .next_sample_in()
            .and_then(|wait| rustix::time::Timespec::try_from(wait).ok());
        if matches!(
            rustix::event::poll(&mut poll_fds, wait.as_ref()),
            Err(error) if error != rustix::io::Errno::INTR
        ) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

fn supervise_direct_scoped(
    state: &Path,
    requested_bytes: NonZeroU64,
    limit_bytes: NonZeroU64,
    slot: &SlotLock,
    spec: LaunchSpec,
    mut announce: impl FnMut(&Receipt),
) -> Result<u8> {
    let _ = scope::check_can_create_scope(requested_bytes, Some(limit_bytes), &spec, None)?;
    let id = Uuid::new_v4();
    let work_dir = match &spec.dir {
        Some(dir) => dir.clone(),
        None => std::env::current_dir()?,
    };
    let prepared = scope::prepare(
        state,
        id,
        requested_bytes,
        Some(limit_bytes),
        spec,
        None,
        None,
        true,
    )?;
    let (outcome, hold) = direct_outcome(
        state,
        &work_dir,
        &prepared.memory,
        &prepared.boundary,
        requested_bytes,
        slot.free,
    );
    let mut receipt = build_receipt_at(
        id,
        requested_bytes,
        prepared.memory.clone(),
        prepared.boundary.clone(),
        outcome,
        now_unix_ms()?,
    )?;
    receipt.hold = hold;
    if let Outcome::Deferred { .. } = receipt.outcome {
        prepared.abort();
        save(state, &receipt)
            .context("Cede could not save the receipt. The command did not start.")?;
        announce(&receipt);
        return Ok(receipt.outcome.exit_code());
    }
    let cgroup = match cgroup::JobCgroup::open(&prepared.boundary.cgroup) {
        Ok(cgroup) => cgroup,
        Err(error) => {
            prepared.abort();
            return Err(error);
        }
    };
    let pidfd = i32::try_from(prepared.child_pid())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .and_then(|pid| {
            rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
        });
    if let Err(error) = save(state, &receipt) {
        prepared.abort();
        return Err(error).context("Cede could not save the receipt. The command did not start.");
    }
    announce(&receipt);
    let child = match prepared.launch(None) {
        Ok(scope::ScopeOutcome::Running(child)) => child,
        Ok(scope::ScopeOutcome::LaunchFailed {
            message,
            recheck_memory,
        }) => {
            finish_launch_failed(state, &mut receipt, recheck_memory)?;
            return Err(anyhow::anyhow!(message)).context("Cede could not launch the command.");
        }
        Err(error) => {
            return Err(error);
        }
    };
    let (status, mut memory_watch, peak) = watch_direct_scoped_child(child, pidfd, &cgroup)
        .context("Cede lost the exit status. Check the command before you retry.")?;
    let outcome = outcome_from_status(status)?;
    let termination = cgroup.classify_memory_termination(&mut memory_watch, &outcome);
    finish_receipt(state, &mut receipt, status, termination, peak)
}

fn supervise_direct(
    state: &Path,
    requested_bytes: NonZeroU64,
    spec: LaunchSpec,
    mut announce: impl FnMut(&Receipt),
) -> Result<u8> {
    let file = File::options()
        .create(true)
        .append(true)
        .open(state.join("foreground.lock"))?;
    let free = match file.try_lock() {
        Ok(()) => true,
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(error)) => return Err(error.into()),
    };
    let slot = SlotLock { _file: file, free };
    if let Some(limit_bytes) = spec.limit_bytes {
        return supervise_direct_scoped(state, requested_bytes, limit_bytes, &slot, spec, announce);
    }

    let id = Uuid::new_v4();
    let sampled = memory_with_cgroup()?;
    let (memory, cgroup, sampled_at_unix_ms) = (sampled.memory, sampled.cgroup, now_unix_ms()?);
    let leaf_limited = memory.limits.first().is_some_and(|g| g.path == cgroup);
    let expected_cgroup = cgroup.clone();
    let boundary = Boundary::inherited(cgroup, leaf_limited);
    let work_dir = match &spec.dir {
        Some(dir) => dir.clone(),
        None => std::env::current_dir()?,
    };
    let (outcome, hold) = direct_outcome(
        state,
        &work_dir,
        &memory,
        &boundary,
        requested_bytes,
        slot.free,
    );
    let mut receipt = build_receipt_at(
        id,
        requested_bytes,
        memory,
        boundary,
        outcome,
        sampled_at_unix_ms,
    )?;
    receipt.hold = hold;
    save(state, &receipt).context("Cede could not save the receipt. The command did not start.")?;
    announce(&receipt);
    if let Outcome::Deferred { .. } = receipt.outcome {
        return Ok(receipt.outcome.exit_code());
    }

    let recheck =
        verify_inherited_boundary(&expected_cgroup, &receipt.memory.limits, requested_bytes);
    if let Err(recheck_err) = recheck {
        let (error, recheck_memory) = match recheck_err {
            RecheckError::Capacity { message, memory } => (anyhow::anyhow!(message), Some(memory)),
            RecheckError::Other(err) => (err, None),
        };
        finish_launch_failed(state, &mut receipt, recheck_memory)?;
        return Err(error);
    }
    if let (Some(dir), Some(pin)) = (&spec.dir, &spec.dir_pin)
        && let Err(error) = pin.verify_path(dir)
    {
        finish_launch_failed(state, &mut receipt, None)?;
        return Err(error);
    }

    let mut command = Command::new(&spec.program);
    command.args(&spec.args).envs(caller::disk_temp_dir());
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
    let spawned = scope::spawn_with_oom_score_adj(&mut command);
    drop(command);
    drop(spec.dir_pin);
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            finish_launch_failed(state, &mut receipt, None)?;
            return Err(error).context("Cede could not launch the command.");
        }
    };
    let status = child
        .wait()
        .context("Cede lost the exit status. Check the command before you retry.")?;
    finish_receipt(state, &mut receipt, status, None, None)
}

pub fn status(state: &Path, recent_limit: Option<usize>) -> Result<StatusReport> {
    let mut report = status_without_host_memory(state, recent_limit)?;
    let mut host_memory = host_memory::read_host_memory(&report.workloads, report.running_jobs);
    host_memory.work_group.clone_from(&report.work_group);
    report.host_memory = Some(host_memory);
    Ok(report)
}

fn status_without_host_memory(state: &Path, recent_limit: Option<usize>) -> Result<StatusReport> {
    let service_state = match service::query_status(state)? {
        service::StatusQuery::Live(mut report) => {
            if let Some(limit) = recent_limit {
                let scan = scan_status_receipts(state, 0, limit, |id| {
                    report.workloads.iter().any(|w| w.id == *id)
                });
                report.attach_recent(scan);
            }
            return Ok(*report);
        }
        service::StatusQuery::Stopped => ServiceHealth::Stopped,
        service::StatusQuery::Unreachable => ServiceHealth::Unreachable,
    };
    let uid = getuid().as_raw();
    let host = hostname()?;
    let observed_at_unix_ms = now_unix_ms()?;
    let mut scan = scan_status_receipts(
        state,
        MAX_STATUS_UNRESOLVED,
        recent_limit.unwrap_or(0),
        |_| false,
    );
    scan.settle(recent_limit.unwrap_or(0), |receipt| {
        settle_if_ended(state, receipt);
    });
    Ok(StatusReport::offline(
        host,
        Some(uid),
        observed_at_unix_ms,
        service_state,
        scan,
        recent_limit,
        pause_hold_record(&read_pause_file(state)),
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
    let (service_state, cancel_authorized, guard, work_group) = service::ping_service(state)?;
    let jobs_pressure = || host::read_jobs_pressure(&work_group.as_ref()?.cgroup);
    let obs = host::read_host_observation(state, &host::DiskProber::new(None), jobs_pressure);
    let host_checks = HostChecks::from_observation(&obs);
    let (unresolved_receipts, receipt_scan_error) = scan_unresolved_ids(state);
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
        guard,
        work_group,
        enforced_limits,
        pause: pause_hold_record(&obs.pause),
        host_checks: Some(host_checks),
        receipt_scan_ok: receipt_scan_error.is_none(),
        receipt_scan_error,
        unresolved_receipts,
        permissions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn save_keeps_the_previous_receipt_when_the_new_one_is_too_large() {
        let state = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let mut receipt: Receipt = serde_json::from_value(serde_json::json!({
            "schema": 3, "id": id, "host": "test", "uid": 1000,
            "sampled_at_unix_ms": 1, "recorded_at_unix_ms": 2, "requested_bytes": 1,
            "memory": {
                "available_bytes": 10, "reserve_bytes": 1, "ceiling_bytes": 4,
                "cgroup_free_bytes": 4, "headroom_bytes": 4,
                "limits": [{"path": "/pool", "max_bytes": 4, "current_bytes": 0}]
            },
            "boundary": Boundary::inherited("/pool".to_owned(), true),
            "outcome": {"kind": "uncollected"}
        }))
        .unwrap();
        let base_size = serde_json::to_vec(&receipt).unwrap().len() - receipt.host.len();
        receipt.host = "x".repeat((1 << 20) - base_size);
        save(state.path(), &receipt).unwrap();
        let path = receipt_path(state.path(), id);
        assert_eq!(fs::metadata(&path).unwrap().len(), 1 << 20);
        assert!(read_receipt_file_if_present(&path, id).unwrap().is_some());

        receipt.host.push('x');
        let error = save(state.path(), &receipt).unwrap_err();
        assert!(error.to_string().contains("1 MiB size limit"));
        assert_eq!(fs::metadata(&path).unwrap().len(), 1 << 20);

        receipt.host = "test".to_owned();
        // Saving the peak keeps an outcome that another writer has saved.
        receipt.outcome = Outcome::Exited { code: 3 };
        save(state.path(), &receipt).unwrap();
        let peak = PeakUsage {
            memory_bytes: 7,
            swap_bytes: None,
            at_least: false,
            own_bytes: None,
        };
        // Only a job in its own scope can have a peak.
        assert!(settle_adopted(state.path(), id, None, Some(peak), false).is_err());
        receipt.service = true;
        save(state.path(), &receipt).unwrap();
        settle_adopted(state.path(), id, None, Some(peak), false).unwrap();
        let saved = read_receipt_file_if_present(&receipt_path(state.path(), id), id);
        let saved = saved.unwrap().unwrap();
        assert_eq!(saved.outcome, Outcome::Exited { code: 3 });
        assert_eq!(saved.peak.unwrap().memory_bytes, 7);
        // A receipt that is gone stays gone.
        let gone = Uuid::new_v4();
        settle_adopted(state.path(), gone, None, Some(peak), false).unwrap();
        assert!(!receipt_path(state.path(), gone).exists());
    }

    fn adopted_test_receipt(id: Uuid, scope: &str, limit: Option<u64>) -> Receipt {
        let boundary = match limit {
            Some(bytes) => {
                Boundary::created_scope(scope.to_owned(), NonZeroU64::new(bytes).unwrap())
            }
            None => Boundary::inherited(scope.to_owned(), false),
        };
        serde_json::from_value(serde_json::json!({
            "schema": 3, "id": id, "host": "test", "uid": 1000,
            "sampled_at_unix_ms": 1, "recorded_at_unix_ms": 2, "requested_bytes": 1,
            "memory": {
                "available_bytes": 100, "reserve_bytes": 10, "ceiling_bytes": 64,
                "cgroup_free_bytes": 64, "headroom_bytes": 64,
                "limits": [{"path": "/s.slice", "max_bytes": 64, "current_bytes": 0}]
            },
            "boundary": boundary,
            "outcome": {"kind": "uncollected"},
            "service": true
        }))
        .unwrap()
    }

    #[test]
    fn settle_adopted_restores_owner_cancel_and_cleans_marker() {
        let state = tempfile::tempdir().unwrap();
        let cancel_id = Uuid::new_v4();
        let cancel_scope = format!("/s.slice/cede-{cancel_id}.scope");
        save(
            state.path(),
            &adopted_test_receipt(cancel_id, &cancel_scope, None),
        )
        .unwrap();
        record_owner_cancel(state.path(), cancel_id);
        assert!(job_exit::has_owner_cancel(state.path(), cancel_id).unwrap());
        fs::write(
            job_exit::exit_path(state.path(), cancel_id),
            r#"{"kind":"signaled","signal":15}"#,
        )
        .unwrap();
        settle_adopted(state.path(), cancel_id, None, None, false).unwrap();
        let settled =
            read_receipt_file_if_present(&receipt_path(state.path(), cancel_id), cancel_id)
                .unwrap()
                .unwrap();
        assert_eq!(settled.outcome, Outcome::Signaled { signal: 15 });
        assert_eq!(
            settled.termination,
            Some(Termination::new(TerminationCause::OwnerCancel))
        );
        assert!(!job_exit::cancel_path(state.path(), cancel_id).exists());
        // Recording cancel on an already-final receipt must not leave a stale marker.
        record_owner_cancel(state.path(), cancel_id);
        assert!(!job_exit::cancel_path(state.path(), cancel_id).exists());
    }

    #[test]
    fn settle_adopted_preserves_cancel_marker_across_unresolved_and_transient_exit_read_failure() {
        let state = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let scope = format!("/s.slice/cede-{id}.scope");
        save(state.path(), &adopted_test_receipt(id, &scope, None)).unwrap();
        record_owner_cancel(state.path(), id);
        assert!(job_exit::has_owner_cancel(state.path(), id).unwrap());

        // Missing `.exit` leaves the receipt uncollected and preserves `.cancel`.
        settle_adopted(state.path(), id, None, None, false).unwrap();
        let still_uncollected = read_receipt_file_if_present(&receipt_path(state.path(), id), id)
            .unwrap()
            .unwrap();
        assert!(matches!(still_uncollected.outcome, Outcome::Uncollected));
        assert!(job_exit::has_owner_cancel(state.path(), id).unwrap());

        // Transient `.exit` read/parse error also leaves the receipt uncollected
        // and preserves `.cancel`.
        let exit_file = job_exit::exit_path(state.path(), id);
        fs::write(&exit_file, "{partial").unwrap();
        settle_adopted(state.path(), id, None, None, false).unwrap();
        assert!(job_exit::has_owner_cancel(state.path(), id).unwrap());

        fs::write(&exit_file, r#"{"kind":"signaled","signal":15}"#).unwrap();
        if getuid().as_raw() != 0 {
            fs::set_permissions(&exit_file, fs::Permissions::from_mode(0o000)).unwrap();
            settle_adopted(state.path(), id, None, None, false).unwrap();
            assert!(job_exit::has_owner_cancel(state.path(), id).unwrap());
            fs::set_permissions(&exit_file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Once `.exit` is readable again, settlement recovers `owner_cancel`
        // and removes both `.exit` and `.cancel` after persisting the final receipt.
        settle_adopted(state.path(), id, None, None, false).unwrap();
        let settled = read_receipt_file_if_present(&receipt_path(state.path(), id), id)
            .unwrap()
            .unwrap();
        assert_eq!(settled.outcome, Outcome::Signaled { signal: 15 });
        assert_eq!(
            settled.termination,
            Some(Termination::new(TerminationCause::OwnerCancel))
        );
        assert!(!job_exit::cancel_path(state.path(), id).exists());
        assert!(!exit_file.exists());
    }

    #[test]
    fn settle_adopted_restores_own_limit_oom_cause_and_validates_recorded_exit() {
        let state = tempfile::tempdir().unwrap();
        let cg_root = tempfile::tempdir().unwrap();
        let oom_id = Uuid::new_v4();
        let oom_scope = format!("/s.slice/cede-{oom_id}.scope");
        save(
            state.path(),
            &adopted_test_receipt(oom_id, &oom_scope, Some(33_554_432)),
        )
        .unwrap();
        let leaf = cg_root.path().join(oom_scope.trim_start_matches('/'));
        fs::create_dir_all(&leaf).unwrap();
        fs::write(
            cg_root.path().join("s.slice/memory.events.local"),
            "oom 0\noom_kill 0\n",
        )
        .unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 1\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", "oom 0\noom_kill 0\n"),
            ("memory.events.local", "oom 0\noom_kill 0\n"),
            ("memory.max", "33554432\n"),
        ] {
            fs::write(leaf.join(name), value).unwrap();
        }
        let cg = cgroup::JobCgroup::open_adopted_at(cg_root.path(), &oom_scope).unwrap();
        let mut watch = cgroup::MemoryWatch::new(&cg);
        fs::write(leaf.join("memory.events"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(leaf.join("memory.events.local"), "oom 1\noom_kill 1\n").unwrap();
        fs::write(
            job_exit::exit_path(state.path(), oom_id),
            r#"{"kind":"signaled","signal":9}"#,
        )
        .unwrap();
        // Memory kill takes precedence over owner cancel.
        settle_adopted(state.path(), oom_id, Some((&cg, &mut watch)), None, true).unwrap();
        let settled_oom = read_receipt_file_if_present(&receipt_path(state.path(), oom_id), oom_id)
            .unwrap()
            .unwrap();
        assert_eq!(settled_oom.outcome, Outcome::Signaled { signal: 9 });
        assert_eq!(
            settled_oom.termination,
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(oom_scope),
                Some(33_554_432),
            ))
        );

        // Recorded OOM cause in .exit is restored when scope vanished before restart,
        // and an invalid termination in .exit is safely ignored.
        let vanished_id = Uuid::new_v4();
        let vanished_scope = format!("/s.slice/cede-{vanished_id}.scope");
        let mut vanished = adopted_test_receipt(vanished_id, &vanished_scope, Some(16_777_216));
        fs::write(
            job_exit::exit_path(state.path(), vanished_id),
            serde_json::json!({
                "kind": "signaled",
                "signal": 9,
                "termination": {
                    "cause": "job_limit",
                    "limit_cgroup": vanished_scope,
                    "limit_bytes": 16_777_216
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(settle_from_recorded_exit(state.path(), &mut vanished, None));
        assert_eq!(
            vanished.termination,
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(vanished_scope),
                Some(16_777_216),
            ))
        );

        let bad_id = Uuid::new_v4();
        let bad_scope = format!("/s.slice/cede-{bad_id}.scope");
        let mut bad = adopted_test_receipt(bad_id, &bad_scope, Some(16_777_216));
        fs::write(
            job_exit::exit_path(state.path(), bad_id),
            serde_json::json!({
                "kind": "signaled",
                "signal": 9,
                "termination": {
                    "cause": "job_limit",
                    "limit_cgroup": "/unrelated.slice",
                    "limit_bytes": 16_777_216
                }
            })
            .to_string(),
        )
        .unwrap();
        assert!(settle_from_recorded_exit(state.path(), &mut bad, None));
        assert_eq!(bad.termination, None);
    }

    #[test]
    fn settle_adopted_defers_across_cancel_inspection_failure_unless_stronger_evidence_exists() {
        let state = tempfile::tempdir().unwrap();
        let target = state.path().join("target.txt");
        fs::write(&target, "keep").unwrap();
        let read_receipt = |id| {
            read_receipt_file_if_present(&receipt_path(state.path(), id), id)
                .unwrap()
                .unwrap()
        };

        // 1. Non-regular `.cancel` defers settlement and keeps `.exit` and `.cancel`.
        let id = Uuid::new_v4();
        let scope = format!("/s.slice/cede-{id}.scope");
        save(state.path(), &adopted_test_receipt(id, &scope, None)).unwrap();
        let exit_file = job_exit::exit_path(state.path(), id);
        fs::write(&exit_file, r#"{"kind":"signaled","signal":15}"#).unwrap();
        let cancel_file = job_exit::cancel_path(state.path(), id);
        std::os::unix::fs::symlink(&target, &cancel_file).unwrap();

        let mut preview = read_receipt(id);
        assert!(!settle_from_recorded_exit(state.path(), &mut preview, None));
        assert!(matches!(preview.outcome, Outcome::Uncollected));

        let peak = PeakUsage {
            memory_bytes: 4096,
            swap_bytes: Some(0),
            at_least: false,
            own_bytes: None,
        };
        settle_adopted(state.path(), id, None, Some(peak), false).unwrap();
        let still_uncollected = read_receipt(id);
        assert!(matches!(still_uncollected.outcome, Outcome::Uncollected));
        assert_eq!(still_uncollected.peak, Some(peak));
        assert!(exit_file.exists() && cancel_file.symlink_metadata().is_ok());

        // Restoring a regular `.cancel` settles with `owner_cancel` and cleans up.
        fs::remove_file(&cancel_file).unwrap();
        job_exit::write_owner_cancel(state.path(), id).unwrap();
        settle_adopted(state.path(), id, None, None, false).unwrap();
        let settled = read_receipt(id);
        assert_eq!(settled.outcome, Outcome::Signaled { signal: 15 });
        assert_eq!(
            settled.termination,
            Some(Termination::new(TerminationCause::OwnerCancel))
        );
        assert_eq!(settled.peak, Some(peak));
        assert!(!exit_file.exists() && !cancel_file.exists());

        // 2. Validated memory kill settles even when `.cancel` fails inspection.
        let oom_id = Uuid::new_v4();
        let oom_scope = format!("/s.slice/cede-{oom_id}.scope");
        save(
            state.path(),
            &adopted_test_receipt(oom_id, &oom_scope, Some(16_777_216)),
        )
        .unwrap();
        let oom_exit = job_exit::exit_path(state.path(), oom_id);
        fs::write(
            &oom_exit,
            serde_json::json!({
                "kind": "signaled",
                "signal": 9,
                "termination": {
                    "cause": "job_limit",
                    "limit_cgroup": oom_scope,
                    "limit_bytes": 16_777_216
                }
            })
            .to_string(),
        )
        .unwrap();
        let oom_cancel = job_exit::cancel_path(state.path(), oom_id);
        std::os::unix::fs::symlink(&target, &oom_cancel).unwrap();
        settle_adopted(state.path(), oom_id, None, None, false).unwrap();
        let settled_oom = read_receipt(oom_id);
        assert_eq!(
            settled_oom.termination,
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(oom_scope),
                Some(16_777_216),
            ))
        );
        assert!(!oom_exit.exists() && oom_cancel.symlink_metadata().is_ok());

        // 3. In-memory owner cancellation settles even when `.cancel` fails inspection.
        let mem_id = Uuid::new_v4();
        save(
            state.path(),
            &adopted_test_receipt(mem_id, &format!("/s.slice/cede-{mem_id}.scope"), None),
        )
        .unwrap();
        fs::write(
            job_exit::exit_path(state.path(), mem_id),
            r#"{"kind":"signaled","signal":15}"#,
        )
        .unwrap();
        let mem_cancel = job_exit::cancel_path(state.path(), mem_id);
        std::os::unix::fs::symlink(&target, &mem_cancel).unwrap();
        settle_adopted(state.path(), mem_id, None, None, true).unwrap();
        assert_eq!(
            read_receipt(mem_id).termination,
            Some(Termination::new(TerminationCause::OwnerCancel))
        );
        assert!(mem_cancel.symlink_metadata().is_ok());
    }

    #[test]
    fn settle_adopted_retains_captured_oom_when_scope_vanishes_before_watch() {
        let state = tempfile::tempdir().unwrap();
        let cg_root = tempfile::tempdir().unwrap();
        let vanish_id = Uuid::new_v4();
        let vanish_scope = format!("/s.slice/cede-{vanish_id}.scope");
        save(
            state.path(),
            &adopted_test_receipt(vanish_id, &vanish_scope, Some(33_554_432)),
        )
        .unwrap();
        let vanish_leaf = cg_root.path().join(vanish_scope.trim_start_matches('/'));
        fs::create_dir_all(&vanish_leaf).unwrap();
        fs::write(
            cg_root.path().join("s.slice/memory.events.local"),
            "oom 0\noom_kill 0\n",
        )
        .unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 1\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", "oom 1\noom_kill 1\n"),
            ("memory.events.local", "oom 1\noom_kill 1\n"),
            ("memory.max", "33554432\n"),
        ] {
            fs::write(vanish_leaf.join(name), value).unwrap();
        }
        let vanish_cg = cgroup::JobCgroup::open_adopted_at(cg_root.path(), &vanish_scope).unwrap();
        fs::write(vanish_leaf.join("memory.events"), "").unwrap();
        fs::write(vanish_leaf.join("memory.events.local"), "").unwrap();
        fs::remove_dir_all(&vanish_leaf).unwrap();
        let mut vanish_watch = cgroup::MemoryWatch::new(&vanish_cg);
        fs::write(
            job_exit::exit_path(state.path(), vanish_id),
            r#"{"kind":"signaled","signal":9}"#,
        )
        .unwrap();
        settle_adopted(
            state.path(),
            vanish_id,
            Some((&vanish_cg, &mut vanish_watch)),
            None,
            false,
        )
        .unwrap();
        let settled_vanish =
            read_receipt_file_if_present(&receipt_path(state.path(), vanish_id), vanish_id)
                .unwrap()
                .unwrap();
        assert_eq!(settled_vanish.outcome, Outcome::Signaled { signal: 9 });
        assert_eq!(
            settled_vanish.termination,
            Some(Termination::limit(
                TerminationCause::JobLimit,
                Some(vanish_scope),
                Some(33_554_432),
            ))
        );
    }

    #[test]
    fn settle_adopted_preserves_parent_shared_limit_over_weaker_adoption_observation() {
        let state = tempfile::tempdir().unwrap();
        let cg_root = tempfile::tempdir().unwrap();
        let shared_id = Uuid::new_v4();
        let shared_scope = format!("/s.slice/cede-{shared_id}.scope");
        let shared_dir = cg_root
            .path()
            .join("s.slice")
            .join(format!("cede-{shared_id}.scope"));
        fs::create_dir_all(&shared_dir).unwrap();
        fs::write(
            cg_root.path().join("s.slice/memory.events.local"),
            "oom 1\noom_kill 1\n",
        )
        .unwrap();
        fs::write(cg_root.path().join("s.slice/memory.max"), "64\n").unwrap();
        for (name, value) in [
            ("cgroup.events", "populated 1\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
            ("memory.events", "oom 0\noom_kill 1\n"),
            ("memory.events.local", "oom 0\noom_kill 1\n"),
            ("memory.max", "max\n"),
        ] {
            fs::write(shared_dir.join(name), value).unwrap();
        }
        let shared_receipt = adopted_test_receipt(shared_id, &shared_scope, None);
        save(state.path(), &shared_receipt).unwrap();
        fs::write(
            job_exit::exit_path(state.path(), shared_id),
            serde_json::json!({
                "kind": "signaled",
                "signal": 9,
                "termination": {
                    "cause": "shared_limit",
                    "limit_cgroup": "/s.slice",
                    "limit_bytes": 64
                }
            })
            .to_string(),
        )
        .unwrap();
        let shared_cg = cgroup::JobCgroup::open_adopted_at(cg_root.path(), &shared_scope).unwrap();
        let mut shared_watch = cgroup::MemoryWatch::new(&shared_cg);
        settle_adopted(
            state.path(),
            shared_id,
            Some((&shared_cg, &mut shared_watch)),
            None,
            false,
        )
        .unwrap();
        let settled_shared =
            read_receipt_file_if_present(&receipt_path(state.path(), shared_id), shared_id)
                .unwrap()
                .unwrap();
        assert_eq!(settled_shared.outcome, Outcome::Signaled { signal: 9 });
        assert_eq!(
            settled_shared.termination,
            Some(Termination::limit(
                TerminationCause::SharedLimit,
                Some("/s.slice".to_owned()),
                Some(64),
            ))
        );
    }

    #[test]
    fn record_owner_cancel_preserves_marker_on_transient_read_error_and_handles_fifo() {
        let state = tempfile::tempdir().expect("state");

        // Transient receipt read failure (malformed/unreadable receipt) must NOT
        // remove a newly created `.cancel` marker.
        let transient_id = Uuid::new_v4();
        let rpath = receipt_path(state.path(), transient_id);
        fs::write(&rpath, "{truncated-transient-read").unwrap();
        record_owner_cancel(state.path(), transient_id);
        assert!(
            job_exit::has_owner_cancel(state.path(), transient_id).unwrap(),
            "transient receipt read error must keep the .cancel marker"
        );

        // Confirmed absent receipt removes the marker.
        let absent_id = Uuid::new_v4();
        record_owner_cancel(state.path(), absent_id);
        assert!(!job_exit::cancel_path(state.path(), absent_id).exists());

        // Confirmed finalized receipt removes the marker.
        let done_id = Uuid::new_v4();
        let mut done =
            adopted_test_receipt(done_id, &format!("/s.slice/cede-{done_id}.scope"), None);
        done.outcome = Outcome::Exited { code: 0 };
        save(state.path(), &done).unwrap();
        record_owner_cancel(state.path(), done_id);
        assert!(!job_exit::cancel_path(state.path(), done_id).exists());

        // Existing FIFO at `.cancel` returns immediately without blocking or removing it.
        let fifo_id = Uuid::new_v4();
        let fifo_path = job_exit::cancel_path(state.path(), fifo_id);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo_path,
            rustix::fs::FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        let started = std::time::Instant::now();
        record_owner_cancel(state.path(), fifo_id);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(fifo_path.symlink_metadata().is_ok());
    }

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
}

pub mod reservations;
pub mod scope;
pub mod service;

use crate::{
    receipt::{
        Boundary, GroupLimit, MAX_RECEIPTS, Memory, Outcome, Reason, Receipt, WaitRecord,
        WaitResolution, effective_limits, now_unix_ms, receipt_files, scan_receipts,
    },
    view::{ActionPermission, DoctorReport, ServiceHealth, StatusReport},
};
use anyhow::{Context, Result, ensure};
use cede::{Budget, Decision, StaticLimits};
use reservations::{AdmitOutcome, QueueAnnouncement, Reservations};
use rustix::{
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

fn current_cgroup_path() -> Result<String> {
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|s| s.strip_prefix("0::/"))
        .context("no unified cgroup v2 membership")?;
    Ok(format!("/{relative}"))
}

fn verify_inherited_boundary(
    expected_cgroup: &str,
    expected_limits: &[GroupLimit],
    requested_bytes: NonZeroU64,
    competing_reserved: u64,
) -> Result<()> {
    let mut sampled = memory_with_cgroup()?;
    ensure!(
        sampled.cgroup == expected_cgroup,
        "The service left cgroup {expected_cgroup} before launch. Nothing started."
    );
    for expected in expected_limits {
        let preserved = sampled
            .memory
            .limits
            .iter()
            .any(|g| g.path == expected.path && g.max_bytes <= expected.max_bytes);
        ensure!(
            preserved,
            "The memory limit on {} loosened before launch. Nothing started.",
            expected.path
        );
    }
    sampled.memory.reserved_bytes = competing_reserved;
    ensure!(
        sampled.memory.budget(None).decide(requested_bytes, true) == Decision::Admit,
        "The memory budget could no longer fit the request before launch. Nothing started."
    );
    Ok(())
}

fn read_cgroup_limits() -> Result<(String, Vec<GroupLimit>)> {
    let cgroup_path = current_cgroup_path()?;
    let limits = read_limits_for_cgroup_path(&cgroup_path)?;
    Ok((cgroup_path, limits))
}

fn memory_with_cgroup() -> Result<MemorySample> {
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
    Ok(MemorySample {
        memory: Memory {
            total_memory_bytes: Some(total_memory_bytes),
            available_bytes,
            reserve_bytes,
            inherited_limit: ceiling_bytes,
            limits,
            cgroup_free_bytes,
            reserved_bytes: 0,
            headroom_bytes: budget.headroom(),
        },
        cgroup,
        total_memory_bytes,
    })
}

fn memory() -> Result<Memory> {
    Ok(memory_with_cgroup()?.memory)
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
        stdio: None,
        limit_bytes,
        wait_ms: 0,
    };
    supervise(state, requested_bytes, spec, None, |notice| match notice {
        RunNotice::Queued(info) => {
            eprintln!("cede: receipt {}", info.id);
            eprintln!(
                "cede: queued until Unix time {} ms waiting for {}.",
                info.deadline_unix_ms,
                info.reason.phrase()
            );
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
    receipt.recorded_at_unix_ms = now_unix_ms()?;
    save(state, receipt)
        .context("The command ran. Cede could not save the result. Check before you retry.")?;
    Ok(exit)
}

fn finish_launch_failed(
    state: &Path,
    receipt: &mut Receipt,
    guard: Option<reservations::ReservationGuard<'_>>,
) -> Result<()> {
    if let Some(ref g) = guard {
        g.mark_exited();
    }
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
        schema: 3,
        id,
        uid: getuid().as_raw(),
        host: hostname()?,
        sampled_at_unix_ms,
        recorded_at_unix_ms,
        requested_bytes,
        memory,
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

#[allow(clippy::too_many_lines)]
fn supervise_scoped(
    state: &Path,
    requested_bytes: NonZeroU64,
    limit_bytes: NonZeroU64,
    slot: SlotLock,
    spec: LaunchSpec,
    service: Option<&ServiceContext<'_>>,
    mut announce: impl FnMut(RunNotice<'_>),
) -> Result<u8> {
    scope::check_can_create_scope(requested_bytes, limit_bytes, &spec)?;
    let id = Uuid::new_v4();
    let mut announced_id = false;
    let (slot, guard, mut wait_record, admitted_parent) = if let Some(ctx) = service {
        let initial_slot = if slot.free { Some(slot.file) } else { None };
        match ctx.reservations.admit_or_wait(
            state,
            id,
            ctx.peer,
            requested_bytes,
            Some(limit_bytes),
            initial_slot,
            spec.wait_ms,
            memory_with_cgroup,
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
                memory: pre_memory,
                cgroup: caller_cgroup,
                reason,
            } => {
                let leaf_limited = pre_memory
                    .limits
                    .first()
                    .is_some_and(|g| g.path == caller_cgroup);
                let receipt = build_receipt_with_outcome(
                    id,
                    requested_bytes,
                    pre_memory,
                    Boundary::inherited(caller_cgroup, leaf_limited),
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
                let (mut memory, boundary) = scope::verify_refused_scope(state, id, limit_bytes)?;
                ctx.reservations.refresh_scoped_unreserved(
                    ctx.peer,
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

    let mut prepared = match admitted_parent
        .as_ref()
        .zip(service)
        .map_or(Ok(()), |((parent_memory, parent_cgroup, _), ctx)| {
            let competing = ctx.reservations.competing_reserved(id, requested_bytes)?;
            verify_inherited_boundary(
                parent_cgroup,
                &parent_memory.limits,
                requested_bytes,
                competing,
            )
        })
        .and_then(|()| scope::prepare(state, id, requested_bytes, limit_bytes, spec))
    {
        Ok(prepared) => prepared,
        Err(error) => {
            // If this request was already announced while queued, persist a
            // launch_failed receipt with the original admission memory sample
            // timestamp so a disconnected client can inspect what happened.
            if announced_id
                && let Some((parent_memory, parent_cgroup, sampled_at)) = admitted_parent
            {
                let leaf_limited = parent_memory
                    .limits
                    .first()
                    .is_some_and(|g| g.path == parent_cgroup);
                let boundary = Boundary::inherited(parent_cgroup, leaf_limited);
                let persist = now_unix_ms()
                    .and_then(|recorded_at| {
                        Ok(Receipt {
                            schema: 3,
                            id,
                            uid: getuid().as_raw(),
                            host: hostname()?,
                            sampled_at_unix_ms: sampled_at,
                            recorded_at_unix_ms: recorded_at.max(sampled_at),
                            requested_bytes,
                            memory: parent_memory,
                            boundary: Some(boundary),
                            wait: wait_record,
                            outcome: Outcome::LaunchFailed,
                        })
                    })
                    .and_then(|failed| {
                        let finalizing = guard.zip(service).map(|(g, ctx)| {
                            ctx.reservations.release_to_finalizing(g, failed.clone())
                        });
                        save_with_on_persisted(state, &failed, move || drop(finalizing))
                    });
                if let Err(save_err) = persist {
                    anyhow::bail!(
                        "{error:#} Cede also could not save the launch_failed receipt for {id}: {save_err:#}"
                    );
                }
            }
            return Err(error);
        }
    };
    if let Some(ctx) = service {
        ctx.reservations.refresh_scoped(
            id,
            requested_bytes,
            &mut prepared.memory,
            &prepared.boundary,
        )?;
    }
    let final_decision = prepared
        .memory
        .budget(Some(&prepared.boundary))
        .decide(requested_bytes, slot.free);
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
    if let Some(ctx) = service {
        ctx.reservations.register_pid(id, prepared.child_pid())?;
    }
    let launch_reserved = match service {
        Some(ctx) => ctx.reservations.competing_reserved(id, requested_bytes)?,
        None => 0,
    };
    let status = match prepared.launch_and_wait(launch_reserved) {
        Ok(scope::ScopeOutcome::Exited(status)) => status,
        Ok(scope::ScopeOutcome::LaunchFailed(message)) => {
            finish_launch_failed(state, &mut receipt, guard)?;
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
    let mut announced_id = false;
    let (memory, cgroup, sampled_at_unix_ms, slot, guard, wait_record) = if let Some(ctx) = service
    {
        let initial_slot = if slot.free { Some(slot.file) } else { None };
        match ctx.reservations.admit_or_wait(
            state,
            id,
            ctx.peer,
            requested_bytes,
            None,
            initial_slot,
            spec.wait_ms,
            memory_with_cgroup,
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
                memory,
                cgroup,
                sampled_at_unix_ms,
                SlotLock {
                    file: slot_file,
                    free: true,
                },
                Some(guard),
                wait,
            ),
            AdmitOutcome::DeferredImmediate {
                memory,
                cgroup,
                reason,
            } => {
                let leaf_limited = memory.limits.first().is_some_and(|g| g.path == cgroup);
                let receipt = build_receipt_with_outcome(
                    id,
                    requested_bytes,
                    memory,
                    Boundary::inherited(cgroup, leaf_limited),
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
                unreachable!("non-scoped requests have no requested scope limit")
            }
            AdmitOutcome::WaitExpired {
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
        let sampled = memory_with_cgroup()?;
        (
            sampled.memory,
            sampled.cgroup,
            now_unix_ms()?,
            slot,
            None,
            None,
        )
    };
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
        boundary.clone(),
        decision_outcome(decision),
        wait_record,
        sampled_at_unix_ms,
    )?;
    if let Some(ctx) = service
        && !matches!(receipt.outcome, Outcome::Deferred { .. })
    {
        ctx.reservations.set_boundary(
            id,
            boundary,
            receipt.memory.clone(),
            receipt.sampled_at_unix_ms,
        )?;
    }
    save(state, &receipt).context("Cede could not save the receipt. The command did not start.")?;
    announce(RunNotice::Receipt {
        receipt: &receipt,
        already_announced_id: announced_id,
    });
    if let Outcome::Deferred { .. } = receipt.outcome {
        return Ok(75);
    }

    if let Some(ctx) = service {
        let recheck = ctx
            .reservations
            .competing_reserved(id, requested_bytes)
            .and_then(|competing| {
                verify_inherited_boundary(
                    &expected_cgroup,
                    &receipt.memory.limits,
                    requested_bytes,
                    competing,
                )
            });
        if let Err(error) = recheck {
            finish_launch_failed(state, &mut receipt, guard)?;
            return Err(error);
        }
    }
    if let (Some(dir), Some(pin)) = (&spec.dir, &spec.dir_pin)
        && let Err(error) = pin.verify_path(dir)
    {
        finish_launch_failed(state, &mut receipt, guard)?;
        return Err(error);
    }

    let mut command = Command::new(&spec.program);
    command.args(&spec.args);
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
    // Close any stream descriptors owned by Command right after spawn so the
    // service does not keep child pipes open while waiting for exit.
    let spawned = if let Some(ctx) = service {
        ctx.reservations.spawn_and_register(id, command)?
    } else {
        let res = command.spawn();
        drop(command);
        res
    };
    drop(spec.dir_pin);
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            finish_launch_failed(state, &mut receipt, guard)?;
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
        g.mark_exited();
    }
    let exit = finish_receipt(state, &mut receipt, status);
    if let Some(g) = guard {
        g.release();
    }
    exit
}

pub fn status(state: &Path, recent_limit: Option<usize>) -> Result<StatusReport> {
    let service_state = match service::query_status(state) {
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
}

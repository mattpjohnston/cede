pub mod service;

use crate::receipt::{GroupLimit, Memory, Outcome, Reason, Receipt, effective_limits};
use anyhow::{Context, Result, ensure};
use cede::{Budget, Decision};
use rustix::process::getuid;
use std::{
    ffi::OsString,
    fs::{self, File, TryLockError},
    num::NonZeroU64,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        process::ExitStatusExt,
    },
    path::{Component, Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn memory() -> Result<Memory> {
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

    let membership = fs::read_to_string("/proc/self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|s| s.strip_prefix("0::/"))
        .context("no unified cgroup v2 membership")?;
    ensure!(
        Path::new(relative)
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
    let (ceiling_bytes, cgroup_free_bytes) = effective_limits(&limits)
        .context("Cede found no memory limit. Run this command in a bounded cgroup v2 scope.")?;
    let budget = Budget {
        available_bytes,
        reserve_bytes,
        cgroup_free_bytes,
    };
    Ok(Memory {
        available_bytes,
        reserve_bytes,
        inherited_limit: ceiling_bytes,
        limits,
        cgroup_free_bytes,
        headroom_bytes: budget.headroom(),
    })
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

pub fn run(state: &Path, requested_bytes: NonZeroU64, args: &[OsString]) -> Result<u8> {
    prepare(state)?;
    let (program, args) = args.split_first().context("missing command")?;
    let mut command = Command::new(program);
    command.args(args);
    supervise(state, requested_bytes, command, |receipt| {
        eprintln!("cede: receipt {}", receipt.id);
        if matches!(receipt.outcome, Outcome::Deferred { .. }) {
            eprintln!("{receipt}");
        }
    })
}

fn supervise(
    state: &Path,
    requested_bytes: NonZeroU64,
    mut command: Command,
    announce: impl FnOnce(&Receipt),
) -> Result<u8> {
    let uid = getuid().as_raw();
    // A single foreground slot serializes cooperating clients, even before a
    // child touches any pages. This is not a machine-wide reservation.
    let slot = File::options()
        .create(true)
        .append(true)
        .open(state.join("foreground.lock"))?;
    let free = match slot.try_lock() {
        Ok(()) => true,
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(e)) => return Err(e.into()),
    };
    let memory = memory()?;
    let sampled_at_unix_ms = now()?;
    let outcome = match memory.budget().decide(requested_bytes, free) {
        Decision::Busy => Outcome::Deferred {
            reason: Reason::Busy,
        },
        Decision::InsufficientMemory => Outcome::Deferred {
            reason: Reason::Memory,
        },
        Decision::Admit => Outcome::Uncollected,
    };
    let mut receipt = Receipt {
        schema: 2,
        id: Uuid::new_v4(),
        uid,
        host: fs::read_to_string("/proc/sys/kernel/hostname")?
            .trim()
            .to_owned(),
        sampled_at_unix_ms,
        recorded_at_unix_ms: sampled_at_unix_ms,
        requested_bytes,
        memory,
        outcome,
    };
    save(state, &receipt).context("Cede could not save the receipt. The command did not start.")?;
    announce(&receipt);
    if let Outcome::Deferred { .. } = receipt.outcome {
        return Ok(75);
    }

    // Close any stream descriptors owned by Command right after spawn so the
    // service does not keep child pipes open while waiting for exit.
    let spawned = command.spawn();
    drop(command);
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            receipt.outcome = Outcome::LaunchFailed;
            receipt.recorded_at_unix_ms = now()?;
            save(state, &receipt)?;
            return Err(error).context("could not launch command");
        }
    };
    let status = child
        .wait()
        .context("Cede lost the exit status. Check the command before you retry.")?;
    let (outcome, exit) = if let Some(code) = status.code() {
        let code = u8::try_from(code)?;
        (Outcome::Exited { code }, code)
    } else {
        let signal = status.signal().context("missing signal")?;
        (Outcome::Signaled { signal }, u8::try_from(128 + signal)?)
    };
    receipt.outcome = outcome;
    receipt.recorded_at_unix_ms = now()?;
    save(state, &receipt)
        .context("The command ran. Cede could not save the result. Check before you retry.")?;
    Ok(exit)
}

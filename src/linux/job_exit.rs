//! The small parent process of a service job, and the exit it records.
//!
//! The service collects the exit of this parent as it would the command's own. If
//! the service has gone by then, the file written here still says how it ended.
use super::{
    cgroup::ExitOomBaseline, keep_output::Copies, process::signal_ignored,
    scope::write_oom_score_adj, starter::Starter,
};
use crate::{
    output,
    receipt::{Outcome, Termination},
};
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{Mode, OFlags, open},
    io::Errno,
    process::{DumpableBehavior, Pid, Signal, getuid, kill_process, set_dumpable_behavior},
    stdio::{dup2_stderr, dup2_stdin, dup2_stdout},
};
use serde::{Deserialize, Serialize};
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM},
    flag,
    low_level::{emulate_default_handler, raise},
};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::UNIX_EPOCH,
};
use uuid::Uuid;

const MAX_EXIT_BYTES: u64 = 4096;
/// The last Linux signal number.
const MAX_SIGNAL: i32 = 64;
/// The parent takes one of these process names, with the number, before it records
/// the exit. A process name holds 15 bytes.
const EXITED_NAME: &str = "cede-exit-";
const SIGNALED_NAME: &str = "cede-signal-";

pub struct RecordedExit {
    pub outcome: Outcome,
    pub ended_at_unix_ms: u64,
    pub termination: Option<Termination>,
}

#[derive(Serialize)]
struct ExitPayload<'a> {
    #[serde(flatten)]
    outcome: &'a Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    termination: Option<Termination>,
}

#[derive(Deserialize)]
struct RawExitPayload {
    #[serde(flatten)]
    outcome: Outcome,
    #[serde(default)]
    termination: Option<serde_json::Value>,
}

pub fn exit_path(state: &Path, id: Uuid) -> PathBuf {
    state.join(format!("{id}.exit"))
}

pub fn cancel_path(state: &Path, id: Uuid) -> PathBuf {
    state.join(format!("{id}.cancel"))
}

/// Record that the owner accepted `cede cancel` for this job so a restart or
/// offline reader does not lose that cause before the final receipt is saved.
/// Uses exclusive non-blocking creation and validates any existing entry as a
/// regular user-owned file so a FIFO or non-regular path can never block cancel.
pub fn write_owner_cancel(state: &Path, id: Uuid) -> Result<()> {
    let path = cancel_path(state, id);
    match open(
        &path,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    ) {
        Ok(_) => Ok(()),
        Err(Errno::EXIST) => {
            let meta = fs::symlink_metadata(&path).with_context(|| {
                format!("Cannot inspect existing cancel marker {}", path.display())
            })?;
            ensure!(
                meta.is_file() && meta.uid() == getuid().as_raw(),
                "Cancel marker {} is not a regular file owned by you.",
                path.display()
            );
            Ok(())
        }
        Err(error) => Err(io::Error::from(error))
            .with_context(|| format!("Cannot create cancel marker {}", path.display())),
    }
}

/// Remove a `.cancel` marker only when it is a regular file owned by the
/// current user. Never unlinks symlinks, FIFOs, directories, or foreign entries.
pub fn remove_owner_cancel_if_regular(state: &Path, id: Uuid) -> io::Result<()> {
    let path = cancel_path(state, id);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !meta.is_file() || meta.uid() != getuid().as_raw() {
        return Ok(());
    }
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Whether the owner accepted `cede cancel` for this job before it settled.
/// Returns `Ok(false)` only when no `.cancel` marker exists. Metadata failures
/// and non-regular or foreign-owned entries return `Err` so callers do not
/// confuse an inspection failure with an absent marker.
pub fn has_owner_cancel(state: &Path, id: Uuid) -> Result<bool> {
    let path = cancel_path(state, id);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Cannot inspect cancel marker {}", path.display()));
        }
    };
    ensure!(
        meta.is_file() && meta.uid() == getuid().as_raw(),
        "Cancel marker {} is not a regular file owned by you.",
        path.display()
    );
    Ok(true)
}

/// How and when the command ended, as its parent recorded it. Only trust this once
/// that parent is gone. Until then it may still be writing. Returns `Ok(None)`
/// only when no `.exit` file exists; read, validation, and parse failures return
/// `Err` so callers do not confuse a transient failure with an absent exit file.
pub fn read_exit(state: &Path, id: Uuid) -> Result<Option<RecordedExit>> {
    let path = exit_path(state, id);
    let file = match File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Cannot open recorded exit file {}", path.display()));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("Cannot inspect recorded exit file {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "Recorded exit file {} is not a regular file.",
        path.display()
    );
    ensure!(
        meta.len() <= MAX_EXIT_BYTES,
        "Recorded exit file {} exceeds the {} byte limit.",
        path.display(),
        MAX_EXIT_BYTES
    );
    let ended_at = meta
        .modified()
        .with_context(|| format!("Cannot read modified time for {}", path.display()))?
        .duration_since(UNIX_EPOCH)
        .with_context(|| format!("Recorded exit file {} predates Unix epoch.", path.display()))?;
    let ended_at_unix_ms = u64::try_from(ended_at.as_millis())
        .with_context(|| format!("Recorded exit timestamp overflows for {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_EXIT_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("Cannot read recorded exit file {}", path.display()))?;
    ensure!(
        bytes.len() as u64 <= MAX_EXIT_BYTES,
        "Recorded exit file {} exceeds the {} byte limit.",
        path.display(),
        MAX_EXIT_BYTES
    );
    let payload: RawExitPayload = serde_json::from_slice(&bytes)
        .with_context(|| format!("Cannot parse recorded exit file {}", path.display()))?;
    let termination = payload
        .termination
        .and_then(|value| serde_json::from_value::<Termination>(value).ok());
    match payload.outcome {
        Outcome::Signaled { signal } if !(1..=MAX_SIGNAL).contains(&signal) => {
            anyhow::bail!(
                "Recorded exit file {} has invalid signal {signal}.",
                path.display()
            )
        }
        outcome @ (Outcome::Exited { .. } | Outcome::Signaled { .. }) => Ok(Some(RecordedExit {
            outcome,
            ended_at_unix_ms,
            termination,
        })),
        _ => anyhow::bail!(
            "Recorded exit file {} does not contain a final outcome.",
            path.display()
        ),
    }
}

/// How the command ended, if it has, though its parent may still be busy recording
/// that on a slow disk.
pub fn exit_from_name(parent: u32) -> Option<Outcome> {
    let name = fs::read_to_string(format!("/proc/{parent}/comm")).ok()?;
    let name = name.trim();
    if let Some(code) = name.strip_prefix(EXITED_NAME) {
        return Some(Outcome::Exited {
            code: code.parse().ok()?,
        });
    }
    let signal = name.strip_prefix(SIGNALED_NAME)?.parse().ok()?;
    Some(Outcome::Signaled { signal })
}

/// Without a sync, a power cut can leave this empty. That reads as a lost result,
/// and saves every job a disk sync.
fn write_exit(path: &Path, outcome: &Outcome, termination: Option<Termination>) -> Result<()> {
    let file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let payload = ExitPayload {
        outcome,
        termination,
    };
    serde_json::to_writer(file, &payload)?;
    Ok(())
}

/// Start the command, call `tell_service`, and stay until the
/// command ends. Then record how, and end the same way.
pub fn run_as_parent(
    mut starter: Starter,
    exit_file: &Path,
    keep_output: Option<(u32, u64)>,
    oom_score_before: Option<i32>,
    tell_service: impl FnOnce(),
) -> Result<u8> {
    // A cancel or a Ctrl-C reaches every process of the job. The parent must outlive
    // the command to record its exit. The command does not inherit a handler, but it
    // does inherit an ignored signal, so leave those alone.
    let mut early = Vec::new();
    for (number, signal) in [
        (SIGHUP, Signal::HUP),
        (SIGINT, Signal::INT),
        (SIGQUIT, Signal::QUIT),
        (SIGTERM, Signal::TERM),
    ] {
        if !signal_ignored(number)? {
            let seen = Arc::new(AtomicBool::new(false));
            flag::register(number, Arc::clone(&seen))?;
            early.push((signal, seen));
        }
    }
    let oom_baseline = ExitOomBaseline::capture();
    let output_file = exit_file.with_extension(output::EXTENSION);
    let copies = keep_output
        .map(|client| Copies::start(&mut starter.process, &output_file, client))
        .transpose()
        .map_err(|error| io::Error::other(format!("Cede cannot save the output. {error}")))?;
    let mut child = match starter.start() {
        Ok(child) => child,
        Err(error) => {
            // Nothing ran, so there is no output to keep.
            if copies.is_some() {
                let _ = fs::remove_file(&output_file);
            }
            // A signal that stopped the starter was meant for the whole job.
            for (signal, _) in early
                .iter()
                .filter(|(_, seen)| seen.load(Ordering::Relaxed))
            {
                let _ = emulate_default_handler(signal.as_raw());
            }
            return Err(error);
        }
    };
    if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
        // Pass on what came before the command existed.
        for (signal, seen) in early {
            if seen.load(Ordering::Relaxed) {
                let _ = kill_process(pid, signal);
            }
        }
    }
    let_go_of_caller();
    // When memory runs out, Linux should end the command first.
    if let Some(score) = oom_score_before {
        let _ = write_oom_score_adj(score);
    }
    tell_service();
    let status = child.wait()?;
    let outcome = super::outcome_from_status(status).ok();
    let termination = oom_baseline
        .as_ref()
        .and_then(ExitOomBaseline::classify_after_exit);
    let name = match outcome {
        Some(Outcome::Exited { code }) => format!("{EXITED_NAME}{code}"),
        Some(Outcome::Signaled { signal }) => format!("{SIGNALED_NAME}{signal}"),
        _ => String::new(),
    };
    let _ = fs::write("/proc/self/comm", name);
    // Stand in for a slow disk.
    #[cfg(debug_assertions)]
    if let Some(hold) = std::env::var_os("CEDE_TEST_EXIT_HOLD") {
        while Path::new(&hold).exists() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    if let Some(outcome) = outcome {
        let _ = write_exit(exit_file, &outcome, termination);
    }
    // A slow caller can hold this up, so the exit is on record first.
    if let Some(copies) = copies {
        copies.finish();
    }
    if let Some(code) = status.code() {
        return Ok(u8::try_from(code).unwrap_or(u8::MAX));
    }
    let signal = status.signal().unwrap_or(SIGTERM);
    // The command has already dumped core if it was going to.
    let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    // This restores the default action first, but skips some signals, such as SIGIO.
    let _ = emulate_default_handler(signal);
    let _ = raise(signal);
    Ok(u8::try_from(128 + signal).unwrap_or(u8::MAX))
}

/// Only the command should hold the caller's streams and the working directory. To
/// keep the output, `Copies` has its own handles for stdout and stderr.
fn let_go_of_caller() {
    if let Ok(null) = File::options().read(true).write(true).open("/dev/null") {
        let _ = dup2_stdin(&null);
        let _ = dup2_stdout(&null);
        let _ = dup2_stderr(&null);
    }
    let _ = std::env::set_current_dir("/");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::TerminationCause;
    use std::time::{Duration, Instant};

    #[test]
    fn write_owner_cancel_rejects_fifo_and_non_regular_entries_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let path = cancel_path(dir.path(), id);

        // Fresh creation writes a 0600 regular file and repeats cleanly.
        write_owner_cancel(dir.path(), id).unwrap();
        assert!(has_owner_cancel(dir.path(), id).unwrap());
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o777, 0o600);
        write_owner_cancel(dir.path(), id).unwrap();
        remove_owner_cancel_if_regular(dir.path(), id).unwrap();
        assert!(!path.exists());
        assert!(!has_owner_cancel(dir.path(), id).unwrap());

        // An existing FIFO at the marker path must fail promptly without blocking
        // and must not be deleted by remove_owner_cancel_if_regular.
        let fifo_id = Uuid::new_v4();
        let fifo_path = cancel_path(dir.path(), fifo_id);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo_path,
            rustix::fs::FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();
        let started = Instant::now();
        assert!(write_owner_cancel(dir.path(), fifo_id).is_err());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "FIFO cancel marker blocked write_owner_cancel"
        );
        assert!(has_owner_cancel(dir.path(), fifo_id).is_err());
        remove_owner_cancel_if_regular(dir.path(), fifo_id).unwrap();
        assert!(fifo_path.symlink_metadata().is_ok());

        // A symlink or directory must also fail validation and never be followed.
        let link_id = Uuid::new_v4();
        let target = dir.path().join("target.txt");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, cancel_path(dir.path(), link_id)).unwrap();
        assert!(write_owner_cancel(dir.path(), link_id).is_err());
        assert!(has_owner_cancel(dir.path(), link_id).is_err());

        let dir_id = Uuid::new_v4();
        fs::create_dir(cancel_path(dir.path(), dir_id)).unwrap();
        assert!(write_owner_cancel(dir.path(), dir_id).is_err());
        assert!(has_owner_cancel(dir.path(), dir_id).is_err());
    }

    #[test]
    fn has_owner_cancel_distinguishes_absent_from_inspection_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let missing_id = Uuid::new_v4();
        assert!(!has_owner_cancel(dir.path(), missing_id).unwrap());

        // A regular user-owned marker remains recognizable via symlink_metadata
        // even when its read permission bits are cleared.
        let id = Uuid::new_v4();
        write_owner_cancel(dir.path(), id).unwrap();
        let path = cancel_path(dir.path(), id);
        if getuid().as_raw() != 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(has_owner_cancel(dir.path(), id).unwrap());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

            // When the parent directory cannot be searched, symlink_metadata fails
            // with Err rather than collapsing to Ok(false).
            let locked = dir.path().join("locked");
            fs::create_dir(&locked).unwrap();
            write_owner_cancel(&locked, id).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let err = has_owner_cancel(&locked, id);
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(err.is_err());
            assert!(has_owner_cancel(&locked, id).unwrap());
        }
    }

    #[test]
    fn read_exit_preserves_valid_outcome_when_termination_is_unrecognized_or_malformed() {
        let dir = tempfile::tempdir().unwrap();

        let id_unknown = Uuid::new_v4();
        fs::write(
            exit_path(dir.path(), id_unknown),
            r#"{"kind":"exited","code":42,"termination":{"cause":"future_reason"}}"#,
        )
        .unwrap();
        let rec = read_exit(dir.path(), id_unknown)
            .unwrap()
            .expect("valid outcome preserved");
        assert_eq!(rec.outcome, Outcome::Exited { code: 42 });
        assert_eq!(rec.termination, None);

        let id_malformed = Uuid::new_v4();
        fs::write(
            exit_path(dir.path(), id_malformed),
            r#"{"kind":"signaled","signal":9,"termination":"not-an-object"}"#,
        )
        .unwrap();
        let rec = read_exit(dir.path(), id_malformed)
            .unwrap()
            .expect("valid signal preserved");
        assert_eq!(rec.outcome, Outcome::Signaled { signal: 9 });
        assert_eq!(rec.termination, None);

        let id_valid = Uuid::new_v4();
        fs::write(
            exit_path(dir.path(), id_valid),
            r#"{"kind":"signaled","signal":9,"termination":{"cause":"memory"}}"#,
        )
        .unwrap();
        let rec = read_exit(dir.path(), id_valid)
            .unwrap()
            .expect("valid payload parsed");
        assert_eq!(rec.outcome, Outcome::Signaled { signal: 9 });
        assert_eq!(
            rec.termination,
            Some(Termination::new(TerminationCause::Memory))
        );
    }

    #[test]
    fn read_exit_distinguishes_missing_from_read_and_parse_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let missing_id = Uuid::new_v4();
        assert!(read_exit(dir.path(), missing_id).unwrap().is_none());

        let corrupt_id = Uuid::new_v4();
        fs::write(exit_path(dir.path(), corrupt_id), "{truncated").unwrap();
        assert!(read_exit(dir.path(), corrupt_id).is_err());

        let dir_id = Uuid::new_v4();
        fs::create_dir(exit_path(dir.path(), dir_id)).unwrap();
        assert!(read_exit(dir.path(), dir_id).is_err());

        let link_id = Uuid::new_v4();
        let target = dir.path().join("target-exit.json");
        fs::write(&target, r#"{"kind":"exited","code":0}"#).unwrap();
        std::os::unix::fs::symlink(&target, exit_path(dir.path(), link_id)).unwrap();
        assert!(read_exit(dir.path(), link_id).is_err());

        if getuid().as_raw() != 0 {
            let denied_id = Uuid::new_v4();
            let denied_path = exit_path(dir.path(), denied_id);
            fs::write(&denied_path, r#"{"kind":"exited","code":0}"#).unwrap();
            fs::set_permissions(&denied_path, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(read_exit(dir.path(), denied_id).is_err());
            fs::set_permissions(&denied_path, fs::Permissions::from_mode(0o600)).unwrap();
            let rec = read_exit(dir.path(), denied_id).unwrap().unwrap();
            assert_eq!(rec.outcome, Outcome::Exited { code: 0 });
        }
    }
}

//! The small parent process of a service job, and the exit it records.
//!
//! The service collects the exit of this parent as it would the command's own. If
//! the service has gone by then, the file written here still says how it ended.
use super::scope::write_oom_score_adj;
use crate::receipt::Outcome;
use anyhow::Result;
use rustix::{
    fs::OFlags,
    process::{DumpableBehavior, Pid, Signal, kill_process, set_dumpable_behavior},
    stdio::{dup2_stderr, dup2_stdin, dup2_stdout},
};
use signal_hook::{
    consts::SIGTERM,
    flag,
    low_level::{emulate_default_handler, raise},
};
use std::{
    fs::File,
    io::{self, Read},
    os::unix::{fs::OpenOptionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;

const MAX_EXIT_BYTES: u64 = 256;

pub fn exit_path(state: &Path, id: Uuid) -> PathBuf {
    state.join(format!("{id}.exit"))
}

/// How the command ended, as its parent recorded it. Only trust this once the
/// job's scope is empty: until then the parent may still be writing.
pub fn read_exit(state: &Path, id: Uuid) -> Option<Outcome> {
    let file = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(exit_path(state, id))
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_EXIT_BYTES).read_to_end(&mut bytes).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        outcome @ Outcome::Exited { .. } => Some(outcome),
        outcome @ Outcome::Signaled { signal } if signal > 0 => Some(outcome),
        _ => None,
    }
}

/// Without a sync, a power cut can leave this empty. That reads as a lost result,
/// and saves every job a disk sync.
fn write_exit(path: &Path, status: ExitStatus) -> Result<()> {
    let (outcome, _) = super::outcome_from_status(status)?;
    let file = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer(file, &outcome)?;
    Ok(())
}

/// Start the command, tell the service through `started`, and stay until the
/// command ends. Then record how, and end the same way.
pub fn run_as_parent(
    mut command: Command,
    exit_file: &Path,
    oom_score_before: Option<i32>,
    started: impl FnOnce(),
) -> io::Result<u8> {
    // A cancel sends SIGTERM to every process of the job. The parent must outlive
    // the command to record its exit. The command does not inherit a handler, as it
    // would an ignored signal.
    let stop = Arc::new(AtomicBool::new(false));
    flag::register(SIGTERM, Arc::clone(&stop))?;
    let mut child = command.spawn()?;
    if stop.load(Ordering::Relaxed)
        && let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw)
    {
        // It came before the command existed.
        let _ = kill_process(pid, Signal::TERM);
    }
    // Frees the copy of the caller's environment.
    drop(command);
    let_go_of_caller();
    // When memory runs out, Linux should end the command first.
    if let Some(score) = oom_score_before {
        let _ = write_oom_score_adj(score);
    }
    started();
    let status = child.wait()?;
    let _ = write_exit(exit_file, status);
    if let Some(code) = status.code() {
        return Ok(u8::try_from(code).unwrap_or(u8::MAX));
    }
    let signal = status.signal().unwrap_or(SIGTERM);
    // The command has already dumped core if it was going to.
    let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    if emulate_default_handler(signal).is_err() {
        let _ = raise(signal);
    }
    Ok(u8::try_from(128 + signal).unwrap_or(u8::MAX))
}

/// Only the command should hold the caller's streams and the working directory.
fn let_go_of_caller() {
    if let Ok(null) = File::options().read(true).write(true).open("/dev/null") {
        let _ = dup2_stdin(&null);
        let _ = dup2_stdout(&null);
        let _ = dup2_stderr(&null);
    }
    let _ = std::env::set_current_dir("/");
}

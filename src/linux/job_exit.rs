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
use anyhow::Result;
use rustix::{
    fs::{Mode, OFlags, open},
    process::{DumpableBehavior, Pid, Signal, kill_process, set_dumpable_behavior},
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
    os::unix::{fs::OpenOptionsExt, process::ExitStatusExt},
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

#[derive(Serialize, Deserialize)]
struct ExitPayload {
    #[serde(flatten)]
    outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    termination: Option<Termination>,
}

pub fn exit_path(state: &Path, id: Uuid) -> PathBuf {
    state.join(format!("{id}.exit"))
}

pub fn cancel_path(state: &Path, id: Uuid) -> PathBuf {
    state.join(format!("{id}.cancel"))
}

/// Record that the owner accepted `cede cancel` for this job so a restart or
/// offline reader does not lose that cause before the final receipt is saved.
pub fn write_owner_cancel(state: &Path, id: Uuid) {
    let _ = open(
        cancel_path(state, id),
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    );
}

/// Whether the owner accepted `cede cancel` for this job before it settled.
pub fn has_owner_cancel(state: &Path, id: Uuid) -> bool {
    open(
        cancel_path(state, id),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
    .map(File::from)
    .and_then(|file| file.metadata().ok())
    .is_some_and(|meta| meta.is_file())
}

/// How and when the command ended, as its parent recorded it. Only trust this once
/// that parent is gone. Until then it may still be writing.
pub fn read_exit(state: &Path, id: Uuid) -> Option<RecordedExit> {
    let file = File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
        .open(exit_path(state, id))
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_EXIT_BYTES {
        return None;
    }
    let ended_at = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_EXIT_BYTES).read_to_end(&mut bytes).ok()?;
    let payload: ExitPayload = serde_json::from_slice(&bytes).ok()?;
    match payload.outcome {
        Outcome::Signaled { signal } if !(1..=MAX_SIGNAL).contains(&signal) => None,
        outcome @ (Outcome::Exited { .. } | Outcome::Signaled { .. }) => Some(RecordedExit {
            outcome,
            ended_at_unix_ms: u64::try_from(ended_at.as_millis()).ok()?,
            termination: payload.termination,
        }),
        _ => None,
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
        outcome: outcome.clone(),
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

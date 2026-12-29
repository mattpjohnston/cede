//! Ctrl-C in a client whose job belongs to the service.
use super::{ControlReply, ControlRequest, read_owner_token, send_control_optional};
use crate::view::WorkloadState;
use rustix::net::{Shutdown, shutdown};
use signal_hook::{consts::SIGINT, flag, low_level};
use std::{
    io::{self, IsTerminal, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use uuid::Uuid;

/// What the reader of service replies shares with the Ctrl-C thread.
#[derive(Default)]
pub struct Progress {
    pub id: OnceLock<Uuid>,
    pub interrupted: Arc<AtomicBool>,
    /// Sending the request and handling Ctrl-C each swap in true. The first one
    /// wins, so a request never goes out after Ctrl-C said that nothing started.
    pub claimed: AtomicBool,
}

/// Handle Ctrl-C on its own thread, because the reader may be stuck writing to
/// a terminal that stopped reading. A second Ctrl-C ends the client at once.
/// Call this before sending the request, so no job starts without it.
pub fn watch(
    state: PathBuf,
    client: Arc<OwnedFd>,
    stop: bool,
    progress: Arc<Progress>,
) -> io::Result<Option<JoinHandle<()>>> {
    // A script's background client starts with Ctrl-C ignored. Keep it so.
    if sigint_ignored()? {
        return Ok(None);
    }
    let (mut wake, signal) = UnixStream::pair()?;
    let interrupted = Arc::clone(&progress.interrupted);
    let handler = move || {
        if wake.read_exact(&mut [0]).is_err() {
            return;
        }
        if !progress.claimed.swap(true, Ordering::SeqCst) {
            say("cede: Stopped before sending the request. Nothing started.");
            let _ = low_level::emulate_default_handler(SIGINT);
            return;
        }
        let id = progress.id.get().copied();
        let seen = id.and_then(|id| leave_queue(&state, id));
        if stop {
            // The service sees this as the client going away.
            let _ = shutdown(&*client, Shutdown::Both);
        }
        say(&message(id, seen, stop));
        let _ = low_level::emulate_default_handler(SIGINT);
    };
    let thread = thread::Builder::new().spawn(handler)?;
    low_level::pipe::register(SIGINT, signal)?;
    // One signal runs these in order, so only the last may set the flag. If the
    // thread above set it, the first Ctrl-C could already count as the second.
    flag::register_conditional_default(SIGINT, Arc::clone(&interrupted))?;
    flag::register(SIGINT, interrupted)?;
    Ok(Some(thread))
}

fn sigint_ignored() -> io::Result<bool> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let mask = status.lines().find_map(|l| l.strip_prefix("SigIgn:"));
    Ok(mask
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << (SIGINT - 1)) != 0))
}

/// Only the service knows whether the job is still waiting, so it decides.
/// The flag says that a restarted service adopted the job, so it never had this
/// client's connection. None means that the service did not say.
fn leave_queue(state: &Path, id: Uuid) -> Option<(WorkloadState, bool)> {
    let token = read_owner_token(state).ok()?;
    match send_control_optional(state, &ControlRequest::CancelWaiting { token, id }) {
        Ok(Some(ControlReply::Cancel(report))) => Some((report.state, report.adopted)),
        Ok(Some(ControlReply::Inspect(Some(view)))) => Some((view.state, view.facts.adopted)),
        _ => None,
    }
}

fn message(id: Option<Uuid>, seen: Option<(WorkloadState, bool)>, stop: bool) -> String {
    use WorkloadState::{Cancelled, Running, Starting};
    let Some(id) = id else {
        return "cede: Disconnected before a job ID arrived, so the command may still run. Run cede status to check.".to_owned();
    };
    let next = match seen {
        Some((Cancelled, _)) => {
            return format!("cede: Removed job {id} from the queue. It never started.");
        }
        Some((Running | Starting, false)) if stop => {
            format!("Cede asked the service to stop it. Run cede inspect {id} to check.")
        }
        Some((Running | Starting, _)) if stop => format!(
            "It may still be running. Run cede inspect {id} to check, or cede cancel {id} to stop it."
        ),
        Some((Running | Starting, _)) => format!(
            "It carries on in the service. Run cede inspect {id} to read the result, or cede cancel {id} to stop it."
        ),
        Some(_) => {
            format!("The service is finishing with it. Run cede inspect {id} to read the result.")
        }
        None => format!(
            "Cede could not confirm whether it had started, and it may still run. Run cede inspect {id} to check, or cede cancel {id} to stop it."
        ),
    };
    format!("cede: Disconnected from job {id}. {next}")
}

/// Write past the standard library's lock, which the reader may hold, and stop
/// waiting if the terminal does not take the text.
fn say(text: &str) {
    // The terminal has just echoed ^C on the current line.
    let start = if io::stderr().is_terminal() { "\n" } else { "" };
    let line = format!("{start}{text}\n");
    let (done, written) = mpsc::channel();
    let write = move || {
        let _ = rustix::io::write(rustix::stdio::stderr(), line.as_bytes());
        let _ = done.send(());
    };
    if thread::Builder::new().spawn(write).is_ok() {
        let _ = written.recv_timeout(Duration::from_millis(500));
    }
}

//! Ctrl-C in a client whose job belongs to the service.
use super::{
    CTRL_C_TIMEOUT, ControlReply, ControlRequest, read_owner_token, send_control_optional,
};
use crate::view::WorkloadState;
use rustix::net::{Shutdown, shutdown};
use signal_hook::{consts::SIGINT, flag, low_level};
use std::{
    io::{self, IsTerminal, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use uuid::Uuid;

/// What the thread that talks to the service shares with the Ctrl-C thread.
#[derive(Default)]
pub struct Progress {
    pub interrupted: Arc<AtomicBool>,
    /// Sending the request and handling Ctrl-C each swap in true. The first one
    /// wins, so a request never goes out after Ctrl-C said that nothing started.
    pub claimed: AtomicBool,
    seen: Mutex<Seen>,
    changed: Condvar,
}

#[derive(Default)]
struct Seen {
    sent: bool,
    id: Option<Uuid>,
    speaker: Option<Speaker>,
}

/// The one thread that says how the run ended, so the two never disagree.
#[derive(Clone, Copy, PartialEq)]
enum Speaker {
    Client,
    CtrlC,
}

impl Progress {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn id(&self) -> Option<Uuid> {
        self.seen().id
    }

    pub fn set_id(&self, id: Uuid) {
        self.seen().id = Some(id);
        self.changed.notify_all();
    }

    pub fn set_sent(&self) {
        self.seen().sent = true;
    }

    pub fn ctrl_c_speaks(&self) -> bool {
        self.seen().speaker == Some(Speaker::CtrlC)
    }

    /// The client knows how the run ended. False if the Ctrl-C thread already
    /// speaks for it.
    pub fn finish(&self) -> bool {
        let speaker = *self.seen().speaker.get_or_insert(Speaker::Client);
        self.changed.notify_all();
        speaker == Speaker::Client
    }

    /// Wait for the job ID, so the job can leave the queue. The send may still
    /// be under way until then. None means that the client speaks.
    fn take_over(&self) -> Option<(bool, Option<Uuid>)> {
        let waiting = |seen: &mut Seen| seen.id.is_none() && seen.speaker.is_none();
        let result = self
            .changed
            .wait_timeout_while(self.seen(), CTRL_C_TIMEOUT, waiting);
        let (mut seen, _) = result.unwrap_or_else(PoisonError::into_inner);
        let speaker = *seen.speaker.get_or_insert(Speaker::CtrlC);
        (speaker == Speaker::CtrlC).then_some((seen.sent, seen.id))
    }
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
        match respond(&progress, &state, &client, stop) {
            Some(text) => say(&text),
            // Give the client time to say it, even if nothing reads the terminal.
            None => thread::sleep(SAY_TIMEOUT),
        }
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

/// Act on Ctrl-C and return what to say, or None if the client says it.
fn respond(progress: &Progress, state: &Path, client: &OwnedFd, stop: bool) -> Option<String> {
    if !progress.claimed.swap(true, Ordering::SeqCst) {
        return Some("cede: Stopped before sending the request. Nothing started.".to_owned());
    }
    let (sent, id) = progress.take_over()?;
    let seen = id.and_then(|id| leave_queue(state, id));
    if stop && sent {
        // The service sees this as the client going away.
        let _ = shutdown(client, Shutdown::Both);
    }
    Some(message(id, seen, stop))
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

const SAY_TIMEOUT: Duration = Duration::from_millis(500);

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
        let _ = written.recv_timeout(SAY_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType, send, socketpair};

    #[test]
    fn ctrl_c_leaves_a_send_alone_and_only_one_thread_speaks() {
        for works in [true, false] {
            let (unix, packets) = (AddressFamily::UNIX, SocketType::SEQPACKET);
            let (client, _service) = socketpair(unix, packets, SocketFlags::CLOEXEC, None).unwrap();
            let progress = Progress::default();
            // The client has claimed the send, but has not sent anything yet.
            progress.claimed.store(true, Ordering::SeqCst);
            thread::scope(|scope| {
                let ctrl_c = scope.spawn(|| respond(&progress, Path::new("/none"), &client, true));
                // Time for a wrong thread to close the socket. A right one never does.
                thread::sleep(Duration::from_millis(100));
                let sent = send(&client, b"x", SendFlags::NOSIGNAL);
                assert_eq!(sent, Ok(1), "Ctrl-C closed the socket under a send");
                if works {
                    progress.set_sent();
                    progress.set_id(Uuid::nil());
                    let text = ctrl_c.join().unwrap().unwrap();
                    assert!(!text.contains("othing started"), "{text}");
                    assert!(!progress.finish(), "both threads speak");
                } else {
                    // The Ctrl-C thread may only speak here if it gave up waiting.
                    let client_speaks = progress.finish();
                    assert_ne!(client_speaks, ctrl_c.join().unwrap().is_some());
                }
            });
        }
    }
}

//! Ctrl-C in a client whose job belongs to the service. If the job stops with its client,
//! `SIGTERM` works the same way, because `timeout` and agents send that.
use super::{ControlReply, ControlRequest, Submitted, read_owner_token, send_control_optional};
use crate::{
    linux::process::signal_ignored,
    receipt::{Outcome, read_receipt_file_if_present, receipt_path},
    view::WorkloadState::{Running, Starting},
};
use anyhow::Result;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{Shutdown, shutdown},
};
use signal_hook::{
    consts::{SIGINT, SIGTERM},
    flag,
    low_level::{emulate_default_handler, pipe},
};
use std::{
    io::{self, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    process,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// How long the service may take to stop a job. It kills what is left after 2 seconds,
/// but a busy disk can hold up the receipt.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Signals this close together are one request to stop. `timeout` sends two, one to its
/// child and one to its whole group, and npm passes on a Ctrl-C that the terminal has
/// already sent to every program.
const ONE_REQUEST: Duration = Duration::from_secs(1);

/// End from the signal itself. A shell shows 130 for Ctrl-C, and a loop in it then
/// stops too, as it does for any other command.
fn end_from(signal: &AtomicUsize) -> ! {
    let signal = i32::try_from(signal.load(Ordering::SeqCst)).unwrap_or(SIGINT);
    let _ = emulate_default_handler(signal);
    process::exit(128 + signal)
}

/// What the reader tells the Ctrl-C thread.
pub enum Event {
    /// The send is over, so closing the socket is safe. It may have failed.
    SendEnded,
    Id(Uuid),
}

pub struct CtrlC {
    pub pressed: Arc<AtomicBool>,
    signal: Arc<AtomicUsize>,
    end_now: Arc<AtomicBool>,
    pub events: Sender<Event>,
}

impl CtrlC {
    /// From now on Ctrl-C ends the client at once. True if it has already come.
    pub fn stop_handling(&self) -> bool {
        // The signal sets `pressed` before it looks at `end_now`, so one of the two
        // sides always sees the other.
        self.end_now.store(true, Ordering::SeqCst);
        self.pressed.load(Ordering::SeqCst)
    }

    /// Say how the run ended, because Ctrl-C came before any answer.
    pub fn leave(self, message: &str) -> ! {
        // The thread must not wait for news while this waits for the terminal.
        drop(self.events);
        crate::stderr::write_line(format_args!("cede: {message}"));
        end_from(&self.signal)
    }

    /// Use the answer that came after Ctrl-C, or say that there was none.
    pub fn finish(
        self,
        state: &Path,
        id: Option<Uuid>,
        result: Result<Submitted>,
    ) -> Result<Submitted> {
        match (&result, id) {
            (Ok(_), Some(id)) if ended_with_client(state, id) => end_from(&self.signal),
            (Ok(_), _) => result,
            (Err(_), None) => self.leave(
                "Disconnected before a job ID arrived, so the command may still run. Run cede status to check.",
            ),
            (Err(_), Some(id)) => self.leave(&format!(
                "Disconnected from job {id}, which may still run. Run cede inspect {id} to check, or cede cancel {id} to stop it."
            )),
        }
    }
}

/// Whether this job died from a signal that the service sent because its client went away.
/// Its last receipt says so, and not that a memory limit or a cancel ended it.
fn ended_with_client(state: &Path, id: Uuid) -> bool {
    let receipt = read_receipt_file_if_present(&receipt_path(state, id), id);
    receipt.ok().flatten().is_some_and(|receipt| {
        receipt.stopped_on_disconnect
            && matches!(receipt.outcome, Outcome::Signaled { signal: 9 | 15 })
    })
}

/// Handle Ctrl-C on a thread that prints nothing. It only makes the service give
/// the reader a final answer, or closes the connection. The reader does the rest.
/// Call this before sending the request, so no job starts without it.
pub fn watch(state: PathBuf, client: Arc<OwnedFd>, stops_job: bool) -> io::Result<CtrlC> {
    let (sender, events) = mpsc::channel();
    let ctrl_c = CtrlC {
        pressed: Arc::default(),
        signal: Arc::default(),
        end_now: Arc::default(),
        events: sender,
    };
    let mut signals = Vec::new();
    for signal in [Some(SIGINT), stops_job.then_some(SIGTERM)]
        .into_iter()
        .flatten()
    {
        // A script's background client starts with Ctrl-C ignored. Keep it so.
        if !signal_ignored(signal)? {
            signals.push(signal);
        }
    }
    if signals.is_empty() {
        return Ok(ctrl_c);
    }
    let (mut wake, waker) = UnixStream::pair()?;
    let first = Arc::clone(&ctrl_c.signal);
    let next_ends_client = Arc::new(AtomicBool::new(false));
    let later = Arc::clone(&next_ends_client);
    thread::Builder::new().spawn(move || {
        if wake.read_exact(&mut [0]).is_ok() {
            // On its own thread, because this one is about to wait.
            let over = Arc::clone(&later);
            let timer = thread::Builder::new().spawn(move || {
                thread::sleep(limit("CEDE_TEST_ONE_REQUEST_MS", ONE_REQUEST));
                over.store(true, Ordering::SeqCst);
            });
            if timer.is_err() {
                // Without a timer, the next signal must work, however soon it comes.
                later.store(true, Ordering::SeqCst);
            }
            if stops_job {
                stop_job(&client, &events);
            } else {
                disconnect(&state, &client, &events);
            }
            exit_if_nothing_reads_stderr(&first);
        }
    })?;
    for signal in signals {
        // One signal runs these in order. The thread must not wake before the flags are
        // set.
        flag::register_conditional_default(signal, Arc::clone(&next_ends_client))?;
        let number = usize::try_from(signal).map_err(io::Error::other)?;
        flag::register_usize(signal, Arc::clone(&ctrl_c.signal), number)?;
        flag::register(signal, Arc::clone(&ctrl_c.pressed))?;
        pipe::register(signal, waker.try_clone()?)?;
        flag::register_conditional_default(signal, Arc::clone(&ctrl_c.end_now))?;
    }
    Ok(ctrl_c)
}

/// Close only the sending half. The service then stops the job, as it does for a lost
/// client, and the final answer comes over the other half.
fn stop_job(client: &OwnedFd, events: &Receiver<Event>) {
    // Never close the socket under a send.
    if !matches!(events.recv(), Ok(Event::SendEnded)) {
        return;
    }
    let _ = shutdown(client, Shutdown::Write);
    let timeout = Timespec::try_from(limit(ANSWER_LIMIT, STOP_TIMEOUT)).ok();
    // The service closes its side once it has answered.
    while poll(
        &mut [PollFd::new(client, PollFlags::empty())],
        timeout.as_ref(),
    ) == Err(Errno::INTR)
    {}
    let _ = shutdown(client, Shutdown::Both);
}

fn disconnect(state: &Path, client: &OwnedFd, events: &Receiver<Event>) {
    // Never close the socket under a send.
    if !matches!(events.recv(), Ok(Event::SendEnded)) {
        return;
    }
    let limit = ctrl_c_timeout();
    let deadline = Instant::now() + limit;
    let answer_follows = match events.recv_timeout(limit) {
        Ok(Event::Id(id)) => leave_queue(state, id),
        _ => false,
    };
    if answer_follows {
        thread::sleep(deadline.saturating_duration_since(Instant::now()));
    }
    let _ = shutdown(client, Shutdown::Both);
}

/// Nobody should wait long after pressing Ctrl-C. The service still acts on a request that
/// it has received.
pub fn ctrl_c_timeout() -> Duration {
    limit(ANSWER_LIMIT, Duration::from_secs(3))
}

/// How long the service has to answer after a signal, in a test.
const ANSWER_LIMIT: &str = "CEDE_TEST_CTRL_C_MS";

/// A debug build takes this time from a variable, so that no test depends on how fast the
/// machine is.
fn limit(variable: &str, usual: Duration) -> Duration {
    let set = cfg!(debug_assertions).then(|| std::env::var(variable).ok());
    set.flatten().map_or(usual, |ms| {
        Duration::from_millis(ms.parse().expect("the variable is a number"))
    })
}

/// Take the job out of the queue. True if the service will now send the reader a
/// final answer on its own connection. It will not if the job has started, or if
/// the service did not take this request. Then waiting only gives a queued job
/// time to start.
fn leave_queue(state: &Path, id: Uuid) -> bool {
    let Ok(token) = read_owner_token(state) else {
        return false;
    };
    let reply = send_control_optional(state, &ControlRequest::CancelWaiting { token, id });
    match reply {
        Ok(Some(ControlReply::Inspect(Some(view)))) => !matches!(view.state, Running | Starting),
        Ok(Some(_)) => true,
        _ => false,
    }
}

/// The reader may be stuck writing to a terminal that stopped reading. Then
/// nobody can say anything, but Ctrl-C must still end the client.
fn exit_if_nothing_reads_stderr(signal: &AtomicUsize) {
    let half_second = Timespec {
        tv_sec: 0,
        tv_nsec: 500_000_000,
    };
    let stderr = io::stderr();
    while poll(
        &mut [PollFd::new(&stderr, PollFlags::OUT)],
        Some(&half_second),
    ) != Ok(0)
    {
        thread::sleep(Duration::from_millis(500));
    }
    end_from(signal)
}

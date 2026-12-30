//! Ctrl-C in a client whose job belongs to the service.
use super::{
    CTRL_C_TIMEOUT, ControlReply, ControlRequest, read_owner_token, send_control_optional,
};
use crate::{
    linux::process::signal_ignored,
    view::WorkloadState::{Running, Starting},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net::{Shutdown, shutdown},
};
use signal_hook::{
    consts::SIGINT,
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
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// End from the signal itself, which a shell shows as 130. A shell loop then
/// stops too, as it does for any other command.
fn end_from_ctrl_c() -> ! {
    let _ = emulate_default_handler(SIGINT);
    process::exit(130)
}

/// What the reader tells the Ctrl-C thread.
pub enum Event {
    /// The send is over, so closing the socket is safe. It may have failed.
    SendEnded,
    Id(Uuid),
}

pub struct CtrlC {
    pub pressed: Arc<AtomicBool>,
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
        end_from_ctrl_c()
    }
}

/// Handle Ctrl-C on a thread that prints nothing. It only makes the service give
/// the reader a final answer, or closes the connection. The reader does the rest.
/// Call this before sending the request, so no job starts without it.
pub fn watch(state: PathBuf, client: Arc<OwnedFd>) -> io::Result<CtrlC> {
    let pressed = Arc::new(AtomicBool::new(false));
    let (sender, events) = mpsc::channel();
    let ctrl_c = CtrlC {
        pressed: Arc::clone(&pressed),
        end_now: Arc::default(),
        events: sender,
    };
    // A script's background client starts with Ctrl-C ignored. Keep it so.
    if signal_ignored(SIGINT)? {
        return Ok(ctrl_c);
    }
    let (mut wake, signal) = UnixStream::pair()?;
    thread::Builder::new().spawn(move || {
        if wake.read_exact(&mut [0]).is_ok() {
            disconnect(&state, &client, &events);
            exit_if_nothing_reads_stderr();
        }
    })?;
    // One signal runs these in order. The first ends the client on a second
    // Ctrl-C, and the thread must not wake before the flag is set.
    flag::register_conditional_default(SIGINT, Arc::clone(&pressed))?;
    flag::register(SIGINT, pressed)?;
    pipe::register(SIGINT, signal)?;
    flag::register_conditional_default(SIGINT, Arc::clone(&ctrl_c.end_now))?;
    Ok(ctrl_c)
}

fn disconnect(state: &Path, client: &OwnedFd, events: &Receiver<Event>) {
    // Never close the socket under a send.
    if !matches!(events.recv(), Ok(Event::SendEnded)) {
        return;
    }
    let deadline = Instant::now() + limit();
    let answer_follows = match events.recv_timeout(limit()) {
        Ok(Event::Id(id)) => leave_queue(state, id),
        _ => false,
    };
    if answer_follows {
        thread::sleep(deadline.saturating_duration_since(Instant::now()));
    }
    let _ = shutdown(client, Shutdown::Both);
}

fn limit() -> Duration {
    #[cfg(debug_assertions)]
    if let Ok(ms) = std::env::var("CEDE_TEST_CTRL_C_MS") {
        return Duration::from_millis(ms.parse().expect("CEDE_TEST_CTRL_C_MS is a number"));
    }
    CTRL_C_TIMEOUT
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
fn exit_if_nothing_reads_stderr() {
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
    end_from_ctrl_c()
}

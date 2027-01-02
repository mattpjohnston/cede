#![deny(clippy::print_stderr)]

mod ids;
mod job_key;
#[cfg(target_os = "linux")]
mod linux;
mod output;
mod receipt;
mod view;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use ids::JobId;
use receipt::Receipt;
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::ExitCode,
};
use uuid::Uuid;
use view::{ExplainReport, InspectOutput};

const EXIT_CONFIG: u8 = 78;
/// As `timeout` does. 75 would say that nothing started.
#[cfg(target_os = "linux")]
const EXIT_WAIT_TIMED_OUT: u8 = 124;
const NO_RECEIPT: &str = "Cede found no receipt for this ID. Check the ID and state directory. A job that was waiting when the service stopped may never have started. Run cede status to check for live jobs, and check what the command could have changed before you retry.";

mod stdout {
    use anyhow::Result;
    use std::{
        fmt,
        io::{self, Write},
    };

    #[derive(Debug)]
    pub(super) struct StdoutWriteError(io::Error);

    impl fmt::Display for StdoutWriteError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Cannot write to stdout: {}", self.0)
        }
    }

    impl std::error::Error for StdoutWriteError {}

    fn finish(result: io::Result<()>) -> Result<()> {
        match result {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(StdoutWriteError(error).into()),
        }
    }

    pub(super) fn write_report<T: fmt::Display + serde::Serialize>(
        value: &T,
        json: bool,
    ) -> Result<()> {
        let encoded = json.then(|| serde_json::to_string(value)).transpose()?;
        let mut out = io::stdout().lock();
        let result = match encoded {
            Some(encoded) => writeln!(out, "{encoded}"),
            None => writeln!(out, "{value}"),
        };
        finish(result.and_then(|()| out.flush()))
    }

    pub(super) fn write_bytes(bytes: &[u8]) -> Result<()> {
        let mut out = io::stdout().lock();
        finish(out.write_all(bytes).and_then(|()| out.flush()))
    }

    pub(super) fn write_json_error(message: &str) {
        let line = serde_json::json!({"ok": false, "error": message});
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}").and_then(|()| out.flush());
    }

    pub(super) fn write_clap(error: &clap::Error) -> Result<()> {
        finish(error.print().and_then(|()| io::stdout().flush()))
    }
}

pub(crate) mod stderr {
    use std::{
        fmt,
        io::{self, Write},
    };

    #[cfg(target_os = "linux")]
    pub(crate) fn ensure_open() {
        use rustix::{
            fs::{Mode, OFlags, open},
            io::{Errno, fcntl_getfd},
            stdio::{dup2_stderr, stderr},
        };
        use std::os::fd::{AsRawFd, IntoRawFd};

        // If fd 2 was closed by the caller, point it at /dev/null before opening
        // files or sockets so later descriptors cannot take fd 2 and receive
        // stderr writes or SCM_RIGHTS.
        if matches!(fcntl_getfd(stderr()), Err(Errno::BADF))
            && let Ok(null) = open("/dev/null", OFlags::RDWR, Mode::empty())
        {
            if null.as_raw_fd() == 2 {
                let _ = null.into_raw_fd();
            } else {
                let _ = dup2_stderr(&null);
            }
        }
    }

    pub(crate) fn write_line(args: fmt::Arguments<'_>) {
        let mut err = io::stderr().lock();
        let _ = writeln!(err, "{args}");
    }

    #[cfg(target_os = "linux")]
    const NONBLOCKING_QUEUE_CAP: usize = 32;

    /// Bounded queue backed by one detached writer thread so callers on
    /// time-critical paths (guard supervision and cancellation) never block on
    /// a full stderr pipe or alter fd 2 flags.
    #[cfg(target_os = "linux")]
    pub(crate) struct StderrQueue {
        tx: std::sync::mpsc::SyncSender<String>,
    }

    #[cfg(target_os = "linux")]
    impl StderrQueue {
        pub(crate) fn spawn(
            cap: usize,
            mut write_line: impl FnMut(String) + Send + 'static,
        ) -> Option<Self> {
            let (tx, rx) = std::sync::mpsc::sync_channel::<String>(cap);
            std::thread::Builder::new()
                .name("cede-stderr".to_owned())
                .spawn(move || {
                    while let Ok(line) = rx.recv() {
                        write_line(line);
                    }
                })
                .ok()?;
            Some(Self { tx })
        }

        pub(crate) fn push(&self, line: String) -> bool {
            self.tx.try_send(line).is_ok()
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn push_stderr_slot(
        slot: &std::sync::Mutex<Option<StderrQueue>>,
        line: String,
        spawn: impl FnOnce() -> Option<StderrQueue>,
    ) -> bool {
        let mut guard = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = spawn();
        }
        guard.as_ref().is_some_and(|queue| queue.push(line))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn write_line_nonblocking(args: fmt::Arguments<'_>) {
        static QUEUE: std::sync::Mutex<Option<StderrQueue>> = std::sync::Mutex::new(None);
        let _ = push_stderr_slot(&QUEUE, format!("{args}"), || {
            StderrQueue::spawn(NONBLOCKING_QUEUE_CAP, |line| {
                write_line(format_args!("{line}"));
            })
        });
    }
}

fn parse_wait_ms(input: &str) -> Result<u64, &'static str> {
    cede::parse_duration_ms(input)
}

#[derive(Parser)]
#[command(
    version,
    about,
    after_help = "A link to cede with the name of another program, such as cargo, runs the heavy uses of that program as jobs."
)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Args)]
// 2026-12-31: each bool is one switch that the caller can type, so there is no state to model.
#[allow(clippy::struct_excessive_bools)]
struct RunArgs {
    /// Estimate how much memory the command needs in MiB. This sets no limit.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    need_mib: u64,
    /// Create and verify a Linux systemd memory scope with this limit in MiB.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    limit_mib: Option<u64>,
    /// Let a running Cede service collect the exit even if this client disconnects.
    /// Ctrl-C removes a waiting job. Once the job starts, Ctrl-C only disconnects, unless
    /// you add --stop-on-disconnect.
    #[arg(long)]
    service: bool,
    /// Stop the job or remove it from the queue if this client disconnects. Requires --service.
    /// On Ctrl-C or SIGTERM, the client then stays until the job has ended.
    #[arg(long)]
    stop_on_disconnect: bool,
    /// Save what the command prints, for cede output. Keeps the last 7 to 8 MiB. Requires --service.
    #[arg(long)]
    keep_output: bool,
    /// Name this request. The same key and command find the first job, and never start a second copy. Requires --service.
    #[arg(long, value_parser = job_key::parse_name, conflicts_with = "stop_on_disconnect")]
    key: Option<String>,
    /// Name the kind of job, for example cargo-test. Many jobs can share a label. Requires --service.
    #[arg(long, value_parser = job_key::parse_label)]
    label: Option<String>,
    /// Mark the command as a virtual machine. The memory guard pauses it last and never stops it. Requires --service.
    #[arg(long)]
    vm: bool,
    /// Wait up to this duration for capacity before deferring (for example 0, 500ms, 5s, 2m).
    #[arg(long, value_name = "DURATION", value_parser = parse_wait_ms)]
    wait: Option<u64>,
    #[arg(last = true, required = true, num_args=1..)]
    command: Vec<OsString>,
}

#[derive(Subcommand)]
enum Action {
    /// Run commands for clients in any of your sessions, inside this service's memory budget.
    Serve {
        /// Maximum number of running jobs holding reservations, from 1 to 64 (default 16).
        #[arg(
            long,
            default_value_t = 16,
            value_name = "N",
            value_parser = clap::value_parser!(u64).range(1..=64)
        )]
        max_running: u64,
        /// Use a smaller RAM cap for the work group, in MiB.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        max_memory_mib: Option<u64>,
    },
    /// Check host cgroup controllers, state directory and service health.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Show live service status, enforced limits and active jobs.
    Status {
        #[arg(long)]
        json: bool,
        /// Include up to N recent saved receipts, defaulting to 10.
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "10",
            value_name = "N",
            value_parser = clap::value_parser!(u64).range(1..)
        )]
        recent: Option<u64>,
    },
    /// Run a command if it fits in the Linux memory budget.
    Run(RunArgs),
    /// Inspect a saved receipt and live status if the service is reachable.
    Inspect {
        /// Job ID, or at least its first 8 characters.
        id: JobId,
        #[arg(long)]
        json: bool,
    },
    /// Explain a decision about a job, its limits, staleness and permitted next steps.
    Explain {
        /// Job ID, or at least its first 8 characters.
        id: JobId,
        #[arg(long)]
        json: bool,
    },
    /// Wait until a service job has ended, then exit with its exit code.
    ///
    /// Ctrl-C and --timeout end only the waiting. They do not touch the job.
    Wait {
        /// Job ID, or at least its first 8 characters.
        id: JobId,
        #[arg(long)]
        json: bool,
        /// Stop waiting after this long and exit 124 (for example 0, 30s, 10m).
        #[arg(long, value_name = "DURATION", value_parser = parse_wait_ms)]
        timeout: Option<u64>,
    },
    /// Print what a job started with --keep-output has printed so far.
    ///
    /// Stdout and stderr of the job both go to stdout.
    Output {
        /// Job ID, or at least its first 8 characters.
        id: JobId,
    },
    /// Ask the live service to stop a running job or remove a waiting one.
    Cancel {
        /// Job ID, or at least its first 8 characters.
        id: JobId,
        #[arg(long)]
        json: bool,
        /// Require the live job to match this process ID before signalling.
        #[arg(long)]
        expect_pid: Option<u32>,
        /// Require the live job to match this /proc/<pid>/stat start time in ticks.
        #[arg(long)]
        expect_start_ticks: Option<u64>,
    },
    /// Pause new launches while letting running and starting jobs carry on.
    Pause {
        #[arg(long)]
        json: bool,
    },
    /// Allow new launches again after a pause.
    Resume {
        #[arg(long)]
        json: bool,
    },
    #[command(name = "__enter-scope", hide = true)]
    EnterScope,
    #[command(name = "__guard", hide = true)]
    Guard,
    #[command(name = "__start", hide = true)]
    Start {
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

fn read_receipt_if_present(state: &Path, id: Uuid) -> Result<Option<Receipt>> {
    let path = receipt::receipt_path(state, id);
    let Some(data) = (match receipt::read_regular_receipt_bytes(&path) {
        Ok(data) => data,
        Err(error) if error.is::<receipt::NonRegularReceipt>() => return Err(error),
        Err(error) => {
            return Err(error)
                .context("Cede cannot read this receipt. Check the ID and state directory.");
        }
    }) else {
        return Ok(None);
    };
    Ok(Some(receipt::parse_receipt_file(&path, id, &data)?))
}

#[cfg(target_os = "linux")]
fn query_inspect_if_reachable(state: &Path, id: Uuid) -> Result<Option<view::WorkloadView>> {
    match linux::service::query_inspect(state, id) {
        Ok(view) => Ok(view),
        Err(error) if linux::service::is_protocol_version_mismatch(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

#[cfg(target_os = "linux")]
fn query_inspect_live_if_reachable(
    state: &Path,
    id: Uuid,
) -> Result<Option<linux::workload::InspectReply>> {
    match linux::service::query_inspect_live(state, id) {
        Ok(reply) => Ok(reply),
        Err(error) if linux::service::is_protocol_version_mismatch(&error) => Err(error),
        Err(_) => Ok(None),
    }
}

#[cfg(target_os = "linux")]
fn with_scope_check(
    state: &Path,
    mut r: Receipt,
    live: Option<view::WorkloadView>,
) -> InspectOutput {
    let lost = live.is_none() && linux::settle_if_ended(state, &mut r);
    InspectOutput::from_receipt(r, live).with_confirmed_not_running(lost)
}

fn load_inspect(state: &Path, id: Uuid) -> Result<InspectOutput> {
    #[cfg(target_os = "linux")]
    {
        if let Some(mut receipt) = read_receipt_if_present(state, id)? {
            let live = if matches!(receipt.outcome, receipt::Outcome::Uncollected) {
                let view = query_inspect_if_reachable(state, id)?;
                if view.is_none()
                    && let Ok(Some(refreshed)) = read_receipt_if_present(state, id)
                {
                    receipt = refreshed;
                }
                view
            } else {
                None
            };
            return Ok(with_scope_check(state, receipt, live));
        }
        if let Some(reply) = query_inspect_live_if_reachable(state, id)?
            && let Some(snapshot) = reply.snapshot
        {
            return Ok(InspectOutput::from_live_snapshot(snapshot, reply.view));
        }
        if let Some(refreshed) = read_receipt_if_present(state, id)? {
            let live = if matches!(refreshed.outcome, receipt::Outcome::Uncollected) {
                query_inspect_if_reachable(state, id)?
            } else {
                None
            };
            return Ok(with_scope_check(state, refreshed, live));
        }
    }
    #[cfg(not(target_os = "linux"))]
    if let Some(receipt) = read_receipt_if_present(state, id)? {
        return Ok(InspectOutput::from_receipt(receipt, None));
    }
    anyhow::bail!(NO_RECEIPT);
}

fn execute_wait(state: &Path, id: &JobId, timeout_ms: Option<u64>, json: bool) -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        use linux::wait::{End, TimeLimit, until_over};
        let limit = TimeLimit::start(timeout_ms);
        let id = id.resolve_within(state, limit.for_first_question())?;
        let say = |message: &str| {
            if !json {
                stderr::write_line(format_args!("cede: {message}"));
            }
        };
        let end = until_over(state, id, &limit, || {
            say(&format!(
                "Waiting for job {id} to end. Ctrl-C ends only the waiting."
            ));
        })?;
        match end {
            End::Over(output) => {
                say(&output.end_notice());
                if json {
                    stdout::write_report(&output, true)?;
                }
                Ok(output.receipt.outcome.exit_code())
            }
            End::TimedOut => {
                let text = format!(
                    "The time ran out, and Cede had not seen job {id} end. Cede left it alone. Run cede wait {id} to wait again."
                );
                say(&text);
                if json {
                    stdout::write_json_error(&text);
                }
                Ok(EXIT_WAIT_TIMED_OUT)
            }
            End::NoReceipt => anyhow::bail!(NO_RECEIPT),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, id, timeout_ms, json);
        anyhow::bail!("Waiting for a job requires Linux.")
    }
}

fn execute_output(state: &Path, id: &JobId) -> Result<u8> {
    let id = id.resolve(state)?;
    // Ask first. If the job has ended by now, its output is complete.
    let job = load_inspect(state, id)?;
    let Some(saved) = output::read(state, id)? else {
        anyhow::bail!(
            "Cede has no saved output for this job. It saves output only for a job started with --keep-output, and only once the command starts."
        );
    };
    print_output(&saved, &job)?;
    Ok(0)
}

fn print_output(saved: &output::Saved, job: &InspectOutput) -> Result<()> {
    let say = |message: &str| stderr::write_line(format_args!("cede: {message}"));
    stdout::write_bytes(&saved.bytes)?;
    if saved.dropped > 0 {
        say(&format!(
            "The first {} bytes are gone. Cede keeps the last 7 to 8 MiB.",
            saved.dropped
        ));
    }
    if saved.complete {
        return Ok(());
    }
    if job.has_ended() {
        say(
            "The end of the output may be missing. Cede could not save it, for example because the disk was full or the whole job was killed at once.",
        );
    } else {
        say("Cede has not seen the job end, so there may be more output later.");
    }
    Ok(())
}

/// Give a repeated request what the first one got, once that job is over.
#[cfg(target_os = "linux")]
fn follow_first_job(state: &Path, id: Uuid, key: &str) -> Result<u8> {
    use linux::wait::{End, TimeLimit, until_over};
    let say = |message: &str| stderr::write_line(format_args!("cede: {message}"));
    say(&format!(
        "Key {key} belongs to job {id}. Cede did not start the command again."
    ));
    let end = until_over(state, id, &TimeLimit::start(None), || {
        say(&format!(
            "Waiting for job {id} to end. Ctrl-C ends only the waiting."
        ));
    })?;
    let End::Over(job) = end else {
        anyhow::bail!(
            "Cede found no receipt for job {id}. If it was waiting when the service stopped, it never started. Check what the command could have changed before you run it again."
        );
    };
    if !job.receipt.outcome.may_have_started() {
        say(&job.end_notice());
        return Ok(job.receipt.outcome.exit_code());
    }
    match output::read(state, id) {
        Ok(None) => say("Cede kept no output from this job. It does so only with --keep-output."),
        // The exit code still has to say how the job ended.
        read => {
            let printed = read.map(|saved| saved.map(|saved| print_output(&saved, &job)));
            if let Err(error) = printed.and_then(Option::transpose) {
                say(&format!(
                    "Cede could not print the saved output. Run cede output {id} to read it. {error:#}"
                ));
            }
        }
    }
    say("To run the command again, use a new key.");
    say(&job.end_notice());
    Ok(job.receipt.outcome.exit_code())
}

fn execute_guard() -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        linux::guard_proc::run()
    }
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!("The Linux memory guard requires Linux.")
}

fn execute_cancel(
    state: &Path,
    id: &JobId,
    json: bool,
    expect_pid: Option<u32>,
    expect_start_ticks: Option<u64>,
) -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        let id = id
            .resolve(state)
            .map_err(|error| anyhow::anyhow!("Nothing cancelled. {error:#}"))?;
        let report = linux::service::request_cancel(state, id, expect_pid, expect_start_ticks)?;
        stdout::write_report(&report, json)?;
        Ok(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, id, json, expect_pid, expect_start_ticks);
        anyhow::bail!("Cancelling a job requires the Linux Cede service.")
    }
}

fn wants_json(action: &Action) -> bool {
    matches!(
        action,
        Action::Doctor { json: true }
            | Action::Status { json: true, .. }
            | Action::Inspect { json: true, .. }
            | Action::Explain { json: true, .. }
            | Action::Wait { json: true, .. }
            | Action::Cancel { json: true, .. }
            | Action::Pause { json: true }
            | Action::Resume { json: true }
    )
}

fn state_dir() -> Result<PathBuf> {
    let root = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::home_dir().map(|p| p.join(".local/state")))
        .context("Cede cannot find the state directory. Set XDG_STATE_HOME.")?;
    Ok(root.join("cede"))
}

fn execute(json_out: &mut bool) -> Result<u8> {
    #[cfg(target_os = "linux")]
    if let Some(link) = linux::link::Link::used() {
        return link.run(state_dir);
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if error.use_stderr() {
                let _ = error.print();
                return Ok(u8::try_from(error.exit_code()).unwrap_or(2));
            }
            stdout::write_clap(&error)?;
            return Ok(0);
        }
    };
    *json_out = wants_json(&cli.action);
    match &cli.action {
        Action::Guard => return execute_guard(),
        #[cfg(target_os = "linux")]
        Action::Start { command } => return linux::starter::become_command(command),
        _ => {}
    }
    let state = match state_dir() {
        Ok(state) => state,
        Err(error) if matches!(cli.action, Action::Serve { .. }) => {
            stderr::write_line(format_args!("cede: {error}"));
            return Ok(EXIT_CONFIG);
        }
        Err(error) => return Err(error),
    };

    match cli.action {
        Action::Doctor { json } => execute_doctor(&state, json),
        Action::Status { json, recent } => {
            let recent_limit = recent.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
            execute_status(&state, json, recent_limit)
        }
        Action::Inspect { id, json } => {
            let output = load_inspect(&state, id.resolve(&state)?)?;
            stdout::write_report(&output, json)?;
            Ok(0)
        }
        Action::Explain { id, json } => {
            let output = load_inspect(&state, id.resolve(&state)?)?;
            let report = ExplainReport::from_inspect(&output);
            stdout::write_report(&report, json)?;
            Ok(0)
        }
        Action::Wait { id, json, timeout } => execute_wait(&state, &id, timeout, json),
        Action::Output { id } => execute_output(&state, &id),
        Action::Cancel {
            id,
            json,
            expect_pid,
            expect_start_ticks,
        } => execute_cancel(&state, &id, json, expect_pid, expect_start_ticks),
        Action::Serve {
            max_running,
            max_memory_mib,
        } => execute_serve(&state, max_running, max_memory_mib),
        Action::Run(args) => execute_run(&state, &args),
        Action::Pause { json } => execute_pause(&state, true, json),
        Action::Resume { json } => execute_pause(&state, false, json),
        Action::EnterScope => {
            #[cfg(target_os = "linux")]
            {
                linux::scope::enter_scope()
            }
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("The Linux scope helper requires Linux.")
        }
        Action::Start { .. } => anyhow::bail!("Starting a job requires Linux."),
        Action::Guard => unreachable!(),
    }
}

fn execute_run(state: &Path, args: &RunArgs) -> Result<u8> {
    let &RunArgs {
        need_mib,
        limit_mib,
        service,
        stop_on_disconnect,
        keep_output,
        ref key,
        ref label,
        vm,
        wait,
        ref command,
    } = args;
    let wait_ms = wait.unwrap_or(0);
    let for_service = [
        (wait_ms > 0, "Waiting for capacity"),
        (stop_on_disconnect, "Stopping on disconnect"),
        (keep_output, "Keeping the output"),
        (key.is_some(), "A key"),
        (label.is_some(), "A label"),
        (vm, "Marking a virtual machine"),
    ];
    if !service && let Some((_, what)) = for_service.iter().find(|(used, _)| *used) {
        stderr::write_line(format_args!(
            "cede: {what} requires --service. Nothing started."
        ));
        return Ok(2);
    }
    #[cfg(target_os = "linux")]
    {
        let bytes = need_mib
            .checked_mul(1024 * 1024)
            .and_then(std::num::NonZeroU64::new)
            .context("The memory request exceeds the supported range.")?;
        let limit_bytes = match limit_mib {
            Some(mib) => Some(
                mib.checked_mul(1024 * 1024)
                    .and_then(std::num::NonZeroU64::new)
                    .context("The memory limit exceeds the supported range.")?,
            ),
            None => None,
        };
        if service {
            use linux::service::{PrintId, RunRequest, Submitted, submit};
            let request = RunRequest {
                bytes,
                limit_bytes,
                wait_ms,
                stop_on_disconnect,
                keep_output,
                key: key.as_deref(),
                label: label.as_deref(),
                vm,
                print_id: PrintId::AtStart,
                command,
            };
            match (submit(state, &request)?, key) {
                (Submitted::KeyHeldBy(id), Some(key)) => follow_first_job(state, id, key),
                (Submitted::Ended(code) | Submitted::Refused(code), _) => Ok(code),
                (Submitted::KeyHeldBy(_), None) => {
                    anyhow::bail!("The service named a job for a request that has no key.")
                }
            }
        } else {
            if linux::service::is_listening(state) {
                stderr::write_line(format_args!(
                    "cede: A Cede service is running, but this command does not use it. Add --service to run it there."
                ));
            }
            linux::run(state, bytes, limit_bytes, command)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            state,
            need_mib,
            limit_mib,
            command,
            service,
            stop_on_disconnect,
            keep_output,
            key,
            label,
            vm,
            wait_ms,
        );
        anyhow::bail!("Cede needs Linux and a bounded cgroup v2 to run commands. Nothing started.")
    }
}

#[cfg(not(target_os = "linux"))]
fn fallback_hostname() -> String {
    env::var("HOSTNAME")
        .or_else(|_| env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown".to_owned())
}

fn execute_pause(state: &Path, pause: bool, json: bool) -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        let report = linux::set_pause(state, pause)?;
        stdout::write_report(&report, json)?;
        Ok(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, pause, json);
        anyhow::bail!("Pausing or resuming launches requires Linux.")
    }
}

fn execute_serve(state: &Path, max_running: u64, max_memory_mib: Option<u64>) -> Result<u8> {
    #[cfg(target_os = "linux")]
    {
        let max_running = usize::try_from(max_running)?;
        let max_memory = max_memory_mib
            .map(|mib| {
                mib.checked_mul(1024 * 1024)
                    .and_then(std::num::NonZeroU64::new)
                    .context("The work group memory limit exceeds the supported range.")
            })
            .transpose()?;
        linux::service::serve(state, max_running, max_memory)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, max_running, max_memory_mib);
        stderr::write_line(format_args!("cede: The Cede service requires Linux."));
        Ok(EXIT_CONFIG)
    }
}

fn execute_doctor(state: &Path, json: bool) -> Result<u8> {
    #[cfg(target_os = "linux")]
    let (report, exit) = {
        let report = linux::doctor(state)?;
        let exit = u8::from(!report.memory_controller_ok);
        (report, exit)
    };
    #[cfg(not(target_os = "linux"))]
    let (report, exit) = {
        let observed_at_unix_ms = receipt::now_unix_ms()?;
        let (unresolved_receipts, receipt_scan_error) = receipt::scan_unresolved_ids(state);
        let report = view::DoctorReport {
            host: fallback_hostname(),
            actor: None,
            observed_at_unix_ms,
            stale: true,
            platform: env::consts::OS.to_owned(),
            state_dir: state.display().to_string(),
            state_dir_ok: state.is_dir(),
            cgroup: None,
            memory_controller_ok: false,
            swap_controller_ok: false,
            systemd_user_ok: false,
            service_state: view::ServiceHealth::Unsupported,
            guard: None,
            work_group: None,
            enforced_limits: Vec::new(),
            pause: receipt::pause_hold_record(&receipt::read_pause_file(state)),
            host_checks: None,
            receipt_scan_ok: receipt_scan_error.is_none(),
            receipt_scan_error,
            unresolved_receipts,
            permissions: vec![
                view::ActionPermission::Doctor,
                view::ActionPermission::Status,
                view::ActionPermission::Inspect,
                view::ActionPermission::Explain,
            ],
        };
        (report, 0)
    };
    stdout::write_report(&report, json)?;
    Ok(exit)
}

fn execute_status(state: &Path, json: bool, recent_limit: Option<usize>) -> Result<u8> {
    #[cfg(target_os = "linux")]
    let report = linux::status(state, recent_limit)?;
    #[cfg(not(target_os = "linux"))]
    let report = {
        let observed_at_unix_ms = receipt::now_unix_ms()?;
        let scan = receipt::scan_status_receipts(
            state,
            receipt::MAX_STATUS_UNRESOLVED,
            recent_limit.unwrap_or(0),
            |_| false,
        );
        view::StatusReport::offline(
            fallback_hostname(),
            None,
            observed_at_unix_ms,
            view::ServiceHealth::Unsupported,
            scan,
            recent_limit,
            receipt::pause_hold_record(&receipt::read_pause_file(state)),
        )
    };
    stdout::write_report(&report, json)?;
    Ok(0)
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    stderr::ensure_open();
    let mut json_out = false;
    match execute(&mut json_out) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let message = format!("{error:#}");
            if json_out && !error.is::<stdout::StdoutWriteError>() {
                stdout::write_json_error(&message);
            }
            let terminal_message = receipt::sanitize_terminal_text(&message);
            stderr::write_line(format_args!("cede: {terminal_message}"));
            ExitCode::FAILURE
        }
    }
}

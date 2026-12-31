//! Short job IDs, cancel messages and Ctrl-C. See tests/service.sh and tests/service-guard.sh for a real service.
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_cede");
const RAN: &str = "21522c24-65b6-4361-82e1-56a379169660";
const REFUSED: &str = "21522c24-65b6-4361-82e1-56a379169661";
const LOST: &str = "6bb95931-65b6-4361-82e1-56a379169660";

fn cede(state: &Path, args: &[&str]) -> (Option<i32>, String) {
    let mut command = Command::new(BIN);
    command.env("XDG_STATE_HOME", state).args(args);
    let out = command.output().unwrap();
    let ok = out.status.success();
    let text = if ok { out.stdout } else { out.stderr };
    (out.status.code(), String::from_utf8(text).unwrap())
}

fn save(state: &Path, id: &str, outcome: &Value, hold: &Value) {
    let receipt = json!({
        "schema": 3, "id": id, "host": "test-host", "uid": 1000, "service": true,
        "sampled_at_unix_ms": 1000, "recorded_at_unix_ms": 1100, "requested_bytes": 1,
        "memory": {"available_bytes": 10, "reserve_bytes": 1, "ceiling_bytes": 4,
            "cgroup_free_bytes": 3, "headroom_bytes": 3,
            "limits": [{"path": "/user.slice", "max_bytes": 4, "current_bytes": 1}]},
        "boundary": {"kind": "inherited_cgroup", "cgroup": "/user.slice/cede-job.scope",
            "covers": ["command", "ordinary_children", "same_cgroup_processes", "shared_ancestor_cgroups"],
            "leaves_outside": ["other_cgroups"]},
        "outcome": outcome, "hold": hold
    });
    std::fs::create_dir_all(state.join("cede")).unwrap();
    std::fs::write(state.join(format!("cede/{id}.json")), receipt.to_string()).unwrap();
}

fn seeded() -> tempfile::TempDir {
    let state = tempfile::tempdir().unwrap();
    let (dir, none) = (state.path(), &Value::Null);
    let refused = json!({"kind": "deferred", "reason": "busy"});
    let paused = json!({"kind": "paused", "since_unix_ms": 1000});
    save(dir, RAN, &json!({"kind": "exited", "code": 0}), none);
    save(dir, REFUSED, &refused, &paused);
    save(dir, LOST, &json!({"kind": "uncollected"}), none);
    state
}

#[test]
fn a_short_id_finds_one_job_and_never_guesses() {
    let state = seeded();
    for short in ["6bb95931", "6BB95931-65b6", "6bb9593165b6"] {
        let (code, text) = cede(state.path(), &["inspect", short, "--json"]);
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains(LOST), "{text}");
    }
    let (code, text) = cede(state.path(), &["explain", "21522c24"]);
    assert_eq!(code, Some(1));
    assert!(text.contains(RAN) && text.contains(REFUSED), "{text}");
    assert!(!text.contains(LOST) && !text.contains('\\'), "{text}");
    let (code, text) = cede(state.path(), &["inspect", "99999999"]);
    assert_eq!(code, Some(1));
    assert!(text.contains("cede status --recent"), "{text}");
    for bad in [
        "21522c2",
        "21522c24x",
        "6bb9593-165b6",
        "6bb9593165b6-",
        "../../21522c24",
    ] {
        assert_eq!(cede(state.path(), &["inspect", bad]).0, Some(2), "{bad}");
    }
    // A damaged receipt still counts, so a short ID cannot skip past it.
    let twin = LOST.replace("660", "66f");
    std::fs::write(state.path().join(format!("cede/{twin}.json")), "{bad").unwrap();
    let (code, text) = cede(state.path(), &["inspect", "6bb95931"]);
    assert_eq!(code, Some(1));
    assert!(text.contains(&twin), "{text}");
}

#[test]
fn a_saved_pause_does_not_tell_you_to_lift_a_newer_one() {
    let (_, text) = cede(seeded().path(), &["explain", REFUSED]);
    assert!(text.contains("Run cede status to check"), "{text}");
    assert!(!text.contains("Run cede resume"), "{text}");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::{FlockOperation, Mode, OFlags, fcntl_getfl, fcntl_lock, fcntl_setfl};
    use rustix::net::sockopt::{Timeout, set_socket_timeout};
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    use rustix::process::{Pid, Resource, Rlimit, Signal, kill_process, prlimit};
    use std::{
        io::{PipeReader, Read, Write, pipe},
        os::{fd::OwnedFd, unix::process::ExitStatusExt},
        process::{Child, ExitStatus, Stdio},
        thread::{self, sleep},
        time::{Duration, Instant},
    };

    const LIMIT: Duration = Duration::from_secs(8);
    const NEVER_SEEN: &str = "99999999-65b6-4361-82e1-56a379169660";

    fn listen(state: &Path) -> OwnedFd {
        let dir = state.join("cede");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("owner.token"), "token").unwrap();
        rustix::fs::chmod(dir.join("owner.token"), Mode::from_raw_mode(0o600)).unwrap();
        let (unix, packets) = (AddressFamily::UNIX, SocketType::SEQPACKET);
        let sock = net::socket_with(unix, packets, SocketFlags::CLOEXEC, None).unwrap();
        net::bind(&sock, &SocketAddrUnix::new(dir.join("owner.sock")).unwrap()).unwrap();
        net::listen(&sock, 4).unwrap();
        // Fail, rather than hang, if the client never connects.
        set_socket_timeout(&sock, Timeout::Recv, Some(LIMIT)).unwrap();
        sock
    }

    fn take_request(listener: &OwnedFd) -> (OwnedFd, String) {
        let conn = net::accept_with(listener, SocketFlags::CLOEXEC).unwrap();
        set_socket_timeout(&conn, Timeout::Recv, Some(LIMIT)).unwrap();
        let mut request = vec![0; 65536];
        let count = rustix::io::read(&conn, &mut request[..]).unwrap();
        assert_ne!(count, 0);
        (
            conn,
            String::from_utf8_lossy(&request[..count]).into_owned(),
        )
    }

    /// Accept one request, and send one reply.
    fn answer(listener: &OwnedFd, reply: &str) -> OwnedFd {
        let (conn, _) = take_request(listener);
        net::send(&conn, reply.as_bytes(), net::SendFlags::NOSIGNAL).unwrap();
        conn
    }

    fn wait_until(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + LIMIT;
        while !ready() {
            assert!(Instant::now() < deadline, "timed out");
            sleep(Duration::from_millis(10));
        }
    }

    /// Read until the client closes the pipe, or has printed this many bytes.
    fn read_up_to(reader: &mut PipeReader, limit: usize) -> String {
        let mut text = Vec::new();
        let timeout = Timespec::try_from(LIMIT).unwrap();
        while text.len() < limit {
            let mut ready = [PollFd::new(reader, PollFlags::IN)];
            assert_eq!(poll(&mut ready, Some(&timeout)), Ok(1), "timed out");
            let mut chunk = vec![0; limit.min(text.len() + 65536) - text.len()];
            match reader.read(&mut chunk).unwrap() {
                0 => break,
                count => text.extend_from_slice(&chunk[..count]),
            }
        }
        String::from_utf8(text).unwrap()
    }

    /// What a service says about the job named LOST.
    fn live_view(changes: &Value) -> String {
        let (_, text) = cede(seeded().path(), &["status", "--json"]);
        let mut view = serde_json::from_str::<Value>(&text).unwrap()["workloads"][0].take();
        for (key, value) in changes.as_object().unwrap() {
            view[key] = value.clone();
        }
        json!({"Inspect": view}).to_string()
    }

    #[test]
    fn a_waiting_job_is_cancelled_before_it_is_sent_again() {
        for (permission, may_send_again) in [("cancel", true), ("inspect", false)] {
            let state = seeded();
            let listener = listen(state.path());
            let view = live_view(&json!({
                "state": "queued", "permissions": [permission],
                "queue": {"queued_at_unix_ms": 1000, "wait_ms": 9000, "deadline_unix_ms": 10000,
                    "queue_position": 1, "reason": "memory", "sampled_at_unix_ms": 1000,
                    "headroom_bytes": 0, "reserved_bytes": 0}
            }));
            let server = thread::spawn(move || drop(answer(&listener, &view)));
            let (_, text) = cede(state.path(), &["explain", LOST]);
            server.join().unwrap();
            assert!(text.contains("Wait for memory"), "{text}");
            let again = "If Cede says that it never started, you can send it again";
            assert_eq!(text.contains(again), may_send_again, "{text}");
            assert_eq!(
                text.matches(" again").count(),
                usize::from(may_send_again),
                "{text}"
            );
        }
    }

    #[test]
    fn a_short_id_needs_the_live_list() {
        let state = seeded();
        let listener = listen(state.path());
        let server = thread::spawn(move || {
            drop(answer(&listener, r#"{"Error":"busy"}"#));
            // Another test's child may briefly hold a copy, so closing is not enough.
            net::shutdown(&listener, net::Shutdown::Both).unwrap();
        });
        let (code, text) = cede(state.path(), &["inspect", "6bb95931"]);
        assert_eq!(code, Some(1));
        assert!(text.contains("full job ID"), "{text}");
        server.join().unwrap();
        // Nothing listens now, so no job can be waiting without a receipt.
        assert_eq!(cede(state.path(), &["inspect", "6bb95931"]).0, Some(0));
    }

    #[test]
    fn cancel_says_what_happened_when_the_service_is_stopped() {
        for (id, want) in [
            (RAN, "already finished"),
            (REFUSED, "never started"),
            (LOST, "Job 6bb95931-65b6-4361-82e1-56a379169660 may still"),
            (NEVER_SEEN, "service is not running"),
        ] {
            let (code, text) = cede(seeded().path(), &["cancel", id]);
            assert_eq!(code, Some(1));
            assert!(text.contains(want), "{text}");
        }
    }

    #[test]
    fn a_run_outside_a_running_service_names_the_flag() {
        let state = tempfile::tempdir().unwrap();
        let args = ["run", "--need-mib", "99999999", "--", "true"];
        assert!(!cede(state.path(), &args).1.contains("--service"));
        let _listener = listen(state.path());
        let (_, text) = cede(state.path(), &args);
        assert!(text.contains("Add --service"), "{text}");
    }

    fn wait(state: &Path, args: &[&str]) -> (Option<i32>, String, String) {
        let mut command = Command::new(BIN);
        command.env("XDG_STATE_HOME", state).arg("wait").args(args);
        let out = command.output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (out.status.code(), text(out.stdout), text(out.stderr))
    }

    #[test]
    fn wait_exits_like_the_job_when_it_has_already_ended() {
        let busy = json!({"kind": "deferred", "reason": "busy"});
        for (outcome, code, want) in [
            (json!({"kind": "exited", "code": 0}), 0, "exited 0"),
            (json!({"kind": "exited", "code": 42}), 42, "exited 42"),
            // Cede also exits 75 when a job never started, so the text differs.
            (json!({"kind": "exited", "code": 75}), 75, "exited 75"),
            (busy, 75, "did not start"),
            (json!({"kind": "signaled", "signal": 15}), 143, "Signal 15"),
            (json!({"kind": "launch_failed"}), 1, "could not start"),
        ] {
            let state = tempfile::tempdir().unwrap();
            save(state.path(), LOST, &outcome, &Value::Null);
            let (got, stdout, stderr) = wait(state.path(), &["6bb95931"]);
            assert_eq!((got, stdout.as_str()), (Some(code), ""), "{stderr}");
            assert!(stderr.contains(want), "{stderr}");
            assert_eq!(stderr.matches("cede: ").count(), 1, "{stderr}");
            // A result that is already there counts even when no time is left.
            let args = [LOST, "--json", "--timeout", "0"];
            let (got, stdout, stderr) = wait(state.path(), &args);
            assert_eq!((got, stderr.as_str()), (Some(code), ""));
            assert_eq!(cede(state.path(), &["inspect", LOST, "--json"]).1, stdout);
        }
    }

    #[test]
    fn wait_never_makes_up_a_result() {
        let state = seeded();
        // The receipt is from another PC, so nothing here can show how it ended.
        let (code, stdout, stderr) = wait(state.path(), &[LOST, "--timeout", "0"]);
        assert_eq!((code, stdout.as_str()), (Some(1), ""), "{stderr}");
        assert!(stderr.contains("no final result"), "{stderr}");
        let (code, stdout, stderr) = wait(state.path(), &[NEVER_SEEN, "--json"]);
        assert_eq!(code, Some(1));
        assert!(stderr.contains("found no receipt"), "{stderr}");
        assert!(stdout.contains(r#""ok":false"#), "{stdout}");
        // A direct run has no service to wait for.
        let path = state.path().join(format!("cede/{LOST}.json"));
        let direct = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            direct.replace(r#""service":true"#, r#""service":false"#),
        )
        .unwrap();
        let (code, _, stderr) = wait(state.path(), &[LOST]);
        assert_eq!(code, Some(1));
        assert!(stderr.contains("without --service"), "{stderr}");
        assert_eq!(wait(state.path(), &[LOST, "--timeout", "5"]).0, Some(2));
    }

    #[test]
    fn wait_outlasts_a_busy_service_that_then_stops() {
        let state = seeded();
        let listener = listen(state.path());
        let mut command = Command::new(BIN);
        command.env("XDG_STATE_HOME", state.path());
        let mut child = command.args(["wait", NEVER_SEEN]).spawn().unwrap();
        // The job waits in the queue, so only the service knows it.
        drop(take_request(&listener));
        let full = "cede: The service cannot accept another request. Nothing started.";
        drop(answer(&listener, full));
        let queued = live_view(&json!({"state": "queued"}));
        let view = &serde_json::from_str::<Value>(&queued).unwrap()["Inspect"];
        let held = json!({"InspectLive": {"view": view}}).to_string();
        drop(answer(&listener, &held));
        let stopping = "The service is stopping. Jobs that are already running carry on.";
        let (conn, _) = take_request(&listener);
        let refused = json!({"kind": "deferred", "reason": "busy"});
        save(state.path(), NEVER_SEEN, &refused, &Value::Null);
        let stopping = json!({"Error": stopping}).to_string();
        net::send(&conn, stopping.as_bytes(), net::SendFlags::NOSIGNAL).unwrap();
        drop(conn);
        wait_until(|| child.try_wait().unwrap().is_some());
        assert_eq!(child.wait().unwrap().code(), Some(75));
    }

    #[test]
    fn wait_does_not_retry_an_error_that_would_only_repeat() {
        let state = tempfile::tempdir().unwrap();
        let listener = listen(state.path());
        let mut command = Command::new(BIN);
        command.env("XDG_STATE_HOME", state.path()).arg("wait");
        command.arg(NEVER_SEEN).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        drop(answer(&listener, r#"{"Error":"Cannot read the clock."}"#));
        wait_until(|| child.try_wait().unwrap().is_some());
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(text.contains("Cannot read the clock."), "{text}");

        let socket = state.path().join("cede/owner.sock");
        rustix::fs::chmod(socket, Mode::empty()).unwrap();
        let mut child = command.spawn().unwrap();
        wait_until(|| child.try_wait().unwrap().is_some());
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(text.contains("Permission denied"), "{text}");
    }

    #[test]
    fn a_silent_service_does_not_hold_up_the_end_of_a_wait() {
        let state = seeded();
        // Connections queue here, and nothing ever answers them.
        let listener = listen(state.path());
        for id in [NEVER_SEEN, LOST] {
            let start = Instant::now();
            let args = [id, "--json", "--timeout", "300ms"];
            let (code, stdout, stderr) = wait(state.path(), &args);
            // One unanswered question can take 5 seconds without a limit.
            assert!(start.elapsed() < Duration::from_secs(4));
            assert_eq!((code, stderr.as_str()), (Some(124), ""));
            let report: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(report["ok"], false, "{stdout}");
        }
        let flags = fcntl_getfl(&listener).unwrap();
        fcntl_setfl(&listener, flags | OFlags::NONBLOCK).unwrap();
        let questions = std::iter::from_fn(|| net::accept(&listener).ok()).count();
        assert_eq!(questions, 2, "a wait asked again after its time ran out");
    }

    #[test]
    fn signals_do_not_give_a_question_more_time() {
        let state = seeded();
        let _listener = listen(state.path());
        let _queued = fill_queue(state.path());
        let mut child = Command::new(BIN)
            .env("XDG_STATE_HOME", state.path())
            .args(["wait", LOST, "--timeout", "300ms"])
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_until(|| {
            // Each stop interrupts the client while it waits to connect.
            send_signal(&child, Signal::STOP);
            send_signal(&child, Signal::CONT);
            child.try_wait().unwrap().is_some()
        });
        assert_eq!(child.wait().unwrap().code(), Some(124));
    }

    #[test]
    fn a_result_is_not_lost_while_a_service_process_remains() {
        let state = seeded();
        // A service that starts or stops has this lock but no socket.
        let lock = std::fs::File::create(state.path().join("cede/owner.lock")).unwrap();
        fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
        let args = [LOST, "--timeout", "300ms"];
        let (code, _, stderr) = wait(state.path(), &args);
        assert_eq!(code, Some(124), "{stderr}");
        assert!(stderr.contains("had not seen job"), "{stderr}");
        drop(lock);
        let (code, _, stderr) = wait(state.path(), &[LOST]);
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stderr.contains("no final result"), "{stderr}");
    }

    /// The debug build takes the client's own time limits from here, so that no test
    /// depends on how fast this machine is. The first is for the service's answer. The
    /// second says how close together signals are one request to stop.
    type Limits = [&'static str; 2];
    const NO_LIMIT: Limits = ["600000", "600000"];
    const NO_TIME_TO_ANSWER: Limits = ["0", "600000"];
    const EACH_SIGNAL_COUNTS: Limits = ["600000", "0"];

    fn client(
        state: &Path,
        sigint: &str,
        limits: Limits,
        options: &[&str],
        stderr: impl Into<Stdio>,
    ) -> Child {
        Command::new("env")
            .env("XDG_STATE_HOME", state)
            .env("CEDE_TEST_CTRL_C_MS", limits[0])
            .env("CEDE_TEST_ONE_REQUEST_MS", limits[1])
            .args([sigint, BIN, "run", "--service", "--need-mib", "1"])
            .args(options)
            .args(["--", "true"])
            .stderr(stderr)
            .spawn()
            .unwrap()
    }

    fn send_signal(child: &Child, signal: Signal) {
        kill_process(Pid::from_child(child), signal).unwrap();
    }

    fn interrupt(child: &Child) {
        send_signal(child, Signal::INT);
    }

    /// Whether SIGINT is in this mask in the child's /proc status.
    fn has_sigint(child: &Child, mask: &str) -> bool {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
        let bits = status.split_once(mask).unwrap().1[..17].trim().to_owned();
        u64::from_str_radix(&bits, 16).unwrap() & 2 != 0
    }

    /// The ID of the client's Ctrl-C thread. None once it is gone.
    fn ctrl_c_thread(child: &Child) -> Option<Pid> {
        let tasks = std::fs::read_dir(format!("/proc/{}/task", child.id())).unwrap();
        let ids = tasks.filter_map(|task| task.ok()?.file_name().to_str()?.parse().ok());
        ids.filter_map(Pid::from_raw)
            .find(|id| *id != Pid::from_child(child))
    }

    /// How often the client's Ctrl-C thread has gone to sleep. None while it is
    /// awake, and `u64::MAX` once it is gone.
    fn sleeps(child: &Child) -> Option<u64> {
        let status = ctrl_c_thread(child).and_then(|thread| {
            let path = format!("/proc/{}/task/{thread}/status", child.id());
            std::fs::read_to_string(path).ok()
        });
        let Some(status) = status else {
            return Some(u64::MAX);
        };
        let count = status.split_once("\nvoluntary_ctxt_switches:").unwrap().1;
        let count = count.lines().next().unwrap().trim().parse().unwrap();
        status.contains("State:\tS").then_some(count)
    }

    /// A client that has sent its request, and the fake service's end of it.
    struct Waiting {
        state: tempfile::TempDir,
        listener: OwnedFd,
        run: OwnedFd,
        child: Child,
        stderr: PipeReader,
    }

    impl Waiting {
        fn start(limits: Limits, full_pipe: bool) -> Self {
            Self::with(&[], limits, full_pipe)
        }

        fn with(options: &[&str], limits: Limits, full_pipe: bool) -> Self {
            let state = tempfile::tempdir().unwrap();
            let listener = listen(state.path());
            let (stderr, mut writer) = pipe().unwrap();
            if full_pipe {
                let flags = fcntl_getfl(&writer).unwrap();
                fcntl_setfl(&writer, flags | OFlags::NONBLOCK).unwrap();
                while writer.write(b"x").is_ok() {}
                fcntl_setfl(&writer, flags).unwrap();
            }
            let sigint = "--default-signal=INT";
            let child = client(state.path(), sigint, limits, options, writer);
            let (run, _) = take_request(&listener);
            Self {
                state,
                listener,
                run,
                child,
                stderr,
            }
        }

        /// The terminal sends this to every program, and npm passes it on once more.
        fn press_ctrl_c(&self) {
            self.signal(Signal::INT);
            interrupt(&self.child);
        }

        /// Send one signal, and return when the client has acted on it and waits
        /// again, or has ended.
        fn signal(&self, signal: Signal) {
            self.signal_to(Pid::from_child(&self.child), signal);
        }

        /// With the ID of a thread, Linux interrupts that thread.
        fn signal_to(&self, id: Pid, signal: Signal) {
            let mut before = None;
            wait_until(|| {
                before = sleeps(&self.child);
                before.is_some()
            });
            kill_process(id, signal).unwrap();
            wait_until(|| sleeps(&self.child) > before);
        }

        fn signal_until_it_ends(&mut self, signal: Signal) {
            wait_until(|| {
                send_signal(&self.child, signal);
                self.child.try_wait().unwrap().is_some()
            });
        }

        fn send(&self, reply: &[u8]) {
            // This fails if a wrong client has already gone.
            let _ = net::send(&self.run, reply, net::SendFlags::NOSIGNAL);
        }

        /// The client asks the service to take the job out of the queue.
        fn answer_removal(&self, reply: &str) {
            let (conn, request) = take_request(&self.listener);
            assert!(request.contains("CancelWaiting") && request.contains(LOST));
            net::send(&conn, reply.as_bytes(), net::SendFlags::NOSIGNAL).unwrap();
        }

        fn end(mut self) -> (ExitStatus, String) {
            wait_until(|| self.child.try_wait().unwrap().is_some());
            let text = read_up_to(&mut self.stderr, usize::MAX);
            drop(self.state);
            (self.child.wait().unwrap(), text)
        }
    }

    /// Fill the service's queue of connections, so the next client waits to connect.
    fn fill_queue(state: &Path) -> Vec<OwnedFd> {
        let address = SocketAddrUnix::new(state.join("cede/owner.sock")).unwrap();
        let mut queued = Vec::new();
        loop {
            let (unix, packets) = (AddressFamily::UNIX, SocketType::SEQPACKET);
            let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
            let socket = net::socket_with(unix, packets, flags, None).unwrap();
            if net::connect(&socket, &address).is_err() {
                return queued;
            }
            queued.push(socket);
        }
    }

    #[test]
    fn ctrl_c_before_the_request_is_sent_starts_nothing() {
        let state = tempfile::tempdir().unwrap();
        let listener = listen(state.path());
        let queued = fill_queue(state.path());
        let (mut stderr, writer) = pipe().unwrap();
        let mut child = client(state.path(), "--default-signal=INT", NO_LIMIT, &[], writer);
        wait_until(|| has_sigint(&child, "SigCgt:"));
        interrupt(&child);
        let text = read_up_to(&mut stderr, usize::MAX);
        assert_eq!(text.matches("Nothing started.").count(), 1, "{text}");
        wait_until(|| child.try_wait().unwrap().is_some());
        assert_eq!(child.wait().unwrap().signal(), Some(2));
        drop(queued);
        assert_no_request(&listener);
    }

    /// Call this once every client has ended.
    fn assert_no_request(listener: &OwnedFd) {
        let flags = fcntl_getfl(listener).unwrap();
        fcntl_setfl(listener, flags | OFlags::NONBLOCK).unwrap();
        while let Ok(conn) = net::accept_with(listener, SocketFlags::CLOEXEC) {
            let received = rustix::io::read(&conn, &mut [0; 8]);
            assert_eq!(received, Ok(0), "the client sent its request");
        }
    }

    #[test]
    fn ctrl_c_removes_a_job_whose_id_arrives_late() {
        let client = Waiting::start(NO_LIMIT, false);
        client.press_ctrl_c();
        let id_line = format!("cede: receipt {LOST}");
        client.send(id_line.as_bytes());
        client.answer_removal(r#"{"Inspect":null}"#);
        client.send(b"The command did not start.");
        client.send(&[1]);
        let (status, text) = client.end();
        assert_eq!(text, format!("{id_line}\nThe command did not start.\n"));
        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn a_refusal_after_ctrl_c_is_the_only_closing_message() {
        let client = Waiting::start(NO_LIMIT, false);
        client.press_ctrl_c();
        let refusal = format!("cede: receipt {LOST}\nThe command did not start.");
        client.send(refusal.as_bytes());
        // The job is already gone, so the service cannot remove it.
        client.answer_removal(r#"{"Error":"Job is not active in this service."}"#);
        client.send(&[75]);
        let (status, text) = client.end();
        assert_eq!(text, format!("{refusal}\n"));
        assert_eq!(status.code(), Some(75));
    }

    #[test]
    fn a_second_signal_does_not_cut_off_the_question_to_the_service() {
        let client = Waiting::start(NO_LIMIT, false);
        let id_line = format!("cede: receipt {LOST}");
        client.send(id_line.as_bytes());
        client.signal(Signal::INT);
        let (question, _) = take_request(&client.listener);
        client.signal_to(ctrl_c_thread(&client.child).unwrap(), Signal::INT);
        let removed = br#"{"Inspect":null}"#;
        net::send(&question, removed, net::SendFlags::NOSIGNAL).unwrap();
        drop(question);
        client.send(b"The command did not start.");
        client.send(&[1]);
        let (status, text) = client.end();
        assert_eq!(text, format!("{id_line}\nThe command did not start.\n"));
        assert_eq!(status.code(), Some(1));
    }

    #[test]
    fn ctrl_c_leaves_a_started_job_without_waiting() {
        let client = Waiting::start(NO_LIMIT, false);
        client.send(format!("cede: receipt {LOST}").as_bytes());
        client.press_ctrl_c();
        client.answer_removal(&live_view(&json!({"state": "running"})));
        let (status, text) = client.end();
        assert_eq!(text.matches("may still run").count(), 1, "{text}");
        assert!(text.contains(&format!("cede inspect {LOST}")), "{text}");
        assert_eq!(status.signal(), Some(2));
    }

    #[test]
    fn ctrl_c_does_not_wait_when_the_service_takes_no_more_requests() {
        let client = Waiting::start(NO_LIMIT, false);
        client.send(format!("cede: receipt {LOST}").as_bytes());
        client.press_ctrl_c();
        client.answer_removal("cede: The service cannot accept another request.");
        let (status, text) = client.end();
        assert_eq!(text.matches("may still run").count(), 1, "{text}");
        assert_eq!(status.signal(), Some(2));
    }

    #[test]
    fn ctrl_c_ends_the_wait_for_a_refusal_after_a_failed_send() {
        // The service stops reading before the client sends, and then stalls.
        // Try again whenever the client was faster.
        for _ in 0..200 {
            let state = tempfile::tempdir().unwrap();
            let listener = listen(state.path());
            let (mut stderr, writer) = pipe().unwrap();
            let mut child = client(
                state.path(),
                "--default-signal=INT",
                NO_TIME_TO_ANSWER,
                &[],
                writer,
            );
            let conn = net::accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
            net::shutdown(&conn, net::Shutdown::Read).unwrap();
            let sent = net::recv(&conn, &mut [0u8; 8][..], net::RecvFlags::DONTWAIT);
            if !matches!(sent, Ok((_, 0)) | Err(_)) {
                child.kill().unwrap();
                child.wait().unwrap();
                continue;
            }
            wait_until(|| has_sigint(&child, "SigCgt:"));
            // The main thread waits for the refusal once it sleeps.
            wait_until(|| {
                let stat = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
                stat.rsplit_once(") ").unwrap().1.starts_with('S')
            });
            interrupt(&child);
            wait_until(|| child.try_wait().unwrap().is_some());
            let text = read_up_to(&mut stderr, usize::MAX);
            assert_eq!(text.matches("Nothing started.").count(), 1, "{text}");
            assert_eq!(child.wait().unwrap().signal(), Some(2));
            return;
        }
        panic!("the client always sent its request first");
    }

    #[test]
    fn ctrl_c_says_how_to_check_when_no_job_id_arrives() {
        let client = Waiting::start(NO_TIME_TO_ANSWER, false);
        client.press_ctrl_c();
        let (status, text) = client.end();
        assert_eq!(text.matches("may still run").count(), 1, "{text}");
        assert!(text.contains("cede status"), "{text}");
        assert_eq!(status.signal(), Some(2));
    }

    #[test]
    fn a_later_ctrl_c_ends_the_client_with_no_message() {
        let mut client = Waiting::start(EACH_SIGNAL_COUNTS, false);
        client.signal(Signal::INT);
        assert_eq!(client.child.try_wait().unwrap(), None);
        client.signal_until_it_ends(Signal::INT);
        let (status, text) = client.end();
        assert_eq!((status.signal(), text.as_str()), (Some(2), ""));
    }

    #[test]
    fn a_later_ctrl_c_ends_a_client_that_can_start_no_thread() {
        let mut client = Waiting::start(NO_LIMIT, false);
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        prlimit(Some(Pid::from_child(&client.child)), Resource::Nproc, none).unwrap();
        client.signal(Signal::INT);
        client.signal_until_it_ends(Signal::INT);
        let (status, text) = client.end();
        assert_eq!((status.signal(), text.as_str()), (Some(2), ""));
    }

    /// The job of such a client stops with it, so the client must show how it ended.
    const STOPS_JOB: [&str; 1] = ["--stop-on-disconnect"];

    #[test]
    fn a_client_that_stops_its_job_ends_as_the_job_did() {
        let killed = |signal| json!({"kind": "signaled", "signal": signal});
        for signal in [Signal::INT, Signal::TERM] {
            let own = Some(signal.as_raw());
            for (outcome, for_client, answer, code, from_signal) in [
                (json!({"kind": "exited", "code": 5}), true, 5, Some(5), None),
                (killed(15), true, 143, None, own),
                (killed(9), true, 137, None, own),
                // Something else ended these, such as a memory limit or a crash.
                (killed(9), false, 137, Some(137), None),
                (killed(6), true, 134, Some(134), None),
            ] {
                let client = Waiting::with(&STOPS_JOB, NO_LIMIT, false);
                save(client.state.path(), LOST, &outcome, &Value::Null);
                if for_client {
                    let path = client.state.path().join(format!("cede/{LOST}.json"));
                    let mut receipt: Value =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    receipt["stopped_on_disconnect"] = json!(true);
                    std::fs::write(path, receipt.to_string()).unwrap();
                }
                let id_line = format!("cede: receipt {LOST}");
                client.send(id_line.as_bytes());
                // As `timeout` does, once to its child and once to its whole group.
                client.signal(signal);
                send_signal(&client.child, signal);
                // Nothing more comes from the client, but it still reads.
                let left = net::recv(&client.run, &mut [0u8; 8][..], net::RecvFlags::empty());
                assert_eq!(left.unwrap().1, 0);
                client.send(b"cede: One last message.");
                client.send(&[answer]);
                let (status, text) = client.end();
                assert_eq!(text, format!("{id_line}\ncede: One last message.\n"));
                assert_eq!((status.code(), status.signal()), (code, from_signal));
            }
        }
    }

    #[test]
    fn a_client_that_stops_its_job_does_not_wait_forever() {
        for signal in [Signal::INT, Signal::TERM] {
            let client = Waiting::with(&STOPS_JOB, NO_TIME_TO_ANSWER, false);
            client.send(format!("cede: receipt {LOST}").as_bytes());
            client.signal(signal);
            let (status, text) = client.end();
            assert_eq!(text.matches("may still run").count(), 1, "{text}");
            assert_eq!(status.signal(), Some(signal.as_raw()));

            for later in [Signal::INT, Signal::TERM] {
                let mut client = Waiting::with(&STOPS_JOB, EACH_SIGNAL_COUNTS, false);
                client.signal(signal);
                client.signal_until_it_ends(later);
                let (status, text) = client.end();
                assert_eq!(status.signal(), Some(later.as_raw()));
                assert_eq!(text, "");
            }
        }
    }

    #[test]
    fn a_client_that_stops_its_job_ends_with_it_while_nothing_reads_the_terminal() {
        let mut client = Waiting::with(&STOPS_JOB, NO_LIMIT, true);
        // The client is stuck as soon as it prints this.
        client.send(format!("cede: receipt {LOST}").as_bytes());
        send_signal(&client.child, Signal::TERM);
        client.send(&[143]);
        // The service closes the connection after its answer.
        drop(client.run);
        wait_until(|| client.child.try_wait().unwrap().is_some());
        assert_eq!(client.child.wait().unwrap().signal(), Some(15));
    }

    #[test]
    fn ctrl_c_ends_the_client_while_nothing_reads_the_terminal() {
        let mut client = Waiting::start(NO_LIMIT, true);
        // The client is stuck as soon as it prints this.
        client.send(format!("cede: receipt {LOST}").as_bytes());
        interrupt(&client.child);
        client.answer_removal(&live_view(&json!({"state": "running"})));
        wait_until(|| client.child.try_wait().unwrap().is_some());
        assert_eq!(client.child.wait().unwrap().signal(), Some(2));
    }

    #[test]
    fn a_client_that_cannot_handle_ctrl_c_starts_nothing() {
        let state = tempfile::tempdir().unwrap();
        let listener = listen(state.path());
        // The socket leaves one free descriptor.
        let script = r#"exec 3>&- 4>&-; ulimit -n 5
            exec "$0" run --service --need-mib 1 -- true"#;
        let mut command = Command::new("sh");
        command.env("XDG_STATE_HOME", state.path());
        let out = command.args(["-c", script, BIN]).output().unwrap();
        let text = String::from_utf8(out.stderr).unwrap();
        assert_no_request(&listener);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            text.contains("Ctrl-C") && text.contains("Nothing started."),
            "{text}"
        );
    }

    #[test]
    fn a_background_client_that_ignores_sigint_keeps_waiting() {
        let state = tempfile::tempdir().unwrap();
        let listener = listen(state.path());
        let mut child = client(
            state.path(),
            "--ignore-signal=INT",
            NO_TIME_TO_ANSWER,
            &[],
            Stdio::null(),
        );
        let run = answer(&listener, &format!("cede: receipt {LOST}"));
        assert!(has_sigint(&child, "SigIgn:"));
        interrupt(&child);
        net::send(&run, &[0], net::SendFlags::NOSIGNAL).unwrap();
        wait_until(|| child.try_wait().unwrap().is_some());
        assert_eq!(child.wait().unwrap().code(), Some(0));
    }
}

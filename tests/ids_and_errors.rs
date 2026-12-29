//! Short job IDs, cancel messages and Ctrl-C. See tests/service.sh for a real service.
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
    use rustix::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl};
    use rustix::net::sockopt::{Timeout, set_socket_timeout};
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    use std::{
        io::{PipeReader, PipeWriter, Read, Write, pipe},
        os::{fd::OwnedFd, unix::process::ExitStatusExt},
        process::{Child, Stdio},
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

    fn client(state: &Path, sigint: &str, stderr: impl Into<Stdio>) -> Child {
        Command::new("env")
            .env("XDG_STATE_HOME", state)
            .args([sigint, BIN, "run", "--service", "--need-mib", "1"])
            .arg("--stop-on-disconnect")
            .args(["--", "true"])
            .stderr(stderr)
            .spawn()
            .unwrap()
    }

    fn interrupt(child: &Child) {
        let pid = rustix::process::Pid::from_child(child);
        rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    }

    fn stderr_pipe(full: bool) -> (PipeReader, PipeWriter) {
        let (reader, mut writer) = pipe().unwrap();
        if full {
            let flags = fcntl_getfl(&writer).unwrap();
            fcntl_setfl(&writer, flags | OFlags::NONBLOCK).unwrap();
            while writer.write(b"x").is_ok() {}
            fcntl_setfl(&writer, flags).unwrap();
        }
        (reader, writer)
    }

    /// Whether SIGINT is in this mask in the child's /proc status.
    fn has_sigint(child: &Child, mask: &str) -> bool {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
        let bits = status.split_once(mask).unwrap().1[..17].trim().to_owned();
        u64::from_str_radix(&bits, 16).unwrap() & 2 != 0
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
    fn ctrl_c_before_the_request_is_sent_starts_nothing() {
        // With a full pipe, the Ctrl-C message holds the client open for a while,
        // and the request must not go out in that time.
        for full in [false, true] {
            let state = tempfile::tempdir().unwrap();
            let listener = listen(state.path());
            let address = SocketAddrUnix::new(state.path().join("cede/owner.sock")).unwrap();
            // Fill the queue of connections, so the client waits to connect.
            let mut queued = Vec::new();
            loop {
                let (unix, packets) = (AddressFamily::UNIX, SocketType::SEQPACKET);
                let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
                let socket = net::socket_with(unix, packets, flags, None).unwrap();
                if net::connect(&socket, &address).is_err() {
                    break;
                }
                queued.push(socket);
            }
            let (mut reader, writer) = stderr_pipe(full);
            let mut child = client(state.path(), "--default-signal=INT", writer);
            wait_until(|| has_sigint(&child, "SigCgt:"));
            interrupt(&child);
            if full {
                wait_until(|| !has_sigint(&child, "ShdPnd:"));
                // Let the client connect and carry on.
                queued.push(net::accept_with(&listener, SocketFlags::CLOEXEC).unwrap());
            } else {
                let text = read_up_to(&mut reader, usize::MAX);
                assert!(text.contains("Nothing started."), "{text}");
            }
            wait_until(|| child.try_wait().unwrap().is_some());
            assert_eq!(child.wait().unwrap().signal(), Some(2));
            drop(queued);
            assert_no_request(&listener);
        }
    }

    /// Press Ctrl-C while the service holds a job. The client must end by itself.
    fn press_ctrl_c(full_pipe: bool, reply: Option<&str>) -> String {
        let state = tempfile::tempdir().unwrap();
        let listener = listen(state.path());
        let (mut reader, writer) = stderr_pipe(full_pipe);
        let mut child = client(state.path(), "--default-signal=INT", writer);
        let id_line = format!("cede: receipt {LOST}");
        let run = answer(&listener, &id_line);
        if full_pipe {
            wait_until(|| has_sigint(&child, "SigCgt:"));
        } else {
            // The client prints its job ID only after it handles Ctrl-C.
            read_up_to(&mut reader, id_line.len() + 1);
        }
        interrupt(&child);
        // The client reads a reply until the service closes the connection.
        if let Some(reply) = reply {
            drop(answer(&listener, reply));
        }
        wait_until(|| child.try_wait().unwrap().is_some());
        assert_eq!(child.wait().unwrap().signal(), Some(2));
        drop(run);
        read_up_to(&mut reader, usize::MAX)
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Then {
        SendTheId,
        PressAgain,
        SayNothing,
    }

    /// Press Ctrl-C while the service holds back its answer. Returns what the
    /// client printed, and whether it asked to remove the job.
    fn press_ctrl_c_before_the_id(then: Then) -> (String, bool) {
        // The client may give up after this long. If this machine was that slow,
        // the attempt proves nothing, so try again.
        const CLIENT_LIMIT: Duration = Duration::from_secs(3);
        for _ in 0..5 {
            let state = tempfile::tempdir().unwrap();
            let listener = listen(state.path());
            let (mut reader, writer) = stderr_pipe(false);
            let mut child = client(state.path(), "--default-signal=INT", writer);
            let (run, _) = take_request(&listener);
            let pressed = Instant::now();
            interrupt(&child);
            wait_until(|| !has_sigint(&child, "ShdPnd:"));
            if then == Then::SendTheId {
                let id_line = format!("cede: receipt {LOST}");
                // This fails if the client has already gone.
                let _ = net::send(&run, id_line.as_bytes(), net::SendFlags::NOSIGNAL);
            }
            let mut asked = false;
            wait_until(|| {
                if then == Then::PressAgain {
                    interrupt(&child);
                }
                let mut ready = [PollFd::new(&listener, PollFlags::IN)];
                if !asked && poll(&mut ready, Some(&Timespec::default())) == Ok(1) {
                    let (conn, request) = take_request(&listener);
                    asked = request.contains("CancelWaiting") && request.contains(LOST);
                    let removed = live_view(&json!({"state": "cancelled"}));
                    net::send(&conn, removed.as_bytes(), net::SendFlags::NOSIGNAL).unwrap();
                }
                child.try_wait().unwrap().is_some()
            });
            let slow = pressed.elapsed() >= CLIENT_LIMIT;
            assert_eq!(child.wait().unwrap().signal(), Some(2));
            if then == Then::SayNothing || !slow {
                return (read_up_to(&mut reader, usize::MAX), asked);
            }
        }
        panic!("this machine was too slow in every attempt");
    }

    #[test]
    fn ctrl_c_waits_for_a_late_job_id_and_removes_the_job() {
        let (text, asked) = press_ctrl_c_before_the_id(Then::SendTheId);
        assert!(asked, "{text}");
        let removed = format!("Removed job {LOST} from the queue. It never started.");
        assert!(text.contains(&removed), "{text}");
    }

    #[test]
    fn ctrl_c_says_how_to_check_when_no_job_id_arrives() {
        let (text, _) = press_ctrl_c_before_the_id(Then::SayNothing);
        assert!(text.contains("may still run"), "{text}");
        assert!(text.contains("cede status"), "{text}");
    }

    #[test]
    fn a_second_ctrl_c_does_not_wait_for_the_job_id() {
        let (text, _) = press_ctrl_c_before_the_id(Then::PressAgain);
        assert_eq!(text, "");
    }

    #[test]
    fn ctrl_c_claims_no_stop_after_the_service_restarted() {
        // The new service adopted the job, and never had this client's connection.
        let running = live_view(&json!({"state": "running", "adopted": true}));
        let text = press_ctrl_c(false, Some(&running));
        assert!(text.contains("may still be running"), "{text}");
        assert!(text.contains(&format!("cede inspect {LOST}")), "{text}");
        assert!(!text.contains("asked the service"), "{text}");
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
    fn ctrl_c_claims_nothing_an_older_service_did_not_confirm() {
        let text = press_ctrl_c(false, Some(r#"{"Error":"Invalid control request."}"#));
        assert!(text.contains(LOST), "{text}");
        assert!(text.contains("could not confirm"), "{text}");
    }

    #[test]
    fn ctrl_c_exits_while_nothing_reads_the_terminal_or_answers() {
        press_ctrl_c(true, None);
    }

    #[test]
    fn a_background_client_that_ignores_sigint_keeps_waiting() {
        let state = tempfile::tempdir().unwrap();
        let listener = listen(state.path());
        let mut child = client(state.path(), "--ignore-signal=INT", Stdio::null());
        let run = answer(&listener, &format!("cede: receipt {LOST}"));
        interrupt(&child);
        sleep(Duration::from_millis(100));
        net::send(&run, &[0], net::SendFlags::NOSIGNAL).unwrap();
        wait_until(|| child.try_wait().unwrap().is_some());
        assert_eq!(child.wait().unwrap().code(), Some(0));
    }
}

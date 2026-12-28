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
    assert!(!text.contains(LOST), "{text}");
    let (code, text) = cede(state.path(), &["inspect", "99999999"]);
    assert_eq!(code, Some(1));
    assert!(text.contains("cede status --recent"), "{text}");
    for bad in ["21522c2", "21522c24x", "../../21522c24"] {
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
    use rustix::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl};
    use rustix::net::sockopt::{Timeout, set_socket_timeout};
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    use std::{
        io::{Read, Write, pipe},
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

    /// Accept one request, and send one reply.
    fn answer(listener: &OwnedFd, reply: &str) -> OwnedFd {
        let conn = net::accept_with(listener, SocketFlags::CLOEXEC).unwrap();
        assert_ne!(rustix::io::read(&conn, &mut vec![0; 65536][..]), Ok(0));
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

    #[test]
    fn a_short_id_needs_the_live_list() {
        let state = seeded();
        let listener = listen(state.path());
        let server = thread::spawn(move || drop(answer(&listener, r#"{"Error":"busy"}"#)));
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
            .args(["--", "true"])
            .stderr(stderr)
            .spawn()
            .unwrap()
    }

    fn interrupt(child: &Child) {
        let pid = rustix::process::Pid::from_child(child);
        rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    }

    /// Press Ctrl-C while the service holds a job. The client must end by itself.
    fn press_ctrl_c(full_pipe: bool, reply: Option<&str>) -> String {
        let state = tempfile::tempdir().unwrap();
        let listener = listen(state.path());
        let (mut reader, mut writer) = pipe().unwrap();
        if full_pipe {
            let flags = fcntl_getfl(&writer).unwrap();
            fcntl_setfl(&writer, flags | OFlags::NONBLOCK).unwrap();
            while writer.write(b"x").is_ok() {}
            fcntl_setfl(&writer, flags).unwrap();
        }
        let mut child = client(state.path(), "--default-signal=INT", writer);
        let id_line = format!("cede: receipt {LOST}");
        let run = answer(&listener, &id_line);
        if full_pipe {
            wait_until(|| {
                let status = std::fs::read_to_string(format!("/proc/{}/status", child.id()));
                let caught = status.unwrap().split_once("SigCgt:").unwrap().1[..17].to_owned();
                u64::from_str_radix(caught.trim(), 16).unwrap() & 2 != 0
            });
        } else {
            // The client prints its job ID only after it handles Ctrl-C.
            reader.read_exact(&mut vec![0; id_line.len() + 1]).unwrap();
        }
        interrupt(&child);
        let served = reply.map(|reply| answer(&listener, reply));
        wait_until(|| child.try_wait().unwrap().is_some());
        assert_eq!(child.wait().unwrap().signal(), Some(2));
        drop((run, served));
        let mut text = String::new();
        reader.read_to_string(&mut text).unwrap();
        text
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
        assert_eq!(child.wait().unwrap().code(), Some(0));
    }
}

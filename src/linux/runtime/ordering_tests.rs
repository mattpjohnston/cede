//! Regression tests forcing thread-ordering races across owner, sampler, and connection threads.
use super::{
    JobCommand, OwnerMessage, PreparedScopePayload, RuntimeHealth, SamplerMessage, boottime_nanos,
    cleanup::signal_scope_once,
    connection::{JobDriverState, WorkerDropGuard, drive_job_commands},
    sampler::sampler_loop_with,
    tests::{
        ANY_JOB, MIB, TIMEOUT, drive_job_to_running, make_fake_empty_cgroup, make_memory_sample,
        recv_sample_gen, send_sample, send_sample_with_hold, start_mock_runtime, submit_job,
        wait_for_fd_readable,
    },
};
use crate::{
    linux::{
        caller::Caller,
        cgroup::JobCgroup,
        current_cgroup_path,
        scope::{LaunchStop, PreparedScope, ScopeOutcome},
    },
    receipt::{Boundary, Outcome as ReceiptOutcome},
};
use cede::scheduler::{
    ConnId, ExitOutcome, JobId, Outcome as SchedOutcome, ReplyId, SavePhase, ScopeInfo,
};
use rustix::{
    event::{EventfdFlags, eventfd},
    net::{self, AddressFamily, SocketFlags, SocketType},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    fs,
    net::UdpSocket,
    num::NonZeroU64,
    os::fd::OwnedFd,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool, mpsc},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[test]
#[allow(clippy::too_many_lines)]
fn connection_handles_teardown_before_watch_pidfd_without_deadlock() {
    let real_cgroup = current_cgroup_path().expect("current cgroup");
    let dir = tempfile::tempdir().expect("tempdir");
    let ready = dir.path().join("ready");
    let child = Command::new("sh")
        .args([
            "-c",
            "trap 'exit 0' TERM; touch \"$1\"; while :; do sleep 0.05; done",
            "_",
        ])
        .arg(&ready)
        .spawn()
        .expect("spawn child");
    let child_pid = child.id();
    let wait_ready = Instant::now() + TIMEOUT;
    while !ready.exists() {
        assert!(
            Instant::now() < wait_ready,
            "child did not reach ready state"
        );
        thread::sleep(Duration::from_millis(5));
    }

    let fake_root = tempfile::tempdir().expect("fake root");
    let cg_dir = fake_root.path().join(real_cgroup.trim_start_matches('/'));
    fs::create_dir_all(&cg_dir).expect("create fake cgroup dir");
    let events_file = cg_dir.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 0\n").expect("events");
    fs::write(cg_dir.join("cgroup.kill"), "").expect("kill");
    fs::write(cg_dir.join("cgroup.procs"), format!("{child_pid}\n")).expect("procs");
    let cgroup =
        Arc::new(JobCgroup::open_at(fake_root.path(), &real_cgroup).expect("open fake cgroup"));
    let pidfd = Arc::new(
        pidfd_open(
            Pid::from_raw(i32::try_from(child_pid).expect("pid")).expect("nonzero pid"),
            PidfdFlags::empty(),
        )
        .expect("pidfd_open"),
    );
    let stop_fd =
        Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd"));

    let (job_tx, job_rx) = mpsc::channel();
    let (owner_tx, owner_rx) = mpsc::channel();
    let health = Arc::new(RuntimeHealth::new().expect("health"));
    let uuid = Uuid::new_v4();
    let job_id = JobId(uuid.as_u128());

    // Force Teardown BEFORE WatchPidfd while the child is already running.
    job_tx
        .send(JobCommand::Teardown {
            sigterm: true,
            disconnect: false,
        })
        .expect("send teardown");
    job_tx
        .send(JobCommand::WatchPidfd {
            cancel_requested: Arc::new(AtomicBool::new(false)),
        })
        .expect("send watch");

    let stop_for_owner = Arc::clone(&stop_fd);
    let owner_thread = thread::spawn(move || {
        let mut saw_exit = false;
        let mut saw_torn_down = false;
        let deadline = Instant::now() + TIMEOUT;
        while !(saw_exit && saw_torn_down) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match owner_rx.recv_timeout(remaining) {
                Ok(OwnerMessage::JobExited { .. }) => {
                    saw_exit = true;
                    fs::write(&events_file, "populated 0\nfrozen 0\n").expect("mark empty");
                    let _ = rustix::io::write(&stop_for_owner, &1u64.to_ne_bytes());
                }
                Ok(OwnerMessage::ScopeTornDown(_)) => {
                    saw_torn_down = true;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let _ = job_tx.send(JobCommand::Notify(cede::scheduler::ClientNotice::Finished(
            job_id,
            SchedOutcome::Exited(0),
        )));
        let _ = job_tx.send(JobCommand::JobDone { error_detail: None });
        let _ = rustix::io::write(&stop_for_owner, &1u64.to_ne_bytes());
        (saw_exit, saw_torn_down)
    });

    let caller = Caller {
        identity: (std::process::id(), 1),
        cgroup: real_cgroup,
    };
    let state_dir = dir.path().to_path_buf();
    let driver_handle = thread::spawn(move || {
        let mut drop_guard = WorkerDropGuard {
            owner_tx: &owner_tx,
            id: job_id,
            armed: true,
        };
        let driver = JobDriverState {
            spec: None,
            prepared: None,
            job_cgroup: Some(cgroup),
            child_pidfd: Some(pidfd),
            stop_fd: Some(stop_fd),
            running_child: Some(child),
        };
        drive_job_commands(
            &state_dir,
            None,
            &owner_tx,
            &health,
            None,
            ConnId(1),
            job_id,
            uuid,
            NonZeroU64::new(MIB).expect("nonzero"),
            &caller,
            None,
            &job_rx,
            &mut drop_guard,
            driver,
            |_| {},
        )
    });

    let (saw_exit, saw_torn_down) = owner_thread.join().expect("owner thread");
    assert!(
        saw_exit && saw_torn_down,
        "connection deadlocked when Teardown arrived before WatchPidfd (saw_exit={saw_exit}, saw_torn_down={saw_torn_down})"
    );
    let code = driver_handle
        .join()
        .expect("driver thread")
        .expect("driver result");
    assert_eq!(code, Some(0));
}

#[test]
fn stale_sample_does_not_release_later_jobs_slot_lock() {
    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().expect("tempdir");
    let uuid1 = Uuid::new_v4();
    let id1 = JobId(uuid1.as_u128());
    let (job1_rx, _stop1) = drive_job_to_running(
        &mock,
        fake_root.path(),
        1,
        uuid1,
        80,
        "/user.slice/cede-slot-race-1.scope",
    );

    let (_id2, job2_rx) = submit_job(
        &mock.runtime.owner_tx,
        2,
        Uuid::new_v4(),
        80,
        5_000,
        "/user.slice/test-slice.slice",
    );
    let gen_a = recv_sample_gen(&mock.sampler_rx);

    mock.runtime
        .owner_tx
        .send(OwnerMessage::JobExited {
            id: id1,
            outcome: ExitOutcome::Exited(0),
            termination: None,
            owner_cancelled_at_reap: false,
            disconnect_stopped_at_reap: false,
            guard_unknown: false,
        })
        .expect("exited");
    assert!(matches!(
        job1_rx.recv_timeout(TIMEOUT).expect("teardown"),
        JobCommand::Teardown { .. }
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ScopeTornDown(id1))
        .expect("torn down");
    assert!(matches!(
        job1_rx.recv_timeout(TIMEOUT).expect("final save"),
        JobCommand::SaveReceipt {
            phase: SavePhase::Final,
            ..
        }
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id: id1,
            phase: SavePhase::Final,
            result: Ok(()),
        })
        .expect("saved");

    let mut released_hold = None;
    let gen_b = loop {
        match mock.sampler_rx.recv_timeout(TIMEOUT).expect("sampler msg") {
            SamplerMessage::ReleaseSlot { hold_id } => released_hold = Some(hold_id),
            SamplerMessage::Read { sample_gen, .. } => break sample_gen,
            SamplerMessage::PanicForTest | SamplerMessage::AdoptSlot(_) => {}
        }
    };
    let old_hold = released_hold.expect("owner must release hold 1 when Job 1 finishes");

    // Stale Sample A returns with the already-released hold ID while Sample B runs.
    send_sample_with_hold(
        &mock.runtime.owner_tx,
        gen_a,
        make_memory_sample("/user.slice/test-slice.slice", 128, None, 8),
        Some(old_hold),
        boottime_nanos(),
    );
    // Fresh Sample B admits Job 2 under a newer hold ID.
    send_sample_with_hold(
        &mock.runtime.owner_tx,
        gen_b,
        make_memory_sample("/user.slice/test-slice.slice", 128, None, 8),
        Some(old_hold + 1),
        boottime_nanos(),
    );
    assert!(matches!(
        job2_rx.recv_timeout(TIMEOUT).expect("prepare job 2"),
        JobCommand::PrepareScope { .. }
    ));

    let mut spurious_releases = 0usize;
    while let Ok(msg) = mock.sampler_rx.try_recv() {
        if matches!(msg, SamplerMessage::ReleaseSlot { .. }) {
            spurious_releases += 1;
        }
    }
    assert_eq!(
        spurious_releases, 0,
        "stale Sample A triggered a spurious ReleaseSlot that would drop Job 2's lock"
    );
}

#[test]
fn sampler_ignores_stale_release_slot_hold_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let health = Arc::new(RuntimeHealth::new().expect("health"));
    let (owner_tx, owner_rx) = mpsc::channel();
    let (sampler_tx, sampler_rx) = mpsc::channel();
    let sampler_dir = dir.path().to_path_buf();
    let sampler_health = Arc::clone(&health);
    let handle = thread::spawn(move || {
        sampler_loop_with(&sampler_dir, &sampler_rx, &owner_tx, sampler_health, || {
            Ok(make_memory_sample(
                "/user.slice/test-slice.slice",
                128,
                None,
                8,
            ))
        });
    });

    // Hold 1 acquired on first read.
    sampler_tx
        .send(SamplerMessage::Read {
            sample_gen: 1,
            targets: Vec::new(),
            disk_targets: Vec::new(),
        })
        .expect("read 1");
    let OwnerMessage::SampleReady {
        slot_hold: Some(hold1),
        ..
    } = owner_rx.recv_timeout(TIMEOUT).expect("sample 1")
    else {
        panic!("expected SampleReady with hold 1");
    };

    // Release hold 1, then acquire hold 2.
    sampler_tx
        .send(SamplerMessage::ReleaseSlot { hold_id: hold1 })
        .expect("release 1");
    sampler_tx
        .send(SamplerMessage::Read {
            sample_gen: 2,
            targets: Vec::new(),
            disk_targets: Vec::new(),
        })
        .expect("read 2");
    let OwnerMessage::SampleReady {
        slot_hold: Some(hold2),
        ..
    } = owner_rx.recv_timeout(TIMEOUT).expect("sample 2")
    else {
        panic!("expected SampleReady with hold 2");
    };
    assert!(hold2 > hold1);

    // A stale ReleaseSlot naming hold 1 must NOT drop hold 2's foreground.lock.
    sampler_tx
        .send(SamplerMessage::ReleaseSlot { hold_id: hold1 })
        .expect("stale release 1");
    sampler_tx
        .send(SamplerMessage::Read {
            sample_gen: 3,
            targets: Vec::new(),
            disk_targets: Vec::new(),
        })
        .expect("read 3");
    let OwnerMessage::SampleReady {
        slot_hold: Some(hold3),
        ..
    } = owner_rx.recv_timeout(TIMEOUT).expect("sample 3")
    else {
        panic!("expected SampleReady still holding hold 2");
    };
    assert_eq!(hold3, hold2, "stale ReleaseSlot dropped hold 2");

    // Confirm an exclusive lock on foreground.lock is blocked while hold 2 is held.
    let probe = fs::File::options()
        .create(true)
        .append(true)
        .open(dir.path().join("foreground.lock"))
        .expect("open foreground.lock");
    assert!(
        probe.try_lock().is_err(),
        "exclusive lock succeeded even though hold 2 should still be held"
    );

    drop(sampler_tx);
    handle.join().expect("sampler joined");
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn signal_scope_once_signals_remaining_processes_when_target_already_exited() {
    let real_cgroup = current_cgroup_path().expect("current cgroup");
    let dir = tempfile::tempdir().expect("tempdir");
    let ready = dir.path().join("ready");
    let got_term = dir.path().join("got-term");
    let survivor = Command::new("sh")
        .args([
            "-c",
            "trap 'touch \"$1\"; exit 0' TERM; touch \"$2\"; while :; do sleep 0.05; done",
            "_",
        ])
        .arg(&got_term)
        .arg(&ready)
        .spawn()
        .expect("spawn survivor");
    let survivor = KillOnDrop(survivor);
    let survivor_pid = survivor.0.id();
    let wait_ready = Instant::now() + TIMEOUT;
    while !ready.exists() {
        assert!(
            Instant::now() < wait_ready,
            "survivor did not reach ready state"
        );
        thread::sleep(Duration::from_millis(5));
    }

    let fake_root = tempfile::tempdir().expect("tempdir");
    let cg_dir = fake_root.path().join(real_cgroup.trim_start_matches('/'));
    fs::create_dir_all(&cg_dir).expect("create fake cgroup dir");
    fs::write(cg_dir.join("cgroup.events"), "populated 1\nfrozen 0\n").expect("events");
    fs::write(cg_dir.join("cgroup.kill"), "").expect("kill");
    fs::write(cg_dir.join("cgroup.procs"), format!("{survivor_pid}\n")).expect("procs");
    let cgroup = JobCgroup::open_at(fake_root.path(), &real_cgroup).expect("open fake cgroup");
    let pidfd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("fd");
    // The main process already exited (PID does not exist), while survivor remains.
    let live = ScopeInfo {
        scope: real_cgroup,
        pid: u32::MAX,
        start_ticks: 1,
    };
    signal_scope_once(Some(&live), &cgroup, Some(&pidfd));

    let deadline = Instant::now() + TIMEOUT;
    while !got_term.exists() {
        assert!(
            Instant::now() < deadline,
            "remaining process in cgroup did not receive SIGTERM after main target exited"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn parent_cancel_during_persisting_produces_valid_launch_failed_receipt() {
    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().expect("tempdir");
    let parent_uuid = Uuid::new_v4();
    let parent_id = JobId(parent_uuid.as_u128());
    let parent_scope = "/user.slice/cede-parent-cancel-persisting.scope";
    let (_parent_rx, _parent_stop) =
        drive_job_to_running(&mock, fake_root.path(), 1, parent_uuid, 40, parent_scope);

    let child_uuid = Uuid::new_v4();
    let child_id = JobId(child_uuid.as_u128());
    let (_child_id, child_rx) =
        submit_job(&mock.runtime.owner_tx, 2, child_uuid, 40, 0, parent_scope);
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    let mem_sample = make_memory_sample("/user.slice/test-slice.slice", 128, None, 8);
    send_sample(
        &mock.runtime.owner_tx,
        gen0,
        mem_sample,
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        child_rx.recv_timeout(TIMEOUT).expect("child prepare"),
        JobCommand::PrepareScope { .. }
    ));

    let child_scope = "/user.slice/test-slice.slice/cede-child-persisting.scope";
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ScopePrepared(Box::new(
            PreparedScopePayload {
                id: child_id,
                live: ScopeInfo {
                    scope: child_scope.to_owned(),
                    pid: 4243,
                    start_ticks: 100,
                },
                boundary: Boundary::inherited_with_requested_limit(
                    child_scope.to_owned(),
                    false,
                    None,
                ),
                cgroup: make_fake_empty_cgroup(fake_root.path(), child_scope),
                pidfd: Arc::new(
                    eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("fd"),
                ),
                stop_fd: Some(Arc::new(
                    eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("fd"),
                )),
            },
        )))
        .expect("child scope prepared");
    assert!(matches!(
        child_rx.recv_timeout(TIMEOUT).expect("child uncollected"),
        JobCommand::SaveReceipt {
            phase: SavePhase::Uncollected,
            ..
        }
    ));

    let (cancel_tx, _cancel_rx) = mpsc::channel();
    mock.runtime
        .owner_tx
        .send(OwnerMessage::CancelRequested {
            reply: ReplyId(50),
            id: parent_id,
            when: ANY_JOB,
            boot_ns: boottime_nanos(),
            host: "test-host".to_owned(),
            actor: 1000,
            now_ms: 5_000,
            control_tx: cancel_tx,
        })
        .expect("cancel parent");

    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id: child_id,
            phase: SavePhase::Uncollected,
            result: Ok(()),
        })
        .expect("child uncollected saved");
    assert!(matches!(
        child_rx.recv_timeout(TIMEOUT).expect("child abort"),
        JobCommand::AbortScope
    ));
    assert!(matches!(
        child_rx.recv_timeout(TIMEOUT).expect("child teardown"),
        JobCommand::Teardown { .. }
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ScopeTornDown(child_id))
        .expect("child torn down");
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = child_rx.recv_timeout(TIMEOUT).expect("child final save")
    else {
        panic!("expected final SaveReceipt for child");
    };
    assert_eq!(receipt.outcome, ReceiptOutcome::LaunchFailed);
    receipt
        .validate(receipt.id)
        .expect("final receipt for child stopped before GO must validate");
}

/// Writes the marker when it is told to start the command.
const GOOD_HELPER: &str = "import pathlib, socket, sys\ns = socket.socket(fileno=0)\ndata = s.recv(64)\nif data and data[0] == 1:\n    pathlib.Path(sys.argv[1]).write_text('ran\\n')\n";

/// A scope whose helper is this Python program. Its socket is file descriptor 0.
fn python_scope(program: &str, marker: &Path) -> PreparedScope {
    let (sock, helper_sock) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::empty(),
        None,
    )
    .expect("socketpair");
    let mut helper = Command::new("python3");
    helper
        .args(["-c", program])
        .arg(marker)
        .stdin(Stdio::from(helper_sock));
    fake_scope(sock, helper)
}

/// Contact with this helper is lost after Cede told it to start: the other end of the
/// socket only listens to itself, so sending works and the next read fails.
/// Keep the returned socket, or another program could take its address and listen.
fn scope_that_loses_contact(helper: Command) -> (UdpSocket, PreparedScope) {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let other = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let address = other.local_addr().expect("address");
    other.connect(address).expect("connect");
    sock.connect(address).expect("connect");
    (other, fake_scope(sock.into(), helper))
}

fn fake_scope(sock: OwnedFd, mut helper: Command) -> PreparedScope {
    let cgroup = current_cgroup_path().expect("current cgroup");
    let helper = helper.spawn().expect("spawn fake scope helper");
    let memory = make_memory_sample(&cgroup, 128, None, 8).memory;
    let boundary = Boundary::inherited_with_requested_limit(cgroup, false, None);
    PreparedScope::fake_for_test(sock, helper, boundary, memory)
}

#[test]
fn helper_that_ends_without_reading_go_is_a_failed_launch() {
    let program = "import select; select.select([0], [], [])";
    let outcome = python_scope(program, Path::new("unused")).launch(None);
    assert!(matches!(
        outcome.expect("nothing started, and Cede knows it"),
        ScopeOutcome::LaunchFailed { .. }
    ));
}

#[test]
fn service_does_not_wait_for_a_command_after_lost_contact() {
    let mut command = Command::new("sleep");
    command.arg("60");
    let (_other, prepared) = scope_that_loses_contact(command);
    let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd");
    let mut stop = LaunchStop {
        wake: &wake,
        client: None,
        client_lost: &mut || {},
        requested: &mut || false,
        give_up: None,
    };
    let started = Instant::now();
    assert!(prepared.launch(Some(&mut stop)).is_err());
    assert!(started.elapsed() < Duration::from_secs(30));
}

/// Give the job thread `commands`, then close its channel as a dead scheduler does.
fn drive_until_scheduler_is_gone(
    prepared: PreparedScope,
    commands: Vec<JobCommand>,
    fatal: Option<&str>,
) -> anyhow::Result<Option<u8>> {
    let uuid = Uuid::new_v4();
    let job_id = JobId(uuid.as_u128());
    let requested = NonZeroU64::new(MIB).expect("nonzero");
    let current_cg = current_cgroup_path().expect("current cgroup");
    let caller = Caller {
        identity: (std::process::id(), 1),
        cgroup: current_cg,
    };

    let (job_tx, job_rx) = mpsc::channel();
    let (owner_tx, _owner_rx) = mpsc::channel();
    let health = RuntimeHealth::new().expect("health");

    for command in commands {
        job_tx.send(command).expect("buffer command");
    }
    if let Some(message) = fatal {
        health.record_fatal(message.to_owned());
    }
    drop(job_tx);

    let mut drop_guard = WorkerDropGuard {
        owner_tx: &owner_tx,
        id: job_id,
        armed: true,
    };
    let driver = JobDriverState {
        spec: None,
        prepared: Some(prepared),
        job_cgroup: None,
        child_pidfd: None,
        stop_fd: None,
        running_child: None,
    };
    drive_job_commands(
        Path::new("unused"),
        None,
        &owner_tx,
        &health,
        None,
        ConnId(1),
        job_id,
        uuid,
        requested,
        &caller,
        None,
        &job_rx,
        &mut drop_guard,
        driver,
        |_| {},
    )
}

#[test]
fn job_that_started_never_reports_that_nothing_started() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    // The watch ends at once, because the fake job has no group to watch.
    let watch = JobCommand::WatchPidfd {
        cancel_requested: Arc::default(),
    };
    let prepared = python_scope(GOOD_HELPER, &marker);
    let result = drive_until_scheduler_is_gone(prepared, vec![JobCommand::ReleaseGo, watch], None);
    assert!(marker.exists());
    assert_eq!(result.expect("the result is unknown, not refused"), None);
}

#[test]
fn lost_contact_after_go_never_reports_that_nothing_started() {
    let (_other, prepared) = scope_that_loses_contact(Command::new("true"));
    let result = drive_until_scheduler_is_gone(prepared, vec![JobCommand::ReleaseGo], None);
    let error = format!("{:#}", result.expect_err("nobody knows the result"));
    assert!(
        error.contains("Check the command before you retry") && !error.contains("Nothing started"),
        "{error}"
    );
}

#[test]
fn buffered_release_go_after_owner_death_aborts_without_launching() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("unexpected-go-ran");
    // The owner dies before the connection reads the buffered command.
    let err = drive_until_scheduler_is_gone(
        python_scope(GOOD_HELPER, &marker),
        vec![JobCommand::ReleaseGo],
        Some("The service scheduler thread died. Stopping the service."),
    )
    .expect_err("buffered ReleaseGo from dead owner must fail");
    assert!(
        err.to_string().contains("scheduler thread died"),
        "expected fatal owner error, got: {err:#}"
    );
    thread::sleep(Duration::from_millis(100));
    assert!(
        !marker.exists(),
        "command ran from buffered ReleaseGo after owner death"
    );
}

#[test]
fn cleanup_thread_spawn_failure_records_fatal_and_stops_service() {
    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().expect("tempdir");

    let uuid = Uuid::new_v4();
    let id = JobId(uuid.as_u128());
    let scope_path = "/user.slice/cede-spawn-fail.scope";
    let (_job_rx, _stop_fd) =
        drive_job_to_running(&mock, fake_root.path(), 1, uuid, 80, scope_path);

    mock.cleanup_test
        .fail_spawn
        .store(true, std::sync::atomic::Ordering::SeqCst);
    mock.runtime
        .owner_tx
        .send(OwnerMessage::WorkerDied(id))
        .expect("send worker died");

    assert!(
        wait_for_fd_readable(mock.runtime.shutdown_fd(), TIMEOUT),
        "shutdown_fd must wake when cleanup thread cannot spawn"
    );
    let fatal = mock
        .runtime
        .fatal_error()
        .expect("fatal error must be recorded");
    assert!(
        fatal.contains("Cannot start detached cleanup") && fatal.contains(scope_path),
        "unexpected fatal message: {fatal}"
    );
    assert!(mock.runtime.snapshot("test-host", 1000, 5_000).is_err());
}

#[test]
fn launch_failed_receipt_uses_admission_reading_not_later_tight_sample() {
    let mock = start_mock_runtime();
    let (id1, job1_rx) = submit_job(
        &mock.runtime.owner_tx,
        1,
        Uuid::new_v4(),
        32,
        0,
        "/user.slice/test-slice.slice",
    );
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    send_sample(
        &mock.runtime.owner_tx,
        gen0,
        make_memory_sample("/user.slice/test-slice.slice", 128, None, 74),
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        job1_rx.recv_timeout(TIMEOUT).expect("job 1 prepare"),
        JobCommand::PrepareScope { .. }
    ));

    let (_id2, _job2_rx) = submit_job(
        &mock.runtime.owner_tx,
        2,
        Uuid::new_v4(),
        32,
        0,
        "/user.slice/test-slice.slice",
    );
    let gen1 = recv_sample_gen(&mock.sampler_rx);
    let tight_sample = make_memory_sample("/user.slice/test-slice.slice", 128, None, 108);
    send_sample(
        &mock.runtime.owner_tx,
        gen1,
        tight_sample,
        true,
        boottime_nanos(),
    );

    mock.runtime
        .owner_tx
        .send(OwnerMessage::LaunchFailed {
            id: id1,
            scope: None,
            message: "Scope preparation failed.".to_owned(),
        })
        .expect("send launch failed");

    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = job1_rx.recv_timeout(TIMEOUT).expect("job 1 final receipt")
    else {
        panic!("expected final SaveReceipt for Job 1");
    };
    assert_eq!(receipt.outcome, ReceiptOutcome::LaunchFailed);
    assert!(
        receipt.memory.headroom_bytes >= 32 * MIB,
        "expected admission headroom >= 32 MiB, got {}",
        receipt.memory.headroom_bytes
    );
    receipt
        .validate(receipt.id)
        .expect("LaunchFailed receipt must validate using admission reading");
}

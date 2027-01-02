//! Unit tests for the owner-thread runtime, worker death guards, views, and fatal exits.
use super::{
    CancelExitLifecycle, CancelIf, ControlAction, JobCommand, OwnerMessage, PreparedScopePayload,
    Runtime, RuntimeHealth, SamplerMessage, boottime_nanos,
    cleanup::CleanupTestConfig,
    connection::{PreparingScopeGuard, WorkerDropGuard, watch_running_job},
    owner::owner_loop,
    sampler::to_scheduler_sample,
};
use crate::{
    linux::{MemorySample, cgroup::JobCgroup, current_cgroup_path, host::DiskProber},
    receipt::{
        Boundary, GroupLimit, HoldRecord, Memory, Outcome as ReceiptOutcome, Reason, Reserved,
        WaitReason, WaitResolution,
    },
};
use cede::DiskSpace;
use cede::scheduler::{
    ClientNotice, ConnId, JobId, QueryKind, ReplyId, SavePhase, SchedulerConfig, ScopeInfo,
};
use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    num::NonZeroU64,
    os::fd::OwnedFd,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64},
        mpsc,
    },
    thread::{self, ThreadId},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(super) const ANY_JOB: CancelIf = CancelIf::Identity {
    pid: None,
    start_ticks: None,
};
pub(super) const MIB: u64 = 1024 * 1024;
pub(super) const TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct MockRuntime {
    pub(super) runtime: Runtime,
    pub(super) sampler_rx: mpsc::Receiver<SamplerMessage>,
    pub(super) owner_thread_id: ThreadId,
    pub(super) cleanup_test: CleanupTestConfig,
}

pub(super) fn start_mock_runtime() -> MockRuntime {
    let health = Arc::new(RuntimeHealth::new().expect("health"));
    let cleanup_test = CleanupTestConfig::default();
    let (owner_tx, owner_rx) = mpsc::channel();
    let (sampler_tx, sampler_rx) = mpsc::channel();
    let (tid_tx, tid_rx) = mpsc::channel();
    let owner_self_tx = owner_tx.clone();
    let owner_sampler_tx = sampler_tx.clone();
    let owner_health = Arc::clone(&health);
    let owner_cleanup_test = cleanup_test.clone();
    thread::Builder::new()
        .name("cede-owner-test".to_owned())
        .spawn(move || {
            let _ = tid_tx.send(thread::current().id());
            owner_loop(
                "test-host".to_owned(),
                1000,
                &owner_rx,
                owner_self_tx,
                owner_sampler_tx,
                owner_health,
                SchedulerConfig::default(),
                None,
                owner_cleanup_test,
            );
        })
        .expect("spawn owner");
    let owner_thread_id = tid_rx.recv_timeout(TIMEOUT).expect("owner thread id");
    let runtime = Runtime {
        work_group: None,
        state_dir: PathBuf::from("/tmp"),
        owner_tx,
        sampler_tx,
        disk_prober: Arc::new(DiskProber::new(None)),
        health,
        vm_cache: Arc::new(Mutex::new(crate::linux::host_memory::VmSizeCache::new())),
        guard: None,
        guard_health: Arc::new(Mutex::new(None)),
        guard_done: Mutex::new(None),
        next_connection_id: AtomicU64::new(0),
        next_reply_id: AtomicU64::new(0),
        key_lock: Mutex::new(()),
    };
    MockRuntime {
        runtime,
        sampler_rx,
        owner_thread_id,
        cleanup_test,
    }
}

#[test]
fn overlapping_status_calls_share_a_healthy_disk_reading() {
    status_during_disk_check(false);
}

#[test]
fn overlapping_status_calls_keep_a_disk_hold_when_the_check_times_out() {
    status_during_disk_check(true);
}

fn status_during_disk_check(low: bool) {
    let dir = tempfile::tempdir().unwrap();
    let mut mock = start_mock_runtime();
    mock.runtime.state_dir = dir.path().to_owned();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let first = AtomicBool::new(true);
    let disk = DiskSpace {
        available_bytes: if low { 1 } else { 50 * 1024 * MIB },
        total_bytes: 100 * 1024 * MIB,
    };
    mock.runtime.disk_prober = Arc::new(DiskProber::with_reader(
        Some(dir.path().metadata().unwrap().dev()),
        Arc::new(move |_| {
            if !first.swap(false, std::sync::atomic::Ordering::Relaxed) || !low {
                let _ = started_tx.send(());
                let _ = release_rx.lock().unwrap().recv_timeout(TIMEOUT);
            }
            Ok(disk)
        }),
        Duration::from_millis(750),
    ));
    let snapshot = || mock.runtime.snapshot("test-host", 1000, 1_000).unwrap();
    let disk_hold = |status: super::RuntimeStatus| {
        status.holds.into_iter().find(|hold| {
            matches!(
                hold,
                HoldRecord::DiskSpace {
                    target: crate::receipt::DiskTarget::StateDir,
                    ..
                }
            )
        })
    };
    let initial_hold = if low { disk_hold(snapshot()) } else { None };
    let statuses = thread::scope(|scope| {
        let a = scope.spawn(snapshot);
        started_rx.recv_timeout(TIMEOUT).unwrap();
        let (enter_tx, enter_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        scope.spawn(move || {
            enter_tx.send(()).unwrap();
            done_tx.send(snapshot()).unwrap();
        });
        enter_rx.recv_timeout(TIMEOUT).unwrap();
        let b = if low {
            done_rx.recv_timeout(TIMEOUT).unwrap()
        } else {
            let early = done_rx.recv_timeout(Duration::from_millis(100)).ok();
            let duplicate = started_rx.try_recv().is_ok();
            drop(release_tx);
            assert!(!duplicate, "duplicate filesystem worker");
            early.unwrap_or_else(|| done_rx.recv_timeout(TIMEOUT).unwrap())
        };
        [a.join().unwrap(), b]
    });
    mock.runtime.request_stop();
    assert_eq!(initial_hold.is_some(), low);
    for status in statuses {
        let checks = status.host_checks.as_ref().unwrap();
        assert_eq!(
            checks.state_disk_available_bytes,
            Some(disk.available_bytes)
        );
        assert_eq!(
            checks.state_disk_error.as_deref(),
            low.then_some("Filesystem check timed out.")
        );
        assert_eq!(disk_hold(status), initial_hold);
    }
    if low {
        assert!(
            started_rx.try_recv().is_err(),
            "duplicate filesystem worker"
        );
    }
}

pub(super) fn make_fake_empty_cgroup(root: &Path, cgroup_path: &str) -> Arc<JobCgroup> {
    let dir = root.join(cgroup_path.trim_start_matches('/'));
    fs::create_dir_all(&dir).expect("create fake cgroup dir");
    fs::write(dir.join("cgroup.events"), "populated 0\nfrozen 0\n").expect("write cgroup.events");
    fs::write(dir.join("cgroup.kill"), "").expect("write cgroup.kill");
    fs::write(dir.join("cgroup.procs"), "").expect("write cgroup.procs");
    Arc::new(JobCgroup::open_at(root, cgroup_path).expect("open fake cgroup"))
}

pub(super) fn make_memory_sample(
    cgroup: &str,
    max_mib: u64,
    high_mib: Option<u64>,
    used_mib: u64,
) -> MemorySample {
    let effective_limit = high_mib.map_or(max_mib, |high| high.min(max_mib)) * MIB;
    let used_bytes = used_mib * MIB;
    let limit = GroupLimit {
        path: cgroup.to_owned(),
        max_bytes: Some(max_mib * MIB),
        high_bytes: high_mib.map(|mib| mib * MIB),
        current_bytes: used_bytes,
        reclaimable_bytes: Some(0),
    };
    let mut memory = Memory {
        total_memory_bytes: Some(512 * MIB),
        available_bytes: 512 * MIB,
        reserve_bytes: 64 * MIB,
        inherited_limit: effective_limit,
        cgroup_free_bytes: effective_limit.saturating_sub(used_bytes),
        reserved_bytes: 0,
        reserved_used_bytes: 0,
        vms: None,
        headroom_bytes: 0,
        binding_limit: None,
        static_limit: None,
        limits: vec![limit],
    };
    memory.apply_reservation(Reserved::default(), None);
    MemorySample {
        total_memory_bytes: 512 * MIB,
        memory,
        cgroup: cgroup.to_owned(),
    }
}

pub(super) fn recv_sample_gen(sampler_rx: &mpsc::Receiver<SamplerMessage>) -> u64 {
    loop {
        match sampler_rx.recv_timeout(TIMEOUT).expect("sample request") {
            SamplerMessage::Read { sample_gen, .. } => return sample_gen,
            SamplerMessage::ReleaseSlot { .. }
            | SamplerMessage::AdoptSlot(_)
            | SamplerMessage::PanicForTest => {}
        }
    }
}

pub(super) fn send_sample_with_hold(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    sample_gen: u64,
    memory_sample: MemorySample,
    slot_hold: Option<u64>,
    boot_ns: u64,
) {
    let sample = to_scheduler_sample(&memory_sample, slot_hold.is_some(), BTreeMap::new());
    owner_tx
        .send(OwnerMessage::SampleReady {
            sample_gen,
            sample,
            slot_hold,
            memory_sample: Box::new(memory_sample),
            host_obs: None,
            sampled_at_unix_ms: 1_000,
            boot_ns,
        })
        .expect("send sample");
}

pub(super) fn send_sample_at(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    sample_gen: u64,
    memory_sample: MemorySample,
    slot_free: bool,
    sampled_at_unix_ms: u64,
    boot_ns: u64,
) {
    static NEXT_HOLD: AtomicU64 = AtomicU64::new(1);
    let slot_hold = slot_free.then(|| NEXT_HOLD.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let sample = to_scheduler_sample(&memory_sample, slot_hold.is_some(), BTreeMap::new());
    owner_tx
        .send(OwnerMessage::SampleReady {
            sample_gen,
            sample,
            slot_hold,
            memory_sample: Box::new(memory_sample),
            host_obs: None,
            sampled_at_unix_ms,
            boot_ns,
        })
        .expect("send sample");
}

pub(super) fn send_sample(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    sample_gen: u64,
    memory_sample: MemorySample,
    slot_free: bool,
    boot_ns: u64,
) {
    send_sample_at(
        owner_tx,
        sample_gen,
        memory_sample,
        slot_free,
        1_000,
        boot_ns,
    );
}

fn raw_status(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    reply_id: u64,
) -> (u64, Vec<(crate::view::WorkloadView, bool)>) {
    let (control_tx, control_rx) = mpsc::channel();
    owner_tx
        .send(OwnerMessage::ControlQuery {
            reply: ReplyId(reply_id),
            query: QueryKind::Status {
                include_queued: true,
            },
            host: "test-host".to_owned(),
            actor: 1000,
            now_ms: 5_000,
            control_tx,
        })
        .expect("send status query");
    let ControlAction::Status {
        total_reserved,
        workloads,
        ..
    } = control_rx.recv_timeout(TIMEOUT).expect("status reply")
    else {
        panic!("expected ControlAction::Status");
    };
    (total_reserved.bytes, workloads)
}

fn raw_status_holds(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    reply_id: u64,
) -> Vec<crate::receipt::HoldRecord> {
    let (control_tx, control_rx) = mpsc::channel();
    owner_tx
        .send(OwnerMessage::ControlQuery {
            reply: ReplyId(reply_id),
            query: QueryKind::Status {
                include_queued: true,
            },
            host: "test-host".to_owned(),
            actor: 1000,
            now_ms: 5_000,
            control_tx,
        })
        .expect("send status query");
    let ControlAction::Status { holds, .. } =
        control_rx.recv_timeout(TIMEOUT).expect("status reply")
    else {
        panic!("expected ControlAction::Status");
    };
    holds
}

fn raw_inspect(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    reply_id: u64,
    id: JobId,
) -> Option<(crate::linux::workload::InspectReply, bool)> {
    let (control_tx, control_rx) = mpsc::channel();
    owner_tx
        .send(OwnerMessage::ControlQuery {
            reply: ReplyId(reply_id),
            query: QueryKind::Inspect(id),
            host: "test-host".to_owned(),
            actor: 1000,
            now_ms: 5_000,
            control_tx,
        })
        .expect("send inspect query");
    let ControlAction::Inspect(reply) = control_rx.recv_timeout(TIMEOUT).expect("inspect reply")
    else {
        panic!("expected ControlAction::Inspect");
    };
    reply.map(|(inspect, needs_refresh)| (*inspect, needs_refresh))
}

pub(super) fn wait_for_fd_readable(fd: &OwnedFd, timeout: Duration) -> bool {
    let wait = Timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(2),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    matches!(poll(&mut fds, Some(&wait)), Ok(n) if n > 0 && fds[0].revents().intersects(PollFlags::IN))
}

pub(super) fn submit_job_with_disconnect(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    conn_id: u64,
    uuid: Uuid,
    requested_mib: u64,
    wait_ms: u64,
    caller_cgroup: &str,
    stop_on_disconnect: bool,
) -> (JobId, mpsc::Receiver<JobCommand>) {
    let id = JobId(uuid.as_u128());
    let (job_tx, job_rx) = mpsc::channel();
    owner_tx
        .send(OwnerMessage::Submit {
            connection_id: ConnId(conn_id),
            id,
            uuid,
            requested_bytes: NonZeroU64::new(requested_mib * MIB).expect("nonzero"),
            limit_bytes: None,
            wait_ms,
            stop_on_disconnect,
            caller_cgroup: caller_cgroup.to_owned(),
            ancestors: Vec::new(),
            work_dir: None,
            stop_fd: None,
            key: None,
            label: None,
            vm: false,
            job_tx,
        })
        .expect("submit");
    (id, job_rx)
}

pub(super) fn submit_job(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    conn_id: u64,
    uuid: Uuid,
    requested_mib: u64,
    wait_ms: u64,
    caller_cgroup: &str,
) -> (JobId, mpsc::Receiver<JobCommand>) {
    submit_job_with_disconnect(
        owner_tx,
        conn_id,
        uuid,
        requested_mib,
        wait_ms,
        caller_cgroup,
        false,
    )
}

pub(super) fn drive_job_to_running_with_disconnect(
    mock: &MockRuntime,
    fake_root: &Path,
    conn_id: u64,
    uuid: Uuid,
    requested_mib: u64,
    scope_path: &str,
    stop_on_disconnect: bool,
) -> (
    mpsc::Receiver<JobCommand>,
    Arc<OwnedFd>,
    Arc<CancelExitLifecycle>,
) {
    let sample_cgroup = "/user.slice/test-slice.slice";
    let (id, job_rx) = submit_job_with_disconnect(
        &mock.runtime.owner_tx,
        conn_id,
        uuid,
        requested_mib,
        0,
        sample_cgroup,
        stop_on_disconnect,
    );
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    send_sample(
        &mock.runtime.owner_tx,
        gen0,
        make_memory_sample(sample_cgroup, 128, None, 8),
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).expect("prepare"),
        JobCommand::PrepareScope { .. }
    ));
    let cgroup = make_fake_empty_cgroup(fake_root, scope_path);
    let pidfd = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("fd"));
    let stop_fd = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("fd"));
    let boundary = Boundary::inherited_with_requested_limit(scope_path.to_owned(), false, None);
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ScopePrepared(Box::new(
            PreparedScopePayload {
                id,
                live: ScopeInfo {
                    scope: scope_path.to_owned(),
                    pid: 4242,
                    start_ticks: 99,
                },
                boundary,
                cgroup,
                pidfd,
                stop_fd: Some(Arc::clone(&stop_fd)),
            },
        )))
        .expect("scope prepared");
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).expect("save uncollected"),
        JobCommand::SaveReceipt {
            phase: SavePhase::Uncollected,
            ..
        }
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Uncollected,
            result: Ok(()),
        })
        .expect("receipt saved");
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).expect("admitted"),
        JobCommand::Notify(ClientNotice::Admitted(_))
    ));
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).expect("release go"),
        JobCommand::ReleaseGo
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::LaunchStarted(id))
        .expect("launch started");
    let JobCommand::WatchPidfd { lifecycle } = job_rx.recv_timeout(TIMEOUT).expect("watch pidfd")
    else {
        panic!("expected WatchPidfd");
    };
    (job_rx, stop_fd, lifecycle)
}

pub(super) fn drive_job_to_running(
    mock: &MockRuntime,
    fake_root: &Path,
    conn_id: u64,
    uuid: Uuid,
    requested_mib: u64,
    scope_path: &str,
) -> (mpsc::Receiver<JobCommand>, Arc<OwnedFd>) {
    let (job_rx, stop_fd, _) = drive_job_to_running_with_disconnect(
        mock,
        fake_root,
        conn_id,
        uuid,
        requested_mib,
        scope_path,
        false,
    );
    (job_rx, stop_fd)
}

#[test]
fn worker_died_on_panic_and_early_return_runs_detached_cleanup_on_third_thread() {
    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().expect("tempdir");

    for (round, should_panic) in [(1u64, true), (2u64, false)] {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        *mock.cleanup_test.hook.lock().expect("hook lock") =
            Some(Arc::new(move |job_id, scope, tid, name| {
                let _ = entered_tx.send((job_id, scope.to_owned(), tid, name.map(str::to_owned)));
                let _ = release_rx
                    .lock()
                    .expect("release lock")
                    .recv_timeout(TIMEOUT);
            }));

        let uuid = Uuid::new_v4();
        let id = JobId(uuid.as_u128());
        let scope_path = format!("/user.slice/cede-detached-cleanup-test-{round}.scope");
        let (job_rx, _stop_fd) =
            drive_job_to_running(&mock, fake_root.path(), round, uuid, 80, &scope_path);

        let worker_owner_tx = mock.runtime.owner_tx.clone();
        let (worker_tid_tx, worker_tid_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = worker_tid_tx.send(thread::current().id());
            let _guard = WorkerDropGuard {
                owner_tx: &worker_owner_tx,
                id,
                armed: true,
            };
            assert!(!should_panic, "simulated connection thread panic");
        });
        let worker_tid = worker_tid_rx.recv_timeout(TIMEOUT).expect("worker tid");
        let join_result = worker.join();
        assert_eq!(join_result.is_err(), should_panic);

        let (cleanup_job_id, cleanup_scope, cleanup_tid, cleanup_name) = entered_rx
            .recv_timeout(TIMEOUT)
            .expect("detached cleanup started");
        assert_eq!(cleanup_job_id, id);
        assert_eq!(cleanup_scope, scope_path);
        assert_ne!(cleanup_tid, mock.owner_thread_id);
        assert_ne!(cleanup_tid, worker_tid);
        assert_eq!(cleanup_name.as_deref(), Some("cede-cleanup"));

        // Reservation must stay held until DetachedCleanup finishes and sends ScopeTornDown.
        let (reserved, workloads) = raw_status(&mock.runtime.owner_tx, round * 10);
        assert_eq!(reserved, 80 * MIB);
        assert_eq!(workloads.len(), 1);
        assert!(workloads[0].0.outcome.is_none());

        // A survivor in the scope still counts as this job's child, so it cannot
        // start independent work while the scope is being cleaned up.
        let late_uuid = Uuid::new_v4();
        let (late_tx, late_rx) = mpsc::channel();
        mock.runtime
            .owner_tx
            .send(OwnerMessage::Submit {
                connection_id: ConnId(round + 100),
                id: JobId(late_uuid.as_u128()),
                uuid: late_uuid,
                requested_bytes: NonZeroU64::MIN,
                limit_bytes: None,
                wait_ms: 0,
                stop_on_disconnect: false,
                caller_cgroup: format!("{scope_path}/late"),
                ancestors: Vec::new(),
                work_dir: None,
                stop_fd: None,
                key: None,
                label: None,
                vm: false,
                job_tx: late_tx,
            })
            .expect("submit from survivor");
        assert!(matches!(
            late_rx.recv_timeout(TIMEOUT),
            Ok(JobCommand::Notify(ClientNotice::Rejected(
                _,
                "parent stopping"
            )))
        ));

        release_tx.send(()).expect("release cleanup");
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let (reserved_after, workloads_after) =
                raw_status(&mock.runtime.owner_tx, round * 10 + 1);
            if reserved_after == 0 && workloads_after.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for detached cleanup to release reservation"
            );
            thread::sleep(Duration::from_millis(10));
        }

        // No final outcome receipt was requested after WorkerDied.
        while let Ok(command) = job_rx.try_recv() {
            assert!(
                !matches!(command, JobCommand::SaveReceipt { .. }),
                "worker death must not save a fabricated outcome receipt"
            );
        }
    }
}

#[test]
fn preparing_scope_guard_cleans_scope_before_worker_died_reaches_owner() {
    for should_panic in [true, false] {
        let (owner_tx, owner_rx) = mpsc::channel();
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let drop_events = Arc::clone(&events);
        let id = JobId(99);
        let worker = thread::spawn(move || {
            let _drop_guard = WorkerDropGuard {
                owner_tx: &owner_tx,
                id,
                armed: true,
            };
            let _prep_guard = PreparingScopeGuard {
                expected_cgroup: "/user.slice/cede-nonexistent-prep-guard.scope".to_owned(),
                prepared: None,
                cgroup: None,
                disarmed: false,
                on_drop: Some(Box::new(move || {
                    drop_events.lock().expect("lock").push("scope_cleaned");
                })),
            };
            assert!(!should_panic, "simulated panic during PrepareScope");
        });
        assert_eq!(worker.join().is_err(), should_panic);
        let received = owner_rx.recv_timeout(TIMEOUT).expect("WorkerDied");
        assert!(matches!(received, OwnerMessage::WorkerDied(got) if got == id));
        let recorded = events.lock().expect("lock").clone();
        assert_eq!(recorded, vec!["scope_cleaned"]);
    }

    // A disarmed guard must not run cleanup when ownership transfers to the job loop.
    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let drop_events = Arc::clone(&events);
    {
        let mut guard = PreparingScopeGuard {
            expected_cgroup: "/user.slice/cede-nonexistent-prep-guard.scope".to_owned(),
            prepared: None,
            cgroup: None,
            disarmed: false,
            on_drop: Some(Box::new(move || {
                drop_events.lock().expect("lock").push("unexpected_cleanup");
            })),
        };
        guard.disarmed = true;
    }
    assert!(events.lock().expect("lock").is_empty());
}

#[test]
fn owner_never_blocks_on_slow_client_or_control_receiver() {
    let mock = start_mock_runtime();
    let (_, _stalled_job_rx) = submit_job(
        &mock.runtime.owner_tx,
        1,
        Uuid::new_v4(),
        32,
        0,
        "/user.slice/test.slice",
    );
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    let mut stalled_controls = Vec::new();
    for reply_id in 1..=50u64 {
        let (control_tx, control_rx) = mpsc::channel();
        mock.runtime
            .owner_tx
            .send(OwnerMessage::ControlQuery {
                reply: ReplyId(reply_id),
                query: QueryKind::Status {
                    include_queued: true,
                },
                host: "test-host".to_owned(),
                actor: 1000,
                now_ms: 1_000,
                control_tx,
            })
            .expect("send stalled status");
        stalled_controls.push(control_rx);
    }
    let sample = make_memory_sample("/user.slice/test.slice", 128, None, 8);
    send_sample(&mock.runtime.owner_tx, gen0, sample, true, boottime_nanos());
    let (reserved, workloads) = raw_status(&mock.runtime.owner_tx, 999);
    assert_eq!(reserved, 32 * MIB);
    assert_eq!(workloads.len(), 1);
    drop(stalled_controls);
}

#[test]
fn views_stay_stale_on_owner_and_refresh_on_caller_thread() {
    let mock = start_mock_runtime();
    let real_cgroup = current_cgroup_path().expect("current cgroup");
    let uuid = Uuid::new_v4();
    let (id, job_rx) = submit_job(&mock.runtime.owner_tx, 1, uuid, 80, 60_000, &real_cgroup);
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    // Queue the job because 80 MiB does not fit in 128 MiB with 90 MiB already used.
    let sample = make_memory_sample(&real_cgroup, 128, None, 90);
    send_sample(&mock.runtime.owner_tx, gen0, sample, true, boottime_nanos());
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).expect("queued"),
        JobCommand::Queued(_)
    ));

    // The owner thread returns stale views and delegates cgroup reads to the caller.
    let (_, raw_workloads) = raw_status(&mock.runtime.owner_tx, 1);
    assert_eq!(raw_workloads.len(), 1);
    assert!(raw_workloads[0].0.stale);
    assert!(raw_workloads[0].1);

    let (raw_inspect_reply, raw_needs_refresh) =
        raw_inspect(&mock.runtime.owner_tx, 2, id).expect("inspect queued");
    assert!(raw_inspect_reply.view.stale);
    assert!(raw_needs_refresh);

    // Runtime::snapshot and Runtime::find_active refresh live limits on the caller thread.
    let refreshed_status = mock
        .runtime
        .snapshot("test-host", 1000, 5_000)
        .expect("snapshot")
        .workloads;
    assert_eq!(refreshed_status.len(), 1);
    assert!(!refreshed_status[0].stale);

    let refreshed_inspect = mock
        .runtime
        .find_active(uuid, "test-host", 1000, 5_000)
        .expect("find_active")
        .expect("queued workload present");
    assert!(!refreshed_inspect.view.stale);
}

#[test]
fn owner_thread_death_wakes_shutdown_fd_fails_clients_and_refuses_new_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dev = dir.path().metadata().unwrap().dev();
    let runtime = Runtime::start(
        dir.path(),
        dev,
        None,
        Vec::new(),
        None,
        SchedulerConfig::default(),
    )
    .expect("runtime");
    let uuid = Uuid::new_v4();
    let (_, job_rx) = submit_job(&runtime.owner_tx, 1, uuid, 16, 0, "/user.slice/test.slice");

    runtime
        .owner_tx
        .send(OwnerMessage::PanicForTest)
        .expect("trigger owner panic");

    assert!(wait_for_fd_readable(runtime.shutdown_fd(), TIMEOUT));
    let fatal = runtime.fatal_error().expect("fatal error recorded");
    assert!(fatal.contains("scheduler thread died"), "got: {fatal}");

    let deadline = Instant::now() + TIMEOUT;
    loop {
        match job_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(_) => assert!(Instant::now() < deadline, "client channel never closed"),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("client channel hung after owner thread died");
            }
        }
    }

    assert!(runtime.snapshot("test-host", 1000, 1_000).is_err());
    assert!(runtime.find_active(uuid, "test-host", 1000, 1_000).is_err());
    assert!(
        runtime
            .cancel(uuid, ANY_JOB, "test-host", 1000, 1_000)
            .is_err()
    );
}

#[test]
fn sampler_thread_death_wakes_shutdown_fd_stops_owner_and_refuses_new_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dev = dir.path().metadata().unwrap().dev();
    let runtime = Runtime::start(
        dir.path(),
        dev,
        None,
        Vec::new(),
        None,
        SchedulerConfig::default(),
    )
    .expect("runtime");
    let uuid = Uuid::new_v4();
    let (_, job_rx) = submit_job(&runtime.owner_tx, 1, uuid, 16, 0, "/user.slice/test.slice");

    runtime
        .sampler_tx
        .send(SamplerMessage::PanicForTest)
        .expect("trigger sampler panic");

    assert!(wait_for_fd_readable(runtime.shutdown_fd(), TIMEOUT));
    let fatal = runtime.fatal_error().expect("fatal error recorded");
    assert!(fatal.contains("sampler thread died"), "got: {fatal}");

    let deadline = Instant::now() + TIMEOUT;
    loop {
        match job_rx.recv_timeout(Duration::from_millis(200)) {
            Ok(_) => assert!(Instant::now() < deadline, "client channel never closed"),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("client channel hung after sampler thread died");
            }
        }
    }

    // Confirm the owner thread itself stopped in response to SamplerDied.
    let owner_exit_deadline = Instant::now() + TIMEOUT;
    loop {
        let (control_tx, control_rx) = mpsc::channel();
        let closed = runtime
            .owner_tx
            .send(OwnerMessage::ControlQuery {
                reply: ReplyId(99),
                query: QueryKind::Status {
                    include_queued: true,
                },
                host: "test-host".to_owned(),
                actor: 1000,
                now_ms: 1_000,
                control_tx,
            })
            .is_err()
            || matches!(
                control_rx.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
        if closed {
            break;
        }
        assert!(
            Instant::now() < owner_exit_deadline,
            "owner thread did not stop after sampler thread died"
        );
        thread::sleep(Duration::from_millis(10));
    }

    assert!(runtime.snapshot("test-host", 1000, 1_000).is_err());
    assert!(runtime.find_active(uuid, "test-host", 1000, 1_000).is_err());
    assert!(
        runtime
            .cancel(uuid, ANY_JOB, "test-host", 1000, 1_000)
            .is_err()
    );
}

#[test]
fn migrated_cgroup_abort_receipt_keeps_original_cgroup_and_error() {
    let mock = start_mock_runtime();
    let (id, job_rx) = submit_job(
        &mock.runtime.owner_tx,
        1,
        Uuid::new_v4(),
        80,
        5_000,
        "/slice/tight",
    );
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    let tight = make_memory_sample("/slice/tight", 128, None, 88);
    send_sample(&mock.runtime.owner_tx, gen0, tight, true, boottime_nanos());
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).expect("queued"),
        JobCommand::Queued(_)
    ));

    let gen1 = recv_sample_gen(&mock.sampler_rx);
    let wider = make_memory_sample("/slice/wider", 512, None, 32);
    send_sample(&mock.runtime.owner_tx, gen1, wider, true, boottime_nanos());
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = job_rx.recv_timeout(TIMEOUT).expect("save abort receipt")
    else {
        panic!("expected SaveReceipt(Final) for migrated cgroup abort");
    };
    assert_eq!(
        receipt.outcome,
        ReceiptOutcome::Deferred {
            reason: Reason::Aborted
        }
    );
    assert_eq!(
        receipt.boundary.as_ref().map(|b| b.cgroup.as_str()),
        Some("/slice/tight")
    );
    assert_eq!(
        receipt.wait.as_ref().map(|w| w.resolution),
        Some(WaitResolution::Aborted)
    );

    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Final,
            result: Ok(()),
        })
        .expect("receipt saved");
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).expect("finished"),
        JobCommand::Notify(ClientNotice::Finished(_, cede::scheduler::Outcome::Aborted))
    ));
    let JobCommand::JobDone { error_detail } = job_rx.recv_timeout(TIMEOUT).expect("job done")
    else {
        panic!("expected JobDone");
    };
    assert!(
        error_detail
            .as_deref()
            .is_some_and(|detail| detail.contains("The service left cgroup /slice/tight"))
    );
}

#[test]
fn tightened_memory_high_deferral_receipt_preserves_busy_wait_reason() {
    let mock = start_mock_runtime();
    let (_, job_rx) = submit_job(
        &mock.runtime.owner_tx,
        1,
        Uuid::new_v4(),
        80,
        60_000,
        "/slice/app",
    );
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    let sample_128 = make_memory_sample("/slice/app", 256, Some(128), 0);
    send_sample(
        &mock.runtime.owner_tx,
        gen0,
        sample_128,
        false,
        boottime_nanos(),
    );
    let JobCommand::Queued(announcement) = job_rx.recv_timeout(TIMEOUT).expect("queued") else {
        panic!("expected Queued");
    };
    assert_eq!(announcement.reason, WaitReason::Busy);

    let gen1 = recv_sample_gen(&mock.sampler_rx);
    let sample_64 = make_memory_sample("/slice/app", 256, Some(64), 0);
    send_sample(
        &mock.runtime.owner_tx,
        gen1,
        sample_64,
        false,
        boottime_nanos(),
    );
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = job_rx.recv_timeout(TIMEOUT).expect("save deferral receipt")
    else {
        panic!("expected SaveReceipt(Final) for early deferral");
    };
    assert_eq!(
        receipt.outcome,
        ReceiptOutcome::Deferred {
            reason: Reason::Memory
        }
    );
    let wait = receipt.wait.as_ref().expect("wait record present");
    assert_eq!(wait.reason, WaitReason::Busy);
    assert_eq!(wait.resolution, WaitResolution::Deferred);
}

#[test]
#[allow(clippy::too_many_lines)]
fn watch_running_job_honors_teardown_sigterm_flag() {
    struct DriverCleanup {
        release: std::path::PathBuf,
        events: std::path::PathBuf,
        stop_fd: Arc<OwnedFd>,
        _done: mpsc::SyncSender<()>,
    }
    impl Drop for DriverCleanup {
        fn drop(&mut self) {
            // Unblock the child and watch_running_job even if the helper panics.
            let _ = fs::write(&self.release, "done\n");
            let _ = fs::write(&self.events, "populated 0\nfrozen 0\n");
            let _ = rustix::io::write(&self.stop_fd, &1u64.to_ne_bytes());
        }
    }

    let real_cgroup = current_cgroup_path().expect("current cgroup");
    for sigterm in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let ready = dir.path().join("ready");
        let release = dir.path().join("release");
        let got_term = dir.path().join("got-term");
        let child = Command::new("sh")
            .args([
                "-c",
                "trap 'touch \"$1\"; exit 0' TERM; touch \"$2\"; n=0; while [ ! -f \"$3\" ] && [ $n -lt 1000 ]; do sleep 0.01; n=$((n+1)); done; exit 0",
                "_",
            ])
            .arg(&got_term)
            .arg(&ready)
            .arg(&release)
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
        fs::write(cg_dir.join("cgroup.events"), "populated 1\nfrozen 0\n").expect("events");
        fs::write(cg_dir.join("cgroup.kill"), "").expect("kill");
        fs::write(cg_dir.join("cgroup.procs"), format!("{child_pid}\n")).expect("procs");
        let cgroup = JobCgroup::open_at(fake_root.path(), &real_cgroup).expect("open fake cgroup");
        let pidfd = pidfd_open(
            Pid::from_raw(i32::try_from(child_pid).expect("pid")).expect("nonzero pid"),
            PidfdFlags::empty(),
        )
        .expect("pidfd_open");
        let stop_fd =
            Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd"));
        let (job_tx, job_rx) = mpsc::channel();
        let (owner_tx, owner_rx) = mpsc::channel();
        let events_file = cg_dir.join("cgroup.events");
        let stop_fd_driver = Arc::clone(&stop_fd);
        let release_driver = release.clone();
        let got_term_driver = got_term.clone();
        let (driver_done_tx, driver_done_rx) = mpsc::sync_channel::<()>(0);

        let driver = thread::spawn(move || {
            let _cleanup = DriverCleanup {
                release: release_driver.clone(),
                events: events_file.clone(),
                stop_fd: Arc::clone(&stop_fd_driver),
                _done: driver_done_tx,
            };
            job_tx
                .send(JobCommand::Teardown {
                    sigterm,
                    disconnect: false,
                })
                .expect("send teardown");
            let _ = rustix::io::write(&stop_fd_driver, &1u64.to_ne_bytes());
            if sigterm {
                let deadline = Instant::now() + TIMEOUT;
                while !got_term_driver.exists() {
                    assert!(
                        Instant::now() < deadline,
                        "expected SIGTERM when sigterm=true"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
            } else {
                thread::sleep(Duration::from_millis(120));
                fs::write(&release_driver, "done\n").expect("write release");
            }
            let exited = owner_rx.recv_timeout(TIMEOUT).expect("JobExited");
            assert!(matches!(exited, OwnerMessage::JobExited { .. }));
            fs::write(&events_file, "populated 0\nfrozen 0\n").expect("mark empty");
            let _ = rustix::io::write(&stop_fd_driver, &1u64.to_ne_bytes());
            let torn_down = owner_rx.recv_timeout(TIMEOUT).expect("ScopeTornDown");
            assert!(matches!(torn_down, OwnerMessage::ScopeTornDown(_)));
        });

        let mut pending = VecDeque::new();
        let mut announce = |_: crate::linux::RunNotice<'_>| {};
        let lifecycle = CancelExitLifecycle::new();
        let mut disconnect_sent = false;
        let result = watch_running_job(
            Path::new("unused"),
            JobId(1),
            Uuid::from_u128(1),
            ConnId(1),
            child,
            &pidfd,
            &cgroup,
            &stop_fd,
            None,
            &mut disconnect_sent,
            None,
            &lifecycle,
            &job_rx,
            &owner_tx,
            None,
            &mut pending,
            &mut announce,
        );
        assert_eq!(
            driver_done_rx.recv_timeout(TIMEOUT),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        driver.join().expect("driver finished");
        assert!(result.is_ok(), "watch_running_job failed");
        assert_eq!(
            got_term.exists(),
            sigterm,
            "sigterm={sigterm} must match whether child received SIGTERM"
        );
    }
}

#[test]
fn memory_termination_wins_over_accepted_cancel_before_exit() {
    use crate::receipt::{Termination, TerminationCause};
    use cede::scheduler::ExitOutcome;

    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().unwrap();
    let (uuid, scope) = (Uuid::new_v4(), "/user.slice/cede-m.scope");
    let id = JobId(uuid.as_u128());
    let (job_rx, _stop) = drive_job_to_running(&mock, fake_root.path(), 1, uuid, 16, scope);
    let (control_tx, _control_rx) = mpsc::channel();
    let owner_tx = &mock.runtime.owner_tx;
    owner_tx
        .send(OwnerMessage::CancelRequested {
            reply: ReplyId(7),
            id,
            when: ANY_JOB,
            boot_ns: boottime_nanos(),
            host: "test-host".to_owned(),
            actor: 1000,
            now_ms: 5_000,
            control_tx,
        })
        .unwrap();
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Teardown { .. }
    ));
    let memory_termination = Termination::limit(
        TerminationCause::JobLimit,
        Some(scope.to_owned()),
        Some(16 * MIB),
    );
    owner_tx
        .send(OwnerMessage::JobExited {
            id,
            outcome: ExitOutcome::Signaled(9),
            termination: Some(memory_termination.clone()),
            owner_cancelled_at_reap: true,
            disconnect_stopped_at_reap: false,
            guard_unknown: false,
        })
        .unwrap();
    owner_tx.send(OwnerMessage::ScopeTornDown(id)).unwrap();
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = job_rx.recv_timeout(TIMEOUT).unwrap()
    else {
        panic!("expected final SaveReceipt");
    };
    assert_eq!(receipt.termination, Some(memory_termination));
}

struct GuardedTestJob {
    id: JobId,
    uuid: Uuid,
    child: Option<std::process::Child>,
    pidfd: Arc<OwnedFd>,
    cgroup: Arc<JobCgroup>,
    stop_fd: Arc<OwnedFd>,
    lifecycle: Arc<CancelExitLifecycle>,
    guard_handle: super::guard::GuardHandle,
    sampler_rx: mpsc::Receiver<SamplerMessage>,
    job_rx: mpsc::Receiver<JobCommand>,
    owner_tx: mpsc::Sender<OwnerMessage>,
    owner_thread: thread::JoinHandle<()>,
    owner_done: mpsc::Receiver<()>,
    guard_done: mpsc::Receiver<()>,
}

struct GuardedOwner {
    owner_tx: mpsc::Sender<OwnerMessage>,
    sampler_rx: mpsc::Receiver<SamplerMessage>,
    guard_handle: super::guard::GuardHandle,
    health: Arc<RuntimeHealth>,
    owner_thread: thread::JoinHandle<()>,
    owner_done: mpsc::Receiver<()>,
    guard_done: mpsc::Receiver<()>,
}

fn spawn_guarded_owner(fake_root: &Path, guard_body: &str) -> GuardedOwner {
    let script = super::guard::fake_guard_script(fake_root, guard_body);

    let health = Arc::new(RuntimeHealth::new().expect("health"));
    let (owner_tx, owner_rx) = mpsc::channel();
    let (sampler_tx, sampler_rx) = mpsc::channel();
    let (guard_handle, initial_health, guard_done) =
        super::guard::start_guard_supervisor(script, owner_tx.clone()).unwrap();
    assert!(initial_health.running, "guard health: {initial_health:?}");
    let shared_guard_health = Arc::new(Mutex::new(Some(initial_health.clone())));
    let (ready_tx, ready_rx) = mpsc::sync_channel(0);
    let (owner_done_tx, owner_done) = mpsc::sync_channel::<()>(0);
    let startup = super::StartupAdoption {
        jobs: Vec::new(),
        guard: Some(guard_handle.clone()),
        initial_guard_health: Some(initial_health),
        shared_guard_health,
        ready_tx,
    };
    let owner_self_tx = owner_tx.clone();
    let owner_health = Arc::clone(&health);
    let owner_thread = thread::spawn(move || {
        owner_loop(
            "test-host".to_owned(),
            1000,
            &owner_rx,
            owner_self_tx,
            sampler_tx,
            owner_health,
            SchedulerConfig::default(),
            Some(startup),
            CleanupTestConfig::default(),
        );
        drop(owner_done_tx);
    });
    let disc = Err(mpsc::RecvTimeoutError::Disconnected);
    assert_eq!(ready_rx.recv_timeout(TIMEOUT), disc);
    GuardedOwner {
        owner_tx,
        sampler_rx,
        guard_handle,
        health,
        owner_thread,
        owner_done,
        guard_done,
    }
}

fn start_guarded_test_job_in_state(
    fake_root: &Path,
    state_dir: Option<&Path>,
    guard_body: &str,
    child_sh: &str,
) -> (
    GuardedTestJob,
    Option<crate::receipt::Receipt>,
    Arc<RuntimeHealth>,
) {
    let GuardedOwner {
        owner_tx,
        sampler_rx,
        guard_handle,
        health,
        owner_thread,
        owner_done,
        guard_done,
    } = spawn_guarded_owner(fake_root, guard_body);
    let uuid = Uuid::new_v4();
    let scope = format!("/user.slice/cede-{uuid}.scope");
    let cgroup = make_fake_empty_cgroup(fake_root, &scope);
    let (id, job_rx) = submit_job(&owner_tx, 1, uuid, 16, 0, "/user.slice");
    let sgen = recv_sample_gen(&sampler_rx);
    send_sample(
        &owner_tx,
        sgen,
        make_memory_sample("/user.slice", 128, None, 0),
        true,
        1_000,
    );
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::PrepareScope { .. }
    ));

    let child = Command::new("sh").args(["-c", child_sh]).spawn().unwrap();
    let pid = child.id();
    let pidfd = Arc::new(
        pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap(),
    );
    let stop_fd = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).unwrap());
    owner_tx
        .send(OwnerMessage::ScopePrepared(Box::new(
            PreparedScopePayload {
                id,
                live: ScopeInfo {
                    scope: scope.clone(),
                    pid,
                    start_ticks: 1,
                },
                boundary: Boundary::inherited(scope, false),
                cgroup: Arc::clone(&cgroup),
                pidfd: Arc::clone(&pidfd),
                stop_fd: Some(Arc::clone(&stop_fd)),
            },
        )))
        .unwrap();
    let JobCommand::SaveReceipt {
        phase: SavePhase::Uncollected,
        receipt,
        ..
    } = job_rx.recv_timeout(TIMEOUT).unwrap()
    else {
        panic!("expected uncollected SaveReceipt");
    };
    let saved_uncollected = state_dir.map(|dir| {
        crate::linux::save(dir, &receipt).unwrap();
        *receipt
    });
    owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Uncollected,
            result: Ok(()),
        })
        .unwrap();
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Notify(ClientNotice::Admitted(_))
    ));
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::ReleaseGo
    ));
    owner_tx.send(OwnerMessage::LaunchStarted(id)).unwrap();
    let JobCommand::WatchPidfd { lifecycle } = job_rx.recv_timeout(TIMEOUT).unwrap() else {
        panic!("expected WatchPidfd");
    };
    let job = GuardedTestJob {
        id,
        uuid,
        child: Some(child),
        pidfd,
        cgroup,
        stop_fd,
        lifecycle,
        guard_handle,
        sampler_rx,
        job_rx,
        owner_tx,
        owner_thread,
        owner_done,
        guard_done,
    };
    (job, saved_uncollected, health)
}

fn start_guarded_test_job(fake_root: &Path, guard_body: &str, child_sh: &str) -> GuardedTestJob {
    start_guarded_test_job_in_state(fake_root, None, guard_body, child_sh).0
}

fn watch_and_finish_guarded_job(mut job: GuardedTestJob) -> crate::receipt::Receipt {
    let mut pending = VecDeque::new();
    let mut announce = |_: crate::linux::RunNotice<'_>| {};
    let mut disconnect_sent = false;
    assert!(
        watch_running_job(
            Path::new("unused"),
            job.id,
            job.uuid,
            ConnId(1),
            job.child.take().unwrap(),
            &job.pidfd,
            &job.cgroup,
            &job.stop_fd,
            None,
            &mut disconnect_sent,
            Some(&job.guard_handle),
            &job.lifecycle,
            &job.job_rx,
            &job.owner_tx,
            None,
            &mut pending,
            &mut announce,
        )
        .is_ok()
    );
    let receipt = loop {
        let cmd = pending
            .pop_front()
            .unwrap_or_else(|| job.job_rx.recv_timeout(TIMEOUT).unwrap());
        if let JobCommand::SaveReceipt {
            phase: SavePhase::Final,
            receipt,
            ..
        } = cmd
        {
            break *receipt;
        }
    };
    let _ = job.owner_tx.send(OwnerMessage::ReceiptSaved {
        id: job.id,
        phase: SavePhase::Final,
        result: Ok(()),
    });
    let _ = job.owner_tx.send(OwnerMessage::ServiceStop);
    drop(job.owner_tx);
    let disc = Err(mpsc::RecvTimeoutError::Disconnected);
    assert_eq!(job.owner_done.recv_timeout(TIMEOUT), disc);
    job.owner_thread.join().unwrap();
    let _ = job.guard_done.recv_timeout(Duration::from_secs(3));
    receipt
}

fn runtime_for_guarded_job(
    state_dir: &Path,
    job: &GuardedTestJob,
    health: Arc<RuntimeHealth>,
) -> Arc<Runtime> {
    let (dummy_sampler_tx, _dummy_sampler_rx) = mpsc::channel();
    Arc::new(Runtime {
        work_group: None,
        state_dir: state_dir.to_path_buf(),
        owner_tx: job.owner_tx.clone(),
        sampler_tx: dummy_sampler_tx,
        disk_prober: Arc::new(DiskProber::new(None)),
        health,
        vm_cache: Arc::new(Mutex::new(crate::linux::host_memory::VmSizeCache::new())),
        guard: Some(job.guard_handle.clone()),
        guard_health: Arc::new(Mutex::new(None)),
        guard_done: Mutex::new(None),
        next_connection_id: AtomicU64::new(10),
        next_reply_id: AtomicU64::new(10),
        key_lock: Mutex::new(()),
    })
}

fn spawn_guarded_watcher_thread(
    state_dir: &Path,
    job: &mut GuardedTestJob,
    job_rx: mpsc::Receiver<JobCommand>,
) -> thread::JoinHandle<crate::receipt::Receipt> {
    let (watch_state, watch_id, uuid) = (state_dir.to_path_buf(), job.id, job.uuid);
    let (watch_owner, watch_guard) = (job.owner_tx.clone(), job.guard_handle.clone());
    let (watch_cgroup, watch_pidfd, watch_stop, watch_lc) = (
        Arc::clone(&job.cgroup),
        Arc::clone(&job.pidfd),
        Arc::clone(&job.stop_fd),
        Arc::clone(&job.lifecycle),
    );
    let child = job.child.take().unwrap();
    thread::spawn(move || {
        let mut pending = VecDeque::new();
        let mut announce = |_: crate::linux::RunNotice<'_>| {};
        let mut disconnect_sent = false;
        assert!(
            watch_running_job(
                &watch_state,
                watch_id,
                uuid,
                ConnId(1),
                child,
                &watch_pidfd,
                &watch_cgroup,
                &watch_stop,
                None,
                &mut disconnect_sent,
                Some(&watch_guard),
                &watch_lc,
                &job_rx,
                &watch_owner,
                None,
                &mut pending,
                &mut announce,
            )
            .is_ok()
        );
        loop {
            let cmd = pending
                .pop_front()
                .unwrap_or_else(|| job_rx.recv_timeout(TIMEOUT).unwrap());
            if let JobCommand::SaveReceipt {
                phase: SavePhase::Final,
                receipt,
                ..
            } = cmd
            {
                break *receipt;
            }
        }
    })
}

#[test]
fn cancel_during_removed_wait_does_not_mark_exited_job_owner_cancel() {
    use crate::linux::{job_exit, settle_from_recorded_exit};

    // Exercise the real Runtime::cancel path (including ControlAction::SignalScope
    // and `.cancel` marker persistence) with delayed guard removal and a simulated
    // service restart before final receipt save.
    let state_dir = tempfile::tempdir().unwrap();
    let fake_root = tempfile::tempdir().unwrap();
    let remove_started = fake_root.path().join("remove-started");
    let remove_release = fake_root.path().join("remove-release");
    let guard_body = format!(
        "printf 'ready locked=false psi=ok\\n'\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             remove\\ *)\n\
               id=${{line#remove }}\n\
               touch '{}'\n\
               n=0\n\
               while [ ! -f '{}' ] && [ $n -lt 400 ]; do sleep 0.01; n=$((n+1)); done\n\
               printf 'removed %s\\n' \"$id\"\n\
               ;;\n\
           esac\n\
         done",
        remove_started.display(),
        remove_release.display(),
    );
    let (mut job, uncollected, health) = start_guarded_test_job_in_state(
        fake_root.path(),
        Some(state_dir.path()),
        &guard_body,
        "exit 0",
    );
    let uncollected = uncollected.unwrap();
    let uuid = job.uuid;
    fs::write(
        job_exit::exit_path(state_dir.path(), uuid),
        serde_json::json!({"kind": "exited", "code": 0}).to_string(),
    )
    .unwrap();
    let runtime = runtime_for_guarded_job(state_dir.path(), &job, health);
    let (dummy_tx, dummy_rx) = mpsc::channel();
    drop(dummy_tx);
    let real_job_rx = std::mem::replace(&mut job.job_rx, dummy_rx);
    let watch_thread = spawn_guarded_watcher_thread(state_dir.path(), &mut job, real_job_rx);

    let deadline = Instant::now() + TIMEOUT;
    while !remove_started.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(remove_started.exists(), "guard remove did not start");

    let (after_claim_tx, after_claim_rx) = mpsc::channel();
    job.lifecycle.on_after_claim_owner_cancel(after_claim_tx);
    let cancel_rt = Arc::clone(&runtime);
    let cancel_thread =
        thread::spawn(move || cancel_rt.cancel(uuid, ANY_JOB, "test-host", 1000, 5_000));
    // Deterministically wait for both owner dispatch and Runtime::cancel
    // (ControlAction::SignalScope) to evaluate claim_owner_cancel() == false.
    assert_eq!(after_claim_rx.recv_timeout(TIMEOUT), Ok(false));
    assert_eq!(after_claim_rx.recv_timeout(TIMEOUT), Ok(false));
    assert!(!job_exit::has_owner_cancel(state_dir.path(), uuid).unwrap());

    // Simulate restart before final receipt save: recovery must NOT report owner_cancel.
    let mut recovered = uncollected;
    assert!(settle_from_recorded_exit(
        state_dir.path(),
        &mut recovered,
        None
    ));
    assert_eq!(recovered.outcome, ReceiptOutcome::Exited { code: 0 });
    assert_eq!(recovered.termination, None);

    fs::write(&remove_release, "").unwrap();
    assert!(cancel_thread.join().unwrap().is_ok());
    let receipt = watch_thread.join().unwrap();
    assert_eq!(receipt.outcome, ReceiptOutcome::Exited { code: 0 });
    assert_eq!(receipt.termination, None);
    assert!(!job_exit::has_owner_cancel(state_dir.path(), uuid).unwrap());

    let _ = job.owner_tx.send(OwnerMessage::ReceiptSaved {
        id: job.id,
        phase: SavePhase::Final,
        result: Ok(()),
    });
    let _ = job.owner_tx.send(OwnerMessage::ServiceStop);
    drop(runtime);
    drop(job.owner_tx);
    assert_eq!(
        job.owner_done.recv_timeout(TIMEOUT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    job.owner_thread.join().unwrap();
    let _ = job.guard_done.recv_timeout(Duration::from_secs(3));
}

#[test]
fn cancel_at_reap_boundary_does_not_win_after_child_reap() {
    use crate::linux::{job_exit, settle_from_recorded_exit};

    let state_dir = tempfile::tempdir().unwrap();
    let fake_root = tempfile::tempdir().unwrap();
    let guard_body = "printf 'ready locked=false psi=ok\\n'\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             remove\\ *) printf 'removed %s\\n' \"${line#remove }\" ;;\n\
           esac\n\
         done";
    let (mut job, uncollected, health) = start_guarded_test_job_in_state(
        fake_root.path(),
        Some(state_dir.path()),
        guard_body,
        "exit 0",
    );
    let uncollected = uncollected.unwrap();
    let uuid = job.uuid;
    fs::write(
        job_exit::exit_path(state_dir.path(), uuid),
        serde_json::json!({"kind": "exited", "code": 0}).to_string(),
    )
    .unwrap();

    let (reaped_tx, reaped_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (before_claim_tx, before_claim_rx) = mpsc::channel();
    let (after_claim_tx, after_claim_rx) = mpsc::channel();
    job.lifecycle.pause_after_next_reap(reaped_tx, release_rx);
    job.lifecycle.on_before_claim_owner_cancel(before_claim_tx);
    job.lifecycle.on_after_claim_owner_cancel(after_claim_tx);

    let runtime = runtime_for_guarded_job(state_dir.path(), &job, health);
    let (dummy_tx, dummy_rx) = mpsc::channel();
    drop(dummy_tx);
    let real_job_rx = std::mem::replace(&mut job.job_rx, dummy_rx);
    let watch_thread = spawn_guarded_watcher_thread(state_dir.path(), &mut job, real_job_rx);

    // Watcher has just reaped the child via try_wait() and is paused before
    // completing the ExitCollected transition.
    assert_eq!(reaped_rx.recv_timeout(TIMEOUT), Ok(()));

    let cancel_rt = Arc::clone(&runtime);
    let cancel_thread =
        thread::spawn(move || cancel_rt.cancel(uuid, ANY_JOB, "test-host", 1000, 5_000));

    // Owner dispatch has entered claim_owner_cancel() at the reap boundary and
    // must stay blocked until the reap transition finishes.
    assert_eq!(before_claim_rx.recv_timeout(TIMEOUT), Ok(()));
    assert_eq!(after_claim_rx.try_recv(), Err(mpsc::TryRecvError::Empty));
    assert!(!job_exit::has_owner_cancel(state_dir.path(), uuid).unwrap());

    release_tx.send(()).unwrap();
    // Both owner dispatch and Runtime::cancel must lose the race.
    assert_eq!(after_claim_rx.recv_timeout(TIMEOUT), Ok(false));
    assert_eq!(after_claim_rx.recv_timeout(TIMEOUT), Ok(false));

    assert!(cancel_thread.join().unwrap().is_ok());
    let receipt = watch_thread.join().unwrap();
    assert_eq!(receipt.outcome, ReceiptOutcome::Exited { code: 0 });
    assert_eq!(receipt.termination, None);
    assert!(!job_exit::has_owner_cancel(state_dir.path(), uuid).unwrap());

    let mut recovered = uncollected;
    assert!(settle_from_recorded_exit(
        state_dir.path(),
        &mut recovered,
        None
    ));
    assert_eq!(recovered.outcome, ReceiptOutcome::Exited { code: 0 });
    assert_eq!(recovered.termination, None);

    let _ = job.owner_tx.send(OwnerMessage::ReceiptSaved {
        id: job.id,
        phase: SavePhase::Final,
        result: Ok(()),
    });
    let _ = job.owner_tx.send(OwnerMessage::ServiceStop);
    drop(runtime);
    drop(job.owner_tx);
    assert_eq!(
        job.owner_done.recv_timeout(TIMEOUT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    job.owner_thread.join().unwrap();
    let _ = job.guard_done.recv_timeout(Duration::from_secs(3));
}

#[test]
fn cancel_before_exit_persists_owner_cancel_and_marker() {
    use crate::linux::{job_exit, settle_from_recorded_exit};
    use crate::receipt::{Termination, TerminationCause};

    let state_dir = tempfile::tempdir().unwrap();
    let fake_root = tempfile::tempdir().unwrap();
    let guard_body = "printf 'ready locked=false psi=ok\\n'\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             remove\\ *) printf 'removed %s\\n' \"${line#remove }\" ;;\n\
           esac\n\
         done";
    let (job, uncollected, health) = start_guarded_test_job_in_state(
        fake_root.path(),
        Some(state_dir.path()),
        guard_body,
        "trap 'exit 0' TERM; n=0; while [ $n -lt 200 ]; do sleep 0.05; n=$((n+1)); done",
    );
    let uuid = job.uuid;
    let runtime = runtime_for_guarded_job(state_dir.path(), &job, health);
    let cancel_rt = Arc::clone(&runtime);
    let cancel_thread =
        thread::spawn(move || cancel_rt.cancel(uuid, ANY_JOB, "test-host", 1000, 5_000));
    let receipt = watch_and_finish_guarded_job(job);
    assert!(cancel_thread.join().unwrap().is_ok());
    drop(runtime);
    assert_eq!(
        receipt.termination,
        Some(Termination::new(TerminationCause::OwnerCancel))
    );
    assert!(job_exit::has_owner_cancel(state_dir.path(), uuid).unwrap());
    fs::write(
        job_exit::exit_path(state_dir.path(), uuid),
        serde_json::json!({"kind": "exited", "code": 0}).to_string(),
    )
    .unwrap();
    let mut recovered = uncollected.unwrap();
    assert!(settle_from_recorded_exit(
        state_dir.path(),
        &mut recovered,
        None
    ));
    assert_eq!(
        recovered.termination,
        Some(Termination::new(TerminationCause::OwnerCancel))
    );
}

#[allow(clippy::too_many_lines)]
fn run_full_stderr_cancel_child(coord: &Path) {
    use crate::linux::{job_exit, process::process_identity};
    use rustix::fs::{FileType, Mode, mknodat};
    use std::process::Stdio;

    let state_dir = tempfile::tempdir().unwrap();
    let fake_root = tempfile::tempdir().unwrap();
    let mut mock = start_mock_runtime();
    mock.runtime.state_dir = state_dir.path().to_path_buf();
    let uuid = Uuid::new_v4();
    let scope = format!("/user.slice/cede-{uuid}.scope");
    let cgroup = make_fake_empty_cgroup(fake_root.path(), &scope);
    let (id, job_rx) = submit_job(&mock.runtime.owner_tx, 1, uuid, 16, 0, "/user.slice");
    let sgen = recv_sample_gen(&mock.sampler_rx);
    send_sample(
        &mock.runtime.owner_tx,
        sgen,
        make_memory_sample("/user.slice", 128, None, 0),
        true,
        1_000,
    );
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::PrepareScope { .. }
    ));

    let ready = fake_root.path().join("child-ready");
    let caught = fake_root.path().join("child-caught");
    let script = format!(
        "trap 'touch \"{}\"; exit 0' TERM; touch \"{}\"; n=0; while [ $n -lt 200 ]; do sleep 0.05; n=$((n+1)); done",
        caught.display(),
        ready.display()
    );
    let child = Command::new("sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let (_, start_ticks) = process_identity(pid).unwrap();
    let pidfd = Arc::new(
        pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap(),
    );
    let stop_fd = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).unwrap());
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ScopePrepared(Box::new(
            PreparedScopePayload {
                id,
                live: ScopeInfo {
                    scope: scope.clone(),
                    pid,
                    start_ticks,
                },
                boundary: Boundary::inherited(scope, false),
                cgroup: Arc::clone(&cgroup),
                pidfd: Arc::clone(&pidfd),
                stop_fd: Some(Arc::clone(&stop_fd)),
            },
        )))
        .unwrap();
    let JobCommand::SaveReceipt {
        phase: SavePhase::Uncollected,
        receipt,
        ..
    } = job_rx.recv_timeout(TIMEOUT).unwrap()
    else {
        panic!("expected uncollected SaveReceipt");
    };
    crate::linux::save(state_dir.path(), &receipt).unwrap();
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Uncollected,
            result: Ok(()),
        })
        .unwrap();
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Notify(ClientNotice::Admitted(_))
    ));
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::ReleaseGo
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::LaunchStarted(id))
        .unwrap();
    let JobCommand::WatchPidfd { lifecycle } = job_rx.recv_timeout(TIMEOUT).unwrap() else {
        panic!("expected WatchPidfd");
    };

    // Place a FIFO at the cancel marker path so write_owner_cancel fails and
    // must emit its diagnostic without blocking SIGTERM on the full stderr pipe.
    let fifo_path = job_exit::cancel_path(state_dir.path(), uuid);
    mknodat(
        rustix::fs::CWD,
        &fifo_path,
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .unwrap();

    let ready_dl = Instant::now() + TIMEOUT;
    while !ready.exists() && Instant::now() < ready_dl {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ready.exists(), "child workload did not become ready");

    let watch_state = state_dir.path().to_path_buf();
    let watch_owner = mock.runtime.owner_tx.clone();
    let watch_thread = thread::spawn(move || {
        let mut pending = VecDeque::new();
        let mut announce = |_: crate::linux::RunNotice<'_>| {};
        let mut disconnect_sent = false;
        assert!(
            watch_running_job(
                &watch_state,
                id,
                uuid,
                ConnId(1),
                child,
                &pidfd,
                &cgroup,
                &stop_fd,
                None,
                &mut disconnect_sent,
                None,
                &lifecycle,
                &job_rx,
                &watch_owner,
                None,
                &mut pending,
                &mut announce,
            )
            .is_ok()
        );
        loop {
            let cmd = pending
                .pop_front()
                .unwrap_or_else(|| job_rx.recv_timeout(TIMEOUT).unwrap());
            if let JobCommand::SaveReceipt {
                phase: SavePhase::Final,
                receipt,
                ..
            } = cmd
            {
                break *receipt;
            }
        }
    });

    let started = Instant::now();
    let report = mock
        .runtime
        .cancel(uuid, ANY_JOB, "test-host", 1000, 5_000)
        .unwrap();
    assert!(report.is_some());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cancel blocked on full stderr pipe: {:?}",
        started.elapsed()
    );
    let receipt = watch_thread.join().unwrap();
    assert!(caught.exists(), "workload did not receive SIGTERM");
    assert_eq!(receipt.outcome, ReceiptOutcome::Exited { code: 0 });
    fs::write(coord.join("sigterm_caught"), "").unwrap();

    // Hold the process alive briefly until the parent drains stderr so the
    // queued diagnostic is observed on the pipe.
    let drain_dl = Instant::now() + Duration::from_secs(3);
    while !coord.join("parent_drained").exists() && Instant::now() < drain_dl {
        thread::sleep(Duration::from_millis(10));
    }

    let _ = mock.runtime.owner_tx.send(OwnerMessage::ReceiptSaved {
        id,
        phase: SavePhase::Final,
        result: Ok(()),
    });
    let _ = mock.runtime.owner_tx.send(OwnerMessage::ServiceStop);
    drop(mock.runtime);
}

#[test]
fn cancel_marker_failure_with_full_stderr_pipe_still_delivers_sigterm_promptly() {
    use rustix::{
        fs::{OFlags, fcntl_getfl, fcntl_setfl},
        io::{Errno, read, write},
    };
    use std::process::Stdio;

    const ENV_KEY: &str = "CEDE_TEST_FULL_STDERR_CANCEL_DIR";
    if let Ok(dir) = std::env::var(ENV_KEY) {
        run_full_stderr_cancel_child(Path::new(&dir));
        return;
    }

    let coord = tempfile::tempdir().unwrap();
    let (rd, wr) = std::io::pipe().unwrap();
    let orig = fcntl_getfl(&wr).unwrap();
    fcntl_setfl(&wr, orig | OFlags::NONBLOCK).unwrap();
    let mut fill_bytes = 0usize;
    while let Ok(n) = write(&wr, &[b'x'; 4096]) {
        fill_bytes += n;
    }
    assert!(fill_bytes > 0);
    fcntl_setfl(&wr, orig).unwrap();

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "linux::runtime::tests::cancel_marker_failure_with_full_stderr_pipe_still_delivers_sigterm_promptly",
            "--nocapture",
        ])
        .env(ENV_KEY, coord.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(wr))
        .spawn()
        .unwrap();

    // Keep `rd` completely unread while verifying that cancel delivers SIGTERM
    // promptly before any escalation despite the full stderr pipe.
    let caught_marker = coord.path().join("sigterm_caught");
    let wait_dl = Instant::now() + Duration::from_secs(5);
    while !caught_marker.exists() && Instant::now() < wait_dl {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "child exited early ({status}) before SIGTERM marker; stdout={}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !caught_marker.exists() {
        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        panic!(
            "cancel blocked on full unread stderr pipe and did not deliver SIGTERM promptly; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Now drain stderr and verify the queued marker diagnostic arrives.
    fcntl_setfl(&rd, fcntl_getfl(&rd).unwrap() | OFlags::NONBLOCK).unwrap();
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let drain_dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < drain_dl {
        match read(&rd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                received.extend_from_slice(&buf[..n]);
                if received.len() > fill_bytes
                    && String::from_utf8_lossy(&received[fill_bytes..])
                        .contains("Could not record the cancel marker")
                {
                    break;
                }
            }
            Err(Errno::AGAIN | Errno::INTR) => thread::sleep(Duration::from_millis(5)),
            Err(err) => panic!("read stderr pipe: {err}"),
        }
    }
    let _ = fs::write(coord.path().join("parent_drained"), "");
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "child failed ({}): stdout={}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
    let tail = String::from_utf8_lossy(&received[fill_bytes.min(received.len())..]);
    assert!(
        tail.contains("Could not record the cancel marker"),
        "expected queued marker diagnostic on stderr after drain, got: {tail:?}"
    );
}

#[test]
fn removed_timeout_omits_unknown_guard_field_from_receipt() {
    let fake_root = tempfile::tempdir().unwrap();
    let guard_body = "printf 'ready locked=false psi=ok\\n'\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            add\\ *) id=$(printf '%s' \"$line\" | awk '{print $2}'); printf 'paused %s\\n' \"$id\" ;;\n\
            remove\\ *) sleep 5 ;;\n\
          esac\n\
        done";
    let job = start_guarded_test_job(fake_root.path(), guard_body, "sleep 0.15; exit 0");
    assert!(matches!(
        job.job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Diagnostic(msg) if msg.contains("Paused")
    ));
    let receipt = watch_and_finish_guarded_job(job);
    assert_eq!(receipt.guard, None);
}

#[test]
fn cancelling_last_paused_job_notifies_guard_immediately_and_holds_queue_until_removed() {
    use crate::receipt::HoldRecord;

    let dir = tempfile::tempdir().unwrap();
    let (seen, allow) = (dir.path().join("seen"), dir.path().join("allow"));
    let body = format!(
        "printf 'ready locked=false psi=ok\\n'\n\
         while IFS= read -r l; do case \"$l\" in\n\
           add\\ *) printf 'paused %s\\n' \"$(printf '%s' \"$l\" | awk '{{print $2}}')\" ;;\n\
           remove\\ *) touch '{}'; n=0; while [ ! -f '{}' ] && [ $n -lt 500 ]; do sleep 0.01; n=$((n+1)); done; printf 'removed %s\\n' \"${{l#remove }}\" ;;\n\
         esac; done",
        seen.display(),
        allow.display()
    );
    let mut job = start_guarded_test_job(dir.path(), &body, "sleep 20");
    let diag = job.job_rx.recv_timeout(TIMEOUT).unwrap();
    assert!(matches!(diag, JobCommand::Diagnostic(m) if m.contains("Paused")));
    let send = || {
        let g = recv_sample_gen(&job.sampler_rx);
        let sample = make_memory_sample("/user.slice", 128, None, 0);
        send_sample(&job.owner_tx, g, sample, true, boottime_nanos());
    };
    let (id2, rx2) = submit_job(&job.owner_tx, 2, Uuid::new_v4(), 16, 10_000, "/user.slice");
    send();
    let queued = rx2.recv_timeout(TIMEOUT).unwrap();
    assert!(matches!(queued, JobCommand::Queued(_)));
    let (control_tx, cancel_rx) = mpsc::channel();
    job.owner_tx
        .send(OwnerMessage::CancelRequested {
            reply: ReplyId(77),
            id: job.id,
            when: ANY_JOB,
            boot_ns: boottime_nanos(),
            host: "test-host".to_owned(),
            actor: 1000,
            now_ms: 5_000,
            control_tx,
        })
        .unwrap();
    let sig = cancel_rx.recv_timeout(TIMEOUT).unwrap();
    assert!(matches!(sig, ControlAction::SignalScope { .. }));
    let dl = Instant::now() + TIMEOUT;
    while !seen.exists() && Instant::now() < dl {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(seen.exists());
    // Query the owner's hold state directly instead of waiting for silence.
    assert!(raw_status_holds(&job.owner_tx, 78).contains(&HoldRecord::MemoryGuard));
    assert!(rx2.try_recv().is_err());

    fs::write(&allow, "").unwrap();
    let mut seq = 79u64;
    let hold_dl = Instant::now() + TIMEOUT;
    while raw_status_holds(&job.owner_tx, seq).contains(&HoldRecord::MemoryGuard)
        && Instant::now() < hold_dl
    {
        seq += 1;
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!raw_status_holds(&job.owner_tx, seq + 1).contains(&HoldRecord::MemoryGuard));
    send();
    let prep = rx2.recv_timeout(TIMEOUT).unwrap();
    assert!(matches!(prep, JobCommand::PrepareScope { .. }));
    // Release both jobs (no mock connection owns them) so ServiceStop exits cleanly.
    let _ = job.owner_tx.send(OwnerMessage::WorkerDied(id2));
    let _ = job.owner_tx.send(OwnerMessage::ScopeTornDown(job.id));
    let _ = job.owner_tx.send(OwnerMessage::WorkerDied(job.id));
    let _ = job.owner_tx.send(OwnerMessage::ServiceStop);
    drop(job.owner_tx);
    let mut child = job.child.take().unwrap();
    let _ = child.kill();
    let dl = Instant::now() + TIMEOUT;
    while child.try_wait().ok().flatten().is_none() && Instant::now() < dl {
        thread::sleep(Duration::from_millis(10));
    }
    let disc = Err(mpsc::RecvTimeoutError::Disconnected);
    assert_eq!(job.owner_done.recv_timeout(TIMEOUT), disc);
    job.owner_thread.join().unwrap();
    assert_eq!(job.guard_done.recv_timeout(TIMEOUT), disc);
}

#[test]
#[allow(clippy::too_many_lines)]
fn disconnect_on_last_paused_job_releases_guard_hold_once_signaled() {
    use crate::receipt::HoldRecord;

    struct ReleaseOnDrop {
        allow_exit: std::path::PathBuf,
        allow_remove: std::path::PathBuf,
        events_file: std::path::PathBuf,
        stop_fd: Arc<OwnedFd>,
        owner_tx: mpsc::Sender<OwnerMessage>,
        id2: JobId,
        watch_done: mpsc::Receiver<()>,
        owner_done: mpsc::Receiver<()>,
        guard_done: mpsc::Receiver<()>,
        watch_thread: Option<thread::JoinHandle<()>>,
        owner_thread: Option<thread::JoinHandle<()>>,
    }
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let _ = fs::write(&self.allow_exit, "");
            let _ = fs::write(&self.allow_remove, "");
            let _ = fs::write(&self.events_file, "populated 0\nfrozen 0\n");
            let _ = rustix::io::write(&self.stop_fd, &1u64.to_ne_bytes());
            let _ = self.owner_tx.send(OwnerMessage::WorkerDied(self.id2));
            let _ = self.owner_tx.send(OwnerMessage::ServiceStop);
            if matches!(
                self.watch_done.recv_timeout(TIMEOUT),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ) && let Some(t) = self.watch_thread.take()
            {
                let _ = t.join();
            }
            if matches!(
                self.owner_done.recv_timeout(TIMEOUT),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ) && let Some(t) = self.owner_thread.take()
            {
                let _ = t.join();
            }
            let _ = self.guard_done.recv_timeout(TIMEOUT);
        }
    }

    let real_cgroup = current_cgroup_path().expect("current cgroup");
    let dir = tempfile::tempdir().unwrap();
    let (ready, got_term, allow_exit, allow_remove) = (
        dir.path().join("ready"),
        dir.path().join("got-term"),
        dir.path().join("allow-exit"),
        dir.path().join("allow-remove"),
    );
    let guard_body = format!(
        "printf 'ready locked=false psi=ok\\n'\n\
         while IFS= read -r l; do case \"$l\" in\n\
           add\\ *) printf 'paused %s\\n' \"$(printf '%s' \"$l\" | awk '{{print $2}}')\" ;;\n\
           remove\\ *) n=0; while [ ! -f '{}' ] && [ $n -lt 500 ]; do sleep 0.01; n=$((n+1)); done; printf 'removed %s\\n' \"${{l#remove }}\" ;;\n\
         esac; done",
        allow_remove.display()
    );
    let GuardedOwner {
        owner_tx,
        sampler_rx,
        guard_handle,
        health: _,
        owner_thread,
        owner_done,
        guard_done,
    } = spawn_guarded_owner(dir.path(), &guard_body);
    let uuid = Uuid::new_v4();
    let cg_dir = dir.path().join(real_cgroup.trim_start_matches('/'));
    fs::create_dir_all(&cg_dir).unwrap();
    let events_file = cg_dir.join("cgroup.events");
    let freeze_file = cg_dir.join("cgroup.freeze");
    fs::write(&events_file, "populated 1\nfrozen 0\n").unwrap();
    fs::write(&freeze_file, "1").unwrap();
    fs::write(cg_dir.join("cgroup.kill"), "").unwrap();
    let child = Command::new("sh")
        .args([
            "-c",
            "trap 'touch \"$1\"' TERM; touch \"$2\"; n=0; while [ ! -f \"$3\" ] && [ $n -lt 1000 ]; do sleep 0.01; n=$((n+1)); done; exit 0",
            "_",
        ])
        .arg(&got_term)
        .arg(&ready)
        .arg(&allow_exit)
        .spawn()
        .unwrap();
    let pid = child.id();
    let wait_ready = Instant::now() + TIMEOUT;
    while !ready.exists() && Instant::now() < wait_ready {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(ready.exists(), "child did not reach ready state");
    fs::write(cg_dir.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let cgroup = Arc::new(JobCgroup::open_at(dir.path(), &real_cgroup).unwrap());
    let pidfd = Arc::new(
        pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap(),
    );
    let stop_fd = Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).unwrap());

    let (id, job_rx) = submit_job_with_disconnect(&owner_tx, 1, uuid, 16, 0, "/user.slice", true);
    let sgen = recv_sample_gen(&sampler_rx);
    send_sample(
        &owner_tx,
        sgen,
        make_memory_sample("/user.slice", 128, None, 0),
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::PrepareScope { .. }
    ));
    owner_tx
        .send(OwnerMessage::ScopePrepared(Box::new(
            PreparedScopePayload {
                id,
                live: ScopeInfo {
                    scope: real_cgroup.clone(),
                    pid,
                    start_ticks: 1,
                },
                boundary: Boundary::inherited(real_cgroup, true),
                cgroup: Arc::clone(&cgroup),
                pidfd: Arc::clone(&pidfd),
                stop_fd: Some(Arc::clone(&stop_fd)),
            },
        )))
        .unwrap();
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::SaveReceipt {
            phase: SavePhase::Uncollected,
            ..
        }
    ));
    owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Uncollected,
            result: Ok(()),
        })
        .unwrap();
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Notify(ClientNotice::Admitted(_))
    ));
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::ReleaseGo
    ));
    owner_tx.send(OwnerMessage::LaunchStarted(id)).unwrap();
    let JobCommand::WatchPidfd { lifecycle } = job_rx.recv_timeout(TIMEOUT).unwrap() else {
        panic!("expected WatchPidfd");
    };
    let diag = job_rx.recv_timeout(TIMEOUT).unwrap();
    assert!(matches!(diag, JobCommand::Diagnostic(m) if m.contains("Paused")));

    let (id2, rx2) = submit_job(&owner_tx, 2, Uuid::new_v4(), 16, 10_000, "/user.slice");
    let g = recv_sample_gen(&sampler_rx);
    send_sample(
        &owner_tx,
        g,
        make_memory_sample("/user.slice", 128, None, 0),
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        rx2.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Queued(_)
    ));
    assert!(raw_status_holds(&owner_tx, 10).contains(&HoldRecord::MemoryGuard));

    let (watch_done_tx, watch_done_rx) = mpsc::sync_channel::<()>(0);
    let w_owner = owner_tx.clone();
    let w_guard = guard_handle.clone();
    let w_cgroup = Arc::clone(&cgroup);
    let w_pidfd = Arc::clone(&pidfd);
    let w_stop_fd = Arc::clone(&stop_fd);
    let watch_thread = thread::spawn(move || {
        let mut pending = VecDeque::new();
        let mut announce = |_: crate::linux::RunNotice<'_>| {};
        let mut disconnect_sent = false;
        let _ = watch_running_job(
            Path::new("unused"),
            id,
            uuid,
            ConnId(1),
            child,
            &w_pidfd,
            &w_cgroup,
            &w_stop_fd,
            None,
            &mut disconnect_sent,
            Some(&w_guard),
            &lifecycle,
            &job_rx,
            &w_owner,
            None,
            &mut pending,
            &mut announce,
        );
        drop(watch_done_tx);
    });

    let mut cleanup = ReleaseOnDrop {
        allow_exit: allow_exit.clone(),
        allow_remove: allow_remove.clone(),
        events_file: events_file.clone(),
        stop_fd: Arc::clone(&stop_fd),
        owner_tx: owner_tx.clone(),
        id2,
        watch_done: watch_done_rx,
        owner_done,
        guard_done,
        watch_thread: Some(watch_thread),
        owner_thread: Some(owner_thread),
    };

    owner_tx
        .send(OwnerMessage::ClientDisconnected(ConnId(1)))
        .unwrap();
    let term_dl = Instant::now() + Duration::from_secs(3);
    while !got_term.exists() && Instant::now() < term_dl {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        got_term.exists(),
        "disconnect did not send SIGTERM after timeout"
    );
    assert_eq!(fs::read_to_string(&freeze_file).unwrap(), "0");

    // While the job is still alive and populated 1 and removed has not arrived,
    // the memory_guard hold must clear once SIGTERM has been sent.
    let mut seq = 11u64;
    let hold_dl = Instant::now() + Duration::from_secs(1);
    while raw_status_holds(&owner_tx, seq).contains(&HoldRecord::MemoryGuard)
        && Instant::now() < hold_dl
    {
        seq += 1;
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !raw_status_holds(&owner_tx, seq + 1).contains(&HoldRecord::MemoryGuard),
        "memory_guard hold stayed active after disconnect stop signal"
    );

    let g2 = recv_sample_gen(&sampler_rx);
    send_sample(
        &owner_tx,
        g2,
        make_memory_sample("/user.slice", 128, None, 0),
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        rx2.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::PrepareScope { .. }
    ));

    let _ = fs::write(&allow_exit, "");
    let _ = fs::write(&allow_remove, "");
    let _ = fs::write(&events_file, "populated 0\nfrozen 0\n");
    let _ = rustix::io::write(&stop_fd, &1u64.to_ne_bytes());
    let _ = owner_tx.send(OwnerMessage::WorkerDied(id2));
    let _ = owner_tx.send(OwnerMessage::ServiceStop);
    drop(owner_tx);
    let disc = Err(mpsc::RecvTimeoutError::Disconnected);
    assert_eq!(cleanup.watch_done.recv_timeout(TIMEOUT), disc);
    cleanup.watch_thread.take().unwrap().join().unwrap();
    // The owner may have seen the job end before the stop. It then waits for
    // the final receipt, which no worker saves in this test.
    let _ = cleanup.owner_tx.send(OwnerMessage::ReceiptSaved {
        id,
        phase: SavePhase::Final,
        result: Ok(()),
    });
    assert_eq!(cleanup.owner_done.recv_timeout(TIMEOUT), disc);
    cleanup.owner_thread.take().unwrap().join().unwrap();
    assert_eq!(cleanup.guard_done.recv_timeout(TIMEOUT), disc);
    drop(cleanup);
}

fn cancel_queued_job(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    reply_id: u64,
    id: JobId,
    rx: &mpsc::Receiver<JobCommand>,
) {
    let (cancel_tx, cancel_rx) = mpsc::channel();
    owner_tx
        .send(OwnerMessage::CancelRequested {
            reply: ReplyId(reply_id),
            id,
            when: ANY_JOB,
            boot_ns: boottime_nanos(),
            host: "test-host".to_owned(),
            actor: 1000,
            now_ms: 5_000,
            control_tx: cancel_tx,
        })
        .expect("cancel job");
    assert!(matches!(
        rx.recv_timeout(TIMEOUT).expect("save cancel receipt"),
        JobCommand::SaveReceipt {
            phase: SavePhase::Final,
            ..
        }
    ));
    owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Final,
            result: Ok(()),
        })
        .expect("receipt saved");
    assert!(matches!(
        cancel_rx.recv_timeout(TIMEOUT).expect("cancel reply"),
        ControlAction::CancelDone(Ok(_))
    ));
}

#[test]
fn queued_after_earlier_sample_shows_fresh_details_in_status() {
    use crate::view::WorkloadState;

    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().expect("tempdir");
    let cgroup = "/user.slice/test-slice.slice";
    let (_rx1, _stop1) = drive_job_to_running(
        &mock,
        fake_root.path(),
        1,
        Uuid::new_v4(),
        80,
        "/user.slice/cede-q1.scope",
    );

    // Submit right after sample 1: stays pending until its own sample arrives.
    let (uuid2, uuid3) = (Uuid::new_v4(), Uuid::new_v4());
    let (id2, rx2) = submit_job(&mock.runtime.owner_tx, 2, uuid2, 80, 10_000, cgroup);
    assert_eq!(raw_status(&mock.runtime.owner_tx, 1).1.len(), 1);
    let gen2 = recv_sample_gen(&mock.sampler_rx);
    send_sample_at(
        &mock.runtime.owner_tx,
        gen2,
        make_memory_sample(cgroup, 128, None, 24),
        true,
        2_000,
        boottime_nanos(),
    );
    let JobCommand::Queued(ann2) = rx2.recv_timeout(TIMEOUT).expect("queued 2") else {
        panic!("expected Queued for job 2");
    };
    assert_eq!(ann2.reason, WaitReason::Memory);
    assert!(ann2.binding_limit.is_some());

    // Without any extra sample, status and inspect report full details from sample 2.
    let (total_reserved, workloads) = raw_status(&mock.runtime.owner_tx, 2);
    assert_eq!(total_reserved, 80 * MIB);
    let (v2, refresh2) = workloads.iter().find(|(w, _)| w.id == uuid2).expect("j2");
    assert!(*refresh2 && v2.state == WorkloadState::Queued && v2.stale);
    assert_eq!(v2.enforced_limits.len(), 1);
    let q2 = v2.queue.as_ref().expect("queue details for job 2");
    assert_eq!(
        (q2.reason, q2.queue_position, q2.wait_ms),
        (WaitReason::Memory, 1, 10_000)
    );
    assert_eq!(q2.deadline_unix_ms, q2.queued_at_unix_ms + 10_000);
    assert_eq!(
        (q2.sampled_at_unix_ms, q2.reserved_bytes, q2.headroom_bytes),
        (2_000, 80 * MIB, 24 * MIB)
    );
    let (insp2, _) = raw_inspect(&mock.runtime.owner_tx, 3, id2).expect("inspect 2");
    assert_eq!(
        insp2.snapshot.as_ref().expect("snap").sampled_at_unix_ms,
        2_000
    );
    assert_eq!(
        insp2.view.queue.as_ref().expect("q2").headroom_bytes,
        24 * MIB
    );

    // Sample 3 refreshes both queued entries; cancelling job 2 shifts job 3 immediately.
    let (_id3, rx3) = submit_job(&mock.runtime.owner_tx, 3, uuid3, 80, 10_000, cgroup);
    let gen3 = recv_sample_gen(&mock.sampler_rx);
    send_sample_at(
        &mock.runtime.owner_tx,
        gen3,
        make_memory_sample(cgroup, 128, None, 32),
        true,
        3_000,
        boottime_nanos(),
    );
    assert!(matches!(
        rx3.recv_timeout(TIMEOUT).expect("q3"),
        JobCommand::Queued(_)
    ));
    let (_, after_s3) = raw_status(&mock.runtime.owner_tx, 4);
    for (uid, pos) in [(uuid2, 1usize), (uuid3, 2usize)] {
        let q = after_s3
            .iter()
            .find(|(w, _)| w.id == uid)
            .expect("q")
            .0
            .queue
            .as_ref()
            .expect("qv");
        assert_eq!(
            (q.queue_position, q.sampled_at_unix_ms, q.headroom_bytes),
            (pos, 3_000, 16 * MIB)
        );
    }
    cancel_queued_job(&mock.runtime.owner_tx, 5, id2, &rx2);
    let (_, after_cancel) = raw_status(&mock.runtime.owner_tx, 6);
    let q3 = after_cancel
        .iter()
        .find(|(w, _)| w.id == uuid3)
        .expect("j3")
        .0
        .queue
        .as_ref()
        .expect("q3");
    assert_eq!(
        (q3.queue_position, q3.sampled_at_unix_ms, q3.headroom_bytes),
        (1, 3_000, 16 * MIB)
    );
}

#[test]
fn service_stop_aborts_waiter_leaves_running_job_and_exits_cleanly() {
    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().expect("tempdir");
    let (running_rx, running_stop_fd) = drive_job_to_running(
        &mock,
        fake_root.path(),
        1,
        Uuid::new_v4(),
        80,
        "/user.slice/cede-stop-running.scope",
    );
    let (waiter_id, waiter_rx) = submit_job(
        &mock.runtime.owner_tx,
        2,
        Uuid::new_v4(),
        80,
        10_000,
        "/user.slice/test-slice.slice",
    );
    let sample_gen = recv_sample_gen(&mock.sampler_rx);
    send_sample(
        &mock.runtime.owner_tx,
        sample_gen,
        make_memory_sample("/user.slice/test-slice.slice", 128, None, 8),
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        waiter_rx.recv_timeout(TIMEOUT).expect("queued"),
        JobCommand::Queued(_)
    ));

    mock.runtime.request_stop();
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = waiter_rx.recv_timeout(TIMEOUT).expect("save aborted")
    else {
        panic!("expected final SaveReceipt for aborted waiter");
    };
    assert_eq!(
        receipt.outcome,
        ReceiptOutcome::Deferred {
            reason: Reason::Aborted
        }
    );
    assert_eq!(
        receipt.wait.as_ref().map(|w| w.resolution),
        Some(WaitResolution::Aborted)
    );
    assert!(!mock.runtime.is_exiting());

    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id: waiter_id,
            phase: SavePhase::Final,
            result: Ok(()),
        })
        .expect("receipt saved");
    assert!(matches!(
        waiter_rx.recv_timeout(TIMEOUT).expect("finished"),
        JobCommand::Notify(ClientNotice::Finished(_, cede::scheduler::Outcome::Aborted))
    ));
    assert!(matches!(
        waiter_rx.recv_timeout(TIMEOUT).expect("done"),
        JobCommand::JobDone { error_detail: Some(msg) }
            if msg == "The service is stopping. Nothing started."
    ));
    assert!(wait_for_fd_readable(mock.runtime.shutdown_fd(), TIMEOUT));
    assert!(mock.runtime.is_exiting() && mock.runtime.fatal_error().is_none());
    let id = uuid::Uuid::from_u128(1);
    for error in [
        mock.runtime.cancel(id, ANY_JOB, "host", 0, 0).err(),
        mock.runtime.find_active(id, "host", 0, 0).err(),
        mock.runtime.snapshot("host", 0, 0).err(),
    ] {
        let text = format!("{:#}", error.expect("the service is stopping"));
        assert!(!text.contains("Nothing started"), "{text}");
    }
    assert!(wait_for_fd_readable(&running_stop_fd, TIMEOUT));
    assert!(matches!(
        running_rx.recv_timeout(TIMEOUT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
}

#[test]
fn self_exit_before_disconnect_sigterm_never_marks_stopped_on_disconnect() {
    let real_cgroup = current_cgroup_path().expect("current cgroup");
    let fake_root = tempfile::tempdir().expect("fake root");
    let cg_dir = fake_root.path().join(real_cgroup.trim_start_matches('/'));
    fs::create_dir_all(&cg_dir).expect("create fake cgroup dir");
    let events_file = cg_dir.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 0\n").expect("events");
    fs::write(cg_dir.join("cgroup.kill"), "").expect("kill");

    let child = Command::new("sh")
        .args(["-c", "exit 0"])
        .spawn()
        .expect("spawn fast child");
    let child_pid = child.id();
    fs::write(cg_dir.join("cgroup.procs"), format!("{child_pid}\n")).expect("procs");
    let cgroup = JobCgroup::open_at(fake_root.path(), &real_cgroup).expect("open fake cgroup");
    let pidfd = pidfd_open(
        Pid::from_raw(i32::try_from(child_pid).expect("pid")).expect("nonzero"),
        PidfdFlags::empty(),
    )
    .expect("pidfd_open");
    // Wait until the fast child has actually exited before watch_running_job starts,
    // while passing an already-closed client socket AND initial disconnect teardown.
    assert!(wait_for_fd_readable(&pidfd, TIMEOUT));
    let (client_end, server_end) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .expect("socketpair");
    drop(client_end);

    let stop_fd =
        Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd"));
    let (_job_tx, job_rx) = mpsc::channel();
    let (owner_tx, owner_rx) = mpsc::channel();
    let stop_driver = Arc::clone(&stop_fd);
    let watcher = thread::spawn(move || {
        let mut saw_disconnect_stopped = None;
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            if let Ok(msg) = owner_rx.recv_timeout(Duration::from_millis(50)) {
                match msg {
                    OwnerMessage::JobExited {
                        disconnect_stopped_at_reap,
                        owner_cancelled_at_reap,
                        ..
                    } => {
                        assert!(!owner_cancelled_at_reap);
                        saw_disconnect_stopped = Some(disconnect_stopped_at_reap);
                        fs::write(&events_file, "populated 0\nfrozen 0\n").expect("empty");
                        let _ = rustix::io::write(&stop_driver, &1u64.to_ne_bytes());
                    }
                    OwnerMessage::ScopeTornDown(_) => break,
                    _ => {}
                }
            }
        }
        saw_disconnect_stopped
    });

    let mut pending = VecDeque::new();
    let mut announce = |_: crate::linux::RunNotice<'_>| {};
    let lifecycle = CancelExitLifecycle::new();
    let mut disconnect_sent = false;
    assert!(
        watch_running_job(
            Path::new("unused"),
            JobId(1),
            Uuid::from_u128(1),
            ConnId(1),
            child,
            &pidfd,
            &cgroup,
            &stop_fd,
            Some(&server_end),
            &mut disconnect_sent,
            None,
            &lifecycle,
            &job_rx,
            &owner_tx,
            Some((true, true)),
            &mut pending,
            &mut announce,
        )
        .is_ok(),
        "watch finished"
    );
    assert_eq!(
        watcher.join().expect("watcher"),
        Some(false),
        "a child that already exited by itself must never be recorded as stopped on disconnect"
    );
}

#[test]
fn disconnect_before_launch_records_stopped_on_disconnect_launch_failed() {
    let mock = start_mock_runtime();
    let sample_cgroup = "/user.slice/test-slice.slice";
    let pre_uuid = Uuid::new_v4();
    let (pre_id, pre_rx) = submit_job_with_disconnect(
        &mock.runtime.owner_tx,
        10,
        pre_uuid,
        16,
        0,
        sample_cgroup,
        true,
    );
    let gen0 = recv_sample_gen(&mock.sampler_rx);
    send_sample(
        &mock.runtime.owner_tx,
        gen0,
        make_memory_sample(sample_cgroup, 128, None, 8),
        true,
        boottime_nanos(),
    );
    assert!(matches!(
        pre_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::PrepareScope { .. }
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ClientDisconnected(ConnId(10)))
        .unwrap();
    assert!(matches!(
        pre_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::AbortScope
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::LaunchFailed {
            id: pre_id,
            scope: None,
            message: "The client disconnected before launch. Nothing started.".to_owned(),
        })
        .unwrap();
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = pre_rx.recv_timeout(TIMEOUT).unwrap()
    else {
        panic!("expected Final receipt for pre-launch disconnect");
    };
    assert_eq!(receipt.outcome, ReceiptOutcome::LaunchFailed);
    assert!(receipt.stopped_on_disconnect);
    assert!(receipt.termination.is_none());
    receipt.validate(receipt.id).unwrap();
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id: pre_id,
            phase: SavePhase::Final,
            result: Ok(()),
        })
        .unwrap();
}

#[test]
fn disconnect_during_running_sets_stopped_on_disconnect_and_oom_still_wins() {
    use crate::receipt::{Termination, TerminationCause};
    use cede::scheduler::ExitOutcome;

    let mock = start_mock_runtime();
    let fake_root = tempfile::tempdir().unwrap();
    for (with_oom, expect_disc) in [(false, true), (true, false)] {
        let uuid = Uuid::new_v4();
        let id = JobId(uuid.as_u128());
        let conn = if with_oom { 12 } else { 11 };
        let scope = format!("/user.slice/test-slice.slice/cede-disc-{conn}.scope");
        let (job_rx, _stop, lifecycle) = drive_job_to_running_with_disconnect(
            &mock,
            fake_root.path(),
            conn,
            uuid,
            16,
            &scope,
            true,
        );
        mock.runtime
            .owner_tx
            .send(OwnerMessage::ClientDisconnected(ConnId(conn)))
            .unwrap();
        assert!(matches!(
            job_rx.recv_timeout(TIMEOUT).unwrap(),
            JobCommand::Teardown {
                sigterm: true,
                disconnect: true
            }
        ));
        assert!(
            !lifecycle.is_owner_cancelled(),
            "client disconnect must not claim owner cancellation"
        );
        let mem_term = with_oom
            .then(|| Termination::limit(TerminationCause::JobLimit, Some(scope), Some(16 * MIB)));
        mock.runtime
            .owner_tx
            .send(OwnerMessage::JobExited {
                id,
                outcome: ExitOutcome::Signaled(if with_oom { 9 } else { 15 }),
                termination: mem_term.clone(),
                owner_cancelled_at_reap: false,
                disconnect_stopped_at_reap: true,
                guard_unknown: false,
            })
            .unwrap();
        mock.runtime
            .owner_tx
            .send(OwnerMessage::ScopeTornDown(id))
            .unwrap();
        let JobCommand::SaveReceipt {
            phase: SavePhase::Final,
            receipt,
            ..
        } = job_rx.recv_timeout(TIMEOUT).unwrap()
        else {
            panic!("expected Final receipt");
        };
        assert_eq!(receipt.stopped_on_disconnect, expect_disc);
        assert_eq!(receipt.termination, mem_term);
        receipt.validate(receipt.id).unwrap();
        mock.runtime
            .owner_tx
            .send(OwnerMessage::ReceiptSaved {
                id,
                phase: SavePhase::Final,
                result: Ok(()),
            })
            .unwrap();
    }
}

fn prepare_and_verify_admission_receipt(
    fake_root: &Path,
    slice: &str,
    req_mib: u64,
    limit_bytes: Option<NonZeroU64>,
    wait_ms: u64,
) -> (Uuid, crate::receipt::Receipt) {
    let mock = start_mock_runtime();
    let (uuid, (job_tx, job_rx)) = (Uuid::new_v4(), mpsc::channel());
    let (id, scope) = (JobId(uuid.as_u128()), format!("{slice}/cede-{uuid}.scope"));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::Submit {
            connection_id: ConnId(1),
            id,
            uuid,
            requested_bytes: NonZeroU64::new(req_mib * MIB).unwrap(),
            limit_bytes,
            wait_ms,
            stop_on_disconnect: false,
            caller_cgroup: slice.to_owned(),
            ancestors: Vec::new(),
            work_dir: None,
            stop_fd: None,
            key: None,
            label: None,
            vm: false,
            job_tx,
        })
        .unwrap();
    let g = recv_sample_gen(&mock.sampler_rx);
    send_sample_at(
        &mock.runtime.owner_tx,
        g,
        make_memory_sample(slice, 128, None, 40),
        true,
        1_234,
        boottime_nanos(),
    );
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::PrepareScope { .. }
    ));
    let boundary = limit_bytes.map_or_else(
        || Boundary::inherited(scope.clone(), false),
        |limit| Boundary::created_scope(scope.clone(), limit),
    );
    let payload = PreparedScopePayload {
        id,
        live: ScopeInfo {
            scope: scope.clone(),
            pid: 4242,
            start_ticks: 99,
        },
        boundary,
        cgroup: make_fake_empty_cgroup(fake_root, &scope),
        pidfd: Arc::new(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).unwrap()),
        stop_fd: None,
    };
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ScopePrepared(Box::new(payload)))
        .unwrap();
    let JobCommand::SaveReceipt {
        phase: SavePhase::Uncollected,
        receipt,
        ..
    } = job_rx.recv_timeout(TIMEOUT).unwrap()
    else {
        panic!("expected Uncollected SaveReceipt");
    };
    mock.runtime
        .owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Uncollected,
            result: Ok(()),
        })
        .unwrap();
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Notify(ClientNotice::Admitted(_))
    ));
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::ReleaseGo
    ));
    mock.runtime
        .owner_tx
        .send(OwnerMessage::LaunchStarted(id))
        .unwrap();
    assert!(matches!(
        job_rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::WatchPidfd { .. }
    ));
    (uuid, *receipt)
}

#[test]
fn admitted_service_job_starts_and_saves_admission_reading_when_late_reading_is_short() {
    use crate::receipt::BoundaryKind;

    let (fake_root, slice) = (tempfile::tempdir().unwrap(), "/user.slice/test-slice.slice");
    let cases = [
        (80u64, None, 3_600_000u64, BoundaryKind::InheritedCgroup),
        (
            32u64,
            NonZeroU64::new(32 * MIB),
            0u64,
            BoundaryKind::CreatedScope,
        ),
    ];
    for (req_mib, limit_bytes, wait_ms, want_kind) in cases {
        let (uuid, receipt) = prepare_and_verify_admission_receipt(
            fake_root.path(),
            slice,
            req_mib,
            limit_bytes,
            wait_ms,
        );
        assert_eq!(
            (receipt.sampled_at_unix_ms, receipt.memory.headroom_bytes),
            (1_234, 88 * MIB)
        );
        assert_eq!(receipt.boundary.as_ref().map(|b| b.kind), Some(want_kind));
        assert_eq!(receipt.memory.limits.len(), 1);
        assert_eq!(receipt.memory.limits[0].path, slice);
        if let Some(limit) = limit_bytes {
            let scope = format!("{slice}/cede-{uuid}.scope");
            let static_limit = receipt.memory.static_limit.as_ref().expect("static_limit");
            assert_eq!(static_limit.path.as_deref(), Some(scope.as_str()));
            assert_eq!(static_limit.limit_bytes, limit.get());
        }
        receipt.validate(uuid).unwrap();
    }
}

fn finish_running_job(
    owner_tx: &mpsc::Sender<OwnerMessage>,
    id: JobId,
    rx: &mpsc::Receiver<JobCommand>,
) {
    owner_tx
        .send(OwnerMessage::JobExited {
            id,
            outcome: cede::scheduler::ExitOutcome::Exited(0),
            termination: None,
            owner_cancelled_at_reap: false,
            disconnect_stopped_at_reap: false,
            guard_unknown: false,
        })
        .unwrap();
    assert!(matches!(
        rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Teardown { .. }
    ));
    owner_tx.send(OwnerMessage::ScopeTornDown(id)).unwrap();
    assert!(matches!(
        rx.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::SaveReceipt {
            phase: SavePhase::Final,
            ..
        }
    ));
    owner_tx
        .send(OwnerMessage::ReceiptSaved {
            id,
            phase: SavePhase::Final,
            result: Ok(()),
        })
        .unwrap();
}

#[test]
fn queued_tightened_fixed_limit_pairs_late_reading_with_live_reservations() {
    let (mock, fake_root) = (start_mock_runtime(), tempfile::tempdir().unwrap());
    let slice = "/user.slice/test-slice.slice";
    let (uuid_a, uuid_b) = (Uuid::new_v4(), Uuid::new_v4());
    let id_a = JobId(uuid_a.as_u128());

    let (rx_a, _stop_a, _) = drive_job_to_running_with_disconnect(
        &mock,
        fake_root.path(),
        1,
        uuid_a,
        40,
        &format!("{slice}/cede-{uuid_a}.scope"),
        false,
    );
    let (_, rx_b) = submit_job(&mock.runtime.owner_tx, 2, uuid_b, 32, 10_000, slice);
    let gen_b = recv_sample_gen(&mock.sampler_rx);
    send_sample_at(
        &mock.runtime.owner_tx,
        gen_b,
        make_memory_sample(slice, 128, None, 72),
        true,
        1_000,
        boottime_nanos(),
    );
    assert!(matches!(
        rx_b.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::Queued(_)
    ));
    finish_running_job(&mock.runtime.owner_tx, id_a, &rx_a);
    let gen_tight = recv_sample_gen(&mock.sampler_rx);
    send_sample_at(
        &mock.runtime.owner_tx,
        gen_tight,
        make_memory_sample(slice, 24, None, 4),
        true,
        2_000,
        boottime_nanos(),
    );
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = rx_b.recv_timeout(TIMEOUT).unwrap()
    else {
        panic!("expected Final deferred receipt for B");
    };
    assert_eq!(
        receipt.outcome,
        ReceiptOutcome::Deferred {
            reason: Reason::Memory
        }
    );
    assert_eq!(
        (
            receipt.sampled_at_unix_ms,
            receipt.memory.inherited_limit,
            receipt.memory.reserved_bytes
        ),
        (2_000, 24 * MIB, 0)
    );
    receipt.validate(uuid_b).unwrap();
}

#[test]
fn admitted_tightened_fixed_limit_keeps_admission_reading_and_reservation() {
    let (mock, fake_root) = (start_mock_runtime(), tempfile::tempdir().unwrap());
    let slice = "/user.slice/test-slice.slice";
    let (uuid_a, uuid_b) = (Uuid::new_v4(), Uuid::new_v4());
    let (id_a, id_b) = (JobId(uuid_a.as_u128()), JobId(uuid_b.as_u128()));

    let (rx_a, _stop_a, _) = drive_job_to_running_with_disconnect(
        &mock,
        fake_root.path(),
        1,
        uuid_a,
        40,
        &format!("{slice}/cede-{uuid_a}.scope"),
        false,
    );
    let (_, rx_b) = submit_job(&mock.runtime.owner_tx, 2, uuid_b, 32, 0, slice);
    let gen_b = recv_sample_gen(&mock.sampler_rx);
    send_sample_at(
        &mock.runtime.owner_tx,
        gen_b,
        make_memory_sample(slice, 128, None, 8),
        true,
        3_000,
        boottime_nanos(),
    );
    assert!(matches!(
        rx_b.recv_timeout(TIMEOUT).unwrap(),
        JobCommand::PrepareScope { .. }
    ));
    finish_running_job(&mock.runtime.owner_tx, id_a, &rx_a);
    mock.runtime
        .owner_tx
        .send(OwnerMessage::LaunchFailed {
            id: id_b,
            scope: None,
            message: "The request exceeds memory.max at 24 MiB before launch.".to_owned(),
        })
        .unwrap();
    let JobCommand::SaveReceipt {
        phase: SavePhase::Final,
        receipt,
        ..
    } = rx_b.recv_timeout(TIMEOUT).unwrap()
    else {
        panic!("expected Final launch_failed receipt for B");
    };
    assert_eq!(receipt.outcome, ReceiptOutcome::LaunchFailed);
    assert_eq!(
        (
            receipt.sampled_at_unix_ms,
            receipt.memory.inherited_limit,
            receipt.memory.reserved_bytes
        ),
        (3_000, 128 * MIB, 40 * MIB)
    );
    receipt.validate(uuid_b).unwrap();
}

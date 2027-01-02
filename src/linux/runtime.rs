//! Single-owner scheduler runtime split into owner loop, connection side, presentation, and sampler.
mod cleanup;
mod connection;
mod guard;
#[cfg(test)]
mod ordering_tests;
mod owner;
mod parking;
mod present;
mod sampler;
#[cfg(test)]
mod tests;

use super::{
    LaunchSpec, MemorySample, PinnedDir, RunNotice,
    caller::Caller,
    cgroup::JobCgroup,
    host::{DiskProber, HostObservation, read_host_observation, read_jobs_pressure},
    hostname,
    process::ancestor_identities,
    work_group::WorkGroup,
    workload::{InspectReply, QueueAnnouncement, live_limits, refresh_view_limits},
};
use crate::{
    job_key::JobKey,
    receipt::{
        Boundary, HoldRecord, PeakUsage, Receipt, Reserved as ReceiptReserved, Termination,
        find_key,
    },
    view::{CancelReport, GuardHealth, HostChecks, WorkloadView},
};
use anyhow::{Context, Result, ensure};
use cede::scheduler::{
    ClientNotice, ConnId, ExitOutcome, JobId, QueryKind, ReplyId, Sample, SavePhase,
    SchedulerConfig, ScopeInfo,
};
use rustix::{
    event::{EventfdFlags, eventfd},
    process::getuid,
    time::{ClockId, clock_gettime},
};
use std::{
    collections::BTreeMap,
    fs::File,
    num::NonZeroU64,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use uuid::Uuid;

/// What must hold for a job before the service cancels it.
#[derive(Clone, Copy)]
pub enum CancelIf {
    Identity {
        pid: Option<u32>,
        start_ticks: Option<u64>,
    },
    Waiting,
}

/// A key that no job has. Until this is gone, no other request can claim a key.
pub struct ClaimedKey<'a> {
    key: JobKey,
    _lock: MutexGuard<'a, ()>,
}

pub enum KeyClaim<'a> {
    Free(ClaimedKey<'a>),
    /// This job already runs, or ran, the same request.
    HeldBy(Uuid),
}

pub(super) enum ActiveKey {
    /// Cede may still reject this request, and then it leaves no receipt.
    Undecided,
    Job {
        id: Uuid,
        key: JobKey,
        /// The caller runs inside that job, so waiting for it would never end.
        caller_inside: bool,
    },
}

pub struct AdoptedJob {
    pub receipt: Receipt,
    pub cgroup: Arc<JobCgroup>,
}

struct StartupAdoption {
    pub jobs: Vec<(AdoptedJob, Arc<cleanup::AdoptedSaver>)>,
    pub guard: Option<guard::GuardHandle>,
    pub initial_guard_health: Option<GuardHealth>,
    pub shared_guard_health: Arc<Mutex<Option<GuardHealth>>>,
    pub ready_tx: mpsc::SyncSender<()>,
}

pub(super) struct ScopeTarget {
    pub id: JobId,
    pub pid: u32,
    pub start_ticks: u64,
}

pub(super) type DiskTarget = (JobId, Arc<PinnedDir>, PathBuf);

pub(super) enum SamplerMessage {
    AdoptSlot(File),
    Read {
        sample_gen: u64,
        targets: Vec<ScopeTarget>,
        disk_targets: Vec<DiskTarget>,
    },
    ReleaseSlot {
        hold_id: u64,
    },
    #[cfg(test)]
    PanicForTest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifecycleState {
    Active,
    OwnerCancelled,
    ExitCollected,
}

pub(super) enum CollectOutcome<T> {
    Pending,
    Collected { value: T, owner_cancelled: bool },
    Failed { owner_cancelled: bool },
}

#[cfg(test)]
struct LifecycleTestHooks {
    before_claim_owner_cancel: Option<mpsc::Sender<()>>,
    after_claim_owner_cancel: Option<mpsc::Sender<bool>>,
    after_reap: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
}

#[cfg(test)]
impl LifecycleTestHooks {
    const fn new() -> Self {
        Self {
            before_claim_owner_cancel: None,
            after_claim_owner_cancel: None,
            after_reap: None,
        }
    }
}

/// Serializes owner cancellation acceptance against nonblocking child reap and
/// exit collection so a late cancellation arriving after the reap cannot claim
/// `owner_cancel` or persist a `.cancel` marker that recovery would trust.
pub(super) struct CancelExitLifecycle {
    state: Mutex<LifecycleState>,
    #[cfg(test)]
    hooks: Mutex<LifecycleTestHooks>,
}

impl Default for CancelExitLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelExitLifecycle {
    pub(super) const fn new() -> Self {
        Self {
            state: Mutex::new(LifecycleState::Active),
            #[cfg(test)]
            hooks: Mutex::new(LifecycleTestHooks::new()),
        }
    }

    #[cfg(test)]
    pub(super) fn on_before_claim_owner_cancel(&self, tx: mpsc::Sender<()>) {
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .before_claim_owner_cancel = Some(tx);
    }

    #[cfg(test)]
    pub(super) fn on_after_claim_owner_cancel(&self, tx: mpsc::Sender<bool>) {
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .after_claim_owner_cancel = Some(tx);
    }

    #[cfg(test)]
    pub(super) fn pause_after_next_reap(
        &self,
        reaped_tx: mpsc::Sender<()>,
        release_rx: mpsc::Receiver<()>,
    ) {
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .after_reap = Some((reaped_tx, release_rx));
    }

    #[cfg(test)]
    fn run_after_reap_hook(&self) {
        let hook = self
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .after_reap
            .take();
        if let Some((reaped_tx, release_rx)) = hook {
            let _ = reaped_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }
    }

    /// Claim owner cancellation before exit collection. Returns `true` if
    /// owner cancellation owns the lifecycle (newly claimed or already
    /// owner-cancelled), or `false` if exit collection already won.
    pub(super) fn claim_owner_cancel(&self) -> bool {
        #[cfg(test)]
        if let Some(tx) = self
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .before_claim_owner_cancel
            .clone()
        {
            let _ = tx.send(());
        }
        let claimed = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match *state {
                LifecycleState::Active => {
                    *state = LifecycleState::OwnerCancelled;
                    true
                }
                LifecycleState::OwnerCancelled => true,
                LifecycleState::ExitCollected => false,
            }
        };
        #[cfg(test)]
        if let Some(tx) = self
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .after_claim_owner_cancel
            .clone()
        {
            let _ = tx.send(claimed);
        }
        claimed
    }

    /// Run a nonblocking child reap (`try_wait`) and transition to exit-collected
    /// inside one short critical section serialized with `claim_owner_cancel()`.
    pub(super) fn collect_nonblocking<T, E>(
        &self,
        reap: impl FnOnce() -> std::result::Result<Option<T>, E>,
    ) -> CollectOutcome<T> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match reap() {
            Ok(Some(value)) => {
                #[cfg(test)]
                self.run_after_reap_hook();
                let owner_cancelled = *state == LifecycleState::OwnerCancelled;
                if *state == LifecycleState::Active {
                    *state = LifecycleState::ExitCollected;
                }
                CollectOutcome::Collected {
                    value,
                    owner_cancelled,
                }
            }
            Ok(None) => CollectOutcome::Pending,
            Err(_) => {
                let owner_cancelled = *state == LifecycleState::OwnerCancelled;
                if *state == LifecycleState::Active {
                    *state = LifecycleState::ExitCollected;
                }
                CollectOutcome::Failed { owner_cancelled }
            }
        }
    }

    /// Claim exit collection and return whether owner cancellation had already
    /// been accepted beforehand.
    pub(super) fn claim_exit_collected(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let owner_cancelled = *state == LifecycleState::OwnerCancelled;
        if *state == LifecycleState::Active {
            *state = LifecycleState::ExitCollected;
        }
        owner_cancelled
    }

    pub(super) fn is_owner_cancelled(&self) -> bool {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) == LifecycleState::OwnerCancelled
    }
}

pub(super) enum JobCommand {
    Queued(QueueAnnouncement),
    Diagnostic(String),
    Notify(ClientNotice),
    PrepareScope {
        parent_limits: Vec<crate::receipt::GroupLimit>,
        parent_cgroup: Option<String>,
    },
    AbortScope,
    InterruptLaunch,
    SaveReceipt {
        phase: SavePhase,
        receipt: Box<Receipt>,
        refused_scoped_limit: Option<NonZeroU64>,
        started_job: bool,
    },
    ReleaseGo,
    WatchPidfd {
        lifecycle: Arc<CancelExitLifecycle>,
    },
    Teardown {
        sigterm: bool,
        disconnect: bool,
    },
    JobDone {
        error_detail: Option<String>,
    },
}

pub struct RuntimeStatus {
    pub total_reserved: ReceiptReserved,
    pub running_jobs: usize,
    pub max_running: usize,
    pub workloads: Vec<WorkloadView>,
    pub holds: Vec<HoldRecord>,
    pub host_checks: Option<HostChecks>,
    pub guard: Option<GuardHealth>,
}

pub(super) enum ControlAction {
    Status {
        total_reserved: ReceiptReserved,
        running_jobs: usize,
        max_running: usize,
        workloads: Vec<(WorkloadView, bool)>,
        holds: Vec<HoldRecord>,
        host_checks: Option<HostChecks>,
        guard: Option<GuardHealth>,
    },
    Inspect(Option<(Box<InspectReply>, bool)>),
    SignalScope {
        job_id: JobId,
        uuid: Uuid,
        live: Option<ScopeInfo>,
        cgroup: Arc<JobCgroup>,
        pidfd: Option<Arc<OwnedFd>>,
        lifecycle: Arc<CancelExitLifecycle>,
    },
    CancelDone(Result<Option<(CancelReport, Option<Boundary>)>>),
}

pub(super) struct PreparedScopePayload {
    pub id: JobId,
    pub live: ScopeInfo,
    pub boundary: Boundary,
    pub cgroup: Arc<JobCgroup>,
    pub pidfd: Arc<OwnedFd>,
    pub stop_fd: Option<Arc<OwnedFd>>,
}

pub(super) enum OwnerMessage {
    Submit {
        connection_id: ConnId,
        id: JobId,
        uuid: Uuid,
        requested_bytes: NonZeroU64,
        limit_bytes: Option<NonZeroU64>,
        wait_ms: u64,
        stop_on_disconnect: bool,
        caller_cgroup: String,
        ancestors: Vec<(u32, u64)>,
        work_dir: Option<(Arc<PinnedDir>, PathBuf)>,
        stop_fd: Option<Arc<OwnedFd>>,
        key: Option<JobKey>,
        label: Option<String>,
        vm: bool,
        job_tx: mpsc::Sender<JobCommand>,
    },
    FindKey {
        name: String,
        caller_cgroup: String,
        ancestors: Vec<(u32, u64)>,
        found_tx: mpsc::Sender<Option<ActiveKey>>,
    },
    ClientDisconnected(ConnId),
    SampleReady {
        sample_gen: u64,
        sample: Sample,
        slot_hold: Option<u64>,
        memory_sample: Box<MemorySample>,
        host_obs: Option<Box<HostObservation>>,
        sampled_at_unix_ms: u64,
        boot_ns: u64,
    },
    SampleFailed {
        sample_gen: u64,
        error: String,
    },
    ScopePrepared(Box<PreparedScopePayload>),
    LaunchStarted(JobId),
    LaunchFailed {
        id: JobId,
        scope: Option<String>,
        message: String,
    },
    ReceiptSaved {
        id: JobId,
        phase: SavePhase,
        result: std::result::Result<(), String>,
    },
    JobExited {
        id: JobId,
        outcome: ExitOutcome,
        termination: Option<Termination>,
        owner_cancelled_at_reap: bool,
        disconnect_stopped_at_reap: bool,
        guard_unknown: bool,
    },
    AdoptedMainExited(JobId),
    PeakRecorded(JobId, PeakUsage),
    ScopeTornDown(JobId),
    CancelRequested {
        reply: ReplyId,
        id: JobId,
        when: CancelIf,
        boot_ns: u64,
        host: String,
        actor: u32,
        now_ms: u64,
        control_tx: mpsc::Sender<ControlAction>,
    },
    CancelSignaled {
        reply: Option<ReplyId>,
        id: JobId,
    },
    HostObserved(Box<HostObservation>),
    ControlQuery {
        reply: ReplyId,
        query: QueryKind,
        host: String,
        actor: u32,
        now_ms: u64,
        control_tx: mpsc::Sender<ControlAction>,
    },
    WorkerDied(JobId),
    SamplerDied(String),
    GuardHealth(GuardHealth),
    GuardPaused {
        id: JobId,
        at_ms: u64,
    },
    GuardResumed {
        id: JobId,
        at_ms: u64,
    },
    GuardStopped {
        id: JobId,
        at_ms: u64,
    },
    GuardRemoved {
        id: JobId,
        at_ms: u64,
    },
    GuardDied {
        at_ms: u64,
    },
    ServiceStop,
    #[cfg(test)]
    PanicForTest,
}

/// How each reply starts once the service takes no more questions.
pub const STOPPING: &str = "The service is stopping";

const CANCEL_UNKNOWN: &str =
    "Cede cannot tell whether the cancel worked. Run cede inspect with the job ID.";

enum HealthState {
    Running,
    Stopped,
    Fatal(String),
}

pub(super) struct SettleGuard {
    active_settles: Arc<AtomicUsize>,
}

impl Drop for SettleGuard {
    fn drop(&mut self) {
        self.active_settles.fetch_sub(1, Ordering::Release);
    }
}

pub(super) struct RuntimeHealth {
    state: Mutex<HealthState>,
    shutdown_event: OwnedFd,
    max_waiting: usize,
    active_settles: Arc<AtomicUsize>,
}

impl RuntimeHealth {
    #[cfg(test)]
    fn new() -> Result<Self> {
        Self::with_max_waiting(cede::scheduler::MAX_WAITING)
    }

    fn with_max_waiting(max_waiting: usize) -> Result<Self> {
        let shutdown_event = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
            .context("Cannot create the service shutdown notifier.")?;
        Ok(Self {
            state: Mutex::new(HealthState::Running),
            shutdown_event,
            max_waiting,
            active_settles: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub(super) fn begin_settle(&self) -> SettleGuard {
        self.active_settles.fetch_add(1, Ordering::AcqRel);
        SettleGuard {
            active_settles: Arc::clone(&self.active_settles),
        }
    }

    pub(super) fn active_settles(&self) -> usize {
        self.active_settles.load(Ordering::Acquire)
    }

    pub(super) const fn max_waiting(&self) -> usize {
        self.max_waiting
    }

    fn transition(&self, next: HealthState) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*guard, HealthState::Running) {
            *guard = next;
        }
        drop(guard);
        let _ = rustix::io::write(&self.shutdown_event, &1u64.to_ne_bytes());
    }

    pub(super) fn record_fatal(&self, message: String) {
        self.transition(HealthState::Fatal(message));
    }

    pub(super) fn record_stopped(&self) {
        self.transition(HealthState::Stopped);
    }

    pub(super) fn fatal_error(&self) -> Option<String> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            HealthState::Fatal(message) => Some(message.clone()),
            HealthState::Running | HealthState::Stopped => None,
        }
    }

    pub(super) fn is_exiting(&self) -> bool {
        !matches!(
            *self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            HealthState::Running
        )
    }

    pub(super) fn shutdown_fd(&self) -> &OwnedFd {
        &self.shutdown_event
    }

    pub(super) fn stopped_error(&self) -> anyhow::Error {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*guard {
            HealthState::Fatal(message) => anyhow::anyhow!("{message}"),
            HealthState::Stopped => anyhow::anyhow!("The service is stopping. Nothing started."),
            HealthState::Running => anyhow::anyhow!("The service scheduler stopped."),
        }
    }
}

pub(super) fn boottime_nanos() -> u64 {
    let ts = clock_gettime(ClockId::Boottime);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

pub struct Runtime {
    pub(super) work_group: Option<Arc<WorkGroup>>,
    state_dir: PathBuf,
    owner_tx: mpsc::Sender<OwnerMessage>,
    #[cfg(test)]
    sampler_tx: mpsc::Sender<SamplerMessage>,
    disk_prober: Arc<DiskProber>,
    health: Arc<RuntimeHealth>,
    vm_cache: Arc<Mutex<super::host_memory::VmSizeCache>>,
    guard: Option<guard::GuardHandle>,
    guard_health: Arc<Mutex<Option<GuardHealth>>>,
    guard_done: Mutex<Option<mpsc::Receiver<()>>>,
    next_connection_id: AtomicU64,
    next_reply_id: AtomicU64,
    key_lock: Mutex<()>,
}

impl Runtime {
    pub fn start(
        state_dir: &Path,
        state_dev: u64,
        work_group: Option<Arc<WorkGroup>>,
        adopted: Vec<AdoptedJob>,
        slot: Option<File>,
        config: SchedulerConfig,
    ) -> Result<Self> {
        let state_dir = state_dir.to_owned();
        let host = hostname()?;
        let uid = getuid().as_raw();
        for job in &adopted {
            job.cgroup.thaw();
        }
        let health = Arc::new(RuntimeHealth::with_max_waiting(config.max_waiting)?);
        let (owner_tx, owner_rx) = mpsc::channel();
        let (sampler_tx, sampler_rx) = mpsc::channel();
        let (adopted_with_savers, watched) = cleanup::prepare_adopted(&state_dir, &health, adopted);
        if let Some(file) = slot {
            let _ = sampler_tx.send(SamplerMessage::AdoptSlot(file));
        }
        let (sampler_owner_tx, sampler_health) = (owner_tx.clone(), Arc::clone(&health));
        let sampler_dir = state_dir.clone();
        let disk_prober = Arc::new(DiskProber::new(Some(state_dev)));
        let sampler_prober = Arc::clone(&disk_prober);
        let vm_cache = Arc::new(Mutex::new(super::host_memory::VmSizeCache::new()));
        let (sampler_vm_cache, sampler_group) = (Arc::clone(&vm_cache), work_group.clone());
        thread::Builder::new()
            .name("cede-sampler".to_owned())
            .spawn(move || {
                sampler::sampler_loop(
                    &sampler_dir,
                    &sampler_rx,
                    &sampler_owner_tx,
                    sampler_health,
                    &sampler_prober,
                    &sampler_vm_cache,
                    sampler_group.as_deref(),
                );
            })
            .context("Cannot start the sampler thread.")?;

        let (guard_handle, initial_guard_health, guard_done_rx) = if cfg!(test) {
            (None, None, None)
        } else {
            let exe = std::env::current_exe()
                .context("Cannot locate the Cede executable for the memory guard.")?;
            let (handle, initial, done_rx) = guard::start_guard_supervisor(exe, owner_tx.clone())?;
            (Some(handle), Some(initial), Some(done_rx))
        };
        let shared_guard_health = Arc::new(Mutex::new(initial_guard_health.clone()));

        let owner_health = Arc::clone(&health);
        let owner_self_tx = owner_tx.clone();
        let (ready_tx, ready_rx) = mpsc::sync_channel(0);
        let startup = StartupAdoption {
            jobs: adopted_with_savers,
            guard: guard_handle.clone(),
            initial_guard_health,
            shared_guard_health: Arc::clone(&shared_guard_health),
            ready_tx,
        };
        #[cfg(test)]
        let test_sampler_tx = sampler_tx.clone();
        thread::Builder::new()
            .name("cede-owner".to_owned())
            .spawn(move || {
                owner::owner_loop(
                    host,
                    uid,
                    &owner_rx,
                    owner_self_tx,
                    sampler_tx,
                    owner_health,
                    config,
                    Some(startup),
                    #[cfg(test)]
                    cleanup::CleanupTestConfig::default(),
                );
            })
            .context("Cannot start the scheduler owner thread.")?;
        let _ = ready_rx.recv();
        if let Some(error) = health.fatal_error() {
            anyhow::bail!("{error}");
        }
        if !watched.is_empty() {
            cleanup::spawn_adopted_watcher(owner_tx.clone(), Arc::clone(&health), watched)?;
        }
        Ok(Self {
            work_group,
            state_dir,
            owner_tx,
            #[cfg(test)]
            sampler_tx: test_sampler_tx,
            disk_prober,
            health,
            vm_cache,
            guard: guard_handle,
            guard_health: shared_guard_health,
            guard_done: Mutex::new(guard_done_rx),
            next_connection_id: AtomicU64::new(0),
            next_reply_id: AtomicU64::new(0),
            key_lock: Mutex::new(()),
        })
    }

    pub fn guard_health(&self) -> Option<GuardHealth> {
        self.guard_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn vm_cache(&self) -> &Mutex<super::host_memory::VmSizeCache> {
        &self.vm_cache
    }

    pub fn wait_guard_stopped(&self, timeout: std::time::Duration) {
        let rx = self
            .guard_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(rx) = rx {
            let _ = rx.recv_timeout(timeout);
        }
    }

    pub fn shutdown_fd(&self) -> &OwnedFd {
        self.health.shutdown_fd()
    }

    pub fn fatal_error(&self) -> Option<String> {
        self.health.fatal_error()
    }

    pub fn is_exiting(&self) -> bool {
        self.health.is_exiting()
    }

    pub fn active_settles(&self) -> usize {
        self.health.active_settles()
    }

    pub fn request_stop(&self) {
        let _ = self.owner_tx.send(OwnerMessage::ServiceStop);
    }

    /// For status, inspect and cancel. They must not say that nothing started,
    /// because the job they ask about may be running.
    fn control_error(&self) -> anyhow::Error {
        let detail = self
            .fatal_error()
            .unwrap_or_else(|| "Jobs that are already running carry on.".to_owned());
        anyhow::anyhow!("{STOPPING}. {detail}")
    }

    pub fn snapshot(&self, host: &str, actor: u32, now_ms: u64) -> Result<RuntimeStatus> {
        if self.health.is_exiting() {
            return Err(self.control_error());
        }
        let jobs_pressure = || read_jobs_pressure(self.work_group.as_deref()?.cgroup());
        let host_obs = read_host_observation(&self.state_dir, &self.disk_prober, jobs_pressure);
        let reply = ReplyId(self.next_reply_id.fetch_add(1, Ordering::Relaxed) + 1);
        let (control_tx, control_rx) = mpsc::channel();
        self.owner_tx
            .send(OwnerMessage::HostObserved(Box::new(host_obs)))
            .map_err(|_| self.control_error())?;
        self.owner_tx
            .send(OwnerMessage::ControlQuery {
                reply,
                query: QueryKind::Status {
                    include_queued: true,
                },
                host: host.to_owned(),
                actor,
                now_ms,
                control_tx,
            })
            .map_err(|_| self.control_error())?;
        let ControlAction::Status {
            total_reserved,
            running_jobs,
            max_running,
            mut workloads,
            holds,
            host_checks,
            guard,
        } = control_rx.recv().map_err(|_| self.control_error())?
        else {
            anyhow::bail!("Unexpected status reply from scheduler.");
        };
        let mut limits_cache = BTreeMap::new();
        for (view, needs_refresh) in &mut workloads {
            if *needs_refresh {
                refresh_view_limits(view, &mut limits_cache);
            }
        }
        Ok(RuntimeStatus {
            total_reserved,
            running_jobs,
            max_running,
            workloads: workloads.into_iter().map(|(view, _)| view).collect(),
            holds,
            host_checks,
            guard,
        })
    }

    pub fn find_active(
        &self,
        id: Uuid,
        host: &str,
        actor: u32,
        now_ms: u64,
    ) -> Result<Option<InspectReply>> {
        if self.health.is_exiting() {
            return Err(self.control_error());
        }
        let reply = ReplyId(self.next_reply_id.fetch_add(1, Ordering::Relaxed) + 1);
        let (control_tx, control_rx) = mpsc::channel();
        self.owner_tx
            .send(OwnerMessage::ControlQuery {
                reply,
                query: QueryKind::Inspect(JobId(id.as_u128())),
                host: host.to_owned(),
                actor,
                now_ms,
                control_tx,
            })
            .map_err(|_| self.control_error())?;
        let ControlAction::Inspect(found) = control_rx.recv().map_err(|_| self.control_error())?
        else {
            anyhow::bail!("Unexpected inspect reply from scheduler.");
        };
        Ok(found.map(|(mut inspect, needs_refresh)| {
            if needs_refresh {
                refresh_view_limits(&mut inspect.view, &mut BTreeMap::new());
            }
            *inspect
        }))
    }

    pub fn cancel(
        &self,
        id: Uuid,
        when: CancelIf,
        host: &str,
        actor: u32,
        now_ms: u64,
    ) -> Result<Option<CancelReport>> {
        if self.health.is_exiting() {
            return Err(self.control_error());
        }
        let reply = ReplyId(self.next_reply_id.fetch_add(1, Ordering::Relaxed) + 1);
        let (control_tx, control_rx) = mpsc::channel();
        self.owner_tx
            .send(OwnerMessage::CancelRequested {
                reply,
                id: JobId(id.as_u128()),
                when,
                boot_ns: boottime_nanos(),
                host: host.to_owned(),
                actor,
                now_ms,
                control_tx,
            })
            .map_err(|_| self.control_error())?;
        loop {
            match control_rx
                .recv()
                .map_err(|_| self.control_error().context(CANCEL_UNKNOWN))?
            {
                ControlAction::SignalScope {
                    job_id,
                    uuid,
                    live,
                    cgroup,
                    pidfd,
                    lifecycle,
                } => {
                    if lifecycle.claim_owner_cancel() {
                        crate::linux::record_owner_cancel(&self.state_dir, uuid);
                    }
                    let _ = guard::remove_and_wait_opt(self.guard.as_ref(), job_id, uuid, &cgroup);
                    cleanup::signal_scope_once(live.as_ref(), &cgroup, pidfd.as_deref());
                    self.owner_tx
                        .send(OwnerMessage::CancelSignaled {
                            reply: Some(reply),
                            id: job_id,
                        })
                        .map_err(|_| self.control_error().context(CANCEL_UNKNOWN))?;
                }
                ControlAction::CancelDone(result) => {
                    return Ok(result?.map(|(mut report, boundary)| {
                        let (enforced_limits, live) =
                            live_limits(boundary.as_ref(), &report.enforced_limits);
                        report.enforced_limits = enforced_limits;
                        report.stale = !live;
                        report
                    }));
                }
                _ => anyhow::bail!("Unexpected cancel reply from scheduler."),
            }
        }
    }

    /// Find the job that has this key, or claim the key for a new one.
    pub fn claim_key(&self, key: JobKey, caller: &Caller) -> Result<KeyClaim<'_>> {
        let ancestors = ancestor_identities(caller.identity);
        let (lock, active) = loop {
            let lock = self.key_lock.lock().unwrap_or_else(PoisonError::into_inner);
            let (found_tx, found_rx) = mpsc::channel();
            self.owner_tx
                .send(OwnerMessage::FindKey {
                    name: key.name.clone(),
                    caller_cgroup: caller.cgroup.clone(),
                    ancestors: ancestors.clone(),
                    found_tx,
                })
                .map_err(|_| self.health.stopped_error())?;
            match found_rx.recv().map_err(|_| self.health.stopped_error())? {
                Some(ActiveKey::Undecided) => {
                    drop(lock);
                    thread::sleep(Duration::from_millis(10));
                }
                Some(ActiveKey::Job {
                    id,
                    key: held,
                    caller_inside,
                }) => {
                    ensure!(
                        !caller_inside,
                        "This command already runs inside job {id}, which has key {}. Nothing started.",
                        key.name
                    );
                    break (lock, Some((id, held)));
                }
                None => break (lock, None),
            }
        };
        // Look at the receipts second. A job stays active until its last one is saved.
        let holder = match active {
            Some(job) => Some(job),
            None => find_key(&self.state_dir, &key.name)?,
        };
        let Some((id, held)) = holder else {
            return Ok(KeyClaim::Free(ClaimedKey { key, _lock: lock }));
        };
        ensure!(
            held == key,
            "Key {} belongs to job {id}, which runs a different command or started in another directory. Use a new key. Nothing started.",
            key.name
        );
        Ok(KeyClaim::HeldBy(id))
    }

    pub fn run_job(
        &self,
        requested_bytes: NonZeroU64,
        spec: LaunchSpec,
        key: Option<ClaimedKey<'_>>,
        caller: &Caller,
        client_conn: Option<&OwnedFd>,
        announce: impl FnMut(RunNotice<'_>),
    ) -> Result<Option<u8>> {
        if self.health.is_exiting() {
            return Err(self.health.stopped_error());
        }
        let connection_id = ConnId(self.next_connection_id.fetch_add(1, Ordering::Relaxed) + 1);
        connection::run_job(
            &self.state_dir,
            self.work_group.as_deref(),
            &self.owner_tx,
            &self.health,
            self.guard.as_ref(),
            connection_id,
            requested_bytes,
            spec,
            key,
            caller,
            client_conn,
            announce,
        )
    }
}

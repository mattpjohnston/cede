//! Read host PSI pressure and filesystem free space off the owner thread.
use super::PinnedDir;
use crate::receipt::read_pause_file;
use cede::{
    ActiveHold, DiskReading, DiskSpace, HoldState, HostReadings, PauseReading, cpu_room::CpuTimes,
    guard::MemoryLevel, scheduler::JobId,
};
use rustix::time::{ClockId, clock_gettime};
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

pub const DISK_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_DISK_PROBE_WORKERS: usize = 256;

static LAST_OBSERVED_NS: AtomicU64 = AtomicU64::new(0);

fn next_observed_ns() -> u64 {
    let ts = clock_gettime(ClockId::Boottime);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    let now = secs.saturating_mul(1_000_000_000).saturating_add(nanos);
    LAST_OBSERVED_NS
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |prev| {
            Some(now.max(prev.saturating_add(1)))
        })
        .map_or(now, |prev| now.max(prev.saturating_add(1)))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug)]
pub struct HostObservation {
    pub observed_ns: u64,
    pub pause: Result<Option<u64>, String>,
    pub mem_pressure: Result<u16, String>,
    /// Memory pressure of Cede's jobs. Set only if it counts instead of `mem_pressure`.
    pub jobs_mem_pressure: Option<u16>,
    pub io_pressure: Result<u16, String>,
    pub state_disk: Option<DiskSpace>,
    pub state_disk_error: Option<String>,
    pub state_dev: Option<u64>,
}
impl HostObservation {
    pub fn readings(&self) -> HostReadings {
        HostReadings {
            paused: match &self.pause {
                Ok(None) => PauseReading::NotPaused,
                Ok(Some(ts)) => PauseReading::Paused(Some(*ts)),
                Err(_) => PauseReading::Paused(None),
            },
            mem_pressure_bps: self
                .jobs_mem_pressure
                .or_else(|| self.mem_pressure.as_ref().ok().copied()),
            io_pressure_bps: self.io_pressure.as_ref().ok().copied(),
            state_disk: self.state_disk,
        }
    }
}

pub fn parse_psi_full_avg10_bps(text: &str) -> Option<u16> {
    let raw = text
        .lines()
        .find(|l| l.starts_with("full "))?
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("avg10="))?;
    let (w, f) = raw.split_once('.').unwrap_or((raw, ""));
    if w.is_empty() || f.len() > 2 || !w.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let frac = match f.len() {
        0 => 0,
        1 => f.parse::<u32>().ok()? * 10,
        _ => f.parse::<u32>().ok()?,
    };
    let bps = w.parse::<u32>().ok()?.checked_mul(100)?.checked_add(frac)?;
    (bps <= 10_000).then(|| u16::try_from(bps).ok()).flatten()
}

fn read_psi_file(path: &Path) -> Result<u16, String> {
    let text = fs::read_to_string(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => format!("{} is not available on this kernel.", path.display()),
        _ => format!("Cannot read {}: {err}.", path.display()),
    })?;
    parse_psi_full_avg10_bps(&text)
        .ok_or_else(|| format!("Unexpected PSI format in {}.", path.display()))
}

/// Processor time from the first line of `/proc/stat`. Waiting for a disk leaves a
/// processor free, so it counts as idle.
fn parse_cpu_times(text: &str) -> Option<CpuTimes> {
    let mut words = text.lines().next()?.split_whitespace();
    if words.next()? != "cpu" {
        return None;
    }
    // Guest time, after the eighth number, is already part of user time.
    let times: Vec<u64> = words
        .take(8)
        .map(|word| word.parse().ok())
        .collect::<Option<_>>()?;
    Some(CpuTimes {
        idle: times.get(3)?.saturating_add(*times.get(4)?),
        total: times.iter().fold(0, |sum: u64, t| sum.saturating_add(*t)),
    })
}

pub fn read_cpu_times() -> Option<CpuTimes> {
    #[cfg(debug_assertions)]
    if let Some(overrides) = test_override::load() {
        return overrides.ok()?.idle_percent.map(test_override::cpu_times);
    }
    parse_cpu_times(&fs::read_to_string("/proc/stat").ok()?)
}

/// Memory pressure of the group that holds Cede's jobs, or `None` if it cannot be read.
pub fn read_jobs_pressure(group: &str) -> Option<u16> {
    #[cfg(debug_assertions)]
    if let Some(Ok(readings)) = test_override::load()
        && let Some(pressure) = readings.jobs_memory_pressure
    {
        return test_override::psi(&pressure).ok();
    }
    let group = Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/'));
    read_psi_file(&group.join("memory.pressure")).ok()
}

fn statvfs_space(path: &Path) -> ProbeResult {
    let st = rustix::fs::statvfs(path)
        .map_err(|err| format!("statvfs failed for {}: {err}.", path.display()))?;
    let unit = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    if unit == 0 || st.f_blocks == 0 {
        return Err(format!(
            "Filesystem at {} reported zero total blocks.",
            path.display()
        ));
    }
    let total_bytes = u64::try_from(u128::from(st.f_blocks) * u128::from(unit)).unwrap_or(u64::MAX);
    let available_bytes = u64::try_from(u128::from(st.f_bavail) * u128::from(unit))
        .unwrap_or(u64::MAX)
        .min(total_bytes);
    Ok(DiskSpace {
        available_bytes,
        total_bytes,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ProbeKey {
    Dev(u64),
    Path(PathBuf),
}
type ProbeResult = Result<DiskSpace, String>;
type ProbeFn = Arc<dyn Fn(&Path) -> ProbeResult + Send + Sync>;

#[derive(Default)]
struct InFlightProbe {
    result: Mutex<Option<ProbeResult>>,
    ready: Condvar,
}

#[derive(Default)]
struct Probes {
    active: HashMap<ProbeKey, Arc<InFlightProbe>>,
    last_readings: HashMap<ProbeKey, DiskSpace>,
}

struct ProbeSlot {
    probes: Arc<Mutex<Probes>>,
    key: ProbeKey,
    flight: Arc<InFlightProbe>,
}

impl Drop for ProbeSlot {
    fn drop(&mut self) {
        let mut probes = lock(&self.probes);
        let mut result = lock(&self.flight.result);
        if let Some(Ok(space)) = *result {
            probes.last_readings.insert(self.key.clone(), space);
        }
        result.get_or_insert_with(|| Err("Filesystem probe worker stopped.".to_owned()));
        probes.active.remove(&self.key);
        self.flight.ready.notify_all();
    }
}

/// Runs `statvfs` on a short-lived worker thread with a bounded timeout so a
/// hung network mount cannot block the owner, sampler, status, or healthy mounts.
/// A worker holds its slot until the filesystem call returns, even after timeout.
pub struct DiskProber {
    state_dev: Option<u64>,
    timeout: Duration,
    reader: ProbeFn,
    probes: Arc<Mutex<Probes>>,
}
impl DiskProber {
    pub fn new(state_dev: Option<u64>) -> Self {
        Self::with_reader(state_dev, Arc::new(statvfs_space), DISK_PROBE_TIMEOUT)
    }
    pub fn with_reader(state_dev: Option<u64>, reader: ProbeFn, timeout: Duration) -> Self {
        Self {
            state_dev,
            timeout,
            reader,
            probes: Arc::default(),
        }
    }
    fn probe(
        &self,
        key: &ProbeKey,
        read: impl FnOnce(&ProbeFn) -> ProbeResult + Send + 'static,
    ) -> ProbeResult {
        let (flight, slot) = {
            let mut probes = lock(&self.probes);
            if let Some(flight) = probes.active.get(key) {
                (Arc::clone(flight), None)
            } else {
                if probes.active.len() >= MAX_DISK_PROBE_WORKERS {
                    return Err("Too many filesystem checks are in progress.".to_owned());
                }
                let flight = Arc::new(InFlightProbe::default());
                probes.active.insert(key.clone(), Arc::clone(&flight));
                let slot = ProbeSlot {
                    probes: Arc::clone(&self.probes),
                    key: key.clone(),
                    flight: Arc::clone(&flight),
                };
                (flight, Some(slot))
            }
        };
        if let Some(slot) = slot {
            let reader = Arc::clone(&self.reader);
            thread::Builder::new()
                .name("cede-disk-probe".to_owned())
                .spawn(move || {
                    let result = read(&reader);
                    *lock(&slot.flight.result) = Some(result);
                    drop(slot);
                })
                .map_err(|err| format!("Cannot start filesystem probe thread: {err}."))?;
        }
        let (result, _) = flight
            .ready
            .wait_timeout_while(lock(&flight.result), self.timeout, |r| r.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        result
            .clone()
            .unwrap_or_else(|| Err("Filesystem check timed out.".to_owned()))
    }

    fn read(
        &self,
        key: &ProbeKey,
        read: impl FnOnce(&ProbeFn) -> ProbeResult + Send + 'static,
    ) -> (Option<DiskSpace>, Option<String>) {
        match self.probe(key, read) {
            Ok(space) => (Some(space), None),
            Err(error) => (
                lock(&self.probes).last_readings.get(key).copied(),
                Some(error),
            ),
        }
    }
}

#[cfg(debug_assertions)]
mod test_override {
    use cede::{DiskSpace, cpu_room::CpuTimes};
    use serde::Deserialize;
    use std::{collections::BTreeMap, env, fs, path::Path, sync::Mutex};

    #[derive(Deserialize)]
    #[serde(untagged)]
    pub enum Val<T> {
        Err { error: String },
        Ok(T),
    }
    #[derive(Deserialize)]
    pub struct DiskVal {
        pub available_bytes: u64,
        pub total_bytes: u64,
    }
    #[derive(Deserialize, Default)]
    pub struct Overrides {
        pub memory_pressure: Option<Val<f64>>,
        pub jobs_memory_pressure: Option<Val<f64>>,
        pub disk_pressure: Option<Val<f64>>,
        pub state_disk: Option<Val<DiskVal>>,
        pub working_dir_disk: Option<Val<DiskVal>>,
        #[serde(default)]
        pub working_dir_disks: BTreeMap<String, Val<DiskVal>>,
        pub host_memory: Option<DiskVal>,
        pub idle_percent: Option<u8>,
    }
    pub fn load() -> Option<Result<Overrides, String>> {
        let raw = fs::read_to_string(env::var_os("CEDE_TEST_HOST_READINGS")?)
            .map_err(|e| format!("Cannot read test readings file: {e}."));
        Some(raw.and_then(|s| {
            serde_json::from_str(&s).map_err(|e| format!("Invalid test readings file: {e}."))
        }))
    }
    /// Counts that grow with the clock and never step back, like the real ones.
    pub fn cpu_times(idle_percent: u8) -> CpuTimes {
        static LAST: Mutex<(u64, CpuTimes)> = Mutex::new((0, CpuTimes { idle: 0, total: 0 }));
        let now = super::next_observed_ns() / 1_000_000;
        let mut last = super::lock(&LAST);
        let passed = now.saturating_sub(last.0);
        last.0 = now;
        last.1.idle += passed * u64::from(idle_percent.min(100));
        last.1.total += passed * 100;
        last.1
    }
    pub fn psi(v: &Val<f64>) -> Result<u16, String> {
        match v {
            Val::Err { error } => Err(error.clone()),
            Val::Ok(p) if p.is_finite() && (0.0..=100.0).contains(p) =>
            {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                Ok((p * 100.0).round() as u16)
            }
            Val::Ok(_) => Err("Invalid test pressure value.".to_owned()),
        }
    }
    pub fn disk(v: &Val<DiskVal>) -> Result<DiskSpace, String> {
        match v {
            Val::Err { error } => Err(error.clone()),
            Val::Ok(d) => Ok(DiskSpace {
                available_bytes: d.available_bytes.min(d.total_bytes),
                total_bytes: d.total_bytes,
            }),
        }
    }
    pub fn work_disk(
        loaded: Option<&Result<Overrides, String>>,
        dir: &Path,
    ) -> Option<Result<DiskSpace, ()>> {
        match loaded? {
            Err(_) => Some(Err(())),
            Ok(ov) => ov
                .working_dir_disks
                .get(dir.to_string_lossy().as_ref())
                .or(ov.working_dir_disk.as_ref())
                .map(|v| disk(v).map_err(|_| ())),
        }
    }
}

pub(super) fn test_host_memory() -> Option<(u64, u64)> {
    #[cfg(debug_assertions)]
    if let Some(Ok(ov)) = test_override::load()
        && let Some(mem) = ov.host_memory
    {
        return Some((mem.available_bytes.min(mem.total_bytes), mem.total_bytes));
    }
    None
}

/// `jobs_pressure` gives the memory pressure of all jobs, or `None` if nobody knows it.
pub fn read_host_observation(
    state_dir: &Path,
    prober: &DiskProber,
    jobs_pressure: impl FnOnce() -> Option<u16>,
) -> HostObservation {
    let observed_ns = next_observed_ns();
    let pause = read_pause_file(state_dir);
    #[cfg(debug_assertions)]
    let (mem_ov, io_ov, disk_ov) = match test_override::load() {
        Some(Err(e)) => {
            return HostObservation {
                observed_ns,
                pause,
                mem_pressure: Err(e.clone()),
                jobs_mem_pressure: None,
                io_pressure: Err(e.clone()),
                state_disk: None,
                state_disk_error: Some(e),
                state_dev: None,
            };
        }
        Some(Ok(o)) => (
            o.memory_pressure.as_ref().map(test_override::psi),
            o.disk_pressure.as_ref().map(test_override::psi),
            o.state_disk.as_ref().map(test_override::disk),
        ),
        None => (None, None, None),
    };
    #[cfg(not(debug_assertions))]
    let (mem_ov, io_ov, disk_ov) = (None, None, None);

    let mem_pressure = mem_ov.unwrap_or_else(|| read_psi_file(Path::new("/proc/pressure/memory")));
    let jobs_mem_pressure = mem_pressure.as_ref().ok().and_then(|&pc| {
        let level = super::read_host_meminfo().map_or(MemoryLevel::Low, |(available, total, _)| {
            MemoryLevel::new(available, total)
        });
        let counts = level.stall(pc, jobs_pressure());
        (counts < pc).then_some(counts)
    });
    let io_pressure = io_ov.unwrap_or_else(|| read_psi_file(Path::new("/proc/pressure/io")));
    let state_dev = disk_ov.is_none().then_some(prober.state_dev).flatten();
    let (state_disk, state_disk_error) = match disk_ov {
        Some(Ok(space)) => (Some(space), None),
        Some(Err(error)) => (None, Some(error)),
        None => {
            let path = state_dir.to_path_buf();
            let key = state_dev.map_or_else(|| ProbeKey::Path(path.clone()), ProbeKey::Dev);
            prober.read(&key, move |reader| reader(&path))
        }
    };
    HostObservation {
        observed_ns,
        pause,
        mem_pressure,
        jobs_mem_pressure,
        io_pressure,
        state_disk,
        state_disk_error,
        state_dev,
    }
}

pub fn read_job_disks(
    obs: &HostObservation,
    targets: &[(JobId, Arc<PinnedDir>, PathBuf)],
    prober: &DiskProber,
) -> BTreeMap<JobId, DiskReading> {
    let mut out = BTreeMap::new();
    if targets.is_empty() {
        return out;
    }
    #[cfg(debug_assertions)]
    let ov = test_override::load();
    let mut by_dev: HashMap<u64, DiskReading> = HashMap::new();
    for (id, pin, dir) in targets {
        let _ = dir;
        #[cfg(debug_assertions)]
        if let Some(res) = test_override::work_disk(ov.as_ref(), dir) {
            out.insert(
                *id,
                res.map_or(DiskReading::Unreadable, DiskReading::Available),
            );
            continue;
        }
        let reading = if obs.state_dev == Some(pin.dev) {
            obs.state_disk
                .map_or(DiskReading::Unreadable, DiskReading::Available)
        } else {
            *by_dev.entry(pin.dev).or_insert_with(|| {
                let pin = Arc::clone(pin);
                prober
                    .read(&ProbeKey::Dev(pin.dev), move |reader| {
                        reader(&pin.proc_fd_path())
                    })
                    .0
                    .map_or(DiskReading::Unreadable, DiskReading::Available)
            })
        };
        out.insert(*id, reading);
    }
    out
}

/// Evaluate all holds once for a direct `cede run` without `--service`.
pub fn check_direct_hold(
    state_dir: &Path,
    work_dir: &Path,
) -> (Option<ActiveHold>, Option<String>) {
    let prober = DiskProber::new(None);
    // No other job runs beside this one.
    let obs = read_host_observation(state_dir, &prober, || Some(0));
    let pause_error = obs.pause.as_ref().err().cloned();
    let mut state = HoldState::default();
    state.update(obs.readings());
    #[cfg(debug_assertions)]
    let ov_disk = test_override::work_disk(test_override::load().as_ref(), work_dir);
    #[cfg(not(debug_assertions))]
    let ov_disk: Option<Result<DiskSpace, ()>> = None;
    let work_disk = if let Some(res) = ov_disk {
        res.ok()
    } else if work_dir == state_dir {
        obs.state_disk
    } else {
        let path = work_dir.to_path_buf();
        prober
            .read(&ProbeKey::Path(path.clone()), move |reader| reader(&path))
            .0
    };
    (state.job_hold(work_disk), pause_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn parses_psi_full_avg10_and_rejects_missing_or_malformed() {
        let s = "some avg10=12.34 avg60=5.00 avg300=1.00 total=100\nfull avg10=25.50 avg60=10.00 avg300=2.00 total=50\n";
        assert_eq!(parse_psi_full_avg10_bps(s), Some(2550));
        assert_eq!(parse_psi_full_avg10_bps("full avg10=0.00\n"), Some(0));
        assert_eq!(
            parse_psi_full_avg10_bps("full avg10=100.00\n"),
            Some(10_000)
        );
        assert_eq!(parse_psi_full_avg10_bps("some avg10=0.00\n"), None);
        assert_eq!(parse_psi_full_avg10_bps("full avg10=100.01\n"), None);
        assert!(read_psi_file(Path::new("/nonexistent/psi/file")).is_err());
    }

    #[test]
    fn reads_idle_and_total_processor_time() {
        let text = "cpu  10 20 30 400 50 6 7 8 90 100\ncpu0 1 2 3 4 5 6 7 8 9 10\n";
        let times = CpuTimes {
            idle: 450,
            total: 531,
        };
        assert_eq!(parse_cpu_times(text), Some(times));
        assert_eq!(parse_cpu_times("cpu  10 20 30\n"), None);
        assert_eq!(parse_cpu_times("cpu  10 20 x 400 50\n"), None);
        assert_eq!(parse_cpu_times("intr 1 2 3 4 5 6 7 8\n"), None);
    }

    #[test]
    fn disk_prober_checks_healthy_mounts_while_one_mount_is_stuck() {
        let (started_tx, started_rx) = mpsc::channel();
        let (stuck_tx, stuck_rx) = mpsc::channel::<()>();
        let (slow_tx, slow_rx) = mpsc::channel::<()>();
        let (stuck_rx, slow_rx) = (Mutex::new(stuck_rx), Mutex::new(slow_rx));
        let space = DiskSpace {
            available_bytes: 10_000,
            total_bytes: 100_000,
        };
        let reader: ProbeFn = Arc::new(move |path: &Path| {
            let wait = match path.to_str() {
                Some("/stuck") => Some(&stuck_rx),
                Some("/slow") => Some(&slow_rx),
                _ => None,
            };
            if let Some(wait) = wait {
                let _ = started_tx.send(path.to_path_buf());
                let _ = lock(wait).recv_timeout(Duration::from_secs(3));
            }
            Ok(space)
        });
        let prober = DiskProber::with_reader(None, reader, Duration::from_millis(500));
        let (healthy, blocked, slow) = thread::scope(|scope| {
            let blocked =
                scope.spawn(|| prober.probe(&ProbeKey::Dev(99), |read| read(Path::new("/stuck"))));
            assert_eq!(
                started_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                Path::new("/stuck")
            );
            let slow =
                scope.spawn(|| prober.probe(&ProbeKey::Dev(2), |read| read(Path::new("/slow"))));
            assert_eq!(
                started_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                Path::new("/slow")
            );
            let healthy = prober.probe(&ProbeKey::Dev(1), |read| read(Path::new("/healthy")));
            drop(slow_tx);
            (healthy, blocked.join().unwrap(), slow.join().unwrap())
        });
        drop(stuck_tx);
        assert_eq!(healthy, Ok(space));
        assert_eq!(blocked.unwrap_err(), "Filesystem check timed out.");
        assert_eq!(slow, Ok(space));
    }

    #[test]
    fn reads_real_host_psi_and_statvfs_without_asserting_levels() {
        for path in [
            Path::new("/proc/pressure/memory"),
            Path::new("/proc/pressure/io"),
        ] {
            if path.exists() {
                let bps = read_psi_file(path).expect("parse real host PSI");
                assert!(bps <= 10_000);
            }
        }
        let space = statvfs_space(Path::new(".")).expect("statvfs current dir");
        assert!(space.total_bytes > 0 && space.available_bytes <= space.total_bytes);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn test_override_parses_and_clamps_host_memory() {
        let ov: test_override::Overrides =
            serde_json::from_str(r#"{"host_memory":{"available_bytes":120,"total_bytes":100}}"#)
                .unwrap();
        let mem = ov.host_memory.unwrap();
        assert_eq!(
            (mem.available_bytes.min(mem.total_bytes), mem.total_bytes),
            (100, 100)
        );
    }
}

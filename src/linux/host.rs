//! Read host PSI pressure and filesystem free space off the owner thread.
use super::PinnedDir;
use crate::receipt::read_pause_file;
use cede::{
    ActiveHold, DiskReading, DiskSpace, HoldState, HostReadings, PauseReading, scheduler::JobId,
};
use rustix::time::{ClockId, clock_gettime};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

pub const DISK_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_DISK_PROBE_WORKERS: usize = 2;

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
    pub io_pressure: Result<u16, String>,
    pub state_disk: Result<DiskSpace, String>,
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
            mem_pressure_bps: self.mem_pressure.as_ref().ok().copied(),
            io_pressure_bps: self.io_pressure.as_ref().ok().copied(),
            state_disk: self.state_disk.as_ref().ok().copied(),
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
    let dev = fs::metadata(path).ok().map(|m| m.dev());
    Ok((
        DiskSpace {
            available_bytes,
            total_bytes,
        },
        dev,
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProbeKey {
    Dev(u64),
    Path(PathBuf),
}
type ProbeResult = Result<(DiskSpace, Option<u64>), String>;
type ProbeFn = Arc<dyn Fn(&Path) -> ProbeResult + Send + Sync>;

struct ProbeSlot {
    active: Arc<Mutex<HashSet<ProbeKey>>>,
    key: ProbeKey,
}

impl Drop for ProbeSlot {
    fn drop(&mut self) {
        lock(&self.active).remove(&self.key);
    }
}

/// Runs `statvfs` on a short-lived worker thread with a bounded timeout so a
/// hung network mount cannot block the owner, sampler, status, or healthy mounts.
/// A worker holds its slot until the filesystem call returns, even after timeout.
pub struct DiskProber {
    timeout: Duration,
    reader: ProbeFn,
    active: Arc<Mutex<HashSet<ProbeKey>>>,
}
impl DiskProber {
    pub fn new() -> Self {
        Self::with_reader(Arc::new(statvfs_space), DISK_PROBE_TIMEOUT)
    }
    pub fn with_reader(reader: ProbeFn, timeout: Duration) -> Self {
        Self {
            timeout,
            reader,
            active: Arc::default(),
        }
    }
    pub fn probe(&self, key: ProbeKey, path: PathBuf) -> ProbeResult {
        let slot = {
            let mut active = lock(&self.active);
            if active.contains(&key) {
                return Err("A filesystem check is already in progress.".to_owned());
            }
            if active.len() >= MAX_DISK_PROBE_WORKERS {
                return Err("Too many filesystem checks are in progress.".to_owned());
            }
            active.insert(key.clone());
            ProbeSlot {
                active: Arc::clone(&self.active),
                key,
            }
        };
        let (reply, rx) = mpsc::channel();
        let reader = Arc::clone(&self.reader);
        thread::Builder::new()
            .name("cede-disk-probe".to_owned())
            .spawn(move || {
                let res = (reader)(&path);
                drop(slot);
                let _ = reply.send(res);
            })
            .map_err(|err| format!("Cannot start filesystem probe thread: {err}."))?;
        match rx.recv_timeout(self.timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("Filesystem probe worker stopped.".to_owned())
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Err("Filesystem check timed out.".to_owned()),
        }
    }
}

#[cfg(debug_assertions)]
mod test_override {
    use cede::DiskSpace;
    use serde::Deserialize;
    use std::{collections::BTreeMap, env, fs, path::Path};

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
        pub disk_pressure: Option<Val<f64>>,
        pub state_disk: Option<Val<DiskVal>>,
        pub working_dir_disk: Option<Val<DiskVal>>,
        #[serde(default)]
        pub working_dir_disks: BTreeMap<String, Val<DiskVal>>,
    }
    pub fn load() -> Option<Result<Overrides, String>> {
        let raw = fs::read_to_string(env::var_os("CEDE_TEST_HOST_READINGS")?)
            .map_err(|e| format!("Cannot read test readings file: {e}."));
        Some(raw.and_then(|s| {
            serde_json::from_str(&s).map_err(|e| format!("Invalid test readings file: {e}."))
        }))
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

pub fn read_host_observation(state_dir: &Path, prober: &DiskProber) -> HostObservation {
    let observed_ns = next_observed_ns();
    let pause = read_pause_file(state_dir);
    #[cfg(debug_assertions)]
    let (mem_ov, io_ov, disk_ov) = match test_override::load() {
        Some(Err(e)) => {
            return HostObservation {
                observed_ns,
                pause,
                mem_pressure: Err(e.clone()),
                io_pressure: Err(e.clone()),
                state_disk: Err(e),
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
    let io_pressure = io_ov.unwrap_or_else(|| read_psi_file(Path::new("/proc/pressure/io")));
    let (state_disk, state_dev) = match disk_ov {
        Some(res) => (res, None),
        None => match prober.probe(
            ProbeKey::Path(state_dir.to_path_buf()),
            state_dir.to_path_buf(),
        ) {
            Ok((space, dev)) => (Ok(space), dev),
            Err(err) => (Err(err), None),
        },
    };
    HostObservation {
        observed_ns,
        pause,
        mem_pressure,
        io_pressure,
        state_disk,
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
                .as_ref()
                .ok()
                .copied()
                .map_or(DiskReading::Unreadable, DiskReading::Available)
        } else {
            *by_dev.entry(pin.dev).or_insert_with(|| {
                prober
                    .probe(ProbeKey::Dev(pin.dev), pin.proc_fd_path())
                    .ok()
                    .map_or(DiskReading::Unreadable, |(s, _)| DiskReading::Available(s))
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
    let prober = DiskProber::new();
    let obs = read_host_observation(state_dir, &prober);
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
        obs.state_disk.ok()
    } else {
        prober
            .probe(
                ProbeKey::Path(work_dir.to_path_buf()),
                work_dir.to_path_buf(),
            )
            .ok()
            .map(|(s, _)| s)
    };
    (state.job_hold(work_disk), pause_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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
    fn disk_prober_refuses_a_second_probe_on_an_inflight_mount() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let reader: ProbeFn = Arc::new(move |_| {
            let _ = started_tx.send(());
            let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
            Err("Fixture released".to_owned())
        });
        let prober = Arc::new(DiskProber::with_reader(reader, Duration::from_secs(1)));
        let (done_tx, done_rx) = mpsc::channel();
        let first = Arc::clone(&prober);
        thread::spawn(move || {
            let _ = done_tx.send(first.probe(ProbeKey::Dev(99), PathBuf::from("/blocked")));
        });
        started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let second = prober.probe(ProbeKey::Dev(99), PathBuf::from("/blocked"));
        drop(release_tx);
        let _ = done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(
            second.unwrap_err(),
            "A filesystem check is already in progress."
        );
        assert!(started_rx.try_recv().is_err());
    }

    #[test]
    fn disk_prober_isolates_hung_mount_and_recovers() {
        let (unblock_tx, unblock_rx) = mpsc::channel::<()>();
        let unblock_rx = Arc::new(Mutex::new(unblock_rx));
        let reader: ProbeFn = Arc::new(move |path: &Path| {
            if path == Path::new("/hung-nfs-1") || path == Path::new("/hung-nfs-2") {
                let _ = lock(&unblock_rx).recv_timeout(Duration::from_secs(5));
            }
            Ok((
                DiskSpace {
                    available_bytes: 10_000,
                    total_bytes: 100_000,
                },
                None,
            ))
        });
        let prober = DiskProber::with_reader(reader, Duration::from_millis(50));
        assert!(
            prober
                .probe(ProbeKey::Dev(99), PathBuf::from("/hung-nfs-1"))
                .is_err()
        );
        assert!(
            prober
                .probe(ProbeKey::Dev(1), PathBuf::from("/local"))
                .is_ok()
        );
        let t0 = Instant::now();
        assert!(
            prober
                .probe(ProbeKey::Dev(99), PathBuf::from("/hung-nfs-1"))
                .is_err()
        );
        assert!(t0.elapsed() < Duration::from_millis(25));
        assert!(
            prober
                .probe(ProbeKey::Dev(98), PathBuf::from("/hung-nfs-2"))
                .is_err()
        );
        assert_eq!(lock(&prober.active).len(), 2);
        // Cap of 2 stuck workers rejects further probes at once without waiting.
        let t1 = Instant::now();
        assert!(
            prober
                .probe(ProbeKey::Dev(1), PathBuf::from("/local"))
                .is_err()
        );
        assert!(t1.elapsed() < Duration::from_millis(25));
        drop(unblock_tx);
        let deadline = Instant::now() + Duration::from_secs(1);
        while !lock(&prober.active).is_empty() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            prober
                .probe(ProbeKey::Dev(99), PathBuf::from("/hung-nfs-1"))
                .is_ok()
        );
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
        let (space, dev) = statvfs_space(Path::new(".")).expect("statvfs current dir");
        assert!(
            space.total_bytes > 0 && space.available_bytes <= space.total_bytes && dev.is_some()
        );
    }
}

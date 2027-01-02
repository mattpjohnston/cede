//! Move the memory of paused jobs to swap while the PC is short of memory. Otherwise the jobs
//! that run on have to push it out themselves, and Linux takes as much from agent sessions.
use crate::linux::{cgroup::JobCgroup, meminfo_bytes, read_host_meminfo};
use std::{
    fs,
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::Duration,
};

/// Small, so that a job that resumes meanwhile loses little.
const STEP_BYTES: u64 = 16 << 20;
const TICK: Duration = Duration::from_millis(100);

/// The jobs that are paused, the newest last. Its memory moves first.
pub(super) type PausedJobs = Vec<Arc<JobCgroup>>;

/// Start the thread that moves the memory. Each list sent to it replaces the one before.
pub(super) fn start(
    memory_is_short: impl Fn(bool) -> bool + Send + 'static,
) -> mpsc::Sender<PausedJobs> {
    let (tx, rx) = mpsc::channel();
    // Without the thread, the memory of paused jobs just stays where it is.
    let _ = thread::Builder::new()
        .name("cede-park".to_owned())
        .spawn(move || run(&rx, memory_is_short));
    tx
}

fn run(lists: &mpsc::Receiver<PausedJobs>, memory_is_short: impl Fn(bool) -> bool) {
    let newest = |list| lists.try_iter().last().unwrap_or(list);
    while let Ok(list) = lists.recv() {
        let mut jobs = newest(list);
        let mut moving = false;
        while !jobs.is_empty() {
            moving = memory_is_short(moving);
            // The guard resumes a job a moment before the list says so. Linux knows at once.
            // A job that has nothing to move costs about 0.3 ms.
            let mut newest_first = jobs.iter().rev();
            let moved =
                moving && newest_first.any(|job| job.is_frozen() && job.move_to_swap(STEP_BYTES));
            let wait = if moved { Duration::ZERO } else { TICK };
            match lists.recv_timeout(wait) {
                Ok(list) => jobs = newest(list),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

pub(super) fn memory_is_short(moving: bool) -> bool {
    let read = || {
        let memory = read_host_meminfo()?;
        let info = fs::read_to_string("/proc/meminfo")?;
        let swap = |key| meminfo_bytes(&info, key);
        anyhow::Ok(is_short(
            moving,
            memory,
            (swap("SwapFree:")?, swap("SwapTotal:")?),
        ))
    };
    read().unwrap_or(false)
}

/// Whether to move memory. That begins when less than Cede's reserve is available, and goes on
/// until a quarter of the RAM is, so that a paused job finds enough room to resume. A fifth of
/// swap stays free, because systemd-oomd may kill whoever uses the most once it is 90% full.
fn is_short(
    moving: bool,
    (available_bytes, total_bytes, reserve_bytes): (u64, u64, u64),
    (swap_free_bytes, swap_total_bytes): (u64, u64),
) -> bool {
    let enough = if moving {
        total_bytes / 4
    } else {
        reserve_bytes
    };
    available_bytes < enough && cede::guard::swap_above_floor(swap_free_bytes, swap_total_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicU64, Ordering::SeqCst},
        time::Instant,
    };

    fn wait_for(what: &str, check: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !check() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn moves_the_newest_paused_job_first_and_only_while_memory_is_short() {
        let root = tempfile::tempdir().unwrap();
        let file = |name: &str, control: &str| root.path().join(name).join(control);
        let set = |name: &str, control: &str, text: &str| {
            fs::write(file(name, control), text).unwrap();
        };
        let job = |name: &str| {
            fs::create_dir(root.path().join(name)).unwrap();
            set(name, "cgroup.events", "populated 1\nfrozen 1\n");
            for control in ["cgroup.kill", "cgroup.procs", "memory.reclaim"] {
                set(name, control, "");
            }
            set(name, "memory.swap.max", "max\n");
            Arc::new(JobCgroup::open_at(root.path(), &format!("/{name}")).unwrap())
        };
        let moved = |name: &str| fs::read_to_string(file(name, "memory.reclaim")).unwrap();
        let jobs = ["first", "second", "resumed", "no-swap"].map(job);
        set("resumed", "cgroup.events", "populated 1\nfrozen 0\n");
        set("no-swap", "memory.swap.max", "0\n");

        // Of 100 units, the reserve is 15.
        let available = Arc::new(AtomicU64::new(50));
        let checks = Arc::new(AtomicU64::new(0));
        let lists = start({
            let (available, checks) = (Arc::clone(&available), Arc::clone(&checks));
            move |moving| {
                checks.fetch_add(1, SeqCst);
                is_short(moving, (available.load(SeqCst), 100, 15), (100, 100))
            }
        });
        let two_more_checks = || {
            let before = checks.load(SeqCst);
            wait_for("two more checks", || checks.load(SeqCst) >= before + 2);
        };
        lists.send(jobs.to_vec()).unwrap();
        two_more_checks();
        assert_eq!(moved("second"), "", "moved while enough memory was left");

        available.store(10, SeqCst);
        wait_for("the second job", || {
            moved("second") == "16777216 swappiness=max"
        });
        for other in ["first", "resumed", "no-swap"] {
            assert_eq!(moved(other), "", "{other}");
        }
        available.store(20, SeqCst);
        two_more_checks();
        set("second", "memory.reclaim", "");
        wait_for("a quarter to be available", || !moved("second").is_empty());

        // The second job may not swap for a while, and then resumes. No new list arrives.
        set("second", "memory.swap.max", "0\n");
        wait_for("the first job", || !moved("first").is_empty());
        two_more_checks();
        set("second", "memory.reclaim", "");
        set("second", "memory.swap.max", "max\n");
        wait_for("the second job again", || !moved("second").is_empty());
        set("second", "cgroup.events", "populated 1\nfrozen 0\n");
        two_more_checks();
        set("second", "memory.reclaim", "");
        two_more_checks();
        assert_eq!(moved("second"), "", "a job that resumed keeps its memory");

        available.store(25, SeqCst);
        two_more_checks();
        set("first", "memory.reclaim", "");
        two_more_checks();
        assert_eq!(moved("first"), "", "moved while a quarter was available");
    }

    #[test]
    fn memory_is_short_below_the_reserve_and_then_until_a_quarter_is_available() {
        for (moving, available, swap_free, short) in [
            (false, 14, 100, true),
            (false, 15, 100, false),
            (true, 24, 100, true),
            (true, 25, 100, false),
            (true, 1, 21, true),
            (true, 1, 20, false),
        ] {
            assert_eq!(
                is_short(moving, (available, 100, 15), (swap_free, 100)),
                short,
                "{moving} {available} {swap_free}"
            );
        }
        assert!(!is_short(true, (1, 100, 15), (0, 0)), "no swap");
    }
}

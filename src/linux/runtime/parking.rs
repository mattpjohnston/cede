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
    while let Ok(mut jobs) = lists.recv() {
        let mut moving = false;
        while !jobs.is_empty() {
            moving = memory_is_short(moving);
            // The guard resumes a job a moment before the list says so. Linux knows at once.
            let paused = jobs.iter().rposition(|job| moving && job.is_frozen());
            if let Some(at) = paused
                && !jobs[at].move_to_swap(STEP_BYTES)
            {
                // The rest of its memory cannot move.
                jobs.remove(at);
            }
            let wait = paused.map_or(TICK, |_| Duration::ZERO);
            match lists.recv_timeout(wait) {
                Ok(list) => jobs = lists.try_iter().last().unwrap_or(list),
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
    available_bytes < enough && swap_free_bytes > swap_total_bytes / 5
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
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

        let short = Arc::new(AtomicBool::new(false));
        let checks = Arc::new(AtomicU32::new(0));
        let lists = start({
            let (short, checks) = (Arc::clone(&short), Arc::clone(&checks));
            move |_| {
                checks.fetch_add(1, SeqCst);
                short.load(SeqCst)
            }
        });
        let two_more_checks = || {
            let before = checks.load(SeqCst);
            wait_for("two more checks", || checks.load(SeqCst) >= before + 2);
        };
        lists.send(jobs.to_vec()).unwrap();
        two_more_checks();
        assert_eq!(moved("second"), "", "moved while enough memory was left");

        short.store(true, SeqCst);
        wait_for("the second job", || {
            moved("second") == "16777216 swappiness=max"
        });
        for other in ["first", "resumed", "no-swap"] {
            assert_eq!(moved(other), "", "{other}");
        }

        // The second job resumes before a new list arrives.
        set("second", "cgroup.events", "populated 1\nfrozen 0\n");
        wait_for("the first job", || !moved("first").is_empty());
        set("second", "memory.reclaim", "");
        two_more_checks();
        assert_eq!(moved("second"), "", "a job that resumed keeps its memory");

        lists.send(Vec::new()).unwrap();
        wait_for("an empty list", || {
            set("first", "memory.reclaim", "");
            thread::sleep(Duration::from_millis(20));
            moved("first").is_empty()
        });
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

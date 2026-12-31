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

/// Linux moves this much in about 0.1 s, so a job that resumes meanwhile loses little.
const STEP_BYTES: u64 = 64 << 20;
const TICK: Duration = Duration::from_millis(100);

/// The jobs that are paused now. The last one is moved first.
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
        while let Some(job) = jobs.last() {
            moving = memory_is_short(moving);
            let wait = if moving {
                if !job.move_to_swap(STEP_BYTES) {
                    jobs.pop();
                }
                Duration::ZERO
            } else {
                TICK
            };
            // A job that resumed needs its memory, so look for a new list after each step.
            match lists.recv_timeout(wait) {
                Ok(list) => jobs = lists.try_iter().last().unwrap_or(list),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// Whether to move memory. That begins when less than Cede's reserve is available, and goes on
/// until a quarter of the RAM is, so that a paused job finds enough room to resume. A fifth of
/// swap stays free, because systemd-oomd may kill whoever uses the most once it is 90% full.
pub(super) fn memory_is_short(moving: bool) -> bool {
    let read = || {
        let (available_bytes, total_bytes, reserve_bytes) = read_host_meminfo()?;
        let enough = if moving {
            total_bytes / 4
        } else {
            reserve_bytes
        };
        let info = fs::read_to_string("/proc/meminfo")?;
        let swap_free_bytes = meminfo_bytes(&info, "SwapFree:")?;
        let swap_total_bytes = meminfo_bytes(&info, "SwapTotal:")?;
        anyhow::Ok(available_bytes < enough && swap_free_bytes > swap_total_bytes / 5)
    };
    read().unwrap_or(false)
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
    fn moves_the_last_paused_job_first_and_only_while_memory_is_short() {
        let root = tempfile::tempdir().unwrap();
        let file = |name: &str| root.path().join(name).join("memory.reclaim");
        let job = |name: &str| {
            let dir = root.path().join(name);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
            for control in ["cgroup.kill", "cgroup.procs", "memory.reclaim"] {
                fs::write(dir.join(control), "").unwrap();
            }
            Arc::new(JobCgroup::open_at(root.path(), &format!("/{name}")).unwrap())
        };
        let moved = |name: &str| fs::read_to_string(file(name)).unwrap();
        let (first, second, empty) = (job("first"), job("second"), job("empty"));
        // Nothing can be moved out of this one, like when all of its memory is in swap.
        fs::remove_file(file("empty")).unwrap();

        let short = Arc::new(AtomicBool::new(false));
        let checks = Arc::new(AtomicU32::new(0));
        let lists = start({
            let (short, checks) = (Arc::clone(&short), Arc::clone(&checks));
            move |_| {
                checks.fetch_add(1, SeqCst);
                short.load(SeqCst)
            }
        });
        lists.send(vec![Arc::clone(&first), second, empty]).unwrap();
        wait_for("two checks", || checks.load(SeqCst) >= 2);
        assert_eq!(moved("second"), "", "moved while enough memory was left");

        short.store(true, SeqCst);
        wait_for("the second job", || {
            moved("second") == "67108864 swappiness=max"
        });
        assert_eq!(moved("first"), "", "the last job in line comes first");

        lists.send(vec![first]).unwrap();
        wait_for("the first job", || !moved("first").is_empty());
        fs::write(file("second"), "").unwrap();
        let before = checks.load(SeqCst);
        wait_for("two more checks", || checks.load(SeqCst) >= before + 2);
        assert_eq!(moved("second"), "", "a job that resumed keeps its memory");
    }
}

//! How much memory each running job already uses.
use super::process_cgroup_path;
use cede::is_same_or_descendant_limit;
use std::{collections::HashSet, fs};

/// Add up the private memory of a job and its descendants, in bytes.
///
/// Only processes inside `limit_path` count, because memory elsewhere did not
/// lower the free memory below that limit. Shared pages count in proportion to
/// the processes that share them. Shared memory, swap, detached children and
/// anything Cede cannot read do not count, so the job's reservation stays held
/// back for them. `seen` stops one process from counting for two jobs.
pub(super) fn job_bytes(pid: u32, limit_path: &str, seen: &mut HashSet<u32>) -> u64 {
    let mut pending = vec![pid];
    let mut total = 0u64;
    while let Some(pid) = pending.pop() {
        if !seen.insert(pid) {
            continue;
        }
        pending.extend(children(pid));
        let inside = process_cgroup_path(&pid.to_string())
            .is_ok_and(|cgroup| is_same_or_descendant_limit(&cgroup, limit_path));
        if inside && let Some(bytes) = private_bytes(pid) {
            total = total.saturating_add(bytes);
        }
    }
    total
}

fn children(pid: u32) -> Vec<u32> {
    let Ok(threads) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    threads
        .flatten()
        .filter_map(|thread| fs::read_to_string(thread.path().join("children")).ok())
        .flat_map(|list| {
            list.split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect()
}

fn private_bytes(pid: u32) -> Option<u64> {
    parse_private_bytes(&fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?)
}

fn parse_private_bytes(rollup: &str) -> Option<u64> {
    let field = |name: &str| {
        rollup
            .lines()
            .find_map(|line| line.strip_prefix(name))?
            .trim()
            .strip_suffix(" kB")?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    };
    // Pages freed with MADV_FREE stay in Pss_Anon until Linux takes them, but
    // the free memory readings already count them as free.
    Some(field("Pss_Anon:")?.saturating_sub(field("LazyFree:")?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn reads_private_memory_or_reports_nothing() {
        let rollup = "55c3-7ffd ---p 00000000 00:00 0  [rollup]\nRss:    2584 kB\nPss_Anon:    168 kB\nPss_Shmem:   900 kB\nLazyFree:     40 kB\n";
        assert_eq!(parse_private_bytes(rollup), Some(128 * 1024));
        assert_eq!(parse_private_bytes("Pss_Anon: 168 kB\n"), None);
        assert_eq!(parse_private_bytes("Rss: 2584 kB\n"), None);
        assert_eq!(parse_private_bytes("Pss_Anon: 168\n"), None);
    }

    #[test]
    fn counts_descendants_once_and_only_inside_the_limit() {
        let mut parent = Command::new("sh")
            .args(["-c", "sleep 30 & echo ready; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut ready = [0u8; 6];
        std::io::Read::read_exact(parent.stdout.as_mut().expect("stdout"), &mut ready)
            .expect("ready");
        let cgroup = process_cgroup_path("self").expect("cgroup");
        let mut seen = HashSet::new();
        let used = job_bytes(parent.id(), &cgroup, &mut seen);
        let again = job_bytes(parent.id(), &cgroup, &mut seen);
        let processes = seen.len();
        let elsewhere = job_bytes(parent.id(), "/elsewhere.slice", &mut HashSet::new());
        for pid in seen {
            let _ = Command::new("kill").arg(pid.to_string()).status();
        }
        parent.wait().expect("wait");
        assert!(used > 0);
        assert_eq!(processes, 2);
        assert_eq!(again, 0);
        assert_eq!(elsewhere, 0);
    }
}

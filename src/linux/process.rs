//! Read Linux process identity and ancestry from `/proc`.
use std::fs;

fn proc_stat_fields(pid: u32) -> Option<(u32, u64)> {
    // Read raw bytes because Linux process names in /proc/<pid>/stat may
    // contain non-UTF-8 bytes or closing parentheses.
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.iter().rposition(|&b| b == b')')?;
    let after = std::str::from_utf8(raw.get(rparen + 1..)?).ok()?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    let parent = fields.next()?.parse::<u32>().ok()?;
    // Field 22 (starttime) is index 19 after the state field (index 0).
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((parent, starttime))
}

pub(super) fn process_identity(pid: u32) -> Option<(u32, u64)> {
    let (_, starttime) = proc_stat_fields(pid)?;
    Some((pid, starttime))
}

pub(super) fn process_identity_for_raw_pid(pid: i32) -> Option<(u32, u64)> {
    let pid = u32::try_from(pid).ok()?;
    process_identity(pid)
}

pub(super) fn ancestor_identities(peer: (u32, u64)) -> Vec<(u32, u64)> {
    let (start_pid, expected_start) = peer;
    let Some((first_ppid, actual_start)) = proc_stat_fields(start_pid) else {
        return Vec::new();
    };
    if actual_start != expected_start {
        return Vec::new();
    }
    let mut chain = vec![(start_pid, actual_start)];
    let mut current = first_ppid;
    loop {
        if current <= 1 || chain.iter().any(|&(p, _)| p == current) {
            break;
        }
        let Some((parent, starttime)) = proc_stat_fields(current) else {
            break;
        };
        chain.push((current, starttime));
        current = parent;
    }
    chain
}

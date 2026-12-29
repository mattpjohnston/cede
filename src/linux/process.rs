//! Read Linux process identity and ancestry from `/proc`.
use std::{fs, io::ErrorKind};

fn parse_proc_stat_fields(raw: &[u8]) -> Option<(u32, u64)> {
    // Scan raw bytes for the last ')' because Linux process names in
    // /proc/<pid>/stat may contain non-UTF-8 bytes or closing parentheses.
    let rparen = raw.iter().rposition(|&b| b == b')')?;
    let after = std::str::from_utf8(raw.get(rparen + 1..)?).ok()?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    let parent = fields.next()?.parse::<u32>().ok()?;
    // Field 22 (starttime) is index 19 after the state field (index 0).
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((parent, starttime))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProcStatProbe {
    Running(u64),
    Gone,
    Unclear,
}

pub(super) fn is_gone_io_error(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::NotFound
        || err.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error())
}

pub(super) fn probe_process_start_ticks(pid: u32) -> ProcStatProbe {
    let raw = match fs::read(format!("/proc/{pid}/stat")) {
        Ok(raw) => raw,
        Err(err) if is_gone_io_error(&err) => return ProcStatProbe::Gone,
        Err(_) => return ProcStatProbe::Unclear,
    };
    match parse_proc_stat_fields(&raw) {
        Some((_, starttime)) => ProcStatProbe::Running(starttime),
        None => ProcStatProbe::Unclear,
    }
}

fn proc_stat_fields(pid: u32) -> Option<(u32, u64)> {
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_fields(&raw)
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

/// Whether this process ignores a signal, which a command it starts would inherit.
pub fn signal_ignored(signal: i32) -> std::io::Result<bool> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let mask = status.lines().find_map(|l| l.strip_prefix("SigIgn:"));
    Ok(mask
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << (signal - 1)) != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_invalid_utf8_and_parens_in_comm() {
        let mut raw = Vec::new();
        raw.extend_from_slice(
            b"42 (abcdefghijklmn\xc3) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0\n",
        );
        assert_eq!(parse_proc_stat_fields(&raw), Some((1, 987_654)));

        let with_parens = b"42 (a)b)c) Z 7 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 2 0 123456 0 0\n";
        assert_eq!(parse_proc_stat_fields(with_parens), Some((7, 123_456)));
    }
}

//! Decides if the processors have room for one more job.
//!
//! Builds that share busy processors finish later than builds that take turns, and
//! tests with time limits start to fail. This rule only ever delays a job that said
//! it can wait. Memory rules decide what is safe.

use alloc::collections::VecDeque;

/// Jobs that may run at once however busy the processors are.
pub const CPU_ROOM_JOBS: usize = 2;
/// Share of all processor time that must be idle before one more job starts.
pub const CPU_ROOM_IDLE_PCT: u64 = 50;
/// Idle time is measured over at least this long, all of it after the last start.
pub const CPU_ROOM_WINDOW_NS: u64 = 3_000_000_000;
/// With no start for this long, one more job starts even on busy processors, so
/// long jobs cannot keep the others waiting until they end.
pub const CPU_ROOM_MAX_WAIT_NS: u64 = 120_000_000_000;

/// Processor time since boot, summed over all processors, in any one unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub idle: u64,
    pub total: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuRoom {
    seen: VecDeque<(u64, CpuTimes)>,
    unreadable: bool,
    last_start_ns: Option<u64>,
}

impl CpuRoom {
    /// Add a reading. `None` means that processor time cannot be read here.
    pub fn note(&mut self, now_ns: u64, times: Option<CpuTimes>) {
        self.unreadable = times.is_none();
        // Cede reads only while a job waits, so an old reading says nothing about now.
        let stale = self
            .seen
            .back()
            .is_some_and(|&(at, _)| now_ns.saturating_sub(at) > 2 * CPU_ROOM_WINDOW_NS);
        if stale || self.unreadable {
            self.seen.clear();
        }
        self.seen.extend(times.map(|times| (now_ns, times)));
        while self
            .seen
            .get(1)
            .is_some_and(|&(at, _)| now_ns.saturating_sub(at) >= CPU_ROOM_WINDOW_NS)
        {
            self.seen.pop_front();
        }
    }

    /// Measure afresh, because a new job takes a moment to get busy.
    pub fn job_started(&mut self, now_ns: u64) {
        self.seen.clear();
        self.last_start_ns = Some(now_ns);
    }

    #[must_use]
    pub fn has_room(&self, now_ns: u64) -> bool {
        if self.unreadable
            || self
                .last_start_ns
                .is_some_and(|at| now_ns.saturating_sub(at) >= CPU_ROOM_MAX_WAIT_NS)
        {
            return true;
        }
        let (Some((from, first)), Some((to, last))) = (self.seen.front(), self.seen.back()) else {
            return false;
        };
        let idle = u128::from(last.idle.saturating_sub(first.idle));
        let total = u128::from(last.total.saturating_sub(first.total));
        to.saturating_sub(*from) >= CPU_ROOM_WINDOW_NS
            && idle * 100 >= total * u128::from(CPU_ROOM_IDLE_PCT)
    }
}

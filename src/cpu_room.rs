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
        // After a restart, jobs may run that this process did not start.
        self.last_start_ns.get_or_insert(now_ns);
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
            // The counts can stand still or step back. That is not idle time.
            && total > 0
            && idle * 100 >= total * u128::from(CPU_ROOM_IDLE_PCT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000_000;

    /// Feed one reading per second and return the first second with room.
    fn first_room(readings: impl IntoIterator<Item = Option<(u64, u64)>>) -> Option<u64> {
        let mut room = CpuRoom::default();
        (1..).zip(readings).find_map(|(at, reading)| {
            let times = reading.map(|(idle, total)| CpuTimes { idle, total });
            room.note(at * SEC, times);
            room.has_room(at * SEC).then_some(at)
        })
    }

    #[test]
    fn needs_three_seconds_of_half_idle_processors() {
        assert_eq!(first_room((1..9).map(|t| Some((5 * t, 10 * t)))), Some(4));
        assert_eq!(first_room((1..99).map(|t| Some((4 * t, 10 * t)))), None);
        // Processor time cannot be read here.
        assert_eq!(first_room([None]), Some(1));
    }

    #[test]
    fn counts_that_stand_still_or_step_back_are_not_idle_time() {
        assert_eq!(first_room((1..99).map(|_| Some((5, 10)))), None);
        // Busy processors, and the idle count loses 500 in the third second.
        let idle = [600, 600, 100, 100, 100, 100, 100];
        let busy = (1..).map(|t| 100 * t);
        let readings = idle.into_iter().zip(busy).map(|(i, b)| Some((i, i + b)));
        assert_eq!(first_room(readings), None);
        // The busy count steps back, so three new seconds are needed.
        let busy = [900, 900, 100, 100, 100, 100, 100];
        let idle = (1..).map(|t| 100 * t);
        let readings = idle.zip(busy).map(|(i, b)| Some((i, i + b)));
        assert_eq!(first_room(readings), Some(6));
    }
}

//! Pure OS-independent emergency memory guard state machine.
//! No OS calls, clock reads, or I/O; constants named once.

use crate::scheduler::JobId;
use alloc::vec::Vec;

pub const TICK_MS: u64 = 100;
pub const WINDOW_MS: u64 = 1_000;
pub const MAX_TICK_GAP_MS: u64 = 1_500;
pub const PSI_FAIL_THAW_MS: u64 = 1_000;
pub const NO_USABLE_PSI_THAW_MS: u64 = 5_000;
pub const PAUSE_PCT: u8 = 20;
pub const RESUME_BELOW_PCT: u8 = 5;
pub const STOP_DELAY_MS: u64 = 3_000;
pub const STOP_REPEAT_MS: u64 = 3_000;
pub const RESUME_CALM_MS: u64 = 3_000;
pub const RESUME_BACKOFF_MAX_MS: u64 = 60_000;
pub const BACKOFF_RESET_MS: u64 = 60_000;
pub const RESUME_STEP_MS: u64 = 2_000;
pub const MIDDLE_THAW_MS: u64 = 30_000;
pub const RELAPSE_WINDOW_MS: u64 = 10_000;
pub const MIN_STOP_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RESTARTS_PER_MIN: usize = 5;
pub const RESTART_WINDOW_MS: u64 = 60_000;

const PSI_RING_LEN: usize = 32;

/// Outcome of sampling memory PSI on one tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StallReading {
    /// Readings are working, but the 1 s window does not have a full span yet.
    Filling,
    /// Valid stall percentage (`0..=100`).
    Pct(u8),
    /// Reading or parsing the PSI source failed on this tick.
    Failed,
}

/// Cgroup operations needed by [`GuardState`].
pub trait GuardOps {
    fn memory_bytes(&mut self, id: JobId) -> u64;
    fn freeze(&mut self, id: JobId) -> bool;
    fn thaw(&mut self, id: JobId) -> bool;
    fn kill(&mut self, id: JobId) -> bool;
}

/// Parse the `full` `total=` stall counter in microseconds from `/proc/pressure/memory`.
#[must_use]
pub fn parse_psi_full_total_us(text: &str) -> Option<u64> {
    text.lines()
        .find(|line| line.starts_with("full "))?
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("total="))?
        .parse()
        .ok()
}

fn stall_pct(stall_us: u64, span_ms: u64) -> u8 {
    let raw = u128::from(stall_us) / (10 * u128::from(span_ms));
    u8::try_from(raw.min(100)).unwrap_or(100)
}

/// Fixed-size ring buffer computing stall percentages without heap allocation.
#[derive(Clone, Debug, Default)]
pub struct PsiWindow {
    samples: [(u64, u64); PSI_RING_LEN],
    head: usize,
    len: usize,
}

impl PsiWindow {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: [(0, 0); PSI_RING_LEN],
            head: 0,
            len: 0,
        }
    }

    pub const fn reset(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    pub fn push(&mut self, now_ms: u64, total_us: u64) -> StallReading {
        if self.len > 0 {
            let (prev_ms, prev_total) = self.samples[(self.head + PSI_RING_LEN - 1) % PSI_RING_LEN];
            if now_ms < prev_ms {
                self.samples[0] = (now_ms, total_us);
                self.head = 1;
                self.len = 1;
                return StallReading::Filling;
            }
            let gap_ms = now_ms - prev_ms;
            if gap_ms > MAX_TICK_GAP_MS {
                let pct = stall_pct(total_us.saturating_sub(prev_total), gap_ms);
                self.samples[0] = (now_ms, total_us);
                self.head = 1;
                self.len = 1;
                return StallReading::Pct(pct);
            }
        }
        let mut pct = None;
        for back in 1..=self.len {
            let (t0, v0) = self.samples[(self.head + PSI_RING_LEN - back) % PSI_RING_LEN];
            let span_ms = now_ms.saturating_sub(t0);
            if span_ms >= WINDOW_MS {
                pct = Some(stall_pct(total_us.saturating_sub(v0), span_ms));
                break;
            }
        }
        self.samples[self.head] = (now_ms, total_us);
        self.head = (self.head + 1) % PSI_RING_LEN;
        self.len = (self.len + 1).min(PSI_RING_LEN);
        pct.map_or(StallReading::Filling, StallReading::Pct)
    }
}

/// Sliding-window cap on automatic guard restarts.
#[derive(Clone, Debug, Default)]
pub struct RestartLimiter {
    stamps_ms: Vec<u64>,
}

impl RestartLimiter {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stamps_ms: Vec::new(),
        }
    }

    pub fn allow(&mut self, now_ms: u64) -> bool {
        self.stamps_ms
            .retain(|&ts| now_ms.saturating_sub(ts) < RESTART_WINDOW_MS);
        if self.stamps_ms.len() >= MAX_RESTARTS_PER_MIN {
            return false;
        }
        self.stamps_ms.push(now_ms);
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardAction {
    Pause(JobId),
    Resume(JobId),
    Stop(JobId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GuardJob {
    id: JobId,
    parent: Option<JobId>,
    can_stop: bool,
    added_seq: u64,
    paused: bool,
    thaw_pending: bool,
}

#[derive(Clone, Debug)]
pub struct GuardState {
    jobs: Vec<GuardJob>,
    next_seq: u64,
    min_stop_bytes: u64,
    last_tick_ms: Option<u64>,
    last_usable_pct_ms: Option<u64>,
    high_since_ms: Option<u64>,
    stopped_in_high: bool,
    prev_high_late: bool,
    calm_since_ms: Option<u64>,
    calm_last_thaw_ms: Option<u64>,
    below_pause_since_ms: Option<u64>,
    last_thaw_ms: Option<u64>,
    resume_calm_ms: u64,
    unpaused_since_ms: Option<u64>,
    psi_fail_since_ms: Option<u64>,
    psi_unhealthy: bool,
}

impl Default for GuardState {
    fn default() -> Self {
        Self::new(MIN_STOP_BYTES)
    }
}

impl GuardState {
    #[must_use]
    pub const fn new(min_stop_bytes: u64) -> Self {
        Self {
            jobs: Vec::new(),
            next_seq: 0,
            min_stop_bytes,
            last_tick_ms: None,
            last_usable_pct_ms: None,
            high_since_ms: None,
            stopped_in_high: false,
            prev_high_late: false,
            calm_since_ms: None,
            calm_last_thaw_ms: None,
            below_pause_since_ms: None,
            last_thaw_ms: None,
            resume_calm_ms: RESUME_CALM_MS,
            unpaused_since_ms: None,
            psi_fail_since_ms: None,
            psi_unhealthy: false,
        }
    }

    #[must_use]
    pub fn with_capacity(capacity: usize, min_stop_bytes: u64) -> Self {
        Self {
            jobs: Vec::with_capacity(capacity),
            ..Self::new(min_stop_bytes)
        }
    }

    pub const fn set_min_stop_bytes(&mut self, bytes: u64) {
        self.min_stop_bytes = bytes;
    }

    #[must_use]
    pub const fn psi_unhealthy(&self) -> bool {
        self.psi_unhealthy
    }

    pub const fn set_psi_unhealthy(&mut self, unhealthy: bool) {
        self.psi_unhealthy = unhealthy;
    }

    #[must_use]
    pub fn any_paused(&self) -> bool {
        self.jobs.iter().any(|j| j.paused)
    }

    fn any_actively_paused(&self) -> bool {
        self.jobs.iter().any(|j| j.paused && !j.thaw_pending)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// Track a job. Freeze it at once if others are paused; otherwise thaw it so
    /// a replacement guard starts from a known unpaused state.
    pub fn add_job(
        &mut self,
        id: JobId,
        parent: Option<JobId>,
        can_stop: bool,
        ops: &mut impl GuardOps,
    ) -> Option<GuardAction> {
        if self.jobs.iter().any(|j| j.id == id) {
            return None;
        }
        let added_seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let (paused, thaw_pending) = if self.any_actively_paused() {
            (ops.freeze(id), false)
        } else {
            (false, !ops.thaw(id))
        };
        if paused {
            // A job is stopped only after 3 s of high stall once every job is paused.
            self.high_since_ms = None;
            self.stopped_in_high = false;
            self.unpaused_since_ms = None;
        }
        self.jobs.push(GuardJob {
            id,
            parent,
            can_stop,
            added_seq,
            paused,
            thaw_pending,
        });
        paused.then_some(GuardAction::Pause(id))
    }

    /// Stop tracking a job. Returns whether it was paused.
    pub fn remove_job(&mut self, id: JobId) -> bool {
        let Some(pos) = self.jobs.iter().position(|j| j.id == id) else {
            return false;
        };
        let was_paused = self.jobs.remove(pos).paused;
        if !self.any_paused() {
            self.clear_active_timers();
            if was_paused {
                self.unpaused_since_ms = self.last_tick_ms;
            }
        }
        was_paused
    }

    pub fn tick_into(
        &mut self,
        now_ms: u64,
        reading: StallReading,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) {
        let clock_back = self.last_tick_ms.is_some_and(|prev| now_ms < prev);
        let late = clock_back
            || self
                .last_tick_ms
                .is_some_and(|prev| now_ms - prev > MAX_TICK_GAP_MS);
        self.last_tick_ms = Some(now_ms);
        if clock_back {
            self.clear_active_timers();
            self.prev_high_late = false;
        }
        self.update_backoff_reset(now_ms);
        match reading {
            StallReading::Failed => self.step_failed(now_ms, ops, out),
            StallReading::Filling => self.step_filling(now_ms, ops, out),
            StallReading::Pct(pct) => {
                self.psi_fail_since_ms = None;
                self.psi_unhealthy = false;
                self.last_usable_pct_ms = Some(now_ms);
                let allow_stop = !late || self.prev_high_late;
                self.prev_high_late = late && pct >= PAUSE_PCT;
                if pct >= PAUSE_PCT {
                    self.step_high(now_ms, allow_stop, ops, out);
                } else if pct < RESUME_BELOW_PCT {
                    self.step_calm(now_ms, late, ops, out);
                } else {
                    self.step_middle(now_ms, late, ops, out);
                }
            }
        }
    }

    pub fn tick(
        &mut self,
        now_ms: u64,
        reading: StallReading,
        ops: &mut impl GuardOps,
    ) -> Vec<GuardAction> {
        let mut out = Vec::new();
        self.tick_into(now_ms, reading, ops, &mut out);
        out
    }

    fn update_backoff_reset(&mut self, now_ms: u64) {
        if self.any_paused() {
            self.unpaused_since_ms = None;
        } else if let Some(since) = self.unpaused_since_ms {
            if now_ms.saturating_sub(since) >= BACKOFF_RESET_MS {
                self.resume_calm_ms = RESUME_CALM_MS;
            }
        } else {
            self.unpaused_since_ms = Some(now_ms);
        }
    }

    fn clear_active_timers(&mut self) {
        self.high_since_ms = None;
        self.stopped_in_high = false;
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        self.below_pause_since_ms = None;
    }

    fn no_usable_pct_expired(&mut self, now_ms: u64) -> bool {
        if !self.any_paused() {
            return false;
        }
        let since = *self.last_usable_pct_ms.get_or_insert(now_ms);
        now_ms.saturating_sub(since) >= NO_USABLE_PSI_THAW_MS
    }

    fn has_children(&self, id: JobId) -> bool {
        self.jobs.iter().any(|j| j.parent == Some(id))
    }

    fn select_stop_victim(&self, ops: &mut impl GuardOps) -> Option<JobId> {
        let mut best: Option<(u64, JobId)> = None;
        for job in &self.jobs {
            if !job.paused
                || job.thaw_pending
                || !job.can_stop
                || self.has_children(job.id)
                || ops.memory_bytes(job.id) < self.min_stop_bytes
            {
                continue;
            }
            if best.is_none_or(|(seq, _)| job.added_seq > seq) {
                best = Some((job.added_seq, job.id));
            }
        }
        best.map(|(_, id)| id)
    }

    fn stop_victim(&mut self, now_ms: u64, ops: &mut impl GuardOps, out: &mut Vec<GuardAction>) {
        let Some(victim) = self.select_stop_victim(ops) else {
            return;
        };
        if !ops.kill(victim) {
            return;
        }
        let _ = self.remove_job(victim);
        self.high_since_ms = self.any_paused().then_some(now_ms);
        self.stopped_in_high = self.any_paused();
        out.push(GuardAction::Stop(victim));
    }

    fn try_thaw_at(
        &mut self,
        pos: usize,
        now_ms: u64,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
        set_relapse: bool,
    ) -> bool {
        let id = self.jobs[pos].id;
        let was_paused = self.jobs[pos].paused;
        if ops.thaw(id) {
            self.jobs[pos].paused = false;
            self.jobs[pos].thaw_pending = false;
            if was_paused {
                if set_relapse {
                    self.last_thaw_ms = Some(now_ms);
                }
                self.below_pause_since_ms = Some(now_ms);
                out.push(GuardAction::Resume(id));
                if !self.any_paused() {
                    self.clear_active_timers();
                    self.unpaused_since_ms = Some(now_ms);
                }
            }
            true
        } else {
            self.jobs[pos].thaw_pending = true;
            false
        }
    }

    fn retry_pending_thaws(
        &mut self,
        now_ms: u64,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
        set_relapse: bool,
    ) -> bool {
        let mut resumed_any = false;
        for pos in 0..self.jobs.len() {
            if self.jobs[pos].thaw_pending {
                let was_paused = self.jobs[pos].paused;
                if self.try_thaw_at(pos, now_ms, ops, out, set_relapse) && was_paused {
                    resumed_any = true;
                }
            }
        }
        resumed_any
    }

    fn thaw_all_paused(
        &mut self,
        now_ms: u64,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) {
        self.last_thaw_ms = None;
        self.prev_high_late = false;
        for pos in 0..self.jobs.len() {
            if self.jobs[pos].paused || self.jobs[pos].thaw_pending {
                let _ = self.try_thaw_at(pos, now_ms, ops, out, false);
            }
        }
        if !self.any_paused() {
            self.clear_active_timers();
        }
    }

    fn thaw_oldest(
        &mut self,
        now_ms: u64,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
        set_relapse: bool,
    ) -> bool {
        let Some(pos) = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| j.paused && !j.thaw_pending)
            .min_by_key(|(_, j)| j.added_seq)
            .map(|(i, _)| i)
        else {
            return false;
        };
        if !self.try_thaw_at(pos, now_ms, ops, out, set_relapse) {
            self.below_pause_since_ms = Some(now_ms);
        }
        true
    }

    fn step_filling(&mut self, now_ms: u64, ops: &mut impl GuardOps, out: &mut Vec<GuardAction>) {
        self.psi_fail_since_ms = None;
        self.psi_unhealthy = false;
        if self.no_usable_pct_expired(now_ms) {
            self.thaw_all_paused(now_ms, ops, out);
        } else {
            let _ = self.retry_pending_thaws(now_ms, ops, out, false);
        }
    }

    fn step_failed(&mut self, now_ms: u64, ops: &mut impl GuardOps, out: &mut Vec<GuardAction>) {
        self.clear_active_timers();
        self.last_thaw_ms = None;
        self.prev_high_late = false;
        let since = *self.psi_fail_since_ms.get_or_insert(now_ms);
        let continuous_fail =
            self.psi_unhealthy || now_ms.saturating_sub(since) >= PSI_FAIL_THAW_MS;
        if continuous_fail {
            self.psi_unhealthy = true;
        }
        if continuous_fail || self.no_usable_pct_expired(now_ms) {
            self.thaw_all_paused(now_ms, ops, out);
        } else {
            let _ = self.retry_pending_thaws(now_ms, ops, out, false);
        }
    }

    fn step_high(
        &mut self,
        now_ms: u64,
        allow_stop: bool,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) {
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        self.below_pause_since_ms = None;
        let mut newly_paused = false;
        for job in &mut self.jobs {
            if job.paused {
                job.thaw_pending = false;
            } else if ops.freeze(job.id) {
                job.paused = true;
                job.thaw_pending = false;
                newly_paused = true;
                out.push(GuardAction::Pause(job.id));
            }
        }
        if newly_paused {
            self.unpaused_since_ms = None;
            self.high_since_ms = Some(now_ms);
            self.stopped_in_high = false;
            if self
                .last_thaw_ms
                .is_some_and(|t| now_ms.saturating_sub(t) <= RELAPSE_WINDOW_MS)
            {
                self.last_thaw_ms = None;
                self.resume_calm_ms = self
                    .resume_calm_ms
                    .saturating_mul(2)
                    .min(RESUME_BACKOFF_MAX_MS);
            }
            return;
        }
        if !self.any_paused() {
            return self.clear_active_timers();
        }
        let wait_ms = if self.stopped_in_high {
            STOP_REPEAT_MS
        } else {
            STOP_DELAY_MS
        };
        match self.high_since_ms {
            None => {
                self.high_since_ms = Some(now_ms);
                self.stopped_in_high = false;
            }
            Some(since) if allow_stop && now_ms.saturating_sub(since) >= wait_ms => {
                self.stop_victim(now_ms, ops, out);
            }
            Some(_) => {}
        }
    }

    fn step_calm(
        &mut self,
        now_ms: u64,
        late: bool,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) {
        self.high_since_ms = None;
        self.stopped_in_high = false;
        let resumed = self.retry_pending_thaws(now_ms, ops, out, true);
        if !self.any_paused() {
            return self.clear_active_timers();
        }
        if late {
            self.calm_since_ms = Some(now_ms);
            self.calm_last_thaw_ms = None;
            self.below_pause_since_ms = Some(now_ms);
        } else if resumed {
            self.calm_last_thaw_ms = Some(now_ms);
        }
        let _ = self.below_pause_since_ms.get_or_insert(now_ms);
        let calm_since = *self.calm_since_ms.get_or_insert(now_ms);
        let ready = match self.calm_last_thaw_ms {
            None => now_ms.saturating_sub(calm_since) >= self.resume_calm_ms,
            Some(last) => now_ms.saturating_sub(last) >= RESUME_STEP_MS,
        };
        if ready && self.thaw_oldest(now_ms, ops, out, true) && self.any_paused() {
            self.calm_last_thaw_ms = Some(now_ms);
        }
    }

    fn step_middle(
        &mut self,
        now_ms: u64,
        late: bool,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) {
        self.high_since_ms = None;
        self.stopped_in_high = false;
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        let _ = self.retry_pending_thaws(now_ms, ops, out, true);
        if !self.any_paused() {
            return self.clear_active_timers();
        }
        if late {
            self.below_pause_since_ms = Some(now_ms);
        }
        let since = *self.below_pause_since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= MIDDLE_THAW_MS.max(self.resume_calm_ms) {
            let _ = self.thaw_oldest(now_ms, ops, out, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::{BTreeMap, BTreeSet};
    use alloc::vec;

    const BIG: u64 = MIN_STOP_BYTES;
    const SMALL: u64 = MIN_STOP_BYTES - 1;
    const J1: JobId = JobId(1);
    const J2: JobId = JobId(2);
    const J3: JobId = JobId(3);

    #[derive(Default)]
    struct FakeOps {
        mem: BTreeMap<JobId, u64>,
        default_mem: u64,
        fail_freeze: BTreeSet<JobId>,
        fail_thaw: BTreeSet<JobId>,
        fail_kill: BTreeSet<JobId>,
        thaw_calls: Vec<JobId>,
        kill_calls: Vec<JobId>,
    }

    impl FakeOps {
        fn all_big() -> Self {
            Self {
                default_mem: BIG,
                ..Self::default()
            }
        }
    }

    impl GuardOps for FakeOps {
        fn memory_bytes(&mut self, id: JobId) -> u64 {
            self.mem.get(&id).copied().unwrap_or(self.default_mem)
        }
        fn freeze(&mut self, id: JobId) -> bool {
            !self.fail_freeze.contains(&id)
        }
        fn thaw(&mut self, id: JobId) -> bool {
            self.thaw_calls.push(id);
            !self.fail_thaw.contains(&id)
        }
        fn kill(&mut self, id: JobId) -> bool {
            self.kill_calls.push(id);
            !self.fail_kill.contains(&id)
        }
    }

    fn run_ticks(
        g: &mut GuardState,
        ops: &mut FakeOps,
        from_ms: u64,
        to_ms: u64,
        reading: StallReading,
    ) -> Vec<(u64, GuardAction)> {
        let mut events = Vec::new();
        let mut t = from_ms;
        while t <= to_ms {
            for action in g.tick(t, reading, ops) {
                events.push((t, action));
            }
            t += TICK_MS;
        }
        events
    }

    #[test]
    fn psi_parse_window_boundaries_and_late_tick_window() {
        let psi =
            "some avg10=1.00 total=999\nfull avg10=2.00 avg60=1.00 avg300=0.50 total=123456\n";
        assert_eq!(parse_psi_full_total_us(psi), Some(123_456));
        assert_eq!(parse_psi_full_total_us("some avg10=0.00 total=10\n"), None);
        for (us, want) in [(199_999, 19), (200_000, 20), (49_999, 4), (50_000, 5)] {
            let mut w = PsiWindow::new();
            assert_eq!(w.push(0, 0), StallReading::Filling);
            assert_eq!(w.push(900, 0), StallReading::Filling);
            assert_eq!(w.push(1_000, us), StallReading::Pct(want));
        }

        // Gap of 1500 ms uses the normal window; gap of 1501 ms uses stall share over the
        // gap and resets the ring so following normal ticks build a fresh 1 s window.
        let mut w = PsiWindow::new();
        assert_eq!(w.push(0, 0), StallReading::Filling);
        assert_eq!(w.push(1_500, 300_000), StallReading::Pct(20));
        assert_eq!(w.push(3_001, 900_000), StallReading::Pct(39));
        assert_eq!(w.push(3_901, 1_500_000), StallReading::Filling);
        assert_eq!(w.push(4_001, 1_500_000), StallReading::Pct(60));
    }

    #[test]
    fn pause_stop_and_parent_child_table_rules() {
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        assert_eq!(g.add_job(J1, None, true, &mut ops), None);
        assert_eq!(g.add_job(J2, None, true, &mut ops), None);
        assert_eq!(g.tick(1_000, StallReading::Pct(19), &mut ops), vec![]);
        assert_eq!(
            g.tick(1_100, StallReading::Pct(20), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_200, 4_000, StallReading::Pct(20)),
            vec![]
        );
        assert_eq!(
            g.tick(4_100, StallReading::Pct(20), &mut ops),
            vec![GuardAction::Stop(J2)]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 4_200, 7_000, StallReading::Pct(20)),
            vec![]
        );
        assert_eq!(
            g.tick(7_100, StallReading::Pct(20), &mut ops),
            vec![GuardAction::Stop(J1)]
        );
        assert!(g.is_empty());

        // Under-64 MiB child does not allow stopping parent; older unrelated job stops instead.
        let mut gp = GuardState::default();
        let mut ops = FakeOps::all_big();
        ops.mem.insert(J3, SMALL);
        gp.add_job(J1, None, true, &mut ops);
        gp.add_job(J2, None, true, &mut ops);
        gp.add_job(J3, Some(J2), true, &mut ops);
        assert_eq!(gp.tick(1_000, StallReading::Pct(25), &mut ops).len(), 3);
        assert_eq!(
            run_ticks(&mut gp, &mut ops, 1_100, 3_900, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(
            gp.tick(4_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );
        assert_eq!(
            run_ticks(&mut gp, &mut ops, 4_100, 7_000, StallReading::Pct(25)),
            vec![]
        );
        assert!(gp.remove_job(J3));
        assert_eq!(
            gp.tick(7_100, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J2)]
        );
    }

    #[test]
    fn resume_calm_middle_and_restart_limiter_rules() {
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        for id in [J1, J2, J3] {
            g.add_job(id, None, true, &mut ops);
        }
        assert_eq!(g.tick(1_000, StallReading::Filling, &mut ops), vec![]);
        assert_eq!(g.tick(1_100, StallReading::Pct(20), &mut ops).len(), 3);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_200, 6_900, StallReading::Pct(5)),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 7_000, 9_900, StallReading::Pct(4)),
            vec![]
        );
        assert_eq!(
            g.tick(10_000, StallReading::Pct(4), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 10_100, 11_900, StallReading::Pct(4)),
            vec![]
        );
        assert_eq!(
            g.tick(12_000, StallReading::Pct(4), &mut ops),
            vec![GuardAction::Resume(J2)]
        );
        assert_eq!(g.tick(12_100, StallReading::Pct(5), &mut ops), vec![]);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 12_200, 15_100, StallReading::Pct(4)),
            vec![]
        );
        assert_eq!(
            g.tick(15_200, StallReading::Pct(4), &mut ops),
            vec![GuardAction::Resume(J3)]
        );

        // Middle band (5..20%): 29.9 s waits, 30.0 s thaws oldest anyway.
        let mut gm = GuardState::default();
        gm.add_job(J1, None, true, &mut ops);
        gm.add_job(J2, None, true, &mut ops);
        assert_eq!(gm.tick(1_000, StallReading::Pct(25), &mut ops).len(), 2);
        assert_eq!(
            run_ticks(&mut gm, &mut ops, 1_100, 31_000, StallReading::Pct(10)),
            vec![]
        );
        assert_eq!(
            gm.tick(31_100, StallReading::Pct(5), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut gm, &mut ops, 31_200, 61_000, StallReading::Pct(19)),
            vec![]
        );
        assert_eq!(
            gm.tick(61_100, StallReading::Pct(10), &mut ops),
            vec![GuardAction::Resume(J2)]
        );

        let mut lim = RestartLimiter::new();
        for i in 0..5 {
            assert!(lim.allow(1_000 + i * 1_000));
        }
        assert!(!lim.allow(59_000));
        assert!(lim.allow(61_000));
    }

    #[test]
    fn psi_failure_and_adopted_rules() {
        // 1 s of failed PSI readings thaws every job and marks unhealthy; valid reading recovers.
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, true, &mut ops);
        g.add_job(J2, None, true, &mut ops);
        assert_eq!(g.tick(1_000, StallReading::Pct(25), &mut ops).len(), 2);
        // Short Filling (< 5 s) does not count as failed and does not thaw.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_100, 2_500, StallReading::Filling),
            vec![]
        );
        assert!(!g.psi_unhealthy() && g.any_paused());
        // Failed for 900 ms does not thaw yet.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 2_600, 3_500, StallReading::Failed),
            vec![]
        );
        assert!(!g.psi_unhealthy() && g.any_paused());
        // At 1000 ms of Failed readings, thaw everything and mark unhealthy.
        assert_eq!(
            g.tick(3_600, StallReading::Failed, &mut ops),
            vec![GuardAction::Resume(J1), GuardAction::Resume(J2)]
        );
        assert!(g.psi_unhealthy() && !g.any_paused());
        // Recovery when readings return: pauses again without stopping.
        assert_eq!(g.tick(3_700, StallReading::Filling, &mut ops), vec![]);
        assert!(!g.psi_unhealthy());
        assert_eq!(
            g.tick(3_800, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );

        // Adopted job (can_stop = false) may pause and resume, never stopped.
        let mut ga = GuardState::default();
        let mut ops = FakeOps::all_big();
        ga.add_job(J1, None, true, &mut ops);
        ga.add_job(J2, None, false, &mut ops);
        assert_eq!(ga.tick(1_000, StallReading::Pct(25), &mut ops).len(), 2);
        assert_eq!(
            run_ticks(&mut ga, &mut ops, 1_100, 3_900, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(
            ga.tick(4_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );
        assert_eq!(
            run_ticks(&mut ga, &mut ops, 4_100, 10_000, StallReading::Pct(25)),
            vec![]
        );
        assert!(ga.any_paused());
    }

    #[test]
    fn failed_freeze_thaw_and_kill_rules() {
        // Failed freeze is not paused and never stopped.
        let mut gf = GuardState::default();
        let mut ops = FakeOps::all_big();
        ops.fail_freeze.insert(J2);
        gf.add_job(J1, None, true, &mut ops);
        gf.add_job(J2, None, true, &mut ops);
        assert_eq!(
            gf.tick(1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut gf, &mut ops, 1_100, 3_900, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(
            gf.tick(4_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );
        assert_eq!(
            run_ticks(&mut gf, &mut ops, 4_100, 8_000, StallReading::Pct(25)),
            vec![]
        );

        // Failed thaw stays paused, retries each tick, and says resumed only on success.
        let mut gt = GuardState::default();
        let mut ops = FakeOps::all_big();
        gt.add_job(J1, None, true, &mut ops);
        gt.add_job(J2, None, true, &mut ops);
        ops.thaw_calls.clear();
        assert_eq!(gt.tick(1_000, StallReading::Pct(25), &mut ops).len(), 2);
        ops.fail_thaw.insert(J1);
        assert_eq!(
            run_ticks(&mut gt, &mut ops, 1_100, 4_100, StallReading::Pct(0)),
            vec![]
        );
        assert!(gt.any_paused() && ops.thaw_calls == vec![J1]);
        assert_eq!(gt.tick(4_200, StallReading::Pct(0), &mut ops), vec![]);
        assert_eq!(ops.thaw_calls, vec![J1, J1]);
        ops.fail_thaw.remove(&J1);
        assert_eq!(
            gt.tick(4_300, StallReading::Pct(0), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut gt, &mut ops, 4_400, 6_200, StallReading::Pct(0)),
            vec![]
        );
        assert_eq!(
            gt.tick(6_300, StallReading::Pct(0), &mut ops),
            vec![GuardAction::Resume(J2)]
        );

        // Failed kill does not emit Stop or remove job.
        let mut gk = GuardState::default();
        let mut ops = FakeOps::all_big();
        ops.fail_kill.insert(J1);
        gk.add_job(J1, None, true, &mut ops);
        assert_eq!(
            gk.tick(1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut gk, &mut ops, 1_100, 4_000, StallReading::Pct(25)),
            vec![]
        );
        assert!(!ops.kill_calls.is_empty() && gk.any_paused());
        ops.fail_kill.remove(&J1);
        assert_eq!(
            gk.tick(4_100, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );
    }

    #[test]
    fn late_tick_pauses_stops_on_second_starts_calm_and_ignores_sleep() {
        // Gap > 1.5 s computes stall share over the whole gap since the previous sample.
        let mut w = PsiWindow::new();
        assert_eq!(w.push(0, 0), StallReading::Filling);
        assert_eq!(w.push(2_000, 600_000), StallReading::Pct(30));
        // Over a 60 s sleep, stall share is close to zero.
        assert_eq!(w.push(62_000, 605_000), StallReading::Pct(0));

        // High late reading pauses jobs; one late reading alone never stops;
        // a second high late reading in a row stops once 3 s have passed.
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, true, &mut ops);
        g.add_job(J2, None, true, &mut ops);
        assert_eq!(g.tick(0, StallReading::Pct(0), &mut ops), vec![]);
        assert_eq!(
            g.tick(2_000, StallReading::Pct(30), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        assert_eq!(
            g.tick(5_000, StallReading::Pct(30), &mut ops),
            vec![GuardAction::Stop(J2)]
        );

        // Already paused for 2.5 s, then one late high reading alone must NOT stop;
        // a second consecutive high late reading stops.
        let mut g2 = GuardState::default();
        let mut ops = FakeOps::all_big();
        g2.add_job(J1, None, true, &mut ops);
        assert_eq!(
            g2.tick(1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut g2, &mut ops, 1_100, 3_500, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(g2.tick(6_000, StallReading::Pct(25), &mut ops), vec![]);
        assert_eq!(
            g2.tick(8_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );

        // Calm late reading starts calm timer from now (does not thaw immediately).
        let mut g3 = GuardState::default();
        let mut ops = FakeOps::all_big();
        g3.add_job(J1, None, true, &mut ops);
        assert_eq!(
            g3.tick(1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut g3, &mut ops, 1_100, 3_500, StallReading::Pct(0)),
            vec![]
        );
        assert_eq!(g3.tick(5_500, StallReading::Pct(0), &mut ops), vec![]);
        assert_eq!(
            run_ticks(&mut g3, &mut ops, 5_600, 8_400, StallReading::Pct(0)),
            vec![]
        );
        assert_eq!(
            g3.tick(8_500, StallReading::Pct(0), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
    }

    #[test]
    fn no_usable_pct_for_5s_thaws_all_paused_jobs() {
        // Intermittent Failed + Filling resets the 1 s failure streak but has no usable pct for 5 s.
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, true, &mut ops);
        g.add_job(J2, None, true, &mut ops);
        assert_eq!(g.tick(1_000, StallReading::Pct(25), &mut ops).len(), 2);
        for step in 1..50u64 {
            let t = 1_000 + step * TICK_MS;
            let reading = if step.is_multiple_of(8) {
                StallReading::Filling
            } else {
                StallReading::Failed
            };
            assert_eq!(g.tick(t, reading, &mut ops), vec![], "t={t}");
        }
        assert_eq!(
            g.tick(6_000, StallReading::Filling, &mut ops),
            vec![GuardAction::Resume(J1), GuardAction::Resume(J2)]
        );
        assert!(!g.any_paused());
    }

    #[test]
    fn add_job_thaws_unpaused_job_and_retries_if_write_fails() {
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        assert_eq!(g.add_job(J1, None, true, &mut ops), None);
        assert_eq!(ops.thaw_calls, vec![J1]);

        ops.fail_thaw.insert(J2);
        assert_eq!(g.add_job(J2, None, true, &mut ops), None);
        assert_eq!(ops.thaw_calls, vec![J1, J2]);
        assert!(!g.any_paused());

        // Retries failed initial thaw each tick without emitting Resume.
        assert_eq!(g.tick(1_000, StallReading::Pct(0), &mut ops), vec![]);
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2]);
        ops.fail_thaw.remove(&J2);
        assert_eq!(g.tick(1_100, StallReading::Pct(0), &mut ops), vec![]);
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2, J2]);
        assert_eq!(g.tick(1_200, StallReading::Pct(0), &mut ops), vec![]);
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2, J2]);

        // High stall while initial thaw is still pending freezes the job rather than skipping it.
        let mut g2 = GuardState::default();
        let mut ops2 = FakeOps::all_big();
        ops2.fail_thaw.insert(J1);
        assert_eq!(g2.add_job(J1, None, true, &mut ops2), None);
        assert_eq!(
            g2.tick(1_000, StallReading::Pct(25), &mut ops2),
            vec![GuardAction::Pause(J1)]
        );
    }

    #[test]
    fn relapse_backs_off_calm_and_middle_without_stopping_and_resets_after_60s() {
        let (mut g, mut ops, mut t) = (GuardState::default(), FakeOps::all_big(), 1_000u64);
        let wait_and_resume = |g: &mut GuardState,
                               ops: &mut FakeOps,
                               t: &mut u64,
                               wait_ms: u64,
                               pct: u8,
                               want: JobId| {
            *t += TICK_MS;
            assert_eq!(
                run_ticks(g, ops, *t, *t + wait_ms - TICK_MS, StallReading::Pct(pct)),
                vec![]
            );
            *t += wait_ms;
            assert_eq!(
                g.tick(*t, StallReading::Pct(pct), ops),
                vec![GuardAction::Resume(want)]
            );
        };
        g.add_job(J1, None, true, &mut ops);
        g.add_job(J2, None, true, &mut ops);
        assert_eq!(
            g.tick(t, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        wait_and_resume(&mut g, &mut ops, &mut t, 3_000, 0, J1);

        for expected_calm_ms in [6_000u64, 12_000, 24_000, 48_000, 60_000, 60_000] {
            t += 1_000;
            let _ = run_ticks(
                &mut g,
                &mut ops,
                t - 900,
                t - TICK_MS,
                StallReading::Pct(10),
            );
            assert_eq!(
                g.tick(t, StallReading::Pct(25), &mut ops),
                vec![GuardAction::Pause(J1)],
                "relapse must not stop a job (expected_calm_ms={expected_calm_ms})"
            );
            wait_and_resume(&mut g, &mut ops, &mut t, expected_calm_ms, 0, J1);
        }

        // At 60 s backoff, middle band (5..20%) must wait 60 s instead of 30 s.
        t += 1_000;
        let _ = run_ticks(
            &mut g,
            &mut ops,
            t - 900,
            t - TICK_MS,
            StallReading::Pct(10),
        );
        assert_eq!(
            g.tick(t, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        wait_and_resume(&mut g, &mut ops, &mut t, 60_000, 10, J1);

        // Thaw J2 so no job is paused, then wait 60 s unpaused to reset backoff to 3 s.
        wait_and_resume(&mut g, &mut ops, &mut t, 60_000, 0, J2);
        assert!(!g.any_paused());
        t += TICK_MS;
        assert_eq!(
            run_ticks(&mut g, &mut ops, t, t + 59_900, StallReading::Pct(0)),
            vec![]
        );
        t += 60_000;
        assert_eq!(
            g.tick(t, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        wait_and_resume(&mut g, &mut ops, &mut t, 3_000, 0, J1);
    }

    fn pick_job(mem: &BTreeMap<JobId, u64>, roll: u64) -> JobId {
        *mem.keys()
            .nth(usize::try_from(roll % (mem.len() as u64)).unwrap())
            .unwrap()
    }

    #[derive(Default)]
    struct RandomModel {
        paused: BTreeSet<JobId>,
        meta: BTreeMap<JobId, (Option<JobId>, bool)>,
        high_since: Option<u64>,
        calm_since: Option<u64>,
        below_since: Option<u64>,
    }

    impl RandomModel {
        fn check_action(&mut self, action: GuardAction, now_ms: u64, pct: u8, ops: &mut FakeOps) {
            match action {
                GuardAction::Pause(id) => {
                    assert!(self.paused.insert(id));
                    self.high_since = Some(now_ms);
                }
                GuardAction::Stop(id) => {
                    assert!(now_ms - self.high_since.unwrap() >= STOP_DELAY_MS);
                    assert!(
                        self.paused.remove(&id)
                            && self.meta[&id].1
                            && ops.mem[&id] >= MIN_STOP_BYTES
                            && !self.meta.values().any(|&(p, _)| p == Some(id))
                    );
                    ops.mem.remove(&id);
                    self.meta.remove(&id);
                    self.high_since = (!self.paused.is_empty()).then_some(now_ms);
                }
                GuardAction::Resume(id) => {
                    assert!(self.paused.remove(&id));
                    let ok = if pct < RESUME_BELOW_PCT {
                        now_ms - self.calm_since.unwrap() >= RESUME_CALM_MS
                    } else {
                        pct < PAUSE_PCT && now_ms - self.below_since.unwrap() >= MIDDLE_THAW_MS
                    };
                    assert!(ok);
                    self.below_since = (!self.paused.is_empty()).then_some(now_ms);
                    if self.paused.is_empty() {
                        self.calm_since = None;
                    }
                }
            }
        }
    }

    fn run_random_trial(seed: &mut u64) {
        let mut next = || {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        };
        let (mut g, mut ops, mut m) = (
            GuardState::default(),
            FakeOps::default(),
            RandomModel::default(),
        );
        let (mut next_id, mut now_ms, mut regime, mut streak) = (1u128, 0u64, 0u64, 0u64);

        for _ in 0..600 {
            now_ms += TICK_MS;
            let op = next() % 100;
            if op < 8 && ops.mem.len() < 8 {
                let id = JobId(next_id);
                next_id += 1;
                let parent = (!ops.mem.is_empty() && next().is_multiple_of(3))
                    .then(|| pick_job(&ops.mem, next()));
                let can_stop = !next().is_multiple_of(5);
                ops.mem
                    .insert(id, if next().is_multiple_of(2) { BIG } else { SMALL });
                m.meta.insert(id, (parent, can_stop));
                if let Some(GuardAction::Pause(p)) = g.add_job(id, parent, can_stop, &mut ops) {
                    m.paused.insert(p);
                    m.high_since = None;
                }
            } else if op < 12 && !ops.mem.is_empty() {
                let id = pick_job(&ops.mem, next());
                let _ = g.remove_job(id);
                m.paused.remove(&id);
                ops.mem.remove(&id);
                m.meta.remove(&id);
                if m.paused.is_empty() {
                    (m.high_since, m.calm_since, m.below_since) = (None, None, None);
                }
            }
            if streak == 0 {
                (regime, streak) = (next() % 3, 1 + next() % 50);
            }
            streak -= 1;
            let pct = u8::try_from(match regime {
                0 => 20 + next() % 40,
                1 => 5 + next() % 15,
                _ => next() % 5,
            })
            .unwrap();
            if m.paused.is_empty() || pct >= PAUSE_PCT {
                (m.calm_since, m.below_since) = (None, None);
                if pct >= PAUSE_PCT && !m.paused.is_empty() {
                    m.high_since.get_or_insert(now_ms);
                }
            } else {
                m.high_since = None;
                m.below_since.get_or_insert(now_ms);
                m.calm_since = (pct < RESUME_BELOW_PCT).then(|| m.calm_since.unwrap_or(now_ms));
            }
            for action in g.tick(now_ms, StallReading::Pct(pct), &mut ops) {
                m.check_action(action, now_ms, pct, &mut ops);
            }
        }
        let max_ticks = (RESUME_BACKOFF_MAX_MS / TICK_MS)
            + (m.paused.len() as u64 + 1) * (RESUME_STEP_MS / TICK_MS)
            + 2;
        for _ in 0..max_ticks {
            now_ms += TICK_MS;
            for action in g.tick(now_ms, StallReading::Pct(0), &mut ops) {
                if let GuardAction::Resume(id) = action {
                    m.paused.remove(&id);
                }
            }
        }
        assert!(m.paused.is_empty() && !g.any_paused());
    }

    #[test]
    fn random_sequence_invariants() {
        let mut seed = 0x5EED_CAFE_BABE_1234;
        for _ in 0..40 {
            run_random_trial(&mut seed);
        }
    }
}

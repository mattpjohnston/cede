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
pub const PAUSE_ABOVE_RESERVE_PCT: u8 = 40;
pub const RESUME_BELOW_PCT: u8 = 5;
pub const STOP_DELAY_MS: u64 = 3_000;
pub const STOP_REPEAT_MS: u64 = 3_000;
pub const RESUME_CALM_MS: u64 = 3_000;
pub const RESUME_BACKOFF_MAX_MS: u64 = 12_000;
pub const BACKOFF_RESET_MS: u64 = 60_000;
pub const RESUME_STEP_MS: u64 = 2_000;
pub const MIDDLE_THAW_MS: u64 = 6_000;
pub const RELAPSE_WINDOW_MS: u64 = 10_000;
pub const MIN_STOP_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RESTARTS_PER_MIN: usize = 5;
pub const RESTART_WINDOW_MS: u64 = 60_000;

const PSI_RING_LEN: usize = 32;

/// Host memory availability relative to Cede's 15% host reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryLevel {
    /// `MemAvailable` is below the 15% host reserve, or could not be read.
    Low,
    /// `MemAvailable` is at or above the 15% host reserve.
    AboveReserve,
}

/// Active pause/stop stall threshold for the current host memory level.
#[must_use]
pub const fn pause_threshold(level: MemoryLevel) -> u8 {
    match level {
        MemoryLevel::Low => PAUSE_PCT,
        MemoryLevel::AboveReserve => PAUSE_ABOVE_RESERVE_PCT,
    }
}

/// Classify `/proc/meminfo` as `Low` when `MemAvailable` is below Cede's 15%
/// host reserve or cannot be read, and `AboveReserve` otherwise.
#[must_use]
pub fn parse_meminfo_level(text: &str) -> MemoryLevel {
    let parse_kib = |key: &str| -> Option<u64> {
        let line = text.lines().find_map(|s| s.strip_prefix(key))?;
        line.trim().strip_suffix(" kB")?.parse::<u64>().ok()
    };
    let (Some(total_kib), Some(avail_kib)) = (parse_kib("MemTotal:"), parse_kib("MemAvailable:"))
    else {
        return MemoryLevel::Low;
    };
    if total_kib == 0 {
        return MemoryLevel::Low;
    }
    let Some(total_bytes) = total_kib.checked_mul(1024) else {
        return MemoryLevel::Low;
    };
    let Some(avail_bytes) = avail_kib.checked_mul(1024) else {
        return MemoryLevel::Low;
    };
    if avail_bytes < crate::host_reserve_bytes(total_bytes) {
        MemoryLevel::Low
    } else {
        MemoryLevel::AboveReserve
    }
}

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
    calm_batch: usize,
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
            calm_batch: 1,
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
        memory: MemoryLevel,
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
                let high_pct = pause_threshold(memory);
                let allow_stop = !late || self.prev_high_late;
                self.prev_high_late = late && pct >= high_pct;
                if pct >= high_pct {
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
        memory: MemoryLevel,
        ops: &mut impl GuardOps,
    ) -> Vec<GuardAction> {
        let mut out = Vec::new();
        self.tick_into(now_ms, reading, memory, ops, &mut out);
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
        self.calm_batch = 1;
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

    fn thaw_oldest_batch(
        &mut self,
        count: usize,
        now_ms: u64,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
        set_relapse: bool,
    ) -> bool {
        let mut attempted = false;
        for _ in 0..count {
            if !self.thaw_oldest(now_ms, ops, out, set_relapse) {
                break;
            }
            attempted = true;
            if !self.any_paused() {
                break;
            }
        }
        attempted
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
        self.calm_batch = 1;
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
            self.calm_batch = 1;
            self.below_pause_since_ms = Some(now_ms);
        } else if resumed {
            self.calm_last_thaw_ms = Some(now_ms);
        }
        let below_since = *self.below_pause_since_ms.get_or_insert(now_ms);
        let calm_since = *self.calm_since_ms.get_or_insert(now_ms);
        let middle_wait = MIDDLE_THAW_MS.max(self.resume_calm_ms);
        let ready = match self.calm_last_thaw_ms {
            None => {
                now_ms.saturating_sub(calm_since) >= self.resume_calm_ms
                    || now_ms.saturating_sub(below_since) >= middle_wait
            }
            Some(last) => now_ms.saturating_sub(last) >= RESUME_STEP_MS,
        };
        if ready
            && self.thaw_oldest_batch(self.calm_batch, now_ms, ops, out, true)
            && self.any_paused()
        {
            self.calm_last_thaw_ms = Some(now_ms);
            self.calm_batch = self.calm_batch.saturating_mul(2);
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
        self.calm_batch = 1;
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

    fn tick_low(
        g: &mut GuardState,
        t: u64,
        reading: StallReading,
        ops: &mut FakeOps,
    ) -> Vec<GuardAction> {
        g.tick(t, reading, MemoryLevel::Low, ops)
    }

    fn run_ticks_mem(
        g: &mut GuardState,
        ops: &mut FakeOps,
        from_ms: u64,
        to_ms: u64,
        reading: StallReading,
        memory: MemoryLevel,
    ) -> Vec<(u64, GuardAction)> {
        let mut events = Vec::new();
        let mut t = from_ms;
        while t <= to_ms {
            for action in g.tick(t, reading, memory, ops) {
                events.push((t, action));
            }
            t += TICK_MS;
        }
        events
    }

    fn run_ticks(
        g: &mut GuardState,
        ops: &mut FakeOps,
        from_ms: u64,
        to_ms: u64,
        reading: StallReading,
    ) -> Vec<(u64, GuardAction)> {
        run_ticks_mem(g, ops, from_ms, to_ms, reading, MemoryLevel::Low)
    }

    #[test]
    fn meminfo_level_and_above_reserve_threshold_rules() {
        // 31.2 GiB host: 15% reserve is 4,914,990 KiB (~4.69 GiB).
        let meminfo = |total_kib: u64, avail_kib: u64| {
            alloc::format!(
                "MemTotal:       {total_kib} kB\nMemFree:          385900 kB\nMemAvailable:   {avail_kib} kB\n"
            )
        };
        assert_eq!(
            parse_meminfo_level(&meminfo(32_766_688, 6_920_601)),
            MemoryLevel::AboveReserve
        );
        assert_eq!(
            parse_meminfo_level(&meminfo(32_766_688, 3_040_870)),
            MemoryLevel::Low
        );
        // Exact 15% boundary on a clean 100 MiB total (102,400 KiB -> reserve 15,360 KiB).
        assert_eq!(
            parse_meminfo_level(&meminfo(102_400, 15_360)),
            MemoryLevel::AboveReserve
        );
        assert_eq!(
            parse_meminfo_level(&meminfo(102_400, 15_359)),
            MemoryLevel::Low
        );
        // Missing, zero, or malformed readings fail safe to Low (20%).
        for bad in [
            "",
            "MemTotal: 0 kB\nMemAvailable: 0 kB\n",
            "MemTotal: 102400 kB\n",
            "MemAvailable: 50000 kB\n",
            "MemTotal: 102400 MB\nMemAvailable: 50000 kB\n",
        ] {
            assert_eq!(parse_meminfo_level(bad), MemoryLevel::Low, "{bad:?}");
        }

        // Above reserve: 39% does not pause; 40% pauses and stops after 3 s.
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, true, &mut ops);
        assert_eq!(
            g.tick(
                1_000,
                StallReading::Pct(39),
                MemoryLevel::AboveReserve,
                &mut ops
            ),
            vec![]
        );
        assert_eq!(
            g.tick(
                1_100,
                StallReading::Pct(40),
                MemoryLevel::AboveReserve,
                &mut ops
            ),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                1_200,
                4_000,
                StallReading::Pct(40),
                MemoryLevel::AboveReserve,
            ),
            vec![]
        );
        assert_eq!(
            g.tick(
                4_100,
                StallReading::Pct(40),
                MemoryLevel::AboveReserve,
                &mut ops
            ),
            vec![GuardAction::Stop(J1)]
        );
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
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::Pct(19), &mut ops),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 1_100, StallReading::Pct(20), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_200, 4_000, StallReading::Pct(20)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 4_100, StallReading::Pct(20), &mut ops),
            vec![GuardAction::Stop(J2)]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 4_200, 7_000, StallReading::Pct(20)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 7_100, StallReading::Pct(20), &mut ops),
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
        assert_eq!(
            tick_low(&mut gp, 1_000, StallReading::Pct(25), &mut ops).len(),
            3
        );
        assert_eq!(
            run_ticks(&mut gp, &mut ops, 1_100, 3_900, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gp, 4_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );
        assert_eq!(
            run_ticks(&mut gp, &mut ops, 4_100, 7_000, StallReading::Pct(25)),
            vec![]
        );
        assert!(gp.remove_job(J3));
        assert_eq!(
            tick_low(&mut gp, 7_100, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J2)]
        );
    }

    #[test]
    fn resume_calm_middle_and_restart_limiter_rules() {
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        let j4 = JobId(4);
        for id in [J1, J2, J3, j4] {
            g.add_job(id, None, true, &mut ops);
        }
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::Filling, &mut ops),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 1_100, StallReading::Pct(20), &mut ops).len(),
            4
        );
        // 3 s of calm thaws 1 job (J1), +2 s of calm thaws 2 jobs (J2, J3).
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_200, 4_100, StallReading::Pct(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 4_200, StallReading::Pct(4), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 4_300, 6_100, StallReading::Pct(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 6_200, StallReading::Pct(4), &mut ops),
            vec![GuardAction::Resume(J2), GuardAction::Resume(J3)]
        );
        // A middle-band tick resets the calm timer and batch size back to 1.
        assert_eq!(
            tick_low(&mut g, 6_300, StallReading::Pct(5), &mut ops),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 6_400, 9_300, StallReading::Pct(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 9_400, StallReading::Pct(4), &mut ops),
            vec![GuardAction::Resume(j4)]
        );

        // Middle band (5..20%): 5.9 s waits, 6.0 s thaws oldest anyway.
        let mut gm = GuardState::default();
        gm.add_job(J1, None, true, &mut ops);
        gm.add_job(J2, None, true, &mut ops);
        assert_eq!(
            tick_low(&mut gm, 1_000, StallReading::Pct(25), &mut ops).len(),
            2
        );
        assert_eq!(
            run_ticks(&mut gm, &mut ops, 1_100, 7_000, StallReading::Pct(10)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gm, 7_100, StallReading::Pct(5), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut gm, &mut ops, 7_200, 13_000, StallReading::Pct(19)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gm, 13_100, StallReading::Pct(10), &mut ops),
            vec![GuardAction::Resume(J2)]
        );

        // Monotonicity: 5 s in middle band followed by calm thaws at 6 s total,
        // not 5 s + 3 s = 8 s.
        let mut gmono = GuardState::default();
        gmono.add_job(J1, None, true, &mut ops);
        assert_eq!(
            tick_low(&mut gmono, 1_000, StallReading::Pct(25), &mut ops).len(),
            1
        );
        assert_eq!(
            run_ticks(&mut gmono, &mut ops, 1_100, 6_000, StallReading::Pct(10)),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut gmono, &mut ops, 6_100, 7_000, StallReading::Pct(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gmono, 7_100, StallReading::Pct(4), &mut ops),
            vec![GuardAction::Resume(J1)]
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
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::Pct(25), &mut ops).len(),
            2
        );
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
            tick_low(&mut g, 3_600, StallReading::Failed, &mut ops),
            vec![GuardAction::Resume(J1), GuardAction::Resume(J2)]
        );
        assert!(g.psi_unhealthy() && !g.any_paused());
        // Recovery when readings return: pauses again without stopping.
        assert_eq!(
            tick_low(&mut g, 3_700, StallReading::Filling, &mut ops),
            vec![]
        );
        assert!(!g.psi_unhealthy());
        assert_eq!(
            tick_low(&mut g, 3_800, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );

        // Adopted job (can_stop = false) may pause and resume, never stopped.
        let mut ga = GuardState::default();
        let mut ops = FakeOps::all_big();
        ga.add_job(J1, None, true, &mut ops);
        ga.add_job(J2, None, false, &mut ops);
        assert_eq!(
            tick_low(&mut ga, 1_000, StallReading::Pct(25), &mut ops).len(),
            2
        );
        assert_eq!(
            run_ticks(&mut ga, &mut ops, 1_100, 3_900, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut ga, 4_000, StallReading::Pct(25), &mut ops),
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
            tick_low(&mut gf, 1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut gf, &mut ops, 1_100, 3_900, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gf, 4_000, StallReading::Pct(25), &mut ops),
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
        assert_eq!(
            tick_low(&mut gt, 1_000, StallReading::Pct(25), &mut ops).len(),
            2
        );
        ops.fail_thaw.insert(J1);
        assert_eq!(
            run_ticks(&mut gt, &mut ops, 1_100, 4_100, StallReading::Pct(0)),
            vec![]
        );
        assert!(gt.any_paused() && ops.thaw_calls == vec![J1]);
        assert_eq!(
            tick_low(&mut gt, 4_200, StallReading::Pct(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J1]);
        ops.fail_thaw.remove(&J1);
        assert_eq!(
            tick_low(&mut gt, 4_300, StallReading::Pct(0), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut gt, &mut ops, 4_400, 6_200, StallReading::Pct(0)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gt, 6_300, StallReading::Pct(0), &mut ops),
            vec![GuardAction::Resume(J2)]
        );

        // Failed kill does not emit Stop or remove job.
        let mut gk = GuardState::default();
        let mut ops = FakeOps::all_big();
        ops.fail_kill.insert(J1);
        gk.add_job(J1, None, true, &mut ops);
        assert_eq!(
            tick_low(&mut gk, 1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut gk, &mut ops, 1_100, 4_000, StallReading::Pct(25)),
            vec![]
        );
        assert!(!ops.kill_calls.is_empty() && gk.any_paused());
        ops.fail_kill.remove(&J1);
        assert_eq!(
            tick_low(&mut gk, 4_100, StallReading::Pct(25), &mut ops),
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
        assert_eq!(tick_low(&mut g, 0, StallReading::Pct(0), &mut ops), vec![]);
        assert_eq!(
            tick_low(&mut g, 2_000, StallReading::Pct(30), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        assert_eq!(
            tick_low(&mut g, 5_000, StallReading::Pct(30), &mut ops),
            vec![GuardAction::Stop(J2)]
        );

        // Already paused for 2.5 s, then one late high reading alone must NOT stop;
        // a second consecutive high late reading stops.
        let mut g2 = GuardState::default();
        let mut ops = FakeOps::all_big();
        g2.add_job(J1, None, true, &mut ops);
        assert_eq!(
            tick_low(&mut g2, 1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut g2, &mut ops, 1_100, 3_500, StallReading::Pct(25)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g2, 6_000, StallReading::Pct(25), &mut ops),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g2, 8_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );

        // Calm late reading starts calm timer from now (does not thaw immediately).
        let mut g3 = GuardState::default();
        let mut ops = FakeOps::all_big();
        g3.add_job(J1, None, true, &mut ops);
        assert_eq!(
            tick_low(&mut g3, 1_000, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut g3, &mut ops, 1_100, 3_500, StallReading::Pct(0)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g3, 5_500, StallReading::Pct(0), &mut ops),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut g3, &mut ops, 5_600, 8_400, StallReading::Pct(0)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g3, 8_500, StallReading::Pct(0), &mut ops),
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
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::Pct(25), &mut ops).len(),
            2
        );
        for step in 1..50u64 {
            let t = 1_000 + step * TICK_MS;
            let reading = if step.is_multiple_of(8) {
                StallReading::Filling
            } else {
                StallReading::Failed
            };
            assert_eq!(tick_low(&mut g, t, reading, &mut ops), vec![], "t={t}");
        }
        assert_eq!(
            tick_low(&mut g, 6_000, StallReading::Filling, &mut ops),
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
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::Pct(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2]);
        ops.fail_thaw.remove(&J2);
        assert_eq!(
            tick_low(&mut g, 1_100, StallReading::Pct(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2, J2]);
        assert_eq!(
            tick_low(&mut g, 1_200, StallReading::Pct(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2, J2]);

        // High stall while initial thaw is still pending freezes the job rather than skipping it.
        let mut g2 = GuardState::default();
        let mut ops2 = FakeOps::all_big();
        ops2.fail_thaw.insert(J1);
        assert_eq!(g2.add_job(J1, None, true, &mut ops2), None);
        assert_eq!(
            tick_low(&mut g2, 1_000, StallReading::Pct(25), &mut ops2),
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
                tick_low(g, *t, StallReading::Pct(pct), ops),
                vec![GuardAction::Resume(want)]
            );
        };
        g.add_job(J1, None, true, &mut ops);
        g.add_job(J2, None, true, &mut ops);
        assert_eq!(
            tick_low(&mut g, t, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        wait_and_resume(&mut g, &mut ops, &mut t, 3_000, 0, J1);

        for expected_calm_ms in [6_000u64, 12_000, 12_000] {
            t += 1_000;
            let _ = run_ticks(
                &mut g,
                &mut ops,
                t - 900,
                t - TICK_MS,
                StallReading::Pct(10),
            );
            assert_eq!(
                tick_low(&mut g, t, StallReading::Pct(25), &mut ops),
                vec![GuardAction::Pause(J1)],
                "relapse must not stop a job (expected_calm_ms={expected_calm_ms})"
            );
            wait_and_resume(&mut g, &mut ops, &mut t, expected_calm_ms, 0, J1);
        }

        // At 12 s backoff, middle band (5..20%) must wait 12 s instead of 6 s.
        t += 1_000;
        let _ = run_ticks(
            &mut g,
            &mut ops,
            t - 900,
            t - TICK_MS,
            StallReading::Pct(10),
        );
        assert_eq!(
            tick_low(&mut g, t, StallReading::Pct(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        wait_and_resume(&mut g, &mut ops, &mut t, 12_000, 10, J1);

        // Thaw J2 after 12 s from J1's thaw so no job is paused, then wait 60 s
        // unpaused to reset backoff to 3 s.
        assert_eq!(
            run_ticks(
                &mut g,
                &mut ops,
                t + TICK_MS,
                t + 11_900,
                StallReading::Pct(0),
            ),
            vec![]
        );
        t += 12_000;
        assert_eq!(
            tick_low(&mut g, t, StallReading::Pct(0), &mut ops),
            vec![GuardAction::Resume(J2)]
        );
        assert!(!g.any_paused());
        t += TICK_MS;
        assert_eq!(
            run_ticks(&mut g, &mut ops, t, t + 59_900, StallReading::Pct(0)),
            vec![]
        );
        t += 60_000;
        assert_eq!(
            tick_low(&mut g, t, StallReading::Pct(25), &mut ops),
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
        calm_last_thaw: Option<u64>,
        below_since: Option<u64>,
    }

    impl RandomModel {
        fn check_action(
            &mut self,
            action: GuardAction,
            now_ms: u64,
            pct: u8,
            high_pct: u8,
            ops: &mut FakeOps,
        ) {
            match action {
                GuardAction::Pause(id) => {
                    assert!(pct >= high_pct);
                    assert!(self.paused.insert(id));
                    self.high_since = Some(now_ms);
                    self.calm_last_thaw = None;
                }
                GuardAction::Stop(id) => {
                    assert!(pct >= high_pct);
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
                        self.calm_last_thaw.is_some_and(|last| {
                            last == now_ms || now_ms.saturating_sub(last) >= RESUME_STEP_MS
                        }) || now_ms - self.calm_since.unwrap() >= RESUME_CALM_MS
                            || now_ms - self.below_since.unwrap() >= MIDDLE_THAW_MS
                    } else {
                        pct < high_pct && now_ms - self.below_since.unwrap() >= MIDDLE_THAW_MS
                    };
                    assert!(ok, "pct={pct} high_pct={high_pct} now={now_ms}");
                    if pct < RESUME_BELOW_PCT && !self.paused.is_empty() {
                        self.calm_last_thaw = Some(now_ms);
                    }
                    self.below_since = (!self.paused.is_empty()).then_some(now_ms);
                    if self.paused.is_empty() {
                        self.calm_since = None;
                        self.calm_last_thaw = None;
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
        let mut memory = MemoryLevel::Low;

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
                    (m.high_since, m.calm_since, m.calm_last_thaw, m.below_since) =
                        (None, None, None, None);
                }
            }
            if streak == 0 {
                (regime, streak) = (next() % 3, 1 + next() % 50);
                memory = if next().is_multiple_of(2) {
                    MemoryLevel::Low
                } else {
                    MemoryLevel::AboveReserve
                };
            }
            streak -= 1;
            let high_pct = pause_threshold(memory);
            let pct = u8::try_from(match regime {
                0 => u64::from(high_pct) + next() % 30,
                1 => 5 + next() % u64::from(high_pct - 5),
                _ => next() % 5,
            })
            .unwrap();
            if m.paused.is_empty() || pct >= high_pct {
                (m.calm_since, m.calm_last_thaw, m.below_since) = (None, None, None);
                if pct >= high_pct && !m.paused.is_empty() {
                    m.high_since.get_or_insert(now_ms);
                }
            } else {
                m.high_since = None;
                m.below_since.get_or_insert(now_ms);
                if pct < RESUME_BELOW_PCT {
                    m.calm_since.get_or_insert(now_ms);
                } else {
                    m.calm_since = None;
                    m.calm_last_thaw = None;
                }
            }
            for action in g.tick(now_ms, StallReading::Pct(pct), memory, &mut ops) {
                m.check_action(action, now_ms, pct, high_pct, &mut ops);
            }
        }
        // Up to 8 paused jobs must all resume within 18 s under calm (< 5%),
        // even at maximum relapse backoff (12 s + 2 s + 2 s + 2 s = 18 s).
        let max_ticks = (18_000 / TICK_MS) + 2;
        for _ in 0..max_ticks {
            now_ms += TICK_MS;
            for action in g.tick(now_ms, StallReading::Pct(0), MemoryLevel::Low, &mut ops) {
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

    #[test]
    fn replay_28dec_four_measured_pauses_do_not_pause_above_reserve() {
        // 28 Dec measured trace (520 s at 100 ms): four pauses began at 21..24%
        // host full stall while MemAvailable was 6.6..8.5 GiB of 31.2 GiB.
        let total_kib = 32_766_688u64;
        let samples = [
            (60_000u64, 21u8, 6_920_601u64), // 6.6 GiB
            (190_000, 22, 7_444_889),        // 7.1 GiB
            (320_000, 23, 8_178_892),        // 7.8 GiB
            (450_000, 24, 8_912_896),        // 8.5 GiB
        ];
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, true, &mut ops);
        g.add_job(J2, None, true, &mut ops);
        let mut pauses = 0usize;
        for (base, pct, avail_kib) in samples {
            let meminfo =
                alloc::format!("MemTotal: {total_kib} kB\nMemAvailable: {avail_kib} kB\n");
            let level = parse_meminfo_level(&meminfo);
            assert_eq!(level, MemoryLevel::AboveReserve);
            for (_, action) in run_ticks_mem(
                &mut g,
                &mut ops,
                base,
                base + 900,
                StallReading::Pct(pct),
                level,
            ) {
                if matches!(action, GuardAction::Pause(_)) {
                    pauses += 1;
                }
            }
            let _ = run_ticks_mem(
                &mut g,
                &mut ops,
                base + 1_000,
                base + 10_000,
                StallReading::Pct(0),
                level,
            );
        }
        assert_eq!(
            pauses, 0,
            "21..24% refault blips above reserve must not pause"
        );

        // Severe cache thrashing (40% host full stall) with 7.0 GiB "available"
        // must still pause immediately and stop after 3 s if it persists.
        let thrash_level = parse_meminfo_level(&alloc::format!(
            "MemTotal: {total_kib} kB\nMemAvailable: 7340032 kB\n"
        ));
        assert_eq!(thrash_level, MemoryLevel::AboveReserve);
        assert_eq!(
            g.tick(500_000, StallReading::Pct(40), thrash_level, &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                500_100,
                502_900,
                StallReading::Pct(40),
                thrash_level,
            ),
            vec![]
        );
        assert_eq!(
            g.tick(503_000, StallReading::Pct(40), thrash_level, &mut ops),
            vec![GuardAction::Stop(J2)]
        );
    }

    #[test]
    fn replay_27dec_freeze_pauses_fast_stops_and_recovers_bounded() {
        // 27 Dec freeze: 10.9 GiB available before VM launch, then 2.9 GiB of
        // 31.2 GiB (< 15% reserve) with 32% full memory stall, then recovery.
        let total_kib = 32_766_688u64;
        let pre_level = parse_meminfo_level(&alloc::format!(
            "MemTotal: {total_kib} kB\nMemAvailable: 11429478 kB\n"
        ));
        let freeze_level = parse_meminfo_level(&alloc::format!(
            "MemTotal: {total_kib} kB\nMemAvailable: 3040870 kB\n"
        ));
        assert_eq!(pre_level, MemoryLevel::AboveReserve);
        assert_eq!(freeze_level, MemoryLevel::Low);

        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, true, &mut ops);
        g.add_job(J2, None, true, &mut ops);
        assert_eq!(
            g.tick(900, StallReading::Pct(22), pre_level, &mut ops),
            vec![]
        );
        // As soon as MemAvailable falls to 2.9 GiB, 32% pauses on the very first tick.
        assert_eq!(
            g.tick(1_000, StallReading::Pct(32), freeze_level, &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                1_100,
                3_900,
                StallReading::Pct(32),
                freeze_level,
            ),
            vec![]
        );
        assert_eq!(
            g.tick(4_000, StallReading::Pct(32), freeze_level, &mut ops),
            vec![GuardAction::Stop(J2)]
        );
        // Once the stall eases to 10% (middle band), J1 resumes in 6 s, not 30 s.
        let mut resumed_at = None;
        for (t, action) in run_ticks_mem(
            &mut g,
            &mut ops,
            4_100,
            15_000,
            StallReading::Pct(10),
            freeze_level,
        ) {
            if action == GuardAction::Resume(J1) {
                resumed_at = Some(t - 4_100);
                break;
            }
        }
        assert_eq!(resumed_at, Some(MIDDLE_THAW_MS));
    }

    #[test]
    fn replay_relapse_loop_with_10_jobs_resumes_within_20s() {
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        let jobs: Vec<JobId> = (1..=10).map(JobId).collect();
        for &id in &jobs {
            g.add_job(id, None, true, &mut ops);
        }
        let mut t = 1_000u64;
        assert_eq!(
            tick_low(&mut g, t, StallReading::Pct(25), &mut ops).len(),
            10
        );

        // Drive 6 relapses in a row and verify backoff protects against rapid oscillation
        // (3 s -> 6 s -> 12 s cap) while staying bounded.
        let mut relapse_waits = Vec::new();
        for _ in 0..6 {
            let start = t + TICK_MS;
            let mut resumed_at = None;
            for _ in 0..700 {
                t += TICK_MS;
                let acts = tick_low(&mut g, t, StallReading::Pct(0), &mut ops);
                if acts.contains(&GuardAction::Resume(jobs[0])) {
                    resumed_at = Some(t - start);
                    break;
                }
            }
            relapse_waits.push(resumed_at.expect("J1 must resume during relapse loop"));
            t += 1_000;
            let _ = run_ticks(
                &mut g,
                &mut ops,
                t - 900,
                t - TICK_MS,
                StallReading::Pct(10),
            );
            assert_eq!(
                tick_low(&mut g, t, StallReading::Pct(25), &mut ops),
                vec![GuardAction::Pause(jobs[0])]
            );
        }
        assert_eq!(
            relapse_waits,
            vec![3_000, 6_000, 12_000, 12_000, 12_000, 12_000]
        );

        // Drop below 5%: all 10 paused jobs resume in 18 s (12 + 2 + 2 + 2 s, <= 20 s).
        let calm_start = t + TICK_MS;
        let mut resumed_count = 0usize;
        let mut finish_ms = None;
        for _ in 1..=900u64 {
            t += TICK_MS;
            for action in tick_low(&mut g, t, StallReading::Pct(4), &mut ops) {
                if matches!(action, GuardAction::Resume(_)) {
                    resumed_count += 1;
                }
            }
            if !g.any_paused() {
                finish_ms = Some(t - calm_start);
                break;
            }
        }
        assert_eq!(resumed_count, 10);
        assert_eq!(finish_ms, Some(18_000));

        // Middle band (5..20%) worst case for 10 jobs after relapses: 1 job every 12 s = 120 s
        // (and 1 job every 6 s = 60 s without relapses), far sooner than 300 s / 600 s.
        t += 1_000;
        assert_eq!(
            tick_low(&mut g, t, StallReading::Pct(25), &mut ops).len(),
            10
        );
        let mid_start = t + TICK_MS;
        let mut mid_resumed = 0usize;
        let mut mid_finish = None;
        for _ in 1..=2_000u64 {
            t += TICK_MS;
            for action in tick_low(&mut g, t, StallReading::Pct(10), &mut ops) {
                if matches!(action, GuardAction::Resume(_)) {
                    mid_resumed += 1;
                }
            }
            if !g.any_paused() {
                mid_finish = Some(t - mid_start);
                break;
            }
        }
        assert_eq!(mid_resumed, 10);
        assert_eq!(mid_finish, Some(120_000));
    }
}

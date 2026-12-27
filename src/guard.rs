//! Pure OS-independent emergency memory guard state machine.
//! No OS calls, clock reads, or I/O; constants named once.

use crate::scheduler::JobId;
use alloc::vec::Vec;

pub const TICK_MS: u64 = 100;
pub const WINDOW_MS: u64 = 1_000;
pub const PAUSE_PCT: u8 = 20;
pub const RESUME_BELOW_PCT: u8 = 5;
pub const STOP_DELAY_MS: u64 = 3_000;
pub const STOP_REPEAT_MS: u64 = 3_000;
pub const RESUME_CALM_MS: u64 = 3_000;
pub const RESUME_STEP_MS: u64 = 2_000;
pub const MIDDLE_THAW_MS: u64 = 30_000;
pub const RELAPSE_WINDOW_MS: u64 = 10_000;
pub const MIN_STOP_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RESTARTS_PER_MIN: usize = 5;
pub const RESTART_WINDOW_MS: u64 = 60_000;

const PSI_RING_LEN: usize = 32;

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

/// Fixed-size ring buffer computing 1-second stall percentages without heap allocation.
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

    pub fn push(&mut self, now_ms: u64, total_us: u64) -> Option<u8> {
        let mut pct = None;
        for back in 1..=self.len {
            let (t0, v0) = self.samples[(self.head + PSI_RING_LEN - back) % PSI_RING_LEN];
            let span_ms = now_ms.saturating_sub(t0);
            if span_ms >= WINDOW_MS {
                let stall_us = total_us.saturating_sub(v0);
                let raw = u128::from(stall_us) / (10 * u128::from(span_ms));
                pct = Some(u8::try_from(raw.min(100)).unwrap_or(100));
                break;
            }
        }
        self.samples[self.head] = (now_ms, total_us);
        self.head = (self.head + 1) % PSI_RING_LEN;
        self.len = (self.len + 1).min(PSI_RING_LEN);
        pct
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
    added_seq: u64,
    paused: bool,
}

#[derive(Clone, Debug)]
pub struct GuardState {
    jobs: Vec<GuardJob>,
    next_seq: u64,
    min_stop_bytes: u64,
    high_since_ms: Option<u64>,
    stopped_in_high: bool,
    calm_since_ms: Option<u64>,
    calm_last_thaw_ms: Option<u64>,
    below_pause_since_ms: Option<u64>,
    last_thaw_ms: Option<u64>,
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
            high_since_ms: None,
            stopped_in_high: false,
            calm_since_ms: None,
            calm_last_thaw_ms: None,
            below_pause_since_ms: None,
            last_thaw_ms: None,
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
    pub fn any_paused(&self) -> bool {
        self.jobs.iter().any(|j| j.paused)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// Track a job. Starts paused if any other job is already paused.
    pub fn add_job(&mut self, id: JobId, parent: Option<JobId>) -> Option<GuardAction> {
        if self.jobs.iter().any(|j| j.id == id) {
            return None;
        }
        let paused = self.any_paused();
        let added_seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.jobs.push(GuardJob {
            id,
            parent,
            added_seq,
            paused,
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
        }
        was_paused
    }

    pub fn tick_into(
        &mut self,
        now_ms: u64,
        stall_pct: Option<u8>,
        mem_bytes: impl Fn(JobId) -> u64,
        out: &mut Vec<GuardAction>,
    ) {
        let Some(pct) = stall_pct else { return };
        if pct >= PAUSE_PCT {
            self.step_high(now_ms, &mem_bytes, out);
        } else if pct < RESUME_BELOW_PCT {
            self.step_calm(now_ms, out);
        } else {
            self.step_middle(now_ms, out);
        }
    }

    pub fn tick(
        &mut self,
        now_ms: u64,
        stall_pct: Option<u8>,
        mem_bytes: impl Fn(JobId) -> u64,
    ) -> Vec<GuardAction> {
        let mut out = Vec::new();
        self.tick_into(now_ms, stall_pct, mem_bytes, &mut out);
        out
    }

    fn clear_active_timers(&mut self) {
        self.high_since_ms = None;
        self.stopped_in_high = false;
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        self.below_pause_since_ms = None;
    }

    fn has_children(&self, id: JobId) -> bool {
        self.jobs.iter().any(|j| j.parent == Some(id))
    }

    fn select_stop_victim(&self, mem_bytes: &impl Fn(JobId) -> u64) -> Option<JobId> {
        self.jobs
            .iter()
            .filter(|j| {
                j.paused && !self.has_children(j.id) && mem_bytes(j.id) >= self.min_stop_bytes
            })
            .max_by_key(|j| j.added_seq)
            .map(|j| j.id)
    }

    fn stop_victim(
        &mut self,
        now_ms: u64,
        mem_bytes: &impl Fn(JobId) -> u64,
        out: &mut Vec<GuardAction>,
    ) {
        if let Some(victim) = self.select_stop_victim(mem_bytes) {
            let _ = self.remove_job(victim);
            self.high_since_ms = self.any_paused().then_some(now_ms);
            self.stopped_in_high = self.any_paused();
            out.push(GuardAction::Stop(victim));
        }
    }

    fn thaw_oldest(&mut self, now_ms: u64, out: &mut Vec<GuardAction>) -> bool {
        let Some(pos) = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| j.paused)
            .min_by_key(|(_, j)| j.added_seq)
            .map(|(i, _)| i)
        else {
            return false;
        };
        let id = self.jobs[pos].id;
        self.jobs[pos].paused = false;
        self.last_thaw_ms = Some(now_ms);
        self.below_pause_since_ms = Some(now_ms);
        out.push(GuardAction::Resume(id));
        if !self.any_paused() {
            self.clear_active_timers();
        }
        true
    }

    fn step_high(
        &mut self,
        now_ms: u64,
        mem_bytes: &impl Fn(JobId) -> u64,
        out: &mut Vec<GuardAction>,
    ) {
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        self.below_pause_since_ms = None;
        let mut newly_paused = false;
        for job in &mut self.jobs {
            if !job.paused {
                job.paused = true;
                newly_paused = true;
                out.push(GuardAction::Pause(job.id));
            }
        }
        if newly_paused {
            self.high_since_ms = Some(now_ms);
            self.stopped_in_high = false;
            let paused_count = self.jobs.iter().filter(|j| j.paused).count();
            let in_relapse = self
                .last_thaw_ms
                .is_some_and(|t| now_ms.saturating_sub(t) <= RELAPSE_WINDOW_MS);
            if in_relapse && paused_count >= 2 {
                self.last_thaw_ms = None;
                self.stop_victim(now_ms, mem_bytes, out);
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
            Some(since) if now_ms.saturating_sub(since) >= wait_ms => {
                self.stop_victim(now_ms, mem_bytes, out);
            }
            Some(_) => {}
        }
    }

    fn step_calm(&mut self, now_ms: u64, out: &mut Vec<GuardAction>) {
        self.high_since_ms = None;
        self.stopped_in_high = false;
        if !self.any_paused() {
            return self.clear_active_timers();
        }
        let _ = self.below_pause_since_ms.get_or_insert(now_ms);
        let calm_since = *self.calm_since_ms.get_or_insert(now_ms);
        let ready = match self.calm_last_thaw_ms {
            None => now_ms.saturating_sub(calm_since) >= RESUME_CALM_MS,
            Some(last) => now_ms.saturating_sub(last) >= RESUME_STEP_MS,
        };
        if ready && self.thaw_oldest(now_ms, out) && self.any_paused() {
            self.calm_last_thaw_ms = Some(now_ms);
        }
    }

    fn step_middle(&mut self, now_ms: u64, out: &mut Vec<GuardAction>) {
        self.high_since_ms = None;
        self.stopped_in_high = false;
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        if !self.any_paused() {
            return self.clear_active_timers();
        }
        let since = *self.below_pause_since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= MIDDLE_THAW_MS {
            let _ = self.thaw_oldest(now_ms, out);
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

    #[test]
    fn psi_parse_and_window_boundaries() {
        let psi =
            "some avg10=1.00 total=999\nfull avg10=2.00 avg60=1.00 avg300=0.50 total=123456\n";
        assert_eq!(parse_psi_full_total_us(psi), Some(123_456));
        assert_eq!(parse_psi_full_total_us("some avg10=0.00 total=10\n"), None);
        for (us, want) in [(199_999, 19), (200_000, 20), (49_999, 4), (50_000, 5)] {
            let mut w = PsiWindow::new();
            assert_eq!(w.push(0, 0), None);
            assert_eq!(w.push(900, 0), None);
            assert_eq!(w.push(1_000, us), Some(want));
        }
    }

    #[test]
    fn pause_stop_and_parent_child_table_rules() {
        let mut g = GuardState::default();
        assert_eq!(g.add_job(J1, None), None);
        assert_eq!(g.add_job(J2, None), None);
        let all_big = |_| BIG;
        for (t, pct, want) in [
            (1_000, 19, vec![]),
            (
                1_100,
                20,
                vec![GuardAction::Pause(J1), GuardAction::Pause(J2)],
            ),
            (4_000, 20, vec![]),
            (4_100, 20, vec![GuardAction::Stop(J2)]),
            (7_000, 20, vec![]),
            (7_100, 20, vec![GuardAction::Stop(J1)]),
        ] {
            assert_eq!(g.tick(t, Some(pct), all_big), want, "t={t}");
        }
        assert!(g.is_empty());

        // Under-64 MiB child does not allow stopping parent; older unrelated job stops instead.
        let mut gp = GuardState::default();
        gp.add_job(J1, None);
        gp.add_job(J2, None);
        gp.add_job(J3, Some(J2));
        let mem = |id| if id == J3 { SMALL } else { BIG };
        assert_eq!(gp.tick(1_000, Some(25), mem).len(), 3);
        assert_eq!(gp.tick(4_000, Some(25), mem), vec![GuardAction::Stop(J1)]);
        assert_eq!(gp.tick(7_000, Some(25), mem), vec![]);
        assert!(gp.remove_job(J3));
        assert_eq!(gp.tick(7_100, Some(25), mem), vec![GuardAction::Stop(J2)]);
    }

    #[test]
    fn resume_calm_middle_relapse_and_missing_psi_table_rules() {
        let mut g = GuardState::default();
        for id in [J1, J2, J3] {
            g.add_job(id, None);
        }
        assert_eq!(g.tick(1_000, None, |_| BIG), vec![]);
        assert_eq!(g.tick(1_100, Some(20), |_| BIG).len(), 3);
        for (t, pct, want) in [
            (2_000, 5, vec![]),
            (6_000, 5, vec![]),
            (7_000, 4, vec![]),
            (9_900, 4, vec![]),
            (10_000, 4, vec![GuardAction::Resume(J1)]),
            (11_900, 4, vec![]),
            (12_000, 4, vec![GuardAction::Resume(J2)]),
            (13_000, 5, vec![]),
            (14_000, 4, vec![]),
            (16_900, 4, vec![]),
            (17_000, 4, vec![GuardAction::Resume(J3)]),
        ] {
            assert_eq!(g.tick(t, Some(pct), |_| BIG), want, "t={t}");
        }

        // Middle band (5..20%): 29.9 s waits, 30.0 s thaws oldest anyway.
        let mut gm = GuardState::default();
        gm.add_job(J1, None);
        gm.add_job(J2, None);
        assert_eq!(gm.tick(1_000, Some(25), |_| BIG).len(), 2);
        assert_eq!(gm.tick(2_000, Some(10), |_| BIG), vec![]);
        assert_eq!(gm.tick(31_900, Some(19), |_| BIG), vec![]);
        assert_eq!(
            gm.tick(32_000, Some(5), |_| BIG),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            gm.tick(62_000, Some(10), |_| BIG),
            vec![GuardAction::Resume(J2)]
        );

        // Added while paused starts paused; relapse <= 10 s with >= 2 paused stops newest immediately.
        let mut gr = GuardState::default();
        gr.add_job(J1, None);
        assert_eq!(
            gr.tick(1_000, Some(20), |_| BIG),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(gr.add_job(J2, None), Some(GuardAction::Pause(J2)));
        assert_eq!(gr.tick(2_000, Some(0), |_| BIG), vec![]);
        assert_eq!(
            gr.tick(5_000, Some(0), |_| BIG),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            gr.tick(15_000, Some(20), |_| BIG),
            vec![GuardAction::Pause(J1), GuardAction::Stop(J2)]
        );
        assert_eq!(gr.tick(15_100, Some(20), |_| BIG), vec![]);
        assert_eq!(
            gr.tick(18_000, Some(20), |_| BIG),
            vec![GuardAction::Stop(J1)]
        );

        // Outside 10 s or with only 1 paused job: no immediate relapse stop.
        for (jobs, relapse_at) in [(2u8, 15_100), (1u8, 6_000)] {
            let mut gn = GuardState::default();
            gn.add_job(J1, None);
            if jobs == 2 {
                gn.add_job(J2, None);
            }
            let _ = gn.tick(1_000, Some(20), |_| BIG);
            let _ = gn.tick(2_000, Some(0), |_| BIG);
            assert_eq!(
                gn.tick(5_000, Some(0), |_| BIG),
                vec![GuardAction::Resume(J1)]
            );
            assert_eq!(
                gn.tick(relapse_at, Some(20), |_| BIG),
                vec![GuardAction::Pause(J1)]
            );
        }

        let mut lim = RestartLimiter::new();
        for i in 0..5 {
            assert!(lim.allow(1_000 + i * 1_000));
        }
        assert!(!lim.allow(59_000));
        assert!(lim.allow(61_000));
    }

    fn run_random_trial(seed: &mut u64) {
        let mut next = || {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        };
        let mut g = GuardState::default();
        let (mut paused, mut mems, mut parents) =
            (BTreeSet::new(), BTreeMap::new(), BTreeMap::new());
        let (mut next_id, mut now_ms, mut calm_since, mut below_since) = (1u128, 0u64, None, None);
        let (mut regime, mut streak) = (0u64, 0u64);

        for _ in 0..600 {
            now_ms += TICK_MS;
            let op = next() % 100;
            if op < 8 && mems.len() < 8 {
                let id = JobId(next_id);
                next_id += 1;
                let parent = (!mems.is_empty() && next().is_multiple_of(3)).then(|| {
                    *mems
                        .keys()
                        .nth(usize::try_from(next() % (mems.len() as u64)).unwrap())
                        .unwrap()
                });
                mems.insert(id, if next().is_multiple_of(2) { BIG } else { SMALL });
                parents.insert(id, parent);
                if let Some(GuardAction::Pause(p)) = g.add_job(id, parent) {
                    paused.insert(p);
                }
            } else if op < 12 && !mems.is_empty() {
                let id = *mems
                    .keys()
                    .nth(usize::try_from(next() % (mems.len() as u64)).unwrap())
                    .unwrap();
                let _ = g.remove_job(id);
                paused.remove(&id);
                mems.remove(&id);
                parents.remove(&id);
                if paused.is_empty() {
                    (calm_since, below_since) = (None, None);
                }
            }
            if streak == 0 {
                regime = next() % 3;
                streak = 1 + next() % 50;
            }
            streak -= 1;
            let pct = u8::try_from(match regime {
                0 => 20 + next() % 40,
                1 => 5 + next() % 15,
                _ => next() % 5,
            })
            .unwrap();
            if paused.is_empty() || pct >= PAUSE_PCT {
                (calm_since, below_since) = (None, None);
            } else {
                below_since.get_or_insert(now_ms);
                calm_since = (pct < RESUME_BELOW_PCT).then(|| calm_since.unwrap_or(now_ms));
            }
            for action in g.tick(now_ms, Some(pct), |id| mems.get(&id).copied().unwrap_or(0)) {
                match action {
                    GuardAction::Pause(id) => assert!(paused.insert(id)),
                    GuardAction::Stop(id) => {
                        assert!(paused.remove(&id), "stopped non-paused job");
                        assert!(mems[&id] >= MIN_STOP_BYTES);
                        assert!(!parents.values().any(|&p| p == Some(id)));
                        mems.remove(&id);
                        parents.remove(&id);
                    }
                    GuardAction::Resume(id) => {
                        assert!(paused.remove(&id));
                        if pct < RESUME_BELOW_PCT {
                            assert!(now_ms - calm_since.unwrap() >= RESUME_CALM_MS);
                        } else {
                            assert!(
                                pct < PAUSE_PCT && now_ms - below_since.unwrap() >= MIDDLE_THAW_MS
                            );
                        }
                        below_since = (!paused.is_empty()).then_some(now_ms);
                        if paused.is_empty() {
                            calm_since = None;
                        }
                    }
                }
            }
        }
        let max_ticks =
            (RESUME_CALM_MS / TICK_MS) + (paused.len() as u64 + 1) * (RESUME_STEP_MS / TICK_MS) + 2;
        for _ in 0..max_ticks {
            now_ms += TICK_MS;
            for action in g.tick(now_ms, Some(0), |id| mems.get(&id).copied().unwrap_or(0)) {
                if let GuardAction::Resume(id) = action {
                    paused.remove(&id);
                }
            }
        }
        assert!(paused.is_empty() && !g.any_paused());
    }

    #[test]
    fn random_sequence_invariants() {
        let mut seed = 0x5EED_CAFE_BABE_1234;
        for _ in 0..40 {
            run_random_trial(&mut seed);
        }
    }
}

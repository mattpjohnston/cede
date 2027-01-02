//! Pure OS-independent emergency memory guard state machine.
//! No OS calls, clock reads, or I/O; constants named once.

use crate::scheduler::JobId;
use alloc::vec::Vec;

pub const TICK_MS: u64 = 100;
pub const WINDOW_MS: u64 = 1_000;
pub const LONG_WINDOW_MS: u64 = 5_000;
pub const MAX_TICK_GAP_MS: u64 = 1_500;
pub const PSI_FAIL_THAW_MS: u64 = 1_000;
pub const NO_USABLE_PSI_THAW_MS: u64 = 5_000;
pub const PAUSE_PCT: u8 = 20;
pub const RESUME_BELOW_PCT: u8 = 5;
pub const STOP_DELAY_MS: u64 = 3_000;
/// Memory counts as short until all readings over this time were above the reserve. So a
/// value that goes back and forth does not start the stop timer again.
pub const LOW_MEMORY_HOLD_MS: u64 = 1_000;
pub const STOP_REPEAT_MS: u64 = 3_000;
pub const RESUME_CALM_MS: u64 = 3_000;
pub const RESUME_BACKOFF_MAX_MS: u64 = 12_000;
pub const BACKOFF_RESET_MS: u64 = 60_000;
pub const RESUME_STEP_MS: u64 = 2_000;
pub const MIDDLE_THAW_MS: u64 = 6_000;
pub const RELAPSE_WINDOW_MS: u64 = 10_000;
/// After this long in a pause, a job moves to the front of the line, because those before it
/// may never end. The next one does so only after as long again.
pub const TURN_MS: u64 = 120_000;
pub const MIN_STOP_BYTES: u64 = 64 * 1024 * 1024;
/// A job that uses less processor time than this in 5 s is idle. It is 2% of one processor.
pub const IDLE_US: u64 = 100_000;
pub const MAX_RESTARTS_PER_MIN: usize = 5;
pub const RESTART_WINDOW_MS: u64 = 60_000;

const PSI_RING_LEN: usize = 64;

/// Host memory availability relative to Cede's 15% host reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryLevel {
    /// `MemAvailable` is below the 15% host reserve, or could not be read.
    Low,
    /// `MemAvailable` is at or above the 15% host reserve.
    AboveReserve,
}

impl MemoryLevel {
    #[must_use]
    pub const fn new(available_bytes: u64, total_bytes: u64) -> Self {
        if total_bytes == 0 || available_bytes < crate::host_reserve_bytes(total_bytes) {
            Self::Low
        } else {
            Self::AboveReserve
        }
    }

    /// The memory stall that counts, out of that of the whole PC and that of Cede's jobs.
    ///
    /// Linux also counts a program that waits at its own memory limit as a stall of the
    /// whole PC. So while the PC has memory to spare, a stall counts only as far as the
    /// jobs feel it too. `jobs` is `None` if that could not be measured.
    #[must_use]
    pub fn stall<T: Ord>(self, pc: T, jobs: Option<T>) -> T {
        match (self, jobs) {
            (Self::AboveReserve, Some(jobs)) => pc.min(jobs),
            _ => pc,
        }
    }
}

/// Fraction of total swap kept free by pausing/parking (one fifth = 20%).
pub const SWAP_FLOOR_DIVISOR: u64 = 5;

/// Whether swap exists and free swap is at or below the one-fifth parking floor,
/// so moving paused jobs to swap cannot free RAM. Returns false on swapless hosts
/// (`swap_total_bytes == 0`).
#[must_use]
pub const fn swap_at_floor(swap_free_bytes: u64, swap_total_bytes: u64) -> bool {
    swap_total_bytes > 0 && swap_free_bytes <= swap_total_bytes / SWAP_FLOOR_DIVISOR
}

/// Whether swap exists and free swap is strictly above the one-fifth parking floor.
#[must_use]
pub const fn swap_above_floor(swap_free_bytes: u64, swap_total_bytes: u64) -> bool {
    swap_total_bytes > 0 && swap_free_bytes > swap_total_bytes / SWAP_FLOOR_DIVISOR
}

/// Host memory and swap state parsed from `/proc/meminfo` for the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meminfo {
    pub level: MemoryLevel,
    /// Available RAM beyond half of the host reserve, which paused jobs may
    /// take back from swap.
    pub room_bytes: u64,
    /// True when swap exists (`SwapTotal > 0`) and `SwapFree` is at or below
    /// the parking floor (`SwapTotal / 5`), so pausing jobs cannot park their
    /// memory into swap.
    pub swap_at_floor: bool,
}

/// Read what matters here from `/proc/meminfo`: whether `MemAvailable` is below Cede's 15%
/// host reserve, how much memory paused jobs may take back from swap, and whether free swap
/// is at or below the parking floor. Without a memory reading, memory counts as short.
#[must_use]
pub fn parse_meminfo(text: &str) -> Meminfo {
    let bytes = |key: &str| -> Option<u64> {
        let line = text.lines().find_map(|s| s.strip_prefix(key))?;
        let kib = line.trim().strip_suffix(" kB")?.parse::<u64>().ok()?;
        kib.checked_mul(1024)
    };
    let (Some(total), Some(available)) = (bytes("MemTotal:"), bytes("MemAvailable:")) else {
        return Meminfo {
            level: MemoryLevel::Low,
            room_bytes: 0,
            swap_at_floor: false,
        };
    };
    let room_bytes = available.saturating_sub(crate::host_reserve_bytes(total) / 2);
    let at_floor = match (bytes("SwapFree:"), bytes("SwapTotal:")) {
        (Some(swap_free), Some(swap_total)) => swap_at_floor(swap_free, swap_total),
        _ => false,
    };
    Meminfo {
        level: MemoryLevel::new(available, total),
        room_bytes,
        swap_at_floor: at_floor,
    }
}

/// Outcome of sampling memory PSI on one tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StallReading {
    /// Readings are working, but the 1 s window does not have a full span yet.
    Filling,
    /// Valid stall percentages (`0..=100`) over the 1 s and 5 s windows.
    Pct { short: u8, long: u8 },
    /// Reading or parsing the PSI source failed on this tick.
    Failed,
}

impl StallReading {
    /// Convenience reading when both the 1 s and 5 s windows report the same percentage.
    #[must_use]
    pub const fn steady(pct: u8) -> Self {
        Self::Pct {
            short: pct,
            long: pct,
        }
    }
}

/// Cgroup operations needed by [`GuardState`].
pub trait GuardOps {
    fn memory_bytes(&mut self, id: JobId) -> u64;
    /// What Linux has moved to swap of this job's memory. It comes back when the job runs.
    fn swapped_bytes(&mut self, id: JobId) -> u64;
    /// How much memory may come back from swap before the PC is short of it.
    fn room_bytes(&mut self) -> u64;
    /// Whether free swap is at or below the parking floor, so pausing jobs
    /// cannot free RAM by moving their memory to swap.
    fn swap_at_floor(&mut self) -> bool {
        false
    }
    /// The processor time that this job has used so far, in microseconds.
    fn processor_us(&mut self, id: JobId) -> Option<u64>;
    fn freeze(&mut self, id: JobId) -> bool;
    fn thaw(&mut self, id: JobId) -> bool;
    fn kill(&mut self, id: JobId) -> bool;
    /// Monotonic boot time in milliseconds read after cgroup writes finish.
    fn now_ms(&mut self, fallback_ms: u64) -> u64 {
        fallback_ms
    }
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
#[derive(Clone, Debug)]
pub struct PsiWindow {
    samples: [(u64, u64); PSI_RING_LEN],
    head: usize,
    len: usize,
}

impl Default for PsiWindow {
    fn default() -> Self {
        Self::new()
    }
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

    fn window_pct(&self, now_ms: u64, total_us: u64, window_ms: u64) -> Option<u8> {
        for back in 1..=self.len {
            let (t0, v0) = self.samples[(self.head + PSI_RING_LEN - back) % PSI_RING_LEN];
            let span_ms = now_ms.saturating_sub(t0);
            if span_ms >= window_ms {
                return Some(stall_pct(total_us.saturating_sub(v0), span_ms));
            }
        }
        None
    }

    fn long_pct(&self, now_ms: u64, total_us: u64) -> u8 {
        if let Some(pct) = self.window_pct(now_ms, total_us, LONG_WINDOW_MS) {
            return pct;
        }
        // Before 5 s of history exist (startup or after a late-gap reset),
        // spread observed stall over the full 5 s window so short bursts stay
        // quiet while a 100% stall still reaches 20% in 1 s.
        let (t0, v0) = self.samples[(self.head + PSI_RING_LEN - self.len) % PSI_RING_LEN];
        let span_ms = now_ms.saturating_sub(t0).max(LONG_WINDOW_MS);
        stall_pct(total_us.saturating_sub(v0), span_ms)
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
                let short = stall_pct(total_us.saturating_sub(prev_total), gap_ms);
                // The guard itself was held up, so do not average the gap away.
                let long = short;
                self.samples[0] = (now_ms, total_us);
                self.head = 1;
                self.len = 1;
                return StallReading::Pct { short, long };
            }
        }
        let short = self.window_pct(now_ms, total_us, WINDOW_MS);
        let reading = short.map_or(StallReading::Filling, |short| StallReading::Pct {
            short,
            long: self.long_pct(now_ms, total_us),
        });
        self.samples[self.head] = (now_ms, total_us);
        self.head = (self.head + 1) % PSI_RING_LEN;
        self.len = (self.len + 1).min(PSI_RING_LEN);
        reading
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

/// What the guard may do to a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobKind {
    /// Paused first, and stopped if pausing does not help.
    Ordinary,
    /// Found after a service restart. Nobody knows which jobs it started, so it is
    /// paused like the others but never stopped.
    Adopted,
    /// A virtual machine. Stopping it would be like pulling its power plug, so it is
    /// never stopped, and it is paused only when no other job can be paused or stopped.
    Vm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GuardJob {
    id: JobId,
    parent: Option<JobId>,
    kind: JobKind,
    added_seq: u64,
    paused: bool,
    paused_ms: u64,
    thaw_pending: bool,
    /// It only waits for something, like a server for a request or a job for one that it
    /// started. Others do not have to wait for it.
    idle: bool,
    /// Processor time that it had used at some moment, to find out whether it is idle.
    used: Option<(u64, u64)>,
}

impl GuardJob {
    /// Whether it gets on with work. Virtual machines have their own rules.
    fn works(&self) -> bool {
        !self.paused && !self.idle && self.kind != JobKind::Vm
    }
}

#[derive(Clone, Debug)]
pub struct GuardState {
    /// In line. The first job pauses last and resumes first. A new job joins at the end, or
    /// behind the job that it runs in and what else runs there.
    jobs: Vec<GuardJob>,
    next_seq: u64,
    min_stop_bytes: u64,
    last_tick_ms: Option<u64>,
    last_usable_pct_ms: Option<u64>,
    high_since_ms: Option<u64>,
    /// When a job last moved to the front of the line.
    last_turn_ms: Option<u64>,
    /// Since when the PC stalls enough to pause jobs while a virtual machine runs on.
    vm_stall_since_ms: Option<u64>,
    /// When the last step before pausing virtual machines happened: another job was
    /// paused or stopped, or a paused job left and gave its memory back.
    last_step_ms: Option<u64>,
    /// Level that the rules use. It stays low until `LOW_MEMORY_HOLD_MS` is over.
    memory: MemoryLevel,
    /// First of the readings above the reserve that nothing has interrupted since.
    above_reserve_since_ms: Option<u64>,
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
            last_turn_ms: None,
            vm_stall_since_ms: None,
            last_step_ms: None,
            memory: MemoryLevel::AboveReserve,
            above_reserve_since_ms: None,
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

    /// Whether a new job of this kind starts paused. A virtual machine does so only
    /// when another one is paused.
    fn pauses_new(&self, kind: JobKind) -> bool {
        self.jobs
            .iter()
            .any(|j| j.paused && !j.thaw_pending && (kind != JobKind::Vm || j.kind == JobKind::Vm))
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// Track a job. Freeze it at once if others like it are paused; otherwise thaw it
    /// so a replacement guard starts from a known unpaused state.
    pub fn add_job(
        &mut self,
        id: JobId,
        parent: Option<JobId>,
        kind: JobKind,
        ops: &mut impl GuardOps,
    ) -> Option<GuardAction> {
        if self.jobs.iter().any(|j| j.id == id) {
            return None;
        }
        let added_seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let (paused, thaw_pending) = if self.pauses_new(kind) {
            (ops.freeze(id), false)
        } else {
            (false, !ops.thaw(id))
        };
        let now_ms = ops.now_ms(self.last_tick_ms.unwrap_or(0));
        if paused {
            if kind != JobKind::Vm {
                self.last_step_ms = Some(now_ms);
            }
            // A job is stopped only after 3 s of high stall once every job is paused.
            self.high_since_ms = None;
            self.stopped_in_high = false;
            self.unpaused_since_ms = None;
        }
        let same = |j: &GuardJob| parent.is_some() && (parent == Some(j.id) || parent == j.parent);
        let place = (self.jobs.iter().rposition(same)).map_or(self.jobs.len(), |pos| pos + 1);
        self.jobs.insert(
            place,
            GuardJob {
                id,
                parent,
                kind,
                added_seq,
                paused,
                paused_ms: now_ms,
                thaw_pending,
                idle: false,
                used: None,
            },
        );
        paused.then_some(GuardAction::Pause(id))
    }

    /// Stop tracking a job. Returns whether it was paused.
    pub fn remove_job(&mut self, id: JobId, now_ms: u64) -> bool {
        let Some(pos) = self.jobs.iter().position(|j| j.id == id) else {
            return false;
        };
        let was_paused = self.jobs.remove(pos).paused;
        if was_paused {
            self.last_step_ms = Some(now_ms);
        }
        if !self.any_paused() {
            self.clear_active_timers();
            if was_paused {
                self.unpaused_since_ms = self.last_tick_ms;
            }
        }
        was_paused
    }

    fn stall_that_counts(&self, pc: StallReading, jobs: StallReading, late: bool) -> StallReading {
        use StallReading::{Filling, Pct};
        match (pc, jobs) {
            (Pct { short, long }, Pct { short: s, long: l }) => Pct {
                short: self.memory.stall(short, Some(s)),
                long: self.memory.stall(long, Some(l)),
            },
            // For 1 s after the first job, nobody knows yet whether it stalls. But if the
            // guard itself was held up, the PC is in trouble.
            (Pct { .. }, Filling) if self.memory == MemoryLevel::AboveReserve && !late => Filling,
            _ => pc,
        }
    }

    /// `pc` is the stall of the whole PC and `jobs` that of all tracked jobs together.
    pub fn tick_into(
        &mut self,
        now_ms: u64,
        pc: StallReading,
        jobs: StallReading,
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
            self.vm_stall_since_ms = None;
            self.last_step_ms = None;
            self.above_reserve_since_ms = None;
            self.clear_active_timers();
            self.prev_high_late = false;
        }
        self.update_backoff_reset(now_ms);
        self.update_memory(now_ms, memory);
        match self.stall_that_counts(pc, jobs, late) {
            StallReading::Failed => self.step_failed(now_ms, ops, out),
            StallReading::Filling => self.step_filling(now_ms, ops, out),
            StallReading::Pct { short, long } => {
                self.psi_fail_since_ms = None;
                self.psi_unhealthy = false;
                self.last_usable_pct_ms = Some(now_ms);
                let pause_pct = match self.memory {
                    MemoryLevel::Low => short,
                    MemoryLevel::AboveReserve => long,
                };
                let stalled = short >= PAUSE_PCT;
                // Linux also counts a program that waits at its own memory limit as a
                // stall. Stopping a job helps only if the PC itself is short of memory.
                let stop_high = stalled && self.memory == MemoryLevel::Low;
                let pause_high = pause_pct >= PAUSE_PCT;
                let vm_runs = (self.jobs.iter()).any(|j| j.kind == JobKind::Vm && !j.paused);
                self.vm_stall_since_ms =
                    (pause_high && vm_runs).then(|| self.vm_stall_since_ms.unwrap_or(now_ms));
                let all_others_paused =
                    !self.jobs.iter().any(|j| !j.paused && j.kind != JobKind::Vm);
                // When host memory is low, swap exists and is at or below the parking
                // floor, every non-VM job is paused, and an eligible stop victim remains,
                // pausing freed no RAM. Calm PSI while those jobs are paused is not
                // recovered capacity; keep the stop timer running so an eligible build
                // job is stopped instead of oscillating into the shortage. When another
                // non-VM job still runs, swap does not exist, or no eligible victim
                // remains, normal calm and middle-pressure recovery applies.
                let full_swap_stop = self.memory == MemoryLevel::Low
                    && ops.swap_at_floor()
                    && all_others_paused
                    && self.any_paused()
                    && self.has_stop_victim_ignoring_thaw_pending(ops);
                let allow_stop = !late || self.prev_high_late;
                self.prev_high_late = late && (pause_high || full_swap_stop);
                let resume_pct = short.max(pause_pct);
                self.watch_idle(now_ms, resume_pct < RESUME_BELOW_PCT, ops);
                if pause_high {
                    if self.step_pause(now_ms, late, long, stop_high, ops, out) {
                        self.step_stop(now_ms, stop_high, allow_stop, ops, out);
                        self.step_vms(now_ms, stop_high, allow_stop, ops, out);
                    }
                } else if full_swap_stop {
                    self.calm_since_ms = None;
                    self.calm_last_thaw_ms = None;
                    self.calm_batch = 1;
                    self.below_pause_since_ms = None;
                    for job in self.jobs.iter_mut().filter(|j| j.paused) {
                        job.thaw_pending = false;
                    }
                    self.step_stop(now_ms, true, allow_stop, ops, out);
                } else if stalled {
                    self.clear_active_timers();
                } else if resume_pct < RESUME_BELOW_PCT {
                    self.step_calm(now_ms, late, ops, out);
                } else {
                    self.step_middle(now_ms, ops, out);
                }
            }
        }
    }

    /// One tick while the jobs stall as much as the whole PC.
    pub fn tick(
        &mut self,
        now_ms: u64,
        reading: StallReading,
        memory: MemoryLevel,
        ops: &mut impl GuardOps,
    ) -> Vec<GuardAction> {
        let mut out = Vec::new();
        self.tick_into(now_ms, reading, reading, memory, ops, &mut out);
        out
    }

    /// Find out which running jobs are idle. A job that waits for its memory to come back uses
    /// little processor time too, so one becomes idle only after 5 s without such a stall. It
    /// works again as soon as it has used more than an idle job does.
    fn watch_idle(&mut self, now_ms: u64, calm: bool, ops: &mut impl GuardOps) {
        let over = |(ms, _): (u64, u64)| now_ms.saturating_sub(ms) >= LONG_WINDOW_MS;
        for job in self.jobs.iter_mut().filter(|j| !j.paused) {
            if !job.idle {
                job.used = job.used.filter(|_| calm);
                if !calm || job.used.is_some_and(|since| !over(since)) {
                    continue;
                }
            }
            let used = ops.processor_us(job.id).map(|us| (now_ms, us));
            if let (Some(since), Some(now)) = (job.used, used) {
                let little = now.1.saturating_sub(since.1) < IDLE_US;
                if little && !over(since) {
                    continue;
                }
                job.idle = little;
            }
            job.used = used;
        }
    }

    fn update_memory(&mut self, now_ms: u64, memory: MemoryLevel) {
        if memory == MemoryLevel::Low {
            self.memory = memory;
            self.above_reserve_since_ms = None;
        } else {
            let since = *self.above_reserve_since_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= LOW_MEMORY_HOLD_MS {
                self.memory = memory;
            }
        }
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

    /// Paused jobs that the guard may stop, and what they hold in RAM. Stopping a smaller one
    /// would not help.
    fn can_stop<'a>(
        &'a self,
        ops: &'a mut impl GuardOps,
    ) -> impl Iterator<Item = (u64, &'a GuardJob)> {
        let paused = self.jobs.iter().filter(|j| {
            j.paused && !j.thaw_pending && j.kind == JobKind::Ordinary && !self.has_children(j.id)
        });
        paused
            .map(|j| (ops.memory_bytes(j.id), j))
            .filter(|(bytes, _)| *bytes >= self.min_stop_bytes)
    }

    fn has_stop_victim_ignoring_thaw_pending(&self, ops: &mut impl GuardOps) -> bool {
        self.jobs.iter().any(|j| {
            j.paused
                && j.kind == JobKind::Ordinary
                && !self.has_children(j.id)
                && ops.memory_bytes(j.id) >= self.min_stop_bytes
        })
    }

    /// The newest job that would free a tenth of what all these jobs hold in RAM, or else the
    /// newest one. A job whose memory is in swap frees little.
    fn select_stop_victim(&self, ops: &mut impl GuardOps) -> Option<JobId> {
        let all = (self.can_stop(ops)).fold(0u64, |sum, (bytes, _)| sum.saturating_add(bytes));
        self.can_stop(ops)
            .max_by_key(|(bytes, j)| (*bytes >= all / 10, j.added_seq))
            .map(|(_, j)| j.id)
    }

    fn stop_victim(&mut self, now_ms: u64, ops: &mut impl GuardOps, out: &mut Vec<GuardAction>) {
        let Some(victim) = self.select_stop_victim(ops) else {
            return;
        };
        if !ops.kill(victim) {
            return;
        }
        let after_ms = ops.now_ms(now_ms).max(now_ms);
        let _ = self.remove_job(victim, after_ms);
        self.high_since_ms = self.any_paused().then_some(after_ms);
        self.stopped_in_high = self.any_paused();
        out.push(GuardAction::Stop(victim));
    }

    /// Pause the running jobs from this place in line on, either the virtual machines or the
    /// others. Idle jobs pause only when all do. If jobs had only just resumed, they resume
    /// more slowly next time.
    fn pause_running(
        &mut self,
        from: usize,
        vms: bool,
        now_ms: u64,
        stop_high: bool,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) -> bool {
        let mut newly_paused = false;
        for job in &mut self.jobs[from..] {
            let left_out = (job.kind == JobKind::Vm) != vms || (job.idle && from > 0);
            if job.paused || left_out || !ops.freeze(job.id) {
                continue;
            }
            job.paused = true;
            job.paused_ms = now_ms;
            job.thaw_pending = false;
            job.used = None;
            newly_paused = true;
            out.push(GuardAction::Pause(job.id));
        }
        if !newly_paused {
            return false;
        }
        let after_ms = ops.now_ms(now_ms).max(now_ms);
        self.unpaused_since_ms = None;
        if !vms {
            self.last_step_ms = Some(after_ms);
        }
        self.high_since_ms = stop_high.then_some(after_ms);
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
        true
    }

    /// Pause the virtual machines if nothing else is left that could end the stall.
    fn step_vms(
        &mut self,
        now_ms: u64,
        stop_high: bool,
        allow_stop: bool,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) {
        if !(self.jobs.iter()).any(|j| j.kind == JobKind::Vm && !j.paused) {
            return;
        }
        let since_step = (self.last_step_ms).map_or(u64::MAX, |t| now_ms.saturating_sub(t));
        if self.jobs.iter().any(|j| j.kind != JobKind::Vm) {
            let stall_since = self.vm_stall_since_ms.unwrap_or(now_ms);
            let waited = since_step.min(now_ms.saturating_sub(stall_since));
            let next_is_stop = stop_high && self.select_stop_victim(ops).is_some();
            if !allow_stop || waited < STOP_DELAY_MS || next_is_stop {
                return;
            }
        } else if since_step < STOP_DELAY_MS {
            return;
        }
        self.pause_running(0, true, now_ms, stop_high, ops, out);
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

    /// The paused job that resumes next. Virtual machines come first, because they were paused
    /// last. When another job works, a job paused for `TURN_MS` gets its turn at the front even
    /// if it does not fit; otherwise the first paused job whose swapped memory fits alongside
    /// working jobs resumes. When no job works, the first paused job that fits resumes first; if
    /// none fits, the first paused job resumes immediately when host memory is above the reserve,
    /// or the longest-paused job moves to the front and resumes after `TURN_MS` under low memory
    /// so a lone stranded job is never frozen indefinitely.
    fn next_to_resume(&mut self, now_ms: u64, ops: &mut impl GuardOps) -> Option<usize> {
        let paused = || (self.jobs.iter().enumerate()).filter(|(_, j)| j.paused && !j.thaw_pending);
        let working = || self.jobs.iter().filter(|j| j.works());
        if let Some((pos, _)) = paused().find(|(_, j)| j.kind == JobKind::Vm) {
            return Some(pos);
        }
        let any_working = working().next().is_some();
        if any_working {
            let (longest, job) = paused().min_by_key(|(_, j)| j.paused_ms)?;
            let since = job.paused_ms.max(self.last_turn_ms.unwrap_or(0));
            if now_ms.saturating_sub(since) >= TURN_MS {
                self.last_turn_ms = Some(now_ms);
                return Some(self.move_to_front(longest));
            }
        }
        let mut room = ops.room_bytes();
        for job in working() {
            room = room.checked_sub(ops.swapped_bytes(job.id))?;
        }
        if let Some((pos, _)) = paused().find(|(_, j)| ops.swapped_bytes(j.id) <= room) {
            return Some(pos);
        }
        if !any_working {
            if self.memory == MemoryLevel::AboveReserve {
                return paused().next().map(|(pos, _)| pos);
            }
            let (longest, job) = paused().min_by_key(|(_, j)| j.paused_ms)?;
            let since = job.paused_ms.max(self.last_turn_ms.unwrap_or(0));
            if now_ms.saturating_sub(since) >= TURN_MS {
                self.last_turn_ms = Some(now_ms);
                return Some(self.move_to_front(longest));
            }
        }
        None
    }

    /// Put a job first in line, behind only the ones that it runs in. Returns its new place.
    fn move_to_front(&mut self, mut pos: usize) -> usize {
        let mut place = 0;
        while place < self.jobs.len() {
            let parent = self.jobs[pos].parent;
            let outer = (self.jobs[..pos].iter()).position(|j| Some(j.id) == parent);
            self.jobs[..=pos].rotate_right(1);
            let Some(outer) = outer else { break };
            pos = outer + 1;
            place += 1;
        }
        place
    }

    fn thaw_oldest(
        &mut self,
        now_ms: u64,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
        set_relapse: bool,
    ) -> bool {
        let Some(pos) = self.next_to_resume(now_ms, ops) else {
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
        self.vm_stall_since_ms = None;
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

    /// Pause the last jobs in line, and more of them each time that this was not enough. The
    /// last one that works goes on for longer, because no work does once it is paused. If the
    /// guard itself was held up, everything pauses at once. Returns whether nothing is left to
    /// pause.
    fn step_pause(
        &mut self,
        now_ms: u64,
        late: bool,
        long_pct: u8,
        stop_high: bool,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) -> bool {
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        self.calm_batch = 1;
        self.below_pause_since_ms = None;
        for job in self.jobs.iter_mut().filter(|j| j.paused) {
            job.thaw_pending = false;
        }
        let since = |step: Option<u64>| step.map_or(u64::MAX, |t| now_ms.saturating_sub(t));
        // A step shows its effect only in a window that starts after it.
        let window_ms = match self.memory {
            MemoryLevel::Low => WINDOW_MS,
            MemoryLevel::AboveReserve => LONG_WINDOW_MS,
        };
        if !late && since(self.last_step_ms) >= window_ms {
            let first = self.jobs.iter().position(GuardJob::works);
            let others = first.map_or(self.jobs.len(), |pos| pos + 1);
            // One that has just ended cannot be paused. Then it is the turn of those before it.
            for from in (others..=self.last_half(others, ops)).rev() {
                if self.pause_running(from, false, now_ms, stop_high, ops, out) {
                    return false;
                }
            }
        }
        let ran_on = since(self.last_step_ms).min(since(self.last_thaw_ms));
        let works = self.jobs.iter().any(GuardJob::works);
        if works && !late && (long_pct < PAUSE_PCT || ran_on < LONG_WINDOW_MS) {
            // The time until a job is stopped counts from when all of them are paused.
            self.high_since_ms = None;
            self.stopped_in_high = false;
            return false;
        }
        !self.pause_running(0, false, now_ms, stop_high, ops, out)
    }

    /// Where the last jobs in line begin that hold up to half of the memory of all jobs that
    /// work. It is at least one of those from `others` on, which is behind the first one that
    /// works. If none of them works, this is the end of the line.
    fn last_half(&self, others: usize, ops: &mut impl GuardOps) -> usize {
        let mut bytes = |job: &GuardJob| {
            let swapped = ops.swapped_bytes(job.id);
            ops.memory_bytes(job.id).saturating_add(swapped)
        };
        let works = |(_, job): &(usize, &GuardJob)| job.works();
        let working = || self.jobs.iter().enumerate().filter(works);
        let all = working().fold(0u64, |sum, (_, job)| sum.saturating_add(bytes(job)));
        let (mut from, mut held) = (self.jobs.len(), 0u64);
        for (pos, job) in working().rev().take_while(|(pos, _)| *pos >= others) {
            held = held.saturating_add(bytes(job));
            if from < self.jobs.len() && held > all / 2 {
                break;
            }
            from = pos;
        }
        from
    }

    /// Stop a job if memory is still short some time after all jobs were paused.
    fn step_stop(
        &mut self,
        now_ms: u64,
        stop_high: bool,
        allow_stop: bool,
        ops: &mut impl GuardOps,
        out: &mut Vec<GuardAction>,
    ) {
        if !self.any_paused() {
            return self.clear_active_timers();
        }
        if !stop_high {
            self.high_since_ms = None;
            self.stopped_in_high = false;
            return;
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

    fn step_middle(&mut self, now_ms: u64, ops: &mut impl GuardOps, out: &mut Vec<GuardAction>) {
        self.high_since_ms = None;
        self.stopped_in_high = false;
        self.calm_since_ms = None;
        self.calm_last_thaw_ms = None;
        self.calm_batch = 1;
        let _ = self.retry_pending_thaws(now_ms, ops, out, true);
        if !self.any_paused() {
            return self.clear_active_timers();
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
        swapped: BTreeMap<JobId, u64>,
        room: u64,
        swap_full: bool,
        idle: BTreeSet<JobId>,
        used_us: u64,
        default_mem: u64,
        fail_freeze: BTreeSet<JobId>,
        fail_thaw: BTreeSet<JobId>,
        fail_kill: BTreeSet<JobId>,
        thaw_calls: Vec<JobId>,
        kill_calls: Vec<JobId>,
        freeze_cost_ms: u64,
        after_ops_ms: Option<u64>,
    }

    fn parse_meminfo_level(text: &str) -> MemoryLevel {
        parse_meminfo(text).level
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
        fn swapped_bytes(&mut self, id: JobId) -> u64 {
            self.swapped.get(&id).copied().unwrap_or(0)
        }
        fn room_bytes(&mut self) -> u64 {
            self.room
        }
        fn swap_at_floor(&mut self) -> bool {
            self.swap_full
        }
        fn processor_us(&mut self, id: JobId) -> Option<u64> {
            // A job that works has used another second each time that somebody asks.
            self.used_us += 1_000_000;
            Some(if self.idle.contains(&id) {
                7
            } else {
                self.used_us
            })
        }
        fn freeze(&mut self, id: JobId) -> bool {
            let ok = !self.fail_freeze.contains(&id);
            if ok && self.freeze_cost_ms > 0 {
                self.after_ops_ms = Some(self.after_ops_ms.unwrap_or(0) + self.freeze_cost_ms);
            }
            ok
        }
        fn thaw(&mut self, id: JobId) -> bool {
            self.thaw_calls.push(id);
            !self.fail_thaw.contains(&id)
        }
        fn kill(&mut self, id: JobId) -> bool {
            self.kill_calls.push(id);
            !self.fail_kill.contains(&id)
        }
        fn now_ms(&mut self, fallback_ms: u64) -> u64 {
            self.after_ops_ms
                .take()
                .map_or(fallback_ms, |extra| fallback_ms.saturating_add(extra))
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

    /// Two jobs that are both paused since `t`: the second came when the first was paused.
    fn two_paused(t: u64) -> (GuardState, FakeOps) {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut g, t, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            g.add_job(J2, None, JobKind::Ordinary, &mut ops),
            Some(GuardAction::Pause(J2))
        );
        (g, ops)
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

    /// Steady readings of the whole PC and of the jobs.
    fn run_ticks_jobs(
        g: &mut GuardState,
        ops: &mut FakeOps,
        (from_ms, to_ms): (u64, u64),
        (pc, jobs): (StallReading, StallReading),
        memory: MemoryLevel,
    ) -> Vec<(u64, GuardAction)> {
        let (mut events, mut actions) = (Vec::new(), Vec::new());
        let mut t = from_ms;
        while t <= to_ms {
            g.tick_into(t, pc, jobs, memory, ops, &mut actions);
            events.extend(actions.drain(..).map(|action| (t, action)));
            t += TICK_MS;
        }
        events
    }

    #[test]
    fn meminfo_level_rules() {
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
            assert_eq!(
                parse_meminfo(bad),
                Meminfo {
                    level: MemoryLevel::Low,
                    room_bytes: 0,
                    swap_at_floor: false,
                },
                "{bad:?}"
            );
        }
        // Paused jobs may take back what is available beyond half of the reserve.
        assert_eq!(parse_meminfo(&meminfo(102_400, 7_681)).room_bytes, 1024);
        assert_eq!(parse_meminfo(&meminfo(102_400, 7_000)).room_bytes, 0);
        // Swap parking floor is 20% (one fifth) of total swap when swap exists;
        // a swapless host (SwapTotal == 0) is not full-swap-stuck, while parking
        // requires free swap strictly above the floor.
        for (swap_free_kib, swap_total_kib, want_at_floor, want_above_floor) in [
            (21, 100, false, true),
            (20, 100, true, false),
            (0, 100, true, false),
            (0, 0, false, false),
        ] {
            let text = alloc::format!(
                "MemTotal: 102400 kB\nMemAvailable: 10000 kB\nSwapTotal: {swap_total_kib} kB\nSwapFree: {swap_free_kib} kB\n"
            );
            assert_eq!(
                parse_meminfo(&text).swap_at_floor,
                want_at_floor,
                "free={swap_free_kib} total={swap_total_kib}"
            );
            assert_eq!(
                swap_above_floor(swap_free_kib * 1024, swap_total_kib * 1024),
                want_above_floor,
                "free={swap_free_kib} total={swap_total_kib}"
            );
        }
        assert!(!parse_meminfo(&meminfo(102_400, 10_000)).swap_at_floor);
    }

    #[test]
    fn above_reserve_two_window_rules() {
        // Above reserve: a short 1 s burst (24% over 1 s, 4% over 5 s) does not pause;
        // 20% over 5 s pauses and holds through 1 s dips. However long the stall goes
        // on, a job is stopped only 3 s after the PC itself is short of memory.
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            g.tick(
                1_000,
                StallReading::Pct { short: 24, long: 4 },
                MemoryLevel::AboveReserve,
                &mut ops
            ),
            vec![]
        );
        assert_eq!(
            g.tick(
                1_100,
                StallReading::Pct {
                    short: 20,
                    long: 20
                },
                MemoryLevel::AboveReserve,
                &mut ops
            ),
            vec![GuardAction::Pause(J1)]
        );
        // 1 s dips to 0% while 5 s stays >= 20%: never resumes and never stops.
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                1_200,
                5_000,
                StallReading::Pct { short: 0, long: 22 },
                MemoryLevel::AboveReserve,
            ),
            vec![]
        );
        assert!(g.any_paused());
        for (from, to, long) in [(5_100, 60_000, 25), (60_100, 120_000, 10)] {
            let reading = StallReading::Pct { short: 25, long };
            let above = MemoryLevel::AboveReserve;
            assert_eq!(
                run_ticks_mem(&mut g, &mut ops, from, to, reading, above),
                vec![]
            );
        }
        assert!(g.any_paused());
        assert_eq!(
            run_ticks(&mut g, &mut ops, 120_100, 130_000, StallReading::steady(25)),
            vec![(123_100, GuardAction::Stop(J1))]
        );
    }

    #[test]
    fn above_reserve_short_burst_during_partial_resume_does_not_repause() {
        // When one job has resumed while another stays paused above reserve, a 1 s
        // burst (long < 20%) does not re-pause the running job or thaw the paused one.
        let mut gp = GuardState::default();
        let mut ops = FakeOps::all_big();
        gp.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            gp.tick(
                1_000,
                StallReading::steady(25),
                MemoryLevel::AboveReserve,
                &mut ops
            ),
            vec![GuardAction::Pause(J1)]
        );
        gp.add_job(J2, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            run_ticks_mem(
                &mut gp,
                &mut ops,
                1_100,
                4_000,
                StallReading::steady(0),
                MemoryLevel::AboveReserve,
            ),
            vec![]
        );
        assert_eq!(
            gp.tick(
                4_100,
                StallReading::steady(0),
                MemoryLevel::AboveReserve,
                &mut ops
            ),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks_mem(
                &mut gp,
                &mut ops,
                4_200,
                5_100,
                StallReading::Pct { short: 24, long: 4 },
                MemoryLevel::AboveReserve,
            ),
            vec![]
        );
        assert!(gp.any_paused());
    }

    #[test]
    fn psi_parse_window_boundaries_and_late_tick_window() {
        let psi =
            "some avg10=1.00 total=999\nfull avg10=2.00 avg60=1.00 avg300=0.50 total=123456\n";
        assert_eq!(parse_psi_full_total_us(psi), Some(123_456));
        assert_eq!(parse_psi_full_total_us("some avg10=0.00 total=10\n"), None);
        for (us, want_short, want_long) in [
            (199_999, 19, 3),
            (200_000, 20, 4),
            (49_999, 4, 0),
            (50_000, 5, 1),
            (1_000_000, 100, 20),
        ] {
            let mut w = PsiWindow::new();
            assert_eq!(w.push(0, 0), StallReading::Filling);
            assert_eq!(w.push(900, 0), StallReading::Filling);
            assert_eq!(
                w.push(1_000, us),
                StallReading::Pct {
                    short: want_short,
                    long: want_long
                }
            );
        }

        // Full 5 s window uses the 5 s span once 5 s of history exist.
        let mut wf = PsiWindow::new();
        let mut total_us = 0u64;
        for step in 0..=50u64 {
            let r = wf.push(step * TICK_MS, total_us);
            if step == 50 {
                assert_eq!(
                    r,
                    StallReading::Pct {
                        short: 20,
                        long: 20
                    }
                );
            }
            total_us += 20_000;
        }

        // Gap of 1500 ms uses the normal window; gap of 1501 ms uses stall share over the
        // gap for both windows, then resets the ring.
        let mut w = PsiWindow::new();
        assert_eq!(w.push(0, 0), StallReading::Filling);
        assert_eq!(
            w.push(1_500, 300_000),
            StallReading::Pct { short: 20, long: 6 }
        );
        assert_eq!(w.push(3_001, 900_000), StallReading::steady(39));
        assert_eq!(w.push(3_901, 1_500_000), StallReading::Filling);
        assert_eq!(
            w.push(4_001, 1_500_000),
            StallReading::Pct {
                short: 60,
                long: 12
            }
        );
    }

    #[test]
    fn pause_stop_and_parent_child_table_rules() {
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        assert_eq!(g.add_job(J1, None, JobKind::Ordinary, &mut ops), None);
        assert_eq!(g.add_job(J2, None, JobKind::Ordinary, &mut ops), None);
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::steady(19), &mut ops),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 1_100, StallReading::steady(20), &mut ops),
            vec![GuardAction::Pause(J2)]
        );
        // The oldest job runs on for 5 s, and a job stops 3 s after the last one was paused.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_200, 13_000, StallReading::steady(20)),
            vec![
                (6_100, GuardAction::Pause(J1)),
                (9_100, GuardAction::Stop(J2)),
                (12_100, GuardAction::Stop(J1)),
            ]
        );
        assert!(g.is_empty());

        // Under-64 MiB child does not allow stopping parent; older unrelated job stops instead.
        let mut gp = GuardState::default();
        let mut ops = FakeOps::all_big();
        ops.mem.insert(J3, SMALL);
        gp.add_job(J1, None, JobKind::Ordinary, &mut ops);
        gp.add_job(J2, None, JobKind::Ordinary, &mut ops);
        gp.add_job(J3, Some(J2), JobKind::Ordinary, &mut ops);
        assert_eq!(
            run_ticks(&mut gp, &mut ops, 1_000, 13_000, StallReading::steady(25)),
            vec![
                (1_000, GuardAction::Pause(J3)),
                (2_000, GuardAction::Pause(J2)),
                (7_000, GuardAction::Pause(J1)),
                (10_000, GuardAction::Stop(J1)),
            ]
        );
        assert!(gp.remove_job(J3, 13_000));
        assert_eq!(
            tick_low(&mut gp, 13_100, StallReading::steady(25), &mut ops),
            vec![GuardAction::Stop(J2)]
        );
    }

    #[test]
    fn a_job_that_frees_memory_stops_before_a_newer_one_in_swap() {
        let min = MIN_STOP_BYTES;
        for (ram, stopped) in [
            // Stopping the second one would free less than a tenth.
            (vec![11 * min, min], JobId(1)),
            (vec![9 * min, min], JobId(2)),
            // Jobs that are too small to be stopped do not count.
            (vec![8 * min, min, min - 1, min - 1], JobId(2)),
            // None of them holds a tenth.
            (vec![min; 11], JobId(11)),
        ] {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::default());
            for (id, bytes) in (1..).map(JobId).zip(&ram) {
                g.add_job(id, None, JobKind::Ordinary, &mut ops);
                ops.mem.insert(id, *bytes);
            }
            let actions = run_ticks(&mut g, &mut ops, 1_000, 20_000, StallReading::steady(25));
            let first = (actions.iter()).find(|(_, action)| matches!(action, GuardAction::Stop(_)));
            assert_eq!(first.unwrap().1, GuardAction::Stop(stopped), "{ram:?}");
        }
    }

    #[test]
    fn a_stall_pauses_the_last_jobs_in_line_and_more_only_if_it_goes_on() {
        let (j4, j5) = (JobId(4), JobId(5));
        let (mut g, mut ops) = (GuardState::default(), FakeOps::default());
        // J4 runs inside J1 and stands behind it. What is in swap counts too.
        ops.mem
            .extend([(J1, 10), (J2, 30), (J3, 20), (j4, 20), (j5, 10)]);
        ops.swapped.insert(J3, 10);
        for (id, parent) in [
            (J1, None),
            (J2, None),
            (J3, None),
            (j4, Some(J1)),
            (j5, None),
        ] {
            g.add_job(id, parent, JobKind::Ordinary, &mut ops);
        }
        // J3 and J5 hold 40 of 100, and J2 would make it more than half. Then J2 has 30 of 60.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_000, 8_000, StallReading::steady(20)),
            vec![
                (1_000, GuardAction::Pause(J3)),
                (1_000, GuardAction::Pause(j5)),
                (2_000, GuardAction::Pause(J2)),
                (3_000, GuardAction::Pause(j4)),
                (8_000, GuardAction::Pause(J1)),
            ]
        );

        // With memory to spare, each step needs a stall over the whole long window.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        for id in [J1, J2, J3] {
            g.add_job(id, None, JobKind::Ordinary, &mut ops);
        }
        let above = MemoryLevel::AboveReserve;
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                1_000,
                30_000,
                StallReading::steady(20),
                above
            ),
            vec![
                (1_000, GuardAction::Pause(J3)),
                (6_000, GuardAction::Pause(J2)),
                (11_000, GuardAction::Pause(J1)),
            ]
        );
    }

    #[test]
    fn all_paused_job_does_not_resume_when_swapped_exceeds_room_under_low_memory() {
        let (high, calm) = (StallReading::steady(25), StallReading::steady(0));
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);
        // Pause both jobs so nothing is working.
        let paused = run_ticks(&mut g, &mut ops, 1_000, 6_000, high);
        assert_eq!(
            paused,
            vec![
                (1_000, GuardAction::Pause(J2)),
                (6_000, GuardAction::Pause(J1))
            ]
        );
        // J1 has 200 MiB in swap and J2 has 50 MiB, while only 100 MiB is free beyond half
        // the reserve. Under low memory, J1 does not fit and must not resume; J2 fits.
        ops.room = 100 << 20;
        ops.swapped.insert(J1, 200 << 20);
        ops.swapped.insert(J2, 50 << 20);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 6_100, 15_000, calm),
            vec![(9_100, GuardAction::Resume(J2))]
        );
        // Once J2 leaves, J1 still exceeds room (200 > 100) under low memory, so J1 waits.
        assert!(!g.remove_job(J2, 15_000));
        assert_eq!(run_ticks(&mut g, &mut ops, 15_100, 30_000, calm), vec![]);
        // When room rises enough for J1, J1 resumes.
        ops.room = 200 << 20;
        assert_eq!(
            tick_low(&mut g, 30_100, calm, &mut ops),
            vec![GuardAction::Resume(J1)]
        );
    }

    #[test]
    fn all_paused_single_large_job_resumes_once_above_reserve() {
        let (high, calm) = (StallReading::steady(25), StallReading::steady(0));
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        ops.swapped.insert(J1, 500 << 20);
        ops.room = 100 << 20;
        assert_eq!(
            tick_low(&mut g, 1_000, high, &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        // Under low memory, J1 does not fit room (500 > 100) and stays paused.
        assert_eq!(run_ticks(&mut g, &mut ops, 1_100, 10_000, calm), vec![]);
        // Once host memory stays above the 15% reserve, a single paused job is not stranded.
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                10_100,
                15_000,
                calm,
                MemoryLevel::AboveReserve
            ),
            vec![(11_100, GuardAction::Resume(J1))]
        );
    }

    #[test]
    fn full_swap_and_low_memory_keeps_stop_timer_and_stops_newest_on_calm_psi() {
        // Pausing every build job under low RAM and full swap can drop PSI to 0%
        // while RAM remains below the 15% reserve and swap stays at or below the
        // one-fifth parking floor.
        let (high, calm, mid) = (
            StallReading::steady(25),
            StallReading::steady(0),
            StallReading::steady(10),
        );
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        ops.swap_full = true;
        ops.room = 0;
        ops.swapped.insert(J3, 200 << 20);
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);
        g.add_job(J3, None, JobKind::Adopted, &mut ops);
        let vm = JobId(4);
        g.add_job(vm, None, JobKind::Vm, &mut ops);

        // Stall pauses J3 (adopted) and J2 (newest build), then J1 after 5 s.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_000, 7_000, high),
            vec![
                (1_000, GuardAction::Pause(J3)),
                (2_000, GuardAction::Pause(J2)),
                (7_000, GuardAction::Pause(J1)),
            ]
        );
        // With all non-VM jobs paused, PSI drops to 0% (then 10%). Because RAM is still
        // low, swap is full, and eligible stop victims exist, calm PSI must not clear the
        // 3 s stop timer or resume jobs; J2 (newest eligible build job) stops at 10_000 ms.
        let mut events = run_ticks(&mut g, &mut ops, 7_100, 8_500, calm);
        events.extend(run_ticks(&mut g, &mut ops, 8_600, 10_000, mid));
        assert_eq!(events, vec![(10_000, GuardAction::Stop(J2))]);
        // Adopted J3 and VM are never stopped. If RAM stays low and swap stays full,
        // J1 (the remaining eligible build job) stops 3 s later.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 10_100, 13_000, calm),
            vec![(13_000, GuardAction::Stop(J1))]
        );
        // Neither adopted J3 nor VM is stopped even after 10 more seconds of full swap.
        // J3 has 200 MiB swapped against 0 room, so it waits rather than resuming right away.
        assert_eq!(run_ticks(&mut g, &mut ops, 13_100, 23_000, calm), vec![]);
        // Once RAM recovers above the reserve, adopted J3 resumes after calm wait.
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                23_100,
                30_000,
                calm,
                MemoryLevel::AboveReserve
            ),
            vec![(24_100, GuardAction::Resume(J3))]
        );
    }

    #[test]
    fn partial_paused_with_full_swap_recovers_on_calm_and_middle_pressure() {
        let (high, calm, mid) = (
            StallReading::steady(25),
            StallReading::steady(0),
            StallReading::steady(10),
        );
        for (label, recovery_reading, expected_resume_ms) in
            [("calm", calm, 4_100u64), ("middle", mid, 7_100u64)]
        {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            ops.swap_full = true;
            ops.room = 100 << 20;
            ops.swapped.insert(J2, 50 << 20);
            g.add_job(J1, None, JobKind::Ordinary, &mut ops);
            g.add_job(J2, None, JobKind::Ordinary, &mut ops);
            // Only J2 pauses; J1 keeps running, so full-swap stop must not hold J2 frozen.
            assert_eq!(
                tick_low(&mut g, 1_000, high, &mut ops),
                vec![GuardAction::Pause(J2)],
                "{label}"
            );
            assert_eq!(
                run_ticks(&mut g, &mut ops, 1_100, 15_000, recovery_reading),
                vec![(expected_resume_ms, GuardAction::Resume(J2))],
                "{label}"
            );
            assert!(!g.any_paused(), "{label}");
        }
    }

    #[test]
    fn no_eligible_stop_victim_recovers_without_stopping_under_full_swap() {
        let (high, calm, mid) = (
            StallReading::steady(25),
            StallReading::steady(0),
            StallReading::steady(10),
        );

        // Lone < 64 MiB build, lone adopted job, and lone VM: all paused under low RAM
        // and full swap. None is eligible to stop; each recovers under calm and middle PSI.
        for (name, kind, mem_bytes) in [
            ("small build", JobKind::Ordinary, SMALL),
            ("adopted job", JobKind::Adopted, BIG),
            ("vm", JobKind::Vm, BIG),
        ] {
            for (band, reading, expected_wait) in [("calm", calm, 3_000u64), ("mid", mid, 6_000u64)]
            {
                let (mut g, mut ops) = (GuardState::default(), FakeOps::default());
                ops.swap_full = true;
                ops.room = 0;
                ops.mem.insert(J1, mem_bytes);
                g.add_job(J1, None, kind, &mut ops);
                let paused = run_ticks(&mut g, &mut ops, 1_000, 1_000, high);
                assert_eq!(
                    paused,
                    vec![(1_000, GuardAction::Pause(J1))],
                    "{name}/{band}"
                );
                let resume_at = 1_100 + expected_wait;
                assert_eq!(
                    run_ticks(&mut g, &mut ops, 1_100, resume_at + 5_000, reading),
                    vec![(resume_at, GuardAction::Resume(J1))],
                    "{name}/{band}"
                );
                assert!(ops.kill_calls.is_empty(), "{name}/{band}");
            }
        }

        // Protected parent (>= 64 MiB) with a tracked < 64 MiB child: neither is eligible
        // to stop. Both stay protected and recover under sustained calm and middle PSI.
        for (band, reading, expected_first, expected_second) in [
            ("calm", calm, 10_100u64, 12_100u64),
            ("mid", mid, 13_100u64, 19_100u64),
        ] {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            ops.swap_full = true;
            ops.room = 0;
            ops.mem.insert(J2, SMALL);
            g.add_job(J1, None, JobKind::Ordinary, &mut ops);
            g.add_job(J2, Some(J1), JobKind::Ordinary, &mut ops);
            assert_eq!(
                run_ticks(&mut g, &mut ops, 1_000, 7_000, high),
                vec![
                    (1_000, GuardAction::Pause(J2)),
                    (6_000, GuardAction::Pause(J1)),
                ],
                "parent/{band}"
            );
            assert_eq!(
                run_ticks(&mut g, &mut ops, 7_100, 25_000, reading),
                vec![
                    (expected_first, GuardAction::Resume(J1)),
                    (expected_second, GuardAction::Resume(J2)),
                ],
                "parent/{band}"
            );
            assert!(ops.kill_calls.is_empty(), "parent/{band}");
        }

        // Lone < 64 MiB job with 200 MiB swapped and 0 room under full swap does not
        // freeze forever: after TURN_MS of calm or middle pressure it gets a turn.
        for (band, reading) in [("calm", calm), ("mid", mid)] {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::default());
            ops.swap_full = true;
            ops.room = 0;
            ops.mem.insert(J1, SMALL);
            ops.swapped.insert(J1, 200 << 20);
            g.add_job(J1, None, JobKind::Ordinary, &mut ops);
            assert_eq!(
                tick_low(&mut g, 1_000, high, &mut ops),
                vec![GuardAction::Pause(J1)],
                "small-swapped/{band}"
            );
            assert_eq!(
                run_ticks(&mut g, &mut ops, 1_100, 1_000 + TURN_MS - 100, reading),
                vec![],
                "small-swapped/{band}"
            );
            assert_eq!(
                tick_low(&mut g, 1_000 + TURN_MS, reading, &mut ops),
                vec![GuardAction::Resume(J1)],
                "small-swapped/{band}"
            );
            assert!(ops.kill_calls.is_empty(), "small-swapped/{band}");
        }
    }

    #[test]
    fn swapless_host_does_not_trigger_full_swap_stop_and_recovers_normally() {
        let info = parse_meminfo(
            "MemTotal: 102400 kB\nMemAvailable: 10000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
        );
        assert_eq!(info.level, MemoryLevel::Low);
        assert!(!info.swap_at_floor);

        let (high, calm, mid) = (
            StallReading::steady(25),
            StallReading::steady(0),
            StallReading::steady(10),
        );
        for (band, reading, resume_ms) in [("calm", calm, 4_100u64), ("mid", mid, 7_100u64)] {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            ops.swap_full = info.swap_at_floor;
            ops.room = info.room_bytes;
            g.add_job(J1, None, JobKind::Ordinary, &mut ops);
            assert_eq!(
                tick_low(&mut g, 1_000, high, &mut ops),
                vec![GuardAction::Pause(J1)],
                "{band}"
            );
            assert_eq!(
                run_ticks(&mut g, &mut ops, 1_100, 15_000, reading),
                vec![(resume_ms, GuardAction::Resume(J1))],
                "{band}"
            );
            assert!(ops.kill_calls.is_empty(), "{band}");
        }
    }

    #[test]
    fn lone_stranded_job_resumes_after_turn_ms_with_unchanged_readings() {
        let (high, calm, mid) = (
            StallReading::steady(25),
            StallReading::steady(0),
            StallReading::steady(10),
        );
        // One paused build with 200 MiB swapped, 100 MiB room, low RAM, and swap above
        // the parking floor: waits while readings stay unchanged, then gets its turn at
        // TURN_MS (2 minutes) under both calm and middle pressure.
        for (band, reading) in [("calm", calm), ("mid", mid)] {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            ops.swap_full = false;
            ops.room = 100 << 20;
            ops.swapped.insert(J1, 200 << 20);
            g.add_job(J1, None, JobKind::Ordinary, &mut ops);
            assert_eq!(
                tick_low(&mut g, 1_000, high, &mut ops),
                vec![GuardAction::Pause(J1)],
                "{band}"
            );
            // Immediate fit check holds before TURN_MS.
            assert_eq!(
                run_ticks(&mut g, &mut ops, 1_100, 1_000 + TURN_MS - 100, reading),
                vec![],
                "{band}"
            );
            assert!(g.any_paused(), "{band}");
            // At TURN_MS, the stranded job resumes even with unchanged readings.
            assert_eq!(
                tick_low(&mut g, 1_000 + TURN_MS, reading, &mut ops),
                vec![GuardAction::Resume(J1)],
                "{band}"
            );
            assert!(!g.any_paused(), "{band}");
            assert!(ops.kill_calls.is_empty(), "{band}");
        }
    }

    #[test]
    fn full_swap_without_paused_jobs_does_not_stop_quiet_work() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        ops.swap_full = true;
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_000, 20_000, StallReading::steady(0)),
            vec![]
        );
        assert!(!g.any_paused());
    }

    #[test]
    fn a_job_resumes_when_its_memory_in_swap_fits_or_nothing_else_runs() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        for id in [J1, J2, J3] {
            g.add_job(id, None, JobKind::Ordinary, &mut ops);
        }
        let paused = run_ticks(&mut g, &mut ops, 1_000, 2_000, StallReading::steady(25));
        assert_eq!(paused.len(), 2);
        // J1 still has 30 bytes to get back, so there is room for 70 and not for 71.
        ops.room = 100;
        ops.swapped.extend([(J1, 30), (J2, 71), (J3, 70)]);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 2_100, 60_000, StallReading::steady(0)),
            vec![(5_100, GuardAction::Resume(J3))]
        );
        assert!(!g.remove_job(J1, 60_000));
        assert_eq!(
            run_ticks(&mut g, &mut ops, 60_100, 70_000, StallReading::steady(0)),
            vec![]
        );
        assert!(!g.remove_job(J3, 70_000));
        assert_eq!(
            tick_low(&mut g, 70_100, StallReading::steady(0), &mut ops),
            vec![GuardAction::Resume(J2)]
        );
    }

    #[test]
    fn an_idle_job_does_not_keep_the_next_one_waiting() {
        let (high, calm) = (StallReading::steady(25), StallReading::steady(0));
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        ops.room = 1;
        for id in [J1, J2, J3] {
            g.add_job(id, None, JobKind::Ordinary, &mut ops);
            ops.swapped.insert(id, 1);
        }
        let paused = run_ticks(&mut g, &mut ops, 1_000, 2_000, high);
        assert_eq!(paused.len(), 2);
        // There is no room for J2 until J1 has nothing to do for 5 s.
        assert_eq!(run_ticks(&mut g, &mut ops, 2_100, 17_100, calm), vec![]);
        ops.idle.insert(J1);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 17_200, 26_000, calm),
            vec![(22_100, GuardAction::Resume(J2))]
        );
        // J2 is the last one that works, so it goes on for 5 s. J1 does not need to pause first.
        assert_eq!(run_ticks(&mut g, &mut ops, 26_100, 26_100, calm), vec![]);
        let both = [J1, J2].map(|id| (27_100, GuardAction::Pause(id)));
        assert_eq!(run_ticks(&mut g, &mut ops, 26_200, 27_100, high), both);
        // They resume in line, and J2 does not wait to see again that J1 is idle.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 27_200, 40_000, calm),
            vec![
                (33_200, GuardAction::Resume(J1)),
                (35_200, GuardAction::Resume(J2))
            ]
        );
        // Once J1 works again, J3 has to wait for both. A stall pauses J2 first.
        ops.idle.clear();
        assert_eq!(run_ticks(&mut g, &mut ops, 40_100, 50_000, calm), vec![]);
        assert_eq!(
            tick_low(&mut g, 50_100, high, &mut ops),
            vec![GuardAction::Pause(J2)]
        );
    }

    #[test]
    fn a_job_that_was_idle_counts_again_as_soon_as_it_works() {
        let (high, calm) = (StallReading::steady(25), StallReading::steady(0));
        let start = |idle| {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            ops.room = 1;
            for id in [J1, J2] {
                g.add_job(id, None, JobKind::Ordinary, &mut ops);
                ops.swapped.insert(id, 1);
            }
            ops.idle.insert(idle);
            assert_eq!(run_ticks(&mut g, &mut ops, 1_000, 6_000, calm), vec![]);
            (g, ops)
        };
        // J2 starts to work and the PC stalls. It is the last in line, so it pauses first.
        let (mut g, mut ops) = start(J2);
        ops.idle.clear();
        let short = StallReading::Pct {
            short: 25,
            long: 10,
        };
        assert_eq!(
            run_ticks(&mut g, &mut ops, 6_100, 10_000, short),
            vec![(6_100, GuardAction::Pause(J2))]
        );
        // J1 starts to work after a pause. There is no room for J2 beside it.
        let (mut g, mut ops) = start(J1);
        assert_eq!(tick_low(&mut g, 6_100, high, &mut ops).len(), 2);
        ops.idle.clear();
        assert_eq!(
            run_ticks(&mut g, &mut ops, 6_200, 60_000, calm),
            vec![(9_200, GuardAction::Resume(J1))]
        );
    }

    #[test]
    fn a_job_that_has_just_ended_leaves_its_turn_to_the_one_before_it() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::default());
        for id in [J1, J2, J3] {
            g.add_job(id, None, JobKind::Ordinary, &mut ops);
        }
        // J3 is gone, but the guard has not heard of it yet.
        ops.mem.extend([(J1, 100), (J2, 150)]);
        ops.fail_freeze.insert(J3);
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J2)]
        );
    }

    #[test]
    fn a_job_paused_for_two_minutes_gets_its_turn_at_the_front() {
        let (high, calm) = (StallReading::steady(25), StallReading::steady(0));
        // J1 never ends, and there is never room for a second job.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        for id in [J1, J2, J3] {
            g.add_job(id, None, JobKind::Ordinary, &mut ops);
            ops.swapped.insert(id, 1);
        }
        let paused = run_ticks(&mut g, &mut ops, 1_000, 2_000, high);
        assert_eq!(paused.len(), 2);
        // The one that has waited longest is next, and each has the front for two minutes.
        for (from, turn, next, before) in [
            (2_100, 121_000, J3, J1),
            (121_200, 241_000, J2, J3),
            (241_200, 361_000, J1, J2),
        ] {
            assert_eq!(
                run_ticks(&mut g, &mut ops, from, turn, calm),
                vec![(turn, GuardAction::Resume(next))]
            );
            assert_eq!(
                tick_low(&mut g, turn + 100, high, &mut ops),
                vec![GuardAction::Pause(before)]
            );
        }

        // J3 runs inside J2, so J2 moves to the front with it and is not paused either.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);
        g.add_job(J3, Some(J2), JobKind::Ordinary, &mut ops);
        ops.swapped.insert(J3, 1);
        let paused = run_ticks(&mut g, &mut ops, 1_000, 2_000, high);
        assert_eq!(paused.len(), 2);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 2_100, 121_000, calm),
            vec![
                (5_100, GuardAction::Resume(J2)),
                (121_000, GuardAction::Resume(J3)),
            ]
        );
        assert_eq!(
            tick_low(&mut g, 121_100, high, &mut ops),
            vec![GuardAction::Pause(J1)]
        );
    }

    #[test]
    fn resume_calm_middle_and_restart_limiter_rules() {
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        let j4 = JobId(4);
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::Filling, &mut ops),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 1_100, StallReading::steady(20), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        for id in [J2, J3, j4] {
            let paused = g.add_job(id, None, JobKind::Ordinary, &mut ops);
            assert_eq!(paused, Some(GuardAction::Pause(id)));
        }
        // 3 s of calm thaws 1 job (J1), +2 s of calm thaws 2 jobs (J2, J3).
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_200, 4_100, StallReading::steady(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 4_200, StallReading::steady(4), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 4_300, 6_100, StallReading::steady(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 6_200, StallReading::steady(4), &mut ops),
            vec![GuardAction::Resume(J2), GuardAction::Resume(J3)]
        );
        // A middle-band tick resets the calm timer and batch size back to 1.
        assert_eq!(
            tick_low(&mut g, 6_300, StallReading::steady(5), &mut ops),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 6_400, 9_300, StallReading::steady(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 9_400, StallReading::steady(4), &mut ops),
            vec![GuardAction::Resume(j4)]
        );

        // Middle band (5..20%): 5.9 s waits, 6.0 s thaws oldest anyway.
        let (mut gm, _) = two_paused(1_000);
        assert_eq!(
            run_ticks(&mut gm, &mut ops, 1_100, 7_000, StallReading::steady(10)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gm, 7_100, StallReading::steady(5), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut gm, &mut ops, 7_200, 13_000, StallReading::steady(19)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gm, 13_100, StallReading::steady(10), &mut ops),
            vec![GuardAction::Resume(J2)]
        );

        // Monotonicity: 5 s in middle band followed by calm thaws at 6 s total,
        // not 5 s + 3 s = 8 s.
        let mut gmono = GuardState::default();
        gmono.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut gmono, 1_000, StallReading::steady(25), &mut ops).len(),
            1
        );
        assert_eq!(
            run_ticks(&mut gmono, &mut ops, 1_100, 6_000, StallReading::steady(10)),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut gmono, &mut ops, 6_100, 7_000, StallReading::steady(4)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gmono, 7_100, StallReading::steady(4), &mut ops),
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
        let (mut g, mut ops) = two_paused(1_000);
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
            tick_low(&mut g, 3_800, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J2)]
        );

        // An adopted job may pause and resume, never stopped.
        let mut ga = GuardState::default();
        let mut ops = FakeOps::all_big();
        ga.add_job(J1, None, JobKind::Ordinary, &mut ops);
        ga.add_job(J2, None, JobKind::Adopted, &mut ops);
        assert_eq!(
            run_ticks(&mut ga, &mut ops, 1_000, 15_000, StallReading::steady(25)),
            vec![
                (1_000, GuardAction::Pause(J2)),
                (6_000, GuardAction::Pause(J1)),
                (9_000, GuardAction::Stop(J1)),
            ]
        );
        assert!(ga.any_paused());
    }

    #[test]
    fn failed_freeze_thaw_and_kill_rules() {
        // Failed freeze is not paused and never stopped.
        let mut gf = GuardState::default();
        let mut ops = FakeOps::all_big();
        ops.fail_freeze.insert(J2);
        gf.add_job(J1, None, JobKind::Ordinary, &mut ops);
        gf.add_job(J2, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut gf, 1_000, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        // J2 has its 5 s like any job that is the last to run. Then the 3 s begin.
        assert_eq!(
            run_ticks(&mut gf, &mut ops, 1_100, 20_000, StallReading::steady(25)),
            vec![(9_000, GuardAction::Stop(J1))]
        );

        // Failed thaw stays paused, retries each tick, and says resumed only on success.
        let (mut gt, mut ops) = two_paused(1_000);
        ops.thaw_calls.clear();
        ops.fail_thaw.insert(J1);
        assert_eq!(
            run_ticks(&mut gt, &mut ops, 1_100, 4_100, StallReading::steady(0)),
            vec![]
        );
        assert!(gt.any_paused() && ops.thaw_calls == vec![J1]);
        assert_eq!(
            tick_low(&mut gt, 4_200, StallReading::steady(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J1]);
        ops.fail_thaw.remove(&J1);
        assert_eq!(
            tick_low(&mut gt, 4_300, StallReading::steady(0), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
        assert_eq!(
            run_ticks(&mut gt, &mut ops, 4_400, 6_200, StallReading::steady(0)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut gt, 6_300, StallReading::steady(0), &mut ops),
            vec![GuardAction::Resume(J2)]
        );

        // Failed kill does not emit Stop or remove job.
        let mut gk = GuardState::default();
        let mut ops = FakeOps::all_big();
        ops.fail_kill.insert(J1);
        gk.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut gk, 1_000, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut gk, &mut ops, 1_100, 4_000, StallReading::steady(25)),
            vec![]
        );
        assert!(!ops.kill_calls.is_empty() && gk.any_paused());
        ops.fail_kill.remove(&J1);
        assert_eq!(
            tick_low(&mut gk, 4_100, StallReading::steady(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );
    }

    #[test]
    fn late_tick_pauses_stops_on_second_starts_calm_and_ignores_sleep() {
        // Gap > 1.5 s computes stall share over the whole gap since the previous sample.
        let mut w = PsiWindow::new();
        assert_eq!(w.push(0, 0), StallReading::Filling);
        assert_eq!(w.push(2_000, 600_000), StallReading::steady(30));
        // Over a 60 s sleep, stall share is close to zero on both windows.
        assert_eq!(w.push(62_000, 605_000), StallReading::steady(0));

        // High late reading pauses jobs; one late reading alone never stops;
        // a second high late reading in a row stops once 3 s have passed.
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut g, 0, StallReading::steady(0), &mut ops),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g, 2_000, StallReading::steady(30), &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
        assert_eq!(
            tick_low(&mut g, 5_000, StallReading::steady(30), &mut ops),
            vec![GuardAction::Stop(J2)]
        );

        // Already paused for 2.5 s, then one late high reading alone must NOT stop;
        // a second consecutive high late reading stops.
        let mut g2 = GuardState::default();
        let mut ops = FakeOps::all_big();
        g2.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut g2, 1_000, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut g2, &mut ops, 1_100, 3_500, StallReading::steady(25)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g2, 6_000, StallReading::steady(25), &mut ops),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g2, 8_000, StallReading::steady(25), &mut ops),
            vec![GuardAction::Stop(J1)]
        );

        // Calm late reading starts calm timer from now (does not thaw immediately).
        let mut g3 = GuardState::default();
        let mut ops = FakeOps::all_big();
        g3.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut g3, 1_000, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        assert_eq!(
            run_ticks(&mut g3, &mut ops, 1_100, 3_500, StallReading::steady(0)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g3, 5_500, StallReading::steady(0), &mut ops),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut g3, &mut ops, 5_600, 8_400, StallReading::steady(0)),
            vec![]
        );
        assert_eq!(
            tick_low(&mut g3, 8_500, StallReading::steady(0), &mut ops),
            vec![GuardAction::Resume(J1)]
        );
    }

    #[test]
    fn no_usable_pct_for_5s_thaws_all_paused_jobs() {
        // Intermittent Failed + Filling resets the 1 s failure streak but has no usable pct for 5 s.
        let (mut g, mut ops) = two_paused(1_000);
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
        assert_eq!(g.add_job(J1, None, JobKind::Ordinary, &mut ops), None);
        assert_eq!(ops.thaw_calls, vec![J1]);

        ops.fail_thaw.insert(J2);
        assert_eq!(g.add_job(J2, None, JobKind::Ordinary, &mut ops), None);
        assert_eq!(ops.thaw_calls, vec![J1, J2]);
        assert!(!g.any_paused());

        // Retries failed initial thaw each tick without emitting Resume.
        assert_eq!(
            tick_low(&mut g, 1_000, StallReading::steady(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2]);
        ops.fail_thaw.remove(&J2);
        assert_eq!(
            tick_low(&mut g, 1_100, StallReading::steady(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2, J2]);
        assert_eq!(
            tick_low(&mut g, 1_200, StallReading::steady(0), &mut ops),
            vec![]
        );
        assert_eq!(ops.thaw_calls, vec![J1, J2, J2, J2]);

        // High stall while initial thaw is still pending freezes the job rather than skipping it.
        let mut g2 = GuardState::default();
        let mut ops2 = FakeOps::all_big();
        ops2.fail_thaw.insert(J1);
        assert_eq!(g2.add_job(J1, None, JobKind::Ordinary, &mut ops2), None);
        assert_eq!(
            tick_low(&mut g2, 1_000, StallReading::steady(25), &mut ops2),
            vec![GuardAction::Pause(J1)]
        );
    }

    #[test]
    fn relapse_backs_off_calm_and_middle_without_stopping_and_resets_after_60s() {
        let mut t = 1_000u64;
        let (mut g, mut ops) = two_paused(t);
        let wait_and_resume = |g: &mut GuardState,
                               ops: &mut FakeOps,
                               t: &mut u64,
                               wait_ms: u64,
                               pct: u8,
                               want: JobId| {
            *t += TICK_MS;
            assert_eq!(
                run_ticks(
                    g,
                    ops,
                    *t,
                    *t + wait_ms - TICK_MS,
                    StallReading::steady(pct)
                ),
                vec![]
            );
            *t += wait_ms;
            assert_eq!(
                tick_low(g, *t, StallReading::steady(pct), ops),
                vec![GuardAction::Resume(want)]
            );
        };
        wait_and_resume(&mut g, &mut ops, &mut t, 3_000, 0, J1);

        // The oldest job is paused again after 5 s at the earliest.
        for expected_calm_ms in [6_000u64, 12_000, 12_000] {
            t += LONG_WINDOW_MS;
            let _ = run_ticks(
                &mut g,
                &mut ops,
                t - 4_900,
                t - TICK_MS,
                StallReading::steady(10),
            );
            assert_eq!(
                tick_low(&mut g, t, StallReading::steady(25), &mut ops),
                vec![GuardAction::Pause(J1)],
                "relapse must not stop a job (expected_calm_ms={expected_calm_ms})"
            );
            wait_and_resume(&mut g, &mut ops, &mut t, expected_calm_ms, 0, J1);
        }

        // At 12 s backoff, middle band (5..20%) must wait 12 s instead of 6 s.
        t += LONG_WINDOW_MS;
        let _ = run_ticks(
            &mut g,
            &mut ops,
            t - 4_900,
            t - TICK_MS,
            StallReading::steady(10),
        );
        assert_eq!(
            tick_low(&mut g, t, StallReading::steady(25), &mut ops),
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
                StallReading::steady(0),
            ),
            vec![]
        );
        t += 12_000;
        assert_eq!(
            tick_low(&mut g, t, StallReading::steady(0), &mut ops),
            vec![GuardAction::Resume(J2)]
        );
        assert!(!g.any_paused());
        t += TICK_MS;
        assert_eq!(
            run_ticks(&mut g, &mut ops, t, t + 59_900, StallReading::steady(0)),
            vec![]
        );
        t += 60_000;
        assert_eq!(
            tick_low(&mut g, t, StallReading::steady(25), &mut ops),
            vec![GuardAction::Pause(J2)]
        );
        wait_and_resume(&mut g, &mut ops, &mut t, 3_000, 0, J2);
    }

    fn pick_job(mem: &BTreeMap<JobId, u64>, roll: u64) -> JobId {
        *mem.keys()
            .nth(usize::try_from(roll % (mem.len() as u64)).unwrap())
            .unwrap()
    }

    #[derive(Default)]
    struct RandomModel {
        paused: BTreeSet<JobId>,
        meta: BTreeMap<JobId, (Option<JobId>, JobKind)>,
        high_since: Option<u64>,
        calm_since: Option<u64>,
        calm_last_thaw: Option<u64>,
        below_since: Option<u64>,
        vm_stall_since: Option<u64>,
        last_step: Option<u64>,
        last_resume: Option<u64>,
        line: Vec<JobId>,
        /// Jobs that were idle for 5 s without a stall, and since when each one runs like that.
        idle: BTreeSet<JobId>,
        calm_from: BTreeMap<JobId, u64>,
        /// Since when each paused job waits, and when one last had its turn at the front.
        waits_from: BTreeMap<JobId, u64>,
        last_turn: u64,
        turns: usize,
        /// Time and level of each memory reading.
        memory: Vec<(u64, MemoryLevel)>,
        /// The PC itself is short of memory.
        short_of_memory: bool,
        jobs_so_far: u128,
    }

    impl RandomModel {
        /// Sometimes a job starts or leaves.
        fn change_jobs(
            &mut self,
            now_ms: u64,
            g: &mut GuardState,
            ops: &mut FakeOps,
            churn: u64,
            next: &mut impl FnMut() -> u64,
        ) {
            let op = next() % churn;
            if op < 8 && ops.mem.len() < 8 {
                self.jobs_so_far += 1;
                let id = JobId(self.jobs_so_far);
                let parent = (!ops.mem.is_empty() && next().is_multiple_of(3))
                    .then(|| pick_job(&ops.mem, next()));
                let kind = match next() % 5 {
                    0 => JobKind::Adopted,
                    1 => JobKind::Vm,
                    _ => JobKind::Ordinary,
                };
                let sizes = [SMALL, SMALL, BIG, 20 * BIG];
                ops.mem.insert(id, sizes[(next() % 4) as usize]);
                ops.swapped.insert(id, (next() % 100) << 20);
                let same =
                    |j: &JobId| parent.is_some() && [Some(*j), self.meta[j].0].contains(&parent);
                let place = self.line.iter().rposition(same);
                self.line
                    .insert(place.map_or(self.line.len(), |pos| pos + 1), id);
                self.meta.insert(id, (parent, kind));
                if let Some(GuardAction::Pause(p)) = g.add_job(id, parent, kind, ops) {
                    self.paused.insert(p);
                    self.waits_from.insert(p, now_ms - TICK_MS);
                    self.high_since = None;
                    if kind != JobKind::Vm {
                        self.last_step = Some(now_ms - TICK_MS);
                    }
                }
            } else if op < 12 && !ops.mem.is_empty() {
                let id = pick_job(&ops.mem, next());
                if g.remove_job(id, now_ms) {
                    self.last_step = Some(now_ms);
                }
                self.paused.remove(&id);
                ops.mem.remove(&id);
                self.meta.remove(&id);
                self.line.retain(|other| *other != id);
                if self.paused.is_empty() {
                    self.clear_timers();
                }
            } else if op < 15 && !ops.mem.is_empty() {
                let id = pick_job(&ops.mem, next());
                if !ops.idle.remove(&id) {
                    ops.idle.insert(id);
                }
            } else if op < 17 {
                ops.room = (next() % 150) << 20;
            } else if op < 19 {
                ops.swap_full = next().is_multiple_of(4);
            }
        }

        fn clear_timers(&mut self) {
            (
                self.high_since,
                self.calm_since,
                self.calm_last_thaw,
                self.below_since,
            ) = (None, None, None, None);
        }

        fn is_vm(&self, id: JobId) -> bool {
            self.meta[&id].1 == JobKind::Vm
        }

        fn can_stop(&self, id: JobId, ops: &FakeOps) -> bool {
            self.paused.contains(&id)
                && self.meta[&id].1 == JobKind::Ordinary
                && ops.mem[&id] >= MIN_STOP_BYTES
                && !self.meta.values().any(|&(p, _)| p == Some(id))
        }

        /// The jobs that pause now are the last ones in line that work. They hold up to half of
        /// the memory or are only one. The first one pauses after it ran on for longer, and the
        /// idle ones together with it.
        fn check_pauses(&self, actions: &[GuardAction], now_ms: u64, ops: &FakeOps) {
            let runs = |id: &JobId| !self.is_vm(*id) && !self.paused.contains(id);
            let running: Vec<JobId> = self.line.iter().copied().filter(runs).collect();
            let works = |id: &JobId| !self.idle.contains(id);
            let working: Vec<JobId> = running.iter().copied().filter(works).collect();
            let pauses = actions.iter().filter_map(|action| match action {
                GuardAction::Pause(id) if !self.is_vm(*id) => Some(*id),
                _ => None,
            });
            let pauses: Vec<JobId> = pauses.collect();
            let since = |step: Option<u64>| step.map_or(u64::MAX, |t| now_ms - t);
            let bytes = |id: &JobId| ops.mem[id] + ops.swapped[id];
            let held = |ids: &[JobId]| ids.iter().map(bytes).sum::<u64>();
            if pauses.is_empty() {
            } else if pauses.len() < running.len() {
                assert!(working[1..].ends_with(&pauses), "{pauses:?} of {working:?}");
                assert!(pauses.len() == 1 || held(&pauses) <= held(&working) / 2);
                let window = [LONG_WINDOW_MS, WINDOW_MS][usize::from(self.short_of_memory)];
                assert!(since(self.last_step) >= window);
            } else {
                assert_eq!(pauses, running);
                let ran_on = since(self.last_step).min(since(self.last_resume));
                assert!(working.is_empty() || ran_on >= LONG_WINDOW_MS && working.len() == 1);
            }
        }

        /// The first paused job that fits resumes. When another job works, the one that has
        /// waited longest has a turn every 2 minutes and moves to the front, behind the jobs
        /// that it runs in. When no job works and memory is above reserve, the first paused
        /// job may resume even if it exceeds room.
        fn check_resume(&mut self, id: JobId, now_ms: u64, ops: &FakeOps) {
            let (waiting, running): (Vec<JobId>, Vec<JobId>) = (self.line.iter())
                .filter(|&&id| !self.is_vm(id))
                .partition(|&id| self.paused.contains(id));
            let working = running.iter().filter(|&id| !self.idle.contains(id));
            let working: Vec<u64> = working.map(|id| ops.swapped[id]).collect();
            let longest = *waiting
                .iter()
                .min_by_key(|&id| self.waits_from[id])
                .unwrap();
            if working.is_empty() {
                let fits = |id: &&JobId| ops.swapped[id] <= ops.room;
                if let Some(first_fit) = waiting.iter().find(fits) {
                    assert_eq!(&id, first_fit);
                } else if !self.short_of_memory {
                    assert_eq!(id, waiting[0]);
                } else {
                    assert!(now_ms - self.last_turn.max(self.waits_from[&longest]) >= TURN_MS);
                    assert_eq!(id, longest);
                    self.last_turn = now_ms;
                    self.turns += 1;
                    let mut front = vec![id];
                    while let Some(outer) = self.meta[&front[0]].0.filter(|p| self.line.contains(p))
                    {
                        front.insert(0, outer);
                    }
                    self.line.retain(|id| !front.contains(id));
                    self.line.splice(..0, front);
                }
            } else if now_ms - self.last_turn.max(self.waits_from[&longest]) >= TURN_MS {
                assert_eq!(id, longest);
                self.last_turn = now_ms;
                self.turns += 1;
                let mut front = vec![id];
                while let Some(outer) = self.meta[&front[0]].0.filter(|p| self.line.contains(p)) {
                    front.insert(0, outer);
                }
                self.line.retain(|id| !front.contains(id));
                self.line.splice(..0, front);
            } else {
                let needed: u64 = working.iter().sum();
                let fits = |id: &&JobId| needed + ops.swapped[id] <= ops.room;
                assert_eq!(Some(&id), waiting.iter().find(fits));
            }
        }

        /// Every job except the virtual machines is paused.
        fn others_paused(&self) -> bool {
            let mut others = self.meta.keys().filter(|&&id| !self.is_vm(id));
            others.all(|id| self.paused.contains(id))
        }

        fn step_input(&mut self, now_ms: u64, short: u8, pause_pct: u8, ops: &FakeOps) {
            let calm = short.max(pause_pct) < RESUME_BELOW_PCT;
            for id in self.line.iter().filter(|id| !self.paused.contains(id)) {
                let (was_idle, idle) = (self.idle.contains(id), ops.idle.contains(id));
                if !calm && !was_idle {
                    self.calm_from.remove(id);
                    continue;
                }
                let from = *self.calm_from.entry(*id).or_insert(now_ms);
                if now_ms - from >= LONG_WINDOW_MS || was_idle && !idle && now_ms > from {
                    self.calm_from.insert(*id, now_ms);
                    self.idle.remove(id);
                    self.idle.extend(idle.then_some(*id));
                }
            }
            let pause_high = pause_pct >= PAUSE_PCT;
            let stop_high = short >= PAUSE_PCT && self.short_of_memory;
            let full_swap_stop = self.short_of_memory
                && ops.swap_full
                && self.others_paused()
                && !self.paused.is_empty()
                && self.meta.keys().any(|&id| self.can_stop(id, ops));
            if !pause_high {
                self.vm_stall_since = None;
            } else if (self.meta.keys()).any(|&id| self.is_vm(id) && !self.paused.contains(&id)) {
                self.vm_stall_since.get_or_insert(now_ms);
            }
            if pause_high {
                (self.calm_since, self.calm_last_thaw, self.below_since) = (None, None, None);
                if stop_high && !self.paused.is_empty() {
                    self.high_since.get_or_insert(now_ms);
                } else {
                    self.high_since = None;
                }
            } else if full_swap_stop {
                (self.calm_since, self.calm_last_thaw, self.below_since) = (None, None, None);
                self.high_since.get_or_insert(now_ms);
            } else if short >= PAUSE_PCT || self.paused.is_empty() {
                self.clear_timers();
            } else {
                self.high_since = None;
                self.below_since.get_or_insert(now_ms);
                if short.max(pause_pct) < RESUME_BELOW_PCT {
                    self.calm_since.get_or_insert(now_ms);
                } else {
                    self.calm_since = None;
                    self.calm_last_thaw = None;
                }
            }
        }

        fn check_action(
            &mut self,
            action: GuardAction,
            now_ms: u64,
            short: u8,
            pause_pct: u8,
            ops: &mut FakeOps,
        ) {
            let pause_high = pause_pct >= PAUSE_PCT;
            let stop_high = short >= PAUSE_PCT && self.short_of_memory;
            let full_swap_stop = self.short_of_memory
                && ops.swap_full
                && self.others_paused()
                && !self.paused.is_empty()
                && self.meta.keys().any(|&id| self.can_stop(id, ops));
            match action {
                GuardAction::Pause(id) => {
                    assert!(pause_high, "pause_pct={pause_pct} short={short}");
                    if self.is_vm(id) {
                        assert!(self.others_paused());
                        let since_step = self.last_step.map_or(u64::MAX, |t| now_ms - t);
                        if self.meta.keys().all(|&other| self.is_vm(other)) {
                            assert!(since_step >= STOP_DELAY_MS);
                        } else {
                            let waited = since_step.min(now_ms - self.vm_stall_since.unwrap());
                            assert!(waited >= STOP_DELAY_MS, "waited {waited}");
                            let victim = self.meta.keys().any(|&other| self.can_stop(other, ops));
                            assert!(!stop_high || !victim);
                        }
                    } else {
                        self.last_step = Some(now_ms);
                    }
                    assert!(self.paused.insert(id));
                    self.waits_from.insert(id, now_ms);
                    self.calm_from.remove(&id);
                    self.high_since = stop_high.then_some(now_ms);
                    self.calm_last_thaw = None;
                }
                GuardAction::Stop(id) => {
                    assert!(
                        stop_high || full_swap_stop,
                        "short={short} pause_pct={pause_pct} full_swap_stop={full_swap_stop}"
                    );
                    assert!(self.others_paused());
                    assert!(now_ms - self.high_since.unwrap() >= STOP_DELAY_MS);
                    // The newest one that frees a tenth goes first. A newer job has a higher number.
                    let all = self.meta.keys().filter(|&&id| self.can_stop(id, ops));
                    let bytes = all.clone().map(|id| ops.mem[id]).sum::<u64>();
                    let first = all.max_by_key(|&id| (ops.mem[id] >= bytes / 10, id));
                    assert_eq!(first, Some(&id));
                    self.paused.remove(&id);
                    ops.mem.remove(&id);
                    self.meta.remove(&id);
                    self.line.retain(|other| *other != id);
                    self.high_since = (!self.paused.is_empty()).then_some(now_ms);
                    self.last_step = Some(now_ms);
                }
                GuardAction::Resume(id) => {
                    assert!(!pause_high && short < PAUSE_PCT && !full_swap_stop);
                    if !self.is_vm(id) {
                        assert!(!self.paused.iter().any(|&p| self.is_vm(p)));
                        self.check_resume(id, now_ms, ops);
                    }
                    assert!(self.paused.remove(&id));
                    self.last_resume = Some(now_ms);
                    let resume_pct = short.max(pause_pct);
                    let ok = if resume_pct < RESUME_BELOW_PCT {
                        self.calm_last_thaw.is_some_and(|last| {
                            last == now_ms || now_ms.saturating_sub(last) >= RESUME_STEP_MS
                        }) || now_ms - self.calm_since.unwrap() >= RESUME_CALM_MS
                            || now_ms - self.below_since.unwrap() >= MIDDLE_THAW_MS
                    } else {
                        resume_pct < PAUSE_PCT
                            && now_ms - self.below_since.unwrap() >= MIDDLE_THAW_MS
                    };
                    assert!(
                        ok,
                        "short={short} pause_pct={pause_pct} resume_pct={resume_pct} now={now_ms}"
                    );
                    if resume_pct < RESUME_BELOW_PCT && !self.paused.is_empty() {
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

    /// Returns how many jobs had a turn at the front.
    fn run_random_trial(seed: &mut u64, ticks: u32, churn: u64) -> usize {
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
        let (mut now_ms, mut regime, mut streak) = (0, 0, 0);
        let (mut memory, mut jobs_like_pc) = (MemoryLevel::Low, true);

        for _ in 0..ticks {
            now_ms += TICK_MS;
            m.change_jobs(now_ms, &mut g, &mut ops, churn, &mut next);
            if streak == 0 {
                (regime, streak) = (next() % 5, 1 + next() % (churn / 2));
                jobs_like_pc = next().is_multiple_of(2);
                memory = if next().is_multiple_of(2) {
                    MemoryLevel::Low
                } else {
                    MemoryLevel::AboveReserve
                };
            }
            streak -= 1;
            let high = u64::from(PAUSE_PCT);
            let (short_range, long_range) = match regime {
                0 => ((high, 30), (high, 30)),
                1 => ((5, 15), (5, 15)),
                2 => ((0, 5), (0, 5)),
                3 => ((high, 30), (0, high)),
                _ => ((0, high), (high, 30)),
            };
            let mut pct = |(low, width): (u64, u64)| u8::try_from(low + next() % width).unwrap();
            let (short, long) = (pct(short_range), pct(long_range));
            let (jobs_short, jobs_long) = if jobs_like_pc {
                (short, long)
            } else {
                (pct((0, 50)), pct((0, 50)))
            };
            // Some readings are on the other side of the reserve.
            let memory = match (memory, next().is_multiple_of(10)) {
                (MemoryLevel::Low, false) | (MemoryLevel::AboveReserve, true) => MemoryLevel::Low,
                _ => MemoryLevel::AboveReserve,
            };
            m.memory.push((now_ms, memory));
            let low = m.memory.iter().rposition(|r| r.1 == MemoryLevel::Low);
            let above_since = low.map(|i| m.memory.get(i + 1).map_or(now_ms, |r| r.0));
            m.short_of_memory = above_since.is_some_and(|t| now_ms - t < LOW_MEMORY_HOLD_MS);
            let pc = StallReading::Pct { short, long };
            let jobs = StallReading::Pct {
                short: jobs_short,
                long: jobs_long,
            };
            // With memory to spare, a stall counts only as far as the jobs feel it too.
            let (short, pause_pct) = if m.short_of_memory {
                (short, short)
            } else {
                (short.min(jobs_short), long.min(jobs_long))
            };
            m.step_input(now_ms, short, pause_pct, &ops);
            let mut actions = Vec::new();
            g.tick_into(now_ms, pc, jobs, memory, &mut ops, &mut actions);
            m.check_pauses(&actions, now_ms, &ops);
            for action in actions {
                m.check_action(action, now_ms, short, pause_pct, &mut ops);
            }
        }
        // Up to 8 paused jobs that fit must all resume within 18 s under calm (< 5%),
        // even at maximum relapse backoff (12 s + 2 s + 2 s + 2 s = 18 s).
        ops.room = u64::MAX;
        ops.swap_full = false;
        let calm_mem = if next().is_multiple_of(2) {
            MemoryLevel::Low
        } else {
            MemoryLevel::AboveReserve
        };
        let max_ticks = (18_000 / TICK_MS) + 2;
        for _ in 0..max_ticks {
            now_ms += TICK_MS;
            for action in g.tick(now_ms, StallReading::steady(0), calm_mem, &mut ops) {
                if let GuardAction::Resume(id) = action {
                    m.paused.remove(&id);
                }
            }
        }
        assert!(m.paused.is_empty() && !g.any_paused());
        m.turns
    }

    #[test]
    fn vm_is_paused_after_the_last_job_is_stopped_and_never_stopped() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Vm, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);
        let high = StallReading::steady(25);
        // The stall goes on for a minute. Each step gets 3 s to help before the next.
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_000, 60_000, high),
            vec![
                (1_000, GuardAction::Pause(J2)),
                (4_000, GuardAction::Stop(J2)),
                (7_000, GuardAction::Pause(J1)),
            ]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 60_100, 70_000, StallReading::steady(0)),
            vec![(63_100, GuardAction::Resume(J1))]
        );
    }

    #[test]
    fn vm_is_paused_when_no_job_can_be_stopped_and_resumes_first() {
        // J2 is too small to stop. J3 started the virtual machine, so it stays too.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        ops.mem.insert(J2, SMALL);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);
        g.add_job(J3, None, JobKind::Ordinary, &mut ops);
        g.add_job(J1, Some(J3), JobKind::Vm, &mut ops);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_000, 60_000, StallReading::steady(25)),
            vec![
                (1_000, GuardAction::Pause(J3)),
                (6_000, GuardAction::Pause(J2)),
                (9_000, GuardAction::Pause(J1)),
            ]
        );
        let resumed: Vec<_> = run_ticks(&mut g, &mut ops, 60_100, 90_000, StallReading::steady(0))
            .into_iter()
            .map(|(_, action)| action)
            .collect();
        assert_eq!(
            resumed,
            [J1, J2, J3].map(GuardAction::Resume),
            "the virtual machine waits least"
        );
    }

    #[test]
    fn vm_waits_until_failed_writes_had_their_chance() {
        // A job that cannot be paused at first is tried again on the next reading.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        let high = StallReading::steady(25);
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        ops.fail_freeze.insert(J1);
        assert_eq!(run_ticks(&mut g, &mut ops, 1_000, 2_000, high), vec![]);
        ops.fail_freeze.remove(&J1);
        assert_eq!(
            tick_low(&mut g, 2_100, high, &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        // So is a stop. The virtual machine still gets 3 s after it.
        ops.fail_kill.insert(J1);
        assert_eq!(run_ticks(&mut g, &mut ops, 2_200, 5_500, high), vec![]);
        ops.fail_kill.remove(&J1);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 5_600, 9_000, high),
            vec![
                (5_600, GuardAction::Stop(J1)),
                (8_600, GuardAction::Pause(J2))
            ]
        );

        // If nothing can hold back the other job, pausing the virtual machine still helps.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        ops.fail_freeze.insert(J1);
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        assert_eq!(
            run_ticks(&mut g, &mut ops, 1_000, 9_000, high),
            vec![(4_000, GuardAction::Pause(J2))]
        );
    }

    #[test]
    fn failed_vm_pause_is_tried_again_on_the_next_reading() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        let high = StallReading::steady(25);
        g.add_job(J1, None, JobKind::Vm, &mut ops);
        ops.fail_freeze.insert(J1);
        assert_eq!(tick_low(&mut g, 1_000, high, &mut ops), vec![]);
        ops.fail_freeze.remove(&J1);
        assert_eq!(
            tick_low(&mut g, 1_100, high, &mut ops),
            vec![GuardAction::Pause(J1)]
        );
    }

    #[test]
    fn vm_gets_the_whole_wait_after_a_job_left_or_was_added_or_a_reading_failed() {
        let high = StallReading::steady(25);
        let above = MemoryLevel::AboveReserve;
        // A paused job left. The stall over 5 s falls and comes back within the wait.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        assert_eq!(tick_low(&mut g, 1_000, high, &mut ops).len(), 1);
        assert!(g.remove_job(J1, 4_100));
        let falling = StallReading::Pct {
            short: 50,
            long: 10,
        };
        assert_eq!(
            run_ticks_mem(&mut g, &mut ops, 5_100, 6_000, falling, above),
            vec![]
        );
        assert_eq!(
            run_ticks_mem(&mut g, &mut ops, 6_100, 9_000, high, above),
            vec![(7_100, GuardAction::Pause(J2))]
        );

        // A new job was paused while the others already were.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        ops.mem.insert(J3, SMALL);
        g.add_job(J1, None, JobKind::Adopted, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        assert_eq!(run_ticks(&mut g, &mut ops, 1_000, 3_900, high).len(), 1);
        assert_eq!(
            g.add_job(J3, None, JobKind::Ordinary, &mut ops),
            Some(GuardAction::Pause(J3))
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 4_000, 9_000, high),
            vec![(6_900, GuardAction::Pause(J2))]
        );

        // One reading failed, so the time before it does not count.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Adopted, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        assert_eq!(run_ticks(&mut g, &mut ops, 1_000, 2_900, high).len(), 1);
        assert_eq!(
            tick_low(&mut g, 3_000, StallReading::Failed, &mut ops),
            vec![]
        );
        assert_eq!(
            run_ticks(&mut g, &mut ops, 3_100, 9_000, high),
            vec![(6_100, GuardAction::Pause(J2))]
        );
    }

    #[test]
    fn vm_is_paused_even_if_the_guard_is_held_up_again_and_again() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Adopted, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        let (mut window, mut events) = (PsiWindow::new(), Vec::new());
        // A steady 30% stall. The guard runs for 2 s, then not at all for 2 s.
        for t in (0..=20_000).step_by(100).filter(|t| t % 4_000 <= 2_000) {
            for action in tick_low(&mut g, t, window.push(t, t * 300), &mut ops) {
                events.push((t, action));
            }
        }
        assert_eq!(
            events,
            vec![
                (4_000, GuardAction::Pause(J1)),
                (9_000, GuardAction::Pause(J2))
            ]
        );
    }

    #[test]
    fn free_memory_around_the_reserve_does_not_restart_the_stop_timer() {
        // One reading in ten is above the reserve, also the one when the stop is due.
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        let mut events = Vec::new();
        for t in (1_100..=4_100).step_by(100) {
            let memory = if t % 1_000 == 100 && t > 1_100 {
                MemoryLevel::AboveReserve
            } else {
                MemoryLevel::Low
            };
            for action in g.tick(t, StallReading::steady(30), memory, &mut ops) {
                events.push((t, action));
            }
        }
        assert_eq!(
            events,
            vec![
                (1_100, GuardAction::Pause(J1)),
                (4_100, GuardAction::Stop(J1))
            ]
        );
    }

    #[test]
    fn a_held_up_guard_still_stops_a_job_before_it_pauses_a_vm() {
        // When the stop is due, the first reading after a delay is above the reserve. In
        // the second case, memory is short only while the stall window fills up again.
        let (low, above) = (MemoryLevel::Low, MemoryLevel::AboveReserve);
        let stall = StallReading::steady(40);
        let every = |from_ms: u64, to_ms: u64, reading: StallReading, memory: MemoryLevel| {
            let times = (from_ms..=to_ms).step_by(100);
            times.map(move |t| (t, reading, memory))
        };
        let held_up_1_s: Vec<_> = every(1_000, 3_000, stall, low).collect();
        let window_starts_again = every(1_000, 1_400, stall, low)
            .chain(every(3_000, 3_000, stall, above))
            .chain(every(3_100, 3_900, StallReading::Filling, low))
            .collect();
        for readings in [held_up_1_s, window_starts_again] {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            g.add_job(J1, None, JobKind::Ordinary, &mut ops);
            g.add_job(J2, None, JobKind::Vm, &mut ops);
            let mut actions = Vec::new();
            for (t, reading, memory) in readings {
                actions.extend(g.tick(t, reading, memory, &mut ops));
            }
            actions.extend(g.tick(4_000, stall, above, &mut ops));
            assert_eq!(actions, vec![GuardAction::Pause(J1), GuardAction::Stop(J1)]);
        }
    }

    #[test]
    fn one_reading_below_the_reserve_does_not_stop_a_job() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        let mut events = Vec::new();
        for t in (1_000..=60_000).step_by(100) {
            let memory = if t % 10_000 == 0 {
                MemoryLevel::Low
            } else {
                MemoryLevel::AboveReserve
            };
            for action in g.tick(t, StallReading::steady(30), memory, &mut ops) {
                events.push((t, action));
            }
        }
        assert_eq!(events, vec![(1_000, GuardAction::Pause(J1))]);
    }

    #[test]
    fn vm_is_paused_after_3_s_when_the_pc_is_not_short_of_memory() {
        // No job is stopped then. The stall comes in bursts, but stays high over 5 s.
        for kind in [JobKind::Adopted, JobKind::Ordinary] {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            g.add_job(J1, None, kind, &mut ops);
            g.add_job(J2, None, JobKind::Vm, &mut ops);
            let mut events = Vec::new();
            for t in (1_000..=20_000).step_by(100) {
                let short = if t % 1_000 < 500 { 40 } else { 0 };
                let reading = StallReading::Pct { short, long: 22 };
                for action in g.tick(t, reading, MemoryLevel::AboveReserve, &mut ops) {
                    events.push((t, action));
                }
            }
            assert_eq!(
                events,
                vec![
                    (1_000, GuardAction::Pause(J1)),
                    (4_000, GuardAction::Pause(J2))
                ]
            );
        }
    }

    #[test]
    fn short_burst_does_not_pause_a_resumed_vm_again() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Vm, &mut ops);
        g.add_job(J2, None, JobKind::Vm, &mut ops);
        let above = MemoryLevel::AboveReserve;
        let (high, calm) = (StallReading::steady(25), StallReading::steady(0));
        assert_eq!(g.tick(1_000, high, above, &mut ops).len(), 2);
        assert_eq!(
            run_ticks_mem(&mut g, &mut ops, 1_100, 4_100, calm, above),
            vec![(4_100, GuardAction::Resume(J1))]
        );
        let burst = StallReading::Pct { short: 20, long: 4 };
        assert_eq!(
            run_ticks_mem(&mut g, &mut ops, 4_200, 4_400, burst, above),
            vec![]
        );
    }

    #[test]
    fn vms_alone_are_paused_at_once_and_new_jobs_join_their_own_kind() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        let high = StallReading::steady(25);
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            tick_low(&mut g, 1_000, high, &mut ops),
            vec![GuardAction::Pause(J1)]
        );
        // Only an ordinary job is paused, so a new virtual machine runs.
        assert_eq!(g.add_job(J2, None, JobKind::Vm, &mut ops), None);
        // The guard was held up, so the job left long after the last reading.
        assert!(g.remove_job(J1, 4_100));
        assert_eq!(
            run_ticks(&mut g, &mut ops, 4_100, 9_000, high),
            vec![(7_100, GuardAction::Pause(J2))]
        );
        assert_eq!(
            g.add_job(J3, None, JobKind::Vm, &mut ops),
            Some(GuardAction::Pause(J3))
        );
        assert_eq!(
            g.add_job(J1, None, JobKind::Ordinary, &mut ops),
            Some(GuardAction::Pause(J1))
        );

        let mut alone = GuardState::default();
        alone.add_job(J1, None, JobKind::Vm, &mut ops);
        alone.add_job(J2, None, JobKind::Vm, &mut ops);
        assert_eq!(
            tick_low(&mut alone, 1_000, high, &mut ops),
            vec![GuardAction::Pause(J1), GuardAction::Pause(J2)]
        );
    }

    #[test]
    fn stall_of_another_program_counts_only_when_memory_is_short() {
        // 31 December: a web service at its own limit of 128 MiB, with 17 GiB left.
        let pc = StallReading::steady(77);
        let first_step = |jobs, memory| {
            let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
            g.add_job(J1, None, JobKind::Ordinary, &mut ops);
            let events = run_ticks_jobs(&mut g, &mut ops, (1_000, 60_000), (pc, jobs), memory);
            events.first().copied()
        };
        let pause = Some((1_000, GuardAction::Pause(J1)));
        for quiet in [
            StallReading::steady(0),
            StallReading::steady(19),
            StallReading::Filling,
        ] {
            assert_eq!(first_step(quiet, MemoryLevel::AboveReserve), None);
            assert_eq!(first_step(quiet, MemoryLevel::Low), pause);
        }
        // The jobs stall as well, or nobody can tell.
        for jobs in [StallReading::steady(20), StallReading::Failed] {
            assert_eq!(first_step(jobs, MemoryLevel::AboveReserve), pause);
        }
    }

    #[test]
    fn unknown_stall_of_the_jobs_changes_nothing_unless_the_guard_was_held_up() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        let mut out = Vec::new();
        let (stall, none) = (StallReading::steady(95), StallReading::steady(0));
        let unknown = (stall, StallReading::Filling);
        let mut run = |g: &mut GuardState, time, readings| {
            run_ticks_jobs(g, &mut ops, time, readings, MemoryLevel::AboveReserve)
        };
        g.add_job(J1, None, JobKind::Ordinary, &mut FakeOps::all_big());
        assert_eq!(run(&mut g, (1_000, 2_000), unknown), vec![]);
        assert_eq!(run(&mut g, (2_100, 2_100), (stall, stall)).len(), 1);
        // 2.9 s of calm are not enough to resume, and nor is another second of not knowing.
        assert_eq!(run(&mut g, (2_200, 5_100), (stall, none)), vec![]);
        assert_eq!(run(&mut g, (5_200, 6_100), unknown), vec![]);
        assert_eq!(run(&mut g, (6_200, 6_200), (stall, none)).len(), 1);

        let level = MemoryLevel::AboveReserve;
        g.tick_into(
            8_800,
            stall,
            StallReading::Filling,
            level,
            &mut ops,
            &mut out,
        );
        assert_eq!(out, vec![GuardAction::Pause(J1)]);
    }

    #[test]
    fn paused_jobs_do_not_wait_for_another_program() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        let (stall, none) = (StallReading::steady(40), StallReading::steady(0));
        let mut run = |time, readings| {
            run_ticks_jobs(&mut g, &mut ops, time, readings, MemoryLevel::AboveReserve)
        };
        // The other program stalls all the time. A paused job cannot, so only another try
        // shows whether it still does. Each try comes later.
        let mut now = 1_000;
        for wait in [3_000, 6_000, 12_000, 12_000] {
            let paused = run((now, now), (stall, stall));
            assert_eq!(paused, vec![(now, GuardAction::Pause(J1))]);
            let resume = now + 100 + wait;
            let resumed = run((now + 100, resume), (stall, none));
            assert_eq!(resumed, vec![(resume, GuardAction::Resume(J1))]);
            now = resume + LONG_WINDOW_MS;
            assert_eq!(run((resume + 100, now - 100), (stall, stall)), vec![]);
        }
        assert_eq!(run((now, now + 60_000), (stall, none)), vec![]);
    }

    #[test]
    fn random_sequence_invariants() {
        let mut seed = 0x5EED_CAFE_BABE_1234;
        for _ in 0..40 {
            run_random_trial(&mut seed, 600, 100);
        }
        // Here jobs stay for minutes, so some wait long enough for a turn at the front.
        let turns: usize = (0..20)
            .map(|_| run_random_trial(&mut seed, 10_000, 1_000))
            .sum();
        assert!(turns > 20, "only {turns} turns");
    }

    #[test]
    fn replay_28dec_four_measured_pauses_do_not_pause_above_reserve() {
        // 28 Dec measured trace (520 s at 100 ms): four 1 s bursts reached 21..24%
        // host full stall while MemAvailable was 6.6..8.5 GiB of 31.2 GiB.
        let total_kib = 32_766_688u64;
        let bursts = [
            (60_000u64, 21u8, 6_920_601u64), // 6.6 GiB
            (190_000, 22, 7_444_889),        // 7.1 GiB
            (320_000, 23, 8_178_892),        // 7.8 GiB
            (450_000, 24, 8_912_896),        // 8.5 GiB
        ];
        let mut w = PsiWindow::new();
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);

        let mut total_us = 0u64;
        let mut t = 0u64;
        let mut pauses = 0usize;
        let mut seen_bursts = 0usize;
        for &(burst_start, pct, avail_kib) in &bursts {
            let meminfo =
                alloc::format!("MemTotal: {total_kib} kB\nMemAvailable: {avail_kib} kB\n");
            let level = parse_meminfo_level(&meminfo);
            assert_eq!(level, MemoryLevel::AboveReserve);
            // Calm ticks up to burst start.
            while t < burst_start {
                t += TICK_MS;
                let r = w.push(t, total_us);
                for action in g.tick(t, r, level, &mut ops) {
                    if matches!(action, GuardAction::Pause(_)) {
                        pauses += 1;
                    }
                }
            }
            // One-second burst at `pct`% (+pct * 1_000 us per 100 ms tick).
            let mut max_short = 0u8;
            for _ in 0..10 {
                t += TICK_MS;
                total_us += u64::from(pct) * 1_000;
                let r = w.push(t, total_us);
                if let StallReading::Pct { short, long } = r {
                    max_short = max_short.max(short);
                    assert!(long < PAUSE_PCT, "1 s burst {pct}% raised 5 s to {long}%");
                }
                for action in g.tick(t, r, level, &mut ops) {
                    if matches!(action, GuardAction::Pause(_)) {
                        pauses += 1;
                    }
                }
            }
            assert_eq!(max_short, pct);
            seen_bursts += 1;
        }
        assert_eq!(seen_bursts, 4);
        assert_eq!(
            pauses, 0,
            "four measured 1 s 21..24% refault bursts above reserve must not pause"
        );
        assert!(!g.any_paused());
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
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);
        assert_eq!(
            g.tick(
                900,
                StallReading::Pct { short: 22, long: 4 },
                pre_level,
                &mut ops
            ),
            vec![]
        );
        // As soon as MemAvailable falls to 2.9 GiB, 32% over 1 s pauses on the
        // very first tick without waiting for the 5 s window.
        assert_eq!(
            g.tick(
                1_000,
                StallReading::Pct { short: 32, long: 8 },
                freeze_level,
                &mut ops
            ),
            vec![GuardAction::Pause(J2)]
        );
        assert_eq!(
            run_ticks_mem(
                &mut g,
                &mut ops,
                1_100,
                9_000,
                StallReading::steady(32),
                freeze_level,
            ),
            vec![
                (6_000, GuardAction::Pause(J1)),
                (9_000, GuardAction::Stop(J2)),
            ]
        );
        // Once the stall eases to 10% (middle band), J1 resumes in 6 s, not 30 s.
        let mut resumed_at = None;
        for (t, action) in run_ticks_mem(
            &mut g,
            &mut ops,
            9_100,
            20_000,
            StallReading::steady(10),
            freeze_level,
        ) {
            if action == GuardAction::Resume(J1) {
                resumed_at = Some(t - 9_100);
                break;
            }
        }
        assert_eq!(resumed_at, Some(MIDDLE_THAW_MS));
    }

    #[test]
    fn replay_relapse_loop_with_10_jobs_resumes_within_20s() {
        let mut t = 1_000u64;
        let (mut g, mut ops) = two_paused(t);
        let jobs: Vec<JobId> = (1..=10).map(JobId).collect();
        for &id in &jobs[2..] {
            let paused = g.add_job(id, None, JobKind::Ordinary, &mut ops);
            assert_eq!(paused, Some(GuardAction::Pause(id)));
        }

        // Drive 6 relapses in a row and verify backoff protects against rapid oscillation
        // (3 s -> 6 s -> 12 s cap) while staying bounded.
        let mut relapse_waits = Vec::new();
        for _ in 0..6 {
            let start = t + TICK_MS;
            let mut resumed_at = None;
            for _ in 0..700 {
                t += TICK_MS;
                let acts = tick_low(&mut g, t, StallReading::steady(0), &mut ops);
                if acts.contains(&GuardAction::Resume(jobs[0])) {
                    resumed_at = Some(t - start);
                    break;
                }
            }
            relapse_waits.push(resumed_at.expect("J1 must resume during relapse loop"));
            t += LONG_WINDOW_MS;
            let _ = run_ticks(
                &mut g,
                &mut ops,
                t - 4_900,
                t - TICK_MS,
                StallReading::steady(10),
            );
            assert_eq!(
                tick_low(&mut g, t, StallReading::steady(25), &mut ops),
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
            for action in tick_low(&mut g, t, StallReading::steady(4), &mut ops) {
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

        // Middle band (5..20%) worst case for 10 jobs after relapses: the first runs on, and
        // then 1 job every 12 s = 108 s (and 1 job every 6 s = 54 s without relapses).
        let high = run_ticks(
            &mut g,
            &mut ops,
            t + 1_000,
            t + 4_000,
            StallReading::steady(25),
        );
        let paused_after = [0, 0, 0, 0, 0, 1_000, 1_000, 2_000, 3_000].map(|ms| t + 1_000 + ms);
        assert_eq!(
            high.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
            paused_after
        );
        t += 4_000;
        let mid_start = t + TICK_MS;
        let mut mid_resumed = 0usize;
        let mut mid_finish = None;
        for _ in 1..=2_000u64 {
            t += TICK_MS;
            for action in tick_low(&mut g, t, StallReading::steady(10), &mut ops) {
                if matches!(action, GuardAction::Resume(_)) {
                    mid_resumed += 1;
                }
            }
            if !g.any_paused() {
                mid_finish = Some(t - mid_start);
                break;
            }
        }
        assert_eq!(mid_resumed, 9);
        assert_eq!(mid_finish, Some(108_000));
    }

    #[test]
    fn replay_sustained_39pct_above_reserve_pauses_within_5s_and_stays_paused() {
        let total_kib = 32_766_688u64;
        let level = parse_meminfo_level(&alloc::format!(
            "MemTotal: {total_kib} kB\nMemAvailable: 7340032 kB\n"
        ));
        assert_eq!(level, MemoryLevel::AboveReserve);

        let mut w = PsiWindow::new();
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        // Both jobs are large enough to be stopped, but the PC is not short of memory.
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        g.add_job(J2, None, JobKind::Ordinary, &mut ops);

        // Warm 6 s of calm ticks.
        let mut total_us = 0u64;
        let mut t = 0u64;
        for _ in 0..60 {
            t += TICK_MS;
            let r = w.push(t, total_us);
            assert_eq!(g.tick(t, r, level, &mut ops), vec![]);
        }

        // Sustained 39% full memory stall every second for 60 s.
        let start = t;
        let mut paused_at = Vec::new();
        for _ in 0..600 {
            t += TICK_MS;
            total_us += 39_000;
            let r = w.push(t, total_us);
            for action in g.tick(t, r, level, &mut ops) {
                match action {
                    GuardAction::Pause(id) => paused_at.push((id, t - start)),
                    GuardAction::Stop(id) | GuardAction::Resume(id) => {
                        panic!("job {id:?} did not stay paused at t={t}: {action:?}");
                    }
                }
            }
        }
        let [(J2, others), (J1, front)] = paused_at[..] else {
            panic!("sustained 39% stall above reserve must pause both: {paused_at:?}");
        };
        assert!(others <= 5_000, "paused the first job at {others} ms");
        assert_eq!(front, others + LONG_WINDOW_MS);
        assert!(g.any_paused());
    }

    #[test]
    fn replay_total_100pct_stall_above_reserve_pauses_within_1_2s() {
        let total_kib = 32_766_688u64;
        let level = parse_meminfo_level(&alloc::format!(
            "MemTotal: {total_kib} kB\nMemAvailable: 7340032 kB\n"
        ));
        assert_eq!(level, MemoryLevel::AboveReserve);

        // Warm window: 6 s calm, then 100% stall pauses within 1.2 s and stops nothing.
        let mut w = PsiWindow::new();
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        let mut total_us = 0u64;
        let mut t = 0u64;
        for _ in 0..60 {
            t += TICK_MS;
            let r = w.push(t, total_us);
            assert_eq!(g.tick(t, r, level, &mut ops), vec![]);
        }
        let start = t;
        let mut paused_at = None;
        let mut stopped_at = None;
        for _ in 0..50 {
            t += TICK_MS;
            total_us += 100_000;
            let r = w.push(t, total_us);
            for action in g.tick(t, r, level, &mut ops) {
                match action {
                    GuardAction::Pause(J1) => paused_at = Some(t - start),
                    GuardAction::Stop(J1) => stopped_at = Some(t - start),
                    GuardAction::Resume(_) | GuardAction::Pause(_) | GuardAction::Stop(_) => {}
                }
            }
        }
        assert!(
            paused_at.is_some_and(|dt| dt <= 1_200),
            "warm 100% stall paused at {paused_at:?} ms"
        );
        assert_eq!(stopped_at, None);

        // Cold window (startup): 100% stall also pauses within 1.2 s.
        let mut wc = PsiWindow::new();
        let mut gc = GuardState::default();
        let mut opsc = FakeOps::all_big();
        gc.add_job(J1, None, JobKind::Ordinary, &mut opsc);
        assert_eq!(wc.push(0, 0), StallReading::Filling);
        let mut cold_paused_at = None;
        for step in 1..=15u64 {
            let now = step * TICK_MS;
            let r = wc.push(now, now * 1_000);
            if gc
                .tick(now, r, level, &mut opsc)
                .contains(&GuardAction::Pause(J1))
            {
                cold_paused_at = Some(now);
                break;
            }
        }
        assert!(
            cold_paused_at.is_some_and(|dt| dt <= 1_200),
            "cold 100% stall paused at {cold_paused_at:?} ms"
        );
    }

    #[test]
    fn replay_5s_bursty_stall_does_not_resume_early_on_1s_dips() {
        let total_kib = 32_766_688u64;
        let level = parse_meminfo_level(&alloc::format!(
            "MemTotal: {total_kib} kB\nMemAvailable: 7340032 kB\n"
        ));
        assert_eq!(level, MemoryLevel::AboveReserve);

        // Pattern 1: 100% for 1 s, then 0% for 4 s (repeats every 5 s -> 20% over 5 s,
        // with 3 full seconds of 1 s == 0% inside each gap). Must pause, must never
        // resume during the 0% 1 s dips, and must never stop without 3 s of 1 s >= 20%.
        let mut w = PsiWindow::new();
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        let mut total_us = 0u64;
        let mut t = 0u64;
        for _ in 0..60 {
            t += TICK_MS;
            let r = w.push(t, total_us);
            assert_eq!(g.tick(t, r, level, &mut ops), vec![]);
        }
        let mut paused = false;
        let mut zero_short_ticks_while_paused = 0usize;
        for step in 0..300u64 {
            t += TICK_MS;
            if step % 50 < 10 {
                total_us += 100_000;
            }
            let r = w.push(t, total_us);
            if paused && matches!(r, StallReading::Pct { short: 0, long } if long >= PAUSE_PCT) {
                zero_short_ticks_while_paused += 1;
            }
            for action in g.tick(t, r, level, &mut ops) {
                match action {
                    GuardAction::Pause(J1) => paused = true,
                    GuardAction::Resume(id) => {
                        panic!("job {id:?} resumed early during 1 s dip at step={step}");
                    }
                    GuardAction::Stop(id) => {
                        panic!("job {id:?} stopped without 3 s of 1 s >= 20% at step={step}");
                    }
                    GuardAction::Pause(_) => {}
                }
            }
        }
        assert!(paused && g.any_paused());
        assert!(
            zero_short_ticks_while_paused >= 150,
            "expected >= 150 ticks with short=0 while long>=20, got {zero_short_ticks_while_paused}"
        );

        // Once bursts stop, J1 resumes cleanly after the 5 s window drops and stays calm.
        let mut resumed = false;
        for _ in 0..120 {
            t += TICK_MS;
            let r = w.push(t, total_us);
            if g.tick(t, r, level, &mut ops)
                .contains(&GuardAction::Resume(J1))
            {
                resumed = true;
                break;
            }
        }
        assert!(resumed && !g.any_paused());

        // Pattern 2: 60% for 1 s, then 0% for 1.5 s (repeats every 2.5 s -> 24% over 5 s).
        // Pauses on the second burst, holds through every 0% 1 s dip, and never stops.
        let mut w2 = PsiWindow::new();
        let mut g2 = GuardState::default();
        let mut ops2 = FakeOps::all_big();
        g2.add_job(J1, None, JobKind::Ordinary, &mut ops2);
        let mut total_us2 = 0u64;
        let mut t2 = 0u64;
        for _ in 0..60 {
            t2 += TICK_MS;
            let r = w2.push(t2, total_us2);
            assert_eq!(g2.tick(t2, r, level, &mut ops2), vec![]);
        }
        let mut paused2 = false;
        for step in 0..200u64 {
            t2 += TICK_MS;
            if step % 25 < 10 {
                total_us2 += 60_000;
            }
            let r = w2.push(t2, total_us2);
            for action in g2.tick(t2, r, level, &mut ops2) {
                match action {
                    GuardAction::Pause(J1) => paused2 = true,
                    GuardAction::Resume(id) => {
                        panic!("job {id:?} resumed early on 60%/0% bursty stall at step={step}");
                    }
                    GuardAction::Stop(id) => {
                        panic!("job {id:?} stopped on 1 s bursts at step={step}");
                    }
                    GuardAction::Pause(_) => {}
                }
            }
        }
        assert!(paused2 && g2.any_paused());
    }

    #[test]
    fn repeated_late_readings_above_reserve_still_pause() {
        let mut w = PsiWindow::new();
        let mut g = GuardState::default();
        let mut ops = FakeOps::all_big();
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        assert_eq!(w.push(0, 0), StallReading::Filling);
        // One reading every 2 s, with a 45% stall in between.
        let r = w.push(2_000, 900_000);
        assert_eq!(
            g.tick(2_000, r, MemoryLevel::AboveReserve, &mut ops),
            vec![GuardAction::Pause(J1)]
        );
    }

    #[test]
    fn late_middle_ticks_do_not_restart_long_timer() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        let pause = tick_low(&mut g, 1_000, StallReading::steady(25), &mut ops);
        assert_eq!(pause, vec![GuardAction::Pause(J1)]);
        let mid = run_ticks(&mut g, &mut ops, 1_100, 3_500, StallReading::steady(10));
        assert_eq!(mid, vec![]);
        let late = tick_low(&mut g, 5_500, StallReading::steady(10), &mut ops);
        assert_eq!(late, vec![]);
        let resume = tick_low(&mut g, 7_500, StallReading::steady(10), &mut ops);
        assert_eq!(resume, vec![GuardAction::Resume(J1)]);
    }

    #[test]
    fn pause_stop_timer_starts_after_slow_freeze() {
        let (mut g, mut ops) = (GuardState::default(), FakeOps::all_big());
        ops.freeze_cost_ms = 2_500;
        g.add_job(J1, None, JobKind::Ordinary, &mut ops);
        let pause = tick_low(&mut g, 1_000, StallReading::steady(25), &mut ops);
        assert_eq!(pause, vec![GuardAction::Pause(J1)]);
        let wait = run_ticks(&mut g, &mut ops, 3_600, 6_400, StallReading::steady(25));
        assert_eq!(wait, vec![]);
        let stop = tick_low(&mut g, 6_500, StallReading::steady(25), &mut ops);
        assert_eq!(stop, vec![GuardAction::Stop(J1)]);
    }
}

//! Shared CLI and JSON views for doctor, status, inspect, explain and cancel.
use crate::receipt::{
    BindingLimit, Boundary, BoundaryKind, GroupLimit, GuardRecord, HoldRecord, LimitKind, Memory,
    Outcome, PressurePct, Reason, Receipt, ReceiptScan, Termination, VmMemory, WaitReason,
    WaitRecord, WaitResolution, format_bytes, format_group_limit_spec, format_group_use,
    format_held_back, format_recheck_reserved, format_timestamp, format_wait_ms, is_false, is_zero,
    is_zero_usize, now_unix_ms, sanitize_terminal_text,
};
use serde::{Deserialize, Serialize};
use std::{fmt, num::NonZeroU64};
use uuid::Uuid;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionPermission {
    Doctor,
    Status,
    Inspect,
    Explain,
    Cancel,
}

impl ActionPermission {
    fn label(self) -> &'static str {
        match self {
            Self::Doctor => "doctor",
            Self::Status => "status",
            Self::Inspect => "inspect",
            Self::Explain => "explain",
            Self::Cancel => "cancel",
        }
    }
}

fn format_permissions(perms: &[ActionPermission]) -> String {
    perms
        .iter()
        .map(|p| p.label())
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadState {
    Queued,
    Starting,
    Running,
    CancelPending,
    Deferred,
    Cancelled,
    LaunchFailed,
    Completed,
    Unknown,
}

impl WorkloadState {
    pub fn from_outcome(outcome: &Outcome) -> Self {
        match outcome {
            Outcome::Queued { .. } => Self::Queued,
            Outcome::Uncollected => Self::Unknown,
            Outcome::Deferred { .. } => Self::Deferred,
            Outcome::Cancelled => Self::Cancelled,
            Outcome::LaunchFailed => Self::LaunchFailed,
            Outcome::Exited { .. } | Outcome::Signaled { .. } => Self::Completed,
        }
    }

    pub fn is_live(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Starting | Self::Running | Self::CancelPending
        )
    }

    pub fn is_final(self) -> bool {
        matches!(
            self,
            Self::Deferred | Self::Cancelled | Self::LaunchFailed | Self::Completed
        )
    }

    fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::CancelPending => "cancel_pending",
            Self::Deferred => "deferred",
            Self::Cancelled => "cancelled",
            Self::LaunchFailed => "launch_failed",
            Self::Completed => "completed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct HostChecks {
    pub memory_pressure_avg10: Option<PressurePct>,
    /// Pressure of Cede's jobs. Set only if it counts instead of that of the whole PC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs_memory_pressure_avg10: Option<PressurePct>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_pressure_error: Option<String>,
    pub disk_pressure_avg10: Option<PressurePct>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_pressure_error: Option<String>,
    pub state_disk_available_bytes: Option<u64>,
    pub state_disk_total_bytes: Option<u64>,
    pub state_disk_floor_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_disk_error: Option<String>,
}

impl HostChecks {
    #[cfg(target_os = "linux")]
    pub fn from_observation(obs: &crate::linux::host::HostObservation) -> Self {
        let disk = obs.state_disk;
        Self {
            memory_pressure_avg10: obs.mem_pressure.as_ref().ok().map(|&b| PressurePct(b)),
            jobs_memory_pressure_avg10: obs.jobs_mem_pressure.map(PressurePct),
            memory_pressure_error: obs.mem_pressure.as_ref().err().cloned(),
            disk_pressure_avg10: obs.io_pressure.as_ref().ok().map(|&b| PressurePct(b)),
            disk_pressure_error: obs.io_pressure.as_ref().err().cloned(),
            state_disk_available_bytes: disk.map(|s| s.available_bytes),
            state_disk_total_bytes: disk.map(|s| s.total_bytes),
            state_disk_floor_bytes: disk.map(cede::DiskSpace::floor_bytes),
            state_disk_error: obs.state_disk_error.clone(),
        }
    }

    fn fmt_lines(&self, f: &mut fmt::Formatter<'_>, include_readable: bool) -> fmt::Result {
        let carry = if include_readable {
            "will carry"
        } else {
            "is carrying"
        };
        let jobs = self
            .jobs_memory_pressure_avg10
            .map_or_else(String::new, |pct| {
                format!(
                    " Only the {pct} of Cede's jobs counts, because the PC has memory to spare."
                )
            });
        let mut psi = |name, val, jobs: &str, err: Option<&str>, hold, resume| match val {
            Some(pct) if include_readable => writeln!(
                f,
                "Host {name} pressure is {pct} full avg10.{jobs} Hold starts above {} and stops below {}.",
                PressurePct(hold),
                PressurePct(resume)
            ),
            Some(_) => Ok(()),
            None => writeln!(
                f,
                "Host {name} pressure could not be read. {} Cede {carry} on without the {name} pressure hold.",
                sanitize_terminal_text(err.unwrap_or(""))
            ),
        };
        psi(
            "memory",
            self.memory_pressure_avg10,
            &jobs,
            self.memory_pressure_error.as_deref(),
            cede::MEM_HOLD_BPS,
            cede::MEM_RESUME_BPS,
        )?;
        psi(
            "disk",
            self.disk_pressure_avg10,
            "",
            self.disk_pressure_error.as_deref(),
            cede::IO_HOLD_BPS,
            cede::IO_RESUME_BPS,
        )?;
        match (
            self.state_disk_available_bytes,
            self.state_disk_total_bytes,
            self.state_disk_floor_bytes,
            self.state_disk_error.as_deref(),
        ) {
            (Some(a), Some(t), Some(fl), Some(error)) => writeln!(
                f,
                "Free disk space on the state directory filesystem could not be read. {} The last reading was {} of {} with a {} floor.",
                sanitize_terminal_text(error),
                format_bytes(a),
                format_bytes(t),
                format_bytes(fl)
            ),
            (Some(a), Some(t), Some(fl), None) if include_readable => writeln!(
                f,
                "Free disk space on the state directory filesystem is {} of {} with a {} floor.",
                format_bytes(a),
                format_bytes(t),
                format_bytes(fl)
            ),
            (Some(_), Some(_), Some(_), None) => Ok(()),
            _ => writeln!(
                f,
                "Free disk space on the state directory filesystem could not be read. {} Cede {carry} on without that hold.",
                sanitize_terminal_text(self.state_disk_error.as_deref().unwrap_or(""))
            ),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct QueueWaitView {
    pub reason: WaitReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<HoldRecord>,
    pub queued_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    pub wait_ms: u64,
    pub queue_position: usize,
    pub sampled_at_unix_ms: u64,
    pub headroom_bytes: u64,
    pub reserved_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reserved_used_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_limit: Option<BindingLimit>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealth {
    Running,
    Stopped,
    Unreachable,
    Unsupported,
}

impl ServiceHealth {
    fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Unreachable => "unreachable",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct GuardHealth {
    pub running: bool,
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_detail: Option<String>,
}

impl GuardHealth {
    fn fmt_line(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.running, self.locked) {
            (true, true) => write!(f, "The memory guard is running with locked memory.")?,
            (true, false) => write!(
                f,
                "The memory guard is running, but its memory is not locked."
            )?,
            (false, _) => write!(f, "The memory guard is not running.")?,
        }
        if self.running && !self.locked {
            let lock_msg = self.lock_detail.as_deref().unwrap_or(
                "Under heavy memory pressure the guard may stall on page faults. Raise LimitMEMLOCK in the service systemd unit.",
            );
            write!(f, " {}", sanitize_terminal_text(lock_msg))?;
        }
        if let Some(detail) = &self.detail {
            write!(f, " {}", sanitize_terminal_text(detail))?;
        }
        writeln!(f)
    }
}

const SCOPE_GONE_MSG: &str =
    "The job scope is empty or gone, so the job is no longer running. Its exit status was lost.";

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkloadFacts {
    /// The kind of job, in the caller's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub adopted: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirmed_not_running: bool,
    /// The caller marked the command as a virtual machine.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vm: bool,
}

impl WorkloadFacts {
    fn from_receipt(receipt: &Receipt) -> Self {
        Self {
            label: receipt.label.clone(),
            vm: receipt.vm,
            ..Self::default()
        }
    }
}

/// Say what the caller told about a job, and what the memory guard may do and did.
fn write_facts(
    f: &mut fmt::Formatter<'_>,
    facts: &WorkloadFacts,
    state: WorkloadState,
    paused: Option<bool>,
    guard: Option<GuardRecord>,
) -> fmt::Result {
    if let Some(label) = &facts.label {
        write!(f, "\nThe job label is {label}.")?;
    }
    if facts.vm {
        write!(f, "\nThis job is marked as a virtual machine.")?;
        if !state.is_final() {
            write!(f, " The memory guard pauses it last and never stops it.")?;
        }
    }
    if paused == Some(true) {
        write!(
            f,
            "\nThe memory guard paused this job because the PC is short of memory."
        )?;
    }
    if let Some(sentence) = guard.and_then(GuardRecord::pause_sentence) {
        write!(f, "\n{sentence}")?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LiveInfo {
    pub actor: u32,
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub state: WorkloadState,
    #[serde(flatten)]
    pub facts: WorkloadFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardRecord>,
    pub permissions: Vec<ActionPermission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<QueueWaitView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforced_limits: Vec<GroupLimit>,
}

#[derive(Serialize)]
pub struct InspectOutput {
    #[serde(flatten)]
    pub receipt: Receipt,
    pub view: LiveInfo,
    #[serde(skip)]
    saved_on_disk: bool,
}

impl InspectOutput {
    pub fn from_receipt(receipt: Receipt, live: Option<WorkloadView>) -> Self {
        Self::build(receipt, live, true)
    }

    #[cfg(target_os = "linux")]
    pub fn with_confirmed_not_running(mut self, confirmed: bool) -> Self {
        self.view.facts.confirmed_not_running |=
            confirmed && self.view.state == WorkloadState::Unknown;
        self
    }

    #[cfg(target_os = "linux")]
    pub fn from_live_snapshot(receipt: Receipt, live: WorkloadView) -> Self {
        Self::build(receipt, Some(live), false)
    }

    /// Whether nothing of the job can still run.
    pub const fn has_ended(&self) -> bool {
        self.view.facts.confirmed_not_running
            || !matches!(
                self.receipt.outcome,
                Outcome::Uncollected | Outcome::Queued { .. }
            )
    }

    /// Only how the job ended, for stderr.
    #[cfg(target_os = "linux")]
    pub fn end_notice(&self) -> String {
        if self.view.facts.confirmed_not_running {
            return format!(
                "{SCOPE_GONE_MSG} Check what the command changed before you run it again."
            );
        }
        let text = fmt::from_fn(|f| self.receipt.fmt_outcome(f)).to_string();
        text.trim_end().to_owned()
    }

    fn build(receipt: Receipt, live: Option<WorkloadView>, saved_on_disk: bool) -> Self {
        let view = if let Some(active) = live {
            LiveInfo {
                actor: active.actor,
                observed_at_unix_ms: active.observed_at_unix_ms,
                stale: active.stale,
                state: active.state,
                facts: active.facts,
                paused: active.paused,
                guard: active.guard,
                permissions: active.permissions,
                pid: active.pid,
                start_time_ticks: active.start_time_ticks,
                queue: active.queue,
                enforced_limits: active.enforced_limits,
            }
        } else {
            let state = WorkloadState::from_outcome(&receipt.outcome);
            let is_stale = state == WorkloadState::Unknown;
            LiveInfo {
                actor: receipt.uid,
                observed_at_unix_ms: receipt.recorded_at_unix_ms,
                stale: is_stale,
                state,
                facts: WorkloadFacts::from_receipt(&receipt),
                paused: None,
                guard: None,
                permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
                pid: None,
                start_time_ticks: None,
                queue: None,
                enforced_limits: receipt.memory.limits.clone(),
            }
        };
        Self {
            receipt,
            view,
            saved_on_disk,
        }
    }
}

fn adopted_inspect_line(state: WorkloadState) -> &'static str {
    if state == WorkloadState::Running {
        "Adopted after a service restart. Something from this job is still running, and Cede will record its exit status if it can."
    } else {
        "Adopted after a service restart. Cede will record its exit status if it can."
    }
}

impl fmt::Display for InspectOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
        self.receipt.fmt_display(f, self.saved_on_disk)?;
        let view = &self.view;
        write!(
            f,
            "\nThe workload state is {}. The actor user ID is {}. Cede observed this state at {}.",
            view.state.label(),
            view.actor,
            format_timestamp(view.observed_at_unix_ms, now_ms)
        )?;
        if let Some(key) = &self.receipt.key {
            write!(f, "\nThe job key is {}.", key.name)?;
        }
        if view.stale {
            if !self.saved_on_disk && view.state.is_final() {
                write!(
                    f,
                    "\nThis reading is stale. Cede is still saving the final receipt to disk."
                )?;
            } else if view.state == WorkloadState::Unknown && view.facts.confirmed_not_running {
                write!(
                    f,
                    "\n{SCOPE_GONE_MSG} Check the work yourself, and remove the receipt file if you no longer need it."
                )?;
            } else if view.state == WorkloadState::Unknown {
                write!(
                    f,
                    "\nThis reading is stale. The result was lost if the service or launcher stopped before saving it, or Cede has not finished saving it. Check the work yourself."
                )?;
            } else {
                write!(
                    f,
                    "\nThis reading is stale. Cede could not refresh live cgroup limits for this workload."
                )?;
            }
        } else if view.state.is_final() {
            write!(f, "\nThis saved outcome is final.")?;
        } else {
            write!(f, "\nThis reading is live.")?;
        }
        let guard = view.guard.filter(|_| self.receipt.guard.is_none());
        write_facts(f, &view.facts, view.state, view.paused, guard)?;
        if let (Some(pid), Some(start)) = (view.pid, view.start_time_ticks) {
            write!(
                f,
                "\nThe live process ID is {pid} with start time {start} ticks."
            )?;
        } else if view.facts.adopted {
            write!(f, "\n{}", adopted_inspect_line(view.state))?;
        }
        if let Some(q) = &view.queue {
            write!(
                f,
                "\nThis request is queued at position {} waiting for {}. The wait deadline is {}.",
                q.queue_position,
                HoldRecord::wait_phrase(q.reason, q.hold.as_ref()),
                format_timestamp(q.deadline_unix_ms, now_ms)
            )?;
            if let Some(hold) = &q.hold {
                write!(f, "\n{}", hold.sentence(true))?;
            }
            if q.reason == WaitReason::Memory
                && let Some(binding) = &q.binding_limit
                && self.receipt.memory.binding_limit.as_ref() != Some(binding)
            {
                write!(
                    f,
                    "\nThe binding limit at the last check was {}.",
                    binding.phrase()
                )?;
            }
        }
        if !view.enforced_limits.is_empty() && !view.stale && view.state.is_live() {
            for group in &view.enforced_limits {
                write!(
                    f,
                    "\nLive enforced limit on {} is {} with {}.",
                    group.path.escape_default(),
                    format_group_limit_spec(group),
                    format_group_use(group, "")
                )?;
            }
        }
        write!(
            f,
            "\nPermitted actions are {}.",
            format_permissions(&view.permissions)
        )?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WorkloadView {
    pub id: Uuid,
    pub host: String,
    pub actor: u32,
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub state: WorkloadState,
    #[serde(flatten)]
    pub facts: WorkloadFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    pub permissions: Vec<ActionPermission>,
    pub requested_bytes: NonZeroU64,
    pub enforced_limits: Vec<GroupLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_limit: Option<BindingLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_limit: Option<BindingLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<Boundary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<QueueWaitView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<WaitRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<HoldRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination: Option<Termination>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardRecord>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stopped_on_disconnect: bool,
}

impl WorkloadView {
    pub fn from_receipt(saved: Receipt) -> Self {
        let state = WorkloadState::from_outcome(&saved.outcome);
        let is_stale = state == WorkloadState::Unknown;
        let facts = WorkloadFacts::from_receipt(&saved);
        Self {
            id: saved.id,
            host: saved.host,
            actor: saved.uid,
            observed_at_unix_ms: saved.recorded_at_unix_ms,
            stale: is_stale,
            state,
            facts,
            paused: None,
            permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
            requested_bytes: saved.requested_bytes,
            enforced_limits: saved.memory.limits,
            binding_limit: saved.memory.binding_limit,
            static_limit: saved.memory.static_limit,
            boundary: saved.boundary,
            pid: None,
            start_time_ticks: None,
            queue: None,
            wait: saved.wait,
            outcome: Some(saved.outcome),
            hold: saved.hold,
            termination: saved.termination,
            guard: saved.guard,
            stopped_on_disconnect: saved.stopped_on_disconnect,
        }
    }
}

#[cfg(target_os = "linux")]
pub const HOST_MEMORY_GROUP_MIN_BYTES: u64 = 64 * 1024 * 1024;
const HOST_MEMORY_TEXT_GROUPS: usize = 5;
const HOST_MEMORY_TEXT_LEAVES: usize = 3;
#[cfg(target_os = "linux")]
const HOLDERS_SHOWN: usize = 4;
/// Leave out a holder with less than this share of RAM (1/32, or 1 GiB of 32 GiB).
#[cfg(target_os = "linux")]
const HOLDER_MIN_SHARE: u64 = 32;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HostMemoryLeaf {
    pub name: String,
    pub cgroup: String,
    pub private_bytes: Option<u64>,
    /// Cgroup v2 `memory.swap.current`; includes swapped `tmpfs` and shared files.
    pub swap_including_files_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostMemoryRemainder {
    pub private_bytes: Option<u64>,
    /// Parent `memory.swap.current` beyond child leaves; includes swapped `tmpfs` and shared files.
    pub swap_including_files_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HostMemoryGroup {
    pub kind: String,
    #[serde(flatten)]
    pub entry: HostMemoryLeaf,
    pub leaf_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaves: Vec<HostMemoryLeaf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remainder: Option<HostMemoryRemainder>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostMemoryTotals {
    pub count: Option<usize>,
    pub private_bytes: Option<u64>,
    /// Sum of cgroup v2 `memory.swap.current`; includes swapped `tmpfs` and shared files.
    pub swap_including_files_bytes: Option<u64>,
}

impl HostMemoryTotals {
    pub const ZERO: Self = Self {
        count: Some(0),
        private_bytes: Some(0),
        swap_including_files_bytes: Some(0),
    };

    pub fn add_entry(&mut self, e: &HostMemoryLeaf) {
        let sum = |a: Option<u64>, b: Option<u64>| Some(a?.saturating_add(b?));
        self.count = self.count.map(|n| n + 1);
        self.private_bytes = sum(self.private_bytes, e.private_bytes);
        self.swap_including_files_bytes = sum(
            self.swap_including_files_bytes,
            e.swap_including_files_bytes,
        );
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostMemoryOtherGroups {
    #[serde(flatten)]
    pub totals: HostMemoryTotals,
    pub groups: Vec<HostMemoryGroup>,
    pub remaining: HostMemoryTotals,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HostMemoryMount {
    pub path: String,
    pub used_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HostMemoryUnreadable {
    pub path: String,
    pub error: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostMemoryFiles {
    pub in_ram_bytes: Option<u64>,
    pub tmpfs_used_bytes: Option<u64>,
    pub mounts: Vec<HostMemoryMount>,
    pub unreadable_mounts: Vec<HostMemoryUnreadable>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
// JSON fields carry explicit _bytes units (2026-12-28).
#[allow(clippy::struct_field_names)]
pub struct HostMemorySwap {
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub compressed_orig_bytes: Option<u64>,
    pub compressed_ram_bytes: Option<u64>,
    pub outside_groups_bytes: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostMemoryVm {
    pub name: String,
    pub cgroup: String,
    pub size_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub held_back_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WorkGroupReport {
    pub cgroup: String,
    pub memory_max_bytes: Option<u64>,
    pub memory_swap_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl fmt::Display for WorkGroupReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(error) = &self.error {
            return write!(
                f,
                "{} Cede sets its limits again before it starts another job.",
                error.escape_default()
            );
        }
        let size = |bytes: Option<u64>| bytes.map_or("an unknown amount".to_owned(), format_bytes);
        write!(
            f,
            "The Cede work group {} can use up to {} of RAM and {} of swap. Parent limits still apply.",
            self.cgroup.escape_default(),
            size(self.memory_max_bytes),
            size(self.memory_swap_max_bytes)
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct HostMemoryReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_group: Option<WorkGroupReport>,
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub reserve_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_held_bytes: Option<u64>,
    pub free_for_new_work_bytes: Option<u64>,
    pub in_use_bytes: Option<u64>,
    /// Cede service jobs (and scoped `--limit-mib` runs); direct runs without `--limit-mib` stay in their surrounding group.
    pub cede_jobs: HostMemoryTotals,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vms: Vec<HostMemoryVm>,
    pub other_groups: HostMemoryOtherGroups,
    pub files_in_memory: HostMemoryFiles,
    pub swap: HostMemorySwap,
    pub unaccounted_bytes: Option<u64>,
    pub unreadable_groups: Vec<HostMemoryUnreadable>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn compact_bytes(b: u64) -> String {
    for (u, lbl) in [(1 << 30, "GiB"), (1 << 20, "MiB")] {
        if b >= u {
            let t = (u128::from(b) * 10 + u128::from(u) / 2) / u128::from(u);
            return if t.is_multiple_of(10) {
                format!("{} {lbl}", t / 10)
            } else {
                format!("{}.{} {lbl}", t / 10, t % 10)
            };
        }
    }
    if b >= 1024 {
        format!("{} KiB", (u128::from(b) + 512) / 1024)
    } else {
        format!("{b} bytes")
    }
}

fn opt_unit(val: Option<u64>, unit: &str, unk: &str) -> String {
    val.map_or_else(|| unk.into(), |b| format!("{} {unit}", compact_bytes(b)))
}

fn fmt_ps(priv_b: Option<u64>, swap_b: Option<u64>) -> String {
    format!(
        "{}, {}",
        opt_unit(priv_b, "in RAM", "RAM unknown"),
        opt_unit(swap_b, "swap", "swap unknown")
    )
}

fn fmt_at_least_ps(priv_b: Option<u64>, swap_b: Option<u64>) -> String {
    let ram = priv_b.map_or_else(
        || "RAM unknown".into(),
        |b| format!("at least {} in RAM", compact_bytes(b)),
    );
    let sw = swap_b.map_or_else(
        || "swap unknown".into(),
        |b| format!("at least {} swap", compact_bytes(b)),
    );
    format!("{ram}, {sw}")
}

fn s_if(cnt: usize) -> &'static str {
    if cnt == 1 { "" } else { "s" }
}

fn fmt_row(f: &mut fmt::Formatter<'_>, pre: &str, name: &str, tail: &str) -> fmt::Result {
    let max = 80usize.saturating_sub(pre.len() + 2 + tail.len());
    if name.chars().count() > max && max >= 4 {
        let cut: String = name.chars().take(max - 3).collect();
        return writeln!(f, "{pre}{cut}..., {tail}");
    }
    writeln!(f, "{pre}{name}, {tail}")
}

fn fmt_leaf(f: &mut fmt::Formatter<'_>, pre: &str, lf: &HostMemoryLeaf) -> fmt::Result {
    let ps = fmt_ps(lf.private_bytes, lf.swap_including_files_bytes);
    fmt_row(f, pre, &lf.name, &ps)
}

fn clip_80(text: &str) -> String {
    if text.chars().count() <= 80 {
        return text.into();
    }
    let cut: String = text.chars().take(77).collect();
    format!("{cut}...")
}

impl HostMemoryReport {
    /// Name what holds the most memory, for work that has to wait or cannot start.
    /// `None` when a reading is missing, because that could be the biggest holder,
    /// and when nothing stands out.
    #[cfg(target_os = "linux")]
    pub fn holders_line(&self) -> Option<String> {
        let files = &self.files_in_memory;
        // systemd keeps small secrets on mounts that report no size.
        let unknown_files = match files.unreadable_mounts.as_slice() {
            [] => files.tmpfs_used_bytes.is_none(),
            mounts => mounts
                .iter()
                .any(|m| !m.path.starts_with("/run/credentials/")),
        };
        if self.truncated
            || self.error.is_some()
            || !self.unreadable_groups.is_empty()
            || unknown_files
        {
            return None;
        }
        let mut all = vec![(
            self.cede_jobs.private_bytes?,
            "Cede jobs".to_owned(),
            "in RAM",
        )];
        // Only RAM counts for a group. Its swap can include files in `/tmp`.
        // A virtual machine can claim its full size at any time. If the size is
        // unknown, count all it uses. That includes shared memory, which can also be
        // a file in `/dev/shm`, but often shows up nowhere else.
        for vm in &self.vms {
            let label = format!("virtual machine {}", vm.name);
            all.push(match vm.size_bytes {
                Some(size) => (size, label, "configured"),
                None => (vm.used_bytes?, label, "in RAM"),
            });
        }
        for group in &self.other_groups.groups {
            if !self.vms.iter().any(|vm| vm.cgroup == group.entry.cgroup) {
                // Under `/machine.slice`, the rest can be containers.
                let kind = match group.kind.as_str() {
                    "vm" => "machine",
                    kind => kind,
                };
                let label = format!("{kind} {}", group.entry.name);
                all.push((group.entry.private_bytes?, label, "in RAM"));
            }
        }
        for mount in &files.mounts {
            let label = format!("files in {}", mount.path);
            all.push((mount.used_bytes, label, "in RAM or swap"));
        }
        let floor = self.total_bytes? / HOLDER_MIN_SHARE;
        all.retain(|(bytes, ..)| *bytes >= floor);
        all.sort_by_key(|(bytes, ..)| std::cmp::Reverse(*bytes));
        all.truncate(HOLDERS_SHOWN);
        let names: Vec<_> = all
            .iter()
            .map(|(bytes, label, how)| {
                let label = crate::receipt::sanitize_terminal_text(label);
                format!("{label} ({} {how})", compact_bytes(*bytes))
            })
            .collect();
        let list = match names.split_last()? {
            (last, []) => last.clone(),
            (last, rest) => format!("{} and {last}", rest.join(", ")),
        };
        Some(format!(
            "The biggest holders of memory are {list}. Run cede status to see the rest."
        ))
    }

    fn fmt_block(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (cb, cj, og) = (compact_bytes, &self.cede_jobs, &self.other_groups);
        if let Some(group) = &self.work_group {
            writeln!(f, "{group}")?;
        }
        if let Some(fr) = self.free_for_new_work_bytes {
            writeln!(f, "Host memory: {} free for new work.", cb(fr))?;
        } else {
            writeln!(f, "Host memory: free for new work is unknown.")?;
        }
        if let Some(tot) = self.total_bytes {
            let av = opt_unit(self.available_bytes, "available", "available unknown");
            let rs = opt_unit(self.reserve_bytes, "reserve", "reserve unknown");
            writeln!(f, "Total RAM: {} ({av}, {rs}).", cb(tot))?;
        } else {
            writeln!(f, "Total RAM: unknown.")?;
        }
        if let Some(cnt) = cj.count {
            let ps = fmt_ps(cj.private_bytes, cj.swap_including_files_bytes);
            writeln!(f, "Cede jobs: {cnt} ({ps}).")?;
        } else {
            writeln!(f, "Cede jobs: unknown.")?;
        }
        writeln!(
            f,
            "Direct runs without --limit-mib count in the group they run in."
        )?;
        self.fmt_vms(f)?;
        let has_og = !og.groups.is_empty() || og.remaining.count.unwrap_or(0) > 0;
        if has_og {
            writeln!(f, "Other groups:")?;
        }
        let top = og.groups.len().min(HOST_MEMORY_TEXT_GROUPS);
        for grp in &og.groups[..top] {
            fmt_leaf(f, &format!("  {} ", grp.kind), &grp.entry)?;
            let show_po = grp.remainder.as_ref().is_some_and(|po| {
                po.private_bytes.is_none()
                    || po.swap_including_files_bytes.is_none()
                    || po.private_bytes.unwrap_or(0) > 0
                    || po.swap_including_files_bytes.unwrap_or(0) > 0
            });
            if grp.leaves.len() > 1 || (!grp.leaves.is_empty() && show_po) {
                for lf in grp.leaves.iter().take(HOST_MEMORY_TEXT_LEAVES) {
                    fmt_leaf(f, "    ", lf)?;
                }
                if grp.leaves.len() > HOST_MEMORY_TEXT_LEAVES {
                    let rest = &grp.leaves[HOST_MEMORY_TEXT_LEAVES..];
                    let mut sum = HostMemoryTotals::ZERO;
                    for lf in rest {
                        sum.add_entry(lf);
                    }
                    let ps = fmt_ps(sum.private_bytes, sum.swap_including_files_bytes);
                    let noun = if rest.len() == 1 { "other" } else { "others" };
                    writeln!(f, "    {} {noun} inside it, {ps}", rest.len())?;
                }
                if show_po && let Some(po) = &grp.remainder {
                    let ps = fmt_ps(po.private_bytes, po.swap_including_files_bytes);
                    writeln!(f, "    the rest of this group, {ps}")?;
                }
            }
        }
        let extra = &og.groups[top..];
        if og.remaining.count.is_some() {
            let mut rem = og.remaining.clone();
            for grp in extra {
                rem.add_entry(&grp.entry);
            }
            if let Some(cnt) = rem.count.filter(|&c| c > 0) {
                let ps = fmt_ps(rem.private_bytes, rem.swap_including_files_bytes);
                writeln!(f, "  {cnt} smaller group{}, {ps}", s_if(cnt))?;
            }
        } else if !extra.is_empty() {
            let mut sum = HostMemoryTotals::ZERO;
            for grp in extra {
                sum.add_entry(&grp.entry);
            }
            let ps = fmt_at_least_ps(sum.private_bytes, sum.swap_including_files_bytes);
            writeln!(
                f,
                "  at least {} smaller group{} ({ps})",
                extra.len(),
                s_if(extra.len())
            )?;
        }
        self.fmt_files_and_swap(f)
    }

    fn fmt_vms(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.vms.is_empty() {
            return Ok(());
        }
        let cb = compact_bytes;
        let bad = self
            .vms
            .iter()
            .filter(|v| v.held_back_bytes.is_none())
            .count();
        match (self.vm_held_bytes, bad) {
            (Some(h), 0) => writeln!(f, "Virtual machines: {} held back.", cb(h))?,
            (Some(h), n) => writeln!(
                f,
                "Virtual machines: {} held back; cannot count {n}.",
                cb(h)
            )?,
            (None, n) => writeln!(f, "Virtual machines: cannot count {n}.")?,
        }
        for vm in &self.vms {
            let tail = match (vm.size_bytes, vm.used_bytes, vm.held_back_bytes) {
                (Some(s), Some(u), Some(h)) => {
                    format!("{} of {} used, {} held back", cb(u), cb(s), cb(h))
                }
                _ => "cannot count".into(),
            };
            fmt_row(f, "  ", &vm.name, &tail)?;
        }
        Ok(())
    }

    fn fmt_files_and_swap(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (cb, fi, sw) = (compact_bytes, &self.files_in_memory, &self.swap);
        let ram = opt_unit(fi.in_ram_bytes, "in RAM", "RAM unknown");
        writeln!(f, "Files in memory: {ram}.")?;
        let mut fline = if let Some(tot) = fi.tmpfs_used_bytes {
            let mut out = format!("Tmpfs holds {}", cb(tot));
            for (idx, mnt) in fi.mounts.iter().take(3).enumerate() {
                let sep = if idx == 0 { ": " } else { ", " };
                let piece = format!("{sep}{} {}", mnt.path, cb(mnt.used_bytes));
                if out.chars().count() + piece.chars().count() < 80 {
                    out.push_str(&piece);
                }
            }
            out
        } else if !fi.mounts.is_empty() {
            let min_used = fi
                .mounts
                .iter()
                .fold(0u64, |acc, mnt| acc.saturating_add(mnt.used_bytes));
            format!("Tmpfs holds at least {}", cb(min_used))
        } else {
            "Tmpfs total is unknown".into()
        };
        if fi.tmpfs_used_bytes.is_none() && !fi.unreadable_mounts.is_empty() {
            let cnt = fi.unreadable_mounts.len();
            let tail = format!("; {cnt} mount{} unreadable", s_if(cnt));
            fline.push_str(&tail);
        }
        writeln!(f, "{fline}.")?;
        match (sw.total_bytes, sw.used_bytes) {
            (Some(0), _) => writeln!(f, "Swap is not enabled.")?,
            (Some(tot), Some(used)) => {
                let tail = match (sw.compressed_orig_bytes, sw.compressed_ram_bytes) {
                    (Some(0), Some(0)) => "; none compressed.".into(),
                    (Some(orig), Some(ram_b)) => {
                        format!("; {} compressed takes {} in RAM.", cb(orig), cb(ram_b))
                    }
                    _ => ".".into(),
                };
                writeln!(f, "Swap uses {} of {}{tail}", cb(used), cb(tot))?;
            }
            _ => writeln!(f, "Swap usage is unknown.")?,
        }
        if let Some(out) = sw
            .outside_groups_bytes
            .filter(|&v| v > 0 && sw.total_bytes != Some(0))
        {
            writeln!(f, "{} swap is not tied to the groups shown.", cb(out))?;
        }
        write!(
            f,
            "Unaccounted memory: {}.",
            opt_unit(self.unaccounted_bytes, "in RAM", "unknown")
        )?;
        if self.truncated {
            write!(
                f,
                "\nHost memory scan stopped at 200 ms; totals may be incomplete."
            )?;
        } else if let Some(err) = &self.error {
            write!(f, "\n{}", clip_80(err))?;
        }
        if !self.unreadable_groups.is_empty() {
            let cnt = self.unreadable_groups.len();
            let pron = if cnt == 1 { "it" } else { "them" };
            write!(
                f,
                "\nCede could not read {cnt} group{}; totals that depend on {pron} are unknown.",
                s_if(cnt)
            )?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StatusReport {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<u32>,
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub service_state: ServiceHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_group: Option<WorkGroupReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardHealth>,
    pub enforced_limits: Vec<GroupLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_limit: Option<BindingLimit>,
    pub total_reserved_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_jobs: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_running: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<HoldRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_checks: Option<HostChecks>,
    pub receipt_scan_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_scan_error: Option<String>,
    pub permissions: Vec<ActionPermission>,
    pub workloads: Vec<WorkloadView>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_unresolved_receipts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_memory: Option<HostMemoryReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent: Option<Vec<WorkloadView>>,
}

impl StatusReport {
    pub fn offline(
        host: String,
        actor: Option<u32>,
        observed_at_unix_ms: u64,
        service_state: ServiceHealth,
        scan: ReceiptScan,
        recent_limit: Option<usize>,
        pause: Option<HoldRecord>,
    ) -> Self {
        let workloads = scan
            .unresolved
            .into_iter()
            .map(WorkloadView::from_receipt)
            .collect();
        let recent = recent_limit.map(|_| {
            scan.resolved
                .into_iter()
                .map(WorkloadView::from_receipt)
                .collect()
        });
        let total_reserved_bytes = if service_state == ServiceHealth::Unreachable {
            None
        } else {
            Some(0)
        };
        Self {
            host,
            actor,
            observed_at_unix_ms,
            stale: true,
            service_state,
            service_cgroup: None,
            work_group: None,
            guard: None,
            enforced_limits: Vec::new(),
            binding_limit: None,
            total_reserved_bytes,
            running_jobs: None,
            max_running: None,
            holds: pause.into_iter().collect(),
            host_checks: None,
            receipt_scan_ok: scan.ok,
            receipt_scan_error: scan.error,
            permissions: vec![
                ActionPermission::Doctor,
                ActionPermission::Status,
                ActionPermission::Inspect,
                ActionPermission::Explain,
            ],
            workloads,
            omitted_unresolved_receipts: scan.omitted_unresolved.len(),
            host_memory: None,
            recent,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn attach_recent(&mut self, scan: ReceiptScan) {
        if !scan.ok {
            self.receipt_scan_ok = false;
            if self.receipt_scan_error.is_none() {
                self.receipt_scan_error = scan.error;
            }
        }
        let recent = scan
            .resolved
            .into_iter()
            .map(WorkloadView::from_receipt)
            .collect();
        self.recent = Some(recent);
    }
}

fn fmt_busy_deferred(
    f: &mut fmt::Formatter<'_>,
    wait: Option<&WaitRecord>,
    hold: Option<&HoldRecord>,
) -> fmt::Result {
    let expired = wait.filter(|w| w.resolution == WaitResolution::Expired);
    if let Some(h) = hold {
        return write!(
            f,
            "\nOutcome is deferred. {}",
            h.deferred_summary(expired.is_some())
        );
    }
    if let Some(w) = expired {
        write!(
            f,
            "\nOutcome is deferred because the wait deadline expired while waiting for {}. The command did not start.",
            w.reason.phrase()
        )
    } else {
        write!(
            f,
            "\nOutcome is deferred because Cede had no free place to run it. The command did not start."
        )
    }
}

fn fmt_workload_outcome(
    f: &mut fmt::Formatter<'_>,
    outcome: &Outcome,
    wait: Option<&WaitRecord>,
    boundary: Option<&Boundary>,
    hold: Option<&HoldRecord>,
    stopped_on_disconnect: bool,
) -> fmt::Result {
    match outcome {
        Outcome::Queued { reason } => {
            if let Some(h) = hold {
                write!(
                    f,
                    "\nOutcome is queued {}. The command has not started.",
                    h.queued_detail()
                )
            } else {
                write!(
                    f,
                    "\nOutcome is queued waiting for {}. The command has not started.",
                    reason.phrase()
                )
            }
        }
        Outcome::Deferred {
            reason: Reason::Memory,
        } => {
            if wait.is_some_and(|w| w.resolution == WaitResolution::Expired) {
                write!(
                    f,
                    "\nOutcome is deferred because the wait deadline expired while waiting for memory. The command did not start."
                )
            } else if wait.is_some_and(|w| w.resolution == WaitResolution::Deferred) {
                if matches!(
                    boundary,
                    Some(Boundary {
                        kind: BoundaryKind::InheritedCgroup,
                        ..
                    })
                ) {
                    write!(
                        f,
                        "\nOutcome is deferred because the memory limit became smaller than the request while waiting. The command did not start."
                    )
                } else {
                    write!(
                        f,
                        "\nOutcome is deferred because memory was insufficient at launch after waiting. The command did not start."
                    )
                }
            } else {
                write!(
                    f,
                    "\nOutcome is deferred because of memory. The command did not start."
                )
            }
        }
        Outcome::Deferred {
            reason: Reason::Busy,
        } => fmt_busy_deferred(f, wait, hold),
        Outcome::Deferred {
            reason: Reason::Queue,
        } => {
            if wait.is_some_and(|w| w.resolution == WaitResolution::Expired) {
                write!(
                    f,
                    "\nOutcome is deferred because the wait deadline expired while waiting for an earlier queued request. The command did not start."
                )
            } else {
                write!(
                    f,
                    "\nOutcome is deferred because an earlier queued request has priority in the queue. The command did not start."
                )
            }
        }
        Outcome::Deferred {
            reason: Reason::Timeout,
        } => write!(
            f,
            "\nOutcome is deferred because the wait deadline expired before Cede could admit the request. The command did not start."
        ),
        Outcome::Deferred {
            reason: Reason::Aborted,
        } => write!(
            f,
            "\nOutcome is deferred because the service stopped or Cede could not recheck host capacity while the request waited. The command did not start."
        ),
        Outcome::Cancelled if stopped_on_disconnect => write!(
            f,
            "\nOutcome is cancelled. Cede removed the queued request because its client disconnected."
        ),
        Outcome::Cancelled => write!(
            f,
            "\nOutcome is cancelled. Cede removed the queued request before it started."
        ),
        Outcome::LaunchFailed if stopped_on_disconnect => write!(
            f,
            "\nOutcome is launch_failed. Cede stopped the request before launch because its client disconnected."
        ),
        Outcome::LaunchFailed => {
            write!(f, "\nOutcome is launch_failed. The command did not start.")
        }
        Outcome::Exited { code } => write!(f, "\nOutcome is exited with status {code}."),
        Outcome::Signaled { signal } => write!(f, "\nOutcome is signaled with signal {signal}."),
        Outcome::Uncollected => write!(f, "\nOutcome is uncollected. Cede has no final result."),
    }
}

fn fmt_workload_view(
    f: &mut fmt::Formatter<'_>,
    w: &WorkloadView,
    now_ms: Option<u64>,
) -> fmt::Result {
    write!(
        f,
        "Workload {} is {} for user ID {} on {}. The workload requested {}. Cede observed it at {}. Permitted actions are {}.",
        w.id,
        w.state.label(),
        w.actor,
        w.host.escape_default(),
        format_bytes(w.requested_bytes.get()),
        format_timestamp(w.observed_at_unix_ms, now_ms),
        format_permissions(&w.permissions)
    )?;
    if let (Some(pid), Some(start)) = (w.pid, w.start_time_ticks) {
        write!(
            f,
            "\nThe live process ID is {pid} with start time {start} ticks."
        )?;
    } else if w.facts.adopted {
        let live = if w.state == WorkloadState::Running {
            "Something from this job is still running, and "
        } else {
            ""
        };
        write!(
            f,
            "\nAdopted after a service restart. {live}Cede will record its exit status if it can."
        )?;
    }
    write_facts(f, &w.facts, w.state, w.paused, w.guard)?;
    if let Some(q) = &w.queue {
        write!(
            f,
            "\nThis request is queued at position {} waiting for {}. The wait deadline is {}. Headroom at the last check was {}.",
            q.queue_position,
            HoldRecord::wait_phrase(q.reason, q.hold.as_ref()),
            format_timestamp(q.deadline_unix_ms, now_ms),
            format_bytes(q.headroom_bytes)
        )?;
        if let Some(h) = &q.hold {
            write!(f, "\n{}", h.sentence(true))?;
        }
    }
    if let Some(outcome) = &w.outcome {
        fmt_workload_outcome(
            f,
            outcome,
            w.wait.as_ref(),
            w.boundary.as_ref(),
            w.hold.as_ref(),
            w.stopped_on_disconnect,
        )?;
        if let Some(termination) = &w.termination {
            write!(f, " {}", termination.sentence())?;
        } else if w.guard.is_some_and(|g| g.stopped) {
            write!(f, " {}", GuardRecord::stop_sentence())?;
        } else if w.stopped_on_disconnect
            && matches!(outcome, Outcome::Exited { .. } | Outcome::Signaled { .. })
        {
            write!(f, " {}", Receipt::disconnect_stop_sentence())?;
        }
    }
    fmt_workload_limits(f, w)?;
    if w.state == WorkloadState::Unknown && w.facts.confirmed_not_running {
        write!(f, "\n{SCOPE_GONE_MSG}")?;
    } else if w.stale {
        write!(f, "\nThis workload reading is stale.")?;
    }
    Ok(())
}

fn fmt_workload_limits(f: &mut fmt::Formatter<'_>, w: &WorkloadView) -> fmt::Result {
    let live_limits = w.state.is_live() && !w.stale;
    if let Some(binding) = &w.binding_limit {
        let label = if w.state == WorkloadState::Queued {
            "The binding limit at the last check"
        } else {
            "The check-time binding limit"
        };
        write!(f, "\n{label} was {}.", binding.phrase())?;
    }
    if let Some(static_limit) = &w.static_limit
        && Some(static_limit) != w.binding_limit.as_ref()
    {
        write!(
            f,
            "\nThe check-time idle limit was {}.",
            static_limit.phrase()
        )?;
    }
    for group in &w.enforced_limits {
        let (prefix, verb) = if live_limits {
            ("Enforced workload limit", "is")
        } else {
            ("Check-time workload limit", "was")
        };
        write!(
            f,
            "\n{prefix} on {} {verb} {} with {}.",
            group.path.escape_default(),
            format_group_limit_spec(group),
            format_group_use(group, "")
        )?;
    }
    Ok(())
}

impl StatusReport {
    fn fmt_header(&self, f: &mut fmt::Formatter<'_>, now_ms: Option<u64>) -> fmt::Result {
        if let Some(actor) = self.actor {
            writeln!(
                f,
                "The service is {} on {} for user ID {actor}.",
                self.service_state.label(),
                self.host.escape_default()
            )?;
        } else {
            writeln!(
                f,
                "The service is {} on {}.",
                self.service_state.label(),
                self.host.escape_default()
            )?;
        }
        if let Some(reserved) = self.total_reserved_bytes {
            writeln!(
                f,
                "Cede observed this status at {}. Reserved memory is {}.",
                format_timestamp(self.observed_at_unix_ms, now_ms),
                format_bytes(reserved)
            )?;
        } else {
            writeln!(
                f,
                "Cede observed this status at {}. Reserved memory is unknown while the service is unreachable.",
                format_timestamp(self.observed_at_unix_ms, now_ms)
            )?;
        }
        if let (Some(running), Some(max)) = (self.running_jobs, self.max_running) {
            let noun = if max == 1 { "place" } else { "places" };
            writeln!(f, "Running jobs use {running} of {max} running {noun}.")?;
        }
        if self.stale {
            let reason = match self.service_state {
                ServiceHealth::Unreachable => "The Cede service is unreachable.",
                ServiceHealth::Stopped => "The Cede service is not running.",
                ServiceHealth::Unsupported => "The Cede service is not supported on this platform.",
                ServiceHealth::Running => "The Cede service did not answer.",
            };
            writeln!(f, "This reading is stale. {reason}")?;
        }
        if self.host_memory.is_none()
            && let Some(group) = &self.work_group
        {
            writeln!(f, "{group}")?;
        }
        if let Some(cgroup) = &self.service_cgroup {
            writeln!(f, "The service cgroup is {}.", cgroup.escape_default())?;
        }
        if let Some(guard) = &self.guard {
            guard.fmt_line(f)?;
        }
        writeln!(
            f,
            "Permitted actions are {}.",
            format_permissions(&self.permissions)
        )?;
        if let Some(binding) = &self.binding_limit {
            writeln!(
                f,
                "The binding limit for service jobs is {}.",
                binding.phrase()
            )?;
        }
        if !self.holds.is_empty() {
            if self
                .holds
                .iter()
                .any(|hold| matches!(hold, HoldRecord::MemoryGuard))
            {
                writeln!(f, "New work is held.")?;
            } else {
                writeln!(f, "New work is held. Running jobs carry on.")?;
            }
            for hold in &self.holds {
                writeln!(f, "{}", hold.sentence(true))?;
            }
        }
        if let Some(checks) = &self.host_checks {
            checks.fmt_lines(f, false)?;
        }
        for group in &self.enforced_limits {
            writeln!(
                f,
                "Enforced job limit on {} is {} with {}.",
                group.path.escape_default(),
                format_group_limit_spec(group),
                format_group_use(group, "")
            )?;
        }
        Ok(())
    }
    fn fmt_omitted_unresolved(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let noun = if self.omitted_unresolved_receipts == 1 {
            "receipt"
        } else {
            "receipts"
        };
        write!(
            f,
            "Cede shortened the workload list and left out {} unresolved {noun}. Run cede doctor to list all unresolved receipt IDs.",
            self.omitted_unresolved_receipts
        )
    }
}

impl fmt::Display for StatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
        self.fmt_header(f, now_ms)?;
        if !self.receipt_scan_ok {
            let detail = self
                .receipt_scan_error
                .as_deref()
                .unwrap_or("Check the state directory.");
            let detail = sanitize_terminal_text(detail);
            writeln!(f, "Cede could not scan all saved receipts. {detail}")?;
        }
        if self.omitted_unresolved_receipts > 0 {
            self.fmt_omitted_unresolved(f)?;
            if !self.workloads.is_empty() {
                writeln!(f)?;
            }
        }
        if self.workloads.is_empty() {
            if self.omitted_unresolved_receipts > 0 {
                // Reported above; do not claim there are no unresolved workloads.
            } else if !self.receipt_scan_ok {
                write!(f, "Workload list may be incomplete.")?;
            } else if self.service_state == ServiceHealth::Unreachable {
                write!(
                    f,
                    "There are no unresolved receipts. Active workloads are unknown while the service is unreachable."
                )?;
            } else {
                write!(f, "There are no active or unresolved workloads.")?;
            }
        } else {
            for (idx, w) in self.workloads.iter().enumerate() {
                if idx > 0 {
                    writeln!(f)?;
                }
                fmt_workload_view(f, w, now_ms)?;
            }
        }
        if let Some(host_memory) = &self.host_memory {
            writeln!(f)?;
            host_memory.fmt_block(f)?;
        }
        if let Some(recent) = &self.recent {
            if recent.is_empty() {
                if self.receipt_scan_ok {
                    write!(f, "\nThere are no recent saved receipts.")?;
                } else {
                    write!(f, "\nRecent saved receipts list may be incomplete.")?;
                }
            } else {
                write!(f, "\nRecent saved receipts:")?;
                for w in recent {
                    writeln!(f)?;
                    fmt_workload_view(f, w, now_ms)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ExplainReport {
    pub id: Uuid,
    pub host: String,
    pub actor: u32,
    pub sampled_at_unix_ms: u64,
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub state: WorkloadState,
    #[serde(flatten)]
    pub facts: WorkloadFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    pub permissions: Vec<ActionPermission>,
    pub requested_bytes: NonZeroU64,
    pub headroom_bytes: u64,
    pub reserved_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reserved_used_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_limit: Option<BindingLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_limit: Option<BindingLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vms: Option<Box<VmMemory>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck_headroom_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck_reserved_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck_reserved_used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck_binding_limit: Option<BindingLimit>,
    pub enforced_limits: Vec<GroupLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<Boundary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<QueueWaitView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<WaitRecord>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<HoldRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termination: Option<Termination>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardRecord>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub stopped_on_disconnect: bool,
    pub summary: String,
    pub next_step: String,
}

impl ExplainReport {
    pub fn from_inspect(output: &InspectOutput) -> Self {
        let receipt = &output.receipt;
        let view = &output.view;
        let (summary, next_step) = receipt.termination_summary().map_or_else(
            || explain_text(receipt, view),
            |(summary, advice)| (summary, advice.to_owned()),
        );
        let (
            sampled_at_unix_ms,
            headroom_bytes,
            reserved_bytes,
            reserved_used_bytes,
            binding_limit,
        ) = if let Some(q) = &view.queue {
            (
                q.sampled_at_unix_ms,
                q.headroom_bytes,
                q.reserved_bytes,
                q.reserved_used_bytes,
                q.binding_limit
                    .clone()
                    .or_else(|| receipt.memory.binding_limit.clone()),
            )
        } else {
            (
                receipt.sampled_at_unix_ms,
                receipt.memory.headroom_bytes,
                receipt.memory.reserved_bytes,
                receipt.memory.reserved_used_bytes,
                receipt.memory.binding_limit.clone(),
            )
        };
        Self {
            id: receipt.id,
            host: receipt.host.clone(),
            actor: view.actor,
            sampled_at_unix_ms,
            observed_at_unix_ms: view.observed_at_unix_ms,
            stale: view.stale,
            state: view.state,
            facts: view.facts.clone(),
            paused: view.paused,
            permissions: view.permissions.clone(),
            requested_bytes: receipt.requested_bytes,
            headroom_bytes,
            reserved_bytes,
            reserved_used_bytes,
            binding_limit,
            static_limit: receipt.memory.static_limit.clone(),
            vms: receipt.memory.vms.clone(),
            recheck_headroom_bytes: receipt.recheck_memory.as_ref().map(|m| m.headroom_bytes),
            recheck_reserved_bytes: receipt.recheck_memory.as_ref().map(|m| m.reserved_bytes),
            recheck_reserved_used_bytes: receipt
                .recheck_memory
                .as_ref()
                .map(|m| m.reserved_used_bytes),
            recheck_binding_limit: receipt
                .recheck_memory
                .as_ref()
                .and_then(|m| m.binding_limit.clone()),
            enforced_limits: view.enforced_limits.clone(),
            boundary: receipt.boundary.clone(),
            queue: view.queue.clone(),
            wait: receipt.wait.clone(),
            outcome: receipt.outcome.clone(),
            hold: view
                .queue
                .as_ref()
                .and_then(|q| q.hold.clone())
                .or_else(|| receipt.hold.clone()),
            termination: receipt.termination.clone(),
            guard: receipt.guard.or(view.guard),
            stopped_on_disconnect: receipt.stopped_on_disconnect,
            summary,
            next_step,
        }
    }
}

fn explain_queued(
    receipt: &Receipt,
    can_cancel: bool,
    queue: Option<&QueueWaitView>,
) -> (String, String) {
    let summary = if let Some(q) = queue
        && let Some(hold) = &q.hold
    {
        format!(
            "The command has not started. It is queued at position {} {} You requested {}. Headroom at the last check was {}.",
            q.queue_position,
            hold.queued_detail(),
            format_bytes(receipt.requested_bytes.get()),
            format_bytes(q.headroom_bytes)
        )
    } else if let Some(q) = queue {
        let req = format_bytes(receipt.requested_bytes.get());
        let headroom = format_bytes(q.headroom_bytes);
        match q.reason {
            WaitReason::Memory => {
                let binding = q
                    .binding_limit
                    .as_ref()
                    .or(receipt.memory.binding_limit.as_ref());
                let vm_tail = receipt.memory.vm_tail(receipt.boundary.as_ref());
                if let Some(binding) = binding {
                    format!(
                        "The command has not started. It is queued at position {} waiting for memory. You requested {req}. Headroom at the last check was {headroom} {}.{vm_tail}",
                        q.queue_position,
                        binding.headroom_clause()
                    )
                } else {
                    format!(
                        "The command has not started. It is queued at position {} waiting for memory. You requested {req}. Headroom at the last check was {headroom}.{vm_tail}",
                        q.queue_position
                    )
                }
            }
            WaitReason::Busy => format!(
                "The command has not started. It is queued at position {} waiting for a free place to run. You requested {req}. Headroom at the last check was {headroom}.",
                q.queue_position
            ),
            WaitReason::Queue => format!(
                "The command has not started. It is queued at position {} waiting for an earlier queued request. You requested {req}. Headroom at the last check was {headroom}.",
                q.queue_position
            ),
        }
    } else if let Some(hold) = &receipt.hold {
        format!(
            "The command has not started. It is queued {}",
            hold.queued_detail()
        )
    } else {
        format!(
            "The command has not started. It is queued waiting for {}.",
            match receipt.outcome {
                Outcome::Queued { reason } => reason.phrase(),
                _ => "capacity",
            }
        )
    };
    let reason = queue.map(|q| q.reason);
    let hold = queue.and_then(|q| q.hold.as_ref());
    let wait = match (hold, reason) {
        (Some(HoldRecord::Paused { .. }), _) => "Run cede resume to allow new jobs".to_owned(),
        (Some(hold), _) => format!("Wait for {}", hold.phrase()),
        (None, reason) => format!(
            "Wait for {}",
            reason.map_or("capacity to return", WaitReason::phrase)
        ),
    };
    // The job can start at any time, so a second copy is safe only after a cancel.
    let again = if hold.is_none() && reason == Some(WaitReason::Memory) {
        " If Cede says that it never started, you can send it again with a smaller --need-mib or a longer --wait."
    } else {
        ""
    };
    let next_step = if can_cancel {
        format!(
            "{wait}. Run cede cancel {} to remove it from the queue before it starts.{again} User ID {} with the service authorization token can cancel it.",
            receipt.id, receipt.uid
        )
    } else {
        format!(
            "{wait}. Run cede inspect {} to read the result. User ID {} with the service authorization token can cancel it.",
            receipt.id, receipt.uid
        )
    };
    (summary, next_step)
}

fn scope_overhead_exceeds_leaf_max(
    memory: &Memory,
    boundary: Option<&Boundary>,
    requested: u64,
) -> bool {
    matches!(
        boundary,
        Some(Boundary {
            kind: BoundaryKind::CreatedScope,
            cgroup,
            ..
        }) if memory.limits.first().is_some_and(|leaf| {
            leaf.path == *cgroup
                && leaf
                    .max_bytes
                    .is_some_and(|max| requested > max.saturating_sub(leaf.used_bytes()))
        })
    )
}

fn static_refusal_advice(
    memory: &Memory,
    boundary: Option<&Boundary>,
    requested: u64,
) -> Option<&'static str> {
    let exceeds_host = memory
        .total_memory_bytes
        .is_some_and(|total| requested > total.saturating_sub(memory.reserve_bytes));
    let exceeds_max_static = memory
        .limits
        .iter()
        .any(|g| g.max_bytes.is_some_and(|m| requested > m))
        || boundary
            .and_then(|b| b.requested_limit_bytes)
            .is_some_and(|l| requested > l.get());
    let exceeds_high = memory
        .limits
        .iter()
        .any(|g| g.high_bytes.is_some_and(|h| requested > h));
    if !exceeds_host && !exceeds_high && !exceeds_max_static {
        return None;
    }
    let exceeds_max =
        exceeds_max_static || scope_overhead_exceeds_leaf_max(memory, boundary, requested);
    match (exceeds_host, exceeds_high, exceeds_max) {
        (true, true, true) => Some(
            "Lower --need-mib or raise memory.high and memory.max on a host with more memory before submitting a new request.",
        ),
        (true, true, false) => Some(
            "Lower --need-mib or raise memory.high on a host with more memory before submitting a new request.",
        ),
        (true, false, true) => Some(
            "Lower --need-mib or raise the memory limit on a host with more memory before submitting a new request.",
        ),
        (true, false, false) => Some(
            "Lower --need-mib or run on a host with more memory before submitting a new request.",
        ),
        (false, true, true) => Some(
            "Lower --need-mib or raise memory.high and memory.max before submitting a new request.",
        ),
        (false, true, false) => {
            Some("Lower --need-mib or raise memory.high before submitting a new request.")
        }
        (false, false, true) => {
            Some("Lower --need-mib or raise the memory limit before submitting a new request.")
        }
        (false, false, false) => None,
    }
}

fn memory_refusal_next_step(receipt: &Receipt, deferred_after_wait: bool) -> String {
    let requested = receipt.requested_bytes.get();
    if let Some(advice) =
        static_refusal_advice(&receipt.memory, receipt.boundary.as_ref(), requested)
    {
        return if deferred_after_wait {
            advice.to_owned()
        } else {
            format!("{advice} Cede did not queue this request.")
        };
    }
    let scope_overhead_blocks =
        scope_overhead_exceeds_leaf_max(&receipt.memory, receipt.boundary.as_ref(), requested);
    let shared_also_blocks = if scope_overhead_blocks {
        let budget = receipt.memory.budget(receipt.boundary.as_ref());
        let spare = receipt
            .memory
            .available_bytes
            .saturating_sub(receipt.memory.reserve_bytes);
        let shared_headroom = budget
            .shared_free_bytes
            .map_or(spare, |shared| shared.min(spare))
            .saturating_sub(budget.held_back());
        requested > shared_headroom
    } else {
        false
    };
    match (
        scope_overhead_blocks,
        shared_also_blocks,
        deferred_after_wait,
    ) {
        (true, true, true) => {
            "Lower --need-mib, or raise --limit-mib to leave room for scope overhead and wait for memory or reservations to free up before submitting a new request."
        }
        (true, true, false) => {
            "Lower --need-mib, or raise --limit-mib to leave room for scope overhead and wait for memory or reservations to free up before submitting a new request. Cede did not queue this request."
        }
        (true, false, true) => {
            "Lower --need-mib or raise --limit-mib to leave room for scope overhead before submitting a new request."
        }
        (true, false, false) => {
            "Lower --need-mib or raise --limit-mib to leave room for scope overhead before submitting a new request. Cede did not queue this request."
        }
        (false, _, true) => "Wait for memory or reservations to free up, then submit a new request.",
        (false, _, false) => {
            "Wait for memory or reservations to free up, then submit a new request. Cede did not queue this request."
        }
    }
    .to_owned()
}

fn expired_memory_next_step(receipt: &Receipt) -> String {
    if let Some(advice) = static_refusal_advice(
        &receipt.memory,
        receipt.boundary.as_ref(),
        receipt.requested_bytes.get(),
    ) {
        format!("{advice} Cede removed the expired request from the queue.")
    } else {
        "Wait for memory or reservations to free up, then submit a new request. Cede removed the expired request from the queue."
            .to_owned()
    }
}

fn explain_deferred_memory_after_wait(receipt: &Receipt) -> (String, String) {
    if matches!(
        receipt.boundary,
        Some(Boundary {
            kind: BoundaryKind::InheritedCgroup,
            ..
        })
    ) {
        let summary = if let Some(static_limit) = receipt.static_refusal() {
            format!(
                "The command did not start. While the request waited, {} exceeded {}. Headroom was {}.",
                format_bytes(receipt.requested_bytes.get()),
                static_limit.phrase(),
                format_bytes(receipt.memory.headroom_bytes)
            )
        } else {
            format!(
                "The command did not start. While the request waited, the memory limit became smaller than {}. Headroom was {}.",
                format_bytes(receipt.requested_bytes.get()),
                format_bytes(receipt.memory.headroom_bytes)
            )
        };
        return (
            summary,
            format!(
                "{} Cede removed the request from the queue.",
                memory_refusal_next_step(receipt, true)
            ),
        );
    }
    let summary = if let Some(binding) = &receipt.memory.binding_limit {
        format!(
            "The command did not start. You requested {}. After the request left the queue, Cede checked the scope and found {} of headroom {}.",
            format_bytes(receipt.requested_bytes.get()),
            format_bytes(receipt.memory.headroom_bytes),
            binding.headroom_clause()
        )
    } else {
        format!(
            "The command did not start. You requested {}. After the request left the queue, Cede checked the scope and found {} of headroom.",
            format_bytes(receipt.requested_bytes.get()),
            format_bytes(receipt.memory.headroom_bytes)
        )
    };
    (summary, memory_refusal_next_step(receipt, true))
}

fn explain_deferred_memory(receipt: &Receipt) -> (String, String) {
    let vm_tail = receipt.memory.vm_tail(receipt.boundary.as_ref());
    let expired = receipt
        .wait
        .as_ref()
        .filter(|w| w.resolution == WaitResolution::Expired);
    if let Some(wait) = expired {
        let summary = if let Some(binding) = &receipt.memory.binding_limit {
            format!(
                "The command did not start. The wait deadline expired while waiting for {}. You requested {}. Headroom at expiry was {} {}.{vm_tail}",
                wait.reason.phrase(),
                format_bytes(receipt.requested_bytes.get()),
                format_bytes(receipt.memory.headroom_bytes),
                binding.headroom_clause()
            )
        } else {
            format!(
                "The command did not start. The wait deadline expired while waiting for {}. You requested {}. Headroom at expiry was {}.{vm_tail}",
                wait.reason.phrase(),
                format_bytes(receipt.requested_bytes.get()),
                format_bytes(receipt.memory.headroom_bytes)
            )
        };
        return (summary, expired_memory_next_step(receipt));
    }
    if receipt
        .wait
        .as_ref()
        .is_some_and(|w| w.resolution == WaitResolution::Deferred)
    {
        return explain_deferred_memory_after_wait(receipt);
    }
    let summary = match receipt.static_refusal() {
        Some(static_limit)
            if static_limit.kind == LimitKind::MemoryHigh
                || (receipt.memory.binding_limit.is_some()
                    && matches!(
                        static_limit.kind,
                        LimitKind::MemoryMax | LimitKind::HostMemory
                    )) =>
        {
            format!(
                "The command did not start. You requested {}, which exceeds {}. Headroom was {}.",
                format_bytes(receipt.requested_bytes.get()),
                static_limit.phrase(),
                format_bytes(receipt.memory.headroom_bytes)
            )
        }
        _ => {
            if let Some(binding) = &receipt.memory.binding_limit {
                format!(
                    "The command did not start. You requested {} when headroom was {} {}.{vm_tail}",
                    format_bytes(receipt.requested_bytes.get()),
                    format_bytes(receipt.memory.headroom_bytes),
                    binding.headroom_clause()
                )
            } else {
                format!(
                    "The command did not start. You requested {} when headroom was {}.{vm_tail}",
                    format_bytes(receipt.requested_bytes.get()),
                    format_bytes(receipt.memory.headroom_bytes)
                )
            }
        }
    };
    (summary, memory_refusal_next_step(receipt, false))
}

fn explain_deferred(receipt: &Receipt, reason: Reason) -> (String, String) {
    if receipt
        .wait
        .as_ref()
        .is_some_and(|w| w.resolution == WaitResolution::Aborted)
    {
        return (
            "The command did not start. Cede stopped waiting because the service stopped or could not recheck host capacity while the request was queued.".to_owned(),
            "Check whether cede serve is running with cede status, restart cede serve if it stopped, and submit a new request.".to_owned(),
        );
    }
    let expired = receipt
        .wait
        .as_ref()
        .filter(|w| w.resolution == WaitResolution::Expired);
    match reason {
        Reason::Memory => explain_deferred_memory(receipt),
        Reason::Busy => {
            if let Some(hold) = &receipt.hold {
                let tail = if expired.is_some() {
                    "Cede removed the expired request from the queue."
                } else {
                    "Cede did not queue this request."
                };
                (
                    hold.deferred_summary(expired.is_some()),
                    format!("{} {tail}", hold.advice()),
                )
            } else if let Some(wait) = expired {
                let next_step = if receipt.static_refusal().is_some() {
                    expired_memory_next_step(receipt)
                } else {
                    "Wait for active or earlier queued workloads to finish, then submit a new request. Cede removed the expired request from the queue.".to_owned()
                };
                (
                    format!(
                        "The command did not start. The wait deadline expired while waiting for {}.",
                        wait.reason.phrase()
                    ),
                    next_step,
                )
            } else if receipt.static_refusal().is_some() {
                (
                    "The command did not start. Cede had no free place to run it.".to_owned(),
                    memory_refusal_next_step(receipt, false),
                )
            } else {
                (
                    "The command did not start. Cede had no free place to run it.".to_owned(),
                    "Run cede status to see active jobs and the running limit, wait for active work to finish, then run the command again. Cede did not queue this request.".to_owned(),
                )
            }
        }
        Reason::Queue => {
            if expired.is_some() {
                (
                    "The command did not start. The wait deadline expired while waiting for an earlier queued request.".to_owned(),
                    "Wait for earlier queued workloads to finish, then submit a new request. Cede removed the expired request from the queue.".to_owned(),
                )
            } else {
                (
                    "The command did not start. An earlier queued request has priority in the queue.".to_owned(),
                    "Wait for earlier queued workloads to finish, or pass --wait to join the queue. Cede did not queue this request.".to_owned(),
                )
            }
        }
        Reason::Timeout => (
            "The command did not start. The wait deadline expired before Cede could admit the request.".to_owned(),
            "Submit a new request with a longer --wait deadline if you still need to run the command. Cede removed the expired request from the queue.".to_owned(),
        ),
        Reason::Aborted => (
            "The command did not start. Cede stopped waiting because the service stopped or could not recheck host capacity while the request was queued.".to_owned(),
            "Check whether cede serve is running with cede status, restart cede serve if it stopped, and submit a new request.".to_owned(),
        ),
    }
}

fn explain_launch_failed(receipt: &Receipt) -> (String, String) {
    if receipt.stopped_on_disconnect {
        return (
            "The command did not start. Cede stopped the request before launch because its client disconnected."
                .to_owned(),
            "Submit a new request if you still need to run the command.".to_owned(),
        );
    }
    if let Some(recheck) = &receipt.recheck_memory {
        let mut summary = if let Some(binding) = &recheck.binding_limit {
            format!(
                "Cede admitted the request, but a final memory recheck before launch found {} of headroom, bound by {}.",
                format_bytes(recheck.headroom_bytes),
                binding.phrase()
            )
        } else {
            format!(
                "Cede admitted the request, but a final memory recheck before launch found {} of headroom.",
                format_bytes(recheck.headroom_bytes)
            )
        };
        if recheck.reserved_bytes > 0 {
            summary.push_str(&format_recheck_reserved(recheck));
        }
        summary.push_str(&recheck.vm_tail(receipt.boundary.as_ref()));
        let next_step = static_refusal_advice(
            recheck,
            receipt.boundary.as_ref(),
            receipt.requested_bytes.get(),
        )
        .unwrap_or("Wait for memory or reservations to free up, then submit a new request.");
        (summary, next_step.to_owned())
    } else {
        (
            "Cede admitted the request, but it could not start the command.".to_owned(),
            "Check the executable path, permissions, working directory and scope setup before retrying."
                .to_owned(),
        )
    }
}

fn explain_live_uncollected(receipt: &Receipt, view: &LiveInfo) -> (String, String) {
    let can_cancel = view.permissions.contains(&ActionPermission::Cancel);
    let adopted = view.facts.adopted;
    let paused = view.paused == Some(true);
    let pause_note = if paused {
        " The memory guard paused it because the PC is short of memory."
    } else {
        ""
    };
    let req = format_bytes(receipt.requested_bytes.get());
    match view.state {
        WorkloadState::Starting => (
            format!("The command is starting with {req} requested.{pause_note}"),
            format!(
                "Run cede inspect {} again once the process starts.",
                receipt.id
            ),
        ),
        WorkloadState::Running if adopted => (
            format!(
                "Something from this job is still running after a service restart with {req} requested.{pause_note} Cede will record its exit status if it can."
            ),
            if can_cancel {
                format!(
                    "Wait and run cede inspect {} to read the result, or run cede cancel {} without --expect-pid or --expect-start-ticks.",
                    receipt.id, receipt.id
                )
            } else {
                format!("Wait for it to finish and run cede inspect {} to read the result.", receipt.id)
            },
        ),
        WorkloadState::CancelPending if adopted => (
            "Cancellation was requested for the adopted scope and Cede is waiting for it to empty."
                .to_owned(),
            format!("Wait for it to finish and run cede inspect {} to read the result.", receipt.id),
        ),
        WorkloadState::Running if paused => (
            format!("The command is running with {req} requested.{pause_note}"),
            if can_cancel {
                format!(
                    "Wait for memory pressure to fall so the guard can resume it, or run cede cancel {} to stop it.",
                    receipt.id
                )
            } else {
                format!(
                    "Wait for memory pressure to fall so the guard can resume it, then run cede inspect {} to read the result.",
                    receipt.id
                )
            },
        ),
        WorkloadState::Running => (
            format!("The command is running with {req} requested."),
            if can_cancel {
                format!(
                    "Wait for it to finish or run cede cancel {} to request termination.",
                    receipt.id
                )
            } else {
                format!(
                    "Wait for it to finish and run cede inspect {} to read the result.",
                    receipt.id
                )
            },
        ),
        WorkloadState::CancelPending => (
            "Cede is stopping the command or cleaning up what this job left running. Cede is waiting for the host to confirm exit."
                .to_owned(),
            format!(
                "Run cede inspect {} again until the service records the final outcome.",
                receipt.id
            ),
        ),
        _ if view.facts.confirmed_not_running => (
            SCOPE_GONE_MSG.to_owned(),
            "Check the command's work before you retry. Remove the receipt file from the state directory once you have checked it to clear it from status and doctor."
                .to_owned(),
        ),
        _ => (
            if view.stale {
                "This reading is stale. Cede has no final result and cannot confirm whether the command is still running. The result was lost if the service or launcher stopped before saving it."
                    .to_owned()
            } else {
                "Cede has no final result for this workload.".to_owned()
            },
            "Check local processes and the command's work before you retry.".to_owned(),
        ),
    }
}

fn explain_text(receipt: &Receipt, view: &LiveInfo) -> (String, String) {
    let can_cancel = view.permissions.contains(&ActionPermission::Cancel);
    match (&receipt.outcome, view.state) {
        (Outcome::Queued { .. }, _) | (_, WorkloadState::Queued) => {
            explain_queued(receipt, can_cancel, view.queue.as_ref())
        }
        (Outcome::Uncollected, _) => explain_live_uncollected(receipt, view),
        (Outcome::Deferred { reason }, _) => explain_deferred(receipt, *reason),
        (Outcome::Cancelled, _) if receipt.stopped_on_disconnect => (
            "The command did not start. Cede removed the queued request because its client disconnected."
                .to_owned(),
            "Submit a new request if you still need to run the command.".to_owned(),
        ),
        (Outcome::Cancelled, _) => (
            "The command did not start. Cede cancelled the queued request before it started."
                .to_owned(),
            "Submit a new request if you still need to run the command.".to_owned(),
        ),
        (Outcome::LaunchFailed, _) => explain_launch_failed(receipt),
        (Outcome::Exited { code: 0 }, _) => (
            "The command ran and exited with status 0.".to_owned(),
            "The command succeeded.".to_owned(),
        ),
        (Outcome::Exited { code }, _) => (
            format!("The command ran and exited with status {code}."),
            "Inspect the command output and exit code before retrying.".to_owned(),
        ),
        (Outcome::Signaled { signal }, _) => (
            format!("Signal {signal} ended the command. Cede does not know why."),
            "Check system logs and workload output before retrying.".to_owned(),
        ),
    }
}

impl ExplainReport {
    fn fmt_limits(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let live_limits = self.state.is_live() && !self.stale;
        if let Some(boundary) = &self.boundary {
            writeln!(
                f,
                "The workload boundary cgroup is {}.",
                boundary.cgroup.escape_default()
            )?;
        }
        for group in &self.enforced_limits {
            if live_limits {
                writeln!(
                    f,
                    "Live enforced limit on {} is {} with {}.",
                    group.path.escape_default(),
                    format_group_limit_spec(group),
                    format_group_use(group, "")
                )?;
            } else {
                writeln!(
                    f,
                    "Check-time limit on {} was {} with {}.",
                    group.path.escape_default(),
                    format_group_limit_spec(group),
                    format_group_use(group, "")
                )?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for ExplainReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
        writeln!(
            f,
            "Workload {} on {} for user ID {} has state {}.",
            self.id,
            self.host.escape_default(),
            self.actor,
            self.state.label()
        )?;
        writeln!(f, "{}", self.summary)?;
        writeln!(f, "{}", self.next_step)?;
        writeln!(
            f,
            "The workload requested {}. Check-time headroom was {}.",
            format_bytes(self.requested_bytes.get()),
            format_bytes(self.headroom_bytes)
        )?;
        if let Some(binding) = &self.binding_limit {
            if self.state == WorkloadState::Queued {
                writeln!(
                    f,
                    "The binding limit at the last check was {}.",
                    binding.phrase()
                )?;
            } else {
                writeln!(f, "The check-time binding limit was {}.", binding.phrase())?;
            }
        }
        if let Some(static_limit) = &self.static_limit
            && Some(static_limit) != self.binding_limit.as_ref()
        {
            writeln!(
                f,
                "The check-time idle limit was {}.",
                static_limit.phrase()
            )?;
        }
        if self.reserved_bytes > 0 {
            writeln!(
                f,
                "{}",
                format_held_back(
                    self.reserved_bytes,
                    self.reserved_used_bytes,
                    " at the check"
                )
            )?;
        }
        if let Some(vm) = self.vms.as_deref()
            && let Some(msg) = vm.uncounted_sentence()
        {
            writeln!(f, "{msg}")?;
        }
        writeln!(
            f,
            "Cede checked memory at {}. Cede observed this state at {}. Stale is {}. Permitted actions are {}.",
            format_timestamp(self.sampled_at_unix_ms, now_ms),
            format_timestamp(self.observed_at_unix_ms, now_ms),
            self.stale,
            format_permissions(&self.permissions)
        )?;
        if let Some(q) = &self.queue {
            writeln!(
                f,
                "Cede queued this request at {}. It is currently at queue position {} waiting for {}. The wait deadline expires at {}.",
                format_timestamp(q.queued_at_unix_ms, now_ms),
                q.queue_position,
                HoldRecord::wait_phrase(q.reason, q.hold.as_ref()),
                format_timestamp(q.deadline_unix_ms, now_ms)
            )?;
        }
        if let Some(w) = &self.wait {
            let waited_ms = w.ended_at_unix_ms.saturating_sub(w.queued_at_unix_ms);
            let resolution = match w.resolution {
                WaitResolution::Admitted => "admitted",
                WaitResolution::Deferred => "deferred",
                WaitResolution::Expired => "expired",
                WaitResolution::Cancelled => "cancelled",
                WaitResolution::Aborted => "aborted",
            };
            writeln!(
                f,
                "Cede queued this request at {} with a deadline of {}. The wait ended as {} after {} waiting for {}.",
                format_timestamp(w.queued_at_unix_ms, now_ms),
                format_timestamp(w.deadline_unix_ms, now_ms),
                resolution,
                format_wait_ms(waited_ms),
                HoldRecord::wait_phrase(w.reason, self.hold.as_ref())
            )?;
        }
        if let Some(sentence) = self.guard.and_then(GuardRecord::pause_sentence) {
            writeln!(f, "{sentence}")?;
        }
        self.fmt_limits(f)
    }
}

#[cfg(target_os = "linux")]
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CancelReport {
    pub id: Uuid,
    pub host: String,
    pub actor: u32,
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub state: WorkloadState,
    #[serde(default, skip_serializing_if = "is_false")]
    pub adopted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already_pending: Option<bool>,
    pub permissions: Vec<ActionPermission>,
    pub enforced_limits: Vec<GroupLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ticks: Option<u64>,
}

#[cfg(target_os = "linux")]
impl fmt::Display for CancelReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
        if self.state == WorkloadState::CancelPending && self.already_pending == Some(true) {
            let h = self.host.escape_default();
            writeln!(
                f,
                "Cede was already stopping or cleaning up workload {} on {h} for user ID {}.",
                self.id, self.actor
            )?;
            writeln!(
                f,
                "Cede is waiting for the host to confirm exit. No signal was sent by this request."
            )?;
        } else if let (Some(pid), Some(start_time_ticks)) = (self.pid, self.start_time_ticks) {
            writeln!(
                f,
                "Cancellation is pending for workload {} on {} for user ID {}.",
                self.id,
                self.host.escape_default(),
                self.actor
            )?;
            writeln!(
                f,
                "Cede signalled process {} with start time {} ticks at {}.",
                pid,
                start_time_ticks,
                format_timestamp(self.observed_at_unix_ms, now_ms)
            )?;
        } else if self.state == WorkloadState::CancelPending {
            let timestamp = format_timestamp(self.observed_at_unix_ms, now_ms);
            writeln!(
                f,
                "Cancellation is pending for workload {} on {} for user ID {}.",
                self.id,
                self.host.escape_default(),
                self.actor
            )?;
            writeln!(
                f,
                "Cede sent SIGTERM to the adopted workload scope at {timestamp}."
            )?;
        } else {
            writeln!(
                f,
                "Cede cancelled queued workload {} on {} for user ID {}. The command never started.",
                self.id,
                self.host.escape_default(),
                self.actor
            )?;
            writeln!(
                f,
                "Cede removed it from the queue at {}.",
                format_timestamp(self.observed_at_unix_ms, now_ms)
            )?;
        }
        writeln!(
            f,
            "State is {}. Stale is {}. Permitted actions are {}.",
            self.state.label(),
            self.stale,
            format_permissions(&self.permissions)
        )?;
        for group in &self.enforced_limits {
            if self.stale {
                writeln!(
                    f,
                    "Check-time limit on {} was {} with {}.",
                    group.path.escape_default(),
                    format_group_limit_spec(group),
                    format_group_use(group, "")
                )?;
            } else {
                writeln!(
                    f,
                    "Live enforced limit on {} is {} with {}.",
                    group.path.escape_default(),
                    format_group_limit_spec(group),
                    format_group_use(group, "")
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[derive(Serialize, Debug, Clone)]
pub struct PauseReport {
    pub host: String,
    pub actor: u32,
    pub observed_at_unix_ms: u64,
    pub paused: bool,
    pub changed: bool,
    pub service_state: ServiceHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_at_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(target_os = "linux")]
impl fmt::Display for PauseReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (h, a, now) = (self.host.escape_default(), self.actor, now_unix_ms().ok());
        let tail = if self.changed {
            ""
        } else {
            " Nothing changed."
        };
        let running = self.service_state == ServiceHealth::Running;
        match (self.paused, self.paused_at_unix_ms) {
            (true, Some(ts)) => {
                let verb = if self.changed { "are" } else { "were already" };
                let when = format_timestamp(ts, now);
                let extra = if !self.changed {
                    tail
                } else if running {
                    " Running jobs carry on."
                } else {
                    ""
                };
                write!(
                    f,
                    "New jobs {verb} paused on {h} for user ID {a} since {when}.{extra} Run cede resume to allow new jobs."
                )
            }
            (true, None) => {
                let d = self
                    .error
                    .as_deref()
                    .map_or(String::new(), |e| format!(" {}", sanitize_terminal_text(e)));
                write!(
                    f,
                    "New jobs are already paused on {h} for user ID {a} because the pause file could not be read.{d}{tail} Run cede resume to clear it and allow new jobs."
                )
            }
            (false, _) if self.changed => {
                let live = if running {
                    " Waiting jobs can start again unless something else holds them."
                } else {
                    ""
                };
                write!(f, "New jobs are resumed on {h} for user ID {a}.{live}")
            }
            (false, _) => write!(f, "New jobs are not paused on {h} for user ID {a}.{tail}"),
        }?;
        match self.service_state {
            ServiceHealth::Stopped => write!(
                f,
                " The Cede service is not running. Start cede serve before submitting --service jobs."
            ),
            ServiceHealth::Unreachable => write!(
                f,
                " The Cede service is unreachable. Run cede doctor or restart cede serve before submitting --service jobs."
            ),
            ServiceHealth::Running | ServiceHealth::Unsupported => Ok(()),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct DoctorReport {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<u32>,
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub platform: String,
    pub state_dir: String,
    pub state_dir_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    pub memory_controller_ok: bool,
    pub swap_controller_ok: bool,
    pub systemd_user_ok: bool,
    pub service_state: ServiceHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardHealth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_group: Option<WorkGroupReport>,
    pub enforced_limits: Vec<GroupLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<HoldRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_checks: Option<HostChecks>,
    pub receipt_scan_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_scan_error: Option<String>,
    pub unresolved_receipts: Vec<Uuid>,
    pub permissions: Vec<ActionPermission>,
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
        if let Some(actor) = self.actor {
            writeln!(
                f,
                "Cede checked {} for user ID {actor} on {}.",
                self.host.escape_default(),
                self.platform
            )?;
        } else {
            writeln!(
                f,
                "Cede checked {} on {}.",
                self.host.escape_default(),
                self.platform
            )?;
        }
        writeln!(
            f,
            "Observation time is {}. Service state is {}. Stale is {}.",
            format_timestamp(self.observed_at_unix_ms, now_ms),
            self.service_state.label(),
            self.stale
        )?;
        writeln!(
            f,
            "State directory {} ready is {}. Memory controller ready is {}. Swap controller ready is {}. User systemd ready is {}.",
            self.state_dir.escape_default(),
            self.state_dir_ok,
            self.memory_controller_ok,
            self.swap_controller_ok,
            self.systemd_user_ok
        )?;
        if let Some(cgroup) = &self.cgroup {
            writeln!(f, "Current cgroup is {}.", cgroup.escape_default())?;
        }
        if let Some(group) = &self.work_group {
            writeln!(f, "{group}")?;
        }
        if let Some(guard) = &self.guard {
            guard.fmt_line(f)?;
        }
        if let Some(pause) = &self.pause {
            writeln!(f, "{}", pause.sentence(true))?;
        }
        if let Some(checks) = &self.host_checks {
            checks.fmt_lines(f, true)?;
        }
        if !self.receipt_scan_ok {
            let detail = self
                .receipt_scan_error
                .as_deref()
                .unwrap_or("Check the state directory.");
            let detail = sanitize_terminal_text(detail);
            writeln!(f, "Cede could not scan all saved receipts. {detail}")?;
        }
        writeln!(
            f,
            "Unresolved receipts count is {}. Permitted actions are {}.",
            self.unresolved_receipts.len(),
            format_permissions(&self.permissions)
        )?;
        for id in &self.unresolved_receipts {
            writeln!(f, "Unresolved receipt ID is {id}.")?;
        }
        for group in &self.enforced_limits {
            writeln!(
                f,
                "Enforced limit on {} is {} with {}.",
                group.path.escape_default(),
                format_group_limit_spec(group),
                format_group_use(group, "")
            )?;
        }
        Ok(())
    }
}

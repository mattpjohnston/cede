//! Shared CLI and JSON views for doctor, status, inspect, explain and cancel.
use crate::receipt::{
    Boundary, GroupLimit, Outcome, Reason, Receipt, ReceiptScan, WaitReason, WaitRecord,
    WaitResolution, format_bytes, format_timestamp, format_wait_ms, now_unix_ms,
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
pub struct QueueWaitView {
    pub reason: WaitReason,
    pub queued_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    pub wait_ms: u64,
    pub queue_position: usize,
    pub sampled_at_unix_ms: u64,
    pub headroom_bytes: u64,
    pub reserved_bytes: u64,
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

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LiveInfo {
    pub actor: u32,
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub state: WorkloadState,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<LiveInfo>,
    #[serde(skip)]
    saved_on_disk: bool,
}

impl InspectOutput {
    pub fn from_receipt(receipt: Receipt, live: Option<WorkloadView>) -> Self {
        Self::build(receipt, live, true)
    }

    #[cfg(target_os = "linux")]
    pub fn from_live_snapshot(receipt: Receipt, live: WorkloadView) -> Self {
        Self::build(receipt, Some(live), false)
    }

    fn build(receipt: Receipt, live: Option<WorkloadView>, saved_on_disk: bool) -> Self {
        let view = if let Some(active) = live {
            Some(LiveInfo {
                actor: active.actor,
                observed_at_unix_ms: active.observed_at_unix_ms,
                stale: active.stale,
                state: active.state,
                permissions: active.permissions,
                pid: active.pid,
                start_time_ticks: active.start_time_ticks,
                queue: active.queue,
                enforced_limits: active.enforced_limits,
            })
        } else if receipt.schema >= 3 {
            let state = WorkloadState::from_outcome(&receipt.outcome);
            let is_stale = state == WorkloadState::Unknown;
            Some(LiveInfo {
                actor: receipt.uid,
                observed_at_unix_ms: receipt.recorded_at_unix_ms,
                stale: is_stale,
                state,
                permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
                pid: None,
                start_time_ticks: None,
                queue: None,
                enforced_limits: receipt.memory.limits.clone(),
            })
        } else {
            None
        };
        Self {
            receipt,
            view,
            saved_on_disk,
        }
    }
}

impl fmt::Display for InspectOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
        self.receipt.fmt_display(f, self.saved_on_disk)?;
        if let Some(view) = &self.view {
            write!(
                f,
                "\nThe workload state is {}. The actor user ID is {}. Cede observed this state at {}.",
                view.state.label(),
                view.actor,
                format_timestamp(view.observed_at_unix_ms, now_ms)
            )?;
            if view.stale {
                if !self.saved_on_disk && view.state.is_final() {
                    write!(
                        f,
                        "\nThis reading is stale. Cede is still saving the final receipt to disk."
                    )?;
                } else if view.state == WorkloadState::Unknown {
                    write!(
                        f,
                        "\nThis reading is stale. Cede could not confirm live status with the service."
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
            if let (Some(pid), Some(start)) = (view.pid, view.start_time_ticks) {
                write!(
                    f,
                    "\nThe live process ID is {pid} with start time {start} ticks."
                )?;
            }
            if let Some(q) = &view.queue {
                write!(
                    f,
                    "\nThis request is queued at position {} waiting for {}. The wait deadline is {}.",
                    q.queue_position,
                    q.reason.phrase(),
                    format_timestamp(q.deadline_unix_ms, now_ms)
                )?;
            }
            if !view.enforced_limits.is_empty() && !view.stale && view.state.is_live() {
                for group in &view.enforced_limits {
                    write!(
                        f,
                        "\nLive enforced limit on {} is {} with {} in use.",
                        group.path.escape_default(),
                        format_bytes(group.max_bytes),
                        format_bytes(group.current_bytes)
                    )?;
                }
            }
            write!(
                f,
                "\nPermitted actions are {}.",
                format_permissions(&view.permissions)
            )?;
        }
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
    pub permissions: Vec<ActionPermission>,
    pub requested_bytes: NonZeroU64,
    pub enforced_limits: Vec<GroupLimit>,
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
}

impl WorkloadView {
    pub fn from_receipt(saved: Receipt) -> Self {
        let state = WorkloadState::from_outcome(&saved.outcome);
        let is_stale = state == WorkloadState::Unknown;
        Self {
            id: saved.id,
            host: saved.host,
            actor: saved.uid,
            observed_at_unix_ms: saved.recorded_at_unix_ms,
            stale: is_stale,
            state,
            permissions: vec![ActionPermission::Inspect, ActionPermission::Explain],
            requested_bytes: saved.requested_bytes,
            enforced_limits: saved.memory.limits,
            boundary: saved.boundary,
            pid: None,
            start_time_ticks: None,
            queue: None,
            wait: saved.wait,
            outcome: Some(saved.outcome),
        }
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
    pub enforced_limits: Vec<GroupLimit>,
    pub total_reserved_bytes: Option<u64>,
    pub receipt_scan_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_scan_error: Option<String>,
    pub permissions: Vec<ActionPermission>,
    pub workloads: Vec<WorkloadView>,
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
    ) -> Self {
        let workloads = scan
            .unresolved
            .into_iter()
            .map(WorkloadView::from_receipt)
            .collect();
        let recent = recent_limit.map(|limit| {
            scan.resolved
                .into_iter()
                .take(limit)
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
            enforced_limits: Vec::new(),
            total_reserved_bytes,
            receipt_scan_ok: scan.ok,
            receipt_scan_error: scan.error,
            permissions: vec![
                ActionPermission::Doctor,
                ActionPermission::Status,
                ActionPermission::Inspect,
                ActionPermission::Explain,
            ],
            workloads,
            recent,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn attach_recent(&mut self, scan: ReceiptScan, limit: usize) {
        if !scan.ok {
            self.receipt_scan_ok = false;
            if self.receipt_scan_error.is_none() {
                self.receipt_scan_error = scan.error;
            }
        }
        let recent = scan
            .resolved
            .into_iter()
            .filter(|saved| !self.workloads.iter().any(|w| w.id == saved.id))
            .take(limit)
            .map(WorkloadView::from_receipt)
            .collect();
        self.recent = Some(recent);
    }
}

fn fmt_workload_outcome(
    f: &mut fmt::Formatter<'_>,
    outcome: &Outcome,
    wait: Option<&WaitRecord>,
) -> fmt::Result {
    match outcome {
        Outcome::Queued { reason } => write!(
            f,
            "\nOutcome is queued waiting for {}. The command has not started.",
            reason.phrase()
        ),
        Outcome::Deferred {
            reason: Reason::Memory,
        } => {
            if wait.is_some_and(|w| w.resolution == WaitResolution::Expired) {
                write!(
                    f,
                    "\nOutcome is deferred because the wait deadline expired while waiting for memory. The command did not start."
                )
            } else if wait.is_some_and(|w| w.resolution == WaitResolution::Deferred) {
                write!(
                    f,
                    "\nOutcome is deferred because memory was insufficient at launch after waiting. The command did not start."
                )
            } else {
                write!(
                    f,
                    "\nOutcome is deferred because of memory. The command did not start."
                )
            }
        }
        Outcome::Deferred {
            reason: Reason::Busy,
        } => {
            if let Some(w) = wait.filter(|w| w.resolution == WaitResolution::Expired) {
                write!(
                    f,
                    "\nOutcome is deferred because the wait deadline expired while waiting for {}. The command did not start.",
                    w.reason.phrase()
                )
            } else {
                write!(
                    f,
                    "\nOutcome is deferred because another request held the slot. The command did not start."
                )
            }
        }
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
            "\nOutcome is deferred because Cede could not recheck host capacity while the request waited. The command did not start."
        ),
        Outcome::Cancelled => write!(
            f,
            "\nOutcome is cancelled. Cede removed the queued request before it started."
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
    }
    if let Some(q) = &w.queue {
        write!(
            f,
            "\nThis request is queued at position {} waiting for {}. The wait deadline is {}. Headroom at the last check was {}.",
            q.queue_position,
            q.reason.phrase(),
            format_timestamp(q.deadline_unix_ms, now_ms),
            format_bytes(q.headroom_bytes)
        )?;
    }
    if let Some(outcome) = &w.outcome {
        fmt_workload_outcome(f, outcome, w.wait.as_ref())?;
    }
    let live_limits = w.state.is_live() && !w.stale;
    for group in &w.enforced_limits {
        if live_limits {
            write!(
                f,
                "\nEnforced workload limit on {} is {} with {} in use.",
                group.path.escape_default(),
                format_bytes(group.max_bytes),
                format_bytes(group.current_bytes)
            )?;
        } else {
            write!(
                f,
                "\nCheck-time workload limit on {} was {} with {} in use.",
                group.path.escape_default(),
                format_bytes(group.max_bytes),
                format_bytes(group.current_bytes)
            )?;
        }
    }
    if w.stale {
        write!(f, "\nThis workload reading is stale.")?;
    }
    Ok(())
}

impl fmt::Display for StatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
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
        if self.stale {
            let reason = match self.service_state {
                ServiceHealth::Unreachable => "The Cede service is unreachable.",
                ServiceHealth::Stopped => "The Cede service is not running.",
                ServiceHealth::Unsupported => "The Cede service is not supported on this platform.",
                ServiceHealth::Running => "The Cede service did not answer.",
            };
            writeln!(f, "This reading is stale. {reason}")?;
        }
        if let Some(cgroup) = &self.service_cgroup {
            writeln!(f, "The service cgroup is {}.", cgroup.escape_default())?;
        }
        writeln!(
            f,
            "Permitted actions are {}.",
            format_permissions(&self.permissions)
        )?;
        for group in &self.enforced_limits {
            writeln!(
                f,
                "Enforced service limit on {} is {} with {} in use.",
                group.path.escape_default(),
                format_bytes(group.max_bytes),
                format_bytes(group.current_bytes)
            )?;
        }
        if !self.receipt_scan_ok {
            let detail = self
                .receipt_scan_error
                .as_deref()
                .unwrap_or("Check the state directory.");
            writeln!(f, "Cede could not scan all saved receipts. {detail}")?;
        }
        if self.workloads.is_empty() {
            if !self.receipt_scan_ok {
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
    pub permissions: Vec<ActionPermission>,
    pub requested_bytes: NonZeroU64,
    pub headroom_bytes: u64,
    pub reserved_bytes: u64,
    pub enforced_limits: Vec<GroupLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<Boundary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<QueueWaitView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<WaitRecord>,
    pub outcome: Outcome,
    pub summary: String,
    pub next_step: String,
}

impl ExplainReport {
    pub fn from_inspect(output: &InspectOutput) -> Self {
        let receipt = &output.receipt;
        let (actor, observed_at_unix_ms, is_stale, state, permissions, enforced_limits, queue) =
            if let Some(view) = &output.view {
                (
                    view.actor,
                    view.observed_at_unix_ms,
                    view.stale,
                    view.state,
                    view.permissions.clone(),
                    view.enforced_limits.clone(),
                    view.queue.clone(),
                )
            } else {
                let state = WorkloadState::from_outcome(&receipt.outcome);
                let is_stale = state == WorkloadState::Unknown;
                (
                    receipt.uid,
                    receipt.recorded_at_unix_ms,
                    is_stale,
                    state,
                    vec![ActionPermission::Inspect, ActionPermission::Explain],
                    receipt.memory.limits.clone(),
                    None,
                )
            };
        let can_cancel = permissions.contains(&ActionPermission::Cancel);
        let (summary, next_step) =
            explain_text(receipt, state, is_stale, can_cancel, queue.as_ref());
        let (sampled_at_unix_ms, headroom_bytes, reserved_bytes) = if let Some(q) = &queue {
            (q.sampled_at_unix_ms, q.headroom_bytes, q.reserved_bytes)
        } else {
            (
                receipt.sampled_at_unix_ms,
                receipt.memory.headroom_bytes,
                receipt.memory.reserved_bytes,
            )
        };
        Self {
            id: receipt.id,
            host: receipt.host.clone(),
            actor,
            sampled_at_unix_ms,
            observed_at_unix_ms,
            stale: is_stale,
            state,
            permissions,
            requested_bytes: receipt.requested_bytes,
            headroom_bytes,
            reserved_bytes,
            enforced_limits,
            boundary: receipt.boundary.clone(),
            queue,
            wait: receipt.wait.clone(),
            outcome: receipt.outcome.clone(),
            summary,
            next_step,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StaticRefusal {
    CgroupLimit,
    HostReserve,
}

fn static_refusal(receipt: &Receipt) -> Option<StaticRefusal> {
    let requested = receipt.requested_bytes.get();
    if requested > receipt.memory.inherited_limit
        || receipt
            .memory
            .limits
            .iter()
            .any(|limit| requested > limit.max_bytes)
        || receipt.boundary.as_ref().is_some_and(|b| {
            b.requested_limit_bytes
                .is_some_and(|limit| requested > limit.get())
        })
    {
        return Some(StaticRefusal::CgroupLimit);
    }
    if receipt.memory.total_memory_bytes.is_some_and(|total| {
        !cede::StaticLimits {
            total_memory_bytes: total,
            reserve_bytes: receipt.memory.reserve_bytes,
            ceiling_bytes: receipt.memory.inherited_limit,
        }
        .can_ever_fit(receipt.requested_bytes)
    }) {
        return Some(StaticRefusal::HostReserve);
    }
    None
}

fn explain_queued(
    receipt: &Receipt,
    can_cancel: bool,
    queue: Option<&QueueWaitView>,
) -> (String, String) {
    let summary = if let Some(q) = queue {
        let req = format_bytes(receipt.requested_bytes.get());
        let headroom = format_bytes(q.headroom_bytes);
        match q.reason {
            WaitReason::Memory => format!(
                "The command has not started. It is queued at position {} waiting for memory because you requested {req} when headroom was {headroom}.",
                q.queue_position
            ),
            WaitReason::Busy => format!(
                "The command has not started. It is queued at position {} waiting for another request holding the slot. You requested {req} and headroom was {headroom}.",
                q.queue_position
            ),
            WaitReason::Queue => format!(
                "The command has not started. It is queued at position {} waiting for an earlier queued request. You requested {req} and headroom was {headroom}.",
                q.queue_position
            ),
        }
    } else {
        format!(
            "The command has not started. It is queued waiting for {}.",
            match receipt.outcome {
                Outcome::Queued { reason } => reason.phrase(),
                _ => "capacity",
            }
        )
    };
    let next_step = if can_cancel {
        format!(
            "Wait for capacity to return or run cede cancel {} to remove it from the queue before it starts. User ID {} with the service authorization token can cancel it.",
            receipt.id, receipt.uid
        )
    } else {
        format!(
            "Wait for capacity to return and run cede inspect {} to read the result. User ID {} with the service authorization token can cancel it.",
            receipt.id, receipt.uid
        )
    };
    (summary, next_step)
}

fn memory_refusal_next_step(receipt: &Receipt, deferred_after_wait: bool) -> String {
    match (static_refusal(receipt), deferred_after_wait) {
        (Some(StaticRefusal::CgroupLimit), true) => {
            "Lower --need-mib or raise the memory limit before submitting a new request."
        }
        (Some(StaticRefusal::HostReserve), true) => {
            "Lower --need-mib or run on a host with more memory before submitting a new request."
        }
        (None, true) => {
            "Lower --need-mib or raise --limit-mib to leave room for scope overhead, or wait for memory to free up before submitting a new request."
        }
        (Some(StaticRefusal::CgroupLimit), false) => {
            "Lower --need-mib or raise the memory limit before submitting a new request. Cede did not queue this request."
        }
        (Some(StaticRefusal::HostReserve), false) => {
            "Lower --need-mib or run on a host with more memory before submitting a new request. Cede did not queue this request."
        }
        (None, false) => {
            "Wait for memory or reservations to free up, then submit a new request. Cede did not queue this request."
        }
    }
    .to_owned()
}

fn explain_deferred(receipt: &Receipt, reason: Reason) -> (String, String) {
    if receipt
        .wait
        .as_ref()
        .is_some_and(|w| w.resolution == WaitResolution::Aborted)
    {
        return (
            "The command did not start. Cede stopped waiting because it could not recheck host capacity while the request was queued.".to_owned(),
            "Run cede doctor to check the host cgroup limits and state directory before submitting a new request.".to_owned(),
        );
    }
    let expired = receipt
        .wait
        .as_ref()
        .filter(|w| w.resolution == WaitResolution::Expired);
    match reason {
        Reason::Memory => {
            if let Some(wait) = expired {
                (
                    format!(
                        "The command did not start. The wait deadline expired while waiting for {}. You requested {} when headroom was {}.",
                        wait.reason.phrase(),
                        format_bytes(receipt.requested_bytes.get()),
                        format_bytes(receipt.memory.headroom_bytes)
                    ),
                    "Wait for memory or reservations to free up, then submit a new request. Cede removed the expired request from the queue.".to_owned(),
                )
            } else if receipt
                .wait
                .as_ref()
                .is_some_and(|w| w.resolution == WaitResolution::Deferred)
            {
                (
                    format!(
                        "The command did not start. The request waited in the queue for {}, then scope verification found {} of headroom.",
                        format_bytes(receipt.requested_bytes.get()),
                        format_bytes(receipt.memory.headroom_bytes)
                    ),
                    memory_refusal_next_step(receipt, true),
                )
            } else {
                (
                    format!(
                        "The command did not start. You requested {} when headroom was {}.",
                        format_bytes(receipt.requested_bytes.get()),
                        format_bytes(receipt.memory.headroom_bytes)
                    ),
                    memory_refusal_next_step(receipt, false),
                )
            }
        }
        Reason::Busy => {
            if let Some(wait) = expired {
                (
                    format!(
                        "The command did not start. The wait deadline expired while waiting for {}.",
                        wait.reason.phrase()
                    ),
                    "Wait for active or earlier queued workloads to finish, then submit a new request. Cede removed the expired request from the queue.".to_owned(),
                )
            } else {
                (
                    "The command did not start. Another request held the slot.".to_owned(),
                    "Wait for the active request to exit, then run the command again. Cede did not queue this request.".to_owned(),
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
            "The command did not start. Cede stopped waiting because it could not recheck host capacity while the request was queued.".to_owned(),
            "Run cede doctor to check the host cgroup limits and state directory before submitting a new request.".to_owned(),
        ),
    }
}

fn explain_text(
    receipt: &Receipt,
    state: WorkloadState,
    is_stale: bool,
    can_cancel: bool,
    queue: Option<&QueueWaitView>,
) -> (String, String) {
    match (&receipt.outcome, state) {
        (Outcome::Queued { .. }, _) | (_, WorkloadState::Queued) => {
            explain_queued(receipt, can_cancel, queue)
        }
        (Outcome::Uncollected, WorkloadState::Starting) => (
            format!(
                "The command is starting with {} requested.",
                format_bytes(receipt.requested_bytes.get())
            ),
            format!(
                "Run cede inspect {} again once the process starts.",
                receipt.id
            ),
        ),
        (Outcome::Uncollected, WorkloadState::Running) => (
            format!(
                "The command is running with {} requested.",
                format_bytes(receipt.requested_bytes.get())
            ),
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
        (Outcome::Uncollected, WorkloadState::CancelPending) => (
            "Cede sent SIGTERM to the verified process and is waiting for the host to confirm exit."
                .to_owned(),
            format!(
                "Run cede inspect {} again until the service records the final outcome.",
                receipt.id
            ),
        ),
        (Outcome::Uncollected, _) => (
            if is_stale {
                "This reading is stale. Cede has no final result and cannot confirm whether the command is still running.".to_owned()
            } else {
                "Cede has no final result for this workload.".to_owned()
            },
            "Check local processes and files before you retry the command.".to_owned(),
        ),
        (Outcome::Deferred { reason }, _) => explain_deferred(receipt, *reason),
        (Outcome::Cancelled, _) => (
            "The command did not start. Cede cancelled the queued request before it started."
                .to_owned(),
            "Submit a new request if you still need to run the command.".to_owned(),
        ),
        (Outcome::LaunchFailed, _) => (
            "Cede admitted the request, but it could not start the command.".to_owned(),
            "Check the executable path, permissions, working directory and scope setup before retrying."
                .to_owned(),
        ),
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
        if self.reserved_bytes > 0 {
            writeln!(
                f,
                "Cede subtracted {} for competing reservations at the check.",
                format_bytes(self.reserved_bytes)
            )?;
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
                q.reason.phrase(),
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
                w.reason.phrase()
            )?;
        }
        if let Some(boundary) = &self.boundary {
            writeln!(
                f,
                "The workload boundary cgroup is {}.",
                boundary.cgroup.escape_default()
            )?;
        }
        let live_limits = self.state.is_live() && !self.stale;
        for group in &self.enforced_limits {
            if live_limits {
                writeln!(
                    f,
                    "Live enforced limit on {} is {} with {} in use.",
                    group.path.escape_default(),
                    format_bytes(group.max_bytes),
                    format_bytes(group.current_bytes)
                )?;
            } else {
                writeln!(
                    f,
                    "Check-time limit on {} was {} with {} in use.",
                    group.path.escape_default(),
                    format_bytes(group.max_bytes),
                    format_bytes(group.current_bytes)
                )?;
            }
        }
        Ok(())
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
        if let (Some(pid), Some(start_time_ticks)) = (self.pid, self.start_time_ticks) {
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
                    "Check-time limit on {} was {} with {} in use.",
                    group.path.escape_default(),
                    format_bytes(group.max_bytes),
                    format_bytes(group.current_bytes)
                )?;
            } else {
                writeln!(
                    f,
                    "Live enforced limit on {} is {} with {} in use.",
                    group.path.escape_default(),
                    format_bytes(group.max_bytes),
                    format_bytes(group.current_bytes)
                )?;
            }
        }
        Ok(())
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
    pub enforced_limits: Vec<GroupLimit>,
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
        if !self.receipt_scan_ok {
            let detail = self
                .receipt_scan_error
                .as_deref()
                .unwrap_or("Check the state directory.");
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
                "Enforced limit on {} is {} with {} in use.",
                group.path.escape_default(),
                format_bytes(group.max_bytes),
                format_bytes(group.current_bytes)
            )?;
        }
        Ok(())
    }
}

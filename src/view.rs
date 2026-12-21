//! Shared CLI and JSON views for doctor, status, inspect, explain and cancel.
use crate::receipt::{
    Boundary, GroupLimit, Outcome, Reason, Receipt, ReceiptScan, format_bytes, format_timestamp,
    now_unix_ms,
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
    Starting,
    Running,
    CancelPending,
    Deferred,
    LaunchFailed,
    Completed,
    Unknown,
}

impl WorkloadState {
    pub fn from_outcome(outcome: &Outcome) -> Self {
        match outcome {
            Outcome::Uncollected => Self::Unknown,
            Outcome::Deferred { .. } => Self::Deferred,
            Outcome::LaunchFailed => Self::LaunchFailed,
            Outcome::Exited { .. } | Outcome::Signaled { .. } => Self::Completed,
        }
    }

    pub fn is_live(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::CancelPending)
    }

    pub fn is_final(self) -> bool {
        matches!(self, Self::Deferred | Self::LaunchFailed | Self::Completed)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::CancelPending => "cancel_pending",
            Self::Deferred => "deferred",
            Self::LaunchFailed => "launch_failed",
            Self::Completed => "completed",
            Self::Unknown => "unknown",
        }
    }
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforced_limits: Vec<GroupLimit>,
}

#[derive(Serialize)]
pub struct InspectOutput {
    #[serde(flatten)]
    pub receipt: Receipt,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<LiveInfo>,
}

impl InspectOutput {
    pub fn from_receipt(receipt: Receipt, live: Option<WorkloadView>) -> Self {
        let view = if let Some(active) = live {
            Some(LiveInfo {
                actor: active.actor,
                observed_at_unix_ms: active.observed_at_unix_ms,
                stale: active.stale,
                state: active.state,
                permissions: active.permissions,
                pid: active.pid,
                start_time_ticks: active.start_time_ticks,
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
                enforced_limits: receipt.memory.limits.clone(),
            })
        } else {
            None
        };
        Self { receipt, view }
    }
}

impl fmt::Display for InspectOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
        write!(f, "{}", self.receipt)?;
        if let Some(view) = &self.view {
            write!(
                f,
                "\nThe workload state is {}. The actor user ID is {}. Cede observed this state at {}.",
                view.state.label(),
                view.actor,
                format_timestamp(view.observed_at_unix_ms, now_ms)
            )?;
            if view.stale {
                if view.state == WorkloadState::Unknown {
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
    if let Some(outcome) = &w.outcome {
        match outcome {
            Outcome::Deferred {
                reason: Reason::Memory,
            } => write!(
                f,
                "\nOutcome is deferred because of memory. The command did not start."
            )?,
            Outcome::Deferred {
                reason: Reason::Busy,
            } => write!(
                f,
                "\nOutcome is deferred because another request held the slot. The command did not start."
            )?,
            Outcome::LaunchFailed => {
                write!(f, "\nOutcome is launch_failed. The command did not start.")?;
            }
            Outcome::Exited { code } => write!(f, "\nOutcome is exited with status {code}.")?,
            Outcome::Signaled { signal } => {
                write!(f, "\nOutcome is signaled with signal {signal}.")?;
            }
            Outcome::Uncollected => {
                write!(f, "\nOutcome is uncollected. Cede has no final result.")?;
            }
        }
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
    pub outcome: Outcome,
    pub summary: String,
    pub next_step: String,
}

impl ExplainReport {
    pub fn from_inspect(output: &InspectOutput) -> Self {
        let receipt = &output.receipt;
        let (actor, observed_at_unix_ms, is_stale, state, permissions, enforced_limits) =
            if let Some(view) = &output.view {
                (
                    view.actor,
                    view.observed_at_unix_ms,
                    view.stale,
                    view.state,
                    view.permissions.clone(),
                    view.enforced_limits.clone(),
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
                )
            };
        let can_cancel = permissions.contains(&ActionPermission::Cancel);
        let (summary, next_step) = explain_text(receipt, state, is_stale, can_cancel);
        Self {
            id: receipt.id,
            host: receipt.host.clone(),
            actor,
            sampled_at_unix_ms: receipt.sampled_at_unix_ms,
            observed_at_unix_ms,
            stale: is_stale,
            state,
            permissions,
            requested_bytes: receipt.requested_bytes,
            headroom_bytes: receipt.memory.headroom_bytes,
            reserved_bytes: receipt.memory.reserved_bytes,
            enforced_limits,
            boundary: receipt.boundary.clone(),
            outcome: receipt.outcome.clone(),
            summary,
            next_step,
        }
    }
}

fn exceeds_static_ceiling(receipt: &Receipt) -> bool {
    let requested = receipt.requested_bytes.get();
    requested > receipt.memory.inherited_limit
        || receipt
            .memory
            .limits
            .iter()
            .any(|limit| requested > limit.max_bytes)
        || receipt.boundary.as_ref().is_some_and(|b| {
            b.requested_limit_bytes
                .is_some_and(|limit| requested > limit.get())
        })
}

fn explain_text(
    receipt: &Receipt,
    state: WorkloadState,
    is_stale: bool,
    can_cancel: bool,
) -> (String, String) {
    match (&receipt.outcome, state) {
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
        (
            Outcome::Deferred {
                reason: Reason::Memory,
            },
            _,
        ) => {
            let next_step = if exceeds_static_ceiling(receipt) {
                "Lower --need-mib or raise the memory limit before submitting a new request. Cede did not queue this request.".to_owned()
            } else {
                "Wait for memory or reservations to free up, then submit a new request. Cede did not queue this request.".to_owned()
            };
            (
                format!(
                    "The command did not start. You requested {} when headroom was {}.",
                    format_bytes(receipt.requested_bytes.get()),
                    format_bytes(receipt.memory.headroom_bytes)
                ),
                next_step,
            )
        }
        (
            Outcome::Deferred {
                reason: Reason::Busy,
            },
            _,
        ) => (
            "The command did not start. Another request held the slot.".to_owned(),
            "Wait for the active request to exit, then run the command again. Cede did not queue this request.".to_owned(),
        ),
        (Outcome::LaunchFailed, _) => (
            "Cede admitted the request, but the operating system could not start the command."
                .to_owned(),
            "Check the executable path, permissions and working directory before retrying."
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
    pub pid: u32,
    pub start_time_ticks: u64,
}

#[cfg(target_os = "linux")]
impl fmt::Display for CancelReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now_ms = now_unix_ms().ok();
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
            self.pid,
            self.start_time_ticks,
            format_timestamp(self.observed_at_unix_ms, now_ms)
        )?;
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

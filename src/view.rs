//! Shared CLI and JSON views for doctor, status, inspect, explain and cancel.
use crate::receipt::{Boundary, GroupLimit, Outcome, Reason, Receipt};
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
    Completed,
    Unknown,
}

impl WorkloadState {
    fn label(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::CancelPending => "cancel_pending",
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
            let uncollected = matches!(receipt.outcome, Outcome::Uncollected);
            Some(LiveInfo {
                actor: receipt.uid,
                observed_at_unix_ms: receipt.recorded_at_unix_ms,
                stale: uncollected,
                state: if uncollected {
                    WorkloadState::Unknown
                } else {
                    WorkloadState::Completed
                },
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
        write!(f, "{}", self.receipt)?;
        if let Some(view) = &self.view {
            write!(
                f,
                "\nThe workload state is {}. The actor user ID is {}. Cede observed this state at Unix time {} ms.",
                view.state.label(),
                view.actor,
                view.observed_at_unix_ms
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
            } else if view.state == WorkloadState::Completed {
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
            if !view.enforced_limits.is_empty()
                && !view.stale
                && view.state != WorkloadState::Completed
            {
                for group in &view.enforced_limits {
                    write!(
                        f,
                        "\nLive enforced limit on {} is {} bytes with {} bytes in use.",
                        group.path.escape_default(),
                        group.max_bytes,
                        group.current_bytes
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
    pub total_reserved_bytes: u64,
    pub receipt_scan_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_scan_error: Option<String>,
    pub permissions: Vec<ActionPermission>,
    pub workloads: Vec<WorkloadView>,
}

impl fmt::Display for StatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
        writeln!(
            f,
            "Cede observed this status at Unix time {} ms. Reserved memory is {} bytes.",
            self.observed_at_unix_ms, self.total_reserved_bytes
        )?;
        if self.stale {
            writeln!(f, "This reading is stale. The Cede service did not answer.")?;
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
                "Enforced service limit on {} is {} bytes with {} bytes in use.",
                group.path.escape_default(),
                group.max_bytes,
                group.current_bytes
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
            if self.receipt_scan_ok {
                write!(f, "There are no active or unresolved workloads.")?;
            } else {
                write!(f, "Workload list may be incomplete.")?;
            }
        } else {
            for (idx, w) in self.workloads.iter().enumerate() {
                if idx > 0 {
                    writeln!(f)?;
                }
                write!(
                    f,
                    "Workload {} is {} for user ID {} on {}. The workload requested {} bytes. Cede observed it at Unix time {} ms. Permitted actions are {}.",
                    w.id,
                    w.state.label(),
                    w.actor,
                    w.host.escape_default(),
                    w.requested_bytes,
                    w.observed_at_unix_ms,
                    format_permissions(&w.permissions)
                )?;
                if let (Some(pid), Some(start)) = (w.pid, w.start_time_ticks) {
                    write!(
                        f,
                        "\nThe live process ID is {pid} with start time {start} ticks."
                    )?;
                }
                for group in &w.enforced_limits {
                    write!(
                        f,
                        "\nEnforced workload limit on {} is {} bytes with {} bytes in use.",
                        group.path.escape_default(),
                        group.max_bytes,
                        group.current_bytes
                    )?;
                }
                if w.stale {
                    write!(f, "\nThis workload reading is stale.")?;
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
    pub observed_at_unix_ms: u64,
    pub stale: bool,
    pub state: WorkloadState,
    pub permissions: Vec<ActionPermission>,
    pub requested_bytes: NonZeroU64,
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
                let uncollected = matches!(receipt.outcome, Outcome::Uncollected);
                (
                    receipt.uid,
                    receipt.recorded_at_unix_ms,
                    uncollected,
                    if uncollected {
                        WorkloadState::Unknown
                    } else {
                        WorkloadState::Completed
                    },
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
            observed_at_unix_ms,
            stale: is_stale,
            state,
            permissions,
            requested_bytes: receipt.requested_bytes,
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
                "The command is starting with {} bytes requested.",
                receipt.requested_bytes
            ),
            format!(
                "Run cede inspect {} again once the process starts.",
                receipt.id
            ),
        ),
        (Outcome::Uncollected, WorkloadState::Running) => (
            format!(
                "The command is running with {} bytes requested.",
                receipt.requested_bytes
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
                    "The command did not start. You requested {} bytes when headroom was {} bytes.",
                    receipt.requested_bytes, receipt.memory.headroom_bytes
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
            "The command did not start because another direct launch held the slot.".to_owned(),
            "Wait for the active direct launch to exit, then run the command again. Cede did not queue this request.".to_owned(),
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
            "The workload requested {} bytes. Cede observed this state at Unix time {} ms. Stale is {}. Permitted actions are {}.",
            self.requested_bytes,
            self.observed_at_unix_ms,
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
        for group in &self.enforced_limits {
            writeln!(
                f,
                "Enforced limit on {} is {} bytes with {} bytes in use.",
                group.path.escape_default(),
                group.max_bytes,
                group.current_bytes
            )?;
        }
        Ok(())
    }
}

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

impl fmt::Display for CancelReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Cancellation is pending for workload {} on {} for user ID {}.",
            self.id,
            self.host.escape_default(),
            self.actor
        )?;
        writeln!(
            f,
            "Cede signalled process {} with start time {} ticks at Unix time {} ms.",
            self.pid, self.start_time_ticks, self.observed_at_unix_ms
        )?;
        writeln!(
            f,
            "State is {}. Stale is {}. Permitted actions are {}.",
            self.state.label(),
            self.stale,
            format_permissions(&self.permissions)
        )?;
        for group in &self.enforced_limits {
            writeln!(
                f,
                "Enforced limit on {} is {} bytes with {} bytes in use.",
                group.path.escape_default(),
                group.max_bytes,
                group.current_bytes
            )?;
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
            "Observation time is Unix time {} ms. Service state is {}. Stale is {}.",
            self.observed_at_unix_ms,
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
                "Enforced limit on {} is {} bytes with {} bytes in use.",
                group.path.escape_default(),
                group.max_bytes,
                group.current_bytes
            )?;
        }
        Ok(())
    }
}

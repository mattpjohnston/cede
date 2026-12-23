use anyhow::{Result, ensure};
use cede::{Budget, Decision, WaitBlockReason, is_same_or_descendant, is_valid_cgroup_path};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    fmt, fs, io,
    num::NonZeroU64,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[cfg(target_os = "linux")]
pub const MAX_RECEIPTS: usize = 256;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

pub fn now_unix_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn format_scaled_unit(bytes: u64, unit: u64, label: &str) -> String {
    if bytes.is_multiple_of(unit) {
        format!("{} {label} ({bytes} bytes)", bytes / unit)
    } else {
        let tenths = (u128::from(bytes) * 10 + u128::from(unit) / 2) / u128::from(unit);
        let whole = tenths / 10;
        let frac = tenths % 10;
        format!("{whole}.{frac} {label} ({bytes} bytes)")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= GIB {
        format_scaled_unit(bytes, GIB, "GiB")
    } else if bytes >= MIB {
        format_scaled_unit(bytes, MIB, "MiB")
    } else {
        format!("{bytes} bytes")
    }
}

fn format_duration_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        }
    } else if secs < 86_400 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {mins}m")
        }
    } else {
        format!("{}d", secs / 86_400)
    }
}

pub fn format_wait_ms(ms: u64) -> String {
    if ms == 0 {
        return "0ms".to_owned();
    }
    let hours = ms / 3_600_000;
    let mins = (ms % 3_600_000) / 60_000;
    let secs = (ms % 60_000) / 1_000;
    let rem_ms = ms % 1_000;
    let mut parts = Vec::with_capacity(4);
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if secs > 0 {
        parts.push(format!("{secs}s"));
    }
    if rem_ms > 0 {
        parts.push(format!("{rem_ms}ms"));
    }
    parts.join(" ")
}

pub fn format_timestamp(unix_ms: u64, now_ms: Option<u64>) -> String {
    let Some(now) = now_ms else {
        return format!("Unix time {unix_ms} ms");
    };
    if now >= unix_ms {
        let age_secs = (now - unix_ms) / 1_000;
        format!(
            "Unix time {unix_ms} ms ({} ago)",
            format_duration_secs(age_secs)
        )
    } else {
        let ahead_ms = unix_ms - now;
        if ahead_ms < 1_000 {
            format!("Unix time {unix_ms} ms (in {ahead_ms}ms)")
        } else {
            format!(
                "Unix time {unix_ms} ms (in {})",
                format_duration_secs(ahead_ms / 1_000)
            )
        }
    }
}

pub fn receipt_files(state: &Path) -> Result<Vec<(SystemTime, PathBuf, Uuid)>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(state)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(id) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|name| Uuid::parse_str(name).ok())
        {
            ensure!(
                entry.file_type()?.is_file(),
                "Expected a regular receipt file."
            );
            entries.push((entry.metadata()?.modified()?, path, id));
        }
    }
    entries.sort_unstable();
    Ok(entries)
}

pub struct ReceiptScan {
    pub unresolved: Vec<Receipt>,
    pub resolved: Vec<Receipt>,
    pub ok: bool,
    pub error: Option<String>,
}

pub fn scan_receipts(state: &Path) -> ReceiptScan {
    match state.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return ReceiptScan {
                unresolved: Vec::new(),
                resolved: Vec::new(),
                ok: true,
                error: None,
            };
        }
        Err(error) => {
            return ReceiptScan {
                unresolved: Vec::new(),
                resolved: Vec::new(),
                ok: false,
                error: Some(format!("{error}")),
            };
        }
        Ok(_) => {}
    }
    let entries = match receipt_files(state) {
        Ok(entries) => entries,
        Err(error) => {
            return ReceiptScan {
                unresolved: Vec::new(),
                resolved: Vec::new(),
                ok: false,
                error: Some(format!("{error:#}")),
            };
        }
    };
    let mut unresolved = Vec::new();
    let mut resolved = Vec::new();
    let mut first_error = None;
    for (_, path, id) in entries {
        let parsed = fs::read(&path)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| Ok(serde_json::from_slice::<Receipt>(&bytes)?))
            .and_then(|saved| {
                saved.validate(id)?;
                Ok(saved)
            });
        match parsed {
            Ok(saved) => {
                if matches!(saved.outcome, Outcome::Uncollected) {
                    unresolved.push(saved);
                } else {
                    resolved.push(saved);
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(format!("Receipt {id} could not be validated. {error:#}"));
                }
            }
        }
    }
    let newest_first = |r: &Receipt| {
        (
            Reverse(r.recorded_at_unix_ms),
            Reverse(r.sampled_at_unix_ms),
            r.id,
        )
    };
    unresolved.sort_by_key(newest_first);
    resolved.sort_by_key(newest_first);
    ReceiptScan {
        unresolved,
        resolved,
        ok: first_error.is_none(),
        error: first_error,
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WaitReason {
    Memory,
    Busy,
    Queue,
}

impl WaitReason {
    pub fn phrase(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Busy => "another request holding the slot",
            Self::Queue => "an earlier queued request",
        }
    }
}

impl From<WaitBlockReason> for WaitReason {
    fn from(reason: WaitBlockReason) -> Self {
        match reason {
            WaitBlockReason::Memory => Self::Memory,
            WaitBlockReason::Busy => Self::Busy,
            WaitBlockReason::Queue => Self::Queue,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WaitResolution {
    Admitted,
    Deferred,
    Expired,
    Cancelled,
    Aborted,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct WaitRecord {
    pub queued_at_unix_ms: u64,
    pub deadline_unix_ms: u64,
    pub wait_ms: u64,
    pub ended_at_unix_ms: u64,
    pub reason: WaitReason,
    pub resolution: WaitResolution,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Receipt {
    pub schema: u8,
    pub id: Uuid,
    pub host: String,
    pub uid: u32,
    pub sampled_at_unix_ms: u64,
    pub recorded_at_unix_ms: u64,
    pub requested_bytes: NonZeroU64,
    pub memory: Memory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<Boundary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<WaitRecord>,
    pub outcome: Outcome,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Boundary {
    pub kind: BoundaryKind,
    pub cgroup: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_limit_bytes: Option<NonZeroU64>,
    pub covers: Vec<ProcessGroup>,
    pub leaves_outside: Vec<ProcessGroup>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryKind {
    InheritedCgroup,
    CreatedScope,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProcessGroup {
    Command,
    OrdinaryChildren,
    SameCgroupProcesses,
    SharedAncestorCgroups,
    CallerCgroup,
    SiblingScopes,
    OtherCgroups,
    ExternalServices,
}

const CREATED_COVERS: &[ProcessGroup] = &[ProcessGroup::Command, ProcessGroup::OrdinaryChildren];
const CREATED_OUTSIDE: &[ProcessGroup] = &[
    ProcessGroup::CallerCgroup,
    ProcessGroup::SiblingScopes,
    ProcessGroup::OtherCgroups,
    ProcessGroup::ExternalServices,
];
const INHERITED_LEAF_COVERS: &[ProcessGroup] = &[
    ProcessGroup::Command,
    ProcessGroup::OrdinaryChildren,
    ProcessGroup::SameCgroupProcesses,
];
const INHERITED_LEAF_OUTSIDE: &[ProcessGroup] = &[
    ProcessGroup::SiblingScopes,
    ProcessGroup::OtherCgroups,
    ProcessGroup::ExternalServices,
];
const INHERITED_ANCESTOR_COVERS: &[ProcessGroup] = &[
    ProcessGroup::Command,
    ProcessGroup::OrdinaryChildren,
    ProcessGroup::SameCgroupProcesses,
    ProcessGroup::SharedAncestorCgroups,
];
const INHERITED_ANCESTOR_OUTSIDE: &[ProcessGroup] = &[ProcessGroup::OtherCgroups];

#[cfg(target_os = "linux")]
impl Boundary {
    pub fn inherited(cgroup: String, leaf_limited: bool) -> Self {
        let (covers, leaves_outside) = if leaf_limited {
            (INHERITED_LEAF_COVERS, INHERITED_LEAF_OUTSIDE)
        } else {
            (INHERITED_ANCESTOR_COVERS, INHERITED_ANCESTOR_OUTSIDE)
        };
        Self {
            kind: BoundaryKind::InheritedCgroup,
            cgroup,
            requested_limit_bytes: None,
            covers: covers.to_vec(),
            leaves_outside: leaves_outside.to_vec(),
        }
    }

    pub fn created_scope(cgroup: String, requested_limit_bytes: NonZeroU64) -> Self {
        Self {
            kind: BoundaryKind::CreatedScope,
            cgroup,
            requested_limit_bytes: Some(requested_limit_bytes),
            covers: CREATED_COVERS.to_vec(),
            leaves_outside: CREATED_OUTSIDE.to_vec(),
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Memory {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_memory_bytes: Option<u64>,
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    #[serde(rename = "ceiling_bytes")]
    pub inherited_limit: u64,
    pub cgroup_free_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reserved_bytes: u64,
    pub headroom_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limits: Vec<GroupLimit>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GroupLimit {
    pub path: String,
    pub max_bytes: u64,
    pub current_bytes: u64,
}

pub fn effective_limits(limits: &[GroupLimit]) -> Option<(u64, u64)> {
    limits
        .iter()
        .map(|g| (g.max_bytes, g.max_bytes.saturating_sub(g.current_bytes)))
        .reduce(|(limit, free), (next_limit, next_free)| {
            (limit.min(next_limit), free.min(next_free))
        })
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    Queued { reason: WaitReason },
    Deferred { reason: Reason },
    Cancelled,
    // Written before spawn. Without a later observation we cannot even prove a start.
    Uncollected,
    LaunchFailed,
    Exited { code: u8 },
    Signaled { signal: i32 },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Memory,
    Busy,
    Queue,
    Timeout,
    Aborted,
}

impl From<WaitBlockReason> for Reason {
    fn from(reason: WaitBlockReason) -> Self {
        match reason {
            WaitBlockReason::Memory => Self::Memory,
            WaitBlockReason::Busy => Self::Busy,
            WaitBlockReason::Queue => Self::Queue,
        }
    }
}

impl Memory {
    pub fn budget(&self, boundary: Option<&Boundary>) -> Budget {
        let shared_free_bytes = if matches!(
            boundary,
            Some(Boundary {
                kind: BoundaryKind::CreatedScope,
                ..
            })
        ) {
            Some(effective_limits(&self.limits[1..]).map_or(u64::MAX, |(_, free)| free))
        } else {
            None
        };
        Budget {
            available_bytes: self.available_bytes,
            reserve_bytes: self.reserve_bytes,
            cgroup_free_bytes: self.cgroup_free_bytes,
            shared_free_bytes,
            reserved_bytes: self.reserved_bytes,
        }
    }
}

impl Receipt {
    fn validate_wait(&self) -> Result<()> {
        let Some(wait) = &self.wait else {
            return Ok(());
        };
        ensure!(
            wait.wait_ms > 0
                && wait.wait_ms <= cede::MAX_WAIT_MS
                && wait.queued_at_unix_ms.checked_add(wait.wait_ms) == Some(wait.deadline_unix_ms)
                && wait.ended_at_unix_ms >= wait.queued_at_unix_ms,
            "The wait timings in this receipt disagree."
        );
        if wait.resolution == WaitResolution::Expired {
            ensure!(
                wait.ended_at_unix_ms >= wait.deadline_unix_ms,
                "An expired wait cannot end before its deadline."
            );
        }
        let wait_matches_outcome = match wait.resolution {
            WaitResolution::Admitted => matches!(
                self.outcome,
                Outcome::Uncollected
                    | Outcome::LaunchFailed
                    | Outcome::Exited { .. }
                    | Outcome::Signaled { .. }
            ),
            WaitResolution::Deferred => {
                matches!(
                    self.outcome,
                    Outcome::Deferred {
                        reason: Reason::Memory
                    }
                ) && matches!(
                    self.boundary,
                    Some(Boundary {
                        kind: BoundaryKind::CreatedScope,
                        ..
                    })
                )
            }
            WaitResolution::Expired => match self.outcome {
                Outcome::Deferred {
                    reason: Reason::Memory,
                } => wait.reason == WaitReason::Memory,
                Outcome::Deferred {
                    reason: Reason::Busy,
                } => wait.reason == WaitReason::Busy,
                Outcome::Deferred {
                    reason: Reason::Queue,
                } => wait.reason == WaitReason::Queue,
                Outcome::Deferred {
                    reason: Reason::Timeout,
                } => true,
                _ => false,
            },
            WaitResolution::Aborted => matches!(
                self.outcome,
                Outcome::Deferred {
                    reason: Reason::Aborted
                }
            ),
            WaitResolution::Cancelled => matches!(self.outcome, Outcome::Cancelled),
        };
        ensure!(
            wait_matches_outcome,
            "The wait resolution contradicts the recorded outcome."
        );
        Ok(())
    }

    fn validate_boundary(&self) -> Result<()> {
        if self.schema < 3 {
            ensure!(
                self.boundary.is_none(),
                "This receipt schema does not include boundary details."
            );
            ensure!(
                self.wait.is_none(),
                "This receipt schema does not include wait details."
            );
            return Ok(());
        }
        let Some(boundary) = &self.boundary else {
            anyhow::bail!("The receipt is missing boundary details.");
        };
        ensure!(
            is_valid_cgroup_path(&boundary.cgroup),
            "The boundary cgroup path is invalid."
        );
        let innermost = self
            .memory
            .limits
            .first()
            .ok_or_else(|| anyhow::anyhow!("The receipt is missing cgroup limits."))?;
        match boundary.kind {
            BoundaryKind::CreatedScope => {
                let Some(requested) = boundary.requested_limit_bytes else {
                    anyhow::bail!("A created scope receipt must record the requested limit.");
                };
                ensure!(
                    innermost.path == boundary.cgroup
                        && innermost.max_bytes > 0
                        && innermost.max_bytes <= requested.get()
                        && boundary.covers == CREATED_COVERS
                        && boundary.leaves_outside == CREATED_OUTSIDE,
                    "The created scope boundary disagrees with the recorded cgroup limits."
                );
            }
            BoundaryKind::InheritedCgroup => {
                let (expected_covers, expected_outside) = if innermost.path == boundary.cgroup {
                    (INHERITED_LEAF_COVERS, INHERITED_LEAF_OUTSIDE)
                } else {
                    (INHERITED_ANCESTOR_COVERS, INHERITED_ANCESTOR_OUTSIDE)
                };
                ensure!(
                    boundary.requested_limit_bytes.is_none()
                        && is_same_or_descendant(&boundary.cgroup, &innermost.path)
                        && boundary.covers == expected_covers
                        && boundary.leaves_outside == expected_outside,
                    "The inherited boundary disagrees with the recorded cgroup limits."
                );
            }
        }
        Ok(())
    }

    pub fn validate(&self, id: Uuid) -> Result<()> {
        ensure!(
            self.id == id && matches!(self.schema, 1..=3),
            "Unexpected receipt ID or schema."
        );
        let limits = &self.memory.limits;
        let expected = if self.schema == 1 {
            None
        } else {
            Some((self.memory.inherited_limit, self.memory.cgroup_free_bytes))
        };
        ensure!(
            effective_limits(limits) == expected
                && limits.iter().all(|g| is_valid_cgroup_path(&g.path))
                && limits.windows(2).all(|pair| {
                    pair[0].path != pair[1].path
                        && is_same_or_descendant(&pair[0].path, &pair[1].path)
                }),
            "The cgroup readings do not match the recorded limits."
        );
        self.validate_boundary()?;
        self.validate_wait()?;
        if self.schema < 3 {
            ensure!(
                self.memory.total_memory_bytes.is_none(),
                "This receipt schema does not include total host memory."
            );
        }
        if let Some(total) = self.memory.total_memory_bytes {
            ensure!(
                total > 0
                    && total >= self.memory.available_bytes
                    && total >= self.memory.reserve_bytes,
                "The total host memory in this receipt disagrees with the memory readings."
            );
        }
        let budget = self.memory.budget(self.boundary.as_ref());
        ensure!(
            self.memory.cgroup_free_bytes <= self.memory.inherited_limit
                && self.memory.headroom_bytes == budget.headroom(),
            "The memory readings in this receipt disagree."
        );
        // Version 1 records a busy slot only in the reason. We cannot infer
        // whether a busy request would otherwise have run.
        let fits = budget.decide(self.requested_bytes, true) == Decision::Admit;
        let consistent = match self.outcome {
            Outcome::Queued { .. } => false,
            Outcome::Deferred {
                reason: Reason::Busy,
            } => true,
            Outcome::Deferred {
                reason: Reason::Queue,
            } => self.schema >= 3 && fits,
            Outcome::Deferred {
                reason: Reason::Timeout,
            } => {
                self.schema >= 3
                    && fits
                    && self
                        .wait
                        .as_ref()
                        .is_some_and(|w| w.resolution == WaitResolution::Expired)
            }
            Outcome::Deferred {
                reason: Reason::Aborted,
            } => {
                self.schema >= 3
                    && self
                        .wait
                        .as_ref()
                        .is_some_and(|w| w.resolution == WaitResolution::Aborted)
            }
            Outcome::Deferred {
                reason: Reason::Memory,
            } => !fits,
            Outcome::Cancelled => {
                self.schema >= 3
                    && self
                        .wait
                        .as_ref()
                        .is_some_and(|w| w.resolution == WaitResolution::Cancelled)
            }
            Outcome::Signaled { signal } => fits && signal > 0,
            Outcome::Uncollected | Outcome::LaunchFailed | Outcome::Exited { .. } => fits,
        };
        ensure!(
            consistent,
            "The outcome contradicts the recorded memory budget or signal."
        );
        Ok(())
    }
}

impl Receipt {
    fn fmt_boundary(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(boundary) = &self.boundary else {
            return Ok(());
        };
        match boundary.kind {
            BoundaryKind::CreatedScope => {
                let requested = boundary.requested_limit_bytes.map_or(0, NonZeroU64::get);
                write!(
                    f,
                    "\nCede created scope {} with a requested limit of {}.\nThe scope limit covers the command and its ordinary child processes in this scope.\nThe scope limit leaves outside the caller, sibling scopes, other cgroups and external services.",
                    boundary.cgroup.escape_default(),
                    format_bytes(requested)
                )?;
                if self.memory.limits.len() > 1 {
                    write!(
                        f,
                        "\nShared ancestor limits above this scope also constrain sibling scopes under those ancestors."
                    )?;
                }
            }
            BoundaryKind::InheritedCgroup => {
                write!(
                    f,
                    "\nCede inherited cgroup {}.",
                    boundary.cgroup.escape_default()
                )?;
                if self
                    .memory
                    .limits
                    .first()
                    .is_some_and(|g| g.path == boundary.cgroup)
                {
                    write!(
                        f,
                        "\nThe leaf limit covers the command, its ordinary child processes and other processes in this cgroup.\nThe leaf limit leaves outside sibling scopes, other cgroups and external services."
                    )?;
                } else if let Some(ancestor) = self.memory.limits.first() {
                    write!(
                        f,
                        "\nThe ancestor limit covers the command, its ordinary child processes and all other processes under {}.\nIt does not cover processes outside that ancestor.",
                        ancestor.path.escape_default()
                    )?;
                }
            }
        }
        Ok(())
    }
    fn fmt_deferred(&self, f: &mut fmt::Formatter<'_>, reason: Reason) -> fmt::Result {
        if self
            .wait
            .as_ref()
            .is_some_and(|w| w.resolution == WaitResolution::Aborted)
        {
            return writeln!(
                f,
                "The command did not start. Cede stopped waiting because it could not recheck host capacity while the request was queued."
            );
        }
        let expired = self
            .wait
            .as_ref()
            .filter(|w| w.resolution == WaitResolution::Expired);
        match reason {
            Reason::Memory => {
                if expired.is_some() {
                    writeln!(
                        f,
                        "The command did not start. The wait deadline expired while waiting for memory. Cede removed it from the queue."
                    )
                } else if self
                    .wait
                    .as_ref()
                    .is_some_and(|w| w.resolution == WaitResolution::Deferred)
                {
                    writeln!(
                        f,
                        "The command did not start. The request waited in the queue, then the verified boundary had too little memory available."
                    )
                } else {
                    let detail = if self.requested_bytes.get() > self.memory.inherited_limit {
                        "The request exceeds the cgroup limit."
                    } else if self.memory.total_memory_bytes.is_some_and(|total| {
                        self.requested_bytes.get() > total.saturating_sub(self.memory.reserve_bytes)
                    }) {
                        "The request exceeds usable host memory after the reserve."
                    } else {
                        "The budget had too little memory available."
                    };
                    writeln!(
                        f,
                        "The command did not start. {detail} Cede did not queue it."
                    )
                }
            }
            Reason::Busy => {
                if let Some(wait) = expired {
                    writeln!(
                        f,
                        "The command did not start. The wait deadline expired while waiting for {}. Cede removed it from the queue.",
                        wait.reason.phrase()
                    )
                } else {
                    writeln!(
                        f,
                        "The command did not start. Another request held the slot. Cede did not queue this request."
                    )
                }
            }
            Reason::Queue => {
                if expired.is_some() {
                    writeln!(
                        f,
                        "The command did not start. The wait deadline expired while waiting for an earlier queued request. Cede removed it from the queue."
                    )
                } else {
                    writeln!(
                        f,
                        "The command did not start. An earlier queued request has priority in the queue. Cede did not queue this request."
                    )
                }
            }
            Reason::Timeout => writeln!(
                f,
                "The command did not start. The wait deadline expired before Cede could admit the request. Cede removed it from the queue."
            ),
            Reason::Aborted => writeln!(
                f,
                "The command did not start. Cede stopped waiting because it could not recheck host capacity. Cede removed it from the queue."
            ),
        }
    }

    fn fmt_outcome(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.outcome {
            Outcome::Queued { reason } => writeln!(
                f,
                "The command has not started. It is queued waiting for {}.",
                reason.phrase()
            ),
            Outcome::Deferred { reason } => self.fmt_deferred(f, reason),
            Outcome::Cancelled => writeln!(
                f,
                "The command did not start. Cede cancelled the queued request before it started."
            ),
            Outcome::Uncollected => writeln!(
                f,
                "Cede has no final result. Check whether the command ran and what it changed before you retry."
            ),
            Outcome::LaunchFailed => writeln!(f, "Cede could not start the command."),
            Outcome::Exited { code } => writeln!(f, "The command exited {code}."),
            Outcome::Signaled { signal } => writeln!(
                f,
                "Signal {signal} ended the command. Cede does not know why."
            ),
        }
    }
    pub fn fmt_display(&self, f: &mut fmt::Formatter<'_>, saved_on_disk: bool) -> fmt::Result {
        writeln!(
            f,
            "{} · {} · uid {}",
            self.id,
            self.host.escape_default(),
            self.uid
        )?;
        self.fmt_outcome(f)?;
        let now_ms = now_unix_ms().ok();
        writeln!(
            f,
            "Cede checked memory at {}. You requested {}. The budget had {} available.",
            format_timestamp(self.sampled_at_unix_ms, now_ms),
            format_bytes(self.requested_bytes.get()),
            format_bytes(self.memory.headroom_bytes)
        )?;
        if !saved_on_disk || matches!(self.outcome, Outcome::Queued { .. }) {
            let label = match self.outcome {
                Outcome::Queued { .. } => "queued",
                Outcome::Uncollected => "starting",
                _ => "finalising",
            };
            write!(
                f,
                "The cgroup limit was {}. This {label} state is live in the service and not saved to disk yet.",
                format_bytes(self.memory.inherited_limit)
            )?;
        } else {
            write!(
                f,
                "The cgroup limit was {}. Cede saved this result at {}.",
                format_bytes(self.memory.inherited_limit),
                format_timestamp(self.recorded_at_unix_ms, now_ms)
            )?;
        }
        if let Some(wait) = &self.wait {
            let waited_ms = wait.ended_at_unix_ms.saturating_sub(wait.queued_at_unix_ms);
            let resolution = match wait.resolution {
                WaitResolution::Admitted => "admitted",
                WaitResolution::Deferred => "deferred",
                WaitResolution::Expired => "expired",
                WaitResolution::Cancelled => "cancelled",
                WaitResolution::Aborted => "aborted",
            };
            write!(
                f,
                "\nCede queued this request at {} with a deadline of {} (wait budget {}). The wait ended as {} after {} waiting for {}.",
                format_timestamp(wait.queued_at_unix_ms, now_ms),
                format_timestamp(wait.deadline_unix_ms, now_ms),
                format_wait_ms(wait.wait_ms),
                resolution,
                format_wait_ms(waited_ms),
                wait.reason.phrase()
            )?;
        }
        if self.memory.reserved_bytes > 0 {
            write!(
                f,
                "\nCede subtracted {} for competing reservations.",
                format_bytes(self.memory.reserved_bytes)
            )?;
        }
        for group in &self.memory.limits {
            write!(
                f,
                "\n{}: {} in use at the check, {} allowed.",
                group.path.escape_default(),
                format_bytes(group.current_bytes),
                format_bytes(group.max_bytes)
            )?;
        }
        self.fmt_boundary(f)
    }
}

impl fmt::Display for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_display(f, true)
    }
}

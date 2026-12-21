use anyhow::{Result, ensure};
use cede::{Budget, Decision, is_same_or_descendant, is_valid_cgroup_path};
use serde::{Deserialize, Serialize};
use std::{fmt, num::NonZeroU64};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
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
    Deferred { reason: Reason },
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
        if self.schema < 3 {
            ensure!(
                self.boundary.is_none(),
                "This receipt schema does not include boundary details."
            );
        } else {
            let Some(boundary) = &self.boundary else {
                anyhow::bail!("The receipt is missing boundary details.");
            };
            ensure!(
                is_valid_cgroup_path(&boundary.cgroup),
                "The boundary cgroup path is invalid."
            );
            let innermost = limits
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
            Outcome::Deferred {
                reason: Reason::Busy,
            } => true,
            Outcome::Deferred {
                reason: Reason::Memory,
            } => !fits,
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
                    "\nCede created scope {} with a requested limit of {requested} bytes.\nThe scope limit covers the command and its ordinary child processes in this scope.\nThe scope limit leaves outside the caller, sibling scopes, other cgroups and external services.",
                    boundary.cgroup.escape_default()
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
}

impl fmt::Display for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} · {} · uid {}",
            self.id,
            self.host.escape_default(),
            self.uid
        )?;
        match self.outcome {
            Outcome::Deferred {
                reason: Reason::Memory,
            } => {
                let reason = if self.requested_bytes.get() > self.memory.inherited_limit {
                    "The request exceeds the cgroup limit."
                } else {
                    "The budget had too little memory available."
                };
                writeln!(
                    f,
                    "The command did not start. {reason} Cede did not queue it."
                )?;
            }
            Outcome::Deferred {
                reason: Reason::Busy,
            } => writeln!(
                f,
                "The command did not start. Another request held the slot. Cede did not queue this request."
            )?,
            Outcome::Uncollected => writeln!(
                f,
                "Cede has no final result. Check whether the command ran and what it changed before you retry."
            )?,
            Outcome::LaunchFailed => writeln!(f, "Cede could not start the command.")?,
            Outcome::Exited { code } => writeln!(f, "The command exited {code}.")?,
            Outcome::Signaled { signal } => writeln!(
                f,
                "Signal {signal} ended the command. Cede does not know why."
            )?,
        }
        writeln!(
            f,
            "Cede checked memory at Unix time {} ms. You requested {} bytes. The budget had {} bytes available.",
            self.sampled_at_unix_ms, self.requested_bytes, self.memory.headroom_bytes
        )?;
        write!(
            f,
            "The cgroup limit was {} bytes. Cede saved this result at Unix time {} ms.",
            self.memory.inherited_limit, self.recorded_at_unix_ms
        )?;
        if self.memory.reserved_bytes > 0 {
            write!(
                f,
                "\nCede subtracted {} bytes for competing reservations.",
                self.memory.reserved_bytes
            )?;
        }
        for group in &self.memory.limits {
            write!(
                f,
                "\n{}: {} bytes in use at the check, {} bytes allowed.",
                group.path.escape_default(),
                group.current_bytes,
                group.max_bytes
            )?;
        }
        self.fmt_boundary(f)
    }
}

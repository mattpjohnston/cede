use anyhow::{Result, ensure};
use cede::{Budget, Decision};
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
    pub outcome: Outcome,
}

#[derive(Serialize, Deserialize)]
pub struct Memory {
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    #[serde(rename = "ceiling_bytes")]
    pub inherited_limit: u64,
    pub cgroup_free_bytes: u64,
    pub headroom_bytes: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    Deferred { reason: Reason },
    // Written before spawn. Without a later observation we cannot even prove a start.
    Uncollected,
    LaunchFailed,
    Exited { code: u8 },
    Signaled { signal: i32 },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Memory,
    Busy,
}

impl Memory {
    pub fn budget(&self) -> Budget {
        Budget {
            available_bytes: self.available_bytes,
            reserve_bytes: self.reserve_bytes,
            cgroup_free_bytes: self.cgroup_free_bytes,
        }
    }
}

impl Receipt {
    pub fn validate(&self, id: Uuid) -> Result<()> {
        ensure!(
            self.id == id && self.schema == 1,
            "Unexpected receipt ID or schema."
        );
        let budget = self.memory.budget();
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
        )
    }
}

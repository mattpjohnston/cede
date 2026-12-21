use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
pub struct Receipt {
    pub schema: u8,
    pub id: Uuid,
    pub host: String,
    pub uid: u32,
    pub sampled_at_unix_ms: u64,
    pub recorded_at_unix_ms: u64,
    pub requested_bytes: u64,
    pub memory: Memory,
    pub outcome: Outcome,
}

#[derive(Serialize, Deserialize)]
pub struct Memory {
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub ceiling_bytes: u64,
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
            } => writeln!(
                f,
                "Deferred: not started; insufficient memory. Retry when capacity is available."
            )?,
            Outcome::Deferred {
                reason: Reason::Busy,
            } => writeln!(
                f,
                "Deferred: not started; another foreground request holds the slot."
            )?,
            Outcome::Uncollected => writeln!(
                f,
                "Outcome unknown: no final observation. Check before retrying."
            )?,
            Outcome::LaunchFailed => writeln!(f, "Launch failed: not started.")?,
            Outcome::Exited { code } => writeln!(f, "Command exited {code}.")?,
            Outcome::Signaled { signal } => {
                writeln!(f, "Command terminated by signal {signal}; cause unknown.")?
            }
        }
        writeln!(
            f,
            "At admission (Unix ms {}): {} bytes requested, {} bytes headroom.",
            self.sampled_at_unix_ms, self.requested_bytes, self.memory.headroom_bytes
        )?;
        write!(
            f,
            "Inherited cgroup ceiling: {} bytes. Recorded at Unix ms {}.",
            self.memory.ceiling_bytes, self.recorded_at_unix_ms
        )
    }
}

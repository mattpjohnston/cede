//! Memory policy shared by the launcher and receipt reader. No host I/O.
#![no_std]

use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit,
    Busy,
    InsufficientMemory,
}

#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub cgroup_free_bytes: u64,
}

impl Budget {
    #[must_use]
    pub fn headroom(self) -> u64 {
        self.cgroup_free_bytes
            .min(self.available_bytes.saturating_sub(self.reserve_bytes))
    }

    #[must_use]
    pub fn decide(self, request: NonZeroU64, slot_free: bool) -> Decision {
        if !slot_free {
            Decision::Busy
        } else if request.get() > self.headroom() {
            Decision::InsufficientMemory
        } else {
            Decision::Admit
        }
    }
}

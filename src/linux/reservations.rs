//! Atomic in-service memory reservations with arbitrary-depth nested accounting.
use crate::receipt::{Boundary, Memory};
use anyhow::{Context, Result};
use cede::{Decision, competing_reserved_bytes, subtree_reserved_bytes};
use std::{
    fs::{self, File},
    io,
    num::NonZeroU64,
    process::{Child, Command},
    sync::Mutex,
};
use uuid::Uuid;

pub struct Reservations {
    inner: Mutex<ReservationState>,
}

#[derive(Default)]
struct ReservationState {
    nodes: Vec<ReservationNode>,
    // Shared foreground.lock handles retained for workloads whose exit status
    // could not be confirmed so direct launches cannot bypass them.
    kept_locks: Vec<File>,
}

struct ReservationNode {
    id: Uuid,
    parent_id: Option<Uuid>,
    bytes: u64,
    // (pid, starttime ticks from /proc/<pid>/stat field 22) prevents PID reuse
    // from granting an unrelated process credit against an old reservation.
    child: Option<(u32, u64)>,
}

pub struct ReservationGuard<'a> {
    table: &'a Reservations,
    id: Uuid,
    armed: bool,
}

impl ReservationGuard<'_> {
    pub fn clear_pid(&self) {
        self.table.clear_pid(self.id);
    }

    pub fn release(mut self) {
        if self.armed {
            self.armed = false;
            self.table.release(self.id);
        }
    }

    pub fn keep_reserved(mut self, slot: File) {
        if self.armed {
            self.armed = false;
            self.table.keep_reserved(self.id, slot);
        }
    }
}

impl Drop for ReservationGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.table.release(self.id);
        }
    }
}

impl ReservationState {
    fn subtree_bytes(&self, node_id: Uuid) -> Result<u128> {
        let node = self
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .context("Missing reservation node.")?;
        let mut children_sum = 0u128;
        for child in self.nodes.iter().filter(|n| n.parent_id == Some(node_id)) {
            let child_eff = self.subtree_bytes(child.id)?;
            children_sum = children_sum.saturating_add(child_eff);
        }
        Ok(subtree_reserved_bytes(node.bytes, children_sum))
    }

    fn total_reserved(&self) -> Result<u128> {
        let mut total = 0u128;
        for root in self.nodes.iter().filter(|n| n.parent_id.is_none()) {
            let eff = self.subtree_bytes(root.id)?;
            total = total.saturating_add(eff);
        }
        Ok(total)
    }

    fn find_immediate_parent(&self, ancestors: &[(u32, u64)]) -> Option<Uuid> {
        // Walk from the peer outward so multi-level nesting attaches to the
        // closest active ancestor rather than flattening to the root.
        for &(pid, starttime) in ancestors {
            if let Some(node) = self
                .nodes
                .iter()
                .find(|n| n.child == Some((pid, starttime)))
            {
                return Some(node.id);
            }
        }
        None
    }

    fn set_pid(&mut self, id: Uuid, pid: u32) {
        let identity = process_identity(pid);
        if let Some(node) = self.nodes.iter_mut().find(|n| n.id == id) {
            node.child = identity;
        }
    }

    fn clear_pid(&mut self, id: Uuid) {
        if let Some(node) = self.nodes.iter_mut().find(|n| n.id == id) {
            node.child = None;
        }
    }

    fn release(&mut self, id: Uuid) {
        let Some(pos) = self.nodes.iter().position(|n| n.id == id) else {
            return;
        };
        let removed = self.nodes.remove(pos);
        // Reparent any still-active descendants to the removed node's parent
        // so their own parent-child hierarchy remains intact.
        for node in &mut self.nodes {
            if node.parent_id == Some(removed.id) {
                node.parent_id = removed.parent_id;
            }
        }
    }
}

fn proc_stat_fields(pid: u32) -> Option<(u32, u64)> {
    // Read raw bytes because Linux process names in /proc/<pid>/stat may
    // contain non-UTF-8 bytes or closing parentheses.
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.iter().rposition(|&b| b == b')')?;
    let after = std::str::from_utf8(raw.get(rparen + 1..)?).ok()?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    let parent = fields.next()?.parse::<u32>().ok()?;
    // Field 22 (starttime) is index 19 after the state field (index 0).
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((parent, starttime))
}

fn process_identity(pid: u32) -> Option<(u32, u64)> {
    let (_, starttime) = proc_stat_fields(pid)?;
    Some((pid, starttime))
}

pub fn process_identity_for_raw_pid(pid: i32) -> Option<(u32, u64)> {
    let pid = u32::try_from(pid).ok()?;
    process_identity(pid)
}

fn ancestor_identities(peer: Option<(u32, u64)>) -> Vec<(u32, u64)> {
    let Some((start_pid, expected_start)) = peer else {
        return Vec::new();
    };
    let Some((first_ppid, actual_start)) = proc_stat_fields(start_pid) else {
        return Vec::new();
    };
    if actual_start != expected_start {
        return Vec::new();
    }
    let mut chain = vec![(start_pid, actual_start)];
    let mut current = first_ppid;
    loop {
        if current <= 1 || chain.iter().any(|&(p, _)| p == current) {
            break;
        }
        let Some((parent, starttime)) = proc_stat_fields(current) else {
            break;
        };
        chain.push((current, starttime));
        current = parent;
    }
    chain
}

impl Reservations {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ReservationState::default()),
        }
    }

    pub fn try_admit(
        &self,
        id: Uuid,
        peer: Option<(u32, u64)>,
        requested_bytes: NonZeroU64,
        slot_free: bool,
        sample: impl FnOnce() -> Result<(Memory, String)>,
        boundary: Option<&Boundary>,
    ) -> Result<(Memory, String, Option<ReservationGuard<'_>>)> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        // Sample memory under the reservation mutex so a concurrent release
        // cannot pair with a stale pre-exit memory reading.
        let (mut memory, cgroup) = sample()?;
        let total_before = state.total_reserved()?;
        let ancestors = ancestor_identities(peer);
        let parent_id = state.find_immediate_parent(&ancestors);

        // Temporarily insert the candidate node to compute the exact tree delta.
        state.nodes.push(ReservationNode {
            id,
            parent_id,
            bytes: requested_bytes.get(),
            child: None,
        });
        let total_after = match state.total_reserved() {
            Ok(total) => total,
            Err(error) => {
                state.nodes.pop();
                return Err(error);
            }
        };
        let delta = total_after.saturating_sub(total_before);
        let competing_reserved =
            competing_reserved_bytes(total_before, requested_bytes.get(), delta);

        memory.reserved_bytes = competing_reserved;
        memory.headroom_bytes = memory.budget(boundary).headroom();
        if memory.budget(boundary).decide(requested_bytes, slot_free) != Decision::Admit {
            state.nodes.pop();
            return Ok((memory, cgroup, None));
        }

        Ok((
            memory,
            cgroup,
            Some(ReservationGuard {
                table: self,
                id,
                armed: true,
            }),
        ))
    }

    pub fn refresh_scoped(
        &self,
        id: Uuid,
        requested_bytes: NonZeroU64,
        memory: &mut Memory,
        boundary: &Boundary,
    ) -> Result<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        let total_with_self = state.total_reserved()?;
        let Some(pos) = state.nodes.iter().position(|n| n.id == id) else {
            anyhow::bail!("The active memory reservation is missing.");
        };
        let node = state.nodes.remove(pos);
        let total_without_self = state.total_reserved();
        state.nodes.insert(pos, node);
        let total_without_self = total_without_self?;
        let delta = total_with_self.saturating_sub(total_without_self);
        let competing_reserved =
            competing_reserved_bytes(total_without_self, requested_bytes.get(), delta);
        memory.reserved_bytes = competing_reserved;
        memory.headroom_bytes = memory.budget(Some(boundary)).headroom();
        Ok(())
    }

    pub fn spawn_and_register(&self, id: Uuid, mut command: Command) -> Result<io::Result<Child>> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        let spawned = command.spawn();
        drop(command);
        if let Ok(ref child) = spawned {
            state.set_pid(id, child.id());
        }
        Ok(spawned)
    }

    pub fn register_pid(&self, id: Uuid, pid: u32) -> Result<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("The service reservation lock was poisoned."))?;
        state.set_pid(id, pid);
        Ok(())
    }

    fn clear_pid(&self, id: Uuid) {
        if let Ok(mut state) = self.inner.lock() {
            state.clear_pid(id);
        }
    }

    fn keep_reserved(&self, id: Uuid, slot: File) {
        if let Ok(mut state) = self.inner.lock() {
            state.clear_pid(id);
            state.kept_locks.push(slot);
        }
    }

    fn release(&self, id: Uuid) {
        if let Ok(mut state) = self.inner.lock() {
            state.release(id);
        }
    }
}

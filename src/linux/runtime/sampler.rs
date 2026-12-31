//! Coalescing sampler thread that measures memory, per-job usage, and the shared slot lock.
use super::{DiskTarget, OwnerMessage, RuntimeHealth, SamplerMessage, ScopeTarget, boottime_nanos};
use crate::{
    linux::{
        MemorySample,
        host::{
            DiskProber, HostObservation, read_cpu_times, read_host_observation, read_job_disks,
            read_jobs_pressure,
        },
        memory_with_cgroup_for_service,
        process::process_identity,
        read_cgroup_limits, try_acquire_shared_slot,
        usage::job_bytes,
        work_group::WorkGroup,
    },
    receipt::now_unix_ms,
};
use cede::{
    GroupMemory,
    scheduler::{JobId, Sample},
};
use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    path::Path,
    sync::{Arc, mpsc},
};

fn measure_targets(
    targets: &[ScopeTarget],
    work_group: Option<&WorkGroup>,
) -> BTreeMap<JobId, u64> {
    if targets.is_empty() {
        return BTreeMap::new();
    }
    let limit = if let Some(group) = work_group {
        group.cgroup().to_owned()
    } else if let Some(limit) = read_cgroup_limits()
        .ok()
        .and_then(|(_, limits)| limits.into_iter().next())
    {
        limit.path
    } else {
        return BTreeMap::new();
    };
    let mut seen = HashSet::new();
    targets
        .iter()
        .filter(|target| process_identity(target.pid) == Some((target.pid, target.start_ticks)))
        .map(|target| (target.id, job_bytes(target.pid, &limit, &mut seen)))
        .collect()
}

pub(super) fn to_scheduler_sample(
    sample: &MemorySample,
    slot_free: bool,
    scope_usage: BTreeMap<JobId, u64>,
) -> Sample {
    Sample {
        cgroup: sample.cgroup.clone(),
        total_memory_bytes: sample.total_memory_bytes,
        available_bytes: sample.memory.available_bytes,
        reserve_bytes: sample.memory.reserve_bytes,
        vm_held_bytes: sample.memory.vm_held_bytes(),
        groups: sample
            .memory
            .limits
            .iter()
            .map(|group| GroupMemory {
                max_bytes: group.max_bytes,
                high_bytes: group.high_bytes,
                current_bytes: group.current_bytes,
                reclaimable_bytes: group.reclaimable_bytes.unwrap_or(0),
            })
            .collect(),
        slot_free,
        scope_usage,
        host: cede::HostReadings::default(),
        host_observed_ns: 0,
        job_disks: BTreeMap::new(),
        cpu: None,
    }
}

struct SamplerDeathGuard {
    owner_tx: mpsc::Sender<OwnerMessage>,
    health: Arc<RuntimeHealth>,
    clean_exit: bool,
}

impl Drop for SamplerDeathGuard {
    fn drop(&mut self) {
        if !self.clean_exit {
            let message = "The service sampler thread died. Stopping the service.".to_owned();
            self.health.record_fatal(message.clone());
            let _ = self.owner_tx.send(OwnerMessage::SamplerDied(message));
        }
    }
}

pub(super) fn sampler_loop(
    state_dir: &Path,
    sampler_rx: &mpsc::Receiver<SamplerMessage>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: Arc<RuntimeHealth>,
    disk_prober: &DiskProber,
    vm_cache: &std::sync::Mutex<crate::linux::host_memory::VmSizeCache>,
    work_group: Option<&WorkGroup>,
) {
    sampler_loop_inner(
        state_dir,
        sampler_rx,
        owner_tx,
        health,
        || memory_with_cgroup_for_service(work_group, vm_cache),
        Some(disk_prober),
        work_group,
    );
}

#[cfg(test)]
pub(super) fn sampler_loop_with(
    state_dir: &Path,
    sampler_rx: &mpsc::Receiver<SamplerMessage>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: Arc<RuntimeHealth>,
    sample_memory: impl FnMut() -> anyhow::Result<MemorySample>,
) {
    sampler_loop_inner(
        state_dir,
        sampler_rx,
        owner_tx,
        health,
        sample_memory,
        None,
        None,
    );
}

fn sample_host_and_disks(
    state_dir: &Path,
    disk_targets: &[DiskTarget],
    disk_prober: Option<&DiskProber>,
    work_group: Option<&WorkGroup>,
) -> (
    Option<Box<HostObservation>>,
    BTreeMap<JobId, cede::DiskReading>,
) {
    if let Some(prober) = disk_prober {
        let jobs_pressure = || read_jobs_pressure(work_group?.cgroup());
        let obs = read_host_observation(state_dir, prober, jobs_pressure);
        let disks = read_job_disks(&obs, disk_targets, prober);
        (Some(Box::new(obs)), disks)
    } else {
        let disks = disk_targets
            .iter()
            .map(|(id, _, _)| (*id, cede::DiskReading::Unreadable))
            .collect();
        (None, disks)
    }
}

fn sampler_loop_inner(
    state_dir: &Path,
    sampler_rx: &mpsc::Receiver<SamplerMessage>,
    owner_tx: &mpsc::Sender<OwnerMessage>,
    health: Arc<RuntimeHealth>,
    mut sample_memory: impl FnMut() -> anyhow::Result<MemorySample>,
    disk_prober: Option<&DiskProber>,
    work_group: Option<&WorkGroup>,
) {
    let mut death_guard = SamplerDeathGuard {
        owner_tx: owner_tx.clone(),
        health,
        clean_exit: false,
    };
    let mut next_hold_id: u64 = 0;
    let mut held_slot: Option<(u64, File)> = None;

    while let Ok(mut message) = sampler_rx.recv() {
        let mut latest_read: Option<(u64, Vec<ScopeTarget>, Vec<DiskTarget>)> = None;
        loop {
            match message {
                SamplerMessage::AdoptSlot(file) => {
                    next_hold_id = 1;
                    held_slot = Some((1, file));
                }
                SamplerMessage::Read {
                    sample_gen,
                    targets,
                    disk_targets,
                } => {
                    latest_read = Some((sample_gen, targets, disk_targets));
                }
                SamplerMessage::ReleaseSlot { hold_id } => {
                    if held_slot
                        .as_ref()
                        .is_some_and(|(current_id, _)| *current_id <= hold_id)
                    {
                        held_slot = None;
                    }
                }
                #[cfg(test)]
                SamplerMessage::PanicForTest => {
                    panic!("simulated sampler thread failure");
                }
            }
            match sampler_rx.try_recv() {
                Ok(next) => message = next,
                Err(_) => break,
            }
        }
        let Some((sample_gen, targets, disk_targets)) = latest_read else {
            continue;
        };
        // Measure running jobs before reading free memory so memory allocated
        // between the two readings cannot count as free twice.
        let scope_usage = measure_targets(&targets, work_group);
        let (host_obs, job_disks) =
            sample_host_and_disks(state_dir, &disk_targets, disk_prober, work_group);
        let readings = host_obs
            .as_deref()
            .map_or_default(HostObservation::readings);
        let host_observed_ns = host_obs.as_deref().map_or(0, |o| o.observed_ns);
        let sampled = sample_memory().and_then(|memory_sample| {
            let slot_hold = if let Some((hold_id, _)) = &held_slot {
                Some(*hold_id)
            } else if let Some(file) = try_acquire_shared_slot(state_dir)? {
                next_hold_id = next_hold_id.saturating_add(1);
                held_slot = Some((next_hold_id, file));
                Some(next_hold_id)
            } else {
                None
            };
            let sampled_at_unix_ms = now_unix_ms()?;
            let boot_ns = boottime_nanos();
            let mut sample = to_scheduler_sample(&memory_sample, slot_hold.is_some(), scope_usage);
            sample.host = readings;
            sample.host_observed_ns = host_observed_ns;
            sample.job_disks = job_disks;
            sample.cpu = read_cpu_times();
            Ok((
                memory_sample,
                sample,
                slot_hold,
                sampled_at_unix_ms,
                boot_ns,
            ))
        });
        let reply = match sampled {
            Ok((memory_sample, sample, slot_hold, sampled_at_unix_ms, boot_ns)) => {
                OwnerMessage::SampleReady {
                    sample_gen,
                    sample,
                    slot_hold,
                    memory_sample: Box::new(memory_sample),
                    host_obs,
                    sampled_at_unix_ms,
                    boot_ns,
                }
            }
            Err(error) => OwnerMessage::SampleFailed {
                sample_gen,
                error: format!("{error:#}"),
            },
        };
        if owner_tx.send(reply).is_err() {
            death_guard.clean_exit = true;
            return;
        }
    }
    death_guard.clean_exit = true;
}

use super::{meminfo_bytes, parse_cgroup_limit_file, read_limits_for_cgroup_path};
use crate::{receipt::GroupLimit, view::WorkGroupReport};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    num::NonZeroU64,
    path::Path,
    process::Command,
    sync::{Mutex, PoisonError},
};

pub(super) struct WorkGroup {
    slice: String,
    cgroup: String,
    owner_max: Option<NonZeroU64>,
    configured: Mutex<(u64, u64)>,
}

impl WorkGroup {
    pub(super) fn create(
        service_cgroup: &str,
        uid: u32,
        owner_max: Option<NonZeroU64>,
    ) -> Result<Self> {
        let user = format!("/user.slice/user-{uid}.slice/user@{uid}.service");
        let slices: Vec<_> = service_cgroup
            .strip_prefix(&user)
            .and_then(|suffix| suffix.strip_prefix('/'))
            .unwrap_or("")
            .split('/')
            .take_while(|part| {
                part.strip_suffix(".slice")
                    .is_some_and(|name| !name.is_empty())
            })
            .collect();
        let parent = slices.last().copied().unwrap_or("app.slice");
        let slice = format!("{}-cedejobs.slice", parent.trim_end_matches(".slice"));
        let parent_path = if slices.is_empty() {
            parent.to_owned()
        } else {
            slices.join("/")
        };
        let group = Self {
            cgroup: format!("{user}/{parent_path}/{slice}"),
            slice,
            owner_max,
            configured: Mutex::default(),
        };
        group.apply(group.desired_limits()?, true)?;
        Ok(group)
    }

    pub(super) fn cgroup(&self) -> &str {
        &self.cgroup
    }

    fn desired_limits(&self) -> Result<(u64, u64)> {
        let info =
            fs::read_to_string("/proc/meminfo").context("Cannot size the Cede work group.")?;
        let total = meminfo_bytes(&info, "MemTotal:")?;
        let swap = meminfo_bytes(&info, "SwapTotal:")?;
        let max = total.saturating_sub(cede::host_reserve_bytes(total));
        let max = self.owner_max.map_or(max, |limit| max.min(limit.get()));
        let page = rustix::param::page_size() as u64;
        let limits = (max / page * page, (swap / 2) / page * page);
        ensure!(limits.0 > 0, "The Cede work group has no memory budget.");
        Ok(limits)
    }

    fn systemctl(&self, operation: &str, options: &[&str], values: &[&str]) -> Result<()> {
        let output = Command::new("systemctl")
            .env_remove("NOTIFY_SOCKET")
            .args(["--user", operation])
            .args(options)
            .arg(&self.slice)
            .args(values)
            .output()
            .with_context(|| format!("Cannot configure the work group {}.", self.slice))?;
        ensure!(
            output.status.success(),
            "Cannot configure the work group {}. {}",
            self.slice,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }

    fn apply(&self, wanted: (u64, u64), start: bool) -> Result<Vec<GroupLimit>> {
        // Publish the new ceiling only after systemd and cgroupfs agree.
        self.systemctl(
            "set-property",
            &["--runtime"],
            &[
                &format!("MemoryMax={}", wanted.0),
                &format!("MemorySwapMax={}", wanted.1),
            ],
        )?;
        if start {
            self.systemctl("start", &[], &[])?;
        }
        let (report, limits) = self.read_limits(wanted)?;
        ensure!(
            (report.memory_max_bytes, report.memory_swap_max_bytes) == wanted,
            "Systemd did not apply the requested limits to {}. Nothing started.",
            self.slice
        );
        *self
            .configured
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = wanted;
        Ok(limits)
    }

    pub(super) fn sample_limits(&self) -> Result<Vec<GroupLimit>> {
        let wanted = self.desired_limits()?;
        let configured = *self
            .configured
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if configured == wanted {
            self.read_limits(configured).map(|(_, limits)| limits)
        } else {
            self.apply(wanted, false)
        }
    }

    pub(super) fn observe(&self) -> Result<(WorkGroupReport, Vec<GroupLimit>)> {
        let configured = *self
            .configured
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.read_limits(configured)
    }

    fn read_limits(&self, configured: (u64, u64)) -> Result<(WorkGroupReport, Vec<GroupLimit>)> {
        let limits = read_limits_for_cgroup_path(&self.cgroup)?;
        let max = limits
            .first()
            .filter(|g| g.path == self.cgroup)
            .and_then(|g| g.max_bytes);
        let swap_path = Path::new("/sys/fs/cgroup")
            .join(self.cgroup.trim_start_matches('/'))
            .join("memory.swap.max");
        let swap = parse_cgroup_limit_file(&swap_path)?;
        let (Some(memory_max_bytes), Some(memory_swap_max_bytes)) = (max, swap) else {
            anyhow::bail!(
                "Cannot verify the work group memory and swap limits on {}. Nothing started.",
                self.cgroup
            );
        };
        ensure!(
            memory_max_bytes <= configured.0 && memory_swap_max_bytes <= configured.1,
            "The work group limits loosened on {}. Nothing started.",
            self.cgroup
        );
        Ok((
            WorkGroupReport {
                cgroup: self.cgroup.clone(),
                memory_max_bytes,
                memory_swap_max_bytes,
            },
            limits,
        ))
    }
}

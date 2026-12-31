use super::{meminfo_bytes, parse_cgroup_limit_file, read_limits_for_cgroup_path};
use crate::{receipt::GroupLimit, view::WorkGroupReport};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    fs,
    num::NonZeroU64,
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, PoisonError},
};

pub(super) struct WorkGroup {
    slice: String,
    cgroup: String,
    owner_max: Option<NonZeroU64>,
    configured: Mutex<(u64, u64)>,
    setting_up: Mutex<()>,
}

/// Limits that cgroupfs confirmed. `groups` starts with the work group itself.
pub(super) struct VerifiedLimits {
    memory_max_bytes: u64,
    pub(super) swap_max_bytes: u64,
    pub(super) groups: Vec<GroupLimit>,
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
            setting_up: Mutex::default(),
        };
        let wanted = group.desired_limits()?;
        group.apply(wanted, wanted)?;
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
        // Paused jobs wait in swap, but other programs need some of it too.
        let limits = (max / page * page, (swap / 5 * 4) / page * page);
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

    /// Set these limits, and remember the ceiling that they must stay under.
    fn apply(&self, limits: (u64, u64), ceiling: (u64, u64)) -> Result<VerifiedLimits> {
        // Publish the new ceiling only after systemd and cgroupfs agree.
        self.systemctl(
            "set-property",
            &["--runtime"],
            &[
                &format!("MemoryMax={}", limits.0),
                &format!("MemorySwapMax={}", limits.1),
            ],
        )?;
        self.systemctl("start", &[], &[])?;
        let verified = self.read_limits(ceiling)?;
        ensure!(
            (verified.memory_max_bytes, verified.swap_max_bytes) == limits,
            "Systemd did not apply the requested limits to {}.",
            self.slice
        );
        *self
            .configured
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = ceiling;
        Ok(verified)
    }

    fn configured(&self) -> (u64, u64) {
        *self
            .configured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Read the limits before a job starts. If the computer's memory changed, or
    /// someone stopped the group or loosened its limits, set the group up again.
    /// This can run `systemctl`, so status and doctor must not call it.
    pub(super) fn ensure_limits(&self) -> Result<VerifiedLimits> {
        let wanted = self.desired_limits()?;
        if self.configured() == wanted
            && let Ok(limits) = self.read_limits(wanted)
        {
            return Ok(limits);
        }
        // One at a time, so that an older reading cannot replace a newer limit.
        let _one = self
            .setting_up
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.desired_limits()
            .and_then(|wanted| self.apply(self.keep_tighter(wanted)?, wanted))
            .map_err(|error| anyhow!("{error:#} Nothing started."))
    }

    /// Keep a limit that the owner made tighter than Cede last set it.
    fn keep_tighter(&self, wanted: (u64, u64)) -> Result<(u64, u64)> {
        let directory = self.directory();
        if !directory.is_dir() {
            return Ok(wanted);
        }
        let configured = self.configured();
        let keep = |file, configured, wanted: u64| {
            let current = parse_cgroup_limit_file(&directory.join(file))?;
            let owners = current.filter(|&current| current < configured);
            anyhow::Ok(owners.map_or(wanted, |current| current.min(wanted)))
        };
        Ok((
            keep("memory.max", configured.0, wanted.0)?,
            keep("memory.swap.max", configured.1, wanted.1)?,
        ))
    }

    fn directory(&self) -> PathBuf {
        Path::new("/sys/fs/cgroup").join(self.cgroup.trim_start_matches('/'))
    }

    /// Read the limits without changing anything.
    pub(super) fn verified_limits(&self) -> Result<VerifiedLimits> {
        self.read_limits(self.configured())
            .map_err(|error| anyhow!("{error:#} Nothing started."))
    }

    /// What status and doctor show, also when the limits are gone.
    pub(super) fn report(&self) -> (WorkGroupReport, Vec<GroupLimit>) {
        let mut report = WorkGroupReport {
            cgroup: self.cgroup.clone(),
            memory_max_bytes: None,
            memory_swap_max_bytes: None,
            error: None,
        };
        match self.read_limits(self.configured()) {
            Ok(limits) => {
                report.memory_max_bytes = Some(limits.memory_max_bytes);
                report.memory_swap_max_bytes = Some(limits.swap_max_bytes);
                (report, limits.groups)
            }
            Err(error) => {
                report.error = Some(format!("{error:#}"));
                let groups = read_limits_for_cgroup_path(&self.cgroup).unwrap_or_default();
                (report, groups)
            }
        }
    }

    fn read_limits(&self, configured: (u64, u64)) -> Result<VerifiedLimits> {
        let directory = self.directory();
        ensure!(
            directory.is_dir(),
            "The work group {} is stopped.",
            self.cgroup
        );
        let groups = read_limits_for_cgroup_path(&self.cgroup)?;
        let max = groups
            .first()
            .filter(|g| g.path == self.cgroup)
            .and_then(|g| g.max_bytes);
        let swap = parse_cgroup_limit_file(&directory.join("memory.swap.max"))?;
        let (Some(memory_max_bytes), Some(swap_max_bytes)) = (max, swap) else {
            anyhow::bail!(
                "The work group {} has no memory limit or no swap limit.",
                self.cgroup
            );
        };
        ensure!(
            memory_max_bytes <= configured.0 && swap_max_bytes <= configured.1,
            "The limits of the work group {} were raised.",
            self.cgroup
        );
        Ok(VerifiedLimits {
            memory_max_bytes,
            swap_max_bytes,
            groups,
        })
    }
}

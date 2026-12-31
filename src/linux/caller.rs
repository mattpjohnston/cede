//! Identify the process that asked for work and carry its environment.
use super::{
    current_cgroup_path, ensure_limits_preserved, process::process_identity_for_raw_pid,
    process_cgroup_path, read_limits_for_cgroup_path,
};
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{
        Access, FsWord, MemfdFlags, Mode, SealFlags, access, fcntl_add_seals, fcntl_get_seals,
        memfd_create, statfs,
    },
    process::{
        Resource, Rlimit, getpid, getpriority_process, getrlimit, setpriority_process, setrlimit,
        umask,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::FileExt},
    },
    path::Path,
};

pub struct Caller {
    // (pid, starttime ticks) so a reused process ID cannot pass as the caller.
    pub identity: (u32, u64),
    pub cgroup: String,
}

impl Caller {
    pub fn current() -> Result<(String, u64)> {
        let (_, start_ticks) = process_identity_for_raw_pid(getpid().as_raw_pid())
            .context("Cede cannot read its own process start time. Nothing started.")?;
        Ok((current_cgroup_path()?, start_ticks))
    }

    /// Compare what the client said about itself with what the kernel reports
    /// now. A mismatch means it exited, its ID was reused or it moved.
    pub fn verify(pid: i32, stated_cgroup: &str, stated_start_ticks: u64) -> Result<Self> {
        let identity = process_identity_for_raw_pid(pid).filter(|_| !has_exited(pid));
        let cgroup = process_cgroup_path(&pid.to_string()).ok();
        let unchanged = identity.is_some_and(|(_, ticks)| ticks == stated_start_ticks)
            && cgroup.as_deref() == Some(stated_cgroup)
            && process_identity_for_raw_pid(pid) == identity;
        identity
            .filter(|_| unchanged)
            .map(|identity| Self {
                identity,
                cgroup: stated_cgroup.to_owned(),
            })
            .context("The caller exited or changed cgroup during the request. Nothing started.")
    }

    /// Refuse to place a command where one of the caller's limits would stop
    /// applying to it.
    pub fn check_placement(&self, target_cgroup: &str) -> Result<()> {
        let limits = read_limits_for_cgroup_path(&self.cgroup)
            .context("Cede cannot read the caller's memory limits. Nothing started.")?;
        ensure_limits_preserved(target_cgroup, &limits)
    }

    /// Check again before launch, because a limit can change while a request
    /// waits. If the caller's cgroup has been removed, for example because its
    /// terminal closed, check from the nearest ancestor that remains.
    pub fn recheck_placement(&self, target_cgroup: &str) -> Result<()> {
        let root = Path::new("/sys/fs/cgroup");
        for cgroup in Path::new(&self.cgroup).ancestors() {
            let relative = cgroup.strip_prefix("/")?;
            if relative.as_os_str().is_empty() {
                break;
            }
            let path = cgroup.to_str().context("invalid cgroup path")?;
            match read_limits_for_cgroup_path(path) {
                Ok(limits) => return ensure_limits_preserved(target_cgroup, &limits),
                Err(error) if root.join(relative).try_exists()? => {
                    return Err(error)
                        .context("Cede cannot read the caller's memory limits. Nothing started.");
                }
                Err(_) => {}
            }
        }
        Ok(())
    }
}

/// An exited process keeps its ID and cgroup until its parent collects it.
fn has_exited(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
        stat.rsplit_once(") ")
            .is_none_or(|(_, rest)| rest.starts_with(['Z', 'X', 'x']))
    })
}

/// Where a job keeps temporary files when `/tmp` is held in memory and its caller
/// set no `TMPDIR`. Files left in such a `/tmp` use memory after the job has ended.
pub fn disk_temp_dir() -> Option<(&'static str, &'static str)> {
    const DISK: &str = "/var/tmp";
    const TMPFS_MAGIC: FsWord = 0x0102_1994;
    let in_memory = |path| statfs(path).map(|fs| fs.f_type == TMPFS_MAGIC);
    let use_disk = std::env::var_os("TMPDIR").is_none()
        && in_memory("/tmp") == Ok(true)
        && in_memory(DISK) == Ok(false)
        && access(DISK, Access::WRITE_OK | Access::EXEC_OK).is_ok();
    use_disk.then_some(("TMPDIR", DISK))
}

/// Everything that `ulimit` can set.
const LIMITS: [Resource; 16] = [
    Resource::As,
    Resource::Core,
    Resource::Cpu,
    Resource::Data,
    Resource::Fsize,
    Resource::Locks,
    Resource::Memlock,
    Resource::Msgqueue,
    Resource::Nice,
    Resource::Nofile,
    Resource::Nproc,
    Resource::Rss,
    Resource::Rtprio,
    Resource::Rttime,
    Resource::Sigpending,
    Resource::Stack,
];

/// What a command gets from the process that starts it, besides its environment, its
/// directory and its streams.
#[derive(Serialize, Deserialize)]
pub struct Settings {
    umask: u32,
    nice: i32,
    /// The soft value of each of `LIMITS`. `None` is no limit.
    limits: [Option<u64>; LIMITS.len()],
}

impl Settings {
    fn current() -> Result<Self> {
        // The only way to read the mask is to set one.
        let mask = umask(Mode::RWXG | Mode::RWXO);
        umask(mask);
        Ok(Self {
            umask: mask.bits(),
            nice: getpriority_process(None)?,
            limits: LIMITS.map(|which| getrlimit(which).current),
        })
    }

    /// Start a command with these settings, then take the old ones back. The parent of a
    /// job still has files to write. It could never raise a hard limit again, so only the
    /// soft ones change. It cannot take its old nice value back either, but needs little
    /// processor time.
    pub fn during<T>(&self, start: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        if self.nice > getpriority_process(None)? {
            setpriority_process(None, self.nice)?;
        }
        let own = LIMITS.map(getrlimit);
        for ((which, soft), own) in LIMITS.into_iter().zip(self.limits).zip(&own) {
            // A soft limit cannot be above the hard one.
            let current = [soft, own.maximum].into_iter().flatten().min();
            let maximum = own.maximum;
            setrlimit(which, Rlimit { current, maximum })?;
        }
        let mask = umask(Mode::from_bits_truncate(self.umask));
        let started = start();
        umask(mask);
        for (which, own) in LIMITS.into_iter().zip(own) {
            setrlimit(which, own)?;
        }
        started
    }
}

const MAX_ENV: u64 = 4 * 1024 * 1024;

/// The caller's settings and environment in a sealed memory file. It never touches disk,
/// and nobody can change it after the service accepts it.
pub struct CallerEnv(File);

impl CallerEnv {
    pub fn capture() -> Result<Self> {
        let mut bytes = serde_json::to_vec(&Settings::current()?)?;
        bytes.push(0);
        let temp = disk_temp_dir().map(|(key, value)| (key.into(), value.into()));
        for (key, value) in std::env::vars_os().chain(temp) {
            bytes.extend_from_slice(key.as_bytes());
            bytes.push(b'=');
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(0);
        }
        let mut file = File::from(memfd_create(
            "cede-env",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?);
        file.write_all(&bytes)?;
        fcntl_add_seals(
            &file,
            SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
        )?;
        Self::from_fd(file.into())
    }

    pub fn from_fd(fd: OwnedFd) -> Result<Self> {
        // Only a memory file has seals, so this also rejects a pipe that would
        // block the reader.
        let seals = fcntl_get_seals(&fd).unwrap_or(SealFlags::empty());
        ensure!(
            seals.contains(SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE),
            "The caller environment must be a sealed memory file. Nothing started."
        );
        let file = File::from(fd);
        ensure!(
            file.metadata()?.len() <= MAX_ENV,
            "The caller environment exceeds 4 MiB. Nothing started."
        );
        Ok(Self(file))
    }

    pub fn unpack(&self) -> Result<(Settings, Vec<(OsString, OsString)>)> {
        let mut bytes = vec![0; usize::try_from(self.0.metadata()?.len())?];
        self.0
            .read_exact_at(&mut bytes, 0)
            .context("Cede cannot read the caller environment. Nothing started.")?;
        let mut entries = bytes.split(|&b| b == 0);
        let settings = serde_json::from_slice(entries.next().unwrap_or_default())
            .context("Cede cannot read the caller's umask and limits. Nothing started.")?;
        let vars = entries
            .filter_map(|entry| {
                // Like the standard library, allow a name that starts with '='.
                let split = entry.iter().skip(1).position(|&b| b == b'=')? + 1;
                Some((
                    OsStr::from_bytes(&entry[..split]).to_owned(),
                    OsStr::from_bytes(&entry[split + 1..]).to_owned(),
                ))
            })
            .collect();
        Ok((settings, vars))
    }
}

impl AsFd for CallerEnv {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

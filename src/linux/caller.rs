//! Identify the process that asked for work and carry its environment.
use super::{
    current_cgroup_path, ensure_limits_preserved, process::process_identity_for_raw_pid,
    process_cgroup_path, read_limits_for_cgroup_path,
};
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{
        Access, AtFlags, CWD, FsWord, MemfdFlags, Mode, SealFlags, StatxFlags, access,
        fcntl_add_seals, fcntl_get_seals, memfd_create, statfs, statx,
    },
    io::Errno,
    process::{
        Resource, Rlimit, getpid, getpriority_process, getrlimit, setpriority_process, setrlimit,
        umask,
    },
    thread::{CapabilitySet, CapabilitySets, set_capabilities},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    fs::{File, read_dir, read_to_string},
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

const GONE: &str = "The caller exited or changed cgroup during the request. Nothing started.";
const ELSEWHERE: &str = "This command and the Cede service are not in the same sandbox or container. Nothing started. Run the command without Cede, or start it where the service runs.";
const HIDDEN: &str = "Cede cannot check whether this command was started in a sandbox. Nothing started. If newgrp or sg started this shell, use another one.";

impl Caller {
    /// What a client says about itself. It gives up its capabilities first. The kernel
    /// hides a process from the service if it has one that the service lacks, and
    /// systemd can give one to a login at the PC itself.
    pub fn current() -> Result<(String, u64)> {
        let none = CapabilitySet::empty();
        let _ = set_capabilities(
            None,
            CapabilitySets {
                effective: none,
                permitted: none,
                inheritable: none,
            },
        );
        let (_, start_ticks) = process_identity_for_raw_pid(getpid().as_raw_pid())
            .context("Cede cannot read its own process start time. Nothing started.")?;
        Ok((current_cgroup_path()?, start_ticks))
    }

    /// Compare what the client said about itself with what the kernel reports
    /// now. A mismatch means it exited, its ID was reused or it moved.
    pub fn verify(pid: i32, stated_cgroup: &str, stated_start_ticks: u64) -> Result<Self> {
        // The kernel reports 0 for a process outside the service's PID namespace.
        ensure!(pid != 0, ELSEWHERE);
        let identity = process_identity_for_raw_pid(pid).context(GONE)?;
        let elsewhere = is_elsewhere(
            &Path::new("/proc").join(pid.to_string()),
            Path::new("/proc/self"),
        );
        let cgroup = process_cgroup_path(&pid.to_string()).ok();
        // Only now is it certain that all of this was about the caller.
        let still_there = !has_exited(pid) && process_identity_for_raw_pid(pid) == Some(identity);
        ensure!(still_there, GONE);
        // A sandbox can also change what the caller sees of its cgroup and start time.
        ensure!(!elsewhere.context(HIDDEN)?, ELSEWHERE);
        ensure!(
            identity.1 == stated_start_ticks && cgroup.as_deref() == Some(stated_cgroup),
            GONE
        );
        Ok(Self {
            identity,
            cgroup: stated_cgroup.to_owned(),
        })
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

/// Whether a process sees another system than the service, or is more restricted. A
/// command runs beside the service, so it would leave the caller's sandbox. Both paths
/// are folders in `/proc`.
fn is_elsewhere(caller: &Path, service: &Path) -> std::io::Result<bool> {
    // Every kind of namespace that this kernel has. After a chroot, only `root` differs.
    let mut links = Vec::new();
    for namespace in read_dir(service.join("ns"))? {
        links.push(Path::new("ns").join(namespace?.file_name()));
    }
    links.push("root".into());
    for link in links {
        // A bind mount shows the same inode in another place, so the mount counts too.
        let id = |process: &Path| {
            let fields = StatxFlags::BASIC_STATS | StatxFlags::MNT_ID;
            let to = statx(CWD, process.join(&link), AtFlags::empty(), fields)?;
            let device = (to.stx_dev_major, to.stx_dev_minor);
            Ok::<_, std::io::Error>((device, to.stx_ino, to.stx_mnt_id))
        };
        if id(caller)? != id(service)? {
            return Ok(true);
        }
    }
    // A program that sandboxes itself without root, with seccomp or Landlock, must
    // first set `no_new_privs`. A process can never drop either of the two again.
    let caller = read_to_string(caller.join("status"))?;
    let service = read_to_string(service.join("status"))?;
    let restrictions = ["NoNewPrivs:", "Seccomp:", "Seccomp_filters:"];
    Ok(restrictions.iter().any(|name| {
        let value = |status: &str| {
            let line = status.lines().find_map(|line| line.strip_prefix(name))?;
            line.trim().parse::<u32>().ok()
        };
        value(&caller) > value(&service)
    }))
}

/// An exited process keeps its ID and cgroup until its parent collects it.
fn has_exited(pid: i32) -> bool {
    read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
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
    /// The soft and the hard value of each of `LIMITS`. `None` is no limit.
    limits: [(Option<u64>, Option<u64>); LIMITS.len()],
}

impl Settings {
    fn current() -> Result<Self> {
        // The only way to read the mask is to set one.
        let mask = umask(Mode::RWXG | Mode::RWXO);
        umask(mask);
        Ok(Self {
            umask: mask.bits(),
            nice: getpriority_process(None)?,
            limits: LIMITS.map(|which| {
                let limit = getrlimit(which);
                (limit.current, limit.maximum)
            }),
        })
    }

    /// Give this process these settings, as far as the service may.
    pub fn apply(&self) -> io::Result<()> {
        umask(Mode::from_bits_truncate(self.umask));
        match setpriority_process(None, self.nice) {
            // Most users may not raise a priority again.
            Err(Errno::ACCESS | Errno::PERM) => {}
            result => result?,
        }
        for (which, (soft, hard)) in LIMITS.into_iter().zip(self.limits) {
            let own = getrlimit(which).maximum;
            let up_to_own = |limit| [limit, own].into_iter().flatten().min();
            let (current, maximum) = (up_to_own(soft), up_to_own(hard));
            setrlimit(which, Rlimit { current, maximum })?;
        }
        Ok(())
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

    pub fn unpack(self) -> Result<(Settings, Vec<(OsString, OsString)>)> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{create_dir_all, hard_link, remove_file, write};

    #[test]
    fn each_difference_from_the_service_counts() {
        let dir = tempfile::tempdir().unwrap();
        let (caller, service) = (dir.path().join("7"), dir.path().join("self"));
        let links = ["root", "ns/mnt", "ns/net", "ns/user", "ns/a_new_kind"];
        for link in links {
            for process in [&caller, &service] {
                create_dir_all(process.join(link).parent().unwrap()).unwrap();
            }
            write(service.join(link), "").unwrap();
            hard_link(service.join(link), caller.join(link)).unwrap();
        }
        let status = |process: &Path, privs, mode, filters| {
            let text =
                format!("NoNewPrivs:\t{privs}\nSeccomp:\t{mode}\nSeccomp_filters:\t{filters}\n");
            write(process.join("status"), text).unwrap();
        };
        for (of_caller, of_service, expected) in [
            ((0, 0, 0), (0, 0, 0), false),
            ((1, 0, 0), (0, 0, 0), true),
            ((0, 2, 0), (0, 0, 0), true),
            ((0, 2, 2), (0, 2, 1), true),
            ((1, 2, 1), (1, 2, 1), false),
            ((0, 0, 0), (1, 2, 1), false),
        ] {
            status(&caller, of_caller.0, of_caller.1, of_caller.2);
            status(&service, of_service.0, of_service.1, of_service.2);
            assert_eq!(is_elsewhere(&caller, &service).unwrap(), expected);
        }
        for link in links {
            let path = caller.join(link);
            remove_file(&path).unwrap();
            assert!(is_elsewhere(&caller, &service).is_err(), "{link}");
            write(&path, "").unwrap();
            assert!(is_elsewhere(&caller, &service).unwrap(), "{link}");
            remove_file(&path).unwrap();
            hard_link(service.join(link), &path).unwrap();
        }
        assert!(!is_elsewhere(&caller, &service).unwrap());
    }

    #[test]
    fn a_caller_without_a_process_id_here_is_refused() {
        let error = Caller::verify(0, "/", 0).err().unwrap();
        assert_eq!(error.to_string(), ELSEWHERE);
    }
}

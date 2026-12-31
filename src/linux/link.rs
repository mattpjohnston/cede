//! A link to `cede` with the name of another program, such as `cargo`, in a folder that
//! comes first in `PATH`. Heavy uses of that program become jobs, and its other uses run
//! as if the link were not there.
mod uses;

use super::{
    current_cgroup_path, ensure_limits_preserved, read_limits_for_cgroup_path,
    scope::job_of_unit,
    service::{PrintId, RunRequest, Submitted, ping_service, submit},
};
use crate::{job_key::parse_label, receipt::sanitize_terminal_text};
use anyhow::Result;
use rustix::fs::{Access, access};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, IsTerminal},
    num::NonZeroU64,
    os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

const NEED: NonZeroU64 = NonZeroU64::new(512 * 1024 * 1024).unwrap();
const WAIT_MS: u64 = 60 * 60 * 1000;

/// The real program gets this variable, see `Visits`.
const VISITS: &str = "CEDE_LINK_VISITS";
/// More than any script needs, and few enough for the PC if each visit starts a process.
const MAX_VISITS: usize = 50;

pub struct Link {
    name: OsString,
    args: Vec<OsString>,
}

impl Link {
    /// The link that started this process, or `None` if it was called `cede`.
    pub fn used() -> Option<Self> {
        let mut args = env::args_os();
        let name = Path::new(&args.next()?).file_name()?.to_owned();
        let args = args.collect();
        (!name.as_bytes().starts_with(b"cede")).then_some(Self { name, args })
    }

    /// Run the program, as a job or directly. Returns an exit code.
    pub fn run(self, state_dir: impl FnOnce() -> Result<PathBuf>) -> Result<u8> {
        let programs = programs(&self.name);
        let name = self.name.to_string_lossy();
        let Some(program) = programs.first() else {
            say(&format!(
                "This {name} is a link to Cede, and PATH has no other {name} after it."
            ));
            return Ok(127);
        };
        let args: Vec<_> = self.args.iter().map(|arg| arg.to_string_lossy()).collect();
        let args: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
        let kind = uses::heavy_use(&name, &args, io::stdin().is_terminal());
        if let Some(kind) = kind.filter(|_| !self.stays_with_caller()) {
            let state = state_dir()?;
            if !leaves_a_limit_above(&state) {
                return Ok(self.submit(&state, &kind, program));
            }
        }
        Ok(self.become_program(&programs))
    }

    /// Whether a job would lose something that the caller has. The service refuses what this
    /// cannot see, such as another kind of sandbox.
    fn stays_with_caller(&self) -> bool {
        // A shell writes `<(command)` as a file that only its own children have.
        let own_file = |arg: &OsString| {
            let arg = arg.to_string_lossy();
            arg.contains("/dev/fd/") || arg.contains("/proc/self/fd/")
        };
        // A job already counts everything that it starts. And no job can be below a cgroup that
        // has processes of its own, so it would leave the limit of that.
        let bounded = |cgroup: String| {
            cgroup.split('/').any(|unit| job_of_unit(unit).is_some())
                || read_limits_for_cgroup_path(&cgroup)
                    .is_ok_and(|limits| limits.iter().any(|limit| limit.path == cgroup))
        };
        // A program that sandboxes itself without root must set this first.
        let sandboxed = |status: String| status.lines().any(|line| line == "NoNewPrivs:\t1");
        self.args.iter().any(own_file)
            || current_cgroup_path().is_ok_and(bounded)
            || fs::read_to_string("/proc/self/status").is_ok_and(sandboxed)
    }

    fn submit(mut self, state: &Path, kind: &str, program: &Path) -> u8 {
        self.args.insert(0, program.into());
        let label = parse_label(kind).ok();
        let request = RunRequest {
            bytes: NEED,
            limit_bytes: None,
            wait_ms: WAIT_MS,
            stop_on_disconnect: true,
            keep_output: false,
            key: None,
            label: label.as_deref(),
            vm: false,
            print_id: PrintId::WithNews,
            command: &self.args,
        };
        let (code, nothing_started) = match submit(state, &request) {
            Ok(Submitted::Ended(code)) => (code, false),
            Ok(Submitted::Refused(code)) => (code, true),
            Ok(Submitted::KeyHeldBy(_)) => (1, false),
            Err(error) => {
                let message = format!("{error:#}");
                say(&message);
                (1, message.contains("Nothing started."))
            }
        };
        if nothing_started {
            say(&format!(
                "This {} is a link to Cede. The program itself is {}.",
                self.name.display(),
                program.display()
            ));
        }
        code
    }

    /// Become the program, as if the link were not there. Returns only if that failed.
    fn become_program(&self, programs: &[PathBuf]) -> u8 {
        let visits = Visits::of(self);
        // The first time back can be a script that starts itself again. After that, the
        // program was looking for one that comes after itself in `PATH`.
        let next = visits.same_line.saturating_sub(1).min(programs.len() - 1);
        let program = &programs[next];
        if visits.any >= MAX_VISITS {
            say(&format!(
                "This {} is a link to Cede. It and {} start each other without end, so Cede stopped them.",
                self.name.display(),
                program.display()
            ));
            return 126;
        }
        let error = Command::new(program)
            .args(&self.args)
            .env(VISITS, visits.next())
            .exec();
        say(&format!("Cannot start {}. {error}", program.display()));
        126
    }
}

/// How this process has come to a link. Version managers such as pyenv can look up the
/// program that comes after them in `PATH` by name. They find the link again, which would
/// start them again without end.
struct Visits {
    /// How many links are above this one.
    any: usize,
    /// How many of them in a row, up to this one, had the same command line and folder.
    same_line: usize,
    line: u64,
}

impl Visits {
    fn of(used: &Link) -> Self {
        let mut line = DefaultHasher::new();
        // A script for all parts of a project can start itself for each part.
        (&used.name, &used.args, env::current_dir().ok()).hash(&mut line);
        let line = line.finish();
        let before = || {
            let value = env::var(VISITS).ok()?;
            let mut numbers = value.split(' ');
            let any = numbers.next()?.parse().ok()?;
            let same_line = numbers.next()?.parse().ok()?;
            let is_same = numbers.next()? == line.to_string();
            Some((any, if is_same { same_line } else { 0 }))
        };
        let (any, same_line) = before().unwrap_or_default();
        Self {
            any,
            same_line,
            line,
        }
    }

    fn next(&self) -> String {
        format!("{} {} {}", self.any + 1, self.same_line + 1, self.line)
    }
}

fn say(message: &str) {
    let message = sanitize_terminal_text(message);
    crate::stderr::write_line(format_args!("cede: {message}"));
}

/// The programs with this name that come after the link in `PATH`.
fn programs(name: &OsStr) -> Vec<PathBuf> {
    let file = |path: &Path| fs::metadata(path).ok().map(|file| (file.dev(), file.ino()));
    let own = file(Path::new("/proc/self/exe"));
    let is_link = |path: &PathBuf| own.is_some() && file(path) == own;
    let path = env::var_os("PATH").unwrap_or_default();
    let places: Vec<PathBuf> = env::split_paths(&path)
        // An empty entry is the working directory.
        .map(|dir| Path::new(".").join(dir).join(name))
        .collect();
    let after = places.iter().position(is_link).map_or(0, |at| at + 1);
    let can_run = |path: &PathBuf| path.is_file() && access(path, Access::EXEC_OK).is_ok();
    let places = places.into_iter().skip(after);
    places
        .filter(|path| can_run(path) && !is_link(path))
        .collect()
}

/// Whether a job would leave a memory limit further up that also holds the caller. The service
/// refuses such a job.
fn leaves_a_limit_above(state: &Path) -> bool {
    let limits = current_cgroup_path().and_then(|cgroup| read_limits_for_cgroup_path(&cgroup));
    let limits = limits.unwrap_or_default();
    // The limit can cover the jobs too.
    !limits.is_empty()
        && ping_service(state).is_ok_and(|(.., work_group)| {
            work_group.is_some_and(|group| ensure_limits_preserved(&group.cgroup, &limits).is_err())
        })
}

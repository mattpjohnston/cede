//! A link to `cede` with the name of another program, such as `cargo`, in a folder that
//! comes first in `PATH`. Heavy uses of that program become jobs, and its other uses run
//! as if the link were not there.
use super::{
    current_cgroup_path, ensure_limits_preserved, read_limits_for_cgroup_path,
    scope::job_of_unit,
    service::{PrintId, RunRequest, Submitted, ping_service, submit},
};
use crate::{job_key::parse_label, receipt::sanitize_terminal_text};
use anyhow::Result;
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    num::NonZeroU64,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
};

/// Programs with light and heavy uses: the name, the words that start a heavy use, and
/// the words that come before another program. An empty word is a use without any.
const MIXED: &[(&str, &[&str], &[&str])] = &[
    ("bazel", &["build", "test"], &[]),
    ("bun", SCRIPTS, &["run", "x"]),
    ("bundle", &[], &["exec"]),
    ("bunx", &[], &["--"]),
    ("cargo", CARGO, &[]),
    ("cmake", &["--build"], &[]),
    ("dotnet", &["build", "publish", "test"], &[]),
    ("go", &["build", "install", "test", "vet"], &[]),
    ("golangci-lint", &["run"], &[]),
    ("gradle", &["", "assemble", "build", "check", "test"], &[]),
    ("make", &["", "all", "build", "check", "lint", "test"], &[]),
    (
        "mvn",
        &["compile", "install", "package", "test", "verify"],
        &[],
    ),
    ("next", &["build"], &[]),
    ("npm", SCRIPTS, &["exec", "run", "run-script"]),
    ("npx", &[], &["--"]),
    ("nx", SCRIPTS, &["run-many"]),
    ("playwright", &["test"], &[]),
    ("pnpm", SCRIPTS, &["dlx", "exec", "run"]),
    ("poetry", &[], &["run"]),
    ("python", &["unittest"], &["-m"]),
    ("swift", &["build", "test"], &[]),
    ("turbo", SCRIPTS, &["run"]),
    ("uv", &[], &["run"]),
    ("vite", &["build"], &[]),
    ("yarn", SCRIPTS, &["exec", "run"]),
    ("zig", &["build", "test"], &[]),
];
const CARGO: &[&str] = &[
    "bench", "build", "check", "clippy", "doc", "install", "llvm-cov", "miri", "nextest", "test",
];
const SCRIPTS: &[&str] = &[
    "build",
    "check",
    "coverage",
    "lint",
    "test",
    "typecheck",
    "verify",
];
/// Programs that are always heavy, for when one of the programs above runs them. A link
/// with any name that is not in `MIXED` is always heavy too.
const HEAVY: &[&str] = &[
    "ctest", "eslint", "jest", "mocha", "mypy", "ninja", "nox", "pyright", "pytest", "rspec",
    "tox", "tsc", "vitest", "vue-tsc",
];
/// Options in front of the first word that take the next word as their value.
const VALUES: &[&str] = &[
    "-C",
    "-F",
    "-f",
    "-p",
    "-w",
    "--cwd",
    "--dir",
    "--directory",
    "--extra",
    "--filter",
    "--group",
    "--package",
    "--prefix",
    "--project",
    "--python",
    "--with",
    "--workspace",
];

const NEED: NonZeroU64 = NonZeroU64::new(512 * 1024 * 1024).unwrap();
const WAIT_MS: u64 = 60 * 60 * 1000;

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
        (!is_cede(&name)).then_some(Self { name, args })
    }

    /// Run the program, as a job or directly. Returns an exit code.
    pub fn run(mut self, state: &Path) -> u8 {
        let name = self.name.to_string_lossy().into_owned();
        let say = |message: &str| {
            let message = sanitize_terminal_text(message);
            crate::stderr::write_line(format_args!("cede: {message}"));
        };
        let Some(program) = real_program(&self.name) else {
            say(&format!(
                "This {name} is a link to Cede, and PATH has no other {name}."
            ));
            return 127;
        };
        let args: Vec<&str> = self.args.iter().filter_map(|arg| arg.to_str()).collect();
        let label = label(&name, &args).and_then(|label| parse_label(&label).ok());
        let Some(label) = label.filter(|_| !stays_with_caller(state).unwrap_or(false)) else {
            let error = Command::new(&program).args(&self.args).exec();
            say(&format!("Cannot start {}. {error}", program.display()));
            return 126;
        };
        self.args.insert(0, program.clone().into());
        let request = RunRequest {
            bytes: NEED,
            limit_bytes: None,
            wait_ms: WAIT_MS,
            stop_on_disconnect: true,
            keep_output: false,
            key: None,
            label: Some(&label),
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
                "This {name} is a link to Cede. To run it without Cede, use {}.",
                program.display()
            ));
        }
        code
    }
}

fn is_cede(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b"cede")
}

/// The next program with this name in `PATH` that is not a link to Cede.
fn real_program(name: &OsStr) -> Option<PathBuf> {
    let own = fs::metadata("/proc/self/exe").ok()?;
    let is_real = |path: &PathBuf| {
        fs::metadata(path).is_ok_and(|file| {
            file.is_file()
                && file.permissions().mode() & 0o111 != 0
                && (file.dev(), file.ino()) != (own.dev(), own.ino())
        }) && !fs::canonicalize(path).is_ok_and(|path| path.file_name().is_some_and(is_cede))
    };
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(is_real)
}

/// Whether the program has to run where its caller is. A job already counts everything
/// that it starts. Any other caller may have a sandbox or a memory limit of its own, and
/// a new job would leave it.
fn stays_with_caller(state: &Path) -> Result<bool> {
    let cgroup = current_cgroup_path()?;
    if cgroup.split('/').any(|unit| job_of_unit(unit).is_some()) {
        return Ok(true);
    }
    // A program that sandboxes itself without root must set this first.
    let status = fs::read_to_string("/proc/self/status")?;
    if status.lines().any(|line| line == "NoNewPrivs:\t1") {
        return Ok(true);
    }
    let (.., Some(work_group)) = ping_service(state)? else {
        return Ok(false);
    };
    let limits = read_limits_for_cgroup_path(&cgroup)?;
    Ok(ensure_limits_preserved(&work_group.cgroup, &limits).is_err())
}

/// The kind of a heavy use, such as `cargo-test`, or `None` for a light one. It has only
/// the name of the link and words from the lists above, never another argument.
fn label(name: &str, args: &[&str]) -> Option<String> {
    let name = if name.starts_with("python") {
        "python"
    } else {
        name
    };
    // This runs until someone stops it, and would hold back other jobs for as long.
    let watches = |arg: &&str| matches!(*arg, "watch" | "--watch") || arg.ends_with(":watch");
    if args.iter().any(watches) {
        return None;
    }
    let Some((_, tasks, verbs)) = MIXED.iter().find(|(mixed, ..)| *mixed == name) else {
        return Some(name.to_owned());
    };
    let mut rest = args;
    loop {
        let (word, more) = rest
            .split_first()
            .map_or(("", rest), |(word, more)| (*word, more));
        let task = word.split(':').next().unwrap_or_default();
        if tasks.contains(&task) {
            return Some(if task.is_empty() {
                name.to_owned()
            } else {
                format!("{name}-{}", task.trim_start_matches('-'))
            });
        }
        rest = if word.is_empty() {
            return None;
        } else if VALUES.contains(&word) {
            more.get(1..).unwrap_or_default()
        } else if verbs.contains(&word)
            || word.starts_with(['-', '+'])
            || word.contains('=')
            || word.bytes().all(|b| b.is_ascii_digit())
        {
            more
        } else if verbs.is_empty() {
            return None;
        } else {
            let program = word.rsplit('/').next()?;
            let known = HEAVY.contains(&program) || MIXED.iter().any(|(name, ..)| *name == program);
            return known.then(|| label(program, more)).flatten();
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_heavy_uses_get_a_label() {
        for (line, expected) in [
            ("cargo test --lib secret_name", Some("cargo-test")),
            (
                "cargo +nightly --locked clippy --all-targets",
                Some("cargo-clippy"),
            ),
            ("cargo fmt --check", None),
            ("cargo metadata", None),
            ("cargo", None),
            ("go test ./...", Some("go-test")),
            ("go -C sub build", Some("go-build")),
            ("go env", None),
            ("golangci-lint run", Some("golangci-lint-run")),
            ("make", Some("make")),
            ("make -j 8", Some("make")),
            ("make -C src CC=clang check", Some("make-check")),
            ("make deploy", None),
            ("cmake --build build", Some("cmake-build")),
            ("cmake -S . -B build", None),
            ("npm test", Some("npm-test")),
            ("npm run build:css", Some("npm-build")),
            ("npm --prefix web run lint", Some("npm-lint")),
            ("npm run dev", None),
            ("npm run test:watch", None),
            ("npm install", None),
            ("pnpm -r --filter web typecheck", Some("pnpm-typecheck")),
            ("pnpm exec vitest run src/secret.test.ts", Some("vitest")),
            ("pnpm vitest --watch", None),
            ("npx playwright test", Some("playwright-test")),
            ("npx prettier --check .", None),
            ("uv run --extra dev pytest -q", Some("pytest")),
            ("uv run python -m pytest tests/secret.py", Some("pytest")),
            ("uv run script.py", None),
            ("uv sync", None),
            ("python3.13 -m unittest", Some("python-unittest")),
            ("python3 -m http.server", None),
            ("python3 script.py -m pytest", None),
            ("python3 -c code", None),
            ("turbo run test --filter=web", Some("turbo-test")),
            ("vite", None),
            ("vite build", Some("vite-build")),
            ("render secret.blend", Some("render")),
            ("render --watch", None),
        ] {
            let words: Vec<_> = line.split(' ').collect();
            assert_eq!(label(words[0], &words[1..]).as_deref(), expected, "{line}");
        }
    }
}

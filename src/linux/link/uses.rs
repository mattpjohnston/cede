//! Which uses of common programs are heavy enough to become a job.
//!
//! A use is heavy only if Cede understands the command. If not, it is light, and the program
//! runs as it would without Cede. A heavy use that Cede misses changes nothing. A light one
//! that becomes a job may have to wait for a long build.

/// Names that projects often give to their build, test and lint scripts.
const SCRIPTS: &str = "build check check-types coverage e2e lint test type-check typecheck verify";

/// How a program reads its words. A word here is anything but an option and its value.
#[derive(Clone, Copy)]
enum Reads {
    /// It is heavy whatever they say.
    Always,
    /// The first word says what to do, as in `cargo test`. These do something heavy.
    Command(&'static str),
    /// This option does something heavy, as in `cmake --build`.
    Option(&'static str),
    /// Each word is a target, as in `make clean test`. The first list is heavy, and the
    /// second can come with it. Any other target could be a server that never ends.
    Targets(&'static str, &'static str),
    /// The first word, or the one after `run`, is a script of the project or a program.
    Scripts,
    /// The first word, or the one after these, is another program, as in `uv run pytest`.
    Runs(&'static str),
    /// The first word is a file or, after `-m`, a module that can be another program.
    Python,
}

/// What Cede knows about some programs. Every list has spaces between its words.
struct Known {
    names: &'static str,
    reads: Reads,
    /// Options that take the next word as their value.
    values: &'static str,
    /// Options and first words that make a use light. The program then only answers a
    /// question, or goes on until someone stops it.
    light: &'static str,
}

const fn known(
    names: &'static str,
    reads: Reads,
    values: &'static str,
    light: &'static str,
) -> Known {
    Known {
        names,
        reads,
        values,
        light,
    }
}

const KNOWN: &[Known] = {
    use Reads::{Always, Command, Python, Runs, Scripts, Targets};
    &[
        known("bazel", Command("build test"), "", ""),
        known("bun", Scripts, "-F -p --cwd --filter --package", ""),
        known("bundle", Runs("exec"), "", ""),
        known(
            "bunx npx",
            Runs(""),
            "-c -p -w --call --package --workspace",
            "",
        ),
        known(
            "cargo",
            Command(
                "b bench build c check clippy d doc fix install llvm-cov miri nextest rustc t test",
            ),
            "-C -Z --color --config",
            "--list",
        ),
        known("cmake", Reads::Option("--build"), "", ""),
        known("ctest", Always, "", "-N --print-labels --show-only"),
        known("cypress golangci-lint", Command("run"), "", ""),
        known("deno", Command("bench check compile test"), "", ""),
        known("dotnet", Command("build publish test"), "", ""),
        known(
            "eslint",
            Always,
            "",
            "-v --env-info --init --inspect-config --print-config",
        ),
        known("go", Command("build install test vet"), "-C", ""),
        known(
            "gradle",
            Targets("assemble build check test", "clean"),
            "-I -b -c -g -p -x --exclude-task --init-script --project-dir",
            "-m -t -v --continuous --dry-run --status --stop",
        ),
        known(
            "jest",
            Always,
            "",
            "-v --clearCache --init --listTests --showConfig",
        ),
        known(
            "make",
            Targets(
                "all build check coverage lint test typecheck verify",
                "clean deps generate install",
            ),
            "-C -I -W -f -o --directory --file --makefile",
            "--dry-run --just-print --print-data-base --question --recon",
        ),
        known("mocha", Always, "", "-V -w init"),
        known(
            "mvn",
            Targets("compile install package test verify", "clean validate"),
            "-P -T -f -pl -rf -s --activate-profiles --file --projects --settings --threads",
            "-v",
        ),
        known("mypy", Always, "", "-V"),
        known("next vite", Command("build"), "", "-w"),
        known("ninja", Always, "-C -f -j -k -l", "-n -t clean"),
        known("nox", Always, "", "-l --list --list-sessions"),
        known(
            "npm",
            Scripts,
            "-C -p -w --package --prefix --workspace",
            "",
        ),
        known(
            "playwright",
            Command("test"),
            "-c --config",
            "--debug --list --ui",
        ),
        known("pnpm", Scripts, "-C -F --dir --filter --package", ""),
        known("poetry", Runs("run"), "-C -P --directory --project", ""),
        known("pyright", Always, "", "-w"),
        known(
            "pytest",
            Always,
            "",
            "-V -f --co --collect-only --fixtures --fixtures-per-test --looponfail --markers \
             --setup-plan",
        ),
        known("python", Python, "-W -X", ""),
        known("rspec", Always, "", "-v --dry-run --init"),
        known("swift", Command("build test"), "", "--show-bin-path"),
        known(
            "tox",
            Always,
            "",
            "-a -l --listenvs --listenvs-all c config d depends devenv l list quickstart",
        ),
        known(
            "tsc vue-tsc",
            Always,
            "",
            "-v -w --all --clean --dry --init --listFilesOnly --showConfig",
        ),
        known(
            "turbo",
            Targets(SCRIPTS, "codegen generate run"),
            "-F --cwd --filter",
            "--dry --dry-run --graph",
        ),
        known("unittest", Always, "", ""),
        known("uv", Runs("run tool"), UV_VALUES, ""),
        known("uvx", Runs(""), UV_VALUES, ""),
        known("vitest", Always, "", "-v -w --ui dev init list watch"),
        known("yarn", Scripts, "workspace --cwd", ""),
    ]
};

const UV_VALUES: &str = "-p -w --config-file --directory --env-file --extra --from --group \
     --index --no-extra --no-group --only-group --package --project --python --with \
     --with-editable --with-requirements";

/// The kind of a heavy use, such as `cargo-test`, or `None` for a light one. It has only the
/// name of the program and words from the lists above, never another argument. `terminal`
/// says whether a person can type into the program.
pub fn heavy_use(program: &str, args: &[&str], terminal: bool) -> Option<String> {
    let program = plain_name(program);
    let Some(known) = find(program) else {
        // Somebody made a link for this program, so it is worth a job.
        return (!is_light(args, "")).then(|| program.to_owned());
    };
    // After `cargo test --` come the options of the tests, which it builds in any case.
    let own = match known.reads {
        Reads::Command(_) => args.split(|arg| *arg == "--").next()?,
        _ => args,
    };
    // It watches by default, but only if there is a person to see it.
    let once = |arg: &&str| has("run --run --no-watch --watch=false", arg);
    let watches = program == "vitest" && terminal && !args.iter().any(once);
    if watches || is_light(own, known.light) {
        return None;
    }
    let kind = |word: &str| format!("{program}-{word}");
    let first = next_word(args, known.values);
    match known.reads {
        Reads::Always => {
            let light = first.is_some_and(|(word, _)| has(known.light, word));
            (!light).then(|| program.to_owned())
        }
        Reads::Command(heavy) => {
            let (word, _) = first?;
            has(heavy, word).then(|| kind(word))
        }
        Reads::Option(heavy) => {
            (args.first() == Some(&heavy)).then(|| kind(heavy.trim_start_matches('-')))
        }
        Reads::Targets(heavy, other) => match heavy_target(program, args, known, heavy, other)? {
            "" => Some(program.to_owned()),
            target => Some(kind(target)),
        },
        Reads::Scripts => {
            let (word, rest) = first?;
            if has("dlx exec x", word) {
                return other_program(next_word(rest, known.values)?, terminal);
            }
            let next = if has("run run-script", word) {
                next_word(rest, known.values)?
            } else {
                (word, rest)
            };
            let script = script(next.0).map(kind);
            script.or_else(|| other_program(next, terminal))
        }
        Reads::Runs(before) => {
            let (mut next, mut found) = (first?, before.is_empty());
            while has(before, next.0) {
                (next, found) = (next_word(next.1, known.values)?, true);
            }
            if found {
                other_program(next, terminal)
            } else {
                None
            }
        }
        Reads::Python => {
            let next = first?;
            let options = &args[..args.len() - next.1.len() - 1];
            let has_option = |letter| {
                let mut short = options.iter().filter(|word| !word.starts_with("--"));
                short.any(|word| word.starts_with('-') && word.ends_with(letter))
            };
            // The word after `-c` is code. A name alone is a file in the working directory.
            let is_program = !has_option('c') && (has_option('m') || next.0.contains('/'));
            if is_program {
                other_program(next, terminal)
            } else {
                None
            }
        }
    }
}

/// The first heavy target, or "" for `make` with `-j` and no target. `None` if there is one
/// that Cede does not know.
fn heavy_target<'a>(
    program: &str,
    args: &[&'a str],
    known: &Known,
    heavy: &str,
    other: &str,
) -> Option<&'a str> {
    let is_make = program == "make";
    let short = |arg: &&str| arg.starts_with('-') && !arg.starts_with("--");
    // `-ns` is `-n -s` for it, and these letters ask something.
    if is_make
        && args
            .iter()
            .any(|arg| short(arg) && arg.contains(['n', 'p', 'q', 'v']))
    {
        return None;
    }
    let (mut found, mut any, mut rest) = (None, false, args);
    while let Some((word, after)) = next_word(rest, known.values) {
        rest = after;
        // The value of `-j 8`, or a variable for `make`.
        if word.bytes().all(|b| b.is_ascii_digit() || b == b'.') || is_make && word.contains('=') {
            continue;
        }
        any = true;
        let target = match program {
            // `:app:test` and `web#test` are for one part of the project.
            "gradle" => word.rsplit(':').next()?,
            "turbo" => word
                .rsplit('#')
                .next()
                .map(|task| script(task).unwrap_or(task))?,
            _ => word,
        };
        if has(heavy, target) {
            found = found.or(Some(target));
        } else if !has(other, target) {
            return None;
        }
    }
    // Nobody can tell what `make` alone does, but `-j` is for a build.
    let jobs = |arg: &&str| arg.starts_with("-j") || arg.starts_with("--jobs");
    found.or((is_make && !any && args.iter().any(jobs)).then_some(""))
}

/// The first word that is not an option or the value of one, and what comes after it.
fn next_word<'a, 'b>(mut args: &'b [&'a str], values: &str) -> Option<(&'a str, &'b [&'a str])> {
    while let Some((&word, rest)) = args.split_first() {
        if has(values, word) {
            args = rest.get(1..)?;
        } else if word.len() > 1 && word.starts_with(['-', '+']) {
            args = rest;
        } else {
            return Some((word, rest));
        }
    }
    None
}

/// A program that another one starts. It can be a path or have a version, as in `tsc@5`.
fn other_program((word, args): (&str, &[&str]), terminal: bool) -> Option<String> {
    let name = word.rsplit('/').next()?.split('@').next()?;
    find(plain_name(name))?;
    heavy_use(name, args, terminal)
}

/// What a script does, if its name says so. `test:unit` is a test, but `test:watch` goes on
/// until someone stops it.
fn script(name: &str) -> Option<&str> {
    let mut parts = name.split(':');
    let first = parts.next().filter(|part| has(SCRIPTS, part))?;
    let stays = parts.any(|part| has("debug dev open serve server start ui watch", part));
    (!stays).then_some(first)
}

/// Whether an option makes any use light.
fn is_light(args: &[&str], light: &str) -> bool {
    args.iter().enumerate().any(|(at, &arg)| match arg {
        "-h" | "--help" => true,
        // `cargo install tool --version 1.2` is something else.
        "--version" => args.get(at + 1).is_none_or(|next| next.starts_with('-')),
        _ if arg.starts_with("--watch") => !arg.ends_with("=false"),
        _ => arg.starts_with('-') && arg.split('=').next().is_some_and(|name| has(light, name)),
    })
}

fn find(program: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|known| has(known.names, program))
}

fn has(list: &str, word: &str) -> bool {
    list.split_whitespace().any(|listed| listed == word)
}

/// `python3.13` is `python` here.
fn plain_name(name: &str) -> &str {
    let is_version = |rest: &str| rest.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let python = name.strip_prefix("python").is_some_and(is_version);
    if python { "python" } else { name }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn check(line: &str, terminal: bool, expected: Option<&str>) {
        let words: Vec<_> = line.split(' ').collect();
        let kind = heavy_use(words[0], &words[1..], terminal);
        assert_eq!(kind.as_deref(), expected, "{line}");
    }

    #[test]
    fn heavy_uses_get_a_kind_without_other_arguments() {
        for (line, kind) in [
            ("cargo test --lib secret_name", "cargo-test"),
            (
                "cargo +nightly --locked clippy --all-targets",
                "cargo-clippy",
            ),
            ("cargo --color never test", "cargo-test"),
            ("cargo test watch", "cargo-test"),
            ("cargo test -- --help", "cargo-test"),
            ("cargo install tool --version 1.2 --locked", "cargo-install"),
            ("go test -run watch ./...", "go-test"),
            ("go -C sub build", "go-build"),
            ("golangci-lint run", "golangci-lint-run"),
            ("cmake --build build", "cmake-build"),
            ("make -j 8", "make"),
            ("make -w -C src CC=clang check", "make-check"),
            ("make clean test", "make-test"),
            ("mvn -q -DskipTests clean package", "mvn-package"),
            ("gradle clean :app:test", "gradle-test"),
            ("turbo run codegen test:unit --filter=web", "turbo-test"),
            ("turbo web#build", "turbo-build"),
            ("npm test", "npm-test"),
            ("npm run build:css", "npm-build"),
            ("npm --prefix web run lint", "npm-lint"),
            ("npm -w web test", "npm-test"),
            ("pnpm -w test", "pnpm-test"),
            ("pnpm -r --filter web type-check", "pnpm-type-check"),
            ("pnpm exec vitest run src/secret.test.ts", "vitest"),
            ("yarn workspace web test", "yarn-test"),
            ("yarn jest secret", "jest"),
            ("npx -y -p typescript tsc@5 --noEmit", "tsc"),
            ("npx playwright test", "playwright-test"),
            ("npx vitest", "vitest"),
            ("npx vitest --watch=false", "vitest"),
            ("uv run --extra dev pytest -q", "pytest"),
            ("uv run --with-editable . pytest", "pytest"),
            ("uv run python3 -m pytest tests/secret.py", "pytest"),
            ("uv run -m unittest", "unittest"),
            ("uv tool run mypy secret", "mypy"),
            ("uvx --from tool mypy secret", "mypy"),
            ("poetry run python3.13 -m pytest", "pytest"),
            ("python3 -W ignore -Im pytest -c secret.ini", "pytest"),
            ("python3 .venv/bin/pytest", "pytest"),
            ("pytest -k watch", "pytest"),
            ("render secret.blend", "render"),
        ] {
            check(line, false, Some(kind));
        }
        check("npx vitest run", true, Some("vitest"));
    }

    #[test]
    fn other_uses_are_light() {
        for line in [
            "cargo",
            "cargo fmt --check",
            "cargo run -- test",
            "cargo test --help",
            "cargo install --list",
            "cargo watch -x test",
            "go env",
            "go run . test",
            "cmake -S . -B ninja",
            "ctest -N",
            "ninja -n",
            "make",
            "make deploy",
            "make test run",
            "make -w clean",
            "make -ns test",
            "make -q",
            "make -v",
            "make --recon",
            "make --version -s",
            "make PATH=/usr/bin:test clean",
            "gradle",
            "gradle --stop",
            "gradle :test:clean",
            "gradle build :app:bootRun",
            "gradle test --continuous",
            "mvn clean",
            "mvn install:help",
            "turbo watch build",
            "turbo run build web#dev",
            "npm install",
            "npm run",
            "npm run dev",
            "npm run test:watch",
            "npm run build -- --watch",
            "npm exec -p test -- echo",
            "npx prettier --check .",
            "npx tsc -v",
            "npx tsc -w",
            "npx eslint --version",
            "npx jest --watchAll",
            "npx playwright test --ui",
            "pnpm vitest --watch",
            "pnpm add -D vitest",
            "vite",
            "vite build -w",
            "vite make",
            "vitest list",
            "uv sync",
            "uv add pytest",
            "uv run script.py",
            "uv run --with pytest script.py",
            "pytest --collect-only",
            "pytest -V",
            "python3 -m http.server",
            "python3 script.py -m pytest",
            "python3 -c make",
            "python3 -Ic x=1 .venv/bin/pytest",
            "python3 . make",
            "render --help",
            "render --watch",
        ] {
            check(line, false, None);
        }
        check("npx vitest", true, None);
        // Only a version makes a Python of it.
        check("python3-config --libs", false, Some("python3-config"));
    }
}

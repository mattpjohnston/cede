//! Which uses of common programs are heavy enough to become a job.
//!
//! When it is not clear, a use is light. Then the program runs as it would without Cede.

/// Names that projects often give to their build, test and lint scripts.
const SCRIPTS: &str = "build check check-types coverage e2e lint test type-check typecheck verify";

/// These are always heavy. So is a program that is in none of the lists here.
const ALWAYS: &str =
    "ctest eslint jest mocha mypy ninja nox pyright pytest rspec tox tsc unittest vitest vue-tsc";

/// These take any number of targets, so a heavy one can come after a light one.
const MANY_TARGETS: &str = "gradle make mvn nx turbo";

/// The words that matter for a program with light and heavy uses, with a space in between.
struct Uses {
    /// They start a heavy use.
    heavy: &'static str,
    /// They come before a script or another program.
    before: &'static str,
    /// They take the next word as their value.
    values: &'static str,
}

fn uses(program: &str) -> Option<Uses> {
    let (heavy, before, values) = match program {
        "bazel" | "swift" | "zig" => ("build test", "", ""),
        "bun" => (SCRIPTS, "run x", "-F --cwd --filter"),
        "bundle" => ("", "exec", ""),
        "bunx" => ("", "", "-p --package"),
        "cargo" => (
            "b bench build c check clippy d doc fix install llvm-cov miri nextest rustc t test",
            "",
            "-C -Z --color --config",
        ),
        "cmake" => ("--build", "", ""),
        "cypress" | "golangci-lint" => ("run", "", ""),
        "deno" => ("bench check compile test", "", ""),
        "dotnet" => ("build publish test", "", ""),
        "go" => ("build install test vet", "", "-C"),
        "gradle" => (
            "assemble build check test",
            "",
            "-I -b -c -g -p -x --exclude-task --project-dir",
        ),
        "make" => (
            "all build check coverage lint test typecheck verify",
            "",
            "-C -I -W -f -o --directory --file --makefile",
        ),
        "mvn" => (
            "compile install package test verify",
            "",
            "-P -T -f -pl -rf -s --file --projects",
        ),
        "next" | "vite" => ("build", "", ""),
        "npm" => (
            SCRIPTS,
            "exec run run-script x",
            "-C -w --prefix --workspace",
        ),
        "npx" => ("", "", "-p -w --package --workspace"),
        "nx" => (SCRIPTS, "", "-c -p --configuration --exclude --projects"),
        "playwright" => ("test", "", ""),
        "pnpm" => (SCRIPTS, "dlx exec run", "-C -F --dir --filter"),
        "poetry" => ("", "run", "-C -P --directory --project"),
        "python" => ("", "", "-W -X"),
        "turbo" => (SCRIPTS, "", "-F --cwd --filter"),
        "uv" | "uvx" => (
            "",
            "run tool",
            "-p -w --directory --env-file --extra --from --group --index --only-group --package \
             --project --python --with --with-editable --with-requirements",
        ),
        "yarn" => (SCRIPTS, "exec run", "workspace --cwd"),
        _ => return None,
    };
    Some(Uses {
        heavy,
        before,
        values,
    })
}

/// The kind of a heavy use, such as `cargo-test`, or `None` for a light one. It has only the
/// name of the program and words from the lists above, never another argument. `terminal`
/// says whether a person can type into the program.
pub fn heavy_use(program: &str, args: &[&str], terminal: bool) -> Option<String> {
    let program = plain_name(program);
    if only_asks(program, args) || runs_until_stopped(program, args, terminal) {
        return None;
    }
    let Some(uses) = uses(program) else {
        return Some(program.to_owned());
    };
    let many_targets = has(MANY_TARGETS, program);
    let mut has_target = false;
    let mut words = args.iter();
    while let Some(&word) = words.next() {
        // A script can be `test:unit`, and a target `:app:test` or `--target=test`.
        let word = word.strip_prefix("--target=").unwrap_or(word);
        let mut parts = word.split([':', '#']);
        let task = if many_targets {
            parts.find(|part| has(uses.heavy, part))
        } else {
            parts.next().filter(|part| has(uses.heavy, part))
        };
        if let Some(task) = task {
            let watches = word.split(':').any(|part| part == "watch");
            return (!watches).then(|| format!("{program}-{}", task.trim_start_matches('-')));
        }
        if has(uses.values, word) {
            words.next();
        } else if is_option(word) || has(uses.before, word) {
        } else if many_targets {
            has_target = true;
        } else {
            return heavy_use(known_program(word)?, words.as_slice(), terminal);
        }
    }
    (program == "make" && !has_target).then(|| program.to_owned())
}

fn has(list: &str, word: &str) -> bool {
    list.split_whitespace().any(|listed| listed == word)
}

/// An option, a variable for `make`, the number of `-j 8` or the toolchain of `cargo +nightly`.
fn is_option(word: &str) -> bool {
    word.starts_with(['-', '+'])
        || word.contains('=')
        || word.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// `python3.13` is `python` here.
fn plain_name(name: &str) -> &str {
    let is_version = |rest: &str| rest.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let python = name.strip_prefix("python").is_some_and(is_version);
    if python { "python" } else { name }
}

/// The program that a word names after `npx`, `uv run` or `python3 -m`. It can be a path, or
/// have a version, as in `tsc@5`.
fn known_program(word: &str) -> Option<&str> {
    let name = word.rsplit('/').next()?.split('@').next()?;
    let name = plain_name(name);
    (has(ALWAYS, name) || uses(name).is_some()).then_some(name)
}

/// Whether this only asks about the program, or what it would do.
fn only_asks(program: &str, args: &[&str]) -> bool {
    // What comes after `--` is often for another program.
    let own = args.split(|arg| *arg == "--").next().unwrap_or_default();
    // `cargo install tool --version 1.2` is something else.
    own.last() == Some(&"--version")
        || own.iter().any(|arg| {
            has("-h --help", arg) || program == "make" && has("-n --dry-run --just-print", arg)
        })
}

/// Whether this goes on until someone stops it. As a job, it would hold back others for as
/// long.
fn runs_until_stopped(program: &str, args: &[&str], terminal: bool) -> bool {
    let has_arg = |options| args.iter().any(|arg| has(options, arg));
    let watches = |arg: &&str| arg.starts_with("--watch") && !arg.ends_with("=false");
    args.iter().any(watches)
        || match program {
            "gradle" => has_arg("-t --continuous"),
            "mocha" | "tsc" | "vite" | "vue-tsc" => has_arg("-w"),
            "playwright" => has_arg("--debug --ui"),
            // It watches by default, but only if there is a person to see it.
            "vitest" => {
                has_arg("-w --ui") || terminal && !has_arg("run --run --no-watch --watch=false")
            }
            _ => false,
        }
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
            ("cargo install tool --version 1.2", "cargo-install"),
            ("go test -run watch ./...", "go-test"),
            ("go -C sub build", "go-build"),
            ("golangci-lint run", "golangci-lint-run"),
            ("cmake --build build", "cmake-build"),
            ("make", "make"),
            ("make -j 8", "make"),
            ("make -w -C src CC=clang check", "make-check"),
            ("make clean test", "make-test"),
            ("mvn -q -DskipTests clean package", "mvn-package"),
            ("gradle clean :app:test", "gradle-test"),
            ("nx affected -t lint", "nx-lint"),
            ("nx run-many --target=test --all", "nx-test"),
            ("nx run app:build:production", "nx-build"),
            ("turbo run codegen test --filter=web", "turbo-test"),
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
            ("uvx --from tool mypy secret", "mypy"),
            ("poetry run python3.13 -m pytest", "pytest"),
            ("python3 -W ignore -m pytest", "pytest"),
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
            "cargo watch -x test",
            "go env",
            "go run . test",
            "cmake -S . -B build",
            "make deploy",
            "make -w clean",
            "make -n test",
            "make --version",
            "gradle",
            "gradle --stop",
            "gradle :app:bootRun",
            "gradle test --continuous",
            "mvn clean",
            "nx serve app",
            "npm install",
            "npm run",
            "npm run dev",
            "npm run test:watch",
            "npm run build -- --watch",
            "npx prettier --check .",
            "npx tsc -w",
            "npx eslint --version",
            "npx jest --watchAll",
            "npx playwright test --ui",
            "pnpm vitest --watch",
            "pnpm add -D vitest",
            "vite",
            "vite build -w",
            "uv sync",
            "uv add pytest",
            "uv run script.py",
            "uv run --with pytest script.py",
            "python3 -m http.server",
            "python3 script.py -m pytest",
            "python3 -c code",
            "python3-config --libs",
            "render --watch",
            "render --help",
        ] {
            // An unknown program is heavy whatever its arguments mean.
            let expected = (line == "python3-config --libs").then_some("python3-config");
            check(line, false, expected);
        }
        check("npx vitest", true, None);
    }
}

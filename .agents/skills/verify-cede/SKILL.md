---
name: verify-cede
description: "Run and verify Cede locally on Linux across its built CLI binary, systemd user scopes, Unix socket service, bounded wait queue, cancellation controls, and offline receipt reader using temporary state directories and synthetic fixtures. Use this skill after changing CLI output, admission policy, scope enforcement, service behaviour, queueing, cancellation, or receipt handling."
---

# Verify Cede

This skill runs the real `cede` binary on Linux against disposable systemd user scopes, temporary state directories, and synthetic offline receipt fixtures. It does not touch user state under `~/.local/state/cede`, global systemd configuration, real credentials, or remote hosts.

All repeated lifecycle, assertion, and evidence steps live in one executable helper:

```bash
VERIFY=.agents/skills/verify-cede/scripts/verify-cede
```

## Launch

Build a fresh debug binary before launching. The helper refuses a missing or stale `target/debug/cede` binary, a non-empty `--run-dir`, an occupied socket path, or an active scope unit.

On shared hosts, build through `bg-compute` after checking available memory:

```bash
free -g && bg-compute cargo build --locked
```

Pick a fresh, nonexistent run directory under `/tmp` so parallel runs never collide, and start an isolated `cede serve` instance inside a disposable 128 MiB systemd user slice:

```bash
RUN_DIR="/tmp/cede-verify-$(date +%s)-$$"
.agents/skills/verify-cede/scripts/verify-cede launch --run-dir "$RUN_DIR"
```

The `launch` subcommand enforces these checks:

- It refuses any non-empty or non-directory `--run-dir`.
- It refuses a missing or stale `target/debug/cede` build.
- It verifies that `$RUN_DIR/scratch/st/cede/owner.sock` fits within the 107-byte Unix socket limit, does not exist, and has no listener in `/proc/net/unix`.
- It verifies that the unique systemd user scope unit `cede-verify-<hash>.scope` is not already loaded.
- It writes `$RUN_DIR/state.json` atomically before spawning `cede serve` and updates it with the exact PID, process group ID, session ID, `/proc/<pid>/stat` start ticks, binary SHA-256 digest, and scope unit before waiting for readiness.
- It waits until `service.log` prints `cede: service ready`, `/proc/net/unix` and `/proc/<pid>/fd` confirm this run owns the listening `owner.sock` inode, `/proc/<pid>/exe` resolves to `target/debug/cede`, `cede doctor --json` passes with `cancel` permission, and `cede status --json` reports `service_state` as `"running"` with the 128 MiB enforced limit.
- It stops only the processes, transient scope unit, and disposable slice it started if startup fails, times out, or receives `SIGINT` or `SIGTERM`.

Two verification runs can execute side by side when each uses a distinct `--run-dir`. Never drive a `cede serve` instance that was not started by the active `--run-dir`.

## Doctor

Run this read-only check before driving features and whenever a command behaves unexpectedly:

```bash
.agents/skills/verify-cede/scripts/verify-cede doctor --run-dir "$RUN_DIR"
```

The `doctor` subcommand writes nothing to disk and exits `0` only when all eight checks pass:

- `build_fresh` and `build_sha_matches` confirm `target/debug/cede` is newer than `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, and `src/**/*.rs`, and matches the launched digest.
- `service_alive`, `service_exe_matches`, and `service_cgroup_matches` confirm the recorded `cede serve` PID and start ticks are alive in the expected binary and transient scope.
- `socket_owned` confirms `/proc/net/unix` and `/proc/<pid>/fd` show `owner.sock` is owned by this run.
- `cede_doctor_ok` and `cede_status_ok` confirm live `cede doctor --json` and `cede status --json` report a healthy, non-stale service with `cancel` permission and the 128 MiB limit.

## Drive

Read the feature map in [`features/README.md`](./features/README.md) first, then run the linked feature files in the listed order:

- Run synchronous CLI commands through `verify-cede cli --run-dir "$RUN_DIR" ... -- <cede args>`. Pass `--scope-max-mib` or `--scope-high-mib` to execute inside a disposable systemd user scope, `--state-dir` to query an offline fixture directory, `--save-receipt-id` or `--extract` to store values for later `@var:<name>` steps, and `--assert` or `--assert-absent` for JSON checks.
- Run concurrent background service workloads through `verify-cede job --run-dir "$RUN_DIR" <start|kill-client|release|wait> --name <name> ...` so every background PID and release sentinel stays tracked in `$RUN_DIR/state.json`.
- Seed synthetic offline receipts (completed, deferred and uncollected, plus a corrupted or old-schema one on request) under `$RUN_DIR/scratch/` through `verify-cede seed-offline --run-dir "$RUN_DIR" --state-dir <path> [--corrupt] [--legacy]`.

## Evidence

Every proof artifact is written under `$RUN_DIR/evidence/` and survives cleanup:

- Command transcripts are written via `--evidence <feature>/<name>.json` and contain the exact `cede` arguments, exit code, elapsed milliseconds, stdout SHA-256 digest, raw stdout and stderr, saved variables, and every assertion result.
- Background job proofs record the managed action, receipt ID, exit code when wrapped, trap signal status, and raw stdout and stderr.

Follow these proof rules:

- Run the built `target/debug/cede` executable against real Linux cgroup v2 files and transient systemd user scopes. Never call internal Rust test helpers or mock cgroups in verification recipes.
- Check both the action and its resulting state. Pair `cede run` and `cede cancel` calls with read-only `cede status`, `cede inspect`, or `cede explain` checks, and verify side effects such as untouched marker files and redacted private values.
- Record unsupported platforms, real stress measurements, and multi-user credential tests in each feature file's `Gotchas` section as not covered.

## Cleanup

Always run cleanup after both passing and failed runs:

```bash
.agents/skills/verify-cede/scripts/verify-cede cleanup --run-dir "$RUN_DIR"
```

The `cleanup` subcommand performs these steps:

- It touches recorded release sentinels and stops only the job and service PIDs recorded in `state.json` after verifying their `/proc/<pid>/stat` process group, session ID, and start ticks match. It never kills processes by name.
- It stops the run's transient `cede-verify-<hash>.scope` unit and stops and reverts its disposable `<slice>-cedeverify_<hash>.slice` unit.
- It deletes `$RUN_DIR/scratch/` and `$RUN_DIR/state.json`.
- It preserves `$RUN_DIR/evidence/` and prints the exact preserved file list in JSON.
- If anything is still running, cleanup keeps scratch and state so you can retry.
  Its JSON includes `stopped_service`, `stopped_jobs`, and `remaining_pids`.

## Helpers

The single executable helper is [`.agents/skills/verify-cede/scripts/verify-cede`](./scripts/verify-cede). It uses only the Python 3 standard library. Run `--help` on the root command or any subcommand to inspect flags:

```bash
.agents/skills/verify-cede/scripts/verify-cede --help
.agents/skills/verify-cede/scripts/verify-cede launch --help
.agents/skills/verify-cede/scripts/verify-cede doctor --help
.agents/skills/verify-cede/scripts/verify-cede cli --help
.agents/skills/verify-cede/scripts/verify-cede job --help
.agents/skills/verify-cede/scripts/verify-cede seed-offline --help
.agents/skills/verify-cede/scripts/verify-cede cleanup --help
```

Every subcommand prints structured JSON to stdout with `"ok": true` or `"ok": false` and exits `0` on success or non-zero with an error line on stderr on failure.

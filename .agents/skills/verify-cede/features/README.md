# Cede verification map

This directory is the maintained map for verifying user-visible behaviour in Cede across its Linux CLI, systemd user scopes, Unix socket service, wait queue, cancellation controls, and offline receipt reader. Read this index first, then run the linked feature files in the exact order listed under `Features`.

## Baseline preconditions

- Build a fresh debug binary before launching. Run `bg-compute cargo build --locked` on shared hosts after checking `free -g`.
- Set `VERIFY=.agents/skills/verify-cede/scripts/verify-cede` and choose a fresh, nonexistent run directory under `/tmp`, for example `RUN_DIR="/tmp/cede-verify-$(date +%s)-$$"`.
- Start an isolated 128 MiB Cede service scope with `"$VERIFY" launch --run-dir "$RUN_DIR"`.
- Check instance health with `"$VERIFY" doctor --run-dir "$RUN_DIR"` and require `"ok": true`.
- Never drive a Cede service outside `$RUN_DIR`, never touch `~/.local/state/cede`, and never use real credentials or remote hosts.

## Driving conventions

- Run the feature files in the order listed below because the final feature inspects live recent receipts created by earlier features.
- Treat every runnable command in a feature file as literal. Keep quoted strings, flags, variable tokens, and assertions unchanged.
- Run direct and query commands through `"$VERIFY" cli --run-dir "$RUN_DIR" ... -- <cede args>`.
- Run concurrent background workloads through `"$VERIFY" job --run-dir "$RUN_DIR" ...`.
- Seed offline receipt stores inside `$RUN_DIR/scratch/` through `"$VERIFY" seed-offline --run-dir "$RUN_DIR" ...`.
- Always finish with `"$VERIFY" cleanup --run-dir "$RUN_DIR"`. Cleanup removes scratch files and stops only this run's processes while keeping `$RUN_DIR/evidence/`.

## Proof and skip reporting

- Check both the user action and the resulting state.
- Save JSON transcripts under `$RUN_DIR/evidence/<feature>/<name>.json` containing the command, exit code, stdout SHA-256 digest, raw stdout and stderr, and assertion results.
- Verify mutations and deferrals with a second read-only command such as `cede status`, `cede inspect`, or `cede explain`, and check that refused commands left no marker file and leaked no secret value.
- Record any path that requires a different operating system, a second OS account, or real memory pressure in that feature's `Gotchas` section as not covered.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behaviour. It then uses four H2 sections in this order:

1. `Sub-features` lists short IDs with one line for each behaviour.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify-cede` starts with `Preconditions:` and uses labeled bullets pairing each user action with an exact single-line `"$VERIFY"` command and observable result.
4. `Gotchas` lists traps, host preconditions, and paths not covered.

## Features

- [Direct bounded execution and deferral](./direct-bounded-run.md) covers created systemd scopes, inherited `memory.high` throttling, child exit `75` versus memory deferral `75`, nested busy refusal, boundary escape refusal, redaction, and exit `2` input validation.
- [Service admission and disconnect handling](./service-reservations.md) covers `cede run --service` working directory, stream, and environment preservation, atomic competing memory reservations, failed launch reservation release, caller boundary escape refusal, default exit collection after client `SIGKILL`, and `--stop-on-disconnect` teardown of running and queued jobs.
- [Bounded wait queue and authorised cancellation](./queue-and-cancel.md) covers upfront refusal of impossible waits, live queue inspection and admission after capacity returns, queued cancellation, wait timeout expiry, PID plus start-ticks guarded cancellation of running work, and owner pause and resume.
- [Host health, status, inspection, and offline receipts](./status-inspect-offline.md) covers live `doctor` and `status --recent`, check-time versus live limit labels in `explain`, offline stopped-service scanning, refusal of older receipt schemas, stale uncollected receipts, and corrupted receipt handling.

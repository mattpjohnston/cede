# Cede

Let your agents work without giving up your computer.

Cede checks whether a command fits in an existing Linux memory budget.
It saves a receipt you can read in another terminal. If the launcher stops
before it records the exit, Cede reports the result as unknown.

A test program can exit 75. Cede can also return 75 without starting the tests.
The receipt tells you which happened.

This prototype admits direct commands one at a time per state directory, or
reserves memory atomically across concurrent requests through `cede serve`.
It either checks an existing memory limit in the current cgroup v2 hierarchy or
creates and verifies a new systemd user scope with `--limit-mib`. It does not
queue work or protect other sessions. You can read saved receipts on macOS.

## Try it

Build with the Rust version in `rust-toolchain.toml`. The example uses a systemd user session on Linux.
Use a disposable shell, not a production workload.

```sh
cargo build --locked
./target/debug/cede run --need-mib 1 --limit-mib 128 -- sh -c 'echo ran; exit 75'
```

You can also run without `--limit-mib` inside an existing bounded scope:

```sh
systemd-run --user --scope --quiet --collect -p MemoryMax=128M -p MemorySwapMax=0 \
  -- ./target/debug/cede run --need-mib 1 -- sh -c 'echo ran; exit 75'
```

Copy the ID printed to stderr after `cede: receipt`. In a new terminal on the
same host with the same state directory:

```sh
./target/debug/cede doctor
./target/debug/cede status
./target/debug/cede inspect <id>
./target/debug/cede explain <id>
./target/debug/cede cancel <id>
```

Add `--json` to any of those commands for machine-readable output. `status`,
`explain`, `cancel` and `doctor` report the host, actor user ID, observation
time, staleness flag, enforced limits and permitted actions. `inspect` includes
the same live metadata under `view` for schema 3 receipts and active workloads,
while offline schema 1 and 2 receipts keep their legacy JSON format. `status`
lists active or unresolved workloads under `workloads`. `doctor` reports host
readiness and unresolved receipt IDs.

Repeat the launch with `--need-mib 129 --limit-mib 128`. The scope cannot
accommodate the request. Cede returns 75 without starting the command. Compare
`outcome.kind`: `exited` with `code: 75` versus `deferred` with `reason: memory`.
The receipt lists the path and usage of each cgroup with a finite limit, plus
the processes the boundary covers and leaves outside. You can still read these
values after systemd removes the scope.

Deferred means **not queued**. `--need-mib` is an estimate. With `--limit-mib`,
Cede asks systemd to enforce a memory ceiling on a new scope. Cede refuses to
run if it cannot verify that ceiling or if the new scope would leave a bounded
caller cgroup behind.

Cede keeps up to 256 receipts in `$XDG_STATE_HOME/cede` or `~/.local/state/cede`.
It keeps unresolved attempts even when newer receipts arrive.
See [Security and recovery](SECURITY.md).

## Try the Linux service

By default, the client waits for the command and records its exit. With
`--service`, a separate process does that work. For this first test, start
both processes in the same bounded shell. Keep the shell open.

```sh
systemd-run --user --scope --collect -p MemoryMax=128M -p MemorySwapMax=0 -- bash
export XDG_STATE_HOME="$(mktemp -d)"
./target/debug/cede serve &
owner=$!
```

Wait for `cede: service ready`. Run a disposable command with file output:

```sh
./target/debug/cede run --service --need-mib 1 -- sh -c 'sleep 3; echo finished; exit 42' >"$XDG_STATE_HOME/out" &
client=$!
```

Copy the receipt ID. While the command runs, `kill "$client"` disconnects
that client. Run `./target/debug/cede inspect <id>` again after three seconds.
The service records exit 42 even if the client has gone. Stop the idle
service with `kill "$owner"` before leaving the shell.

The service uses its own environment and the client's working directory and
streams. Closing a terminal can still close a pipe or stop the service itself.
This test does not install a login service or support terminal reattachment.
A client in another cgroup can read a saved receipt but cannot submit work.
Use `scripts/check --linux` for a repeatable test without timing the disconnect.

## Measure responsiveness

On Linux, `scripts/measure-responsiveness` compares a baseline window against
one Cede-bounded workload under explicit time, memory and stop-condition limits.
It records fresh SSH connection latency, desktop compositor delay, timer wakeup
jitter, kernel pressure stalls and completed work without altering SSH policy
or virtual machines.

```sh
scripts/measure-responsiveness --window-sec 15 --need-mib 256 --limit-mib 512 --work-mib 192
```

## Development

Install Rust with rustup, Bash, ShellCheck and Z3. The Linux checks also
need jq and a systemd user session.

```sh
scripts/check
scripts/check --linux
```

The first command checks formatting, Clippy, the locked build, public CLI
behaviour, copy and the memory policy. It changes three decisions in temporary
copies and checks that the tests catch each mistake. Z3 checks the arithmetic
model, not the Rust binary.

Use the second command on Linux. It adds real scopes and interrupts one test
launcher to check that a missing result stays unknown. Set `CEDE_TEST_SLICE`
to an existing bounded user slice to test its parent limit.

[Vision](VISION.md) · [Design](DESIGN.md) · [Architecture](ARCHITECTURE.md) ·
[Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Apache-2.0](LICENSE)
